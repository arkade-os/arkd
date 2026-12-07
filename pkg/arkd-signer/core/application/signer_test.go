package application

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/arkade-os/arkd/pkg/ark-lib/txutils"
	"github.com/arkade-os/arkd/pkg/arkd-signer/core/domain"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/arkade-os/emulator/pkg/emulator"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

const signFixturesFile = "testdata/sign_transaction.json"

var keyRoles = map[string]signatures{
	"current and deprecated keys both named":          {current: 1, deprecated: 1},
	"closure naming the signer tweaked and untweaked": {current: 2},
	"deprecated key tweaked by request":               {deprecated: 1},
}

func TestSignTransaction(t *testing.T) {
	fix := loadSignFixtures(t)
	svc := New(fixtureSignerKeys(t, fix.SignerKeys), nil, nil)

	t.Run("valid", func(t *testing.T) {
		for _, c := range fix.Valid {
			t.Run(c.Name, func(t *testing.T) {
				ptx := decodePSBT(t, c.Tx)
				signed, err := svc.signTransaction(ptx, fixtureRequests(t, ptx, c.Requests))
				require.NoError(t, err)
				assertSignatures(t, ptx, c.Signatures)
				require.Equal(t, countSignatures(c.Signatures), signed.current+signed.deprecated)
				if want, ok := keyRoles[c.Name]; ok {
					require.Equal(t, want, signed)
				}
			})
		}
	})

	t.Run("invalid", func(t *testing.T) {
		for _, c := range fix.Invalid {
			t.Run(c.Name, func(t *testing.T) {
				ptx := decodePSBT(t, c.Tx)
				_, err := svc.signTransaction(ptx, fixtureRequests(t, ptx, c.Requests))
				require.ErrorContains(t, err, c.ErrorContains)
			})
		}
	})
}

func TestSignBatchFinalization(t *testing.T) {
	fix := loadSignFixtures(t)
	recorder := &recordingRecorder{}
	svc := New(
		fixtureSignerKeys(t, fix.SignerKeys), emulator.New(arkade.DefaultComputeLimits()), recorder,
	)
	t.Cleanup(svc.Stop)
	fixture := fix.Valid[0]

	t.Run("valid", func(t *testing.T) {
		for _, tt := range []struct {
			name           string
			withCommitment bool
			recorded       recordedSignatures
		}{
			{
				name:     "forfeits only",
				recorded: recordedSignatures{operation: OperationBatchFinalization, current: 1},
			},
			{
				name:           "commitment and forfeits",
				withCommitment: true,
				recorded: recordedSignatures{
					operation: OperationBatchFinalization, current: 2,
				},
			},
		} {
			t.Run(tt.name, func(t *testing.T) {
				finalization := emulator.BatchFinalization{
					Forfeits: []*psbt.Packet{decodePSBT(t, fixture.Tx)},
				}
				if tt.withCommitment {
					finalization.CommitmentTx = decodePSBT(t, fixture.Tx)
				}
				signed, err := svc.SignBatchFinalization(t.Context(), finalization)
				require.NoError(t, err)
				if tt.withCommitment {
					require.NotNil(t, signed.CommitmentTx)
					assertSignatures(t, signed.CommitmentTx, fixture.Signatures)
				} else {
					require.Nil(t, signed.CommitmentTx)
				}
				require.Len(t, signed.Forfeits, 1)
				assertSignatures(t, signed.Forfeits[0], fixture.Signatures)
				require.Equal(t, tt.recorded, recorder.calls[len(recorder.calls)-1])
			})
		}
	})
}

func loadSignFixtures(t *testing.T) signFixtureFile {
	data, err := os.ReadFile(signFixturesFile)
	require.NoError(t, err)
	var fix signFixtureFile
	require.NoError(t, json.Unmarshal(data, &fix))
	return fix
}

func fixtureSignerKeys(t *testing.T, keys []signFixtureKey) []*domain.SignerKey {
	out := make([]*domain.SignerKey, 0, len(keys))
	for _, k := range keys {
		buf, err := hex.DecodeString(k.Prv)
		require.NoError(t, err)
		prv, _ := btcec.PrivKeyFromBytes(buf)
		out = append(out, domain.NewSignerKey(prv, k.CutoffDate, k.Current))
	}
	return out
}

// fixtureRequests attaches the requests to ptx, or to another packet when the
// fixture names another txid.
func fixtureRequests(t *testing.T, ptx *psbt.Packet, reqs []signFixtureRequest) []emulator.SignRequest {
	out := make([]emulator.SignRequest, 0, len(reqs))
	for _, r := range reqs {
		packet := ptx
		if r.Txid != ptx.UnsignedTx.TxID() {
			packet = &psbt.Packet{UnsignedTx: wire.NewMsgTx(3), Inputs: make([]psbt.PInput, len(ptx.Inputs))}
		}
		scriptHash, err := hex.DecodeString(r.ScriptHash)
		require.NoError(t, err)
		var keys []*btcec.PublicKey
		for _, k := range r.ClosurePubKeys {
			buf, err := hex.DecodeString(k)
			require.NoError(t, err)
			pub, err := schnorr.ParsePubKey(buf)
			require.NoError(t, err)
			keys = append(keys, pub)
		}
		out = append(out, emulator.SignRequest{
			Packet: packet, InputIndex: r.InputIndex, ScriptHash: scriptHash, ClosurePubKeys: keys,
		})
	}
	return out
}

// assertSignatures checks every input carries exactly the expected signers' sigs, each valid.
func assertSignatures(t *testing.T, ptx *psbt.Packet, want map[string][]string) {
	fetcher, err := txutils.GetPrevOutputFetcher(ptx)
	require.NoError(t, err)
	sigHashes := txscript.NewTxSigHashes(ptx.UnsignedTx, fetcher)

	for i, in := range ptx.Inputs {
		var got []string
		for _, sig := range in.TaprootScriptSpendSig {
			got = append(got, hex.EncodeToString(sig.XOnlyPubKey))

			leaf := txscript.NewBaseTapLeaf(in.TaprootLeafScript[0].Script)
			leafHash := leaf.TapHash()
			require.True(t, bytes.Equal(sig.LeafHash, leafHash[:]), "input %d leaf hash", i)
			sigHashType := sig.SigHash
			if sigHashType == 0 {
				sigHashType = txscript.SigHashDefault
			}
			msg, err := txscript.CalcTapscriptSignaturehash(sigHashes, sigHashType, ptx.UnsignedTx, i, fetcher, leaf)
			require.NoError(t, err)
			parsed, err := schnorr.ParseSignature(sig.Signature)
			require.NoError(t, err)
			pub, err := schnorr.ParsePubKey(sig.XOnlyPubKey)
			require.NoError(t, err)
			require.True(t, parsed.Verify(msg, pub), "input %d signature by %x", i, sig.XOnlyPubKey)
		}
		require.ElementsMatch(t, want[strconv.Itoa(i)], got, "input %d signers", i)
	}
}

func decodePSBT(t *testing.T, b64 string) *psbt.Packet {
	ptx, err := psbt.NewFromRawBytes(strings.NewReader(b64), true)
	require.NoError(t, err)
	return ptx
}

type signFixtureFile struct {
	SignerKeys []signFixtureKey  `json:"signerKeys"`
	Valid      []signFixtureCase `json:"valid"`
	Invalid    []signFixtureCase `json:"invalid"`
}

type signFixtureKey struct {
	Prv        string `json:"prv"`
	CutoffDate int64  `json:"cutoffDate,omitempty"`
	Current    bool   `json:"current,omitempty"`
}

type signFixtureCase struct {
	Name     string               `json:"name"`
	Tx       string               `json:"tx"`
	Requests []signFixtureRequest `json:"requests,omitempty"`
	// Signatures maps an input index to the xonly keys expected to sign it.
	Signatures    map[string][]string `json:"signatures,omitempty"`
	ErrorContains string              `json:"errorContains,omitempty"`
}

type signFixtureRequest struct {
	Txid           string   `json:"txid"`
	InputIndex     int      `json:"inputIndex"`
	ScriptHash     string   `json:"scriptHash"`
	ClosurePubKeys []string `json:"closurePubKeys"`
}

func countSignatures(signatures map[string][]string) int {
	n := 0
	for _, keys := range signatures {
		n += len(keys)
	}
	return n
}

type recordedSignatures struct {
	operation           string
	current, deprecated int
}

type recordingRecorder struct {
	calls []recordedSignatures
}

func (r *recordingRecorder) RecordSignatures(
	_ context.Context, operation string, current, deprecated int,
) {
	r.calls = append(r.calls, recordedSignatures{operation, current, deprecated})
}
