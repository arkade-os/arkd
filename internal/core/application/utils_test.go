package application

import (
	"fmt"
	"testing"
	"time"

	"github.com/arkade-os/arkd/internal/core/domain"
	"github.com/arkade-os/arkd/internal/core/ports"
	arklib "github.com/arkade-os/arkd/pkg/ark-lib"
	"github.com/arkade-os/arkd/pkg/ark-lib/script"
	"github.com/arkade-os/arkd/pkg/ark-lib/tree"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

// TestGetNewVtxosFromRound verifies that getNewVtxosFromRound turns the leaves of a VTXO tree into
// VTXOs:
// assigning Depth=0 and a self-referencing MarkerID to each, propagating commitment references,
// amounts, pubkeys and sequential VOut indices, and returning nil when there is no tree.
func TestGetNewVtxosFromRound(t *testing.T) {
	privKey1, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	privKey2, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	multiOutputLeaf := makeP2TRLeafTx(t, []testOutput{
		{pubkey: privKey1.PubKey(), amount: 50000},
		{pubkey: privKey2.PubKey(), amount: 30000},
	})

	singleOutputLeaf := makeP2TRLeafTx(t, []testOutput{
		{pubkey: privKey1.PubKey(), amount: 100000},
	})

	tests := []struct {
		name   string
		round  domain.Round
		assert func(t *testing.T, vtxos []domain.Vtxo)
	}{
		{
			name: "leaf with many outputs",
			round: domain.Round{
				CommitmentTxid:     "test-commitment-txid",
				VtxoTreeExpiration: 3600,
				EndingTimestamp:    1700000000,
				Stage: domain.Stage{
					Code:  int(domain.RoundFinalizationStage),
					Ended: true,
				},
				VtxoTree: tree.FlatTxTree{
					{Txid: "leaf-tx-id", Tx: multiOutputLeaf, Children: nil},
				},
			},
			assert: func(t *testing.T, vtxos []domain.Vtxo) {
				require.Len(t, vtxos, 2)

				for i, vtxo := range vtxos {
					// All batch VTXOs must have Depth = 0.
					require.Equal(t, uint32(0), vtxo.Depth, "vtxo %d should have depth 0", i)
					// MarkerIDs must be exactly []string{outpoint.String()}.
					require.Equal(t, []string{vtxo.Outpoint.String()}, vtxo.MarkerIDs,
						"vtxo %d MarkerIDs should be [outpoint.String()]", i)
					// CommitmentTxids should reference the round's commitment.
					require.Equal(t, []string{"test-commitment-txid"}, vtxo.CommitmentTxids)
					require.Equal(t, "test-commitment-txid", vtxo.RootCommitmentTxid)
					require.NotEmpty(t, vtxo.PubKey)
				}

				// Amounts match, VOut is sequential, both share the PSBT's txid.
				require.Equal(t, uint64(50000), vtxos[0].Amount)
				require.Equal(t, uint64(30000), vtxos[1].Amount)
				require.Equal(t, uint32(0), vtxos[0].VOut)
				require.Equal(t, uint32(1), vtxos[1].VOut)
				require.Equal(t, vtxos[0].Txid, vtxos[1].Txid)
			},
		},
		{
			name: "leaf with single output",
			round: domain.Round{
				CommitmentTxid:     "single-output-commitment",
				VtxoTreeExpiration: 7200,
				EndingTimestamp:    1700000000,
				Stage: domain.Stage{
					Code:  int(domain.RoundFinalizationStage),
					Ended: true,
				},
				VtxoTree: tree.FlatTxTree{
					{Txid: "single-leaf", Tx: singleOutputLeaf, Children: nil},
				},
			},
			assert: func(t *testing.T, vtxos []domain.Vtxo) {
				require.Len(t, vtxos, 1)

				vtxo := vtxos[0]
				require.Equal(t, uint32(0), vtxo.Depth)
				require.Equal(t, []string{vtxo.Outpoint.String()}, vtxo.MarkerIDs)
				require.Equal(t, uint64(100000), vtxo.Amount)
				require.Equal(t, uint32(0), vtxo.VOut)
			},
		},
		{
			name: "empty vtxo tree",
			round: domain.Round{
				CommitmentTxid: "empty-round",
				VtxoTree:       nil,
			},
			assert: func(t *testing.T, vtxos []domain.Vtxo) {
				require.Empty(t, vtxos)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			vtxos := getNewVtxosFromRound(tc.round)
			tc.assert(t, vtxos)
		})
	}
}

const bitcoinBlockWeight = 4_000_000

func TestMaxAssetsPerVtxo(t *testing.T) {
	tests := []struct {
		maxTxWeight uint64
		threshold   float32
		expected    int
	}{
		{maxTxWeight: 0.01 * bitcoinBlockWeight, threshold: 0.5, expected: 110},
		{maxTxWeight: 0.1 * bitcoinBlockWeight, threshold: 0.5, expected: 1110},
		{maxTxWeight: 0.5 * bitcoinBlockWeight, threshold: 0.5, expected: 5555},
		{maxTxWeight: bitcoinBlockWeight, threshold: 0.5, expected: 11110},
		{maxTxWeight: 0.01 * bitcoinBlockWeight, threshold: 0.25, expected: 55},
		{maxTxWeight: 0, threshold: 0.5, expected: 0},
	}

	for _, test := range tests {
		t.Run(
			fmt.Sprintf("maxTxWeight_%d_threshold_%.2f", test.maxTxWeight, test.threshold),
			func(t *testing.T) {
				s := domain.Settings{
					MaxTxWeight:           test.maxTxWeight,
					AssetTxMaxWeightRatio: test.threshold,
				}
				require.Equal(t, test.expected, s.MaxAssetsPerVtxo())
			},
		)
	}
}

func TestDecodeTx(t *testing.T) {
	zeroHash := chainhash.Hash{}

	validArkTx := mustEncodePSBTB64(t, newTestTx(
		[]wire.OutPoint{{Hash: zeroHash, Index: 0}},
		[][]byte{{0x51, 0x20, 0x01, 0x02}},
	))
	validCheckpointTx := mustEncodePSBTB64(t, newTestTx(
		[]wire.OutPoint{{Hash: zeroHash, Index: 1}},
		[][]byte{{0x51}},
	))

	t.Run("invalid", func(t *testing.T) {
		invalidFixtures := []struct {
			name        string
			offchainTx  domain.OffchainTx
			errorSubstr string
		}{
			{
				name: "rejects checkpoint with no inputs",
				offchainTx: domain.OffchainTx{
					ArkTx: validArkTx,
					CheckpointTxs: map[string]string{
						"cp0": mustEncodePSBTB64(t, newTestTx(nil, [][]byte{{0x51}})),
					},
				},
				errorSubstr: "missing inputs",
			},
			{
				name: "rejects short output script",
				offchainTx: domain.OffchainTx{
					ArkTx: mustEncodePSBTB64(t, newTestTx(
						[]wire.OutPoint{{Hash: zeroHash, Index: 0}},
						[][]byte{{0x6a}},
					)),
					CheckpointTxs: map[string]string{
						"cp0": validCheckpointTx,
					},
				},
				errorSubstr: "script too short",
			},
		}

		for _, fixture := range invalidFixtures {
			t.Run(fixture.name, func(t *testing.T) {
				_, _, _, err := decodeTx(fixture.offchainTx)
				require.Error(t, err)
				require.Contains(t, err.Error(), fixture.errorSubstr)
			})
		}
	})

	t.Run("valid", func(t *testing.T) {
		validFixtures := []struct {
			name              string
			offchainTx        domain.OffchainTx
			expectedInsLen    int
			expectedInsVOut   uint32
			expectedOutsLen   int
			expectedOutsVOut  uint32
			expectedOutPubKey string
			expectedCreatedAt int64
			expectedExpiresAt int64
		}{
			{
				name: "decodes valid transaction",
				offchainTx: domain.OffchainTx{
					ArkTx: validArkTx,
					CheckpointTxs: map[string]string{
						"cp0": validCheckpointTx,
					},
					StartingTimestamp: 123,
					ExpiryTimestamp:   456,
				},
				expectedInsLen:    1,
				expectedInsVOut:   1,
				expectedOutsLen:   1,
				expectedOutsVOut:  0,
				expectedOutPubKey: "0102",
				expectedCreatedAt: 123,
				expectedExpiresAt: 456,
			},
		}

		for _, fixture := range validFixtures {
			t.Run(fixture.name, func(t *testing.T) {
				txid, ins, outs, err := decodeTx(fixture.offchainTx)
				require.NoError(t, err)
				require.NotEmpty(t, txid)
				require.Len(t, ins, fixture.expectedInsLen)
				require.Equal(t, fixture.expectedInsVOut, ins[0].VOut)
				require.Len(t, outs, fixture.expectedOutsLen)
				require.Equal(t, txid, outs[0].Txid)
				require.Equal(t, fixture.expectedOutsVOut, outs[0].VOut)
				require.Equal(t, fixture.expectedOutPubKey, outs[0].PubKey)
				require.EqualValues(t, fixture.expectedCreatedAt, outs[0].CreatedAt)
				require.EqualValues(t, fixture.expectedExpiresAt, outs[0].ExpiresAt)
			})
		}
	})
}

func TestValidateVtxoScriptForSigners(t *testing.T) {
	currentKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	current := currentKey.PubKey()

	deprecatedKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	deprecated := deprecatedKey.PubKey()

	ownerKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	owner := ownerKey.PubKey()

	now := time.Now()
	exitDelay := arklib.RelativeLocktime{Type: arklib.LocktimeTypeSecond, Value: 512}
	currentKeyScript := script.NewDefaultVtxoScript(owner, current, exitDelay)
	deprecatedKeyScript := script.NewDefaultVtxoScript(owner, deprecated, exitDelay)

	t.Run("valid", func(t *testing.T) {
		validFixtures := []struct {
			name           string
			vtxoScript     *script.TapscriptsVtxoScript
			deprecatedKeys []ports.DeprecatedSignerPubkey
		}{
			{
				name:       "current key",
				vtxoScript: currentKeyScript,
			},
			{
				name:       "deprecated key within cutoff",
				vtxoScript: deprecatedKeyScript,
				deprecatedKeys: []ports.DeprecatedSignerPubkey{
					{PubKey: deprecated, CutoffDate: now.Add(time.Hour)},
				},
			},
		}

		for _, fixture := range validFixtures {
			t.Run(fixture.name, func(t *testing.T) {
				err := validateVtxoScriptForSigners(
					fixture.vtxoScript, current, fixture.deprecatedKeys, now, exitDelay, false,
				)
				require.NoError(t, err)
			})
		}
	})

	t.Run("invalid", func(t *testing.T) {
		pastCutoff := now.Add(-time.Hour)
		invalidFixtures := []struct {
			name           string
			vtxoScript     *script.TapscriptsVtxoScript
			deprecatedKeys []ports.DeprecatedSignerPubkey
			errorSubstr    string
		}{
			{
				name:       "deprecated key past cutoff",
				vtxoScript: deprecatedKeyScript,
				deprecatedKeys: []ports.DeprecatedSignerPubkey{
					{PubKey: deprecated, CutoffDate: pastCutoff},
				},
				errorSubstr: fmt.Sprintf(
					"%x is a deprecated key since %s",
					deprecated.SerializeCompressed(), pastCutoff.Format(time.RFC3339),
				),
			},
			{
				name:       "current plain key and deprecated plain key past cutoff",
				vtxoScript: script.NewDefaultVtxoScript(deprecated, current, exitDelay),
				deprecatedKeys: []ports.DeprecatedSignerPubkey{
					{PubKey: deprecated, CutoffDate: pastCutoff},
				},
				errorSubstr: fmt.Sprintf(
					"%x is a deprecated key since %s",
					deprecated.SerializeCompressed(), pastCutoff.Format(time.RFC3339),
				),
			},
			{
				name:           "unknown signer key",
				vtxoScript:     deprecatedKeyScript,
				deprecatedKeys: nil,
				errorSubstr:    "signer pubkey not found",
			},
		}

		for _, fixture := range invalidFixtures {
			t.Run(fixture.name, func(t *testing.T) {
				err := validateVtxoScriptForSigners(
					fixture.vtxoScript, current, fixture.deprecatedKeys, now, exitDelay, false,
				)
				require.Error(t, err)
				require.Contains(t, err.Error(), fixture.errorSubstr)
			})
		}
	})
	t.Run("arkade leaf", func(t *testing.T) {
		hash := arkade.ArkadeScriptHash([]byte{txscript.OP_TRUE})
		otherHash := arkade.ArkadeScriptHash([]byte{txscript.OP_FALSE})
		currentTweaked := arkade.ComputeArkadeScriptPublicKey(current, hash)
		deprecatedTweaked := arkade.ComputeArkadeScriptPublicKey(deprecated, hash)
		// owner + signer tweaked by the script, without the plain signer key
		singleSig := func(signer *btcec.PublicKey) *script.TapscriptsVtxoScript {
			return &script.TapscriptsVtxoScript{Closures: []script.Closure{
				&script.MultisigClosure{PubKeys: []*btcec.PublicKey{
					owner, arkade.ComputeArkadeScriptPublicKey(signer, hash),
				}},
				&script.CSVMultisigClosure{
					MultisigClosure: script.MultisigClosure{PubKeys: []*btcec.PublicKey{owner}},
					Locktime:        exitDelay,
				},
			}}
		}
		withinCutoff := []ports.DeprecatedSignerPubkey{
			{PubKey: deprecated, CutoffDate: now.Add(time.Hour)},
		}
		pastCutoff := []ports.DeprecatedSignerPubkey{
			{PubKey: deprecated, CutoffDate: now.Add(-time.Hour)},
		}

		t.Run("valid", func(t *testing.T) {
			validFixtures := []struct {
				name       string
				vtxoScript *script.TapscriptsVtxoScript
				deprecated []ports.DeprecatedSignerPubkey
				hashes     [][]byte
			}{
				{
					name:       "current key tweaked",
					vtxoScript: singleSig(current),
					hashes:     [][]byte{otherHash, hash},
				},
				{
					name:       "deprecated key within cutoff tweaked",
					vtxoScript: singleSig(deprecated),
					deprecated: withinCutoff,
					hashes:     [][]byte{hash},
				},
			}

			for _, fixture := range validFixtures {
				t.Run(fixture.name, func(t *testing.T) {
					err := validateVtxoScriptForSigners(
						fixture.vtxoScript, current, fixture.deprecated, now, exitDelay,
						false, fixture.hashes...,
					)
					require.NoError(t, err)
				})
			}
		})

		t.Run("invalid", func(t *testing.T) {
			invalidFixtures := []struct {
				name        string
				vtxoScript  *script.TapscriptsVtxoScript
				deprecated  []ports.DeprecatedSignerPubkey
				hashes      [][]byte
				errorSubstr string
			}{
				{
					name:        "script not in the packet",
					vtxoScript:  singleSig(current),
					errorSubstr: "signer pubkey not found",
				},
				{
					name:        "another script in the packet",
					vtxoScript:  singleSig(current),
					hashes:      [][]byte{otherHash},
					errorSubstr: "signer pubkey not found",
				},
				{
					name:        "deprecated key past cutoff tweaked",
					vtxoScript:  singleSig(deprecated),
					deprecated:  pastCutoff,
					hashes:      [][]byte{hash},
					errorSubstr: "is a deprecated key since",
				},
				{
					name: "current plain key and deprecated tweaked key past cutoff",
					vtxoScript: script.NewDefaultVtxoScript(
						deprecatedTweaked, current, exitDelay,
					),
					deprecated:  pastCutoff,
					hashes:      [][]byte{hash},
					errorSubstr: "is a deprecated key since",
				},
				{
					name: "current tweaked key and deprecated tweaked key past cutoff",
					vtxoScript: script.NewDefaultVtxoScript(
						deprecatedTweaked, currentTweaked, exitDelay,
					),
					deprecated:  pastCutoff,
					hashes:      [][]byte{hash},
					errorSubstr: "is a deprecated key since",
				},
				{
					name:        "unknown key tweaked",
					vtxoScript:  singleSig(owner),
					hashes:      [][]byte{hash},
					errorSubstr: "signer pubkey not found",
				},
			}

			for _, fixture := range invalidFixtures {
				t.Run(fixture.name, func(t *testing.T) {
					err := validateVtxoScriptForSigners(
						fixture.vtxoScript, current, fixture.deprecated, now, exitDelay,
						false, fixture.hashes...,
					)
					require.ErrorContains(t, err, fixture.errorSubstr)
				})
			}
		})
	})
}
func newTestTx(inputs []wire.OutPoint, scripts [][]byte) *wire.MsgTx {
	tx := wire.NewMsgTx(2)
	for _, in := range inputs {
		tx.AddTxIn(&wire.TxIn{
			PreviousOutPoint: in,
			Sequence:         wire.MaxTxInSequenceNum,
		})
	}
	for _, script := range scripts {
		tx.AddTxOut(&wire.TxOut{
			Value:    1_000,
			PkScript: script,
		})
	}
	return tx
}

func mustEncodePSBTB64(t *testing.T, tx *wire.MsgTx) string {
	t.Helper()
	p, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)
	b64, err := p.B64Encode()
	require.NoError(t, err)
	return b64
}

type testOutput struct {
	pubkey *btcec.PublicKey
	amount int64
}

// makeP2TRLeafTx creates a valid base64-encoded PSBT with P2TR outputs for the given schnorr
// public keys and amounts.
func makeP2TRLeafTx(t *testing.T, outputs []testOutput) string {
	t.Helper()
	hash, err := chainhash.NewHashFromStr(
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	)
	require.NoError(t, err)

	txOuts := make([]*wire.TxOut, 0, len(outputs))
	for _, out := range outputs {
		pkScript := make([]byte, 34)
		pkScript[0] = 0x51 // OP_1
		pkScript[1] = 0x20 // 32-byte push
		copy(pkScript[2:], schnorr.SerializePubKey(out.pubkey))

		txOuts = append(txOuts, &wire.TxOut{
			Value:    out.amount,
			PkScript: pkScript,
		})
	}

	ins := []*wire.OutPoint{{Hash: *hash, Index: 0}}
	sequences := []uint32{wire.MaxTxInSequenceNum}
	ptx, err := psbt.New(ins, txOuts, 3, 0, sequences)
	require.NoError(t, err)

	b64, err := ptx.B64Encode()
	require.NoError(t, err)
	return b64
}
