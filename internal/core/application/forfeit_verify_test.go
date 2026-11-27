package application

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/arkade-os/arkd/internal/core/domain"
	"github.com/arkade-os/arkd/internal/core/ports"
	txbuilder "github.com/arkade-os/arkd/internal/infrastructure/tx-builder/covenantless"
	arklib "github.com/arkade-os/arkd/pkg/ark-lib"
	"github.com/arkade-os/arkd/pkg/ark-lib/script"
	"github.com/arkade-os/arkd/pkg/ark-lib/tree"
	"github.com/arkade-os/arkd/pkg/ark-lib/txsigner"
	"github.com/arkade-os/arkd/pkg/ark-lib/txutils"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// VerifyVtxoTapscriptSigs returns a nil packet with every error it reports.
type nilPacketTxBuilder struct {
	ports.TxBuilder // unimplemented methods panic on call
}

func (b nilPacketTxBuilder) VerifyVtxoTapscriptSigs(
	tx string, mustIncludeSignerSig bool, _ ...*btcec.PublicKey,
) (bool, *psbt.Packet, error) {
	return false, nil, fmt.Errorf("invalid control block")
}

func TestVerifyAndRebuildForfeitTxsSigsSurvivesNilPacket(t *testing.T) {
	s := &service{builder: nilPacketTxBuilder{}}

	require.NotPanics(t, func() {
		convictions := s.verifyForfeitTxsSigs(
			context.Background(), "round-id", []string{"not-a-psbt"}, nil, &tweakedLeaves{},
		)
		// extraction failed, so there is no vtxo to attribute a crime to
		require.Empty(t, convictions)
	})
}

// A conviction has to name the coin being forfeited. The leaf the tx carries is
// the sender's to choose, so it cannot be what the script is read from.
func TestExtractVtxoOutpointIgnoresTheAttachedLeaf(t *testing.T) {
	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	b64 := forfeitPsbt(t, func(p *psbt.Packet) {
		p.Inputs[0].TaprootScriptSpendSig = []*psbt.TaprootScriptSpendSig{
			spendSig(priv.PubKey(), []byte{txscriptOpTrue}),
		}
		// deliberately no TaprootLeafScript: the outpoint does not come from it
	})

	outpoint, err := extractVtxoOutpointFromSignedForfeitTx(b64)
	require.NoError(t, err)

	var vtxoHash chainhash.Hash
	vtxoHash[0] = 0xaa
	require.Equal(t, vtxoHash.String(), outpoint.Txid)
	require.Equal(t, uint32(0), outpoint.VOut)
}

func TestVerifyForfeitTxsScripts(t *testing.T) {
	witness := wire.TxWitness{{0x01}}
	depthCondition := []byte{
		txscript.OP_DROP, txscript.OP_DEPTH, txscript.OP_0, txscript.OP_EQUAL,
	}

	t.Run("valid", func(t *testing.T) {
		f := newConditionForfeit(t, []byte{txscript.OP_1, txscript.OP_EQUAL}, witness)

		convictions, valid := f.service(t, f.vtxo).verifyForfeitTxsScripts(
			t.Context(), "round-id", f.forfeitTxs(t), nil, &tweakedLeaves{},
		)
		require.True(t, valid)
		require.Empty(t, convictions)
	})

	t.Run("invalid", func(t *testing.T) {
		tests := []struct {
			name      string
			condition []byte
			witness   wire.TxWitness
		}{
			{
				name:      "op_depth counts the signatures",
				condition: depthCondition,
				witness:   witness,
			},
			{
				name: "non-minimal if argument",
				condition: []byte{
					txscript.OP_IF, txscript.OP_1, txscript.OP_ELSE, txscript.OP_0,
					txscript.OP_ENDIF,
				},
				witness: wire.TxWitness{{0x02}},
			},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				f := newConditionForfeit(t, tt.condition, tt.witness)

				convictions, valid := f.service(t, f.vtxo).verifyForfeitTxsScripts(
					t.Context(), "round-id", f.forfeitTxs(t), nil, &tweakedLeaves{},
				)
				require.False(t, valid)
				f.requireConvicted(t, convictions)
			})
		}

		t.Run("unknown vtxo", func(t *testing.T) {
			f := newConditionForfeit(t, depthCondition, witness)

			convictions, valid := f.service(t).verifyForfeitTxsScripts(
				t.Context(), "round-id", f.forfeitTxs(t), nil, &tweakedLeaves{},
			)
			require.False(t, valid)
			require.Empty(t, convictions)
		})

		t.Run("user signature under a foreign leaf hash", func(t *testing.T) {
			f := newConditionForfeit(t, depthCondition, witness)
			foreign := *f.sig(t, f.userKey)
			foreign.LeafHash = make([]byte, 32)
			f.ptx.Inputs[0].TaprootScriptSpendSig = append(
				f.ptx.Inputs[0].TaprootScriptSpendSig, &foreign,
			)

			convictions, valid := f.service(t, f.vtxo).verifyForfeitTxsScripts(
				t.Context(), "round-id", f.forfeitTxs(t), nil, &tweakedLeaves{},
			)
			require.False(t, valid)
			f.requireConvicted(t, convictions)
		})

		t.Run("invalid operator signature", func(t *testing.T) {
			f := newConditionForfeit(t, []byte{txscript.OP_1, txscript.OP_EQUAL}, witness)
			f.sig(t, f.operatorKey.PubKey()).Signature = make([]byte, 64)

			convictions, valid := f.service(t, f.vtxo).verifyForfeitTxsScripts(
				t.Context(), "round-id", f.forfeitTxs(t), nil, &tweakedLeaves{},
			)
			require.False(t, valid)
			require.Empty(t, convictions)
		})
	})
}

type conditionForfeit struct {
	ptx         *psbt.Packet
	vtxo        domain.Vtxo
	userKey     *btcec.PublicKey
	operatorKey *btcec.PrivateKey
}

func newConditionForfeit(
	t *testing.T, condition []byte, witness wire.TxWitness,
) conditionForfeit {
	t.Helper()
	userKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	operatorKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	connectorKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	leafScript, err := (&script.ConditionMultisigClosure{
		Condition: condition,
		MultisigClosure: script.MultisigClosure{
			PubKeys: []*btcec.PublicKey{userKey.PubKey(), operatorKey.PubKey()},
		},
	}).Script()
	require.NoError(t, err)
	tapTree := txscript.AssembleTaprootScriptTree(txscript.NewBaseTapLeaf(leafScript))
	root := tapTree.RootNode.TapHash()
	vtxoKey := txscript.ComputeTaprootOutputKey(script.UnspendableKey(), root[:])
	vtxoScript, err := script.P2TRScript(vtxoKey)
	require.NoError(t, err)
	controlBlock := tapTree.LeafMerkleProofs[0].ToControlBlock(script.UnspendableKey())
	controlBlockBytes, err := controlBlock.ToBytes()
	require.NoError(t, err)
	connectorScript, err := script.P2TRScript(
		txscript.ComputeTaprootKeyNoScript(connectorKey.PubKey()),
	)
	require.NoError(t, err)

	vtxoHash, connectorHash := chainhash.Hash{1}, chainhash.Hash{2}
	vtxo := domain.Vtxo{
		Outpoint: domain.Outpoint{Txid: vtxoHash.String()},
		Amount:   10_000,
		PubKey:   hex.EncodeToString(schnorr.SerializePubKey(vtxoKey)),
	}
	ptx, err := tree.BuildForfeitTx(
		[]*wire.OutPoint{{Hash: vtxoHash}, {Hash: connectorHash}},
		[]uint32{wire.MaxTxInSequenceNum, wire.MaxTxInSequenceNum},
		[]*wire.TxOut{
			wire.NewTxOut(int64(vtxo.Amount), vtxoScript), wire.NewTxOut(330, connectorScript),
		},
		connectorScript, 0,
	)
	require.NoError(t, err)
	ptx.Inputs[0].TaprootLeafScript = []*psbt.TaprootTapLeafScript{{
		Script: leafScript, ControlBlock: controlBlockBytes, LeafVersion: txscript.BaseLeafVersion,
	}}
	require.NoError(t, txutils.SetArkPsbtField(ptx, 0, txutils.ConditionWitnessField, witness))

	prevouts, err := txutils.GetPrevOutputFetcher(ptx)
	require.NoError(t, err)
	sigHashes := txscript.NewTxSigHashes(ptx.UnsignedTx, prevouts)
	for _, key := range []*btcec.PrivateKey{userKey, operatorKey} {
		require.NoError(t, txsigner.SignTapscriptInput(ptx, 0, key, sigHashes))
	}
	ptx.Inputs[1].TaprootKeySpendSig, err = txscript.RawTxInTaprootSignature(
		ptx.UnsignedTx, sigHashes, 1, 330, connectorScript, nil, txscript.SigHashDefault,
		connectorKey,
	)
	require.NoError(t, err)
	require.True(t, domain.ForfeitTxReadyToBroadcast(ptx))

	return conditionForfeit{
		ptx: ptx, vtxo: vtxo, userKey: userKey.PubKey(), operatorKey: operatorKey,
	}
}

func (f conditionForfeit) service(t *testing.T, knownVtxos ...domain.Vtxo) *service {
	vtxoRepo := &mockedVtxoRepo{}
	vtxoRepo.On("GetVtxos", mock.Anything, mock.Anything).Return(knownVtxos, nil)
	repos := &mockedRepoManager{}
	repos.On("Vtxos").Return(vtxoRepo)
	signer := &testTapscriptSigner{t: t, prv: f.operatorKey}
	return &service{
		repoManager: repos,
		builder:     txbuilder.NewTxBuilder(&mockedWallet{}, signer, arklib.Bitcoin),
	}
}

func (f conditionForfeit) forfeitTxs(t *testing.T) []domain.ForfeitTx {
	t.Helper()
	tx, err := f.ptx.B64Encode()
	require.NoError(t, err)
	return []domain.ForfeitTx{{Txid: f.ptx.UnsignedTx.TxID(), Tx: tx}}
}

func (f conditionForfeit) sig(t *testing.T, key *btcec.PublicKey) *psbt.TaprootScriptSpendSig {
	t.Helper()
	for _, sig := range f.ptx.Inputs[0].TaprootScriptSpendSig {
		if bytes.Equal(sig.XOnlyPubKey, schnorr.SerializePubKey(key)) {
			return sig
		}
	}
	require.FailNow(t, "no signature for key")
	return nil
}

func (f conditionForfeit) requireConvicted(t *testing.T, convictions []domain.Conviction) {
	t.Helper()
	require.Len(t, convictions, 1)
	outputScript, err := f.vtxo.OutputScript()
	require.NoError(t, err)
	conviction, ok := convictions[0].(domain.ScriptConviction)
	require.True(t, ok)
	require.Equal(t, hex.EncodeToString(outputScript), conviction.Script)
	require.Equal(t, domain.CrimeTypeForfeitInvalidSignature, conviction.GetCrime().Type)
}
