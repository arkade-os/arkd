package txsigner_test

import (
	"bytes"
	"testing"

	arkscript "github.com/arkade-os/arkd/pkg/ark-lib/script"
	"github.com/arkade-os/arkd/pkg/ark-lib/txsigner"
	"github.com/arkade-os/arkd/pkg/ark-lib/txutils"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

func TestTxSigner(t *testing.T) {
	t.Run("SignTapscriptInput", func(t *testing.T) {
		t.Run("signs the leaf and appends the spend sig", func(t *testing.T) {
			priv, err := btcec.NewPrivateKey()
			require.NoError(t, err)
			xonly := schnorr.SerializePubKey(priv.PubKey())

			ptx := forfeitLikePsbt(t, priv, chainhash.Hash{0x01})

			fetcher, err := txutils.GetPrevOutputFetcher(ptx)
			require.NoError(t, err)
			sigHashes := txscript.NewTxSigHashes(ptx.UnsignedTx, fetcher)

			require.NoError(t, txsigner.SignTapscriptInput(ptx, 0, priv, sigHashes))

			require.Len(t, ptx.Inputs[0].TaprootScriptSpendSig, 1)
			spend := ptx.Inputs[0].TaprootScriptSpendSig[0]
			require.Len(t, spend.Signature, 64)
			require.Equal(t, xonly, spend.XOnlyPubKey)
		})

		t.Run("replaces the spend sig already present for the key", func(t *testing.T) {
			priv, err := btcec.NewPrivateKey()
			require.NoError(t, err)
			other, err := btcec.NewPrivateKey()
			require.NoError(t, err)

			for _, tt := range []struct {
				name      string
				tamper    func(sig *psbt.TaprootScriptSpendSig)
				otherSigs int
			}{
				{name: "signed twice", tamper: func(*psbt.TaprootScriptSpendSig) {}},
				{
					name: "invalid signature",
					tamper: func(sig *psbt.TaprootScriptSpendSig) {
						sig.Signature = bytes.Repeat([]byte{0x01}, 64)
						sig.SigHash = txscript.SigHashAll
					},
				},
				{
					name:      "next to another key",
					tamper:    func(*psbt.TaprootScriptSpendSig) {},
					otherSigs: 1,
				},
			} {
				t.Run(tt.name, func(t *testing.T) {
					ptx := forfeitLikePsbt(t, priv, chainhash.Hash{0x06})
					fetcher, err := txutils.GetPrevOutputFetcher(ptx)
					require.NoError(t, err)
					sigHashes := txscript.NewTxSigHashes(ptx.UnsignedTx, fetcher)

					require.NoError(t, txsigner.SignTapscriptInput(ptx, 0, priv, sigHashes))
					expected := *ptx.Inputs[0].TaprootScriptSpendSig[0]
					tt.tamper(ptx.Inputs[0].TaprootScriptSpendSig[0])
					if tt.otherSigs > 0 {
						require.NoError(
							t, txsigner.SignTapscriptInput(ptx, 0, other, sigHashes),
						)
					}

					require.NoError(t, txsigner.SignTapscriptInput(ptx, 0, priv, sigHashes))

					require.Len(t, ptx.Inputs[0].TaprootScriptSpendSig, 1+tt.otherSigs)
					require.Equal(t, expected, *ptx.Inputs[0].TaprootScriptSpendSig[0])
					_, err = ptx.B64Encode()
					require.NoError(t, err)
				})
			}
		})

		t.Run("rejects an input without a leaf script", func(t *testing.T) {
			priv, err := btcec.NewPrivateKey()
			require.NoError(t, err)
			pkScript := taprootPkScript(t, priv.PubKey())

			tx := wire.NewMsgTx(2)
			tx.AddTxIn(&wire.TxIn{
				PreviousOutPoint: wire.OutPoint{Hash: chainhash.Hash{0x02}, Index: 0},
			})
			ptx, err := psbt.NewFromUnsignedTx(tx)
			require.NoError(t, err)
			ptx.Inputs[0].WitnessUtxo = &wire.TxOut{Value: 100_000, PkScript: pkScript}

			fetcher, err := txutils.GetPrevOutputFetcher(ptx)
			require.NoError(t, err)
			sigHashes := txscript.NewTxSigHashes(ptx.UnsignedTx, fetcher)

			err = txsigner.SignTapscriptInput(ptx, 0, priv, sigHashes)
			require.Error(t, err)
		})

		t.Run("sighash types", func(t *testing.T) {
			priv, err := btcec.NewPrivateKey()
			require.NoError(t, err)

			sign := func(t *testing.T, hashType txscript.SigHashType) (*psbt.Packet, error) {
				t.Helper()
				ptx := forfeitLikePsbt(t, priv, chainhash.Hash{0x05})
				ptx.Inputs[0].SighashType = hashType
				fetcher, err := txutils.GetPrevOutputFetcher(ptx)
				require.NoError(t, err)
				sigHashes := txscript.NewTxSigHashes(ptx.UnsignedTx, fetcher)
				return ptx, txsigner.SignTapscriptInput(ptx, 0, priv, sigHashes)
			}

			for _, hashType := range []txscript.SigHashType{
				txscript.SigHashDefault, txscript.SigHashAll,
			} {
				ptx, err := sign(t, hashType)
				require.NoError(t, err)
				require.Len(t, ptx.Inputs[0].TaprootScriptSpendSig, 1)
				require.Equal(t, hashType, ptx.Inputs[0].TaprootScriptSpendSig[0].SigHash)
			}

			for _, hashType := range []txscript.SigHashType{
				txscript.SigHashNone,
				txscript.SigHashSingle,
				txscript.SigHashAll | txscript.SigHashAnyOneCanPay,
			} {
				ptx, err := sign(t, hashType)
				require.ErrorContains(t, err, "unsupported sighash type")
				require.Empty(t, ptx.Inputs[0].TaprootScriptSpendSig)
			}
		})
	})

	t.Run("ExtractFinalizedTx", func(t *testing.T) {
		t.Run("finalizes the tapscript input as a vtxo script", func(t *testing.T) {
			priv, err := btcec.NewPrivateKey()
			require.NoError(t, err)

			ptx := forfeitLikePsbt(t, priv, chainhash.Hash{0x03})

			fetcher, err := txutils.GetPrevOutputFetcher(ptx)
			require.NoError(t, err)
			sigHashes := txscript.NewTxSigHashes(ptx.UnsignedTx, fetcher)
			require.NoError(t, txsigner.SignTapscriptInput(ptx, 0, priv, sigHashes))

			txHex, err := txsigner.ExtractFinalizedTx(ptx)
			require.NoError(t, err)
			require.NotEmpty(t, txHex)
			require.NotEmpty(t, ptx.Inputs[0].FinalScriptWitness)
		})

		t.Run("rejects an input without a witness utxo", func(t *testing.T) {
			tx := wire.NewMsgTx(2)
			tx.AddTxIn(&wire.TxIn{
				PreviousOutPoint: wire.OutPoint{Hash: chainhash.Hash{0x04}, Index: 0},
			})
			ptx, err := psbt.NewFromUnsignedTx(tx)
			require.NoError(t, err)

			_, err = txsigner.ExtractFinalizedTx(ptx)
			require.Error(t, err)
		})
	})
}

func taprootPkScript(t *testing.T, key *btcec.PublicKey) []byte {
	t.Helper()
	pkScript, err := txscript.NewScriptBuilder().
		AddOp(txscript.OP_1).AddData(schnorr.SerializePubKey(key)).Script()
	require.NoError(t, err)
	return pkScript
}

func forfeitLikePsbt(t *testing.T, priv *btcec.PrivateKey, hash chainhash.Hash) *psbt.Packet {
	t.Helper()

	closure := arkscript.MultisigClosure{PubKeys: []*btcec.PublicKey{priv.PubKey()}}
	leafScript, err := closure.Script()
	require.NoError(t, err)

	pkScript := taprootPkScript(t, priv.PubKey())

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Hash: hash, Index: 0}})
	tx.AddTxOut(&wire.TxOut{Value: 99_000, PkScript: pkScript})

	ptx, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)
	ptx.Inputs[0].WitnessUtxo = &wire.TxOut{Value: 100_000, PkScript: pkScript}
	ptx.Inputs[0].SighashType = txscript.SigHashDefault
	ptx.Inputs[0].TaprootLeafScript = []*psbt.TaprootTapLeafScript{{
		Script:       leafScript,
		LeafVersion:  txscript.BaseLeafVersion,
		ControlBlock: []byte{byte(txscript.BaseLeafVersion)},
	}}
	return ptx
}
