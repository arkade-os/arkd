package wallet

import (
	"bytes"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

func TestIsTaprootKeySpend(t *testing.T) {
	sig := newSchnorrSig(t)

	t.Run("valid", func(t *testing.T) {
		fixtures := []struct {
			name    string
			witness wire.TxWitness
		}{
			{
				name:    "default sighash",
				witness: wire.TxWitness{sig},
			},
			{
				name:    "explicit sighash",
				witness: wire.TxWitness{append(bytes.Clone(sig), byte(txscript.SigHashAll))},
			},
		}
		for _, f := range fixtures {
			t.Run(f.name, func(t *testing.T) {
				require.True(t, isTaprootKeySpend(&wire.TxIn{Witness: f.witness}))
			})
		}
	})

	t.Run("invalid", func(t *testing.T) {
		fixtures := []struct {
			name    string
			witness wire.TxWitness
		}{
			{
				name:    "empty witness",
				witness: nil,
			},
			{
				name:    "segwit v0 key spend",
				witness: wire.TxWitness{sig, make([]byte, 33)},
			},
			{
				name:    "taproot script spend",
				witness: wire.TxWitness{sig, {txscript.OP_TRUE}, make([]byte, 33)},
			},
			{
				name:    "wrong signature length",
				witness: wire.TxWitness{sig[:63]},
			},
			{
				name:    "zero sighash byte",
				witness: wire.TxWitness{append(bytes.Clone(sig), 0x00)},
			},
			{
				name:    "unparsable signature",
				witness: wire.TxWitness{bytes.Repeat([]byte{0xff}, schnorr.SignatureSize)},
			},
		}
		for _, f := range fixtures {
			t.Run(f.name, func(t *testing.T) {
				require.False(t, isTaprootKeySpend(&wire.TxIn{Witness: f.witness}))
			})
		}
	})
}

func newSchnorrSig(t *testing.T) []byte {
	t.Helper()

	prvkey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	sig, err := schnorr.Sign(prvkey, make([]byte, 32))
	require.NoError(t, err)

	return sig.Serialize()
}
