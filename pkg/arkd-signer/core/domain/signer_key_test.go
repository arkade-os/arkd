package domain

import (
	"testing"
	"time"

	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/arkade-os/emulator/pkg/emulator"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/stretchr/testify/require"
)

// the cutoff is reported to arkd, which enforces it: the signer keeps signing past it
func TestSignerKeyCutoff(t *testing.T) {
	prv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	pastTime := time.Now().Add(-time.Hour).Unix()

	key := NewSignerKey(prv, pastTime, false)
	require.Equal(t, pastTime, key.CutoffDate())
	require.NotNil(t, key.SigningKey())
	require.Equal(t, int64(0), NewSignerKey(prv, 0, true).CutoffDate())
}

func TestSignerKeyEquals(t *testing.T) {
	prv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	key := NewSignerKey(prv, 0, true)

	require.True(t, key.Equals(prv.PubKey()))
}

func TestSignerKeySigningKeyFor(t *testing.T) {
	prv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	other, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	scriptHash := arkade.ArkadeScriptHash([]byte{0x51})
	tweakedPub := arkade.ComputeArkadeScriptPublicKey(prv.PubKey(), scriptHash)

	req := emulator.SignRequest{
		ScriptHash:     scriptHash,
		ClosurePubKeys: []*btcec.PublicKey{other.PubKey(), tweakedPub},
	}
	signingKey := NewSignerKey(prv, 0, true).SigningKeyFor(req)
	require.NotNil(t, signingKey)
	require.Equal(t, schnorr.SerializePubKey(tweakedPub), schnorr.SerializePubKey(signingKey.PubKey()))

	require.Nil(t, NewSignerKey(prv, 0, true).SigningKeyFor(emulator.SignRequest{
		ScriptHash:     scriptHash,
		ClosurePubKeys: []*btcec.PublicKey{prv.PubKey(), other.PubKey()},
	}))
	require.NotNil(t, NewSignerKey(prv, time.Now().Add(-time.Hour).Unix(), false).SigningKeyFor(req))
}

func TestSignerKeyWipe(t *testing.T) {
	prv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	key := NewSignerKey(prv, 0, true)

	key.Zero()
	require.Equal(t, make([]byte, 32), key.SigningKey().Serialize())
}
