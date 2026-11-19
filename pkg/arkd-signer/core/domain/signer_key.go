package domain

import (
	"bytes"
	"encoding/hex"
	"time"

	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/arkade-os/emulator/pkg/emulator"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

type SignerKey struct {
	prv        *btcec.PrivateKey
	pub        *btcec.PublicKey
	xonly      []byte
	cutoffDate time.Time
	isCurrent  bool
}

func NewSignerKey(prv *btcec.PrivateKey, cutoffDate int64, isCurrent bool) *SignerKey {
	k := &SignerKey{
		prv:       prv,
		pub:       prv.PubKey(),
		xonly:     schnorr.SerializePubKey(prv.PubKey()),
		isCurrent: isCurrent,
	}
	if cutoffDate > 0 {
		k.cutoffDate = time.Unix(cutoffDate, 0)
	}
	return k
}

// SigningKey returns the key: the cutoff is informational, arkd enforces it.
func (s *SignerKey) SigningKey() *btcec.PrivateKey { return s.prv }

func (s *SignerKey) SigningKeyFor(req emulator.SignRequest) *btcec.PrivateKey {
	tweaked := schnorr.SerializePubKey(arkade.ComputeArkadeScriptPublicKey(s.pub, req.ScriptHash))
	for _, pub := range req.ClosurePubKeys {
		if bytes.Equal(schnorr.SerializePubKey(pub), tweaked) {
			return arkade.ComputeArkadeScriptPrivateKey(s.prv, req.ScriptHash)
		}
	}
	return nil
}

func (s *SignerKey) PubKey() string {
	return hex.EncodeToString(s.pub.SerializeCompressed())
}

func (s *SignerKey) IsCurrent() bool { return s.isCurrent }

func (s *SignerKey) CutoffDate() int64 {
	if s.cutoffDate.IsZero() {
		return 0
	}
	return s.cutoffDate.Unix()
}

func (s *SignerKey) Equals(otherKey *btcec.PublicKey) bool {
	return bytes.Equal(s.xonly, schnorr.SerializePubKey(otherKey))
}

func (s *SignerKey) Zero() { s.prv.Zero() }
