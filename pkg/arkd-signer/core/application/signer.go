package application

import (
	"bytes"

	"github.com/arkade-os/arkd/pkg/ark-lib/script"
	"github.com/arkade-os/arkd/pkg/ark-lib/txsigner"
	"github.com/arkade-os/arkd/pkg/ark-lib/txutils"
	"github.com/arkade-os/arkd/pkg/arkd-signer/core/domain"
	"github.com/arkade-os/emulator/pkg/emulator"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
)

type signer struct {
	keys []*domain.SignerKey
}

type signingKey struct {
	prv     *btcec.PrivateKey
	current bool
}

func (s *signer) signTransaction(
	ptx *psbt.Packet, requests []emulator.SignRequest,
) (signatures, error) {
	var signed signatures
	fetcher, err := txutils.GetPrevOutputFetcher(ptx)
	if err != nil {
		return signed, err
	}
	sigHashes := txscript.NewTxSigHashes(ptx.UnsignedTx, fetcher)

	for i, in := range ptx.Inputs {
		if len(in.TaprootLeafScript) == 0 {
			continue
		}
		if !txscript.IsPayToTaproot(in.WitnessUtxo.PkScript) ||
			bytes.Equal(in.WitnessUtxo.PkScript, txutils.ANCHOR_PKSCRIPT) {
			continue
		}
		keys := s.signerKeysForInput(ptx, i, requests)
		if len(keys) == 0 {
			continue
		}
		for _, key := range keys {
			if err := txsigner.SignTapscriptInput(ptx, i, key.prv, sigHashes); err != nil {
				return signed, err
			}
			signed.add(key)
		}
	}
	return signed, nil
}

func (s *signer) signerKeysForInput(
	ptx *psbt.Packet, inputIndex int, requests []emulator.SignRequest,
) []signingKey {
	keys := make([]signingKey, 0)

	for _, req := range requests {
		if req.Packet.UnsignedTx.TxHash() != ptx.UnsignedTx.TxHash() || req.InputIndex != inputIndex {
			continue
		}
		for _, key := range s.keys {
			if prv := key.SigningKeyFor(req); prv != nil {
				keys = append(keys, signingKey{prv, key.IsCurrent()})
			}
		}
	}

	closure, err := script.DecodeClosure(ptx.Inputs[inputIndex].TaprootLeafScript[0].Script)
	if err != nil {
		return keys
	}
	leafKeys := script.ClosureKeys(closure)
	for _, key := range s.keys {
		for _, leafKey := range leafKeys {
			if key.Equals(leafKey) {
				if prv := key.SigningKey(); prv != nil {
					keys = append(keys, signingKey{prv, key.IsCurrent()})
				}
				break
			}
		}
	}

	return keys
}

type signatures struct {
	current, deprecated int
}

func (s *signatures) add(key signingKey) {
	if key.current {
		s.current++
		return
	}
	s.deprecated++
}

func (s *signatures) merge(other signatures) {
	s.current += other.current
	s.deprecated += other.deprecated
}
