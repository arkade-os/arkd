package application

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/arkade-os/arkd/internal/core/domain"
	"github.com/arkade-os/arkd/internal/core/ports"
	"github.com/arkade-os/arkd/pkg/ark-lib/txutils"
	"github.com/arkade-os/arkd/pkg/errors"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/wire/v2"
)

type tweakedLeaves struct {
	signerPubkeys []*btcec.PublicKey
	keys          []*btcec.PublicKey
	leaves        map[wire.OutPoint]tweakedLeaf
	intents       []ports.IntentProof
}

type tweakedLeaf struct {
	leaf *psbt.TaprootTapLeafScript
	keys []*btcec.PublicKey
}

func (s *service) tweakedLeaves(
	ctx context.Context, round *domain.Round,
) (*tweakedLeaves, errors.Error) {
	settings, err := s.cache.Settings().Get(ctx)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf("failed to get settings: %w", err))
	}
	index := &tweakedLeaves{
		signerPubkeys: allSignerPubkeys(settings),
		leaves:        make(map[wire.OutPoint]tweakedLeaf),
	}
	for _, registered := range round.Intents {
		proof, err := psbt.NewFromRawBytes(strings.NewReader(registered.Proof), true)
		if err != nil {
			return nil, errors.INTERNAL_ERROR.New("something went wrong").
				WithInternalCause(fmt.Errorf(
					"failed to parse proof of intent %s: %w", registered.Id, err,
				))
		}
		// verified at registration: an error means no packet
		packet, _ := arkade.FindEmulatorPacket(proof.UnsignedTx)
		if len(packet) == 0 {
			continue
		}
		index.intents = append(index.intents, ports.IntentProof{
			Proof: registered.Proof, Message: registered.Message,
		})
		for _, entry := range packet {
			// input 0 is the message input
			input := proof.Inputs[entry.Vin]
			if entry.Vin == 0 || len(input.TaprootLeafScript) == 0 {
				continue
			}
			keys := tweakedPubkeys(
				index.signerPubkeys, [][]byte{arkade.ArkadeScriptHash(entry.Script)},
			)
			index.keys = append(index.keys, keys...)
			index.leaves[proof.UnsignedTx.TxIn[entry.Vin].PreviousOutPoint] = tweakedLeaf{
				leaf: input.TaprootLeafScript[0], keys: keys,
			}
		}
	}
	return index, nil
}

func (a *tweakedLeaves) check(outpoint wire.OutPoint, input psbt.PInput) (bool, error) {
	if len(input.TaprootLeafScript) == 0 {
		return false, nil
	}
	submitted := input.TaprootLeafScript[0]
	entry, ok := a.leaves[outpoint]
	if ok && (submitted.LeafVersion != entry.leaf.LeafVersion ||
		!bytes.Equal(submitted.Script, entry.leaf.Script) ||
		!bytes.Equal(submitted.ControlBlock, entry.leaf.ControlBlock)) {
		return false, fmt.Errorf(
			"input %s spends through a leaf other than its intent proof's", outpoint,
		)
	}
	for _, key := range a.keys {
		if !containsPubkey(entry.keys, key) &&
			bytes.Contains(submitted.Script, schnorr.SerializePubKey(key)) {
			return false, fmt.Errorf(
				"input %s names a signer key tweaked for another input", outpoint,
			)
		}
	}
	if !ok {
		return false, nil
	}
	return arkadeOnlyLeaf(submitted.Script, a.signerPubkeys, entry.keys), nil
}

// tweakedBoardingInputs adds the boarding inputs spent through an arkade-only
// leaf: the signer alone signs them.
func tweakedBoardingInputs(
	leaves *tweakedLeaves, ptx *psbt.Packet, signed map[uint32]ports.SignedBoardingInput,
) error {
	for i, in := range ptx.UnsignedTx.TxIn {
		arkadeOnly, err := leaves.check(in.PreviousOutPoint, ptx.Inputs[i])
		if err != nil {
			return err
		}
		if _, ok := signed[uint32(i)]; ok || !arkadeOnly {
			continue
		}
		witness, err := txutils.GetArkPsbtConditionWitness(ptx, i)
		if err != nil {
			return err
		}
		signed[uint32(i)] = ports.SignedBoardingInput{
			LeafScript:       ptx.Inputs[i].TaprootLeafScript[0],
			ConditionWitness: witness,
		}
	}
	return nil
}

func arkadeScriptHashes(tx *wire.MsgTx) ([][]byte, error) {
	packet, err := arkade.FindEmulatorPacket(tx)
	if err != nil {
		return nil, err
	}
	hashes := make([][]byte, 0, len(packet))
	for _, entry := range packet {
		hashes = append(hashes, arkade.ArkadeScriptHash(entry.Script))
	}
	return hashes, nil
}

func tweakHashes(ptx *psbt.Packet) ([][][]byte, error) {
	packet, err := arkade.FindEmulatorPacket(ptx.UnsignedTx)
	if err != nil {
		return nil, fmt.Errorf("invalid emulator packet: %w", err)
	}
	hashes := make([][][]byte, len(ptx.Inputs))
	for _, entry := range packet {
		if int(entry.Vin) < len(hashes) {
			hashes[entry.Vin] = [][]byte{arkade.ArkadeScriptHash(entry.Script)}
		}
	}
	for i := range ptx.Inputs {
		fields, err := txutils.GetArkPsbtFields(ptx, i, txutils.ArkadeTweakField)
		if err != nil {
			return nil, fmt.Errorf("invalid arkade tweaks on input %d: %w", i, err)
		}
		hashes[i] = slices.Concat(append([][][]byte{hashes[i]}, fields...)...)
	}
	return hashes, nil
}

func arkadeKeysByInput(
	ptx *psbt.Packet, signerPubkeys []*btcec.PublicKey, firstInput int,
) (map[int][]*btcec.PublicKey, error) {
	packet, err := arkade.FindEmulatorPacket(ptx.UnsignedTx)
	if err != nil {
		return nil, fmt.Errorf("invalid emulator packet: %w", err)
	}
	keys := make(map[int][]*btcec.PublicKey, len(packet))
	for _, entry := range packet {
		keys[int(entry.Vin)] = tweakedPubkeys(
			signerPubkeys, [][]byte{arkade.ArkadeScriptHash(entry.Script)},
		)
	}
	for i, input := range ptx.Inputs {
		if i < firstInput || len(input.TaprootLeafScript) == 0 {
			continue
		}
		leafScript := input.TaprootLeafScript[0].Script
		for vin, otherKeys := range keys {
			if vin == i {
				continue
			}
			for _, key := range otherKeys {
				if !containsPubkey(keys[i], key) &&
					bytes.Contains(leafScript, schnorr.SerializePubKey(key)) {
					return nil, fmt.Errorf(
						"input %d names a signer key tweaked for input %d", i, vin,
					)
				}
			}
		}
	}
	return keys, nil
}

func tweakedPubkeys(signerPubkeys []*btcec.PublicKey, hashes [][]byte) []*btcec.PublicKey {
	pubkeys := make([]*btcec.PublicKey, 0, len(hashes)*len(signerPubkeys))
	for _, signerPubkey := range signerPubkeys {
		for _, hash := range hashes {
			pubkeys = append(pubkeys, arkade.ComputeArkadeScriptPublicKey(signerPubkey, hash))
		}
	}
	return pubkeys
}

func arkadePubkeys(
	tx *wire.MsgTx, signerPubkeys []*btcec.PublicKey,
) ([]*btcec.PublicKey, error) {
	hashes, err := arkadeScriptHashes(tx)
	if err != nil {
		return nil, err
	}
	return tweakedPubkeys(signerPubkeys, hashes), nil
}

func arkadeOnlyLeaf(leafScript []byte, signerPubkeys, arkadeKeys []*btcec.PublicKey) bool {
	tweaked := false
	leafKeys, _ := domain.ForfeitLeafPubkeys(leafScript)
	for _, key := range leafKeys {
		switch {
		case containsPubkey(arkadeKeys, key):
			tweaked = true
		case !containsPubkey(signerPubkeys, key):
			return false
		}
	}
	return tweaked
}

func containsPubkey(keys []*btcec.PublicKey, key *btcec.PublicKey) bool {
	xonly := schnorr.SerializePubKey(key)
	return slices.ContainsFunc(keys, func(k *btcec.PublicKey) bool {
		return bytes.Equal(schnorr.SerializePubKey(k), xonly)
	})
}
