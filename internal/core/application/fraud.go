package application

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/arkade-os/arkd/internal/core/domain"
	"github.com/arkade-os/arkd/internal/core/ports"
	arklib "github.com/arkade-os/arkd/pkg/ark-lib"
	"github.com/arkade-os/arkd/pkg/ark-lib/tree"
	"github.com/arkade-os/arkd/pkg/ark-lib/txsigner"
	"github.com/arkade-os/arkd/pkg/ark-lib/txutils"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/lntypes"
	"github.com/lightningnetwork/lnd/lnwallet/chainfee"
	log "github.com/sirupsen/logrus"
)

// keyedMutex serializes work per key instead of process-wide.
type keyedMutex struct {
	mtx   sync.Mutex
	locks map[string]*keyedLock
}

// keyedLock is one key's mutex plus the number of goroutines holding or waiting
// for it. Entries are dropped once that count reaches zero.
type keyedLock struct {
	mtx     sync.Mutex
	waiters int
}

func newKeyedMutex() *keyedMutex {
	return &keyedMutex{locks: make(map[string]*keyedLock)}
}

// lock blocks until key is free and returns the func releasing it.
func (k *keyedMutex) lock(key string) func() {
	k.mtx.Lock()
	lock, ok := k.locks[key]
	if !ok {
		lock = &keyedLock{}
		k.locks[key] = lock
	}
	lock.waiters++
	k.mtx.Unlock()

	lock.mtx.Lock()

	return func() {
		lock.mtx.Unlock()

		k.mtx.Lock()
		lock.waiters--
		if lock.waiters <= 0 {
			delete(k.locks, key)
		}
		k.mtx.Unlock()
	}
}

// reactToFraud handles the case where a user spent or renewed a vtxo in the past and now tries to
// redeem it onchain. This function is called by the app service when it detects such fraud.
//
// If the vtxo wasn't settled, we broadcast the checkpoint tx signed by both parties when the vtxo
// was spent offchain. Otherwise, the forfeit tx created and signed during the batch execution is
// broadcasted.
func (s *service) reactToFraud(ctx context.Context, vtxo domain.Vtxo, locks *keyedMutex) error {
	if _, err := waitForConfirmation(ctx, vtxo.Txid, s.wallet); err != nil {
		return fmt.Errorf("failed to wait for confirmation of vtxo %s: %s", vtxo.Outpoint, err)
	}

	// If the vtxo wasn't settled we must broadcast a checkpoint tx.
	if !vtxo.IsSettled() {
		// lock by outpoint to defend against duplicate notification
		unlock := locks.lock(vtxo.Outpoint.String())
		defer unlock()

		ptx, err := s.broadcastCheckpointTx(ctx, vtxo)
		if err != nil {
			return fmt.Errorf("failed to broadcast checkpoint tx: %s", err)
		}

		go func(ctx context.Context) {
			blockTimestamp, err := waitForConfirmation(
				ctx,
				ptx.UnsignedTx.TxID(),
				s.wallet,
			)
			if err != nil {
				log.WithError(err).Warnf(
					"failed to wait for confirmation of checkpoint tx %s, using current block "+
						"time to schedule sweep instead", ptx.UnsignedTx.TxID(),
				)
				blockTimestamp, err = s.wallet.GetCurrentBlockTime(ctx)
				if err != nil {
					log.WithError(err).Errorf("failed to get current block time: %s", err)
					return
				}
			} else {
				// Track the unrolled vtxo as spent and confirmed.
				if err := s.repoManager.CosignedUtxos().UpdateUtxos(ctx, []domain.Utxo{{
					Outpoint: vtxo.Outpoint,
					Spend: domain.UtxoSpend{
						Txid:              vtxo.SpentBy,
						ConfirmedAtTime:   blockTimestamp.Time,
						ConfirmedAtHeight: uint64(blockTimestamp.Height),
					},
				}}); err != nil {
					log.WithError(err).Warnf(
						"failed to confirm spend of unrolled vtxo %s by checkpoint tx %s",
						vtxo.Outpoint, vtxo.SpentBy,
					)
				} else {
					log.Debugf(
						"confirmed spend of unrolled vtxo %s by checkpoint tx %s in block %d",
						vtxo.Outpoint, vtxo.SpentBy, blockTimestamp.Height,
					)
				}
			}
			if err := s.sweeper.scheduleCheckpointSweep(
				vtxo.Outpoint, ptx, blockTimestamp,
			); err != nil {
				log.Errorf("failed to schedule checkpoint sweep: %s", err)
			}
		}(context.WithoutCancel(ctx))
		return nil
	}

	// otherwise, we must broadcast a forfeit transaction

	// lock by settled by to avoid having several routines working on the same connector tree
	// it is necessary to make sure we respect 1C1P TRUC limitation
	unlock := locks.lock(vtxo.SettledBy)
	defer unlock()

	if err := s.broadcastForfeitTx(ctx, vtxo); err != nil {
		return fmt.Errorf("failed to broadcast forfeit tx: %s", err)
	}

	// Watch the confirmation of the forfeit tx to update the utxo record accordingly.
	go func(ctx context.Context) {
		blockTimestamp, err := waitForConfirmation(ctx, vtxo.SpentBy, s.wallet)
		if err != nil {
			log.WithError(err).Warnf(
				"failed to wait for confirmation of forfeit tx %s", vtxo.SpentBy,
			)
			return
		}
		if err := s.repoManager.CosignedUtxos().UpdateUtxos(ctx, []domain.Utxo{{
			Outpoint: vtxo.Outpoint,
			Spend: domain.UtxoSpend{
				Txid:              vtxo.SpentBy,
				ConfirmedAtTime:   blockTimestamp.Time,
				ConfirmedAtHeight: uint64(blockTimestamp.Height),
			},
		}}); err != nil {
			log.WithError(err).Warnf(
				"failed to confirm spend of unrolled vtxo %s by forfeit tx %s",
				vtxo.Outpoint, vtxo.SpentBy,
			)
			return
		}
		log.Debugf(
			"confirmed spend of unrolled vtxo %s by forfeit tx %s in block %d",
			vtxo.Outpoint, vtxo.SpentBy, blockTimestamp.Height,
		)
	}(context.WithoutCancel(ctx))

	return nil
}

// broadcastCheckpointTx broadcasts a checkpoint transaction for a given vtxo spent offchain.
//
// This can happen if a user spent a vtxo offchain, and then started the unrolling process to
// redeem it onchain.
// To react to this attack, the relative offchain tx is fetched from db, then the fully signed
// checkpoint tx is finalized and broadcasted as soon as the vtxo hit the blockchain.
func (s *service) broadcastCheckpointTx(
	ctx context.Context, vtxo domain.Vtxo,
) (*psbt.Packet, error) {
	txs, err := s.repoManager.Rounds().GetTxsWithTxids(ctx, []string{vtxo.SpentBy})
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve checkpoint tx: %s", err)
	}
	if len(txs) <= 0 {
		return nil, fmt.Errorf("checkpoint tx %s not found", vtxo.SpentBy)
	}

	checkpointB64 := txs[0]
	checkpointPtx, err := psbt.NewFromRawBytes(strings.NewReader(checkpointB64), true)
	if err != nil {
		return nil, fmt.Errorf("failed to parse checkpoint tx: %s", err)
	}

	txHex, err := txsigner.ExtractFinalizedTx(checkpointPtx)
	if err != nil {
		return nil, fmt.Errorf("failed to finalize checkpoint tx: %s", err)
	}

	var checkpointTx wire.MsgTx
	if err := checkpointTx.Deserialize(hex.NewDecoder(strings.NewReader(txHex))); err != nil {
		return nil, fmt.Errorf("failed to deserialize checkpoint tx: %s", err)
	}

	child, err := s.bumpAnchorTx(ctx, &checkpointTx)
	if err != nil {
		return nil, fmt.Errorf("failed to bump checkpoint tx: %s", err)
	}

	if _, err := s.wallet.BroadcastTransaction(ctx, txHex, child); err != nil {
		return nil, fmt.Errorf("failed to broadcast checkpoint package: %s", err)
	}

	log.Infof("broadcasted checkpoint tx %s", checkpointTx.TxHash().String())

	return psbt.NewFromRawBytes(strings.NewReader(checkpointB64), true)
}

// broadcastForfeitTx broadcasts a forfeit transaction for a given vtxo.
//
// Given a vtxo, it finds the commitment tx it was settled in, and then finds the corresponding
// forfeit transaction. It then broadcasts the connector branch leading up to the forfeit tx, then
// it is signed, finalized and broadcasted.
func (s *service) broadcastForfeitTx(ctx context.Context, vtxo domain.Vtxo) error {
	round, err := s.repoManager.Rounds().GetRoundWithCommitmentTxid(ctx, vtxo.SettledBy)
	if err != nil {
		return fmt.Errorf("failed to retrieve round: %s", err)
	}

	if len(round.Connectors) <= 0 {
		return fmt.Errorf(
			"no connectors found for round %s, cannot broadcast forfeit tx",
			round.CommitmentTxid,
		)
	}

	forfeitTx, connectorOutpoint, err := findForfeitTx(round.ForfeitTxs, vtxo.Outpoint)
	if err != nil {
		return fmt.Errorf("failed to find forfeit tx: %s", err)
	}

	if len(forfeitTx.UnsignedTx.TxIn) <= 0 {
		return fmt.Errorf("invalid forfeit tx: %s", forfeitTx.UnsignedTx.TxID())
	}

	connectors, err := tree.NewTxTree(round.Connectors)
	if err != nil {
		return fmt.Errorf("failed to create connector tree: %s", err)
	}

	if err := s.broadcastConnectorBranch(ctx, connectors, connectorOutpoint); err != nil {
		return fmt.Errorf("failed to broadcast connector branch: %s", err)
	}

	if err := s.wallet.LockConnectorUtxos(ctx, []domain.Outpoint{connectorOutpoint}); err != nil {
		return fmt.Errorf("failed to lock connector utxos: %s", err)
	}

	forfeitTxB64, err := forfeitTx.B64Encode()
	if err != nil {
		return fmt.Errorf("failed to encode forfeit tx: %s", err)
	}

	var intent *ports.IntentProof
	for _, registered := range round.Intents {
		if slices.ContainsFunc(registered.Inputs, func(input domain.Vtxo) bool {
			return input.Outpoint == vtxo.Outpoint
		}) {
			intent = &ports.IntentProof{Proof: registered.Proof, Message: registered.Message}
			break
		}
	}

	// support old forfeits that are not signed by the operator
	signedForfeitTx := forfeitTxB64
	if !domain.ForfeitTxReadyToBroadcast(forfeitTx) {
		signedForfeitTx, err = s.signForfeit(ctx, forfeitTxB64, intent)
		if err != nil {
			return fmt.Errorf("failed to sign forfeit tx: %s", err)
		}
	}

	// the wallet also signs the vtxo input with its forfeit key, the finalizer ignores it
	forfeitTxHex, err := s.wallet.SignTransaction(ctx, signedForfeitTx, true)
	if err != nil {
		return fmt.Errorf("failed to sign forfeit connector input: %s", err)
	}

	var forfeit wire.MsgTx
	if err := forfeit.Deserialize(hex.NewDecoder(strings.NewReader(forfeitTxHex))); err != nil {
		return fmt.Errorf("failed to deserialize forfeit tx: %s", err)
	}

	childForfeit, err := s.bumpAnchorTx(ctx, &forfeit)
	if err != nil {
		return fmt.Errorf("failed to bump forfeit tx: %s", err)
	}

	if _, err = s.wallet.BroadcastTransaction(ctx, forfeitTxHex, childForfeit); err != nil {
		if !strings.Contains(err.Error(), "transaction failed") {
			return fmt.Errorf("failed to broadcast forfeit tx: %w", err)
		}
		log.WithError(err).
			Warnf("forfeit tx %s rejected, rebuilding and retrying", forfeit.TxHash())

		rebuilt, err := s.rebuildForfeitTx(ctx, vtxo, round.Connectors, forfeitTxB64, intent)
		if err != nil {
			return fmt.Errorf("failed to rebuild forfeit tx: %w", err)
		}
		signed, err := s.signForfeit(ctx, rebuilt, intent)
		if err != nil {
			return fmt.Errorf("failed to sign rebuilt forfeit tx: %w", err)
		}
		forfeitTxHex, err = s.wallet.SignTransaction(ctx, signed, true)
		if err != nil {
			return fmt.Errorf("failed to sign rebuilt forfeit connector input: %w", err)
		}
		// The rebuild preserves the txid, so the child still spends the same anchor.
		if _, err := s.wallet.BroadcastTransaction(ctx, forfeitTxHex, childForfeit); err != nil {
			return fmt.Errorf("failed to broadcast rebuilt forfeit tx: %w", err)
		}
	}

	log.Infof("broadcasted forfeit tx %s", forfeit.TxHash().String())
	return nil
}

func (s *service) signForfeit(
	ctx context.Context, forfeitTx string, intent *ports.IntentProof,
) (string, error) {
	batch := ports.BatchFinalization{ForfeitTxs: []string{forfeitTx}}
	if intent != nil {
		batch.Intents = []ports.IntentProof{*intent}
	}
	signed, err := s.signer.SignBatchFinalization(ctx, batch)
	if err != nil {
		return "", err
	}
	if len(signed.ForfeitTxs) != 1 {
		return "", fmt.Errorf("signer returned %d forfeit txs, expected 1", len(signed.ForfeitTxs))
	}
	return signed.ForfeitTxs[0], nil
}

// rebuildForfeitTx keeps the VTXO spending proof and other parties' signatures,
// discarding operator signatures and metadata before asking the signer to retry.
func (s *service) rebuildForfeitTx(
	ctx context.Context, vtxo domain.Vtxo, connectors tree.FlatTxTree, forfeitTx string,
	intent *ports.IntentProof,
) (string, error) {
	verified, err := s.builder.VerifyAndRebuildForfeitTxs(
		[]domain.Vtxo{vtxo},
		connectors,
		[]string{forfeitTx},
	)
	if err != nil {
		return "", err
	}
	forfeit, ok := verified[vtxo.Outpoint]
	if !ok {
		return "", fmt.Errorf("rebuilt forfeit tx not found for vtxo %s", vtxo.Outpoint)
	}
	rebuilt, err := psbt.NewFromRawBytes(strings.NewReader(forfeit.Tx), true)
	if err != nil {
		return "", err
	}
	operatorKeys, err := s.operatorXOnlyKeys(ctx)
	if err != nil {
		return "", err
	}
	var scriptHashes [][]byte
	if intent != nil {
		proof, err := psbt.NewFromRawBytes(strings.NewReader(intent.Proof), true)
		if err != nil {
			return "", fmt.Errorf("failed to parse intent proof: %w", err)
		}
		scriptHashes, err = arkadeScriptHashes(proof.UnsignedTx)
		if err != nil {
			return "", err
		}
	}
	// The intent's scripts identify our tweaked keys; the forfeit only carries their signatures.
	pubkeys := make([]*btcec.PublicKey, 0, len(operatorKeys))
	for _, key := range operatorKeys {
		pubkey, err := schnorr.ParsePubKey(key)
		if err != nil {
			return "", err
		}
		pubkeys = append(pubkeys, pubkey)
	}
	for _, tweaked := range tweakedPubkeys(pubkeys, scriptHashes) {
		operatorKeys = append(operatorKeys, schnorr.SerializePubKey(tweaked))
	}
	for i := range rebuilt.Inputs {
		rebuilt.Inputs[i].TaprootScriptSpendSig = slices.DeleteFunc(
			rebuilt.Inputs[i].TaprootScriptSpendSig, func(sig *psbt.TaprootScriptSpendSig) bool {
				return slices.ContainsFunc(operatorKeys, func(key []byte) bool {
					return bytes.Equal(sig.XOnlyPubKey, key)
				})
			},
		)
	}
	return rebuilt.B64Encode()
}

// broadcastConnectorBranch broadcasts the connector branch of txs until the target connector
// outpoint hits the blockchain.
// It takes a connector tree and a connector outpoint and returns an error if the branch can't be
// broadcasted.
// If the connector outpoint is not part of the connector tree, it will return an error.
// If any of the txs in the branch are offchain, it will sign and broadcast them.
// If any of the txs in the branch are not confirmed, it will wait for them to be confirmed before returning.
func (s *service) broadcastConnectorBranch(
	ctx context.Context, connectorTree *tree.TxTree, connectorOutpoint domain.Outpoint,
) error {
	// compute, sign and broadcast the branch txs until the connector outpoint is created
	branch, err := connectorTree.SubTree([]string{connectorOutpoint.Txid})
	if err != nil {
		return fmt.Errorf("failed to get branch of connector: %s", err)
	}

	// If branch is nil, it means there's no path from root to the connector outpoint
	// This could happen if the connector outpoint is not part of the connector tree
	if branch == nil {
		return fmt.Errorf(
			"no path found to connector outpoint %s in connector tree", connectorOutpoint.Txid,
		)
	}

	return branch.Apply(func(g *tree.TxTree) (bool, error) {
		txid := g.Root.UnsignedTx.TxID()
		_, err := s.wallet.GetTransaction(ctx, txid)
		// if err, it means the tx is offchain, must be broadcasted
		if err != nil {
			b64, err := g.Root.B64Encode()
			if err != nil {
				return false, fmt.Errorf("failed to encode tx: %s", err)
			}

			parent, err := s.wallet.SignTransaction(ctx, b64, true)
			if err != nil {
				return false, fmt.Errorf("failed to sign tx: %s", err)
			}

			var parentTx wire.MsgTx
			if err := parentTx.Deserialize(hex.NewDecoder(strings.NewReader(parent))); err != nil {
				return false, fmt.Errorf("failed to deserialize tx: %s", err)
			}

			child, err := s.bumpAnchorTx(ctx, &parentTx)
			if err != nil {
				return false, fmt.Errorf("failed to bump anchor tx: %s", err)
			}

			_, err = s.wallet.BroadcastTransaction(ctx, parent, child)
			if err != nil {
				return false, fmt.Errorf("failed to broadcast transaction: %s", err)
			}
			log.Debugf("broadcasted connector branch tx %s", txid)

			_, err = waitForConfirmation(ctx, txid, s.wallet)
			if err != nil {
				log.WithError(err).Errorf(
					"failed to wait for confirmation of connector branch tx %s",
					txid,
				)
			}
			return true, nil
		}

		return true, nil
	})
}

// bumpAnchorTx builds and signs a transaction bumping the fees for a given tx with P2A output.
// Makes use of the onchain P2TR account to select UTXOs to pay fees for parent.
func (s *service) bumpAnchorTx(
	ctx context.Context, parent *wire.MsgTx,
) (string, error) {
	anchor, err := txutils.FindAnchorOutpoint(parent)
	if err != nil {
		return "", err
	}

	feeRate, err := s.wallet.FeeRate(ctx)
	if err != nil {
		return "", err
	}

	dust, err := s.wallet.GetDustAmount(ctx)
	if err != nil {
		dust = 330 // failsafe get dust amount
	}

	parentVSize := computeVSize(parent)

	packageFee := func(numCoins int) uint64 {
		weightEstimator := input.TxWeightEstimator{}

		// TODO: weightEstimator doesn't support P2A size, using P2WSH will lead to small over-estimate
		weightEstimator.AddNestedP2WSHInput(lntypes.VByte(3).ToWU())

		for range numCoins {
			weightEstimator.AddTaprootKeySpendInput(txscript.SigHashDefault)
		}
		weightEstimator.AddP2TROutput()

		fees := chainfee.SatPerKVByte(feeRate).FeeForVSize(
			weightEstimator.Weight().ToVB() + parentVSize,
		)
		return uint64(fees.ToUnit(btcutil.AmountSatoshi))
	}

	s.feeBumpMtx.Lock()
	defer s.feeBumpMtx.Unlock()

	// add dust on top of the fees to enforce a change output
	// we MUST enforce the change : it's the only output of the child tx
	selectedCoins, _, err := s.wallet.SelectUtxos(ctx, "", packageFee(1)+dust, true)
	if err != nil {
		return "", err
	}

	totalIn := uint64(0)
	for _, utxo := range selectedCoins {
		totalIn += utxo.Value
	}

	fees := packageFee(len(selectedCoins))
	if totalIn < fees+dust {
		return "", fmt.Errorf(
			"insufficient funds to bump anchor tx: selected %d sats, need %d", totalIn, fees+dust,
		)
	}
	changeAmount := totalIn - fees

	addresses, err := s.wallet.DeriveAddresses(ctx, 1)
	if err != nil {
		return "", err
	}
	if len(addresses) <= 0 {
		return "", fmt.Errorf("wallet was unable to generate new address to bump anchor tx")
	}

	addr, err := arklib.DecodeBitcoinAddress(addresses[0], nil)
	if err != nil {
		return "", err
	}

	pkScript, err := txscript.PayToAddrScript(addr)
	if err != nil {
		return "", err
	}

	inputs := []*wire.OutPoint{anchor}
	sequences := []uint32{
		wire.MaxTxInSequenceNum,
	}

	for _, utxo := range selectedCoins {
		txid, err := chainhash.NewHashFromStr(utxo.Txid)
		if err != nil {
			return "", err
		}
		inputs = append(inputs, &wire.OutPoint{
			Hash:  *txid,
			Index: utxo.Index,
		})
		sequences = append(sequences, wire.MaxTxInSequenceNum)
	}

	outputs := []*wire.TxOut{
		{
			Value:    int64(changeAmount),
			PkScript: pkScript,
		},
	}
	ptx, err := psbt.New(inputs, outputs, 3, 0, sequences)
	if err != nil {
		return "", err
	}

	ptx.Inputs[0].WitnessUtxo = parent.TxOut[anchor.Index]

	b64, err := ptx.B64Encode()
	if err != nil {
		return "", err
	}

	tx, err := s.wallet.SignTransaction(ctx, b64, false)
	if err != nil {
		return "", err
	}

	signedPtx, err := psbt.NewFromRawBytes(strings.NewReader(tx), true)
	if err != nil {
		return "", err
	}

	for inIndex := range signedPtx.Inputs[1:] {
		if _, err := psbt.MaybeFinalize(signedPtx, inIndex+1); err != nil {
			return "", err
		}
	}

	childTx, err := txutils.ExtractWithAnchors(signedPtx)
	if err != nil {
		return "", err
	}

	var serializedTx bytes.Buffer
	if err := childTx.Serialize(&serializedTx); err != nil {
		return "", err
	}

	return hex.EncodeToString(serializedTx.Bytes()), nil
}

// findForfeitTx finds the correct forfeit tx and connector outpoint for the given vtxo from the
// list of forfeit txs.
//
// It works by iterating over all the inputs of all the forfeit txs and checking if the input
// matches the given vtxo outpoint. If successful, it returns the forfeit tx and the connector
// outpoint. If it can't find the forfeit tx, it returns an error.
//
// If the input spending the vtxo is at index 0, the connector outpoint is at index 1
// and vice versa.
func findForfeitTx(
	forfeits []domain.ForfeitTx, vtxo domain.Outpoint,
) (*psbt.Packet, domain.Outpoint, error) {
	for _, forfeit := range forfeits {
		forfeitTx, err := psbt.NewFromRawBytes(strings.NewReader(forfeit.Tx), true)
		if err != nil {
			return nil, domain.Outpoint{}, err
		}

		for i, input := range forfeitTx.UnsignedTx.TxIn {
			if input.PreviousOutPoint.Hash.String() == vtxo.Txid &&
				input.PreviousOutPoint.Index == vtxo.VOut {
				connectorInputIndex := uint32(0)
				if i == 0 {
					connectorInputIndex = 1
				}

				connectorOutpoint := forfeitTx.UnsignedTx.TxIn[connectorInputIndex].PreviousOutPoint

				return forfeitTx, domain.Outpoint{
					Txid: connectorOutpoint.Hash.String(),
					VOut: connectorOutpoint.Index,
				}, nil
			}
		}
	}

	return nil, domain.Outpoint{}, fmt.Errorf("forfeit tx not found")
}

// computeVSize calculates the virtual size (vsize) of a Bitcoin transaction
// in virtual bytes (vbytes). It takes into account both the stripped size
// (base size without witness data) and the total size (including witness data),
// and computes the vsize using the weight unit method.
func computeVSize(tx *wire.MsgTx) lntypes.VByte {
	baseSize := tx.SerializeSizeStripped()
	totalSize := tx.SerializeSize()
	weight := totalSize + baseSize*3
	return lntypes.WeightUnit(uint64(weight)).ToVB()
}
