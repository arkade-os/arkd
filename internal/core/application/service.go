package application

import (
	"bytes"
	"context"
	"encoding/hex"
	builtinerrors "errors"
	"fmt"
	"maps"
	"math"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/arkade-os/arkd/internal/core/domain"
	"github.com/arkade-os/arkd/internal/core/domain/batchtrigger"
	"github.com/arkade-os/arkd/internal/core/ports"
	arklib "github.com/arkade-os/arkd/pkg/ark-lib"
	"github.com/arkade-os/arkd/pkg/ark-lib/asset"
	"github.com/arkade-os/arkd/pkg/ark-lib/extension"
	"github.com/arkade-os/arkd/pkg/ark-lib/intent"
	"github.com/arkade-os/arkd/pkg/ark-lib/offchain"
	"github.com/arkade-os/arkd/pkg/ark-lib/script"
	"github.com/arkade-os/arkd/pkg/ark-lib/tree"
	"github.com/arkade-os/arkd/pkg/ark-lib/txsigner"
	"github.com/arkade-os/arkd/pkg/ark-lib/txutils"
	"github.com/arkade-os/arkd/pkg/errors"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/arkade-os/emulator/pkg/emulator"
	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	log "github.com/sirupsen/logrus"
)

type service struct {
	started atomic.Bool
	// Services
	wallet        ports.WalletService
	signer        ports.SignerService
	repoManager   ports.RepoManager
	builder       ports.TxBuilder
	scanner       ports.BlockchainScanner
	cache         ports.LiveStore
	sweeper       *sweeper
	sweeperCancel context.CancelFunc
	alerts        ports.Alerts
	feeManager    ports.FeeManager

	operatorPrvkey *btcec.PrivateKey
	operatorPubkey *btcec.PublicKey

	// channels
	// Never close eventsCh: untracked propagateEvents goroutines can still send after repoManager.Close.
	eventsCh                 chan []domain.Event
	transactionEventsCh      chan TransactionEvent
	forfeitsBoardingSigsChan chan struct{}
	indexerTxEventsCh        chan TransactionEvent

	// batchSessions tells startRound when a finished batch's projection has
	// been written.
	batchSessions *batchSessionManager

	// stop and round-execution go routine handlers
	stop         func()
	ctx          context.Context
	wg           *sync.WaitGroup
	offchainTxMu *sync.Mutex
	// Serializes the registration of intents with boarding inputs and the cosigning of onchain
	// txs, so that a utxo can't be both registered and cosigned. Each path checks the other's
	// store before writing its own, and the lock is what makes that check-then-write atomic.
	cosignMu *sync.Mutex
	// global mtx for the fraud.go coinselection
	feeBumpMtx sync.Mutex
}

func NewService(
	wallet ports.WalletService,
	signer ports.SignerService,
	repoManager ports.RepoManager,
	builder ports.TxBuilder,
	scanner ports.BlockchainScanner,
	scheduler ports.SchedulerService,
	cache ports.LiveStore,
	alerts ports.Alerts,
	feeManager ports.FeeManager,
) (Service, error) {
	ctx := context.Background()

	settings, err := repoManager.Settings().Get(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get settings: %w", err)
	}

	signerPubkey, err := signer.GetPubkey(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch signer pubkey: %w", err)
	}

	deprecatedSignerPubkeys, err := signer.GetDeprecatedPubkeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch deprecated signer pubkeys: %w", err)
	}

	dustAmount, err := wallet.GetDustAmount(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get dust amount: %w", err)
	}
	network, err := wallet.GetNetwork(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get network: %w", err)
	}

	// The dust-resolved min amounts are runtime-derived (they depend on the
	// wallet's dust limit), so they live only in the cache, never in the stored
	// settings row.
	vtxoMinAmount, utxoMinAmount := resolveMinAmounts(
		settings.VtxoMinAmount, settings.UtxoMinAmount, int64(dustAmount),
	)

	if _, err := settings.Update(domain.SettingsUpdate{
		VtxoMinAmount: &vtxoMinAmount,
		UtxoMinAmount: &utxoMinAmount,
	}); err != nil {
		return nil, fmt.Errorf("failed to resolve min amounts: %w", err)
	}

	extendedSettings := ports.Settings{
		Settings:                *settings,
		Network:                 *network,
		DustAmount:              dustAmount,
		SignerPubkey:            signerPubkey,
		DeprecatedSignerPubkeys: deprecatedSignerPubkeys,
	}
	if err := cache.Settings().Upsert(ctx, extendedSettings); err != nil {
		return nil, fmt.Errorf("failed to update settings cache: %w", err)
	}

	operatorSigningKey, err := btcec.NewPrivateKey()
	if err != nil {
		return nil, fmt.Errorf("failed to generate ephemeral key: %w", err)
	}

	ctx, cancel := context.WithCancel(ctx)

	svc := &service{
		wallet:                   wallet,
		signer:                   signer,
		repoManager:              repoManager,
		builder:                  builder,
		cache:                    cache,
		scanner:                  scanner,
		sweeper:                  newSweeper(ctx, wallet, repoManager, builder, scheduler),
		operatorPrvkey:           operatorSigningKey,
		operatorPubkey:           operatorSigningKey.PubKey(),
		forfeitsBoardingSigsChan: make(chan struct{}, 1),
		eventsCh:                 make(chan []domain.Event, 64),
		transactionEventsCh:      make(chan TransactionEvent, 64),
		indexerTxEventsCh:        make(chan TransactionEvent, 64),
		batchSessions:            newBatchSessionManager(),
		stop:                     cancel,
		ctx:                      ctx,
		wg:                       &sync.WaitGroup{},
		offchainTxMu:             &sync.Mutex{},
		cosignMu:                 &sync.Mutex{},
		alerts:                   alerts,
		feeManager:               feeManager,
	}
	svc.sweeper.onSweepCheckpoint = svc.propagateTransactionEvent
	return svc, nil
}

func (s *service) Start() error {
	if !s.started.CompareAndSwap(false, true) {
		return fmt.Errorf("service already started")
	}

	s.markSweptBatches(s.ctx)

	if err := s.repoManager.Reconcile(); err != nil {
		return fmt.Errorf("failed to reconcile repositories: %w", err)
	}

	settings, err := s.cache.Settings().Get(s.ctx)
	if err != nil {
		return fmt.Errorf("failed to get settings: %s", err)
	}

	forfeitPubkey, err := s.wallet.GetForfeitPubkey(s.ctx)
	if err != nil {
		return fmt.Errorf("failed to fetch forfeit pubkey: %s", err)
	}

	checkpointClosure := &script.CSVMultisigClosure{
		Locktime: settings.CheckpointExitDelay,
		MultisigClosure: script.MultisigClosure{
			PubKeys: []*btcec.PublicKey{forfeitPubkey},
		},
	}

	checkpointTapscript, err := checkpointClosure.Script()
	if err != nil {
		return fmt.Errorf("failed to encode checkpoint tapscript: %s", err)
	}

	pubkeyHash := address.Hash160(forfeitPubkey.SerializeCompressed())
	forfeitAddr, err := address.NewAddressWitnessPubKeyHash(
		pubkeyHash, chainParams(settings.Network),
	)
	if err != nil {
		return err
	}

	settings.ForfeitPubkey = forfeitPubkey
	settings.CheckpointTapscript = checkpointTapscript
	settings.ForfeitAddress = forfeitAddr.String()
	if err := s.cache.Settings().Upsert(s.ctx, *settings); err != nil {
		return fmt.Errorf("failed to update settings cache: %s", err)
	}

	s.registerEventHandlers()

	log.Debug("starting restore watching vtxos...")
	if err := s.restoreWatchingVtxos(); err != nil {
		return fmt.Errorf("failed to restore watching vtxos: %s", err)
	}
	if err := s.restoreWatchingCosignedUtxos(); err != nil {
		return fmt.Errorf("failed to restore watching cosigned utxos: %s", err)
	}

	go s.listenToScannerNotifications()

	log.Debug("starting sweeper service...")
	s.sweeperCancel = s.stop
	go func() {
		if err := s.sweeper.start(); err != nil {
			log.WithError(err).Warn("failed to start sweeper")
			return
		}
		log.Info("sweeper service started")
	}()

	log.Debug("starting app service...")
	s.wg.Add(1)
	go s.start()
	return nil
}

func (s *service) registerEventHandlers() {
	s.repoManager.RegisterBatchUpdateHandler(
		func(round domain.Round) {
			// Dispatched only once the projection writes have returned, so an
			// ended round reaching here is what startRound waits on.
			if round.IsEnded() {
				s.batchSessions.markProjected(round.Id)
			}

			go s.propagateEvents(context.Background(), round)

			events := round.Events()
			lastEvent := events[len(events)-1]
			if lastEvent.GetType() == domain.EventTypeBatchSwept {
				batchSweptEvent := lastEvent.(domain.BatchSwept)
				sweptVtxosOutpoints := append(
					batchSweptEvent.LeafVtxos, batchSweptEvent.PreconfirmedVtxos...,
				)

				// sweep tx event
				txEvent := TransactionEvent{
					TxData:     TxData{Tx: batchSweptEvent.Tx, Txid: batchSweptEvent.Txid},
					Type:       SweepTxType,
					SweptVtxos: sweptVtxosOutpoints,
				}
				s.propagateTransactionEvent(txEvent)
				return
			}

			if !round.IsEnded() {
				return
			}

			spentVtxos := s.getSpentVtxos(round.Intents)
			newVtxos := getNewVtxosFromRound(round)

			// commitment tx event
			txEvent := TransactionEvent{
				TxData:         TxData{Tx: round.CommitmentTx, Txid: round.CommitmentTxid},
				Type:           CommitmentTxType,
				SpentVtxos:     spentVtxos,
				SpendableVtxos: newVtxos,
			}

			s.propagateTransactionEvent(txEvent)

			go func() {
				if err := s.startWatchingVtxos(newVtxos); err != nil {
					log.WithError(err).Warn("failed to start watching vtxos")
				}
			}()

			go s.watchSpentCosignedUtxos(round.CommitmentTxid)

			if lastEvent := events[len(events)-1]; lastEvent.GetType() != domain.EventTypeBatchSwept {
				go s.scheduleSweepBatchOutput(round)
			}
		},
	)

	s.repoManager.RegisterOffchainTxUpdateHandler(
		func(offchainTx domain.OffchainTx) {
			// After an accepted or finalized offchain tx is projected, the DB prevents double-spends.
			if offchainTx.IsAccepted() || offchainTx.IsFinalized() {
				if err := s.cache.OffchainTxs().Remove(
					context.Background(), offchainTx.ArkTxid,
				); err != nil {
					log.WithError(err).Warnf(
						"failed to remove offchain tx %s from cache", offchainTx.ArkTxid,
					)
				}
			}

			if !offchainTx.IsFinalized() {
				return
			}

			txid, spentVtxoKeys, newVtxos, err := decodeTx(offchainTx)
			if err != nil {
				log.WithError(err).Warn("failed to decode offchain tx")
				return
			}

			err = s.cache.OffchainTxs().UnlockFinalization(context.Background(), txid)
			if err != nil {
				log.WithError(err).Warnf(
					"failed to remove finalization lock for offchain tx %s", txid,
				)
			}

			spentVtxos, err := s.repoManager.Vtxos().GetVtxos(
				context.Background(), spentVtxoKeys,
			)
			if err != nil {
				log.WithError(err).Warn("failed to get spent vtxos")
				return
			}

			if len(spentVtxos) != len(spentVtxoKeys) {
				// Partial parent read: this means the offchain tx's finalization
				// event references spent vtxos that we can no longer resolve from
				// the DB. Drop propagation rather than emit a half-populated event;
				// log at Error level so this inconsistency is surfaced for investigation.
				log.Errorf(
					"incomplete parent read: got %d of %d spent vtxos for tx %s; "+
						"dropping TransactionEvent propagation",
					len(spentVtxos), len(spentVtxoKeys), txid,
				)
				return
			}

			// Calculate depth for new vtxos: max(parent depths) + 1
			var maxDepth uint32
			for _, v := range spentVtxos {
				if v.Depth > maxDepth {
					maxDepth = v.Depth
				}
			}
			for i := range newVtxos {
				newVtxos[i].Depth = maxDepth + 1
			}

			// Make sure to mark new vtxos as swept if any of the spent inputs is swept as well or
			// expired.
			sweptIns := false
			for _, vtxo := range spentVtxos {
				if vtxo.Swept || vtxo.IsExpired() {
					sweptIns = true
					break
				}
			}

			if sweptIns {
				for i := range newVtxos {
					newVtxos[i].Swept = true
				}
			}

			checkpointTxsByOutpoint := make(map[string]TxData)
			checkpointScripts := make([]string, 0, len(offchainTx.CheckpointTxs))
			for txid, tx := range offchainTx.CheckpointTxs {
				// nolint
				ptx, _ := psbt.NewFromRawBytes(strings.NewReader(tx), true)
				checkpointTxsByOutpoint[ptx.UnsignedTx.TxIn[0].PreviousOutPoint.String()] = TxData{
					Tx: tx, Txid: txid,
				}
				script := hex.EncodeToString(ptx.UnsignedTx.TxOut[0].PkScript)
				checkpointScripts = append(
					checkpointScripts,
					script,
				)
			}

			txEvent := TransactionEvent{
				TxData:         TxData{Txid: txid, Tx: offchainTx.ArkTx},
				Type:           ArkTxType,
				SpentVtxos:     spentVtxos,
				SpendableVtxos: newVtxos,
				CheckpointTxs:  checkpointTxsByOutpoint,
			}

			s.propagateTransactionEvent(txEvent)

			go func() {
				if err := s.startWatchingVtxos(newVtxos); err != nil {
					log.WithError(err).Warn("failed to start watching vtxos")
				}
			}()

			go func() {
				if err := s.scanner.WatchScripts(
					context.Background(), checkpointScripts,
				); err != nil {
					log.WithError(err).Warn("failed to start watching checkpoints")
				}
			}()
		},
	)

	s.repoManager.RegisterOnchainTxUpdateHandler(s.unlockUtxos)

	s.repoManager.RegisterSettingsUpdateHandler(
		func(updates domain.Settings, changelog []string) {
			extendedSettings, err := s.cache.Settings().Get(context.Background())
			if err != nil {
				log.WithError(err).Warn("failed to get cached settings")
				return
			}

			updates.VtxoMinAmount, updates.UtxoMinAmount = resolveMinAmounts(
				updates.VtxoMinAmount, updates.UtxoMinAmount, int64(extendedSettings.DustAmount),
			)

			extendedSettings.Settings = updates
			if err := s.cache.Settings().Upsert(s.ctx, *extendedSettings); err != nil {
				log.WithError(err).Warn("failed to update cached settings")
			} else {
				log.Debug("updated cached settings after admin changes")
			}
		},
	)
}

func (s *service) Stop() {
	ctx := context.Background()

	s.stop()
	s.wg.Wait()
	if s.sweeperCancel != nil {
		s.sweeperCancel()
	}
	s.sweeper.stop()

	commitmentTxIds, err := s.repoManager.Rounds().GetSweepableRounds(ctx)
	if err == nil && len(commitmentTxIds) > 0 {
		tapkeys, err := s.repoManager.Vtxos().
			GetVtxoPubKeysByCommitmentTxids(ctx, commitmentTxIds, 0)
		if err != nil {
			log.WithError(err).Warnf(
				"failed to get vtxo tap keys for %d sweepable rounds; "+
					"skipping UnwatchScripts on shutdown, wallet may keep "+
					"watching these scripts until the next restart",
				len(commitmentTxIds),
			)
		} else {
			s.stopWatchingVtxos(tapkeys)
		}
	}

	// nolint
	s.wallet.Lock(ctx)
	log.Debug("locked wallet")
	s.wallet.Close()
	log.Debug("closed connection to wallet")
	s.repoManager.Close()
	log.Debug("closed connection to db")
}

func (s *service) SubmitOffchainTx(
	ctx context.Context, unsignedCheckpointTxs []string, signedArkTx string,
) (acceptedTx *AcceptedOffchainTx, structErr errors.Error) {
	arkPtx, err := psbt.NewFromRawBytes(strings.NewReader(signedArkTx), true)
	if err != nil {
		return nil, errors.INVALID_ARK_PSBT.New("failed to parse tx: %w", err).
			WithMetadata(errors.PsbtMetadata{Tx: signedArkTx})
	}

	if err := blockchain.CheckTransactionSanity(btcutil.NewTx(arkPtx.UnsignedTx)); err != nil {
		return nil, errors.INVALID_ARK_PSBT.Wrap(err)
	}

	sumOfInputs := int64(0)
	for i, input := range arkPtx.Inputs {
		if input.WitnessUtxo == nil {
			return nil, errors.INVALID_ARK_PSBT.New("missing witness utxo for input %d", i)
		}
		sumOfInputs += int64(input.WitnessUtxo.Value)
	}

	sumOfOutputs := int64(0)
	for _, output := range arkPtx.UnsignedTx.TxOut {
		sumOfOutputs += int64(output.Value)
	}

	if sumOfInputs != sumOfOutputs {
		return nil, errors.INVALID_ARK_PSBT.New(
			"sum(inputs) != sum(outputs) (%d != %d)",
			sumOfInputs,
			sumOfOutputs,
		)
	}

	txid := arkPtx.UnsignedTx.TxID()

	settings, err := s.cache.Settings().Get(ctx)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("failed to get settings: %w", err)
	}

	banThreshold := settings.BanThreshold
	minAllowedExitDelay := settings.UnilateralExitDelay
	vtxoNoCsvValidationCutoffDate := settings.VtxoNoCsvValidationCutoffDate
	signerPubkey := settings.SignerPubkey
	vtxoMinAmount := settings.VtxoMinAmount
	vtxoMaxAmount := settings.VtxoMaxAmount
	checkpointTapscript := settings.CheckpointTapscript
	maxOpReturnOutputs := settings.MaxOpReturnOutputs
	maxTxWeight := settings.MaxTxWeight
	maxAssetsPerVtxo := settings.MaxAssetsPerVtxo()

	offchainTx := domain.NewOffchainTx()
	var changes []domain.Event

	vtxoRepo := s.repoManager.Vtxos()

	ins := make([]offchain.VtxoInput, 0)
	checkpointTxs := make(map[string]string)
	checkpointPsbts := make(map[string]*psbt.Packet) // txid -> psbt
	spentVtxoKeys := make([]domain.Outpoint, 0)
	checkpointTxsByVtxoKey := make(map[domain.Outpoint]string)
	oneShot := false
	for _, tx := range unsignedCheckpointTxs {
		checkpointPtx, err := psbt.NewFromRawBytes(strings.NewReader(tx), true)
		if err != nil {
			return nil, errors.INVALID_CHECKPOINT_PSBT.New("failed to parse tx: %w", err).
				WithMetadata(errors.PsbtMetadata{Tx: tx})
		}

		if err := blockchain.CheckTransactionSanity(
			btcutil.NewTx(checkpointPtx.UnsignedTx),
		); err != nil {
			return nil, errors.INVALID_CHECKPOINT_PSBT.Wrap(err)
		}

		txid := checkpointPtx.UnsignedTx.TxID()
		if len(checkpointPtx.UnsignedTx.TxIn) < 1 {
			return nil, errors.INVALID_PSBT_MISSING_INPUT.New(
				"invalid checkpoint tx %s", txid,
			).WithMetadata(errors.PsbtInputMetadata{Txid: txid})
		}

		vtxoKey := domain.Outpoint{
			Txid: checkpointPtx.UnsignedTx.TxIn[0].PreviousOutPoint.Hash.String(),
			VOut: checkpointPtx.UnsignedTx.TxIn[0].PreviousOutPoint.Index,
		}
		checkpointTxs[txid] = tx
		checkpointPsbts[txid] = checkpointPtx
		for _, input := range checkpointPtx.Inputs {
			oneShot = oneShot || len(input.TaprootScriptSpendSig) > 0
		}
		if _, seen := checkpointTxsByVtxoKey[vtxoKey]; seen {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"duplicated vtxo input %s", vtxoKey.String(),
			).WithMetadata(errors.InputMetadata{Txid: txid, InputIndex: 0})
		}

		checkpointTxsByVtxoKey[vtxoKey] = txid
		spentVtxoKeys = append(spentVtxoKeys, vtxoKey)
	}

	existingOffchainTx, err := s.repoManager.OffchainTxs().GetOffchainTx(ctx, txid)
	if err != nil && !strings.Contains(err.Error(), "not found") {
		return nil, errors.INTERNAL_ERROR.New("failed to fetch offchain tx").
			WithMetadata(map[string]any{"txid": txid})
	}

	if existingOffchainTx != nil {
		return nil, errors.INVALID_ARK_PSBT.New(
			"duplicated offchain tx %s", txid,
		).WithMetadata(errors.PsbtMetadata{Tx: signedArkTx})
	}

	// get all the vtxos inputs
	spentVtxos, err := vtxoRepo.GetVtxos(ctx, spentVtxoKeys)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("failed to fetch vtxos: %w", err).
			WithMetadata(
				map[string]any{"vtxos": spentVtxoKeys},
			)
	}

	if len(spentVtxos) != len(spentVtxoKeys) {
		vtxoOutpoints := make([]string, 0)
		for _, vtxo := range spentVtxoKeys {
			vtxoOutpoints = append(vtxoOutpoints, vtxo.String())
		}

		gotVtxos := make([]string, 0)
		for _, vtxo := range spentVtxos {
			gotVtxos = append(gotVtxos, vtxo.Outpoint.String())
		}

		return nil, errors.VTXO_NOT_FOUND.New("some vtxos not found").
			WithMetadata(errors.VtxoNotFoundMetadata{
				VtxoOutpoints: vtxoOutpoints,
				GotVtxos:      gotVtxos,
			})
	}

	// check if banned, over every input at once
	bannedCandidates := make([]banCandidate, 0, len(spentVtxos))
	for _, vtxo := range spentVtxos {
		bannedCandidates = append(
			bannedCandidates, banCandidate{outpoint: vtxo.Outpoint, script: vtxo},
		)
	}
	bans, err := s.checkIfBanned(ctx, banThreshold, bannedCandidates)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf("failed to check for banned vtxos: %w", err)).
			WithMetadata(map[string]any{
				"txid":  txid,
				"vtxos": spentVtxoKeys,
			})
	}
	if len(bans) > 0 {
		return nil, vtxoBannedError(bans)
	}

	// check if already spent by another offchain tx
	alreadySpentVtxos, err := s.cache.OffchainTxs().IncludesAny(ctx, spentVtxoKeys)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(
				fmt.Errorf("failed to check spent status of tx inputs in cache: %w", err),
			).
			WithMetadata(map[string]any{
				"txid":  txid,
				"vtxos": spentVtxoKeys,
			})
	}
	if len(alreadySpentVtxos) > 0 {
		outpoints := make([]string, 0, len(alreadySpentVtxos))
		for _, vtxo := range alreadySpentVtxos {
			outpoints = append(outpoints, vtxo.String())
		}
		return nil, errors.VTXO_ALREADY_SPENT.New("vtxo(s) already spent").
			WithMetadata(errors.VtxoMetadata{VtxoOutpoints: outpoints})
	}

	alreadyRegisteredVtxos, err := s.cache.Intents().IncludesAny(ctx, spentVtxoKeys)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf(
				"failed to check registered status of inputs against intents in cache: %w", err,
			)).
			WithMetadata(map[string]any{
				"txid":  txid,
				"vtxos": spentVtxoKeys,
			})
	}
	if len(alreadyRegisteredVtxos) > 0 {
		outpoints := make([]string, 0, len(alreadyRegisteredVtxos))
		for _, vtxo := range alreadyRegisteredVtxos {
			outpoints = append(outpoints, vtxo.String())
		}
		return nil, errors.VTXO_ALREADY_REGISTERED.New("vtxo(s) already registered").
			WithMetadata(errors.VtxoMetadata{VtxoOutpoints: outpoints})
	}

	// Create the request event only after VTXO preflight checks so rejected payloads are not persisted.
	event, err := offchainTx.Request(txid, signedArkTx, checkpointTxs)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.Wrap(err)
	}
	changes = []domain.Event{event}

	defer func() {
		if len(changes) == 0 || (oneShot && structErr != nil) {
			return
		}
		if structErr != nil {
			// The cause is recorded, it may be more detailed than the error returned to the client.
			cause := structErr.InternalCause()
			log.WithError(cause).Warnf("offchain tx %s failed", txid)
			change := offchainTx.Fail(cause)
			changes = append(changes, change)
		}

		if len(changes) > 0 {
			if err := s.repoManager.Events().Save(
				ctx, domain.OffchainTxTopic, txid, changes,
			); err != nil {
				log.WithError(err).Errorf("failed to save events for offchain tx %s", txid)
			}
		}
	}()

	indexedSpentVtxos := make(map[domain.Outpoint]domain.Vtxo)
	commitmentTxsByCheckpointTxid := make(map[string]string)
	expiration := int64(math.MaxInt64)
	rootCommitmentTxid := ""
	for _, vtxo := range spentVtxos {
		indexedSpentVtxos[vtxo.Outpoint] = vtxo
		commitmentTxsByCheckpointTxid[checkpointTxsByVtxoKey[vtxo.Outpoint]] = vtxo.RootCommitmentTxid
		if vtxo.ExpiresAt < expiration {
			rootCommitmentTxid = vtxo.RootCommitmentTxid
			expiration = vtxo.ExpiresAt
		}
	}

	// index by ark input index for asset packet validation
	assetInputs := make(map[int][]domain.AssetDenomination)

	// a forfeit leaf may name the signer tweaked by a script of the emulator packet or by a
	// hash an input reveals
	arkadeHashes, hashErr := tweakHashes(arkPtx)
	if hashErr != nil {
		return nil, errors.INVALID_ARK_PSBT.Wrap(hashErr).
			WithMetadata(errors.PsbtMetadata{Tx: signedArkTx})
	}

	// Loop over the inputs of the given ark tx to ensure the order of inputs is preserved when
	// rebuilding the txs.
	for inputIndex, in := range arkPtx.UnsignedTx.TxIn {
		checkpointPsbt, ok := checkpointPsbts[in.PreviousOutPoint.Hash.String()]
		if !ok {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"ark tx input %d does not spend any submitted checkpoint tx output", inputIndex,
			).WithMetadata(errors.InputMetadata{Txid: txid, InputIndex: inputIndex})
		}
		checkpointTxid := checkpointPsbt.UnsignedTx.TxID()
		input := checkpointPsbt.Inputs[0]

		if input.WitnessUtxo == nil {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"missing witness utxo on input %d", inputIndex,
			).WithMetadata(errors.InputMetadata{
				Txid:       checkpointTxid,
				InputIndex: inputIndex,
			})
		}

		if len(input.TaprootLeafScript) == 0 {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"missing tapscript leaf on input %d", inputIndex,
			).WithMetadata(errors.InputMetadata{
				Txid:       checkpointTxid,
				InputIndex: inputIndex,
			})
		}
		if len(input.TaprootLeafScript) != 1 {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"expected exactly one taproot leaf script on input %d, got %d",
				inputIndex,
				len(input.TaprootLeafScript),
			).
				WithMetadata(errors.InputMetadata{
					Txid:       checkpointTxid,
					InputIndex: inputIndex,
				})
		}
		spendingTapscript := input.TaprootLeafScript[0]
		if spendingTapscript == nil {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"missing tapscript leaf on input %d", inputIndex,
			).WithMetadata(errors.InputMetadata{
				Txid:       checkpointTxid,
				InputIndex: inputIndex,
			})
		}

		taptreeFields, err := txutils.GetArkPsbtFields(
			checkpointPsbt,
			0,
			txutils.VtxoTaprootTreeField,
		)
		if err != nil || len(taptreeFields) == 0 {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"missing taptree on input %d", inputIndex,
			).WithMetadata(errors.InputMetadata{
				Txid:       checkpointTxid,
				InputIndex: inputIndex,
			})
		}

		taptree := taptreeFields[0]

		vtxoScript, err := script.ParseVtxoScript(taptree)
		if err != nil {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"failed to parse taptree field in tx %s: %s", checkpointTxid, err,
			).WithMetadata(errors.InputMetadata{
				Txid:       checkpointTxid,
				InputIndex: inputIndex,
			})
		}

		outpoint := domain.Outpoint{
			Txid: checkpointPsbt.UnsignedTx.TxIn[0].PreviousOutPoint.Hash.String(),
			VOut: checkpointPsbt.UnsignedTx.TxIn[0].PreviousOutPoint.Index,
		}

		vtxo, exists := indexedSpentVtxos[outpoint]
		if len(vtxo.Assets) > 0 {
			assetInputs[inputIndex] = vtxo.Assets
		}
		if !exists {
			return nil, errors.INTERNAL_ERROR.New(
				"can't find vtxo associated with checkpoint input %s", outpoint,
			).WithMetadata(map[string]any{
				"vtxo":          outpoint,
				"vtxos_from_db": indexedSpentVtxos,
			})
		}

		// make sure we don't use the same vtxo twice
		delete(indexedSpentVtxos, outpoint)

		vtxoOutpoint := vtxo.Outpoint.String()

		if vtxo.Spent {
			return nil, errors.VTXO_ALREADY_SPENT.New("%s already spent", vtxo.Outpoint).
				WithMetadata(errors.VtxoMetadata{VtxoOutpoints: []string{vtxoOutpoint}})
		}

		if vtxo.Unrolled {
			return nil, errors.VTXO_ALREADY_UNROLLED.New(
				"%s already unrolled", vtxo.Outpoint,
			).WithMetadata(errors.VtxoMetadata{VtxoOutpoints: []string{vtxoOutpoint}})
		}
		if vtxo.Swept || vtxo.IsExpired() {
			// if we reach this point, it means vtxo.Spent = false so the vtxo is recoverable
			return nil, errors.VTXO_RECOVERABLE.New("%s is recoverable", vtxo.Outpoint).
				WithMetadata(errors.VtxoMetadata{VtxoOutpoints: []string{vtxoOutpoint}})
		}

		if vtxo.IsNote() {
			return nil, errors.OFFCHAIN_TX_SPENDING_NOTE.New(
				"%s is a note", vtxo.Outpoint,
			).WithMetadata(errors.VtxoMetadata{VtxoOutpoints: []string{vtxoOutpoint}})
		}

		// if the vtxo was created before the vtxoNoCsvValidationCutoffTime date, we use the
		// smallest exit delay as the minimum allowed exit delay in validation: making the CSV
		// check always successful.
		if time.Unix(vtxo.CreatedAt, 0).Before(vtxoNoCsvValidationCutoffDate) {
			smallestExitDelay, err := vtxoScript.SmallestExitDelay()
			if err != nil && err != script.ErrNoExitLeaf {
				return nil, errors.INVALID_VTXO_SCRIPT.New(
					"failed to get smallest exit delay: %w", err,
				).WithMetadata(errors.InvalidVtxoScriptMetadata{Tapscripts: taptree})
			}
			if smallestExitDelay != nil {
				minAllowedExitDelay = *smallestExitDelay
			}
		}

		if err := validateVtxoScriptForSigners(
			vtxoScript, settings.SignerPubkey, settings.DeprecatedSignerPubkeys,
			time.Now(), minAllowedExitDelay, settings.AllowCSVBlockType(),
			arkadeHashes[inputIndex]...,
		); err != nil {
			return nil, errors.INVALID_VTXO_SCRIPT.Wrap(err).
				WithMetadata(errors.InvalidVtxoScriptMetadata{Tapscripts: taptree})
		}

		witnessUtxoScript := input.WitnessUtxo.PkScript

		tapKeyFromTapscripts, _, err := vtxoScript.TapTree()
		if err != nil {
			return nil, errors.INVALID_VTXO_SCRIPT.New("failed to compute taproot tree").
				WithMetadata(errors.InvalidVtxoScriptMetadata{Tapscripts: taptree})
		}

		serializedTapKey := hex.EncodeToString(schnorr.SerializePubKey(tapKeyFromTapscripts))
		if vtxo.PubKey != serializedTapKey {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"expected %s, got %s", vtxo.PubKey, serializedTapKey,
			).WithMetadata(errors.InputMetadata{
				Txid:       checkpointTxid,
				InputIndex: inputIndex,
			})
		}

		pkScriptFromTapscripts, err := script.P2TRScript(tapKeyFromTapscripts)
		if err != nil {
			return nil, errors.INVALID_VTXO_SCRIPT.New(
				"failed to compute P2TR script from tapkey",
			).WithMetadata(errors.InvalidVtxoScriptMetadata{Tapscripts: taptree})
		}

		if !bytes.Equal(witnessUtxoScript, pkScriptFromTapscripts) {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"witness utxo script mismatch: expected %x, got %x",
				witnessUtxoScript, pkScriptFromTapscripts,
			).WithMetadata(errors.InputMetadata{
				Txid:       checkpointTxid,
				InputIndex: inputIndex,
			})
		}

		vtxoPubkeyBuf, err := hex.DecodeString(vtxo.PubKey)
		if err != nil {
			return nil, errors.INTERNAL_ERROR.New("failed to decode vtxo pubkey").
				WithMetadata(map[string]any{
					"vtxo_pubkey": vtxo.PubKey,
				})
		}

		vtxoPubkey, err := schnorr.ParsePubKey(vtxoPubkeyBuf)
		if err != nil {
			return nil, errors.INTERNAL_ERROR.New("failed to parse vtxo pubkey").
				WithMetadata(map[string]any{
					"vtxo_pubkey": vtxo.PubKey,
				})
		}

		// verify witness utxo
		pkscript, err := script.P2TRScript(vtxoPubkey)
		if err != nil {
			return nil, errors.INTERNAL_ERROR.New(
				"failed to compute P2TR script from vtxo pubkey",
			).WithMetadata(map[string]any{
				"vtxo_pubkey": vtxo.PubKey,
			})
		}

		if !bytes.Equal(input.WitnessUtxo.PkScript, pkscript) {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"witness utxo script mismatch: expected %x, got %x",
				input.WitnessUtxo.PkScript, pkscript,
			).WithMetadata(errors.InputMetadata{
				Txid:       checkpointTxid,
				InputIndex: inputIndex,
			})
		}

		if input.WitnessUtxo.Value != int64(vtxo.Amount) {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"witness utxo value mismatch: expected %d, got %d",
				vtxo.Amount, input.WitnessUtxo.Value,
			).WithMetadata(errors.InputMetadata{
				Txid:       checkpointTxid,
				InputIndex: inputIndex,
			})
		}

		// verify forfeit closure script
		closure, err := script.DecodeClosure(spendingTapscript.Script)
		if err != nil {
			return nil, errors.INVALID_PSBT_INPUT.Wrap(err).
				WithMetadata(errors.InputMetadata{
					Txid:       checkpointTxid,
					InputIndex: inputIndex,
				})
		}

		switch c := closure.(type) {
		case *script.CLTVMultisigClosure, *script.MultisigClosure, *script.ConditionMultisigClosure:
		case *script.CSVMultisigClosure:
			return nil, exitClosureSpendError(c.Locktime, vtxoScript, checkpointTxid, inputIndex)
		case *script.ConditionCSVMultisigClosure:
			return nil, exitClosureSpendError(c.Locktime, vtxoScript, checkpointTxid, inputIndex)
		default:
			return nil, errors.INVALID_PSBT_INPUT.New(
				"invalid spending tapscript on input %d: %x", inputIndex, spendingTapscript.Script,
			).
				WithMetadata(errors.InputMetadata{
					Txid:       checkpointTxid,
					InputIndex: inputIndex,
				})
		}

		if err := s.verifyClosureNotLocked(ctx, closure); err != nil {
			return nil, err
		}

		ctrlBlock, err := txscript.ParseControlBlock(spendingTapscript.ControlBlock)
		if err != nil {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"failed to parse control block %x", spendingTapscript.ControlBlock,
			).WithMetadata(errors.InputMetadata{
				Txid:       checkpointTxid,
				InputIndex: inputIndex,
			})
		}
		// The control block ends up in the checkpoint we sign: reject it now if consensus would
		// reject its witness, rather than at finalization once the vtxo is already spent.
		if err := script.VerifyControlBlockInternalKey(ctrlBlock); err != nil {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"invalid control block on input %d: %s", inputIndex, err,
			).WithMetadata(errors.InputMetadata{
				Txid:       checkpointTxid,
				InputIndex: inputIndex,
			})
		}

		// Recompute the taproot output key from the leaf and the control block's merkle path and
		// require it to match the vtxo key. Otherwise a valid-looking but foreign leaf would make
		// us sign a checkpoint whose witness consensus rejects, spending a vtxo we marked spent.
		leafRoot := ctrlBlock.RootHash(spendingTapscript.Script)
		if revealedKey := txscript.ComputeTaprootOutputKey(
			ctrlBlock.InternalKey, leafRoot,
		); !bytes.Equal(
			schnorr.SerializePubKey(revealedKey), schnorr.SerializePubKey(vtxoPubkey),
		) {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"revealed tapscript leaf is not committed by the vtxo taproot key on input %d",
				inputIndex,
			).WithMetadata(errors.InputMetadata{
				Txid:       checkpointTxid,
				InputIndex: inputIndex,
			})
		}

		conditionWitness, err := txutils.GetArkPsbtConditionWitness(arkPtx, inputIndex)
		if err != nil {
			return nil, errors.INVALID_PSBT_INPUT.Wrap(err).
				WithMetadata(errors.InputMetadata{Txid: txid, InputIndex: inputIndex})
		}

		tapscript := &waddrmgr.Tapscript{
			ControlBlock:   ctrlBlock,
			RevealedScript: spendingTapscript.Script,
		}

		if len(arkPtx.Inputs[inputIndex].TaprootLeafScript) == 0 {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"missing taproot leaf script in ark tx input %d", inputIndex,
			).WithMetadata(errors.InputMetadata{
				Txid:       txid,
				InputIndex: inputIndex,
			})
		}

		ins = append(ins, offchain.VtxoInput{
			Outpoint:           &checkpointPsbt.UnsignedTx.TxIn[0].PreviousOutPoint,
			Tapscript:          tapscript,
			RevealedTapscripts: taptree,
			Amount:             int64(vtxo.Amount),
			ConditionWitness:   conditionWitness,
		})
	}

	// every input must spend a collaborative path signed by the user, or an arkade-only one:
	// packet keys only, a revealed hash never waives a signature
	signerXOnlyPubkey := schnorr.SerializePubKey(signerPubkey)
	signerPubkeys := allSignerPubkeys(settings)
	arkadeKeysByVin, keysErr := arkadeKeysByInput(arkPtx, signerPubkeys, 0)
	if keysErr != nil {
		return nil, errors.INVALID_ARK_PSBT.Wrap(keysErr).
			WithMetadata(errors.PsbtMetadata{Tx: signedArkTx})
	}
	arkadeKeys := slices.Concat(slices.Collect(maps.Values(arkadeKeysByVin))...)
	for inputIndex, input := range arkPtx.Inputs {
		if len(input.TaprootLeafScript) > 0 && arkadeOnlyLeaf(
			input.TaprootLeafScript[0].Script, signerPubkeys, arkadeKeysByVin[inputIndex],
		) {
			continue
		}
		if len(input.TaprootScriptSpendSig) == 0 {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"missing tapscript spend sig in ark tx input %d", inputIndex,
			).WithMetadata(errors.InputMetadata{
				Txid:       txid,
				InputIndex: inputIndex,
			})
		}

		hasSig := false

		for _, sig := range input.TaprootScriptSpendSig {
			if !bytes.Equal(sig.XOnlyPubKey, signerXOnlyPubkey) {
				if _, err := schnorr.ParsePubKey(sig.XOnlyPubKey); err != nil {
					return nil, errors.INVALID_PSBT_INPUT.New(
						"invalid xonly pubkey in tx input signature %d", inputIndex,
					).WithMetadata(errors.InputMetadata{
						Txid:       txid,
						InputIndex: inputIndex,
					})
				}
				hasSig = true
				break
			}
		}

		if !hasSig {
			return nil, errors.ARK_TX_INPUT_NOT_SIGNED.New("tx %s is not signed", txid).
				WithMetadata(errors.InputMetadata{
					Txid:       txid,
					InputIndex: inputIndex,
				})
		}
	}

	dust, err := s.wallet.GetDustAmount(ctx)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("get dust amount failed: %w", err)
	}

	outputs, ext, outputsErr := validateOffchainTxOutputs(
		arkPtx.UnsignedTx.TxOut, dust, vtxoMaxAmount, vtxoMinAmount,
		int64(maxOpReturnOutputs), signedArkTx, txid,
	)
	if outputsErr != nil {
		return nil, outputsErr
	}

	// validate assets
	if err := s.validateAssetTransaction(
		ctx, arkPtx.UnsignedTx, ext, assetInputs, maxAssetsPerVtxo,
	); err != nil {
		return nil, err
	}

	var rebuiltArkTx *psbt.Packet
	var rebuiltCheckpointTxs []*psbt.Packet
	// recompute all txs (checkpoint txs + ark tx)
	rebuiltArkTx, rebuiltCheckpointTxs, err = offchain.BuildTxsWithFee(
		ins, outputs, checkpointTapscript,
	)

	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("failed to rebuild ark transaction: %w", err).
			WithMetadata(map[string]any{
				"ark_tx":               signedArkTx,
				"outputs":              outputs,
				"ins":                  ins,
				"checkpoint_tapscript": checkpointTapscript,
			})
	}

	// verify the checkpoints txs integrity
	if len(rebuiltCheckpointTxs) != len(checkpointPsbts) {
		return nil, errors.CHECKPOINT_MISMATCH.New(
			"invalid number of checkpoint txs, expected %d got %d",
			len(rebuiltCheckpointTxs), len(checkpointPsbts),
		)
	}

	for _, rebuiltCheckpointTx := range rebuiltCheckpointTxs {
		rebuiltTxid := rebuiltCheckpointTx.UnsignedTx.TxID()
		if _, ok := checkpointPsbts[rebuiltTxid]; !ok {
			return nil, errors.CHECKPOINT_MISMATCH.New(
				"invalid checkpoint txs: %s not found", rebuiltTxid,
			).WithMetadata(errors.CheckpointMismatchMetadata{ExpectedTxid: txid})
		}
	}

	// verify the ark tx integrity
	rebuiltTxid := rebuiltArkTx.UnsignedTx.TxID()
	if rebuiltTxid != txid {
		return nil, errors.ARK_TX_MISMATCH.New(
			"expected tx %s, got %s", rebuiltTxid, txid,
		).WithMetadata(errors.ArkTxMismatchMetadata{
			ExpectedTxid: txid,
			GotTxid:      rebuiltTxid,
		})
	}

	// txid doesn't commit to prevouts and taproot leaves
	for i, rebuiltIn := range rebuiltArkTx.Inputs {
		in := arkPtx.Inputs[i]
		if in.WitnessUtxo.Value != rebuiltIn.WitnessUtxo.Value ||
			!bytes.Equal(in.WitnessUtxo.PkScript, rebuiltIn.WitnessUtxo.PkScript) {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"ark tx input %d prevout mismatch: expected %d %x, got %d %x",
				i, rebuiltIn.WitnessUtxo.Value, rebuiltIn.WitnessUtxo.PkScript,
				in.WitnessUtxo.Value, in.WitnessUtxo.PkScript,
			).WithMetadata(errors.InputMetadata{Txid: txid, InputIndex: i})
		}
		leaf, rebuiltLeaf := in.TaprootLeafScript[0], rebuiltIn.TaprootLeafScript[0]
		if leaf.LeafVersion != rebuiltLeaf.LeafVersion {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"ark tx input %d tapscript leaf version mismatch: expected %d, got %d",
				i, rebuiltLeaf.LeafVersion, leaf.LeafVersion,
			).WithMetadata(errors.InputMetadata{Txid: txid, InputIndex: i})
		}

		if !bytes.Equal(leaf.Script, rebuiltLeaf.Script) {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"ark tx input %d tapscript leaf script mismatch: expected %x, got %x",
				i, rebuiltLeaf.Script, leaf.Script,
			).WithMetadata(errors.InputMetadata{Txid: txid, InputIndex: i})
		}

		if !bytes.Equal(leaf.ControlBlock, rebuiltLeaf.ControlBlock) {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"ark tx input %d tapscript control block mismatch: expected %x, got %x",
				i, rebuiltLeaf.ControlBlock, leaf.ControlBlock,
			).WithMetadata(errors.InputMetadata{Txid: txid, InputIndex: i})
		}
	}

	unsignedRebuiltCheckpointTxs := make([]string, 0, len(rebuiltCheckpointTxs))
	for _, rebuiltCheckpointTx := range rebuiltCheckpointTxs {
		checkpointTxid := rebuiltCheckpointTx.UnsignedTx.TxID()
		submitted := checkpointPsbts[checkpointTxid]
		rebuiltCheckpointTx.Inputs[0].TaprootScriptSpendSig = submitted.Inputs[0].TaprootScriptSpendSig
		unsignedCheckpointTx, err := rebuiltCheckpointTx.B64Encode()
		if err != nil {
			return nil, errors.INTERNAL_ERROR.New(
				"failed to encode checkpoint tx: %w", err,
			).WithMetadata(map[string]any{
				"checkpoint_tx": rebuiltCheckpointTx,
			})
		}
		if oneShot {
			valid, _, err := s.builder.VerifyVtxoTapscriptSigs(
				unsignedCheckpointTx, false, arkadeKeys...,
			)
			if err != nil {
				return nil, errors.INVALID_SIGNATURE.New(
					"invalid signature in checkpoint tx %s: %w", checkpointTxid, err,
				).WithMetadata(errors.InvalidSignatureMetadata{Tx: unsignedCheckpointTx})
			}
			if !valid {
				return nil, errors.INVALID_SIGNATURE.New(
					"invalid signature in checkpoint tx %s", checkpointTxid,
				).WithMetadata(errors.InvalidSignatureMetadata{Tx: unsignedCheckpointTx})
			}
		}
		unsignedRebuiltCheckpointTxs = append(unsignedRebuiltCheckpointTxs, unsignedCheckpointTx)
	}

	vtxoExpiries, err := vtxosExpiries(spentVtxos)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("failed to parse spent vtxos: %w", err)
	}

	// the arkade scripts introspect the txs funding the checkpoints
	if len(arkadeKeys) > 0 {
		prevouts := make(map[int]wire.OutPoint, len(arkPtx.UnsignedTx.TxIn))
		for inputIndex, in := range arkPtx.UnsignedTx.TxIn {
			checkpointPsbt := checkpointPsbts[in.PreviousOutPoint.Hash.String()]
			prevouts[inputIndex] = checkpointPsbt.UnsignedTx.TxIn[0].PreviousOutPoint
		}
		if err := s.setPrevArkTxs(ctx, rebuiltArkTx, prevouts); err != nil {
			log.WithError(err).Error("failed to set prev ark txs on ark tx")
			return nil, errors.INTERNAL_ERROR.New("something went wrong")
		}
	}
	for i, in := range arkPtx.Inputs {
		rebuiltIn := &rebuiltArkTx.Inputs[i]
		rebuiltIn.TaprootScriptSpendSig = in.TaprootScriptSpendSig
		for _, unknown := range in.Unknowns {
			if tweaks, _ := txutils.ArkadeTweakField.Decode(unknown); tweaks != nil {
				rebuiltIn.Unknowns = append(rebuiltIn.Unknowns, unknown)
			}
		}
	}
	unsignedRebuiltArkTx, err := rebuiltArkTx.B64Encode()
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("failed to encode ark tx: %w", err)
	}

	finalArkTx, signedRebuiltCheckpointTxs, err := s.signer.SignOffchainTx(
		ctx, unsignedRebuiltArkTx, unsignedRebuiltCheckpointTxs, vtxoExpiries,
	)
	if err != nil {
		if appErr, ok := err.(errors.Error); ok {
			return nil, appErr
		}
		return nil, errors.INTERNAL_ERROR.New("failed to sign ark tx: %w", err).
			WithMetadata(map[string]any{
				"ark_tx": signedArkTx,
			})
	}
	if len(signedRebuiltCheckpointTxs) != len(rebuiltCheckpointTxs) {
		return nil, errors.INTERNAL_ERROR.New(
			"signer returned %d checkpoint txs, expected %d",
			len(signedRebuiltCheckpointTxs), len(rebuiltCheckpointTxs),
		)
	}

	finalArkPtx, err := psbt.NewFromRawBytes(strings.NewReader(finalArkTx), true)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("failed to parse ark tx: %w", err).
			WithMetadata(map[string]any{
				"ark_tx": finalArkTx,
			})
	}

	// all signatures are required now that the signer signed
	if valid, _, err := s.builder.VerifyVtxoTapscriptSigs(finalArkTx, true); err != nil {
		return nil, errors.INVALID_SIGNATURE.Wrap(err).
			WithMetadata(errors.InvalidSignatureMetadata{Tx: signedArkTx})
	} else if !valid {
		return nil, errors.INVALID_SIGNATURE.New("invalid signature in ark tx %s", txid).
			WithMetadata(errors.InvalidSignatureMetadata{Tx: signedArkTx})
	}

	txHex, err := txsigner.ExtractFinalizedTx(finalArkPtx)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf("failed to finalize and extract: %w", err))
	}
	var arkTx wire.MsgTx
	if err := arkTx.Deserialize(hex.NewDecoder(strings.NewReader(txHex))); err != nil {
		return nil, errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf("failed to deserialize finalized ark tx: %w", err))
	}
	// Enforce MaxTxWeight only on the Ark tx; a valid checkpoint can be up to 723 WU heavier than an anchor-only Ark tx:
	// 258 for its control block (400 leaves, depth 9), 293 sighash bytes (294 keys, server uses DEFAULT), and 172 for its P2TR output.
	weight := computeWeight(&arkTx)
	if weight > maxTxWeight {
		return nil, errors.TX_TOO_LARGE.New("ark tx weight is too high: %d", weight).
			WithMetadata(errors.TxTooLargeMetadata{
				Weight:    int(weight),
				MaxWeight: int(maxTxWeight),
			})
	}

	signedCheckpointTxsMap := make(map[string]string)
	for i, rebuiltCheckpointTx := range rebuiltCheckpointTxs {
		signedCheckpointTxsMap[rebuiltCheckpointTx.UnsignedTx.TxID()] = signedRebuiltCheckpointTxs[i]
	}

	// Compute depth and parent markers from spent VTXOs for the accepted event.
	var maxDepth uint32
	parentMarkerSet := make(map[string]struct{})
	for _, v := range spentVtxos {
		if v.Depth > maxDepth {
			maxDepth = v.Depth
		}
		for _, markerID := range v.MarkerIDs {
			if markerID != "" {
				parentMarkerSet[markerID] = struct{}{}
			}
		}
	}
	var newDepth uint32
	if len(spentVtxos) > 0 {
		newDepth = maxDepth + 1
	}
	parentMarkerIDs := make([]string, 0, len(parentMarkerSet))
	for id := range parentMarkerSet {
		parentMarkerIDs = append(parentMarkerIDs, id)
	}
	sort.Strings(parentMarkerIDs)

	change, err := offchainTx.Accept(
		finalArkTx, signedCheckpointTxsMap,
		commitmentTxsByCheckpointTxid, rootCommitmentTxid, expiration,
		newDepth, parentMarkerIDs,
	)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf("failed to accept offchain tx: %w", err))
	}

	s.offchainTxMu.Lock()
	defer s.offchainTxMu.Unlock()

	// before pushing to the cache, check if any of the spent vtxos are already spent by another offchain tx
	// we redo this check after locking the mutex to avoid race conditions between concurrent offchain tx submissions
	alreadySpentVtxos, err = s.cache.OffchainTxs().IncludesAny(ctx, spentVtxoKeys)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf(
				"failed to check again spent status of inputs against tx in cache: %w", err,
			)).
			WithMetadata(map[string]any{
				"txid":  txid,
				"vtxos": spentVtxoKeys,
			})
	}
	if len(alreadySpentVtxos) > 0 {
		outpoints := make([]string, 0, len(alreadySpentVtxos))
		for _, vtxo := range alreadySpentVtxos {
			outpoints = append(outpoints, vtxo.String())
		}
		return nil, errors.VTXO_ALREADY_SPENT.New("vtxo(s) already spent").
			WithMetadata(errors.VtxoMetadata{VtxoOutpoints: outpoints})
	}

	alreadyRegisteredVtxos, err = s.cache.Intents().IncludesAny(ctx, spentVtxoKeys)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf(
				"failed to check again registered status of inputs against intents in cache: %w",
				err,
			)).
			WithMetadata(map[string]any{
				"txid":  txid,
				"vtxos": spentVtxoKeys,
			})
	}
	if len(alreadyRegisteredVtxos) > 0 {
		outpoints := make([]string, 0, len(alreadyRegisteredVtxos))
		for _, vtxo := range alreadyRegisteredVtxos {
			outpoints = append(outpoints, vtxo.String())
		}
		return nil, errors.VTXO_ALREADY_REGISTERED.New("vtxo(s) already registered").
			WithMetadata(errors.VtxoMetadata{VtxoOutpoints: outpoints})
	}

	// Cache entries are removed after DB projection completes
	// Re-read DB to confirm unspent status and prevent a race with cache entry removal
	freshSpentVtxos, err := vtxoRepo.GetVtxos(ctx, spentVtxoKeys)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("failed to fetch vtxos: %w", err).
			WithMetadata(map[string]any{"vtxos": spentVtxoKeys})
	}
	if len(freshSpentVtxos) != len(spentVtxoKeys) {
		vtxoOutpoints := make([]string, 0)
		for _, vtxo := range spentVtxoKeys {
			vtxoOutpoints = append(vtxoOutpoints, vtxo.String())
		}
		gotVtxos := make([]string, 0)
		for _, vtxo := range freshSpentVtxos {
			gotVtxos = append(gotVtxos, vtxo.Outpoint.String())
		}
		return nil, errors.VTXO_NOT_FOUND.New("some vtxos not found").
			WithMetadata(errors.VtxoNotFoundMetadata{
				VtxoOutpoints: vtxoOutpoints,
				GotVtxos:      gotVtxos,
			})
	}

	for _, vtxo := range freshSpentVtxos {
		outpoint := vtxo.Outpoint.String()
		if vtxo.Spent {
			return nil, errors.VTXO_ALREADY_SPENT.New("%s already spent", outpoint).
				WithMetadata(errors.VtxoMetadata{VtxoOutpoints: []string{outpoint}})
		}
		if vtxo.Unrolled {
			return nil, errors.VTXO_ALREADY_UNROLLED.New("%s already unrolled", outpoint).
				WithMetadata(errors.VtxoMetadata{VtxoOutpoints: []string{outpoint}})
		}
		if vtxo.Swept || vtxo.IsExpired() {
			return nil, errors.VTXO_RECOVERABLE.New("%s is recoverable", outpoint).
				WithMetadata(errors.VtxoMetadata{VtxoOutpoints: []string{outpoint}})
		}
	}

	signedCheckpointTxs := make([]string, 0, len(signedCheckpointTxsMap))
	for _, tx := range signedCheckpointTxsMap {
		signedCheckpointTxs = append(signedCheckpointTxs, tx)
	}
	if oneShot {
		finalized, err := s.finalizeOffchainTx(ctx, offchainTx, signedCheckpointTxs)
		if err != nil {
			return nil, err
		}
		changes = append(changes, change, finalized)
	}

	if err := s.cache.OffchainTxs().Add(ctx, *offchainTx); err != nil {
		// TODO: drop comment below.
		// This code is not really reachable today becuase IncludesAny is called after locking the
		// mutex for offchain txs.
		// We want to get rid of it though, so this check can't be forgetten when that happens.
		if builtinerrors.Is(err, ports.ErrOffchainTxInputAlreadySpent) {
			return nil, errors.VTXO_ALREADY_SPENT.Wrap(err)
		}
		return nil, errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf("failed to add offchain tx to cache: %w", err)).
			WithMetadata(map[string]any{"ark_txid": offchainTx.ArkTxid})
	}

	if oneShot {
		toSave := changes
		changes = nil
		if err := s.repoManager.Events().Save(
			ctx, domain.OffchainTxTopic, txid, toSave,
		); err != nil {
			if removeErr := s.cache.OffchainTxs().Remove(
				context.Background(), txid,
			); removeErr != nil {
				log.WithError(removeErr).Errorf(
					"failed to remove offchain tx %s after event save failed", txid,
				)
			}
			return nil, errors.INTERNAL_ERROR.New("something went wrong").
				WithInternalCause(fmt.Errorf("failed to save offchain tx events: %w", err))
		}
	} else {
		changes = append(changes, change)
	}

	return &AcceptedOffchainTx{
		TxId:                txid,
		FinalArkTx:          finalArkTx,
		SignedCheckpointTxs: signedCheckpointTxs,
	}, nil
}

func (s *service) FinalizeOffchainTx(
	ctx context.Context, txid string, finalCheckpointTxs []string,
) (structErr errors.Error) {
	submittedCheckpoints := make(map[string]*psbt.Packet, len(finalCheckpointTxs))
	for _, b64 := range finalCheckpointTxs {
		checkpointPtx, err := psbt.NewFromRawBytes(strings.NewReader(b64), true)
		if err != nil {
			return errors.INVALID_CHECKPOINT_PSBT.New("malformed checkpoint psbt")
		}
		if err := blockchain.CheckTransactionSanity(
			btcutil.NewTx(checkpointPtx.UnsignedTx),
		); err != nil {
			return errors.INVALID_CHECKPOINT_PSBT.Wrap(err)
		}
		checkpointTxid := checkpointPtx.UnsignedTx.TxID()
		if _, ok := submittedCheckpoints[checkpointTxid]; ok {
			return errors.INVALID_CHECKPOINT_PSBT.New("duplicate checkpoint tx %s", checkpointTxid)
		}
		submittedCheckpoints[checkpointTxid] = checkpointPtx
	}

	settings, err := s.cache.Settings().Get(ctx)
	if err != nil {
		return errors.INTERNAL_ERROR.New("failed to get settings: %w", err)
	}
	if err := s.cache.OffchainTxs().LockFinalization(
		ctx, txid, settings.FinalizationLockTTL,
	); err != nil {
		return errors.INTERNAL_ERROR.Wrap(err)
	}

	defer func() {
		if structErr != nil {
			// Release the lock even if the request was canceled or its deadline expired.
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := s.cache.OffchainTxs().UnlockFinalization(cleanupCtx, txid); err != nil {
				log.WithError(err).Warnf(
					"failed to remove finalization lock for offchain tx %s", txid,
				)
			}
		}
	}()

	offchainTx, err := s.cache.OffchainTxs().Get(ctx, txid)
	if err != nil {
		return errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf("failed to get offchain tx from cache: %w", err)).
			WithMetadata(map[string]any{"txid": txid})
	}
	// Cache entries are removed after DB projection completes for an accepted offchain tx.
	// Fallback to fetching the offchain tx from the DB if it does not exist in the cache.
	if offchainTx == nil {
		offchainTx, err = s.repoManager.OffchainTxs().GetOffchainTx(ctx, txid)
		if err != nil {
			return errors.TX_NOT_FOUND.New("offchain tx %s not found", txid).
				WithMetadata(errors.TxNotFoundMetadata{Txid: txid})
		}
	}

	if offchainTx.IsFinalized() {
		if err := s.cache.OffchainTxs().UnlockFinalization(ctx, txid); err != nil {
			log.WithError(err).Warnf(
				"failed to remove finalization lock for offchain tx %s", txid,
			)
		}
		return nil
	}

	if len(submittedCheckpoints) != len(offchainTx.CheckpointTxs) {
		return errors.INVALID_CHECKPOINT_PSBT.New(
			"invalid number of checkpoint txs, expected %d, got %d",
			len(offchainTx.CheckpointTxs), len(submittedCheckpoints),
		)
	}

	// only take the user signature from the submitted checkpoints, discard the rest
	checkpoints := make([]string, 0, len(submittedCheckpoints))
	for checkpointTxid, submitted := range submittedCheckpoints {
		stored, ok := offchainTx.CheckpointTxs[checkpointTxid]
		if !ok {
			return errors.INVALID_CHECKPOINT_PSBT.New("unexpected checkpoint tx %s", checkpointTxid)
		}
		checkpoint, err := psbt.NewFromRawBytes(strings.NewReader(stored), true)
		if err != nil {
			return errors.INTERNAL_ERROR.New("failed to parse stored checkpoint tx: %w", err)
		}

		// Keep only the user's signature. The condition witness, if any, is derived from the ark
		// tx and already on the stored checkpoint, so, as in the one-shot flow, whatever witness
		// the client attaches here to the provided checkpoint is ignored rather than validated.
		checkpoint.Inputs[0].TaprootScriptSpendSig = submitted.Inputs[0].TaprootScriptSpendSig

		encoded, err := checkpoint.B64Encode()
		if err != nil {
			return errors.INTERNAL_ERROR.New("failed to encode checkpoint tx: %w", err)
		}
		checkpoints = append(checkpoints, encoded)
	}

	var changes []domain.Event
	change, structErr := s.finalizeOffchainTx(ctx, offchainTx, checkpoints)
	if structErr != nil {
		cause := structErr.InternalCause()
		log.WithError(cause).Warnf("finalization of offchain tx %s failed", txid)
		failure := offchainTx.Fail(cause)
		changes = append(changes, failure)
	}
	if change != nil {
		changes = append(changes, change)
	}

	if err := s.repoManager.Events().Save(ctx, domain.OffchainTxTopic, txid, changes); err != nil {
		if structErr != nil {
			log.WithError(err).Errorf("failed to save finalization event for offchain tx %s", txid)
			return structErr
		}
		return errors.INTERNAL_ERROR.New("something went wrong").WithInternalCause(fmt.Errorf(
			"failed to save finalization event for offchain tx %s: %w", txid, err,
		))
	}
	return structErr
}

func (s *service) finalizeOffchainTx(
	ctx context.Context, offchainTx *domain.OffchainTx, finalCheckpointTxs []string,
) (domain.Event, errors.Error) {
	txid := offchainTx.ArkTxid
	decodedCheckpointTxs := make(map[string]*psbt.Packet)
	spentVtxoKeys := make([]domain.Outpoint, 0, len(finalCheckpointTxs))
	// In one-shot mode the checkpoints carry our signature before the client ever got it:
	// errors must not include them.
	for _, checkpoint := range finalCheckpointTxs {
		// verify the tapscript signatures
		valid, ptx, err := s.builder.VerifyVtxoTapscriptSigs(checkpoint, true)
		if err != nil {
			return nil, errors.INVALID_SIGNATURE.New("invalid signature in checkpoint tx").
				WithInternalCause(fmt.Errorf("failed to verify checkpoint tx signatures: %w", err))
		}
		if !valid {
			return nil, errors.INVALID_SIGNATURE.New("invalid signature in checkpoint tx")
		}

		checkpointTxid := ptx.UnsignedTx.TxID()
		if len(ptx.UnsignedTx.TxIn) < 1 {
			return nil, errors.INVALID_PSBT_MISSING_INPUT.New(
				"invalid checkpoint tx %s", checkpointTxid,
			).WithMetadata(errors.PsbtInputMetadata{Txid: checkpointTxid})
		}
		if err := verifyFinalizedTxScripts(checkpoint); err != nil {
			return nil, errors.INVALID_CHECKPOINT_PSBT.New(
				"checkpoint tx %s fails script validation", checkpointTxid,
			).WithInternalCause(err)
		}

		decodedCheckpointTxs[checkpointTxid] = ptx
		outpoint := ptx.UnsignedTx.TxIn[0].PreviousOutPoint
		spentVtxoKeys = append(spentVtxoKeys, domain.Outpoint{
			Txid: outpoint.Hash.String(),
			VOut: outpoint.Index,
		})
	}

	// re-check spent vtxos, reject if any input is unrolled
	spentVtxos, err := s.repoManager.Vtxos().GetVtxos(ctx, spentVtxoKeys)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("failed to fetch vtxos: %w", err).
			WithMetadata(map[string]any{"vtxos": spentVtxoKeys})
	}

	unrolledOutpoints := make([]string, 0, len(spentVtxos))
	for _, vtxo := range spentVtxos {
		if !vtxo.Unrolled {
			continue
		}
		unrolledOutpoints = append(unrolledOutpoints, vtxo.Outpoint.String())
	}
	if len(unrolledOutpoints) > 0 {
		return nil, errors.VTXO_ALREADY_UNROLLED.New("vtxo(s) already unrolled").
			WithMetadata(errors.VtxoMetadata{VtxoOutpoints: unrolledOutpoints})
	}

	finalCheckpointTxsMap := make(map[string]string)

	arkTx, err := psbt.NewFromRawBytes(strings.NewReader(offchainTx.ArkTx), true)
	if err != nil {
		return nil, errors.INVALID_ARK_PSBT.New("failed to parse ark tx: %w", err)
	}

	for inIndex := range arkTx.Inputs {
		checkpointTxid := arkTx.UnsignedTx.TxIn[inIndex].PreviousOutPoint.Hash.String()
		checkpointTx, ok := decodedCheckpointTxs[checkpointTxid]
		if !ok {
			return nil, errors.INVALID_PSBT_INPUT.New("tx %s not found", checkpointTxid).
				WithMetadata(errors.InputMetadata{Txid: checkpointTxid, InputIndex: inIndex})
		}

		taprootTreeField, err := txutils.GetArkPsbtFields(
			arkTx, inIndex, txutils.VtxoTaprootTreeField,
		)
		if err != nil {
			return nil, errors.INVALID_PSBT_INPUT.New("missing taptree on input %d", inIndex).
				WithMetadata(errors.InputMetadata{Txid: txid, InputIndex: inIndex})
		}
		if len(taprootTreeField) <= 0 {
			return nil, errors.INVALID_PSBT_INPUT.New("missing taproot tree").
				WithMetadata(errors.InputMetadata{Txid: txid, InputIndex: inIndex})
		}
		taprootTree := taprootTreeField[0]

		// verify taproot tree of ark tx = script pubkey of checkpoint tx
		vtxoScript, err := script.ParseVtxoScript(taprootTree)
		if err != nil {
			return nil, errors.INVALID_PSBT_INPUT.New("invalid ark taproot tree: %w", err).
				WithMetadata(errors.InputMetadata{Txid: txid, InputIndex: inIndex})
		}

		tapKey, _, err := vtxoScript.TapTree()
		if err != nil {
			return nil, errors.INVALID_PSBT_INPUT.New("failed to compute taproot tree: %w", err).
				WithMetadata(errors.InputMetadata{Txid: txid, InputIndex: inIndex})
		}

		expectedOutputScript, err := script.P2TRScript(tapKey)
		if err != nil {
			return nil, errors.INVALID_PSBT_INPUT.New("failed to compute P2TR script: %w", err).
				WithMetadata(errors.InputMetadata{Txid: txid, InputIndex: inIndex})
		}

		if len(checkpointTx.UnsignedTx.TxOut) == 0 {
			return nil, errors.INVALID_PSBT_INPUT.New("checkpoint tx has no outputs").
				WithMetadata(errors.InputMetadata{Txid: txid, InputIndex: inIndex})
		}
		checkpointOutputScript := checkpointTx.UnsignedTx.TxOut[0].PkScript
		if !bytes.Equal(checkpointOutputScript, expectedOutputScript) {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"invalid output script: got %x expected %x",
				checkpointOutputScript, expectedOutputScript,
			).WithMetadata(errors.InputMetadata{Txid: txid, InputIndex: inIndex})
		}

		// Save the encoded taproot tree in the checkpoint tx output.
		// It will be used to compute the sweep leaf in the sweeper
		encodedTapTree, err := taprootTree.Encode()
		if err != nil {
			return nil, errors.INVALID_PSBT_INPUT.New("failed to encode taptree: %w", err).
				WithMetadata(errors.InputMetadata{Txid: txid, InputIndex: inIndex})
		}
		checkpointTx.Outputs[0].TaprootTapTree = encodedTapTree

		var b64checkpointTx string
		b64checkpointTx, err = checkpointTx.B64Encode()
		if err != nil {
			return nil, errors.INTERNAL_ERROR.New("something went wrong").WithInternalCause(
				fmt.Errorf("failed to encode checkpoint tx %s: %w", checkpointTxid, err),
			)
		}

		finalCheckpointTxsMap[checkpointTxid] = b64checkpointTx
	}

	var event domain.Event
	event, err = offchainTx.Finalize(finalCheckpointTxsMap)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("failed to finalize offchain tx %s: %w", txid, err)
	}
	return event, nil
}

func (s *service) GetPendingOffchainTxs(
	ctx context.Context, proof intent.Proof, message intent.GetPendingTxMessage,
) ([]AcceptedOffchainTx, errors.Error) {
	if message.ExpireAt > 0 {
		expireAt := time.Unix(message.ExpireAt, 0)
		if time.Now().After(expireAt) {
			return nil, errors.INVALID_INTENT_TIMERANGE.New("proof of ownership expired").
				WithMetadata(errors.IntentTimeRangeMetadata{
					ValidAt:  0,
					ExpireAt: message.ExpireAt,
					Now:      time.Now().Unix(),
				})
		}
	}

	settings, err := s.cache.Settings().Get(ctx)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("failed to get settings: %w", err)
	}

	encodedMessage, err := message.Encode()
	if err != nil {
		return nil, errors.INVALID_INTENT_MESSAGE.New("failed to encode message: %w", err).
			WithMetadata(errors.InvalidIntentMessageMetadata{Message: message.BaseMessage})
	}

	if _, err := s.verifyAndSignIntentProof(ctx, &proof, encodedMessage, settings); err != nil {
		return nil, err
	}

	outpoints := proof.GetOutpoints()
	proofTxid := proof.UnsignedTx.TxID()

	vtxoOutpoints := make([]domain.Outpoint, 0, len(outpoints))
	for _, outpoint := range outpoints {
		vtxoOutpoints = append(vtxoOutpoints, domain.Outpoint{
			Txid: outpoint.Hash.String(),
			VOut: outpoint.Index,
		})
	}

	vtxos, err := s.repoManager.Vtxos().GetPendingSpentVtxosWithOutpoints(ctx, vtxoOutpoints)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("failed to get vtxos: %w", err)
	}

	if len(vtxos) <= 0 {
		return nil, nil
	}

	vtxosMap := make(map[string]domain.Vtxo)
	for _, vtxo := range vtxos {
		vtxosMap[vtxo.Outpoint.String()] = vtxo
	}

	for i, outpoint := range outpoints {
		psbtInput := proof.Inputs[i+1]

		vtxoOutpoint := domain.Outpoint{
			Txid: outpoint.Hash.String(),
			VOut: outpoint.Index,
		}

		vtxo, ok := vtxosMap[vtxoOutpoint.String()]
		if !ok {
			continue
		}

		if psbtInput.WitnessUtxo.Value != int64(vtxo.Amount) {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"invalid witness utxo value: got %d expected %d",
				psbtInput.WitnessUtxo.Value,
				vtxo.Amount,
			).WithMetadata(errors.InputMetadata{Txid: proofTxid, InputIndex: i + 1})
		}

		pubkeyBytes, err := hex.DecodeString(vtxo.PubKey)
		if err != nil {
			return nil, errors.INTERNAL_ERROR.New("failed to decode vtxo pubkey: %w", err).
				WithMetadata(map[string]any{
					"vtxo_pubkey": vtxo.PubKey,
				})
		}

		pubkey, err := schnorr.ParsePubKey(pubkeyBytes)
		if err != nil {
			return nil, errors.INTERNAL_ERROR.New("failed to parse vtxo pubkey: %w", err).
				WithMetadata(map[string]any{
					"vtxo_pubkey": vtxo.PubKey,
				})
		}

		pkScript, err := script.P2TRScript(pubkey)
		if err != nil {
			return nil, errors.INTERNAL_ERROR.New(
				"failed to compute P2TR script from vtxo pubkey: %w", err,
			).WithMetadata(map[string]any{
				"vtxo_pubkey": vtxo.PubKey,
			})
		}

		if !bytes.Equal(pkScript, psbtInput.WitnessUtxo.PkScript) {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"invalid witness utxo script: got %x expected %x",
				psbtInput.WitnessUtxo.PkScript,
				pkScript,
			).WithMetadata(errors.InputMetadata{Txid: proofTxid, InputIndex: i + 1})
		}
	}

	// intent is valid, we can retrieve the pending offchain transactions for each outpoints

	acceptedOffchainTxs := make([]AcceptedOffchainTx, 0, len(vtxos))
	seen := make(map[string]struct{})
	offchainTxRepo := s.repoManager.OffchainTxs()

	// TODO optimization: filter the vtxos where vtxo.ArkTxid outputs does not exist in DB
	for _, vtxo := range vtxos {
		if len(vtxo.ArkTxid) == 0 {
			continue
		}

		if _, ok := seen[vtxo.ArkTxid]; ok {
			continue
		}

		offchainTx, err := offchainTxRepo.GetOffchainTx(ctx, vtxo.ArkTxid)
		if err != nil {
			log.WithError(err).Errorf("failed to get offchain tx %s", vtxo.ArkTxid)
			continue
		}

		seen[vtxo.ArkTxid] = struct{}{}
		acceptedOffchainTxs = append(acceptedOffchainTxs, AcceptedOffchainTx{
			TxId:                offchainTx.ArkTxid,
			FinalArkTx:          offchainTx.ArkTx,
			SignedCheckpointTxs: offchainTx.CheckpointTxsList(),
		})
	}

	return acceptedOffchainTxs, nil
}

func (s *service) RegisterIntent(
	ctx context.Context, proof intent.Proof, message intent.RegisterMessage,
) (string, errors.Error) {
	// the vtxo to swap for new ones, require forfeit transactions
	vtxoInputs := make([]domain.Vtxo, 0)
	// assets inputs map by input index
	assetInputs := make(map[int][]domain.AssetDenomination)
	// the boarding utxos to add in the commitment tx
	boardingUtxos := make([]boardingIntentInput, 0)

	if err := blockchain.CheckTransactionSanity(btcutil.NewTx(proof.UnsignedTx)); err != nil {
		return "", errors.INVALID_INTENT_PROOF.Wrap(err)
	}

	if proof.Inputs[0].WitnessUtxo == nil {
		return "", errors.INVALID_INTENT_PROOF.New("missing witness utxo for input 0")
	}

	if proof.Inputs[0].WitnessUtxo.Value != 0 {
		return "", errors.INVALID_INTENT_PROOF.New("value of BIP322 proof input 0 must be zero")
	}

	sumOfInputs := int64(0)
	for i, input := range proof.Inputs {
		if input.WitnessUtxo == nil {
			return "", errors.INVALID_INTENT_PROOF.New("missing witness utxo for input %d", i)
		}
		sumOfInputs += int64(input.WitnessUtxo.Value)
	}

	sumOfOutputs := int64(0)
	for _, output := range proof.UnsignedTx.TxOut {
		sumOfOutputs += int64(output.Value)
	}

	if sumOfOutputs > sumOfInputs {
		return "", errors.INVALID_INTENT_PROOF.New(
			"sum(outputs) greater than sum(inputs) (%d > %d)",
			sumOfOutputs,
			sumOfInputs,
		)
	}

	outpoints := proof.GetOutpoints()
	if len(outpoints) == 0 {
		return "", errors.INVALID_INTENT_PSBT.New("proof misses inputs").
			WithMetadata(errors.PsbtMetadata{Tx: proof.UnsignedTx.TxID()})
	}

	now := time.Now()
	if message.ValidAt > 0 {
		validAt := time.Unix(message.ValidAt, 0)
		if now.Before(validAt) {
			return "", errors.INVALID_INTENT_TIMERANGE.New("proof of ownership not yet valid").
				WithMetadata(errors.IntentTimeRangeMetadata{
					ValidAt:  message.ValidAt,
					ExpireAt: message.ExpireAt,
					Now:      now.Unix(),
				})
		}
	}

	if message.ExpireAt > 0 {
		expireAt := time.Unix(message.ExpireAt, 0)
		if now.After(expireAt) {
			return "", errors.INVALID_INTENT_TIMERANGE.New("proof of ownership expired").
				WithMetadata(errors.IntentTimeRangeMetadata{
					ValidAt:  message.ValidAt,
					ExpireAt: message.ExpireAt,
					Now:      now.Unix(),
				})
		}
	}

	proofTxid := proof.UnsignedTx.TxID()

	settings, err := s.cache.Settings().Get(ctx)
	if err != nil {
		return "", errors.INTERNAL_ERROR.New("failed to get settings: %w", err)
	}

	encodedMessage, err := message.Encode()
	if err != nil {
		return "", errors.INVALID_INTENT_MESSAGE.New("failed to encode message: %w", err).
			WithMetadata(errors.InvalidIntentMessageMetadata{Message: message.BaseMessage})
	}

	encodedProof, appErr := s.verifyAndSignIntentProof(ctx, &proof, encodedMessage, settings)
	if appErr != nil {
		return "", appErr
	}
	arkadeHashes, hashErr := tweakHashes(&proof.Packet)
	if hashErr != nil {
		return "", errors.INVALID_INTENT_PROOF.Wrap(hashErr).
			WithMetadata(errors.InvalidIntentProofMetadata{
				Proof:   encodedProof,
				Message: encodedMessage,
			})
	}

	seenOutpoints := make(map[wire.OutPoint]struct{})
	for _, outpoint := range outpoints {
		if _, ok := seenOutpoints[outpoint]; ok {
			return "", errors.INVALID_INTENT_PROOF.New(
				"duplicated input %s", outpoint.String(),
			).WithMetadata(errors.InvalidIntentProofMetadata{
				Proof:   encodedProof,
				Message: encodedMessage,
			})
		}
		seenOutpoints[outpoint] = struct{}{}
	}

	banThreshold := settings.BanThreshold
	settlementMinExpiryGap := settings.SettlementMinExpiryGap
	maxTxWeight := settings.MaxTxWeight
	utxoMinAmount := settings.UtxoMinAmount
	utxoMaxAmount := settings.UtxoMaxAmount
	vtxoMaxAmount := settings.VtxoMaxAmount
	dustAmount := settings.DustAmount
	network := settings.Network
	maxAssetsPerVtxo := settings.MaxAssetsPerVtxo()

	// Held from here, the first read of an input, to the push that claims it.
	// A batch cannot release the claims that refuse these inputs in between, so
	// what is read here is still true at the push.
	s.batchSessions.beginRegistration()
	defer s.batchSessions.endRegistration()

	// The reads below cover every input at once, so this section, which the next
	// batch waits on, does not grow a round trip per input.
	inputOutpoints := make([]domain.Outpoint, 0, len(outpoints))
	for _, outpoint := range outpoints {
		inputOutpoints = append(inputOutpoints, domain.Outpoint{
			Txid: outpoint.Hash.String(), VOut: outpoint.Index,
		})
	}

	alreadySpentVtxos, err := s.cache.OffchainTxs().IncludesAny(ctx, inputOutpoints)
	if err != nil {
		return "", errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(
				fmt.Errorf("failed to check spent status of inputs against tx in cache: %w", err),
			).
			WithMetadata(map[string]any{
				"vtxos": inputOutpoints,
			})
	}
	if len(alreadySpentVtxos) > 0 {
		outpoints := make([]string, 0, len(alreadySpentVtxos))
		for _, vtxo := range alreadySpentVtxos {
			outpoints = append(outpoints, vtxo.String())
		}
		return "", errors.VTXO_ALREADY_SPENT.New("vtxo(s) already spent").
			WithMetadata(errors.VtxoMetadata{VtxoOutpoints: outpoints})
	}

	indexedVtxos := make(map[domain.Outpoint]domain.Vtxo)
	found, err := s.repoManager.Vtxos().GetVtxos(ctx, inputOutpoints)
	if err != nil {
		return "", errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(
				fmt.Errorf("failed to get vtxo from db for requested intent: %w", err),
			).
			WithMetadata(map[string]any{
				"vtxos": inputOutpoints,
			})
	}
	for _, vtxo := range found {
		indexedVtxos[vtxo.Outpoint] = vtxo
	}

	bannedCandidates := make([]banCandidate, 0, len(outpoints))
	inputTapscripts := make(map[wire.OutPoint][]string, len(outpoints))
	for i, outpoint := range outpoints {
		vtxoOutpoint := domain.Outpoint{
			Txid: outpoint.Hash.String(),
			VOut: outpoint.Index,
		}

		// we ignore error cause sometimes the taproot tree is not required
		taptreeFields, _ := txutils.GetArkPsbtFields(
			&proof.Packet, i+1, txutils.VtxoTaprootTreeField,
		)
		tapscripts := make([]string, 0)
		if len(taptreeFields) > 0 {
			tapscripts = taptreeFields[0]
		}
		inputTapscripts[outpoint] = tapscripts

		// A known vtxo is checked by the script stored for it. Its taptree comes from
		// the client, can be missing or a note script, and is only matched to that
		// script when the vtxo needs a forfeit.
		if vtxo, ok := indexedVtxos[vtxoOutpoint]; ok {
			bannedCandidates = append(
				bannedCandidates, banCandidate{outpoint: vtxoOutpoint, script: vtxo},
			)
			continue
		}
		input := ports.Input{Outpoint: vtxoOutpoint, Tapscripts: tapscripts}
		// A boarding input whose taptree gives no script is refused later as an
		// invalid script, so there is no script to check for a ban.
		if _, err := input.OutputScript(); err != nil {
			continue
		}
		bannedCandidates = append(bannedCandidates, banCandidate{
			outpoint: vtxoOutpoint,
			script:   input,
		})
	}

	bans, err := s.checkIfBanned(ctx, banThreshold, bannedCandidates)
	if err != nil {
		return "", errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf("failed to check for banned vtxos: %w", err)).
			WithMetadata(map[string]any{"vtxos": inputOutpoints})
	}
	if len(bans) > 0 {
		return "", vtxoBannedError(bans)
	}

	for i, outpoint := range outpoints {
		vtxoOutpoint := domain.Outpoint{
			Txid: outpoint.Hash.String(),
			VOut: outpoint.Index,
		}

		psbtInput := proof.Inputs[i+1]

		tapscripts := inputTapscripts[outpoint]

		locktime, locktimeDisabled := arklib.BIP68DecodeSequence(
			proof.UnsignedTx.TxIn[i+1].Sequence,
		)

		vtxo, registered := indexedVtxos[vtxoOutpoint]
		if !registered {
			// reject if intent specifies onchain outputs and boarding inputs
			if len(message.OnchainOutputIndexes) > 0 {
				return "", errors.INVALID_INTENT_PROOF.New(
					"cannot include onchain inputs and outputs",
				).WithMetadata(errors.InvalidIntentProofMetadata{
					Proof:   encodedProof,
					Message: encodedMessage,
				})
			}

			input := ports.Input{
				Outpoint:   vtxoOutpoint,
				Tapscripts: tapscripts,
			}

			boardingUtxos = append(boardingUtxos, boardingIntentInput{
				Input:            input,
				locktime:         locktime,
				locktimeDisabled: locktimeDisabled,
				witnessUtxo:      psbtInput.WitnessUtxo,
				arkadeHashes:     arkadeHashes[i+1],
			})

			continue
		}

		if vtxo.Spent {
			return "", errors.VTXO_ALREADY_SPENT.New(
				"input %s already spent", vtxo.Outpoint.String(),
			).WithMetadata(errors.VtxoMetadata{VtxoOutpoints: []string{vtxo.Outpoint.String()}})
		}

		if vtxo.Unrolled {
			// Allow unrolled VTXO to rejoin batch as a boarding input
			// (validated later in processBoardingInputs via validateBoardingInput)
			boardingUtxos = append(boardingUtxos, boardingIntentInput{
				Input:            ports.Input{Outpoint: vtxoOutpoint, Tapscripts: tapscripts},
				locktime:         locktime,
				locktimeDisabled: locktimeDisabled,
				witnessUtxo:      psbtInput.WitnessUtxo,
				isUnrolledVtxo:   true,
				arkadeHashes:     arkadeHashes[i+1],
			})

			// Also add to vtxoInputs for state tracking (settled after batch finalization)
			vtxoInputs = append(vtxoInputs, vtxo)
			if len(vtxo.Assets) > 0 {
				assetInputs[i+1] = vtxo.Assets
			}

			continue
		}

		if settlementMinExpiryGap > 0 && !vtxo.Swept {
			// reject if expires after now + settlementMinExpiryGap
			expiresAt := time.Unix(vtxo.ExpiresAt, 0)
			limit := time.Now().Add(settlementMinExpiryGap)
			if expiresAt.After(limit) {
				return "", errors.INVALID_PSBT_INPUT.New(
					"vtxo %s expires after %s (minExpiryGap: %s)",
					vtxo.Outpoint.String(), limit, settlementMinExpiryGap,
				).WithMetadata(errors.InputMetadata{
					Txid:       proofTxid,
					InputIndex: int(outpoint.Index),
				})
			}
		}

		if psbtInput.WitnessUtxo.Value != int64(vtxo.Amount) {
			return "", errors.INVALID_PSBT_INPUT.New(
				"witness utxo value mismatch: got %d expected %d",
				psbtInput.WitnessUtxo.Value, vtxo.Amount,
			).WithMetadata(errors.InputMetadata{
				Txid:       proofTxid,
				InputIndex: int(outpoint.Index),
			})
		}

		pubkeyBytes, err := hex.DecodeString(vtxo.PubKey)
		if err != nil {
			return "", errors.INTERNAL_ERROR.New("failed to decode script pubkey: %w", err).
				WithMetadata(map[string]any{
					"vtxo_pubkey": vtxo.PubKey,
				})
		}

		pubkey, err := schnorr.ParsePubKey(pubkeyBytes)
		if err != nil {
			return "", errors.INTERNAL_ERROR.New("failed to parse pubkey: %w", err).
				WithMetadata(map[string]any{
					"vtxo_pubkey": vtxo.PubKey,
				})
		}

		pkScript, err := script.P2TRScript(pubkey)
		if err != nil {
			return "", errors.INTERNAL_ERROR.New(
				"failed to compute P2TR script from vtxo pubkey: %w", err,
			).WithMetadata(map[string]any{"vtxo_pubkey": vtxo.PubKey})
		}

		if !bytes.Equal(pkScript, psbtInput.WitnessUtxo.PkScript) {
			return "", errors.INVALID_PSBT_INPUT.New(
				"invalid witness utxo script: got %x expected %x",
				psbtInput.WitnessUtxo.PkScript, pkScript,
			).WithMetadata(errors.InputMetadata{
				Txid:       proofTxid,
				InputIndex: int(outpoint.Index),
			})
		}

		// validate timelocks
		if leaf := psbtInput.TaprootLeafScript[0].Script; !script.IsNoteClosureScript(leaf) {
			closure, err := script.DecodeClosure(leaf)
			if err != nil {
				return "", errors.INVALID_PSBT_INPUT.Wrap(err).
					WithMetadata(errors.InputMetadata{Txid: proofTxid, InputIndex: i + 1})
			}
			if err := s.verifyClosureNotLocked(ctx, closure); err != nil {
				return "", err
			}
		}

		// validation is required only in case the vtxo can be unrolled = requires a forfeit transaction
		if vtxo.RequiresForfeit() {
			vtxoTapKey, err := vtxo.TapKey()
			if err != nil {
				return "", errors.INTERNAL_ERROR.New("failed to get taproot key: %w", err).
					WithMetadata(map[string]any{
						"vtxo_pubkey": vtxo.PubKey,
					})
			}
			if len(tapscripts) == 0 {
				return "", errors.INVALID_PSBT_INPUT.New("missing taptree for input %d", outpoint).
					WithMetadata(errors.InputMetadata{
						Txid:       proofTxid,
						InputIndex: int(outpoint.Index),
					})
			}
			if err := s.validateVtxoInput(
				tapscripts, vtxoTapKey, vtxo.CreatedAt, proofTxid, i+1, *settings,
				arkadeHashes[i+1],
			); err != nil {
				return "", err
			}
		}

		vtxoInputs = append(vtxoInputs, vtxo)
		if len(vtxo.Assets) > 0 {
			assetInputs[i+1] = vtxo.Assets
		}
	}

	signedProofPtx, err := psbt.NewFromRawBytes(strings.NewReader(encodedProof), true)
	if err != nil {
		return "", errors.INTERNAL_ERROR.New("failed to create psbt from signed proof: %w", err).
			WithMetadata(map[string]any{
				"signed_proof": encodedProof,
			})
	}

	finalizedProofTx, err := intent.Proof{
		Packet: *signedProofPtx,
	}.FinalizeAndExtract(allSignerPubkeys(settings)...)
	if err != nil {
		return "", errors.INTERNAL_ERROR.New("failed to finalize proof: %w", err).
			WithMetadata(map[string]any{
				"proof": proof.UnsignedTx.TxID(),
			})
	}
	weight := computeWeight(finalizedProofTx)
	if weight > maxTxWeight {
		return "", errors.TX_TOO_LARGE.New("proof weight is too high: %d", weight).
			WithMetadata(errors.TxTooLargeMetadata{
				Weight:    int(weight),
				MaxWeight: int(maxTxWeight),
			})
	}

	// reject if proof does not specify outputs
	// TODO remove if blinded credentials are supported
	if !proof.ContainsOutputs() {
		return "", errors.INVALID_INTENT_PROOF.New("proof does not contain outputs").
			WithMetadata(errors.InvalidIntentProofMetadata{
				Proof:   encodedProof,
				Message: encodedMessage,
			})
	}

	hasOffChainReceiver := false
	receivers := make([]domain.Receiver, 0)
	onchainOutputs := make([]wire.TxOut, 0)
	offchainOutputs := make([]wire.TxOut, 0)
	ext := make(extension.Extension, 0)

	for outputIndex, output := range proof.UnsignedTx.TxOut {
		if extension.IsExtension(output.PkScript) {
			if len(ext) > 0 {
				return "", errors.INVALID_INTENT_PSBT.New(
					"intent proof has several extension outputs",
				)
			}

			if output.Value != 0 {
				return "", errors.INVALID_INTENT_PSBT.New(
					"extension output #%d has non-zero value (%d)",
					outputIndex, output.Value,
				)
			}

			ext, err = extension.NewExtensionFromBytes(output.PkScript)
			if err != nil {
				return "", errors.INVALID_INTENT_PROOF.New(
					"invalid extension output %x",
					output.PkScript,
				)
			}
			continue
		}

		amount := uint64(output.Value)
		rcv := domain.Receiver{
			Amount: amount,
		}

		isOnchainOutput := slices.Contains(message.OnchainOutputIndexes, outputIndex)
		if isOnchainOutput {
			if utxoMaxAmount >= 0 {
				if amount > uint64(utxoMaxAmount) {
					return "", errors.AMOUNT_TOO_HIGH.New(
						"output %d amount is higher than max utxo amount: %d",
						outputIndex,
						utxoMaxAmount,
					).WithMetadata(errors.AmountTooHighMetadata{
						OutputIndex: outputIndex,
						Amount:      int(amount),
						MaxAmount:   int(utxoMaxAmount),
					})
				}
			}
			if amount < uint64(utxoMinAmount) {
				return "", errors.AMOUNT_TOO_LOW.New(
					"output %d amount is lower than min utxo amount: %d",
					outputIndex,
					utxoMinAmount,
				).WithMetadata(errors.AmountTooLowMetadata{
					OutputIndex: outputIndex,
					Amount:      int(amount),
					MinAmount:   int(utxoMinAmount),
				})
			}

			chainParams := chainParams(network)
			if chainParams == nil {
				return "", errors.INTERNAL_ERROR.New("unsupported network: %s", network.Name).
					WithMetadata(map[string]any{"network": network.Name})
			}
			scriptType, addrs, _, err := txscript.ExtractPkScriptAddrs(
				output.PkScript, chainParams,
			)
			if err != nil {
				return "", errors.INVALID_PKSCRIPT.New(
					"failed to get onchain address from script of output %d: %w", outputIndex, err,
				).WithMetadata(errors.InvalidPkScriptMetadata{
					Script: hex.EncodeToString(output.PkScript),
				})
			}

			if len(addrs) == 0 {
				return "", errors.INVALID_PKSCRIPT.New(
					"invalid script type for output %d: %s", outputIndex, scriptType,
				).WithMetadata(errors.InvalidPkScriptMetadata{
					Script: hex.EncodeToString(output.PkScript),
				})
			}

			//  reject any unknown or insuported script supported by the txscript package
			switch scriptType {
			case txscript.PubKeyHashTy, txscript.ScriptHashTy,
				txscript.WitnessV0PubKeyHashTy, txscript.WitnessV0ScriptHashTy,
				txscript.WitnessV1TaprootTy:
			default:
				return "", errors.INVALID_PKSCRIPT.New(
					"unsupported script type for output %d: %s", outputIndex, scriptType,
				).WithMetadata(errors.InvalidPkScriptMetadata{
					Script: hex.EncodeToString(output.PkScript),
				})
			}

			rcv.OnchainAddress = addrs[0].EncodeAddress()
			onchainOutputs = append(onchainOutputs, *output)
		} else {
			if vtxoMaxAmount >= 0 {
				if amount > uint64(vtxoMaxAmount) {
					return "", errors.AMOUNT_TOO_HIGH.New(
						"output %d amount is higher than max vtxo amount: %d",
						outputIndex, vtxoMaxAmount,
					).WithMetadata(errors.AmountTooHighMetadata{
						OutputIndex: outputIndex,
						Amount:      int(amount),
						MaxAmount:   int(vtxoMaxAmount),
					})
				}
			}
			if amount < dustAmount {
				return "", errors.AMOUNT_TOO_LOW.New(
					"output %d amount is lower than min vtxo amount: %d",
					outputIndex, dustAmount,
				).WithMetadata(errors.AmountTooLowMetadata{
					OutputIndex: outputIndex,
					Amount:      int(amount),
					MinAmount:   int(dustAmount),
				})
			}

			// offchain outputs must be taproot scripts, the receiver pubkey is
			// read from the script
			if txscript.GetScriptClass(output.PkScript) != txscript.WitnessV1TaprootTy {
				return "", errors.INVALID_PKSCRIPT.New(
					"invalid script type for output %d: not a taproot pkscript", outputIndex,
				).WithMetadata(errors.InvalidPkScriptMetadata{
					Script: hex.EncodeToString(output.PkScript),
				})
			}

			// the check above only looks at the shape of the script, so the 32 bytes it carries
			// can still be off the curve. The batch builder parses them as an x-only key and
			// fails the whole round if it cannot, so reject them here instead.
			if _, err := schnorr.ParsePubKey(output.PkScript[2:]); err != nil {
				return "", errors.INVALID_PKSCRIPT.New(
					"output %d carries an invalid taproot key: %s", outputIndex, err,
				).WithMetadata(errors.InvalidPkScriptMetadata{
					Script: hex.EncodeToString(output.PkScript),
				})
			}

			hasOffChainReceiver = true
			rcv.PubKey = hex.EncodeToString(output.PkScript[2:])
			offchainOutputs = append(offchainOutputs, *output)
		}

		receivers = append(receivers, rcv)
	}

	if hasOffChainReceiver {
		if len(message.CosignersPublicKeys) == 0 {
			return "", errors.INVALID_INTENT_MESSAGE.New(
				"CosignersPublicKeys is required in intent message",
			).WithMetadata(errors.InvalidIntentMessageMetadata{
				Message: message.BaseMessage,
			})
		}

		// check if the operator pubkey has been set as cosigner. Keys are compared by x-only
		// form because the tree dedups cosigners that way, merging any other encoding of the
		// operator key with the operator's own.
		operatorXOnly := schnorr.SerializePubKey(s.operatorPubkey)
		for _, pubkey := range message.CosignersPublicKeys {
			buf, err := hex.DecodeString(pubkey)
			var cosigner *btcec.PublicKey
			if err == nil {
				cosigner, err = btcec.ParsePubKey(buf)
			}
			if err != nil {
				return "", errors.INVALID_INTENT_MESSAGE.New(
					"invalid cosigner pubkey %s: %s", pubkey, err,
				).WithMetadata(errors.InvalidIntentMessageMetadata{
					Message: message.BaseMessage,
				})
			}
			if bytes.Equal(schnorr.SerializePubKey(cosigner), operatorXOnly) {
				return "", errors.INVALID_INTENT_MESSAGE.New(
					"invalid cosigner pubkeys: %x is used by us", pubkey,
				).WithMetadata(errors.InvalidIntentMessageMetadata{
					Message: message.BaseMessage,
				})
			}
		}
	}

	// validate assets
	if err := s.validateAssetTransaction(
		ctx, proof.UnsignedTx, ext, assetInputs, maxAssetsPerVtxo,
	); err != nil {
		return "", err
	}

	leafTxExtension := ""
	if len(ext) > 0 {
		intentAssetPacket := ext.GetAssetPacket()
		// disable issuance in settlement
		if hasIssuance(intentAssetPacket) {
			return "", errors.INVALID_INTENT_PROOF.New("intent contains asset issuance").
				WithMetadata(errors.InvalidIntentProofMetadata{
					Proof:   encodedProof,
					Message: encodedMessage,
				})
		}

		// rebuild the batch leaf extension from the intent extension packets
		// copy all intent packets to batch leaf except the asset packet : transform it as input type "intent"
		leafExtension := make(extension.Extension, 0, len(ext))
		for _, pkt := range ext {
			if ap, ok := pkt.(asset.Packet); ok {
				leafAssetPacket := ap.LeafTxPacket(proof.UnsignedTx.TxHash())
				leafExtension = append(leafExtension, leafAssetPacket)
				continue
			}
			leafExtension = append(leafExtension, pkt)
		}

		leafExtScript, err := leafExtension.Serialize()
		if err != nil {
			return "", errors.INTERNAL_ERROR.New("failed to serialize leaf extension: %w", err).
				WithMetadata(map[string]any{
					"proof":   encodedProof,
					"message": encodedMessage,
				})
		}
		leafTxExtension = hex.EncodeToString(leafExtScript)
	}

	intent, err := domain.NewIntent(
		proofTxid, encodedProof, encodedMessage, vtxoInputs, leafTxExtension,
	)
	if err != nil {
		return "", errors.INTERNAL_ERROR.New("failed to create intent: %w", err).
			WithMetadata(map[string]any{
				"proof":       encodedProof,
				"message":     encodedMessage,
				"vtxo_inputs": vtxoInputs,
			})
	}

	if err := intent.AddReceivers(receivers); err != nil {
		return "", errors.INTERNAL_ERROR.New("failed to add receivers to intent: %w", err).
			WithMetadata(map[string]any{
				"receivers": receivers,
			})
	}

	fees, err := proof.Fees()
	if err != nil {
		return "", errors.INVALID_INTENT_PROOF.New("failed to compute intent fees: %w", err).
			WithMetadata(errors.InvalidIntentProofMetadata{
				Proof:   encodedProof,
				Message: encodedMessage,
			})
	}

	onchainInputs := make([]wire.TxOut, 0)
	for _, boardingInput := range boardingUtxos {
		onchainInputs = append(onchainInputs, *boardingInput.witnessUtxo)
	}

	// Filter out unrolled VTXOs from fee computation since they are already
	// counted as boarding/onchain inputs.
	feeVtxoInputs := make([]domain.Vtxo, 0, len(vtxoInputs))
	for _, v := range vtxoInputs {
		if !v.Unrolled {
			feeVtxoInputs = append(feeVtxoInputs, v)
		}
	}

	minFees, err := s.feeManager.ComputeIntentFees(
		ctx, onchainInputs, feeVtxoInputs, onchainOutputs, offchainOutputs,
	)
	if err != nil {
		return "", errors.INTERNAL_ERROR.New("failed to get intent fees: %w", err).
			WithMetadata(map[string]any{
				"boarding_inputs":  boardingUtxos,
				"vtxo_inputs":      vtxoInputs,
				"onchain_outputs":  onchainOutputs,
				"offchain_outputs": offchainOutputs,
			})
	}

	if fees < minFees {
		return "", errors.INTENT_INSUFFICIENT_FEE.New("got %d min expected %d", fees, minFees).
			WithMetadata(errors.IntentInsufficientFeeMetadata{
				MinFee:    int(minFees),
				ActualFee: int(fees),
			})
	}

	boardingInputs := make([]ports.BoardingInput, 0)

	if len(boardingUtxos) > 0 {
		var err errors.Error
		boardingInputs, err = s.processBoardingInputs(ctx, intent.Id, boardingUtxos, *settings)
		if err != nil {
			return "", err
		}

		// Hold the lock until the intent is pushed, so a cosign request can't land between the
		// checks below and the push.
		s.cosignMu.Lock()
		defer s.cosignMu.Unlock()

		boardingOutpoints := make([]domain.Outpoint, 0, len(boardingInputs))
		for _, in := range boardingInputs {
			boardingOutpoints = append(boardingOutpoints, in.Outpoint)
		}

		// Ensure boarding inputs are not being cosigned with CosignOnchainTx at the same time.
		cosigningUtxos, cErr := s.cache.CosignedUtxos().IncludesAny(ctx, boardingOutpoints)
		if cErr != nil {
			return "", errors.INTERNAL_ERROR.New("something went wrong").
				WithInternalCause(fmt.Errorf(
					"failed to check boarding inputs against cosigned utxos cache: %w", cErr,
				))
		}
		if len(cosigningUtxos) > 0 {
			return "", errors.INVALID_PSBT_INPUT.New(
				"boarding input(s) being cosigned onchain: %s",
				strings.Join(toStrings(cosigningUtxos), ", "),
			).WithMetadata(errors.InputMetadata{Txid: proofTxid})
		}

		// Ensure boarding inputs are not already spent via CosignOnchainTx.
		cosignedUtxos, cErr := s.repoManager.CosignedUtxos().GetUtxos(ctx, boardingOutpoints)
		if cErr != nil {
			return "", errors.INTERNAL_ERROR.New("something went wrong").
				WithInternalCause(fmt.Errorf(
					"failed to check boarding inputs against cosigned utxos db: %w", cErr,
				))
		}
		if len(cosignedUtxos) > 0 {
			return "", errors.INVALID_PSBT_INPUT.New(
				"boarding input(s) already cosigned onchain: %s",
				strings.Join(toStrings(cosignedUtxos), ", "),
			).WithMetadata(errors.InputMetadata{Txid: proofTxid})
		}
	}

	s.offchainTxMu.Lock()
	defer s.offchainTxMu.Unlock()

	// Read again under the lock, so an offchain tx cannot land between the check
	// and the push.
	pushedOutpoints := make([]domain.Outpoint, 0, len(vtxoInputs))
	for _, vtxo := range vtxoInputs {
		pushedOutpoints = append(pushedOutpoints, vtxo.Outpoint)
	}
	alreadySpentVtxos, err = s.cache.OffchainTxs().IncludesAny(ctx, pushedOutpoints)
	if err != nil {
		return "", errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf(
				"failed to check again spent status of input against tx in cache: %w", err,
			))
	}
	if len(alreadySpentVtxos) > 0 {
		spendingOutpoints := make([]string, 0, len(alreadySpentVtxos))
		for _, outpoint := range alreadySpentVtxos {
			spendingOutpoints = append(spendingOutpoints, outpoint.String())
		}
		return "", errors.VTXO_ALREADY_SPENT.New(
			"registering intent with already spent vtxo(s) is not allowed",
		).WithMetadata(errors.VtxoMetadata{VtxoOutpoints: spendingOutpoints})
	}

	// An accepted offchain tx leaves the cache once its spent marks are in the db,
	// so the check above alone can miss it: read the inputs again.
	refreshedVtxos, err := s.repoManager.Vtxos().GetVtxos(ctx, pushedOutpoints)
	if err != nil {
		return "", errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(
				fmt.Errorf("failed to read again the inputs of the intent to push: %w", err),
			)
	}
	if len(refreshedVtxos) != len(pushedOutpoints) {
		gotVtxos := make([]string, 0, len(refreshedVtxos))
		for _, vtxo := range refreshedVtxos {
			gotVtxos = append(gotVtxos, vtxo.Outpoint.String())
		}
		return "", errors.VTXO_NOT_FOUND.New("some vtxos not found").
			WithMetadata(errors.VtxoNotFoundMetadata{
				VtxoOutpoints: toStrings(pushedOutpoints),
				GotVtxos:      gotVtxos,
			})
	}
	for _, vtxo := range refreshedVtxos {
		if vtxo.Spent {
			return "", errors.VTXO_ALREADY_SPENT.New(
				"input %s already spent", vtxo.Outpoint.String(),
			).WithMetadata(errors.VtxoMetadata{VtxoOutpoints: []string{vtxo.Outpoint.String()}})
		}
	}

	pendingCosignedUtxos, err := s.cache.CosignedUtxos().IncludesAny(ctx, pushedOutpoints)
	if err != nil {
		return "", errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf(
				"failed to check spent status of input against cosigned utxo cache: %w", err,
			))
	}
	if len(pendingCosignedUtxos) > 0 {
		cosignedOutpoints := make([]string, 0, len(pendingCosignedUtxos))
		for _, outpoint := range pendingCosignedUtxos {
			cosignedOutpoints = append(cosignedOutpoints, outpoint.String())
		}
		return "", errors.VTXO_ALREADY_SPENT.New(
			"registering intent with pending cosigned utxo(s) is not allowed",
		).WithMetadata(errors.VtxoMetadata{VtxoOutpoints: cosignedOutpoints})
	}

	cosignedUtxos, err := s.repoManager.CosignedUtxos().GetUtxos(ctx, pushedOutpoints)
	if err != nil {
		return "", errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf(
				"failed to check spent status of input against cosigned utxo repo: %w", err,
			))
	}
	if len(cosignedUtxos) > 0 {
		cosignedOutpoints := make([]string, 0, len(cosignedUtxos))
		for _, outpoint := range cosignedUtxos {
			cosignedOutpoints = append(cosignedOutpoints, outpoint.String())
		}
		return "", errors.VTXO_ALREADY_SPENT.New(
			"registering intent with cosigned utxo(s) is not allowed",
		).WithMetadata(errors.VtxoMetadata{VtxoOutpoints: cosignedOutpoints})
	}

	if err := s.cache.Intents().Push(
		ctx, *intent, boardingInputs, message.CosignersPublicKeys,
	); err != nil {
		return "", errors.INTERNAL_ERROR.New("failed to push intent: %w", err).
			WithMetadata(map[string]any{
				"intent":                intent,
				"boarding_inputs":       boardingInputs,
				"cosigners_public_keys": message.CosignersPublicKeys,
			})
	}

	return intent.Id, nil
}

func (s *service) ConfirmRegistration(ctx context.Context, intentId string) errors.Error {
	if !s.cache.ConfirmationSessions().Initialized(ctx) {
		return errors.CONFIRMATION_SESSION_NOT_STARTED.New("confirmation session not started")
	}

	if err := s.cache.ConfirmationSessions().Confirm(ctx, intentId); err != nil {
		return errors.INTERNAL_ERROR.New("failed to confirm intent: %w", err).
			WithMetadata(map[string]any{
				"intent_id": intentId,
			})
	}
	return nil
}

func (s *service) signForfeitConnectors(
	ctx context.Context, forfeitTxs []string,
) ([]domain.ForfeitTx, error) {
	signed := make([]domain.ForfeitTx, 0, len(forfeitTxs))
	for _, signedTx := range forfeitTxs {
		ptx, err := psbt.NewFromRawBytes(strings.NewReader(signedTx), true)
		if err != nil {
			return nil, fmt.Errorf("failed to parse signed forfeit tx: %w", err)
		}

		connectorIndexes := make([]int, 0, 1)
		for i, in := range ptx.Inputs {
			if len(in.TaprootLeafScript) > 0 {
				continue
			}
			if in.WitnessUtxo != nil &&
				bytes.Equal(in.WitnessUtxo.PkScript, txutils.ANCHOR_PKSCRIPT) {
				continue
			}
			connectorIndexes = append(connectorIndexes, i)
		}
		if len(connectorIndexes) > 0 {
			signedTx, err = s.wallet.SignTransactionTapscript(ctx, signedTx, connectorIndexes)
			if err != nil {
				return nil, fmt.Errorf("failed to sign forfeit connector input: %w", err)
			}
		}

		ptx, err = psbt.NewFromRawBytes(strings.NewReader(signedTx), true)
		if err != nil {
			return nil, fmt.Errorf("failed to parse signed forfeit tx: %w", err)
		}

		if !domain.ForfeitTxReadyToBroadcast(ptx) {
			return nil, fmt.Errorf("signed forfeit tx is not ready to broadcast")
		}

		signed = append(signed, domain.ForfeitTx{
			Txid: ptx.UnsignedTx.TxID(),
			Tx:   signedTx,
		})
	}
	return signed, nil
}

// operatorXOnlyKeys returns the x-only encoding of every signer key the operator
// signs forfeit txs with: the current one and any deprecated one still accepted.
func (s *service) operatorXOnlyKeys(ctx context.Context) ([][]byte, error) {
	settings, err := s.cache.Settings().Get(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get settings: %w", err)
	}
	if settings == nil {
		return nil, fmt.Errorf("settings not available")
	}

	keys := make([][]byte, 0, 1+len(settings.DeprecatedSignerPubkeys))
	if settings.SignerPubkey != nil {
		keys = append(keys, schnorr.SerializePubKey(settings.SignerPubkey))
	}
	for _, deprecated := range settings.DeprecatedSignerPubkeys {
		if deprecated.PubKey != nil {
			keys = append(keys, schnorr.SerializePubKey(deprecated.PubKey))
		}
	}
	// SignerPubkey is nillable, so an empty set is reachable. Callers use this to
	// reject forfeits carrying a signature under one of these keys, and an empty
	// set would make that check quietly pass everything, so fail instead. arkd
	// cannot sign a forfeit at all in this state.
	if len(keys) <= 0 {
		return nil, fmt.Errorf("no operator signer key available")
	}
	return keys, nil
}

func (s *service) verifyForfeitTx(b64 string, leaves *tweakedLeaves) error {
	ptx, err := psbt.NewFromRawBytes(strings.NewReader(b64), true)
	if err != nil {
		return fmt.Errorf("malformed forfeit psbt")
	}
	for i, in := range ptx.UnsignedTx.TxIn {
		if _, err := leaves.check(in.PreviousOutPoint, ptx.Inputs[i]); err != nil {
			return err
		}
	}
	valid, _, err := s.builder.VerifyVtxoTapscriptSigs(b64, false, leaves.keys...)
	if err != nil {
		return fmt.Errorf(
			"failed to verify signatures of forfeit tx %s: %w", ptx.UnsignedTx.TxID(), err,
		)
	}
	if !valid {
		return fmt.Errorf("forfeit tx %s carries an invalid signature", ptx.UnsignedTx.TxID())
	}
	return nil
}

func (s *service) getVtxoExpiries(
	ctx context.Context, outpoints []wire.OutPoint,
) (map[wire.OutPoint]int64, errors.Error) {
	expiries := make(map[wire.OutPoint]int64, len(outpoints))
	if len(outpoints) == 0 {
		return expiries, nil
	}

	keys := make([]domain.Outpoint, 0, len(outpoints))
	for _, outpoint := range outpoints {
		keys = append(keys, domain.Outpoint{Txid: outpoint.Hash.String(), VOut: outpoint.Index})
	}
	vtxos, err := s.repoManager.Vtxos().GetVtxos(ctx, keys)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf("failed to get vtxos: %w", err))
	}
	expiries, err = vtxosExpiries(vtxos)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf("failed to parse vtxo outpoints: %w", err))
	}

	missing := make([]string, 0)
	for _, outpoint := range outpoints {
		if _, ok := expiries[outpoint]; !ok {
			missing = append(missing, outpoint.String())
		}
	}
	if len(missing) > 0 {
		return nil, errors.VTXO_NOT_FOUND.New("vtxos not found: %v", missing).
			WithMetadata(errors.VtxoNotFoundMetadata{VtxoOutpoints: missing})
	}
	return expiries, nil
}

func (s *service) SubmitForfeitTxs(ctx context.Context, forfeitTxs []string) errors.Error {
	if len(forfeitTxs) <= 0 {
		return nil
	}

	operatorKeys, keysErr := s.operatorXOnlyKeys(ctx)
	if keysErr != nil {
		return errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf("failed to get operator signer keys: %w", keysErr))
	}

	for _, b64 := range forfeitTxs {
		forfeitPtx, err := psbt.NewFromRawBytes(strings.NewReader(b64), true)
		if err != nil {
			return errors.INVALID_FORFEIT_TXS.New("malformed forfeit psbt")
		}

		if err := blockchain.CheckTransactionSanity(
			btcutil.NewTx(forfeitPtx.UnsignedTx),
		); err != nil {
			return errors.INVALID_FORFEIT_TXS.Wrap(err)
		}

		if domain.ForfeitTxCarriesOperatorSignature(forfeitPtx, operatorKeys) {
			return errors.INVALID_FORFEIT_TXS.New(
				"forfeit tx %s carries a signature reserved to the operator",
				forfeitPtx.UnsignedTx.TxID(),
			)
		}
	}

	round, err := s.cache.CurrentRound().Get(ctx)
	if err != nil {
		log.WithError(err).Error("failed to get current round from cache")
		return errors.INTERNAL_ERROR.New("something went wrong")
	}
	leaves, appErr := s.tweakedLeaves(ctx, round)
	if appErr != nil {
		return appErr
	}

	verifyForfeit := func(b64 string) errors.Error {
		if err := s.verifyForfeitTx(b64, leaves); err != nil {
			return errors.INVALID_FORFEIT_TXS.New("%s", err).
				WithMetadata(errors.InvalidForfeitTxsMetadata{ForfeitTxs: forfeitTxs})
		}
		return nil
	}

	nbWorkers := min(runtime.NumCPU(), len(forfeitTxs))
	jobs := make(chan string, len(forfeitTxs))
	done := make(chan struct{})
	var stopOnce sync.Once
	var verificationErr errors.Error

	wg := sync.WaitGroup{}
	wg.Add(nbWorkers)

	for range nbWorkers {
		go func() {
			defer wg.Done()
			for b64 := range jobs {
				// exit if done is closed otherwise default lets this verification proceed
				select {
				case <-done:
					return
				default:
				}
				if err := verifyForfeit(b64); err != nil {
					stopOnce.Do(func() {
						verificationErr = err
						close(done)
					})
					return
				}
			}
		}()
	}

	for _, b64 := range forfeitTxs {
		jobs <- b64
	}
	close(jobs)
	wg.Wait()
	if verificationErr != nil {
		return verificationErr
	}

	round, err = s.cache.CurrentRound().Get(ctx)
	if err != nil {
		return errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf("failed to get current round from cache: %w", err))
	}

	// TODO move forfeit validation outside of ports.LiveStore
	if err := s.cache.ForfeitTxs().Sign(ctx, forfeitTxs); err != nil {
		return errors.INVALID_FORFEIT_TXS.New("failed to sign forfeit txs: %w", err).
			WithMetadata(errors.InvalidForfeitTxsMetadata{ForfeitTxs: forfeitTxs})
	}

	go s.checkForfeitsAndBoardingSigsSent(context.WithoutCancel(ctx), round.CommitmentTxid)

	return nil
}

func (s *service) SignCommitmentTx(ctx context.Context, signedCommitmentTx string) errors.Error {
	// we do not need to acquire the lock here because commitmentTx is only used to compute the signature hashes
	// thus it is safe to read it without the lock because we rely ony on WitnessUtxo fields
	round, err := s.cache.CurrentRound().Get(ctx)
	if err != nil {
		return errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf("failed to get current round from cache: %w", err))
	}

	leaves, appErr := s.tweakedLeaves(ctx, round)
	if appErr != nil {
		return appErr
	}
	signedInputs, err := s.builder.VerifyBoardingTapscriptSigs(
		signedCommitmentTx, round.CommitmentTx, leaves.keys...,
	)
	if err != nil {
		return errors.INVALID_BOARDING_INPUT_SIG.New(
			"failed to verify boarding tapscript sigs: %w", err,
		).WithMetadata(errors.InvalidBoardingInputSigMetadata{
			SignedCommitmentTx: signedCommitmentTx,
		})
	}
	ptx, err := psbt.NewFromRawBytes(strings.NewReader(signedCommitmentTx), true)
	if err != nil {
		return errors.INVALID_BOARDING_INPUT_SIG.New("failed to parse commitment tx: %w", err).
			WithMetadata(errors.InvalidBoardingInputSigMetadata{SignedCommitmentTx: signedCommitmentTx})
	}
	if err := tweakedBoardingInputs(leaves, ptx, signedInputs); err != nil {
		return errors.INVALID_BOARDING_INPUT_SIG.New("%s", err).
			WithMetadata(errors.InvalidBoardingInputSigMetadata{SignedCommitmentTx: signedCommitmentTx})
	}

	if len(signedInputs) <= 0 {
		return errors.INVALID_BOARDING_INPUT_SIG.New("no signed inputs found").
			WithMetadata(errors.InvalidBoardingInputSigMetadata{
				SignedCommitmentTx: signedCommitmentTx,
			})
	}

	if err := s.cache.BoardingInputs().AddSignatures(
		ctx, round.CommitmentTxid, signedInputs,
	); err != nil {
		return errors.INTERNAL_ERROR.New("something went wrong: %w", err).
			WithMetadata(map[string]any{"signed_commitment_tx": signedCommitmentTx})
	}

	go s.checkForfeitsAndBoardingSigsSent(context.WithoutCancel(ctx), round.CommitmentTxid)

	return nil
}

func (s *service) GetEventsChannel(ctx context.Context) <-chan []domain.Event {
	return s.eventsCh
}

func (s *service) GetTxEventsChannel(ctx context.Context) <-chan TransactionEvent {
	return s.transactionEventsCh
}

// TODO remove this when detaching the indexer service
func (s *service) GetIndexerTxChannel(ctx context.Context) <-chan TransactionEvent {
	return s.indexerTxEventsCh
}

func (s *service) GetInfo(ctx context.Context) (*ServiceInfo, errors.Error) {
	settings, err := s.cache.Settings().Get(ctx)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("failed to get settings: %w", err)
	}

	digest, err := settings.Digest()
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("failed to compute digest: %w", err)
	}

	publicUnilateralExitDelay := settings.PublicUnilateralExitDelay
	boardingExitDelay := settings.BoardingExitDelay
	sessionDuration := settings.SessionDuration
	utxoMinAmount := settings.UtxoMinAmount
	utxoMaxAmount := settings.UtxoMaxAmount
	vtxoMinAmount := settings.VtxoMinAmount
	vtxoMaxAmount := settings.VtxoMaxAmount
	batchFees := settings.BatchFees
	dustAmount := settings.DustAmount
	network := settings.Network.Name
	maxTxWeight := settings.MaxTxWeight
	maxOpReturnOutputs := settings.MaxOpReturnOutputs
	signerPubkey := hex.EncodeToString(settings.SignerPubkey.SerializeCompressed())
	forfeitPubkey := hex.EncodeToString(settings.ForfeitPubkey.SerializeCompressed())
	forfeitAddress := settings.ForfeitAddress
	checkpointTapscript := hex.EncodeToString(settings.CheckpointTapscript)

	deprecatedSignerKeys := make([]DeprecatedSignerKey, 0, len(settings.DeprecatedSignerPubkeys))
	for _, deprecated := range settings.DeprecatedSignerPubkeys {
		var cutoffDate int64
		if !deprecated.CutoffDate.IsZero() {
			cutoffDate = deprecated.CutoffDate.Unix()
		}
		deprecatedSignerKeys = append(deprecatedSignerKeys, DeprecatedSignerKey{
			PubKey:     hex.EncodeToString(deprecated.PubKey.SerializeCompressed()),
			CutoffDate: cutoffDate,
		})
	}

	var nextScheduledSession *NextScheduledSession
	if settings.ScheduledSession != nil {
		scheduledSessionNextStart, scheduledSessionNextEnd := calcNextScheduledSession(
			time.Now(), settings.ScheduledSession.StartTime, settings.ScheduledSession.EndTime,
			settings.ScheduledSession.Period,
		)
		nextScheduledSession = &NextScheduledSession{
			StartTime: scheduledSessionNextStart,
			EndTime:   scheduledSessionNextEnd,
			Period:    settings.ScheduledSession.Period,
			Duration:  settings.ScheduledSession.Duration,
		}
	}

	return &ServiceInfo{
		SignerPubKey:         signerPubkey,
		DeprecatedSignerKeys: deprecatedSignerKeys,
		ForfeitPubKey:        forfeitPubkey,
		UnilateralExitDelay:  int64(publicUnilateralExitDelay.Value),
		BoardingExitDelay:    int64(boardingExitDelay.Value),
		SessionDuration:      int64(sessionDuration.Seconds()),
		Network:              network,
		Dust:                 dustAmount,
		ForfeitAddress:       forfeitAddress,
		NextScheduledSession: nextScheduledSession,
		UtxoMinAmount:        utxoMinAmount,
		UtxoMaxAmount:        utxoMaxAmount,
		VtxoMinAmount:        vtxoMinAmount,
		VtxoMaxAmount:        vtxoMaxAmount,
		CheckpointTapscript:  checkpointTapscript,
		MaxTxWeight:          int64(maxTxWeight),
		MaxOpReturnOutputs:   int64(maxOpReturnOutputs),
		Fees: FeeInfo{
			IntentFees: batchFees,
		},
		Digest: digest,
	}, nil
}

// DeleteIntentsByProof deletes transaction intents matching the proof of ownership.
func (s *service) DeleteIntentsByProof(
	ctx context.Context, proof intent.Proof, message intent.DeleteMessage,
) errors.Error {
	if err := blockchain.CheckTransactionSanity(btcutil.NewTx(proof.UnsignedTx)); err != nil {
		return errors.INVALID_INTENT_PROOF.Wrap(err)
	}

	matches, err := s.verifyIntentProofAndFindMatches(ctx, proof, message)
	if err != nil {
		return err
	}

	if len(matches) == 0 {
		return errors.INVALID_INTENT_PROOF.New("no matching intents found for intent proof")
	}

	idsToDelete := make([]string, 0, len(matches))
	for _, m := range matches {
		idsToDelete = append(idsToDelete, m.Id)
	}

	if deleteErr := s.cache.Intents().Delete(ctx, idsToDelete); deleteErr != nil {
		return errors.INTERNAL_ERROR.New("failed to delete intents: %w", deleteErr).
			WithMetadata(map[string]any{
				"ids_to_delete": idsToDelete,
			})
	}
	return nil
}

func (s *service) RegisterCosignerNonces(
	ctx context.Context, roundId string, pubkey string, nonces tree.TreeNonces,
) errors.Error {
	buf, err := hex.DecodeString(pubkey)
	if err != nil {
		return errors.INVALID_TREE_NONCES.New(
			"invalid cosigner pubkey, must be a hex encoded compressed public key",
		)
	}
	pk, err := btcec.ParsePubKey(buf)
	if err != nil {
		return errors.INVALID_TREE_NONCES.New("invalid cosigner pubkey: %s", err)
	}

	session, err := s.cache.TreeSigingSessions().Get(ctx, roundId)
	if err != nil {
		return errors.INTERNAL_ERROR.New("something went wrong, please try again").
			WithInternalCause(
				fmt.Errorf("failed to get signing session for round %s: %w", roundId, err),
			)
	}
	if session == nil {
		return errors.INTERNAL_ERROR.New("signing session not found for batch %s", roundId)
	}
	if _, ok := session.Cosigners[pubkey]; !ok {
		return errors.INVALID_TREE_NONCES.New(
			"pubkey %s is not a cosigner of batch %s", pubkey, roundId,
		)
	}

	vtxoTree, err := tree.NewTxTree(session.SigningContext.VtxoTree)
	if err != nil {
		return errors.INTERNAL_ERROR.New("failed to deserialize vtxo tree: %s", err)
	}

	// nonces that can't be aggregated would still count the cosigner as submitted and fail the
	// whole round, instead of getting them banned at the nonce collection timeout
	if err := tree.VerifyTreeNonces(vtxoTree, pk, nonces); err != nil {
		return errors.INVALID_TREE_NONCES.New(
			"invalid tree nonces for cosigner %s: %s", pubkey, err,
		)
	}

	if err := s.cache.TreeSigingSessions().AddNonces(ctx, roundId, pubkey, nonces); err != nil {
		return errors.INTERNAL_ERROR.New("something went wrong, please try again").
			WithInternalCause(fmt.Errorf(
				"failed to add nonces of cosigner %s for round %s: %w", pubkey, roundId, err,
			))
	}
	return nil
}

func (s *service) RegisterCosignerSignatures(
	ctx context.Context, roundId string, pubkey string, sigs tree.TreePartialSigs,
) errors.Error {
	session, err := s.cache.TreeSigingSessions().Get(ctx, roundId)
	if err != nil {
		return errors.INTERNAL_ERROR.New("something went wrong, please try again").
			WithInternalCause(
				fmt.Errorf("failed to get signing session for round %s: %w", roundId, err),
			)
	}
	if session == nil {
		return errors.INTERNAL_ERROR.New("signing session not found for batch %s", roundId)
	}
	if _, ok := session.Cosigners[pubkey]; !ok {
		return errors.INVALID_SIGNATURE.New(
			"pubkey %s is not a cosigner of batch %s", pubkey, roundId,
		)
	}
	if session.SigningContext.AggregatedNonces == nil {
		return errors.INVALID_SIGNATURE.New(
			"cannot verify signatures for batch %s, nonces not aggregated yet", roundId,
		)
	}
	cosignerNonces, ok := session.Nonces[pubkey]
	if !ok {
		return errors.INVALID_SIGNATURE.New(
			"no nonces submitted by cosigner %s in batch %s", pubkey, roundId,
		)
	}

	buf, err := hex.DecodeString(pubkey)
	if err != nil {
		return errors.INVALID_SIGNATURE.New("invalid cosigner pubkey: %s", err)
	}
	pk, err := btcec.ParsePubKey(buf)
	if err != nil {
		return errors.INVALID_SIGNATURE.New("invalid cosigner pubkey: %s", err)
	}

	vtxoTree, err := tree.NewTxTree(session.SigningContext.VtxoTree)
	if err != nil {
		return errors.INTERNAL_ERROR.New("failed to deserialize vtxo tree: %s", err)
	}

	if _, err := tree.VerifyTreePartialSigs(
		session.SigningContext.ScriptRoot, session.SigningContext.BatchOutAmount, vtxoTree,
		pk, cosignerNonces, session.SigningContext.AggregatedNonces, sigs,
	); err != nil {
		return errors.INVALID_SIGNATURE.New(
			"invalid tree signatures for cosigner %s: %s", pubkey, err,
		)
	}

	if err := s.cache.TreeSigingSessions().AddSignatures(ctx, roundId, pubkey, sigs); err != nil {
		return errors.INTERNAL_ERROR.New("something went wrong, please try again").
			WithInternalCause(fmt.Errorf(
				"failed to add signatures of cosigner %s for round %s: %w", pubkey, roundId, err,
			))
	}
	return nil
}

func (s *service) EstimateIntentFee(
	ctx context.Context, proof intent.Proof, message intent.EstimateIntentFeeMessage,
) (int64, errors.Error) {
	if err := blockchain.CheckTransactionSanity(btcutil.NewTx(proof.UnsignedTx)); err != nil {
		return 0, errors.INVALID_INTENT_PROOF.Wrap(err)
	}

	now := time.Now()

	if message.ValidAt > 0 {
		validAt := time.Unix(message.ValidAt, 0)
		if now.Before(validAt) {
			return 0, errors.INVALID_INTENT_TIMERANGE.New("proof of ownership not yet valid").
				WithMetadata(errors.IntentTimeRangeMetadata{
					ValidAt:  message.ValidAt,
					ExpireAt: message.ExpireAt,
					Now:      now.Unix(),
				})
		}
	}

	if message.ExpireAt > 0 {
		expireAt := time.Unix(message.ExpireAt, 0)
		if now.After(expireAt) {
			return 0, errors.INVALID_INTENT_TIMERANGE.New("proof of ownership expired").
				WithMetadata(errors.IntentTimeRangeMetadata{
					ValidAt:  message.ValidAt,
					ExpireAt: message.ExpireAt,
					Now:      now.Unix(),
				})
		}
	}

	outpoints := proof.GetOutpoints()
	if len(outpoints) == 0 {
		return 0, errors.INVALID_INTENT_PSBT.New("proof misses inputs").
			WithMetadata(errors.PsbtMetadata{Tx: proof.UnsignedTx.TxID()})
	}

	settings, err := s.cache.Settings().Get(ctx)
	if err != nil {
		return 0, errors.INTERNAL_ERROR.New("failed to get settings: %w", err)
	}

	encodedMessage, err := message.Encode()
	if err != nil {
		return 0, errors.INVALID_INTENT_MESSAGE.New("failed to encode message: %w", err).
			WithMetadata(errors.InvalidIntentMessageMetadata{Message: message.BaseMessage})
	}

	if _, err := s.verifyAndSignIntentProof(ctx, &proof, encodedMessage, settings); err != nil {
		return 0, err
	}

	offchainInputs := make([]domain.Vtxo, 0, len(outpoints))
	onchainInputs := make([]wire.TxOut, 0, len(outpoints))

	for i, outpoint := range outpoints {
		psbtInput := proof.Inputs[i+1]

		vtxoOutpoint := domain.Outpoint{
			Txid: outpoint.Hash.String(),
			VOut: outpoint.Index,
		}

		vtxosResult, err := s.repoManager.Vtxos().GetVtxos(ctx, []domain.Outpoint{vtxoOutpoint})
		if err != nil || len(vtxosResult) == 0 {
			if value := psbtInput.WitnessUtxo.Value; value < 0 || value > btcutil.MaxSatoshi {
				return 0, errors.INVALID_INTENT_PSBT.New(
					"invalid amount for input %d: %d", i+1, value,
				).WithMetadata(errors.PsbtMetadata{Tx: proof.UnsignedTx.TxID()})
			}

			onchainInputs = append(onchainInputs, *psbtInput.WitnessUtxo)
			continue
		}

		// Mirror RegisterIntent: unrolled VTXOs re-enter as boarding inputs and
		// are counted as onchain for fee purposes.
		if vtxosResult[0].Unrolled {
			onchainInputs = append(onchainInputs, wire.TxOut{
				Value:    int64(vtxosResult[0].Amount),
				PkScript: psbtInput.WitnessUtxo.PkScript,
			})
			continue
		}

		offchainInputs = append(offchainInputs, vtxosResult[0])
	}

	offchainOutputs := make([]wire.TxOut, 0)
	onchainOutputs := make([]wire.TxOut, 0)

	for outputIndex, output := range proof.UnsignedTx.TxOut {
		if extension.IsExtension(output.PkScript) {
			continue
		}

		isOnchainOutput := slices.Contains(message.OnchainOutputIndexes, outputIndex)
		if isOnchainOutput {
			onchainOutputs = append(onchainOutputs, *output)
		} else {
			offchainOutputs = append(offchainOutputs, *output)
		}
	}

	expectedFees, err := s.feeManager.ComputeIntentFees(
		ctx, onchainInputs, offchainInputs, onchainOutputs, offchainOutputs,
	)
	if err != nil {
		return 0, errors.INTERNAL_ERROR.New("failed to evaluate fees: %w", err).
			WithMetadata(map[string]any{
				"offchain_inputs":  offchainInputs,
				"onchain_inputs":   onchainInputs,
				"offchain_outputs": offchainOutputs,
				"onchain_outputs":  onchainOutputs,
			})
	}

	return expectedFees, nil
}

func (s *service) start() {
	s.startRound()
}

// collectTriggerContext gathers a snapshot of the variables exposed to the
// batch_trigger CEL program. Errors are logged and surfaced as zero values so
// that a transient failure (e.g. a wallet RPC blip) cannot wedge the round
// scheduler — the gate then falls through to the worst-case interpretation
// (no fee/no intent/no boarding) which a sensible formula will reject.
func (s *service) collectTriggerContext(
	ctx context.Context, lastBatchAt time.Time,
) batchtrigger.Context {
	feeRate, err := s.wallet.FeeRate(ctx)
	if err != nil {
		log.WithError(err).Warn("batch_trigger: failed to read fee rate")
	}

	var timeSinceLastBatch int64
	if !lastBatchAt.IsZero() {
		now := time.Now()
		if now.After(lastBatchAt) {
			timeSinceLastBatch = now.Unix() - lastBatchAt.Unix()
		}
	}

	// Read intents once so IntentsCount and the boarding/fee aggregates all
	// derive from the same snapshot — using a separate Len() call would race
	// with concurrent intent registrations.
	var intentsCount, boardingInputsCount int64
	var totalBoardingAmount, totalIntentFees uint64
	if intents, err := s.cache.Intents().ViewAll(ctx, nil); err == nil {
		intentsCount = int64(len(intents))
		for _, it := range intents {
			var boardingAmount uint64
			for _, bi := range it.BoardingInputs {
				boardingAmount += bi.Amount
				boardingInputsCount++
			}
			totalBoardingAmount += boardingAmount

			inputAmount := it.TotalInputAmount() + boardingAmount
			outputAmount := it.TotalOutputAmount()
			if inputAmount > outputAmount {
				totalIntentFees += inputAmount - outputAmount
			}
		}
	} else {
		log.WithError(err).Warn("batch_trigger: failed to view pending intents")
	}

	return batchtrigger.Context{
		IntentsCount:        intentsCount,
		CurrentFeerate:      feeRate,
		TimeSinceLastBatch:  timeSinceLastBatch,
		BoardingInputsCount: boardingInputsCount,
		TotalBoardingAmount: totalBoardingAmount,
		TotalIntentFees:     totalIntentFees,
	}
}

func (s *service) startRound() {
	defer s.wg.Done()

	select {
	case <-s.ctx.Done():
		return
	default:
	}

	ctx := context.Background()

	settings, err := s.cache.Settings().Get(ctx)
	if err != nil {
		log.WithError(err).Error("failed to get settings from cache")
		return
	}

	existingRound, err := s.cache.CurrentRound().Get(ctx)
	if err != nil {
		log.WithError(err).Error("failed to get current round from cache")
		return
	}

	if existingRound != nil {
		// Clean the cache only for the batches that were actually completed. Done in sync with
		// RegisterIntent so that there's no window for possible double spending attacks.
		// Only the batches this process finished and saw projected.
		projected := s.batchSessions.waitForProjections(s.ctx, batchProjectionTimeout)

		// The registrations in flight read these claims before they were
		// released, so let them finish and keep new ones out until the reset is
		// done. A registration that starts after it reads the projection
		// instead, which the wait above has just made readable.
		s.batchSessions.holdRegistrations()

		// Reset the cache for the new batch
		if err := s.cache.ForfeitTxs().Reset(ctx); err != nil {
			log.WithError(err).Warnf(
				"failed to delete forfeit txs from cache for round %s", existingRound.Id,
			)
		}
		for _, batchId := range projected {
			if err := s.cache.Intents().DeleteVtxos(ctx, batchId); err != nil {
				log.WithError(err).Warnf(
					"failed to delete spent vtxos from cache after round %s", batchId,
				)
			}
		}
		// A batch that did not end spent none of its inputs, so its claims are
		// released without waiting for a projection.
		if !existingRound.IsEnded() {
			if err := s.cache.Intents().DeleteVtxos(ctx, existingRound.Id); err != nil {
				log.WithError(err).Warnf(
					"failed to delete spent vtxos from cache after round %s", existingRound.Id,
				)
			}
		}
		if err := s.cache.ConfirmationSessions().Reset(ctx); err != nil {
			log.WithError(err).Errorf(
				"failed to reset confirmation session from cache for round %s", existingRound.Id,
			)
		}
		if existingRound.Id != "" {
			if err := s.cache.TreeSigingSessions().Delete(ctx, existingRound.Id); err != nil {
				log.WithError(err).Errorf(
					"failed to delete tree signing sessions for round from cache %s",
					existingRound.Id,
				)
			}
		}
		if existingRound.CommitmentTxid != "" {
			if err := s.cache.BoardingInputs().DeleteSignatures(
				ctx, existingRound.CommitmentTxid,
			); err != nil {
				log.WithError(err).Errorf(
					"failed to delete boarding input signatures from cache for round %s",
					existingRound.Id,
				)
			}
		}

		s.batchSessions.resumeRegistrations()
	}

	shouldStart, err := settings.ShouldStartBatch(
		s.collectTriggerContext(ctx, settings.LastBatchAt),
	)
	if err != nil {
		log.WithError(err).Error(
			"failed to evaluate batch trigger from context, fallback to start",
		)
	}
	if !shouldStart {
		// Gate denied the round. Wait one registration window then re-check
		// without creating any round state.
		backoff := newRoundTiming(settings.SessionDuration).registrationDuration()
		log.Debugf("batch_trigger denied round, waiting %s before re-check", backoff)
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(backoff):
		}
		s.wg.Add(1)
		go s.startRound()
		return
	}

	round := domain.NewRound()
	// nolint
	round.StartRegistration()
	if err := s.cache.CurrentRound().Upsert(ctx, func(_ *domain.Round) *domain.Round {
		return round
	}); err != nil {
		log.Errorf("failed to update round in cache: %s", err)
		return
	}

	close(s.forfeitsBoardingSigsChan)
	s.forfeitsBoardingSigsChan = make(chan struct{}, 1)

	log.Debugf("started registration stage for new round: %s", round.Id)

	sessionDuration := settings.SessionDuration
	roundMinParticipants := int64(settings.RoundMinParticipantsCount)
	roundMaxParticipants := int64(settings.RoundMaxParticipantsCount)
	scheduledSession := settings.ScheduledSession
	if scheduledSession != nil {
		nextStartTime, nextEndTime := calcNextScheduledSession(
			time.Now(),
			scheduledSession.StartTime, scheduledSession.EndTime, scheduledSession.Period,
		)
		if now := time.Now(); !now.Before(nextStartTime) && !now.After(nextEndTime) {
			log.WithFields(log.Fields{
				"duration":             scheduledSession.Duration,
				"minRoundParticipants": scheduledSession.RoundMinParticipantsCount,
				"maxRoundParticipants": scheduledSession.RoundMaxParticipantsCount,
			}).Debug("scheduled session is active")
			sessionDuration = scheduledSession.Duration
			roundMinParticipants = scheduledSession.RoundMinParticipantsCount
			roundMaxParticipants = scheduledSession.RoundMaxParticipantsCount
		}
	}

	roundTiming := newRoundTiming(sessionDuration)
	<-time.After(roundTiming.registrationDuration())
	s.wg.Add(1)
	go s.startConfirmation(
		round.Id, roundTiming, *settings, roundMinParticipants, roundMaxParticipants,
	)
}

func (s *service) startConfirmation(
	roundId string, roundTiming roundTiming, settings ports.Settings,
	roundMinParticipants, roundMaxParticipants int64,
) {
	defer s.wg.Done()

	select {
	case <-s.ctx.Done():
		return
	default:
	}

	ctx := context.Background()

	round, err := s.cache.CurrentRound().Get(ctx)
	if err != nil {
		log.WithError(err).Errorf("failed to get round %s from cache", roundId)
		s.wg.Add(1)
		go s.startRound()
		return
	}

	var registeredIntents []ports.TimedIntent
	roundAborted := false

	log.Debugf("started confirmation stage for round: %s", round.Id)

	defer func() {
		s.wg.Add(1)

		if roundAborted {
			go s.startRound()
			return
		}

		if err := s.saveEvents(ctx, round.Id, round.Events()); err != nil {
			log.WithError(err).Errorf("failed to store events for round %s", round.Id)
		}

		if round.IsFailed() {
			go s.startRound()
			return
		}

		go s.startFinalization(round.Id, roundTiming, registeredIntents, settings)
	}()

	num, err := s.cache.Intents().Len(ctx)
	if err != nil {
		roundAborted = true
		log.WithError(err).Warn("failed to get number of intents from cache")
		return
	}

	if num < roundMinParticipants {
		roundAborted = true
		err := fmt.Errorf("not enough intents registered %d/%d", num, roundMinParticipants)
		log.WithError(err).Debugf("round %s aborted", round.Id)
		return
	}
	if num > roundMaxParticipants {
		num = roundMaxParticipants
	}

	availableBalance, _, err := s.wallet.MainAccountBalance(ctx)
	if err != nil {
		roundAborted = true
		log.WithError(err).Warn("failed to get main account balance")
		return
	}

	// TODO take into account available liquidity
	selectedIntents, err := s.cache.Intents().Pop(ctx, num, round.Id)
	if err != nil {
		roundAborted = true
		log.WithError(err).Warn("failed to get selected intents from cache")
		return
	}
	intents := make([]ports.TimedIntent, 0, len(selectedIntents))

	// for each intent, check if all boarding inputs are unspent
	// exclude any intent with at least one spent boarding input
	for _, intent := range selectedIntents {
		includeIntent := true

		for _, input := range intent.BoardingInputs {
			spent, err := s.wallet.GetOutpointStatus(ctx, input.Outpoint)
			if err != nil {
				log.WithError(err).
					Warnf("failed to get outpoint status for boarding input %s", input.Outpoint)
				continue
			}

			if spent {
				log.WithField("intent_id", intent.Id).
					Debugf("boarding input %s is spent", input.Outpoint)
				includeIntent = false
				break
			}
		}

		if includeIntent {
			intents = append(intents, intent)
		}
	}

	// NOTE: if roundMinParticipants is > 1, this can cause a valid intent to be deleted from the
	// queue without having the client aware of that.
	if len(intents) < int(roundMinParticipants) {
		roundAborted = true
		err := fmt.Errorf(
			"not enough intents registered %d/%d", len(intents), roundMinParticipants,
		)
		log.WithError(err).Debugf("round %s aborted", round.Id)
		return
	}

	totAmount := uint64(0)
	for _, intent := range intents {
		totAmount += intent.TotalOutputAmount()
	}

	if availableBalance <= totAmount {
		roundAborted = true
		log.Errorf("not enough liquidity, current balance: %d", availableBalance)
		return
	}

	s.propagateBatchStartedEvent(ctx, roundId, intents, settings.VtxoTreeExpiry)

	confirmedIntents := make([]ports.TimedIntent, 0)

	select {
	case <-time.After(roundTiming.confirmationDuration()):
		session, err := s.cache.ConfirmationSessions().Get(ctx)
		if err != nil {
			log.WithError(err).Error("failed to get confirmation session from cache")
			round.Fail(errors.INTERNAL_ERROR.New(
				"failed to get confirmation session from cache: %s", err,
			))
			return
		}
		for _, intent := range intents {
			if session.IntentsHashes[intent.HashID()] {
				confirmedIntents = append(confirmedIntents, intent)
			}
		}
	case _, ok := <-s.cache.ConfirmationSessions().SessionCompleted():
		if ok {
			confirmedIntents = intents
		}
	}

	// make the round fail if we didn't receive enough confirmations
	if int64(len(confirmedIntents)) < roundMinParticipants {
		round.Fail(errors.INTERNAL_ERROR.New(
			"not enough intent confirmations received %d/%d",
			len(confirmedIntents), roundMinParticipants,
		))
		return
	}

	// register confirmed intents if we have enough participants
	if len(confirmedIntents) > 0 {
		intents := make([]domain.Intent, 0, len(confirmedIntents))
		numOfBoardingInputs := 0
		for _, intent := range confirmedIntents {
			intents = append(intents, intent.Intent)
			numOfBoardingInputs += len(intent.BoardingInputs)
		}

		if err := s.cache.BoardingInputs().Set(ctx, numOfBoardingInputs); err != nil {
			round.Fail(errors.INTERNAL_ERROR.New(
				"failed to update boarding inputs in cache: %s", err,
			))
			return
		}

		if _, err := round.RegisterIntents(intents); err != nil {
			round.Fail(errors.INTERNAL_ERROR.New("failed to register intents: %s", err))
			return
		}
		if err := s.cache.CurrentRound().Upsert(ctx, func(_ *domain.Round) *domain.Round {
			return round
		}); err != nil {
			round.Fail(errors.INTERNAL_ERROR.New("failed to update round in cache: %s", err))
			return
		}

		registeredIntents = confirmedIntents
	}
}

func (s *service) startFinalization(
	roundId string, roundTiming roundTiming,
	registeredIntents []ports.TimedIntent, settings ports.Settings,
) {
	defer s.wg.Done()

	select {
	case <-s.ctx.Done():
		return
	default:
	}

	ctx := context.Background()
	forfeitPubkey := settings.ForfeitPubkey
	vtxoTreeExpiry := settings.VtxoTreeExpiry
	var banDuration *time.Duration
	if settings.BanDuration > 0 {
		banDuration = &settings.BanDuration
	}

	round, err := s.cache.CurrentRound().Get(ctx)
	if err != nil {
		log.WithError(err).Errorf("failed to get round %s from cache", roundId)
		event := domain.RoundFailed{
			RoundEvent: domain.RoundEvent{
				Id:   roundId,
				Type: domain.EventTypeRoundFailed,
			},
			Reason:    errors.INTERNAL_ERROR.New("something went wrong").Error(),
			Timestamp: time.Now().Unix(),
		}
		if err := s.saveEvents(ctx, roundId, []domain.Event{event}); err != nil {
			log.WithError(err).Warn("failed to store round events")
		}
		go s.startRound()
		return
	}

	thirdOfRemainingDuration := roundTiming.finalizationDuration()

	log.Debugf("started finalization stage for round: %s", round.Id)

	defer func() {
		s.wg.Add(1)

		if err := s.saveEvents(ctx, roundId, round.Events()); err != nil {
			log.WithError(err).Warn("failed to store new round events")
		}

		if round.IsFailed() {
			go s.startRound()
			return
		}

		go s.finalizeRound(roundId, roundTiming, settings)
	}()

	if round.IsFailed() {
		return
	}

	operatorPubkeyHex := hex.EncodeToString(s.operatorPubkey.SerializeCompressed())

	intents := make([]domain.Intent, 0, len(registeredIntents))
	boardingInputs := make([]ports.BoardingInput, 0)
	cosignersPublicKeys := make([][]string, 0)
	uniqueSignerPubkeys := make(map[string]struct{})

	for _, intent := range registeredIntents {
		intents = append(intents, intent.Intent)
		boardingInputs = append(boardingInputs, intent.BoardingInputs...)
		// Intents with no vtxo get no leaf, and clients skip tree signing for them even when
		// they registered cosigner keys.
		if intent.HasOffchainReceiver() {
			for _, pubkey := range intent.CosignersPublicKeys {
				uniqueSignerPubkeys[pubkey] = struct{}{}
			}
		}

		cosignersPublicKeys = append(
			cosignersPublicKeys, append(intent.CosignersPublicKeys, operatorPubkeyHex),
		)
	}

	log.Debugf("building tx for round %s", roundId)

	commitmentTx, vtxoTree, connectorAddress, connectors, err := s.builder.BuildCommitmentTx(
		forfeitPubkey, intents, boardingInputs, cosignersPublicKeys, settings.VtxoTreeExpiry,
	)
	if err != nil {
		round.Fail(errors.INTERNAL_ERROR.New("failed to create commitment tx: %s", err))
		return
	}

	log.Debugf("commitment tx created for round %s", roundId)

	flatConnectors, err := connectors.Serialize()
	if err != nil {
		round.Fail(errors.INTERNAL_ERROR.New("failed to serialize connectors: %s", err))
		return
	}

	if err := s.cache.ForfeitTxs().Init(ctx, round.Id, flatConnectors, intents); err != nil {
		round.Fail(errors.INTERNAL_ERROR.New("failed to initialize forfeit txs: %s", err))
		return
	}

	commitmentPtx, err := psbt.NewFromRawBytes(strings.NewReader(commitmentTx), true)
	if err != nil {
		round.Fail(errors.INTERNAL_ERROR.New("failed to parse commitment tx: %s", err))
		return
	}

	round.CommitmentTxid = commitmentPtx.UnsignedTx.TxID()
	round.CommitmentTx = commitmentTx

	if err := s.cache.CurrentRound().Upsert(ctx, func(_ *domain.Round) *domain.Round {
		return round
	}); err != nil {
		round.Fail(errors.INTERNAL_ERROR.New("failed to update round: %s", err))
		return
	}

	flatVtxoTree := make(tree.FlatTxTree, 0)
	if vtxoTree != nil {

		sweepClosure := script.CSVMultisigClosure{
			MultisigClosure: script.MultisigClosure{PubKeys: []*btcec.PublicKey{forfeitPubkey}},
			Locktime:        vtxoTreeExpiry,
		}

		sweepScript, err := sweepClosure.Script()
		if err != nil {
			return
		}

		if len(commitmentPtx.UnsignedTx.TxOut) == 0 {
			round.Fail(errors.INTERNAL_ERROR.New("failed to compute valid commitment tx"))
			return
		}
		batchOutputAmount := commitmentPtx.UnsignedTx.TxOut[0].Value

		sweepLeaf := txscript.NewBaseTapLeaf(sweepScript)
		sweepTapTree := txscript.AssembleTaprootScriptTree(sweepLeaf)
		root := sweepTapTree.RootNode.TapHash()

		coordinator, err := tree.NewTreeCoordinatorSession(
			root.CloneBytes(), batchOutputAmount, vtxoTree,
		)
		if err != nil {
			round.Fail(errors.INTERNAL_ERROR.New("failed to create coordinator session: %s", err))
			return
		}

		operatorSignerSession := tree.NewTreeSignerSession(s.operatorPrvkey)
		if err := operatorSignerSession.Init(
			root.CloneBytes(), batchOutputAmount, vtxoTree,
		); err != nil {
			round.Fail(errors.INTERNAL_ERROR.New("failed to create signer session: %s", err))
			return
		}

		nonces, err := operatorSignerSession.GetNonces()
		if err != nil {
			round.Fail(errors.INTERNAL_ERROR.New("failed to generate musig2 nonces: %s", err))
			return
		}

		coordinator.AddNonce(s.operatorPubkey, nonces)

		unsignedFlatVtxoTree, err := vtxoTree.Serialize()
		if err != nil {
			round.Fail(errors.INTERNAL_ERROR.New("failed to serialize vtxo tree: %s", err))
			return
		}

		if err := s.cache.TreeSigingSessions().New(
			ctx, roundId, uniqueSignerPubkeys,
			ports.SigningContext{
				ScriptRoot:     root.CloneBytes(),
				BatchOutAmount: batchOutputAmount,
				VtxoTree:       unsignedFlatVtxoTree,
			},
		); err != nil {
			round.Fail(errors.INTERNAL_ERROR.New("failed to create signing session: %s", err))
			return
		}

		log.Debugf(
			"musig2 signing session created for round %s with %d signers",
			roundId, len(uniqueSignerPubkeys),
		)

		// send back the unsigned tree & all cosigners pubkeys
		listOfCosignersPubkeys := make([]string, 0, len(uniqueSignerPubkeys))
		for pubkey := range uniqueSignerPubkeys {
			listOfCosignersPubkeys = append(listOfCosignersPubkeys, pubkey)
		}

		s.propagateRoundSigningStartedEvent(round, vtxoTree, listOfCosignersPubkeys)

		log.Debugf("waiting for cosigners to submit their nonces...")

		select {
		case <-time.After(thirdOfRemainingDuration):
			signingSession, _ := s.cache.TreeSigingSessions().Get(ctx, roundId)
			msg := "musig2 signing session timed out (nonce collection)"
			if signingSession != nil {
				msg = fmt.Sprintf(
					"%s, collected %d/%d nonces", msg,
					len(signingSession.Nonces), len(uniqueSignerPubkeys),
				)
				// ban all the scripts that didn't submitted their nonces
				go s.banNoncesCollectionTimeout(
					ctx, roundId, banDuration, signingSession, registeredIntents,
				)
			}
			round.Fail(errors.SIGNING_SESSION_TIMED_OUT.New("%s", msg))
			return
		case _, ok := <-s.cache.TreeSigingSessions().NoncesCollected(roundId):
			if ok {
				signingSession, err := s.cache.TreeSigingSessions().Get(ctx, roundId)
				if err != nil || signingSession == nil {
					round.Fail(errors.INTERNAL_ERROR.New(
						"signing session not found for round %s: %v", roundId, err,
					))
					return
				}
				for pubkey, nonce := range signingSession.Nonces {
					buf, _ := hex.DecodeString(pubkey)
					pk, _ := btcec.ParsePubKey(buf)
					coordinator.AddNonce(pk, nonce)
				}
			}
		}

		log.Debugf("all nonces collected for round %s", roundId)

		aggregatedNonces, err := coordinator.AggregateNonces()
		if err != nil {
			round.Fail(errors.INTERNAL_ERROR.New("failed to aggregate nonces: %s", err))
			return
		}
		operatorSignerSession.SetAggregatedNonces(aggregatedNonces)

		if err := s.cache.TreeSigingSessions().SetAggregatedNonces(
			ctx, roundId, aggregatedNonces,
		); err != nil {
			round.Fail(errors.INTERNAL_ERROR.New("failed to store aggregated nonces: %s", err))
			return
		}

		log.Debugf("nonces aggregated for round %s", roundId)

		s.propagateRoundSigningNoncesGeneratedEvent(
			roundId, aggregatedNonces, coordinator.GetPublicNonces(), vtxoTree,
		)

		operatorSignatures, err := operatorSignerSession.Sign()
		if err != nil {
			round.Fail(errors.INTERNAL_ERROR.New("failed to sign tree: %s", err))
			return
		}
		_, err = coordinator.AddSignatures(s.operatorPubkey, operatorSignatures)
		if err != nil {
			round.Fail(errors.INTERNAL_ERROR.New("invalid operator tree signature: %s", err))
			return
		}

		log.Debugf("tree signed by us for round %s", roundId)

		log.Debugf("waiting for cosigners to submit their signatures...")

		select {
		case <-time.After(thirdOfRemainingDuration):
			signingSession, _ := s.cache.TreeSigingSessions().Get(ctx, roundId)
			msg := "musig2 signing session timed out (signatures collection)"
			if signingSession != nil {
				msg = fmt.Sprintf(
					"%s, collected %d/%d signatures", msg,
					len(signingSession.Signatures), len(uniqueSignerPubkeys),
				)
				// ban all the scripts that didn't submit their signatures
				go s.banSignaturesCollectionTimeout(
					ctx, roundId, banDuration, signingSession, registeredIntents,
				)
			}
			round.Fail(errors.SIGNING_SESSION_TIMED_OUT.New("%s", msg))
			return
		case _, ok := <-s.cache.TreeSigingSessions().SignaturesCollected(roundId):
			if ok {
				signingSession, err := s.cache.TreeSigingSessions().Get(ctx, roundId)
				if err != nil || signingSession == nil {
					round.Fail(errors.INTERNAL_ERROR.New(
						"signing session not found for round %s: %v", roundId, err,
					))
					return
				}
				for pubkey, sig := range signingSession.Signatures {
					buf, _ := hex.DecodeString(pubkey)
					pk, _ := btcec.ParsePubKey(buf)
					if _, err := coordinator.AddSignatures(pk, sig); err != nil {
						round.Fail(
							errors.INTERNAL_ERROR.New("failed to validate signatures: %s", err),
						)
						return
					}
				}
			}
		}

		log.Debugf("all signatures collected for round %s", roundId)

		signedTree, err := coordinator.SignTree()
		if err != nil {
			round.Fail(errors.INTERNAL_ERROR.New("failed to aggregate tree signatures: %s", err))
			return
		}

		log.Debugf("vtxo tree signed for round %s", roundId)

		vtxoTree = signedTree
		flatVtxoTree, err = vtxoTree.Serialize()
		if err != nil {
			round.Fail(errors.INTERNAL_ERROR.New("failed to serialize vtxo tree: %s", err))
			return
		}
	}

	if _, err := round.StartFinalization(
		connectorAddress, flatConnectors, flatVtxoTree,
		round.CommitmentTxid, round.CommitmentTx, vtxoTreeExpiry.Seconds(),
	); err != nil {
		round.Fail(errors.INTERNAL_ERROR.New("failed to start finalization: %s", err))
		return
	}

	if err := s.cache.CurrentRound().Upsert(ctx, func(_ *domain.Round) *domain.Round {
		return round
	}); err != nil {
		round.Fail(errors.INTERNAL_ERROR.New("failed to upsert round: %s", err))
		return
	}
}

func (s *service) finalizeRound(roundId string, roundTiming roundTiming, settings ports.Settings) {
	defer s.wg.Done()

	var stopped bool
	ctx := context.Background()
	var banDuration *time.Duration
	if settings.BanDuration > 0 {
		banDuration = &settings.BanDuration
	}

	round, err := s.cache.CurrentRound().Get(ctx)
	if err != nil {
		log.WithError(err).Errorf("failed to get round %s from cache", roundId)
		event := domain.RoundFailed{
			RoundEvent: domain.RoundEvent{
				Id:   roundId,
				Type: domain.EventTypeRoundFailed,
			},
			Reason:    errors.INTERNAL_ERROR.New("something went wrong").Error(),
			Timestamp: time.Now().Unix(),
		}
		if err := s.saveEvents(ctx, roundId, []domain.Event{event}); err != nil {
			log.WithError(err).Warn("failed to store round events")
		}
		s.wg.Add(1)
		go s.startRound()
		return
	}

	select {
	case <-s.ctx.Done():
		stopped = true
		return
	default:
	}

	var changes []domain.Event
	defer func() {
		if stopped {
			return
		}

		// Before the save, so the projection it triggers cannot land before the
		// next batch knows to wait for it.
		s.batchSessions.track(round)

		if err := s.saveEvents(ctx, roundId, changes); err != nil {
			log.WithError(err).Error("failed to store new round events")
		}
		s.wg.Add(1)
		go s.startRound()
	}()

	if round.IsFailed() {
		return
	}

	numBoardingInputs, err := s.cache.BoardingInputs().Get(ctx)
	if err != nil {
		changes = round.Fail(errors.INTERNAL_ERROR.New("failed to get boarding inputs: %s", err))
		return
	}
	includesBoardingInputs := numBoardingInputs > 0
	txToSign := round.CommitmentTx
	commitmentTxid := round.CommitmentTxid
	forfeitTxs := make([]domain.ForfeitTx, 0)
	commitmentTx, err := psbt.NewFromRawBytes(strings.NewReader(txToSign), true)
	if err != nil {
		changes = round.Fail(errors.INTERNAL_ERROR.New("failed to parse commitment tx: %s", err))
		return
	}

	numForfeitTxs, err := s.cache.ForfeitTxs().Len(ctx)
	if err != nil {
		changes = round.Fail(errors.INTERNAL_ERROR.New("failed to get forfeit txs: %s", err))
		return
	}

	if numForfeitTxs > 0 || includesBoardingInputs {
		remainingTime := roundTiming.remainingDuration()
		select {
		case <-s.forfeitsBoardingSigsChan:
			log.Debug("all forfeit txs and boarding inputs signatures have been sent")
		case <-time.After(remainingTime):
			log.Debug("timeout waiting for forfeit txs and boarding inputs signatures")
		}

		forfeitTxList, unsignedVtxoKeys, err := s.collectForfeitTxs(ctx)
		if err != nil {
			log.WithError(err).Error("failed to collect forfeit txs from cache")
			changes = round.Fail(errors.INTERNAL_ERROR.New("failed to finalize round: %s", err))
			return
		}
		if len(unsignedVtxoKeys) > 0 {
			go s.banForfeitCollectionTimeout(
				ctx, roundId, banDuration, unsignedVtxoKeys,
			)

			changes = round.Fail(errors.INTERNAL_ERROR.New("missing forfeit transactions"))
			return
		}

		leaves, appErr := s.tweakedLeaves(ctx, round)
		if appErr != nil {
			changes = round.Fail(appErr)
			return
		}

		// verify is forfeit tx signatures are valid, if not we ban the associated scripts
		if convictions := s.verifyForfeitTxsSigs(
			ctx,
			roundId, forfeitTxList, banDuration, leaves,
		); len(convictions) > 0 {
			changes = round.Fail(errors.INTERNAL_ERROR.New("invalid forfeit txs signature"))
			go func() {
				if err := s.repoManager.Convictions().Add(ctx, convictions...); err != nil {
					log.WithError(err).Warn("failed to ban vtxos")
				}
			}()
			return
		}

		// Get all signatures for boarding inputs we collected in the cache
		signedInputs, err := s.cache.BoardingInputs().GetSignatures(ctx, commitmentTxid)
		if err != nil {
			changes = round.Fail(errors.INTERNAL_ERROR.New(
				"failed to get signed boarding inputs: %s", err,
			))
			return
		}

		// Add boarding input signatures to the unsigned tx
		for inIndex, sig := range signedInputs {
			commitmentTx.Inputs[inIndex].TaprootScriptSpendSig = sig.Signatures
			commitmentTx.Inputs[inIndex].TaprootLeafScript = []*psbt.TaprootTapLeafScript{
				sig.LeafScript,
			}
			if len(sig.ConditionWitness) <= 0 {
				continue
			}
			if err := txutils.SetArkPsbtField(
				commitmentTx, int(inIndex), txutils.ConditionWitnessField, sig.ConditionWitness,
			); err != nil {
				changes = round.Fail(errors.INTERNAL_ERROR.New(
					"failed to set condition witness of boarding input %d: %s", inIndex, err,
				))
				return
			}
		}

		// Update the commitment tx stored in cache
		commitmentTxWithSignedBoardingIns, err := commitmentTx.B64Encode()
		if err != nil {
			changes = round.Fail(errors.INTERNAL_ERROR.New(
				"failed to serialize commitment tx: %s", err,
			))
			return
		}

		round.CommitmentTx = commitmentTxWithSignedBoardingIns
		if err := s.cache.CurrentRound().Upsert(ctx, func(_ *domain.Round) *domain.Round {
			return round
		}); err != nil {
			changes = round.Fail(errors.INTERNAL_ERROR.New(
				"failed to update round in cache: %s", err,
			))
			return
		}

		convictions := make([]domain.Conviction, 0)
		for i, in := range commitmentTx.Inputs {
			if len(in.TaprootLeafScript) > 0 {
				arkadeOnly, leafErr := leaves.check(
					commitmentTx.UnsignedTx.TxIn[i].PreviousOutPoint,
					in,
				)
				// convict a leaf other than the proof's, or an unsigned one the signer can't sign alone
				if leafErr != nil || (len(in.TaprootScriptSpendSig) == 0 && !arkadeOnly) {
					outputScript, err := outputScriptFromTaprootLeafScript(*in.TaprootLeafScript[0])
					if err != nil {
						log.WithError(err).Warnf("failed to compute output script for input %d", i)
						continue
					}

					convictions = append(
						convictions,
						domain.NewScriptConviction(outputScript, domain.Crime{
							Type:    domain.CrimeTypeBoardingInputSubmission,
							RoundID: roundId,
							Reason:  fmt.Sprintf("missing tapscript spend sig for input %d", i),
						}, banDuration),
					)
					continue
				}
			}
		}

		if len(convictions) > 0 {
			changes = round.Fail(errors.INTERNAL_ERROR.New("missing boarding inputs signatures"))
			go func() {
				if err := s.repoManager.Convictions().Add(ctx, convictions...); err != nil {
					log.WithError(err).Warn("failed to ban boarding inputs")
				}
			}()
			return
		}

		log.Debugf("signing forfeit txs and boarding inputs for round %s", roundId)
		signed, err := s.signer.SignBatchFinalization(ctx, ports.BatchFinalization{
			CommitmentTx: round.CommitmentTx,
			ForfeitTxs:   forfeitTxList,
			Intents:      leaves.intents,
		})
		if err != nil {
			changes = round.Fail(errors.INTERNAL_ERROR.New(
				"failed to sign forfeit txs and boarding inputs: %s", err,
			))
			return
		}
		if len(signed.ForfeitTxs) != len(forfeitTxList) {
			changes = round.Fail(errors.INTERNAL_ERROR.New(
				"signer returned %d forfeit txs, expected %d",
				len(signed.ForfeitTxs), len(forfeitTxList),
			))
			return
		}
		txToSign = signed.CommitmentTx

		forfeitTxs, err = s.signForfeitConnectors(ctx, signed.ForfeitTxs)
		if err != nil {
			changes = round.Fail(errors.INTERNAL_ERROR.New(
				"failed to sign forfeit txs: %s", err,
			))
			return
		}

		if convictions, valid := s.verifyForfeitTxsScripts(
			ctx, roundId, forfeitTxs, banDuration, leaves,
		); !valid {
			changes = round.Fail(errors.INTERNAL_ERROR.New("forfeit txs fail script validation"))
			if len(convictions) > 0 {
				go func() {
					if err := s.repoManager.Convictions().Add(ctx, convictions...); err != nil {
						log.WithError(err).Warn("failed to ban vtxos")
					}
				}()
			}
			return
		}
	}

	log.Debugf("signing commitment transaction for round %s\n", roundId)

	signedCommitmentTx, err := s.wallet.SignTransaction(ctx, txToSign, true)
	if err != nil {
		changes = round.Fail(errors.INTERNAL_ERROR.New("failed to sign commitment tx: %s", err))
		return
	}

	// TODO: test broadcast tx, then update everything in storage, then broadcast tx
	if _, err := s.wallet.BroadcastTransaction(ctx, signedCommitmentTx); err != nil {
		changes = round.Fail(errors.INTERNAL_ERROR.New(
			"failed to broadcast commitment tx: %s", err,
		))
		return
	}

	boardingAmount := calculateBoardingInputAmount(commitmentTx)
	// fees in sats
	collectedFees := calculateCollectedFees(round, boardingAmount)
	changes, err = round.EndFinalization(forfeitTxs, signedCommitmentTx, collectedFees)
	if err != nil {
		changes = round.Fail(errors.INTERNAL_ERROR.New("failed to finalize round: %s", err))
		return
	}

	if err := s.cache.CurrentRound().Upsert(ctx, func(m *domain.Round) *domain.Round {
		return round
	}); err != nil {
		changes = round.Fail(errors.INTERNAL_ERROR.New("failed to finalize round: %s", err))
		return
	}

	if err := s.cache.Settings().UpdateLastBatch(ctx, time.Now(), roundId); err != nil {
		log.WithError(err).Warn("failed to update last batch time and id in cache")
	}

	go s.sendBatchAlert(ctx, round, commitmentTx)

	log.Debugf("finalized round %s with commitment tx %s", roundId, commitmentTxid)
}

func (s *service) listenToScannerNotifications() {
	ctx := context.Background()
	locks := newKeyedMutex()

	backoff := time.Second
	streamCtx, cancelStream := context.WithCancel(s.ctx)
	ch := s.scanner.GetNotificationChannel(streamCtx)
	for {
		for tx := range ch {
			backoff = time.Second

			// A watched vtxo appears either as output or as input of the notified tx, never
			// both, so the two are handled in sequence by a single goroutine.
			go func(tx ports.TxNotification) {
				// If the tx contains any watched vtxo as output, mark vtxos as unrolled and trigger
				// the fraud detector eventually.
				if len(tx.Outputs) > 0 {
					func(utxos []domain.Utxo) {
						outpoints := make([]domain.Outpoint, 0, len(utxos))
						for _, u := range utxos {
							outpoints = append(outpoints, u.Outpoint)
						}
						vtxos, err := s.repoManager.Vtxos().GetVtxos(ctx, outpoints)
						if err != nil {
							log.WithError(err).Warnf(
								"failed to retrieve vtxos for onchain tx %s", tx.Txid,
							)
							return
						}
						// Nothing to do, skip checkpoint outputs, we watch them as well.
						if len(vtxos) <= 0 {
							return
						}

						vtxosToUnroll := make([]domain.Outpoint, 0, len(vtxos))
						for i := range vtxos {
							vtxo := vtxos[i]
							// Unschedule the checkpoint sweep task for a preconfirmed vtxo that got
							// unrolled.
							if vtxo.Preconfirmed {
								go func() {
									txs, err := s.repoManager.Rounds().GetTxsWithTxids(
										ctx, []string{vtxo.Txid},
									)
									if err != nil {
										log.WithError(err).Warn(
											"failed to retrieve txs, skipping...",
										)
										return
									}

									if len(txs) <= 0 {
										log.Warnf("tx %s not found", vtxo.Txid)
										return
									}

									ptx, err := psbt.NewFromRawBytes(
										strings.NewReader(txs[0]), true,
									)
									if err != nil {
										log.WithError(err).Warn("failed to parse tx, skipping...")
										return
									}

									// remove sweeper task for the associated checkpoint outputs
									for _, in := range ptx.UnsignedTx.TxIn {
										taskId := in.PreviousOutPoint.Hash.String()
										s.sweeper.removeTask(taskId)
										log.Debugf("sweeper: unscheduled task for tx %s", taskId)
									}
								}()
							}

							// Trigger the fraud detector to ensure the checkpoint/forfeit tx is
							// broadcasted as soon as possible.
							if vtxo.Spent {
								go func() {
									txType := "forfeit"
									if vtxo.Preconfirmed {
										txType = "checkpoint"
									}
									log.Infof(
										"fraud detected on vtxo %s, waiting for tx confirmation "+
											"to broadcast the %s tx...", vtxo.Outpoint, txType,
									)
									if err := s.reactToFraud(ctx, vtxo, locks); err != nil {
										log.WithError(err).Warnf(
											"failed to react to fraud for vtxo %s",
											vtxo.Outpoint.String(),
										)
									}
								}()
							}

							if !vtxo.Unrolled {
								vtxosToUnroll = append(vtxosToUnroll, vtxo.Outpoint)
							}
						}

						if len(vtxosToUnroll) > 0 {
							if err := s.repoManager.Vtxos().UnrollVtxos(
								ctx, vtxosToUnroll,
							); err != nil {
								log.WithError(err).WithField("vtxos", vtxosToUnroll).Warn(
									"failed to mark vtxo(s) as unrolled",
								)
								return
							}
							log.WithField("vtxos", vtxosToUnroll).Debugf(
								"unrolled %d vtxo(s)", len(vtxosToUnroll),
							)
						}
					}(tx.Outputs)
				}

				// Track the spend of unrolled vtxos not cosigned with us.
				if len(tx.Inputs) > 0 {
					outpoints := make([]domain.Outpoint, 0, len(tx.Inputs))
					for _, u := range tx.Inputs {
						outpoints = append(outpoints, u.Outpoint)
					}

					// Check if the spent unrolled vtxo is already tracked in db. If not, this is
					// the user spenidng the funds after the exit path's locktime expired.
					cosignedUtxos, err := s.repoManager.CosignedUtxos().GetUtxos(ctx, outpoints)
					if err != nil {
						log.WithError(err).Warnf("failed to retrieve utxos for tx %s", tx.Txid)
						return
					}
					tracked := make(map[domain.Outpoint]struct{}, len(cosignedUtxos))
					for _, u := range cosignedUtxos {
						tracked[u.Outpoint] = struct{}{}
					}

					// Watched scripts include the checkpoint outputs, spent by us when sweeping
					// them: only the inputs that are unrolled vtxos are tracked.
					vtxos, err := s.repoManager.Vtxos().GetVtxos(ctx, outpoints)
					if err != nil {
						log.WithError(err).Warnf("failed to retrieve vtxos for tx %s", tx.Txid)
						return
					}

					// The utxos point to the unrolled vtxos: no pubkey and amount, they are
					// resolved from the vtxo records.
					now := time.Now().Unix()
					utxos := make([]domain.Utxo, 0, len(vtxos))
					for _, vtxo := range vtxos {
						if _, ok := tracked[vtxo.Outpoint]; ok || !vtxo.Unrolled {
							continue
						}
						utxos = append(utxos, domain.Utxo{
							Outpoint:  vtxo.Outpoint,
							Spend:     domain.UtxoSpend{Txid: tx.Txid},
							CreatedAt: now,
						})
					}
					if len(utxos) <= 0 {
						return
					}
					if err := s.repoManager.CosignedUtxos().AddUtxos(ctx, utxos, ""); err != nil {
						log.WithError(err).Warnf(
							"failed to track unrolled vtxos spent by tx %s", tx.Txid,
						)
						return
					}
					log.Debugf("tracking %d unrolled vtxo(s) spent by tx %s", len(utxos), tx.Txid)

					// Confirmed directly, like boarding utxos, as there is no onchain tx event.
					s.watchSpentCosignedUtxos(tx.Txid)
				}
			}(tx)
		}
		cancelStream()

		if s.ctx.Err() != nil {
			return
		}
		log.Error("wallet notification stream closed, fraud detection is down until it reconnects")

		// it's not enough to reconnect the stream,
		// we also need to restore the watched scripts in the wallet.
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, time.Minute)
			streamCtx, cancelStream = context.WithCancel(s.ctx)
			ch = s.scanner.GetNotificationChannel(streamCtx)
			if err := s.restoreWatchingVtxos(); err != nil {
				log.WithError(err).Error("failed to restore watched scripts")
				cancelStream()
				continue
			}
			break
		}
	}
}

func (s *service) propagateEvents(ctx context.Context, round domain.Round) {
	lastEvent := round.Events()[len(round.Events())-1]
	events := make([]domain.Event, 0)
	switch ev := lastEvent.(type) {
	// RoundFinalizationStarted event must be handled differently
	// because it contains the vtxoTree and connectorsTree
	// and we need to propagate them in specific BatchTree events
	case domain.RoundFinalizationStarted:
		if len(ev.VtxoTree) > 0 {
			vtxoTree, err := tree.NewTxTree(ev.VtxoTree)
			if err != nil {
				log.WithError(err).Warn("failed to create vtxo tree")
				return
			}

			events = append(events, treeSignatureEvents(vtxoTree, 0, round.Id)...)
		}

		if len(ev.Connectors) > 0 {
			connectorTree, err := tree.NewTxTree(ev.Connectors)
			if err != nil {
				log.WithError(err).Warn("failed to create connector tree")
				return
			}

			connectorsIndex, err := s.cache.ForfeitTxs().GetConnectorsIndexes(ctx)
			if err != nil {
				log.WithError(err).Warn("failed to get connectors index")
				return
			}

			events = append(events, treeTxEvents(
				connectorTree, 1, round.Id, getConnectorTreeTopic(connectorsIndex),
			)...)
		}
	case domain.RoundFinalized:
		lastEvent = RoundFinalized{ev, round.CommitmentTxid}
	case domain.RoundFailed:
		intents, err := s.cache.Intents().GetSelectedIntents(ctx)
		if err != nil {
			log.WithError(err).Warn("failed to get selected intents")
			return
		}

		topics := make([]string, 0, len(intents))
		for _, intent := range intents {
			for _, input := range intent.Inputs {
				topics = append(topics, input.Outpoint.String())
			}

			for _, boardingInput := range intent.BoardingInputs {
				topics = append(topics, boardingInput.String())
			}
		}

		lastEvent = RoundFailed{ev, topics}
	}

	events = append(events, lastEvent)
	s.eventsCh <- events
}

func (s *service) propagateBatchStartedEvent(
	ctx context.Context,
	roundId string, intents []ports.TimedIntent, vtxoTreeExpiry arklib.RelativeLocktime,
) {
	hashedIntentIds := make([][32]byte, 0, len(intents))
	for _, intent := range intents {
		hashedIntentIds = append(hashedIntentIds, intent.HashID())
		log.Info(fmt.Sprintf("intent id: %x", intent.HashID()))
	}

	if err := s.cache.ConfirmationSessions().Init(ctx, hashedIntentIds); err != nil {
		log.WithError(err).Error("failed to init confirmation sessions")
		return
	}

	ev := BatchStarted{
		RoundEvent: domain.RoundEvent{
			Id:   roundId,
			Type: domain.EventTypeUndefined,
		},
		IntentIdsHashes: hashedIntentIds,
		BatchExpiry:     vtxoTreeExpiry.Value,
	}
	s.eventsCh <- []domain.Event{ev}
}

func (s *service) propagateRoundSigningStartedEvent(
	round *domain.Round, vtxoTree *tree.TxTree, cosignersPubkeys []string,
) {
	// reuse treeTxEvents to make sure the cosigner public key are encoded in the same way as the topics in the tree events
	// we can't reuse cosignersPubkeys, the topics expect the pubkeys to be compressed format
	treeEvents := treeTxEvents(vtxoTree, 0, round.Id, getVtxoTreeTopic)
	topicSet := make(map[string]struct{})
	for _, ev := range treeEvents {
		if txMsg, ok := ev.(TreeTxMessage); ok {
			for _, topic := range txMsg.Topic {
				topicSet[topic] = struct{}{}
			}
		}
	}
	topics := make([]string, 0, len(topicSet))
	for topic := range topicSet {
		topics = append(topics, topic)
	}

	events := append(
		treeEvents,
		RoundSigningStarted{
			RoundEvent: domain.RoundEvent{
				Id:   round.Id,
				Type: domain.EventTypeUndefined,
			},
			UnsignedCommitmentTx: round.CommitmentTx,
			CosignersPubkeys:     cosignersPubkeys,
			Topics:               topics,
		},
	)

	s.eventsCh <- events
}

func (s *service) propagateRoundSigningNoncesGeneratedEvent(
	roundId string, combinedNonces tree.TreeNonces,
	publicNoncesMap map[string]tree.TreeNonces, vtxoTree *tree.TxTree,
) {
	events := treeTxNoncesEvents(vtxoTree, roundId, publicNoncesMap)
	events = append(events, TreeNoncesAggregated{
		RoundEvent: domain.RoundEvent{
			Id:   roundId,
			Type: domain.EventTypeUndefined,
		},
		Nonces: combinedNonces,
	})

	s.eventsCh <- events
}

func (s *service) scheduleSweepBatchOutput(round domain.Round) {
	// Schedule the sweeping procedure only for completed round.
	if !round.IsEnded() {
		return
	}

	// if the round doesn't have a batch vtxo output, we do not need to sweep it
	if len(round.VtxoTree) <= 0 {
		return
	}

	settings, err := s.cache.Settings().Get(s.ctx)
	if err != nil {
		log.WithError(err).Warn("failed to get settings")
		return
	}
	vtxoTreeExpiry := settings.VtxoTreeExpiry

	blockTimestamp, err := waitForConfirmation(context.Background(), round.CommitmentTxid, s.wallet)
	if err != nil {
		log.WithError(err).Warnf(
			"failed to wait for confirmation of commitment tx %s, schedule task time may be inaccurate",
			round.CommitmentTxid,
		)
		blockTimestamp = &ports.BlockTimestamp{Time: time.Now().Unix()}
	}

	var expirationTimestamp int64
	var skipExpiryUpdate bool
	if s.sweeper.scheduler.Unit() == ports.BlockHeight {
		expirationTimestamp = int64(blockTimestamp.Height) + int64(vtxoTreeExpiry.Value)
		skipExpiryUpdate = true
	} else {
		expirationTimestamp = blockTimestamp.Time + vtxoTreeExpiry.Seconds()
	}

	if err := s.sweeper.scheduleBatchSweep(
		expirationTimestamp, round.CommitmentTxid, round.VtxoTree.RootTxid(), skipExpiryUpdate,
	); err != nil {
		log.WithError(err).Warn("failed to schedule sweep tx")
	}
}

func (s *service) checkForfeitsAndBoardingSigsSent(ctx context.Context, commitmentTxid string) {
	// NOTE: This assumes users submit all their signatures in one shot, and whatever
	// we get from the cache are all required sigs to finalize the boarding inputs
	// once we also sign them
	sigs, err := s.cache.BoardingInputs().GetSignatures(ctx, commitmentTxid)
	if err != nil {
		log.WithError(err).Error("failed to get boarding input signatures from cache")
		return
	}

	// Condition: all forfeit txs are signed and
	// the number of signed boarding inputs matches
	// numOfBoardingInputs we expect
	numOfBoardingInputs, err := s.cache.BoardingInputs().Get(ctx)
	if err != nil {
		log.WithError(err).Error("failed to get number of boarding inputs from cache")
		return
	}

	allForfeitTxsSigned, err := s.cache.ForfeitTxs().AllSigned(ctx)
	if err != nil {
		log.WithError(err).Error("failed to check if all forfeit txs are signed in cache")
		return
	}

	if allForfeitTxsSigned && numOfBoardingInputs == len(sigs) {
		select {
		case s.forfeitsBoardingSigsChan <- struct{}{}:
		default:
		}
	}
}

// collectForfeitTxs takes a snapshot of unsigned inputs before Pop resets the
// store. If anything is missing, it leaves the store untouched and returns an
// immutable snapshot that the ban goroutine can use after the next round starts.
func (s *service) collectForfeitTxs(
	ctx context.Context,
) (forfeitTxs []string, unsignedVtxoKeys []domain.Outpoint, err error) {
	unsignedVtxoKeys, err = s.cache.ForfeitTxs().GetUnsignedInputs(ctx)
	if err != nil {
		return nil, nil, err
	}
	if len(unsignedVtxoKeys) > 0 {
		return nil, slices.Clone(unsignedVtxoKeys), nil
	}

	forfeitTxs, err = s.cache.ForfeitTxs().Pop(ctx)
	if err != nil {
		return nil, nil, err
	}
	return forfeitTxs, nil, nil
}

func (s *service) getSpentVtxos(intents map[string]domain.Intent) []domain.Vtxo {
	outpoints := getSpentVtxos(intents)
	vtxos, _ := s.repoManager.Vtxos().GetVtxos(context.Background(), outpoints)
	return vtxos
}

func (s *service) startWatchingVtxos(vtxos []domain.Vtxo) error {
	scripts, err := s.extractVtxosScriptsForScanner(vtxos)
	if err != nil {
		return err
	}

	if len(scripts) <= 0 {
		return nil
	}

	return s.scanner.WatchScripts(context.Background(), scripts)
}

// checkpointOutputScripts parses each checkpoint tx PSBT and returns the
// hex-encoded pkscript of its first output. Corrupted rows are skipped so a
// single bad PSBT cannot abort restore/shutdown.
func checkpointOutputScripts(txs []domain.Tx) []string {
	scripts := make([]string, 0, len(txs))
	for _, tx := range txs {
		ptx, err := psbt.NewFromRawBytes(strings.NewReader(tx.Str), true)
		if err != nil || len(ptx.UnsignedTx.TxOut) == 0 {
			continue
		}
		scripts = append(scripts, hex.EncodeToString(ptx.UnsignedTx.TxOut[0].PkScript))
	}
	return scripts
}

// restoreWatchingVtxos re-registers every sweepable round's vtxo pubkeys
// with the chain scanner so we resume receiving notifications after a
// restart. The pubkey lookup uses the bulk repo method
// GetVtxoPubKeysByCommitmentTxids so we issue exactly two DB queries
// (one for the round list, one for all keys) regardless of how many
// sweepable rounds exist. The cross-process WatchScripts gRPC call is
// chunked by walletclient.WatchScripts to stay below the default
// 4 MiB gRPC max-message size at large script counts.
func (s *service) restoreWatchingVtxos() error {
	ctx := context.Background()

	commitmentTxIds, err := s.repoManager.Rounds().GetSweepableRounds(ctx)
	if err != nil {
		return err
	}

	if len(commitmentTxIds) == 0 {
		return nil
	}

	tapKeys, err := s.repoManager.Vtxos().
		GetVtxoPubKeysByCommitmentTxids(ctx, commitmentTxIds, 0)
	if err != nil {
		return err
	}

	scripts := make([]string, 0, len(tapKeys))
	for _, key := range tapKeys {
		// Skip values that are not a 32-byte x-only pubkey encoded as 64
		// hex chars. arkd writes valid keys, but defending against a
		// corrupted DB row here means a single bad pubkey cannot poison
		// the entire WatchScripts gRPC payload at startup recovery.
		decoded, err := hex.DecodeString(key)
		if err != nil || len(decoded) != 32 {
			continue
		}
		scripts = append(scripts, fmt.Sprintf("5120%s", key))
	}

	if len(tapKeys) > 0 {
		// Also watch finalized checkpoint txs' first output so we detect
		// onchain broadcast. Soft-fail: a DB error must not block startup
		checkpointTxs, err := s.repoManager.Vtxos().
			GetCheckpointTxsByVtxoPubKeys(ctx, tapKeys)
		if err != nil {
			log.WithError(err).Warn("failed to fetch checkpoint txs for restore")
		} else {
			scripts = append(scripts, checkpointOutputScripts(checkpointTxs)...)
		}
	}

	if len(scripts) == 0 {
		return nil
	}

	if err := s.scanner.WatchScripts(ctx, scripts); err != nil {
		return err
	}

	log.Debugf(
		"restored watching %d scripts (vtxo + checkpoint) from %d sweepable rounds",
		len(scripts), len(commitmentTxIds),
	)
	return nil
}

// markSweptBatches marks as swept the expired batches whose output was swept
// onchain but that were never recorded as such. It runs before
// repoManager.Reconcile, which then marks the vtxos of these batches as swept.
// Failures are logged and don't stop the node from starting.
func (s *service) markSweptBatches(ctx context.Context) {
	commitmentTxids, err := s.repoManager.Rounds().GetExpiredButNotSweptRounds(ctx)
	if err != nil {
		log.WithError(err).Warn("failed to get expired but not swept batches")
		return
	}

	batchesToSweep := make([]string, 0, len(commitmentTxids))
	for _, txid := range commitmentTxids {
		// For now, we assume we can trust the db about the unrolled state of vtxos, so we skip
		// checking in isBatchSwept whether the root of the tree is onchain to spare a call to the
		// onchain explorer.
		withCheckUnroll := false
		isSwept, err := s.isBatchSwept(ctx, txid, withCheckUnroll)
		if err != nil {
			log.WithError(err).Warnf("failed to check if batch %s is swept", txid)
			continue
		}
		if !isSwept {
			continue
		}

		batchesToSweep = append(batchesToSweep, txid)
	}

	if len(batchesToSweep) > 0 {
		if err := s.repoManager.Rounds().SweepRounds(ctx, batchesToSweep); err != nil {
			log.WithError(err).Warnf(
				"failed to mark %d/%d expired batches as swept",
				len(batchesToSweep), len(commitmentTxids),
			)
			return
		}
		log.Debugf(
			"marked %d/%d expired batches as swept", len(batchesToSweep), len(commitmentTxids),
		)
	}
}

// isBatchSwept takes an expired batch (commitment txid) and returns wheter it can be marked swept.
// withCheckUnroll should be set to true only if the assumption that the given batch doesn't
// include any unrolled vtxos can't be trusted. In that case, we check if the root of the tree
// is in mempool or blockchain to determine if the spent batch output was unrolled or swept.
func (s *service) isBatchSwept(
	ctx context.Context, commitmentTxid string, withCheckUnroll bool,
) (bool, error) {
	spent, err := s.wallet.GetOutpointStatus(ctx, domain.Outpoint{Txid: commitmentTxid, VOut: 0})
	if err != nil || !spent {
		return false, err
	}

	if !withCheckUnroll {
		return spent, nil
	}

	// Checking the root of the tree is onchain is enough to understand if the batch was unrolled
	// and return a nil round, or swept and return the actual one.
	vtxoTree, err := s.repoManager.Rounds().GetRoundVtxoTree(ctx, commitmentTxid)
	if err != nil {
		return false, err
	}

	tx, err := s.wallet.GetTransaction(ctx, vtxoTree.RootTxid())
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			return true, nil
		}
		return false, err
	}
	if len(tx) > 0 {
		return false, nil
	}
	return true, nil
}

func (s *service) stopWatchingVtxos(tapkeys []string) {
	scripts := make([]string, 0, len(tapkeys))
	for _, key := range tapkeys {
		// script = OP_1 OP_PUSHBYTES_32 <key>
		scripts = append(scripts, fmt.Sprintf("5120%s", key))
	}

	if len(tapkeys) > 0 {
		// Also unwatch finalized checkpoint txs' first output. Soft-fail:
		// a DB glitch on shutdown leaves the scanner watching
		checkpointTxs, err := s.repoManager.Vtxos().
			GetCheckpointTxsByVtxoPubKeys(context.Background(), tapkeys)
		if err != nil {
			log.WithError(err).Warn(
				"failed to fetch checkpoint txs for shutdown unwatch",
			)
		} else {
			scripts = append(scripts, checkpointOutputScripts(checkpointTxs)...)
		}
	}

	if len(scripts) <= 0 {
		return
	}

	for {
		if err := s.scanner.UnwatchScripts(context.Background(), scripts); err != nil {
			log.WithError(err).Warn("failed to stop watching vtxos, retrying in a moment...")
			time.Sleep(100 * time.Millisecond)
			continue
		}
		log.Debugf("stopped watching %d scripts (vtxo + checkpoint)", len(scripts))
		break
	}
}

// restoreWatchingCosignedUtxos gets all cosigned utxos that have the spending tx still unconfirmed
// and starts a goroutine to wait for the confirmation and subsequent update of the db records.
func (s *service) restoreWatchingCosignedUtxos() error {
	repo := s.repoManager.CosignedUtxos()
	cosignedUtxos, boardingUtxos, unrolledVtxos, err := repo.GetUnconfirmedUtxos(s.ctx)
	if err != nil {
		return err
	}

	txs := make(map[string]*domain.OnchainTx, 0)
	for _, utxo := range cosignedUtxos {
		if _, ok := txs[utxo.Spend.Txid]; !ok {
			txs[utxo.Spend.Txid] = &domain.OnchainTx{
				Stage:         domain.Stage{Code: int(domain.OnchainTxBroadcastedStage)},
				BroadcastedAt: utxo.CreatedAt,
				Txid:          utxo.Spend.Txid,
				SignedInputs: map[string]struct{}{
					utxo.String(): {},
				},
			}
			continue
		}

		txs[utxo.Spend.Txid].SignedInputs[utxo.String()] = struct{}{}
	}

	for _, tx := range txs {
		go s.waitForSpendConfirmationAndUpdateUtxos(tx)
	}

	utxos := append([]domain.Utxo{}, boardingUtxos...)
	utxos = append(utxos, unrolledVtxos...)
	seen := make(map[string]struct{})
	for _, utxo := range utxos {
		if _, ok := seen[utxo.Spend.Txid]; ok {
			continue
		}
		seen[utxo.Spend.Txid] = struct{}{}
		go s.watchSpentCosignedUtxos(utxo.Spend.Txid)
	}
	return nil
}

// extractVtxosScriptsForScanner extracts the scripts for the vtxos to be watched by the scanner
// it excludes subdust vtxos scripts and duplicates
// it logs errors and continues in order to not block the start/stop watching vtxos operations
func (s *service) extractVtxosScriptsForScanner(vtxos []domain.Vtxo) ([]string, error) {
	dustLimit, err := s.wallet.GetDustAmount(context.Background())
	if err != nil {
		return nil, err
	}

	indexedScripts := make(map[string]struct{})
	scripts := make([]string, 0)

	for _, vtxo := range vtxos {
		// skip OP_RETURN outputs
		if vtxo.Amount < dustLimit {
			continue
		}

		vtxoTapKeyBytes, err := hex.DecodeString(vtxo.PubKey)
		if err != nil {
			log.WithError(err).Warnf("failed to decode vtxo pubkey: %s", vtxo.PubKey)
			continue
		}

		vtxoTapKey, err := schnorr.ParsePubKey(vtxoTapKeyBytes)
		if err != nil {
			log.WithError(err).Warnf("failed to parse vtxo pubkey: %s", vtxo.PubKey)
			continue
		}

		p2trScript, err := script.P2TRScript(vtxoTapKey)
		if err != nil {
			log.WithError(err).
				Warnf("failed to compute P2TR script from vtxo pubkey: %s", vtxo.PubKey)
			continue
		}

		scriptHex := hex.EncodeToString(p2trScript)

		if _, ok := indexedScripts[scriptHex]; !ok {
			indexedScripts[scriptHex] = struct{}{}
			scripts = append(scripts, scriptHex)
		}
	}

	return scripts, nil
}

func (s *service) saveEvents(
	ctx context.Context, id string, events []domain.Event,
) error {
	if len(events) <= 0 {
		return nil
	}
	return s.repoManager.Events().Save(ctx, domain.RoundTopic, id, events)
}

func chainParams(network arklib.Network) *chaincfg.Params {
	switch network.Name {
	case arklib.Bitcoin.Name:
		return &chaincfg.MainNetParams
	case arklib.BitcoinTestNet.Name:
		return &chaincfg.TestNet3Params
	//case arklib.BitcoinTestNet4.Name: //TODO uncomment once supported
	//	return &chaincfg.TestNet4Params
	case arklib.BitcoinSigNet.Name:
		return &chaincfg.SigNetParams
	case arklib.BitcoinMutinyNet.Name:
		return &arklib.MutinyNetSigNetParams
	case arklib.BitcoinRegTest.Name:
		return &chaincfg.RegressionNetParams
	default:
		return &chaincfg.MainNetParams
	}
}

func (s *service) processBoardingInputs(
	ctx context.Context,
	intentTxid string, boardingUtxos []boardingIntentInput, settings ports.Settings,
) ([]ports.BoardingInput, errors.Error) {
	boardingExitDelay := settings.BoardingExitDelay
	unilateralExitDelay := settings.UnilateralExitDelay

	scripts := make([]string, 0)
	outpoints := make([]wire.OutPoint, 0)

	// extract the scripts and outpoints from the boarding utxos
	// in order to trigger watch and rescan operations
	for _, input := range boardingUtxos {
		script, err := input.OutputScript()
		if err != nil {
			return nil, errors.INVALID_VTXO_SCRIPT.New(
				"failed to compute output script of boarding input %s: %w", input.Outpoint, err,
			).WithMetadata(errors.InvalidVtxoScriptMetadata{Tapscripts: input.Tapscripts})
		}
		scripts = append(scripts, hex.EncodeToString(script))

		txHash, err := chainhash.NewHashFromStr(input.Txid)
		if err != nil {
			return nil, errors.INTERNAL_ERROR.New("failed to parse txid: %w", err).
				WithMetadata(map[string]any{"txid": input.Txid})
		}

		outpoints = append(outpoints, wire.OutPoint{
			Hash:  *txHash,
			Index: input.VOut,
		})
	}

	if err := s.scanner.WatchScripts(ctx, scripts); err != nil {
		return nil, errors.INTERNAL_ERROR.New("failed to watch boarding scripts: %w", err).
			WithMetadata(map[string]any{"scripts": scripts})
	}

	defer func() {
		if err := s.scanner.UnwatchScripts(ctx, scripts); err != nil {
			log.WithError(err).Warnf(
				"failed to unwatch boarding scripts for intent %s", intentTxid,
			)
		}
	}()

	// we must rescan the utxos to ensure nbxplorer is aware of the boarding transactions
	if err := s.scanner.RescanUtxos(ctx, outpoints); err != nil {
		return nil, errors.INTERNAL_ERROR.New("failed to rescan boarding utxos: %w", err).
			WithMetadata(map[string]any{"outpoints": outpoints})
	}

	boardingInputs := make([]ports.BoardingInput, 0)
	// Only the funding tx and its confirmation are memoized per txid. The
	// per-output validation below runs for every input, since two boarding
	// utxos can share a funding tx while carrying different tapscripts, exit
	// delays and amounts.
	boardingTxs := make(map[string]fundingTx, 0) // txid -> funding tx
	now := time.Now()

	// Get the tip only once for all boarding utxos we have to check. This is used only in dev
	// mode if the delays are configured in blocks.
	var tip *ports.BlockTimestamp
	var tipErr error
	getTip := func() (*ports.BlockTimestamp, error) {
		if tip == nil && tipErr == nil {
			tip, tipErr = s.wallet.GetCurrentBlockTime(ctx)
		}
		return tip, tipErr
	}

	for _, input := range boardingUtxos {
		if len(input.Tapscripts) == 0 {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"missing taptree for input %s", input.Outpoint,
			).WithMetadata(errors.InputMetadata{
				Txid:       intentTxid,
				InputIndex: int(input.VOut),
			})
		}

		funding, ok := boardingTxs[input.Txid]
		if !ok {
			fetchedTx, blockTimestamp, err := s.fetchConfirmedTx(ctx, input.Txid)
			if err != nil {
				return nil, errors.INVALID_PSBT_INPUT.New(
					"failed to validate boarding input: %w", err,
				).WithMetadata(errors.InputMetadata{
					Txid:       intentTxid,
					InputIndex: int(input.VOut),
				})
			}
			funding = fundingTx{tx: *fetchedTx, blockTimestamp: blockTimestamp}
			boardingTxs[input.Txid] = funding
		}

		if err := validateBoardingInput(funding, getTip, input, now, settings); err != nil {
			if tipErr != nil {
				return nil, errors.INTERNAL_ERROR.New("failed to get chain tip: %w", tipErr)
			}
			return nil, errors.INVALID_PSBT_INPUT.New(
				"failed to validate boarding input: %w", err,
			).WithMetadata(errors.InputMetadata{
				Txid:       intentTxid,
				InputIndex: int(input.VOut),
			})
		}

		// validateBoardingInput already checked the vout is in range.
		tx := funding.tx
		prevout := tx.TxOut[input.VOut]

		if !bytes.Equal(prevout.PkScript, input.witnessUtxo.PkScript) {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"invalid witness utxo script: got %x expected %x",
				prevout.PkScript,
				input.witnessUtxo.PkScript,
			).
				WithMetadata(errors.InputMetadata{Txid: intentTxid, InputIndex: int(input.VOut)})
		}

		if prevout.Value != int64(input.witnessUtxo.Value) {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"invalid witness utxo value: got %d expected %d",
				prevout.Value,
				input.witnessUtxo.Value,
			).
				WithMetadata(errors.InputMetadata{Txid: intentTxid, InputIndex: int(input.VOut)})
		}

		exitDelay := boardingExitDelay
		if input.isUnrolledVtxo {
			exitDelay = unilateralExitDelay
		}

		boardingInput, err := newBoardingInput(
			tx,
			input.Input,
			settings.SignerPubkey,
			settings.DeprecatedSignerPubkeys,
			time.Now(),
			exitDelay,
			settings.AllowCSVBlockType(),
			input.arkadeHashes...,
		)
		if err != nil {
			return nil, errors.INVALID_PSBT_INPUT.Wrap(err).WithMetadata(
				errors.InputMetadata{Txid: tx.TxID(), InputIndex: int(input.VOut)},
			)
		}

		boardingInputs = append(boardingInputs, *boardingInput)
	}

	return boardingInputs, nil
}

// fundingTx is a boarding input's funding transaction plus its confirmation,
// both of which are per-transaction and so safe to memoize across inputs.
type fundingTx struct {
	tx             wire.MsgTx
	blockTimestamp *ports.BlockTimestamp
}

// fetchConfirmedTx retrieves a funding tx and asserts it is confirmed. Both are
// properties of the transaction, not of an individual output, so the caller may
// memoize the result per txid.
func (s *service) fetchConfirmedTx(
	ctx context.Context, txid string,
) (*wire.MsgTx, *ports.BlockTimestamp, error) {
	txhex, err := s.wallet.GetTransaction(ctx, txid)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get tx %s: %s", txid, err)
	}

	var tx wire.MsgTx
	if err := tx.Deserialize(hex.NewDecoder(strings.NewReader(txhex))); err != nil {
		return nil, nil, fmt.Errorf("failed to deserialize tx %s: %s", txid, err)
	}

	confirmed, blockTimestamp, err := s.wallet.IsTransactionConfirmed(ctx, txid)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to check tx %s: %s", txid, err)
	}

	if !confirmed {
		return nil, nil, fmt.Errorf("tx %s not confirmed", txid)
	}

	return &tx, blockTimestamp, nil
}

// validateBoardingInput validates a single boarding input against its already
// fetched funding tx. Every check here depends on the specific output being
// spent (its tapscripts, its exit delay, its amount), so it must run for every
// input, even when several inputs share one funding tx. getTip is called only
// when the exit delay is block-typed.
func validateBoardingInput(
	funding fundingTx, getTip func() (*ports.BlockTimestamp, error),
	input boardingIntentInput, now time.Time, settings ports.Settings,
) error {
	boardingExitDelay := settings.BoardingExitDelay
	unilateralExitDelay := settings.UnilateralExitDelay
	utxoMinAmount := settings.UtxoMinAmount
	utxoMaxAmount := settings.UtxoMaxAmount
	unrolledVtxoMinExpiryMargin := settings.UnrolledVtxoMinExpiryMargin

	vtxoScript, err := script.ParseVtxoScript(input.Tapscripts)
	if err != nil {
		return err
	}

	// validate the vtxo script
	expectedExitDelay := boardingExitDelay
	if input.isUnrolledVtxo {
		expectedExitDelay = unilateralExitDelay
	}

	minAllowedCSV := arklib.RelativeLocktime{
		Type:  expectedExitDelay.Type,
		Value: expectedExitDelay.Value,
	}

	if err := validateVtxoScriptForSigners(
		vtxoScript, settings.SignerPubkey, settings.DeprecatedSignerPubkeys,
		time.Now(), minAllowedCSV, settings.AllowCSVBlockType(), input.arkadeHashes...,
	); err != nil {
		return fmt.Errorf("invalid vtxo script: %s", err)
	}

	exitDelay, err := vtxoScript.SmallestExitDelay()
	if err != nil && err != script.ErrNoExitLeaf {
		return fmt.Errorf("failed to get exit delay: %s", err)
	}

	// Without an exit leaf every leaf needs the signer, so there is no CSV to check.
	if exitDelay != nil {
		// Get the tip only if delays are configured in blocks.
		var tip *ports.BlockTimestamp
		if exitDelay.Type == arklib.LocktimeTypeBlock {
			if tip, err = getTip(); err != nil {
				return fmt.Errorf("failed to get chain tip: %w", err)
			}
		}

		// Ensure the CSV is far enough from expiring so the batch has time to finalize before the
		// exit path becomes available.
		expiresSoon, err := isExitDelayExpired(
			funding.blockTimestamp, tip, *exitDelay, unrolledVtxoMinExpiryMargin, now,
		)
		if err != nil {
			return err
		}
		if expiresSoon {
			return fmt.Errorf(
				"CSV of utxo %s expires too soon (within %s)",
				input.String(), unrolledVtxoMinExpiryMargin,
			)
		}

		// If the intent is registered using a exit path that contains CSV delay, we want to
		// verify it by shifitng the current "now" in the future of the duration of the smallest
		// exit delay. This way, any exit order guaranteed by the exit path is maintained at
		// intent registration
		if !input.locktimeDisabled {
			remaining, err := locktimeTillExitDelay(
				funding.blockTimestamp, tip, *input.locktime, *exitDelay, now,
			)
			if err != nil {
				return err
			}
			if remaining > 0 {
				unit := "seconds"
				if input.locktime.Type == arklib.LocktimeTypeBlock {
					unit = "blocks"
				}
				return fmt.Errorf(
					"vtxo script can be used for intent registration in %d %s", remaining, unit,
				)
			}
		}
	}

	if int(input.VOut) >= len(funding.tx.TxOut) {
		return fmt.Errorf(
			"invalid vout index %d for tx %s (tx has %d outputs)",
			input.VOut, input.Txid, len(funding.tx.TxOut),
		)
	}

	if utxoMaxAmount >= 0 {
		if funding.tx.TxOut[input.VOut].Value > utxoMaxAmount {
			return fmt.Errorf(
				"boarding input amount is higher than max utxo amount:%d", utxoMaxAmount,
			)
		}
	}
	if funding.tx.TxOut[input.VOut].Value < utxoMinAmount {
		return fmt.Errorf(
			"boarding input amount is lower than min utxo amount:%d", utxoMinAmount,
		)
	}

	return nil
}

// verifyClosureNotLocked rejects a CLTV closure whose locktime is past the chain tip.
func (s *service) verifyClosureNotLocked(ctx context.Context, closure script.Closure) errors.Error {
	cltv, ok := closure.(*script.CLTVMultisigClosure)
	if !ok {
		return nil
	}
	blocktimestamp, err := s.wallet.GetCurrentBlockTime(ctx)
	if err != nil {
		return errors.INTERNAL_ERROR.New("get current block time failed: %w", err)
	}
	current, locktimeType := int64(blocktimestamp.Height), "height"
	if cltv.Locktime.IsSeconds() {
		current, locktimeType = blocktimestamp.Time, "time"
	}
	if int64(cltv.Locktime) > current {
		return errors.FORFEIT_CLOSURE_LOCKED.New(
			"closure is CLTV locked, %d > %d (block %s)", cltv.Locktime, current, locktimeType,
		).WithMetadata(errors.ForfeitClosureLockedMetadata{
			Locktime:        int(cltv.Locktime),
			CurrentLocktime: int(current),
			Type:            locktimeType,
		})
	}
	return nil
}

func (s *service) validateVtxoInput(
	tapscripts txutils.TapTree, expectedTapKey *btcec.PublicKey, vtxoCreatedAt int64,
	txid string, inputIndex int, settings ports.Settings, arkadeHashes [][]byte,
) errors.Error {
	vtxoScript, err := script.ParseVtxoScript(tapscripts)
	if err != nil {
		return errors.INVALID_VTXO_SCRIPT.New("failed to parse vtxo taproot tree: %w", err).
			WithMetadata(errors.InvalidVtxoScriptMetadata{
				Tapscripts: tapscripts,
			})
	}

	smallestExitDelay, err := vtxoScript.SmallestExitDelay()
	if err != nil && err != script.ErrNoExitLeaf {
		return errors.INVALID_VTXO_SCRIPT.New("failed to get smallest exit delay: %w", err).
			WithMetadata(errors.InvalidVtxoScriptMetadata{Tapscripts: tapscripts})
	}

	minAllowedExitDelay := settings.UnilateralExitDelay
	vtxoNoCsvValidationCutoffDate := settings.VtxoNoCsvValidationCutoffDate

	// if the vtxo was created before the vtxoNoCsvValidationCutoffTime date, we use the smallest
	// exit delay as the minimum allowed exit delay in validation: making the CSV check always
	// successful.
	if smallestExitDelay != nil &&
		time.Unix(vtxoCreatedAt, 0).Before(vtxoNoCsvValidationCutoffDate) {
		minAllowedExitDelay = *smallestExitDelay
	}

	if err := validateVtxoScriptForSigners(
		vtxoScript, settings.SignerPubkey, settings.DeprecatedSignerPubkeys,
		time.Now(), minAllowedExitDelay, settings.AllowCSVBlockType(), arkadeHashes...,
	); err != nil {
		return errors.INVALID_VTXO_SCRIPT.New("invalid vtxo script: %w", err).
			WithMetadata(errors.InvalidVtxoScriptMetadata{Tapscripts: tapscripts})
	}

	tapKey, _, err := vtxoScript.TapTree()
	if err != nil {
		return errors.INVALID_VTXO_SCRIPT.New("failed to compute taproot tree: %w", err).
			WithMetadata(errors.InvalidVtxoScriptMetadata{Tapscripts: tapscripts})
	}

	if !bytes.Equal(schnorr.SerializePubKey(tapKey), schnorr.SerializePubKey(expectedTapKey)) {
		return errors.INVALID_PSBT_INPUT.New(
			"taproot key mismatch: got %x expected %x",
			schnorr.SerializePubKey(tapKey), schnorr.SerializePubKey(expectedTapKey),
		).WithMetadata(errors.InputMetadata{Txid: txid, InputIndex: inputIndex})
	}
	return nil
}

func (s *service) verifyForfeitTxsSigs(
	ctx context.Context,
	roundId string,
	txs []string,
	banDuration *time.Duration,
	leaves *tweakedLeaves,
) []domain.Conviction {
	convictions, _ := s.convictInvalidForfeitTxs(
		ctx, roundId, txs, banDuration, func(tx string) error {
			return s.verifyForfeitTx(tx, leaves)
		},
	)
	return convictions
}

func (s *service) verifyForfeitTxsScripts(
	ctx context.Context, roundId string, forfeitTxs []domain.ForfeitTx,
	banDuration *time.Duration, leaves *tweakedLeaves,
) (convictions []domain.Conviction, valid bool) {
	txs := make([]string, 0, len(forfeitTxs))
	for _, forfeitTx := range forfeitTxs {
		txs = append(txs, forfeitTx.Tx)
	}
	convictions, valid = s.convictInvalidForfeitTxs(
		ctx, roundId, txs, banDuration, verifyFinalizedTxScripts,
	)
	if valid {
		return nil, true
	}
	for _, tx := range txs {
		if err := s.verifyForfeitTx(tx, leaves); err != nil {
			log.WithError(err).Errorf(
				"operator produced an invalid forfeit signature in round %s, cannot ban", roundId,
			)
			return nil, false
		}
	}
	return convictions, false
}

func (s *service) convictInvalidForfeitTxs(
	ctx context.Context, roundId string, txs []string, banDuration *time.Duration,
	verify func(tx string) error,
) (convictions []domain.Conviction, valid bool) {
	nbWorkers := runtime.NumCPU()
	jobs := make(chan string, len(txs))

	mutx := &sync.Mutex{}
	crimes := make(map[domain.Outpoint]domain.Crime) // vtxo outpoint -> crime
	var invalid atomic.Bool

	wg := sync.WaitGroup{}
	wg.Add(nbWorkers)

	for range nbWorkers {
		go func() {
			defer wg.Done()

			for tx := range jobs {
				if err := verify(tx); err != nil {
					invalid.Store(true)

					verificationErr := err
					vtxoOutpoint, extractErr := extractVtxoOutpointFromSignedForfeitTx(tx)
					if extractErr != nil {
						log.WithError(extractErr).
							Errorf(
								"failed to extract vtxo outpoint from forfeit tx in round %s, "+
									"cannot ban", roundId,
							)
						continue
					}

					crime := domain.Crime{
						Type:    domain.CrimeTypeForfeitInvalidSignature,
						RoundID: roundId,
						Reason:  verificationErr.Error(),
					}

					mutx.Lock()
					if _, ok := crimes[vtxoOutpoint]; ok {
						crime.Reason += fmt.Sprintf(", %s", crimes[vtxoOutpoint].Reason)
					}
					crimes[vtxoOutpoint] = crime
					mutx.Unlock()
				}
			}
		}()
	}

	for _, tx := range txs {
		jobs <- tx
	}
	close(jobs)
	wg.Wait()

	if len(crimes) == 0 {
		return nil, !invalid.Load()
	}

	outpoints := make([]domain.Outpoint, 0, len(crimes))
	for outpoint := range crimes {
		outpoints = append(outpoints, outpoint)
	}

	// Read from the vtxo the forfeit spends, not from the leaf the tx carries:
	// the leaf is the sender's to choose, so deriving the script from it lets a
	// forfeit name a script its sender does not own.
	vtxos, err := s.repoManager.Vtxos().GetVtxos(ctx, outpoints)
	if err != nil {
		log.WithError(err).Errorf(
			"failed to load vtxos for forfeit convictions in round %s, cannot ban", roundId,
		)
		return nil, !invalid.Load()
	}

	convictions = make([]domain.Conviction, 0, len(vtxos))
	for _, vtxo := range vtxos {
		crime, ok := crimes[vtxo.Outpoint]
		if !ok {
			continue
		}
		outputScript, err := vtxo.OutputScript()
		if err != nil {
			log.WithError(err).
				Warnf("failed to compute output script for vtxo %s", vtxo.Outpoint)
			continue
		}
		convictions = append(convictions, domain.NewScriptConviction(
			hex.EncodeToString(outputScript), crime, banDuration,
		))
	}

	return convictions, !invalid.Load()
}

func (s *service) GetIntentByTxid(
	ctx context.Context,
	txid string,
) (*domain.Intent, errors.Error) {
	intent, err := s.repoManager.Rounds().GetIntentByTxid(ctx, txid)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New(
			"failed to get intent by txid %s: %w", txid, err,
		)
	}
	if intent == nil {
		return nil, errors.INTENT_NOT_FOUND.New(
			"intent with txid %s not found", txid,
		)
	}

	return intent, nil
}

func (s *service) GetIntentByProofs(
	ctx context.Context, proof intent.Proof, message intent.GetIntentMessage,
) ([]*domain.Intent, errors.Error) {
	if err := blockchain.CheckTransactionSanity(btcutil.NewTx(proof.UnsignedTx)); err != nil {
		return nil, errors.INVALID_INTENT_PROOF.Wrap(err)
	}

	matches, err := s.verifyIntentProofAndFindMatches(ctx, proof, message)
	if err != nil {
		return nil, err
	}

	result := make([]*domain.Intent, 0, len(matches))
	for _, m := range matches {
		i := m.Intent
		result = append(result, &i)
	}

	return result, nil
}

// verifyIntentProofAndFindMatches validates proof-of-ownership inputs, signs and
// verifies the proof, then returns all cached intents whose inputs overlap with
// the proof outpoints.
func (s *service) verifyIntentProofAndFindMatches(
	ctx context.Context, proof intent.Proof, message intentProofMessage,
) ([]ports.TimedIntent, errors.Error) {
	settings, err := s.cache.Settings().Get(ctx)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("failed to get settings: %w", err)
	}

	if expireAt := message.GetExpireAt(); expireAt > 0 {
		if time.Now().After(time.Unix(expireAt, 0)) {
			return nil, errors.INVALID_INTENT_TIMERANGE.New("proof of ownership expired").
				WithMetadata(errors.IntentTimeRangeMetadata{
					ValidAt:  0,
					ExpireAt: expireAt,
					Now:      time.Now().Unix(),
				})
		}
	}

	encodedMessage, err := message.Encode()
	if err != nil {
		return nil, errors.INVALID_INTENT_MESSAGE.New("failed to encode message: %w", err).
			WithMetadata(errors.InvalidIntentMessageMetadata{Message: message.GetBaseMessage()})
	}

	if _, err := s.verifyAndSignIntentProof(ctx, &proof, encodedMessage, settings); err != nil {
		return nil, err
	}

	outpoints := proof.GetOutpoints()
	proofTxid := proof.UnsignedTx.TxID()

	boardingTxs := make(map[string]wire.MsgTx)
	for i, outpoint := range outpoints {
		psbtInput := proof.Inputs[i+1]

		vtxoOutpoint := domain.Outpoint{
			Txid: outpoint.Hash.String(),
			VOut: outpoint.Index,
		}

		vtxosResult, err := s.repoManager.Vtxos().GetVtxos(ctx, []domain.Outpoint{vtxoOutpoint})
		if err != nil || len(vtxosResult) == 0 {
			if _, ok := boardingTxs[vtxoOutpoint.Txid]; !ok {
				txhex, err := s.wallet.GetTransaction(ctx, outpoint.Hash.String())
				if err != nil {
					return nil, errors.TX_NOT_FOUND.New(
						"failed to get boarding input tx %s: %s", vtxoOutpoint.Txid, err,
					).WithMetadata(errors.TxNotFoundMetadata{Txid: vtxoOutpoint.Txid})
				}

				var tx wire.MsgTx
				if err := tx.Deserialize(hex.NewDecoder(strings.NewReader(txhex))); err != nil {
					return nil, errors.INVALID_PSBT_INPUT.New(
						"failed to deserialize boarding tx %s: %s", vtxoOutpoint.Txid, err,
					).WithMetadata(errors.InputMetadata{Txid: proofTxid, InputIndex: i + 1})
				}

				boardingTxs[vtxoOutpoint.Txid] = tx
			}

			tx := boardingTxs[vtxoOutpoint.Txid]
			if int(vtxoOutpoint.VOut) >= len(tx.TxOut) {
				return nil, errors.INVALID_PSBT_INPUT.New(
					"invalid vout index %d for tx %s (tx has %d outputs)",
					vtxoOutpoint.VOut, vtxoOutpoint.Txid, len(tx.TxOut),
				).WithMetadata(errors.InputMetadata{Txid: proofTxid, InputIndex: i + 1})
			}
			prevout := tx.TxOut[vtxoOutpoint.VOut]

			if !bytes.Equal(prevout.PkScript, psbtInput.WitnessUtxo.PkScript) {
				return nil, errors.INVALID_PSBT_INPUT.New(
					"pkscript mismatch: got %x expected %x",
					prevout.PkScript,
					psbtInput.WitnessUtxo.PkScript,
				).WithMetadata(errors.InputMetadata{Txid: proofTxid, InputIndex: i + 1})
			}

			if prevout.Value != int64(psbtInput.WitnessUtxo.Value) {
				return nil, errors.INVALID_PSBT_INPUT.New(
					"invalid witness utxo value: got %d expected %d",
					prevout.Value,
					psbtInput.WitnessUtxo.Value,
				).WithMetadata(errors.InputMetadata{Txid: proofTxid, InputIndex: i + 1})
			}

			continue
		}

		vtxo := vtxosResult[0]

		if psbtInput.WitnessUtxo.Value != int64(vtxo.Amount) {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"invalid witness utxo value: got %d expected %d",
				psbtInput.WitnessUtxo.Value,
				vtxo.Amount,
			).WithMetadata(errors.InputMetadata{Txid: proofTxid, InputIndex: i + 1})
		}

		pubkeyBytes, err := hex.DecodeString(vtxo.PubKey)
		if err != nil {
			return nil, errors.INTERNAL_ERROR.New("failed to decode vtxo pubkey: %w", err).
				WithMetadata(map[string]any{
					"vtxo_pubkey": vtxo.PubKey,
				})
		}

		pubkey, err := schnorr.ParsePubKey(pubkeyBytes)
		if err != nil {
			return nil, errors.INTERNAL_ERROR.New("failed to parse vtxo pubkey: %w", err).
				WithMetadata(map[string]any{
					"vtxo_pubkey": vtxo.PubKey,
				})
		}

		pkScript, err := script.P2TRScript(pubkey)
		if err != nil {
			return nil, errors.INTERNAL_ERROR.New(
				"failed to compute P2TR script from vtxo pubkey: %w", err,
			).WithMetadata(map[string]any{
				"vtxo_pubkey": vtxo.PubKey,
			})
		}

		if !bytes.Equal(pkScript, psbtInput.WitnessUtxo.PkScript) {
			return nil, errors.INVALID_PSBT_INPUT.New(
				"invalid witness utxo script: got %x expected %x",
				psbtInput.WitnessUtxo.PkScript,
				pkScript,
			).WithMetadata(errors.InputMetadata{Txid: proofTxid, InputIndex: i + 1})
		}
	}

	allIntents, err := s.cache.Intents().ViewAll(ctx, nil)
	if err != nil {
		return nil, errors.INTERNAL_ERROR.New("failed to view all intents: %w", err)
	}

	seen := make(map[string]struct{})
	var matches []ports.TimedIntent
	for _, ti := range allIntents {
		for _, in := range ti.Inputs {
			for _, op := range outpoints {
				if in.Txid == op.Hash.String() && in.VOut == op.Index {
					if _, ok := seen[ti.Id]; !ok {
						seen[ti.Id] = struct{}{}
						matches = append(matches, ti)
					}
				}
			}
		}
		for _, in := range ti.BoardingInputs {
			for _, op := range outpoints {
				if in.Txid == op.Hash.String() && in.VOut == op.Index {
					if _, ok := seen[ti.Id]; !ok {
						seen[ti.Id] = struct{}{}
						matches = append(matches, ti)
					}
				}
			}
		}
	}

	return matches, nil
}

func (s *service) verifyAndSignIntentProof(
	ctx context.Context, proof *intent.Proof, encodedMessage string, settings *ports.Settings,
) (encodedProof string, err errors.Error) {
	if err := rejectCSVTapscript(proof.Packet); err != nil {
		return "", err
	}

	encodedProof, encErr := proof.B64Encode()
	if encErr != nil {
		return "", errors.INVALID_INTENT_PSBT.New("failed to encode proof: %w", encErr).
			WithMetadata(errors.PsbtMetadata{Tx: proof.UnsignedTx.TxID()})
	}

	signerPubkeys := allSignerPubkeys(settings)
	arkadeKeysByVin, arkadeErr := arkadeKeysByInput(&proof.Packet, signerPubkeys, 1)
	if arkadeErr != nil {
		return "", errors.INVALID_INTENT_PROOF.New("%w", arkadeErr).
			WithMetadata(errors.InvalidIntentProofMetadata{
				Proof:   encodedProof,
				Message: encodedMessage,
			})
	}

	arkadeKeys := slices.Concat(slices.Collect(maps.Values(arkadeKeysByVin))...)
	if err := verifyIntentProofSigs(
		encodedProof, encodedMessage, append(signerPubkeys, arkadeKeys...),
	); err != nil {
		return "", err
	}
	if len(arkadeKeys) <= 0 {
		return encodedProof, nil
	}
	// arkade-only leaves need no signature: bound the scripts before any lookup or emulation
	if weight := computeWeight(proof.UnsignedTx); weight > settings.MaxTxWeight {
		return "", errors.TX_TOO_LARGE.New("proof weight is too high: %d", weight).
			WithMetadata(errors.TxTooLargeMetadata{
				Weight:    int(weight),
				MaxWeight: int(settings.MaxTxWeight),
			})
	}

	encodedProof, err = s.signIntent(ctx, proof, encodedMessage)
	if err != nil {
		return "", err
	}
	if err := verifyIntentProofSigs(encodedProof, encodedMessage, signerPubkeys); err != nil {
		return "", err
	}
	return encodedProof, nil
}

func (s *service) signIntent(
	ctx context.Context, proof *intent.Proof, encodedMessage string,
) (string, errors.Error) {
	outpoints, err := emulator.Proof{Proof: *proof}.ExpiryOutpoints()
	if err != nil {
		return "", errors.INVALID_INTENT_PROOF.New("%w", err)
	}
	vtxoExpiries, appErr := s.getVtxoExpiries(ctx, outpoints)
	if appErr != nil {
		return "", appErr
	}

	prevouts := make(map[int]wire.OutPoint, len(proof.UnsignedTx.TxIn))
	for i, in := range proof.UnsignedTx.TxIn[1:] {
		prevouts[i+1] = in.PreviousOutPoint
	}
	if err := s.setPrevArkTxs(ctx, &proof.Packet, prevouts); err != nil {
		return "", errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf("failed to set prev ark txs on intent proof: %w", err))
	}

	encodedProof, err := proof.B64Encode()
	if err != nil {
		return "", errors.INVALID_INTENT_PSBT.New("failed to encode proof: %w", err).
			WithMetadata(errors.PsbtMetadata{Tx: proof.UnsignedTx.TxID()})
	}
	signedProof, err := s.signer.SignIntent(ctx, encodedProof, encodedMessage, vtxoExpiries)
	if err != nil {
		if appErr, ok := err.(errors.Error); ok {
			return "", appErr
		}
		return "", errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf("failed to sign arkade intent: %w", err))
	}

	signedPtx, err := psbt.NewFromRawBytes(strings.NewReader(signedProof), true)
	if err != nil {
		return "", errors.INTERNAL_ERROR.New("something went wrong").
			WithInternalCause(fmt.Errorf("failed to parse arkade signed intent proof: %w", err))
	}
	*proof = intent.Proof{Packet: *signedPtx}
	return signedProof, nil
}

// setPrevArkTxs attaches to each input the tx funding its prevout, arkade scripts introspect it.
func (s *service) setPrevArkTxs(
	ctx context.Context, ptx *psbt.Packet, prevouts map[int]wire.OutPoint,
) error {
	txids := make([]string, 0, len(prevouts))
	for inputIndex, prevout := range prevouts {
		fields, err := txutils.GetArkPsbtFields(ptx, inputIndex, arkade.PrevArkTxField)
		if err != nil {
			return err
		}
		if len(fields) > 0 {
			delete(prevouts, inputIndex)
			continue
		}
		txids = append(txids, prevout.Hash.String())
	}
	if len(txids) == 0 {
		return nil
	}

	txs, err := s.repoManager.Rounds().GetTxsWithTxids(ctx, txids)
	if err != nil {
		return err
	}
	txsByTxid := make(map[string]*wire.MsgTx, len(txs))
	for _, tx := range txs {
		virtualPtx, err := psbt.NewFromRawBytes(strings.NewReader(tx), true)
		if err != nil {
			return err
		}
		txsByTxid[virtualPtx.UnsignedTx.TxID()] = virtualPtx.UnsignedTx
	}

	for inputIndex, prevout := range prevouts {
		txid := prevout.Hash.String()
		tx, ok := txsByTxid[txid]
		if !ok {
			txHex, err := s.wallet.GetTransaction(ctx, txid)
			if err != nil {
				return fmt.Errorf("failed to get boarding tx %s: %w", txid, err)
			}
			tx = &wire.MsgTx{}
			if err := tx.Deserialize(hex.NewDecoder(strings.NewReader(txHex))); err != nil {
				return fmt.Errorf("failed to deserialize boarding tx %s: %w", txid, err)
			}
			txsByTxid[txid] = tx
		}
		if err := txutils.SetArkPsbtField(ptx, inputIndex, arkade.PrevArkTxField, *tx); err != nil {
			return err
		}
	}
	return nil
}

func verifyIntentProofSigs(
	encodedProof, encodedMessage string, skipPubkeys []*btcec.PublicKey,
) errors.Error {
	if verifyErr := intent.Verify(encodedProof, encodedMessage, skipPubkeys); verifyErr != nil {
		log.
			WithField("proof", encodedProof).
			WithField("message", encodedMessage).
			Tracef("failed to verify intent proof: %s", verifyErr)
		return errors.INVALID_INTENT_PROOF.New("invalid intent proof: %w", verifyErr).
			WithMetadata(errors.InvalidIntentProofMetadata{
				Proof:   encodedProof,
				Message: encodedMessage,
			})
	}
	return nil
}

func rejectCSVTapscript(ptx psbt.Packet) errors.Error {
	for i, input := range ptx.Inputs[1:] {
		for _, leaf := range input.TaprootLeafScript {
			if leaf == nil {
				return errors.INVALID_PSBT_INPUT.New("missing tapscript for intent input %d", i+1)
			}
			tokenizer := txscript.MakeScriptTokenizer(0, leaf.Script)
			for tokenizer.Next() {
				if tokenizer.Opcode() == txscript.OP_CHECKSEQUENCEVERIFY {
					return errors.INVALID_PSBT_INPUT.New(
						"CSV leaf is not allowed in intent input %d", i+1,
					).WithMetadata(errors.InputMetadata{
						Txid: ptx.UnsignedTx.TxID(), InputIndex: i + 1,
					})
				}
			}
			if err := tokenizer.Err(); err != nil {
				return errors.INVALID_PSBT_INPUT.New(
					"invalid tapscript for intent input %d: %w", i+1, err,
				).WithMetadata(errors.InputMetadata{
					Txid: ptx.UnsignedTx.TxID(), InputIndex: i + 1,
				})
			}
		}
	}
	return nil
}

// exitClosureSpendError tells the client its input reveals a unilateral exit closure, which the
// operator never countersigns, and which path is left to spend the vtxo.
func exitClosureSpendError(
	locktime arklib.RelativeLocktime, vtxoScript script.VtxoScript, txid string, inputIndex int,
) errors.Error {
	unit := "seconds"
	if locktime.Type == arklib.LocktimeTypeBlock {
		unit = "blocks"
	}

	reason := "the vtxo script has no forfeit closure, so the vtxo can only be unrolled onchain"
	if forfeits := len(vtxoScript.ForfeitClosures()); forfeits > 0 {
		reason = fmt.Sprintf(
			"reveal one of the %d forfeit closures of the vtxo script instead", forfeits,
		)
	}

	return errors.INVALID_PSBT_INPUT.New(
		"input %d reveals the unilateral exit closure (CSV %d %s), which can't be spent "+
			"offchain: %s", inputIndex, locktime.Value, unit, reason,
	).WithMetadata(errors.InputMetadata{
		Txid:       txid,
		InputIndex: inputIndex,
	})
}

// allSignerPubkeys returns the current signer pubkey plus every deprecated one regardless of cutoff date.
func allSignerPubkeys(settings *ports.Settings) []*btcec.PublicKey {
	pubkeys := make([]*btcec.PublicKey, 0, len(settings.DeprecatedSignerPubkeys)+1)
	pubkeys = append(pubkeys, settings.SignerPubkey)
	for _, deprecated := range settings.DeprecatedSignerPubkeys {
		pubkeys = append(pubkeys, deprecated.PubKey)
	}
	return pubkeys
}

func validateOffchainTxOutputs(
	txOuts []*wire.TxOut, dust uint64,
	vtxoMaxAmount, vtxoMinOffchainTxAmount, maxOpReturnOutputs int64,
	signedArkTx, txid string,
) ([]*wire.TxOut, extension.Extension, errors.Error) {
	outputs := make([]*wire.TxOut, 0)
	foundAnchor := false
	foundExtension := false
	ext := make(extension.Extension, 0)
	opRetCount := 0

	for outIndex, out := range txOuts {
		if bytes.Equal(out.PkScript, txutils.ANCHOR_PKSCRIPT) {
			if foundAnchor {
				return nil, nil, errors.MALFORMED_ARK_TX.New(
					"tx %s has multiple anchor outputs", txid,
				).WithMetadata(errors.PsbtMetadata{Tx: signedArkTx})
			}
			// The anchor carries the fee the CPFP child spends. It is meant for the change
			// too small to be a vtxo, so it must stay below dust/minOffchainTxAmount.
			if maxAmount := max(int64(dust), vtxoMinOffchainTxAmount); out.Value >= maxAmount {
				return nil, nil, errors.MALFORMED_ARK_TX.New(
					"invalid anchor output amount: got %d, expected max %d", out.Value, maxAmount-1,
				).WithMetadata(errors.PsbtMetadata{Tx: signedArkTx})
			}
			foundAnchor = true
			continue
		}

		if len(out.PkScript) > 0 && out.PkScript[0] == txscript.OP_RETURN {
			opRetCount++
		}

		// if the OP_RETURN is extension, decode it and add it to outputs list
		// skip other checks related to vtxo output
		if extension.IsExtension(out.PkScript) {
			if foundExtension {
				return nil, nil, errors.MALFORMED_ARK_TX.New(
					"tx %s has multiple extension outputs", txid,
				).WithMetadata(errors.PsbtMetadata{Tx: signedArkTx})
			}
			foundExtension = true

			if out.Value != 0 {
				return nil, nil, errors.MALFORMED_ARK_TX.New(
					"extension OP_RETURN output #%d has non-zero value (%d)",
					outIndex, out.Value,
				).WithMetadata(errors.PsbtMetadata{Tx: signedArkTx})
			}

			outputs = append(outputs, out)

			var err error
			ext, err = extension.NewExtensionFromBytes(out.PkScript)
			if err != nil {
				return nil, nil, errors.MALFORMED_ARK_TX.New(
					"tx %s has malformed extension output %x", txid, out.PkScript,
				).WithMetadata(errors.PsbtMetadata{Tx: signedArkTx})
			}
			continue
		}

		// handle non-extension OP_RETURN outputs
		if len(out.PkScript) > 0 && out.PkScript[0] == txscript.OP_RETURN {
			// subdust OP_RETURN: must have value < dust
			if script.IsSubDustScript(out.PkScript) {
				if out.Value >= int64(dust) {
					return nil, nil, errors.MALFORMED_ARK_TX.New(
						"subdust OP_RETURN output #%d has value (%d) >= dust limit (%d)",
						outIndex, out.Value, dust,
					).WithMetadata(errors.PsbtMetadata{Tx: signedArkTx})
				}
				if out.Value < vtxoMinOffchainTxAmount {
					return nil, nil, errors.AMOUNT_TOO_LOW.New(
						"output #%d amount is lower than min vtxo amount: %d",
						outIndex, vtxoMinOffchainTxAmount,
					).WithMetadata(errors.AmountTooLowMetadata{
						OutputIndex: outIndex,
						Amount:      int(out.Value),
						MinAmount:   int(vtxoMinOffchainTxAmount),
					})
				}
				outputs = append(outputs, out)
				continue
			}

			// not subdust format but has value is invalid
			if out.Value > 0 {
				return nil, nil, errors.MALFORMED_ARK_TX.New(
					"OP_RETURN output #%d has non-zero value (%d) but is not a subdust output",
					outIndex, out.Value,
				).WithMetadata(errors.PsbtMetadata{Tx: signedArkTx})
			}
			outputs = append(outputs, out)
			continue
		}

		if vtxoMaxAmount >= 0 {
			if out.Value > vtxoMaxAmount {
				return nil, nil, errors.AMOUNT_TOO_HIGH.New(
					"output #%d amount (%d) is higher than max vtxo amount: %d",
					outIndex, out.Value, vtxoMaxAmount,
				).WithMetadata(errors.AmountTooHighMetadata{
					OutputIndex: outIndex,
					Amount:      int(out.Value),
					MaxAmount:   int(vtxoMaxAmount),
				})
			}
		}
		if out.Value < vtxoMinOffchainTxAmount {
			return nil, nil, errors.AMOUNT_TOO_LOW.New(
				"output #%d amount is lower than min vtxo amount: %d",
				outIndex, vtxoMinOffchainTxAmount,
			).WithMetadata(errors.AmountTooLowMetadata{
				OutputIndex: outIndex,
				Amount:      int(out.Value),
				MinAmount:   int(vtxoMinOffchainTxAmount),
			})
		}

		if out.Value < int64(dust) {
			// non-OP_RETURN outputs below dust are invalid (OP_RETURN outputs are handled above and continue)
			return nil, nil, errors.AMOUNT_TOO_LOW.New(
				"output #%d amount is below dust limit (%d < %d) but is not using "+
					"OP_RETURN output script", outIndex, out.Value, dust,
			).WithMetadata(errors.AmountTooLowMetadata{
				OutputIndex: outIndex,
				Amount:      int(out.Value),
				MinAmount:   int(dust),
			})
		} else {
			// all output with amount > dust must be valid taproot scripts
			scriptClass := txscript.GetScriptClass(out.PkScript)
			if scriptClass != txscript.WitnessV1TaprootTy {
				return nil, nil, errors.MALFORMED_ARK_TX.New(
					"output #%d has amount greater than dust but is not a taproot pkscript",
					outIndex,
				).WithMetadata(errors.PsbtMetadata{Tx: signedArkTx})
			}
		}

		outputs = append(outputs, out)
	}

	if !foundAnchor {
		return nil, nil, errors.MALFORMED_ARK_TX.New("missing anchor output in ark tx %s", txid).
			WithMetadata(errors.PsbtMetadata{Tx: signedArkTx})
	}

	if opRetCount > int(maxOpReturnOutputs) {
		return nil, nil, errors.MALFORMED_ARK_TX.New(
			"tx has %d OP_RETURN outputs, max %d are allowed", opRetCount, maxOpReturnOutputs,
		).WithMetadata(errors.PsbtMetadata{Tx: signedArkTx})
	}

	return outputs, ext, nil
}

func extractVtxoOutpointFromSignedForfeitTx(tx string) (domain.Outpoint, error) {
	ptx, err := psbt.NewFromRawBytes(strings.NewReader(tx), true)
	if err != nil {
		return domain.Outpoint{}, fmt.Errorf("failed to parse psbt: %s", err)
	}

	for i, input := range ptx.Inputs {
		// the connector is a key path spend, so the vtxo input is the only one with
		// Tapscript sigs
		if len(input.TaprootScriptSpendSig) == 0 {
			continue
		}

		if i >= len(ptx.UnsignedTx.TxIn) {
			return domain.Outpoint{}, fmt.Errorf("input %d out of range, invalid forfeit tx", i)
		}

		prevout := ptx.UnsignedTx.TxIn[i].PreviousOutPoint
		return domain.Outpoint{Txid: prevout.Hash.String(), VOut: prevout.Index}, nil
	}

	return domain.Outpoint{}, fmt.Errorf("no signed vtxo input found in forfeit tx")
}

func outputScriptFromTaprootLeafScript(tapLeaf psbt.TaprootTapLeafScript) (string, error) {
	controlBlock, err := txscript.ParseControlBlock(tapLeaf.ControlBlock)
	if err != nil {
		return "", err
	}

	rootHash := controlBlock.RootHash(tapLeaf.Script)
	tapKeyFromControlBlock := txscript.ComputeTaprootOutputKey(
		script.UnspendableKey(), rootHash[:],
	)

	pkscript, err := script.P2TRScript(tapKeyFromControlBlock)
	if err != nil {
		return "", err
	}

	return hex.EncodeToString(pkscript), nil
}

// propagateTransactionEvent propagates the transaction event to the indexer and the
// transaction events channels
func (s *service) propagateTransactionEvent(event TransactionEvent) {
	go func() {
		s.indexerTxEventsCh <- event
	}()
	go func() {
		s.transactionEventsCh <- event
	}()
}

// intentProofMessage is an interface for intent messages that support
// proof-of-ownership validation (expiration check + encode for signing).
type intentProofMessage interface {
	Encode() (string, error)
	GetExpireAt() int64
	GetBaseMessage() intent.BaseMessage
}
