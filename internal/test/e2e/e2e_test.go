package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	arklib "github.com/arkade-os/arkd/pkg/ark-lib"
	"github.com/arkade-os/arkd/pkg/ark-lib/intent"
	"github.com/arkade-os/arkd/pkg/ark-lib/offchain"
	"github.com/arkade-os/arkd/pkg/ark-lib/script"
	"github.com/arkade-os/arkd/pkg/ark-lib/tree"
	"github.com/arkade-os/arkd/pkg/ark-lib/txutils"
	clientlib "github.com/arkade-os/arkd/pkg/client-lib"
	batchsession "github.com/arkade-os/arkd/pkg/client-lib/batch-session"
	batchsessionhandler "github.com/arkade-os/arkd/pkg/client-lib/batch-session/handler"
	grpcclient "github.com/arkade-os/arkd/pkg/client-lib/client"
	mempoolexplorer "github.com/arkade-os/arkd/pkg/client-lib/explorer"
	offchaintx "github.com/arkade-os/arkd/pkg/client-lib/offchain-tx"
	"github.com/arkade-os/arkd/pkg/client-lib/unroll"
	wallet "github.com/arkade-os/arkd/pkg/client-wallet"
	"github.com/arkade-os/arkd/pkg/client-wallet/types"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	_ "github.com/lib/pq"
	"github.com/redis/go-redis/v9"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	password = "password"
	// arkd-signer's checkpoint and forfeit scripts in docker-compose.regtest.yml derive from it
	walletMnemonic   = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
	delegateLocktime = arklib.AbsoluteLocktime(10)
)

func TestMain(m *testing.M) {
	if err := generateBlocks(1); err != nil {
		log.Fatalf("error generating block: %s", err)
	}

	err := setupArkd()
	if err != nil {
		log.Fatalf("error setting up server wallet and CLI: %s", err)
	}

	testExplorer, err = mempoolexplorer.NewExplorer(
		explorerUrl, arklib.BitcoinRegTest, mempoolexplorer.WithTracker(false),
	)
	if err != nil {
		log.Fatalf("error setting up explorer: %s", err)
	}

	code := m.Run()
	os.Exit(code)
}

func TestBatchSession(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	// In this test Alice and Bob onboard their funds in the same commitment tx and then
	// refresh their vtxos together in another commitment tx
	t.Run("refresh vtxos", func(t *testing.T) {
		ctx := t.Context()

		alice := setupClientWallet(t)
		bob := setupClientWallet(t)

		_, aliceOffchainAddr, aliceBoardingAddr, err := alice.Receive(ctx)
		require.NoError(t, err)
		_, bobOffchainAddr, bobBoardingAddr, err := bob.Receive(ctx)
		require.NoError(t, err)

		// Faucet Alice and Bob boarding addresses
		faucetOnchainAndWait(t, aliceBoardingAddr.Address, 0.00021)
		faucetOnchainAndWait(t, bobBoardingAddr.Address, 0.00021)

		aliceBalance, err := alice.Balance(t.Context())
		require.NoError(t, err)
		require.NotNil(t, aliceBalance)
		require.Zero(t, int(aliceBalance.OffchainBalance.Total))
		require.Zero(t, int(aliceBalance.OnchainBalance.SpendableAmount))
		require.NotEmpty(t, aliceBalance.OnchainBalance.LockedAmount)
		require.NotZero(t, int(aliceBalance.OnchainBalance.LockedAmount[0].Amount))

		bobBalance, err := bob.Balance(t.Context())
		require.NoError(t, err)
		require.NotNil(t, bobBalance)
		require.Zero(t, int(bobBalance.OffchainBalance.Total))
		require.Empty(t, int(bobBalance.OnchainBalance.SpendableAmount))
		require.NotEmpty(t, bobBalance.OnchainBalance.LockedAmount)
		require.NotZero(t, int(bobBalance.OnchainBalance.LockedAmount[0].Amount))

		wg := &sync.WaitGroup{}
		wg.Add(4)

		// They join the same batch to settle their funds
		var aliceIncomingErr, bobIncomingErr error
		go func() {
			_, aliceIncomingErr = notifyIncomingFunds(ctx, alice, aliceOffchainAddr.Address)
			wg.Done()
		}()
		go func() {
			_, bobIncomingErr = notifyIncomingFunds(ctx, bob, bobOffchainAddr.Address)
			wg.Done()
		}()

		var aliceBatchRes, bobBatchRes *batchsession.BatchTxRes
		var aliceBatchErr, bobBatchErr error
		go func() {
			aliceBatchRes, aliceBatchErr = settleBounded(ctx, alice)
			wg.Done()
		}()
		go func() {
			bobBatchRes, bobBatchErr = settleBounded(ctx, bob)
			wg.Done()
		}()

		wg.Wait()

		require.NoError(t, aliceIncomingErr)
		require.NoError(t, bobIncomingErr)
		require.NoError(t, aliceBatchErr)
		require.NoError(t, bobBatchErr)
		require.NotNil(t, aliceBatchRes)
		require.NotEmpty(t, aliceBatchRes.CommitmentTxid)
		require.NotNil(t, bobBatchRes)
		require.NotEmpty(t, bobBatchRes.CommitmentTxid)
		require.Equal(t, aliceBatchRes.CommitmentTxid, bobBatchRes.CommitmentTxid)

		waitForOffchainBalance(t, alice, 1)

		aliceBalance, err = alice.Balance(t.Context())
		require.NoError(t, err)
		require.NotNil(t, aliceBalance)

		waitForOffchainBalance(t, bob, 1)

		bobBalance, err = bob.Balance(t.Context())
		require.NoError(t, err)
		require.NotNil(t, bobBalance)

		time.Sleep(5 * time.Second)

		// Alice and Bob refresh their VTXOs by joining another batch together
		wg.Add(4)

		go func() {
			_, aliceIncomingErr = notifyIncomingFunds(ctx, alice, aliceOffchainAddr.Address)
			wg.Done()
		}()
		go func() {
			_, bobIncomingErr = notifyIncomingFunds(ctx, bob, bobOffchainAddr.Address)
			wg.Done()
		}()

		go func() {
			aliceBatchRes, aliceBatchErr = settleBounded(ctx, alice)
			wg.Done()
		}()
		go func() {
			bobBatchRes, bobBatchErr = settleBounded(ctx, bob)
			wg.Done()
		}()

		wg.Wait()

		require.NoError(t, aliceIncomingErr)
		require.NoError(t, bobIncomingErr)
		require.NoError(t, aliceBatchErr)
		require.NoError(t, bobBatchErr)
		require.NotNil(t, aliceBatchRes)
		require.NotNil(t, bobBatchRes)
		require.NotEmpty(t, aliceBatchRes.CommitmentTxid)
		require.Equal(t, aliceBatchRes.CommitmentTxid, bobBatchRes.CommitmentTxid)

		waitForOffchainBalance(t, alice, 1)

		aliceBalance, err = alice.Balance(t.Context())
		require.NoError(t, err)
		require.NotNil(t, aliceBalance)
		require.Zero(t, int(aliceBalance.OnchainBalance.SpendableAmount))
		require.Empty(t, aliceBalance.OnchainBalance.LockedAmount)

		waitForOffchainBalance(t, bob, 1)

		bobBalance, err = bob.Balance(t.Context())
		require.NoError(t, err)
		require.NotNil(t, bobBalance)
		require.Zero(t, int(bobBalance.OnchainBalance.SpendableAmount))
		require.Empty(t, bobBalance.OnchainBalance.LockedAmount)
	})

	// In this test Alice sends to Bob a vtxo locked by a script without exit leaf, and Bob
	// refreshes it by joining a batch
	t.Run("refresh vtxo without exit leaf", func(t *testing.T) {
		ctx := t.Context()
		alice := setupClientWallet(t)
		bob := setupClientWallet(t)

		faucetOffchain(t, alice, 0.00021)
		vtxo := fundVtxoWithoutExitLeaf(t, alice, bob, 10000)

		_, bobAddr, _, err := bob.Receive(ctx)
		require.NoError(t, err)
		cfg, err := bob.GetConfigData(ctx)
		require.NoError(t, err)

		wg := &sync.WaitGroup{}
		wg.Add(1)
		var incomingErr error
		go func() {
			_, incomingErr = notifyIncomingFunds(ctx, bob, bobAddr.Address)
			wg.Done()
		}()

		res, err := batchSettleBounded(ctx, batchsession.SettleArgs{
			Client:       bob.Client(),
			ServerParams: *cfg,
			SignTx:       bob.SignTransaction,
			Vtxos:        []clientlib.Vtxo{vtxo},
			ReceiverAddr: bobAddr.Address,
		})
		require.NoError(t, err)
		require.NotNil(t, res)
		require.NotEmpty(t, res.CommitmentTxid)

		wg.Wait()
		require.NoError(t, incomingErr)

		waitForOffchainBalance(t, bob, 1)

		spentVtxo := waitForVtxoSpent(t, bob, vtxo.Outpoint)
		require.Equal(t, res.CommitmentTxid, spentVtxo.SettledBy)
	})

	// In this test Alice redeems 2 notes and then tries to redeem them again to ensure
	// they can be redeeemed only once
	t.Run("redeem notes", func(t *testing.T) {
		alice := setupClientWallet(t)

		_, offchainAddr, _, err := alice.Receive(t.Context())
		require.NoError(t, err)
		require.NotEmpty(t, offchainAddr)

		balance, err := alice.Balance(t.Context())
		require.NoError(t, err)
		require.NotNil(t, balance)
		require.Zero(t, balance.OffchainBalance.Total)
		require.Empty(t, balance.OnchainBalance.LockedAmount)
		require.Zero(t, int(balance.OnchainBalance.SpendableAmount))

		note1 := generateNote(t, 21000)
		note2 := generateNote(t, 2100)

		wg := &sync.WaitGroup{}
		wg.Add(1)
		var incomingErr error
		go func() {
			_, incomingErr = notifyIncomingFunds(t.Context(), alice, offchainAddr.Address)
			wg.Done()
		}()

		commitmentTx, err := redeemNotesBounded(t.Context(), alice, []string{note1, note2})
		require.NoError(t, err)
		require.NotEmpty(t, commitmentTx)

		wg.Wait()
		require.NoError(t, incomingErr)

		time.Sleep(time.Second)

		balance, err = alice.Balance(t.Context())
		require.NoError(t, err)
		require.NotNil(t, balance)
		require.Greater(t, int(balance.OffchainBalance.Total), 21000)
		require.Empty(t, balance.OnchainBalance.LockedAmount)
		require.Zero(t, int(balance.OnchainBalance.SpendableAmount))

		_, err = redeemNotesBounded(t.Context(), alice, []string{note1})
		require.Error(t, err)
		_, err = redeemNotesBounded(t.Context(), alice, []string{note2})
		require.Error(t, err)
		_, err = redeemNotesBounded(t.Context(), alice, []string{note1, note2})
		require.Error(t, err)
	})

	// In this test Alice and Bob settle a batch of two intents, one offchain and one boarding, sized so
	// that the boarding input alone covers every output the coin selection is asked to fund.
	// createCommitmentTx subtracts the boarding inputs from that target, so this is the case where
	// the target reaches its lower bound: it used to wrap below zero and ask the wallet for ~1.8e19
	// sats. The intent fee charged on the boarding input is what frees the input value: the bigger
	// it is, the smaller the outputs are compared to the input funding them.
	t.Run("boarding surplus", func(t *testing.T) {
		const (
			bobVtxoAmount       = 20_000
			aliceBoardingAmount = 100_000
		)

		preserveIntentFees(t)

		dust := getServerDust(t)

		// The batch output pays bob's vtxo plus what is left of alice's boarding input, and the
		// single connector output is worth the dust limit. Alice's boarding input covers all of it
		// exactly once her fee reaches bob's vtxo plus the connector.
		breakEvenFee := uint64(bobVtxoAmount) + dust

		t.Run("boarding input exceeding the outputs", func(t *testing.T) {
			const surplus = 10_000

			batch := settleBoardingSurplusBatch(
				t, breakEvenFee+surplus, bobVtxoAmount, aliceBoardingAmount,
			)

			require.EqualValues(t, bobVtxoAmount, batch.bobVtxo.Amount)
			require.EqualValues(
				t, aliceBoardingAmount-(breakEvenFee+surplus), batch.aliceVtxo.Amount,
			)
			require.EqualValues(t, dust, batch.connectorOutput())
			require.EqualValues(
				t, uint64(bobVtxoAmount)+batch.aliceVtxo.Amount, batch.batchOutput(),
			)
			require.EqualValues(t, surplus, batch.boardingSurplus(aliceBoardingAmount))
		})

		t.Run("boarding input matching the outputs", func(t *testing.T) {
			batch := settleBoardingSurplusBatch(
				t, breakEvenFee, bobVtxoAmount, aliceBoardingAmount,
			)

			require.EqualValues(t, bobVtxoAmount, batch.bobVtxo.Amount)
			require.EqualValues(t, aliceBoardingAmount-breakEvenFee, batch.aliceVtxo.Amount)
			require.EqualValues(t, dust, batch.connectorOutput())
			require.EqualValues(
				t, uint64(bobVtxoAmount)+batch.aliceVtxo.Amount, batch.batchOutput(),
			)
			// the target amount the wallet is asked for is exactly 0 here
			require.Zero(t, batch.boardingSurplus(aliceBoardingAmount))
		})
	})

	// In this test Alice attempts to join a batch with a boarding utxo that is really close to
	// expiration of the exit path locktime. In this case the server rejects the request at
	// RegisterIntent saying the CSV locking the utxo is too close to expiration
	t.Run("reject boarding utxo with csv too close to expiry", func(t *testing.T) {
		ctx := t.Context()

		alice := setupClientWallet(t)

		_, _, boardingAddr, err := alice.Receive(ctx)
		require.NoError(t, err)

		vtxoScript, err := boardingAddr.RawScript()
		require.NoError(t, err)
		exitDelay, err := vtxoScript.SmallestExitDelay()
		require.NoError(t, err)
		require.Equal(
			t, arklib.LocktimeTypeBlock, exitDelay.Type,
			"this test drives the exit path by mining blocks, it needs block-typed delays",
		)

		faucetOnchainAndWait(t, boardingAddr.Address, 0.00021)

		boardingUtxos, err := testExplorer.GetUtxos([]string{boardingAddr.Address})
		require.NoError(t, err)
		require.Len(t, boardingUtxos, 1)

		// The exit path can be used from block fundingHeight+exitDelay on. The server refuses
		// the boarding utxo only once the next block satisfies the CSV, so bring the chain to
		// one block short of that: the utxo is still accepted, and a single empty block later
		// opens the exit path.
		fundingHeight, err := getBlockHeight()
		require.NoError(t, err)

		tip, err := getBlockHeight()
		require.NoError(t, err)
		lastAllowedTip := fundingHeight + exitDelay.Value - 2
		require.LessOrEqual(t, tip, lastAllowedTip)
		if toMine := lastAllowedTip - tip; toMine > 0 {
			require.NoError(t, generateBlocks(int(toMine)))
		}

		res, err := settleBounded(ctx, alice)
		require.Nil(t, res)
		require.Error(t, err)
		require.ErrorContains(t, err, "expires too soon")
	})

	t.Run("forfeit txs spending the same connector are rejected at submission", func(t *testing.T) {
		ctx := t.Context()
		bob := setupClientWallet(t)
		_, addr, _, err := bob.Receive(ctx)
		require.NoError(t, err)

		faucetOffchain(t, bob, 0.00021)
		faucetOffchain(t, bob, 0.00021)
		vtxos, _, err := bob.ListVtxos(ctx)
		require.NoError(t, err)
		require.Len(t, vtxos, 2)
		cfg, err := bob.GetConfigData(ctx)
		require.NoError(t, err)

		client := &forfeitConnectorCollisionClient{
			Client: bob.Client(),
			signTx: bob.SignTransaction,
		}
		_, batchErr := batchSettleBounded(ctx, batchsession.SettleArgs{
			Client:       client,
			ServerParams: *cfg,
			SignTx:       bob.SignTransaction,
			Vtxos:        vtxos,
			ReceiverAddr: addr.Address,
		})
		require.True(t, client.submitted, "forfeits were never submitted: %v", batchErr)

		require.ErrorContains(t, client.submitErr, "used more than once",
			"connector reuse must be rejected at submission; batch error: %v", batchErr)
		require.Equal(t, codes.InvalidArgument, status.Code(client.submitErr))
	})
}

func TestUnilateralExit(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	// In this test Alice owns a leaf VTXO and unrolls it onchain
	t.Run("leaf vtxo", func(t *testing.T) {
		alice := setupClientWallet(t)

		// Faucet 21000 sats offchain and some little amount onchain
		// to cover network fees for the unroll
		faucet(t, alice, 0.00021)

		balance, err := alice.Balance(t.Context())
		require.NoError(t, err)
		require.NotNil(t, balance)
		require.NotZero(t, balance.OffchainBalance.Total)
		require.Empty(t, balance.OnchainBalance.LockedAmount)

		res, err := alice.Unroll(t.Context())
		require.NoError(t, err)
		require.NotEmpty(t, res)

		err = generateBlocks(1)
		require.NoError(t, err)

		balance = waitForUnrolledOnchainFunds(t, alice)
		require.NotNil(t, balance)

		err = generateBlocks(20)
		require.NoError(t, err)

		waitForMatureOnchainFunds(t, alice)

		txid, err := alice.CompleteUnroll(t.Context())
		require.NoError(t, err)
		require.NotEmpty(t, txid)
	})

	// In this test Bob receives from Alice a VTXO offchain and unrolls it onchain
	t.Run("preconfirmed vtxo", func(t *testing.T) {
		// Faucet Alice
		alice := setupClientWallet(t)

		faucetOffchain(t, alice, 0.001)

		bob := setupClientWallet(t)
		bobOnchainAddr, bobOffchainAddr, _, err := bob.Receive(t.Context())
		require.NoError(t, err)
		require.NotEmpty(t, bobOnchainAddr)
		require.NotEmpty(t, bobOffchainAddr)

		bobBalance, err := bob.Balance(t.Context())
		require.NoError(t, err)
		require.NotNil(t, bobBalance)
		require.Zero(t, bobBalance.OffchainBalance.Total)
		require.Empty(t, bobBalance.OnchainBalance.LockedAmount)

		// Alice sends to Bob
		wg := &sync.WaitGroup{}
		wg.Add(1)
		var incomingErr error
		go func() {
			_, incomingErr = notifyIncomingFunds(t.Context(), bob, bobOffchainAddr.Address)
			wg.Done()
		}()
		_, err = sendOffChainBounded(t.Context(), alice, []clientlib.Receiver{{
			To:     bobOffchainAddr.Address,
			Amount: 21000,
		}})
		require.NoError(t, err)

		wg.Wait()
		require.NoError(t, incomingErr)
		waitForOffchainBalance(t, bob, 1)

		bobBalance, err = bob.Balance(t.Context())
		require.NoError(t, err)
		require.NotNil(t, bobBalance)
		require.Empty(t, bobBalance.OnchainBalance.LockedAmount)

		// Fund Bob's onchain wallet to cover network fees for the unroll
		faucetOnchainAndWait(t, bobOnchainAddr, 0.0001)

		// Unroll the whole chain until the checkpoint tx
		res, err := bob.Unroll(t.Context())
		require.NoError(t, err)
		require.NotEmpty(t, res)

		// Generate some blocks to ensure the checkpoint tx is confirmed
		err = generateBlocks(1)
		require.NoError(t, err)
		time.Sleep(5 * time.Second)
		err = generateBlocks(1)
		require.NoError(t, err)
		time.Sleep(5 * time.Second)

		// Finish the unroll and broadcast the ark tx
		res, err = bob.Unroll(t.Context())
		require.NoError(t, err)
		require.NotEmpty(t, res)

		err = generateBlocks(1)
		require.NoError(t, err)

		// Bob now just needs to wait for the unilateral exit delay to spend the unrolled VTXOs
		bobBalance = waitForUnrolledOnchainFunds(t, bob)
		require.NotNil(t, bobBalance)

		err = generateBlocks(20)
		require.NoError(t, err)

		waitForMatureOnchainFunds(t, bob)

		txid, err := bob.CompleteUnroll(t.Context())
		require.NoError(t, err)
		require.NotEmpty(t, txid)
	})

	// In this test Alice sends to Bob offchain leaving a fee and Bob tries to unroll
	// the received VTXO onchain
	t.Run("preconfirmed vtxo with fee", func(t *testing.T) {
		ctx := t.Context()

		alice := setupClientWallet(t)
		aliceClient := alice.Client()

		vtxo := faucetOffchain(t, alice, 0.00005)
		require.Equal(t, uint64(5000), vtxo.Amount)

		bob := setupClientWallet(t)
		bobOnchainAddr, bobOffchainAddr, _, err := bob.Receive(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, bobOnchainAddr)
		require.NotEmpty(t, bobOffchainAddr)

		_, offchainAddresses, _, _, err := alice.GetAddresses(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, offchainAddresses)
		offchainAddress := offchainAddresses[0]

		serverParams, err := aliceClient.GetInfo(ctx)
		require.NoError(t, err)

		vtxoScript, err := offchainAddress.RawScript()
		require.NoError(t, err)
		require.NotNil(t, vtxoScript)

		closure, err := offchainAddress.CollaborativeClosure()
		require.NoError(t, err)
		require.NotNil(t, closure)

		scriptBytes, err := closure.Script()
		require.NoError(t, err)

		_, vtxoTapTree, err := vtxoScript.TapTree()
		require.NoError(t, err)

		merkleProof, err := vtxoTapTree.GetTaprootMerkleProof(
			txscript.NewBaseTapLeaf(scriptBytes).TapHash(),
		)
		require.NoError(t, err)

		ctrlBlock, err := txscript.ParseControlBlock(merkleProof.ControlBlock)
		require.NoError(t, err)

		tapscript := &waddrmgr.Tapscript{
			ControlBlock:   ctrlBlock,
			RevealedScript: merkleProof.Script,
		}

		checkpointTapscript, err := hex.DecodeString(serverParams.CheckpointTapscript)
		require.NoError(t, err)

		vtxoHash, err := chainhash.NewHashFromStr(vtxo.Txid)
		require.NoError(t, err)

		bobAddr, err := arklib.DecodeAddressV0(bobOffchainAddr.Address)
		require.NoError(t, err)
		bobPkScript, err := bobAddr.GetPkScript()
		require.NoError(t, err)

		aliceAddr, err := arklib.DecodeAddressV0(offchainAddress.Address)
		require.NoError(t, err)
		alicePkScript, err := aliceAddr.GetPkScript()
		require.NoError(t, err)

		// Alice pays Bob 4000 sats and keeps 600 as change, the 400 sats left over are the fee and
		// go to the anchor output.
		ptx, checkpointsPtxs, err := offchain.BuildTxsWithFee(
			[]offchain.VtxoInput{
				{
					Outpoint: &wire.OutPoint{
						Hash:  *vtxoHash,
						Index: vtxo.VOut,
					},
					Tapscript:          tapscript,
					Amount:             int64(vtxo.Amount),
					RevealedTapscripts: offchainAddress.Tapscripts,
				},
			},
			[]*wire.TxOut{
				{
					Value:    4000,
					PkScript: bobPkScript,
				},
				{
					Value:    800,
					PkScript: alicePkScript,
				},
			},
			checkpointTapscript,
		)
		require.NoError(t, err)

		encodedCheckpoints := make([]string, 0, len(checkpointsPtxs))
		for _, checkpoint := range checkpointsPtxs {
			encoded, err := checkpoint.B64Encode()
			require.NoError(t, err)
			encodedCheckpoints = append(encodedCheckpoints, encoded)
		}

		encodedArkTx, err := ptx.B64Encode()
		require.NoError(t, err)
		signedArkTx, err := alice.SignTransaction(ctx, encodedArkTx)
		require.NoError(t, err)

		txid, _, signedCheckpoints, err := aliceClient.SubmitTx(
			ctx, signedArkTx, encodedCheckpoints,
		)
		require.NoError(t, err)
		require.NotEmpty(t, txid)

		finalCheckpoints := make([]string, 0, len(signedCheckpoints))
		for _, checkpoint := range signedCheckpoints {
			finalCheckpoint, err := alice.SignTransaction(ctx, checkpoint)
			require.NoError(t, err)
			finalCheckpoints = append(finalCheckpoints, finalCheckpoint)
		}

		err = aliceClient.FinalizeTx(ctx, txid, finalCheckpoints)
		require.NoError(t, err)

		waitForBalance(t, bob, indexerWait, "bob's offchain balance to be 4000",
			func(b *types.Balance) bool { return b.OffchainBalance.Total == 4000 })
		waitForBalance(t, alice, indexerWait, "alice's offchain balance to be 800",
			func(b *types.Balance) bool { return b.OffchainBalance.Total == 800 })

		// Fund Bob's onchain wallet to cover network fees for the unroll
		faucetOnchainAndWait(t, bobOnchainAddr, 0.0001)

		// Unroll the whole chain until the checkpoint tx
		res, err := bob.Unroll(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, res)

		// Generate some blocks to ensure the checkpoint tx is confirmed
		err = generateBlocks(1)
		require.NoError(t, err)
		time.Sleep(5 * time.Second)
		err = generateBlocks(1)
		require.NoError(t, err)
		time.Sleep(5 * time.Second)

		// Finish the unroll and broadcast the ark tx.
		res, err = bob.Unroll(ctx)
		require.NoError(t, err)
		require.Len(t, res, 1)
		require.Equal(t, txid, res[0].ParentTxid)

		err = generateBlocks(1)
		require.NoError(t, err)

		// Bob now just needs to wait for the unilateral exit delay to spend the unrolled VTXOs
		bobBalance := waitForUnrolledOnchainFunds(t, bob)
		require.NotNil(t, bobBalance)

		err = generateBlocks(20)
		require.NoError(t, err)

		waitForMatureOnchainFunds(t, bob)

		txid, err = bob.CompleteUnroll(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, txid)
	})
}

// TestUnrolledVtxoRejoinBatch verifies that an unrolled VTXO can rejoin the
// Ark via the collaborative path. Alice funds herself offchain, unrolls her
// VTXOs on-chain, then calls Settle(WithFunds(...)) passing the unrolled VTXO
// as a boarding input. The server recognises the outpoint as an unrolled VTXO,
// validates it with the unilateral exit delay, checks the CSV expiry margin,
// and accepts it into the batch. After settlement Alice's funds are back
// offchain.
func TestUnrolledVtxoRejoinBatch(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	t.Run("valid", func(t *testing.T) {
		t.Run("without asset", func(t *testing.T) {
			ctx := t.Context()
			alice := setupClientWallet(t)

			// Fund Alice offchain + small onchain amount for unroll fees
			faucet(t, alice, 0.00021)

			_, offchainAddr, _, err := alice.Receive(ctx)
			require.NoError(t, err)

			balance, err := alice.Balance(ctx)
			require.NoError(t, err)
			require.NotZero(t, balance.OffchainBalance.Total)
			require.Empty(t, balance.OnchainBalance.LockedAmount)

			// Unroll: moves VTXOs onchain
			txids, err := alice.Unroll(ctx)
			require.NoError(t, err)
			require.NotEmpty(t, txids)

			err = generateBlocks(1)
			require.NoError(t, err)

			// Poll for the wallet to index the new block instead of sleeping a fixed
			// interval — every second spent here eats into the unrolled VTXO's CSV
			// runway before the subsequent Settle call.
			require.Eventually(t, func() bool {
				b, err := alice.Balance(ctx)
				if err != nil {
					return false
				}
				return b.OffchainBalance.Total == 0 &&
					len(b.OnchainBalance.LockedAmount) > 0 &&
					b.OnchainBalance.LockedAmount[0].Amount > 0
			}, 15*time.Second, 200*time.Millisecond)

			balance, err = alice.Balance(ctx)
			require.NoError(t, err)

			// Find the unrolled VTXO in the spent list
			_, spentVtxos, err := alice.ListVtxos(ctx)
			require.NoError(t, err)

			var unrolledVtxo clientlib.Vtxo
			for _, v := range spentVtxos {
				if v.Unrolled && !v.Spent {
					unrolledVtxo = v
					break
				}
			}
			require.NotZero(t, unrolledVtxo.Amount)

			signingClosure, err := offchainAddr.CollaborativeClosure()
			require.NoError(t, err)
			require.NotNil(t, signingClosure)

			// Receive returns *clientlib.Address which carries Tapscripts — use them
			// to present the unrolled VTXO as a boarding input.
			boardingUtxo := clientlib.Utxo{
				Outpoint:       unrolledVtxo.Outpoint,
				Amount:         unrolledVtxo.Amount,
				Tapscripts:     offchainAddr.Tapscripts,
				SigningClosure: signingClosure,
			}

			// Rejoin the batch — unrolled VTXO should be accepted as a boarding input
			wg := &sync.WaitGroup{}
			wg.Add(1)
			var incomingErr error
			go func() {
				_, incomingErr = notifyIncomingFunds(ctx, alice, offchainAddr.Address)
				wg.Done()
			}()

			cfgData, err := alice.GetConfigData(ctx)
			require.NoError(t, err)
			require.NotNil(t, cfgData)

			res, err := batchSettleBounded(ctx, batchsession.SettleArgs{
				Client:        alice.Client(),
				ServerParams:  *cfgData,
				SignTx:        alice.SignTransaction,
				BoardingUtxos: []clientlib.Utxo{boardingUtxo},
				ReceiverAddr:  offchainAddr.Address,
			})
			require.NoError(t, err)
			require.NotEmpty(t, res.CommitmentTxid)

			wg.Wait()
			require.NoError(t, incomingErr)
			time.Sleep(time.Second)

			// Alice has offchain funds again
			balance, err = alice.Balance(ctx)
			require.NoError(t, err)
			require.NotZero(t, balance.OffchainBalance.Total)

			// Once the unrolled VTXO has been accepted into a batch, the onchain
			// UTXO is spent. Mining past the unilateral exit delay and calling
			// CompleteUnroll should find no mature funds to claim.
			err = generateBlocks(20)
			require.NoError(t, err)

			// This wait stays fixed: the assertion below is that no funds ever
			// mature, and an absence cannot be polled for.
			time.Sleep(5 * time.Second)

			_, err = alice.CompleteUnroll(ctx)
			require.ErrorContains(t, err, "no mature funds available")
		})

		t.Run("with asset", func(t *testing.T) {
			ctx := t.Context()
			alice := setupClientWallet(t)

			// Fund Alice with the exact amount needed for an asset issuance
			// to avoid creating BTC change (which would leave a non-asset
			// VTXO behind that we don't care about for this test).
			faucetOffchain(t, alice, 0.00000330)

			onchainAddr, offchainAddr, _, err := alice.Receive(ctx)
			require.NoError(t, err)

			// Fund Alice's onchain address generously to cover the unroll
			// fee bumps for both the leaf and the asset issuance txs.
			faucetOnchainAndWait(t, onchainAddr, 0.01)

			// mint an asset to alice's wallet
			supply := uint64(6000)
			issueRes, err := alice.IssueAsset(ctx, supply, nil, nil)
			require.NoError(t, err)
			require.NotNil(t, issueRes)
			require.Len(t, issueRes.IssuedAssets, 1)
			assetId := issueRes.IssuedAssets[0].String()

			assetVtxos := waitForAssetVtxos(t, alice, assetId, 1)
			requireVtxoHasAsset(t, assetVtxos[0], assetId, supply)

			// Asset VTXOs require an extra unroll round-trip: the leaf tx
			// confirms first, the server reacts by broadcasting the asset
			// issuance/checkpoint tx, and a second Unroll() call finalises
			// the unroll once that tx is confirmed.
			txids, err := alice.Unroll(ctx)
			require.NoError(t, err)
			require.NotEmpty(t, txids)

			err = generateBlocks(1)
			require.NoError(t, err)
			time.Sleep(5 * time.Second)

			err = generateBlocks(1)
			require.NoError(t, err)
			time.Sleep(5 * time.Second)

			txids, err = alice.Unroll(ctx)
			require.NoError(t, err)
			require.NotEmpty(t, txids)

			err = generateBlocks(1)
			require.NoError(t, err)

			// Wait for the wallet to index the unrolled asset VTXO.
			require.Eventually(t, func() bool {
				spendable, spent, err := alice.ListVtxos(ctx)
				if err != nil {
					return false
				}
				if len(spendable) != 0 {
					return false
				}
				for _, v := range spent {
					if v.Unrolled && !v.Spent && len(v.Assets) > 0 {
						return true
					}
				}
				return false
			}, 15*time.Second, 200*time.Millisecond)

			_, spentVtxos, err := alice.ListVtxos(ctx)
			require.NoError(t, err)

			var unrolledAssetVtxo clientlib.Vtxo
			for _, v := range spentVtxos {
				if v.Unrolled && !v.Spent && len(v.Assets) > 0 {
					unrolledAssetVtxo = v
					break
				}
			}
			require.NotZero(t, unrolledAssetVtxo.Amount)

			signingClosure, err := offchainAddr.CollaborativeClosure()
			require.NoError(t, err)
			require.NotNil(t, signingClosure)

			// Same flow as the without-asset case: present the unrolled
			// asset VTXO as a boarding input. The Assets field carries the
			// asset metadata so the SDK builds the intent's asset packet.
			boardingUtxo := clientlib.Utxo{
				Outpoint:       unrolledAssetVtxo.Outpoint,
				Amount:         unrolledAssetVtxo.Amount,
				Tapscripts:     offchainAddr.Tapscripts,
				SigningClosure: signingClosure,
				Assets:         unrolledAssetVtxo.Assets,
			}

			wg := &sync.WaitGroup{}
			wg.Add(1)
			var incomingErr error
			go func() {
				_, incomingErr = notifyIncomingFunds(ctx, alice, offchainAddr.Address)
				wg.Done()
			}()

			cfgData, err := alice.GetConfigData(ctx)
			require.NoError(t, err)
			require.NotNil(t, cfgData)

			res, err := batchSettleBounded(ctx, batchsession.SettleArgs{
				Client:        alice.Client(),
				ServerParams:  *cfgData,
				SignTx:        alice.SignTransaction,
				BoardingUtxos: []clientlib.Utxo{boardingUtxo},
				ReceiverAddr:  offchainAddr.Address,
			})
			require.NoError(t, err)
			require.NotNil(t, res)
			require.NotEmpty(t, res.CommitmentTxid)

			wg.Wait()
			require.NoError(t, incomingErr)
			time.Sleep(time.Second)

			// Asset balance should be back offchain after rejoining.
			balance, err := alice.Balance(ctx)
			require.NoError(t, err)
			assetBalance, ok := balance.AssetBalances[assetId]
			require.True(t, ok)
			require.Equal(t, supply, assetBalance)

			// The resulting offchain VTXO must carry the asset metadata.
			rejoinedAssetVtxos := listVtxosWithAsset(t, alice, assetId)
			require.Len(t, rejoinedAssetVtxos, 1)
			requireVtxoHasAsset(t, rejoinedAssetVtxos[0], assetId, supply)
		})
	})

	t.Run("invalid", func(t *testing.T) {
		// Alice unrolls and then waits for the unilateral exit delay to
		// fully elapse. Once the CSV is reached the exit path is open, so
		// the server must reject the rejoin request.
		t.Run("csv reached", func(t *testing.T) {
			ctx := t.Context()
			alice := setupClientWallet(t)

			faucet(t, alice, 0.00021)

			_, offchainAddr, _, err := alice.Receive(ctx)
			require.NoError(t, err)

			txids, err := alice.Unroll(ctx)
			require.NoError(t, err)
			require.NotEmpty(t, txids)

			err = generateBlocks(1)
			require.NoError(t, err)

			require.Eventually(t, func() bool {
				b, err := alice.Balance(ctx)
				if err != nil {
					return false
				}
				return b.OffchainBalance.Total == 0 &&
					len(b.OnchainBalance.LockedAmount) > 0 &&
					b.OnchainBalance.LockedAmount[0].Amount > 0
			}, 15*time.Second, 200*time.Millisecond)

			_, spentVtxos, err := alice.ListVtxos(ctx)
			require.NoError(t, err)

			var unrolledVtxo clientlib.Vtxo
			for _, v := range spentVtxos {
				if v.Unrolled && !v.Spent {
					unrolledVtxo = v
					break
				}
			}
			require.NotZero(t, unrolledVtxo.Amount)

			// Mine past the unilateral exit delay, 20 blocks on regtest, so the
			// exit path is genuinely open. The server should then refuse to
			// accept the unrolled VTXO as a boarding input.
			//
			// This has to be counted in blocks, not slept out. The delay is
			// block-typed here (ARKD_VTXO_TREE_EXPIRY=40 is under BIP68's 512
			// threshold), so no amount of wall-clock waiting opens the exit
			// path.
			require.NoError(t, generateBlocks(20))
			time.Sleep(5 * time.Second)

			signingClosure, err := offchainAddr.CollaborativeClosure()
			require.NoError(t, err)
			require.NotNil(t, signingClosure)

			boardingUtxo := clientlib.Utxo{
				Outpoint:       unrolledVtxo.Outpoint,
				Amount:         unrolledVtxo.Amount,
				Tapscripts:     offchainAddr.Tapscripts,
				SigningClosure: signingClosure,
			}

			cfgData, err := alice.GetConfigData(ctx)
			require.NoError(t, err)
			require.NotNil(t, cfgData)

			_, err = batchSettleBounded(ctx, batchsession.SettleArgs{
				Client:        alice.Client(),
				ServerParams:  *cfgData,
				SignTx:        alice.SignTransaction,
				BoardingUtxos: []clientlib.Utxo{boardingUtxo},
				ReceiverAddr:  offchainAddr.Address,
			})
			require.Error(t, err)
			require.ErrorContains(t, err, "expires too soon")
		})

		// Alice unrolls a regular BTC-only VTXO and then attempts to
		// rejoin the batch claiming, via the boarding utxo's Assets
		// field, that the unrolled VTXO carries an asset.
		// The server should reject it.
		t.Run("fake asset on boarding input", func(t *testing.T) {
			fakeAssetId := strings.Repeat("ab", 32) + "0000"

			ctx := t.Context()
			alice := setupClientWallet(t)

			faucet(t, alice, 0.00021)

			_, offchainAddr, _, err := alice.Receive(ctx)
			require.NoError(t, err)

			txids, err := alice.Unroll(ctx)
			require.NoError(t, err)
			require.NotEmpty(t, txids)

			err = generateBlocks(1)
			require.NoError(t, err)

			require.Eventually(t, func() bool {
				b, err := alice.Balance(ctx)
				if err != nil {
					return false
				}
				return b.OffchainBalance.Total == 0 &&
					len(b.OnchainBalance.LockedAmount) > 0 &&
					b.OnchainBalance.LockedAmount[0].Amount > 0
			}, 15*time.Second, 200*time.Millisecond)

			_, spentVtxos, err := alice.ListVtxos(ctx)
			require.NoError(t, err)

			var unrolledVtxo clientlib.Vtxo
			for _, v := range spentVtxos {
				if v.Unrolled && !v.Spent {
					unrolledVtxo = v
					break
				}
			}
			require.NotZero(t, unrolledVtxo.Amount)
			require.Empty(t, unrolledVtxo.Assets)

			signingClosure, err := offchainAddr.CollaborativeClosure()
			require.NoError(t, err)
			require.NotNil(t, signingClosure)

			boardingUtxo := clientlib.Utxo{
				Outpoint:       unrolledVtxo.Outpoint,
				Amount:         unrolledVtxo.Amount,
				Tapscripts:     offchainAddr.Tapscripts,
				SigningClosure: signingClosure,
				Assets: []clientlib.Asset{
					{AssetId: fakeAssetId, Amount: 1},
				},
			}

			cfgData, err := alice.GetConfigData(ctx)
			require.NoError(t, err)
			require.NotNil(t, cfgData)

			_, err = batchSettleBounded(ctx, batchsession.SettleArgs{
				Client:        alice.Client(),
				ServerParams:  *cfgData,
				SignTx:        alice.SignTransaction,
				BoardingUtxos: []clientlib.Utxo{boardingUtxo},
				ReceiverAddr:  offchainAddr.Address,
			})
			require.Error(t, err)
			require.ErrorContains(t, err, "does not contain any assets")
		})
	})
}

func TestCollaborativeExit(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	t.Run("valid", func(t *testing.T) {
		// In this test Alice sends to Bob's onchain address by producing a (VTXO) change
		t.Run("with change", func(t *testing.T) {
			alice := setupClientWallet(t)
			bob := setupClientWallet(t)

			// Faucet Alice
			faucetOffchain(t, alice, 0.001)

			aliceBalance, err := alice.Balance(t.Context())
			require.NoError(t, err)
			require.NotNil(t, aliceBalance)
			require.Greater(t, int(aliceBalance.OffchainBalance.Total), 0)

			bobBalance, err := bob.Balance(t.Context())
			require.NoError(t, err)
			require.NotNil(t, bobBalance)
			require.Zero(t, int(bobBalance.OffchainBalance.Total))
			require.Empty(t, bobBalance.OnchainBalance.LockedAmount)

			bobOnchainAddr, _, _, err := bob.Receive(t.Context())
			require.NoError(t, err)
			require.NotEmpty(t, bobOnchainAddr)

			// Send to Bob's onchain address
			_, err = collaborativeExitBounded(t.Context(), alice, bobOnchainAddr, 21000)
			require.NoError(t, err)

			prevTotalBalance := int(aliceBalance.OffchainBalance.Total)
			aliceBalance = waitForBalance(
				t, alice, indexerWait, "the collaborative exit to reduce the offchain balance",
				func(b *types.Balance) bool {
					return b.OffchainBalance.Total > 0 &&
						int(b.OffchainBalance.Total) < prevTotalBalance
				},
			)
			require.NotNil(t, aliceBalance)
			require.Greater(t, int(aliceBalance.OffchainBalance.Total), 0)
			require.Less(
				t,
				int(aliceBalance.OffchainBalance.Total),
				prevTotalBalance,
			)

			bobBalance = waitForOnchainSpendable(t, bob, 21000)
			require.NotNil(t, bobBalance)
			require.Zero(t, int(bobBalance.OffchainBalance.Total))
			require.Empty(t, bobBalance.OnchainBalance.LockedAmount)
		})

		// In this test Alice sends all to Bob'c onchain address without (VTXO) change
		t.Run("without change", func(t *testing.T) {
			alice := setupClientWallet(t)
			bob := setupClientWallet(t)

			// Faucet Alice
			faucetOffchain(t, alice, 0.00021100) // 21000 + 100 satoshis (amount + fee)

			aliceBalance, err := alice.Balance(t.Context())
			require.NoError(t, err)
			require.NotNil(t, aliceBalance)
			require.Greater(t, int(aliceBalance.OffchainBalance.Total), 0)
			require.Empty(t, aliceBalance.OnchainBalance.LockedAmount)

			bobBalance, err := bob.Balance(t.Context())
			require.NoError(t, err)
			require.NotNil(t, bobBalance)
			require.Zero(t, int(bobBalance.OffchainBalance.Total))
			require.Empty(t, bobBalance.OnchainBalance.LockedAmount)

			bobOnchainAddr, _, _, err := bob.Receive(t.Context())
			require.NoError(t, err)
			require.NotEmpty(t, bobOnchainAddr)

			// Send all to Bob's onchain address
			_, err = collaborativeExitBounded(t.Context(), alice, bobOnchainAddr, 21000)
			require.NoError(t, err)

			aliceBalance = waitForEmptyOffchainBalance(t, alice)
			require.NotNil(t, aliceBalance)
			require.Empty(t, aliceBalance.OnchainBalance.LockedAmount)

			// 100 satoshis is the fee for the onchain output
			bobBalance = waitForOnchainSpendable(t, bob, 21000)
			require.NotNil(t, bobBalance)
			require.Zero(t, int(bobBalance.OffchainBalance.Total))
		})

		// In this test Alice sends all to Bob's onchain address in the same batch where Charlie
		// settles. Alice's intent creates no vtxo, so she has no leaf in the vtxo tree and the
		// tree must be cosigned by Charlie and the operator only. Alice's client registers a
		// cosigner key but skips tree signing because she has no offchain output.
		t.Run("without change alongside a settle", func(t *testing.T) {
			alice := setupClientWallet(t)
			bob := setupClientWallet(t)
			charlie := setupClientWallet(t)

			faucetOffchain(t, alice, 0.00021100) // 21000 + 100 satoshis (amount + fee)
			faucetOffchain(t, charlie, 0.001)

			bobOnchainAddr, _, _, err := bob.Receive(t.Context())
			require.NoError(t, err)
			require.NotEmpty(t, bobOnchainAddr)

			aliceSigner, err := tree.NewVtxoTreeSigner()
			require.NoError(t, err)
			charlieSigner, err := tree.NewVtxoTreeSigner()
			require.NoError(t, err)

			wg := &sync.WaitGroup{}
			wg.Add(2)

			var aliceRes, charlieRes *batchsession.BatchTxRes
			var aliceErr, charlieErr error
			go func() {
				aliceRes, aliceErr = collaborativeExitBounded(
					t.Context(), alice, bobOnchainAddr, 21000,
					batchsession.WithoutTreeSigner(), batchsession.WithExtraSigner(aliceSigner),
				)
				wg.Done()
			}()
			go func() {
				charlieRes, charlieErr = settleBounded(
					t.Context(), charlie,
					batchsession.WithoutTreeSigner(), batchsession.WithExtraSigner(charlieSigner),
				)
				wg.Done()
			}()

			wg.Wait()

			require.NoError(t, aliceErr)
			require.NoError(t, charlieErr)
			require.NotNil(t, aliceRes)
			require.NotNil(t, charlieRes)
			require.Equal(t, aliceRes.CommitmentTxid, charlieRes.CommitmentTxid)

			nodes, err := charlie.Indexer().GetFullVtxoTree(
				t.Context(), clientlib.Outpoint{Txid: charlieRes.CommitmentTxid},
			)
			require.NoError(t, err)
			vtxoTree, err := tree.NewTxTree(nodes)
			require.NoError(t, err)
			require.Len(t, vtxoTree.Leaves(), 1)

			err = vtxoTree.Apply(func(g *tree.TxTree) (bool, error) {
				cosigners, err := txutils.ParseCosignerKeysFromArkPsbt(g.Root, 0)
				require.NoError(t, err)

				keys := make([]string, 0, len(cosigners))
				for _, key := range cosigners {
					keys = append(keys, hex.EncodeToString(key.SerializeCompressed()))
				}
				// Charlie and the operator's tree key
				require.Len(t, keys, 2)
				require.Contains(t, keys, charlieSigner.GetPublicKey())
				require.NotContains(t, keys, aliceSigner.GetPublicKey())
				return true, nil
			})
			require.NoError(t, err)

			bobBalance := waitForOnchainSpendable(t, bob, 21000)
			require.NotNil(t, bobBalance)
		})

		// In this test Alice sends to Bob a vtxo locked by a script without exit leaf, and Bob
		// spends it to his onchain address.
		t.Run("vtxo without exit leaf", func(t *testing.T) {
			for _, tc := range []struct {
				name          string
				fundingAmount uint64
				amount        uint64
			}{
				{name: "with change", fundingAmount: 10000, amount: 5000},
				{name: "without change", fundingAmount: 10000, amount: 10000},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ctx := t.Context()
					alice := setupClientWallet(t)
					bob := setupClientWallet(t)

					faucetOffchain(t, alice, 0.00021)
					vtxo := fundVtxoWithoutExitLeaf(t, alice, bob, tc.fundingAmount)

					bobOnchainAddr, bobOffchainAddr, _, err := bob.Receive(ctx)
					require.NoError(t, err)
					cfg, err := bob.GetConfigData(ctx)
					require.NoError(t, err)

					args := batchsession.CollaborativeExitArgs{
						Client:       bob.Client(),
						ServerParams: *cfg,
						SignTx:       bob.SignTransaction,
						Vtxos:        []clientlib.Vtxo{vtxo},
						Receiver:     clientlib.Receiver{To: bobOnchainAddr, Amount: tc.amount},
						ChangeAddr:   bobOffchainAddr.Address,
					}
					res, err := batchCollaborativeExitBounded(ctx, args)
					require.NoError(t, err)
					require.NotNil(t, res)
					require.NotEmpty(t, res.CommitmentTxid)

					bobBalance := waitForOnchainSpendable(t, bob, tc.amount)
					require.NotNil(t, bobBalance)

					spentVtxo := waitForVtxoSpent(t, bob, vtxo.Outpoint)
					require.Equal(t, res.CommitmentTxid, spentVtxo.SettledBy)

					if tc.amount < vtxo.Amount {
						waitForOffchainBalance(t, bob, 1)
					} else {
						balance, err := bob.Balance(ctx)
						require.NoError(t, err)
						require.NotNil(t, balance)
						require.Zero(t, int(balance.OffchainBalance.Total))
					}
				})
			}
		})
	})

	t.Run("invalid", func(t *testing.T) {
		// In this test Alice funds her boarding address without settling and tries to join a batch
		// funding Bob's onchain address. The operation should be rejected client-side and not
		// even reach server
		t.Run("with boarding inputs", func(t *testing.T) {
			alice := setupClientWallet(t)
			bob := setupClientWallet(t)

			_, _, aliceBoardingAddr, err := alice.Receive(t.Context())
			require.NoError(t, err)
			require.NotEmpty(t, aliceBoardingAddr)

			bobOnchainAddr, _, _, err := bob.Receive(t.Context())
			require.NoError(t, err)
			require.NotEmpty(t, aliceBoardingAddr)

			faucetOnchainAndWait(t, aliceBoardingAddr.Address, 0.001)

			_, err = collaborativeExitBounded(t.Context(), alice, bobOnchainAddr, 21000)
			require.Error(t, err)
			require.ErrorContains(t, err, "missing funds")
		})
	})
}

func TestOffchainTx(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	// In this test Alice sends several times to Bob to create a chain of offchain txs
	t.Run("chain of txs", func(t *testing.T) {
		ctx := context.Background()
		alice := setupClientWallet(t)

		bob := setupClientWallet(t)

		faucetOffchain(t, alice, 0.001)

		_, bobAddress, _, err := bob.Receive(ctx)
		require.NoError(t, err)

		wg := &sync.WaitGroup{}
		wg.Add(1)
		var incomingFunds []clientlib.Vtxo
		var incomingErr error
		go func() {
			incomingFunds, incomingErr = notifyIncomingFunds(ctx, bob, bobAddress.Address)
			wg.Done()
		}()
		_, err = sendOffChainBounded(
			ctx, alice, []clientlib.Receiver{{To: bobAddress.Address, Amount: 1000}},
		)
		require.NoError(t, err)

		wg.Wait()
		require.NoError(t, incomingErr)
		require.NotNil(t, incomingFunds)
		bobVtxos := waitForSpendableVtxos(t, bob, 1)

		wg.Add(1)
		go func() {
			incomingFunds, incomingErr = notifyIncomingFunds(ctx, bob, bobAddress.Address)
			wg.Done()
		}()
		_, err = sendOffChainBounded(
			ctx, alice, []clientlib.Receiver{{To: bobAddress.Address, Amount: 10000}},
		)
		require.NoError(t, err)

		wg.Wait()
		require.NoError(t, incomingErr)
		require.NotNil(t, incomingFunds)
		bobVtxos = waitForSpendableVtxos(t, bob, 2)

		wg.Add(1)
		go func() {
			incomingFunds, incomingErr = notifyIncomingFunds(ctx, bob, bobAddress.Address)
			wg.Done()
		}()
		_, err = sendOffChainBounded(ctx, alice, []clientlib.Receiver{{
			To:     bobAddress.Address,
			Amount: 10000,
		}})
		require.NoError(t, err)

		wg.Wait()
		require.NoError(t, incomingErr)
		require.NotNil(t, incomingFunds)
		bobVtxos = waitForSpendableVtxos(t, bob, 3)

		wg.Add(1)
		go func() {
			incomingFunds, incomingErr = notifyIncomingFunds(ctx, bob, bobAddress.Address)
			wg.Done()
		}()
		_, err = sendOffChainBounded(
			ctx, alice, []clientlib.Receiver{{To: bobAddress.Address, Amount: 10000}},
		)
		require.NoError(t, err)

		wg.Wait()
		require.NoError(t, incomingErr)
		require.NotNil(t, incomingFunds)
		bobVtxos = waitForSpendableVtxos(t, bob, 4)

		// bobVtxos should be unique
		uniqueVtxos := make(map[string]struct{})
		for _, v := range bobVtxos {
			uniqueVtxos[fmt.Sprintf("%s:%d", v.Txid, v.VOut)] = struct{}{}
		}
		require.Len(t, uniqueVtxos, len(bobVtxos))
	})

	// In this test Alice sends to Bob a vtxo locked by a script without exit leaf, and Bob
	// spends it offchain to send all back to Alice
	t.Run("spend vtxo without exit leaf", func(t *testing.T) {
		ctx := t.Context()
		alice := setupClientWallet(t)
		bob := setupClientWallet(t)

		faucetOffchain(t, alice, 0.00021)
		vtxo := fundVtxoWithoutExitLeaf(t, alice, bob, 10000)

		_, aliceAddr, _, err := alice.Receive(ctx)
		require.NoError(t, err)
		_, bobAddr, _, err := bob.Receive(ctx)
		require.NoError(t, err)
		cfg, err := bob.GetConfigData(ctx)
		require.NoError(t, err)

		wg := &sync.WaitGroup{}
		wg.Add(1)
		var incomingErr error
		go func() {
			_, incomingErr = notifyIncomingFunds(ctx, alice, aliceAddr.Address)
			wg.Done()
		}()

		res, err := offchaintxSendBounded(ctx, offchaintx.SendArgs{
			Client:       bob.Client(),
			ServerParams: *cfg,
			SignTx:       bob.SignTransaction,
			Vtxos:        []clientlib.Vtxo{vtxo},
			ChangeAddr:   bobAddr.Address,
			Receivers:    []clientlib.Receiver{{To: aliceAddr.Address, Amount: vtxo.Amount}},
		})
		require.NoError(t, err)
		require.NotNil(t, res)
		require.NotEmpty(t, res.Txid)

		wg.Wait()
		require.NoError(t, incomingErr)

		// Alice holds the change of the funding tx and the vtxo sent back by Bob
		aliceVtxos := waitForSpendableVtxos(t, alice, 2)
		require.True(t, slices.ContainsFunc(aliceVtxos, func(v clientlib.Vtxo) bool {
			return v.Txid == res.Txid && v.Amount == vtxo.Amount
		}))

		spentVtxo := waitForVtxoSpent(t, bob, vtxo.Outpoint)
		require.Equal(t, res.Txid, spentVtxo.ArkTxid)
	})

	// In this test Alice sends many times to Bob who then sends all back to Alice in a single
	// offchain tx composed by many checkpoint txs, as the number of the inputs of the ark tx
	t.Run("send with multiple inputs", func(t *testing.T) {
		const numInputs = 5
		const amount = 2100

		alice := setupClientWallet(t)
		bob := setupClientWallet(t)

		_, aliceOffchainAddr, _, err := alice.Receive(t.Context())
		require.NoError(t, err)
		require.NotEmpty(t, aliceOffchainAddr)

		_, bobOffchainAddr, _, err := bob.Receive(t.Context())
		require.NoError(t, err)
		require.NotEmpty(t, bobOffchainAddr)

		faucetOffchain(t, alice, 0.001)

		wg := &sync.WaitGroup{}
		for range numInputs {
			wg.Add(1)
			var incomingErr error
			go func() {
				_, incomingErr = notifyIncomingFunds(t.Context(), alice, aliceOffchainAddr.Address)
				wg.Done()
			}()
			_, err := sendOffChainBounded(t.Context(), alice, []clientlib.Receiver{{
				To:     bobOffchainAddr.Address,
				Amount: amount,
			}})
			require.NoError(t, err)
			wg.Wait()
			require.NoError(t, incomingErr)
			time.Sleep(time.Second)
		}

		wg.Add(1)
		var incomingErr error
		go func() {
			_, incomingErr = notifyIncomingFunds(t.Context(), alice, aliceOffchainAddr.Address)
			wg.Done()
		}()
		_, err = sendOffChainBounded(t.Context(), bob, []clientlib.Receiver{{
			To:     aliceOffchainAddr.Address,
			Amount: numInputs * amount,
		}})
		require.NoError(t, err)

		wg.Wait()
		require.NoError(t, incomingErr)
	})

	// In this test Alice sends to Bob a sub-dust VTXO. Bob can't spend or settle his VTXO.
	// He must receive other offchain funds to be able to settle them into a non-sub-dust
	t.Run("sub dust", func(t *testing.T) {
		alice := setupClientWallet(t)
		bob := setupClientWallet(t)

		faucetOffchain(t, alice, 0.00021)

		_, aliceOffchainAddr, _, err := alice.Receive(t.Context())
		require.NoError(t, err)
		require.NotEmpty(t, aliceOffchainAddr)

		_, bobOffchainAddr, _, err := bob.Receive(t.Context())
		require.NoError(t, err)
		require.NotEmpty(t, bobOffchainAddr)

		wg := &sync.WaitGroup{}
		wg.Add(1)

		// Alice sends 100 sats to Bob
		var incomingErr error
		go func() {
			_, incomingErr = notifyIncomingFunds(t.Context(), bob, bobOffchainAddr.Address)
			wg.Done()
		}()

		_, err = sendOffChainBounded(t.Context(), alice, []clientlib.Receiver{{
			To:     bobOffchainAddr.Address,
			Amount: 100,
		}})
		require.NoError(t, err)

		wg.Wait()
		require.NoError(t, incomingErr)
		time.Sleep(time.Second)

		// Bob can't spend his VTXO
		_, err = sendOffChainBounded(t.Context(), bob, []clientlib.Receiver{{
			To:     aliceOffchainAddr.Address,
			Amount: 100,
		}})
		require.Error(t, err)

		// Nor he can settle
		_, err = settleBounded(t.Context(), bob)
		require.Error(t, err)

		// Alice sends 250 sats more to Bob, another sub-dust amount
		wg.Add(1)
		go func() {
			_, incomingErr = notifyIncomingFunds(t.Context(), bob, bobOffchainAddr.Address)
			wg.Done()
		}()

		_, err = sendOffChainBounded(t.Context(), alice, []clientlib.Receiver{{
			To:     bobOffchainAddr.Address,
			Amount: 250,
		}})
		require.NoError(t, err)

		wg.Wait()
		require.NoError(t, incomingErr)
		time.Sleep(time.Second)

		// Bob can now settle
		_, err = settleBounded(t.Context(), bob)
		require.NoError(t, err)
	})

	// In this test, we submit several valid transactions in parallel spending the same vtxo.
	// The server should accept only one of them and reject the others.
	t.Run("concurrent submit txs", func(t *testing.T) {
		ctx := t.Context()
		alice := setupClientWallet(t)
		aliceClient := alice.Client()

		aliceKey, err := alice.Identity().GetKey(ctx, "")
		require.NoError(t, err)
		require.NotNil(t, aliceKey.PubKey)

		alicePubkey := aliceKey.PubKey

		serverParams, err := aliceClient.GetInfo(ctx)
		require.NoError(t, err)

		signerPubKeyBytes, err := hex.DecodeString(serverParams.SignerPubKey)
		require.NoError(t, err)

		signerPubKey, err := btcec.ParsePubKey(signerPubKeyBytes)
		require.NoError(t, err)

		// Craft address = a simple forfeit closure (A + S)
		vtxoScript := script.TapscriptsVtxoScript{
			Closures: []script.Closure{
				&script.MultisigClosure{
					PubKeys: []*btcec.PublicKey{alicePubkey, signerPubKey},
				},
			},
		}

		vtxoTapKey, vtxoTapTree, err := vtxoScript.TapTree()
		require.NoError(t, err)

		closure := vtxoScript.ForfeitClosures()[0]

		address := arklib.Address{
			HRP:        "tark",
			VtxoTapKey: vtxoTapKey,
			Signer:     signerPubKey,
		}

		bobAddrStr, err := address.EncodeV0()
		require.NoError(t, err)

		// faucet the address 21000 sats
		vtxo := faucetOffchainWithAddress(t, bobAddrStr, 0.00021)

		scriptBytes, err := closure.Script()
		require.NoError(t, err)

		merkleProof, err := vtxoTapTree.GetTaprootMerkleProof(
			txscript.NewBaseTapLeaf(scriptBytes).TapHash(),
		)
		require.NoError(t, err)

		ctrlBlock, err := txscript.ParseControlBlock(merkleProof.ControlBlock)
		require.NoError(t, err)

		tapscript := &waddrmgr.Tapscript{
			ControlBlock:   ctrlBlock,
			RevealedScript: merkleProof.Script,
		}
		revealedTapscripts := []string{hex.EncodeToString(merkleProof.Script)}

		checkpointTapscript, err := hex.DecodeString(serverParams.CheckpointTapscript)
		require.NoError(t, err)

		vtxoHash, err := chainhash.NewHashFromStr(vtxo.Txid)
		require.NoError(t, err)

		destinations := []string{
			"5120b9dfec0c7700fbdaa5379941391628e033a62dd17521cac0f9a6d83b3e54e6da",
			"5120b9dfec0c7700fbd89a5379941391628e033a62dd17531cac0f9a6d83b3e54e6d",
			"5120b9dfec0c7700fbd89a5379941391628e033a62dd17531cac0f9a6d83b3e44e6d",
			"5120c9dfec0c7700fbd89a5379941391628e033a62dd17531cac0f9a6d83b3e44e6d",
			"5120c9dfec0c7700fbd89a5379941391628e033a62dd17531cac0f9a6d83b3e44e6d",
			"5120c9dfec0c7700fbd89a5379941391628e033a62dd17531cac0f9a6d83b3e44e6d",
			"5120c9dfec0c7700fbd89a5379941391628e033a62dd17531cac0f9a6d83b3e44e7d",
		}

		type tx struct {
			ark         string
			checkpoints []string
		}

		txs := make([]tx, 0, len(destinations))

		// for each destination, build the associated ark transaction (sending the vtxo to the destination)
		for _, receiver := range destinations {
			pkscript, err := hex.DecodeString(receiver)
			require.NoError(t, err)

			ptx, checkpointsPtx, err := offchain.BuildTxs(
				[]offchain.VtxoInput{
					{
						Outpoint: &wire.OutPoint{
							Hash:  *vtxoHash,
							Index: vtxo.VOut,
						},
						Tapscript:          tapscript,
						Amount:             int64(vtxo.Amount),
						RevealedTapscripts: revealedTapscripts,
					},
				},
				[]*wire.TxOut{
					{
						Value:    int64(vtxo.Amount),
						PkScript: pkscript,
					},
				},
				checkpointTapscript,
			)
			require.NoError(t, err)

			encodedCheckpoints := make([]string, 0, len(checkpointsPtx))
			for _, checkpoint := range checkpointsPtx {
				encoded, err := checkpoint.B64Encode()
				require.NoError(t, err)
				encodedCheckpoints = append(encodedCheckpoints, encoded)
			}

			// sign the ark transaction
			encodedArkTx, err := ptx.B64Encode()
			require.NoError(t, err)
			signedArkTx, err := alice.SignTransaction(ctx, encodedArkTx)
			require.NoError(t, err)

			txs = append(txs, tx{
				ark:         signedArkTx,
				checkpoints: encodedCheckpoints,
			})
		}

		// Every submit runs on its own goroutine and the main goroutine waits
		// on the WaitGroup, so a submit that never returns would hold a test
		// that can never end and therefore never cancel ctx. Give each call
		// its own budget: the test only counts successes and failures, and a
		// stuck submit is a failure.
		doSubmit := func(
			ctx context.Context, wg *sync.WaitGroup, errChan chan error,
			ark string, checkpoints []string,
		) {
			defer wg.Done()
			_, err := runBounded(
				ctx, offchainWait, "concurrent submit of the ark tx",
				func(callCtx context.Context) (struct{}, error) {
					_, _, _, err := aliceClient.SubmitTx(callCtx, ark, checkpoints)
					return struct{}{}, err
				},
			)
			errChan <- err
		}

		// submit all transactions in parallel
		wg := &sync.WaitGroup{}
		wg.Add(len(txs))

		errChan := make(chan error, len(txs))
		for _, tx := range txs {
			go doSubmit(ctx, wg, errChan, tx.ark, tx.checkpoints)
		}

		wg.Wait()

		close(errChan)
		errCount := 0
		successCount := 0
		for err := range errChan {
			if err != nil {
				errCount++
				continue
			}

			successCount++
		}
		require.Equal(t, 1, successCount, fmt.Sprintf("expected 1 success, got %d", successCount))
		require.Equal(
			t,
			len(destinations)-1,
			errCount,
			fmt.Sprintf("expected %d errors, got %d", len(destinations)-1, errCount),
		)
	})

	// In this test, Alice submits a tx and then fetches the pending tx by proviving an intent
	// to finalize it.
	t.Run("finalize pending tx", func(t *testing.T) {
		ctx := t.Context()

		alice := setupClientWallet(t)
		aliceClient := alice.Client()

		vtxo := faucetOffchain(t, alice, 0.00021)

		finalizedPendingTxs, err := alice.FinalizePendingTxs(ctx, nil)
		require.NoError(t, err)
		require.Empty(t, finalizedPendingTxs)

		_, offchainAddresses, _, _, err := alice.GetAddresses(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, offchainAddresses)
		offchainAddress := offchainAddresses[0]

		serverParams, err := aliceClient.GetInfo(ctx)
		require.NoError(t, err)

		vtxoScript, err := script.ParseVtxoScript(offchainAddress.Tapscripts)
		require.NoError(t, err)
		forfeitClosures := vtxoScript.ForfeitClosures()
		require.Len(t, forfeitClosures, 1)
		closure := forfeitClosures[0]

		scriptBytes, err := closure.Script()
		require.NoError(t, err)

		_, vtxoTapTree, err := vtxoScript.TapTree()
		require.NoError(t, err)

		merkleProof, err := vtxoTapTree.GetTaprootMerkleProof(
			txscript.NewBaseTapLeaf(scriptBytes).TapHash(),
		)
		require.NoError(t, err)

		ctrlBlock, err := txscript.ParseControlBlock(merkleProof.ControlBlock)
		require.NoError(t, err)

		tapscript := &waddrmgr.Tapscript{
			ControlBlock:   ctrlBlock,
			RevealedScript: merkleProof.Script,
		}

		checkpointTapscript, err := hex.DecodeString(serverParams.CheckpointTapscript)
		require.NoError(t, err)

		vtxoHash, err := chainhash.NewHashFromStr(vtxo.Txid)
		require.NoError(t, err)

		addr, err := arklib.DecodeAddressV0(offchainAddress.Address)
		require.NoError(t, err)
		pkscript, err := addr.GetPkScript()
		require.NoError(t, err)

		ptx, checkpointsPtx, err := offchain.BuildTxs(
			[]offchain.VtxoInput{
				{
					Outpoint: &wire.OutPoint{
						Hash:  *vtxoHash,
						Index: vtxo.VOut,
					},
					Tapscript:          tapscript,
					Amount:             int64(vtxo.Amount),
					RevealedTapscripts: offchainAddress.Tapscripts,
				},
			},
			[]*wire.TxOut{
				{
					Value:    int64(vtxo.Amount),
					PkScript: pkscript,
				},
			},
			checkpointTapscript,
		)
		require.NoError(t, err)

		encodedCheckpoints := make([]string, 0, len(checkpointsPtx))
		for _, checkpoint := range checkpointsPtx {
			encoded, err := checkpoint.B64Encode()
			require.NoError(t, err)
			encodedCheckpoints = append(encodedCheckpoints, encoded)
		}

		// sign the ark transaction
		encodedArkTx, err := ptx.B64Encode()
		require.NoError(t, err)
		signedArkTx, err := alice.SignTransaction(ctx, encodedArkTx)
		require.NoError(t, err)

		txid, _, _, err := aliceClient.SubmitTx(ctx, signedArkTx, encodedCheckpoints)
		require.NoError(t, err)
		require.NotEmpty(t, txid)

		time.Sleep(time.Second)

		// Ensure a second submit fails and that it doesn't affect the finalization of the tx.
		_, _, _, err = aliceClient.SubmitTx(ctx, signedArkTx, encodedCheckpoints)
		require.Error(t, err)
		require.ErrorContains(t, err, "duplicated")

		time.Sleep(5 * time.Second)

		var incomingFunds []clientlib.Vtxo
		var incomingErr error
		wg := &sync.WaitGroup{}
		wg.Go(func() {
			incomingFunds, incomingErr = notifyIncomingFunds(ctx, alice, offchainAddress.Address)
		})

		finalizedTxIds, err := alice.FinalizePendingTxs(ctx, nil)
		require.NoError(t, err)
		require.NotEmpty(t, finalizedTxIds)
		require.Equal(t, 1, len(finalizedTxIds))
		require.Equal(t, txid, finalizedTxIds[0])

		wg.Wait()
		require.NoError(t, incomingErr)
		require.NotEmpty(t, incomingFunds)
		require.Len(t, incomingFunds, 1)
		require.Equal(t, txid, incomingFunds[0].Txid)
	})

	t.Run("finalize projected tx after cache eviction", func(t *testing.T) {
		redisClient := redis.NewClient(&redis.Options{Addr: "127.0.0.1:6379"})
		defer redisClient.Close()

		ctx := t.Context()
		alice := setupClientWallet(t)
		aliceClient := alice.Client()

		faucetOffchain(t, alice, 0.00021)
		vtxos, _, err := alice.ListVtxos(ctx)
		require.NoError(t, err)
		require.Len(t, vtxos, 1)
		vtxo := vtxos[0]
		_, offchainAddr, _, err := alice.Receive(ctx)
		require.NoError(t, err)

		serverParams, err := alice.GetConfigData(ctx)
		require.NoError(t, err)

		tx, err := offchaintx.BuildAndSignTx(ctx, offchaintx.BuildAndSignTxArgs{
			BaseArgs: offchaintx.BaseArgs{
				ServerParams: *serverParams,
				SignTx:       alice.SignTransaction,
				Vtxos:        []clientlib.Vtxo{vtxo},
				ChangeAddr:   offchainAddr.Address,
			},
			Receivers: []clientlib.Receiver{{To: offchainAddr.Address, Amount: 1000}},
		})
		require.NoError(t, err)

		txid, _, signedCheckpoints, err := aliceClient.SubmitTx(
			ctx, tx.SignedArkTx, tx.CheckpointTxs,
		)
		require.NoError(t, err)
		require.Equal(t, tx.Txid, txid)

		waitUntil(t, indexerWait, "the submitted tx input to be projected as spent", func(ctx context.Context) error {
			_, spentVtxos, err := alice.ListVtxos(ctx)
			if err != nil {
				return err
			}
			for _, spentVtxo := range spentVtxos {
				if spentVtxo.Outpoint == vtxo.Outpoint {
					return nil
				}
			}
			return fmt.Errorf("input %s not projected as spent", vtxo.Outpoint)
		})

		waitUntil(t, serverWait, "the projected tx cache entry to be removed", func(ctx context.Context) error {
			exists, err := redisClient.HExists(ctx, "offChainTxStore:txs", txid).Result()
			if err != nil {
				return err
			}
			if exists {
				return fmt.Errorf("offchain tx %s still exists in cache", txid)
			}
			return nil
		})

		finalCheckpoints := make([]string, 0, len(signedCheckpoints))
		for _, checkpoint := range signedCheckpoints {
			finalCheckpoint, err := alice.SignTransaction(ctx, checkpoint)
			require.NoError(t, err)
			finalCheckpoints = append(finalCheckpoints, finalCheckpoint)
		}

		err = aliceClient.FinalizeTx(ctx, txid, finalCheckpoints)
		require.NoError(t, err)

		waitUntil(t, indexerWait, "the finalized tx output to be projected", func(ctx context.Context) error {
			spendableVtxos, _, err := alice.ListVtxos(ctx)
			if err != nil {
				return err
			}
			for _, spendableVtxo := range spendableVtxos {
				if spendableVtxo.Txid == txid {
					return nil
				}
			}
			return fmt.Errorf("no spendable output for finalized tx %s", txid)
		})
	})

	t.Run("retry offchain tx finalization", func(t *testing.T) {
		// In this test, Alice submits an offchain tx, then submits an invalid checkpoint at
		// finalization that is rejected. She then submits the right finalization request that must
		// always succeed.
		t.Run("retry after rejection because of invalid checkpoint tx", func(t *testing.T) {

			for _, tc := range []struct {
				name       string
				checkpoint func(*testing.T, string) string
				err        string
			}{
				{
					name: "malformed checkpoint",
					checkpoint: func(*testing.T, string) string {
						return "not-a-psbt"
					},
					err: "malformed checkpoint psbt",
				},
				{
					name: "checkpoint with negative output",
					checkpoint: func(t *testing.T, checkpoint string) string {
						ptx, err := psbt.NewFromRawBytes(strings.NewReader(checkpoint), true)
						require.NoError(t, err)
						ptx.UnsignedTx.TxOut[0].Value = -1
						encoded, err := ptx.B64Encode()
						require.NoError(t, err)
						return encoded
					},
					err: "negative value",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ctx := t.Context()
					alice := setupClientWallet(t)
					bob := setupClientWallet(t)
					faucetOffchain(t, alice, 0.00021)
					vtxos, _, err := alice.ListVtxos(ctx)
					require.NoError(t, err)
					require.Len(t, vtxos, 1)

					_, aliceAddr, _, err := alice.Receive(ctx)
					require.NoError(t, err)
					_, bobAddr, _, err := bob.Receive(ctx)
					require.NoError(t, err)
					serverParams, err := alice.GetConfigData(ctx)
					require.NoError(t, err)
					tx, err := offchaintx.BuildAndSignTx(ctx, offchaintx.BuildAndSignTxArgs{
						BaseArgs: offchaintx.BaseArgs{
							ServerParams: *serverParams,
							SignTx:       alice.SignTransaction,
							Vtxos:        vtxos,
							ChangeAddr:   aliceAddr.Address,
						},
						Receivers: []clientlib.Receiver{{To: bobAddr.Address, Amount: 1000}},
					})
					require.NoError(t, err)

					// Leave checkpoint signing until finalization to use the two-step flow.
					txid, _, checkpoints, err := alice.Client().SubmitTx(ctx, tx.SignedArkTx, tx.CheckpointTxs)
					require.NoError(t, err)
					require.Equal(t, tx.Txid, txid)
					require.Len(t, checkpoints, 1)

					spent := waitForAnySpentVtxo(t, alice)
					require.Len(t, spent, 1)
					require.Equal(t, vtxos[0].Outpoint, spent[0].Outpoint)

					err = alice.Client().FinalizeTx(ctx, txid, []string{tc.checkpoint(t, checkpoints[0])})
					require.ErrorContains(t, err, tc.err)
					require.Equal(t, codes.InvalidArgument, status.Code(err))

					signed, err := alice.SignTransaction(ctx, checkpoints[0])
					require.NoError(t, err)
					err = alice.Client().FinalizeTx(ctx, txid, []string{signed})
					require.NoError(t, err, "a rejected finalization request must allow a valid retry")

					bobVtxos := waitForSpendableVtxos(t, bob, 1)
					require.Equal(t, txid, bobVtxos[0].Txid)
					require.EqualValues(t, 1000, bobVtxos[0].Amount)
					_, err = sendOffChainBounded(ctx, bob, []clientlib.Receiver{{To: aliceAddr.Address, Amount: 1000}})
					require.NoError(t, err, "the recipient must be able to spend the retried transfer")
					waitForEmptyOffchainBalance(t, bob)
				})
			}
		})

		// In this test, Alice submits an offchain tx and waits for it to be projected and evicted
		// from the cache. Mallory then calls FinalizeTx with the actual checkpoint and a corrupted
		// signature. Her request must be rejected and Alice must still be able to finalize her tx.
		t.Run(
			"retry after checkpoint rejection because of invalid checkpoint tx sigs",
			func(t *testing.T) {
				redisClient := redis.NewClient(&redis.Options{Addr: "127.0.0.1:6379"})
				defer redisClient.Close()

				ctx := t.Context()
				alice := setupClientWallet(t)
				mallory := setupClientWallet(t)

				faucetOffchain(t, alice, 0.00021)
				vtxos, _, err := alice.ListVtxos(ctx)
				require.NoError(t, err)
				require.Len(t, vtxos, 1)
				vtxo := vtxos[0]
				_, aliceAddr, _, err := alice.Receive(ctx)
				require.NoError(t, err)

				serverParams, err := alice.GetConfigData(ctx)
				require.NoError(t, err)

				tx, err := offchaintx.BuildAndSignTx(ctx, offchaintx.BuildAndSignTxArgs{
					BaseArgs: offchaintx.BaseArgs{
						ServerParams: *serverParams,
						SignTx:       alice.SignTransaction,
						Vtxos:        []clientlib.Vtxo{vtxo},
						ChangeAddr:   aliceAddr.Address,
					},
					Receivers: []clientlib.Receiver{{To: aliceAddr.Address, Amount: 1000}},
				})
				require.NoError(t, err)

				txid, _, signedCheckpoints, err := alice.Client().SubmitTx(
					ctx, tx.SignedArkTx, tx.CheckpointTxs,
				)
				require.NoError(t, err)
				require.Equal(t, tx.Txid, txid)

				waitUntil(t, indexerWait, "the submitted tx input to be projected as spent", func(ctx context.Context) error {
					_, spentVtxos, err := alice.ListVtxos(ctx)
					if err != nil {
						return err
					}
					for _, spentVtxo := range spentVtxos {
						if spentVtxo.Outpoint == vtxo.Outpoint {
							return nil
						}
					}
					return fmt.Errorf("input %s not projected as spent", vtxo.Outpoint)
				})

				waitUntil(t, serverWait, "the projected tx cache entry to be removed", func(ctx context.Context) error {
					exists, err := redisClient.HExists(ctx, "offChainTxStore:txs", txid).Result()
					if err != nil {
						return err
					}
					if exists {
						return fmt.Errorf("offchain tx %s still exists in cache", txid)
					}
					return nil
				})

				finalCheckpoints := make([]string, 0, len(signedCheckpoints))
				for _, checkpoint := range signedCheckpoints {
					finalCheckpoint, err := alice.SignTransaction(ctx, checkpoint)
					require.NoError(t, err)
					finalCheckpoints = append(finalCheckpoints, finalCheckpoint)
				}

				// Corrupt a signature while preserving the checkpoint's transaction ID.
				require.Len(t, finalCheckpoints, 1)
				checkpoint, err := psbt.NewFromRawBytes(strings.NewReader(finalCheckpoints[0]), true)
				require.NoError(t, err)
				require.Len(t, checkpoint.Inputs[0].TaprootScriptSpendSig, 2)
				checkpoint.Inputs[0].TaprootScriptSpendSig[0].Signature[0] ^= 1
				invalidCheckpoint, err := checkpoint.B64Encode()
				require.NoError(t, err)

				err = mallory.Client().FinalizeTx(ctx, txid, []string{invalidCheckpoint})
				require.ErrorContains(t, err, "invalid signature")

				err = alice.Client().FinalizeTx(ctx, txid, finalCheckpoints)
				require.NoError(
					t, err, "a finalization rejected to a third party must not prevent the owner's one",
				)

				waitUntil(t, indexerWait, "the finalized tx output to be projected", func(ctx context.Context) error {
					spendableVtxos, _, err := alice.ListVtxos(ctx)
					if err != nil {
						return err
					}
					for _, spendableVtxo := range spendableVtxos {
						if spendableVtxo.Txid == txid {
							return nil
						}
					}
					return fmt.Errorf("no spendable output for finalized tx %s", txid)
				})
			})
	})

	// In this test, Alice submits an offchain tx and then tries to finalize it with many
	// concurrent finalization requests. Only one must return the successful response while the
	// others fail because the tx is already finalized.
	t.Run("concurrent finalization", func(t *testing.T) {
		ctx := t.Context()
		alice := setupClientWallet(t)
		bob := setupClientWallet(t)
		faucetOffchain(t, alice, 0.00021)
		vtxos, _, err := alice.ListVtxos(ctx)
		require.NoError(t, err)
		require.Len(t, vtxos, 1)

		_, aliceAddr, _, err := alice.Receive(ctx)
		require.NoError(t, err)
		_, bobAddr, _, err := bob.Receive(ctx)
		require.NoError(t, err)
		serverParams, err := alice.GetConfigData(ctx)
		require.NoError(t, err)
		tx, err := offchaintx.BuildAndSignTx(ctx, offchaintx.BuildAndSignTxArgs{
			BaseArgs: offchaintx.BaseArgs{
				ServerParams: *serverParams,
				SignTx:       alice.SignTransaction,
				Vtxos:        vtxos,
				ChangeAddr:   aliceAddr.Address,
			},
			Receivers: []clientlib.Receiver{{To: bobAddr.Address, Amount: 1000}},
		})
		require.NoError(t, err)

		// Submit without client-signed checkpoints to keep finalization pending.
		aliceClient := alice.Client()
		txid, _, checkpoints, err := aliceClient.SubmitTx(ctx, tx.SignedArkTx, tx.CheckpointTxs)
		require.NoError(t, err)
		require.Equal(t, tx.Txid, txid)
		require.Len(t, checkpoints, 1)
		finalCheckpoints := make([]string, len(checkpoints))
		for i, checkpoint := range checkpoints {
			finalCheckpoints[i], err = alice.SignTransaction(ctx, checkpoint)
			require.NoError(t, err)
		}

		const requests = 100
		finalizeCtx, cancel := context.WithTimeout(ctx, offchainWait)
		defer cancel()
		start := make(chan struct{})
		results := make([]error, requests)
		var wg sync.WaitGroup
		for i := range requests {
			wg.Go(func() {
				<-start
				results[i] = aliceClient.FinalizeTx(finalizeCtx, txid, finalCheckpoints)
			})
		}
		close(start)
		wg.Wait()

		successes := 0
		for _, err := range results {
			if err == nil {
				successes++
			}
		}
		require.Equal(t, requests, successes, "exactly one finalization must succeed")
		for i, err := range results {
			if err != nil {
				assert.ErrorContains(t, err, "already finalized", "request %d", i)
			}
		}

		bobVtxos := waitForSpendableVtxos(t, bob, 1)
		require.Equal(t, txid, bobVtxos[0].Txid)
		require.EqualValues(t, 1000, bobVtxos[0].Amount)
	})

	// In these tests, Alice submits an offchain tx and waits for the inputs to be swept before
	// finalizing it.
	// Covers both cases, the one where the inputs are swept by the server, and the other one,
	// where they are expired but not yet swept.
	// In both cases, the server should allow the finalization but the new vtxos should be marked
	// as swept.
	t.Run("finalize pending swept tx", func(t *testing.T) {
		t.Run("vtxo already swept", func(t *testing.T) {
			ctx := t.Context()

			alice := setupClientWallet(t)
			aliceClient := alice.Client()

			vtxo := faucetOffchain(t, alice, 0.00021)

			finalizedPendingTxs, err := alice.FinalizePendingTxs(ctx, nil)
			require.NoError(t, err)
			require.Empty(t, finalizedPendingTxs)

			_, offchainAddresses, _, _, err := alice.GetAddresses(ctx)
			require.NoError(t, err)
			require.NotEmpty(t, offchainAddresses)
			offchainAddress := offchainAddresses[0]

			serverParams, err := aliceClient.GetInfo(ctx)
			require.NoError(t, err)

			vtxoScript, err := script.ParseVtxoScript(offchainAddress.Tapscripts)
			require.NoError(t, err)
			forfeitClosures := vtxoScript.ForfeitClosures()
			require.Len(t, forfeitClosures, 1)
			closure := forfeitClosures[0]

			scriptBytes, err := closure.Script()
			require.NoError(t, err)

			_, vtxoTapTree, err := vtxoScript.TapTree()
			require.NoError(t, err)

			merkleProof, err := vtxoTapTree.GetTaprootMerkleProof(
				txscript.NewBaseTapLeaf(scriptBytes).TapHash(),
			)
			require.NoError(t, err)

			ctrlBlock, err := txscript.ParseControlBlock(merkleProof.ControlBlock)
			require.NoError(t, err)

			tapscript := &waddrmgr.Tapscript{
				ControlBlock:   ctrlBlock,
				RevealedScript: merkleProof.Script,
			}

			checkpointTapscript, err := hex.DecodeString(serverParams.CheckpointTapscript)
			require.NoError(t, err)

			vtxoHash, err := chainhash.NewHashFromStr(vtxo.Txid)
			require.NoError(t, err)

			addr, err := arklib.DecodeAddressV0(offchainAddress.Address)
			require.NoError(t, err)
			pkscript, err := addr.GetPkScript()
			require.NoError(t, err)

			ptx, checkpointsPtx, err := offchain.BuildTxs(
				[]offchain.VtxoInput{
					{
						Outpoint: &wire.OutPoint{
							Hash:  *vtxoHash,
							Index: vtxo.VOut,
						},
						Tapscript:          tapscript,
						Amount:             int64(vtxo.Amount),
						RevealedTapscripts: offchainAddress.Tapscripts,
					},
				},
				[]*wire.TxOut{
					{
						Value:    int64(vtxo.Amount),
						PkScript: pkscript,
					},
				},
				checkpointTapscript,
			)
			require.NoError(t, err)

			encodedCheckpoints := make([]string, 0, len(checkpointsPtx))
			for _, checkpoint := range checkpointsPtx {
				encoded, err := checkpoint.B64Encode()
				require.NoError(t, err)
				encodedCheckpoints = append(encodedCheckpoints, encoded)
			}

			// sign the ark transaction
			encodedArkTx, err := ptx.B64Encode()
			require.NoError(t, err)
			signedArkTx, err := alice.SignTransaction(ctx, encodedArkTx)
			require.NoError(t, err)

			txid, _, _, err := aliceClient.SubmitTx(ctx, signedArkTx, encodedCheckpoints)
			require.NoError(t, err)
			require.NotEmpty(t, txid)

			// Make the vtxo expire
			err = generateBlocks(41)
			require.NoError(t, err)

			// Ensure the vtxo is pending and swept, once the server has swept it
			scriptStr := hex.EncodeToString(pkscript)
			var resp *clientlib.VtxosResponse
			waitUntil(t, sweepWait, "the pending vtxo to be swept", func(ctx context.Context) error {
				res, err := alice.Indexer().GetVtxos(
					ctx, clientlib.WithScripts([]string{scriptStr}), clientlib.WithPendingOnly(),
				)
				if err != nil {
					return err
				}
				if res == nil || len(res.Vtxos) == 0 {
					return fmt.Errorf("no pending vtxos returned")
				}
				resp = res
				if !res.Vtxos[0].Spent || !res.Vtxos[0].Swept {
					return fmt.Errorf(
						"vtxo spent=%t swept=%t", res.Vtxos[0].Spent, res.Vtxos[0].Swept,
					)
				}
				return nil
			})
			require.NotNil(t, resp)

			var incomingFunds []clientlib.Vtxo
			var incomingErr error
			wg := &sync.WaitGroup{}
			wg.Go(func() {
				incomingFunds, incomingErr = notifyIncomingFunds(ctx, alice, offchainAddress.Address)
			})

			// Finalize the pending tx and ensure the new vtxo is marked as swept
			finalizedTxIds, err := alice.FinalizePendingTxs(ctx, nil)
			require.NoError(t, err)
			require.NotEmpty(t, finalizedTxIds)
			require.Equal(t, 1, len(finalizedTxIds))
			require.Equal(t, txid, finalizedTxIds[0])

			wg.Wait()
			require.NoError(t, incomingErr)
			require.NotEmpty(t, incomingFunds)
			require.Len(t, incomingFunds, 1)
			require.Equal(t, txid, incomingFunds[0].Txid)
			require.True(t, incomingFunds[0].Swept)
		})

		t.Run("vtxo expired but not swept", func(t *testing.T) {
			ctx := t.Context()

			alice := setupClientWallet(t)
			aliceClient := alice.Client()

			vtxo := faucetOffchain(t, alice, 0.00021)

			finalizedPendingTxs, err := alice.FinalizePendingTxs(ctx, nil)
			require.NoError(t, err)
			require.Empty(t, finalizedPendingTxs)

			_, offchainAddresses, _, _, err := alice.GetAddresses(ctx)
			require.NoError(t, err)
			require.NotEmpty(t, offchainAddresses)
			offchainAddress := offchainAddresses[0]

			serverParams, err := aliceClient.GetInfo(ctx)
			require.NoError(t, err)

			vtxoScript, err := script.ParseVtxoScript(offchainAddress.Tapscripts)
			require.NoError(t, err)
			forfeitClosures := vtxoScript.ForfeitClosures()
			require.Len(t, forfeitClosures, 1)
			closure := forfeitClosures[0]

			scriptBytes, err := closure.Script()
			require.NoError(t, err)

			_, vtxoTapTree, err := vtxoScript.TapTree()
			require.NoError(t, err)

			merkleProof, err := vtxoTapTree.GetTaprootMerkleProof(
				txscript.NewBaseTapLeaf(scriptBytes).TapHash(),
			)
			require.NoError(t, err)

			ctrlBlock, err := txscript.ParseControlBlock(merkleProof.ControlBlock)
			require.NoError(t, err)

			tapscript := &waddrmgr.Tapscript{
				ControlBlock:   ctrlBlock,
				RevealedScript: merkleProof.Script,
			}

			checkpointTapscript, err := hex.DecodeString(serverParams.CheckpointTapscript)
			require.NoError(t, err)

			vtxoHash, err := chainhash.NewHashFromStr(vtxo.Txid)
			require.NoError(t, err)

			addr, err := arklib.DecodeAddressV0(offchainAddress.Address)
			require.NoError(t, err)
			pkscript, err := addr.GetPkScript()
			require.NoError(t, err)

			ptx, checkpointsPtx, err := offchain.BuildTxs(
				[]offchain.VtxoInput{
					{
						Outpoint: &wire.OutPoint{
							Hash:  *vtxoHash,
							Index: vtxo.VOut,
						},
						Tapscript:          tapscript,
						Amount:             int64(vtxo.Amount),
						RevealedTapscripts: offchainAddress.Tapscripts,
					},
				},
				[]*wire.TxOut{
					{
						Value:    int64(vtxo.Amount),
						PkScript: pkscript,
					},
				},
				checkpointTapscript,
			)
			require.NoError(t, err)

			encodedCheckpoints := make([]string, 0, len(checkpointsPtx))
			for _, checkpoint := range checkpointsPtx {
				encoded, err := checkpoint.B64Encode()
				require.NoError(t, err)
				encodedCheckpoints = append(encodedCheckpoints, encoded)
			}

			// sign the ark transaction
			encodedArkTx, err := ptx.B64Encode()
			require.NoError(t, err)
			signedArkTx, err := alice.SignTransaction(ctx, encodedArkTx)
			require.NoError(t, err)

			txid, _, _, err := aliceClient.SubmitTx(ctx, signedArkTx, encodedCheckpoints)
			require.NoError(t, err)
			require.NotEmpty(t, txid)

			// Make the tx expire (the tx has 40 block expiration converted to 40 seconds in timestamp)
			time.Sleep(50 * time.Second)

			// Make the vtxo expire
			err = generateBlocks(41)
			require.NoError(t, err)

			// Don't give time to the server to mark the vtxo as swept
			// Ensure the vtxo is pending but not swept yet
			scriptStr := hex.EncodeToString(pkscript)
			resp, err := alice.Indexer().GetVtxos(
				ctx, clientlib.WithScripts([]string{scriptStr}), clientlib.WithPendingOnly(),
			)
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.NotEmpty(t, resp.Vtxos)
			require.True(t, resp.Vtxos[0].Spent)
			require.False(t, resp.Vtxos[0].Swept)

			var incomingFunds []clientlib.Vtxo
			var incomingErr error
			wg := &sync.WaitGroup{}
			wg.Go(func() {
				incomingFunds, incomingErr = notifyIncomingFunds(ctx, alice, offchainAddress.Address)
			})

			// Finalize the pending tx and ensure the new vtxo is still marked as swept
			finalizedTxIds, err := alice.FinalizePendingTxs(ctx, nil)
			require.NoError(t, err)
			require.NotEmpty(t, finalizedTxIds)
			require.Equal(t, 1, len(finalizedTxIds))
			require.Equal(t, txid, finalizedTxIds[0])

			wg.Wait()
			require.NoError(t, incomingErr)
			require.NotEmpty(t, incomingFunds)
			require.Len(t, incomingFunds, 1)
			require.Equal(t, txid, incomingFunds[0].Txid)
			require.True(t, incomingFunds[0].Swept)
		})
	})

	// In this test, Alice submits an offchain tx spending a vtxo, then unrolls the same
	// vtxo onchain before finalizing. The server should reject the finalization because
	// the input vtxo is marked "unrolled"
	t.Run("reject finalization of tx with unrolled inputs", func(t *testing.T) {
		ctx := t.Context()

		alice := setupClientWallet(t)
		aliceClient := alice.Client()

		vtxo := faucetOffchain(t, alice, 0.00021)

		_, offchainAddresses, _, _, err := alice.GetAddresses(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, offchainAddresses)
		offchainAddress := offchainAddresses[0]

		serverParams, err := aliceClient.GetInfo(ctx)
		require.NoError(t, err)

		vtxoScript, err := offchainAddress.RawScript()
		require.NoError(t, err)
		require.NotNil(t, vtxoScript)

		closure, err := offchainAddress.CollaborativeClosure()
		require.NoError(t, err)
		require.NotNil(t, closure)

		scriptBytes, err := closure.Script()
		require.NoError(t, err)

		_, vtxoTapTree, err := vtxoScript.TapTree()
		require.NoError(t, err)

		merkleProof, err := vtxoTapTree.GetTaprootMerkleProof(
			txscript.NewBaseTapLeaf(scriptBytes).TapHash(),
		)
		require.NoError(t, err)

		ctrlBlock, err := txscript.ParseControlBlock(merkleProof.ControlBlock)
		require.NoError(t, err)

		tapscript := &waddrmgr.Tapscript{
			ControlBlock:   ctrlBlock,
			RevealedScript: merkleProof.Script,
		}

		checkpointTapscript, err := hex.DecodeString(serverParams.CheckpointTapscript)
		require.NoError(t, err)

		vtxoHash, err := chainhash.NewHashFromStr(vtxo.Txid)
		require.NoError(t, err)

		addr, err := arklib.DecodeAddressV0(offchainAddress.Address)
		require.NoError(t, err)
		pkscript, err := addr.GetPkScript()
		require.NoError(t, err)

		ptx, checkpointsPtx, err := offchain.BuildTxs(
			[]offchain.VtxoInput{
				{
					Outpoint: &wire.OutPoint{
						Hash:  *vtxoHash,
						Index: vtxo.VOut,
					},
					Tapscript:          tapscript,
					Amount:             int64(vtxo.Amount),
					RevealedTapscripts: offchainAddress.Tapscripts,
				},
			},
			[]*wire.TxOut{
				{
					Value:    int64(vtxo.Amount),
					PkScript: pkscript,
				},
			},
			checkpointTapscript,
		)
		require.NoError(t, err)

		encodedCheckpoints := make([]string, 0, len(checkpointsPtx))
		for _, checkpoint := range checkpointsPtx {
			encoded, err := checkpoint.B64Encode()
			require.NoError(t, err)
			encodedCheckpoints = append(encodedCheckpoints, encoded)
		}

		encodedArkTx, err := ptx.B64Encode()
		require.NoError(t, err)
		signedArkTx, err := alice.SignTransaction(ctx, encodedArkTx)
		require.NoError(t, err)

		// Submit the offchain tx but do NOT finalize it yet
		txid, _, signedCheckpoints, err := aliceClient.SubmitTx(ctx, signedArkTx, encodedCheckpoints)
		require.NoError(t, err)
		require.NotEmpty(t, txid)

		// Fund alice's onchain address to cover unroll network fees
		onchainAddr, _, _, err := alice.Receive(ctx)
		require.NoError(t, err)

		faucetOnchainAndWait(t, onchainAddr, 0.01)

		// Unroll the input vtxo onchain. Submit has already marked it spent server-side,
		// so we pass the vtxo explicitly to bypass the SDK's spendable filter.
		unrollRes, err := alice.Unroll(ctx, wallet.WithVtxos([]clientlib.Vtxo{vtxo}))
		require.NoError(t, err)
		require.NotEmpty(t, unrollRes)

		// Generate a block to confirm the ark tx just unrolled so the server can react
		// by marking the input vtxo as unrolled
		err = generateBlocks(1)
		require.NoError(t, err)

		// The server should now have marked the input vtxo as unrolled
		waitUntil(t, serverWait, "the input vtxo to be marked unrolled", func(ctx context.Context) error {
			_, spentVtxos, err := alice.ListVtxos(ctx)
			if err != nil {
				return err
			}
			for _, v := range spentVtxos {
				if v.Txid == vtxo.Txid && v.VOut == vtxo.VOut {
					if !v.Unrolled {
						return fmt.Errorf("input vtxo found but not marked unrolled")
					}
					return nil
				}
			}
			return fmt.Errorf("input vtxo not among the %d spent vtxo(s)", len(spentVtxos))
		})

		// Sign the checkpoints so the finalize request is otherwise valid
		finalCheckpoints := make([]string, 0, len(signedCheckpoints))
		for _, checkpoint := range signedCheckpoints {
			finalCheckpoint, err := alice.SignTransaction(ctx, checkpoint)
			require.NoError(t, err)
			finalCheckpoints = append(finalCheckpoints, finalCheckpoint)
		}

		// Finalize must now be rejected because the input vtxo is unrolled
		err = aliceClient.FinalizeTx(ctx, txid, finalCheckpoints)
		require.ErrorContains(t, err, "unrolled")
	})

	// In this test, we ensure that a tx with too many OP_RETURN outputs gets rejected.
	// The server is configured with a max of 3 OP_RETURN outputs, so submitting 4 should fail.
	t.Run("too many op return outputs", func(t *testing.T) {
		ctx := t.Context()

		alice := setupClientWallet(t)
		aliceClient := alice.Client()

		vtxo := faucetOffchain(t, alice, 0.00021)

		_, offchainAddresses, _, _, err := alice.GetAddresses(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, offchainAddresses)
		offchainAddress := offchainAddresses[0]

		serverParams, err := aliceClient.GetInfo(ctx)
		require.NoError(t, err)

		vtxoScript, err := script.ParseVtxoScript(offchainAddress.Tapscripts)
		require.NoError(t, err)
		forfeitClosures := vtxoScript.ForfeitClosures()
		require.Len(t, forfeitClosures, 1)
		closure := forfeitClosures[0]

		scriptBytes, err := closure.Script()
		require.NoError(t, err)

		_, vtxoTapTree, err := vtxoScript.TapTree()
		require.NoError(t, err)

		merkleProof, err := vtxoTapTree.GetTaprootMerkleProof(
			txscript.NewBaseTapLeaf(scriptBytes).TapHash(),
		)
		require.NoError(t, err)

		ctrlBlock, err := txscript.ParseControlBlock(merkleProof.ControlBlock)
		require.NoError(t, err)

		tapscript := &waddrmgr.Tapscript{
			ControlBlock:   ctrlBlock,
			RevealedScript: merkleProof.Script,
		}

		checkpointTapscript, err := hex.DecodeString(serverParams.CheckpointTapscript)
		require.NoError(t, err)

		vtxoHash, err := chainhash.NewHashFromStr(vtxo.Txid)
		require.NoError(t, err)

		// Use alice's address script as the normal taproot output
		addr, err := arklib.DecodeAddressV0(offchainAddress.Address)
		require.NoError(t, err)
		taprootPkScript, err := addr.GetPkScript()
		require.NoError(t, err)

		// Generate a random key for the sub-dust OP_RETURN outputs
		randKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)
		subDustPkScript, err := script.SubDustScript(randKey.PubKey())
		require.NoError(t, err)

		const numOpRetOutputs = 4
		const subDustAmount = int64(100)
		taprootAmount := int64(vtxo.Amount) - numOpRetOutputs*subDustAmount

		outputs := make([]*wire.TxOut, 0, numOpRetOutputs+1)
		for range numOpRetOutputs {
			outputs = append(outputs, &wire.TxOut{
				Value:    subDustAmount,
				PkScript: subDustPkScript,
			})
		}
		outputs = append(outputs, &wire.TxOut{
			Value:    taprootAmount,
			PkScript: taprootPkScript,
		})

		ptx, checkpointsPtx, err := offchain.BuildTxs(
			[]offchain.VtxoInput{
				{
					Outpoint: &wire.OutPoint{
						Hash:  *vtxoHash,
						Index: vtxo.VOut,
					},
					Tapscript:          tapscript,
					Amount:             int64(vtxo.Amount),
					RevealedTapscripts: offchainAddress.Tapscripts,
				},
			},
			outputs,
			checkpointTapscript,
		)
		require.NoError(t, err)

		encodedCheckpoints := make([]string, 0, len(checkpointsPtx))
		for _, checkpoint := range checkpointsPtx {
			encoded, err := checkpoint.B64Encode()
			require.NoError(t, err)
			encodedCheckpoints = append(encodedCheckpoints, encoded)
		}

		encodedArkTx, err := ptx.B64Encode()
		require.NoError(t, err)
		signedArkTx, err := alice.SignTransaction(ctx, encodedArkTx)
		require.NoError(t, err)

		txid, finalArkTx, signedCheckpoints, err := aliceClient.SubmitTx(
			ctx, signedArkTx, encodedCheckpoints,
		)
		require.Error(t, err)
		require.ErrorContains(t, err, "tx has 4 OP_RETURN outputs")
		require.Empty(t, txid)
		require.Empty(t, finalArkTx)
		require.Empty(t, signedCheckpoints)
	})

	// In this test, we ensure that a tx with a too big size gets rejected.
	// TODO: move to unit tests and add also one for RegisterIntent
	t.Run("invalid tx size", func(t *testing.T) {
		ctx := t.Context()

		alice := setupClientWallet(t)
		aliceClient := alice.Client()

		vtxo := faucetOffchain(t, alice, 0.00021)

		_, offchainAddresses, _, _, err := alice.GetAddresses(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, offchainAddresses)
		offchainAddress := offchainAddresses[0]

		serverParams, err := aliceClient.GetInfo(ctx)
		require.NoError(t, err)

		vtxoScript, err := script.ParseVtxoScript(offchainAddress.Tapscripts)
		require.NoError(t, err)
		forfeitClosures := vtxoScript.ForfeitClosures()
		require.Len(t, forfeitClosures, 1)
		closure := forfeitClosures[0]

		scriptBytes, err := closure.Script()
		require.NoError(t, err)

		_, vtxoTapTree, err := vtxoScript.TapTree()
		require.NoError(t, err)

		merkleProof, err := vtxoTapTree.GetTaprootMerkleProof(
			txscript.NewBaseTapLeaf(scriptBytes).TapHash(),
		)
		require.NoError(t, err)

		ctrlBlock, err := txscript.ParseControlBlock(merkleProof.ControlBlock)
		require.NoError(t, err)

		tapscript := &waddrmgr.Tapscript{
			ControlBlock:   ctrlBlock,
			RevealedScript: merkleProof.Script,
		}

		checkpointTapscript, err := hex.DecodeString(serverParams.CheckpointTapscript)
		require.NoError(t, err)

		vtxoHash, err := chainhash.NewHashFromStr(vtxo.Txid)
		require.NoError(t, err)

		require.NoError(t, err)

		n := 20_000
		opRetData := [20_000]byte{}

		// Script: OP_RETURN (0x6a) + OP_PUSHDATA2 (0x4d) + len(2 bytes LE) + data
		opRetScript := make([]byte, 0, 1+1+2+n)
		opRetScript = append(opRetScript, 0x6a)                            // OP_RETURN
		opRetScript = append(opRetScript, 0x4d)                            // OP_PUSHDATA2
		opRetScript = append(opRetScript, byte(n&0xff), byte((n>>8)&0xff)) // little-endian length
		opRetScript = append(opRetScript, opRetData[:]...)

		ptx, checkpointsPtx, err := offchain.BuildTxs(
			[]offchain.VtxoInput{
				{
					Outpoint: &wire.OutPoint{
						Hash:  *vtxoHash,
						Index: vtxo.VOut,
					},
					Tapscript:          tapscript,
					Amount:             int64(vtxo.Amount),
					RevealedTapscripts: offchainAddress.Tapscripts,
				},
			},
			[]*wire.TxOut{
				{
					Value:    int64(vtxo.Amount),
					PkScript: opRetScript,
				},
			},
			checkpointTapscript,
		)
		require.NoError(t, err)

		encodedCheckpoints := make([]string, 0, len(checkpointsPtx))
		for _, checkpoint := range checkpointsPtx {
			encoded, err := checkpoint.B64Encode()
			require.NoError(t, err)
			encodedCheckpoints = append(encodedCheckpoints, encoded)
		}

		// sign the ark transaction
		encodedArkTx, err := ptx.B64Encode()
		require.NoError(t, err)
		signedArkTx, err := alice.SignTransaction(ctx, encodedArkTx)
		require.NoError(t, err)

		txid, finalArkTx, signedCheckpoints, err := aliceClient.SubmitTx(
			ctx, signedArkTx, encodedCheckpoints,
		)
		require.Error(t, err)
		require.Empty(t, txid)
		require.Empty(t, finalArkTx)
		require.Empty(t, signedCheckpoints)
	})

	// In this test, we ensure that if the signed arkade tx contains any tampered input metadata,
	// the server rejects the request.
	t.Run("reject request with tampered arkade tx input metadata", func(t *testing.T) {
		ctx := t.Context()
		alice := setupClientWallet(t)

		faucetOffchain(t, alice, 0.0002)
		faucetOffchain(t, alice, 0.0003)

		_, offchainAddr, _, err := alice.Receive(ctx)
		require.NoError(t, err)

		vtxos, _, err := alice.ListVtxos(ctx)
		require.NoError(t, err)
		require.Len(t, vtxos, 2)

		serverParams, err := alice.GetConfigData(ctx)
		require.NoError(t, err)

		type signFunc = func(ctx context.Context, tx string) (string, error)
		type tamperFunc = func(ptx *psbt.Packet)
		tamperThenSign := func(t *testing.T, tamper tamperFunc) signFunc {
			t.Helper()
			return func(ctx context.Context, tx string) (string, error) {
				ptx, err := psbt.NewFromRawBytes(strings.NewReader(tx), true)
				require.NoError(t, err)
				require.Len(t, ptx.Inputs, 2)
				tamper(ptx)
				tampered, err := ptx.B64Encode()
				require.NoError(t, err)
				return alice.SignTransaction(ctx, tampered)
			}
		}

		sendTampered := func(t *testing.T, tamper tamperFunc) error {
			t.Helper()
			send, err := offchaintx.BuildAndSignTx(ctx, offchaintx.BuildAndSignTxArgs{
				BaseArgs: offchaintx.BaseArgs{
					ServerParams: *serverParams,
					SignTx:       tamperThenSign(t, tamper),
					Vtxos:        vtxos,
					ChangeAddr:   offchainAddr.Address,
				},
				Receivers: []clientlib.Receiver{{To: offchainAddr.Address, Amount: 40000}},
			})
			require.NoError(t, err)

			_, _, _, err = alice.Client().SubmitTx(ctx, send.SignedArkTx, send.CheckpointTxs)
			return err
		}

		t.Run("tamper prevout value", func(t *testing.T) {
			err := sendTampered(t, func(ptx *psbt.Packet) {
				ptx.Inputs[0].WitnessUtxo.Value += ptx.Inputs[1].WitnessUtxo.Value
				ptx.Inputs[1].WitnessUtxo.Value = 0
			})
			require.ErrorContains(t, err, "prevout mismatch")
		})

		t.Run("tamper prevout pkscript", func(t *testing.T) {
			for idx := range vtxos {
				err := sendTampered(t, func(ptx *psbt.Packet) {
					ptx.Inputs[idx].WitnessUtxo.PkScript = []byte{txscript.OP_TRUE}
				})
				require.ErrorContains(t, err, "prevout mismatch")
			}
		})

		t.Run("tamper tapleaf script", func(t *testing.T) {
			for idx := range vtxos {
				err := sendTampered(t, func(ptx *psbt.Packet) {
					leaf := ptx.Inputs[idx].TaprootLeafScript[0]
					closure, err := script.DecodeClosure(leaf.Script)
					require.NoError(t, err)
					multisig, ok := closure.(*script.MultisigClosure)
					require.True(t, ok)
					slices.Reverse(multisig.PubKeys)
					leaf.Script, err = multisig.Script()
					require.NoError(t, err)
				})
				require.ErrorContains(t, err, "tapscript leaf script mismatch")
			}
		})

		t.Run("tamper tapleaf control block", func(t *testing.T) {
			for idx := range vtxos {
				err := sendTampered(t, func(ptx *psbt.Packet) {
					ptx.Inputs[idx].TaprootLeafScript[0].ControlBlock[0] ^= 1
				})
				require.ErrorContains(t, err, "tapscript control block mismatch")
			}
		})

		t.Run("tamper tapleaf version", func(t *testing.T) {
			for idx := range vtxos {
				err := sendTampered(t, func(ptx *psbt.Packet) {
					ptx.Inputs[idx].TaprootLeafScript[0].LeafVersion = txscript.TapscriptLeafVersion(0xFF)
				})
				require.ErrorContains(t, err, "tapscript leaf version mismatch")
			}
		})
	})

	// In this test, we ensure that for both the 2-step and 1 shot cases, the server finalizes the
	// offchain tx if checkpoints are correctly signed but contain tampered metadata that should
	// just be ignored.
	t.Run("finalize offchain tx with tampered checkpoint tx", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			oneShot    bool
			keyPathSig bool
			sighash    txscript.SigHashType
		}{
			{name: "two step with tampered key path signature", keyPathSig: true},
			{name: "one shot with tampered key path signature", oneShot: true, keyPathSig: true},
			{name: "two step with tampered sighash", sighash: txscript.SigHashAll},
			{name: "one shot with tampered sighash", oneShot: true, sighash: txscript.SigHashAll},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ctx := t.Context()
				alice := setupClientWallet(t)
				bob := setupClientWallet(t)
				faucetOffchain(t, alice, 0.00021)
				vtxos, _, err := alice.ListVtxos(ctx)
				require.NoError(t, err)
				require.Len(t, vtxos, 1)

				_, aliceAddr, _, err := alice.Receive(ctx)
				require.NoError(t, err)
				_, bobAddr, _, err := bob.Receive(ctx)
				require.NoError(t, err)
				serverParams, err := alice.GetConfigData(ctx)
				require.NoError(t, err)
				tx, err := offchaintx.BuildAndSignTx(ctx, offchaintx.BuildAndSignTxArgs{
					BaseArgs: offchaintx.BaseArgs{
						ServerParams: *serverParams,
						SignTx:       alice.SignTransaction,
						Vtxos:        vtxos,
						ChangeAddr:   aliceAddr.Address,
					},
					Receivers: []clientlib.Receiver{{To: bobAddr.Address, Amount: 1000}},
				})
				require.NoError(t, err)
				require.Len(t, tx.CheckpointTxs, 1)

				checkpoint := tx.CheckpointTxs[0]
				if tc.oneShot {
					checkpoint, err = alice.SignTransaction(ctx, checkpoint)
					require.NoError(t, err)
				}
				ptx, err := psbt.NewFromRawBytes(strings.NewReader(checkpoint), true)
				require.NoError(t, err)
				// Mutate metadata after any client signing, preserving its DEFAULT
				// signature and the txid. Keep the key-path and ALL cases separate so
				// each metadata regression has only one cause.
				ptx.Inputs[0].SighashType = tc.sighash
				if tc.keyPathSig {
					ptx.Inputs[0].TaprootKeySpendSig = make([]byte, 64)
				}
				checkpoint, err = ptx.B64Encode()
				require.NoError(t, err)

				txid, _, checkpoints, err := alice.Client().SubmitTx(
					ctx, tx.SignedArkTx, []string{checkpoint},
				)
				require.NoError(t, err)
				require.Equal(t, tx.Txid, txid)
				require.Len(t, checkpoints, 1)
				returned, err := psbt.NewFromRawBytes(strings.NewReader(checkpoints[0]), true)
				require.NoError(t, err)
				require.Equal(t, ptx.UnsignedTx.TxID(), returned.UnsignedTx.TxID())
				input := returned.Inputs[0]
				assert.Equal(
					t, txscript.SigHashDefault, input.SighashType,
					"checkpoint signing must use the rebuilt input's sighash type",
				)
				assert.Empty(
					t, input.TaprootKeySpendSig,
					"unrelated client metadata must not survive checkpoint rebuilding",
				)

				signerIndex := slices.IndexFunc(
					input.TaprootScriptSpendSig, func(sig *psbt.TaprootScriptSpendSig,
					) bool {
						return bytes.Equal(
							sig.XOnlyPubKey, schnorr.SerializePubKey(serverParams.SignerPubKey),
						)
					})
				require.NotEqual(
					t, -1, signerIndex, "checkpoint must contain the server's signature",
				)
				assert.Equal(
					t, txscript.SigHashDefault, input.TaprootScriptSpendSig[signerIndex].SigHash,
					"the server must sign with DEFAULT, not merely reset PSBT metadata afterwards",
				)

				if !tc.oneShot {
					signed, err := alice.SignTransaction(ctx, checkpoints[0])
					require.NoError(t, err)
					require.NoError(t, alice.Client().FinalizeTx(ctx, txid, []string{signed}))
				}
				bobVtxos := waitForSpendableVtxos(t, bob, 1)
				require.Equal(t, txid, bobVtxos[0].Txid)
				require.EqualValues(t, 1000, bobVtxos[0].Amount)
			})
		}
	})

	// In this test Alice sends to Bob offchain leaving a fee and Bob tries to unroll
	// the received VTXO onchain
	t.Run("with fees", func(t *testing.T) {
		ctx := t.Context()

		alice := setupClientWallet(t)
		aliceClient := alice.Client()

		vtxo := faucetOffchain(t, alice, 0.00005)
		require.Equal(t, uint64(5000), vtxo.Amount)

		bob := setupClientWallet(t)
		bobOnchainAddr, bobOffchainAddr, _, err := bob.Receive(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, bobOnchainAddr)
		require.NotEmpty(t, bobOffchainAddr)

		_, offchainAddresses, _, _, err := alice.GetAddresses(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, offchainAddresses)
		offchainAddress := offchainAddresses[0]

		serverParams, err := aliceClient.GetInfo(ctx)
		require.NoError(t, err)

		vtxoScript, err := offchainAddress.RawScript()
		require.NoError(t, err)
		require.NotNil(t, vtxoScript)

		closure, err := offchainAddress.CollaborativeClosure()
		require.NoError(t, err)
		require.NotNil(t, closure)

		scriptBytes, err := closure.Script()
		require.NoError(t, err)

		_, vtxoTapTree, err := vtxoScript.TapTree()
		require.NoError(t, err)

		merkleProof, err := vtxoTapTree.GetTaprootMerkleProof(
			txscript.NewBaseTapLeaf(scriptBytes).TapHash(),
		)
		require.NoError(t, err)

		ctrlBlock, err := txscript.ParseControlBlock(merkleProof.ControlBlock)
		require.NoError(t, err)

		tapscript := &waddrmgr.Tapscript{
			ControlBlock:   ctrlBlock,
			RevealedScript: merkleProof.Script,
		}

		checkpointTapscript, err := hex.DecodeString(serverParams.CheckpointTapscript)
		require.NoError(t, err)

		vtxoHash, err := chainhash.NewHashFromStr(vtxo.Txid)
		require.NoError(t, err)

		bobAddr, err := arklib.DecodeAddressV0(bobOffchainAddr.Address)
		require.NoError(t, err)
		bobPkScript, err := bobAddr.GetPkScript()
		require.NoError(t, err)

		aliceAddr, err := arklib.DecodeAddressV0(offchainAddress.Address)
		require.NoError(t, err)
		alicePkScript, err := aliceAddr.GetPkScript()
		require.NoError(t, err)

		// Alice has 5000 sats, pays Bob 4000 and keeps 670 as change, the 330 sats left over are
		// the fee and go to the anchor output.
		// The tx is rejected because the anchor output amount is above or equal to the dust limit.
		t.Run("invalid above max anchor output amount", func(t *testing.T) {
			ptx, checkpointsPtxs, err := offchain.BuildTxsWithFee(
				[]offchain.VtxoInput{
					{
						Outpoint: &wire.OutPoint{
							Hash:  *vtxoHash,
							Index: vtxo.VOut,
						},
						Tapscript:          tapscript,
						Amount:             int64(vtxo.Amount),
						RevealedTapscripts: offchainAddress.Tapscripts,
					},
				},
				[]*wire.TxOut{
					{
						Value:    4000,
						PkScript: bobPkScript,
					},
					{
						Value:    670,
						PkScript: alicePkScript,
					},
				},
				checkpointTapscript,
			)
			require.NoError(t, err)

			encodedCheckpoints := make([]string, 0, len(checkpointsPtxs))
			for _, checkpoint := range checkpointsPtxs {
				encoded, err := checkpoint.B64Encode()
				require.NoError(t, err)
				encodedCheckpoints = append(encodedCheckpoints, encoded)
			}

			encodedArkTx, err := ptx.B64Encode()
			require.NoError(t, err)
			signedArkTx, err := alice.SignTransaction(ctx, encodedArkTx)
			require.NoError(t, err)

			txid, finalTx, signedCheckpoints, err := aliceClient.SubmitTx(
				ctx, signedArkTx, encodedCheckpoints,
			)
			require.Error(t, err)
			require.ErrorContains(t, err, "invalid anchor output amount")
			require.Empty(t, txid)
			require.Empty(t, finalTx)
			require.Empty(t, signedCheckpoints)
		})

		// Alice pays Bob 4000 sats and keeps 800 as change, the 200 sats left over are the fee and
		// go to the anchor output.
		t.Run("valid below max anchor output amount", func(t *testing.T) {
			ptx, checkpointsPtxs, err := offchain.BuildTxsWithFee(
				[]offchain.VtxoInput{
					{
						Outpoint: &wire.OutPoint{
							Hash:  *vtxoHash,
							Index: vtxo.VOut,
						},
						Tapscript:          tapscript,
						Amount:             int64(vtxo.Amount),
						RevealedTapscripts: offchainAddress.Tapscripts,
					},
				},
				[]*wire.TxOut{
					{
						Value:    4000,
						PkScript: bobPkScript,
					},
					{
						Value:    800,
						PkScript: alicePkScript,
					},
				},
				checkpointTapscript,
			)
			require.NoError(t, err)

			encodedCheckpoints := make([]string, 0, len(checkpointsPtxs))
			for _, checkpoint := range checkpointsPtxs {
				encoded, err := checkpoint.B64Encode()
				require.NoError(t, err)
				encodedCheckpoints = append(encodedCheckpoints, encoded)
			}

			encodedArkTx, err := ptx.B64Encode()
			require.NoError(t, err)
			signedArkTx, err := alice.SignTransaction(ctx, encodedArkTx)
			require.NoError(t, err)

			txid, _, signedCheckpoints, err := aliceClient.SubmitTx(
				ctx, signedArkTx, encodedCheckpoints,
			)
			require.NoError(t, err)
			require.NotEmpty(t, txid)

			finalCheckpoints := make([]string, 0, len(signedCheckpoints))
			for _, checkpoint := range signedCheckpoints {
				finalCheckpoint, err := alice.SignTransaction(ctx, checkpoint)
				require.NoError(t, err)
				finalCheckpoints = append(finalCheckpoints, finalCheckpoint)
			}

			err = aliceClient.FinalizeTx(ctx, txid, finalCheckpoints)
			require.NoError(t, err)

			waitForBalance(t, bob, indexerWait, "bob's offchain balance to be 4000",
				func(b *types.Balance) bool { return b.OffchainBalance.Total == 4000 })
			waitForBalance(t, alice, indexerWait, "alice's offchain balance to be 800",
				func(b *types.Balance) bool { return b.OffchainBalance.Total == 800 })
		})
	})

	// In this test, Alice spends her funds by calling only SubmitTx, passing the checkpoint txs
	// already signed so the server can cosign and finalize all in one shot.
	t.Run("one shot", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			numInputs int
			amount    uint64
		}{
			{
				name:      "tx with single input",
				numInputs: 1,
				amount:    1_000,
			},
			{
				name:      "tx with three inputs",
				numInputs: 3,
				amount:    50_000,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ctx := t.Context()
				alice := setupClientWallet(t)
				bob := setupClientWallet(t)

				// 50,000 sats requires all three 21,000-sat inputs in the multi-input cases.
				for range tc.numInputs {
					faucetOffchain(t, alice, 0.00021)
				}
				vtxos := waitForSpendableVtxos(t, alice, tc.numInputs)

				_, aliceAddr, _, err := alice.Receive(ctx)
				require.NoError(t, err)
				_, bobAddr, _, err := bob.Receive(ctx)
				require.NoError(t, err)
				serverParams, err := alice.GetConfigData(ctx)
				require.NoError(t, err)

				tx, err := offchaintx.BuildAndSignTx(ctx, offchaintx.BuildAndSignTxArgs{
					BaseArgs: offchaintx.BaseArgs{
						ServerParams: *serverParams,
						SignTx:       alice.SignTransaction,
						Vtxos:        vtxos,
						ChangeAddr:   aliceAddr.Address,
					},
					Receivers: []clientlib.Receiver{{To: bobAddr.Address, Amount: tc.amount}},
				})
				require.NoError(t, err)
				require.Len(t, tx.SelectedCoins, tc.numInputs)
				require.Len(t, tx.CheckpointTxs, tc.numInputs)

				signedCheckpoints := make([]string, 0, len(tx.CheckpointTxs))
				for _, checkpoint := range tx.CheckpointTxs {
					signed, err := alice.SignTransaction(ctx, checkpoint)
					require.NoError(t, err)
					signedCheckpoints = append(signedCheckpoints, signed)
				}

				txid, _, finalCheckpoints, err := alice.Client().SubmitTx(
					ctx, tx.SignedArkTx, signedCheckpoints,
				)
				require.NoError(t, err)
				require.Equal(t, tx.Txid, txid)
				require.Len(t, finalCheckpoints, tc.numInputs)

				bobVtxos := waitForSpendableVtxos(t, bob, 1)
				require.Equal(t, txid, bobVtxos[0].Txid)
				require.EqualValues(t, tc.amount, bobVtxos[0].Amount)

				outpoints := make([]clientlib.Outpoint, 0, len(vtxos))
				for _, vtxo := range vtxos {
					outpoints = append(outpoints, vtxo.Outpoint)
				}
				require.EventuallyWithT(t, func(t *assert.CollectT) {
					resp, err := alice.Indexer().GetVtxos(ctx,
						clientlib.WithOutpoints(outpoints),
					)
					require.NoError(t, err)
					require.NotNil(t, resp)
					require.Len(t, resp.Vtxos, tc.numInputs)
					for _, vtxo := range resp.Vtxos {
						assert.True(t, vtxo.Spent, "input %v should be spent", vtxo.Outpoint)
						assert.Equal(
							t, txid, vtxo.ArkTxid,
							"input %v spent by wrong transaction", vtxo.Outpoint,
						)
					}
				}, 30*time.Second, 100*time.Millisecond)
			})
		}
	})
}

// TestDelegateRefresh tests the case where Alice owns a vtxo and delegates Bob to refresh it.
// Alice creates and signs an intent that specifies how the vtxo is refreshed.
// Alice also creates and signs a forfeit transaction using SIGHASH_ALL | ANYONECANPAY,
// so that Bob can later add the connector to the inputs, sign the tx with SIGHASH_ALL,
// and complete the refresh by joining a batch.
func TestDelegateRefresh(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	ctx := t.Context()

	alice := setupClientWallet(t)
	aliceClient := alice.Client()

	_, aliceAddr, _, err := alice.Receive(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, aliceAddr)

	aliceKey, err := alice.Identity().GetKey(ctx, "")
	require.NoError(t, err)
	require.NotNil(t, aliceKey.PubKey)

	aliceArkAddr, err := arklib.DecodeAddressV0(aliceAddr.Address)
	require.NoError(t, err)
	require.NotNil(t, aliceArkAddr)

	bob, bobPubKey, err := setupIdentity(t)
	require.NoError(t, err)
	require.NotNil(t, bob)
	require.NotNil(t, bobPubKey)

	bobTreeSigner, err := tree.NewVtxoTreeSigner()
	require.NoError(t, err)
	require.NotNil(t, bobTreeSigner)

	aliceConfig, err := alice.GetConfigData(t.Context())
	require.NoError(t, err)

	signerPubKey := aliceConfig.SignerPubKey

	collaborativeAliceBobClosure := &script.CLTVMultisigClosure{
		Locktime: delegateLocktime,
		MultisigClosure: script.MultisigClosure{
			// both alice and bob must sign the transaction
			PubKeys: []*btcec.PublicKey{aliceKey.PubKey, bobPubKey, signerPubKey},
		},
	}

	exitLocktime := arklib.RelativeLocktime{
		Type:  arklib.LocktimeTypeBlock,
		Value: 20,
	}

	delegationVtxoScript := script.TapscriptsVtxoScript{
		Closures: []script.Closure{
			// delegation script
			collaborativeAliceBobClosure,
			// classic collaborative closure, alice only
			&script.MultisigClosure{
				PubKeys: []*btcec.PublicKey{aliceKey.PubKey, signerPubKey},
			},
			// alice exit script
			&script.CSVMultisigClosure{
				Locktime: exitLocktime,
				MultisigClosure: script.MultisigClosure{
					PubKeys: []*btcec.PublicKey{aliceKey.PubKey},
				},
			},
		},
	}

	vtxoTapKey, vtxoTapTree, err := delegationVtxoScript.TapTree()
	require.NoError(t, err)

	arkAddress := arklib.Address{
		HRP:        "tark",
		VtxoTapKey: vtxoTapKey,
		Signer:     signerPubKey,
	}

	arkAddressStr, err := arkAddress.EncodeV0()
	require.NoError(t, err)

	// Faucet Alice
	faucetOffchain(t, alice, 0.00021)

	// Move all her funds to the new address including the delegate script path.
	wg := &sync.WaitGroup{}
	wg.Add(1)
	var incomingFunds []clientlib.Vtxo
	var incomingErr error
	go func() {
		incomingFunds, incomingErr = notifyIncomingFunds(ctx, alice, arkAddressStr)
		wg.Done()
	}()
	_, err = sendOffChainBounded(t.Context(), alice, []clientlib.Receiver{{
		To:     arkAddressStr,
		Amount: 21000,
	}})
	require.NoError(t, err)

	wg.Wait()
	require.NoError(t, incomingErr)
	require.NotEmpty(t, incomingFunds)

	aliceVtxo := incomingFunds[0]

	// Alice creates the intent that delegate will register
	intentMessage := intent.RegisterMessage{
		BaseMessage: intent.BaseMessage{
			Type: intent.IntentMessageTypeRegister,
		},
		CosignersPublicKeys: []string{bobTreeSigner.GetPublicKey()},
		ValidAt:             0,
		ExpireAt:            0,
	}

	encodedIntentMessage, err := intentMessage.Encode()
	require.NoError(t, err)

	vtxoHash, err := chainhash.NewHashFromStr(aliceVtxo.Txid)
	require.NoError(t, err)

	cooperativeScript, err := delegationVtxoScript.ForfeitClosures()[1].Script()
	require.NoError(t, err)

	cooperativeScriptMerkleProof, err := vtxoTapTree.GetTaprootMerkleProof(
		txscript.NewBaseTapLeaf(cooperativeScript).TapHash(),
	)
	require.NoError(t, err)

	delegatePkScript, err := arkAddress.GetPkScript()
	require.NoError(t, err)

	alicePkScript, err := aliceArkAddr.GetPkScript()
	require.NoError(t, err)

	// It's important the intent doesn't expire or that it does so in a reasonable time,
	// to implement some sort of deadline for the delegate to register it if needed.
	// In this test the intent never expires for the sake of demonstration
	intentProof, err := intent.New(
		encodedIntentMessage,
		[]intent.Input{
			{
				OutPoint: &wire.OutPoint{
					Hash:  *vtxoHash,
					Index: aliceVtxo.VOut,
				},
				Sequence: wire.MaxTxInSequenceNum - 1,
				WitnessUtxo: &wire.TxOut{
					Value:    int64(aliceVtxo.Amount),
					PkScript: delegatePkScript,
				},
			},
		},
		[]*wire.TxOut{
			{
				Value:    int64(aliceVtxo.Amount),
				PkScript: alicePkScript,
			},
		},
	)
	require.NoError(t, err)

	tapLeafScript := &psbt.TaprootTapLeafScript{
		ControlBlock: cooperativeScriptMerkleProof.ControlBlock,
		Script:       cooperativeScriptMerkleProof.Script,
		LeafVersion:  txscript.BaseLeafVersion,
	}

	intentProof.Inputs[0].TaprootLeafScript = []*psbt.TaprootTapLeafScript{tapLeafScript}
	intentProof.Inputs[1].TaprootLeafScript = []*psbt.TaprootTapLeafScript{tapLeafScript}

	scripts, err := delegationVtxoScript.Encode()
	require.NoError(t, err)

	tapTree := txutils.TapTree(scripts)

	err = txutils.SetArkPsbtField(&intentProof.Packet, 1, txutils.VtxoTaprootTreeField, tapTree)
	require.NoError(t, err)

	unsignedIntentProof, err := intentProof.B64Encode()
	require.NoError(t, err)

	// Alice signs the intent
	signedIntentProof, err := alice.SignTransaction(ctx, unsignedIntentProof)
	require.NoError(t, err)

	signedIntentProofPsbt, err := psbt.NewFromRawBytes(strings.NewReader(signedIntentProof), true)
	require.NoError(t, err)

	encodedIntentProof, err := signedIntentProofPsbt.B64Encode()
	require.NoError(t, err)

	// Alice creates a forfeit transaction spending the vtxo with SIGHASH_ALL | ANYONECANPAY
	forfeitOutputAddr, err := arklib.DecodeBitcoinAddress(aliceConfig.ForfeitAddress, nil)
	require.NoError(t, err)

	forfeitOutputScript, err := txscript.PayToAddrScript(forfeitOutputAddr)
	require.NoError(t, err)

	connectorAmount := aliceConfig.Dust

	partialForfeitTx, err := tree.BuildForfeitTxWithOutput(
		[]*wire.OutPoint{{
			Hash:  *vtxoHash,
			Index: aliceVtxo.VOut,
		}},
		[]uint32{wire.MaxTxInSequenceNum - 1},
		[]*wire.TxOut{{
			Value:    int64(aliceVtxo.Amount),
			PkScript: delegatePkScript,
		}},
		&wire.TxOut{
			Value:    int64(aliceVtxo.Amount + connectorAmount),
			PkScript: forfeitOutputScript,
		},
		uint32(delegateLocktime),
	)
	require.NoError(t, err)

	updater, err := psbt.NewUpdater(partialForfeitTx)
	require.NoError(t, err)
	require.NotNil(t, updater)

	err = updater.AddInSighashType(txscript.SigHashAnyOneCanPay|txscript.SigHashAll, 0)
	require.NoError(t, err)

	aliceBobScript, err := collaborativeAliceBobClosure.Script()
	require.NoError(t, err)

	aliceBobMerkleProof, err := vtxoTapTree.GetTaprootMerkleProof(
		txscript.NewBaseTapLeaf(aliceBobScript).TapHash(),
	)
	require.NoError(t, err)

	aliceBobTapLeafScript := &psbt.TaprootTapLeafScript{
		ControlBlock: aliceBobMerkleProof.ControlBlock,
		Script:       aliceBobMerkleProof.Script,
		LeafVersion:  txscript.BaseLeafVersion,
	}

	updater.Upsbt.Inputs[0].TaprootLeafScript = []*psbt.TaprootTapLeafScript{aliceBobTapLeafScript}

	b64partialForfeitTx, err := updater.Upsbt.B64Encode()
	require.NoError(t, err)

	signedPartialForfeitTx, err := alice.SignTransaction(ctx, b64partialForfeitTx)
	require.NoError(t, err)

	// 11 blocks later, Bob registers Alice's intent, signs the tree and submit,
	// completes the forfeit tx by adding the connector, signs and finally submits it to complete
	// the batch session in behalf of Alice
	err = generateBlocks(11)
	require.NoError(t, err)

	intentId, err := aliceClient.RegisterIntent(ctx, encodedIntentProof, encodedIntentMessage)
	require.NoError(t, err)

	handler := &delegateBatchEventsHandler{
		signerSession:     bobTreeSigner,
		partialForfeitTx:  signedPartialForfeitTx,
		delegatorIdentity: bob,
		client:            aliceClient,
		forfeitPubKey:     aliceConfig.ForfeitPubKey,
		intentId:          intentId,
	}

	args := batchsession.JoinBatchArgs{
		BaseArgs: batchsession.BaseArgs{
			Vtxos: []clientlib.Vtxo{aliceVtxo},
			Outputs: []clientlib.Receiver{{
				To:     arkAddressStr,
				Amount: aliceVtxo.Amount,
			}},
			SignTx: alice.SignTransaction,
		},
		TreeSigners:  []tree.SignerSession{bobTreeSigner},
		IntentId:     intentId,
		Client:       aliceClient,
		ServerParams: *aliceConfig,
	}
	res, err := joinBatchBounded(
		ctx, args, batchsession.WithHandler(handler),
	)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.NotEmpty(t, res.CommitmentTxid)
	require.NotEmpty(t, res.CommitmentTx)
	require.NotEmpty(t, res.ForfeitTxs)
}

// TestSendToCLTVMultisigClosure shows how to send to an ark address that includes a closure locked
// by an absolute delay (and therefore spendable offchain) and spend from it
func TestSendToCLTVMultisigClosure(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	ctx := t.Context()

	alice := setupClientWallet(t)
	aliceClient := alice.Client()
	indexerClient := alice.Indexer()

	bob := setupClientWallet(t)
	keyRef, err := bob.Identity().GetKey(ctx, "")
	require.NoError(t, err)
	require.NotNil(t, keyRef)

	bobPubkey := keyRef.PubKey

	// Fund Alice's account
	_, offchainAddr, _, err := alice.Receive(ctx)
	require.NoError(t, err)

	aliceAddr, err := arklib.DecodeAddressV0(offchainAddr.Address)
	require.NoError(t, err)

	faucetOffchain(t, alice, 0.00021)

	const cltvBlocks = 10
	const sendAmount = 10000

	currentHeight, err := getBlockHeight()
	require.NoError(t, err)

	// Craft Bob's address including the absolute-timelocked closure
	vtxoScript := script.TapscriptsVtxoScript{
		Closures: []script.Closure{
			&script.CLTVMultisigClosure{
				Locktime: arklib.AbsoluteLocktime(currentHeight + cltvBlocks),
				MultisigClosure: script.MultisigClosure{
					PubKeys: []*btcec.PublicKey{bobPubkey, aliceAddr.Signer},
				},
			},
		},
	}

	vtxoTapKey, vtxoTapTree, err := vtxoScript.TapTree()
	require.NoError(t, err)

	closure := vtxoScript.ForfeitClosures()[0]

	bobAddr := arklib.Address{
		HRP:        "tark",
		VtxoTapKey: vtxoTapKey,
		Signer:     aliceAddr.Signer,
	}

	scriptBytes, err := closure.Script()
	require.NoError(t, err)

	merkleProof, err := vtxoTapTree.GetTaprootMerkleProof(
		txscript.NewBaseTapLeaf(scriptBytes).TapHash(),
	)
	require.NoError(t, err)

	ctrlBlock, err := txscript.ParseControlBlock(merkleProof.ControlBlock)
	require.NoError(t, err)

	tapscript := &waddrmgr.Tapscript{
		ControlBlock:   ctrlBlock,
		RevealedScript: merkleProof.Script,
	}

	bobAddrStr, err := bobAddr.EncodeV0()
	require.NoError(t, err)

	// Send to Bob's address
	wg := &sync.WaitGroup{}
	wg.Add(1)
	var incomingErr error
	go func() {
		_, incomingErr = notifyIncomingFunds(ctx, alice, bobAddrStr)
		wg.Done()
	}()
	res, err := sendOffChainBounded(
		ctx, alice, []clientlib.Receiver{{To: bobAddrStr, Amount: sendAmount}},
	)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.NotEmpty(t, res.Txid)

	wg.Wait()
	require.NoError(t, incomingErr)
	spendable := waitForAnySpendableVtxo(t, alice)

	// Fetch the virtual transaction to extract the taproot tree
	var virtualTx string
	for _, vtxo := range spendable {
		if vtxo.Txid == res.Txid {
			resp, err := indexerClient.GetVirtualTxs(ctx, []string{res.Txid})
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.NotEmpty(t, resp.Txs)

			virtualTx = resp.Txs[0]
			break
		}
	}
	require.NotEmpty(t, virtualTx)

	virtualPtx, err := psbt.NewFromRawBytes(strings.NewReader(virtualTx), true)
	require.NoError(t, err)

	var bobOutput *wire.TxOut
	var bobOutputIndex uint32
	for i, out := range virtualPtx.UnsignedTx.TxOut {
		if bytes.Equal(out.PkScript[2:], schnorr.SerializePubKey(bobAddr.VtxoTapKey)) {
			bobOutput = out
			bobOutputIndex = uint32(i)
			break
		}
	}
	require.NotNil(t, bobOutput)

	alicePkScript, err := script.P2TRScript(aliceAddr.VtxoTapKey)
	require.NoError(t, err)

	tapscripts := make([]string, 0, len(vtxoScript.Closures))
	for _, closure := range vtxoScript.Closures {
		script, err := closure.Script()
		require.NoError(t, err)

		tapscripts = append(tapscripts, hex.EncodeToString(script))
	}

	serverParams, err := aliceClient.GetInfo(ctx)
	require.NoError(t, err)

	checkpointTapscript, err := hex.DecodeString(serverParams.CheckpointTapscript)
	require.NoError(t, err)

	// Build Bob's transaction spending the VTXO after the absolute locktime expired
	ptx, checkpointsPtx, err := offchain.BuildTxs(
		[]offchain.VtxoInput{
			{
				Outpoint: &wire.OutPoint{
					Hash:  virtualPtx.UnsignedTx.TxHash(),
					Index: bobOutputIndex,
				},
				Tapscript:          tapscript,
				Amount:             bobOutput.Value,
				RevealedTapscripts: tapscripts,
			},
		},
		[]*wire.TxOut{
			{
				Value:    bobOutput.Value,
				PkScript: alicePkScript,
			},
		},
		checkpointTapscript,
	)
	require.NoError(t, err)

	encodedVirtualTx, err := ptx.B64Encode()
	require.NoError(t, err)

	// Sign the transaction
	signedTx, err := bob.SignTransaction(ctx, encodedVirtualTx)
	require.NoError(t, err)

	checkpoints := make([]string, 0, len(checkpointsPtx))
	for _, ptx := range checkpointsPtx {
		encoded, err := ptx.B64Encode()
		require.NoError(t, err)
		checkpoints = append(checkpoints, encoded)
	}

	// Submit the tx before the locktime expired should fail
	_, _, _, err = aliceClient.SubmitTx(ctx, signedTx, checkpoints)
	require.Error(t, err)

	// Generate blocks to pass the timelock
	err = generateBlocks(cltvBlocks)
	require.NoError(t, err)

	// Should succeed now
	txid, _, signedCheckpoints, err := aliceClient.SubmitTx(ctx, signedTx, checkpoints)
	require.NoError(t, err)

	finalCheckpoints := make([]string, 0, len(signedCheckpoints))
	for _, checkpoint := range signedCheckpoints {
		finalCheckpoint, err := bob.SignTransaction(ctx, checkpoint)
		require.NoError(t, err)
		finalCheckpoints = append(finalCheckpoints, finalCheckpoint)
	}

	err = aliceClient.FinalizeTx(ctx, txid, finalCheckpoints)
	require.NoError(t, err)

	// Post-state: the finalized ark tx must have spent Bob's VTXO and created
	// the new VTXO paying back to Alice. Poll since projections are async.
	bobScript, err := script.P2TRScript(bobAddr.VtxoTapKey)
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		// Bob's VTXO must be marked as spent...
		resp, err := indexerClient.GetVtxos(
			ctx,
			clientlib.WithScripts([]string{hex.EncodeToString(bobScript)}),
			clientlib.WithSpentOnly(),
		)
		if err != nil || resp == nil || len(resp.Vtxos) == 0 {
			return false
		}

		// ...and the new VTXO paying to Alice must exist.
		spendable, _, err := alice.ListVtxos(ctx)
		if err != nil {
			return false
		}
		for _, v := range spendable {
			if v.Txid == txid {
				return true
			}
		}
		return false
	}, 10*time.Second, 200*time.Millisecond,
		"offchain tx %s reported success but its projections were never applied", txid)
}

// TestSendToConditionMultisigClosure shows how to send an ark address that includes a closure
// including a custom condition like the revealing of a preimage
func TestSendToConditionMultisigClosure(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	t.Run("two step", func(t *testing.T) {
		testSendToConditionMultisigClosure(t, false)
	})
	t.Run("one shot", func(t *testing.T) {
		testSendToConditionMultisigClosure(t, true)
	})
}

func testSendToConditionMultisigClosure(t *testing.T, oneShot bool) {
	t.Helper()
	ctx := t.Context()

	alice := setupClientWallet(t)
	aliceClient := alice.Client()
	indexerClient := alice.Indexer()

	bob := setupClientWallet(t)
	keyRef, err := bob.Identity().GetKey(ctx, "")
	bobPubkey := keyRef.PubKey

	// Fund Alice's account
	_, offchainAddr, _, err := alice.Receive(ctx)
	require.NoError(t, err)

	aliceAddr, err := arklib.DecodeAddressV0(offchainAddr.Address)
	require.NoError(t, err)

	faucetOffchain(t, alice, 0.00021)

	const sendAmount = 10000

	preimage := make([]byte, 32)
	_, err = rand.Read(preimage)
	require.NoError(t, err)

	sha256Hash := sha256.Sum256(preimage)

	// Craft Bob's address including the revealing of a preimage to spend the coins
	conditionScript, err := txscript.NewScriptBuilder().
		AddOp(txscript.OP_SHA256).
		AddData(sha256Hash[:]).
		AddOp(txscript.OP_EQUAL).
		Script()
	require.NoError(t, err)

	vtxoScript := script.TapscriptsVtxoScript{
		Closures: []script.Closure{
			&script.ConditionMultisigClosure{
				Condition: conditionScript,
				MultisigClosure: script.MultisigClosure{
					PubKeys: []*btcec.PublicKey{bobPubkey, aliceAddr.Signer},
				},
			},
			&script.MultisigClosure{
				PubKeys: []*btcec.PublicKey{bobPubkey, aliceAddr.Signer},
			},
		},
	}

	require.Len(t, vtxoScript.ForfeitClosures(), 2)

	vtxoTapKey, vtxoTapTree, err := vtxoScript.TapTree()
	require.NoError(t, err)

	closure := vtxoScript.ForfeitClosures()[0]

	bobAddr := arklib.Address{
		HRP:        "tark",
		VtxoTapKey: vtxoTapKey,
		Signer:     aliceAddr.Signer,
	}

	scriptBytes, err := closure.Script()
	require.NoError(t, err)

	merkleProof, err := vtxoTapTree.GetTaprootMerkleProof(
		txscript.NewBaseTapLeaf(scriptBytes).TapHash(),
	)
	require.NoError(t, err)

	ctrlBlock, err := txscript.ParseControlBlock(merkleProof.ControlBlock)
	require.NoError(t, err)

	tapscript := &waddrmgr.Tapscript{
		ControlBlock:   ctrlBlock,
		RevealedScript: merkleProof.Script,
	}

	bobAddrStr, err := bobAddr.EncodeV0()
	require.NoError(t, err)

	// Send to Bob's address
	wg := &sync.WaitGroup{}
	wg.Add(1)
	var incomingErr error
	go func() {
		_, incomingErr = notifyIncomingFunds(ctx, alice, bobAddrStr)
		defer wg.Done()
	}()

	res, err := sendOffChainBounded(
		ctx, alice, []clientlib.Receiver{{To: bobAddrStr, Amount: sendAmount}},
	)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.NotEmpty(t, res.Txid)

	wg.Wait()
	require.NoError(t, incomingErr)
	spendable := waitForAnySpendableVtxo(t, alice)

	// Fetch the virtual transaction to extract the taproot tree
	var virtualTx string
	for _, vtxo := range spendable {
		if vtxo.Txid == res.Txid {
			resp, err := indexerClient.GetVirtualTxs(ctx, []string{res.Txid})
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.NotEmpty(t, resp.Txs)

			virtualTx = resp.Txs[0]
			break
		}
	}
	require.NotEmpty(t, virtualTx)

	virtualPtx, err := psbt.NewFromRawBytes(strings.NewReader(virtualTx), true)
	require.NoError(t, err)

	var bobOutput *wire.TxOut
	var bobOutputIndex uint32
	for i, out := range virtualPtx.UnsignedTx.TxOut {
		if bytes.Equal(out.PkScript[2:], schnorr.SerializePubKey(bobAddr.VtxoTapKey)) {
			bobOutput = out
			bobOutputIndex = uint32(i)
			break
		}
	}
	require.NotNil(t, bobOutput)

	alicePkScript, err := script.P2TRScript(aliceAddr.VtxoTapKey)
	require.NoError(t, err)

	tapscripts := make([]string, 0, len(vtxoScript.Closures))
	for _, closure := range vtxoScript.Closures {
		script, err := closure.Script()
		require.NoError(t, err)

		tapscripts = append(tapscripts, hex.EncodeToString(script))
	}

	serverParams, err := aliceClient.GetInfo(ctx)
	require.NoError(t, err)

	checkpointTapscript, err := hex.DecodeString(serverParams.CheckpointTapscript)
	require.NoError(t, err)

	// Build Bob's transaction spending the VTXO by revealing the preimage
	arkPtx, checkpointsPtx, err := offchain.BuildTxs(
		[]offchain.VtxoInput{
			{
				Outpoint: &wire.OutPoint{
					Hash:  virtualPtx.UnsignedTx.TxHash(),
					Index: bobOutputIndex,
				},
				Amount:             bobOutput.Value,
				Tapscript:          tapscript,
				RevealedTapscripts: tapscripts,
			},
		},
		[]*wire.TxOut{
			{
				Value:    bobOutput.Value,
				PkScript: alicePkScript,
			},
		},
		checkpointTapscript,
	)
	require.NoError(t, err)

	// Add condition witness to the ark tx that reveals the preimage
	err = txutils.SetArkPsbtField(
		arkPtx,
		0,
		txutils.ConditionWitnessField,
		wire.TxWitness{preimage[:]},
	)
	require.NoError(t, err)

	encodedVirtualTx, err := arkPtx.B64Encode()
	require.NoError(t, err)

	// Sign the transaction
	signedTx, err := bob.SignTransaction(ctx, encodedVirtualTx)
	require.NoError(t, err)

	checkpoints := make([]string, 0, len(checkpointsPtx))
	for _, ptx := range checkpointsPtx {
		err = txutils.SetArkPsbtField(ptx, 0, txutils.ConditionWitnessField, wire.TxWitness{preimage[:]})
		require.NoError(t, err)
		encoded, err := ptx.B64Encode()
		require.NoError(t, err)
		if oneShot {
			encoded, err = bob.SignTransaction(ctx, encoded)
			require.NoError(t, err)
		}
		checkpoints = append(checkpoints, encoded)
	}

	// Submit the transaction to the server and finalize
	bobTxid, _, signedCheckpoints, err := aliceClient.SubmitTx(ctx, signedTx, checkpoints)
	require.NoError(t, err)
	if oneShot {
		vtxos := waitForSpendableVtxos(t, alice, 2)
		require.True(t, slices.ContainsFunc(vtxos, func(v clientlib.Vtxo) bool {
			return v.Txid == bobTxid && v.Amount == sendAmount
		}))
		return
	}

	finalCheckpoints := make([]string, 0, len(signedCheckpoints))
	for _, checkpoint := range signedCheckpoints {
		finalCheckpoint, err := bob.SignTransaction(ctx, checkpoint)
		require.NoError(t, err)
		finalCheckpoints = append(finalCheckpoints, finalCheckpoint)
	}

	err = aliceClient.FinalizeTx(ctx, bobTxid, finalCheckpoints)
	require.NoError(t, err)
}

func TestReactToFraud(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	t.Run("react to unroll of forfeited vtxos", func(t *testing.T) {
		// In this test Alice refreshes a VTXO and tries to unroll the one just forfeited.
		// The server should react by broadcasting the forfeit tx and claiming the unrolled VTXO before
		// Alice's timelock expires
		t.Run("with batch output", func(t *testing.T) {
			ctx := t.Context()

			client := setupClientWallet(t)
			indexerClient := client.Indexer()

			_, arkAddr, boardingAddress, err := client.Receive(ctx)
			require.NoError(t, err)

			faucetOnchainAndWait(t, boardingAddress.Address, 0.00021)

			wg := &sync.WaitGroup{}
			wg.Add(1)
			go func() {
				defer wg.Done()
				vtxos, err := notifyIncomingFunds(ctx, client, arkAddr.Address)
				require.NoError(t, err)
				require.NotNil(t, vtxos)
			}()
			res, err := settleBounded(ctx, client)
			require.NoError(t, err)
			require.NotNil(t, res)
			require.NotEmpty(t, res.CommitmentTxid)

			wg.Wait()
			time.Sleep(5 * time.Second)

			wg.Add(1)
			go func() {
				defer wg.Done()
				vtxos, err := notifyIncomingFunds(ctx, client, arkAddr.Address)
				require.NoError(t, err)
				require.NotNil(t, vtxos)
			}()
			_, err = settleBounded(ctx, client)
			require.NoError(t, err)

			wg.Wait()
			spentVtxos := waitForAnySpentVtxo(t, client)

			var vtxo clientlib.Vtxo
			for _, v := range spentVtxos {
				if !v.Preconfirmed && v.CommitmentTxids[0] == res.CommitmentTxid {
					vtxo = v
					break
				}
			}

			explorer, err := mempoolexplorer.NewExplorer(
				"http://localhost:3000", arklib.BitcoinRegTest,
				mempoolexplorer.WithTracker(false),
			)
			require.NoError(t, err)

			branch, err := unroll.NewRedeemBranch(ctx, explorer, indexerClient, vtxo)
			require.NoError(t, err)

			// The tree we want to unroll contains only one tx, therefore there's only one tx to broadcast.
			// Ideally, there should be a (long) branch of txs to be broadcasted and a loop should be used
			// to publish them from the root of the tree down to the leaf.
			leafTx, err := branch.NextRedeemTx()
			require.NoError(t, err)
			require.NotEmpty(t, leafTx)

			bumpAndBroadcastTx(t, leafTx, explorer)

			// The vtxo is now unrolled onchain. The server is notified as soon as the
			// leaf tx is seen and reacts by broadcasting the forfeit, so give it time to catch up,
			// then just mine a block to make the forfeit tx confirmed.
			time.Sleep(5 * time.Second)
			err = generateBlocks(1)
			require.NoError(t, err)

			waitForOutspend(t, explorer, vtxo.Txid, vtxo.VOut)

			// Ensure the unrolled vtxo is spent onchain by the forfeit tx.
			spentStatus, err := explorer.GetTxOutspends(vtxo.Txid)
			require.NoError(t, err)
			require.NotEmpty(t, spentStatus)
			require.True(t, spentStatus[vtxo.VOut].Spent)
			require.Equal(t, vtxo.SpentBy, spentStatus[vtxo.VOut].SpentBy)
		})
		t.Run("with client-supplied TaprootMerkleRoot", func(t *testing.T) {
			ctx := t.Context()
			client := setupClientWallet(t)

			_, arkAddr, boardingAddress, err := client.Receive(ctx)
			require.NoError(t, err)
			faucetOnchainAndWait(t, boardingAddress.Address, 0.00021)

			_, err = settleBounded(ctx, client)
			require.NoError(t, err)
			vtxo := waitForSpendableVtxos(t, client, 1)[0]
			require.False(t, vtxo.Preconfirmed)

			params, err := client.GetConfigData(ctx)
			require.NoError(t, err)
			root := txscript.NewBaseTapLeaf([]byte{txscript.OP_TRUE}).TapHash()
			res, err := batchSettleBounded(ctx, batchsession.SettleArgs{
				Client:       client.Client(),
				ServerParams: *params,
				Vtxos:        []clientlib.Vtxo{vtxo},
				ReceiverAddr: arkAddr.Address,
				SignTx: func(ctx context.Context, tx string) (string, error) {
					signed, err := client.SignTransaction(ctx, tx)
					if err != nil {
						return "", err
					}
					ptx, err := psbt.NewFromRawBytes(strings.NewReader(signed), true)
					if err != nil {
						return "", err
					}
					// Forfeits spend the VTXO first and the connector second.
					// Intent proofs use a synthetic first input and stay unchanged.
					if len(ptx.Inputs) == 2 &&
						ptx.UnsignedTx.TxIn[0].PreviousOutPoint.String() == vtxo.Outpoint.String() {
						// The connector is a BIP86 output. This untrusted root must
						// not affect the operator's key-path signature.
						ptx.Inputs[1].TaprootMerkleRoot = root[:]
					}
					return ptx.B64Encode()
				},
			})
			require.NoError(t, err)
			require.NotEmpty(t, res.CommitmentTxid)
			require.Len(t, res.ForfeitTxs, 1)

			forfeit, err := psbt.NewFromRawBytes(strings.NewReader(res.ForfeitTxs[0]), true)
			require.NoError(t, err)
			require.Len(t, forfeit.Inputs, 2)
			require.Equal(t, root[:], forfeit.Inputs[1].TaprootMerkleRoot)
			require.NotEmpty(t, forfeit.Inputs[0].TaprootScriptSpendSig)

			// Unroll the forfeited VTXO and confirm it to trigger fraud detection: the server
			// broadcasts the forfeit once the unroll is mined.
			branch, err := unroll.NewRedeemBranch(ctx, testExplorer, client.Indexer(), vtxo)
			require.NoError(t, err)
			leafTx, err := branch.NextRedeemTx()
			require.NoError(t, err)
			require.NotEmpty(t, leafTx)
			bumpAndBroadcastTx(t, leafTx, testExplorer)
			require.NoError(t, generateBlocks(1))

			// Wait for the server's connector before mining its confirmation.
			connector := forfeit.UnsignedTx.TxIn[1].PreviousOutPoint
			waitForOutspendsIndexed(t, testExplorer, connector.Hash.String(), connector.Index)
			require.NoError(t, generateBlocks(1))

			waitForOutspend(t, testExplorer, vtxo.Txid, vtxo.VOut)
			spentStatus, err := testExplorer.GetTxOutspends(vtxo.Txid)
			require.NoError(t, err)
			require.Greater(t, len(spentStatus), int(vtxo.VOut))
			require.True(t, spentStatus[vtxo.VOut].Spent)
			require.Equal(t, forfeit.UnsignedTx.TxID(), spentStatus[vtxo.VOut].SpentBy,
				"fraud detection must broadcast the forfeit despite the client-supplied merkle root")
		})
		// In this test Alice onboards, settles, then exits all, and finally tries to unroll the
		// tree of the forfeited VTXO.
		// The server should react by broadcasting the forfeit tx and claiming the unrolled VTXO before
		// Alice's timelock expires.
		// This test differs from the previous one as here, the commitment tx of the very last
		// settlement doesn't contain any batch output, but just connector and exit outs.
		t.Run("without batch output", func(t *testing.T) {
			ctx := t.Context()

			client := setupClientWallet(t)
			indexerClient := client.Indexer()

			onchainAddr, arkAddr, boardingAddress, err := client.Receive(ctx)
			require.NoError(t, err)

			faucetOnchainAndWait(t, boardingAddress.Address, 0.00021)

			wg := &sync.WaitGroup{}
			wg.Add(1)
			go func() {
				defer wg.Done()
				vtxos, err := notifyIncomingFunds(ctx, client, arkAddr.Address)
				require.NoError(t, err)
				require.NotNil(t, vtxos)
			}()
			res, err := settleBounded(ctx, client)
			require.NoError(t, err)
			require.NotNil(t, res)
			require.NotEmpty(t, res.CommitmentTxid)

			wg.Wait()
			time.Sleep(5 * time.Second)

			wg.Add(1)
			go func() {
				defer wg.Done()
				vtxos, err := notifyIncomingFunds(ctx, client, arkAddr.Address)
				require.NoError(t, err)
				require.NotNil(t, vtxos)
			}()
			// Exit all without any change, so that no batch output is created in the commitment tx
			_, err = collaborativeExitBounded(ctx, client, onchainAddr, 21000)
			require.NoError(t, err)

			wg.Wait()
			spentVtxos := waitForAnySpentVtxo(t, client)

			var vtxo clientlib.Vtxo
			for _, v := range spentVtxos {
				if !v.Preconfirmed && v.CommitmentTxids[0] == res.CommitmentTxid {
					vtxo = v
					break
				}
			}

			explorer, err := mempoolexplorer.NewExplorer(
				"http://localhost:3000", arklib.BitcoinRegTest,
				mempoolexplorer.WithTracker(false),
			)
			require.NoError(t, err)

			branch, err := unroll.NewRedeemBranch(ctx, explorer, indexerClient, vtxo)
			require.NoError(t, err)

			// The tree we want to unroll contains only one tx, therefore there's only one tx to broadcast.
			// Ideally, there should be a (long) branch of txs to be broadcasted and a loop should be used
			// to publish them from the root of the tree down to the leaf.
			leafTx, err := branch.NextRedeemTx()
			require.NoError(t, err)
			require.NotEmpty(t, leafTx)

			bumpAndBroadcastTx(t, leafTx, explorer)

			// The vtxo is now unrolled onchain. The server is notified as soon as the
			// leaf tx is seen and reacts by broadcasting the forfeit tx, so there is no
			// reliable window in which to observe the vtxo unspent. Only assert the
			// outcome: the server sweeps the unrolled vtxo.
			err = generateBlocks(1)
			require.NoError(t, err)

			waitForOutspend(t, explorer, vtxo.Txid, vtxo.VOut)

			spentStatus, err := explorer.GetTxOutspends(vtxo.Txid)
			require.NoError(t, err)
			require.NotEmpty(t, spentStatus)
			require.True(t, spentStatus[vtxo.VOut].Spent)
			require.NotEmpty(t, spentStatus[vtxo.VOut].SpentBy)
		})

		// In this test, Alice unrolls an already forfeited coin and the server responds by
		// broadcasting the forfeit. While the forfeit is unconfirmed onchain, the next batch must
		// exclude the coins from selection as they are unusable because they require a
		// confirmation (the forfeit is TRUC tx).
		t.Run(
			"batch after fraud detection excludes unconfirmed funds from coin selection",
			func(t *testing.T) {
				ctx := t.Context()
				t.Cleanup(func() {
					require.NoError(t, generateBlocks(1))
				})

				// Then very first part of the test is dedicated to Send a utxo with big amount to
				// the LP to ensure it and its descendant will be used for the next batches and
				// to bump the forfeit tx that will be broadcasted later on.
				adminClient := &http.Client{Timeout: 15 * time.Second}
				type serverUtxo struct {
					Value         uint64 `json:"value,string"`
					Confirmations uint32 `json:"confirmations"`
				}
				largestServerUtxos := func() (serverUtxo, serverUtxo, error) {
					resp, err := get[struct {
						Utxos []serverUtxo `json:"utxos"`
					}](adminClient, fmt.Sprintf("%s/v1/admin/wallet/utxos", adminUrl), "utxos")
					if err != nil {
						return serverUtxo{}, serverUtxo{}, err
					}
					var first, second serverUtxo
					for _, u := range resp.Utxos {
						if u.Value > first.Value {
							first, second = u, first
						} else if u.Value > second.Value {
							second = u
						}
					}
					return first, second, nil
				}

				largest, _, err := largestServerUtxos()
				require.NoError(t, err)
				serverAddr, err := get[addressResp](
					adminClient, fmt.Sprintf("%s/v1/admin/wallet/address", adminUrl), "address",
				)
				require.NoError(t, err)
				faucetOnchain(t, serverAddr.Address, float64(largest.Value)/1e8+1)

				// Send some funds to Alice's boarding address
				alice := setupClientWallet(t)

				_, _, boardingAddress, err := alice.Receive(ctx)
				require.NoError(t, err)
				faucetOnchainAndWait(t, boardingAddress.Address, 0.00021)

				// Settle the boarding funds and take note of the vtxo, this will be the one
				// unrolled trying to scam the server.
				boarding, err := settleBounded(ctx, alice)
				require.NoError(t, err)
				waitForOutspendsIndexed(t, testExplorer, boarding.CommitmentTxid, 0)
				vtxo := waitForSpendableVtxos(t, alice, 1)[0]
				require.False(t, vtxo.Preconfirmed)

				// Renew the coins again so the vtxo above gets spent offchain by a forfeit tx.
				refresh, err := settleBounded(ctx, alice)
				require.NoError(t, err)
				require.NotEmpty(t, refresh.CommitmentTxid)
				waitForAnySpentVtxo(t, alice)

				// Unroll the forfeited vtxo.
				branch, err := unroll.NewRedeemBranch(ctx, testExplorer, alice.Indexer(), vtxo)
				require.NoError(t, err)
				leafTx, err := branch.NextRedeemTx()
				require.NoError(t, err)
				var leaf wire.MsgTx
				require.NoError(t, leaf.Deserialize(hex.NewDecoder(strings.NewReader(leafTx))))
				_, err = testExplorer.Broadcast(leafTx, bumpAnchorTx(t, &leaf, testExplorer))
				require.NoError(t, err)

				// Mine a block to get the unrolled vtxo confirmed.
				require.NoError(t, generateBlocks(1))
				// Give time to the server to detect the confirmation and broadcast the connector
				// branch (TRUC tx as well).
				time.Sleep(5 * time.Second)
				// Mine another block to make the server broadcast the forfeit tx.
				require.NoError(t, generateBlocks(1))

				// Wait until the big-value utxo appear as unconfirmed onchain
				waitForOutspend(t, testExplorer, vtxo.Txid, vtxo.VOut)
				waitUntil(
					t, chainWait, "the unconfirmed fee-bump change to be the largest server coin",
					func(context.Context) error {
						first, second, err := largestServerUtxos()
						if err != nil {
							return err
						}
						if first.Confirmations > 0 || first.Value == second.Value {
							return fmt.Errorf(
								"largest server coin has %d sats and %d confirmations, "+
									"next has %d sats",
								first.Value, first.Confirmations, second.Value,
							)
						}
						return nil
					},
				)

				// Make bob join a batch redeeming a note to ensure the unconfirmed utxo is
				// excluded from coin selection: since arkd-wallet selects the biggest value utxo
				// that fits the target amonut, the unconfirmed utxo would be selected causing
				// the batch to fail as the commitmeent tx would be rejected by the network.
				faucetOffchain(t, setupClientWallet(t), 0.001)

				// Finally, confirm everything in a block.
				require.NoError(t, generateBlocks(1))
			},
		)
	})

	// In these tests Alice spends a VTXO and then tries to unroll it onchain.
	// The server should react by broadcasting the checkpoint and ark tx preventing Alice to claim
	// the unrolled VTXO before her timelock expires
	t.Run("react to unroll of already spent vtxos", func(t *testing.T) {
		t.Run("default vtxo script", func(t *testing.T) {
			ctx := context.Background()

			client := setupClientWallet(t)
			indexerClient := client.Indexer()

			_, offchainAddress, boardingAddress, err := client.Receive(ctx)
			require.NoError(t, err)

			faucetOnchainAndWait(t, boardingAddress.Address, 0.00021)

			wg := &sync.WaitGroup{}
			wg.Add(1)
			go func() {
				defer wg.Done()
				vtxos, err := notifyIncomingFunds(ctx, client, offchainAddress.Address)
				require.NoError(t, err)
				require.NotNil(t, vtxos)
			}()

			res, err := settleBounded(ctx, client)
			require.NoError(t, err)
			require.NotNil(t, res)
			require.NotEmpty(t, res.CommitmentTxid)

			wg.Wait()
			time.Sleep(5 * time.Second)

			err = generateBlocks(1)
			require.NoError(t, err)

			wg.Add(1)
			go func() {
				defer wg.Done()
				vtxos, err := notifyIncomingFunds(ctx, client, offchainAddress.Address)
				require.NoError(t, err)
				require.NotNil(t, vtxos)
			}()

			_, err = sendOffChainBounded(
				ctx, client, []clientlib.Receiver{{To: offchainAddress.Address, Amount: 1000}},
			)
			require.NoError(t, err)

			wg.Wait()

			time.Sleep(5 * time.Second)

			wg.Add(1)
			go func() {
				defer wg.Done()
				vtxos, err := notifyIncomingFunds(ctx, client, offchainAddress.Address)
				require.NoError(t, err)
				require.NotNil(t, vtxos)
			}()
			_, err = settleBounded(ctx, client)
			require.NoError(t, err)

			wg.Wait()

			_, spentVtxos, err := client.ListVtxos(ctx)
			require.NoError(t, err)
			require.NotEmpty(t, spentVtxos)

			var vtxo clientlib.Vtxo
			for _, v := range spentVtxos {
				if !v.Preconfirmed && v.CommitmentTxids[0] == res.CommitmentTxid {
					vtxo = v
					break
				}
			}
			require.NotEmpty(t, vtxo)

			explorer, err := mempoolexplorer.NewExplorer(
				"http://localhost:3000", arklib.BitcoinRegTest,
				mempoolexplorer.WithTracker(false),
			)
			require.NoError(t, err)

			branch, err := unroll.NewRedeemBranch(ctx, explorer, indexerClient, vtxo)
			require.NoError(t, err)

			for parentTx, err := branch.NextRedeemTx(); err == nil; parentTx, err = branch.NextRedeemTx() {
				bumpAndBroadcastTx(t, parentTx, explorer)
			}

			err = generateBlocks(51)
			require.NoError(t, err)

			// Wait for the server to detect and process the fraud
			waitForBalance(t, client, chainWait, "the locked onchain balance to be claimed",
				func(b *types.Balance) bool {
					return len(b.OnchainBalance.LockedAmount) == 0
				})
		})

		oversizedWitness, err := txutils.ConditionWitnessField.Encode(
			wire.TxWitness{make([]byte, txscript.MaxScriptElementSize+1)},
		)
		require.NoError(t, err)

		for _, tc := range []struct {
			name       string
			rawWitness []byte
		}{
			{
				name:       "malformed checkpoint condition witness at finalization",
				rawWitness: []byte{0xff}, // Truncated witness-count varint.
			},
			{
				name:       "oversized checkpoint condition witness at finalization",
				rawWitness: oversizedWitness.Value,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ctx := t.Context()
				alice := setupClientWallet(t)
				params, err := alice.GetConfigData(ctx)
				require.NoError(t, err)
				onchainAddr, offchainAddr, _, err := alice.Receive(ctx)
				require.NoError(t, err)
				key, err := alice.Identity().GetKey(ctx, "")
				require.NoError(t, err)
				addr, err := arklib.DecodeAddressV0(offchainAddr.Address)
				require.NoError(t, err)

				vtxoScript := script.NewDefaultVtxoScript(
					key.PubKey, addr.Signer, params.UnilateralExitDelay,
				)
				vtxoScript.Closures[1] = &script.ConditionMultisigClosure{
					Condition: []byte{txscript.OP_DROP, txscript.OP_TRUE},
					MultisigClosure: script.MultisigClosure{
						PubKeys: []*btcec.PublicKey{key.PubKey, addr.Signer},
					},
				}
				addr.VtxoTapKey, _, err = vtxoScript.TapTree()
				require.NoError(t, err)
				receiverAddr, err := addr.EncodeV0()
				require.NoError(t, err)

				// Fund directly in a batch so one unroll puts the checkpoint input onchain.
				batchCtx, cancel := context.WithTimeout(ctx, batchWait)
				defer cancel()
				_, err = batchsession.RedeemNotes(batchCtx, batchsession.RedeemNotesArgs{
					Client:       alice.Client(),
					SignTx:       alice.SignTransaction,
					ServerParams: *params,
					Notes:        []string{generateNote(t, 21000)},
					ReceiverAddr: receiverAddr,
				})
				require.NoError(t, err)
				pkScript, err := script.P2TRScript(addr.VtxoTapKey)
				require.NoError(t, err)
				var vtxo clientlib.Vtxo
				waitUntil(t, indexerWait, "the vtxo to appear", func(ctx context.Context) error {
					resp, err := alice.Indexer().GetVtxos(ctx,
						clientlib.WithScripts([]string{hex.EncodeToString(pkScript)}),
					)
					if err != nil {
						return err
					}
					if len(resp.Vtxos) != 1 {
						return fmt.Errorf("expected one vtxo, got %d", len(resp.Vtxos))
					}
					vtxo = resp.Vtxos[0]
					return nil
				})
				vtxo.Tapscripts, err = vtxoScript.Encode()
				require.NoError(t, err)
				faucetOnchainAndWait(t, onchainAddr, 0.00001)

				tx, err := offchaintx.BuildAndSignTx(ctx, offchaintx.BuildAndSignTxArgs{
					BaseArgs: offchaintx.BaseArgs{
						ServerParams: *params,
						SignTx:       alice.SignTransaction,
						Vtxos:        []clientlib.Vtxo{vtxo},
						ChangeAddr:   offchainAddr.Address,
					},
					Receivers: []clientlib.Receiver{{To: offchainAddr.Address, Amount: 1000}},
				})
				require.NoError(t, err)
				witness := wire.TxWitness{{1}}
				arkPtx, err := psbt.NewFromRawBytes(strings.NewReader(tx.SignedArkTx), true)
				require.NoError(t, err)
				err = txutils.SetArkPsbtField(arkPtx, 0, txutils.ConditionWitnessField, witness)
				require.NoError(t, err)
				tx.SignedArkTx, err = arkPtx.B64Encode()
				require.NoError(t, err)
				require.Len(t, tx.CheckpointTxs, 1)
				ptx, err := psbt.NewFromRawBytes(strings.NewReader(tx.CheckpointTxs[0]), true)
				require.NoError(t, err)
				checkpointTxid := ptx.UnsignedTx.TxID()

				field, err := txutils.ConditionWitnessField.Encode(witness)
				require.NoError(t, err)
				ptx.Inputs[0].Unknowns = append(ptx.Inputs[0].Unknowns, field)
				validCheckpoint, err := ptx.B64Encode()
				require.NoError(t, err)

				txid, _, checkpoints, err := alice.Client().SubmitTx(
					ctx, tx.SignedArkTx, []string{validCheckpoint},
				)
				require.NoError(t, err)
				require.Len(t, checkpoints, 1)
				signed, err := alice.SignTransaction(ctx, checkpoints[0])
				require.NoError(t, err)
				signedPtx, err := psbt.NewFromRawBytes(strings.NewReader(signed), true)
				require.NoError(t, err)

				// FinalizeTx must use the stored witness and only take the new signatures.
				ptx.Inputs[0].TaprootScriptSpendSig = signedPtx.Inputs[0].TaprootScriptSpendSig
				field.Value = tc.rawWitness
				tamperedCheckpoint, err := ptx.B64Encode()
				require.NoError(t, err)
				err = alice.Client().FinalizeTx(
					ctx, txid, []string{tamperedCheckpoint},
				)
				require.NoError(t, err)

				res, err := alice.Unroll(ctx, wallet.WithVtxos([]clientlib.Vtxo{vtxo}))
				require.NoError(t, err)
				require.NotEmpty(t, res)
				require.NoError(t, generateBlocks(1))

				waitForOutspend(t, testExplorer, vtxo.Txid, vtxo.VOut)
				spent, err := testExplorer.GetTxOutspends(vtxo.Txid)
				require.NoError(t, err)
				require.Greater(t, len(spent), int(vtxo.VOut))
				require.Equal(t, checkpointTxid, spent[vtxo.VOut].SpentBy,
					"the server must broadcast the checkpoint")
				require.NoError(t, generateBlocks(1))
			})
		}

		t.Run("cltv vtxo script", func(t *testing.T) {
			ctx := t.Context()

			alice := setupClientWallet(t)
			aliceClient := alice.Client()
			indexerClient := alice.Indexer()

			bob := setupClientWallet(t)
			keyRef, err := bob.Identity().GetKey(ctx, "")
			require.NoError(t, err)
			require.NotNil(t, keyRef)
			bobPubkey := keyRef.PubKey

			// Fund Alice's account
			_, offchainAddr, boardingAddress, err := alice.Receive(ctx)
			require.NoError(t, err)

			aliceAddr, err := arklib.DecodeAddressV0(offchainAddr.Address)
			require.NoError(t, err)

			faucetOnchainAndWait(t, boardingAddress.Address, 0.00021)

			wg := &sync.WaitGroup{}
			wg.Add(1)
			go func() {
				defer wg.Done()
				vtxos, err := notifyIncomingFunds(ctx, alice, offchainAddr.Address)
				require.NoError(t, err)
				require.NotNil(t, vtxos)
			}()
			_, err = settleBounded(ctx, alice)
			require.NoError(t, err)

			wg.Wait()

			spendableVtxos := waitForSpendableVtxos(t, alice, 1)

			vtxoToFraud := spendableVtxos[0]
			initialTreeVtxo := vtxoToFraud

			time.Sleep(5 * time.Second)

			const cltvBlocks = 10
			const sendAmount = 10000

			currentHeight, err := getBlockHeight()
			require.NoError(t, err)

			cltvLocktime := arklib.AbsoluteLocktime(currentHeight + cltvBlocks)
			vtxoScript := script.TapscriptsVtxoScript{
				Closures: []script.Closure{
					&script.CLTVMultisigClosure{
						Locktime: cltvLocktime,
						MultisigClosure: script.MultisigClosure{
							PubKeys: []*btcec.PublicKey{bobPubkey, aliceAddr.Signer},
						},
					},
				},
			}

			vtxoTapKey, vtxoTapTree, err := vtxoScript.TapTree()
			require.NoError(t, err)

			closure := vtxoScript.ForfeitClosures()[0]

			bobAddr := arklib.Address{
				HRP:        "tark",
				VtxoTapKey: vtxoTapKey,
				Signer:     aliceAddr.Signer,
			}

			scriptBytes, err := closure.Script()
			require.NoError(t, err)

			merkleProof, err := vtxoTapTree.GetTaprootMerkleProof(
				txscript.NewBaseTapLeaf(scriptBytes).TapHash(),
			)
			require.NoError(t, err)

			ctrlBlock, err := txscript.ParseControlBlock(merkleProof.ControlBlock)
			require.NoError(t, err)

			tapscript := &waddrmgr.Tapscript{
				ControlBlock:   ctrlBlock,
				RevealedScript: merkleProof.Script,
			}

			bobAddrStr, err := bobAddr.EncodeV0()
			require.NoError(t, err)

			wg.Add(1)
			go func() {
				defer wg.Done()
				vtxos, err := notifyIncomingFunds(ctx, alice, offchainAddr.Address)
				require.NoError(t, err)
				require.NotNil(t, vtxos)
			}()

			res, err := sendOffChainBounded(
				ctx, alice, []clientlib.Receiver{{To: bobAddrStr, Amount: sendAmount}},
			)
			require.NoError(t, err)
			require.NotNil(t, res)
			require.NotEmpty(t, res.Txid)

			wg.Wait()
			spendable := waitForAnySpendableVtxo(t, alice)

			var virtualTx string
			for _, vtxo := range spendable {
				if vtxo.Txid == res.Txid {
					resp, err := indexerClient.GetVirtualTxs(ctx, []string{res.Txid})
					require.NoError(t, err)
					require.NotNil(t, resp)
					require.NotEmpty(t, resp.Txs)

					virtualTx = resp.Txs[0]
					break
				}
			}
			require.NotEmpty(t, virtualTx)

			virtualPtx, err := psbt.NewFromRawBytes(strings.NewReader(virtualTx), true)
			require.NoError(t, err)
			require.NotNil(t, virtualPtx)

			var bobOutput *wire.TxOut
			var bobOutputIndex uint32
			for i, out := range virtualPtx.UnsignedTx.TxOut {
				if bytes.Equal(out.PkScript[2:], schnorr.SerializePubKey(bobAddr.VtxoTapKey)) {
					bobOutput = out
					bobOutputIndex = uint32(i)
					break
				}
			}
			require.NotNil(t, bobOutput)

			alicePkScript, err := script.P2TRScript(aliceAddr.VtxoTapKey)
			require.NoError(t, err)

			tapscripts := make([]string, 0, len(vtxoScript.Closures))
			for _, closure := range vtxoScript.Closures {
				script, err := closure.Script()
				require.NoError(t, err)

				tapscripts = append(tapscripts, hex.EncodeToString(script))
			}

			infos, err := aliceClient.GetInfo(ctx)
			require.NoError(t, err)

			checkpointTapscript, err := hex.DecodeString(infos.CheckpointTapscript)
			require.NoError(t, err)

			ptx, checkpointsPtx, err := offchain.BuildTxs(
				[]offchain.VtxoInput{
					{
						Outpoint: &wire.OutPoint{
							Hash:  virtualPtx.UnsignedTx.TxHash(),
							Index: bobOutputIndex,
						},
						Tapscript:          tapscript,
						Amount:             bobOutput.Value,
						RevealedTapscripts: tapscripts,
					},
				},
				[]*wire.TxOut{
					{
						Value:    bobOutput.Value,
						PkScript: alicePkScript,
					},
				},
				checkpointTapscript,
			)
			require.NoError(t, err)

			explorer, err := mempoolexplorer.NewExplorer(
				"http://localhost:3000", arklib.BitcoinRegTest,
				mempoolexplorer.WithTracker(false),
			)
			require.NoError(t, err)

			encodedArkTx, err := ptx.B64Encode()
			require.NoError(t, err)

			signedTx, err := bob.SignTransaction(ctx, encodedArkTx)
			require.NoError(t, err)

			checkpoints := make([]string, 0, len(checkpointsPtx))
			for _, ptx := range checkpointsPtx {
				encoded, err := ptx.B64Encode()
				require.NoError(t, err)
				checkpoints = append(checkpoints, encoded)
			}

			// Generate blocks to pass the timelock
			for i := 0; i < cltvBlocks+1; i++ {
				err = generateBlocks(1)
				require.NoError(t, err)
			}

			bobTxid, _, signedCheckpoints, err := aliceClient.SubmitTx(
				ctx, signedTx, checkpoints,
			)
			require.NoError(t, err)

			finalCheckpoints := make([]string, 0, len(signedCheckpoints))
			for _, checkpoint := range signedCheckpoints {
				finalCheckpoint, err := bob.SignTransaction(ctx, checkpoint)
				require.NoError(t, err)
				finalCheckpoints = append(finalCheckpoints, finalCheckpoint)
			}

			wg.Add(1)
			go func() {
				defer wg.Done()
				vtxos, err := notifyIncomingFunds(ctx, alice, offchainAddr.Address)
				require.NoError(t, err)
				require.NotNil(t, vtxos)
			}()

			err = aliceClient.FinalizeTx(ctx, bobTxid, finalCheckpoints)
			require.NoError(t, err)

			wg.Wait()
			aliceVtxos := waitForAnySpendableVtxo(t, alice)

			found := false

			for _, v := range aliceVtxos {
				if v.Txid == bobTxid && v.VOut == 0 {
					found = true
					break
				}
			}
			require.True(t, found)

			branch, err := unroll.NewRedeemBranch(ctx, explorer, indexerClient, initialTreeVtxo)
			require.NoError(t, err)

			for parentTx, err := branch.NextRedeemTx(); err == nil; parentTx, err = branch.NextRedeemTx() {
				bumpAndBroadcastTx(t, parentTx, explorer)
			}

			// The server broadcasts the checkpoint once the unroll is mined, then it is mined too.
			err = generateBlocks(51)
			require.NoError(t, err)

			// make sure the vtxo of bob is not redeemed
			// the checkpoint is not the bob's virtual tx
			bobScript, err := script.P2TRScript(bobAddr.VtxoTapKey)
			require.NoError(t, err)
			require.NotEmpty(t, bobScript)

			resp, err := indexerClient.GetVtxos(ctx,
				clientlib.WithScripts([]string{hex.EncodeToString(bobScript)}),
				clientlib.WithSpentOnly(),
			)
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.Len(t, resp.Vtxos, 1)

			// make sure the vtxo of alice is not spendable
			aliceVtxos, _, err = alice.ListVtxos(ctx)
			require.NoError(t, err)
			require.NotContains(t, aliceVtxos, vtxoToFraud)
		})
	})
}

func TestSweep(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	// This test ensures the server is capable of sweeping a batch output once
	// the timelock to claim the liquidity back expires
	t.Run("batch", func(t *testing.T) {
		ctx := t.Context()

		alice := setupClientWallet(t)
		aliceClient := alice.Client()

		_, offchainAddr, boardingAddr, err := alice.Receive(ctx)
		require.NoError(t, err)

		faucetOnchainAndWait(t, boardingAddr.Address, 0.00021)

		wg := &sync.WaitGroup{}
		wg.Add(1)
		var incominFunds []clientlib.Vtxo
		var incomingErr error
		go func() {
			incominFunds, incomingErr = notifyIncomingFunds(ctx, alice, offchainAddr.Address)
			wg.Done()
		}()

		// Settle the boarding utxo to create a new batch output expiring in 40 blocks
		_, err = settleBounded(ctx, alice)
		require.NoError(t, err)

		wg.Wait()
		require.NoError(t, incomingErr)
		require.Len(t, incominFunds, 1)
		vtxo := incominFunds[0]

		// open transaction stream before triggering sweep
		// we'll listen to it in background in order to catch the sweep event
		streamCtx, streamCancel := context.WithCancel(ctx)
		t.Cleanup(streamCancel)

		txStream, closeStream, err := aliceClient.GetTransactionsStream(streamCtx)
		require.NoError(t, err)
		t.Cleanup(closeStream)

		var sweepEvent *clientlib.TxNotification
		sweepCh := make(chan *clientlib.TxNotification, 1)
		go func() {
			for ev := range txStream {
				if ev.SweepTx == nil {
					continue
				}
				for _, swept := range ev.SweepTx.SweptVtxos {
					if swept.Txid == vtxo.Txid && swept.VOut == vtxo.VOut {
						sweepCh <- ev.SweepTx
						return
					}
				}
			}
		}()

		// Generate 50 blocks to expire the batch output
		err = generateBlocks(50)
		require.NoError(t, err)

		// wait for sweep event from the stream
		select {
		case sweepEvent = <-sweepCh:
		case <-time.After(sweepWait):
			t.Fatal("timed out waiting for sweep tx event on stream")
		}

		require.NotEmpty(t, sweepEvent.Txid)
		require.NotEmpty(t, sweepEvent.Tx)
		require.NotEmpty(t, sweepEvent.SweptVtxos)

		// the sweep event reaches the stream before the indexer has updated its
		// state, so wait for the vtxo table to catch up
		spendable := waitForSweptVtxos(t, alice)
		require.Len(t, spendable, 1)
		require.Equal(t, vtxo.Txid, spendable[0].Txid)
		require.False(t, spendable[0].Spent)

		wg.Add(1)
		go func() {
			_, incomingErr = notifyIncomingFunds(ctx, alice, offchainAddr.Address)
			wg.Done()
		}()

		// Test fund recovery
		res, err := settleBounded(ctx, alice, batchsession.WithRecoverableVtxos())
		require.NoError(t, err)
		require.NotNil(t, res)
		require.NotEmpty(t, res.CommitmentTxid)

		wg.Wait()
		require.NoError(t, incomingErr)
		time.Sleep(time.Second)

		spendable, spent, err := alice.ListVtxos(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, spendable)
		require.Len(t, spendable, 1)
		require.Len(t, spent, 1)
		require.Equal(t, res.CommitmentTxid, spent[0].SettledBy)
		require.Equal(t, vtxo.Txid, spent[0].Txid)
		require.True(t, spent[0].Swept)
		require.True(t, spent[0].Spent)
	})

	// This test ensures the server is capable of sweeping a checkpoint output once
	// the timelock to claim it back expires
	t.Run("checkpoint", func(t *testing.T) {
		ctx := t.Context()

		alice := setupClientWallet(t)

		_, offchainAddr, boardingAddr, err := alice.Receive(ctx)
		require.NoError(t, err)

		faucetOnchainAndWait(t, boardingAddr.Address, 0.00021)

		wg := &sync.WaitGroup{}
		wg.Add(1)
		var incomingFunds []clientlib.Vtxo
		var incomingErr error
		go func() {
			incomingFunds, incomingErr = notifyIncomingFunds(ctx, alice, offchainAddr.Address)
			wg.Done()
		}()

		// settle the boarding utxo
		_, err = settleBounded(ctx, alice)
		require.NoError(t, err)

		wg.Wait()
		require.NoError(t, incomingErr)
		require.NotEmpty(t, incomingFunds)
		waitForVtxosInIndexer(t, alice, incomingFunds...)

		boardedVtxo := incomingFunds[0]

		incomingFunds = nil
		incomingErr = nil
		wg.Add(1)
		go func() {
			incomingFunds, incomingErr = notifyIncomingFunds(ctx, alice, offchainAddr.Address)
			wg.Done()
		}()

		// self-send the VTXO to create a checkpoint output
		res1, err := sendOffChainBounded(
			ctx, alice,
			[]clientlib.Receiver{{To: offchainAddr.Address, Amount: boardedVtxo.Amount}},
		)
		require.NoError(t, err)
		require.NotNil(t, res1)
		require.NotEmpty(t, res1.Txid)

		wg.Wait()
		require.NoError(t, incomingErr)
		require.NotEmpty(t, incomingFunds)
		waitForVtxosInIndexer(t, alice, incomingFunds...)

		// self-send again to create a second checkpoint output
		res2, err := sendOffChainBounded(
			ctx, alice,
			[]clientlib.Receiver{{To: offchainAddr.Address, Amount: boardedVtxo.Amount}},
		)
		require.NoError(t, err)
		require.NotNil(t, res2)
		require.NotEmpty(t, res2.Txid)

		// open transaction stream before triggering the sweep so we can catch
		// the sweep event emitted when the checkpoint output is swept
		streamCtx, streamCancel := context.WithCancel(ctx)
		t.Cleanup(streamCancel)

		txStream, closeStream, err := alice.Client().GetTransactionsStream(streamCtx)
		require.NoError(t, err)
		t.Cleanup(closeStream)

		sweepCh := make(chan *clientlib.TxNotification, 1)
		go func() {
			for ev := range txStream {
				if ev.SweepTx == nil {
					continue
				}
				for _, swept := range ev.SweepTx.SweptVtxos {
					if swept.Txid == res1.Txid || swept.Txid == res2.Txid {
						sweepCh <- ev.SweepTx
						return
					}
				}
			}
		}()

		// unroll the spent VTXO to put checkpoint onchain
		explorer, err := mempoolexplorer.NewExplorer(
			"http://localhost:3000", arklib.BitcoinRegTest,
			mempoolexplorer.WithTracker(false))
		require.NoError(t, err)

		branch, err := unroll.NewRedeemBranch(ctx, explorer, alice.Indexer(), boardedVtxo)
		require.NoError(t, err)

		for parentTx, err := branch.NextRedeemTx(); err == nil; parentTx, err = branch.NextRedeemTx() {
			bumpAndBroadcastTx(t, parentTx, explorer)
		}

		// The server reacts to the unroll by broadcasting the checkpoint tx, which
		// spends the unrolled vtxo. Wait for it to show up in the mempool.
		waitForOutspend(t, explorer, boardedVtxo.Txid, boardedVtxo.VOut)

		// Confirm the checkpoint tx. The sweep is scheduled at its confirmation
		// height plus the checkpoint exit delay, so this block must land before the
		// expiry blocks are counted.
		err = generateBlocks(1)
		require.NoError(t, err)

		// generate 10 blocks to expire the checkpoint output
		err = generateBlocks(10)
		require.NoError(t, err)

		// wait for the sweep tx event on the stream
		var sweepEvent *clientlib.TxNotification
		select {
		case sweepEvent = <-sweepCh:
		case <-time.After(sweepWait):
			t.Fatal("timed out waiting for checkpoint sweep tx event on stream")
		}
		require.NotEmpty(t, sweepEvent.Txid)
		require.NotEmpty(t, sweepEvent.Tx)
		require.NotEmpty(t, sweepEvent.SweptVtxos)

		// verify that the checkpoint output has been put onchain
		// and that the VTXO has been swept
		spendable, spent, err := alice.ListVtxos(ctx)
		require.NoError(t, err)
		require.Len(t, spent, 2)
		require.Len(t, spendable, 1)

		// find first offchain tx vtxo, must be in spent
		var firstOffchainTxVtxo *clientlib.Vtxo
		var unrolledVtxo *clientlib.Vtxo
		for _, v := range spent {
			switch v.Txid {
			case res1.Txid:
				firstOffchainTxVtxo = &v
			case boardedVtxo.Txid:
				unrolledVtxo = &v
			}
		}
		// should be unrolled, swept and spent
		require.NotNil(t, unrolledVtxo)
		require.True(t, unrolledVtxo.Unrolled)
		require.True(t, unrolledVtxo.Swept)
		require.True(t, unrolledVtxo.Spent)

		// should be spent, swept and not unrolled
		require.NotNil(t, firstOffchainTxVtxo)
		require.True(t, firstOffchainTxVtxo.Swept)
		require.True(t, firstOffchainTxVtxo.Spent)
		require.False(t, firstOffchainTxVtxo.Unrolled)

		// find second offchain tx vtxo, must be in spendable
		secondOffchainTxVtxo := spendable[0]
		require.Equal(t, res2.Txid, secondOffchainTxVtxo.Txid)

		// should be swept but not unrolled nor spent
		require.True(t, secondOffchainTxVtxo.Swept)
		require.False(t, secondOffchainTxVtxo.Unrolled)
		require.False(t, secondOffchainTxVtxo.Spent)
	})

	// In this test alice sends to bob some funds that are locked by a script with a CLTV expiring
	// after the expiration of the funds. The test ensures bob can recover the funds only after the
	// locktime expired even if the funds are swept, ensuring CLTVs are always honored.
	t.Run("CLTV-locked funds can be recovered after locktime", func(t *testing.T) {
		ctx := t.Context()

		alice := setupClientWallet(t)

		bob := setupClientWallet(t)
		keyRef, err := bob.Identity().GetKey(ctx, "")
		require.NoError(t, err)
		bobPubkey := keyRef.PubKey

		_, offchainAddr, _, err := alice.Receive(ctx)
		require.NoError(t, err)
		aliceAddr, err := arklib.DecodeAddressV0(offchainAddr.Address)
		require.NoError(t, err)

		// Send funds to Alice
		faucetOffchain(t, alice, 0.00021)

		currentHeight, err := getBlockHeight()
		require.NoError(t, err)

		// Bob's only path is a collaborative path locked well after the batch expiry
		// (40 blocks on regtest).
		const cltvBlocks = 70
		const sendAmount = 10000

		vtxoScript := script.TapscriptsVtxoScript{
			Closures: []script.Closure{
				&script.CLTVMultisigClosure{
					Locktime: arklib.AbsoluteLocktime(currentHeight + cltvBlocks),
					MultisigClosure: script.MultisigClosure{
						PubKeys: []*btcec.PublicKey{bobPubkey, aliceAddr.Signer},
					},
				},
			},
		}
		vtxoTapKey, vtxoTapTree, err := vtxoScript.TapTree()
		require.NoError(t, err)

		cltvScript, err := vtxoScript.Closures[0].Script()
		require.NoError(t, err)
		merkleProof, err := vtxoTapTree.GetTaprootMerkleProof(
			txscript.NewBaseTapLeaf(cltvScript).TapHash(),
		)
		require.NoError(t, err)

		bobAddr := arklib.Address{HRP: "tark", VtxoTapKey: vtxoTapKey, Signer: aliceAddr.Signer}
		bobAddrStr, err := bobAddr.EncodeV0()
		require.NoError(t, err)
		bobPkScript, err := script.P2TRScript(vtxoTapKey)
		require.NoError(t, err)
		alicePkScript, err := script.P2TRScript(aliceAddr.VtxoTapKey)
		require.NoError(t, err)

		// Send funds to Bob.
		wg := &sync.WaitGroup{}
		wg.Add(1)
		var incomingFunds []clientlib.Vtxo
		var incomingErr error
		go func() {
			incomingFunds, incomingErr = notifyIncomingFunds(ctx, alice, bobAddrStr)
			wg.Done()
		}()
		_, err = sendOffChainBounded(
			ctx, alice, []clientlib.Receiver{{To: bobAddrStr, Amount: sendAmount}},
		)
		require.NoError(t, err)
		wg.Wait()
		require.NoError(t, incomingErr)
		require.Len(t, incomingFunds, 1)
		bobVtxo := incomingFunds[0]

		// Make the batch expire and wait for the server to sweep it.
		require.NoError(t, generateBlocks(50))
		waitUntil(t, sweepWait, "bob's vtxo to be swept", func(ctx context.Context) error {
			res, err := alice.Indexer().GetVtxos(
				ctx,
				clientlib.WithScripts([]string{hex.EncodeToString(bobPkScript)}),
				clientlib.WithRecoverableOnly(),
			)
			if err != nil {
				return err
			}
			if res == nil || len(res.Vtxos) == 0 {
				return fmt.Errorf("no recoverable vtxos returned")
			}
			if !res.Vtxos[0].Swept {
				return fmt.Errorf("vtxo not swept yet")
			}
			return nil
		})

		// Bob tries to recover the swept vtxo through the still-locked CLTV closure.
		cosignerKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)
		vtxoHash, err := chainhash.NewHashFromStr(bobVtxo.Txid)
		require.NoError(t, err)

		// signIntentProof returns bob's signed proof of the given message, spending his
		// vtxo through the CLTV closure to alice.
		signIntentProof := func(message string) string {
			t.Helper()
			intentProof, err := intent.New(
				message,
				[]intent.Input{{
					OutPoint:    &wire.OutPoint{Hash: *vtxoHash, Index: bobVtxo.VOut},
					Sequence:    wire.MaxTxInSequenceNum,
					WitnessUtxo: &wire.TxOut{Value: int64(bobVtxo.Amount), PkScript: bobPkScript},
				}},
				[]*wire.TxOut{{Value: int64(bobVtxo.Amount), PkScript: alicePkScript}},
			)
			require.NoError(t, err)

			tapLeafScript := &psbt.TaprootTapLeafScript{
				ControlBlock: merkleProof.ControlBlock,
				Script:       merkleProof.Script,
				LeafVersion:  txscript.BaseLeafVersion,
			}
			intentProof.Inputs[0].TaprootLeafScript = []*psbt.TaprootTapLeafScript{tapLeafScript}
			intentProof.Inputs[1].TaprootLeafScript = []*psbt.TaprootTapLeafScript{tapLeafScript}

			unsignedIntentProof, err := intentProof.B64Encode()
			require.NoError(t, err)
			signedIntentProof, err := bob.SignTransaction(ctx, unsignedIntentProof)
			require.NoError(t, err)
			return signedIntentProof
		}

		intentMessage := intent.RegisterMessage{
			BaseMessage: intent.BaseMessage{Type: intent.IntentMessageTypeRegister},
			CosignersPublicKeys: []string{
				hex.EncodeToString(cosignerKey.PubKey().SerializeCompressed()),
			},
		}
		encodedIntentMessage, err := intentMessage.Encode()
		require.NoError(t, err)
		encodedIntentProof := signIntentProof(encodedIntentMessage)

		// Ensure request is rejected
		_, err = bob.Client().RegisterIntent(ctx, encodedIntentProof, encodedIntentMessage)
		require.ErrorContains(t, err, "CLTV locked")

		// Mine blocks to make the CLTV expire.
		require.NoError(t, generateBlocks(30))

		// Retry registering the intent, now it should succeed.
		intentId, err := bob.Client().RegisterIntent(ctx, encodedIntentProof, encodedIntentMessage)
		require.NoError(t, err)
		require.NotEmpty(t, intentId)

		// Delete the intent to clean up.
		deleteIntentMessage := intent.DeleteMessage{
			BaseMessage: intent.BaseMessage{Type: intent.IntentMessageTypeDelete},
		}
		encodedDeleteIntentMessage, err := deleteIntentMessage.Encode()
		require.NoError(t, err)
		require.NotEmpty(t, encodedDeleteIntentMessage)
		encodedDeleteIntentProof := signIntentProof(encodedDeleteIntentMessage)

		err = bob.Client().DeleteIntent(ctx, encodedDeleteIntentProof, encodedDeleteIntentMessage)
		require.NoError(t, err)
	})

	t.Run("with arkd restart", func(t *testing.T) {
		ctx := t.Context()

		alice := setupClientWallet(t)

		_, offchainAddr, boardingAddr, err := alice.Receive(ctx)
		require.NoError(t, err)

		faucetOnchainAndWait(t, boardingAddr.Address, 0.00021)

		wg := &sync.WaitGroup{}
		wg.Add(1)
		var incominFunds []clientlib.Vtxo
		var incomingErr error
		go func() {
			incominFunds, incomingErr = notifyIncomingFunds(ctx, alice, offchainAddr.Address)
			wg.Done()
		}()

		// Settle the boarding utxo to create a new batch output expiring in 40 blocks
		_, err = settleBounded(ctx, alice)
		require.NoError(t, err)

		wg.Wait()
		require.NoError(t, incomingErr)
		require.Len(t, incominFunds, 1)
		vtxo := incominFunds[0]

		// generate a block to confirm the commitment tx
		err = generateBlocks(1)
		require.NoError(t, err)

		waitForVtxosInIndexer(t, alice, incominFunds...)

		// lock/unlock the wallet to restart the sweeper
		err = restartArkd()
		require.NoError(t, err)

		// Generate 50 blocks to expire the batch output
		err = generateBlocks(50)
		require.NoError(t, err)

		// Wait for the server to process the sweep. The sweeper reschedules
		// itself on restart, so the delay here is longer and less predictable
		// than in the other sweep cases.
		spendable := waitForSweptVtxos(t, alice)
		require.Len(t, spendable, 1)
		require.Equal(t, vtxo.Txid, spendable[0].Txid)
		require.False(t, spendable[0].Spent)

		wg.Go(func() {
			_, incomingErr = notifyIncomingFunds(ctx, alice, offchainAddr.Address)
		})

		// Test fund recovery
		res, err := settleBounded(ctx, alice, batchsession.WithRecoverableVtxos())
		require.NoError(t, err)
		require.NotNil(t, res)
		require.NotEmpty(t, res.CommitmentTxid)

		wg.Wait()
		require.NoError(t, incomingErr)
		time.Sleep(time.Second)

		spendable, spent, err := alice.ListVtxos(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, spendable)
		require.Len(t, spendable, 1)
		require.Len(t, spent, 1)
		require.Equal(t, res.CommitmentTxid, spent[0].SettledBy)
		require.Equal(t, vtxo.Txid, spent[0].Txid)
		require.True(t, spent[0].Swept)
		require.True(t, spent[0].Spent)
	})

	// In this test, Alice, Bob, Charlie and Mike join the same batch whose vtxo tree is:
	//    root
	//    ├── .
	//    │   ├── Alice
	//    │   └── Bob
	//    └── .
	//        ├── Charlie
	//        └── Mike
	// Then, Alice immediately starts the unroll of her branch up to the parent of her and Bob's
	// leaves with 10 blocks between the first and the second tree txs.
	// Each confirmation resets the expiry of the underlying subtrees, so the batch ends up split
	// into 2 subtrees expiring at different times.
	// With a tree expiry of 40 blocks and the commitment tx confirmed at t:
	//   - the root tree tx confirms at t+1: Charlie's and Mike's branch expires at t+41;
	//   - Alice's tree tx confirms at t+12: Alice's and Bob's leaves expire at t+52.
	// The sweeper must sweep each subtree only once it expires: first Charlie's and Mike's branch,
	// while Alice's and Bob's vtxos are not swept, then the rest, including Alice's vtxo, since
	// she never completed her unroll.
	t.Run("subtrees of a partially unrolled batch", func(t *testing.T) {
		ctx := t.Context()

		alice := setupClientWallet(t)
		bob := setupClientWallet(t)
		charlie := setupClientWallet(t)
		mike := setupClientWallet(t)

		aliceNote := generateNote(t, 21000)
		bobNote := generateNote(t, 21000)
		charlieNote := generateNote(t, 21000)
		mikeNote := generateNote(t, 21000)

		wg := &sync.WaitGroup{}
		var aliceErr, bobErr, charlieErr, daveErr error
		var aliceRes, bobRes, charlieRes, daveRes *batchsession.BatchTxRes
		wg.Go(func() {
			aliceRes, aliceErr = redeemNotesBounded(ctx, alice, []string{aliceNote})
		})
		wg.Go(func() {
			bobRes, bobErr = redeemNotesBounded(ctx, bob, []string{bobNote})
		})
		wg.Go(func() {
			charlieRes, charlieErr = redeemNotesBounded(ctx, charlie, []string{charlieNote})
		})
		wg.Go(func() {
			daveRes, daveErr = redeemNotesBounded(ctx, mike, []string{mikeNote})
		})
		wg.Wait()
		require.NoError(t, aliceErr)
		require.NoError(t, bobErr)
		require.NoError(t, charlieErr)
		require.NoError(t, daveErr)
		require.NotNil(t, aliceRes)
		require.NotNil(t, bobRes)
		require.NotNil(t, charlieRes)
		require.NotNil(t, daveRes)
		require.NotEmpty(t, aliceRes.CommitmentTxid)
		require.Equal(t, aliceRes.CommitmentTxid, bobRes.CommitmentTxid)
		require.Equal(t, aliceRes.CommitmentTxid, charlieRes.CommitmentTxid)
		require.Equal(t, aliceRes.CommitmentTxid, daveRes.CommitmentTxid)

		onchainAddr, _, _, err := alice.Receive(ctx)
		require.NoError(t, err)

		// Faucet onchain addr to cover network fees for the unroll.
		faucetOnchainAndWait(t, onchainAddr, 0.01)

		balance, err := alice.Balance(ctx)
		require.NoError(t, err)
		require.NotNil(t, balance)
		require.NotZero(t, balance.OffchainBalance.Total)
		require.Empty(t, balance.OnchainBalance.LockedAmount)

		// confirm the commitment tx (time t)
		// sweeper schedules a sweep task at t+40 blocks
		err = generateBlocks(1)
		require.NoError(t, err)

		res, err := alice.Unroll(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, res)

		time.Sleep(2 * time.Second)

		// t + 1 to confirm the first unroll tx
		// split the root batch in two, "reset" the CSV
		// sweeper schedules 2 sweep tasks at t+40+1 and t+40+1
		err = generateBlocks(1)
		require.NoError(t, err)

		// give time for the server to process the unroll
		time.Sleep(5 * time.Second)

		// wait 10 blocks to unroll again
		// at this point, batches expires in 31 blocks
		err = generateBlocks(10)
		require.NoError(t, err)

		res, err = alice.Unroll(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, res)

		time.Sleep(2 * time.Second)

		// split one of the batches in two, "reset" the CSV
		// 1 expires in 20 blocks, the other in 40 blocks
		err = generateBlocks(1)
		require.NoError(t, err)

		// give time for the server to process the unroll
		time.Sleep(2 * time.Second)

		// Generate 30 blocks to expire the first batch outputs
		err = generateBlocks(30)
		require.NoError(t, err)

		// Wait for the server to sweep the two batch outputs that just expired.
		// Alice's batch was extended by the unrolls, so hers must survive.
		countSwept := func(clients ...wallet.Wallet) int {
			swept := 0
			for _, client := range clients {
				vtxos, _, err := client.ListVtxos(ctx)
				if err != nil || len(vtxos) != 1 {
					continue
				}
				if vtxos[0].Swept {
					swept++
				}
			}
			return swept
		}

		waitUntil(t, sweepWait, "two of the three batch outputs to be swept", func(ctx context.Context) error {
			if swept := countSwept(bob, charlie, mike); swept < 2 {
				return fmt.Errorf("%d of 3 batch outputs swept", swept)
			}
			return nil
		})

		// alice vtxos should not be swept yet
		aliceVtxos, _, err := alice.ListVtxos(ctx)
		require.NoError(t, err)
		require.Len(t, aliceVtxos, 1)
		require.False(t, aliceVtxos[0].Swept)

		// half of the vtxos must be swept. Counted strictly here rather than
		// with countSwept: the poll above tolerates a client that is not yet
		// readable, the assertion must not.
		nbOfVtxosSwept := 0
		for _, client := range []wallet.Wallet{bob, charlie, mike} {
			vtxos, _, err := client.ListVtxos(ctx)
			require.NoError(t, err)
			require.Len(t, vtxos, 1)
			if vtxos[0].Swept {
				nbOfVtxosSwept++
			}
		}
		require.Equal(t, 2, nbOfVtxosSwept)

		// generate other blocks to expire the remaining batch outputs
		err = generateBlocks(25)
		require.NoError(t, err)

		// verify that all vtxos have been swept, once the server has processed
		// the sweep and the indexer has synced the vtxo table
		for _, client := range []wallet.Wallet{alice, bob, charlie, mike} {
			vtxos := waitForSweptVtxos(t, client)
			require.Len(t, vtxos, 1)
		}
	})

	// In this test, Alice and Bob join the same batch and then Alice starts the unroll when the
	// batch expires. In this situation, the sweeper must sweep only Bob's branch and, at the end
	// of the process, Alice's vtxo must be reported as unrolled, while Bob's must be reported as
	// swept.
	t.Run("batch expiring while an unroll is in mempool", func(t *testing.T) {
		ctx := t.Context()

		alice := setupClientWallet(t)
		bob := setupClientWallet(t)

		_, aliceOffchainAddr, aliceBoardingAddr, err := alice.Receive(ctx)
		require.NoError(t, err)
		_, bobOffchainAddr, bobBoardingAddr, err := bob.Receive(ctx)
		require.NoError(t, err)

		faucetOnchainAndWait(t, aliceBoardingAddr.Address, 0.00021)
		faucetOnchainAndWait(t, bobBoardingAddr.Address, 0.00021)

		// Alice and Bob join the same batch.
		wg := &sync.WaitGroup{}
		wg.Add(4)
		var aliceVtxos, bobVtxos []clientlib.Vtxo
		var aliceIncomingErr, bobIncomingErr, aliceSettleErr, bobSettleErr error
		go func() {
			defer wg.Done()
			aliceVtxos, aliceIncomingErr = notifyIncomingFunds(
				ctx, alice, aliceOffchainAddr.Address,
			)
		}()
		go func() {
			defer wg.Done()
			bobVtxos, bobIncomingErr = notifyIncomingFunds(ctx, bob, bobOffchainAddr.Address)
		}()
		go func() {
			defer wg.Done()
			_, aliceSettleErr = settleBounded(ctx, alice)
		}()
		go func() {
			defer wg.Done()
			_, bobSettleErr = settleBounded(ctx, bob)
		}()
		wg.Wait()
		require.NoError(t, aliceIncomingErr)
		require.NoError(t, bobIncomingErr)
		require.NoError(t, aliceSettleErr)
		require.NoError(t, bobSettleErr)
		require.Len(t, aliceVtxos, 1)
		require.Len(t, bobVtxos, 1)
		aliceVtxo, bobVtxo := aliceVtxos[0], bobVtxos[0]
		commitmentTxid := aliceVtxo.CommitmentTxids[0]

		// Confirm the commitment tx: the batch expires a fixed number of blocks after it.
		require.NoError(t, generateBlocks(1))
		waitForTxConfirmed(t, commitmentTxid)

		// To mock the unroll at batch expiry, Alice unrolls immediately and the tx is left in
		// mempool by  mining empty blocks 'till the expiration is reached.

		// Alice broadcasts the root of the vtxo tree tx.
		branch, err := unroll.NewRedeemBranch(ctx, testExplorer, alice.Indexer(), aliceVtxo)
		require.NoError(t, err)
		rootTx, err := branch.NextRedeemTx()
		require.NoError(t, err)
		var root wire.MsgTx
		require.NoError(t, root.Deserialize(hex.NewDecoder(strings.NewReader(rootTx))))
		_, err = testExplorer.Broadcast(rootTx, bumpAnchorTx(t, &root, testExplorer))
		require.NoError(t, err)
		// Whatever the outcome, don't leave the root tree tx and its child in the mempool.
		t.Cleanup(func() {
			require.NoError(t, generateBlocks(1))
		})

		// Mine empty blocks and make the batch expire while the root tree tx stays in mempool.
		require.NoError(t, generateEmptyBlocks(45))
		outpoints := []clientlib.Outpoint{aliceVtxo.Outpoint, bobVtxo.Outpoint}
		// Give time to the sweeper to catch up and ensure no vtxos are marked as swept while no
		// txs are confirmed.
		require.Never(
			t, func() bool {
				resp, err := alice.Indexer().GetVtxos(ctx, clientlib.WithOutpoints(outpoints))
				if err != nil || resp == nil {
					return false
				}
				for _, vtxo := range resp.Vtxos {
					if vtxo.Swept {
						return true
					}
				}
				return false
			}, 30*time.Second, time.Second,
			"vtxos marked as swept while the batch output is spent by the unroll in the mempool",
		)

		// Confirm the root tree tx, then Alice completes her unroll with her leaf tx.
		require.NoError(t, generateBlocks(1))
		waitForTxConfirmed(t, root.TxHash().String())

		// Alice completes the unroll by broadcasting her leaf tx.
		aliceLeafTx, err := branch.NextRedeemTx()
		require.NoError(t, err)
		bumpAndBroadcastTx(t, aliceLeafTx, testExplorer)

		// Wait until Alice's vtxo is marked as unrolled.
		waitUntil(
			t, indexerWait, "alice's vtxo to be reported unrolled",
			func(ctx context.Context) error {
				resp, err := alice.Indexer().GetVtxos(
					ctx, clientlib.WithOutpoints([]clientlib.Outpoint{aliceVtxo.Outpoint}),
				)
				if err != nil {
					return err
				}
				if len(resp.Vtxos) != 1 || !resp.Vtxos[0].Unrolled {
					return fmt.Errorf("vtxo %s not reported unrolled yet", aliceVtxo.Outpoint)
				}
				return nil
			},
		)

		// Mine other blocks to make Bob's branch sweepable.
		require.NoError(t, generateBlocks(45))
		// Wait until Bob's vtxo is marked as swept, means the sweep tx is in mempool.
		waitUntil(t, serverWait, "bob's vtxo to be swept", func(ctx context.Context) error {
			resp, err := bob.Indexer().GetVtxos(
				ctx, clientlib.WithOutpoints([]clientlib.Outpoint{bobVtxo.Outpoint}),
			)
			if err != nil {
				return err
			}
			if len(resp.Vtxos) != 1 || !resp.Vtxos[0].Swept {
				return fmt.Errorf("vtxo %s not swept yet", bobVtxo.Outpoint)
			}
			return nil
		})
		// Mine a block to confirm the sweep tx.
		require.NoError(t, generateBlocks(1))

		// Ensure Alice's unrolled vtxo is not marked as swept.
		resp, err := alice.Indexer().GetVtxos(
			ctx, clientlib.WithOutpoints([]clientlib.Outpoint{aliceVtxo.Outpoint}),
		)
		require.NoError(t, err)
		require.Len(t, resp.Vtxos, 1)
		require.True(t, resp.Vtxos[0].Unrolled)
		require.False(t, resp.Vtxos[0].Swept, "alice's unrolled vtxo must not be swept")
	})

	// This test creates an "uneconomical batch", ie. one with an amount too small that makes
	// arkd not capable of sweeping it automatically. For such batches, it's required to call the
	// admin api so that they are swept along with other sweepable funds (connectors used for
	// batches that have been already swept)
	t.Run("force by admin", func(t *testing.T) {
		ctx := t.Context()

		// Bob here is just "helping" so that once Alice's batch expires and fails to be swept
		// automatically, there' another batch that expired as well with connectors that can be
		// included in the manual sweep.
		bob := setupClientWallet(t)
		faucetOffchain(t, bob, 0.00021)
		_, err := settleBounded(ctx, bob)
		require.NoError(t, err)

		alice := setupClientWallet(t)

		_, offchainAddr, boardingAddr, err := alice.Receive(ctx)
		require.NoError(t, err)

		// Faucet with a small amount that will result in a dust vtxo after fees
		faucetOnchainAndWait(t, boardingAddr.Address, 0.00000330)

		wg := &sync.WaitGroup{}
		wg.Add(1)
		var incomingFunds []clientlib.Vtxo
		var incomingErr error
		go func() {
			incomingFunds, incomingErr = notifyIncomingFunds(ctx, alice, offchainAddr.Address)
			wg.Done()
		}()

		// Settle the boarding utxo to create a new batch output expiring in 40 blocks
		res, err := settleBounded(ctx, alice)
		require.NoError(t, err)
		require.NotNil(t, res)

		wg.Wait()
		require.NoError(t, incomingErr)
		require.Len(t, incomingFunds, 1)
		vtxo := incomingFunds[0]

		// Generate 50 blocks to expire the batch output (both alice's dust batch and
		// the helper round's batch above).
		err = generateBlocks(50)
		require.NoError(t, err)

		// Wait until the helper (non-dust) batch is swept automatically. This
		// marks that round swept while leaving its connector unspent, so the admin
		// sweep below has a connector to spend for the fee.
		waitForSweptVtxos(t, bob)

		// Give the server time to attempt the sweep and fail on the dust amount.
		// This wait stays fixed: the assertion below is that nothing happened,
		// and there is no observable signal to poll for the absence of a sweep.
		time.Sleep(10 * time.Second)

		// Verify the vtxo is not swept yet (automatic sweep failed)
		spendable, _, err := alice.ListVtxos(ctx)
		require.NoError(t, err)
		require.Len(t, spendable, 1)
		require.Equal(t, vtxo.Txid, spendable[0].Txid)
		require.False(t, spendable[0].Swept, "vtxo should not be swept automatically")

		// Use admin Sweep RPC to manually sweep the batch
		adminHttpClient := &http.Client{
			Timeout: 15 * time.Second,
		}

		reqBody := bytes.NewReader([]byte(fmt.Sprintf(
			`{"connectors": true, "commitment_txids": ["%s"]}`, res.CommitmentTxid,
		)))
		req, err := http.NewRequest("POST", "http://localhost:7071/v1/admin/sweep", reqBody)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Basic YWRtaW46YWRtaW4=")
		req.Header.Set("Content-Type", "application/json")

		resp, err := adminHttpClient.Do(req)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)

		var sweepResp struct {
			Txid string `json:"txid"`
			Hex  string `json:"hex"`
		}
		err = json.NewDecoder(resp.Body).Decode(&sweepResp)
		require.NoError(t, err)
		require.NotEmpty(t, sweepResp.Txid)
		require.NotEmpty(t, sweepResp.Hex)

		// Verify the vtxo is marked as swept once the sweep event is processed
		spendable = waitForSweptVtxos(t, alice)
		require.Len(t, spendable, 1)
		require.Equal(t, vtxo.Txid, spendable[0].Txid)
	})
}

// TestRegisterIntentAndSubmitOffchainTxSameVtxo fires a RegisterIntent and a
// SubmitTx spending the same vtxo at the same time. The server must reject
// exactly one of them: accepting both spends the vtxo twice
func TestRegisterIntentAndSubmitOffchainTxSameVtxo(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	ctx := t.Context()
	alice := setupClientWallet(t)
	aliceClient := alice.Client()

	faucetOffchain(t, alice, 0.00021)

	_, offchainAddr, _, err := alice.Receive(ctx)
	require.NoError(t, err)

	vtxos, _, err := alice.ListVtxos(ctx)
	require.NoError(t, err)
	require.Len(t, vtxos, 1)

	serverParams, err := alice.GetConfigData(ctx)
	require.NoError(t, err)

	cosignerKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	signerSession := tree.NewTreeSignerSession(cosignerKey)

	intentOutputs := []clientlib.Receiver{{To: offchainAddr.Address, Amount: 20000}}

	// Build and sign both requests up front so the only concurrency below is the two RPCs themselves
	proof, message, _, err := batchsession.BuildAndSignRegisterIntent(ctx, batchsession.IntentArgs{
		BaseArgs: batchsession.BaseArgs{
			Vtxos:   vtxos,
			Outputs: intentOutputs,
			SignTx:  alice.SignTransaction,
		},
		Cosigners: []string{signerSession.GetPublicKey()},
	})
	require.NoError(t, err)

	send, err := offchaintx.BuildAndSignTx(ctx, offchaintx.BuildAndSignTxArgs{
		BaseArgs: offchaintx.BaseArgs{
			ServerParams: *serverParams,
			SignTx:       alice.SignTransaction,
			Vtxos:        vtxos,
			ChangeAddr:   offchainAddr.Address,
		},
		Receivers: []clientlib.Receiver{{To: offchainAddr.Address, Amount: 1000}},
	})
	require.NoError(t, err)

	// Park both goroutines on goStart so the RPCs overlap as tightly as the scheduler allows
	goStart := make(chan struct{})
	registerReady, submitReady := make(chan struct{}), make(chan struct{})

	var intentId, submitTxid string
	var registerErr, submitErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		close(registerReady)
		<-goStart
		intentId, registerErr = runBounded(ctx, offchainWait, "register intent racing an offchain submit",
			func(callCtx context.Context) (string, error) {
				return aliceClient.RegisterIntent(callCtx, proof, message)
			})
	}()
	go func() {
		defer wg.Done()
		close(submitReady)
		<-goStart
		_, submitErr = runBounded(ctx, offchainWait, "offchain submit racing an intent register",
			func(callCtx context.Context) (struct{}, error) {
				var err error
				submitTxid, _, _, err = aliceClient.SubmitTx(
					callCtx, send.SignedArkTx, send.CheckpointTxs,
				)
				return struct{}{}, err
			})
	}()
	<-registerReady
	<-submitReady
	close(goStart)
	wg.Wait()

	switch {
	case registerErr == nil && submitErr == nil:
		t.Fatalf(
			"same vtxo spent in intent %s and offchain tx %s", intentId, submitTxid,
		)
	case registerErr != nil && submitErr != nil:
		t.Fatalf("both calls failed: register: %v, submit: %v", registerErr, submitErr)
	}
}

// TestResubmitOffchainTxAfterFailedFinalize holds tx X's accepted projection
// open, fails finalization with INVALID_SIGNATURE, and submits tx Y spending
// the same vtxo. Y must be rejected by X's retained live reservation; accepting
// it leaves two fully-signed ark txs competing for the same checkpoint output.
func TestResubmitOffchainTxAfterFailedFinalize(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	ctx := t.Context()
	alice := setupClientWallet(t)
	aliceClient := alice.Client()

	vtxo := faucetOffchain(t, alice, 0.00021)

	vtxos, _, err := alice.ListVtxos(ctx)
	require.NoError(t, err)
	require.Len(t, vtxos, 1)

	_, offchainAddr, _, err := alice.Receive(ctx)
	require.NoError(t, err)

	serverParams, err := alice.GetConfigData(ctx)
	require.NoError(t, err)

	// X and Y spend the same vtxo through the same deterministic checkpoint;
	// the different send amounts keep their ark txids distinct.
	build := func(amount uint64) *offchaintx.BuildAndSignTxRes {
		send, err := offchaintx.BuildAndSignTx(ctx, offchaintx.BuildAndSignTxArgs{
			BaseArgs: offchaintx.BaseArgs{
				ServerParams: *serverParams,
				SignTx:       alice.SignTransaction,
				Vtxos:        vtxos,
				ChangeAddr:   offchainAddr.Address,
			},
			Receivers: []clientlib.Receiver{{To: offchainAddr.Address, Amount: amount}},
		})
		require.NoError(t, err)
		return send
	}
	txX := build(1000)
	txY := build(2000)
	submit := func(name string, tx *offchaintx.BuildAndSignTxRes) ([]string, error) {
		return runBounded(ctx, offchainWait, "submit offchain tx "+name,
			func(callCtx context.Context) ([]string, error) {
				_, _, checkpoints, err := aliceClient.SubmitTx(
					callCtx, tx.SignedArkTx, tx.CheckpointTxs,
				)
				return checkpoints, err
			})
	}

	// Lock the vtxo's DB row so the async projection of tx X's acceptance
	// blocks when marking it spent, holding the race window open. Without
	// this the projection wins every time (measured 0/20 resubmissions
	// accepted) and the test never exercises the race.
	db, err := sql.Open(
		"postgres", "postgresql://postgres@127.0.0.1:5432/projection?sslmode=disable",
	)
	require.NoError(t, err)
	//nolint
	defer db.Close()
	pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	require.NoError(t, db.PingContext(pingCtx))
	lockTx, err := db.Begin()
	require.NoError(t, err)
	//nolint
	defer lockTx.Rollback()
	var locked string
	err = lockTx.QueryRow(
		`SELECT txid FROM vtxo WHERE txid = $1 AND vout = $2 FOR UPDATE`,
		vtxo.Txid, vtxo.VOut,
	).Scan(&locked)
	require.NoError(t, err)

	signedCheckpointsX, err := submit("X", txX)
	require.NoError(t, err)

	// Server-only checkpoints make finalization fail deterministically while
	// X's accepted projection remains blocked.
	_, err = runBounded(ctx, offchainWait, "finalize tx X with a missing signature",
		func(callCtx context.Context) (struct{}, error) {
			return struct{}{}, aliceClient.FinalizeTx(callCtx, txX.Txid, signedCheckpointsX)
		})
	require.Error(t, err)

	_, err = submit("Y", txY)
	require.NoError(t, lockTx.Rollback())
	require.ErrorContains(t, err, "already spent")
}

// TestIntent tests intent registration and deletion functionality
func TestIntent(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	t.Run("register and delete", func(t *testing.T) {
		ctx := t.Context()
		alice := setupClientWallet(t)

		// faucet offchain address
		faucetOffchain(t, alice, 0.00021)

		_, offchainAddr, _, err := alice.Receive(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, offchainAddr)

		aliceVtxos, _, err := alice.ListVtxos(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, aliceVtxos)

		cosignerKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)

		cosigners := []string{hex.EncodeToString(cosignerKey.PubKey().SerializeCompressed())}
		outs := []clientlib.Receiver{{To: offchainAddr.Address, Amount: 20000}}
		_, err = alice.RegisterIntent(ctx, aliceVtxos, []clientlib.Utxo{}, nil, outs, cosigners)
		require.NoError(t, err)

		// should fail because previous intent spend same vtxos
		_, err = alice.RegisterIntent(ctx, aliceVtxos, []clientlib.Utxo{}, nil, outs, cosigners)
		require.Error(t, err)

		// should delete the intent
		err = alice.DeleteIntent(ctx, aliceVtxos, []clientlib.Utxo{}, nil)
		require.NoError(t, err)

		// should fail because no intent is associated with the vtxos
		err = alice.DeleteIntent(ctx, aliceVtxos, []clientlib.Utxo{}, nil)
		require.Error(t, err)
	})

	t.Run("register and delete boarding only", func(t *testing.T) {
		ctx := t.Context()
		alice := setupClientWallet(t)
		_, offchainAddr, boardingAddr, err := alice.Receive(ctx)
		require.NoError(t, err)

		faucetOnchainAndWait(t, boardingAddr.Address, 0.00021)
		faucetOnchainAndWait(t, boardingAddr.Address, 0.00021)
		raw := waitForOnchainUtxos(t, boardingAddr.Address, 2, false)
		a := clientlib.Utxo{Outpoint: clientlib.Outpoint{Txid: raw[0].Txid, VOut: raw[0].Vout}, Amount: raw[0].Amount}
		b := clientlib.Utxo{Outpoint: clientlib.Outpoint{Txid: raw[1].Txid, VOut: raw[1].Vout}, Amount: raw[1].Amount}

		cosignerKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)
		cosigners := []string{hex.EncodeToString(cosignerKey.PubKey().SerializeCompressed())}
		outs := []clientlib.Receiver{{To: offchainAddr.Address, Amount: a.Amount}}

		_, err = alice.RegisterIntent(ctx, nil, []clientlib.Utxo{a}, nil, outs, cosigners)
		require.NoError(t, err)
		require.NoError(t, alice.DeleteIntent(ctx, nil, []clientlib.Utxo{a}, nil))
		_, err = alice.RegisterIntent(ctx, nil, []clientlib.Utxo{a}, nil, outs, cosigners)
		require.NoError(t, err)
		require.ErrorContains(
			t, alice.DeleteIntent(ctx, nil, []clientlib.Utxo{b}, nil),
			"no matching intents found for intent proof",
		)
		require.NoError(t, alice.DeleteIntent(ctx, nil, []clientlib.Utxo{a}, nil))
	})

	t.Run("concurrent register", func(t *testing.T) {
		ctx := t.Context()
		alice := setupClientWallet(t)

		// faucet offchain address
		faucetOffchain(t, alice, 0.00021)

		_, offchainAddr, _, err := alice.Receive(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, offchainAddr)

		aliceVtxos, _, err := alice.ListVtxos(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, aliceVtxos)

		cosignerKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)

		cosigners := []string{hex.EncodeToString(cosignerKey.PubKey().SerializeCompressed())}
		outs := []clientlib.Receiver{{To: offchainAddr.Address, Amount: 20000}}
		outsBis := []clientlib.Receiver{
			{To: offchainAddr.Address, Amount: 10000},
			{To: offchainAddr.Address, Amount: 10000},
		}

		wg := &sync.WaitGroup{}
		wg.Add(2)

		errChan := make(chan error, 2)

		// Both registrations run on goroutines the main goroutine waits for, so
		// a registration that never returns would hold a test that can never
		// end and therefore never cancel ctx. Give each call its own budget:
		// the test only counts successes and failures, and a stuck
		// registration is a failure.
		doRegister := func(
			ctx context.Context, wg *sync.WaitGroup, errChan chan error,
			aliceVtxos []clientlib.Vtxo, outs []clientlib.Receiver, cosigners []string,
		) {
			_, err := runBounded(
				ctx, offchainWait, "concurrent intent registration",
				func(callCtx context.Context) (string, error) {
					return alice.RegisterIntent(
						callCtx, aliceVtxos, []clientlib.Utxo{}, nil, outs, cosigners,
					)
				},
			)
			errChan <- err
			wg.Done()
		}

		go doRegister(ctx, wg, errChan, aliceVtxos, outs, cosigners)
		go doRegister(ctx, wg, errChan, aliceVtxos, outsBis, cosigners)

		wg.Wait()

		close(errChan)
		errCount := 0
		successCount := 0
		for err := range errChan {
			if err != nil {
				errCount++
				continue
			}

			successCount++
		}
		require.Equal(t, 1, successCount, fmt.Sprintf("expected 1 success, got %d", successCount))
		require.Equal(t, 1, errCount, fmt.Sprintf("expected 1 error, got %d", errCount))

		err = alice.DeleteIntent(ctx, aliceVtxos, nil, nil)
		require.NoError(t, err)
	})

	t.Run("negative output value", func(t *testing.T) {
		ctx := t.Context()

		alice := setupClientWallet(t)
		aliceClient := alice.Client()

		vtxo := faucetOffchain(t, alice, 0.001)

		_, offchainAddr, _, err := alice.Receive(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, offchainAddr)

		arkAddr, err := arklib.DecodeAddressV0(offchainAddr.Address)
		require.NoError(t, err)

		alicePkScript, err := arkAddr.GetPkScript()
		require.NoError(t, err)

		vtxoScript, err := script.ParseVtxoScript(offchainAddr.Tapscripts)
		require.NoError(t, err)

		forfeitClosures := vtxoScript.ForfeitClosures()
		require.Len(t, forfeitClosures, 1)

		forfeitScript, err := forfeitClosures[0].Script()
		require.NoError(t, err)

		_, vtxoTapTree, err := vtxoScript.TapTree()
		require.NoError(t, err)

		merkleProof, err := vtxoTapTree.GetTaprootMerkleProof(
			txscript.NewBaseTapLeaf(forfeitScript).TapHash(),
		)
		require.NoError(t, err)

		cosignerKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)

		intentMessage := intent.RegisterMessage{
			BaseMessage: intent.BaseMessage{
				Type: intent.IntentMessageTypeRegister,
			},
			CosignersPublicKeys: []string{
				hex.EncodeToString(cosignerKey.PubKey().SerializeCompressed()),
			},
		}

		encodedIntentMessage, err := intentMessage.Encode()
		require.NoError(t, err)

		vtxoHash, err := chainhash.NewHashFromStr(vtxo.Txid)
		require.NoError(t, err)

		const amount = 1_000_000

		intentProof, err := intent.New(
			encodedIntentMessage,
			[]intent.Input{
				{
					OutPoint: &wire.OutPoint{
						Hash:  *vtxoHash,
						Index: vtxo.VOut,
					},
					Sequence: wire.MaxTxInSequenceNum,
					WitnessUtxo: &wire.TxOut{
						Value:    int64(vtxo.Amount),
						PkScript: alicePkScript,
					},
				},
			},
			[]*wire.TxOut{
				{Value: amount, PkScript: alicePkScript},
				{Value: -amount, PkScript: alicePkScript},
			},
		)
		require.NoError(t, err)

		tapLeafScript := &psbt.TaprootTapLeafScript{
			ControlBlock: merkleProof.ControlBlock,
			Script:       merkleProof.Script,
			LeafVersion:  txscript.BaseLeafVersion,
		}
		intentProof.Inputs[0].TaprootLeafScript = []*psbt.TaprootTapLeafScript{tapLeafScript}
		intentProof.Inputs[1].TaprootLeafScript = []*psbt.TaprootTapLeafScript{tapLeafScript}

		err = txutils.SetArkPsbtField(
			&intentProof.Packet, 1, txutils.VtxoTaprootTreeField,
			txutils.TapTree(offchainAddr.Tapscripts),
		)
		require.NoError(t, err)

		unsignedIntentProof, err := intentProof.B64Encode()
		require.NoError(t, err)

		encodedIntentProof, err := alice.SignTransaction(ctx, unsignedIntentProof)
		require.NoError(t, err)

		intentId, err := aliceClient.RegisterIntent(ctx, encodedIntentProof, encodedIntentMessage)
		require.Error(t, err)
		require.ErrorContains(t, err, "transaction output has negative value")
		require.Empty(t, intentId)
	})

	t.Run("non-zero BIP322 input", func(t *testing.T) {
		ctx := t.Context()

		alice := setupClientWallet(t)
		aliceClient := alice.Client()

		vtxo := faucetOffchain(t, alice, 0.001)

		_, offchainAddr, _, err := alice.Receive(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, offchainAddr)

		arkAddr, err := arklib.DecodeAddressV0(offchainAddr.Address)
		require.NoError(t, err)

		alicePkScript, err := arkAddr.GetPkScript()
		require.NoError(t, err)

		vtxoScript, err := script.ParseVtxoScript(offchainAddr.Tapscripts)
		require.NoError(t, err)

		forfeitClosures := vtxoScript.ForfeitClosures()
		require.Len(t, forfeitClosures, 1)

		forfeitScript, err := forfeitClosures[0].Script()
		require.NoError(t, err)

		_, vtxoTapTree, err := vtxoScript.TapTree()
		require.NoError(t, err)

		merkleProof, err := vtxoTapTree.GetTaprootMerkleProof(
			txscript.NewBaseTapLeaf(forfeitScript).TapHash(),
		)
		require.NoError(t, err)

		cosignerKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)

		intentMessage := intent.RegisterMessage{
			BaseMessage: intent.BaseMessage{
				Type: intent.IntentMessageTypeRegister,
			},
			CosignersPublicKeys: []string{
				hex.EncodeToString(cosignerKey.PubKey().SerializeCompressed()),
			},
		}

		encodedIntentMessage, err := intentMessage.Encode()
		require.NoError(t, err)

		vtxoHash, err := chainhash.NewHashFromStr(vtxo.Txid)
		require.NoError(t, err)

		intentProof, err := intent.New(
			encodedIntentMessage,
			[]intent.Input{
				{
					OutPoint: &wire.OutPoint{
						Hash:  *vtxoHash,
						Index: vtxo.VOut,
					},
					Sequence: wire.MaxTxInSequenceNum,
					WitnessUtxo: &wire.TxOut{
						Value:    int64(vtxo.Amount),
						PkScript: alicePkScript,
					},
				},
			},
			[]*wire.TxOut{
				{Value: int64(vtxo.Amount), PkScript: alicePkScript},
			},
		)
		require.NoError(t, err)

		// modify proof to set non-zero value for BIP322 input
		intentProof.Inputs[0].WitnessUtxo.Value = 100_000_000

		tapLeafScript := &psbt.TaprootTapLeafScript{
			ControlBlock: merkleProof.ControlBlock,
			Script:       merkleProof.Script,
			LeafVersion:  txscript.BaseLeafVersion,
		}
		intentProof.Inputs[0].TaprootLeafScript = []*psbt.TaprootTapLeafScript{tapLeafScript}
		intentProof.Inputs[1].TaprootLeafScript = []*psbt.TaprootTapLeafScript{tapLeafScript}

		err = txutils.SetArkPsbtField(
			&intentProof.Packet, 1, txutils.VtxoTaprootTreeField,
			txutils.TapTree(offchainAddr.Tapscripts),
		)
		require.NoError(t, err)

		unsignedIntentProof, err := intentProof.B64Encode()
		require.NoError(t, err)

		encodedIntentProof, err := alice.SignTransaction(ctx, unsignedIntentProof)
		require.NoError(t, err)

		intentId, err := aliceClient.RegisterIntent(ctx, encodedIntentProof, encodedIntentMessage)
		require.Error(t, err)
		require.ErrorContains(t, err, "value of BIP322 proof input 0 must be zero")
		require.Empty(t, intentId)
	})

	t.Run("nil BIP322 input witness UTXO", func(t *testing.T) {
		ctx := t.Context()

		alice := setupClientWallet(t)
		aliceClient := alice.Client()

		vtxo := faucetOffchain(t, alice, 0.001)

		_, offchainAddr, _, err := alice.Receive(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, offchainAddr)

		arkAddr, err := arklib.DecodeAddressV0(offchainAddr.Address)
		require.NoError(t, err)

		alicePkScript, err := arkAddr.GetPkScript()
		require.NoError(t, err)

		vtxoScript, err := script.ParseVtxoScript(offchainAddr.Tapscripts)
		require.NoError(t, err)

		forfeitClosures := vtxoScript.ForfeitClosures()
		require.Len(t, forfeitClosures, 1)

		forfeitScript, err := forfeitClosures[0].Script()
		require.NoError(t, err)

		_, vtxoTapTree, err := vtxoScript.TapTree()
		require.NoError(t, err)

		merkleProof, err := vtxoTapTree.GetTaprootMerkleProof(
			txscript.NewBaseTapLeaf(forfeitScript).TapHash(),
		)
		require.NoError(t, err)

		cosignerKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)

		intentMessage := intent.RegisterMessage{
			BaseMessage: intent.BaseMessage{
				Type: intent.IntentMessageTypeRegister,
			},
			CosignersPublicKeys: []string{
				hex.EncodeToString(cosignerKey.PubKey().SerializeCompressed()),
			},
		}

		encodedIntentMessage, err := intentMessage.Encode()
		require.NoError(t, err)

		vtxoHash, err := chainhash.NewHashFromStr(vtxo.Txid)
		require.NoError(t, err)

		intentProof, err := intent.New(
			encodedIntentMessage,
			[]intent.Input{
				{
					OutPoint: &wire.OutPoint{
						Hash:  *vtxoHash,
						Index: vtxo.VOut,
					},
					Sequence: wire.MaxTxInSequenceNum,
					WitnessUtxo: &wire.TxOut{
						Value:    int64(vtxo.Amount),
						PkScript: alicePkScript,
					},
				},
			},
			[]*wire.TxOut{
				{Value: int64(vtxo.Amount), PkScript: alicePkScript},
			},
		)
		require.NoError(t, err)

		tapLeafScript := &psbt.TaprootTapLeafScript{
			ControlBlock: merkleProof.ControlBlock,
			Script:       merkleProof.Script,
			LeafVersion:  txscript.BaseLeafVersion,
		}
		intentProof.Inputs[0].TaprootLeafScript = []*psbt.TaprootTapLeafScript{tapLeafScript}
		intentProof.Inputs[1].TaprootLeafScript = []*psbt.TaprootTapLeafScript{tapLeafScript}

		err = txutils.SetArkPsbtField(
			&intentProof.Packet, 1, txutils.VtxoTaprootTreeField,
			txutils.TapTree(offchainAddr.Tapscripts),
		)
		require.NoError(t, err)

		unsignedIntentProof, err := intentProof.B64Encode()
		require.NoError(t, err)

		encodedIntentProof, err := alice.SignTransaction(ctx, unsignedIntentProof)
		require.NoError(t, err)

		// strip the BIP322 input's witness UTXO after signing: the client
		// signer requires input 0's prevout, the server must reject its absence
		signedProof, err := psbt.NewFromRawBytes(strings.NewReader(encodedIntentProof), true)
		require.NoError(t, err)
		signedProof.Inputs[0].WitnessUtxo = nil
		strippedProof, err := (&intent.Proof{Packet: *signedProof}).B64Encode()
		require.NoError(t, err)

		intentId, err := aliceClient.RegisterIntent(ctx, strippedProof, encodedIntentMessage)
		require.Error(t, err)
		require.ErrorContains(t, err, "missing witness utxo for input 0")
		require.Empty(t, intentId)
	})

	t.Run("expired unswept vtxo requires taptree", func(t *testing.T) {
		preserveIntentFees(t)

		require.NoError(t, clearIntentFees())

		ctx := t.Context()
		alice := setupClientWallet(t)
		aliceClient := alice.Client()

		_, offchainAddr, boardingAddr, err := alice.Receive(ctx)
		require.NoError(t, err)

		faucetOnchainAndWait(t, boardingAddr.Address, 0.00000330)

		settleVtxo(t, ctx, alice, offchainAddr.Address)
		spendable, _, err := alice.ListVtxos(ctx)
		require.NoError(t, err)
		require.Len(t, spendable, 1)
		vtxo := spendable[0]
		vtxoOutpoint := vtxo.Outpoint
		require.Empty(t, vtxo.Assets)
		require.NotEmpty(t, vtxo.Tapscripts)
		require.NotNil(t, vtxo.SigningClosure)
		require.False(t, vtxo.Spent)
		require.False(t, vtxo.Swept)
		require.False(t, vtxo.Unrolled)
		require.False(t, vtxo.ExpiresAt.IsZero())

		err = generateBlocks(50)
		require.NoError(t, err)

		time.Sleep(max(10*time.Second, time.Until(vtxo.ExpiresAt.Add(time.Second))))

		spendable, _, err = alice.ListVtxos(ctx)
		require.NoError(t, err)
		require.Len(t, spendable, 1)
		vtxo = spendable[0]
		require.Equal(t, vtxoOutpoint, vtxo.Outpoint)
		require.True(t, time.Now().After(vtxo.ExpiresAt))
		require.False(t, vtxo.Spent)
		require.False(t, vtxo.Swept)
		require.False(t, vtxo.Unrolled)

		cosignerKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)
		signerSession := tree.NewTreeSignerSession(cosignerKey)
		baseArgs := batchsession.BaseArgs{
			Vtxos:   []clientlib.Vtxo{vtxo},
			Outputs: []clientlib.Receiver{{To: offchainAddr.Address, Amount: vtxo.Amount}},
			SignTx:  alice.SignTransaction,
		}
		proof, message, _, err := batchsession.BuildAndSignRegisterIntent(ctx, batchsession.IntentArgs{
			BaseArgs:  baseArgs,
			Cosigners: []string{signerSession.GetPublicKey()},
		})
		require.NoError(t, err)

		signedProof, err := psbt.NewFromRawBytes(strings.NewReader(proof), true)
		require.NoError(t, err)
		require.Len(t, signedProof.Inputs, 2)
		require.NotEmpty(t, signedProof.Inputs[1].TaprootLeafScript)

		treeFields, err := txutils.GetArkPsbtFields(signedProof, 1, txutils.VtxoTaprootTreeField)
		require.NoError(t, err)
		require.Len(t, treeFields, 1)

		unknowns := signedProof.Inputs[1].Unknowns
		unknowns = slices.DeleteFunc(unknowns, func(unknown *psbt.Unknown) bool {
			decoded, err := txutils.VtxoTaprootTreeField.Decode(unknown)
			require.NoError(t, err)
			return decoded != nil
		})
		signedProof.Inputs[1].Unknowns = unknowns

		treeFields, err = txutils.GetArkPsbtFields(signedProof, 1, txutils.VtxoTaprootTreeField)
		require.NoError(t, err)
		require.Empty(t, treeFields)

		malformedProof, err := (&intent.Proof{Packet: *signedProof}).B64Encode()
		require.NoError(t, err)

		intentID, registerErr := runBounded(ctx, offchainWait, "register expired unswept vtxo without taptree",
			func(callCtx context.Context) (string, error) {
				return aliceClient.RegisterIntent(callCtx, malformedProof, message)
			})
		if registerErr == nil {
			require.NoError(t, alice.DeleteIntent(ctx, []clientlib.Vtxo{vtxo}, nil, nil))
		}
		require.ErrorContains(t, registerErr, "missing taptree")
		require.Empty(t, intentID)

		validIntentID, err := runBounded(ctx, offchainWait, "register valid expired unswept vtxo with taptree",
			func(callCtx context.Context) (string, error) {
				return aliceClient.RegisterIntent(callCtx, proof, message)
			})
		require.NoError(t, err)
		require.NotEmpty(t, validIntentID)

		serverParams, err := alice.GetConfigData(ctx)
		require.NoError(t, err)
		require.NotNil(t, serverParams)

		joinArgs := batchsession.JoinBatchArgs{
			BaseArgs:     baseArgs,
			TreeSigners:  []tree.SignerSession{signerSession},
			IntentId:     validIntentID,
			Client:       aliceClient,
			ServerParams: *serverParams,
		}
		defaultHandler, err := batchsessionhandler.NewDefaultHandler(defaultHandlerArgs(joinArgs))
		require.NoError(t, err)

		observingHandler := &finalizationObservingHandler{Handler: defaultHandler}
		_, joinErr := joinBatchBounded(ctx, joinArgs, batchsession.WithHandler(observingHandler))
		require.NotNil(t, observingHandler.connectorTree, "batch did not reach finalization: %v", joinErr)
		require.Len(t, observingHandler.connectorTree.Leaves(), 1)
	})
}

// TestBan tests all supported ban scenarios
func TestBan(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	t.Run("failed to submit tree nonces", func(t *testing.T) {
		alice := setupClientWallet(t)
		aliceClient := alice.Client()

		// faucet the alice's wallet
		_, aliceAddr, _, err := alice.Receive(t.Context())
		require.NoError(t, err)
		faucetOffchain(t, alice, 0.001)

		vtxos, _, err := alice.ListVtxos(t.Context())
		require.NoError(t, err)
		require.NotEmpty(t, vtxos)
		aliceVtxo := vtxos[0]

		// setup a random musig2 tree signer
		secKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)
		signerSession := tree.NewTreeSignerSession(secKey)

		intentId, err := alice.RegisterIntent(
			t.Context(),
			[]clientlib.Vtxo{aliceVtxo},
			[]clientlib.Utxo{},
			nil,
			[]clientlib.Receiver{
				{
					Amount: aliceVtxo.Amount,
					To:     aliceAddr.Address,
				},
			},
			[]string{signerSession.GetPublicKey()},
		)
		require.NoError(t, err)

		handler := &customBatchEventsHandler{
			onBatchStarted: func(ctx context.Context, event clientlib.BatchStartedEvent) (bool, time.Duration, error) {
				buf := sha256.Sum256([]byte(intentId))
				hashedIntentId := hex.EncodeToString(buf[:])

				if slices.Contains(event.HashedIntentIds, hashedIntentId) {
					err := aliceClient.ConfirmRegistration(ctx, intentId)
					return false, time.Duration(event.BatchExpiry) * time.Second, err
				}

				return true, -1, nil
			},
			onTreeSigningStarted: func(ctx context.Context, event clientlib.TreeSigningStartedEvent, vtxoTree *tree.TxTree) (bool, error) {
				return true, nil // just skip, do not submit nonces
			},
		}

		cfgData, err := alice.GetConfigData(t.Context())
		require.NoError(t, err)
		require.NotNil(t, cfgData)

		_, err = joinBatchBounded(t.Context(), batchsession.JoinBatchArgs{
			BaseArgs: batchsession.BaseArgs{
				SignTx: alice.SignTransaction,
				Vtxos:  []clientlib.Vtxo{aliceVtxo},
				Outputs: []clientlib.Receiver{{
					To:     aliceAddr.Address,
					Amount: aliceVtxo.Amount,
				}},
			},
			TreeSigners:  []tree.SignerSession{signerSession},
			IntentId:     intentId,
			Client:       aliceClient,
			ServerParams: *cfgData,
		}, batchsession.WithHandler(handler))
		require.Error(t, err)

		// next settle should fail because the nonce has not been submitted
		_, err = settleBounded(t.Context(), alice)
		require.Error(t, err)

		// send should fail
		_, err = sendOffChainBounded(t.Context(), alice, []clientlib.Receiver{{
			Amount: aliceVtxo.Amount,
			To:     aliceAddr.Address,
		}})
		require.Error(t, err)
	})

	// Nonces that can't be aggregated would count the cosigner as submitted, so the nonce
	// aggregation would fail the round for every participant and nobody would be banned. The
	// submitter must be rejected and then banned like a cosigner who withheld her nonces.
	t.Run("failed to submit valid tree nonces", func(t *testing.T) {
		fixtures := []struct {
			name  string
			forge func(txids []string, key *btcec.PublicKey) (tree.TreeNonces, error)
		}{
			{
				// the smallest set the gRPC handler lets through
				name: "nonce for a txid not in the tree",
				forge: func(_ []string, key *btcec.PublicKey) (tree.TreeNonces, error) {
					var txid [32]byte
					if _, err := rand.Read(txid[:]); err != nil {
						return nil, err
					}
					return forgedNonces([]string{hex.EncodeToString(txid[:])}, key)
				},
			},
			{
				name: "invalid nonces for the cosigned txs",
				forge: func(txids []string, _ *btcec.PublicKey) (tree.TreeNonces, error) {
					nonces := make(tree.TreeNonces, len(txids))
					for _, txid := range txids {
						// 0x05 is not a valid prefix for a compressed point
						nonces[txid] = &tree.Musig2Nonce{PubNonce: [66]byte{0x05}}
					}
					return nonces, nil
				},
			},
		}

		for _, f := range fixtures {
			t.Run(f.name, func(t *testing.T) {
				mallory := setupClientWallet(t)
				vtxo := faucetOffchain(t, mallory, 0.001)

				key, err := btcec.NewPrivateKey()
				require.NoError(t, err)
				signer := tree.NewTreeSignerSession(key)
				args, base := registerBatchIntent(t, mallory, vtxo, signer.GetPublicKey(), signer)

				var mu sync.Mutex
				var roundId string
				handler := &interposingHandler{
					Handler: base, mu: &mu, roundId: &roundId,
					beforeNonces: func(
						ctx context.Context, event clientlib.TreeSigningStartedEvent,
						vtxoTree *tree.TxTree,
					) error {
						txids, err := cosignedTxids(vtxoTree, signer.GetPublicKey())
						if err != nil {
							return err
						}
						nonces, err := f.forge(txids, key.PubKey())
						if err != nil {
							return err
						}
						if err := mallory.Client().SubmitTreeNonces(
							ctx, event.Id, signer.GetPublicKey(), nonces,
						); err != nil {
							return err
						}
						// stop here, the production handler would submit mallory's real nonces
						return fmt.Errorf("operator accepted mallory's useless tree nonces")
					},
				}

				_, err = joinBatchBounded(t.Context(), args, batchsession.WithHandler(handler))
				require.ErrorContains(t, err, "INVALID_TREE_NONCES")
				requireNonceConviction(t, roundId, vtxo.Script)

				// one conviction reaches the regtest ban threshold, so mallory can't reuse her coin
				_, err = settleBounded(t.Context(), mallory)
				require.ErrorContains(t, err, "VTXO_BANNED")
			})
		}
	})

	// Mallory registers alice's cosigner key with the other parity, which she learns when alice
	// retries a failed batch with the same key. Alice is only sent the txs listing her exact key,
	// so she must not be asked for nonces of mallory's ones.
	t.Run("cosigner key sharing the x coordinate of another", func(t *testing.T) {
		alice := setupClientWallet(t)
		mallory := setupClientWallet(t)
		aliceVtxo := faucetOffchain(t, alice, 0.001)
		malloryVtxo := faucetOffchain(t, mallory, 0.001)

		aliceKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)
		aliceSigner := tree.NewTreeSignerSession(aliceKey)
		// flip the parity byte to get a valid key with the same x coordinate as alice's, which
		// musig2 treats as her x-only key while the server treats it as another cosigner
		twinKey := aliceKey.PubKey().SerializeCompressed()
		twinKey[0] ^= 1 // 0x02 <-> 0x03

		// mallory holds no key for the twin, so she never sends its nonces
		dummyKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)
		mallorySigner := tree.NewTreeSignerSession(dummyKey)

		aliceArgs, aliceBase := registerBatchIntent(
			t, alice, aliceVtxo, aliceSigner.GetPublicKey(), aliceSigner,
		)
		malloryArgs, malloryBase := registerBatchIntent(
			t, mallory, malloryVtxo, hex.EncodeToString(twinKey), mallorySigner,
		)

		var mu sync.Mutex
		var aliceRound, malloryRound string
		aliceHandler := &interposingHandler{Handler: aliceBase, mu: &mu, roundId: &aliceRound}
		malloryHandler := &interposingHandler{Handler: malloryBase, mu: &mu, roundId: &malloryRound}

		var aliceErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, aliceErr = joinBatchBounded(
				t.Context(), aliceArgs, batchsession.WithHandler(aliceHandler),
			)
		}()
		go func() {
			defer wg.Done()
			// nolint:errcheck
			joinBatchBounded(t.Context(), malloryArgs, batchsession.WithHandler(malloryHandler))
		}()
		wg.Wait()

		require.NotEmpty(t, aliceRound)
		require.Equal(t, aliceRound, malloryRound, "alice and mallory did not share a batch")
		require.Error(t, aliceErr)
		require.NotContains(t, aliceErr.Error(), "INVALID_TREE_NONCES")

		requireNonceConviction(t, aliceRound, malloryVtxo.Script)
		convictions, raw := convictionsByRound(t, aliceRound)
		require.False(
			t, bannedFor(convictions, aliceVtxo.Script, crimeNonceSubmission),
			"alice was banned for mallory's txs: %s", raw,
		)
	})

	t.Run("failed to submit tree signatures", func(t *testing.T) {
		alice := setupClientWallet(t)
		aliceClient := alice.Client()

		// faucet the alice's wallet
		_, aliceAddr, _, err := alice.Receive(t.Context())
		require.NoError(t, err)

		faucetOffchain(t, alice, 0.001)
		require.NoError(t, err)

		vtxos, _, err := alice.ListVtxos(t.Context())
		require.NoError(t, err)
		require.NotEmpty(t, vtxos)
		aliceVtxo := vtxos[0]

		// setup a random musig2 tree signer
		secKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)
		signerSession := tree.NewTreeSignerSession(secKey)

		intentId, err := alice.RegisterIntent(
			t.Context(),
			[]clientlib.Vtxo{aliceVtxo},
			[]clientlib.Utxo{},
			nil,
			[]clientlib.Receiver{
				{
					Amount: aliceVtxo.Amount,
					To:     aliceAddr.Address,
				},
			},
			[]string{signerSession.GetPublicKey()},
		)
		require.NoError(t, err)

		var batchExpiry arklib.RelativeLocktime
		handler := &customBatchEventsHandler{
			onBatchStarted: func(ctx context.Context, event clientlib.BatchStartedEvent) (bool, time.Duration, error) {
				buf := sha256.Sum256([]byte(intentId))
				hashedIntentId := hex.EncodeToString(buf[:])

				if slices.Contains(event.HashedIntentIds, hashedIntentId) {
					err := aliceClient.ConfirmRegistration(ctx, intentId)
					batchExpiry = getBatchExpiryLocktime(uint32(event.BatchExpiry))
					return false, time.Duration(event.BatchExpiry) * time.Second, err
				}

				return true, -1, nil
			},
			onTreeSigningStarted: func(ctx context.Context, event clientlib.TreeSigningStartedEvent, vtxoTree *tree.TxTree) (bool, error) {
				myPubkey := signerSession.GetPublicKey()
				if !slices.Contains(event.CosignersPubkeys, myPubkey) {
					return true, nil
				}

				signerPubKey := secKey.PubKey()

				sweepClosure := script.CSVMultisigClosure{
					MultisigClosure: script.MultisigClosure{
						PubKeys: []*btcec.PublicKey{signerPubKey},
					},
					Locktime: batchExpiry,
				}

				script, err := sweepClosure.Script()
				if err != nil {
					return false, err
				}

				commitmentTx, err := psbt.NewFromRawBytes(
					strings.NewReader(event.UnsignedCommitmentTx),
					true,
				)
				if err != nil {
					return false, err
				}

				batchOutput := commitmentTx.UnsignedTx.TxOut[0]
				batchOutputAmount := batchOutput.Value

				sweepTapLeaf := txscript.NewBaseTapLeaf(script)
				sweepTapTree := txscript.AssembleTaprootScriptTree(sweepTapLeaf)
				root := sweepTapTree.RootNode.TapHash()

				if err := signerSession.Init(
					root.CloneBytes(),
					batchOutputAmount,
					vtxoTree,
				); err != nil {
					return false, err
				}

				nonces, err := signerSession.GetNonces()
				if err != nil {
					return false, err
				}

				if err = aliceClient.SubmitTreeNonces(
					ctx,
					event.Id,
					signerSession.GetPublicKey(),
					nonces,
				); err != nil {
					return false, err
				}

				return false, nil
			},
			onTreeNoncesAggregated: func(ctx context.Context, event clientlib.TreeNoncesAggregatedEvent) (bool, error) {
				return false, nil // skip sending signatures
			},
		}

		cfgData, err := alice.GetConfigData(t.Context())
		require.NoError(t, err)
		require.NotNil(t, cfgData)

		_, err = joinBatchBounded(t.Context(), batchsession.JoinBatchArgs{
			BaseArgs: batchsession.BaseArgs{
				SignTx: alice.SignTransaction,
				Vtxos:  []clientlib.Vtxo{aliceVtxo},
				Outputs: []clientlib.Receiver{{
					To:     aliceAddr.Address,
					Amount: aliceVtxo.Amount,
				}},
			},
			TreeSigners:  []tree.SignerSession{signerSession},
			IntentId:     intentId,
			Client:       aliceClient,
			ServerParams: *cfgData,
		}, batchsession.WithHandler(handler))

		// next settle should fail because the signature has not been submitted
		_, err = settleBounded(t.Context(), alice)
		require.Error(t, err)

		// send should fail
		_, err = sendOffChainBounded(t.Context(), alice, []clientlib.Receiver{{
			Amount: aliceVtxo.Amount,
			To:     aliceAddr.Address,
		}})
		require.Error(t, err)
	})

	t.Run("failed to submit valid tree signatures", func(t *testing.T) {
		alice := setupClientWallet(t)
		aliceClient := alice.Client()

		// faucet the alice's wallet
		_, aliceAddr, _, err := alice.Receive(t.Context())
		require.NoError(t, err)
		faucetOffchain(t, alice, 0.001)
		require.NoError(t, err)

		vtxos, _, err := alice.ListVtxos(t.Context())
		require.NoError(t, err)
		require.NotEmpty(t, vtxos)
		aliceVtxo := vtxos[0]

		// setup a random musig2 tree signer
		secKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)
		signerSession := tree.NewTreeSignerSession(secKey)

		intentId, err := alice.RegisterIntent(
			t.Context(),
			[]clientlib.Vtxo{aliceVtxo},
			[]clientlib.Utxo{},
			nil,
			[]clientlib.Receiver{
				{
					Amount: aliceVtxo.Amount,
					To:     aliceAddr.Address,
				},
			},
			[]string{signerSession.GetPublicKey()},
		)
		require.NoError(t, err)

		handler := &customBatchEventsHandler{
			onBatchStarted: func(ctx context.Context, event clientlib.BatchStartedEvent) (bool, time.Duration, error) {
				buf := sha256.Sum256([]byte(intentId))
				hashedIntentId := hex.EncodeToString(buf[:])

				if slices.Contains(event.HashedIntentIds, hashedIntentId) {
					err := aliceClient.ConfirmRegistration(ctx, intentId)
					return false, time.Duration(event.BatchExpiry) * time.Second, err
				}

				return true, -1, nil
			},
			onTreeSigningStarted: func(ctx context.Context, event clientlib.TreeSigningStartedEvent, vtxoTree *tree.TxTree) (bool, error) {
				myPubkey := signerSession.GetPublicKey()
				if !slices.Contains(event.CosignersPubkeys, myPubkey) {
					return true, nil
				}

				commitmentTx, err := psbt.NewFromRawBytes(
					strings.NewReader(event.UnsignedCommitmentTx),
					true,
				)
				if err != nil {
					return false, err
				}

				batchOutput := commitmentTx.UnsignedTx.TxOut[0]
				batchOutputAmount := batchOutput.Value

				// use a fake sweep to create invalid signatures
				fakeSweepTapHash := sha256.Sum256([]byte("random_sweep_tap_hash"))

				if err := signerSession.Init(
					fakeSweepTapHash[:],
					batchOutputAmount,
					vtxoTree,
				); err != nil {
					return false, err
				}

				nonces, err := signerSession.GetNonces()
				if err != nil {
					return false, err
				}

				if err = aliceClient.SubmitTreeNonces(
					ctx,
					event.Id,
					signerSession.GetPublicKey(),
					nonces,
				); err != nil {
					return false, err
				}

				return false, nil
			},
			onTreeNoncesAggregated: func(ctx context.Context, event clientlib.TreeNoncesAggregatedEvent) (bool, error) {
				signerSession.SetAggregatedNonces(event.Nonces)

				sigs, err := signerSession.Sign()
				if err != nil {
					return false, err
				}

				err = aliceClient.SubmitTreeSignatures(
					ctx,
					event.Id,
					signerSession.GetPublicKey(),
					sigs,
				)
				return err == nil, err
			},
		}

		cfgData, err := alice.GetConfigData(t.Context())
		require.NoError(t, err)
		require.NotNil(t, cfgData)

		_, err = joinBatchBounded(t.Context(), batchsession.JoinBatchArgs{
			BaseArgs: batchsession.BaseArgs{
				SignTx: alice.SignTransaction,
				Vtxos:  []clientlib.Vtxo{aliceVtxo},
				Outputs: []clientlib.Receiver{{
					To:     aliceAddr.Address,
					Amount: aliceVtxo.Amount,
				}},
			},
			TreeSigners:  []tree.SignerSession{signerSession},
			IntentId:     intentId,
			Client:       aliceClient,
			ServerParams: *cfgData,
		}, batchsession.WithHandler(handler))
		require.Error(t, err)

		// next settle should fail because the signature was invalid
		_, err = settleBounded(t.Context(), alice)
		require.Error(t, err)

		// send should fail
		_, err = sendOffChainBounded(t.Context(), alice, []clientlib.Receiver{{
			Amount: aliceVtxo.Amount,
			To:     aliceAddr.Address,
		}})
		require.Error(t, err)
	})

	t.Run("failed to submit forfeit txs signatures", func(t *testing.T) {
		alice := setupClientWallet(t)
		aliceClient := alice.Client()

		// faucet the alice's wallet
		_, aliceAddr, _, err := alice.Receive(t.Context())
		require.NoError(t, err)
		faucetOffchain(t, alice, 0.001)
		require.NoError(t, err)

		vtxos, _, err := alice.ListVtxos(t.Context())
		require.NoError(t, err)
		require.NotEmpty(t, vtxos)
		aliceVtxo := vtxos[0]

		// setup a random musig2 tree signer
		secKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)
		signerSession := tree.NewTreeSignerSession(secKey)

		intentId, err := alice.RegisterIntent(
			t.Context(),
			[]clientlib.Vtxo{aliceVtxo},
			[]clientlib.Utxo{},
			nil,
			[]clientlib.Receiver{
				{
					Amount: aliceVtxo.Amount,
					To:     aliceAddr.Address,
				},
			},
			[]string{signerSession.GetPublicKey()},
		)
		require.NoError(t, err)

		cfgData, err := alice.GetConfigData(t.Context())
		require.NoError(t, err)
		require.NotNil(t, cfgData)

		var batchExpiry arklib.RelativeLocktime
		handler := &customBatchEventsHandler{
			onBatchStarted: func(ctx context.Context, event clientlib.BatchStartedEvent) (bool, time.Duration, error) {
				buf := sha256.Sum256([]byte(intentId))
				hashedIntentId := hex.EncodeToString(buf[:])

				if slices.Contains(event.HashedIntentIds, hashedIntentId) {
					err := aliceClient.ConfirmRegistration(ctx, intentId)
					batchExpiry = getBatchExpiryLocktime(uint32(event.BatchExpiry))
					return false, time.Duration(event.BatchExpiry) * time.Second, err
				}

				return true, -1, nil
			},
			onTreeSigningStarted: func(ctx context.Context, event clientlib.TreeSigningStartedEvent, vtxoTree *tree.TxTree) (bool, error) {
				myPubkey := signerSession.GetPublicKey()
				if !slices.Contains(event.CosignersPubkeys, myPubkey) {
					return true, nil
				}

				sweepClosure := script.CSVMultisigClosure{
					MultisigClosure: script.MultisigClosure{
						PubKeys: []*btcec.PublicKey{cfgData.ForfeitPubKey},
					},
					Locktime: batchExpiry,
				}

				script, err := sweepClosure.Script()
				if err != nil {
					return false, err
				}

				commitmentTx, err := psbt.NewFromRawBytes(
					strings.NewReader(event.UnsignedCommitmentTx),
					true,
				)
				if err != nil {
					return false, err
				}

				batchOutput := commitmentTx.UnsignedTx.TxOut[0]
				batchOutputAmount := batchOutput.Value

				sweepTapLeaf := txscript.NewBaseTapLeaf(script)
				sweepTapTree := txscript.AssembleTaprootScriptTree(sweepTapLeaf)
				root := sweepTapTree.RootNode.TapHash()

				if err := signerSession.Init(
					root.CloneBytes(),
					batchOutputAmount,
					vtxoTree,
				); err != nil {
					return false, err
				}

				nonces, err := signerSession.GetNonces()
				if err != nil {
					return false, err
				}

				if err = aliceClient.SubmitTreeNonces(
					ctx,
					event.Id,
					signerSession.GetPublicKey(),
					nonces,
				); err != nil {
					return false, err
				}

				return false, nil
			},
			onTreeNoncesAggregated: func(ctx context.Context, event clientlib.TreeNoncesAggregatedEvent) (bool, error) {
				signerSession.SetAggregatedNonces(event.Nonces)

				sigs, err := signerSession.Sign()
				if err != nil {
					return false, err
				}

				err = aliceClient.SubmitTreeSignatures(
					ctx,
					event.Id,
					signerSession.GetPublicKey(),
					sigs,
				)
				return err == nil, err
			},
			onBatchFinalization: func(ctx context.Context, event clientlib.BatchFinalizationEvent, vtxoTree, connectorTree *tree.TxTree) ([]string, error) {
				return nil, nil // do not submit forfeit txs
			},
		}

		_, err = joinBatchBounded(t.Context(), batchsession.JoinBatchArgs{
			BaseArgs: batchsession.BaseArgs{
				SignTx: alice.SignTransaction,
				Vtxos:  []clientlib.Vtxo{aliceVtxo},
				Outputs: []clientlib.Receiver{{
					To:     aliceAddr.Address,
					Amount: aliceVtxo.Amount,
				}},
			},
			TreeSigners:  []tree.SignerSession{signerSession},
			IntentId:     intentId,
			Client:       aliceClient,
			ServerParams: *cfgData,
		}, batchsession.WithHandler(handler))
		require.ErrorContains(t, err, "missing forfeit transactions")

		require.Eventually(t, func() bool {
			adminClient := &http.Client{Timeout: 5 * time.Second}
			resp, err := get[struct {
				Convictions []json.RawMessage `json:"convictions"`
			}](
				adminClient,
				fmt.Sprintf(
					"%s/v1/admin/convictionsByScript/%s", adminUrl, aliceVtxo.Script,
				),
				"active script convictions",
			)
			if err != nil {
				return false
			}
			return len(resp.Convictions) > 0
		}, serverWait, pollInterval, "missing-forfeit conviction was not persisted")

		// next settle should fail because the forfeit txs have not been submitted
		_, err = settleBounded(t.Context(), alice)
		require.ErrorContains(t, err, "VTXO_BANNED")

		// send should fail
		_, err = sendOffChainBounded(t.Context(), alice, []clientlib.Receiver{{
			Amount: aliceVtxo.Amount,
			To:     aliceAddr.Address,
		}})
		require.ErrorContains(t, err, "VTXO_BANNED")
	})

	t.Run("failed to submit valid forfeit txs signatures", func(t *testing.T) {
		alice := setupClientWallet(t)
		aliceClient := alice.Client()

		// faucet the alice's wallet
		_, aliceAddr, _, err := alice.Receive(t.Context())
		require.NoError(t, err)
		faucetOffchain(t, alice, 0.001)
		require.NoError(t, err)

		vtxos, _, err := alice.ListVtxos(t.Context())
		require.NoError(t, err)
		require.NotEmpty(t, vtxos)
		aliceVtxo := vtxos[0]

		// setup a random musig2 tree signer
		secKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)
		signerSession := tree.NewTreeSignerSession(secKey)

		intentId, err := alice.RegisterIntent(
			t.Context(),
			[]clientlib.Vtxo{aliceVtxo},
			[]clientlib.Utxo{},
			nil,
			[]clientlib.Receiver{
				{
					Amount: aliceVtxo.Amount,
					To:     aliceAddr.Address,
				},
			},
			[]string{signerSession.GetPublicKey()},
		)
		require.NoError(t, err)

		cfgData, err := alice.GetConfigData(t.Context())
		require.NoError(t, err)
		require.NotNil(t, cfgData)

		var batchExpiry arklib.RelativeLocktime

		handler := &customBatchEventsHandler{
			onBatchStarted: func(ctx context.Context, event clientlib.BatchStartedEvent) (bool, time.Duration, error) {
				buf := sha256.Sum256([]byte(intentId))
				hashedIntentId := hex.EncodeToString(buf[:])

				if slices.Contains(event.HashedIntentIds, hashedIntentId) {
					err := aliceClient.ConfirmRegistration(ctx, intentId)
					batchExpiry = getBatchExpiryLocktime(uint32(event.BatchExpiry))
					return false, time.Duration(event.BatchExpiry) * time.Second, err
				}

				return true, -1, nil
			},
			onTreeSigningStarted: func(ctx context.Context, event clientlib.TreeSigningStartedEvent, vtxoTree *tree.TxTree) (bool, error) {
				myPubkey := signerSession.GetPublicKey()
				if !slices.Contains(event.CosignersPubkeys, myPubkey) {
					return true, nil
				}

				signerPubKey := secKey.PubKey()

				sweepClosure := script.CSVMultisigClosure{
					MultisigClosure: script.MultisigClosure{
						PubKeys: []*btcec.PublicKey{signerPubKey},
					},
					Locktime: batchExpiry,
				}

				script, err := sweepClosure.Script()
				if err != nil {
					return false, err
				}

				commitmentTx, err := psbt.NewFromRawBytes(
					strings.NewReader(event.UnsignedCommitmentTx),
					true,
				)
				if err != nil {
					return false, err
				}

				batchOutput := commitmentTx.UnsignedTx.TxOut[0]
				batchOutputAmount := batchOutput.Value

				sweepTapLeaf := txscript.NewBaseTapLeaf(script)
				sweepTapTree := txscript.AssembleTaprootScriptTree(sweepTapLeaf)
				root := sweepTapTree.RootNode.TapHash()

				if err := signerSession.Init(
					root.CloneBytes(),
					batchOutputAmount,
					vtxoTree,
				); err != nil {
					return false, err
				}

				nonces, err := signerSession.GetNonces()
				if err != nil {
					return false, err
				}

				if err = aliceClient.SubmitTreeNonces(
					ctx,
					event.Id,
					signerSession.GetPublicKey(),
					nonces,
				); err != nil {
					return false, err
				}

				return false, nil
			},
			onTreeNoncesAggregated: func(ctx context.Context, event clientlib.TreeNoncesAggregatedEvent) (bool, error) {
				signerSession.SetAggregatedNonces(event.Nonces)

				sigs, err := signerSession.Sign()
				if err != nil {
					return false, err
				}

				err = aliceClient.SubmitTreeSignatures(
					ctx,
					event.Id,
					signerSession.GetPublicKey(),
					sigs,
				)
				return err == nil, err
			},
			onBatchFinalization: func(ctx context.Context, event clientlib.BatchFinalizationEvent, vtxoTree, connectorTree *tree.TxTree) ([]string, error) {
				txhash, err := chainhash.NewHashFromStr(aliceVtxo.Txid)
				if err != nil {
					return nil, err
				}

				// use a wrong script to create invalid signatures
				fakeScript := []byte("random_script")

				forfeitOutputAddr, err := arklib.DecodeBitcoinAddress(cfgData.ForfeitAddress, nil)
				if err != nil {
					return nil, err
				}

				forfeitOutputScript, err := txscript.PayToAddrScript(forfeitOutputAddr)
				if err != nil {
					return nil, err
				}

				forfeitPtx, err := tree.BuildForfeitTx(
					[]*wire.OutPoint{{
						Hash:  *txhash,
						Index: aliceVtxo.VOut,
					}},
					[]uint32{wire.MaxTxInSequenceNum},
					[]*wire.TxOut{{Value: int64(aliceVtxo.Amount), PkScript: fakeScript}},
					forfeitOutputScript,
					0,
				)
				if err != nil {
					return nil, err
				}

				encodedForfeitTx, err := forfeitPtx.B64Encode()
				if err != nil {
					return nil, err
				}

				// sign the forfeit tx
				signedForfeitTx, err := alice.SignTransaction(t.Context(), encodedForfeitTx)
				if err != nil {
					return nil, err
				}

				if err := aliceClient.SubmitSignedForfeitTxs(
					ctx, []string{signedForfeitTx}, "",
				); err != nil {
					return nil, err
				}
				return []string{signedForfeitTx}, nil
			},
		}

		_, err = joinBatchBounded(t.Context(), batchsession.JoinBatchArgs{
			BaseArgs: batchsession.BaseArgs{
				SignTx: alice.SignTransaction,
				Vtxos:  []clientlib.Vtxo{aliceVtxo},
				Outputs: []clientlib.Receiver{{
					To:     aliceAddr.Address,
					Amount: aliceVtxo.Amount,
				}},
			},
			TreeSigners:  []tree.SignerSession{signerSession},
			IntentId:     intentId,
			Client:       aliceClient,
			ServerParams: *cfgData,
		}, batchsession.WithHandler(handler))

		// next settle should fail because the forfeit txs have not been submitted
		_, err = settleBounded(t.Context(), alice)
		require.Error(t, err)

		// send should fail
		_, err = sendOffChainBounded(t.Context(), alice, []clientlib.Receiver{{
			Amount: aliceVtxo.Amount,
			To:     aliceAddr.Address,
		}})
		require.Error(t, err)
	})

	t.Run("failed to submit boarding inputs signatures", func(t *testing.T) {
		alice := setupClientWallet(t)
		aliceClient := alice.Client()

		// faucet the alice's wallet
		_, offchainAddr, boardingAddr, err := alice.Receive(t.Context())
		require.NoError(t, err)

		faucetOnchainAndWait(t, boardingAddr.Address, 0.001)

		info, err := aliceClient.GetInfo(t.Context())
		require.NoError(t, err)

		explorer, err := mempoolexplorer.NewExplorer(
			"http://localhost:3000", arklib.BitcoinRegTest,
			mempoolexplorer.WithPollInterval(time.Second),
		)
		require.NoError(t, err)
		boardingUtxos, err := explorer.GetUtxos([]string{boardingAddr.Address})
		require.NoError(t, err)
		require.NotEmpty(t, boardingUtxos)

		signingClosure, err := boardingAddr.CollaborativeClosure()
		require.NoError(t, err)
		require.NotNil(t, signingClosure)

		aliceUtxo := boardingUtxos[0]
		utxo := aliceUtxo.ToUtxo(
			arklib.RelativeLocktime{
				Type:  arklib.LocktimeTypeBlock,
				Value: uint32(info.BoardingExitDelay),
			},
			boardingAddr.Tapscripts,
			signingClosure,
		)

		// setup a random musig2 tree signer
		secKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)
		signerSession := tree.NewTreeSignerSession(secKey)

		intentId, err := alice.RegisterIntent(
			t.Context(),
			nil,
			[]clientlib.Utxo{utxo},
			nil,
			[]clientlib.Receiver{{
				Amount: aliceUtxo.Amount,
				To:     offchainAddr.Address,
			}},
			[]string{signerSession.GetPublicKey()},
		)
		require.NoError(t, err)

		var batchExpiry arklib.RelativeLocktime
		handler := &customBatchEventsHandler{
			onBatchStarted: func(ctx context.Context, event clientlib.BatchStartedEvent) (bool, time.Duration, error) {
				buf := sha256.Sum256([]byte(intentId))
				hashedIntentId := hex.EncodeToString(buf[:])

				if slices.Contains(event.HashedIntentIds, hashedIntentId) {
					err := aliceClient.ConfirmRegistration(ctx, intentId)
					batchExpiry = getBatchExpiryLocktime(uint32(event.BatchExpiry))
					return false, time.Duration(event.BatchExpiry) * time.Second, err
				}

				return true, -1, nil
			},
			onTreeSigningStarted: func(ctx context.Context, event clientlib.TreeSigningStartedEvent, vtxoTree *tree.TxTree) (bool, error) {
				myPubkey := signerSession.GetPublicKey()
				if !slices.Contains(event.CosignersPubkeys, myPubkey) {
					return true, nil
				}

				signerPubKey := secKey.PubKey()

				sweepClosure := script.CSVMultisigClosure{
					MultisigClosure: script.MultisigClosure{
						PubKeys: []*btcec.PublicKey{signerPubKey},
					},
					Locktime: batchExpiry,
				}

				script, err := sweepClosure.Script()
				if err != nil {
					return false, err
				}

				commitmentTx, err := psbt.NewFromRawBytes(
					strings.NewReader(event.UnsignedCommitmentTx),
					true,
				)
				if err != nil {
					return false, err
				}

				batchOutput := commitmentTx.UnsignedTx.TxOut[0]
				batchOutputAmount := batchOutput.Value

				sweepTapLeaf := txscript.NewBaseTapLeaf(script)
				sweepTapTree := txscript.AssembleTaprootScriptTree(sweepTapLeaf)
				root := sweepTapTree.RootNode.TapHash()

				if err := signerSession.Init(
					root.CloneBytes(),
					batchOutputAmount,
					vtxoTree,
				); err != nil {
					return false, err
				}

				nonces, err := signerSession.GetNonces()
				if err != nil {
					return false, err
				}

				if err = aliceClient.SubmitTreeNonces(
					ctx,
					event.Id,
					signerSession.GetPublicKey(),
					nonces,
				); err != nil {
					return false, err
				}

				return false, nil
			},
			onTreeNoncesAggregated: func(ctx context.Context, event clientlib.TreeNoncesAggregatedEvent) (bool, error) {
				signerSession.SetAggregatedNonces(event.Nonces)

				sigs, err := signerSession.Sign()
				if err != nil {
					return false, err
				}

				err = aliceClient.SubmitTreeSignatures(
					ctx,
					event.Id,
					signerSession.GetPublicKey(),
					sigs,
				)
				return err == nil, err
			},
			onBatchFinalization: func(ctx context.Context, event clientlib.BatchFinalizationEvent, vtxoTree, connectorTree *tree.TxTree) ([]string, error) {
				commitmentPtx, err := psbt.NewFromRawBytes(strings.NewReader(event.Tx), true)
				if err != nil {
					return nil, err
				}

				// modify the prevout amount to create invalid signature
				commitmentPtx.Inputs[0].WitnessUtxo.Value = int64(aliceUtxo.Amount + 2000)

				encodedCommitmentTx, err := commitmentPtx.B64Encode()
				if err != nil {
					return nil, err
				}

				// sign the forfeit tx
				signedCommitmentTx, err := alice.SignTransaction(t.Context(), encodedCommitmentTx)
				if err != nil {
					return nil, err
				}

				if err := aliceClient.SubmitSignedForfeitTxs(
					ctx, []string{}, signedCommitmentTx,
				); err != nil {
					return nil, err
				}
				return []string{signedCommitmentTx}, nil
			},
		}

		cfgData, err := alice.GetConfigData(t.Context())
		require.NoError(t, err)
		require.NotNil(t, cfgData)

		_, err = joinBatchBounded(t.Context(), batchsession.JoinBatchArgs{
			BaseArgs: batchsession.BaseArgs{
				SignTx:        alice.SignTransaction,
				BoardingUtxos: []clientlib.Utxo{utxo},
				Outputs: []clientlib.Receiver{{
					To:     offchainAddr.Address,
					Amount: aliceUtxo.Amount,
				}},
			},
			TreeSigners:  []tree.SignerSession{signerSession},
			IntentId:     intentId,
			Client:       aliceClient,
			ServerParams: *cfgData,
		}, batchsession.WithHandler(handler))

		// next settle should fail because the forfeit txs have not been submitted
		_, err = settleBounded(t.Context(), alice)
		require.Error(t, err)
	})

	t.Run("manual ban bans without reaching the threshold", func(t *testing.T) {
		alice := setupClientWallet(t)

		// raise the ban threshold above the single conviction this test
		// creates, so only a manual ban can ban the script on its own
		threshold, err := getBanThreshold()
		require.NoError(t, err)
		t.Cleanup(func() {
			require.NoError(t, updateBanThreshold(threshold))
		})
		require.NoError(t, updateBanThreshold(3))

		// faucet the alice's wallet
		_, aliceAddr, _, err := alice.Receive(t.Context())
		require.NoError(t, err)
		aliceVtxo := faucetOffchain(t, alice, 0.001)

		require.NoError(t, banScript(aliceVtxo.Script, "e2e manual ban"))

		_, err = settleBounded(t.Context(), alice)
		require.ErrorContains(t, err, "VTXO_BANNED")

		_, err = sendOffChainBounded(t.Context(), alice, []clientlib.Receiver{{
			Amount: aliceVtxo.Amount,
			To:     aliceAddr.Address,
		}})
		require.ErrorContains(t, err, "VTXO_BANNED")
	})
}

// TestUnauthenticatedCosignerSubmission checks that the operator refuses tree nonces and
// signatures submitted for a cosigner pubkey the caller does not control. Both endpoints
// are whitelisted, and the live store only checks the pubkey is registered for the round.
// Mallory learns alice's pubkey from the CosignersPubkeys list every participant receives.
func TestUnauthenticatedCosignerSubmission(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	// nonces first: this subtest bans nobody, so it cannot poison the one after it
	t.Run("nonces", func(t *testing.T) {
		res := runCosignerOverwrite(t, overwriteNonces)

		require.True(t, res.forged, "mallory never reached signing, nothing was verified")
		require.NotEmpty(t, res.victims, "alice and mallory did not share a batch")

		require.Error(t, res.forgeErr,
			"operator accepted tree nonces for a cosigner pubkey mallory does not own")
		require.NoError(t, res.aliceErr, "alice's batch was broken by mallory's submission")
	})

	t.Run("signatures", func(t *testing.T) {
		res := runCosignerOverwrite(t, overwriteSignatures)

		require.True(t, res.forged, "mallory never reached signing, nothing was verified")
		require.NotEmpty(t, res.victims, "alice and mallory did not share a batch")

		require.Error(t, res.forgeErr,
			"operator accepted tree signatures for a cosigner pubkey mallory does not own")
		require.NoError(t, res.aliceErr, "alice's batch was broken by mallory's submission")

		// alice was correct throughout, so a ban can only come from the overwrite
		aliceBanned := bannedFor(res.convictions, res.aliceScript, crimeBadMusig2Sig)
		require.False(t, aliceBanned, "alice was banned over a signature mallory overwrote")
	})
}

// TestFee tests the fee calculation for the onboarding and settlement of the funds.
// It first updates the 4 fee programs for intents.
func TestFee(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	preserveIntentFees(t)

	fees := intentFees{
		// for input: free in case of recoverable or note, 1% of the amount otherwise
		// for output: 200 satoshis for onchain output, 0 for vtxo output
		IntentOffchainInputFeeProgram:  "inputType == 'note' || inputType == 'recoverable' ? 0.0 : amount*0.01",
		IntentOnchainInputFeeProgram:   "0.01 * amount",
		IntentOffchainOutputFeeProgram: "0.0",
		IntentOnchainOutputFeeProgram:  "200.0",
	}

	err := updateIntentFees(fees)
	require.NoError(t, err)

	ctx := t.Context()
	alice := setupClientWallet(t)
	bob := setupClientWallet(t)

	_, aliceOffchainAddr, aliceBoardingAddr, err := alice.Receive(ctx)
	require.NoError(t, err)
	_, bobOffchainAddr, bobBoardingAddr, err := bob.Receive(ctx)
	require.NoError(t, err)

	// Faucet Alice and Bob boarding addresses
	faucetOnchainAndWait(t, aliceBoardingAddr.Address, 0.00021)
	faucetOnchainAndWait(t, bobBoardingAddr.Address, 0.00021)

	aliceBalance, err := alice.Balance(t.Context())
	require.NoError(t, err)
	require.NotNil(t, aliceBalance)
	require.Zero(t, int(aliceBalance.OffchainBalance.Total))
	require.Zero(t, int(aliceBalance.OnchainBalance.SpendableAmount))
	require.NotEmpty(t, aliceBalance.OnchainBalance.LockedAmount)
	require.NotZero(t, int(aliceBalance.OnchainBalance.LockedAmount[0].Amount))

	bobBalance, err := bob.Balance(t.Context())
	require.NoError(t, err)
	require.NotNil(t, bobBalance)
	require.Zero(t, int(bobBalance.OffchainBalance.Total))
	require.Empty(t, int(bobBalance.OnchainBalance.SpendableAmount))
	require.NotEmpty(t, bobBalance.OnchainBalance.LockedAmount)
	require.NotZero(t, int(bobBalance.OnchainBalance.LockedAmount[0].Amount))

	wg := &sync.WaitGroup{}
	wg.Add(4)

	// They join the same batch to settle their funds
	var aliceIncomingErr, bobIncomingErr error
	var aliceIncomingFunds, bobIncomingFunds []clientlib.Vtxo
	go func() {
		aliceIncomingFunds, aliceIncomingErr = notifyIncomingFunds(
			ctx, alice, aliceOffchainAddr.Address,
		)
		wg.Done()
	}()
	go func() {
		bobIncomingFunds, bobIncomingErr = notifyIncomingFunds(ctx, bob, bobOffchainAddr.Address)
		wg.Done()
	}()

	var aliceBatchRes, bobBatchRes *batchsession.BatchTxRes
	var aliceBatchErr, bobBatchErr error
	go func() {
		aliceBatchRes, aliceBatchErr = settleBounded(ctx, alice)
		wg.Done()
	}()
	go func() {
		bobBatchRes, bobBatchErr = settleBounded(ctx, bob)
		wg.Done()
	}()

	wg.Wait()

	require.NoError(t, aliceIncomingErr)
	require.NotEmpty(t, aliceIncomingFunds)
	require.Len(t, aliceIncomingFunds, 1)
	require.NoError(t, bobIncomingErr)
	require.NotEmpty(t, bobIncomingFunds)
	require.Len(t, bobIncomingFunds, 1)
	require.NoError(t, aliceBatchErr)
	require.NoError(t, bobBatchErr)
	require.NotNil(t, aliceBatchRes)
	require.NotNil(t, bobBatchRes)
	require.NotEmpty(t, aliceBatchRes.CommitmentTxid)
	require.Equal(t, aliceBatchRes.CommitmentTxid, bobBatchRes.CommitmentTxid)

	aliceFirstVtxo := aliceIncomingFunds[0]
	bobFirstVtxo := bobIncomingFunds[0]

	// 21000 - 1% of 21000 = 20790
	require.Equal(t, 20790, int(aliceFirstVtxo.Amount))
	require.Equal(t, 20790, int(bobFirstVtxo.Amount))

	waitForOffchainBalance(t, alice, 1)

	aliceBalance, err = alice.Balance(t.Context())
	require.NoError(t, err)
	require.NotNil(t, aliceBalance)

	waitForOffchainBalance(t, bob, 1)

	bobBalance, err = bob.Balance(t.Context())
	require.NoError(t, err)
	require.NotNil(t, bobBalance)

	time.Sleep(5 * time.Second)

	// Alice and Bob refresh their VTXOs by joining another batch together
	wg.Add(4)

	go func() {
		aliceIncomingFunds, aliceIncomingErr = notifyIncomingFunds(
			ctx, alice, aliceOffchainAddr.Address,
		)
		wg.Done()
	}()
	go func() {
		bobIncomingFunds, bobIncomingErr = notifyIncomingFunds(ctx, bob, bobOffchainAddr.Address)
		wg.Done()
	}()

	go func() {
		aliceBatchRes, aliceBatchErr = settleBounded(ctx, alice)
		wg.Done()
	}()
	go func() {
		bobBatchRes, bobBatchErr = settleBounded(ctx, bob)
		wg.Done()
	}()

	wg.Wait()
	waitForVtxosInIndexer(t, bob, bobIncomingFunds...)

	require.NoError(t, aliceIncomingErr)
	require.NoError(t, bobIncomingErr)
	require.NotEmpty(t, aliceIncomingFunds)
	require.Len(t, aliceIncomingFunds, 1)
	require.NotEmpty(t, bobIncomingFunds)
	require.Len(t, bobIncomingFunds, 1)
	require.NoError(t, aliceBatchErr)
	require.NoError(t, bobBatchErr)

	aliceSecondVtxo := aliceIncomingFunds[0]
	bobSecondVtxo := bobIncomingFunds[0]

	// 20790 - 1% of 20790 = 20582
	require.Equal(t, 20582, int(aliceSecondVtxo.Amount))
	require.Equal(t, 20582, int(bobSecondVtxo.Amount))

	require.NotNil(t, aliceBatchRes)
	require.NotEmpty(t, aliceBatchRes.CommitmentTxid)
	require.NotNil(t, bobBatchRes)
	require.Equal(t, aliceBatchRes.CommitmentTxid, bobBatchRes.CommitmentTxid)

	waitForOffchainBalance(t, alice, 1)

	aliceBalance, err = alice.Balance(t.Context())
	require.NoError(t, err)
	require.NotNil(t, aliceBalance)
	require.Zero(t, int(aliceBalance.OnchainBalance.SpendableAmount))
	require.Empty(t, aliceBalance.OnchainBalance.LockedAmount)

	waitForOffchainBalance(t, bob, 1)

	bobBalance, err = bob.Balance(t.Context())
	require.NoError(t, err)
	require.NotNil(t, bobBalance)
	require.Zero(t, int(bobBalance.OnchainBalance.SpendableAmount))
	require.Empty(t, bobBalance.OnchainBalance.LockedAmount)
}

func TestCollectedFees(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	// Record timestamp before any rounds so every round in this test falls
	// inside the query window.
	startTime := time.Now().Unix()

	// Save and clear fees so the funding round (faucetOffchain) doesn't
	// collect fees — only the final settle round should.
	preserveIntentFees(t)

	require.NoError(t, clearIntentFees())

	ctx := t.Context()
	alice := setupClientWallet(t)
	bob := setupClientWallet(t)

	_, aliceOffchainAddr, aliceBoardingAddr, err := alice.Receive(ctx)
	require.NoError(t, err)
	_, bobOffchainAddr, _, err := bob.Receive(ctx)
	require.NoError(t, err)

	// Fund Alice onchain (no round triggered) and Bob offchain (round triggered,
	// but no fees configured yet so collected fees stay zero).
	faucetOnchainAndWait(t, aliceBoardingAddr.Address, 0.001)
	faucetOffchain(t, bob, 0.001)

	// Dump alice and bob seeds and restore the clients after updating the server params with
	// batch fees.
	aliceSeed, err := alice.Dump(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, aliceSeed)

	bobSeed, err := bob.Dump(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, bobSeed)

	// Configure 1% input fees so the next round generates non-zero collected fees.
	fees := intentFees{
		IntentOffchainInputFeeProgram:  "0.01 * amount",
		IntentOnchainInputFeeProgram:   "0.01 * amount",
		IntentOffchainOutputFeeProgram: "0.0",
		IntentOnchainOutputFeeProgram:  "0.0",
	}
	err = updateIntentFees(fees)
	require.NoError(t, err)

	// Restore the clients with updated service params
	alice = setupClientWallet(t, aliceSeed)
	bob = setupClientWallet(t, bobSeed)

	// Alice (boarding / onchain input) and Bob (renewal / offchain input) settle together.
	wg := &sync.WaitGroup{}
	wg.Add(4)

	var aliceIncomingErr error
	go func() {
		_, aliceIncomingErr = notifyIncomingFunds(ctx, alice, aliceOffchainAddr.Address)
		wg.Done()
	}()

	var bobIncomingErr error
	go func() {
		_, bobIncomingErr = notifyIncomingFunds(ctx, bob, bobOffchainAddr.Address)
		wg.Done()
	}()

	var aliceSettleErr error
	go func() {
		_, aliceSettleErr = settleBounded(ctx, alice)
		wg.Done()
	}()

	var bobSettleErr error
	go func() {
		_, bobSettleErr = settleBounded(ctx, bob)
		wg.Done()
	}()

	wg.Wait()
	require.NoError(t, aliceIncomingErr)
	require.NoError(t, bobIncomingErr)
	require.NoError(t, aliceSettleErr)
	require.NoError(t, bobSettleErr)

	time.Sleep(time.Second)

	// Query collected fees for the window that includes our round.
	endTime := time.Now().Unix() + 10
	collectedFees, err := getCollectedFees(startTime-1, endTime)
	require.NoError(t, err)

	// Alice's boarding input: 100,000 sats × 1% = 1,000 sats
	// Bob's offchain input:   100,000 sats × 1% = 1,000 sats
	// Total expected: 2,000 sats
	require.Equal(t, 2000, int(collectedFees),
		"collected fees should equal sum of onchain and offchain input fees")

	// Query with a future window — should return zero.
	futureFees, err := getCollectedFees(endTime, 0)
	require.NoError(t, err)
	require.Zero(t, futureFees, "expected zero collected fees for future time range")
}

func TestAsset(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	// This test ensures that an asset vtxo can be issued, transfered and then refreshed
	t.Run("transfer and renew", func(t *testing.T) {
		ctx := t.Context()
		const supply = 5_000
		const transferAmount = 1_200

		alice := setupClientWallet(t)
		bob := setupClientWallet(t)

		wg := &sync.WaitGroup{}
		wg.Go(func() {
			faucetOffchain(t, alice, 0.002)
		})
		wg.Go(func() {
			faucetOffchain(t, bob, 0.001)
		})
		wg.Wait()

		res, err := alice.IssueAsset(ctx, supply, nil, nil)
		require.NoError(t, err)
		require.NotNil(t, res)
		require.NotEmpty(t, res.Txid)
		require.Len(t, res.IssuedAssets, 1)
		assetId := res.IssuedAssets[0].String()

		assetVtxos := waitForAssetVtxos(t, alice, assetId, 1)
		require.Len(t, assetVtxos[0].Assets, 1)
		requireVtxoHasAsset(t, assetVtxos[0], assetId, uint64(supply))
		require.Equal(t, res.Txid, assetVtxos[0].Txid)

		_, bobAddr, _, err := bob.Receive(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, bobAddr)

		sendRes, err := sendOffChainBounded(
			ctx, alice, []clientlib.Receiver{
				{To: bobAddr.Address, Amount: 400, Assets: []clientlib.Asset{
					{AssetId: assetId, Amount: transferAmount},
				}},
			},
		)
		require.NoError(t, err)

		receiverAssetVtxos := waitForAssetVtxos(t, bob, assetId, 1)
		require.Len(t, receiverAssetVtxos[0].Assets, 1)
		requireVtxoHasAsset(t, receiverAssetVtxos[0], assetId, uint64(transferAmount))

		// The indexer finds both holders without knowing their scripts. Its projection
		// updates asynchronously, so wait for the transfer outputs to replace the issuance.
		waitUntil(t, indexerWait, "the asset vtxos to update", func(ctx context.Context) error {
			resp, err := alice.Indexer().GetVtxos(
				ctx, clientlib.WithAssetIDs([]string{assetId}), clientlib.WithRenewableOnly(),
			)
			if err != nil {
				return err
			}
			assetVtxos = resp.Vtxos
			if len(assetVtxos) != 2 {
				return fmt.Errorf(
					"invalid number of vtxos fetched: expected 2, got %d", len(assetVtxos),
				)
			}
			for _, vtxo := range assetVtxos {
				if vtxo.Txid != sendRes.Txid {
					return fmt.Errorf(
						"invalid vtxo fetched: expected txid %s, got %s", sendRes.Txid, vtxo.Txid,
					)
				}
			}
			return nil
		})

		held := uint64(0)
		for _, vtxo := range assetVtxos {
			asset, found := findAssetInVtxo(vtxo, assetId)
			require.True(t, found)
			held += asset.Amount
		}
		require.Equal(t, uint64(supply), held)

		bobBalance, err := bob.Balance(ctx)
		require.NoError(t, err)
		require.NotNil(t, bobBalance)
		require.NotNil(t, bobBalance.AssetBalances)

		assetBalance, ok := bobBalance.AssetBalances[assetId]
		require.True(t, ok)
		require.Equal(t, int(assetBalance), int(transferAmount))

		var aliceErr, bobErr error
		wg = &sync.WaitGroup{}
		wg.Go(func() {
			_, aliceErr = settleBounded(ctx, alice)
		})
		wg.Go(func() {
			_, bobErr = settleBounded(ctx, bob)
		})

		wg.Wait()
		require.NoError(t, aliceErr)
		require.NoError(t, bobErr)

		// wait for the indexer to sync the vtxo table before reading the balance
		waitForAssetBalance(t, bob, assetId, transferAmount)

		bobBalanceAfterRenew, err := bob.Balance(ctx)
		require.NoError(t, err)

		assetBalanceAfterRenew, ok := bobBalanceAfterRenew.AssetBalances[assetId]
		require.True(t, ok)
		require.Equal(t, int(assetBalanceAfterRenew), int(transferAmount))

		require.Equal(t, int(assetBalance), int(assetBalanceAfterRenew))
	})

	// These tests ensure many type of issuances can done offchain
	t.Run("issuance", func(t *testing.T) {
		t.Run("without control asset", func(t *testing.T) {
			ctx := t.Context()
			alice := setupClientWallet(t)
			faucetOffchain(t, alice, 0.01)

			res, err := alice.IssueAsset(ctx, 1, nil, nil)
			require.NoError(t, err)
			require.NotNil(t, res)
			require.Len(t, res.IssuedAssets, 1)
		})

		t.Run("with new control asset", func(t *testing.T) {
			ctx := t.Context()
			alice := setupClientWallet(t)
			faucetOffchain(t, alice, 0.01)

			res, err := alice.IssueAsset(ctx, 1, clientlib.NewControlAsset{Amount: 1}, nil)
			require.NoError(t, err)
			require.NotNil(t, res)
			require.Len(t, res.IssuedAssets, 2)

			controlAssetId := res.IssuedAssets[0].String()
			assetId := res.IssuedAssets[1].String()
			require.NotEqual(t, controlAssetId, assetId)
		})

		t.Run("with existing control asset", func(t *testing.T) {
			ctx := t.Context()
			alice := setupClientWallet(t)
			faucetOffchain(t, alice, 0.01)

			// issue control asset
			res, err := alice.IssueAsset(ctx, 1, nil, nil)
			require.NoError(t, err)
			require.NotNil(t, res)
			require.Len(t, res.IssuedAssets, 1)
			controlAssetId := res.IssuedAssets[0].String()

			time.Sleep(3 * time.Second)

			// issue another asset	 with existing control asset
			res2, err := alice.IssueAsset(
				ctx,
				1,
				clientlib.ExistingControlAsset{Id: controlAssetId},
				nil,
			)
			require.NoError(t, err)
			require.NotNil(t, res2)
			require.Len(t, res2.IssuedAssets, 1)
			require.NotEqual(t, res.IssuedAssets[0].String(), res2.IssuedAssets[0].String())
		})
	})

	// This test ensures that an already issued asset can be reissued with the usage of its
	// control asset
	t.Run("reissuance", func(t *testing.T) {
		ctx := t.Context()

		alice := setupClientWallet(t)
		faucetOffchain(t, alice, 0.01)

		// issue an asset with a control asset
		res, err := alice.IssueAsset(ctx, 1, clientlib.NewControlAsset{Amount: 1}, nil)
		require.NoError(t, err)
		require.NotNil(t, res)
		require.Len(t, res.IssuedAssets, 2)

		controlAssetId := res.IssuedAssets[0].String()
		assetId := res.IssuedAssets[1].String()
		require.NotEqual(t, controlAssetId, assetId)

		controlVtxos := waitForAssetVtxos(t, alice, controlAssetId, 1)
		require.Len(
			t,
			controlVtxos[0].Assets,
			2,
		) // should hold both the control asset and the issued asset
		requireVtxoHasAsset(t, controlVtxos[0], controlAssetId, 1)
		requireVtxoHasAsset(t, controlVtxos[0], assetId, 1)

		_, err = alice.ReissueAsset(ctx, assetId, 1000)
		require.NoError(t, err)

		waitForAssetVtxos(t, alice, assetId, 2)
	})

	// This test ensures that an asset can be burned for any given amount
	t.Run("burn", func(t *testing.T) {
		ctx := t.Context()

		alice := setupClientWallet(t)
		faucetOffchain(t, alice, 0.01)

		res, err := alice.IssueAsset(ctx, 5000, nil, nil)
		require.NoError(t, err)
		require.NotNil(t, res)
		require.Len(t, res.IssuedAssets, 1)
		assetId := res.IssuedAssets[0].String()

		assetVtxos := waitForAssetVtxos(t, alice, assetId, 1)
		require.Len(t, assetVtxos[0].Assets, 1)
		requireVtxoHasAsset(t, assetVtxos[0], assetId, 5000)

		_, err = alice.BurnAsset(ctx, assetId, 1500)
		require.NoError(t, err)

		assetVtxos = waitForAssetVtxos(t, alice, assetId, 1)
		require.Len(t, assetVtxos[0].Assets, 1)
		requireVtxoHasAsset(t, assetVtxos[0], assetId, 3500)
	})

	// This test ensures that Alice can unroll her asset vtxos onchain
	t.Run("unroll", func(t *testing.T) {
		ctx := t.Context()
		alice := setupClientWallet(t)

		// Fund the client with the exact amount needed for an issuance to not create any change
		faucetOffchain(t, alice, 0.00000330)

		supply := uint64(6_000)
		res, err := alice.IssueAsset(ctx, supply, nil, nil)
		require.NoError(t, err)
		require.NotNil(t, res)
		require.Len(t, res.IssuedAssets, 1)
		assetId := res.IssuedAssets[0].String()

		time.Sleep(3 * time.Second)

		assetVtxos, spentVtxos, err := alice.ListVtxos(ctx)
		require.NoError(t, err)
		require.Len(t, spentVtxos, 1)
		require.Len(t, assetVtxos, 1)
		require.Len(t, assetVtxos[0].Assets, 1)
		requireVtxoHasAsset(t, assetVtxos[0], assetId, supply)
		require.Equal(t, res.Txid, assetVtxos[0].Txid)

		// Fund alice's onchain address to cover network fees for the unroll
		onchainAddr, _, _, err := alice.Receive(ctx)
		require.NoError(t, err)

		faucetOnchainAndWait(t, onchainAddr, 0.01)

		unrollRes, err := alice.Unroll(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, unrollRes)

		// Generate a block to confirm the leaf tx just unrolled and make the server react by
		// broadcasting the checkpoint tx that spent the vtxo offchain
		err = generateBlocks(1)
		require.NoError(t, err)
		time.Sleep(5 * time.Second)
		// Generate another block to confirm the checkpoint tx so that alice can unroll her asset
		// vtxo
		err = generateBlocks(1)
		require.NoError(t, err)
		time.Sleep(5 * time.Second)

		// Finish the unroll and broadcast the ark issuance tx
		unrollRes, err = alice.Unroll(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, unrollRes)

		// Generate a block to confirm the issuance tx onchain
		err = generateBlocks(1)
		require.NoError(t, err)

		// alice vtxos should have been unrolled
		waitUntil(t, serverWait, "alice's vtxos to be unrolled", func(ctx context.Context) error {
			spendable, _, err := alice.ListVtxos(ctx)
			if err != nil {
				return err
			}
			if len(spendable) != 0 {
				return fmt.Errorf("%d vtxo(s) still spendable", len(spendable))
			}
			return nil
		})

		spendableVtxos, spentVtxos, err := alice.ListVtxos(ctx)
		require.NoError(t, err)
		require.Empty(t, spendableVtxos)
		require.Len(t, spentVtxos, 2)
		require.True(t, spentVtxos[0].Unrolled)

		aliceBalance, err := alice.Balance(ctx)
		require.NoError(t, err)

		_, ok := aliceBalance.AssetBalances[assetId]
		require.False(t, ok)
	})

	// This test ensures that an offchain tx can have both a regular asset output
	// and a subdust output (multiple OP_RETURN in the same tx)
	t.Run("asset and subdust", func(t *testing.T) {
		ctx := t.Context()

		alice := setupClientWallet(t)
		bob := setupClientWallet(t)

		faucetOffchain(t, alice, 0.002)

		res, err := alice.IssueAsset(ctx, 5_000, nil, nil)
		require.NoError(t, err)
		assetId := res.IssuedAssets[0].String()

		time.Sleep(3 * time.Second)

		_, bobAddr, _, err := bob.Receive(ctx)
		require.NoError(t, err)

		// tx with a regular asset output greater than dust + a subdust output
		_, err = sendOffChainBounded(ctx, alice, []clientlib.Receiver{
			{To: bobAddr.Address, Amount: 400, Assets: []clientlib.Asset{
				{AssetId: assetId, Amount: 1_200},
			}},
			{To: bobAddr.Address, Amount: 100},
		})
		require.NoError(t, err)

		bobAssetVtxos := waitForAssetVtxos(t, bob, assetId, 1)
		requireVtxoHasAsset(t, bobAssetVtxos[0], assetId, 1_200)
	})

	// This test ensures that an asset on a subdust output survives settlement
	t.Run("asset subdust settle", func(t *testing.T) {
		ctx := t.Context()

		alice := setupClientWallet(t)
		bob := setupClientWallet(t)

		faucetOffchain(t, alice, 0.002)

		res, err := alice.IssueAsset(ctx, 5_000, nil, nil)
		require.NoError(t, err)
		assetId := res.IssuedAssets[0].String()

		time.Sleep(3 * time.Second)

		_, bobAddr, _, err := bob.Receive(ctx)
		require.NoError(t, err)

		// send asset to Bob with a subdust sat amount (100 sats)
		_, err = sendOffChainBounded(ctx, alice, []clientlib.Receiver{{
			To: bobAddr.Address, Amount: 100,
			Assets: []clientlib.Asset{{AssetId: assetId, Amount: 1_200}},
		}})
		require.NoError(t, err)

		time.Sleep(3 * time.Second)

		requireVtxoHasAsset(t, listVtxosWithAsset(t, bob, assetId)[0], assetId, 1_200)

		// send more to bob so he can settle
		wg := &sync.WaitGroup{}
		wg.Add(1)
		var incomingErr error
		go func() {
			_, incomingErr = notifyIncomingFunds(ctx, bob, bobAddr.Address)
			wg.Done()
		}()

		_, err = sendOffChainBounded(ctx, alice, []clientlib.Receiver{{
			To: bobAddr.Address, Amount: 1000,
		}})
		require.NoError(t, err)

		wg.Wait()
		require.NoError(t, incomingErr)
		time.Sleep(time.Second)

		var aliceErr, bobErr error
		wg = &sync.WaitGroup{}
		wg.Go(func() { _, aliceErr = settleBounded(ctx, alice) })
		wg.Go(func() { _, bobErr = settleBounded(ctx, bob) })
		wg.Wait()
		require.NoError(t, aliceErr)
		require.NoError(t, bobErr)

		// asset must survive settlement
		waitForAssetBalance(t, bob, assetId, 1_200)

		bobBalance, err := bob.Balance(ctx)
		require.NoError(t, err)
		assetBalance, ok := bobBalance.AssetBalances[assetId]
		require.True(t, ok)
		require.Equal(t, 1_200, int(assetBalance))
	})
}

func TestGetAssetQueryChurn(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	ctx := t.Context()

	const supply = 200
	// join a batch after n offchain sends
	const batchInterval = 10
	const assetQueryWorkers = 4

	alice := setupClientWallet(t)
	bob := setupClientWallet(t)

	faucetOffchain(t, alice, 0.002)
	faucetOffchain(t, bob, 0.002)

	_, aliceOffchainAddr, _, err := alice.Receive(ctx)
	require.NoError(t, err)
	aliceOffchainAddrDecoded, err := arklib.DecodeAddressV0(aliceOffchainAddr.Address)
	require.NoError(t, err)
	aliceP2TR, err := script.P2TRScript(aliceOffchainAddrDecoded.VtxoTapKey)
	require.NoError(t, err)
	aliceP2TRStr := hex.EncodeToString(aliceP2TR)

	_, bobOffchainAddr, _, err := bob.Receive(ctx)
	require.NoError(t, err)
	bobOffchainAddrDecoded, err := arklib.DecodeAddressV0(bobOffchainAddr.Address)
	require.NoError(t, err)
	bobP2TR, err := script.P2TRScript(bobOffchainAddrDecoded.VtxoTapKey)
	require.NoError(t, err)
	bobP2TRStr := hex.EncodeToString(bobP2TR)

	_, aliceEvtCh, closeFn, err := alice.Indexer().NewSubscription(ctx, []string{aliceP2TRStr})
	require.NoError(t, err)
	defer closeFn()

	_, bobEvtCh, closeFn, err := bob.Indexer().NewSubscription(ctx, []string{bobP2TRStr})
	require.NoError(t, err)
	defer closeFn()

	// Generous upper bound rather than a delay: a settle spans at least one
	// batch session (ARKD_SESSION_DURATION), and two clients settling
	// concurrently while the churn workers hammer the indexer can span more
	// than one.
	recvVtxosTimeout := time.Second * 90

	var aliceRecvErr, bobRecvErr error

	wg := &sync.WaitGroup{}
	wg.Add(2)
	go func() {
		// expect 1 asset vtxo + change vtxo
		_, aliceRecvErr = waitForVTXOs(aliceEvtCh, 2, recvVtxosTimeout)
		wg.Done()
	}()
	go func() {
		// expect 1 asset vtxo + change vtxo
		_, bobRecvErr = waitForVTXOs(bobEvtCh, 2, recvVtxosTimeout)
		wg.Done()
	}()

	res, err := alice.IssueAsset(ctx, supply, nil, nil)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.NotEmpty(t, res.Txid)
	require.Len(t, res.IssuedAssets, 1)
	aliceAssetID := res.IssuedAssets[0].String()

	res, err = bob.IssueAsset(ctx, supply, nil, nil)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.NotEmpty(t, res.Txid)
	require.Len(t, res.IssuedAssets, 1)
	bobAssetID := res.IssuedAssets[0].String()

	wg.Wait()

	require.NoError(t, aliceRecvErr)
	require.NoError(t, bobRecvErr)

	time.Sleep(2 * time.Second)

	stressCtx, cancelStress := context.WithCancel(ctx)
	errCh := make(chan error, assetQueryWorkers)
	var canceledAssetCalls atomic.Int64

	assetTargets := []struct {
		client  wallet.Wallet
		assetID string
	}{
		{client: alice, assetID: aliceAssetID},
		{client: bob, assetID: bobAssetID},
	}

	assetQueryWG := &sync.WaitGroup{}
	assetQueryWG.Add(assetQueryWorkers)
	for i := range assetQueryWorkers {
		// repeatedly issue and cancel GetAsset query requests
		go func(workerID int) {
			defer assetQueryWG.Done()

			// staggered start
			time.Sleep(time.Duration(workerID) * time.Millisecond)

			target := assetTargets[workerID%len(assetTargets)]
			for stressCtx.Err() == nil {
				callCtx, cancel := context.WithTimeout(stressCtx, 50*time.Millisecond)
				done := make(chan error, 1)
				go func() {
					_, getAssetErr := target.client.Indexer().GetAsset(callCtx, target.assetID)
					done <- getAssetErr
				}()

				time.Sleep(3 * time.Millisecond)
				cancel()

				getAssetErr := <-done
				if getAssetErr != nil {
					if st, ok := status.FromError(getAssetErr); ok {
						switch st.Code() {
						case codes.Canceled, codes.DeadlineExceeded:
							canceledAssetCalls.Add(1)
							continue
						case codes.Internal:
							errMsg := strings.ToLower(st.Message())
							if strings.Contains(errMsg, "context") {
								canceledAssetCalls.Add(1)
								continue
							}
						}
					}

					select {
					case errCh <- fmt.Errorf("asset query worker %d: %w", workerID, getAssetErr):
					default:
					}
					return
				}
			}
		}(i)
	}
	defer func() {
		cancelStress()
		assetQueryWG.Wait()
	}()

	var aliceSendErr, bobSendErr error
	var aliceSendRes, bobSendRes *wallet.SendOffChainRes
	var aliceRecvd, bobRecvd []clientlib.Vtxo

	for i := range supply {
		completed := i + 1

		sendWg := &sync.WaitGroup{}
		sendWg.Add(2)
		recvWg := &sync.WaitGroup{}
		recvWg.Add(2)

		go func() {
			// expect 1 asset from bob + change vtxo
			aliceRecvd, aliceRecvErr = waitForVTXOs(aliceEvtCh, 2, recvVtxosTimeout)
			recvWg.Done()
		}()
		go func() {
			// expect 1 asset from alice + change vtxo
			bobRecvd, bobRecvErr = waitForVTXOs(bobEvtCh, 2, recvVtxosTimeout)
			recvWg.Done()
		}()
		go func() {
			aliceSendRes, aliceSendErr = sendOffChainBounded(ctx, alice, []clientlib.Receiver{{
				To:     bobOffchainAddr.Address,
				Amount: 330,
				Assets: []clientlib.Asset{{
					AssetId: aliceAssetID,
					Amount:  1,
				}},
			}})
			sendWg.Done()
		}()
		go func() {
			bobSendRes, bobSendErr = sendOffChainBounded(ctx, bob, []clientlib.Receiver{{
				To:     aliceOffchainAddr.Address,
				Amount: 330,
				Assets: []clientlib.Asset{{
					AssetId: bobAssetID,
					Amount:  1,
				}},
			}})
			sendWg.Done()
		}()

		sendWg.Wait()
		require.NoErrorf(t, aliceSendErr, "send %d/%d failed", completed, supply)
		require.NoErrorf(t, bobSendErr, "send %d/%d failed", completed, supply)

		recvWg.Wait()
		require.NoError(t, aliceRecvErr, "receiving vtxos for send %s %d/%d failed",
			aliceSendRes.Txid, completed, supply)
		require.NoError(t, bobRecvErr, "receiving vtxos for send %s %d/%d failed",
			bobSendRes.Txid, completed, supply)

		outpoints := make([]clientlib.Outpoint, 0)
		spentVtxos := make([]clientlib.Outpoint, 0)
		unspentVtxos := make([]clientlib.Outpoint, 0)
		for _, input := range aliceSendRes.Inputs {
			outpoints = append(outpoints, input.Outpoint)
			spentVtxos = append(spentVtxos, input.Outpoint)
		}
		for _, input := range bobSendRes.Inputs {
			outpoints = append(outpoints, input.Outpoint)
			spentVtxos = append(spentVtxos, input.Outpoint)
		}
		for _, output := range aliceRecvd {
			outpoints = append(outpoints, output.Outpoint)
			unspentVtxos = append(unspentVtxos, output.Outpoint)
		}
		for _, output := range bobRecvd {
			outpoints = append(outpoints, output.Outpoint)
			unspentVtxos = append(unspentVtxos, output.Outpoint)
		}

		dbVtxos := make(map[clientlib.Outpoint]clientlib.Vtxo)
		vtxosInDBDeadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(vtxosInDBDeadline) {
			res, err := alice.Indexer().
				GetVtxos(ctx, clientlib.WithOutpoints(outpoints))
			require.NoError(t, err)

			if len(res.Vtxos) == len(outpoints) {
				vtxos := res.Vtxos
				for _, v := range vtxos {
					dbVtxos[v.Outpoint] = v
				}

				allSpent := true
				for _, spent := range spentVtxos {
					allSpent = allSpent && dbVtxos[spent].Spent
				}

				allPreconf := true
				for _, unspent := range unspentVtxos {
					allPreconf = allPreconf && dbVtxos[unspent].Preconfirmed
				}

				if allSpent && allPreconf {
					break
				}
			}

			time.Sleep(100 * time.Millisecond)
		}

		require.Len(t, dbVtxos, len(outpoints), "failed to find all sent/received vtxos in db")

		for _, spent := range spentVtxos {
			require.Truef(t, dbVtxos[spent].Spent, "failed to update spent vtxo in db: %s", spent)
		}
		for _, unspent := range unspentVtxos {
			require.Falsef(t, dbVtxos[unspent].Spent, "failed to add new vtxo in db: %s", unspent)
			require.Truef(t, dbVtxos[unspent].Preconfirmed,
				"failed to add new vtxo in db: %s", unspent)
		}

		// start a batch after every batchInterval sends
		if completed%batchInterval == 0 {
			settleWg := &sync.WaitGroup{}
			settleWg.Add(4)

			var aliceSettleErr, bobSettleErr error
			var aliceSettleRes, bobSettleRes *wallet.SettleRes
			go func() {
				// expect 1 new batch vtxo
				_, aliceRecvErr = waitForVTXOs(aliceEvtCh, 1, recvVtxosTimeout)
				settleWg.Done()
			}()
			go func() {
				// expect 1 new batch vtxo
				_, bobRecvErr = waitForVTXOs(bobEvtCh, 1, recvVtxosTimeout)
				settleWg.Done()
			}()
			go func() {
				aliceSettleRes, aliceSettleErr = settleBounded(ctx, alice)
				settleWg.Done()
			}()
			go func() {
				bobSettleRes, bobSettleErr = settleBounded(ctx, bob)
				settleWg.Done()
			}()
			settleWg.Wait()

			require.NoError(t, aliceRecvErr)
			require.NoError(t, bobRecvErr)
			require.NoError(t, aliceSettleErr)
			require.NoError(t, bobSettleErr)

			// ensure rounds were written to the DB
			batchInDbDeadline := time.Now().Add(10 * time.Second)
			outpoints := make([]clientlib.Outpoint, 0)
			for _, v := range aliceSettleRes.VtxoInputs {
				outpoints = append(outpoints, v.Outpoint)
			}

			var aliceCtx, bobCtx *clientlib.CommitmentTx
			var aliceGetCtxErr, bobGetCtxErr error
			for time.Now().Before(batchInDbDeadline) {
				aliceCtx, aliceGetCtxErr = alice.Indexer().
					GetCommitmentTx(ctx, aliceSettleRes.CommitmentTxid)
				bobCtx, bobGetCtxErr = bob.Indexer().
					GetCommitmentTx(ctx, bobSettleRes.CommitmentTxid)

				dbVtxos, err := alice.Indexer().GetVtxos(
					ctx,
					clientlib.WithOutpoints(outpoints),
					clientlib.WithSpentOnly(),
				)
				require.NoError(t, err)

				if aliceGetCtxErr == nil &&
					bobGetCtxErr == nil &&
					len(dbVtxos.Vtxos) == len(outpoints) {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			require.NoError(t, aliceGetCtxErr)
			require.Len(t, aliceCtx.Batches, 1, "failed to update completed round in database")
			require.NoError(t, bobGetCtxErr)
			require.Len(t, bobCtx.Batches, 1, "failed to update completed round in database")
			t.Logf("completed %d/%d offchain sends and batch %d/%d",
				completed, supply, completed/batchInterval, supply/batchInterval)
		}
	}

	cancelStress()
	assetQueryWG.Wait()
	cancelledQueries := canceledAssetCalls.Load()
	require.Greater(t, cancelledQueries, int64(0))

	t.Logf("cancelled query count: %d", cancelledQueries)

	for {
		select {
		case runErr := <-errCh:
			require.NoError(t, runErr)
		default:
			return
		}
	}
}

// TestTxListenerChurn verifies that the gRPC transaction stream fanout is
// resilient to subscription churn. It runs three concurrent activities:
//
//  1. A "sentinel" stream that stays open for the full test duration and counts
//     every tx event it receives. If the server panics or the fanout breaks, the
//     sentinel's gRPC connection will error out and the assertions at the end
//     will catch it.
//  2. N churn workers that each open a tx stream, optionally read one event,
//     then immediately close the stream — repeating as fast as possible. This
//     simulates a DoS-style load on the subscribe/unsubscribe path.
//  3. A tx producer that periodically sends offchain payments so there is a
//     steady flow of events for the sentinel to observe.
//
// The test passes when the sentinel stream observes at least one event and
// reports no errors, proving the fanout survived the churn.
func TestTxListenerChurn(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	const (
		testDuration           = 30 * time.Second
		churnWorkers           = 8
		txProducerDelay        = 200 * time.Millisecond
		minimumTxEvents        = 1
		sendAmount      uint64 = 1000
		// The producer stops this far before the stress window closes so a
		// send is never in flight when the window expires.
		producerGrace = 3 * time.Second
		// Per-send budget. Generous: a healthy send completes in tens of
		// milliseconds, so this only bounds a genuinely stuck call.
		producerCallTimeout = 20 * time.Second
	)

	ctx := t.Context()

	// Bootstrap sender/receiver clients and fund sender for repeated tx production.
	sender := setupClientWallet(t)
	receiver := setupClientWallet(t)
	alice := setupClientWallet(t)
	aliceClient := alice.Client()

	faucetOffchain(t, sender, 0.01)

	stressCtx, cancel := context.WithTimeout(ctx, testDuration)
	t.Cleanup(cancel)

	var sentinelTxEvents atomic.Int64
	var sentinelErrors atomic.Int64
	var producedTxEvents atomic.Int64
	var retryableSubscribeErrors atomic.Int64
	sentinelDone := make(chan struct{})
	errCh := make(chan error, churnWorkers+8)

	reportErr := func(err error) {
		select {
		case errCh <- err:
		default:
		}
	}

	// The sentinel stream stays open for the full stress window and counts
	// tx events. Under heavy churn (especially in CI) the sentinel's own
	// connection can hit transient errors, so it reconnects rather than
	// giving up. A persistent failure (server crash) will prevent any
	// events from being observed, which the assertions below will catch.
	closeSentinelStream := func() {}
	go func() {
		defer close(sentinelDone)
		for {
			if stressCtx.Err() != nil {
				return
			}

			stream, closeStream, err := aliceClient.GetTransactionsStream(stressCtx)
			if err != nil {
				if stressCtx.Err() != nil {
					return
				}
				sentinelErrors.Add(1)
				time.Sleep(100 * time.Millisecond)
				continue
			}
			closeSentinelStream = closeStream

			for {
				select {
				case <-stressCtx.Done():
					return
				case ev, ok := <-stream:
					if !ok {
						goto reconnect
					}
					if ev.Err != nil {
						sentinelErrors.Add(1)
						goto reconnect
					}
					if ev.ArkTx != nil {
						sentinelTxEvents.Add(1)
					}
					if ev.CommitmentTx != nil {
						sentinelTxEvents.Add(1)
					}
				}
			}

		reconnect:
			closeStream()
			if stressCtx.Err() != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()

	var wg sync.WaitGroup

	// Launch churn workers. Each worker creates its own gRPC client, opens a
	// tx stream, waits up to 10ms, then tears it down — repeating for the
	// full stress window. This hammers the server's subscribe/unsubscribe
	// path with concurrent mutations to the listener map. Transient network
	// errors (port exhaustion, connection resets) are expected under this
	// load and are counted rather than treated as failures.
	wg.Add(churnWorkers)
	for i := range churnWorkers {
		go func(workerID int) {
			defer wg.Done()

			streamClient, err := grpcclient.NewClient(serverUrl, "")
			if err != nil {
				if stressCtx.Err() != nil {
					return
				}
				if isRetryableChurnError(err) {
					retryableSubscribeErrors.Add(1)
					time.Sleep(churnWorkerBackoff(workerID))
				} else {
					reportErr(fmt.Errorf("churn worker %d create client: %w", workerID, err))
					return
				}
			}
			defer func() {
				if streamClient != nil {
					streamClient.Close()
				}
			}()

			for {
				select {
				case <-stressCtx.Done():
					return
				default:
				}

				// Reconnect if the previous iteration tore down the client
				// due to a transient error.
				if streamClient == nil {
					streamClient, err = grpcclient.NewClient(serverUrl, "")
					if err != nil {
						if stressCtx.Err() != nil {
							return
						}
						if isRetryableChurnError(err) {
							retryableSubscribeErrors.Add(1)
							time.Sleep(churnWorkerBackoff(workerID))
							continue
						}
						reportErr(fmt.Errorf("churn worker %d create client: %w", workerID, err))
						return
					}
				}

				// Subscribe, optionally read one event, then immediately
				// close — this is the core churn action.
				churnStream, closeChurnStream, err := streamClient.GetTransactionsStream(stressCtx)
				if err != nil {
					if stressCtx.Err() != nil {
						return
					}
					if isRetryableChurnError(err) {
						retryableSubscribeErrors.Add(1)
						streamClient.Close()
						streamClient = nil
						time.Sleep(churnWorkerBackoff(workerID))
						continue
					}
					reportErr(fmt.Errorf("churn worker %d subscribe: %w", workerID, err))
					return
				}

				select {
				case <-stressCtx.Done():
				case <-time.After(10 * time.Millisecond):
				case <-churnStream:
				}

				closeChurnStream()
				time.Sleep(churnWorkerBackoff(workerID))
			}
		}(i)
	}

	// Produce a steady stream of offchain transactions while the churn
	// workers are running. Without real tx events flowing through the
	// fanout, the sentinel would have nothing to observe and the test
	// would be meaningless.
	// The producer runs on its own context, which ends before the stress
	// window, and gives every RPC its own budget. Passing the window context
	// straight into the RPCs meant the send in flight when the window expired
	// was always cancelled mid-call, and a cancelled send is indistinguishable
	// at errCh from a real failure of the fanout under test.
	producerCtx, stopProducer := context.WithTimeout(ctx, testDuration-producerGrace)
	t.Cleanup(stopProducer)

	var skippedSends atomic.Int64

	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(txProducerDelay)
		defer ticker.Stop()

		for {
			select {
			case <-producerCtx.Done():
				return
			case <-ticker.C:
			}

			callCtx, cancelCall := context.WithTimeout(ctx, producerCallTimeout)

			_, receiverOffchainAddr, _, err := receiver.Receive(callCtx)
			if err != nil {
				cancelCall()
				if producerCtx.Err() != nil {
					return
				}
				reportErr(fmt.Errorf("tx producer receive address: %w", err))
				return
			}

			res, err := sender.SendOffChain(callCtx, []clientlib.Receiver{{
				To:     receiverOffchainAddr.Address,
				Amount: sendAmount,
			}})
			cancelCall()

			if err != nil {
				if producerCtx.Err() != nil {
					return
				}
				// The producer outrunning its own wallet state is not a
				// fanout failure. Skip the tick; the assertions below still
				// require that sends got through overall.
				if isTransientProducerError(err) {
					skippedSends.Add(1)
					continue
				}
				reportErr(fmt.Errorf("tx producer send offchain: %w", err))
				return
			}
			if res.Txid == "" {
				reportErr(fmt.Errorf("tx producer got empty txid"))
				return
			}
			producedTxEvents.Add(1)
		}
	}()

	// Wait for the stress window to expire, then drain all goroutines and
	// close the sentinel stream.
	<-stressCtx.Done()
	wg.Wait()
	closeSentinelStream()
	<-sentinelDone

	// Drain the error channel — any non-retryable error from a churn
	// worker or the tx producer is a test failure.
	var firstRunErr error
	select {
	case runErr := <-errCh:
		firstRunErr = runErr
	default:
	}

	// The producer must have submitted events and the sentinel must have
	// observed them. Transient sentinel errors are tolerated (the sentinel
	// reconnects), but if the server truly crashed the sentinel would
	// never observe any events.
	require.GreaterOrEqual(
		t,
		producedTxEvents.Load(),
		int64(minimumTxEvents),
		"producer did not submit tx events during churn",
	)

	require.GreaterOrEqual(
		t,
		sentinelTxEvents.Load(),
		int64(minimumTxEvents),
		"sentinel subscription did not observe tx events during churn",
	)

	// Skipping a send on transient wallet state is tolerated, but it must stay the exception.
	require.Greater(
		t,
		producedTxEvents.Load(),
		skippedSends.Load(),
		"most producer sends were skipped on transient wallet state",
	)

	t.Logf(
		"produced %d tx events, sentinel observed %d, skipped %d sends on transient wallet state",
		producedTxEvents.Load(), sentinelTxEvents.Load(), skippedSends.Load(),
	)

	require.NoError(t, firstRunErr)

	for {
		select {
		case runErr := <-errCh:
			require.NoError(t, runErr)
		default:
			return
		}
	}
}

// TestEventListenerChurn is the event-stream counterpart of TestTxListenerChurn.
// Instead of offchain transactions, clients join batches to generate
// events. The structure mirrors the tx test:
//
//  1. A sentinel event stream stays open for the full duration and counts
//     batch-lifecycle events. A broken fanout will sever this stream.
//  2. N churn workers rapidly open/close event streams to stress the
//     subscribe/unsubscribe path.
//  3. A batch producer drives Settle+NotifyIncomingFunds across multiple
//     participants to generate a steady flow of events.
//
// The test passes when at least one batch completes, the sentinel observes
// events, and no sentinel errors are recorded.
func TestEventListenerChurn(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	const (
		testDuration      = 40 * time.Second
		churnWorkers      = 16
		participantsCount = 4
		producerLoopDelay = 250 * time.Millisecond
		roundTimeout      = 20 * time.Second
		minimumRounds     = 1
	)

	ctx := t.Context()

	// Set up multiple funded participants so that settlement rounds
	// produce real on-chain activity and event-stream events.
	sentinelClient := setupClientWallet(t)

	eventTransport := sentinelClient.Client()

	participants := make([]wallet.Wallet, 0, participantsCount)
	offchainAddrs := make([]string, 0, participantsCount)

	participants = append(participants, sentinelClient)
	for i := 1; i < participantsCount; i++ {
		participants = append(participants, setupClientWallet(t))
	}

	for _, participant := range participants {
		_, offchainAddr, _, err := participant.Receive(ctx)
		require.NoError(t, err)
		offchainAddrs = append(offchainAddrs, offchainAddr.Address)
		faucetOffchain(t, participant, 0.001)
	}

	stressCtx, cancel := context.WithTimeout(ctx, testDuration)
	t.Cleanup(cancel)

	var sentinelEvents atomic.Int64
	var sentinelErrors atomic.Int64
	var producedRounds atomic.Int64
	var retryableSubscribeErrors atomic.Int64
	sentinelDone := make(chan struct{})
	errCh := make(chan error, churnWorkers+8)

	reportErr := func(err error) {
		select {
		case errCh <- err:
		default:
		}
	}

	// The sentinel stream stays open for the full stress window and counts
	// events. Under heavy churn (especially in CI) the sentinel's own
	// connection can hit transient errors, so it reconnects rather than
	// giving up. A persistent failure (server crash) will prevent any
	// events from being observed, which the assertions below will catch.
	closeSentinelStream := func() {} // replaced on each (re)connect
	go func() {
		defer close(sentinelDone)
		for {
			if stressCtx.Err() != nil {
				return
			}

			sentinelStream, closeStream, err := eventTransport.GetEventStream(stressCtx, nil)
			if err != nil {
				if stressCtx.Err() != nil {
					return
				}
				sentinelErrors.Add(1)
				time.Sleep(100 * time.Millisecond)
				continue
			}
			closeSentinelStream = closeStream

			for {
				select {
				case <-stressCtx.Done():
					return
				case ev, ok := <-sentinelStream:
					if !ok {
						goto reconnect
					}
					if ev.Err != nil {
						sentinelErrors.Add(1)
						goto reconnect
					}
					if ev.Event == nil {
						continue
					}
					sentinelEvents.Add(1)
				}
			}

		reconnect:
			closeStream()
			if stressCtx.Err() != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()

	var wg sync.WaitGroup

	// Launch churn workers against the event stream. Same pattern as
	// TestTxListenerChurn's churn workers but targeting GetEventStream
	// instead of GetTransactionsStream. Each worker uses a short-lived
	// context (3s) per subscription so the server sees a mix of client-
	// initiated closes and context deadline cancellations.
	wg.Add(churnWorkers)
	for i := range churnWorkers {
		go func(workerID int) {
			defer wg.Done()

			streamClient, err := grpcclient.NewClient(serverUrl, "")
			if err != nil {
				if stressCtx.Err() != nil {
					return
				}
				if isRetryableChurnError(err) {
					retryableSubscribeErrors.Add(1)
					time.Sleep(churnWorkerBackoff(workerID))
				} else {
					reportErr(fmt.Errorf("churn worker %d create client: %w", workerID, err))
					return
				}
			}
			defer func() {
				if streamClient != nil {
					streamClient.Close()
				}
			}()

			for {
				select {
				case <-stressCtx.Done():
					return
				default:
				}

				// Reconnect after a transient error tore down the client.
				if streamClient == nil {
					streamClient, err = grpcclient.NewClient(serverUrl, "")
					if err != nil {
						if stressCtx.Err() != nil {
							return
						}
						if isRetryableChurnError(err) {
							retryableSubscribeErrors.Add(1)
							time.Sleep(churnWorkerBackoff(workerID))
							continue
						}
						reportErr(fmt.Errorf("churn worker %d create client: %w", workerID, err))
						return
					}
				}

				// Subscribe with a short deadline, optionally read one
				// event, then tear down — the core churn action.
				churnCtx, cancelChurn := context.WithTimeout(stressCtx, 3*time.Second)
				churnStream, closeChurnStream, err := streamClient.GetEventStream(churnCtx, nil)
				if err != nil {
					cancelChurn()
					if stressCtx.Err() != nil {
						return
					}
					if isRetryableChurnError(err) {
						retryableSubscribeErrors.Add(1)
						streamClient.Close()
						streamClient = nil
						time.Sleep(churnWorkerBackoff(workerID))
						continue
					}
					reportErr(fmt.Errorf("churn worker %d subscribe: %w", workerID, err))
					return
				}

				select {
				case <-stressCtx.Done():
				case <-time.After(10 * time.Millisecond):
				case <-churnStream:
				}

				closeChurnStream()
				cancelChurn()
				time.Sleep(churnWorkerBackoff(workerID))
			}
		}(i)
	}

	// Drive settlement rounds in a loop. Each iteration asks all
	// participants to Settle and NotifyIncomingFunds concurrently. A round
	// is counted as successful only if every participant settles with the
	// same commitment txid. Failed rounds (timeouts, mismatched txids) are
	// silently skipped — we only need at least one to succeed to prove the
	// event stream delivered events under churn.
	runRoundProducer := func() {
		defer wg.Done()

		for {
			if stressCtx.Err() != nil {
				return
			}

			roundCtx, cancelRound := context.WithTimeout(stressCtx, roundTimeout)
			notifyErrors := make([]error, len(participants))
			settleErrors := make([]error, len(participants))
			batchRes := make([]*batchsession.BatchTxRes, len(participants))

			// Kick off Settle + NotifyIncomingFunds for every participant
			// in parallel — this is what triggers event-stream events.
			roundWG := &sync.WaitGroup{}
			roundWG.Add(len(participants) * 2)
			for i := range participants {
				idx := i
				go func() {
					defer roundWG.Done()
					_, notifyErrors[idx] = notifyIncomingFunds(
						roundCtx, participants[idx], offchainAddrs[idx],
					)
				}()
				go func() {
					defer roundWG.Done()
					batchRes[idx], settleErrors[idx] = participants[idx].Settle(roundCtx)
				}()
			}

			roundDone := make(chan struct{})
			go func() {
				roundWG.Wait()
				close(roundDone)
			}()

			select {
			case <-roundDone:
			case <-time.After(roundTimeout + 2*time.Second):
				cancelRound()
				continue
			}
			cancelRound()

			if stressCtx.Err() != nil {
				return
			}

			for _, notifyErr := range notifyErrors {
				if notifyErr != nil {
					continue
				}
			}

			// Validate the round: all participants must have settled with
			// the same commitment txid.
			var expectedCommitmentTxid string
			roundOK := true
			for i, settleErr := range settleErrors {
				if settleErr != nil {
					roundOK = false
					break
				}
				if batchRes[i].CommitmentTxid == "" {
					roundOK = false
					break
				}
				if expectedCommitmentTxid == "" {
					expectedCommitmentTxid = batchRes[i].CommitmentTxid
					continue
				}
				if batchRes[i].CommitmentTxid != expectedCommitmentTxid {
					roundOK = false
					break
				}
			}

			if roundOK {
				producedRounds.Add(1)
			}

			select {
			case <-stressCtx.Done():
				return
			case <-time.After(producerLoopDelay):
			}
		}
	}
	wg.Add(1)
	go runRoundProducer()

	// Wait for the stress window to expire, then drain all goroutines and
	// close the sentinel stream.
	<-stressCtx.Done()
	wg.Wait()
	closeSentinelStream()
	<-sentinelDone

	// At least one round must have completed and the sentinel must have
	// observed events. Transient sentinel errors are tolerated (the
	// sentinel reconnects), but if the server truly crashed the sentinel
	// would never observe any events.
	require.GreaterOrEqual(
		t,
		producedRounds.Load(),
		int64(minimumRounds),
		"round producer did not complete rounds during churn",
	)

	require.Greater(
		t,
		sentinelEvents.Load(),
		int64(0),
		"sentinel event stream did not observe events during churn",
	)

	// Drain the error channel — any non-retryable error from a churn
	// worker is a test failure.
	for {
		select {
		case runErr := <-errCh:
			require.NoError(t, runErr)
		default:
			return
		}
	}
}

// TestDeprecatedSignerKey makes sure coins locked to a signer key that has
// been rotated out (moved to DEPRECATED_SIGNER_KEYS) can still be spent. We
// fund a VTXO and boarding utxos with the old signer key, rotate it to
// deprecated, then verify the old-key VTXO can still be settled and spent in an
// offchain transaction, and the old-key boarding utxo can still be settled; in
// all cases the server co-signs using the deprecated key the coin was locked
// to. Once the cutoff date has passed, both vtxo and boarding inputs locked to
// the old key must be rejected.
func TestDeprecatedSignerKey(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	const (
		oldSignerKey = "afcd3fa10f82a05fddc9574fdb13b3991b568e89cc39a72ba4401df8abef35f0"
		newSignerKey = "1111111111111111111111111111111111111111111111111111111111111111"
		sendAmount   = 10000
		// unix timestamp after which the deprecated key is no longer accepted
		cutoffDate = int64(33256915200) // 3023-11-04
	)
	ctx := t.Context()

	// Restore the old signer key without deprecated keys for other integration tests
	t.Cleanup(func() {
		require.NoError(t, recreateArkdSigner(oldSignerKey, ""))
	})

	alice := setupClientWallet(t)
	_, aliceOffchainAddr, aliceBoardingAddr, err := alice.Receive(ctx)
	require.NoError(t, err)

	bob := setupClientWallet(t)
	_, bobOffchainAddr, _, err := bob.Receive(ctx)
	require.NoError(t, err)

	// carol and dave are initialized before the rotation so their boarding
	// addresses embed the OLD signer key. Their boarding utxos are funded right
	// before being settled (in regtest the boarding exit path becomes available
	// within seconds, making older utxos not claimable anymore).
	carol := setupClientWallet(t)
	_, carolOffchainAddr, carolBoardingAddr, err := carol.Receive(ctx)
	require.NoError(t, err)

	dave := setupClientWallet(t)
	_, _, daveBoardingAddr, err := dave.Receive(ctx)
	require.NoError(t, err)

	faucetOnchainAndWait(t, aliceBoardingAddr.Address, 0.00021)

	// settle boarding utxo into a VTXO locked to the OLD signer pubkey
	commitmentTxid := settleVtxo(t, ctx, alice, aliceOffchainAddr.Address)
	waitForOutspendsIndexed(t, testExplorer, commitmentTxid, 0)
	require.NoError(t, generateBlocks(1))

	balBefore, err := alice.Balance(ctx)
	require.NoError(t, err)
	require.NotZero(t, int(balBefore.OffchainBalance.Total))

	// rotate: new key current, old key deprecated with a cutoff date
	require.NoError(t, recreateArkdSigner(
		newSignerKey, fmt.Sprintf("%s:%d", oldSignerKey, cutoffDate),
	))

	// the public GetInfo endpoint must expose the old key as a deprecated signer
	// along with its cutoff date
	oldKeyBytes, err := hex.DecodeString(oldSignerKey)
	require.NoError(t, err)
	_, oldPubkey := btcec.PrivKeyFromBytes(oldKeyBytes)
	expectedDeprecated := hex.EncodeToString(oldPubkey.SerializeCompressed())

	newKeyBytes, err := hex.DecodeString(newSignerKey)
	require.NoError(t, err)
	_, newPubkey := btcec.PrivKeyFromBytes(newKeyBytes)
	expectedSigner := hex.EncodeToString(newPubkey.SerializeCompressed())

	info, err := alice.Client().GetInfo(ctx)
	require.NoError(t, err)
	require.Equal(t, expectedSigner, info.SignerPubKey)
	cutoffDates := make(map[string]int64, len(info.DeprecatedSignerPubKeys))
	for _, s := range info.DeprecatedSignerPubKeys {
		cutoffDates[s.PubKey] = s.CutoffDate
	}
	require.Contains(t, cutoffDates, expectedDeprecated)
	require.Equal(t, cutoffDate, cutoffDates[expectedDeprecated])

	t.Run("settle", func(t *testing.T) {
		// the old-key VTXO must still settle (wallet selects the deprecated key)
		settleVtxo(t, ctx, alice, aliceOffchainAddr.Address)

		balAfter, err := alice.Balance(ctx)
		require.NoError(t, err)
		require.NotZero(t, int(balAfter.OffchainBalance.Total))
	})

	t.Run("boarding", func(t *testing.T) {
		// a boarding utxo locked to the old signer key must still be settled: the
		// server validates the boarding script against the deprecated key and
		// co-signs the commitment tx input with it.
		faucetOnchainAndWait(t, carolBoardingAddr.Address, 0.00021)

		settleVtxo(t, ctx, carol, carolOffchainAddr.Address)

		balAfter, err := carol.Balance(ctx)
		require.NoError(t, err)
		require.NotZero(t, int(balAfter.OffchainBalance.Total))
	})

	t.Run("offchain_tx", func(t *testing.T) {
		// the old-key VTXO must still be spendable in an offchain tx: the server
		// co-signs the checkpoint tx with the deprecated key it was locked to.
		wg := &sync.WaitGroup{}
		wg.Add(1)
		var incomingFunds []clientlib.Vtxo
		var incomingErr error
		go func() {
			incomingFunds, incomingErr = notifyIncomingFunds(ctx, bob, bobOffchainAddr.Address)
			wg.Done()
		}()

		res, err := sendOffChainBounded(ctx, alice, []clientlib.Receiver{{
			To:     bobOffchainAddr.Address,
			Amount: sendAmount,
		}})
		require.NoError(t, err)
		require.NotEmpty(t, res.Txid)

		wg.Wait()
		require.NoError(t, incomingErr)
		require.NotEmpty(t, incomingFunds)
	})

	t.Run("expired_cutoff", func(t *testing.T) {
		// rotate again, this time with a cutoff date in the past: the old key
		// must no longer be accepted by the server.
		expiredCutoff := time.Now().Add(-time.Hour).Unix()
		require.NoError(t, recreateArkdSigner(
			newSignerKey, fmt.Sprintf("%s:%d", oldSignerKey, expiredCutoff),
		))

		info, err := bob.Client().GetInfo(ctx)
		require.NoError(t, err)
		expiredCutoffs := make(map[string]int64, len(info.DeprecatedSignerPubKeys))
		for _, s := range info.DeprecatedSignerPubKeys {
			expiredCutoffs[s.PubKey] = s.CutoffDate
		}
		require.Contains(t, expiredCutoffs, expectedDeprecated)
		require.Equal(t, expiredCutoff, expiredCutoffs[expectedDeprecated])

		// vtxo input path: bob holds a VTXO locked to the old key. Pass it
		// explicitly so the failure can only come from the server rejecting the
		// expired key at intent registration.
		bobVtxos, _, err := bob.ListVtxos(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, bobVtxos)

		_, err = settleBounded(ctx, bob)
		require.ErrorContains(t, err, "is a deprecated key since")

		// wait for the funds to be recoverable
		require.NoError(t, generateBlocks(41))
		waitForSweptVtxos(t, bob)

		_, err = settleBounded(ctx, bob)
		require.NoError(t, err)

		// boarding input path: dave's boarding utxo is locked to the old key
		faucetOnchainAndWait(t, daveBoardingAddr.Address, 0.00021)

		_, err = settleBounded(ctx, dave)
		require.ErrorContains(t, err, "is a deprecated key since")
	})
}

// TestEagerForfeitSurvivesWalletRotation checks that a forfeit signed at
// collection time stays broadcastable across a hard signer-key rotation: after
// rotating to a new key with no deprecated key retained, the server still
// broadcasts the pre-signed forfeit to punish a fraudulent unroll of the
// forfeited vtxo.
//
// The rotation has to be hard (no deprecated key retained) for this to mean
// anything: readiness is decided from the stored psbt's own leaf, so the server
// has to recognize the old-key signature and broadcast it as is.
//
// On its own this test does not discriminate. It passed before readiness was read
// off the leaf too, because a live re-sign only appends a second signature under
// the new key and the finalizer still picks the leaf's own key out of the psbt.
// What it covers is the end-to-end outcome, that fraud is punished after a hard
// rotation. That no live signing happens on the way is pinned by
// domain.TestForfeitTxReadyToBroadcast, and was confirmed on regtest by observing
// the signer record no SignBatchFinalization call in the fraud window.
func TestEagerForfeitSurvivesWalletRotation(t *testing.T) {
	require.NoError(t, generateBlocks(1))

	const (
		oldSignerKey = "afcd3fa10f82a05fddc9574fdb13b3991b568e89cc39a72ba4401df8abef35f0"
		newSignerKey = "2222222222222222222222222222222222222222222222222222222222222222"
	)
	ctx := t.Context()

	// restore the old signer key (no deprecated keys) for other integration tests
	t.Cleanup(func() {
		require.NoError(t, recreateArkdSigner(oldSignerKey, ""))
	})

	client := setupClientWallet(t)
	indexerClient := client.Indexer()

	_, arkAddr, boardingAddress, err := client.Receive(ctx)
	require.NoError(t, err)

	faucetOnchain(t, boardingAddress.Address, 0.00021)
	time.Sleep(5 * time.Second)

	// settle 1: board -> vtxo locked to the OLD signer key
	wg := &sync.WaitGroup{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		vtxos, err := client.NotifyIncomingFunds(ctx, arkAddr.Address)
		require.NoError(t, err)
		require.NotNil(t, vtxos)
	}()
	res, err := client.Settle(ctx)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.NotEmpty(t, res.CommitmentTxid)
	wg.Wait()
	time.Sleep(5 * time.Second)

	// settle 2: the first vtxo is forfeited. Its forfeit tx is collected AND
	// operator-signed here, while the OLD key is still current, so the stored
	// forfeit is broadcast-ready.
	wg.Add(1)
	go func() {
		defer wg.Done()
		vtxos, err := client.NotifyIncomingFunds(ctx, arkAddr.Address)
		require.NoError(t, err)
		require.NotNil(t, vtxos)
	}()
	_, err = client.Settle(ctx)
	require.NoError(t, err)
	wg.Wait()
	time.Sleep(time.Second)

	// the forfeited vtxo: spent, confirmed (non-preconfirmed), from commitment 1
	_, spentVtxos, err := client.ListVtxos(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, spentVtxos)

	var vtxo clientlib.Vtxo
	for _, v := range spentVtxos {
		if !v.Preconfirmed && v.CommitmentTxids[0] == res.CommitmentTxid {
			vtxo = v
			break
		}
	}
	require.NotEmpty(t, vtxo.Txid)

	// hard rotation: new signer key, NO deprecated key. The forfeit was already
	// signed with the old key at collection time, so it must remain broadcastable.
	require.NoError(t, recreateArkdSigner(newSignerKey, ""))

	// confirm the rotation is a clean switch: no deprecated keys remain
	info, err := client.Client().GetInfo(ctx)
	require.NoError(t, err)
	require.Empty(t, info.DeprecatedSignerPubKeys)

	explorer, err := mempoolexplorer.NewExplorer(
		"http://localhost:3000", arklib.BitcoinRegTest,
		mempoolexplorer.WithTracker(false),
	)
	require.NoError(t, err)

	// fraud: unroll the already-forfeited vtxo onchain
	branch, err := unroll.NewRedeemBranch(ctx, explorer, indexerClient, vtxo)
	require.NoError(t, err)
	leafTx, err := branch.NextRedeemTx()
	require.NoError(t, err)
	require.NotEmpty(t, leafTx)

	bumpAndBroadcastTx(t, leafTx, explorer)
	time.Sleep(5 * time.Second)

	// the vtxo is now unrolled and unspent in the mempool
	spentStatus, err := explorer.GetTxOutspends(vtxo.Txid)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(spentStatus), int(vtxo.VOut))
	require.False(t, spentStatus[vtxo.VOut].Spent)

	require.NoError(t, generateBlocks(1))

	// give the server time to react to the fraud, arbitrary amount of time this feels sufficient
	time.Sleep(8 * time.Second)

	// the pre-signed forfeit survives the rotation: the server broadcast it and
	// claimed the unrolled vtxo. Fraud is punished.
	spentStatus, err = explorer.GetTxOutspends(vtxo.Txid)
	require.NoError(t, err)
	require.NotEmpty(t, spentStatus)
	require.True(t, spentStatus[vtxo.VOut].Spent,
		"forfeit signed at collection time must stay broadcastable across a hard "+
			"signer rotation, letting the server punish the fraud")
	require.NotEmpty(t, spentStatus[vtxo.VOut].SpentBy)
}
