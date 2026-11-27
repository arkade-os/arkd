package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	arklib "github.com/arkade-os/arkd/pkg/ark-lib"
	"github.com/arkade-os/arkd/pkg/ark-lib/extension"
	"github.com/arkade-os/arkd/pkg/ark-lib/intent"
	"github.com/arkade-os/arkd/pkg/ark-lib/offchain"
	"github.com/arkade-os/arkd/pkg/ark-lib/script"
	"github.com/arkade-os/arkd/pkg/ark-lib/tree"
	"github.com/arkade-os/arkd/pkg/ark-lib/txutils"
	clientlib "github.com/arkade-os/arkd/pkg/client-lib"
	batchsession "github.com/arkade-os/arkd/pkg/client-lib/batch-session"
	wallet "github.com/arkade-os/arkd/pkg/client-wallet"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/stretchr/testify/require"
)

// TestArkadeScript spends vtxos and boarding utxos locked by an arkade script,
// revealed in the emulator packet of the spending tx and run by the signer.
func TestArkadeScript(t *testing.T) {
	ctx := t.Context()

	alice := setupClientWallet(t)
	aliceClient := alice.Client()
	serverParams, err := alice.GetConfigData(ctx)
	require.NoError(t, err)

	_, aliceOffchainAddr, _, err := alice.Receive(ctx)
	require.NoError(t, err)
	aliceAddr, err := arklib.DecodeAddressV0(aliceOffchainAddr.Address)
	require.NoError(t, err)
	alicePkScript, err := aliceAddr.GetPkScript()
	require.NoError(t, err)

	bob, bobPubkey, err := setupIdentity(t)
	require.NoError(t, err)

	// the covenant: output 0 of the spending tx pays alice
	arkadeScript := payToScript(t, alicePkScript)
	arkadeKey := arkade.ComputeArkadeScriptPublicKey(
		serverParams.SignerPubKey, arkade.ArkadeScriptHash(arkadeScript),
	)
	signerKey := serverParams.SignerPubKey

	const amount = 10_000
	aliceOutput := &wire.TxOut{Value: amount, PkScript: alicePkScript}
	aliceReceiver := clientlib.Receiver{To: aliceOffchainAddr.Address, Amount: amount}

	// settling requires an exit leaf next to the arkade forfeit one
	bobExit := func(delay arklib.RelativeLocktime) *script.CSVMultisigClosure {
		return &script.CSVMultisigClosure{
			MultisigClosure: script.MultisigClosure{PubKeys: []*btcec.PublicKey{bobPubkey}},
			Locktime:        delay,
		}
	}

	// bob owns the vtxo, the signer co-signs once, as the script
	bobCovenant := &script.MultisigClosure{PubKeys: []*btcec.PublicKey{bobPubkey, arkadeKey}}

	t.Run("offchain tx", func(t *testing.T) {
		vtxo := fundArkadeVtxo(
			t, alice, script.TapscriptsVtxoScript{Closures: []script.Closure{bobCovenant}},
			arkadeScript, amount,
		)

		arkTx, checkpoints := vtxo.arkTx(t, serverParams, aliceOutput)
		signedArkTx, err := bob.SignTransaction(ctx, arkTx, nil)
		require.NoError(t, err)
		txid, _, signedCheckpoints, err := aliceClient.SubmitTx(
			ctx,
			signedArkTx,
			checkpoints,
		)
		require.NoError(t, err)

		finalCheckpoints := make([]string, 0, len(signedCheckpoints))
		for _, checkpoint := range signedCheckpoints {
			signed, err := bob.SignTransaction(ctx, checkpoint, nil)
			require.NoError(t, err)
			finalCheckpoints = append(finalCheckpoints, signed)
		}
		require.NoError(t, aliceClient.FinalizeTx(ctx, txid, finalCheckpoints))

		waitForVtxosInIndexer(
			t,
			alice,
			clientlib.Vtxo{Outpoint: clientlib.Outpoint{Txid: txid}},
		)
	})

	t.Run("one shot offchain tx", func(t *testing.T) {
		ctx := t.Context()
		vtxo := fundArkadeVtxo(
			t, alice, script.TapscriptsVtxoScript{Closures: []script.Closure{bobCovenant}},
			arkadeScript, amount,
		)

		arkTx, checkpoints := vtxo.arkTx(t, serverParams, aliceOutput)
		signedArkTx, err := bob.SignTransaction(ctx, arkTx, nil)
		require.NoError(t, err)
		// Bob's checkpoint signature selects one-shot handling before the signer adds its own.
		for i, checkpoint := range checkpoints {
			checkpoints[i], err = bob.SignTransaction(ctx, checkpoint, nil)
			require.NoError(t, err)
		}
		txid, _, _, err := aliceClient.SubmitTx(ctx, signedArkTx, checkpoints)
		require.NoError(t, err)

		waitForVtxosInIndexer(
			t, alice, clientlib.Vtxo{Outpoint: clientlib.Outpoint{Txid: txid}},
		)
	})

	t.Run("intent", func(t *testing.T) {
		vtxo := fundArkadeVtxo(
			t,
			alice,
			script.TapscriptsVtxoScript{Closures: []script.Closure{
				bobCovenant, bobExit(serverParams.UnilateralExitDelay),
			}},
			arkadeScript,
			amount,
		)

		treeSigner, err := tree.NewVtxoTreeSigner()
		require.NoError(t, err)
		message := registerMessage(t, treeSigner)
		proof, err := bob.SignTransaction(
			ctx,
			vtxo.intentProof(t, message, aliceOutput),
			nil,
		)
		require.NoError(t, err)
		intentId, err := aliceClient.RegisterIntent(ctx, proof, message)
		require.NoError(t, err)

		res, err := joinBatchBounded(ctx, batchsession.JoinBatchArgs{
			BaseArgs: batchsession.BaseArgs{
				Vtxos:   []clientlib.Vtxo{vtxo.Vtxo},
				Outputs: []clientlib.Receiver{aliceReceiver},
			},
			TreeSigners:  []tree.SignerSession{treeSigner},
			IntentId:     intentId,
			Client:       aliceClient,
			ServerParams: *serverParams,
		}, batchsession.WithHandler(newArkadeBatchHandler(
			t, serverParams, aliceClient, intentId, treeSigner, bob, vtxo,
		)))
		require.NoError(t, err)
		require.Len(t, res.VtxoOutputs, 1)

		waitForVtxosInIndexer(t, alice, res.VtxoOutputs...)
	})

	t.Run("boarding", func(t *testing.T) {
		boarding := fundArkadeBoarding(
			t,
			script.TapscriptsVtxoScript{Closures: []script.Closure{
				bobCovenant, bobExit(serverParams.BoardingExitDelay),
			}},
			arkadeScript,
			amount,
		)

		treeSigner, err := tree.NewVtxoTreeSigner()
		require.NoError(t, err)
		message := registerMessage(t, treeSigner)
		proof, err := bob.SignTransaction(
			ctx,
			boarding.intentProof(t, message, aliceOutput),
			nil,
		)
		require.NoError(t, err)
		intentId, err := aliceClient.RegisterIntent(ctx, proof, message)
		require.NoError(t, err)

		res, err := joinBatchBounded(ctx, batchsession.JoinBatchArgs{
				BoardingUtxos: []clientlib.Utxo{
					{
						Outpoint:   boarding.Outpoint,
						Amount:     amount,
						Tapscripts: boarding.Tapscripts,
					},
				},
				Outputs: []clientlib.Receiver{aliceReceiver},
			TreeSigners:  []tree.SignerSession{treeSigner},
			IntentId:     intentId,
			Client:       aliceClient,
			ServerParams: *serverParams,
		}, batchsession.WithHandler(newArkadeBatchHandler(
			t, serverParams, aliceClient, intentId, treeSigner, bob, boarding,
		)))
		require.NoError(t, err)
		require.Len(t, res.VtxoOutputs, 1)

		waitForVtxosInIndexer(t, alice, res.VtxoOutputs...)
	})

	t.Run("boarding through a condition leaf", func(t *testing.T) {
		preimage := make([]byte, 32)
		_, err := rand.Read(preimage)
		require.NoError(t, err)
		hash := sha256.Sum256(preimage)
		condition, err := txscript.NewScriptBuilder().
			AddOp(txscript.OP_SHA256).
			AddData(hash[:]).
			AddOp(txscript.OP_EQUAL).
			Script()
		require.NoError(t, err)

		for _, tc := range []struct {
			name  string
			owner clientlib.Identity
			keys  []*btcec.PublicKey
		}{
			{"with owner", bob, []*btcec.PublicKey{bobPubkey, arkadeKey}},
			{"signer alone", nil, []*btcec.PublicKey{arkadeKey}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				boarding := fundArkadeBoarding(
					t,
					script.TapscriptsVtxoScript{Closures: []script.Closure{
						&script.ConditionMultisigClosure{
							Condition:       condition,
							MultisigClosure: script.MultisigClosure{PubKeys: tc.keys},
						},
						bobExit(serverParams.BoardingExitDelay),
					}},
					arkadeScript,
					amount,
				)
				boarding.condition = wire.TxWitness{preimage}

				treeSigner, err := tree.NewVtxoTreeSigner()
				require.NoError(t, err)
				message := registerMessage(t, treeSigner)
				proof := boarding.intentProof(t, message, aliceOutput)
				if tc.owner != nil {
					proof, err = tc.owner.SignTransaction(ctx, proof, nil)
					require.NoError(t, err)
				}
				intentId, err := aliceClient.RegisterIntent(ctx, proof, message)
				require.NoError(t, err)

				res, err := joinBatchBounded(ctx, batchsession.JoinBatchArgs{
					BaseArgs: batchsession.BaseArgs{
						BoardingUtxos: []clientlib.Utxo{
							{
								Outpoint:   boarding.Outpoint,
								Amount:     amount,
								Tapscripts: boarding.Tapscripts,
							},
						},
						Outputs: []clientlib.Receiver{aliceReceiver},
					},
					TreeSigners:  []tree.SignerSession{treeSigner},
					IntentId:     intentId,
					Client:       aliceClient,
					ServerParams: *serverParams,
				}, batchsession.WithHandler(newArkadeBatchHandler(
					t, serverParams, aliceClient, intentId, treeSigner, tc.owner, boarding,
				)))
				require.NoError(t, err)
				require.Len(t, res.VtxoOutputs, 1)

				waitForVtxosInIndexer(t, alice, res.VtxoOutputs...)
			})
		}
	})

	// nobody owns the vtxo: anyone can spend it, anyone can finalize a spend
	// left pending by its submitter
	t.Run("non interactive recovery", func(t *testing.T) {
		vtxo := fundArkadeVtxo(
			t,
			alice,
			script.TapscriptsVtxoScript{Closures: []script.Closure{
				&script.MultisigClosure{PubKeys: []*btcec.PublicKey{arkadeKey}},
			}},
			arkadeScript,
			amount,
		)

		arkTx, checkpoints := vtxo.arkTx(t, serverParams, aliceOutput)
		txid, _, _, err := aliceClient.SubmitTx(ctx, arkTx, checkpoints)
		require.NoError(t, err)

		// the proof passes the covenant the way the ark tx did
		message, err := intent.GetPendingTxMessage{
			BaseMessage: intent.BaseMessage{Type: intent.IntentMessageTypeGetPendingTx},
			ExpireAt:    time.Now().Add(10 * time.Minute).Unix(),
		}.Encode()
		require.NoError(t, err)
		proof := vtxo.intentProof(t, message, aliceOutput)

		var pending []clientlib.AcceptedOffchainTx
		waitUntil(
			t,
			indexerWait,
			"the vtxo to be pending spent",
			func(ctx context.Context) error {
				var err error
				pending, err = aliceClient.GetPendingTx(ctx, proof, message)
				if err == nil && len(pending) == 0 {
					err = fmt.Errorf("no pending tx")
				}
				return err
			},
		)
		require.Len(t, pending, 1)
		require.Equal(t, txid, pending[0].Txid)
		require.NoError(
			t,
			aliceClient.FinalizeTx(ctx, txid, pending[0].SignedCheckpointTxs),
		)

		waitForVtxosInIndexer(
			t,
			alice,
			clientlib.Vtxo{Outpoint: clientlib.Outpoint{Txid: txid}},
		)
	})

	// the signer named plain next to its tweaked key signs with both
	t.Run("signer named plain and tweaked", func(t *testing.T) {
		vtxo := fundArkadeVtxo(t, alice, script.TapscriptsVtxoScript{Closures: []script.Closure{
			&script.MultisigClosure{PubKeys: []*btcec.PublicKey{bobPubkey, signerKey, arkadeKey}},
		}}, arkadeScript, amount)

		arkTx, checkpoints := vtxo.arkTx(t, serverParams, aliceOutput)
		signedArkTx, err := bob.SignTransaction(ctx, arkTx, nil)
		require.NoError(t, err)
		txid, _, signedCheckpoints, err := aliceClient.SubmitTx(ctx, signedArkTx, checkpoints)
		require.NoError(t, err)

		finalCheckpoints := make([]string, 0, len(signedCheckpoints))
		for _, checkpoint := range signedCheckpoints {
			signed, err := bob.SignTransaction(ctx, checkpoint, nil)
			require.NoError(t, err)
			finalCheckpoints = append(finalCheckpoints, signed)
		}
		require.NoError(t, aliceClient.FinalizeTx(ctx, txid, finalCheckpoints))

		waitForVtxosInIndexer(
			t, alice, clientlib.Vtxo{Outpoint: clientlib.Outpoint{Txid: txid}},
		)
	})

	// the leaf spent, not the ones next to it, decides whether bob must sign and
	// whether the script runs: the first forfeit closure is the one spent
	t.Run("classic leaf next to non interactive one", func(t *testing.T) {
		bobClassic := &script.MultisigClosure{PubKeys: []*btcec.PublicKey{bobPubkey, signerKey}}
		nonInteractive := &script.MultisigClosure{PubKeys: []*btcec.PublicKey{arkadeKey}}

		t.Run("non interactive leaf", func(t *testing.T) {
			vtxo := fundArkadeVtxo(t, alice, script.TapscriptsVtxoScript{
				Closures: []script.Closure{nonInteractive, bobClassic},
			}, arkadeScript, amount)

			arkTx, checkpoints := vtxo.arkTx(t, serverParams, aliceOutput)
			txid, _, signedCheckpoints, err := aliceClient.SubmitTx(ctx, arkTx, checkpoints)
			require.NoError(t, err)
			require.NoError(t, aliceClient.FinalizeTx(ctx, txid, signedCheckpoints))

			waitForVtxosInIndexer(
				t, alice, clientlib.Vtxo{Outpoint: clientlib.Outpoint{Txid: txid}},
			)
		})

		// no packet: the non interactive leaf validates through its revealed hash
		t.Run("classic leaf", func(t *testing.T) {
			vtxo := fundArkadeVtxo(t, alice, script.TapscriptsVtxoScript{
				Closures: []script.Closure{bobClassic, nonInteractive},
			}, nil, amount)

			// the tweaked leaf names nobody arkd knows until its hash is revealed
			arkTx, checkpoints := vtxo.arkTx(t, serverParams, aliceOutput)
			signedArkTx, err := bob.SignTransaction(ctx, arkTx, nil)
			require.NoError(t, err)
			_, _, _, err = aliceClient.SubmitTx(ctx, signedArkTx, checkpoints)
			require.ErrorContains(t, err, "signer pubkey not found")

			vtxo.revealed = [][]byte{arkade.ArkadeScriptHash(arkadeScript)}
			arkTx, checkpoints = vtxo.arkTx(t, serverParams, aliceOutput)
			_, _, _, err = aliceClient.SubmitTx(ctx, arkTx, checkpoints)
			require.ErrorContains(t, err, "missing tapscript spend sig")

			signedArkTx, err = bob.SignTransaction(ctx, arkTx, nil)
			require.NoError(t, err)
			txid, _, signedCheckpoints, err := aliceClient.SubmitTx(
				ctx, signedArkTx, checkpoints,
			)
			require.NoError(t, err)

			finalCheckpoints := make([]string, 0, len(signedCheckpoints))
			for _, checkpoint := range signedCheckpoints {
				signed, err := bob.SignTransaction(ctx, checkpoint, nil)
				require.NoError(t, err)
				finalCheckpoints = append(finalCheckpoints, signed)
			}
			require.NoError(t, aliceClient.FinalizeTx(ctx, txid, finalCheckpoints))

			waitForVtxosInIndexer(
				t, alice, clientlib.Vtxo{Outpoint: clientlib.Outpoint{Txid: txid}},
			)
		})
	})
}

func TestExternalEmulator(t *testing.T) {
	const (
		oldSignerKey = "afcd3fa10f82a05fddc9574fdb13b3991b568e89cc39a72ba4401df8abef35f0"
		newSignerKey = "3333333333333333333333333333333333333333333333333333333333333333"
	)

	t.Run("emulator key unknown to signer", func(t *testing.T) {
		emulatorKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)
		spendPresignedVtxo(t, emulatorKey, true, true, nil)
	})

	t.Run("emulator key known as deprecated to signer", func(t *testing.T) {
		t.Cleanup(func() {
			require.NoError(t, recreateArkdSigner(oldSignerKey, ""))
		})

		cutoff := time.Now().Add(time.Hour).Unix()
		require.NoError(t, recreateArkdSigner(
			newSignerKey, fmt.Sprintf("%s:%d", oldSignerKey, cutoff),
		))

		buf, err := hex.DecodeString(oldSignerKey)
		require.NoError(t, err)
		deprecatedKey, _ := btcec.PrivKeyFromBytes(buf)
		buf, err = hex.DecodeString(newSignerKey)
		require.NoError(t, err)
		signerKey, _ := btcec.PrivKeyFromBytes(buf)

		for _, tt := range []struct {
			name            string
			tweakedKeySigns bool
			signerKey       *btcec.PrivateKey
		}{
			{name: "tweaked key signature already present", tweakedKeySigns: true},
			{name: "signer key signature already present", signerKey: signerKey},
			{name: "both signatures already present", tweakedKeySigns: true, signerKey: signerKey},
		} {
			t.Run(tt.name, func(t *testing.T) {
				spendPresignedVtxo(t, deprecatedKey, false, tt.tweakedKeySigns, tt.signerKey)
			})
		}
	})
}

// arkadeVtxo is a vtxo or boarding utxo whose forfeit leaf is an arkade script.
type arkadeVtxo struct {
	clientlib.Vtxo
	arkadeScript []byte
	// revealed are the script hashes the ark tx input reveals instead of running them
	revealed [][]byte
	leaf     *psbt.TaprootTapLeafScript
	pkScript []byte
	boarding bool
	condition wire.TxWitness
}

func newArkadeVtxo(
	t *testing.T, vtxoScript script.TapscriptsVtxoScript, arkadeScript []byte,
	outpoint clientlib.Outpoint, amount uint64,
) arkadeVtxo {
	t.Helper()

	tapKey, tapTree, err := vtxoScript.TapTree()
	require.NoError(t, err)
	pkScript, err := script.P2TRScript(tapKey)
	require.NoError(t, err)
	leafScript, err := vtxoScript.ForfeitClosures()[0].Script()
	require.NoError(t, err)
	merkleProof, err := tapTree.GetTaprootMerkleProof(
		txscript.NewBaseTapLeaf(leafScript).TapHash(),
	)
	require.NoError(t, err)
	tapscripts, err := vtxoScript.Encode()
	require.NoError(t, err)

	return arkadeVtxo{
		Vtxo:         clientlib.Vtxo{Outpoint: outpoint, Amount: amount, Tapscripts: tapscripts},
		arkadeScript: arkadeScript,
		leaf: &psbt.TaprootTapLeafScript{
			ControlBlock: merkleProof.ControlBlock,
			Script:       merkleProof.Script,
			LeafVersion:  txscript.BaseLeafVersion,
		},
		pkScript: pkScript,
	}
}

func (v arkadeVtxo) outpoint(t *testing.T) *wire.OutPoint {
	t.Helper()

	hash, err := chainhash.NewHashFromStr(v.Txid)
	require.NoError(t, err)
	return &wire.OutPoint{Hash: *hash, Index: v.VOut}
}

func (v arkadeVtxo) prevout() *wire.TxOut {
	return &wire.TxOut{Value: int64(v.Amount), PkScript: v.pkScript}
}

// arkTx returns the ark tx spending the vtxo to output and its checkpoint.
func (v arkadeVtxo) arkTx(
	t *testing.T, serverParams *clientlib.ServerParams, output *wire.TxOut,
) (string, []string) {
	t.Helper()

	ctrlBlock, err := txscript.ParseControlBlock(v.leaf.ControlBlock)
	require.NoError(t, err)
	outputs := []*wire.TxOut{output}
	if v.arkadeScript != nil {
		outputs = append(outputs, v.packetOutput(t, 0))
	}
	arkPtx, checkpointPtxs, err := offchain.BuildTxs(
		[]offchain.VtxoInput{{
			Outpoint: v.outpoint(t),
			Amount:   int64(v.Amount),
			Tapscript: &waddrmgr.Tapscript{
				ControlBlock: ctrlBlock, RevealedScript: v.leaf.Script,
			},
			RevealedTapscripts: v.Tapscripts,
		}},
		outputs,
		serverParams.CheckpointExitPath(),
	)
	require.NoError(t, err)
	if len(v.revealed) > 0 {
		require.NoError(t, txutils.SetArkPsbtField(
			arkPtx, 0, txutils.ArkadeTweakField, v.revealed,
		))
	}
	require.NoError(t, v.setCondition(arkPtx, 0))
	for _, ptx := range checkpointPtxs {
		require.NoError(t, v.setCondition(ptx, 0))
	}

	arkTx, err := arkPtx.B64Encode()
	require.NoError(t, err)
	checkpoints := make([]string, 0, len(checkpointPtxs))
	for _, ptx := range checkpointPtxs {
		checkpoint, err := ptx.B64Encode()
		require.NoError(t, err)
		checkpoints = append(checkpoints, checkpoint)
	}
	return arkTx, checkpoints
}

// intentProof returns the proof of message spending the vtxo, the script runs
// on the proof so outputs shape it to pass.
func (v arkadeVtxo) intentProof(t *testing.T, message string, outputs ...*wire.TxOut) string {
	t.Helper()

	proof, err := intent.New(message, []intent.Input{{
		OutPoint:    v.outpoint(t),
		Sequence:    wire.MaxTxInSequenceNum,
		WitnessUtxo: v.prevout(),
	}}, outputs)
	require.NoError(t, err)
	proof.Inputs[0].TaprootLeafScript = []*psbt.TaprootTapLeafScript{v.leaf}
	proof.Inputs[1].TaprootLeafScript = []*psbt.TaprootTapLeafScript{v.leaf}
	require.NoError(t, txutils.SetArkPsbtField(
		&proof.Packet, 1, txutils.VtxoTaprootTreeField, txutils.TapTree(v.Tapscripts),
	))
	require.NoError(t, v.setCondition(&proof.Packet, 0))
	require.NoError(t, v.setCondition(&proof.Packet, 1))
	if v.arkadeScript != nil {
		proof.UnsignedTx.AddTxOut(v.packetOutput(t, 1))
		proof.Outputs = append(proof.Outputs, psbt.POutput{})
	}

	b64, err := proof.B64Encode()
	require.NoError(t, err)
	return b64
}

func (v arkadeVtxo) setCondition(ptx *psbt.Packet, i int) error {
	if v.condition == nil {
		return nil
	}
	return txutils.SetArkPsbtField(ptx, i, txutils.ConditionWitnessField, v.condition)
}

func (v arkadeVtxo) packetOutput(t *testing.T, vin uint16) *wire.TxOut {
	t.Helper()

	packet, err := arkade.NewPacket(arkade.EmulatorEntry{Vin: vin, Script: v.arkadeScript})
	require.NoError(t, err)
	out, err := extension.Extension{packet}.TxOut()
	require.NoError(t, err)
	return out
}

// fundArkadeVtxo pays amount from alice to the vtxo script offchain.
func fundArkadeVtxo(
	t *testing.T, alice wallet.Wallet, vtxoScript script.TapscriptsVtxoScript,
	arkadeScript []byte, amount uint64,
) arkadeVtxo {
	t.Helper()
	ctx := t.Context()

	serverParams, err := alice.GetConfigData(ctx)
	require.NoError(t, err)
	tapKey, _, err := vtxoScript.TapTree()
	require.NoError(t, err)
	addr, err := (&arklib.Address{
		HRP: "tark", VtxoTapKey: tapKey, Signer: serverParams.SignerPubKey,
	}).EncodeV0()
	require.NoError(t, err)

	faucetOffchain(t, alice, 0.00021)

	wg := &sync.WaitGroup{}
	wg.Add(1)
	var funds []clientlib.Vtxo
	var notifyErr error
	go func() {
		defer wg.Done()
		funds, notifyErr = notifyIncomingFunds(ctx, alice, addr)
	}()
	_, err = sendOffChainBounded(ctx, alice, []clientlib.Receiver{{To: addr, Amount: amount}})
	require.NoError(t, err)
	wg.Wait()
	require.NoError(t, notifyErr)
	require.Len(t, funds, 1)

	return newArkadeVtxo(t, vtxoScript, arkadeScript, funds[0].Outpoint, amount)
}

// fundArkadeBoarding pays amount to the vtxo script onchain.
func fundArkadeBoarding(
	t *testing.T, vtxoScript script.TapscriptsVtxoScript, arkadeScript []byte, amount uint64,
) arkadeVtxo {
	t.Helper()

	tapKey, _, err := vtxoScript.TapTree()
	require.NoError(t, err)
	addr, err := address.NewAddressTaproot(
		schnorr.SerializePubKey(tapKey), &chaincfg.RegressionNetParams,
	)
	require.NoError(t, err)

	faucetOnchainAndWait(t, addr.EncodeAddress(), float64(amount)/1e8)
	utxo := waitForOnchainUtxos(t, addr.EncodeAddress(), 1, false)[0]
	require.EqualValues(t, amount, utxo.Amount)

	vtxo := newArkadeVtxo(
		t, vtxoScript, arkadeScript, clientlib.Outpoint{Txid: utxo.Txid, VOut: utxo.Vout}, amount,
	)
	vtxo.boarding = true
	return vtxo
}

// payToScript returns the arkade script requiring output 0 to pay pkScript.
func payToScript(t *testing.T, pkScript []byte) []byte {
	t.Helper()

	s, err := txscript.NewScriptBuilder().
		AddInt64(0).
		AddOp(arkade.OP_INSPECTOUTPUTSCRIPTPUBKEY).
		AddOp(arkade.OP_1).
		AddOp(arkade.OP_EQUALVERIFY). // taproot
		AddData(pkScript[2:]).        // witness program
		AddOp(arkade.OP_EQUAL).
		Script()
	require.NoError(t, err)
	return s
}

func registerMessage(t *testing.T, treeSigner tree.SignerSession) string {
	t.Helper()

	message, err := intent.RegisterMessage{
		BaseMessage:         intent.BaseMessage{Type: intent.IntentMessageTypeRegister},
		CosignersPublicKeys: []string{treeSigner.GetPublicKey()},
	}.Encode()
	require.NoError(t, err)
	return message
}

// the forfeit or the commitment tx input, arkd adds the signer signatures.
type arkadeBatchHandler struct {
	*delegateBatchEventsHandler
	owner           clientlib.Identity
	vtxo            arkadeVtxo
	forfeitPkScript []byte
}

func newArkadeBatchHandler(
	t *testing.T, serverParams *clientlib.ServerParams, client clientlib.Client,
	intentId string, treeSigner tree.SignerSession, owner clientlib.Identity, vtxo arkadeVtxo,
) *arkadeBatchHandler {
	t.Helper()

	forfeitAddr, err := arklib.DecodeBitcoinAddress(serverParams.ForfeitAddress, nil)
	require.NoError(t, err)
	forfeitPkScript, err := txscript.PayToAddrScript(forfeitAddr)
	require.NoError(t, err)

	return &arkadeBatchHandler{
		delegateBatchEventsHandler: &delegateBatchEventsHandler{
			intentId:      intentId,
			signerSession: treeSigner,
			client:        client,
			forfeitPubKey: serverParams.ForfeitPubKey,
		},
		owner:           owner,
		vtxo:            vtxo,
		forfeitPkScript: forfeitPkScript,
	}
}

func (h *arkadeBatchHandler) OnBatchFinalization(
	ctx context.Context, event clientlib.BatchFinalizationEvent,
	vtxoTree, connectorTree *tree.TxTree,
) ([]string, error) {
	hash, err := chainhash.NewHashFromStr(h.vtxo.Txid)
	if err != nil {
		return nil, err
	}
	outpoint := wire.OutPoint{Hash: *hash, Index: h.vtxo.VOut}

	// a boarding utxo is an input of the commitment tx
	if h.vtxo.boarding {
		commitmentPtx, err := psbt.NewFromRawBytes(strings.NewReader(event.Tx), true)
		if err != nil {
			return nil, err
		}
		for i, in := range commitmentPtx.UnsignedTx.TxIn {
			if in.PreviousOutPoint == outpoint {
				commitmentPtx.Inputs[i].TaprootLeafScript = []*psbt.TaprootTapLeafScript{
					h.vtxo.leaf,
				}
				if err := h.vtxo.setCondition(commitmentPtx, i); err != nil {
					return nil, err
				}
			}
		}
		signed, err := commitmentPtx.B64Encode()
		if err != nil {
			return nil, err
		}
		if h.owner != nil {
			if signed, err = h.owner.SignTransaction(ctx, signed, nil); err != nil {
				return nil, err
			}
		}
		return nil, h.client.SubmitSignedForfeitTxs(ctx, nil, signed)
	}

	connector := connectorTree.Leaves()[0]
	var connectorOutpoint *wire.OutPoint
	var connectorOutput *wire.TxOut
	for i, out := range connector.UnsignedTx.TxOut {
		if !bytes.Equal(out.PkScript, txutils.ANCHOR_PKSCRIPT) {
			connectorOutpoint = &wire.OutPoint{
				Hash:  connector.UnsignedTx.TxHash(),
				Index: uint32(i),
			}
			connectorOutput = out
			break
		}
	}
	if connectorOutput == nil {
		return nil, fmt.Errorf("connector output not found")
	}

	forfeitPtx, err := tree.BuildForfeitTx(
		[]*wire.OutPoint{&outpoint, connectorOutpoint},
		[]uint32{wire.MaxTxInSequenceNum, wire.MaxTxInSequenceNum},
		[]*wire.TxOut{h.vtxo.prevout(), connectorOutput},
		h.forfeitPkScript, 0,
	)
	if err != nil {
		return nil, err
	}
	forfeitPtx.Inputs[0].TaprootLeafScript = []*psbt.TaprootTapLeafScript{h.vtxo.leaf}
	if err := h.vtxo.setCondition(forfeitPtx, 0); err != nil {
		return nil, err
	}
	signed, err := forfeitPtx.B64Encode()
	if err != nil {
		return nil, err
	}
	if h.owner != nil {
		if signed, err = h.owner.SignTransaction(ctx, signed, nil); err != nil {
			return nil, err
		}
	}
	return []string{signed}, h.client.SubmitSignedForfeitTxs(ctx, []string{signed}, "")
}

func spendPresignedVtxo(
	t *testing.T, baseKey *btcec.PrivateKey, unsignedRejected, tweakedKeySigns bool,
	signerKey *btcec.PrivateKey,
) {
	t.Helper()
	ctx := t.Context()

	const amount = 10_000
	alice := setupClientWallet(t)
	aliceClient := alice.Client()
	serverParams, err := alice.GetConfigData(ctx)
	require.NoError(t, err)
	_, aliceOffchainAddr, _, err := alice.Receive(ctx)
	require.NoError(t, err)
	aliceAddr, err := arklib.DecodeAddressV0(aliceOffchainAddr.Address)
	require.NoError(t, err)
	alicePkScript, err := aliceAddr.GetPkScript()
	require.NoError(t, err)

	arkadeScript := payToScript(t, alicePkScript)
	scriptHash := arkade.ArkadeScriptHash(arkadeScript)
	tweakedSigner, arkadeKey, err := setupIdentityWithKey(
		t, arkade.ComputeArkadeScriptPrivateKey(baseKey, scriptHash),
	)
	require.NoError(t, err)
	vtxo := fundArkadeVtxo(t, alice, script.TapscriptsVtxoScript{Closures: []script.Closure{
		&script.MultisigClosure{PubKeys: []*btcec.PublicKey{arkadeKey, serverParams.SignerPubKey}},
	}}, arkadeScript, amount)

	arkTx, checkpoints := vtxo.arkTx(
		t, serverParams, &wire.TxOut{Value: amount, PkScript: alicePkScript},
	)
	if unsignedRejected {
		_, _, _, err = aliceClient.SubmitTx(ctx, arkTx, checkpoints)
		require.Error(t, err)
	}

	signers := make([]clientlib.Identity, 0, 2)
	if tweakedKeySigns {
		signers = append(signers, tweakedSigner)
	}
	if signerKey != nil {
		require.True(t, signerKey.PubKey().IsEqual(serverParams.SignerPubKey))
		signer, _, err := setupIdentityWithKey(t, signerKey)
		require.NoError(t, err)
		signers = append(signers, signer)
	}
	for _, signer := range signers {
		arkTx, err = signer.SignTransaction(ctx, arkTx, nil)
		require.NoError(t, err)
		for i, checkpoint := range checkpoints {
			checkpoints[i], err = signer.SignTransaction(ctx, checkpoint, nil)
			require.NoError(t, err)
		}
	}
	txid, _, _, err := aliceClient.SubmitTx(ctx, arkTx, checkpoints)
	require.NoError(t, err)

	waitForVtxosInIndexer(t, alice, clientlib.Vtxo{Outpoint: clientlib.Outpoint{Txid: txid}})
}
