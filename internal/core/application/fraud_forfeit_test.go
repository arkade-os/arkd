package application

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	signerv1 "github.com/arkade-os/arkd/api-spec/protobuf/gen/signer/v1"
	"github.com/arkade-os/arkd/internal/core/domain"
	"github.com/arkade-os/arkd/internal/core/ports"
	txbuilder "github.com/arkade-os/arkd/internal/infrastructure/tx-builder/covenantless"
	arklib "github.com/arkade-os/arkd/pkg/ark-lib"
	"github.com/arkade-os/arkd/pkg/ark-lib/intent"
	"github.com/arkade-os/arkd/pkg/ark-lib/script"
	"github.com/arkade-os/arkd/pkg/ark-lib/tree"
	"github.com/arkade-os/arkd/pkg/ark-lib/txsigner"
	"github.com/arkade-os/arkd/pkg/ark-lib/txutils"
	signerapp "github.com/arkade-os/arkd/pkg/arkd-signer/core/application"
	signerdomain "github.com/arkade-os/arkd/pkg/arkd-signer/core/domain"
	signerhandlers "github.com/arkade-os/arkd/pkg/arkd-signer/interface/grpc/handlers"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/arkade-os/emulator/pkg/emulator"
	"github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestReactToFraud(t *testing.T) {
	rejection := errors.New(
		`submitpackage failed: package_msg="transaction failed"; ` +
			`wtxid forfeit: mandatory-script-verify-flag-failed`,
	)

	t.Run("valid", func(t *testing.T) {
		tests := []struct {
			name           string
			vtxoIndex      int
			broadcastErrs  []error
			userSignedOnly bool
			tweaked        bool
			wantBroadcasts int
			wantSigns      int
		}{
			{name: "accepted", wantBroadcasts: 1},
			{name: "legacy unsigned", userSignedOnly: true, wantBroadcasts: 1, wantSigns: 1},
			{
				name: "arkade missing signature", userSignedOnly: true, tweaked: true,
				wantBroadcasts: 1, wantSigns: 1,
			},
			{
				name: "arkade corrupt signature", tweaked: true, broadcastErrs: []error{rejection},
				wantBroadcasts: 2, wantSigns: 1,
			},
			{
				name: "rejected then accepted", broadcastErrs: []error{rejection},
				wantBroadcasts: 2, wantSigns: 1,
			},
			{
				name: "connector first", vtxoIndex: 1, broadcastErrs: []error{rejection},
				wantBroadcasts: 2, wantSigns: 1,
			},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				f := newFraudForfeitFixture(t, tt.vtxoIndex, tt.tweaked)
				f.wallet.broadcastErrs = tt.broadcastErrs
				if tt.userSignedOnly {
					f.round.ForfeitTxs[0].Tx = f.userSigned
				} else if len(tt.broadcastErrs) == 0 {
					f.round.ForfeitTxs[0].Tx = f.signedForfeit
				}

				err := f.service.reactToFraud(t.Context(), f.vtxo, newKeyedMutex())
				require.NoError(t, err)
				f.requireResult(t, tt.wantBroadcasts, tt.wantSigns)
			})
		}
	})

	t.Run("invalid", func(t *testing.T) {
		tests := []struct {
			name           string
			broadcastErrs  []error
			signerErr      error
			invalidVtxo    bool
			wantBroadcasts int
			wantSigns      int
			wantErr        string
		}{
			{
				name: "retry rejected", broadcastErrs: []error{rejection, rejection},
				wantBroadcasts: 2, wantSigns: 1, wantErr: "failed to broadcast rebuilt forfeit tx",
			},
			{
				name: "unrelated failure", broadcastErrs: []error{errors.New("connection refused")},
				wantBroadcasts: 1, wantErr: "connection refused",
			},
			{
				name: "rebuild fails", broadcastErrs: []error{rejection}, invalidVtxo: true,
				wantBroadcasts: 1, wantErr: "failed to rebuild forfeit tx",
			},
			{
				name: "signing fails", broadcastErrs: []error{rejection},
				signerErr: errors.New("signer unavailable"), wantBroadcasts: 1, wantSigns: 1,
				wantErr: "signer unavailable",
			},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				f := newFraudForfeitFixture(t, 0, false)
				f.wallet.broadcastErrs = tt.broadcastErrs
				f.signer.err = tt.signerErr
				if tt.invalidVtxo {
					f.vtxo.Amount++
				}

				err := f.service.reactToFraud(t.Context(), f.vtxo, newKeyedMutex())
				require.ErrorContains(t, err, tt.wantErr)
				f.requireResult(t, tt.wantBroadcasts, tt.wantSigns)
			})
		}
	})
}

type fraudForfeitFixture struct {
	service       *service
	wallet        *fraudForfeitWallet
	signer        *fraudForfeitSigner
	vtxo          domain.Vtxo
	round         *domain.Round
	packet        *psbt.Packet
	userSigned    string
	signedForfeit string
}

// ponytail: use a conditional multisig here; the builder tests cover plain multisig.
func newFraudForfeitFixture(t *testing.T, vtxoIndex int, tweaked bool) fraudForfeitFixture {
	t.Helper()
	userKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	cosignerKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	operatorKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	currentKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	connectorKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	arkadeScript := []byte{txscript.OP_TRUE}
	forfeitKey := operatorKey
	if tweaked {
		forfeitKey = arkade.ComputeArkadeScriptPrivateKey(
			operatorKey, arkade.ArkadeScriptHash(arkadeScript),
		)
	}

	closure := &script.ConditionMultisigClosure{
		MultisigClosure: script.MultisigClosure{PubKeys: []*btcec.PublicKey{
			userKey.PubKey(), cosignerKey.PubKey(), forfeitKey.PubKey(),
		}},
		Condition: []byte{txscript.OP_DROP, txscript.OP_TRUE},
	}
	leafScript, err := closure.Script()
	require.NoError(t, err)
	leaf := txscript.NewBaseTapLeaf(leafScript)
	tapTree := txscript.AssembleTaprootScriptTree(leaf)
	root := tapTree.RootNode.TapHash()
	vtxoKey := txscript.ComputeTaprootOutputKey(script.UnspendableKey(), root[:])
	vtxoScript, err := script.P2TRScript(vtxoKey)
	require.NoError(t, err)
	controlBlock := tapTree.LeafMerkleProofs[0].ToControlBlock(script.UnspendableKey())
	controlBytes, err := controlBlock.ToBytes()
	require.NoError(t, err)
	connectorScript, err := script.P2TRScript(txscript.ComputeTaprootKeyNoScript(connectorKey.PubKey()))
	require.NoError(t, err)
	commitmentTx := wire.NewMsgTx(2)
	commitmentTx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Hash: chainhash.Hash{1}}})
	commitmentTx.AddTxOut(wire.NewTxOut(330, connectorScript))
	var commitmentBuf bytes.Buffer
	require.NoError(t, commitmentTx.Serialize(&commitmentBuf))
	connector, err := psbt.New(
		[]*wire.OutPoint{{Hash: commitmentTx.TxHash()}}, []*wire.TxOut{wire.NewTxOut(330, connectorScript)},
		3, 0, []uint32{wire.MaxTxInSequenceNum},
	)
	require.NoError(t, err)
	connectorB64, err := connector.B64Encode()
	require.NoError(t, err)
	vtxoHash := chainhash.Hash{2}
	vtxo := domain.Vtxo{
		Outpoint: domain.Outpoint{Txid: vtxoHash.String()}, Amount: 10_000,
		PubKey: hex.EncodeToString(schnorr.SerializePubKey(vtxoKey)), SettledBy: "commitment-txid",
	}
	forfeitAddress, err := address.NewAddressWitnessPubKeyHash(
		address.Hash160(connectorKey.PubKey().SerializeCompressed()), &chaincfg.RegressionNetParams,
	)
	require.NoError(t, err)
	forfeitScript, err := txscript.PayToAddrScript(forfeitAddress)
	require.NoError(t, err)
	inputs := []*wire.OutPoint{{Hash: vtxoHash}, {Hash: connector.UnsignedTx.TxHash()}}
	prevouts := []*wire.TxOut{wire.NewTxOut(int64(vtxo.Amount), vtxoScript), connector.UnsignedTx.TxOut[0]}
	if vtxoIndex == 1 {
		inputs[0], inputs[1] = inputs[1], inputs[0]
		prevouts[0], prevouts[1] = prevouts[1], prevouts[0]
	}
	p, err := tree.BuildForfeitTx(inputs, []uint32{wire.MaxTxInSequenceNum, wire.MaxTxInSequenceNum}, prevouts, forfeitScript, 0)
	require.NoError(t, err)
	p.Inputs[vtxoIndex].TaprootLeafScript = []*psbt.TaprootTapLeafScript{{
		Script: leafScript, ControlBlock: controlBytes, LeafVersion: txscript.BaseLeafVersion,
	}}
	require.NoError(t, txutils.SetArkPsbtField(p, vtxoIndex, txutils.ConditionWitnessField, wire.TxWitness{[]byte("proof")}))
	prevoutFetcher, err := txutils.GetPrevOutputFetcher(p)
	require.NoError(t, err)
	hashes := txscript.NewTxSigHashes(p.UnsignedTx, prevoutFetcher)
	for _, key := range []*btcec.PrivateKey{userKey, cosignerKey} {
		require.NoError(t, txsigner.SignTapscriptInput(p, vtxoIndex, key, hashes))
	}
	userSigned, err := p.B64Encode()
	require.NoError(t, err)
	require.NoError(t, txsigner.SignTapscriptInput(p, vtxoIndex, forfeitKey, hashes))
	sigs := p.Inputs[vtxoIndex].TaprootScriptSpendSig
	operatorSig := sigs[len(sigs)-1]
	connectorIndex := 1 - vtxoIndex
	p.Inputs[connectorIndex].TaprootKeySpendSig, err = txscript.RawTxInTaprootSignature(
		p.UnsignedTx, hashes, connectorIndex, 330, connectorScript, nil, txscript.SigHashDefault, connectorKey,
	)
	require.NoError(t, err)
	signed, err := p.B64Encode()
	require.NoError(t, err)

	// Corrupt the deprecated operator's signature and add the current key's
	// signature plus metadata that must never be passed back to the signer.
	operatorSig.Signature = make([]byte, 64)
	p.Inputs[vtxoIndex].TaprootScriptSpendSig = append(p.Inputs[vtxoIndex].TaprootScriptSpendSig, spendSig(currentKey.PubKey(), leafScript))
	poison := []*psbt.Unknown{{Key: []byte{0xfc, 0x01}, Value: []byte("poison")}}
	p.Unknowns = poison
	for i := range p.Inputs {
		p.Inputs[i].TaprootMerkleRoot = root[:]
		p.Inputs[i].TaprootInternalKey = schnorr.SerializePubKey(currentKey.PubKey())
		p.Inputs[i].SighashType = txscript.SigHashAll
		p.Inputs[i].Unknowns = append(p.Inputs[i].Unknowns, poison...)
	}
	for i := range p.Outputs {
		p.Outputs[i].Unknowns = poison
	}
	stored, err := p.B64Encode()
	require.NoError(t, err)
	require.True(t, domain.ForfeitTxReadyToBroadcast(p), "invalid tapscript signatures pass the presence check")

	wallet := &fraudForfeitWallet{t: t, key: connectorKey, script: connectorScript}
	signerSvc := signerapp.New([]*signerdomain.SignerKey{
		signerdomain.NewSignerKey(currentKey, 0, true),
		signerdomain.NewSignerKey(operatorKey, 0, false),
	}, emulator.New(arkade.DefaultComputeLimits()), nil)
	t.Cleanup(signerSvc.Stop)
	signer := &fraudForfeitSigner{handler: signerhandlers.NewSignerHandler(signerSvc)}
	round := &domain.Round{
		CommitmentTx:   hex.EncodeToString(commitmentBuf.Bytes()),
		CommitmentTxid: commitmentTx.TxID(),
		Connectors:     tree.FlatTxTree{{Txid: connector.UnsignedTx.TxID(), Tx: connectorB64}},
		ForfeitTxs:     []domain.ForfeitTx{{Txid: p.UnsignedTx.TxID(), Tx: stored}},
	}
	if tweaked {
		message := intent.RegisterMessage{
			BaseMessage: intent.BaseMessage{Type: intent.IntentMessageTypeRegister},
			CosignersPublicKeys: []string{
				hex.EncodeToString(userKey.PubKey().SerializeCompressed()),
			},
		}
		encodedMessage, err := message.Encode()
		require.NoError(t, err)
		proof, err := intent.New(encodedMessage, []intent.Input{{
			OutPoint: inputs[vtxoIndex], WitnessUtxo: prevouts[vtxoIndex],
		}}, []*wire.TxOut{
			wire.NewTxOut(int64(vtxo.Amount), vtxoScript), packetTxOut(t, 1, arkadeScript),
		})
		require.NoError(t, err)
		for i := range proof.Inputs {
			proof.Inputs[i].TaprootLeafScript = p.Inputs[vtxoIndex].TaprootLeafScript
			require.NoError(t, txutils.SetArkPsbtField(
				&proof.Packet, i, txutils.ConditionWitnessField, wire.TxWitness{[]byte("proof")},
			))
		}
		encodedProof, err := proof.B64Encode()
		require.NoError(t, err)
		for _, key := range []*btcec.PrivateKey{userKey, cosignerKey, forfeitKey} {
			encodedProof = signProof(t, encodedProof, key)
		}
		require.NoError(t, intent.Verify(encodedProof, encodedMessage, nil))
		round.Intents = map[string]domain.Intent{
			proof.UnsignedTx.TxID(): {
				Id: proof.UnsignedTx.TxID(), Txid: proof.UnsignedTx.TxID(),
				Proof: encodedProof, Message: encodedMessage, Inputs: []domain.Vtxo{vtxo},
			},
		}
	}
	wallet.On("GetTransaction", mock.Anything, connector.UnsignedTx.TxID()).Return("confirmed", nil)
	rounds := &mockedRoundRepo{}
	rounds.On("GetRoundWithCommitmentTxid", mock.Anything, vtxo.SettledBy).Return(round, nil)
	// The confirmation of the forfeit tx is recorded on the utxo tracking the unrolled vtxo.
	repos := &mockedRepoManager{utxos: newFakeUtxoRepo()}
	repos.On("Rounds").Return(rounds)
	svc := &service{
		wallet: wallet, signer: signer, repoManager: repos,
		builder: txbuilder.NewTxBuilder(wallet, signer, arklib.BitcoinRegTest),
		cache: testLiveStore{settings: testSettingsStore{settings: &ports.Settings{
			SignerPubkey:            currentKey.PubKey(),
			DeprecatedSignerPubkeys: []ports.DeprecatedSignerPubkey{{PubKey: operatorKey.PubKey()}},
		}}},
	}
	return fraudForfeitFixture{
		service: svc, wallet: wallet, signer: signer, vtxo: vtxo, round: round,
		packet: p, userSigned: userSigned, signedForfeit: signed,
	}
}

func (f fraudForfeitFixture) requireResult(t *testing.T, wantBroadcasts, wantSigns int) {
	t.Helper()
	require.Len(t, f.wallet.broadcasts, wantBroadcasts)
	require.Equal(t, wantSigns, f.signer.calls)
	require.Equal(t, 1, f.wallet.coinSelections, "retry must reuse the fee-paying child")
	if wantSigns == 0 {
		return
	}
	require.Equal(t, []string{f.userSigned}, f.signer.finalization.ForfeitTxs,
		"keep users' signatures and spending proof; drop operator signatures and other metadata")
	require.Empty(t, f.signer.finalization.CommitmentTx)
	if f.signer.err != nil {
		return
	}

	signed := decodeForfeitBroadcast(t, f.wallet.broadcasts[wantBroadcasts-1][0])
	prevouts, err := txutils.GetPrevOutputFetcher(f.packet)
	require.NoError(t, err)
	hashes := txscript.NewTxSigHashes(signed, prevouts)
	for i, in := range f.packet.Inputs {
		engine, err := txscript.NewEngine(
			in.WitnessUtxo.PkScript, signed, i, txscript.StandardVerifyFlags,
			nil, hashes, in.WitnessUtxo.Value, prevouts,
		)
		require.NoError(t, err)
		require.NoError(t, engine.Execute(), "signed forfeit must have valid witnesses")
	}
	if wantBroadcasts == 2 {
		first := decodeForfeitBroadcast(t, f.wallet.broadcasts[0][0])
		require.Equal(t, first.TxHash(), signed.TxHash())
		require.NotEqual(t, first.WitnessHash(), signed.WitnessHash())
		require.Equal(t, f.wallet.broadcasts[0][1], f.wallet.broadcasts[1][1])
	}
}

// fraudForfeitSigner records requests and delegates signing to the real handler
// in process, retaining error injection for the signer-unavailable case.
type fraudForfeitSigner struct {
	ports.SignerService
	handler      signerv1.SignerServiceServer
	err          error
	calls        int
	finalization ports.BatchFinalization
}

func (s *fraudForfeitSigner) SignBatchFinalization(
	ctx context.Context, finalization ports.BatchFinalization,
) (*ports.SignedBatchFinalization, error) {
	s.calls++
	s.finalization = finalization
	if s.err != nil {
		return nil, s.err
	}
	intents := make([]*signerv1.Intent, 0, len(finalization.Intents))
	for _, intent := range finalization.Intents {
		intents = append(intents, &signerv1.Intent{Proof: intent.Proof, Message: intent.Message})
	}
	signed, err := s.handler.SignBatchFinalization(ctx, &signerv1.SignBatchFinalizationRequest{
		CommitmentTx: finalization.CommitmentTx,
		ForfeitTxs:   finalization.ForfeitTxs,
		Intents:      intents,
	})
	if err != nil {
		return nil, err
	}
	return &ports.SignedBatchFinalization{
		CommitmentTx: signed.GetSignedCommitmentTx(),
		ForfeitTxs:   signed.GetSignedForfeitTxs(),
	}, nil
}

type fraudForfeitWallet struct {
	mockWalletService
	t              *testing.T
	key            *btcec.PrivateKey
	script         []byte
	broadcasts     [][]string
	broadcastErrs  []error
	coinSelections int
}

func (w *fraudForfeitWallet) GetForfeitPubkey(context.Context) (*btcec.PublicKey, error) {
	return w.key.PubKey(), nil
}

func (w *fraudForfeitWallet) GetCurrentBlockTime(context.Context) (*ports.BlockTimestamp, error) {
	return &ports.BlockTimestamp{Height: 100}, nil
}

// GetNetwork and IsTransactionConfirmed serve the wait for the confirmation of the forfeit tx
// that follows its broadcast, confirming anything right away.
func (w *fraudForfeitWallet) GetNetwork(context.Context) (*arklib.Network, error) {
	return &arklib.BitcoinRegTest, nil
}

func (w *fraudForfeitWallet) IsTransactionConfirmed(
	context.Context, string,
) (bool, *ports.BlockTimestamp, error) {
	return true, &ports.BlockTimestamp{Height: 101, Time: time.Now().Unix()}, nil
}

func (w *fraudForfeitWallet) SelectUtxos(context.Context, string, uint64, bool) ([]ports.TxInput, uint64, error) {
	w.coinSelections++
	return []ports.TxInput{{Txid: chainhash.Hash{3}.String(), Value: 100_000}}, 0, nil
}

func (w *fraudForfeitWallet) DeriveAddresses(context.Context, int) ([]string, error) {
	addr, err := address.NewAddressTaproot(w.script[2:], &chaincfg.RegressionNetParams)
	if err != nil {
		return nil, err
	}
	return []string{addr.String()}, nil
}

func (w *fraudForfeitWallet) SignTransaction(
	_ context.Context, tx string, extractRawTx bool,
) (string, error) {
	p, err := psbt.NewFromRawBytes(strings.NewReader(tx), true)
	require.NoError(w.t, err)
	if !extractRawTx {
		p.Inputs[1].WitnessUtxo = wire.NewTxOut(100_000, w.script)
	}
	prevouts, err := txutils.GetPrevOutputFetcher(p)
	require.NoError(w.t, err)
	hashes := txscript.NewTxSigHashes(p.UnsignedTx, prevouts)
	for i, in := range p.Inputs {
		if !bytes.Equal(in.WitnessUtxo.PkScript, w.script) || len(in.TaprootKeySpendSig) > 0 {
			continue
		}
		p.Inputs[i].TaprootKeySpendSig, err = txscript.RawTxInTaprootSignature(
			p.UnsignedTx, hashes, i, in.WitnessUtxo.Value, in.WitnessUtxo.PkScript,
			nil, txscript.SigHashDefault, w.key,
		)
		require.NoError(w.t, err)
	}
	if extractRawTx {
		return txsigner.ExtractFinalizedTx(p)
	}
	return p.B64Encode()
}

func (w *fraudForfeitWallet) BroadcastTransaction(_ context.Context, txs ...string) (string, error) {
	w.broadcasts = append(w.broadcasts, txs)
	if len(w.broadcasts) <= len(w.broadcastErrs) {
		return "", w.broadcastErrs[len(w.broadcasts)-1]
	}
	return "accepted", nil
}

func decodeForfeitBroadcast(t *testing.T, txHex string) *wire.MsgTx {
	t.Helper()
	var tx wire.MsgTx
	require.NoError(t, tx.Deserialize(hex.NewDecoder(strings.NewReader(txHex))))
	return &tx
}
