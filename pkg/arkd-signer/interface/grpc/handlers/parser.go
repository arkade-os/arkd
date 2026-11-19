package handlers

import (
	"encoding/json"
	"fmt"
	"strings"

	signerv1 "github.com/arkade-os/arkd/api-spec/protobuf/gen/signer/v1"
	"github.com/arkade-os/arkd/pkg/ark-lib/intent"
	"github.com/arkade-os/emulator/pkg/emulator"
	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/wire/v2"
)

func parsePsbt(b64 string) (*psbt.Packet, error) {
	ptx, err := psbt.NewFromRawBytes(strings.NewReader(b64), true)
	if err != nil {
		return nil, err
	}
	if err := blockchain.CheckTransactionSanity(btcutil.NewTx(ptx.UnsignedTx)); err != nil {
		return nil, err
	}
	return ptx, nil
}

func parseIntent(proof, message string) (*emulator.Proof, error) {
	if len(proof) <= 0 {
		return nil, fmt.Errorf("missing proof")
	}
	if len(message) <= 0 {
		return nil, fmt.Errorf("missing message")
	}

	proofPsbt, err := parsePsbt(proof)
	if err != nil {
		return nil, fmt.Errorf("invalid proof: %w", err)
	}

	var base intent.BaseMessage
	if err := json.Unmarshal([]byte(message), &base); err != nil {
		return nil, fmt.Errorf("invalid message: %w", err)
	}

	var decoded interface {
		Encode() (string, error)
		Decode(string) error
	}
	switch base.Type {
	case intent.IntentMessageTypeRegister:
		decoded = &intent.RegisterMessage{}
	case intent.IntentMessageTypeEstimateFee:
		decoded = &intent.EstimateIntentFeeMessage{}
	case intent.IntentMessageTypeDelete:
		decoded = &intent.DeleteMessage{}
	case intent.IntentMessageTypeGetPendingTx:
		decoded = &intent.GetPendingTxMessage{}
	case intent.IntentMessageTypeGetIntent:
		decoded = &intent.GetIntentMessage{}
	case intent.IntentMessageTypeGetData:
		decoded = &intent.GetDataMessage{}
	default:
		return nil, fmt.Errorf("unsupported intent message type: %s", base.Type)
	}

	if err := decoded.Decode(message); err != nil {
		return nil, fmt.Errorf("invalid %s message: %w", base.Type, err)
	}
	// the lib reads the canonical encoding, the proof must commit to it
	canonical, err := decoded.Encode()
	if err != nil {
		return nil, fmt.Errorf("failed to encode %s message: %w", base.Type, err)
	}

	return &emulator.Proof{
		Proof:   intent.Proof{Packet: *proofPsbt},
		Message: canonical,
	}, nil
}

func parseIntents(intents []*signerv1.Intent) ([]emulator.Proof, error) {
	parsedIntents := make([]emulator.Proof, 0, len(intents))
	for _, intent := range intents {
		parsed, err := parseIntent(intent.GetProof(), intent.GetMessage())
		if err != nil {
			return nil, fmt.Errorf("invalid intent: %w", err)
		}
		parsedIntents = append(parsedIntents, *parsed)
	}
	return parsedIntents, nil
}

func parseVtxoExpiries(expiries []*signerv1.Vtxo) (emulator.OffchainData, error) {
	data := emulator.OffchainData{VtxoExpiries: make(map[wire.OutPoint]int64, len(expiries))}
	for _, e := range expiries {
		hash, err := chainhash.NewHashFromStr(e.GetTxid())
		if err != nil {
			return data, fmt.Errorf("invalid txid %s: %w", e.GetTxid(), err)
		}
		data.VtxoExpiries[wire.OutPoint{Hash: *hash, Index: e.GetVout()}] = e.GetExpiresAt()
	}
	return data, nil
}
