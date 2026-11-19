package ports

import (
	"context"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/wire/v2"
)

type DeprecatedSignerPubkey struct {
	PubKey *btcec.PublicKey
	// zero if unset
	CutoffDate time.Time
}

type SignerService interface {
	GetPubkey(ctx context.Context) (*btcec.PublicKey, error)
	GetDeprecatedPubkeys(ctx context.Context) ([]DeprecatedSignerPubkey, error)
	// SignOffchainTx runs the arkade scripts it owns, then signs the ark and checkpoint txs.
	SignOffchainTx(
		ctx context.Context, arkTx string, checkpointTxs []string,
		vtxoExpiries map[wire.OutPoint]int64,
	) (string, []string, error)
	// SignIntent runs the arkade scripts it owns, then signs the proof tx.
	SignIntent(
		ctx context.Context, proof, message string, vtxoExpiries map[wire.OutPoint]int64,
	) (string, error)
	// SignBatchFinalization runs the arkade scripts of the intents, then signs the forfeit
	// txs and the boarding inputs of the commitment tx.
	SignBatchFinalization(
		ctx context.Context,
		finalization BatchFinalization,
	) (*SignedBatchFinalization, error)
	// SignOnchainTx runs the arkade scripts it owns, then signs the tx.
	SignOnchainTx(ctx context.Context, tx string) (string, error)
}

type IntentProof struct {
	Proof   string
	Message string
}

type BatchFinalization struct {
	CommitmentTx string
	ForfeitTxs   []string
	Intents      []IntentProof
}

type SignedBatchFinalization struct {
	CommitmentTx string
	ForfeitTxs   []string
}
