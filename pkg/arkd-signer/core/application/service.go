package application

import (
	"context"
	"fmt"

	"github.com/arkade-os/arkd/pkg/arkd-signer/core/domain"
	"github.com/arkade-os/emulator/pkg/emulator"
	"github.com/btcsuite/btcd/psbt/v2"
)

const (
	OperationBatchFinalization = "batch_finalization"
	OperationOffchainTx        = "offchain_tx"
	OperationOnchainTx         = "onchain_tx"
	OperationIntent            = "intent"
)

type SignedFinalization struct {
	Forfeits     []*psbt.Packet
	CommitmentTx *psbt.Packet
}

type DeprecatedPubkey struct {
	Pubkey     string
	CutoffDate int64
}

type PublicKeys struct {
	Current    string
	Deprecated []DeprecatedPubkey
}

type Service interface {
	GetPublicKeys() PublicKeys

	SignBatchFinalization(context.Context, emulator.BatchFinalization) (*SignedFinalization, error)
	SignOffchainTx(context.Context, emulator.OffchainTx, emulator.OffchainData) (*emulator.OffchainTx, error)
	SignOnchainTx(context.Context, *psbt.Packet) (*psbt.Packet, error)
	SignIntent(context.Context, emulator.Proof, emulator.OffchainData) (*psbt.Packet, error)

	Stop()
}

type SignatureRecorder interface {
	RecordSignatures(ctx context.Context, operation string, current, deprecated int)
}

type service struct {
	signer
	emulatorSvc emulator.Service
	recorder    SignatureRecorder
}

func New(
	keys []*domain.SignerKey, emulatorSvc emulator.Service, recorder SignatureRecorder,
) *service {
	if recorder == nil {
		recorder = noopRecorder{}
	}
	return &service{signer{keys}, emulatorSvc, recorder}
}

func (s *service) GetPublicKeys() PublicKeys {
	publicKeys := PublicKeys{
		Deprecated: make([]DeprecatedPubkey, 0, max(0, len(s.signer.keys)-1)),
	}

	for _, key := range s.signer.keys {
		if key.IsCurrent() {
			publicKeys.Current = key.PubKey()
			continue
		}

		publicKeys.Deprecated = append(publicKeys.Deprecated, DeprecatedPubkey{
			Pubkey:     key.PubKey(),
			CutoffDate: key.CutoffDate(),
		})
	}

	return publicKeys
}

func (s *service) Stop() {
	for _, k := range s.signer.keys {
		k.Zero()
	}
}

func (s *service) SignBatchFinalization(
	ctx context.Context, finalization emulator.BatchFinalization,
) (*SignedFinalization, error) {
	requests, err := s.emulatorSvc.EmulateBatchFinalization(ctx, finalization)
	if err != nil {
		return nil, fmt.Errorf("failed to emulate finalization: %w", err)
	}

	var signed signatures
	if finalization.CommitmentTx != nil {
		sigs, err := s.signTransaction(finalization.CommitmentTx, requests)
		if err != nil {
			return nil, fmt.Errorf("failed to sign commitment tx: %w", err)
		}
		signed.merge(sigs)
	}

	for _, forfeit := range finalization.Forfeits {
		sigs, err := s.signTransaction(forfeit, requests)
		if err != nil {
			return nil, fmt.Errorf("failed to sign forfeit tx %s: %w", forfeit.UnsignedTx.TxID(), err)
		}
		signed.merge(sigs)
	}

	s.record(ctx, OperationBatchFinalization, signed)
	return &SignedFinalization{
		Forfeits:     finalization.Forfeits,
		CommitmentTx: finalization.CommitmentTx,
	}, nil
}

func (s *service) SignOnchainTx(ctx context.Context, tx *psbt.Packet) (*psbt.Packet, error) {
	requests, err := s.emulatorSvc.EmulateOnchainTx(ctx, emulator.OnchainTx{Tx: tx})
	if err != nil {
		return nil, err
	}

	signed, err := s.signTransaction(tx, requests)
	if err != nil {
		return nil, err
	}

	s.record(ctx, OperationOnchainTx, signed)
	return tx, nil
}

func (s *service) SignOffchainTx(ctx context.Context, tx emulator.OffchainTx, data emulator.OffchainData) (*emulator.OffchainTx, error) {
	requests, err := s.emulatorSvc.EmulateOffchainTx(ctx, tx, data)
	if err != nil {
		return nil, err
	}

	signed, err := s.signTransaction(tx.ArkTx, requests)
	if err != nil {
		return nil, err
	}
	for _, checkpoint := range tx.Checkpoints {
		sigs, err := s.signTransaction(checkpoint, requests)
		if err != nil {
			return nil, err
		}
		signed.merge(sigs)
	}

	s.record(ctx, OperationOffchainTx, signed)
	return &tx, nil
}

func (s *service) SignIntent(ctx context.Context, proof emulator.Proof, data emulator.OffchainData) (*psbt.Packet, error) {
	ptx := &proof.Proof.Packet
	requests, err := s.emulatorSvc.EmulateBatchRegistration(ctx, proof, data)
	if err != nil {
		return nil, err
	}

	signed, err := s.signTransaction(ptx, requests)
	if err != nil {
		return nil, err
	}

	s.record(ctx, OperationIntent, signed)
	return ptx, nil
}

func (s *service) record(ctx context.Context, operation string, signed signatures) {
	s.recorder.RecordSignatures(ctx, operation, signed.current, signed.deprecated)
}

type noopRecorder struct{}

func (noopRecorder) RecordSignatures(context.Context, string, int, int) {}
