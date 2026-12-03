package handlers

import (
	"context"
	"errors"
	"fmt"

	signerv1 "github.com/arkade-os/arkd/api-spec/protobuf/gen/signer/v1"
	"github.com/arkade-os/arkd/pkg/arkd-signer/core/application"
	"github.com/arkade-os/emulator/pkg/emulator"
	"github.com/btcsuite/btcd/psbt/v2"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type signerHandler struct {
	svc application.Service
}

func NewSignerHandler(svc application.Service) signerv1.SignerServiceServer {
	return &signerHandler{svc}
}

func (h *signerHandler) GetStatus(
	context.Context, *signerv1.GetStatusRequest,
) (*signerv1.GetStatusResponse, error) {
	return &signerv1.GetStatusResponse{Ready: true}, nil
}

func (h *signerHandler) GetPubkey(
	context.Context, *signerv1.GetPubkeyRequest,
) (*signerv1.GetPubkeyResponse, error) {
	publicKeys := h.svc.GetPublicKeys()
	deprecatedSigners := make([]*signerv1.DeprecatedSigner, 0, len(publicKeys.Deprecated))
	for _, deprecated := range publicKeys.Deprecated {
		deprecatedSigners = append(deprecatedSigners, &signerv1.DeprecatedSigner{
			Pubkey:     deprecated.Pubkey,
			CutoffDate: deprecated.CutoffDate,
		})
	}

	return &signerv1.GetPubkeyResponse{
		Pubkey:            publicKeys.Current,
		DeprecatedSigners: deprecatedSigners,
	}, nil
}

func (h *signerHandler) SignOnchainTx(
	ctx context.Context, req *signerv1.SignOnchainTxRequest,
) (*signerv1.SignOnchainTxResponse, error) {
	if len(req.GetTx()) <= 0 {
		return nil, status.Error(codes.InvalidArgument, "missing tx")
	}
	ptx, err := parsePsbt(req.GetTx())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid tx")
	}

	signed, err := h.svc.SignOnchainTx(ctx, ptx)
	if err != nil {
		return nil, serviceError(err)
	}

	b64, err := signed.B64Encode()
	if err != nil {
		return nil, status.Error(codes.Internal, "failed to encode signed tx")
	}
	return &signerv1.SignOnchainTxResponse{SignedTx: b64}, nil
}

func (h *signerHandler) SignOffchainTx(
	ctx context.Context, req *signerv1.SignOffchainTxRequest,
) (*signerv1.SignOffchainTxResponse, error) {
	arkTx := req.GetArkTx()
	checkpoints := req.GetCheckpointTxs()

	if len(arkTx) <= 0 {
		return nil, status.Error(codes.InvalidArgument, "missing ark tx")
	}

	if len(checkpoints) <= 0 {
		return nil, status.Error(codes.InvalidArgument, "missing checkpoint txs")
	}

	arkPtx, err := parsePsbt(arkTx)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid ark tx")
	}

	checkpointPsbts := make([]*psbt.Packet, 0, len(checkpoints))
	for _, checkpoint := range checkpoints {
		checkpointPtx, err := parsePsbt(checkpoint)
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, "invalid checkpoint tx")
		}
		checkpointPsbts = append(checkpointPsbts, checkpointPtx)
	}

	data, err := parseVtxoExpiries(req.GetVtxos())
	if err != nil {
		return nil, status.Error(
			codes.InvalidArgument,
			fmt.Sprintf("invalid vtxo expiries: %v", err),
		)
	}

	signed, err := h.svc.SignOffchainTx(ctx, emulator.OffchainTx{
		ArkTx:       arkPtx,
		Checkpoints: checkpointPsbts,
	}, data)
	if err != nil {
		return nil, serviceError(err)
	}

	signedCheckpointTxs := make([]string, 0, len(checkpointPsbts))
	for _, checkpoint := range signed.Checkpoints {
		b64, err := checkpoint.B64Encode()
		if err != nil {
			return nil, status.Error(codes.Internal, "failed to encode signed checkpoint tx")
		}
		signedCheckpointTxs = append(signedCheckpointTxs, b64)
	}

	signedArkTxB64, err := signed.ArkTx.B64Encode()
	if err != nil {
		return nil, status.Error(codes.Internal, "failed to encode signed ark tx")
	}

	return &signerv1.SignOffchainTxResponse{
		SignedArkTx:         signedArkTxB64,
		SignedCheckpointTxs: signedCheckpointTxs,
	}, nil
}

func (h *signerHandler) SignIntent(
	ctx context.Context, req *signerv1.SignIntentRequest,
) (*signerv1.SignIntentResponse, error) {
	intent, err := parseIntent(req.GetIntent().GetProof(), req.GetIntent().GetMessage())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, fmt.Sprintf("invalid intent: %v", err))
	}

	data, err := parseVtxoExpiries(req.GetVtxos())
	if err != nil {
		return nil, status.Error(
			codes.InvalidArgument,
			fmt.Sprintf("invalid vtxo expiries: %v", err),
		)
	}

	signedProof, err := h.svc.SignIntent(ctx, *intent, data)
	if err != nil {
		return nil, serviceError(err)
	}

	encodedProof, err := signedProof.B64Encode()
	if err != nil {
		return nil, status.Error(codes.Internal, "failed to encode signed intent proof")
	}

	return &signerv1.SignIntentResponse{
		SignedProof: encodedProof,
	}, nil
}

func (h *signerHandler) SignBatchFinalization(
	ctx context.Context, req *signerv1.SignBatchFinalizationRequest,
) (*signerv1.SignBatchFinalizationResponse, error) {
	var commitmentPtx *psbt.Packet
	if len(req.GetCommitmentTx()) > 0 {
		var err error
		commitmentPtx, err = parsePsbt(req.GetCommitmentTx())
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, "invalid commitment tx")
		}
	}

	forfeitPtxs := make([]*psbt.Packet, 0, len(req.GetForfeitTxs()))
	for _, forfeit := range req.GetForfeitTxs() {
		forfeitPtx, err := parsePsbt(forfeit)
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, "invalid forfeit tx")
		}
		forfeitPtxs = append(forfeitPtxs, forfeitPtx)
	}

	intents, err := parseIntents(req.GetIntents())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, fmt.Sprintf("invalid intents: %v", err))
	}

	finalization := emulator.BatchFinalization{
		Proofs:       intents,
		Forfeits:     forfeitPtxs,
		CommitmentTx: commitmentPtx,
	}

	signed, err := h.svc.SignBatchFinalization(ctx, finalization)
	if err != nil {
		return nil, serviceError(err)
	}

	var signedCommitmentB64 string
	if signed.CommitmentTx != nil {
		signedCommitmentB64, err = signed.CommitmentTx.B64Encode()
		if err != nil {
			return nil, status.Error(codes.Internal, "failed to encode signed commitment tx")
		}
	}

	signedForfeitsB64 := make([]string, 0, len(signed.Forfeits))
	for _, forfeit := range signed.Forfeits {
		b64, err := forfeit.B64Encode()
		if err != nil {
			return nil, status.Error(codes.Internal, "failed to encode signed forfeit tx")
		}
		signedForfeitsB64 = append(signedForfeitsB64, b64)
	}

	return &signerv1.SignBatchFinalizationResponse{
		SignedCommitmentTx: signedCommitmentB64,
		SignedForfeitTxs:   signedForfeitsB64,
	}, nil
}

func serviceError(err error) error {
	if emulatorErr, ok := errors.AsType[*emulator.Error](err); ok {
		log.WithError(err).Warn("emulator rejected the request")
		return status.Error(codes.InvalidArgument, emulatorErr.Err.Error())
	}
	return status.Error(codes.Internal, err.Error())
}
