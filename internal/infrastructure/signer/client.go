package signerclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/wire/v2"

	signerv1 "github.com/arkade-os/arkd/api-spec/protobuf/gen/signer/v1"
	"github.com/arkade-os/arkd/internal/core/ports"
	arkerrors "github.com/arkade-os/arkd/pkg/errors"
	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"go.opentelemetry.io/otel"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

type signerClient struct {
	client signerv1.SignerServiceClient
	conn   *grpc.ClientConn
}

func New(addr, tlsKeyPin, otelCollectorEndpoint string) (ports.SignerService, error) {
	return newClient(addr, tlsKeyPin, otelCollectorEndpoint, nil)
}

func (c *signerClient) GetPubkey(ctx context.Context) (*btcec.PublicKey, error) {
	resp, err := c.client.GetPubkey(ctx, &signerv1.GetPubkeyRequest{})
	if err != nil {
		return nil, err
	}
	buf, err := hex.DecodeString(resp.GetPubkey())
	if err != nil {
		return nil, fmt.Errorf("failed to decode signer pubkey form hex: %s", err)
	}
	pubkey, err := btcec.ParsePubKey(buf)
	if err != nil {
		return nil, fmt.Errorf("failed to parse ec signer pubkey: %s", err)
	}
	return pubkey, nil
}

func (c *signerClient) GetDeprecatedPubkeys(
	ctx context.Context,
) ([]ports.DeprecatedSignerPubkey, error) {
	resp, err := c.client.GetPubkey(ctx, &signerv1.GetPubkeyRequest{})
	if err != nil {
		return nil, err
	}
	pubkeys := make([]ports.DeprecatedSignerPubkey, 0, len(resp.GetDeprecatedSigners()))
	for _, signer := range resp.GetDeprecatedSigners() {
		buf, err := hex.DecodeString(signer.GetPubkey())
		if err != nil {
			return nil, fmt.Errorf("failed to decode deprecated signer pubkey from hex: %s", err)
		}
		pubkey, err := btcec.ParsePubKey(buf)
		if err != nil {
			return nil, fmt.Errorf("failed to parse deprecated signer pubkey: %s", err)
		}
		var cutoffDate time.Time
		if c := signer.GetCutoffDate(); c > 0 {
			cutoffDate = time.Unix(c, 0)
		}
		pubkeys = append(pubkeys, ports.DeprecatedSignerPubkey{
			PubKey:     pubkey,
			CutoffDate: cutoffDate,
		})
	}
	return pubkeys, nil
}

func (c *signerClient) SignOffchainTx(
	ctx context.Context, arkTx string, checkpointTxs []string,
	vtxoExpiries map[wire.OutPoint]int64,
) (string, []string, error) {
	resp, err := c.client.SignOffchainTx(ctx, &signerv1.SignOffchainTxRequest{
		ArkTx:         arkTx,
		CheckpointTxs: checkpointTxs,
		Vtxos:         toVtxos(vtxoExpiries),
	})
	if err != nil {
		if reason, ok := rejected(err); ok {
			return "", nil, arkerrors.INVALID_ARK_PSBT.New("%s", reason).
				WithMetadata(arkerrors.PsbtMetadata{Tx: arkTx})
		}
		return "", nil, err
	}
	return resp.GetSignedArkTx(), resp.GetSignedCheckpointTxs(), nil
}

func (c *signerClient) SignIntent(
	ctx context.Context, proof, message string, vtxoExpiries map[wire.OutPoint]int64,
) (string, error) {
	resp, err := c.client.SignIntent(ctx, &signerv1.SignIntentRequest{
		Intent: &signerv1.Intent{Proof: proof, Message: message},
		Vtxos:  toVtxos(vtxoExpiries),
	})
	if err != nil {
		if reason, ok := rejected(err); ok {
			return "", arkerrors.INVALID_INTENT_PROOF.New("%s", reason).
				WithMetadata(arkerrors.InvalidIntentProofMetadata{Proof: proof, Message: message})
		}
		return "", err
	}
	return resp.GetSignedProof(), nil
}

func (c *signerClient) SignBatchFinalization(
	ctx context.Context, finalization ports.BatchFinalization,
) (*ports.SignedBatchFinalization, error) {
	intents := make([]*signerv1.Intent, 0, len(finalization.Intents))
	for _, intent := range finalization.Intents {
		intents = append(intents, &signerv1.Intent{Proof: intent.Proof, Message: intent.Message})
	}
	resp, err := c.client.SignBatchFinalization(ctx, &signerv1.SignBatchFinalizationRequest{
		CommitmentTx: finalization.CommitmentTx,
		ForfeitTxs:   finalization.ForfeitTxs,
		Intents:      intents,
	})
	if err != nil {
		return nil, err
	}
	return &ports.SignedBatchFinalization{
		CommitmentTx: resp.GetSignedCommitmentTx(),
		ForfeitTxs:   resp.GetSignedForfeitTxs(),
	}, nil
}

func (c *signerClient) SignOnchainTx(ctx context.Context, tx string) (string, error) {
	resp, err := c.client.SignOnchainTx(ctx, &signerv1.SignOnchainTxRequest{Tx: tx})
	if err != nil {
		if reason, ok := rejected(err); ok {
			return "", arkerrors.INVALID_ARK_PSBT.New("%s", reason).
				WithMetadata(arkerrors.PsbtMetadata{Tx: tx})
		}
		return "", err
	}
	return resp.GetSignedTx(), nil
}

func parseAddress(addr string) (*url.URL, error) {
	if !strings.Contains(addr, "://") {
		addr = "http://" + addr
	}
	endpoint, err := url.Parse(addr)
	if err != nil || (endpoint.Scheme != "http" && endpoint.Scheme != "https") ||
		endpoint.Hostname() == "" || (endpoint.Path != "" && endpoint.Path != "/") ||
		endpoint.RawQuery != "" {
		return nil, fmt.Errorf("signer address must be host:port or http(s)://host[:port]")
	}
	if endpoint.Port() == "" {
		port := "80"
		if endpoint.Scheme == "https" {
			port = "443"
		}
		endpoint.Host = net.JoinHostPort(endpoint.Hostname(), port)
	}
	return endpoint, nil
}

func newClient(
	addr, tlsKeyPin, otelCollectorEndpoint string, rootCAs *x509.CertPool,
) (ports.SignerService, error) {
	endpoint, err := parseAddress(addr)
	if err != nil {
		return nil, err
	}
	if tlsKeyPin != "" && endpoint.Scheme != "https" {
		return nil, fmt.Errorf("signer TLS key pin requires an https signer address")
	}
	creds := insecure.NewCredentials()
	if endpoint.Scheme == "https" {
		tlsConfig, err := newTLSConfig(tlsKeyPin, rootCAs)
		if err != nil {
			return nil, err
		}
		creds = credentials.NewTLS(tlsConfig)
	}
	opts := []grpc.DialOption{
		grpc.WithTransportCredentials(creds),
	}
	if otelCollectorEndpoint != "" {
		otelHandler := otelgrpc.NewClientHandler(
			otelgrpc.WithTracerProvider(otel.GetTracerProvider()),
		)
		opts = append(opts, grpc.WithStatsHandler(otelHandler))
	}
	conn, err := grpc.NewClient(endpoint.Host, opts...)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to signer: %w", err)
	}

	client := signerv1.NewSignerServiceClient(conn)
	if _, err := client.GetStatus(context.Background(), &signerv1.GetStatusRequest{}); err != nil {
		return nil, fmt.Errorf("failed to connect to signer: %s", err)
	}
	return &signerClient{client: client, conn: conn}, nil
}

func newTLSConfig(tlsKeyPin string, rootCAs *x509.CertPool) (*tls.Config, error) {
	config := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: rootCAs}
	if tlsKeyPin == "" {
		return config, nil
	}
	pin, err := hex.DecodeString(tlsKeyPin)
	if err != nil || len(pin) != sha256.Size {
		return nil, fmt.Errorf(
			"signer TLS key pin must be a hex SHA-256 of the certificate public key",
		)
	}
	config.InsecureSkipVerify = true // #nosec G402 -- VerifyConnection checks the key pin
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return fmt.Errorf("signer presented no TLS certificate")
		}
		hash := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
		if !bytes.Equal(hash[:], pin) {
			return fmt.Errorf("signer TLS public key does not match the pin")
		}
		return nil
	}
	return config, nil
}

func rejected(err error) (string, bool) {
	st := status.Convert(err)
	return st.Message(), st.Code() == codes.InvalidArgument
}

func toVtxos(expiries map[wire.OutPoint]int64) []*signerv1.Vtxo {
	list := make([]*signerv1.Vtxo, 0, len(expiries))
	for outpoint, expiresAt := range expiries {
		list = append(list, &signerv1.Vtxo{
			Txid:      outpoint.Hash.String(),
			Vout:      outpoint.Index,
			ExpiresAt: expiresAt,
		})
	}
	return list
}
