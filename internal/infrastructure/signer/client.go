package signerclient

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"

	signerv1 "github.com/arkade-os/arkd/api-spec/protobuf/gen/signer/v1"
	"github.com/arkade-os/arkd/internal/core/ports"
	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"go.opentelemetry.io/otel"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

type signerClient struct {
	client signerv1.SignerServiceClient
	conn   *grpc.ClientConn
}

// New creates a ports.WalletService backed by a gRPC client.
func New(addr, otelCollectorEndpoint string) (ports.SignerService, error) {
	endpoint, err := parseAddress(addr)
	if err != nil {
		return nil, err
	}
	creds := insecure.NewCredentials()
	if endpoint.Scheme == "https" {
		creds = credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12})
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
	conn, err := grpc.NewClient(
		endpoint.Host,
		opts...,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to signer: %w", err)
	}

	client := signerv1.NewSignerServiceClient(conn)
	if _, err := client.GetStatus(context.Background(), &signerv1.GetStatusRequest{}); err != nil {
		return nil, fmt.Errorf("failed to connect to signer: %s", err)
	}
	return &signerClient{client: client, conn: conn}, nil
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

func (c *signerClient) SignTransaction(
	ctx context.Context, partialTx string, inputIndexes []int,
) (string, error) {
	inIndexes := make([]int32, 0, len(inputIndexes))
	for _, v := range inputIndexes {
		inIndexes = append(inIndexes, int32(v))
	}
	resp, err := c.client.SignTransaction(ctx, &signerv1.SignTransactionRequest{
		PartialTx: partialTx, InputIndexes: inIndexes,
	})
	if err != nil {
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
