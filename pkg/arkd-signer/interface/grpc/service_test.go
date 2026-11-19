package grpcservice

import (
	"fmt"
	"net"
	"net/http"
	"testing"

	"github.com/arkade-os/arkd/pkg/arkd-signer/config"
	"github.com/arkade-os/arkd/pkg/arkd-signer/core/application"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	grpchealth "google.golang.org/grpc/health/grpc_health_v1"
)

// TestServeWithoutTLS checks gRPC (HTTP/2 prior knowledge) and /healthz (HTTP/1) share the port.
func TestServeWithoutTLS(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())

	svc := NewService(&config.Config{Port: uint32(port), SignerSvc: application.New(nil, nil)})
	require.NoError(t, svc.Start())
	t.Cleanup(svc.Stop)

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	resp, err := grpchealth.NewHealthClient(conn).Check(t.Context(), &grpchealth.HealthCheckRequest{})
	require.NoError(t, err)
	require.Equal(t, grpchealth.HealthCheckResponse_SERVING, resp.GetStatus())

	httpResp, err := http.Get("http://" + addr + "/healthz")
	require.NoError(t, err)
	require.NoError(t, httpResp.Body.Close())
	require.Equal(t, http.StatusOK, httpResp.StatusCode)
}
