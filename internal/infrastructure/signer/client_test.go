package signerclient

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	signerv1 "github.com/arkade-os/arkd/api-spec/protobuf/gen/signer/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type signerServer struct {
	signerv1.UnimplementedSignerServiceServer
}

func (signerServer) GetStatus(
	context.Context, *signerv1.GetStatusRequest,
) (*signerv1.GetStatusResponse, error) {
	return &signerv1.GetStatusResponse{}, nil
}

func TestNew(t *testing.T) {
	plaintextAddr := startPlaintextSigner(t)
	tlsAddr := startTLSServer(t)

	t.Run("valid", func(t *testing.T) {
		fixtures := []struct {
			name string
			addr string
		}{
			{name: "host and port", addr: plaintextAddr},
			{name: "http url", addr: "http://" + plaintextAddr},
		}
		for _, f := range fixtures {
			t.Run(f.name, func(t *testing.T) {
				svc, err := New(f.addr, "")
				require.NoError(t, err)
				require.NotNil(t, svc)
			})
		}
	})

	t.Run("invalid", func(t *testing.T) {
		fixtures := []struct {
			name        string
			addr        string
			expectedErr string
		}{
			{
				name:        "https url with an untrusted certificate",
				addr:        "https://" + tlsAddr,
				expectedErr: "certificate signed by unknown authority",
			},
			{
				name:        "unsupported scheme",
				addr:        "ftp://" + plaintextAddr,
				expectedErr: "signer address must be host:port or http(s)://host[:port]",
			},
			{
				name:        "url with a path",
				addr:        "https://" + plaintextAddr + "/signer",
				expectedErr: "signer address must be host:port or http(s)://host[:port]",
			},
		}
		for _, f := range fixtures {
			t.Run(f.name, func(t *testing.T) {
				svc, err := New(f.addr, "")
				require.ErrorContains(t, err, f.expectedErr)
				require.Nil(t, svc)
			})
		}
	})
}

func TestParseAddress(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		fixtures := []struct {
			name string
			addr string
			host string
		}{
			{name: "http default port", addr: "http://signer", host: "signer:80"},
			{name: "https default port", addr: "https://signer", host: "signer:443"},
			{name: "host and port", addr: "signer:7073", host: "signer:7073"},
			{name: "http explicit port", addr: "http://signer:7073", host: "signer:7073"},
			{name: "https explicit port", addr: "https://signer:7073", host: "signer:7073"},
			{name: "ipv4 default port", addr: "http://127.0.0.1", host: "127.0.0.1:80"},
			{name: "ipv6 http default port", addr: "http://[::1]", host: "[::1]:80"},
			{name: "ipv6 https default port", addr: "https://[::1]", host: "[::1]:443"},
			{name: "ipv6 explicit port", addr: "http://[::1]:7073", host: "[::1]:7073"},
		}
		for _, f := range fixtures {
			t.Run(f.name, func(t *testing.T) {
				endpoint, err := parseAddress(f.addr)
				require.NoError(t, err)
				require.Equal(t, f.host, endpoint.Host)
			})
		}
	})
}

func startPlaintextSigner(t *testing.T) string {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	srv := grpc.NewServer()
	signerv1.RegisterSignerServiceServer(srv, signerServer{})
	go func() {
		// nolint:errcheck
		srv.Serve(listener)
	}()
	t.Cleanup(srv.Stop)

	return listener.Addr().String()
}

func startTLSServer(t *testing.T) string {
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return srv.Listener.Addr().String()
}
