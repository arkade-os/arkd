package signerclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"math/big"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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

func TestNewClient(t *testing.T) {
	plaintextAddr := startTestSignerInsecure(t)
	tlsAddr, tlsKeyPin, tlsCert := startTestSignerTLS(t, nil)
	trustedRootCAs := x509.NewCertPool()
	trustedRootCAs.AddCert(tlsCert)
	otherHostAddr, _, otherHostCert := startTestSignerTLS(t, newTestCert(t, "signer.example"))
	otherHostRootCAs := x509.NewCertPool()
	otherHostRootCAs.AddCert(otherHostCert)

	t.Run("valid", func(t *testing.T) {
		fixtures := []struct {
			name      string
			addr      string
			tlsKeyPin string
			rootCAs   *x509.CertPool
		}{
			{name: "host and port", addr: plaintextAddr},
			{name: "http url", addr: "http://" + plaintextAddr},
			{
				name:      "https url with a matching key pin",
				addr:      "https://" + tlsAddr,
				tlsKeyPin: tlsKeyPin,
			},
			{
				name:      "https url with an uppercase key pin",
				addr:      "https://" + tlsAddr,
				tlsKeyPin: strings.ToUpper(tlsKeyPin),
			},
			{
				name:    "https url with a trusted certificate",
				addr:    "https://" + tlsAddr,
				rootCAs: trustedRootCAs,
			},
		}
		for _, f := range fixtures {
			t.Run(f.name, func(t *testing.T) {
				svc, err := newClient(f.addr, f.tlsKeyPin, "", f.rootCAs)
				require.NoError(t, err)
				require.NotNil(t, svc)
			})
		}
	})

	t.Run("invalid", func(t *testing.T) {
		fixtures := []struct {
			name        string
			addr        string
			tlsKeyPin   string
			rootCAs     *x509.CertPool
			expectedErr string
		}{
			{
				name:        "https url with an untrusted certificate",
				addr:        "https://" + tlsAddr,
				expectedErr: "certificate signed by unknown authority",
			},
			{
				name:        "https url with a trusted certificate for another host",
				addr:        "https://" + otherHostAddr,
				rootCAs:     otherHostRootCAs,
				expectedErr: "cannot validate certificate for 127.0.0.1",
			},
			{
				name:        "https url with a mismatched key pin",
				addr:        "https://" + tlsAddr,
				tlsKeyPin:   strings.Repeat("0", 64),
				expectedErr: "signer TLS public key does not match the pin",
			},
			{
				name:        "key pin with a plaintext address",
				addr:        plaintextAddr,
				tlsKeyPin:   tlsKeyPin,
				expectedErr: "signer TLS key pin requires an https signer address",
			},
			{
				name:        "key pin with an http url",
				addr:        "http://" + plaintextAddr,
				tlsKeyPin:   tlsKeyPin,
				expectedErr: "signer TLS key pin requires an https signer address",
			},
			{
				name:        "key pin that is not hex",
				addr:        "https://" + tlsAddr,
				tlsKeyPin:   strings.Repeat("z", 64),
				expectedErr: "signer TLS key pin must be a hex SHA-256",
			},
			{
				name:        "key pin with the wrong length",
				addr:        "https://" + tlsAddr,
				tlsKeyPin:   tlsKeyPin[:62],
				expectedErr: "signer TLS key pin must be a hex SHA-256",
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
				svc, err := newClient(f.addr, f.tlsKeyPin, "", f.rootCAs)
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

func startTestSignerInsecure(t *testing.T) string {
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

func startTestSignerTLS(t *testing.T, cert *tls.Certificate) (string, string, *x509.Certificate) {
	grpcSrv := grpc.NewServer()
	signerv1.RegisterSignerServiceServer(grpcSrv, signerServer{})

	srv := httptest.NewUnstartedServer(grpcSrv)
	srv.EnableHTTP2 = true
	if cert != nil {
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	pin := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
	return srv.Listener.Addr().String(), hex.EncodeToString(pin[:]), srv.Certificate()
}

func newTestCert(t *testing.T, dnsName string) *tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:         true,

		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
