package grpcservice

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	signerv1 "github.com/arkade-os/arkd/api-spec/protobuf/gen/signer/v1"
	"github.com/arkade-os/arkd/pkg/arkd-signer/config"
	"github.com/arkade-os/arkd/pkg/arkd-signer/core/application"
	"github.com/arkade-os/emulator/pkg/emulator"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	grpchealth "google.golang.org/grpc/health/grpc_health_v1"
	grpcotel "google.golang.org/grpc/stats/opentelemetry"
	"google.golang.org/grpc/status"
)

// TestServeWithoutTLS checks gRPC (HTTP/2 prior knowledge) and /healthz (HTTP/1) share the port.
func TestServeWithoutTLS(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())

	svc := NewService(&config.Config{Port: uint32(port), SignerSvc: application.New(nil, nil, nil)})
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

func TestServeMetrics(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())

	reader := sdkmetric.NewManualReader()
	svc := NewService(&config.Config{
		Port:          uint32(port),
		SignerSvc:     &failingSigner{err: errors.New("sign failed")},
		MeterProvider: sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)),
	})
	require.NoError(t, svc.Start())
	t.Cleanup(svc.Stop)

	conn, err := grpc.NewClient(
		fmt.Sprintf("127.0.0.1:%d", port),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	client := signerv1.NewSignerServiceClient(conn)

	_, err = client.GetStatus(t.Context(), &signerv1.GetStatusRequest{})
	require.NoError(t, err)
	_, err = client.SignBatchFinalization(t.Context(), &signerv1.SignBatchFinalizationRequest{})
	require.Equal(t, codes.Internal, status.Code(err))

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.Equal(c, map[string]uint64{
			"signer.v1.SignerService/GetStatus OK":                   1,
			"signer.v1.SignerService/SignBatchFinalization INTERNAL": 1,
		}, callCounts(t.Context(), reader))
	}, 5*time.Second, 20*time.Millisecond)
}

func callCounts(ctx context.Context, reader *sdkmetric.ManualReader) map[string]uint64 {
	counts := map[string]uint64{}
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &rm); err != nil {
		return counts
	}
	for _, scopeMetrics := range rm.ScopeMetrics {
		for _, m := range scopeMetrics.Metrics {
			histogram, ok := m.Data.(metricdata.Histogram[float64])
			if m.Name != grpcotel.ServerCallDurationMetricName || !ok {
				continue
			}
			for _, dp := range histogram.DataPoints {
				method, _ := dp.Attributes.Value("grpc.method")
				code, _ := dp.Attributes.Value("grpc.status")
				counts[method.AsString()+" "+code.AsString()] += dp.Count
			}
		}
	}
	return counts
}

type failingSigner struct {
	application.Service
	err error
}

func (s *failingSigner) SignBatchFinalization(
	context.Context, emulator.BatchFinalization,
) (*application.SignedFinalization, error) {
	return nil, s.err
}

func (s *failingSigner) Stop() {}
