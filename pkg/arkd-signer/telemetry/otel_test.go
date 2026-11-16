package telemetry

import (
	"context"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	"google.golang.org/protobuf/proto"
)

const (
	testToken       = "test-token"
	testVersion     = "test-version"
	testEnvironment = "test"

	traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	spanID  = "00f067aa0ba902b7"
)

type exportRequest struct {
	path        string
	authorize   string
	contentType string
	body        []byte
	err         error
}

func TestLoadOtelConfig(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		fixtures := []struct {
			name string
			env  map[string]string
			want OtelConfig
		}{
			{
				name: "nothing set leaves telemetry off",
				want: OtelConfig{ServiceName: defaultServiceName},
			},
			{
				name: "an endpoint keeps its http scheme",
				env: map[string]string{
					otelEndpointEnv: "http://collector:4318",
					otelTokenEnv:    testToken,
				},
				want: OtelConfig{
					Endpoint:    "http://collector:4318",
					Token:       testToken,
					ServiceName: defaultServiceName,
				},
			},
			{
				name: "a token alone leaves telemetry off",
				env:  map[string]string{otelTokenEnv: testToken},
				want: OtelConfig{Token: testToken, ServiceName: defaultServiceName},
			},
			{
				name: "ARKD_SIGNER_OTEL variables override the defaults and trim whitespace",
				env: map[string]string{
					otelTokenEnv:       " " + testToken + "\n",
					otelEndpointEnv:    " https://127.0.0.1:4318\n",
					otelServiceNameEnv: " signer\n",
					otelEnvironmentEnv: " mutinynet\n",
				},
				want: OtelConfig{
					Token:       testToken,
					Endpoint:    "https://127.0.0.1:4318",
					ServiceName: "signer",
					Environment: "mutinynet",
				},
			},
			{
				name: "an endpoint without a scheme defaults to TLS",
				env:  map[string]string{otelEndpointEnv: "collector.example.com:4318"},
				want: OtelConfig{
					Endpoint:    "https://collector.example.com:4318",
					ServiceName: defaultServiceName,
				},
			},
			{
				name: "blank values use defaults and leave telemetry off",
				env: map[string]string{
					otelTokenEnv:       " \n",
					otelEndpointEnv:    " \n",
					otelServiceNameEnv: " \n",
					otelEnvironmentEnv: " \n",
				},
				want: OtelConfig{ServiceName: defaultServiceName},
			},
		}
		for _, f := range fixtures {
			t.Run(f.name, func(t *testing.T) {
				unsetOtelEnv(t)
				for key, value := range f.env {
					t.Setenv(key, value)
				}

				require.Equal(t, f.want, loadOtelConfig())
			})
		}
	})
}

func TestSetup(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		t.Run("disabled without an endpoint", func(t *testing.T) {
			unsetOtelEnv(t)

			shutdown, err := Setup(t.Context(), testVersion)
			require.NoError(t, err)
			require.NoError(t, shutdown(t.Context()))
		})

		t.Run("exports logs on shutdown", func(t *testing.T) {
			endpoint, requests := newCollector(t)
			unsetOtelEnv(t)
			t.Setenv(otelEndpointEnv, endpoint)
			t.Setenv(otelTokenEnv, testToken)
			t.Setenv(otelEnvironmentEnv, testEnvironment)

			shutdown, err := Setup(t.Context(), testVersion)
			require.NoError(t, err)

			// A request context carrying the caller's span.
			tid, err := trace.TraceIDFromHex(traceID)
			require.NoError(t, err)
			sid, err := trace.SpanIDFromHex(spanID)
			require.NoError(t, err)
			ctx := trace.ContextWithSpanContext(t.Context(), trace.NewSpanContext(
				trace.SpanContextConfig{
					TraceID: tid, SpanID: sid, TraceFlags: trace.FlagsSampled,
				},
			))

			const logMessage = "startup failed"
			log.WithContext(ctx).Info(logMessage)

			shutdownCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			t.Cleanup(cancel)
			require.NoError(t, shutdown(shutdownCtx))

			// Shutdown flushes, so the export has arrived by now.
			require.NotEmpty(t, requests)
			req := <-requests
			require.NoError(t, req.err)
			require.Equal(t, defaultLogEndpointPath, req.path)
			require.Equal(t, "Bearer "+testToken, req.authorize)
			require.True(t, strings.HasPrefix(req.contentType, "application/x-protobuf"))

			var logs collogspb.ExportLogsServiceRequest
			require.NoError(t, proto.Unmarshal(req.body, &logs))
			require.NotEmpty(t, logs.GetResourceLogs())

			attrs := map[string]string{}
			for _, kv := range logs.GetResourceLogs()[0].GetResource().GetAttributes() {
				attrs[kv.GetKey()] = kv.GetValue().GetStringValue()
			}
			require.Equal(t, map[string]string{
				string(semconv.ServiceNameKey):           defaultServiceName,
				string(semconv.ServiceVersionKey):        testVersion,
				string(semconv.DeploymentEnvironmentKey): testEnvironment,
			}, attrs)

			// Logrus entries are exported with the span of their context.
			record := findLogRecord(t, &logs, logMessage)
			require.Equal(
				t, logspb.SeverityNumber_SEVERITY_NUMBER_INFO, record.GetSeverityNumber(),
			)
			require.Equal(t, traceID, hex.EncodeToString(record.GetTraceId()))
			require.Equal(t, spanID, hex.EncodeToString(record.GetSpanId()))
		})

		t.Run("exports without a token", func(t *testing.T) {
			endpoint, requests := newCollector(t)
			unsetOtelEnv(t)
			t.Setenv(otelEndpointEnv, endpoint)

			shutdown, err := Setup(t.Context(), testVersion)
			require.NoError(t, err)
			log.Info("unauthenticated endpoint")
			shutdownCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			t.Cleanup(cancel)
			require.NoError(t, shutdown(shutdownCtx))

			require.NotEmpty(t, requests)
			req := <-requests
			require.NoError(t, req.err)
			require.Equal(t, defaultLogEndpointPath, req.path)
			require.Empty(t, req.authorize)
		})
	})

	t.Run("invalid", func(t *testing.T) {
		fixtures := []struct {
			name     string
			endpoint string
		}{
			{name: "unknown scheme", endpoint: "grpc://127.0.0.1:4318"},
			{name: "path after port", endpoint: "127.0.0.1:4318/"},
			{name: "missing port", endpoint: "127.0.0.1"},
		}
		for _, f := range fixtures {
			t.Run(f.name, func(t *testing.T) {
				unsetOtelEnv(t)
				t.Setenv(otelEndpointEnv, f.endpoint)

				_, err := Setup(t.Context(), testVersion)
				require.ErrorContains(t, err, f.endpoint)
			})
		}
	})
}

func newCollector(t *testing.T) (string, <-chan exportRequest) {
	t.Helper()

	requests := make(chan exportRequest, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		requests <- exportRequest{
			path:        r.URL.Path,
			authorize:   r.Header.Get("Authorization"),
			contentType: r.Header.Get("Content-Type"),
			body:        body,
			err:         err,
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	return server.URL, requests
}

func findLogRecord(
	t *testing.T, logs *collogspb.ExportLogsServiceRequest, body string,
) *logspb.LogRecord {
	t.Helper()
	for _, resourceLogs := range logs.GetResourceLogs() {
		for _, scopeLogs := range resourceLogs.GetScopeLogs() {
			for _, record := range scopeLogs.GetLogRecords() {
				if record.GetBody().GetStringValue() == body {
					return record
				}
			}
		}
	}
	require.Failf(t, "log record not exported", "%q", body)
	return nil
}

// unsetOtelEnv clears the variables loadOtelConfig reads.
func unsetOtelEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		otelTokenEnv, otelEndpointEnv, otelServiceNameEnv, otelEnvironmentEnv,
	} {
		t.Setenv(key, "")
	}
}
