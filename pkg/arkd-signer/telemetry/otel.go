package telemetry

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"

	log "github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/log/global"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
)

const (
	otelEndpointEnv    = "ARKD_SIGNER_OTEL_COLLECTOR_ENDPOINT"
	otelTokenEnv       = "ARKD_SIGNER_OTEL_TOKEN"
	otelServiceNameEnv = "ARKD_SIGNER_OTEL_SERVICE_NAME"
	otelEnvironmentEnv = "ARKD_SIGNER_OTEL_ENVIRONMENT"

	defaultServiceName        = "arkd-signer"
	defaultLogEndpointPath    = "/v1/logs"
	defaultMetricEndpointPath = "/v1/metrics"
)

// The hook emits to the global logger provider, so one is enough however many
// times Setup runs.
var hookOnce sync.Once

// OtelConfig configures telemetry export.
type OtelConfig struct {
	Endpoint    string // OTLP/HTTP collector URL; telemetry is off without one
	Token       string // optional bearer token
	ServiceName string
	Environment string
}

// Setup exports logs and metrics over OTLP/HTTP and returns a shutdown function
// that flushes both. It reads its own environment variables instead of the
// signer config, so that it can run first and export config failures too.
func Setup(ctx context.Context, version string) (func(context.Context) error, error) {
	cfg := loadOtelConfig()
	if cfg.Endpoint == "" {
		return func(context.Context) error { return nil }, nil
	}
	if err := validateEndpoint(cfg.Endpoint); err != nil {
		return nil, err
	}

	headers := map[string]string{}
	if cfg.Token != "" {
		headers["Authorization"] = "Bearer " + cfg.Token
	}

	attrs := []attribute.KeyValue{
		semconv.ServiceName(cfg.ServiceName),
		semconv.ServiceVersion(version),
	}
	if cfg.Environment != "" {
		attrs = append(attrs, semconv.DeploymentEnvironment(cfg.Environment))
	}
	res, err := resource.New(ctx, resource.WithAttributes(attrs...))
	if err != nil {
		return nil, fmt.Errorf("create telemetry resource: %w", err)
	}

	// The scheme of the URL selects plain HTTP or TLS.
	logExporter, err := otlploghttp.New(ctx,
		otlploghttp.WithEndpointURL(cfg.Endpoint+defaultLogEndpointPath),
		otlploghttp.WithHeaders(headers),
	)
	if err != nil {
		return nil, fmt.Errorf("create log exporter: %w", err)
	}

	loggerProvider := sdklog.NewLoggerProvider(
		sdklog.WithProcessor(sdklog.NewBatchProcessor(logExporter)),
		sdklog.WithResource(res),
	)

	metricExporter, err := otlpmetrichttp.New(ctx,
		otlpmetrichttp.WithEndpointURL(cfg.Endpoint+defaultMetricEndpointPath),
		otlpmetrichttp.WithHeaders(headers),
	)
	if err != nil {
		return nil, fmt.Errorf("create metric exporter: %w", err)
	}

	meterProvider := sdkmetric.NewMeterProvider(
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(metricExporter)),
		sdkmetric.WithResource(res),
	)

	global.SetLoggerProvider(loggerProvider)
	otel.SetMeterProvider(meterProvider)
	hookOnce.Do(func() { log.AddHook(NewOTelHook()) })

	return func(ctx context.Context) error {
		var metricErr error
		var wg sync.WaitGroup
		wg.Go(func() { metricErr = meterProvider.Shutdown(ctx) })
		logErr := loggerProvider.Shutdown(ctx)
		wg.Wait()
		return errors.Join(metricErr, logErr)
	}, nil
}

// loadOtelConfig reads the ARKD_SIGNER_OTEL_* variables. Telemetry is on only
// when an endpoint is set.
func loadOtelConfig() OtelConfig {
	cfg := OtelConfig{
		Endpoint:    envOr(otelEndpointEnv, ""),
		Token:       envOr(otelTokenEnv, ""),
		ServiceName: envOr(otelServiceNameEnv, defaultServiceName),
		Environment: envOr(otelEnvironmentEnv, ""),
	}
	if cfg.Endpoint == "" {
		return cfg
	}
	// The scheme picks plain HTTP or TLS; without one, TLS.
	if !strings.HasPrefix(cfg.Endpoint, "http://") &&
		!strings.HasPrefix(cfg.Endpoint, "https://") {
		cfg.Endpoint = "https://" + cfg.Endpoint
	}
	return cfg
}

// validateEndpoint accepts only host:port after the scheme loadOtelConfig sets.
func validateEndpoint(endpoint string) error {
	_, hostPort, _ := strings.Cut(endpoint, "://")
	_, port, err := net.SplitHostPort(hostPort)
	if err == nil {
		_, err = strconv.ParseUint(port, 10, 16)
	}
	if err != nil {
		return fmt.Errorf(
			"invalid OTLP endpoint %q, want host:port, http://host:port or https://host:port: %w",
			hostPort, err,
		)
	}
	return nil
}

func envOr(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}
