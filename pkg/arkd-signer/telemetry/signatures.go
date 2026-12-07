package telemetry

import (
	"context"
	"fmt"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const (
	meterName            = "github.com/arkade-os/arkd/pkg/arkd-signer"
	signaturesMetricName = "arkd_signer_signatures_total"
)

type SignatureCounter struct {
	counter metric.Int64Counter
}

func NewSignatureCounter(provider metric.MeterProvider) (*SignatureCounter, error) {
	counter, err := provider.Meter(meterName).Int64Counter(
		signaturesMetricName,
		metric.WithDescription("Signatures returned by sign calls, by operation and key role."),
	)
	if err != nil {
		return nil, fmt.Errorf("create signatures counter: %w", err)
	}
	return &SignatureCounter{counter}, nil
}

func (c *SignatureCounter) RecordSignatures(
	ctx context.Context, operation string, current, deprecated int,
) {
	c.add(ctx, operation, "current", current)
	c.add(ctx, operation, "deprecated", deprecated)
}

func (c *SignatureCounter) add(ctx context.Context, operation, key string, n int) {
	if n == 0 {
		return
	}
	c.counter.Add(ctx, int64(n), metric.WithAttributes(
		attribute.String("operation", operation), attribute.String("key", key),
	))
}
