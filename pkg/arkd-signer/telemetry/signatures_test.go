package telemetry

import (
	"testing"

	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func TestRecordSignatures(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		reader := sdkmetric.NewManualReader()
		provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		counter, err := NewSignatureCounter(provider)
		require.NoError(t, err)

		counter.RecordSignatures(t.Context(), "batch_finalization", 2, 1)
		counter.RecordSignatures(t.Context(), "intent", 1, 0)
		counter.RecordSignatures(t.Context(), "onchain_tx", 0, 0)

		var rm metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(t.Context(), &rm))
		require.Len(t, rm.ScopeMetrics, 1)
		require.Len(t, rm.ScopeMetrics[0].Metrics, 1)
		m := rm.ScopeMetrics[0].Metrics[0]
		require.Equal(t, "arkd_signer_signatures_total", m.Name)

		got := map[string]int64{}
		for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
			operation, _ := dp.Attributes.Value("operation")
			key, _ := dp.Attributes.Value("key")
			got[operation.AsString()+" "+key.AsString()] = dp.Value
		}
		require.Equal(t, map[string]int64{
			"batch_finalization current":    2,
			"batch_finalization deprecated": 1,
			"intent current":                1,
		}, got)
	})
}
