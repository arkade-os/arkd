package config

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/arkade-os/arkd/pkg/arkd-signer/core/application"
	"github.com/arkade-os/arkd/pkg/arkd-signer/core/domain"
	"github.com/arkade-os/arkd/pkg/arkd-signer/telemetry"
	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/arkade-os/emulator/pkg/emulator"
	"github.com/btcsuite/btcd/btcec/v2"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/viper"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
)

var (
	Port                  = "PORT"
	LogLevel              = "LOG_LEVEL"
	SecretKey             = "SECRET_KEY"
	DeprecatedKeys        = "DEPRECATED_KEYS"
	EmulatorComputeLimits = "EMULATOR_COMPUTE_LIMITS"

	defaultPort     = 6061
	defaultLogLevel = int(log.InfoLevel)
)

type Config struct {
	Port     uint32
	LogLevel int

	SignerSvc     application.Service `json:"-"`
	ComputeLimits arkade.ComputeLimits
	MeterProvider metric.MeterProvider `json:"-"`
}

type deprecatedKey struct {
	Key        *btcec.PrivateKey
	CutoffDate int64
}

func LoadConfig() (*Config, error) {
	viper.SetEnvPrefix("ARKD_SIGNER")
	viper.AutomaticEnv()

	viper.SetDefault(Port, defaultPort)
	viper.SetDefault(LogLevel, defaultLogLevel)

	computeLimits, err := parseComputeLimits(viper.GetString(EmulatorComputeLimits))
	if err != nil {
		return nil, err
	}

	prvkey, deprecated, err := loadKeys(
		viper.GetString(SecretKey), viper.GetString(DeprecatedKeys),
	)
	if err != nil {
		return nil, fmt.Errorf("error while initializing services: %s", err)
	}

	meterProvider := otel.GetMeterProvider()
	signatureCounter, err := telemetry.NewSignatureCounter(meterProvider)
	if err != nil {
		return nil, err
	}

	keys := signerKeys(prvkey, deprecated)
	return &Config{
		Port:          viper.GetUint32(Port),
		LogLevel:      viper.GetInt(LogLevel),
		SignerSvc:     application.New(keys, emulator.New(computeLimits), signatureCounter),
		ComputeLimits: computeLimits,
		MeterProvider: meterProvider,
	}, nil
}

func signerKeys(prvkey *btcec.PrivateKey, deprecated []deprecatedKey) []*domain.SignerKey {
	keys := make([]*domain.SignerKey, 0, len(deprecated)+1)
	keys = append(keys, domain.NewSignerKey(prvkey, 0, true))
	for _, d := range deprecated {
		keys = append(keys, domain.NewSignerKey(d.Key, d.CutoffDate, false))
	}
	return keys
}

func loadKeys(
	secretKey, deprecatedKeys string,
) (*btcec.PrivateKey, []deprecatedKey, error) {
	if secretKey == "" {
		return nil, nil, fmt.Errorf("missing signer secret key (ARKD_SIGNER_SECRET_KEY)")
	}
	prvkey, err := parsePrivKey(secretKey)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid signer secret key, %w", err)
	}

	deprecated, err := parseDeprecatedKeys(deprecatedKeys)
	if err != nil {
		return nil, nil, err
	}

	currentPubkey := prvkey.PubKey().SerializeCompressed()
	for _, k := range deprecated {
		if bytes.Equal(k.Key.PubKey().SerializeCompressed(), currentPubkey) {
			return nil, nil, fmt.Errorf(
				"deprecated signer key %x matches the current signer key", currentPubkey,
			)
		}
	}

	return prvkey, deprecated, nil
}

func (c *Config) String() string {
	out, err := json.Marshal(c)
	if err != nil {
		return fmt.Sprintf("error while marshalling config JSON: %s", err)
	}
	return string(out)
}

// parseComputeLimits parses "OPCODE=limit,...", empty meaning the defaults.
// A malformed entry fails startup: the var tightens a DoS guard, a skipped
// typo would silently keep the larger default.
func parseComputeLimits(raw string) (arkade.ComputeLimits, error) {
	limits := arkade.DefaultComputeLimits()
	if raw == "" {
		return limits, nil
	}
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		name, valueStr, ok := strings.Cut(entry, "=")
		if !ok {
			return nil, fmt.Errorf("invalid compute limit %q: expected OPCODE=limit", entry)
		}
		name = strings.TrimSpace(name)
		valueStr = strings.TrimSpace(valueStr)
		val, err := strconv.Atoi(valueStr)
		if err != nil || val < 0 {
			return nil, fmt.Errorf(
				"invalid compute limit %q: value must be a non-negative integer", entry,
			)
		}
		opcode, found := arkade.OpcodeByName[name]
		if !found {
			return nil, fmt.Errorf("invalid compute limit %q: unknown opcode %q", entry, name)
		}
		limits[opcode] = val
	}
	return limits, nil
}

// parseDeprecatedKeys parses "<hexkey>[:<unix cutoff>],...".
func parseDeprecatedKeys(raw string) ([]deprecatedKey, error) {
	keys := make([]deprecatedKey, 0)
	for i, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}

		keyPart, cutoffPart, hasCutoff := strings.Cut(entry, ":")
		if strings.TrimSpace(keyPart) == "" {
			return nil, fmt.Errorf("invalid deprecated signer key #%d, missing hex key", i)
		}

		key, err := parsePrivKey(keyPart)
		if err != nil {
			return nil, fmt.Errorf("invalid deprecated signer key #%d, %w", i, err)
		}

		var cutoffDate int64
		if hasCutoff {
			cutoff, err := strconv.ParseInt(cutoffPart, 10, 64)
			if err != nil || cutoff < 0 {
				return nil, fmt.Errorf(
					"invalid deprecated signer key #%d, cutoff must be a positive unix time", i,
				)
			}
			cutoffDate = cutoff
		}

		keys = append(keys, deprecatedKey{Key: key, CutoffDate: cutoffDate})
	}
	return keys, nil
}

// btcec.PrivKeyFromBytes silently reduces mod N
func parsePrivKey(hexKey string) (*btcec.PrivateKey, error) {
	buf, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, fmt.Errorf("must be hex")
	}
	if len(buf) != 32 {
		return nil, fmt.Errorf("must be 32 bytes")
	}
	var scalar btcec.ModNScalar
	if overflow := scalar.SetByteSlice(buf); overflow || scalar.IsZero() {
		return nil, fmt.Errorf("must be a scalar in [1, N-1] for secp256k1")
	}
	return btcec.PrivKeyFromScalar(&scalar), nil
}
