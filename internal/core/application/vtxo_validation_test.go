package application

import (
	"testing"
	"time"

	"github.com/arkade-os/arkd/internal/core/ports"
	arklib "github.com/arkade-os/arkd/pkg/ark-lib"
	"github.com/arkade-os/arkd/pkg/ark-lib/script"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/stretchr/testify/require"
)

func TestValidateVtxoInput(t *testing.T) {
	signer := testPubkey(t)
	owner := testPubkey(t)
	delay := arklib.RelativeLocktime{Type: arklib.LocktimeTypeSecond, Value: 1024}
	settings := ports.Settings{SignerPubkey: signer}
	settings.UnilateralExitDelay = delay
	svc := &service{}

	// newVtxoScript returns the tapscripts and taproot key of a vtxo locked by owner and
	// cosigner, with an exit leaf for owner when exit is not zero.
	newVtxoScript := func(
		t *testing.T, cosigner *btcec.PublicKey, exit uint32,
	) ([]string, *btcec.PublicKey) {
		t.Helper()
		vtxoScript := &script.TapscriptsVtxoScript{Closures: []script.Closure{
			&script.MultisigClosure{PubKeys: []*btcec.PublicKey{owner, cosigner}},
		}}
		if exit > 0 {
			vtxoScript.Closures = append(vtxoScript.Closures, &script.CSVMultisigClosure{
				MultisigClosure: script.MultisigClosure{PubKeys: []*btcec.PublicKey{owner}},
				Locktime:        arklib.RelativeLocktime{Type: delay.Type, Value: exit},
			})
		}
		tapscripts, err := vtxoScript.Encode()
		require.NoError(t, err)
		tapKey, _, err := vtxoScript.TapTree()
		require.NoError(t, err)
		return tapscripts, tapKey
	}

	t.Run("valid", func(t *testing.T) {
		tests := []struct {
			name string
			exit uint32
		}{
			{name: "no exit leaf"},
			{name: "real exit leaf", exit: delay.Value},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				tapscripts, tapKey := newVtxoScript(t, signer, tt.exit)
				appErr := svc.validateVtxoInput(
					tapscripts, tapKey, time.Now().Unix(), "intent", 1, settings, nil,
				)
				require.NoError(t, appErr)
			})
		}
	})

	t.Run("invalid", func(t *testing.T) {
		tests := []struct {
			name        string
			exit        uint32
			signer      *btcec.PublicKey
			wrongKey    bool
			expectedErr string
		}{
			{name: "short real exit", exit: 512, signer: signer, expectedErr: "too short"},
			{name: "no exit and wrong signer", signer: owner, expectedErr: "signer pubkey"},
			{name: "no exit and wrong taproot key", signer: signer, wrongKey: true,
				expectedErr: "taproot key mismatch"},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				tapscripts, tapKey := newVtxoScript(t, tt.signer, tt.exit)
				if tt.wrongKey {
					tapKey = owner
				}
				appErr := svc.validateVtxoInput(
					tapscripts, tapKey, time.Now().Unix(), "intent", 1, settings, nil,
				)
				require.ErrorContains(t, appErr, tt.expectedErr)
			})
		}
	})
}
