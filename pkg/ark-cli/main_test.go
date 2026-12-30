package main

import (
	"strings"
	"testing"

	clientlib "github.com/arkade-os/arkd/pkg/client-lib"
)

func TestOnchainReceiver(t *testing.T) {
	onchain := clientlib.Receiver{
		To: "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080", Amount: 1000,
	}
	otherOnchain := clientlib.Receiver{
		To: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", Amount: 2000,
	}
	offchain := clientlib.Receiver{To: "tark1offchain", Amount: 3000}

	t.Run("valid", func(t *testing.T) {
		receiver, err := onchainReceiver([]clientlib.Receiver{offchain, offchain})
		if err != nil || receiver != nil {
			t.Fatalf("expected no onchain receiver, got %v, %v", receiver, err)
		}

		receiver, err = onchainReceiver([]clientlib.Receiver{onchain})
		if err != nil {
			t.Fatal(err)
		}
		if receiver == nil || receiver.To != onchain.To || receiver.Amount != onchain.Amount {
			t.Fatalf("expected %v, got %v", onchain, receiver)
		}
	})

	t.Run("invalid", func(t *testing.T) {
		for _, receivers := range [][]clientlib.Receiver{
			{onchain, otherOnchain},
			{onchain, offchain},
			{offchain, onchain},
		} {
			_, err := onchainReceiver(receivers)
			if err == nil || !strings.Contains(err.Error(), "must be the only receiver") {
				t.Fatalf("expected an error for %v, got %v", receivers, err)
			}
		}

		withAsset := onchain
		withAsset.Assets = []clientlib.Asset{{AssetId: "asset", Amount: 1}}
		_, err := onchainReceiver([]clientlib.Receiver{withAsset})
		if err == nil || !strings.Contains(err.Error(), "cannot send assets") {
			t.Fatalf("expected an error for an asset, got %v", err)
		}
	})
}
