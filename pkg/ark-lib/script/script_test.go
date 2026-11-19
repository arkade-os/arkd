package script_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	arklib "github.com/arkade-os/arkd/pkg/ark-lib"
	"github.com/arkade-os/arkd/pkg/ark-lib/script"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

const (
	exPubKey1               = "f8352deebdf5658d95875d89656112b1dd150f176c702eea4f91a91527e48e26"
	exPubKey2               = "fc68d5ea9279cc9d2c57e6885e21bbaee9c3aec85089f1d6c705c017d321ea84"
	exHash                  = "628850CB844FE63C308C62AFC8BC5351F1952A7F"
	sequenceExample         = "03070040"
	disabledSequenceExample = "ffffffff"
	exampleLocktime         = "049a696167"
)

func TestDecodeClosure(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		fixtures := validDecodeClosureVectors()

		for _, f := range fixtures {
			t.Run(f.name, func(t *testing.T) {
				scriptBytes, err := hex.DecodeString(f.script)
				require.NoError(t, err)

				closure, err := script.DecodeClosure(scriptBytes)
				require.NoError(t, err)
				require.NotNil(t, closure)
			})
		}
	})

	t.Run("invalid", func(t *testing.T) {
		fixtures := invalidDecodeClosureVectors()

		for _, f := range fixtures {
			t.Run(f.name, func(t *testing.T) {
				scriptBytes, err := hex.DecodeString(f.script)
				require.NoError(t, err)
				closure, err := script.DecodeClosure(scriptBytes)
				require.Nil(t, closure)
				require.Error(t, err)
			})
		}
	})
}

type decodeClosureFixture struct {
	name   string
	script string
}

// extracted as a helper function in order to seed fuzz test
func validDecodeClosureVectors() []decodeClosureFixture {
	return []decodeClosureFixture{
		{
			name: "multisig closure 1 key",
			script: fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "multisig closure 2 keys",
			script: fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey2 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "csv multisig closure 1 key",
			script: sequenceExample +
				fmt.Sprintf("%x", txscript.OP_CHECKSEQUENCEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "csv multisig closure 2 pub keys",
			script: sequenceExample +
				fmt.Sprintf("%x", txscript.OP_CHECKSEQUENCEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey2 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "csv multisig closure OP_0 sequence",
			script: fmt.Sprintf("%02x", txscript.OP_0) +
				fmt.Sprintf("%x", txscript.OP_CHECKSEQUENCEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "csv multisig closure OP_1 sequence",
			script: fmt.Sprintf("%02x", txscript.OP_1) +
				fmt.Sprintf("%x", txscript.OP_CHECKSEQUENCEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "cltv multisig closure 1 pub key",
			script: exampleLocktime +
				fmt.Sprintf("%x", txscript.OP_CHECKLOCKTIMEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "cltv multisig closure 2 pub keys",
			script: exampleLocktime +
				fmt.Sprintf("%x", txscript.OP_CHECKLOCKTIMEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey2 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "cltv multisig closure 1 byte locktime",
			script: fmt.Sprintf("%x", txscript.OP_1) +
				fmt.Sprintf("%x", txscript.OP_CHECKLOCKTIMEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},

		{
			name: "cltv multisig closure 2 byte locktime",
			script: "02f401" + // 500
				fmt.Sprintf("%x", txscript.OP_CHECKLOCKTIMEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "cltv multisig closure 3 byte locktime",
			script: "03a08601" + // 100_000
				fmt.Sprintf("%x", txscript.OP_CHECKLOCKTIMEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "cltv multisig closure 4 byte locktime",
			script: "040065cd1d" + // 500_000_000
				fmt.Sprintf("%x", txscript.OP_CHECKLOCKTIMEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "cltv multisig closure 5 byte locktime",
			script: "05ffffffff00" + // max uint32 nLockTime
				fmt.Sprintf("%x", txscript.OP_CHECKLOCKTIMEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "multisig closure with condition 2 nums that add up to 8",
			script: fmt.Sprintf("%x", txscript.OP_5) +
				fmt.Sprintf("%x", txscript.OP_3) +
				fmt.Sprintf("%x", txscript.OP_2DUP) +
				fmt.Sprintf("%x", txscript.OP_ADD) +
				fmt.Sprintf("%x", txscript.OP_8) +
				fmt.Sprintf("%x", txscript.OP_EQUALVERIFY) +
				fmt.Sprintf("%x", txscript.OP_SUB) +
				fmt.Sprintf("%x", txscript.OP_2) +
				fmt.Sprintf("%x", txscript.OP_EQUAL) +
				fmt.Sprintf("%x", txscript.OP_VERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey2 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "multisig closure with condition verify secret against hash",
			script: fmt.Sprintf("%x", txscript.OP_1) +
				fmt.Sprintf("%x", txscript.OP_HASH160) +
				fmt.Sprintf("%x", txscript.OP_DATA_20) +
				exHash +
				fmt.Sprintf("%x", txscript.OP_EQUAL) +
				fmt.Sprintf("%x", txscript.OP_VERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey2 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "csv multisig closure with condition verify secret against hash",
			script: fmt.Sprintf("%x", txscript.OP_1) +
				fmt.Sprintf("%x", txscript.OP_HASH160) +
				fmt.Sprintf("%x", txscript.OP_DATA_20) +
				exHash +
				fmt.Sprintf("%x", txscript.OP_EQUAL) +
				fmt.Sprintf("%x", txscript.OP_VERIFY) +
				sequenceExample +
				fmt.Sprintf("%x", txscript.OP_CHECKSEQUENCEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey2 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
	}
}

// extracted as a helper function in order to seed fuzz test
func invalidDecodeClosureVectors() []decodeClosureFixture {
	return []decodeClosureFixture{
		{
			name: "condition multisig closure with CLTV in the condition",
			script: "040065cd1d" + // 500_000_000
				fmt.Sprintf("%x", txscript.OP_CHECKLOCKTIMEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_VERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "condition csv multisig closure with CSV in the condition",
			script: fmt.Sprintf("%x", txscript.OP_10) +
				fmt.Sprintf("%x", txscript.OP_CHECKSEQUENCEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_VERIFY) +
				fmt.Sprintf("%x", txscript.OP_10) +
				fmt.Sprintf("%x", txscript.OP_CHECKSEQUENCEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "cltv multisig closure OP_NOP locktime",
			script: fmt.Sprintf("%x", txscript.OP_NOP) +
				fmt.Sprintf("%x", txscript.OP_CHECKLOCKTIMEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "cltv multisig closure negative locktime",
			// -19883: BIP65 fails outright on a negative locktime
			script: "02abcd" +
				fmt.Sprintf("%x", txscript.OP_CHECKLOCKTIMEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "cltv multisig closure locktime above uint32",
			// 4294967296 (2^32): smallest positive value above uint32
			script: "050000000001" +
				fmt.Sprintf("%x", txscript.OP_CHECKLOCKTIMEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "csv multisig closure OP_NOP sequence",
			script: fmt.Sprintf("%x", txscript.OP_NOP) +
				fmt.Sprintf("%x", txscript.OP_CHECKSEQUENCEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "multisig closure missing OP_CHECKSIG",
			script: fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey2,
		},
		{
			name: "multisig closure missing OP_DATA_32 for first pubkey",
			script: exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey2 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "multisig closure OP_DATA_32 for second pubkey",
			script: fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "csv multisig closure missing sequence",
			script: fmt.Sprintf("%x", txscript.OP_CHECKSEQUENCEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey2 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "csv multisig closure missing OP_CHECKSEQUENCEVERIFY",
			script: sequenceExample +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey2 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "csv multisig closure disabled timelock sequence",
			script: disabledSequenceExample +
				fmt.Sprintf("%x", txscript.OP_CHECKSEQUENCEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey2 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "cltv multisig closure missing locktime",
			script: fmt.Sprintf("%x", txscript.OP_CHECKLOCKTIMEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey2 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "cltv multisig closure missing OP_CHECKLOCKTIMEVERIFY",
			script: exampleLocktime +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey2 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "cltv multisig closure invalid 1 byte locktime (not minimal)",
			script: "010f00" +
				fmt.Sprintf("%x", txscript.OP_CHECKLOCKTIMEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey2 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "cltv multisig closure invalid small int locktime (not minimal)",
			script: "010f" +
				fmt.Sprintf("%x", txscript.OP_CHECKLOCKTIMEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey2 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "cltv multisig closure invalid 7 bytes locktime",
			script: "070001000010101010" +
				fmt.Sprintf("%x", txscript.OP_CHECKLOCKTIMEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey2 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "multisig closure with condition missing OP_VERIFY",
			script: fmt.Sprintf("%x", txscript.OP_1) +
				fmt.Sprintf("%x", txscript.OP_HASH160) +
				fmt.Sprintf("%x", txscript.OP_DATA_20) +
				exHash +
				fmt.Sprintf("%x", txscript.OP_EQUAL) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey2 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "csv multisig closure with condition missing OP_VERIFY",
			script: fmt.Sprintf("%x", txscript.OP_1) +
				fmt.Sprintf("%x", txscript.OP_HASH160) +
				fmt.Sprintf("%x", txscript.OP_DATA_20) +
				exHash +
				fmt.Sprintf("%x", txscript.OP_EQUAL) +
				sequenceExample +
				fmt.Sprintf("%x", txscript.OP_CHECKSEQUENCEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey2 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "csv multisig with condition missing sequence",
			script: fmt.Sprintf("%x", txscript.OP_1) +
				fmt.Sprintf("%x", txscript.OP_HASH160) +
				fmt.Sprintf("%x", txscript.OP_DATA_20) +
				exHash +
				fmt.Sprintf("%x", txscript.OP_EQUAL) +
				fmt.Sprintf("%x", txscript.OP_VERIFY) +
				fmt.Sprintf("%x", txscript.OP_CHECKSEQUENCEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey2 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "csv multisig with condition missing OP_CHECKSEQUENCEVERIFY",
			script: fmt.Sprintf("%x", txscript.OP_1) +
				fmt.Sprintf("%x", txscript.OP_HASH160) +
				fmt.Sprintf("%x", txscript.OP_DATA_20) +
				exHash +
				fmt.Sprintf("%x", txscript.OP_EQUAL) +
				fmt.Sprintf("%x", txscript.OP_VERIFY) +
				sequenceExample +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey2 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "csv multisig with condition disabled timelock sequence",
			script: fmt.Sprintf("%x", txscript.OP_1) +
				fmt.Sprintf("%x", txscript.OP_HASH160) +
				fmt.Sprintf("%x", txscript.OP_DATA_20) +
				exHash +
				fmt.Sprintf("%x", txscript.OP_EQUAL) +
				fmt.Sprintf("%x", txscript.OP_VERIFY) +
				disabledSequenceExample +
				fmt.Sprintf("%x", txscript.OP_CHECKSEQUENCEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIGVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey2 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			// OP_SUCCESS opcodes (here OP_CAT) make a tapscript leaf spendable
			// by anyone, so they must never be accepted in a closure script.
			name: "condition multisig closure with OP_SUCCESS opcode",
			script: fmt.Sprintf("%x", txscript.OP_CAT) +
				fmt.Sprintf("%x", txscript.OP_VERIFY) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
		{
			name: "condition csv multisig closure with OP_SUCCESS opcode",
			script: fmt.Sprintf("%x", txscript.OP_CAT) +
				fmt.Sprintf("%x", txscript.OP_VERIFY) +
				sequenceExample +
				fmt.Sprintf("%x", txscript.OP_CHECKSEQUENCEVERIFY) +
				fmt.Sprintf("%x", txscript.OP_DROP) +
				fmt.Sprintf("%x", txscript.OP_DATA_32) +
				exPubKey1 +
				fmt.Sprintf("%x", txscript.OP_CHECKSIG),
		},
	}
}

// opSuccessOpcodes returns every byte value that BIP-342 treats as an
// OP_SUCCESS opcode. In tapscript leaf execution any of these makes the script
// succeed unconditionally, so DecodeClosure must reject scripts containing them.
func opSuccessOpcodes() []byte {
	opcodes := []byte{
		80, 98,
		126, 127, 128, 129,
		131, 132, 133, 134,
		137, 138,
		141, 142,
		149, 150, 151, 152, 153,
	}
	for op := 187; op <= 254; op++ {
		opcodes = append(opcodes, byte(op))
	}
	return opcodes
}

// TestDecodeClosureRejectsOpSuccess ensures that no closure script containing
// an OP_SUCCESS opcode can ever be decoded into a valid closure. This is a
// critical safety property: an OP_SUCCESS opcode in a tapscript leaf lets
// anyone spend the output without satisfying the closure.
func TestDecodeClosureRejectsOpSuccess(t *testing.T) {
	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	pub := priv.PubKey()

	for _, op := range opSuccessOpcodes() {
		t.Run(fmt.Sprintf("op_success_0x%02x_in_condition", op), func(t *testing.T) {
			closure := &script.ConditionMultisigClosure{
				MultisigClosure: script.MultisigClosure{
					PubKeys: []*btcec.PublicKey{pub},
					Type:    script.MultisigTypeChecksig,
				},
				Condition: []byte{op},
			}

			scriptBytes, err := closure.Script()
			require.NoError(t, err)

			decoded, err := script.DecodeClosure(scriptBytes)
			require.Error(t, err, "OP_SUCCESS 0x%02x must be rejected", op)
			require.Nil(t, decoded)
		})
	}
}

func TestRoundTripCSV(t *testing.T) {
	seckey, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	csvSig := &script.CSVMultisigClosure{
		MultisigClosure: script.MultisigClosure{
			PubKeys: []*btcec.PublicKey{seckey.PubKey()},
		},
		Locktime: arklib.RelativeLocktime{Type: arklib.LocktimeTypeSecond, Value: 1024},
	}

	leaf, err := csvSig.Script()
	require.NoError(t, err)

	var cl script.CSVMultisigClosure

	valid, err := cl.Decode(leaf)
	require.NoError(t, err)
	require.True(t, valid)

	require.Equal(t, csvSig.Locktime.Value, cl.Locktime.Value)
}

func TestMultisigClosure(t *testing.T) {
	// Generate some test keys
	prvkey1, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	pubkey1 := prvkey1.PubKey()

	prvkey2, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	pubkey2 := prvkey2.PubKey()

	t.Run("valid 2-of-2 multisig", func(t *testing.T) {
		closure := &script.MultisigClosure{
			PubKeys: []*btcec.PublicKey{pubkey1, pubkey2},
		}

		// Generate script
		scriptBytes, err := closure.Script()
		require.NoError(t, err)

		// Test decoding
		decodedClosure := &script.MultisigClosure{}
		valid, err := decodedClosure.Decode(scriptBytes)
		require.NoError(t, err)
		require.True(t, valid)
		require.Equal(t, 2, len(decodedClosure.PubKeys))

		// Compare serialized pubkeys
		require.Equal(t,
			schnorr.SerializePubKey(pubkey1),
			schnorr.SerializePubKey(decodedClosure.PubKeys[0]),
		)
		require.Equal(t,
			schnorr.SerializePubKey(pubkey2),
			schnorr.SerializePubKey(decodedClosure.PubKeys[1]),
		)
	})

	t.Run("valid single key multisig", func(t *testing.T) {
		closure := &script.MultisigClosure{
			PubKeys: []*btcec.PublicKey{pubkey1},
		}

		scriptBytes, err := closure.Script()
		require.NoError(t, err)

		decodedClosure := &script.MultisigClosure{}
		valid, err := decodedClosure.Decode(scriptBytes)
		require.NoError(t, err)
		require.True(t, valid)
		require.Equal(t, 1, len(decodedClosure.PubKeys))

		// Compare serialized pubkey
		require.Equal(t,
			schnorr.SerializePubKey(pubkey1),
			schnorr.SerializePubKey(decodedClosure.PubKeys[0]),
		)
	})

	t.Run("invalid empty script", func(t *testing.T) {
		closure := &script.MultisigClosure{}
		valid, err := closure.Decode([]byte{})
		require.Error(t, err)
		require.False(t, valid)
	})

	t.Run("invalid script - wrong data push", func(t *testing.T) {
		scriptBytes := []byte{txscript.OP_DATA_33} // Wrong size for schnorr pubkey
		closure := &script.MultisigClosure{}
		valid, err := closure.Decode(scriptBytes)
		require.NoError(t, err)
		require.False(t, valid)
	})

	t.Run("invalid script - missing checksig", func(t *testing.T) {
		pubkeyBytes := schnorr.SerializePubKey(pubkey1)
		scriptBytes := []byte{txscript.OP_DATA_32}
		scriptBytes = append(scriptBytes, pubkeyBytes...)
		// Missing OP_CHECKSIG

		closure := &script.MultisigClosure{}
		valid, err := closure.Decode(scriptBytes)
		require.NoError(t, err)
		require.False(t, valid)
	})

	t.Run("invalid script - extra data after checksig", func(t *testing.T) {
		pubkeyBytes := schnorr.SerializePubKey(pubkey1)
		scriptBytes := []byte{txscript.OP_DATA_32}
		scriptBytes = append(scriptBytes, pubkeyBytes...)
		scriptBytes = append(scriptBytes, txscript.OP_CHECKSIG)
		scriptBytes = append(scriptBytes, 0x00) // Extra unwanted byte

		closure := &script.MultisigClosure{}
		valid, err := closure.Decode(scriptBytes)
		require.NoError(t, err)
		require.False(t, valid)
	})

	t.Run("valid 12-of-12 multisig", func(t *testing.T) {
		// Generate 12 keys
		pubkeys := make([]*btcec.PublicKey, 12)
		for i := 0; i < 12; i++ {
			prvkey, err := btcec.NewPrivateKey()
			require.NoError(t, err)
			pubkeys[i] = prvkey.PubKey()
		}

		closure := &script.MultisigClosure{
			PubKeys: pubkeys,
		}

		// Generate script
		scriptBytes, err := closure.Script()
		require.NoError(t, err)

		// Test decoding
		decodedClosure := &script.MultisigClosure{}
		valid, err := decodedClosure.Decode(scriptBytes)
		require.NoError(t, err)
		require.True(t, valid)
		require.Equal(t, 12, len(decodedClosure.PubKeys))

		// Compare all serialized pubkeys
		for i := 0; i < 12; i++ {
			require.Equal(t,
				schnorr.SerializePubKey(pubkeys[i]),
				schnorr.SerializePubKey(decodedClosure.PubKeys[i]),
			)
		}
	})
}

func TestCSVMultisigClosure(t *testing.T) {
	// Generate test keys
	prvkey1, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	pubkey1 := prvkey1.PubKey()

	prvkey2, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	pubkey2 := prvkey2.PubKey()

	t.Run("valid single key CSV", func(t *testing.T) {
		csvSig := &script.CSVMultisigClosure{
			MultisigClosure: script.MultisigClosure{
				PubKeys: []*btcec.PublicKey{pubkey1},
			},
			Locktime: arklib.RelativeLocktime{Type: arklib.LocktimeTypeSecond, Value: 1024},
		}

		scriptBytes, err := csvSig.Script()
		require.NoError(t, err)

		decodedCSV := &script.CSVMultisigClosure{}
		valid, err := decodedCSV.Decode(scriptBytes)
		require.NoError(t, err)
		require.True(t, valid)
		require.Equal(t, uint32(1024), uint32(decodedCSV.Locktime.Value))
		require.Equal(t, 1, len(decodedCSV.PubKeys))
		require.Equal(t,
			schnorr.SerializePubKey(pubkey1),
			schnorr.SerializePubKey(decodedCSV.PubKeys[0]),
		)
	})

	t.Run("valid 2-of-2 CSV", func(t *testing.T) {
		csvSig := &script.CSVMultisigClosure{
			MultisigClosure: script.MultisigClosure{
				PubKeys: []*btcec.PublicKey{pubkey1, pubkey2},
			},
			Locktime: arklib.RelativeLocktime{
				Type:  arklib.LocktimeTypeSecond,
				Value: 512 * 4,
			}, // ~2 weeks
		}

		scriptBytes, err := csvSig.Script()
		require.NoError(t, err)

		decodedCSV := &script.CSVMultisigClosure{}
		valid, err := decodedCSV.Decode(scriptBytes)
		require.NoError(t, err)
		require.True(t, valid)
		require.Equal(t, uint32(512*4), uint32(decodedCSV.Locktime.Value))
		require.Equal(t, 2, len(decodedCSV.PubKeys))
		require.Equal(t,
			schnorr.SerializePubKey(pubkey1),
			schnorr.SerializePubKey(decodedCSV.PubKeys[0]),
		)
		require.Equal(t,
			schnorr.SerializePubKey(pubkey2),
			schnorr.SerializePubKey(decodedCSV.PubKeys[1]),
		)
	})

	t.Run("invalid empty script", func(t *testing.T) {
		csvSig := &script.CSVMultisigClosure{}
		valid, err := csvSig.Decode([]byte{})
		require.Error(t, err)
		require.False(t, valid)
	})

	t.Run("invalid CSV value", func(t *testing.T) {
		// Create a script with invalid CSV value
		pubkeyBytes := schnorr.SerializePubKey(pubkey1)
		scriptBytes := []byte{txscript.OP_DATA_32}
		scriptBytes = append(scriptBytes, pubkeyBytes...)
		scriptBytes = append(scriptBytes, txscript.OP_CHECKSIG)
		scriptBytes = append(scriptBytes, 0xFF) // Invalid CSV value

		csvSig := &script.CSVMultisigClosure{}
		valid, err := csvSig.Decode(scriptBytes)
		require.NoError(t, err)
		require.False(t, valid)
	})

	t.Run("max timelock", func(t *testing.T) {
		csvSig := &script.CSVMultisigClosure{
			MultisigClosure: script.MultisigClosure{
				PubKeys: []*btcec.PublicKey{pubkey1},
			},
			Locktime: arklib.RelativeLocktime{
				Type:  arklib.LocktimeTypeSecond,
				Value: arklib.SECONDS_MAX,
			}, // Maximum allowed value
		}

		scriptBytes, err := csvSig.Script()
		require.NoError(t, err)

		decodedCSV := &script.CSVMultisigClosure{}
		valid, err := decodedCSV.Decode(scriptBytes)
		require.NoError(t, err)
		require.True(t, valid)
		require.Equal(t, uint32(arklib.SECONDS_MAX), decodedCSV.Locktime.Value)
	})

	t.Run("all block locktimes", func(t *testing.T) {
		for value := uint32(0); value <= arklib.SEQUENCE_LOCKTIME_MASK; value++ {
			csvSig := &script.CSVMultisigClosure{
				MultisigClosure: script.MultisigClosure{
					PubKeys: []*btcec.PublicKey{pubkey1},
				},
				Locktime: arklib.RelativeLocktime{
					Type:  arklib.LocktimeTypeBlock,
					Value: value,
				},
			}

			scriptBytes, err := csvSig.Script()
			require.NoError(t, err)

			decodedCSV := &script.CSVMultisigClosure{}
			valid, err := decodedCSV.Decode(scriptBytes)
			require.NoError(t, err)
			require.True(t, valid)
			require.Equal(t, arklib.LocktimeTypeBlock, decodedCSV.Locktime.Type)
			require.Equal(t, value, decodedCSV.Locktime.Value)
		}
	})
}

func TestMultisigClosureWitness(t *testing.T) {
	// Generate test keys
	priv1, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	pub1 := priv1.PubKey()

	priv2, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	pub2 := priv2.PubKey()

	// Mock control block
	controlBlock := []byte("control block")

	testCases := []struct {
		name        string
		closure     *script.MultisigClosure
		signatures  map[string][]byte
		expectError bool
	}{
		{
			name: "single signature success",
			closure: &script.MultisigClosure{
				PubKeys: []*btcec.PublicKey{pub1},
			},
			signatures: map[string][]byte{
				hex.EncodeToString(schnorr.SerializePubKey(pub1)): []byte("signature1"),
			},
			expectError: false,
		},
		{
			name: "multiple signatures success",
			closure: &script.MultisigClosure{
				PubKeys: []*btcec.PublicKey{pub1, pub2},
			},
			signatures: map[string][]byte{
				hex.EncodeToString(schnorr.SerializePubKey(pub1)): []byte("signature1"),
				hex.EncodeToString(schnorr.SerializePubKey(pub2)): []byte("signature2"),
			},
			expectError: false,
		},
		{
			name: "missing signature",
			closure: &script.MultisigClosure{
				PubKeys: []*btcec.PublicKey{pub1, pub2},
			},
			signatures: map[string][]byte{
				hex.EncodeToString(schnorr.SerializePubKey(pub1)): []byte("signature1"),
			},
			expectError: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			witness, err := tc.closure.Witness(controlBlock, tc.signatures)
			if tc.expectError {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)

			// Total witness stack should be: signatures + script + control block
			expectedLen := len(tc.closure.PubKeys) + 2
			require.Equal(t, expectedLen, len(witness))

			// Verify signatures are in correct order (reverse order of pubkeys)
			for i := len(tc.closure.PubKeys) - 1; i >= 0; i-- {
				expectedSig := tc.signatures[hex.EncodeToString(schnorr.SerializePubKey(tc.closure.PubKeys[i]))]
				witnessIndex := len(witness) - 3 - i
				require.Equal(t, expectedSig, witness[:len(witness)-2][witnessIndex])
			}

			// Verify script is present
			script, err := tc.closure.Script()
			require.NoError(t, err)
			require.Equal(t, script, witness[len(witness)-2])

			// Verify control block is last
			require.Equal(t, controlBlock, witness[len(witness)-1])
		})
	}
}

func TestCSVMultisigClosureWitness(t *testing.T) {
	// Generate test keys
	priv1, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	pub1 := priv1.PubKey()

	// Create test signature
	testSig := []byte("signature1")
	signatures := map[string][]byte{
		hex.EncodeToString(schnorr.SerializePubKey(pub1)): testSig,
	}

	controlBlock := []byte("control block")

	closure := &script.CSVMultisigClosure{
		MultisigClosure: script.MultisigClosure{
			PubKeys: []*btcec.PublicKey{pub1},
		},
		Locktime: arklib.RelativeLocktime{Type: arklib.LocktimeTypeBlock, Value: 144},
	}

	witness, err := closure.Witness(controlBlock, signatures)
	require.NoError(t, err)

	// Should contain: signature + script + control block
	require.Equal(t, 3, len(witness))
	require.Equal(t, testSig, witness[0])

	script, err := closure.Script()
	require.NoError(t, err)
	require.Equal(t, script, witness[1])
	require.Equal(t, controlBlock, witness[2])

	// Test missing signature
	_, err = closure.Witness(controlBlock, nil)
	require.Error(t, err)
}

func TestDecodeChecksigAdd(t *testing.T) {
	// Generate some test public keys
	pubkey1, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	pubkey2, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	pubkey3, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	pubkeys := []*btcec.PublicKey{pubkey1.PubKey(), pubkey2.PubKey(), pubkey3.PubKey()}

	// Create a script for 3-of-3 multisig using CHECKSIGADD
	scriptBuilder := txscript.NewScriptBuilder().
		AddData(schnorr.SerializePubKey(pubkeys[0])).
		AddOp(txscript.OP_CHECKSIG).
		AddData(schnorr.SerializePubKey(pubkeys[1])).
		AddOp(txscript.OP_CHECKSIGADD).
		AddData(schnorr.SerializePubKey(pubkeys[2])).
		AddOp(txscript.OP_CHECKSIGADD).
		AddInt64(3).
		AddOp(txscript.OP_NUMEQUAL)

	scriptBytes, err := scriptBuilder.Script()
	require.NoError(t, err, "failed to build script")

	// Decode the script
	multisigClosure := &script.MultisigClosure{}
	valid, err := multisigClosure.Decode(scriptBytes)
	require.NoError(t, err, "failed to decode script")
	require.True(t, valid, "script should be valid")
	require.Equal(
		t,
		script.MultisigTypeChecksigAdd,
		multisigClosure.Type,
		"expected MultisigTypeChecksigAdd",
	)
	require.Equal(t, 3, len(multisigClosure.PubKeys), "expected 3 public keys")
}

func TestCLTVMultisigClosure(t *testing.T) {
	// Generate test keys
	privkey1, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	pubkey1 := privkey1.PubKey()

	privkey2, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	pubkey2 := privkey2.PubKey()

	t.Run("valid single key with CLTV", func(t *testing.T) {
		closure := &script.CLTVMultisigClosure{
			MultisigClosure: script.MultisigClosure{
				PubKeys: []*btcec.PublicKey{pubkey1},
				Type:    script.MultisigTypeChecksig,
			},
			Locktime: arklib.AbsoluteLocktime(time.Now().Unix()),
		}

		scriptBytes, err := closure.Script()
		require.NoError(t, err)

		decodedClosure := &script.CLTVMultisigClosure{}
		valid, err := decodedClosure.Decode(scriptBytes)
		require.NoError(t, err)
		require.True(t, valid)
		require.Equal(t, closure.Locktime, decodedClosure.Locktime)
		require.Equal(t, 1, len(decodedClosure.PubKeys))
		require.Equal(
			t,
			schnorr.SerializePubKey(pubkey1),
			schnorr.SerializePubKey(decodedClosure.PubKeys[0]),
		)
	})

	t.Run("valid single key with CLTV height", func(t *testing.T) {
		closure := &script.CLTVMultisigClosure{
			MultisigClosure: script.MultisigClosure{
				PubKeys: []*btcec.PublicKey{pubkey1},
				Type:    script.MultisigTypeChecksig,
			},
			Locktime: arklib.AbsoluteLocktime(3000),
		}

		scriptBytes, err := closure.Script()
		require.NoError(t, err)

		decodedClosure := &script.CLTVMultisigClosure{}
		valid, err := decodedClosure.Decode(scriptBytes)
		require.NoError(t, err)
		require.True(t, valid)
		require.Equal(t, closure.Locktime, decodedClosure.Locktime)
		require.Equal(t, 1, len(decodedClosure.PubKeys))
		require.Equal(
			t,
			schnorr.SerializePubKey(pubkey1),
			schnorr.SerializePubKey(decodedClosure.PubKeys[0]),
		)
	})

	t.Run("valid two keys with CLTV", func(t *testing.T) {
		closure := &script.CLTVMultisigClosure{
			MultisigClosure: script.MultisigClosure{
				PubKeys: []*btcec.PublicKey{pubkey1, pubkey2},
				Type:    script.MultisigTypeChecksig,
			},
			Locktime: arklib.AbsoluteLocktime(time.Now().Unix()),
		}

		scriptBytes, err := closure.Script()
		require.NoError(t, err)

		decodedClosure := &script.CLTVMultisigClosure{}
		valid, err := decodedClosure.Decode(scriptBytes)
		require.NoError(t, err)
		require.True(t, valid)
		require.Equal(t, closure.Locktime, decodedClosure.Locktime)
		require.Equal(t, 2, len(decodedClosure.PubKeys))
	})

	t.Run("valid two keys with CLTV using checksigadd", func(t *testing.T) {
		closure := &script.CLTVMultisigClosure{
			MultisigClosure: script.MultisigClosure{
				PubKeys: []*btcec.PublicKey{pubkey1, pubkey2},
				Type:    script.MultisigTypeChecksigAdd,
			},
			Locktime: arklib.AbsoluteLocktime(time.Now().Unix()),
		}

		scriptBytes, err := closure.Script()
		require.NoError(t, err)

		decodedClosure := &script.CLTVMultisigClosure{}
		valid, err := decodedClosure.Decode(scriptBytes)
		require.NoError(t, err)
		require.True(t, valid)
		require.Equal(t, closure.Locktime, decodedClosure.Locktime)
		require.Equal(t, closure.Type, decodedClosure.Type)
		require.Equal(t, 2, len(decodedClosure.PubKeys))
	})

	t.Run("witness generation", func(t *testing.T) {
		closure := &script.CLTVMultisigClosure{
			MultisigClosure: script.MultisigClosure{
				PubKeys: []*btcec.PublicKey{pubkey1, pubkey2},
				Type:    script.MultisigTypeChecksig,
			},
			Locktime: arklib.AbsoluteLocktime(time.Now().Unix()),
		}

		controlBlock := bytes.Repeat([]byte{0x00}, 32)
		signatures := map[string][]byte{
			hex.EncodeToString(schnorr.SerializePubKey(pubkey1)): bytes.Repeat([]byte{0x01}, 64),
			hex.EncodeToString(schnorr.SerializePubKey(pubkey2)): bytes.Repeat([]byte{0x01}, 64),
		}

		witness, err := closure.Witness(controlBlock, signatures)
		require.NoError(t, err)
		require.Equal(t, 4, len(witness)) // 2 sigs + script + control block

		script, err := closure.Script()
		require.NoError(t, err)
		require.Equal(t, script, witness[2])
		require.Equal(t, controlBlock, witness[3])
	})

	t.Run("invalid cases", func(t *testing.T) {
		validClosure := &script.CLTVMultisigClosure{
			MultisigClosure: script.MultisigClosure{
				PubKeys: []*btcec.PublicKey{pubkey1},
				Type:    script.MultisigTypeChecksig,
			},
			Locktime: arklib.AbsoluteLocktime(time.Now().Unix()),
		}
		scriptBytes, err := validClosure.Script()
		require.NoError(t, err)
		emptyScriptErr := "empty script"

		testCases := []struct {
			name   string
			script []byte
			err    *string
		}{
			{
				name:   "empty script",
				script: []byte{},
				err:    &emptyScriptErr,
			},
			{
				name: "invalid CLTV index",
				script: append(
					[]byte{txscript.OP_CHECKLOCKTIMEVERIFY, txscript.OP_DROP},
					scriptBytes...),
			},
			{
				name:   "missing CLTV",
				script: scriptBytes[5:],
			},
			{
				name:   "invalid multisig after CLTV",
				script: append(scriptBytes[:len(scriptBytes)-1], txscript.OP_CHECKSIGVERIFY),
			},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				closure := &script.CLTVMultisigClosure{}
				valid, err := closure.Decode(tc.script)
				require.False(t, valid)
				if tc.err != nil {
					require.Contains(t, err.Error(), *tc.err)
				} else {
					require.NoError(t, err)
				}
			})
		}
	})
}

func TestExecuteBoolScript(t *testing.T) {
	testCases := executeBoolScriptFixtures(t)

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			valid, err := script.EvaluateScriptToBool(tc.script, tc.witness)

			if tc.expectErr {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			require.Equal(t, tc.returnValue, valid)
		})
	}
}

type executeBoolScriptFixture struct {
	name        string
	script      []byte
	witness     wire.TxWitness
	returnValue bool
	expectErr   bool
}

func executeBoolScriptFixtures(tb testing.TB) []executeBoolScriptFixture {
	tb.Helper()

	// Generate two random byte slices for coinflip
	rand1 := make([]byte, 16)
	_, err := rand.Read(rand1)
	require.NoError(tb, err)
	hash1 := sha256.Sum256(rand1)

	rand2 := make([]byte, 15)
	_, err = rand.Read(rand2)
	require.NoError(tb, err)

	return []executeBoolScriptFixture{
		{
			name:        "True",
			script:      []byte{txscript.OP_TRUE},
			witness:     wire.TxWitness{},
			returnValue: true,
			expectErr:   false,
		},
		{
			name:        "False",
			script:      []byte{txscript.OP_FALSE},
			witness:     wire.TxWitness{},
			returnValue: false,
			expectErr:   false,
		},
		{
			name:        "maximum size witness element",
			script:      []byte{txscript.OP_DROP, txscript.OP_TRUE},
			witness:     wire.TxWitness{make([]byte, txscript.MaxScriptElementSize)},
			returnValue: true,
		},
		{
			name:      "oversized dropped witness element",
			script:    []byte{txscript.OP_DROP, txscript.OP_TRUE},
			witness:   wire.TxWitness{make([]byte, txscript.MaxScriptElementSize+1)},
			expectErr: true,
		},
		{
			name:      "oversized witness element below stack top",
			script:    []byte{txscript.OP_2DROP, txscript.OP_TRUE},
			witness:   wire.TxWitness{make([]byte, txscript.MaxScriptElementSize+1), {1}},
			expectErr: true,
		},
		{
			name:      "oversized witness element at stack top",
			script:    []byte{txscript.OP_2DROP, txscript.OP_TRUE},
			witness:   wire.TxWitness{{1}, make([]byte, txscript.MaxScriptElementSize+1)},
			expectErr: true,
		},
		{
			name:        "invalid CHECKSIG",
			script:      []byte{txscript.OP_CHECKSIG},
			witness:     wire.TxWitness{},
			returnValue: false,
			expectErr:   true,
		},
		{
			name:        "invalid CHECKSIGADD",
			script:      []byte{txscript.OP_CHECKSIGADD},
			witness:     wire.TxWitness{},
			returnValue: false,
			expectErr:   true,
		},
		{
			name:        "invalid CHECKSIGVERIFY",
			script:      []byte{txscript.OP_CHECKSIGVERIFY},
			witness:     wire.TxWitness{},
			returnValue: false,
			expectErr:   true,
		},
		{
			name:        "invalid CLTV",
			script:      []byte{txscript.OP_CHECKLOCKTIMEVERIFY},
			witness:     wire.TxWitness{},
			returnValue: false,
			expectErr:   true,
		},
		{
			name:        "invalid zero elements on the stack",
			script:      []byte{txscript.OP_TRUE, txscript.OP_VERIFY},
			witness:     wire.TxWitness{},
			returnValue: false,
			expectErr:   true,
		},
		{
			name:        "invalid two elements on the stack",
			script:      []byte{txscript.OP_TRUE, txscript.OP_TRUE},
			witness:     wire.TxWitness{},
			returnValue: false,
			expectErr:   true,
		},
		{
			name: "valid SHA256",
			script: append(
				append([]byte{txscript.OP_SHA256, txscript.OP_DATA_32}, hash1[:]...),
				txscript.OP_EQUAL,
			),
			witness:     wire.TxWitness{rand1},
			returnValue: true,
			expectErr:   false,
		},
		{
			name: "invalid SHA256",
			script: append(
				append([]byte{txscript.OP_SHA256, txscript.OP_DATA_32}, hash1[:]...),
				txscript.OP_EQUAL,
			),
			witness:     wire.TxWitness{rand2},
			returnValue: false,
			expectErr:   false,
		},
		{
			name:        "invalid OP_SUCCESS",
			script:      []byte{txscript.OP_CAT},
			witness:     wire.TxWitness{},
			returnValue: false,
			expectErr:   true,
		},
		{
			name:        "script too large",
			script:      bytes.Repeat([]byte{txscript.OP_TRUE}, txscript.MaxScriptSize+1),
			witness:     wire.TxWitness{},
			returnValue: false,
			expectErr:   true,
		},
	}
}

func TestConditionMultisigClosure(t *testing.T) {
	// Generate test keys
	privkey1, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	pubkey1 := privkey1.PubKey()

	privkey2, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	pubkey2 := privkey2.PubKey()

	t.Run("valid condition with single key", func(t *testing.T) {
		// Create a simple condition script that just returns true
		conditionScript := []byte{txscript.OP_TRUE}

		closure := &script.ConditionMultisigClosure{
			MultisigClosure: script.MultisigClosure{
				PubKeys: []*btcec.PublicKey{pubkey1},
				Type:    script.MultisigTypeChecksig,
			},
			Condition: conditionScript,
		}

		scriptBytes, err := closure.Script()
		require.NoError(t, err)

		decodedClosure := &script.ConditionMultisigClosure{}
		valid, err := decodedClosure.Decode(scriptBytes)
		require.NoError(t, err)
		require.True(t, valid)
		require.Equal(t, 1, len(decodedClosure.PubKeys))
		require.True(t, bytes.Equal(conditionScript, decodedClosure.Condition))
		require.True(
			t,
			bytes.Equal(
				schnorr.SerializePubKey(pubkey1),
				schnorr.SerializePubKey(decodedClosure.PubKeys[0]),
			),
		)
	})

	t.Run("valid condition with 2 of 2 multisig", func(t *testing.T) {
		randomBytes := make([]byte, 32)
		_, err := rand.Read(randomBytes)
		require.NoError(t, err)

		hash := sha256.Sum256(randomBytes)

		conditionScript := append([]byte{
			txscript.OP_SHA256,
			txscript.OP_DATA_32,
		}, hash[:]...)
		conditionScript = append(conditionScript, txscript.OP_EQUAL)

		closure := &script.ConditionMultisigClosure{
			MultisigClosure: script.MultisigClosure{
				PubKeys: []*btcec.PublicKey{pubkey1, pubkey2},
				Type:    script.MultisigTypeChecksig,
			},
			Condition: conditionScript,
		}

		scriptBytes, err := closure.Script()
		require.NoError(t, err)

		decodedClosure := &script.ConditionMultisigClosure{}
		valid, err := decodedClosure.Decode(scriptBytes)
		require.NoError(t, err)
		require.True(t, valid)
		require.Equal(t, 2, len(decodedClosure.PubKeys))
		require.True(t, bytes.Equal(conditionScript, decodedClosure.Condition))

		conditionWitness := [][]byte{randomBytes[:]}
		var conditionWitnessBytes bytes.Buffer
		require.NoError(t, psbt.WriteTxWitness(&conditionWitnessBytes, conditionWitness))

		signatures := map[string][]byte{
			hex.EncodeToString(schnorr.SerializePubKey(pubkey1)): bytes.Repeat([]byte{0x01}, 64),
			hex.EncodeToString(schnorr.SerializePubKey(pubkey2)): bytes.Repeat([]byte{0x02}, 64),
			script.ConditionWitnessKey:                           conditionWitnessBytes.Bytes(),
		}

		controlBlock := bytes.Repeat([]byte{0x00}, 32)

		witness, err := closure.Witness(controlBlock, signatures)
		require.NoError(t, err)
		require.Equal(t, 5, len(witness)) // condition witness + 2 sigs + script + control block
		require.Equal(t, controlBlock, witness[len(witness)-1])
		require.Equal(t, conditionWitness[0], witness[2])
		require.Equal(t, scriptBytes, witness[3])
		require.Equal(t, 64, len(witness[0]))
		require.Equal(t, 64, len(witness[1]))
	})
}

func TestParseVtxoScript(t *testing.T) {
	for _, fixture := range parseVtxoScriptFixtures(t) {
		t.Run(fixture.Name, func(t *testing.T) {
			vtxoScript, err := script.ParseVtxoScript(fixture.Scripts)
			require.NoError(t, err)

			allClosures := append(vtxoScript.ExitClosures(), vtxoScript.ForfeitClosures()...)
			require.Len(t, allClosures, len(fixture.Scripts))

			tapkey, _, err := vtxoScript.TapTree()
			require.NoError(t, err)
			require.Equal(
				t,
				fixture.TaprootKey,
				hex.EncodeToString(schnorr.SerializePubKey(tapkey)),
			)

			for _, closure := range allClosures {
				scriptBytes, err := closure.Script()
				require.NoError(t, err)
				require.Contains(t, fixture.Scripts, hex.EncodeToString(scriptBytes))
			}

			smallestExitDelay, err := vtxoScript.SmallestExitDelay()
			require.NoError(t, err)
			require.NotNil(t, smallestExitDelay)
			require.Equal(t, fixture.SmallestExitDelay, *smallestExitDelay)
		})
	}
}

func TestTapscriptsVtxoScriptValidate(t *testing.T) {
	// Exit delays in blocks are allowed only when the configured delays are in blocks
	// (regtest). A configuration in seconds rejects any exit delay in blocks, while
	// a configuration in blocks accepts exit delays in blocks, in seconds, or both.
	t.Run("exit", func(t *testing.T) {
		ownerKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)
		owner := ownerKey.PubKey()
		signerKey, err := btcec.NewPrivateKey()
		require.NoError(t, err)
		signer := signerKey.PubKey()

		seconds := func(v uint32) arklib.RelativeLocktime {
			return arklib.RelativeLocktime{Type: arklib.LocktimeTypeSecond, Value: v}
		}
		blocks := func(v uint32) arklib.RelativeLocktime {
			return arklib.RelativeLocktime{Type: arklib.LocktimeTypeBlock, Value: v}
		}
		// vtxoScript builds a script with the collaborative closure and one CSV
		// exit closure per delay.
		vtxoScript := func(delays ...arklib.RelativeLocktime) *script.TapscriptsVtxoScript {
			closures := []script.Closure{
				&script.MultisigClosure{PubKeys: []*btcec.PublicKey{owner, signer}},
			}
			for _, delay := range delays {
				closures = append(closures, &script.CSVMultisigClosure{
					PubKeys:  []*btcec.PublicKey{owner},
					Locktime: delay,
				})
			}
			return &script.TapscriptsVtxoScript{Closures: closures}
		}

		t.Run("valid", func(t *testing.T) {
			tests := []struct {
				name             string
				script           *script.TapscriptsVtxoScript
				minLocktime      arklib.RelativeLocktime
				blockTypeAllowed bool
			}{
				{
					name:        "exit delays in seconds, configured delay in seconds",
					script:      vtxoScript(seconds(1024), seconds(2048)),
					minLocktime: seconds(512),
				},
				{
					name:             "exit delays in blocks, configured delay in blocks",
					script:           vtxoScript(blocks(144), blocks(288)),
					minLocktime:      blocks(20),
					blockTypeAllowed: true,
				},
				{
					name:             "exit delays in seconds, configured delay in blocks",
					script:           vtxoScript(seconds(1024)),
					minLocktime:      blocks(20),
					blockTypeAllowed: true,
				},
				{
					name:             "exit delays in seconds and blocks, configured delay in blocks",
					script:           vtxoScript(blocks(144), seconds(1024)),
					minLocktime:      blocks(20),
					blockTypeAllowed: true,
				},
				{
					name:        "exit delay in seconds at minimum",
					script:      vtxoScript(seconds(512)),
					minLocktime: seconds(512),
				},
				{
					name:             "exit delay in blocks at minimum",
					script:           vtxoScript(blocks(20)),
					minLocktime:      blocks(20),
					blockTypeAllowed: true,
				},
				{
					name: "conditional CSV",
					script: &script.TapscriptsVtxoScript{Closures: []script.Closure{
						&script.MultisigClosure{PubKeys: []*btcec.PublicKey{owner, signer}},
						&script.ConditionCSVMultisigClosure{
							PubKeys:   []*btcec.PublicKey{owner},
							Locktime:  seconds(1024),
							Condition: []byte{txscript.OP_TRUE},
						},
					}},
					minLocktime: seconds(512),
				},
			}

			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					err := tt.script.Validate(signer, tt.minLocktime, tt.blockTypeAllowed)
					require.NoError(t, err)
				})
			}
		})

		t.Run("invalid", func(t *testing.T) {
			tests := []struct {
				name             string
				script           *script.TapscriptsVtxoScript
				minLocktime      arklib.RelativeLocktime
				blockTypeAllowed bool
				errContains      string
			}{
				{
					name:        "exit delays in blocks, configured delay in seconds",
					script:      vtxoScript(blocks(144)),
					minLocktime: seconds(512),
					errContains: "CSV block type not allowed",
				},
				{
					name:        "exit delays in seconds and blocks, configured delay in seconds",
					script:      vtxoScript(seconds(1024), blocks(144)),
					minLocktime: seconds(512),
					errContains: "CSV block type not allowed",
				},
				{
					name:        "exit delay in seconds below minimum",
					script:      vtxoScript(seconds(512)),
					minLocktime: seconds(1024),
					errContains: "exit delay is too short",
				},
				{
					name:             "exit delay in blocks below minimum",
					script:           vtxoScript(blocks(10)),
					minLocktime:      blocks(20),
					blockTypeAllowed: true,
					errContains:      "exit delay is too short",
				},
			}

			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					err := tt.script.Validate(signer, tt.minLocktime, tt.blockTypeAllowed)
					require.ErrorContains(t, err, tt.errContains)
				})
			}
		})
	})

	// A forfeit closure may name the signer through its key tweaked by an
	// arkade script: the caller passes the tweaked keys it can recognize.
	t.Run("forfeit", func(t *testing.T) {
		newKey := func() *btcec.PublicKey {
			key, err := btcec.NewPrivateKey()
			require.NoError(t, err)
			return key.PubKey()
		}
		owner, signer, tweaked, otherTweaked := newKey(), newKey(), newKey(), newKey()
		minLocktime := arklib.RelativeLocktime{Type: arklib.LocktimeTypeSecond, Value: 1024}

		t.Run("valid", func(t *testing.T) {
			tests := []struct {
				name             string
				closure          script.Closure
				tweakedSigners   []*btcec.PublicKey
				blockTypeAllowed bool
			}{
				{
					name:    "plain key",
					closure: &script.MultisigClosure{PubKeys: []*btcec.PublicKey{owner, signer}},
				},
				{
					name:           "tweaked key only",
					closure:        &script.MultisigClosure{PubKeys: []*btcec.PublicKey{owner, tweaked}},
					tweakedSigners: []*btcec.PublicKey{tweaked},
				},
				{
					name:           "no owner",
					closure:        &script.MultisigClosure{PubKeys: []*btcec.PublicKey{tweaked}},
					tweakedSigners: []*btcec.PublicKey{tweaked},
				},
				{
					name:           "plain and tweaked keys",
					closure:        &script.MultisigClosure{PubKeys: []*btcec.PublicKey{owner, signer, tweaked}},
					tweakedSigners: []*btcec.PublicKey{tweaked},
				},
				{
					name:    "plain and tweaked keys, tweak unknown",
					closure: &script.MultisigClosure{PubKeys: []*btcec.PublicKey{owner, signer, tweaked}},
				},
				{
					name: "CLTV timestamp, blocks disabled",
					closure: &script.CLTVMultisigClosure{
						PubKeys:  []*btcec.PublicKey{owner, signer},
						Locktime: 500_000_000,
					},
				},
				{
					name: "CLTV block height, blocks enabled",
					closure: &script.CLTVMultisigClosure{
						PubKeys:  []*btcec.PublicKey{owner, signer},
						Locktime: 144,
					},
					blockTypeAllowed: true,
				},
				{
					name: "conditional multisig",
					closure: &script.ConditionMultisigClosure{
						PubKeys:   []*btcec.PublicKey{owner, signer},
						Condition: []byte{txscript.OP_TRUE},
					},
				},
			}

			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					// Forfeit-only scripts also cover validation without exit leaves.
					vtxoScript := &script.TapscriptsVtxoScript{Closures: []script.Closure{tt.closure}}
					err := vtxoScript.Validate(signer, minLocktime, tt.blockTypeAllowed, tt.tweakedSigners...)
					require.NoError(t, err)
				})
			}
		})

		t.Run("invalid", func(t *testing.T) {
			tests := []struct {
				name           string
				closure        script.Closure
				tweakedSigners []*btcec.PublicKey
				errContains    string
			}{
				{
					name:        "empty pubkeys",
					closure:     &script.MultisigClosure{},
					errContains: "expected MultisigClosure, CLTVMultisigClosure or ConditionMultisigClosure",
				},
				{
					name: "CLTV block type not allowed",
					closure: &script.CLTVMultisigClosure{
						PubKeys:  []*btcec.PublicKey{owner, signer},
						Locktime: 144,
					},
					errContains: "CLTV block type not allowed",
				},
				{
					name:           "two tweaked keys",
					closure:        &script.MultisigClosure{PubKeys: []*btcec.PublicKey{owner, tweaked, otherTweaked}},
					tweakedSigners: []*btcec.PublicKey{tweaked, otherTweaked},
					errContains:    "signer pubkey found twice",
				},
				{
					name:        "plain key twice",
					closure:     &script.MultisigClosure{PubKeys: []*btcec.PublicKey{owner, signer, signer}},
					errContains: "signer pubkey found twice",
				},
				{
					name:        "tweaked key not passed",
					closure:     &script.MultisigClosure{PubKeys: []*btcec.PublicKey{owner, tweaked}},
					errContains: "signer pubkey not found",
				},
				{
					name:           "another tweaked key passed",
					closure:        &script.MultisigClosure{PubKeys: []*btcec.PublicKey{owner, tweaked}},
					tweakedSigners: []*btcec.PublicKey{otherTweaked},
					errContains:    "signer pubkey not found",
				},
			}

			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					vtxoScript := &script.TapscriptsVtxoScript{Closures: []script.Closure{tt.closure}}
					err := vtxoScript.Validate(signer, minLocktime, false, tt.tweakedSigners...)
					require.ErrorContains(t, err, tt.errContains)
				})
			}
		})
	})
}

func TestTapscriptsVtxoScript(t *testing.T) {
	for _, fixture := range parseVtxoScriptFixtures(t) {
		t.Run(fixture.Name, func(t *testing.T) {
			vtxoScript := &script.TapscriptsVtxoScript{}
			err := vtxoScript.Decode(fixture.Scripts)
			require.NoError(t, err)

			buf, err := hex.DecodeString(fixture.ServerKey)
			require.NoError(t, err)
			serverKey, err := btcec.ParsePubKey(buf)
			require.NoError(t, err)
			err = vtxoScript.Validate(serverKey, fixture.SmallestExitDelay, true)
			require.NoError(t, err)

			scripts, err := vtxoScript.Encode()
			require.NoError(t, err)
			require.Len(t, scripts, len(fixture.Scripts))
			require.ElementsMatch(t, fixture.Scripts, scripts)
		})
	}
}

type vtxoScriptFixtures struct {
	Name              string                  `json:"name"`
	Scripts           []string                `json:"scripts"`
	TaprootKey        string                  `json:"taprootKey"`
	SmallestExitDelay arklib.RelativeLocktime `json:"smallestExitDelay"`
	ServerKey         string                  `json:"serverKey"`
}

func parseVtxoScriptFixtures(t *testing.T) []vtxoScriptFixtures {
	file, err := os.ReadFile("testdata/vtxoscript.json")
	require.NoError(t, err)

	var fixtures []vtxoScriptFixtures
	err = json.Unmarshal(file, &fixtures)
	require.NoError(t, err)

	return fixtures
}

// The decoded locktime must be the one the script enforces. Small ints used to
// be derived with byte arithmetic that wrapped for OP_0, and larger values went
// through Int32, which saturates.
func TestCLTVDecodeLocktimeValue(t *testing.T) {
	tests := []struct {
		name     string
		locktime string
		want     arklib.AbsoluteLocktime
	}{
		{"OP_0", fmt.Sprintf("%02x", txscript.OP_0), 0},
		{"OP_1", fmt.Sprintf("%x", txscript.OP_1), 1},
		{"OP_16", fmt.Sprintf("%x", txscript.OP_16), 16},
		{"two bytes", "02f401", 500},
		{"four bytes", "040065cd1d", 500_000_000},
		{"max uint32", "05ffffffff00", 4_294_967_295},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := hex.DecodeString(
				tt.locktime +
					fmt.Sprintf("%x", txscript.OP_CHECKLOCKTIMEVERIFY) +
					fmt.Sprintf("%x", txscript.OP_DROP) +
					fmt.Sprintf("%x", txscript.OP_DATA_32) +
					exPubKey1 +
					fmt.Sprintf("%x", txscript.OP_CHECKSIG),
			)
			require.NoError(t, err)

			closure, err := script.DecodeClosure(raw)
			require.NoError(t, err)

			cltv, ok := closure.(*script.CLTVMultisigClosure)
			require.True(t, ok, "expected CLTVMultisigClosure, got %T", closure)
			require.Equal(t, tt.want, cltv.Locktime)

			rebuilt, err := cltv.Script()
			require.NoError(t, err)
			require.Equal(t, raw, rebuilt)
		})
	}
}
