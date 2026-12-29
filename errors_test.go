package odoh

import (
	"bytes"
	"testing"

	hpke "github.com/jedisct1/go-hpke-compact"
)

// rawConfig builds serialized ObliviousDoHConfigContents with arbitrary fields.
func rawConfig(kem, kdf, aead, keyLen byte, keyBytes int) []byte {
	return append([]byte{0, kem, 0, kdf, 0, aead, 0, keyLen}, make([]byte, keyBytes)...)
}

func TestConfigContentsRejectsInvalid(t *testing.T) {
	for name, data := range map[string][]byte{
		"short header":  make([]byte, 7),
		"truncated key": rawConfig(0x20, 1, 1, 32, 31),
		"wrong key len": rawConfig(0x20, 1, 1, 31, 31),
		"bad KEM":       rawConfig(0x99, 1, 1, 32, 32),
		"bad KDF":       rawConfig(0x20, 9, 1, 32, 32),
		"bad AEAD":      rawConfig(0x20, 1, 9, 32, 32),
	} {
		if _, err := UnmarshalObliviousDoHConfigContents(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := CreateObliviousDoHConfigContents(0x99, 1, 1, make([]byte, 32)); err == nil {
		t.Error("unsupported suite accepted")
	}
}

func TestConfigRejectsInvalid(t *testing.T) {
	for name, data := range map[string][]byte{
		"short header": {0, 1, 0},
		"bad version":  {0, 2, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0},
		"short length": {0, 1, 0, 7, 0, 0, 0, 0, 0, 0, 0},
		"truncated":    {0, 1, 0, 40, 0, 0},
		"bad contents": append([]byte{0, 1, 0, 40}, rawConfig(0x99, 1, 1, 32, 32)...),
	} {
		if _, err := UnmarshalObliviousDoHConfig(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestConfigsSkipUnknownVersion(t *testing.T) {
	kp, err := CreateDefaultKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	unknown := kp.Config
	unknown.Version = 0xff00
	list := CreateObliviousDoHConfigs([]ObliviousDoHConfig{unknown, kp.Config}).Marshal()
	got, err := UnmarshalObliviousDoHConfigs(list)
	if err != nil || len(got.Configs) != 1 || !bytes.Equal(got.Configs[0].Marshal(), kp.Config.Marshal()) {
		t.Fatalf("got %d configs, err %v", len(got.Configs), err)
	}
}

func TestUnsupportedSuiteErrors(t *testing.T) {
	seed := make([]byte, 32)
	if _, err := CreateKeyPairFromSeed(0x99, ODOH_DEFAULT_KDFID, ODOH_DEFAULT_AEADID, seed); err == nil {
		t.Error("CreateKeyPairFromSeed accepted bad KEM")
	}
	if _, err := CreateKeyPair(ODOH_DEFAULT_KEMID, ODOH_DEFAULT_KDFID, hpke.AeadExportOnly); err == nil {
		t.Error("CreateKeyPair accepted export-only AEAD")
	}
	bad := ObliviousDoHConfigContents{KemID: 0x99}
	if _, _, err := bad.EncryptQuery(CreateObliviousDNSQuery([]byte("q"), 0)); err == nil {
		t.Error("EncryptQuery accepted bad suite")
	}
	if _, _, err := SealQuery([]byte("q"), bad); err == nil {
		t.Error("SealQuery accepted bad suite")
	}
	short := ObliviousDoHConfigContents{
		KemID:  ODOH_DEFAULT_KEMID,
		KdfID:  ODOH_DEFAULT_KDFID,
		AeadID: ODOH_DEFAULT_AEADID,
	}
	if _, _, err := short.EncryptQuery(CreateObliviousDNSQuery([]byte("q"), 0)); err == nil {
		t.Error("EncryptQuery accepted empty public key")
	}
}

func TestResponseErrors(t *testing.T) {
	kp, err := CreateDefaultKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	msg, qctx, err := SealQuery([]byte("query"), kp.Config.Contents)
	if err != nil {
		t.Fatal(err)
	}
	_, rctx, err := kp.DecryptQuery(msg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rctx.EncryptResponse(CreateObliviousDNSResponse(make([]byte, 65535), 0)); err == nil {
		t.Error("oversized response accepted")
	}
	short := ObliviousDNSMessage{MessageType: ResponseType, EncryptedMessage: make([]byte, 15)}
	if _, err := qctx.DecryptResponse(short); err == nil {
		t.Error("short response accepted")
	}
	long := ObliviousDNSMessage{MessageType: ResponseType, EncryptedMessage: make([]byte, 32)}
	if _, err := (QueryContext{}).DecryptResponse(long); err == nil {
		t.Error("empty query context accepted a response")
	}

	// A correctly encrypted response whose plaintext is not a valid body.
	nonceBytes := make([]byte, responseNonceSize(rctx.suite))
	aead, nonce, aad, err := responseAEAD(rctx.suite, rctx.query, rctx.secret, nonceBytes)
	if err != nil {
		t.Fatal(err)
	}
	garbage := ObliviousDNSMessage{
		MessageType:      ResponseType,
		KeyID:            nonceBytes,
		EncryptedMessage: aead.Seal(nil, nonce, []byte{0xff}, aad),
	}
	if _, err := qctx.OpenAnswer(garbage); err == nil {
		t.Error("malformed response body accepted")
	}
}

func TestUnmarshalDNSMessageTruncatedBody(t *testing.T) {
	if _, err := UnmarshalDNSMessage([]byte{1, 0, 0, 0, 5, 1}); err == nil {
		t.Error("truncated encrypted message accepted")
	}
}
