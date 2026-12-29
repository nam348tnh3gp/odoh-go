package odoh

import (
	"bytes"
	"fmt"
	"testing"

	hpke "github.com/jedisct1/go-hpke-compact"
)

func TestQueryResponseRoundTripWithSupportedAEADs(t *testing.T) {
	aeads := []AEADID{
		hpke.AeadAes128Gcm,
		hpke.AeadAes256Gcm,
		hpke.AeadChaCha20Poly1305,
	}

	for _, aeadID := range aeads {
		aeadID := aeadID
		t.Run(fmt.Sprintf("AEAD_%04x", aeadID), func(t *testing.T) {
			kp, err := CreateKeyPair(ODOH_DEFAULT_KEMID, ODOH_DEFAULT_KDFID, aeadID)
			if err != nil {
				t.Fatalf("CreateKeyPair failed: %v", err)
			}

			dnsQuery := []byte{0x00, 0x01, 0x02, 0x03}
			query := CreateObliviousDNSQuery(dnsQuery, 8)

			encryptedQuery, queryContext, err := kp.Config.Contents.EncryptQuery(query)
			if err != nil {
				t.Fatalf("EncryptQuery failed: %v", err)
			}

			decryptedQuery, responseContext, err := kp.DecryptQuery(encryptedQuery)
			if err != nil {
				t.Fatalf("DecryptQuery failed: %v", err)
			}
			if !bytes.Equal(decryptedQuery.DnsMessage, dnsQuery) {
				t.Fatalf("query mismatch: got %x, want %x", decryptedQuery.DnsMessage, dnsQuery)
			}
			if len(decryptedQuery.Padding) != 8 {
				t.Fatalf("padding length = %d, want 8", len(decryptedQuery.Padding))
			}

			dnsResponse := []byte{0x10, 0x11, 0x12}
			encryptedResponse, err := responseContext.EncryptResponse(
				CreateObliviousDNSResponse(dnsResponse, 4),
			)
			if err != nil {
				t.Fatalf("EncryptResponse failed: %v", err)
			}

			openedResponse, err := queryContext.OpenAnswer(encryptedResponse)
			if err != nil {
				t.Fatalf("OpenAnswer failed: %v", err)
			}
			if !bytes.Equal(openedResponse, dnsResponse) {
				t.Fatalf("response mismatch: got %x, want %x", openedResponse, dnsResponse)
			}
		})
	}
}

func TestTamperedCiphertextsAreRejected(t *testing.T) {
	kp, err := CreateDefaultKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	query := CreateObliviousDNSQuery([]byte("tamper-query"), 3)
	encryptedQuery, queryContext, err := kp.Config.Contents.EncryptQuery(query)
	if err != nil {
		t.Fatal(err)
	}

	tamperedQuery := encryptedQuery
	tamperedQuery.EncryptedMessage = bytes.Clone(encryptedQuery.EncryptedMessage)
	tamperedQuery.EncryptedMessage[len(tamperedQuery.EncryptedMessage)-1] ^= 0x01
	if _, _, err := kp.DecryptQuery(tamperedQuery); err == nil {
		t.Fatal("tampered query ciphertext was accepted")
	}

	_, responseContext, err := kp.DecryptQuery(encryptedQuery)
	if err != nil {
		t.Fatal(err)
	}
	encryptedResponse, err := responseContext.EncryptResponse(
		CreateObliviousDNSResponse([]byte("tamper-response"), 2),
	)
	if err != nil {
		t.Fatal(err)
	}

	tamperedResponse := encryptedResponse
	tamperedResponse.EncryptedMessage = bytes.Clone(encryptedResponse.EncryptedMessage)
	tamperedResponse.EncryptedMessage[len(tamperedResponse.EncryptedMessage)-1] ^= 0x01
	if _, err := queryContext.OpenAnswer(tamperedResponse); err == nil {
		t.Fatal("tampered response ciphertext was accepted")
	}
}

func TestQueryCannotBeDecryptedWithAnotherKey(t *testing.T) {
	recipient, err := CreateDefaultKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	attacker, err := CreateDefaultKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	encryptedQuery, _, err := recipient.Config.Contents.EncryptQuery(
		CreateObliviousDNSQuery([]byte("secret-dns-query"), 0),
	)
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := attacker.DecryptQuery(encryptedQuery); err == nil {
		t.Fatal("query encrypted for one key was decrypted by another key")
	}
}

func TestDecryptQueryRejectsUnknownKeyID(t *testing.T) {
	kp, err := CreateDefaultKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	encryptedQuery, _, err := kp.Config.Contents.EncryptQuery(
		CreateObliviousDNSQuery([]byte("dns-query"), 0),
	)
	if err != nil {
		t.Fatal(err)
	}

	wrongKeyID := bytes.Clone(encryptedQuery.KeyID)
	wrongKeyID[0] ^= 0x01

	for _, test := range []struct {
		name  string
		keyID []byte
	}{
		{name: "modified same-length key ID", keyID: wrongKeyID},
		{name: "wrong-length key ID", keyID: []byte("bogus")},
	} {
		t.Run(test.name, func(t *testing.T) {
			message := encryptedQuery
			message.KeyID = test.keyID

			if _, _, err := kp.DecryptQuery(message); err == nil {
				t.Fatal("query with unknown key ID was accepted")
			}
		})
	}
}
