package odoh

import (
	"bytes"
	"testing"
)

func fuzzKeyPair(f *testing.F) ObliviousDoHKeyPair {
	kp, err := CreateDefaultKeyPairFromSeed(make([]byte, 32))
	if err != nil {
		f.Fatal(err)
	}
	return kp
}

// FuzzRoundTrip checks that any accepted query and answer survive a full exchange.
func FuzzRoundTrip(f *testing.F) {
	kp := fuzzKeyPair(f)
	f.Add([]byte("example.com"), []byte("answer"), uint16(0))
	f.Add([]byte{}, []byte{}, uint16(128))

	f.Fuzz(func(t *testing.T, q, a []byte, padding uint16) {
		msg, qctx, err := kp.Config.Contents.EncryptQuery(CreateObliviousDNSQuery(q, padding))
		if err != nil {
			return // too large
		}
		in, err := UnmarshalDNSMessage(msg.Marshal())
		if err != nil {
			t.Fatal(err)
		}
		got, rctx, err := kp.DecryptQuery(in)
		if err != nil || !bytes.Equal(got.DnsMessage, q) || len(got.Padding) != int(padding) {
			t.Fatalf("query mismatch: %v", err)
		}
		resp, err := rctx.EncryptResponse(CreateObliviousDNSResponse(a, padding))
		if err != nil {
			return // too large
		}
		out, err := UnmarshalDNSMessage(resp.Marshal())
		if err != nil {
			t.Fatal(err)
		}
		ans, err := qctx.OpenAnswer(out)
		if err != nil || !bytes.Equal(ans, a) {
			t.Fatalf("answer mismatch: %v", err)
		}
	})
}

// FuzzDecryptQuery sends forged ciphertexts carrying a valid key ID.
func FuzzDecryptQuery(f *testing.F) {
	kp := fuzzKeyPair(f)
	keyID := kp.Config.Contents.KeyID()
	f.Add([]byte{})
	f.Add(make([]byte, 64))

	f.Fuzz(func(t *testing.T, data []byte) {
		msg := ObliviousDNSMessage{MessageType: QueryType, KeyID: keyID, EncryptedMessage: data}
		if _, _, err := kp.DecryptQuery(msg); err == nil {
			t.Fatal("forged query accepted")
		}
	})
}

// FuzzOpenAnswer sends forged responses to a real query context.
func FuzzOpenAnswer(f *testing.F) {
	kp := fuzzKeyPair(f)
	_, qctx, err := SealQuery([]byte("query"), kp.Config.Contents)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(make([]byte, 16), make([]byte, 32))

	f.Fuzz(func(t *testing.T, nonce, data []byte) {
		msg := ObliviousDNSMessage{MessageType: ResponseType, KeyID: nonce, EncryptedMessage: data}
		if _, err := qctx.OpenAnswer(msg); err == nil {
			t.Fatal("forged response accepted")
		}
	})
}
