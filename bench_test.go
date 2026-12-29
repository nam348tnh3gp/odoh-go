package odoh

import "testing"

func BenchmarkEncryptQuery(b *testing.B) {
	kp, err := CreateDefaultKeyPair()
	if err != nil {
		b.Fatal(err)
	}
	query := CreateObliviousDNSQuery(make([]byte, 64), 64)
	b.ReportAllocs()
	for b.Loop() {
		if _, _, err := kp.Config.Contents.EncryptQuery(query); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecryptQuery(b *testing.B) {
	kp, err := CreateDefaultKeyPair()
	if err != nil {
		b.Fatal(err)
	}
	msg, _, err := SealQuery(make([]byte, 64), kp.Config.Contents)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, _, err := kp.DecryptQuery(msg); err != nil {
			b.Fatal(err)
		}
	}
}
