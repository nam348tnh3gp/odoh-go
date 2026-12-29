package odoh

import (
	"bytes"
	"fmt"
	"math/rand"
	"sync"
	"testing"
)

func TestStressConcurrentAndCollisions(t *testing.T) {
	// Use a smaller run with -short.
	iterations := 100
	if testing.Short() {
		iterations = 10
	}
	for _, a := range []AEADID{1, 2, 3} {
		kp, err := CreateKeyPair(ODOH_DEFAULT_KEMID, ODOH_DEFAULT_KDFID, a)
		if err != nil {
			t.Fatal(err)
		}
		var seen sync.Map
		var wg sync.WaitGroup
		for w := 0; w < 64; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for i := 0; i < iterations; i++ {
					q := []byte(fmt.Sprintf("q-%d-%d", w, i))
					m, qc, err := kp.Config.Contents.EncryptQuery(CreateObliviousDNSQuery(q, uint16(i)))
					if err != nil {
						t.Error(err)
						return
					}
					in, _ := UnmarshalDNSMessage(m.Marshal())
					got, rc, err := kp.DecryptQuery(in)
					if err != nil || !bytes.Equal(got.DnsMessage, q) {
						t.Error("query", err)
						return
					}
					r, _ := rc.EncryptResponse(CreateObliviousDNSResponse(q, 0))
					ans, err := qc.OpenAnswer(r)
					if err != nil || !bytes.Equal(ans, q) {
						t.Error("resp", err)
						return
					}
					for _, k := range []string{"enc" + string(m.EncryptedMessage[:32]), "rn" + string(r.KeyID)} {
						if _, dup := seen.LoadOrStore(k, 1); dup {
							t.Error("duplicate encapsulated key or response nonce")
						}
					}
				}
			}(w)
		}
		wg.Wait()
		t.Logf("aead %d: %d round trips", a, 64*iterations)
	}
}

func TestStressTamper(t *testing.T) {
	kp, _ := CreateDefaultKeyPair()
	other, _ := CreateDefaultKeyPair()
	m, qc, _ := kp.Config.Contents.EncryptQuery(CreateObliviousDNSQuery([]byte("example.com"), 8))
	_, rc, err := kp.DecryptQuery(m)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := rc.EncryptResponse(CreateObliviousDNSResponse([]byte("answer"), 0))
	if _, _, err := other.DecryptQuery(m); err == nil {
		t.Error("wrong key accepted")
	}
	try := func(name string, wire []byte, open func(ObliviousDNSMessage) error) {
		acc := map[int]bool{}
		for i := range wire {
			for b := 0; b < 8; b++ {
				c := append([]byte(nil), wire...)
				c[i] ^= 1 << b
				if p, err := UnmarshalDNSMessage(c); err == nil && open(p) == nil {
					acc[i] = true
				}
			}
		}
		for n := 0; n < len(wire); n++ {
			if p, err := UnmarshalDNSMessage(wire[:n]); err == nil && open(p) == nil {
				t.Error(name, "truncated accepted", n)
			}
		}
		p, err := UnmarshalDNSMessage(append(append([]byte(nil), wire...), 1, 2, 3))
		if len(acc) != 0 {
			t.Errorf("%s: tampered message accepted at %d byte offsets", name, len(acc))
		}
		if err == nil && open(p) == nil {
			t.Errorf("%s: trailing bytes accepted", name)
		}
	}
	try("query", m.Marshal(), func(p ObliviousDNSMessage) error { _, _, e := kp.DecryptQuery(p); return e })
	try("response", r.Marshal(), func(p ObliviousDNSMessage) error { _, e := qc.OpenAnswer(p); return e })
	bad := m
	bad.KeyID = []byte("bogus")
	_, _, err = kp.DecryptQuery(bad)
	if err == nil {
		t.Error("bogus KeyID accepted")
	}
}

func TestStressRandomAndLimits(t *testing.T) {
	kp, _ := CreateDefaultKeyPair()
	for i := 0; i < 200000; i++ {
		b := make([]byte, rand.Intn(200))
		rand.Read(b)
		if m, err := UnmarshalDNSMessage(b); err == nil {
			kp.DecryptQuery(m)
		}
		UnmarshalObliviousDoHConfigs(b)
		UnmarshalMessageBody(b)
	}
	// Largest accepted query body is 65483 bytes.
	for _, n := range []int{0, 65482, 65483, 65484, 65535, 65536} {
		m, _, err := kp.Config.Contents.EncryptQuery(CreateObliviousDNSQuery(make([]byte, n), 0))
		if (err == nil) != (n <= 65483) {
			t.Errorf("query size %d: unexpected result: %v", n, err)
			continue
		}
		if err == nil {
			in, err := UnmarshalDNSMessage(m.Marshal())
			if err != nil {
				t.Errorf("query size %d: %v", n, err)
				continue
			}
			if _, _, err := kp.DecryptQuery(in); err != nil {
				t.Errorf("query size %d: %v", n, err)
			}
		}
	}
	for _, pk := range [][]byte{make([]byte, 32), append([]byte{1}, make([]byte, 31)...)} {
		c, err := CreateObliviousDoHConfigContents(0x20, 1, 1, pk)
		if err == nil {
			_, _, err = c.EncryptQuery(CreateObliviousDNSQuery([]byte("x"), 0))
		}
		if err == nil {
			t.Errorf("low-order public key %d accepted", pk[0])
		}
	}
}
