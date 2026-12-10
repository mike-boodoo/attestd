package tlog

import (
	"crypto/ed25519"
	"path/filepath"
	"testing"
)

func TestInclusionAllSizes(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(nil)
	l, err := Open(filepath.Join(t.TempDir(), "l.jsonl"), k)
	if err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= 33; n++ {
		if _, err := l.Append("measurement", Measurement{Name: "x", MRImage: string(rune('a' + n%26))}); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			p, err := l.Prove(int64(i))
			if err != nil || !p.Verify() {
				t.Fatalf("size %d index %d: proof failed", n, i)
			}
			// tamper: wrong entry must fail
			p.Entry += " "
			if p.Verify() {
				t.Fatalf("size %d index %d: tampered entry verified", n, i)
			}
		}
	}
	s := l.STH()
	if !VerifySTH(k.Public().(ed25519.PublicKey), s) {
		t.Fatal("sth sig")
	}
	s.Size++
	if VerifySTH(k.Public().(ed25519.PublicKey), s) {
		t.Fatal("tampered sth verified")
	}
	// reopen from disk gives same root
	l2, _ := Open(l.path, k)
	if l2.STH().Root != l.STH().Root {
		t.Fatal("root changed after reopen")
	}
}
