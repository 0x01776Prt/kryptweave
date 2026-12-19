package kryptweave

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestEnvelope(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("test invoice")
	ctx := "tenant=demo/invoice=42"
	a, err := Seal(k.PublicKey(), msg, ctx)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Seal(k.PublicKey(), msg, ctx)
	if err != nil || a == b {
		t.Fatal("fresh encryption failed", err)
	}
	pt, err := Open(k, a, ctx)
	if err != nil || !bytes.Equal(pt, msg) {
		t.Fatal("roundtrip failed", err)
	}
	raw, err := k.Export()
	if err != nil {
		t.Fatal(err)
	}
	imported, err := ImportPrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	pt, err = Open(imported, a, ctx)
	if err != nil || !bytes.Equal(pt, msg) {
		t.Fatal("import roundtrip failed", err)
	}
	ct, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(a, Prefix))
	if err != nil {
		t.Fatal(err)
	}
	ct[len(ct)-1] ^= 1
	tampered := Prefix + base64.RawURLEncoding.EncodeToString(ct)
	for _, c := range []struct {
		name     string
		key      *PrivateKey
		env, ctx string
	}{
		{"tamper", k, tampered, ctx}, {"wrong-key", other, a, ctx}, {"wrong-context", k, a, "other"},
		{"wrong-version", k, "kw2." + strings.TrimPrefix(a, Prefix), ctx}, {"invalid-base64", k, "kw1.**", ctx},
		{"truncated", k, a[:len(a)/2], ctx}, {"nil-key", nil, a, ctx}, {"empty-context", k, a, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, e := Open(c.key, c.env, c.ctx)
			if e == nil || p != nil {
				t.Fatal("expected rejection")
			}
		})
	}
}

func FuzzOpen(f *testing.F) {
	k, err := GenerateKey()
	if err != nil {
		f.Fatal(err)
	}
	f.Add("kw1.", "example")
	f.Fuzz(func(t *testing.T, envelope, context string) { _, _ = Open(k, envelope, context) })
}
