package kryptweave

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type vector struct{ Name, Key, Context, Plaintext, Envelope string }

func vectors(t *testing.T) []vector {
	t.Helper()
	b, e := os.ReadFile("../../fixtures/interop/vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	var v struct{ Vectors []vector }
	if e = json.Unmarshal(b, &v); e != nil {
		t.Fatal(e)
	}
	return v.Vectors
}
func TestVectors(t *testing.T) {
	for _, v := range vectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			k, e := ImportKey(v.Key)
			if e != nil {
				t.Fatal(e)
			}
			s, e := ExportKey(k)
			if e != nil || s != v.Key {
				t.Fatal("export")
			}
			pt, e := decode(v.Plaintext, MaxData, -1)
			if e != nil {
				t.Fatal(e)
			}
			out, e := Open(v.Envelope, k, v.Context)
			if e != nil || !bytes.Equal(out, pt) {
				t.Fatal("vector failed")
			}
			a, e := Seal(pt, k, v.Context)
			if e != nil {
				t.Fatal(e)
			}
			out, e = Open(a, k, v.Context)
			if e != nil || !bytes.Equal(out, pt) {
				t.Fatal("roundtrip")
			}
			b, e := Seal(pt, k, v.Context)
			if e != nil || a == b {
				t.Fatal("randomization")
			}
		})
	}
}
func TestReject(t *testing.T) {
	v := vectors(t)[1]
	k, e := ImportKey(v.Key)
	if e != nil {
		t.Fatal(e)
	}
	p := strings.Split(v.Envelope, ".")
	bad := []string{v.Envelope + "=", v.Envelope + ".x", strings.Replace(v.Envelope, "kws1", "kwq1", 1), strings.Replace(v.Envelope, p[1], p[1]+"\n", 1), strings.Replace(v.Envelope, p[3], p[3][:len(p[3])-1]+"B", 1)}
	for i := 1; i < 4; i++ {
		q := append([]string{}, p...)
		ch := "A"
		if q[i][0] == 'A' {
			ch = "B"
		}
		q[i] = ch + q[i][1:]
		bad = append(bad, strings.Join(q, "."))
	}
	for _, s := range bad {
		if _, e := Open(s, k, v.Context); e == nil {
			t.Fatal("accepted malformed")
		}
	}
	wrong, e := GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	if _, e := Open(v.Envelope, wrong, v.Context); e == nil {
		t.Fatal("wrong key")
	}
	if _, e := Open(v.Envelope, k, "wrong"); e == nil {
		t.Fatal("wrong context")
	}
	if _, e := ImportKey(v.Key + "="); e == nil {
		t.Fatal("invalid key")
	}
	for _, c := range []string{"", strings.Repeat("a", 1025), string([]byte{255})} {
		if _, e := Seal(nil, k, c); e == nil {
			t.Fatal("invalid context")
		}
	}
}
func TestBounds(t *testing.T) {
	k, e := GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	c := strings.Repeat("é", 512)
	pt := make([]byte, MaxData)
	s, e := Seal(pt, k, c)
	if e != nil {
		t.Fatal(e)
	}
	out, e := Open(s, k, c)
	if e != nil || !bytes.Equal(out, pt) {
		t.Fatal("max roundtrip")
	}
	if _, e := Seal(make([]byte, MaxData+1), k, c); e == nil {
		t.Fatal("oversized")
	}
}
