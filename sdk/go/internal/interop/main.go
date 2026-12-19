// Test-only stdin bridge, never used with real secrets or exposed as a service.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	kw "example.com/kryptweave/symmetric"
	"fmt"
	"os"
)

type Case struct {
	ID        string `json:"id"`
	Key       string `json:"key"`
	Context   string `json:"context"`
	Plaintext string `json:"plaintext"`
	Envelope  string `json:"envelope"`
}
type Request struct {
	Mode  string
	Cases []Case
}

func main() {
	var r Request
	if e := json.NewDecoder(os.Stdin).Decode(&r); e != nil {
		panic("invalid synthetic request")
	}
	out := []Case{}
	for _, v := range r.Cases {
		k, e := kw.ImportKey(v.Key)
		if e != nil {
			panic("invalid synthetic key")
		}
		p, e := base64.RawURLEncoding.DecodeString(v.Plaintext)
		if e != nil {
			panic("invalid synthetic payload")
		}
		switch r.Mode {
		case "seal":
			v.Envelope, e = kw.Seal(p, k, v.Context)
			if e != nil {
				panic("seal failed")
			}
			out = append(out, v)
		case "open":
			b, e := kw.Open(v.Envelope, k, v.Context)
			if e != nil || !bytes.Equal(b, p) {
				panic("interop mismatch")
			}
		default:
			panic("unknown mode")
		}
	}
	if r.Mode == "seal" {
		if e := json.NewEncoder(os.Stdout).Encode(out); e != nil {
			panic("output failed")
		}
	} else {
		fmt.Println(len(r.Cases))
	}
}
