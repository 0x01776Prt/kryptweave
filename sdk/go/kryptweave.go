// Package kryptweave implements the experimental kws1 symmetric format.
// Callers manage secret keys, context, authorization, and usage budgets.
package kryptweave

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"unicode/utf8"
)

const MaxData = 16 * 1024 * 1024
const prefix = "kryptweave/kws1/aes-256-gcm\x00"

var encoding = base64.RawURLEncoding.Strict()
var errInvalid = errors.New("KryptWeave: invalid envelope, key or context")

func encode(raw []byte) string { return encoding.EncodeToString(raw) }
func decode(s string, max, exact int) ([]byte, error) {
	if len(s) > (max*4+2)/3 {
		return nil, errInvalid
	}
	b, err := encoding.DecodeString(s)
	if err != nil || len(b) > max || (exact >= 0 && len(b) != exact) || encode(b) != s {
		return nil, errInvalid
	}
	return b, nil
}
func GenerateKey() ([]byte, error) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, nil
}
func ImportKey(s string) ([]byte, error) { return decode(s, 32, 32) }

// ExportKey returns secret material; never log it.
func ExportKey(key []byte) (string, error) {
	if len(key) != 32 {
		return "", errInvalid
	}
	return encode(key), nil
}
func aad(context string) ([]byte, error) {
	if len(context) == 0 || len(context) > 1024 || !utf8.ValidString(context) {
		return nil, errInvalid
	}
	return []byte(prefix + context), nil
}
func gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errInvalid
	}
	b, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(b)
}
func Seal(data, key []byte, context string) (string, error) {
	if len(data) > MaxData {
		return "", errInvalid
	}
	a, e := aad(context)
	if e != nil {
		return "", e
	}
	c, e := gcm(key)
	if e != nil {
		return "", e
	}
	nonce := make([]byte, 12)
	if _, e = rand.Read(nonce); e != nil {
		return "", e
	}
	b := c.Seal(nil, nonce, data, a)
	n := len(b) - 16
	return strings.Join([]string{"kws1", encode(nonce), encode(b[:n]), encode(b[n:])}, "."), nil
}
func Open(envelope string, key []byte, context string) ([]byte, error) {
	if len(envelope) > (MaxData*4+2)/3+64 {
		return nil, errInvalid
	}
	p := strings.SplitN(envelope, ".", 5)
	if len(p) != 4 || p[0] != "kws1" {
		return nil, errInvalid
	}
	a, e := aad(context)
	if e != nil {
		return nil, errInvalid
	}
	c, e := gcm(key)
	if e != nil {
		return nil, errInvalid
	}
	nonce, e := decode(p[1], 12, 12)
	if e != nil {
		return nil, errInvalid
	}
	ct, e := decode(p[2], MaxData, -1)
	if e != nil {
		return nil, errInvalid
	}
	tag, e := decode(p[3], 16, 16)
	if e != nil {
		return nil, errInvalid
	}
	out, e := c.Open(nil, nonce, append(ct, tag...), a)
	if e != nil {
		return nil, errInvalid
	}
	return out, nil
}
