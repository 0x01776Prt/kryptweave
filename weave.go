// Package kryptweave provides an experimental, versioned HPKE envelope.
// It has not been independently audited. Do not use it for production secrets.
package kryptweave

import (
	"crypto/hpke"
	"encoding/base64"
	"errors"
	"strings"
)

const (
	Prefix       = "kw1."
	MaxPlaintext = 16 << 20
	maxContext   = 1024
	// Conservative bound for encoded input including KEM and AEAD overhead.
	maxEnvelope = (MaxPlaintext + 4096) * 2
)

var ErrOpen = errors.New("kryptweave: invalid envelope, key or context")
var ErrContext = errors.New("kryptweave: context must contain 1 to 1024 bytes")

// PrivateKey holds a recipient key. It is not intended for JSON serialization.
type PrivateKey struct{ key hpke.PrivateKey }

func GenerateKey() (*PrivateKey, error) {
	k, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		return nil, err
	}
	return &PrivateKey{key: k}, nil
}

// PublicKey returns the serialized public key. Authenticate it before use.
func (k *PrivateKey) PublicKey() []byte { return k.key.PublicKey().Bytes() }

// Export explicitly serializes secret key material; protect it with a key store.
func (k *PrivateKey) Export() ([]byte, error) { return k.key.Bytes() }

func ImportPrivateKey(raw []byte) (*PrivateKey, error) {
	k, err := hpke.MLKEM768X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, errors.New("kryptweave: invalid private key")
	}
	return &PrivateKey{key: k}, nil
}

func info(context string) ([]byte, error) {
	if len(context) == 0 || len(context) > maxContext {
		return nil, ErrContext
	}
	return []byte("kryptweave/kw1/xwing/hkdf-sha256/aes256gcm\x00" + context), nil
}

// Seal encrypts a bounded message for a recipient and binds it to an application
// context. Context is not secret and must be identical when opening the message.
func Seal(publicKey, plaintext []byte, context string) (string, error) {
	i, err := info(context)
	if err != nil {
		return "", err
	}
	if len(plaintext) > MaxPlaintext {
		return "", errors.New("kryptweave: message too large")
	}
	pk, err := hpke.MLKEM768X25519().NewPublicKey(publicKey)
	if err != nil {
		return "", errors.New("kryptweave: invalid public key")
	}
	ct, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), i, plaintext)
	if err != nil {
		return "", err
	}
	return Prefix + base64.RawURLEncoding.EncodeToString(ct), nil
}

// Open rejects unknown versions and does not fall back to other algorithms.
// It does not authenticate the sender or prevent replay.
func Open(privateKey *PrivateKey, envelope, context string) ([]byte, error) {
	i, err := info(context)
	if err != nil {
		return nil, ErrOpen
	}
	if privateKey == nil || privateKey.key == nil || len(envelope) > maxEnvelope || !strings.HasPrefix(envelope, Prefix) {
		return nil, ErrOpen
	}
	body := strings.TrimPrefix(envelope, Prefix)
	if strings.ContainsAny(body, "\r\n") {
		return nil, ErrOpen
	}
	ct, err := base64.RawURLEncoding.Strict().DecodeString(body)
	if err != nil || len(ct) > MaxPlaintext+4096 {
		return nil, ErrOpen
	}
	pt, err := hpke.Open(privateKey.key, hpke.HKDFSHA256(), hpke.AES256GCM(), i, ct)
	if err != nil || len(pt) > MaxPlaintext {
		return nil, ErrOpen
	}
	return pt, nil
}
