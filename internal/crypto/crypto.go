// Package crypto contains the cryptographic primitives used by RuNET:
// X25519 key agreement, ChaCha20-Poly1305 AEAD, HKDF, Argon2id password
// hashing, Ed25519 room identity signatures and DPAPI-protected config.dat.
package crypto

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	KeySize   = 32
	NonceSize = chacha20poly1305.NonceSize // 12
	TagSize   = chacha20poly1305.Overhead  // 16
)

var (
	// ErrAuth is returned when an AEAD tag or MAC does not verify.
	ErrAuth = errors.New("crypto: authentication failed")
)

// RandomBytes returns n cryptographically secure random bytes.
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, fmt.Errorf("crypto: random: %w", err)
	}
	return b, nil
}

// FillRandom fills b with cryptographically secure random bytes.
func FillRandom(b []byte) error {
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return fmt.Errorf("crypto: random: %w", err)
	}
	return nil
}

// GenerateX25519Key creates a new ephemeral X25519 private key.
func GenerateX25519Key(r io.Reader) (*ecdh.PrivateKey, error) {
	if r == nil {
		r = rand.Reader
	}
	k, err := ecdh.X25519().GenerateKey(r)
	if err != nil {
		return nil, fmt.Errorf("crypto: x25519 keygen: %w", err)
	}
	return k, nil
}

// X25519Shared computes the X25519 shared secret. Low-order peer points are
// rejected by crypto/ecdh.
func X25519Shared(priv *ecdh.PrivateKey, peerPub []byte) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("crypto: nil private key")
	}
	pub, err := ecdh.X25519().NewPublicKey(peerPub)
	if err != nil {
		return nil, fmt.Errorf("crypto: invalid x25519 public key: %w", err)
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("crypto: x25519 ecdh: %w", err)
	}
	return shared, nil
}

// DeriveKey expands input key material with HKDF-SHA256.
func DeriveKey(secret, salt []byte, info string, length int) ([]byte, error) {
	if length <= 0 || length > 255*sha256.Size {
		return nil, fmt.Errorf("crypto: invalid derived key length %d", length)
	}
	k, err := hkdf.Key(sha256.New, secret, salt, info, length)
	if err != nil {
		return nil, fmt.Errorf("crypto: hkdf: %w", err)
	}
	return k, nil
}

// NewAEAD creates a ChaCha20-Poly1305 AEAD for a 32-byte key.
func NewAEAD(key []byte) (cipher.AEAD, error) {
	a, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: chacha20poly1305: %w", err)
	}
	return a, nil
}

// CounterNonce builds the 12-byte AEAD nonce for a 64-bit packet counter:
// four zero bytes followed by the big-endian counter.
func CounterNonce(counter uint64) [NonceSize]byte {
	var n [NonceSize]byte
	binary.BigEndian.PutUint64(n[4:], counter)
	return n
}

// Seal encrypts and authenticates plaintext with ChaCha20-Poly1305.
func Seal(key, nonce, plaintext, aad []byte) ([]byte, error) {
	a, err := NewAEAD(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("crypto: bad nonce size %d", len(nonce))
	}
	return a.Seal(nil, nonce, plaintext, aad), nil
}

// Open verifies and decrypts a ChaCha20-Poly1305 ciphertext. Any mismatch
// returns an error wrapping ErrAuth.
func Open(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	a, err := NewAEAD(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("crypto: bad nonce size %d", len(nonce))
	}
	pt, err := a.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuth, err)
	}
	return pt, nil
}

// HMACSHA256 computes HMAC-SHA256.
func HMACSHA256(key, data []byte) []byte {
	m := newHMAC(key)
	m.Write(data)
	return m.Sum(nil)
}

// GenerateIdentity creates an Ed25519 room identity (public key, 32-byte seed).
func GenerateIdentity(r io.Reader) (pub []byte, seed []byte, err error) {
	if r == nil {
		r = rand.Reader
	}
	p, s, err := ed25519.GenerateKey(r)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: ed25519 keygen: %w", err)
	}
	return []byte(p), []byte(s.Seed()), nil
}

// Ed25519FromSeed restores a private key from its 32-byte seed.
func Ed25519FromSeed(seed []byte) (ed25519.PrivateKey, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("crypto: bad ed25519 seed size %d", len(seed))
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// SignEd25519 signs msg with the Ed25519 private key derived from seed.
func SignEd25519(seed, msg []byte) ([]byte, error) {
	priv, err := Ed25519FromSeed(seed)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(priv, msg), nil
}

// VerifyEd25519 verifies an Ed25519 signature.
func VerifyEd25519(pub, msg, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), msg, sig)
}
