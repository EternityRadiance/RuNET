package crypto

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const SaltSize = 16

// Argon2Params describes the Argon2id work factors. Memory is in KiB.
type Argon2Params struct {
	Time    uint32 `json:"t"`
	Memory  uint32 `json:"m"`
	Threads uint8  `json:"p"`
	KeyLen  uint32 `json:"l,omitempty"`
}

// DefaultArgon2Params are deliberately kept moderate so that a handshake
// stays fast (tens of milliseconds) while still costing a brute-forcer
// 16 MiB of memory per guess.
var DefaultArgon2Params = Argon2Params{Time: 2, Memory: 16 * 1024, Threads: 1, KeyLen: 32}

const argonVersion = argon2.Version

// Validate checks the work factors against abusive values from the network.
func (p Argon2Params) Validate() error {
	if p.Time < 1 || p.Time > 10 {
		return fmt.Errorf("argon2: time out of range: %d", p.Time)
	}
	if p.Memory < 8*1024 || p.Memory > 256*1024 {
		return fmt.Errorf("argon2: memory out of range: %d KiB", p.Memory)
	}
	if p.Threads < 1 || p.Threads > 8 {
		return fmt.Errorf("argon2: threads out of range: %d", p.Threads)
	}
	return nil
}

func (p Argon2Params) keyLen() uint32 {
	if p.KeyLen == 0 {
		return 32
	}
	return p.KeyLen
}

// DeriveArgon2id runs Argon2id(password, salt, params) and returns the raw key.
func DeriveArgon2id(password string, salt []byte, p Argon2Params) []byte {
	return argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, p.keyLen())
}

// EncodePasswordHash encodes params, salt and hash in a PHC-like string:
// argon2id$v=19$m=16384,t=2,p=1$<b64salt>$<b64hash>.
func EncodePasswordHash(p Argon2Params, salt, hash []byte) string {
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argonVersion, p.Memory, p.Time, p.Threads, b64.EncodeToString(salt), b64.EncodeToString(hash))
}

// DecodePasswordHash parses the output of EncodePasswordHash.
func DecodePasswordHash(encoded string) (Argon2Params, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 5 || parts[0] != "argon2id" {
		return Argon2Params{}, nil, nil, errors.New("argon2: malformed hash")
	}
	var ver int
	if _, err := fmt.Sscanf(parts[1], "v=%d", &ver); err != nil || ver != argonVersion {
		return Argon2Params{}, nil, nil, errors.New("argon2: unsupported version")
	}
	var p Argon2Params
	for _, kv := range strings.Split(parts[2], ",") {
		kv = strings.TrimSpace(kv)
		switch {
		case strings.HasPrefix(kv, "m="):
			v, err := strconv.ParseUint(kv[2:], 10, 32)
			if err != nil {
				return Argon2Params{}, nil, nil, errors.New("argon2: bad memory param")
			}
			p.Memory = uint32(v)
		case strings.HasPrefix(kv, "t="):
			v, err := strconv.ParseUint(kv[2:], 10, 32)
			if err != nil {
				return Argon2Params{}, nil, nil, errors.New("argon2: bad time param")
			}
			p.Time = uint32(v)
		case strings.HasPrefix(kv, "p="):
			v, err := strconv.ParseUint(kv[2:], 10, 8)
			if err != nil {
				return Argon2Params{}, nil, nil, errors.New("argon2: bad threads param")
			}
			p.Threads = uint8(v)
		default:
			return Argon2Params{}, nil, nil, errors.New("argon2: unknown param")
		}
	}
	b64 := base64.RawStdEncoding
	salt, err := b64.DecodeString(parts[3])
	if err != nil || len(salt) < 8 {
		return Argon2Params{}, nil, nil, errors.New("argon2: bad salt")
	}
	hash, err := b64.DecodeString(parts[4])
	if err != nil || len(hash) < 16 || len(hash) > 64 {
		return Argon2Params{}, nil, nil, errors.New("argon2: bad hash")
	}
	p.KeyLen = uint32(len(hash))
	if err := p.Validate(); err != nil {
		return Argon2Params{}, nil, nil, err
	}
	return p, salt, hash, nil
}

// HashPassword generates a fresh salt and returns the encoded Argon2id hash.
func HashPassword(password string) (string, error) {
	return hashPasswordWithRand(password, rand.Reader)
}

func hashPasswordWithRand(password string, r io.Reader) (string, error) {
	salt := make([]byte, SaltSize)
	if _, err := io.ReadFull(r, salt); err != nil {
		return "", fmt.Errorf("argon2: salt: %w", err)
	}
	p := DefaultArgon2Params
	key := DeriveArgon2id(password, salt, p)
	return EncodePasswordHash(p, salt, key), nil
}

// VerifyPassword checks password against an encoded Argon2id hash in constant
// time with respect to the hash contents.
func VerifyPassword(encoded, password string) (bool, error) {
	p, salt, want, err := DecodePasswordHash(encoded)
	if err != nil {
		return false, err
	}
	got := DeriveArgon2id(password, salt, p)
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}
