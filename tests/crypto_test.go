package tests

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"runet/internal/crypto"
)

func TestX25519KeyAgreementAndAEAD(t *testing.T) {
	alice, err := crypto.GenerateX25519Key(nil)
	if err != nil {
		t.Fatalf("alice key: %v", err)
	}
	bob, err := crypto.GenerateX25519Key(nil)
	if err != nil {
		t.Fatalf("bob key: %v", err)
	}
	s1, err := crypto.X25519Shared(alice, bob.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("alice shared: %v", err)
	}
	s2, err := crypto.X25519Shared(bob, alice.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("bob shared: %v", err)
	}
	if !bytes.Equal(s1, s2) || len(s1) != 32 {
		t.Fatalf("shared secrets differ or have wrong size")
	}
	if bytes.Equal(s1, make([]byte, 32)) {
		t.Fatalf("shared secret is all zeros")
	}

	// Low-order and malformed public keys must be rejected.
	if _, err := crypto.X25519Shared(alice, make([]byte, 32)); err == nil {
		t.Fatalf("low-order public key was accepted")
	}
	if _, err := crypto.X25519Shared(alice, []byte{1, 2, 3}); err == nil {
		t.Fatalf("short public key was accepted")
	}
	if _, err := crypto.X25519Shared(nil, bob.PublicKey().Bytes()); err == nil {
		t.Fatalf("nil private key was accepted")
	}

	keyA, err := crypto.DeriveKey(s1, []byte("salt"), "test info", 32)
	if err != nil {
		t.Fatalf("hkdf: %v", err)
	}
	keyB, err := crypto.DeriveKey(s2, []byte("salt"), "test info", 32)
	if err != nil {
		t.Fatalf("hkdf: %v", err)
	}
	if !bytes.Equal(keyA, keyB) {
		t.Fatalf("derived keys differ")
	}
	keyC, _ := crypto.DeriveKey(s2, []byte("salt"), "other info", 32)
	if bytes.Equal(keyA, keyC) {
		t.Fatalf("different info must produce different keys")
	}

	nonce := crypto.CounterNonce(42)
	if len(nonce) != crypto.NonceSize || !bytes.Equal(nonce[:4], []byte{0, 0, 0, 0}) {
		t.Fatalf("bad counter nonce layout: %x", nonce)
	}
	if binary.BigEndian.Uint64(nonce[4:]) != 42 {
		t.Fatalf("bad counter nonce value")
	}

	plaintext := []byte("hello minecraft, this is a secret block of bytes")
	aad := []byte("header-aad")
	ct, err := crypto.Seal(keyA, nonce[:], plaintext, aad)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if bytes.Contains(ct, plaintext) {
		t.Fatalf("ciphertext contains plaintext")
	}
	if len(ct) != len(plaintext)+crypto.TagSize {
		t.Fatalf("unexpected ciphertext size %d", len(ct))
	}
	pt, err := crypto.Open(keyB, nonce[:], ct, aad)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(pt, plaintext) {
		t.Fatalf("plaintext mismatch")
	}

	// Flip every byte of the ciphertext in turn: AEAD must reject all of them.
	for i := range ct {
		bad := append([]byte(nil), ct...)
		bad[i] ^= 0x01
		if _, err := crypto.Open(keyB, nonce[:], bad, aad); !errors.Is(err, crypto.ErrAuth) {
			t.Fatalf("tampered ciphertext byte %d accepted (err=%v)", i, err)
		}
	}
	// Wrong AAD, wrong nonce, wrong key and truncated ciphertext must fail.
	if _, err := crypto.Open(keyB, nonce[:], ct, []byte("other-aad")); !errors.Is(err, crypto.ErrAuth) {
		t.Fatalf("wrong AAD accepted")
	}
	otherNonce := crypto.CounterNonce(43)
	if _, err := crypto.Open(keyB, otherNonce[:], ct, aad); !errors.Is(err, crypto.ErrAuth) {
		t.Fatalf("wrong nonce accepted")
	}
	if _, err := crypto.Open(keyC, nonce[:], ct, aad); !errors.Is(err, crypto.ErrAuth) {
		t.Fatalf("wrong key accepted")
	}
	if _, err := crypto.Open(keyB, nonce[:], ct[:len(ct)-1], aad); !errors.Is(err, crypto.ErrAuth) {
		t.Fatalf("truncated ciphertext accepted")
	}
	if _, err := crypto.Seal(keyA[:16], nonce[:], plaintext, aad); err == nil {
		t.Fatalf("short key accepted")
	}
	if _, err := crypto.Seal(keyA, nonce[:8], plaintext, aad); err == nil {
		t.Fatalf("short nonce accepted")
	}
	if _, err := crypto.DeriveKey(s1, nil, "x", 0); err == nil {
		t.Fatalf("zero-length hkdf accepted")
	}
}

func TestArgon2idHashAndVerify(t *testing.T) {
	salt := []byte("0123456789abcdef")
	p := crypto.DefaultArgon2Params
	k1 := crypto.DeriveArgon2id("correct horse battery staple", salt, p)
	k2 := crypto.DeriveArgon2id("correct horse battery staple", salt, p)
	k3 := crypto.DeriveArgon2id("wrong password", salt, p)
	if !bytes.Equal(k1, k2) || len(k1) != 32 {
		t.Fatalf("argon2id is not deterministic")
	}
	if bytes.Equal(k1, k3) {
		t.Fatalf("different passwords produced the same key")
	}
	salt2 := []byte("fedcba9876543210")
	if bytes.Equal(k1, crypto.DeriveArgon2id("correct horse battery staple", salt2, p)) {
		t.Fatalf("different salts produced the same key")
	}

	encoded, err := crypto.HashPassword("s3cret-pass")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if !strings.HasPrefix(encoded, "argon2id$v=19$m=16384,t=2,p=1$") {
		t.Fatalf("unexpected PHC encoding: %s", encoded)
	}
	if strings.Contains(encoded, "s3cret-pass") {
		t.Fatalf("encoded hash contains the plaintext password")
	}
	ok, err := crypto.VerifyPassword(encoded, "s3cret-pass")
	if err != nil || !ok {
		t.Fatalf("correct password rejected: ok=%v err=%v", ok, err)
	}
	ok, err = crypto.VerifyPassword(encoded, "s3cret-pasS")
	if err != nil || ok {
		t.Fatalf("wrong password accepted or errored: ok=%v err=%v", ok, err)
	}
	encoded2, err := crypto.HashPassword("s3cret-pass")
	if err != nil {
		t.Fatalf("second hash: %v", err)
	}
	if encoded == encoded2 {
		t.Fatalf("two hashes of the same password must use different salts")
	}
	parsedP, parsedSalt, parsedHash, err := crypto.DecodePasswordHash(encoded)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if parsedP.Time != p.Time || parsedP.Memory != p.Memory || parsedP.Threads != p.Threads ||
		len(parsedSalt) != crypto.SaltSize || len(parsedHash) != 32 {
		t.Fatalf("decoded hash/params mismatch")
	}

	bad := []string{
		"",
		"bcrypt$abc",
		"argon2id$v=18$m=16384,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaA",
		"argon2id$v=19$m=0,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaA",
		"argon2id$v=19$m=16384,t=2,p=1$!!!$aGFzaGhhc2hoYXNoaGFzaA",
		"argon2id$v=19$m=16384,t=2,p=1$c2FsdHNhbHRzYWx0$!!!",
		"argon2id$v=19$m=16384,t=2,p=1$c2FsdHNhbHRzYWx0$c2hvcnQ",
		"argon2id$v=19$m=16384,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaA$extra",
		"argon2id$v=19$m=16384,t=2,p=1,x=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaA",
		"argon2id$v=19$m=16384,t=2$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaA",
	}
	for _, b := range bad {
		if _, err := crypto.VerifyPassword(b, "whatever"); err == nil {
			t.Fatalf("malformed encoded hash accepted: %q", b)
		}
	}

	// Abusive work factors from a remote peer must be rejected.
	if err := (crypto.Argon2Params{Time: 1, Memory: 1024, Threads: 1}).Validate(); err == nil {
		t.Fatalf("low memory accepted")
	}
	if err := (crypto.Argon2Params{Time: 1, Memory: 16 * 1024, Threads: 1}).Validate(); err != nil {
		t.Fatalf("valid params rejected: %v", err)
	}
	if err := (crypto.Argon2Params{Time: 0, Memory: 16 * 1024, Threads: 1}).Validate(); err == nil {
		t.Fatalf("zero time accepted")
	}
	if err := (crypto.Argon2Params{Time: 100, Memory: 16 * 1024, Threads: 1}).Validate(); err == nil {
		t.Fatalf("huge time accepted")
	}
}

func TestEd25519Identity(t *testing.T) {
	pub, seed, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	if len(pub) != 32 || len(seed) != 32 {
		t.Fatalf("unexpected key sizes pub=%d seed=%d", len(pub), len(seed))
	}
	msg := []byte("invite-token-payload")
	sig, err := crypto.SignEd25519(seed, msg)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if !crypto.VerifyEd25519(pub, msg, sig) {
		t.Fatalf("valid signature rejected")
	}
	if crypto.VerifyEd25519(pub, append(msg, '!'), sig) {
		t.Fatalf("signature valid for modified message")
	}
	badSig := append([]byte(nil), sig...)
	badSig[0] ^= 0x80
	if crypto.VerifyEd25519(pub, msg, badSig) {
		t.Fatalf("tampered signature accepted")
	}
	otherPub, _, _ := crypto.GenerateIdentity(nil)
	if crypto.VerifyEd25519(otherPub, msg, sig) {
		t.Fatalf("signature accepted with a different public key")
	}
	if crypto.VerifyEd25519(pub[:16], msg, sig) || crypto.VerifyEd25519(pub, msg, sig[:10]) {
		t.Fatalf("malformed signature accepted")
	}
	priv, err := crypto.Ed25519FromSeed(seed)
	if err != nil {
		t.Fatalf("restore identity: %v", err)
	}
	if !bytes.Equal([]byte(priv.Public().(ed25519.PublicKey)), pub) {
		t.Fatalf("restored public key mismatch")
	}
	if _, err := crypto.Ed25519FromSeed(seed[:31]); err == nil {
		t.Fatalf("short seed accepted")
	}
}

func TestDPAPIProtectUnprotectAndTamper(t *testing.T) {
	for _, size := range []int{1, 32, 4096} {
		plain := bytes.Repeat([]byte{byte(size), 0x5a, 0xa5}, size)[:size]
		blob, err := crypto.ProtectDPAPI(plain)
		if err != nil {
			t.Fatalf("protect size %d: %v", size, err)
		}
		if bytes.Contains(blob, plain) && size > 8 {
			t.Fatalf("DPAPI blob contains plaintext")
		}
		if bytes.Equal(blob, plain) {
			t.Fatalf("DPAPI output equals plaintext")
		}
		got, err := crypto.UnprotectDPAPI(blob)
		if err != nil {
			t.Fatalf("unprotect size %d: %v", size, err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("DPAPI roundtrip mismatch for size %d", size)
		}
	}

	if _, err := crypto.ProtectDPAPI(nil); err == nil {
		t.Fatalf("empty plaintext accepted")
	}
	if _, err := crypto.UnprotectDPAPI(nil); err == nil {
		t.Fatalf("empty blob accepted")
	}
	if _, err := crypto.UnprotectDPAPI([]byte("not a dpapi blob at all")); err == nil {
		t.Fatalf("garbage blob accepted")
	}

	plain := []byte("master-key-0123456789abcdef012345")
	blob, err := crypto.ProtectDPAPI(plain)
	if err != nil {
		t.Fatalf("protect: %v", err)
	}
	// Flipping any authenticated byte of a DPAPI blob breaks decryption.
	// Bytes 4..19 are the well-known DPAPI provider GUID, which CryptUnprotectData
	// ignores; config.dat authenticates the whole DPAPI blob as AEAD AAD, so in
	// config.dat even those bytes are tamper-evident (see TestConfigTamperAndMalformedInputs).
	for i := 0; i < len(blob); i++ {
		if i >= 4 && i < 20 {
			continue
		}
		bad := append([]byte(nil), blob...)
		bad[i] ^= 0x01
		if _, err := crypto.UnprotectDPAPI(bad); err == nil {
			t.Fatalf("tampered DPAPI blob accepted at byte %d of %d", i, len(blob))
		}
	}
	for _, cut := range []int{1, len(blob) / 2, len(blob) - 1} {
		if _, err := crypto.UnprotectDPAPI(blob[:cut]); err == nil {
			t.Fatalf("truncated DPAPI blob (%d bytes) accepted", cut)
		}
	}
	// Note: CryptUnprotectData ignores bytes appended after a DPAPI blob, which
	// is why config.dat never stores a bare DPAPI blob: the whole envelope is
	// additionally sealed with ChaCha20-Poly1305, so appended bytes are rejected
	// at the config layer (see TestConfigTamperAndMalformedInputs).

	// A fresh random plaintext copy protected again yields a different blob.
	blob2, err := crypto.ProtectDPAPI(plain)
	if err != nil {
		t.Fatalf("protect again: %v", err)
	}
	if bytes.Equal(blob, blob2) {
		t.Fatalf("DPAPI produced identical blobs for two calls")
	}
}

func testConfig(t *testing.T) *crypto.AppConfig {
	t.Helper()
	cfg, err := crypto.NewDefaultConfig()
	if err != nil {
		t.Fatalf("default config: %v", err)
	}
	hash, err := crypto.HashPassword("Friend-Pass-1")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	cfg.AccessList = append(cfg.AccessList, crypto.UserRecord{
		Username:     "Steve",
		PasswordHash: hash,
		CreatedAt:    time.Now().UTC().Truncate(time.Second),
	})
	cfg.Profile = crypto.ProfileSettings{
		Login:    "Steve",
		Password: "Friend-Pass-1",
		Remember: true,
	}
	cfg.Settings = crypto.AppSettings{LANOnly: true, ShowConsole: true, ExtraPorts: []int{25566, 7777}}
	return cfg
}

func TestConfigEncryptDecryptRoundTrip(t *testing.T) {
	cfg := testConfig(t)
	pubBefore, err := cfg.IdentityPublic()
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	blob, err := crypto.EncryptConfig(cfg)
	if err != nil {
		t.Fatalf("encrypt config: %v", err)
	}
	if !bytes.HasPrefix(blob, []byte(crypto.ConfigMagic)) {
		t.Fatalf("missing config magic")
	}
	for _, secret := range []string{"Steve", "Friend-Pass-1", "password_hash", "identity_seed", "extra_ports"} {
		if bytes.Contains(blob, []byte(secret)) {
			t.Fatalf("encrypted config.dat leaks plaintext %q", secret)
		}
	}

	got, err := crypto.DecryptConfig(blob)
	if err != nil {
		t.Fatalf("decrypt config: %v", err)
	}
	if got.Version != 2 {
		t.Fatalf("config version = %d, want 2", got.Version)
	}
	if len(got.AccessList) != 1 || got.AccessList[0].Username != "Steve" {
		t.Fatalf("access list not preserved: %+v", got.AccessList)
	}
	ok, err := crypto.VerifyPassword(got.AccessList[0].PasswordHash, "Friend-Pass-1")
	if err != nil || !ok {
		t.Fatalf("stored user hash does not verify: ok=%v err=%v", ok, err)
	}
	if got.Profile.Login != "Steve" || got.Profile.Password != "Friend-Pass-1" || !got.Profile.Remember {
		t.Fatalf("profile settings not preserved: %+v", got.Profile)
	}
	if !got.Settings.LANOnly || !got.Settings.ShowConsole || len(got.Settings.ExtraPorts) != 2 ||
		got.Settings.ExtraPorts[0] != 25566 || got.Settings.ExtraPorts[1] != 7777 {
		t.Fatalf("app settings not preserved: %+v", got.Settings)
	}
	pubAfter, err := got.IdentityPublic()
	if err != nil || !bytes.Equal(pubBefore, pubAfter) {
		t.Fatalf("identity not preserved")
	}

	// Two encryptions of the same config differ (fresh master key and nonce).
	blob2, err := crypto.EncryptConfig(cfg)
	if err != nil {
		t.Fatalf("encrypt again: %v", err)
	}
	if bytes.Equal(blob, blob2) {
		t.Fatalf("two encryptions produced identical files")
	}
	if _, err := crypto.DecryptConfig(blob2); err != nil {
		t.Fatalf("second blob does not decrypt: %v", err)
	}
	if _, err := crypto.EncryptConfig(nil); err == nil {
		t.Fatalf("nil config accepted")
	}
}

func TestConfigTamperAndMalformedInputs(t *testing.T) {
	cfg := testConfig(t)
	blob, err := crypto.EncryptConfig(cfg)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	protLen := int(binary.BigEndian.Uint32(blob[8:12]))
	headerEnd := 12 + protLen
	positions := map[string]int{
		"magic":           0,
		"magic-last":      7,
		"length":          11,
		"dpapi-first":     12,
		"dpapi-middle":    12 + protLen/2,
		"dpapi-last":      headerEnd - 1,
		"nonce-first":     headerEnd,
		"nonce-last":      headerEnd + crypto.NonceSize - 1,
		"ciphertext-1":    headerEnd + crypto.NonceSize,
		"ciphertext-mid":  headerEnd + crypto.NonceSize + (len(blob)-headerEnd-crypto.NonceSize)/2,
		"ciphertext-last": len(blob) - 1,
	}
	for name, pos := range positions {
		bad := append([]byte(nil), blob...)
		bad[pos] ^= 0x01
		if _, err := crypto.DecryptConfig(bad); err == nil {
			t.Fatalf("tampered byte (%s, offset %d) was accepted", name, pos)
		} else if !errors.Is(err, crypto.ErrConfigDecrypt) {
			t.Fatalf("tampered byte (%s) returned unexpected error type: %v", name, err)
		}
	}

	// Exhaustive check: flipping ANY single byte of config.dat (including the
	// DPAPI provider GUID bytes) must make decryption fail.
	for pos := 0; pos < len(blob); pos++ {
		bad := append([]byte(nil), blob...)
		bad[pos] ^= 0x01
		if _, err := crypto.DecryptConfig(bad); !errors.Is(err, crypto.ErrConfigDecrypt) {
			t.Fatalf("config.dat with byte %d flipped was accepted or returned unexpected error: %v", pos, err)
		}
	}

	// Truncation at every possible length must fail cleanly.
	for cut := 0; cut < len(blob); cut++ {
		if _, err := crypto.DecryptConfig(blob[:cut]); !errors.Is(err, crypto.ErrConfigDecrypt) {
			t.Fatalf("truncated blob of %d bytes accepted or wrong error: %v", cut, err)
		}
	}
	// Trailing garbage, bogus lengths, wrong magic, empty/garbage input.
	if _, err := crypto.DecryptConfig(append(append([]byte(nil), blob...), 0x00)); err == nil {
		t.Fatalf("blob with trailing byte accepted")
	}
	for _, l := range []uint32{0, 1, uint32(maxConfigKeyLenForTest + 1), 0xFFFFFFFF} {
		bad := append([]byte(nil), blob...)
		binary.BigEndian.PutUint32(bad[8:12], l)
		if _, err := crypto.DecryptConfig(bad); err == nil {
			t.Fatalf("bogus protected key length %d accepted", l)
		}
	}
	badMagic := append([]byte(nil), blob...)
	badMagic[0] = 'X'
	if _, err := crypto.DecryptConfig(badMagic); err == nil {
		t.Fatalf("wrong magic accepted")
	}
	if _, err := crypto.DecryptConfig(nil); err == nil {
		t.Fatalf("empty blob accepted")
	}
	if _, err := crypto.DecryptConfig([]byte("garbage")); err == nil {
		t.Fatalf("garbage accepted")
	}

	// Splicing the DPAPI-protected key of another file into this envelope must
	// fail even though both were produced on this machine.
	blob2, _ := crypto.EncryptConfig(cfg)
	protLen2 := int(binary.BigEndian.Uint32(blob2[8:12]))
	if protLen == protLen2 {
		spliced := append([]byte(nil), blob...)
		copy(spliced[12:headerEnd], blob2[12:12+protLen2])
		if _, err := crypto.DecryptConfig(spliced); err == nil {
			t.Fatalf("spliced master key accepted")
		}
	}
}

const maxConfigKeyLenForTest = 8192

func TestConfigStoreFileAndPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "config.dat")
	store, err := crypto.OpenConfigStore(path)
	if err != nil {
		t.Fatalf("open new store: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("config.dat was not created: %v", err)
	}
	initial := store.Snapshot()
	if len(initial.IdentitySeed) != 32 || initial.Version != 2 || len(initial.AccessList) != 0 || initial.Profile.Remember {
		t.Fatalf("unexpected default config: %+v", initial)
	}
	initialPub, _ := initial.IdentityPublic()

	hash, err := crypto.HashPassword("hunter2-secret")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	err = store.Update(func(c *crypto.AppConfig) error {
		c.AccessList = append(c.AccessList, crypto.UserRecord{Username: "Alex", PasswordHash: hash, CreatedAt: time.Now().UTC()})
		c.Profile.Login = "Alex"
		c.Profile.Password = "hunter2-secret"
		c.Profile.Remember = true
		c.Settings.LANOnly = true
		c.Settings.ExtraPorts = []int{25570}
		return nil
	})
	if err != nil {
		t.Fatalf("update: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	for _, secret := range []string{"hunter2-secret", "Alex", "argon2id", "access_list", "extra_ports"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("config.dat on disk leaks %q", secret)
		}
	}

	// A failed Update must not change memory or disk.
	before, _ := os.ReadFile(path)
	sentinel := errors.New("sentinel")
	err = store.Update(func(c *crypto.AppConfig) error {
		c.Profile.Login = "should-not-stick"
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("update error not propagated: %v", err)
	}
	if store.Snapshot().Profile.Login != "Alex" {
		t.Fatalf("failed update modified in-memory config")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatalf("failed update modified config.dat")
	}

	// Reopen from disk in a fresh store.
	reopened, err := crypto.OpenConfigStore(path)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	cfg := reopened.Snapshot()
	if len(cfg.AccessList) != 1 || cfg.AccessList[0].Username != "Alex" {
		t.Fatalf("user not persisted: %+v", cfg.AccessList)
	}
	if cfg.Profile.Login != "Alex" || cfg.Profile.Password != "hunter2-secret" || !cfg.Profile.Remember {
		t.Fatalf("profile settings not persisted: %+v", cfg.Profile)
	}
	if !cfg.Settings.LANOnly || len(cfg.Settings.ExtraPorts) != 1 || cfg.Settings.ExtraPorts[0] != 25570 {
		t.Fatalf("app settings not persisted: %+v", cfg.Settings)
	}
	pub, _ := cfg.IdentityPublic()
	if !bytes.Equal(pub, initialPub) {
		t.Fatalf("identity changed across restarts")
	}
	ok, err := crypto.VerifyPassword(cfg.AccessList[0].PasswordHash, "hunter2-secret")
	if err != nil || !ok {
		t.Fatalf("persisted user hash broken: ok=%v err=%v", ok, err)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("temporary file was left behind")
	}

	// Copies of config.dat on disk with any flipped byte must not open.
	raw, _ = os.ReadFile(path)
	for _, pos := range []int{0, 4, 8, 12, 16, 20, len(raw) / 3, len(raw) / 2, len(raw) - 17, len(raw) - 1} {
		bad := append([]byte(nil), raw...)
		bad[pos] ^= 0x40
		badPath := filepath.Join(dir, "bad-config.dat")
		if err := os.WriteFile(badPath, bad, 0o600); err != nil {
			t.Fatalf("write bad config: %v", err)
		}
		if _, err := crypto.OpenConfigStore(badPath); !errors.Is(err, crypto.ErrConfigDecrypt) {
			t.Fatalf("corrupt config at byte %d opened or returned wrong error: %v", pos, err)
		}
	}

	// A config.dat generated from the wrong layout cannot be silently reset.
	badPath := filepath.Join(dir, "empty-config.dat")
	if err := os.WriteFile(badPath, nil, 0o600); err != nil {
		t.Fatalf("write empty config: %v", err)
	}
	if _, err := crypto.OpenConfigStore(badPath); !errors.Is(err, crypto.ErrConfigDecrypt) {
		t.Fatalf("empty config.dat was accepted or wrongly recreated: %v", err)
	}
}
