package tests

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"runet/internal/auth"
	"runet/internal/crypto"
)

func TestUserManagementLimits(t *testing.T) {
	if err := auth.ValidateUsername("Steve_01-a.b"); err != nil {
		t.Fatalf("valid username rejected: %v", err)
	}
	for _, bad := range []string{"", " ", "имя", "with space", "semi;colon", strings.Repeat("a", 33), "emoji😀"} {
		if err := auth.ValidateUsername(bad); !errors.Is(err, auth.ErrInvalidUsername) {
			t.Fatalf("bad username %q: err=%v", bad, err)
		}
	}
	for _, bad := range []string{"", "abc", "   ", "\xff\xfe\xfd\xfc", strings.Repeat("x", 129)} {
		if err := auth.ValidatePassword(bad); !errors.Is(err, auth.ErrInvalidPassword) {
			t.Fatalf("bad password %q accepted", bad)
		}
	}
	for _, good := range []string{"abcd", "пароль", strings.Repeat("x", 128)} {
		if err := auth.ValidatePassword(good); err != nil {
			t.Fatalf("valid password rejected: %v", err)
		}
	}

	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	var users []crypto.UserRecord
	for i := 0; i < auth.MaxUsers; i++ {
		var err error
		users, err = auth.AddUser(users, fmt.Sprintf("Player%d", i+1), fmt.Sprintf("pass-%d", i+1), now)
		if err != nil {
			t.Fatalf("add user %d: %v", i+1, err)
		}
	}
	if len(users) != auth.MaxUsers {
		t.Fatalf("expected %d users, got %d", auth.MaxUsers, len(users))
	}
	// 21st account must be rejected.
	if _, err := auth.AddUser(users, "Player21", "pass-21", now); !errors.Is(err, auth.ErrTooManyUsers) {
		t.Fatalf("21st account: got %v, want ErrTooManyUsers", err)
	}
	// Duplicate login (case-insensitive) rejected.
	users2, err := auth.AddUser(users[:2], "PLAYER1", "another-pass", now)
	if !errors.Is(err, auth.ErrUserExists) || len(users2) != 2 {
		t.Fatalf("duplicate login: err=%v len=%d", err, len(users2))
	}
	// Invalid inputs return errors and leave the list unchanged.
	if _, err := auth.AddUser(users, "bad name", "password", now); !errors.Is(err, auth.ErrInvalidUsername) {
		t.Fatalf("invalid username accepted: %v", err)
	}
	if _, err := auth.AddUser(users, "NewPlayer", "123", now); !errors.Is(err, auth.ErrInvalidPassword) {
		t.Fatalf("short password accepted: %v", err)
	}
	// Stored records contain only an Argon2id hash, never the password.
	u := users[0]
	if u.Username != "Player1" || !strings.HasPrefix(u.PasswordHash, "argon2id$") || strings.Contains(u.PasswordHash, "pass-1") {
		t.Fatalf("unexpected stored user: %+v", u)
	}
	if ok, err := crypto.VerifyPassword(u.PasswordHash, "pass-1"); err != nil || !ok {
		t.Fatalf("stored hash does not verify: ok=%v err=%v", ok, err)
	}
	if !u.CreatedAt.Equal(now) {
		t.Fatalf("created time not stored: %v", u.CreatedAt)
	}

	// Removal is case-insensitive and does not mutate the input slice.
	before := len(users)
	left, removed := auth.RemoveUser(users, "player2")
	if !removed || len(left) != before-1 || len(users) != before {
		t.Fatalf("remove failed: removed=%v left=%d orig=%d", removed, len(left), len(users))
	}
	for _, r := range left {
		if strings.EqualFold(r.Username, "Player2") {
			t.Fatalf("user still present after removal")
		}
	}
	if _, removed := auth.RemoveUser(left, "nobody"); removed {
		t.Fatalf("removed a non-existent user")
	}
	// Freed slot can be reused.
	if _, err := auth.AddUser(left, "Player21", "pass-21", now); err != nil {
		t.Fatalf("add after removal: %v", err)
	}
}

func TestBruteForceGuard(t *testing.T) {
	guard := auth.NewGuard(5, 5*time.Minute)
	now := time.Date(2026, 3, 4, 10, 0, 0, 0, time.UTC)
	guard.SetClock(func() time.Time { return now })
	const ip = "203.0.113.10"

	// 4 failures: not blocked yet.
	for i := 1; i <= 4; i++ {
		blocked, d := guard.Failure(ip)
		if blocked || d != 0 {
			t.Fatalf("blocked after only %d failures", i)
		}
		if b, _ := guard.Blocked(ip); b {
			t.Fatalf("Blocked() true after %d failures", i)
		}
	}
	// 5th failure: blocked for 5 minutes.
	blocked, d := guard.Failure(ip)
	if !blocked || d != 5*time.Minute {
		t.Fatalf("5th failure: blocked=%v d=%v", blocked, d)
	}
	if b, rem := guard.Blocked(ip); !b || rem != 5*time.Minute {
		t.Fatalf("Blocked(): b=%v rem=%v", b, rem)
	}
	// Further failures during the block keep it blocked; Success must not lift it.
	if b, _ := guard.Failure(ip); !b {
		t.Fatalf("failure during block reported unblocked")
	}
	guard.Success(ip)
	if b, _ := guard.Blocked(ip); !b {
		t.Fatalf("Success lifted an active block")
	}
	// Other IPs are unaffected.
	if b, _ := guard.Blocked("203.0.113.11"); b {
		t.Fatalf("another IP was blocked")
	}
	// Just before expiry: still blocked with ~1s remaining.
	now = now.Add(4*time.Minute + 59*time.Second)
	if b, rem := guard.Blocked(ip); !b || rem != time.Second {
		t.Fatalf("before expiry: b=%v rem=%v", b, rem)
	}
	// At expiry: unblocked, and failure counters are reset (no instant re-block).
	now = now.Add(time.Second)
	if b, rem := guard.Blocked(ip); b || rem != 0 {
		t.Fatalf("after expiry still blocked: b=%v rem=%v", b, rem)
	}
	if b, _ := guard.Failure(ip); b {
		t.Fatalf("first failure after expiry immediately re-blocked")
	}

	// Success resets consecutive failure count.
	for i := 0; i < 4; i++ {
		guard.Failure("198.51.100.7")
	}
	guard.Success("198.51.100.7")
	for i := 0; i < 4; i++ {
		if b, _ := guard.Failure("198.51.100.7"); b {
			t.Fatalf("blocked after 4 failures following a success (i=%d)", i)
		}
	}
	if b, _ := guard.Failure("198.51.100.7"); !b {
		t.Fatalf("not blocked on 5th consecutive failure")
	}

	// Failures spread beyond the sliding window do not accumulate.
	const ip3 = "198.51.100.99"
	for i := 0; i < 4; i++ {
		guard.Failure(ip3)
	}
	now = now.Add(5*time.Minute + time.Second)
	if b, _ := guard.Failure(ip3); b {
		t.Fatalf("old failures still counted after window expiry")
	}
	now = now.Add(5*time.Minute + time.Second)
	for i := 0; i < 4; i++ {
		if b, _ := guard.Failure(ip3); b {
			t.Fatalf("blocked too early in second window (i=%d)", i)
		}
	}
	if b, _ := guard.Failure(ip3); !b {
		t.Fatalf("not blocked after 5 failures within one window")
	}

	// Defaults: 5 failures, 5 minutes.
	def := auth.NewGuard(0, 0)
	for i := 0; i < 4; i++ {
		def.Failure("192.0.2.5")
	}
	if b, d := def.Failure("192.0.2.5"); !b || d != 5*time.Minute {
		t.Fatalf("default guard: b=%v d=%v", b, d)
	}
}

func TestAuthManagerLookup(t *testing.T) {
	now := time.Now()
	users, err := auth.AddUser(nil, "Alice", "wonderland-1", now)
	if err != nil {
		t.Fatalf("add Alice: %v", err)
	}
	users, err = auth.AddUser(users, "Bob", "builder-2", now)
	if err != nil {
		t.Fatalf("add Bob: %v", err)
	}
	mgr, err := auth.NewManager(users, 0)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	if mgr.MaxSessions() != 20 || mgr.UserCount() != 2 {
		t.Fatalf("unexpected manager defaults: sessions=%d users=%d", mgr.MaxSessions(), mgr.UserCount())
	}

	// Known login (case-insensitive): returned key is exactly Argon2id(password, salt).
	id := mgr.Lookup("alice")
	if !id.Known || id.Username != "Alice" || len(id.Salt) != 16 || len(id.Key) != 32 {
		t.Fatalf("unexpected known identity: %+v", id)
	}
	_, phcSalt, phcHash, err := crypto.DecodePasswordHash(users[0].PasswordHash)
	if err != nil {
		t.Fatalf("decode phc: %v", err)
	}
	if string(id.Salt) != string(phcSalt) || string(id.Key) != string(phcHash) {
		t.Fatalf("Lookup does not return the stored salt/key")
	}
	if derived := crypto.DeriveArgon2id("wonderland-1", id.Salt, id.Params); string(derived) != string(id.Key) {
		t.Fatalf("client-side Argon2id derivation does not match host key")
	}
	if derived := crypto.DeriveArgon2id("wrong-password", id.Salt, id.Params); string(derived) == string(id.Key) {
		t.Fatalf("wrong password matched the stored key")
	}

	// Unknown logins: Known=false, dummy key, fresh random salt every time.
	unk1 := mgr.Lookup("Mallory")
	unk2 := mgr.Lookup("Mallory")
	if unk1.Known || unk2.Known {
		t.Fatalf("unknown login reported as known")
	}
	if string(unk1.Key) == string(id.Key) || string(unk1.Key) == string(mgr.Lookup("Bob").Key) {
		t.Fatalf("dummy key collides with a real account key")
	}
	if len(unk1.Salt) != 16 || string(unk1.Salt) == string(unk2.Salt) {
		t.Fatalf("unknown login salt is not random per challenge")
	}
	if err := unk1.Params.Validate(); err != nil {
		t.Fatalf("dummy params invalid: %v", err)
	}

	// Updating the user list swaps accounts; removing Bob revokes him.
	users2, _ := auth.RemoveUser(users, "Bob")
	users2, err = auth.AddUser(users2, "Carol", "christmas-3", now)
	if err != nil {
		t.Fatalf("add Carol: %v", err)
	}
	if err := mgr.SetUsers(users2); err != nil {
		t.Fatalf("SetUsers: %v", err)
	}
	if mgr.Lookup("Bob").Known || mgr.Lookup("carol").Username != "Carol" {
		t.Fatalf("SetUsers did not apply")
	}
	// Corrupt account table is rejected and the previous table stays active.
	bad := append([]crypto.UserRecord(nil), users2...)
	bad[0].PasswordHash = "not-a-valid-hash"
	if err := mgr.SetUsers(bad); err == nil {
		t.Fatalf("invalid PHC accepted by SetUsers")
	}
	if mgr.Lookup("Alice").Known != true || mgr.Lookup("Carol").Known != true {
		t.Fatalf("failed SetUsers damaged the active table")
	}

	// A custom session limit is honoured.
	mgr2, err := auth.NewManager(users, 25)
	if err != nil || mgr2.MaxSessions() != 25 {
		t.Fatalf("custom max sessions not applied: %v", err)
	}
	if !auth.EqualSecrets([]byte("abc"), []byte("abc")) || auth.EqualSecrets([]byte("abc"), []byte("abd")) {
		t.Fatalf("EqualSecrets broken")
	}
}
