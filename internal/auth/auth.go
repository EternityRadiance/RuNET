// Package auth implements host-side account management, challenge-response
// credential lookup and brute-force protection.
package auth

import (
	"crypto/subtle"
	"errors"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"runet/internal/crypto"
)

const (
	DefaultMaxSessions   = 20
	MaxUsers             = 20
	MaxUsernameLen       = 32
	MinPasswordLen       = 4
	MaxPasswordLen       = 128
	DefaultMaxFailures   = 5
	DefaultBlockDuration = 5 * time.Minute
	// failureWindow is how long consecutive failures are remembered. Five
	// failures inside this window trigger a five-minute block.
	failureWindow = 5 * time.Minute
	maxGuardIPs   = 4096
)

var (
	ErrInvalidUsername = errors.New("логин: от 1 до 32 символов (латинские буквы, цифры, «_», «-», «.»)")
	ErrInvalidPassword = errors.New("пароль: от 4 до 128 символов")
	ErrTooManyUsers    = errors.New("достигнут лимит: не более 20 учётных записей")
	ErrUserExists      = errors.New("пользователь с таким логином уже существует")
	ErrUserNotFound    = errors.New("пользователь не найден")
)

// ValidateUsername checks a login name: 1..32 ASCII letters, digits, '_', '-', '.'.
func ValidateUsername(name string) error {
	if len(name) == 0 || len(name) > MaxUsernameLen {
		return ErrInvalidUsername
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.'
		if !ok {
			return ErrInvalidUsername
		}
	}
	return nil
}

// ValidatePassword checks password length limits (runes for the lower bound,
// bytes for the upper bound).
func ValidatePassword(password string) error {
	if !utf8.ValidString(password) || utf8.RuneCountInString(password) < MinPasswordLen || len(password) > MaxPasswordLen {
		return ErrInvalidPassword
	}
	return nil
}

// AddUser validates and appends a new account with an Argon2id password hash.
// The list is capped at MaxUsers (20) accounts.
func AddUser(records []crypto.UserRecord, username, password string, now time.Time) ([]crypto.UserRecord, error) {
	username = strings.TrimSpace(username)
	if err := ValidateUsername(username); err != nil {
		return records, err
	}
	if err := ValidatePassword(password); err != nil {
		return records, err
	}
	if len(records) >= MaxUsers {
		return records, ErrTooManyUsers
	}
	for _, u := range records {
		if strings.EqualFold(u.Username, username) {
			return records, ErrUserExists
		}
	}
	phc, err := crypto.HashPassword(password)
	if err != nil {
		return records, err
	}
	out := append(append([]crypto.UserRecord(nil), records...), crypto.UserRecord{
		Username:     username,
		PasswordHash: phc,
		CreatedAt:    now.UTC(),
	})
	return out, nil
}

// RemoveUser returns a copy of records without the given login
// (case-insensitive). The boolean reports whether an account was removed.
func RemoveUser(records []crypto.UserRecord, username string) ([]crypto.UserRecord, bool) {
	username = strings.TrimSpace(username)
	out := make([]crypto.UserRecord, 0, len(records))
	removed := false
	for _, u := range records {
		if strings.EqualFold(u.Username, username) {
			removed = true
			continue
		}
		out = append(out, u)
	}
	return out, removed
}

// Guard tracks failed authentication attempts per IP and blocks an IP for
// BlockDuration after MaxFailures consecutive failures.
type Guard struct {
	mu          sync.Mutex
	now         func() time.Time
	maxFailures int
	blockFor    time.Duration
	window      time.Duration
	entries     map[string]*guardEntry
}

type guardEntry struct {
	failures     int
	firstFailure time.Time
	blockedUntil time.Time
	lastSeen     time.Time
}

// NewGuard creates a brute-force guard. Zero values in maxFailures/blockFor
// select the defaults (5 failures, 5 minutes).
func NewGuard(maxFailures int, blockFor time.Duration) *Guard {
	if maxFailures <= 0 {
		maxFailures = DefaultMaxFailures
	}
	if blockFor <= 0 {
		blockFor = DefaultBlockDuration
	}
	return &Guard{
		now:         time.Now,
		maxFailures: maxFailures,
		blockFor:    blockFor,
		window:      failureWindow,
		entries:     make(map[string]*guardEntry),
	}
}

// SetClock overrides the time source (used by tests).
func (g *Guard) SetClock(now func() time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if now == nil {
		now = time.Now
	}
	g.now = now
}

// Blocked reports whether ip is currently blocked and for how much longer.
func (g *Guard) Blocked(ip string) (bool, time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	e, ok := g.entries[ip]
	if !ok {
		return false, 0
	}
	if e.blockedUntil.IsZero() {
		return false, 0
	}
	if now.Before(e.blockedUntil) {
		return true, e.blockedUntil.Sub(now)
	}
	// Block expired: start with a clean slate.
	delete(g.entries, ip)
	return false, 0
}

// Failure records one failed attempt for ip. It returns whether the IP is now
// blocked and for how long.
func (g *Guard) Failure(ip string) (bool, time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	e, ok := g.entries[ip]
	if !ok {
		g.evictLocked(now)
		e = &guardEntry{}
		g.entries[ip] = e
	}
	e.lastSeen = now
	if !e.blockedUntil.IsZero() {
		if now.Before(e.blockedUntil) {
			return true, e.blockedUntil.Sub(now)
		}
		// Expired block: reset counters.
		e.blockedUntil = time.Time{}
		e.failures = 0
		e.firstFailure = time.Time{}
	}
	if e.failures == 0 || now.Sub(e.firstFailure) > g.window {
		e.failures = 0
		e.firstFailure = now
	}
	e.failures++
	if e.failures >= g.maxFailures {
		e.blockedUntil = now.Add(g.blockFor)
		e.failures = 0
		e.firstFailure = time.Time{}
		return true, g.blockFor
	}
	return false, 0
}

// Success clears failure history for ip after a successful login. It never
// lifts an active block (blocked packets are dropped before verification).
func (g *Guard) Success(ip string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	e, ok := g.entries[ip]
	if !ok {
		return
	}
	if !e.blockedUntil.IsZero() && g.now().Before(e.blockedUntil) {
		// Keep the active block (a concurrent success must not lift it), but
		// clear the consecutive-failure counter.
		e.failures = 0
		e.firstFailure = time.Time{}
		return
	}
	delete(g.entries, ip)
}

// Purge removes expired records.
func (g *Guard) Purge() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.evictLocked(g.now())
}

func (g *Guard) evictLocked(now time.Time) {
	if len(g.entries) < maxGuardIPs {
		// Opportunistic cleanup of old entries.
		for ip, e := range g.entries {
			expiredBlock := e.blockedUntil.IsZero() || !now.Before(e.blockedUntil)
			if expiredBlock && now.Sub(e.lastSeen) > g.window && now.Sub(e.firstFailure) > g.window {
				delete(g.entries, ip)
			}
		}
		return
	}
	for ip, e := range g.entries {
		expiredBlock := e.blockedUntil.IsZero() || !now.Before(e.blockedUntil)
		if expiredBlock && now.Sub(e.lastSeen) > g.window {
			delete(g.entries, ip)
		}
	}
}

// Identity is what the host needs to build a challenge for a login.
// For unknown logins Known is false and the returned key/salt are dummy
// values, so unknown users are indistinguishable from wrong passwords.
type Identity struct {
	Username string
	Params   crypto.Argon2Params
	Salt     []byte
	Key      []byte // Argon2id(password, salt, params), 32 bytes
	Known    bool
}

// Manager holds the parsed accounts and the brute-force guard.
type Manager struct {
	mu          sync.RWMutex
	users       map[string]*Identity // key: lower-case username
	dummyKey    [32]byte
	guard       *Guard
	maxSessions int
}

// NewManager parses the configured accounts. maxSessions <= 0 selects 20.
func NewManager(records []crypto.UserRecord, maxSessions int) (*Manager, error) {
	if maxSessions <= 0 {
		maxSessions = DefaultMaxSessions
	}
	m := &Manager{
		users:       make(map[string]*Identity),
		guard:       NewGuard(DefaultMaxFailures, DefaultBlockDuration),
		maxSessions: maxSessions,
	}
	if err := crypto.FillRandom(m.dummyKey[:]); err != nil {
		return nil, err
	}
	if err := m.SetUsers(records); err != nil {
		return nil, err
	}
	return m, nil
}

// SetUsers atomically replaces the account table (used when the host edits
// the friend list while running).
func (m *Manager) SetUsers(records []crypto.UserRecord) error {
	users := make(map[string]*Identity, len(records))
	for _, r := range records {
		p, salt, hash, err := crypto.DecodePasswordHash(r.PasswordHash)
		if err != nil {
			return errors.New("auth: invalid password hash for " + r.Username + ": " + err.Error())
		}
		users[strings.ToLower(r.Username)] = &Identity{
			Username: r.Username,
			Params:   p,
			Salt:     salt,
			Key:      hash,
			Known:    true,
		}
	}
	m.mu.Lock()
	m.users = users
	m.mu.Unlock()
	return nil
}

// Lookup returns the challenge material for a login. Unknown logins get a
// fresh random salt and the manager's dummy key.
func (m *Manager) Lookup(username string) Identity {
	m.mu.RLock()
	id, ok := m.users[strings.ToLower(username)]
	m.mu.RUnlock()
	if ok {
		return Identity{
			Username: id.Username,
			Params:   id.Params,
			Salt:     append([]byte(nil), id.Salt...),
			Key:      append([]byte(nil), id.Key...),
			Known:    true,
		}
	}
	salt := make([]byte, crypto.SaltSize)
	if err := crypto.FillRandom(salt); err != nil {
		// crypto/rand failure is unrecoverable; a zero salt still yields a
		// challenge that can never verify, which is fail-closed.
		clear(salt)
	}
	key := append([]byte(nil), m.dummyKey[:]...)
	return Identity{
		Username: username,
		Params:   crypto.DefaultArgon2Params,
		Salt:     salt,
		Key:      key,
		Known:    false,
	}
}

// Guard returns the brute-force guard used by the host UDP layer.
func (m *Manager) Guard() *Guard { return m.guard }

// MaxSessions returns the concurrent P2P session limit.
func (m *Manager) MaxSessions() int { return m.maxSessions }

// UserCount returns the number of configured accounts.
func (m *Manager) UserCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.users)
}

// EqualSecrets compares two byte slices in constant time.
func EqualSecrets(a, b []byte) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare(a, b) == 1
}
