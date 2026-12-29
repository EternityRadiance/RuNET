package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// config.dat envelope layout (all integers big-endian):
//
//	[0:8]   magic "MCP2PCF1"
//	[8:12]  uint32 length of the DPAPI-protected master key
//	[...]   DPAPI blob (CryptProtectData of the random 32-byte master key)
//	[...]   12-byte ChaCha20-Poly1305 nonce
//	[...]   ciphertext + 16-byte Poly1305 tag of the JSON payload
//
// The header (magic + length + DPAPI blob) is authenticated as AEAD AAD, so
// flipping any byte anywhere in config.dat makes decryption fail. The master
// key itself is sealed by Windows DPAPI, binding the file to the current
// Windows account and computer.
const (
	ConfigMagic       = "MCP2PCF1"
	configVersion     = 2
	headerSize        = 8 + 4
	maxProtectedKey   = 8192
	maxConfigBlobSize = 8 << 20
)

// ErrConfigDecrypt is returned for any corrupt, truncated or tampered config.dat.
var ErrConfigDecrypt = errors.New("config: cannot decrypt configuration")

// UserRecord is a host-side allowed player account. Only the salted Argon2id
// hash is stored; the plaintext password never touches the disk.
type UserRecord struct {
	Username     string    `json:"username"`
	PasswordHash string    `json:"password_hash"`
	CreatedAt    time.Time `json:"created_at"`
}

// ProfileSettings is the local user's identity: the login shown as
// "В сети: <Логин>" and the password used for network challenge-response.
// The password is stored only while "Запомнить меня" is enabled.
type ProfileSettings struct {
	Login    string `json:"login,omitempty"`
	Password string `json:"password,omitempty"`
	Remember bool   `json:"remember"`
}

// AppSettings holds the hidden settings (gear icon) and extra mapped ports.
type AppSettings struct {
	LANOnly     bool  `json:"lan_only"`
	ShowConsole bool  `json:"show_console,omitempty"`
	ExtraPorts  []int `json:"extra_ports,omitempty"`
}

// AdmittedLink is one player's reply code remembered by the host: the code
// that was pasted in "Код от друга" and led to a successful connection.
type AdmittedLink struct {
	Login     string `json:"login,omitempty"`
	ReplyCode string `json:"reply_code"`
}

// HostLink is the persistent state of the host room. Reusing the same room ID
// and UDP port keeps the invite valid across restarts; admitted reply codes
// let returning players reconnect without exchanging a new code.
type HostLink struct {
	AutoStart bool           `json:"auto_start,omitempty"`
	RoomID    []byte         `json:"room_id,omitempty"`
	Port      int            `json:"port,omitempty"`
	Admitted  []AdmittedLink `json:"admitted,omitempty"`
}

// ClientLink is the last successful player connection: the saved invite,
// reply code and local UDP port let the app reconnect automatically after a
// network drop or restart (the host punches the saved reply-code address).
type ClientLink struct {
	AutoReconnect bool   `json:"auto_reconnect,omitempty"`
	Invite        string `json:"invite,omitempty"`
	ReplyCode     string `json:"reply_code,omitempty"`
	LocalPort     int    `json:"local_port,omitempty"`
}

// AppConfig is the plaintext configuration that is encrypted into config.dat.
type AppConfig struct {
	Version      int             `json:"version"`
	IdentitySeed []byte          `json:"identity_seed,omitempty"`
	Profile      ProfileSettings `json:"profile"`
	AccessList   []UserRecord    `json:"access_list,omitempty"`
	Settings     AppSettings     `json:"settings"`
	HostLink     HostLink        `json:"host_link"`
	ClientLink   ClientLink      `json:"client_link"`
}

// NewDefaultConfig returns a config with a freshly generated room identity.
func NewDefaultConfig() (*AppConfig, error) {
	_, seed, err := GenerateIdentity(nil)
	if err != nil {
		return nil, err
	}
	cfg := &AppConfig{
		Version:      configVersion,
		IdentitySeed: seed,
	}
	return cfg, nil
}

func (c *AppConfig) normalize() {
	c.Version = configVersion
	// Keep extra ports unique and in range.
	if len(c.Settings.ExtraPorts) > 0 {
		seen := make(map[int]bool, len(c.Settings.ExtraPorts))
		out := make([]int, 0, len(c.Settings.ExtraPorts))
		for _, p := range c.Settings.ExtraPorts {
			if p >= 1 && p <= 65535 && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
		c.Settings.ExtraPorts = out
	}

	// Persistent host link: an 8-byte room ID, a valid port and one reply code
	// per player (at most 20, the last one wins for a repeated login).
	if len(c.HostLink.RoomID) != 8 {
		c.HostLink.RoomID = nil
	}
	if c.HostLink.Port < 1 || c.HostLink.Port > 65535 {
		c.HostLink.Port = 0
	}
	if len(c.HostLink.Admitted) > 0 {
		index := make(map[string]int, len(c.HostLink.Admitted))
		out := make([]AdmittedLink, 0, len(c.HostLink.Admitted))
		for _, a := range c.HostLink.Admitted {
			a.Login = strings.TrimSpace(a.Login)
			a.ReplyCode = strings.TrimSpace(a.ReplyCode)
			if a.ReplyCode == "" {
				continue
			}
			key := "C:" + a.ReplyCode
			if a.Login != "" {
				key = "L:" + strings.ToLower(a.Login)
			}
			if i, ok := index[key]; ok {
				out[i] = a
				continue
			}
			index[key] = len(out)
			out = append(out, a)
		}
		if len(out) > 20 {
			out = out[len(out)-20:]
		}
		c.HostLink.Admitted = out
	}

	// Persistent client link.
	if c.ClientLink.LocalPort < 1 || c.ClientLink.LocalPort > 65535 {
		c.ClientLink.LocalPort = 0
	}
	c.ClientLink.Invite = strings.TrimSpace(c.ClientLink.Invite)
	c.ClientLink.ReplyCode = strings.TrimSpace(c.ClientLink.ReplyCode)
}

func (c *AppConfig) clone() *AppConfig {
	cp := *c
	cp.IdentitySeed = append([]byte(nil), c.IdentitySeed...)
	cp.AccessList = append([]UserRecord(nil), c.AccessList...)
	cp.Settings.ExtraPorts = append([]int(nil), c.Settings.ExtraPorts...)
	cp.HostLink.RoomID = append([]byte(nil), c.HostLink.RoomID...)
	cp.HostLink.Admitted = append([]AdmittedLink(nil), c.HostLink.Admitted...)
	return &cp
}

// Identity returns the Ed25519 private key of this installation, generating
// one if the config has none yet. Callers persist the config afterwards.
func (c *AppConfig) Identity() (ed25519.PrivateKey, error) {
	if len(c.IdentitySeed) != ed25519.SeedSize {
		_, seed, err := GenerateIdentity(nil)
		if err != nil {
			return nil, err
		}
		c.IdentitySeed = seed
	}
	return Ed25519FromSeed(c.IdentitySeed)
}

// IdentityPublic returns the Ed25519 public key matching Identity().
func (c *AppConfig) IdentityPublic() ([]byte, error) {
	priv, err := c.Identity()
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), priv.Public().(ed25519.PublicKey)...), nil
}

// EncryptConfig encrypts cfg into the config.dat envelope using a fresh
// random master key protected by Windows DPAPI.
func EncryptConfig(cfg *AppConfig) ([]byte, error) {
	return encryptConfigWithRand(cfg, nil)
}

func encryptConfigWithRand(cfg *AppConfig, r io.Reader) ([]byte, error) {
	if cfg == nil {
		return nil, errors.New("config: nil config")
	}
	payload, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("config: marshal: %w", err)
	}
	masterKey := make([]byte, KeySize)
	if r == nil {
		r = rand.Reader
	}
	if _, err := io.ReadFull(r, masterKey); err != nil {
		return nil, fmt.Errorf("config: master key: %w", err)
	}
	defer ZeroBytes(masterKey)

	protected, err := ProtectDPAPI(masterKey)
	if err != nil {
		return nil, fmt.Errorf("config: protect key: %w", err)
	}
	if len(protected) == 0 || len(protected) > maxProtectedKey {
		return nil, errors.New("config: unexpected DPAPI blob size")
	}
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(r, nonce); err != nil {
		return nil, fmt.Errorf("config: nonce: %w", err)
	}
	header := make([]byte, headerSize, headerSize+len(protected))
	copy(header, ConfigMagic)
	binary.BigEndian.PutUint32(header[8:12], uint32(len(protected)))
	header = append(header, protected...)

	ct, err := Seal(masterKey, nonce, payload, header)
	if err != nil {
		return nil, fmt.Errorf("config: seal: %w", err)
	}
	out := make([]byte, 0, len(header)+NonceSize+len(ct))
	out = append(out, header...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// DecryptConfig decrypts and parses a config.dat envelope. It never panics on
// malformed input and returns an error wrapping ErrConfigDecrypt for every
// integrity, format or DPAPI failure.
func DecryptConfig(blob []byte) (*AppConfig, error) {
	if len(blob) > maxConfigBlobSize {
		return nil, fmt.Errorf("%w: file too large", ErrConfigDecrypt)
	}
	if len(blob) < headerSize+NonceSize+TagSize {
		return nil, fmt.Errorf("%w: truncated file", ErrConfigDecrypt)
	}
	if string(blob[:8]) != ConfigMagic {
		return nil, fmt.Errorf("%w: bad magic", ErrConfigDecrypt)
	}
	protLen := int(binary.BigEndian.Uint32(blob[8:12]))
	if protLen <= 0 || protLen > maxProtectedKey {
		return nil, fmt.Errorf("%w: bad key length", ErrConfigDecrypt)
	}
	headerEnd := headerSize + protLen
	if len(blob) < headerEnd+NonceSize+TagSize {
		return nil, fmt.Errorf("%w: truncated key or payload", ErrConfigDecrypt)
	}
	header := blob[:headerEnd]
	protected := blob[headerSize:headerEnd]
	nonce := blob[headerEnd : headerEnd+NonceSize]
	ct := blob[headerEnd+NonceSize:]

	masterKey, err := UnprotectDPAPI(protected)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrConfigDecrypt, err)
	}
	defer ZeroBytes(masterKey)
	if len(masterKey) != KeySize {
		return nil, fmt.Errorf("%w: bad master key size", ErrConfigDecrypt)
	}
	payload, err := Open(masterKey, nonce, ct, header)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrConfigDecrypt, err)
	}
	defer ZeroBytes(payload)
	var probe struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(payload, &probe); err != nil {
		return nil, fmt.Errorf("%w: bad payload: %v", ErrConfigDecrypt, err)
	}
	var cfg *AppConfig
	switch probe.Version {
	case configVersion:
		var cur AppConfig
		dec := json.NewDecoder(bytes.NewReader(payload))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cur); err != nil {
			return nil, fmt.Errorf("%w: bad payload: %v", ErrConfigDecrypt, err)
		}
		cfg = &cur
	case 1:
		// Migrate the previous "Minecraft tunnel" configuration layout:
		// client -> profile, users -> access list, host.LANOnly -> settings.
		migrated, err := migrateV1(payload)
		if err != nil {
			return nil, fmt.Errorf("%w: bad v1 payload: %v", ErrConfigDecrypt, err)
		}
		cfg = migrated
	default:
		return nil, fmt.Errorf("%w: unsupported config version %d", ErrConfigDecrypt, probe.Version)
	}
	cfg.normalize()
	return cfg, nil
}

// legacyConfigV1 mirrors the first (Minecraft-specific) config.dat layout.
type legacyConfigV1 struct {
	Version      int          `json:"version"`
	IdentitySeed []byte       `json:"identity_seed,omitempty"`
	Users        []UserRecord `json:"users,omitempty"`
	Client       struct {
		Login       string `json:"login,omitempty"`
		Password    string `json:"password,omitempty"`
		Remember    bool   `json:"remember"`
		AutoConnect bool   `json:"auto_connect"`
		LocalPort   int    `json:"local_port"`
		LastInvite  string `json:"last_invite,omitempty"`
	} `json:"client"`
	Host struct {
		ServerPort int  `json:"server_port"`
		LANOnly    bool `json:"lan_only"`
		UDPPort    int  `json:"udp_port,omitempty"`
	} `json:"host"`
}

func migrateV1(payload []byte) (*AppConfig, error) {
	var old legacyConfigV1
	if err := json.Unmarshal(payload, &old); err != nil {
		return nil, err
	}
	cfg := &AppConfig{
		Version:      configVersion,
		IdentitySeed: old.IdentitySeed,
		AccessList:   append([]UserRecord(nil), old.Users...),
	}
	cfg.Profile.Login = old.Client.Login
	cfg.Profile.Remember = old.Client.Remember
	if old.Client.Remember {
		cfg.Profile.Password = old.Client.Password
	}
	cfg.Settings.LANOnly = old.Host.LANOnly
	return cfg, nil
}

// ConfigStore is a thread-safe, DPAPI-encrypted on-disk config.dat.
type ConfigStore struct {
	mu   sync.RWMutex
	path string
	cfg  *AppConfig
}

// OpenConfigStore opens config.dat, creating a fresh encrypted file with a new
// identity if it does not exist yet. A corrupt file returns an error wrapping
// ErrConfigDecrypt.
func OpenConfigStore(path string) (*ConfigStore, error) {
	blob, err := os.ReadFile(path)
	switch {
	case err == nil:
		cfg, err := DecryptConfig(blob)
		if err != nil {
			return nil, err
		}
		return &ConfigStore{path: path, cfg: cfg}, nil
	case errors.Is(err, fs.ErrNotExist):
		cfg, err := NewDefaultConfig()
		if err != nil {
			return nil, err
		}
		s := &ConfigStore{path: path, cfg: cfg}
		if err := s.Save(); err != nil {
			return nil, err
		}
		return s, nil
	default:
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
}

// Path returns the config.dat location.
func (s *ConfigStore) Path() string { return s.path }

// Snapshot returns a deep copy of the current configuration.
func (s *ConfigStore) Snapshot() *AppConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.clone()
}

// View calls fn with the live config under a read lock. fn must not retain
// pointers into the config.
func (s *ConfigStore) View(fn func(*AppConfig)) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	fn(s.cfg)
}

// Update applies fn to a copy of the config and atomically persists it. On
// error (from fn or disk I/O) the in-memory config is left unchanged.
func (s *ConfigStore) Update(fn func(*AppConfig) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.cfg.clone()
	if err := fn(next); err != nil {
		return err
	}
	next.normalize()
	if err := s.persistLocked(next); err != nil {
		return err
	}
	s.cfg = next
	return nil
}

// Save re-encrypts the in-memory config to disk.
func (s *ConfigStore) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.persistLocked(s.cfg)
}

func (s *ConfigStore) persistLocked(cfg *AppConfig) error {
	blob, err := EncryptConfig(cfg)
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("config: mkdir: %w", err)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, blob, 0o600); err != nil {
		return fmt.Errorf("config: write temp: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("config: replace %s: %w", s.path, err)
	}
	return nil
}
