package tunnel

import (
	"strings"
	"time"

	"runet/internal/stun"
)

const (
	// admittedPunchInterval is how often the host sends a PUNCH-ACK to every
	// saved reply-code address whose player is currently offline. It keeps the
	// host's NAT mapping towards that address open and lets a returning player
	// immediately learn the host's real source address.
	admittedPunchInterval = time.Second
	// recentHintTTL is how long a reply code pasted in "Код от друга" waits to
	// be linked with the login of the player that connects next.
	recentHintTTL    = 2 * time.Minute
	maxRecentHints   = 8
	maxAdmittedHints = 20
)

type admittedHint struct {
	Login string
	Code  string
	Hint  *stun.ClientHint
}

type recentHint struct {
	Code  string
	Hint  *stun.ClientHint
	Added time.Time
	Login string
}

// initAdmitted loads saved reply codes for the current room (codes from another
// room are ignored). Called once from StartHost before goroutines start.
func (h *Host) initAdmitted(saved []AdmittedHint) {
	h.admittedMu.Lock()
	defer h.admittedMu.Unlock()
	h.admitted = nil
	seen := make(map[string]bool, len(saved))
	for _, s := range saved {
		code := strings.TrimSpace(s.Code)
		if code == "" || seen[code] {
			continue
		}
		hint, err := stun.ParseClientHint(code)
		if err != nil || hint.RoomID != h.roomID {
			continue
		}
		seen[code] = true
		login := strings.TrimSpace(s.Login)
		replaced := false
		if login != "" {
			for i := range h.admitted {
				if strings.EqualFold(h.admitted[i].Login, login) {
					h.admitted[i] = admittedHint{Login: login, Code: code, Hint: hint}
					replaced = true
					break
				}
			}
		}
		if replaced {
			continue
		}
		h.admitted = append(h.admitted, admittedHint{Login: login, Code: code, Hint: hint})
	}
	if len(h.admitted) > maxAdmittedHints {
		h.admitted = h.admitted[len(h.admitted)-maxAdmittedHints:]
	}
	if len(h.admitted) > 0 {
		logins := make([]string, len(h.admitted))
		for i, a := range h.admitted {
			if a.Login == "" {
				logins[i] = "(логин неизвестен)"
			} else {
				logins[i] = a.Login
			}
		}
		h.log("Загружено сохранённых ответных кодов: %d (%s) — хост автоматически пробивает их адреса каждые %v; эти игроки смогут вернуться после обрыва или перезапуска без нового кода",
			len(h.admitted), strings.Join(logins, ", "), admittedPunchInterval)
	}
}

// AdmittedHints returns the reply codes remembered for the current room
// (login + code), for persistence in config.dat.
func (h *Host) AdmittedHints() []AdmittedHint {
	h.admittedMu.Lock()
	defer h.admittedMu.Unlock()
	out := make([]AdmittedHint, 0, len(h.admitted))
	for _, a := range h.admitted {
		out = append(out, AdmittedHint{Login: a.Login, Code: a.Code})
	}
	return out
}

// rememberRecentHint records a reply code pasted in "Код от друга". Once a
// player connects, associateAdmittedHint links it with that player's login and
// the code is persisted by the UI (AdmittedHints) for future reconnects.
func (h *Host) rememberRecentHint(code string, hint *stun.ClientHint) {
	if hint == nil {
		return
	}
	now := time.Now()
	h.admittedMu.Lock()
	defer h.admittedMu.Unlock()
	kept := h.recent[:0]
	for _, r := range h.recent {
		if r.Code == code || r.Login != "" || now.Sub(r.Added) > recentHintTTL {
			continue
		}
		kept = append(kept, r)
	}
	h.recent = append(kept, recentHint{Code: code, Hint: hint, Added: now})
	if len(h.recent) > maxRecentHints {
		h.recent = h.recent[len(h.recent)-maxRecentHints:]
	}
}

// associateAdmittedHint links the latest unused reply code with a player that
// has just authenticated. A hint whose address IP matches the player's source
// IP is preferred (several players may connect close together).
func (h *Host) associateAdmittedHint(login, ip string) {
	login = strings.TrimSpace(login)
	if login == "" {
		return
	}
	now := time.Now()
	h.admittedMu.Lock()
	var chosen *recentHint
	var fallback *recentHint
	for i := len(h.recent) - 1; i >= 0; i-- {
		r := &h.recent[i]
		if r.Login != "" || now.Sub(r.Added) > recentHintTTL || r.Hint == nil {
			continue
		}
		if fallback == nil {
			fallback = r
		}
		if ip != "" && r.Hint.Addr != nil && r.Hint.Addr.IP.String() == ip {
			chosen = r
			break
		}
	}
	if chosen == nil {
		chosen = fallback
	}
	if chosen == nil {
		h.admittedMu.Unlock()
		return
	}
	chosen.Login = login
	code, hint := chosen.Code, chosen.Hint
	replaced := false
	for i := range h.admitted {
		if strings.EqualFold(h.admitted[i].Login, login) {
			h.admitted[i] = admittedHint{Login: login, Code: code, Hint: hint}
			replaced = true
			break
		}
	}
	if !replaced {
		h.admitted = append(h.admitted, admittedHint{Login: login, Code: code, Hint: hint})
		if len(h.admitted) > maxAdmittedHints {
			h.admitted = h.admitted[len(h.admitted)-maxAdmittedHints:]
		}
	}
	h.admittedMu.Unlock()
	if replaced {
		h.log("Хост обновил сохранённый ответный код игрока %q — автопробитие переключено на новый адрес", login)
	} else {
		h.log("Хост запомнил ответный код игрока %q — после обрыва или перезапуска он сможет вернуться без нового кода", login)
	}
}

// admittedPunchLoop periodically punches the saved reply-code addresses of
// offline admitted players. Runs until the host is closed.
func (h *Host) admittedPunchLoop() {
	ticker := time.NewTicker(admittedPunchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-h.closeCh:
			return
		case <-ticker.C:
			h.punchAdmittedOnce()
		}
	}
}

func (h *Host) punchAdmittedOnce() {
	h.admittedMu.Lock()
	entries := append([]admittedHint(nil), h.admitted...)
	h.admittedMu.Unlock()
	if len(entries) == 0 {
		return
	}
	online := make(map[string]bool)
	h.mu.RLock()
	for _, hs := range h.sessions {
		online[strings.ToLower(hs.login)] = true
	}
	h.mu.RUnlock()
	for _, e := range entries {
		if e.Hint == nil || e.Hint.Addr == nil {
			continue
		}
		if e.Login != "" && online[strings.ToLower(e.Login)] {
			continue // player is connected right now
		}
		_ = h.writeTo(stun.BuildPunch(stun.PktPunchAck, h.roomID, e.Hint.Nonce), e.Hint.Addr)
	}
}
