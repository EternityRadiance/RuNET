package crypto

import (
	"encoding/json"
	"testing"
	"time"
)

func TestMigrateConfigV1AndNormalize(t *testing.T) {
	legacy := legacyConfigV1{Version: 1, IdentitySeed: make([]byte, 32)}
	legacy.Users = []UserRecord{{Username: "Alice", PasswordHash: "hash", CreatedAt: time.Now().UTC()}}
	legacy.Client.Login = "Bob"
	legacy.Client.Password = "old-password"
	legacy.Client.Remember = true
	legacy.Client.AutoConnect = true
	legacy.Client.LastInvite = "MCP2P1.old"
	legacy.Host.LANOnly = true
	legacy.Host.ServerPort = 25565
	payload, err := json.Marshal(legacy)
	if err != nil {
		t.Fatalf("marshal legacy: %v", err)
	}
	cfg, err := migrateV1(payload)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if cfg.Version != configVersion {
		t.Fatalf("migrated version = %d, want %d", cfg.Version, configVersion)
	}
	if cfg.Profile.Login != "Bob" || cfg.Profile.Password != "old-password" || !cfg.Profile.Remember {
		t.Fatalf("profile not migrated: %+v", cfg.Profile)
	}
	if len(cfg.AccessList) != 1 || cfg.AccessList[0].Username != "Alice" || len(cfg.IdentitySeed) != 32 {
		t.Fatalf("access list/identity not migrated: %+v", cfg)
	}
	if !cfg.Settings.LANOnly {
		t.Fatalf("LANOnly flag not migrated")
	}

	// Remember=false in the old config must not keep the old password.
	legacy.Client.Remember = false
	payload, _ = json.Marshal(legacy)
	cfg, err = migrateV1(payload)
	if err != nil {
		t.Fatalf("migrate without remember: %v", err)
	}
	if cfg.Profile.Password != "" || cfg.Profile.Remember {
		t.Fatalf("password kept despite Remember=false: %+v", cfg.Profile)
	}

	// normalize filters invalid and duplicate extra ports.
	c := &AppConfig{Settings: AppSettings{ExtraPorts: []int{0, 25565, 8080, 8080, 70000, 1, 65535}}}
	c.normalize()
	want := []int{25565, 8080, 1, 65535}
	if len(c.Settings.ExtraPorts) != len(want) {
		t.Fatalf("normalized ports = %v, want %v", c.Settings.ExtraPorts, want)
	}
	for i := range want {
		if c.Settings.ExtraPorts[i] != want[i] {
			t.Fatalf("normalized ports = %v, want %v", c.Settings.ExtraPorts, want)
		}
	}
}
