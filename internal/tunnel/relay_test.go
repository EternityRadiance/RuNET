package tunnel

import (
	"reflect"
	"testing"
)

func TestNormalizePorts(t *testing.T) {
	def := NormalizePorts(nil)
	if !reflect.DeepEqual(def, DefaultPorts) {
		t.Fatalf("NormalizePorts(nil) = %v, want defaults %v", def, DefaultPorts)
	}
	got := NormalizePorts([]int{25565, 8080, 0, 70000, 8080, 443})
	want := append(append([]int(nil), DefaultPorts...), 8080, 443)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("NormalizePorts = %v, want %v", got, want)
	}
}

func TestRosterMarshaling(t *testing.T) {
	in := []Member{
		{Login: "Host", Host: true},
		{Login: "Alice", PingMs: 12},
		{Login: "Bob", PingMs: 345},
	}
	data := marshalRoster(in)
	out, err := unmarshalRoster(data)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !reflect.DeepEqual(out, in) {
		t.Fatalf("roundtrip mismatch: %+v vs %+v", out, in)
	}
	// Empty roster and corrupted inputs.
	if out, err := unmarshalRoster(marshalRoster(nil)); err != nil || len(out) != 0 {
		t.Fatalf("empty roster: %v %v", out, err)
	}
	for _, bad := range [][]byte{nil, {0}, {0, 1}, {0, 2, 0, 0, 0, 0, 0, 1, 'a'}, append(append([]byte(nil), data...), 0)} {
		if _, err := unmarshalRoster(bad); err == nil {
			t.Fatalf("corrupted roster accepted: %x", bad)
		}
	}
}

func TestParseMinecraftLANPort(t *testing.T) {
	good := [][2]any{
		{"[MOTD]World[/MOTD][AD]25565[/AD]", uint16(25565)},
		{"[AD]1[/AD]", uint16(1)},
		{"prefix [AD]54321[/AD] suffix", uint16(54321)},
		{"[AD]65535[/AD]", uint16(65535)},
	}
	for _, tc := range good {
		p, ok := ParseMinecraftLANPort([]byte(tc[0].(string)))
		if !ok || p != tc[1].(uint16) {
			t.Fatalf("ParseMinecraftLANPort(%q) = %d,%v; want %v,true", tc[0], p, ok, tc[1])
		}
	}
	bad := []string{
		"", "hello", "[MOTD]x[/MOTD]", "[AD][/AD]", "[AD]0[/AD]", "[AD]65536[/AD]",
		"[AD]-5[/AD]", "[AD]12a[/AD]", "[AD]123456[/AD]", "[AD]12345", "[/AD]123[/AD]",
	}
	for _, s := range bad {
		if p, ok := ParseMinecraftLANPort([]byte(s)); ok {
			t.Fatalf("ParseMinecraftLANPort(%q) accepted as %d", s, p)
		}
	}
}
