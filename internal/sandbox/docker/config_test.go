package docker

import (
	"strings"
	"testing"
)

func TestConfigValidate(t *testing.T) {
	valid := Config{Image: "python:3.12-slim"}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid config failed: %v", err)
	}
	if !valid.EgressProxyEnabled() {
		t.Fatalf("expected EgressProxyEnabled default true")
	}

	cases := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{"missing image", func(c *Config) { c.Image = "" }, "docker.image is required"},
		{"whitespace image", func(c *Config) { c.Image = "python:3.12 --evil" }, "whitespace"},
		{"negative pids", func(c *Config) { c.PIDsLimit = -1 }, "pids_limit"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := valid
			tc.mutate(&cfg)
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Validate() = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestConfigEffectiveCapDrop(t *testing.T) {
	nonRoot := Config{Image: "alpine:3.21", User: "1000:1000"}
	if got := nonRoot.effectiveCapDrop(); len(got) != 1 || got[0] != "ALL" {
		t.Fatalf("non-root cap drop = %v, want [ALL]", got)
	}
	root := Config{Image: "alpine:3.21"}
	if got := root.effectiveCapDrop(); len(got) < 3 {
		t.Fatalf("root cap drop = %v, want hardened drop list", got)
	}
	explicit := Config{Image: "alpine:3.21", CapDrop: []string{"NET_RAW"}}
	if got := explicit.effectiveCapDrop(); len(got) != 1 || got[0] != "NET_RAW" {
		t.Fatalf("explicit cap drop = %v, want [NET_RAW]", got)
	}
}
