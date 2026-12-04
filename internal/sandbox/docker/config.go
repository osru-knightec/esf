// Package docker implements sandbox.Provider using local Docker/Colima
// containers with an optional per-sandbox internal network and L7 egress proxy
// for deny-by-default networking and host-side credential injection.
package docker

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/tomlx"
)

const (
	// ProviderName is the identifier recorded in run evidence.
	ProviderName = "docker"

	DefaultBinary             = "docker"
	DefaultProxyImage         = "alpine/socat:1.8.0.1"
	DefaultProxyBindHost      = "0.0.0.0"
	DefaultProxyHost          = "host.docker.internal"
	DefaultIdleTimeout        = 60 * time.Minute
	DefaultRequestTimeout     = 60 * time.Second
	DefaultCommandOutputBytes = 4 << 20
	DefaultPIDsLimit          = 512
)

var (
	ErrInvalidSpec   = errors.New("docker sandbox: invalid spec")
	ErrNotConfigured = errors.New("docker sandbox: not configured")
	ErrUnavailable   = errors.New("docker sandbox: unavailable")
	ErrNotFound      = errors.New("docker sandbox: not found")
)

// Config configures the Docker sandbox provider.
type Config struct {
	// Binary is the docker CLI executable name or absolute path.
	Binary string `toml:"binary"`
	// Host optionally overrides DOCKER_HOST for docker CLI invocations.
	Host string `toml:"host"`
	// Image is the default OCI image used as the sandbox template.
	Image string `toml:"image"`
	// User optionally sets --user inside the sandbox container (e.g. "1000:1000").
	User string `toml:"user"`
	// SetupNetwork is the Docker network attached during open-egress setup
	// phases. Empty defaults to Docker's "bridge" network.
	SetupNetwork string `toml:"setup_network"`
	// EgressProxy enables per-sandbox --internal networks plus the worker's
	// local L7 egress proxy (for deny-by-default and secret header injection).
	// Nil defaults to true.
	EgressProxy *bool `toml:"egress_proxy"`
	// ProxyImage is the tiny TCP relay image bridging each sandbox's internal
	// network to the worker's L7 egress proxy. Defaults to alpine/socat:1.8.0.1.
	ProxyImage string `toml:"proxy_image"`
	// ProxyBindHost is the host address the worker's L7 egress proxy binds to.
	// Defaults to 0.0.0.0 so containers can reach it via host.docker.internal.
	ProxyBindHost string `toml:"proxy_bind_host"`
	// ProxyHost is the hostname the relay container dials to reach the worker.
	// Defaults to host.docker.internal.
	ProxyHost string `toml:"proxy_host"`
	// CapDrop overrides the Linux capabilities dropped from sandbox containers.
	// Empty uses the hardened default drop set.
	CapDrop []string `toml:"cap_drop"`
	// PIDsLimit bounds the number of processes inside each sandbox container.
	PIDsLimit int `toml:"pids_limit"`
	// IdleTimeout records the configured sandbox idle ceiling.
	IdleTimeout tomlx.Duration `toml:"idle_timeout"`
	// RequestTimeout bounds individual docker CLI control-plane calls.
	RequestTimeout tomlx.Duration `toml:"request_timeout"`
	// CommandOutputBytes caps combined stdout+stderr for one Execute call.
	CommandOutputBytes int64 `toml:"-"`
}

// ConfigFromEnv populates Docker defaults from FACTORY_DOCKER_* variables.
func ConfigFromEnv() Config {
	cfg := Config{
		Binary:         firstEnv("FACTORY_DOCKER_BINARY"),
		Host:           firstEnv("FACTORY_DOCKER_HOST"),
		Image:          firstEnv("FACTORY_DOCKER_IMAGE"),
		User:           firstEnv("FACTORY_DOCKER_USER"),
		SetupNetwork:   firstEnv("FACTORY_DOCKER_SETUP_NETWORK"),
		ProxyImage:     firstEnv("FACTORY_DOCKER_PROXY_IMAGE"),
		ProxyBindHost:  firstEnv("FACTORY_DOCKER_PROXY_BIND_HOST"),
		ProxyHost:      firstEnv("FACTORY_DOCKER_PROXY_HOST"),
		PIDsLimit:      DefaultPIDsLimit,
		IdleTimeout:    tomlx.FromStd(DefaultIdleTimeout),
		RequestTimeout: tomlx.FromStd(DefaultRequestTimeout),
	}
	if cfg.Binary == "" {
		cfg.Binary = DefaultBinary
	}
	return cfg
}

// EgressProxyEnabled reports whether the local L7 egress proxy is enabled.
func (c Config) EgressProxyEnabled() bool {
	return c.EgressProxy == nil || *c.EgressProxy
}

func (c Config) effectiveBinary() string {
	if v := strings.TrimSpace(c.Binary); v != "" {
		return v
	}
	return DefaultBinary
}

func (c Config) effectiveSetupNetwork() string {
	if v := strings.TrimSpace(c.SetupNetwork); v != "" {
		return v
	}
	return "bridge"
}

func (c Config) effectiveProxyImage() string {
	if v := strings.TrimSpace(c.ProxyImage); v != "" {
		return v
	}
	return DefaultProxyImage
}

func (c Config) effectiveProxyBindHost() string {
	if v := strings.TrimSpace(c.ProxyBindHost); v != "" {
		return v
	}
	return DefaultProxyBindHost
}

func (c Config) effectiveProxyHost() string {
	if v := strings.TrimSpace(c.ProxyHost); v != "" {
		return v
	}
	return DefaultProxyHost
}

func (c Config) effectiveRequestTimeout() time.Duration {
	if d := c.RequestTimeout.Std(); d > 0 {
		return d
	}
	return DefaultRequestTimeout
}

func (c Config) effectivePIDsLimit() int {
	if c.PIDsLimit > 0 {
		return c.PIDsLimit
	}
	return DefaultPIDsLimit
}

func (c Config) effectiveCapDrop() []string {
	if len(c.CapDrop) > 0 {
		return append([]string(nil), c.CapDrop...)
	}
	// If running explicitly as a non-root user, drop all capabilities.
	if strings.TrimSpace(c.User) != "" && c.User != "0" && c.User != "0:0" && c.User != "root" {
		return []string{"ALL"}
	}
	// Otherwise drop dangerous capabilities while allowing package installation
	// during PrepareSandbox when the image runs as root.
	return []string{
		"NET_RAW",
		"NET_ADMIN",
		"SYS_ADMIN",
		"SYS_PTRACE",
		"SYS_MODULE",
		"SYS_RAWIO",
		"MKNOD",
		"AUDIT_WRITE",
		"NET_BIND_SERVICE",
	}
}

// Validate checks that the Docker provider configuration is complete.
func (c Config) Validate() error {
	var problems []string
	if strings.TrimSpace(c.Image) == "" {
		problems = append(problems, "docker.image is required")
	}
	if strings.ContainsAny(c.Image, "\r\n\x00 \t") {
		problems = append(problems, "docker.image must not contain whitespace or control characters")
	}
	if c.PIDsLimit < 0 {
		problems = append(problems, "docker.pids_limit must not be negative")
	}
	if c.RequestTimeout < 0 {
		problems = append(problems, "docker.request_timeout must not be negative")
	}
	if c.IdleTimeout < 0 {
		problems = append(problems, "docker.idle_timeout must not be negative")
	}
	if c.EgressProxyEnabled() && strings.TrimSpace(c.effectiveProxyHost()) == "" {
		problems = append(problems, "docker.proxy_host must not be empty when egress_proxy is enabled")
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrNotConfigured, strings.Join(problems, "; "))
	}
	return nil
}

// String returns a redacted diagnostic representation.
func (c Config) String() string {
	return fmt.Sprintf("docker{binary=%s image=%s user=%s egress_proxy=%v proxy_host=%s}",
		c.effectiveBinary(), c.Image, c.User, c.EgressProxyEnabled(), c.effectiveProxyHost())
}

func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}
