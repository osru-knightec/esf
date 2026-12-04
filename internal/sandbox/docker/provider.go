package docker

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mitkox/esf/internal/sandbox"
)

const (
	labelManaged   = "esf.managed"
	labelRole      = "esf.role"
	labelSandboxID = "esf.sandbox_id"
	labelTemplate  = "esf.template"
	labelNetwork   = "esf.internal_network"
	labelRelay     = "esf.relay_container"
	labelMetaPref  = "esf.meta."

	roleSandbox = "sandbox"
	roleRelay   = "relay"
	roleNetwork = "network"

	caCertPath   = "/etc/esf/egress-ca.crt"
	caBundlePath = "/etc/esf/ca-bundle.crt"
)

// Provider is a sandbox.Provider backed by Docker/Colima containers.
type Provider struct {
	cfg   Config
	log   *slog.Logger
	proxy *egressProxy

	proxyMu sync.Mutex
}

// Option customizes a Provider.
type Option func(*Provider)

// WithLogger sets the structured logger.
func WithLogger(log *slog.Logger) Option {
	return func(p *Provider) {
		if log != nil {
			p.log = log
		}
	}
}

// New validates the Docker configuration and returns a provider.
func New(cfg Config, opts ...Option) (*Provider, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	p := &Provider{
		cfg: cfg,
		log: slog.New(slog.DiscardHandler),
	}
	for _, opt := range opts {
		opt(p)
	}
	return p, nil
}

func (p *Provider) Name() string { return ProviderName }

func (p *Provider) Config() Config { return p.cfg }

func (p *Provider) Capabilities() sandbox.Capabilities {
	return sandbox.Capabilities{
		Snapshot:      false,
		Clone:         false,
		Rollback:      false,
		CloneMultiple: false,
		Suspend:       true,
		Resume:        true,
		Preview:       false,
	}
}

// Close shuts down the local L7 egress proxy if it was started.
func (p *Provider) Close() error {
	p.proxyMu.Lock()
	proxy := p.proxy
	p.proxy = nil
	p.proxyMu.Unlock()
	if proxy != nil {
		return proxy.Close()
	}
	return nil
}

func (p *Provider) ensureProxy() (*egressProxy, error) {
	p.proxyMu.Lock()
	defer p.proxyMu.Unlock()
	if p.proxy != nil {
		return p.proxy, nil
	}
	proxy, err := newEgressProxy(p.cfg.effectiveProxyBindHost(), p.log)
	if err != nil {
		return nil, err
	}
	p.proxy = proxy
	p.log.Info("docker L7 egress proxy listening", slog.Int("port", proxy.Port()))
	return proxy, nil
}

// Ping verifies Docker is reachable and the configured sandbox image exists.
func (p *Provider) Ping(ctx context.Context) error {
	callCtx, cancel := context.WithTimeout(ctx, p.cfg.effectiveRequestTimeout())
	defer cancel()
	if _, stderr, err := p.runDocker(callCtx, nil, "info", "--format", "{{.ServerVersion}}"); err != nil {
		return fmt.Errorf("%w: docker info failed: %v (%s)", ErrUnavailable, err, strings.TrimSpace(stderr))
	}
	if _, stderr, err := p.runDocker(callCtx, nil, "image", "inspect", p.cfg.Image, "--format", "{{.Id}}"); err != nil {
		return fmt.Errorf("%w: image %q not found locally (pull or build it first): %s", ErrNotFound, p.cfg.Image, strings.TrimSpace(stderr))
	}
	if p.cfg.EgressProxyEnabled() {
		proxyImg := p.cfg.effectiveProxyImage()
		if _, stderr, err := p.runDocker(callCtx, nil, "image", "inspect", proxyImg, "--format", "{{.Id}}"); err != nil {
			return fmt.Errorf("%w: egress relay image %q not found locally (run `docker pull %s`): %s",
				ErrNotFound, proxyImg, proxyImg, strings.TrimSpace(stderr))
		}
	}
	return nil
}

// Create starts a hardened disposable container for one factory run.
func (p *Provider) Create(ctx context.Context, spec sandbox.Spec) (sandbox.Sandbox, error) {
	image := strings.TrimSpace(spec.Template)
	if image == "" {
		image = p.cfg.Image
	}
	if image == "" {
		return nil, fmt.Errorf("%w: no docker image configured", ErrNotConfigured)
	}

	sandboxID, err := newSandboxID()
	if err != nil {
		return nil, err
	}

	var (
		proxy       *egressProxy
		proxyToken  string
		internalNet string
		relayName   string
	)

	// Clean up partial resources on any failure during Create.
	cleanupOnErr := func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, _, _ = p.runDocker(cleanCtx, nil, "rm", "-f", sandboxID)
		if relayName != "" {
			_, _, _ = p.runDocker(cleanCtx, nil, "rm", "-f", relayName)
		}
		if internalNet != "" {
			_, _, _ = p.runDocker(cleanCtx, nil, "network", "rm", internalNet)
		}
		if proxy != nil {
			proxy.Unregister(sandboxID)
		}
	}

	env := make(map[string]string, len(spec.Env)+10)
	for k, v := range spec.Env {
		env[k] = v
	}

	if p.cfg.EgressProxyEnabled() {
		proxy, err = p.ensureProxy()
		if err != nil {
			return nil, fmt.Errorf("start egress proxy: %w", err)
		}
		proxyToken, err = proxy.Register(sandboxID, spec.Network)
		if err != nil {
			return nil, err
		}

		internalNet = sandboxID + "-net"
		relayName = sandboxID + "-relay"

		if _, stderr, err := p.runDocker(ctx, nil,
			"network", "create",
			"--internal",
			"--label", labelManaged+"=true",
			"--label", labelRole+"="+roleNetwork,
			"--label", labelSandboxID+"="+sandboxID,
			internalNet,
		); err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("create internal network %s: %w (%s)", internalNet, err, strings.TrimSpace(stderr))
		}

		// Start a tiny hardened socat relay attached to the bridge network
		// (reaching host.docker.internal:<proxy_port>) and the sandbox's
		// --internal network. No credentials ever enter this container.
		proxyTarget := fmt.Sprintf("TCP:%s:%d", p.cfg.effectiveProxyHost(), proxy.Port())
		if _, stderr, err := p.runDocker(ctx, nil,
			"run", "-d",
			"--name", relayName,
			"--network", p.cfg.effectiveSetupNetwork(),
			"--add-host", p.cfg.effectiveProxyHost()+":host-gateway",
			"--cap-drop=ALL",
			"--read-only",
			"--security-opt=no-new-privileges:true",
			"--pids-limit=64",
			"--memory=64m",
			"--label", labelManaged+"=true",
			"--label", labelRole+"="+roleRelay,
			"--label", labelSandboxID+"="+sandboxID,
			p.cfg.effectiveProxyImage(),
			"TCP-LISTEN:3128,fork,reuseaddr",
			proxyTarget,
		); err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("start egress relay container %s: %w (%s)", relayName, err, strings.TrimSpace(stderr))
		}

		if _, stderr, err := p.runDocker(ctx, nil,
			"network", "connect", "--alias", "esf-proxy", internalNet, relayName,
		); err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("connect relay to internal network %s: %w (%s)", internalNet, err, strings.TrimSpace(stderr))
		}

		proxyURL := fmt.Sprintf("http://esf:%s@esf-proxy:3128", proxyToken)
		env["HTTP_PROXY"] = proxyURL
		env["HTTPS_PROXY"] = proxyURL
		env["http_proxy"] = proxyURL
		env["https_proxy"] = proxyURL
		env["NO_PROXY"] = "localhost,127.0.0.1"
		env["no_proxy"] = "localhost,127.0.0.1"
		env["NODE_EXTRA_CA_CERTS"] = caCertPath
		env["SSL_CERT_FILE"] = caBundlePath
		env["REQUESTS_CA_BUNDLE"] = caBundlePath
		env["CURL_CA_BUNDLE"] = caBundlePath
		env["GIT_SSL_CAINFO"] = caBundlePath
	}

	args := []string{
		"run", "-d",
		"--name", sandboxID,
		"--init",
		"--security-opt=no-new-privileges:true",
		"--pids-limit=" + strconv.Itoa(p.cfg.effectivePIDsLimit()),
		"-w", "/workspace",
		"--label", labelManaged + "=true",
		"--label", labelRole + "=" + roleSandbox,
		"--label", labelSandboxID + "=" + sandboxID,
		"--label", labelTemplate + "=" + image,
	}
	if internalNet != "" {
		args = append(args, "--network", internalNet, "--label", labelNetwork+"="+internalNet, "--label", labelRelay+"="+relayName)
	} else if !spec.Network.AllowsInternet() {
		args = append(args, "--network", "none")
	} else {
		args = append(args, "--network", p.cfg.effectiveSetupNetwork())
	}

	for _, capName := range p.cfg.effectiveCapDrop() {
		args = append(args, "--cap-drop="+capName)
	}
	if user := strings.TrimSpace(p.cfg.User); user != "" {
		args = append(args, "--user", user)
	}
	if spec.Limits.MemoryMiB > 0 {
		args = append(args, fmt.Sprintf("--memory=%dm", spec.Limits.MemoryMiB))
	}
	if spec.Limits.CPUMilli > 0 {
		cpus := float64(spec.Limits.CPUMilli) / 1000.0
		args = append(args, fmt.Sprintf("--cpus=%.3f", cpus))
	}

	metaKeys := make([]string, 0, len(spec.Metadata))
	for k := range spec.Metadata {
		metaKeys = append(metaKeys, k)
	}
	sort.Strings(metaKeys)
	for _, k := range metaKeys {
		args = append(args, "--label", labelMetaPref+k+"="+spec.Metadata[k])
		if k == "origin" {
			args = append(args, "--label", "origin="+spec.Metadata[k])
		}
	}

	envKeys := make([]string, 0, len(env))
	for k := range env {
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)
	for _, k := range envKeys {
		args = append(args, "-e", k+"="+env[k])
	}

	// Use a portable POSIX sleep loop so minimal images stay alive cleanly.
	args = append(args, "--entrypoint", "/bin/sh", image, "-c", "while :; do sleep 3600; done")

	started := time.Now()
	if _, stderr, err := p.runDocker(ctx, nil, args...); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("create docker sandbox %s from %s: %w (%s)", sandboxID, image, err, strings.TrimSpace(stderr))
	}

	// If using the internal network AND initial policy permits internet (e.g.
	// setup phase before UpdateNetwork lockdown), also attach the setup bridge
	// network so tools that ignore HTTP_PROXY work during repo/package setup.
	if internalNet != "" && spec.Network.AllowsInternet() {
		if _, stderr, err := p.runDocker(ctx, nil, "network", "connect", p.cfg.effectiveSetupNetwork(), sandboxID); err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("connect sandbox %s to setup network: %w (%s)", sandboxID, err, strings.TrimSpace(stderr))
		}
	}

	sb := &dockerSandbox{
		id:          sandboxID,
		template:    image,
		internalNet: internalNet,
		relayName:   relayName,
		provider:    p,
		outputLimit: p.commandOutputLimit(),
	}

	// Ensure /workspace exists and is writable by the configured user, and
	// install the ephemeral CA bundle if the egress proxy is active.
	if err := sb.bootstrapContainer(ctx); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("bootstrap docker sandbox %s: %w", sandboxID, err)
	}

	p.log.InfoContext(ctx, "docker sandbox created",
		slog.String("sandbox.id", sandboxID),
		slog.String("sandbox.template", image),
		slog.Bool("egress_proxy", internalNet != ""),
		slog.Duration("duration", time.Since(started)))

	return sb, nil
}

// Reattach returns a live handle to an existing managed container.
func (p *Provider) Reattach(ctx context.Context, sandboxID string) (sandbox.Sandbox, error) {
	if strings.TrimSpace(sandboxID) == "" {
		return nil, fmt.Errorf("%w: empty sandbox id", ErrInvalidSpec)
	}
	info, err := p.inspectContainer(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	return &dockerSandbox{
		id:          sandboxID,
		template:    info.Config.Labels[labelTemplate],
		internalNet: info.Config.Labels[labelNetwork],
		relayName:   info.Config.Labels[labelRelay],
		provider:    p,
		outputLimit: p.commandOutputLimit(),
	}, nil
}

// Destroy removes the sandbox container, its relay, its internal network, and
// its in-memory proxy credentials. It is idempotent.
func (p *Provider) Destroy(ctx context.Context, sandboxID string) error {
	if strings.TrimSpace(sandboxID) == "" {
		return nil
	}

	var internalNet, relayName string
	if info, err := p.inspectContainer(ctx, sandboxID); err == nil {
		internalNet = info.Config.Labels[labelNetwork]
		relayName = info.Config.Labels[labelRelay]
	} else {
		// Fall back to deterministic naming so orphan relays/networks are still cleaned.
		internalNet = sandboxID + "-net"
		relayName = sandboxID + "-relay"
	}

	var errs []error
	if _, stderr, err := p.runDocker(ctx, nil, "rm", "-f", sandboxID); err != nil && !isDockerNotFound(stderr) {
		errs = append(errs, fmt.Errorf("remove container %s: %w (%s)", sandboxID, err, strings.TrimSpace(stderr)))
	}
	if relayName != "" {
		if _, stderr, err := p.runDocker(ctx, nil, "rm", "-f", relayName); err != nil && !isDockerNotFound(stderr) {
			errs = append(errs, fmt.Errorf("remove relay %s: %w (%s)", relayName, err, strings.TrimSpace(stderr)))
		}
	}
	if internalNet != "" {
		if _, stderr, err := p.runDocker(ctx, nil, "network", "rm", internalNet); err != nil && !isDockerNotFound(stderr) {
			errs = append(errs, fmt.Errorf("remove network %s: %w (%s)", internalNet, err, strings.TrimSpace(stderr)))
		}
	}

	p.proxyMu.Lock()
	proxy := p.proxy
	p.proxyMu.Unlock()
	if proxy != nil {
		proxy.Unregister(sandboxID)
	}

	return errors.Join(errs...)
}

// List returns all managed ESF sandbox containers for leak detection and
// cleanup verification.
func (p *Provider) List(ctx context.Context) ([]sandbox.Info, error) {
	stdout, stderr, err := p.runDocker(ctx, nil,
		"ps", "-a",
		"--filter", "label="+labelManaged+"=true",
		"--filter", "label="+labelRole+"="+roleSandbox,
		"--format", "{{.Names}}",
	)
	if err != nil {
		return nil, fmt.Errorf("list docker sandboxes: %w (%s)", err, strings.TrimSpace(stderr))
	}
	names := nonEmptyLines(stdout)
	if len(names) == 0 {
		return nil, nil
	}

	args := append([]string{"inspect"}, names...)
	raw, stderr, err := p.runDocker(ctx, nil, args...)
	if err != nil {
		return nil, fmt.Errorf("inspect docker sandboxes: %w (%s)", err, strings.TrimSpace(stderr))
	}
	var inspected []dockerInspectEntry
	if err := json.Unmarshal([]byte(raw), &inspected); err != nil {
		return nil, fmt.Errorf("decode docker inspect output: %w", err)
	}

	out := make([]sandbox.Info, 0, len(inspected))
	for _, entry := range inspected {
		id := entry.Config.Labels[labelSandboxID]
		if id == "" {
			id = strings.TrimPrefix(entry.Name, "/")
		}
		meta := make(map[string]string)
		for k, v := range entry.Config.Labels {
			if strings.HasPrefix(k, labelMetaPref) {
				meta[strings.TrimPrefix(k, labelMetaPref)] = v
			}
		}
		if origin, ok := entry.Config.Labels["origin"]; ok && meta["origin"] == "" {
			meta["origin"] = origin
		}
		startedAt, _ := time.Parse(time.RFC3339Nano, entry.State.StartedAt)
		out = append(out, sandbox.Info{
			ID:         id,
			Template:   entry.Config.Labels[labelTemplate],
			State:      normalizeState(entry.State.Status),
			StartedAt:  startedAt,
			Metadata:   meta,
			ProviderID: ProviderName,
		})
	}
	return out, nil
}

// Suspend pauses a running sandbox container via `docker pause`.
func (p *Provider) Suspend(ctx context.Context, sandboxID string) error {
	if strings.TrimSpace(sandboxID) == "" {
		return fmt.Errorf("%w: empty sandbox id", ErrInvalidSpec)
	}
	state, err := p.SandboxState(ctx, sandboxID)
	if err != nil {
		return err
	}
	if state == sandbox.StatePaused {
		return nil
	}
	if _, stderr, err := p.runDocker(ctx, nil, "pause", sandboxID); err != nil {
		return fmt.Errorf("suspend docker sandbox %s: %w (%s)", sandboxID, err, strings.TrimSpace(stderr))
	}
	return nil
}

// Resume unpauses a suspended sandbox container via `docker unpause`.
func (p *Provider) Resume(ctx context.Context, sandboxID string) error {
	if strings.TrimSpace(sandboxID) == "" {
		return fmt.Errorf("%w: empty sandbox id", ErrInvalidSpec)
	}
	state, err := p.SandboxState(ctx, sandboxID)
	if err != nil {
		return err
	}
	if state == sandbox.StateRunning {
		return nil
	}
	if _, stderr, err := p.runDocker(ctx, nil, "unpause", sandboxID); err != nil {
		return fmt.Errorf("resume docker sandbox %s: %w (%s)", sandboxID, err, strings.TrimSpace(stderr))
	}
	return nil
}

// SandboxState reports the container's current lifecycle state without mutating it.
func (p *Provider) SandboxState(ctx context.Context, sandboxID string) (string, error) {
	info, err := p.inspectContainer(ctx, sandboxID)
	if err != nil {
		return "", err
	}
	return normalizeState(info.State.Status), nil
}

func (p *Provider) commandOutputLimit() int64 {
	if p.cfg.CommandOutputBytes > 0 {
		return p.cfg.CommandOutputBytes
	}
	return DefaultCommandOutputBytes
}

func (p *Provider) inspectContainer(ctx context.Context, id string) (dockerInspectEntry, error) {
	raw, stderr, err := p.runDocker(ctx, nil, "inspect", id)
	if err != nil {
		if isDockerNotFound(stderr) {
			return dockerInspectEntry{}, fmt.Errorf("%w: %s", ErrNotFound, id)
		}
		return dockerInspectEntry{}, fmt.Errorf("inspect docker sandbox %s: %w (%s)", id, err, strings.TrimSpace(stderr))
	}
	var entries []dockerInspectEntry
	if err := json.Unmarshal([]byte(raw), &entries); err != nil || len(entries) == 0 {
		return dockerInspectEntry{}, fmt.Errorf("decode docker inspect for %s: %v", id, err)
	}
	return entries[0], nil
}

func (p *Provider) runDocker(ctx context.Context, stdin []byte, args ...string) (string, string, error) {
	cmd := exec.CommandContext(ctx, p.cfg.effectiveBinary(), args...)
	if p.cfg.Host != "" {
		cmd.Env = append(os.Environ(), "DOCKER_HOST="+p.cfg.Host)
	}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

// dockerSandbox adapts a single Docker container to sandbox.Sandbox and
// sandbox.NetworkUpdater.
type dockerSandbox struct {
	id          string
	template    string
	internalNet string
	relayName   string
	provider    *Provider
	outputLimit int64
}

func (s *dockerSandbox) ID() string       { return s.id }
func (s *dockerSandbox) Template() string { return s.template }

func (s *dockerSandbox) bootstrapContainer(ctx context.Context) error {
	// Only create/chown /workspace when it is not already writable by the
	// container's configured user (under --cap-drop=ALL, CAP_CHOWN is absent
	// even for uid 0, so a pre-owned /workspace must not fail on chown).
	if _, _, err := s.provider.runDocker(ctx, nil, "exec", s.id, "/bin/sh", "-c", "test -d /workspace && test -w /workspace"); err != nil {
		setupCmd := "mkdir -p /workspace"
		if user := strings.TrimSpace(s.provider.cfg.User); user != "" && user != "0" && user != "0:0" && user != "root" {
			setupCmd += " && chown " + quoteShell(user) + " /workspace"
		}
		if _, stderr, mkErr := s.provider.runDocker(ctx, nil, "exec", "-u", "0", s.id, "/bin/sh", "-c", setupCmd); mkErr != nil {
			return fmt.Errorf("prepare /workspace: %w (%s)", mkErr, strings.TrimSpace(stderr))
		}
	}
	if s.internalNet != "" {
		return s.refreshCABundle(ctx)
	}
	return nil
}

func (s *dockerSandbox) refreshCABundle(ctx context.Context) error {
	s.provider.proxyMu.Lock()
	proxy := s.provider.proxy
	s.provider.proxyMu.Unlock()
	if proxy == nil {
		return nil
	}
	caPEM := proxy.CACertPEM()
	script := `set -e
mkdir -p /etc/esf
cat > /etc/esf/egress-ca.crt
chmod 0644 /etc/esf/egress-ca.crt
if [ -r /etc/ssl/certs/ca-certificates.crt ]; then
  cat /etc/ssl/certs/ca-certificates.crt /etc/esf/egress-ca.crt > /etc/esf/ca-bundle.crt
elif [ -r /etc/pki/tls/certs/ca-bundle.crt ]; then
  cat /etc/pki/tls/certs/ca-bundle.crt /etc/esf/egress-ca.crt > /etc/esf/ca-bundle.crt
elif [ -r /etc/ssl/cert.pem ]; then
  cat /etc/ssl/cert.pem /etc/esf/egress-ca.crt > /etc/esf/ca-bundle.crt
else
  cp /etc/esf/egress-ca.crt /etc/esf/ca-bundle.crt
fi
chmod 0644 /etc/esf/ca-bundle.crt
`
	if _, stderr, err := s.provider.runDocker(ctx, caPEM, "exec", "-i", "-u", "0", s.id, "/bin/sh", "-c", script); err != nil {
		return fmt.Errorf("install egress CA bundle: %w (%s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

// UpdateNetwork atomically updates the container's egress policy in the worker
// L7 proxy and disconnects/connects the setup bridge network to enforce
// kernel-level isolation when AllowInternet is false.
func (s *dockerSandbox) UpdateNetwork(ctx context.Context, network sandbox.Network) error {
	if !s.provider.cfg.EgressProxyEnabled() || s.internalNet == "" {
		if !network.AllowsInternet() {
			_, stderr, err := s.provider.runDocker(ctx, nil, "network", "disconnect", s.provider.cfg.effectiveSetupNetwork(), s.id)
			if err != nil && !isNotConnected(stderr) {
				return fmt.Errorf("disconnect setup network for %s: %w (%s)", s.id, err, strings.TrimSpace(stderr))
			}
		}
		if len(network.Rules) > 0 {
			return fmt.Errorf("docker egress_proxy must be enabled to apply L7 network rules")
		}
		return nil
	}

	s.provider.proxyMu.Lock()
	proxy := s.provider.proxy
	s.provider.proxyMu.Unlock()
	if proxy == nil {
		return fmt.Errorf("docker egress proxy is not running for sandbox %s", s.id)
	}
	if err := proxy.UpdatePolicy(s.id, network); err != nil {
		return err
	}
	// Refresh the CA bundle in case PrepareSandbox installed ca-certificates.
	if err := s.refreshCABundle(ctx); err != nil {
		return err
	}

	setupNet := s.provider.cfg.effectiveSetupNetwork()
	if !network.AllowsInternet() {
		_, stderr, err := s.provider.runDocker(ctx, nil, "network", "disconnect", setupNet, s.id)
		if err != nil && !isNotConnected(stderr) {
			return fmt.Errorf("disconnect sandbox %s from %s: %w (%s)", s.id, setupNet, err, strings.TrimSpace(stderr))
		}
	} else {
		_, stderr, err := s.provider.runDocker(ctx, nil, "network", "connect", setupNet, s.id)
		if err != nil && !isAlreadyConnected(stderr) {
			return fmt.Errorf("connect sandbox %s to %s: %w (%s)", s.id, setupNet, err, strings.TrimSpace(stderr))
		}
	}
	return nil
}

// Execute runs one command inside the container with structured-argv quoting
// and bounded stdout/stderr capture.
func (s *dockerSandbox) Execute(ctx context.Context, cmd sandbox.Command) (sandbox.Execution, error) {
	line, err := sandbox.CommandLine(cmd)
	if err != nil {
		return sandbox.Execution{}, err
	}

	execCtx := ctx
	var cancel context.CancelFunc
	if cmd.Timeout > 0 {
		execCtx, cancel = context.WithTimeout(ctx, cmd.Timeout)
		defer cancel()
	}

	args := []string{"exec"}
	if len(cmd.Stdin) > 0 {
		args = append(args, "-i")
	}
	if cmd.Dir != "" {
		args = append(args, "-w", cmd.Dir)
	}
	if len(cmd.Env) > 0 {
		keys := make([]string, 0, len(cmd.Env))
		for k := range cmd.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			args = append(args, "-e", k+"="+cmd.Env[k])
		}
	}
	// Prefer bash when installed (for parity with CubeSandbox's /bin/bash -lc),
	// falling back to /bin/sh on minimal images.
	args = append(args, s.id, "/bin/sh", "-c", `if [ -x /bin/bash ]; then exec /bin/bash -c "$1"; else exec /bin/sh -c "$1"; fi`, "_", line)

	limit := s.outputLimit
	if limit < 2048 {
		limit = DefaultCommandOutputBytes
	}
	perStream := limit / 2

	runCtx, runCancel := context.WithCancel(execCtx)
	defer runCancel()

	ec := exec.CommandContext(runCtx, s.provider.cfg.effectiveBinary(), args...)
	if s.provider.cfg.Host != "" {
		ec.Env = append(os.Environ(), "DOCKER_HOST="+s.provider.cfg.Host)
	}
	if len(cmd.Stdin) > 0 {
		ec.Stdin = bytes.NewReader(cmd.Stdin)
	}

	stdoutBuf := newLimitedBuffer(perStream, runCancel)
	stderrBuf := newLimitedBuffer(perStream, runCancel)
	ec.Stdout = stdoutBuf
	ec.Stderr = stderrBuf

	started := time.Now().UTC()
	runErr := ec.Run()
	finished := time.Now().UTC()

	if stdoutBuf.Overflowed() || stderrBuf.Overflowed() {
		stderrText := stderrBuf.String() + fmt.Sprintf("\nESF_OUTPUT_LIMIT_EXCEEDED: command output exceeded %d bytes\n", limit)
		return sandbox.Execution{
			ExitCode:    122,
			Stdout:      stdoutBuf.String(),
			Stderr:      stderrText,
			StartedAt:   started,
			CompletedAt: finished,
			Duration:    finished.Sub(started),
		}, nil
	}

	if runErr != nil {
		if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			return sandbox.Execution{
				ExitCode:    -1,
				Stdout:      stdoutBuf.String(),
				Stderr:      appendIfMissing(stderrBuf.String(), "command timed out"),
				StartedAt:   started,
				CompletedAt: finished,
				Duration:    finished.Sub(started),
				TimedOut:    true,
			}, nil
		}
		if errors.Is(execCtx.Err(), context.Canceled) {
			return sandbox.Execution{
				ExitCode:    -1,
				Stdout:      stdoutBuf.String(),
				Stderr:      appendIfMissing(stderrBuf.String(), "command cancelled"),
				StartedAt:   started,
				CompletedAt: finished,
				Duration:    finished.Sub(started),
			}, nil
		}
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			// Distinguish docker daemon/missing-container failures (125/126 on
			// docker CLI itself) from normal non-zero command exits.
			if isDockerNotFound(stderrBuf.String()) {
				return sandbox.Execution{}, fmt.Errorf("execute in docker sandbox %s: %w (%s)", s.id, ErrNotFound, strings.TrimSpace(stderrBuf.String()))
			}
			return sandbox.Execution{
				ExitCode:    exitErr.ExitCode(),
				Stdout:      stdoutBuf.String(),
				Stderr:      stderrBuf.String(),
				StartedAt:   started,
				CompletedAt: finished,
				Duration:    finished.Sub(started),
			}, nil
		}
		return sandbox.Execution{}, fmt.Errorf("execute in docker sandbox %s: %w", s.id, runErr)
	}

	return sandbox.Execution{
		ExitCode:    0,
		Stdout:      stdoutBuf.String(),
		Stderr:      stderrBuf.String(),
		StartedAt:   started,
		CompletedAt: finished,
		Duration:    finished.Sub(started),
	}, nil
}

// WriteFile writes raw bytes into path inside the container, creating parents.
func (s *dockerSandbox) WriteFile(ctx context.Context, path string, data []byte) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("write file: empty path")
	}
	_, stderr, err := s.provider.runDocker(ctx, data,
		"exec", "-i", s.id,
		"/bin/sh", "-c", `mkdir -p "$(dirname "$1")" && cat > "$1"`, "_", path,
	)
	if err != nil {
		return fmt.Errorf("write %s in docker sandbox %s: %w (%s)", path, s.id, err, strings.TrimSpace(stderr))
	}
	return nil
}

// ReadFile reads raw bytes from path inside the container.
func (s *dockerSandbox) ReadFile(ctx context.Context, path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("read file: empty path")
	}
	stdout, stderr, err := s.provider.runDocker(ctx, nil, "exec", s.id, "cat", "--", path)
	if err != nil {
		return nil, fmt.Errorf("read %s in docker sandbox %s: %w (%s)", path, s.id, err, strings.TrimSpace(stderr))
	}
	return []byte(stdout), nil
}

// Destroy terminates this sandbox and its associated egress resources.
func (s *dockerSandbox) Destroy(ctx context.Context) error {
	return s.provider.Destroy(ctx, s.id)
}

type limitedBuffer struct {
	mu         sync.Mutex
	buf        bytes.Buffer
	limit      int64
	overflowed bool
	onOverflow func()
}

func newLimitedBuffer(limit int64, onOverflow func()) *limitedBuffer {
	return &limitedBuffer{limit: limit, onOverflow: onOverflow}
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	remaining := b.limit - int64(b.buf.Len())
	if remaining > 0 {
		if int64(len(p)) <= remaining {
			_, _ = b.buf.Write(p)
			return len(p), nil
		}
		_, _ = b.buf.Write(p[:remaining])
	}
	if !b.overflowed {
		b.overflowed = true
		if b.onOverflow != nil {
			b.onOverflow()
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) Overflowed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.overflowed
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type dockerInspectEntry struct {
	Name  string `json:"Name"`
	State struct {
		Status    string `json:"Status"`
		StartedAt string `json:"StartedAt"`
	} `json:"State"`
	Config struct {
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
}

func newSandboxID() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate sandbox id: %w", err)
	}
	return "esf-sb-" + hex.EncodeToString(buf), nil
}

func normalizeState(dockerStatus string) string {
	switch strings.ToLower(strings.TrimSpace(dockerStatus)) {
	case "paused":
		return sandbox.StatePaused
	case "running":
		return sandbox.StateRunning
	default:
		return strings.ToLower(strings.TrimSpace(dockerStatus))
	}
}

func nonEmptyLines(s string) []string {
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			lines = append(lines, trimmed)
		}
	}
	return lines
}

func isDockerNotFound(stderr string) bool {
	lower := strings.ToLower(stderr)
	return strings.Contains(lower, "no such container") ||
		strings.Contains(lower, "no such object") ||
		strings.Contains(lower, "not found") ||
		strings.Contains(lower, "is not running")
}

func isNotConnected(stderr string) bool {
	return strings.Contains(strings.ToLower(stderr), "is not connected to network")
}

func isAlreadyConnected(stderr string) bool {
	return strings.Contains(strings.ToLower(stderr), "already exists in network")
}

func appendIfMissing(existing, fallback string) string {
	if strings.TrimSpace(existing) != "" {
		return existing
	}
	return fallback
}

func quoteShell(arg string) string {
	return "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
}

// Compile-time interface assertions.
var (
	_ sandbox.Provider       = (*Provider)(nil)
	_ sandbox.Suspender      = (*Provider)(nil)
	_ sandbox.Stater         = (*Provider)(nil)
	_ sandbox.Sandbox        = (*dockerSandbox)(nil)
	_ sandbox.NetworkUpdater = (*dockerSandbox)(nil)
)
