package docker

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/sandbox"
)

// TestDockerProviderLive exercises the full Provider/Sandbox/NetworkUpdater
// lifecycle against the local Docker daemon when ESF_DOCKER_LIVE_TEST=1.
func TestDockerProviderLive(t *testing.T) {
	if os.Getenv("ESF_DOCKER_LIVE_TEST") != "1" {
		t.Skip("set ESF_DOCKER_LIVE_TEST=1 to run live Docker sandbox integration tests")
	}

	image := os.Getenv("ESF_DOCKER_TEST_IMAGE")
	if image == "" {
		image = "alpine:3.21"
	}

	p, err := New(Config{
		Image: image,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer p.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	if err := p.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	sb, err := p.Create(ctx, sandbox.Spec{
		Metadata: map[string]string{
			"origin":          "factory",
			"run_id":          "run-docker-live-test",
			"workflow_run_id": "wf-docker-live-test",
		},
		Limits: sandbox.Limits{CPUMilli: 1000, MemoryMiB: 256},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	defer func() {
		if destroyErr := p.Destroy(context.Background(), sb.ID()); destroyErr != nil {
			t.Errorf("Destroy cleanup: %v", destroyErr)
		}
	}()

	// 1. Verify List & ownership metadata round-trip.
	infos, err := p.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	found := false
	for _, info := range infos {
		if info.ID == sb.ID() {
			found = true
			if info.Metadata["origin"] != "factory" || info.Metadata["run_id"] != "run-docker-live-test" {
				t.Fatalf("unexpected metadata: %+v", info.Metadata)
			}
			if info.ProviderID != ProviderName {
				t.Fatalf("ProviderID = %q, want %q", info.ProviderID, ProviderName)
			}
		}
	}
	if !found {
		t.Fatalf("created sandbox %s not found in List()", sb.ID())
	}

	// 2. Verify WriteFile + ReadFile + Reattach + Execute.
	reattached, err := p.Reattach(ctx, sb.ID())
	if err != nil {
		t.Fatalf("Reattach: %v", err)
	}
	payload := []byte("hello from esf docker sandbox\nline 2\n")
	if err := reattached.WriteFile(ctx, "/workspace/nested/test.txt", payload); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	got, err := reattached.ReadFile(ctx, "/workspace/nested/test.txt")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("ReadFile = %q, want %q", string(got), string(payload))
	}

	execRes, err := reattached.Execute(ctx, sandbox.Command{
		Argv: []string{"cat", "/workspace/nested/test.txt"},
		Dir:  "/workspace",
	})
	if err != nil || !execRes.Succeeded() || execRes.Stdout != string(payload) {
		t.Fatalf("Execute cat = %+v, err=%v", execRes, err)
	}

	// 3. Verify Suspend / SandboxState / Resume.
	if err := p.Suspend(ctx, sb.ID()); err != nil {
		t.Fatalf("Suspend: %v", err)
	}
	state, err := p.SandboxState(ctx, sb.ID())
	if err != nil || state != sandbox.StatePaused {
		t.Fatalf("state after Suspend = %q (err=%v), want paused", state, err)
	}
	if err := p.Resume(ctx, sb.ID()); err != nil {
		t.Fatalf("Resume: %v", err)
	}
	state, err = p.SandboxState(ctx, sb.ID())
	if err != nil || state != sandbox.StateRunning {
		t.Fatalf("state after Resume = %q (err=%v), want running", state, err)
	}

	// 4. Verify runtime network lockdown via UpdateNetwork: public internet
	// and cloud metadata must both be unreachable after deny-by-default lockdown.
	updater, ok := reattached.(sandbox.NetworkUpdater)
	if !ok {
		t.Fatalf("reattached sandbox does not implement NetworkUpdater")
	}
	denyInternet := false
	if err := updater.UpdateNetwork(ctx, sandbox.Network{
		AllowInternet: &denyInternet,
	}); err != nil {
		t.Fatalf("UpdateNetwork lockdown: %v", err)
	}

	probe, err := reattached.Execute(ctx, sandbox.Command{
		Script: `
if wget -q -T 4 -O /dev/null https://example.com/ 2>/dev/null; then
  echo "CANARY_REACHABLE"
else
  echo "CANARY_BLOCKED"
fi
if wget -q -T 4 -O /dev/null http://169.254.169.254/latest/meta-data/ 2>/dev/null; then
  echo "METADATA_REACHABLE"
else
  echo "METADATA_BLOCKED"
fi
if env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy wget -q -T 4 -O /dev/null https://example.com/ 2>/dev/null; then
  echo "DIRECT_REACHABLE"
else
  echo "DIRECT_BLOCKED"
fi
`,
		Timeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("lockdown probe Execute: %v", err)
	}
	if !strings.Contains(probe.Stdout, "CANARY_BLOCKED") ||
		!strings.Contains(probe.Stdout, "METADATA_BLOCKED") ||
		!strings.Contains(probe.Stdout, "DIRECT_BLOCKED") {
		t.Fatalf("expected all egress blocked after lockdown, got stdout=%q stderr=%q", probe.Stdout, probe.Stderr)
	}

	// 5. Verify idempotent Destroy cleans up container and removes from List().
	if err := p.Destroy(ctx, sb.ID()); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if err := p.Destroy(ctx, sb.ID()); err != nil {
		t.Fatalf("second Destroy should be idempotent: %v", err)
	}
	after, err := p.List(ctx)
	if err != nil {
		t.Fatalf("List after Destroy: %v", err)
	}
	for _, info := range after {
		if info.ID == sb.ID() {
			t.Fatalf("sandbox %s still present after Destroy", sb.ID())
		}
	}
}
