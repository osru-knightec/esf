package docker

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/mitkox/esf/internal/sandbox"
)

func TestEgressProxyL7SecretInjectionAndPolicyEnforcement(t *testing.T) {
	// Start an upstream HTTPS server mimicking a model API (e.g. Anthropic/OpenAI).
	var gotAuth, gotAPIKey, gotPath, gotMethod string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotAPIKey = r.Header.Get("x-api-key")
		gotPath = r.URL.Path
		gotMethod = r.Method
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	upURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse upstream URL: %v", err)
	}
	upPort, _ := strconv.Atoi(upURL.Port())

	proxy, err := newEgressProxy("127.0.0.1", nil)
	if err != nil {
		t.Fatalf("newEgressProxy: %v", err)
	}
	defer proxy.Close()

	// Allow dialing the local httptest upstream in this unit test only.
	proxy.allowLoopbackUpstream = true
	proxy.upstreamTLSConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, //nolint:gosec // httptest self-signed cert
	}

	denyInternet := false
	secret := "sk-live-super-secret-value-12345"
	token, err := proxy.Register("sb-test-1", sandbox.Network{
		AllowInternet: &denyInternet,
		Rules: []sandbox.NetworkRule{
			{
				Name: "model-messages",
				Match: sandbox.NetworkMatch{
					Scheme: "https",
					Host:   upURL.Hostname(),
					SNI:    upURL.Hostname(),
					Port:   upPort,
					Method: []string{"POST"},
					Path:   "/v1/messages",
				},
				Action: sandbox.NetworkAction{
					Allow: true,
					Inject: []sandbox.HeaderInjection{
						{Header: "x-api-key", Secret: secret, Format: "${SECRET}"},
						{Header: "Authorization", Secret: secret, Format: "Bearer ${SECRET}"},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	// Build a client that trusts ONLY the proxy's ephemeral CA and routes via proxy.
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(proxy.CACertPEM()) {
		t.Fatalf("failed to parse proxy CA PEM")
	}
	proxyURL, _ := url.Parse(fmt.Sprintf("http://esf:%s@127.0.0.1:%d", token, proxy.Port()))
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    pool,
			},
		},
	}

	// 1. Allowed POST /v1/messages must inject the real secret, replacing placeholder.
	req, _ := http.NewRequest(http.MethodPost, upstream.URL+"/v1/messages", strings.NewReader(`{"hello":"world"}`))
	req.Header.Set("x-api-key", "placeholder-not-real")
	req.Header.Set("Authorization", "Bearer placeholder-not-real")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("allowed POST failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", resp.StatusCode, string(body))
	}
	if gotMethod != http.MethodPost || gotPath != "/v1/messages" {
		t.Fatalf("upstream saw %s %s", gotMethod, gotPath)
	}
	if gotAPIKey != secret {
		t.Fatalf("upstream x-api-key = %q, want %q", gotAPIKey, secret)
	}
	if gotAuth != "Bearer "+secret {
		t.Fatalf("upstream Authorization = %q, want Bearer secret", gotAuth)
	}

	// 2. Disallowed path (/v1/admin) on same host must be denied with 403 and NEVER reach upstream.
	gotAPIKey = ""
	adminReq, _ := http.NewRequest(http.MethodPost, upstream.URL+"/v1/admin", nil)
	adminResp, err := client.Do(adminReq)
	if err != nil {
		t.Fatalf("admin request transport error: %v", err)
	}
	adminResp.Body.Close()
	if adminResp.StatusCode != http.StatusForbidden {
		t.Fatalf("disallowed path status = %d, want 403", adminResp.StatusCode)
	}
	if gotAPIKey != "" {
		t.Fatalf("secret leaked to disallowed path")
	}

	// 3. Disallowed method (GET /v1/messages) must be denied.
	getReq, _ := http.NewRequest(http.MethodGet, upstream.URL+"/v1/messages", nil)
	getResp, err := client.Do(getReq)
	if err != nil {
		t.Fatalf("GET request transport error: %v", err)
	}
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusForbidden {
		t.Fatalf("disallowed method status = %d, want 403", getResp.StatusCode)
	}

	// 4. Unlisted public host (example.com) must be denied when AllowInternet = false.
	if _, err := client.Get("https://example.com/"); err == nil {
		t.Fatalf("expected https://example.com/ to be blocked")
	}

	// 5. Cloud metadata endpoint must be closed with connection error (not HTTP 403),
	// so curl-based egress probes report unreachable rather than an HTTP status.
	if _, err := client.Get("http://169.254.169.254/latest/meta-data/"); err == nil {
		t.Fatalf("expected metadata endpoint to be blocked with transport error")
	}

	// 6. Unauthenticated proxy requests must be rejected.
	badProxyURL, _ := url.Parse(fmt.Sprintf("http://esf:wrong-token@127.0.0.1:%d", proxy.Port()))
	badClient := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(badProxyURL),
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
		},
	}
	if _, err := badClient.Post(upstream.URL+"/v1/messages", "application/json", nil); err == nil {
		t.Fatalf("expected unauthenticated proxy call to fail")
	}
}

func TestPolicyMatchingHelpers(t *testing.T) {
	denyInternet := false
	net := sandbox.Network{
		AllowInternet: &denyInternet,
		AllowOut:      []string{"*.github.com", "1.1.1.1"},
		DenyOut:       []string{"evil.github.com"},
	}
	if !policyAllowsHost(net, "api.github.com") {
		t.Fatalf("expected api.github.com allowed")
	}
	if !policyAllowsHost(net, "1.1.1.1") {
		t.Fatalf("expected 1.1.1.1 allowed")
	}
	if policyAllowsHost(net, "evil.github.com") {
		t.Fatalf("expected DenyOut to override AllowOut")
	}
	if policyAllowsHost(net, "example.com") {
		t.Fatalf("expected unlisted host denied when AllowInternet=false")
	}
	if !matchPathPattern("/v1/*", "/v1/chat/completions") {
		t.Fatalf("expected wildcard path match")
	}
	if matchPathPattern("/v1/messages", "/v1/messages/extra") {
		t.Fatalf("expected exact path match to reject suffix")
	}
}
