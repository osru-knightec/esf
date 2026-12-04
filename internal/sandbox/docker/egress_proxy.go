package docker

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/mitkox/esf/internal/sandbox"
)

type sandboxPolicy struct {
	sandboxID string
	token     string
	network   sandbox.Network
}

// egressProxy is a lightweight, worker-local L7 HTTP/HTTPS proxy that enforces
// per-sandbox sandbox.Network policies and injects operator credentials at the
// network boundary so real API keys never enter a container.
//
// Design properties:
//   - Authenticated per sandbox via Proxy-Authorization (random 256-bit token).
//   - Always blocks cloud metadata (169.254.0.0/16), loopback, and link-local
//     addresses, including after DNS resolution.
//   - Uses pure TCP CONNECT tunneling for allowed hosts without L7 rules (no
//     unnecessary TLS interception for git/apt/uv).
//   - Uses ephemeral-CA TLS interception ONLY for hosts matched by L7
//     sandbox.NetworkRule entries, validating SNI, Host, Port, Scheme, Method,
//     and Path before injecting headers and forwarding to the real upstream.
//   - For denied plain HTTP requests, closes the TCP connection without writing
//     an HTTP status so egress probes never mistake a proxy error page for a
//     reachable target.
type egressProxy struct {
	listener net.Listener
	server   *http.Server
	caCert   *x509.Certificate
	caKey    *ecdsa.PrivateKey
	caPEM    []byte
	log      *slog.Logger

	mu       sync.RWMutex
	byID     map[string]*sandboxPolicy
	byToken  map[string]*sandboxPolicy
	leafCert map[string]*tls.Certificate

	// upstreamTLSConfig and allowLoopbackUpstream are test seams.
	upstreamTLSConfig     *tls.Config
	allowLoopbackUpstream bool
}

func newEgressProxy(bindHost string, log *slog.Logger) (*egressProxy, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	caCert, caKey, caPEM, err := generateEphemeralCA()
	if err != nil {
		return nil, fmt.Errorf("generate egress proxy CA: %w", err)
	}
	addr := net.JoinHostPort(bindHost, "0")
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen egress proxy on %s: %w", addr, err)
	}
	p := &egressProxy{
		listener: ln,
		caCert:   caCert,
		caKey:    caKey,
		caPEM:    caPEM,
		log:      log,
		byID:     make(map[string]*sandboxPolicy),
		byToken:  make(map[string]*sandboxPolicy),
		leafCert: make(map[string]*tls.Certificate),
	}
	p.server = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 30 * time.Second,
	}
	go func() {
		if err := p.server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.log.Warn("docker egress proxy stopped unexpectedly", slog.Any("error", err))
		}
	}()
	return p, nil
}

func (p *egressProxy) Port() int {
	return p.listener.Addr().(*net.TCPAddr).Port
}

func (p *egressProxy) CACertPEM() []byte {
	return append([]byte(nil), p.caPEM...)
}

func (p *egressProxy) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return p.server.Shutdown(ctx)
}

// Register creates an authenticated policy slot for a sandbox and returns its
// per-sandbox proxy token.
func (p *egressProxy) Register(sandboxID string, initial sandbox.Network) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate proxy token: %w", err)
	}
	token := hex.EncodeToString(raw)

	p.mu.Lock()
	defer p.mu.Unlock()
	if old, ok := p.byID[sandboxID]; ok {
		delete(p.byToken, old.token)
	}
	entry := &sandboxPolicy{
		sandboxID: sandboxID,
		token:     token,
		network:   cloneNetwork(initial),
	}
	p.byID[sandboxID] = entry
	p.byToken[token] = entry
	return token, nil
}

// UpdatePolicy atomically replaces the network policy for a registered sandbox.
func (p *egressProxy) UpdatePolicy(sandboxID string, network sandbox.Network) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	entry, ok := p.byID[sandboxID]
	if !ok {
		return fmt.Errorf("sandbox %s is not registered in the egress proxy", sandboxID)
	}
	entry.network = cloneNetwork(network)
	return nil
}

// Unregister removes a sandbox's policy and credentials from memory.
func (p *egressProxy) Unregister(sandboxID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if entry, ok := p.byID[sandboxID]; ok {
		delete(p.byToken, entry.token)
		delete(p.byID, sandboxID)
	}
}

func (p *egressProxy) authenticate(r *http.Request) (*sandboxPolicy, bool) {
	hdr := r.Header.Get("Proxy-Authorization")
	if !strings.HasPrefix(hdr, "Basic ") {
		return nil, false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(hdr, "Basic ")))
	if err != nil {
		return nil, false
	}
	_, token, ok := strings.Cut(string(decoded), ":")
	if !ok || token == "" {
		return nil, false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	for candidateToken, entry := range p.byToken {
		if subtle.ConstantTimeCompare([]byte(candidateToken), []byte(token)) == 1 {
			copied := &sandboxPolicy{
				sandboxID: entry.sandboxID,
				token:     entry.token,
				network:   cloneNetwork(entry.network),
			}
			return copied, true
		}
	}
	return nil, false
}

func (p *egressProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	policy, ok := p.authenticate(r)
	if !ok {
		if r.Method == http.MethodConnect {
			http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
			return
		}
		hijackAndClose(w)
		return
	}
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r, policy)
		return
	}
	p.handleHTTP(w, r, policy)
}

func (p *egressProxy) handleConnect(w http.ResponseWriter, r *http.Request, policy *sandboxPolicy) {
	host, port, err := splitHostPortDefault(r.Host, 443)
	if err != nil {
		http.Error(w, "invalid target host", http.StatusBadRequest)
		return
	}

	if p.isAlwaysBlockedHost(host) {
		http.Error(w, "egress denied", http.StatusForbidden)
		return
	}

	// Check whether any L7 rule applies to this target host+port.
	matchingRules := rulesForHostPort(policy.network.Rules, host, port)
	if len(matchingRules) > 0 {
		p.handleMITMConnect(w, r, policy, host, port, matchingRules)
		return
	}

	// Otherwise evaluate L4 allow/deny policy (pure TCP tunnel, no MITM).
	if !policyAllowsHost(policy.network, host) {
		http.Error(w, "egress denied", http.StatusForbidden)
		return
	}

	upstream, err := p.dialUpstream(r.Context(), host, port)
	if err != nil {
		http.Error(w, "egress connection failed", http.StatusBadGateway)
		return
	}

	clientConn, err := hijackWithOK(w)
	if err != nil {
		upstream.Close()
		return
	}
	defer clientConn.Close()
	defer upstream.Close()

	tunnelBidirectional(clientConn, upstream)
}

func (p *egressProxy) handleMITMConnect(
	w http.ResponseWriter,
	r *http.Request,
	policy *sandboxPolicy,
	host string,
	port int,
	rules []sandbox.NetworkRule,
) {
	leaf, err := p.certForHost(host)
	if err != nil {
		http.Error(w, "tls certificate error", http.StatusInternalServerError)
		return
	}
	clientConn, err := hijackWithOK(w)
	if err != nil {
		return
	}
	defer clientConn.Close()

	var negotiatedSNI string
	tlsConn := tls.Server(clientConn, &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			negotiatedSNI = strings.ToLower(strings.TrimSpace(hello.ServerName))
			if negotiatedSNI != "" && !strings.EqualFold(negotiatedSNI, host) {
				return nil, fmt.Errorf("SNI %q does not match CONNECT host %q", negotiatedSNI, host)
			}
			return leaf, nil
		},
	})
	if err := tlsConn.HandshakeContext(r.Context()); err != nil {
		return
	}
	defer tlsConn.Close()

	sni := negotiatedSNI
	if sni == "" {
		sni = strings.ToLower(host)
	}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			h, pt, parseErr := splitHostPortDefault(addr, 443)
			if parseErr != nil {
				return nil, parseErr
			}
			return p.dialUpstream(ctx, h, pt)
		},
		TLSClientConfig: p.upstreamTLS(host),
		ForceAttemptHTTP2: false,
	}
	defer transport.CloseIdleConnections()

	br := bufio.NewReader(tlsConn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		reqHost, reqPort, hostErr := splitHostPortDefault(req.Host, port)
		if hostErr != nil || !strings.EqualFold(reqHost, host) || reqPort != port {
			writeSimpleHTTPResponse(tlsConn, http.StatusForbidden, "host mismatch")
			req.Body.Close()
			return
		}

		matched, ok := matchL7Rule(rules, "https", sni, reqHost, reqPort, req.Method, req.URL.Path)
		if !ok || !matched.Action.Allow {
			writeSimpleHTTPResponse(tlsConn, http.StatusForbidden, "egress policy denied request")
			req.Body.Close()
			if req.Close {
				return
			}
			continue
		}

		outReq := req.Clone(r.Context())
		outReq.RequestURI = ""
		outReq.URL.Scheme = "https"
		outReq.URL.Host = net.JoinHostPort(host, fmt.Sprintf("%d", port))
		outReq.Host = req.Host
		stripHopByHopHeaders(outReq.Header)

		// Apply operator-configured header injections (overwrite any placeholder).
		for _, inj := range matched.Action.Inject {
			value := inj.Secret
			if inj.Format != "" {
				value = strings.ReplaceAll(inj.Format, "${SECRET}", inj.Secret)
			}
			outReq.Header.Set(inj.Header, value)
		}

		resp, err := transport.RoundTrip(outReq)
		req.Body.Close()
		if err != nil {
			writeSimpleHTTPResponse(tlsConn, http.StatusBadGateway, "upstream request failed")
			return
		}
		writeErr := resp.Write(tlsConn)
		resp.Body.Close()
		if writeErr != nil || req.Close || resp.Close {
			return
		}
	}
}

func (p *egressProxy) handleHTTP(w http.ResponseWriter, r *http.Request, policy *sandboxPolicy) {
	host, port, err := splitHostPortDefault(r.URL.Host, 80)
	if err != nil || p.isAlwaysBlockedHost(host) {
		hijackAndClose(w)
		return
	}

	// Check L7 rules for plain HTTP first, then general host policy.
	matched, hasRule := matchL7Rule(policy.network.Rules, "http", "", host, port, r.Method, r.URL.Path)
	if hasRule {
		if !matched.Action.Allow {
			hijackAndClose(w)
			return
		}
	} else if !policyAllowsHost(policy.network, host) {
		hijackAndClose(w)
		return
	}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			h, pt, parseErr := splitHostPortDefault(addr, 80)
			if parseErr != nil {
				return nil, parseErr
			}
			return p.dialUpstream(ctx, h, pt)
		},
	}
	defer transport.CloseIdleConnections()

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	stripHopByHopHeaders(outReq.Header)
	if hasRule {
		for _, inj := range matched.Action.Inject {
			value := inj.Secret
			if inj.Format != "" {
				value = strings.ReplaceAll(inj.Format, "${SECRET}", inj.Secret)
			}
			outReq.Header.Set(inj.Header, value)
		}
	}

	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		hijackAndClose(w)
		return
	}
	defer resp.Body.Close()

	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (p *egressProxy) upstreamTLS(host string) *tls.Config {
	if p.upstreamTLSConfig != nil {
		cloned := p.upstreamTLSConfig.Clone()
		cloned.ServerName = host
		return cloned
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: host,
	}
}

func (p *egressProxy) dialUpstream(ctx context.Context, host string, port int) (net.Conn, error) {
	if p.isAlwaysBlockedHost(host) {
		return nil, fmt.Errorf("egress to %s is blocked", host)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	var allowed []netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		if p.isAlwaysBlockedIP(ip) {
			continue
		}
		allowed = append(allowed, ip)
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("all resolved addresses for %s are blocked", host)
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	var lastErr error
	for _, ip := range allowed {
		conn, dialErr := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port)))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

func (p *egressProxy) isAlwaysBlockedHost(host string) bool {
	lower := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if lower == "" {
		return true
	}
	if !p.allowLoopbackUpstream && (lower == "localhost" || strings.HasSuffix(lower, ".localhost") || lower == "host.docker.internal") {
		return true
	}
	if ip, err := netip.ParseAddr(lower); err == nil {
		return p.isAlwaysBlockedIP(ip.Unmap())
	}
	return false
}

func (p *egressProxy) isAlwaysBlockedIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	// Always block cloud metadata & link-local (169.254.0.0/16, fe80::/10).
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if ip.IsLoopback() {
		return !p.allowLoopbackUpstream
	}
	return false
}

func policyAllowsHost(network sandbox.Network, host string) bool {
	if matchesAnyTarget(host, network.DenyOut) {
		return false
	}
	if matchesAnyTarget(host, network.AllowOut) {
		return true
	}
	return network.AllowsInternet()
}

func matchesAnyTarget(host string, targets []string) bool {
	cleanHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	hostIP, hostIPErr := netip.ParseAddr(cleanHost)
	isIP := hostIPErr == nil
	for _, raw := range targets {
		entry := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if entry == "" {
			continue
		}
		if entry == "*" {
			return true
		}
		if prefix, err := netip.ParsePrefix(entry); err == nil {
			if isIP && prefix.Contains(hostIP.Unmap()) {
				return true
			}
			continue
		}
		if ip, err := netip.ParseAddr(entry); err == nil {
			if isIP && hostIP.Unmap() == ip.Unmap() {
				return true
			}
			continue
		}
		if strings.HasPrefix(entry, "*.") {
			suffix := entry[1:] // ".example.com"
			if strings.HasSuffix(cleanHost, suffix) || cleanHost == entry[2:] {
				return true
			}
			continue
		}
		if strings.HasPrefix(entry, ".") {
			if strings.HasSuffix(cleanHost, entry) || cleanHost == entry[1:] {
				return true
			}
			continue
		}
		if cleanHost == entry {
			return true
		}
	}
	return false
}

func rulesForHostPort(rules []sandbox.NetworkRule, host string, port int) []sandbox.NetworkRule {
	var matched []sandbox.NetworkRule
	for _, rule := range rules {
		if rule.Match.Host != "" && !strings.EqualFold(rule.Match.Host, host) {
			continue
		}
		if rule.Match.SNI != "" && !strings.EqualFold(rule.Match.SNI, host) {
			continue
		}
		expectedPort := rule.Match.Port
		if expectedPort == 0 {
			if strings.EqualFold(rule.Match.Scheme, "http") {
				expectedPort = 80
			} else {
				expectedPort = 443
			}
		}
		if expectedPort != port {
			continue
		}
		matched = append(matched, rule)
	}
	return matched
}

func matchL7Rule(rules []sandbox.NetworkRule, scheme, sni, host string, port int, method, path string) (sandbox.NetworkRule, bool) {
	for _, rule := range rules {
		if rule.Match.Scheme != "" && !strings.EqualFold(rule.Match.Scheme, scheme) {
			continue
		}
		if rule.Match.Host != "" && !strings.EqualFold(rule.Match.Host, host) {
			continue
		}
		if rule.Match.SNI != "" && !strings.EqualFold(rule.Match.SNI, sni) {
			continue
		}
		expectedPort := rule.Match.Port
		if expectedPort == 0 {
			if strings.EqualFold(scheme, "http") {
				expectedPort = 80
			} else {
				expectedPort = 443
			}
		}
		if expectedPort != port {
			continue
		}
		if len(rule.Match.Method) > 0 && !containsFold(rule.Match.Method, method) {
			continue
		}
		if rule.Match.Path != "" && !matchPathPattern(rule.Match.Path, path) {
			continue
		}
		return rule, true
	}
	return sandbox.NetworkRule{}, false
}

func matchPathPattern(pattern, reqPath string) bool {
	if pattern == "" || pattern == "/*" || pattern == "*" {
		return true
	}
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "*")
		return strings.HasPrefix(reqPath, prefix)
	}
	if strings.HasSuffix(pattern, "*") {
		prefix := strings.TrimSuffix(pattern, "*")
		return strings.HasPrefix(reqPath, prefix)
	}
	return reqPath == pattern
}

func containsFold(items []string, target string) bool {
	for _, item := range items {
		if strings.EqualFold(item, target) {
			return true
		}
	}
	return false
}

func splitHostPortDefault(hostport string, defaultPort int) (string, int, error) {
	hostport = strings.TrimSpace(hostport)
	if hostport == "" {
		return "", 0, fmt.Errorf("empty host")
	}
	if strings.Contains(hostport, ":") {
		h, pStr, err := net.SplitHostPort(hostport)
		if err == nil {
			var port int
			if _, scanErr := fmt.Sscanf(pStr, "%d", &port); scanErr != nil || port < 1 || port > 65535 {
				return "", 0, fmt.Errorf("invalid port %q", pStr)
			}
			return strings.Trim(h, "[]"), port, nil
		}
	}
	return strings.Trim(hostport, "[]"), defaultPort, nil
}

func hijackWithOK(w http.ResponseWriter) (net.Conn, error) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return nil, errors.New("hijacking unsupported")
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	if _, err := buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		conn.Close()
		return nil, err
	}
	if err := buf.Flush(); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func hijackAndClose(w http.ResponseWriter) {
	if hj, ok := w.(http.Hijacker); ok {
		if conn, _, err := hj.Hijack(); err == nil {
			conn.Close()
			return
		}
	}
	http.Error(w, "egress denied", http.StatusForbidden)
}

func writeSimpleHTTPResponse(conn net.Conn, status int, msg string) {
	text := http.StatusText(status)
	body := msg + "\n"
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, text, len(body), body)
}

func tunnelBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if tc, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
}

func stripHopByHopHeaders(h http.Header) {
	for _, key := range []string{
		"Proxy-Authorization",
		"Proxy-Connection",
		"Proxy-Authenticate",
		"Connection",
		"Keep-Alive",
		"TE",
		"Trailers",
		"Transfer-Encoding",
		"Upgrade",
	} {
		h.Del(key)
	}
}

func cloneNetwork(n sandbox.Network) sandbox.Network {
	out := sandbox.Network{
		AllowOut: append([]string(nil), n.AllowOut...),
		DenyOut:  append([]string(nil), n.DenyOut...),
	}
	if n.AllowInternet != nil {
		v := *n.AllowInternet
		out.AllowInternet = &v
	}
	if len(n.Rules) > 0 {
		out.Rules = make([]sandbox.NetworkRule, len(n.Rules))
		for i, r := range n.Rules {
			rc := r
			rc.Match.Method = append([]string(nil), r.Match.Method...)
			rc.Action.Inject = append([]sandbox.HeaderInjection(nil), r.Action.Inject...)
			out.Rules[i] = rc
		}
	}
	return out
}

func generateEphemeralCA() (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "ESF Local Egress Proxy CA",
			Organization: []string{"ESF"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(7 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return cert, key, pemBytes, nil
}

func (p *egressProxy) certForHost(host string) (*tls.Certificate, error) {
	key := strings.ToLower(strings.TrimSpace(host))
	p.mu.RLock()
	if cached, ok := p.leafCert[key]; ok {
		p.mu.RUnlock()
		return cached, nil
	}
	p.mu.RUnlock()

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: key},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(key); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{key}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &leafKey.PublicKey, p.caKey)
	if err != nil {
		return nil, err
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, p.caCert.Raw},
		PrivateKey:  leafKey,
	}

	p.mu.Lock()
	p.leafCert[key] = tlsCert
	p.mu.Unlock()
	return tlsCert, nil
}
