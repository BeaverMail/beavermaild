// Package domaintls is the single certificate source for SMTP, IMAP and HTTP:
// per-domain custom PEM, ACME (tls.acme_hosts plus domains with ssl_mode acme),
// the global tls.cert_file (reloaded when it changes on disk), and a self-signed last resort.
package domaintls

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/BeaverMail/beavermaild/internal/directory"
	"github.com/BeaverMail/beavermaild/internal/dnsname"
	"github.com/BeaverMail/beavermaild/internal/storage"
	"github.com/BeaverMail/beavermaild/internal/tlsload"
)

// prefetchInterval re-checks ACME hosts: picks up new domains and retries failed issuance.
const prefetchInterval = time.Hour

// Options configures certificate sources.
type Options struct {
	// CertFile and KeyFile are the global PEM pair (absolute paths); empty disables it.
	CertFile string
	KeyFile  string
	// ACMEHosts are static hostnames issued via ACME besides per-domain ssl_mode acme.
	ACMEHosts []string
	// ACMECacheDir stores ACME account and certificates.
	ACMECacheDir string
	MinVersion   string
	Log          *slog.Logger
}

// Manager resolves certificates by SNI.
type Manager struct {
	dir        *directory.Local
	dataDir    string
	log        *slog.Logger
	minVersion uint16
	acmeHosts  map[string]bool
	acme       *autocert.Manager
	global     *fileCert
	self       *tls.Certificate
	kick       chan struct{}

	mu       sync.RWMutex
	custom   map[string]*tls.Certificate  // mail hostname → cert
	acmeDoms map[string]bool              // mail hostnames of ssl_mode acme domains
	ready    map[string]*x509.Certificate // ACME hosts with an issued certificate
}

// New builds a manager. A broken global PEM is a startup error.
func New(dir *directory.Local, dataDir string, opts Options) (*Manager, error) {
	ver, err := tlsload.ParseMinVersion(opts.MinVersion)
	if err != nil {
		return nil, err
	}
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	m := &Manager{
		dir:        dir,
		dataDir:    dataDir,
		log:        log,
		minVersion: ver,
		acmeHosts:  make(map[string]bool),
		kick:       make(chan struct{}, 1),
		custom:     make(map[string]*tls.Certificate),
	}
	for _, h := range opts.ACMEHosts {
		if h = dnsname.ToASCII(h); h != "" { // SNI and the CA use A-labels
			m.acmeHosts[h] = true
		}
	}
	if err := os.MkdirAll(opts.ACMECacheDir, 0o700); err != nil {
		return nil, err
	}
	m.acme = &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Cache:      autocert.DirCache(opts.ACMECacheDir),
		HostPolicy: m.hostPolicy,
	}
	if opts.CertFile != "" {
		if m.global, err = loadFileCert(opts.CertFile, opts.KeyFile); err != nil {
			return nil, err
		}
	} else if m.self, err = loadOrCreateSelfSigned(filepath.Join(dataDir, "tls", "self")); err != nil {
		return nil, err
	}
	if err := m.Reload(context.Background()); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Manager) hostPolicy(_ context.Context, host string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.acmeHosts[host] || m.acmeDoms[host] {
		return nil
	}
	return errNotACME(host)
}

// ServerHost reports whether host is a name of the server itself: one of tls.acme_hosts, or covered by
// the global certificate while that is valid (an expired one must not displace a working one).
func (m *Manager) ServerHost(host string) bool {
	if m.acmeHosts[host] {
		return true
	}
	if m.global == nil {
		return false
	}
	cert, err := m.global.get(m.log)
	return err == nil && time.Now().Before(cert.Leaf.NotAfter) && cert.Leaf.VerifyHostname(host) == nil
}

// certDomains lists the domains whose own certificate (custom or ACME) is served. The directory
// refuses a hostname of the server or of another tenant; this covers those stored before it did, and
// names the server got later: the server's certificate wins, then the oldest domain's tenant.
func (m *Manager) certDomains(ctx context.Context) ([]storage.Domain, error) {
	if m.dir == nil {
		return nil, nil
	}
	domains, err := m.dir.ListDomains(ctx)
	if err != nil {
		return nil, err
	}
	return m.ownedCerts(domains), nil
}

func (m *Manager) ownedCerts(domains []storage.Domain) []storage.Domain {
	slices.SortFunc(domains, func(a, b storage.Domain) int { return cmp.Compare(a.ID, b.ID) })
	owner := make(map[string]uint32)
	var out []storage.Domain
	for _, dom := range domains {
		dom.MailHostname = strings.ToLower(strings.TrimSpace(dom.MailHostname))
		host := dom.MailHostname
		if host == "" || (dom.SSLMode != storage.DomainSSLCustom && dom.SSLMode != storage.DomainSSLACME) {
			continue
		}
		if dom.TenantID != directory.DefaultTenantID && m.ServerHost(host) {
			m.log.Warn("domain certificate not used: mail hostname of the server", "domain", dom.Name, "host", host)
			continue
		}
		if t, ok := owner[host]; ok && t != dom.TenantID {
			m.log.Warn("domain certificate not used: mail hostname of another tenant", "domain", dom.Name, "host", host)
			continue
		}
		owner[host] = dom.TenantID
		out = append(out, dom)
	}
	return out
}

// HTTPHandler serves ACME HTTP-01 challenges, passing other requests to fallback.
func (m *Manager) HTTPHandler(fallback http.Handler) http.Handler {
	if m == nil || m.acme == nil {
		return fallback
	}
	return m.acme.HTTPHandler(fallback)
}

// Reload refreshes custom certificates from disk and schedules ACME issuance for new hosts.
func (m *Manager) Reload(ctx context.Context) error {
	if m == nil {
		return nil
	}
	select {
	case m.kick <- struct{}{}:
	default:
	}
	return m.refresh(ctx)
}

// refresh reads the domains' certificates and ACME hostnames again.
func (m *Manager) refresh(ctx context.Context) error {
	domains, err := m.certDomains(ctx)
	if err != nil {
		return err
	}
	next := make(map[string]*tls.Certificate)
	acmeDoms := make(map[string]bool)
	for _, dom := range domains {
		if dom.SSLMode == storage.DomainSSLACME {
			acmeDoms[dom.MailHostname] = true
			continue
		}
		cert, err := tls.LoadX509KeyPair(directory.DomainTLSCertPath(m.dataDir, dom.ID), directory.DomainTLSKeyPath(m.dataDir, dom.ID))
		if err == nil {
			err = tlsload.CheckServerCert(&cert)
		}
		if err != nil {
			m.log.Warn("domain certificate not used", "domain", dom.Name, "err", err)
			continue
		}
		next[dom.MailHostname] = &cert
	}
	m.mu.Lock()
	m.custom, m.acmeDoms = next, acmeDoms
	m.mu.Unlock()
	return nil
}

// Run issues ACME certificates in the background until ctx is canceled: at start,
// after each Reload, and every prefetchInterval. Failures are logged, never fatal,
// so a host whose challenge is unreachable (e.g. behind a proxy) keeps the fallback cert.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(prefetchInterval)
	defer t.Stop()
	var warned time.Time
	for {
		due := time.Since(warned) >= 24*time.Hour
		if due { // before prefetch, which waits minutes for each host when the CA does not answer
			warned = time.Now()
			m.warnExpiry(warned)
		}
		m.prefetch(ctx)
		if due {
			m.warnACMEExpiry(time.Now())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// Changes made without Reload (the CLI), or a global certificate covering other names.
			if err := m.refresh(ctx); err != nil {
				m.log.Warn("tls: domain certificates not reloaded", "err", err)
			}
		case <-m.kick:
		}
	}
}

func (m *Manager) prefetch(ctx context.Context) {
	hosts := m.acmeTargets()
	ready := make(map[string]*x509.Certificate, len(hosts))
	for _, host := range hosts {
		if ctx.Err() != nil {
			return
		}
		// ECDSA suite so the cached cert matches what modern clients get in the handshake.
		cert, err := m.acme.GetCertificate(&tls.ClientHelloInfo{
			ServerName:   host,
			CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		})
		if err != nil {
			m.log.Warn("acme certificate", "host", host, "err", err)
			continue
		}
		ready[host] = cert.Leaf
	}
	m.mu.Lock()
	m.ready = ready
	m.mu.Unlock()
}

// acmeTargets lists static ACME hosts plus mail hostnames of ssl_mode acme domains.
func (m *Manager) acmeTargets() []string {
	var out []string
	for h := range m.acmeHosts {
		out = append(out, h)
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for h := range m.acmeDoms {
		if !m.acmeHosts[h] {
			out = append(out, h)
		}
	}
	return out
}

// expiryWarning is how long before the end a certificate is reported; for short-lived ones, the last
// third of their life.
const expiryWarning = 14 * 24 * time.Hour

func (m *Manager) warnLeaf(leaf *x509.Certificate, now time.Time, attrs ...any) {
	left := leaf.NotAfter.Sub(now)
	attrs = append(attrs, "not_after", leaf.NotAfter)
	switch {
	case left <= 0:
		m.log.Warn("tls certificate expired: clients refuse it (RFC 8314 4.4)", attrs...)
	case left < min(expiryWarning, leaf.NotAfter.Sub(leaf.NotBefore)/3):
		m.log.Warn("tls certificate expires soon", attrs...)
	}
}

// warnExpiry logs the global and per-domain certificates that expired or are about to.
func (m *Manager) warnExpiry(now time.Time) {
	if m.global != nil {
		if cert, err := m.global.get(m.log); err == nil {
			m.warnLeaf(cert.Leaf, now, "cert_file", m.global.certFile)
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for host, cert := range m.custom {
		m.warnLeaf(cert.Leaf, now, "host", host)
	}
}

// warnACMEExpiry does the same for ACME certificates: they are renewed well before, so one reported
// here means that renewal fails.
func (m *Manager) warnACMEExpiry(now time.Time) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for host, leaf := range m.ready {
		m.warnLeaf(leaf, now, "host", host, "source", "acme")
	}
}

// OnlySelfSigned reports whether every client gets the self-signed certificate: no global PEM, no
// per-domain certificate, no ACME host. Mail clients reject it, and RFC 8314 4.4 says providers MUST
// keep valid certificates.
func (m *Manager) OnlySelfSigned() bool {
	m.mu.RLock()
	custom := len(m.custom)
	m.mu.RUnlock()
	return m.global == nil && custom == 0 && len(m.acmeTargets()) == 0
}

// TLSConfig returns a server config resolving certificates by SNI.
func (m *Manager) TLSConfig() *tls.Config {
	if m == nil {
		return nil
	}
	cfg := &tls.Config{
		MinVersion:     m.minVersion,
		CipherSuites:   tlsload.AEADSuites,
		GetCertificate: m.getCertificate,
	}
	// acme-tls/1 is offered only to ACME validators: listing it for everyone would
	// make Go reject clients whose ALPN list does not overlap (e.g. IMAP clients).
	alpn := cfg.Clone()
	alpn.NextProtos = []string{acme.ALPNProto}
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if slices.Contains(hello.SupportedProtos, acme.ALPNProto) {
			return alpn, nil
		}
		return nil, nil
	}
	return cfg
}

// AsCerts returns tlsload-compatible Certs using this manager's TLS config.
func (m *Manager) AsCerts() *tlsload.Certs {
	if m == nil {
		return nil
	}
	return tlsload.FromConfig(m.TLSConfig())
}

// getCertificate order: ACME challenge, per-domain custom, issued ACME, global PEM, self-signed.
func (m *Manager) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if slices.Contains(hello.SupportedProtos, acme.ALPNProto) {
		return m.acme.GetCertificate(hello)
	}
	host := strings.ToLower(strings.TrimSpace(hello.ServerName))
	m.mu.RLock()
	c, ready := m.custom[host], m.ready[host] != nil
	m.mu.RUnlock()
	if c != nil {
		return c, nil
	}
	// Only hosts already issued by prefetch: issuing inside a handshake would block the client.
	if ready {
		if cert, err := m.acme.GetCertificate(hello); err == nil {
			return cert, nil
		}
	}
	if m.global != nil {
		return m.global.get(m.log)
	}
	return m.self, nil
}
