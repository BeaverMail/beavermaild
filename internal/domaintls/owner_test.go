package domaintls

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/BeaverMail/beavermaild/internal/directory"
	"github.com/BeaverMail/beavermaild/internal/storage"
	"github.com/BeaverMail/beavermaild/internal/storage/sqlite"
	"github.com/BeaverMail/beavermaild/internal/tlsload/tlstest"
)

// Certificates stored before the directory refused them: the server's own wins over a tenant's, and
// the operator's tenant may still bring one.
func TestServerCertificateNotReplacedByTenant(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, err := sqlite.Open(ctx, "file:"+t.TempDir()+"/store.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	dataDir := t.TempDir()
	dir := directory.NewLocal(store)
	dir.SetDataDir(dataDir)
	tenant, err := dir.CreateTenant(ctx, "B", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	add := func(tenant uint32, name, host string) {
		t.Helper()
		// host second: the common name tells which certificate was served.
		c, k := tlstest.WritePEM(t, t.TempDir(), []string{name, host})
		certPEM, _ := os.ReadFile(c)
		keyPEM, _ := os.ReadFile(k)
		if _, err := dir.CreateDomainWithOpts(ctx, tenant, name, directory.DomainCreateOpts{
			MailHostname: host, SSLMode: "custom", CertPEM: string(certPEM), KeyPEM: string(keyPEM),
		}); err != nil {
			t.Fatal(err)
		}
	}
	add(tenant.ID, "b.example", "mail.provider.example")
	add(tenant.ID, "b2.example", "mail.b.example")
	add(directory.DefaultTenantID, "provider.example", "imap.provider.example")

	certFile, keyFile := tlstest.WritePEM(t, t.TempDir(), []string{"global", "mail.provider.example", "imap.provider.example"})
	m, err := New(dir, dataDir, Options{CertFile: certFile, KeyFile: keyFile, ACMECacheDir: filepath.Join(dataDir, "acme")})
	if err != nil {
		t.Fatal(err)
	}
	for sni, want := range map[string]string{
		"mail.provider.example": "global",
		"mail.b.example":        "b2.example",
		"imap.provider.example": "provider.example",
	} {
		c, err := m.getCertificate(&tls.ClientHelloInfo{ServerName: sni})
		if err != nil || leafName(t, c) != want {
			t.Fatalf("%s: got %s, want %s (%v)", sni, leafName(t, c), want, err)
		}
	}
}

// Two tenants on one hostname: the oldest domain with a certificate keeps it, whatever the others set.
func TestOwnedCerts(t *testing.T) {
	t.Parallel()
	m := newTestManager(t, Options{ACMEHosts: []string{"mx.example.com"}})
	got := m.ownedCerts([]storage.Domain{
		{ID: 5, TenantID: 3, Name: "late.example", MailHostname: "mail.a.example", SSLMode: "custom"},
		{ID: 2, TenantID: 3, Name: "sharer.example", MailHostname: "mail.a.example", SSLMode: "none"},
		{ID: 3, TenantID: 2, Name: "a.example", MailHostname: "mail.a.example", SSLMode: "acme"},
		{ID: 4, TenantID: 2, Name: "a2.example", MailHostname: "mail.a.example", SSLMode: "acme"},
		{ID: 6, TenantID: 2, Name: "static.example", MailHostname: "mx.example.com", SSLMode: "custom"},
	})
	var names []string
	for _, d := range got {
		names = append(names, d.Name)
	}
	if s := strings.Join(names, " "); s != "a.example a2.example" {
		t.Fatalf("got %q", s)
	}
}

// Another domain on the same hostname, or its deletion, does not stop ACME renewal.
func TestHostPolicySharedHost(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, err := sqlite.Open(ctx, "file:"+t.TempDir()+"/store.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	dir := directory.NewLocal(store)
	m, err := New(dir, t.TempDir(), Options{ACMECacheDir: filepath.Join(t.TempDir(), "acme")})
	if err != nil {
		t.Fatal(err)
	}
	allowed := func(want bool) {
		t.Helper()
		if err := m.Reload(ctx); err != nil {
			t.Fatal(err)
		}
		if err := m.hostPolicy(ctx, "mail.a.example"); (err == nil) != want {
			t.Fatalf("host policy: %v, want allowed %v", err, want)
		}
	}
	add := func(name, mode string) {
		t.Helper()
		if _, err := dir.CreateDomainWithOpts(ctx, directory.DefaultTenantID, name, directory.DomainCreateOpts{MailHostname: "mail.a.example", SSLMode: mode}); err != nil {
			t.Fatal(err)
		}
	}
	add("a.example", "acme")
	allowed(true)
	add("b.example", "none")
	allowed(true)
	if _, err := dir.DeleteDomain(ctx, "b.example", nil); err != nil {
		t.Fatal(err)
	}
	allowed(true)
	if _, err := dir.DeleteDomain(ctx, "a.example", nil); err != nil {
		t.Fatal(err)
	}
	allowed(false)
}

// RFC 8314 4.4: a certificate expired or close to it is reported.
func TestWarnExpiry(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	certFile, keyFile := tlstest.WritePEM(t, t.TempDir(), []string{"mail.example.com"}) // lasts 25 hours
	m := newTestManager(t, Options{CertFile: certFile, KeyFile: keyFile, Log: slog.New(slog.NewTextHandler(&buf, nil))})
	for _, c := range []struct {
		in   time.Duration
		want string
	}{{0, ""}, {20 * time.Hour, "expires soon"}, {25 * time.Hour, "expired"}} {
		buf.Reset()
		m.warnExpiry(time.Now().Add(c.in))
		if got := buf.String(); (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Fatalf("after %s: %q, want %q", c.in, got, c.want)
		}
	}
}

// hangingCA does not answer until it is closed.
type hangingCA chan struct{}

func (ca hangingCA) RoundTrip(r *http.Request) (*http.Response, error) {
	select {
	case <-ca:
		return nil, net.ErrClosed
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
}

type lineWriter chan string

func (w lineWriter) Write(p []byte) (int, error) { w <- string(p); return len(p), nil }

// The startup warning does not wait for ACME, which takes minutes per host when the CA is silent.
func TestWarnExpiryBeforeACME(t *testing.T) {
	t.Parallel()
	lines := make(lineWriter, 10)
	certFile, keyFile := tlstest.WritePEM(t, t.TempDir(), []string{"mail.example.com"})
	m := newTestManager(t, Options{CertFile: certFile, KeyFile: keyFile, ACMEHosts: []string{"acme.example.com"}, Log: slog.New(slog.NewTextHandler(lines, nil))})
	m.global.cert.Leaf.NotAfter = time.Now().Add(-time.Hour)
	ca := make(hangingCA)
	m.acme.Client = &acme.Client{HTTPClient: &http.Client{Transport: ca}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	// Run writes in the directory the test removes: wait for it. autocert does not follow ctx, so end its request.
	defer func() { cancel(); close(ca); <-done }()
	go func() { defer close(done); m.Run(ctx) }()
	select {
	case l := <-lines:
		if !strings.Contains(l, "expired") {
			t.Fatal(l)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no warning while the CA does not answer")
	}
}

// An ACME certificate close to its end means renewal fails.
func TestWarnACMEExpiry(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	m := newTestManager(t, Options{Log: slog.New(slog.NewTextHandler(&buf, nil))})
	now := time.Now()
	m.ready = map[string]*x509.Certificate{"mail.example.com": {NotBefore: now.AddDate(0, 0, -80), NotAfter: now.AddDate(0, 0, 10)}}
	m.warnACMEExpiry(now)
	if got := buf.String(); !strings.Contains(got, "expires soon") || !strings.Contains(got, "mail.example.com") {
		t.Fatalf("got %q", got)
	}
}

// tls.acme_hosts may be written with U-labels; SNI, the CA and the directory use A-labels.
func TestACMEHostsIDN(t *testing.T) {
	t.Parallel()
	m := newTestManager(t, Options{ACMEHosts: []string{"Posta.Bücher.example"}})
	const host = "posta.xn--bcher-kva.example"
	if !m.ServerHost(host) {
		t.Fatal("not a name of the server")
	}
	if err := m.hostPolicy(context.Background(), host); err != nil {
		t.Fatal(err)
	}
}
