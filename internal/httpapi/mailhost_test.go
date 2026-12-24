package httpapi_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BeaverMail/beavermaild/internal/directory"
	"github.com/BeaverMail/beavermaild/internal/domaintls"
	"github.com/BeaverMail/beavermaild/internal/httpapi"
	"github.com/BeaverMail/beavermaild/internal/security"
	"github.com/BeaverMail/beavermaild/internal/storage/blob"
	"github.com/BeaverMail/beavermaild/internal/storage/sqlite"
	"github.com/BeaverMail/beavermaild/internal/tlsload/tlstest"
)

// A tenant admin cannot take a mail hostname of the server for its own certificate.
func TestTenantAdminCannotTakeServerHostname(t *testing.T) {
	t.Parallel()
	srv, dir := newTestAPI(t)
	dir.SetServerHostFunc(func(h string) bool { return h == "mail.provider.example" })
	ctx := context.Background()
	tenant, err := dir.CreateTenant(ctx, "Other", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	dom, err := dir.CreateDomain(ctx, tenant.ID, "other.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dir.CreateAccountRole(ctx, dom.ID, "ta", "secret", directory.RoleTenantAdmin); err != nil {
		t.Fatal(err)
	}
	tok := login(t, srv, "ta@other.test", "secret")
	call := func(method, path string, body map[string]any) int {
		b, _ := json.Marshal(body)
		res := httptest.NewRecorder()
		srv.Handler().ServeHTTP(res, authedJSON(t, method, path, tok, b))
		return res.Code
	}
	if code := call(http.MethodPost, "/api/v1/domains", map[string]any{"name": "new.test", "mail_hostname": "mail.provider.example", "ssl_mode": "acme"}); code != http.StatusConflict {
		t.Fatalf("create: %d", code)
	}
	if _, err := dir.LookupDomain(ctx, "new.test"); err == nil {
		t.Fatal("refused domain left behind")
	}
	if code := call(http.MethodPatch, "/api/v1/domains/other.test", map[string]any{"mail_hostname": "mail.provider.example", "ssl_mode": "acme"}); code != http.StatusConflict {
		t.Fatalf("patch: %d", code)
	}
	if code := call(http.MethodPatch, "/api/v1/domains/other.test", map[string]any{"mail_hostname": "mail.provider.example"}); code != http.StatusOK {
		t.Fatalf("shared without a certificate: %d", code)
	}
}

// The certificate of a deleted domain, or of a deleted tenant's domains, is no longer served.
func TestDeleteStopsServingCertificate(t *testing.T) {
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
	dom, _, err := dir.EnsureDomain(ctx, directory.DefaultTenantID, "api.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dir.CreateAccountRole(ctx, dom.ID, "admin", "secret", directory.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	tenant, err := dir.CreateTenant(ctx, "Other", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"one.example", "two.example"} {
		c, k := tlstest.WritePEM(t, t.TempDir(), []string{"mail." + name})
		certPEM, _ := os.ReadFile(c)
		keyPEM, _ := os.ReadFile(k)
		if _, err := dir.CreateDomainWithOpts(ctx, tenant.ID, name, directory.DomainCreateOpts{
			MailHostname: "mail." + name, SSLMode: "custom", CertPEM: string(certPEM), KeyPEM: string(keyPEM),
		}); err != nil {
			t.Fatal(err)
		}
	}
	certs, err := domaintls.New(dir, dataDir, domaintls.Options{ACMECacheDir: filepath.Join(dataDir, "acme")})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := httpapi.New(httpapi.Options{
		Listen: "127.0.0.1:0", Dir: dir, AuthKey: "0123456789abcdef0123456789abcdef", AuthGate: security.NopGate{},
		Blobs: blob.NewFS(filepath.Join(t.TempDir(), "blobs")), DomainTLS: certs,
	})
	if err != nil {
		t.Fatal(err)
	}
	served := func(host string) bool {
		c, err := certs.TLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: host})
		return err == nil && c.Leaf.VerifyHostname(host) == nil
	}
	tok := login(t, srv, "admin@api.test", "secret")
	for _, step := range []struct{ host, path, confirm string }{
		{"mail.one.example", "/api/v1/domains/one.example", "one.example"},
		{"mail.two.example", fmt.Sprintf("/api/v1/tenants/%d", tenant.ID), "Other"},
	} {
		if !served(step.host) {
			t.Fatalf("%s: not served before the delete", step.host)
		}
		b, _ := json.Marshal(map[string]any{"confirm": step.confirm})
		res := httptest.NewRecorder()
		srv.Handler().ServeHTTP(res, authedJSON(t, http.MethodDelete, step.path, tok, b))
		if res.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", step.path, res.Code, res.Body.String())
		}
		if served(step.host) {
			t.Fatalf("%s: still served after the delete", step.host)
		}
	}
}

// A tenant admin cannot point the relay of a domain at our own network.
func TestTenantAdminCannotRelayToInternalNetwork(t *testing.T) {
	t.Parallel()
	srv, dir := newTestAPI(t)
	ctx := context.Background()
	tenant, err := dir.CreateTenant(ctx, "Other", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	dom, err := dir.CreateDomain(ctx, tenant.ID, "other.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dir.CreateAccountRole(ctx, dom.ID, "ta", "secret", directory.RoleTenantAdmin); err != nil {
		t.Fatal(err)
	}
	// Stored before this was refused.
	if _, err := dir.CreateDomainWithOpts(ctx, tenant.ID, "old.test", directory.DomainCreateOpts{MailHostname: "mail.old.test", RelayHost: "10.0.0.5:25"}); err != nil {
		t.Fatal(err)
	}
	ta, admin := login(t, srv, "ta@other.test", "secret"), login(t, srv, "admin@api.test", "secret")
	for _, c := range []struct {
		tok, method, path string
		body              map[string]any
		want              int
	}{
		{ta, http.MethodPost, "/api/v1/domains", map[string]any{"name": "new.test", "mail_hostname": "mail.new.test", "relay_host": "10.0.0.5:25"}, http.StatusBadRequest},
		{ta, http.MethodPatch, "/api/v1/domains/other.test", map[string]any{"relay_host": " localhost:25 "}, http.StatusBadRequest},
		{ta, http.MethodPatch, "/api/v1/domains/other.test", map[string]any{"relay_host": "[fe80::1%eth0]:25"}, http.StatusBadRequest},
		{ta, http.MethodPatch, "/api/v1/domains/other.test", map[string]any{"relay_host": "relay:25"}, http.StatusBadRequest}, // the search list would complete it
		{admin, http.MethodPatch, "/api/v1/domains/api.test", map[string]any{"relay_host": "relay:25"}, http.StatusOK},
		{ta, http.MethodPatch, "/api/v1/domains/other.test", map[string]any{"relay_host": "smtp.example.com:587"}, http.StatusOK},
		{ta, http.MethodPatch, "/api/v1/domains/other.test", map[string]any{"relay_host": ""}, http.StatusOK},
		{ta, http.MethodPatch, "/api/v1/domains/old.test", map[string]any{"relay_host": "10.0.0.5:25", "antispam": true}, http.StatusOK},
		{admin, http.MethodPatch, "/api/v1/domains/api.test", map[string]any{"relay_host": "10.0.0.5:25"}, http.StatusOK},
	} {
		b, _ := json.Marshal(c.body)
		res := httptest.NewRecorder()
		srv.Handler().ServeHTTP(res, authedJSON(t, c.method, c.path, c.tok, b))
		if res.Code != c.want {
			t.Errorf("%s %s %v: %d %s, want %d", c.method, c.path, c.body, res.Code, res.Body.String(), c.want)
		}
	}
}

// Nobody can read the stored relay password: sent to a new host, it would reach whoever runs that host.
func TestRelayPasswordStaysWithItsHost(t *testing.T) {
	t.Parallel()
	srv, dir := newTestAPI(t)
	tok := login(t, srv, "admin@api.test", "secret")
	for _, c := range []struct {
		body           map[string]any
		want           int
		host, password string // stored after it
	}{
		{map[string]any{"relay_host": "smtp.example.com:587", "relay_user": "u", "relay_password": "p1", "relay_starttls": true}, 200, "smtp.example.com:587", "p1"},
		{map[string]any{"relay_host": "smtp.example.org:587"}, 400, "smtp.example.com:587", "p1"},
		{map[string]any{"relay_host": "smtp.example.org:587", "relay_password": ""}, 400, "smtp.example.com:587", "p1"},
		{map[string]any{"relay_host": "SMTP.example.com:465", "relay_user": "u2"}, 200, "SMTP.example.com:465", "p1"}, // same host
		{map[string]any{"relay_host": "smtp.example.com:587", "relay_starttls": false}, 400, "SMTP.example.com:465", "p1"},
		{map[string]any{"relay_host": "smtp.example.org"}, 400, "SMTP.example.com:465", "p1"},
		{map[string]any{"relay_host": "smtp.example.org:587", "relay_password": "p2"}, 200, "smtp.example.org:587", "p2"},
		// Without a user the password is dropped: no later change can send it.
		{map[string]any{"relay_host": "smtp.example.net:587", "relay_user": ""}, 200, "smtp.example.net:587", ""},
		{map[string]any{"relay_user": "u", "relay_password": "p3"}, 200, "smtp.example.net:587", "p3"},
		{map[string]any{"relay_host": ""}, 200, "", ""},
		{map[string]any{"relay_host": "smtp.example.org:587", "relay_user": "u"}, 400, "", ""}, // no login would be tried
		{map[string]any{"relay_host": "smtp.example.org:587"}, 200, "smtp.example.org:587", ""},
	} {
		b, _ := json.Marshal(c.body)
		res := httptest.NewRecorder()
		srv.Handler().ServeHTTP(res, authedJSON(t, http.MethodPatch, "/api/v1/domains/api.test", tok, b))
		dom, err := dir.LookupDomain(context.Background(), "api.test")
		if err != nil {
			t.Fatal(err)
		}
		if res.Code != c.want || dom.RelayHost != c.host || dom.RelayPassword != c.password {
			t.Errorf("%v: %d %s, stored %q %q; want %d, %q %q", c.body, res.Code, res.Body, dom.RelayHost, dom.RelayPassword, c.want, c.host, c.password)
		}
	}
	// Off is said, not left out: the panel took a missing value for on, and turned it on at the next save.
	res := httptest.NewRecorder()
	srv.Handler().ServeHTTP(res, authedJSON(t, http.MethodPatch, "/api/v1/domains/api.test", tok, []byte(`{"relay_starttls":false}`)))
	if !strings.Contains(res.Body.String(), `"relay_starttls":false`) {
		t.Errorf("relay_starttls off is not in the answer: %s", res.Body)
	}
}
