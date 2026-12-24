package app

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/BeaverMail/beavermaild/internal/config"
	"github.com/BeaverMail/beavermaild/internal/directory"
	"github.com/BeaverMail/beavermaild/internal/log"
	"github.com/BeaverMail/beavermaild/internal/tlsload/tlstest"
)

// The directory knows the server's own names: smtp.hostname, tls.acme_hosts and the global certificate's.
func TestServerHostnamesReserved(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	base := t.TempDir()
	cfg, err := config.InitLayout(filepath.Join(base, "config.json"), base, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg.HTTP.Enabled = false
	cfg.SMTP.Hostname = "mx.example.com"
	cfg.TLS.ACMEHosts = []string{"acme.example.com"}
	cfg.TLS.CertFile, cfg.TLS.KeyFile = tlstest.WritePEM(t, t.TempDir(), []string{"mail.example.com", "*.wild.example.com"})
	a, err := Open(ctx, log.New("error"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.store.Close() })
	tenant, err := a.dir.CreateTenant(ctx, "B", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for host, taken := range map[string]bool{
		"mx.example.com": true, "acme.example.com": true, "mail.example.com": true, "b.wild.example.com": true,
		"mail.b.example": false,
	} {
		_, err := a.dir.CreateDomainWithOpts(ctx, tenant.ID, "b.example", directory.DomainCreateOpts{MailHostname: host, SSLMode: "acme"})
		if errors.Is(err, directory.ErrMailHostTaken) != taken || !taken && err != nil {
			t.Errorf("%s: %v, want taken %v", host, err, taken)
		}
		_, _ = a.dir.DeleteDomain(ctx, "b.example", nil)
	}
}
