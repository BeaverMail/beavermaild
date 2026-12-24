package directory_test

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/BeaverMail/beavermaild/internal/directory"
	"github.com/BeaverMail/beavermaild/internal/tlsload/tlstest"
)

// A domain's certificate is served to every client of its mail hostname, so a tenant cannot bring one
// for a hostname of the server or of another tenant (RFC 8314 4.4).
func TestMailHostCertClaims(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	d := openDir(t)
	d.SetServerHostFunc(func(h string) bool { return h == "mail.provider.example" })
	a, err := d.CreateTenant(ctx, "A", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.CreateTenant(ctx, "B", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	const def = directory.DefaultTenantID
	for _, step := range []struct {
		tenant uint32
		name   string
		host   string
		mode   string
		taken  bool
	}{
		{b.ID, "b1.example", "mail.provider.example", "acme", true},
		{b.ID, "b2.example", "Mail.Provider.Example", "acme", true},
		{b.ID, "b3.example", "mail.provider.example", "none", false},
		{def, "provider.example", "mail.provider.example", "acme", false}, // the operator's own
		{a.ID, "a.example", "mail.a.example", "acme", false},
		{a.ID, "a2.example", "mail.a.example", "acme", false}, // same tenant
		{b.ID, "b4.example", "mail.a.example", "acme", true},
		{b.ID, "b5.example", "mail.a.example", "none", false},
		{def, "op.example", "mail.a.example", "acme", true},
		{a.ID, "a3.example", "shared.example", "none", false},
		{b.ID, "b6.example", "shared.example", "acme", true},
		{def, "shared.example", "shared.example", "acme", false}, // for its customers
	} {
		_, err := d.CreateDomainWithOpts(ctx, step.tenant, step.name, directory.DomainCreateOpts{MailHostname: step.host, SSLMode: step.mode})
		if step.taken != errors.Is(err, directory.ErrMailHostTaken) || !step.taken && err != nil {
			t.Fatalf("%+v: %v", step, err)
		}
	}
	// A name under a hosted domain is its tenant's: others cannot take it while it is free, nor, by
	// sharing it, keep that tenant from bringing the certificate.
	for _, step := range []struct {
		tenant uint32
		name   string
		host   string
		mode   string
		taken  bool
	}{
		{a.ID, "c.example", "mail.c.example", "none", false},
		{b.ID, "b7.example", "mail.c.example", "none", false},
		{b.ID, "b8.example", "mail.c.example", "acme", true},
		{b.ID, "b9.example", "imap.c.example", "acme", true},
		{a.ID, "c2.example", "mail.c.example", "acme", false},
		{b.ID, "d.c.example", "mail.d.c.example", "acme", false}, // b hosts d.c.example
		{b.ID, "e.c.example", "mail.c.example", "acme", true},
	} {
		_, err := d.CreateDomainWithOpts(ctx, step.tenant, step.name, directory.DomainCreateOpts{MailHostname: step.host, SSLMode: step.mode})
		if step.taken != errors.Is(err, directory.ErrMailHostTaken) || !step.taken && err != nil {
			t.Fatalf("%+v: %v", step, err)
		}
	}
	// Turning the certificate on later is a claim too.
	if _, err := d.UpdateDomainWithOpts(ctx, "b5.example", directory.DomainCreateOpts{MailHostname: "mail.a.example", SSLMode: "acme"}); !errors.Is(err, directory.ErrMailHostTaken) {
		t.Fatalf("update to acme: %v", err)
	}
	// Nor may a sharer stop the holder of a name under no hosted domain from renewing.
	for _, step := range []struct {
		tenant     uint32
		name, mode string
	}{{a.ID, "f.example", "acme"}, {b.ID, "b10.example", "none"}} {
		if _, err := d.CreateDomainWithOpts(ctx, step.tenant, step.name, directory.DomainCreateOpts{MailHostname: "mx.elsewhere.example", SSLMode: step.mode}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.UpdateDomainWithOpts(ctx, "f.example", directory.DomainCreateOpts{MailHostname: "mx.elsewhere.example", SSLMode: "acme", AntiSpam: true}); err != nil {
		t.Fatalf("holder of a shared name: %v", err)
	}
	// b5 sharing the name must not stop its holder from changing its settings.
	if _, err := d.UpdateDomainWithOpts(ctx, "a.example", directory.DomainCreateOpts{MailHostname: "mail.a.example", SSLMode: "acme", AntiSpam: true}); err != nil {
		t.Fatalf("holder: %v", err)
	}
}

// Domains may share a mail hostname: one leaving it, or being deleted, does not unmap it for the others.
func TestSharedMailHostIndex(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	d := openDir(t)
	for _, name := range []string{"one.example", "two.example", "three.example"} {
		if _, err := d.CreateDomainWithOpts(ctx, directory.DefaultTenantID, name, directory.DomainCreateOpts{MailHostname: "mail.example.com"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.UpdateDomainWithOpts(ctx, "three.example", directory.DomainCreateOpts{MailHostname: "mail.three.example"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.LookupDomainByMailHost(ctx, "mail.example.com"); err != nil {
		t.Fatalf("after a change: %v", err)
	}
	if _, err := d.DeleteDomain(ctx, "two.example", nil); err != nil {
		t.Fatal(err)
	}
	if dom, err := d.LookupDomainByMailHost(ctx, "mail.example.com"); err != nil || dom.Name != "one.example" {
		t.Fatalf("after a delete: %q %v", dom.Name, err)
	}
	if _, err := d.DeleteDomain(ctx, "one.example", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.LookupDomainByMailHost(ctx, "mail.example.com"); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("last one gone: %v", err)
	}
}

// The stored certificate must cover a new mail hostname too.
func TestStoredCertMustCoverNewMailHost(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	d := openDir(t)
	d.SetDataDir(t.TempDir())
	certFile, keyFile := tlstest.WritePEM(t, t.TempDir(), []string{"mail.example.com"})
	certPEM, _ := os.ReadFile(certFile)
	keyPEM, _ := os.ReadFile(keyFile)
	opts := directory.DomainCreateOpts{MailHostname: "mail.example.com", SSLMode: "custom", CertPEM: string(certPEM), KeyPEM: string(keyPEM)}
	if _, err := d.CreateDomainWithOpts(ctx, directory.DefaultTenantID, "example.com", opts); err != nil {
		t.Fatal(err)
	}
	opts.CertPEM, opts.KeyPEM, opts.AntiSpam = "", "", true
	if _, err := d.UpdateDomainWithOpts(ctx, "example.com", opts); err != nil {
		t.Fatalf("unrelated change: %v", err)
	}
	opts.MailHostname = "mail.example.org"
	if _, err := d.UpdateDomainWithOpts(ctx, "example.com", opts); err == nil {
		t.Fatal("stored certificate kept for a name it does not cover")
	}
}
