package app

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BeaverMail/beavermaild/internal/config"
	"github.com/BeaverMail/beavermaild/internal/directory"
	"github.com/BeaverMail/beavermaild/internal/log"
	"github.com/BeaverMail/beavermaild/internal/mail"
)

// The relay of a domain is set by its tenant's admin: it must not reach our own network, whether
// written as an address or as a name that resolves to one. The operator's may.
func TestDomainRelayRefusesInternalNetwork(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	base := t.TempDir()
	cfg, err := config.InitLayout(filepath.Join(base, "config.json"), base, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg.HTTP.Enabled = false
	a, err := Open(ctx, log.New("error"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.store.Close() })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { // an internal service that speaks no SMTP
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("-ERR internal banner\r\n"))
			_ = c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	tenant, err := a.dir.CreateTenant(ctx, "B", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	// Exactly the name given: the search list of resolv.conf would complete it with a domain of ours.
	if _, err := a.dir.CreateDomainWithOpts(ctx, tenant.ID, "b0.example", directory.DomainCreateOpts{RelayHost: "relay.invalid:25"}); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, err = remoteDeliverer{base: a.remote, dir: a.dir}.DeliverRemote(short, "alice@b0.example", "bob@example.com", mail.OutboundBytes([]byte("Subject: x\r\n\r\nhi\r\n")), nil)
	if err == nil || !strings.Contains(err.Error(), "lookup relay.invalid.") {
		t.Errorf("relay name looked up with the search list: %v", err)
	}
	for _, c := range []struct {
		name, relay  string
		tenant       uint32
		allowPrivate bool
		reached      bool
	}{
		{"b1.example", "127.0.0.1:" + port, tenant.ID, false, false},
		{"b2.example", "localhost:" + port, tenant.ID, false, false},
		{"b3.example", ":" + port, tenant.ID, false, false},
		{"b4.example", "127.0.0.1:" + port, tenant.ID, true, true},
		{"op.example", "127.0.0.1:" + port, directory.DefaultTenantID, false, true},
	} {
		if _, err := a.dir.CreateDomainWithOpts(ctx, c.tenant, c.name, directory.DomainCreateOpts{RelayHost: c.relay}); err != nil {
			t.Fatal(err)
		}
		d := remoteDeliverer{base: a.remote, dir: a.dir}
		d.base.MXOptions.RejectPrivate = !c.allowPrivate
		_, err := d.DeliverRemote(ctx, "alice@"+c.name, "bob@example.com", mail.OutboundBytes([]byte("Subject: x\r\n\r\nhi\r\n")), nil)
		if err == nil {
			t.Fatalf("%s: delivered", c.name)
		}
		if got := strings.Contains(err.Error(), "internal banner"); got != c.reached {
			t.Errorf("%s relay %s: reached %v, want %v (%v)", c.name, c.relay, got, c.reached, err)
		}
		if c.reached {
			continue
		}
		// The message waits: the operator may allow the relay, or its admin change it.
		var p interface{ DeliveryPermanent() bool }
		if errors.As(err, &p) && p.DeliveryPermanent() {
			t.Errorf("%s: permanent: %v", c.name, err)
		}
		if strings.Contains(err.Error(), "dial tcp") { // followed by the address
			t.Errorf("%s: the error tells what the name resolves to: %v", c.name, err)
		}
	}
}
