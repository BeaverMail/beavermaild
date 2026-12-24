package smtp_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"

	"github.com/BeaverMail/beavermaild/internal/directory"
	"github.com/BeaverMail/beavermaild/internal/log"
	"github.com/BeaverMail/beavermaild/internal/mail"
	"github.com/BeaverMail/beavermaild/internal/mailauth"
	"github.com/BeaverMail/beavermaild/internal/smtp"
	"github.com/BeaverMail/beavermaild/internal/storage/blob"
	"github.com/BeaverMail/beavermaild/internal/storage/sqlite"
)

// A6 (RFC 8601 audit, §5 MUST): a field claiming our authserv-id is removed even when mail-auth is
// off and we add none of our own. Before, removal only ran together with our own field.
func TestRFC8601StripsForgedWithoutMailAuth(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, err := sqlite.Open(ctx, "file:"+t.TempDir()+"/store.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	dir := directory.NewLocal(store)
	acc, err := directory.SeedDev(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	blobs := blob.NewFS(t.TempDir() + "/blobs")
	inbox := mail.NewInbox(store, blobs)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := smtp.NewServer(log.New("error"), "127.0.0.1:0", dir, inbox, mail.NewQueue(store, blobs), "", "", smtp.Options{Hostname: "mx.example.net"})
	sctx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	go func() { _ = srv.ServeListener(sctx, ln) }()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	read := bufio.NewReader(conn)
	expect(t, read, "220")
	for _, st := range []struct{ send, want string }{
		{"EHLO client.example.org", ""},
		{"MAIL FROM:<bob@example.org>", "250"},
		{"RCPT TO:<alice@localhost>", "250"},
		{"DATA", "354"},
	} {
		send(t, conn, st.send)
		if st.want == "" {
			readEHLO(t, read, "")
			continue
		}
		expect(t, read, st.want)
	}
	send(t, conn, "Authentication-Results: mx.example.net; dkim=pass header.d=bank.example")
	send(t, conn, "Authentication-Results: mx.other.example; spf=pass smtp.mailfrom=example.org")
	send(t, conn, "From: <bob@example.org>")
	send(t, conn, "")
	send(t, conn, "body")
	send(t, conn, ".")
	expect(t, read, "250")

	msgs, err := inbox.List(ctx, acc.ID, mail.InboxMailboxID)
	if err != nil || len(msgs) != 1 {
		t.Fatalf("inbox %d, %v", len(msgs), err)
	}
	raw, err := inbox.LoadRaw(ctx, msgs[0].Meta)
	if err != nil {
		t.Fatal(err)
	}
	got := string(raw)
	if strings.Contains(got, "mx.example.net; dkim=pass") || !strings.Contains(got, "Authentication-Results: mx.other.example;") {
		t.Fatalf("forged field kept or foreign one dropped:\n%s", got)
	}
}

// fileFilter keeps the message as the filter plugin reads it.
type fileFilter struct{ seen chan string }

func (f fileFilter) Filter(_ context.Context, req smtp.FilterRequest) (smtp.FilterOutcome, error) {
	if req.Phase == smtp.FilterPhaseEom {
		b, err := os.ReadFile(req.BodyPath)
		if err != nil {
			return smtp.FilterOutcome{}, err
		}
		f.seen <- string(b)
	}
	return smtp.FilterOutcome{Action: smtp.FilterActionAccept}, nil
}

// RFC 8601 §5 MUST: whatever claims to come from inside our trust boundary goes, before the filter
// reads the message: our hostname in any form (here an IDN one), a hosted domain, a name under it, a
// domain's mail hostname. DKIM is verified first, on the message as signed. Before: only
// smtp.hostname as plain text was removed, and only after the filter.
func TestRFC8601StripsTrustBoundary(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, inbox, dir := openSMTPTestStore(t, ctx)
	if _, err := dir.CreateDomainWithOpts(ctx, directory.DefaultTenantID, "customer.example", directory.DomainCreateOpts{MailHostname: "webmail.example.net"}); err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	filter := fileFilter{seen: make(chan string, 2)}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := smtp.NewServer(log.New("error"), ln.Addr().String(), dir, inbox, nil, "", "", smtp.Options{
		Hostname: "mx.xn--bcher-kva.example", Filter: filter, FilterTmpDir: t.TempDir(),
		MailAuth: mailauth.New(mailauth.Config{Enabled: true, DKIMEnabled: true, LookupTXT: func(_ context.Context, name string) ([]string, error) {
			if name == "s._domainkey.example.org" {
				return []string{"v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(pub)}, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		}}),
	})
	sctx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	go func() { _ = srv.ServeListener(sctx, ln) }()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	read := bufio.NewReader(conn)
	expect(t, read, "220")
	send(t, conn, "HELO client.example.org")
	expect(t, read, "250")
	deliver := func(msg string) (filtered, stored string) {
		t.Helper()
		for _, st := range [][2]string{{"MAIL FROM:<bob@example.org>", "250"}, {"RCPT TO:<alice@localhost>", "250"}, {"DATA", "354"}, {msg + ".", "250"}} {
			send(t, conn, st[0])
			expect(t, read, st[1])
		}
		acc, _, err := dir.ResolveEmail(ctx, "alice@localhost")
		if err != nil {
			t.Fatal(err)
		}
		msgs, err := inbox.List(ctx, acc.ID, mail.InboxMailboxID)
		if err != nil || len(msgs) == 0 {
			t.Fatalf("inbox %d, %v", len(msgs), err)
		}
		raw, err := inbox.LoadRaw(ctx, msgs[0].Meta)
		if err != nil {
			t.Fatal(err)
		}
		if err := inbox.DeleteMessage(ctx, acc.ID, msgs[0].EmailID); err != nil { // one message at a time
			t.Fatal(err)
		}
		return <-filter.seen, string(raw)
	}

	msg := ""
	for _, id := range []string{"mx.bücher.example", "mx.xn--bcher-kva.example", "customer.example", "mail.customer.example", "webmail.example.net"} {
		msg += "Authentication-Results: " + id + "; dkim=pass header.d=forged.example\r\n"
	}
	msg += "Authentication-Results: mx.other.example; spf=pass\r\nFrom: <bob@example.org>\r\nSubject: hi\r\n\r\nbody\r\n"
	var signed bytes.Buffer
	if err := dkim.Sign(&signed, strings.NewReader(msg), &dkim.SignOptions{Domain: "example.org", Selector: "s", Signer: key}); err != nil {
		t.Fatal(err)
	}
	filtered, stored := deliver(signed.String())
	for where, got := range map[string]string{"filter": filtered, "mailbox": stored} {
		if strings.Contains(got, "forged.example") || !strings.Contains(got, "mx.other.example; spf=pass") {
			t.Errorf("%s got:\n%s", where, got)
		}
	}
	if !strings.Contains(stored, "dkim=pass header.d=example.org") {
		t.Errorf("DKIM not verified on the message as signed:\n%s", stored)
	}

	// An id longer than a DNS name is not ours and costs no lookup, whatever it ends with.
	_, stored = deliver("Authentication-Results: " + strings.Repeat("a.", 200) + "customer.example; dkim=pass\r\nFrom: <bob@example.org>\r\n\r\nbody\r\n")
	if !strings.Contains(stored, ".customer.example; dkim=pass") {
		t.Error("an id of 400 characters was looked up")
	}

	// Past the lookup budget an id counts as ours, so a forged field cannot hide behind many others.
	msg = ""
	for i := range 1000 {
		msg += fmt.Sprintf("Authentication-Results: h%d.example.com; dkim=pass\r\n", i)
	}
	msg += "Authentication-Results: customer.example; dkim=pass header.d=forged.example\r\nFrom: <bob@example.org>\r\n\r\nbody\r\n"
	_, stored = deliver(msg)
	if n := strings.Count(stored, ".example.com; dkim=pass"); strings.Contains(stored, "forged.example") || n == 0 || n > 200 {
		t.Errorf("%d foreign fields kept; forged one kept: %v", n, strings.Contains(stored, "forged.example"))
	}
}
