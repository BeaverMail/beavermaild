package smtp_test

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/BeaverMail/beavermaild/internal/directory"
	"github.com/BeaverMail/beavermaild/internal/log"
	"github.com/BeaverMail/beavermaild/internal/mail"
	"github.com/BeaverMail/beavermaild/internal/smtp"
	"github.com/BeaverMail/beavermaild/internal/storage/blob"
	"github.com/BeaverMail/beavermaild/internal/storage/sqlite"
	"github.com/BeaverMail/beavermaild/internal/tlsload"
	"github.com/BeaverMail/beavermaild/internal/tlsload/tlstest"
)

// submissionSession starts an implicit-TLS submission server with a queue and returns a session
// authenticated as the seeded alice@localhost.
func submissionSession(t *testing.T) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, read, _ := submissionSessionQueue(t)
	return conn, read
}

// submissionSessionQueue is submissionSession with the server's outbound queue.
func submissionSessionQueue(t *testing.T) (net.Conn, *bufio.Reader, *mail.Queue) {
	t.Helper()
	return submissionSessionAs(t, func(context.Context, *directory.Local) (string, string) {
		return "alice@localhost", directory.SeedPassword()
	})
}

// submissionSessionAs is submissionSessionQueue logged in as the account setup creates.
func submissionSessionAs(t *testing.T, setup func(context.Context, *directory.Local) (user, pass string)) (net.Conn, *bufio.Reader, *mail.Queue) {
	t.Helper()
	ctx := context.Background()
	store, err := sqlite.Open(ctx, "file:"+t.TempDir()+"/store.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	dir := directory.NewLocal(store)
	if _, err := directory.SeedDev(ctx, dir); err != nil {
		t.Fatal(err)
	}
	user, pass := setup(ctx, dir)
	certFile, keyFile := tlstest.WritePEM(t, t.TempDir(), []string{"localhost"})
	certs, err := tlsload.Load(certFile, keyFile, "1.2")
	if err != nil {
		t.Fatal(err)
	}
	blobs := blob.NewFS(t.TempDir() + "/blobs")
	tlsLn, err := certs.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	queue := mail.NewQueue(store, blobs)
	srv := smtp.NewServer(log.New("error"), "127.0.0.1:0", dir, mail.NewInbox(store, blobs), queue, "", "", smtp.Options{Certs: certs})
	sctx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	go func() { _ = srv.ServeSubmissionListener(sctx, tlsLn, true) }()
	conn, err := tlsload.DialTestClient(tlsLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	read := bufio.NewReader(conn)
	expect(t, read, "220")
	send(t, conn, "EHLO test")
	readEHLO(t, read, "AUTH PLAIN")
	send(t, conn, "AUTH PLAIN "+plainCred(user, pass))
	expect(t, read, "235")
	return conn, read, queue
}

// RFC 6409 4.2 (MUST), 5.1: recipient domains of a submission are well formed and fully qualified.
// Before: queued, then bounced at delivery.
func TestRFC6409RecipientDomains(t *testing.T) {
	t.Parallel()
	conn, read := submissionSession(t)
	send(t, conn, "MAIL FROM:<alice@localhost>")
	expect(t, read, "250")
	for _, st := range []struct{ rcpt, want string }{
		{"bob@example.org", "250"},
		{"alice@localhost", "250"}, // hosted single-label domain: ours, accepted
		{"bob@sales", "554 5.1.2"},
		{"bob@foo..example", "501 5.1.3"},
		{"bob@-foo.example", "501 5.1.3"},
		{"bob@foo_bar.example", "501 5.1.3"},
		{"bob@example.org.", "501 5.1.3"},
	} {
		send(t, conn, "RCPT TO:<"+st.rcpt+">")
		expect(t, read, st.want)
	}
}

// RFC 6409 8 (MUST): a submission that is not valid RFC 5322 is refused after the data, with the reason.
func TestRFC6409RejectsNonConformingMessage(t *testing.T) {
	t.Parallel()
	conn, read := submissionSession(t)
	submit := func(header, want string) {
		t.Helper()
		send(t, conn, "MAIL FROM:<alice@localhost>")
		expect(t, read, "250")
		send(t, conn, "RCPT TO:<bob@example.org>")
		expect(t, read, "250")
		send(t, conn, "DATA")
		expect(t, read, "354")
		send(t, conn, header)
		send(t, conn, "")
		send(t, conn, "body")
		send(t, conn, ".")
		expect(t, read, want)
	}
	submit("Subject: no from", "554 5.6.0")
	submit("From: <alice@localhost>\r\nTo: <bob@sales>", "554 5.6.0")
	submit("From: <alice@localhost>\r\nTo: <bob@example.org>", "250")
}

// RFC 5322 3.6.3: the MSA removes Bcc, so no recipient learns the blind ones (CVE-2008-7281).
// Before: queued as submitted, Bcc included.
func TestRFC6409StripsBcc(t *testing.T) {
	t.Parallel()
	conn, read, queue := submissionSessionQueue(t)
	send(t, conn, "MAIL FROM:<alice@localhost>")
	expect(t, read, "250")
	for _, r := range []string{"bob@example.org", "secret@example.org", "hidden@example.net"} {
		send(t, conn, "RCPT TO:<"+r+">")
		expect(t, read, "250")
	}
	send(t, conn, "DATA")
	expect(t, read, "354")
	send(t, conn, "From: <alice@localhost>\r\nTo: <bob@example.org>\r\nBCC: <secret@example.org>,\r\n <hidden@example.net>\r\nSubject: hi\r\n\r\nbody\r\n.")
	expect(t, read, "250")
	entries, err := queue.ListAll(context.Background())
	if err != nil || len(entries) == 0 {
		t.Fatalf("queue: %v, %d entries", err, len(entries))
	}
	for _, e := range entries {
		raw, err := queue.LoadRaw(context.Background(), e.Msg)
		if err != nil {
			t.Fatal(err)
		}
		if s := strings.ToLower(string(raw)); strings.Contains(s, "bcc:") || strings.Contains(s, "hidden@") || !strings.Contains(s, "subject: hi") {
			t.Fatalf("queued message keeps Bcc or lost fields:\n%s", raw)
		}
	}
}

// RFC 6409 6.3: originator fields that are not the authenticated account get 550 5.7.1, so an
// account cannot send (and get signed) as another tenant or another domain. Before: all queued.
func TestRFC6409AuthorMustBeAccount(t *testing.T) {
	t.Parallel()
	conn, read, queue := submissionSessionQueue(t)
	for _, st := range []struct{ header, want string }{
		{"From: <ALICE@localhost>", "250"},
		{"From: Alice <alice@localhost>\r\nSender: <alice@localhost>", "250"},
		{"From: <ceo@bank.example>", "550 5.7.1"},
		{"From: <postmaster@localhost>", "550 5.7.1"}, // hosted domain, another address
		{"From: <alice@localhost>, <ceo@bank.example>\r\nSender: <alice@localhost>", "550 5.7.1"},
		{"From: <ceo@bank.example>\r\nSender: <alice@localhost>", "550 5.7.1"},
		{"From: <alice@localhost>\r\nSender: <ceo@bank.example>", "550 5.7.1"},
		{"From: <ceo@bank.example>\r\nResent-From: <alice@localhost>", "550 5.7.1"}, // redirect or spoof
		{"Resent-From: <ceo@bank.example>\r\nFrom: <alice@localhost>", "550 5.7.1"},
		{"Resent-From: <alice@localhost>\r\nResent-From: <bob@example.org>\r\nFrom: <alice@localhost>", "250"}, // only the topmost block
	} {
		send(t, conn, "MAIL FROM:<alice@localhost>")
		expect(t, read, "250")
		send(t, conn, "RCPT TO:<carol@example.org>")
		expect(t, read, "250")
		send(t, conn, "DATA")
		expect(t, read, "354")
		send(t, conn, st.header+"\r\nTo: <carol@example.org>\r\nSubject: hi\r\n\r\nbody\r\n.")
		expect(t, read, st.want)
	}
	// MAIL FROM:<> (a notification) does not lift the check.
	send(t, conn, "MAIL FROM:<>")
	expect(t, read, "250")
	send(t, conn, "RCPT TO:<carol@example.org>")
	expect(t, read, "250")
	send(t, conn, "DATA")
	expect(t, read, "354")
	send(t, conn, "From: <ceo@bank.example>\r\nSubject: hi\r\n\r\nbody\r\n.")
	expect(t, read, "550 5.7.1")
	entries, err := queue.ListAll(context.Background())
	if err != nil || len(entries) != 3 {
		t.Fatalf("queue: %v, %d entries, want 3", err, len(entries))
	}
}

// RFC 6531 3.2, RFC 8616: the U-label and A-label forms of the account's domain are the account,
// in MAIL FROM and in the header (RFC 6409 6.1, 6.3).
// Spellings that fold together cannot be two accounts: TestCanonicalAccountsCollide.
// Before: 550 5.7.1 for the U-label form; then queued with the client's spelling as return path.
func TestRFC6531SenderIsCanonical(t *testing.T) {
	t.Parallel()
	conn, read, queue := submissionSessionAs(t, func(ctx context.Context, dir *directory.Local) (string, string) {
		dom, err := dir.LookupDomain(ctx, "localhost")
		if err != nil {
			t.Fatal(err)
		}
		idn, err := dir.CreateDomain(ctx, dom.TenantID, "bücher.example")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := dir.CreateAccount(ctx, idn.ID, "bob", "secret-bob"); err != nil {
			t.Fatal(err)
		}
		return "bob@xn--bcher-kva.example", "secret-bob"
	})
	for _, st := range []struct{ mail, from, want string }{
		{"MAIL FROM:<bob@bücher.example> SMTPUTF8", "<bob@bücher.example>", "250"},
		{"MAIL FROM:<BOB@xn--bcher-kva.example>", "<bob@BÜCHER.example>", "250"},
		{"MAIL FROM:<bob@xn--bcher-kva.example>", "<bob@bucher.example>", "550 5.7.1"},
	} {
		send(t, conn, st.mail)
		expect(t, read, "250")
		send(t, conn, "RCPT TO:<carol@example.org>")
		expect(t, read, "250")
		send(t, conn, "DATA")
		expect(t, read, "354")
		send(t, conn, "From: "+st.from+"\r\nTo: <carol@example.org>\r\nSubject: hi\r\n\r\nbody\r\n.")
		expect(t, read, st.want)
	}
	// The envelope carries the account address, not the client's spelling of it.
	entries, err := queue.ListAll(context.Background())
	if err != nil || len(entries) != 2 {
		t.Fatalf("queue: %v, %d entries, want 2", err, len(entries))
	}
	for _, e := range entries {
		if e.Msg.ReturnPath != "bob@xn--bcher-kva.example" {
			t.Errorf("return path %q", e.Msg.ReturnPath)
		}
	}
}
