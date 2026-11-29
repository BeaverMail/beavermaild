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

func TestSMTPEHLONoStubExtensions(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := sqlite.Open(ctx, "file:"+t.TempDir()+"/store.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	dir := directory.NewLocal(store)
	blobs := blob.NewFS(t.TempDir() + "/blobs")
	inbox := mail.NewInbox(store, blobs)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := smtp.NewServer(log.New("error"), ln.Addr().String(), dir, inbox, nil, "", "", smtp.Options{})
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { _ = srv.ServeListener(sctx, ln) }()
	time.Sleep(20 * time.Millisecond)

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	read := bufio.NewReader(conn)
	expect(t, read, "220")
	send(t, conn, "EHLO test")
	forbidden := []string{
		"BINARYMIME",
		"REQUIRETLS",
		"FUTURERELEASE",
		"DELIVER BY",
		"MT-PRIORITY",
		"NO-SOLICITING",
	}
	for {
		line, err := read.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range forbidden {
			if len(line) >= 4 && strings.HasPrefix(line[4:], bad) { // last EHLO line uses "250 "
				t.Fatalf("unexpected EHLO line %q", strings.TrimSpace(line))
			}
		}
		if len(line) >= 4 && line[:4] == "250 " {
			break
		}
	}
}

func TestSMTPVRFYDisabledByDefault(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := sqlite.Open(ctx, "file:"+t.TempDir()+"/store.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	dir := directory.NewLocal(store)
	blobs := blob.NewFS(t.TempDir() + "/blobs")
	inbox := mail.NewInbox(store, blobs)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := smtp.NewServer(log.New("error"), ln.Addr().String(), dir, inbox, nil, "", "", smtp.Options{})
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { _ = srv.ServeListener(sctx, ln) }()
	time.Sleep(20 * time.Millisecond)

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	read := bufio.NewReader(conn)
	expect(t, read, "220")
	send(t, conn, "EHLO test")
	skipEHLO(t, read)
	send(t, conn, "VRFY alice@localhost")
	expect(t, read, "252")
}

func TestSMTPVRFYEnabled(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := sqlite.Open(ctx, "file:"+t.TempDir()+"/store.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	dir := directory.NewLocal(store)
	alice, err := directory.SeedDev(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dir.CreateAlias(ctx, "localhost", "team", []string{"alice@localhost"}); err != nil {
		t.Fatal(err)
	}
	bob, err := dir.CreateAccountRole(ctx, alice.DomainID, "bob", "pw", directory.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dir.CreateAlias(ctx, "localhost", "idle", []string{"bob@localhost"}); err != nil {
		t.Fatal(err)
	}
	if err := dir.SetActive(ctx, bob.ID, false); err != nil {
		t.Fatal(err)
	}
	blobs := blob.NewFS(t.TempDir() + "/blobs")
	inbox := mail.NewInbox(store, blobs)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := smtp.NewServer(log.New("error"), ln.Addr().String(), dir, inbox, nil, "", "", smtp.Options{VRFYEnabled: true})
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { _ = srv.ServeListener(sctx, ln) }()
	time.Sleep(20 * time.Millisecond)

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	read := bufio.NewReader(conn)
	expect(t, read, "220")
	send(t, conn, "EHLO test")
	var sawVRFY bool
	for {
		line, err := read.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if len(line) >= 4 && strings.HasPrefix(line[4:], "VRFY") {
			sawVRFY = true
		}
		if len(line) >= 4 && line[:4] == "250 " {
			break
		}
	}
	if !sawVRFY {
		t.Fatal("EHLO missing VRFY")
	}
	send(t, conn, "VRFY alice@localhost")
	expect(t, read, "250 2.1.5")
	send(t, conn, "VRFY nobody@localhost")
	expect(t, read, "550 5.1.1")
	// RFC 5321 7.3: an alias RCPT accepts verifies too. Before: 550, from a lookup of mailboxes only.
	send(t, conn, "VRFY team@localhost")
	expect(t, read, "250 2.1.5 <team@localhost>")
	send(t, conn, "VRFY postmaster@localhost") // no mailbox: the admins take it (4.5.1), as on RCPT
	expect(t, read, "250 2.1.5 <postmaster@localhost>")
	send(t, conn, "VRFY idle@localhost") // an alias of inactive accounts only: as RCPT
	expect(t, read, "550 5.1.1 User inactive")
	// RFC 6531 3.7.4.2: the SMTPUTF8 parameter is accepted; a UTF-8 mailbox needs it (550 5.6.8).
	for _, st := range []struct{ send, want string }{
		{"VRFY <alice@localhost> SMTPUTF8", "250 2.1.5 <alice@localhost>"},
		{"VRFY <δοκιμή@localhost>", "550 5.6.8"},
		{"VRFY <δοκιμή@localhost> smtputf8", "550 5.1.1"},
	} {
		send(t, conn, st.send)
		expect(t, read, st.want)
	}
	// A catch-all takes any address of its domain, so VRFY verifies any (RFC 5321 7.3, as RCPT).
	if _, err := dir.UpdateDomainWithOpts(ctx, "localhost", directory.DomainCreateOpts{CatchAllLocal: "alice"}); err != nil {
		t.Fatal(err)
	}
	send(t, conn, "VRFY nobody@localhost")
	expect(t, read, "250 2.1.5 <nobody@localhost>")
}

func TestSMTPRejectFutureReleaseHold(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := sqlite.Open(ctx, "file:"+t.TempDir()+"/store.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	dir := directory.NewLocal(store)
	blobs := blob.NewFS(t.TempDir() + "/blobs")
	inbox := mail.NewInbox(store, blobs)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := smtp.NewServer(log.New("error"), ln.Addr().String(), dir, inbox, nil, "", "", smtp.Options{})
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { _ = srv.ServeListener(sctx, ln) }()
	time.Sleep(20 * time.Millisecond)

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	read := bufio.NewReader(conn)
	expect(t, read, "220")
	send(t, conn, "EHLO test")
	skipEHLO(t, read)
	send(t, conn, "MAIL FROM:<sender@example.com> HOLD=20260101000000")
	expect(t, read, "555 5.5.4")
}

func TestSMTPRejectDeliverBy(t *testing.T) {
	t.Parallel()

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
	certFile, keyFile := tlstest.WritePEM(t, t.TempDir(), []string{"localhost"})
	certs, err := tlsload.Load(certFile, keyFile, "1.2")
	if err != nil {
		t.Fatal(err)
	}

	blobs := blob.NewFS(t.TempDir() + "/blobs")
	inbox := mail.NewInbox(store, blobs)
	queue := mail.NewQueue(store, blobs)

	tlsLn, err := certs.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := smtp.NewServer(log.New("error"), "127.0.0.1:0", dir, inbox, queue, "", "", smtp.Options{Certs: certs})
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { _ = srv.ServeSubmissionListener(sctx, tlsLn, true) }()
	time.Sleep(20 * time.Millisecond)

	conn, err := tlsload.DialTestClient(tlsLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	read := bufio.NewReader(conn)
	expect(t, read, "220")
	send(t, conn, "EHLO test")
	skipEHLO(t, read)
	send(t, conn, "AUTH PLAIN "+plainCred("alice@localhost", directory.SeedPassword()))
	expect(t, read, "235")
	send(t, conn, "MAIL FROM:<alice@localhost>")
	expect(t, read, "250")
	send(t, conn, "RCPT TO:<remote@example.com> BY=20260101000000")
	expect(t, read, "555 5.5.4")
}

func TestSMTPBody8BitMIMEQueued(t *testing.T) {
	t.Parallel()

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
	certFile, keyFile := tlstest.WritePEM(t, t.TempDir(), []string{"localhost"})
	certs, err := tlsload.Load(certFile, keyFile, "1.2")
	if err != nil {
		t.Fatal(err)
	}

	blobs := blob.NewFS(t.TempDir() + "/blobs")
	inbox := mail.NewInbox(store, blobs)
	queue := mail.NewQueue(store, blobs)

	tlsLn, err := certs.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := smtp.NewServer(log.New("error"), "127.0.0.1:0", dir, inbox, queue, "", "", smtp.Options{Certs: certs})
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { _ = srv.ServeSubmissionListener(sctx, tlsLn, true) }()
	time.Sleep(20 * time.Millisecond)

	conn, err := tlsload.DialTestClient(tlsLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	read := bufio.NewReader(conn)
	expect(t, read, "220")
	send(t, conn, "EHLO test")
	skipEHLO(t, read)
	send(t, conn, "AUTH PLAIN "+plainCred("alice@localhost", directory.SeedPassword()))
	expect(t, read, "235")
	send(t, conn, "MAIL FROM:<alice@localhost> BODY=8BITMIME")
	expect(t, read, "250")
	send(t, conn, "RCPT TO:<remote@example.com>")
	expect(t, read, "250")
	send(t, conn, "DATA")
	expect(t, read, "354")
	send(t, conn, "From: <alice@localhost>")
	send(t, conn, "Subject: eight")
	send(t, conn, "")
	send(t, conn, "café")
	send(t, conn, ".")
	expect(t, read, "250")

	all, err := queue.ListAll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].Msg.Body != "8BITMIME" {
		t.Fatalf("queue body %q entries %d", all[0].Msg.Body, len(all))
	}
}
