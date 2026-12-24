package smtp_test

import (
	"bufio"
	"context"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/BeaverMail/beavermaild/internal/directory"
	"github.com/BeaverMail/beavermaild/internal/log"
	"github.com/BeaverMail/beavermaild/internal/mail"
	"github.com/BeaverMail/beavermaild/internal/mailauth"
	"github.com/BeaverMail/beavermaild/internal/smtp"
)

// RFC 3461 4: ENVID and ORCPT are xtext decoding to printable ASCII (ENVID up to 100 characters),
// RET/ENVID/NOTIFY/ORCPT appear at most once, NOTIFY has a value. Anything else gets 501.
func TestRFC3461Parameters(t *testing.T) {
	t.Parallel()
	conn, read, _, _ := rfcDial(t, true)
	for _, st := range []struct{ send, want string }{
		{"MAIL FROM:<x@example.org> RET=FULL RET=HDRS", "501"},
		{"MAIL FROM:<x@example.org> ENVID=a ENVID=b", "501"},
		{"MAIL FROM:<x@example.org> ENVID=" + strings.Repeat("A", 101), "501"},
		{"MAIL FROM:<x@example.org> ENVID=env+0D+0AInjected:+20x", "501"},
		{"MAIL FROM:<x@example.org> ENVID=bad+zz", "501"},
		{"MAIL FROM:<x@example.org> RET=HDRS ENVID=" + strings.Repeat("A", 100), "250"},
		{"RCPT TO:<alice@localhost> NOTIFY=SUCCESS NOTIFY=NEVER", "501"},
		{"RCPT TO:<alice@localhost> NOTIFY=", "501"},
		{"RCPT TO:<alice@localhost> ORCPT=rfc822;a+0D+0AX:+20y", "501"},
		{"RCPT TO:<alice@localhost> ORCPT=no-type-separator", "501"},
		{"RCPT TO:<alice@localhost> ORCPT=rfc822;a@example.org ORCPT=rfc822;b@example.org", "501"},
		{"RCPT TO:<alice@localhost> NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;alice+40localhost", "250"},
	} {
		send(t, conn, st.send)
		expect(t, read, st.want)
	}
}

// RFC 3461 5.2.3 (a): a local delivery with NOTIFY=SUCCESS gets a "delivered" DSN, sent with the
// server's name and the ENVID and ORCPT decoded (6.3). RFC 3461 8, RFC 6533 7: only when the return
// path's SPF passes, or a forged one would get the message's header fields.
func TestRFC3461LocalSuccessDSN(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		policy string
		dsn    bool
	}{{"v=spf1 +all", true}, {"v=spf1 -all", false}} {
		conn, read, inbox, dir := spfDial(t, tc.policy)
		for _, st := range []struct{ send, want string }{
			{"MAIL FROM:<bob@example.org> ENVID=job+2D42", "250"},
			{"RCPT TO:<alice@localhost> NOTIFY=SUCCESS ORCPT=rfc822;Alice+40localhost", "250"},
			{"DATA", "354"},
			{"From: sender@example.com\r\nSubject: hi\r\n\r\nbody\r\n.", "250"},
		} {
			send(t, conn, st.send)
			expect(t, read, st.want)
		}
		ctx := context.Background()
		acc, _, err := dir.ResolveEmail(ctx, "bob@example.org")
		if err != nil {
			t.Fatal(err)
		}
		msgs, err := inbox.List(ctx, acc.ID, mail.InboxMailboxID)
		if want := map[bool]int{true: 1, false: 0}[tc.dsn]; err != nil || len(msgs) != want {
			t.Fatalf("%s: want %d DSN, got %d (%v)", tc.policy, want, len(msgs), err)
		}
		if !tc.dsn {
			continue
		}
		var dsn string
		for _, m := range msgs {
			raw, _ := inbox.LoadMessage(ctx, m.Meta)
			if strings.Contains(string(raw), "multipart/report") {
				dsn = string(raw)
			}
		}
		for _, want := range []string{"Action: delivered", "Reporting-MTA: dns; mx.example.net", "Original-Envelope-Id: job-42",
			"Original-Recipient: rfc822;Alice@localhost", "MAILER-DAEMON@mx.example.net"} {
			if !strings.Contains(dsn, want) {
				t.Fatalf("DSN lacks %q:\n%s", want, dsn)
			}
		}
	}
}

// spfDial is rfcDial with SPF on, every domain publishing policy, and bob@example.org hosted.
func spfDial(t *testing.T, policy string) (net.Conn, *bufio.Reader, *mail.Inbox, *directory.Local) {
	t.Helper()
	ctx := context.Background()
	_, inbox, dir := openSMTPTestStore(t, ctx)
	// The return path: a hosted FQDN (SPF gives "none" for a single label such as localhost).
	dom, err := dir.CreateDomain(ctx, directory.DefaultTenantID, "example.org")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dir.CreateAccount(ctx, dom.ID, "bob", "secret-pass-1"); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := smtp.NewServer(log.New("error"), ln.Addr().String(), dir, inbox, nil, "", "", smtp.Options{
		Hostname: "mx.example.net",
		MailAuth: mailauth.New(mailauth.Config{Enabled: true, SPFEnabled: true, SPFResolver: fixedSPF(policy)}),
	})
	sctx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	go func() { _ = srv.ServeListener(sctx, ln) }()
	time.Sleep(20 * time.Millisecond)
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	read := bufio.NewReader(conn)
	expect(t, read, "220")
	send(t, conn, "EHLO client.example")
	readEHLO(t, read, "")
	return conn, read, inbox, dir
}

// fixedSPF answers every TXT query with the same SPF policy.
type fixedSPF string

func (p fixedSPF) Resolve(_ context.Context, req *dns.Msg) (*dns.Msg, error) {
	resp := new(dns.Msg)
	resp.SetReply(req)
	if len(req.Question) > 0 && req.Question[0].Qtype == dns.TypeTXT {
		resp.Answer = append(resp.Answer, &dns.TXT{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
			Txt: []string{string(p)},
		})
	}
	return resp, nil
}

// fakeMX answers one transaction, offering DSN or not, and reports the MAIL and RCPT lines.
func fakeMX(t *testing.T, dsn bool) (string, <-chan [2]string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	lines := make(chan [2]string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		w := func(s string) { _, _ = c.Write([]byte(s)) }
		w("220 mx.test\r\n")
		var mailLine, rcptLine string
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			l = strings.TrimSpace(l)
			switch up := strings.ToUpper(l); {
			case strings.HasPrefix(up, "EHLO"):
				if dsn {
					w("250-mx.test\r\n250 DSN\r\n")
				} else {
					w("250 mx.test\r\n")
				}
			case strings.HasPrefix(up, "MAIL"):
				mailLine = l
				w("250 ok\r\n")
			case strings.HasPrefix(up, "RCPT"):
				rcptLine = l
				w("250 ok\r\n")
			case up == "DATA":
				w("354 go\r\n")
				for {
					d, err := r.ReadString('\n')
					if err != nil || strings.TrimSpace(d) == "." {
						break
					}
				}
				w("250 queued\r\n")
				lines <- [2]string{mailLine, rcptLine}
			case up == "QUIT":
				w("221 bye\r\n")
				return
			default:
				w("250 ok\r\n")
			}
		}
	}()
	return ln.Addr().String(), lines
}

// RFC 3461 5.2.1/5.2.2 (a): relaying to a server with DSN passes the received parameters
// unchanged, and only those; to one without DSN, none.
func TestRFC3461RelayParameters(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, offered := range []bool{true, false} {
		addr, lines := fakeMX(t, offered)
		d := &mail.RelayDSN{Ret: mail.RetHdrs, Envid: "job+2D42", Notify: mail.NotifyToStorage(mail.NotifySuccess | mail.NotifyFailure), Orcpt: "rfc822;Alice+40example.org"}
		if err := smtp.Send(ctx, addr, "a@example.org", "b@example.net", []byte("Subject: s\r\n\r\nx\r\n"), smtp.ClientOptions{DSN: d}); err != nil {
			t.Fatal(err)
		}
		got := <-lines
		withParams := strings.Contains(got[0], " RET=HDRS ENVID=job+2D42") && strings.Contains(got[1], " NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;Alice+40example.org")
		if withParams != offered || d.Passed != offered {
			t.Fatalf("DSN offered %v: MAIL %q RCPT %q passed %v", offered, got[0], got[1], d.Passed)
		}
	}
	// The same RelayDSN tried on a DSN server, then delivered by one without: not passed (MX fallback).
	d := &mail.RelayDSN{Notify: mail.NotifyToStorage(mail.NotifySuccess)}
	for _, offered := range []bool{true, false} {
		addr, lines := fakeMX(t, offered)
		if err := smtp.Send(ctx, addr, "a@example.org", "b@example.net", []byte("x\r\n"), smtp.ClientOptions{DSN: d}); err != nil {
			t.Fatal(err)
		}
		<-lines
	}
	if d.Passed {
		t.Fatal("Passed left over from an earlier server")
	}
	// Parameters not received are not added (5.2.1 (c)): no NOTIFY, no RET, no ENVID.
	addr, lines := fakeMX(t, true)
	if err := smtp.Send(ctx, addr, "a@example.org", "b@example.net", []byte("x\r\n"), smtp.ClientOptions{DSN: &mail.RelayDSN{}}); err != nil {
		t.Fatal(err)
	}
	if got := <-lines; strings.Contains(got[0]+got[1], "RET=") || strings.Contains(got[0]+got[1], "ENVID=") ||
		strings.Contains(got[0]+got[1], "NOTIFY=") || strings.Contains(got[0]+got[1], "ORCPT=") {
		t.Fatalf("parameters invented: %q %q", got[0], got[1])
	}
}

// RFC 3461 5.2.7.1: delivery to an alias's mailboxes is final, so NOTIFY=SUCCESS on the alias gets
// one "delivered" DSN. Before: one per target mailbox, identical.
func TestRFC3461AliasOneSuccessDSN(t *testing.T) {
	t.Parallel()
	conn, read, inbox, dir := spfDial(t, "v=spf1 +all")
	ctx := context.Background()
	dom, err := dir.LookupDomain(ctx, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dir.CreateAccount(ctx, dom.ID, "carol", "secret-pass-2"); err != nil {
		t.Fatal(err)
	}
	if _, err := dir.CreateAlias(ctx, "localhost", "team", []string{"alice@localhost", "carol@localhost"}); err != nil {
		t.Fatal(err)
	}
	for _, st := range []struct{ send, want string }{
		{"MAIL FROM:<bob@example.org>", "250"},
		{"RCPT TO:<team@localhost> NOTIFY=SUCCESS", "250"},
		{"DATA", "354"},
		{"From: bob@example.org\r\nSubject: hi\r\n\r\nbody\r\n.", "250"},
	} {
		send(t, conn, st.send)
		expect(t, read, st.want)
	}
	bob, _, err := dir.ResolveEmail(ctx, "bob@example.org")
	if err != nil {
		t.Fatal(err)
	}
	if msgs, err := inbox.List(ctx, bob.ID, mail.InboxMailboxID); err != nil || len(msgs) != 1 {
		t.Fatalf("want 1 DSN for the alias, got %d (%v)", len(msgs), err)
	}
}

// A full mailbox is refused at RCPT with 452 4.2.2, for that recipient only: the others get the
// message. Before: found at the end of DATA, it refused the message for every recipient.
func TestRCPTRefusesFullMailbox(t *testing.T) {
	t.Parallel()
	conn, read, inbox, dir := spfDial(t, "v=spf1 +all")
	ctx := context.Background()
	dom, err := dir.LookupDomain(ctx, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	carol, err := dir.CreateAccount(ctx, dom.ID, "carol", "secret-pass-2")
	if err != nil {
		t.Fatal(err)
	}
	alice, _, err := dir.ResolveEmail(ctx, "alice@localhost")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inbox.Deliver(ctx, alice.ID, []byte("Subject: old\r\n\r\nx\r\n")); err != nil {
		t.Fatal(err)
	}
	inbox.SetQuotaDefaults(mail.QuotaDefaults{Messages: 1, StorageBytes: 4096}) // alice is full, carol empty
	for _, st := range []struct{ send, want string }{
		{"MAIL FROM:<bob@example.org>", "250"},
		{"RCPT TO:<alice@localhost>", "452 4.2.2"},
		{"RCPT TO:<carol@localhost>", "250"},
		{"DATA", "354"},
		{"From: bob@example.org\r\nSubject: hi\r\n\r\nbody\r\n.", "250"},
		// RFC 1870 6.4: a declared SIZE over the whole quota never fits, so the refusal is permanent.
		{"MAIL FROM:<bob@example.org> SIZE=10000", "250"},
		{"RCPT TO:<carol@localhost>", "552 5.2.3"},
		{"RSET", "250"},
	} {
		send(t, conn, st.send)
		expect(t, read, st.want)
	}
	if msgs, err := inbox.List(ctx, carol.ID, mail.InboxMailboxID); err != nil || len(msgs) != 1 {
		t.Fatalf("carol has %d messages, want 1 (%v)", len(msgs), err)
	}
}

// RFC 5321 4.2.5: DATA has one reply for all recipients. When the message itself does not fit (no
// SIZE declared), it is refused for every local recipient before any copy is stored. Before: carol
// kept a copy under the 552, and a client that retried gave her two.
func TestLocalDeliveryAllOrNothingOnQuota(t *testing.T) {
	t.Parallel()
	conn, read, inbox, dir := spfDial(t, "v=spf1 +all")
	ctx := context.Background()
	dom, err := dir.LookupDomain(ctx, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	carol, err := dir.CreateAccount(ctx, dom.ID, "carol", "secret-pass-2")
	if err != nil {
		t.Fatal(err)
	}
	alice, _, err := dir.ResolveEmail(ctx, "alice@localhost")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inbox.Deliver(ctx, alice.ID, []byte("Subject: old\r\n\r\n"+strings.Repeat("x", 900)+"\r\n")); err != nil {
		t.Fatal(err)
	}
	inbox.SetQuotaDefaults(mail.QuotaDefaults{StorageBytes: 1024}) // alice has room for less than this message
	for _, st := range []struct{ send, want string }{
		{"MAIL FROM:<bob@example.org>", "250"},
		{"RCPT TO:<carol@localhost>", "250"},
		{"RCPT TO:<alice@localhost>", "250"},
		{"DATA", "354"},
		{"From: bob@example.org\r\nSubject: hi\r\n\r\n" + strings.Repeat("y", 300) + "\r\n.", "552 5.2.2"},
	} {
		send(t, conn, st.send)
		expect(t, read, st.want)
	}
	if msgs, err := inbox.List(ctx, carol.ID, mail.InboxMailboxID); err != nil || len(msgs) != 0 {
		t.Fatalf("carol has %d messages under a 552 (%v)", len(msgs), err)
	}
}

// Without SIZE a mailbox with no byte left is refused at RCPT, and full mailboxes are not client
// errors: before, the 21st closed the session (MaxErrors) and no other recipient got the message.
func TestRCPTFullMailboxesKeepSession(t *testing.T) {
	t.Parallel()
	conn, read, inbox, dir := spfDial(t, "v=spf1 +all")
	ctx := context.Background()
	alice, _, err := dir.ResolveEmail(ctx, "alice@localhost")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inbox.Deliver(ctx, alice.ID, []byte("Subject: old\r\n\r\nx\r\n")); err != nil {
		t.Fatal(err)
	}
	st, err := inbox.QuotaStatus(ctx, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := inbox.SetQuotaLimits(ctx, alice.ID, &st.StorageUsed, nil); err != nil {
		t.Fatal(err)
	}
	cmd := func(line, want string) {
		t.Helper()
		send(t, conn, line)
		expect(t, read, want)
	}
	cmd("MAIL FROM:<x@example.org>", "250")
	for range smtp.MaxErrors + 5 {
		cmd("RCPT TO:<alice@localhost>", "452 4.2.2")
	}
	cmd("RCPT TO:<bob@example.org>", "250")
	cmd("DATA", "354")
	cmd("From: x@example.org\r\nSubject: hi\r\n\r\nbody\r\n.", "250")
	// They count toward MaxRecipients, so a client cannot repeat them forever.
	cmd("MAIL FROM:<x@example.org>", "250")
	for range smtp.MaxRecipients {
		cmd("RCPT TO:<alice@localhost>", "452 4.2.2")
	}
	cmd("RCPT TO:<alice@localhost>", "452 4.5.3")
}

// The copies of one message count together against the tenant's cap, at RCPT (SIZE) and after DATA
// (no SIZE). Before: each mailbox was checked alone, and two of three kept a copy under the 552.
// The tenant's usage, a read of all its accounts, is taken once per transaction, not per RCPT.
func TestTenantCapCountsEveryCopy(t *testing.T) {
	t.Parallel()
	conn, read, inbox, dir := spfDial(t, "v=spf1 +all")
	ctx := context.Background()
	tenant, err := dir.CreateTenant(ctx, "capped", "", 5000)
	if err != nil {
		t.Fatal(err)
	}
	dom, err := dir.CreateDomain(ctx, tenant.ID, "capped.example")
	if err != nil {
		t.Fatal(err)
	}
	var ids []uint32
	for _, name := range []string{"u0", "u1", "u2"} {
		acc, err := dir.CreateAccount(ctx, dom.ID, name, "secret-pass-3")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, acc.ID)
	}
	var scans atomic.Int32
	inbox.SetTenantStorageCapFunc(func(ctx context.Context, id uint32) (uint64, []uint32, error) {
		scans.Add(1)
		return dir.TenantStorageCap(ctx, id)
	})
	cmd := func(line, want string) {
		t.Helper()
		send(t, conn, line)
		expect(t, read, want)
	}
	copies := func() (n []int) {
		t.Helper()
		for _, id := range ids {
			msgs, err := inbox.List(ctx, id, mail.InboxMailboxID)
			if err != nil {
				t.Fatal(err)
			}
			n = append(n, len(msgs))
		}
		return n
	}
	body := "From: x@example.org\r\nSubject: hi\r\n\r\n" + strings.Repeat(strings.Repeat("y", 70)+"\r\n", 28) + "."

	cmd("MAIL FROM:<x@example.org>", "250")
	for _, u := range []string{"u0", "u1", "u2"} {
		cmd("RCPT TO:<"+u+"@capped.example>", "250")
	}
	cmd("DATA", "354")
	cmd(body, "552 5.2.2")
	if got := copies(); !slices.Equal(got, []int{0, 0, 0}) {
		t.Fatalf("copies %v under a 552", got)
	}

	scans.Store(0)
	cmd("MAIL FROM:<x@example.org> SIZE=2400", "250")
	cmd("RCPT TO:<u0@capped.example>", "250")
	for range 10 {
		cmd("RCPT TO:<u0@capped.example>", "250") // repeated: nothing to check, nothing more reserved
	}
	cmd("RCPT TO:<u1@capped.example>", "250")
	cmd("RCPT TO:<u2@capped.example>", "452 4.2.2")
	if n := scans.Load(); n != 1 {
		t.Fatalf("tenant usage read %d times for 13 RCPT, want 1", n)
	}
	cmd("DATA", "354")
	cmd(body, "250")
	if got := copies(); !slices.Equal(got, []int{1, 1, 0}) {
		t.Fatalf("copies %v, want u0 and u1", got)
	}
}
