package imap_test

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/BeaverMail/beavermaild/internal/mail"
)

// RFC 3501 9: a mailbox name is the whole argument. "DELETE Old Mail", not quoted, removed the folder Old.
func TestMailboxNameIsWholeArgument(t *testing.T) {
	t.Parallel()
	ctx, accID, inbox, ln, cleanup := startIMAPTestServer(t)
	defer cleanup()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	r := bufio.NewReader(c)
	run := func(line string) string {
		t.Helper()
		send(t, c, "a "+line)
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if after, ok := strings.CutPrefix(l, "a "); ok {
				return after
			}
		}
	}
	run("LOGIN alice@localhost beaver")
	for _, tc := range []struct{ line, want string }{
		{"CREATE Old", "OK"}, {`CREATE "Old Mail"`, "OK"},
		{"DELETE Old Mail", "BAD"}, {`DELETE "Old" Mail`, "BAD"}, {`DELETE "Old"Mail`, "BAD"},
		{"CREATE New Mail", "BAD"}, {`CREATE New (USE (\Archive))`, "BAD"},
		{"SUBSCRIBE Old Mail", "BAD"}, {"UNSUBSCRIBE Old Mail", "BAD"},
		{"SELECT Old Mail", "BAD"}, {"EXAMINE Old Mail", "BAD"}, {"SELECT Old Mail (CONDSTORE)", "BAD"},
		{"STATUS Old Mail (MESSAGES)", "BAD"}, {"RENAME Old Mail New", "BAD"},
		{"SELECT Old (CONDSTORE)", "OK"}, {`SELECT "Old Mail" (CONDSTORE)`, "OK"}, {`EXAMINE "Old Mail"`, "OK"},
		{"DELETE", "BAD"},
		// Parentheses of the name are not SELECT parameters, whatever form the name has.
		{`CREATE "Mail (old)"`, "OK"}, {"SELECT {10+}\r\nMail (old)", "OK"}, {"EXAMINE {10+}\r\nMail (old) (CONDSTORE)", "OK"},
		{`SELECT "Mail (old)" (CONDSTORE)`, "OK"}, {"SELECT {10+}\r\nMail (old) (FOO)", "BAD"}, {"SELECT Mail (old)", "BAD"},
		{"SELECT Old (CONDSTORE) x", "BAD"}, {"SELECT Old (CONDSTORE", "BAD"}, {"SELECT", "BAD"},
	} {
		if got := run(tc.line); !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s: %q, want %s", tc.line, got, tc.want)
		}
	}
	for _, name := range []string{"Old", "Old Mail"} {
		if _, err := inbox.ResolveMailbox(ctx, accID, name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := inbox.ResolveMailbox(ctx, accID, "New"); err == nil {
		t.Error("New was created")
	}
	if got := run(`DELETE "Old Mail"`); !strings.HasPrefix(got, "OK") {
		t.Errorf("quoted name: %q", got)
	}
}

// RFC 3501 6.3.1: after a SELECT that fails no mailbox is selected. A refused name left the previous one
// open, and the STORE and EXPUNGE that followed removed its messages.
func TestRefusedSelectClosesMailbox(t *testing.T) {
	t.Parallel()
	ctx, accID, inbox, ln, cleanup := startIMAPTestServer(t)
	defer cleanup()
	if _, err := inbox.Deliver(ctx, accID, []byte("Subject: a\r\n\r\nb\r\n")); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	r := bufio.NewReader(c)
	run := func(line string) (untagged, tagged string) {
		t.Helper()
		send(t, c, "a "+line)
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if after, ok := strings.CutPrefix(l, "a "); ok {
				return untagged, after
			}
			untagged += l
		}
	}
	run("LOGIN alice@localhost beaver")
	for _, tc := range []struct{ line, want string }{
		{`SELECT ""`, "NO"}, {"EXAMINE \"a\x01b\"", "NO"}, {"SELECT Old Mail", "BAD"}, {"SELECT INBOX (FOO)", "BAD"}, {"SELECT", "BAD"},
	} {
		if _, got := run("SELECT INBOX"); !strings.HasPrefix(got, "OK") {
			t.Fatal(got)
		}
		if lines, got := run(tc.line); !strings.HasPrefix(got, tc.want) || lines != "* OK [CLOSED] Previous mailbox closed\r\n" {
			t.Errorf("%s: %q %q", tc.line, lines, got)
		}
		for _, line := range []string{`STORE 1 +FLAGS (\Deleted)`, "EXPUNGE"} {
			if _, got := run(line); strings.HasPrefix(got, "OK") {
				t.Errorf("%s after %s: %q", line, tc.line, got)
			}
		}
		if lines, _ := run(tc.line); lines != "" {
			t.Errorf("%s with nothing selected: %q", tc.line, lines)
		}
	}
	if msgs, err := inbox.List(ctx, accID, mail.InboxMailboxID); err != nil || len(msgs) != 1 {
		t.Errorf("INBOX: %d messages, %v", len(msgs), err)
	}
}
