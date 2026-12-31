package imap_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BeaverMail/beavermaild/internal/directory"
	"github.com/BeaverMail/beavermaild/internal/imap"
	"github.com/BeaverMail/beavermaild/internal/log"
	"github.com/BeaverMail/beavermaild/internal/mail"
	"github.com/BeaverMail/beavermaild/internal/storage"
	"github.com/BeaverMail/beavermaild/internal/storage/blob"
	"github.com/BeaverMail/beavermaild/internal/storage/sqlite"
)

// goneStore fails the read of one mailbox record with the error in fail, once set: storage.ErrNotFound
// is a folder deleted by another session after LIST read the names.
type goneStore struct {
	storage.Store
	key  []byte
	fail atomic.Pointer[error]
}

func (g *goneStore) Get(ctx context.Context, key []byte) ([]byte, error) {
	if err := g.fail.Load(); err != nil && bytes.Equal(key, g.key) {
		return nil, *err
	}
	return g.Store.Get(ctx, key)
}

// RFC 5819 (LIST-STATUS) and RFC 8438 (STATUS=SIZE).
func TestRFC5819ListStatus(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := sqlite.Open(ctx, "file:"+t.TempDir()+"/store.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store := &goneStore{Store: db}
	dir := directory.NewLocal(store)
	acc, err := directory.SeedDev(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	inbox := mail.NewInbox(store, blob.NewFS(t.TempDir()+"/blobs"))
	// Stored with LF, RFC822.SIZE counts CRLF: 17 and 19 octets.
	for _, m := range []string{"Subject: a\n\nb\n", "Subject: a\r\n\r\nbcd\r\n"} {
		if _, err := inbox.Deliver(ctx, acc.ID, []byte(m)); err != nil {
			t.Fatal(err)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sctx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	go func() {
		_ = imap.NewServer(log.New("error"), ln.Addr().String(), dir, inbox, imap.Options{}).ServeListener(sctx, ln)
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	r := bufio.NewReader(c)
	expectPrefix(t, r, "* OK")
	n := 0
	run := func(line string) (out []string, tagged string) {
		t.Helper()
		n++
		tag := fmt.Sprintf("a%d", n)
		send(t, c, tag+" "+line)
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			l = strings.TrimRight(l, "\r\n")
			if after, ok := strings.CutPrefix(l, tag+" "); ok {
				return out, after
			}
			out = append(out, l)
		}
	}
	want := func(line string, lines ...string) {
		t.Helper()
		if got, tagged := run(line); !strings.HasPrefix(tagged, "OK") || !slices.Equal(got, lines) {
			t.Errorf("%s:\n got %q %q\nwant %q", line, got, tagged, lines)
		}
	}
	run("LOGIN alice@localhost beaver")
	if caps, _ := run("CAPABILITY"); !strings.Contains(caps[0], " LIST-STATUS ") || !strings.Contains(caps[0], " STATUS=SIZE ") {
		t.Errorf("capability: %q", caps)
	}
	for _, cmd := range []string{"CREATE P/Kid", "SUBSCRIBE P/Kid", "CREATE V/Kid", "DELETE V", "SUBSCRIBE Gone/x"} {
		run(cmd)
	}

	want("STATUS INBOX (SIZE MESSAGES)", "* STATUS INBOX (SIZE 36 MESSAGES 2)")
	want("STATUS P (SIZE)", `* STATUS "P" (SIZE 0)`)
	want("STATUS INBOX (MESSAGES MESSAGES messages)", "* STATUS INBOX (MESSAGES 2)")

	inboxList := `* LIST (\HasNoChildren) "/" INBOX`
	want(`LIST "" INBOX RETURN (STATUS (MESSAGES UNSEEN SIZE))`, inboxList, "* STATUS INBOX (MESSAGES 2 UNSEEN 2 SIZE 36)")
	want(`LIST "" INBOX return (children status (messages) special-use)`, inboxList, "* STATUS INBOX (MESSAGES 2)")
	// A missing parent has no STATUS; one listed only for its children has none either (3, second example).
	want(`LIST "" V RETURN (STATUS (MESSAGES))`, `* LIST (\HasChildren \NonExistent) "/" "V"`)
	want(`LIST (SUBSCRIBED RECURSIVEMATCH) "" P RETURN (STATUS (MESSAGES))`, `* LIST (\HasChildren) "/" "P" ("CHILDINFO" ("SUBSCRIBED"))`)
	want(`LIST (SUBSCRIBED) "" P/Kid RETURN (STATUS (MESSAGES))`,
		`* LIST (\HasNoChildren \Subscribed) "/" "P/Kid"`, `* STATUS "P/Kid" (MESSAGES 0)`)

	for _, ret := range []string{"(STATUS)", "(STATUS ())", "(STATUS MESSAGES)", "(STATUS (FOO))", "(STATUS (MESSAGES)", "(STATUS (MESSAGES)) x", "((STATUS (MESSAGES)))", "STATUS (MESSAGES)"} {
		if _, tagged := run(`LIST "" INBOX RETURN ` + ret); !strings.HasPrefix(tagged, "BAD") {
			t.Errorf("RETURN %s: %q, want BAD", ret, tagged)
		}
	}

	run("SELECT INBOX")
	want("FETCH 1:2 (RFC822.SIZE)", "* 1 FETCH (RFC822.SIZE 17)", "* 2 FETCH (RFC822.SIZE 19)")
	// HIGHESTMODSEQ enables CONDSTORE as in STATUS (RFC 7162 3.1): FETCH then has MODSEQ.
	if got, _ := run(`LIST "" INBOX RETURN (STATUS (HIGHESTMODSEQ))`); len(got) != 3 || !strings.HasPrefix(got[0], "* OK [HIGHESTMODSEQ") {
		t.Errorf("HIGHESTMODSEQ with a mailbox selected: %q", got)
	}

	// Deleted between LIST and STATUS: \Noselect and no STATUS (5819 2).
	kid, err := inbox.ResolveMailbox(ctx, acc.ID, "P/Kid")
	if err != nil {
		t.Fatal(err)
	}
	store.key = storage.AppendKey(nil, storage.SubspaceMail, acc.ID, kid.ID, byte(storage.CollectionMailbox), nil)
	store.fail.Store(&storage.ErrNotFound)
	want(`LIST "" P/Kid RETURN (STATUS (MESSAGES))`, `* LIST (\HasNoChildren \Noselect) "/" "P/Kid"`)

	// A folder that cannot be read loses its STATUS only: LIST ends with OK and the session goes on (5819 2).
	damaged := errors.New("damaged record")
	store.fail.Store(&damaged)
	want(`LIST "" (P/Kid P) RETURN (STATUS (MESSAGES))`,
		`* LIST (\HasChildren) "/" "P"`, `* STATUS "P" (MESSAGES 0)`, `* LIST (\HasNoChildren) "/" "P/Kid"`)
	for err, no := range map[error]string{damaged: "NO mailbox status not available", storage.ErrNotFound: "NO mailbox does not exist"} {
		store.fail.Store(&err)
		if got, tagged := run("STATUS P/Kid (MESSAGES)"); len(got) != 0 || tagged != no {
			t.Errorf("STATUS, %v: %q %q", err, got, tagged)
		}
	}
	want("NOOP")
}
