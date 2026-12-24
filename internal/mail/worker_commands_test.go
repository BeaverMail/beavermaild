package mail_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BeaverMail/beavermaild/internal/directory"
	"github.com/BeaverMail/beavermaild/internal/log"
	"github.com/BeaverMail/beavermaild/internal/mail"
	"github.com/BeaverMail/beavermaild/internal/storage"
	"github.com/BeaverMail/beavermaild/internal/storage/blob"
	"github.com/BeaverMail/beavermaild/internal/storage/sqlite"
)

// scriptRemote asks answer for the outcome of each delivery, and records the ones it accepted.
type scriptRemote struct {
	answer func(to string) error
	tried  []string
	got    []string
}

func (r *scriptRemote) DeliverRemote(_ context.Context, _, to string, _ *mail.Outbound, _ *mail.RelayDSN) (mail.RemoteReply, error) {
	r.tried = append(r.tried, to)
	if r.answer != nil {
		if err := r.answer(to); err != nil {
			return mail.RemoteReply{}, err
		}
	}
	r.got = append(r.got, to)
	return mail.RemoteReply{Reply: "250 ok"}, nil
}

// getHookStore calls after once, when a Get has read its value but not yet returned.
type getHookStore struct {
	storage.Store
	after func()
}

func (s *getHookStore) Get(ctx context.Context, key []byte) ([]byte, error) {
	v, err := s.Store.Get(ctx, key)
	if after := s.after; after != nil {
		s.after = nil
		after()
	}
	return v, err
}

// commandEnv is a queue with one message for to, and its worker.
func commandEnv(t *testing.T, to ...string) (storage.Store, *blob.FS, *mail.Queue, uint32, *scriptRemote, *mail.Worker) {
	t.Helper()
	ctx := context.Background()
	store, err := sqlite.Open(ctx, "file:"+t.TempDir()+"/store.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	blobs := blob.NewFS(t.TempDir() + "/blobs")
	q := mail.NewQueue(store, blobs)
	id, err := q.Enqueue(ctx, "a@example.net", to, []byte("Subject: s\r\n\r\nx\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	policy := mail.DefaultQueuePolicy()
	policy.RetryIntervals = []time.Duration{0} // the next pass retries
	remote := &scriptRemote{}
	return store, blobs, q, id, remote, mail.NewWorker(log.New("error"), q, mail.NewInbox(store, blobs), directory.NewLocal(store), remote, nil, policy)
}

// A command given during a delivery stands: it stops the next recipients and the retries.
func TestQueueCommandDuringDelivery(t *testing.T) {
	t.Parallel()
	for name, failure := range map[string]error{"temporary failure": errors.New("451 later"), "accepted": nil} {
		for _, cancel := range []bool{false, true} {
			ctx := context.Background()
			_, _, q, id, remote, w := commandEnv(t, "x@one.example", "y@two.example")
			command := q.Hold
			if cancel {
				command = q.Cancel
			}
			remote.answer = func(string) error {
				if err := command(ctx, id); err != nil {
					t.Error(err)
				}
				return failure
			}
			w.ProcessOnce(ctx)
			w.ProcessOnce(ctx)
			if !slices.Equal(remote.tried, []string{"x@one.example"}) {
				t.Errorf("%s, cancel %v: tried %v after the command", name, cancel, remote.tried)
			}
			e, err := q.Get(ctx, id)
			if cancel {
				if !errors.Is(err, storage.ErrNotFound) {
					t.Errorf("%s: the canceled message is back (%v)", name, err)
				}
				continue
			}
			if err != nil || !mail.IsHeld(e.Msg) {
				t.Errorf("%s: no longer held (%v)", name, err)
			}
			// Released, it goes to those who do not have it.
			remote.answer = nil
			if err := q.Unhold(ctx, id); err != nil {
				t.Fatal(err)
			}
			w.ProcessOnce(ctx)
			slices.Sort(remote.got)
			if !slices.Equal(remote.got, []string{"x@one.example", "y@two.example"}) {
				t.Errorf("%s: delivered to %v", name, remote.got)
			}
		}
	}
}

// A command that read the message before its delivery ended does not make it pending again.
func TestQueueCommandAsDeliveryEnds(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, retry := range []bool{true, false} {
		store, blobs, q, id, remote, w := commandEnv(t, "x@one.example")
		admin := mail.NewQueue(&getHookStore{Store: store, after: func() { w.ProcessOnce(ctx) }}, blobs)
		if retry {
			if err := admin.RetryNow(ctx, id, ""); !errors.Is(err, storage.ErrNotFound) {
				t.Errorf("retry of a delivered message: %v", err)
			}
		} else if err := admin.Hold(ctx, id); err != nil {
			t.Fatal(err)
		}
		if err := q.Unhold(ctx, id); err != nil {
			t.Fatal(err)
		}
		w.ProcessOnce(ctx)
		if len(remote.got) != 1 {
			t.Errorf("retry %v: delivered %d times, want once", retry, len(remote.got))
		}
	}
}

// After a stop, only the recipients who do not have the message get it.
func TestWorkerShutdownKeepsOutcomes(t *testing.T) {
	t.Parallel()
	for name, last := range map[string]error{"cut": context.Canceled, "accepted": nil} {
		store, blobs, q, id, remote, _ := commandEnv(t, "x@one.example", "y@two.example")
		policy := mail.DefaultQueuePolicy()
		policy.DelayNotifyAfter = 0 // a failed attempt is notified at once
		w := mail.NewWorker(log.New("error"), q, mail.NewInbox(store, blobs), directory.NewLocal(store), remote, nil, policy)
		ctx, stop := context.WithCancel(context.Background())
		remote.answer = func(to string) error {
			if to == "x@one.example" {
				return nil
			}
			stop()
			return last
		}
		w.ProcessOnce(ctx)
		if last != nil { // the stop is not a failed attempt
			if e, err := q.Get(context.Background(), id); err != nil || e.Msg.Recipients[1].Retry != 0 {
				t.Errorf("%s: %+v, %v", name, e.Msg.Recipients, err)
			}
		}
		if !slices.Equal(remote.tried, []string{"x@one.example", "y@two.example"}) {
			t.Errorf("%s: tried %v, want no notification of the stop", name, remote.tried)
		}
		remote.answer = nil
		w.ProcessOnce(context.Background()) // restarted
		if !slices.Equal(remote.got, []string{"x@one.example", "y@two.example"}) {
			t.Errorf("%s: delivered to %v, want each once", name, remote.got)
		}
	}
}

// limitedStore refuses writes, as with a full disk, after the first left ones; negative: no limit.
type limitedStore struct {
	storage.Store
	left int
}

func (s *limitedStore) Commit(ctx context.Context, b *storage.Batch) error {
	if s.left == 0 {
		return errors.New("database or disk is full")
	}
	s.left--
	return s.Store.Commit(ctx, b)
}

// Without a store to write the outcome to, nothing is sent: it would go out again at every pass.
func TestWorkerSendsNothingWhenStoreIsFull(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, c := range []struct {
		name          string
		writes        int // that still succeed
		expired       bool
		during, after int // copies sent while the disk is full, and in all once there is space
	}{
		{"full", 0, false, 0, 1},
		{"full once sent", 1, false, 1, 1}, // the next one waits for its retry time
		{"expired", 0, true, 0, 1},         // the notice
	} {
		db, blobs, _, id, remote, _ := commandEnv(t, "x@one.example")
		store := &limitedStore{Store: db, left: -1}
		q := mail.NewQueue(store, blobs)
		policy := mail.DefaultQueuePolicy()
		w := mail.NewWorker(log.New("error"), q, mail.NewInbox(store, blobs), directory.NewLocal(store), remote, nil, policy)
		if c.expired {
			if _, err := q.Update(ctx, id, func(m *storage.QueueMessage) error {
				m.Created = uint64(time.Now().Add(-policy.MaxLifetime - time.Hour).Unix())
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
		// The directory writes once at its first use: a server already running has done it.
		if _, err := q.Enqueue(ctx, "", []string{"warm@up.example"}, []byte("Subject: w\r\n\r\nx\r\n")); err != nil {
			t.Fatal(err)
		}
		if err := q.Hold(ctx, id); err != nil {
			t.Fatal(err)
		}
		w.ProcessOnce(ctx)
		if err := q.Unhold(ctx, id); err != nil {
			t.Fatal(err)
		}
		remote.tried = nil
		store.left = c.writes
		for range 3 {
			w.ProcessOnce(ctx)
		}
		if len(remote.tried) != c.during {
			t.Errorf("%s: sent %v, want %d", c.name, remote.tried, c.during)
		}
		store.left = -1
		for range 3 {
			w.ProcessOnce(ctx)
		}
		if len(remote.tried) != c.after {
			t.Errorf("%s: sent %v once there is space, want %d", c.name, remote.tried, c.after)
		}
	}
}

// failSigner cannot sign the mail of broken.example.
type failSigner struct{}

func (failSigner) NewSigner(signAs string, _ []byte) (mail.MessageSigner, error) {
	if strings.HasSuffix(signAs, "@broken.example") {
		return nil, errors.New("dkim: /keys/broken.pem: bad key")
	}
	return nil, nil
}

// Messages that cannot be signed or read wait for their retry like any failed attempt, and leave the slots
// to the others.
func TestWorkerUnpreparedMailTakesNoSlots(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, missing := range []bool{false, true} {
		store, err := sqlite.Open(ctx, "file:"+t.TempDir()+"/store.sqlite")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		dir := t.TempDir()
		blobs := blob.NewFS(dir)
		q := mail.NewQueue(store, blobs)
		from := "a@broken.example"
		if missing {
			from = "a@example.net"
		}
		var first uint32
		for i := range mail.OutboundConcurrency {
			id, err := q.Enqueue(ctx, from, []string{fmt.Sprintf("x@d%d.example", i)}, []byte("Subject: old\r\n\r\nx\r\n"))
			if err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				first = id
			}
		}
		if missing { // the message files are lost
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := q.Enqueue(ctx, "a@example.net", []string{"bob@fast.example"}, []byte("Subject: new\r\n\r\nx\r\n")); err != nil {
			t.Fatal(err)
		}
		policy := mail.DefaultQueuePolicy()
		remote := &scriptRemote{}
		w := mail.NewWorker(log.New("error"), q, mail.NewInbox(store, blobs), directory.NewLocal(store), remote, failSigner{}, policy)
		w.ProcessOnce(ctx)
		w.ProcessOnce(ctx)
		if !slices.Equal(remote.got, []string{"bob@fast.example"}) {
			t.Errorf("missing %v: delivered %v, want the new message", missing, remote.got)
		}
		e, err := q.Get(ctx, first)
		if err != nil {
			t.Fatal(err)
		}
		r := e.Msg.Recipients[0]
		if r.Retry != 1 || r.NextDue <= time.Now().UnixMilli() || r.LastDiag == "" || strings.Contains(r.LastDiag, "/") {
			t.Errorf("missing %v: %+v, want one failed attempt, and no path in the text the sender reads", missing, r)
		}
	}
}

// Retry given during an attempt that then fails is kept.
func TestQueueRetryDuringDelivery(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, blobs, q, id, remote, _ := commandEnv(t, "x@one.example")
	w := mail.NewWorker(log.New("error"), q, mail.NewInbox(store, blobs), directory.NewLocal(store), remote, nil, mail.DefaultQueuePolicy())
	remote.answer = func(string) error {
		remote.answer = nil
		if err := q.RetryNow(ctx, id, ""); err != nil {
			t.Error(err)
		}
		return errors.New("451 later")
	}
	w.ProcessOnce(ctx)
	w.ProcessOnce(ctx)
	if len(remote.got) != 1 {
		t.Fatalf("tried %v, want a second attempt at once", remote.tried)
	}
}
