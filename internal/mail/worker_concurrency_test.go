package mail_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BeaverMail/beavermaild/internal/directory"
	"github.com/BeaverMail/beavermaild/internal/log"
	"github.com/BeaverMail/beavermaild/internal/mail"
	"github.com/BeaverMail/beavermaild/internal/storage"
	"github.com/BeaverMail/beavermaild/internal/storage/blob"
	"github.com/BeaverMail/beavermaild/internal/storage/sqlite"
)

// stallRemote never answers for the tarpit domain until released, and records every other delivery
// and how many tarpit deliveries were in flight at once.
type stallRemote struct {
	release chan struct{}
	mu      sync.Mutex
	done    []string
	started int // tarpit deliveries so far
	stalled int // tarpit deliveries in flight now
	peak    int // highest stalled seen
}

func (r *stallRemote) DeliverRemote(ctx context.Context, _, rcptTo string, _ *mail.Outbound, _ *mail.RelayDSN) (mail.RemoteReply, error) {
	if strings.HasSuffix(rcptTo, "tarpit.example") {
		r.mu.Lock()
		r.started++
		r.stalled++
		r.peak = max(r.peak, r.stalled)
		r.mu.Unlock()
		select {
		case <-r.release:
		case <-ctx.Done():
		}
		r.mu.Lock()
		r.stalled--
		r.mu.Unlock()
		return mail.RemoteReply{Reply: "250 late"}, nil
	}
	r.mu.Lock()
	r.done = append(r.done, rcptTo)
	r.mu.Unlock()
	return mail.RemoteReply{Reply: "250 ok"}, nil
}

// A remote that stalls (a tarpit using the full RFC timeouts) must not hold back the rest of the queue.
func TestWorkerSlowRemoteDoesNotBlockQueue(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, err := sqlite.Open(ctx, "file:"+t.TempDir()+"/store.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	blobs := blob.NewFS(t.TempDir() + "/blobs")
	q := mail.NewQueue(store, blobs)
	if _, err := q.Enqueue(ctx, "a@example.net", []string{"x@tarpit.example"}, []byte("Subject: 1\r\n\r\nslow\r\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Enqueue(ctx, "a@example.net", []string{"bob@fast.example"}, []byte("Subject: 2\r\n\r\nfast\r\n")); err != nil {
		t.Fatal(err)
	}
	remote := &stallRemote{release: make(chan struct{})}
	w := mail.NewWorker(log.New("error"), q, mail.NewInbox(store, blobs), directory.NewLocal(store), remote, nil, mail.TestQueuePolicy())
	finished := make(chan struct{})
	go func() { w.ProcessOnce(ctx); close(finished) }()
	defer func() { close(remote.release); <-finished }()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		remote.mu.Lock()
		n := len(remote.done)
		remote.mu.Unlock()
		if n == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the fast message waited behind the stalled one")
}

// recordSigner records the identity the worker signs with.
type recordSigner struct {
	mu  sync.Mutex
	ids []string
}

func (s *recordSigner) NewSigner(returnPath string, _ []byte) (mail.MessageSigner, error) {
	s.mu.Lock()
	s.ids = append(s.ids, returnPath)
	s.mu.Unlock()
	return nil, nil
}

// A null-sender message from submission is DKIM-signed as the authenticated user, never left unsigned
// and never signed by its header From (which the user could set to another tenant's domain).
func TestWorkerSignsNullSenderAsAuthenticatedUser(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, err := sqlite.Open(ctx, "file:"+t.TempDir()+"/store.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	blobs := blob.NewFS(t.TempDir() + "/blobs")
	q := mail.NewQueue(store, blobs)
	env := mail.EnvelopeDSN{ReturnPath: "", SignAs: "alice@example.net", Recipients: []mail.RcptDSN{{Address: "bob@fast.example", Notify: mail.NotifyDefault}}}
	if _, err := q.EnqueueDSN(ctx, env, []byte("From: ceo@other-tenant.example\r\nSubject: x\r\n\r\nhi\r\n")); err != nil {
		t.Fatal(err)
	}
	signer := &recordSigner{}
	remote := &stallRemote{release: make(chan struct{})}
	close(remote.release)
	mail.NewWorker(log.New("error"), q, mail.NewInbox(store, blobs), directory.NewLocal(store), remote, signer, mail.TestQueuePolicy()).ProcessOnce(ctx)
	if len(signer.ids) != 1 || signer.ids[0] != "alice@example.net" {
		t.Fatalf("signed as %q, want alice@example.net", signer.ids)
	}
}

// waitDelivered polls until remote has delivered n fast messages.
func waitDelivered(t *testing.T, remote *stallRemote, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		remote.mu.Lock()
		got := len(remote.done)
		remote.mu.Unlock()
		if got >= n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("fast messages delivered: want %d in time", n)
}

// One destination never takes more than OutboundPerDestination slots, and a message queued while the
// tarpit deliveries are still stuck goes out on the next pass: passes do not wait for each other.
func TestWorkerPerDestinationCapAndNonBlockingPasses(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	store, err := sqlite.Open(ctx, "file:"+t.TempDir()+"/store.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	blobs := blob.NewFS(t.TempDir() + "/blobs")
	q := mail.NewQueue(store, blobs)
	for range 2 * mail.OutboundPerDestination {
		if _, err := q.Enqueue(ctx, "a@example.net", []string{"x@tarpit.example"}, []byte("Subject: s\r\n\r\nslow\r\n")); err != nil {
			t.Fatal(err)
		}
	}
	remote := &stallRemote{release: make(chan struct{})}
	w := mail.NewWorker(log.New("error"), q, mail.NewInbox(store, blobs), directory.NewLocal(store), remote, nil, mail.TestQueuePolicy())
	stopped := make(chan struct{})
	go func() { w.Run(ctx); close(stopped) }()
	defer func() { close(remote.release); cancel(); <-stopped }()

	time.Sleep(200 * time.Millisecond) // several passes while the tarpit holds its slots
	if _, err := q.Enqueue(ctx, "a@example.net", []string{"bob@fast.example"}, []byte("Subject: f\r\n\r\nfast\r\n")); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, remote, 1)
	remote.mu.Lock()
	peak := remote.peak
	remote.mu.Unlock()
	if peak != mail.OutboundPerDestination {
		t.Fatalf("tarpit deliveries in flight at once: %d, want %d", peak, mail.OutboundPerDestination)
	}
}

// Our own notifications go where a stranger wants (NOTIFY=SUCCESS with an SPF pass), as slowly as they
// like: they hold at most OutboundDSN slots, so users' mail still goes out, null-sender mail included.
func TestWorkerNotificationsLeaveSlots(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	store, err := sqlite.Open(ctx, "file:"+t.TempDir()+"/store.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	blobs := blob.NewFS(t.TempDir() + "/blobs")
	q := mail.NewQueue(store, blobs)
	enqueue := func(signAs, rcpt string) {
		t.Helper()
		env := mail.EnvelopeDSN{SignAs: signAs, Recipients: []mail.RcptDSN{{Address: rcpt, Notify: mail.NotifyNever}}}
		if _, err := q.EnqueueDSN(ctx, env, []byte("Subject: s\r\n\r\nx\r\n")); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 2 * mail.OutboundConcurrency {
		enqueue("", fmt.Sprintf("x@d%d.tarpit.example", i))
	}
	remote := &stallRemote{release: make(chan struct{})}
	w := mail.NewWorker(log.New("error"), q, mail.NewInbox(store, blobs), directory.NewLocal(store), remote, nil, mail.TestQueuePolicy())
	stopped := make(chan struct{})
	go func() { w.Run(ctx); close(stopped) }()
	defer func() { close(remote.release); cancel(); <-stopped }()

	time.Sleep(200 * time.Millisecond) // several passes
	if _, err := q.Enqueue(ctx, "a@example.net", []string{"bob@fast.example"}, []byte("Subject: f\r\n\r\nfast\r\n")); err != nil {
		t.Fatal(err)
	}
	enqueue("a@example.net", "bob@fast.example")
	waitDelivered(t, remote, 2)
	remote.mu.Lock()
	peak := remote.peak
	remote.mu.Unlock()
	if peak != mail.OutboundDSN {
		t.Fatalf("notifications in flight at once: %d, want %d", peak, mail.OutboundDSN)
	}
}

// One tenant's slow relay, or slow recipient domains, leave slots for the mail of the others.
func TestWorkerTenantLeavesSlots(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, relay string
		want        int
	}{
		{"one relay is one destination", "relay.example:25", mail.OutboundPerDestination},
		{"many recipient domains", "", mail.OutboundPerTenant},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(context.Background())
			store, err := sqlite.Open(ctx, "file:"+t.TempDir()+"/store.sqlite")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			blobs := blob.NewFS(t.TempDir() + "/blobs")
			dir := directory.NewLocal(store)
			tenant, err := dir.CreateTenant(ctx, "B", "", 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := dir.CreateDomainWithOpts(ctx, tenant.ID, "b.example", directory.DomainCreateOpts{RelayHost: c.relay}); err != nil {
				t.Fatal(err)
			}
			q := mail.NewQueue(store, blobs)
			for i := range 2 * mail.OutboundConcurrency {
				if _, err := q.Enqueue(ctx, "alice@b.example", []string{fmt.Sprintf("x@d%d.tarpit.example", i)}, []byte("Subject: s\r\n\r\nslow\r\n")); err != nil {
					t.Fatal(err)
				}
			}
			remote := &stallRemote{release: make(chan struct{})}
			w := mail.NewWorker(log.New("error"), q, mail.NewInbox(store, blobs), dir, remote, nil, mail.TestQueuePolicy())
			stopped := make(chan struct{})
			go func() { w.Run(ctx); close(stopped) }()
			defer func() { close(remote.release); cancel(); <-stopped }()

			time.Sleep(200 * time.Millisecond) // several passes
			if _, err := q.Enqueue(ctx, "a@example.net", []string{"bob@fast.example"}, []byte("Subject: f\r\n\r\nfast\r\n")); err != nil {
				t.Fatal(err)
			}
			waitDelivered(t, remote, 1)
			remote.mu.Lock()
			peak := remote.peak
			remote.mu.Unlock()
			if peak != c.want {
				t.Fatalf("deliveries of one tenant in flight at once: %d, want %d", peak, c.want)
			}
		})
	}
}

// Mail that waits for its retry, or is held, takes no slot: newer mail goes out whatever its amount.
func TestWorkerWaitingMailTakesNoSlots(t *testing.T) {
	t.Parallel()
	later := time.Now().Add(time.Hour).UnixMilli()
	manyDomains := func(i int) []string { return []string{fmt.Sprintf("x@d%d.example", i)} }
	for _, c := range []struct {
		name, from string
		to         func(i int) []string // the first one waits
		n          int
		held       bool
	}{
		{"many domains", "a@example.net", manyDomains, mail.OutboundConcurrency, false},
		{"held", "a@example.net", manyDomains, mail.OutboundConcurrency, true},
		{"same domain", "a@example.net", func(int) []string { return []string{"x@fast.example"} }, mail.OutboundPerDestination, false},
		{"tenant relay", "alice@relayed.example", manyDomains, mail.OutboundPerDestination, false},
		{"tenant", "alice@b.example", manyDomains, mail.OutboundPerTenant, false},
		// In flight, but for the second recipient: the slot counts for its domain.
		{"second recipient", "a@example.net", func(i int) []string {
			return []string{"x@fast.example", fmt.Sprintf("y@d%d.tarpit.example", i)}
		}, mail.OutboundPerDestination, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			store, err := sqlite.Open(ctx, "file:"+t.TempDir()+"/store.sqlite")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			blobs := blob.NewFS(t.TempDir() + "/blobs")
			dir := directory.NewLocal(store)
			tenant, err := dir.CreateTenant(ctx, "B", "", 0)
			if err != nil {
				t.Fatal(err)
			}
			for name, relay := range map[string]string{"b.example": "", "relayed.example": "relay.example:25"} {
				if _, err := dir.CreateDomainWithOpts(ctx, tenant.ID, name, directory.DomainCreateOpts{RelayHost: relay}); err != nil {
					t.Fatal(err)
				}
			}
			q := mail.NewQueue(store, blobs)
			enqueue := func(to ...string) mail.QueueEntry {
				t.Helper()
				id, err := q.Enqueue(ctx, c.from, to, []byte("Subject: s\r\n\r\nx\r\n"))
				if err != nil {
					t.Fatal(err)
				}
				e, err := q.Get(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				return e
			}
			for i := range c.n {
				e := enqueue(c.to(i)...)
				if c.held {
					err = q.Hold(ctx, e.ID)
				} else {
					_, err = q.Update(ctx, e.ID, func(m *storage.QueueMessage) error {
						m.Recipients[0].NextDue = later
						return nil
					})
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			enqueue("bob@fast.example")
			remote := &stallRemote{release: make(chan struct{})}
			w := mail.NewWorker(log.New("error"), q, mail.NewInbox(store, blobs), dir, remote, nil, mail.DefaultQueuePolicy())
			finished := make(chan struct{})
			go func() { w.ProcessOnce(ctx); close(finished) }()
			defer func() { close(remote.release); <-finished }()
			waitDelivered(t, remote, 1)
			remote.mu.Lock()
			defer remote.mu.Unlock()
			if len(remote.done) != 1 || remote.done[0] != "bob@fast.example" {
				t.Fatalf("delivered %v, want only the new message", remote.done)
			}
		})
	}
}

// A message past its lifetime is given up at once, not when its next retry is due.
func TestWorkerExpiresWaitingMail(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, err := sqlite.Open(ctx, "file:"+t.TempDir()+"/store.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	blobs := blob.NewFS(t.TempDir() + "/blobs")
	q := mail.NewQueue(store, blobs)
	id, err := q.Enqueue(ctx, "a@example.net", []string{"x@d.example"}, []byte("Subject: s\r\n\r\nx\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	policy := mail.DefaultQueuePolicy()
	if _, err := q.Update(ctx, id, func(m *storage.QueueMessage) error {
		m.Created = uint64(time.Now().Add(-policy.MaxLifetime - time.Hour).Unix())
		m.Recipients[0].NextDue = time.Now().Add(time.Hour).UnixMilli()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	mail.NewWorker(log.New("error"), q, mail.NewInbox(store, blobs), directory.NewLocal(store), &stallRemote{}, nil, policy).ProcessOnce(ctx)
	if left, err := q.ListPending(ctx); err != nil || len(left) != 0 {
		t.Fatalf("still pending: %d, %v", len(left), err)
	}
}

// hookStore calls after once, when a scan has read its entries but not yet returned.
type hookStore struct {
	storage.Store
	mu    sync.Mutex
	after func()
}

func (s *hookStore) Iterate(ctx context.Context, from, to []byte, fn func(k, v []byte) error) error {
	err := s.Store.Iterate(ctx, from, to, fn)
	s.mu.Lock()
	after := s.after
	s.after = nil
	s.mu.Unlock()
	if after != nil {
		after()
	}
	return err
}

// A delivery that ends while the next pass reads the queue is not repeated.
func TestWorkerDeliversOnceAcrossPasses(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := sqlite.Open(ctx, "file:"+t.TempDir()+"/store.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store := &hookStore{Store: db}
	blobs := blob.NewFS(t.TempDir() + "/blobs")
	q := mail.NewQueue(store, blobs)
	if _, err := q.Enqueue(ctx, "a@example.net", []string{"x@tarpit.example"}, []byte("Subject: s\r\n\r\nx\r\n")); err != nil {
		t.Fatal(err)
	}
	remote := &stallRemote{release: make(chan struct{})}
	w := mail.NewWorker(log.New("error"), q, mail.NewInbox(store, blobs), directory.NewLocal(store), remote, nil, mail.DefaultQueuePolicy())
	first := make(chan struct{})
	go func() { w.ProcessOnce(ctx); close(first) }()
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(time.Millisecond) {
		remote.mu.Lock()
		n := remote.started
		remote.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the delivery did not start")
		}
	}
	store.mu.Lock()
	store.after = func() { close(remote.release); <-first } // the first delivery ends here
	store.mu.Unlock()
	w.ProcessOnce(ctx)
	if remote.started != 1 {
		t.Fatalf("delivered %d times, want once", remote.started)
	}
}
