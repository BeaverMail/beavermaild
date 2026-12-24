// Background worker that drains the outbound mail queue.
package mail

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/BeaverMail/beavermaild/internal/directory"
	"github.com/BeaverMail/beavermaild/internal/storage"
)

// RemoteDeliverer submits mail to remote recipients (relay or MX).
type RemoteDeliverer interface {
	// DeliverRemote returns the accepting server and its reply on success.
	// dsn carries the recipient's DSN parameters to a next hop that supports DSN (nil for a
	// notification, which is sent without them).
	DeliverRemote(ctx context.Context, mailFrom, rcptTo string, msg *Outbound, dsn *RelayDSN) (RemoteReply, error)
}

// RemoteReply is a remote server's answer: the host that gave it and the reply line as received
// ("250 2.0.0 OK"). A DSN reports them as Remote-MTA and Diagnostic-Code (RFC 3464 2.3.5, 2.3.6).
type RemoteReply struct {
	Host  string
	Reply string
}

// String is the delivery record kept on the recipient: "mx.example.net: 250 OK".
func (r RemoteReply) String() string { return r.Host + ": " + r.Reply }

// OutboundSigner adds DKIM signatures before remote delivery.
type OutboundSigner interface {
	// NewSigner returns the signer for a message from signAs with the wire-form header block, or
	// nil when it is not signed.
	NewSigner(signAs string, header []byte) (MessageSigner, error)
}

// Worker delivers queued messages locally or via RemoteDeliverer.
type Worker struct {
	log    *slog.Logger
	queue  *Queue
	inbox  *Inbox
	dir    *directory.Local
	remote RemoteDeliverer
	signer OutboundSigner
	policy QueuePolicy

	lastPurge time.Time

	// In-flight deliveries, by entry and by destination domain (see drain).
	mu        sync.Mutex
	inflight  map[uint32]bool
	perDest   map[string]int
	perTenant map[uint32]int
	dsns      int // our notifications in flight
	wg        sync.WaitGroup
}

// NewWorker returns a queue worker. remote may be nil when only local delivery is needed.
func NewWorker(log *slog.Logger, queue *Queue, inbox *Inbox, dir *directory.Local, remote RemoteDeliverer, signer OutboundSigner, policy QueuePolicy) *Worker {
	if policy.RunDelay == 0 {
		policy = DefaultQueuePolicy()
	}
	return &Worker{
		log:    log,
		queue:  queue,
		inbox:  inbox,
		dir:    dir,
		remote: remote,
		signer: signer,
		policy: policy,
	}
}

// Run polls the queue until ctx is canceled, then waits for the deliveries in flight (their
// connections close on cancellation).
func (w *Worker) Run(ctx context.Context) {
	ticker := time.NewTicker(w.policy.RunDelay)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			w.wg.Wait()
			return
		case <-ticker.C:
			w.drain(ctx)
		}
	}
}

// ProcessOnce starts one pass and waits for its deliveries (for tests).
func (w *Worker) ProcessOnce(ctx context.Context) {
	w.drain(ctx)
	w.wg.Wait()
}

// Outbound concurrency. A pass never waits for the deliveries it starts: an entry stays "in flight"
// until its goroutine ends, and later passes start whatever is free. So a slow or tarpitting remote
// (RFC 5321 timeouts reach 10 minutes per command) holds only its own slots, never the queue, and at
// most OutboundPerDestination of them (Postfix: 20 per domain out of 100).
const (
	OutboundConcurrency    = 16
	OutboundPerDestination = 4
	// OutboundDSN is how many of the slots our own notifications may hold: anyone whose SPF passes
	// can ask for one to a domain of theirs, and make it as slow as they like.
	OutboundDSN = OutboundConcurrency / 2
	// OutboundPerTenant is how many a tenant other than the default one (the operator's) may hold: its
	// relay, or the servers it writes to, can be as slow as they like too.
	OutboundPerTenant = OutboundConcurrency / 2
)

// drain starts a delivery for every entry with something to do now that is not already in flight, within
// the limits. An entry that waits for its retry, or is held, takes no slot: the oldest ones come first at
// every pass, and would keep the newer mail out until they expire.
func (w *Worker) drain(ctx context.Context) {
	// Taken before the list: a delivery that ends while it is read may still look pending there, and its
	// message would go out twice.
	w.mu.Lock()
	busy := maps.Clone(w.inflight)
	w.mu.Unlock()
	entries, err := w.queue.ListPending(ctx)
	if err != nil {
		w.log.Warn("queue list", slog.Any("err", err))
		return
	}
	w.mu.Lock()
	if w.inflight == nil {
		w.inflight = map[uint32]bool{}
		w.perDest = map[string]int{}
		w.perTenant = map[uint32]int{}
	}
	senders := map[string]storage.Domain{} // looked up once per pass
	now := time.Now()
	for _, e := range entries {
		if ctx.Err() != nil || len(w.inflight) >= OutboundConcurrency {
			break
		}
		rcpt, due := w.nextRecipient(e.Msg, now)
		if !due {
			continue
		}
		tenant, dest := w.route(ctx, senders, e.Msg, rcpt)
		dsn := e.Msg.ReturnPath == "" && e.Msg.SignAs == "" // a user's null-sender mail has SignAs
		if busy[e.ID] || w.inflight[e.ID] || w.perDest[dest] >= OutboundPerDestination || dsn && w.dsns >= OutboundDSN ||
			tenant > directory.DefaultTenantID && w.perTenant[tenant] >= OutboundPerTenant {
			continue
		}
		if dsn {
			w.dsns++
		}
		w.inflight[e.ID] = true
		w.perDest[dest]++
		w.perTenant[tenant]++
		w.wg.Add(1)
		go func() {
			defer func() {
				w.mu.Lock()
				delete(w.inflight, e.ID)
				w.perDest[dest]--
				w.perTenant[tenant]--
				if dsn {
					w.dsns--
				}
				w.mu.Unlock()
				w.wg.Done()
			}()
			if err := w.deliverEntry(ctx, e); err != nil && ctx.Err() == nil {
				w.log.Warn("queue deliver", "id", e.ID, slog.Any("err", err))
			}
		}()
	}
	w.mu.Unlock()
	w.purgeCompleted(ctx, time.Now())
}

// route returns the sender's tenant (0 when it is not hosted here) and the concurrency bucket: the relay
// of the sender's domain, when that is where the message goes, or the domain of rcpt.
func (w *Worker) route(ctx context.Context, senders map[string]storage.Domain, msg storage.QueueMessage, rcpt string) (tenant uint32, dest string) {
	dest = strings.ToLower(rcpt[strings.LastIndexByte(rcpt, '@')+1:])
	sender := cmp.Or(msg.ReturnPath, msg.SignAs)
	name := sender[strings.LastIndexByte(sender, '@')+1:]
	if w.dir == nil || name == "" {
		return 0, dest
	}
	dom, ok := senders[name]
	if !ok {
		dom, _ = w.dir.LookupDomain(ctx, name) // not hosted, or unreadable now: no limit of its own
		senders[name] = dom
	}
	// A null sender goes by the global route (see DeliverRemote).
	if relay := strings.TrimSpace(dom.RelayHost); relay != "" && msg.ReturnPath != "" {
		dest = fmt.Sprintf("relay %d %s", dom.TenantID, strings.ToLower(relay))
	}
	return dom.TenantID, dest
}

// nextRecipient is the first recipient to try now, whose domain is the concurrency bucket; due is false
// when a pass has nothing to do for msg. An expired message is due whatever its retry times.
func (w *Worker) nextRecipient(msg storage.QueueMessage, now time.Time) (address string, due bool) {
	if IsHeld(msg) {
		return "", false
	}
	expired := w.policy.Expired(time.Unix(int64(msg.Created), 0), now)
	for _, r := range msg.Recipients {
		if recipientPending(r) && (expired || w.policy.ReadyForAttempt(r.NextDue, now)) {
			return r.Address, true
		}
	}
	return "", false
}

// purgeInterval bounds how often finished entries are scanned for expiry.
const purgeInterval = time.Minute

// purgeCompleted deletes finished entries older than KeepCompleted (or unstamped ones).
func (w *Worker) purgeCompleted(ctx context.Context, now time.Time) {
	if now.Sub(w.lastPurge) < min(purgeInterval, w.policy.KeepCompleted) {
		return
	}
	w.lastPurge = now
	entries, err := w.queue.ListAll(ctx)
	if err != nil {
		w.log.Warn("queue list", slog.Any("err", err))
		return
	}
	w.mu.Lock()
	busy := maps.Clone(w.inflight)
	w.mu.Unlock()
	for _, e := range entries {
		if pendingRecipients(e.Msg) > 0 || busy[e.ID] {
			continue
		}
		if e.Msg.Done == 0 || now.Sub(time.UnixMilli(e.Msg.Done)) > w.policy.KeepCompleted {
			if err := w.queue.Delete(ctx, e.ID); err != nil {
				w.log.Warn("queue purge", "id", e.ID, slog.Any("err", err))
			}
		}
	}
}

// errNotNow stops a claim: nothing to do for that recipient.
var errNotNow = errors.New("mail: recipient not due")

// errNotPrepared is what the sender reads when the message cannot be read or signed; the log has the cause.
var errNotPrepared = errors.New("the sending server could not prepare the message")

// claim stores what mark changes in the entry before anything is sent to recipient i. If the store cannot be
// written (disk full), nothing is sent: the outcome could not be stored either, and the recipient would get
// a copy at every pass. ok is false when mark says so, or the message was canceled or held meanwhile, or
// the recipient is no longer pending.
func (w *Worker) claim(ctx context.Context, id uint32, i int, mark func(*storage.QueueMessage) bool) (msg storage.QueueMessage, ok bool, err error) {
	msg, err = w.queue.Update(ctx, id, func(msg *storage.QueueMessage) error {
		if IsHeld(*msg) || !recipientPending(msg.Recipients[i]) || !mark(msg) {
			return errNotNow
		}
		return nil
	})
	if errors.Is(err, errNotNow) || errors.Is(err, storage.ErrNotFound) {
		return msg, false, nil
	}
	return msg, err == nil, err
}

// saveRecipient stores the outcome for recipient i, during a shutdown too. A message with none left pending
// stays as history, or is deleted when retention is off. A canceled one stays canceled.
func (w *Worker) saveRecipient(ctx context.Context, id uint32, i int, rcpt storage.QueueRecipient) error {
	ctx = context.WithoutCancel(ctx)
	msg, err := w.queue.Update(ctx, id, func(msg *storage.QueueMessage) error {
		next := rcpt
		if msg.Recipients[i].NextDue == 0 { // claim set a time: RetryNow came during the attempt
			next.NextDue = 0
		}
		msg.Recipients[i] = next
		if AllDone(*msg) {
			msg.Done = time.Now().UnixMilli()
		}
		return nil
	})
	if errors.Is(err, storage.ErrNotFound) {
		return nil
	}
	if err == nil && AllDone(msg) && w.policy.KeepCompleted <= 0 {
		return w.queue.Delete(ctx, id)
	}
	return err
}

// deliverEntry tries the recipients that are due. Each outcome is stored before the next recipient, so a
// stop in between does not send the message again to those who have it.
func (w *Worker) deliverEntry(ctx context.Context, e QueueEntry) error {
	msg := e.Msg
	created := time.Unix(int64(msg.Created), 0)
	now := time.Now()
	if w.policy.Expired(created, now) {
		return w.expireEntry(ctx, e)
	}

	// Signed over the exact bytes that go on the wire (stored DATA messages use bare LF).
	var signer OutboundSigner
	if w.signer != nil && w.hasPendingRemote(ctx, msg) {
		signer = w.signer
	}
	out, openErr := w.queue.OpenOutbound(ctx, msg, signer, cmp.Or(msg.ReturnPath, msg.SignAs))
	if openErr != nil {
		// A failed attempt for each recipient: without a retry time the message would be due, and hold a
		// slot, at every pass.
		w.log.Warn("queue message cannot be read or signed", "queue_id", e.ID, slog.Any("err", openErr))
	}
	// One blob serves every local recipient, stored on the first.
	var local *StoredBlob
	storeLocal := func() (StoredBlob, error) {
		if local == nil {
			b, err := w.inbox.storeStream(ctx, out.WriteTo)
			if err != nil {
				return StoredBlob{}, err
			}
			local = &b
		}
		return *local, nil
	}

	for i := range e.Msg.Recipients {
		// Stored as if the attempt had failed, so a crash during it leaves the retry at its time.
		var before storage.QueueRecipient
		msg, ok, err := w.claim(ctx, e.ID, i, func(msg *storage.QueueMessage) bool {
			before = msg.Recipients[i]
			RecordAttempt(msg, i, now)
			ScheduleNextRetry(msg, i, w.policy, now)
			return w.policy.ReadyForAttempt(before.NextDue, now)
		})
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		rcpt := &msg.Recipients[i]
		*rcpt = before
		RecordAttempt(&msg, i, now)
		dsn := &RelayDSN{Ret: RetMode(msg.Ret), Envid: msg.Envid, Notify: rcpt.Notify, Orcpt: rcpt.Orcpt, SMTPUTF8: msg.SMTPUTF8}
		var reply RemoteReply
		isLocal, err := false, errNotPrepared
		if openErr == nil {
			reply, isLocal, err = w.deliverTo(ctx, msg.ReturnPath, rcpt.Address, out, storeLocal, dsn)
		}
		if err != nil {
			if ctx.Err() != nil {
				return w.saveRecipient(ctx, e.ID, i, before) // our shutdown cut it: not an attempt
			}
			w.log.Warn("queue rcpt failed", "queue_id", e.ID, "rcpt", rcpt.Address, slog.Any("err", err))
			if _, err := w.queue.Get(ctx, e.ID); errors.Is(err, storage.ErrNotFound) {
				return nil // canceled: nobody is notified
			}
			rcpt.LastDiag = err.Error()
			if deliveryPermanent(err) {
				MarkPermanentFail(&msg, i)
				w.maybeSendDSN(ctx, e.ID, msg, *rcpt, out, DSNActionFailed, RemoteReply{}, err)
			} else {
				ScheduleNextRetry(&msg, i, w.policy, now)
				if w.maybeSendDelayDSN(ctx, e.ID, msg, i, out, created, now, err) {
					MarkDelayNotified(&msg, i)
				}
			}
			if ctx.Err() != nil {
				// The notification may not have left: both are repeated after the restart.
				return w.saveRecipient(ctx, e.ID, i, before)
			}
			if err := w.saveRecipient(ctx, e.ID, i, *rcpt); err != nil {
				return err
			}
			continue
		}
		if isLocal {
			rcpt.LastDiag = "delivered to local mailbox"
		} else {
			rcpt.LastDiag = reply.String()
		}
		MarkDelivered(&msg, i)
		if err := w.saveRecipient(ctx, e.ID, i, *rcpt); err != nil {
			return err
		}
		// RFC 3461 5.2: delivered here → "delivered"; passed to a server that took the DSN
		// parameters → it reports; passed to one without DSN → "relayed" (only for SUCCESS).
		switch {
		case isLocal:
			w.maybeSendDSN(ctx, e.ID, msg, *rcpt, out, DSNActionDelivered, RemoteReply{}, nil)
		case dsn.Passed:
		default:
			w.maybeSendDSN(ctx, e.ID, msg, *rcpt, out, DSNActionRelayed, reply, nil)
		}
	}
	return nil
}

// expireEntry notifies the return path for each pending recipient and marks it failed.
func (w *Worker) expireEntry(ctx context.Context, e QueueEntry) error {
	w.log.Info("queue message expired", "id", e.ID, "return_path", e.Msg.ReturnPath)
	out, _ := w.queue.OpenOutbound(ctx, e.Msg, nil, "")
	for i := range e.Msg.Recipients {
		msg, ok, err := w.claim(ctx, e.ID, i, func(msg *storage.QueueMessage) bool {
			msg.Recipients[i].LastDiag = "delivery time expired"
			return true
		})
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		w.maybeSendDSN(ctx, e.ID, msg, msg.Recipients[i], out, DSNActionFailed, RemoteReply{}, errors.New("delivery time expired"))
		if ctx.Err() != nil {
			return nil // the notification may not have left
		}
		MarkPermanentFail(&msg, i)
		if err := w.saveRecipient(ctx, e.ID, i, msg.Recipients[i]); err != nil {
			return err
		}
	}
	return nil
}

func (w *Worker) maybeSendDelayDSN(ctx context.Context, queueID uint32, msg storage.QueueMessage, rcptIdx int, out *Outbound, created, now time.Time, err error) bool {
	rcpt := msg.Recipients[rcptIdx]
	if DelayNotified(rcpt) {
		return false
	}
	if w.policy.DelayNotifyAfter > 0 && now.Sub(created) < w.policy.DelayNotifyAfter {
		return false
	}
	w.maybeSendDSN(ctx, queueID, msg, rcpt, out, DSNActionDelayed, RemoteReply{}, err)
	return true
}

// maybeSendDSN notifies the return path of the outcome for rcpt: remote is the server that took the
// message, err the failure; a failure from a remote reply carries its own (ResponseError).
func (w *Worker) maybeSendDSN(ctx context.Context, queueID uint32, msg storage.QueueMessage, rcpt storage.QueueRecipient, out *Outbound, action DSNAction, remote RemoteReply, err error) {
	returnPath := strings.TrimSpace(msg.ReturnPath)
	if returnPath == "" {
		return
	}
	notify := NotifyFlagsFromStorage(rcpt.Notify)
	local := w.returnPathLocal(ctx, returnPath)
	remoteOK := w.remote != nil
	if !ShouldSendDSN(returnPath, notify, action, local, remoteOK) {
		return
	}

	diag := rcpt.LastDiag
	if diag == "" && err != nil {
		diag = err.Error()
	}
	var replied interface{ RemoteReply() RemoteReply }
	if errors.As(err, &replied) {
		remote = replied.RemoteReply()
	}
	status := dsnStatusFor(action, err)
	original, headerOnly := dsnOriginal(out)
	opts := DSNBuildOpts{
		ReturnPath:  returnPath,
		FinalRcpt:   rcpt.Address,
		Orcpt:       rcpt.Orcpt,
		Envid:       msg.Envid,
		Ret:         RetMode(msg.Ret),
		Action:      action,
		Status:      status,
		Diagnostic:  diag,
		RemoteMTA:   remote.Host,
		RemoteReply: remote.Reply,
		QueueID:     queueID,
		OriginalRaw: original,
		HeaderOnly:  headerOnly,
		HeaderUTF8:  out != nil && out.EightBitHeaders,
		Hostname:    w.policy.Hostname,
	}
	bounce := BuildDSN(opts)
	if err := w.deliverBounce(ctx, returnPath, bounce); err != nil {
		w.log.Warn("dsn deliver failed", "return_path", returnPath, "action", action, slog.Any("err", err))
	}
}

// dsnOriginal is the message as a notification sees it: whole when within MaxDSNReturnBytes (read
// then), otherwise only its header block.
func dsnOriginal(out *Outbound) (raw []byte, headerOnly bool) {
	if out == nil {
		return nil, false
	}
	if out.Size <= MaxDSNReturnBytes {
		if raw, err := out.Bytes(); err == nil {
			return raw, false
		}
	}
	return out.Header(), true
}

func dsnStatusFor(action DSNAction, err error) string {
	switch action {
	case DSNActionDelivered, DSNActionRelayed:
		return "2.0.0"
	case DSNActionDelayed:
		if err != nil {
			return withClass('4', SMTPStatusFromError(err))
		}
		return "4.0.0"
	default:
		if err != nil {
			return withClass('5', SMTPStatusFromError(err))
		}
		return "5.0.0"
	}
}

// withClass keeps the subject and detail of status but gives it the class of the action (RFC 3463 2:
// 4 for a delay, 5 for a failure): a 4xx reply that ends in a failure at expiry is a failure.
func withClass(class byte, status string) string {
	if status == "" || status[0] == class {
		return status
	}
	return string(class) + status[1:]
}

func (w *Worker) returnPathLocal(ctx context.Context, returnPath string) bool {
	ctx = context.WithoutCancel(ctx) // a local mailbox still gets its notification during a shutdown
	acc, _, err := w.dir.ResolveEmail(ctx, returnPath)
	return err == nil && acc.Active
}

func (w *Worker) deliverBounce(ctx context.Context, returnPath string, raw []byte) error {
	if w.returnPathLocal(ctx, returnPath) {
		ctx := context.WithoutCancel(ctx)
		acc, _, err := w.dir.ResolveEmail(ctx, returnPath)
		if err != nil {
			return err
		}
		_, err = w.inbox.Deliver(ctx, acc.ID, raw)
		return err
	}
	if w.remote == nil {
		return errors.New("mail: no remote delivery for bounce")
	}
	_, err := w.remote.DeliverRemote(ctx, "", returnPath, OutboundBytes(raw), nil)
	return err
}

// deliverTo returns, on success, the remote server's reply or whether it was delivered here. For a
// remote delivery, dsn records whether the next hop took the DSN parameters.
func (w *Worker) deliverTo(ctx context.Context, returnPath, rcpt string, out *Outbound, storeLocal func() (StoredBlob, error), dsn *RelayDSN) (reply RemoteReply, local bool, err error) {
	acc, _, err := w.dir.ResolveEmail(ctx, rcpt)
	if err == nil {
		if !acc.Active {
			return RemoteReply{}, false, directory.ErrInactive
		}
		b, err := storeLocal()
		if err != nil {
			return RemoteReply{}, false, err
		}
		if _, err = w.inbox.DeliverBlob(ctx, acc.ID, b); err != nil {
			return RemoteReply{}, false, err
		}
		return RemoteReply{}, true, nil
	}
	if !errors.Is(err, directory.ErrNotFound) {
		return RemoteReply{}, false, err
	}
	if w.remote == nil {
		return RemoteReply{}, false, errors.New("mail: no remote delivery configured")
	}
	reply, err = w.remote.DeliverRemote(ctx, returnPath, rcpt, out, dsn)
	return reply, false, err
}

func (w *Worker) hasPendingRemote(ctx context.Context, msg storage.QueueMessage) bool {
	if w.remote == nil {
		return false
	}
	for _, rcpt := range msg.Recipients {
		if !recipientPending(rcpt) {
			continue
		}
		if _, _, err := w.dir.ResolveEmail(ctx, rcpt.Address); errors.Is(err, directory.ErrNotFound) {
			return true
		}
	}
	return false
}

func deliveryPermanent(err error) bool {
	type permanent interface {
		error
		DeliveryPermanent() bool
	}
	var p permanent
	if errors.As(err, &p) {
		return p.DeliveryPermanent()
	}
	return errors.Is(err, directory.ErrInactive)
}
