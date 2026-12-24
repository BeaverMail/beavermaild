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
	mu       sync.Mutex
	inflight map[uint32]bool
	perDest  map[string]int
	dsns     int // our notifications in flight
	wg       sync.WaitGroup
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
)

// drain starts a delivery for every pending entry that is not already in flight, within the limits.
func (w *Worker) drain(ctx context.Context) {
	entries, err := w.queue.ListPending(ctx)
	if err != nil {
		w.log.Warn("queue list", slog.Any("err", err))
		return
	}
	w.mu.Lock()
	if w.inflight == nil {
		w.inflight = map[uint32]bool{}
		w.perDest = map[string]int{}
	}
	for _, e := range entries {
		if ctx.Err() != nil || len(w.inflight) >= OutboundConcurrency {
			break
		}
		dest := destination(e.Msg)
		dsn := e.Msg.ReturnPath == "" && e.Msg.SignAs == "" // a user's null-sender mail has SignAs
		if w.inflight[e.ID] || w.perDest[dest] >= OutboundPerDestination || dsn && w.dsns >= OutboundDSN {
			continue
		}
		if dsn {
			w.dsns++
		}
		w.inflight[e.ID] = true
		w.perDest[dest]++
		w.wg.Add(1)
		go func() {
			defer func() {
				w.mu.Lock()
				delete(w.inflight, e.ID)
				w.perDest[dest]--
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

// destination is the domain of the entry's first pending recipient: the concurrency bucket.
func destination(msg storage.QueueMessage) string {
	for _, r := range msg.Recipients {
		if recipientPending(r) {
			if at := strings.LastIndexByte(r.Address, '@'); at >= 0 {
				return strings.ToLower(r.Address[at+1:])
			}
			return ""
		}
	}
	return ""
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

// finishEntry keeps a message with no pending recipients as history, or deletes it when retention is off.
func (w *Worker) finishEntry(ctx context.Context, id uint32, msg storage.QueueMessage, now time.Time) error {
	if w.policy.KeepCompleted <= 0 {
		return w.queue.Delete(ctx, id)
	}
	if msg.Done == 0 {
		msg.Done = now.UnixMilli()
	}
	return w.queue.Save(ctx, id, msg)
}

func (w *Worker) deliverEntry(ctx context.Context, e QueueEntry) error {
	msg := e.Msg
	if pendingRecipients(msg) == 0 {
		return w.finishEntry(ctx, e.ID, msg, time.Now())
	}
	if IsHeld(msg) {
		return nil
	}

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
	out, err := w.queue.OpenOutbound(ctx, msg, signer, cmp.Or(msg.ReturnPath, msg.SignAs))
	if err != nil {
		return err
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

	changed := false
	for i := range msg.Recipients {
		rcpt := &msg.Recipients[i]
		if !recipientPending(*rcpt) {
			continue
		}
		if !w.policy.ReadyForAttempt(rcpt.NextDue, now) {
			continue
		}
		RecordAttempt(&msg, i, now)
		dsn := &RelayDSN{Ret: RetMode(msg.Ret), Envid: msg.Envid, Notify: rcpt.Notify, Orcpt: rcpt.Orcpt, SMTPUTF8: msg.SMTPUTF8}
		reply, isLocal, err := w.deliverTo(ctx, msg.ReturnPath, rcpt.Address, out, storeLocal, dsn)
		if err != nil {
			w.log.Warn("queue rcpt failed", "queue_id", e.ID, "rcpt", rcpt.Address, slog.Any("err", err))
			rcpt.LastDiag = err.Error()
			if deliveryPermanent(err) {
				MarkPermanentFail(&msg, i)
				w.maybeSendDSN(ctx, e.ID, msg, *rcpt, out, DSNActionFailed, RemoteReply{}, err)
			} else {
				ScheduleNextRetry(&msg, i, w.policy, now)
				if w.maybeSendDelayDSN(ctx, e.ID, msg, i, out, created, now, err) {
					MarkDelayNotified(&msg, i)
					changed = true
				}
			}
			changed = true
			continue
		}
		if isLocal {
			rcpt.LastDiag = "delivered to local mailbox"
		} else {
			rcpt.LastDiag = reply.String()
		}
		MarkDelivered(&msg, i)
		// RFC 3461 5.2: delivered here → "delivered"; passed to a server that took the DSN
		// parameters → it reports; passed to one without DSN → "relayed" (only for SUCCESS).
		switch {
		case isLocal:
			w.maybeSendDSN(ctx, e.ID, msg, *rcpt, out, DSNActionDelivered, RemoteReply{}, nil)
		case dsn.Passed:
		default:
			w.maybeSendDSN(ctx, e.ID, msg, *rcpt, out, DSNActionRelayed, reply, nil)
		}
		changed = true
	}

	if !changed {
		return nil
	}
	if AllDone(msg) {
		return w.finishEntry(ctx, e.ID, msg, now)
	}
	return w.queue.Save(ctx, e.ID, msg)
}

// expireEntry notifies return-path for pending recipients and removes the queue entry.
func (w *Worker) expireEntry(ctx context.Context, e QueueEntry) error {
	msg := e.Msg
	w.log.Info("queue message expired", "id", e.ID, "return_path", msg.ReturnPath)
	out, _ := w.queue.OpenOutbound(ctx, msg, nil, "")
	returnPath := strings.TrimSpace(msg.ReturnPath)
	for i := range msg.Recipients {
		if !recipientPending(msg.Recipients[i]) {
			continue
		}
		msg.Recipients[i].LastDiag = "delivery time expired"
		if returnPath != "" {
			w.maybeSendDSN(ctx, e.ID, msg, msg.Recipients[i], out, DSNActionFailed, RemoteReply{}, fmt.Errorf("delivery time expired"))
		}
		MarkPermanentFail(&msg, i)
	}
	return w.finishEntry(ctx, e.ID, msg, time.Now())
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
	acc, _, err := w.dir.ResolveEmail(ctx, returnPath)
	return err == nil && acc.Active
}

func (w *Worker) deliverBounce(ctx context.Context, returnPath string, raw []byte) error {
	if w.returnPathLocal(ctx, returnPath) {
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
