// SMTP session state machine for one client connection.
package smtp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/BeaverMail/beavermaild/internal/directory"
	"github.com/BeaverMail/beavermaild/internal/mail"
	"github.com/BeaverMail/beavermaild/internal/mailauth"
	"github.com/BeaverMail/beavermaild/internal/sasl"
	"github.com/BeaverMail/beavermaild/internal/security"
	"github.com/BeaverMail/beavermaild/internal/storage"
	"github.com/BeaverMail/beavermaild/internal/tlsload"
)

type session struct {
	log   *slog.Logger
	conn  net.Conn
	r     *bufio.Reader
	dir   *directory.Local
	inbox *mail.Inbox
	queue *mail.Queue
	tls   *tlsload.Certs

	secure      bool
	vrfyEnabled bool
	submission  bool
	requireTLS  bool // inbound client in smtp.require_starttls_from: no mail before STARTTLS
	pipelining  bool
	ehlo        bool // an EHLO reply listed the extensions in this phase (cleared by HELO and STARTTLS)
	dataLimits  DataLimits

	filter          MessageFilter
	filterTmpDir    string
	filterTimeoutMs int
	filterSeq       int
	filterTxnID     string
	mailAuth        *mailauth.Verifier
	heloDomain      string
	authState       mailauth.SessionState
	authDone        bool // FinishEom ran for this transaction (Authentication-Results can be added)
	iprevPTR        string
	iprevResult     string
	iprevDone       bool
	clientASN       uint32
	clientCountry   string
	asnDone         bool
	asnLookup       *ASNLookup

	principal   directory.Principal
	authGate    security.AuthGate
	sendGate    security.SendGate
	greylist    *Greylist
	readTimeout time.Duration
	hostname    string       // banner and EHLO name
	curCmd      string       // command being answered, for reply logging (MAIL/RCPT keep their argument)
	stopping    *atomic.Bool // server shutdown flag (nil when not served by a Server)

	mailFrom  string // "" is the null reverse-path (bounces); inTxn tells whether MAIL was accepted
	inTxn     bool
	held      *bytes.Buffer // replies RFC 2920 3.2 (2) lets go out together; nil when not holding
	txnRcpts  int           // RCPT commands accepted, or refused for quota, in this transaction
	mailRet   mail.RetMode
	mailEnvid string
	mailBody  string
	mailUTF8  bool
	mailSize  int // SIZE declared in MAIL (RFC 1870), 0 when absent
	rcpt      []rcptTarget
	quota     *mail.QuotaPlan // copies of the accepted recipients; nil until the first local one

	// Session-wide abuse counters (RFC 5321 7.8).
	goodRcpts, badRcpts, unknownCmds int
	mailCmds, accepted               int // inbound: MAIL commands and messages accepted (DNS-work limits)
	heloCmds                         int // inbound: EHLO/HELO commands (each one is an SPF check)
	nonMailCmds                      int // commands since the last accepted message, MAIL/RCPT/DATA/BDAT/QUIT/AUTH aside
	errReplies, rcptOvershoot        int // since the last accepted message: 4xx/5xx replies, RCPT past MaxRecipients
	// postmasters caches ResolvePostmaster per tenant: it scans every account, and a client could
	// otherwise repeat RCPT TO:<postmaster@...> up to MaxRecipients times per transaction.
	postmasters map[uint32][]storage.Account

	spool    *spool             // the message being received, DATA or BDAT; nil between transactions
	bdatCR   *mail.BareCRWriter // BDAT: chunks go through BareCR into spool
	bdatBuf  []byte             // BDAT: copy buffer, one per session
	bdatUsed bool
}

type rcptTarget struct {
	address   string
	accountID uint32 // 0 = outbound queue recipient (unless report is set)
	notify    mail.NotifyFlags
	orcpt     string
	report    string // dmarc|tls: goes to the domain report store, never an INBOX
}

func newSession(log *slog.Logger, conn net.Conn, dir *directory.Local, inbox *mail.Inbox, queue *mail.Queue, certs *tlsload.Certs, secure, vrfyEnabled, submission bool, limits DataLimits, filter MessageFilter, filterTmpDir string, filterTimeoutMs int, mailAuth *mailauth.Verifier, gate security.AuthGate, sendGate security.SendGate, greylist *Greylist, asnLookup *ASNLookup, readTimeout time.Duration) *session {
	if filter == nil {
		filter = NopFilter{}
	}
	if gate == nil {
		gate = security.NopGate{}
	}
	if sendGate == nil {
		sendGate = security.NopSendGate{}
	}
	if filterTimeoutMs <= 0 {
		filterTimeoutMs = 10000
	}
	return &session{
		log:             log,
		conn:            conn,
		r:               bufio.NewReader(conn),
		dir:             dir,
		inbox:           inbox,
		queue:           queue,
		tls:             certs,
		secure:          secure,
		vrfyEnabled:     vrfyEnabled,
		submission:      submission,
		dataLimits:      limits.withDefaults(),
		filter:          filter,
		filterTmpDir:    filterTmpDir,
		filterTimeoutMs: filterTimeoutMs,
		mailAuth:        mailAuth,
		authGate:        gate,
		sendGate:        sendGate,
		greylist:        greylist,
		asnLookup:       asnLookup,
		readTimeout:     readTimeout,
		hostname:        "localhost",
	}
}

func (s *session) run(ctx context.Context) error {
	s.log.Debug("smtp connect", "ip", s.clientIP(), "submission", s.submission)
	// On implicit TLS the banner's write runs the handshake, which reads the ClientHello: without a
	// read deadline a client that never sends one held its session forever.
	s.bumpReadDeadline()
	// Implicit TLS: handshake first, so a client that never completes it costs no PTR, ASN or filter
	// call. Both directions are bounded, as STARTTLS is by the reply write and the command read.
	if tc, ok := s.conn.(*tls.Conn); ok {
		if s.readTimeout > 0 {
			_ = s.conn.SetWriteDeadline(time.Now().Add(s.readTimeout))
		}
		if err := tc.Handshake(); err != nil {
			return err
		}
	}
	// The connect filter runs before the greeting, which it decides: 220, or 554 in its place (RFC 5321
	// 3.1, 4.3.2). After a 220 its refusal was a reply to no command.
	s.ensureIPRev(ctx)
	s.ensureASN(ctx)
	if out, err := s.runFilter(ctx, FilterPhaseConnect, nil, ""); err != nil {
		return err
	} else if out.Action == FilterActionReject {
		return s.refuseSession()
	} else if out.Action != FilterActionAccept {
		// The greeting is 220 or 554 (RFC 5321 4.3.2): any other outcome closes with 421 (3.8).
		_ = s.writef(replyConnectionTempfail)
		return nil
	}
	if err := s.writef("220 %s ESMTP BeaverMail", s.hostname); err != nil {
		return err
	}
	// Commands are read and run one at a time: reading a whole pipelined group first let a client
	// that never ends one (every TCP segment cut mid-line) grow it without limit.
	mailBlocked := false
	for {
		// RFC 2920 3.2 (7): held replies go out before a read that would wait for the client (no
		// whole line buffered, a partial one included); past maxHeldReplies they go out anyway, so
		// a client that keeps pipelining cannot grow them.
		if !s.lineBuffered() || (s.held != nil && s.held.Len() >= maxHeldReplies) {
			if err := s.flushReplies(); err != nil {
				return err
			}
		}
		line, err := s.readLine()
		cmd, arg := cmdLineTooLong, ""
		switch {
		case errors.Is(err, errLineTooLong):
		case err != nil:
			return err
		case line == "":
			continue
		default:
			cmd, arg = parseCommand(line)
		}
		// Never keep other arguments: AUTH carries credentials.
		s.curCmd = cmd
		if cmd == "MAIL" || cmd == "RCPT" {
			s.curCmd = cmd + " " + arg
		}
		// RFC 2920 3.2 (2): replies to RSET, MAIL and RCPT inside a group go out together; any
		// other command sends them first (5)-(6).
		if s.pipelining && groupedReply(cmd) {
			s.holdReplies()
		} else if err := s.flushReplies(); err != nil {
			return err
		}
		stop, blockMail, err := s.dispatch(ctx, cmd, arg, mailBlocked)
		if blockMail {
			mailBlocked = true
		}
		if err != nil || stop {
			_ = s.flushReplies() // what was answered still reaches the client
		}
		if errors.Is(err, errCloseSession) {
			return nil
		}
		if err != nil {
			return err
		}
		if stop {
			return nil
		}
		if s.errReplies > MaxErrors {
			_ = s.writef(replyTooManyErrors)
			return s.flushReplies()
		}
		// A refused MAIL blocks the RCPT and DATA of its own group only: the group ends at a command
		// that must be its last (RFC 2920 3.1) or where the input runs out.
		if !s.pipelining || !pipelineContinues(cmd) || !s.lineBuffered() {
			mailBlocked = false
		}
	}
}

// refuseSession answers a client refused at connect: 554 in place of the 220, then 503 to every
// command until QUIT, which a server sending 554 MUST wait for (RFC 5321 3.1). MaxErrors ends the
// session of a client that never sends it (7.8).
func (s *session) refuseSession() error {
	if err := s.writef(replyConnectionRejected); err != nil {
		return err
	}
	for {
		line, err := s.readLine()
		if err != nil && !errors.Is(err, errLineTooLong) {
			return err
		}
		s.curCmd, _ = parseCommand(line)
		if s.curCmd == "QUIT" {
			return s.writef(replyBye)
		}
		if err := s.writef(replyBadSequence); err != nil {
			return err
		}
		if s.errReplies > MaxErrors {
			return s.writef(replyTooManyErrors)
		}
	}
}

// lineBuffered reports whether a whole command line is already buffered, so reading it does not wait.
func (s *session) lineBuffered() bool {
	b, _ := s.r.Peek(s.r.Buffered())
	return bytes.IndexByte(b, '\n') >= 0
}

// maxHeldReplies bounds the replies held for one pipelined group (RFC 2920 3.2 (2) is a SHOULD).
const maxHeldReplies = 4096

// groupedReply reports the commands whose replies RFC 2920 3.2 (2) lets a server hold and send
// together with the rest of the group.
func groupedReply(cmd string) bool { return cmd == "RSET" || cmd == "MAIL" || cmd == "RCPT" }

// holdReplies makes writef collect replies instead of writing them, until flushReplies.
func (s *session) holdReplies() {
	if s.held == nil {
		s.held = new(bytes.Buffer)
	}
}

// flushReplies writes the held replies in one write and stops holding.
func (s *session) flushReplies() error {
	if s.held == nil {
		return nil
	}
	held := s.held
	s.held = nil
	if held.Len() == 0 {
		return nil
	}
	return s.write(held.String())
}

// pipelineContinues reports the commands that do not end a pipelined group: those RFC 2920 3.1 allows
// anywhere in one, plus NOOP, HELP, VRFY, EXPN and the like, tolerated there although 3.1 puts them last.
func pipelineContinues(cmd string) bool {
	switch cmd {
	case "MAIL", "RCPT", "RSET", "NOOP", "HELP", "VRFY", "EXPN", "ETRN", "ATRN", "BURL":
		return true
	default:
		return false
	}
}

func (s *session) dispatch(ctx context.Context, cmd, arg string, mailBlocked bool) (stop, blockMail bool, err error) {
	// A BDAT chunk leaves the stream before any check can answer: every reply, a refusal
	// included, comes after the data (RFC 3030 2). Left unread it would be parsed as commands
	// (SMTP smuggling through BDAT).
	var chunk bdatChunk
	if cmd == "BDAT" {
		if chunk, err = s.consumeBDAT(arg, mailBlocked); err != nil {
			return false, false, err
		}
	}
	switch cmd {
	case "MAIL", "RCPT", "DATA", "BDAT", "QUIT", "AUTH": // AUTH has its own limiter (authGate)
	default:
		if s.nonMailCmds++; s.nonMailCmds > MaxNonMailCommands {
			return true, false, s.writef(replyTooManyNonMail)
		}
	}
	// Submission without TLS is of no use (AUTH needs it), and smtp.require_starttls_from names inbound
	// clients that must use TLS (RFC 3207 6): like a server that requires TLS, answer every command but
	// NOOP, EHLO, STARTTLS and QUIT with 530 (RFC 3207 4). AUTH keeps the more specific 538 5.7.11 of
	// RFC 4954 6.
	if s.tlsBlocks() {
		switch cmd {
		case "NOOP", "EHLO", "STARTTLS", "QUIT", "AUTH":
		default:
			return false, cmd == "MAIL", s.writef(replyTLSRequired)
		}
	}
	switch cmd {
	case "EHLO", "HELO":
		// RFC 5321 4.1.4: a bad EHLO gets 501 and leaves the state alone; a good one resets like RSET.
		domain, _, _ := strings.Cut(strings.TrimSpace(arg), " ")
		// RFC 5321 4.1.1.1: Domain / address-literal, never control characters (NUL, TAB...), which would
		// reach the SPF lookup, the logs and the filters.
		if domain == "" || strings.IndexFunc(domain, unicode.IsControl) >= 0 {
			return false, false, s.writef(replySyntaxHelo)
		}
		if !s.submission {
			if s.heloCmds++; s.heloCmds > MaxHeloPerSession {
				return true, false, s.writef(replyTooManyHelo)
			}
		}
		s.reset()
		s.heloDomain = domain
		s.pipelining = cmd == "EHLO"
		s.ehlo = cmd == "EHLO"
		s.checkSPFEhlo(ctx)
		if err := s.filterHelo(ctx); err != nil {
			return false, false, err
		}
		return false, false, s.writeEHLO(cmd == "EHLO")
	case "STARTTLS":
		if strings.TrimSpace(arg) != "" {
			return false, false, s.writef("501 5.5.4 Syntax: STARTTLS takes no parameters") // RFC 3207 4
		}
		return false, false, s.cmdStartTLS()
	case "AUTH":
		return false, false, s.cmdAuth(ctx, arg)
	case "MAIL":
		block, err := s.handleMail(ctx, arg)
		return false, block, err
	case "RCPT":
		return false, false, s.handleRcpt(ctx, arg, mailBlocked)
	case "DATA":
		// RFC 5321 4.1.1.4: data = "DATA" CRLF. Taking "DATA x" as DATA would read as message text the
		// commands a peer that refuses it (Postfix, Exim) sees as commands.
		if arg != "" {
			return false, false, s.writef(replySyntaxDATA)
		}
		if mailBlocked {
			return false, false, s.writef(replyBadSequence)
		}
		return false, false, s.handleDATA(ctx)
	case "BDAT":
		if mailBlocked {
			return false, false, s.writef(replyBadSequence)
		}
		return false, false, s.cmdBDAT(ctx, chunk)
	case "HELP":
		return false, false, s.cmdHelp(arg)
	case "VRFY":
		return false, false, s.cmdVrfy(ctx, arg)
	case "EXPN":
		return false, false, s.cmdExpn(arg)
	case "ETRN", "ATRN", "BURL", "TURN", "SEND", "SOML", "SAML":
		return false, false, s.writef(replyNotImplemented)
	case cmdLineTooLong:
		return false, false, s.writef(replyLineTooLong)
	case "RSET":
		if arg != "" { // RFC 5321 4.1.1.5: 250 is owed to RSET "with no arguments"
			return false, false, s.writef(replySyntaxRSET)
		}
		s.reset()
		return false, false, s.writef(replyOK)
	case "NOOP":
		return false, false, s.writef(replyOK)
	case "QUIT":
		_ = s.writef(replyBye)
		return true, false, nil
	default:
		// RFC 5321 4.2.4: 500 for an unknown command, 502 only for known but unimplemented ones.
		if s.unknownCmds++; s.unknownCmds >= MaxUnknownCommands {
			return true, false, s.writef(replyTooManyUnknown)
		}
		return false, false, s.writef(replyUnrecognized)
	}
}

func (s *session) handleMail(ctx context.Context, arg string) (blockMail bool, err error) {
	_ = ctx
	if s.submission && !s.secure {
		return true, s.writef(replyTLSRequired)
	}
	// Before any DNS work: inbound sessions get a bounded number of transactions, and fewer that
	// deliver nothing (MaxMailPerSession, MaxIdleMail).
	if !s.submission {
		if s.mailCmds++; s.mailCmds > MaxMailPerSession || s.mailCmds-s.accepted > MaxIdleMail {
			_ = s.writef(replyTooManyMail)
			return true, errCloseSession
		}
	}
	// RFC 5321 4.1.4: EHLO/HELO opens the session, and MAIL MUST NOT be sent inside an open transaction.
	if s.heloDomain == "" {
		return true, s.writef(replyNoHelo)
	}
	if s.inTxn {
		return true, s.writef(replyNestedMail)
	}
	addr, declaredSize, mailParams, ok := parseMailArg(arg)
	if !ok {
		return true, s.writef(replySyntaxMail)
	}
	if mailParams.Unsupported != "" {
		return true, s.writef(mailParams.Unsupported)
	}
	body := strings.ToUpper(strings.TrimSpace(mailParams.Body))
	switch body {
	case "", "7BIT", "8BITMIME":
	default:
		if body == "BINARYMIME" {
			return true, s.writef(replyBinaryNotSupported)
		}
		return true, s.writef(replySyntaxMail)
	}
	// RFC 5321 4.1.1.2: Reverse-path = Path / "<>"; the null path carries bounces, DSNs and MDNs.
	if addr != "" && !validEnvelopeAddress(addr) {
		return true, s.writef(replySyntaxMail)
	}
	if addressNeedsUTF8(addr) && !mailParams.SMTPUTF8 {
		return true, s.writef(replyUTF8RequiredMail)
	}
	if declaredSize > s.dataLimits.MaxMessageBytes {
		return true, s.writef(replyMessageTooLarge)
	}
	if s.submission && s.principal.AccountID == 0 {
		return true, s.writef(replyAuthRequired)
	}
	// RFC 7505 4.1: a sender domain with a null MX accepts no mail, so no bounce could reach it. A DNS
	// failure lets the mail through: the check must not delay legitimate senders. Only well-formed
	// domains are checked: Go answers "not found" to any other name without asking the DNS, and such
	// names (up to the 12 KB command line) would only fill the cache.
	if !s.submission && addr != "" {
		if d, err := DomainFromAddress(addr); err == nil && validDomain(d) && isNullMX(ctx, d) {
			return true, s.writef(replySenderNullMX)
		}
	}
	// A null path impersonates no one and must stay null (RFC 5321 4.5.5, 6.1).
	if s.submission && addr != "" {
		resolved, ok := resolveSubmissionMailFrom(s.principal, addr)
		if !ok {
			return true, s.writef(replySenderRejected)
		}
		addr = resolved
	}
	s.reset()
	s.inTxn = true
	s.mailFrom = addr
	s.mailRet = mailParams.Ret
	s.mailEnvid = mailParams.Envid
	if body == "" {
		s.mailBody = "7BIT"
	} else {
		s.mailBody = body
	}
	s.mailUTF8 = mailParams.SMTPUTF8 || addressNeedsUTF8(addr)
	s.mailSize = declaredSize
	s.checkSPFMailFrom(ctx)
	if out, err := s.runFilter(ctx, FilterPhaseMail, nil, ""); err != nil {
		return true, err
	} else if out.Action != FilterActionAccept {
		reply, _ := s.replyFilterAction(out.Action)
		if reply == "" {
			reply = replyFilterReject
		}
		return true, s.writef(reply)
	}
	return false, s.writef(replyMailOK)
}

func (s *session) handleRcpt(ctx context.Context, arg string, mailBlocked bool) error {
	if mailBlocked {
		return s.writef(replyBadSequence)
	}
	addr, rcptParams, ok := parseRcptArg(arg)
	if !ok {
		return s.writef(replySyntaxRcpt)
	}
	if rcptParams.Unsupported != "" {
		return s.writef(rcptParams.Unsupported)
	}
	if !s.inTxn {
		return s.writef(replyBadSequence)
	}
	if s.txnRcpts >= MaxRecipients {
		// RFC 5321 4.5.3.1.10: the client sends the rest in a new transaction, so these refusals
		// are no error; past as many again they are (Postfix's smtpd_recipient_overshoot_limit).
		if s.rcptOvershoot++; s.rcptOvershoot > MaxRecipients {
			s.errReplies++
		}
		return s.writef(replyTooManyRcpts)
	}
	// RFC 6531 3.3: UTF-8 in a parameter value (a "utf-8" ORCPT, RFC 6533 3) only with SMTPUTF8.
	if addressNeedsUTF8(rcptParams.Orcpt) && !s.mailUTF8 {
		return s.writef(replySyntaxRcpt)
	}
	// RFC 5321 4.5.1: "RCPT TO:<Postmaster>" with no domain MUST be accepted.
	if strings.EqualFold(addr, directory.PostmasterLocalPart) && !s.submission {
		return s.acceptPostmaster(ctx, rcptParams)
	}
	if !validEnvelopeAddress(addr) {
		return s.writef(replySyntaxRcpt)
	}
	if addressNeedsUTF8(addr) && !s.mailUTF8 {
		return s.writef(replyUTF8Required)
	}
	domName, err := DomainFromAddress(addr)
	if err != nil {
		return s.writef(replySyntaxRcpt)
	}
	dom, err := s.dir.LookupDomain(ctx, domName)
	if err != nil {
		if errors.Is(err, directory.ErrNotFound) {
			if !s.submission {
				return s.writef(replyRelayDenied)
			}
			// RFC 6409 4.2 MUST, 5.1: a submission leaves only with fully qualified, well-formed domains
			// (an address literal is not a domain and keeps its own handling).
			if !strings.HasPrefix(domName, "[") {
				if !validDomain(domName) {
					return s.writef(replyRcptDomainSyntax)
				}
				if !strings.Contains(domName, ".") {
					return s.writef(replyRcptDomainNotFQ)
				}
			}
			if s.queue == nil {
				return s.writef(replyDomainUnknown)
			}
			if ok, err := s.allowGreylist(ctx, addr); err != nil {
				return err
			} else if !ok {
				return s.writef("452 4.2.2 Try again later")
			}
			return s.addRcpt(ctx, normalizeEnvelopeAddress(addr), rcptTarget{
				address: normalizeEnvelopeAddress(addr),
				notify:  rcptParams.Notify,
				orcpt:   rcptParams.Orcpt,
			})
		}
		return err
	}
	target := rcptTarget{
		address: normalizeEnvelopeAddress(addr),
		notify:  rcptParams.Notify,
		orcpt:   rcptParams.Orcpt,
		report:  reportKindForAddress(addr),
	}
	targets := []rcptTarget{target}
	// Report addresses skip account lookup so a catch-all cannot swallow them.
	if target.report == "" {
		accounts, err := s.resolveLocalRcpt(ctx, addr, domName)
		if errors.Is(err, directory.ErrNotFound) && strings.EqualFold(localPart(addr), directory.PostmasterLocalPart) {
			accounts, err = s.resolvePostmaster(ctx, dom.TenantID)
		}
		if errors.Is(err, directory.ErrNotFound) {
			return s.unknownRcpt()
		}
		if err != nil {
			return err
		}
		targets = targets[:0]
		for _, acc := range accounts {
			if acc.Active {
				t := target
				t.accountID = acc.ID
				targets = append(targets, t)
			}
		}
		if len(targets) == 0 {
			return s.writef(replyUserInactive)
		}
	}
	if ok, err := s.allowGreylist(ctx, addr); err != nil {
		return err
	} else if !ok {
		return s.writef("452 4.2.2 Try again later")
	}
	return s.addRcpt(ctx, normalizeEnvelopeAddress(addr), targets...)
}

// acceptPostmaster takes the bare "Postmaster" recipient for the instance admins (RFC 5321 4.5.1).
func (s *session) acceptPostmaster(ctx context.Context, params RcptParams) error {
	accounts, err := s.resolvePostmaster(ctx, 0)
	if errors.Is(err, directory.ErrNotFound) {
		return s.writef(replyUserUnknown)
	}
	if err != nil {
		return err
	}
	addr := directory.PostmasterLocalPart
	if ok, err := s.allowGreylist(ctx, addr); err != nil {
		return err
	} else if !ok {
		return s.writef("452 4.2.2 Try again later")
	}
	targets := make([]rcptTarget, 0, len(accounts))
	for _, acc := range accounts {
		targets = append(targets, rcptTarget{address: addr, notify: params.Notify, orcpt: params.Orcpt, accountID: acc.ID})
	}
	return s.addRcpt(ctx, addr, targets...)
}

// resolvePostmaster is directory.ResolvePostmaster, looked up once per tenant and session.
func (s *session) resolvePostmaster(ctx context.Context, tenantID uint32) ([]storage.Account, error) {
	if accounts, ok := s.postmasters[tenantID]; ok {
		return accounts, nil
	}
	accounts, err := s.dir.ResolvePostmaster(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if s.postmasters == nil {
		s.postmasters = map[uint32][]storage.Account{}
	}
	s.postmasters[tenantID] = accounts
	return accounts, nil
}

// addRcpt adds the recipient's targets to the transaction unless the rcpt-phase filter refuses it: a
// refused recipient must not get the message anyway.
func (s *session) addRcpt(ctx context.Context, addr string, targets ...rcptTarget) error {
	// A repeated recipient is accepted once, as Postfix's duplicate filter does: 1000 RCPT of one
	// address sent 1000 copies (and success DSNs) of a message the send limit counts once. It still
	// counts toward MaxRecipients, and not as a good recipient against harvesting. The match is exact
	// on the local part (case-sensitive, RFC 5321 2.4): Bob@ and bob@ stay two remote recipients
	// (local copies are one per account anyway). The first RCPT's NOTIFY and ORCPT win.
	for _, t := range s.rcpt {
		if t.address == addr {
			s.txnRcpts++
			return s.writef(replyRcptOK)
		}
	}
	// A full mailbox is refused here, for this recipient only: found at the end of DATA it refuses
	// the message for every recipient (one reply, RFC 5321 4.2.5). With the SIZE of MAIL the message
	// must fit, without it there must be some room. After the duplicate check and the greylist: the
	// check reads the store. It counts toward MaxRecipients instead of MaxErrors (see writef).
	local := localAccounts(targets)
	if len(local) > 0 {
		if s.quota == nil {
			s.quota = s.inbox.NewQuotaPlan()
		}
		err := s.quota.Check(ctx, local, uint64(max(s.mailSize, 1)))
		if errors.Is(err, mail.ErrOverQuota) {
			s.txnRcpts++
			if errors.Is(err, mail.ErrLargerThanQuota) {
				return s.writef(replyRcptOverQuotaSize)
			}
			return s.writef(replyRcptMailboxFull)
		}
		if err != nil {
			return err
		}
	}
	n := len(s.rcpt)
	s.rcpt = append(s.rcpt, targets...)
	if out, err := s.runFilter(ctx, FilterPhaseRcpt, []string{addr}, ""); err != nil {
		s.rcpt = s.rcpt[:n]
		return err
	} else if out.Action != FilterActionAccept {
		s.rcpt = s.rcpt[:n]
		reply, _ := s.replyFilterAction(out.Action)
		if reply == "" {
			reply = replyFilterReject
		}
		return s.writef(reply)
	}
	if len(local) > 0 {
		s.quota.Reserve(local)
	}
	s.txnRcpts++
	s.goodRcpts++
	return s.writef(replyRcptOK)
}

// localAccounts returns the mailboxes among targets: not the outbound queue, not a report store.
func localAccounts(targets []rcptTarget) []uint32 {
	var ids []uint32
	for _, t := range targets {
		if t.accountID != 0 && t.report == "" {
			ids = append(ids, t.accountID)
		}
	}
	return ids
}

// unknownRcpt answers an unknown recipient; a session that mostly probes unknown addresses is closed
// (RFC 5321 7.8, address harvesting).
func (s *session) unknownRcpt() error {
	s.badRcpts++
	if s.badRcpts >= MaxBadRecipients && s.badRcpts > s.goodRcpts {
		_ = s.writef(replyTooManyBadRcpts)
		return errCloseSession
	}
	return s.writef(replyUserUnknown)
}

// errCloseSession ends the session after a final reply has been written.
var errCloseSession = errors.New("smtp: session closed by server")

// localPart returns the part of addr before the last "@".
func localPart(addr string) string {
	if i := strings.LastIndexByte(addr, '@'); i >= 0 {
		return addr[:i]
	}
	return addr
}

// allowGreylist applies persistent greylisting only to unauthenticated inbound mail.
func (s *session) allowGreylist(ctx context.Context, rcpt string) (bool, error) {
	if s.greylist == nil || s.submission || s.principal.AccountID != 0 {
		return true, nil
	}
	return s.greylist.Allow(ctx, s.clientIP(), s.mailFrom, rcpt)
}

func (s *session) handleDATA(ctx context.Context) error {
	if s.bdatUsed {
		return s.writef(replyBDATInProgress)
	}
	if len(s.rcpt) == 0 {
		return s.writef(replyBadSequence)
	}
	if out, err := s.runFilter(ctx, FilterPhaseData, s.rcptAddresses(), ""); err != nil {
		return err
	} else if out.Action != FilterActionAccept {
		reply, _ := s.replyFilterAction(out.Action)
		if reply == "" {
			reply = replyFilterReject
		}
		return s.writef(reply)
	}
	sp, err := newSpool(s.inbox.Blobs().TempFile)
	if err != nil { // before 354: the client has sent nothing yet
		s.log.Warn("smtp spool", slog.Any("err", err))
		return s.writef(replyLocalError)
	}
	s.spool = sp
	if err := s.writef(replyDataStart); err != nil {
		return err
	}
	err = readDATA(s.r, s.dataLimits, sp, s.bumpReadDeadline)
	// SMTP smuggling: past a bare CR/LF, or a line too long to check, the end of data is unknowable,
	// and resuming after the next "." could run attacker text as commands. Answer and hang up, as
	// Postfix does; the same when the drain of any other failed DATA meets broken framing.
	if errors.Is(err, ErrBareLF) || errors.Is(err, ErrLineTooLong) {
		_ = s.writef(dataErrorResponse(err))
		return errCloseSession
	}
	if errors.Is(err, errSpoolWrite) {
		s.log.Warn("smtp spool", slog.Any("err", err))
	}
	if err != nil {
		if !drainDATA(s.r, s.dataLimits, s.bumpReadDeadline) {
			_ = s.writef(dataErrorResponse(err))
			return errCloseSession
		}
		if werr := s.writef(dataErrorResponse(err)); werr != nil {
			return werr
		}
		s.reset()
		return nil
	}
	return s.deliverAfterFilter(ctx)
}

// filterHelo runs the helo-phase plugin filter before the EHLO/HELO response.
func (s *session) filterHelo(ctx context.Context) error {
	out, err := s.runFilter(ctx, FilterPhaseHelo, nil, "")
	if err != nil {
		return err
	}
	if out.Action == FilterActionAccept {
		return nil
	}
	reply, _ := s.replyFilterAction(out.Action)
	if reply == "" {
		reply = replyFilterReject
	}
	return s.writef(reply)
}

func (s *session) writeEHLO(extended bool) error {
	if !extended {
		return s.writef("250 %s", s.hostname)
	}
	lines := []string{
		"250-" + s.hostname,
		"250-ENHANCEDSTATUSCODES",
		"250-8BITMIME",
		"250-SMTPUTF8",
		"250-CHUNKING",
		"250-DSN",
		"250-PIPELINING",
		fmt.Sprintf("250-SIZE %d", s.dataLimits.MaxMessageBytes),
	}
	if s.vrfyEnabled {
		lines = append(lines, "250-VRFY", "250-EXPN")
	}
	if s.tls != nil && !s.secure {
		lines = append(lines, "250-STARTTLS")
	}
	if s.submission && s.secure {
		lines = append(lines, "250-AUTH PLAIN LOGIN")
	}
	// One write for the whole multi-line reply (as Postfix/Exim do): naive clients read the
	// socket once after EHLO and otherwise take a leftover "250-..." line as the AUTH reply.
	// RFC 5321 4.1.1.1 / RFC 2034 3: the last line is an ehlo-keyword too, with no enhanced status code.
	lines[len(lines)-1] = "250 " + strings.TrimPrefix(lines[len(lines)-1], "250-")
	reply := strings.Join(lines, "\r\n") + "\r\n"
	if replyHook != nil {
		replyHook(s.curCmd, reply)
	}
	return s.write(reply)
}

// cmdAuth handles AUTH on submission listeners after TLS is active (RFC 4954 4).
func (s *session) cmdAuth(ctx context.Context, arg string) error {
	if !s.submission {
		return s.writef(replyNotImplemented)
	}
	if !s.secure {
		return s.writef(replyTLSRequiredAuth)
	}
	// AUTH is an extension: it exists once an EHLO reply has listed it (RFC 5321 2.2.1), so not
	// before EHLO, after HELO, or after STARTTLS until EHLO again (RFC 3207 4.2).
	if !s.ehlo {
		return s.writef(replyAuthNoEHLO)
	}
	// One successful AUTH per session, and none inside a mail transaction (both MUST, 503).
	if s.principal.AccountID != 0 || s.inTxn {
		return s.writef(replyBadSequence)
	}
	mech, rest := splitAuthArg(arg)
	switch {
	case mech == "":
		return s.writef(replyAuthSyntax)
	case strings.EqualFold(mech, "PLAIN"):
		return s.authPlain(ctx, rest)
	case strings.EqualFold(mech, "LOGIN"):
		return s.authLogin(ctx, rest)
	default:
		return s.writef("504 5.5.4 Unrecognized authentication type")
	}
}

// SASL exchange replies (RFC 4954 4).
const (
	replyAuthCancelled = "501 5.0.0 Authentication cancelled"
	replyAuthBase64    = "501 5.5.2 Cannot decode response"
	replyAuthLineLong  = "500 5.5.6 Authentication exchange line is too long"
	replyAuthBadCreds  = "535 5.7.8 Authentication credentials invalid"
	replyAuthNoEHLO    = "503 5.5.1 Send EHLO first: AUTH was not advertised"
	replyAuthSyntax    = "501 5.5.4 Syntax: AUTH mechanism [initial-response]"
)

// authResponse sends challenge and reads the client's answer. It returns the decoded bytes, or
// the reply that ends the exchange: "*" cancels (501), anything not BASE64 is refused (501), and a
// line past the authentication buffer fails the command (500 5.5.6), not the session.
func (s *session) authResponse(challenge string) (data []byte, reply string, err error) {
	if err := s.writef("334 " + challenge); err != nil {
		return nil, "", err
	}
	line, err := s.readLine()
	if errors.Is(err, errLineTooLong) {
		return nil, replyAuthLineLong, nil
	} else if err != nil {
		return nil, "", err
	}
	if strings.TrimSpace(line) == sasl.Cancel {
		return nil, replyAuthCancelled, nil
	}
	if data, err = sasl.DecodeResponse(line); err != nil {
		return nil, replyAuthBase64, nil
	}
	return data, "", nil
}

func (s *session) authPlain(ctx context.Context, initial string) error {
	var data []byte
	if initial = strings.TrimSpace(initial); initial != "" {
		var err error
		if data, err = sasl.DecodeResponse(initial); err != nil {
			return s.writef(replyAuthBase64)
		}
	} else {
		var reply string
		var err error
		if data, reply, err = s.authResponse(""); err != nil || reply != "" {
			if err != nil {
				return err
			}
			return s.writef(reply)
		}
	}
	authzid, user, pass, err := sasl.ParsePlain(data)
	if err != nil {
		return s.writef(replyAuthBadCreds)
	}
	if !sasl.AuthorizedAs(authzid, user) {
		return s.writef(replyAuthBadCreds) // RFC 4616 2: no rule lets one user act as another
	}
	return s.finishAuth(ctx, user, pass)
}

// authLogin is the LOGIN mechanism (draft-murchison-sasl-login): the server asks first, so an
// initial response is refused with 501 (RFC 4954 4).
func (s *session) authLogin(ctx context.Context, initial string) error {
	if strings.TrimSpace(initial) != "" {
		return s.writef("501 5.5.2 LOGIN takes no initial response")
	}
	user, reply, err := s.authResponse(base64.StdEncoding.EncodeToString([]byte("Username:")))
	if err != nil || reply != "" {
		if err != nil {
			return err
		}
		return s.writef(reply)
	}
	if len(user) == 0 {
		return s.writef(replyAuthBadCreds)
	}
	pass, reply, err := s.authResponse(base64.StdEncoding.EncodeToString([]byte("Password:")))
	if err != nil || reply != "" {
		if err != nil {
			return err
		}
		return s.writef(reply)
	}
	return s.finishAuth(ctx, string(user), string(pass))
}

func (s *session) finishAuth(ctx context.Context, user, pass string) error {
	ip := security.ClientIP(s.conn)
	if !s.authGate.AllowAuth(ip, user) {
		return s.writef("454 4.7.0 Too many authentication attempts, try again later")
	}
	p, err := s.dir.Authenticate(ctx, user, pass)
	if err != nil {
		if errors.Is(err, directory.ErrInvalidCredentials) || errors.Is(err, directory.ErrInactive) {
			// Only a wrong password counts toward the IP limit: a suspended client retrying with the right one
			// (often via a shared webmail IP) must not lock out everyone else.
			if errors.Is(err, directory.ErrInvalidCredentials) {
				s.authGate.RecordAuthFailure(ip, user)
			}
			return s.writef(replyAuthBadCreds)
		}
		return err
	}
	s.authGate.RecordAuthSuccess(ip, user)
	s.principal = p
	s.reset()
	return s.writef(replyAuthOK)
}

// senderAllowed reports whether mailFrom is the authenticated account (aliases later), compared in
// the directory's canonical form: an A-label or U-label domain is the same account, and an address
// that is another account's (sam, ſam) never folds into this one.
func senderAllowed(p directory.Principal, mailFrom string) bool {
	return directory.SameAddress(mailFrom, p.Email())
}

// resolveSubmissionMailFrom accepts the client envelope sender or substitutes placeholders (e.g.
// Claws unknown@localhost). Either way the envelope carries the account address as the directory
// stores it (A-label domain, canonical local part), not the client's spelling of it.
func resolveSubmissionMailFrom(p directory.Principal, mailFrom string) (string, bool) {
	if senderAllowed(p, mailFrom) {
		return p.Email(), true
	}
	if placeholderSender(mailFrom) {
		return normalizeEnvelopeAddress(p.Email()), true
	}
	return "", false
}

// placeholderSender reports MUAs that send a dummy envelope from instead of the account address.
func placeholderSender(mailFrom string) bool {
	mailFrom = strings.ToLower(strings.TrimSpace(mailFrom))
	local, _, ok := strings.Cut(mailFrom, "@")
	return ok && local == "unknown"
}

func splitAuthArg(arg string) (mech, rest string) {
	arg = strings.TrimSpace(arg)
	i := strings.IndexByte(arg, ' ')
	if i < 0 {
		return strings.ToUpper(arg), ""
	}
	return strings.ToUpper(strings.TrimSpace(arg[:i])), strings.TrimSpace(arg[i+1:])
}

func (s *session) cmdStartTLS() error {
	if s.secure {
		return s.writef(replyTLSAlreadyActive)
	}
	if s.tls == nil {
		return s.writef(replyTLSUnavailable)
	}
	if err := s.writef(replyTLSReady); err != nil {
		return err
	}
	tlsConn := s.tls.WrapServer(s.conn)
	if err := tlsConn.Handshake(); err != nil {
		return err
	}
	s.conn = tlsConn
	s.r = bufio.NewReader(tlsConn)
	s.secure = true
	// RFC 3207 4.2: forget everything learned before TLS; the client must send EHLO again.
	s.reset()
	s.heloDomain = ""
	s.pipelining = false
	s.ehlo = false
	s.authState = mailauth.SessionState{}
	return nil
}

func (s *session) reset() {
	s.inTxn = false
	s.txnRcpts = 0
	s.mailFrom = ""
	s.mailRet = mail.RetNone
	s.mailEnvid = ""
	s.mailBody = ""
	s.mailUTF8 = false
	s.mailSize = 0
	s.rcpt = s.rcpt[:0]
	s.quota = nil
	if s.spool != nil {
		s.spool.close()
		s.spool, s.bdatCR = nil, nil
	}
	s.bdatUsed = false
	s.filterTxnID = ""
	s.authState = mailauth.SessionState{SPFEhlo: s.authState.SPFEhlo}
	s.authDone = false
}

// resolveLocalRcpt maps a hosted address to its accounts: the mailbox itself, else the alias
// targets, else the domain catch-all. ErrNotFound when none applies.
func (s *session) resolveLocalRcpt(ctx context.Context, addr, domName string) ([]storage.Account, error) {
	acc, _, err := s.dir.ResolveEmail(ctx, addr)
	if err == nil {
		return []storage.Account{acc}, nil
	}
	if !errors.Is(err, directory.ErrNotFound) {
		return nil, err
	}
	accounts, err := s.dir.ResolveAlias(ctx, addr)
	if err == nil && len(accounts) > 0 {
		return accounts, nil
	}
	if err != nil && !errors.Is(err, directory.ErrNotFound) {
		return nil, err
	}
	acc, _, err = s.dir.ResolveCatchAll(ctx, domName)
	if err != nil {
		return nil, err
	}
	return []storage.Account{acc}, nil
}

// finishDelivery stores the message for local recipients and enqueues remote ones.
// finishDelivery stores and queues the message: header as it now stands, and the spooled body.
// The local copy is written to the blob store once, for every local recipient.
func (s *session) finishDelivery(ctx context.Context, header []byte) error {
	if s.submission && s.principal.AccountID != 0 {
		email := s.principal.Email()
		if !s.sendGate.AllowSend(email) {
			if err := s.writef(replySendRateLimited); err != nil {
				return err
			}
			s.reset()
			return nil
		}
	}
	var remotes []string
	// Final delivery (RFC 5321 §4.4): local copies carry the envelope sender as Return-Path,
	// replacing any the message brought along; relayed copies get none (the last hop adds it).
	local := prependHeader(stripHeaderFields(header, "Return-Path", nil), "Return-Path", "<"+s.mailFrom+">")
	// DATA has one reply for every recipient (RFC 5321 4.2.5): a full mailbox found after the first
	// copy was stored left that copy in place under a 552, and a retry delivered it twice. All the
	// mailboxes are checked together, with the real size, before any gets the message.
	// shortcut: quota can still fill between this check and DeliverBlob (concurrent deliveries), or
	// storage fail midway; both leave a partial delivery. Per-recipient replies need LMTP-style DATA.
	size := uint64(len(local)) + uint64(s.spool.bodyN)
	if err := s.inbox.NewQuotaPlan().Check(ctx, localAccounts(s.rcpt), size); err != nil {
		reply := replyMailboxFull
		if !errors.Is(err, mail.ErrOverQuota) {
			s.log.Warn("quota check failed", slog.Any("err", err))
			reply = replyLocalError
		}
		if err := s.writef(reply); err != nil {
			return err
		}
		s.reset()
		return nil
	}
	delivered := make(map[uint32]bool) // one copy per mailbox even when aliases or catch-all overlap
	var localBlob *mail.StoredBlob
	for _, t := range s.rcpt {
		if t.report != "" {
			if err := s.storeReport(ctx, t, header); err != nil {
				s.log.Warn("store report failed", "rcpt", t.address, slog.Any("err", err))
				if err := s.writef(replyLocalError); err != nil {
					return err
				}
				s.reset()
				return nil
			}
			continue
		}
		if t.accountID == 0 {
			remotes = append(remotes, t.address)
			continue
		}
		if delivered[t.accountID] {
			continue
		}
		delivered[t.accountID] = true
		if localBlob == nil {
			b, err := s.storeLocalCopy(ctx, local)
			if err != nil {
				s.log.Warn("deliver failed", "rcpt", t.address, slog.Any("err", err))
				if err := s.writef(replyLocalError); err != nil {
					return err
				}
				s.reset()
				return nil
			}
			localBlob = &b
		}
		if _, err := s.inbox.DeliverBlob(ctx, t.accountID, *localBlob); err != nil {
			if errors.Is(err, mail.ErrOverQuota) {
				if err := s.writef(replyMailboxFull); err != nil {
					return err
				}
				s.reset()
				return nil
			}
			s.log.Warn("deliver failed", "rcpt", t.address, slog.Any("err", err))
			if err := s.writef(replyLocalError); err != nil {
				return err
			}
			s.reset()
			return nil
		}
	}
	if len(remotes) > 0 {
		if s.queue == nil {
			if err := s.writef(replyOutboundUnavailable); err != nil {
				return err
			}
			s.reset()
			return nil
		}
		msg, err := s.spool.message(header)
		if err == nil {
			_, err = s.queue.EnqueueReader(ctx, s.buildEnvelopeDSN(remotes), msg)
		}
		if err != nil {
			s.log.Warn("enqueue failed", slog.Any("err", err))
			if err := s.writef(replyLocalError); err != nil {
				return err
			}
			s.reset()
			return nil
		}
	}
	s.notifyLocalSuccess(ctx, header)
	if s.submission && s.principal.AccountID != 0 {
		s.sendGate.RecordSend(s.principal.Email())
	}
	s.accepted++
	s.nonMailCmds, s.errReplies, s.rcptOvershoot = 0, 0, 0
	s.log.Info("smtp accepted", "ip", s.clientIP(), "from", s.mailFrom, "rcpts", s.rcptAddresses(), "size", int64(len(header))+s.spool.bodyN, "submission", s.submission, "tls", tlsload.Describe(s.conn))
	if err := s.writef(replyOK); err != nil {
		return err
	}
	s.reset()
	return nil
}

// storeLocalCopy writes the local copy (header, then the spooled body) to the blob store.
func (s *session) storeLocalCopy(ctx context.Context, header []byte) (mail.StoredBlob, error) {
	msg, err := s.spool.message(header)
	if err != nil {
		return mail.StoredBlob{}, err
	}
	return s.inbox.StoreBlob(ctx, msg)
}

// notifyLocalSuccess issues a "delivered" DSN for each local recipient that asked for one with
// NOTIFY=SUCCESS (RFC 3461 5.2.3 (a)). The messages are already stored: a failure here is logged.
// The DSN goes out with a null sender and NOTIFY=NEVER (RFC 3461 6.1).
func (s *session) notifyLocalSuccess(ctx context.Context, header []byte) {
	if s.mailFrom == "" {
		return
	}
	// RFC 3461 8, RFC 6533 7: a forged return path turns a success DSN into mail, with the message's
	// header fields, to a third party of the client's choice. Only an authenticated user or a sender
	// whose SPF passes gets one (like Exim, which offers DSN to no host by default).
	if s.principal.AccountID == 0 && s.authState.SPFMailFrom != "pass" {
		return
	}
	// One DSN per RCPT address: an alias has a target per mailbox, and delivery to them is final, as
	// to a list (RFC 3461 5.2.7.1). Before, an alias of N mailboxes sent N identical DSNs.
	notified := map[string]bool{}
	for _, t := range s.rcpt {
		if t.accountID == 0 || t.report != "" || !mail.NotifyWanted(t.notify, mail.DSNActionDelivered) || notified[t.address] {
			continue
		}
		notified[t.address] = true
		dsn := mail.BuildDSN(mail.DSNBuildOpts{
			ReturnPath: s.mailFrom, FinalRcpt: t.address, Orcpt: t.orcpt, Envid: s.mailEnvid, Ret: s.mailRet,
			Action: mail.DSNActionDelivered, Status: "2.0.0", OriginalRaw: header, Hostname: s.hostname,
		})
		var err error
		if acc, _, rerr := s.dir.ResolveEmail(ctx, s.mailFrom); rerr == nil && acc.Active {
			_, err = s.inbox.Deliver(ctx, acc.ID, dsn)
		} else if s.queue != nil {
			_, err = s.queue.EnqueueDSN(ctx, mail.EnvelopeDSN{Recipients: []mail.RcptDSN{{Address: s.mailFrom, Notify: mail.NotifyNever}}}, dsn)
		} else {
			err = errors.New("no outbound queue")
		}
		if err != nil {
			s.log.Warn("success dsn failed", "rcpt", t.address, "return_path", s.mailFrom, slog.Any("err", err))
		}
	}
}

// tlsBlocks reports whether this session refuses mail commands until STARTTLS: submission, or a
// client smtp.require_starttls_from names (RFC 3207 4, 6).
func (s *session) tlsBlocks() bool {
	return (s.submission || s.requireTLS) && !s.secure && s.tls != nil
}

// bdatChunk is a BDAT command with its data already off the stream.
type bdatChunk struct {
	size int
	last bool
	// err refuses the message once its chunk is read and dropped (answered as DATA would):
	// ErrMessageTooLarge, errHeaderTooLarge, ErrLineTooLong, ErrNUL, or errSpoolWrite (451).
	err error
}

// consumeBDAT parses a BDAT command and reads its chunk: into the spool when cmdBDAT will take it,
// discarded otherwise (a refused chunk, or one over the message limit). A size that cannot be
// parsed leaves no way to find the next command, so the session ends.
func (s *session) consumeBDAT(arg string, mailBlocked bool) (bdatChunk, error) {
	size, last, ok := parseBDAT(arg)
	if !ok {
		_ = s.writef(replySyntaxBDAT)
		return bdatChunk{}, fmt.Errorf("smtp: bdat syntax %q", arg)
	}
	c := bdatChunk{size: size, last: last}
	taken := s.inTxn && len(s.rcpt) > 0 && !mailBlocked && !s.tlsBlocks()
	if !taken || size > s.dataLimits.MaxMessageBytes || s.spool != nil && s.spool.size()+int64(size) > int64(s.dataLimits.MaxMessageBytes) {
		if taken {
			c.err = ErrMessageTooLarge
		}
		if err := discardBDATChunk(s.r, int64(size), s.bumpReadDeadline); err != nil {
			s.reset()
			return bdatChunk{}, err
		}
		return c, nil
	}
	if s.spool == nil {
		sp, err := newSpool(s.inbox.Blobs().TempFile)
		if err != nil {
			s.log.Warn("smtp spool", slog.Any("err", err))
			c.err = errSpoolWrite
			if err := discardBDATChunk(s.r, int64(size), s.bumpReadDeadline); err != nil {
				s.reset()
				return bdatChunk{}, err
			}
			return c, nil
		}
		// RFC 5321 4.5.3.1.6 as for DATA: without BINARYMIME the content is text in lines.
		sp.maxLine = s.dataLimits.withDefaults().MaxLineBytes
		s.spool, s.bdatCR = sp, mail.NewBareCRWriter(sp)
	}
	if s.bdatBuf == nil {
		s.bdatBuf = make([]byte, 32<<10)
	}
	read, err := copyBDATChunk(s.bdatCR, s.r, int64(size), s.bumpReadDeadline, s.bdatBuf)
	if refused(err) {
		if errors.Is(err, errSpoolWrite) {
			s.log.Warn("smtp spool", slog.Any("err", err))
		}
		c.err = err
		err = discardBDATChunk(s.r, int64(size)-read, s.bumpReadDeadline)
	}
	if err != nil {
		s.reset()
		return bdatChunk{}, err
	}
	return c, nil
}

// refused reports a spool error that refuses the message but leaves the session in step.
func refused(err error) bool {
	return errors.Is(err, errHeaderTooLarge) || errors.Is(err, ErrLineTooLong) || errors.Is(err, ErrNUL) ||
		errors.Is(err, errSpoolWrite)
}

func (s *session) cmdBDAT(ctx context.Context, c bdatChunk) error {
	if !s.inTxn || len(s.rcpt) == 0 {
		return s.writef(replyBadSequence)
	}
	if c.err != nil {
		s.reset() // the message is lost; RSET state, the session goes on (RFC 3030 2)
		return s.writef(dataErrorResponse(c.err))
	}
	s.bdatUsed = true
	if !c.last {
		return s.writef("250 2.0.0 %d octets received", c.size)
	}
	// BDAT is length-framed, so a bare CR cannot end the data; stored, it would still end a header
	// line for some readers. Same rule as Exim: a continuation in the header, a line end in the body
	// (BareCRWriter, applied as the chunks arrive).
	if err := s.bdatCR.Close(); err != nil {
		if refused(err) {
			s.reset()
			return s.writef(dataErrorResponse(err))
		}
		return err
	}
	return s.deliverAfterFilter(ctx)
}

// buildEnvelopeDSN collects MAIL/RCPT DSN parameters for queued remote recipients.
func (s *session) buildEnvelopeDSN(remotes []string) mail.EnvelopeDSN {
	env := mail.EnvelopeDSN{
		ReturnPath: s.mailFrom,
		Ret:        s.mailRet,
		Envid:      s.mailEnvid,
		Body:       s.mailBody,
		SMTPUTF8:   s.mailUTF8,
	}
	if s.principal.AccountID != 0 {
		env.SignAs = s.principal.Email()
	}
	remoteSet := make(map[string]rcptTarget, len(remotes))
	for _, t := range s.rcpt {
		if t.accountID == 0 {
			remoteSet[t.address] = t
		}
	}
	for _, addr := range remotes {
		t, ok := remoteSet[addr]
		notify := mail.NotifyDefault
		orcpt := ""
		if ok {
			notify = t.notify
			orcpt = t.orcpt
		}
		env.Recipients = append(env.Recipients, mail.RcptDSN{
			Address: addr,
			Notify:  notify,
			Orcpt:   orcpt,
		})
	}
	return env
}

func (s *session) bumpReadDeadline() {
	if s.readTimeout > 0 {
		_ = s.conn.SetReadDeadline(time.Now().Add(s.readTimeout))
	}
}

// replyHook sees every reply with the command it answers ("" before the first one); tests set it to
// check replies against the RFC grammar.
var replyHook func(cmd, reply string)

func (s *session) writef(format string, args ...any) error {
	line := fmt.Sprintf(format+"\r\n", args...)
	if replyHook != nil {
		replyHook(s.curCmd, line)
	}
	// Rejections are otherwise invisible to the operator (greylist, unknown user, filter, auth).
	if line[0] == '4' || line[0] == '5' {
		s.log.Info("smtp reply", "ip", s.clientIP(), "cmd", s.curCmd, "from", s.mailFrom, "reply", strings.TrimRight(line, "\r\n"), "submission", s.submission, "tls", tlsload.Describe(s.conn))
	}
	// MaxErrors: refusals count, but 452 for too many recipients is counted by handleRcpt, and a full
	// mailbox is no client error: 21 of them closed the session, and no other recipient got the mail.
	switch format {
	case replyTooManyRcpts, replyRcptMailboxFull, replyRcptOverQuotaSize:
	default:
		if line[0] == '4' || line[0] == '5' {
			s.errReplies++
		}
	}
	if s.held != nil {
		s.held.WriteString(line)
		return nil
	}
	return s.write(line)
}

// write sends to the client under the same timeout as reads (as Postfix's smtpd_timeout): a client
// that pipelines commands and never reads the replies would otherwise hold its session forever.
func (s *session) write(p string) error {
	if s.readTimeout > 0 {
		_ = s.conn.SetWriteDeadline(time.Now().Add(s.readTimeout))
	}
	_, err := io.WriteString(s.conn, p)
	return err
}

func (s *session) readLine() (string, error) {
	// Only the wait for a command is cut short on shutdown; DATA/BDAT keep their deadline.
	stopping := s.stopping != nil && s.stopping.Load()
	if stopping {
		_ = s.conn.SetReadDeadline(time.Now())
	} else {
		s.bumpReadDeadline()
	}
	line, tooLong, err := readLineBounded(s.r, maxCommandLine, nil)
	if err != nil {
		if stopping || (s.stopping != nil && s.stopping.Load()) {
			_ = s.writef("421 4.3.2 %s Service shutting down", s.hostname)
			return "", fmt.Errorf("smtp: server shutting down")
		}
		return "", err
	}
	if tooLong {
		return "", errLineTooLong
	}
	return strings.TrimRight(string(line), "\r\n"), nil
}

// maxCommandLine bounds a command or SASL line with its CRLF. RFC 5321 4.5.3.1 asks for as few limits as
// possible (4.5.3.1.4's 512 is a floor) and RFC 4954 4 lets AUTH lines reach 12288 octets.
const maxCommandLine = 12288 + 2

// errLineTooLong reports a line over maxCommandLine; the session answers 500 and goes on.
var errLineTooLong = errors.New("smtp: line too long")

// cmdLineTooLong is the pseudo-command for an overlong line (a space never occurs in a parsed verb).
const cmdLineTooLong = "LINE TOO LONG"

func parseCommand(line string) (cmd, arg string) {
	line = strings.TrimSpace(line)
	if i := strings.IndexByte(line, ' '); i >= 0 {
		return strings.ToUpper(line[:i]), strings.TrimSpace(line[i+1:])
	}
	return strings.ToUpper(line), ""
}
