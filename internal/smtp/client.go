// Minimal SMTP client for outbound message submission.
package smtp

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/BeaverMail/beavermaild/internal/dnsname"
	"github.com/BeaverMail/beavermaild/internal/mail"
	"github.com/BeaverMail/beavermaild/internal/revocation"
	"github.com/BeaverMail/beavermaild/internal/security"
	"github.com/BeaverMail/beavermaild/internal/tlsload"
)

// RFC 5321 4.5.3.2: "a timer is set for each SMTP command and for each buffer of the data transfer",
// never one for the whole transaction. The timer starts when we write (a command or a data buffer) and
// the whole reply must arrive before it fires: 5 minutes for the greeting and commands (4.5.3.2.1-3),
// 10 minutes once the transaction starts, which covers the wait after the final "." (4.5.3.2.6).
// Reads never renew it, so a server that dribbles its reply cannot hold the (sequential) queue worker.
const (
	clientDialTimeout    = 30 * time.Second
	clientCommandTimeout = 5 * time.Minute
	clientDataTimeout    = 10 * time.Minute
	// shutdownReplyWait is what is left, at shutdown, to a server that has the message and has not
	// answered yet (within the 7 s the app waits in all).
	shutdownReplyWait = 5 * time.Second
)

// timeoutConn starts a fresh timer on every Write (one command or data buffer); Reads run against it.
type timeoutConn struct {
	net.Conn
	d time.Duration
}

func (c *timeoutConn) Write(p []byte) (int, error) {
	_ = c.Conn.SetDeadline(time.Now().Add(c.d))
	return c.Conn.Write(p)
}

// ClientOptions configures STARTTLS, AUTH, TLS verify, and MX opportunistic TLS for outbound Send.
type ClientOptions struct {
	STARTTLS              bool // relay: upgrade when configured
	OpportunisticSTARTTLS bool // MX: upgrade when EHLO offers STARTTLS
	TLSInsecureSkipVerify bool // skip server cert verification (dev/self-signed relay only)
	ImplicitTLS           bool // relay: TLS from the first octet (port 465), no STARTTLS
	RequireTLS            bool // STARTTLS mandatory, TLS 1.2+, never clear (MTA-STS enforce, smtp.tls_policy)
	// VerifyDomain (smtp.tls_policy "secure") requires a certificate chaining to a trusted root and
	// valid for this domain or a subdomain of it, whatever TLSInsecureSkipVerify says.
	VerifyDomain string
	// RootCAs are the roots a verified server certificate chains to (nil = the system roots, as in
	// production; tests set the mock server's certificate).
	RootCAs  *x509.CertPool
	User     string
	Password string
	HeloName string // EHLO name; should match the sending IP's PTR (default "localhost")
	// AllowPlainAuth lets User/Password go out without TLS; only for a relay on the loopback interface
	// (see security.IsLoopbackAddr), where nothing can sniff or strip STARTTLS.
	AllowPlainAuth bool
	// RejectPrivate refuses to connect to loopback, private, link-local or unspecified addresses (MX
	// delivery: a remote domain must not make us talk to our own network).
	RejectPrivate bool
	// RejectOwn, for the relay of a tenant, refuses like RejectPrivate and also the public addresses of this
	// machine. MX delivery may reach those: on port 25 it finds only this server.
	RejectOwn bool
	// ExactHost looks the server name up as it is, without the search list of resolv.conf: an MX host is
	// a full name from the DNS, a relay may be a short one from the operator (see dnsname.Absolute).
	ExactHost bool
	// Network is the dial network: "tcp4" or "tcp6" keep the connection on one IP family; empty = "tcp".
	Network string
	// DSN carries the recipient's DSN parameters (RFC 3461 5.2.1); the client sets DSN.Passed when
	// the server offered DSN and received them.
	DSN *mail.RelayDSN
}

var (
	// errStartTLSMissing: STARTTLS was configured for the relay but not offered, the sign of a
	// downgrade (STARTTLS stripping); carrying on would send the session, and maybe AUTH, in clear.
	errStartTLSMissing = errors.New("smtp client: STARTTLS is required for this relay but the server does not offer it")
	// errPlainAuth: credentials would travel in clear (RFC 4954 4 / 14).
	errPlainAuth = errors.New("smtp client: refusing to send AUTH credentials without TLS")
	// errAuthUnverified: credentials would go to a server whose certificate was not verified, so to
	// whoever sits on the path (RFC 4954 14 MUST NOT).
	errAuthUnverified = errors.New("smtp client: refusing to send AUTH credentials to a relay whose certificate is not verified (outbound_tls_insecure_skip_verify): give the relay a certificate the system roots verify (a public CA, or a private CA in the system trust store)")
)

// relaySecurity checks, before AUTH, what the relay policy needs from the session so far: offered
// caps are those of the first EHLO.
func relaySecurity(opts ClientOptions, preTLSCaps clientCaps, conn net.Conn) error {
	if opts.STARTTLS && !preTLSCaps.StartTLS {
		return errStartTLSMissing
	}
	if opts.User == "" || opts.Password == "" || opts.AllowPlainAuth {
		return nil
	}
	if _, ok := conn.(*tls.Conn); !ok {
		return errPlainAuth
	}
	// RFC 4954 14: PLAIN only to a server whose certificate verified for the host dialed.
	if opts.TLSInsecureSkipVerify && opts.VerifyDomain == "" {
		return errAuthUnverified
	}
	return nil
}

func (o ClientOptions) dialNetwork() string {
	if o.Network == "" {
		return "tcp"
	}
	return o.Network
}

func (o ClientOptions) dialAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if !o.ExactHost || err != nil {
		return addr
	}
	return net.JoinHostPort(dnsname.Absolute(host), port)
}

// resolver goes with dialAddr: nil is the system one.
func (o ClientOptions) resolver() *net.Resolver {
	if o.ExactHost {
		return dnsname.Resolver
	}
	return nil
}

// errPrivateAddr: the target resolved to an address of our own network (see ClientOptions.RejectPrivate).
var errPrivateAddr = security.ErrPrivateAddr

// Send submits one message to addr (relay or MX host:port).
func Send(ctx context.Context, addr, mailFrom, rcptTo string, data []byte, opts ClientOptions) error {
	_, err := SendReply(ctx, addr, mailFrom, rcptTo, data, opts)
	return err
}

// SendReply is Send returning the server's final reply to the message (e.g. "250 2.0.0 OK ... - gsmtp").
func SendReply(ctx context.Context, addr, mailFrom, rcptTo string, data []byte, opts ClientOptions) (string, error) {
	return SendMessage(ctx, addr, mailFrom, rcptTo, mail.OutboundBytes(data), opts)
}

// SendMessage is SendReply for a message streamed from its source (BDAT and SIZE use its wire
// form, see mail.Outbound).
func SendMessage(ctx context.Context, addr, mailFrom, rcptTo string, msg *mail.Outbound, opts ClientOptions) (reply string, err error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// One RelayDSN serves every MX tried: Passed must say what the server that took the message did,
	// not an earlier one that offered DSN and then failed (RFC 3461 5.2.2: "relayed" is then owed).
	if opts.DSN != nil {
		opts.DSN.Passed = false
	}
	// The addresses go verbatim into the MAIL and RCPT lines: a CR/LF or other control character
	// would inject SMTP commands (CVE-2026-90467 in aiosmtplib). Callers validate today; this holds
	// for any future source of addresses.
	if strings.IndexFunc(mailFrom+rcptTo, unicode.IsControl) >= 0 {
		return "", &DeliveryError{Err: errors.New("smtp client: control character in envelope address"), Permanent: true}
	}
	// RFC 5321 4.5.3.1.6: a longer line cannot be sent (received with BDAT, or stored by APPEND).
	if msg.MaxLine > mail.MaxLineOctets {
		return "", &DeliveryError{Err: mail.ErrLineTooLong, Permanent: true}
	}
	if msg.NUL { // binary content, never sent without BINARYMIME (RFC 3030 3, RFC 6152 3)
		return "", &DeliveryError{Err: mail.ErrNUL, Permanent: true}
	}
	// RFC 6531 3.2: an A-label domain is not internationalized, so only a UTF-8 local part or UTF-8
	// header fields need SMTPUTF8.
	mailFrom, rcptTo = asciiDomain(mailFrom), asciiDomain(rcptTo)
	headersUTF8 := msg.EightBitHeaders
	// A UTF-8 envelope can never go without SMTPUTF8; UTF-8 headers only when the sender asked for it.
	// Raw 8-bit headers received without SMTPUTF8 are legacy mail (e.g. an unencoded attachment
	// name): they go on as received over 8BITMIME, as Postfix and Exim do.
	mustUTF8 := addressNeedsUTF8(mailFrom) || addressNeedsUTF8(rcptTo) || headersUTF8 && opts.DSN != nil && opts.DSN.SMTPUTF8

	host := hostOf(addr)
	var bodySent atomic.Bool // some of the message may have reached the server
	defer func() {
		// Alone, the error is "EOF": say which server, and whether it may have the message.
		switch {
		case isDialError(err) || !connectionLost(err):
		case bodySent.Load():
			err = fmt.Errorf("smtp: %s: connection lost while sending the message: %w", host, err)
		default:
			err = hostFailure{fmt.Errorf("smtp: %s: connection lost before the message was sent: %w", host, err)}
		}
		var re *ResponseError
		if errors.As(err, &re) {
			re.Host = host
		}
	}()

	dialer := net.Dialer{Timeout: clientDialTimeout, Resolver: opts.resolver()}
	switch {
	case opts.RejectOwn:
		dialer.Control = security.RejectInternalOrOwnDial
	case opts.RejectPrivate:
		dialer.Control = security.RejectInternalDial
	}
	raw, err := dialer.DialContext(ctx, opts.dialNetwork(), opts.dialAddr(addr))
	if err != nil {
		return "", fmt.Errorf("smtp client dial: %w", err)
	}
	defer raw.Close()
	defer context.AfterFunc(ctx, func() { // shutdown must not wait for the timeouts
		wait := time.Duration(0)
		if bodySent.Load() { // cut now, a message the server takes would go out again after the restart
			wait = shutdownReplyWait
		}
		time.AfterFunc(wait, func() { _ = raw.Close() })
	})()
	tc := &timeoutConn{Conn: raw, d: clientCommandTimeout}
	_ = raw.SetDeadline(time.Now().Add(clientCommandTimeout)) // the 220 greeting (4.5.3.2.1)
	var conn net.Conn = tc
	if opts.ImplicitTLS {
		if conn, err = clientTLS(tc, host, opts); err != nil {
			return "", tlsFailure{fmt.Errorf("smtp client tls: %w", err)}
		}
		opts.STARTTLS, opts.OpportunisticSTARTTLS, opts.RequireTLS = false, false, false // done
	}

	r := bufio.NewReader(conn)
	if err := expectCode(r, 220); err != nil {
		var re *ResponseError
		if errors.As(err, &re) {
			err = hostFailure{err}
		}
		return "", err
	}
	helo := opts.HeloName
	if helo == "" {
		helo = "localhost"
	}
	caps, err := ehlo(conn, r, helo)
	if err != nil {
		return "", err
	}
	preTLSCaps := caps
	if wantSTARTTLS(opts) && caps.StartTLS {
		tlsConn, err := startTLS(conn, r, host, opts)
		switch {
		case err == nil:
			conn, r = tlsConn, bufio.NewReader(tlsConn)
			if caps, err = ehlo(conn, r, helo); err != nil {
				return "", err
			}
		case !staysClearAfterRefusal(opts, err):
			return "", tlsFailure{err}
		}
	} else if opts.RequireTLS {
		return "", tlsFailure{errors.New("smtp client: TLS is required for this host but STARTTLS is not advertised")}
	}
	if err := relaySecurity(opts, preTLSCaps, conn); err != nil {
		return "", err
	}
	if opts.User != "" && opts.Password != "" {
		if err := authPlain(conn, r, caps, opts.User, opts.Password); err != nil {
			return "", err
		}
	}

	// RFC 1870 7: a message over the server's announced limit would only be refused after the
	// transfer; it is undeliverable there, so fail it now without sending it.
	if caps.SizeLimit > 0 && msg.Size > int64(caps.SizeLimit) {
		return "", &DeliveryError{Err: fmt.Errorf("smtp client: message of %d octets over the server's SIZE %d", msg.Size, caps.SizeLimit), Permanent: true}
	}
	// RFC 6531 3.2: UTF-8 addresses and header fields never go to a server without SMTPUTF8 (5.6.7).
	if mustUTF8 && !caps.SMTPUTF8 {
		return "", &DeliveryError{Err: mail.ErrNeedsSMTPUTF8, Permanent: true}
	}
	needUTF8 := mustUTF8 || headersUTF8 && caps.SMTPUTF8
	// RFC 6152 3: 8-bit content never goes to a server without 8BITMIME; fail before MAIL (5.6.3).
	if !caps.EightBitMIME && msg.EightBit {
		return "", &DeliveryError{Err: mail.ErrNeeds7Bit, Permanent: true}
	}
	tc.d = clientDataTimeout
	mailLine := mailFromLine(mailFrom, msg.Size, caps, opts.User != "" && opts.Password != "")
	if needUTF8 {
		mailLine += " SMTPUTF8" // RFC 6531 3.4: MUST when the envelope or message needs it
	}
	rcptLine := fmt.Sprintf("RCPT TO:<%s>", rcptTo)
	// RFC 3461 5.2.1: to a server with DSN, the parameters received go along unchanged, and only
	// those received; it reports from there on. Without DSN none is sent (5.2.2 (a)).
	if d := opts.DSN; d != nil && caps.DSN {
		if d.Ret != mail.RetNone {
			mailLine += " RET=" + string(d.Ret)
		}
		if d.Envid != "" {
			mailLine += " ENVID=" + d.Envid
		}
		if kw := mail.NotifyKeyword(d.Notify); kw != "" {
			rcptLine += " NOTIFY=" + kw
		}
		if d.Orcpt != "" {
			orcpt := d.Orcpt
			if !needUTF8 {
				orcpt = mail.OrcptASCII(orcpt) // RFC 6533 3: 7-bit form without SMTPUTF8
			}
			rcptLine += " ORCPT=" + orcpt
		}
		d.Passed = true
	}

	if caps.Pipelining {
		return sendPipelined(conn, r, mailLine, rcptLine, msg, caps, &bodySent)
	}
	return sendSequential(conn, r, mailLine, rcptLine, msg, caps, &bodySent)
}

func wantSTARTTLS(opts ClientOptions) bool {
	return opts.STARTTLS || opts.OpportunisticSTARTTLS || opts.RequireTLS
}

// mailFromLine builds MAIL FROM. After authenticating to the server it adds AUTH=<>: RFC 4954 5
// requires it when relaying to a server one has authenticated to, and this server vouches for
// no submitter identity.
func mailFromLine(mailFrom string, size int64, caps clientCaps, authenticated bool) string {
	mailLine := "MAIL FROM:<>"
	if strings.TrimSpace(mailFrom) != "" {
		mailLine = fmt.Sprintf("MAIL FROM:<%s>", mailFrom)
	}
	if authenticated {
		mailLine += " AUTH=<>"
	}
	if size > 0 && caps.Size { // only to a server offering SIZE (RFC 5321 4.1.1.11)
		mailLine += fmt.Sprintf(" SIZE=%d", size)
	}
	if caps.EightBitMIME {
		mailLine += " BODY=8BITMIME"
	}
	return mailLine
}

func sendSequential(conn net.Conn, r *bufio.Reader, mailLine, rcptLine string, msg *mail.Outbound, caps clientCaps, bodySent *atomic.Bool) (string, error) {
	if err := cmd(conn, r, mailLine, 250); err != nil {
		return "", err
	}
	if err := cmd(conn, r, rcptLine, 250); err != nil {
		return "", err
	}
	return sendBody(conn, r, msg, caps, bodySent)
}

func sendPipelined(conn net.Conn, r *bufio.Reader, mailLine, rcptLine string, msg *mail.Outbound, caps clientCaps, bodySent *atomic.Bool) (string, error) {
	useBDAT := caps.Chunking && msg.Size > 0
	if err := writeLine(conn, mailLine); err != nil {
		return "", err
	}
	if err := writeLine(conn, rcptLine); err != nil {
		return "", err
	}
	if useBDAT {
		bodySent.Store(true)
		if err := writeBDATChunk(conn, msg); err != nil {
			return "", err
		}
	} else {
		if err := writeLine(conn, "DATA"); err != nil {
			return "", err
		}
	}
	if err := tagReply(expectCode(r, 250), "MAIL"); err != nil {
		return "", err
	}
	if err := tagReply(expectCode(r, 250), "RCPT"); err != nil {
		return "", err
	}
	if useBDAT {
		return finishMessage(conn, r, "BDAT")
	}
	if err := tagReply(expectCode(r, 354), "DATA"); err != nil {
		return "", err
	}
	bodySent.Store(true)
	if err := writeDATABody(conn, msg); err != nil {
		return "", err
	}
	return finishMessage(conn, r, "DATA")
}

func sendBody(conn net.Conn, r *bufio.Reader, msg *mail.Outbound, caps clientCaps, bodySent *atomic.Bool) (string, error) {
	if caps.Chunking && msg.Size > 0 {
		bodySent.Store(true)
		if err := writeBDATChunk(conn, msg); err != nil {
			return "", err
		}
		return finishMessage(conn, r, "BDAT")
	}
	if err := cmd(conn, r, "DATA", 354); err != nil {
		return "", err
	}
	bodySent.Store(true)
	if err := writeDATABody(conn, msg); err != nil {
		return "", err
	}
	return finishMessage(conn, r, "DATA")
}

// finishMessage reads the server's verdict on the message body (sent with verb), then quits.
func finishMessage(conn net.Conn, r *bufio.Reader, verb string) (string, error) {
	reply, err := expectReply(r, 250)
	if err = tagReply(err, verb); err != nil {
		return "", err
	}
	_ = cmd(conn, r, "QUIT", 221)
	return reply, nil
}

// writeBDATChunk sends "BDAT n LAST" immediately followed by exactly n bytes (RFC 3030):
// the server replies only after reading the chunk, so waiting for a reply in between deadlocks.
// writeBDATChunk sends the message as one BDAT LAST chunk of exactly the size announced: a source
// that wrote another count would leave the server reading the next command as data.
func writeBDATChunk(conn net.Conn, msg *mail.Outbound) error {
	if err := writeLine(conn, fmt.Sprintf("BDAT %d LAST", msg.Size)); err != nil {
		return err
	}
	w := bufio.NewWriterSize(conn, 32<<10)
	n, err := msg.WriteTo(w)
	if err == nil && n != msg.Size {
		err = fmt.Errorf("smtp client: message wrote %d octets, BDAT announced %d", n, msg.Size)
	}
	if err != nil {
		return err
	}
	return w.Flush()
}

func writeLine(conn net.Conn, line string) error {
	_, err := fmt.Fprintf(conn, "%s\r\n", line)
	return err
}

// staysClearAfterRefusal reports whether, the server having refused STARTTLS with a reply (no handshake
// started, the session still in clear and usable), the transaction goes on in clear: only for
// opportunistic TLS (RFC 7435 3, 4: cleartext is the baseline, a refusal is no reason not to deliver).
// 421 means the server is closing: that MX is unusable.
func staysClearAfterRefusal(opts ClientOptions, err error) bool {
	var re *ResponseError
	return opts.OpportunisticSTARTTLS && !opts.RequireTLS && errors.As(err, &re) && re.Code != 421
}

// revocationChecker checks verified peers (a variable so tests can reach a local CRL server).
var revocationChecker = revocation.Default

// startTLS upgrades the session. ServerName is always the host, for SNI (RFC 8461 7.1). TLS 1.2 is the
// floor even for opportunistic TLS: RFC 8996 2-3 "TLS 1.0 [1.1] MUST NOT be used", with no exception
// for unauthenticated encryption; Go's default suites leave out static RSA (RFC 9325 4.1 SHOULD NOT).
func startTLS(conn net.Conn, r *bufio.Reader, host string, opts ClientOptions) (net.Conn, error) {
	if err := cmd(conn, r, "STARTTLS", 220); err != nil {
		return nil, err
	}
	tlsConn, err := clientTLS(conn, host, opts)
	if err != nil {
		return nil, fmt.Errorf("smtp client starttls: %w", err)
	}
	return tlsConn, nil
}

// clientTLS does the handshake.
func clientTLS(conn net.Conn, host string, opts ClientOptions) (net.Conn, error) {
	cfg := &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: opts.TLSInsecureSkipVerify,
		RootCAs:            opts.RootCAs,
	}
	// RFC 9325 4.2: AEAD suites only, except opportunistic TLS to an MX, where a CBC suite still beats
	// no delivery (RFC 9325 5.2).
	if !opts.OpportunisticSTARTTLS || opts.RequireTLS {
		cfg.CipherSuites = tlsload.AEADSuites
	}
	if !cfg.InsecureSkipVerify || opts.VerifyDomain != "" {
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			chains := cs.VerifiedChains
			if opts.VerifyDomain != "" {
				var err error
				if chains, err = verifyForDomain(cs, opts.VerifyDomain, opts.RootCAs); err != nil {
					return err
				}
			}
			if len(chains) == 0 {
				return nil
			}
			return revocationChecker.Check(chains[0]) // RFC 9325 7.5
		}
	}
	tlsConn := tls.Client(conn, cfg)
	if err := tlsConn.Handshake(); err != nil {
		return nil, err
	}
	return tlsConn, nil
}

type clientCaps struct {
	Size         bool // SIZE offered, with or without a limit
	SizeLimit    int
	StartTLS     bool
	EightBitMIME bool
	Chunking     bool
	Pipelining   bool
	DSN          bool
	SMTPUTF8     bool
	Auth         []string
}

func ehlo(conn net.Conn, r *bufio.Reader, name string) (clientCaps, error) {
	if _, err := fmt.Fprintf(conn, "EHLO %s\r\n", name); err != nil {
		return clientCaps{}, err
	}
	caps, err := readEHLOCaps(r)
	return caps, tagReply(err, "EHLO")
}

func readEHLOCaps(r *bufio.Reader) (clientCaps, error) {
	var caps clientCaps
	for n := 0; ; n++ {
		first := n == 0
		line, err := readReplyLine(r, n)
		if err != nil {
			return caps, err
		}
		trimmed := strings.TrimSpace(line)
		if len(trimmed) < 3 {
			return caps, fmt.Errorf("smtp client: short response %q", line)
		}
		code := 0
		_, _ = fmt.Sscanf(trimmed[:3], "%d", &code)
		if code != 250 {
			return caps, &ResponseError{Code: code, Line: trimmed}
		}
		last := len(trimmed) == 3 || trimmed[3] != '-'
		// RFC 5321 4.1.1.1: the first line carries the domain; every later line, the last one included, is an ehlo-line.
		if fields := strings.Fields(trimmed[min(4, len(trimmed)):]); !first && len(fields) > 0 {
			switch strings.ToUpper(fields[0]) {
			case "SIZE":
				caps.Size = true
				if len(fields) > 1 {
					_, _ = fmt.Sscanf(fields[1], "%d", &caps.SizeLimit)
				}
			case "STARTTLS":
				caps.StartTLS = true
			case "8BITMIME":
				caps.EightBitMIME = true
			case "CHUNKING":
				caps.Chunking = true
			case "PIPELINING":
				caps.Pipelining = true
			case "DSN":
				caps.DSN = true
			case "SMTPUTF8":
				caps.SMTPUTF8 = true
			case "AUTH":
				for _, m := range fields[1:] {
					caps.Auth = append(caps.Auth, strings.ToUpper(m))
				}
			}
		}
		if last {
			return caps, nil
		}
	}
}

func authPlain(conn net.Conn, r *bufio.Reader, caps clientCaps, user, pass string) error {
	hasPlain := false
	for _, mech := range caps.Auth {
		if strings.EqualFold(mech, "PLAIN") {
			hasPlain = true
			break
		}
	}
	if !hasPlain {
		return fmt.Errorf("smtp client: AUTH PLAIN not advertised")
	}
	cred := base64.StdEncoding.EncodeToString([]byte("\x00" + user + "\x00" + pass))
	return cmd(conn, r, "AUTH PLAIN "+cred, 235)
}

func cmd(conn net.Conn, r *bufio.Reader, line string, want int) error {
	if err := writeLine(conn, line); err != nil {
		return err
	}
	return tagReply(expectCode(r, want), strings.Fields(line)[0]) // the verb only: AUTH carries credentials
}

// tagReply records on a refused reply the command it answered.
func tagReply(err error, verb string) error {
	var re *ResponseError
	if errors.As(err, &re) && re.Cmd == "" {
		re.Cmd = verb
	}
	return err
}

func expectCode(r *bufio.Reader, want int) error {
	_, err := expectReply(r, want)
	return err
}

// Bounds on a remote server's reply: RFC 5321 4.5.3.1.5 allows 512 octets a line; the margin is
// for servers that exceed it. Unbounded, a hostile MX could fill the memory (CVE-2023-26432 class).
const (
	maxReplyLineBytes = 4096
	maxReplyLines     = 100
)

// readReplyLine reads line n (from 0) of a reply within the bounds above.
func readReplyLine(r *bufio.Reader, n int) (string, error) {
	if n >= maxReplyLines {
		return "", fmt.Errorf("smtp client: reply longer than %d lines", maxReplyLines)
	}
	var line []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(line)+len(frag) > maxReplyLineBytes { // stop now: the connection is dropped anyway
			return "", fmt.Errorf("smtp client: reply line longer than %d octets", maxReplyLineBytes)
		}
		line = append(line, frag...)
		if !errors.Is(err, bufio.ErrBufferFull) {
			return string(line), err
		}
	}
}

// expectReply reads one reply, including every "NNN-" continuation line (RFC 5321
// multi-line replies, e.g. Exim's BDAT "250- 1249 byte chunk" then "250 OK id=..."), and
// returns its final line trimmed when the code matches want.
func expectReply(r *bufio.Reader, want int) (string, error) {
	var line string
	for n := 0; ; n++ {
		l, err := readReplyLine(r, n)
		if err != nil {
			return "", err
		}
		if len(l) < 3 {
			return "", fmt.Errorf("smtp client: short response %q", l)
		}
		line = l
		if len(l) < 4 || l[3] != '-' {
			break
		}
	}
	code := 0
	_, _ = fmt.Sscanf(line[:3], "%d", &code)
	if code != want {
		return "", &ResponseError{Code: code, Line: strings.TrimSpace(line)}
	}
	return strings.TrimSpace(line), nil
}

// asciiDomain writes the domain of an address with an ASCII local part as A-labels, so it needs no
// SMTPUTF8 (RFC 6531 3.2). A UTF-8 local part keeps the address as it is.
func asciiDomain(addr string) string {
	at := strings.LastIndexByte(addr, '@')
	if at < 0 || addressNeedsUTF8(addr[:at]) || !addressNeedsUTF8(addr[at:]) {
		return addr
	}
	return addr[:at+1] + dnsname.ToASCII(addr[at+1:])
}

// verifyForDomain checks the chain against the roots and that the leaf names domain or a subdomain of
// it (Postfix "secure" with nexthop:dot-nexthop): the reference identity is the recipient domain, not
// the MX name found in DNS (RFC 9325 7.1).
func verifyForDomain(cs tls.ConnectionState, domain string, roots *x509.CertPool) ([][]*x509.Certificate, error) {
	if len(cs.PeerCertificates) == 0 {
		return nil, errors.New("smtp client: no server certificate")
	}
	leaf := cs.PeerCertificates[0]
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter})
	if err != nil {
		return nil, fmt.Errorf("smtp client: certificate: %w", err)
	}
	if leaf.VerifyHostname(domain) == nil {
		return chains, nil
	}
	for _, name := range leaf.DNSNames {
		if strings.HasSuffix(strings.ToLower(strings.TrimSuffix(name, ".")), "."+domain) {
			return chains, nil
		}
	}
	return nil, fmt.Errorf("smtp client: certificate not valid for %s or its subdomains", domain)
}
