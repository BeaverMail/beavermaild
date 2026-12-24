// SMTP session plugin filter helpers.
package smtp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/BeaverMail/beavermaild/internal/directory"
	"github.com/BeaverMail/beavermaild/internal/dnsname"
	"github.com/BeaverMail/beavermaild/internal/mailauth"
	"github.com/BeaverMail/beavermaild/internal/storage"
)

func (s *session) nextFilterID() string {
	s.filterSeq++
	return strconv.Itoa(s.filterSeq)
}

// currentFilterID keeps one correlation ID across all phases of a transaction.
func (s *session) currentFilterID() string {
	if s.filterTxnID == "" {
		s.filterTxnID = s.nextFilterID()
	}
	return s.filterTxnID
}

func (s *session) clientIP() string {
	host, _, err := net.SplitHostPort(s.conn.RemoteAddr().String())
	if err != nil {
		return s.conn.RemoteAddr().String()
	}
	return host
}

func (s *session) filterListener() string {
	if s.submission {
		return FilterListenerSubmission
	}
	return FilterListenerInbound
}

func (s *session) buildFilterRequest(phase string, to []string, bodyPath string) FilterRequest {
	req := FilterRequest{
		ID:            s.currentFilterID(),
		Phase:         phase,
		From:          s.mailFrom,
		To:            to,
		ClientIP:      s.clientIP(),
		BodyPath:      bodyPath,
		TimeoutMs:     s.filterTimeoutMs,
		Listener:      s.filterListener(),
		TLS:           s.secure,
		EHLODomain:    s.heloDomain,
		Authenticated: s.principal.AccountID != 0,
		IPRevPTR:      s.iprevPTR,
		IPRevResult:   s.iprevResult,
		ASN:           s.clientASN,
		Country:       s.clientCountry,
	}
	if phase == FilterPhaseHelo || phase == FilterPhaseMail || phase == FilterPhaseRcpt || phase == FilterPhaseData || phase == FilterPhaseEom {
		req.Auth = s.authWire()
	}
	return req
}

func (s *session) authWire() *FilterAuth {
	if s.mailAuth == nil || !s.mailAuth.Enabled() {
		return nil
	}
	w := s.authState.Wire()
	if w.SPFEhlo == "" && w.SPFMailFrom == "" && w.DKIM == "" && w.DMARC == "" && w.ARC == "" {
		return nil
	}
	return &FilterAuth{
		SPFEhlo:     w.SPFEhlo,
		SPFMailFrom: w.SPFMailFrom,
		DKIM:        w.DKIM,
		DMARC:       w.DMARC,
		DMARCPolicy: w.DMARCPolicy,
		ARC:         w.ARC,
		ARCSealer:   w.ARCSealer,
	}
}

func (s *session) runFilter(ctx context.Context, phase string, to []string, bodyPath string) (FilterOutcome, error) {
	if s.filter == nil {
		return FilterOutcome{Action: FilterActionAccept}, nil
	}
	if s.skipAntiSpam(ctx, phase, to) {
		return FilterOutcome{Action: FilterActionAccept}, nil
	}
	return s.filter.Filter(ctx, s.buildFilterRequest(phase, to, bodyPath))
}

// filterEom runs authentication and the plugin filter on the message: header (as it stands before
// the fields added after the filter) and the spooled body. The filter gets it after strip, the
// authentication before: a DKIM signature may cover a field strip removes.
func (s *session) filterEom(ctx context.Context, header []byte, strip func([]byte) []byte) (FilterOutcome, error) {
	runFilter := s.filter != nil && !s.skipAntiSpam(ctx, FilterPhaseEom, s.rcptAddresses())
	// Inbound mail is always verified, filter or not, so Authentication-Results can be added.
	runAuth := s.authApplies()
	if !runFilter && !runAuth {
		return FilterOutcome{Action: FilterActionAccept}, nil
	}
	if s.filterTmpDir == "" {
		if !runFilter {
			return FilterOutcome{Action: FilterActionAccept}, nil
		}
		return s.runFilter(ctx, FilterPhaseEom, s.rcptAddresses(), "")
	}
	if err := os.MkdirAll(s.filterTmpDir, 0o755); err != nil {
		return FilterOutcome{}, err
	}
	id := s.currentFilterID()
	path := filepath.Join(s.filterTmpDir, "smtp-filter-"+id+".eml")
	defer os.Remove(path)
	if runAuth {
		if err := s.writeMessage(path, header); err != nil {
			return FilterOutcome{}, err
		}
		s.authState = s.mailAuth.FinishEom(ctx, path, s.mailFrom, s.heloDomain, s.authState)
		s.authDone = true
	}
	if !runFilter {
		return FilterOutcome{Action: FilterActionAccept}, nil
	}
	if clean := strip(header); !runAuth || len(clean) != len(header) {
		if err := s.writeMessage(path, clean); err != nil {
			return FilterOutcome{}, err
		}
	}

	req := s.buildFilterRequest(FilterPhaseEom, s.rcptAddresses(), path)
	req.ID = id
	return s.filter.Filter(ctx, req)
}

// skipAntiSpam reports whether per-domain AntiSpam is off for this filter phase.
// CONNECT/HELO/MAIL stay global (domain unknown). RCPT/DATA/EOM honor domain flags.
func (s *session) skipAntiSpam(ctx context.Context, phase string, to []string) bool {
	if s.submission {
		return false
	}
	switch phase {
	case FilterPhaseRcpt:
		if len(to) == 0 {
			return false
		}
		return !s.domainAntiSpamOn(ctx, to[0])
	case FilterPhaseData, FilterPhaseEom:
		if len(s.rcpt) == 0 {
			return false
		}
		for _, t := range s.rcpt {
			if t.accountID == 0 {
				return false
			}
			if s.domainAntiSpamOn(ctx, t.address) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func (s *session) domainAntiSpamOn(ctx context.Context, addr string) bool {
	domName, err := DomainFromAddress(addr)
	if err != nil {
		return true
	}
	dom, err := s.dir.LookupDomain(ctx, domName)
	if err != nil {
		return true
	}
	// Legacy / plain CreateDomain leave SSLMode empty → keep global filters on.
	if dom.SSLMode == "" {
		return true
	}
	return dom.AntiSpam
}

func (s *session) rcptAddresses() []string {
	out := make([]string, len(s.rcpt))
	for i, t := range s.rcpt {
		out[i] = t.address
	}
	return out
}

func (s *session) replyFilterAction(action string) (string, bool) {
	switch action {
	case FilterActionAccept:
		return "", true
	case FilterActionReject:
		return replyFilterReject, false
	case FilterActionTempfail:
		return replyFilterTempfail, false
	case FilterActionDiscard:
		return replyOK, false
	default:
		return replyFilterTempfail, false
	}
}

// appendFilterHeaders inserts plugin headers before the blank line separating headers from body.
func appendFilterHeaders(raw []byte, headers map[string]string) []byte {
	if len(headers) == 0 {
		return raw
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var prefix []byte
	for _, k := range keys {
		prefix = append(prefix, fmt.Sprintf("%s: %s\r\n", k, headers[k])...)
	}
	// Insert after the last header's line ending, not before it: otherwise the new
	// header is glued onto the last one (e.g. corrupting a multipart boundary).
	idx := bytes.Index(raw, []byte("\r\n\r\n"))
	if idx >= 0 {
		idx += 2
	} else if idx = bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		idx++
	}
	if idx >= 0 {
		out := make([]byte, 0, len(prefix)+len(raw))
		out = append(out, raw[:idx]...)
		out = append(out, prefix...)
		out = append(out, raw[idx:]...)
		return out
	}
	return append(append(prefix, raw...), '\r', '\n')
}

// deliverAfterFilter checks, filters and delivers the message in s.spool. Every check and every
// field added on top works on the header block alone; the body stays in the spool file.
func (s *session) deliverAfterFilter(ctx context.Context) error {
	header := s.spool.header
	if countReceived(header) > maxReceivedHops {
		if err := s.writef(replyMailLoop); err != nil {
			return err
		}
		s.reset()
		return nil
	}
	// Before the filter, so it judges the message as it will leave the MSA.
	if s.submission && s.principal.AccountID != 0 {
		seen := map[string]bool{} // one lookup per domain, however many addresses the header lists
		if why := checkSubmissionHeaders(header, func(d string) bool {
			if h, ok := seen[d]; ok {
				return h
			}
			_, err := s.dir.LookupDomain(ctx, d)
			seen[d] = err == nil
			return seen[d]
		}); why != "" {
			if err := s.writef("554 5.6.0 Message rejected: %s", why); err != nil { // RFC 6409 5.1, 8
				return err
			}
			s.reset()
			return nil
		}
		if field := checkSubmissionAuthor(header, func(addr string) bool { return senderAllowed(s.principal, addr) }); field != "" {
			if err := s.writef("550 5.7.1 Message rejected: %s is not an address of the authenticated account", field); err != nil { // RFC 6409 6.3
				return err
			}
			s.reset()
			return nil
		}
		header = completeSubmission(header, s.hostname, time.Now())
	}
	if !s.submission {
		if why := checkInboundHeaders(header); why != "" {
			if err := s.writef("554 5.6.0 Message rejected: %s (RFC 5322 3.6)", why); err != nil {
				return err
			}
			s.reset()
			return nil
		}
	}
	strip := s.authResultsStripper(ctx)
	out, err := s.filterEom(ctx, header, strip)
	if err != nil {
		s.log.Warn("smtp filter error", slog.Any("err", err))
		if err := s.writef(replyFilterTempfail); err != nil {
			return err
		}
		s.reset()
		return nil
	}
	reply, deliver := s.replyFilterAction(out.Action)
	if !deliver {
		if reply == "" {
			reply = replyFilterReject
		}
		if err := s.writef(reply); err != nil {
			return err
		}
		s.reset()
		return nil
	}
	if len(out.Headers) > 0 {
		header = appendFilterHeaders(header, out.Headers)
	}
	// RFC 5321 §4.4: every SMTP server that accepts a message records its hop on top.
	header = prependHeader(header, "Received", s.receivedField(time.Now()))
	// RFC 8601 §5: fields claiming to be ours did not come from us, on every path (submission,
	// mail-auth off included); §4: ours goes above our Received.
	header = strip(header)
	if s.authDone && !s.submission {
		header = prependHeader(header, "Authentication-Results", mailauth.AuthResults(s.hostname, s.mailFrom, s.heloDomain, s.clientIP(), s.authState))
	}
	return s.finishDelivery(ctx, header)
}

// maxAuthservLookups bounds the directory lookups one message's Authentication-Results fields cost.
// A real message has a few such fields, of a few labels each.
const maxAuthservLookups = 200

// authResultsStripper returns the function that drops the Authentication-Results fields no one
// outside may send (RFC 8601 §5 MUST): those with an authserv-id of ours. Ours are smtp.hostname and,
// as the names a user knows this server by, every hosted domain, what is under it, and the mail
// hostname of a domain. Each id is looked up once per message; past maxAuthservLookups, or when a
// lookup fails, an id counts as ours: losing a foreign result is better than keeping a forged one.
func (s *session) authResultsStripper(ctx context.Context) func(raw []byte) []byte {
	own := normalAuthservID(s.hostname)
	known := map[string]bool{}
	lookups := 0
	hosted := func(find func(context.Context, string) (storage.Domain, error), name string) bool {
		if lookups++; lookups > maxAuthservLookups {
			return true
		}
		_, err := find(ctx, name)
		return !errors.Is(err, directory.ErrNotFound)
	}
	ours := func(id string) bool {
		if id == own {
			return true
		}
		if len(id) > 253 {
			return false // no DNS name, so none of ours: looking up each suffix of 1 MB took 1.8 s
		}
		res, ok := known[id]
		if ok {
			return res
		}
		res = hosted(s.dir.LookupDomainByMailHost, id)
		for name := id; !res && name != ""; _, name, _ = strings.Cut(name, ".") {
			res = hosted(s.dir.LookupDomain, name)
		}
		known[id] = res
		return res
	}
	return func(raw []byte) []byte { return stripAuthResults(raw, ours) }
}

// stripAuthResults drops the Authentication-Results fields whose authserv-id is ours, and those of a
// version other than 1, which no check here understands (RFC 8601 §5).
func stripAuthResults(raw []byte, ours func(id string) bool) []byte {
	return stripHeaderFields(raw, "Authentication-Results", func(val string) bool {
		id, version := parseAuthservID(val)
		return id != "" && ours(id) || version != "" && version != "1"
	})
}

// parseAuthservID reads "[CFWS] authserv-id [CFWS authres-version] ..." (RFC 8601 2.2). The id is a
// MIME value, a token or a quoted string with escapes: "mx\.example.net" is mx.example.net. Many
// servers write no id at all, only results: a second word that is no number is not a version.
func parseAuthservID(val string) (id, version string) {
	val = strings.TrimSpace(stripComments(val))
	if rest, ok := strings.CutPrefix(val, `"`); ok {
		var b strings.Builder
		i := 0
		for ; i < len(rest) && rest[i] != '"'; i++ {
			if rest[i] == '\\' && i+1 < len(rest) {
				i++
			}
			b.WriteByte(rest[i])
		}
		if i < len(rest) {
			id, val = b.String(), rest[i+1:]
		} else {
			id, val, _ = strings.Cut(rest, ";") // never closed: a lenient reader still sees the name
			val = ""
		}
	} else {
		end := strings.IndexFunc(val, func(r rune) bool { return r == ';' || unicode.IsSpace(r) })
		if end < 0 {
			end = len(val)
		}
		id, val = val[:end], val[end:]
	}
	head, _, _ := strings.Cut(val, ";")
	if f := strings.Fields(head); len(f) > 0 && strings.Trim(f[0], "0123456789") == "" {
		version = f[0]
	}
	return normalAuthservID(id), version
}

// normalAuthservID is the form ids are compared in: A-labels (RFC 8601 §5 compares after conversion),
// lowercase, without the trailing dot of the absolute form.
func normalAuthservID(id string) string {
	return strings.TrimSuffix(dnsname.ToASCII(id), ".")
}

// stripComments removes RFC 5322 comments (nested, with quoted-pairs) outside quoted strings.
func stripComments(s string) string {
	var b strings.Builder
	depth, quoted := 0, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && (depth > 0 || quoted) && i+1 < len(s):
			if depth == 0 {
				b.WriteByte(c)
				b.WriteByte(s[i+1])
			}
			i++
		case c == '"' && depth == 0:
			quoted = !quoted
			b.WriteByte(c)
		case c == '(' && !quoted:
			depth++
			b.WriteByte(' ')
		case c == ')' && !quoted && depth > 0:
			depth--
		case depth == 0:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// authApplies reports whether SPF/DKIM/DMARC describe this transaction. Not on submission:
// there they would judge the client's IP (e.g. an app server outside the SPF record), while
// the message leaves from our IP with our DKIM signature; scoring them flagged own mail as spam.
func (s *session) authApplies() bool {
	return s.mailAuth != nil && s.mailAuth.Enabled() && !s.submission
}

// checkSPFEhlo runs EHLO/HELO SPF when mailauth applies.
func (s *session) checkSPFEhlo(ctx context.Context) {
	if !s.authApplies() || s.heloDomain == "" {
		return
	}
	ip := net.ParseIP(s.clientIP())
	if ip == nil {
		return
	}
	s.authState.SPFEhlo = s.mailAuth.CheckSPF(ctx, ip, "", s.heloDomain)
}

// checkSPFMailFrom runs MAIL FROM SPF when mailauth applies.
func (s *session) checkSPFMailFrom(ctx context.Context) {
	if !s.authApplies() {
		return
	}
	ip := net.ParseIP(s.clientIP())
	if ip == nil {
		return
	}
	// Null sender: the MAIL FROM identity is postmaster@<HELO> (RFC 7208 2.4), the check EHLO already
	// ran; running it again doubled the DNS work.
	if s.mailFrom == "" && s.authState.SPFEhlo != "" {
		s.authState.SPFMailFrom = s.authState.SPFEhlo
		return
	}
	s.authState.SPFMailFrom = s.mailAuth.CheckSPF(ctx, ip, s.mailFrom, s.heloDomain)
}

// ensureIPRev resolves client PTR once per connection for filter wire.
func (s *session) ensureIPRev(ctx context.Context) {
	if s.iprevDone {
		return
	}
	s.iprevDone = true
	timeout := time.Duration(s.filterTimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	s.iprevPTR, s.iprevResult = LookupIPRev(ctx, s.clientIP(), timeout)
}

// ensureASN resolves client ASN/country once per connection for filter wire.
func (s *session) ensureASN(ctx context.Context) {
	if s.asnDone {
		return
	}
	s.asnDone = true
	if s.asnLookup == nil {
		return
	}
	s.clientASN, s.clientCountry = s.asnLookup.Lookup(ctx, s.clientIP())
}

// writeMessage writes header and the spooled body to a new file at path.
func (s *session) writeMessage(path string, header []byte) error {
	msg, err := s.spool.message(header)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, msg)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
