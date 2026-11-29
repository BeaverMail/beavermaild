// SMTP auxiliary commands (HELP, VRFY, EXPN).
package smtp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/BeaverMail/beavermaild/internal/directory"
	"github.com/BeaverMail/beavermaild/internal/storage"
)

// cmdHelp returns a short list of supported SMTP commands.
func (s *session) cmdHelp(arg string) error {
	_ = arg
	// RFC 2034 4: every line of a multi-line reply carries the same enhanced status code.
	return s.writef("%s", strings.Join([]string{
		"214-2.0.0 Commands:",
		"214-2.0.0 EHLO HELO MAIL RCPT DATA RSET NOOP QUIT",
		"214-2.0.0 STARTTLS AUTH BDAT HELP VRFY EXPN",
		"214 2.0.0 End",
	}, "\r\n"))
}

// cmdVrfy verifies a local mailbox when vrfy_enabled is true; default is 252 disabled.
func (s *session) cmdVrfy(ctx context.Context, arg string) error {
	if arg == "" {
		return s.writef(replySyntaxVRFY)
	}
	if !s.vrfyEnabled {
		return s.writef("252 2.5.1 VRFY is disabled")
	}
	addr := strings.TrimSpace(arg)
	// RFC 6531 3.7.4.2: an optional SMTPUTF8 parameter lets the reply carry a UTF-8 mailbox.
	utf8OK := false
	if a, ok := cutSuffixFold(addr, " SMTPUTF8"); ok {
		addr, utf8OK = strings.TrimSpace(a), true
	}
	if len(addr) >= 2 && addr[0] == '<' && addr[len(addr)-1] == '>' {
		addr = strings.TrimSpace(addr[1 : len(addr)-1])
	}
	if !validEnvelopeAddress(addr) {
		return s.writef(replySyntaxVRFY)
	}
	if addressNeedsUTF8(addr) && !utf8OK {
		return s.writef(replyVRFYNeedsUTF8)
	}
	// RFC 5321 7.3: the answer is the one RCPT would give, so aliases and the catch-all verify too.
	domain, err := DomainFromAddress(addr)
	if err != nil {
		return s.writef(replySyntaxVRFY)
	}
	accounts, err := s.resolveLocalRcpt(ctx, addr, domain)
	if errors.Is(err, directory.ErrNotFound) && strings.EqualFold(localPart(addr), directory.PostmasterLocalPart) {
		dom, derr := s.dir.LookupDomain(ctx, domain)
		switch {
		case derr == nil:
			accounts, err = s.resolvePostmaster(ctx, dom.TenantID)
		case !errors.Is(derr, directory.ErrNotFound):
			return derr // as RCPT: a store failure is no "user unknown"
		}
	}
	if err != nil {
		if errors.Is(err, directory.ErrNotFound) {
			return s.writef(replyUserUnknown)
		}
		return err
	}
	if !slices.ContainsFunc(accounts, func(a storage.Account) bool { return a.Active }) {
		return s.writef(replyUserInactive)
	}
	return s.writef(fmt.Sprintf("250 2.1.5 <%s>", normalizeEnvelopeAddress(addr)))
}

// cmdExpn is disabled (no mailing-list expansion in Beaver).
func (s *session) cmdExpn(arg string) error {
	_ = arg
	return s.writef("252 2.5.1 EXPN is disabled")
}

// cutSuffixFold is strings.CutSuffix ignoring ASCII case.
func cutSuffixFold(s, suffix string) (string, bool) {
	if len(s) >= len(suffix) && strings.EqualFold(s[len(s)-len(suffix):], suffix) {
		return s[:len(s)-len(suffix)], true
	}
	return s, false
}
