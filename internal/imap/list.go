// IMAP LIST command: pattern matching and SPECIAL-USE attributes.
package imap

import (
	"regexp"
	"slices"
	"strings"

	"github.com/BeaverMail/beavermaild/internal/mail"
)

// listOptions captures LIST / LSUB reference, patterns, and LIST-EXTENDED options (RFC 5258, RFC 6154, RFC 5819).
type listOptions struct {
	ref            string
	patterns       []string
	extended       bool // RFC 5258 syntax: selection options, pattern list, or return options
	subscribedOnly bool
	specialUseOnly bool
	recursiveMatch bool
	markSubscribed bool
	status         []string // RETURN (STATUS (items))
}

// parseListOptions parses `[(select-opts)] ref (pattern | (patterns)) [RETURN (return-opts)]`.
func parseListOptions(arg string) (listOptions, bool) {
	arg = strings.TrimSpace(arg)
	var opt listOptions

	if strings.HasPrefix(arg, "(") {
		sel, rest, ok := parseListAtoms(arg)
		if !ok {
			return listOptions{}, false
		}
		opt.extended = true
		for _, o := range sel {
			switch o {
			case "SUBSCRIBED":
				opt.subscribedOnly = true
				opt.markSubscribed = true
			case "SPECIAL-USE":
				opt.specialUseOnly = true
			case "RECURSIVEMATCH":
				opt.recursiveMatch = true
			case "REMOTE": // no remote mailboxes: nothing to add
			default:
				return listOptions{}, false
			}
		}
		// RFC 5258 6: RECURSIVEMATCH needs a list-select-base-opt, and SUBSCRIBED is the only one;
		// SPECIAL-USE is an independent option like REMOTE (RFC 6154 6).
		if opt.recursiveMatch && !opt.subscribedOnly {
			return listOptions{}, false
		}
		arg = rest
	}

	ref, rest, ok := parseListToken(arg)
	if !ok {
		return listOptions{}, false
	}
	opt.ref = ref
	if strings.HasPrefix(rest, "(") {
		opt.patterns, rest, ok = parseListPatterns(rest)
		opt.extended = true
	} else {
		var pattern string
		pattern, rest, ok = parseListToken(rest)
		opt.patterns = []string{pattern}
	}
	if !ok {
		return listOptions{}, false
	}

	rest = strings.TrimSpace(rest)
	if len(rest) >= 6 && strings.EqualFold(rest[:6], "RETURN") {
		if rest, ok = opt.parseReturn(strings.TrimSpace(rest[6:])); !ok {
			return listOptions{}, false
		}
		opt.extended = true
	}
	if rest != "" {
		return listOptions{}, false
	}
	opt.patterns = acceptedPatterns(opt.patterns, opt.extended)
	return opt, true
}

// parseReturn parses "(return-opts)", where STATUS alone has a list of its own (RFC 5819 4).
func (opt *listOptions) parseReturn(arg string) (rest string, ok bool) {
	if !strings.HasPrefix(arg, "(") {
		return "", false
	}
	for arg = strings.TrimSpace(arg[1:]); !strings.HasPrefix(arg, ")"); arg = strings.TrimSpace(arg) {
		end := strings.IndexAny(arg, " ()")
		if end <= 0 {
			return "", false
		}
		var name string
		name, arg = strings.ToUpper(arg[:end]), arg[end:]
		switch name {
		case "SUBSCRIBED":
			opt.markSubscribed = true
		case "CHILDREN", "SPECIAL-USE": // always returned
		case "STATUS":
			inner, after, found := strings.Cut(strings.TrimSpace(arg), ")")
			if !found || !strings.HasPrefix(inner, "(") {
				return "", false
			}
			if opt.status, ok = parseStatusItems(inner[1:]); !ok {
				return "", false
			}
			arg = after
		default:
			return "", false
		}
	}
	return strings.TrimSpace(arg[1:]), true
}

// maxListPatterns bounds the patterns one LIST matches: each is tried on every folder, so 6000
// patterns over 4000 folders took 3 s per LIST (CVE-2026-33607 class). Clients send one to three.
const maxListPatterns = 64

// acceptedPatterns drops repeated patterns and those past maxListPatterns, and in an extended LIST
// the empty one (RFC 5258 3: it is no special request there and MUST be ignored for matching). A
// pattern the server does not accept MUST be silently ignored (RFC 5258 3).
func acceptedPatterns(pats []string, extended bool) []string {
	out := make([]string, 0, min(len(pats), maxListPatterns))
	for _, p := range pats {
		if len(out) == maxListPatterns {
			break
		}
		if (p != "" || !extended) && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// parseListAtoms parses a parenthesized list of option atoms, upper-cased.
func parseListAtoms(arg string) (atoms []string, rest string, ok bool) {
	if !strings.HasPrefix(arg, "(") {
		return nil, "", false
	}
	end := strings.IndexByte(arg, ')')
	if end < 0 {
		return nil, "", false
	}
	return strings.Fields(strings.ToUpper(arg[1:end])), strings.TrimSpace(arg[end+1:]), true
}

// parseListPatterns parses a parenthesized list of quoted or atom mailbox patterns.
func parseListPatterns(arg string) (pats []string, rest string, ok bool) {
	arg = strings.TrimSpace(arg[1:])
	for {
		if strings.HasPrefix(arg, ")") {
			return pats, strings.TrimSpace(arg[1:]), len(pats) > 0
		}
		var tok string
		if strings.HasPrefix(arg, `"`) || strings.HasPrefix(arg, "{") {
			if tok, arg, ok = cutAString(arg); !ok {
				return nil, "", false
			}
		} else {
			i := strings.IndexAny(arg, " )")
			if i <= 0 {
				return nil, "", false
			}
			tok, arg = arg[:i], strings.TrimSpace(arg[i:])
		}
		pats = append(pats, tok)
	}
}

func parseListToken(arg string) (tok, rest string, ok bool) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return "", "", false
	}
	return cutAString(arg)
}

// compileListPattern builds a matcher for IMAP LIST wildcards (* and %).
// Pattern and names are compared as mail.MailboxKey, the server's case rule for names.
func compileListPattern(pattern string) func(string) bool {
	pattern = mail.MailboxKey(pattern)
	if !strings.ContainsAny(pattern, "*%") {
		return func(name string) bool { return mail.MailboxKey(name) == pattern }
	}
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '*':
			b.WriteString(".*")
		case '%':
			b.WriteString("[^/]*")
		default: // only * and % are wildcards: everything else matches itself (RFC 3501 6.3.8)
			b.WriteString(regexp.QuoteMeta(pattern[i : i+1]))
		}
	}
	b.WriteString("$")
	re := regexp.MustCompile(b.String())
	return func(name string) bool { return re.MatchString(mail.MailboxKey(name)) }
}

// listMailboxAttrs returns IMAP LIST attributes for one folder (RFC 3501 + SPECIAL-USE).
func listMailboxAttrs(mb mail.Mailbox, parents parentSet, markSubscribed bool) string {
	attrs := childAttr(mb, parents)
	if markSubscribed && mb.Subscribed {
		attrs += ` \Subscribed`
	}
	if su := specialUseAttr(mb); su != "" {
		attrs += " " + su
	}
	return attrs
}

// childAttr is the CHILDREN attribute of a name (RFC 5258 4): some folder lies under it or none.
func childAttr(mb mail.Mailbox, parents parentSet) string {
	if parents.has(mb.Name) {
		return `\HasChildren`
	}
	return `\HasNoChildren`
}

// specialUseAttr returns the RFC 6154 attribute for a folder, or "".
func specialUseAttr(mb mail.Mailbox) string {
	switch mb.ID {
	case mail.SentMailboxID:
		return `\Sent`
	case mail.TrashMailboxID:
		return `\Trash`
	case mail.DraftsMailboxID:
		return `\Drafts`
	}
	if isJunkMailbox(mb.Name) {
		return `\Junk`
	}
	return ""
}

// listCandidate is a name LIST can return: an existing folder, a missing parent of existing folders
// (virtual), or a name with no folder: a subscription left by a deleted folder, or a missing parent
// of one (nonexistent; mb.Subscribed tells which). A virtual parent can be subscribed too.
type listCandidate struct {
	mb          mail.Mailbox
	virtual     bool
	nonexistent bool
}

// addOrphanSubscriptions adds to cands the subscriptions whose folder is gone, each after its
// missing parents: a virtual parent of the same name is marked subscribed instead.
func addOrphanSubscriptions(cands []listCandidate, orphans []string) []listCandidate {
	at := make(map[string]int, len(cands))
	for i, c := range cands {
		at[mail.MailboxKey(c.mb.Name)] = i
	}
	add := func(name string, subscribed bool) {
		if i, ok := at[mail.MailboxKey(name)]; ok {
			if subscribed && (cands[i].virtual || cands[i].nonexistent) {
				cands[i].mb.Subscribed, cands[i].nonexistent = true, true
			}
			return
		}
		at[mail.MailboxKey(name)] = len(cands)
		cands = append(cands, listCandidate{mb: mail.Mailbox{Name: name, Subscribed: subscribed}, nonexistent: true})
	}
	for _, name := range orphans {
		for i := strings.IndexByte(name, '/'); i >= 0; i = nextSlash(name, i) {
			if i > 0 {
				add(name[:i], false)
			}
		}
		add(name, true)
	}
	return cands
}

// listCandidates returns existing folders plus their missing ancestors, each parent before its children.
func listCandidates(mboxes []mail.Mailbox) []listCandidate {
	seen := make(map[string]bool, len(mboxes))
	for _, mb := range mboxes {
		seen[mail.MailboxKey(mb.Name)] = true
	}
	out := make([]listCandidate, 0, len(mboxes))
	for _, mb := range mboxes {
		for i := strings.IndexByte(mb.Name, '/'); i >= 0; i = nextSlash(mb.Name, i) {
			parent := mb.Name[:i]
			if parent != "" && !seen[mail.MailboxKey(parent)] {
				seen[mail.MailboxKey(parent)] = true
				out = append(out, listCandidate{mb: mail.Mailbox{Name: parent}, virtual: true})
			}
		}
		out = append(out, listCandidate{mb: mb})
	}
	return out
}

func nextSlash(name string, i int) int {
	j := strings.IndexByte(name[i+1:], '/')
	if j < 0 {
		return -1
	}
	return i + 1 + j
}

// isJunkMailbox reports well-known spam folder names for SPECIAL-USE \Junk.
func isJunkMailbox(name string) bool {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "SPAM", "JUNK", "BULK", "JUNK E-MAIL", "JUNK MAIL":
		return true
	default:
		return false
	}
}

// parentSet holds, upper-cased, every name that some folder lies under. Built once per LIST in
// O(folders x depth): asking every folder about every other one made LIST quadratic (2000
// nested folders took 12 s per LIST, 25 s per LSUB).
type parentSet map[string]bool

func newParentSet(names []string) parentSet {
	p := parentSet{}
	for _, n := range names {
		p.addAncestors(n)
	}
	return p
}

// addAncestors records every proper superior of name ("a" and "a/b" for "a/b/c").
func (p parentSet) addAncestors(name string) {
	key := mail.MailboxKey(name)
	for i := strings.IndexByte(key, '/'); i >= 0; i = nextSlash(key, i) {
		if i > 0 {
			p[key[:i]] = true
		}
	}
}

// has reports whether some folder lies under name.
func (p parentSet) has(name string) bool { return p[mail.MailboxKey(name)] }
