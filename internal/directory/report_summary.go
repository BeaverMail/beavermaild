package directory

import (
	"cmp"
	"math"
	"net/netip"
	"slices"
	"strings"
)

// Bounds on what a summary keeps of values the report sender chooses: lists of distinct values and
// the length of each. Past them the list is marked truncated, the counts stay exact.
const (
	maxSummaryList   = 100 // spoofing source IPs, failing MX hosts
	maxResultTypes   = 16  // result types per MX
	maxSummaryString = 255 // one MX name or result type (a DNS name is at most 253)
)

// DMARCSummary is what the records of one or more aggregate reports add up to. Pass counts are the
// policy_evaluated results (already identifier-aligned). Spoofing counts messages whose header_from
// is the receiving domain (or a subdomain) with both aligned SPF and DKIM failing.
type DMARCSummary struct {
	Messages          int      `json:"messages"`
	DKIMPass          int      `json:"dkim_pass"`
	SPFPass           int      `json:"spf_pass"`
	DMARCPass         int      `json:"dmarc_pass"`
	DMARCFail         int      `json:"dmarc_fail"`
	SpoofMessages     int      `json:"spoof_messages"`
	SpoofIPs          []string `json:"spoof_ips,omitempty"` // distinct, at most maxSummaryList
	SpoofIPsTruncated bool     `json:"spoof_ips_truncated,omitempty"`
}

func (s *DMARCSummary) add(rec DMARCRecord, domain string) {
	n := max(rec.Row.Count, 0)
	dkim := strings.EqualFold(rec.Row.PolicyEvaluated.DKIM, "pass")
	spf := strings.EqualFold(rec.Row.PolicyEvaluated.SPF, "pass")
	s.Messages = addCount(s.Messages, n)
	if dkim {
		s.DKIMPass = addCount(s.DKIMPass, n)
	}
	if spf {
		s.SPFPass = addCount(s.SPFPass, n)
	}
	if dkim || spf {
		s.DMARCPass = addCount(s.DMARCPass, n)
		return
	}
	s.DMARCFail = addCount(s.DMARCFail, n)
	if !headerFromInDomain(rec.Identifiers.HeaderFrom, domain) {
		return
	}
	s.SpoofMessages = addCount(s.SpoofMessages, n)
	if ip, err := netip.ParseAddr(strings.TrimSpace(rec.Row.SourceIP)); err == nil {
		s.SpoofIPs, s.SpoofIPsTruncated = addDistinct(s.SpoofIPs, s.SpoofIPsTruncated, ip.String(), maxSummaryList)
	}
}

// Merge adds o into s, with the same bounds on the lists.
func (s *DMARCSummary) Merge(o DMARCSummary) {
	s.Messages = addCount(s.Messages, o.Messages)
	s.DKIMPass = addCount(s.DKIMPass, o.DKIMPass)
	s.SPFPass = addCount(s.SPFPass, o.SPFPass)
	s.DMARCPass = addCount(s.DMARCPass, o.DMARCPass)
	s.DMARCFail = addCount(s.DMARCFail, o.DMARCFail)
	s.SpoofMessages = addCount(s.SpoofMessages, o.SpoofMessages)
	s.SpoofIPsTruncated = s.SpoofIPsTruncated || o.SpoofIPsTruncated
	for _, ip := range o.SpoofIPs {
		s.SpoofIPs, s.SpoofIPsTruncated = addDistinct(s.SpoofIPs, s.SpoofIPsTruncated, ip, maxSummaryList)
	}
}

// TLSSummary is what the policies of one or more TLS-RPT reports add up to. Per-MX failures come
// from failure-details (optional in the report), so their sum can be lower than FailedSessions.
type TLSSummary struct {
	Policies           int            `json:"policies"`
	SuccessfulSessions int            `json:"successful_sessions"`
	FailedSessions     int            `json:"failed_sessions"`
	MXFailures         []TLSMXFailure `json:"mx_failures,omitempty"` // at most maxSummaryList
	MXFailuresTrunc    bool           `json:"mx_failures_truncated,omitempty"`
}

// TLSMXFailure is the failed sessions toward one receiving MX.
type TLSMXFailure struct {
	MX             string   `json:"mx"`
	FailedSessions int      `json:"failed_sessions"`
	ResultTypes    []string `json:"result_types"` // distinct, at most maxResultTypes
}

func (s *TLSSummary) add(p TLSRPTPolicy) {
	s.Policies++
	s.SuccessfulSessions = addCount(s.SuccessfulSessions, max(p.Summary.TotalSuccessfulSessionCount, 0))
	s.FailedSessions = addCount(s.FailedSessions, max(p.Summary.TotalFailureSessionCount, 0))
	for _, f := range p.FailureDetails {
		mx := cmp.Or(f.ReceivingMXHostname, f.ReceivingMXIP, "unknown")
		s.addMX(TLSMXFailure{MX: mx, FailedSessions: max(f.FailedSessionCount, 0), ResultTypes: []string{f.ResultType}})
	}
}

// Merge adds o into s, with the same bounds on the lists.
func (s *TLSSummary) Merge(o TLSSummary) {
	s.Policies = addCount(s.Policies, o.Policies)
	s.SuccessfulSessions = addCount(s.SuccessfulSessions, o.SuccessfulSessions)
	s.FailedSessions = addCount(s.FailedSessions, o.FailedSessions)
	s.MXFailuresTrunc = s.MXFailuresTrunc || o.MXFailuresTrunc
	for _, f := range o.MXFailures {
		s.addMX(f)
	}
}

func (s *TLSSummary) addMX(f TLSMXFailure) {
	mx := clipString(f.MX)
	i := slices.IndexFunc(s.MXFailures, func(m TLSMXFailure) bool { return m.MX == mx })
	if i < 0 {
		if len(s.MXFailures) >= maxSummaryList {
			s.MXFailuresTrunc = true
			return
		}
		s.MXFailures = append(s.MXFailures, TLSMXFailure{MX: mx})
		i = len(s.MXFailures) - 1
	}
	m := &s.MXFailures[i]
	m.FailedSessions = addCount(m.FailedSessions, f.FailedSessions)
	for _, rt := range f.ResultTypes {
		m.ResultTypes, _ = addDistinct(m.ResultTypes, false, clipString(rt), maxResultTypes)
	}
}

// addCount adds two non-negative counts without wrapping past math.MaxInt.
func addCount(a, b int) int {
	if b > math.MaxInt-a {
		return math.MaxInt
	}
	return a + b
}

// addDistinct appends v to xs unless present; past limit it reports truncated instead.
func addDistinct(xs []string, truncated bool, v string, limit int) ([]string, bool) {
	if slices.Contains(xs, v) {
		return xs, truncated
	}
	if len(xs) >= limit {
		return xs, true
	}
	return append(xs, v), truncated
}

func clipString(s string) string {
	if len(s) > maxSummaryString {
		return strings.ToValidUTF8(s[:maxSummaryString], "")
	}
	return s
}

// headerFromInDomain reports whether headerFrom is the domain or a subdomain of it.
func headerFromInDomain(headerFrom, domain string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(headerFrom)), ".")
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	return d != "" && (h == d || strings.HasSuffix(h, "."+d))
}
