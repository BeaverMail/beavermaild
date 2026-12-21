// Domain DMARC/TLS-RPT report list and aggregates from the raw report store.
package httpapi

import (
	"errors"
	"net/http"
	"sort"
	"strings"

	"github.com/BeaverMail/beavermaild/internal/directory"
)

// reportItem is one stored report with its parse outcome. Unparsed reports stay in
// the list with their Problems; they never contribute to the aggregates.
type reportItem struct {
	directory.ReportMeta
	Parsed   bool     `json:"parsed"`
	Problems []string `json:"problems,omitempty"`
}

// dmarcAggs aggregates DMARC outcomes over parsed reports only. Pass counts are the
// RFC 7489 policy_evaluated results (already identifier-aligned). Spoofing counts
// messages whose header_from is the reported domain (or a subdomain of it) with both
// aligned SPF and DKIM failing.
type dmarcAggs struct {
	Reports   int       `json:"reports"`
	Messages  int       `json:"messages"`
	DKIMPass  int       `json:"dkim_pass"`
	SPFPass   int       `json:"spf_pass"`
	DMARCPass int       `json:"dmarc_pass"`
	DMARCFail int       `json:"dmarc_fail"`
	Spoofing  spoofAggs `json:"spoofing"`
}

type spoofAggs struct {
	Messages  int      `json:"messages"`
	SourceIPs []string `json:"source_ips,omitempty"` // at most 100 (values chosen by report senders)
	Truncated bool     `json:"source_ips_truncated,omitempty"`
}

// tlsAggs aggregates TLS-RPT session outcomes over parsed reports only. Per-MX
// failures come from failure-details (optional in the report), so their sum can be
// lower than FailedSessions from the summaries.
type tlsAggs struct {
	Reports            int                      `json:"reports"`
	SuccessfulSessions int                      `json:"successful_sessions"`
	FailedSessions     int                      `json:"failed_sessions"`
	MXFailures         []directory.TLSMXFailure `json:"mx_failures,omitempty"` // at most 100
	Truncated          bool                     `json:"mx_failures_truncated,omitempty"`
}

// handleDomainReports lists the stored reports of a domain with aggregates computed
// only from successfully parsed payloads; unparsed reports are listed with their
// problems and never counted.
func (s *Server) handleDomainReports(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	domainName := r.PathValue("domain")
	dom, err := s.dir.LookupDomain(r.Context(), domainName)
	if err != nil {
		if errors.Is(err, directory.ErrNotFound) {
			writeError(w, http.StatusNotFound, "domain not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "lookup domain failed")
		return
	}
	if !canListAllDomains(p) && !canSeeDomainTenant(p, dom.TenantID) &&
		!(p.Role == directory.RoleUser && strings.EqualFold(p.DomainName, dom.Name)) {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	stored, err := directory.ListDomainReports(s.dir.DataDir(), dom.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list reports failed")
		return
	}
	// One report at a time, folded into the totals: a listing holds summaries, never every report's
	// records (anyone can fill the store, RFC 9990 8.1).
	items := make([]reportItem, 0, len(stored))
	var dmarcReports, tlsReports int
	var dmarcSum directory.DMARCSummary
	var tlsSum directory.TLSSummary
	for _, st := range stored {
		res := directory.ParseStoredReport(s.log, st.Meta.Kind, dom.Name, st.Path)
		problems := append(append([]string{}, st.Problems...), res.Problems...)
		items = append(items, reportItem{
			ReportMeta: st.Meta,
			Parsed:     res.DMARC != nil || res.TLS != nil,
			Problems:   problems,
		})
		if res.DMARC != nil {
			dmarcReports++
			dmarcSum.Merge(res.DMARC.Summary)
		}
		if res.TLS != nil {
			tlsReports++
			tlsSum.Merge(res.TLS.Summary)
		}
	}
	// Aggregates keys are omitted entirely (not null) when no report of that kind
	// parsed: the wire contract matches api.ts's optional dmarc?/tls? fields.
	resp := map[string]any{"domain": dom.Name, "reports": items}
	if dmarcReports > 0 {
		sort.Strings(dmarcSum.SpoofIPs)
		resp["dmarc"] = dmarcAggs{
			Reports: dmarcReports, Messages: dmarcSum.Messages,
			DKIMPass: dmarcSum.DKIMPass, SPFPass: dmarcSum.SPFPass,
			DMARCPass: dmarcSum.DMARCPass, DMARCFail: dmarcSum.DMARCFail,
			Spoofing: spoofAggs{Messages: dmarcSum.SpoofMessages, SourceIPs: dmarcSum.SpoofIPs, Truncated: dmarcSum.SpoofIPsTruncated},
		}
	}
	if tlsReports > 0 {
		sort.Slice(tlsSum.MXFailures, func(i, j int) bool { return tlsSum.MXFailures[i].MX < tlsSum.MXFailures[j].MX })
		for i := range tlsSum.MXFailures {
			sort.Strings(tlsSum.MXFailures[i].ResultTypes)
		}
		resp["tls"] = tlsAggs{
			Reports: tlsReports, SuccessfulSessions: tlsSum.SuccessfulSessions, FailedSessions: tlsSum.FailedSessions,
			MXFailures: tlsSum.MXFailures, Truncated: tlsSum.MXFailuresTrunc,
		}
	}
	writeJSON(w, http.StatusOK, resp)
}
