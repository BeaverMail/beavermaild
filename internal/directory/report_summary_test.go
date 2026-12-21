package directory

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// RFC 9990 8.1: a report from anyone is folded into a summary of bounded size. Before: every record
// was kept; 143 KiB of gzip held 100k records, a 28 MiB cache and 17 MiB in memory per report, and
// the report listing held them all at once.
func TestParseReportSummaryBounded(t *testing.T) {
	t.Parallel()
	var x strings.Builder
	x.WriteString("<feedback><report_metadata><report_id>r</report_id></report_metadata><policy_published><domain>beaver.test</domain></policy_published>")
	const n = 20000
	for i := range n {
		fmt.Fprintf(&x, "<record><row><source_ip>192.0.2.%d</source_ip><count>2</count><policy_evaluated><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>beaver.test</header_from></identifiers></record>", i%250)
	}
	x.WriteString("</feedback>")
	raw := reportMessage("application/gzip", "r.xml.gz", gzipB64(t, x.String()))
	res := ParseReport(nil, "dmarc", "beaver.test", []byte(raw))
	if res.DMARC == nil {
		t.Fatalf("not parsed: %v", res.Problems)
	}
	s := res.DMARC.Summary
	if s.Messages != 2*n || s.DMARCFail != 2*n || s.SpoofMessages != 2*n {
		t.Fatalf("counts %+v", s)
	}
	if len(s.SpoofIPs) != maxSummaryList || !s.SpoofIPsTruncated {
		t.Fatalf("%d spoofing IPs, truncated %v: want %d, true", len(s.SpoofIPs), s.SpoofIPsTruncated, maxSummaryList)
	}
	if b, _ := json.Marshal(res); len(b) > 8<<10 {
		t.Fatalf("parsed report is %d bytes, want a summary", len(b))
	}
}

func TestTLSSummaryBounded(t *testing.T) {
	t.Parallel()
	var details []string
	for i := range 300 {
		details = append(details, fmt.Sprintf(`{"result-type":"rt%d","receiving-mx-hostname":"mx%d.example.org","failed-session-count":1}`, i%40, i))
	}
	long := strings.Repeat("a", 10000)
	details = append(details, `{"result-type":"x","receiving-mx-hostname":"`+long+`","failed-session-count":1}`)
	js := `{"organization-name":"o","report-id":"r","policies":[{"policy":{"policy-type":"sts"},"summary":{"total-successful-session-count":5,"total-failure-session-count":301},"failure-details":[` + strings.Join(details, ",") + `]}]}`
	res := ParseReport(nil, "tls", "beaver.test", []byte("Content-Type: application/json\r\n\r\n"+js))
	if res.TLS == nil {
		t.Fatalf("not parsed: %v", res.Problems)
	}
	s := res.TLS.Summary
	if s.Policies != 1 || s.SuccessfulSessions != 5 || s.FailedSessions != 301 {
		t.Fatalf("counts %+v", s)
	}
	if len(s.MXFailures) != maxSummaryList || !s.MXFailuresTrunc {
		t.Fatalf("%d MX failures, truncated %v", len(s.MXFailures), s.MXFailuresTrunc)
	}
	// Merging keeps the bounds: a long MX name is clipped, result types per MX stay few.
	var all TLSSummary
	for range 3 {
		all.Merge(s)
	}
	all.Merge(TLSSummary{MXFailures: []TLSMXFailure{{MX: long, FailedSessions: 1}}})
	if len(all.MXFailures) != maxSummaryList || all.FailedSessions != 3*301 {
		t.Fatalf("merged %d MX, %d failed", len(all.MXFailures), all.FailedSessions)
	}
	one := TLSSummary{}
	types := make([]string, 50)
	for i := range types {
		types[i] = fmt.Sprintf("t%d", i)
	}
	one.addMX(TLSMXFailure{MX: long, ResultTypes: types})
	if got := one.MXFailures[0]; len(got.MX) != maxSummaryString || len(got.ResultTypes) != maxResultTypes {
		t.Fatalf("MX %d bytes, %d result types", len(got.MX), len(got.ResultTypes))
	}
}

// At most cap(parseSlots) reports are parsed at once: senders in parallel wait instead of adding up.
func TestParseReportConcurrencyBounded(t *testing.T) {
	for range cap(parseSlots) {
		parseSlots <- struct{}{}
	}
	done := make(chan struct{})
	go func() {
		ParseReport(nil, "dmarc", "beaver.test", []byte("Subject: x\r\n\r\nnot a report"))
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("parsed with every slot taken")
	case <-time.After(50 * time.Millisecond):
	}
	for range cap(parseSlots) {
		<-parseSlots
	}
	<-done
}

func TestAddCountSaturates(t *testing.T) {
	t.Parallel()
	var s DMARCSummary
	s.add(DMARCRecord{Row: DMARCRow{Count: -5}}, "beaver.test")
	big := DMARCRecord{Row: DMARCRow{Count: int(^uint(0) >> 1)}}
	s.add(big, "beaver.test")
	s.add(big, "beaver.test")
	if s.Messages != int(^uint(0)>>1) {
		t.Fatalf("messages %d", s.Messages)
	}
}

// Problems quote the report: bounded in number and length, as they go to the cache, the log and the
// listing. Before: a 1 MiB element name gave a 1 MiB problem, 20000 broken parts 20000 problems.
func TestParseReportProblemsBounded(t *testing.T) {
	t.Parallel()
	doc := "<feedback><" + strings.Repeat("x", 1<<20) + "></y></feedback>"
	res := ParseReport(nil, "dmarc", "beaver.test", []byte("Content-Type: text/xml\r\n\r\n"+doc))
	if len(res.Problems) != 1 || len(res.Problems[0]) > maxProblemBytes+3 {
		t.Fatalf("%d problems, first %d bytes", len(res.Problems), len(res.Problems[0]))
	}
	var m strings.Builder
	m.WriteString("Content-Type: multipart/mixed; boundary=b\r\n\r\n")
	for range 500 {
		m.WriteString("--b\r\nContent-Type: application/gzip\r\n\r\nnotgzip\r\n")
	}
	m.WriteString("--b--\r\n")
	res = ParseReport(nil, "dmarc", "beaver.test", []byte(m.String()))
	if len(res.Problems) != maxProblems+1 || res.Problems[maxProblems] != "490 more problems" {
		t.Fatalf("%d problems, last %q", len(res.Problems), res.Problems[len(res.Problems)-1])
	}
}
