// DMARC aggregate (RFC 7489) and TLS-RPT (RFC 8460) parsing of raw report messages
// as stored by SaveDomainReport. Parsing problems are non-fatal: they are collected
// in ParsedReport.Problems and logged at Warn; the raw .eml is never touched and no
// field is ever invented — unparsable input yields empty pointers, not guesses.
package directory

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"

	"log/slog"
)

// ParsedReport is the honest result of parsing one raw report message.
// DMARC/TLS are only set when the payload actually parsed; otherwise Problems
// explains why and Format keeps the identified payload format (or "unknown").
type ParsedReport struct {
	Kind     string        `json:"kind"`               // dmarc|tls (as passed in)
	Format   string        `json:"format"`             // sniffed payload format: xml|json|unknown
	DMARC    *DMARCReport  `json:"dmarc,omitempty"`    // set only for kind=xml payloads that parsed
	TLS      *TLSRPTReport `json:"tls,omitempty"`      // set only for kind=json payloads that parsed
	Problems []string      `json:"problems,omitempty"` // non-fatal parse issues, also logged at Warn
}

// ParseReport parses one raw report message of the given kind ("dmarc" or "tls"), received for
// domain, into a typed report. Errors never abort: each problem is appended to Problems and
// logged at Warn, and the raw message remains the source of truth.
//
// Records are read one at a time and folded into a summary, never kept: anyone can send a report,
// and 143 KiB of gzip held 100k records, 17 MiB in memory once parsed (RFC 9990 8.1). At most
// parseSlots reports are parsed at once, server-wide, so senders in parallel do not add up.
func ParseReport(log *slog.Logger, kind, domain string, raw []byte) ParsedReport {
	if log == nil {
		log = slog.Default()
	}
	parseSlots <- struct{}{}
	defer func() { <-parseSlots }()
	res := ParsedReport{Kind: kind, Format: "unknown"}
	want := expectedReportFormat(kind)
	if want == "" {
		res.Problems = append(res.Problems, fmt.Sprintf("unknown report kind %q", kind))
	}
	payloads, problems := reportPayloads(raw)
	res.Problems = append(res.Problems, problems...)
	for _, p := range payloads {
		format := sniffReportFormat(p.data)
		if format != want {
			continue
		}
		res.Format = format
		if err := res.parsePayload(format, domain, p.data); err != nil {
			res.Problems = append(res.Problems, format+": "+err.Error())
			continue
		}
		break
	}
	if want != "" && res.DMARC == nil && res.TLS == nil && len(res.Problems) == 0 {
		res.Problems = append(res.Problems, fmt.Sprintf("no %s payload found in message", want))
	}
	res.Problems = boundProblems(res.Problems)
	for _, p := range res.Problems {
		log.Warn("report parse", "kind", kind, "problem", p)
	}
	return res
}

// Problems quote parser errors, and those quote the report (an XML error names the element): a
// 1 MiB element name was a 1 MiB problem, in the cache, the log and every listing; 20000 broken
// parts were 20000 log lines. Each is cut, and only the first few are kept.
const (
	maxProblems     = 10
	maxProblemBytes = 200
)

func boundProblems(ps []string) []string {
	out := make([]string, 0, min(len(ps), maxProblems+1))
	for i, p := range ps {
		if i == maxProblems {
			out = append(out, fmt.Sprintf("%d more problems", len(ps)-maxProblems))
			break
		}
		if len(p) > maxProblemBytes {
			p = strings.ToValidUTF8(p[:maxProblemBytes], "") + "..."
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// expectedReportFormat maps a report kind to its payload format.
func expectedReportFormat(kind string) string {
	switch kind {
	case "dmarc":
		return "xml"
	case "tls":
		return "json"
	}
	return ""
}

// parseSlots bounds the reports parsed at once (each up to maxReportPayload of XML or JSON).
var parseSlots = make(chan struct{}, 2)

// parsePayload decodes data into the struct matching format. The result pointer is
// only set on success; a document that is not actually a report is rejected.
func (r *ParsedReport) parsePayload(format, domain string, data []byte) error {
	switch format {
	case "xml":
		rep, err := parseDMARC(data, domain)
		if err != nil {
			return err
		}
		if rep.ReportMetadata.ReportID == "" && rep.PolicyPublished.Domain == "" {
			return errors.New("not a DMARC aggregate report")
		}
		r.DMARC = rep
	case "json":
		rep, err := parseTLSRPT(data)
		if err != nil {
			return err
		}
		if rep.OrganizationName == "" && rep.ReportID == "" && rep.Summary.Policies == 0 {
			return errors.New("not a TLS-RPT report")
		}
		r.TLS = rep
	}
	return nil
}

// parseDMARC reads an aggregate report element by element: metadata and policy as they are, each
// record folded into the summary and dropped.
func parseDMARC(data []byte, domain string) (*DMARCReport, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	rep := &DMARCReport{}
	depth := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return rep, nil
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			depth--
		case xml.StartElement:
			if depth++; depth != 2 { // children of the root element, whatever its name
				continue
			}
			switch t.Name.Local {
			case "report_metadata":
				err = dec.DecodeElement(&rep.ReportMetadata, &t)
			case "policy_published":
				err = dec.DecodeElement(&rep.PolicyPublished, &t)
			case "record":
				var rec DMARCRecord
				if err = dec.DecodeElement(&rec, &t); err == nil {
					rep.Summary.add(rec, domain)
				}
			default:
				err = dec.Skip()
			}
			if err != nil {
				return nil, err
			}
			depth-- // DecodeElement and Skip consumed the end element
		}
	}
}

// parseTLSRPT reads a TLS-RPT report key by key: each policy folded into the summary and dropped.
// Keys match without regard to case, as encoding/json does.
func parseTLSRPT(data []byte) (*TLSRPTReport, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	rep := &TLSRPTReport{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := tok.(string)
		switch strings.ToLower(key) {
		case "organization-name":
			err = dec.Decode(&rep.OrganizationName)
		case "date-range":
			err = dec.Decode(&rep.DateRange)
		case "contact-info":
			err = dec.Decode(&rep.ContactInfo)
		case "report-id":
			err = dec.Decode(&rep.ReportID)
		case "policies":
			err = decodeArray(dec, func() error {
				var p TLSRPTPolicy
				if err := dec.Decode(&p); err != nil {
					return err
				}
				rep.Summary.add(p)
				return nil
			})
		default:
			var skip json.RawMessage
			err = dec.Decode(&skip)
		}
		if err != nil {
			return nil, err
		}
	}
	if _, err := dec.Token(); err != nil { // the closing brace
		return nil, err
	}
	return rep, nil
}

// decodeArray calls each for every element of the JSON array at dec; null is an empty array.
func decodeArray(dec *json.Decoder, each func() error) error {
	tok, err := dec.Token()
	if err != nil || tok == nil {
		return err
	}
	if tok != json.Delim('[') {
		return errors.New("policies is not an array")
	}
	for dec.More() {
		if err := each(); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

// reportPayload is one decoded MIME leaf body (decompressed when gzipped).
type reportPayload struct {
	contentType string
	filename    string
	data        []byte
}

// reportPayloads walks the message MIME tree and returns the decoded leaf bodies.
// Problems (unreadable message, bad encodings, broken gzip) are non-fatal notes.
func reportPayloads(raw []byte) ([]reportPayload, []string) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, []string{"message: " + err.Error()}
	}
	var out []reportPayload
	var problems []string
	budget := maxReportPayload
	walkMIMEPart(textproto.MIMEHeader(msg.Header), readAll(msg.Body), 0, &budget, &out, &problems)
	return out, problems
}

// walkMIMEPart decodes one MIME part and recurses into multipart bodies.
// budget is what gzip parts may still expand to, for the whole message: kept per part, many small
// bombs added up in memory.
func walkMIMEPart(header textproto.MIMEHeader, body []byte, depth int, budget *int, out *[]reportPayload, problems *[]string) {
	// Each level holds a copy of its body: unbounded nesting cost depth x size in memory.
	if depth > maxMIMEDepth {
		*problems = append(*problems, fmt.Sprintf("mime: nested deeper than %d, ignored", maxMIMEDepth))
		return
	}
	ct, params, err := mime.ParseMediaType(header.Get("Content-Type"))
	if err != nil {
		ct = ""
	}
	body = decodeTransferEncoding(header.Get("Content-Transfer-Encoding"), body, problems)
	_, dispParams, _ := mime.ParseMediaType(header.Get("Content-Disposition"))
	filename := dispParams["filename"]
	if filename == "" {
		filename = params["name"]
	}
	if strings.HasPrefix(ct, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			*problems = append(*problems, "mime: multipart without boundary")
			return
		}
		mr := multipart.NewReader(bytes.NewReader(body), boundary)
		for {
			part, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				return
			}
			if err != nil {
				*problems = append(*problems, "mime: "+err.Error())
				return
			}
			walkMIMEPart(part.Header, readAll(part), depth+1, budget, out, problems)
		}
	}
	data := body
	if isGzip(ct, filename, data) {
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			*problems = append(*problems, "gzip: "+err.Error())
		} else {
			// RFC 9990 8.1: a few MB of gzip can expand to many GB; past the cap the part is dropped.
			data = readAll(io.LimitReader(gz, int64(*budget)+1))
			if len(data) > *budget {
				*problems = append(*problems, fmt.Sprintf("gzip: payload over %d MiB, not parsed", maxReportPayload>>20))
				*budget = 0
				return
			}
			*budget -= len(data)
			if err := gz.Close(); err != nil {
				*problems = append(*problems, "gzip: "+err.Error())
			}
		}
	}
	*out = append(*out, reportPayload{contentType: ct, filename: filename, data: data})
}

// maxReportPayload caps what the gzip parts of one report message expand to. Large providers send
// aggregate reports of a few MB. maxMIMEDepth bounds multipart nesting (reports are one or two deep).
const (
	maxReportPayload = 32 << 20
	maxMIMEDepth     = 8
)

// decodeTransferEncoding undoes the Content-Transfer-Encoding of a part body.
// A broken encoding is a note, not a failure: the raw body is kept as-is.
func decodeTransferEncoding(enc string, body []byte, problems *[]string) []byte {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "base64":
		dec, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, bytes.NewReader(body)))
		if err != nil {
			*problems = append(*problems, "mime: "+err.Error())
			return body
		}
		return dec
	case "quoted-printable":
		return readAll(quotedprintable.NewReader(bytes.NewReader(body)))
	}
	return body
}

// isGzip reports whether a part body is gzip: by media type, by attachment name,
// or by magic bytes (covers application/octet-stream senders).
func isGzip(contentType, filename string, data []byte) bool {
	switch contentType {
	case "application/gzip", "application/x-gzip", "application/gzip-compressed":
		return true
	}
	if strings.HasSuffix(strings.ToLower(filename), ".gz") {
		return true
	}
	return len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b
}

// sniffReportFormat identifies the payload format by its first byte.
// ponytail: naive sniff; exotic prologs (BOM + comment) read as unknown, which is
// the honest answer over a guess.
func sniffReportFormat(data []byte) string {
	trim := bytes.TrimLeft(data, " \t\r\n")
	switch {
	case bytes.HasPrefix(trim, []byte("<")):
		return "xml"
	case bytes.HasPrefix(trim, []byte("{")), bytes.HasPrefix(trim, []byte("[")):
		return "json"
	}
	return "unknown"
}

func readAll(r io.Reader) []byte {
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	return buf.Bytes()
}

// DMARCReport is a DMARC aggregate report (RFC 7489 Appendix C): metadata and policy verbatim, the
// records only as their summary.
type DMARCReport struct {
	ReportMetadata  DMARCReportMetadata  `json:"report_metadata"`
	PolicyPublished DMARCPolicyPublished `json:"policy_published"`
	Summary         DMARCSummary         `json:"summary"`
}

type DMARCReportMetadata struct {
	OrgName          string         `xml:"org_name"`
	Email            string         `xml:"email"`
	ExtraContactInfo string         `xml:"extra_contact_info"`
	ReportID         string         `xml:"report_id"`
	DateRange        DMARCDateRange `xml:"date_range"`
}

// DMARCDateRange keeps the epoch seconds verbatim as sent (RFC 7489 date-time).
type DMARCDateRange struct {
	Begin string `xml:"begin"`
	End   string `xml:"end"`
}

type DMARCPolicyPublished struct {
	Domain string `xml:"domain"`
	ADKIM  string `xml:"adkim"`
	ASPF   string `xml:"aspf"`
	P      string `xml:"p"`
	SP     string `xml:"sp"`
	PCT    int    `xml:"pct"`
}

type DMARCRecord struct {
	Row         DMARCRow         `xml:"row"`
	Identifiers DMARCIdentifiers `xml:"identifiers"`
	AuthResults DMARCAuthResults `xml:"auth_results"`
}

type DMARCRow struct {
	SourceIP        string               `xml:"source_ip"`
	Count           int                  `xml:"count"`
	PolicyEvaluated DMARCPolicyEvaluated `xml:"policy_evaluated"`
}

type DMARCPolicyEvaluated struct {
	Disposition string        `xml:"disposition"`
	DKIM        string        `xml:"dkim"`
	SPF         string        `xml:"spf"`
	Reasons     []DMARCReason `xml:"reason"`
}

type DMARCReason struct {
	Type    string `xml:"type"`
	Comment string `xml:"comment"`
}

type DMARCIdentifiers struct {
	EnvelopeTo   string `xml:"envelope_to"`
	EnvelopeFrom string `xml:"envelope_from"`
	HeaderFrom   string `xml:"header_from"`
}

type DMARCAuthResults struct {
	DKIM []DMARCDKIMAuth `xml:"dkim"`
	SPF  []DMARCSPFAuth  `xml:"spf"`
}

type DMARCDKIMAuth struct {
	Domain      string `xml:"domain"`
	Selector    string `xml:"selector"`
	Result      string `xml:"result"`
	HumanResult string `xml:"human_result"`
}

type DMARCSPFAuth struct {
	Domain string `xml:"domain"`
	Scope  string `xml:"scope"`
	Result string `xml:"result"`
}

// TLSRPTReport is a TLS-RPT report (RFC 8460 Section 2.1/2.2): metadata verbatim, the policies only
// as their summary.
type TLSRPTReport struct {
	OrganizationName string          `json:"organization-name"`
	DateRange        TLSRPTDateRange `json:"date-range"`
	ContactInfo      string          `json:"contact-info"`
	ReportID         string          `json:"report-id"`
	Summary          TLSSummary      `json:"summary"`
}

type TLSRPTDateRange struct {
	StartDatetime string `json:"start-datetime"`
	EndDatetime   string `json:"end-datetime"`
}

type TLSRPTPolicy struct {
	Policy         TLSRPTPolicyInfo `json:"policy"`
	Summary        TLSRPTSummary    `json:"summary"`
	FailureDetails []TLSRPTFailure  `json:"failure-details"`
}

type TLSRPTPolicyInfo struct {
	PolicyType   string   `json:"policy-type"` // tlsa|sts|no-policy-found
	PolicyString []string `json:"policy-string"`
	PolicyDomain string   `json:"policy-domain"`
}

type TLSRPTSummary struct {
	TotalSuccessfulSessionCount int `json:"total-successful-session-count"`
	TotalFailureSessionCount    int `json:"total-failure-session-count"`
}

type TLSRPTFailure struct {
	ResultType            string `json:"result-type"`
	SendingMTAIP          string `json:"sending-mta-ip"`
	ReceivingMXHostname   string `json:"receiving-mx-hostname"`
	ReceivingMXIP         string `json:"receiving-mx-ip"`
	ReceivingIP           string `json:"receiving-ip"`
	FailedSessionCount    int    `json:"failed-session-count"`
	AdditionalInformation string `json:"additional-information"`
	FailureErrorCode      string `json:"failure-error-code"`
}
