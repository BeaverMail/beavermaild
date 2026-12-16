package dnsname

import (
	"strings"
	"testing"
)

func TestToASCII(t *testing.T) {
	for in, want := range map[string]string{
		"Example.ORG":                   "example.org",
		"münchen.example":               "xn--mnchen-3ya.example",
		"MÜNCHEN.example":               "xn--mnchen-3ya.example",
		"пример.рф":                     "xn--e1afmkfd.xn--p1ai",
		"ｅｘａｍｐｌｅ．com":                   "example.com", // fullwidth letters and dot
		"_dmarc.münchen.example":        "_dmarc.xn--mnchen-3ya.example",
		"sel._domainkey.bücher.example": "sel._domainkey.xn--bcher-kva.example",
		"xn--mnchen-3ya.example":        "xn--mnchen-3ya.example",
		// Not UTF-8: no U-label, and no A-label made up for U+FFFD (Go 1.26 IDNA tables did).
		"a\xffb.Example": "a\xffb.example",
	} {
		if got := ToASCII(in); got != want {
			t.Errorf("ToASCII(%q) = %q, want %q", in, got, want)
		}
	}
}

// Punycode is quadratic in the label (CVE-2026-87081): input past what a DNS name can hold is not
// converted. Before: a 48 KB label took about a second, once per address that named it.
func TestToASCIIBoundsInput(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("中", 20000) + ".example"
	if got := ToASCII(long); got != long {
		t.Fatalf("overlong name converted to %.40q", got)
	}
	// The longest names that fit still convert: 253 fullwidth letters (3 bytes each) and 4-byte
	// code points up to the bound.
	full := strings.Repeat(strings.Repeat("ａ", 50)+".", 4) + strings.Repeat("ａ", 49)
	if got, want := ToASCII(full), strings.Repeat(strings.Repeat("a", 50)+".", 4)+strings.Repeat("a", 49); got != want {
		t.Fatalf("fullwidth 253-letter name: %q", got)
	}
	if got := ToASCII("𝒶𝒷." + strings.Repeat("中", 10) + ".example"); !strings.HasPrefix(got, "ab.xn--") {
		t.Fatalf("short name: %q", got)
	}
}
