package smtp

import "testing"

func isMX(id string) bool { return id == "mx.example.net" }

// RFC 8601 §5: fields claiming our authserv-id are removed (with folding); others stay; body untouched.
func TestStripAuthResults(t *testing.T) {
	t.Parallel()
	raw := "Authentication-Results: MX.example.net; spf=pass\r\n\tsmtp.mailfrom=forged@example.org\r\n" +
		"Authentication-Results: mx.example.com; dkim=pass header.d=example.org\r\n" +
		"Subject: hi\r\n\r\nAuthentication-Results: mx.example.net; body line stays\r\n"
	got := string(prependHeader(stripAuthResults([]byte(raw), isMX), "Authentication-Results", "mx.example.net;\r\n\tspf=fail smtp.mailfrom=example.org"))
	want := "Authentication-Results: mx.example.net;\r\n\tspf=fail smtp.mailfrom=example.org\r\n" +
		"Authentication-Results: mx.example.com; dkim=pass header.d=example.org\r\n" +
		"Subject: hi\r\n\r\nAuthentication-Results: mx.example.net; body line stays\r\n"
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}

	// LF-stored messages get LF folding, not mixed line endings.
	lf := string(prependHeader([]byte("Subject: hi\n\nbody\n"), "Authentication-Results", "mx.example.net;\r\n\tspf=pass smtp.mailfrom=example.org"))
	if lf != "Authentication-Results: mx.example.net;\n\tspf=pass smtp.mailfrom=example.org\nSubject: hi\n\nbody\n" {
		t.Fatalf("lf %q", lf)
	}
}

// A5 (RFC 8601 audit): the authserv-id is recognized however the grammar lets a sender write it.
// Before, only the first line was looked at and a comment in front hid the id.
func TestStripAuthResultsForms(t *testing.T) {
	t.Parallel()
	for _, forged := range []string{
		"Authentication-Results:\r\n\tmx.example.net; dkim=pass header.d=bank.example\r\n",
		"Authentication-Results: (trusted) mx.example.net; dkim=pass header.d=bank.example\r\n",
		"Authentication-Results: (a (nested) one)\r\n mx.example.net 1; dkim=pass\r\n",
		"Authentication-Results: \"mx.example.net\"; dkim=pass\r\n",
		"Authentication-Results: mx.example.net.; dkim=pass\r\n", // review R2: absolute form
		"Authentication-Results: \"mx\\.example.net\"; dkim=pass\r\n",
		"Authentication-Results: ｍｘ.example.net; dkim=pass\r\n", // full width: the same name in IDNA
		"Authentication-Results: \"mx.example.net; dkim=pass\r\n",
		"Authentication-Results: mx.example.com 2; dkim=pass\r\n", // §5: a version we do not know
	} {
		got := string(stripAuthResults([]byte(forged+"Subject: hi\r\n\r\nbody\r\n"), isMX))
		if got != "Subject: hi\r\n\r\nbody\r\n" {
			t.Errorf("kept %q", forged)
		}
	}
	other := "Authentication-Results: (mx.example.net) mx.example.com; dkim=pass\r\n" +
		"Authentication-Results: mx.example.com 1; dkim=pass\r\n" +
		"Authentication-Results: spf=pass (sender IP is 192.0.2.1) smtp.mailfrom=example.org; dkim=none\r\n" + // no id, as some servers write it
		"Subject: hi\r\n\r\nx\r\n"
	if got := string(stripAuthResults([]byte(other), isMX)); got != other {
		t.Fatalf("another server's field dropped: %q", got)
	}
}
