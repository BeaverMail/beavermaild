package dnsname

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestAbsolute(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"example.org": "example.org.", "example.org.": "example.org.", "": "", "192.0.2.1": "192.0.2.1", "2001:db8::1": "2001:db8::1",
	} {
		if got := Absolute(in); got != want {
			t.Errorf("Absolute(%q) = %q, want %q", in, got, want)
		}
	}
}

// The search list of resolv.conf cannot be set in a test, so this checks the source: a name from
// outside is looked up with the functions here, never with the resolver directly. LookupAddr is
// fine, it asks for an absolute in-addr.arpa name.
func TestNoDirectLookups(t *testing.T) {
	t.Parallel()
	direct := regexp.MustCompile(`net\.(DefaultResolver|Lookup(TXT|MX|Host|IP|CNAME|NS|SRV))\b`)
	for _, root := range []string{"../../internal", "../../cmd", "../../dmarc"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || filepath.Base(filepath.Dir(path)) == "dnsname" {
				return err
			}
			src, err := os.ReadFile(path)
			if m := direct.Find(bytes.ReplaceAll(src, []byte("net.DefaultResolver.LookupAddr("), nil)); m != nil {
				t.Errorf("%s calls %s: use dnsname", path, m)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
