package mtasts

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BeaverMail/beavermaild/internal/security"
)

// SSRF: mta-sts.<domain> is named by the recipient domain's DNS; a policy host on an internal address
// is never contacted (the default resolver runs with allowPrivate=false).
func TestPolicyFetchRefusesInternalAddresses(t *testing.T) {
	t.Parallel()
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	t.Cleanup(srv.Close)
	_, err := fetchPolicy(context.Background(), policyClient(false), srv.URL+policyPath)
	if !errors.Is(err, security.ErrPrivateAddr) || hit {
		t.Fatalf("err %v, server hit %v; want refused before connecting", err, hit)
	}
}

// RFC 8461 3.3: "HTTP 3xx redirects MUST NOT be followed".
func TestPolicyFetchDoesNotFollowRedirects(t *testing.T) {
	t.Parallel()
	followed := false
	mux := http.NewServeMux()
	mux.HandleFunc(policyPath, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	mux.HandleFunc("/elsewhere", func(w http.ResponseWriter, _ *http.Request) {
		followed = true
		_, _ = w.Write([]byte("version: STSv1\nmode: enforce\nmx: mx.example.org\nmax_age: 86400\n"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	_, err := fetchPolicy(context.Background(), policyClient(true), srv.URL+policyPath)
	if err == nil || !strings.Contains(err.Error(), "status 302") || followed {
		t.Fatalf("err %v, followed %v; want the 302 rejected", err, followed)
	}
}

// RFC 8461 3.2 SHOULD: only a text/plain body is a policy; 3.3: a body over the size limit is a failed
// fetch, never a truncated policy.
func TestPolicyFetchContentTypeAndSize(t *testing.T) {
	t.Parallel()
	for name, h := range map[string]http.HandlerFunc{
		"html": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("version: STSv1\nmode: enforce\nmx: mx.example.org\nmax_age: 86400\n"))
		},
		"too big": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte("version: STSv1\nmode: enforce\nmx: mx.example.org\nmax_age: 86400\n" + strings.Repeat("x: y\n", defaultMaxBody/4)))
		},
	} {
		srv := httptest.NewServer(h)
		_, err := fetchPolicy(context.Background(), policyClient(true), srv.URL+policyPath)
		srv.Close()
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=us-ascii")
		_, _ = w.Write([]byte("version: STSv1\n"))
	}))
	defer srv.Close()
	if _, err := fetchPolicy(context.Background(), policyClient(true), srv.URL+policyPath); err != nil {
		t.Fatal(err)
	}
}

// Each fetch closes its connection: kept alive, it stayed open for as long as the policy host liked,
// one per recipient domain, and recipient domains are chosen by whoever asks for a DSN. A response
// header far larger than any real one is refused (it was accepted up to 10 MB).
func TestPolicyFetchClosesConnectionAndBoundsHeader(t *testing.T) {
	t.Parallel()
	closed := make(chan struct{}, 3)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/big" {
			w.Header().Set("X-Big", strings.Repeat("h", 1<<20))
		}
		w.Header().Set("Content-Type", "text/plain")
		if r.URL.Path == "/type" {
			w.Header().Set("Content-Type", strings.Repeat("\xff", 12000))
		}
		_, _ = w.Write([]byte("version: STSv1\n"))
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed {
			closed <- struct{}{}
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	client := policyClient(true)
	if _, err := fetchPolicy(context.Background(), client, srv.URL+policyPath); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("connection still open after the fetch")
	}
	if _, err := fetchPolicy(context.Background(), client, srv.URL+"/big"); err == nil {
		t.Fatal("1 MiB response header accepted")
	}
	// The refused content type is quoted in the error, which a failed refresh logs.
	if _, err := fetchPolicy(context.Background(), client, srv.URL+"/type"); err == nil || len(err.Error()) > 1000 {
		t.Fatalf("content type error: %.200v", err)
	}
}

// The mx names of a policy are bounded together, when parsed and when loaded from the cache file.
func TestPolicyMXBytesBounded(t *testing.T) {
	t.Parallel()
	body := func(n int) string {
		return "version: STSv1\nmode: enforce\nmax_age: 86400\n" + strings.Repeat("mx: "+strings.Repeat("a", 60)+".example.org\n", n)
	}
	if _, err := parsePolicy("example.org", body(100), "1"); err != nil {
		t.Fatalf("100 ordinary names: %v", err)
	}
	huge := strings.Repeat("a", maxMXBytes+1)
	if _, err := parsePolicy("example.org", "version: STSv1\nmode: enforce\nmax_age: 86400\nmx: "+huge+"\n", "1"); err == nil {
		t.Fatal("oversized mx accepted")
	}
	// Names no MX can have are dropped, the others stay in force.
	p, err := parsePolicy("example.org", "version: STSv1\nmode: enforce\nmax_age: 86400\nmx: "+strings.Repeat("<", 8000)+
		"\nmx: *.bücher.example\nmx: mx_1.example.org.\n", "1")
	if err != nil || !slices.Equal(p.MX, []string{"*.xn--bcher-kva.example", "mx_1.example.org"}) {
		t.Fatalf("policy %.200v, %v", p, err)
	}
	if _, err := parsePolicy("example.org", huge, "1"); err == nil || len(err.Error()) > 200 {
		t.Fatalf("error of %d bytes goes to the log", len(err.Error()))
	}
	path := filepath.Join(t.TempDir(), "cache.json")
	entries := map[string]diskEntry{"example.org": {Fetched: time.Now().Add(-time.Minute),
		Policy: &Policy{Domain: "example.org", Mode: ModeEnforce, MX: []string{huge}, MaxAge: time.Hour, PolicyID: "1"}}}
	data, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	r := NewResolver()
	if err := r.LoadCache(path); err != nil {
		t.Fatal(err)
	}
	if r.cached("example.org") != nil {
		t.Fatal("oversized policy loaded from the cache file")
	}
}
