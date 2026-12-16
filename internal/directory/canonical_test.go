package directory

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode"

	"github.com/BeaverMail/beavermaild/internal/storage"
	"github.com/BeaverMail/beavermaild/internal/storage/sqlite"
)

// RFC 6532 3.1 (NFC) and one case folding for every identity: before, the directory used
// strings.ToLower and the sender checks strings.EqualFold, which disagree on ſ/s and µ/μ, so the
// account ſam could send as the account sam.
func TestCanonicalLocalPart(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		" Alice ":      "alice",
		"ſam":          "sam",
		"\u212aate":    "kate", // Kelvin sign
		"µ":            "μ",
		"ΟΔΥΣΣΕΑΣ":     "οδυσσεασ",
		"οδυσσεας":     "οδυσσεασ", // final sigma
		"ǅ":            "ǆ",
		"cafe\u0301":   "café", // NFD to NFC
		"CAFÉ":         "café",
		"straße":       "straße", // no NFKC or full folding (RFC 6532 3.1: NFKC SHOULD NOT)
		"user+tag.x_y": "user+tag.x_y",
	} {
		if got := CanonicalLocalPart(in); got != want {
			t.Errorf("CanonicalLocalPart(%q) = %q, want %q", in, got, want)
		}
	}
	// Idempotent on every letter: a stored name looks itself up.
	for r := rune(0); r <= 0x2ffff; r++ {
		if !unicode.IsLetter(r) && !unicode.IsMark(r) {
			continue
		}
		once := CanonicalLocalPart(string(r))
		if twice := CanonicalLocalPart(once); twice != once {
			t.Fatalf("U+%04X: %q then %q", r, once, twice)
		}
	}
}

func TestSameAddress(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"bob@bücher.example", "bob@xn--bcher-kva.example", true},
		{"Bob@BÜCHER.example", "bob@xn--bcher-kva.example", true},
		{"ſam@example.org", "sam@example.org", true},
		{"sam@example.org", "sbm@example.org", false},
		{"sam@example.org", "sam@example.net", false},
		{"sam", "sam@example.org", false},
	} {
		if got := SameAddress(c.a, c.b); got != c.want {
			t.Errorf("SameAddress(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

// Two spellings of one canonical name cannot be two accounts, and either finds the account.
func TestCanonicalAccountsCollide(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	d := openCanonDir(t)
	dom := canonDomain(t, d)
	if _, err := d.CreateAccount(ctx, dom.ID, "sam", "secret-sam"); err != nil {
		t.Fatal(err)
	}
	for _, lp := range []string{"ſam", "SAM"} {
		if _, err := d.CreateAccount(ctx, dom.ID, lp, "x"); !errors.Is(err, ErrExists) {
			t.Errorf("CreateAccount(%q): %v, want ErrExists", lp, err)
		}
		if _, err := d.CreateAlias(ctx, dom.Name, lp, []string{"sam@" + dom.Name}); !errors.Is(err, ErrExists) {
			t.Errorf("CreateAlias(%q): %v, want ErrExists", lp, err)
		}
	}
	p, err := d.Authenticate(ctx, "ſam@bücher.example", "secret-sam")
	if err != nil || p.Email() != "sam@xn--bcher-kva.example" {
		t.Fatalf("Authenticate: %+v %v", p, err)
	}
}

// Names stored before the canonical form move to it once. One whose canonical form is taken gets a
// reachable legacy name: kept unreachable, deleting it by name would have deleted the other account.
func TestEnsureCanonicalNames(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, err := sqlite.Open(ctx, "file:"+t.TempDir()+"/store.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	d := NewLocal(store)
	dom := canonDomain(t, d)
	sue, err := d.CreateAccount(ctx, dom.ID, "sue", "pw")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateAlias(ctx, dom.Name, "μail", []string{"sue@" + dom.Name}); err != nil {
		t.Fatal(err)
	}
	// Legacy rows, as the old ToLower kept them; then forget the migration.
	legacyAccount(t, d, dom, 900, "ſam")
	legacyAccount(t, d, dom, 901, "ſue") // canonical "sue" is taken
	batch := storage.NewBatch().WithAccount(systemAccountID)
	for _, local := range []string{"µail", "ˢmail"} { // µail: canonical μail is taken; ˢmail stays (modifier letter)
		wire, err := storage.MarshalPersist(nil, 1, storage.Alias{LocalPart: local, Targets: []uint32{sue.ID}})
		if err != nil {
			t.Fatal(err)
		}
		_ = batch.Set(storage.SubspaceLookup, storage.BatchSuffix(0, 0, aliasSuffix(dom.ID, local)), wire)
	}
	_ = batch.Delete(storage.SubspaceLookup, storage.BatchSuffix(0, 0, []byte("meta/"+canonMarker)))
	if err := store.Commit(ctx, batch); err != nil {
		t.Fatal(err)
	}

	// Two processes on one store (server and CLI): each record moves once.
	results := make(chan []string, 2)
	for range 2 {
		go func() {
			r, err := NewLocal(store).EnsureCanonicalNames(ctx)
			if err != nil {
				t.Error(err)
			}
			results <- r
		}()
	}
	renamed := append(<-results, <-results...)
	if len(renamed) != 2 || !strings.Contains(strings.Join(renamed, "\n"), "sue.legacy-901@") ||
		!strings.Contains(strings.Join(renamed, "\n"), "μail.legacy-alias-") {
		t.Fatalf("renamed %q, want account 901 and alias µail once each", renamed)
	}
	d = NewLocal(store)
	if acc, _, err := d.ResolveEmail(ctx, "sam@"+dom.Name); err != nil || acc.ID != 900 || acc.LocalPart != "sam" {
		t.Fatalf("sam after migration: %+v %v", acc, err)
	}
	if _, err := d.lookupID(ctx, "acc", "ſam@"+dom.Name); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old key kept: %v", err)
	}
	if acc, _, err := d.ResolveEmail(ctx, "ſue@"+dom.Name); err != nil || acc.ID != sue.ID {
		t.Fatalf("ſue resolves to %+v %v, want the existing sue", acc, err)
	}
	if acc, _, err := d.ResolveEmail(ctx, "sue.legacy-901@"+dom.Name); err != nil || acc.ID != 901 {
		t.Fatalf("legacy name: %+v %v", acc, err)
	}
	aliases, _, err := d.ListAliases(ctx, dom.Name)
	if err != nil || len(aliases) != 3 {
		t.Fatalf("aliases %+v %v, want μail, its legacy copy and ˢmail", aliases, err)
	}
	if again, _ := NewLocal(store).EnsureCanonicalNames(ctx); again != nil {
		t.Fatalf("next start: %q, want nothing left", again)
	}
}

func openCanonDir(t *testing.T) *Local {
	t.Helper()
	store, err := sqlite.Open(context.Background(), "file:"+t.TempDir()+"/store.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return NewLocal(store)
}

func canonDomain(t *testing.T, d *Local) storage.Domain {
	t.Helper()
	ctx := context.Background()
	tenant, err := d.CreateTenant(ctx, "t", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	dom, err := d.CreateDomain(ctx, tenant.ID, "bücher.example")
	if err != nil {
		t.Fatal(err)
	}
	return dom
}

func legacyAccount(t *testing.T, d *Local, dom storage.Domain, id uint32, local string) {
	t.Helper()
	batch := storage.NewBatch().WithAccount(systemAccountID)
	acc := storage.Account{ID: id, DomainID: dom.ID, TenantID: dom.TenantID, LocalPart: local, Role: RoleUser, Active: true}
	if err := d.putAccount(batch, acc); err != nil {
		t.Fatal(err)
	}
	if err := d.putLookup(batch, "acc", local+"@"+dom.Name, id); err != nil {
		t.Fatal(err)
	}
	if err := d.store.Commit(context.Background(), batch); err != nil {
		t.Fatal(err)
	}
}
