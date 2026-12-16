package directory

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/BeaverMail/beavermaild/internal/storage"
)

// canonMarker records that every stored account and alias name is in CanonicalLocalPart form.
const canonMarker = "canonlp1"

// EnsureCanonicalNames moves accounts and aliases stored before CanonicalLocalPart (plain lower
// case) to their canonical name, once per store, and returns one line per record it had to give
// another name. A record whose canonical name is already taken (ſue next to sue) cannot keep its
// name: lookups canonicalize their input, so it would be unreachable, and deleting "ſue" by name
// would delete sue. It gets "<canonical>.legacy-<n>" instead, reachable like any other name.
// Each move is one compare-and-swap commit (old key unchanged, new key free), so a server and a
// CLI migrating the same store at once cannot both move a record. Runs on the first account or
// alias lookup of each process; app start calls it to log the renames.
func (d *Local) EnsureCanonicalNames(ctx context.Context) ([]string, error) {
	if d.canonDone.Load() {
		return nil, nil
	}
	d.canonMu.Lock()
	defer d.canonMu.Unlock()
	if d.canonDone.Load() {
		return nil, nil
	}
	if _, err := d.store.Get(ctx, counterKey(canonMarker)); err == nil {
		d.canonDone.Store(true)
		return nil, nil
	} else if !errors.Is(err, storage.ErrNotFound) {
		return nil, err
	}
	var renamed []string

	// Only unguarded helpers here: lookupAccountID and getAlias would re-enter this function.
	accounts, err := d.scanAccounts(ctx, func(acc storage.Account) bool { return CanonicalLocalPart(acc.LocalPart) != acc.LocalPart })
	if err != nil {
		return nil, err
	}
	for _, acc := range accounts {
		dom, err := d.getDomain(ctx, acc.DomainID)
		if err != nil {
			return nil, err
		}
		oldSuffix := []byte("acc/" + acc.LocalPart + "@" + dom.Name)
		oldWire, err := storage.MarshalPersist(nil, 1, acc.ID)
		if err != nil {
			return nil, err
		}
		name, err := d.moveName(ctx, dom, acc.LocalPart, strconv.FormatUint(uint64(acc.ID), 10), oldSuffix, oldWire, func(batch *storage.Batch, name string) error {
			if err := d.putLookup(batch, "acc", name+"@"+dom.Name, acc.ID); err != nil {
				return err
			}
			moved := acc
			moved.LocalPart = name
			return d.putAccount(batch, moved)
		})
		if err != nil {
			return nil, err
		}
		if name != "" && name != CanonicalLocalPart(acc.LocalPart) {
			renamed = append(renamed, fmt.Sprintf("account %d %s@%s renamed %s@%s", acc.ID, acc.LocalPart, dom.Name, name, dom.Name))
		}
	}

	domains, err := d.ListDomains(ctx)
	if err != nil {
		return nil, err
	}
	for _, dom := range domains {
		aliases, err := d.domainAliases(ctx, dom.ID)
		if err != nil {
			return nil, err
		}
		for i, a := range aliases {
			if CanonicalLocalPart(a.LocalPart) == a.LocalPart {
				continue
			}
			oldWire, err := storage.MarshalPersist(nil, 1, a)
			if err != nil {
				return nil, err
			}
			name, err := d.moveName(ctx, dom, a.LocalPart, "alias-"+strconv.Itoa(i+1), aliasSuffix(dom.ID, a.LocalPart), oldWire, func(batch *storage.Batch, name string) error {
				moved := a
				moved.LocalPart = name
				wire, err := storage.MarshalPersist(nil, 1, moved)
				if err != nil {
					return err
				}
				return batch.Set(storage.SubspaceLookup, storage.BatchSuffix(0, 0, aliasSuffix(dom.ID, name)), wire)
			})
			if err != nil {
				return nil, err
			}
			if name != "" && name != CanonicalLocalPart(a.LocalPart) {
				renamed = append(renamed, fmt.Sprintf("alias %s@%s renamed %s@%s", a.LocalPart, dom.Name, name, dom.Name))
			}
		}
	}

	marker, err := storage.MarshalPersist(nil, 1, uint32(1))
	if err != nil {
		return nil, err
	}
	batch := storage.NewBatch().WithAccount(systemAccountID)
	if err := batch.Set(storage.SubspaceLookup, storage.BatchSuffix(0, 0, []byte("meta/"+canonMarker)), marker); err != nil {
		return nil, err
	}
	if err := d.store.Commit(ctx, batch); err != nil {
		return nil, err
	}
	d.canonDone.Store(true)
	return renamed, nil
}

// moveName moves the record at oldSuffix (whose stored value is oldWire) to the canonical form of
// local, or to "<canonical>.legacy-<tag>[-n]" when that name is taken, and returns the name used;
// "" when another process already moved it. put writes the record under the new name.
func (d *Local) moveName(ctx context.Context, dom storage.Domain, local, tag string, oldSuffix, oldWire []byte, put func(*storage.Batch, string) error) (string, error) {
	canon := CanonicalLocalPart(local)
	for attempt := 0; attempt < 100; attempt++ {
		cur, err := d.store.Get(ctx, storage.AppendKey(nil, storage.SubspaceLookup, systemAccountID, 0, 0, oldSuffix))
		if errors.Is(err, storage.ErrNotFound) {
			return "", nil
		} else if err != nil {
			return "", err
		}
		if !bytes.Equal(cur, oldWire) {
			return "", nil // rewritten meanwhile: no longer the legacy record read above
		}
		name := canon
		if attempt > 0 {
			name = canon + ".legacy-" + tag
			if attempt > 1 {
				name += "-" + strconv.Itoa(attempt)
			}
		}
		batch := storage.NewBatch().WithAccount(systemAccountID)
		for _, op := range []error{
			batch.Assert(storage.SubspaceLookup, storage.BatchSuffix(0, 0, oldSuffix), oldWire),
			batch.Assert(storage.SubspaceLookup, storage.BatchSuffix(0, 0, []byte("acc/"+name+"@"+dom.Name)), nil),
			batch.Assert(storage.SubspaceLookup, storage.BatchSuffix(0, 0, aliasSuffix(dom.ID, name)), nil),
			batch.Delete(storage.SubspaceLookup, storage.BatchSuffix(0, 0, oldSuffix)),
			put(batch, name),
		} {
			if op != nil {
				return "", op
			}
		}
		err = d.store.Commit(ctx, batch)
		if errors.Is(err, storage.ErrCASConflict) {
			continue // name taken (or record moved): the next round reads again
		}
		if err != nil {
			return "", err
		}
		return name, nil
	}
	return "", fmt.Errorf("directory: no free name for %q in %s", local, dom.Name)
}
