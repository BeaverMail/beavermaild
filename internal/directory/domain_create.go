package directory

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/BeaverMail/beavermaild/internal/dkimout"
	"github.com/BeaverMail/beavermaild/internal/security"
	"github.com/BeaverMail/beavermaild/internal/storage"
	"github.com/BeaverMail/beavermaild/internal/tlsload"
)

// DomainCreateOpts holds optional hosting settings when registering a domain.
type DomainCreateOpts struct {
	CatchAllLocal   string
	MailHostname    string
	SSLMode         string // none|custom|acme
	CertPEM         string // custom SSL
	KeyPEM          string
	DKIMEnabled     bool
	AntiSpam        bool
	SendMaxMessages int
	SendWindow      string
	StorageBytes    uint64
	Messages        uint32
	RelayHost       string
	RelayUser       string
	RelayPassword   string
	RelayStartTLS   bool
}

// ErrMailHostTaken refuses a domain certificate for a mail hostname of the server or another tenant.
var ErrMailHostTaken = errors.New("directory: mail_hostname belongs to the server or to another customer: use ssl_mode none, or another hostname")

// DomainStats is list-view aggregates for one domain.
type DomainStats struct {
	AccountCount int
	StorageUsed  uint64
	SSLActive    bool
	DKIMActive   bool
	AntiSpam     bool
}

// CreateDomainWithOpts registers a domain and applies hosting settings/assets.
func (d *Local) CreateDomainWithOpts(ctx context.Context, tenantID uint32, name string, opts DomainCreateOpts) (storage.Domain, error) {
	dom, err := d.CreateDomain(ctx, tenantID, name)
	if err != nil {
		return storage.Domain{}, err
	}
	if err := d.applyDomainOpts(ctx, &dom, opts, false); err != nil {
		_, _ = d.DeleteDomain(ctx, dom.Name, nil)
		if d.dataDir != "" {
			_ = os.RemoveAll(DomainDir(d.dataDir, dom.ID))
		}
		return storage.Domain{}, err
	}
	return dom, nil
}

// UpdateDomainWithOpts updates hosting settings for an existing domain (name/tenant unchanged).
func (d *Local) UpdateDomainWithOpts(ctx context.Context, name string, opts DomainCreateOpts) (storage.Domain, error) {
	dom, err := d.LookupDomain(ctx, name)
	if err != nil {
		return storage.Domain{}, err
	}
	if err := d.applyDomainOpts(ctx, &dom, opts, true); err != nil {
		return storage.Domain{}, err
	}
	return dom, nil
}

// applyRelay sets the relay of a domain. The stored password, which nobody can read back, stays with the host
// it was given for: sent to another one, it would be disclosed to whoever chose that host.
func applyRelay(dom *storage.Domain, opts DomainCreateOpts, update bool) error {
	prev := *dom
	dom.RelayHost, dom.RelayUser = strings.TrimSpace(opts.RelayHost), strings.TrimSpace(opts.RelayUser)
	dom.RelayStartTLS = opts.RelayStartTLS
	moved := !strings.EqualFold(relayName(prev.RelayHost), relayName(dom.RelayHost))
	if !update || opts.RelayPassword != "" || moved {
		dom.RelayPassword = opts.RelayPassword
	}
	if dom.RelayHost == "" {
		dom.RelayUser, dom.RelayPassword = "", "" // they go with the relay
		return nil
	}
	if update && moved && prev.RelayPassword != "" && opts.RelayPassword == "" && dom.RelayUser != "" {
		return errors.New("directory: a new relay_host needs relay_password again: the stored one is for the previous host")
	}
	// Only a change is checked: an old value must not block the other settings.
	if update && dom.RelayHost == prev.RelayHost && dom.RelayUser == prev.RelayUser && dom.RelayPassword == prev.RelayPassword &&
		dom.RelayStartTLS == prev.RelayStartTLS {
		return nil
	}
	if dom.RelayUser != "" && dom.RelayPassword == "" {
		return errors.New("directory: relay_user needs relay_password: without it no login is tried, and the relay may return the mail")
	}
	if err := security.CheckRelay(dom.RelayHost, dom.RelayStartTLS, dom.RelayUser != "" && dom.RelayPassword != ""); err != nil {
		return fmt.Errorf("directory: %w", err)
	}
	return nil
}

// relayName is the host of a relay, or the whole value when it is not host:port.
func relayName(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

func (d *Local) applyDomainOpts(ctx context.Context, dom *storage.Domain, opts DomainCreateOpts, update bool) error {
	mode := strings.ToLower(strings.TrimSpace(opts.SSLMode))
	if mode == "" {
		mode = storage.DomainSSLNone
	}
	switch mode {
	case storage.DomainSSLNone, storage.DomainSSLCustom, storage.DomainSSLACME:
	default:
		return fmt.Errorf("directory: invalid ssl_mode %q", opts.SSLMode)
	}

	prevHost := dom.MailHostname
	mailHost := normalizeDomain(opts.MailHostname)
	if mode != storage.DomainSSLNone && mailHost == "" {
		return fmt.Errorf("directory: mail_hostname required when ssl_mode is %s", mode)
	}
	// Only a new claim is checked: a domain that already has the name must be able to renew.
	if mode != storage.DomainSSLNone && (mailHost != prevHost || !ownCert(*dom)) {
		if err := d.checkCertHost(ctx, *dom, mailHost); err != nil {
			return err
		}
	}
	// Before anything is written: a pair that does not parse, or a key or signature RFC 9325 4.5
	// forbids, used to be stored and then skipped in silence at load.
	if mode == storage.DomainSSLCustom {
		certPEM, keyPEM := []byte(opts.CertPEM), []byte(opts.KeyPEM)
		check := strings.TrimSpace(opts.CertPEM) != "" && strings.TrimSpace(opts.KeyPEM) != ""
		if !check && update && (mailHost != prevHost || dom.SSLMode != mode) && DomainTLSFilesPresent(d.dataDir, dom.ID) {
			// The stored pair is put to a new use: it must fit the new name too.
			var err error
			if certPEM, err = os.ReadFile(DomainTLSCertPath(d.dataDir, dom.ID)); err != nil {
				return fmt.Errorf("directory: stored certificate: %w", err)
			}
			if keyPEM, err = os.ReadFile(DomainTLSKeyPath(d.dataDir, dom.ID)); err != nil {
				return fmt.Errorf("directory: stored certificate: %w", err)
			}
			check = true
		}
		if check {
			if err := tlsload.CheckKeyPair(certPEM, keyPEM, mailHost); err != nil {
				return fmt.Errorf("directory: custom certificate: %w", err)
			}
		}
	}
	if update {
		dom.CatchAllLocal = normalizeLocalPart(opts.CatchAllLocal)
	} else if catch := normalizeLocalPart(opts.CatchAllLocal); catch != "" {
		dom.CatchAllLocal = catch
	}
	dom.MailHostname = mailHost
	dom.SSLMode = mode
	dom.AntiSpam = opts.AntiSpam
	dom.SendMaxMessages = opts.SendMaxMessages
	dom.SendWindow = strings.TrimSpace(opts.SendWindow)
	dom.StorageBytes = opts.StorageBytes
	dom.Messages = opts.Messages
	if err := applyRelay(dom, opts, update); err != nil {
		return err
	}
	dom.DKIMEnabled = opts.DKIMEnabled

	if d.dataDir == "" && (mode == storage.DomainSSLCustom || opts.DKIMEnabled) {
		return fmt.Errorf("directory: data_dir required for TLS/DKIM assets")
	}
	if mode == storage.DomainSSLCustom {
		hasPEM := strings.TrimSpace(opts.CertPEM) != "" && strings.TrimSpace(opts.KeyPEM) != ""
		if hasPEM {
			if err := EnsureDomainDir(d.dataDir, dom.ID); err != nil {
				return err
			}
			if err := WriteDomainFile(DomainTLSCertPath(d.dataDir, dom.ID), []byte(opts.CertPEM)); err != nil {
				return fmt.Errorf("directory: write tls cert: %w", err)
			}
			if err := WriteDomainFile(DomainTLSKeyPath(d.dataDir, dom.ID), []byte(opts.KeyPEM)); err != nil {
				return fmt.Errorf("directory: write tls key: %w", err)
			}
		} else if !update || !DomainTLSFilesPresent(d.dataDir, dom.ID) {
			return fmt.Errorf("directory: cert_pem and key_pem required for custom SSL")
		}
	}
	if opts.DKIMEnabled {
		if dom.DKIMSelector == "" {
			dom.DKIMSelector = "beaver"
		}
		path := DomainDKIMKeyPath(d.dataDir, dom.ID)
		if !DomainDKIMKeyPresent(d.dataDir, dom.ID) {
			if err := EnsureDomainDir(d.dataDir, dom.ID); err != nil {
				return err
			}
			if err := dkimout.GenerateKey(path); err != nil {
				return fmt.Errorf("directory: dkim key: %w", err)
			}
		}
	} else if !update {
		dom.DKIMSelector = ""
	}

	batch := storage.NewBatch().WithAccount(systemAccountID)
	if err := d.putDomain(batch, *dom); err != nil {
		return err
	}
	if prevHost != "" && prevHost != mailHost {
		if err := d.releaseMailHost(ctx, batch, prevHost, dom.ID); err != nil {
			return err
		}
	}
	if mailHost != "" {
		if err := d.putLookup(batch, "mhost", mailHost, dom.ID); err != nil {
			return err
		}
	}
	return d.store.Commit(ctx, batch)
}

// ownCert reports whether dom brings its own certificate for its mail hostname.
func ownCert(dom storage.Domain) bool {
	return dom.SSLMode == storage.DomainSSLCustom || dom.SSLMode == storage.DomainSSLACME
}

// checkCertHost refuses a certificate of dom for a mail hostname of the server or of another tenant:
// it would be served to their clients too. A name under a hosted domain belongs to that domain's
// tenant, whoever else shares it; any other name to the tenant using it. The default tenant (the
// operator's) is stopped only by a certificate already there.
func (d *Local) checkCertHost(ctx context.Context, dom storage.Domain, host string) error {
	operator := dom.TenantID == DefaultTenantID
	if !operator && d.serverHost != nil && d.serverHost(host) {
		return ErrMailHostTaken
	}
	if len(host) > 253 {
		return fmt.Errorf("directory: mail_hostname too long") // before a lookup per label
	}
	own, foreign := operator, false
	for name := host; name != "" && !own; _, name, _ = strings.Cut(name, ".") {
		parent, err := d.LookupDomain(ctx, name)
		if errors.Is(err, ErrNotFound) {
			continue
		} else if err != nil {
			return err
		}
		own = parent.TenantID == dom.TenantID
		foreign = true
	}
	if foreign && !own {
		return ErrMailHostTaken
	}
	domains, err := d.ListDomains(ctx)
	if err != nil {
		return err
	}
	for _, other := range domains {
		if other.TenantID != dom.TenantID && other.MailHostname == host && (!own || ownCert(other)) {
			return ErrMailHostTaken
		}
	}
	return nil
}

// releaseMailHost drops domain id from the index of mail hostname host, handing the entry to another
// domain that has the same hostname, if any.
func (d *Local) releaseMailHost(ctx context.Context, batch *storage.Batch, host string, id uint32) error {
	domains, err := d.ListDomains(ctx)
	if err != nil {
		return err
	}
	for _, other := range domains {
		if other.ID != id && other.MailHostname == host {
			return d.putLookup(batch, "mhost", host, other.ID)
		}
	}
	return batch.Delete(storage.SubspaceLookup, storage.BatchSuffix(0, 0, []byte("mhost/"+host)))
}

// LookupDomainByMailHost finds a domain by TLS/mail hostname; with several, any one of them.
func (d *Local) LookupDomainByMailHost(ctx context.Context, host string) (storage.Domain, error) {
	host = normalizeDomain(host)
	if host == "" {
		return storage.Domain{}, fmt.Errorf("directory: empty mail hostname")
	}
	id, err := d.lookupID(ctx, "mhost", host)
	if err != nil {
		return storage.Domain{}, err
	}
	return d.getDomain(ctx, id)
}

// BuildDomainStats returns list aggregates for one domain.
func (d *Local) BuildDomainStats(dom storage.Domain, accountCount int, storageUsed uint64) DomainStats {
	st := DomainStats{
		AccountCount: accountCount,
		StorageUsed:  storageUsed,
		AntiSpam:     dom.AntiSpam,
	}
	switch dom.SSLMode {
	case storage.DomainSSLCustom:
		st.SSLActive = d.dataDir != "" && DomainTLSFilesPresent(d.dataDir, dom.ID)
	case storage.DomainSSLACME:
		st.SSLActive = strings.TrimSpace(dom.MailHostname) != ""
	}
	st.DKIMActive = dom.DKIMEnabled && dom.DKIMSelector != "" && d.dataDir != "" && DomainDKIMKeyPresent(d.dataDir, dom.ID)
	return st
}

// DKIMDNSRecord returns the TXT name/value for publishing when DKIM is enabled.
func (d *Local) DKIMDNSRecord(dom storage.Domain) (name, value string, err error) {
	if !dom.DKIMEnabled || dom.DKIMSelector == "" || d.dataDir == "" {
		return "", "", nil
	}
	pub, err := dkimout.PublicKeyDNS(DomainDKIMKeyPath(d.dataDir, dom.ID))
	if err != nil {
		return "", "", err
	}
	return dom.DKIMSelector + "._domainkey." + dom.Name, pub, nil
}

// ResolveCatchAll maps unknown RCPT on a known domain to the catch-all mailbox.
func (d *Local) ResolveCatchAll(ctx context.Context, domainName string) (storage.Account, storage.Domain, error) {
	dom, err := d.LookupDomain(ctx, domainName)
	if err != nil {
		return storage.Account{}, storage.Domain{}, err
	}
	if dom.CatchAllLocal == "" {
		return storage.Account{}, storage.Domain{}, ErrNotFound
	}
	return d.lookupAccount(ctx, dom.CatchAllLocal+"@"+dom.Name)
}

// DomainQuotaForAccount returns hosting quota overrides for the account's domain.
// ok is false when the domain uses process-wide defaults (both fields zero).
func (d *Local) DomainQuotaForAccount(ctx context.Context, accountID uint32) (storageBytes uint64, messages uint32, ok bool) {
	acc, err := d.getAccount(ctx, accountID)
	if err != nil {
		return 0, 0, false
	}
	dom, err := d.getDomain(ctx, acc.DomainID)
	if err != nil {
		return 0, 0, false
	}
	if dom.StorageBytes == 0 && dom.Messages == 0 {
		return 0, 0, false
	}
	return dom.StorageBytes, dom.Messages, true
}
