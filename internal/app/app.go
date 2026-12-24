// Package app wires config, storage, and process lifecycle for beaver serve.
package app

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/BeaverMail/beavermaild/internal/config"
	"github.com/BeaverMail/beavermaild/internal/directory"
	"github.com/BeaverMail/beavermaild/internal/dkimout"
	"github.com/BeaverMail/beavermaild/internal/domaintls"
	"github.com/BeaverMail/beavermaild/internal/httpapi"
	"github.com/BeaverMail/beavermaild/internal/imap"
	beaverlog "github.com/BeaverMail/beavermaild/internal/log"
	"github.com/BeaverMail/beavermaild/internal/mail"
	"github.com/BeaverMail/beavermaild/internal/mailauth"
	"github.com/BeaverMail/beavermaild/internal/pluginhost"
	"github.com/BeaverMail/beavermaild/internal/pluginhost/daemon"
	"github.com/BeaverMail/beavermaild/internal/security"
	"github.com/BeaverMail/beavermaild/internal/servicestatus"
	"github.com/BeaverMail/beavermaild/internal/smtp"
	"github.com/BeaverMail/beavermaild/internal/storage"
	"github.com/BeaverMail/beavermaild/internal/storage/blob"
	"github.com/BeaverMail/beavermaild/internal/storage/openstore"
	"github.com/BeaverMail/beavermaild/internal/tlsload"
	"github.com/BeaverMail/beavermaild/internal/webui"
)

// App holds runtime resources opened by beaver serve.
type App struct {
	log       *slog.Logger
	cfg       *config.Config
	store     storage.Store
	blobs     *blob.FS
	dir       *directory.Local
	inbox     *mail.Inbox
	queue     *mail.Queue
	smtp      *smtp.Server
	imap      *imap.Server
	http      *httpapi.Server
	daemon    *daemon.Manager
	status    *servicestatus.Registry
	logFile   *beaverlog.RotatingFile
	dkim      *dkimout.Registry
	domainTLS *domaintls.Manager
	remote    smtp.RemoteConfig // outbound delivery; owns the MTA-STS policy cache
}

// Open connects storage using cfg and returns an App.
func Open(ctx context.Context, log *slog.Logger, cfg *config.Config) (*App, error) {
	// Installs made before owner-only permissions get fixed on the next start.
	if changed, err := cfg.SecureDataDir(); err != nil {
		log.Warn("data dir permissions", "err", err)
	} else if len(changed) > 0 {
		log.Warn("removed group/other access", "paths", changed)
	}
	if cfg.ConfigFileShared() {
		log.Warn("config file is readable by other users (it holds secrets): chmod 600", "path", cfg.ConfigPath())
	}
	store, err := openstore.OpenConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	blobs := blob.NewFS(cfg.BlobDir())
	dir := directory.NewLocal(store)
	dir.SetDataDir(cfg.DataDir)
	renamed, err := dir.EnsureCanonicalNames(ctx)
	if err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("directory: canonical names: %w", err)
	}
	for _, r := range renamed {
		log.Warn("directory: name renamed, its canonical form (RFC 6532 3.1) belongs to another account or alias", "rename", r)
	}
	inbox := mail.NewInbox(store, blobs)
	inbox.SetQuotaDefaults(mail.QuotaDefaults{
		StorageBytes: cfg.Quota.DefaultStorageBytes,
		Messages:     cfg.Quota.DefaultMessages,
	})
	inbox.SetAccountQuotaDefaultsFunc(dir.DomainQuotaForAccount)
	inbox.SetTenantStorageCapFunc(dir.TenantStorageCap)
	queue := mail.NewQueue(store, blobs)

	certFile, keyFile, _ := cfg.TLSPair()
	domainTLS, err := domaintls.New(dir, cfg.DataDir, domaintls.Options{
		CertFile:     certFile,
		KeyFile:      keyFile,
		ACMEHosts:    cfg.ACMEHosts(),
		ACMECacheDir: cfg.ACMECacheDir(),
		MinVersion:   cfg.TLS.MinVersion,
		Log:          log,
	})
	if err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("tls: %w", err)
	}
	smtpHost := cfg.SMTPHostname()
	dir.SetServerHostFunc(func(host string) bool { return host == smtpHost || domainTLS.ServerHost(host) })
	if !cfg.TLSRequired() {
		log.Warn("tls.required is false: IMAP accepts LOGIN and AUTHENTICATE in clear (RFC 8314 4: deprecate cleartext access)")
	}
	if _, rt, err := cfg.IMAPListenerLimits(); err == nil && rt > 0 && rt < 30*time.Minute {
		log.Warn("imap.read_timeout is under 30 minutes: idle IMAP clients are logged out sooner than RFC 3501 5.4 allows", "read_timeout", rt)
	}
	if cfg.SMTPRelay() != "" && cfg.SMTPRelayUser() != "" && cfg.SMTPRelayPassword() == "" {
		log.Warn("smtp.relay_user is set without smtp.relay_password: the server does not log in to the relay, which may return the mail")
	}
	if domainTLS.OnlySelfSigned() {
		log.Warn("tls: only the self-signed certificate is available; mail clients (IMAP, submission) will reject it. Set tls.cert_file, tls.acme_hosts or a domain certificate (RFC 8314 4.4)")
	}
	certs := domainTLS.AsCerts()
	tlsOpts := tlsOptions(cfg, certs)
	authGate := cfg.NewAuthGate()
	sendGate := security.WrapDomainSendGate(cfg.NewSendGate(), func(principal string) (int, time.Duration, bool) {
		at := strings.LastIndex(principal, "@")
		if at < 0 {
			return 0, 0, false
		}
		dom, err := dir.LookupDomain(context.Background(), principal[at+1:])
		if err != nil || dom.SendMaxMessages <= 0 {
			return 0, 0, false
		}
		var win time.Duration
		if w := strings.TrimSpace(dom.SendWindow); w != "" {
			if d, err := config.ParseDuration(w); err == nil {
				win = d
			}
		}
		return dom.SendMaxMessages, win, true
	})
	smtpMaxConn, smtpReadTO, err := cfg.SMTPListenerLimits()
	if err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("smtp listener limits: %w", err)
	}
	imapMaxConn, imapReadTO, err := cfg.IMAPListenerLimits()
	if err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("imap listener limits: %w", err)
	}
	var mailAuth *mailauth.Verifier
	if cfg.MailAuth.Enabled {
		mailAuth = mailauth.New(mailauth.Config{
			Enabled:      true,
			DNSTimeout:   cfg.MailAuthDNSTimeout(),
			SPFEnabled:   cfg.MailAuth.SPF.Enabled,
			DKIMEnabled:  cfg.MailAuth.DKIM.Enabled,
			DMARCEnabled: cfg.MailAuth.DMARC.Enabled,
			ARCEnabled:   cfg.MailAuth.ARC.Enabled,
		})
	}
	greylistEnabled, greylistMinDelay, greylistMaxAge := cfg.SMTPGreylist()
	greylist := smtp.NewGreylist(store, smtp.GreylistConfig{
		Enabled:  greylistEnabled,
		MinDelay: greylistMinDelay,
		MaxAge:   greylistMaxAge,
	})
	asnEnabled, asnTimeout, asnCacheTTL, asnCacheMissTTL, asnZoneV4, asnZoneV6, asnCacheMax := cfg.SMTPASNLookup()
	asnLookup := smtp.NewASNLookup(smtp.ASNLookupConfig{
		Enabled:         asnEnabled,
		Timeout:         asnTimeout,
		ZoneIPv4:        asnZoneV4,
		ZoneIPv6:        asnZoneV6,
		CacheTTL:        asnCacheTTL,
		CacheMissTTL:    asnCacheMissTTL,
		CacheMaxEntries: asnCacheMax,
	})

	status := servicestatus.New()
	seedListenerStatus(status, cfg, certs != nil)

	var logFile *beaverlog.RotatingFile
	logPath := cfg.LogFilePath()
	if logPath != "" {
		var openErr error
		logFile, openErr = beaverlog.OpenFile(logPath, beaverlog.FileOptions{
			MaxBytes: cfg.LogFileMaxBytes(),
			Keep:     cfg.LogFileKeep(),
		})
		if openErr != nil {
			_ = store.Close()
			return nil, fmt.Errorf("open log file: %w", openErr)
		}
		log = beaverlog.WithFile(log, logFile)
	}
	inbox.SetLogger(log)

	fallback, err := cfg.NewDKIMSigner()
	if err != nil {
		if logFile != nil {
			_ = logFile.Close()
		}
		_ = store.Close()
		return nil, fmt.Errorf("dkim sign: %w", err)
	}
	dkimReg := dkimout.NewRegistry(fallback)
	if domains, err := dir.ListDomains(ctx); err == nil {
		for _, dom := range domains {
			if !dom.DKIMEnabled || dom.DKIMSelector == "" || !directory.DomainDKIMKeyPresent(cfg.DataDir, dom.ID) {
				continue
			}
			if err := dkimReg.LoadDomain(dom.Name, dom.DKIMSelector, directory.DomainDKIMKeyPath(cfg.DataDir, dom.ID)); err != nil {
				log.Warn("dkim load domain", "domain", dom.Name, slog.Any("err", err))
			}
		}
	}

	requireTLSFrom, _ := cfg.SMTPRequireSTARTTLSFrom()
	remote := remoteConfigFrom(cfg)
	if remote.MTASTS != nil {
		remote.MTASTS.WithLogger(log)
		if err := remote.MTASTS.LoadCache(filepath.Join(cfg.DataDir, "mta-sts-cache.json")); err != nil {
			log.Warn("mta-sts: cannot load policy cache", slog.Any("err", err))
		}
	}

	var httpSrv *httpapi.Server
	if cfg.HTTPEnabled() {
		var uiFS fs.FS
		if assets, ok := webui.Assets(); ok {
			uiFS = assets
		}
		sendLimit, _ := cfg.SendLimit() // disabled: zero value, shown as no limit
		httpSrv, err = httpapi.New(httpapi.Options{
			Listen:       cfg.HTTPListen(),
			PlainListen:  cfg.HTTPPlainListen(),
			Dir:          dir,
			Log:          log,
			AuthKey:      cfg.Secrets.AuthKey,
			Certs:        certs.WithALPN("http/1.1"), // RFC 9325 3.8: strict ALPN against ALPACA
			AuthGate:     authGate,
			Blobs:        blobs,
			Queue:        queue,
			Inbox:        inbox,
			DKIM:         dkimReg,
			DomainTLS:    domainTLS,
			Remote:       &remote,
			MailServices: mailServices(cfg),
			Status:       status,
			LogFile:      logPath,
			LogFileKeep:  cfg.LogFileKeep(),
			UI:           uiFS,
			SendLimit:    sendLimit,
		})
		if err != nil {
			if logFile != nil {
				_ = logFile.Close()
			}
			_ = store.Close()
			return nil, fmt.Errorf("http api: %w", err)
		}
	}

	return &App{
		log:    log,
		cfg:    cfg,
		remote: remote,
		store:  store,
		blobs:  blobs,
		dir:    dir,
		inbox:  inbox,
		queue:  queue,
		smtp: smtp.NewServer(log, cfg.SMTPListen(), dir, inbox, queue, cfg.SMTPSubmissionListen(), cfg.SMTPSubmissionTLSListen(), smtp.Options{
			Certs:           certs,
			VRFYEnabled:     cfg.SMTPVRFYEnabled(),
			DataLimits:      smtp.DataLimits{MaxMessageBytes: cfg.SMTPMaxMessageBytes()},
			Filter:          smtp.NopFilter{},
			FilterTmpDir:    filepath.Join(cfg.DataDir, "tmp"),
			FilterTimeoutMs: int(cfg.PluginsSMTPFilterTimeout() / time.Millisecond),
			MailAuth:        mailAuth,
			AuthGate:        authGate,
			Greylist:        greylist,
			ASNLookup:       asnLookup,
			SendGate:        sendGate,
			MaxConnections:  smtpMaxConn,
			// -1 (unlimited) becomes a nil limiter.
			MaxConnectionsPerIP: cfg.SMTP.MaxConnectionsPerIP,
			ReadTimeout:         smtpReadTO,
			Status:              status,
			Hostname:            cfg.SMTPHostname(),
			// Validated at config load.
			RequireSTARTTLSFrom: requireTLSFrom,
		}),
		imap: imap.NewServer(log, cfg.IMAPListen(), dir, inbox, imap.Options{
			Certs:          certs.WithALPN("imap"), // RFC 9325 3.8; SMTP has no registered ALPN id
			TLSListen:      tlsOpts.imapTLSListen,
			TLSRequired:    tlsOpts.required,
			AuthGate:       authGate,
			MaxConnections: imapMaxConn,
			ReadTimeout:    imapReadTO,
			Status:         status,
		}),
		http:      httpSrv,
		status:    status,
		logFile:   logFile,
		dkim:      dkimReg,
		domainTLS: domainTLS,
	}, nil
}

func seedListenerStatus(reg *servicestatus.Registry, cfg *config.Config, hasCerts bool) {
	if addr := cfg.SMTPListen(); addr != "" {
		reg.Set(servicestatus.Entry{ID: "smtp_inbound", Name: "SMTP inbound", Listen: addr, State: servicestatus.StateDown})
	}
	if addr := cfg.SMTPSubmissionListen(); addr != "" {
		reg.Set(servicestatus.Entry{ID: "smtp_submission", Name: "SMTP submission", Listen: addr, State: servicestatus.StateDown})
	}
	if addr := cfg.SMTPSubmissionTLSListen(); addr != "" {
		st := servicestatus.StateDown
		errMsg := ""
		if !hasCerts {
			st = servicestatus.StateDisabled
			errMsg = "tls not configured"
		}
		reg.Set(servicestatus.Entry{ID: "smtp_submission_tls", Name: "SMTP submission TLS", Listen: addr, State: st, Error: errMsg})
	}
	if addr := cfg.IMAPListen(); addr != "" {
		reg.Set(servicestatus.Entry{ID: "imap", Name: "IMAP", Listen: addr, State: servicestatus.StateDown})
	}
	if addr := cfg.IMAPTLSListen(); addr != "" {
		st := servicestatus.StateDown
		errMsg := ""
		if !hasCerts {
			st = servicestatus.StateDisabled
			errMsg = "tls not configured"
		}
		reg.Set(servicestatus.Entry{ID: "imap_tls", Name: "IMAP TLS", Listen: addr, State: st, Error: errMsg})
	}
	if cfg.HTTPEnabled() {
		reg.Set(servicestatus.Entry{ID: "http", Name: "HTTP admin", Listen: cfg.HTTPListen(), State: servicestatus.StateDown})
	}
	reg.Set(servicestatus.Entry{ID: "queue_worker", Name: "Queue worker", State: servicestatus.StateDown})
	if len(cfg.ACMEHosts()) > 0 {
		st := servicestatus.StateDown
		errMsg := "certs not loaded"
		if hasCerts {
			st = servicestatus.StateUp
			errMsg = ""
		}
		reg.Set(servicestatus.Entry{ID: "acme", Name: "ACME", State: st, Error: errMsg})
	}
}

type tlsRuntime struct {
	required      bool
	imapTLSListen string
}

func tlsOptions(cfg *config.Config, certs *tlsload.Certs) tlsRuntime {
	r := tlsRuntime{required: cfg.TLSRequired()}
	if certs != nil && cfg.IMAPTLSListen() != "" {
		r.imapTLSListen = cfg.IMAPTLSListen()
	}
	return r
}

// Store returns the KV store.
func (a *App) Store() storage.Store { return a.store }

// Blobs returns the filesystem blob store.
func (a *App) Blobs() *blob.FS { return a.blobs }

// Run blocks until ctx is canceled, then closes resources.
func (a *App) Run(ctx context.Context) error {
	qt, err := a.cfg.QueueTimings()
	if err != nil {
		return fmt.Errorf("queue policy: %w", err)
	}
	policy := mail.QueuePolicy{
		RetryIntervals: qt.RetryIntervals,
		MaxLifetime:    qt.MaxLifetime,
		RunDelay:       qt.RunDelay,
		KeepCompleted:  qt.KeepCompleted,
		Hostname:       a.cfg.SMTPHostname(),
	}

	if err := startPprof(ctx, a.log); err != nil {
		return err
	}
	errCh := make(chan error, 4)

	dm := daemon.NewManager(a.log, daemon.Config{
		SocketDir:      a.cfg.PluginsSMTPSocketDir(),
		DataDir:        a.cfg.DataDir,
		Env:            pluginhost.LicenseEnv(a.cfg),
		Timeout:        a.cfg.PluginsSMTPFilterTimeout(),
		FailOpen:       a.cfg.PluginsSMTPTimeoutFailOpen(),
		RestartBackoff: a.cfg.PluginsSMTPRestartBackoff(),
	})
	reg, err := pluginhost.LoadRegistry(pluginhost.PluginsDirFromConfigPath(a.cfg.ConfigPath()))
	if err != nil {
		return fmt.Errorf("plugins: %w", err)
	}
	for _, skipErr := range reg.Skipped() {
		a.log.Warn("plugin skipped", slog.Any("err", skipErr))
	}
	if err := dm.LoadFromRegistry(reg); err != nil {
		return fmt.Errorf("plugins: %w", err)
	} else if err := dm.Start(ctx); err != nil {
		return fmt.Errorf("plugins: %w", err)
	} else {
		a.daemon = dm
		a.smtp.SetFilter(dm.Filter())
		if a.status != nil {
			st := servicestatus.StateUp
			detail := ""
			if len(reg.DaemonEntries()) == 0 {
				st = servicestatus.StateDisabled
				detail = "no daemon plugins"
			}
			a.status.Set(servicestatus.Entry{ID: "antispam", Name: "Antispam plugins", State: st, Error: detail})
		}
	}

	// Listeners and the queue worker get their own context so they can drain (IMAP BYE, SMTP 421, close_notify)
	// before storage is closed, both on SIGTERM and when one of them fails.
	srvCtx, stopServers := context.WithCancel(ctx)
	defer stopServers()
	running := 2
	go func() { errCh <- a.smtp.Serve(srvCtx) }()
	go func() { errCh <- a.imap.Serve(srvCtx) }()
	if a.http != nil {
		running++
		go func() { errCh <- a.http.Serve(srvCtx) }()
	}
	signer := a.dkim
	if signer == nil {
		fb, err := a.cfg.NewDKIMSigner()
		if err != nil {
			return fmt.Errorf("dkim sign: %w", err)
		}
		signer = dkimout.NewRegistry(fb)
	}
	if a.status != nil {
		a.status.Set(servicestatus.Entry{ID: "queue_worker", Name: "Queue worker", State: servicestatus.StateUp})
	}
	go a.domainTLS.Run(ctx)
	go blob.RunGC(ctx, a.log, a.store, a.blobs)
	if a.remote.MTASTS != nil {
		go a.remote.MTASTS.Run(ctx)
	}
	running++ // it stores the outcome of the deliveries in flight before storage is closed
	go func() {
		mail.NewWorker(a.log, a.queue, a.inbox, a.dir, remoteDeliverer{base: a.remote, dir: a.dir}, signer, policy).Run(srvCtx)
		errCh <- nil
	}()

	_, _, tlsOn := a.cfg.TLSPair()
	storeInfo := a.cfg.StorePath()
	if a.cfg.StoreDriver() == config.StoreDriverMySQL {
		storeInfo = "mysql"
	}
	a.log.Info("beaver ready",
		"data_dir", a.cfg.DataDir,
		"store_driver", a.cfg.StoreDriver(),
		"store", storeInfo,
		"blobs", a.cfg.BlobDir(),
		"smtp", a.cfg.SMTPListen(),
		"smtp_submission", a.cfg.SMTPSubmissionListen(),
		"smtp_submission_tls", a.cfg.SMTPSubmissionTLSListen(),
		"tls_acme_hosts", a.cfg.ACMEHosts(),
		"imap", a.cfg.IMAPListen(),
		"imap_tls", a.cfg.IMAPTLSListen(),
		"http", a.cfg.HTTPListen(),
		"http_enabled", a.cfg.HTTPEnabled(),
		"web_ui", webui.Enabled(),
		"smtp_relay", a.cfg.SMTPRelay(),
		"tls", tlsOn,
	)

	var runErr error
	select {
	case <-ctx.Done():
		a.log.Info("shutting down")
	case runErr = <-errCh:
		running--
		if runErr != nil {
			a.log.Error("server stopped", slog.Any("err", runErr))
		}
	}
	stopServers()
	grace := time.After(shutdownGrace)
wait:
	for ; running > 0; running-- {
		select {
		case <-errCh:
		case <-grace:
			a.log.Warn("shutdown grace elapsed", "servers_running", running)
			break wait
		}
	}
	closeErr := a.Close()
	if runErr != nil {
		// Non-zero exit so a supervisor (systemd Restart=on-failure) notices.
		return runErr
	}
	return closeErr
}

// mailServices lists the client-facing listeners for RFC 6186 SRV records: Implicit TLS first
// (RFC 8314 4.5.2). Loopback listeners (the dev defaults) and unset ones are not advertised.
func mailServices(cfg *config.Config) []httpapi.MailService {
	var out []httpapi.MailService
	for _, l := range []struct {
		addr, name string
		prio       int
	}{
		{cfg.SMTPSubmissionTLSListen(), "_submissions._tcp", 0},
		{cfg.SMTPSubmissionListen(), "_submission._tcp", 10},
		{cfg.IMAPTLSListen(), "_imaps._tcp", 0},
		{cfg.IMAPListen(), "_imap._tcp", 10},
	} {
		host, port, err := net.SplitHostPort(l.addr)
		if err != nil || host == "localhost" {
			continue
		}
		if ip, err := netip.ParseAddr(host); err == nil && ip.IsLoopback() {
			continue
		}
		if p, err := strconv.Atoi(port); err == nil && p > 0 {
			out = append(out, httpapi.MailService{Name: l.name, Priority: l.prio, Port: p})
		}
	}
	return out
}

// shutdownGrace bounds the wait for listeners and the queue worker to drain (their own drain is 5s).
const shutdownGrace = 7 * time.Second

// Close releases storage handles and stops plugin daemons.
func (a *App) Close() error {
	if a.daemon != nil {
		_ = a.daemon.Stop()
		a.daemon = nil
	}
	if a.logFile != nil {
		_ = a.logFile.Close()
		a.logFile = nil
	}
	if a.store != nil {
		return a.store.Close()
	}
	return nil
}
