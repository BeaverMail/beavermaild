package config_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BeaverMail/beavermaild/internal/config"
	"github.com/BeaverMail/beavermaild/internal/dkimout"
	"github.com/BeaverMail/beavermaild/internal/security"
)

func TestStoreDriverMySQLRequiresDSN(t *testing.T) {
	t.Parallel()
	cfg := config.Default(t.TempDir())
	cfg.Store.Driver = config.StoreDriverMySQL
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected dsn required")
	}
	cfg.Store.DSN = "user:pass@tcp(127.0.0.1:3306)/beaver"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestStoreDriverEnv(t *testing.T) {
	cfg := config.Default(t.TempDir())
	t.Setenv("BEAVER_STORE_DRIVER", "mysql")
	t.Setenv("BEAVER_STORE_DSN", "u:p@tcp(127.0.0.1:3306)/db")
	cfg.ApplyEnv()
	if cfg.StoreDriver() != config.StoreDriverMySQL {
		t.Fatalf("driver %q", cfg.StoreDriver())
	}
	if cfg.StoreDSN() != "u:p@tcp(127.0.0.1:3306)/db" {
		t.Fatalf("dsn %q", cfg.StoreDSN())
	}
}

func TestInitLayoutCreatesConfig(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfg, err := config.InitLayout(filepath.Join(dir, "config.json"), dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DataDir != dir {
		t.Fatalf("data_dir %q", cfg.DataDir)
	}
	if cfg.Secrets.AuthKey == "" {
		t.Fatal("missing auth key")
	}
	if _, err := os.Stat(filepath.Join(dir, "config.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "blobs")); err != nil {
		t.Fatal(err)
	}
}

func TestInitLayoutHostnameAndLoopbackDefaults(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "etc", "beavermail", "config.json")
	cfg, err := config.InitLayout(path, filepath.Join(dir, "data"), "Mail.Example.com")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ConfigPath() != path {
		t.Fatalf("config path %q", cfg.ConfigPath())
	}
	loaded, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.SMTPHostname() != "mail.example.com" {
		t.Fatalf("smtp hostname %q", loaded.SMTPHostname())
	}
	// RFC 6531 3.7.1: greeting and EHLO names are ASCII.
	loaded.SMTP.Hostname = "mail.bücher.example"
	if h := loaded.SMTPHostname(); h != "mail.xn--bcher-kva.example" {
		t.Fatalf("U-label hostname %q", h)
	}
	if hosts := loaded.ACMEHosts(); len(hosts) != 1 || hosts[0] != "mail.example.com" {
		t.Fatalf("acme hosts %v", hosts)
	}
	if !loaded.HTTPEnabled() || loaded.HTTPListen() != ":443" || loaded.HTTPPlainListen() != ":80" {
		t.Fatalf("http %+v", loaded.HTTP)
	}
	if loaded.SMTPListen() != ":25" || loaded.SMTPSubmissionListen() != ":587" || loaded.SMTPSubmissionTLSListen() != ":465" ||
		loaded.IMAPListen() != ":143" || loaded.IMAPTLSListen() != ":993" {
		t.Fatalf("mail ports smtp %+v imap %+v", loaded.SMTP, loaded.IMAP)
	}

	// Existing config is kept: a second init with other flags changes nothing.
	again, err := config.InitLayout(path, filepath.Join(dir, "other"), "")
	if err != nil {
		t.Fatal(err)
	}
	if again.DataDir != loaded.DataDir || again.Secrets.AuthKey != loaded.Secrets.AuthKey {
		t.Fatal("existing config overwritten")
	}

	plain, err := config.InitLayout(filepath.Join(dir, "p.json"), filepath.Join(dir, "pdata"), "")
	if err != nil {
		t.Fatal(err)
	}
	if plain.HTTPListen() != "127.0.0.1:8080" || len(plain.ACMEHosts()) != 0 || plain.SMTPListen() != "127.0.0.1:1025" {
		t.Fatalf("loopback default %+v", plain.HTTP)
	}
	if _, err := config.InitLayout(filepath.Join(dir, "bad.json"), dir, "mail.example.com:443"); err == nil {
		t.Fatal("expected hostname error")
	}
}

func TestLoadApplyEnv(t *testing.T) {
	dir := t.TempDir()
	cfg, err := config.InitLayout(filepath.Join(dir, "config.json"), dir, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("BEAVER_LOG_LEVEL", "debug")
	cfg.ApplyEnv()
	if cfg.LogLevel != "debug" {
		t.Fatalf("level %q", cfg.LogLevel)
	}

	loaded, err := config.Load(cfg.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if loaded.StorePath() != filepath.Join(dir, "store.sqlite") {
		t.Fatalf("store path %q", loaded.StorePath())
	}
}

func TestACMECacheDirDefault(t *testing.T) {
	t.Parallel()
	cfg := config.Default(t.TempDir())
	cfg.TLS.ACMEHosts = []string{"mail.example.com"}
	want := filepath.Join(cfg.DataDir, "tls", "acme")
	if got := cfg.ACMECacheDir(); got != want {
		t.Fatalf("cache %q want %q", got, want)
	}
}

func TestHTTPEnabledRequiresAuthKey(t *testing.T) {
	t.Parallel()
	cfg := config.Default(t.TempDir())
	cfg.HTTP.Enabled = true
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected auth_key required")
	}
	cfg.Secrets.AuthKey = "0123456789abcdef0123456789abcdef"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.HTTPListen() != "127.0.0.1:8080" {
		t.Fatalf("listen %q", cfg.HTTPListen())
	}
}

func TestSMTPRelayEnv(t *testing.T) {
	cfg := config.Default(t.TempDir())
	t.Setenv("BEAVER_SMTP_RELAY", "relay.test:587")
	t.Setenv("BEAVER_SMTP_RELAY_USER", "u")
	t.Setenv("BEAVER_SMTP_RELAY_PASSWORD", "p")
	t.Setenv("BEAVER_SMTP_RELAY_STARTTLS", "true")
	cfg.ApplyEnv()
	if cfg.SMTPRelay() != "relay.test:587" {
		t.Fatalf("relay %q", cfg.SMTPRelay())
	}
	if cfg.SMTPRelayUser() != "u" || cfg.SMTPRelayPassword() != "p" || !cfg.SMTPRelayStartTLS() {
		t.Fatalf("relay opts user=%q pass=%q starttls=%v", cfg.SMTPRelayUser(), cfg.SMTPRelayPassword(), cfg.SMTPRelayStartTLS())
	}
}

func TestSMTPOutboundTLSInsecureEnv(t *testing.T) {
	cfg := config.Default(t.TempDir())
	t.Setenv("BEAVER_SMTP_OUTBOUND_TLS_INSECURE", "true")
	cfg.ApplyEnv()
	if !cfg.SMTPOutboundTLSInsecureSkip() {
		t.Fatal("expected outbound TLS insecure skip")
	}
}

func TestPluginsSMTPDefaults(t *testing.T) {
	t.Parallel()
	cfg := config.Default(t.TempDir())
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Plugins.SMTP.FilterTimeoutMs != 10000 {
		t.Fatalf("timeout %d", cfg.Plugins.SMTP.FilterTimeoutMs)
	}
	if cfg.Plugins.SMTP.TimeoutPolicy != "accept" {
		t.Fatalf("policy %q", cfg.Plugins.SMTP.TimeoutPolicy)
	}
	if !cfg.PluginsSMTPTimeoutFailOpen() {
		t.Fatal("expected fail-open default")
	}
	if cfg.Plugins.SMTP.RestartBackoffMs != 1000 {
		t.Fatalf("restart backoff %d", cfg.Plugins.SMTP.RestartBackoffMs)
	}
	if cfg.PluginsSMTPRestartBackoff() != 1000*time.Millisecond {
		t.Fatalf("restart backoff duration %v", cfg.PluginsSMTPRestartBackoff())
	}
	wantSocket := filepath.Join(cfg.DataDir, "run", "plugins")
	if got := cfg.PluginsSMTPSocketDir(); got != wantSocket {
		t.Fatalf("socket dir %q want %q", got, wantSocket)
	}
}

func TestPluginsSMTPTimeoutPolicyValidation(t *testing.T) {
	cfg := config.Default(t.TempDir())
	cfg.Plugins.SMTP.TimeoutPolicy = "drop"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected validation error")
	}
}

func TestDefaultConfigPathSystem(t *testing.T) {
	t.Setenv("BEAVER_CONFIG", "")
	got := config.DefaultConfigPath()
	if got != config.SystemConfigPath {
		t.Fatalf("got %q want %q", got, config.SystemConfigPath)
	}
}

func TestDefaultConfigPathEnv(t *testing.T) {
	t.Setenv("BEAVER_CONFIG", "/tmp/beaver-test/config.json")
	got := config.DefaultConfigPath()
	want := "/tmp/beaver-test/config.json"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestSMTPVRFYEnv(t *testing.T) {
	cfg := config.Default(t.TempDir())
	t.Setenv("BEAVER_SMTP_VRFY_ENABLED", "true")
	cfg.ApplyEnv()
	if !cfg.SMTPVRFYEnabled() {
		t.Fatal("expected vrfy enabled")
	}
}

func TestNewAuthGate(t *testing.T) {
	cfg := config.Default(t.TempDir())
	if _, ok := cfg.NewAuthGate().(*security.RateLimitGate); !ok {
		t.Fatalf("default gate type %T", cfg.NewAuthGate())
	}

	cfg.Auth.RateLimit.Disable = true
	if _, ok := cfg.NewAuthGate().(security.NopGate); !ok {
		t.Fatalf("disabled gate type %T", cfg.NewAuthGate())
	}
}

func TestNewAuthGateEnvDisable(t *testing.T) {
	cfg := config.Default(t.TempDir())
	t.Setenv("BEAVER_AUTH_RATE_LIMIT_DISABLE", "true")
	cfg.ApplyEnv()
	if _, ok := cfg.NewAuthGate().(security.NopGate); !ok {
		t.Fatalf("env disabled gate type %T", cfg.NewAuthGate())
	}
}

func TestNewMTASTSResolver(t *testing.T) {
	cfg := config.Default(t.TempDir())
	if cfg.NewMTASTSResolver() == nil {
		t.Fatal("expected resolver by default")
	}
	cfg.SMTP.MTASTS.Disable = true
	if cfg.NewMTASTSResolver() != nil {
		t.Fatal("expected nil when disabled")
	}
}

func TestNewMTASTSResolverEnvDisable(t *testing.T) {
	cfg := config.Default(t.TempDir())
	t.Setenv("BEAVER_SMTP_MTA_STS_DISABLE", "true")
	cfg.ApplyEnv()
	if cfg.NewMTASTSResolver() != nil {
		t.Fatal("expected nil when env disabled")
	}
}

func TestLogConfigDefaultsAndOff(t *testing.T) {
	t.Parallel()
	cfg := config.Default(t.TempDir())
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Log.File != "logs/beaver.log" || cfg.Log.MaxBytes != 16<<20 || cfg.Log.Keep != 5 {
		t.Fatalf("defaults %+v", cfg.Log)
	}
	want := filepath.Join(cfg.DataDir, "logs", "beaver.log")
	if cfg.LogFilePath() != want {
		t.Fatalf("path %q want %q", cfg.LogFilePath(), want)
	}

	cfg.Log.File = "off"
	if cfg.LogFileEnabled() || cfg.LogFilePath() != "" {
		t.Fatal("expected file disabled")
	}

	cfg.Log.File = "/var/log/beaver/mail.log"
	cfg.Log.MaxBytes = 1024
	cfg.Log.Keep = 2
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.LogFilePath() != "/var/log/beaver/mail.log" {
		t.Fatalf("abs path %q", cfg.LogFilePath())
	}
	if cfg.LogFileMaxBytes() != 1024 || cfg.LogFileKeep() != 2 {
		t.Fatalf("custom %+v", cfg.Log)
	}
}

func TestNewDKIMSigner(t *testing.T) {
	cfg := config.Default(t.TempDir())
	if _, err := cfg.NewDKIMSigner(); err != nil {
		t.Fatal(err)
	}
	if s, _ := cfg.NewDKIMSigner(); s != nil {
		t.Fatal("expected nil without config")
	}
	keyPath := filepath.Join(cfg.DataDir, "dkim.pem")
	if err := dkimout.GenerateTestKey(keyPath); err != nil {
		t.Fatal(err)
	}
	cfg.SMTP.DKIMSign = config.DKIMSignConfig{
		Selector:       "beaver",
		Domain:         "example.com",
		PrivateKeyPath: "dkim.pem",
	}
	s, err := cfg.NewDKIMSigner()
	if err != nil || s == nil {
		t.Fatalf("signer %v err %v", s, err)
	}
}

// RFC 3207 6: smtp.tls_policy and smtp.require_starttls_from are checked at load.
func TestSMTPTLSPolicyConfig(t *testing.T) {
	t.Parallel()
	cfg := config.Default(t.TempDir())
	cfg.SMTP.TLSPolicy = map[string]string{"Example.ORG.": "verify", "münchen.example": "encrypt", "secure.example": "secure"}
	cfg.SMTP.RequireSTARTTLSFrom = []string{"192.0.2.0/24", "2001:db8::1", "198.51.100.7"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.SMTP.TLSPolicy["example.org"] != "verify" || cfg.SMTP.TLSPolicy["xn--mnchen-3ya.example"] != "encrypt" {
		t.Fatalf("policy %v; want lowercase A-label keys", cfg.SMTP.TLSPolicy)
	}
	prefixes, err := cfg.SMTPRequireSTARTTLSFrom()
	if err != nil || len(prefixes) != 3 || prefixes[1].Bits() != 128 || prefixes[2].Bits() != 32 {
		t.Fatalf("prefixes %v %v", prefixes, err)
	}
	for _, bad := range []func(*config.Config){
		func(c *config.Config) { c.SMTP.TLSPolicy = map[string]string{"example.org": "may"} },
		func(c *config.Config) { c.SMTP.TLSPolicy = map[string]string{" ": "verify"} },
		func(c *config.Config) { c.SMTP.RequireSTARTTLSFrom = []string{"mx.example.org"} },
	} {
		c := config.Default(t.TempDir())
		bad(c)
		if err := c.Validate(); err == nil {
			t.Errorf("accepted %+v %v", c.SMTP.TLSPolicy, c.SMTP.RequireSTARTTLSFrom)
		}
	}
}

// RFC 4954 14: a global relay with credentials and verification off could deliver nothing (credentials
// never go to an unverified certificate), so the load fails instead of leaving the queue to expire.
func TestSMTPRelayCredentialsNeedVerifiedTLS(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		relay, user string
		skip, ok    bool
	}{
		{"smtp.example.com:587", "user", true, false},
		{"smtp.example.com:587", "user", false, true}, // verified: fine
		{"smtp.example.com:587", "", true, true},      // no credentials to protect
		{"127.0.0.1:2525", "user", true, true},        // loopback: nothing on the path
		{"localhost:2525", "user", true, true},
		{"[::1]:2525", "user", true, true},
		{" 127.0.0.1:2525", "user", true, true},     // trimmed, as the relay uses it
		{"smtp.example.com:587", "   ", true, true}, // a blank user sends no AUTH at runtime
	} {
		c := config.Default(t.TempDir())
		c.SMTP.Relay, c.SMTP.RelayUser, c.SMTP.OutboundTLSInsecureSkip = tc.relay, tc.user, tc.skip
		c.SMTP.RelayStartTLS = true
		if tc.user != "" {
			c.SMTP.RelayPassword = "secret"
		}
		if err := c.Validate(); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

// A relay that no message can leave through stops the start.
func TestSMTPRelayChecked(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		relay, user string
		starttls    bool
		ok          bool
	}{
		{"", "", false, true},
		{" smtp.example.com:587 ", "", false, true},
		{"smtp.example.com", "", false, false},
		{"smtp.example.com:587", "user", false, false}, // the password never goes in clear
		{"smtp.example.com:587", "user", true, true},
		{"smtp.example.com:465", "user", false, true},
	} {
		c := config.Default(t.TempDir())
		c.SMTP.Relay, c.SMTP.RelayUser, c.SMTP.RelayPassword, c.SMTP.RelayStartTLS = tc.relay, tc.user, "secret", tc.starttls
		if err := c.Validate(); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

func TestSMTPOutboundIPFamily(t *testing.T) {
	t.Parallel()
	for family, want := range map[string]string{"": "tcp", "ipv4": "tcp4", "ipv6": "tcp6"} {
		c := config.Default(t.TempDir())
		c.SMTP.OutboundIPFamily = family
		if err := c.Validate(); err != nil || c.SMTPOutboundNetwork() != want {
			t.Errorf("%q: network %q err %v; want %q", family, c.SMTPOutboundNetwork(), err, want)
		}
	}
	c := config.Default(t.TempDir())
	c.SMTP.OutboundIPFamily = "IPv4"
	if c.Validate() == nil {
		t.Error("accepted outbound_ip_family IPv4")
	}
}

// RFC 8314 4: cleartext IMAP login is off unless tls.required is explicitly false.
func TestTLSRequiredDefault(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for body, want := range map[string]bool{
		`{"data_dir":"` + dir + `"}`:                          true,
		`{"data_dir":"` + dir + `","tls":{"required":true}}`:  true,
		`{"data_dir":"` + dir + `","tls":{"required":false}}`: false,
	} {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.TLSRequired() != want {
			t.Errorf("%s: TLSRequired %v, want %v", body, cfg.TLSRequired(), want)
		}
	}
}
