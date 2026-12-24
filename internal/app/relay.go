package app

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/BeaverMail/beavermaild/internal/config"
	"github.com/BeaverMail/beavermaild/internal/directory"
	"github.com/BeaverMail/beavermaild/internal/mail"
	"github.com/BeaverMail/beavermaild/internal/security"
	"github.com/BeaverMail/beavermaild/internal/smtp"
)

// remoteDeliverer adapts smtp.DeliverRemote for the mail queue worker.
type remoteDeliverer struct {
	base smtp.RemoteConfig
	dir  *directory.Local
}

// remoteConfigFrom builds the outbound delivery settings. Build it once: it owns the MTA-STS policy
// cache and its file.
func remoteConfigFrom(c *config.Config) smtp.RemoteConfig {
	tlsSkip := c.SMTPOutboundTLSInsecureSkip()
	helo := c.SMTPHostname()
	network := c.SMTPOutboundNetwork()
	return smtp.RemoteConfig{
		Relay: c.SMTPRelay(),
		RelayOptions: smtp.ClientOptions{
			STARTTLS:              c.SMTPRelayStartTLS(),
			TLSInsecureSkipVerify: tlsSkip,
			User:                  c.SMTPRelayUser(),
			Password:              c.SMTPRelayPassword(),
			HeloName:              helo,
			AllowPlainAuth:        security.IsLoopbackAddr(c.SMTPRelay()),
			Network:               network,
		},
		MXOptions: smtp.ClientOptions{HeloName: helo, RejectPrivate: !c.SMTPOutboundAllowPrivate(), Network: network},
		MTASTS:    c.NewMTASTSResolver(),
		TLSPolicy: c.SMTP.TLSPolicy,
	}
}

func (d remoteDeliverer) DeliverRemote(ctx context.Context, mailFrom, rcptTo string, msg *mail.Outbound, dsn *mail.RelayDSN) (mail.RemoteReply, error) {
	cfg := d.base
	cfg.RelayOptions.DSN, cfg.MXOptions.DSN = dsn, dsn
	if d.dir != nil {
		if at := strings.LastIndex(mailFrom, "@"); at > 0 && at < len(mailFrom)-1 {
			if dom, err := d.dir.LookupDomain(ctx, mailFrom[at+1:]); err == nil && strings.TrimSpace(dom.RelayHost) != "" {
				cfg.Relay = strings.TrimSpace(dom.RelayHost)
				cfg.RelayOptions.User = dom.RelayUser
				cfg.RelayOptions.Password = dom.RelayPassword
				cfg.RelayOptions.STARTTLS = dom.RelayStartTLS
				cfg.RelayOptions.AllowPlainAuth = security.IsLoopbackAddr(cfg.Relay)
				// Set by the tenant's admin, not by the operator: no way into our network.
				cfg.RelayOptions.RejectOwn = dom.TenantID != directory.DefaultTenantID && cfg.MXOptions.RejectPrivate
				// Nor by a short name, which the search list of resolv.conf completes with our domain ("localhost" is no DNS name).
				cfg.RelayOptions.ExactHost = cfg.RelayOptions.RejectOwn && !security.IsLoopbackAddr(cfg.Relay)
			}
		}
	}
	reply, err := smtp.DeliverRemote(ctx, cfg, mailFrom, rcptTo, msg)
	if cfg.RelayOptions.RejectOwn && errors.Is(err, security.ErrPrivateAddr) {
		// The sender reads this in a notification: without the address the name resolved to.
		err = fmt.Errorf("relay %s is on this machine or an internal network, which the relay of a domain may not use (smtp.outbound_allow_private)", cfg.Relay)
	}
	return reply, err
}
