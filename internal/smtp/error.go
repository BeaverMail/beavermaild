// SMTP response and delivery error classification (RFC 5321).
package smtp

import (
	"errors"
	"io"
	"net"
	"strings"

	"github.com/BeaverMail/beavermaild/internal/mail"
)

// ResponseError is an SMTP reply code from the peer.
type ResponseError struct {
	Code int
	Line string // final reply line as received, code included ("550 5.1.1 user unknown")
	Host string // server that replied, set by SendMessage
	Cmd  string // command the reply answered ("RCPT"), "" for the greeting
}

// Error reads "smtp: mx.example.net: RCPT: 550 5.1.1 user unknown": who refused, and at which step.
func (e *ResponseError) Error() string {
	s := "smtp: "
	if e.Host != "" {
		s += e.Host + ": "
	}
	if e.Cmd != "" {
		s += e.Cmd + ": "
	}
	return s + e.Line
}

// RemoteReply is the server and its reply alone, for a DSN's Remote-MTA and Diagnostic-Code.
func (e *ResponseError) RemoteReply() mail.RemoteReply {
	return mail.RemoteReply{Host: e.Host, Reply: e.Line}
}

// Temporary reports a 4xx reply (retry later).
func (e *ResponseError) Temporary() bool {
	return e.Code >= 400 && e.Code < 500
}

// Permanent reports a 5xx reply (do not retry this recipient).
func (e *ResponseError) Permanent() bool {
	return e.Code >= 500 && e.Code < 600
}

// DeliveryPermanent implements mail permanent delivery error classification.
func (e *ResponseError) DeliveryPermanent() bool {
	return e.Permanent()
}

// EnhancedStatus returns the RFC 3463 code of the reply ("550 5.1.1 ..." → "5.1.1"), "" when the
// reply has none or one whose class does not match the reply code (RFC 2034 4: the classes agree).
func (e *ResponseError) EnhancedStatus() string {
	f := strings.Fields(e.Line)
	if len(f) < 2 || len(f[0]) < 3 {
		return ""
	}
	parts := strings.Split(f[1], ".")
	if len(parts) != 3 || parts[0] != f[0][:1] || (parts[0] != "2" && parts[0] != "4" && parts[0] != "5") {
		return ""
	}
	for _, p := range parts[1:] {
		if p == "" || len(p) > 3 || strings.Trim(p, "0123456789") != "" {
			return ""
		}
	}
	return f[1]
}

// DeliveryError wraps an error with permanent vs transient delivery semantics.
type DeliveryError struct {
	Err       error
	Permanent bool
}

func (e *DeliveryError) Error() string { return e.Err.Error() }
func (e *DeliveryError) Unwrap() error { return e.Err }

// DeliveryPermanent reports whether the worker should stop retrying the recipient.
func (e *DeliveryError) DeliveryPermanent() bool { return e.Permanent }

// WrapDNS wraps a DNS lookup error with delivery permanent/transient semantics.
func WrapDNS(err error) error {
	if err == nil {
		return nil
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return &DeliveryError{Err: err, Permanent: true}
	}
	return &DeliveryError{Err: err, Permanent: false}
}

// deliveryPermanent reports whether err is a final delivery failure for one recipient.
func deliveryPermanent(err error) bool {
	type permanent interface {
		error
		DeliveryPermanent() bool
	}
	var p permanent
	if errors.As(err, &p) {
		return p.DeliveryPermanent()
	}
	return false
}

// tlsFailure: the MX failed TLS (STARTTLS refused, handshake failed, or STARTTLS missing under MTA-STS
// enforce). The MX counts as unreachable: the next one is tried and the message stays queued, whatever
// reply code it carries (RFC 8461 5 SHOULD, 5.1 step 2). Each retry looks the policy up again, so
// nothing fails permanently before a new policy has been checked for (RFC 8461 5 MUST).
type tlsFailure struct{ error }

func (e tlsFailure) Unwrap() error         { return e.error }
func (tlsFailure) DeliveryPermanent() bool { return false }

// hostFailure: the server refused the session in its greeting, or the connection was lost, or went
// silent, before any of the message was sent. The MX counts as unreachable (RFC 5321 5.1): the next one
// is tried, and the failure is temporary even for a 5xx greeting, which judges the session and not the
// message (Postfix's smtp_skip_4xx_greeting and smtp_skip_5xx_greeting, both on). Once some of the message is sent the server may have taken it
// without our reading its reply, and another MX would deliver a second copy: the message waits for the
// next attempt instead, as RFC 5321 4.5.3.2.6 accepts.
type hostFailure struct{ error }

func (e hostFailure) Unwrap() error         { return e.error }
func (hostFailure) DeliveryPermanent() bool { return false }

// connectionLost reports an error of the connection itself, not a reply or a decision of ours.
func connectionLost(err error) bool {
	var ne net.Error
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &ne)
}

// shouldTryNextMX reports whether DeliverRemote should attempt the next MX host.
func shouldTryNextMX(err error) bool {
	var tf tlsFailure
	var hf hostFailure
	if isDialError(err) || errors.As(err, &tf) || errors.As(err, &hf) {
		return true
	}
	var re *ResponseError
	if errors.As(err, &re) && re.Code == 421 {
		return true
	}
	return false
}

func isDialError(err error) bool {
	for err != nil {
		var opErr *net.OpError
		if errors.As(err, &opErr) && opErr.Op == "dial" {
			return true
		}
		err = errors.Unwrap(err)
	}
	return false
}
