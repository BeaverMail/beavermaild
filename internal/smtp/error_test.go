package smtp

import (
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
)

func TestWrapDNSPermanent(t *testing.T) {
	t.Parallel()
	err := WrapDNS(&net.DNSError{IsNotFound: true, Err: "no such host", Name: "invalid.invalid"})
	var de *DeliveryError
	if !errors.As(err, &de) || !de.Permanent {
		t.Fatalf("got %#v", err)
	}
	if !deliveryPermanent(err) {
		t.Fatal("expected permanent")
	}
}

func TestWrapDNSTemporary(t *testing.T) {
	t.Parallel()
	err := WrapDNS(fmt.Errorf("lookup timeout"))
	var de *DeliveryError
	if !errors.As(err, &de) || de.Permanent {
		t.Fatalf("got %#v", err)
	}
	if deliveryPermanent(err) {
		t.Fatal("expected transient")
	}
}

func TestShouldTryNextMX(t *testing.T) {
	t.Parallel()
	dialErr := fmt.Errorf("smtp client dial: %w", &net.OpError{Op: "dial", Err: errors.New("refused")})
	if !shouldTryNextMX(dialErr) {
		t.Fatal("dial should try next mx")
	}
	// A silent MX: the read times out (5 minutes, so not waited for here).
	silent := &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}
	if !connectionLost(silent) || !shouldTryNextMX(hostFailure{silent}) || shouldTryNextMX(silent) {
		t.Fatal("a timeout before the message should try next mx, after it should not")
	}
	if connectionLost(&ResponseError{Code: 451}) || connectionLost(&DeliveryError{Err: errors.New("x")}) || connectionLost(nil) {
		t.Fatal("a reply or a refusal of ours is no lost connection")
	}
	if shouldTryNextMX(&ResponseError{Code: 550, Line: "550 user unknown"}) {
		t.Fatal("550 should not try next mx")
	}
	if !shouldTryNextMX(&ResponseError{Code: 421, Line: "421 closing"}) {
		t.Fatal("421 should try next mx")
	}
	if shouldTryNextMX(&ResponseError{Code: 451, Line: "451 try later"}) {
		t.Fatal("451 should not try next mx")
	}
}

func TestResponseErrorDeliveryPermanent(t *testing.T) {
	t.Parallel()
	if !deliveryPermanent(&ResponseError{Code: 550, Line: "550 nope"}) {
		t.Fatal("550 permanent")
	}
	if deliveryPermanent(&ResponseError{Code: 451, Line: "451 later"}) {
		t.Fatal("451 transient")
	}
}

// RFC 4954 14: refusing AUTH to an unverified relay is a configuration problem the operator fixes;
// the message stays queued meanwhile, it does not bounce.
func TestAuthUnverifiedIsTransient(t *testing.T) {
	if deliveryPermanent(errAuthUnverified) || deliveryPermanent(errPlainAuth) {
		t.Fatal("credential refusals must leave the message queued")
	}
}
