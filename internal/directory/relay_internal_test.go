package directory

import (
	"testing"

	"github.com/BeaverMail/beavermaild/internal/storage"
)

// A relay stored before relays were checked does not block the other settings, and is checked when changed.
func TestUpdateDomainKeepsOldRelay(t *testing.T) {
	t.Parallel()
	dom := storage.Domain{RelayHost: "smtp.example.com", RelayUser: "u", RelayPassword: "p"}
	if err := applyRelay(&dom, DomainCreateOpts{RelayHost: "smtp.example.com", RelayUser: "u"}, true); err != nil || dom.RelayPassword != "p" {
		t.Errorf("unchanged: %v, password %q", err, dom.RelayPassword)
	}
	changed := dom
	if applyRelay(&changed, DomainCreateOpts{RelayHost: "smtp.example.com", RelayUser: "u2"}, true) == nil {
		t.Error("changed and still without a port: accepted")
	}
	noPassword := storage.Domain{RelayHost: "smtp.example.com:587", RelayUser: "u"}
	if err := applyRelay(&noPassword, DomainCreateOpts{RelayHost: "smtp.example.com:587", RelayUser: "u"}, true); err != nil {
		t.Errorf("user without password, unchanged: %v", err)
	}
	if err := applyRelay(&dom, DomainCreateOpts{RelayHost: "smtp.example.com:587", RelayUser: "u", RelayStartTLS: true}, true); err != nil || dom.RelayPassword != "p" {
		t.Errorf("port added: %v, password %q", err, dom.RelayPassword)
	}
}
