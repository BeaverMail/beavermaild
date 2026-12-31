// IMAP protocol hardening: tag and mailbox name validation.
package imap

import (
	"errors"
	"fmt"

	"github.com/BeaverMail/beavermaild/internal/mail"
)

// validIMAPTag reports whether tag is free of CTL and safe to echo in tagged responses.
func validIMAPTag(tag string) bool {
	if tag == "" || len(tag) > 256 {
		return false
	}
	for i := 0; i < len(tag); i++ {
		b := tag[i]
		if b < 32 || b == 127 {
			return false
		}
	}
	return true
}

func (s *session) rejectBadTag() error {
	_, err := fmt.Fprintf(s.conn, "* BAD invalid tag\r\n")
	return err
}

var errMailboxSyntax = errors.New("imap: mailbox name syntax")

// mailboxNameFromArg parses an argument that is a mailbox name and nothing else (RFC 3501 9): of an
// unquoted "Old Mail" only "Old" was taken, and DELETE removed that folder.
func mailboxNameFromArg(arg string) (string, error) {
	name, ok := onlyAString(arg)
	if !ok {
		return "", errMailboxSyntax
	}
	if err := mail.ValidateMailboxName(name); err != nil {
		return "", err
	}
	return name, nil
}
