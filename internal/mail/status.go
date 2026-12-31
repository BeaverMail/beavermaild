// IMAP STATUS counters for mailboxes.
package mail

import (
	"context"
	"strings"

	"github.com/BeaverMail/beavermaild/internal/storage"
)

// MailboxStatus holds IMAP STATUS counters for one folder.
type MailboxStatus struct {
	Messages    uint32
	Recent      uint32
	Unseen      uint32
	UIDNext     uint32
	UIDValidity uint32
	// HighestModSeq is the mailbox HIGHESTMODSEQ (RFC 7162), as reported on SELECT.
	HighestModSeq uint64
	// Deleted and DeletedStorage count the \Deleted messages and the octets their expunge would
	// free from the quota (RFC 9208 4.1.4).
	Deleted        uint32
	DeletedStorage uint64
	// Size is the sum of the RFC822.SIZE of the messages (RFC 8438 3: never less). The quota counts the
	// stored octets, fewer when a message is stored with LF line ends.
	Size uint64
}

// Status returns requested STATUS fields for mailboxID.
// When fields need no message metadata (statusNeedMessages), only the mailbox index is scanned (no meta load).
func (ib *Inbox) Status(ctx context.Context, accountID, mailboxID uint32, fields []string) (MailboxStatus, error) {
	if err := ib.ensureIMAPUIDBackfill(ctx, accountID, mailboxID); err != nil {
		return MailboxStatus{}, err
	}
	mbox, err := ib.mailboxRecord(ctx, accountID, mailboxID)
	if err != nil {
		return MailboxStatus{}, err
	}
	// A mailbox without a stored HIGHESTMODSEQ (older data) gets it from the messages, as SELECT does.
	if statusNeedMessages(fields) || (statusWants(fields, "HIGHESTMODSEQ") && mbox.HighestModSeq == 0) {
		return ib.statusFromMessages(ctx, accountID, mailboxID, mbox)
	}
	return ib.statusFromIndex(ctx, accountID, mailboxID, mbox)
}

func statusWants(fields []string, item string) bool {
	for _, f := range fields {
		if strings.EqualFold(strings.TrimSpace(f), item) {
			return true
		}
	}
	return false
}

func statusNeedMessages(fields []string) bool {
	for _, f := range fields {
		switch strings.ToUpper(strings.TrimSpace(f)) {
		case "UNSEEN", "RECENT", "DELETED", "DELETED-STORAGE", "SIZE":
			return true
		}
	}
	return false
}

func (ib *Inbox) statusFromIndex(ctx context.Context, accountID, mailboxID uint32, mbox storage.Mailbox) (MailboxStatus, error) {
	var messages uint32
	if mbox.MessageCount > 0 {
		messages = mbox.MessageCount
	} else {
		emailIDs, err := ib.ListMailboxIndexEmailIDs(ctx, accountID, mailboxID)
		if err != nil {
			return MailboxStatus{}, err
		}
		messages = uint32(len(emailIDs))
	}
	uidNext := mbox.UIDNext
	if uidNext == 0 {
		uidNext = 1
	}
	return MailboxStatus{
		Messages:      messages,
		UIDNext:       uidNext,
		UIDValidity:   mbox.UIDValidity,
		HighestModSeq: mbox.HighestModSeq,
	}, nil
}

func (ib *Inbox) statusFromMessages(ctx context.Context, accountID, mailboxID uint32, mbox storage.Mailbox) (MailboxStatus, error) {
	msgs, err := ib.List(ctx, accountID, mailboxID)
	if err != nil {
		return MailboxStatus{}, err
	}
	var unseen, recent, deleted uint32
	var deletedStorage, size uint64
	_, _, highestMod := MailboxSelectState(msgs, mbox.HighestModSeq)
	for _, m := range msgs {
		size += uint64(RFC822Size(m.Meta))
		if m.Meta.Flags&FlagRecent != 0 {
			recent++
		}
		if m.Meta.Flags&FlagSeen == 0 {
			unseen++
		}
		if m.Meta.Flags&FlagDeleted != 0 {
			deleted++
			deletedStorage += uint64(m.Meta.Size) // what addQuota takes back on expunge
		}
	}
	uidNext := mbox.UIDNext
	if uidNext == 0 {
		uidNext = 1
	}
	return MailboxStatus{
		Messages:       uint32(len(msgs)),
		Recent:         recent,
		Unseen:         unseen,
		UIDNext:        uidNext,
		UIDValidity:    mbox.UIDValidity,
		HighestModSeq:  highestMod,
		Deleted:        deleted,
		DeletedStorage: deletedStorage,
		Size:           size,
	}, nil
}
