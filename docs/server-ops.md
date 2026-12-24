# Running the server (operator)

## Logging

`log_level` in `config.json` (or `BEAVER_LOG_LEVEL`): `debug`, `info` (default), `warn`, `error`. Lines go to stderr and, with `log.file`, to a rotating JSON file under `data_dir`.

SMTP lines worth grepping (`grep -E 'smtp (reply|accepted|connect)'`):

| Message | Level | Fields | Meaning |
|---------|-------|--------|---------|
| `smtp accepted` | info | `ip`, `from`, `rcpts`, `size`, `submission`, `tls` | Message accepted (stored locally and/or queued) |
| `smtp reply` | info | `ip`, `cmd`, `from`, `reply`, `submission`, `tls` | Every `4xx`/`5xx` sent to a client: greylist, unknown user, filter verdict, relay denied, failed AUTH |
| `smtp connect` | debug | `ip`, `submission` | New connection |
| `queue rcpt failed` | warn | `queue_id`, `rcpt`, `err` | Outbound attempt failed; retried per `queue.retry_intervals` |

`tls` is the TLS version and cipher suite (`TLS 1.3 TLS_AES_128_GCM_SHA256`) or `none` (RFC 8314 4). `cmd` keeps the argument only for `MAIL` and `RCPT`; `AUTH` arguments (credentials) are never logged.

No `smtp connect` line at all for a sender (with `log_level: debug`) means its mail never reaches Beaver: check DNS MX, firewall, and the sender's bounce.

A panic while serving one session is logged as `smtp session panic` / `imap session panic` with a stack trace; only that session ends.

## Trace headers (RFC 5321 §4.4)

Every accepted message (inbound and submission) gets this hop on top:

```text
Received: from client.example.org (client.example.org [192.0.2.10])
	by mx.example.com (BeaverMail) with ESMTPS id 18e0319b67a8bbd0.1defb.3
	for <user@example.com>
	tls TLS_AES_128_GCM_SHA256 (TLS 1.3); Tue, 20 Oct 2026 12:00:02 +0200
```

`with` is `SMTP` (HELO), `ESMTP`, `ESMTPS` (TLS), `ESMTPA`/`ESMTPSA` (authenticated); `id` is the transaction id also used on the filter wire; `for` appears for a single recipient; `tls` (RFC 8314 4.3) names the cipher suite when the message came over TLS. Copies delivered to a local mailbox also get `Return-Path: <envelope sender>` (any `Return-Path` the message carried is replaced); relayed copies do not. A message already carrying more than 50 `Received` fields is rejected with `554 5.4.6` (mail loop).

## Connection and session limits (SMTP)

| Setting / limit | Default | Effect |
|---|---|---|
| `smtp.max_connections` | 200 per listener (`-1` unlimited) | further connections get `421 4.7.0 Too many connections` |
| `smtp.max_connections_per_ip` | 20 (`-1` unlimited) | port 25 only: concurrent sessions of one IPv4 address or IPv6 /64; more get `421 4.7.0 Too many connections from your address`. Loopback is exempt. **Behind a remote TCP proxy or load balancer** every client has the proxy's address (no PROXY protocol support): set `-1` there |
| MAIL commands per inbound session | 1000 | then `421 4.7.0 Too many transactions` and the session ends |
| MAIL commands that delivered nothing | 10 | same: a MAIL/RSET loop with throwaway sender domains only makes the server query the DNS |
| unknown recipients (when they outnumber good ones) | 10 | `421 4.7.0 Too many invalid recipients` (address harvesting) |
| unrecognized commands | 10 | `421 4.7.0 Too many unrecognized commands` |
| EHLO/HELO commands per inbound session | 10 | `421 4.7.0 Too many EHLO commands`: each one runs an SPF check of its argument |

Each inbound `MAIL FROM` costs DNS work chosen by the sender: the null MX check (5 s timeout) and SPF,
whose record may ask for at most 10 DNS-querying terms (about 110 queries at worst, RFC 7208 4.6.4) within
20 s (`mail_auth.dns_timeout_ms` when larger); the limits above bound it per connection and per address.
SPF reads the name servers from `/etc/resolv.conf` once, at startup: restart after changing it. Null MX answers are cached for an hour;
only well-formed sender domains are checked.

## Connection and session limits (IMAP)

| Limit | Default | Effect |
|---|---|---|
| connections not yet logged in, per IPv4 address or IPv6 /64 | 10 | more get `* BYE [UNAVAILABLE] Too many connections from your address` |
| logged-in sessions of one account from one IPv4 address or IPv6 /64 | 10 (as Dovecot's `mail_max_userip_connections`) | the next login gets `NO [LIMIT] Too many sessions for this user from your address`; the slot frees when a session closes |

Clients that drop connections without LOGOUT (iOS Mail is known for it) hold their slots until the
idle timeout ends them. **Behind a remote TCP proxy or load balancer** every client has the proxy's
address (no PROXY protocol support): the first limit then applies to everyone at once, the second
becomes 10 sessions per account.

## Authentication-Results (RFC 8601)

Inbound mail gets an `Authentication-Results: <smtp.hostname>; ...` field above our `Received`, with
the SPF, DKIM, DMARC and ARC results. Reported domains are checked before they are written (a domain
name, or an IP literal in quotes; anything else is left out), SPF reports the envelope domain only,
ARC only `none`/`pass`/`fail` (any error, DNS included, is `fail`: RFC 8617 5.2.1) with the client
address as `smtp.remote-ip`. `Authentication-Results` fields that already claim to be ours are removed
from every accepted message, submission included, even with mail-auth off, before a filter plugin reads
it: those with our hostname in any form (IDN, quoted), with a hosted domain or a name under it, or with
a domain's mail hostname. So are fields of a version other than 1. Filters and mail clients can trust
the field bearing our name. A gateway of your own in front of this server that reports its results
under a hosted domain loses them: give it a name outside the hosted domains.

## Null MX (RFC 7505)

Mail to a domain that publishes a null MX (`MX 0 .`) fails at the first attempt, without retries; the
DSN carries `Status: 5.1.10`. On port 25 a `MAIL FROM` whose domain publishes a null MX gets
`550 5.7.27 Sender address has null MX`: no bounce could reach it. A DNS error or timeout (5 s) on that
check lets the mail through.

DSN `Status` fields carry the remote server's enhanced code (`550 5.1.1` → `5.1.1`), with the class of
the outcome (a `4xx` reply that ends in a failure at expiry is reported as `5.x.x`).

## Inbound header checks (RFC 5322)

On port 25 a message is refused after the data with `554 5.6.0 Message rejected: <reason> (RFC 5322
3.6)` when its `From` is missing, repeated, unparsable or holds more than one mailbox, or when a field
that may appear once (`Date`, `Subject`, `To`, `Message-ID`, …) is repeated. DMARC cannot evaluate
such a `From`, and mail clients each read it their own way, so the domain they show may be one no
check ever saw (RFC 9989 11.5); a repeated field lets a signed message show an unsigned value
(RFC 6376 8.15). The check runs with mail-auth off too. The obsolete form with white space before the
colon (`From : …`, RFC 5322 4.5) counts as the field itself.

## MIME limits (IMAP)

BODYSTRUCTURE, `BODY[n]` and `BINARY[n]` read a message's MIME structure down to 100 levels and up to
10000 parts (Dovecot's limits). A multipart or `message/rfc822` part past either limit is shown as one
`application/octet-stream` leaf; past the part limit, the rest of a multipart stays in its last part,
so no byte is lost. A multipart with no close delimiter ends at the end of its body (RFC 2046 5.1.2).
The antispam plugin reads the same structure.

## Address matching (RFC 6531, RFC 6532 3.1)

Every address is matched in one canonical form, for login, delivery, aliases, the submission sender
checks and the admin API: the domain in A-label (`bücher.example` is `xn--bcher-kva.example`), the
local part in NFC with each letter case-folded (`Sam`, `ſam` and `SAM` are one mailbox, as are `café`
composed and decomposed). Two accounts or aliases can never differ only in that way. ASCII names
match case-insensitively, as before.

Names stored by an older version are moved to the canonical form at the first start. If the
canonical form is already taken by another account or alias (`ſue` next to `sue`), the old one is
renamed `<canonical>.legacy-<account id>` (`sue.legacy-901`; aliases `.legacy-alias-<n>`) and the start
logs `directory: name renamed, its canonical form (RFC 6532 3.1) belongs to another account or alias`
with both names. The renamed record works like any other: rename it in your tooling, or delete it
by its new name. Do not delete by the old spelling: it now names the other account.

The submission envelope sender is always the account address in this form, whatever spelling of
it the client wrote in `MAIL FROM`.

## Submission header fixes (RFC 6409 §8)

On authenticated submission (`:587`/`:465`) a missing or malformed `Message-ID` is added or
replaced (`<random@smtp.hostname>`, §8.3) and a missing or unparsable `Date` is set to the
current time (§8.2). This runs before the antispam filter, so scripts and minimal clients that
omit these fields are not scored for it. `Bcc` fields are removed, so no recipient sees the blind
ones (RFC 5322 3.6.3). Other header fields are left as sent.

A submission that is not valid RFC 5322 mail is refused after the data with `554 5.6.0 Message
rejected: <reason>` (§8, §4.2): no `From` or more than one, a field that may appear once repeated
(`Date`, `Subject`, `To`, …), several `From` mailboxes without `Sender`, an unparsable address field,
or an address whose domain is not fully qualified (hosted domains excepted). Recipients get the same
check in the envelope: a malformed domain gets `501 5.1.3`, a single-label domain `554 5.1.2`. A
`MAIL FROM` the account may not use gets `550 5.7.1` (§6.1).

The header must name the account too: every `From` mailbox, `Sender` and the topmost `Resent-From`
must be the authenticated address, otherwise `550 5.7.1 Message rejected: <field> is not an address
of the authenticated account` (§6.3). Beaver signs submissions with the domain's DKIM key, so without
this check an account could send signed mail as another tenant or any other domain. A mail client's
"Redirect" (a `Resent-From` over the original `From`) is refused too, as it looks the same as a
spoof: forward the message inline or as an attachment instead.

## Queue history

`queue.keep_completed` (default `7d`, `"0"` deletes at once) keeps delivered and failed entries in the admin UI Completed tab and in `beaver queue list -all`. Each recipient shows `last_diag`: the last error, or the accepting server's reply once delivered (e.g. `mx.example.org:25: 250 2.0.0 OK ...`).

## Shutdown and restart

On `SIGTERM`/`SIGINT` Beaver stops accepting connections, then:

- IMAP sessions (including IDLE) get `* BYE [UNAVAILABLE] Server shutting down`;
- SMTP sessions waiting for a command get `421 4.3.2 <hostname> Service shutting down`;
- a command already running completes first, then the TLS connection closes with `close_notify`;
- outbound deliveries in progress are cut and tried again after the restart, except that a server which has the message gets up to 5 s to answer, so it does not get it twice.

Sessions get up to 5 s; the process exits after at most ~7 s. Clients see an orderly close and can reconnect silently. A `DATA` transfer cut by shutdown gets no `250`, so the sender retries; no mail is lost.

With systemd, keep `TimeoutStopSec` at 10 s or more so the drain is not cut short. To bind ports below 1024 as a non-root user, add `AmbientCapabilities=CAP_NET_BIND_SERVICE`.

## systemd

[`contrib/systemd/beavermail.service`](../contrib/systemd/beavermail.service) is a ready example: dedicated `beavermail` user, `CAP_NET_BIND_SERVICE` for low ports, `Restart=on-failure` (Beaver exits non-zero when a listener fails), `TimeoutStopSec=15s` for the drain, and a sandbox where only `/var/lib/beavermail` is writable. Install steps are in the file header. Plugins run from `<data_dir>/plugins` under the same sandbox (Unix sockets in `<data_dir>/run/plugins`). Plugin-only config changes need no restart: `beaver filter reload`.
