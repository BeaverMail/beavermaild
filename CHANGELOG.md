# Changelog

## Unreleased

**Check before upgrading:**

- **Global relay** (`smtp.relay`): the server does not start if it is not `host:port`, or if it has a user and
  password without `relay_starttls` (port 465 and loopback excepted). No mail could leave with such settings.
- **Relay on port 465**: always TLS from the first byte now. A relay that speaks clear text or STARTTLS on that
  port must be set on another port.
- **Relay of a tenant**: a short name (`relay:25`) is no longer completed with the `search` domains of
  `/etc/resolv.conf`: write the full name. `smtp.outbound_allow_private` keeps the old behaviour.
- **API clients that set the relay of a domain** now get `400` for a user and password without
  `"relay_starttls": true` (off by default; port 465 and loopback excepted), a new `relay_host` without the
  password again, or a user without a password. Relays already stored are checked only when changed.

- IMAP `LIST-STATUS` (RFC 5819): `LIST "" "*" RETURN (STATUS (MESSAGES UNSEEN))` lists the folders with their
  counters in one command, instead of one `STATUS` for each folder.
- IMAP `STATUS=SIZE` (RFC 8438): `STATUS` and `LIST-STATUS` give the size of a folder. It is the sum of
  `RFC822.SIZE`; the quota can count a little less, for messages stored with LF line ends.
- IMAP: `DELETE Old Mail`, a name with a space sent without quotes, deleted the folder `Old`. Text after the name
  is now a syntax error (`BAD`, nothing is changed), also in `CREATE`, `SELECT`, `EXAMINE`, `SUBSCRIBE` and
  `UNSUBSCRIBE`.
- IMAP `SELECT` and `EXAMINE`: a folder such as `Mail (old)`, its name sent as a literal, was refused with `BAD`.
- IMAP `SELECT` and `EXAMINE`: with an empty or invalid name, or a syntax error, they left the previous folder open,
  and a `STORE` or `EXPUNGE` sent next removed its messages. A refused `SELECT` now closes it (RFC 3501 6.3.1).
- IMAP `STATUS`: an item asked more than once is answered once. A folder that cannot be read, or was deleted
  meanwhile, gets `NO` instead of a closed connection.
- Security (relay of a domain): changing `relay_host` without the password kept the stored one, so an admin of the
  tenant, or whoever had their key, could point the relay to a server of their own and read it. The password now
  stays with its host: a new host needs it again, or the change gets `400`.
- Relays on port 465 work: the server waited five minutes for a greeting in clear, and nothing was delivered.
- A relay that cannot work (no port, a URL, an impossible name, a user without a password, credentials without
  TLS) is refused when it is set, instead of leaving the mail in the queue until it expires, or returning it.
  A `smtp.relay_user` without a password logs a warning at startup.
- Removing the relay of a domain (`"relay_host": ""`) removes its user too: it stayed stored for the next relay.
- Web panel: STARTTLS turned off on a domain's relay was shown as on, and turned on again at the next save.
- Security (DKIM): `go-msgauth` 0.7.2 refuses RSA keys over 8192 bits, which cost the CPU of the server that
  verifies them and which any sender can publish, and no longer leaks memory when a message cannot be read.
- Dependencies updated: `golang.org/x/net` 0.65 (GO-2026-7051; long names were already refused before the
  affected code), `x/crypto`, `x/text`, `miekg/dns`, `lz4` and `sqlite`, with the `libc` version it asks for;
  the web panel's build tools and Svelte, with their security fixes.

## 0.6.1

Fixes the outbound queue: any user with an account could stop all outbound mail for up to 3 days, and in
some cases a message went out more than once. It also closes the way a tenant's relay had into the
server's internal network. Upgrading is recommended to everyone on 0.5.0 or 0.6.0.

**Check before upgrading:**

- **Relay of a tenant** (`relay_host` of a domain outside the default tenant) on an internal address, or on
  this server, is refused: its mail stays queued, with the reason in the log, and is returned when the
  queue lifetime ends. `smtp.outbound_allow_private` allows it, for every tenant and for MX delivery too.
  The global relay (`smtp.relay`) and the domains of the default tenant are unchanged.

### Security

- Security (outbound queue): messages waiting for their retry, or held, took delivery slots at every pass,
  oldest first. 16 of them (4 to one domain) stopped all newer outbound mail (to that domain) until they
  were delivered, expired after 3 days, or were released; anyone with an account could cause it by writing
  to servers that do not answer. They no longer take a slot.
- Security (outbound queue): a message that could not be read or signed was tried again at every pass, and
  16 of them stopped all outbound mail in the same way. With DKIM on, messages made of a header only were
  enough. Such a failure now waits for its retry time like any other, and a message with a header only is
  signed and sent.
- Security (outbound queue, multi-tenant): a domain's relay counts as one destination (4 slots of 16), and
  a tenant other than the default one holds at most 8. One relay that never answered took all 16 and
  stopped everyone's mail.
- Security (SSRF, multi-tenant): the relay of a domain (`relay_host`), which a tenant admin sets, no longer
  reaches loopback, private or other internal addresses, nor the public ones of the server itself. It could
  use an internal mail server that trusts this host, and read what other internal services answer in the
  delay notification. An address written as such gets `400`; a name that resolves to one is refused when
  connecting.

### Fixes

- Fix (outbound queue): with a store that could not be written (disk full), a message went out again at every
  pass, one copy per second, and so did the notice of an expired one. The attempt is now stored before
  sending: nothing is sent when it cannot be. After a crash, a message that was being sent is tried again
  at its next retry time, not at once.
- Fix (restart): a stop sent a message again to recipients who already had it, when others of the same
  message were still being tried, or when the stop came before the server's final answer. Each outcome is
  now stored at once, and a server that has the message gets up to 5 s to answer.
- Fix (outbound queue): a message whose delivery ended while the worker was reading the queue went out a
  second time: rare, more often the longer the queue.
- Fix (outbound queue): hold and cancel given while a message was being delivered were lost when that attempt
  failed for now: the message went out at the next one, although the API had answered `ok`. Retry or hold
  given as a delivery ended sent it twice. They now stand, retry included, and hold and cancel stop the
  recipients still to try.
- Fix (delivery test): `POST /delivery/test` refuses the internal addresses MX delivery refuses.

## 0.6.0

A security release: tenants are isolated from one another (certificates, sender addresses), mail sent
by anyone can no longer exhaust the server in the ways listed below, and delivery to MX hosts is more
robust. Upgrading is recommended to everyone, above all to servers that host several customers.

**Check before upgrading:**

- **Sending as another address** is refused (`550 5.7.1`): `From`, `Sender` and the topmost `Resent-From`
  must be the authenticated account. This stops scripts that submit for other addresses, and the
  "Redirect" of mail clients.
- **Relay credentials** with `smtp.outbound_tls_insecure_skip_verify`: for the global relay the server
  does not start, for a per-domain one mail stays queued. Give the relay a certificate the system trust
  store verifies (relays on loopback are unchanged).
- **Tenant certificates** for one of the server's own names (`tls.acme_hosts`, or covered by
  `tls.cert_file`) are no longer served, unless the tenant is the default one. After the upgrade look for
  `domain certificate not used` in the log.
- **`Authentication-Results` from your own gateway** in front of this server are removed when they bear a
  hosted domain, a name under it or a mail hostname: give the gateway another name.
- **Account names** move to one canonical form at the first start. One whose canonical form is taken is
  renamed `<canonical>.legacy-<id>` and logged. Back up the data directory first.

### Security

- Security (TLS, multi-tenant): a tenant admin could give a domain the server's own mail hostname, or
  another tenant's, with a certificate of its own, which was then served to everyone: all mail clients
  refused the connection. `ssl_mode` `custom` and `acme` now get `409` for such a name, and a name under
  a hosted domain belongs to that domain's tenant. Sharing one with `ssl_mode: none` works as before.
- Security (ACME, multi-tenant): a domain set to another tenant's mail hostname stopped the renewal of
  its certificate, and leaving the name did not restore it.
- Security (IMAP, RFC 8314 4.1): `LOGIN` with a literal on a connection without TLS is refused before the
  server asks for the literal, so the password is not sent in clear.
- TLS certificates (RFC 8314 4.4): the API refuses a certificate that is expired or not valid for
  `mail_hostname`, and the server logs, at startup and daily, those expired or about to expire.
- Security (outbound DNS): MX, address and TXT (DKIM, DMARC, ARC, MTA-STS, ASN, DNSBL) lookups ask for
  the exact name, never with the `search` suffixes of `/etc/resolv.conf`. Where that domain has a
  wildcard, mail for a domain without MX, or that does not exist, went to its host. The relay name
  (`smtp.relay`) still uses the list.
- Security (outbound queue): one attempt tries at most 5 MX hosts and starts no new one after 10
  minutes (a domain could list thousands of slow ones), and our own notifications hold at most 8 of the
  16 outbound slots: anyone could point them at slow servers and stop users' mail.
- Security (RFC 8601 5): forged `Authentication-Results` fields are removed also when they write our
  hostname in another form (`"mx\.example.net"`, full width, U-label of an IDN hostname), when they
  bear a hosted domain, a name under it or a domain's mail hostname, and when their version is not 1.
  Filter plugins get the message without them (they were removed after the filter).
- Security (outbound, SSRF): MX delivery, MTA-STS and CRL fetches also refuse special-purpose networks
  (`192.0.0.0/24`, where a cloud metadata service sits, `0.0.0.0/8`, `198.18.0.0/15`, `240.0.0.0/4`,
  `::/96`, `fec0::/10`) and NAT64 or 6to4 addresses carrying an internal IPv4 one.
  `smtp.outbound_allow_private` allows them for MX and MTA-STS, as it does private networks.
- Security (MTA-STS, RFC 8461): the connection to a policy or CRL host is closed after each fetch (it
  stayed open until that host closed it, one per domain contacted), response headers are limited to
  16 KB, and a policy with more than 8 KB of `mx` names is ignored: 1000 oversized ones made a 61 MiB
  cache file, rewritten at every new policy.
- Security (DMARC/TLS-RPT reports, RFC 9990 8.1): reports are read one record at a time and kept only
  as a summary. Before, every record was kept: 1000 reports of 143 KiB each (100k records apiece,
  sendable by anyone to `dmarc-reports@`) made one listing of the domain's reports need about 17 GB,
  enough to kill the server. At most two reports are parsed at once. In the API, `spoofing.source_ips`
  and `mx_failures` hold at most 100 values, with `source_ips_truncated` / `mx_failures_truncated`
  when cut. Parse problems are kept to 10 of at most 200 bytes each (they quote the report), and a
  content type longer than RFC 6838 allows is not stored. Existing reports are summarized again from
  the raw message on first listing.
- Security (IDN, CVE-2026-87081 class): domain names longer than a DNS name can hold (over 1012 bytes
  of UTF-8) are no longer converted to A-labels. Punycode is quadratic in the label: a header From
  with a huge non-ASCII domain on port 25 cost seconds of CPU per message (48 KB: 1 s).
- Security (addresses, RFC 6531 / RFC 6532 3.1): one canonical form for every address (A-label domain,
  NFC local part with each letter case-folded), used for storage, lookup and every identity check.
  Before, the directory used lower case and the submission checks Unicode case folding, which
  disagree on letters such as `ſ`/`s` and `µ`/`μ`: the account `ſam` could send as the account `sam`.
  Accounts on an IDN domain were refused (`550 5.7.1`) when the client wrote the domain in U-label.
  Names stored by older versions move to the canonical form at start; one whose canonical form is
  already taken is renamed `<canonical>.legacy-<id>` and logged (see `docs/server-ops.md`). The
  submission envelope sender is the account address, not the client's spelling of it.
- Security (SMTP submission, RFC 6409 6.3): the header `From` (every mailbox), `Sender` and the
  topmost `Resent-From` must be the authenticated account, otherwise `550 5.7.1` after the data.
  Before, an account could send mail signed with its domain's key as another tenant's address or any
  other domain.
- Security (SMTP submission, RFC 5322 3.6.3): `Bcc` fields are removed from submitted messages; before,
  a client that left them in exposed the blind recipients to everyone (CVE-2008-7281 class).
- Security (SMTP relay, RFC 4954 14): relay credentials are no longer sent to a relay whose
  certificate was not verified. With `smtp.outbound_tls_insecure_skip_verify`, `relay_user` and
  `relay_password` (global, and every per-domain relay, which inherited the setting) went to whatever
  answered the TLS handshake, so to anyone on the path. A private CA goes in the system trust store
  (see `docs/tls-ops.md`).
- Security (SMTP): a recipient repeated in one transaction is taken once, as Postfix's duplicate
  filter does. 1000 RCPT of one address queued 1000 copies (and as many success DSNs) of a message
  the send limit counts once. The match is exact on the local part, which is case-sensitive
  (`Bob@` and `bob@` stay two recipients); the first RCPT's NOTIFY and ORCPT parameters win.
- Security (SMTP 465): the implicit TLS handshake now completes before the PTR and ASN lookups and
  the connect filter, so a client that opens the port and never finishes TLS costs none of them.
- Security (SMTP): at most 20 error replies (4xx/5xx) between accepted messages, as Postfix's
  `smtpd_hard_error_limit`; the next one is followed by 421 and the session ends. A client looping
  on refused commands (RCPT or DATA without MAIL, MAIL without AUTH) kept a connection open
  forever. The 452 for too many recipients counts only past 1000 of them, as Postfix's
  `smtpd_recipient_overshoot_limit`: a client sends the rest in a new transaction (RFC 5321
  4.5.3.1.10). An inbound message greylisted for over 20 recipients now has its session closed at
  the 21st; the sender retries as it does for any 4xx.
- Security (SMTP): at most 100 commands other than MAIL, RCPT, DATA, BDAT, QUIT and AUTH (NOOP,
  RSET, HELP, VRFY, EHLO...) between accepted messages, as Postfix's `smtpd_junk_command_limit`;
  the 101st gets 421 and the session ends. A NOOP every few minutes kept a connection open
  forever, and VRFY loops cost directory lookups.
- Security (SMTP 465, IMAP 993): a client that opens an implicit TLS connection and never sends
  its TLS hello is now cut off by the read timeout. The handshake had no deadline, so such
  connections stayed open forever and a few hundred of them filled the listener's connection cap
  (submission has no per-IP cap).
- Security (SMTP, RFC 2920): a pipelined command group is no longer read ahead in full. A client
  that kept its group open (every TCP segment cut mid-line) made the server hold every command in
  memory, about 13 times what it sent (200 MiB of NOOP, 2.6 GiB). Commands now run as they are
  read, and the replies held for a group are bounded.
- Security (SMTP): `smtp.read_timeout` (default 5 minutes) now also bounds each reply write. A
  client that pipelined commands and never read the replies held its session forever.
- Security (MIME, DKIM, ARC, antispam): a header field folded over many lines no longer costs
  quadratic time. Each continuation line copied the whole field: a MIME part header, as large as
  the message, could take minutes of CPU on every IMAP BODYSTRUCTURE and antispam scan; DKIM
  verification (go-msgauth v0.7.1+), ARC and the antispam header parser took seconds per message. Any
  sender could trigger them.
- Security (DKIM, RFC 6376 8.13): a DKIM key record over 2048 octets (an 8192-bit RSA key with every
  tag fits) is a permanent error. The RSA modulus had no bound, and its verification cost grows
  with it (40 ms per signature at 131072 bits, 8 signatures per message).
- Security (IMAP, before login): the lines between the literals of one command now count toward
  its limit (8 KiB before login, 64 KiB after). Empty literals each followed by a long line let an
  anonymous client make the server hold one command of any size (22 MB in a test, then more), and
  every line copied the whole command again.

### Fixes and changes

- Fix (ACME): a `tls.acme_hosts` name written with non-ASCII letters gets its certificate.
- Fix: the certificate of a deleted domain is no longer served until the next change or restart.
- Fix (MX): when an MX host drops the connection or goes silent before any of the message is sent, the
  next one is tried in the same attempt. Before, the backup was tried only after a refused connection
  or a `421`, and mail waited for the primary. After the message is sent no other host is tried, so it
  is never delivered twice. A host that refuses the session in its greeting is skipped too, and a `5xx`
  there keeps the message queued instead of bouncing it at once (as Postfix does). The log and the
  notification name the server that dropped the connection, instead of just `EOF`.
- Fix (MX): one invalid name among the MX records of a domain no longer keeps its mail queued until it
  expires: the valid ones are used.
- Fix (DSN, RFC 3461 5.2.7.1): `NOTIFY=SUCCESS` to an alias of several mailboxes sends one "delivered"
  notification, not one per mailbox.
- Fix (local delivery, RFC 5321 4.2.5): a full mailbox is refused at RCPT with `452 4.2.2`, for that
  recipient only (with `SIZE`, the declared size must fit); the other recipients get the message. A
  declared size over the whole quota gets `552 5.2.3` (RFC 1870 6.4). Before, everyone was refused at
  the end of DATA, while the mailboxes checked first kept their copy, delivered twice when the client
  retried. Without `SIZE` that is still when an overflow is found, now before any copy is stored. The
  copies of one message count together against the tenant's storage cap.
- Fix (SMTP submission, RFC 5321 2.2.1): AUTH before EHLO, after HELO, or after STARTTLS without a
  new EHLO gets `503 5.5.1`: AUTH exists only once an EHLO reply has listed it. `AUTH` with no
  mechanism gets `501 5.5.4` instead of `504`.
- SMTP: `smtp.outbound_ip_family` (`"ipv4"` or `"ipv6"`, empty = both) keeps outbound delivery (MX,
  relay and probe) on one IP family. With `"ipv4"`, a server whose IPv6 /64 is shared and
  blocklisted as a whole (Spamhaus CSS/XBL) stops sending from it; IPv6-only MX hosts are skipped as
  a temporary failure.
- Fix (SMTP, RFC 5321 3.1): a plugin refusing a client at the `connect` phase now gets `554` in
  place of the `220` greeting, and the server answers `503` to every command until `QUIT` (at most
  20, then 421). Before, the greeting was `220` followed by the eom-phase reply (`550`, `451`, even
  `250` for `discard`) and a close. `tempfail` and `discard` at `connect` now send `421` and close.
  The connect filter, with its PTR and ASN lookups, runs before the greeting.
- Fix (SMTP, RFC 5321 4.1.1.4, 4.1.1.5): `DATA` and `RSET` with an argument get `501`. `DATA x`
  started the message, so the commands after it became message text.
- Fix (SMTP, RFC 5321 4.1.1.1): EHLO/HELO with a control character (NUL, TAB...) in its argument
  gets `501`; it reached the SPF lookup, the logs and the filters.
- Fix (SMTP, RFC 5321 7.3): with `smtp.vrfy_enabled`, VRFY verifies aliases and the catch-all as
  RCPT accepts them; it answered `550` for them.
- Fix (SMTP, RFC 2920 3.2 (7)): held replies go out as soon as no whole command line is buffered;
  before, a partial line in the buffer kept them back while the server waited for the rest.
- Fix (SMTP, RFC 2045 / RFC 3030 / RFC 6152): a NUL octet in a message is refused (554 5.6.0), by
  DATA and BDAT: it is binary content, which needs BINARYMIME (not offered). The client never
  sends one: such a message (stored with IMAP APPEND) fails for good with a DSN (5.6.0), and
  notifications never copy it.
- Fix (SMTP MAIL, RFC 6152 / RFC 5321 4.1.1.11): BODY= with no value is refused with 501 (it was
  taken as 7BIT), and a known parameter without its value (BODY, SIZE, RET, ENVID, AUTH) gets 501
  instead of 555.

## 0.5.0

- Fix (SMTP BDAT, RFC 3030 / RFC 5321 4.5.3.1.6): lines over 998 octets are refused with the 552
  DATA gives (before, BDAT accepted and relayed them). The rest of the chunk is dropped and the
  session goes on.
- Fix (outbound): a message with a line over 998 octets (received before this release, or stored
  with IMAP APPEND) is never sent as is: the delivery fails for good with a DSN (5.6.0), as Exim's
  message_linelength_limit does.
- Fix (DSN): notifications always fit SMTP lines. The remote reply quoted in them is cut at 900
  octets (the full reply stays in the log and the queue), and an original with over-long lines is
  returned as its header only, in base64 when the header itself has one.
- Fix (SMTP BDAT): the chunk size takes digits only (BDAT +5 was accepted), and a message sent in
  many small chunks no longer allocates a 32 KB buffer per chunk.
- Fix (domain names): a name that is not valid UTF-8 (for example a HELO argument with stray 8-bit
  bytes) is no longer passed to IDNA. Depending on the Go release it was refused or turned into a
  made-up A-label; it now stays as it is, with ASCII letters lowercased.
- Security (outbound queue): queued messages are sent as a stream from the store. DKIM signing,
  the CRLF conversion and DATA/BDAT no longer load the message: a 10 MB message took about 38 MB
  per delivery (16 at once), now a fixed 3 MB whatever its size.
- Change (DSN, RFC 3461 6.2): a failure notification returns the whole message only up to 50 000
  octets, even with RET=FULL; a larger message is returned as its header only, as Postfix does.
- Security (SMTP, RFC 1870): incoming messages are received to disk instead of memory. Only the
  header block is held (up to 1 MiB; a larger one is refused with 552, as Exim does), and every
  check and added field works on it; the body goes from the spool file to the filter, the store
  (one blob for all local recipients), the queue and the report store as a stream. A 9.7 MB
  message raised the heap by about 40 MB, now by almost nothing, and a slow client can no longer
  hold the message limit in memory per connection. A spool that cannot be written answers 451.
- Security (SMTP client): replies from a remote server are bounded (4096 octets a line, 100 lines a
  reply). A hostile MX could make the server hold an endless greeting or EHLO reply in memory.
- Fix (ARC, RFC 8617 / RFC 6376): relaxed canonicalization works on octets, so messages with 8-bit
  text (Latin-1 bodies or headers) no longer fail ARC verification; the message is hashed as a
  stream instead of read whole.
- Security (login, RFC 3501 11.2): a successful login no longer clears the failed attempts made
  from the same address under other user names, so signing in to one's own account between
  guesses no longer gives unlimited guesses at another (IMAP, SMTP AUTH and the web login share the
  limiter). IPv6 clients are counted per /64, and expired counters are dropped.
- Security (IMAP SEARCH): text keys are folded once per command instead of once per message and
  header field, so a long key no longer multiplies the cost by the number of messages (a 60 KB TEXT
  key over 2000 messages: 2.4 s, now 0.08 s). TEXT and BODY scan with reused buffers: the same
  search allocated 550 MB, now 38 MB, about what a short key costs.
- Fix (IMAP): a command line past 64 KiB ends the connection with BYE [TOOBIG]
  instead of a reset with no reply.
- Fix (IMAP SEARCH/SORT, RFC 5255 / RFC 5051): the server now advertises I18NLEVEL=1. SEARCH
  compares text with i;unicode-casemap, as SORT already did ("Ｆull" matches "FULL", "cafe"
  matches "café"), and converts each body part from its declared charset (an ISO-8859-1 part
  is found by "CAFÉ"). Text in an unknown charset or not valid UTF-8 is compared byte for byte,
  and SORT puts such strings after all the others. SEARCH TEXT and BODY read the message once and
  match decoded text only (raw base64 no longer matches). A long run of characters with large
  decompositions no longer stops the search before the end of the text.
- Fix (IMAP UIDBATCHES, RFC 10022): repeating the same UIDBATCHES on a mailbox that has not changed
  by more than half a batch is refused with NO [LIMIT], as the RFC asks of servers; other batch
  sizes and batch ranges stay allowed. Numbers past 32 bits are BAD in UIDBATCHES, ESEARCH PARTIAL
  and IMAP URLs (a URL with UID=4294967297 pointed to message 1).
- Fix (IMAP SORT, RFC 5957 / RFC 5256): DISPLAYFROM, DISPLAYTO, FROM, TO and CC sort on the
  ENVELOPE addresses, as the RFCs require: SORT had a parser of its own and, when it failed (a
  name in windows-1252, trailing junk in the list), sorted on the raw header. Encoded-words in any
  WHATWG charset are now decoded, so SORT, SEARCH and ENVELOPE see "Zoë" instead of
  "=?windows-1252?...". A bare name without a domain ("To: d") appears in the ENVELOPE with
  Dovecot's MISSING_DOMAIN host instead of disappearing.
- Fix (IMAP ID, RFC 2971): malformed ID arguments get BAD.
- Fix (IMAP LITERAL+ / UNSELECT, RFC 7888 / RFC 3691): a literal whose octet count is too long to
  parse is refused as too large (BYE, or BAD before the continuation); it was not taken as a
  literal, so the bytes after it were read as commands. UNSELECT with no mailbox selected answers
  BAD, as RFC 3691 says (it was NO).
- Fix (IMAP LIST-EXTENDED, RFC 5258 / RFC 6154 / RFC 2342): a folder that was subscribed, then
  deleted while it still had subfolders, is listed again by LSUB and LIST (SUBSCRIBED) and marked
  \Subscribed by RETURN (SUBSCRIBED); a missing parent of a subscribed name gets CHILDINFO. An empty
  pattern in an extended LIST is ignored. (SPECIAL-USE RECURSIVEMATCH) is BAD, as the grammar says.
  A LIST matches at most 64 distinct patterns, the rest ignored (thousands of patterns took seconds
  of CPU). Commands that take no argument (NOOP, CAPABILITY, NAMESPACE, CHECK, ...) answer BAD to one.
- Fix (IMAP MULTIAPPEND, RFC 3502): a MULTIAPPEND is stored in one transaction, all or nothing.
  When a later message failed (over quota, say), the earlier ones had been stored and then deleted
  one by one: other sessions saw them come and go, UIDNEXT and HIGHESTMODSEQ moved, and a failed
  undo left them in place. APPEND literals are now streamed to disk as they arrive instead of held
  in memory: announcing a large literal allocated its whole size at once. A synchronizing literal
  over quota is refused before the client sends it.
- Fix (IMAP BINARY, RFC 3516): a FETCH naming a BINARY part many times decodes it once (each item
  decoded it again and held every copy: 200 items on a 2 MiB attachment took about 1 GB), and the
  FETCH item parser is linear in the line. Multipart and message/rfc822 parts are returned as
  stored by BINARY, never decoded. A BINARY fetch that fails with UNKNOWN-CTE no longer sets
  \Seen. A malformed `<origin.count>` (also on BODY) or one on BINARY.SIZE is BAD instead of being
  ignored. NUL in any command line or literal, and literal8 outside APPEND, are BAD.
- Fix (IMAP IDLE, RFC 2177 / RFC 2180): IDLE works without a selected mailbox (it answered NO,
  which also broke NOTIFY clients idling in the authenticated state); a DONE that arrives in two
  pieces no longer gets BAD; a session whose selected mailbox another session deletes gets
  `* BYE` instead of a dropped connection; STORE naming only messages expunged by another session
  answers `NO [EXPUNGEISSUED]` (it was OK, as if the flags had changed); the inactivity logout
  sends `* BYE` first. A warning is logged when `imap.read_timeout` is under the 30 minutes
  RFC 3501 requires.
- Fix (IMAP QUOTA, RFC 9208): QUOTA replies are one list of triplets with only the limited
  resources and STORAGE in KiB (they were bytes, in separate lists, with pairs for unlimited
  resources); GETQUOTAROOT also sends the QUOTA response and answers for a mailbox not created
  yet; GETQUOTA on an unknown root is NO. The server advertises QUOTA=RES-STORAGE and
  QUOTA=RES-MESSAGE and STATUS supports DELETED and DELETED-STORAGE.
- Fix (quota defaults): a mailbox without limits of its own now follows its domain's quota, then the
  server default, at every check. The defaults were copied into the mailbox the first time it was
  used, so changing a domain's quota later had no effect on its existing mailboxes; those copies are
  now ignored and existing mailboxes follow the defaults. `PATCH /accounts/{email}` takes `storage_limit_default` / `messages_limit_default`
  to go back to the defaults, and accounts report `storage_limit_set` / `messages_limit_set`. Plugin
  CLI commands now apply domain quotas too.
- Panel: per-mailbox quota (default, unlimited or custom, for storage and messages) from the
  account row, and the tenant storage quota (admin only) on the Tenants page, which also shows each
  tenant's usage. Account and tenant actions share one row menu that the scrolling table no longer
  clips (it opens over the page, upwards when there is no room below, and works by keyboard).
  Fields left to the server default show its value ("global: 2.00 GB"), read from the new
  `GET /defaults`; the storage unit selector no longer draws its arrow over the unit.
- Fix (IMAP UIDPLUS / MOVE, RFC 4315 / RFC 6851): COPYUID now pairs each source UID with its copy
  when the set is not in ascending order (`COPY 3,1` reported the pairs swapped); UID EXPUNGE also
  removes \Deleted messages this session had not seen yet, and without a UID set it is BAD instead
  of expunging every \Deleted message; COPY over quota gets `NO [OVERQUOTA]` instead of a dropped
  connection. COPY works from a mailbox opened with EXAMINE (only MOVE and expunges need write
  access). FETCH, COPY and MOVE of a message another session expunged answer
  `NO [EXPUNGEISSUED]` (RFC 5530), so clients resync instead of reporting a failure.
- Security (quota): an account's storage and message limits are now checked inside the store
  transaction; concurrent deliveries, APPENDs or COPYs all passed the earlier check and could take
  an account far past its limit (30 messages on a limit of 3 in the test).

- Fix (IMAP CONTEXT, RFC 5267 / RFC 5465 7): message numbers in an updating SEARCH or SORT now mean
  the messages they named when the command arrived: an expunge no longer made the context add the
  message that moved into the range, and a context no longer searches the whole mailbox again on
  every change (`UID n:*` still takes new messages). `RETURN (UPDATE (fetch-att ...))` is accepted
  and sends the new message's FETCH before its ADDTO; CANCELUPDATE needs a selected mailbox.
- Security (IMAP CONTEXT=SORT): an updating SORT keeps each member's sort values and inserts new
  messages by binary search, instead of re-reading every member's header on each delivery.

- Fix (IMAP NOTIFY, RFC 5465): MailboxName events now report the direct parent of a created or
  deleted mailbox too (its `\HasChildren` changes), and a rename is one event for the renamed
  mailbox instead of one more per child. A MessageNew fetch-att list outside SELECTED gets BAD.
- Security (IMAP): at most 10 logged-in sessions per account from one address (IPv6: per /64), as
  Dovecot's `mail_max_userip_connections`; the next login gets `NO [LIMIT]`. One user could
  otherwise take every connection slot, each NOTIFY session also reading the mailbox list once
  a second.

- Fix (IMAP URLAUTH, RFC 4467 / RFC 5524 / RFC 4469): a URL naming a part that does not exist
  returned empty data (and `BODYPARTSTRUCTURE NIL`, invalid syntax) instead of NIL, and CATENATE
  took it as an empty part instead of answering BADURL; `URLFETCH ("url")` returned no data; an
  unknown URLFETCH parameter got BAD. A refused URL now costs the same HMAC as a valid one, so the
  time of a NIL says less about which user or mailbox exists. Regression tests for the Cyrus
  URLAUTH flaws CVE-2026-47085 and CVE-2026-47087 and the PARTIAL overflow class (CVE-2015-8077).

- Fix (IMAP, RFC 7162 / RFC 6851): a MOVE did not raise the source mailbox's mod-sequence, and
  sessions sync only when it changes, so another session with that mailbox open never got the
  EXPUNGE of the moved messages and kept showing them. Such a stale view could also set flags on
  a message now in another mailbox (STORE) or move it out of there (MOVE): a message no longer in
  the selected mailbox is now treated as expunged. EXPUNGE, UID EXPUNGE and MOVE answer with
  `[HIGHESTMODSEQ n]` once CONDSTORE is on; HIGHESTMODSEQ is never 0 (an empty mailbox reported 0,
  which STATUS uses for "no mod-sequences"); `UNCHANGEDSINCE 0` always fails; a conditional
  `STORE .SILENT` returns MODSEQ; UID SEARCH/SORT/THREAD no longer report expunges; ENABLE ignores
  unknown names (RFC 5161) instead of answering BAD.
- Security (IMAP): a long UID set (a 64 KiB command line) cost 0.3 s of CPU per command on a
  mailbox of 100000 messages; resolving it is now linear.

- Fix (SMTPUTF8, RFC 6531): a message received without SMTPUTF8 but with a raw UTF-8 header field
  (often an unencoded attachment name) bounced with 5.6.7 at every next hop that does not offer
  SMTPUTF8. The queue now keeps whether the sender asked for SMTPUTF8 in MAIL: only then, or with a
  UTF-8 envelope address, such a hop gets 5.6.7; legacy messages go on as received over 8BITMIME, as
  Postfix and Exim do. DSN parameters (RFC 3461 5.2.1) now reach MX hosts too: they were passed to
  the relay only; when a first MX offering DSN fails and the next one, without DSN, takes the message,
  the "relayed" notice is still sent.

- Security (DSN, RFC 3461 8 / RFC 6533 7): on port 25 anyone could ask NOTIFY=SUCCESS with a forged
  return path and make the server mail a "delivered" notice, with the message's header fields, to a
  third party. A success DSN now goes only to an authenticated user or to a sender whose SPF passes
  (with mailauth off, port 25 gets none).

- Fix (SMTPUTF8, RFC 6531): envelope addresses with control characters (an ESC sequence, C1
  controls) are refused (501); the HELO name in Received is ASCII (U-label as A-label); VRFY takes
  the SMTPUTF8 parameter and answers 550 5.6.8 for a UTF-8 mailbox without it; `smtp.hostname` in
  U-labels is sent as A-labels in the greeting and EHLO.

- Security (SMTP client): an envelope address with a control character fails for good before the
  client connects, whatever its source: a CR/LF would inject SMTP commands (the class of
  CVE-2026-90467 in aiosmtplib). Every source validates already; this covers future ones.

- Security (IMAP THREAD, RFC 5256): a message whose References field held 20000 ids cost about
  0.25 s of CPU in every THREAD=REFERENCES of its folder (the chain was checked for loops once per
  reference, quadratic); a folder of such messages, which anyone can send, made each THREAD take
  minutes. The chain is now built in linear time, with the same result. Messages citing the bottom of
  a chain a million deep, built by a few large messages, still cost minutes per THREAD: the loop
  check of one message now walks at most 1024 ancestors, and past that the link is not made (the
  message starts its own thread, regrouped by subject). SORT and THREAD compare
  strings with i;unicode-casemap as RFC 5256 7 requires (titlecase, then decomposition): a
  precomposed "É" no longer sorts after "Z", and THREAD groups "Hello" with "Re: HELLO".

- Security (MIME, RFC 2045/2046): a message of 32 MiB made of empty MIME parts (4.8 million of them)
  cost 251 MB, 5 s and 22 GB of allocations on every IMAP FETCH BODYSTRUCTURE, and anyone could
  deliver it. One MIME parser, new public package `mimetree`, now serves IMAP (BODYSTRUCTURE,
  `BODY[n]`, `BINARY`) and the antispam plugin, with Dovecot's limits: 100 levels, 10000 parts.
  The plugin had its own parser and missed content clients display: parts past depth 8 or after
  part 256, attached `message/rfc822` messages, base64 bodies with a character outside the alphabet
  (RFC 2045 6.8 says to ignore it; Go's decoder stopped), and text in UTF-16 or other charsets
  (now converted, also in encoded-words; charsets WHATWG maps to "replacement", such as
  `iso-2022-kr`, keep their bytes instead of becoming one U+FFFD; HTML parts follow the browser
  rules, `<meta>` charset included). A malformed line in a part's
  header no longer hides the fields after it: they are read, as lenient clients do. Ambiguous parts
  count as `BROKEN_CONTENT_TYPE`: repeated `Content-Type` or `Content-Transfer-Encoding`, a
  malformed header line, an encoded multipart (RFC 2045 6.4). A part past the limits adds
  `MIME_PARSE_LIMIT` (+4). A header ends at its first empty line whatever the line ends: with
  mixed line ends (BDAT stores them as received) the filter read body lines as header fields.
  A multipart with no close delimiter keeps its last part in IMAP (RFC 2046 5.1.2; it was
  dropped). SEARCH BODY/TEXT reads base64 the same way.

- Security (RFC 5322, RFC 9989 11.5): on port 25 a message whose `From` is missing, repeated,
  unparsable or holds several mailboxes, or that repeats a single field (`Subject`, `Date`, ...), is
  refused with `554 5.6.0`. Before, it only got `dmarc=fail` (+2 in the antispam plugin) while the
  IMAP ENVELOPE, through a lenient fallback parser, could show clients the forged address DMARC never
  checked (`From: Bank <a@bank.example> junk`). Header fields in the obsolete form `From : x`
  (RFC 5322 4.5) are now read as the field itself by DMARC, these checks, ENVELOPE and SEARCH.
  Delivery status notifications now carry the required `Date` field, and `beaver send` adds `Date`
  and `Message-ID`. Dates in obsolete form are read as RFC 5322 4.3 says (`EST`, `PDT`... with their
  offset, 2-digit years from 50 as 19xx, 3-digit years, military zones) for SEARCH, SORT and THREAD.
  ENVELOPE splits an address at its last `@` (`"a@b"@c` has host `c`).

- ARC (RFC 8617): no chain sealed by another server could verify. The signature field was hashed
  with a trailing CRLF (RFC 6376 3.7 says without), so every forwarded or mailing-list message
  got `arc=fail` and +1 from the antispam plugin; the tests
  signed with the same code and never noticed (they now check against an independent DKIM signer).
  Also: an empty body under relaxed canonicalization is the null input, `ed25519-sha256` is
  supported, an `l=` shorter than the body fails, keys are looked up once per message, results are
  only `none`/`pass`/`fail` (DNS errors are `fail`, 5.2.1) and Authentication-Results adds
  `smtp.remote-ip`. Antispam: a valid chain earns `ARC_ALLOW` (-1) only when its newest sealer is in
  `trusted-domains.txt`, otherwise `ARC_ALLOW_UNTRUSTED` (0); `ARC_REJECT` weighs 0 (a failed chain
  counts as none, 5.2). The filter protocol carries the sealer as `auth.arc_sealer`. Tag lists follow
  RFC 6376 3.2: tag names are case-sensitive, an empty tag-spec is a syntax error, unknown ARC-Seal
  tags are ignored (only `h=` fails a seal), and an empty `c=` is an error.

- SPF (RFC 7208): new implementation written from the RFC (`internal/spf`), replacing the
  `wttw/spf` library. A record could make the server send hundreds of DNS queries per message: `ptr`
  did not count toward the limit of 10 DNS terms (40 `ptr` = 441 queries); a valid record with
  exactly 10 DNS terms got `permerror` because the record lookup itself was counted. The HELO check
  now uses `postmaster@<helo>` as sender (macros `%{s}`, `%{l}`, `%{o}`), address literals and
  single-label names are `none` without a query, check_host() gets 20 s (was 5), the resolver is
  built once (it raced on first use), and a null sender reuses the EHLO result. `exp` is not
  fetched. `dns-recommended` adds `v=spf1 a -all` for `smtp.hostname`, so delivery notifications
  pass SPF and DMARC. Covered by 96 table tests written from the RFC, section by section. On port 25
  a session ends after 10 EHLO/HELO commands (`421 4.7.0`): each one is an SPF check.

- Security (DMARC, RFC 9989): a From address in any subdomain escaped its domain's policy, because
  only `_dmarc.<From domain>` was queried (`ceo@billing.victim.example` got `dmarc=none` under
  `p=reject`). Policy discovery and the organizational domain now use the RFC 9989 DNS Tree Walk
  (at most 8 queries, `psd=`), which replaces the Public Suffix List; `sp`, `np` and `t=y` apply;
  record syntax errors fall back to defaults instead of `permerror`, a record without `p` counts as
  `p=none` when it has a `rua`, and two DMARC records count as none. If the existence query behind
  `np` fails, `sp`/`p` applies (deviation from RFC 9989 5.3.6, which applies no policy). With a null sender, SPF passing
  on the HELO domain now aligns (RFC 9989 3.2.4), so DSNs can pass DMARC via SPF.
  Authentication-Results reports `policy.dmarc=` instead of a `(p=…)` comment. The antispam plugin's
  `scan -mail-auth` uses the same code (new public package `dmarc`), and a `p=none` failure weighs 0
  (`DMARC_POLICY_SOFTFAIL`, was 0.1: RFC 9989 5.4).
- Security (DMARC/TLS reports, RFC 9990 8): the gzip parts of a report message may expand to 32 MiB
  in total and multipart nesting stops at 8 levels (a small gzip bomb exhausted memory); each report
  is parsed once on arrival and cached, where every report list request used to decompress all of
  them again; each domain keeps at most the newest 1000 reports and 256 MiB per kind, older ones are
  deleted on arrival.

- Security (Authentication-Results, RFC 8601): a sender could forge results under our name. The EHLO
  argument went into `smtp.helo=` as is (`EHLO x;dkim=pass ...`); a DKIM `d=` such as `evil(` opened
  a comment that hid our DMARC result; a forged field with our authserv-id survived when the id was
  on a continuation line or after a comment, on submission, or with mail-auth off. Reported domains
  are now validated, forged fields are removed from every accepted message, SPF reports the domain
  only, ARC reports only registered results, and our field sits above our `Received`.

- DKIM signing (RFC 6376, 8301, 8463): outgoing mail that carried another server's `s=beaver`
  signature, or mentioned DKIM in its text, went out unsigned; it is now always signed. Signatures use
  relaxed/relaxed canonicalization, sign only the core header fields (From, To, Cc, Subject, Date,
  Message-ID, Reply-To, In-Reply-To, References, Resent-*, List-*, MIME fields) and list the single
  ones once more, so a field added in transit breaks the signature. An RSA key under 1024 bits is
  refused when loaded (it used to fail every delivery); ed25519 keys get a `k=ed25519` DNS record.

- Security (DMARC): a message could pass DMARC for a domain it did not come from. DKIM alignment
  used the first `DKIM-Signature` field in the text, not a verified signature, so a forged field
  naming the victim on top of a valid attacker signature passed; relaxed alignment took the last two
  labels as the organizational domain (`attacker.co.uk` aligned with `victim.co.uk`), now the Public
  Suffix List; the From domain was cut from the raw line (`victim@example (x)` escaped the policy).
  Messages with no From, several From fields or several mailboxes in From now get DMARC
  `fail`/`reject` (RFC 7489 6.6.1). DKIM: a DNS timeout is `temperror` (was `permerror`), and a
  message with more than 8 signatures still has its first 8 verified.

- Port 25 limits against DNS-work floods: at most 20 concurrent sessions per IPv4 address or IPv6 /64
  (`smtp.max_connections_per_ip`), 1000 MAIL commands per session and 10 that deliver nothing, then
  `421 4.7.0`; null MX answers are cached for an hour. Loopback is exempt from the per-address cap.
  **Upgrade note:** behind a remote TCP proxy or load balancer all port 25 clients share the proxy's
  address, so set `smtp.max_connections_per_ip: -1` there.
- RFC 7505 (null MX): the DSN for a domain with a null MX says `5.1.10` (was `5.0.0`), and DSNs carry
  the remote server's enhanced status code instead of `5.0.0`. On port 25, a `MAIL FROM` whose domain
  publishes a null MX is refused with `550 5.7.27`.

- Revocation (RFC 9325 7.5): certificates verified by our TLS clients (relay, MTA-STS, `tls_policy`
  verify/secure, policy fetch) are checked against their CA's CRL, cached until its next update; a
  revoked certificate fails the connection, an unreachable or invalid CRL is ignored (soft-fail).

- RFC 9325 (BCP 195): TLS 1.2 uses AEAD suites only on every listener and verified client connection
  (CBC suites refused; opportunistic MX delivery keeps Go's defaults). Strict ALPN: IMAP listeners
  accept only `imap`, the HTTPS API only `http/1.1` (ALPACA). The HTTPS API sends HSTS. Server
  certificates with an RSA key under 2048 bits or a SHA-1/MD5 signature are refused: a bad
  `tls.cert_file` stops startup, a bad per-domain PEM gets `400` on upload (before, an unparsable one
  was stored and ignored). New `smtp.tls_policy` level `secure`: the MX certificate must be valid for
  the recipient domain or a subdomain, not for the MX name from DNS.

- RFC 6409 (submission): recipients with a malformed domain get `501 5.1.3`, single-label domains
  `554 5.1.2`; a message that is not valid RFC 5322 (no or several `From`, repeated single fields,
  several `From` mailboxes without `Sender`, unparsable or unqualified addresses) is refused with
  `554 5.6.0` and the reason, instead of leaving the server broken. An unauthorized `MAIL FROM` now
  gets `550 5.7.1` (was `553`).

- RFC 8314: `tls.required` now defaults to true, so IMAP refuses LOGIN/AUTHENTICATE before TLS (set it
  false for legacy clients; a warning is logged). `dns-recommended` adds RFC 6186 SRV records for the
  client listeners, Implicit TLS first. The `Received` field of mail taken over TLS carries the
  registered `tls <cipher suite>` clause; logs carry the TLS version and cipher. Startup warns when
  only the self-signed certificate is available.

- RFC 3207 6: TLS can be required for selected hosts. `smtp.tls_policy` maps a recipient domain to
  `encrypt` or `verify` (no delivery in clear, certificate checked for `verify`);
  `smtp.require_starttls_from` lists client IPs/networks that must STARTTLS before sending mail on
  port 25.

- Outbound TLS to MX hosts is opportunistic (RFC 7435): the certificate is no longer verified
  unless the recipient domain publishes an MTA-STS `enforce` policy (TLS 1.2+ always, RFC 8996). Mail to an
  MX whose certificate names another host (common with hosting providers) used to stay queued until it
  bounced. An MX that refuses the STARTTLS command gets the message in clear on the same session.
  `outbound_tls_insecure_skip_verify` now applies to the relay only.
- MTA-STS (RFC 8461): a cached policy survives a missing or forged `_mta-sts` record, a broken policy
  file and a restart (`<data_dir>/mta-sts-cache.json`); cached policies are refreshed daily and a
  failed refresh is logged. A policy failure leaves the message queued and tries the next MX instead
  of bouncing at once. A relay is checked against the MTA-STS policy of its own domain. A DNS error on
  `_mta-sts` or an invalid policy no longer blocks delivery.

- Paid plugins: new SDK package `plugin/license` verifies Ed25519-signed license files offline.
  The host passes the licenses directory (`<config dir>/licenses`) and the installation id to
  every plugin. `beaver init` creates the installation id in `<data_dir>/install-id`.
  `beaver plugins list` prints the installation id and each plugin's license status.
- `beaver-license` (in the SDK, built with `make beaver-license`, not packaged) creates a vendor
  signing key and issues license files; any plugin vendor can use it with its own key.
- SMTP accepts the null sender `MAIL FROM:<>` (RFC 5321 4.5.5): bounces and delivery reports from
  other servers used to be refused with 501. Submission keeps a null sender null.
- SMTP accepts `postmaster@` on every domain and a bare `RCPT TO:<Postmaster>` (RFC 5321 4.5.1).
  Without a postmaster mailbox or alias the mail goes to the tenant admins, else the instance admins.
- The local part of envelope addresses keeps its case (RFC 5321 2.4); only the domain is lowercased.
  Local users still match case-insensitively.
- SMTP EHLO reply ends with a keyword line instead of `250 2.0.0 Ok` (RFC 5321 4.1.1.1, RFC 2034).
  The outbound client reads the last EHLO line too: it used to miss the extension listed there
  (e.g. `STARTTLS` or `CHUNKING`).
- SMTP command handling follows RFC 5321: MAIL needs EHLO/HELO first and is refused inside an open
  transaction (503); a new EHLO resets the transaction; `EHLO` without a domain gets 501; unknown
  commands get 500; unknown MAIL/RCPT parameters get 555; quoted local parts and source routes are
  accepted; lines up to 12288 octets are read, longer ones get 500 instead of a dropped connection.
  After STARTTLS the client must send EHLO again (RFC 3207 4.2). HELP lines all carry the enhanced code.
- Outbound delivery to a domain with a null MX (`MX 0 .`, RFC 7505) fails permanently at once; it used
  to try localhost. A domain with no MX but an address record is delivered to directly (implicit MX,
  RFC 5321 5.1) instead of bouncing. MX hosts of equal preference are tried in random order.
- The outbound SMTP client times out per command and per data buffer (5 minutes, 10 once the
  transaction starts) instead of after 30 seconds for the whole session, so large messages and slow
  servers no longer fail; a server that dribbles its replies still times out.
- SMTP DATA lines are read with bounded memory; an IPv6 client address in `Received` carries the
  `IPv6:` tag (RFC 5321 4.1.3).
- Security: SMTP smuggling (CVE-2023-51764 class) is blocked in both directions. A bare CR or LF in
  DATA, or a DATA line over the limit, gets an error reply and the connection is closed; the `\n.\r\n` variant used to let the text after it run
  as a new transaction. Outgoing mail has every bare CR/LF turned into CRLF. Regression tests name
  each CVE (`internal/smtp/cve_test.go`).
- Security: at most 1000 recipients per transaction (452); a session that sends 10 unknown recipients,
  more than its valid ones, or 10 unknown commands is closed (421).
- A recipient refused by the filter plugin at RCPT no longer receives the message anyway.
- Queue ids are allocated atomically: messages queued at the same moment (several SMTP sessions, the
  worker's DSNs, the CLI) could get the same id and overwrite each other.
- The queue worker delivers up to 16 messages in parallel, so a slow remote server no longer holds back
  every other outbound message.
- Relay security: with `relay_starttls` a relay that does not offer STARTTLS is an error instead of a
  plaintext session, and `relay_user`/`relay_password` are only sent over TLS (or to a loopback relay).
- Direct MX delivery refuses loopback, private and link-local addresses (a domain's MX could point at
  our own network); `smtp.outbound_allow_private` turns this off for LAN setups.
- Null-sender mail from submission is DKIM-signed as the authenticated user instead of going out unsigned.
- The queue worker no longer waits for a whole pass to finish: a delivery stuck on a slow server holds
  only its own slot, new messages go out on the next pass, and one destination domain takes at most
  4 of the 16 slots.
- MTA-STS policy downloads refuse internal addresses (like MX delivery) and no longer follow redirects
  (RFC 8461 3.3). The internal-address filter also covers CGNAT (`100.64.0.0/10`).
- IMAP FETCH of a whole message (`BODY[]`, `RFC822`, partial) streams it from disk instead of loading
  it; items that parse the message (ENVELOPE, BODYSTRUCTURE, parts) hold at most 16 messages in memory
  at once across all sessions. A client that stops reading responses is disconnected after 5 minutes.
- IMAP SEARCH, SORT and THREAD no longer load messages: header criteria, SORT and THREAD read only the
  header block (first 256 KiB), TEXT and BODY scan the message in 64 KiB chunks. URLFETCH and CATENATE
  URLs share the 16-message bound, and URLFETCH writes its response one URL at a time instead of
  holding every message it names.
- IMAP security fixes from the RFC 3501 audit, each with a regression test:
  - BODYSTRUCTURE of a message with very many MIME parameters no longer takes quadratic CPU
    (minutes for one message reachable by SMTP; CVE-2026-27859 class).
  - A MIME boundary matches only a whole delimiter line (RFC 2046 5.1.1): boundary `b1` no longer
    splits on `--b10`.
  - A failed login costs one password hash whether the account exists or not: response time no
    longer reveals which addresses have accounts (IMAP and SMTP AUTH).
  - MULTIAPPEND counts 4 KiB per message toward the 32 MB cap, so a flood of tiny literals cannot
    hold gigabytes (CVE-2024-34055 class).
  - SEARCH nesting (parentheses, NOT, OR) is limited to 100 levels.
  - LIST/LSUB patterns treat every character but `*` and `%` literally: `?` no longer matches
    anything and `"a???*"` no longer kills the session.
  - Keywords must be IMAP atoms and unknown `\` flags are refused (BAD); keywords holding NUL,
    `]`, `"` or `{` are no longer stored or echoed to other sessions. `Seen` without backslash is
    a keyword of its own, no longer `\Seen`.
  - MIME nesting is limited to 100 levels (multipart and message/rfc822) in BODYSTRUCTURE, BODY[section]
    and BINARY; deeper parts show as one application/octet-stream leaf. A deeply nested message
    from any sender cost quadratic CPU per FETCH (CVE-2020-12100 class); BODYSTRUCTURE no longer
    copies the body of each message/rfc822 level.
  - Every IMAP command takes its string arguments as literals (RFC 3501 4.3). Only SEARCH, SORT and
    THREAD read them before: in any other command the literal bytes ran as the next command, before
    login too. LOGIN accepts a literal password (needed for passwords with `"`, `\` or 8-bit bytes);
    APPEND accepts a literal mailbox name. Before login a command may carry at most 8 KiB of
    literals.
  - Quoted strings resolve their `\"` and `\\` escapes in every command, and LIST, LSUB and STATUS
    escape mailbox names the same way (a name with `\` came back as a malformed string); a name with
    8-bit bytes comes back as a literal.
  - At most 10 connections per client address (IPv4, or IPv6 /64) may wait unauthenticated, and an
    unauthenticated connection is dropped after 1 minute without a command (30 minutes once logged
    in, as before). 200 idle connections from one address used to lock everybody out of IMAP.
  - NUL bytes never go out in a plain literal: FETCH and URLFETCH send them as 0x80 (lengths
    unchanged), only BINARY literal8 carries NUL. APPEND refuses NUL in a plain literal (BAD); a
    literal8 (`~{n}`) is still accepted.
  - Mailbox names: at most 1024 bytes and 32 levels, at most 10000 folders per account (NO [LIMIT]);
    folders made before keep working. LIST, LSUB and NOTIFY find children in linear time: LIST of
    3000 folders went from 14 s to 0.07 s.
- IMAP conformance fixes from the RFC 3501 audit:
  - LOGIN, AUTHENTICATE and STARTTLS are refused (BAD) once logged in; CAPABILITY drops STARTTLS,
    AUTH= and SASL-IR after login, and offers AUTH=PLAIN only where it is accepted (not with
    LOGINDISABLED).
  - AUTHENTICATE PLAIN: the response must be base64 of three fields (RFC 4616); an authorization
    identity other than the user is refused with NO [AUTHORIZATIONFAILED] (it was ignored, logging
    in as the user); an unknown mechanism gets NO; the empty challenge is `+ `.
  - A line with a tag and no command is answered BAD instead of being ignored.
  - FETCH, STORE, COPY and MOVE with a sequence number past the last message (or `*` in an empty
    mailbox) get BAD; UID COPY that copies nothing no longer sends an empty COPYUID; `BODY[0]` and
    other malformed sections get BAD.
  - RENAME moves the folders under the renamed one and creates missing superiors; RENAME INBOX
    moves INBOX's messages to the new folder and keeps INBOX (it was refused).
  - Mailbox names: modified UTF-7 segments are compared exactly (`&ZeVnLIqe-` is not `&ZEVNLIQE-`),
    new 8-bit names or malformed `&` sequences are refused, leading and trailing spaces are kept.
  - EXAMINE announces `PERMANENTFLAGS ()`.
  - APPEND keeps keywords, refuses malformed flags, accepts a space-padded day (` 5-Nov-2026`),
    and answers NO for an empty `{0}` message.
  - ENVELOPE and BODYSTRUCTURE no longer send header text as 8-bit literals without a charset:
    display names and Content-Description go out as RFC 2047 B-encoded words, MIME parameters
    (file names) in their RFC 2231 form (`"NAME*" "utf-8''..."`), as RFC 2047 5 requires;
    addresses are never encoded.
  - URLFETCH BINARY BODYPARTSTRUCTURE reports 0 lines for decoded data, as Dovecot does
    (imaptest urlauth-binary); raw parts keep their line count.
- SMTP AUTH conformance (RFC 4954, RFC 4616), with one SASL decoder shared with IMAP
  (`internal/sasl`):
  - Responses must be BASE64 (`=` is empty): anything else gets 501 5.5.2 instead of being read as
    text; PLAIN needs three fields, and an authorization identity other than the user fails (535).
  - `*` cancels with 501 in PLAIN and LOGIN. In LOGIN it used to be ignored: the server asked for
    the password and took the client's next command as one.
  - A second AUTH after logging in, or an AUTH inside a mail transaction, gets 503 (the open
    transaction used to be dropped); LOGIN with an initial response gets 501.
  - An authentication line longer than 12288 octets gets 500 5.5.6; the session goes on (it was
    closed).
  - MAIL FROM accepts the AUTH= parameter (it got 555) and drops it, as RFC 4954 5 allows; when
    relaying through a server it authenticates to, the client sends AUTH=<>.
- SMTP STARTTLS (RFC 3207): `STARTTLS` with a parameter gets 501. Submission before TLS answers
  530 5.7.0 to every command but NOOP, EHLO, STARTTLS and QUIT (AUTH keeps 538 5.7.11); HELO,
  RSET, VRFY and HELP used to answer in clear.
- SMTP PIPELINING (RFC 2920): replies to RSET, MAIL and RCPT inside a pipelined group go out in one
  write; MAIL answers `250 2.1.0 Sender ok` and RCPT `250 2.1.5 Recipient ok` instead of
  `250 2.0.0 Ok`, so each reply names its command.
- SMTP CHUNKING (RFC 3030): a BDAT chunk is always read before the reply, as RFC 3030 requires.
  After a refused MAIL in the same pipelined group, or before TLS on submission, the chunk was
  left unread and parsed as commands (SMTP smuggling through BDAT). A chunk over the size limit
  is read and dropped, answered 552, and the session goes on (it was closed).
- Line ends, as Dovecot does them: messages stay stored as received (LF from SMTP DATA, CRLF
  from APPEND and BDAT), and IMAP now serves them with CRLF line ends (RFC 3501 2.3.4).
  Messages from SMTP used to reach clients with bare LF, and their RFC822.SIZE counted the
  stored bytes. RFC822.SIZE, SEARCH LARGER/SMALLER and SORT SIZE use the CRLF size, stored with
  each message and filled in once per mailbox for older ones; quota still counts stored bytes.
- A bare CR is handled as Exim does: inside the header a folded continuation, in the body a line
  end, on BDAT and APPEND input and on outbound mail. It can no longer start a header field, and
  outbound `\r\r\n` no longer becomes an empty line that ended the header early.
- Delivery status notifications (RFC 3461, RFC 3464):
  - No value can add lines to a notification: the remote server's diagnostic, the addresses, ENVID
    and ORCPT are kept to one line. A remote MX could forge fields such as Final-Recipient in the
    bounces it caused.
  - ENVID and ORCPT must be valid xtext decoding to printable ASCII (ENVID up to 100 characters),
    RET/ENVID/NOTIFY/ORCPT may appear once, NOTIFY needs a value: otherwise 501.
  - A local delivery with NOTIFY=SUCCESS gets a "delivered" notification (none was sent).
  - Relaying to a server that offers DSN passes RET, ENVID, NOTIFY and ORCPT as received, and
    that server reports from there on; to one without DSN, a NOTIFY=SUCCESS recipient gets a
    "relayed" notification instead of "delivered".
  - Notifications carry the server's name (Reporting-MTA, From, Message-ID) instead of localhost,
    ENVID and ORCPT decoded, and only the header (as text/rfc822-headers) unless they report a
    failure with RET=FULL.
- SMTP SIZE (RFC 1870): the message size counts CRLF, so a message over the announced limit gets
  552 (one stored with LF line ends was counted smaller and could exceed the limit by its number
  of lines). One SIZE per MAIL (501); a valid 20-digit SIZE is too big (552), not a syntax error.
  The client sends SIZE= only to servers offering SIZE (a strict server answered 555 and the
  delivery failed), and a message over the server's announced SIZE fails permanently without
  being transferred.
- SMTP 8BITMIME (RFC 6152): one BODY per MAIL (501). A message with 8-bit content is no longer
  sent as is to a next hop without 8BITMIME: as in Exim, the delivery fails for good with status
  5.6.3 before MAIL (no 8-bit to 7-bit conversion).
- Internationalized domains (RFC 6531 3.2, RFC 8616): every domain is converted to A-labels
  (`xn--…`) before DNS lookups and comparisons. A From domain in Unicode or fullwidth form got
  no SPF or DMARC result (the resolver answered "no such host" without querying), so a forged
  From in that form passed a `p=reject` domain; mail to such domains failed with "no such host".
  Hosted domains are stored as A-labels, and a recipient in either form finds them; domains
  created before this change with a non-ASCII name must be created again.
- Web UI: internationalized domains and addresses show in Unicode (`bücher.example`), with the
  A-label form beside domain names; deleting a domain or mailbox accepts either form.
- SMTPUTF8 (RFC 6531): MAIL with a UTF-8 address and no SMTPUTF8 gets 550 5.6.7 (was 553), and
  the Received field says `with UTF8SMTP*`. The client sends SMTPUTF8 when the envelope or a
  header field at any MIME level needs it, writes a Unicode domain with an ASCII local part as
  A-labels, and fails with 5.6.7 before MAIL when the next server does not offer SMTPUTF8.
- Internationalized DSN (RFC 6533): a `utf-8` ORCPT is accepted (UTF-8 only with SMTPUTF8,
  escapes of control characters refused) and passed on in 7-bit form without SMTPUTF8; the
  notification of an internationalized message uses message/global-delivery-status, utf-8
  addresses and message/global or message/global-headers (base64).
  - SEARCH BODY and TEXT also match the decoded text of base64 and quoted-printable parts, and TEXT
    the decoded RFC 2047 header words (no charset conversion: UTF-8 and US-ASCII parts).

## 0.4.0

- IMAP BODYSTRUCTURE of a multipart includes the `BOUNDARY` parameter, as RFC 3501 7.4.2 asks for
  the full MIME parameter list.
- IMAP BINARY of a quoted-printable part with stray control bytes returns the whole part with those
  bytes kept (RFC 2045 6.7); it used to stop at the first such byte.
- IMAP ENVELOPE address lists (also inside BODYSTRUCTURE of message/rfc822 parts) are written
  back to back, without a space between addresses, as the RFC 3501 grammar requires.
- Login with an unknown or malformed user name now fails like a wrong password (IMAP `NO`,
  SMTP `535`) and counts toward the attempt limit; IMAP and SMTP used to drop the connection,
  which also told existing users apart from unknown ones.
- IMAP BODYSTRUCTURE carries the extension data of every part (RFC 3501 7.4.2): MD5,
  Content-Disposition with its parameters (attachment file names), language and location. An
  unknown transfer encoding is reported as it is instead of `7BIT`.
- IMAP URLAUTH (RFC 4467) and URLAUTH=BINARY (RFC 5524): `GENURLAUTH` signs message URLs with a
  per-mailbox key (mechanism INTERNAL, HMAC-SHA256), `URLFETCH` returns the data of valid URLs
  (with `BODY`, `BINARY`, `BODYPARTSTRUCTURE` items; with BINARY the structure describes the
  decoded part) and NIL otherwise, `RESETKEY` revokes keys.
  Access `authuser`, `anonymous` and `user+name` are honoured, `submit+` is refused. SELECT and
  EXAMINE send `OK [URLMECH INTERNAL]`.
- IMAP CATENATE (RFC 4469): `APPEND ... CATENATE (TEXT {n} URL "...")` builds a message from
  literals and parts of the user's messages (RFC 5092 URLs); an invalid URL answers
  `NO [BADURL ...]`, also within MULTIAPPEND.
- IMAP CONTEXT=SEARCH and CONTEXT=SORT (RFC 5267): `RETURN (PARTIAL lo:hi)`, and `RETURN (UPDATE)`
  keeps the result current with `ESEARCH ADDTO`/`REMOVEFROM` until `CANCELUPDATE` or another
  SELECT; at most 8 updating contexts per session, more get `NO [NOUPDATE]`.
- IMAP UIDBATCHES (draft-ietf-mailmaint-imap-uidbatches): `UIDBATCHES size [first:last]` splits
  the selected mailbox into UID ranges, newest first; sizes under 500 answer `NO [TOOFEW]`.
- IMAP APPEND: a refused synchronizing literal (too large, or after an invalid part) ends the
  command with a tagged NO instead of closing the connection.
- IMAP NOTIFY (RFC 5465): `NOTIFY SET [STATUS]` / `NOTIFY NONE` with the SELECTED,
  SELECTED-DELAYED, PERSONAL, INBOXES, SUBSCRIBED, SUBTREE and MAILBOXES filters and the
  MessageNew (with FETCH items), MessageExpunge, FlagChange, MailboxName and SubscriptionChange
  events, pushed between commands and during IDLE; other events answer `NO [BADEVENT ...]`.
- IMAP BINARY (RFC 3516): `FETCH BINARY[part]`, `BINARY.PEEK[part]` (also partial) and
  `BINARY.SIZE[part]` return the part decoded from base64 or quoted-printable, as a literal8 when
  it holds NUL; an undecodable encoding answers `NO [UNKNOWN-CTE]`. `APPEND` takes literal8 (`~{n}`); parts
  holding NUL are stored base64-encoded, so `BODY[...]` stays a valid literal and `BINARY[...]`
  still returns the original bytes.
- IMAP MULTIAPPEND (RFC 3502): one `APPEND` stores several messages, all or none, with one
  `APPENDUID` set. The size cap applies to the messages of a command together.
- IMAP CONDSTORE is on only after a CONDSTORE enabling command (RFC 7162 3.1: `ENABLE`,
  `SELECT ... (CONDSTORE)`, `FETCH`/`SEARCH` with `MODSEQ`, `CHANGEDSINCE`, `UNCHANGEDSINCE`,
  `STATUS (HIGHESTMODSEQ)`), not from login: until then no `MODSEQ` in FETCH and no
  `HIGHESTMODSEQ` on SELECT. The first such command with a mailbox selected sends
  `* OK [HIGHESTMODSEQ n]`.
- IMAP ESEARCH (RFC 4731) and ESORT (RFC 5267): `SEARCH`/`SORT RETURN (MIN MAX ALL COUNT)` answer
  `* ESEARCH (TAG ...)`, with `MODSEQ` when the program uses it.
- IMAP `SORT=DISPLAY` (RFC 5957: `DISPLAYFROM`, `DISPLAYTO`) and `THREAD=ORDEREDSUBJECT` (RFC 5256).
- IMAP `ID` (RFC 2971) in every state. Command lines may be up to 64 KiB (was 8 KiB),
  and a longer one closes the connection once past the limit instead of being read whole first.
- IMAP oversized literals (RFC 7888 4): a synchronizing `APPEND` over the size limit gets
  `NO [TOOBIG]` before upload; a non-synchronizing one (`APPEND` or a search literal) gets
  `* BYE [TOOBIG]` and the connection closes, instead of its bytes being read as commands.
- IMAP `SELECT`/`EXAMINE` close the selected mailbox first, even when they fail, and say so with
  `* OK [CLOSED]` (RFC 7162, required with CONDSTORE advertised); a failed `SELECT` left the previous
  mailbox selected.
- IMAP QRESYNC (RFC 7162): `ENABLE QRESYNC`, `SELECT`/`EXAMINE ... (QRESYNC (uidvalidity modseq
  [known-uids]))` answers `VANISHED (EARLIER)` and the messages changed since, `UID FETCH ...
  (CHANGEDSINCE n VANISHED)`, and `VANISHED` instead of `EXPUNGE` once enabled. Without an expunge
  history, `VANISHED (EARLIER)` lists every missing UID of the known range below `UIDNEXT`, as the
  RFC allows.
- IMAP flag-change `FETCH` responses (from `STORE`, an implicit `\Seen` or another session) carry
  `UID` and `MODSEQ` once CONDSTORE is enabled (RFC 7162 3.2.4); reselecting a mailbox keeps
  announcing in `FLAGS` the keywords the session has already seen there. `PERMANENTFLAGS` lists
  those keywords as well as `\*`.
- IMAP `STORE` updates all the messages of a range in one storage transaction (per 256) instead of
  one per message, so under load it waits for the account write lock once.
- IMAP: claiming the `\Recent` of new messages no longer queues on the account write lock; the
  storage CAS picks the one session that gets it. Every session seeing a new message queued for the
  lock though only the first could claim it, which slowed every command that syncs (LIST, STATUS...).
- MySQL: `interpolateParams=true` is added to the DSN unless set (one round trip per query instead of
  prepare, execute and close), and the pool keeps up to 25 idle connections instead of 5, so busy
  periods no longer reopen connections.
- `BEAVER_PPROF=127.0.0.1:6060` serves Go's profiler (CPU, block, mutex, goroutines) on a loopback
  address while `serve` runs; off by default. Write locks held over 250 ms or waited on past their
  timeout are logged at WARN.
- IMAP `EXPUNGE`/`CLOSE` delete all the `\Deleted` messages in one storage transaction (per 256
  messages) instead of one per message, so under load they wait for the account write lock once.
- Mail storage: deleting a message no longer scans every message on the server to decide whether its
  blob file is still used (17 ms per deleted message at 10k messages, growing with the whole server).
  A background GC removes unreferenced blob files once an hour, after a one-hour grace period, so
  disk space comes back with that delay. It also removes the files of sent queue entries and failed
  APPENDs, which were never deleted, and it cannot race an APPEND of the same content.
- Mail storage: writes of one account run one at a time inside the process, so a large transaction
  (APPEND touches the mailbox, the email counter and the quota) no longer loses every retry to smaller
  ones under load and fails with "too much write contention". The optimistic CAS check still guards
  writers in other processes.
- IMAP: a command that still fails on write contention answers `NO [INUSE] Mailbox busy, try again`
  (RFC 5530) and the session goes on; the connection was dropped.
- IMAP logs: a session dropped by a server-side error is logged at WARN as `imap command failed` with the
  command name, account, selected mailbox and client address (never the arguments); a client that
  disconnects stays at DEBUG. Both were a bare DEBUG `imap session` line.
- IMAP: listing a mailbox while another session expunges from it skips the deleted messages; it
  failed with "not found" and dropped the connection (thousands of times in the imaptest stress test).
  `COPY`/`MOVE` of a message expunged by another session answer `NO` instead of disconnecting.
- IMAP `\Recent` under concurrency: a session reports `\Recent` only for messages it took, after
  loading them, so a message arriving between the two steps is no longer `\Recent` in two sessions
  (found by the imaptest stress test). Taking `\Recent` no longer bumps `MODSEQ`.
- IMAP `CREATE` no longer subscribes the new folder (RFC 3501; clients such as Thunderbird subscribe
  themselves). Existing folders and folders created by plugins stay subscribed. An explicit subscription
  outlives `DELETE`: `LIST (SUBSCRIBED)` returns it as `\NonExistent`, `LSUB` as `\Noselect`, `CREATE`
  of the same name takes it back and `UNSUBSCRIBE` drops it.
- IMAP `COPY`/`MOVE` set `\Recent` on the new messages (RFC 3501); it was cleared.
- IMAP `EXPUNGE`/`CLOSE` act on the stored flags, so `\Deleted` set by another session counts, and only
  delete a message still in the mailbox and still `\Deleted`: a message moved away meanwhile was
  deleted from its new folder, and one already expunged dropped the connection.
- IMAP: changes reported to a session always come from a full reload; flag changes made together with
  new or expunged messages were lost.
- IMAP: every command except `FETCH`, `STORE`, `SEARCH`, `SORT` and `THREAD` reports changes made by other
  sessions to the selected mailbox (`EXISTS`, `EXPUNGE`, `FETCH FLAGS`, `RECENT`) before its tagged reply,
  as RFC 3501 requires; only `IDLE` did, so `NOOP`/`CHECK` showed a stale mailbox. A new message is
  `\Recent` only for the first `SELECT` session that sees it (an `APPEND` into the selected mailbox
  included), so `STATUS` no longer counts it as recent.
- IMAP: `STORE` on a message expunged by another session skips it and `FETCH` of its body answers `NO`
  (RFC 2180); both dropped the connection.
- IMAP ENVELOPE puts an obsolete source route (`<@route:user@domain>`) in the route slot; the address
  came out empty.
- IMAP: a mailbox deleted and created again gets a new `UIDVALIDITY`; it was always 1, and the reused
  mailbox id restarted UIDs from 1, so clients kept stale caches. `RENAME` takes its new value from the
  same per-account counter.
- IMAP: a keyword new to the selected mailbox is announced with `* FLAGS` and `PERMANENTFLAGS` before
  the `FETCH` that carries it, and `SELECT` lists the keywords in use; clients could reject the unknown
  keyword.
- IMAP MOVE sends `* OK [COPYUID ...]` and an `EXPUNGE` per moved message before the tagged `OK`, as
  RFC 6851 requires; it sent COPYUID in the tagged reply and no EXPUNGE, so clients kept the moved
  messages in view.
- IMAP ENVELOPE keeps RFC 822 groups (`name: a@b;`, `undisclosed-recipients:;`) as group start and end
  markers; group members were flattened and empty groups dropped.
- IMAP SORT follows RFC 5256: `REVERSE` applies to the key after it, exact ties keep mailbox order, `FROM`/
  `TO`/`CC` sort on the first address's local part (a group's name for group syntax), `SUBJECT` on the base subject (without `Re:`, `Fwd:`,
  `[list]`...), and `DATE` falls back to the internal date when the `Date` header is missing or invalid.
- IMAP THREAD REFERENCES implements the RFC 5256 algorithm and answers with thread trees
  (`(1 (2 4)(3))`): missing parents become grouping nodes, and threads with the same base subject are
  merged. It answered flat lists.
- IMAP `\Recent`: `EXAMINE` no longer clears it; after `SELECT` the selecting session keeps reporting
  its recent messages (`FLAGS`, `SEARCH RECENT`/`NEW`/`OLD`) while other sessions see none.
  `STORE FLAGS` no longer clears `\Recent`.
- IMAP FETCH: `BODY[n]` returns the part content only, as RFC 3501 requires; it included the part's MIME
  header, which is `BODY[n.MIME]`. Section bytes are returned as stored: quoted-printable parts were
  decoded and part headers reordered.
- IMAP FETCH: part numbers continue into `message/rfc822` parts (`BODY[2.1]`), and `HEADER`/`TEXT`/
  `HEADER.FIELDS` of such a part refer to the encapsulated message; they returned the outer message.
  `HEADER.FIELDS.NOT` and part-prefixed `HEADER.FIELDS` (`BODY[1.HEADER.FIELDS (...)]`) are supported.
  Parts of a `multipart/digest` without `Content-Type` are `message/rfc822` (RFC 2046), in FETCH and
  BODYSTRUCTURE.
- IMAP BODYSTRUCTURE: part sizes and encodings come from the raw part, like `BODY[n]`; quoted-printable
  parts were measured decoded.
- IMAP SEARCH: `SENTBEFORE`/`SENTON`/`SENTSINCE` use the day written in the `Date` header, ignoring its time
  and zone; they compared the UTC day. Address criteria (`FROM`, `TO`, `CC`, `BCC`) also match addresses
  written with RFC 5322 comments.
- IMAP: `SELECT`/`EXAMINE` and `APPEND` no longer create a missing folder (RFC 3501). `SELECT` answers `NO`;
  `APPEND` answers `NO [TRYCREATE]` before the literal, so the client can `CREATE` and retry. Clients that
  relied on the implicit creation must send `CREATE` first. An invalid name in `SELECT` answers `NO`.
- IMAP APPEND: a refused `APPEND` with a non-synchronizing literal (`{n+}`) consumes the literal; its bytes
  were read as commands.
- IMAP: reversed sequence ranges (`3:1`, `*:4`) are accepted as RFC 3501 allows, and a UID range past the
  largest UID (`9:*`) still matches the last message; they got `BAD` or matched nothing.
- IMAP FETCH: `BODY` (non-extensible body structure) and the `FAST`/`ALL`/`FULL` macros; they got `BAD`.
- IMAP FETCH: `BODY[...]` without `PEEK`, `RFC822` and `RFC822.TEXT` set `\Seen` in a read-write mailbox and
  report the new `FLAGS`, as RFC 3501 requires.
- IMAP SEARCH: an empty string (`SUBJECT ""`) matches every message instead of `BAD`; `HEADER field ""`
  matches only messages that have the field; a repeated field matches on any of its occurrences.
- IMAP `CLOSE` after `EXAMINE` answers `OK` and expunges nothing; it answered `NO mailbox is read-only`.
- IMAP: system flags are case-insensitive (`\seen` is `\Seen`) in APPEND, STORE and SEARCH; lowercase flags
  were ignored on APPEND and stored as keywords on STORE.
- IMAP STORE: `FLAGS` (replace, without `.SILENT`) answers with the untagged `FETCH`, as `+FLAGS`/`-FLAGS` do,
  and replaces keywords too; they were kept, and keywords in the list were dropped.
- IMAP `DELETE` removes a folder together with its messages, as RFC 3501 requires; it refused non-empty
  folders with `NO mailbox not empty`. System folders stay protected.
- IMAP: `SELECT`/`EXAMINE` accept the `(CONDSTORE)` select parameter; the parameter list was taken as part
  of the mailbox name, which created a folder called `INBOX (CONDSTORE)`. Unknown parameters get `BAD`.
- IMAP: a `SELECT`/`EXAMINE` with an invalid mailbox name answers `BAD` and keeps the session open; it closed
  the connection.
- IMAP STORE: a failed `UNCHANGEDSINCE` answers `OK [MODIFIED set] Conditional STORE failed` with the messages
  left unchanged (sequence numbers, or UIDs for `UID STORE`), as RFC 7162 requires.
- IMAP FETCH: the CONDSTORE modifier `(CHANGEDSINCE n)` returns only messages changed after mod-sequence `n`,
  each with `MODSEQ`; it was ignored and every message came back.
- IMAP: `STATUS` returns `HIGHESTMODSEQ` (RFC 7162, required with CONDSTORE), and `ENABLE` is advertised in
  CAPABILITY.
- IMAP FETCH: strings with non-ASCII bytes in ENVELOPE and BODYSTRUCTURE (decoded sender names, RFC 2231
  filenames) are sent as literals: IMAP4rev1 quoted strings are 7-bit only.
- IMAP FETCH: partial fetches `BODY[...]<origin.count>` return the requested byte range.
- IMAP SEARCH: `CHARSET` (UTF-8 and US-ASCII; others get `NO [BADCHARSET]`), literal search strings, bare
  sequence sets, `UID` with sequence-set lists, and the CONDSTORE `MODSEQ` criterion with `(MODSEQ n)` in the
  SEARCH and SORT responses.
- IMAP SEARCH: header criteria match RFC 2047 encoded words decoded, so UTF-8 searches find encoded subjects
  and names.
- IMAP SORT/THREAD: accept the charset argument RFC 5256 requires; a search program with parentheses after the
  sort keys no longer fails with `BAD`.
- IMAP THREAD: thread lists in the response follow each other with no space (`(1 2)(5)`), as RFC 5256 requires.
- IMAP BODYSTRUCTURE: an empty MIME parameter value (e.g. `name=""`) is sent as `""` instead of `NIL`, which
  strict clients rejected as a parse error.
- IMAP SEARCH/SORT/THREAD stop when the client disconnects, instead of reading every message of the mailbox
  first; during shutdown they end with `NO [UNAVAILABLE]`.

## 0.3.0

- License: GNU AGPL v3.0 only (`AGPL-3.0-only`), copyright BLUEBOX SOFTWARE S.L. Contributions under the
  [CLA](CLA.md). Third-party notices in [NOTICE](NOTICE).
- Antispam plugin rewritten on the rspamd rules: rspamd symbol names, default scores and actions (greylist 4,
  add header 6, reject 15). **The config format changed:** rewrite `<data_dir>/antispam/config.json` from
  `examples/antispam/config.json.example` before upgrading; see [docs/antispam-ops.md](docs/antispam-ops.md).
  The list files keep their names.
- Security policy: [SECURITY.md](SECURITY.md).

## 0.2.0

- Debian package (`make deb`): installs `beaver` and the antispam plugin, a systemd unit and a loopback-only
  config on first install; the data directory is readable by its owner only.
- An API key closes `/setup`, for installs managed only by a provisioner.
- IMAP: full LIST-EXTENDED (RFC 5258) with the RFC 6154 special-use options.
- IMAP: `LIST "" ""` returns the hierarchy delimiter, and the reference is joined to the pattern.
- IMAP: `CREATE` makes the missing parent mailboxes; `LSUB` with `%` shows unsubscribed parents.
