# Security review map

Where zsmbd handles untrusted input or secrets, what guards it, and
what tests the guards; design is in [ARCHITECTURE.md](ARCHITECTURE.md).
Report vulnerabilities privately to the maintainer.

## Trust boundaries

| # | Boundary | Attacker | Guarded by | Tests |
|---|---|---|---|---|
| 1 | SMB requests from the network | anyone who can reach port 445 | `wire.slice` (bounds-checked reads; `error.Malformed`), `files.dispatch`; at most 1024 connections, 256 per IPv4 address or IPv6 /64 (`HostKey`); 60 s from accept to sign in, or anonymously reach a share other than IPC$, whatever the peer sends (`signin_deadline`); once a frame's first byte arrives, the whole frame within 60 s plus its size at 16 KiB/s (`frameDeadline`, `min_frame_rate`), and each reply frame as fast, a write over 2 KiB watched by a task that shuts the socket down at its deadline ([timed.zig](src/shared/timed.zig)); per connection at most a quarter of `RLIMIT_NOFILE` in file opens (16 to 16,384) and 16 pipe opens, and server-wide the descriptor limit less a socket per allowed connection and 64 (`takeFile`); 64 lock elements per LOCK, 1,024 locks per open, 4,096 per file, and LOCK needs read or write data access; teardown closes opens in one pass, and drops its activity rows (kept per connection) without looking at other connections'; frame buffers grow only as the payload arrives; NTLM NEGOTIATE and mechTypes at most 1 KiB | [files.zig](src/smb/files.zig): unit tests, `fuzz: file commands against a temporary share`, `file opens per connection are capped`, `pipe opens per connection are capped`, `file opens across connections are capped server-wide`, `LOCK needs read or write data access; unlocking doesn't`, `LOCK elements per request, locks per open, and locks per file are capped`; [conn.zig](src/smb/conn.zig): `readFrame grows its buffer as the payload arrives`, `a client trickling a frame is dropped at the frame's deadline`, `a client taking a frame slowly is dropped at the frame's deadline`, `each file command survives running out of memory at every allocation`, `a connection holds at most max_notifies pending notifies`; [server.zig](src/smb/server.zig): `a client that never signs in is dropped after the timeout`, `stop ends a host-adopted connection's task`, `peers count per IPv4 address and per IPv6 /64`, `a connection's rows cost only the connection, however many others have`; [handshake.zig](src/smb/handshake.zig): `a client that only echoes is dropped at its sign-in deadline`; [ntlm.zig](src/smb/auth/ntlm.zig): `an oversized NEGOTIATE is refused rather than kept`; [timed.zig](src/shared/timed.zig): `a peer that stops reading is cut off at the write's timeout` |
| 2 | Client paths → host paths | authenticated SMB users | `vfs.normalize` (rejects `..`, `:`, control and Windows-illegal characters), `vfs.resolve` (a walk beneath a descriptor for the share root, one component at a time, never following a symlink in the kernel; symlinks read and followed only inside the share root, at most 40); each open keeps its own physical host path in its own tree (`Open.path`, `Open.link`), so no other open, share, or refused open redirects its deletes, renames, or attribute changes, and each later operation re-walks it from `/` following no symlink (`vfs.entryOf`) and acts through the parent's descriptor, so a local swap is refused rather than followed; delete and rename act on a symlink itself; the share root itself is resolved at each TREE_CONNECT by `vfs.shareRoot`, walked from `/` a component at a time, following a symlink only in a directory root or the server's user owns and no group or others can write (`trust.linksTrusted`, [trust.zig](src/shared/trust.zig)) and that isn't at or beneath another share's root, else the share is unavailable, so neither a local user who can write beside a share's root nor an outer share's client can redirect it | [vfs.zig](src/smb/vfs.zig): `a share's root follows only symlinks root or the server put there`, `normalize`, `fuzz: normalize never yields a path that leaves the share`, `a directory swapped for a symlink sends no host path operation outside the share`, `a final name swapped for a symlink is acted on as the link, or refused`, `an entry resolved, then swapped, is reached through the descriptor resolve kept`, `resolve follows symlinks that stay in the share, and only those`, `resolve survives running out of memory at every allocation`, `a path is built from the names on disk, however a client spells them`; [files.zig](src/smb/files.zig): `names that leave the share are refused`, `deleting or renaming a symlink acts on the link, not its target`, `a hard link across shares: each handle acts on its own share's name`, `a rename gives every handle of the name its new name`, `a directory swapped for a symlink out of the share redirects no handle`, `run as root, a file with another hard link is refused before anything acts on it`, `a name's other Unicode spelling reaches the same opens, pending deletes included`; held share roots: [vfs.zig](src/smb/vfs.zig) `resolveAt resolves beneath a held root, which it borrows` (a root swapped for a link out after it is held), [server.zig](src/smb/server.zig) `a share root is held once for every tree that reaches it`; [handshake.zig](src/smb/handshake.zig): `a nested share's root follows no link inside another share`; [files.zig](src/smb/files.zig): `a rename whose target's directory moved after its walk walks again` |
| 2a | Symlink targets in a share | local users who can write the shared directories | `vfs.linkTarget`: the target worked out against the link's physical directory (a `..` after one of its names left to the walk, which takes it physically and refuses one above the root), refused (`STATUS_ACCESS_DENIED`) unless it stays under the share root, then walked again from the root descriptor; a final name swapped for a FIFO or a device after resolution is opened nonblocking and refused (`vfs.openAt`) | `fuzz: a symlink's target never leads out of the share`, `a target's .. after a symlinked name is taken physically, as the kernel does`, `a final name swapped for a FIFO is refused at once, not waited on` |
| 2b | Name folding (UTF-8 names from clients and the host) | authenticated SMB users; local users naming files | [fold.zig](src/shared/fold.zig): Unicode simple case folding from a compile-time table, invalid UTF-8 compared bytewise, used by the lookup fallback, share and notify path matching (TREE_CONNECT preferring the exact spelling), rename checks, `wildcardMatch`, and the store's refusal of fold-equal share names (`names.sameShare`) | `fuzz: folded comparison is an equivalence that prefixes agree with`, `simple case folding`, `invalid UTF-8 compares bytewise`, `the table covers CaseFolding.txt's C and S lines`, `a share name finds its own spelling before another case's` |
| 3 | Client wildcard patterns | authenticated SMB users | `vfs.wildcardMatch`: linear-time table, input at most 1024 bytes | `fuzz: wildcardMatch agrees with the reference matcher`, `wildcardMatch is fast on backtracking patterns` |
| 4 | Client offsets and sizes | authenticated SMB users | `vfs.checkRange` (≤ `maxInt(i64)` before any `off_t` cast); READ and WRITE ≤ 4 MiB; copy chunk limits | `client offsets beyond off_t are refused, not trapped`, `fuzz: file commands against a temporary share` |
| 5 | Authentication tokens | anyone on the network | `spnego.parseClientToken`, `ntlm.authenticate` (NTLMv2 only, constant-time proof check); SMB 3.1.1+ only, whose preauthentication integrity binds session keys to the negotiation, against downgrades; failed logons answered one per 500 ms per host (IPv4 address or IPv6 /64) across its connections, about 2 guesses a second (`Server.logonWait`, a slot taken before the proof is checked and given back by a success), and a logon whose slot would pass the sign-in deadline isn't checked, the connection dropped unanswered at the deadline | MS-NLMP 4.2.4 vectors, `fuzz: parseClientToken`, `fuzz: NEGOTIATE and AUTHENTICATE parsing`, `a logon whose slot is past the sign-in deadline goes unchecked and unanswered`, `a logon slot past the sign-in deadline isn't taken, and a success gives its slot back`, `a password changed during a logon refuses the session the old one signed in` |
| 6 | DCE/RPC on `IPC$` | anonymous sessions | `rpc.Pipe.write` (fragment length, auth trailer, 64 KiB stub cap, 256 KiB unread-response cap, requests only after a bind, one pass over the input) | `bind then NetrShareEnum level 1`, `a flood of PDUs is refused once responses back up`, `fuzz: DCE/RPC pipe` |
| 7 | UTF-16 names | all of the above | `wire.utf16ToUtf8` (invalid sequences become U+FFFD) | `fuzz: UTF-16 decoding round-trips` |
| 8 | Admin HTTP API | web pages in the admin's browser; local users | sign-in only with the running console's 256-bit token, compared in constant time (`Admin.signIn`), which reaches the browser in a link's fragment (kept out of request logs and, with `Referrer-Policy: no-referrer`, out of Referer); `X-Zsmbd: 1` on every POST, PUT, and DELETE; the session only in an `Authorization: Bearer` header the page sets from port-isolated `sessionStorage` (`bearerToken`), never a cookie, so other servers on `localhost` can't collect it; no CORS; 64 KiB body cap (a larger body closes the connection unread); at most 64 connections, 16 per host; 30 s to start a request, 30 s from its first byte for the head and body, 30 s per response write; a CSP that admits only the page's own script, by SHA-256 (`page_csp`); on loopback, a `Host` of `localhost`, `127.x.x.x`, `[::1]`, or `[::ffff:127.x.x.x]`; bodies parsed by `std.json` (std's parser, not fuzzed here) into typed structs, refusing unknown fields where a typo would drop a password | `fuzz: query and authorization parsing`, `a loopback console answers only to loopback names`, `the API answers over a socket: sign-in, then a share change by bearer token, not cookie`, `only the running console's token signs in, and stopping ends sessions`; interop `web-sign-in-with-printed-token`, `web-readonly-drops-mount` |
| 9 | The config file, and `--config -` on stdin | local users who can write it; the invoking user | `textconf.parse` (`split`'s quoting, `parseLine`, duplicates refused), with the CLI's rules for names, comments, absolute paths, and control characters ([names.zig](src/store/names.zig)), failures reported as `file:line`; a broken file keeps the last good contents and blocks writes; writes (`File.write`, `File.target`) walk the path from `/` a component at a time and follow a symlink only in a directory root or the writer owns and no group or others can write (`trust.linksTrusted`), so a user who can write the store's directory (NAME's, for `serve --user NAME`) can't swap in a link to have root's CLI or console write elsewhere; reads take the same walk, only a regular file opened without waiting, and in such a directory not one with another hard link, and a write refuses a file replaced or changed since the read, so no other file's lines reach one that user owns; as root, a file in a directory another user owns or can write goes to the directory's owner, and in such a directory no group or others may write it | `fuzz: config parsing and editing` (an edit renders text that parses back to the same records), `errors name their line`, `an entry the file can't hold is refused, and nothing changes`; [textfile.zig](src/store/textfile.zig): `a rewrite follows no symbolic link another user could have put there`, `a read takes only the file a write would replace, and a write only the file read`, `as root, a file in a directory another user owns goes to that user`; [trust.zig](src/shared/trust.zig): `links are trusted only in directories root or the process owns and others can't write` |
| 9a | `serve --share` | the invoking user | `ephemeral.Spec.addShare` (the config file's tokenizer and share options, `textconf.split` and `shareOptions`, and the validators of `zsmbd share NAME PATH`); shares never change, and none takes a stored share's name (`Db.addEphemeralShare`) | [policy/ephemeral.zig](src/policy/ephemeral.zig) and [store/store.zig](src/store/store.zig) unit tests, `fuzz: ephemeral share specs`; interop `ephemeral-share-cannot-take-stored-name` |
| 10 | Validation of admin input | admins, the CLI | [policy/auth.zig](src/policy/auth.zig): `validateUserName`, `validateShareName`, `validateSharePath`, `validateComment`, `normalizeSetting` | `validation` |
| 11 | SMB frames and compound chains | anyone on the network | `conn.readFrame` (4 MiB + 64 KiB cap), `conn.nextInChain` (alignment and bounds), `Credits` (message-ID window), `conn.smb1OffersSmb2`; bad or missing AES-CMAC signatures (`conn.signatureValid`, AES-CMAC or the AES-GMAC the client chose, its nonce per MS-SMB2 3.1.4.1, interim responses unsigned, so no GMAC nonce repeats) and plain frames on encrypting sessions refused, except an unsigned CANCEL (verified only when flagged signed, MS-SMB2 3.3.5.16) may end a pending CHANGE_NOTIFY on its connection; a transform frame (`conn.transformSession`, `conn.unseal`) that doesn't name a keyed session, match its size, decrypt, and carry only that session's requests closes the connection | [conn.zig](src/smb/conn.zig) unit tests, `fuzz: frames, compound chains, and credits`; [conn.zig](src/smb/conn.zig): `an AES-GMAC session signs by MS-SMB2 3.1.4.1, and leaves its interims unsigned`, [crypto.zig](src/shared/crypto.zig): `gmac: GCM's tag over the message, with nothing encrypted, the signature field as zeros`, `zsmbt` `session.gmac-signing` |
| 12 | NEGOTIATE, SESSION_SETUP, and TREE_CONNECT | anyone on the network (NEGOTIATE, SESSION_SETUP); SMB sessions (TREE_CONNECT) | `handshake.negotiate` (bounds-checked contexts, SHA-512 required, one of each context), `handshake.sessionSetup` (64 sessions per connection, never compounded, failed exchanges removed, mechListMIC checked in constant time, no binding or reauthentication), `handshake.treeConnect` and `shareName` (path syntax, share lookup, `vfs.shareRoot` (row 2), anonymous rules, 256 trees per session) | [handshake.zig](src/smb/handshake.zig) unit tests, `fuzz: NEGOTIATE, SESSION_SETUP, and TREE_CONNECT` |
| 13 | Control socket requests and replies | the same user's other processes (root too), such as the CLI and `zsmbd web`; anyone reaching the socket file | socket mode 0600 (umask 0177 while binding; a `serve --user NAME` binds it in a private directory of root's beside it, mode 0700 and checked after opening, through the directory's descriptor (a child `fchdir`s to it), so a link NAME swaps in isn't followed, gives it to NAME there through the directory's descriptor, and renames it into place (`listenOwned`), so NAME can't redirect the change of owner to another file); a change `serve` couldn't apply is `err`, not `ok 0` (`control.applied`), with the store's message escaped (`control.failure`); peer user ID the server's or root (`peerUid`, the user who called `listen`: root for `serve --user NAME`, which binds before it drops, so clients trust it as root), checked by both ends; a root client also trusts a socket bound by the socket file's owner (a `serve` started as that user, or one of that user's own), only when the file is a socket and its directory and every one above it belong to root or that owner and no group or others can write them (sticky `/tmp` included; over 64 levels not trusted) (`control.trusts`), so no third user could have bound it; one request line of at most 256 bytes; fixed verbs (`control.parse`); replies of at most 1 MiB, list lines parsed strictly, refusing control characters (`parseShareLine`, `parseUserLine`, `parseSourceLine`), and the CLI prints `serve`'s lists re-formatted from them, every field escaped (`printShares`, `printUsers`); reply text shown escaped (`names.escapeInto`), so a socket another user bound can't send escape sequences to root's terminal; a change is refused unless `serve` reads the file it edits (`list sources`); every read and write within 2 s on both ends, through `std.Io` (`timed`); never replaces a regular file or takes over a live socket | [control.zig](src/control/control.zig) unit tests (`a silent client times out, and the server goes on serving`, `a client gives up on a server that never answers`, `a client that stops reading a long reply is cut off at the timeout`, `root trusts a socket's owner only where no third user could put it`, `a socket's place: its owner, and each directory up to the root`, `a socket made for another user is theirs, made where they can't redirect it`, `a change serve can't apply is reported, not counted as applied`, `a reply's text is shown escaped, and list lines with control characters are refused`), [cli.zig](src/cli.zig): `serve's lists print as config-file lines, escaped, or not at all`, [names.zig](src/store/names.zig): `escaping leaves text alone and shows control characters`, `fuzz: control requests and replies`; interop `as-user-cli-reaches-socket`; [control.zig](src/control/control.zig): `the socket is bound in the directory held, not where its name now leads` |
| 14 | libsmbd's host (`Host`): shares, NT hashes | none (trusted), but share paths may move | C callers: NULL arguments refused, a user name over 256 bytes or holding a NUL is no user, strings copied in (`smbd_shares_add`), NT hashes wiped after use ([smbd_c.zig](src/smbd_c.zig)); share paths re-resolved at every TREE_CONNECT by `vfs.shareRoot` (following only trusted symlinks, row 2) and checked to be directories; names matched case-insensitively; host errors fail the request (`error.HostFailed`), not the server | [handshake.zig](src/smb/handshake.zig): `TREE_CONNECT: shares, IPC$, read-only, and anonymous sessions` (on `host.TestHost`); [test/c/smoke.c](test/c/smoke.c) |

## Secrets

| Secret | Stored as | Notes |
|---|---|---|
| SMB password | NT hash (MD4 of UTF-16LE) | Password-equivalent ("pass the hash"). In the config file (mode 0600; a warning when others can read it), or in memory. The web console sends the password to the server, which hashes it. |
| Console sign-in token | 256 bits from the OS's entropy (`randomSecure`), in memory | One per run of `zsmbd web`, printed to its terminal (not the log); ends with the process. |
| Session token | 256 bits from the OS's entropy (`randomSecure`), in memory | In a hash map; in the page's `sessionStorage`, sent as `Authorization: Bearer`; 12-hour sliding expiry; ended by sign-out or the end of `zsmbd web`. |
| NT hash digest | HMAC-SHA-256 keyed with a random per-server key, in memory | Each session keeps one, never the hash, so a changed password drops it (`hashDigest`, `reconcileUser`; a logon a change overlapped looks the hash up again, `userEpoch`); wiped when its row goes and as the rows grow, as are the HMAC context and `Server.init`'s copy of the key. |
| SMB session keys | in memory | Derived with `crypto.kdf`; wiped when the session ends, as are NTLM's exported key copy, RC4 states, MIC keys, and the HMAC and MD5 contexts keyed with the NT hash or a session key, and each frame's signing and sealing key copies. A pending `Notify` copies the one key its completion needs (`Session.protection`), so another thread can sign or seal it; the notify lists wipe the slots and buffers they leave ([secret.zig](src/shared/secret.zig)), and each copy is wiped once sent or dropped, so a copy outlives its session's keys only while its CHANGE_NOTIFY is pending. |

No secret is an argument: logins reach `serve` through the config file
or stdin (`--config -`). Plaintext passwords are wiped (`secureZero`)
after use in the CLI (its copy, the stdin buffer, and an overlong
line), `crypto.ntHash`'s buffer, and the web
console's request buffer and body; NT hashes are wiped as their lists
grow and when freed (`appendSecret`, `deinitSecret`). The config file's
text holds them, so every copy is wiped: a read goes into one buffer of
the file's size (`File.changed`), a rewrite is built in one buffer sized
up front (`textconf.render`), the parser's field scratch is wiped, and
so are `--config -`'s input and its reader's buffer; JSON values
parsed from a body live in a per-request arena, freed but not wiped. A
signal at a password prompt restores echo first.

## Review checklist for changes

- Every read of client data goes through `wire.slice` or checks its
  length first; no `@intCast` of a client value without a range check.
- Every client path goes through `vfs.normalize`, then `vfs.resolve`;
  every later operation on a stored host path goes through `vfs.entryOf`
  and its parent's descriptor, never a path the kernel walks.
- New parsers of untrusted input get a fuzz target
  ([shared/fuzz.zig](src/shared/fuzz.zig)) and a row in the table
  above.
- No lock is held across socket I/O
  ([ARCHITECTURE.md](ARCHITECTURE.md) section 9).
- Secrets never reach logs, URLs, or error messages.

## Fuzzing

`zig build test` runs each fuzz target on its seeds and 400
deterministic mutations of each, so CI catches regressions
reproducibly. `zig build test --fuzz=1M` adds Zig's coverage-guided
fuzzer, which saves crashing inputs in `.zig-cache/f/` and needs
`.zig-cache/tmp` (run `zig build test` first).

Bugs fuzzing found, since fixed:

- An integer overflow in the RPC parser on an auth length longer than
  the fragment, and unbounded stub growth from fragments without the
  last flag.
- A process-wide panic on WRITE, READ, or set-size offsets of 2^63 or
  more.
- Exponential time in the wildcard matcher (found while writing its
  target).
- Edits to `zsmbd.conf` that did nothing when a key appeared twice or
  also in a `[global]` section.

## Known gaps

- **AES nonces are random**, not counters (11 bytes for CCM, 12 for
  GCM, per message): a repeat under one key is negligible, not
  impossible.
- **Key copies.** Each pending CHANGE_NOTIFY copies its session's
  signing or encryption key (`Notify.protection`), wiped when it
  completes, which may be after a LOGOFF wiped the session's own keys
  (until the handle's CLOSE or the connection's end).
- **Linux casefolding directories** (`chattr +F`): a name found in
  another case keeps the client's spelling in its host path, so the
  checks that compare paths (an open beneath a directory being renamed,
  a pending delete's name) can miss an open made through another
  spelling. Inside the share.
- **Directory work for signed-in users.** A wildcard pattern of up to
  1024 bytes costs its length times each name's per entry, and a missed
  lookup lists the directory for other spellings (`findCaseless`).
  Both are linear and need a session; a cache would trade memory for
  them.
- **In-progress sessions don't expire.** A connection keeps up to 64,
  each at most 2 KiB, while it sends a frame a minute; the connection
  caps bound the total.
- **No TLS on the web console.** It listens on 127.0.0.1 by default;
  elsewhere the sign-in token, session tokens, and SMB passwords cross
  plain HTTP.
- **No `Host` header check off loopback.** A console on another address
  (`zsmbd web 0.0.0.0:PORT`) accepts any `Host`, so a DNS-rebinding page
  reaches it as same-origin, but without a session token or the
  256-bit token it can't sign in.
- **A root `serve` without `--user` handles requests as root**: SMB
  parsing runs as root, users' file access inside a share is root's
  (files with more than one hard link are refused, since a local user
  could have linked one in from elsewhere on the volume), a
  share may be `/`, and the console token then amounts to root on the
  host. It warns at start; `serve --user NAME` binds, then becomes NAME
  (checked: setuid(0) fails) before any request, and `setcap
  cap_net_bind_service` or systemd's `AmbientCapabilities` lets a user
  bind port 445 on Linux.
- **`--user` on musl** looks NAME up in `/etc/passwd` and `/etc/group`
  only, without NSS (LDAP, for one); inferred from musl's design, not
  tested.
- **The sign-in token lasts as long as `zsmbd web`.** Anyone who reads
  the terminal or journal later can still sign in; restart `zsmbd web`
  to retire it.
- **An unsigned CANCEL can end a signed session's CHANGE_NOTIFY**
  (MS-SMB2 3.3.5.16 verifies only CANCELs flagged signed): an on-path
  attacker forces a re-list. Refusing them left clients waiting.
- **The console's per-host cap does nothing on loopback**, where every
  local user is 127/8; a local user can hold its 64 connections,
  reconnecting at least every 30 s.
- **The token is the only account.** Whoever holds it administers
  everything; there are no per-person accounts or roles. It is printed
  to the terminal that started `zsmbd web`, which may be captured (a
  service manager's journal, for one).
- **Few spec vectors for SMB crypto.** Only AES-CMAC has a known-answer
  test (AES-GMAC is checked against `std`'s AES-GCM, whose tag it is);
  key derivation, signing, and encryption are checked against
  in-test clients, real clients (Linux, macOS, Windows; macOS 15's keys
  verified independently from a capture), and `zsmbt`, not published
  vectors.
- **The NTLM AUTHENTICATE MIC** (MS-NLMP 3.2.5.1.2) is verified only
  when the client says it sent one (MsvAvFlags); otherwise the SPNEGO
  mechListMIC and the preauth-bound keys cover tampering.
- **Open descriptors follow their files.** A file or directory a local
  user moves out of a share stays reachable through the handles already
  open on it.
- **File system calls can't be canceled.** [vfs.zig](src/smb/vfs.zig)
  calls libc directly, not through `std.Io`, so a call stuck on a hung
  file system holds its connection's task. Paths are walked before the
  server lock is taken (a close's pending delete, a failed CREATE's
  cleanup, a rename and its replaced target), so the lock covers single
  calls through descriptors already open; it still covers a walk when a
  pending delete's name changed between the walk and the lock, or a
  rename in a Linux casefolding directory compares spellings that differ
  in a directory, and one call stuck under it stalls every connection.
- **Pending deletes outlive a tightening change.** A connection dropped
  because its share turned read-only, moved, or went away still deletes
  what its handles had marked, at the names they marked, as Windows
  deletes at handle close.
- **Byte-range locks** are advisory among SMB clients only.
- **Unwatched writes.** Without a task to spare for its watchdog, a
  large write to a client that stops reading can block its connection
  (and its write lock) until the client leaves or is kicked.
- **Text-file writes** from two processes at once can lose one change.
- **Share paths and store files through others' symlinks don't work.**
  A share's path, or a store file's, that goes through a symlink in a
  directory another user owns or can write (`/tmp`, say, or a user's
  home under a root `serve`) is refused rather than followed; give the
  real path.
- **macOS ACLs aren't read.** The link-trust rule
  ([trust.zig](src/shared/trust.zig)) sees a directory's owner and mode
  bits; on macOS an ACL letting others write a directory doesn't show in
  them, so a link there counts as trusted.
- **A pending delete through a link blocks its target.** A client that
  may delete a symlink in one share can, while it holds the handle,
  make opens of the link's target (in any share reaching it) answer
  `STATUS_DELETE_PENDING`; denial only, ending with the handle.
