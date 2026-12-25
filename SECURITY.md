# Security

Who and what zsmbd trusts, every parser of input from outside that trust, with its bounds and fuzz target, and the secrets it holds. [docs/reference.md](docs/reference.md) specifies the guards and records the accepted weaknesses as `Limit:` lines; [ARCHITECTURE.md](ARCHITECTURE.md) explains the mechanisms; [DEVELOPMENT.md](DEVELOPMENT.md#reviewing-changes) has the review checklist and how to fuzz.

## Reporting a vulnerability

Open a private security advisory on the GitHub repository (Security, then Report a vulnerability), not a public issue.

## Trust

| Who or what | Trusted | Guarded by |
| --- | --- | --- |
| Hosts on the network | No: anyone reaching the SMB port sends any bytes | Every parser below; [Resource limits](docs/reference.md#resource-limits): 1,024 connections, 256 per IPv4 address or IPv6 /64, 60 s to sign in, frame deadlines, write watchdogs; SMB 3.1.1 only, whose preauthentication integrity binds session keys to the negotiation; failed logons answered one per 500 ms per host |
| Anonymous sessions | Only for `IPC$` and guest shares, which need signing and encryption off | DCE/RPC caps; dropped at the sign-in deadline unless they reach a share other than `IPC$` |
| Signed-in SMB users | Within the shares they reach, as their share's options allow | Paths normalized and walked a component at a time beneath the share root's descriptor, symbolic links followed only inside the share (at most 40), the kernel following none; offsets checked before any `off_t` cast; opens, locks, leases, lease breaks, sessions, trees, and notifies capped; tightening changes drop their connections |
| Local users who can write shared directories | No | Link targets worked out against the link's physical directory and walked again from the root; a final name swapped for a FIFO, a device, or another kind refused; each open's host path re-walked following no link; files with another hard link refused as root, and otherwise in directories others can write; attribute changes by name only while the name holds the opened file |
| Local users who can write beside a share's root or the config file's directory | No | Share roots and store files reached through a symbolic link only where root or the server's user owns the directory and no group or others can write it ([trust.zig](src/shared/trust.zig)); a store write refuses a file replaced or changed since it was read; as root, a file in another user's directory goes to that user |
| The server of a share `bench run` measures | No: it controls the share's files, links, and `zsmbd-bench.txt` | No symbolic link followed inside ROOT; files it times created exclusively, relative to directories opened without following links; `zsmbd-bench.txt` and `zsmbd-bench.bin` opened only as regular files, without waiting on a FIFO, the latter read only to its size; the facts' parser below ([reference](docs/reference.md#bench), Share's links) |
| Local users who can write `bench seed`'s DIR | No | DIR refused unless the caller or root owns it and no group or others can write it; both files written aside and renamed into place, replacing a planted link rather than writing through it ([reference](docs/reference.md#bench), Seed's DIR) |
| Web pages in the admin's browser | No | The console's 256-bit sign-in token, in a link's fragment, traded for a bearer session token in `sessionStorage`, never a cookie; `X-Zsmbd: 1` on every change; no CORS; on loopback, only loopback `Host` names; a CSP admitting only the page's own script; 64 connections, 16 per host, 64 KiB bodies, 30 s deadlines |
| Whoever holds the console's token | Yes: the administrator | Nothing more; no accounts or roles (a `Limit:`) |
| `serve`'s user and root | Yes: they administer zsmbd | The control socket answers only them (mode 0600, peer user IDs checked at both ends); a root client trusts a socket bound by another user only where no third user could have put it; replies' text escaped before a terminal sees it; as root, `serve --run-as NAME` binds, then takes NAME's IDs and groups for good, checked, before any request |
| The config file and `--config -` | Yes, as its owner's: hand edits are the admin's | Parsed strictly, with the CLI's rules for names, paths, comments, and control characters, failures reported as `file:line`; a broken file keeps the last good contents and blocks writes |
| CLI arguments, stdin, and environment | Yes: the invoking user's, acting as themselves (zsmbd is never setuid) | Strict parsing; secrets only on stdin, never in argv |
| Embedders of libsmbd (`Host`) | Yes: they supply shares, NT hashes, and the log | C callers' NULL arguments refused, user names over 256 bytes or holding a NUL treated as no user, strings copied in, NT hashes wiped after use; share paths re-resolved at every TREE_CONNECT; host errors fail the request, not the server |
| The kernel, libc, and the user database | Yes: administered by root | `--run-as NAME` looked up once, at start |

## Parsers of untrusted input

Each one bounds-checks every read and refuses rather than traps; [wire.zig](src/shared/wire.zig)'s `slice` checks each length before taking it, failing with `error.Malformed`. Fuzz targets are tests beside their parsers, on the harness in [fuzz.zig](src/shared/fuzz.zig).

| Input | Parser | Bounds | Fuzz target |
| --- | --- | --- | --- |
| SMB frames and compound chains | `conn.readFrame`, `conn.nextInChain`, `Credits`, `conn.smb1OffersSmb2` ([conn.zig](src/smb/conn.zig)) | Frames at most 4 MiB + 64 KiB, their buffers grown as bytes arrive; chains aligned and in bounds; a message-ID window; missing or bad signatures refused (AES-CMAC, or AES-GMAC with MS-SMB2 3.1.4.1's nonce, interims unsigned), but an unsigned CANCEL may end a CHANGE_NOTIFY (a `Limit:`) | `fuzz: frames, compound chains, and credits` |
| Transform frames | `conn.transformSession`, `conn.unseal` ([conn.zig](src/smb/conn.zig)) | Must name a keyed session, match its size, decrypt, and carry only that session's requests, else the connection closes | `fuzz: frames, compound chains, and credits` |
| NEGOTIATE, SESSION_SETUP, TREE_CONNECT | `handshake.negotiate`, `sessionSetup`, `treeConnect`, `shareName` ([handshake.zig](src/smb/handshake.zig)) | Contexts bounds-checked, one of each, SHA-512 required; 64 sessions per connection, never compounded, no binding or reauthentication; 256 trees per session | `fuzz: NEGOTIATE, SESSION_SETUP, and TREE_CONNECT` |
| SPNEGO tokens | `spnego.parseClientToken` ([spnego.zig](src/smb/auth/spnego.zig)) | DER lengths within the token; mechTypes at most 1 KiB; mechListMIC checked in constant time | `fuzz: parseClientToken` |
| NTLM messages | `ntlm.authenticate` ([ntlm.zig](src/smb/auth/ntlm.zig)) | NTLMv2 only; NEGOTIATE at most 1 KiB; proofs compared in constant time | `fuzz: NEGOTIATE and AUTHENTICATE parsing` |
| File commands | `files.dispatch` ([files.zig](src/smb/files.zig)) | Offsets at most `maxInt(i64)` (`vfs.checkRange`); READ and WRITE at most 4 MiB; copy-chunk requests at most 256 chunks of 1 MiB, 16 MiB each and per frame; 64 lock elements per LOCK; lease contexts exactly 32 or 52 bytes, one per CREATE, their epochs wrapping; 8 leases per connection on a file, and 1,024 lease breaks waiting per connection, past which it is dropped | `fuzz: file commands against a temporary share` |
| Client paths | `vfs.normalize`, `vfs.resolve` ([vfs.zig](src/smb/vfs.zig)) | `..`, `:`, control and Windows-illegal characters refused; walked beneath the share root's descriptor | `fuzz: normalize never yields a path that leaves the share` |
| Symbolic-link targets in a share | `vfs.linkTarget` ([vfs.zig](src/smb/vfs.zig)) | Refused unless the target stays under the share root, then walked again from it | `fuzz: a symlink's target never leads out of the share` |
| Wildcard patterns | `vfs.wildcardMatch` ([vfs.zig](src/smb/vfs.zig)) | Linear time; at most 1,024 bytes | `fuzz: wildcardMatch agrees with the reference matcher` |
| Name folding | [fold.zig](src/shared/fold.zig) | Unicode simple case folding from a compile-time table; invalid UTF-8 compared bytewise | `fuzz: folded comparison is an equivalence that prefixes agree with` |
| UTF-16 names | `wire.utf16ToUtf8` ([wire.zig](src/shared/wire.zig)) | Invalid sequences become U+FFFD | `fuzz: UTF-16 decoding round-trips` |
| DCE/RPC on `IPC$` | `rpc.Pipe.write` ([rpc.zig](src/smb/rpc.zig)) | Fragment lengths and auth trailers checked; 64 KiB stubs; 256 KiB of unread responses; requests only after a bind | `fuzz: DCE/RPC pipe` |
| Console requests | [web/server.zig](src/web/server.zig): queries, `Authorization`, and `std.json` bodies (std's parser, not fuzzed here) into typed structs | 64 KiB bodies; unknown fields refused where a typo would drop a password | `fuzz: query and authorization parsing` |
| Control socket requests and replies | `control.parse`, `parseShareLine`, `parseUserLine`, `parseSourceLine` ([control.zig](src/control/control.zig)) | Requests one line of at most 256 bytes, fixed verbs; replies at most 1 MiB, list lines with control characters refused, all text shown escaped; 2 s per read and write | `fuzz: control requests and replies` |
| `bench run`'s server facts | `bench.relay` ([root.zig](src/bench/root.zig)) | The share's `zsmbd-bench.txt`: at most 4 KiB and 32 lines; only `NAME VALUE` lines, NAME at most 32 of `[a-z0-9-]`, VALUE's bytes outside printable ASCII escaped | `fuzz: bench's server lines` |
| The config file, and `--config -` | `textconf.parse` ([textconf.zig](src/store/textconf.zig)) | Files at most 16 MiB, stdin at most 1 MiB; `split`'s quoting, duplicates refused, [names.zig](src/store/names.zig)'s rules; an edit renders text that parses back to the same records | `fuzz: config parsing and editing` |
| `serve --share` | `ephemeral.Spec.addShare` ([ephemeral.zig](src/policy/ephemeral.zig)) | The config file's tokenizer and share options; none takes a stored share's name | `fuzz: ephemeral share specs` |

Trusted, so not fuzzed: CLI arguments ([main.zig](src/main.zig), [cli.zig](src/cli.zig)) and libsmbd's host calls ([smbd_c.zig](src/smbd_c.zig)).

A new parser of untrusted input gets a fuzz target and a row here.

## Secrets

| Secret | Stored as | Notes |
| --- | --- | --- |
| SMB password | NT hash (MD4 of UTF-16LE) | Password-equivalent ("pass the hash"). In the config file (mode 0600; a warning when others have any access), or in memory. The web console sends the password to the server, which hashes it. |
| Console sign-in token | 256 bits from the OS's entropy (`randomSecure`), in memory | One per run of `zsmbd web`, printed to its terminal (not the log); ends with the process. |
| Session token | 256 bits from the OS's entropy (`randomSecure`), in memory | In a hash map; in the page's `sessionStorage`, sent as `Authorization: Bearer`; 12-hour sliding expiry; ended by sign-out or the end of `zsmbd web`. |
| NT hash digest | HMAC-SHA-256 keyed with a random per-server key, in memory | Each session keeps one, never the hash, so a changed password drops it (`hashDigest`, `reconcileUser`; a logon a change overlapped looks the hash up again, `userEpoch`); wiped when its row goes and as the rows grow, as are the HMAC context and `Server.init`'s copy of the key. |
| SMB session keys | In memory | Derived with `crypto.kdf`; wiped when the session ends, as are NTLM's exported key copy, RC4 states, MIC keys, the HMAC and MD5 contexts keyed with the NT hash or a session key, and each frame's signing and sealing key copies. A pending `Notify` copies the one key its completion needs (`Session.protection`), wiped once sent or dropped ([secret.zig](src/shared/secret.zig)). |

No secret is an argument: logins reach `serve` through the config file or stdin (`--config -`). Plaintext passwords are wiped (`secureZero`) after use in the CLI (its copy, the stdin buffer, and an overlong line), `crypto.ntHash`'s buffer, and the web console's request buffer and body; NT hashes are wiped as their lists grow and when freed (`appendSecret`, `deinitSecret`). The config file's text holds them, so every copy is wiped: a read goes into one buffer of the file's size (`File.changed`), a rewrite is built in one buffer sized up front (`textconf.render`), the parser's field scratch is wiped, and so are `--config -`'s input and its reader's buffer; JSON values parsed from a body live in a per-request arena, freed but not wiped. A signal at a password prompt restores echo first.
