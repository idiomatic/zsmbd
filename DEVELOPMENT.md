# zsmbd development plans

Unbuilt work: Open is intended; Not planned awaits a reason. Built
work is documented beside its code
([test/torture](test/torture/README.md),
[test/interop](test/interop/README.md),
[src/smb/README.md](src/smb/README.md)), its state in
[ARCHITECTURE.md](ARCHITECTURE.md) section 13; a built plan moves
there.

## Routine

Each covers only what changed since the commit it last looked at, and
its findings go under [Review findings](#review-findings) until fixed or
accepted as a limit (noted where it applies, with why).

| Task | Scope | Last done | Commit |
|---|---|---|---|
| Security review | Untrusted SMB clients (before and after signing in), share confinement and symlink races, authentication and crypto, resource limits, the web console, the control socket, secrets at rest, and the CI and release supply chain | 2026-12-04 | `12a4687` |
| Code review | libsmbd and zsmbd: correctness, clarity, and conformance to [AGENTS.md](AGENTS.md) and the [specifications](docs/specifications/README.md) | 2026-12-04 | `12a4687` |
| Documentation audit | Every document against current behavior and [AGENTS.md](AGENTS.md) | 2026-12-04 | `12a4687` |
| Interoperability | By hand from current macOS (Finder, `mount_smbfs`) and Windows (Explorer, `net use`) clients, with captures; [test/interop](test/interop/README.md) covers Linux in CI; `zsmbt` under `--profile samba` and `--profile windows` against those servers | 2026-12-04 (macOS 27.2, Windows 11) | `b8c88e9` |
| Performance baseline | Sequential read and write throughput (signed and encrypted), metadata-heavy work (Finder listings, `git status`, `rsync`), server-side copies, and latency by connection count, from Linux and macOS clients; profile the hot paths; record the numbers here | Never | |
| Crash consistency | Kill `serve` at many points (mid-write, mid-rename, during a store or users-file rewrite, with delete-on-close pending); check the store, the text files, and the shares afterward, and that clients reconnect | Never | |
| Fuzzing campaign | Long ReleaseSafe `--fuzz` runs of every target ([SECURITY.md](SECURITY.md#fuzzing)), on macOS and Linux, beyond CI's weekly 5 hours; triage and fix what's found | Never | |
| Spec traceability | Each [AGENTS.md](AGENTS.md) line to the code that implements it and a test that checks it; behavior with no line | Never | |
| libsmbd API review | The public surface embedders use (Humboldt first), in Zig and in [smbd.h](include/smbd.h): minimal, consistent, documented, and stable enough for 1.0 | Never | |
| Screenshots | The web console, for the README | Never | |

## Open

### Review findings

From the 2026-12-04 code review, security audit, and documentation audit
of `12a4687` (covering `facf08e..12a4687`), with the 2026-11-29 findings
still open; most severe first. "Reproduced" means run (a scratch test or
build); the rest were read from code.

#### Security: SMB clients

* **High.** No limit on opens per session or connection
  ([files.zig:566](src/smb/files.zig:566) `createPipe`,
  [files.zig:495](src/smb/files.zig:495) `register`). An anonymous
  session (allowed unless `encrypt = yes`) opens `IPC$` pipes without
  end, about 8,000 per 4 MiB frame, until memory runs out; a signed-in
  user or guest does the same with files until descriptors run out and
  `accept` fails for everyone. `closeEveryOpen` and
  `closeSessionOpens` ([files.zig:655](src/smb/files.zig:655)) restart
  the map iterator per close, so teardown is quadratic. Fix: cap opens
  per session (Windows: 16,384) and pipes at a few, refusing with
  `STATUS_INSUFFICIENT_RESOURCES`; close in one pass; a test and a
  [SECURITY.md](SECURITY.md) row. (Reproduced: 20,000 pipe opens in 5
  frames.)
* **Medium.** Turning `signing_required` on leaves guests a way in.
  `shareTarget` ([handshake.zig:429](src/smb/handshake.zig:429)) checks
  only the rule promised at NEGOTIATE, and `staleOnSettings`
  ([server.zig:278](src/smb/server.zig:278)) drops only connections
  whose anonymous session already holds a share tree; on any other
  connection negotiated before the change, a new anonymous session
  reaches a `guest_ok` share unsigned, and new user sessions don't sign.
  Breaks [AGENTS.md](AGENTS.md)'s guest rule. Fix: refuse when
  `c.neg.signing_required or c.srv.signingRequired()`, and on
  tightening drop connections whose NEGOTIATE didn't promise signing.
  (Reproduced: TREE_CONNECT to the guest share returned success.)
* **Medium.** Connections that never sign in can hold every slot: the
  pre-sign-in timeout is per read ([conn.zig:632](src/smb/conn.zig:632)
  `mayIdle`, [timed.zig:45](src/shared/timed.zig:45)), so an ECHO every
  59 s, or a byte of a frame, keeps one forever; 4 IPv4 addresses (256
  each) or one IPv6 host fill all 1,024. The comment at
  [conn.zig:627](src/smb/conn.zig:627) and [SECURITY.md](SECURITY.md)
  row 1 overstate the guard. Fix: a deadline from accept (say 60 s) to
  reach a keyed session or a guest tree; count IPv6 per /64; correct
  both texts.
* **Medium.** Byte-range locks are unbounded and need no access
  ([files.zig:808](src/smb/files.zig:808) `lock`,
  [files.zig:256](src/smb/files.zig:256) `lockConflict`): one LOCK
  carries about 174,000 elements, each checked against every lock, and
  every READ, WRITE, and copy chunk scans the list, all under the
  server lock, so one user stalls every client; an open with only
  `FILE_READ_ATTRIBUTES` (a read-only guest) can lock a file exclusively
  and block other shares' I/O to it. Fix: cap locks per open and node
  (say 4,096) and elements per request; require read or write data
  access, as NTFS does. (Reproduced: 100,000 locks from 100 requests.)
* **Low–medium.** `Node.path` is the last opener's path
  ([server.zig](src/smb/server.zig) `getNode`), used by
  delete-on-close, rename, `setTimesPath`, `chmodPath`, and
  `statOpen`: with hard links or bind mounts across shares, a client
  acts on the other share's path, even a read-only one. `getNode`
  rewrites it before the sharing and delete-pending checks
  ([files.zig:499](src/smb/files.zig:499)), so even a refused open moves
  it. Keep the path per open, or check it is under the tree's root.
* **Low.** Copy chunk charges credits for the IOCTL's size, not the
  data ([files.zig:1558](src/smb/files.zig:1558),
  [conn.zig:619](src/smb/conn.zig:619)): one 4 MiB frame asks for about
  8 GiB each of reads and writes. Charge by total chunk length, or cap
  copy bytes per frame.
* **Low.** The reply buffer keeps its capacity
  ([conn.zig:649](src/smb/conn.zig:649)): after one large compound READ,
  about 16 MiB stays allocated per idle signed-in connection. Shrink it
  after a reply over, say, 64 KiB.
* **Low.** An unsigned CANCEL ends a signed session's pending notify
  ([conn.zig:973](src/smb/conn.zig:973)); only sealed ones are
  protected. MS-SMB2 3.3.5.2.4 fails unsigned requests on a signing
  session. An on-path attacker only forces a re-list. Fix: carry whether
  the CANCEL verified a signature, and skip `.sign` notifies without it.
* **Low.** `setConfig` swallows `staleOnSettings`'s out-of-memory
  ([server.zig:269](src/smb/server.zig:269)), leaving sessions the
  tightening should drop; and a SESSION_SETUP that read
  `encryptRequired()` before the change but registers after the scan
  keeps `protect != .seal`. Return the error; re-check after
  `watchSession`.
* **Info.** Some error responses on a signing session go out unsigned
  (a related first request, an inherited failure, a too-small credit
  charge: [conn.zig:892](src/smb/conn.zig:892)); MS-SMB2 3.3.4.1.1 wants
  them signed. Predates `facf08e`. Attach the session's signer.
* **Info.** `ntlm.authenticate` leaves the exported session key copy and
  the RC4 state unwiped on the stack
  ([ntlm.zig:298](src/smb/auth/ntlm.zig:298)), as conn.zig does its
  `Seal` and `Signer` copies. `secureZero` them.
* **Info.** The 500 ms failed-logon delay is per connection
  ([handshake.zig:328](src/smb/handshake.zig:328)): one address with 256
  connections tries about 512 passwords a second. Add a per-address or
  global budget, or record a `Limit:`.
* **Info.** Paths are re-walked from `AT_FDCWD`, so a local user with
  write access to a share can swap in a symlink and, with `serve` as
  root, escape it (CVE-2021-20316 class); use `openat2(RESOLVE_BENEATH)`
  on Linux and `O_NOFOLLOW_ANY` on macOS ([SECURITY.md](SECURITY.md)
  Known gaps).

#### Security: local and web

* **Medium.** The control socket's 2 s timeouts use `setsockopt`
  outside `std.Io` ([control.zig:261](src/control/control.zig:261)
  `setTimeouts`); when one fires, Zig treats `EAGAIN` as a programmer
  bug, so in a Debug build (the default, and CI's interop builds) a
  same-user process that connects and stays silent kills `serve`, and a
  slow `serve` kills a Debug CLI or `zsmbd web`. ReleaseSafe answers an
  error. Fix: read and write through `timed.Reader` and `timed.Writer`,
  as the console does. (Reproduced: `serve` exited 134.)
* **Medium.** The session cookie reaches other ports: cookies and
  SameSite ignore the port, so the admin's browser sends
  `zsmbd_session` to any other server on `localhost`, whose owner can
  replay it for 12 hours (root-equivalent when `serve` runs as root)
  ([server.zig:348](src/web/server.zig:348)). Fix: keep the session
  secret in port-isolated `sessionStorage` and send it in a header
  (which also makes `X-Zsmbd` redundant), or require that header
  alongside the cookie. (Inferred; not tried in a browser.)
* **Low.** `serve` keeps root after binding port 445
  ([serve.zig:45](src/serve.zig:45)): SMB parsing runs as root, users'
  file access is root's inside a share, a share may be `/`, and the
  console token amounts to root on the host. [SECURITY.md](SECURITY.md)
  doesn't say so. Document it; better, run with `CAP_NET_BIND_SERVICE`
  or an adopted socket, or drop to a configured user after binding.
* **Low.** The console's 409 for ephemeral entries fails open: when
  `serve`'s list can't be fetched (a timeout, a denial, a reply over
  1 MiB), `shares` and `users` fall back to the files
  ([server.zig:377](src/web/server.zig:377)) and the change is written.
  A request queued behind another can hit the 2 s timeout unprovoked.
  Fix: with a control path set, refuse changes (503) unless the list
  came back or no `serve` runs.
* **Low.** The console's 30 s timeout is per read
  ([server.zig:151](src/web/server.zig:151)) with no per-address cap, so
  one slow client holds all 64 connections. Add a whole-request
  deadline and a per-address cap.
* **Low.** `list activity` is unbounded on `serve`'s side
  ([server.zig:489](src/smb/server.zig:489)); past the console's 1 MiB
  (`max_list`) it falls back to `no_activity`, which claims `serve`
  isn't running and skips the share toggle's disconnect warning, so SMB
  users can hide from the console. Cap the rows written, and say
  "activity unavailable" instead.
* **Low.** Changing a password doesn't drop the user's sessions
  ([server.zig:497](src/web/server.zig:497), [cli.zig:228](src/cli.zig:228)):
  `reconcileUser` drops only users left with no password, so rotating a
  leaked one leaves the attacker connected. Treat a new hash as
  tightening, and list it in [AGENTS.md](AGENTS.md)'s rule.
* **Info.** The page's CSP allows inline scripts
  ([server.zig:288](src/web/server.zig:288)); safe while it uses only
  `textContent`, but the Activity view will show client-chosen names,
  so move to a script hash or nonce before building it.
* **Info.** A console on `[::ffff:127.0.0.1]` isn't counted as loopback
  ([server.zig:567](src/web/server.zig:567) `isLoopback`), so it skips
  the `Host` check.
* **Info.** The sign-in token works for the life of `zsmbd web`
  ([server.zig:198](src/web/server.zig:198)); anyone reading the
  terminal later can sign in. Limit its uses or age, or say so in
  [SECURITY.md](SECURITY.md).
* **Info.** Secrets freed unwiped: `Cli.stdin_buf` after `--users -`
  ([cli.zig:105](src/cli.zig:105)), parsed `UserRec` and ephemeral
  hashes ([textusers.zig:66](src/store/textusers.zig:66),
  [store/ephemeral.zig:21](src/store/ephemeral.zig:21)), a password
  line over 1,024 bytes ([cli.zig:163](src/cli.zig:163)), and
  `crypto.ntHash`'s reallocated buffers
  ([crypto.zig:86](src/shared/crypto.zig:86)). Wipe them, or weaken the
  Secrets claim.
* **Info.** `EchoGuard` ([cli.zig:173](src/cli.zig:173)) restores echo
  on SIGINT and SIGTERM only; add SIGQUIT and SIGHUP.
* **Info.** CI: `dist-macos` takes Zig from `setup-zig` (minisign, no
  SHA-256 pin) with its cache on ([ci.yml:175](.github/workflows/ci.yml:175));
  `actions/checkout` keeps `persist-credentials`; the release job
  doesn't check that the tag is on `main`.
* **Info.** `x86_64_v2+aes+avx` releases SIGILL on AVX-less NAS CPUs
  (Goldmont, Tremont); a generic x86_64 archive would serve them at
  software-AES speed.

#### Bugs: SMB

* **Medium.** Deleting or renaming a symlink acts on its target
  ([vfs.zig:617](src/smb/vfs.zig:617), [files.zig:636](src/smb/files.zig:636),
  [files.zig:1351](src/smb/files.zig:1351)): `resolve` replaces the
  link's path with the target's, so delete-on-close unlinks the target
  and leaves the link dangling, and a rename moves the target. Windows
  and Samba act on the link. Fix: `lstat` the open's own name before a
  delete or rename and refuse a symlink, or keep the link's own path
  per open. (Reproduced.)
* **Medium.** On case-insensitive host file systems a node's path keeps
  its latest opener's spelling, and `renameNodes` rewrites paths by
  exact prefix, so renaming `foo` leaves a node opened as `FOO/x` with a
  stale path, used by delete-pending `unlink`, `setTimesPath`,
  `chmodPath`, and descriptor-less `statOpen`. A rename also updates
  only the renaming handle's `rel_path`, so the node's other handles
  (perhaps another connection's) report the old name. `renameNotifies`
  ([conn.zig:308](src/smb/conn.zig:308)) matches exactly too, so a
  notify queued under another spelling doesn't follow a renamed
  directory. Key on `(dev, ino)`, or canonicalize the spelling in
  `resolve`; match notifies with `eqlFold` and `underFold`.
* **Low.** A CREATE of an existing file with delete-on-close that fails
  after registering deletes the file ([files.zig:411](src/smb/files.zig:411)):
  `delete_on_close` is set first and `closeOpen` honors it. Set it after
  the last fallible step. (Reproduced.)
* **Low.** Out of memory at the last close drops a pending delete
  ([files.zig:633](src/smb/files.zig:633)): the path copy fails before
  the unlink. Unlink `n.path` first. (Reproduced.)
* **Low.** A replacing rename checks the target is not open under one
  lock hold and renames under another
  ([files.zig:1452](src/smb/files.zig:1452), [files.zig:1463](src/smb/files.zig:1463)),
  and a target that appears meanwhile is replaced unchecked; the
  replaced file's node then names the renamed file. Re-check under the
  lock just before `vfs.rename`.
* **Low.** A same-inode target is treated as a case-only rename
  ([files.zig:1442](src/smb/files.zig:1442)): renaming `a.txt` onto its
  hard link `b.txt` replaces `b.txt` without ReplaceIfExists, and a
  symlink target misplaces the file. Treat it as case-only only when
  the names fold equal.
* **Low.** The case-only rename's temporary name is predictable and its
  first step overwrites ([files.zig:1489](src/smb/files.zig:1489)
  `renameCase`). Use `vfs.renameNew` and retry on `Exists`.
* **Low.** MAXIMUM_ALLOWED and MxAc on a read-only file drop DELETE
  ([files.zig:365](src/smb/files.zig:365), [files.zig:440](src/smb/files.zig:440)),
  though an explicit DELETE is granted and MS-FSA 2.1.5.1.2.1 strips
  only write rights. One helper for both, stripping write rights only.
* **Low.** A timestamp past about year 30828 overflows `unixToNt`'s
  `@intCast` ([proto.zig:391](src/smb/proto.zig:391)) and panics
  `serve` (ReleaseSafe); a local user can set one on some Linux file
  systems (inferred). Saturate.
* **Low.** A CREATE that makes a file or directory and then fails leaves
  it on disk, unannounced ([files.zig:470](src/smb/files.zig:470));
  predates `facf08e`. Remove it on those failure paths.
* **Low.** When `handle` fails after writing part of a body, the
  response carries that truncated body under an error status
  ([conn.zig:829](src/smb/conn.zig:829) `answer`). Shrink to the header
  in the `catch`.
* **Info.** An attribute-only OVERWRITE of a file the host won't open
  read-write answers UNEXPECTED_IO_ERROR, not ACCESS_DENIED
  ([files.zig:488](src/smb/files.zig:488) `openHost`): add `!p.trunc`.
* **Info.** `bytes_written` doubles as a "modified" flag
  ([files.zig:1295](src/smb/files.zig:1295)), and CREATE's overwrite
  sets neither, so its close sends no notify. Use a `modified` bool.
* **Info.** DELETE needs a host descriptor
  ([files.zig:233](src/smb/files.zig:233)), so a non-root `serve` can't
  delete a file it can't read, even in a writable directory.
* **Info.** `listDir` treats a `readdir` error as the end
  ([vfs.zig:427](src/smb/vfs.zig:427)); `findCaseless` lists the whole
  directory for every missing name, so creating N files costs O(N²).
* **Info.** Lock ranges that overflow 2^64 are accepted
  ([files.zig:841](src/smb/files.zig:841)); MS-FSA 2.1.5.8 wants
  `STATUS_INVALID_LOCK_RANGE`. The lock check and the I/O are under
  separate holds, an unwritten advisory race.
* **Info.** If `group.concurrent` fails, `post` drains the outbox on the
  origin's task ([conn.zig:284](src/smb/conn.zig:284)), stalling it up to
  60 s; log it.

#### Bugs: zsmbd

* **Medium.** The console and CLI can edit files `serve` doesn't read:
  they show `serve`'s lists but write their own `--config` and
  `--users` ([server.zig:396](src/web/server.zig:396),
  [cli.zig:306](src/cli.zig:306)), so with `serve` on `--users -`, a
  new user is written, reported as success, and never appears or signs
  in. Fix: have `serve` report its sources (a `list sources` reply) and
  refuse (409, exit 1) or warn on a mismatch. (Reproduced.)
* **Medium.** Some console API errors get no HTTP response
  ([server.zig:176](src/web/server.zig:176)): store errors in
  `putSettings`, `getSettings`, the list fallbacks, and `findUser`, and
  `error.BadReply`, propagate, and `connMain` closes the socket, so the
  page sees only "Failed to fetch". Route them through
  `respondStoreError`, answer the rest with a JSON 500 or 502, and keep
  a catch-all that responds. (Reproduced.)
* **Low.** Hand edits skip validation ([textconf.zig:232](src/store/textconf.zig:232),
  [textusers.zig:218](src/store/textusers.zig:218)): a tab, escape, or
  other control character, a relative path, or a reserved name is
  loaded as is; a tab in a comment or name breaks `parseShareLine` and
  with it every console share or user request, and `share list` prints
  escape sequences to the terminal. Run the policy validators on load,
  reporting `file:line`. (Reproduced.)
* **Low.** Each edit replaces the file
  ([textfile.zig:72](src/store/textfile.zig:72)), taking the editor's
  owner, a fixed mode, and replacing a symlink; `sudo zsmbd user passwd`
  can leave a service-account `serve` unable to read users, so nobody
  signs in (inferred). Keep the owner and mode, and resolve symlinks,
  or record a `Limit:`.
* **Low.** `share bogus nosuch` exits 1 "not found", not 2
  ([cli.zig:281](src/cli.zig:281)): the verb is checked after the
  lookup. Parse the verb to an enum first. (Reproduced.)
* **Low.** A bad listen host prints `zsmbd: ParseFailed` and exits 1
  ([cli.zig:376](src/cli.zig:376) `parseAddr`); make it a usage error.
  (Reproduced.)
* **Low.** Read-only commands create a mistyped path's directories
  ([textfile.zig:35](src/store/textfile.zig:35)); create them only on
  write. (Reproduced.)
* **Low.** A broken file ends with `cannot open the store: Store`
  ([main.zig:67](src/main.zig:67)), and the console's 400 says "see
  above" about a terminal the page can't see
  ([auth.zig:36](src/policy/auth.zig:36)). Name the file and line.
  (Reproduced.)
* **Low.** `settings` always replies `ok 0`
  ([control.zig:130](src/control/control.zig:130)), so the CLI and
  console never report drops from turning on `encrypt` or
  `signing_required`, and `tell` would print an empty subject. Return
  the count.
* **Low.** Accept errors: the console's loop spins on persistent ones
  ([server.zig:144](src/web/server.zig:144)); the control socket's
  stops for good after one ([control.zig:316](src/control/control.zig:316)).
  Back off on resource errors, as the SMB loop does.
* **Low.** `notify`, `fetchList`, and text-file I/O turn `Canceled` into
  a failure ([control.zig:419](src/control/control.zig:419),
  [textfile.zig:48](src/store/textfile.zig:48)), so `zsmbd web` can take
  up to 30 s to exit after SIGTERM (inferred). Propagate `Canceled`.
* **Info.** `loopback` is set after the accept loop starts
  ([server.zig:98](src/web/server.zig:98)), and the log prints the
  requested address, not the bound one.
* **Info.** "A refused request changes nothing"
  ([server.zig:490](src/web/server.zig:490)) isn't so: `addUser` writes
  before `setPassword` can fail, and `putSettings` writes key by key.
* **Info.** `Spec.apply` ([policy/ephemeral.zig:81](src/policy/ephemeral.zig:81))
  is used only by tests; `serve` repeats its loops.
* **Info.** `set` stores and `get` prints `true`/`false`
  ([auth.zig:114](src/policy/auth.zig:114)) while the docs and examples
  use `yes`/`no`; pick one.
* **Info.** `Listener.start` unlinks a socket on any failed connect
  ([control.zig:285](src/control/control.zig:285)), EACCES included;
  only on `ConnectionRefused`.
* **Info.** zsmbt's run directory reveals half the random password
  ([test/torture/main.zig:159](test/torture/main.zig:159)); draw them
  separately.
* **Info.** [store.zig:6](src/store/store.zig:6) says the SMB and web
  threads share the mutex; the console is now another process.

#### Docs

* **Low.** [libsmbd's guide](src/smb/README.md) and
  [smbd.h](include/smbd.h) don't say that turning `signing_required` or
  `encrypt` on drops clients, that `reconcileShare` and
  `reconcileUser` can fail, or (smbd.h) the 256-per-address limit.

#### Design

* **Layering:** nothing enforces [AGENTS.md](AGENTS.md)'s dependency
  rule; the imports follow it today. Add a test or `check` step that
  scans each component's `@import`s.
* **Stringly typed:** `Server.writeActivity` carries the web API's
  schema into libsmbd; return an `Activity` snapshot for `serve` to
  serialize onto the control socket (`list activity`, which
  `zsmbd web` passes on unread), and `smbd_activity_json` stays JSON
  for C hosts, an exception in [AGENTS.md](AGENTS.md).
* **Boolean blindness:** event kinds reach the C callback as strings
  (`Host.log` and [smbd.h](include/smbd.h) keep them, for embedders);
  `Event` still stores its kind as a string though `EventKind` exists
  ([server.zig:60](src/smb/server.zig:60)); `Match.cancel.is_async`
  picks which ID to compare ([conn.zig:330](src/smb/conn.zig:330)).
* **Waiting outside `std.Io`:** all file I/O in
  [vfs.zig](src/smb/vfs.zig) (no cancellation; only opens, reads, and
  writes retry on `EINTR`); the control socket's timeouts (above).
* **Timeouts are per operation** ([timed.zig](src/shared/timed.zig)): a
  peer taking a few bytes every 59 s holds its connection, and its own
  `write_mutex`, for good. Bounded per address; record a `Limit:` or add
  per-frame deadlines.
* **CI:** documentation-only pushes run every job; skip them, never for
  tags ([ci.yml:10](.github/workflows/ci.yml:10)).
* Case folding is ASCII only (`é` and `É` differ).

#### Tests

* Untested: allocation failure in `dispatch` beyond CREATE and
  QUERY_DIRECTORY; a second handle across a rename; `max_notifies`;
  `writeFrame`'s timeout drop; `setConfig`'s tightening end to end;
  "unlink under the lock"; `renameCase`'s rollback; and each finding
  above marked reproduced (the scratch tests are a start).
* The interop script deletes `serve`'s socket after stopping it and
  ignores its exit status ([run.sh:90](test/interop/run.sh:90)), and
  waits for text that also matches the socket's failure warning
  ([run.sh:63](test/interop/run.sh:63)); assert both, for `zsmbd web`
  too.

### Browser UI

The web console has sign-in, the SMB password form, and the Shares
panel ([ARCHITECTURE.md](ARCHITECTURE.md) section 8). To build:

* Activity, polled every few seconds: connections (user, client
  address, dialect, signing and encryption, trees, open files), a kick
  button, the event log, and the counters.
* Users: add, delete, and set or clear the password.
* Settings: the four, with defaults and help.
* Shares: add, rename, and delete.

### Console privilege separation

`zsmbd web` edits the files itself, so it runs as the user who owns them
(root, when `serve` is root for port 445), and it can't manage a part
`serve` keeps in memory. To take the console off root: control-socket
verbs that change shares, users (taking the password), and settings,
with `serve` doing the writes; a way to admit the console's user to the
socket (a group, say); the console then needs no file access, and the
CLI could use the same verbs. Each new verb is untrusted input: a fuzz
target and a [SECURITY.md](SECURITY.md) row.

### Interoperability

#### Linux

[test/interop](test/interop/README.md) covers the userspace, kernel,
and control-socket layers. To add: killing the server mid-copy, and
client reconnection after a control-socket drop.

Known gaps, the client's reaction unverified:

* `STATUS_INVALID_INFO_CLASS` for `FileFsControlInformation`,
  `FileFsObjectIdInformation`, `FileFsLabelInformation`,
  `FileCompressionInformation`, and `FileIdExtdDirectoryInformation`.
* Setting `FileLinkInformation` is refused, so `ln` on a mount fails.

#### Windows

Tried by hand ([ARCHITECTURE.md](ARCHITECTURE.md) section 13).
Untried: guests (refused by default as insecure guest logons), port
445, and Office-style locking.

#### macOS client oddities

Seen on macOS 27.2 with `mount_smbfs`, each refused by the client with
nothing on the wire; compare with Samba before acting:

* After a listing, `rm` of a name typed precomposed (NFC, `café`) fails
  with "No such file or directory"; without a listing, or in Finder,
  it works. zsmbd stores and lists the name as the client sent it,
  NFC.
* `fcntl` byte-range locks fail with `ENOTSUP`; `flock` sends LOCK and
  works.
* One Finder eject took 11 s; with the same windows open, two more took
  0.2 s.

In a VM, a process's first access to a network volume blocks on a
privacy prompt ("would like to access files on a network volume");
allow it before scripting.

#### macOS: named streams and AAPL

Decides whether named streams (in `user.*` xattrs) and Apple's SMB
extensions (`AAPL`, as in Samba's `vfs_fruit`) justify reversing the
non-goal in [ARCHITECTURE.md](ARCHITECTURE.md). Measure first.

Setup:

* Client: a macOS VM (terrarium), mounting with Finder and
  `mount_smbfs`.
* Host: one Linux machine on ext4 serving the same directory three
  ways, one at a time: zsmbd; Samba with `vfs objects =` empty; Samba
  with `vfs objects = catia fruit streams_xattr`.
* Signing required and encryption off, so a capture shows the commands.
* Before each run: unmount, reboot the VM from the same snapshot, and
  restore the directory.

Workloads, each run three times:

1. Open in Finder a directory of 1,000 small files and 50
   subdirectories (list view, then icon view); wait for it to settle.
2. Copy that directory from the VM to the share in Finder, then back.
3. Copy files carrying metadata: a tagged file, a file with a resource
   fork, a quarantined download, and an app bundle.
4. `ls -l@` and `xattr -l` on the mount for the files in step 3.
5. A Time Machine target: does it accept the share at all?

Record per run: SMB requests by command (`tshark -Y smb2 -T fields -e
smb2.cmd`) and round trips; wall time per workload; `._` files created
and the largest xattr written (against ext4's one-block limit); whether
tags, Finder comments, resource forks, and quarantine survive a round
trip; client errors (`log show --predicate 'subsystem ==
"com.apple.smb"'`).

Decision:

* Streams: worth building if `._` files or lost metadata are the
  difference users see.
* AAPL: worth building if Samba with `fruit` cuts the request count or
  the Finder listing time by about half or more against plain Samba;
  plain Samba against zsmbd shows what is zsmbd's own.
* Either way, record the numbers and the outcome in
  [ARCHITECTURE.md](ARCHITECTURE.md).

#### macOS: server-side copies (Humboldt)

Run by Humboldt, which embeds libsmbd in its file system VMs and mounts
each volume on the Mac. Decides zsmbd's next copy work: `AAPL`'s
copyfile extension, `copy_file_range` or `clonefile`, or neither.

Questions:

1. Within one share, does macOS ever ask for a server-side copy
   (`FSCTL_SRV_REQUEST_RESUME_KEY`, then `FSCTL_SRV_COPYCHUNK` or
   `FSCTL_SRV_COPYCHUNK_WRITE`), and with which copy methods?
2. Does macOS send the `AAPL` create context, and what does it ask for?
3. Across two shares of one server and session, does macOS ever ask?
   (Expected: no; it copies between mounts itself.)
4. Across a nested mount in one share (a ZFS child dataset), do
   server-side copies work and stay correct?
5. Does the 0.2.2 fix hold: child datasets are listed, with file IDs
   distinct from their parents'?

Setup:

* libsmbd 0.2.2 or later with default settings (`encrypt = no`, so a
  capture decodes); macOS 27.2 mounting through Humboldt.
* Volumes: **Z**, a ZFS pool `tank` with `tank/home` and
  `tank/home/art`; **E1** and **E2**, two ext4 volumes in one VM (two
  shares, one server).
* Random files, copied onto each volume first: `big` (1 GiB, past the
  16 MiB request limit), `huge` (5 GiB, past 32-bit sizes), and
  `small/` (1,000 files of 4 KiB):

```sh
head -c 1073741824 /dev/urandom > big
head -c 5368709120 /dev/urandom > huge
mkdir small
for i in $(seq 1000); do
  head -c 4096 /dev/urandom > small/$i
done
```

Record for each copy:

* `smbd_stats` before and after: `bytes_in`, `data_read`, and
  `data_written`. A server-side copy raises `data_written` by the size
  while `bytes_in` barely moves; a client-side copy raises `bytes_in`
  and `data_read` by about the size.
* A capture (the port is in `mount | grep smbfs`), with IOCTL codes
  `0x00140078` (resume key), `0x001440f2` (copy chunk), and
  `0x001480f2` (copy chunk write), and any `AAPL` context and its bits:

```sh
sudo tcpdump -i lo0 -w copy.pcap port PORT
tshark -r copy.pcap -Y 'smb2.cmd == 11' \
  -T fields -e smb2.ioctl.function
tshark -r copy.pcap -Y 'smb2.create.context.name' \
  -T fields -e smb2.create.context.name
```

* Wall time and MB/s.
* `shasum -a 256` of source and copy, sizes, and modification times;
  `xattr -l` and any `._` files for a file with a Finder tag.

Methods: Finder Duplicate (⌘D), Finder Option-drag, `cp`
(`copyfile(3)`), `cp -c` (asks for a clone), `ditto`, and `rsync -a`
(control: always client-side).

| Case | From | To | Answers |
|---|---|---|---|
| C1 | E1 dir | E1 same dir | 1 |
| C2 | E1 dir | E1 other dir | 1 |
| C3 | Z `tank` | Z `tank/home` | 4 |
| C4 | Z `tank/home/art` | Z `tank` | 4 |
| C5 | E1 | E2 | 3 |
| C6 | E1 | Z | client-side (two VMs) |

Run each case with `big` and `small/`, and once with `huge`. For cases
showing copy-chunk, also: overwrite a larger target (it must end at the
source's size); copy a 0-byte file; cancel a Finder copy of `huge`
midway (what is left, and do later copies work?); fill the target (a
small ZFS quota: the status shown, and the connection survives); append
to the source during the copy (no crash or hang); two copies into one
volume at once, and one into each of two; copy into a read-only volume
(refused).

Nested mounts (question 5): `ls -la` shows `home` at the root and `art`
in `home`; `stat -f '%i %N'` gives three different numbers for `.`,
`home`, and `home/art`, and the same ones after a remount; in Finder,
open each level, rename a file in each, and Get Info; with `home` open
in Finder, create, rename, and delete a file in `home/art`, and the
listing follows.

Report one row per case and method (IOCTLs seen, `AAPL` and its bits,
stats deltas, time, MB/s, checksums match), and every failed edge case
with its capture. Then:

* C1 or C2 show copy-chunk: skip `AAPL`; speed up the copy with
  `copy_file_range` on Linux, which can clone on ZFS and btrfs.
* Neither does, and `AAPL` is sent: prototype `AAPL` advertising only
  `kAAPL_SUPPORTS_OSX_COPYFILE`, then rerun C1–C4.
* C5 shows copy-chunk: record the method.
* Any checksum mismatch, or C3 or C4 failing: a zsmbd bug.

First run (Humboldt, 2026-11-11, zsmbd 0.2.1 and 0.2.2): the relay's
tap saw no IOCTLs and no `AAPL` context in any case or method, so every
copy went through the Mac. The `AAPL` prototype waits until macOS sends
`AAPL`. Before the rerun:

* Confirm the tap decodes create contexts: `MxAc` and `QFid`, which
  zsmbd answers, should appear; if not, "no `AAPL`" is unverified.
* Run zsmbd 0.3.0 or later (with `8d38c66`: CANCEL, `QFid`, and
  `STATUS_NOT_SAME_DEVICE`), and record the version.

Oddities from the first run, each needing evidence before zsmbd acts:

* Files at `tank`'s root seemed to vanish, likely the cross-dataset
  file-ID collisions fixed in 0.2.2; compare `ls -la` on the Mac with
  `ls -lai` in the zfs VM.
* `e1/src/tagged` became a directory after a failed `ditto`. Compare
  `ls -li` in the ext4 VM with the Mac's view, before and after a
  remount: a file in the VM means the Mac cached a reused inode's old
  type (see [File ID generations](#file-id-generations)).
* `ditto` fails on its `.BC.T_*` temporary files ("Operation not
  permitted" on ext4, "Attribute not found" on ZFS), and `cp -c`
  reports "fchmod failed: No such file or directory" though the data
  matches. zsmbd stores no extended attributes, so these come from its
  replies: send the last 20 or so requests before each error (command,
  path, CREATE disposition and options, info class, status).

#### macOS: unmount hang (Humboldt)

Humboldt saw `umount` of one share over seven nested file systems stuck
in uninterruptible wait, libsmbd alive, and a kernel panic after the
VM was killed under it (notes:
`docs/zsmbd-unmount-hang.draft.md` in Humboldt). The prime suspect,
CANCEL dropped unless signed and naming the target's session, is fixed
in `8d38c66` and guarded by `zsmbt`'s `notify` suite; CLOSE,
TREE_DISCONNECT, LOGOFF, and connection loss already completed pending
notifies, and every request of a compound is answered.

To close it: Humboldt reruns the single-share scenario on zsmbd
0.3.0 or later, its tap listing requests with no final response. If
`umount` still hangs, that list names the request; make it a `zsmbt`
test. Not yet ruled out: a request blocked in a syscall on a file
system the guest is unmounting.

### File ID generations

A file deleted outside SMB frees its inode for reuse, and macOS keeps
the old file's type under that file ID. Folding the inode's generation
into the 64-bit ID (`FS_IOC_GETVERSION` on Linux; `st_gen` on macOS,
root only) would give the new file a new ID. Decide how the ID stays
stable, and what file systems without generations get.

### zsmbt

Remaining work on [test/torture](test/torture/README.md), in order:

1. Raw mode: any header or body field overridden (signature, message
   ID, credit charge, structure size, command, related flag), and the
   suites `signing`, `compound`, `credits`, `ioctl`, `confine`, and
   `refuse`.
2. Encryption (transform headers, nonce reuse, plaintext refused when
   required) and `hostile` (truncated and oversized frames, bad offsets
   and lengths, structure-size lies, slow loris).

| Suite | Covers |
|---|---|
| `signing` | Missing, wrong, and replayed signatures fail closed; compound signing; guests cannot sign |
| `compound` | Related chains, error propagation, padding, mixed flags |
| `credits` | Window growth, charges too large, exhaustion |
| `ioctl` | `FSCTL_VALIDATE_NEGOTIATE_INFO`, `srvsvc` calls |
| `confine` | `..`, absolute paths, backslashes, symlinks in and out of the share, case-folding collisions |
| `refuse` | Leases, oplocks, durable handles, streams, DFS, multichannel: each gets its documented status |

Departures from MS-SMB2 found while writing the file suites, untested
and unfixed:

* QUERY_DIRECTORY clamps an `OutputBufferLength` above
  `MaxTransactSize` where 3.3.5.18 says it SHOULD fail with
  `STATUS_INVALID_PARAMETER`.
* `FilePositionInformation` reports the handle's position where
  3.3.5.20.1 says the server SHOULD report zero.
* A `STATUS_INFO_LENGTH_MISMATCH` error body has `ByteCount` 0 where
  3.3.5.20.1 says it MUST be 8 on 3.1.1 (an empty error context).

The tests that skip under `--profile samba` and `--profile windows`,
and the expectations they leave, have not been run against either
server.

### Known SMB exploits

Show, and keep showing, that public attacks on other SMB servers don't
apply. Only against zsmbd instances started for it, on loopback or a
lab network; tests send hostile input and assert refusal, never
exploitation. Check each CVE number against its
advisory before citing it.

Tiers: 1, in-tree tests through `conn.handleFrame` (`TestConn`, fuzz
seeds); 2, public scanners against a live instance (not planned,
below); 3, a written argument in [SECURITY.md](SECURITY.md) where a
test can't show it.

| Class | Example | Expectation | Tier |
|---|---|---|---|
| SMB1 parsing | EternalBlue (MS17-010) | Nothing after the first NEGOTIATE parsed as SMB1 | 1, 2 |
| Compression | SMBGhost (CVE-2020-0796), SMBleed (CVE-2020-1206) | Context ignored; a compression transform header (`0xFC534D42`) dropped, with no allocation of the claimed size | 1, 2 |
| Pipe or module loading | SambaCry (CVE-2017-7494) | Pipes resolve only in `IPC$`, to built-in services; an uploaded file is never loaded | 1, 2 |
| Symlink escape | wide links (CVE-2010-0926), races (CVE-2017-2619) | Targets outside the share refused, even swapped in after the check | 1, 3 |
| EA overflow | `vfs_fruit` (CVE-2021-44142) | EAs and stream names refused | 1 |
| Netlogon | Zerologon (CVE-2020-1472) | Pipe refused | 1 |
| NTLM relay, reflection | MS08-068 | Signing required; a replayed AUTHENTICATE on a new challenge fails | 1, 2 |
| Downgrade | stripped signing or ciphers | A changed NEGOTIATE fails at SESSION_SETUP | 1 |
| Encryption misuse | nonce reuse | Repeated nonces and short or oversized frames refused | 1 |
| Exhaustion | credits, compounds, half-open sessions | Sessions, trees, credits, and chains bounded; memory under a stated cap | 1, 2 |
| Pass the hash | any NTLM server | By design; files kept at mode 0600 | 3 |

Work list:

1. Tier 1 tests, one commit per class, with fuzz seeds and the missing
   [SECURITY.md](SECURITY.md) rows.
2. A counting allocator to assert bounded memory for exhaustion.
3. Review notes for the race and pass-the-hash rows.

Question: a per-connection memory cap as a setting, or fixed?

## Not planned

### Exploit scanners

Tier 2 above, until tier 1 is done and someone asks for it:

* `test/security/scan.sh`, in the style of
  [test/interop/run.sh](test/interop/run.sh): a throwaway
  `zsmbd serve` (all in memory) on a high port, Impacket and nmap's
  `smb-vuln-*` and `smb-protocols`, pass or fail per row; nothing sent
  off the machine. A weekly CI job, if CI may install them.
* Windows server bugs with public write-ups added to the catalog.

### zsmbt runner and CI

The exit status and per-test lines suffice for CI and local runs:

* Profile files of expected statuses, and `--expect-fail FILE` (an
  unexpected pass is `XPASS` and fails the run).
* `-j N`, `--tap`, `--junit FILE`, and `--pcap FILE`; the profile name
  in every output.
* A nightly `--profile samba` run against a Samba container.

### Diagnostics

For failures seen only on others' machines; the interop tests,
`zsmbt`, and release archives suffice today:

* `--log-level LEVEL`.
* `--trace FILE`: one line per SMB request (time, connection, command,
  message ID, status, duration, byte counts, share, user). Never
  payloads, passwords, hashes, or keys.
* `zsmbd diag`: a `status` verb on the control socket printing version,
  build, platform, listeners, settings, shares, and the connections,
  sessions, trees, and opens.
* CI uploads each built binary as an artifact, so a Linux tester
  needn't build (or cross-compiles from macOS:
  `zig build -Dtarget=x86_64-linux-musl` makes a static binary).

Question: is a header-only trace enough, or should failing requests
also get a hex dump?

### zsmbx: crypto cross-check

`zsmbt` shares [shared/crypto.zig](src/shared/crypto.zig) with the
server, so a wrong primitive would cancel out; `zsmbx` would check it
against independent implementations. Not planned: real clients (Linux,
macOS, and Windows) already agree with the server's crypto, and it
needs external libraries.

* In `test/crypto-xcheck/` with its own `build.zig`, never
  linked into `zsmbd` or `zsmbt`, and kept out of releases. Its
  references are an exception to the one-external-library rule;
  record it in [AGENTS.md](AGENTS.md) when built.
* References: OpenSSL `libcrypto` (MD4 through the legacy provider),
  the RustCrypto crates (reading a vector file), and optionally Python
  `cryptography`; `smbclient` as an end-to-end oracle for NTLMv2 and
  signing keys. No reference-free fallback; the unit tests keep their
  fixed vectors.
* Seeded random inputs (every length to 4 KiB around block boundaries,
  odd keys and nonces), also written as a vector file; any difference
  prints the input and both outputs and exits 1.
* Primitives: MD4, NT hash, HMAC-MD5, RC4, the SP800-108 KDF with the
  SMB 3.1.1 labels, AES-128-CMAC, AES-128-CCM and GCM, and SHA-512
  preauth chaining. Also tampering: a flipped ciphertext, tag, or nonce
  bit fails, and a reference's CCM message decrypts.
* Runs nightly and when [src/shared/crypto.zig](src/shared/crypto.zig)
  changes; not in `zig build test`.

### Pluggable file systems

A libsmbd user's proposal: serve a share from a host-supplied backend
instead of a POSIX directory. Not planned until the user answers the
closing questions.

The seam mostly exists: [smb/files.zig](src/smb/files.zig) makes no
POSIX call of its own, going through about 30 functions in
[smb/vfs.zig](src/smb/vfs.zig). Three things outside it assume POSIX:
the node table (`Server.nodes`) keyed by `(st_dev, st_ino)`; host
paths in nodes, `renameNodes`, and `dirChanged`; and `Host.Share`
naming a directory resolved with `realpath`.

Design (names provisional):

```zig
pub const Fs = struct {
    ctx: ?*anyopaque,
    vtable: *const VTable,
    caps: Caps, // write, rename, set_times,
    // set_attributes, case_sensitive, sync
};
pub const Handle = u64; // opaque to the core
```

* `VTable`, on normalized share-relative paths or a `Handle`: `lookup`,
  `open`, `close`, `read`, `write`, `truncate`, `sync`, `stat`,
  `setTimes`, `setAttributes`, `mkdir`, `remove`, `rename`, `list`
  (paged, with a cursor and a sink), and `volume`.
* `Info` replaces `dev` and `ino` with `id: u64`, stable for the
  object's life and unique in the share; nodes are keyed by
  `(share, id)`.
* Errors are a closed set (`NotFound`, `Exists`, `AccessDenied`,
  `NotEmpty`, `NotDirectory`, `IsDirectory`, `NoSpace`, `Unsupported`,
  `Io`) the core maps to NTSTATUS.
* The core keeps path security (`normalize` before any backend sees a
  name), SMB semantics (share modes, delete-pending, locks, the
  synthesized security descriptor, wildcards, attributes, NT times),
  case-insensitive fallback for case-sensitive backends, server-side
  copy through reads and writes, and the status for each missing
  capability; a read-only backend implements only `lookup`, `open`,
  `read`, `stat`, `list`, and `volume`.
* The POSIX backend takes `realpath`, symlink confinement,
  `O_NOFOLLOW`, `statx` and Darwin `statfs`, errno mapping, and the
  residual race ([ARCHITECTURE.md](ARCHITECTURE.md) section 7.7).
* Change notification uses `(share, relative path)`; a backend may
  report outside changes through a `changed(dir_path)` callback.
* Backend calls run on the connection's task, may block, and hold no
  core lock; backends must be thread-safe.

Plan, each step releasable alone:

1. Refactor `vfs` into `Fs` with no change in behavior, plus an
   in-memory backend (`smb/memfs.zig`) for the
   [files.zig](src/smb/files.zig) tests and fuzzing; checked by the
   unit tests, `zsmbt`, `test/interop`, and a Windows rerun.
2. `Host.Share` gains `fs: ?Fs`; a section and a read-only in-memory
   example in [src/smb/README.md](src/smb/README.md).
3. A C interface, designed with the user's backend: callbacks per
   operation, a `smbd_dir_sink`, and copy-in ownership like
   `smbd_shares_add`.

Risks: the largest change yet (node identity and paths move through
[files.zig](src/smb/files.zig), renames, server-side copy, and
notification); POSIX details that must survive (case-only renames,
renames over open files, attribute-only opens, `..` of the share
root); a backend is trusted code (a [SECURITY.md](SECURITY.md) row and
a fuzz target for the interface).

Questions for the user: what is behind it; writable, or read-only or
write-once; Zig or C; directory sizes; outside changes shown live;
large files and latency (read-ahead or caching in the core)?
