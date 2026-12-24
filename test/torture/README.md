# zsmbt: protocol tests

`zsmbt` speaks SMB 3.1.1 over TCP and checks a server's replies test by
test. It replaces `smbtorture`, which needs a Samba build, assumes Samba's
behavior, and can't assert zsmbd's own choices. Unlike
[test/interop](../interop/README.md), which drives real clients, it needs
no root, kernel module, or client packages, and runs on macOS.
`zig build torture` installs `zig-out/bin/zsmbt`:

```bash
zig build torture
zig build
zig-out/bin/zsmbt --server zig-out/bin/zsmbd
zig-out/bin/zsmbt --target 10.0.0.5:445 \
  --profile samba --user u%pw
```

* `--server PATH` starts that `zsmbd` on a loopback port it picks (read
  from its log, so no other server can answer) with its own share and user
  (in `var/torture/`, removed afterward unless `--keep`), and judges it as
  profile `zsmbd`, printing its log after a failure.
* `--target HOST:PORT` tests a running server and requires `--profile`
  and `--user`, so a result says what it was judged against. `--share`
  names a read-write disk share (default `data`) and `--share2` another,
  for cross-share tests (skipped without it); `--server` makes both.
* Profiles: `zsmbd`, `samba`, `windows`. Tests of zsmbd's own choices (no
  older dialect, no HMAC-SHA256, signing required) skip under the others.
* `-f PATTERN` selects tests (`*` and `?`; a bare suite name matches its
  tests; matching none is a usage error), `--list` lists them, `--timeout`
  bounds each read, and `-v` shows passing tests' frames.

Output is `PASS`, `FAIL`, or `SKIP` per test, then a summary; a failure
shows the reason, the specification section, and each connection's
frames. The exit status is 1 on any failure, 2 on a usage error.

## Suites

Each test names what it checks (`zsmbt --list` prints it, and a failure
repeats it): an MS-SMB2 section, and, for zsmbd's own choices, the
reference line, as `docs/reference.md, Section, Term`.

| Suite | Covers |
|---|---|
| `negotiate` | Dialect choice, 3.1.1 required, the contexts (missing, repeated, no overlap), a repeated NEGOTIATE, the SMB1 upgrade |
| `session` | NTLMv2 logon, wrong password and unknown user, LOGOFF, no session, another connection's session ID, unsigned and mis-signed requests, AES-GMAC signing when offered first (an AES-CMAC signature refused) |
| `tcon` | A share, `IPC$`, case folding, unknown and missing share names, distinct tree IDs, TREE_DISCONNECT |
| `create` | Each disposition and its action, directories, invalid and Unicode names, share modes, delete on close and delete pending, the read-only attribute, CLOSE with and without attributes, handles of another tree |
| `readwrite` | Offsets, gaps, appending, end of file and MinimumCount, zero lengths, multi-credit sizes up to the negotiated maximum, credit charges, access, FLUSH |
| `dir` | Every decoded class, entry fields, `*`, `?`, and DOS wildcards, NO_SUCH_FILE and NO_MORE_FILES, restarts, single entries, resuming with small buffers, 300 entries, refusals |
| `info` | File and file system classes and their sizes, short buffers (fixed and variable), the access each needs, the security descriptor, times, the read-only attribute, end of file and allocation, delete dispositions |
| `rename` | Files and directories, into another directory, collisions and replacement, case-only and same-name renames, open targets and children, invalid names, `RootDirectory`, the handle following its file |
| `lock` | Exclusive and shared locks against READ, WRITE, and other locks, unlocking, adjacent and overlapping ranges, several locks all or nothing, bad flags, locks past the end, release on CLOSE and LOGOFF, another connection |
| `notify` | The interim response, changes from either connection and below the directory (watch tree), one final response each on CLOSE, TREE_DISCONNECT, LOGOFF, and CANCEL (signed, unsigned, naming no session), unknown and late CANCELs, and a change's and a CANCEL's final responses signed with AES-GMAC |
| `lease` | A file's read lease (V1 and V2, only with OplockLevel `LEASE`, none on a directory), and its break to none, unacknowledged, when another connection writes, locks, sets the end of file, or overwrites |
| `copychunk` | Resume keys, chunks and the gaps between them, `COPYCHUNK` and `COPYCHUNK_WRITE` access, closed sources, another session, another share of the same session, the server's limits, short output buffers |

## Layout

* [main.zig](main.zig): arguments, the server fixture, the runner.
* [harness.zig](harness.zig): `Env`, `Test`, `T` (opens clients, records
  failures), and `Share` (a test's scratch directory, with file helpers).
* [client.zig](client.zig): framing, NEGOTIATE, NTLMv2 through SPNEGO,
  signing, the session and tree commands, the file commands (CREATE,
  CLOSE, FLUSH, READ, WRITE, LOCK, IOCTL, QUERY_DIRECTORY, CHANGE_NOTIFY,
  QUERY_INFO, and SET_INFO), each charged credits for its payload, and
  CANCEL. Responses match requests by message ID; others read meanwhile
  (asynchronous final responses) wait in `stash` for `final`. Reads time
  out with `poll`. Its encoders are independent of the server's: it imports
  only [smb/proto.zig](../../src/smb/proto.zig) (constants) and
  [shared/crypto.zig](../../src/shared/crypto.zig) (primitives).
* [suites/](suites): one file per area, each listing its `tests`.

A test is a function `fn (*T) !void` in a suite, listed with its name and
the specification section it checks. Use `t.session()` for a logged-on
connection, `t.scratch()` for the test's own directory on the share
(removed afterward over a fresh connection, even after a failure),
`t.expectStatus`, and `t.only(.zsmbd)` for a zsmbd choice. Tests open
their own connections and share no state; a new test must fail on the
code it guards.

Not yet covered: forged fields (raw mode), compounds and credits,
encryption, IOCTLs other than server-side copies, and hostile input.
