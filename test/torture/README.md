# zsmbt: protocol tests

`zsmbt` speaks SMB 3.1.1 directly over TCP and checks a server's replies
test by test. It replaces `smbtorture`, which needs a Samba build, assumes
Samba's behavior, and can't assert zsmbd's own choices. Unlike
[test/interop](../interop/README.md), which drives real clients, `zsmbt`
needs no root, kernel module, or client packages, and runs on macOS.

`zig build torture` installs `zig-out/bin/zsmbt`:

```bash
zig build torture
zig build
zig-out/bin/zsmbt --server zig-out/bin/zsmbd
zig-out/bin/zsmbt --target 10.0.0.5:445 \
  --profile samba --user u%pw
```

* `--server PATH` starts that `zsmbd` on a loopback port it picks (read
  back from its log, so no other server can answer instead) with a
  share and a user of its own (in `var/torture/`, removed afterward unless
  `--keep`), and judges it as profile `zsmbd`. Its log is printed after a
  failure.
* `--target HOST:PORT` tests a running server. `--profile` and `--user` are
  required, so a result always says what it was judged against; `--share`
  names a read-write disk share (default `data`), and `--share2` another,
  for tests across shares (skipped without it). `--server` makes both.
* Profiles: `zsmbd`, `samba`, `windows`. A test of a choice that is zsmbd's
  own (no older dialect, AES-CMAC only, signing required) skips under the
  others.
* `-f PATTERN` selects tests (`*` and `?`; a bare suite name matches its
  tests; one that matches none is a usage error), `--list` lists them, `--timeout` bounds each read, `-v` shows the
  frames of passing tests.

Output is `PASS`, `FAIL`, or `SKIP` per test, then a summary. A failure
shows the reason, the specification section, and the frames each
connection saw. The exit status is 1 on any failure and 2 for a usage
error.

## Suites

| Suite | Covers |
|---|---|
| `negotiate` | Dialect choice, 3.1.1 required, the contexts (missing, repeated, no overlap), a repeated NEGOTIATE, the SMB1 upgrade |
| `session` | NTLMv2 logon, wrong password and unknown user, LOGOFF, no session, another connection's session ID, unsigned and mis-signed requests |
| `tcon` | A share, `IPC$`, case folding, unknown and missing share names, distinct tree IDs, TREE_DISCONNECT |
| `create` | Each disposition and its action, directories, invalid and Unicode names, share modes, delete on close and delete pending, the read-only attribute, CLOSE with and without attributes, handles of another tree |
| `readwrite` | Offsets, gaps, appending, end of file and MinimumCount, zero lengths, multi-credit sizes up to the negotiated maximum, credit charges, access, FLUSH |
| `dir` | Every decoded class, entry fields, `*`, `?`, and DOS wildcards, NO_SUCH_FILE and NO_MORE_FILES, restarts, single entries, resuming with small buffers, 300 entries, refusals |
| `info` | File and file system classes and their sizes, short buffers (fixed and variable), the access each needs, the security descriptor, times, the read-only attribute, end of file and allocation, delete dispositions |
| `rename` | Files and directories, into another directory, collisions and replacement, case-only and same-name renames, open targets and children, invalid names, `RootDirectory`, the handle following its file |
| `lock` | Exclusive and shared locks against READ, WRITE, and other locks, unlocking, adjacent and overlapping ranges, several locks all or nothing, bad flags, locks past the end, release on CLOSE and LOGOFF, another connection |
| `notify` | The interim response, changes from either connection and below the directory (watch tree), one final response each on CLOSE, TREE_DISCONNECT, LOGOFF, and CANCEL (signed, unsigned, naming no session), unknown and late CANCELs |
| `copychunk` | Resume keys, chunks and the gaps between them, `COPYCHUNK` and `COPYCHUNK_WRITE` access, closed sources, another session, another share of the same session, the server's limits, short output buffers |

## Layout

* [main.zig](main.zig): arguments, the server fixture, the runner.
* [harness.zig](harness.zig): `Env`, `Test`, `T`, which opens clients
  and records failures, and `Share`, a test's scratch directory with
  helpers for files.
* [client.zig](client.zig): framing, NEGOTIATE, NTLMv2 through SPNEGO,
  signing, the session and tree commands, and the file commands (CREATE,
  CLOSE, FLUSH, READ, WRITE, LOCK, IOCTL, QUERY_DIRECTORY, CHANGE_NOTIFY,
  QUERY_INFO, and SET_INFO), each charged credits for its payload, and
  CANCEL. A request's response is matched by message ID; others read
  meanwhile (asynchronous final responses) wait in `stash` for `final`.
  Reads time out with `poll`. Its encoders are written apart from the
  server's; it imports only [smb/proto.zig](../../src/smb/proto.zig) (constants) and
  [shared/crypto.zig](../../src/shared/crypto.zig) (primitives), never server code.
* [suites/](suites): one file per area, each listing its `tests`.

A new test is a function `fn (*T) !void` in a suite, listed with its name
and the specification section it checks. Use `t.session()` for a logged-on
connection, `t.scratch()` for a directory of the test's own on the share
(removed afterward over a fresh connection, even after a failure),
`t.expectStatus`, and `t.only(.zsmbd)` for a zsmbd choice.
Each test opens its own connections and shares no state, and a new one
must fail on the code it guards.

Not yet covered: forged fields (raw mode), compounds and credits,
encryption, IOCTLs other than server-side copies, and hostile input.
