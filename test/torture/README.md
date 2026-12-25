# zsmbt: protocol tests

`zsmbt` speaks SMB 3.1.1 over TCP and checks a server's replies test by
test, in place of `smbtorture`, which needs a Samba build, assumes
Samba's behavior, and can't assert zsmbd's own choices. Unlike
[test/interop](../interop/README.md), it needs no root, kernel module, or
client packages, and runs on macOS.

```bash
zig build torture    # installs zig-out/bin/zsmbt
zig build
zig-out/bin/zsmbt --server zig-out/bin/zsmbd
zig-out/bin/zsmbt --target 10.0.0.5:445 \
  --profile samba --user u%pw
```

## Files

* **[main.zig](main.zig):** arguments and `--help`'s text, the server fixture, the runner.
* **[harness.zig](harness.zig):** `Env`, `Test`, `T` (opens clients, records failures), and `Share` (a test's scratch directory, with file helpers).
* **[client.zig](client.zig):** framing, NEGOTIATE, NTLMv2 through SPNEGO, signing, CANCEL, and the session, tree, and file commands, each charged credits for its payload.
* **Independence:** the client's encoders aren't the server's; it imports only [smb/proto.zig](../../src/smb/proto.zig) (constants) and [shared/crypto.zig](../../src/shared/crypto.zig) (primitives).
* **Responses:** matched to requests by message ID; others read meanwhile (asynchronous final responses) wait in `stash` for `final`; reads time out with `poll`.
* **[suites/](suites):** one file per area, each listing its `tests`.

## Specification

### Options

* **`--server PATH`:** starts that `zsmbd` on a loopback port it picks (read from its log, so no other server can answer), with shares `data` and `data2` and a user of its own in `var/torture/` (removed afterward unless `--keep`); judges it as profile `zsmbd`, printing its log's tail on failure.
* **`--target HOST:PORT`:** tests a running server; requires `--profile` and `--user LOGIN%PASSWORD`, so a result says what it was judged against.
* **`--share NAME`:** a read-write disk share on `--target` (default `data`); `--share2 NAME` another, for cross-share tests (skipped without it).
* **`--profile`:** `zsmbd`, `samba`, or `windows`; tests of zsmbd's own choices (no older dialect, no HMAC-SHA256, signing required) skip under the others.
* **Selecting:** `-f PATTERN` (`*` and `?`; a bare suite name matches its tests; matching none is a usage error); `--list` lists the tests.
* **Others:** `--timeout SECONDS` bounds each read (default 5); `-v` shows passing tests' frames.
* **Output:** `PASS`, `FAIL`, or `SKIP` per test, then a summary; a failure shows the reason, the specification section, and each connection's frames.
* **Exit status:** 0 if every test passed or skipped, 1 if any failed, 2 on a usage error.

### Suites

Each test names what it checks (`--list` prints it, a failure repeats
it): an MS-SMB2 section and, for zsmbd's own choices, the reference line,
as `docs/reference.md, Section, Term`.

| Suite | Covers |
|---|---|
| `negotiate` | Dialect choice, 3.1.1 required, contexts (missing, repeated, no overlap), a repeated NEGOTIATE, the SMB1 upgrade |
| `session` | NTLMv2, wrong password, unknown user, LOGOFF, no or another connection's session, unsigned and mis-signed requests, AES-GMAC signing when offered first (AES-CMAC refused) |
| `tcon` | Shares, `IPC$`, case folding, unknown and missing names, distinct tree IDs, TREE_DISCONNECT |
| `create` | Dispositions and actions, directories, invalid and Unicode names, share modes, delete on close and pending, read-only, CLOSE attributes, another tree's handles |
| `readwrite` | Offsets, gaps, appends, end of file, MinimumCount, zero lengths, multi-credit sizes, credit charges, access, FLUSH |
| `dir` | Every decoded class, entry fields, `*`, `?`, and DOS wildcards, NO_SUCH_FILE, NO_MORE_FILES, restarts, single entries, small buffers, 300 entries, refusals |
| `info` | File and file system classes and sizes, short buffers, access needed, security descriptor, times, read-only, end of file, allocation, delete dispositions |
| `rename` | Files and directories, across directories, collisions, replacement, case-only and same-name, open targets and children, invalid names, `RootDirectory`, handles following |
| `lock` | Exclusive and shared against READ, WRITE, and locks, unlocking, adjacent and overlapping ranges, all-or-nothing, bad flags, past the end, release on CLOSE and LOGOFF, another connection |
| `notify` | Interim response, changes from either connection and below (watch tree), final responses on CLOSE, TREE_DISCONNECT, LOGOFF, and CANCEL (signed, unsigned, no session), unknown and late CANCELs, AES-GMAC-signed finals |
| `lease` | Read leases (V1 and V2, only with OplockLevel `LEASE`, none on directories), broken to none, unacknowledged, by another connection's write, lock, end of file, or overwrite |
| `copychunk` | Resume keys, chunks and gaps, `COPYCHUNK` and `COPYCHUNK_WRITE` access, closed sources, another session or share, the server's limits, short output buffers |

### Writing a test

* **Shape:** a function `fn (*T) !void` in a suite, listed with its name and the specification section it checks.
* **Helpers:** `t.session()` for a logged-on connection, `t.scratch()` for the test's own directory (removed afterward over a fresh connection, even after a failure), `t.expectStatus`, and `t.only(.zsmbd)` for a zsmbd choice.
* **Isolation:** tests open their own connections and share no state; a new test must fail on the code it guards.
* **Not yet covered:** forged fields (raw mode), compounds and credits, encryption, IOCTLs other than server-side copies, and hostile input.
