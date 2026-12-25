# Development

How to work on zsmbd, for contributors and agents: building and testing,
the routine reviews and their findings, and plans not yet built.
[docs/reference.md](docs/reference.md) specifies what zsmbd does, and
[AGENTS.md](AGENTS.md) maps the docs for agents; [README.md](README.md)
explains it for users, and [ARCHITECTURE.md](ARCHITECTURE.md) explains
how it works and holds the build and test rules (section 12) and
results (section 13). A plan moves into those docs when it's built.

## Requirements

* **Zig:** 0.17.1 or later ([build.zig.zon](build.zig.zon)'s
  `minimum_zig_version`; CI pins 0.17.1)
* **Host:** Linux or macOS
* **Dependencies:** none outside the project, but libc

## Routine

Each covers only what changed since the commit it last looked at, and
its findings go under [Review findings](#review-findings) until fixed or
accepted as a limit (noted where it applies, with why).

| Task | Scope | Last done | Commit |
|---|---|---|---|
| Security review | Untrusted SMB clients (before and after signing in), share confinement and symlink races, authentication and crypto, resource limits, the web console, the control socket, secrets at rest, and the CI and release supply chain | 2026-12-25 | `15af5df` |
| Code review | libsmbd and zsmbd: correctness, clarity, and conformance to [docs/reference.md](docs/reference.md) and the [specifications](docs/specifications/README.md) | 2026-12-25 | `ccfc578` |
| Documentation audit | Every document against current behavior and [docs/reference.md](docs/reference.md) | 2026-12-20 | `709bcb4` |
| Interoperability | Current macOS (`mount_smbfs`) and Windows (mapped drives) clients in VMs, running `zsmbw client` ([test/clients](test/clients/README.md)), and Finder and Explorer by hand, with captures; [test/interop](test/interop/README.md) covers Linux in CI; `zsmbt` under `--profile samba` and `--profile windows` against those servers | 2026-12-21 (`zsmbw client` signed and encrypted: macOS 27.2, 36 passed, 5 skipped each; Windows 11, 35 passed, 4 skipped each; in macOS 27.2, `serve --run-as` as root and port 445 by address; the README's LaunchDaemon last at `641347e`, Finder and Explorer by hand at `633ee8f`) | `e27459f` |
| Performance baseline | Sequential read and write throughput (signed and encrypted), metadata-heavy work (Finder listings, `git status`, `rsync`), server-side copies, and latency by connection count, from Linux and macOS clients; profile the hot paths; record the numbers here ([Performance baseline](#performance-baseline)) | 2026-12-07 (Linux and macOS clients; no Finder) | `d8b36fb` |
| Crash consistency | Kill `serve` at many points (mid-write, mid-rename, during a config-file rewrite, with delete-on-close pending); check the store, the text files, and the shares afterward, and that clients reconnect | Never | |
| Fuzzing campaign | Long ReleaseSafe `--fuzz` runs of every target ([Fuzzing](#fuzzing)), on macOS and Linux, beyond CI's weekly 5 hours; triage and fix what's found | Never | |
| Spec traceability | Each [docs/reference.md](docs/reference.md) line to the code that implements it and a test that checks it; behavior with no line | Never | |
| libsmbd API review | The public surface embedders use (Humboldt first), in Zig and in [smbd.h](include/smbd.h): minimal, consistent, documented, and stable enough for 1.0 | Never | |
| Screenshots | The web console, for the README | Never | |

## Layout

| Path | Contents |
|---|---|
| [src/smb/](src/smb/README.md) | libsmbd, the SMB server, with [src/smbd.zig](src/smbd.zig) its Zig root and [src/smbd_c.zig](src/smbd_c.zig) its C interface ([include/smbd.h](include/smbd.h)) |
| [src/](src/) | zsmbd: the CLI and `serve` ([cli.zig](src/cli.zig), [serve.zig](src/serve.zig)), the store, policy, control socket, and web console; [ARCHITECTURE.md](ARCHITECTURE.md) section 3 lists each file |
| [src/usage.txt](src/usage.txt) | `help`'s text, identical to [docs/reference.md](docs/reference.md)'s Usage block |
| [src/shared/fuzz.zig](src/shared/fuzz.zig) | The fuzz harness; each target sits beside its parser |
| [test/layering/](test/layering/layering.zig) | The test holding imports to [ARCHITECTURE.md](ARCHITECTURE.md)'s module dependencies, and the docs to the code: the Usage block to `help`'s text, the README's tables and the reference's limits to the constants, the control requests, and the example config's hashes |
| [test/torture/](test/torture/README.md) | `zsmbt`, the protocol test client, and its suites |
| [test/interop/](test/interop/README.md) | The interoperability tests: Linux's SMB clients against a running zsmbd |
| [test/clients/](test/clients/README.md) | `zsmbw`, the client workload for macOS and Windows guests |
| [test/c/](test/c/smoke.c) | The C test of libsmbd's interface |
| [test/package/](test/package/build.zig) | A host built against this checkout fetched as a package |
| [.github/](.github/workflows/ci.yml) | CI ([ci.yml](.github/workflows/ci.yml)), Zig pinned by SHA-256 ([zig.sh](.github/zig.sh)), the package check ([package.sh](.github/package.sh)), and release archives ([dist.sh](.github/dist.sh), their links by [distlinks.zig](.github/distlinks.zig)) |
| [examples/](examples/zsmbd.conf) | An example config file |
| [docs/specifications/](docs/specifications/README.md) | Copies of the external specifications, indexed in its [README.md](docs/specifications/README.md) |

## Building and testing

```sh
zig build               # zig-out/bin/zsmbd
zig build test          # unit, layering, C, zsmbt and
                        # zsmbw self-tests
zig build check -Dtarget=x86_64-linux-gnu
                        # type-check for another target
zig build lib           # libsmbd.a, the shared library,
                        # and smbd.h
zig build torture       # zig-out/bin/zsmbt
zig-out/bin/zsmbt --server zig-out/bin/zsmbd
zig build clients       # zsmbw for macOS and Windows
sudo sh test/interop/run.sh   # Linux only
zig build run -- help   # zsmbd with arguments
zig fmt build.zig src test
```

Local config files, logs, and test shares go in `var/` (git-ignored).
Cross-compile for a Linux test machine with
`-Dtarget=aarch64-linux-musl` (or `-gnu`) and `--prefix`.

## Fuzzing

Every parser of untrusted input has a target, listed in
[SECURITY.md](SECURITY.md), on the harness in
[src/shared/fuzz.zig](src/shared/fuzz.zig). `zig build test` runs each
on its seeds and 400 deterministic mutations, so CI catches regressions
reproducibly. `zig build test --fuzz=1M` adds Zig's coverage-guided
fuzzer, which saves crashing inputs in `.zig-cache/f/` and needs
`.zig-cache/tmp` (run `zig build test` first); it takes several GB, so
long runs belong in CI (100K per push, up to 20M weekly) or a VM.

Bugs fuzzing found, since fixed:

- An integer overflow in the RPC parser on an auth length longer than
  the fragment, and unbounded stub growth from fragments without the
  last flag.
- A process-wide panic on WRITE, READ, or set-size offsets of 2^63 or
  more.
- Exponential time in the wildcard matcher (found while writing its
  target).
- Edits to `zsmbd.conf` that did nothing when a key appeared twice or
  also in a `[global]` section (0.4's INI config).

## Test tiers

1. **`zig build test`**, no root: unit tests of every component, notably
   MD4, AES-CCM (against `std`'s 13-byte-nonce CCM), and MS-NLMP 4.2.4
   NTLMv2 vectors; store edits and broken files; file commands against a
   temporary directory (locks, path escapes, limits, symlinks, renames
   moving other handles, hard links across shares, swaps, out of memory
   at every allocation); path resolution and folding against
   [CaseFolding.txt](src/shared/CaseFolding.txt); the request loop
   (frames, compounds, credits, the fail-closed signature check,
   deadlines); the handshake against an in-test NTLMv2 client; the
   activity JSON byte for byte; the control socket (a live listener,
   stalled peers, root's owner trust); `serve --run-as`; the console API;
   and the lifecycle. libsmbd's tests (all of `smb/` and `shared/`)
   build from [src/smbd.zig](src/smbd.zig) in their own binary, against
   an in-memory `TestHost`. Also the fuzz targets' fixed inputs, the
   [layering test](test/layering/layering.zig), `zsmbt`'s and `zsmbw`'s
   self-tests, and the C test, [smoke.c](test/c/smoke.c): a C host,
   NEGOTIATE over TCP and an adopted socket pair, a tightening
   `smbd_set_config` logging on the caller's thread, and a second server
   after the shared `Io` was freed.
2. **Protocol tests:** [`zsmbt`](test/torture/README.md) against a
   zsmbd of its own, unprivileged on loopback
   (`zsmbt --server zig-out/bin/zsmbd`), with its own encoders, so it
   can't share the server's mistakes; `--target` with `--profile samba`
   or `windows` judges another server.
3. **Linux clients:** [test/interop](test/interop/README.md), as root
   on Fedora or Alpine (`smbclient`, `mount -t cifs`, the CLI, and the
   console against a real `serve`); in a Linux container on a Mac, give
   it `--cap-add ALL` and at most 1 GB of memory.
4. **macOS and Windows clients:** [`zsmbw client`](test/clients/README.md)
   in terrarium VMs, Win32 and libc calls where the exact error matters,
   and Finder and Explorer by hand.

**CI** ([ci.yml](.github/workflows/ci.yml)) runs tiers 1 to 3 on Fedora
and Alpine (x86_64 and aarch64) and tiers 1 and 2 on macOS, plus type
checks, fuzzing, and the package check; tier 4 stays manual.

Unverified: SMB crypto against published vectors beyond AES-CMAC's
known answers (AES-GMAC is checked against `std`'s AES-GCM, whose tag it
is); key derivation, signing, and encryption are checked against in-test
clients, real clients (Linux, macOS, Windows; macOS 15's keys verified
independently from a capture), and `zsmbt`.

What the other tests found, since fixed and now guarded:

- **`zsmbt`:** four MS-SMB2 departures (listing and attribute queries
  without the right access, short buffers for variable-size QUERY_INFO
  classes, an ignored rename `RootDirectory`); case-only renames doing
  nothing on Linux over a case-insensitive file system; CANCEL ignoring
  unsigned or sessionless requests (a suspect in Humboldt's macOS
  unmount hangs). To come: raw mode, compounds and credits, encryption,
  hostile input.
- **Linux interop:** two kernel-client bugs.
- **macOS:** a CLOSE related to a failed request reported failure while
  closing the handle; `zsmbt`'s access checks cost Finder nothing.

## Releases

Bump [build.zig.zon](build.zig.zon)'s version, rename
[CHANGELOG.md](CHANGELOG.md)'s Unreleased section to it, and tag
`vX.Y.Z` on `main`; CI's release job builds and publishes the archives
([ARCHITECTURE.md](ARCHITECTURE.md) section 12).

## Reviewing changes

- Every read of client data goes through `wire.slice` or checks its
  length first; no `@intCast` of a client value without a range check.
- Every client path goes through `vfs.normalize`, then `vfs.resolve`;
  every later operation on a stored host path goes through `vfs.entryOf`
  and its parent's descriptor, never a path the kernel walks.
- New parsers of untrusted input get a fuzz target
  ([shared/fuzz.zig](src/shared/fuzz.zig)) and a row in
  [SECURITY.md](SECURITY.md).
- No lock is held across socket I/O
  ([ARCHITECTURE.md](ARCHITECTURE.md) section 9).
- Secrets never reach logs, URLs, or error messages.

## Open

### Review findings

From the security review of `15af5df` (2026-12-25, covering
`709bcb4..15af5df`: read leases, writeback, bench, the one-file store,
and the CLI's input), in two parts run in parallel: SMB peers; and
local users, bench, and CI. Each is marked Read (from code) or
Inferred (depends on behavior not tried).

**High**

* **R51, `bench seed` writes through planted links** (Read): it creates
  `zsmbd-bench.bin` and `zsmbd-bench.txt` with `createFile` and
  `writeFile`, which follow a final symbolic link and truncate what's
  there ([root.zig:142](src/bench/root.zig:142),
  [root.zig:159](src/bench/root.zig:159)), in a DIR it opens whoever
  owns it. A local user who can write DIR, or made it first (its own
  warning suggests `/var/tmp/bench`), points either name at a file of
  their choosing (`/etc/shadow`, the admin's `zsmbd.conf`), and a seed
  run as root overwrites it with up to 64 GiB or the facts; on macOS a
  hard link does it too. Fix: write both with `createFileAtomic` and
  replace, as [textfile.zig](src/store/textfile.zig) does; refuse a DIR
  another user owns or can write; a Trust row and a `Limit:` line.

**Medium**

* **R52, `bench run` follows the server's links** (Inferred: needs a
  client that resolves server-supplied links locally, as Linux's CIFS
  does for POSIX-extension, `mfsymlinks`, and reparse-point links): it
  opens `zsmbd-bench` following links
  ([root.zig:227](src/bench/root.zig:227)) and creates `big`, `lat`, and
  `small/fN` truncating, without `.exclusive`
  ([root.zig:255](src/bench/root.zig:255),
  [root.zig:303](src/bench/root.zig:303),
  [root.zig:345](src/bench/root.zig:345)), and deletes through
  `small` ([root.zig:338](src/bench/root.zig:338)). The share's server,
  already untrusted for `zsmbd-bench.txt`, can make the client overwrite
  or delete the client user's own files of those names. `deleteTree` is
  safe. Fix: open `zsmbd-bench` and `small` without following links,
  create with `.exclusive`, and work relative to the `small` handle.
* **R53, a break can overtake the CREATE reply that granted its lease**
  (Inferred): `takeLease` grants under the server lock
  ([files.zig:816](src/smb/files.zig:816)), but the reply is written
  later by the holder's task, after its whole compound; another
  connection's `beginChange` in between queues a break that the
  separate sender task ([conn.zig:404](src/smb/conn.zig:404)) may send
  first. A client that finds no lease under the key ignores the break
  (MS-SMB2 3.2.5.19.2), then trusts the reply's `READ_CACHING` and reads
  stale data until it closes the file. No attacker is needed: any
  writer on another connection. Linux matches pending opens by key;
  macOS and Windows untried. Fix: mark a new grant pending until its
  reply is written, and have the reply's writer post a break held for
  it; or send breaks from the holder's own task after its reply.

**Low**

* **R54, lease lists grow under the server lock** (Read): one
  connection can hold up to `max_files` (16,384) leases on one file,
  one key per open, and every other client's WRITE, LOCK, or truncation
  of it scans them twice under the global lock
  ([files.zig:851](src/smb/files.zig:851)), as `takeLease` and
  `releaseLease` do ([files.zig:822](src/smb/files.zig:822),
  [files.zig:909](src/smb/files.zig:909)); every WRITE also takes the
  lock twice more even with no leases. Fix: count read leases on
  `Node`, skipping the lock at 0; cap leases per connection per node
  (8, say), past which a CREATE gets state 0; record the cap.
* **R55, the unsealed-breaks `Limit:` understates it** (Read): an
  on-path attacker can also drop a break, leaving the client's cache
  stale until it closes the file, on signed sessions too
  ([reference.md:103](docs/reference.md:103)); and zsmbd sends
  SessionId 0 where Samba sends the session's. Fix: say so.
* **R56, a read-only user can turn off leasing on a file** (Read): one
  held byte-range lock stops all grants on the file, and each LOCK
  breaks the leases ([files.zig:829](src/smb/files.zig:829)); MS-FSA
  2.1.4.12 breaks on LOCK too, while refusing grants is zsmbd's choice.
  Performance only (Linux back to one READ at a time). Fix: a `Limit:`
  beside Leases.
* **R57, bench's reads follow links too** (Inferred, as R52):
  `zsmbd-bench.txt` and `zsmbd-bench.bin`
  ([root.zig:200](src/bench/root.zig:200),
  [root.zig:272](src/bench/root.zig:272)); a link to `/dev/zero` makes
  `read-seq` loop forever, a FIFO hangs the open, and a client file's
  `name value` lines leak into results meant to be shared. Fix: open
  without following links or directories, and stop `read-seq` at
  `fstat`'s size.
* **R58, build.zig's `serve` cases would listen everywhere**
  ([build.zig:128](build.zig:128)): expected to fail before binding, on
  the default `0.0.0.0:445`; a regression would serve `/tmp` to the
  network and hang the test. Fix: add `--smb 127.0.0.1:0`.
* **R59, SECURITY.md misses the new boundaries**: no Trust rows for a
  share's server as bench sees it or for users who can write seed's
  DIR; the File commands row omits lease contexts (exactly 32 or 52
  bytes, one per CREATE); the limits omit `max_breaks`.
* **R60, `startWriteback` trusts its caller's range**
  ([vfs.zig:482](src/smb/vfs.zig:482)): it casts `off` and `len` to
  `i64` unchecked, safe only because `pwriteAll`'s `checkRange` ran
  first; it's `pub`. Fix: `try checkRange(off, len)`.

Checked and fine: lease context parsing; connection references held
across the lock in `Breaks`; lock order (no lock across socket I/O, no
deadlock between `beginChange` and LOCK); every `beginChange` paired;
the breaks queue's cap; lease isolation per connection; `sendBreak`
against MS-SMB2 3.3.4.7; handshake's early refusal (which removes a
password oracle); `relay`'s escaping and bounds; `/proc` parsing;
`readPassword`'s wiping and echo; the store's fail-closed `Health`; the
control socket's C1 refusal. Not covered: anything run (tests, fuzzing,
clients' handling of R53's early break), Android's `sync_file_range`,
and code from before `709bcb4`.

From the code review of `ccfc578` (2026-12-25, covering
`709bcb4..ccfc578`: read leases, writeback, bench, and the one-file
store and CLI), then earlier rounds. Fixed findings are recorded by the
commits and [CHANGELOG.md](CHANGELOG.md).

Low:

* **R48. bench:** the repeated block could be compressed by a server
  that negotiates compression (inferred; left open, since zsmbd doesn't
  compress and no other server has been measured with it).

From earlier rounds:

* **R40:** untested still: the guest warning's wording, which only a
  running `serve` prints.
* **Notes:** `dropReplacedDir`'s ctime check can't help (the held
  descriptor keeps the inode from reuse); `cli.subject` needs
  `unreachable` for `.kick` and `.list` where a narrower type would do;
  `docs_check` in
  [main.zig:12](src/main.zig:12) is a test hook without saying so;
  `distlinks.rewrite` also rewrites `](` in code and cuts a target at
  its first `)`; directory-only rename counting
  ([files.zig:1915](src/smb/files.zig:1915)) is safe only if `entryOf`
  walks resolved host paths (unconfirmed).
* **Still open from before:** `auth.putUser` looks up and writes under
  two lock holds; a share change can match more shares than its own
  for an embedder (`staleOnShare`); TREE_CONNECT walks the root three
  times; `serve --run-as`'s account can block the control socket by
  making all 36 `.N` names first; macOS's mount URL buffer can still
  grow for a one-character host; names differing only by edge spaces or
  Unicode normalization look alike in listings; the console's session
  map isn't constant-time (its tokens are 256-bit); the activity-cost
  test counts calls to its hook, not work; a `zig build test` run once
  failed in the zsmbd suite without naming the test (an unconfirmed
  flake, perhaps the CLI's expected messages under `failed command:`,
  silenced since 2026-12-21).

### Documentation audit findings

From the documentation audit of `709bcb4` (2026-12-20, covering
`23f3dfd..709bcb4`); its plain errors are fixed.

* **D21:** still unchecked: [DEVELOPMENT.md](DEVELOPMENT.md)'s Layout
  table (directories, which rarely move); [SECURITY.md](SECURITY.md)'s
  frame and RPC limits (4 MiB + 64 KiB, 256 KiB, 64 KiB); the
  reference's 2 KiB per session in progress, which no one constant
  holds; [ARCHITECTURE.md](ARCHITECTURE.md)'s 512 events.

### Performance baseline

Measured 2026-12-07 at `d8b36fb`, a ReleaseSafe `zsmbd` on an Apple M2
(8 cores, 24 GB) running macOS 27.2.1, its share on APFS in a
`.noindex` folder (Spotlight indexing the share's new files slowed the
first runs). Clients run on the same Mac:

* **Linux:** kernel 6.18 CIFS in an Alpine container (Apple's
  `container`, 1 GB), mounted with `vers=3.1.1`. The tree is this
  repository with `.git` (5,018 files, 114 MB).
* **macOS:** macOS 27.2 `mount_smbfs` in a VM (4 GB). The tree is the
  repository after a `git gc` (2,421 files); the guest has no `git`.
* **Network:** both reach the server over the VMs' virtual network,
  which carries 1 GiB over TCP in about 0.8 s. It drops a packet now and
  then, and the TCP retransmission stalls last seconds to a minute (seen
  in packet captures; nothing in the server's log), so long runs are
  given stall-free.

Linux client, seconds unless marked:

| Work | Signed | Encrypted |
|---|---|---|
| Sequential write, 1 GiB, 1 MiB direct (MiB/s) | 105 | 82 |
| Sequential read, 1 MiB direct, 1 in flight (MiB/s) | 91 | 100 |
| Sequential read, 8 in flight (MiB/s) | 460 | 266 |
| Random 4 KiB reads (per s) | 9,232 | 8,118 |
| Server-side copy, 1 GiB (`copy_file_range`) | 1.09 | 1.11 |
| Copy, 1 GiB, through the client | 1.18 | 1.29 |
| Create 1,000 small files | 0.48 | 1.69 |
| `ls -l` of 1,000, cold | 0.75 | 1.44 |
| `stat` of 1,000, no attribute cache | 1.32 | 1.58 |
| Remove 1,000 | 0.39 | 0.98 |
| `cp -a` of the tree | 3.30 | 3.76 |
| `rsync -a` of the tree, fresh | 57.00 | 76.16 |
| `rsync -a` of the tree, unchanged | 2.43 | 2.16 |
| `git status` in the tree, cold | 0.87 | 0.91 |
| `git status` in the tree, warm | 0.76 | 0.80 |
| `find` of the tree | 0.46 | 0.47 |

Linux client, buffered `dd` of 1 GiB (as on macOS, reads after a
remount), with 0.5.0 (2026-12-24), three runs each; both modes
negotiate AES-128-GCM, and signing is AES-CMAC:

| Work | Signed (MiB/s) | Encrypted (MiB/s) |
|---|---|---|
| Write, `bs=1M conv=fsync` | 401–455 | 257–264 |
| Read, `bs=1M` | 93–97 | 101–102 |
| Read, `bs=4M` | 254–257 | |

Linux client, `stat` without an attribute cache, one process per
connection (`nosharesock`):

| Connections | Signed (per s) | Signed mean (µs) | Encrypted (per s) | Encrypted mean (µs) |
|---|---|---|---|---|
| 1 | 4,166 | 240 | 3,868 | 259 |
| 8 | 13,687 | 585 | 13,943 | 574 |
| 32 | 16,108 | 1,987 | 15,563 | 2,056 |
| 64 | 16,016 | 3,996 | 15,718 | 4,072 |

macOS client, seconds unless marked:

| Work | Signed | Encrypted |
|---|---|---|
| Sequential write, 1 GiB, `dd` (MiB/s) | 166 | 281 |
| Sequential read, 1 GiB, `dd`, after a remount (MiB/s) | 203 | 379 |
| Copy, 1 GiB, `cp -c` | 6.52 | 3.61 |
| Copy, 1 GiB, through the client | 11.59 | 5.99 |
| Create 1,000 small files | 58.84 | 57.97 |
| `ls -l` of 1,000, cold | 0.10 | 0.06 |
| `stat` of 1,000 | 1.46 | 1.39 |
| Remove 1,000 | 2.42 | 2.42 |
| `cp -R` of the tree | 166.10 | 168.57 |
| `ditto` of the tree | 314.09 | 308.54 |
| `rsync -a` of the tree, fresh | 15.47 | 15.78 |
| `rsync -a` of the tree, unchanged | 1.58 | 1.39 |
| `find` of the tree | 19.90 | 19.42 |

Profiles (macOS `sample` of the server under load):

* **Small requests:** under `stat` from 8 Linux connections the server
  runs at 230% to 310% CPU (about 170 µs a request), most of it in
  `openat`, nearly all from `resolve`'s `openStrict` walking the share's
  root from `/` (8 components here) at every CREATE.
* **Large transfers:** AES-CMAC (signing) leads; `pread` and `pwrite`
  are a small share.
* **Idle waits:** during `rsync` the server is mostly idle (about 30%
  CPU): Linux's client sends about 15 requests a file, each answered in
  0.3 to 1.6 ms.

Findings:

* **P1. The share-root walk dominated small requests**: `openStrict`
  from `/` at every CREATE. Fixed by holding a descriptor per share root
  (docs/reference.md Confinement). Measured alternately against the build before,
  two runs each, Linux signed: one connection's `stat` 255 µs before and
  207 µs after; 8 connections' 13,076 per s before and 17,961 after;
  creating 1,000 files 1.23 to 3.72 s before and 0.48 to 0.67 after; a
  cold `ls -l` of them 1.11 to 1.32 s before and 0.61 to 0.66 after;
  `git status`, `find`, and per-file `stat` processes unchanged. The
  remaining `openat` calls are the opens of the files themselves.
* **P2. macOS creates cost about 50 ms each, from any server**: creating
  or overwriting a file through `mount_smbfs` (shell redirection,
  `cp -R`, `ditto`) takes 50 to 70 ms a file, while `rsync`'s exclusive
  create and rename takes about 6 ms, and Linux 0.5 ms. A capture in the
  guest (2026-12-07, at `87b15c7`) shows the file's own requests done in
  about 3 ms, each answered in 0.1 to 0.6 ms, then the client idle for
  about 11 and 29 ms, each followed by a lookup of the share's root by
  listing it, with nothing outstanding. macOS's own SMB server, in the
  same guest, takes 45.8 ms a create against `zsmbd`'s 51.6: the client
  sleeps, whatever the server. Nothing to fix here; `TCP_NODELAY` didn't
  change it either.
* **P3. Signing was slower than encryption**: from macOS, signed
  transfers ran at about 60% of encrypted ones (AES-CMAC against
  AES-GCM). Fixed by negotiating AES-GMAC signing (docs/reference.md Signing),
  which macOS 27.2 and Windows 11 both choose. Measured alternately
  against the build before, macOS signed, 1 GiB: write 159 and 156 MiB/s
  before, 233 and 268 after; read 165 and 161 before, 277 and 314 after.
  Linux's kernel client sends no SIGNING context by default, so it stays
  on AES-CMAC.
* **P4. Encrypted small requests cost more than they should**: from
  Linux, creating 1,000 files takes 1.7 to 2.3 s encrypted against 0.5
  signed, with the same request count. Unexplained.
* **P5. Linux reads one request at a time, since zsmbd grants no
  leases:** buffered reads run at about 98 MiB/s with 1 MiB `read`s and
  255 with 4 MiB, whatever the read-ahead (`read_ahead_kb` 8,192 or
  65,536; `rasize`); 8 direct reads in flight reach 460. Without a
  lease, `cache=strict` (the default) bypasses the page cache, so each
  `read` is one request the client waits out. Measured 2026-12-24 at
  `3d1087a`, server and client in Alpine containers on the M2 (4 CPUs,
  1 GB each), 1 GiB with `dd bs=1M`, all signed:

  | Server | MiB/s |
  |---|---|
  | Samba 4, leases on | 261–274 |
  | Samba 4, `smb2 leases = no`, `oplocks = no` | 98 |
  | zsmbd | 99–119 |
  | zsmbd, `cache=loose` mount | 367 |
  | zsmbd, no write watchdog (`max_unwatched_write` 1 GiB) | 100–117 |
  | zsmbd, ReleaseFast (no SafeAllocator fill) | 105–116 |
  | zsmbd, both | 105–111 |

  The client held 1,100 to 3,000 credits with nothing waiting, so
  credits aren't the limit. `perf` puts 63% of zsmbd's CPU time in
  AES-CMAC and 9% in SafeAllocator's fill, but zsmbd is mostly idle;
  CMAC alone runs at 850 to 960 MiB/s there. `TCP_NODELAY` and the
  per-request costs above changed nothing. Fixed by read leases
  (docs/reference.md Protocol, Leases): the same reads from the same
  container against zsmbd on the host, three runs each, went from 99 to
  426–441 MiB/s signed and from 101 to 260–273 encrypted.
* **P5 over a real network:** 2026-12-24, at 0.5.0's bench, between two
  x86_64 Linux hosts (Fedora and Alpine) over 2.5GbE, `zsmbd bench run`
  from Linux: zsmbd's `read-seq` 81 to 94 MiB/s signed and 152 unsigned,
  against 276 from a ZFS NAS's Samba, unsigned (signed not measured).
  Signing costs about 5.8 ms per MiB of reads there, far more than this
  Mac's CMAC rate; the hosts' CMAC rate is unmeasured
  (`var/out/cmac.zig` measures it). With requests in flight, as leases
  allow, signing would overlap the network instead of adding to it.
  With read leases (2026-12-25, at `ee778f4`; nostromo, an Intel N150
  on ext4, serving monolith, an i9-13900K; iperf3 2.35 Gbit/s, about
  280 MiB/s, both ways), `read-seq` reached 279.7 MiB/s unsigned, 247.8
  signed, and 214.4 encrypted, and `read-small` 1,084 to 1,199 files/s.
* **P7. Writes waited for the disk after the network:** over that link
  `write-seq` was 142 to 146 MiB/s, whatever the signing or encryption,
  while `dd conv=fsync` on the server's disk alone ran 287 MB/s. The
  client sent at line rate (295 MB/s acknowledged, no retransmissions,
  window-limited 0.1% of the time) while the server's kernel held it
  all dirty, below its `dirty_background_ratio` of 10% (3.2 GB of 32),
  until the FLUSH; then it wrote 3 GB at disk speed. Not CPU (36% of a
  core), credits, `TCP_NODELAY` (152 MB/s with it), or the client's
  caching (`cache=loose` 136). Over loopback on the server, 271. With
  `vm.dirty_background_bytes` at 256 MB, `dd` reached 266 MB/s. Fixed by
  starting writeback after each WRITE (docs/reference.md Protocol,
  Writeback): 3 GiB `dd bs=1M conv=fsync` from 152 to 269 MB/s, and
  `write-seq` from 145.7 to 272.6 MiB/s unsigned, 142.0 to 261.5 signed,
  and 126.4 to 226.9 encrypted, with the sysctl at its default.
* **Loopback ceiling:** monolith serving itself over 127.0.0.1
  (2026-12-25, at `ec5ca5e`, ReleaseSafe x86_64 with hardware AES; the
  share on btrfs on NVMe, the 1 GiB file in the page cache; one run
  each, reseeded between), `zsmbd bench run` with `actimeo=0`, so the
  CPU is the only limit, shared by server and client:

  | Session | write-seq (MiB/s) | read-seq (MiB/s) | create-small (files/s) | stat-small (files/s) | stat p50 / p99 (µs) |
  |---|---|---|---|---|---|
  | Unsigned | 1,559.7 | 989.4 | 5,000.1 | 15,572.9 | 38.3 / 44.6 |
  | Signed (AES-CMAC, inferred) | 495.3 | 421.0 | 4,800.4 | 7,030.6 | 44.2 / 52.8 |
  | Encrypted (AES-128-GCM) | 642.9 | 504.7 | 4,803.6 | 13,658.3 | 45.6 / 53.1 |

  So the 2.5GbE runs above were the link's; on 10GbE (about 1,100
  MiB/s), unsigned reads would come near it, while signing and
  encryption would hold an i9 to 420–640 MiB/s, and an N150 to less
  (unmeasured). Signed is the slowest, as in P3: Linux's client signs
  with AES-CMAC.
* **P6. Linux opens and reads small files at about 22 a second:**
  `zsmbd bench run` from Alpine (2026-12-24, at 0.5.0), signed and
  encrypted alike: `read-small` 23.2 and 20.9 files/s, about 45 ms to
  open, read 4 KiB, and close each file it had just written, against
  930 creates a second. Seen only with zsmbd on macOS: zsmbd on the
  Linux hosts above reads 800 to 1,360 small files a second. Fixed by
  read leases, cause unexamined: 2,290 and 2,533 files/s in two runs.
* **Not measured:** Finder listings, a Linux server, and whether macOS's
  `cp -c` reaches the server as a copy-chunk (its time suggests not).

### Hard-link override

A server refuses files with more than one hard link as root, and in
directories others can write otherwise
([docs/reference.md](docs/reference.md), Hard links), which also shuts out
hard-link backups and `git clone --local` inside a share. Add a switch
that lets an administrator who trusts every local user who can write the
share's volume open them anyway. Undecided: a per-share option in the
config file (a share option, say `links`, shown by `zsmbd share` and the
console) or one for `serve`; its name; and whether it warns at start, as
a root `serve` without `--run-as` does. libsmbd gets it through `Share` (or
`Config`), replacing `Server.linked_files`'s fixed rule.

### One-user mode: share access lists

Each `serve` already does all file access as one OS user (`--run-as NAME`,
or whoever started it), so every login with a password reaches every
share with the same rights: a login is only another password for one
identity. One-user mode makes that the model and gives logins meaning
per share, with an optional list of the logins a share admits.

* **Config:** a share's line takes the option `users=hal,art`. Without
  it, every user with a password may connect, as now, so existing files
  keep working. With it, only those logins may; others get
  `STATUS_ACCESS_DENIED` at TREE_CONNECT. A name with a comma can't be
  listed.
* **Writing:** decided by the share's `read_only`, as now, for everyone
  it admits; there is no per-login read or write. (Separate `writers`
  and `readers` lists were weighed and declined: about twice the cost
  for a distinction two shares of one directory can make.)
* **Guests:** unchanged: `guest_ok` admits them whatever the list says,
  and on a writable share they write.
* **Names:** compared as sign-in compares them (ASCII case-insensitive,
  `staleOnUser`); a name with no user is kept, and `serve` and
  `zsmbd share` warn about it, as a share's missing directory is kept.
* **Enforcement:** one check in TREE_CONNECT's share lookup
  ([handshake.zig](src/smb/handshake.zig), `shareTarget`, which has the session), which already
  decides `read_only`; file operations don't change.
* **Tightening:** adding a list, or removing a login from one, drops
  that login's connections to the share (`staleOnShare` compares each
  tree's session login to the new list); adding a login applies when it
  next connects.
* **CLI:** `zsmbd share NAME users=hal,art` sets the list, as any
  option, and `users=` clears it; `zsmbd share` shows it. Console: shown in the Shares panel,
  editable with the [Browser UI](#browser-ui). Control socket: the
  share list line gains a field.
* **libsmbd:** `Share.users: []const []const u8` (empty: everyone);
  [smbd.h](include/smbd.h)'s share struct gains a pointer and count of
  strings, copied in. The C interface is unstable before 1.0.
* **Kept as they are:** a root `serve` without `--run-as` (it warns);
  merged identity, so files a login creates are the OS user's; no new
  logging of which login changed what.
* **`serve --share`:** ephemeral shares admit every user for now; its
  share lines go through the file's parser (`shareOptions`), so
  `users=` could work there too.
* **Deleting a user:** `zsmbd user NAME del` removes the name from every share's
  list in the same write, so a new user given that name inherits
  nothing; a hand edit that deletes a `user` line leaves the name in
  lists, warned about as above.
* **Tests:** zsmbt (a refused login, an admitted one, a list added and
  a login removed while connected, `read_only` with a list, guests);
  interop (the kernel client refused, then dropped on removal); store
  and control-socket round trips; the C smoke test.
* **Cost (estimated):** about 300 lines of code and 300 of tests:
  libsmbd 100, C 50, store and control 70, CLI 50, console 30.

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

`zsmbd web` edits the config file itself, so it runs as the user who
owns it (root, when `serve` is root for port 445), and it can't manage
a store `serve` keeps in memory. To take the console off root: control-socket
verbs that change shares, users (taking the password), and settings,
with `serve` doing the writes; a way to admit the console's user to the
socket (a group, say); the console then needs no file access, and the
CLI could use the same verbs. Each new verb is untrusted input: a fuzz
target and a [SECURITY.md](SECURITY.md) row.

### Interoperability

**Client quirks** (more below): `smbutil
view` lists shares only on port 445 (elsewhere "Broken pipe", RPC error
`0x16c9a042`; macOS dials 445 for the pipe); a Windows mapping to port
4450 (`/TCPPORT:4450`, `New-SmbMapping -TcpPort`) belongs to one logon
session; Windows refuses insecure guest logons by default.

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

Tried in a VM, with [zsmbw](test/clients/README.md) and by hand
([ARCHITECTURE.md](ARCHITECTURE.md) section 13).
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
* `flock` sends one LOCK (exclusive, fail-immediately, the whole file)
  for the first lock; then a second descriptor of the same process is
  granted locally, and another process is refused locally
  (`EWOULDBLOCK`). [zsmbw](test/clients/README.md)'s `flock` step asks a
  second process.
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
  record it in [docs/reference.md](docs/reference.md) when built.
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
naming a directory resolved as realpath(3) would.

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
* The POSIX backend takes the share-root walk, symlink confinement,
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
