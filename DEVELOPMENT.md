# Development

## Building

* **Zig:** 0.17.1 or later ([build.zig.zon](build.zig.zon)'s `minimum_zig_version`; CI pins 0.17.1).
* **Host:** Linux or macOS; no dependency outside the project but libc.
* **Cross-compiling:** for a Linux test machine, `-Dtarget=aarch64-linux-musl` (or `-gnu`) and `--prefix`.

```sh
zig build               # zig-out/bin/zsmbd
zig build test          # unit, layering, C, zsmbt and zsmbw self-tests
zig build check -Dtarget=x86_64-linux-gnu   # type-check for another target
zig build lib           # libsmbd.a, the shared library, and smbd.h
zig build torture       # zig-out/bin/zsmbt
zig-out/bin/zsmbt --server zig-out/bin/zsmbd
zig build clients       # zsmbw for macOS and Windows
sudo sh test/interop/run.sh   # Linux only
zig build run -- help   # zsmbd with arguments
zig fmt build.zig src test
```

* **Optimized builds:** releases are `-Doptimize=ReleaseSafe` with a `-Dcpu` that has hardware AES, as below; without it (`-Dcpu=x86_64`, the `-compat` archives) signing and encryption run many times slower.
* **Archives:** [dist.sh](.github/dist.sh) smoke-tests them on the building host, so it builds only for that host.

```sh
zig build -Doptimize=ReleaseSafe -Dcpu=native        # this machine
zig build -Doptimize=ReleaseSafe -Dtarget=x86_64-linux-musl \
  -Dcpu=x86_64_v2+aes+avx+pclmul --prefix var/x86    # release x86_64
zig build -Doptimize=ReleaseSafe -Dtarget=aarch64-linux-musl \
  -Dcpu=generic+aes+sha2 --prefix var/arm            # release aarch64
zig build -Doptimize=ReleaseSafe -Dtarget=aarch64-macos.13.0 \
  -Dcpu=apple_m1 --prefix var/mac                    # release Apple silicon
sh .github/dist.sh aarch64-macos -Dtarget=aarch64-macos.13.0 \
  -Dcpu=apple_m1                                     # archives, in dist/
```

### Layout

| Path | Contents |
|---|---|
| [src/smb/](src/smb/README.md) | libsmbd; [src/smbd.zig](src/smbd.zig) its Zig root, [src/smbd_c.zig](src/smbd_c.zig) its C interface ([include/smbd.h](include/smbd.h)) |
| [src/](src/) | zsmbd: the CLI and `serve` ([cli.zig](src/cli.zig), [serve.zig](src/serve.zig)), store, policy, control socket, console, and bench; [ARCHITECTURE.md](ARCHITECTURE.md) section 3 lists each file |
| [src/usage.txt](src/usage.txt) | `help`'s text, identical to [docs/reference.md](docs/reference.md)'s Usage block |
| [src/shared/fuzz.zig](src/shared/fuzz.zig) | The fuzz harness; each target sits beside its parser |
| [test/layering/](test/layering/layering.zig) | Imports against [ARCHITECTURE.md](ARCHITECTURE.md)'s module dependencies; docs against the code (Usage block, README tables, reference limits, control requests, the example config's hashes) |
| [test/torture/](test/torture/README.md) | `zsmbt`, the protocol test client |
| [test/interop/](test/interop/README.md) | Linux's SMB clients against a running zsmbd |
| [test/clients/](test/clients/README.md) | `zsmbw`, the client workload for macOS and Windows guests |
| [test/c/](test/c/smoke.c) | The C test of libsmbd's interface |
| [test/package/](test/package/build.zig) | A host built against this checkout fetched as a package |
| [.github/](.github/workflows/ci.yml) | CI, Zig pinned by SHA-256 ([zig.sh](.github/zig.sh)), the package check ([package.sh](.github/package.sh)), release archives ([dist.sh](.github/dist.sh), links by [distlinks.zig](.github/distlinks.zig)) |
| [examples/](examples/) | An example config file and service files |
| [docs/specifications/](docs/specifications/README.md) | Copies of the external specifications, indexed |

## Testing

### Test tiers

* **Tier 1, `zig build test`:** no root; unit tests of every component, the fuzz targets' fixed inputs, the [layering test](test/layering/layering.zig), `zsmbt`'s and `zsmbw`'s self-tests, and the C test.
  * **Units:** MD4, AES-CCM, and MS-NLMP 4.2.4 NTLMv2 vectors; store edits and broken files; file commands in a temporary directory (escapes, symlinks, renames, hard links, out of memory at every allocation); folding by [CaseFolding.txt](src/shared/CaseFolding.txt).
  * **Server:** the request loop (frames, compounds, credits, the fail-closed signature check, deadlines); the handshake against an in-test NTLMv2 client; the activity JSON; the control socket; `serve --run-as`; the console API.
  * **libsmbd:** all of `smb/` and `shared/` build from [src/smbd.zig](src/smbd.zig) in their own binary, against an in-memory `TestHost`; [smoke.c](test/c/smoke.c) drives it from C over TCP and an adopted socket pair.
* **Tier 2, protocol:** [`zsmbt`](test/torture/README.md) against its own unprivileged zsmbd on loopback, with its own encoders, so it can't share the server's mistakes; `--target` with `--profile samba` or `windows` judges another server.
* **Tier 3, Linux clients:** [test/interop](test/interop/README.md), as root on Fedora or Alpine (`smbclient`, `mount -t cifs`, the CLI, and the console against a real `serve`); in a container on a Mac, `--cap-add ALL` and at most 1 GB of memory.
* **Tier 4, macOS and Windows clients:** [`zsmbw client`](test/clients/README.md) in terrarium VMs, Win32 and libc calls where the exact error matters, and Finder and Explorer by hand.
* **CI:** [ci.yml](.github/workflows/ci.yml) runs tiers 1 to 3 on Fedora and Alpine (x86_64 and aarch64), tiers 1 and 2 on macOS, plus type checks, fuzzing, and the package check; tier 4 stays manual.
* **Unverified:** SMB crypto against published vectors beyond AES-CMAC's known answers (AES-GMAC is checked against `std`'s AES-GCM); key derivation, signing, and encryption are checked only against in-test clients, real clients, and `zsmbt`.

### Fuzzing

* **Targets:** every parser of untrusted input, listed in [SECURITY.md](SECURITY.md), on [src/shared/fuzz.zig](src/shared/fuzz.zig); `zig build test` runs each on its seeds and 400 deterministic mutations.
* **Coverage-guided:** `zig build test --fuzz=1M` saves crashing inputs in `.zig-cache/f/`, needs `.zig-cache/tmp` (run `zig build test` first), and takes several GB; long runs go in CI (100K per push, 20M weekly, stopped at 5 hours) or a VM.

### Found and now guarded

* **Fuzzing:** RPC auth length past the fragment (overflow) and unbounded stub growth without the last flag; a panic on WRITE, READ, or set-size offsets of 2^63 or more; exponential wildcard matching; 0.4's INI edits ignoring duplicate or `[global]` keys.
* **`zsmbt`:** four MS-SMB2 departures (listing and attribute queries without access, short buffers for variable-size QUERY_INFO classes, an ignored rename `RootDirectory`); case-only renames on Linux over case-insensitive file systems; CANCEL ignoring unsigned or sessionless requests.
* **Clients:** two Linux kernel-client bugs; on macOS, a CLOSE related to a failed request reported failure while closing the handle.

### Test results

Each names its commit; [ARCHITECTURE.md](ARCHITECTURE.md) sections 2 to 11 are built, but for the rest of the browser UI (§8).

| Check | Result |
|---|---|
| Unit tests | 335 at `c1ad055` (zsmbd 113, libsmbd 189, `zsmbt` 6, `zsmbw` 11, `distlinks` 1, layering 15), plus the C test and 14 command-line runs, passing on macOS (one, root's only, skipped); zsmbd's and libsmbd's also on Fedora 45 and Alpine (aarch64), as a user and as root (inapplicable ones skipped). |
| C interface | [smoke.c](test/c/smoke.c) passes (shared library once by hand); the header compiles as C99 and C++17; x86_64 builds fail it under Rosetta, so CI checks them. |
| `zsmbt` | 171 tests on macOS, Fedora 45, and Alpine (aarch64, as a user) at `c1ad055`; 180 on macOS at `693a410`, whose `lease` suite also passes against Alpine's Samba (7, and 2 of zsmbd's own choices skipped). |
| Linux interop | [run.sh](test/interop/run.sh): 47 tests on Fedora 45 and Alpine (aarch64) at `c1ad055` (eight runs in a row at `67de542`), on Alpine at `693a410`. The kernel group's big write is direct I/O: buffered, the loopback client's dirty pages throttled the server's writes past CIFS's 15 s send limit, one run in three. |
| macOS | `zsmbw client` in a macOS 27.2 VM: 36 passed, signed, then encrypted (AES-128-GCM), at `0293806`; 36 passed, signed (AES-GMAC), then encrypted, at `641347e`; signed at `693a410` with read leases: a file open through one share saw another user's write through a second share of its folder (old contents with a build sending no breaks), the server on macOS, APFS, the setting changed by the CLI while `serve` ran. |
| macOS service | The README's LaunchDaemon at `641347e`: as the user on port 445; refused while File Sharing was on (launchd held it); raising the privacy prompt for Documents and Desktop (denied: the share mounts, listing fails). `serve --run-as` as root at `67de542`: the socket NAME's, the CLI reaching it, a hard-linked file served. |
| macOS by hand | Port 4450, signing, at `67e0070`: `mount_smbfs` and Finder (file operations, `rsync -a`, `ditto`, `cp -c`, exclusive `flock`, delete while open, `._` tags, duplicate, rename, delete, large views and copies, a 0.1 s unmount). At `633ee8f`, AES-GMAC: Connect to Server, new folder, duplicate, rename, a tag, a 200 MB server-side copy (identical), deleting six items, CHANGE_NOTIFY from a root mount (a new file, a renamed folder), a 3,000-file list view, eject. No server errors. `chmod` sends nothing without Unix extensions, so the read-only attribute is Windows's to test. macOS 15: keys and signatures checked from a capture. |
| Windows 11 | `zsmbw client` in a Windows 11 VM (arm64): 35 passed, signed, then encrypted, at `0293806`; 35 passed, signed (AES-GMAC), then encrypted, at `641347e`; signed at `693a410` with read leases: a handle held through one share reread a write through a second share of its folder. |
| Windows by hand | Build 26300 (arm64), port 4450, at `67e0070`, signing then encryption: PowerShell file operations, server-side copy, robocopy, the read-only attribute (overwrite and delete refused), sharing violations, lock conflicts, delete while open, named streams refused, Explorer (listing, Properties, new folder, rename, delete, CHANGE_NOTIFY from another session) under the stricter access checks, a password change dropping the mapped drive's session. At `633ee8f`, Explorer on a mapped drive, AES-GMAC: listing, new folder, rename, a 200 MB server-side copy (identical), Properties, the read-only attribute (the owner's write bit on the host), deleting a read-only file after confirmation, CHANGE_NOTIFY from another logon, a 3,000-file listing. No server errors. Not yet tried: guests, port 445, Office-style locking. |
| Embedders | zsmbd, and Humboldt in its file system VMs. |
| Web console | The API with curl and the interop tests; the page in a browser. |

## Releasing

* **Steps:** bump [build.zig.zon](build.zig.zon)'s version, rename [CHANGELOG.md](CHANGELOG.md)'s Unreleased section to it, and tag `vX.Y.Z` on `main`; CI's release job builds and publishes the archives ([ARCHITECTURE.md](ARCHITECTURE.md) section 12).

## Routine

Each covers only what changed since its commit; findings go under [Findings](#findings) until fixed or accepted as a limit (noted where it applies, with why).

| Task | Scope | Last done | Commit |
|---|---|---|---|
| Security review | Untrusted SMB clients (before and after signing in), share confinement and symlink races, authentication and crypto, resource limits, the web console, the control socket, secrets at rest, and the CI and release supply chain | 2026-12-25 | `15af5df` |
| Code review | libsmbd and zsmbd: correctness, clarity, and conformance to [docs/reference.md](docs/reference.md) and the [specifications](docs/specifications/README.md) | 2026-12-25 | `ccfc578` |
| Documentation audit | Every document against current behavior and [docs/reference.md](docs/reference.md) | 2026-12-25 | `0ee4ec4` |
| Interoperability | Current macOS (`mount_smbfs`) and Windows (mapped drives) clients in VMs, running `zsmbw client` ([test/clients](test/clients/README.md)), and Finder and Explorer by hand, with captures; [test/interop](test/interop/README.md) covers Linux in CI; `zsmbt` under `--profile samba` and `--profile windows` against those servers | 2026-12-21 (`zsmbw client` signed and encrypted: macOS 27.2, 36 passed, 5 skipped each; Windows 11, 35 passed, 4 skipped each; in macOS 27.2, `serve --run-as` as root and port 445 by address; the README's LaunchDaemon last at `641347e`, Finder and Explorer by hand at `633ee8f`) | `e27459f` |
| Performance baseline | Sequential read and write throughput (signed and encrypted), metadata-heavy work (Finder listings, `git status`, `rsync`), server-side copies, and latency by connection count, from Linux and macOS clients; profile the hot paths; record the numbers here ([Performance baseline](#performance-baseline)) | 2026-12-25 (Linux and macOS clients, on the M2; no Finder) | `d4962d7` |
| Crash consistency | Kill `serve` at many points (mid-write, mid-rename, during a config-file rewrite, with delete-on-close pending); check the store, the text files, and the shares afterward, and that clients reconnect | Never | |
| Fuzzing campaign | Long ReleaseSafe `--fuzz` runs of every target ([Fuzzing](#fuzzing)), on macOS and Linux, beyond CI's weekly 5 hours; triage and fix what's found | Never | |
| Spec traceability | Each [docs/reference.md](docs/reference.md) line to the code that implements it and a test that checks it; behavior with no line | Never | |
| libsmbd API review | The public surface embedders use (Humboldt first), in Zig and in [smbd.h](include/smbd.h): minimal, consistent, documented, and stable enough for 1.0 | Never | |
| Screenshots | The web console, for the README | Never | |

### Reviewing changes

* **Client data:** every read goes through `wire.slice` or checks its length first; no `@intCast` of a client value without a range check.
* **Paths:** every client path goes through `vfs.normalize`, then `vfs.resolve`; every later operation on a stored host path goes through `vfs.entryOf` and its parent's descriptor, never a path the kernel walks.
* **Parsers:** a new parser of untrusted input gets a fuzz target ([shared/fuzz.zig](src/shared/fuzz.zig)) and a [SECURITY.md](SECURITY.md) row.
* **Locks:** none held across socket I/O ([ARCHITECTURE.md](ARCHITECTURE.md) section 9).
* **Secrets:** never in logs, URLs, or error messages.

## Findings

### Review findings

* **Security review of `15af5df`:** 2026-12-25, covering `709bcb4..15af5df` (read leases, writeback, bench, the one-file store, the CLI's input); R51 to R60 all fixed.
* **Checked and fine:** lease contexts and isolation; `Breaks`' references and cap; lock order; `beginChange` pairing; `sendBreak` (MS-SMB2 3.3.4.7); handshake's early refusal; `relay`; `/proc` parsing; `readPassword`; the store's `Health`; the control socket's C1 refusal.
* **Not covered:** anything run (tests, fuzzing, clients' handling of an early break), Android's `sync_file_range`, and code before `709bcb4`.
* **Code review of `ccfc578`:** 2026-12-25, covering `709bcb4..ccfc578`; fixed findings are in the commits and [CHANGELOG.md](CHANGELOG.md).
* **R48, low, bench:** the repeated block could be compressed by a server that negotiates compression (inferred; open: zsmbd doesn't compress, and no other server has been measured with it).
* **R40:** the guest warning's wording is untested; only a running `serve` prints it.
* **Notes:** `dropReplacedDir`'s ctime check can't help; `cli.subject` needs `unreachable` where a narrower type would do; `distlinks.rewrite` rewrites `](` in code and cuts targets at `)`.
* **Rename counting:** directory-only ([files.zig:2118](src/smb/files.zig:2118)), safe only if `entryOf` walks resolved host paths (unconfirmed).
* **Open, locks and walks:** `auth.putUser` looks up and writes under two lock holds; a share change can match more shares than its own for an embedder (`staleOnShare`); TREE_CONNECT walks the root three times.
* **Open, local:** `serve --run-as`'s account can block the control socket by making all 36 `.N` names first; macOS's mount URL buffer can still grow for a one-character host.
* **Open, display:** names differing only by edge spaces or Unicode normalization look alike in listings; the console's session map isn't constant-time (its tokens are 256-bit).
* **Open, tests:** the activity-cost test counts hook calls, not work; one `zig build test` run failed in the zsmbd suite without naming the test (unconfirmed flake; silenced since 2026-12-21).

### Documentation audit findings

From the documentation audit of `0ee4ec4` (2026-12-25, covering every
document, which it also cut from 48,139 words to 34,261); its plain
errors are fixed.

* **D22, no tested walkthrough:** nothing runs [README.md](README.md)'s
  Walkthrough. Proposal: a `zig build` step, run by `zig build test`,
  that runs its `$ ` blocks against `zig-out/bin/zsmbd` in a temporary
  directory (password on stdin, `serve` on `127.0.0.1:4450`, no
  `--run-as`), matches names and IDs loosely, and lists the share with
  `zsmbt`.
* **D23, unchecked docs a test could check:** the reference's
  control-socket `err` strings and the console's status codes;
  [ARCHITECTURE.md](ARCHITECTURE.md)'s values (1,024 breaks, 8 leases a
  file, 64 reserved descriptors, 8 rename tries, 64 KiB kept reply, 500
  ms logon delay, 512 events); zsmbt's suite table, zsmbw's step table,
  and interop's 47 tests against their code; libsmbd's limits table;
  the Routine table's commits; the Layout table's directories; the
  reference's 2 KiB per session in progress, which no one constant
  holds.
* **D25, unconfirmed:** ARCHITECTURE.md no longer says sends use
  `MSG_NOSIGNAL`, since nothing in zsmbd sets it; whether std's writes
  do is unchecked. [AGENTS.md](AGENTS.md)'s map bullet is 483
  characters (style limit 300).

## Next

### Hard-link override

* **Need:** files with more than one hard link are refused as root, and in directories others can write otherwise ([docs/reference.md](docs/reference.md), Hard links), shutting out hard-link backups and `git clone --local` in a share.
* **Plan:** a switch for an administrator who trusts every local user who can write the share's volume; libsmbd gets it through `Share` (or `Config`), replacing `Server.linked_files`'s fixed rule.
* **Unresolved:** a share option in the config file (say `links`, shown by `zsmbd share` and the console) or a `serve` option; its name; whether it warns at start, as a root `serve` without `--run-as` does.

### One-user mode: share access lists

Every login reaches every share as `serve`'s one OS user; a list per share gives logins meaning.

* **Config:** a share's line takes `users=hal,art`; without it, every user with a password connects, as now; with it, others get `STATUS_ACCESS_DENIED` at TREE_CONNECT. Names can't hold commas.
* **Rights:** writing follows the share's read-only option for all it admits (`writers` and `readers` lists declined: two shares of one directory do it); a guest share admits guests whatever the list.
* **Names:** compared as sign-in does (ASCII case-insensitive, `staleOnUser`); an unknown name is kept, with a warning from `serve` and `zsmbd share`; `zsmbd user NAME del` removes the name from every list in the same write.
* **Enforcement:** one check in `shareTarget` ([handshake.zig](src/smb/handshake.zig)); adding a list or removing a login drops that login's trees (`staleOnShare`); an added login applies at its next connection.
* **Interfaces:** `zsmbd share NAME users=…` sets, `users=` clears; the console's Shares panel and the control socket's share line show it; libsmbd's `Share.users: []const []const u8` (empty: everyone), and a counted string array in [smbd.h](include/smbd.h).
* **Unchanged:** merged identity (a login's files are the OS user's), no per-login logging, and `serve --share` (admits everyone; its lines go through `shareOptions`, so `users=` could work).
* **Tests and cost:** zsmbt, interop, store, control, and C round trips; about 300 lines of code (libsmbd 100, C 50, store and control 70, CLI 50, console 30) and 300 of tests (estimated).

### Browser UI

The console has sign-in, the SMB password form, and the Shares panel ([ARCHITECTURE.md](ARCHITECTURE.md) section 8). To build:

* **Activity:** polled every few seconds: connections (user, client address, dialect, signing and encryption, trees, open files), a kick button, the event log, and the counters.
* **Users:** add, delete, and set or clear the password.
* **Settings:** the four, with defaults and help.
* **Shares:** add, rename, and delete.

### Console privilege separation

* **Need:** `zsmbd web` edits the config file itself, so it runs as its owner (root when `serve` is root for port 445), and can't manage a store `serve` keeps in memory.
* **Plan:** control-socket verbs that change shares, users (taking the password), and settings, written by `serve`; a way to admit the console's user to the socket (a group); the CLI could use them too.
* **Security:** each new verb is untrusted input: a fuzz target and a [SECURITY.md](SECURITY.md) row.

### File ID generations

* **Unresolved:** a file deleted outside SMB frees its inode, and macOS keeps the old file's type under that ID; folding the generation into the 64-bit ID (`FS_IOC_GETVERSION` on Linux, `st_gen` on macOS, root only) would fix it. Decide stability, and file systems without generations.

### zsmbt

Remaining work on [test/torture](test/torture/README.md), in order:

* **1. Raw mode:** any header or body field overridden (signature, message ID, credit charge, structure size, command, related flag), and the suites below.
* **2. Encryption and `hostile`:** transform headers, nonce reuse, plaintext refused when required; truncated and oversized frames, bad offsets and lengths, structure-size lies, slow loris.
* **Profiles:** tests that skip under `--profile samba` and `--profile windows` haven't been run against either server.

| Suite | Covers |
|---|---|
| `signing` | Missing, wrong, and replayed signatures fail closed; compound signing; guests cannot sign |
| `compound` | Related chains, error propagation, padding, mixed flags |
| `credits` | Window growth, charges too large, exhaustion |
| `ioctl` | `FSCTL_VALIDATE_NEGOTIATE_INFO`, `srvsvc` calls |
| `confine` | `..`, absolute paths, backslashes, symlinks in and out of the share, case-folding collisions |
| `refuse` | Oplocks, handle and write caching, directory leases, durable handles, streams, DFS, multichannel: each gets its documented status |

### Known SMB exploits

* **Goal:** show that public attacks on other SMB servers don't apply, against zsmbd instances started for it, on loopback or a lab network; tests assert refusal, never exploitation. Check each CVE against its advisory before citing it.
* **Tiers:** 1, in-tree tests through `conn.handleFrame` (`TestConn`, fuzz seeds); 2, public scanners ([not planned](#not-planned)); 3, a written argument in [SECURITY.md](SECURITY.md).
* **Work:** tier 1 tests, one commit per class, with fuzz seeds and missing SECURITY.md rows; a counting allocator for bounded memory; review notes for the race and pass-the-hash rows.
* **Unresolved:** a per-connection memory cap as a setting, or fixed?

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

### Interoperability

* **Linux, to add:** killing the server mid-copy, and client reconnection after a control-socket drop ([test/interop](test/interop/README.md)).
* **Windows, untried:** guests (refused by default as insecure guest logons), port 445, and Office-style locking ([zsmbw](test/clients/README.md); [test results](#test-results)).

#### macOS: named streams and AAPL

Decides whether named streams (in `user.*` xattrs) and `AAPL` (as Samba's `vfs_fruit`) justify reversing [ARCHITECTURE.md](ARCHITECTURE.md)'s non-goal.

* **Setup:** a macOS VM (Finder and `mount_smbfs`) against one ext4 directory served by zsmbd, plain Samba, and Samba with `catia fruit streams_xattr`; signed, unencrypted; VM rebooted from a snapshot and directory restored each run.
* **Workloads, three runs each:** Finder lists 1,000 files and 50 directories; Finder copies it there and back; tagged, forked, quarantined files and an app bundle copied, then `ls -l@` and `xattr -l`; a Time Machine target.
* **Record:** requests by command and round trips; wall time; `._` files and the largest xattr (ext4 allows one block); which metadata survives; client errors (`log show --predicate 'subsystem == "com.apple.smb"'`).
* **Decision:** streams if `._` files or lost metadata are what users see; `AAPL` if `fruit` halves requests or Finder listing time against plain Samba; record the outcome in [ARCHITECTURE.md](ARCHITECTURE.md).

#### macOS: Humboldt's runs

* **Planned in Humboldt:** macOS server-side copies through libsmbd (`AAPL`'s copyfile, `copy_file_range`, or neither) and the nested-mount unmount hang live in Humboldt's `DEVELOPMENT.md`; findings come back as `zsmbt` tests or fixes.

### Not planned

* **Exploit scanners (tier 2):** until tier 1 is done and asked for: Impacket and nmap's `smb-vuln-*` and `smb-protocols` against an in-memory `serve` on a high port, from a `test/security/scan.sh` like [run.sh](test/interop/run.sh).
* **zsmbt runner:** exit status and per-test lines suffice; not: `--expect-fail FILE` (`XPASS` fails), `-j N`, `--tap`, `--junit FILE`, `--pcap FILE`, a nightly Samba run.
* **Diagnostics:** interop, `zsmbt`, and release archives suffice; not: `--log-level`, `--trace FILE` (one header line per request, never payloads or secrets), `zsmbd diag` (a control-socket `status`), CI binaries as artifacts.
* **zsmbx, crypto cross-check:** `zsmbt` shares [crypto.zig](src/shared/crypto.zig), so a wrong primitive would cancel out; real clients already agree, and it needs external libraries (OpenSSL, RustCrypto), an exception to record in [docs/reference.md](docs/reference.md).

#### Pluggable file systems

* **Proposal:** a libsmbd user's: serve a share from a host-supplied backend instead of a POSIX directory; not planned until the user answers the questions below.
* **Seam:** [smb/files.zig](src/smb/files.zig) goes through about 30 functions in [smb/vfs.zig](src/smb/vfs.zig); POSIX leaks in `Server.nodes` keyed by `(st_dev, st_ino)`, host paths (`renameNodes`, `dirChanged`), and `Host.Share` naming a directory.
* **Sketch:** an `Fs` vtable on normalized share-relative paths (lookup, open, read, write, stat, list, rename, …) with capability flags and a stable `id: u64` per object; the core keeps path security and SMB semantics, the POSIX backend confinement.
* **Plan:** (1) refactor `vfs` into `Fs` unchanged, with an in-memory backend for tests and fuzzing; (2) `Host.Share.fs: ?Fs`; (3) a C interface. Risks: the largest change yet; a backend is trusted code (a SECURITY.md row, a fuzz target).
* **Unresolved:** what is behind it; writable, read-only, or write-once; Zig or C; directory sizes; live outside changes; large files and latency (caching in the core)?

## Known issues

### Performance baseline

Measured 2026-12-25 at `d4962d7`: ReleaseSafe `zsmbd` (native CPU) on an Apple M2 MacBook Air (Mac14,15: 8 cores, 24 GB, fanless, on AC power), macOS 27.3.1, share on APFS in a `.noindex` folder; clients on the same Mac, so no physical network.

* **Linux client:** kernel 6.18 CIFS in an Alpine 3.24.4 container (Apple's `container` 1.8.0, 4 CPUs, 1 GB); `bench run` mounted with `actimeo=0`, the tree workloads with the default mount (`actimeo=1`, as the 2026-12-07 baseline).
* **macOS client:** macOS 27.2 `mount_smbfs` in a 4 GB VM; signing AES-GMAC, encryption AES-128-GCM.
* **Trees:** Linux, Zig 0.17.1's `lib/` without `libc/include`, as a git repository (9,369 entries, 115 MB); macOS, its `std/` (641 entries, 18 MB), since macOS creates take about 40 ms each (P2).
* **Runs:** `zsmbd bench run` three times, remounted between (ranges below); the rest once each.

Linux client:

| Work | Signed | Encrypted |
|---|---|---|
| `write-seq` (MiB/s) | 433–460 | 264–269 |
| `read-seq` (MiB/s) | 396–446 | 264–272 |
| `create-small` (files/s) | 2,099–3,388 | 2,131–2,382 |
| `stat-small` (files/s) | 4,501–4,978 | 4,447–4,534 |
| `list-small` (entries/s) | 278,316–342,495 | 271,828–292,451 |
| `read-small` (files/s) | 541–1,832 | 1,927–2,325 |
| `delete-small` (files/s) | 3,469–3,520 | 3,368–3,387 |
| `stat-latency` p50 / p99 (µs) | 183–211 / 248–274 | 211–217 / 249–253 |
| Server-side copy, 1 GiB, `cp` (s) | 0.33 | 0.33 |
| Copy, 1 GiB, through the client (s) | 0.68 | 0.69 |
| `cp -a` of the tree (s) | 42.16 | 35.74 |
| `rsync -a` of the tree, fresh (s) | 45.30 | 48.30 |
| `rsync -a` of the tree, unchanged (s) | 3.22 | 3.35 |
| `git status` in the tree, cold / warm (s) | 0.99 / 0.31 | 0.98 / 0.32 |
| `find` of the tree (s) | 0.27 | 0.27 |

Linux client, `stat` without an attribute cache for 10 s, one process and connection each (`nosharesock`):

| Connections | Signed (per s) | Signed mean (µs) | Encrypted (per s) | Encrypted mean (µs) |
|---|---|---|---|---|
| 1 | 3,277 | 305 | 3,175 | 314 |
| 8 | 13,383 | 597 | 13,266 | 603 |
| 32 | 18,767 | 1,705 | 18,942 | 1,689 |
| 64 | 19,042 | 3,363 | 19,693 | 3,251 |

macOS client (its `stat` lines measure the client's attribute cache):

| Work | Signed | Encrypted |
|---|---|---|
| `write-seq` (MiB/s) | 196–350 | 249–315 |
| `read-seq` (MiB/s) | 287–363 | 317–349 |
| `create-small` (files/s) | 22.8–26.2 | 18.4–22.2 |
| `stat-small` (files/s) | 1,023–1,374 | 1,332–1,358 |
| `list-small` (entries/s) | 197,837–276,651 | 251,604–284,004 |
| `read-small` (files/s) | 22.9–28.5 | 23.4–2,616 |
| `delete-small` (files/s) | 259–275 | 333–429 |
| Copy, 1 GiB, `cp -c` (s) | 3.10 | 3.44 |
| Copy, 1 GiB, through the client (s) | 8.55 | 6.43 |
| `cp -R` of the tree (s) | 39.77 | 42.01 |
| `ditto` of the tree (s) | 62.11 | 73.48 |
| `rsync -a` of the tree, fresh / unchanged (s) | 4.88 / 0.49 | 3.06 / 0.45 |
| `find` of the tree (s) | 0.10 | 0.20 |

Findings (P1, P3, P5, P7 fixed; P4 gone; "before" measured alternately against the prior build):

* **P1, fixed, share-root walk:** a descriptor per share root (docs/reference.md Confinement); Linux signed: one connection's `stat` 255 → 207 µs; 8 connections 13,076 → 17,961/s; 1,000 creates 1.23–3.72 → 0.48–0.67 s; cold `ls -l` 1.11–1.32 → 0.61–0.66 s.
* **P2, open, macOS creates take about 50 ms from any server:** 50–70 ms a file through `mount_smbfs` (`rsync` about 6, Linux 0.5); requests finish in 3 ms, then the client idles (`87b15c7`); macOS's own server: 45.8 ms against zsmbd's 51.6. Nothing to fix.
* **P3, fixed, signing slower than encryption:** AES-GMAC signing (docs/reference.md Signing), chosen by macOS 27.2 and Windows 11; macOS signed 1 GiB write 159, 156 → 233, 268 MiB/s; read 165, 161 → 277, 314. Linux sends no SIGNING context, so stays on AES-CMAC.
* **P4, gone, encrypted small requests cost more:** from Linux, 1,000 creates took 1.7–2.3 s encrypted against 0.5 s signed (2026-12-07); on 2026-12-25 `create-small` ran 2,131–2,382 files/s encrypted and 2,099–3,388 signed; what changed it is unexamined.
* **P5, fixed, Linux read one request at a time without leases:** `cache=strict` bypasses the page cache without a lease; read leases (docs/reference.md Protocol, Leases): host server, three runs, 99 → 426–441 MiB/s signed, 101 → 260–273 encrypted.
* **P5 before:** 2026-12-24 at `3d1087a`, server and client in Alpine containers on the M2 (4 CPUs, 1 GB each), 1 GiB `dd bs=1M`, signed; credits (1,100–3,000 held) weren't the limit; `perf`: 63% AES-CMAC (850–960 MiB/s alone), 9% SafeAllocator fill, mostly idle.

  | Server | MiB/s |
  |---|---|
  | Samba 4, leases on | 261–274 |
  | Samba 4, `smb2 leases = no`, `oplocks = no` | 98 |
  | zsmbd | 99–119 |
  | zsmbd, `cache=loose` mount | 367 |
  | zsmbd, no write watchdog (`max_unwatched_write` 1 GiB) | 100–117 |
  | zsmbd, ReleaseFast (no SafeAllocator fill) | 105–116 |
  | zsmbd, both | 105–111 |

* **P5 over 2.5GbE, before:** 2026-12-24, bench after 0.4.0, two x86_64 Linux hosts (Fedora, Alpine): `read-seq` 81–94 MiB/s signed, 152 unsigned, against 276 from a ZFS NAS's Samba, unsigned; signing cost about 5.8 ms per MiB (hosts' CMAC rate unmeasured).
* **P5 over 2.5GbE, after:** 2026-12-25 at `ee778f4`, nostromo (Intel N150, ext4) serving monolith (i9-13900K), iperf3 2.35 Gbit/s both ways: `read-seq` 279.7 MiB/s unsigned, 247.8 signed, 214.4 encrypted; `read-small` 1,084–1,199 files/s.
* **P6, fixed, small-file reads sometimes took about 40 ms each:** first seen from Linux, zsmbd on macOS (2026-12-24, bench after 0.4.0): `read-small` 23.2 signed, 20.9 encrypted; on 2026-12-25 it was 541–1,832 files/s from Linux signed, run to run, and 23–29 or about 2,500 from macOS.
* **P6 cause:** Nagle's algorithm: a reply written while a small one was unacknowledged waited out the client's delayed ACK; a probe opening, reading, and closing 1,000 4 KiB files from Linux saw 14–19 of them take 42–48 ms, and Linux's `tcpnodelay` mount option hid it.
* **P6 fix:** `TCP_NODELAY` on each connection (ARCHITECTURE.md 7.2, No delay): the probe's slow files 14–19 → 0, mean 1.2 → 0.5 ms; `read-small` from Linux signed 293–1,865 → 2,038–2,457 files/s over eight runs, `create-small` 1,359–2,585 → 2,985–3,494; fresh `rsync -a` of the tree 45 → 9.9 s; from macOS signed, at `0293806`, `read-small` 2,651–2,694 over three runs (`create-small` 17.3–17.7, macOS's own delay).
* **P7, fixed, writes waited for the disk after the network:** over 2.5GbE `write-seq` was 142–146 MiB/s in every mode, against 287 MB/s `dd conv=fsync` on the disk; the server's kernel held data dirty (below 10% `dirty_background_ratio`, 3.2 GB of 32) until FLUSH.
* **P7 fix:** writeback after each WRITE (docs/reference.md Protocol, Writeback): 3 GiB `dd bs=1M conv=fsync` 152 → 269 MB/s; `write-seq` 145.7 → 272.6 MiB/s unsigned, 142.0 → 261.5 signed, 126.4 → 226.9 encrypted, sysctl at default.
* **Loopback ceiling:** monolith over 127.0.0.1 (2026-12-25 at `ec5ca5e`, ReleaseSafe x86_64, hardware AES, btrfs on NVMe, file in page cache, one run each), `zsmbd bench run`, `actimeo=0`: CPU-bound, shared by server and client.

  | Session | write-seq (MiB/s) | read-seq (MiB/s) | create-small (files/s) | stat-small (files/s) | stat p50 / p99 (µs) |
  |---|---|---|---|---|---|
  | Unsigned | 1,559.7 | 989.4 | 5,000.1 | 15,572.9 | 38.3 / 44.6 |
  | Signed (AES-CMAC, inferred) | 495.3 | 421.0 | 4,800.4 | 7,030.6 | 44.2 / 52.8 |
  | Encrypted (AES-128-GCM) | 642.9 | 504.7 | 4,803.6 | 13,658.3 | 45.6 / 53.1 |

* **Ceiling reading:** the 2.5GbE runs were the link's limit; on 10GbE (about 1,100 MiB/s) signing and encryption would hold an i9 to 420–640 MiB/s, an N150 to less (unmeasured).
* **P8, explained, `cp -a` from Linux slowed:** 3.30 s for 5,018 files on 2026-12-07 (0.66 ms a file), 35.7–42.2 s for 9,369 entries on 2026-12-25 (3.8–4.5 ms).
* **P8 cause:** the Mac's power management (inferred): the same `cp -a` of the tree takes 6.5–38 s run to run, with the server's time per request (about 47,000 turns, nearly all CREATE, WRITE, FLUSH, and CLOSE) swinging about 4×; d8b36fb, the 2026-12-07 build, swings the same (6.8–38.1 s); with one core kept busy (`yes`), it holds at 6.5–9.0 s. A chatty client leaves the cores idle between requests.
* **Not measured:** Finder listings, a Linux server, and whether macOS's `cp -c` reaches the server as a copy-chunk (its time suggests not).

### Client quirks

* **`smbutil view`:** lists shares only on port 445 (elsewhere "Broken pipe", RPC error `0x16c9a042`; macOS dials 445 for the pipe).
* **Windows port 4450:** a mapping (`/TCPPORT:4450`, `New-SmbMapping -TcpPort`) belongs to one logon session; Windows refuses insecure guest logons by default.
* **macOS privacy prompt:** in a VM, a process's first access to a network volume blocks on "would like to access files on a network volume"; allow it before scripting.

#### macOS client oddities

Seen on macOS 27.2 with `mount_smbfs`, each refused by the client with nothing on the wire; compare with Samba before acting:

* **NFC names:** after a listing, `rm` of a name typed precomposed (`café`) fails with "No such file or directory"; without a listing, or in Finder, it works. zsmbd stores and lists the name as sent, NFC.
* **`fcntl` locks:** fail with `ENOTSUP`; `flock` sends LOCK and works.
* **`flock`:** one LOCK (exclusive, fail-immediately, whole file) for the first lock; a second descriptor of the same process is granted locally, another process refused locally (`EWOULDBLOCK`); [zsmbw](test/clients/README.md)'s `flock` step asks a second process.
* **Eject:** one Finder eject took 11 s; with the same windows open, two more took 0.2 s.

### Linux client gaps

Client's reaction unverified:

* **Info classes:** `STATUS_INVALID_INFO_CLASS` for `FileFsControlInformation`, `FileFsObjectIdInformation`, `FileFsLabelInformation`, `FileCompressionInformation`, and `FileIdExtdDirectoryInformation`.
* **Hard links:** setting `FileLinkInformation` is refused, so `ln` on a mount fails.

### MS-SMB2 departures

Found while writing `zsmbt`'s file suites; untested and unfixed:

* **QUERY_DIRECTORY:** clamps an `OutputBufferLength` above `MaxTransactSize` where 3.3.5.18 says it SHOULD fail with `STATUS_INVALID_PARAMETER`.
* **`FilePositionInformation`:** reports the handle's position where 3.3.5.20.1 says the server SHOULD report zero.
* **`STATUS_INFO_LENGTH_MISMATCH`:** its error body has `ByteCount` 0 where 3.3.5.20.1 says it MUST be 8 on 3.1.1 (an empty error context).
