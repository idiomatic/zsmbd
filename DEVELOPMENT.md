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
| Security review | Untrusted SMB clients (before and after signing in), share confinement and symlink races, authentication and crypto, resource limits, the web console, the control socket, secrets at rest, and the CI and release supply chain | 2026-12-08 | `831ddef` |
| Code review | libsmbd and zsmbd: correctness, clarity, and conformance to [AGENTS.md](AGENTS.md) and the [specifications](docs/specifications/README.md) | 2026-12-08 | `831ddef` |
| Documentation audit | Every document against current behavior and [AGENTS.md](AGENTS.md) | 2026-12-07 | `d8b36fb` |
| Interoperability | Current macOS (`mount_smbfs`) and Windows (mapped drives) clients in VMs, running `zsmbw client` ([test/clients](test/clients/README.md)), and Finder and Explorer by hand, with captures; [test/interop](test/interop/README.md) covers Linux in CI; `zsmbt` under `--profile samba` and `--profile windows` against those servers | 2026-12-07 (macOS 27.2, Windows 11; `zsmbw` only) | `59cdd76` |
| Performance baseline | Sequential read and write throughput (signed and encrypted), metadata-heavy work (Finder listings, `git status`, `rsync`), server-side copies, and latency by connection count, from Linux and macOS clients; profile the hot paths; record the numbers here ([Performance baseline](#performance-baseline)) | 2026-12-07 (Linux and macOS clients; no Finder) | `d8b36fb` |
| Crash consistency | Kill `serve` at many points (mid-write, mid-rename, during a store or users-file rewrite, with delete-on-close pending); check the store, the text files, and the shares afterward, and that clients reconnect | Never | |
| Fuzzing campaign | Long ReleaseSafe `--fuzz` runs of every target ([SECURITY.md](SECURITY.md#fuzzing)), on macOS and Linux, beyond CI's weekly 5 hours; triage and fix what's found | Never | |
| Spec traceability | Each [AGENTS.md](AGENTS.md) line to the code that implements it and a test that checks it; behavior with no line | Never | |
| libsmbd API review | The public surface embedders use (Humboldt first), in Zig and in [smbd.h](include/smbd.h): minimal, consistent, documented, and stable enough for 1.0 | Never | |
| Screenshots | The web console, for the README | Never | |

## Open

### Review findings

From the 2026-12-08 code review and security audit of `831ddef`
(covering `4ad39a0..831ddef`), in six parts run one at a time; the
earlier rounds' findings were all fixed or accepted. Each is marked
Reproduced or Read (from code).

#### High

* **R1. A nested share's root reached through an in-share link**
  (Reproduced, macOS and Linux as root): a signed-in user of an outer
  share can move a relative symlink that stays in the outer share onto a
  nested share's path; the share-root rule trusts it, as the directory
  holding it belongs to the server's user or root
  ([vfs.zig:587](src/smb/vfs.zig:587)), and the nested share then serves
  where it points (a root `serve`'s `/etc/shadow`). Fix: a share root's
  path follows no link inside another share's root (or none a client
  could have made: refuse links in any directory reachable through a
  share), and test a nested share.

#### Medium

* **R2. `serve --user` still refuses hard-linked files** (Reproduced,
  Linux): `refuse_linked` is set from `geteuid()` at `Server.init`
  ([server.zig:473](src/smb/server.zig:473)), while `serve` is still
  root ([serve.zig:53](src/serve.zig:53)), so the documented way to serve
  them doesn't work. Fix: decide after the drop (at `start`), or let the
  host say.
* **R3. A rename's destination walked before the lock can be stale**
  (Reproduced with a test hook): another connection renaming the
  destination's folder between the walk and the lock leaves the file in
  the moved folder and its handle on the old path; a later
  delete-on-close then deleted an unrelated file
  ([files.zig:1843](src/smb/files.zig:1843)). Fix: a rename generation
  checked under the lock (walk again, or refuse, if it moved).
* **R4. The activity view reads a freed open table** (Reproduced as a
  state; the window read): counting a connection's opens reads its
  table after the connection may have freed it, and a release build
  panics, taking the server down
  ([server.zig:1038](src/smb/server.zig:1038),
  [conn.zig:289](src/smb/conn.zig:289)); needs an activity poll (the
  console, or an embedder) during a connection's teardown. Fix: count
  opens under the lock that guards the table's lifetime, or keep a count
  in the connection's registry entry.
* **R5. Store reads follow any symlink** (Reproduced, Alpine): root's CLI
  and console read the users and config files through any link, and
  nothing ties the file read to the file written
  ([textfile.zig:145](src/store/textfile.zig:145)), so `serve --user`'s
  account can have parseable lines of a root-only file (another
  instance's NT hashes) written into a file it owns, or hang root's CLI
  with a FIFO. Fix: read through the same trusted walk as writes,
  non-blocking and regular files only, and check the file written is
  the one read (device and inode).

#### Low

* **R6. Held roots keyed by device and inode** (Read): overlayfs without
  `xino` and some FUSE mounts can give two directories one pair
  ([server.zig:512](src/smb/server.zig:512)). Fix: also compare the
  root's path, or don't share descriptors across shares.
* **R7. Physical `..` in link targets is quadratic** (Reproduced: 99 to
  209 ms a link): a local user's chain of links stalls a client's
  requests ([vfs.zig:1150](src/smb/vfs.zig:1150)). Fix: keep the walk's
  directory stack instead of re-walking.
* **R8. The trust rule ignores macOS ACLs** (Read): a directory others
  may write through an ACL counts as trusted
  ([trust.zig:12](src/shared/trust.zig:12)).
* **R9. A delete through a link blocks opens of its target** (Read).
* **R10. `..` listings and file-system queries use the root's path**
  (Read): not the held descriptor, so after a root is replaced they
  describe the new directory, against AGENTS.md's Limit
  ([files.zig:1194](src/smb/files.zig:1194),
  [files.zig:1472](src/smb/files.zig:1472)).
* **R11. Failed logons capped by the deadline pace faster than stated**
  (Reproduced, scaled): one host makes about 4.3 guesses a second, not
  SECURITY.md's 2, and a longer logon delay no longer slows guessing.
  Fix: refuse new logons from a host whose queue reaches the deadline,
  rather than shortening the wait.
* **R12. The private socket directory is bound by path** (Reproduced in
  116 restarts): `serve --user`'s account can swap `.N` for a link so
  root makes a stray socket `s` elsewhere
  ([control.zig:455](src/control/control.zig:455)). Fix: bind relative to
  the directory's descriptor (`fchdir` before any thread, or a
  `/dev/fd`-style path where the platform allows).
* **R13. A group-writable root store directory locks `--user` out**
  (Reproduced): with `root:GROUP 2770`, one root CLI change leaves the
  users file `root:GROUP 0600`, which NAME can't read, so the next
  `serve --user` exits 1; the rule is as AGENTS.md says, the consequence
  unrecorded. Fix: keep the file's group readable (0640) when its group
  is the directory's, or document it.
* **R14. A 401's message survives sign-in** (Read): it lands in the
  hidden views and shows after signing in again
  ([index.html](src/web/index.html)).
* **R15. The layering test skips symlinks** (Reproduced):
  `src/smb/lnk -> ../store` lets `smb/` import `store/`
  ([layering.zig:95](test/layering/layering.zig:95)). Fix: refuse
  symlinks under `src/`.
* **R16. zsmbw takes non-UTF-8 values on Windows** (Read): a password
  in a console code page becomes another password, reported as a logon
  failure ([windows.zig:279](test/clients/windows.zig:279)). Fix: refuse
  invalid UTF-8 with a clear error.
* **R17. Interop timeouts are incomplete** (Read): the wrong-token
  `curl` and the success paths have none, and `timeout` without `-k`
  waits on a process that ignores SIGTERM
  ([run.sh](test/interop/run.sh)).
* **R18. smbd.h says log messages are cut at 255 bytes**: they're cut at
  200 ([smbd.h:119](include/smbd.h:119)).

#### Clarity, Design, Info, and Tests

* **Spec and docs:** AGENTS.md cites MS-SMB2 3.3.4.2 for unsigned
  interims under GMAC only, though the spec advises against signing any
  interim (decide AES-CMAC's too); its Type checks line leaves out
  zsmbw's test binary; docs don't say a root `serve` serves files a local
  user moves into a share; doc comments sit on the wrong declarations
  ([host.zig:31](src/smb/host.zig:31),
  [server.zig:156](src/smb/server.zig:156)); `answerFrame`'s comment says
  every drop's cause is logged, and one isn't.
* **Code:** activity rows' growth and removal re-implement `secret.zig`
  ([server.zig:230](src/smb/server.zig:230)); attribute changes by path
  skip the hard-link check; a replacing rename is refused if a file
  appeared at the target meanwhile; `openAt` lacks `O_NOCTTY`; the
  srvsvc share-info lookup matches by ASCII case
  ([rpc.zig:354](src/smb/rpc.zig:354)), and a share change can match
  more shares than its own for an embedder
  ([server.zig:1107](src/smb/server.zig:1107)); TREE_CONNECT walks the
  root three times; `Server.init` wipes its digest key only after
  returning a copy.
* **Local and supply chain:** `serve --user`'s account can block the
  control socket by making all 36 `.N` names first; under macOS's bash
  3.2 an uppercase pin passes zig.sh's form check (the hash comparison
  still fails it); the tag job matches the version as a regular
  expression; `package.sh` packs the working tree, not `git archive`;
  macOS's mount URL buffer can still grow for a one-character host; the
  package's `.paths` leaves out LICENSE; release builds take the distros'
  current `tar`, `gzip`, and `gcc`, which AGENTS.md doesn't say.
* **Tests:** removing `releaseRoot` from `freeTree`, `attachFile`'s kind
  check, the activity rows' wipes, `Notify.wipe`, or the activity view's
  skipping of duplicate session rows leaves every test passing; the
  activity-cost test counts calls to its hook, not work; zsmbt runs its
  notify, CANCEL, and compound suites only with AES-CMAC.

### Documentation audit findings

From the 2026-12-07 documentation audit of `d8b36fb` (covering
`12a4687..d8b36fb`); what was plainly wrong is fixed, and D2 to D4 since.

* **D1. Long spec bullets** (style): Control socket and Plain-text files
  run about 1,800 characters each, and CI, Resource limits, Confinement,
  and Web console 1,300 to 1,500 ([AGENTS.md](AGENTS.md)). Split each
  into a short section of bullets.
* **D5. Changelog before 0.4.0**: Unreleased's Fixed section has lines
  for bugs in features added since 0.3.0 (zsmbw, `serve --user`'s
  warning and socket, the package's case-folding table), and a Changed
  line for the `check` step's help text; fold or drop them at release.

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
  (AGENTS.md Confinement). Measured alternately against the build before,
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
  AES-GCM). Fixed by negotiating AES-GMAC signing (AGENTS.md Signing),
  which macOS 27.2 and Windows 11 both choose. Measured alternately
  against the build before, macOS signed, 1 GiB: write 159 and 156 MiB/s
  before, 233 and 268 after; read 165 and 161 before, 277 and 314 after.
  Linux's kernel client sends no SIGNING context by default, so it stays
  on AES-CMAC.
* **P4. Encrypted small requests cost more than they should**: from
  Linux, creating 1,000 files takes 1.7 to 2.3 s encrypted against 0.5
  signed, with the same request count. Unexplained.
* **Not measured:** Finder listings, a Linux server, and whether macOS's
  `cp -c` reaches the server as a copy-chunk (its time suggests not).

### Hard-link override

A server running as root refuses files with more than one hard link
([AGENTS.md](AGENTS.md), Hard links as root), which also shuts out
hard-link backups and `git clone --local` inside a share. Add a switch
that lets an administrator who trusts every local user who can write the
share's volume open them anyway. Undecided: a per-share option in the
config file (`[name]`'s `hard_links = yes`, shown in `share list` and the
console) or one for `serve`; its name; and whether it warns at start, as
a root `serve` without `--user` does. libsmbd gets it through `Share` (or
`Config`), replacing `Server.refuse_linked`'s fixed rule.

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
