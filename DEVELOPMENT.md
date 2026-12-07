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
| Security review | Untrusted SMB clients (before and after signing in), share confinement and symlink races, authentication and crypto, resource limits, the web console, the control socket, secrets at rest, and the CI and release supply chain | 2026-12-07 | `4ad39a0` |
| Code review | libsmbd and zsmbd: correctness, clarity, and conformance to [AGENTS.md](AGENTS.md) and the [specifications](docs/specifications/README.md) | 2026-12-07 | `4ad39a0` |
| Documentation audit | Every document against current behavior and [AGENTS.md](AGENTS.md) | 2026-12-04 | `12a4687` |
| Interoperability | Current macOS (`mount_smbfs`) and Windows (mapped drives) clients in VMs, running `zsmbw client` ([test/clients](test/clients/README.md)), and Finder and Explorer by hand, with captures; [test/interop](test/interop/README.md) covers Linux in CI; `zsmbt` under `--profile samba` and `--profile windows` against those servers | 2026-12-05 (macOS 27.2, Windows 11) | `67e0070` |
| Performance baseline | Sequential read and write throughput (signed and encrypted), metadata-heavy work (Finder listings, `git status`, `rsync`), server-side copies, and latency by connection count, from Linux and macOS clients; profile the hot paths; record the numbers here | Never | |
| Crash consistency | Kill `serve` at many points (mid-write, mid-rename, during a store or users-file rewrite, with delete-on-close pending); check the store, the text files, and the shares afterward, and that clients reconnect | Never | |
| Fuzzing campaign | Long ReleaseSafe `--fuzz` runs of every target ([SECURITY.md](SECURITY.md#fuzzing)), on macOS and Linux, beyond CI's weekly 5 hours; triage and fix what's found | Never | |
| Spec traceability | Each [AGENTS.md](AGENTS.md) line to the code that implements it and a test that checks it; behavior with no line | Never | |
| libsmbd API review | The public surface embedders use (Humboldt first), in Zig and in [smbd.h](include/smbd.h): minimal, consistent, documented, and stable enough for 1.0 | Never | |
| Screenshots | The web console, for the README | Never | |

## Open

### Review findings

From the 2026-12-07 code review and security audit of `4ad39a0`
(covering `12a4687..4ad39a0`), in eight parts run one at a time. Each
finding is marked Reproduced or Read (from code); the earlier findings
were all fixed or accepted. Fix in this order: High, then Medium.

#### High

* **S1. Share root re-resolved at connect** (Reproduced, macOS):
  `shareTarget` runs `realpath` on the configured path at every
  TREE_CONNECT ([handshake.zig:462](src/smb/handshake.zig:462)), so
  anyone who can write the directory holding a share's root (a nested
  share, a share in a home directory) can swap the root for a symlink to
  `/`, and the next connection serves it with the server's privileges.
  Fix: canonicalize once when the share is added or loaded, and reach it
  at TREE_CONNECT without following symlinks (or refuse when its
  realpath changed); test a swapped root.
* **S2. Root's store edits follow a swapped symlink** (Reproduced,
  Alpine): an edit reads the file by name, then `File.write` resolves the
  name again and replaces whatever it names now
  ([textfile.zig:169](src/store/textfile.zig:169)), as root. With the
  README's `--user` layout, NAME owns the store's directory and got
  `/root/.bashrc` rewritten with a command on the 13th `zsmbd set`.
  Fix: as root, act with the directory owner's file system identity
  (`setfsuid`, or `seteuid` around the edit), or refuse links unless the
  chain is root's and unwritable by others; pin the read file's device
  and inode; test a swap between read and write.
* **S3. Activity rows: quadratic teardown under the server lock**
  (Reproduced in-process): every anonymous session and IPC$ tree adds a
  row to one server-wide list (16,448 per connection), and `dropWatch`
  removes them one `orderedRemove` at a time under `srv.lock`
  ([server.zig:745](src/smb/server.zig:745)); 1.05 M rows made one
  teardown hold the lock 33 s, freezing every client, and the sign-in
  deadline tears down an attacker's connections one after another.
  `activity` rescans the list per connection and session. Fix: keep rows
  per connection (O(k) teardown), group `activity` in one pass, and cap
  IPC$ trees per anonymous session; test the cost.

#### Medium

* **S4. Socket chown by path** (Reproduced, Alpine): `serve --user`
  chowns the control socket by name after binding it
  ([serve.zig:132](src/serve.zig:132)); NAME can rename a hard link to a
  root file over it and get that file (without
  `fs.protected_hardlinks`; macOS untested). Fix: bind as NAME when NAME
  can write the directory; chown only in a directory NAME can't write;
  check `S_ISSOCK` after.
* **S5. Hard links bring outside files in** (Read; link creation
  reproduced on macOS and Linux with `protected_hardlinks=0`): a
  local user's hard link is an ordinary in-share name; under a root
  `serve`, clearing the read-only attribute runs `fchmod` as root
  ([files.zig:1563](src/smb/files.zig:1563)), then writing succeeds
  (`/etc/sudoers`). Fix: under euid 0, refuse to open or chmod a
  non-directory with `st_nlink > 1` owned by someone other than the
  share root's owner, or at least a `Limit:` and a SECURITY.md gap
  pointing to `--user`.
* **S6. NFC and NFD spellings defeat path checks on APFS**
  (Reproduced): host paths keep the client's spelling, and
  `underFold`/`eqlFold` ([vfs.zig:790](src/smb/vfs.zig:790)) compare
  case only, so a directory with open children can be renamed through
  the other spelling, and a later delete-on-close removes a different
  file another connection holds open without delete sharing. Inside the
  share. Fix: build `Walk.phys` from on-disk names, or match open
  children by device and inode; zsmbt test.
* **S7. Tag `origin/main` passes the release check** (Reproduced):
  `merge-base --is-ancestor "$GITHUB_SHA" origin/main`
  ([ci.yml:228](.github/workflows/ci.yml:228)) resolves
  `refs/tags/origin/main` first. Fix: `refs/remotes/origin/main`.
* **C1. Root creates a users file NAME can't read** (Reproduced,
  Alpine): with `serve --user NAME` running and no users file, root's
  first `user add` creates it `root:root 0600`
  ([textfile.zig:186](src/store/textfile.zig:186)); every sign-in then
  fails while the CLI exits 0 and `serve` replies `ok 0` (the README's
  own setup). Fix: a file root creates gets its directory's owner, and
  control hooks report store failures as `err`; interop test.
* **C2. Package consumers can't build libsmbd** (Reproduced):
  [build.zig.zon:71](build.zig.zon:71)'s `.paths` omits
  [CaseFolding.txt](docs/specifications/CaseFolding.txt), which
  [build.zig:159](build.zig:159) embeds, so `zig fetch` drops it and
  `dep.module("smbd")` fails with `FileNotFound`. Fix: list it (or move
  it under `src/smb/`, which also fixes C14); a CI step that fetches the
  package as an embedder does.

#### Low

* **S8. Password change races a logon** (Reproduced as a forced
  interleaving): a change landing between a logon's hash lookup and
  `admitSession` ([handshake.zig:366](src/smb/handshake.zig:366)) leaves
  a session signed in with the old password. Fix: look the hash up again
  after the row is added, or a user epoch `admitSession` checks.
* **S9. Failed-logon wait outlasts the sign-in deadline** (Read): queued
  waits reach 128 s for one host's 256 connections
  ([handshake.zig:332](src/smb/handshake.zig:332)), past the 60 s
  stated. Fix: sleep at most to the deadline, then drop unanswered.
* **S10. Key copies in pending notifies never wiped** (Read):
  `Notify.protection` ([conn.zig:114](src/smb/conn.zig:114)) outlives
  the session and is freed unwiped, as are vacated list slots; HMAC
  contexts keyed with the NT hash or session keys
  ([ntlm.zig:284](src/smb/auth/ntlm.zig:284)) and `hashDigest`'s buffer
  aren't wiped. Fix: wipe on every free and removal; correct SECURITY.md's
  Secrets row.
* **S11. FIFO swapped in blocks CREATE** (Reproduced): `openAt` opens
  without `O_NONBLOCK` and never re-checks the kind
  ([files.zig:598](src/smb/files.zig:598)), so a local user's FIFO blocks
  the connection's task uncancelably and `stop` waits. Fix: open
  nonblocking, `fstat`, refuse the wrong kind, then clear the flag.
* **S12. Path walks under the server lock** (Read): `replaceRefusal`,
  `removeName`, `unmake`, and `Moves.apply` walk from `/` holding
  `srv.lock` ([files.zig:1753](src/smb/files.zig:1753)). Fix: walk
  first, act under the lock through held descriptors.
* **S13. Fold-equal share names shadow each other** (Read): the store
  rejects duplicates by ASCII case, TREE_CONNECT matches by Unicode
  folding ([handshake.zig:457](src/smb/handshake.zig:457)); the
  ephemeral-name refusal is bypassed the same way. Fix: prefer an exact
  match; reject fold-equal duplicates (move `fold.zig` to `shared/`).
* **S14. Root's list commands print socket replies raw** (Read):
  `listFromServe` and `err` text reach root's terminal with escapes
  ([cli.zig:353](src/cli.zig:353)). Fix: parse and re-format lines;
  escape control characters.
* **S15. Release takes any `dist-*` artifact** (Read): the release job
  merges every matching artifact unchecked
  ([ci.yml:229](.github/workflows/ci.yml:229)), and jobs run unpinned
  `fedora:latest` and `alpine:latest`. Fix: download by exact name,
  check the 16 file names, pin those images.
* **S16. macOS `sha256sum -c` accepts a malformed pin** (Reproduced): it
  exits 0 on an improperly formatted line
  ([zig.sh:24](.github/zig.sh:24)); today's pins are sound. Fix: compare
  the hash in the script and validate the pin's form.
* **C3. Pending delete survives a parent rename** (Reproduced):
  `moveFile` ignores `Node.delete_path`
  ([files.zig:1738](src/smb/files.zig:1738)), so a handed-over pending
  delete removes whatever later has the old name. Fix: refuse the rename
  as for opens; test.
* **C4. Last-byte locks never conflict** (Reproduced): `Lock.overlaps`
  saturates at 2^64 − 1 ([server.zig:43](src/smb/server.zig:43)). Fix:
  compare inclusive last bytes; test.
* **C5. Lexical `..` after a symlinked component** (Reproduced):
  `linkTarget` ([vfs.zig:795](src/smb/vfs.zig:795)) cancels `..` against
  a target component that is a link, so the server serves a different
  file than the host (inside the share). Fix: walk such `..` physically,
  or refuse and add a `Limit:`; correct the comment.
* **C6. Delete-on-close through a link to a read-only file** (Reproduced):
  CREATE refuses with CANNOT_DELETE ([files.zig:456](src/smb/files.zig:456)),
  SET_INFO allows it. Fix: check the target's attribute only without a
  link; test.
* **C7. Delete ignores `FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE`**
  (Read): [files.zig:1519](src/smb/files.zig:1519) reads only the DELETE
  bit (MS-FSCC 2.4.11.2), which is why zsmbw's leftover read-only file
  can't be cleaned up (C15).
* **C8. Non-UTF-8 names become byte arrays in activity JSON**
  (Reproduced): `std.json` writes invalid UTF-8 as numbers
  ([activity_json.zig:29](src/smb/activity_json.zig:29)), breaking the
  page and the ~720 KiB bound. Fix: sanitize at entry and count what's
  written; test.
* **C9. Writes up to 2 KiB can block on Linux** (Read): under global TCP
  memory pressure `sendmsg` blocks despite `POLLOUT`
  ([timed.zig:62](src/shared/timed.zig:62)). Fix: watch every write with
  a deadline, or narrow the spec and add a `Limit:`.
* **C10. Store fsync failure ignored** (Read): the rename goes ahead
  ([textfile.zig:196](src/store/textfile.zig:196)), and the directory
  isn't synced. Fix: fail, and sync the directory.
* **C11. Partial settings PUT not told to `serve`** (Read):
  `putSettings` returns before `tell("settings")` on a later key's
  failure ([web/server.zig:757](src/web/server.zig:757)). Fix: one store
  edit, or tell after any write.
* **C12. Page loses the reload error after a save** (Read): `saveShare`
  overwrites `loadShares`'s error and leaves the switches disabled
  ([index.html:189](src/web/index.html:189)).
* **C13. zsmbw sends non-ASCII to PowerShell garbled** (Read): stdin is
  read in the console code page
  ([windows.zig:264](test/clients/windows.zig:264)). Fix: Base64 values.
* **C14. CI skips a `CaseFolding.txt`-only push** (Read):
  `paths-ignore: docs/**` ([ci.yml:18](.github/workflows/ci.yml:18)),
  though the file is compiled in.
* **C15. zsmbw `readonly-attr` leaves a read-only file on failure**
  (Read): the attribute is cleared only on success
  ([windows.zig:129](test/clients/windows.zig:129)). Fix: `defer` it.
* **C16. Interop refusal and stop tests can hang** (Read): no timeouts
  ([run.sh:96](test/interop/run.sh:96)).
* **C17. Layering test misses escaped import paths** (Reproduced):
  `"..\x2fstore/…"` passes ([layering.zig:56](test/layering/layering.zig:56)).
  Fix: tokenize and decode string literals; refuse unknown named modules.
* **C18. zsmbw ends with a trace when a tool can't start** (Read):
  `try` on `rsync`, `robocopy`, and others
  ([macos.zig:271](test/clients/macos.zig:271)); no FAIL line or summary.

#### Clarity, Info, and Tests

* **Spec and docs:** on case-insensitive macOS volumes the volume's own
  matching applies, not simple folding (AGENTS.md Confinement); a
  `--user` socket reports uid 0, so root trusts it as root, not by the
  directory chain ([control.zig:447](src/control/control.zig:447);
  README, SECURITY.md row 13); [smbd.h](include/smbd.h) doesn't say
  `smbd_set_config` and the `*_changed` calls run callbacks on the
  caller's thread; `opens` doesn't count pipes
  ([server.zig:124](src/smb/server.zig:124)); `check`'s description
  says type-check but it links ([build.zig:130](build.zig:130)).
* **Code:** the SMB accept loop repeats `accept.classify`
  ([server.zig:628](src/smb/server.zig:628)); a write timeout is logged
  twice ([conn.zig:527](src/smb/conn.zig:527)); a failed `list` sends a
  bare error name and the CLI says "wasn't asked"
  ([control.zig:141](src/control/control.zig:141)); `serve --user root`
  still warns ([serve.zig:82](src/serve.zig:82)); the page ignores a 401
  ([index.html:122](src/web/index.html:122)); a watchdog firing as its
  write completes drops silently ([timed.zig:97](src/shared/timed.zig:97));
  zsmbw prints `EENOTSUP` ([macos.zig:48](test/clients/macos.zig:48))
  and small wording slips.
* **Secrets, defense in depth:** the users-file rewrite buffer, activity
  rows, `Server.init`'s stack frame, and zsmbw's password strings leave
  unwiped copies on growth; PowerShell script-block logging would record
  zsmbw's test password.
* **Release:** provenance is attested before the version and CHANGELOG
  checks ([ci.yml:234](.github/workflows/ci.yml:234)); `SHA256SUMS`
  isn't attested.
* **Behavior to decide:** pending deletes still run when a tightening
  change drops the client ([files.zig:766](src/smb/files.zig:766));
  copy-chunk limits are per frame only (16 MiB per 1 KiB frame).
* **Tests:** no fuzz seed reaches copy-chunk counting
  ([conn.zig:2514](src/smb/conn.zig:2514)); the reply-recycle test
  passes without `serve` recycling; the C smoke test's counters aren't
  atomic and it reads 74 bytes, not the frame (its old `logged > 0`
  race is gone at HEAD: 1,100 native and 200 Rosetta-for-Linux runs
  passed); nothing tests a root rewrite keeping another owner; Windows
  `checkConnections` accepts one share's row; `as_user_ids` doesn't
  assert `CapPrm`.

### Root descriptor per tree

Every CREATE walks the share's root from `/` before the client's name,
about two system calls per root component (opening a file three levels
down under a root five deep takes 21 calls, up from 5 before the
confinement walk). Keep one root descriptor per tree, opened at
TREE_CONNECT, and walk from it; a share moved or removed then needs its
descriptor replaced when its tree is reconciled.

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
