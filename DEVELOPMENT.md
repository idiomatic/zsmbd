# zsmbd development plans

Work not yet built: Open is intended; Not planned is designed but
waits for a reason to build it. What is built is documented beside its
code ([test/torture](test/torture/README.md),
[test/interop](test/interop/README.md),
[src/smb/README.md](src/smb/README.md)), and its state is in
[ARCHITECTURE.md](ARCHITECTURE.md) section 13. When a plan here is built,
move its description there and delete it here.

## Routine

| Task | Last done | Commit reviewed | Scope |
|---|---|---|---|
| Security review | 2026-11-29 | `facf08e` | whole tree |
| Code review | 2026-11-29 | `facf08e` | whole tree |
| Doc audit | 2026-11-29 | `facf08e` | every document |
| Screenshots | never | | |

The next review of each kind covers `facf08e..HEAD`. Findings stay
under [Review findings](#review-findings) until fixed or accepted as a
limit (noted where it applies, with why).

## Open

### Review findings

From the 2026-11-29 reviews of `facf08e`, most severe first within each
group. Bugs marked "reproduced" were run; the rest were read from code.

#### Security: SMB

* **High.** srvsvc pipe: [rpc.zig](src/smb/rpc.zig) `Pipe.write`
  removes each PDU from the front of `in` (a memmove of the rest), and
  queues every response in `out` with no cap. An anonymous session
  (allowed with signing required, for `IPC$`) writing 4 MiB of 16-byte
  PDUs costs ~5×10¹¹ bytes of copying; never reading grows `out`
  without bound. Parse with a cursor and compact once; cap `out` and
  stop accepting input until it drains; refuse requests before a bind.
* **Medium.** A watcher that stops reading blocks everyone who changes
  its directory: `dirChanged` → `sendAsync` → `writeFrame` writes the
  completion from the changer's thread under the watcher's
  `write_mutex`, with no timeout. Hand completions to the owning
  connection; add write timeouts.
* **Medium.** A compound's responses are unbounded: ~35k related 4 MiB
  READs fit one frame ([conn.zig](src/smb/conn.zig) `walkChain`). Fail
  the rest of the chain with `STATUS_INSUFFICIENT_RESOURCES` past 16 MiB.
* **Medium.** No pre-authentication limits: no connection cap, no
  idle, handshake, read, or write timeouts; `readFrame` allocates the
  claimed length (up to 4 MiB) before the bytes arrive; in-progress
  sessions keep the whole NTLM NEGOTIATE and mechTypes (up to ~4 MiB
  each, 64 per connection) forever. Cap those at ~2 KiB, expire
  in-progress sessions, cap connections (total and per address).
* **Low–medium.** `Node.path` is the last opener's path
  ([server.zig](src/smb/server.zig) `getNode`), and delete-on-close,
  rename, `setTimesPath`, `chmodPath`, and `statOpen` use it: with hard
  links or bind mounts shared between shares, a client acts on the
  other share's path (even a read-only one). Keep the path per open, or
  check it is under the tree's root.
* **Low.** Rename reads `n.path` outside the server lock and uses it
  inside ([files.zig](src/smb/files.zig) `rename`).
* **Low.** Pending CHANGE_NOTIFYs are uncapped per connection, and
  every change scans them all; CHANGE_NOTIFY doesn't require
  `FILE_LIST_DIRECTORY` (MS-SMB2 3.3.5.19 says it MUST).
* **Low.** LOGOFF in a compound clears `chain.session` but not
  `chain.tree` and `chain.fid`; nothing dereferences them today.
* **Low.** User and workstation names from AUTHENTICATE reach the log
  raw (newlines, ANSI escapes); escape control characters in `logAt`.
* **Low.** SMB logons are unthrottled, and an unknown user returns
  before any HMAC (a timing hint for user enumeration).
* **Low.** CPU amplification for signed-in users: `wildcardMatch` with
  a 1 KiB pattern over a large directory; `findCaseless` lists the
  directory on every miss.
* **Info.** Random (not counter) AES nonces; keys copied into `Notify`
  and NTLM intermediates on the stack aren't zeroed; SET_INFO's
  BufferLength isn't charged credits; a CANCEL naming an unknown session
  ends notifies of an encrypting session. Known gap, restated: paths
  are re-walked from `AT_FDCWD`, so a local user who can write in a
  share can swap in a symlink and, with `serve` as root, escape it
  (CVE-2021-20316 class); use `openat2(RESOLVE_BENEATH)` on Linux and
  `O_NOFOLLOW_ANY` on macOS.

#### Security: host

* **High.** The SQLite database (NT hashes, argon2id hashes) is created
  with the umask, typically 0644, and never narrowed
  ([sqlite.zig](src/store/sqlite.zig) `open`). Create it 0600, `fchmod`
  it and its `-wal` and `-shm`, and warn as `checkPrivate` does.
* **Medium.** Web sessions survive `user passwd --web`, hand edits of
  the users file, and CLI changes that miss the socket; expiry slides.
  Remember the web hash in the session and check it in `sessionUser`.
* **Medium.** The web console has no connection cap (a thread each), no
  read timeout (slowloris), unlimited parallel argon2id (19 MiB each:
  500 logins ≈ 9.5 GB), a login delay that only slows one connection,
  and std's `discardBody` reading any oversized body. Cap connections,
  time out reads, serialize argon2, back off failures globally, close
  after an unread body.
* **Medium.** No Host check, so DNS rebinding reaches a `127.0.0.1`
  console and, with the above, guesses passwords in parallel. Require a
  loopback Host when bound to loopback.
* **Medium.** Release supply chain: actions on tags, not SHAs
  (`mlugg/setup-zig@v2` builds the macOS archives); Zig downloaded with
  no signature or checksum check; `fedora:latest` and `alpine:latest`
  unpinned; no top-level `permissions: contents: read`; `SHA256SUMS`
  unsigned, with no provenance.
* **Low.** The CLI doesn't check who answers on the control socket; a
  user who can write the store's directory can bind it first, so
  `serve` runs without one and the CLI gets forged replies. Check
  `peerUid` in `notify`.
* **Low.** Tightening `signing_required` or `encrypt` drops no one:
  anonymous and unencrypted sessions keep working until they reconnect.
* **Low.** Secrets linger: the CLI's stdin buffer, web request buffers
  and arenas; argv is masked after the store opens and, for
  `--web-user`, after an argon2 hash; Ctrl-C at the prompt leaves echo
  off; tokens use `io.random`, not `randomSecure`.
* **Low.** The browser's NT hasher writes a password over 1024 bytes
  past its buffer ([index.html](src/web/index.html) `ntHashWith`), then
  falls back to server hashing while claiming otherwise.
* **Low.** `umask(0o177)` around the socket's bind changes it for the
  whole process ([control.zig](src/control/control.zig)).
* **Info.** `x86_64_v2+aes+avx` releases SIGILL on AVX-less NAS CPUs
  (Goldmont); `--web 0.0.0.0` doesn't warn that it is plain HTTP;
  [SECURITY.md](SECURITY.md) overstates the database mode, session
  ending, and the login delay.

#### Bugs: host

* **High, reproduced.** The console's Read-only and Allow guests
  switches always fail: the page sends `kick: ""`, and `putShare` in
  [web/server.zig](src/web/server.zig) accepts only an enum name. Make
  `kick` a `Kick` defaulting to `.none`; test the HTTP API (nothing
  does).
* **High, reproduced.** A config or users file that doesn't parse
  crashes with a double free: `open` in
  [textconf.zig](src/store/textconf.zig) and
  [textusers.zig](src/store/textusers.zig) has `errdefer gpa.destroy`
  and `errdefer close()`, which destroys too.
* **Medium, reproduced.** With `--config`, a share named `global` (any
  case) or with surrounding spaces panics `putShare`
  (`ed.section(name).?`), from the CLI or any web login. Refuse such
  names; keep the `Range` from `addSection`. Users: refuse surrounding
  spaces and a leading `#` or `;` (they parse differently on reload:
  `" admin"` becomes a duplicate, `#x` a comment); paths: refuse
  surrounding spaces.
* **Medium, reproduced.** `share add` of an existing name resets it
  (writable, no guests, no comment, new path); refuse it, as `user add`
  does.
* **Medium, reproduced.** `--db none --users FILE serve --web` makes an
  ephemeral `admin` though FILE has a web login: `ephemeral_only` is
  set for any in-memory SQLite ([auth.zig](src/policy/auth.zig)
  `bootstrap`).
* **Medium.** `web start` over the socket bootstraps `admin` before
  binding; a failed bind loses the printed password.
* **Low.** The users file loses hand comments on every rewrite, and a
  `;` line breaks it; AGENTS.md says both kinds are kept.
* **Low.** "share [x] has no path" and one other textconf error lack
  line numbers.
* **Low.** Bootstrap discards the both-passwords warning, and can give
  an ephemeral SMB-only `admin` the web password while printing the
  stored-user text.
* **Low.** Web `PUT /api/users` creates or revokes before validating,
  so a 400 can leave a changed user.
* **Low.** `set server_name ""` (or `workgroup`) stores an empty value
  instead of the default.
* **Low, reproduced.** `set K V extra`, `user list extra`, and `share
  list x` ignore the extra argument instead of exiting 2.
* **Low.** Leaks on allocation failure: `Share.dupe`, and
  `append(try dupe)` in [sqlite.zig](src/store/sqlite.zig) and
  [textusers.zig](src/store/textusers.zig).
* **Low.** Two `parseBool`s: `read_only = on` works, `encrypt = on`
  fails `serve`; hand-edited settings skip `normalizeSetting`.

#### Bugs: SMB

* **Medium.** `adopt` spawns its task after releasing the lock that
  checked `stopping`; a `stop` in between returns (an empty group's
  cancel returns at once) and the task outlives it, so `smbd_free`
  frees a running server. Spawn inside the critical section.
* **Medium.** Out of memory after registering frees what the tables
  still hold: `errdefer`s in `create` and `createPipe`
  ([files.zig](src/smb/files.zig)) and `treeConnect`
  ([handshake.zig](src/smb/handshake.zig)) stay armed past
  registration. Add `checkAllAllocationFailures` tests.
* **Medium.** On case-insensitive host file systems a path's spelling
  is its identity: a create through `FOO\x` doesn't notify a watcher of
  `foo`, and renaming `foo` while `FOO/x` is open passes the
  open-beneath check and leaves that node's path stale. Key both on
  `(dev, ino)`, or canonicalize the spelling.
* **Medium.** Intel macOS binds the legacy `fstatfs` (32-bit layout),
  not `fstatfs$INODE64`, so volume sizes are garbage
  ([vfs.zig](src/smb/vfs.zig) `sys`).
* **Medium.** The accept loop spins on `EMFILE`/`ENFILE`; back off
  through `io`.
* **Low.** An encrypted CHANGE_NOTIFY's completion goes out unsealed on
  a session that doesn't require encryption (MS-SMB2 3.3.4.1.4).
* **Low.** TREE_CONNECT leaks the resolved root when the share path is
  a file or gone (plain returns past the `errdefer`).
* **Low.** Delete-on-close unlinks after the server lock drops, so a
  CREATE in between opens a file about to vanish.
* **Low.** A rename without replace uses `renameat`, overwriting a
  target that appears after the check; use `RENAME_NOREPLACE` /
  `RENAME_EXCL`.
* **Low.** A rename updates only the renaming handle's `rel_path` and
  not pending `Notify.dir_path`s.
* **Low.** An unlock with `FAIL_IMMEDIATELY` is refused (MS-SMB2
  3.3.5.14.1 allows ignoring it).
* **Low.** Leaks on error paths in `queryDirectory`, `vfs.resolve`, and
  `register`.
* **Low.** `..` of a directory reached through a symlink to the share
  root reports the share's parent.
* **Suspicions.** A truncating CREATE of a read-only-attribute file
  without write access, as root; `smbd_share_changed` never returns a
  negative error but `EINVAL`; `smbd_free` racing `smbd_wait`; `logAt`
  cutting UTF-8; DesiredAccess 0 becomes read-attributes (SHOULD fail).

#### Design

* **Stringly typed:** `smbd_activity_json` (C hosts parse JSON to find
  connection IDs for `smbd_kick`); `Server.writeActivity` carries the
  web API's schema. Return an `Activity` snapshot; let `web/` serialize.
* **Boolean blindness:** storage mode as `users_stdin` plus
  `ephemeral_only` plus `Location.users` (the cause of the spurious
  `admin`), and again in `main`; `--web`/`--both` compared as strings;
  `shareCmd`'s `kick: bool`; event kinds as strings through `Host.log`
  and the C callback; `Negotiated.dialect` and `cipher` as `u16`s;
  `Watch` rows told apart by `tree_id == 0`; `sign`/`encrypt` bools
  where a protection union fits; `openFile(create, excl, trunc)`;
  `client: bool` in NTLM key derivation; `is_write` in `lockConflict`.
* **Control flags:** control `Hooks.web(start: bool)`; web
  `changeUser(create, no_smb, no_web)`; `revokePasswords(smb, web)`;
  `warnGuestSigning(?name)`; `printUsage(?cmd)`; `files.closeAll` and
  `dropWatch` with null meaning all; `vfs.unlink(is_dir)`;
  `setDelete(value)`; `copyChunk(need_read)`; `winPath(leading)`.
* **Waiting outside `std.Io`:** the web console's detached threads (so
  `serve` must `exit` rather than unwind, and `Admin.stop` leaks the
  listener if its self-connect fails); `Shutdown`'s raw thread and pipe
  (spins on a 0 read; no `CLOEXEC`); all of `vfs.zig`'s file I/O (no
  cancellation; `EINTR` handled unevenly).
* **Dependencies:** `main`, `cli`, and `web` import `store/` directly,
  and `control` imports it for `Kick`; AGENTS.md lists none of these
  edges. State that the arrows are transitive, or move `Kick` and route
  through the listed edges.
* **Dead code:** `Open.fileIdMatches`, `Access.any_write`,
  `OpenMode.write`, the `*_ms` timestamps, unread `Negotiated` fields,
  `Pipe.bound`, `completeNotifies`'s `origin`,
  `handshake.signingRequired`, the CLI's "ephemeral" list marks (the
  CLI never sees ephemeral entries), `check_mod` duplicating `mod`.
* **Long functions:** `files.create`, `files.rename`, and the
  `Result.sign`/`key`/`session` interplay in `walkChain` and `handle`.
* Case folding is ASCII only (`é` and `É` differ).

#### Tests

* Nothing exercises the HTTP API, a malformed text file at startup,
  `--config` share-name edge cases, a share path that is a file,
  allocation failure in `dispatch`, a second handle across a rename,
  case-variant notifies, or `adopt` racing `stop`.
* [smoke.c](test/c/smoke.c) counts log events but never asserts them.
* zsmbt: `dir.entry-fields` passes on an empty listing; a `-f` that
  matches nothing exits 0; `--server` waits for any listener on its
  random port, so it can test someone else's server. Wrong citations:
  `info.internal` (MS-FSCC 2.4.27, not 2.4.26), `info.network-open`
  (2.4.34, not 2.4.33), `dir.entry-fields` (2.4.22, not 2.4.17),
  `create.invalid-names` and `rename.invalid-name` (2.1.5.2, not
  2.1.5.1).

#### Documents

* `set` applies at once (control socket `settings`), but
  [AGENTS.md](AGENTS.md), [README.md](README.md), and
  [ARCHITECTURE.md](ARCHITECTURE.md) say at restart.
* `--users -` users are editable (AGENTS.md), but README and the help
  call them read-only; stale comments in
  [store.zig](src/store/store.zig) and
  [store/ephemeral.zig](src/store/ephemeral.zig) say the same.
* AGENTS.md: "`user list` and `share list` mark ephemeral entries"
  contradicts "The CLI can't reach them"; the flags sentence appears
  twice; the admin-bootstrap condition is inexact (the code keys on an
  in-memory store or `--users -`); the keep-current list omits
  DEVELOPMENT.md and SECURITY.md; zsmbt also compiles `shared/wire.zig`
  through `crypto.zig`; requirements only README states (SQLite 3.24,
  glibc 2.34 and macOS 13 floors, `--version`); `zig build check` also
  builds zsmbt and libsmbd, and CI also checks `x86_64-macos`.
* README examples that fail: `set encrypt yes` and `share ... --kick`
  without `--db`; `--share docs:/srv/docs:ro,guest:Team files`
  unquoted. The synopsis lacks `--socket` and `--version`; the help
  marks only two of the four ephemeral flags. "How it was made" links
  `https://claude.com/` (trailing slash).
* Code blocks over 60 columns: [README.md](README.md) (two lines) and
  [test/torture/README.md](test/torture/README.md) (two).
* The hardware-AES slowdown is "about 25 times" in
  [CHANGELOG.md](CHANGELOG.md) and "about 15" in ARCHITECTURE.md; the
  measurement says 15–18.
* ARCHITECTURE.md: control imports `store/` (§3 says std only);
  "zsmbd is its one user" (Humboldt embeds libsmbd); `handshake.zig`
  "not yet tried with real clients" and SECURITY.md "No real clients
  yet" contradict §13; the web UI is said to lack the Shares panel it
  has; plans ("Still to come" tabs, "Planned order of work", "the parts
  still to be written") belong here, and the browser UI has no plan
  here; §1's command-line summary and §2's command list are stale;
  "None of these opens a store, without opening any store"; "Admins
  have no SMB password" (pre-0.1.0 wording); §3's layout omits
  `shared/fuzz.zig`, `wire_fuzz.zig`, `test/`, `docs/`, `.github/`;
  the fuzz row omits the 5-hour cap; the CI row repeats a sentence and
  omits zsmbt and releases; "filesystem" and "file system" mixed.
* This file cites `7b0fd77`, which folding renamed `8d38c66`; "Access
  checks added for MS-SMB2" records built work (only the Windows
  recheck is open); the zsmbt table's `ioctl` suite has no work item.
* SECURITY.md: trust-boundary rows out of order; the web API's JSON
  bodies have no fuzz target or row note.
* [docs/specifications](docs/specifications/README.md): MS-FSA (cited
  nine times by zsmbt) and the PHC string format aren't collected;
  rows lack per-row source URLs; the GCM row points at `smb/conn.zig`,
  not `shared/crypto.zig`.
* File mentions that aren't links throughout AGENTS.md, ARCHITECTURE.md
  (82), SECURITY.md, CHANGELOG.md, and this file;
  [smbd.h](include/smbd.h) points at `src/smb/README.md`, which ships
  as the archive's root README.

### Interoperability

#### Linux

[test/interop](test/interop/README.md) covers the plan's userspace,
kernel, and control-socket layers. Still to add: killing the server
mid-copy, and client reconnection after a control-socket drop.

Known gaps, with the client's reaction unverified:

* `STATUS_INVALID_INFO_CLASS` for `FileFsControlInformation`,
  `FileFsObjectIdInformation`, `FileFsLabelInformation`,
  `FileCompressionInformation`, and `FileIdExtdDirectoryInformation`.
* Setting `FileLinkInformation` is refused, so `ln` on a mount fails.

#### Windows

Tried by hand (ARCHITECTURE.md section 13). Not yet tried: guests
(Windows refuses insecure guest logons by default), port 445, and
Office-style locking.

#### Access checks added for MS-SMB2

QUERY_DIRECTORY now needs `FILE_LIST_DIRECTORY`, and QUERY_INFO's
attribute classes need `FILE_READ_ATTRIBUTES`. Linux's kernel client and
`smbclient` pass [test/interop](test/interop/README.md) with them, and
macOS 27.2 Finder and `mount_smbfs` never saw `STATUS_ACCESS_DENIED`;
Windows Explorer has not been tried since. A client that opens a file
write-only and then reads its attributes through that handle would now
see `STATUS_ACCESS_DENIED`.

#### macOS client oddities

Seen on macOS 27.2 with `mount_smbfs`, each refused in the client with
no request on the wire; compare with Samba before acting:

* After a listing, `rm` of a name typed precomposed (NFC, `café`) fails
  with "No such file or directory"; without a listing first, or through
  Finder, it works. The client sends NFC, and zsmbd stores and lists the
  name as sent.
* `fcntl` byte-range locks fail with `ENOTSUP`; `flock` sends LOCK and
  works.
* One Finder eject took 11 s; with the same windows open, two more took
  0.2 s.

Testing in a VM: the first access to a network volume by a process
raises a privacy prompt ("would like to access files on a network
volume") and blocks until it is answered, so allow it before
scripting.

#### macOS: named streams and AAPL

Decides whether named streams (in `user.*` xattrs) and Apple's SMB
extensions (`AAPL`, as in Samba's `vfs_fruit`) are worth reversing the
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
smb2.cmd`) and round trips; wall time per workload; `._`
files created and the largest xattr written (against ext4's one-block
limit); whether tags, Finder comments, resource forks, and quarantine
survive a round trip; client errors (`log show --predicate 'subsystem
== "com.apple.smb"'`).

Decision:

* Streams: worth building if `._` files or lost metadata are the
  difference users see.
* AAPL: worth building if Samba with `fruit` cuts the request count or
  the Finder listing time by about half or more against plain Samba;
  plain Samba against zsmbd shows what is zsmbd's own.
* Either way, record the numbers and the outcome in ARCHITECTURE.md.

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
that show copy-chunk, also: overwrite a larger target (it must end at
the source's size); copy a 0-byte file; cancel a Finder copy of `huge`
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
tap saw no IOCTLs and no `AAPL` context in any case or with any method,
so every copy went through the Mac. That doesn't call for the `AAPL`
prototype, which needs macOS to send `AAPL` first. Before the rerun:

* Confirm the tap decodes create contexts: `MxAc` and `QFid`, which
  zsmbd answers, should appear. If they don't, the "no `AAPL`" result
  stands unverified.
* Run on zsmbd with `7b0fd77` or later (CANCEL, `QFid`, and
  `STATUS_NOT_SAME_DEVICE`), and record the version.

Oddities from the first run, each needing evidence before zsmbd acts:

* Files at `tank`'s root seemed to vanish. Likely the file-ID
  collisions across datasets fixed in 0.2.2; compare `ls -la` on the
  Mac with `ls -lai` in the zfs VM.
* `e1/src/tagged` became a directory after a failed `ditto`. Compare
  `ls -li` in the ext4 VM with the Mac's view, before and after a
  remount: a file in the VM means the Mac cached a reused inode's old
  type (see "File ID generations").
* `ditto` fails on its `.BC.T_*` temporary files ("Operation not
  permitted" on ext4, "Attribute not found" on ZFS), and `cp -c` reports
  "fchmod failed: No such file or directory" though the data matches.
  zsmbd stores no extended attributes, so these come from its replies:
  send the last 20 or so requests before each error (command, path,
  CREATE disposition and options, info class, status).

#### macOS: unmount hang (Humboldt)

Humboldt saw `umount` of one share over seven nested file systems stay
in uninterruptible wait, with libsmbd alive, and a kernel panic after
the VM was killed under the stuck mount (its notes:
`docs/zsmbd-unmount-hang.draft.md` in Humboldt). The prime suspect,
CANCEL dropped unless signed and naming the target's session, is fixed
in `7b0fd77` and guarded by `zsmbt`'s `notify` suite; CLOSE,
TREE_DISCONNECT, LOGOFF, and connection loss already completed pending
notifies, and every request of a compound is answered.

To close it: Humboldt reruns the single-share scenario on `7b0fd77` or
later with its tap listing requests that have no final response. If
`umount` still hangs, that list names the request; turn it into a
`zsmbt` test. Not yet ruled out: a request blocked in a syscall on a
file system the guest is unmounting.

### File ID generations

A file deleted outside SMB frees its inode, a new file or directory
reuses it, and macOS keeps the old file's type under that file ID.
Folding the inode's generation into the 64-bit ID (`FS_IOC_GETVERSION`
on Linux; `st_gen` on macOS, root only) would give the new file a new
ID. Decide how the ID stays stable, and what file systems without
generations get.

### zsmbt

Remaining work on [test/torture](test/torture/README.md), in order:

1. Raw mode: any header or body field overridden (signature, message
   ID, credit charge, structure size, command, related flag), and the
   suites `signing`, `compound`, `credits`, `confine`, and `refuse`.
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

Departures from MS-SMB2 noticed while writing the file suites, neither
tested nor fixed:

* QUERY_DIRECTORY clamps an `OutputBufferLength` above `MaxTransactSize`
  where 3.3.5.18 says it SHOULD fail with `STATUS_INVALID_PARAMETER`.
* `FilePositionInformation` reports the handle's position where
  3.3.5.20.1 says the server SHOULD report zero.
* A `STATUS_INFO_LENGTH_MISMATCH` error body has `ByteCount` 0 where
  3.3.5.20.1 says it MUST be 8 on 3.1.1 (an empty error context).

The tests that skip under `--profile samba` and `--profile windows`, and
the expectations they leave in place, have not been run against either
server.

### Known SMB exploits

Show, and keep showing, that the publicly documented attacks on other
SMB servers don't apply. Only against zsmbd instances started for the
purpose, on loopback or a lab network; tests send hostile protocol input
and assert refusal, never exploitation. Check each CVE number against
its advisory before citing it.

Tiers: 1, in-tree tests through `conn.handleFrame` (`TestConn`, fuzz
seeds); 2, public scanners against a live instance (not planned, below);
3, a written argument in [SECURITY.md](SECURITY.md) where a test can't
show it.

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
   SECURITY.md rows.
2. A counting allocator to assert bounded memory for exhaustion.
3. Review notes for the race and pass-the-hash rows.

Question: a per-connection memory cap as a setting, or fixed?

## Not planned

### Exploit scanners

Tier 2 above, until tier 1 is done and someone asks for it:

* `test/security/scan.sh`, in the style of `test/interop/run.sh`: a
  throwaway `zsmbd --db none serve` on a high port, Impacket and nmap's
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

For failures seen only on someone else's machine; the automated
interop tests, `zsmbt`, and the release archives cover today's needs:

* `--log-level LEVEL`.
* `--trace FILE`: one line per SMB request (time, connection, command,
  message ID, status, duration, byte counts, share, user). Never
  payloads, passwords, hashes, or keys.
* `zsmbd diag`: a `status` verb on the control socket printing version,
  build, platform, listeners, settings, shares, and the connections,
  sessions, trees, and opens.
* CI uploads each built binary as an artifact, so a Linux tester need
  not build (cross-compiling from macOS fails: zsmbd links the target's
  `libsqlite3`).

Question: is a header-only trace enough, or should failing requests also get
a hex dump?

### zsmbx: crypto cross-check

`zsmbt` shares `shared/crypto.zig` with the server, so a wrong primitive
would cancel out. `zsmbx` would check it differentially against
independent implementations. Not planned: real clients (Linux, macOS,
and Windows) already agree with the server's keys, signatures, and
encryption, and it needs external libraries.

* In `test/crypto-xcheck/` with its own `build.zig`, never linked into
  `zsmbd` or `zsmbt`, and kept out of releases. Its references are an
  exception to the one-external-library rule; record it in
  [AGENTS.md](AGENTS.md) when built.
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
* Runs nightly and when `src/shared/crypto.zig` changes; not in
  `zig build test`.

### Pluggable file systems

A proposal from a libsmbd user: serve a share from a backend the host
supplies instead of a POSIX directory. Not planned until the user
answers the questions at the end.

The seam mostly exists: `smb/files.zig` makes no POSIX call of its own,
going through about 30 functions in `smb/vfs.zig`. Three things outside
it assume POSIX: the node table (`Server.nodes`) keyed by
`(st_dev, st_ino)`; host paths in nodes, `renameNodes`, and `dirChanged`;
and `Host.Share` naming a directory resolved with `realpath`.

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
  residual race (ARCHITECTURE.md section 7.7).
* Change notification uses `(share, relative path)`; a backend may
  report outside changes through a `changed(dir_path)` callback.
* Backend calls run on the connection's task, may block, and hold no
  core lock; backends must be thread-safe.

Plan, each step releasable alone:

1. Refactor `vfs` into `Fs` with no change in behavior, plus an
   in-memory backend (`smb/memfs.zig`) for the `files.zig` tests and
   fuzzing; checked by the unit tests, `zsmbt`, `test/interop`, and a
   Windows rerun.
2. `Host.Share` gains `fs: ?Fs`; a section and a read-only in-memory
   example in [src/smb/README.md](src/smb/README.md).
3. A C interface, designed with the user's backend: callbacks per
   operation, a `smbd_dir_sink`, and copy-in ownership like
   `smbd_shares_add`.

Risks: the largest change yet (node identity and paths move through
`files.zig`, renames, server-side copy, and notification); POSIX details
that must survive (case-only renames, renames over open files,
attribute-only opens, `..` of the share root); a backend is trusted code
(a SECURITY.md row and a fuzz target for the interface).

Questions for the user: what is behind it; writable, or read-only or
write-once; Zig or C; directory sizes; outside changes shown live; large
files and latency (read-ahead or caching in the core)?
