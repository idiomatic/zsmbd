# zsmbd architecture

zsmbd is a small SMB 3 file server in Zig. One binary holds the SMB
server, an admin web console, and a CLI over one configuration: a
plain-text file, or memory for the run.

This document covers how it's built: processes, modules, data, and the
security decisions behind them. Plans are in
[DEVELOPMENT.md](DEVELOPMENT.md), what zsmbd does in [docs/reference.md](docs/reference.md), which cites
this document by section (§).
"MS-SMB2 x.y" refers to Microsoft's SMB2/3 protocol specification.

---

## 1. Goals and constraints

| Goal | Consequence for the design |
|---|---|
| Fewest configuration options | Working defaults, no required file; four settings. |
| SMB 3.1.1 as the minimum | One key derivation, AES signing, and preauthentication integrity everywhere; no SMB1. |
| Modern clients | Signing required by default (Windows 11 24H2 refuses unsigned non-domain sessions); NTLMv2 only. |
| Linux and macOS hosts | A thin POSIX layer ([vfs.zig](src/smb/vfs.zig)) with small per-OS branches (`statx`, Darwin's `statfs`). |
| Pure Zig | No C sources or `translate-c`, only libc; MD4, RC4, AES-CCM, and the SP 800-108 KDF are written in Zig. |
| Admin web console | Its own process (`zsmbd web`), editing the config file as the CLI does and reaching `serve` through the control socket. |

### Non-goals

Left out to keep the server small; each has a client fallback.

- **Oplocks and most leasing:** CREATE grants only read-caching leases
  (section 7.6), no oplocks, handle or write caching, or directory
  leases; clients cache less.
- **Multichannel, RDMA, and QUIC:** one TCP connection per session.
- **DFS:** never advertised; referral FSCTLs fail.
- **Named streams and extended attributes:** only `::$DATA`; macOS clients
  fall back to AppleDouble (`._name`) files.
- **Kerberos and domain membership:** users are local.
- **Durable and persistent handles:** a dropped connection loses its opens.
- **Windows ACLs:** security descriptors are synthesized from share
  permissions.

---

## 2. Process overview

![Process overview: zsmbd serve, and zsmbd web and the CLI
sharing its config file and control socket](docs/images/process-overview.svg)

`serve` ([serve.zig](src/serve.zig)) hosts the SMB listener and the
control socket; `zsmbd web` is another process. An address without a host
keeps the default (`--smb 4450` listens
everywhere, `web 8099` on localhost).

`serve` starts in this order:

1. **Descriptors:** `raiseDescriptorLimit` raises the soft `RLIMIT_NOFILE`
   to the hard one (macOS: at most `kern.maxfilesperproc`, else
   `OPEN_MAX`, 10,240, which may lower a soft limit above it), since libsmbd's open limits follow it (section
   7.6); it warns only on failure.
2. **Listen:** binds SMB (a failure's hint from `cli.listenHint`) and
   starts the control socket.
3. **`--run-as NAME`** ([runas.zig](src/runas.zig)): makes the socket NAME's
   (section 8's Control socket), then `initgroups`, `setgid`, and `setuid`
   (process-wide), verified, and checks NAME can read the config file.
4. **Serve:** `Server.start` accepts in an `std.Io` task, a task per
   client, beside the control listener's; the main thread waits in
   `Server.wait`. Tasks share `store.Db` (which the SMB side reaches only
   through the host adapter, section 6), `server.Server`, and the
   thread-safe `std.Io` from `std.process.Init`.

`zsmbd web` opens its own `store.Db`, starts the console (section 8),
prints its sign-in link, and waits for a signal.

**Signals** ([shutdown.zig](src/shutdown.zig)): the handler only writes
the signal number to a `CLOEXEC` pipe; `shutdown.wait` reads it through
`std.Io`. In `serve`, that task calls `Server.stop` (dropping clients and
closing opens, which runs delete-on-close), then `serve` removes the
control socket; `zsmbd web` calls `Admin.deinit`. `SA_RESETHAND` lets a
second signal kill at once.

**Other commands** change the config file and exit. Atomic replacement lets
them and `zsmbd web` run beside `serve`, which rereads a changed file at
its next lookup (section 4); they also tell `serve` through the control
socket (section 8) to drop connections and reload settings at once.

---

## 3. Source layout

```
build.zig            build, test, check, lib steps
include/smbd.h       libsmbd's C header
examples/            example --config file
src/
  main.zig           global flags, store, dispatch
  cli.zig            commands; Command, printUsage
  usage.txt          help's text, embedded
  serve.zig          libsmbd's host; control hooks
  shutdown.zig       signals via a pipe
  runas.zig          serve --run-as
  bench/
    root.zig         bench: seed, run, relay
    host.zig         a host's facts
    linux.zig        /proc's cpuinfo, mountinfo, DebugData
  smbd.zig           libsmbd's root (public API)
  smbd_c.zig         libsmbd's C interface
  shared/
    wire.zig         LE codec, output buffer, UTF-16
    crypto.zig       MD4, RC4, AES-CCM/GCM, KDF, MACs,
                     preauth hash
    timed.zig        timed socket I/O; write watchdog
    accept.zig       accept-loop error handling
    secret.zig       secret lists, wiped as they change
    fold.zig         Unicode simple case folding
    trust.zig        whose symlinks a path may follow
    CaseFolding.txt  fold.zig's table, embedded
    fuzz.zig         fuzz harness
    wire_fuzz.zig    fuzz targets (libsmbd's tests only)
    fold_fuzz.zig
  store/
    store.zig        Db facade; one mutex
    types.zig        User, Share, Change, Source, errors
    names.zig        name, path, and comment rules
    textfile.zig     change check, atomic write
    textconf.zig     the config file
    ephemeral.zig    serve's --share shares
  policy/
    auth.zig         validation, hashing, settings
    ephemeral.zig    parses --share
  smb/
    README.md        libsmbd embedding guide
    host.zig         Host: shares, NT hashes, log
    server.zig       Server: lifecycle, connections,
                     nodes, events, activity
    activity_json.zig  activity as JSON
    conn.zig         framing, credits, signing, sealing
    handshake.zig    NEGOTIATE ... TREE_CONNECT
    files.zig        CREATE ... SET_INFO
    vfs.zig          POSIX access confined to a share
    rpc.zig          DCE/RPC srvsvc share listing
    proto.zig        SMB2/3, MS-FSCC, NTSTATUS constants
    auth/
      spnego.zig     minimal DER SPNEGO
      ntlm.zig       NTLMSSP, NTLMv2 verification
  control/
    control.zig      control socket
  web/
    server.zig       console HTTP server and JSON API
    index.html       the page, via @embedFile
test/
  c/smoke.c          the C interface, end to end
  clients/           zsmbw, the guest workload
  interop/           Linux clients
  layering/          imports, and docs against code
  package/           a host built from the package
  torture/           zsmbt, the protocol test client
docs/
  specifications/    the specifications zsmbd follows
  images/            figures for this document
.github/
  workflows/ci.yml   CI and releases
  dist.sh, zig.sh    release archives; a pinned Zig
  distlinks.zig      archives' links: copies or the tag
  package.sh         builds test/package
```

### Module dependencies

Dependencies point one way; top-level files count as `cli` or `smbd`.

* **Layering:** components ([src/](src/) folders) depend one way: main → cli → web, control, policy, smbd, bench; web → control, policy; policy → store → shared; control → store; smbd (`smb/`) → shared only; bench → nothing. Arrows are transitive; [serve.zig](src/serve.zig), [runas.zig](src/runas.zig), and [shutdown.zig](src/shutdown.zig) sit with cli, [smbd.zig](src/smbd.zig) and [smbd_c.zig](src/smbd_c.zig) with smbd; [bench/](src/bench/root.zig) is a component of its own.

```
main ──► cli ──┬──► web ──┬──► control ──► store
               │          └──► policy ──► store
               ├──► control
               ├──► policy
               ├──► bench
               └──► smbd (smb/) ──► shared
store ──► shared
```

- **`shared/`:** depends on nothing in the project.
- **`store/`:** uses only [shared/fold.zig](src/shared/fold.zig),
  [shared/trust.zig](src/shared/trust.zig), and
  [shared/fuzz.zig](src/shared/fuzz.zig); its backends import
  [types.zig](src/store/types.zig), never the
  [store.zig](src/store/store.zig) facade.
- **`policy/`:** hashes with [shared/crypto.zig](src/shared/crypto.zig),
  checks share paths with its own `open`, and applies
  [store/names.zig](src/store/names.zig)'s rules (as the store does to
  hand edits); [ephemeral.zig](src/policy/ephemeral.zig) reads
  `--share` with [store/textconf.zig](src/store/textconf.zig)'s
  tokenizer and share options.
- **`control/`:** takes from `store/` only the `Share`, `User`, and
  `Source` records, [store/names.zig](src/store/names.zig)'s
  control-character check, and
  [store/textfile.zig](src/store/textfile.zig)'s `File.statOwner`; from
  `shared/`, [timed.zig](src/shared/timed.zig),
  [accept.zig](src/shared/accept.zig), and
  [fuzz.zig](src/shared/fuzz.zig). It reaches SMB only through its `Hooks`
  (section 8).
- **`bench/`:** [root.zig](src/bench/root.zig) and its files use std (and libc's `statfs` and `sysctlbyname` on macOS) only, since
  zsmbw ([test/clients/](test/clients/README.md)) builds it as its
  own module, for Windows.
- **`web/`:** uses `control/`, `policy/`'s validation and settings, and
  the store; never the SMB side.
- **`smb/`:** libsmbd (the `smbd` module of [build.zig](build.zig)), the
  only component that knows connections; shares and NT hashes come from
  its `Host` (section 6). [server.zig](src/smb/server.zig) and
  [conn.zig](src/smb/conn.zig) form a cycle inside it.

[test/layering/layering.zig](test/layering/layering.zig) enforces these
arrows (the Layering test in section 12); it refuses other
named modules because one added in [build.zig](build.zig) would hide
what it reaches.

---

## 4. Persistent data: `store/`

`store.Db` ([store.zig](src/store/store.zig)) has two parts: settings,
users, and shares (`textconf.Conf`), a file or, for `serve` only, in
memory (`Conf.memory`, or `Conf.fromText` for `--config -`); and
`serve`'s ephemeral shares.

- **Sources:** `Db.Location` records the origin; `Db.source` reports it
  for `list sources` (section 8): `memory`, `stdin`, or a canonical path
  (`realpath`, or for a missing file its nearest existing directory's
  plus the rest).
- **Locking:** one `Io.Mutex` per call; returned strings are copied to
  caller memory before unlocking.
- **Names:** users match case-insensitively (ASCII); shares by Unicode
  simple case folding (`names.sameShare`), as TREE_CONNECT does.

### Users and passwords

- **Model:** a password or none, no role. `auth.addUser`,
  `auth.putPassword`, `auth.putNoPassword`, and `auth.deleteUser` back
  the CLI; `PUT /api/users` builds its `Change` and calls `Db.putUser`
  itself; `putUser` takes a `Change` (`keep`, `clear`, `set`);
  `User` carries `has_password`.
- **NT hash:** the server recomputes the NTLMv2 proof from it, hence
  password-equivalent. `db.ntHash` returns nothing for a user without a
  password, so SMB fails as for an unknown user.
- **Hashing:** server-side only (`crypto.ntHash`, into a buffer it
  wipes); strength isn't rated. `EchoGuard` turns terminal echo off for
  the prompt and back on if SIGINT, SIGTERM, SIGQUIT, or SIGHUP ends it.
- **Wiping:** `appendSecret` and `deinitSecret`
  ([types.zig](src/store/types.zig)) wipe NT hashes as lists grow and when
  freed; an overlong password line is wiped too.

### Ephemeral shares

[policy/ephemeral.zig](src/policy/ephemeral.zig) parses `serve --share`
with the config file's tokenizer and share options and `zsmbd share`'s
validators (relative paths made absolute; repeats are `DuplicateShare`). `Db.addEphemeralShare` keeps them in
[store/ephemeral.zig](src/store/ephemeral.zig):

- **Stored name:** `NameTaken`; `serve` prints
  `zsmbd: --share NAME: a stored entry has that name`, exits 1.
- **Lookups and lists:** include them, marked `ephemeral`.
- **Changes:** `putShare` and `deleteShare` refuse them with `Ephemeral`.

The console learns of them from `serve` (section 8). `--config -` isn't
ephemeral in this sense: `main` reads stdin into one buffer (wiped, as
is the reader's), and the store holds its records in memory, where
nothing reaches them, since the CLI and console change only files.

### The config file: [`textconf.zig`](src/store/textconf.zig)

One record per line (`set`, `user`, `share`), as [docs/reference.md](docs/reference.md)
Store specifies. A missing file starts empty; only a write
creates its directory. Example: [examples/zsmbd.conf](examples/zsmbd.conf).

- **Shared grammar:** `split`, `shareOptions`, `writeShare`, `writeSet`,
  and `writeField` also serve the CLI ([cli.zig](src/cli.zig)) and
  `serve --share`, so a command, a list, and `--share` read as the
  file's lines.
- **Fields:** `split` decodes each line's fields (shell-like quotes,
  `\"` and `\\`) into a scratch buffer as long as the longest line,
  wiped after; `parseLine` checks a record by [store/names.zig](src/store/names.zig)'s
  rules, and `parse` refuses a setting, user, or share given twice.
- **Edits:** `Conf.begin` re-reads the file and clones its records;
  the change goes to the clone; `commit` renders the file around it
  (`render`), parses the result back, writes it, then installs the
  parsed records, so a failure anywhere changes nothing. `render` keeps
  comments, blank lines, and unchanged records as written, rewrites a
  changed one in place, drops a removed one, and puts a new one after
  the last of its kind, else before the first of a later kind (and the
  comments right above it), else at the end; a new file gets a header.
- **Secrets:** the text holds hashes, so it is read into one buffer of
  the file's size (`File.changed`), rendered into one buffer sized up
  front from each record's exact length (`recordLen`), and wiped when
  replaced; `zsmbd hash` shares `formatUserLine` with the writer.
- **Reads:** each lookup compares inode, size, and modification time,
  through the directory held (reopened when `dir_path` names another,
  by inode and change time: `dropReplacedDir`), and rereads a changed
  file. `File.changed` walks as a write does, opens
  `O_NOFOLLOW | O_NONBLOCK`, takes only a regular file, and in an
  untrusted directory refuses one with another hard link (its owner could
  link in a root-only file); it `fstat`s again after reading, so a file
  written meanwhile isn't taken by a prefix. A refused read is stamped
  and handled as a parse error (below), so it is reported once, not at
  every lookup; so is a failed look for a change (`File.health` is
  `unchecked`), until a look succeeds: a file found as its stamp says
  it was gets back its health, unread and unreported, and a changed one
  is read. Read failures go to the file's `parse_error`, passed down the
  walk as `to`. A write refuses a file whose stamp changed since the
  read ("changed while being edited; try again"), and takes its new
  stamp from its own descriptor.
- **Writes:** a temporary file renamed over the old
  ([textfile.zig](src/store/textfile.zig)). `File.target` walks from `/` a
  component at a time without following links (`..` physical), following
  a symlink (the target is replaced, the link stays) only where `trust.linksTrusted`
  ([shared/trust.zig](src/shared/trust.zig)) allows, else refusing ("it
  goes through a symbolic link in DIR, which another user can write").
  So NAME under `serve --run-as NAME` can't redirect root's writes; a link
  to a missing file and a 41st link are refused too.
- **Modes and owners:** as [docs/reference.md](docs/reference.md)
  Store gives them; a file outside a trusted root-owned directory takes
  the directory's owner because that owner could swap in any file
  anyway.
- **Cancellation:** text-file I/O passes `error.Canceled` through.
- **Parse errors:** reported once as `FILE:LINE: rule`; lookups keep the
  last good contents and changes are refused ("fix it before making
  changes"); fatal at startup.
- **Validators:** [store/names.zig](src/store/names.zig) holds the
  character rules (names, share paths, comments), applied by `parseLine`
  and called by [policy/auth.zig](src/policy/auth.zig), so hand edits
  and changes agree; it sits in `store/` because `store/` can't import
  `policy/`. Only adds and changes check a share's directory exists.

**Limit:** the store keeps one problem message (`Db.problem`, which the
console reports); another failed request in between can replace it.

---

## 5. Configuration and validation: [`policy/auth.zig`](src/policy/auth.zig)

[auth.zig](src/policy/auth.zig) is the one place configuration input is
checked, for the CLI and web API alike; both report with `auth.describe`.

- **Settings.** `auth.settings` lists them and their defaults;
  `normalizeSetting` rejects unknown keys and canonicalizes booleans.
  Absent or empty means default. `serverSettings` checks all four for
  `Server.setConfig`: a bad one is logged, so `serve` won't start and a
  reload keeps the old settings.
- **Names** ([store/names.zig](src/store/names.zig)), as
  [docs/reference.md](docs/reference.md) Store gives them; the config
  file quotes a field with spaces, so a name may start or end with one.
  Folding-equal share names are one (`names.sameShare`,
  [fold.zig](src/shared/fold.zig)).
- **Share paths:** absolute, an existing directory
  when added; TREE_CONNECT checks again (section 7.5).
- **Login timing.** An unknown user is checked against a stand-in hash,
  so timing hides which names exist. Pacing: `Server.logonWait` takes the
  slot `Server.logon_delay` (500 ms) after the host's previous one; a
  failure answers at its slot, a success returns it
  (`Server.logonRelease`) without waiting. A slot past the sign-in
  deadline isn't taken and the proof isn't checked: `serve` drops the
  connection unanswered at its deadline, so a flood of connections checks
  no more guesses than the slots allow (a prompt answer would mark a
  correct guess). `logon_slots` holds 1,024 hosts; beyond, a failure waits 500 ms
  on its own connection.

---

## 6. Shared server state: [`smb/server.zig`](src/smb/server.zig)

`server.Server` is the one object every SMB task and the host (zsmbd's
control hooks in [serve.zig](src/serve.zig)) can reach.

| Field | Purpose |
|---|---|
| `host: Host` | Shares, NT hashes, log (below). |
| `group`, `stopping`, `stopped` | Tasks and `stop`'s state. |
| `cfg: Config` | Settings, replaced by `setConfig`. NEGOTIATE records its signing rule under one lock (`negotiateSigning`), and SESSION_SETUP uses `Negotiated.signing_required`, so a reload can't change rules mid-handshake; `encrypt` is read live. Turning one on drops connections (section 7.4). |
| `files`, `file_limit` | Opens of every connection, in-progress ones included (`takeFile`, `putFile`), and their cap. |
| `guid`, `start_ms` | Server GUID and start time, for NEGOTIATE. |
| `conns` | Live connections, for activity, kicking, and notification. |
| `nodes` | Open-file table keyed by `(st_dev, st_ino)` (below). |
| `watch` | One row per valid session or tree, for activity and reconciling (section 8). |
| `events` | Ring of the last 512 events (`EventKind`), fixed-size so logging never allocates under the lock. |
| `stats` | Atomic counters: connections, bytes, data read and written, requests, logon failures. |
| `logon_slots` | Logon pacing (section 5). |
| `user_epoch` | Bumped by `reconcileUser` before its lookup, so a logon a password change overlapped looks the hash up again (section 8). |
| `roots` | Share roots held open, one per directory and root path, for the trees reaching them (`holdRoot`, section 7.7). |
| `renames` | Bumped by each directory rename, so a rename that walked before the lock walks again (section 7.6). |
| `linked_files` | Which files with other hard links opens refuse (section 7.7). |
| `digest_key` | Key for `hashDigest` (section 8). |

### Embedding: the host and the lifecycle

Guide: [src/smb/README.md](src/smb/README.md). `Host`
([smb/host.zig](src/smb/host.zig)) is a context and three functions,
called from any task: `listShares` (each TREE_CONNECT, srvsvc listing,
and `reconcileShare`, so libsmbd keeps no configuration), `ntHash` (null
for no password or no user), and `log` (level and `EventKind`).

- **Settings** are pushed (`Server.init`, `setConfig`, which returns the
  dropped count); **activity** is pulled (`Server.activity`, an arena
  snapshot, serialized only by `smbd.writeActivityJson` in
  [activity_json.zig](src/smb/activity_json.zig); `countersNow` alone).
- **zsmbd's host:** `storeHost` in [serve.zig](src/serve.zig) adapts
  `store.Db` (errors become `error.HostFailed`, events `std.log`), with
  `Config` from `auth.serverSettings`; policy warnings stay in
  [serve.zig](src/serve.zig).
- **`start(listener)`, `adopt(stream)`:** accept loop and each
  `conn.serve` run in `group`, registered and spawned under one lock so
  `stop` refuses or waits. The server must not move once started.
- **`stop`:** sets `stopping` (`adopt` returns `error.Stopped`), shuts
  every socket down (covering one accepted as the cancel began), and
  cancels the group: `accept` returns `error.Canceled`, and blocked reads
  fail into normal teardown, removing delete-pending files.
  `Group.cancel` returns once every task has finished, so `wait` returns
  and `deinit` may free the server.
- **`Io`:** must support concurrency (`std.Io.Threaded`, whose
  cancellation signals blocking calls).

### The C interface: [`smbd_c.zig`](src/smbd_c.zig) and [`include/smbd.h`](include/smbd.h)

[src/smbd_c.zig](src/smbd_c.zig) exports thin functions over
`smbd.Server`, documented in [include/smbd.h](include/smbd.h);
[test/c/smoke.c](test/c/smoke.c) is its executable specification.

- **Objects:** `smbd_new` heap-allocates a `Handle` (the `Server`, the C
  host, up to four `smbd_listen` listeners); `smbd_free` tears it down.
- **Host:** `smbd_shares_add` copies each share; `nt_hash` fills 16 bytes
  (copy wiped); a name over 256 bytes or with a NUL is no user; log lines
  go through NUL-terminated stack buffers.
- **Settings:** `smbd_config_init` fills defaults; `smbd_set_config`
  returns drops (>= 0) or an error.
- **Errors:** negative `SMBD_E*` codes, NULL from constructors; only
  pointers are checked.
- **One `Io`:** a refcounted `std.Io.Threaded` (spin lock); its SIGIO and
  SIGPIPE handlers restore in order. Sends use `MSG_NOSIGNAL`.
- **Memory:** `std.heap.c_allocator`; free JSON with `smbd_free_string`.
- **`smbd_adopt_fd`:** peer from `getpeername` (Unix sockets as
  loopback), under the connection limits (section 7.1).
- **Stopping:** idempotent; later `smbd_listen` is `SMBD_ESTOPPED`.
- **Also:** `smbd_version`, `smbd_hardware_aes`; the shared library is
  versioned (`libsmbd.X.Y.Z.dylib`, from
  [build.zig.zon](build.zig.zon)); RLIMIT_NOFILE is the embedder's
  (section 7.6).

### Open-file nodes

Share modes, delete-pending, and byte-range locks span every open of a
file, other clients' included; POSIX lacks them, so the server keeps a
`Node` per object with an open handle.

- **Identity:** keyed by device and inode, so every path to a file (case
  variants, hard links, in-share symlinks, other shares, bind mounts)
  shares a node. A node holds only what opens share, no path; `getNode`
  touches none.
- **Paths:** each `Open` keeps `rel_path`, `path` (host path, symlinks
  resolved, under its tree's root), and, when its own name is a symlink,
  `link`. `namePath` (the link, else `path`) is what delete and rename act
  on; metadata, notifies, and path calls (`statOpen`, `setTimesPath`,
  `chmodPath`) use the open's own path in its own tree. A rename on any
  connection may rewrite them, so once registered they're accessed under
  the server lock (`openPath`, `relPath`, `isRoot`, `attrsOf`).
- **Share modes:** CREATE checks access and share access against every
  open on the node; a conflict is `STATUS_SHARING_VIOLATION`.
- **Delete-pending:** delete-on-close and `FileDispositionInformation` set
  `delete_path` to the asking open's `namePath`, so one hard link's delete
  removes no other. New opens get `STATUS_DELETE_PENDING`; the last close
  runs `removeEntry` (`unlink`, or `rmdir` falling back to `unlink` on
  `ENOTDIR` for a link to a directory). A closing handle walks to the name
  (`walkDoomed`) before taking the lock, which then covers only the
  `unlinkat`; a name changed meanwhile is walked under the lock
  (`removeName`). A refused open changes nothing. A delete through a link
  removes the link whatever its target's read-only attribute; the rest of
  the read-only rules are in docs/reference.md Files. A delete-on-close handle closing while others remain
  hands its path to the node (`handOver`), so no allocation is needed.
- **Locks:** `(offset, length, exclusive, owner)`; overlap compares
  inclusive last bytes, so a range ending at 2^64 − 1 conflicts. LOCK
  checks other owners' overlaps; READ and WRITE check other opens'
  conflicting locks. They bind SMB clients only. `max_node_locks` caps a
  file, since READ, WRITE, and copy chunks scan under the lock (section
  7.6).
- **Leases:** `Lease` entries, one per connection and lease key, each
  held by the opens there that name it (`Open.lease_key`), with whether
  it holds read caching, its epoch, and the ParentLeaseKey it was made
  with; `releaseLease` drops one with its
  last open (section 7.6). `max_node_leases` caps a connection's on one
  file, since grants, breaks, and closes scan them under the lock.
- **Lifetime:** created on first open, freed by `dropNodeIfUnused` at the
  last close; all node operations hold the server lock, but for the
  atomic counts `reads` and `changing` (section 7.6).

### Change notification

- **Trigger:** a create, delete, rename, or close of a handle that wrote
  calls `dirChanged(dir_path, origin)`, which references every registered
  connection under the lock, unlocks, and calls each one's
  `completeNotifies` for CHANGE_NOTIFYs pending on that directory (with
  watch-tree, on any directory above it).
- **Matching:** Unicode simple case folding (`vfs.eqlFold`, `underFold`;
  [fold.zig](src/shared/fold.zig)), since paths keep each client's
  spelling; on a case-sensitive file system a mismatch costs only a
  re-list.
- **Renames:** move notifies by handle: `dirRenamed` takes the volatile
  IDs of directory opens whose path moved, and each connection's
  `renameNotifies` repoints them.
- **Delivery:** a connection writes its own completions; others go to the
  watcher's `outbox`, written by one `drainOutbox` task per watcher in the
  server's group, so a client that stops reading blocks only that task.
  Lease breaks (`breaks`, `postBreak`) go out by the same task, even to
  the connection that caused them. Each needs a grant since the last,
  by a CREATE whose reply shares the stuck socket, so few wait; past
  `max_breaks`, or without memory, the holder is shut down instead.
  While the connection's own task answers a frame that may grant a lease
  (`holdBreaks`, from `takeLease` before it grants), the task skips
  breaks (`breaks_held`); `releaseHeld`, after the reply is written,
  starts it for them, so no break overtakes its grant. A stuck reply
  holds them only until its write times out and drops the connection.
- **Status:** completions report `STATUS_NOTIFY_ENUM_DIR` ("re-list"),
  which every client accepts; changes made directly on the host go
  unseen.

---
## 7. SMB protocol stack

### 7.1 Layers

```
 TCP stream
  └─ framing: 4-byte header (0x00 + 24-bit
  │    big-endian length)             conn.zig
  └─ transform: 0xFD 'SMB' encrypted envelope,
  │    if encryption is on     conn.zig, crypto.zig
  └─ compound: SMB2 messages linked by
  │    NextCommand                    conn.zig
  └─ message: 64-byte SMB2 header + command
     │    body                  conn.zig, files.zig
     ├─ security blobs: SPNEGO ⊃ NTLMSSP
     │                      spnego.zig, ntlm.zig
     └─ IPC$ pipe data: DCE/RPC ⊃ NDR srvsvc
                                        rpc.zig
```

[wire.zig](src/shared/wire.zig) is the shared codec: bounds-checked reads
(`wire.slice` returns `error.Malformed`), a growable little-endian output
buffer with reserve-then-patch offsets, and UTF-8 ⇄ UTF-16LE conversion
(invalid sequences become U+FFFD). Above the socket, all text is UTF-8.

### 7.2 Connection handler ([`conn.zig`](src/smb/conn.zig))

The handler owns one TCP connection from accept to close:

- **`Negotiated`:** dialect (none, SMB1's wildcard, or 3.1.1), cipher,
  promised signing rule, and preauthentication hash.
- **`Session`:** auth state, user, NTLM exchange, `protect` (none, sign,
  or seal), keys, preauthentication hash, and trees.
- **`Tree`:** resolved root and its device, read-only, and `IPC$` flags.
- **`Open`:** descriptor, node, share-relative path, granted and share
  access, create options, enumeration cursor, optional RPC pipe, and
  `modified` (set by a write of a byte or more, a truncation, a copy
  chunk that wrote, or CREATE's overwrite; CLOSE reports it).
- **`Notify`:** a pending CHANGE_NOTIFY with a copy of its session's
  `Protection`, so another thread can complete it.

`Conn` holds its `id`, its `stream` (shut down by `Server.kick` and
`stop`), a reference count (`ref`, `unref`; section 9), the open table
(`files.Opens`), the notify queue (`queueNotify`, `completeNotifies`,
`cleanupNotifies`), and `writeFrame` (sign, seal, frame, and write under
the write mutex). The loop (`serve`, `handleFrame`, `processChain`)
handles framing, chains, credits, ECHO, LOGOFF, TREE_DISCONNECT, and
CANCEL, and dispatches to [files.zig](src/smb/files.zig); NEGOTIATE,
SESSION_SETUP, and TREE_CONNECT are in
[handshake.zig](src/smb/handshake.zig). Anything before NEGOTIATE, or a
second or compounded NEGOTIATE, closes the connection.

**Limits** (docs/reference.md Resource limits): `Server.max_connections` and
`max_host_connections` (by `HostKey`) close excess connections at once. A
frame buffer grows only as payload arrives; at most 64 sessions per
connection, and 1 KiB each of NTLM NEGOTIATE and SPNEGO mechTypes kept
per pending session for the MICs.

**Deadlines:** by `Server.signin_timeout` a connection must be
established (`mayIdle`: a keyed session, or an anonymous tree on a share
other than `IPC$`), else it is dropped. A signed-in client may idle, as
mapped drives do; with no session left, each frame must start within
`Server.io_timeout`. A frame, read or written, must finish by
`frameDeadline` (60 s plus its size at `Server.min_frame_rate`, capped by
the sign-in deadline).

**Write watchdog** ([timed.zig](src/shared/timed.zig)): `std.Io` waits for
room within a timeout, then sends the rest in one unbounded blocking
`sendmsg`, so a peer that stops reading could hold the write mutex for
good. A write over `max_unwatched_write` (2 KiB) starts a task that
shuts the socket at the deadline, failing the write with `Timeout` even
if it completes as the watchdog fires; smaller ones fit BSD's 2,048-byte
send low-water mark (Linux's inferred) once `poll` reports room. A write
timeout also ends the connection's read. The console and
control socket share this writer. `writeFrame` logs a failed write once,
with its cause. **Limit:** see docs/reference.md Resource limits.

**Signing and sealing:**
- **Verify:** signing sessions' requests, and any flagged signed, need a
  valid signature by the connection's algorithm (`signatureValid`,
  constant-time; keyless sessions never verify), else
  `STATUS_ACCESS_DENIED`.
- **Sign replies:** on signing sessions, to signed requests, and for the
  final SESSION_SETUP and LOGOFF; never interims. Each `Signer` is a copy,
  since the request may end the session; an error reply uses the session
  the chain had found.
- **Transform frames** (`transformSession`, `unseal`): a keyed session,
  `OriginalMessageSize` equal to the payload, the AES flag, a negotiated
  cipher, and one session for unrelated requests inside, else the
  connection closes. The chain skips signature checks and is answered
  sealed with a key copy (`Reply.seal`), even after logoff.
- **Plain on encrypting sessions:** `STATUS_ACCESS_DENIED`, signed; a
  plain CANCEL is ignored.
- **CANCEL:** finds its target by async or message ID on the connection,
  whatever session it names (MS-SMB2 3.3.5.16); a plain one can't end a
  sealed notify. **Limit:** unsigned CANCEL, in docs/reference.md Protocol.
- **Early errors** (a related first request, an inherited failure, a low
  credit charge, the chain or copy limit): signed when the
  request verifies under its named session, or the chain's (`earlySigner`,
  MS-SMB2 3.3.4.1.1).

**Per frame:** reject a length over `max_io_size + 64 KiB`; unseal, or
answer SMB1's upgrade (section 7.3; other SMB1 closes); walk the chain
(`walkChain`), admitting, inheriting, and dispatching each message; link
and sign (`linkAndSign`), seal, and write. A request failing midway
answers with its error alone. `recycle` frees a reply buffer past
`max_kept_reply`.

**Copy budget** (`max_frame_copy`, `copyBytes`): caps a frame's copy-chunk
bytes, since a copy chunk's credit charge counts only its IOCTL's input
and output sizes (MS-SMB2 3.3.5.2.5).

**Credits** (`Credits`): grants what is asked (at least one), with at
most 8192 IDs outstanding. A request spends `max(CreditCharge, 1)` IDs; a
reused or out-of-window ID closes the connection; under one per 64 KiB
of payload gets `STATUS_INVALID_PARAMETER`. CANCEL spends none.

**Compound chains:** messages 8-byte aligned in the frame; responses fit
one 16 MiB frame, so once within one maximal response of it, the rest
fail `STATUS_INSUFFICIENT_RESOURCES`, as on Windows. A related request is
invalid first in a chain, and inherits session, tree, and file ID and its
predecessor's failure, except a CLOSE of a handle the chain's CREATE
opened, which closes it and reports its own status, as Samba does (Linux
never closes such a handle again; macOS would retry). Responses are
padded to 8 bytes, linked, then each signed.

**Asynchronous operations:** only CHANGE_NOTIFY, on a handle that can
list the directory (at most 1,024 per connection); one requested
encrypted completes sealed. Its interim `STATUS_PENDING` goes out with
its frame, and a completion is held until then; CANCEL, CLOSE, disconnect,
logoff, or teardown ends it with `STATUS_CANCELLED` or
`STATUS_NOTIFY_CLEANUP`. Blocking locks are refused (section 7.6).

### 7.3 NEGOTIATE

Only 3.1.1 (`STATUS_NOT_SUPPORTED` otherwise); only `large_mtu`; 4 MiB
sizes. The security buffer offers only NTLMSSP, with the
`not_defined_in_RFC4178@please_ignore` hint Windows expects.

Contexts (`parseContexts`):

- **Preauth integrity:** exactly one (else `STATUS_INVALID_PARAMETER`),
  with SHA-512 (else `STATUS_SMB_NO_PREAUTH_INTEGRITY_HASH_OVERLAP`); a
  random 32-byte salt. Its hash of NEGOTIATE's request and response,
  continued per session through SESSION_SETUP, is that session's KDF
  context, against downgrades.
- **Encryption:** AES-128-GCM, else -CCM (no 256-bit); none in common
  names cipher 0, and the session is refused under `encrypt`.
- **Signing:** `pickSigning` takes the client's first of GMAC and CMAC,
  answered in a SIGNING context (rule in docs/reference.md Protocol);
  `Negotiated.sign_alg` goes to `Session.sign_alg`, `Signer`, and
  `SignKey`.
- **Others:** compression, RDMA, transport, and netname are ignored; a
  repeated encryption, signing, compression, or RDMA context gets
  `STATUS_INVALID_PARAMETER`.

A first-frame SMB1 NEGOTIATE offering `SMB 2.???` gets an SMB2 response
for `0x02FF` with one credit; the client's SMB2 NEGOTIATE then uses
message ID 1. `FSCTL_VALIDATE_NEGOTIATE_INFO` drops the
connection (MS-SMB2 3.3.5.15.12).

### 7.4 Authentication: SESSION_SETUP

```
client                              server
  │ SESSION_SETUP (SPNEGO init,        │
  │   NTLM NEGOTIATE)                  │
  │───────────────────────────────────►│
  │ MORE_PROCESSING_REQUIRED           │
  │   (NTLM CHALLENGE)                 │
  │◄───────────────────────────────────│
  │ SESSION_SETUP (NTLM AUTHENTICATE   │
  │   + MIC)                           │
  │───────────────────────────────────►│
  │ SUCCESS (accept-completed +        │
  │   mechListMIC)                     │
  │◄───────────────────────────────────│
```

`ntlm.Server.challengeFor` makes the challenge and AV pairs;
`ntlm.authenticate` checks the NTLMv2 response against the NT hash and
derives the keys.

- **[spnego.zig](src/smb/auth/spnego.zig):** takes wrapped or raw NTLMSSP,
  records `mechTypes` for the mechListMIC, and builds `NegTokenResp`s.
- **[ntlm.zig](src/smb/auth/ntlm.zig):** the CHALLENGE has NetBIOS and
  DNS names and a timestamp. An NT response shorter than an NTLMv2 blob is
  `STATUS_LOGON_FAILURE`; a MIC flagged in `MsvAvFlags` (HMAC-MD5 under
  the exported session key over all three messages) must verify; a
  key-exchange key, used only with sign or seal, must be 16 bytes and is
  RC4-decrypted with the base key. The proof is tried against the domain
  as sent, upper-cased, and empty, in constant time.
- **Anonymous:** empty user and responses (docs/reference.md Protocol).
- **Failures:** counted in `logon_failures`, logged, answered vaguely
  after pacing (section 5); the session is removed.
- **Wiping:** session key copies, RC4 states, MIC keys, and reply key
  copies.
- **`handshake.sessionSetup`:** session ID 0 starts a session, its preauth
  hash continuing the connection's, extended by each request and
  `MORE_PROCESSING_REQUIRED`; keys follow the final request. It must be
  alone in its frame (else `STATUS_INVALID_PARAMETER`). An empty token
  gets `NegTokenInit`; another mechanism's gets a `NegTokenResp` naming
  NTLMSSP; a client mechListMIC must verify, and the reply carries the
  server's. The final response is signed unless anonymous.
- **Not supported:** binding and reauthentication
  (`STATUS_REQUEST_NOT_ACCEPTED`); `PreviousSessionId`.

`crypto.kdf` (MS-SMB2 3.1.4.2; HMAC-SHA256 counter mode, 128-bit
output, the preauth hash as context) derives:

| Key | Label |
|---|---|
| Signing | `SMBSigningKey` |
| Server → client encryption | `SMBS2CCipherKey` |
| Client → server decryption | `SMBC2SCipherKey` |

- **Signing:** `crypto.cmacSigZeroed` or `crypto.gmacSigZeroed` (GCM's
  tag over the message as additional data, from `std`'s AES and GHASH,
  hashing the Signature field as zeros without a copy). The GMAC nonce
  (`conn.gmacNonce`, MS-SMB2 3.1.4.1) is the message ID, then a 32-bit
  little-endian field: bit 0 for server messages, bit 1 for CANCEL;
  unsigned interims keep it from repeating (MS-SMB2 3.3.4.2).
- **Encryption:** `crypto.ccmEncrypt` (in Zig; `std` lacks SMB's 11-byte
  nonce) or `crypto.gcmEncrypt`, a random nonce each; the associated data
  is the transform header from the nonce on.
- **Preauth chain:** `crypto.preauthExtend`.

`signing_required` sets NEGOTIATE's security mode and rejects unsigned
requests on authenticated sessions; a client whose SESSION_SETUP requires
signing gets a signing session too. `encrypt` sets
`SMB2_SESSION_FLAG_ENCRYPT_DATA` on every session.

`setConfig` and `staleOnSettings` apply docs/reference.md serve's Tightening
changes. NEGOTIATE records its rule under the server lock
(`negotiateSigning`), so a concurrent `setConfig` comes first or finds the
connection; `admitSession` records a finished logon, refusing an unsealed
one (`STATUS_ACCESS_DENIED`) if `encrypt` was turned on meanwhile.
`setConfig` returns the number dropped (`ok N`, `disconnected`); it fails
with `OutOfMemory` only copying the settings (then not applied) or
listing connections to drop (applied anyway).

### 7.5 TREE_CONNECT

`\\server\share` is split; the server part isn't checked, and the share
must be 1 to 80 bytes of UTF-8 without `\ / : * ? " < > |` or control
characters (else `STATUS_BAD_NETWORK_NAME`). `IPC$` is synthesized
(`ipcTarget`); others are found at each connect (`shareTarget`,
`findShare`: as spelled, else case-folded), so edits apply to new
connections.

`vfs.shareRoot` resolves the root, which must be a directory (else
`STATUS_BAD_NETWORK_NAME`, logged); later path checks compare against it.
It resolves physically as realpath(3) does, but walks from `/` a
component at a time, following a link (at most 40) only where
`trust.linksTrusted` ([shared/trust.zig](src/shared/trust.zig)) allows,
with the server's effective user as its own, and not at or beneath
another share's root (resolved first, the same way). Otherwise it logs
"share NAME: path P unavailable: it goes through a symbolic link that
another user, or another share's client, could have put there", since a
swapped root would be served with the server's privileges.

Anonymous sessions reach `IPC$`, and `guest_ok` shares only when neither
their NEGOTIATE's rule nor the live setting requires signing (else
`STATUS_ACCESS_DENIED`). A session holds at most 256 trees. Maximal
access is all rights, or read and execute for read-only shares and `IPC$`.
Shares get `no_caching`, and `encrypt_data` when required.
### 7.6 File operations: [`files.zig`](src/smb/files.zig)

[files.zig](src/smb/files.zig) implements CREATE, CLOSE, FLUSH, READ,
WRITE, LOCK, IOCTL, QUERY_DIRECTORY, CHANGE_NOTIFY, QUERY_INFO, and
SET_INFO over [vfs.zig](src/smb/vfs.zig) and the node table.

- **Call:** after checking session, tree, and signature, the handler calls
  `dispatch(ctx, cmd, msg, out)`: `ctx` holds connection, session, tree,
  and the related request's file ID; `msg` is the whole message (offsets
  from the header); `out` holds the 64-byte response header.
- **Reply:** `dispatch` appends the body (or error body) and returns a
  `Reply`: status, CREATE's file ID (for related requests), a `Notify` to
  queue on `STATUS_PENDING`, and whether to drop the connection (a
  VALIDATE_NEGOTIATE_INFO).
- **File IDs:** all ones means the related request's file; one unknown,
  or another session's or tree's, gets `STATUS_FILE_CLOSED`.
- **Closing:** `closeOpen`, `closeTreeOpens`, `closeSessionOpens`, and
  `closeEveryOpen` (CLOSE, TREE_DISCONNECT, LOGOFF, teardown) release the
  node entry and locks, run a pending delete on the last close, close the
  descriptor, complete CHANGE_NOTIFYs with `STATUS_NOTIFY_CLEANUP`, and
  report a change to the parent if `modified`. `files.Opens` is an array
  map, so the last three close in one pass (`closeIf`).

Limits (values in docs/reference.md Resource limits) refuse with
`STATUS_INSUFFICIENT_RESOURCES`:

| Limit | Where |
|---|---|
| Opens per connection | `fileLimitFor`, capped by `max_files` |
| Opens server-wide | `Server.takeFile` |
| Pipe opens per connection | `max_pipes` |
| Lock elements per LOCK | `max_lock_elements` |
| Locks per open | `max_open_locks` |
| Locks per file | `max_node_locks` |

The soft `RLIMIT_NOFILE` is read at the first file open (per connection,
and once server-wide); in-progress opens count. `descriptor_reserve` (64)
covers listeners, the host's descriptors, and brief ones (CREATE,
listing, copy), so `accept` keeps working. `serve` raises the limit
(section 2); an embedder, before the first open.

- **Limit:** renames through a path no other open shares (docs/reference.md
  Files).
- **Limit:** a lock check and the I/O it allows take the server lock
  separately, so a lock taken between doesn't stop it; locks are advisory
  to the host anyway (`lockConflict`).
- **Limit:** a file a failed CREATE made stays if its `stat` just after
  failed, as it can't be identified safely.
- **Limit:** a directory can't be renamed while anything beneath it is
  open, in any spelling.
- **Limit:** an attribute change (times, read-only) through a symlink's
  descriptor-less handle goes to the target.

Commands:

- **CREATE:** parses (`CreateRequest`), normalizes and resolves the name,
  and plans disposition and directory options (`plan`). `grant` combines
  the requested mask, `MAXIMUM_ALLOWED`, the tree maximum, and the
  read-only attribute, which makes `MAXIMUM_ALLOWED` and `MxAc`
  (`maximumAccess`) drop write data, append data, and delete child but
  keep `DELETE` (MS-FSA 2.1.5.1.2.1).
  - **Opening:** `newOpen` allocates the handle before the host is
    touched; `attachFile` opens the file (`openHost`; `vfs.openAt` opens
    nonblocking, refuses non-regular files, clears `O_NONBLOCK`, so a
    swapped-in FIFO can't block; the kind must match the plan) and
    registers it on the node, checking share modes and delete-pending in
    one locked step so racing opens can't both pass. Truncation comes
    after.
  - **Failure:** delete-on-close is set after the last step that can
    fail; a failed CREATE removes what it made (`unmake`) unless it's no
    longer the same file or another handle has it.
  - **No descriptor:** an open with no read or write rights (`fd_rights`)
    of a file the host won't open works from its path; such an
    attribute-only OVERWRITE is `STATUS_ACCESS_DENIED`.
  - **Other:** an overwrite reports a change at close; on `IPC$`, CREATE
    opens the `srvsvc` pipe; metadata comes from `vfs.Info`. Of the create
    contexts, only `MxAc`, `QFid`, and `RqLs` are answered (asked on
    nearly every open); the rest are ignored ("not granted").
  - **Leases:** `takeLease`, once the open is registered, finds or adds
    the node's entry for its connection and key (past `max_node_leases`
    keys, none: state 0) and grants read caching when asked, the file has
    no byte-range locks, and no change is under way (`Node.changing`);
    V2 epochs count each grant and break. `Node.reads` counts entries
    with read caching. `beginChange` runs before WRITE, end of file and
    allocation, copy chunks, and an overwriting CREATE: it counts the
    change, then, if `reads` isn't 0, under the server lock clears every
    other entry's read caching (`Breaks.collect`) and refs its
    connection; then, unlocked, it posts each a break, and `endChange`
    uncounts the change once it's done, so no lease granted in between
    caches the old data. The counts are sequentially consistent atomics
    so a change to a file nobody caches takes no lock: a grant
    (`countRead`, under the lock) counts `reads` and then checks
    `changing`, the change the reverse, so either the grant sees the
    change or the change sees the grant and waits on the lock to break
    it. LOCK collects its
    breaks under the hold that adds the locks, once they're all in, and
    posts them after; an unlock or a refused lock breaks nothing.
- **READ and WRITE:** `pread`/`pwrite`, up to 4 MiB, uncached, after a
  byte-range lock check; offset all-ones appends. Other handles'
  exclusive locks block both; shared locks block writes, the owner's too.
  A WRITE then `fsync`s when write-through, else starts writeback
  (`vfs.startWriteback`, Linux's `sync_file_range`; a no-op elsewhere),
  ignoring its failure.
- **LOCK:** all or nothing; a conflict is `STATUS_LOCK_NOT_GRANTED` at
  once; a request past a limit is refused whole. Locking needs
  `FILE_READ_DATA` or `FILE_WRITE_DATA`, as Windows's I/O manager does
  (else `STATUS_ACCESS_DENIED`, MS-SMB2 3.3.5.14). An unlock must match a
  lock of the handle exactly (else `STATUS_RANGE_NOT_LOCKED`). A range
  past 2^64 − 1 is `STATUS_INVALID_LOCK_RANGE`, checked for every element
  first (MS-FSA 2.1.5.8, 2.1.5.9).
- **QUERY_DIRECTORY:** needs `FILE_LIST_DIRECTORY`. Snapshots names on
  the first call or `restart_scans`, filters with `vfs.wildcardMatch` (DOS
  wildcards `<`, `>`, `"` too), stats each, and fills what fits. `.` and
  `..` are synthesized (the root's `..` is the root); symlinks leaving the
  share are left out. Classes: directory, full, both, ID-both, ID-full,
  names.
- **CHANGE_NOTIFY:** returns `STATUS_PENDING` with a `Notify` for the
  handler to queue (section 6).
- **QUERY_INFO:** common file classes (basic, standard, internal, EA,
  access, position, mode, alignment, all, network open, attribute tag,
  stream, normalized name), file system classes (`vfs.volInfo`: volume,
  size, full size, device, attribute, sector size), and a synthesized
  security descriptor granting Everyone the tree's access. Basic, all,
  network open, and attribute tag need `FILE_READ_ATTRIBUTES`. A buffer
  short of the fixed part is `STATUS_INFO_LENGTH_MISMATCH`; variable-size
  classes get what fits and `STATUS_BUFFER_OVERFLOW`.
- **SET_INFO:** times, size (end of file, allocation), disposition,
  rename, read-only (the owner write bit); security descriptors are
  accepted and ignored. The share root can't be renamed or deleted.
  - **Rename checks:** targets are named from the share root (nonzero
    `RootDirectory` is `STATUS_INVALID_PARAMETER`). A directory or open
    target is refused (`Replaced`: judged by a walk before the server
    lock; under it, the entry must be the same and not open), as is a
    directory with anything open or pending delete beneath it.
  - **Walks:** both names are walked before the lock (`entryOf`), which
    covers only checks and `renameat`. `Server.renames`, read before the
    walks and bumped by each rename, reveals one in between; the rename
    walks again (8 tries, then `STATUS_ACCESS_DENIED`), so a file never
    lands in a moved directory its handles don't name.
  - **Same file:** a case-only rename only if the names fold equal;
    another name of it (hard link, symlink) is
    `STATUS_OBJECT_NAME_COLLISION`, or `STATUS_ACCESS_DENIED` with
    replace-if-exists. As Linux's rename(2) between two spellings on a
    case-insensitive file system does nothing, a case-only rename goes
    through `.zsmbd-rename-` and a random 64-bit hex number by
    `vfs.renameNewEntry` (never replacing), `case_rename_tries` (8) times,
    then `STATUS_OBJECT_NAME_COLLISION`.
  - **Handles follow:** opens whose `path` or `link` is the old name in
    any spelling, in trees holding the new path, are updated (`Moves`,
    allocated before the host rename): exact matches always, other
    spellings only if the old name is gone afterward (`vfs.absent`,
    `lstat`), right on either kind of file system.
  - **Deletes:** a non-empty directory is `STATUS_DIRECTORY_NOT_EMPTY`; a
    descriptor-less handle lists it by path, and one the host won't list
    can't be marked (`STATUS_ACCESS_DENIED`).
- **IOCTL:** validate-negotiate-info, pipe transceive (`IPC$`),
  server-side copy (`FSCTL_SRV_COPYCHUNK`, `FSCTL_SRV_COPYCHUNK_WRITE`,
  `FSCTL_SRV_REQUEST_RESUME_KEY`; 256 chunks of 1 MiB and 16 MiB per
  request, 16 MiB per frame, section 7.2; source needs read, target
  write, and read too for `FSCTL_SRV_COPYCHUNK`), and set-sparse (no-op).
  The rest, DFS and interface queries included, gets
  `STATUS_NOT_SUPPORTED` or `STATUS_FS_DRIVER_REQUIRED`, as clients
  expect.

### 7.7 File system confinement: [`vfs.zig`](src/smb/vfs.zig)

Mapping client paths to host paths, the most security-sensitive code, is
two steps.

**`normalize`** makes the client's backslash-separated UTF-8 path a
`/`-separated relative one: strips a trailing `::$DATA`, drops empty and
`.` components, and rejects `..`, `:` (named streams), control
characters, and other Windows-illegal characters.

**`resolve`** walks it beneath the share root a component at a time, so
a directory swapped for a symlink can't lead outside. One walk serves
Linux and macOS:

- **Root:** `shareRoot`'s canonical path (section 7.5) is opened at
  TREE_CONNECT, from `/` following nothing (`openStrict`), and held
  (`Server.holdRoot`): one descriptor per directory (device, inode, and path, so a moved
  root gets its own),
  shared by its trees, counted against server-wide opens, closed with its
  last tree (`releaseRoot`). `resolveAt` borrows it; a result for the
  root itself gets a copy (`dupFd`). A replaced root's new directory has
  another device and inode, so a later TREE_CONNECT doesn't share the old.
- **Directories:** opened only to walk through,
  `openat(O_NOFOLLOW | O_DIRECTORY)` with `O_PATH` (Linux) or `O_SEARCH`
  (`O_EXEC`, macOS; read-only where that's `EINVAL`), needing only search
  permission.
- **Case:** a component missing by `fstatat(AT_SYMLINK_NOFOLLOW)` is
  sought by Unicode simple case folding
  ([fold.zig](src/shared/fold.zig)), except on a macOS volume ignoring
  case (`_PC_CASE_SENSITIVE`, `vfs.foldsCase`), where the miss covered
  every spelling; Linux casefold directories are still listed.
- **Stored names:** on macOS each component found takes its on-disk name
  (`storedName`: `getattrlistat`, `ATTR_CMN_NAME`), as APFS and HFS+
  match any normalization and case, so each file has one host path and
  path comparisons (renames, pending deletes, `Moves`) see all its opens;
  `shareRoot` does the same. **Limit:** Linux casefolding directories keep
  the client's spelling (docs/reference.md Files).
- **Symlinks:** read by zsmbd (`readlinkat`) and resolved against the
  link's physical directory (`linkTarget`): a leading `..` lexically, a
  later one physically by the walk (`Walk.up`), as the kernel does.
  Followed only within the root, walking again from its descriptor; else
  (`..` above the root too) access denied, even for a missing target.
  Past 40 (`max_links`), or dangling, is absent.
- **Final symlinks:** followed to open, but delete and rename act on the
  link (as Windows and Samba): the open records `link` (section 6),
  `markDelete` skips the read-only and not-empty checks, and a replacing
  rename replaces a link at the destination, not its target (an outside
  target is untouched).
- **Missing:** an intermediate component is
  `STATUS_OBJECT_PATH_NOT_FOUND`; a final one "does not exist yet", for
  CREATE.
- **Result:** `Resolved` keeps the final entry's directory descriptor and
  name, through which CREATE opens or makes it (`openat`, `mkdirat`).

Stored paths (`Open.path`, `Open.link`, `Node.delete_path`) are physical;
each later use re-walks from `/` following nothing (`entryOf`) and acts
through the parent's descriptor (`unlinkat`, `renameat`, `renameat2` or
`renameatx_np`, `fstatat`, `utimensat(AT_SYMLINK_NOFOLLOW)`, ...), so a
swapped-in symlink is `STATUS_ACCESS_DENIED`. A descriptor-less read-only
change (`chmodPath`) uses `fchmodat(AT_SYMLINK_NOFOLLOW)` (`fchmodat2`,
Linux 6.6, or `/proc`), else access denied.

`openat2(RESOLVE_BENEATH)` isn't used: it refuses absolute in-share
links, can't fold case or report the physical path, and needs Linux 5.6.
Per directory, the walk costs an `lstat`, an `openat`, and a `close`
(and a `getattrlistat` on macOS for the stored name); the root's are
saved, as its descriptor is held from TREE_CONNECT.

- **Limit:** absolute link targets must spell the root canonically, as
  compared as text (docs/reference.md Files).
- **Limit:** descriptors follow files moved out of the share (docs/reference.md
  Files).
- **Limit:** simple case folding versus NTFS's upcase table (docs/reference.md
  Files); the Ångström sign and `å` also differ.

The rest of [vfs.zig](src/smb/vfs.zig):

- **Syscalls:** thin errno-to-error wrappers (`pread`, `pwrite`,
  `fstat`/`statx`, `futimens`, `fchmod`, `fsync`, `statvfs`/`statfs`, the
  `*at` calls) through `sys`, which retries `EINTR`, except for `close`
  (Linux completes an interrupted close; a retry could close another
  thread's descriptor). `status` maps errors to NTSTATUS. `listDir`
  reports a `readdir` error rather than a short list. **Limit:** these
  bypass `std.Io` (docs/reference.md Files).
- **Times:** [proto.zig](src/smb/proto.zig) converts Unix and NT times
  (100 ns since 1601), saturating out-of-range ones.
- **Attributes:** directory, read-only (no owner write bit), hidden
  (leading dot), and archive or normal.
- **File IDs:** the inode on the root's device; on a mount inside the
  share, a fixed hash of device and inode with the top bit set, so nested
  mounts (a child ZFS dataset's root has its parent's inode) don't
  collide. `QFid` uses it, with the root's device as volume ID.
- **Cross-device renames:** `STATUS_NOT_SAME_DEVICE`, so clients copy.

**Hard links.** A local user who can write a shared directory can
hard-link any file on the volume into it (macOS asks no permission;
Linux only with `fs.protected_hardlinks`), so files with more than one
link are refused (`Server.linkedFiles`, from `geteuid()` at each open,
unless a test sets `linked_files`): every one as root, which could
reach any file, and otherwise those whose directory `trust.linksTrusted`
doesn't trust (the store's rule), where someone else could have linked
in a file of the server's user's. `attachFile` checks the opened
descriptor's `fstat`, and the directory's, before truncating or anything
else, answering `STATUS_ACCESS_DENIED`; directories are exempt.
**Limit:** in-share hard links too, where refused (docs/reference.md
Files).

### 7.8 Share browsing: [`rpc.zig`](src/smb/rpc.zig)

Clients list shares through DCE/RPC on `IPC$`'s `srvsvc` pipe.

- **Pipe:** `rpc.Pipe`, a byte-stream state machine: WRITE (or the
  transceive IOCTL) feeds bytes, complete PDUs are processed, READ drains
  responses. The caller passes the share list per call; the pipe never
  touches the host.
- **Calls:** BIND and ALTER_CONTEXT (NDR, bind-time feature negotiation
  acknowledged), fragment reassembly, `NetrShareEnum` (levels 0, 1), and
  `NetrShareGetInfo`; anything else is an RPC fault; a request before a
  bind is refused.
- **Bounds:** one-pass parsing, and past 256 KiB of unread responses,
  further requests are refused and the rest dropped, so floods of tiny
  PDUs cost neither quadratic copying nor unbounded memory.
- **Other pipes:** `lsarpc`, `samr`, and `wkssvc` get
  `STATUS_OBJECT_NAME_NOT_FOUND` at CREATE, which clients handle.

---

## 8. Admin web server: [`web/server.zig`](src/web/server.zig)

### Serving

- **Lifecycle.** `zsmbd web` (`webCmd` in [cli.zig](src/cli.zig)) runs
  until a signal (section 2); a failed listen exits 1. `Admin.start`
  decides whether the address is loopback and runs an accept loop as an
  `std.Io` task, each connection a task in an `Io.Group` running
  `std.http.Server` with keep-alive; `Admin.stop` cancels the loop, then
  the group.
- **Accept loops.** Shared with the control socket in
  [shared/accept.zig](src/shared/accept.zig): stop on `Canceled` or
  `SocketNotListening`, wait 100 ms when out of descriptors or memory or
  the network is down, retry anything else.
- **Limits.** `max_conns` and `max_host_conns` (IPv4 address, mapped
  included, or IPv6 /64) close excess connections.
  [shared/timed.zig](src/shared/timed.zig)'s reader and writer apply
  `Admin.request_timeout` to the wait for each request, its head and body
  from the first byte, and each response write (watched, section 7.2).
- **Requests.** Each gets an arena. Bodies are capped at 64 KiB (an
  unreadable or refused one closes the connection); `Expect:
  100-continue` is refused.
- **Page.** Embedded with `@embedFile`, served with `Referrer-Policy:
  no-referrer` and `page_csp`: `script-src` names the one inline script
  by `script_hash`, a compile-time SHA-256 (the build fails unless there
  is exactly one `<script>`); inline styles, `data:` images, same-origin
  `fetch`, no framing.

**Limit:** the per-host cap does nothing on loopback (docs/reference.md Web
console).

### Security model

- **Sign-in token.** A random 256-bit token per run, printed as a link to
  stderr (not the log) and never reprinted. The fragment is never sent,
  so it stays out of logs and `Referer`; the page then removes it.
- **Sessions.** `POST /api/login` compares the token in constant time and
  returns a random 256-bit session (`{"ok":true,"session":"…"}`, 64 hex
  digits), never a cookie. The page keeps it in `sessionStorage`
  (`zsmbd-session`: per tab and origin, so per port) and sends it as a
  bearer token, the only credential the server reads (`bearerToken`), so
  nothing a browser sends on its own signs in. Any 401 but sign-in's
  returns the page to the sign-in form.
- **CSRF.** Browsers add neither `X-Zsmbd` nor the bearer header
  cross-origin without a CORS preflight, which is never granted.
- **DNS rebinding.** On loopback, other `Host` names get 421 (a rebound
  page names its own site); the same addresses decide whether the bind
  is loopback. Elsewhere there is no check, as clients' names are unknown.
- **Transport.** A non-loopback bind logs a warning; it belongs behind a
  TLS proxy or SSH tunnel.

### JSON API

| Method and path | Purpose |
|---|---|
| `POST /api/login`, `POST /api/logout`, `GET /api/me` | Sign in with `{"token"}`, sign out, check (`{"ok":true}`). |
| `GET /api/activity` | `serve`'s activity view (below). |
| `POST /api/kick` | Drop connection `{"id"}`; 502 if `serve` can't be asked, permission denied included. |
| `GET`, `PUT`, `DELETE /api/shares` | List, create or replace, delete. |
| `GET`, `PUT`, `DELETE /api/users` | List (`name`, `has_password`); create if missing and set `password` (hashed on the server) or clear (`no_password`); delete. An empty password changes nothing; both at once, or unknown fields, are refused. |
| `GET`, `PUT /api/settings` | All settings with defaults and help text; update any subset in one rewrite. |

Failures carry the CLI's messages: 400 for validation, else the codes in
docs/reference.md Web console (500's text from
`Db.problem`). A catch-all in `handle` answers unknown routes. The Set
SMB password form prefixes errors with "Password not set: ".

### Reaching `serve`

The console works as the CLI does: it changes the config file through its own
`store.Db`, then tells `serve` over the control socket; it never imports
`smb/`.

- **Changes.** It sends `share NAME`, `user NAME`, or, after
  `Db.setSettings`, `settings`; `ok N` becomes `disconnected`
  (`Admin.Told`), 0 with no `serve`. On `err`, or if `serve` can't be
  told, the saved change's response adds `"warning":"The change is saved,
  but …"`, shown beside the share or password form.
- **Lists.** Shares and users come from `list shares` and `list users`
  (`control.parseShareLine`, `parseUserLine`), so ephemeral shares show;
  with no `serve`, or permission denied, from the file; when `serve`
  answers without a list, 502.
- **Before a change.** A share `serve` marks ephemeral gets 409; with a
  control path set and its shares unavailable from a running `serve`, a
  share change gets 502 ("nothing was changed: …"); users are never
  ephemeral, so a user change needs only the source. `control.reach` asks `list sources`
  and refuses a change `serve` wouldn't read with 409 and
  `control.elsewhereMessage` (naming what it reads, suggesting that file
  or stopping it); a garbled reply or another user's socket gets 502.
- **Activity.** `list activity`'s JSON line passes through unread; with no
  `serve`, `{"connections":[],"events":[],"stats":{},
  "smb_running":false}`. On 502 the page can't count a change's
  connections, so it confirms anyway.
- **Kick.** Sends `kick ID`.
- **Stopping.** The control client (`notify`, `fetchList`, `reach`)
  passes `error.Canceled` through, so the console stops mid-request.
- **No socket.** `zsmbd web` warns at start that changes reach clients
  only at reconnect and there is no activity.

In `serve`, the hooks (`Serving` in [serve.zig](src/serve.zig), the one
place that sees both sides) call `Server.reconcileShare`,
`reconcileUser`, `kick` (shuts the socket so the connection's task tears
it down), `activity` via `smbd.writeActivityJson`, the store's lists, and
a reload of `auth.serverSettings` into `Server.setConfig`, returning the
drops (a bad value is logged; the old settings stay).

**Activity view.**

```
{"smb_running",
 "server":{name,port,start_ms,now_ms},
 "connections":[{id,peer,connected_ms,opens,
   sessions:[{id,user,anonymous,since_ms,
     trees:[{id,share,read_only,since_ms}],
     trees_omitted}],
   sessions_omitted}],
 "truncated",
 "events":[{time_ms,conn_id,kind,msg}],
 "stats":{…}}
```

- **Bounds.** Up to 512 events, oldest first. Rows take at most
  `max_activity_rows`, keeping the view under about 720 KiB (clients read
  1 MiB); the `_omitted` counts (always present) and `truncated` report
  what was left out, and the page says "At least N connections".
- **Rows.** Sessions and trees belong to their connection's task, so the
  view reads `Server.watch` rows, under the server lock: added in
  [handshake.zig](src/smb/handshake.zig) (logon, TREE_CONNECT), removed
  by LOGOFF, TREE_DISCONNECT, and `removeConn`. A map from connection ID
  to its rows in arrival order keeps each removal, and the lock, to that
  connection's rows; `activity` groups by session in one pass. Removal
  and buffer growth wipe session rows' digests.
- **Fields.** `opens` counts the handle table, pipes included; `peer` is
  the client's address. Invalid UTF-8 bytes become U+FFFD, counted as
  three bytes (`activity_json.Text`, `textBytes`); event text was made
  UTF-8 when logged, bad bytes and controls as `?` (`cleanText`).

**Share changes and connected clients.** Each `Tree` copies its share's
flags at TREE_CONNECT, so changes reach later connections; tightening
also revokes access held.

- **Shares.** `reconcileShare` finds the share as TREE_CONNECT does
  (`host.findShare`) and compares it with the watch rows (share,
  configured path, read-only flag; matched by folding, so two host names
  folding equal may both see reconnects); `staleOnShare` picks
  connections to shut down: writable trees of a now read-only share, any
  tree of a moved or deleted share, and anonymous sessions once guests
  are off.
- **Users.** `reconcileUser` drops sessions of a user deleted, without a
  password, or signed in with an older one ("NAME changed password: N
  connection(s) dropped"); a session keeps only an HMAC-SHA-256 of its NT
  hash under a per-server key (`hashDigest`), wiped with its row.
- **Logon race.** `reconcileUser` bumps `user_epoch` before its lookup; a
  logon that sees it change re-reads the hash after adding its row,
  failing with `LOGON_FAILURE` if it differs.
- **Settings.** `setConfig` uses `staleOnSettings` alike.
- **Kicks.** libsmbd's `reconcileShare` takes a `writable` or `guests`
  kick for embedders; zsmbd passes `.none`.

### Control socket: [`control/control.zig`](src/control/control.zig)

The CLI and the console can't touch `serve`'s connections, so after
writing the config file they tell it over a Unix socket, and ask it for what
only it knows.

- **Where.** Every process derives the path from the same flags
  (`control.pathFor`). `Listener.start` checks the 100-byte cap itself:
  Zig's `UnixAddress` checks only Linux's 108, and listen panics past
  macOS's 104. The CLI is silent about a long path.
- **Server side.** `serve` binds with umask 0177 and checks each peer
  (`SO_PEERCRED` on Linux, `getpeereid` elsewhere).
- **`serve --run-as`.** Root binds in a directory NAME may write, so it
  never chowns by path there, where NAME could rename a hard link over
  the name (`listenOwned`): it makes a private `.N` beside the socket (N
  one of 36 characters, tried from a random one; 0700, checked to be
  root's with no group or other bits after opening); binds `s` in it
  through a forked child that `fchdir`s to its descriptor and calls only
  async-signal-safe functions (`bindIn`; `fchdir` in `serve` would move
  other threads, macOS lacks `bindat`, and some containers lack
  `/proc/self/fd`); gives `s` to NAME with `fchownat`, not following
  links; renames it over the socket's name; and removes `.N`. A failed
  step means no socket and a warning.
- **Client trust.** `control.trusts` checks the user who called `listen`.
  For a root client trusting the file's owner, the file must be a socket
  and every directory up to `/` the owner's or root's without group or
  other write (sticky `/tmp` included; past 64 levels, untrusted).
- **Leftovers.** A socket is replaced only when connecting is refused; a
  live one, an untestable one, or another kind of file is left, and
  `serve` runs without a socket, warning. A normal exit removes it.
- **What.** One request line (at most 256 bytes), one reply line, and the
  counted lines of a `list`. `control.timeout` bounds every read and
  write via [shared/timed.zig](src/shared/timed.zig) (long writes
  watched, section 7.2), since the server answers one connection at a
  time; a silent peer gets `err bad request`.

  ```
  share NAME     -> ok N | err TEXT
  user NAME      -> ok N | err TEXT
  settings       -> ok N | err TEXT
  kick ID        -> ok 1 | err no such connection
  list users     -> list N, then N lines
  list shares    -> list N, then N lines
  list activity  -> list 1, then one line of JSON
  list sources   -> list 1, then the source
  ```

  - **Failures.** Failing hooks answer `err`, not `ok 0`
    (`control.applied`, `control.failure`); the store's message comes
    from `Hooks.problem`, escaped and cut to the line. Clients tell a
    refusal from no reply (`ListResult.refused` and `failed`, likewise
    `Reach`) and escape reply text (`names.escapeInto`), since the
    binder chose it. The CLI warns "the change is saved, but the running
    server didn't apply it: TEXT" (exit 0).
  - **Requests** name only what changed, so `serve` at most re-checks.
  - **Lists.** The hooks return `User` and `Share` records, serialized
    only on the socket (`control.userLine`, `shareLine`: tab-separated,
    `ephemeral` on `serve`'s own shares). The parsers refuse control
    characters but the tabs; the CLI reprints fields escaped
    (`cli.printShares`, `printUsers`), or warns and prints the file's
    list.
  - **Sources.** One line: the config file's canonical path, `memory`,
    or `stdin` (section 4); a path with control characters is `err`;
    `parseSourceLine` accepts only those forms.
  - **Size.** Lines of any length, up to `max_list` (1 MiB) in all. New
    verbs go in `parse` and `Hooks`.
- **Lifetime.** One request at a time in an `std.Io` task;
  `Listener.stop` cancels it after the request in progress, removes the
  file, closes the socket, and frees the listener.
- **Limit:** a socket `serve --run-as` leaves behind (docs/reference.md serve) is
  replaced at the next start, since connecting is refused.
- **CLI.** `share`, `user`, and `set` check `list sources` first (exit 1
  on a refusal, adding "--socket none skips asking" when `serve`
  couldn't be asked); read-only commands don't ask. After writing, they
  send the matching line and print the dropped count or the refusal.

### Browser UI ([`index.html`](src/web/index.html), partly written)

One page, no build step or external assets. So far:
- **Sign-in** from the link (its token then removed with
  `history.replaceState`) or a pasted token; sign-out clears the session.
- **Set SMB password**, creating a missing user; it checks only that both
  entries match.
- **Shares** panel: path, comment, `ephemeral` badge, and Read-only and
  Allow guests switches (real checkboxes, for keyboards and screen
  readers), disabled with a tooltip when ephemeral. A switch `PUT`s the
  whole share with the flag flipped, confirming a tightening change by
  counting connections from `/api/activity`, disables the row while
  saving, and redraws from `GET /api/shares`; a failure restores the
  switch and shows the message. The panel says relaxing changes apply to
  new connections.

Every mutating `fetch` sends `X-Zsmbd: 1`.

---
## 9. Concurrency model

| Shared thing | Protection | Notes |
|---|---|---|
| The store | `Db.mutex` | Short sections; results copied out before unlock. |
| `server.Server` registries, nodes, watch rows, config, and events | `Server.mutex` | |
| Counters | atomics | No lock. |
| A connection's socket writes | per-connection write mutex | Its own task and tasks completing its CHANGE_NOTIFYs write. |
| A connection's pending notifies | per-connection mutex | Read and removed by other tasks. |
| Web sessions (`zsmbd web`) | `Admin.mutex` | |

Rules that keep this deadlock-free:

1. Lock order is `Server.mutex` → per-connection mutexes. `Db.mutex` is a
   leaf, and the server lock is never held across a store call.
2. No socket I/O under `Server.mutex`: `dirChanged` and the activity view
   copy what they need, take references, and unlock first.
3. Only a connection's own task touches its sessions, trees, and opens,
   unlocked; others see the watch rows. Except an open's paths
   (`rel_path`, `path`, `link`), which a rename on any connection may
   rewrite: once registered, they're read and written under
   `Server.mutex`.

**Connection life:** each SMB connection is a task in the server's
`Io.Group` (section 6), reference-counted, the task holding the first
reference. On exit it marks the connection closed (`completeNotifies`
becomes a no-op), closes its opens (releasing nodes and locks, running
pending deletes), calls `removeConn`, and drops its reference; the last
`unref`, possibly on a notify task, closes the socket and frees it.

**Kicks and stop:** a kick shuts the socket down, so the task's blocked
read fails and it cleans up. `Server.stop` kicks every connection and
waits for their tasks, so it can't be called from one (or from a host
callback).

---

## 10. Error handling

- **Parsing:** `wire.slice` and the TLV parser return `error.Malformed`,
  `STATUS_INVALID_PARAMETER` for that request. Framing errors, or a bad
  signature or decryption on an authenticated session, close the
  connection.
- **File system errors:** `vfs.mapErrno` and `vfs.status` map them to a
  fixed, tested set of NTSTATUS codes.
- **Out of memory** in a request is `STATUS_INSUFFICIENT_RESOURCES` for
  that request.
- **Connection tasks** catch every error at the top, log one event, and
  tear down, so one client can't take down the process.
- **Admin API** handlers answer every failure with JSON and an HTTP
  status (section 8); only a failed write closes the connection.

---

## 11. Platform notes

| Concern | Linux | macOS |
|---|---|---|
| File metadata | `statx` for birth time when available | `stat` with `st_birthtimespec` |
| Volume sizes | `statvfs` | `statfs` (Darwin layout declared in [vfs.zig](src/smb/vfs.zig)) |
| Case sensitivity | usually sensitive; the resolver falls back to a case-insensitive scan | APFS usually insensitive; the fallback rarely runs |
| Walking directories | `O_PATH` | `O_SEARCH` (`O_EXEC`; unverified on macOS 13, falling back to read-only) |
| `--run-as` lookup (`getpwnam`) | glibc: NSS; musl: `/etc/passwd` and `/etc/group` only (inferred, untested) | the system's user database |
| Port 445 | root (then `serve --run-as`) or `CAP_NET_BIND_SERVICE` | any user, at `0.0.0.0` or `[::]` only (macOS 27.2); File Sharing must be off (launchd holds 445 while it's on); `smbutil view` works only on 445 |

Build targets: macOS and Linux on x86_64 and aarch64.

---

## 12. Build and test

### Rules

* **Steps:** `zig build` makes `zsmbd`; `zig build lib` makes libsmbd for C (`libsmbd.a`, the shared library, [smbd.h](include/smbd.h)); `zig build test` runs zsmbd's and libsmbd's unit tests (separate binaries) and the C test, [test/c/smoke.c](test/c/smoke.c).
* **Type checks:** `zig build check -Dtarget=T` (`x86_64-linux-gnu`, `aarch64-linux-gnu`, and in CI `x86_64-macos`) compiles and links, without running, `zsmbd`, the zsmbd, libsmbd, and `zsmbw` test binaries, `zsmbt`, `libsmbd.a`, and `zsmbw` for T and its four guest targets.
* **Package:** [build.zig.zon](build.zig.zon)'s `.paths` is what embedders fetch; it carries [LICENSE](LICENSE) and [CaseFolding.txt](src/shared/CaseFolding.txt), kept beside [shared/fold.zig](src/shared/fold.zig), which embeds it.
* **Version:** semantic, in [build.zig.zon](build.zig.zon) only (code reads `build_options.version`; `zsmbd --version` prints it); releases get a [CHANGELOG.md](CHANGELOG.md) section and a `vX.Y.Z` tag.
* **Hardware AES:** release builds name a CPU with hardware AES (`-Dcpu`, per target in [ci.yml](.github/workflows/ci.yml)), and `serve` warns when a build has none; x86_64 Linux also gets `-compat` archives (baseline `x86_64`, software AES), as Zig's AES needs AVX.
* **Layering test:** [test/layering/](test/layering/layering.zig), in `zig build test`, holds the code to its layering and the docs to the code:
  * **Imports:** every `@import` (found by Zig's tokenizer, escapes decoded) follows section 3's arrows; named modules but `std`, `builtin`, and `build_options`, and symlinks under [src/](src/), are refused.
  * **Text:** [docs/reference.md](docs/reference.md)'s Usage block is [src/usage.txt](src/usage.txt), `help`'s text; its control requests are `control.zig`'s.
  * **Values:** [README.md](README.md)'s settings and limits tables (and its deadlines) and the reference's stated limits (each a section, term, and constant, any bullet with that term) match the constants declared in the source, read as text so a renamed constant fails too.
  * **Example:** [examples/zsmbd.conf](examples/zsmbd.conf) loads with zsmbd's own parser (a host build of `src/main.zig`, through its `docs_check`), its hashes those of the passwords its comment names.
  * **Files:** section 3's tree names every file under [src/](src/), and nothing else there; [SECURITY.md](SECURITY.md) names every `fuzz:` test, and no others.
  * **Markdown:** every document's relative links (anchors and `:LINE` dropped) lead to files.
* **Untrusted input:** mapped, with secrets, in [SECURITY.md](SECURITY.md); each new parser of it gets a fuzz target ([src/shared/fuzz.zig](src/shared/fuzz.zig)) and a row there. A fuzz target lives in one test binary: a `shared/` one in a file only [smbd.zig](src/smbd.zig) imports (like [shared/wire_fuzz.zig](src/shared/wire_fuzz.zig)); zsmbd's tests don't reach `serve`.
* **zsmbt:** `zig build torture` makes the protocol test client ([test/torture/](test/torture/README.md)); it imports only [smb/proto.zig](src/smb/proto.zig) and [shared/crypto.zig](src/shared/crypto.zig) (and through it [shared/wire.zig](src/shared/wire.zig)); its self-tests run in `zig build test`. `zsmbt --server zig-out/bin/zsmbd` tests a `zsmbd` of its own; `--target` requires `--profile` (zsmbd, samba, windows).
* **zsmbw:** `zig build clients` makes the client workload ([test/clients/](test/clients/README.md), which gives its commands and limits) for aarch64 and x86_64 macOS and Windows guests (`zig-out/clients/TARGET/`, ReleaseSafe; libc only on macOS) and the host (`zig-out/bin/zsmbw`); it imports only `std`, and its unit tests run in `zig build test`. No shell or PowerShell scripts run in a guest.
* **CI:** [.github/workflows/ci.yml](.github/workflows/ci.yml) runs Fedora, Alpine, and macOS builds and tests, type checks, fuzzing, Linux interoperability tests ([test/interop/](test/interop/README.md)), `zsmbt`, and a host built against this checkout fetched as a package ([test/package/](test/package/build.zig), [.github/package.sh](.github/package.sh)). Documentation-only branch pushes (`**.md`, `docs/**`) are skipped; tags and pull requests always build.
* **Pinning:** actions by commit, Zig by SHA-256 on every runner ([.github/zig.sh](.github/zig.sh) compares it and refuses a pin that isn't 64 lowercase hex digits), and every container image by digest; the release containers' `tar`, `gzip`, and `gcc` (which packs and smoke-tests, not builds) are the pinned image's current packages, unpinned; no checkout keeps credentials, and the token is read-only outside the release job.
* **Releases:** a `vX.Y.Z` tag builds, on each platform's own runner ([.github/dist.sh](.github/dist.sh)), a `zsmbd` archive (the server) and a `zsmbd-dev` archive (libsmbd and [smbd.h](include/smbd.h)), and publishes a GitHub Release with its [CHANGELOG.md](CHANGELOG.md) section and build provenance.
* **Release gate:** a `tag` job first refuses a tag not on `main` (`refs/remotes/origin/main`), not naming [build.zig.zon](build.zig.zon)'s version, or without a [CHANGELOG.md](CHANGELOG.md) section, so nothing builds or is attested; the version is digits and dots, compared as fixed text. The release job takes only the eight dist artifacts, exactly two archives each (16), before attesting them; `SHA256SUMS` isn't attested.

### How

- **Tests:** what each tier covers, and the commands, are in
  [DEVELOPMENT.md](DEVELOPMENT.md#test-tiers).
- **Type checks:** `zig build check` reuses the real build steps without
  running, so Linux-only paths are checked from a Mac.
- **CI:** the macOS job builds [test/package](test/package/build.zig) from
  [build.zig.zon](build.zig.zon)'s `.paths` alone
  ([.github/package.sh](.github/package.sh)), packed by `git archive` so an
  untracked file can't hide a missing one. [.github/zig.sh](.github/zig.sh)
  compares the SHA-256 itself; macOS's `sha256sum -c` passes a malformed
  line. Its form check lists the hex digits, as bash 3.2's `[a-f]` can
  match uppercase.
- **Releases:** the `tag` job names `refs/remotes/origin/main` in full,
  so a tag called `origin/main` can't stand in. Builds are ReleaseSafe on
  native runners: Fedora (glibc), Alpine (musl), Apple silicon and Intel
  macOS, plus x86_64 `-compat`. [.github/dist.sh](.github/dist.sh)
  splits each into `zsmbd-VERSION-PLATFORM` (`bin/zsmbd`, and the docs the
  README sends users to: the reference, SECURITY.md, and the example
  config) and
  `zsmbd-dev-VERSION-PLATFORM` (`lib/`, [include/smbd.h](include/smbd.h),
  the libsmbd guide), and smoke-tests them: `zsmbd --version`, and
  [smoke.c](test/c/smoke.c) by the system compiler against the packaged
  `libsmbd.a` (`zig cc` can't link the glibc-2.34 archive). Their
  Markdown's relative links go to the copies, or, for what an archive
  lacks, to the repository at the tag
  ([distlinks.zig](.github/distlinks.zig), tested in `zig build test`).
  Archives are attested (`gh attestation verify FILE --repo idiomatic/zsmbd`).
- **Floors:** glibc 2.34 is checked on RHEL 9, Ubuntu 22.04, and Debian
  12; musl builds the native target; both stay for `zsmbd-dev`'s
  embedders.
- **`-Dcpu`:** `std.crypto` picks AES at compile time; software AES
  signs about 15 times slower
  ([src/smb/README.md](src/smb/README.md#performance)). On x86_64 it
  uses AES-NI and PCLMUL only with AVX (SHA-NI with AVX2), so CPUs
  without AVX (Goldmont, Tremont) get software crypto regardless; the
  `-compat` archives run there. macOS's `x86_64_v3+aes+pclmul` fits
  every Intel Mac macOS 13 supports; aarch64 without the Crypto
  Extension needs a source build.

---

## 13. Status

Everything in sections 2 to 11 is built, except the rest of the browser
UI (section 8). Deferred work is in
[docs/reference.md](docs/reference.md#status) and
[DEVELOPMENT.md](DEVELOPMENT.md). Each result names the commit it was
taken at.

| Check | Result |
|---|---|
| Unit tests | 335 at `c1ad055` (zsmbd 113, libsmbd 189, `zsmbt` 6, `zsmbw` 11, `distlinks` 1, layering 15) plus the C test and 14 command-line runs, passing on macOS (one, root's only, skipped); zsmbd's and libsmbd's also on Fedora 45 and Alpine (aarch64), as a user and as root (inapplicable ones skipped). |
| C interface | [smoke.c](test/c/smoke.c) passes (shared library once by hand); the header compiles as C99 and C++17. x86_64 builds fail it under Rosetta; CI checks them. |
| `zsmbt` | 171 tests, passing on macOS, and on Fedora 45 and Alpine (aarch64, as a user) at `c1ad055`; 180 on macOS at `693a410`, whose `lease` suite also passes against Alpine's Samba (7, and 2 of zsmbd's own choices skipped). |
| Linux interop | [run.sh](test/interop/run.sh): 47 tests, passing on Fedora 45 and Alpine (aarch64) at `c1ad055` (eight runs in a row at `67de542`), and on Alpine at `693a410`. The kernel group's big write is direct I/O: buffered, the loopback client's dirty pages throttled the server's own writes past CIFS's 15 s send limit, about one run in three. |
| macOS | `zsmbw client` in a macOS 27.2 VM: 36 passed, signed (AES-GMAC) and then encrypted, last at `641347e`; signed at `693a410`, with read leases, where a file held open through one share saw another user's write through a second share of its folder (and kept the old contents with a build sending no breaks) (the server on macOS, APFS, the setting changed by the CLI while `serve` ran). The README's LaunchDaemon in the VM at `641347e`: running as the user on port 445 without root, refused the port while File Sharing was on (launchd held it), and raising the privacy prompt for Documents and Desktop (a denial: the share mounts, listing it fails); `serve --run-as` as root in the VM at `67de542`: the socket NAME's, the CLI reaching it, a hard-linked file served. By hand, port 4450, signing required, last at `67e0070`: `mount_smbfs` and Finder (file operations, `rsync -a`, `ditto`, `cp -c`, exclusive `flock`, delete while open, tags in `._` files, Finder duplicate, rename, and delete, large views and copies, a 0.1 s unmount) with no server errors. Again at `633ee8f`, signing required, AES-GMAC: Finder's Connect to Server and sign-in, new folder, duplicate, rename, a tag, a 200 MB server-side copy (identical), deleting six items, CHANGE_NOTIFY from another session (a root mount) showing a new file and a renamed folder, a 3,000-file list view, and eject, with no server errors. `chmod` sends nothing without Unix extensions, so the read-only attribute is Windows's to test. macOS 15: keys and signatures checked from a capture. |
| Windows 11 | `zsmbw client` in a Windows 11 VM (arm64): 35 passed, signed (AES-GMAC) and then encrypted, last at `641347e`; signed at `693a410`, with read leases, where a handle held through one share reread a write through a second share of its folder. By hand, build 26300 (arm64) in a VM, port 4450, signing, then encryption; last at `67e0070`, signing and then encryption: PowerShell file operations, server-side copy, robocopy, the read-only attribute (overwrite and delete refused), sharing violations, byte-range lock conflicts, delete while open, named streams refused, and Explorer (listing, Properties, new folder, rename, delete, and CHANGE_NOTIFY from another session) under the stricter access checks, and a password change dropping the mapped drive's session, with no server errors. Again at `633ee8f`, Explorer on a mapped drive, AES-GMAC: listing, new folder, folder rename, a 200 MB server-side copy (identical), Properties, the read-only attribute (the owner's write bit on the host), deleting a read-only file after Explorer's confirmation, CHANGE_NOTIFY from another logon session, and a 3,000-file listing, with no server errors. Not yet tried: guests, port 445, and Office-style locking. |
| Embedders | zsmbd, and Humboldt in its file system VMs. |
| Web console | The API with curl and the interop tests; the page in a browser. |
