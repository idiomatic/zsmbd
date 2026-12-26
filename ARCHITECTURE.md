# zsmbd architecture

How zsmbd is built: processes, modules, data, and security mechanisms. Behavior is [docs/reference.md](docs/reference.md)'s, which cites this document by section (§); plans are [DEVELOPMENT.md](DEVELOPMENT.md)'s. "MS-SMB2 x.y" is Microsoft's SMB2/3 specification.

## 1. Goals and constraints

| Goal | Consequence |
|---|---|
| Fewest options | Working defaults, no required file; four settings. |
| SMB 3.1.1 minimum | One key derivation, AES signing, and preauthentication integrity everywhere; no SMB1. |
| Modern clients | Signing required by default (Windows 11 24H2 refuses unsigned non-domain sessions); NTLMv2 only. |
| Linux and macOS hosts | A thin POSIX layer ([vfs.zig](src/smb/vfs.zig)) with small per-OS branches (`statx`, Darwin's `statfs`). |
| Pure Zig | No C sources or `translate-c`, only libc; MD4, RC4, AES-CCM, and the SP 800-108 KDF are written in Zig. |
| Admin web console | Its own process, editing the config file as the CLI does and reaching `serve` through the control socket. |

### Non-goals

Each has a client fallback.

- **Oplocks and most leasing:** only read-caching leases (§7.6).
- **Multichannel, RDMA, and QUIC:** one TCP connection per session.
- **DFS:** never advertised; referral FSCTLs fail.
- **Named streams and extended attributes:** only `::$DATA`; macOS clients fall back to AppleDouble (`._name`) files.
- **Kerberos and domain membership:** users are local.
- **Durable and persistent handles:** a dropped connection loses its opens.
- **Windows ACLs:** security descriptors are synthesized from share permissions.

## 2. Process overview

![Process overview: zsmbd serve, and zsmbd web and the CLI
sharing its config file and control socket](docs/images/process-overview.svg)

`serve` ([serve.zig](src/serve.zig)) starts in this order:

1. **Descriptors:** `raiseDescriptorLimit` raises the soft `RLIMIT_NOFILE` to the hard one (macOS: at most `kern.maxfilesperproc`, else `OPEN_MAX`, 10,240, which may lower a higher soft limit), as libsmbd's open limits follow it (§7.6); it warns only on failure.
2. **Listen:** binds SMB (a failure's hint from `cli.listenHint`) and starts the control socket.
3. **`--run-as NAME`** ([runas.zig](src/runas.zig)): gives NAME the socket (§8), then `initgroups`, `setgid`, and `setuid`, verified, and checks NAME can read the config file.
4. **Serve:** `Server.start` accepts in an `std.Io` task, a task per client; the main thread waits in `Server.wait`. Tasks share `store.Db` (which the SMB side reaches only through the host, §6), `server.Server`, and the thread-safe `std.Io`.

* **`zsmbd web`:** opens its own `store.Db`, starts the console (§8), prints its sign-in link, and waits for a signal.
* **Signals** ([shutdown.zig](src/shutdown.zig)): the handler only writes the signal number to a `CLOEXEC` pipe, read by `shutdown.wait`; `SA_RESETHAND` lets a second signal kill at once.
* **Stopping:** `serve` calls `Server.stop` (closing opens runs delete-on-close), then removes the control socket; `zsmbd web` calls `Admin.deinit`.
* **Other commands:** change the config file atomically and exit, so they run beside `serve`, which rereads a changed file at its next lookup (§4); they tell `serve` over the control socket (§8).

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
    crypto.zig       MD4, RC4, AES, KDF, MACs, preauth hash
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
    server.zig       Server: lifecycle, nodes, activity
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

```
main ──► cli ──┬──► web ──┬──► control ──► store
               │          └──► policy ──► store
               ├──► control
               ├──► policy
               ├──► bench
               └──► smbd (smb/) ──► shared
store ──► shared
```

* **Layering:** components ([src/](src/) folders) depend one way, transitively, as drawn: main → cli → web, control, policy, smbd, bench; web → control, policy; policy → store → shared; control → store; smbd (`smb/`) → shared only; bench → nothing.
* **Top-level files:** [serve.zig](src/serve.zig), [runas.zig](src/runas.zig), and [shutdown.zig](src/shutdown.zig) count as cli; [smbd.zig](src/smbd.zig) and [smbd_c.zig](src/smbd_c.zig) as smbd.
* **`store/`:** uses only `shared/`'s [fold.zig](src/shared/fold.zig), [trust.zig](src/shared/trust.zig), and [fuzz.zig](src/shared/fuzz.zig); its backends import [types.zig](src/store/types.zig), never the [store.zig](src/store/store.zig) facade.
* **`policy/`:** hashes with [crypto.zig](src/shared/crypto.zig) and applies [names.zig](src/store/names.zig)'s rules; [ephemeral.zig](src/policy/ephemeral.zig) reads `--share` with [textconf.zig](src/store/textconf.zig)'s tokenizer.
* **`control/`:** takes from `store/` only `Share`, `User`, `Source`, [names.zig](src/store/names.zig)'s control-character check, and `File.statOwner`; from `shared/`, `timed`, `accept`, and `fuzz`; it reaches SMB only through its `Hooks` (§8).
* **`bench/`:** uses only std (and libc's `statfs` and `sysctlbyname` on macOS), since zsmbw ([test/clients/](test/clients/README.md)) builds it as its own module, for Windows.
* **`web/`:** uses `control/`, `policy/`, and the store; never the SMB side.
* **`smb/`:** libsmbd (the `smbd` module of [build.zig](build.zig)), the only component that knows connections; shares and NT hashes come from its `Host` (§6); [server.zig](src/smb/server.zig) and [conn.zig](src/smb/conn.zig) form a cycle inside it.
* **Enforced:** by [test/layering/layering.zig](test/layering/layering.zig) (§12), which refuses other named modules, as one added in [build.zig](build.zig) would hide what it reaches.

## 4. Persistent data: `store/`

* **`store.Db`** ([store.zig](src/store/store.zig)): settings, users, and shares (`textconf.Conf`) from a file or, for `serve`, memory (`Conf.memory`; `Conf.fromText` for `--config -`), plus `serve`'s ephemeral shares.
* **Sources:** `Db.Location` records the origin, `Db.source` reports it (§8); a canonical path is `realpath`'s, or for a missing file its nearest existing directory's plus the rest.
* **Locking:** one `Io.Mutex` per call; returned strings are copied out before unlocking.
* **Names:** users match by ASCII case; shares by simple case folding (`names.sameShare`), as TREE_CONNECT does.

### Users and passwords

* **Model:** a password or none, no role; `auth.addUser`, `putPassword`, `putNoPassword`, and `deleteUser` back the CLI; `PUT /api/users` builds a `Change` (`keep`, `clear`, `set`) for `Db.putUser`.
* **NT hash:** password-equivalent, as the server recomputes the NTLMv2 proof from it; `db.ntHash` returns nothing for a user without a password, so SMB fails as for an unknown user.
* **Hashing:** server-side only (`crypto.ntHash`, into a buffer it wipes); strength isn't rated; `EchoGuard` turns terminal echo off for the prompt, and back on if SIGINT, SIGTERM, SIGQUIT, or SIGHUP ends it.
* **Wiping:** `appendSecret` and `deinitSecret` ([types.zig](src/store/types.zig)) wipe NT hashes as lists grow and when freed; an overlong password line is wiped too.

### Ephemeral shares

* **Parsing:** [policy/ephemeral.zig](src/policy/ephemeral.zig) uses the config file's tokenizer and share options and `zsmbd share`'s validators (relative paths made absolute; repeats are `DuplicateShare`).
* **Keeping:** `Db.addEphemeralShare` ([store/ephemeral.zig](src/store/ephemeral.zig)); lists mark them `ephemeral`; `putShare` and `deleteShare` refuse them (`Ephemeral`).
* **Stored name:** `NameTaken`; `serve` prints `zsmbd: --share NAME: a stored entry has that name` and exits 1.
* **`--config -`:** `main` reads stdin into one buffer (wiped, as is the reader's); the records stay in memory, out of the CLI's and console's reach.

### The config file: [`textconf.zig`](src/store/textconf.zig)

Format and rules: [docs/reference.md](docs/reference.md), Store; example: [examples/zsmbd.conf](examples/zsmbd.conf).

* **Shared grammar:** `split`, `shareOptions`, `writeShare`, `writeSet`, and `writeField` also serve the CLI and `serve --share`, so commands, lists, and `--share` read as the file's lines.
* **Fields:** `split` decodes into a scratch buffer as long as the longest line, wiped after; `parseLine` checks a record by [names.zig](src/store/names.zig); `parse` refuses a setting, user, or share given twice.
* **Edits:** `Conf.begin` re-reads the file and clones its records; `commit` renders the file around the changed clone (`render`), parses it back, writes it, then installs the parsed records; a new file gets a header.
* **Secrets:** the text is read into one buffer of the file's size (`File.changed`), rendered into one sized from each record's length (`recordLen`), and wiped when replaced; `zsmbd hash` shares `formatUserLine`.
* **Change check:** each lookup compares inode, size, and modification time through the directory held (reopened when replaced, by inode and change time: `dropReplacedDir`), and rereads a changed file.
* **Reads:** `File.changed` opens `O_NOFOLLOW | O_NONBLOCK` after a write's walk, and `fstat`s again after reading, so a file written meanwhile isn't taken by a prefix.
* **Read failures:** stamped and handled as parse errors, into `parse_error` (passed down the walk as `to`); a failed look sets `File.health` `unchecked` until one succeeds, when a file matching its stamp gets its health back unread.
* **Stale writes:** refused when the stamp changed since the read ("changed while being edited; try again"); a write takes its new stamp from its own descriptor.
* **Writes:** a temporary file renamed over the old ([textfile.zig](src/store/textfile.zig)); `File.target` walks from `/` a component at a time (`..` physical), following a link only where `trust.linksTrusted` ([trust.zig](src/shared/trust.zig)) allows.
* **Refused links:** "it goes through a symbolic link in DIR, which another user can write"; so NAME under `serve --run-as NAME` can't redirect root's writes.
* **Owners:** a file outside a trusted root-owned directory takes the directory's owner, who could swap in any file anyway.
* **Cancellation:** text-file I/O passes `error.Canceled` through.
* **Parse errors:** `FILE:LINE: rule`, reported once; changes are refused ("fix it before making changes"); fatal at startup.
* **Validators:** [names.zig](src/store/names.zig) holds the character rules for `parseLine` and [auth.zig](src/policy/auth.zig), so hand edits and changes agree; it's in `store/`, which can't import `policy/`.
* **Limit:** the store keeps one problem message (`Db.problem`, which the console reports); another failed request in between can replace it.

## 5. Configuration and validation: [`policy/auth.zig`](src/policy/auth.zig)

The one place configuration input is checked, for the CLI and web API alike; both report with `auth.describe`.

* **Settings:** `auth.settings` lists them with defaults; `normalizeSetting` rejects unknown keys and canonicalizes booleans; `serverSettings` checks all four for `Server.setConfig`, logging a bad one, so `serve` won't start and a reload keeps the old.
* **Names:** the config file quotes a field with spaces, so a name may start or end with one.
* **Share paths:** absolute, and an existing directory when added or changed; TREE_CONNECT checks again (§7.5).
* **Unknown users:** checked against a stand-in hash, so timing hides which names exist.
* **Pacing:** `Server.logonWait` takes the slot `Server.logon_delay` (500 ms) after the host's previous one; a failure answers at its slot; a success returns it (`logonRelease`).
* **Past the deadline:** a slot past the sign-in deadline isn't taken nor its proof checked, so a flood checks no more guesses than slots allow (a prompt answer would mark a correct guess).
* **Slot table:** `logon_slots` holds 1,024 hosts (`max_connections`); beyond, a failure waits 500 ms on its own connection.

## 6. Shared server state: [`smb/server.zig`](src/smb/server.zig)

`server.Server` is the one object every SMB task and the host (zsmbd's hooks in [serve.zig](src/serve.zig)) reach.

| Field | Purpose |
|---|---|
| `host` | Shares, NT hashes, log (below). |
| `group`, `stopping`, `stopped` | Tasks and `stop`'s state. |
| `cfg` | Settings, replaced by `setConfig` (§7.4). |
| `files`, `file_limit` | Opens of every connection, in-progress ones included (`takeFile`, `putFile`), and their cap. |
| `guid`, `start_ms` | For NEGOTIATE. |
| `conns` | Live connections, for activity, kicking, and notification. |
| `nodes` | Open-file table keyed by `(st_dev, st_ino)` (below). |
| `watch` | A row per valid session or tree, for activity and reconciling (§8). |
| `events` | Ring of the last 512 events, fixed-size so logging never allocates under the lock. |
| `stats` | Atomic counters: connections, bytes, data read and written, requests, logon failures. |
| `logon_slots` | Logon pacing (§5). |
| `user_epoch` | Bumped by `reconcileUser` (§8). |
| `roots` | Held share roots (`holdRoot`, §7.7). |
| `renames` | Bumped by each directory rename (§7.6). |
| `linked_files` | Which files with other hard links opens refuse (§7.7). |
| `digest_key` | Key for `hashDigest` (§8). |

### Embedding: the host and the lifecycle

Guide: [src/smb/README.md](src/smb/README.md).

* **`Host`** ([host.zig](src/smb/host.zig)): a context and three functions, called from any task: `listShares` (each TREE_CONNECT, srvsvc listing, and `reconcileShare`, so libsmbd keeps no configuration), `ntHash` (null for no password or user), and `log`.
* **Settings and activity:** settings are pushed (`Server.init`, `setConfig`, returning the dropped count); activity is pulled (`Server.activity`, an arena snapshot, serialized by `smbd.writeActivityJson`; `countersNow` alone).
* **zsmbd's host:** `storeHost` in [serve.zig](src/serve.zig) adapts `store.Db` (errors become `error.HostFailed`, events `std.log`), with `Config` from `auth.serverSettings`; policy warnings stay in [serve.zig](src/serve.zig).
* **`start`, `adopt`:** the accept loop and each `conn.serve` run in `group`, registered and spawned under one lock, so `stop` refuses or waits; a started server must not move.
* **`stop`:** sets `stopping` (`adopt` then returns `error.Stopped`), shuts every socket (one accepted as the cancel began too), and cancels the group, so blocked calls fail into teardown; `Group.cancel` returns once every task has, so `deinit` may free the server.
* **`Io`:** must support concurrency (`std.Io.Threaded`, whose cancellation signals blocking calls).

### The C interface: [`smbd_c.zig`](src/smbd_c.zig) and [`include/smbd.h`](include/smbd.h)

Thin functions over `smbd.Server`; [test/c/smoke.c](test/c/smoke.c) is the executable specification.

* **Objects:** `smbd_new` heap-allocates a `Handle` (the `Server`, the C host, up to four `smbd_listen` listeners); `smbd_free` tears it down.
* **Host:** `smbd_shares_add` copies each share; `nt_hash` fills 16 bytes (copy wiped); a name over 256 bytes or with a NUL is no user; log lines go through NUL-terminated stack buffers.
* **Errors:** negative `SMBD_E*` codes, NULL from constructors; only pointers are checked.
* **Settings:** `smbd_config_init` fills defaults; `smbd_set_config` returns drops (>= 0) or an error.
* **One `Io`:** a refcounted `std.Io.Threaded` (spin lock); its SIGIO and SIGPIPE handlers restore in order.
* **Memory:** `std.heap.c_allocator`; free JSON with `smbd_free_string`.
* **`smbd_adopt_fd`:** peer from `getpeername` (Unix sockets as loopback), under the connection limits.
* **Stopping:** idempotent; a later `smbd_listen` is `SMBD_ESTOPPED`.
* **Also:** `smbd_version`, `smbd_hardware_aes`; the shared library is `libsmbd.X.Y.Z.dylib`, from [build.zig.zon](build.zig.zon).

### Open-file nodes

POSIX lacks share modes, delete-pending, and byte-range locks across a file's opens, so the server keeps a `Node` per object with an open handle.

* **Identity:** keyed by device and inode, so every path to a file (case variants, hard links, symlinks, other shares, bind mounts) shares a node, which holds only what opens share, no path.
* **Paths:** each `Open` keeps `rel_path`, `path` (host path, symlinks resolved), and `link` when its own name is a symlink; `namePath` (the link, else `path`) is what delete and rename act on.
* **Path access:** a rename on any connection may rewrite an open's paths, so once registered they're accessed under the server lock (`openPath`, `relPath`, `isRoot`, `attrsOf`).
* **Share modes:** CREATE checks access and share access against every open on the node; a conflict is `STATUS_SHARING_VIOLATION`.
* **Delete-pending:** sets `delete_path` to the asking open's `namePath`, so one hard link's delete removes no other; new opens get `STATUS_DELETE_PENDING`; a refused open changes nothing.
* **Removal:** the last close runs `removeEntry` (`unlink`, or `rmdir`, falling back to `unlink` on `ENOTDIR`), walking to the name (`walkDoomed`) before the lock, which covers only `unlinkat`, or after it if the name changed (`removeName`).
* **Hand-over:** a delete-on-close handle closing while others remain hands its path to the node (`handOver`), needing no allocation.
* **Locks:** `(offset, length, exclusive, owner)`; overlap compares inclusive last bytes, so a range ending at 2^64 − 1 conflicts; `max_node_locks` caps a file, as checks scan under the lock.
* **Leases:** a `Lease` per connection and key, held by the opens naming it (`Open.lease_key`), with read caching, epoch, and ParentLeaseKey; `releaseLease` drops it with its last open; `max_node_leases` (8) caps a connection's on a file.
* **Lifetime:** created on first open, freed by `dropNodeIfUnused` at the last close; node operations hold the server lock, but for the atomic counts `reads` and `changing` (§7.6).

### Change notification

* **Trigger:** a create, delete, rename, or close of a handle that wrote calls `dirChanged`, which refs every connection under the lock, unlocks, and calls each one's `completeNotifies` for notifies on that directory (or above, with watch-tree).
* **Matching:** simple case folding (`vfs.eqlFold`, `underFold`), since paths keep each client's spelling; on a case-sensitive file system a mismatch costs only a re-list.
* **Renames:** `dirRenamed` takes the IDs of directory opens whose path moved, and each connection's `renameNotifies` repoints their notifies.
* **Delivery:** a connection writes its own completions; others go to the watcher's `outbox`, written by one `drainOutbox` task per watcher, so a client that stops reading blocks only that task.
* **Lease breaks:** `postBreak` queues them in `Conn.breaks` for the same task, even to the connection that caused them; past `max_breaks` (1,024), or without memory, the holder is shut down instead.
* **Few waiting:** each queued break needs a read lease granted since the last, by a CREATE whose reply shares the stuck socket.
* **Break order:** `takeLease` calls `holdBreaks` (`breaks_held`) before granting, and the sender skips breaks until `releaseHeld`, after the frame's reply is written, so no break overtakes its grant.
* **Status:** completions report `STATUS_NOTIFY_ENUM_DIR` ("re-list"), which every client accepts; changes made directly on the host go unseen.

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

* **Codec** ([wire.zig](src/shared/wire.zig)): bounds-checked reads (`wire.slice` returns `error.Malformed`), a little-endian output buffer with reserve-then-patch offsets, and UTF-8 ⇄ UTF-16LE (bad sequences become U+FFFD).

### 7.2 Connection handler ([`conn.zig`](src/smb/conn.zig))

* **`Negotiated`:** dialect (none, SMB1's wildcard, or 3.1.1), cipher, promised signing rule, and preauthentication hash.
* **`Session`:** auth state, user, NTLM exchange, `protect` (none, sign, or seal), keys, preauthentication hash, and trees.
* **`Tree`:** resolved root and its device, read-only, and `IPC$` flags.
* **`Open`:** descriptor, node, paths, access, create options, enumeration cursor, RPC pipe, and `modified` (a write of a byte or more, a truncation, a copy chunk that wrote, or an overwrite; CLOSE reports it).
* **`Notify`:** a pending CHANGE_NOTIFY with a copy of its session's `Protection`, so another thread can complete it.
* **`Conn`:** `id`, `stream` (shut by `Server.kick` and `stop`), a reference count (§9), the open table (`files.Opens`), the notify queue, and `writeFrame` (sign, seal, frame, and write under the write mutex).
* **Loop:** `serve`, `handleFrame`, and `processChain` handle framing, chains, credits, ECHO, LOGOFF, TREE_DISCONNECT, and CANCEL, and dispatch to [files.zig](src/smb/files.zig) and [handshake.zig](src/smb/handshake.zig).
* **Order:** anything before NEGOTIATE, or a second or compounded NEGOTIATE, closes the connection.
* **Limits:** `Server.max_connections` and `max_host_connections` (by `HostKey`) close excess connections; a frame buffer grows only as payload arrives; a pending session keeps 1 KiB each of NTLM NEGOTIATE and mechTypes for the MICs.
* **Deadlines:** by `Server.signin_timeout` a connection needs `mayIdle` (a keyed session, or an anonymous tree on a share other than `IPC$`); with no session, frames must start within `io_timeout`; each must finish by `frameDeadline`.
* **Write watchdog** ([timed.zig](src/shared/timed.zig)): `std.Io` sends the rest of a write in one blocking call once there's room, so a write over `max_unwatched_write` starts a task that shuts the socket at the deadline.
* **Small writes:** fit BSD's 2,048-byte send low-water mark (Linux's inferred) once `poll` reports room; a write timeout also ends the connection's read; the console and control socket share this writer.
* **No delay:** `Server.adopt` sets `TCP_NODELAY`, as Samba does, so a reply written behind an unacknowledged small one doesn't wait out the client's delayed ACK (about 40 ms, [DEVELOPMENT.md](DEVELOPMENT.md) P6); a socket that isn't TCP refuses it, harmlessly.[^samba-nodelay]
* **Limit:** the watchdog's, in [docs/reference.md](docs/reference.md), Resource limits.

**Signing and sealing:**

* **Verify:** signing sessions' requests, and any flagged signed, need a valid signature (`signatureValid`, constant-time; keyless sessions never verify), else `STATUS_ACCESS_DENIED`.
* **Sign replies:** on signing sessions, to signed requests, and for the final SESSION_SETUP and LOGOFF, never interims; each `Signer` is a copy, as the request may end the session; an error reply uses the session the chain had found.
* **Transform frames** (`transformSession`, `unseal`): need a keyed session, `OriginalMessageSize` equal to the payload, the AES flag, a negotiated cipher, and one session inside, else the connection closes.
* **Sealed chains:** skip signature checks; answered sealed with a key copy (`Reply.seal`), even after logoff.
* **Plain on encrypting sessions:** `STATUS_ACCESS_DENIED`, signed; a plain CANCEL is ignored.
* **CANCEL:** finds its target by async or message ID on the connection, whatever session it names (MS-SMB2 3.3.5.16); a plain one can't end a sealed notify.
* **Limit:** unsigned CANCEL, in [docs/reference.md](docs/reference.md), Protocol.
* **Early errors** (a related first request, an inherited failure, a low credit charge, the chain or copy limit): signed when the request verifies under its named session, or the chain's (`earlySigner`, MS-SMB2 3.3.4.1.1).

**Frames and chains:**

* **Per frame:** reject a length over `max_io_size + 64 KiB`; unseal, or answer SMB1's upgrade (§7.3); walk the chain (`walkChain`); link and sign (`linkAndSign`), seal, and write; `recycle` frees a reply buffer past `max_kept_reply` (64 KiB).
* **Copy budget** (`max_frame_copy`, `copyBytes`): caps a frame's copy-chunk bytes, as a copy chunk's credit charge counts only its IOCTL's sizes (MS-SMB2 3.3.5.2.5).
* **Credits** (`Credits`): grants what is asked (at least one), at most 8192 IDs outstanding; a request spends `max(CreditCharge, 1)`; a reused or out-of-window ID closes the connection; under one per 64 KiB is `STATUS_INVALID_PARAMETER`; CANCEL spends none.
* **Compound replies:** one 16 MiB frame, so once within a maximal response of it the rest fail `STATUS_INSUFFICIENT_RESOURCES`, as on Windows; messages are 8-byte aligned; responses are padded to 8, linked, then each signed; a request failing midway answers with its error alone.
* **Related requests:** invalid first; inherit session, tree, file ID, and failure, except a CLOSE of the chain's CREATE's handle, which closes it with its own status, as Samba does (Linux never closes it again; macOS would retry).
* **Asynchronous:** only CHANGE_NOTIFY, on a handle that can list the directory; its interim `STATUS_PENDING` goes out with its frame, holding a completion until then; one requested encrypted completes sealed.
* **Ending notifies:** CANCEL, CLOSE, disconnect, logoff, or teardown answers `STATUS_CANCELLED` or `STATUS_NOTIFY_CLEANUP`.

### 7.3 NEGOTIATE

* **Offer:** 3.1.1 only (else `STATUS_NOT_SUPPORTED`); only `large_mtu`; 4 MiB sizes; NTLMSSP only, with the `not_defined_in_RFC4178@please_ignore` hint Windows expects.
* **Preauth integrity** (`parseContexts`): exactly one (else `STATUS_INVALID_PARAMETER`), with SHA-512 (else `STATUS_SMB_NO_PREAUTH_INTEGRITY_HASH_OVERLAP`); a random 32-byte salt; the hash, continued per session, is its KDF context.
* **Encryption:** AES-128-GCM, else -CCM (no 256-bit); none in common names cipher 0, and the session is refused under `encrypt`.
* **Signing:** `pickSigning` takes the client's first of GMAC and CMAC, answered in a SIGNING context; `Negotiated.sign_alg` goes to `Session.sign_alg`, `Signer`, and `SignKey`.
* **Others:** compression, RDMA, transport, and netname are ignored; a repeated encryption, signing, compression, or RDMA context is `STATUS_INVALID_PARAMETER`.
* **SMB1 upgrade:** a first-frame SMB1 NEGOTIATE offering `SMB 2.???` gets an SMB2 response for `0x02FF` with one credit; the client's SMB2 NEGOTIATE then uses message ID 1; other SMB1 closes.
* **Validate negotiate:** `FSCTL_VALIDATE_NEGOTIATE_INFO` drops the connection (MS-SMB2 3.3.5.15.12).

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

* **NTLM** ([ntlm.zig](src/smb/auth/ntlm.zig)): `ntlm.Server.challengeFor` makes the challenge (NetBIOS and DNS names, a timestamp); `ntlm.authenticate` checks the NTLMv2 response against the NT hash and derives the keys.
* **[spnego.zig](src/smb/auth/spnego.zig):** takes wrapped or raw NTLMSSP, records `mechTypes` for the mechListMIC, and builds `NegTokenResp`s.
* **Checks:** an NT response shorter than an NTLMv2 blob is `STATUS_LOGON_FAILURE`; a MIC flagged in `MsvAvFlags` must verify; a key-exchange key (sign or seal only) must be 16 bytes, RC4-decrypted with the base key.
* **Domain:** the proof is tried against the domain as sent, upper-cased, and empty, in constant time.
* **Failures:** counted in `logon_failures`, logged, answered vaguely after pacing (§5); the session is removed.
* **Wiping:** session key copies, RC4 states, MIC keys, and reply key copies.
* **`handshake.sessionSetup`:** session ID 0 starts a session whose preauth hash continues the connection's, extended by each request and `MORE_PROCESSING_REQUIRED`; keys follow the final request; it must be alone in its frame (else `STATUS_INVALID_PARAMETER`).
* **Tokens:** an empty one gets `NegTokenInit`, another mechanism's a `NegTokenResp` naming NTLMSSP; a client mechListMIC must verify; the final response carries the server's, signed unless anonymous.
* **Not supported:** binding and reauthentication (`STATUS_REQUEST_NOT_ACCEPTED`); `PreviousSessionId`.

`crypto.kdf` (MS-SMB2 3.1.4.2; HMAC-SHA256 counter mode, 128-bit output, the preauth hash as context) derives:

| Key | Label |
|---|---|
| Signing | `SMBSigningKey` |
| Server → client encryption | `SMBS2CCipherKey` |
| Client → server decryption | `SMBC2SCipherKey` |

* **Signing:** `crypto.cmacSigZeroed` or `gmacSigZeroed` (GCM's tag over the message, from `std`'s AES and GHASH), hashing the Signature field as zeros without a copy; the GMAC nonce (`conn.gmacNonce`, MS-SMB2 3.1.4.1) is the message ID, then 32 bits: bit 0 for server messages, bit 1 for CANCEL.
* **Encryption:** `crypto.ccmEncrypt` (in Zig; `std` lacks SMB's 11-byte nonce) or `gcmEncrypt`, a random nonce each; the associated data is the transform header from the nonce on.
* **Preauth chain:** `crypto.preauthExtend`.
* **`signing_required`:** sets NEGOTIATE's security mode and rejects unsigned requests on authenticated sessions; a client whose SESSION_SETUP requires signing gets a signing session too.
* **`encrypt`:** sets `SMB2_SESSION_FLAG_ENCRYPT_DATA` on every session; it's read live.
* **Rule per handshake:** NEGOTIATE records its rule under the server lock (`negotiateSigning`), so a concurrent `setConfig` comes first or finds the connection; SESSION_SETUP uses `Negotiated.signing_required`.
* **Tightening:** `setConfig` drops connections by `staleOnSettings`; `admitSession` refuses an unsealed logon (`STATUS_ACCESS_DENIED`) if `encrypt` was turned on meanwhile.
* **`setConfig` result:** the number dropped; `OutOfMemory` only copying the settings (then not applied) or listing connections to drop (applied anyway).

### 7.5 TREE_CONNECT

* **Lookup:** the server part of `\\server\share` isn't checked; `IPC$` is synthesized (`ipcTarget`); others are found at each connect (`shareTarget`, `findShare`: as spelled, else folded), so edits reach new connections.
* **Root:** `vfs.shareRoot` resolves it as realpath(3) does, but from `/` a component at a time, following a link (at most 40) only where `trust.linksTrusted` allows, with the server's effective user as its own.
* **Nested roots:** nor at or beneath another share's root, resolved first, the same way; a swapped root would be served with the server's privileges.
* **Refused root:** `STATUS_BAD_NETWORK_NAME`, logging "share NAME: path P unavailable: it goes through a symbolic link that another user, or another share's client, could have put there".
* **Anonymous:** reaches `IPC$`, and `guest_ok` shares only when neither its NEGOTIATE's rule nor the live setting requires signing (else `STATUS_ACCESS_DENIED`).
* **Access:** maximal access is all rights, or read and execute for read-only shares and `IPC$`; shares get `no_caching`, and `encrypt_data` when required; `max_trees` caps a session.

### 7.6 File operations: [`files.zig`](src/smb/files.zig)

* **Call:** after session, tree, and signature checks, `dispatch(ctx, cmd, msg, out)`: `ctx` holds connection, session, tree, and the related file ID; `msg` is the whole message; `out` holds the response header.
* **Reply:** a `Reply`: status, CREATE's file ID (for related requests), a `Notify` to queue on `STATUS_PENDING`, and whether to drop the connection.
* **File IDs:** all ones means the related request's file; one unknown, or another session's or tree's, is `STATUS_FILE_CLOSED`.
* **Closing:** `closeOpen`, `closeTreeOpens`, `closeSessionOpens`, and `closeEveryOpen` release node entry and locks, run a pending delete, close the descriptor, end notifies, and report a change if `modified`; the last three close in one pass (`closeIf`).

Limits (values in [docs/reference.md](docs/reference.md), Resource limits) refuse with `STATUS_INSUFFICIENT_RESOURCES`:

| Limit | Where |
|---|---|
| Opens per connection | `fileLimitFor`, capped by `max_files` |
| Opens server-wide | `Server.takeFile` |
| Pipe opens per connection | `max_pipes` |
| Lock elements per LOCK | `max_lock_elements` |
| Locks per open | `max_open_locks` |
| Locks per file | `max_node_locks` |

* **Descriptors:** the soft `RLIMIT_NOFILE` is read at the first open (per connection, and once server-wide); `descriptor_reserve` (64) covers listeners, the host's, and brief ones, so `accept` keeps working; an embedder raises the limit before the first open.
* **Limit:** renames through a path no other open shares ([docs/reference.md](docs/reference.md), Files).
* **Limit:** a lock check and the I/O it allows take the server lock separately, so a lock taken between doesn't stop it; locks are advisory to the host anyway (`lockConflict`).
* **Limit:** a file a failed CREATE made stays if its `stat` just after failed, as it can't be identified safely.
* **Limit:** a directory can't be renamed while anything beneath it is open, in any spelling.
* **Limit:** an attribute change (times, read-only) through a symlink's descriptor-less handle goes to the target.

**CREATE:**

* **Planning:** parses (`CreateRequest`), normalizes and resolves the name, and plans disposition and directory options (`plan`).
* **`grant`:** combines the request, `MAXIMUM_ALLOWED`, the tree maximum, and the read-only attribute, which makes `MAXIMUM_ALLOWED` and `MxAc` (`maximumAccess`) drop write data, append data, and delete child but keep `DELETE` (MS-FSA 2.1.5.1.2.1).
* **Opening:** `newOpen` allocates the handle first; `attachFile` opens the file (`openHost`) and registers it, checking share modes and delete-pending in one locked step, so racing opens can't both pass; truncation comes after.
* **No FIFO:** `vfs.openAt` opens nonblocking, refuses non-regular files, and clears `O_NONBLOCK`, so a swapped-in FIFO can't block; the kind must match the plan.
* **Failure:** delete-on-close is set after the last step that can fail; a failed CREATE removes what it made (`unmake`) unless it's no longer the same file or another handle has it.
* **No descriptor:** an open with no read or write rights (`fd_rights`) of a file the host won't open works from its path; such an attribute-only OVERWRITE is `STATUS_ACCESS_DENIED`.
* **Contexts:** only `MxAc`, `QFid`, and `RqLs` are answered, the rest ignored ("not granted"); metadata comes from `vfs.Info`; on `IPC$`, CREATE opens the `srvsvc` pipe.

**Leases:**

* **Grant:** `takeLease`, once the open is registered, finds or adds the node's entry for its connection and key (past `max_node_leases`, state 0) and grants read caching when asked, with no byte-range locks and `Node.changing` 0.
* **Counts:** `Node.reads` counts entries with read caching; V2 epochs count each grant and break.
* **`beginChange`:** before WRITE, end of file, allocation, copy chunks, and an overwriting CREATE, counts the change in `changing`; if `reads` isn't 0, clears other entries' read caching under the lock (`Breaks.collect`) and posts their breaks unlocked.
* **`endChange`:** uncounts the change once done, so no lease granted in between caches the old data.
* **No lock:** the counts are sequentially consistent: a grant (`countRead`, under the lock) counts `reads`, then checks `changing`, a change the reverse, so one sees the other, and a change to an uncached file takes no lock.
* **LOCK:** collects its breaks under the hold that adds the locks, once all are in, and posts them after.

**Other commands:**

* **READ and WRITE:** `pread`/`pwrite`, up to 4 MiB, uncached, after a byte-range lock check; offset all-ones appends; other handles' exclusive locks block both, shared locks block writes, the owner's too.
* **Writeback:** a write-through WRITE `fsync`s; another starts writeback (`vfs.startWriteback`, Linux's `sync_file_range`; a no-op elsewhere), ignoring its failure.
* **LOCK:** all or nothing; needs `FILE_READ_DATA` or `FILE_WRITE_DATA`, as Windows's I/O manager does (else `STATUS_ACCESS_DENIED`, MS-SMB2 3.3.5.14); a request past a limit is refused whole.
* **Unlock and range:** an unlock must match a lock of the handle exactly (else `STATUS_RANGE_NOT_LOCKED`); a range past 2^64 − 1 is `STATUS_INVALID_LOCK_RANGE`, checked for every element first (MS-FSA 2.1.5.8, 2.1.5.9).
* **QUERY_DIRECTORY:** needs `FILE_LIST_DIRECTORY`; snapshots names on the first call or `restart_scans`; filters with `vfs.wildcardMatch` (DOS wildcards `<`, `>`, `"` too); synthesizes `.` and `..` (the root's is the root); omits symlinks leaving the share.
* **Directory classes:** directory, full, both, ID-both, ID-full, names.
* **QUERY_INFO:** file classes basic, standard, internal, EA, access, position, mode, alignment, all, network open, attribute tag, stream, and normalized name; basic, all, network open, and attribute tag need `FILE_READ_ATTRIBUTES`.
* **More classes:** file system (`vfs.volInfo`): volume, size, full size, device, attribute, sector size; a synthesized security descriptor granting Everyone the tree's access.
* **Short buffers:** short of the fixed part is `STATUS_INFO_LENGTH_MISMATCH`; variable-size classes get what fits and `STATUS_BUFFER_OVERFLOW`.
* **SET_INFO:** times, size (end of file, allocation), disposition, rename, read-only (the owner write bit); security descriptors accepted and ignored; the share root can't be renamed or deleted.
* **Rename targets:** named from the share root (nonzero `RootDirectory` is `STATUS_INVALID_PARAMETER`); a directory or open target is refused (`Replaced`), as is a directory with anything open or pending delete beneath it.
* **Rename walks:** both names are walked before the lock (`entryOf`), which covers only checks and `renameat`; a bump of `Server.renames` between means walking again.
* **Same file:** a case-only rename only if the names fold equal; another name of it (hard link, symlink) is `STATUS_OBJECT_NAME_COLLISION`, or `STATUS_ACCESS_DENIED` with replace-if-exists.
* **Case-only renames:** Linux's rename(2) between two spellings on a case-insensitive file system does nothing, so one goes through `.zsmbd-rename-` and 64 random bits in hex (`vfs.renameNewEntry`), `case_rename_tries` (8) times, then `STATUS_OBJECT_NAME_COLLISION`.
* **Handles follow:** opens whose `path` or `link` is the old name, in trees holding the new path, are updated (`Moves`, allocated first): exact matches always, other spellings if the old name is gone after (`vfs.absent`).
* **Deletes:** a non-empty directory is `STATUS_DIRECTORY_NOT_EMPTY`; a descriptor-less handle lists it by path, and one the host won't list can't be marked (`STATUS_ACCESS_DENIED`).
* **IOCTL:** validate-negotiate-info, pipe transceive, server-side copy (`FSCTL_SRV_COPYCHUNK`, `FSCTL_SRV_COPYCHUNK_WRITE`, `FSCTL_SRV_REQUEST_RESUME_KEY`), and set-sparse (no-op); others get `STATUS_NOT_SUPPORTED` or `STATUS_FS_DRIVER_REQUIRED`.
* **Copy access:** the source needs read, the target write, and read too for `FSCTL_SRV_COPYCHUNK`.

### 7.7 File system confinement: [`vfs.zig`](src/smb/vfs.zig)

The most security-sensitive code; behavior is [docs/reference.md](docs/reference.md), Files.

* **`normalize`:** makes the client's path `/`-separated and relative: strips a trailing `::$DATA`, drops empty and `.` components, and rejects `..`, `:`, control characters, and other Windows-illegal characters.
* **`resolve`:** walks it beneath the share root a component at a time, so a directory swapped for a symlink can't lead outside.
* **Root:** opened at TREE_CONNECT from `/` following nothing (`openStrict`) and held (`Server.holdRoot`): a descriptor per device, inode, and path, shared by its trees and closed with the last (`releaseRoot`).
* **Root use:** `resolveAt` borrows it; a result for the root itself gets a copy (`dupFd`); a replaced root has another device and inode, so a later TREE_CONNECT doesn't share the old.
* **Directories:** opened only to walk through: `openat(O_NOFOLLOW | O_DIRECTORY)` with `O_PATH` (Linux) or `O_SEARCH` (`O_EXEC`, macOS; read-only where that's `EINVAL`), needing only search permission.
* **Case:** a component missing by `fstatat(AT_SYMLINK_NOFOLLOW)` is sought by folding, except on a macOS volume ignoring case (`vfs.foldsCase`), where the miss covered every spelling; Linux casefold directories are still listed.
* **Stored names:** on macOS each component found takes its on-disk name (`storedName`: `getattrlistat`, `ATTR_CMN_NAME`), so each file has one host path; `shareRoot` does the same.
* **Limit:** Linux casefolding directories keep the client's spelling ([docs/reference.md](docs/reference.md), Files).
* **Symlinks:** read by zsmbd (`readlinkat`) and resolved against the link's physical directory (`linkTarget`): a leading `..` lexically, a later one physically (`Walk.up`), as the kernel does.
* **Following:** only within the root, walking again from its descriptor; else access denied, even for a missing target; past `max_links` (40), or dangling, is absent.
* **Final symlinks:** the open records `link` (§6); `markDelete` skips the read-only and not-empty checks; a replacing rename replaces a link at the destination, not its target.
* **Missing:** an intermediate component is `STATUS_OBJECT_PATH_NOT_FOUND`; a final one "does not exist yet", for CREATE.
* **Result:** `Resolved` keeps the final entry's directory descriptor and name, through which CREATE opens or makes it (`openat`, `mkdirat`).
* **Stored paths** (`Open.path`, `Open.link`, `Node.delete_path`): physical; each use re-walks from `/` following nothing (`entryOf`) and acts through the parent's descriptor, so a swapped-in symlink is `STATUS_ACCESS_DENIED`.
* **Descriptor-less changes:** `chmodPath` uses `fchmodat(AT_SYMLINK_NOFOLLOW)` (`fchmodat2`, Linux 6.6, or `/proc`), else access denied; renames use `renameat2` or `renameatx_np`.
* **No `openat2`:** `RESOLVE_BENEATH` refuses absolute in-share links, can't fold case or report the physical path, and needs Linux 5.6.
* **Cost:** per directory, an `lstat`, an `openat`, and a `close` (and `getattrlistat` on macOS); the held root saves its own.
* **Limit:** absolute link targets must spell the root canonically, compared as text ([docs/reference.md](docs/reference.md), Files).
* **Limit:** descriptors follow files moved out of the share ([docs/reference.md](docs/reference.md), Files).
* **Limit:** simple case folding versus NTFS's upcase table ([docs/reference.md](docs/reference.md), Files); the Ångström sign and `å` also differ.
* **Syscalls:** errno-to-error wrappers through `sys`, retrying `EINTR` but for `close` (Linux completes an interrupted close; a retry could close another thread's descriptor); `status` maps errors to NTSTATUS; `listDir` reports a `readdir` error.
* **Limit:** these bypass `std.Io` ([docs/reference.md](docs/reference.md), Files).
* **Times:** [proto.zig](src/smb/proto.zig) converts Unix and NT times (100 ns since 1601), saturating out-of-range ones.
* **Attributes:** directory, read-only (no owner write bit), hidden (leading dot), and archive or normal.
* **File IDs:** the inode on the root's device; on a mount inside the share, a fixed hash of device and inode with the top bit set, as a child ZFS dataset's root has its parent's inode; `QFid` adds the root's device as volume ID.
* **Cross-device renames:** `STATUS_NOT_SAME_DEVICE`, so clients copy.
* **Why hard links:** a local user who can write a shared directory can link in any file on the volume (macOS asks no permission; Linux only with `fs.protected_hardlinks`).
* **Hard links:** `Server.linkedFiles` (from `geteuid()` at each open, unless a test sets `linked_files`); `attachFile` checks the descriptor's and directory's `fstat` before truncating or anything else.
* **Limit:** in-share hard links too, where refused ([docs/reference.md](docs/reference.md), Files).

### 7.8 Share browsing: [`rpc.zig`](src/smb/rpc.zig)

* **Pipe:** `rpc.Pipe`, a byte-stream state machine on `IPC$`'s `srvsvc`: WRITE (or the transceive IOCTL) feeds bytes, complete PDUs are processed, READ drains responses; the caller passes the share list per call.
* **Calls:** BIND and ALTER_CONTEXT (bind-time feature negotiation acknowledged), fragment reassembly, `NetrShareEnum` (levels 0, 1), and `NetrShareGetInfo`; anything else is an RPC fault; a request before a bind is refused.
* **Bounds:** one-pass parsing; past 256 KiB of unread responses, further requests are refused and the rest dropped, so floods of tiny PDUs cost neither quadratic copying nor unbounded memory.
* **Other pipes:** `lsarpc`, `samr`, and `wkssvc` get `STATUS_OBJECT_NAME_NOT_FOUND` at CREATE.

## 8. Admin web server: [`web/server.zig`](src/web/server.zig)

Routes, bodies, codes, sign-in, and limits: [docs/reference.md](docs/reference.md), Web console.

### Serving

* **Lifecycle:** `webCmd` ([cli.zig](src/cli.zig)) runs until a signal (§2); `Admin.start` runs an accept loop task, each connection a task in an `Io.Group` running `std.http.Server` with keep-alive; `Admin.stop` cancels the loop, then the group.
* **Accept loops** ([accept.zig](src/shared/accept.zig), shared with the control socket): stop on `Canceled` or `SocketNotListening`, wait 100 ms when out of descriptors or memory or the network is down, retry anything else.
* **Limits:** `max_conns` and `max_host_conns` (by IPv4 address, mapped included, or IPv6 /64); [timed.zig](src/shared/timed.zig) applies `Admin.request_timeout` to each request's wait, head, and body, and each response write.
* **Requests:** each gets an arena; failures carry the CLI's messages; an unreadable or refused body closes the connection; a catch-all in `handle` answers unknown routes.
* **Page:** embedded, served with `Referrer-Policy: no-referrer` and `page_csp`, whose `script-src` names the one inline script by `script_hash`, a compile-time SHA-256 (the build fails unless there's exactly one `<script>`).
* **CSP:** also inline styles, `data:` images, same-origin `fetch`, and no framing.
* **Limit:** the per-host cap does nothing on loopback ([docs/reference.md](docs/reference.md), Web console).

### Security model

* **Sign-in token:** printed as a link to stderr (not the log), never reprinted; the fragment is never sent, so it stays out of logs and `Referer`; the page then removes it.
* **Sessions:** `POST /api/login` compares the token in constant time and returns a random 256-bit session; the page keeps it in `sessionStorage` (`zsmbd-session`: per tab and origin, so per port).
* **Bearer only:** the only credential the server reads (`bearerToken`), so nothing a browser sends on its own signs in; nor does a browser add it or `X-Zsmbd` cross-origin without a CORS preflight, never granted.
* **DNS rebinding:** the addresses that make a `Host` loopback also decide whether the bind is.
* **Transport:** a non-loopback bind logs a warning; it belongs behind a TLS proxy or SSH tunnel.

### JSON API

* **Users:** GET lists `name` and `has_password`; a PUT with both `password` and `no_password` is refused.
* **Settings:** GET gives every setting with its default and help text.

### Reaching `serve`

The console changes the config file through its own `store.Db`, then tells `serve` over the control socket, as the CLI does; it never imports `smb/`.

* **Changes:** `share NAME`, `user NAME`, or, after `Db.setSettings`, `settings`; `ok N` becomes `disconnected` (`Admin.Told`); `err`, or no telling, adds `"warning":"The change is saved, but …"`.
* **Lists:** from `list shares` and `list users` (`control.parseShareLine`, `parseUserLine`), so ephemeral shares show.
* **Before a change:** `control.reach` asks `list sources`; a refusal names what `serve` reads (`control.elsewhereMessage`); a share change with no shares from a running `serve` is 502 ("nothing was changed: …").
* **Activity:** `list activity`'s JSON passes through unread; with no `serve`, `{"connections":[],"events":[],"stats":{},"smb_running":false}`.
* **Stopping:** the control client (`notify`, `fetchList`, `reach`) passes `error.Canceled` through, so the console stops mid-request.
* **No socket:** `zsmbd web` warns at start that changes reach clients only at reconnect and there is no activity.
* **Hooks:** in `serve`, `Serving` ([serve.zig](src/serve.zig), the one place seeing both sides) calls `reconcileShare`, `reconcileUser`, `kick`, `activity`, the store's lists, and a settings reload into `setConfig`.

**Activity view:**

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

* **Bounds:** events oldest first; rows at most `max_activity_rows`, keeping the view under about 720 KiB (clients read 1 MiB); the `_omitted` counts are always present; the page says "At least N connections".
* **Rows:** sessions and trees belong to their connection's task, so the view reads `Server.watch` rows under the server lock, added in [handshake.zig](src/smb/handshake.zig), removed by LOGOFF, TREE_DISCONNECT, and `removeConn`.
* **Row map:** keyed by connection ID, rows in arrival order, so a removal touches one connection's; `activity` groups by session in one pass; removal and growth wipe session rows' digests.
* **Fields:** `opens` counts the handle table, pipes included; bad UTF-8 becomes U+FFFD, counted as three bytes (`activity_json.Text`, `textBytes`); logged text already has bad bytes and controls as `?` (`cleanText`).

**Share changes and connected clients:** each `Tree` copies its share's flags at TREE_CONNECT.

* **Shares:** `reconcileShare` finds the share as TREE_CONNECT does (`host.findShare`) and compares the watch rows' share, path, and read-only flag (by folding, so two names folding equal may both see reconnects); `staleOnShare` picks the connections to shut.
* **Users:** `reconcileUser` drops sessions of a user deleted, without a password, or with an older one ("NAME changed password: N connection(s) dropped"), from an HMAC-SHA-256 of each session's NT hash under a per-server key (`hashDigest`).
* **Logon race:** `reconcileUser` bumps `user_epoch` before its lookup; a logon that sees it change re-reads the hash after adding its row, failing with `LOGON_FAILURE` if it differs.
* **Kicks:** libsmbd's `reconcileShare` takes a `writable` or `guests` kick for embedders; zsmbd passes `.none`.

### Control socket: [`control/control.zig`](src/control/control.zig)

Requests, replies, and trust: [docs/reference.md](docs/reference.md), Control socket.

* **Where:** every process derives the path from the same flags (`control.pathFor`); `Listener.start` checks the 100-byte cap itself, as Zig's `UnixAddress` checks only Linux's 108, and listen panics past macOS's 104; the CLI is silent about a long path.
* **Server side:** `serve` binds with umask 0177 and checks each peer (`SO_PEERCRED` on Linux, `getpeereid` elsewhere).
* **`serve --run-as`:** root never chowns by path where NAME may write, as NAME could rename a hard link over the name (`listenOwned`); it makes a private `.N` beside the socket (N of 36 characters, from a random one; 0700, checked root's).
* **Binding there:** a forked child `fchdir`s into `.N` and binds `s`, calling only async-signal-safe functions (`bindIn`), as `fchdir` would move `serve`'s threads, macOS lacks `bindat`, and some containers lack `/proc/self/fd`.
* **Handing over:** `fchownat` gives `s` to NAME without following links; it is renamed over the socket's name and `.N` removed; a failed step means no socket and a warning.
* **Client trust:** `control.trusts` checks who called `listen`; trusting the owner needs a socket file, and the directory walk to `/` (sticky `/tmp` included) gives up past 64 levels, untrusted.
* **Leftovers:** a socket is replaced only when connecting is refused; a live one, an untestable one, or another kind of file is left, and `serve` runs without a socket, warning.
* **Timeouts:** `control.timeout` bounds every read and write ([timed.zig](src/shared/timed.zig)), as the server answers one connection at a time; a silent peer gets `err bad request`.
* **Failures:** failing hooks answer `err`, not `ok 0` (`control.applied`, `control.failure`); the store's message comes from `Hooks.problem`, escaped and cut to the line.
* **Client side:** clients tell a refusal from no reply (`ListResult.refused` and `failed`, likewise `Reach`) and escape reply text (`names.escapeInto`), since the binder chose it.
* **Requests:** name only what changed, so `serve` at most re-checks; new verbs go in `parse` and `Hooks`.
* **Lists:** the hooks return `User` and `Share` records, serialized only on the socket (`control.userLine`, `shareLine`); the CLI reprints parsed fields (`cli.printShares`, `printUsers`), or warns and prints the file's list.
* **Sources:** `parseSourceLine` accepts only a path, `memory`, or `stdin` (§4).
* **Lifetime:** one request at a time in an `std.Io` task; `Listener.stop` cancels it after the request in progress, removes the file, closes the socket, and frees the listener.
* **CLI:** `share`, `user`, and `set` check `list sources` first (suggesting "--socket none skips asking" when `serve` couldn't be asked); read-only commands don't ask; after writing, they send the matching line and print the dropped count or the refusal.
* **CLI warning:** after an `err`, "the change is saved, but the running server didn't apply it: TEXT" (exit 0).
* **Limit:** a socket `serve --run-as` leaves behind ([docs/reference.md](docs/reference.md), serve) is replaced at the next start, since connecting is refused.

### Browser UI ([`index.html`](src/web/index.html), partly written)

One page, no build step or external assets; every mutating `fetch` sends `X-Zsmbd: 1`.

* **Sign-in:** from the link (its token then removed with `history.replaceState`) or a pasted token; sign-out clears the session.
* **Set SMB password:** creates a missing user; checks only that both entries match; errors start "Password not set: ".
* **Shares panel:** path, comment, `ephemeral` badge, and Read-only and Allow guests switches (real checkboxes), disabled with a tooltip when ephemeral; it says relaxing changes apply to new connections.
* **Switches:** `PUT` the whole share with the flag flipped, confirming a tightening by counting connections from `/api/activity` (anyway on 502), disable the row while saving, and redraw; a failure restores the switch and shows why.

## 9. Concurrency model

| Shared thing | Protection |
|---|---|
| The store | `Db.mutex`: short sections, results copied out |
| `Server` registries, nodes, watch rows, config, events | `Server.mutex` |
| Counters, `Node.reads` and `changing` | atomics |
| A connection's socket writes | `Conn.write_mutex` |
| A connection's pending notifies and breaks | `Conn.notify_mutex` |
| Web sessions | `Admin.mutex` |

* **Lock order:** `Server.mutex` → per-connection mutexes; `Db.mutex` is a leaf, and the server lock is never held across a store call.
* **No I/O under the lock:** `dirChanged` and the activity view copy what they need, take references, and unlock first.
* **Ownership:** only a connection's own task touches its sessions, trees, and opens, unlocked; others see the watch rows; an open's paths are the exception (§6).
* **Connection life:** a task in the server's group, reference-counted, the task holding the first reference; on exit it marks itself closed, closes its opens, calls `removeConn`, and unrefs; the last `unref` closes the socket and frees it.
* **Kicks and stop:** a kick shuts the socket, so the task's blocked read fails and it cleans up; `Server.stop` kicks every connection and waits for their tasks, so it can't be called from one, or from a host callback.

## 10. Error handling

* **Parsing:** `wire.slice` and the TLV parser return `error.Malformed`, `STATUS_INVALID_PARAMETER` for that request; framing errors, or a bad signature or decryption on an authenticated session, close the connection.
* **File system errors:** `vfs.mapErrno` and `vfs.status` map them to a fixed, tested set of NTSTATUS codes.
* **Out of memory:** `STATUS_INSUFFICIENT_RESOURCES` for that request.
* **Connection tasks:** catch every error at the top, log one event, and tear down, so one client can't take down the process.
* **Admin API:** every failure gets JSON and an HTTP status; only a failed write closes the connection.

## 11. Platform notes

| Concern | Linux | macOS |
|---|---|---|
| File metadata | `statx` for birth time when available | `stat`, with birth time |
| Volume sizes | `statvfs` | `statfs` (Darwin layout declared in [vfs.zig](src/smb/vfs.zig)) |
| Case sensitivity | usually sensitive; the resolver falls back to folding | APFS usually insensitive; the fallback rarely runs |
| Walking directories | `O_PATH` | `O_SEARCH` (`O_EXEC`; unverified on macOS 13, falling back to read-only) |
| `--run-as` lookup (`getpwnam`) | glibc: NSS; musl: `/etc/passwd` and `/etc/group` only (inferred, untested) | the system's user database |
| Port 445 | root (then `--run-as`) or `CAP_NET_BIND_SERVICE` | any user, at `0.0.0.0` or `[::]`, with File Sharing off (macOS 27.2); `smbutil view` works only on 445 |

Build targets: macOS and Linux on x86_64 and aarch64.

## 12. Build and test

### Rules

* **Steps:** `zig build` makes `zsmbd`; `zig build lib` makes libsmbd for C (`libsmbd.a`, the shared library, [smbd.h](include/smbd.h)); `zig build test` runs zsmbd's and libsmbd's unit tests (separate binaries) and [smoke.c](test/c/smoke.c).
* **Type checks:** `zig build check -Dtarget=T` compiles and links, without running, `zsmbd`, the zsmbd, libsmbd, and `zsmbw` test binaries, `zsmbt`, `libsmbd.a`, and `zsmbw` for T and its four guest targets.
* **Package:** [build.zig.zon](build.zig.zon)'s `.paths` is what embedders fetch, [LICENSE](LICENSE) and [CaseFolding.txt](src/shared/CaseFolding.txt) (beside [fold.zig](src/shared/fold.zig), which embeds it) included.
* **Version:** semantic, in [build.zig.zon](build.zig.zon) only (code reads `build_options.version`); a release gets a [CHANGELOG.md](CHANGELOG.md) section and a `vX.Y.Z` tag.
* **Hardware AES:** release builds name a CPU with it (`-Dcpu`, per target in [ci.yml](.github/workflows/ci.yml)), and `serve` warns when a build has none; x86_64 Linux also gets `-compat` archives (baseline, software AES).
* **Layering test:** [test/layering/](test/layering/layering.zig), in `zig build test`, holds the code and the docs to:
  * **Imports:** every `@import` (by Zig's tokenizer, escapes decoded) follows section 3's arrows; other named modules than `std`, `builtin`, and `build_options`, and symlinks under [src/](src/), are refused.
  * **Text:** [docs/reference.md](docs/reference.md)'s Usage block is [src/usage.txt](src/usage.txt); its control requests are `control.zig`'s.
  * **Values:** [README.md](README.md)'s settings and limits tables and deadlines, and the reference's limits (each a section, term, and constant), match the source's constants, read as text so a renamed one fails.
  * **Example:** [examples/zsmbd.conf](examples/zsmbd.conf) loads with zsmbd's parser (through `src/main.zig`'s `docs_check`), its hashes those of the passwords its comment names.
  * **Files:** section 3's tree names every file under [src/](src/), and nothing else; [SECURITY.md](SECURITY.md) names every `fuzz:` test, and no others.
  * **Markdown:** every document's relative links (anchors and `:LINE` dropped) lead to files.
* **Untrusted input:** mapped in [SECURITY.md](SECURITY.md); each new parser gets a fuzz target ([fuzz.zig](src/shared/fuzz.zig)) and a row there; a `shared/` target goes in a file only [smbd.zig](src/smbd.zig) imports (like [wire_fuzz.zig](src/shared/wire_fuzz.zig)), so it's in one binary.
* **zsmbt:** `zig build torture` ([test/torture/](test/torture/README.md)); imports only [proto.zig](src/smb/proto.zig) and [crypto.zig](src/shared/crypto.zig) (with [wire.zig](src/shared/wire.zig)); its self-tests run in `zig build test`.
* **zsmbw:** `zig build clients` ([test/clients/](test/clients/README.md)), for macOS and Windows guests and the host; imports only `std`; its unit tests run in `zig build test`; no shell or PowerShell scripts run in a guest.
* **CI:** [ci.yml](.github/workflows/ci.yml) runs Fedora, Alpine, and macOS builds and tests, type checks, fuzzing, interop tests ([test/interop/](test/interop/README.md)), `zsmbt`, and a host built against this checkout as a package ([test/package/](test/package/build.zig)).
* **Skipped builds:** branch pushes changing only `**.md` and `docs/**`; tags and pull requests always build.
* **Pinning:** actions by commit, Zig by SHA-256 ([zig.sh](.github/zig.sh), refusing a pin not 64 lowercase hex digits), images by digest; the release containers' `tar`, `gzip`, and `gcc` (packing and smoke tests only) are the image's current packages.
* **Credentials:** no checkout keeps them; the token is read-only outside the release job.
* **Releases:** a `vX.Y.Z` tag builds, on each platform's runner ([dist.sh](.github/dist.sh)), a `zsmbd` archive and a `zsmbd-dev` archive (libsmbd and [smbd.h](include/smbd.h)), and publishes a GitHub Release with its changelog section and build provenance.
* **Release gate:** a `tag` job refuses a tag not on `main`, not naming [build.zig.zon](build.zig.zon)'s version (digits and dots, as fixed text), or without a [CHANGELOG.md](CHANGELOG.md) section, before anything builds.
* **Attested:** only the eight dist artifacts, exactly two archives each (16); `SHA256SUMS` isn't attested.

### How

* **Tests:** tiers and commands are in [DEVELOPMENT.md](DEVELOPMENT.md#test-tiers).
* **Type checks:** `zig build check` reuses the real build steps, so Linux-only paths are checked from a Mac; CI checks `x86_64-linux-gnu`, `aarch64-linux-gnu`, and `x86_64-macos`.
* **Package check:** the macOS job builds [test/package](test/package/build.zig) from `.paths` alone ([package.sh](.github/package.sh)), packed by `git archive`, so an untracked file can't hide a missing one.
* **Zig pin:** [zig.sh](.github/zig.sh) compares the SHA-256 itself, as macOS's `sha256sum -c` passes a malformed line, and lists the hex digits, as bash 3.2's `[a-f]` can match uppercase.
* **Tag check:** names `refs/remotes/origin/main` in full, so a tag called `origin/main` can't stand in.
* **Release builds:** ReleaseSafe on native runners: Fedora (glibc), Alpine (musl), Apple silicon and Intel macOS, plus x86_64 `-compat`.
* **Archives:** `zsmbd-VERSION-PLATFORM` holds `bin/zsmbd`, the reference, SECURITY.md, and the example config; `zsmbd-dev-VERSION-PLATFORM` holds `lib/`, [smbd.h](include/smbd.h), and the libsmbd guide.
* **Smoke tests:** `zsmbd --version`, and [smoke.c](test/c/smoke.c) by the system compiler against the packaged `libsmbd.a` (`zig cc` can't link the glibc-2.34 archive).
* **Archive links:** relative links go to the copies, or, for what an archive lacks, to the repository at the tag ([distlinks.zig](.github/distlinks.zig), tested in `zig build test`); verify with `gh attestation verify FILE --repo idiomatic/zsmbd`.
* **Floors:** glibc 2.34 is checked on RHEL 9, Ubuntu 22.04, and Debian 12; musl builds the native target; both stay for `zsmbd-dev`'s embedders.
* **`-Dcpu`:** `std.crypto` picks AES at compile time; software AES signs about 15 times slower ([src/smb/README.md](src/smb/README.md#performance)).
* **x86_64 AES:** Zig uses AES-NI and PCLMUL only with AVX (SHA-NI with AVX2), so CPUs without AVX (Goldmont, Tremont) need the `-compat` archives.
* **macOS and aarch64:** `x86_64_v3+aes+pclmul` fits every Intel Mac macOS 13 supports; aarch64 without the Crypto Extension needs a source build.

## 13. Status

Sections 2 to 11 are built, but for the rest of the browser UI (§8); deferred work is in [docs/reference.md](docs/reference.md#status) and [DEVELOPMENT.md](DEVELOPMENT.md). Each result names its commit.

| Check | Result |
|---|---|
| Unit tests | 335 at `c1ad055` (zsmbd 113, libsmbd 189, `zsmbt` 6, `zsmbw` 11, `distlinks` 1, layering 15), plus the C test and 14 command-line runs, passing on macOS (one, root's only, skipped); zsmbd's and libsmbd's also on Fedora 45 and Alpine (aarch64), as a user and as root (inapplicable ones skipped). |
| C interface | [smoke.c](test/c/smoke.c) passes (shared library once by hand); the header compiles as C99 and C++17; x86_64 builds fail it under Rosetta, so CI checks them. |
| `zsmbt` | 171 tests on macOS, Fedora 45, and Alpine (aarch64, as a user) at `c1ad055`; 180 on macOS at `693a410`, whose `lease` suite also passes against Alpine's Samba (7, and 2 of zsmbd's own choices skipped). |
| Linux interop | [run.sh](test/interop/run.sh): 47 tests on Fedora 45 and Alpine (aarch64) at `c1ad055` (eight runs in a row at `67de542`), on Alpine at `693a410`. The kernel group's big write is direct I/O: buffered, the loopback client's dirty pages throttled the server's writes past CIFS's 15 s send limit, one run in three. |
| macOS | `zsmbw client` in a macOS 27.2 VM: 36 passed, signed (AES-GMAC), then encrypted, at `641347e`; signed at `693a410` with read leases: a file open through one share saw another user's write through a second share of its folder (old contents with a build sending no breaks), the server on macOS, APFS, the setting changed by the CLI while `serve` ran. |
| macOS service | The README's LaunchDaemon at `641347e`: as the user on port 445; refused while File Sharing was on (launchd held it); raising the privacy prompt for Documents and Desktop (denied: the share mounts, listing fails). `serve --run-as` as root at `67de542`: the socket NAME's, the CLI reaching it, a hard-linked file served. |
| macOS by hand | Port 4450, signing, at `67e0070`: `mount_smbfs` and Finder (file operations, `rsync -a`, `ditto`, `cp -c`, exclusive `flock`, delete while open, `._` tags, duplicate, rename, delete, large views and copies, a 0.1 s unmount). At `633ee8f`, AES-GMAC: Connect to Server, new folder, duplicate, rename, a tag, a 200 MB server-side copy (identical), deleting six items, CHANGE_NOTIFY from a root mount (a new file, a renamed folder), a 3,000-file list view, eject. No server errors. `chmod` sends nothing without Unix extensions, so the read-only attribute is Windows's to test. macOS 15: keys and signatures checked from a capture. |
| Windows 11 | `zsmbw client` in a Windows 11 VM (arm64): 35 passed, signed (AES-GMAC), then encrypted, at `641347e`; signed at `693a410` with read leases: a handle held through one share reread a write through a second share of its folder. |
| Windows by hand | Build 26300 (arm64), port 4450, at `67e0070`, signing then encryption: PowerShell file operations, server-side copy, robocopy, the read-only attribute (overwrite and delete refused), sharing violations, lock conflicts, delete while open, named streams refused, Explorer (listing, Properties, new folder, rename, delete, CHANGE_NOTIFY from another session) under the stricter access checks, a password change dropping the mapped drive's session. At `633ee8f`, Explorer on a mapped drive, AES-GMAC: listing, new folder, rename, a 200 MB server-side copy (identical), Properties, the read-only attribute (the owner's write bit on the host), deleting a read-only file after confirmation, CHANGE_NOTIFY from another logon, a 3,000-file listing. No server errors. Not yet tried: guests, port 445, Office-style locking. |
| Embedders | zsmbd, and Humboldt in its file system VMs. |
| Web console | The API with curl and the interop tests; the page in a browser. |

[^samba-nodelay]: Prior art: Samba's `socket options` default to `TCP_NODELAY` ([smb.conf(5)](https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html)); adopted after P6's capture showed 40 ms waits.
