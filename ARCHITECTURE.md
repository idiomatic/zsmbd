# zsmbd architecture

zsmbd is a small SMB 3 file server for Linux and macOS hosts, written in Zig,
serving Windows, macOS, and Linux clients. One binary holds the SMB server, an
embedded admin web server, and a command-line tool that manages the same
configuration. Persistent state lives in one SQLite database or in two
plain-text files.

This document covers what exists: the process and thread model, each module's
job, the data that flows between them, and the security decisions behind
them. Plans are in [DEVELOPMENT.md](DEVELOPMENT.md), and requirements in
[AGENTS.md](AGENTS.md). "MS-SMB2 x.y" refers to Microsoft's SMB2/3 protocol
specification.

---

## 1. Goals and constraints

| Goal | Consequence for the design |
|---|---|
| Fewest configuration options | Every setting has a working default; no configuration file is needed. The command line names the store (a database, plain-text files, or memory), listen addresses, the control socket's path, and `serve`'s ephemeral shares and logins. Four settings exist, edited from the web UI, the CLI, or the text file. |
| SMB 3.1.1 as the minimum | One signing algorithm, one key derivation, and preauthentication integrity on every connection. Windows 10 and later, macOS, and Linux speak it; Windows 8.1 and older, and clients limited to 2.x or 3.0, can't connect. SMB1 is never spoken. |
| Modern clients | Signing is required by default because Windows 11 24H2 refuses unsigned sessions with non-domain servers. Only NTLMv2 is accepted. |
| Linux and macOS hosts | File access goes through a thin POSIX layer ([vfs.zig](src/smb/vfs.zig)) with small per-OS branches (`statx` on Linux, `statfs` layout on Darwin). |
| Pure Zig | No C sources and no `translate-c`. The system `libsqlite3` is bound with hand-written `extern` declarations. Cryptography missing from Zig's standard library (MD4, RC4, AES-CCM, the SP 800-108 KDF) is written in Zig. |
| Embedded admin web server | A single-page UI and a JSON API in the same process, sharing the store and live server state. |

### Non-goals

Left out to keep the server small; each has a known client fallback.

- **Oplocks and leases.** CREATE grants no oplock, so clients cache less:
  slower, but always correct.
- **Multichannel, RDMA, and QUIC.** One TCP connection per session.
- **DFS.** Shares are never advertised as DFS; DFS referral FSCTLs fail.
- **Named streams and extended attributes over SMB.** Only the default data
  stream (`::$DATA`) is accepted. macOS clients fall back to AppleDouble
  (`._name`) files for resource forks and Finder metadata.
- **Kerberos and domain membership.** Users are local to zsmbd.
- **Durable and persistent handles.** A dropped connection loses its opens.
- **Windows ACLs.** Security descriptors are synthesized from share
  permissions, not stored.

---

## 2. Process overview

![Process overview: zsmbd serve and the CLI sharing a
store](docs/images/process-overview.svg)

One process hosts the SMB listener (`--smb`) and, only with `--web`, the
admin web server; defaults are in [AGENTS.md](AGENTS.md). Each flag takes
`ADDR:PORT`, `PORT`, or `:PORT`; a missing address keeps the listener's
default, so `--smb 4450` listens on every interface and `--web 8099` only
on localhost.

`serve` binds the SMB port first and fails if it can't, then hands the
listener to `Server.start`, which accepts clients in an `std.Io` task and
serves each in a task of its own; the main thread waits in `Server.wait`.
Each HTTP connection gets a detached OS thread. The threads share the store
(`store.Db`), which the SMB side reaches only through the host adapter in
[cli.zig](src/cli.zig) (section 6, "Embedding"); the server state
(`server.Server`); and the thread-safe `std.Io` from `std.process.Init`.

On SIGTERM or SIGINT (`cli.Shutdown`), the handler only writes the
signal's number to a pipe, since a handler can do little safely; a thread
reading the pipe logs it and calls `Server.stop`, which drops every client
and closes their opens (removing delete-on-close files). `wait` returns,
and `serve` stops the console and control socket (removing its file) and
exits 0 rather than unwinding, because the console's detached threads
would otherwise see the store closed under a request in flight.
`SA_RESETHAND` lets a second signal kill at once, in case a stop hangs.

Other CLI commands open the same store, change it, and exit; SQLite's WAL
mode and atomically replaced text files let them run beside a server,
which reads shares and users from the store on each lookup. The CLI also
tells `serve` through the control socket (section 8), so it drops
connections at once and, after `set`, reloads settings. Hand edits to
settings apply on the next restart or reload.

---

## 3. Source layout

```
build.zig            build, test, type-check, lib steps
include/smbd.h       libsmbd's C header
examples/            example --config and --users files
src/
  main.zig           global flags, store, run a command
  cli.zig            serve, user, share, web, get, set,
                     hash, help; libsmbd's host over
                     the store
  smbd.zig           libsmbd's root: the public API of
                     smb/ (top level, so its module can
                     reach shared/)
  smbd_c.zig         libsmbd's C interface (root of
                     libsmbd.a and the shared library)
  nthash_wasm.zig    NT hash and strength for WebAssembly
                     (top level, so its module can reach
                     shared/ and policy/)
  shared/
    wire.zig         LE codec, output buffer, UTF-16
    crypto.zig       MD4, NT hash, RC4, AES-CCM, AES-GCM,
                     KDF, signatures, preauth hash
    timed.zig        socket reader and writer with timeouts
    fuzz.zig         the fuzz harness (zig build test
                     --fuzz)
    wire_fuzz.zig    wire.zig's fuzz target, in libsmbd's
                     test binary only
  store/
    store.zig        Db: a backend per part, one mutex
    types.zig        User, UserAuth, Share, Change, errors
    sqlite.zig       SQLite bindings, schema, queries
    textfile.zig     text file: change check, atomic write
    textconf.zig     settings and shares (--config FILE)
    textusers.zig    users (--users FILE)
    ephemeral.zig    serve's in-memory shares and users
  policy/
    auth.zig         validation, hashing, settings,
                     first-run bootstrap
    ephemeral.zig    parses serve's ephemeral flags
    strength.zig     password strength (informs only)
  smb/
    README.md        libsmbd guide: embedding the server
    host.zig         Host: what the embedder supplies
                     (shares, NT hashes, log)
    server.zig       Server: lifecycle, connections,
                     nodes, events
    conn.zig         one connection: framing, chains,
                     credits, dispatch
    handshake.zig    NEGOTIATE (and SMB1 upgrade),
                     TREE_CONNECT
    files.zig        file commands: CREATE ... SET_INFO
    vfs.zig          POSIX access confined to a share
    rpc.zig          DCE/RPC srvsvc: NetrShareEnum,
                     NetrShareGetInfo
    proto.zig        SMB2/3, MS-FSCC, NTSTATUS constants
    auth/
      spnego.zig     minimal DER SPNEGO
      ntlm.zig       NTLMSSP server, NTLMv2 verification
  control/
    control.zig      control socket: the CLI tells serve
  web/
    server.zig       admin HTTP server and JSON API
    index.html       single-page UI via @embedFile
                     (sign-in, SMB password, and Shares)
test/
  c/smoke.c          the C interface, end to end
  interop/           Linux clients against a real zsmbd
  torture/           zsmbt, the protocol test client
docs/
  specifications/    the specifications zsmbd follows
  images/            figures for the README
.github/
  workflows/ci.yml   CI and releases
  dist.sh, zig.sh    release archives; a pinned Zig
```

### Module dependencies

Each folder is a component, and dependencies point one way:

```
main ──► cli ──┬──► web ──► policy ──► store ──► shared
               ├──► control ──► store (for `Kick`)
               ├──► policy
               └──► smbd (smb/) ──► shared
```

- `shared/` depends on nothing else in the project, and `store/` only on
  libsqlite3.
- `policy/` uses [shared/crypto.zig](src/shared/crypto.zig) for NT hashes
  and checks share paths with its own `open` call.
- `web/` reaches the SMB side only through the `web.Live` hooks, and
  `control/` only through its `Hooks` (section 8); `control/` also imports
  [shared/fuzz.zig](src/shared/fuzz.zig) for its fuzz target.
- `smb/` is libsmbd (root [src/smbd.zig](src/smbd.zig), the `smbd` module of
  [build.zig](build.zig)) and the only component that knows SMB
  connections; shares and NT hashes come from its `Host` (section 6), in
  zsmbd the store adapter in [cli.zig](src/cli.zig).
  [smb/server.zig](src/smb/server.zig) and [smb/conn.zig](src/smb/conn.zig)
  refer to each other, a cycle inside the component. libsmbd's tests build
  without SQLite, so a stray import fails to link.
- Within `store/`, the backends import [types.zig](src/store/types.zig),
  never the [store.zig](src/store/store.zig) facade that imports them.

---

## 4. Persistent data: `store/`

### Schema

```sql
settings(key TEXT PRIMARY KEY, value TEXT NOT NULL)
users(name TEXT PRIMARY KEY COLLATE NOCASE,
      -- SMB password: MD4(UTF-16LE(pw)); empty = none
      nt_hash BLOB NOT NULL,
      -- web password: argon2id PHC; empty = none
      web_hash TEXT NOT NULL,
      created INTEGER NOT NULL)  -- Unix seconds
shares(name TEXT PRIMARY KEY COLLATE NOCASE,
       path TEXT NOT NULL,       -- absolute directory
       comment TEXT NOT NULL DEFAULT '',
       read_only INTEGER NOT NULL DEFAULT 0,
       guest_ok INTEGER NOT NULL DEFAULT 0)
```

Every open runs `CREATE TABLE IF NOT EXISTS`, so a new database needs no
setup step. Names are case-insensitive, as Windows treats them.

### Users and passwords

The web console is for administration, so most SMB users never sign in to
it. Each password opens one service, and no role is stored (see
[AGENTS.md](AGENTS.md)). For display, `auth.accessName` names the four cases
after the `user passwd` flags:

| Name | Passwords | Signs in to |
|---|---|---|
| `smb` | SMB | SMB only |
| `web` | web | web console only |
| `both` | both, kept separate | both |
| `none` | neither | nothing |

`user add` creates a user with neither (`auth.addUser`); `user passwd` and
`user nopasswd` set and clear passwords (`auth.grantPasswords`,
`auth.revokePasswords`), as do the web API's `smb_password` (or `nt_hash`),
`web_password`, `no_smb_password`, and `no_web_password`. The store's
`putUser` takes a `Change` per hash (`keep`, `clear`, or `set`), and `User`
and `UserAuth` carry `has_smb` and the web hash (or `has_web`).

- The **SMB password** is stored as its NT hash, from which the server
  recomputes the client's NTLM HMAC-MD5 proof, so the hash is
  password-equivalent for SMB and the store must be protected like a
  password file. NTLMv2 never sends the password or its hash.
- The **web password** is stored as an argon2id hash (t = 2, m = 19 MiB,
  p = 1).

`db.ntHash` returns nothing for a user without an SMB password, so SMB fails
as for an unknown user; web sign-in likewise needs a non-empty web hash.

The web login crosses plain HTTP, so it must never carry an SMB password;
one password per service guarantees that. The console hashes SMB passwords
in the browser where it can, with the server's own `crypto.ntHash` compiled
to WebAssembly (section 8), so the plaintext, which people reuse, never
leaves the browser. If the module can't run or fails a known-answer
self-test, the server hashes the password instead; the page says
beforehand which will happen, and afterward which did. This doesn't make
plain HTTP safe: NTLM accepts the NT hash itself ("pass the hash"), so the
real protection is keeping the console on localhost or behind TLS. Given a
pre-hashed password, the page rates strength instead of the server, and the
identical-password check works only when the web password comes in the
same request.

Users with both passwords, for small installations where the administrator
also uses the shares, get warnings (CLI: stderr; API: `warnings`) whenever
a change leaves them with both: a general one (keep the passwords separate
and the console on localhost or behind TLS), and a stronger one when they
are identical. That check works on hashes: a new SMB password is checked
against the stored argon2id hash, and a new web password is MD4-hashed and
compared with the stored NT hash.

### Password strength

Strength is reported, never enforced; only an empty password, meaning "no
password", is refused. [src/policy/strength.zig](src/policy/strength.zig)
multiplies the length by the bits per character of the classes used
(lowercase, uppercase, digits, ASCII symbols, anything else), counts
repeated and sequential characters (`aa`, `ab`, `21`) half, and rates a
short list of very common passwords weak, even with digits or symbols
appended. Below 40 bits is *weak*, below 64 *fair*, else *strong*. It
can't recognize dictionary words or personal details, so it informs rather
than decides. The same code rates passwords in the CLI (level and bits),
on the server (`weak_smb` or `weak_web` warnings for plaintext passwords),
and on the web page (a live meter, from the WebAssembly module).

### Access pattern

SQLite is opened with `SQLITE_OPEN_FULLMUTEX`, and `Db` also serializes
every statement through its own `Io.Mutex`, so prepare/bind/step/read
sequences are atomic across threads. Statements are prepared per call:
calls are rare (logins, tree connects, admin edits), so a statement cache
isn't worth it. Returned strings are copied to caller-owned memory before
unlocking.

### Ephemeral entries: `store/ephemeral.zig`, `policy/ephemeral.zig`

[policy/ephemeral.zig](src/policy/ephemeral.zig) parses `serve`'s
ephemeral flags (and users-file text from stdin for `--users -`) with the
validators of `share add` and `user add` (a relative share path is made
absolute against the current directory), merges them per login (a hash given
twice for one service is `DuplicateLogin`), and hands them to
`Db.addEphemeralShare` and `addEphemeralUser`. `Db` keeps them in an
`Ephemeral` layer in front of the stored part:

- Lookups, `listShares`, and `listUsers` find them first (lists mark them
  `ephemeral`); a stored entry of the same name is hidden, untouched, and
  logged once at startup.
- `putUser` (`Ephemeral.changeUser`), `deleteUser` (`removeUser`),
  `putShare` (`changeShare`), and `deleteShare` (`removeShare`) act on the
  layer for an ephemeral name; deleting one reveals what it hid. The web API
  adds the `ephemeral` warning (`isEphemeralUser`, `isEphemeralShare`). The
  CLI can't change them: it is another process with its own store.
- `bootstrap` creates no `admin` when an ephemeral web login exists.
- `--users -` (global flag, `serve` only; the last `--users` wins) sets
  `Db.users_stdin`: no users are stored, so those from stdin, and any the
  console creates, are ephemeral (the layer is made when the store opens).
- First thing in `main`, `cli.copyAndMaskSecrets` copies the `--user`,
  `--smb-user`, and `--web-user` values and masks them in argv
  (`maskSecret`: everything after the login's colon, so `ps` shows
  `hal:XXXXXXXX`). Passwords are hashed at startup and the copies wiped.

### Plain-text files: `store/textconf.zig`, `store/textusers.zig`

Each part of the store can be a plain-text file that administrators can
read, edit, diff, and version:

| Flags | Settings and shares | Users |
|---|---|---|
| `--db PATH` | SQLite | SQLite |
| `--config FILE` | FILE | SQLite |
| `--users FILE` | SQLite | FILE |
| `--config FILE --users FILE` | FILE | FILE (no database is opened; `--db` is refused) |

`serve`'s in-memory store ([AGENTS.md](AGENTS.md)) is SQLite's `:memory:`;
`--db` names it only as `none`. A
missing text file starts empty, and its directory is created. `Db` keeps
one interface, routing each method to its part's backend under one mutex.
Keeping users apart lets password hashes have stricter permissions,
ownership, or backups than a configuration kept in version control.

- **Configuration file** (`textconf.Conf`): the format is in
  [AGENTS.md](AGENTS.md); settings may also sit in an optional `[global]`
  section, and `guest_ok` defaults to no. Booleans are yes, true, on, or 1,
  or no, false, off, or 0 (`textconf.parseBool`, the only reading). An
  unknown setting, like every parse error, is reported with its line
  number. zsmbd edits line by line, so comments, order, and layout survive.
- **Users file** (`textusers.Users`): access follows from the hashes, and
  no creation time is kept. `zsmbd hash` opens no store, so passwords can be
  hashed on another machine and only hashes copied; it and the file writer
  share `textusers.formatLine`. zsmbd rewrites the file whole.

Examples: [examples/zsmbd.conf](examples/zsmbd.conf) and
[examples/users](examples/users).

Every lookup checks its file's inode, size, and modification time and
rereads a changed file (settings follow section 2's reload rule). Writes go
to a temporary file renamed over the old one. A file that doesn't parse is
reported once with its line number; until it is fixed, lookups use its last
good contents and changes are refused, so a save can't overwrite the hand
edit. At startup a broken file is fatal. Two processes saving at once can
lose one change; SQLite has no such window.

Names match case-insensitively (ASCII), like `COLLATE NOCASE`. Share paths
and comments can't contain control characters, so every value fits on one
line.

---

## 5. Configuration and validation: `policy/auth.zig`

[auth.zig](src/policy/auth.zig) is the one place configuration input is
checked, so the CLI and the web API apply identical rules.

- **Settings catalog.** `auth.settings` holds the four settings and their
  defaults ([AGENTS.md](AGENTS.md)). `normalizeSetting` rejects unknown
  keys and canonicalizes booleans to `true`/`false`. Absent rows, and empty
  text settings, mean the default, so the database holds only changes.
  `serverSettings` reads all four for `Server.setConfig`, each checked by
  `normalizeSetting` (a hand edit may hold anything): a bad one is logged
  and refused, so `serve` won't start, and a reload keeps the old settings.
- **Names.** User names are 1–64 UTF-8 characters without `\ / : @ "` or
  control characters, not starting with `#` or `;`. Share names are 1–80
  characters without Windows-illegal characters; `IPC$` and `global` are
  reserved. Neither starts or ends with a space. The plain-text files trim
  spaces and treat `#` and `;` lines as comments, so such a name would read
  back as another (or as nothing), and `[global]` holds settings.
- **Share paths** must be absolute, not end with a space (the config file
  trims it), and name an existing directory when added. Tree connect
  re-resolves them with `realpath`, so a renamed or removed directory fails
  cleanly (`STATUS_BAD_NETWORK_NAME`) instead of serving the wrong place.
- **Passwords**: section 4.
- **Last login.** When no web login is left (`Admin.stopIfNoLogins`), the
  console stops after replying, ends every session, and closes its
  listener; `web start` brings it back and runs `bootstrap`. CLI changes
  reach the console through `Admin.userChanged`, which ends the user's
  sessions if they lost the web password.
- **Bootstrap** ([AGENTS.md](AGENTS.md)): the `admin` password is 16
  random characters from an unambiguous alphabet, printed once to stderr;
  an existing `admin` keeps its SMB password. Users can't be stored when
  `Db.users_in` is `.memory` or `.stdin` (`--users -`); then `admin` is an
  ephemeral web-only login, and none is made if an ephemeral `admin`
  exists.
- **Login timing.** An unknown user name still costs one argon2id hash
  (web) or the NTLMv2 HMACs against a stand-in hash that is never accepted
  (SMB), so timing doesn't reveal which names exist. A failed SMB logon is
  answered after 500 ms (`Server.logon_delay`), on its own connection only.
  Web sign-ins run one at a time, and a failure waits 750 ms before the
  next, so guesses can't run in parallel and argon2id's 19 MiB is spent
  once at a time.
- **Web connections.** At most 64 at once (each a thread); more are closed.
  Every read and write, including the wait for a kept-alive connection's
  next request, gives up after 30 s (`Admin.io_timeout`), through the timed
  reader and writer in [shared/timed.zig](src/shared/timed.zig) that SMB
  uses too. A refused body (over 64 KiB, or unreadable) closes the
  connection instead of being read to keep it open.

---

## 6. Shared server state: `smb/server.zig`

`server.Server` is the one object every SMB task and the host (in zsmbd,
the web console and control socket, through [cli.zig](src/cli.zig)) can
reach. The [files.zig](src/smb/files.zig) tests exercise it.

| Field | Purpose |
|---|---|
| `host: Host` | The embedder's answers: shares, NT hashes, and the log (below). |
| `group`, `stopping`, `stopped` | The accept loop and connection tasks, and the state of `stop` (below). |
| `cfg: Config` | The four settings, replaced by `setConfig`. NEGOTIATE reads it under the lock; SESSION_SETUP and TREE_CONNECT use the signing rule NEGOTIATE promised (`Negotiated.signing_required`), so a reload never changes rules mid-handshake (`encrypt` is read live). |
| `guid`, `start_ms` | Server GUID and start time, reported in NEGOTIATE responses. |
| `conns` | Registry of live connections, for the monitor, kicking, and change notification. |
| `nodes` | Open-file table keyed by `(st_dev, st_ino)`; see below. |
| `events` | Ring buffer of the last 512 activity events (connect, logon, tree connect, errors), fixed-size records so logging never allocates under the lock. |
| `stats` | Atomic counters: connections, bytes in and out, data read and written, requests, logon failures. Updated without the lock. |

### Embedding: the host and the lifecycle

libsmbd is the SMB server alone, for other programs to embed as zsmbd does;
its guide, with an example, is [src/smb/README.md](src/smb/README.md).
Everything from outside comes through `Host` ([smb/host.zig](src/smb/host.zig)),
a context pointer and three functions, called from any connection task:

- `listShares` returns every share (name, absolute path, comment,
  read-only, guests allowed). TREE_CONNECT looks the share up in it on every
  connect, srvsvc lists it, and `reconcileShare` compares it with live
  connections. Asking each time keeps libsmbd stateless about
  configuration: the host may keep and change shares at will.
- `ntHash` returns a user's NT hash, or null for no SMB password or no such
  user, which then fail alike.
- `log` receives each event the ring buffer keeps, with a level; zsmbd
  passes them to `std.log`. A library must not write to its host's stderr,
  so nothing in `smb/` calls `std.log`.

zsmbd's host, `storeHost` in [cli.zig](src/cli.zig), is a thin adapter over
`store.Db`: it moves share strings into libsmbd's `Share` and maps store
errors to `error.HostFailed`. Settings are pushed, not asked for:
`Server.init` and `setConfig` take a `Config`, built from
`auth.serverSettings` at start and on every reload. Administrator policy,
such as the guest-share warning under required signing, stays in
[cli.zig](src/cli.zig).

The lifecycle is explicit, because a library can't assume it owns the
process:

- `Server.init` makes a server that serves nothing; it must not move after
  `start` or `adopt`.
- `start(listener)` runs the accept loop as a task in `group`;
  `adopt(stream)` serves a client the host accepted (socket activation, a
  privileged helper, or a test). Each connection runs `conn.serve` as a
  task in the same group, registered and spawned under one lock, so a
  `stop` from another thread either refuses it or waits for it.
- `stop` sets `stopping` (`adopt` then returns `error.Stopped`), shuts down
  every registered connection's socket, and cancels the group: `accept`
  returns `error.Canceled`, and each blocked read fails into the normal
  teardown (closing opens, so delete-pending files are removed).
  `Group.cancel` returns once every task has finished, so after `stop`
  `deinit` may free the server. Shutting sockets down as well covers a
  client accepted just before `stopping` was set, whose task may join the
  group after the cancel began.
- `wait` blocks until `stop` has finished; zsmbd's main thread waits there.

The `Io` must support concurrency (`std.Io.Threaded` does; its cancellation
interrupts blocking calls with a signal), and group tasks get the `Io`'s
stack size.

### The C interface: `smbd_c.zig` and `include/smbd.h`

[src/smbd_c.zig](src/smbd_c.zig), the static library's root, is a thin
layer of `export` functions over `smbd.Server`, documented in the
hand-written [include/smbd.h](include/smbd.h), for C and any language with
a C foreign-function interface. [test/c/smoke.c](test/c/smoke.c) is the
header's executable specification.

- **Objects.** `smbd_new` returns an opaque `smbd_server`, a heap `Handle`
  holding the `Server` (which must not move), a copy of the C host, and up
  to four listeners made by `smbd_listen`. `smbd_free` stops the server if
  needed, closes the listeners, and frees everything.
- **The host.** `smbd_host` is a context pointer and three callbacks,
  wrapped in a `Host` vtable. Ownership never crosses the boundary:
  `list_shares` adds each share with `smbd_shares_add`, which copies it into
  a collector, so neither side frees what the other made. `nt_hash` writes
  into a 16-byte buffer and says whether the user exists; the copy is wiped
  after use. A user name over 256 bytes, or holding a NUL, is no user, so
  names always fit the C string libsmbd builds on the stack. Log lines are
  copied into NUL-terminated stack buffers for the call.
- **Settings.** `smbd_config` mirrors `Config`; `smbd_config_init` fills the
  defaults, which C can't declare.
- **Errors** are negative integers (`SMBD_ENOMEM`, `SMBD_EINVAL`,
  `SMBD_EADDRINUSE`, `SMBD_EACCES`, `SMBD_ESTOPPED`, `SMBD_EFAIL`), and
  constructors return NULL. Arguments are checked for NULL; anything else a
  C caller passes is trusted, as C requires.
- **One `Io` per process.** All servers share one `std.Io.Threaded`, made by
  the first `smbd_new` and freed by the last `smbd_free` (a reference count
  under a spin lock). `Threaded.init` installs do-nothing handlers for SIGIO
  (which cancellation uses to interrupt blocked threads) and SIGPIPE, and
  `deinit` restores the old ones; one shared instance keeps the restore
  order right, and the header documents the handlers. Sends use
  `MSG_NOSIGNAL`, so a client that hangs up can't kill the host.
- **Memory** comes from `malloc` (`std.heap.c_allocator`), so the host's
  allocator tools see it; `smbd_activity_json` returns a string to free
  with `smbd_free_string`.
- **Sockets the host accepted** go to `smbd_adopt_fd`, which fills in the
  peer address with `getpeername` (a Unix socket shows as loopback).
- **Stopping** is idempotent (`smbd_stop` swaps a flag before calling
  `Server.stop`), and `smbd_listen` afterward is `SMBD_ESTOPPED`.

The interface is unstable before 1.0; `smbd_version` reports the release,
and `smbd_hardware_aes` whether the build has hardware AES. The shared
library carries the package version (for 0.2.1, `libsmbd.0.2.1.dylib` and
its links).

### Open-file nodes

Share modes, delete-pending, and byte-range locks span every open of a
file, including other clients' opens. POSIX lacks these semantics, so zsmbd
keeps a `Node` per file system object with at least one open handle.

- **Identity.** Nodes are keyed by device and inode, so paths that reach
  one file (case variants, hard links, symlinks inside the share) share a
  node. The node records its current path, which `renameNodes` rewrites,
  for it and everything beneath it, after a successful rename.
- **Share modes.** CREATE checks the requested access and share access
  against every open on the node; a conflict is
  `STATUS_SHARING_VIOLATION`.
- **Delete-pending.** Delete-on-close and `FileDispositionInformation` mark
  the node; new opens then get `STATUS_DELETE_PENDING`, and the last close
  performs the `unlink` or `rmdir`.
- **Byte-range locks.** Kept in the node as `(offset, length, exclusive,
  owner)`. LOCK checks overlaps with other owners; READ and WRITE check
  conflicting locks of other opens. They are advisory among SMB clients
  only; local processes don't see them.
- **Lifetime.** Created on first open, freed by `dropNodeIfUnused` at the
  last close. All node operations hold the server lock.

### Change notification

A connection that changes a directory's contents (create, delete, rename,
or closing a handle that wrote data or changed the size) calls
`dirChanged(dir_path, origin)`. That takes a reference on every registered
connection under the lock, unlocks, and calls each one's
`completeNotifies`, which completes any CHANGE_NOTIFY pending on that
directory. A pending notify matches its directory, or with watch-tree
anything beneath it, ignoring ASCII case: host paths keep each client's
spelling, which on a case-insensitive file system names one directory many
ways, and on a case-sensitive one a mismatch costs only a needless re-list.
A connection writes its own completions; another's go into the watcher's
`outbox`, written by one task per watcher (`drainOutbox`, in the server's
group), so a client that stops reading blocks only that task, never the
connection that changed the directory. Completions report
`STATUS_NOTIFY_ENUM_DIR` ("something changed, re-list"), which every client
accepts, rather than per-entry records. Finder and Explorer windows thus
stay current for changes made through zsmbd; changes made directly on the
host are not detected.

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

[wire.zig](src/shared/wire.zig) holds the shared codec: bounds-checked
reads (`wire.slice` returns `error.Malformed` rather than trapping), a
growable little-endian output buffer with reserve-then-patch offsets, and
UTF-8 ⇄ UTF-16LE conversion that replaces invalid sequences with U+FFFD
instead of failing. Everything above the socket works in UTF-8.

### 7.2 Connection handler (`conn.zig`)

The handler owns one TCP connection from accept to close. Its data:

- `Session`: authentication state, user identity, the NTLM exchange in
  progress, the signing and encryption keys, the 3.1.1 preauthentication
  hash, and its trees.
- `Tree`: a connected share with its resolved root path, read-only flag,
  and whether it is `IPC$`.
- `Open`: one handle, with its file descriptor, node, share-relative path,
  granted access, share access, create options, directory-enumeration
  cursor, optional RPC pipe, and per-open byte counters for the monitor.
- `Notify`: a pending CHANGE_NOTIFY with everything needed to complete it
  from another thread.

[smb/server.zig](src/smb/server.zig) uses these `Conn` members:

| Member | Used for |
|---|---|
| `id: u64` | Shown in the monitor; the key for kicking a connection. |
| `stream: std.Io.net.Stream` | `Server.kick` calls `stream.shutdown(io, .both)` from the web thread to drop a client. |
| `ref()` / `unref()` | Reference count. `Server.dirChanged` takes a reference on every connection before touching it from another thread; the connection is freed only when the count reaches zero (section 9). |
| `completeNotifies(dir_path, origin)` | Called from any thread when a directory changed (section 6). |

The `Conn` core also holds the negotiated parameters (`files.Negotiated`),
the open-handle table (`files.Opens`), the pending-notify queue
(`queueNotify`, `cleanupNotifies`), and the write path (`writeMessage`:
sign, seal in a transform header, frame, and write under the write mutex).
Each `Notify` copies its session's signing and encryption keys, so another
thread can complete it without touching the session. The request loop
(`serve`, `handleFrame`, `processChain`) handles framing, compound chains,
credits, ECHO, LOGOFF, TREE_DISCONNECT, CANCEL, and dispatch to
[files.zig](src/smb/files.zig); NEGOTIATE, SESSION_SETUP, and TREE_CONNECT
are in [handshake.zig](src/smb/handshake.zig). Anything before NEGOTIATE, a
second NEGOTIATE, or a NEGOTIATE inside a compound closes the connection.
Threading rules are in section 9.

**Limits before sign-in.** At most 1024 connections in all
(`Server.max_connections`) and 256 from one address
(`max_host_connections`; more are closed at once); a frame buffer that
grows only as the payload arrives (at most twice what was sent); at most 64
sessions per connection; and per in-progress session at most 1 KiB each of
NTLM NEGOTIATE and SPNEGO mechTypes, kept for the MICs.

**Timeouts** (60 s, `Server.io_timeout`). Until a session signs in (or a
guest reaches a share), each frame must arrive in time; afterward a client
may idle indefinitely, as with Samba, since mapped drives do. Always, a
frame's rest must follow its length, and a write must be taken, in time,
or the connection drops (a write timeout shuts the socket down, ending the
connection's own read).

**Signing and sealing.**
- Requests on signing sessions, and requests flagged signed, must carry a
  valid AES-CMAC signature (`signatureValid`, constant-time compare;
  sessions without a key never verify), or get `STATUS_ACCESS_DENIED`.
- Replies are signed on signing sessions, whenever the request was signed,
  and for the final SESSION_SETUP and LOGOFF (whose key is copied before the
  session is freed); an error reply uses the session the chain had found.
- A transform frame (`transformSession`, `unseal`) must name a session with
  keys, give `OriginalMessageSize` equal to its payload, flag AES
  encryption, and arrive after a cipher was negotiated; it is decrypted with
  the session's decryption key, and every unrelated request inside must name
  the same session. Any failure closes the connection. A decrypted chain
  skips signature checks and is answered sealed with a copy of the session's
  encryption key (`Reply.seal`), even if the chain logged off.
- Plain requests on encrypting sessions get `STATUS_ACCESS_DENIED`; a plain
  CANCEL there is ignored.
- A CANCEL is verified only when flagged signed, and finds its target by
  async or message ID on the connection, whatever session it names (MS-SMB2
  3.3.5.16), except that a plain CANCEL can't end a notify requested sealed.

Request processing per frame:

1. Read the 4-byte length, reject frames over `max_io_size + 64 KiB`
   (4 MiB + 64 KiB), and read the frame.
2. Unseal a transform frame (above). Reject an unencrypted message on a
   session or tree that requires encryption.
3. Answer an SMB1 NEGOTIATE (`0xFF 'SMB'`) offering `SMB 2.???` with an
   SMB2 NEGOTIATE response for the wildcard dialect `0x02FF` (section 7.3);
   any other SMB1 traffic closes the connection.
4. Walk the compound chain: per message, verify the signature, inherit
   related state, dispatch, and build the response with the same message
   ID, the granted credits, and the status.
5. Sign each response, concatenate the chain, seal it as one transform
   when needed, and write it under the write mutex.

**Credits** (`Credits`): each response grants what the request asked for (at
least one), keeping at most 8192 message IDs outstanding. A request spends
`max(CreditCharge, 1)` consecutive IDs; an ID outside the window or already
spent closes the connection, and a charge below one per 64 KiB of payload
gets `STATUS_INVALID_PARAMETER`. CANCEL spends no ID.

**Compound chains**: each message must be 8-byte aligned and inside the
frame. The responses go out in one frame of at most 16 MiB, so once they
come within one maximal response of that, the rest of the chain fails with
`STATUS_INSUFFICIENT_RESOURCES` (as Windows does) rather than buffering
more. A related request inherits the previous one's session, tree, and file
ID, is invalid first in a chain, and fails with its predecessor's status.
The exception is a CLOSE of a handle a CREATE in the chain opened: it
closes the handle and reports its own status, as Samba does. Linux's kernel
client never closes such a handle again (a non-empty `rmdir` would leave
its delete-pending handle behind), and macOS does so only after a failed
CLOSE, an extra round trip on each of its many name probes. Responses are
padded to 8 bytes, linked, and then each is signed.

**Asynchronous operations**: only CHANGE_NOTIFY. It needs a handle that can
list the directory, a connection holds at most 1024, and one requested
encrypted completes sealed even on a session that doesn't require it. It
gets an interim `STATUS_PENDING` response with an async ID; CANCEL, CLOSE of
the directory handle, tree disconnect, logoff, or connection teardown
completes it with `STATUS_CANCELLED` or `STATUS_NOTIFY_CLEANUP`. The interim
goes out with its frame's other responses, and a completion that comes
while the frame is still being answered (from a later request in the
compound, or another connection's change) is held until they are written,
so it never overtakes its interim. Blocking byte-range locks are refused,
not queued (LOCK, section 7.6); clients retry.

### 7.3 NEGOTIATE

The server picks the highest dialect, 3.1.1 or later, that both sides
support (today only 3.1.1); a NEGOTIATE offering none gets
`STATUS_NOT_SUPPORTED` and the connection closes. It advertises only
`large_mtu` (3.1.1 negotiates encryption by context), never leasing,
multichannel, persistent handles, or DFS. Read, write, and transact sizes
are 4 MiB. The security buffer carries the SPNEGO `NegTokenInit` offering
only NTLMSSP, with the conventional
`not_defined_in_RFC4178@please_ignore` hint that Windows expects.

Negotiate contexts:

- **Preauthentication integrity:** exactly one context is required (else
  `STATUS_INVALID_PARAMETER`), offering SHA-512 (else
  `STATUS_SMB_NO_PREAUTH_INTEGRITY_HASH_OVERLAP`). The response carries a
  32-byte random salt. The connection's running hash covers the NEGOTIATE
  request and response; each session continues it through its
  SESSION_SETUP exchange. The final value is the KDF context for that
  session's keys, binding them to the exact negotiation and defeating
  downgrade attacks.
- **Encryption:** AES-128-GCM if offered, else AES-128-CCM; the 256-bit
  ciphers are not offered. With no cipher in common, the response names
  cipher 0, the session is unencrypted, and it is refused when `encrypt` is
  on.
- **Signing:** AES-CMAC; a signing context that omits it gets
  `STATUS_SMB_NO_SIGNING_ALGORITHM_OVERLAP`.
- **Compression, RDMA, transport, and netname** contexts are ignored. A
  repeated encryption, signing, compression, or RDMA context gets
  `STATUS_INVALID_PARAMETER`.

An SMB1 NEGOTIATE offering `SMB 2.???`, as the first frame only, gets an
SMB2 NEGOTIATE response for the wildcard dialect with one credit, so clients
that open with SMB1 upgrade; the client's SMB2 NEGOTIATE then uses message
ID 1.

`FSCTL_VALIDATE_NEGOTIATE_INFO` drops the connection, as MS-SMB2
3.3.5.15.12 requires for 3.1.1.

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

`ntlm.Server.challengeFor` makes a random 8-byte challenge and the target
info AV pairs; `ntlm.authenticate` takes the user's NT hash, checks the
NTLMv2 response, and derives the session key and the SMB keys.

- [spnego.zig](src/smb/auth/spnego.zig) accepts SPNEGO-wrapped tokens or
  raw NTLMSSP, records the client's DER `mechTypes` list (for the
  mechListMIC), and builds `NegTokenResp` messages.
- [ntlm.zig](src/smb/auth/ntlm.zig) builds the CHALLENGE with NetBIOS and
  DNS names and a timestamp, then verifies AUTHENTICATE. Only NTLMv2
  responses are accepted; an NT response shorter than an NTLMv2 blob fails
  with `STATUS_LOGON_FAILURE`. When the blob's `MsvAvFlags` says the client
  sent a MIC, the AUTHENTICATE MIC (HMAC-MD5 of the exported session key
  over the NEGOTIATE, CHALLENGE, and AUTHENTICATE messages) must verify. A
  random session key (key exchange) is used only with sign or seal and must
  be 16 bytes, else the logon fails. The proof is computed against the
  domain as sent, upper-cased, and empty, since clients differ. Comparison
  is constant-time. With key exchange, the exported session key is
  RC4-decrypted with the base key.
- An empty user with empty responses is an anonymous (null) session. It may
  connect only to `IPC$` and to `guest_ok` shares, and it can't sign, so it
  is refused when signing is required unless it touches only `IPC$`.
- Every failure increments `logon_failures` and is logged with the
  connection and user name, but the response never says whether the user or
  the password was wrong. A failed exchange removes its session.
- `handshake.sessionSetup` drives the exchange. A request with session ID 0
  starts a session (at most 64 per connection, finished or not) whose
  preauth hash starts from the connection's; each request, and each
  `MORE_PROCESSING_REQUIRED` response, extends it, and keys are derived
  after the final request. SESSION_SETUP must be alone in its frame (else
  `STATUS_INVALID_PARAMETER`). An empty token gets the server's
  `NegTokenInit`; an optimistic token for another mechanism gets a
  `NegTokenResp` naming NTLMSSP. A client mechListMIC must verify, and the
  reply then carries the server's. The final response is signed for
  non-anonymous sessions.
- Not supported: binding (`STATUS_REQUEST_NOT_ACCEPTED`), reauthentication
  of a valid session (`STATUS_REQUEST_NOT_ACCEPTED`), and
  `PreviousSessionId` (ignored).

Key derivation (MS-SMB2 3.1.4.2), all with `crypto.kdf` (HMAC-SHA256 counter
mode, 128-bit output):

| Key | Label | Context |
|---|---|---|
| Signing | `SMBSigningKey` | preauth hash |
| Server → client encryption | `SMBS2CCipherKey` | preauth hash |
| Client → server decryption | `SMBC2SCipherKey` | preauth hash |

Signing uses AES-CMAC (`crypto.cmacSig`). Encryption uses AES-CCM
(`crypto.ccmEncrypt`, with SMB's 11-byte nonce, written in Zig because
`std` offers only other nonce sizes) or AES-128-GCM (`crypto.gcmEncrypt`, a
wrapper over `std`). The preauth hash chain is `crypto.preauthExtend`. Each
encrypted message uses a fresh random nonce; the AEAD's associated data is
the transform header from the nonce onward.

Policy from settings: `signing_required` sets the NEGOTIATE security mode
and makes the server reject unsigned requests on authenticated sessions; a
client whose SESSION_SETUP security mode requires signing gets a signing
session too. `encrypt` sets `SMB2_SESSION_FLAG_ENCRYPT_DATA` on every
session, so all traffic after SESSION_SETUP must be encrypted.

### 7.5 TREE_CONNECT

The path `\\server\share` is split; the server part is not checked, and the
share part must be 1 to 80 characters without `\ / : * ? " < > |` or control
characters (else `STATUS_BAD_NETWORK_NAME`). The share is looked up
(case-insensitively) at connect time, so share edits reach new connections
without a restart. `IPC$` is synthesized, never stored. The share's path is
resolved with `realpath` and must be a directory (else
`STATUS_BAD_NETWORK_NAME`, logged); that canonical root is what later path
checks compare against. An anonymous session reaches `IPC$`, and other
shares only when they are `guest_ok` and signing is not required (else
`STATUS_ACCESS_DENIED`). A session holds at most 256 trees. The tree's
maximal access is all file rights, or read and execute only for read-only
shares and `IPC$`; CREATE grants never exceed it. Shares get `no_caching`
flags (consistent with having no oplocks) and `encrypt_data` when
encryption is required.

### 7.6 File operations: `files.zig`

[files.zig](src/smb/files.zig) implements CREATE, CLOSE, FLUSH, READ, WRITE,
LOCK, IOCTL, QUERY_DIRECTORY, CHANGE_NOTIFY, QUERY_INFO, and SET_INFO on top
of [vfs.zig](src/smb/vfs.zig) and the node table.

The contract with the handler:

- The handler checks the session, tree, and signature, then calls
  `dispatch(ctx, cmd, msg, out)`. `ctx` holds the connection, session,
  tree, and the file ID inherited from the previous related request. `msg`
  is the whole message (request offsets count from the header). `out`
  already holds the 64-byte response header.
- `dispatch` appends the response body, or the standard error body, and
  returns a `Reply`: the status, the file ID CREATE opened (for related
  requests), a `Notify` to queue when the status is `STATUS_PENDING`, and
  whether to drop the connection (any VALIDATE_NEGOTIATE_INFO).
- A file ID of all ones means "the previous related request's file". A file
  ID that is unknown, or belongs to another session or tree, gets
  `STATUS_FILE_CLOSED`.
- `closeOpen` and `closeAll` (by session or tree) close handles for
  TREE_DISCONNECT, LOGOFF, and teardown. Closing releases the node entry
  and locks, performs a pending delete on the last close, completes the
  handle's CHANGE_NOTIFYs with `STATUS_NOTIFY_CLEANUP`, and reports a change
  to the parent directory if the handle wrote data.

Commands:

- **CREATE** normalizes the name, resolves it inside the share, applies the
  disposition (supersede, open, create, open-if, overwrite, overwrite-if),
  checks directory versus non-directory options, computes granted access
  from the requested mask, `MAXIMUM_ALLOWED`, the tree maximum, and the
  read-only attribute, then opens the file with `O_NOFOLLOW` semantics from
  the resolver. Share modes and delete-pending are checked against the node
  in the same locked step that registers the open, so two racing opens
  can't both pass; overwrite and supersede truncate only after that check.
  Attribute-only opens of a file the server can't read keep no descriptor
  and work from the node's path. On `IPC$`, CREATE opens the `srvsvc` pipe.
  The response carries times, sizes, and attributes from `vfs.Info`.
  Unimplemented create contexts (leases, durable handles, and so on) are
  ignored, which clients treat as "not granted". `MxAc` (maximal access)
  and `QFid` (on-disk ID) are answered because Windows and macOS ask for
  them on nearly every open.
- **READ and WRITE** use `pread` and `pwrite` at the request's offset, up
  to 4 MiB, after a byte-range lock check; writes are not cached. A write to
  offset all-ones appends. Other handles' exclusive locks block reads and
  writes; shared locks block writes, including the owner's.
- **LOCK** applies a request's locks all or nothing and refuses conflicts
  at once with `STATUS_LOCK_NOT_GRANTED`. An unlock must match a lock of the
  same handle exactly (else `STATUS_RANGE_NOT_LOCKED`).
- **QUERY_DIRECTORY** needs `FILE_LIST_DIRECTORY` on the handle (else
  `STATUS_ACCESS_DENIED`). It snapshots the directory's names on the first
  call (or on `restart_scans`), filters them with `vfs.wildcardMatch` (which
  understands the DOS wildcards `<`, `>`, and `"`), stats each entry, and
  fills as many entries as fit. `.` and `..` are synthesized (`..` of the
  share root reports the root itself). A symlink entry is resolved like a
  path and left out when it leaves the share. Supported classes: directory,
  full, both, ID-both, ID-full, and names.
- **CHANGE_NOTIFY** on a directory handle returns `STATUS_PENDING` with a
  `Notify` for the handler to queue (section 6).
- **QUERY_INFO and SET_INFO** cover the file classes in common use (basic,
  standard, internal, EA, access, position, mode, alignment, all, network
  open, attribute tag, stream, and normalized name), the file system classes
  (volume, size, full size, device, attribute, and sector size, from
  `vfs.volInfo`), and a synthesized security descriptor granting Everyone
  what the tree allows. The attribute classes (basic, all, network open,
  attribute tag) need `FILE_READ_ATTRIBUTES` on the handle. A buffer too
  small for a class's fixed part gets `STATUS_INFO_LENGTH_MISMATCH`; a
  variable-size class (all, name, normalized name, stream, volume, file
  system attribute) given at least that much gets what fits and
  `STATUS_BUFFER_OVERFLOW`. SET_INFO handles times, size (end of file and
  allocation), disposition, rename (including replace-if-exists), and the
  read-only attribute, which maps to the owner write permission. Security
  descriptor changes are accepted and ignored. Renames name the target from
  the share root (a nonzero `RootDirectory` is `STATUS_INVALID_PARAMETER`);
  they refuse a target that is a directory or open, and a directory with
  anything open beneath it. A case-only rename goes through a temporary
  name, since on a case-insensitive file system Linux's rename(2) between
  two spellings of one file does nothing. Deleting a non-empty directory
  fails with `STATUS_DIRECTORY_NOT_EMPTY`. The share root can be neither
  renamed nor deleted.
- **IOCTL** answers validate-negotiate-info, pipe transceive (for `IPC$`),
  server-side copy (`FSCTL_SRV_COPYCHUNK` and
  `FSCTL_SRV_REQUEST_RESUME_KEY`, so copies within the server don't cross
  the network; at most 256 chunks of 1 MiB and 16 MiB per request), and
  set-sparse (a no-op). Everything else, including network interface
  queries and DFS referrals, returns `STATUS_NOT_SUPPORTED` or
  `STATUS_FS_DRIVER_REQUIRED` as clients expect.

### 7.7 File system confinement: `vfs.zig`

Mapping client paths to host paths is the most security-sensitive code. It
runs in two steps.

**`normalize`** turns the client's backslash-separated UTF-8 path into a
`/`-separated relative path. It strips a trailing `::$DATA`, drops empty and
`.` components, and rejects `..`, `:` (and so every named stream), control
characters, and the other Windows-illegal characters. A client can never
express a path that climbs out of the share.

**`resolve`** walks the normalized path one component at a time from the
share's canonical root:

- Each component is `lstat`ed. If missing, a case-insensitive match is
  sought in the parent, giving Windows and macOS clients the
  case-insensitivity they expect on case-sensitive Linux file systems.
- A symbolic link is followed only if its `realpath` stays under the share
  root; otherwise the lookup fails with access denied. Dangling or looping
  links are treated as absent.
- A missing intermediate component is `STATUS_OBJECT_PATH_NOT_FOUND`; a
  missing final component is returned as "does not exist yet", so CREATE
  can create it.

The rest of [vfs.zig](src/smb/vfs.zig) is a thin errno-to-error layer over
POSIX calls (open, `pread`, `pwrite`, `fstat`/`statx`, `mkdir`, `unlink`,
`rename`, `futimens`, `fchmod`, `fsync`, and `statvfs`/`statfs`), plus
`status`, which maps each error to the NTSTATUS clients expect.
[proto.zig](src/smb/proto.zig) converts file times between Unix and NT
(100-nanosecond intervals since 1601). Attributes are derived: directory,
read-only (no owner write bit), hidden (name starts with a dot), and archive
or normal for regular files. A 64-bit file ID is the inode number on the
share root's device (kept in the tree at tree connect); on a file system
mounted inside the share, it is a fixed hash of device and inode with the
top bit set, so nested mounts (such as a child ZFS dataset, whose root has
its parent's inode) don't collide. The `QFid` create context carries the
same ID, with the share root's device as its volume ID. A rename across
devices is `STATUS_NOT_SAME_DEVICE`, so clients copy instead.

A known residual race: a local process could swap a directory for a symlink
between resolution and open. zsmbd assumes hostile local users don't
manipulate the directories it serves.

### 7.8 Share browsing: `rpc.zig`

Clients list shares by opening the named pipe `srvsvc` on `IPC$` and
speaking DCE/RPC. `rpc.Pipe` is a byte-stream state machine: WRITE (or the
transceive IOCTL) feeds bytes in, complete PDUs are processed, and READ
drains queued responses. It implements BIND and ALTER_CONTEXT (NDR transfer
syntax, with bind-time feature negotiation acknowledged), request fragment
reassembly, and two operations: `NetrShareEnum` (levels 0 and 1) and
`NetrShareGetInfo`. Anything else returns an RPC fault, and a request
before a bind is refused. Input is parsed in one pass, and once 256 KiB of
responses wait unread, further requests are refused and the rest of the
input dropped, so a flood of tiny PDUs costs neither quadratic copying nor
unbounded memory. The caller passes the share list for each call, so the
pipe never touches the store. The other pipes clients probe (`lsarpc`,
`samr`, `wkssvc`) are refused at CREATE with
`STATUS_OBJECT_NAME_NOT_FOUND`, which clients handle.

---

## 8. Admin web server: `web/server.zig`

### Serving

`Admin.serve` listens on the `--web` address (a bare port means
`127.0.0.1`), spawns a detached thread per HTTP connection, and uses
`std.http.Server` with keep-alive. Each request gets an arena freed when it
ends. Request bodies are capped at 64 KiB, and `Expect: 100-continue` is
refused. The UI is one HTML file embedded with `@embedFile`, so the server
needs no files on disk. It is served with a strict Content Security Policy:
inline script and style only, same-origin `fetch`, no framing, and
`'wasm-unsafe-eval'` so the page can instantiate the hashing module.

`GET /nthash.wasm` serves [src/nthash_wasm.zig](src/nthash_wasm.zig):
`crypto.ntHash` built by [build.zig](build.zig) for `wasm32-freestanding`
(ReleaseSafe, stripped, about 11 KB) and embedded through a generated
`nthash_wasm` module, so the browser computes NT hashes, and rates strength,
with exactly the server's code. Its interface:
- JavaScript writes the UTF-8 password at `input_ptr()` (at most 1 KiB).
- It calls `nt_hash(len)`, which hashes the input and wipes it.
- It reads the 16-byte result at `output_ptr()`.
- For the strength meter, it calls `strength(len)` instead, which returns
  the estimated bits in the low 16 bits and the level (0 weak, 1 fair, 2
  strong) above them, and also wipes the input.

### Security model

- **Login** (`POST /api/login`) accepts only users with a web password and
  checks only that password (section 4). Success creates a 256-bit random
  session token held in memory and set as `zsmbd_session` with `HttpOnly;
  SameSite=Strict`. Sessions expire after 12 hours of inactivity (sliding)
  and end when their user is deleted or the web password changes, however
  the change was made: each request compares the current web password hash
  with a SHA-256 fingerprint taken at sign-in, which catches CLI changes
  that never reached the control socket and hand edits. A restart logs
  everyone out.
- **CSRF**: every POST, PUT, and DELETE must carry `X-Zsmbd: 1`. Browsers
  won't add a custom header to a cross-origin request without a CORS
  preflight, which the server never answers favorably, so a hostile page
  can't forge state changes even if the cookie were sent.
- **DNS rebinding**: on a loopback address the console answers only
  requests whose `Host` is `localhost`, a `127.x.x.x` address, or `[::1]`
  (any port); others get 421, since a page whose own name was made to
  resolve to 127.0.0.1 names that site instead. On any other address there
  is no check, since the names clients use aren't known.
- **Transport**: plain HTTP, on localhost by default. Exposing it
  elsewhere (`--web 0.0.0.0:8445`) is deliberate and should sit behind a TLS
  proxy or SSH tunnel.

### JSON API

| Method and path | Purpose |
|---|---|
| `POST /api/login`, `POST /api/logout`, `GET /api/me` | Session management. |
| `GET /api/activity` | Live connections, recent events, and counters (from `Live.writeActivity`). |
| `POST /api/kick` | Drop a client connection by ID. |
| `GET`, `PUT`, `DELETE /api/shares` | List, create or replace, and delete shares. |
| `GET`, `PUT`, `DELETE /api/users` | List users (`name`, `has_smb`, `has_web`, a derived `access` label, and `created`); create a user (with no passwords unless given), set its SMB password (`smb_password`, or `nt_hash` as 32 hex digits, not both) or `web_password`, or clear them (`no_smb_password`, `no_web_password`); delete a user. Empty or absent passwords stay unchanged, a password can't be both set and cleared, and unknown fields are refused. `warnings` carries both-passwords and weak-password warnings. |
| `GET`, `PUT /api/settings` | Read all settings with defaults and help text; update any subset. |

Validation errors come back as HTTP 400 with the CLI's messages, since both
use `auth.describe`.

### Coupling to the SMB side: `web.Live`

The web server doesn't import [smb/server.zig](src/smb/server.zig); it
holds a `Live` value, a context pointer and five function pointers:

- `writeActivity` writes the activity view (below).
- `kick` drops a connection by ID.
- `reload` re-reads settings after a save.
- `shareChanged` and `userChanged` drop the connections whose access a
  share or user change tightened.

The defaults report `"smb_running": false`, so the admin server runs, and is
tested, without the SMB side. `serve` ([cli.zig](src/cli.zig), the one place
that sees both sides) points `Live` at `Server.writeActivity`, `Server.kick`
(which shuts the socket down so the connection's own task tears it down),
and a reload that reads `auth.serverSettings` into `Server.setConfig` (a
bad value is logged and the old settings stay).

The activity view is
`{"smb_running","server":{name,port,start_ms,now_ms},"connections":[`
`{id,peer,connected_ms,opens,sessions:[{id,user,anonymous,since_ms,`
`trees:[{id,share,read_only,since_ms}]}]}],"events":[{time_ms,conn_id,`
`kind,msg}],"stats":{…}}`, events oldest first (up to 512). A connection's
sessions and trees belong to its own thread, so the view reads copies kept
under the server lock: `Server.watch` has one row per valid session or
tree, added in [handshake.zig](src/smb/handshake.zig) (logon, TREE_CONNECT)
and removed by LOGOFF, TREE_DISCONNECT, and `removeConn`. `opens` counts
file and directory handles from the node table, and `peer` is the client's
address, set at accept.

**Share changes and connected clients.** Each `Tree` copies the share's
flags at TREE_CONNECT, so changes reach later connections, while
tightening (the cases in [AGENTS.md](AGENTS.md)) also revokes access
already held. After a change the web handlers, and the control socket for
CLI changes, call `shareChanged` and `userChanged`. `Server.reconcileShare`
compares the host's share with the `Server.watch` rows (each tree's share,
configured path, and read-only flag), and `staleOnShare` picks the
connections to shut down, so each client reconnects under the new rules:
writable trees of a now read-only share, any tree of a moved or deleted
share, and anonymous sessions on it once guests are off. `reconcileUser`
drops a user's connections when they lost their SMB password or were
deleted. A kick (`share readwrite --kick`, `share guest --kick`, or `"kick":
"writable"` or `"guests"` in the `PUT` body; `"none"` or no `kick` asks for
neither) makes `staleOnShare` also pick trees opened read-only on a share
now writable, or anonymous sessions on a share now open to guests (a
refused guest has no tree to find it by). `Server.setConfig` (a console
save, or `set`) uses `staleOnSettings` likewise for settings. The response
of `PUT` and `DELETE /api/shares` reports `disconnected`, and the Shares
panel asks first, counting connections from `/api/activity`.

### Control socket: `control/control.zig`

The CLI is another process and can't touch a running server's connections,
so after writing the store it tells `serve` over a Unix domain socket, and
`serve` re-checks as in the previous section.

- **Where.** As in [AGENTS.md](AGENTS.md); `serve` and the CLI derive the
  path from the same flags. Over 100 bytes (the OS limit is 104 on macOS),
  `serve` warns and the CLI is silent.
- **Who.** `serve` binds with umask 0177 and accepts only the same user or
  root, checked on every connection (`SO_PEERCRED` on Linux, `getpeereid`
  elsewhere). A leftover socket is replaced only when nothing answers; a
  live one stops a second server (a warning, not a failure), and a regular
  file at the path is never touched. A normal exit removes the file.
- **What.** One request line per connection (at most 256 bytes, 2 s
  timeouts), one reply line (and, for `list`, the lines it counts):

  ```
  share NAME      -> ok N | err TEXT
  share-kick writable|guests NAME -> ok N | err TEXT
  user NAME       -> ok N | err TEXT
  settings        -> ok 0 | err TEXT
  web start [[ADDR:]PORT] -> msg TEXT | err TEXT
  web stop        -> msg TEXT
  list users      -> list N, then N lines
  list shares     -> list N, then N lines
  ```

  `N` is the number of connections dropped. A request names only what
  changed, so it can make the server do no more than re-check (and, with
  `share-kick`, kick). `web` starts or stops the console (`Admin.start`/`stop`;
  a new listener thread per start, `generation` ending old keep-alive
  connections); an omitted address reuses `Admin.last_addr`. `list`
  replies with the lines `user list` or `share list` would print from
  `serve`'s own store, which holds its ephemeral entries, so the CLI shows
  them (marked `ephemeral`) while a `serve` runs; the CLI first checks that
  the socket is its user's or root's. New verbs (a log level, shutdown)
  would go in `parse` and `Hooks`.
- **Lifetime.** The listener serves requests one at a time in an `std.Io`
  task. `Listener.stop` cancels it (after the request in progress), removes
  the socket file, closes the socket, and frees the listener, so nothing
  can touch a freed listener.
- **CLI.** After `share`, `user`, and `set`, it sends the matching line and
  prints only when something was dropped, or a warning if the socket
  refuses it.
- **Wiring.** [cli.zig](src/cli.zig) passes `control.Hooks` to
  `Listener.start`, with the same server functions as `web.Live`.

### Browser UI (`index.html`, partly written)

A single page with no build step and no external assets. So far:
- **Sign-in** with the web password, and sign-out.
- **Set SMB password**, defaulting to the signed-in user. It loads
  `/nthash.wasm` and runs a self-test (the NT hash of `password` must be
  `8846f7eaee8fb117ad06bdd830b7586c`). A live strength meter rates the
  password as typed, and says so when the browser can't run the estimator.
  On submit it checks only that the two entries match, then sends
  `nt_hash`, or `password` when browser hashing is unavailable, and shows
  any warnings returned.
- **Shares** panel: each share with its path and comment, an `ephemeral`
  badge, and Read-only and Allow guests switches (real checkboxes, so
  keyboards and screen readers work). A switch sends the whole share in a
  `PUT /api/shares` with that flag flipped, disables the row's switches
  while saving, then redraws from `GET /api/shares`; a failure puts the
  switch back and shows the server's message, and warnings (such as the
  ephemeral one) appear under the list. The panel says changes apply to new
  connections ("Coupling to the SMB side" above).

Every mutating `fetch` sends `X-Zsmbd: 1`.

---

## 9. Concurrency model

| Shared thing | Protection | Notes |
|---|---|---|
| SQLite | `Db.mutex` (plus SQLite's own full mutex) | Short critical sections; results copied out before unlock. |
| `server.Server` registries, nodes, config, and events | `Server.mutex` | Structural changes to a connection's sessions, trees, and opens also take it, so the monitor can read them safely. |
| Counters | atomics | No lock. |
| A connection's socket writes | per-connection write mutex | Writers are the connection's own thread and threads completing its CHANGE_NOTIFYs. |
| A connection's pending notifies | per-connection mutex | Read and removed by other threads. |
| Web sessions | `Admin.mutex` | |

Rules that keep this deadlock-free:

1. Lock order is `Server.mutex` → per-connection mutexes. `Db.mutex` is a
   leaf: no other lock is acquired while it is held, and the server lock is
   never held across a database call.
2. No socket I/O happens while `Server.mutex` is held. `dirChanged` and the
   monitor copy what they need, take references, and unlock first.
3. Only a connection's own thread mutates its sessions, trees, and opens, so
   that thread can read them without locking.

Each SMB connection runs as a task in the server's `Io.Group` (section 6,
"Embedding"), on `std.Io.Threaded` a pooled OS thread; "thread" below means
that task. Connection lifetime is reference-counted, and the connection
thread owns the initial reference. On exit it marks the connection closed
(making `completeNotifies` a no-op), closes its opens (releasing nodes and
locks, and performing delete-pending unlinks), unregisters with
`removeConn`, and drops its reference. The last `unref`, possibly on a
thread completing a notify, closes the socket and frees the memory.

A kick shuts the socket down, so the owning thread's blocked read fails
and it does the cleanup. `Server.stop` does this for every connection and
waits for their tasks, so it may not be called from one of them (or from a
host callback).

---

## 10. Error handling

- Protocol parsing never trusts lengths: `wire.slice` and the TLV parser
  return `error.Malformed`, which becomes `STATUS_INVALID_PARAMETER` for one
  request. Framing errors, or a bad signature or decryption failure on an
  authenticated session, close the connection.
- File system errors go through `vfs.mapErrno` and `vfs.status` to a fixed,
  tested set of NTSTATUS codes.
- Out-of-memory in a request becomes `STATUS_INSUFFICIENT_RESOURCES` for that
  request rather than a crash.
- Every connection thread catches all errors at its top level, logs one
  event, and tears down; one misbehaving client can't take down the process.
- Admin API handlers return JSON errors with HTTP status codes; unexpected
  errors close only that HTTP connection.

---

## 11. Platform notes

| Concern | Linux | macOS |
|---|---|---|
| File metadata | `statx` for birth time when available | `stat` with `st_birthtimespec` |
| Volume sizes | `statvfs` | `statfs` (Darwin struct layout declared in [vfs.zig](src/smb/vfs.zig)) |
| Case sensitivity | usually case-sensitive; resolver falls back to a case-insensitive scan | APFS is usually case-insensitive already; the fallback rarely runs |
| Port 445 | needs root or `CAP_NET_BIND_SERVICE` | needs root, and the built-in `smbd` must be off; macOS share listing (`smbutil view`) works only on 445 |
| SQLite | distribution package (Fedora `sqlite-devel`, Alpine `sqlite-dev`) | system `libsqlite3` from the SDK; `-Dsqlite-prefix` for Homebrew |

Supported build targets are macOS and Linux on x86_64 and aarch64.

---

## 12. Build and test

The commands are in [AGENTS.md](AGENTS.md); this section adds what they
cover.

- `zig build` (`zig build run -- …` runs it) first compiles
  [src/nthash_wasm.zig](src/nthash_wasm.zig) to WebAssembly and embeds it.
  The version, from [build.zig.zon](build.zig.zon) alone, reaches the code
  as `@import("build_options").version` (`zsmbd --version`, the startup
  log).
- `zig build test` covers every component, notably: MD4 and AES-CCM
  vectors (CCM checked against `std`'s 13-byte-nonce implementation) and
  the MS-NLMP 4.2.4 NTLMv2 vectors; the WebAssembly exports (natively,
  against the server's results); the plain-text store (comment-keeping
  edits, the users file's mode, outside edits, broken files); the file
  commands against a temporary directory (including share modes,
  delete-on-close, locks, path escapes, and server-side copy); the request
  loop (frame limits, compounds, credits, the fail-closed signature check);
  the handshake (NEGOTIATE contexts and the preauth hash, the SMB1 upgrade,
  TREE_CONNECT for read-only shares, `IPC$`, and anonymous sessions); and
  the lifecycle (a TCP client accepted by `start`, dropped by `stop`, and
  refused afterward). libsmbd's tests (all of `smb/` and
  `shared/`) build from [src/smbd.zig](src/smbd.zig) without SQLite,
  against an in-memory `TestHost`. [test/c/smoke.c](test/c/smoke.c),
  linked against `libsmbd.a`, drives the C interface: a C host, an SMB
  3.1.1 NEGOTIATE over TCP and over an adopted socket pair, stats and
  activity, stop, and a second server after the shared `Io` was freed.
- `zig build lib` installs `libsmbd.a`, the shared library, and
  [smbd.h](include/smbd.h) under `zig-out/`.
- Fuzz targets ([src/shared/fuzz.zig](src/shared/fuzz.zig)) cover every
  parser listed in [SECURITY.md](SECURITY.md). `zig build test` runs each
  on its seeds plus 400 deterministic mutations per seed; `zig build test
  --fuzz=N` adds Zig's coverage-guided fuzzer.
- `zig build check -Dtarget=x86_64-linux-gnu` (or `aarch64-linux-gnu`)
  type-checks without linking, so Linux-only paths are verified from a
  macOS machine.
- CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) builds and
  tests on Fedora and Alpine (x86_64 and aarch64) and macOS, and fuzzes for
  100K runs per push and up to 20M weekly (stopped after 5 hours, inside
  the job limit), keeping crashing inputs as artifacts. The Linux jobs run
  [test/interop/run.sh](test/interop/run.sh) in a privileged container.
  `mlugg/setup-zig` checks Zig's minisign signature, and
  [.github/zig.sh](.github/zig.sh) pins the Zig the Linux containers
  download.
- A `vX.Y.Z` tag that passes those jobs is built (ReleaseSafe) on native
  runners: Fedora for x86_64 and aarch64 glibc, Alpine for musl, and Apple
  silicon and Intel macOS. [.github/dist.sh](.github/dist.sh) splits each
  platform's build so servers and embedders take only what they use:
  `zsmbd-VERSION-PLATFORM` (`bin/zsmbd`) and `zsmbd-dev-VERSION-PLATFORM`
  (`lib/`, static and shared, and [include/smbd.h](include/smbd.h), with
  the libsmbd guide as README), each with the license and changelog. Each
  is smoke-tested where built: `zsmbd --version`, and
  [test/c/smoke.c](test/c/smoke.c) built by the system C compiler against
  the packaged `libsmbd.a` (`zig cc` can't link the glibc-2.34 archive;
  `gcc` links it, static and shared, on RHEL 9, Ubuntu 22.04, and Debian
  12). The release job checks the tag against
  [build.zig.zon](build.zig.zon), attests provenance (`gh attestation
  verify FILE --repo idiomatic/zsmbd`), and publishes with `SHA256SUMS` and
  the version's [CHANGELOG.md](CHANGELOG.md) section.
- Native runners keep the system libsqlite3: glibc builds target 2.34
  (RHEL 9, Ubuntu 22.04, Debian 12, and later; checked on all three), and
  macOS builds macOS 13. With an explicit target Zig searches no system
  library paths, so `-Dsqlite-prefix` points at the SQLite to link. The
  musl archives, for Alpine, need its `sqlite-libs`, and keep the native OS
  and ABI so Zig still finds libsqlite3.
- `-Dcpu` names a CPU with hardware AES because `std.crypto` picks
  hardware or software AES at compile time, and software AES makes signing
  about 15 times slower: `generic+aes+sha2` on aarch64 Linux,
  `x86_64_v2+aes+avx+pclmul` on x86_64 Linux (AES-NI is used only with
  AVX), `apple_m1`, and `x86_64_v3+aes+pclmul` on macOS (every Intel Mac
  macOS 13 supports). CPUs without AES instructions need a source build.
- `zsmbt` ([test/torture](test/torture/README.md)) speaks SMB 3.1.1 with
  its own encoders, sharing only [smb/proto.zig](src/smb/proto.zig) and
  [shared/crypto.zig](src/shared/crypto.zig). Suites: `negotiate`,
  `session`, `tcon`, `create`, `readwrite`, `dir`, `info`, `rename`,
  `lock`, `copychunk`, and `notify`. CI runs it on every job.
- Interoperability: Linux `smbclient` and the kernel's `mount -t cifs`
  (`vers=3.1.1`) are automated in [test/interop](test/interop/README.md);
  Windows 11 Explorer and `net use`, and macOS Finder and `mount_smbfs`,
  are tried by hand.

---

## 13. Status and next steps

| Component | State |
|---|---|
| `proto`, `wire`, `crypto`, `spnego`, `ntlm`, `vfs`, `rpc` | Written and unit-tested. |
| `db`, `auth`, CLI | Written and unit-tested. |
| Admin JSON API | Written; exercised with curl. |
| `nthash_wasm` | Unit-tested natively; checked in a browser against server-side hashing. |
| [smb/server.zig](src/smb/server.zig) | Exercised by the [files.zig](src/smb/files.zig) tests and a start-and-stop test over TCP; `serve` runs it through `start` and `wait`. |
| libsmbd ([src/smbd.zig](src/smbd.zig), [smb/host.zig](src/smb/host.zig)) | Used by zsmbd and Humboldt (in its file system VMs); checked with macOS `mount_smbfs`, the activity view, and a control-socket kick. |
| libsmbd C interface ([smbd_c.zig](src/smbd_c.zig), [include/smbd.h](include/smbd.h)) | [test/c/smoke.c](test/c/smoke.c) runs it against the static library; checked once by hand against the shared one. The header compiles as C99 and C++17. A pluggable file system is proposed in [DEVELOPMENT.md](DEVELOPMENT.md). |
| [smb/conn.zig](src/smb/conn.zig) | Unit-tested and fuzzed; tried with Linux clients (test/interop). |
| [smb/handshake.zig](src/smb/handshake.zig) | Unit-tested (SESSION_SETUP against an in-test NTLMv2 client), fuzzed, and used by the real clients below. |
| [smb/files.zig](src/smb/files.zig) | Unit-tested; tried with Linux, macOS, and Windows clients (below). |
| macOS interop | macOS 15: keys and signatures verified independently from a capture; `smbutil view` lists shares only on port 445 (elsewhere "Broken pipe", RPC error `0x16c9a042`: macOS dials 445 for the pipe). macOS 27.2 (terrarium VM, port 4450, signing required), with captures: `mount_smbfs` and Finder's Connect to Server passed shell file operations (20 MB byte-identical round trips, case-only rename, case-insensitive lookup, a refused non-empty `rmdir`, a 200-character name, `rsync -a`, `cp -c`, `chmod 444`, `flock`, a read-only share, `df`) and Finder use (200-file views, a 300-file copy keeping a tag in a `._` file, eject) with no `STATUS_ACCESS_DENIED`, so the access checks `zsmbt` found are safe for Finder. Found: a related CLOSE after a failed request reported failure while closing the handle (fixed). Client oddities: [DEVELOPMENT.md](DEVELOPMENT.md). |
| Windows 11 interop | Build 26300 (arm64, terrarium VM), port 4450 (`net use ... /TCPPORT:4450` or `New-SmbMapping -TcpPort`; a mapping belongs to one logon session), signing, and encryption after `set encrypt yes` and a restart (Windows reconnected by itself). Passed: PowerShell file operations (12 MB round trips with matching hashes, case-only rename, the read-only attribute, a Unicode name, a hidden dot-file, robocopy's second pass skipping all), Explorer with CHANGE_NOTIFY, revocation (`share readonly` and clearing the SMB password each dropped the client), and SIGTERM; no server errors. Not yet tried: guests (Windows refuses insecure guest logons by default), port 445, and Office-style locking. |
| `web.Live` over `server.Server` | Unit-tested and run live: a raw TCP client listed and kicked, a settings save reloaded, a `mount_smbfs` session and tree shown until unmount. |
| [web/index.html](src/web/index.html) | Sign-in, the SMB password form, and the Shares panel. |
| Linux interop | [test/interop/run.sh](test/interop/run.sh) passes on Fedora and Alpine (aarch64, checked locally): `smbclient` and the kernel CIFS client, with signing, encryption, guests, and the control socket. It found, and guards, two kernel-client bugs. |
| `zsmbt` | `test/torture`: 169 tests, passing on macOS, Fedora, and Alpine (aarch64, checked locally). Found and fixed: four departures from MS-SMB2 (listing and attribute queries through handles without the right access, short buffers for variable-size QUERY_INFO classes, an ignored rename `RootDirectory`) and, on Linux, case-only renames doing nothing on a case-insensitive file system. `notify` guards CANCEL, which once ignored unsigned requests and those naming no session, leaving clients waiting forever (a suspect in macOS unmount hangs Humboldt found). To come: raw mode, compounds and credits, encryption, and hostile input. |
| CI | Section 12. |
