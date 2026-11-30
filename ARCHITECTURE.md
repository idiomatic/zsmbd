# zsmbd architecture

> **Style note for maintainers and agents:** this document is exempt from the
> succinct-specification rule. Automatic updates keep it in long form: explain
> each design in full prose, including the rationale, trade-offs, and
> examples, rather than reducing it to terse requirements. The succinct
> summary of decisions lives in [AGENTS.md](AGENTS.md).

zsmbd is a small SMB 3 file server for Linux and macOS hosts, written entirely
in Zig, that serves Windows, macOS, and Linux clients. It ships as one binary
that contains the SMB server, an embedded admin web server, and a command-line
tool for managing the same configuration. All persistent state lives in one
SQLite database file or, if preferred, in two plain-text files.

This document describes how the pieces fit together: the process and thread
model, each module's responsibility, the data that flows between them, and the
security decisions behind them. It covers what exists; plans not yet built
are in [DEVELOPMENT.md](DEVELOPMENT.md), and the requirements themselves in
[AGENTS.md](AGENTS.md). Section references written as "MS-SMB2 x.y" are to
Microsoft's SMB2/3 protocol specification.

---

## 1. Goals and constraints

| Goal | Consequence for the design |
|---|---|
| Fewest configuration options | Every setting has a working default. No configuration file is needed. The command line takes where things are stored (a database, plain-text files for settings with shares and for users, or memory), listen addresses, the control socket's path, and `serve`'s ephemeral shares and logins. Four settings exist in total, edited from the web UI, the CLI, or the text file. |
| SMB 3.1.1 as the minimum | No older dialect is negotiated, so there is one signing algorithm, one key derivation, and preauthentication integrity on every connection. Windows 10 and later, macOS, and Linux all speak it; Windows 8.1 and older, and embedded clients limited to 2.x or 3.0, cannot connect. SMB1 is never spoken. |
| Modern clients | Signing is required by default because Windows 11 24H2 refuses unsigned sessions with non-domain servers. NTLMv2 is the only accepted authentication. |
| Linux and macOS hosts | File access goes through a thin POSIX layer ([vfs.zig](src/smb/vfs.zig)) with small per-OS branches (`statx` on Linux, `statfs` layout on Darwin). |
| Pure Zig | No C sources and no `translate-c`. The one external library, the system `libsqlite3`, is bound with hand-written `extern` declarations. Cryptography missing from Zig's standard library (MD4, RC4, AES-CCM, the SP 800-108 KDF) is implemented in Zig. |
| Embedded admin web server | A single-page UI plus a JSON API, served from the same process, sharing the database and live server state. |

### Non-goals

These are deliberately left out to keep the server small. Each has a known
client fallback.

- **Oplocks and leases.** Every CREATE grants no oplock. Clients then do not
  cache aggressively, which costs some performance but is always correct.
- **Multichannel, RDMA, and QUIC.** One TCP connection per session.
- **DFS.** Shares are never advertised as DFS; DFS referral FSCTLs fail.
- **Named streams and extended attributes over SMB.** Only the default data
  stream (`::$DATA`) is accepted. macOS clients detect this and fall back to
  AppleDouble (`._name`) files for resource forks and Finder metadata.
- **Kerberos and domain membership.** Users are local to zsmbd.
- **Durable and persistent handles.** A dropped connection loses its opens.
- **Windows ACLs.** Security descriptors are synthesized from share
  permissions, not stored.

---

## 2. Process overview

![Process overview: zsmbd serve and the CLI sharing a
store](docs/images/process-overview.svg)

One process hosts up to two listeners: SMB (`--smb`, default `0.0.0.0:445`,
or `0.0.0.0:4450` unless run as root) and the admin web server, which runs
only when `--web` is given (it has no default port). Each flag takes
`ADDR:PORT` or just `PORT` (or `:PORT`), and a missing address keeps that
listener's default, so `--smb 4450` still listens on every interface and
`--web 8099` only on localhost. `serve` binds the SMB port first and fails
if it cannot, then hands the listener to the SMB server
(`Server.start`), which accepts clients in an `std.Io` task and serves each
in a task of its own, while the main thread waits (`Server.wait`). Without
`--web` there is no web listener and no first-run `admin`. Each HTTP
connection gets its own detached OS thread. The threads share three things:
the store (`store.Db`: SQLite or plain-text files), reached by the SMB side
only through the host adapter in [cli.zig](src/cli.zig) (section 6, "Embedding"); the
in-memory server state (`server.Server`); and the `std.Io` instance from
`std.process.Init`, which is thread-safe.

SIGTERM and SIGINT stop `serve` cleanly (`cli.Shutdown`). A signal handler
may do almost nothing safely, so it only writes the signal's number to a
pipe; a thread blocked reading the pipe logs it and calls `Server.stop`,
which drops every SMB client and closes their opens (so delete-on-close
files are removed). The main thread's `wait` then returns, and `serve` stops
the web console and the control socket (removing its file) and exits with
status 0. It exits rather than unwinding because the web console's
connection threads are detached: returning would close the store under a
request in flight. The handler is installed with `SA_RESETHAND`, so a
second signal takes the default action and ends the process at once, in
case a stop hangs.

The CLI commands other than `serve` open the same store, make their change,
and exit. Because SQLite runs in WAL mode, and text files are replaced
atomically, they can run while a server is up.
A running server notices CLI changes to shares and users on its next lookup
(they are read from the database each time), and the CLI also tells it
through the control socket (section 8) so it can drop connections at once;
`set` asks it to reload the settings the same way. Hand edits to settings
take effect on the next restart, or on the next reload.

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
- `policy/` uses `store/` and [shared/crypto.zig](src/shared/crypto.zig) (to store NT hashes). It
  checks share paths with its own `open` call, so it never reaches into
  `smb/`.
- `web/` uses `policy/` and `store/` and reaches the SMB side only through
  the `web.Live` hooks (section 8).
- `control/` imports `store/` (for `Kick`) and [shared/fuzz.zig](src/shared/fuzz.zig) (for its
  fuzz target) and reaches the SMB side only through its `Hooks` (section 8,
  "Control socket").
- `smb/` is libsmbd (root [src/smbd.zig](src/smbd.zig), the `smbd` module of
  [build.zig](build.zig)): it imports only `shared/` and knows nothing of the store,
  policy, the web console, or the control socket. It is the only component
  that knows about SMB connections. [smb/server.zig](src/smb/server.zig) and [smb/conn.zig](src/smb/conn.zig)
  refer to each other, but the cycle stays inside the component. Shares and
  NT hashes come from the host (`Host`, section 6), which in zsmbd is the
  store adapter in [cli.zig](src/cli.zig); `zig build test` builds libsmbd's tests as a
  binary of their own, without SQLite, so a stray import would fail to link.
- Within `store/`, the backends import [types.zig](src/store/types.zig), never the [store.zig](src/store/store.zig)
  facade that imports them.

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

The schema is created with `CREATE TABLE IF NOT EXISTS` on every open, so a
new database needs no setup step. Names are case-insensitive to match how
Windows treats user and share names.

### Users and passwords

The web console is for administering the server, so most SMB users never
sign in to it. A user has an SMB password, a web password, both, or neither,
and each password opens one service: SMB or the web console. Nothing else is
stored about what a user may do; there is no role field or type. For
display, `auth.accessName` names the four cases after the `user passwd`
flags:

| Name | Passwords | Signs in to |
|---|---|---|
| `smb` | SMB | SMB only |
| `web` | web | web console only |
| `both` | both, kept separate | both |
| `none` | neither | nothing |

`zsmbd user add LOGIN` creates a user with neither (`auth.addUser`). `user
passwd LOGIN` sets the SMB password and `user passwd --web LOGIN` the web
password (`auth.grantPasswords`); `--both` sets both from one password,
with the identical-passwords warning. `user nopasswd` clears them the same
way (`auth.revokePasswords`). The web API does the same with
`smb_password` (or `nt_hash`), `web_password`, `no_smb_password`, and
`no_web_password`. The users
file stores exactly the same thing: one line, two hashes, either blank.

The store's `putUser` takes a `Change` for each hash (`keep`, `clear`, or
`set`), so callers say exactly what changes, and `User` and `UserAuth` carry
`has_smb` and the web hash (or `has_web`) instead of a role.

- The **SMB password** is stored as its NT hash, because NTLM authentication
  needs it: the server recomputes the client's HMAC-MD5 proof from it. The NT
  hash is therefore password-equivalent for SMB, and the database file must be
  protected like a password file. NTLMv2 itself never sends the password or
  its hash over the network.
- The **web password** is stored as an argon2id hash (t = 2, m = 19 MiB,
  p = 1) and is used only to sign in to the web console.

`db.ntHash` returns nothing for a user without an SMB password, so such a
user trying SMB fails exactly like an unknown user; web sign-in likewise
requires a non-empty web hash.

The web login carries a password over plain HTTP, so it must never be an SMB
password. For users with one password this holds by construction. An SMB password crosses the network only when someone
sets it, either through the CLI, which reads it from stdin on the server
host, or through the web console.

The web console hashes SMB passwords in the browser where it can, so the
plaintext never leaves the browser. It does this with the server's own
`crypto.ntHash`, compiled to WebAssembly (section 8). If the browser can't
run the module, or the module fails a known-answer self-test, the page sends
the password and the server hashes it instead. The page says beforehand which
of the two will happen, and afterward which one did.

In-browser hashing keeps the plaintext private, which matters because people
reuse passwords. It does not make plain HTTP safe for SMB credentials: NTLM
accepts the NT hash itself, so anyone who captures it can use it to connect
over SMB ("pass the hash"). Keeping the web console on localhost or behind
TLS remains the real protection. Two checks can't happen on the server for a
pre-hashed password, because the server never sees the plaintext:
- **Strength rating:** the page rates the password instead, with the same
  estimator (see "Password strength" below).
- **Identical-password detection:** the stored web password can't be
  compared with a hash that arrives alone. The check still works when the web
  password is supplied in the same request, since the server can hash that
  one and compare.

Users with both passwords are the deliberate exception and come with
password hygiene warnings. They exist for small installations where the
administrator also uses the shares. This is never a default: it takes giving
one user both passwords. Whenever a password is set and the user then has both, the
operation succeeds but returns warnings. The CLI prints them to stderr
and the API returns them in a `warnings` list.

- **General warning:** use different SMB and web passwords, and keep the web
  console on localhost or behind TLS.
- **Identical passwords:** a stronger warning when the SMB and web passwords
  are the same. The server can tell even though it stores only hashes. A new
  SMB password is checked against the stored argon2id hash; a new web
  password is hashed with MD4 and compared with the stored NT hash.

### Password strength

Strength is reported, never enforced. The only password refused is an empty
one, because an empty value means "no password". [src/policy/strength.zig](src/policy/strength.zig) gives a
rough estimate in bits:
- It multiplies the length by the bits per character of the character
  classes used (lowercase, uppercase, digits, ASCII symbols, and anything
  else).
- Repeated and sequential characters (`aa`, `ab`, `21`) count half.
- A short list of very common passwords is rated weak, even with digits or
  symbols appended.

Below 40 bits a password is *weak*, below 64 bits *fair*, and otherwise
*strong*. The estimate can't recognize dictionary words or personal details,
so it informs a decision rather than replacing one. The same Zig code rates
passwords in three places:
- **CLI:** prints the level and bits for each password as it is read.
- **Server:** adds `weak_smb` or `weak_web` to the returned warnings for
  any plaintext password rated weak.
- **Web page:** shows a live meter, using the estimator compiled into the
  WebAssembly module.

### Access pattern

SQLite is opened with `SQLITE_OPEN_FULLMUTEX`, and `Db` additionally serializes
every statement through its own `Io.Mutex`, so prepare/bind/step/read sequences
are atomic with respect to other threads. Statements are prepared per call;
the database is small and these calls are rare (logins, tree connects, admin
edits), so a statement cache is not worth its complexity. Returned strings are
copied into caller-owned memory before the lock is released.

### Ephemeral entries: `store/ephemeral.zig`, `policy/ephemeral.zig`

`serve` can be given shares and logins that exist only in memory. [policy/ephemeral.zig](src/policy/ephemeral.zig)
parses them (`--share`, `--user`, `--smb-user`, `--web-user`, and users-file
text from stdin for `--users -`) with the validators of `share add` and
`user add` (a relative share path is made absolute against the current directory), merges them per login (each service once; a hash given twice for
one service is `DuplicateLogin`), and hands them to `Db.addEphemeralShare`
and `addEphemeralUser`. `Db` keeps them in an `Ephemeral` layer in front of the
stored part:

- Lookups, `listShares`, and `listUsers` find them first; a stored entry of
  the same name is hidden (and logged once at startup), untouched.
- They change like stored entries, in memory: `putUser`
  (`Ephemeral.changeUser`), `deleteUser` (`removeUser`), `putShare`
  (`changeShare`), and `deleteShare` (`removeShare`) act on the layer when the
  name is ephemeral. Deleting one reveals the stored entry it hid. The web API
  adds the `ephemeral` warning to such responses (`isEphemeralUser`,
  `isEphemeralShare`); the change ends with the process. Only the web console
  can do this, because the CLI is another process with its own store.
  Lists mark them `ephemeral`.
- `bootstrap` creates no `admin` when an ephemeral web login exists.
- `--users -` (global flag, `serve` only; the last `--users` wins) sets
  `Db.users_stdin`: there are no stored users, so the users read from stdin,
  and any the web console creates, are ephemeral (the layer is made when the
  store opens).
- Argument values that may hold secrets (`--user`, `--smb-user`, `--web-user`)
  are copied out and masked with `X` in place in the process's argv first
  thing in `main` (`cli.copyAndMaskSecrets`, `maskSecret`: everything after
  the login's colon, so `ps` shows `hal:XXXXXXXX`), before the store opens
  or anything is hashed; `serve` warns that the values were readable until
  then. Passwords are hashed at startup and the copies wiped.

### Plain-text files: `store/textconf.zig`, `store/textusers.zig`

The store has two parts, and each can live in SQLite or in a plain-text
file, for administrators who prefer files they can read, edit, diff, and keep
in version control:

| Flags | Settings and shares | Users |
|---|---|---|
| `--db PATH` | SQLite | SQLite |
| `--config FILE` | FILE | SQLite |
| `--users FILE` | SQLite | FILE |
| `--config FILE --users FILE` | FILE | FILE (no database is opened; `--db` is refused) |

`--db PATH` names the database for the parts that use it, and has no default: without it, `main` refuses every command that needs a store, except `serve` with `--db none` or given ephemeral entries, which keeps the store in memory (SQLite's `:memory:` inside; the flag accepts only `none`). A missing text
file starts empty, and its directory is created. `Db` keeps one interface;
each method goes to the backend of its part, under the same mutex. Keeping
users apart lets password hashes have stricter permissions, ownership, or
backups than the configuration, which might be kept in version control.

- **Configuration file** (`textconf.Conf`): settings as `key = value` lines before the first section,
  then one `[name]` section per share with `path`, `comment`, `read_only`,
  and `guest_ok` (default no). Booleans, of shares and settings alike, are
  yes, true, on, or 1, or no, false, off, or 0 (`textconf.parseBool`, the
  only reading); an unknown setting name is an error with its line number,
  like every parse error. `#` and `;` start comment lines; an optional `[global]` section also holds settings. zsmbd edits it line by
  line, so comments, order, and layout survive its changes.
- **Users file** (`textusers.Users`): one user per line, `name:nt_hash:web_hash`.
  A blank hash disables sign-in to that service, and its access follows from
  the hashes (shown as smb, web, both, or none). The file keeps no creation time. `zsmbd hash
  LOGIN` reads one password and prints a line with its SMB hash (the
  default), its web hash (`--web`), or both from that same password
  (`--both`, with the identical-passwords warning); without LOGIN, `zsmbd
  hash` or `zsmbd hash --web` prints just the hash. None of these opens a store, so passwords can be
  hashed on another machine and only hashes copied to the server. Both the
  command and the file writer format lines with `textusers.formatLine`. zsmbd
  rewrites it whole, with mode 0600, and warns when it is
  readable by others, since NT hashes are password-equivalent.

Examples: [examples/zsmbd.conf](examples/zsmbd.conf) and
[examples/users](examples/users).

Every lookup checks its file's inode, size, and modification time and
rereads a file that changed, so hand edits take effect without a restart
(settings still follow the reload rule in section 2). Writes go to a
temporary file that is renamed over the old one. A file that doesn't parse
is reported once with its line number; until it is fixed, lookups use its
last good contents and changes to it are refused, so a save can't overwrite
the hand edit. At startup, a broken file is fatal. Two processes saving at
the same moment can lose one change; SQLite has no such window.

Names match case-insensitively (ASCII), as with the SQLite store's
`COLLATE NOCASE`. Share paths and comments may not contain control
characters, so every value fits on one line.

---

## 5. Configuration and validation: `policy/auth.zig`

[auth.zig](src/policy/auth.zig) is the single place where user input about configuration is
checked, so the CLI and the web API apply identical rules.

- **Settings catalog.** `auth.settings` is the complete list:
  `server_name` (default: host name up to its first dot, at most 15
  characters, upper-cased), `workgroup` (default `WORKGROUP`),
  `signing_required` (default true), and `encrypt` (default false).
  `normalizeSetting` rejects unknown keys and canonicalizes booleans to
  `true`/`false`. Absent rows mean "use the default", so the database holds
  only what an administrator changed. `serverSettings` reads all four with
  their defaults applied, for `serve` to hand to the SMB server
  (`Server.setConfig`), each checked as `set` checks it (`normalizeSetting`;
  a hand edit may hold anything): a bad one is logged and refused, so
  `serve` won't start, and a reload keeps the old settings. An empty text
  setting means its default.
- **Names.** User names are 1–64 UTF-8 characters without `\ / : @ "` or
  control characters, not starting with `#` or `;`. Share names are 1–80
  characters without Windows-illegal characters; `IPC$` and `global` are
  reserved. Neither starts or ends with a space. The plain-text files trim
  spaces and treat `#` and `;` lines as comments, so such a name would read
  back as another (or as nothing), and `[global]` holds settings.
- **Share paths** must be absolute, not end with a space (trimmed by the
  config file), and name an existing directory at the time
  they are added. They are re-resolved with `realpath` at tree connect, so a
  later rename or removal of the directory fails cleanly
  (`STATUS_BAD_NETWORK_NAME`) instead of serving the wrong place.
- **Passwords** may be any non-empty string; weak ones produce a warning
  (section 4, "Password strength"). Each is set (`auth.grantPasswords`) or
  cleared (`auth.revokePasswords`) on its own.
- **Last login.** Any web login may be deleted or lose its password. When
  none is left (`Admin.stopIfNoLogins`), the console stops after replying,
  ends every session, and closes its listener; `web start` (control socket)
  brings it back and runs `bootstrap`. Changes from the CLI reach the
  console through `Admin.userChanged`, which ends the user's sessions if
  they lost the web password.
- **Bootstrap.** When nobody can sign in to the web console, `serve` gives
  user `admin` (creating it if missing) a random 16-character web password
  from an unambiguous alphabet, and prints the password once to stderr. An
  existing `admin` keeps its SMB password. When users can't be stored
  (`Db.users_in` is `.memory`, users in an in-memory database, or `.stdin`,
  `--users -`) and no web login is given, the `admin` is an
  ephemeral login with a web password only, printed once and gone at exit
  (none is made if an ephemeral `admin` already exists).
- **Login timing.** An unknown user name still costs one argon2id hash
  (web) or the NTLMv2 HMACs against a stand-in hash that is never accepted
  (SMB), so response time does not reveal which names exist. A failed SMB
  logon is answered after 500 ms (`Server.logon_delay`), on its own
  connection only. Web sign-ins run one at a time, and a failure waits
  750 ms before the next may start, so guesses can't run in parallel and
  argon2id's 19 MiB is spent once at a time.
- **Web connections.** At most 64 at once (each is a thread); more are
  closed. Every read and write gives up after 30 s (`Admin.io_timeout`),
  the wait for a kept-alive connection's next request included, through
  the timed socket reader and writer in [shared/timed.zig](src/shared/timed.zig) that the SMB
  server uses too. A request whose body is refused (over 64 KiB, or unreadable)
  closes its connection instead of reading the body to keep it open.

---

## 6. Shared server state: `smb/server.zig`

`server.Server` is the one object every SMB task and the host (in zsmbd,
the web console and the control socket, through [cli.zig](src/cli.zig)) can reach. It
compiles against the `Conn` core and is exercised by the [files.zig](src/smb/files.zig) tests.

| Field | Purpose |
|---|---|
| `host: Host` | The embedder's answers: shares, NT hashes, and the log (below). |
| `group`, `stopping`, `stopped` | The accept loop and connection tasks, and the state of `stop` (below). |
| `cfg: Config` | Snapshot of the four settings, replaced by `setConfig`. NEGOTIATE reads it under the lock; SESSION_SETUP and TREE_CONNECT use the signing rule the NEGOTIATE response promised (`Negotiated.signing_required`) so a reload never changes rules mid-handshake (`encrypt` is read live). |
| `guid`, `start_ms` | Server GUID and start time, reported in NEGOTIATE responses. |
| `conns` | Registry of live connections, for the monitor, kicking, and change notification. |
| `nodes` | Open-file table keyed by `(st_dev, st_ino)`; see below. |
| `events` | Ring buffer of the last 512 activity events (connect, logon, tree connect, errors), each a fixed-size record so logging never allocates under the lock. |
| `stats` | Atomic counters: connections, bytes in and out, data read and written, requests, logon failures. Updated without the lock. |

### Embedding: the host and the lifecycle

libsmbd is the SMB server alone, so that other programs can embed it the way
zsmbd does; its guide, with an example, is
[src/smb/README.md](src/smb/README.md). Everything it needs from outside
comes through `Host` ([smb/host.zig](src/smb/host.zig)), a context pointer and three
functions, called from any connection task:

- `listShares` returns every share (name, absolute path, comment,
  read-only, guests allowed). TREE_CONNECT looks the share up in it on every
  connect, srvsvc lists it, and `reconcileShare` compares it with what live
  connections hold. Asking each time keeps libsmbd stateless about
  configuration: the host may keep shares anywhere and change them at will.
- `ntHash` returns a user's NT hash, or null for a user without an SMB
  password or no such user, which then fail alike.
- `log` receives each event the server also keeps in its ring buffer, with
  a level; zsmbd passes them to `std.log`. A library must not write to the
  host's stderr on its own, which is why nothing in `smb/` calls `std.log`.

zsmbd's host is a thin adapter in [cli.zig](src/cli.zig) over `store.Db` (`storeHost`):
it moves the store's share strings into libsmbd's `Share` and maps store
errors to `error.HostFailed`. Settings are not asked for but pushed:
`Server.init` and `setConfig` take a `Config`, and zsmbd builds one from
`auth.serverSettings` at start and on every reload. Policy that concerns
zsmbd's administrators, such as the warning about guest shares under
required signing, stays in [cli.zig](src/cli.zig).

The lifecycle is explicit, because a library can't assume it owns the
process:

- `Server.init` makes a server that serves nothing; it must not move after
  `start` or `adopt`.
- `start(listener)` runs the accept loop as a task in `group`; `adopt(stream)`
  serves a client the host accepted itself (socket activation, a privileged
  helper, or a test). Each connection runs `conn.serve` as a task in the same
  group, registered and spawned under one lock, so a `stop` from another
  thread either refuses it or waits for it.
- `stop` sets `stopping` (so `adopt` refuses new clients with
  `error.Stopped`), shuts down every registered connection's socket, then
  cancels the group: the accept loop's `accept` returns `error.Canceled`,
  and each connection's blocked read fails and runs its normal teardown
  (closing its opens, so delete-pending files are removed). `Group.cancel`
  returns once every task has finished, so after `stop` nothing of the
  server runs and `deinit` may free it. Shutting the sockets down as well as
  canceling covers a client accepted just before `stopping` was set, whose
  task may join the group after the cancel began.
- `wait` blocks until `stop` has finished; zsmbd's main thread waits there.

The task model needs an `Io` that supports concurrency (`std.Io.Threaded`
does; its cancellation interrupts blocking calls with a signal), and the
group's tasks get the `Io`'s stack size.

### The C interface: `smbd_c.zig` and `include/smbd.h`

Programs in C, or in any language with a C foreign-function interface, use
libsmbd as `libsmbd.a` or the shared `libsmbd` (`zig build lib`, which also
installs the header). [src/smbd_c.zig](src/smbd_c.zig) is the static library's root: a thin
layer of `export` functions over `smbd.Server`, with a hand-written header,
[include/smbd.h](include/smbd.h), that documents each function. The C test,
[test/c/smoke.c](test/c/smoke.c), is the header's executable specification.

- **Objects.** `smbd_new` returns an opaque `smbd_server`, a heap `Handle`
  that holds the `Server` (which must not move), a copy of the C host, and
  up to four listeners made by `smbd_listen`. `smbd_free` stops the server
  if needed, closes the listeners, and frees everything.
- **The host.** `smbd_host` holds a context pointer and three callbacks,
  wrapped in a `Host` vtable. Ownership never crosses the boundary: the
  `list_shares` callback adds each share with `smbd_shares_add`, which
  copies it into a collector, so the C side never frees anything libsmbd
  made, and libsmbd never frees anything the C side made. `nt_hash` writes
  into a 16-byte buffer and says whether the user exists; the copy is wiped
  after use. A user name longer than 256 bytes, or holding a NUL, is no
  user, so names always fit the C string libsmbd builds on the stack. Log
  lines are copied into NUL-terminated stack buffers for the call.
- **Settings.** `smbd_config` mirrors `Config`; `smbd_config_init` fills the
  defaults, since C can't declare them.
- **Errors** are negative integers (`SMBD_ENOMEM`, `SMBD_EINVAL`,
  `SMBD_EADDRINUSE`, `SMBD_EACCES`, `SMBD_ESTOPPED`, `SMBD_EFAIL`), and
  constructors return NULL. Arguments are checked for NULL; anything else a
  C caller passes is trusted, as C requires.
- **One `Io` per process.** Every server shares one `std.Io.Threaded`, made
  by the first `smbd_new` and freed by the last `smbd_free` (a reference
  count under a spin lock). `Threaded.init` installs do-nothing handlers
  for SIGIO, which cancellation uses to interrupt blocked threads, and for
  SIGPIPE, and `deinit` restores the old ones; with one shared instance the
  restore order can't go wrong, and the header documents the handlers.
  Sends use `MSG_NOSIGNAL`, so a client that hangs up can't kill the host.
- **Memory** comes from `malloc` (`std.heap.c_allocator`), so the host's
  allocator tools see it; `smbd_activity_json` returns a string to free
  with `smbd_free_string`.
- **Sockets the host accepted** go to `smbd_adopt_fd`, which fills in the
  peer address with `getpeername` (a Unix socket shows as loopback).
- **Stopping** is idempotent in C (`smbd_stop` swaps a flag before calling
  `Server.stop`), and `smbd_listen` after it is `SMBD_ESTOPPED`.

The interface is unstable before 1.0; `smbd_version` reports the release,
and `smbd_hardware_aes` whether the build has hardware AES.
The shared library carries the package version (for 0.2.1, `libsmbd.0.2.1.dylib`
and its links).

### Open-file nodes

SMB semantics that span handles, such as share modes, delete-pending, and
byte-range locks, must be enforced across every open of the same file,
including opens by different clients. POSIX does not provide these semantics,
so zsmbd tracks them itself in a `Node` per file system object that has at
least one open handle.

- **Identity.** Nodes are keyed by device and inode, so two paths that reach
  the same file (case variants, hard links, symlinks inside the share) share
  one node. The node also records its current path, which `renameNodes`
  rewrites, for the node and everything beneath it, after a successful
  rename.
- **Share modes.** At CREATE, the requested access and share access are
  checked against every existing open on the node; a conflict fails with
  `STATUS_SHARING_VIOLATION`.
- **Delete-pending.** Delete-on-close and `FileDispositionInformation` mark
  the node; new opens then fail with `STATUS_DELETE_PENDING`, and the last
  close performs the `unlink` or `rmdir`.
- **Byte-range locks.** Kept in the node as `(offset, length, exclusive,
  owner)`. LOCK checks overlaps against other owners; READ and WRITE check
  against conflicting locks held by other opens. These locks are advisory
  among SMB clients only; local processes on the host do not see them.
- **Lifetime.** A node is created on first open and freed by
  `dropNodeIfUnused` when its last open closes. All node operations happen
  with the server lock held.

### Change notification

When a connection changes a directory's contents (create, delete, rename,
or closing a handle that wrote data or changed the size), it calls
`dirChanged(dir_path, origin)`. That takes
a reference on every registered connection under the lock, releases the
lock, and then calls each connection's `completeNotifies`, which completes
any CHANGE_NOTIFY pending on that directory. A pending notify matches its directory, or with watch-tree
anything beneath it, ignoring ASCII case: host paths keep each client's
spelling, which on a case-insensitive file system names one directory many
ways, and on a case-sensitive one a mismatch costs only a needless re-list. A connection writes its own
completions itself; another's go into the watcher's `outbox`, which one task
per watcher (`drainOutbox`, in the server's group) writes, so a client that
stops reading blocks only that task, never the connection that changed the
directory. Completions report `STATUS_NOTIFY_ENUM_DIR`
("something changed, re-list"), which every client accepts, rather than
per-entry change records. This keeps Finder and Explorer windows current for
changes made through zsmbd; changes made directly on the host are not
detected.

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

Codec work is shared through [wire.zig](src/shared/wire.zig): bounds-checked reads
(`wire.slice` returns `error.Malformed` rather than trapping), a growable
little-endian output buffer with reserve-then-patch offsets, and UTF-8 ⇄
UTF-16LE conversion that replaces invalid sequences with U+FFFD instead of
failing. Everything above the socket works on UTF-8.

### 7.2 Connection handler (`conn.zig`)

The handler owns one TCP connection from accept to close. Its data model is
defined:

- `Session`: authentication state, user identity, the NTLM exchange in
  progress, the signing and encryption keys, the 3.1.1 preauthentication hash,
  and its trees.
- `Tree`: a connected share with its resolved root path, read-only flag, and
  whether it is `IPC$`.
- `Open`: one handle, with its file descriptor, node, share-relative path,
  granted access, share access, create options, directory-enumeration cursor,
  optional RPC pipe, and per-open byte counters for the monitor.
- `Notify`: a pending CHANGE_NOTIFY with everything needed to complete it
  from another thread.

`Conn` itself must provide these members, because [smb/server.zig](src/smb/server.zig) already uses
them:

| Member | Used for |
|---|---|
| `id: u64` | Shown in the monitor; the key for kicking a connection. |
| `stream: std.Io.net.Stream` | `Server.kick` calls `stream.shutdown(io, .both)` from the web thread to drop a client. |
| `ref()` / `unref()` | Reference count. `Server.dirChanged` takes a reference on every connection before touching it from another thread; the connection is freed only when the count reaches zero (section 9). |
| `completeNotifies(dir_path, origin)` | Called from any thread when a directory changed (section 6). |

These exist now, in a `Conn` core that also holds the negotiated parameters
(`files.Negotiated`), the open-handle table (`files.Opens`), the
pending-notify queue (`queueNotify`, `cleanupNotifies`), and the write path
(`writeMessage`: sign, seal in a transform header, frame, and write under the
write mutex). Each `Notify` copies its session's signing and encryption keys,
so another thread can complete it without touching the session. The request
loop (`serve`, `handleFrame`, `processChain`) handles framing, compound
chains, credits, ECHO, LOGOFF, TREE_DISCONNECT, CANCEL, and dispatch to
[files.zig](src/smb/files.zig); NEGOTIATE, SESSION_SETUP, and TREE_CONNECT are in [handshake.zig](src/smb/handshake.zig). Anything
before NEGOTIATE, a second NEGOTIATE, or a NEGOTIATE inside a compound
closes the connection. Before any sign-in a client can hold little: at most
1024 connections in all (`Server.max_connections`) and 256 from one
address (`max_host_connections`; more are closed at once), a frame buffer that grows only as the payload arrives (at most twice
what was sent), at most 64 sessions per connection, and per in-progress
session at most 1 KiB each of NTLM NEGOTIATE and SPNEGO mechTypes, kept for
the MICs. Until a session signs in (or a guest reaches a share), each frame
must arrive within 60 s (`Server.io_timeout`); after that a client may idle
as long as it likes, as with Samba, since mapped drives do. At any time a
frame's rest must follow its length within 60 s, and a write must be taken
within 60 s, or the connection is dropped (a write timeout shuts the socket
down, which ends the connection's own read). Requests on signing sessions, and requests flagged
signed, must carry a valid AES-CMAC signature (`signatureValid`, constant-time
compare; sessions without a key never verify), or they get
`STATUS_ACCESS_DENIED`. Replies are signed on signing sessions, whenever the
request was signed, and for the final SESSION_SETUP and LOGOFF (whose key
is copied before the session is freed); an error reply uses the session the
chain had found. A transform frame
(`transformSession`, `unseal`)
must name a session with keys, give `OriginalMessageSize` equal to its
payload, flag AES encryption, and arrive after a cipher was negotiated; it
is decrypted with the session's decryption key, and every unrelated request
inside must name the same session. Any failure closes the connection. A
decrypted chain skips signature checks and is answered sealed with a copy of
the session's encryption key (`Reply.seal`), even if the chain logged off.
Plain requests on encrypting sessions get `STATUS_ACCESS_DENIED`; CANCEL is
ignored. A CANCEL is verified only when flagged signed, and finds its
target by async or message ID on the connection, whatever session it names
(MS-SMB2 3.3.5.16), except that a CANCEL that arrived plain can't end a
notify that was requested sealed. Threading rules for the handler are in section 9.

Request processing per frame:

1. Read the 4-byte length, reject frames over `max_io_size + 64 KiB`
   (4 MiB + 64 KiB), and read the frame.
2. If it starts with the transform header, decrypt it with the session's
   decryption key; failure drops the connection. Reject an unencrypted
   message on a session or tree that requires encryption.
3. If it starts with `0xFF 'SMB'` and is an SMB1 NEGOTIATE that offers
   `SMB 2.???`, answer with an SMB2 NEGOTIATE response for the wildcard
   dialect `0x02FF`, so that clients which open with SMB1 upgrade. Any other
   SMB1 traffic closes the connection.
4. Walk the compound chain. For each message: verify the signature when the
   session signs (or the message is flagged signed); for related operations,
   inherit the session, tree, and file ID from the previous message; dispatch
   on the command; build the response with the same message ID, the granted
   credits, and the status.
5. Sign each response, concatenate the chain, encrypt it as one transform
   when needed, and write it under the connection's write mutex.

Credits (`Credits`): each response grants what the request asked for (at
least one), keeping at most 8192 message IDs outstanding. A request spends
`max(CreditCharge, 1)` consecutive IDs; an ID outside the window or already
spent closes the connection, and a charge below one per 64 KiB of payload
gets `STATUS_INVALID_PARAMETER`. CANCEL spends no ID.

Compound chains: each message must be 8-byte aligned and inside the frame.
The responses go out in one frame of at most 16 MiB, so once they come within
one maximal response of that, the rest of the chain fails with
`STATUS_INSUFFICIENT_RESOURCES` (as Windows does) rather than buffering more.
A related request inherits the previous one's session, tree, and file ID; it
is invalid first in a chain, and it fails with its predecessor's status. The
exception is a CLOSE whose handle a CREATE in the chain opened: it closes
the handle and reports its own status, as Samba does. Linux's kernel client
never closes such a handle again (a non-empty `rmdir` would leave its
delete-pending handle behind), and macOS closes it again only after a failed
CLOSE, an extra round trip on each of its many name probes.
Responses are padded to 8 bytes, linked, and then each is signed.

Asynchronous operations: only CHANGE_NOTIFY goes asynchronous. It needs a
handle that can list the directory, a connection holds at most 1024, and
one requested encrypted completes sealed even on a session that doesn't
require it. It gets an
interim `STATUS_PENDING` response with an async ID; CANCEL, CLOSE of the
directory handle, tree disconnect, logoff, or connection teardown completes it
with `STATUS_CANCELLED` or `STATUS_NOTIFY_CLEANUP`. The interim goes out
with its frame's other responses, so a completion that comes while the
frame is still being answered (a later request in the same compound, or
another connection's change) is held until they are written, and never
overtakes its interim. Byte-range locks that
would block are refused immediately (`STATUS_LOCK_NOT_GRANTED`) rather than
queued; clients retry.

### 7.3 NEGOTIATE

The server picks the highest dialect, 3.1.1 or later, that both sides
support (today only 3.1.1 exists); a NEGOTIATE that offers none gets
`STATUS_NOT_SUPPORTED` and the connection closes. It advertises only
`large_mtu` (encryption is negotiated by context in 3.1.1); it never
advertises leasing, multichannel, persistent handles, or DFS. Read, write,
and transact sizes are 4 MiB. The security
buffer carries the SPNEGO `NegTokenInit` offering only NTLMSSP, with the
conventional `not_defined_in_RFC4178@please_ignore` hint that Windows
expects.

The negotiate contexts are processed as follows:

- **Preauthentication integrity:** exactly one context is required (else
  `STATUS_INVALID_PARAMETER`), and it must offer SHA-512 (else
  `STATUS_SMB_NO_PREAUTH_INTEGRITY_HASH_OVERLAP`). The response carries a
  32-byte random salt. The connection's running
  hash covers the NEGOTIATE request and response; each session continues it
  through its SESSION_SETUP exchange. The final value is the KDF context for
  that session's keys, which binds the keys to the exact negotiation and
  defeats downgrade attacks.
- **Encryption:** the server chooses AES-128-GCM if offered, otherwise
  AES-128-CCM. The 256-bit ciphers are not offered. With no cipher in
  common, the response names cipher 0, the session is unencrypted, and it
  is refused when `encrypt` is on.
- **Signing:** AES-CMAC; a signing context that omits it gets
  `STATUS_SMB_NO_SIGNING_ALGORITHM_OVERLAP`.
- **Compression, RDMA, transport, and netname** contexts are ignored. A
  repeated encryption, signing, compression, or RDMA context gets
  `STATUS_INVALID_PARAMETER`.

An SMB1 NEGOTIATE offering `SMB 2.???`, as the first frame only, gets an
SMB2 NEGOTIATE response for the wildcard dialect with one credit; the
client's SMB2 NEGOTIATE then uses message ID 1.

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

The server side of the exchange: `ntlm.Server.challengeFor` makes a
random 8-byte challenge and the target info AV pairs;
`ntlm.authenticate` takes the NT hash from the store, checks the NTLMv2
response, and derives the session key and the SMB keys.

- [spnego.zig](src/smb/auth/spnego.zig) accepts either SPNEGO-wrapped tokens or raw NTLMSSP, records
  the client's DER `mechTypes` list (for the mechListMIC), and builds
  `NegTokenResp` messages.
- [ntlm.zig](src/smb/auth/ntlm.zig) builds the CHALLENGE with NetBIOS and DNS names and a timestamp,
  then verifies AUTHENTICATE. Only NTLMv2 responses are accepted; an NT
  response shorter than an NTLMv2 blob fails with `STATUS_LOGON_FAILURE`.
  When the blob's `MsvAvFlags` says the client sent a MIC, the AUTHENTICATE
  MIC (HMAC-MD5 of the exported session key over the NEGOTIATE, CHALLENGE,
  and AUTHENTICATE messages) must verify. A random session key (key exchange)
  is used only with sign or seal and must be 16 bytes; otherwise the
  logon fails.
  The proof is computed against the domain as sent, upper-cased, and empty,
  since clients differ. Comparison is constant-time. With key exchange, the
  exported session key is RC4-decrypted with the base key.
- An empty user with empty responses is an anonymous (null) session. It may
  connect only to `IPC$` and to shares marked `guest_ok`, and it cannot sign,
  so it is refused when signing is required unless it touches only `IPC$`.
- Users without an SMB password fail like unknown users.
- Every failure increments `logon_failures` and is logged with the
  connection and user name, but the response never says whether the user or
  the password was wrong. A failed exchange removes its session.
- `handshake.sessionSetup` drives the exchange. A request with session ID 0
  starts a session (at most 64 per connection, finished or not) whose preauth
  hash starts from the connection's; each request, and each
  `MORE_PROCESSING_REQUIRED` response, extends it, and keys are derived after
  the final request. SESSION_SETUP must be alone in its frame (else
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

Signing uses AES-CMAC (`crypto.cmacSig`). Encryption uses AES-CCM (`crypto.ccmEncrypt`,
with SMB's 11-byte nonce, implemented in Zig because `std` only offers other
nonce sizes) or AES-128-GCM (`crypto.gcmEncrypt`, a wrapper over `std`). The
preauth hash chain is `crypto.preauthExtend`. Each encrypted message uses a fresh
random nonce; the AEAD's associated data is the transform header from the
nonce onward.

Policy from settings: `signing_required` sets the NEGOTIATE security mode and
makes the server reject unsigned requests on authenticated sessions; a client
whose SESSION_SETUP security mode requires signing gets a signing session too.
`encrypt` sets `SMB2_SESSION_FLAG_ENCRYPT_DATA` on every session, so all
traffic after SESSION_SETUP must be encrypted.

### 7.5 TREE_CONNECT

The path `\\server\share` is split; the server part is not checked, and the
share part must be 1 to 80 characters without `\ / : * ? " < > |` or control
characters (else `STATUS_BAD_NETWORK_NAME`). The share is looked up in the
store (case-insensitively) at connect time, so share edits take effect for
new connections without a restart. `IPC$` is synthesized, never stored. The
share's path is resolved with `realpath` and must be a directory (else
`STATUS_BAD_NETWORK_NAME`, logged); that canonical root is what all later
path checks compare against. An anonymous session reaches `IPC$`, and other
shares only when they are `guest_ok` and signing is not required
(`STATUS_ACCESS_DENIED`). A session holds at most 256 trees. The tree's
maximal access is all file rights, or read and execute only for read-only
shares and `IPC$`; CREATE grants never exceed it. Shares get `no_caching`
flags (consistent with having no oplocks) and `encrypt_data` when
encryption is required.

### 7.6 File operations: `files.zig`

[files.zig](src/smb/files.zig) implements CREATE, CLOSE, FLUSH, READ, WRITE, LOCK, IOCTL,
QUERY_DIRECTORY, CHANGE_NOTIFY, QUERY_INFO, and SET_INFO on top of [vfs.zig](src/smb/vfs.zig)
and the node table.

The contract with the handler:

- The handler checks the session, tree, and signature, then calls
  `dispatch(ctx, cmd, msg, out)`. `ctx` holds the connection, session, tree,
  and the file ID inherited from the previous related compound request. `msg`
  is the whole message (offsets in requests count from the header). `out`
  already holds the 64-byte response header.
- `dispatch` appends the response body, or the standard error body, and
  returns a `Reply`: the status, the file ID that CREATE opened (for related
  requests), a `Notify` to queue when the status is `STATUS_PENDING`, and
  whether to drop the connection (any VALIDATE_NEGOTIATE_INFO).
- A file ID of all ones means "the previous related request's file". A file
  ID that is unknown, or belongs to another session or tree, gets
  `STATUS_FILE_CLOSED`.
- `closeOpen` and `closeAll` (by session or tree) close handles for
  TREE_DISCONNECT, LOGOFF, and teardown. Closing releases the node entry and
  locks, performs a pending delete on the last close, completes the handle's
  CHANGE_NOTIFYs with `STATUS_NOTIFY_CLEANUP`, and reports a change to the
  parent directory if the handle wrote data.

Commands:

- **CREATE** normalizes the name, resolves it inside the share, applies the
  disposition (supersede, open, create, open-if, overwrite, overwrite-if),
  checks directory versus non-directory options, computes granted access from
  the requested mask, `MAXIMUM_ALLOWED`, the tree maximum, and the read-only
  attribute, then opens the file with `O_NOFOLLOW` semantics provided by the
  resolver. Share modes and delete-pending are checked against the node in
  the same locked step that registers the open, so two racing opens cannot
  both pass. Overwrite and supersede truncate only after that check.
  Attribute-only opens of a file the server can't read keep no descriptor and
  work from the node's path. On `IPC$`, CREATE opens the `srvsvc` pipe. The response carries times, sizes, and attributes
  from `vfs.Info`. Create contexts the server does not implement (leases,
  durable handles, and so on) are ignored, which clients treat as
  "not granted". The `MxAc` (maximal access) and `QFid` (on-disk ID) contexts
  are answered because Windows and macOS ask for them on nearly every open.
- **READ and WRITE** use `pread` and `pwrite` at the request's offset up to
  4 MiB, after a byte-range lock check. Writes are not cached in the server.
  A write to offset all-ones appends. Exclusive locks of other handles block
  reads and writes; shared locks block writes, including the owner's.
- **LOCK** applies a request's locks all or nothing, and refuses conflicts
  immediately with `STATUS_LOCK_NOT_GRANTED`. Unlocks must match an existing
  lock of the same handle exactly (`STATUS_RANGE_NOT_LOCKED` otherwise).
- **QUERY_DIRECTORY** snapshots the directory's names on the first call (or
  on `restart_scans`), filters them with `vfs.wildcardMatch` (which
  understands the DOS wildcards `<`, `>`, and `"`), stats each entry, and
  fills as many entries as fit in the output buffer. It needs
  `FILE_LIST_DIRECTORY` on the handle (`STATUS_ACCESS_DENIED` otherwise).
  `.` and `..` are synthesized (`..` of the share root reports the root
  itself). A symlink
  entry is resolved like a path and is left out when it leaves the share. The
  information classes clients actually use are supported: directory, full,
  both, ID-both, ID-full, and names.
- **CHANGE_NOTIFY** on a directory handle returns `STATUS_PENDING` with a
  `Notify` for the handler to queue (section 6).
- **QUERY_INFO and SET_INFO** cover the file classes in common use (basic,
  standard, internal, EA, access, position, mode, alignment, all, network
  open, attribute tag, stream, and normalized name), the file system classes
  (volume, size, full size, device, attribute, and sector size, from
  `vfs.volInfo`), and a synthesized security descriptor that grants Everyone
  what the tree allows. The attribute classes (basic, all, network open,
  attribute tag) need `FILE_READ_ATTRIBUTES` on the handle. A buffer too
  small for a class's fixed part gets `STATUS_INFO_LENGTH_MISMATCH`; a
  variable-size class (all, name, normalized name, stream, volume, file
  system attribute) given at least that much gets what fits and
  `STATUS_BUFFER_OVERFLOW`. SET_INFO handles times, size (end of file and
  allocation), disposition, and rename (including replace-if-exists), and
  accepts attribute changes for the read-only bit, which maps to the owner
  write permission. Security descriptor changes are accepted and ignored.
  Renames name the target from the share root (a nonzero `RootDirectory` is
  `STATUS_INVALID_PARAMETER`); they refuse a target that is a directory or
  open, and a directory with anything open beneath it; a case-only rename
  is allowed, and goes through a temporary name, since on a case-insensitive
  file system Linux's rename(2) between two spellings of one file does
  nothing. Deleting a
  non-empty directory fails with `STATUS_DIRECTORY_NOT_EMPTY`. The share root
  can be neither renamed nor deleted.
- **IOCTL** answers validate-negotiate-info, pipe transceive (for `IPC$`),
  server-side copy (`FSCTL_SRV_COPYCHUNK` and `FSCTL_SRV_REQUEST_RESUME_KEY`,
  so copies within the server do not cross the network; at most 256 chunks of
  1 MiB and 16 MiB per request), and set-sparse (accepted as a no-op). Everything else, including network interface queries
  and DFS referrals, returns `STATUS_NOT_SUPPORTED` or
  `STATUS_FS_DRIVER_REQUIRED` as clients expect.

### 7.7 File system confinement: `vfs.zig`

The most security-sensitive code is the mapping from client paths to host
paths. It runs in two steps.

**`normalize`** turns the client's backslash-separated UTF-8 path into a
`/`-separated relative path. It strips a trailing `::$DATA`, drops empty and
`.` components, and rejects `..`, `:` (which also rejects every named
stream), control characters, and the other Windows-illegal characters. A
client therefore can never express a path that climbs out of the share.

**`resolve`** walks the normalized path one component at a time from the
share's canonical root:

- Each component is `lstat`ed. If it is missing, a case-insensitive match is
  looked for in the parent directory, which gives Windows and macOS clients
  the case-insensitive behavior they expect on case-sensitive Linux file
  systems.
- A symbolic link is followed only if its `realpath` stays under the share
  root; otherwise the lookup fails with access denied. Dangling or looping
  links are treated as absent.
- A missing intermediate component is `STATUS_OBJECT_PATH_NOT_FOUND`; a
  missing final component is returned as "does not exist yet", so CREATE can
  create it.

The rest of [vfs.zig](src/smb/vfs.zig) is a thin errno-to-error layer over POSIX calls (open,
`pread`, `pwrite`, `fstat`/`statx`, `mkdir`, `unlink`, `rename`, `futimens`,
`fchmod`, `fsync`, and `statvfs`/`statfs`), plus `status`, which maps each
error to the NTSTATUS clients expect. File times are converted between Unix
and NT (100-nanosecond intervals since 1601) in [proto.zig](src/smb/proto.zig). Attributes are
derived: directory, read-only (no owner write bit), hidden (name starts with
a dot), and archive or normal for regular files. A 64-bit file ID is the
inode number on the share root's device (kept in the tree at tree connect);
on a file system mounted inside the share, it is a fixed hash of device and
inode with the top bit set, so nested mounts (such as a child ZFS dataset,
whose root has the same inode as its parent's) don't collide. The `QFid`
create context carries the same ID, with the share root's device as its
volume ID. A rename across devices is `STATUS_NOT_SAME_DEVICE`, so clients
copy instead.

There is a known residual race: a local process on the host could swap a
directory for a symlink between resolution and open. zsmbd assumes the
directories it serves are not concurrently manipulated by hostile local
users.

### 7.8 Share browsing: `rpc.zig`

Clients list shares by opening the named pipe `srvsvc` on `IPC$` and speaking
DCE/RPC. `rpc.Pipe` is a byte-stream state machine: WRITE (or the transceive
IOCTL) feeds client bytes in; complete PDUs are processed; READ drains queued
responses. It implements BIND and ALTER_CONTEXT (NDR transfer syntax, with
bind-time feature negotiation acknowledged), request fragment reassembly, and
two operations: `NetrShareEnum` (levels 0 and 1) and `NetrShareGetInfo`.
Anything else returns an RPC fault, and a request before a bind is
refused. Input is parsed in one pass, and once 256 KiB of responses wait
unread, further requests are refused and the rest of the input dropped, so
a flood of tiny PDUs costs neither quadratic copying nor unbounded memory.
The share list is passed in by the caller
for each call, so the pipe never touches the database itself. The other pipes
clients probe (`lsarpc`, `samr`, `wkssvc`) are refused at CREATE with
`STATUS_OBJECT_NAME_NOT_FOUND`, which they handle.

---

## 8. Admin web server: `web/server.zig`

### Serving

`Admin.serve` listens (on the `--web` address; a bare port means
`127.0.0.1`), spawns a detached thread per
HTTP connection, and uses `std.http.Server` with keep-alive. Each request gets
an arena allocator freed when the request ends. Request bodies are capped at
64 KiB, and `Expect: 100-continue` is refused. The UI is a single HTML file
embedded in the binary with `@embedFile`, so the web server needs no files on
disk. It is served with a strict Content Security Policy: inline script and
style only, same-origin `fetch`, no framing, and `'wasm-unsafe-eval'` so the
page can instantiate the hashing module.

`GET /nthash.wasm` serves [src/nthash_wasm.zig](src/nthash_wasm.zig). That is `crypto.ntHash`
built by [build.zig](build.zig) for `wasm32-freestanding` (ReleaseSafe, stripped, about
11 KB) and
embedded through a generated `nthash_wasm` module, so the browser computes
NT hashes, and rates strength, with exactly the code the server uses. Its
interface is minimal:
- JavaScript writes the UTF-8 password at `input_ptr()` (at most 1 KiB).
- It calls `nt_hash(len)`, which hashes the input and wipes it.
- It reads the 16-byte result at `output_ptr()`.
- For the strength meter, it calls `strength(len)` instead. That returns the
  estimated bits in the low 16 bits and the level (0 weak, 1 fair, 2 strong)
  above them, and also wipes the input.

### Security model

- **Login** (`POST /api/login`) accepts only users with a web password and
  verifies their web password, never an SMB password (section 4). Success creates a
  256-bit random session token held in memory and set as `zsmbd_session`
  with `HttpOnly; SameSite=Strict`. Sessions expire after 12 hours of
  inactivity (sliding expiry) and are dropped when their user is deleted,
  given a new web password, or has it cleared, however the change was made:
  each request checks the user's current web password hash against a
  SHA-256 fingerprint taken at sign-in, so a CLI change that never reached
  the control socket, or a hand edit of the users file, ends them too. Restarting the server logs everyone
  out.
- **CSRF**: every POST, PUT, and DELETE must carry `X-Zsmbd: 1`. Browsers
  will not add a custom header to a cross-origin request without a CORS
  preflight, and the server never answers preflights favorably, so a hostile
  page cannot forge state changes even if the cookie were sent.
- **DNS rebinding**: on a loopback address the console answers only requests
  whose `Host` is `localhost`, a `127.x.x.x` address, or `[::1]` (any port),
  and others get 421; a page whose own name was made to resolve to 127.0.0.1
  names that site instead. On any other address there is no check, since
  the names clients use aren't known.
- **Transport**: plain HTTP, bound to localhost by default. Exposing it
  elsewhere is a deliberate choice (`--web 0.0.0.0:8445`) and should sit
  behind a TLS proxy or SSH tunnel.

### JSON API

| Method and path | Purpose |
|---|---|
| `POST /api/login`, `POST /api/logout`, `GET /api/me` | Session management. |
| `GET /api/activity` | Live connections, recent events, and counters (from `Live.writeActivity`). |
| `POST /api/kick` | Drop a client connection by ID. |
| `GET`, `PUT`, `DELETE /api/shares` | List, create or replace, and delete shares. |
| `GET`, `PUT`, `DELETE /api/users` | List users (`name`, `has_smb`, `has_web`, a derived `access` label (`smb`, `web`, `both`, or `none`), and `created`); create a user (with no passwords unless given) or set its SMB password (`smb_password`, or `nt_hash` as 32 hex digits, not both) or `web_password`, or clear them (`no_smb_password`, `no_web_password`); delete a user. Empty or absent passwords stay unchanged, a password can't be both set and cleared, and unknown fields are refused. The response's `warnings` list carries both-passwords and weak-password warnings. |
| `GET`, `PUT /api/settings` | Read all settings with defaults and help text; update any subset. |

Validation errors come back as HTTP 400 with the same human-readable
messages the CLI prints, because both use `auth.describe`.

### Coupling to the SMB side: `web.Live`

The web server does not import [smb/server.zig](src/smb/server.zig). Instead it holds a `Live` value:
a context pointer and five function pointers.

- `writeActivity` writes the activity view (below).
- `kick` drops a connection by ID.
- `reload` re-reads settings after a save.
- `shareChanged` and `userChanged` drop the connections whose access a
  share or user change tightened.

The defaults report `"smb_running": false`, which lets the admin server run,
and be tested, without the SMB side. `serve` ([cli.zig](src/cli.zig), the one place that
sees both sides) points `Live` at `Server.writeActivity`, `Server.kick`
(which shuts the socket down so the connection's own task tears it
down), and a reload that reads `auth.serverSettings` into
`Server.setConfig` (a bad value is logged and the old settings stay).

The activity view is
`{"smb_running","server":{name,port,start_ms,now_ms},"connections":[`
`{id,peer,connected_ms,opens,sessions:[{id,user,anonymous,since_ms,`
`trees:[{id,share,read_only,since_ms}]}]}],"events":[{time_ms,conn_id,`
`kind,msg}],"stats":{…}}`, events oldest first (up to 512). A connection's
sessions and trees belong to its own thread, so the view reads copies kept
under the server lock: `Server.watch` has one row per valid session or tree,
added in [handshake.zig](src/smb/handshake.zig) (logon, TREE_CONNECT) and removed by LOGOFF,
TREE_DISCONNECT, and `removeConn`. `opens` counts file and directory handles
from the node table, and `peer` is the client's address, set when the
connection is accepted.

Share changes and connected clients: each `Tree` copies the share's flags at
TREE_CONNECT, so a change reaches only later connections, except that
tightening revokes access clients already hold. After a change, the web
handlers call `shareChanged` and `userChanged`, and the control socket
(below) calls the same functions for CLI changes: `Server.reconcileShare`
compares the share in the store with what live connections hold (the
activity rows keep each tree's share, configured path, and read-only flag;
`staleOnShare` picks the connections) and shuts down the stale ones, so each
client reconnects under the new rules. Stale means: the share is now
read-only and the tree was writable, or its path changed, or it was deleted
(every connection using it), or guests are now off (only connections whose
session on that share is anonymous). Relaxing changes drop no one and apply
to new connections, unless the change asks for a kick (`share readwrite
--kick`, `share guest --kick`, or `"kick": "writable"` or `"guests"` in the
`PUT` body, where `"none"` or no `kick` asks for neither): `staleOnShare`
then also picks, for `writable`, the connections with a tree opened read-only
on a share now writable, or, for `guests`, those with an anonymous session
on a share now open to guests (a refused guest has no tree to find it by).
Settings tighten too: `Server.setConfig` (on a console save, or `set`
through the control socket) picks with `staleOnSettings` the connections
whose anonymous session reached a share once `signing_required` turns on,
and every connection with a session once `encrypt` does, and drops them.
The kick is not stored. The response of `PUT` and `DELETE /api/shares` reports
`disconnected`, and the Shares panel asks first, counting connections from
`/api/activity`. `reconcileUser` drops a user's connections when they lost
their SMB password or were deleted.

### Control socket: `control/control.zig`

The CLI is another process, so it can't touch a running server's
connections. After it writes the store it tells `serve` over a Unix domain
socket, and `serve` re-reads the store and drops the connections whose
access that tightened (the rule of the previous section).

- **Where.** `PATH.sock` beside the first persistent store: the `--db` path
  if SQLite is used, else `--config`, else `--users`. An in-memory store has
  none. Both `serve` and the CLI derive it from the same flags, so the CLI
  needs none. `--socket PATH` overrides it, and `--socket none` turns it
  off. A path over 100 bytes (the OS limit is 104 on macOS) disables it:
  `serve` warns, and the CLI is silent.
- **Who.** `serve` binds with umask 0177 (mode 0600) and accepts only the
  same user or root, checked on every connection (`SO_PEERCRED` on Linux,
  `getpeereid` elsewhere). A leftover socket is replaced only when nothing
  answers; a live one stops a second server (a warning, not a failure), and
  a regular file at the path is never touched. The file is removed on a
  normal exit.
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

  `N` is the number of connections dropped. The request names what changed
  and nothing else: `Server.reconcileShare` and `reconcileUser` compare the
  new store contents with what live connections hold (`Server.watch`
  rows keep each tree's share, configured path, and read-only flag), so a
  request can't make the server do more than re-check, except that `share-kick` also drops the connections still on the stricter rules. `user` drops a
  user's connections only if they lost their SMB password or were deleted.
  `web` starts or stops the console (`Admin.start`/`stop`; a new listener
  thread per start, `generation` ending old keep-alive connections); an
  omitted address reuses `Admin.last_addr`. `list` replies with the lines
  `user list` or `share list` would print from `serve`'s own store, which
  holds its ephemeral entries, so the CLI shows them (marked `ephemeral`)
  while a `serve` runs; the CLI checks that the socket is its user's or
  root's before believing it. New verbs (a log level,
  shutdown) would be added to `parse` and `Hooks`.
- **Lifetime.** The listener serves requests one at a time in an `std.Io`
  task. `Listener.stop` cancels it (after the request in progress), removes
  the socket file, closes the socket, and frees the listener, so nothing
  can touch a freed listener.
- **CLI.** After `share`, `user`, and `set` commands, the CLI sends the
  matching line and prints only when something was dropped (or a warning if
  the socket exists but refuses it). With no server it prints nothing.
- **Wiring.** [cli.zig](src/cli.zig) passes `control.Hooks` to `Listener.start`, with the
  same server functions the web console's `web.Live` hooks use.

### Browser UI (`index.html`, partly written)

A single page with no build step and no external assets. So far it has:
- **Sign-in** with the web password, and sign-out.
- **Set SMB password**, which defaults to the signed-in user. It loads
  `/nthash.wasm` and runs a self-test (the NT hash of `password` must be
  `8846f7eaee8fb117ad06bdd830b7586c`). A live strength meter rates the
  password as it is typed, and says so when the browser can't run the
  estimator. On submit it checks only that the two entries match, then sends
  `nt_hash`, or `password` when browser hashing is unavailable. It shows any
  warnings the server returns.
- **Shares** panel: each share with its path and comment, an `ephemeral`
  badge, and Read-only and Allow guests switches (real checkboxes, so
  keyboard and screen readers work). A switch sends the whole share in a
  `PUT /api/shares` with that one flag flipped, disables the row's switches
  while it saves, then redraws from `GET /api/shares`; a failure puts the
  switch back and shows the server's message, and the server's warnings (such
  as the ephemeral one) appear under the list. The panel says that changes
  apply to new connections, since each `Tree` copies the share's flags at
  TREE_CONNECT (section 8, "Coupling to the SMB side").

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
"Embedding"), which on `std.Io.Threaded` is a pooled OS thread; "thread"
below means that task. Connection lifetime is reference-counted. The
connection thread owns the initial reference. On exit it marks the connection closed (which turns
`completeNotifies` into a no-op), closes its opens (releasing nodes and
locks, and performing delete-pending unlinks), unregisters with `removeConn`,
and drops its reference. The last `unref`, possibly on another thread that
was completing a notify, closes the socket and frees the memory.

Kicking a client from the web UI calls `shutdown` on its socket. The
connection thread's blocked read then fails and it runs the normal teardown,
so cleanup is always done by the thread that owns the state. `Server.stop`
does the same for every connection and then waits for their tasks, which
is why it may not be called from one of them (or from a host callback).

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
  event, and tears down; one misbehaving client cannot take down the process.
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

- `zig build` produces `zig-out/bin/zsmbd`; `zig build run -- …` runs it.
  The version comes from [build.zig.zon](build.zig.zon) alone and reaches the code as
  `@import("build_options").version` (`zsmbd --version`, the startup log).
  The build first compiles [src/nthash_wasm.zig](src/nthash_wasm.zig) to WebAssembly and embeds
  it in the binary.
- `zig build test` runs the unit tests: MD4 and AES-CCM test vectors (CCM is
  checked against `std`'s 13-byte-nonce implementation), the MS-NLMP 4.2.4
  NTLMv2 vectors, SPNEGO round trips, UTF-16 round trips, path normalization
  and wildcard matching, srvsvc bind plus `NetrShareEnum`/`NetrShareGetInfo`
  encodings, input validation, cookie and query parsing, user access and
  password warnings against an in-memory database, strength estimates, and
  the WebAssembly exports (run natively against the server's own results),
  the plain-text store (edits that keep comments, the users file and its
  mode, outside edits, and broken files), and the file commands against a
  temporary directory (create dispositions,
  reads and writes, listings, share modes, delete-on-close, rename, locks,
  information classes, read-only shares, path escapes, and server-side copy),
  the request loop (frame limits, compound linking and padding, the
  credit window and charges, related-request rules, LOGOFF and
  TREE_DISCONNECT, and the fail-closed signature check), and the handshake
  (NEGOTIATE contexts, refusals, and the preauth hash; the SMB1 upgrade;
  TREE_CONNECT for shares, `IPC$`, read-only shares, and anonymous
  sessions), and the server's lifecycle (a TCP client accepted by `start`,
  dropped by `stop`, and refused afterward). libsmbd's tests (everything
  under `smb/` and `shared/`) run in a test binary of their own, built from
  [src/smbd.zig](src/smbd.zig) without SQLite and against an in-memory `TestHost`;
  zsmbd's run in another. [test/c/smoke.c](test/c/smoke.c), linked against `libsmbd.a`,
  drives the C interface: a C host, an SMB 3.1.1 NEGOTIATE over TCP and over
  an adopted socket pair, stats and activity, stop, and a second server
  after the shared `Io` was freed.
- `zig build lib` installs `libsmbd.a`, the shared library, and [smbd.h](include/smbd.h)
  under `zig-out/`.
- Fuzz targets ([src/shared/fuzz.zig](src/shared/fuzz.zig)) cover every parser of untrusted
  input listed in [SECURITY.md](SECURITY.md). `zig build test` runs each on
  its seeds plus 400 deterministic mutations per seed; `zig build test
  --fuzz=N` adds Zig's coverage-guided fuzzer.
- `zig build check -Dtarget=x86_64-linux-gnu` (or `aarch64-linux-gnu`)
  type-checks everything reachable from `main`, from the tests, and from
  libsmbd's tests for Linux without linking, and builds `libsmbd.a` for it, so Linux-only code paths are verified from a macOS
  development machine.
- CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) builds and tests on Fedora and Alpine
  (x86_64 and aarch64) and macOS, runs the type checks, and fuzzes for 100K
  runs per push and up to 20M weekly (stopped after 5 hours, inside the job
  limit), keeping crashing inputs as artifacts. The
  Linux jobs also run [test/interop/run.sh](test/interop/run.sh) in a privileged container.
- Releases: a `vX.Y.Z` tag that passes those jobs is built (ReleaseSafe)
  on a runner of each platform's own: Fedora for x86_64 and aarch64 glibc,
  Alpine for musl, and Apple silicon and Intel macOS. [.github/dist.sh](.github/dist.sh)
  makes two archives per platform, so servers and embedders each take only
  what they use: `zsmbd-VERSION-PLATFORM` holds `bin/zsmbd` with the README,
  license, and changelog; `zsmbd-dev-VERSION-PLATFORM` holds libsmbd
  (`lib/`, static and shared, and [include/smbd.h](include/smbd.h)) with the libsmbd guide
  as its README, the license, and the changelog. Both are smoke-tested
  where they were built: `zsmbd --version`, and [test/c/smoke.c](test/c/smoke.c) compiled
  with the system C compiler against the packaged `libsmbd.a`, as an
  embedder would (`zig cc` can't link the glibc-2.34 archive, though `gcc`
  links it, static and shared, on RHEL 9, Ubuntu 22.04, and Debian 12). The release job checks that the tag
  matches [build.zig.zon](build.zig.zon), attests the archives' build provenance
  (`gh attestation verify FILE --repo idiomatic/zsmbd`), publishes them with
  a `SHA256SUMS` file, and uses the version's [CHANGELOG.md](CHANGELOG.md) section as the
  notes. What CI runs from others is pinned: actions by commit, the Zig the
  Linux containers download by SHA-256 ([.github/zig.sh](.github/zig.sh);
  `mlugg/setup-zig` checks Zig's minisign signature), and the release
  images by digest; the token is read-only except in the release job. Building on
  native runners keeps the system libsqlite3: the glibc builds target glibc
  2.34 (RHEL 9, Ubuntu 22.04, Debian 12, and later; checked on all three),
  and the macOS builds macOS 13. With an explicit target Zig searches no
  system library paths, so `-Dsqlite-prefix` points at the SQLite to link.
  The musl archives are for Alpine, whose `sqlite-libs` they need.
  Each release names a CPU (`-Dcpu`) with hardware AES, since `std.crypto`
  picks hardware or software AES at compile time and software AES makes
  signing about 15 times slower: `generic+aes+sha2` on aarch64 Linux,
  `x86_64_v2+aes+avx+pclmul` on x86_64 Linux (AES-NI is used only with
  AVX), `apple_m1`, and `x86_64_v3+aes+pclmul` on macOS (every Intel Mac
  macOS 13 supports). The musl builds keep the native OS and ABI, so Zig
  still finds libsqlite3. CPUs without AES instructions need a build from
  source; `serve` warns when its build has no hardware AES.
- `zsmbt` (`zig build torture`, [test/torture](test/torture/README.md)) is a
  protocol test client: it speaks SMB 3.1.1 over TCP, with its own encoders
  (it shares only [smb/proto.zig](src/smb/proto.zig) and [shared/crypto.zig](src/shared/crypto.zig)), and checks the
  replies of a `zsmbd` it starts or of a server given with `--target` and a
  `--profile`. Suites: `negotiate`, `session`, `tcon`, `create`,
  `readwrite`, `dir`, `info`, `rename`, `lock`, `copychunk`, and
  `notify`. CI runs it on
  every job.
- Interoperability testing uses the real clients. Linux (`smbclient` and the
  kernel's `mount -t cifs` with `vers=3.1.1`) is automated in
  [test/interop](test/interop/README.md); Windows 11 Explorer and `net use`
  and macOS Finder and `mount_smbfs` are tried by hand.

---

## 13. Status and next steps

| Component | State |
|---|---|
| `proto`, `wire`, `crypto`, `spnego`, `ntlm`, `vfs`, `rpc` | Written and unit-tested. |
| `db`, `auth`, CLI | Written and unit-tested. |
| Admin JSON API | Written; exercised with curl. |
| `nthash_wasm` | Written; unit-tested natively, and checked in a browser against server-side hashing. |
| [smb/server.zig](src/smb/server.zig) | Written; exercised through the [files.zig](src/smb/files.zig) tests and a start-and-stop test over TCP. `serve` runs it through libsmbd's `start` and `wait`. |
| libsmbd ([src/smbd.zig](src/smbd.zig), [smb/host.zig](src/smb/host.zig)) | Written: the `smbd` module, a `Host` interface, and `start`/`adopt`/`stop`/`wait`; zsmbd and Humboldt (in its file system VMs) use it, checked with macOS `mount_smbfs`, the web console's activity view, and a control-socket kick. |
| libsmbd C interface ([smbd_c.zig](src/smbd_c.zig), [include/smbd.h](include/smbd.h)) | Written; [test/c/smoke.c](test/c/smoke.c) runs it from C against the static library, and it was checked once by hand against the shared one. The header also compiles as C99 and C++17. A pluggable file system is proposed in [DEVELOPMENT.md](DEVELOPMENT.md). |
| [smb/conn.zig](src/smb/conn.zig) | `Conn` core and the request loop (framing, chains, credits, ECHO, LOGOFF, TREE_DISCONNECT, CANCEL, dispatch), signature verification, and decryption, unit-tested and fuzzed; tried with Linux clients (test/interop). |
| [smb/handshake.zig](src/smb/handshake.zig) | NEGOTIATE, the SMB1 upgrade, SESSION_SETUP, and TREE_CONNECT, unit-tested (SESSION_SETUP against an in-test NTLMv2 client) and fuzzed, and used by the real clients of the rows below. |
| [smb/files.zig](src/smb/files.zig) | Written and unit-tested; tried with Linux, macOS, and Windows clients (rows below). |
| macOS interop | macOS 15: keys and signatures verified independently from a capture. `smbutil view` lists shares through `srvsvc` on port 445; on any other port it fails ("Broken pipe", RPC error `0x16c9a042`) because macOS's RPC layer dials 445 for the pipe. macOS 27.2 (a terrarium VM, `serve --smb ADDR:4450`, signing required), with captures: `mount_smbfs` and Finder's Connect to Server (NetFS). Shell: list, `ls -l`, 20 MB reads and writes byte-identical, mkdir, append, rename (also case-only), case-insensitive lookup, refused rmdir of a non-empty directory, a 200-character name, `cp -R`, `ditto`, `rsync -a`, `rm -rf`, `cp -c`, `chmod 444` refusing writes, `flock`, a read-only share, and `df`. Finder: icon and list views of 200 files, delete, Duplicate, New Folder, Get Info, a 300-file copy with a tagged 30 MB file (identical, the tag kept in a `._` file), and eject. No `STATUS_ACCESS_DENIED` anywhere, so the access checks `zsmbt` found are safe for Finder. It found the related CLOSE after a failed request reporting failure while closing the handle (now fixed). Client-side oddities are in [DEVELOPMENT.md](DEVELOPMENT.md). |
| Windows 11 interop | Tried by hand on build 26300 (arm64, a terrarium VM) against `serve --smb 0.0.0.0:4450`, mapped with `net use ... /TCPPORT:4450` or `New-SmbMapping -TcpPort` (a mapping belongs to one logon session). SMB 3.1.1 with signing, and with encryption after `set encrypt yes` and a restart (Windows reconnected by itself). PowerShell: list, read, write, append, mkdir, copy, rename (also case-only), 12 MB round trips with matching hashes, the read-only attribute, setting times, recursive delete, free space, a Unicode name, a dot-file shown hidden, and robocopy of 60 files whose second pass skips all. Explorer: browsing, a new folder, and a file made over another connection appearing at once (CHANGE_NOTIFY). Revocation: `share readonly` dropped the client, which came back read-only (writes and deletes refused), and clearing the user's SMB password in the console dropped it and refused its logon. SIGTERM with Windows connected stopped cleanly. No server errors. Not yet tried: guests (Windows refuses insecure guest logons by default), port 445, and Office-style locking. |
| `web.Live` over `server.Server` | Written: activity, kick, and settings reload, with unit tests and a live run (a raw TCP client listed, kicked, and gone; a settings save reloaded), and a macOS `mount_smbfs` session and tree appeared and vanished on unmount. |
| [web/index.html](src/web/index.html) | Sign-in, the SMB password form, and the Shares panel. |
| Linux interop | [test/interop/run.sh](test/interop/run.sh) passes on Fedora and Alpine (aarch64, checked locally): `smbclient` and the kernel CIFS client, with signing, encryption, guests, and the control socket. It found, and now guards, two kernel-client bugs. |
| `zsmbt` | `test/torture`: the client, runner, and the `negotiate`, `session`, `tcon`, `create`, `readwrite`, `dir`, `info`, `rename`, `lock`, `copychunk`, and `notify` suites (169 tests, passing on macOS, and on Fedora and Alpine, aarch64, checked locally); a changed server status fails the matching test. It found four departures from MS-SMB2, now fixed: listing and attribute queries through handles without the right access, short buffers for variable-size QUERY_INFO classes, and a rename's `RootDirectory` being ignored. On Linux it also found case-only renames doing nothing on a case-insensitive file system, now fixed. Its `notify` suite guards CANCEL, which ignored unsigned requests and those naming no session, leaving a client waiting forever (a suspect in macOS unmount hangs found by Humboldt). Raw mode, compounds and credits, encryption, and hostile input are still to come. |
| CI | Build, unit tests, `zsmbt`, Linux type checks, a coverage-guided fuzz run, and the Linux interop tests, on Fedora and Alpine (x86_64 and aarch64) and macOS; a `vX.Y.Z` tag also builds and publishes the release archives. Windows and macOS clients are tried by hand (rows above). |
