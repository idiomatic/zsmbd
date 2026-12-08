# zsmbd architecture

zsmbd is a small SMB 3 file server for Linux and macOS hosts, written in Zig,
serving Windows, macOS, and Linux clients. One binary holds the SMB server, an
admin web console, and a command-line tool over the same configuration,
which lives in two plain-text files, or in memory for the run.

This document covers what exists: processes and tasks, each module's job,
the data between them, and the security decisions behind them. Plans are in
[DEVELOPMENT.md](DEVELOPMENT.md), requirements in [AGENTS.md](AGENTS.md).
"MS-SMB2 x.y" refers to Microsoft's SMB2/3 protocol specification.

---

## 1. Goals and constraints

| Goal | Consequence for the design |
|---|---|
| Fewest configuration options | Every setting has a working default, and no file is required. The command line names the store (files or memory), listen addresses, the control socket, `serve`'s ephemeral shares and logins, and the account a root `serve` runs as (`--user`). Four settings, edited from the web console, the CLI, or the file. |
| SMB 3.1.1 as the minimum | One key derivation, AES signing (CMAC, or GMAC where the client offers it first), and preauthentication integrity on every connection. Windows 10 and later, macOS, and Linux speak it; Windows 8.1 and older, and clients limited to 2.x or 3.0, can't connect. SMB1 is never spoken. |
| Modern clients | Signing is required by default because Windows 11 24H2 refuses unsigned sessions with non-domain servers. Only NTLMv2 is accepted. |
| Linux and macOS hosts | File access goes through a thin POSIX layer ([vfs.zig](src/smb/vfs.zig)) with small per-OS branches (`statx` on Linux, `statfs` layout on Darwin). |
| Pure Zig | No C sources, no `translate-c`, and no library but libc. Cryptography missing from Zig's standard library (MD4, RC4, AES-CCM, the SP 800-108 KDF) is written in Zig. |
| Admin web console | A single page and a JSON API in a process of its own (`zsmbd web`), which edits the files as the CLI does and reaches `serve` through its control socket. |

### Non-goals

Left out to keep the server small; each has a known client fallback.

- **Oplocks and leases.** CREATE grants none, so clients cache less:
  slower, but always correct.
- **Multichannel, RDMA, and QUIC.** One TCP connection per session.
- **DFS.** Shares are never advertised as DFS; DFS referral FSCTLs fail.
- **Named streams and extended attributes.** Only the default data stream
  (`::$DATA`) is accepted; macOS clients fall back to AppleDouble (`._name`)
  files for resource forks and Finder metadata.
- **Kerberos and domain membership.** Users are local to zsmbd.
- **Durable and persistent handles.** A dropped connection loses its opens.
- **Windows ACLs.** Security descriptors are synthesized from share
  permissions, not stored.

---

## 2. Process overview

![Process overview: zsmbd serve, and zsmbd web and the CLI
sharing its files and control socket](docs/images/process-overview.svg)

`serve` ([serve.zig](src/serve.zig)) hosts the SMB listener (`--smb`,
defaults in [AGENTS.md](AGENTS.md)) and the control socket; the console is
another process, `zsmbd web [ADDR:]PORT`. An address is `ADDR:PORT`, `PORT`,
or `:PORT`, a missing address keeping the default, so `--smb 4450` listens
on every interface and `web 8099` only on localhost; an address that isn't
an IP address is a usage error (exit 2), as is an unknown `share` or
`user` verb.

`serve` first raises its soft RLIMIT_NOFILE to the hard limit
(`raiseDescriptorLimit`; on macOS no higher than `kern.maxfilesperproc`,
else `OPEN_MAX`, 10,240, which may lower a soft limit above it), since
libsmbd's open limits follow the soft limit (section 7.6); it warns only if
that fails. It binds the SMB port, failing if it can't (with a hint by
error: `cli.listenHint`), and starts the control socket. With `--user
NAME` ([runas.zig](src/runas.zig)), a root `serve` makes the socket
NAME's as it starts it (section 8's Control socket), then becomes NAME through libc (`initgroups`, `setgid`, `setuid`,
which apply to every thread), verifies the change (real and effective
IDs are NAME's, and `setuid(0)` fails), and checks that NAME can read
each store file (else exit 1, naming it); a root `serve` without
`--user` warns. Only then does it hand the listener to `Server.start`, which accepts clients in an `std.Io` task and
serves each in a task of its own; the control listener is another task. The
main thread waits in `Server.wait`. The tasks share the store (`store.Db`,
which the SMB side reaches only through the host adapter, section 6), the
server state (`server.Server`), and the thread-safe `std.Io` from
`std.process.Init`.

`zsmbd web` needs `--config FILE` and `--users FILE` (else exit 2), since it
edits both. It opens its own `store.Db`, starts the console (section 8),
prints its sign-in link, and waits for a signal.

SIGTERM and SIGINT stop both through [shutdown.zig](src/shutdown.zig): the
handler only writes the signal's number to a `CLOEXEC` pipe, all a handler
may safely do, and `shutdown.wait` reads it through `std.Io` and logs it.
In `serve` a task waiting there calls `Server.stop`, which drops every
client and closes their opens (removing delete-on-close files); `wait`
returns, and `serve` stops the control socket (removing its file). `zsmbd
web` stops the console (`Admin.deinit`: its tasks canceled, its token and
sessions ended). Both unwind and exit 0. `SA_RESETHAND` lets a second signal
kill at once, in case a stop hangs.

Other CLI commands change the same files and exit. Files are replaced
atomically (the new file synced before the rename, the directory after),
so the CLI and `zsmbd web` can run beside `serve`, which
rereads a changed file at its next lookup (section 4); both also tell
`serve` through the control socket (section 8), so it drops connections at
once and reloads changed settings. Hand edits to settings apply on the next
restart or reload.

---

## 3. Source layout

```
build.zig            build, test, check, lib steps
include/smbd.h       libsmbd's C header
examples/            example --config and --users files
src/
  main.zig           global flags, store, run a command
  cli.zig            user, share, web, get, set, hash,
                     help; Command, printUsage
  serve.zig          serve: libsmbd's host over the
                     store, control-socket hooks
  shutdown.zig       SIGTERM and SIGINT via a pipe
  runas.zig          serve --user: look up, become NAME
  smbd.zig           libsmbd's root: smb/'s public API
                     (top level, to reach shared/)
  smbd_c.zig         libsmbd's C interface (root of
                     libsmbd.a and the shared library)
  shared/
    wire.zig         LE codec, output buffer, UTF-16
    crypto.zig       MD4, NT hash, RC4, AES-CCM, AES-GCM,
                     KDF, signatures, preauth hash
    timed.zig        socket reader and writer with
                     timeouts; the write watchdog
    accept.zig       accept-loop error handling (console,
                     control socket, SMB)
    secret.zig       lists of secrets, wiped as they
                     grow, shrink, and go
    fold.zig         Unicode simple case folding (SMB
                     names, and share names in the store)
    trust.zig        whose symlinks a share root or a
                     store file's path may follow
    CaseFolding.txt  its table's source, embedded
    fuzz.zig         fuzz harness (zig build test --fuzz)
    wire_fuzz.zig    wire.zig's fuzz target (libsmbd's
                     test binary only)
    fold_fuzz.zig    fold.zig's, likewise
  store/
    store.zig        Db: config, users, ephemeral;
                     one mutex
    types.zig        User, Share, Change, Source, errors
    names.zig        name, path, and comment rules
    textfile.zig     change check, atomic write
    textconf.zig     settings and shares
    textusers.zig    users
    ephemeral.zig    serve's read-only shares and users
  policy/
    auth.zig         validation, hashing, settings
    ephemeral.zig    parses --share and --users -
  smb/
    README.md        libsmbd guide: embedding the server
    host.zig         Host: shares, NT hashes, log
    server.zig       Server: lifecycle, connections,
                     nodes, events, activity snapshot
    activity_json.zig  the activity snapshot as JSON
    conn.zig         one connection: framing, chains,
                     credits, signing, sealing
    handshake.zig    NEGOTIATE (and SMB1 upgrade),
                     SESSION_SETUP, TREE_CONNECT
    files.zig        file commands: CREATE ... SET_INFO
    vfs.zig          POSIX access confined to a share
    rpc.zig          DCE/RPC srvsvc share listing
    proto.zig        SMB2/3, MS-FSCC, NTSTATUS constants
    auth/
      spnego.zig     minimal DER SPNEGO
      ntlm.zig       NTLMSSP server, NTLMv2 verification
  control/
    control.zig      control socket: tell and ask serve
  web/
    server.zig       admin HTTP server and JSON API
    index.html       the page, via @embedFile
test/
  c/smoke.c          the C interface, end to end
  clients/           zsmbw, the macOS and Windows workload
  interop/           Linux clients against a real zsmbd
  layering/          the module-dependency test
  package/           a host built against the fetched
                     package, as embedders get it
  torture/           zsmbt, the protocol test client
docs/
  specifications/    the specifications zsmbd follows
  images/            figures for this document
.github/
  workflows/ci.yml   CI and releases
  dist.sh, zig.sh    release archives; a pinned Zig
  package.sh         builds test/package
```

### Module dependencies

Each folder is a component, and dependencies point one way (the top-level
[cli.zig](src/cli.zig), [serve.zig](src/serve.zig),
[runas.zig](src/runas.zig), and [shutdown.zig](src/shutdown.zig) are
`cli`):

```
main ──► cli ──┬──► web ──┬──► control ──► store
               │          └──► policy ──► store
               ├──► control
               ├──► policy
               └──► smbd (smb/) ──► shared
store ──► shared
```

- `shared/` depends on nothing in the project; `store/` only on
  [shared/fold.zig](src/shared/fold.zig) (share names),
  [shared/trust.zig](src/shared/trust.zig) (links on a store file's
  path), and [shared/fuzz.zig](src/shared/fuzz.zig), for its fuzz targets.
- `policy/` uses [shared/crypto.zig](src/shared/crypto.zig) for NT hashes
  and checks share paths with its own `open` call; its name, path, and
  comment rules are [store/names.zig](src/store/names.zig)'s, which the
  store also applies to hand edits.
- `control/` imports `store/` only for the `Share`, `User`, and `Source`
  records of its lists, [store/names.zig](src/store/names.zig)'s
  control-character check, and
  [store/textfile.zig](src/store/textfile.zig)'s `File.statOwner` (whose
  a socket's directories are); from `shared/` it uses
  [timed.zig](src/shared/timed.zig), [accept.zig](src/shared/accept.zig),
  and [fuzz.zig](src/shared/fuzz.zig). It reaches the SMB side only
  through its `Hooks` (section 8).
- `web/` uses `control/` as the CLI does, and the store directly; it never
  sees the SMB side.
- `smb/` is libsmbd (root [src/smbd.zig](src/smbd.zig), the `smbd` module
  of [build.zig](build.zig)) and the only component that knows SMB
  connections; shares and NT hashes come from its `Host` (section 6).
  [server.zig](src/smb/server.zig) and [conn.zig](src/smb/conn.zig) refer
  to each other, a cycle inside the component.
- Within `store/`, the backends import [types.zig](src/store/types.zig),
  never the [store.zig](src/store/store.zig) facade that imports them.

[test/layering/layering.zig](test/layering/layering.zig), run by `zig
build test`, checks the `@import`s under [src/](src/) against these
arrows, found by Zig's own tokenizer (so comments and strings don't
count) with each path's escapes decoded; a named module other than
`std`, `builtin`, and `build_options` fails it, since a module added in
[build.zig](build.zig) would hide what it reaches ([serve.zig](src/serve.zig), [runas.zig](src/runas.zig),
[shutdown.zig](src/shutdown.zig), and [cli.zig](src/cli.zig) count as
`cli`; [smbd.zig](src/smbd.zig) and
[smbd_c.zig](src/smbd_c.zig) as `smbd`).

---

## 4. Persistent data: `store/`

`store.Db` ([store.zig](src/store/store.zig)) has three parts: settings and
shares (`textconf.Conf`), users (`textusers.Users`), and `serve`'s
ephemeral entries. Each of the first two is a file, or lives in memory
when none is given (`Conf.memory`, `Users.memory`) and ends with the run;
only `serve` may run without files. `Db.Location` says where each comes
from (users: memory, a file, or stdin), and `Db.source` reports it for the
control socket's `list sources` (section 8): `memory`, `stdin`, or a file
by its canonical path (its `realpath`, or, while it doesn't exist yet,
its nearest existing directory's plus the rest as given). Every call holds one `Io.Mutex`, and returned
strings are copied to caller-owned memory before unlocking.
User names match case-insensitively (ASCII), as Windows treats them;
share names by Unicode simple case folding (`names.sameShare`), as
TREE_CONNECT matches them (section 5).

### Users and passwords

A user has an SMB password or none; no role is stored. `user add` creates
one with none (`auth.addUser`); `user passwd`, `user nopasswd`, and
`PUT /api/users` set and clear it (`auth.setPassword`,
`auth.clearPassword`). The store's `putUser` takes a `Change` (`keep`,
`clear`, or `set`), and `User` carries `has_password` and `ephemeral`.

The password is stored as its NT hash, from which the server recomputes the
client's NTLM HMAC-MD5 proof, so the hash is password-equivalent and the
users file must be guarded like a password file (NTLMv2 never sends the
password or its hash). `db.ntHash` returns nothing for a user without a
password, so SMB fails as for an unknown user. Passwords are hashed on the
server only (`crypto.ntHash`, into one buffer it wipes), from the CLI's
stdin or the console's form; only an empty one is refused, and strength
isn't rated. At a terminal the CLI turns echo off for the prompt and
back on if SIGINT, SIGTERM, SIGQUIT, or SIGHUP ends it (`EchoGuard`).
NT hashes in memory are wiped as their lists grow and when freed
(`appendSecret`, `deinitSecret` in [types.zig](src/store/types.zig)), as
is an overlong password line.

### Ephemeral entries

[policy/ephemeral.zig](src/policy/ephemeral.zig) parses `serve --share` and
the users-file text of `--users -` (stdin) with the validators of `share
add` and `user add`; a relative share path is made absolute against the
current directory, and a name given twice is `DuplicateShare` or
`DuplicateLogin`. `serve` hands them to `Db.addEphemeralShare` and
`addEphemeralUser`, which keep them in
[store/ephemeral.zig](src/store/ephemeral.zig) beside the stored parts:

- A stored entry's name is `NameTaken`: `serve` prints
  `zsmbd: --share NAME: a stored entry has that name` and exits 1, so an
  ephemeral entry never hides a stored one.
- Lookups, `listShares`, and `listUsers` include them, marked `ephemeral`.
  A stored entry that later takes an ephemeral name (by a hand edit, or the
  CLI, which can't see them) is left out of the lists while that `serve`
  runs.
- `putShare`, `deleteShare`, `putUser`, and `deleteUser` refuse an
  ephemeral name with `Ephemeral`.
- With `--users -` (`serve` only; the last `--users` wins), `Db.users` is
  null: the users from stdin are the only ones, and adding or changing any
  is `NoUserStore`. `serve` reads at most 1 MiB of stdin (more exits 1)
  into one buffer, wiped after parsing, as is the reader's.

Only `serve` holds them; the console learns of them from `serve`
(section 8).

### Plain-text files: [`textconf.zig`](src/store/textconf.zig), [`textusers.zig`](src/store/textusers.zig)

Administrators can read, edit, diff, and version both. A missing file
starts empty; its directory is created only by the first write, so
read-only commands create nothing. Keeping users apart lets
password hashes have stricter permissions, ownership, or backups than a
configuration kept in version control.

- **Configuration** (`--config FILE`): the format is in
  [AGENTS.md](AGENTS.md); settings may also sit in an optional `[global]`
  section, and `guest_ok` defaults to no. Booleans are written `yes` or
  `no`, and read as yes, true, on, or 1, or no, false, off, or 0
  (`textconf.parseBool`, the only reader). An
  unknown setting, like every parse error, is reported with its line
  number. Edits go line by line, so comments, order, and layout survive.
- **Users** (`--users FILE`): one `name:nt_hash` line per user, blank for
  no password; a third field (0.3's web hash) is read and dropped on the
  next write. The file is rewritten whole, keeping comments and order, and
  zsmbd warns when others can read it. `zsmbd hash` opens no
  store, so passwords can be hashed on another machine and only hashes
  copied; it shares `textusers.formatLine` with the writer.

Examples: [examples/zsmbd.conf](examples/zsmbd.conf) and
[examples/users](examples/users).

Every lookup checks its file's inode, size, and modification time and
rereads a changed file (settings follow section 2's reload rule). A
reread (`File.changed`) finds the file by the same walk as a write, below,
opens it `O_NOFOLLOW | O_NONBLOCK` and takes only a regular file (a FIFO
can't hang the CLI), and in a directory whose links aren't trusted
refuses one with another hard link, which that directory's owner could
have made to a file only root may read. Its stamp (inode, size, and
modification time, from the descriptor read) is what a write checks: a
file replaced or changed since the read is not overwritten ("changed while
being edited; try again"), so an edit's lines, read from one file, never
land in another. Writes go
to a temporary file renamed over the old one
([textfile.zig](src/store/textfile.zig)):

- The path (from the current directory, if relative) is walked from `/`
  a component at a time (`File.target`), opening directories without
  following links, with `..` physical as in realpath(3). A symlink, on
  the way or the file itself, is followed (the file it names is replaced
  and the link stays) only where `trust.linksTrusted`
  ([shared/trust.zig](src/shared/trust.zig)) allows: the directory
  holding it belongs to root or the writer's effective user, and no group
  or others can write it. A link anywhere else is refused ("cannot write
  PATH: it goes through a symbolic link in DIR, which another user can
  write"), so a user who can write the store's directory (NAME's, under
  `serve --user NAME`) can't swap in a link and have root write
  elsewhere; so is a link to a missing file, and a 41st link.
- An existing file keeps its mode, less any bit outside a maximum: 0600
  for the users file (a hand-loosened mode is brought back, a tighter one
  kept), none for the config file. In a directory whose links aren't
  trusted (neither root nor the writer owns it, or a group or others can
  write it), group and others' write bits are cleared too.
- A new file gets 0600 (users) or 0644 (config) exactly.
- Owner, when running as root (the only user who can give a file away):
  in a directory root owns that no group or others can write, an existing
  file keeps its owner and group, and a new one is root's; in any other
  directory the file, new or rewritten, gets the directory's owner and
  group, since that owner could have swapped in any file there. So
  root's CLI and console leave `serve --user NAME`'s files NAME's, and
  readable by it. Other writers change no owner. Reads are unchanged.
- Text-file I/O passes `error.Canceled` through, so a stopping task isn't
  held up as if a file had failed.

A file that doesn't parse is
reported once as `FILE:LINE: rule`; until fixed, lookups use its last good
contents and changes are refused with that message and "fix it before
making changes", so a save can't overwrite the hand edit. At startup a
broken file is fatal ("cannot open the store: a configuration or users
file has errors (see above)"). Two processes saving at once can lose a
change.

Hand edits are checked by the rules changes are.
[store/names.zig](src/store/names.zig) holds the character-level ones
(names, absolute control-free share paths, comments), which `parseConf` and
`parseUsers` apply as they read and [policy/auth.zig](src/policy/auth.zig)'s
validators call, so the two can't disagree. They live in `store/` because
its own formats need them (trimmed fields, `#` and `;` comments, `:` and
tab separators), and `store/` can't import `policy/`. Keys and values can't
hold control characters either, so every value fits on one line. Whether a
share's directory exists is checked only when a share is added or changed:
a hand edit may name a missing one, which TREE_CONNECT then refuses. A bad
name among `serve --users -`'s lines is a warning naming the line, then
"expected users-file lines".

**Limit:** the store keeps one problem message (`Db.problem`, which the
console reports); another failed request in between can replace it.

---

## 5. Configuration and validation: [`policy/auth.zig`](src/policy/auth.zig)

[auth.zig](src/policy/auth.zig) is the one place configuration input is
checked, so the CLI and the web API apply identical rules; both report
errors with `auth.describe`.

- **Settings.** `auth.settings` lists the four and their defaults
  ([AGENTS.md](AGENTS.md)). `normalizeSetting` rejects unknown keys and
  canonicalizes booleans to `yes`/`no`. Absent and empty text settings
  mean the default, so the file holds only changes. `serverSettings` reads
  all four for `Server.setConfig`, each checked by `normalizeSetting` (a
  hand edit may hold anything): a bad one is logged and refused, so `serve`
  won't start, and a reload keeps the old settings.
- **Names** ([store/names.zig](src/store/names.zig), section 4). User
  names are 1–64 bytes of UTF-8 without `\ / : @ "` or
  control characters, not starting with `#` or `;`. Share names are 1–80
  bytes of UTF-8 without Windows-illegal characters; `IPC$` and `global` are
  reserved. Two share names equal under Unicode simple case folding are
  one name (`names.sameShare`, [fold.zig](src/shared/fold.zig)), as
  TREE_CONNECT matches them: a second is refused, in the config file, by
  `share add`, and for `serve --share`. Neither starts or ends with a
  space. The files trim spaces and
  treat `#` and `;` lines as comments, so such a name would read back as
  another (or nothing), and `[global]` holds settings.
- **Share paths** must be absolute, not end with a space (the file trims
  it), and name an existing directory when added; TREE_CONNECT checks them
  again (section 7.5).
- **Login timing.** An unknown user still costs the NTLMv2 HMACs against a
  stand-in hash that never matches, so timing doesn't reveal which names
  exist. Failed SMB logons are paced per host (an IPv4 address or an IPv6
  /64), across all its connections: before its proof is checked, a logon
  takes the slot 500 ms (`Server.logon_delay`) after that host's previous
  one (`Server.logonWait`); a failure is answered at its slot, and a
  success gives the slot back (`Server.logonRelease`) and never waits, so
  a host gets about two guesses a second however many connections it
  opens. A slot that would come after the connection's sign-in deadline
  isn't taken and the proof isn't checked: the connection waits for its
  deadline and `serve` drops it unanswered, so no client stays
  unsigned-in past 60 s, and a flood of connections, each dropped at its
  deadline, checks no more guesses than the slots allow (a correct guess
  would otherwise be told apart by its prompt answer). The table holds at most
  1,024 hosts; past that, a host's failure waits 500 ms on its own
  connection. The console's 256-bit sign-in token needs no such delay.
- **Limit:** a host flooding failures delays its own later failures,
  those of a real user behind the same NAT too; accepted, since pacing
  by host is what bounds guessing.

---

## 6. Shared server state: [`smb/server.zig`](src/smb/server.zig)

`server.Server` is the one object every SMB task and the host (in zsmbd,
the control socket's hooks in [serve.zig](src/serve.zig)) can reach.

| Field | Purpose |
|---|---|
| `host: Host` | The embedder's shares, NT hashes, and log (below). |
| `group`, `stopping`, `stopped` | The accept loop and connection tasks, and the state of `stop` (below). |
| `cfg: Config` | The four settings, replaced by `setConfig`. NEGOTIATE reads it and records its signing rule on the connection under one lock (`negotiateSigning`); SESSION_SETUP uses the rule NEGOTIATE promised (`Negotiated.signing_required`), so a reload never changes rules mid-handshake (`encrypt` is read live). A setting turned on drops connections (section 7.4). |
| `files`, `file_limit` | File and directory opens of every connection, in-progress ones included (`takeFile`, `putFile`), and their cap (below). |
| `guid`, `start_ms` | Server GUID and start time, reported in NEGOTIATE responses. |
| `conns` | Live connections, for the activity view, kicking, and change notification. |
| `nodes` | Open-file table keyed by `(st_dev, st_ino)`; see below. |
| `watch` | One row per valid session or tree, for the activity view and reconciling (section 8). |
| `events` | Ring buffer of the last 512 events (`EventKind`: smb, auth, tree, share, user), fixed-size records so logging never allocates under the lock. |
| `stats` | Atomic counters: connections, bytes in and out, data read and written, requests, logon failures. |
| `logon_slots` | When each host's latest failed logon is answered, for pacing (section 5). |
| `digest_key` | A random per-server key for `hashDigest` (section 8). |

### Embedding: the host and the lifecycle

libsmbd is the SMB server alone, for other programs to embed as zsmbd
does; its guide and API are in [src/smb/README.md](src/smb/README.md).
Everything from outside comes through `Host`
([smb/host.zig](src/smb/host.zig)), a context pointer and three functions
called from any connection task:

- `listShares` is asked on every TREE_CONNECT, srvsvc listing, and
  `reconcileShare`, so libsmbd keeps no configuration and the host may
  change shares at will.
- `ntHash` returns null alike for no password and no such user.
- `log` receives each event with a level and its kind (`EventKind`),
  since a library must not write to its host's stderr: nothing in `smb/`
  calls `std.log`.

Settings are pushed, not asked for: `Server.init` and `setConfig` take a
`Config` (`setConfig` returns how many connections it dropped, section
7.4). The activity view is pulled: `Server.activity` returns an
`Activity` snapshot in native types (its own arena), and
[activity_json.zig](src/smb/activity_json.zig) (`smbd.writeActivityJson`)
is its one JSON serializer, for zsmbd's `list activity` and
`smbd_activity_json`; `countersNow` gives the counters alone. zsmbd's host, `storeHost` in [serve.zig](src/serve.zig), is a
thin adapter over `store.Db` (share strings moved into libsmbd's `Share`,
store errors mapped to `error.HostFailed`, events to `std.log`), and its
`Config` comes from `auth.serverSettings` at start and on every reload.
Administrator policy, such as the guest-share warning under required
signing, stays in [serve.zig](src/serve.zig).

The lifecycle is explicit, because a library can't assume it owns the
process. `Server.init` makes a server that serves nothing, which must not
move once started; `wait` blocks until `stop` has finished.

- `start(listener)` runs the accept loop as a task in `group`;
  `adopt(stream)` serves a client the host accepted (socket activation, a
  privileged helper, or a test). Each connection runs `conn.serve` as a
  task in the same group, registered and spawned under one lock, so a
  concurrent `stop` either refuses it or waits for it.
- `stop` sets `stopping` (`adopt` then returns `error.Stopped`), shuts down
  every registered connection's socket, and cancels the group: `accept`
  returns `error.Canceled`, and each blocked read fails into the normal
  teardown (closing opens, so delete-pending files are removed).
  `Group.cancel` returns once every task has finished, so `deinit` may then
  free the server. Shutting sockets down too covers a client accepted just
  before `stopping` was set, whose task may join the group after the cancel
  began.

The `Io` must support concurrency (`std.Io.Threaded` does; its
cancellation interrupts blocking calls with a signal), and group tasks get
the `Io`'s stack size.

### The C interface: [`smbd_c.zig`](src/smbd_c.zig) and [`include/smbd.h`](include/smbd.h)

[src/smbd_c.zig](src/smbd_c.zig), the libraries' root, is a thin layer of
`export` functions over `smbd.Server`, documented in the hand-written
[include/smbd.h](include/smbd.h), for C and any language with a C foreign
function interface. [test/c/smoke.c](test/c/smoke.c) is the header's
executable specification.

- **Objects.** `smbd_new` returns an opaque `smbd_server`, a heap `Handle`
  holding the `Server` (which must not move), a copy of the C host, and up
  to four listeners made by `smbd_listen`. `smbd_free` stops the server if
  needed, closes the listeners, and frees everything.
- **The host.** `smbd_host` is a context pointer and three callbacks,
  wrapped in a `Host`. Ownership never crosses the boundary: `list_shares`
  adds each share with `smbd_shares_add`, which copies it, so neither side
  frees what the other made. `nt_hash` writes into a 16-byte buffer and
  says whether the user exists; the copy is wiped after use. A user name
  over 256 bytes, or holding a NUL, is no user, so names fit the C string
  built on the stack. Log lines are copied into NUL-terminated stack
  buffers for the call, with the event kind as its name (`smb`, `auth`,
  `tree`, `share`, `user`): strings keep the callback C hosts implement
  unchanged.
- **Settings drops.** `smbd_set_config` returns how many clients it
  dropped (>= 0) or a negative code, so hosts check `>= 0`.
- **Settings.** `smbd_config` mirrors `Config`; `smbd_config_init` fills
  the defaults, which C can't declare.
- **Errors** are negative integers (`SMBD_ENOMEM`, `SMBD_EINVAL`,
  `SMBD_EADDRINUSE`, `SMBD_EACCES`, `SMBD_ESTOPPED`, `SMBD_EFAIL`), and
  constructors return NULL. Pointers are checked for NULL; anything else a
  C caller passes is trusted, as C requires.
- **One `Io` per process.** All servers share one `std.Io.Threaded`, made
  by the first `smbd_new` and freed by the last `smbd_free` (a reference
  count under a spin lock). `Threaded.init` installs do-nothing handlers
  for SIGIO (which cancellation uses) and SIGPIPE, and `deinit` restores
  the old ones; one shared instance keeps the restore order right, and the
  header documents the handlers. Sends use `MSG_NOSIGNAL`, so a client that
  hangs up can't kill the host.
- **Memory** comes from `malloc` (`std.heap.c_allocator`), so the host's
  allocator tools see it; `smbd_activity_json` returns a string to free
  with `smbd_free_string`.
- **Sockets the host accepted** go to `smbd_adopt_fd`, which fills in the
  peer address with `getpeername` (a Unix socket shows as loopback) and is
  held to the connection limits (section 7.1).
- **Descriptors.** libsmbd reads the soft RLIMIT_NOFILE but never changes
  it; an embedder raises it before the first file open (section 7.6).
- **Stopping** is idempotent (`smbd_stop` swaps a flag before calling
  `Server.stop`), and `smbd_listen` afterward is `SMBD_ESTOPPED`.

The interface is unstable before 1.0; `smbd_version` reports the release,
and `smbd_hardware_aes` whether the build has hardware AES. The shared
library carries the package version (for 0.3.0, `libsmbd.0.3.0.dylib` and
its links).

### Open-file nodes

Share modes, delete-pending, and byte-range locks span every open of a
file, other clients' included. POSIX lacks them, so the server keeps a
`Node` per file system object with at least one open handle.

- **Identity.** Keyed by device and inode, so every path to one file (case
  variants, hard links, symlinks inside the share, other shares, and bind
  mounts) shares a node. A node has no path: it holds only what the opens
  share, and `getNode` touches no path.
- **Paths.** Each `Open` keeps its own: `rel_path`, `path` (the host path,
  symlinks resolved, always under its tree's root), and, when its own name
  is a symlink, `link`, the link's host path. `namePath` (the link, else
  `path`) is what a delete or rename acts on; metadata, notifies, and
  path-based calls (`statOpen`, `setTimesPath`, `chmodPath`) use the open's
  own path, in its own tree. A rename on any connection may rewrite them,
  so once an open is registered they are read and written under the
  server lock (`openPath`, `relPath`, `isRoot`, `attrsOf`).
- **Share modes.** CREATE checks the requested access and share access
  against every open on the node; a conflict is `STATUS_SHARING_VIOLATION`.
- **Delete-pending.** Delete-on-close and `FileDispositionInformation` set
  the node's `delete_path` to the `namePath` of the open that asked, so one
  hard link's delete removes no other; new opens get
  `STATUS_DELETE_PENDING`, and the last close removes that name
  (`removeEntry`: `unlink`, or `rmdir`, falling back to `unlink` on
  `ENOTDIR` for a link to a directory). A closing handle walks to the
  name it would delete (`walkDoomed`) before it takes the server lock,
  which then covers only the `unlinkat` through that directory; a name
  that changed meanwhile (another handle's delete) is walked under the
  lock instead (`removeName`). A refused open changes nothing. A
  delete through a link removes the link whatever its target's read-only
  attribute, asked at CREATE or by SET_INFO;
  `FileDispositionInformationEx` with
  `FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE` deletes a read-only file
  (MS-FSCC 2.4.11.2). Pending deletes run when a connection ends, also
  one a tightening change dropped, as Windows deletes at handle close.
  When a delete-on-close handle closes while others remain, it hands its
  own path string to the node (`handOver`), so the delete survives without
  an allocation.
- **Byte-range locks.** Kept as `(offset, length, exclusive, owner)`.
  Overlap compares inclusive last bytes, so a range ending at byte
  2^64 − 1 conflicts too. LOCK checks overlaps with other owners; READ and WRITE check conflicting locks
  of other opens. They bind SMB clients only; local processes don't see
  them. A file holds at most 4,096 (`max_node_locks`), since READ, WRITE,
  and copy chunks scan them under the server lock; section 7.6 has the
  other limits.
- **Lifetime.** Created on first open, freed by `dropNodeIfUnused` at the
  last close. All node operations hold the server lock.

### Change notification

A connection that changes a directory's contents (create, delete, rename,
or closing a handle that wrote) calls `dirChanged(dir_path, origin)`. That
takes a reference on every registered connection under the lock, unlocks,
and calls each one's `completeNotifies`, which completes the CHANGE_NOTIFYs
pending on that directory, or with watch-tree anything beneath it. Paths
match by Unicode simple case folding (`vfs.eqlFold`, `underFold`;
[fold.zig](src/shared/fold.zig)): they keep each client's spelling, which on a
case-insensitive file system names one directory many ways, and on a
case-sensitive one a mismatch costs only a needless re-list.

A rename moves pending notifies by handle, not by path: `dirRenamed` takes
the volatile IDs of the directory opens whose path moved, and each
connection's `renameNotifies` points their notifies at the new path.

A connection writes its own completions; another's go into the watcher's
`outbox`, written by one task per watcher (`drainOutbox`, in the server's
group), so a client that stops reading blocks only that task. Completions
report `STATUS_NOTIFY_ENUM_DIR` ("something changed, re-list"), which every
client accepts, rather than per-entry records. Finder and Explorer windows
thus follow changes made through zsmbd; changes made directly on the host
aren't detected.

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
(`wire.slice` returns `error.Malformed` rather than trapping), a growable
little-endian output buffer with reserve-then-patch offsets, and UTF-8 ⇄
UTF-16LE conversion that replaces invalid sequences with U+FFFD. Everything
above the socket works in UTF-8.

### 7.2 Connection handler ([`conn.zig`](src/smb/conn.zig))

The handler owns one TCP connection from accept to close. Its data:

- `Negotiated`: the dialect (none, the SMB1 upgrade's wildcard, or 3.1.1),
  the cipher (null when none is shared), the signing rule promised, and
  the connection's preauthentication hash.
- `Session`: authentication state, user, the NTLM exchange in progress,
  what plain requests need (`protect`: none, sign, or seal), the signing
  and encryption keys, its preauthentication hash, and its trees.
- `Tree`: a connected share with its resolved root and that root's device,
  read-only flag, and whether it is `IPC$`.
- `Open`: one handle, with its file descriptor, node, share-relative path,
  granted access, share access, create options, enumeration cursor,
  optional RPC pipe, and `modified` (set by a write of at least one byte,
  a truncation, a copy chunk that wrote, and CREATE's overwrite, so its
  CLOSE reports a change).
- `Notify`: a pending CHANGE_NOTIFY, with a copy of its session's
  `Protection` (plain, signing key, or sealing key), so another thread can
  complete it without touching the session.

`Conn` holds its `id` (the activity view's and kicking's key), its
`stream` (which `Server.kick` and `stop` shut down), a reference count
(`ref`, `unref`; section 9), the open-handle table (`files.Opens`), the
pending-notify queue (`queueNotify`, `completeNotifies`,
`cleanupNotifies`), and the write path
(`writeFrame`: sign, seal in a transform header if asked, frame, and write
under the write mutex). The request loop (`serve`, `handleFrame`,
`processChain`) handles framing, compound chains, credits, ECHO, LOGOFF,
TREE_DISCONNECT, CANCEL, and dispatch to [files.zig](src/smb/files.zig);
NEGOTIATE, SESSION_SETUP, and TREE_CONNECT are in
[handshake.zig](src/smb/handshake.zig). Anything before NEGOTIATE, a second
NEGOTIATE, or one inside a compound closes the connection.

**Limits before sign-in.** At most 1,024 connections in all
(`Server.max_connections`) and 256 from one host (`max_host_connections`,
counted by `HostKey`: an IPv4 address, IPv4-mapped IPv6 included, or an
IPv6 /64, since a host can pick any address in its /64); more, accepted or
adopted, are closed at once. A frame buffer grows only as the payload
arrives (at most twice what was sent); at most 64 sessions per connection;
and per in-progress session at most 1 KiB each of NTLM NEGOTIATE and SPNEGO
mechTypes, kept for the MICs.

**Sign-in deadline** (60 s from accept, `Server.signin_timeout`). A
connection must become established by then, whatever it sends meanwhile
(ECHOs, partial frames), or it is dropped ("dropped: not signed in in
time"): established means a session with a key (signed in), or an
anonymous session with a tree on a share other than `IPC$` (`mayIdle`).
So sockets that never sign in can't hold connection slots for long.

**Timeouts** (60 s, `Server.io_timeout`; `default_timeout`). Once
established, a client may idle indefinitely while signed in, as with
Samba, since mapped drives do; after its last session logs off, each frame
must start within 60 s again. Once a frame's first byte arrives, the
whole frame must arrive by one deadline (`frameDeadline`): 60 s plus its
size at `Server.min_frame_rate`, 16 KiB/s (about 60 s for a small frame,
about 5.3 minutes for the largest, about 4.06 MiB), or the sign-in
deadline if earlier, so a peer trickling bytes can't keep a frame going.
Each reply frame has the same deadline for its write. Past either, the
connection drops (a write timeout shuts the socket down, ending the
connection's own read).

**Write watchdog** ([timed.zig](src/shared/timed.zig)). `std.Io` waits for
room within the timeout but then sends the rest of a write in one
blocking `sendmsg` with none, so a peer that stops reading could hold the
connection, and its write mutex, for good. A single write of over 2 KiB
(`max_unwatched_write`) starts a short-lived task that shuts the socket
down at the write's deadline; the write fails with `Timeout`, also when
the watchdog fires just as the write completes (the connection is gone
either way). Smaller writes don't wait on the peer once `poll` reports
room (BSD's send low-water mark is 2,048 bytes; on Linux, inferred). The
console (30 s per write) and the control socket (2 s) use the same
writer. `writeFrame` logs a failed SMB write once, with its cause
("a write timed out", or the error), for replies and notify completions
alike. **Limit:** without a task to spare, a write goes unwatched.
**Limit:** on Linux, while all of TCP is short of memory (`tcp_mem`), a
write of up to 2 KiB can block in `sendmsg` past its deadline though
`poll` reported room; a watchdog for every write would cost each small
reply a task hand-off, and the host is in trouble by then.

**Signing and sealing.**
- Requests on signing sessions, and requests flagged signed, must carry a
  valid signature by the connection's algorithm (`signatureValid`,
  constant-time; sessions
  without a key never verify), or get `STATUS_ACCESS_DENIED`.
- Replies are signed on signing sessions, whenever the request was signed,
  and for the final SESSION_SETUP and LOGOFF, but never an interim
  (`STATUS_PENDING`) response; each response's `Signer` is a
  copy, since the request may have ended the session. An error reply uses
  the session the chain had found.
- A transform frame (`transformSession`, `unseal`) must name a session with
  keys, give `OriginalMessageSize` equal to its payload, flag AES
  encryption, and follow a negotiated cipher; it is decrypted with the
  session's decryption key, and every unrelated request inside must name
  the same session. Any failure closes the connection. A decrypted chain
  skips signature checks and is answered sealed with a copy of the
  session's encryption key (`Reply.seal`), even if the chain logged off.
- Plain requests on encrypting sessions get `STATUS_ACCESS_DENIED`, signed
  (as they would be on a signing session); a plain CANCEL there is ignored.
- A CANCEL is verified only when flagged signed, and finds its target by
  async or message ID on the connection, whatever session it names (MS-SMB2
  3.3.5.16), except that a plain CANCEL can't end a notify requested sealed.
- Errors answered before a request's own session checks (a related first
  request, an inherited failure, too small a credit charge, the chain's
  size limit, the copy limit) are signed when the request verifies under
  the session it names, or for a related request the chain's
  (`earlySigner`, MS-SMB2 3.3.4.1.1).
- **Limit:** since an unsigned CANCEL is accepted, an on-path attacker can
  end a signing session's pending CHANGE_NOTIFY, which only makes the
  client re-list; refusing unsigned ones left clients waiting forever
  (`zsmbt`'s `notify.cancel-unsigned` and `notify.cancel-no-session`).

Per frame: read the length and reject frames over `max_io_size + 64 KiB`
(4 MiB + 64 KiB); unseal a transform frame, or answer an SMB1 NEGOTIATE
offering `SMB 2.???` (section 7.3; other SMB1 traffic closes the
connection); walk the chain (`walkChain`), admitting each message
(signature, credits), inheriting related state, and dispatching; then link
and sign the responses (`linkAndSign`), seal the chain as one transform
when needed, and write it. A request that fails midway answers with the
error body alone, its partial response dropped. A reply buffer that grew
past 64 KiB (`max_kept_reply`) is freed after its frame (`recycle`), so
an idle client holds no more.

**Copy budget**: one frame's copy-chunk requests may ask for at most 16
MiB in all (`max_frame_copy`, one request's most; `copyBytes`), else
`STATUS_INSUFFICIENT_RESOURCES`. Credits alone can't bound it: a copy
chunk's charge counts only its IOCTL's input and output sizes (MS-SMB2
3.3.5.2.5), as clients set it.

**Credits** (`Credits`): each response grants what the request asked for
(at least one), keeping at most 8192 message IDs outstanding. A request
spends `max(CreditCharge, 1)` consecutive IDs; an ID outside the window or
already spent closes the connection, and a charge below one per 64 KiB of
payload gets `STATUS_INVALID_PARAMETER`. CANCEL spends no ID.

**Compound chains**: each message must be 8-byte aligned and inside the
frame. Responses go out in one frame of at most 16 MiB, so once they come
within one maximal response of that, the rest of the chain fails with
`STATUS_INSUFFICIENT_RESOURCES` (as Windows does) rather than buffering
more. A related request inherits the previous one's session, tree, and
file ID, is invalid first in a chain, and fails with its predecessor's
status, except a CLOSE of a handle a CREATE in the chain opened: it closes
the handle and reports its own status, as Samba does. Linux's kernel client
never closes such a handle again (a non-empty `rmdir` would leave its
delete-pending handle behind), and macOS does so only after a failed CLOSE,
an extra round trip on each of its many name probes. Responses are padded
to 8 bytes, linked, and then each is signed.

**Asynchronous operations**: only CHANGE_NOTIFY. It needs a handle that can
list the directory, a connection holds at most 1,024, and one requested
encrypted completes sealed even on a session that doesn't require it. It
gets an interim `STATUS_PENDING` with an async ID; CANCEL, CLOSE of the
handle, tree disconnect, logoff, or teardown completes it with
`STATUS_CANCELLED` or `STATUS_NOTIFY_CLEANUP`. The interim goes out with
its frame's other responses, and a completion arriving meanwhile (from a
later request in the compound, or another connection's change) is held
until they are written, so it never overtakes its interim. Blocking
byte-range locks are refused, not queued (section 7.6); clients retry.

### 7.3 NEGOTIATE

The server picks the highest dialect, 3.1.1 or later, that both support
(today only 3.1.1); a NEGOTIATE offering none gets `STATUS_NOT_SUPPORTED`
and the connection closes. It advertises only `large_mtu` (3.1.1 negotiates
encryption by context), never leasing, multichannel, persistent handles, or
DFS. Read, write, and transact sizes are 4 MiB. The security buffer carries
the SPNEGO `NegTokenInit` offering only NTLMSSP, with the conventional
`not_defined_in_RFC4178@please_ignore` hint that Windows expects.

Negotiate contexts (`parseContexts`):

- **Preauthentication integrity:** exactly one is required (else
  `STATUS_INVALID_PARAMETER`), offering SHA-512 (else
  `STATUS_SMB_NO_PREAUTH_INTEGRITY_HASH_OVERLAP`). The response carries a
  32-byte random salt. The connection's hash covers the NEGOTIATE request
  and response; each session continues it through its SESSION_SETUP
  exchange, and the final value is the KDF context for that session's
  keys, binding them to the exact negotiation against downgrades.
- **Encryption:** AES-128-GCM if offered, else AES-128-CCM; the 256-bit
  ciphers aren't offered. With none in common, the response names cipher
  0, the session is unencrypted, and it is refused when `encrypt` is on.
- **Signing:** the first of AES-GMAC and AES-CMAC in the context's list
  (the client's order of preference, `pickSigning`), answered in the
  response's SIGNING context; AES-CMAC without a context; a list with
  neither gets `STATUS_SMB_NO_SIGNING_ALGORITHM_OVERLAP`. The choice is
  `Negotiated.sign_alg`, copied to each session with its key
  (`Session.sign_alg`), and carried by every `Signer` and `SignKey`.
- **Compression, RDMA, transport, and netname** contexts are ignored. A
  repeated encryption, signing, compression, or RDMA context gets
  `STATUS_INVALID_PARAMETER`.

An SMB1 NEGOTIATE offering `SMB 2.???`, as the first frame only, gets an
SMB2 NEGOTIATE response for the wildcard dialect `0x02FF` with one credit,
so clients that open with SMB1 upgrade; their SMB2 NEGOTIATE then uses
message ID 1.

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
  raw NTLMSSP, records the client's DER `mechTypes` (for the mechListMIC),
  and builds `NegTokenResp` messages.
- [ntlm.zig](src/smb/auth/ntlm.zig) builds the CHALLENGE with NetBIOS and
  DNS names and a timestamp, then verifies AUTHENTICATE. Only NTLMv2 is
  accepted; an NT response shorter than an NTLMv2 blob is
  `STATUS_LOGON_FAILURE`. When the blob's `MsvAvFlags` says the client sent
  a MIC, the AUTHENTICATE MIC (HMAC-MD5 under the exported session key over
  the NEGOTIATE, CHALLENGE, and AUTHENTICATE messages) must verify. A random
  session key (key exchange) is used only with sign or seal and must be 16
  bytes, else the logon fails; it is RC4-decrypted with the base key. The
  proof is tried against the domain as sent, upper-cased, and empty, since
  clients differ, in constant time.
- An empty user with empty responses is an anonymous (null) session. It
  may connect only to `IPC$` and `guest_ok` shares, and it can't sign, so
  it is refused under required signing unless it touches only `IPC$`.
- Every failure increments `logon_failures` and is logged with the
  connection and user name, but the response never says whether the user
  or the password was wrong. It is answered after the host's pacing
  delay (section 5). A failed exchange removes its session.
- Key material is wiped after use: NTLM's exported session key copy, RC4
  states, and MIC keys, and the copies of sealing and signing keys a
  connection makes for each reply.
- `handshake.sessionSetup` drives the exchange. Session ID 0 starts a
  session (at most 64 per connection, finished or not) whose preauth hash
  starts from the connection's; each request, and each
  `MORE_PROCESSING_REQUIRED` response, extends it, and keys are derived
  after the final request. SESSION_SETUP must be alone in its frame (else
  `STATUS_INVALID_PARAMETER`). An empty token gets the server's
  `NegTokenInit`; an optimistic token for another mechanism gets a
  `NegTokenResp` naming NTLMSSP. A client mechListMIC must verify, and the
  reply then carries the server's. The final response is signed for
  non-anonymous sessions.
- Not supported: binding and reauthenticating a valid session (both
  `STATUS_REQUEST_NOT_ACCEPTED`); `PreviousSessionId` is ignored.

Key derivation (MS-SMB2 3.1.4.2), all with `crypto.kdf` (HMAC-SHA256
counter mode, 128-bit output) and the preauth hash as context:

| Key | Label |
|---|---|
| Signing | `SMBSigningKey` |
| Server → client encryption | `SMBS2CCipherKey` |
| Client → server decryption | `SMBC2SCipherKey` |

Signing uses AES-CMAC (`crypto.cmacSigZeroed`) or AES-GMAC
(`crypto.gmacSigZeroed`: GCM's tag with the message as additional data
and nothing encrypted, built from `std`'s AES and GHASH so the Signature
field is hashed as zeros without copying the message). GMAC's nonce is the
message ID, then a little-endian 32-bit field with bit 0 set for the
server's messages and bit 1 for a CANCEL (`conn.gmacNonce`, MS-SMB2
3.1.4.1); a nonce must never repeat under a key, and an interim response,
whose final response shares its message ID, goes unsigned, as MS-SMB2
3.3.4.2 advises under either algorithm.
Encryption uses AES-CCM
(`crypto.ccmEncrypt`, written in Zig because `std` lacks SMB's 11-byte
nonce) or AES-128-GCM (`crypto.gcmEncrypt`, over `std`). The preauth chain
is `crypto.preauthExtend`. Each encrypted message gets a fresh random
nonce; the AEAD's associated data is the transform header from the nonce
on.

Settings: `signing_required` sets the NEGOTIATE security mode and rejects
unsigned requests on authenticated sessions; a client whose SESSION_SETUP
security mode requires signing gets a signing session too. `encrypt` sets
`SMB2_SESSION_FLAG_ENCRYPT_DATA` on every session, so all traffic after
SESSION_SETUP must be encrypted.

Tightening (`setConfig`, `staleOnSettings`): turning `signing_required` on
drops every connection whose NEGOTIATE didn't require signing (its guests
could reach shares; its user sessions don't sign), and turning `encrypt` on
drops every connection with a session, so clients reconnect under the new
rules. NEGOTIATE records its rule under the server lock
(`negotiateSigning`), so a concurrent `setConfig` either comes first or
finds the connection. Likewise a finished logon is recorded with
`admitSession`, which refuses an unsealed session
(`STATUS_ACCESS_DENIED`) if `encrypt` was turned on since the logon began.
`setConfig` applies the settings and returns how many connections it
dropped (the control socket's `settings` answers `ok N`, `zsmbd set`
prints it, and the console's `PUT /api/settings` answers
`{"ok":true,"disconnected":N}`); it fails with `OutOfMemory` only if
copying the settings (which then don't apply) or listing the connections
to drop (they apply even so) runs out of memory.

### 7.5 TREE_CONNECT

The path `\\server\share` is split; the server part isn't checked, and the
share must be 1 to 80 bytes (UTF-8) without `\ / : * ? " < > |` or control
characters (else `STATUS_BAD_NETWORK_NAME`). `IPC$` is synthesized
(`ipcTarget`); other shares are looked up in the host's list
(`findShare`: the name spelled as the client spelled it, else one equal by
Unicode simple case folding, so names an embedder lists that fold equal
each stay reachable) at each connect, so edits reach new connections without
a restart (`shareTarget`). The share's path is resolved by
`vfs.shareRoot` and must be a directory (else `STATUS_BAD_NETWORK_NAME`,
logged), so a renamed or removed directory fails cleanly instead of
serving the wrong place; that canonical root is what later path checks
compare against. `shareRoot` resolves as realpath(3) does, physically
(`..` after a link leaves the link's target), but walks from `/` one
component at a time and follows a symlink (at most 40) only where
`trust.linksTrusted` ([shared/trust.zig](src/shared/trust.zig)) allows,
with the server's effective user as its own: the directory holding the
link belongs to root or that user, and no group or others can write it;
and the directory isn't at or beneath another share's root (resolved
first, the same way), where that share's clients could have moved a link
into a directory the server's user owns. Otherwise the share is unavailable, logged as "share NAME: path P
unavailable: it goes through a symbolic link that another user, or
another share's client, could have put there", since a user who can write beside a share's root (a nested
share's parent, a home directory) could otherwise swap the root for a
link to anywhere, which the next connection would serve with the
server's privileges. An anonymous
session reaches `IPC$`, and other shares only when `guest_ok` and neither
its NEGOTIATE's rule nor the live setting requires signing (else
`STATUS_ACCESS_DENIED`). A session holds at most 256
trees. The tree's maximal access is all file rights, or read and execute
for read-only shares and `IPC$`; CREATE never grants more. Shares get
`no_caching` flags (there are no oplocks) and `encrypt_data` when
encryption is required.

### 7.6 File operations: [`files.zig`](src/smb/files.zig)

[files.zig](src/smb/files.zig) implements CREATE, CLOSE, FLUSH, READ,
WRITE, LOCK, IOCTL, QUERY_DIRECTORY, CHANGE_NOTIFY, QUERY_INFO, and
SET_INFO over [vfs.zig](src/smb/vfs.zig) and the node table.

The contract with the handler:

- The handler checks the session, tree, and signature, then calls
  `dispatch(ctx, cmd, msg, out)`. `ctx` holds the connection, session,
  tree, and the file ID inherited from the previous related request; `msg`
  is the whole message (offsets count from the header); `out` already holds
  the 64-byte response header.
- `dispatch` appends the response body, or the error body, and returns a
  `Reply`: the status, the file ID CREATE opened (for related requests), a
  `Notify` to queue when the status is `STATUS_PENDING`, and whether to
  drop the connection (a VALIDATE_NEGOTIATE_INFO).
- A file ID of all ones means the previous related request's file. One
  that is unknown, or belongs to another session or tree, gets
  `STATUS_FILE_CLOSED`.
- `closeOpen`, `closeTreeOpens`, `closeSessionOpens`, and `closeEveryOpen`
  close handles for CLOSE, TREE_DISCONNECT, LOGOFF, and teardown. Closing
  releases the node entry and locks, performs a pending delete on the last
  close, closes the descriptor, completes the handle's CHANGE_NOTIFYs with
  `STATUS_NOTIFY_CLEANUP`, and reports a change to the parent if the handle
  is `modified`. `files.Opens` is an array map, so the last three close in one
  pass (`closeIf`).

Limits, each refused with `STATUS_INSUFFICIENT_RESOURCES`, so no client
can exhaust descriptors, memory, or the server lock:

| Limit | Value |
|---|---|
| File and directory opens per connection (`fileLimitFor`) | soft RLIMIT_NOFILE ÷ 4, from 16 to 16,384 (`max_files`, Windows's per-session limit) |
| File and directory opens server-wide (`Server.takeFile`) | max(soft limit − (1,024 connections + 64), soft limit ÷ 4); e.g. 256 → 64, 1,024 → 256, 2,048 → 960 |
| Pipe opens per connection (`max_pipes`) | 16 |
| Lock elements per LOCK request (`max_lock_elements`) | 64 |
| Locks per open (`max_open_locks`) | 1,024 |
| Locks per file (`max_node_locks`) | 4,096 |

The soft limit is read at the first file open (per connection, and once
server-wide); in-progress opens count. The 64 (`descriptor_reserve`)
covers listeners, the host's descriptors, and those a CREATE, listing, or
copy takes for a moment; with a socket per connection, `accept` keeps
working. libsmbd never changes the limit: `serve` raises it (section 2),
and an embedder raises it before the first file open.

- **Limit:** a rename made through a path no other open shares (a bind
  mount, or another share whose root doesn't hold the new path) leaves
  those opens on the old path: descriptor operations keep working, and
  path-based ones (a pending delete, attribute changes without a
  descriptor) fail with "not found" rather than reach another name.
- **Limit:** a lock check and the READ or WRITE it allows run under
  separate holds of the server lock, so a lock another open takes
  meanwhile doesn't stop an I/O already checked; accepted, as the locks
  are advisory to the host anyway (`lockConflict`).
- **Limit:** a file a failed CREATE made stays if its `stat` failed right
  after creation, since it can't then be identified safely.
- **Limit:** a directory can't be renamed while anything beneath it is
  open, in any spelling.
- **Limit:** an attribute change (times, read-only) through a symlink's
  handle with no host descriptor goes to the link's target.

Commands:

- **CREATE** parses the request (`CreateRequest`), normalizes the name and
  resolves it inside the share, then decides (`plan`): the disposition
  (supersede, open, create, open-if, overwrite, overwrite-if) and directory
  versus non-directory options. `grant` computes access from the requested
  mask, `MAXIMUM_ALLOWED`, the tree maximum, and the read-only attribute:
  on a read-only file, `MAXIMUM_ALLOWED` and `MxAc` (one helper,
  `maximumAccess`) leave out write data, append data (add subdirectory),
  and delete child, keeping `DELETE` (MS-FSA 2.1.5.1.2.1).
  The handle is allocated (`newOpen`) before the host is touched;
  `attachFile` opens the file (`openHost`; `vfs.openAt` opens
  nonblocking, refuses anything but a regular file, then clears
  `O_NONBLOCK`, so a FIFO swapped in since resolution can't block the
  connection; what was opened must be the kind planned)
  and registers it on the node, checking share modes and delete-pending in
  the same locked step, so two racing opens can't both pass; overwrite and
  supersede truncate only after that. Delete-on-close is set only after the
  last step that can fail, so a failed CREATE deletes nothing; one that
  made a file or directory and then failed removes it (`unmake`), unless
  it is no longer the same file or another handle has it. An open that asks for no read or write rights
  (`fd_rights`; `DELETE` acts on the name) of a file the host won't open
  keeps no descriptor and works from the open's own path; an
  attribute-only OVERWRITE the host refuses is `STATUS_ACCESS_DENIED`. A
  CREATE that overwrites reports a change at its close. On
  `IPC$`, CREATE opens the `srvsvc` pipe. The response carries times,
  sizes, and attributes from `vfs.Info`. Unimplemented create contexts
  (leases, durable handles, and so on) are ignored, which clients read as
  "not granted"; `MxAc` (maximal access) and `QFid` (on-disk ID) are
  answered, since Windows and macOS ask on nearly every open.
- **READ and WRITE** use `pread` and `pwrite` at the request's offset, up
  to 4 MiB, after a byte-range lock check; writes aren't cached. A write to
  offset all-ones appends. Other handles' exclusive locks block reads and
  writes; shared locks block writes, the owner's included.
- **LOCK** applies a request's locks all or nothing and refuses conflicts
  at once with `STATUS_LOCK_NOT_GRANTED`, and a request past a lock limit
  whole. Locking (not unlocking) needs `FILE_READ_DATA` or
  `FILE_WRITE_DATA` on the handle, as Windows's I/O manager requires (else
  `STATUS_ACCESS_DENIED`, which MS-SMB2 3.3.5.14 lists). An unlock must
  match a lock of the same handle exactly (else `STATUS_RANGE_NOT_LOCKED`).
  A range ending past 2^64 − 1 is `STATUS_INVALID_LOCK_RANGE`, checked for
  every element before any applies (MS-FSA 2.1.5.8 and 2.1.5.9).
- **QUERY_DIRECTORY** needs `FILE_LIST_DIRECTORY` on the handle (else
  `STATUS_ACCESS_DENIED`). It snapshots the directory's names on the first
  call (or on `restart_scans`), filters them with `vfs.wildcardMatch`
  (which understands the DOS wildcards `<`, `>`, and `"`), stats each, and
  fills as many entries as fit. `.` and `..` are synthesized (`..` of the
  share root reports the root). A symlink entry is resolved like a path
  and left out when it leaves the share. Classes: directory, full, both,
  ID-both, ID-full, and names.
- **CHANGE_NOTIFY** on a directory handle returns `STATUS_PENDING` with a
  `Notify` for the handler to queue (section 6).
- **QUERY_INFO** covers the file classes in common use (basic, standard,
  internal, EA, access, position, mode, alignment, all, network open,
  attribute tag, stream, and normalized name), the file system classes
  (volume, size, full size, device, attribute, and sector size, from
  `vfs.volInfo`), and a synthesized security descriptor granting Everyone
  what the tree allows. The attribute classes (basic, all, network open,
  attribute tag) need `FILE_READ_ATTRIBUTES`. A buffer too small for a
  class's fixed part gets `STATUS_INFO_LENGTH_MISMATCH`; a variable-size
  class (all, name, normalized name, stream, volume, file system attribute)
  given at least that gets what fits and `STATUS_BUFFER_OVERFLOW`.
- **SET_INFO** handles times, size (end of file and allocation),
  disposition, rename (with replace-if-exists), and the read-only
  attribute, which maps to the owner write bit; security descriptor
  changes are accepted and ignored. Renames name the target from the share
  root (a nonzero `RootDirectory` is `STATUS_INVALID_PARAMETER`); they
  refuse a target that is a directory or open (`Replaced`: judged by
  walking from the root before the server lock, then under it the
  target's entry must be the one judged, and its file not open, so a
  target opened since is covered), and a directory with anything open, or
  pending delete, beneath it in any spelling. Both names are walked to
  before the lock (`entryOf`), which covers only the checks and the
  `renameat` through those descriptors. `Server.renames`, read before the
  walks and bumped by every rename under the lock, tells a rename that
  another came between (perhaps moving a directory it walked through), and
  it walks again (at most 8 times, then `STATUS_ACCESS_DENIED`), so a file
  never lands in a moved directory while its handles name the old one. A target that is the same file
  is a case-only rename only when the names fold equal; another name of it
  (a hard link, or a symlink to it) is `STATUS_OBJECT_NAME_COLLISION`, or
  `STATUS_ACCESS_DENIED` with replace-if-exists. A case-only rename goes
  through a temporary name, since on a case-insensitive file system Linux's
  rename(2) between two spellings of one file does nothing: a random
  64-bit number in hex after `.zsmbd-rename-`, each step with `vfs.renameNewEntry`
  (never replacing), up to 8 tries (`case_rename_tries`), then
  `STATUS_OBJECT_NAME_COLLISION`. A rename
  updates every open of the file whose `path` or `link` is the old name in
  any spelling and whose tree holds the new path (`Moves`, its new paths
  allocated before the host rename): an exact match always moves; another
  spelling moves only if its old name is gone afterward (after a case-only
  rename, if the old spelling still answers), decided with `lstat`
  (`vfs.absent`), so it works on case-sensitive and case-insensitive file
  systems without guessing. Deleting a non-empty directory
  fails with `STATUS_DIRECTORY_NOT_EMPTY`; a handle with no descriptor
  lists it by path, and a directory the host won't list can't be marked
  for delete (`STATUS_ACCESS_DENIED`). The share root can be neither
  renamed nor deleted.
- **IOCTL** answers validate-negotiate-info, pipe transceive (for `IPC$`),
  server-side copy (`FSCTL_SRV_COPYCHUNK`, `FSCTL_SRV_COPYCHUNK_WRITE`,
  and `FSCTL_SRV_REQUEST_RESUME_KEY`, so copies within the server don't
  cross the network; at most 256 chunks of 1 MiB and 16 MiB per request,
  and 16 MiB per frame (section 7.2); the source needs read access, the target write, and for
  `FSCTL_SRV_COPYCHUNK` read too), and set-sparse (a
  no-op). Everything else, network interface queries and DFS referrals
  included, gets `STATUS_NOT_SUPPORTED` or `STATUS_FS_DRIVER_REQUIRED` as
  clients expect.

### 7.7 File system confinement: [`vfs.zig`](src/smb/vfs.zig)

Mapping client paths to host paths is the most security-sensitive code,
in two steps.

**`normalize`** turns the client's backslash-separated UTF-8 path into a
`/`-separated relative path. It strips a trailing `::$DATA`, drops empty
and `.` components, and rejects `..`, `:` (so every named stream), control
characters, and the other Windows-illegal characters. A client can't
express a path that climbs out of the share.

**`resolve`** walks the normalized path beneath the share root, so the
kernel never walks a path of more than one component and a local user who
swaps a directory for a symlink can't send an operation outside the
share. The same portable walk runs on Linux and macOS:

- The root, an absolute canonical path (from `shareRoot`, section 7.5,
  which followed only trusted links to reach it), is opened once, at
  TREE_CONNECT, by walking it from `/` with nothing followed
  (`openStrict`), and held by the server (`Server.holdRoot`): one
  descriptor per directory (device and inode), shared by every tree that
  reaches it, counted against the server-wide opens, and closed when its
  last tree goes (`releaseRoot`). `resolveAt` borrows it, so a name costs
  only its own components (before, the root's path was walked at every
  CREATE, most of the server's time on small requests); a result for the
  root itself gets a copy (`dupFd`). A root moved or replaced after
  TREE_CONNECT keeps serving its trees from the directory held, which a
  later TREE_CONNECT doesn't share (another device and inode). Each directory is opened only to
  walk through it, `openat(O_NOFOLLOW | O_DIRECTORY)` with `O_PATH` on
  Linux and `O_SEARCH` (`O_EXEC`) on macOS, which need only search
  permission; where macOS refuses `O_EXEC` (`EINVAL`), it is opened
  read-only.
- Each component of the client's name is `fstatat(AT_SYMLINK_NOFOLLOW)`ed
  in the directory reached. If missing, a match by Unicode simple case
  folding ([fold.zig](src/shared/fold.zig)) is sought in the directory,
  giving Windows and macOS clients the case-insensitivity they expect on
  case-sensitive file systems. On a macOS volume that already ignores
  case (`fpathconf`'s `_PC_CASE_SENSITIVE`, `vfs.foldsCase`), the miss
  covered every spelling and the directory isn't listed; Linux casefold
  directories are still listed.
- On macOS, each component found is renamed, in the path being built, to
  the name stored on disk (`storedName`: `getattrlistat` with
  `ATTR_CMN_NAME`), since APFS and HFS+ find a name in either Unicode
  normalization and, by default, any case: a file reached by any spelling
  then has one host path, and checks comparing paths (an open beneath a
  directory being renamed, a pending delete's name, `Moves`) see every
  open of it. One more system call per component; `shareRoot` does the
  same. **Limit:** a Linux casefolding directory (`chattr +F`) finds
  another case without saying how the name is stored, so the client's
  spelling stays there.
- A symbolic link is read by zsmbd (`readlinkat`), its target worked out
  against the link's physical directory (`linkTarget`): a `..` before
  the target's first name lexically, as that directory is physical; one
  after a name is left for the walk, which takes it physically, from the
  directory it reached (`Walk.up`), as the kernel does when that name is
  itself a link. It is followed only if it stays under the share root,
  by walking again from the root's descriptor; otherwise (a `..` above the
  root included) the lookup fails with access denied, even when the
  target doesn't exist. More than 40 links
  (`max_links`) or a dangling link is absent.
- A final symlink is followed for opening, but delete and rename act on
  the link itself, as on Windows and in Samba: the open records it as
  `link` (section 6), `markDelete` skips the read-only and not-empty checks
  for it, a rename moves the link, and a replacing rename replaces a link
  at the destination, not its target (one leading out of the share
  included; the outside target isn't checked or touched).
- A missing intermediate component is `STATUS_OBJECT_PATH_NOT_FOUND`; a
  missing final one is returned as "does not exist yet", for CREATE.
- `Resolved` keeps the final entry's directory descriptor and name, and
  CREATE opens or makes the entry through them (`openat`, `mkdirat`).

The paths an open stores (`Open.path`, `Open.link`, `Node.delete_path`)
are physical. Every later operation on one re-walks it from `/` with
nothing followed (`entryOf`) and acts on the last component through its
parent's descriptor (`unlinkat`, `renameat`, `renameat2` or
`renameatx_np`, `fstatat`, `utimensat(AT_SYMLINK_NOFOLLOW)`, ...), so a
symlink swapped in anywhere on the way is refused
(`STATUS_ACCESS_DENIED`). A read-only change without a descriptor
(`chmodPath`) uses `fchmodat(AT_SYMLINK_NOFOLLOW)` (through `fchmodat2`,
Linux 6.6, or `/proc`), and is access denied where neither exists, rather
than follow a symlink swapped in.

`openat2(RESOLVE_BENEATH)` isn't used: it refuses absolute in-share links
that zsmbd follows, can't do the case-insensitive fallback or report the
physical path, and needs Linux 5.6. The walk costs system calls: opening
an existing file 3 levels deep under a root 5 deep takes 21 (9 `openat`,
8 `close`, 4 `statx`), not 5, about 2 per component of the root and 2 per
directory beneath; a root descriptor kept per tree would save the root's.

- **Limit:** an absolute link target must spell the root as its
  canonical path (`/tmp/…` for a share under `/private/tmp` is refused),
  since a target's leading part is compared with the root as text.
- **Limit:** an open's descriptor follows its file or directory if a
  local user moves it out of the share.
- **Limit:** names fold by Unicode simple case folding, but NTFS
  upper-cases each UTF-16 unit through the volume's upcase table, so the
  Kelvin sign and `k`, `ẞ` and `ß`, the Ångström sign and `å`, and names
  beyond the BMP match here but not on Windows.

The rest of [vfs.zig](src/smb/vfs.zig) is a thin errno-to-error layer over
POSIX calls (`pread`, `pwrite`, `fstat`/`statx`, `futimens`, `fchmod`,
`fsync`, `statvfs`/`statfs`, and the `*at` calls above), each through one
helper, `sys`, that retries on `EINTR`, except `close` (Linux finishes a
close even when interrupted, so a retry could close another thread's new
descriptor), plus `status`, which maps each error to the NTSTATUS clients
expect. **Limit:** these calls bypass `std.Io` (its `File.Stat` lacks the
device number, birth time, and allocated size, and it has no `statvfs`,
`fstatfs`, or `fpathconf`), so they can't be canceled.
`listDir` reports a `readdir` error rather than a shortened list.
[proto.zig](src/smb/proto.zig) converts file times between Unix and NT
(100-nanosecond intervals since 1601), saturating times NT can't hold
(before 1601, or past about year 30828). Attributes are derived: directory,
read-only (no owner write bit), hidden (a leading dot), and archive or
normal for regular files. A 64-bit file ID is the inode number on the share
root's device; on a file system mounted inside the share, it is a fixed
hash of device and inode with the top bit set, so nested mounts (such as a
child ZFS dataset, whose root has its parent's inode) don't collide. The
`QFid` create context carries the same ID, with the root's device as its
volume ID. A rename across devices is `STATUS_NOT_SAME_DEVICE`, so clients
copy instead.

**Hard links as root.** A hard link is an ordinary name in the share,
and a local user can make one to any file on the share's volume (macOS
asks no permission on the file; Linux does only with
`fs.protected_hardlinks`), so a server running as root, which may read and
write anything, refuses to open a file with more than one link
(`Server.refusesLinked`: `geteuid()` at each open, unless a test sets
`refuse_linked`, so `serve --user`, root at `init`, serves them):
`attachFile` checks the `fstat` of the descriptor it opened, before a
truncation or anything else acts on it, and answers
`STATUS_ACCESS_DENIED`; directories can't be hard-linked and are exempt.
**Limit:** files hard-linked within the share can't be opened under root
either; `serve --user NAME` serves them, the kernel's permissions then
deciding.

### 7.8 Share browsing: [`rpc.zig`](src/smb/rpc.zig)

Clients list shares by opening the pipe `srvsvc` on `IPC$` and speaking
DCE/RPC. `rpc.Pipe` is a byte-stream state machine: WRITE (or the
transceive IOCTL) feeds bytes in, complete PDUs are processed, and READ
drains queued responses. It implements BIND and ALTER_CONTEXT (NDR transfer
syntax, bind-time feature negotiation acknowledged), request fragment
reassembly, and `NetrShareEnum` (levels 0 and 1) and `NetrShareGetInfo`.
Anything else is an RPC fault, and a request before a bind is refused.
Input is parsed in one pass, and once 256 KiB of responses wait unread,
further requests are refused and the rest dropped, so a flood of tiny PDUs
costs neither quadratic copying nor unbounded memory. The caller passes the
share list for each call, so the pipe never touches the host. The other
pipes clients probe (`lsarpc`, `samr`, `wkssvc`) are refused at CREATE with
`STATUS_OBJECT_NAME_NOT_FOUND`, which clients handle.

---

## 8. Admin web server: [`web/server.zig`](src/web/server.zig)

### Serving

`zsmbd web [ADDR:]PORT` (`webCmd` in [cli.zig](src/cli.zig)) runs the
console until SIGTERM or SIGINT (section 2). A bare port means
`127.0.0.1`, and there is no default port; a failure to listen is logged
and exits 1, and the log names the bound address. `Admin.start` decides
whether the address is loopback, then runs an accept loop as an `std.Io`
task, and each HTTP connection is a task in an `Io.Group`, running
`std.http.Server` with keep-alive; `Admin.stop` cancels the loop, then
the group. The accept loops of the console and the control socket share
[shared/accept.zig](src/shared/accept.zig): they stop on `Canceled` or
`SocketNotListening`, wait 100 ms after running out of descriptors or
memory or finding the network down, and retry anything else.

At most 64 connections are open at once (`max_conns`), and 16 from one
host (`max_host_conns`: an IPv4 address, IPv4-mapped ones included, or an
IPv6 /64); more are closed. Through the timed reader and writer in
[shared/timed.zig](src/shared/timed.zig) that SMB uses too, each limit 30
s (`Admin.request_timeout`): the wait for a request (on a kept-alive
connection, the next one), then the request's head and body together
from its first byte, and each write of the response (watched, section
7.2). Each request gets an
arena freed when it ends. Bodies are capped at 64 KiB (a refused or
unreadable body closes the connection rather than being read), and
`Expect: 100-continue` is refused. The page is one HTML file embedded with
`@embedFile`, served with `Referrer-Policy: no-referrer` and a strict
Content Security Policy: `script-src` names the page's one inline script
by its SHA-256 (`script_hash`, computed at compile time, so it follows
every edit; the build fails unless the page has exactly one `<script>`),
with no `unsafe-inline` for scripts; inline styles, `data:` images,
same-origin `fetch`, and no framing (`page_csp`).

**Limit:** on a loopback address every local user is the same host
(127/8), so the per-host cap does nothing there; a local user can still
hold all 64 connections by reconnecting at least every 30 s.

### Security model

- **Sign-in token.** There are no web passwords. Each run makes a random
  256-bit token, as Jupyter does, and prints a link
  `http://ADDR/#token=TOKEN` to stderr (the terminal, not the log). The
  token ends with the process, and nothing reprints it: a lost link means
  restarting `zsmbd web`. It rides in the fragment, which browsers never
  send, so it stays out of request logs and `Referer`; the page removes it
  from the address bar and history.
- **Sessions.** `POST /api/login` with `{"token"}` compares it in constant
  time and creates a random 256-bit session token, held in memory and
  returned in the body (`{"ok":true,"session":"…"}`, 64 hex digits), never
  as a cookie. The page keeps it in `sessionStorage` (`zsmbd-session`: per
  tab, per origin and so per port, surviving a reload) and sends
  `Authorization: Bearer SESSION` on every API request; the server
  authenticates by that header alone (`bearerToken`), so nothing a browser
  sends on its own signs a request in, and a console on another port of the
  same host never sees it. A new tab signs in again. Sessions expire after
  12 hours of inactivity (sliding), and end at `POST /api/logout` or with
  the process. Any 401 but sign-in's sends the page back to the sign-in
  form, saying the session ended.
- **CSRF**: every POST, PUT, and DELETE must carry `X-Zsmbd: 1`. Browsers
  won't add a custom header to a cross-origin request without a CORS
  preflight, which the server never grants; nor do they add the bearer
  header, so a hostile page can't forge changes.
- **DNS rebinding**: on a loopback address the console answers only
  requests whose `Host` is `localhost`, a `127.x.x.x` address, `[::1]`,
  or an IPv4-mapped 127/8 address such as `[::ffff:127.0.0.1]` (any port),
  others getting 421, since a rebound page names its own site. The same
  addresses count as loopback for the bind address.
  On any other address there is no check, since the names clients use
  aren't known.
- **Transport**: plain HTTP, on localhost by default. Exposing it
  (`zsmbd web 0.0.0.0:8445`) is deliberate, logs a warning, and belongs
  behind a TLS proxy or SSH tunnel.

### JSON API

| Method and path | Purpose |
|---|---|
| `POST /api/login`, `POST /api/logout`, `GET /api/me` | Sign in with `{"token"}`, sign out, and check (`{"ok":true}`). |
| `GET /api/activity` | Live connections, recent events, and counters, from `serve` (below). |
| `POST /api/kick` | Drop a connection by ID (`{"id"}`): 404 if `serve` has none, 503 if no `serve` answers (nothing to kick), 502 if it can't be asked (permission denied on its socket included). |
| `GET`, `PUT`, `DELETE /api/shares` | List, create or replace, and delete shares. |
| `GET`, `PUT`, `DELETE /api/users` | List users (`name`, `has_password`, `ephemeral`); create a user if missing and set its SMB password (`password`, hashed on the server) or clear it (`no_password`); delete one; each change answering `{"ok":true,"disconnected":N}`, plus `"warning"` (below). An empty or absent password is left unchanged, setting and clearing at once is refused, and so are unknown fields. |
| `GET`, `PUT /api/settings` | Read all settings with defaults and help text; update any subset in one rewrite (all or none), answering `{"ok":true,"disconnected":N}`, plus `"warning"` (below). |

Every failure is JSON `{"error"}` with the CLI's messages: 400 for
validation; 404 for a name not found; 409 for an ephemeral entry, users
from stdin, or a `serve` reading other files (below); 500 for a store
error (its message, with file and line, from `Db.problem`) or running out
of memory; and 502 when `serve` can't be asked or sends an unreadable
list, its activity included (and a kick, above, but 503 when no `serve` runs). A catch-all in `handle` answers anything else. The Set SMB password
form prefixes errors with "Password not set: ".

### Reaching `serve`

The console works as the CLI does: it changes the files through its own
`store.Db`, then tells `serve` through the control socket (below). It never
imports `smb/`.

- **Changes.** After a share change or deletion it sends `share NAME`;
  after a user's password is set or cleared, or the user deleted, `user
  NAME`; after a settings save (every key in one rewrite,
  `Db.setSettings`), `settings`. The reply's `ok N` is the
  `disconnected` count of `PUT` and `DELETE /api/shares` and
  `/api/users`, and `PUT /api/settings` (`Admin.Told`); with no `serve`
  answering it is 0, and `serve` sees the change at its next lookup. When
  a running `serve` answers `err`, or can't be told, the change is still
  saved and the response adds `"warning":"The change is saved, but …"`,
  which the page shows beside the share or the password form.
- **Lists.** `GET /api/shares` and `GET /api/users` ask `serve` for
  `list shares` and `list users`, so its ephemeral entries show, marked,
  read back with `control.parseShareLine` and `parseUserLine`. With no
  `serve` answering (or permission denied on its socket), they list the
  files; when one answers but its list can't be had, 502 ("the running
  serve couldn't be asked for its shares (…)", or, when it answered
  `err`, "the running serve couldn't list its shares: …").
- **Ephemeral entries.** Before a change, the console looks the name up in
  those lists and answers 409 if `serve` marks it ephemeral. With a
  control path set, it writes nothing unless the lists came back or no
  `serve` answers: otherwise 502, "nothing was changed: the running serve
  couldn't be asked for its shares (…)" (or users).
- **Sources.** Before each change (PUT and DELETE of shares, users, and
  settings), the console asks `serve` for `list sources` (`control.reach`)
  and refuses a change it wouldn't read, since it keeps that part in
  memory, took users from stdin, or reads another file: 409, with
  `control.elsewhereMessage` ("the running serve took its users from stdin
  (--users -), not /…/users, so this change wouldn't reach it; use the
  --users file it was given, or stop it first"). If `serve` answers but
  can't be asked properly (a garbled reply, a socket owned by another
  user), the change is refused with 502 ("nothing was changed: …"). With
  no `serve` answering, or permission denied on the socket, the change
  goes ahead.
- **Activity.** `GET /api/activity` passes `list activity`'s line of JSON
  to the page unread; only with no `serve` running does it answer
  `{"connections":[],"events":[],"stats":{},"smb_running":false}`. When
  the list fails or permission is denied, it answers 502 ("serve's
  activity is unavailable (…)"), and the page, unable to count a change's
  connections, asks before it anyway.
- **Kick.** `POST /api/kick` sends `kick ID`.
- **Stopping.** The control client (`notify`, `fetchList`, `reach`)
  passes `error.Canceled` through, so the console stops promptly
  mid-request.
- **No socket.** With none (`--socket none`, or a path too long), `zsmbd
  web` warns at start: its changes reach clients at their next connection,
  and it shows no activity.

In `serve`, the hooks (`Serving` in [serve.zig](src/serve.zig), the one
place that sees both sides) call `Server.reconcileShare`,
`reconcileUser`, `kick` (which shuts the socket down so the connection's
own task tears it down), `activity` with `smbd.writeActivityJson`, the
store's lists, and a reload that reads `auth.serverSettings` into
`Server.setConfig` and returns how many connections it dropped (a bad
value is logged and the old settings stay).

The activity view is
`{"smb_running","server":{name,port,start_ms,now_ms},"connections":[`
`{id,peer,connected_ms,opens,sessions:[{id,user,anonymous,since_ms,`
`trees:[{id,share,read_only,since_ms}],trees_omitted}],`
`sessions_omitted}],"truncated","events":[{time_ms,conn_id,kind,msg}],`
`"stats":{…}}`, events oldest first (up to 512). Session and tree rows
take at most 256 KiB (`max_activity_rows`), so the whole view stays under
about 720 KiB, within the 1 MiB clients read; past that, rows are left
out, each connection's `sessions_omitted` and each session's
`trees_omitted` count them (always present, 0 when none), and
`truncated` says whether any were. The page then counts "At least N
connections". A connection's
sessions and trees belong to its own task, so the view reads the
`Server.watch` rows, kept under the server lock: added in
[handshake.zig](src/smb/handshake.zig) (logon, TREE_CONNECT) and removed
by LOGOFF, TREE_DISCONNECT, and `removeConn`. The rows are kept per
connection (a map from connection ID to its rows, in the order they
came), so LOGOFF, TREE_DISCONNECT, and teardown look only at their
connection's rows, and `activity` groups each connection's rows by
session in one pass; however many rows other connections hold, the lock
is held for the connection's own. Session rows hold digests, so a row's
removal and a buffer's growth wipe the memory they leave. `opens` counts
the connection's handle table, pipes included, and `peer` is the
client's address. Every string is written as a JSON string: each byte of
an invalid UTF-8 sequence (a Latin-1 share name, say) becomes U+FFFD, and
the size bound counts it as three bytes (`activity_json.Text`,
`textBytes`); event text is already UTF-8, its invalid bytes and control
characters made `?` when logged (`cleanText`).

**Share changes and connected clients.** Each `Tree` copies the share's
flags at TREE_CONNECT, so changes reach later connections, while
tightening (the cases in [AGENTS.md](AGENTS.md)) also revokes access
already held. `reconcileShare` finds the host's share as TREE_CONNECT
does (`host.findShare`: the spelling given, else one equal under Unicode
simple case folding) and compares it with the watch rows, matched by
folding too (so a host listing two names that fold equal may reconnect
both's clients for a change to one) (each tree's share, configured path, and read-only flag), and
`staleOnShare` picks the connections to shut down, so each client
reconnects under the new rules: writable trees of a now read-only share,
any tree of a moved or deleted share, and anonymous sessions on it once
guests are off. `reconcileUser` drops a user's connections when they lost
their password or were deleted, or signed in with another password than
the user has now ("NAME changed password: N connection(s) dropped"): a
session keeps only an HMAC-SHA-256 of its NT hash under a random
per-server key (`hashDigest`), wiped when its row goes. A change can land
between a logon's hash lookup and its row: `reconcileUser` counts itself
(`user_epoch`) before its lookup, and a logon that sees the count change
looks the hash up again after adding its row, failing (`LOGON_FAILURE`)
if it differs. `setConfig` uses `staleOnSettings` alike.
Relaxing changes reach clients when they reconnect. libsmbd's
`reconcileShare` also takes a kick (`writable` or `guests`) that drops
connections on the old, stricter rules, for embedders; zsmbd passes
`.none`. The Shares panel asks before a tightening change, counting
connections from `/api/activity`.

**Limit:** a `serve` with a part in memory (no `--config` or `--users`, or
`--users -`) can't be managed by the console for that part, since the
console edits only files that `serve` doesn't read.

### Control socket: [`control/control.zig`](src/control/control.zig)

The CLI and `zsmbd web` can't touch a running server's connections, so
after writing the files they tell `serve` over a Unix socket, and ask it
for what only it knows.

- **Where.** `--socket PATH|none` if given, else `FILE.sock` beside
  `--config FILE`, else beside `--users FILE`; an in-memory store has none.
  Every process derives it from the same flags (`control.pathFor`). Over
  100 bytes (the OS limit is 104 on macOS), `serve` and `zsmbd web`
  warn, and the CLI is silent.
- **Who.** `serve` binds with umask 0177 and accepts only the same user or
  root, checked on every connection (`SO_PEERCRED` on Linux, `getpeereid`
  elsewhere). A `serve --user NAME` binds as root, in a directory NAME
  may write, so it never changes an owner by path there
  (`listenOwned`): it makes a private directory beside the socket
  (`.N`, N one of 36 letters and digits tried from a random one, mode
  0700, checked after opening to be root's with no group or other bits),
  binds `s` in it through its descriptor (`bindIn`: a forked child
  `fchdir`s to the descriptor and binds the relative name, calling only
  async-signal-safe functions, so a link NAME swaps in for `.N` isn't
  followed and root makes no socket elsewhere; `fchdir` in `serve` itself
  would move its other threads' current directory, macOS has no public
  `bindat`, and `/proc/self/fd` is missing in some containers), gives that
  to NAME through the directory's descriptor (`fchownat`, not following
  links), renames it to the socket's name (replacing whatever NAME put
  there), and removes the directory. A chown by path could be sent to
  another file by NAME renaming a hard link over the name. If a step
  fails, `serve` runs without a socket and warns, as for other socket
  failures. Zig's `UnixAddress` checks Linux's 108-byte limit and its
  listen panics past macOS's 104, so `Listener.start` checks the 100
  bytes itself. Clients check the server's user first (`control.trusts`),
  which is the user who called `listen` (`SO_PEERCRED`, `getpeereid`):
  every client trusts a socket bound by itself or root, and so a `serve
  --user`'s, which binds as root before it drops; a root client also
  trusts one bound by the socket file's owner (a `serve` started as that
  user), when the file is a socket and its directory and every one above
  it belong to root or that owner with no group or other write permission
  (sticky `/tmp` included; more than 64 levels aren't trusted), so no
  third user could have bound it. A
  leftover socket is replaced only when connecting to it is refused; a
  live one, one that can't be tried (another user's), and a file of any
  other kind are left in place, and `serve` runs without a socket (a
  warning, not a failure). A normal exit removes the file.
- **What.** One request line per connection (at most 256 bytes), one reply
  line, and for `list` the lines it counts. Every read and write, at both
  ends, gives up after 2 s (`control.timeout`), through the timed reader
  and writer in [shared/timed.zig](src/shared/timed.zig) (a long reply's
  write watched, section 7.2), since the server answers one connection at
  a time; a peer that sends nothing gets
  `err bad request`.

  ```
  share NAME     -> ok N | err TEXT
  user NAME      -> ok N | err TEXT
  settings       -> ok N | err TEXT
  kick ID        -> ok 1 | err no such connection
  list users     -> list N, then N lines
  list shares    -> list N, then N lines
  list activity  -> list 1, then one line of JSON
  list sources   -> list 2, then config and users
  ```

  `N` after `ok` counts connections dropped. A change `serve` couldn't
  apply, or a list it couldn't make (its hooks fail: it can't read its
  files, the settings don't parse, or memory ran out) is `err`, not
  `ok 0` (`control.applied`, `control.failure`): `err it can't read its
  files: PROBLEM`, with the store's message (`Hooks.problem`, from
  `Db.problem`) escaped and cut to the reply line, or `; its log says
  why` without one; `err out of memory`; or the error's name. The CLI
  then warns "the change is saved, but the running server didn't apply
  it: TEXT" (still exit 0: the file was written), and the console answers
  with a `warning`; for a list, the CLI warns "the running serve couldn't
  list its users: TEXT", apart from "a running serve couldn't be asked
  (…)" when no reply came (`ListResult.refused` and `failed`, likewise
  `Reach`). Clients show any reply text escaped (`names.escapeInto`:
  C0, DEL, and C1 controls and bytes that aren't UTF-8 as `\xNN`), since
  the socket's binder chose it. A request names only what
  changed, so it can make the server do no more than re-check. The hooks
  return `serve`'s `User` and `Share` records, serialized only on the
  socket as the lines `user list` and `share list` print
  (`control.userLine` and `shareLine`: tab-separated, with `ephemeral` on
  `serve`'s own entries); `parseUserLine` and `parseShareLine` read them
  back, refusing a line with a control character other than its tabs,
  and the CLI prints `serve`'s lists re-formatted from them, each field
  escaped (`cli.printShares`, `printUsers`), or, for a line that doesn't
  parse, warns and prints the files' list. `list sources` answers `config\tPATH|memory` and
  `users\tPATH|memory|stdin`, each path canonical (section 4); a path with
  a control character is `err a store file's path has control
  characters`, and `parseSourceLine` accepts only those forms. Clients
  read counted lines of any length, up to 1 MiB in all (`max_list`). New verbs (a log level, shutdown) would go in `parse` and
  `Hooks`.
- **Lifetime.** The listener serves requests one at a time in an `std.Io`
  task. `Listener.stop` cancels it (after the request in progress), removes
  the socket file, closes the socket, and frees the listener.
- **Limit:** a `serve --user NAME` that can't write the socket's
  directory leaves the socket behind when it stops; the next start
  replaces it, since connecting to it is refused.
- **CLI.** Before `share`, `user`, and `set` change a file, it checks
  `list sources` as the console does, exiting 1 on a refusal (with
  "--socket none skips asking" when `serve` couldn't be asked); read-only
  commands don't ask (`get` reads the file the command names). After, it
  sends the matching line, printing only a count of dropped connections or
  a refusal.

### Browser UI ([`index.html`](src/web/index.html), partly written)

A single page with no build step and no external assets. So far:
- **Sign-in** from the link (the page takes the fragment's token, then
  removes it with `history.replaceState`) or a pasted token, keeping the
  session in `sessionStorage`; and sign-out, which clears it.
- **Set SMB password** for a user name, creating a missing user. It checks
  only that the two entries match, then sends `password`.
- **Shares** panel: each share with its path and comment, an `ephemeral`
  badge, and Read-only and Allow guests switches (real checkboxes, for
  keyboards and screen readers). An ephemeral share's switches are
  disabled, with a tooltip saying why. A switch sends the whole share in a
  `PUT /api/shares` with that flag flipped, first confirming a tightening
  change that would disconnect clients, disables the row while saving, then
  redraws from `GET /api/shares`; a failure puts the switch back and shows
  the server's message. The panel says relaxing changes apply to new
  connections.

Every mutating `fetch` sends `X-Zsmbd: 1`.

---

## 9. Concurrency model

| Shared thing | Protection | Notes |
|---|---|---|
| The store | `Db.mutex` | Short critical sections; results copied out before unlock. |
| `server.Server` registries, nodes, watch rows, config, and events | `Server.mutex` | |
| Counters | atomics | No lock. |
| A connection's socket writes | per-connection write mutex | Writers: the connection's own task and tasks completing its CHANGE_NOTIFYs. |
| A connection's pending notifies | per-connection mutex | Read and removed by other tasks. |
| Web sessions (`zsmbd web`) | `Admin.mutex` | |

Rules that keep this deadlock-free:

1. Lock order is `Server.mutex` → per-connection mutexes. `Db.mutex` is a
   leaf: no other lock is taken while it is held, and the server lock is
   never held across a store call.
2. No socket I/O happens under `Server.mutex`. `dirChanged` and the
   activity view copy what they need, take references, and unlock first.
3. Only a connection's own task touches its sessions, trees, and opens, so
   it reads them without locking; others see the watch rows. The
   exception is an open's paths (`rel_path`, `path`, `link`), which a
   rename on any connection may rewrite: once registered, they are read
   and written under `Server.mutex`.

Each SMB connection is a task in the server's `Io.Group` (section 6), on
`std.Io.Threaded` a pooled OS thread. Its lifetime is reference-counted,
and its task owns the first reference. On exit the task marks the
connection closed (making `completeNotifies` a no-op), closes its opens
(releasing nodes and locks, and performing delete-pending unlinks),
unregisters with `removeConn`, and drops its reference. The last `unref`,
possibly on a task completing a notify, closes the socket and frees the
memory.

A kick shuts the socket down, so the owning task's blocked read fails and
it cleans up. `Server.stop` does this for every connection and waits for
their tasks, so it may not be called from one of them (or from a host
callback).

---

## 10. Error handling

- Parsing never trusts lengths: `wire.slice` and the TLV parser return
  `error.Malformed`, which becomes `STATUS_INVALID_PARAMETER` for one
  request. Framing errors, or a bad signature or decryption failure on an
  authenticated session, close the connection.
- File system errors go through `vfs.mapErrno` and `vfs.status` to a
  fixed, tested set of NTSTATUS codes.
- Out-of-memory in a request is `STATUS_INSUFFICIENT_RESOURCES` for that
  request, not a crash.
- Each connection task catches every error at its top, logs one event, and
  tears down; one misbehaving client can't take down the process.
- Admin API handlers answer every failure with a JSON error and an HTTP
  status (section 8); only a failed write closes the HTTP connection.

---

## 11. Platform notes

| Concern | Linux | macOS |
|---|---|---|
| File metadata | `statx` for birth time when available | `stat` with `st_birthtimespec` |
| Volume sizes | `statvfs` | `statfs` (Darwin struct layout declared in [vfs.zig](src/smb/vfs.zig)) |
| Case sensitivity | usually case-sensitive; the resolver falls back to a case-insensitive scan | APFS is usually case-insensitive already; the fallback rarely runs |
| Walking directories | `O_PATH` | `O_SEARCH` (`O_EXEC`; unverified on macOS 13, falling back to read-only) |
| `--user` lookup (`getpwnam`) | glibc: through NSS; musl: `/etc/passwd` and `/etc/group` only (inferred, untested) | the system's user database |
| Port 445 | needs root (then `serve --user`) or `CAP_NET_BIND_SERVICE` | any user may bind it on `0.0.0.0`, not on a specific address; the built-in `smbd` must be off; share listing (`smbutil view`) works only on 445 |

Supported build targets are macOS and Linux on x86_64 and aarch64.

---

## 12. Build and test

The commands are in [AGENTS.md](AGENTS.md); this section adds what they
cover and why.

- **Version.** From [build.zig.zon](build.zig.zon) alone, as
  `@import("build_options").version` (`zsmbd --version`, the startup log).
- **Unit tests** cover every component, notably: MD4 and AES-CCM vectors
  (CCM checked against `std`'s 13-byte-nonce implementation) and the
  MS-NLMP 4.2.4 NTLMv2 vectors; the store (comment-keeping edits, the users
  file's mode, outside edits, broken files, ephemeral entries); the file
  commands against a temporary directory (share modes, delete-on-close,
  locks, path escapes, server-side copy, the open and lock limits, symlink
  deletes and renames, renames moving other handles (every spelling's, on
  a case-insensitive file system), hard links across shares, and
  teardown, directories swapped for symlinks, and running out of memory
  at every allocation of each command); path resolution (swaps across
  every operation, in-share links, Unicode case, `EINTR` retries); case
  folding against [CaseFolding.txt](src/shared/CaseFolding.txt);
  the request loop (frame limits, compounds, credits, the fail-closed
  signature check, the sign-in deadline, trickling readers and writers
  cut off at the frame's deadline); the handshake
  (NEGOTIATE contexts and the preauth hash, the SMB1 upgrade, SESSION_SETUP
  against an in-test NTLMv2 client, TREE_CONNECT for read-only shares,
  `IPC$`, and anonymous sessions, and tightened settings dropping
  signed-in clients); the activity snapshot (its JSON byte for byte, and
  out of memory at every allocation); the control socket (requests,
  replies, list and source lines, a live listener, silent peers at both
  ends, a client that stops reading, and root's trust in a socket's
  owner); `serve --user`'s name checks and ID changes; refusing changes a running `serve` wouldn't
  read, from the CLI and the console; the console's API over a socket
  (bearer sessions, and an answer for every failure); hand-edit checks
  naming file and line; and
  the lifecycle (a TCP client accepted by `start`, dropped by `stop`, and
  refused afterward, and per-host counting). The layering test checks
  section 3's dependencies. libsmbd's tests (all
  of `smb/` and `shared/`) build from [src/smbd.zig](src/smbd.zig) in a
  binary of their own, against an in-memory `TestHost`.
- **The C test**, [test/c/smoke.c](test/c/smoke.c), linked against
  `libsmbd.a`: a C host, an SMB 3.1.1 NEGOTIATE over TCP and over an
  adopted socket pair (each reply read whole, by its NetBIOS length),
  stats and activity, a tightening `smbd_set_config` logging on the
  caller's thread (counted atomically), stop, and a second server after
  the shared `Io` was freed.
- **Fuzzing.** Targets ([src/shared/fuzz.zig](src/shared/fuzz.zig)) cover
  every parser in [SECURITY.md](SECURITY.md). `zig build test` runs each
  on its seeds plus 400 deterministic mutations per seed; `--fuzz=N` adds
  Zig's coverage-guided fuzzer. CI fuzzes 100K runs per push and up to 20M
  weekly (stopped after 5 hours, inside the job limit), keeping crashing
  inputs as artifacts.
- **Type checks.** `zig build check -Dtarget=…` reuses the real build
  steps, compiling and linking without running or installing, so
  Linux-only paths are verified from a Mac.
- **`zsmbt`** ([test/torture](test/torture/README.md)) speaks SMB 3.1.1
  with its own encoders, sharing only [smb/proto.zig](src/smb/proto.zig)
  and [shared/crypto.zig](src/shared/crypto.zig), so it can't share the
  server's mistakes. Suites: `negotiate`, `session`, `tcon`, `create`,
  `readwrite`, `dir`, `info`, `rename`, `lock`, `copychunk`, and `notify`.
- **Interoperability.** Linux `smbclient` and the kernel's `mount -t cifs`
  (`vers=3.1.1`) are automated in [test/interop](test/interop/README.md),
  which CI's Linux jobs run in a privileged container. Windows 11 and
  macOS are tried in VMs: `zsmbw` ([test/clients](test/clients/README.md)),
  cross-compiled so the guest needs nothing installed, checks each OS's
  own client through its file APIs (Win32 and libc calls where the exact
  error matters), and `zsmbw client` also mounts the shares, checks the
  dialect and signing or encryption, and runs the copy tools (`rsync`,
  `ditto`, and `cp -c`; `robocopy`); Finder and Explorer are by hand.
- **CI** ([.github/workflows/ci.yml](.github/workflows/ci.yml)) builds and
  tests on Fedora and Alpine (x86_64 and aarch64) and macOS, and runs
  `zsmbt` on every job; the macOS job also builds
  [test/package](test/package/build.zig), a host depending on this
  checkout as an embedder's `zig fetch` gets it (only
  [build.zig.zon](build.zig.zon)'s `.paths`, through
  [.github/package.sh](.github/package.sh)), and runs the type checks for
  `x86_64-linux-gnu`, `aarch64-linux-gnu`, and `x86_64-macos`. [.github/zig.sh](.github/zig.sh) downloads Zig
  pinned by SHA-256 on every runner, macOS included, comparing the hash
  itself (macOS's `sha256sum -c` passes a malformed line) after checking
  the pin is 64 lowercase hex digits. Every container image, in test,
  fuzz, and release jobs alike, is pinned by digest. No checkout keeps
  the token (`persist-credentials: false`). A branch push that changes only
  documentation (`**.md`, `docs/**`) builds nothing; tags and pull
  requests always build.
- **Releases.** A `vX.Y.Z` tag is first checked by a job of its own:
  its commit must be on `main` (an ancestor of `refs/remotes/origin/main`,
  named in full so a tag called `origin/main` can't stand in for it), it
  must name [build.zig.zon](build.zig.zon)'s version, and
  [CHANGELOG.md](CHANGELOG.md) must have its section; so a bad tag
  builds and attests nothing. A tag that passes those jobs is built
  (ReleaseSafe) on native runners: Fedora for x86_64 and aarch64 glibc,
  Alpine for musl, and Apple silicon and Intel macOS, plus x86_64
  `-compat` builds (glibc and musl) for the baseline `x86_64` CPU: 16
  archives.
  [.github/dist.sh](.github/dist.sh) splits each build so servers and
  embedders take only what they use: `zsmbd-VERSION-PLATFORM`
  (`bin/zsmbd`) and `zsmbd-dev-VERSION-PLATFORM` (`lib/`, static and
  shared, and [include/smbd.h](include/smbd.h), with the libsmbd guide as
  README), each with the license and changelog. Each is smoke-tested where
  built: `zsmbd --version`, and [test/c/smoke.c](test/c/smoke.c) built by
  the system C compiler against the packaged `libsmbd.a` (`zig cc` can't
  link the glibc-2.34 archive; `gcc` links it, static and shared). The
  release job downloads each dist job's artifact into a directory of its
  own and refuses any but the eight expected artifacts, each holding
  exactly its two archives (16 regular files), so nothing else is
  attested or published; then it attests each archive's provenance
  (`gh attestation verify FILE --repo idiomatic/zsmbd`) and publishes
  them with `SHA256SUMS` (not itself attested) and the version's
  [CHANGELOG.md](CHANGELOG.md) section.
- **Floors.** glibc builds target 2.34 (RHEL 9, Ubuntu 22.04, Debian 12,
  and later; checked on all three), musl builds the native target, and macOS
  builds target macOS 13. Both Linux libcs stay because the `zsmbd-dev`
  archives serve embedders of either.
- **`-Dcpu`** names a CPU with hardware AES, because `std.crypto` picks
  hardware or software AES at compile time and software AES makes signing
  about 15 times slower (values and details:
  [src/smb/README.md](src/smb/README.md#performance); macOS's
  `x86_64_v3+aes+pclmul` fits every Intel Mac macOS 13 supports). On
  x86_64, `std.crypto` uses AES-NI only with AVX, PCLMUL only with AVX,
  and SHA-NI only with AVX2, so CPUs without AVX (Goldmont, Tremont) get
  software crypto at any `-Dcpu`; the `-compat` archives, built for
  baseline `x86_64`, run there, and `serve` warns that signing and
  encryption are slow. Other CPUs without AES instructions (aarch64
  without the Crypto Extension) need a source build.

---

## 13. Status and next steps

Everything in sections 2 to 11 is built, except the rest of the browser
UI (section 8). Unbuilt plans, among them a pluggable file system for
libsmbd, are in [DEVELOPMENT.md](DEVELOPMENT.md).

| Check | Result |
|---|---|
| Unit tests | 289 at `59cdd76`, passing on macOS (one, root's only, skipped): zsmbd's 104, libsmbd's 166, `zsmbt`'s 6, `zsmbw`'s 11, and the layering test's 2, plus the C test. On Linux (Alpine, aarch64, musl), as root and as a non-root user, all pass (those for the other user, or for a macOS volume, skipped). Every parser fuzzed. |
| C interface | [smoke.c](test/c/smoke.c) passes against the static library, and once by hand against the shared one; the header compiles as C99 and C++17. Not checked: x86_64 builds (standard and `-compat`) on a Mac, where the smoke test fails under Rosetta; they need real x86_64 (CI). |
| `zsmbt` | 169 tests, passing on macOS, Fedora, and Alpine (aarch64). |
| Linux interop | [run.sh](test/interop/run.sh): 47 tests, passing on Fedora (aarch64, locally, with hardware-AES build flags) and in CI on Fedora and Alpine; a Debug build without hardware AES, under heavy host load, times out on big transfers. |
| macOS | `zsmbw client` in a macOS 27.2 VM: 36 passed, signed and then encrypted, last at `59cdd76` (the server on macOS, APFS). By hand, port 4450, signing required, last at `67e0070`: `mount_smbfs` and Finder (file operations, `rsync -a`, `ditto`, `cp -c`, exclusive `flock`, delete while open, tags in `._` files, Finder duplicate, rename, and delete, large views and copies, a 0.1 s unmount) with no server errors. `chmod` sends nothing without Unix extensions, so the read-only attribute is Windows's to test. macOS 15: keys and signatures checked from a capture. |
| Windows 11 | `zsmbw client` in a Windows 11 VM (arm64): 35 passed, signed and then encrypted, last at `59cdd76`. By hand, build 26300 (arm64) in a VM, port 4450, signing, then encryption; last at `67e0070`, signing and then encryption: PowerShell file operations, server-side copy, robocopy, the read-only attribute (overwrite and delete refused), sharing violations, byte-range lock conflicts, delete while open, named streams refused, and Explorer (listing, Properties, new folder, rename, delete, and CHANGE_NOTIFY from another session) under the stricter access checks, and a password change dropping the mapped drive's session, with no server errors. Not yet tried: guests, port 445, and Office-style locking. |
| Embedders | zsmbd, and Humboldt in its file system VMs. |
| Web console | The API with curl and the interop tests; the page in a browser. |

What the tests found and now guard:

- **`zsmbt`:** four departures from MS-SMB2 (listing and attribute queries
  through handles without the right access, short buffers for
  variable-size QUERY_INFO classes, an ignored rename `RootDirectory`);
  case-only renames doing nothing on Linux over a case-insensitive file
  system; and CANCEL ignoring unsigned requests and those naming no
  session, leaving clients waiting (a suspect in the macOS unmount hangs
  Humboldt found). To come: raw mode, compounds and credits, encryption,
  and hostile input.
- **Linux interop:** two kernel-client bugs.
- **macOS:** a related CLOSE after a failed request reported failure while
  closing the handle. The access checks `zsmbt` added cost Finder nothing
  (no `STATUS_ACCESS_DENIED` in captures).

Client quirks seen so far (more in [DEVELOPMENT.md](DEVELOPMENT.md)):
macOS's `smbutil view` lists shares only on port 445 (elsewhere "Broken
pipe", RPC error `0x16c9a042`, since macOS dials 445 for the pipe); a
Windows mapping to port 4450 (`net use ... /TCPPORT:4450` or
`New-SmbMapping -TcpPort`) belongs to one logon session; and Windows
refuses insecure guest logons by default.
