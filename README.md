# zsmbd

[![CI](https://github.com/idiomatic/zsmbd/actions/workflows/ci.yml/badge.svg)](https://github.com/idiomatic/zsmbd/actions/workflows/ci.yml)

A small SMB 3.1.1 file server for Linux and macOS hosts, written in Zig:
one binary with the SMB server, an admin web console, and a command-line
tool, and four settings, all with working defaults.

> **USE AT YOUR OWN RISK &mdash; DO NOT USE IN PRODUCTION YET**
>
> This is largely written in a pre-1.0 language: Zig 0.17.

> **USE AT YOUR OWN RISK &mdash; DO NOT USE IN PRODUCTION YET**
>
> Significant portions of this code have been authored by AI.

> **Status:** early. Linux clients (`smbclient`, kernel CIFS) pass
> automated [interoperability tests](test/interop/README.md); CI builds and
> tests on Fedora and Alpine (x86_64 and aarch64) and macOS, and fuzzes the
> parsers. By hand, macOS 27.2 (Finder, `mount_smbfs`) and Windows 11
> (build 26300) map, browse, and edit shares. The web console is minimal;
> see [ARCHITECTURE.md](ARCHITECTURE.md) section 13.

## Features

- SMB 3.1.1 only; signing required by default; optional encryption
  (AES-128-GCM or AES-128-CCM).
- NTLMv2 with local users; no domain or Kerberos.
- Shares confined to their directory: `..` is rejected, and symlinks are
  followed only inside the share, and one swapped in on the host is
  refused, not followed; deleting or renaming one acts on the link, not
  its target, as on Windows and in Samba. A share's own path follows a
  symlink only where root or the server's user put it.
- State in two plain-text files you can edit, diff, and keep in version
  control, or in memory for a single run.
- Admin web console and JSON API on localhost, signed in to with a link.
- libsmbd, the SMB server as a library for Zig or C:
  [src/smb/README.md](src/smb/README.md).

Not supported: SMB 1, 2, and 3.0; oplocks and leases; multichannel; DFS;
named streams; durable handles; and Windows ACLs.

## Download

Each [release](https://github.com/idiomatic/zsmbd/releases) has archives
for Linux (x86_64 and aarch64; glibc 2.34 or later, or musl for Alpine) and
macOS 13 or later (Apple silicon and Intel), with `SHA256SUMS`; each
needs only libc. Each comes as two archives:

- `zsmbd-VERSION-PLATFORM.tar.gz`: the server, `bin/zsmbd`.
- `zsmbd-dev-VERSION-PLATFORM.tar.gz`: libsmbd for C (`lib/`,
  [include/smbd.h](include/smbd.h)).

PLATFORM is one of `x86_64-linux-gnu`, `x86_64-linux-gnu-compat`,
`aarch64-linux-gnu`, `x86_64-linux-musl`, `x86_64-linux-musl-compat`,
`aarch64-linux-musl`, `aarch64-macos`, and `x86_64-macos`: 16 archives.
Pick `gnu` for glibc distributions and `musl` for Alpine. On x86_64 Linux,
pick the archive without `-compat` if the CPU has AES-NI and AVX (Sandy
Bridge, Bulldozer, or later; `aes` and `avx` among the flags in
`/proc/cpuinfo`); else (Atom-class
NAS chips such as Goldmont and Tremont) pick `-compat`, which runs on any
x86_64 CPU with software crypto, so signing and encryption are slow. aarch64
Linux archives need the Crypto Extension (not the Raspberry Pi 4, for
one); on other CPUs, build from source.

Each archive has signed build provenance; check it with
`gh attestation verify ARCHIVE --repo idiomatic/zsmbd`. `SHA256SUMS`
itself isn't attested, so it shows an archive is intact, not where it
was built.

## Build

Requires [Zig](https://ziglang.org/) 0.17.0 or later; zsmbd uses no
library beyond libc.

```bash
zig build
```

This makes `zig-out/bin/zsmbd`; `zig build lib` makes libsmbd for C
(`zig-out/lib`, `zig-out/include/smbd.h`), and `zig build test` runs the
unit tests.

A native build uses the CPU's AES instructions. When cross-compiling with
`-Dtarget`, also name a CPU that has them (see the
[libsmbd guide](src/smb/README.md#performance)), or signing and encryption
run many times slower; `serve` warns about such a build.

## Quick start

Add a share and an SMB user, then start the server. `--config` names the
file of settings and shares, and `--users` the file of users; each is
created on its first change. The SMB port is 445 for root and 4450 for
others; `--smb` picks another (a bare port keeps the default address).
To bind port 445 without serving as root, see
[`serve --user`](#port-445-without-root-serve---user).

```bash
zsmbd --config zsmbd.conf share add data /srv/data
```

```bash
zsmbd --users users user add hal
```

```bash
zsmbd --users users user passwd hal
```

```bash
sudo zsmbd --config zsmbd.conf --users users serve
```

`user passwd` reads the password from stdin. For the
[web console](#web-console), run `web` with the same files in another
terminal (or as a second service); this one listens on `127.0.0.1:8445`
and prints a sign-in link:

```bash
zsmbd --config zsmbd.conf --users users web 8445
```

Connect from a client, naming port 4450 if used (on macOS,
`smb://HOST:4450/data`).

| Client | Command |
|---|---|
| macOS | `mount_smbfs //hal@HOST/data ~/mnt` or Finder: Go ▸ Connect to Server ▸ `smb://HOST/data` |
| Linux | `sudo mount -t cifs //HOST/data /mnt -o username=hal,vers=3.1.1` |
| Windows | `net use Z: \\HOST\data /user:hal` |

## Command line

```
usage: zsmbd [--config FILE] [--users FILE|-]
             [--socket PATH] <command>
       zsmbd --version

  serve [--smb [ADDR:]PORT]
          default: 0.0.0.0:445 (0.0.0.0:4450 as user)
        [--share NAME:PATH[:OPTIONS[:TEXT]]]
          ephemeral
        [--user NAME]
          as root: run as NAME once its ports
          are bound
  user list
  user add LOGIN
      no password: can't sign in until one is set
  user passwd LOGIN    prompts for the SMB password
  user nopasswd LOGIN  clears it
  user del LOGIN
  share list
  share add SHARE PATH       new shares only
  share comment SHARE TEXT
  share readonly SHARE
  share readwrite SHARE
  share guest SHARE          allow guests (no sign-in)
  share noguest SHARE
  share del SHARE
  web [ADDR:]PORT
      run the admin web console (ADDR: 127.0.0.1)
      until stopped; prints its sign-in link
  get [KEY]                  show settings
  set KEY VALUE
  hash [LOGIN]
      hash an SMB password; with LOGIN, print
      a users-file line
  help
```

Each command needs the file it changes: `user` commands need `--users
FILE`, `share`, `get`, and `set` need `--config FILE`, and `web` needs
both. `hash` opens no file. Commands reach a running `serve` through its
[control socket](#control-socket), so give them the files (or `--socket`)
that `serve` was given. Before a change, they ask a running `serve` which
files it reads and refuse (exit 1) one it wouldn't see:

```
zsmbd: the running serve took its users from
stdin (--users -), not /srv/users, so this
change wouldn't reach it; use the --users file
it was given, or stop it first
```

If `serve` answers but can't be asked properly (a garbled reply, or a
socket owned by another user), nothing changes ("nothing was changed:
…"; `--socket none` skips asking). With no `serve` answering, or no
permission on its socket, the change goes to the file. Commands that only
read, such as `get`, don't ask.

A mistyped command (an unknown `share` or `user` verb, or a listen
address that isn't an IP address), or one missing its file, prints its
synopsis and exits 2; other failures exit 1. Passwords come from stdin, one per line,
unechoed at a terminal; only empty ones are refused. A user has an SMB
password (stored as its NT hash) or none, which signs in nowhere; `user
list` prints each name with `password` or `no password`. `share comment
SHARE ""` clears a comment.

### Settings

| Key | Default | Meaning |
|---|---|---|
| `server_name` | host name up to its first dot, upper-cased (15 characters at most) | NetBIOS-style server name |
| `workgroup` | `WORKGROUP` | workgroup name |
| `signing_required` | `yes` | require signed SMB messages |
| `encrypt` | `no` | require encryption for every session |

```bash
zsmbd --config zsmbd.conf set encrypt yes
```

Booleans are stored and printed as `yes` or `no`; `true`/`false`,
`on`/`off`, and `1`/`0` are read too.

Settings changed in the web console, or with `zsmbd set` while `serve`
runs, apply at once; hand edits to them apply when `serve` restarts or
next reloads its settings. Turning `signing_required` on drops the
clients that connected while it was off, and turning `encrypt` on drops
every client with a session; they reconnect under the new rules, and
`zsmbd set` prints how many were dropped (`zsmbd: settings: N
connection(s) dropped; …`). Anonymous clients can't sign, so a guest share admits them only when
`signing_required` is `no`; otherwise they reach only `IPC$`, and zsmbd
warns about each guest share.

### Web console

The web console is a process apart from `serve`: `zsmbd --config FILE
--users FILE web [ADDR:]PORT` (a bare port listens on `127.0.0.1`; there
is no default port) runs it in the foreground until Ctrl-C or SIGTERM. It
needs both files, since it edits both. Each run makes a random sign-in
token and prints a link carrying it to stderr:

```
  Web console: sign in at http://127.0.0.1:8445/#token=TOKEN
```

The token is in the link's fragment, which the browser never sends to the
server (the sign-in page also takes it pasted); the page trades it for a
session (good for 12 hours, extended on use) and removes it from the
address bar. The session is no cookie: the page keeps it for its own tab
(it survives a reload, and no other port on the host sees it) and sends it
with each request, so a new tab signs in again with the link. The token
and its sessions end with the process, and nothing prints the link again:
restart `zsmbd web` for a new one. A page whose session has ended
returns to the sign-in form, saying so.

The console works like the CLI: it edits the files, then tells a running
`serve` through its [control socket](#control-socket), which re-reads them
and drops the connections a tightening change shuts out. While `serve`
runs, the console lists its shares and users ([ephemeral](#ephemeral-shares-and-logins)
ones included, which it refuses to change), and its JSON API also gives
the live activity and can disconnect a client; with no `serve` answering,
it lists its files and has no activity. Like the CLI, it refuses a change
a running `serve` wouldn't read (HTTP 409), or couldn't be asked about
(502, as are its lists and activity then); every failure of its JSON API
is `{"error": "…"}`. A saved change answers `{"ok": true,
"disconnected": N}`, with a `"warning"` when a running `serve` didn't
apply it or wasn't told, and the page shows that warning; a settings
change with several keys is written in one go, or not at all. It holds at most 64 connections, 16 per host;
each request has 30 s to arrive, and each write of a response 30 s to be
taken.

In the Shares panel, turning Read-only on or Allow guests off disconnects
the share's connections, after a confirmation giving the count. The Set
SMB password form sets a user's password (hashed on the server), creating
the user if new; the JSON API under `/api/` also clears passwords and
deletes users.

Limit: the console edits only its files, so it can't manage a part that
`serve` keeps in memory (run without `--config` or `--users`, or with
`--users -`).

### Port 445 without root: `serve --user`

A root `serve` without `--user` handles SMB requests, and users' file
access, as root, and warns at start. Started as root, `serve --user NAME`
raises its descriptor limit, binds the SMB port, makes the control socket
and gives it to NAME (in a private directory of root's beside it, then
moved into place, so NAME can't redirect the change of owner to another
file), then takes NAME's groups, group, and user (checking
that root can't be regained) before it handles any request, logging
`zsmbd: running as NAME (user ID U, group ID G)`. Files clients create
are NAME's.

NAME must be able to read the `--config` and `--users` files: keep them
in a directory NAME owns, as below. Root's CLI and console then give
each file they create or rewrite there to NAME (the directory's owner),
mode 0600 for the users file, and follow no symlink NAME could have put
there (see [Storage](#storage)). Otherwise `serve` exits 1
naming the file. NAME is a user name, not a number; an unknown user, or
`--user` from anyone but root naming another user, exits 1, and naming
yourself does nothing. `--user LOGIN:PASSWORD` (0.3's SMB login) exits 2:
logins go in `--users FILE`. Root's CLI and console reach the `serve`
through its socket, which `serve` binds as root before it becomes NAME,
so they trust it as root's. (A `serve` started as NAME itself, as the
`AmbientCapabilities` unit below runs it, binds its socket as NAME; root
trusts that one when the socket belongs to NAME and no other user can
write its directory or any above it.)

A systemd unit with `--user` (the files in `/var/lib/zsmbd`, owned by
`zsmbd`):

```ini
[Service]
ExecStart=/usr/local/bin/zsmbd \
  --config /var/lib/zsmbd/zsmbd.conf \
  --users /var/lib/zsmbd/users \
  serve --user zsmbd
```

On Linux, `serve` can instead start as the user, with the capability to
bind ports below 1024; it then needs `--smb 445`, since the default port
for users is 4450. In a unit, `AmbientCapabilities` grants it (no
`User=root` needed):

```ini
[Service]
User=zsmbd
AmbientCapabilities=CAP_NET_BIND_SERVICE
StateDirectory=zsmbd
ExecStart=/usr/local/bin/zsmbd \
  --config /var/lib/zsmbd/zsmbd.conf \
  --users /var/lib/zsmbd/users \
  serve --smb 445
```

Outside systemd, `sudo setcap cap_net_bind_service=+ep
/usr/local/bin/zsmbd` does the same for every user who runs it. On
macOS, any user may bind port 445 on `0.0.0.0`, though not on a specific
address.

Limit: when NAME can't write the socket's directory, the socket stays
behind when `serve` stops; the next start replaces it.

Limit: musl builds look NAME up only in `/etc/passwd` and `/etc/group`,
not through NSS (LDAP, for one); inferred from musl's design, not tested.

### Stopping

SIGTERM or SIGINT (Ctrl-C) stops `serve` cleanly and exits 0: it drops
the SMB clients (closing their files, so files marked for deletion go)
and removes the control socket. `zsmbd web` stops the same way. A second
signal ends either at once.

### Control socket

With a `--config` or `--users` file, `serve` listens on a Unix socket
beside the first of them (`zsmbd.conf.sock` for `--config zsmbd.conf`,
else `users.sock` for `--users users`; mode 0600, same user or root only).
Changes from the CLI and the web console reach the running server through
it, so a tightening change (read-only on, guests off, a share moved or
deleted, a user's SMB password changed or removed, `signing_required` or
`encrypt` turned on) drops the affected connections at once:

```
$ zsmbd --config zsmbd.conf share readonly docs
zsmbd: docs: 1 connection dropped; each
reconnects under the new rules
```

A changed password drops only the sessions that signed in with the old
one. A relaxing change drops no one, and applies to new connections: a client
keeps the read-only view, or its guest refusal, until it reconnects (for
example, by unmounting and mounting the share again).

The socket takes one request line per connection: `share NAME`, `user
NAME`, and `settings` (re-read that part of the files), `kick ID` (drop a
connection), and `list users`, `list shares`, `list activity` (one line
of JSON), and `list sources` (where `serve` keeps its settings and shares,
and its users: a file's absolute path, `memory`, or `stdin`). It replies
`ok N` (N connections dropped), `err TEXT`, or `list N` and then N lines;
each read and write gives up after 2 s at both ends. A change `serve`
couldn't apply (it can't read its files, say) gets `err` with the
store's own message, and the CLI warns, still exiting 0 since the file
was written; the console answers with a `warning`, which the page shows:

```
zsmbd: warning: the change is saved, but
the running server didn't apply it: it can't
read its files: cannot read
/var/lib/zsmbd/users: AccessDenied
```

A list `serve` couldn't make is reported the same way ("the running
serve couldn't list its users: …"), apart from a `serve` that couldn't
be asked at all. Whatever arrives on the socket is shown with its
control characters escaped (`\x1b`), and the CLI prints `serve`'s
lists only after parsing each line. `user list` and
`share list` use it, and the
[web console](#web-console) uses all of it. With no server running, the
CLI says nothing about it.

`--socket PATH` moves the socket and `--socket none` turns it off. A
socket path over 100 bytes (the OS limits them) turns it off with a
warning, so give `--socket`. A `serve` with neither file has no socket
unless given one.

## Storage

Settings and shares live in the config file, `--config FILE`, and users
in the users file, `--users FILE`; neither has a default. A missing file
reads as empty and is created on the first change. `serve` keeps a part
it has no file for in memory, so it ends with the run, and says so at
startup; with neither file, nothing is written and settings take their
defaults.

| Flags | Settings and shares | Users |
|---|---|---|
| (none) | memory | memory |
| `--config FILE` | FILE | memory |
| `--users FILE` | memory | FILE |
| `--config FILE --users FILE` | FILE | FILE |

Every command takes the same flags. A file's directory is created only by
its first write, so commands that only read create nothing. A rewrite
goes to a new file, synced to disk, that then replaces the old one, and
the directory is synced after, so a crash leaves the old file or the new
one; a failed sync fails the change. A rewrite keeps a symlink (the file it names is replaced), but only one in a
directory root or the writer owns and no group or others can write; a
link elsewhere, or to a missing file, is refused ("it goes through a
symbolic link in DIR, which another user can write"). It keeps the mode,
but no looser than 0600 for the users file, and in any other directory
(one whose links it wouldn't follow), never writable by group or others; new files
get 0600 (users) or 0644 (config). Run as root, a rewrite keeps the
owner in root's own directory, and in a directory another user owns or
can write, gives the file, new or rewritten, to the directory's owner
and group. Hand edits apply without a restart
(settings excepted) and are checked by the rules the CLI applies (names,
absolute share paths, no control characters); a file that breaks one is
reported as `FILE:LINE: rule`, and changes are refused until it's fixed.
A hand-edited share may name a directory that doesn't exist yet; clients
can't connect to it until it does. Examples:
[examples/zsmbd.conf](examples/zsmbd.conf) and
[examples/users](examples/users).


**Configuration file:** `key = value` settings, then a `[name]` section
per share with `path`, `comment`, `read_only`, and `guest_ok`. Whole lines
starting with `#` or `;` are comments, which zsmbd's edits keep.

```ini
workgroup = HOME
encrypt = yes

[data]
path = /srv/data
comment = Team files
```

**Users file:** one `name:nt_hash` line per user, the NT hash as 32 hex
digits; a blank hash means the user can't sign in. A third field, zsmbd
0.3's web password hash, is read and dropped when zsmbd rewrites the
file. Set passwords with `zsmbd --users FILE user passwd LOGIN`, or hash
them on another machine and add the line:

```bash
zsmbd hash hal >> users
```

Without LOGIN, `hash` prints just the hash, to paste into an existing
line.

### Ephemeral shares and logins

For demos, tests, CI, and containers, `serve` takes shares and logins that
live in memory and vanish on restart:

```bash
zsmbd hash hal > hal.users
zsmbd --users - serve \
  --share 'docs:/srv/docs:ro,guest:Team files' \
  < hal.users
```

* `--share NAME:PATH[:OPTIONS[:TEXT]]` repeats: OPTIONS are `ro`, `rw`,
  `guest`, and `noguest`, comma-separated; TEXT is the comment. PATH may be
  relative to where `serve` starts (it is made absolute) and can't contain
  a colon.
* `--users -` (`serve` only) reads users-file lines (`name:nt_hash`) from
  stdin (at most 1 MiB): the only users, in memory. No flag takes logins,
  since that would put secrets in the argument list.

Ephemeral entries can't change until `serve` exits. The web console shows
an ephemeral share with its switches disabled and refuses changes to any
ephemeral entry (HTTP 409); the CLI can't change them, but `user list`
and `share list` show a running `serve`'s, marked `ephemeral`. An
ephemeral share can't take a stored share's name: `serve` refuses to
start (`zsmbd: --share NAME: a stored entry has that name`, exit 1).

## Security

- NT hashes are password-equivalent. zsmbd keeps the users file at mode
  0600 or tighter, and warns when others can read it.
- A root `serve` handles requests as root unless given
  [`--user NAME`](#port-445-without-root-serve---user), and warns. As
  root it refuses to open files with more than one hard link, since a
  local user could have linked one in from elsewhere on the volume;
  `--user` serves them.
- Failed SMB logons are answered one per 500 ms per host (an IPv4 address
  or IPv6 /64), however many connections it opens: about two guesses a
  second; one whose turn would come after the 60 s sign-in deadline isn't
  checked, and is dropped unanswered. Limit: a host flooding failures delays its own later ones, a
  real user's behind the same NAT too.
- The web console listens on localhost by default and has no TLS; reach it
  remotely through an SSH tunnel (`ssh -L 8445:127.0.0.1:8445 HOST`) or a
  TLS proxy, since it carries SMB passwords (hashed on the server). Its
  sign-in link is as good as a password while `zsmbd web` runs; stopping
  it revokes the link. Its page runs only its own script, named by hash
  in its Content Security Policy.

[SECURITY.md](SECURITY.md) maps untrusted input and secrets.

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md): design, modules, and status.
- [DEVELOPMENT.md](DEVELOPMENT.md): plans not yet built.
- [AGENTS.md](AGENTS.md): requirements and decisions.
- [SECURITY.md](SECURITY.md): attack surface and secrets.
- [src/smb/README.md](src/smb/README.md): libsmbd, the embeddable server.
- [test/interop](test/interop/README.md), [test/clients](test/clients/README.md), and
  [test/torture](test/torture/README.md): Linux, macOS, and Windows client
  tests, and protocol tests.
- [docs/specifications](docs/specifications/README.md): protocol specifications.
- [CHANGELOG.md](CHANGELOG.md): changes by version.

## How it was made

zsmbd was written with [Claude](https://claude.com).

## License

[BSD 3-Clause](LICENSE)
