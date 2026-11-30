# zsmbd

[![CI](https://github.com/idiomatic/zsmbd/actions/workflows/ci.yml/badge.svg)](https://github.com/idiomatic/zsmbd/actions/workflows/ci.yml)

A small SMB 3.1.1 file server for Linux and macOS hosts, written in Zig: one
binary with the SMB server, an admin web console, and a command-line tool,
and four settings, all with working defaults.

> **USE AT YOUR OWN RISK &mdash; DO NOT USE IN PRODUCTION YET**
>
> This is largely written in a pre-1.0 language: Zig 0.17.

> **USE AT YOUR OWN RISK &mdash; DO NOT USE IN PRODUCTION YET**
>
> Significant portions of this code have been authored by AI.

> **Status:** early. Linux clients (`smbclient`, kernel CIFS) pass
> automated interoperability tests; CI builds and tests on Fedora and
> Alpine (x86_64 and aarch64) and macOS, and fuzzes the parsers. In manual
> tests, macOS 27.2 (Finder, `mount_smbfs`) and Windows 11 (build 26300)
> map, browse, and edit shares. The web console is minimal; see
> [ARCHITECTURE.md](ARCHITECTURE.md) section 13.

## Features

- SMB 3.1.1 only; signing required by default; optional encryption
  (AES-128-GCM or AES-128-CCM).
- NTLMv2 with local users; no domain or Kerberos.
- Shares confined to their directory: `..` is rejected, and symlinks are
  followed only inside the share.
- State in one SQLite database, or in plain-text files you can edit, diff,
  and keep in version control.
- Admin web console and JSON API on localhost.
- libsmbd, the SMB server as a library for Zig or C:
  [src/smb/README.md](src/smb/README.md).

Not supported: SMB 1, 2, and 3.0; oplocks and leases; multichannel; DFS;
named streams; durable handles; and Windows ACLs.

## Download

Each [release](https://github.com/idiomatic/zsmbd/releases) has archives
for Linux (x86_64 and aarch64; glibc 2.34 or later, or musl for Alpine) and
macOS 13 or later (Apple silicon and Intel), with `SHA256SUMS`. Linux
archives need AES instructions: AES-NI and AVX on x86_64 (Sandy Bridge,
Bulldozer, or later), or the Crypto Extension on aarch64 (not the
Raspberry Pi 4, for one); on other CPUs, build from source.

- `zsmbd-VERSION-PLATFORM.tar.gz`: the server, `bin/zsmbd`. It needs the
  system SQLite library (`libsqlite3-0` on Debian and Ubuntu, `sqlite-libs`
  on Fedora, RHEL, and Alpine; built in on macOS).
- `zsmbd-dev-VERSION-PLATFORM.tar.gz`: libsmbd for C (`lib/`,
  [include/smbd.h](include/smbd.h)); it needs only libc.

## Build

Requires [Zig](https://ziglang.org/) 0.17.0 or later and the system SQLite
library, 3.24 or later (`sqlite-devel` on Fedora, `sqlite-dev` on Alpine,
built in on macOS).

```bash
zig build
```

This makes `zig-out/bin/zsmbd`; `zig build lib` makes libsmbd for C
(`zig-out/lib`, `zig-out/include/smbd.h`). Run the unit tests with:

```bash
zig build test
```

A native build uses the CPU's AES instructions. When cross-compiling with
`-Dtarget`, also name a CPU that has them (see the
[libsmbd guide](src/smb/README.md#performance)), or signing and encryption
run many times slower; `serve` warns about such a build.

## Quick start

Add a share and an SMB user, then start the server. `--db` names the
SQLite database (created on first use); every command that uses it needs
it. The SMB port defaults to 445 for root, the only user that can bind it,
and 4450 for others; `--smb` picks another (a bare port keeps the default
address): `zsmbd --db zsmbd.db serve --smb 4455`.

```bash
zsmbd --db zsmbd.db share add data /srv/data
```

```bash
zsmbd --db zsmbd.db user add hal
```

```bash
zsmbd --db zsmbd.db user passwd hal
```

```bash
sudo zsmbd --db zsmbd.db serve --web 8445
```

`user passwd` reads the password from stdin. `--web 8445` opens the web
console at <http://127.0.0.1:8445/>; on first start, zsmbd creates its
user `admin` and prints a random password once.

Connect from a client, naming port 4450 if used (on macOS,
`smb://HOST:4450/data`).

| Client | Command |
|---|---|
| macOS | `mount_smbfs //hal@HOST/data ~/mnt` or Finder: Go ▸ Connect to Server ▸ `smb://HOST/data` |
| Linux | `sudo mount -t cifs //HOST/data /mnt -o username=hal,vers=3.1.1` |
| Windows | `net use Z: \\HOST\data /user:hal` |

## Command line

```
zsmbd [--db PATH|none] [--config FILE]
      [--users FILE|-] [--socket PATH] CMD
zsmbd --version

  serve [--smb [ADDR:]PORT]
          default: 0.0.0.0:445 (0.0.0.0:4450 as user)
        [--web [ADDR:]PORT]
          the web console, off unless given
        [--share NAME:PATH[:OPTIONS[:TEXT]]]
        [--user LOGIN:NT_HASH:WEB_HASH]
        [--smb-user LOGIN:PASSWORD]
        [--web-user LOGIN:PASSWORD]
          the last four are ephemeral, in memory
  web start [[ADDR:]PORT]
  web stop
      start or stop the console of a running serve
  user list
  user add LOGIN
      no password: can't sign in until one is set
  user passwd [--web] LOGIN
      prompts for the SMB (or web console) password
  user passwd --both LOGIN
      prompts for one password for both
  user nopasswd [--web] LOGIN
      clears the SMB (or web console) password
  user nopasswd --both LOGIN
      clears both; can't sign in anywhere
  user del LOGIN
  share list
  share add SHARE PATH           new shares only
  share comment SHARE TEXT
  share readonly SHARE
  share readwrite [--kick] SHARE
  share guest [--kick] SHARE   allow guests (no sign-in)
  share noguest SHARE
  share del SHARE
  get [KEY]                show settings
  set KEY VALUE
  hash [--web] [LOGIN]
      hash an SMB (or web) password; with LOGIN,
      print a users-file line
  hash --both LOGIN
      a users-file line, one password for both
  help
```

Passwords come from stdin, one per line, unechoed at a terminal. Weak ones
get a warning; only empty ones are refused. A mistyped command prints its
synopsis and exits 2; other failures exit 1. `share comment SHARE ""`
clears a comment.

### Users and passwords

Each password opens one service; `user list` names the four cases:

| Shown as | Passwords | Signs in to |
|---|---|---|
| `smb` | SMB | SMB |
| `web` | web | web console |
| `both` | both, kept separate | both |
| `none` | neither | nothing |

Users with both get a warning, and a stronger one when the two match. Any
web login may go, even the last; the console then stops and ends that
user's sessions.

### Settings

| Key | Default | Meaning |
|---|---|---|
| `server_name` | host name up to its first dot, upper-cased (15 characters at most) | NetBIOS-style server name |
| `workgroup` | `WORKGROUP` | workgroup name |
| `signing_required` | `yes` | require signed SMB messages |
| `encrypt` | `no` | require encryption for every session |

Anonymous clients can't sign, so a guest share admits them only when
`signing_required` is `no`; otherwise they reach only `IPC$`, and zsmbd
warns about each guest share.

```bash
zsmbd --db zsmbd.db set encrypt yes
```

Without `serve --web [ADDR:]PORT` (a bare port listens on `127.0.0.1`)
there is no web console, HTTP listener, or first-run `admin`, and
`--web-user` is refused.

In the console's Shares panel, turning Read-only on or Allow guests off
disconnects the share's connections (after a confirmation giving the
count) so they reconnect under the new rules. Relaxing changes apply to
new connections; the console then offers to disconnect clients still on
the old rules.

### Stopping

SIGTERM or SIGINT (Ctrl-C) stops `serve` cleanly and exits 0: it drops
the SMB clients (closing their files, so files marked for deletion go),
stops the web console, and removes the control socket. A second signal
ends it at once.

### Control socket

With a persistent store, `serve` listens on a Unix socket beside it
(`zsmbd.db.sock` for `--db zsmbd.db`; mode 0600, same user or root only).
CLI changes to shares, users, or settings reach the running server through
it, so tightening a share, or removing a user's SMB password, drops the
affected connections at once:

```
$ zsmbd --db zsmbd.db share readonly docs
zsmbd: docs: 1 connection dropped; each
reconnects under the new rules
```

Relaxing drops no one: a client keeps the read-only view, or its guest
refusal, until it reconnects. `--kick` (once; not stored) drops them now:
the trees opened read-only for `share readwrite`, the anonymous sessions
for `share guest`:

```bash
zsmbd --db zsmbd.db share readwrite --kick docs
zsmbd --db zsmbd.db share guest --kick docs
```

With no server running, the CLI says nothing about it. `--socket PATH`
moves the socket and `--socket none` turns it off; a store path over 100
bytes needs `--socket` (the OS limits socket paths). An in-memory store has
no socket.

`web start` without an address reuses the console's last one; if no user
has a web password, it makes `admin` and prints its random password once.

Settings changed in the web console, or with `zsmbd set` while `serve`
runs, apply at once; hand edits to a settings file apply when `serve`
restarts.

## Storage

Everything lives in one SQLite database, `--db PATH`, created on first use;
there is no default. Either part can live in a plain-text file instead:

| Flags | Settings and shares | Users |
|---|---|---|
| `--db PATH` | database | database |
| `--config FILE` | FILE | database |
| `--users FILE` | database | FILE |
| `--config FILE --users FILE` | FILE | FILE |

### Ephemeral shares and logins

For demos, tests, CI, and containers, `serve` takes shares and logins that
live in memory and vanish on restart. The flags repeat:

```
zsmbd serve --share 'docs:/srv/docs:ro,guest:Team files' \
  --smb-user hal:'a long passphrase' \
  --web-user hal:'another one'
```

* `--share NAME:PATH[:OPTIONS[:TEXT]]`: OPTIONS are `ro`, `rw`, `guest`,
  and `noguest`, comma-separated; TEXT is the comment. PATH may be relative
  to where `serve` starts (it is made absolute) and can't contain a colon.
* `--user LOGIN:NT_HASH:WEB_HASH` is a [users-file](examples/users) line
  (from `zsmbd hash`); `--smb-user` and `--web-user` take `LOGIN:PASSWORD`
  and hash it at startup. A login takes each service once.
* `--users -` (`serve` only) reads users-file text from stdin instead:
  the only users, in memory; the web console may edit, delete, and create
  them until `serve` exits.

`--db none` (`serve` only), or `serve` with ephemeral entries and no
`--db`, keeps the store in memory: nothing is written, and settings take
their defaults.

Ephemeral entries hide stored ones of the same name. The web console edits
and deletes them (and, with `--users -`, creates users) with a warning; a
restart forgets the change, and deleting one reveals what it hid. The CLI
can't change them, but `user list` and `share list` show a running
`serve`'s list, marked `ephemeral`. Given no web login when users can't be
stored (an in-memory store, or `--users -`), `serve` makes an ephemeral
`admin` with a random web password (no SMB password), printed once.

**Passwords and hashes on the command line are visible** to the host's
other users (in `ps`) until `serve` starts, and stay in shell history and
audit logs; an NT hash is as good as the password. `serve` then masks them with `X` in
its argument list (leaving the login and the secret's length) and warns;
prefer `--users FILE` or `--users -`. In bash, with
`HISTCONTROL=ignorespace`, a leading space keeps a command out of history.

Every command, including `serve`, takes the same storage flags. Hand edits
apply without a restart (settings excepted); a file that doesn't parse is
reported with its line number. Examples:
[examples/zsmbd.conf](examples/zsmbd.conf) and [examples/users](examples/users).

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

**Users file:** one `name:nt_hash:web_hash` line per user; a blank hash
disables that service. Set passwords with
`zsmbd --users FILE user passwd LOGIN`, or hash them on another machine and
add the line:

```bash
zsmbd hash hal >> users
```

`hash` fills in the SMB hash, the web hash (`--web`), or both from one
password (`--both`, with a warning); without LOGIN it prints just the
hash, to paste into an existing line. It opens no database or files.

## Security

- NT hashes are password-equivalent. zsmbd writes the users file, and
  creates a new database, with mode 0600, and warns when others can read
  either.
- The web console listens on localhost by default and has no TLS; reach it
  remotely through an SSH tunnel (`ssh -L 8445:127.0.0.1:8445 HOST`) or a
  TLS proxy.
- The console hashes SMB passwords in the browser with WebAssembly, falling
  back to the server only when the browser can't.

[SECURITY.md](SECURITY.md) maps untrusted input and secrets.

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md): design, modules, and status.
- [DEVELOPMENT.md](DEVELOPMENT.md): plans not yet built.
- [AGENTS.md](AGENTS.md): requirements and decisions.
- [SECURITY.md](SECURITY.md): attack surface and secrets.
- [src/smb/README.md](src/smb/README.md): libsmbd, the embeddable server.
- [docs/specifications](docs/specifications/README.md): protocol specifications.
- [CHANGELOG.md](CHANGELOG.md): changes by version.

## How it was made

zsmbd was written with [Claude](https://claude.com).

## License

[BSD 3-Clause](LICENSE)
