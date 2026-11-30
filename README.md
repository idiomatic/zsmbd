# zsmbd

[![CI](https://github.com/idiomatic/zsmbd/actions/workflows/ci.yml/badge.svg)](https://github.com/idiomatic/zsmbd/actions/workflows/ci.yml)

A small SMB 3.1.1 file server for Linux and macOS hosts, written in Zig. One
binary holds the SMB server, an admin web console, and a command-line tool.
It has four settings, all with working defaults.

> **USE AT YOUR OWN RISK &mdash; DO NOT USE IN PRODUCTION YET**
>
> This is largely written in a pre-1.0 language: Zig 0.17.

> **USE AT YOUR OWN RISK &mdash; DO NOT USE IN PRODUCTION YET**
>
> Significant portions of this code have been authored by AI.

> **Status:** early. Linux clients (`smbclient` and the kernel CIFS client)
> pass automated interoperability tests. CI builds and tests on Fedora
> and Alpine (x86_64 and aarch64) and macOS, and fuzzes the parsers.
> macOS 27.2 (Finder and `mount_smbfs`) and Windows 11 (build 26300)
> map, browse, and edit shares, tried by hand; the web console is
> minimal. See [ARCHITECTURE.md](ARCHITECTURE.md) section 13.

## Features

- SMB 3.1.1 only, with signing required by default and optional encryption
  (AES-128-GCM or AES-128-CCM).
- NTLMv2 authentication with local users; no domain or Kerberos.
- Shares confined to their directory: `..` is rejected, and symlinks are
  followed only inside the share.
- State in one SQLite database, or in plain-text files you can edit, diff,
  and keep in version control.
- Admin web console and JSON API on localhost.
- The SMB server is also a library, libsmbd, for embedding in other
  programs, from Zig or C: see [src/smb/README.md](src/smb/README.md).

Not supported: SMB 1, 2, and 3.0; oplocks and leases; multichannel; DFS;
named streams; durable handles; and Windows ACLs.

## Download

Each [release](https://github.com/idiomatic/zsmbd/releases) has archives
for Linux (x86_64 and aarch64; glibc 2.34 or later, or musl for Alpine) and
macOS 13 or later (Apple silicon and Intel), with `SHA256SUMS`. The Linux
archives need AES instructions: AES-NI and AVX on x86_64 (Sandy Bridge,
Bulldozer, or later), or the Crypto Extension on aarch64 (not the
Raspberry Pi 4, for instance); on other CPUs, build from source.

- `zsmbd-VERSION-PLATFORM.tar.gz`: the server, `bin/zsmbd`. It needs the
  system SQLite library: `libsqlite3-0` on Debian and Ubuntu, `sqlite-libs`
  on Fedora, RHEL, and Alpine, and built in on macOS.
- `zsmbd-dev-VERSION-PLATFORM.tar.gz`: libsmbd, for embedding the server
  in C programs (`lib/`, [include/smbd.h](include/smbd.h)); it needs only libc.

## Build

Requires [Zig](https://ziglang.org/) 0.17.0 or later and the system SQLite (3.24 or later)
library (`sqlite-devel` on Fedora, `sqlite-dev` on Alpine, built in on
macOS).

```bash
zig build
```

The binary is `zig-out/bin/zsmbd`. `zig build lib` builds libsmbd for C
programs (`zig-out/lib`, `zig-out/include/smbd.h`). Run the unit tests with:

```bash
zig build test
```

A native build uses the CPU's AES instructions. When cross-compiling
with `-Dtarget`, also give a CPU with them, or SMB signing and encryption
run many times slower; `serve` warns about such a build. The CPUs to
name are in the [libsmbd guide](src/smb/README.md#performance).

## Quick start

Add a share and an SMB user, then start the server. `--db` names the SQLite
database (created on first use) and is required with every command that uses
it. Only root can listen on SMB's port 445 on Linux and macOS, so the SMB
port defaults to 445 for root and to 4450 for everyone else. Give `--smb`
to choose (a bare port keeps the default address), as in
`zsmbd --db zsmbd.db serve --smb 4455`.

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

`user add` creates a user with no password; `user passwd` sets the SMB
password, from stdin. The web console is opt-in: `--web 8445` starts it
at <http://127.0.0.1:8445/>, and on first start zsmbd creates the web console
user `admin` and prints its random password once.

Connect from a client. On port 4450, name the port, as in
`smb://HOST:4450/data` on macOS; other clients have their own port options.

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

Passwords are read from stdin, one per line, and aren't echoed at a terminal.
Weak passwords get a warning; only empty ones are refused. A mistyped command
prints just its own synopsis and exits with status 2; other failures exit
with 1. `share comment SHARE ""` clears a comment.

### Users and passwords

A user has an SMB password, a web console password, both, or neither, and
each password opens one service. `user passwd` sets them and `user nopasswd`
clears them. `user list` names the four cases:

| Shown as | Passwords | Signs in to |
|---|---|---|
| `smb` | SMB | SMB |
| `web` | web | web console |
| `both` | both, kept separate | both |
| `none` | neither | nothing |

Users with both passwords get a warning, and a stronger one when the two
match.
Any web login may go, even the last: the console then stops and ends that user's sessions.

### Settings

| Key | Default | Meaning |
|---|---|---|
| `server_name` | host name up to its first dot, upper-cased (15 characters at most) | NetBIOS-style server name |
| `workgroup` | `WORKGROUP` | workgroup name |
| `signing_required` | `yes` | require signed SMB messages |
| `encrypt` | `no` | require encryption for every session |

Anonymous clients can't sign, so a guest share admits them only when
`signing_required` is `no`; otherwise they reach nothing but `IPC$`, and
zsmbd warns about each guest share.

```bash
zsmbd --db zsmbd.db set encrypt yes
```

The web console runs only when `serve` is given `--web [ADDR:]PORT`; a
bare port listens on `127.0.0.1`. Without it no HTTP listener starts, no
first-run `admin` is made, and `--web-user` is refused. Manage users and
shares with the CLI and files instead.

The console's Shares panel has Read-only and Allow guests switches for each
share. Making a share read-only, or removing guests, disconnects the
connections using it (a confirmation says how many) so they reconnect under
the new rules; relaxing changes apply to new connections. After a relaxing
change the console offers to disconnect the clients still on the old rules.

### Stopping

SIGTERM or SIGINT (Ctrl-C) stops `serve` cleanly: it drops the SMB clients
(closing their files, so files marked for deletion are removed), stops the
web console, removes the control socket, and exits with status 0. A second
signal ends it at once.

### Control socket

When `serve` has a persistent store it also listens on a Unix socket beside
it (`zsmbd.db.sock` for `--db zsmbd.db`; mode 0600, same user or root only).
CLI commands that change shares, users, or settings tell the running server
through it, so tightening a share, or removing a user's SMB password, drops
the affected connections at once:

```
$ zsmbd --db zsmbd.db share readonly docs
zsmbd: docs: 1 connection dropped; each
reconnects under the new rules
```

Relaxing a share drops no one: a client that connected while a share was
read-only stays read-only, and one refused as a guest stays refused, until it
reconnects. To make them reconnect now, add `--kick` (once; it isn't
stored). `share readwrite --kick` drops the trees opened read-only, and
`share guest --kick` the connections with an anonymous session:

```bash
zsmbd --db zsmbd.db share readwrite --kick docs
zsmbd --db zsmbd.db share guest --kick docs
```

With no server running the CLI says nothing. `--socket PATH` moves the
socket, `--socket none` turns it off, and a store path over 100 bytes needs
`--socket` (the OS limits socket paths). An in-memory store has no socket.

`zsmbd web stop` and `zsmbd web start [[ADDR:]PORT]` stop and start a running
server's web console through the same socket. Without an address, `start` reuses
the console's last one. If no user has a web password, `start` makes `admin`
and prints its random password once.

Settings saved in the web console, or changed with `zsmbd set` while `serve`
runs, take effect at once; hand edits to the settings in a file take effect
when `serve` restarts.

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
live in memory only and vanish on restart. The flags repeat:

```
zsmbd serve --share 'docs:/srv/docs:ro,guest:Team files' \
  --smb-user hal:'a long passphrase' \
  --web-user hal:'another one'
```

* `--share NAME:PATH[:OPTIONS[:TEXT]]`: OPTIONS are `ro`, `rw`, `guest`, and
  `noguest`, comma-separated; TEXT is the comment. The path may be relative to the directory
  `serve` starts in (it is made absolute), and can't contain a colon.
* `--user LOGIN:NT_HASH:WEB_HASH` is a [users-file](examples/users) line (make
  one with `zsmbd hash`); `--smb-user` and `--web-user` take `LOGIN:PASSWORD`
  and hash it at startup. A login takes each service once.
* `--users -` reads users-file text from stdin instead, with `serve` only:
  those are the only users, in memory only, and the web console may edit,
  delete, and create them until `serve` exits.

`--db none` (with `serve` only) keeps the store in memory: nothing is written,
and the settings take their defaults. `serve` does the same when it is given
ephemeral entries and no `--db`.

Ephemeral entries hide stored ones of the same name. The web console edits
and deletes them like stored ones (and, with `--users -`, creates users
too), with a warning in the response; the only difference is that a
restart forgets the change, and deleting one reveals the stored entry it
hid. The CLI can't change them, being another process, but `user list` and
`share list` ask a running `serve` for its list, which marks them
`ephemeral`. With no `--db` or with `--users -`, and no web login given, `serve`
makes an ephemeral `admin` with a random web password (no SMB
password), printed once and gone when `zsmbd` exits.

**Passwords and hashes on the command line are visible** to other users of the
host (in `ps`) until `serve` starts, and stay in your shell history and audit
logs; an NT hash is as good as the password to anyone who sees it. `serve`
masks them with `X` in its argument list right after parsing (the login
stays visible, and the length of the secret does) and warns, but prefer
`--users FILE` or `--users -`. With bash, a leading space keeps a command out
of the history when `HISTCONTROL=ignorespace`.

Every command, including `serve`, takes the same flags. Hand edits take
effect without a restart (settings excepted), and a file that doesn't parse is
reported with its line number. Examples:
[examples/zsmbd.conf](examples/zsmbd.conf) and [examples/users](examples/users).

**Configuration file:** settings as `key = value` lines, then one `[name]`
section per share with `path`, `comment`, `read_only`, and `guest_ok`.
Comments are whole lines starting with `#` or `;`, and zsmbd's own edits keep
them.

```ini
workgroup = HOME
encrypt = yes

[data]
path = /srv/data
comment = Team files
```

**Users file:** one user per line, `name:nt_hash:web_hash`. A blank hash
disables sign-in to that service. Set passwords with `zsmbd --users FILE user passwd LOGIN`, or hash
them on another machine and add the line it prints:

```bash
zsmbd hash hal >> users
```

`hash LOGIN` reads one password and fills in the SMB hash, the web hash
(`--web`), or both from the same password (`--both`, with a warning).
Without LOGIN, `zsmbd hash` or `zsmbd hash --web` prints just the hash, to
paste into an existing line.
`hash` opens no database or files.

## Security

- NT hashes are password-equivalent. zsmbd writes the users file, and creates
  a new database, with mode 0600, and warns when others can read either.
- The web console listens on localhost by default and has no TLS. To reach it
  remotely, use an SSH tunnel (`ssh -L 8445:127.0.0.1:8445 HOST`) or a TLS
  proxy.
- The console hashes SMB passwords in the browser with WebAssembly, and falls
  back to hashing them on the server only when the browser can't.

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
