# zsmbd

[![CI](https://github.com/idiomatic/zsmbd/actions/workflows/ci.yml/badge.svg)](https://github.com/idiomatic/zsmbd/actions/workflows/ci.yml)

zsmbd is a small SMB 3.1.1 file server for Linux and macOS, written in
Zig. One binary holds the server, a command-line tool, and an admin web
console. It has four settings, and their defaults work. Its state is one
plain-text file you can edit by hand.

> **Use at your own risk; not for production yet.** zsmbd is written in
> Zig 0.17, a language not yet at 1.0, and much of its code was written
> by AI.

## Status

zsmbd is early, but it serves real clients:

- **Linux:** `smbclient` and the kernel's CIFS client pass automated
  [interoperability tests](test/interop/README.md).
- **macOS 27.2 and Windows 11:** a test client checks each one's file
  APIs in a VM ([test/clients](test/clients/README.md)); Finder and
  Explorer map, browse, and edit shares, checked by hand.
- **CI:** builds and tests on Fedora and Alpine (x86_64 and aarch64) and
  macOS, and fuzzes the parsers.
- **Web console:** minimal so far; a fuller one is next.

[ARCHITECTURE.md](ARCHITECTURE.md) section 13 has the details.

## Features

- **SMB 3.1.1 only:** signing required by default (AES-GMAC or
  AES-CMAC), with optional encryption (AES-128-GCM or AES-128-CCM).
- **Local users:** NTLMv2 sign-in; no domain or Kerberos.
- **Confined shares:** `..` is refused, and symlinks are followed only
  inside the share. Deleting or renaming a symlink acts on the link, as
  Windows and Samba do.
- **Plain-text state:** one file of settings, users, and shares, a
  record per line, that you can edit and diff; or memory alone for a
  single run.
- **Live changes:** the CLI and console tell a running server of each
  change, and a change that tightens access drops the connections it
  shuts out.
- **Web console:** on localhost, signed in to with a link.
- **libsmbd:** the server as a library for Zig or C
  ([src/smb/README.md](src/smb/README.md)).

**Not supported:** SMB 1, 2, and 3.0; oplocks and leases; multichannel;
DFS; named streams; durable handles; and Windows ACLs.

## Install

### Download

Each [release](https://github.com/idiomatic/zsmbd/releases) has two
archives per platform, which need only libc:

- **`zsmbd-VERSION-PLATFORM.tar.gz`:** the server, `bin/zsmbd`.
- **`zsmbd-dev-VERSION-PLATFORM.tar.gz`:** libsmbd for C (`lib/` and
  [include/smbd.h](include/smbd.h)).

| Platform | For |
|---|---|
| `x86_64-linux-gnu` | glibc 2.34 or later, with AES-NI and AVX |
| `x86_64-linux-gnu-compat` | glibc 2.34 or later, any x86_64 CPU |
| `aarch64-linux-gnu` | glibc 2.34 or later |
| `x86_64-linux-musl` | Alpine, with AES-NI and AVX |
| `x86_64-linux-musl-compat` | Alpine, any x86_64 CPU |
| `aarch64-linux-musl` | Alpine |
| `aarch64-macos` | macOS 13 or later, Apple silicon |
| `x86_64-macos` | macOS 13 or later, Intel |

On x86_64 Linux, check `/proc/cpuinfo` for the `aes` and `avx` flags
(Sandy Bridge, Bulldozer, and later have them). Without them (Atom-class
NAS chips such as Goldmont and Tremont), pick `-compat`: it runs on any
x86_64 CPU, but its software crypto makes signing and encryption slow.
The aarch64 Linux archives need the Crypto Extension, which the
Raspberry Pi 4 lacks; on such CPUs, build from source.

Each archive has signed build provenance:

```bash
gh attestation verify ARCHIVE \
  --repo idiomatic/zsmbd
```

`SHA256SUMS` shows an archive is intact, but isn't itself attested, so
it doesn't show where the archive was built.

### Build from source

Building needs [Zig](https://ziglang.org/) 0.17.1 or later, and nothing
else:

```bash
zig build
```

This makes `zig-out/bin/zsmbd`. `zig build lib` makes libsmbd for C
(`zig-out/lib` and `zig-out/include/smbd.h`), and `zig build test` runs
the tests.

A native build uses the CPU's AES instructions. When cross-compiling
with `-Dtarget`, also name a CPU that has them (see the
[libsmbd guide](src/smb/README.md#performance)); otherwise signing and
encryption run many times slower, and `serve` warns at start.

## Quick start

Add a share, add a user with a password (typed on stdin), and start the
server:

```bash
zsmbd --config zsmbd.conf share data /srv/data
zsmbd --config zsmbd.conf user hal passwd
sudo zsmbd --config zsmbd.conf serve
```

`--config` names the file of settings, users, and shares, which is made
on its first change. As root, `serve` listens on
port 445; to drop root once the port is bound, see
[Running as a service](#running-as-a-service). Run by another user, it
listens on 4450, and `--smb PORT` picks another.

For the [web console](#web-console), run `web` with the same file in a
second terminal. It listens on `127.0.0.1:8445` and prints a sign-in
link:

```bash
zsmbd --config zsmbd.conf web 8445
```

Then connect from a client (on port 4450, macOS takes
`smb://HOST:4450/data`):

| Client | Command |
|---|---|
| macOS | Finder: Go ▸ Connect to Server ▸ `smb://HOST/data`, or `mount_smbfs //hal@HOST/data ~/mnt` |
| Linux | `sudo mount -t cifs //HOST/data /mnt -o username=hal,vers=3.1.1` |
| Windows | `net use Z: \\HOST\data /user:hal` |

## Command line

A command reads as a line of the [config file](#files), with the same
words in the same order: `zsmbd share docs /srv/docs ro` writes
`share docs /srv/docs ro`.

```
usage: zsmbd [--config FILE|-] [--socket PATH]
             <command>
       zsmbd --version

  serve [--smb [ADDR:]PORT]
          default: 0.0.0.0:445 (0.0.0.0:4450 as user)
        [--share 'NAME PATH [OPTION...]']
          ephemeral
        [--user NAME]
          as root: run as NAME once its ports
          are bound
  set [KEY [VALUE]]
      show the settings, or one; or set one
  user [NAME]
      list the users; show one, or add it
  user NAME passwd|nopasswd
      set its SMB password (prompted), or
      clear it; adds a missing user
  user NAME del      delete it
  share [NAME]       list the shares, or show one
  share NAME [PATH] [OPTION...]
      add it (PATH needed), or change it
  share NAME del     delete it
  web [ADDR:]PORT
      run the admin web console (ADDR: 127.0.0.1)
      until stopped; prints its sign-in link
  hash [LOGIN]
      hash an SMB password; with LOGIN, print
      a config-file user line
  help
```

- **Shares:** OPTIONs are `ro` or `rw`, `guest` or `noguest`, and
  `comment=TEXT`, each at most once. A change sets only what it gives,
  so `zsmbd share docs guest` leaves `docs` read-only if it was;
  `comment=` clears the comment. PATH, which must be absolute, is the
  field right after NAME that starts with `/`, and adding a share needs
  it.
- **Users:** `passwd` reads the password from stdin, one line,
  unechoed at a terminal; only an empty one is refused. A user has an
  SMB password, stored as its NT hash, or none, and then can't sign in.
- **Lists:** `zsmbd set`, `zsmbd user`, and `zsmbd share` print config-file
  lines. Users show `passwd` or `nopasswd`, never a hash, and
  ephemeral shares are commented out:

  ```
  $ zsmbd --config zsmbd.conf user
  user art nopasswd
  user hal passwd
  ```

- **Adding:** `zsmbd: added user NAME` (or share) goes to stderr, so a
  mistyped name shows.
- **File:** `user`, `share`, `set`, and `web` need `--config FILE`;
  `--config -` works only with `serve`. `hash` opens no file.
- **Exit codes:** 0 on success; 2 for a mistyped command (an unknown
  field, an extra argument, a listen address that isn't an IP address)
  or a missing `--config`, printing the command's synopsis; 1 for any
  other failure.
- **From 0.4:** until 1.0, 0.4's verbs aren't taken as names:
  `zsmbd user list` and `zsmbd share add docs /srv` are usage errors
  naming the new form, as is `zsmbd get`. A user or share that has one
  of those names (`list`, `add`, `del`, `passwd`, `nopasswd`,
  `comment`, `readonly`, `readwrite`, `guest`, or `noguest`) can't be
  managed from the CLI until then; use the console or the file.

### Settings

| Key | Default | Meaning |
|---|---|---|
| `server_name` | host name up to its first dot, upper-cased, at most 15 characters | NetBIOS-style server name |
| `workgroup` | `WORKGROUP` | workgroup name |
| `signing_required` | `yes` | require signed SMB messages |
| `encrypt` | `no` | require encryption for every session |

```bash
zsmbd --config zsmbd.conf set encrypt yes
```

Booleans are written `yes` or `no`; `true`/`false`, `on`/`off`, and
`1`/`0` are read too. A change made with `set` or the console applies at
once; a hand edit applies when `serve` next restarts or reloads its
settings.

Anonymous clients can't sign, so guest shares admit them only when
`signing_required` is `no`. Otherwise guests reach only `IPC$`, and
zsmbd warns about each guest share.

## Files

Settings, users, and shares live in the config file, `--config FILE`,
which has no default; a missing file reads as empty and is made on the
first change. Without `--config`, `serve` keeps them in memory, for
that run only, and says so at start. Its records, one per line
([example](examples/zsmbd.conf)):

```
# zsmbd
set workgroup HOME
set encrypt yes

user hal 942ebbe1a8d15349adc17914761007a3
user art

share data /srv/data comment="Team files"
share docs "/srv/Team Docs" ro guest
```

- **`set KEY VALUE`:** one of the four [settings](#settings).
- **`user NAME [NT_HASH]`:** the SMB password's NT hash as 32 hex
  digits; without one, the user can't sign in.
- **`share NAME PATH [ro] [guest] [comment=TEXT]`:** PATH absolute;
  without `ro`, writable; `guest` admits guests.
- **Fields:** separated by spaces or tabs; `"…"` quotes one that holds
  spaces, with `\"` and `\\` its only escapes. Whole lines starting
  with `#` are comments, which zsmbd's own edits keep, as they keep the
  order and every record they don't change.

To add a user from another machine, hash the password there and append
the line (`hash` without a name prints the hash alone):

```bash
zsmbd hash hal >> zsmbd.conf
```

**Hand edits** apply without a restart (settings excepted) and are
checked by the CLI's rules: valid names, absolute share paths, no
control characters. A file that breaks one is reported as
`FILE:LINE: rule`, and changes are refused until it's fixed. A share's
directory may not exist yet; clients can connect once it does.

**Safe writes:** zsmbd writes a new file, syncs it, and swaps it in, so
a crash leaves the old file or the new one. It refuses to overwrite a
file that changed since it read it (try again), and follows a symlink to
the file only where another user couldn't have planted it. The file is
kept at mode 0600 or tighter, since NT hashes are password-equivalent.

**Limit:** a config file kept in version control keeps its hashes there
too; to keep them out, serve one [from stdin](#serving-from-stdin-and-ephemeral-shares).

**From 0.4:** 0.4 kept settings and shares in an INI file and users in
a file of their own; 0.5 refuses them, pointing to the
[changelog](CHANGELOG.md)'s conversion.

## Changes while serve runs

The CLI and the console tell a running `serve` of every change through
its control socket, beside its config file (`zsmbd.conf.sock` for
`--config zsmbd.conf`). So give them the same file (or `--socket`)
that `serve` was given.

A change that tightens access drops the connections it shuts out, and
each client reconnects under the new rules:

- a share made read-only, closed to guests, moved, or deleted;
- a user's password changed or removed (only sessions that signed in
  with the old one);
- `signing_required` turned on (clients that connected without it);
- `encrypt` turned on (every session).

```
$ zsmbd --config zsmbd.conf share docs ro
zsmbd: docs: 1 connection dropped; each
reconnects under the new rules
```

A change that relaxes access drops no one: clients see it when they
next connect (for example, after unmounting and mounting the share
again).

If a running `serve` reads another file, the change is refused (exit
1), since it wouldn't reach the server:

```
zsmbd: the running serve reads its config from
/etc/zsmbd.conf, not /srv/zsmbd.conf, so this
change wouldn't reach it; use the --config
file it was given, or stop it first
```

If a running `serve` answers but can't be asked properly (a garbled
reply, or a socket another user owns), nothing changes. If it can't
apply a saved change (it can't read its file, say), the CLI warns but
exits 0, as the file was written:

```
zsmbd: warning: the change is saved, but
the running server didn't apply it: it can't
read its files: cannot read
/var/lib/zsmbd/zsmbd.conf: AccessDenied
```

With no `serve` running, changes go to the file, and the CLI says
nothing about a server. `zsmbd user` and `zsmbd share` list a running
`serve`'s users and shares, else the file's.

`--socket PATH` moves the socket, and `--socket none` turns it off. A
socket path over 100 bytes turns it off with a warning, so give
`--socket` a shorter one. A `serve` without a config file has no socket
unless given one.

## Web console

```bash
zsmbd --config zsmbd.conf web 8445
```

The console runs apart from `serve`, in the foreground until Ctrl-C or
SIGTERM. A bare port listens on `127.0.0.1`; there is no default port.
Each run prints a sign-in link with a new random token:

```
  Web console: sign in at
  http://127.0.0.1:8445/#token=TOKEN
```

- **Sign-in:** the token rides in the link's fragment, which the browser
  never sends to the server; the page trades it for a session, good for
  12 hours and extended on use, and removes it from the address bar.
  The session is kept for that tab only, with no cookies, so a new tab
  signs in again with the link. Restart `zsmbd web` for a new link.
- **Shares:** turn read-only and guest access on or off. Turning on
  read-only, or off guests, asks first, giving the number of connections
  it will drop.
- **Users:** set a user's SMB password, which also adds a new user. The
  JSON API under `/api/` also clears passwords and deletes users.
- **Live view:** while `serve` runs, the console shows its shares and
  users, and its JSON API gives the live activity and can disconnect a
  client. With no `serve`, it shows its file and no activity.

Like the CLI, the console edits the file and tells `serve`; it refuses
to change [ephemeral](#serving-from-stdin-and-ephemeral-shares) shares
and anything a running `serve` wouldn't read.

**Limit:** the console manages only a file, so it can't manage a store
that `serve` keeps in memory (run without `--config`, or with
`--config -`).

## Running as a service

A root `serve` handles every request, and so every client's file
access, as root, and warns at start. There are two ways around that:

- **`serve --user NAME`:** started as root, `serve` binds the port,
  then runs as NAME, with NAME's groups, before handling any request.
  Files clients create are NAME's. This works on Linux and macOS.
- **Start as the user:** on Linux, with the capability to bind ports
  below 1024; on macOS, any user may bind port 445 on `0.0.0.0`
  (though not on one address). Either way, give `--smb 445`, since a
  user's default port is 4450.

In both cases, NAME must be able to read the config file, else `serve`
exits 1. Keep it in a directory NAME owns; root's CLI and console then
leave the file they write there to NAME. NAME is a user name, not a number;
an unknown user exits 1, as does `--user` from anyone but root naming
another user, and naming yourself does nothing.

The examples below keep the file in `/var/lib/zsmbd` (on macOS,
`/usr/local/var/zsmbd`) and the binary in `/usr/local/bin`.

### systemd (Fedora, Debian, Ubuntu)

Make a system user, `zsmbd`, that owns `/var/lib/zsmbd`, then use
`--user`:

```ini
[Service]
ExecStart=/usr/local/bin/zsmbd \
  --config /var/lib/zsmbd/zsmbd.conf \
  serve --user zsmbd
```

Or start as the user, with the capability to bind port 445; systemd
makes the user's `/var/lib/zsmbd` itself:

```ini
[Service]
User=zsmbd
AmbientCapabilities=CAP_NET_BIND_SERVICE
StateDirectory=zsmbd
ExecStart=/usr/local/bin/zsmbd \
  --config /var/lib/zsmbd/zsmbd.conf \
  serve --smb 445
```

### OpenRC (Alpine)

Make the user and its directory:

```bash
addgroup -S zsmbd
adduser -S -D -H -h /var/lib/zsmbd \
  -s /sbin/nologin -G zsmbd zsmbd
install -d -o zsmbd -g zsmbd -m 700 \
  /var/lib/zsmbd
```

Save this as `/etc/init.d/zsmbd`, mode 755:

```sh
#!/sbin/openrc-run
description="zsmbd SMB file server"
supervisor=supervise-daemon
command=/usr/local/bin/zsmbd
command_args="--config /var/lib/zsmbd/zsmbd.conf
  serve --user zsmbd"
output_log=/var/log/zsmbd.log
error_log=/var/log/zsmbd.log

depend() {
	need net
	after firewall
}
```

Then start it, now and at boot:

```bash
rc-update add zsmbd default
rc-service zsmbd start
```

### launchd (macOS)

On macOS, run zsmbd as the user who should own the shared files
(`hal` here). Make its directory:

```bash
sudo install -d -o hal -g staff -m 700 \
  /usr/local/var/zsmbd
```

Save this as `/Library/LaunchDaemons/zsmbd.plist`, owned by root,
mode 644:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>zsmbd</string>
  <key>UserName</key>
  <string>hal</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/zsmbd</string>
    <string>--config</string>
    <string>/usr/local/var/zsmbd/zsmbd.conf</string>
    <string>serve</string>
    <string>--smb</string>
    <string>445</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardErrorPath</key>
  <string>/usr/local/var/zsmbd/zsmbd.log</string>
</dict>
</plist>
```

Then start it, now and at boot (`launchctl bootout system/zsmbd` stops
it):

```bash
sudo launchctl bootstrap system \
  /Library/LaunchDaemons/zsmbd.plist
```

**Limit:** macOS guards some folders (Desktop, Documents, Downloads,
and removable and network volumes): the first time a client reaches a
share in one, macOS asks on the server's screen whether zsmbd may, and
the client waits until someone answers. Share folders elsewhere (such
as `/Users/Shared`), or grant zsmbd Full Disk Access in System Settings
▸ Privacy & Security.

### Elsewhere

Without systemd, `sudo setcap cap_net_bind_service=+ep
/usr/local/bin/zsmbd` lets every user who runs it bind port 445;
installing a new binary clears it.

### Stopping

SIGTERM or SIGINT (Ctrl-C) stops `serve` cleanly, exiting 0: it drops
its clients, closing their files (so files marked for deletion go),
and removes its socket. A second signal ends it at once. `zsmbd web`
stops the same way.

**Limit:** when NAME can't write the socket's directory, the socket is
left behind at stop; the next start replaces it.

**Limit:** musl builds look NAME up only in `/etc/passwd` and
`/etc/group`, not through NSS (LDAP, for one).

## Serving from stdin and ephemeral shares

For demos, tests, CI, and containers, `serve` takes its records on
stdin, and shares on its command line, which live in memory and vanish
when it stops:

```bash
zsmbd hash hal > hal.conf
zsmbd --config - serve \
  --share 'docs /srv/docs ro guest comment="Team"' \
  < hal.conf
```

- **`--config -`:** reads config-file lines from stdin (at most 1 MiB):
  the settings, users, and shares, in memory. No flag takes passwords,
  since they'd show in the process list.
- **`--share 'NAME PATH [OPTION...]'`** (repeatable): an ephemeral
  share, given as a share line without its `share`, quoted as in the
  file. PATH is always second, and may be relative to where `serve`
  starts.

Nothing can change them while `serve` runs. `zsmbd share` and the
console show ephemeral shares, marked so. A `--share` can't take a
stored share's name; `serve` exits 1 if it does.

## Security

- **NT hashes** are password-equivalent: zsmbd keeps the config file at
  mode 0600 or tighter, warns when others can read it, and wipes every
  copy of its text it held.
- **Root:** a root `serve` without
  [`--user`](#running-as-a-service) handles requests as root, and warns.
  As root it won't open a file with more than one hard link, since a
  local user could have linked one in from elsewhere on the volume;
  `--user` serves them.
- **Password guessing:** failed sign-ins are answered at most one per
  500 ms per host (an IPv4 address or IPv6 /64), however many
  connections it opens.
- **Web console:** localhost only by default, and without TLS. It
  carries SMB passwords, so reach it remotely through an SSH tunnel
  (`ssh -L 8445:127.0.0.1:8445 HOST`) or a TLS proxy. Its sign-in link
  is as good as a password until `zsmbd web` stops.

[SECURITY.md](SECURITY.md) maps untrusted input and secrets, and
[AGENTS.md](AGENTS.md) lists each accepted limit and why.

## Documentation

- [AGENTS.md](AGENTS.md): requirements, limits, and decisions.
- [ARCHITECTURE.md](ARCHITECTURE.md): design, modules, and status.
- [DEVELOPMENT.md](DEVELOPMENT.md): plans not yet built.
- [SECURITY.md](SECURITY.md): attack surface and secrets.
- [CHANGELOG.md](CHANGELOG.md): changes by version.
- [src/smb/README.md](src/smb/README.md): libsmbd, the embeddable
  server.
- [test/interop](test/interop/README.md),
  [test/clients](test/clients/README.md), and
  [test/torture](test/torture/README.md): Linux, macOS, and Windows
  client tests, and protocol tests.
- [docs/specifications](docs/specifications/README.md): protocol
  specifications.

## How it was made

zsmbd was written with [Claude](https://claude.com).

## License

[BSD 3-Clause](LICENSE)
