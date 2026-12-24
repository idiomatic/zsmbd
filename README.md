# zsmbd

[![CI](https://github.com/idiomatic/zsmbd/actions/workflows/ci.yml/badge.svg)](https://github.com/idiomatic/zsmbd/actions/workflows/ci.yml)

zsmbd shares folders from a Linux or macOS machine with Macs, Windows
PCs, and Linux machines over SMB, the protocol their file managers
already speak. It's one small program with no dependencies: you name a
folder, add a user, and start it. Everything it knows lives in one text
file you can read and edit.

> **USE AT YOUR OWN RISK &mdash; DO NOT USE IN PRODUCTION YET**
>
> This is largely written in a pre-1.0 language: Zig 0.17.

> **USE AT YOUR OWN RISK &mdash; DO NOT USE IN PRODUCTION YET**
>
> Significant portions of this code have been authored by AI.

[docs/reference.md](docs/reference.md) is the complete reference, and
this page explains it; [ARCHITECTURE.md](ARCHITECTURE.md) explains how
it works inside, [SECURITY.md](SECURITY.md) what it trusts, and
[DEVELOPMENT.md](DEVELOPMENT.md) how to build, test, and work on it. The
protocol specifications zsmbd follows are in
[docs/specifications](docs/specifications/README.md). The server is
the libsmbd library, which other programs, in Zig or C, can embed; see
[its guide](src/smb/README.md).

## What it is

- **SMB 3.1.1 only,** signed by default, encrypted on request, for
  current macOS, Windows, and Linux clients.
- **Users** sign in with a password (NTLMv2); everyone signed in can
  reach every share. Guests are possible where signing is off.
- **One text file** holds the settings, users, and shares; commands
  and the web console edit it, and a running server picks up changes.
- **Runs as one user:** started as root for port 445, it drops to the
  account `--run-as` names; files clients create are that account's.
- **Not supported:** SMB 1, 2, and 3.0; domains and Kerberos;
  per-file permissions (Windows ACLs); oplocks and leases;
  multichannel; DFS; named streams; and durable handles.

## Quick start

**1. Get zsmbd.** Download the archive for your system from the
[releases page](https://github.com/idiomatic/zsmbd/releases) (see
[Which archive](#which-archive)), then install the program:

```bash
tar -xzf zsmbd-VERSION-PLATFORM.tar.gz
sudo install zsmbd-VERSION-PLATFORM/bin/zsmbd \
  /usr/local/bin/
```

**2. Share a folder, and add yourself as a user.** The last command
asks for the password clients will sign in with:

```bash
mkdir -p ~/Shared
zsmbd --config zsmbd.conf share files ~/Shared
zsmbd --config zsmbd.conf user "$USER" passwd
```

`zsmbd.conf` is made on the first change; keep it, since it holds the
shares, users, and settings.

**3. Start the server.** It starts as root to open SMB's port, 445,
and then runs as you:

```bash
sudo zsmbd --config zsmbd.conf serve --run-as "$USER"
```

**4. Connect** from another machine, with the server's name or address
as HOST:

| Client | How |
|---|---|
| macOS | Finder ▸ Go ▸ Connect to Server ▸ `smb://HOST/files` |
| Windows | File Explorer ▸ `\\HOST\files`, or `net use Z: \\HOST\files /user:NAME` |
| Linux | `sudo mount -t cifs //HOST/files /mnt -o username=NAME,vers=3.1.1` |

Ctrl-C stops the server. To start it at boot, see
[Run it as a service](#run-it-as-a-service).

## Everyday tasks

Every command below takes `--config zsmbd.conf`; it's left out. A
command reads like the line it writes in that file, and a running
server picks up each change at once.

**Shares:**

```bash
zsmbd share photos /srv/photos       # add
zsmbd share photos ro                # read-only
zsmbd share photos rw                # writable
zsmbd share photos comment="Family"  # describe
zsmbd share photos /mnt/disk2/photos # move
zsmbd share photos del               # stop sharing
zsmbd share                          # list
```

**Users:**

```bash
zsmbd user art passwd                # add, or set
zsmbd user art nopasswd              # can't sign in
zsmbd user art del                   # remove
zsmbd user                           # list
```

Passwords are typed when asked, never put on the command line. Anyone
signed in can reach every share; a read-only share is read-only for
everyone.

**Guests:** `zsmbd share pub guest` lets people in without signing in,
but only with signing turned off (`zsmbd set signing_required no`)
and encryption off (the default), since guests can do neither. Turn
signing off only on a network you trust.

**Settings:**

```bash
zsmbd set                            # show all
zsmbd set encrypt yes                # encrypt everything
zsmbd set workgroup HOME
```

| Setting | Default | Meaning |
|---|---|---|
| `server_name` | the host name, upper-cased, up to its first dot, at most 15 characters | the name clients see |
| `workgroup` | `WORKGROUP` | the workgroup clients see |
| `signing_required` | `yes` | require signed messages (tamper-proof) |
| `encrypt` | `no` | require encryption for every connection |

**When a change takes effect:** a change that takes access away (a share
made read-only, say, or a password changed;
[the full list](docs/reference.md#serve)) disconnects the clients it
affects, and they reconnect under the new rules:

```
$ zsmbd share photos ro
zsmbd: photos: 1 connection dropped; each
reconnects under the new rules
```

A change that gives access reaches a client when it next connects (for
example, after unmounting and mounting again).

## The web console

A small admin page in your browser, run beside the server:

```bash
zsmbd --config zsmbd.conf web 8445
```

It prints a sign-in link, `http://127.0.0.1:8445/#token=…`; open it on
the same machine. The page shows the shares, with switches for
read-only and guests, and sets users' passwords. It stops with Ctrl-C,
and each run prints a new link.

It listens only on this machine by default, and without TLS. To use it from
elsewhere, tunnel to it (`ssh -L 8445:127.0.0.1:8445 HOST`), then open
the link there.

## Run it as a service

To start zsmbd at boot, run it from your system's service manager.
Each example keeps its file in a directory a `zsmbd` user owns
(`/var/lib/zsmbd`; on macOS, `/usr/local/var/zsmbd`), and runs the
server as that user, never root, once its port is open. Add shares and
users with the same `--config` path:

```bash
sudo zsmbd --config /var/lib/zsmbd/zsmbd.conf \
  share files /srv/files
```

That user must be able to read the files it shares, and owns the files
clients create.

### systemd (Fedora, Debian, Ubuntu)

Make a system user `zsmbd` that owns `/var/lib/zsmbd`, then save this
as `/etc/systemd/system/zsmbd.service`:

```ini
[Unit]
Description=zsmbd SMB server
After=network.target

[Service]
ExecStart=/usr/local/bin/zsmbd \
  --config /var/lib/zsmbd/zsmbd.conf \
  serve --run-as zsmbd

[Install]
WantedBy=multi-user.target
```

and start it, now and at every boot:

```bash
sudo systemctl enable --now zsmbd
```

Or start as that user, with the right to open port 445, with this
`[Service]` section instead; systemd makes `/var/lib/zsmbd` itself:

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
  serve --run-as zsmbd"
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

On macOS, run zsmbd as the user who owns the shared files (`hal` here),
which may open port 445 without root. Turn File Sharing off first
(System Settings ▸ General ▸ Sharing): while it's on, macOS holds port
445 and zsmbd can't start. Make its directory:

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

Then start it, now and at boot (`sudo launchctl bootout system/zsmbd`
stops it):

```bash
sudo launchctl bootstrap system \
  /Library/LaunchDaemons/zsmbd.plist
```

**Folders macOS guards:** the first time a client opens a share in
Desktop, Documents, Downloads, or a removable or network volume, macOS
asks on the server's screen whether zsmbd may, and the client waits
until someone answers. If no one allows it, the share still connects,
but listing it fails with "Permission denied". Share folders elsewhere
(`/Users/Shared`, say), or give zsmbd Full Disk Access in System
Settings ▸ Privacy & Security.

### Other systems

`sudo setcap cap_net_bind_service=+ep /usr/local/bin/zsmbd` lets any
user run `zsmbd … serve --smb 445` without root; installing a new
binary clears it. Or start it as root with `serve --run-as NAME`, as in
the quick start.

## Which archive

Each [release](https://github.com/idiomatic/zsmbd/releases) has a
`zsmbd-VERSION-PLATFORM.tar.gz` per platform, needing only the system's
C library (the `musl` ones, nothing at all):

| PLATFORM | For |
|---|---|
| `aarch64-macos` | macOS 13 or later, Apple silicon |
| `x86_64-macos` | macOS 13 or later, Intel |
| `x86_64-linux-gnu` | Fedora, Debian, Ubuntu, and other glibc 2.34+ systems, on x86_64 |
| `aarch64-linux-gnu` | the same, on 64-bit ARM |
| `x86_64-linux-musl` | Alpine on x86_64 |
| `aarch64-linux-musl` | Alpine on 64-bit ARM |
| `x86_64-linux-gnu-compat`, `x86_64-linux-musl-compat` | older or low-power x86_64 CPUs (below) |

- **Older x86_64 CPUs:** the standard x86_64 archives need AES-NI and
  AVX (Sandy Bridge, Bulldozer, and later; `aes` and `avx` in
  `/proc/cpuinfo`). Atom-class NAS chips (Goldmont, Tremont) lack AVX:
  use `-compat`, which runs anywhere but signs and encrypts slowly.
- **64-bit ARM:** the Linux archives need the Crypto Extension, which
  the Raspberry Pi 4 lacks; there, [build from source](#build-from-source).
- **Checking a download:** `SHA256SUMS` lists each archive's checksum,
  and `gh attestation verify ARCHIVE --repo idiomatic/zsmbd` shows it
  was built by this project's CI.
- **Developers:** `zsmbd-dev-VERSION-PLATFORM.tar.gz` holds libsmbd,
  the server as a C library ([include/smbd.h](include/smbd.h)).

### Build from source

With [Zig](https://ziglang.org/) 0.17.1 or later, and nothing else:

```bash
zig build
```

This makes `zig-out/bin/zsmbd`, for the CPU it's built on. When
cross-compiling with `-Dtarget`, also name a CPU with AES instructions
(see the [libsmbd guide](src/smb/README.md#performance)), or signing
and encryption run many times slower; `serve` warns about such a build.

## The config file

`--config FILE` names it; it's made on the first change, mode 0600,
since it holds password hashes. Each line is one setting, user, or
share, as the commands write them ([example](examples/zsmbd.conf)):

```
# zsmbd
set workgroup HOME
set encrypt yes

user hal 942ebbe1a8d15349adc17914761007a3
user art

share data /srv/data comment="Team files"
share docs "/srv/Team Docs" ro
```

- **`set KEY VALUE`:** one of the four [settings](#everyday-tasks).
- **`user NAME [NT_HASH]`:** the password's hash, 32 hex digits;
  without one, the user can't sign in.
- **`share NAME PATH [OPTION...]`:** PATH is absolute. OPTIONs, each
  at most once: `ro` or `rw` (the default), `guest` or `noguest` (the
  default), and `comment=TEXT`.
- **Spelling:** fields are separated by spaces; quote one that holds
  spaces (`"…"`, with `\"` and `\\` inside). Lines starting with `#`
  are comments.

You may edit it by hand while the server runs. Users and shares apply
without a restart; settings apply when the server restarts or after
the next `set` or console change. Unlike a command, a hand edit
disconnects no one. Each line is checked as the commands would check
it; a bad one is reported as `FILE:LINE`, and changes are refused
until it's fixed. zsmbd's own edits keep your comments and order.

**A user from another machine:** run `zsmbd hash NAME` there; it asks
for the password and prints the line to add, so the password never
travels:

```bash
zsmbd hash hal >> zsmbd.conf
```

**Version control:** the file holds password hashes, which are as good
as passwords. To keep a config in a repository without them, keep the
`user` lines in a private file of their own, and serve both
[from stdin](#serving-from-stdin-and-temporary-shares):

```bash
cat zsmbd.conf users.conf | zsmbd --config - serve
```

## Commands

`zsmbd help` prints every command's synopsis; the
[reference](docs/reference.md#usage) has the same text.

- **Changes:** a share command sets only what it gives, so
  `zsmbd share docs guest` leaves `docs` read-only if it was; adding a
  share needs PATH, the field after NAME that starts with `/`.
- **Lists** print config-file lines. Users show `passwd` or
  `nopasswd`, never a hash.
- **Adding** a user or share prints `zsmbd: added …`, so a mistyped
  name shows.
- **Help:** `--help` after a command prints its synopsis; a mistyped
  command says what was wrong. Exit codes are in the
  [reference](docs/reference.md#cli).

## Ports and users

As root, `serve` listens on port 445, the one clients use; otherwise on
4450, which macOS reaches as `smb://HOST:4450/files` and Linux with
`-o port=4450`, but Windows can't easily. `--smb [ADDR:]PORT` picks
another.

A root `serve` without `--run-as` handles every request as root, and
warns. `--run-as NAME` (a name, not a number) opens the port as root,
then runs as NAME before handling any request; NAME must be able to
read the config file, else `serve` exits 1. Keep it in a directory NAME
owns: root's commands then leave the file NAME's.

## How commands reach the server

The commands and the console edit the config file, then tell a running
server through a socket beside it (`zsmbd.conf.sock`), so give them the
same `--config` as the server. If the server reads another file, a
command refuses to change this one, since the server wouldn't see it.
With no server running, changes wait in the file. `--socket PATH` moves
the socket, and `--socket none` turns it off.

## Serving from stdin, and temporary shares

For demos, tests, CI, and containers, `serve` can take its config on
stdin, and shares on its command line, all kept in memory until it
stops:

```bash
zsmbd hash hal > hal.conf
zsmbd --config - serve \
  --share 'docs /srv/docs ro comment="Team"' \
  < hal.conf
```

- **`--config -`:** reads config-file lines from stdin. Nothing can
  change them while `serve` runs.
- **`--share 'NAME PATH [OPTION...]'`** (repeatable): a share line
  without its `share`. PATH may be relative. Such a share can't change,
  and can't take a stored share's name.

Without `--config`, `serve` starts empty and keeps everything in
memory.

## Stopping

Ctrl-C or SIGTERM stops `serve`: it disconnects its clients (closing
their files, so files deleted while open go) and exits 0. A second
signal ends it at once. `zsmbd web` stops the same way.

## What to expect

These are from zsmbd on one Apple M2 Mac (macOS 27.2), its clients in
VMs on the same Mac, so no physical network was in the way; over
gigabit Ethernet, the link's 110 MB/s or so is the ceiling. zsmbd
hasn't yet been measured across a real network.

| Work | macOS client, signed | macOS client, encrypted | Linux client, signed | Linux client, encrypted |
|---|---|---|---|---|
| Write a 1 GiB file (MiB/s) | 233–268 | 281 | 401–455 | 257–264 |
| Read a 1 GiB file (MiB/s) | 277–314 | 379 | 93–97 | 101–102 |
| Create 1,000 small files (s) | 58.8 | 58.0 | 0.5 | 1.7 |
| `find` of a source tree (s) | 19.9 | 19.4 | 0.5 | 0.5 |
| `rsync -a` of it, unchanged (s) | 1.6 | 1.4 | 2.4 | 2.2 |

- **Reads from Linux:** with `dd bs=1M`; reading 4 MiB at a time
  reaches about 255 MiB/s.
- **Small files from a Mac:** macOS takes about 50 ms to create each
  file, whatever the server (Apple's own included); `rsync` takes about
  6 ms a file.
- **Trees:** 2,421 files from macOS, 5,018 from Linux.
- **Hardware AES:** these need a build that has it; a `-compat`
  archive signs and encrypts many times slower
  ([Which archive](#which-archive)).

The measurements, and how they were made, are in
[DEVELOPMENT.md](DEVELOPMENT.md#performance-baseline).

### Measure your own network

This serves an empty `/var/tmp/bench` to user `bench`, password `bench`;
anyone on the network can sign in meanwhile.

**1. Seed and serve**, as yourself:

<!-- wide -->
```bash
zsmbd bench seed /var/tmp/bench
echo bench | zsmbd hash bench | zsmbd --config - serve --smb 4450 --share "bench /var/tmp/bench"
```

Windows reaches only port 445: drop `--smb 4450`, and run
`sudo zsmbd ... --run-as "$USER"`.

**2. Install zsmbd on the client, mount, and run:**

| Client | Mount |
|---|---|
| macOS | `mkdir -p /var/tmp/bench && mount_smbfs //bench:bench@HOST:4450/bench /var/tmp/bench` |
| Linux | `mkdir -p /var/tmp/bench && sudo mount -t cifs //HOST/bench /var/tmp/bench -o username=bench,password=bench,port=4450,uid=$(id -u),gid=$(id -g),vers=3.1.1` |
| Windows | `net use Z: \\HOST\bench bench /user:bench` |

```bash
zsmbd bench run /var/tmp/bench
```

<!-- wide -->
```
server-build zsmbd 0.5.0 aarch64-macos-none safe, hardware AES
server-os Darwin 27.3.0 arm64
server-cpu Apple M2, 8 threads
server-fs apfs, 74.4 GiB free
server-seeded-at 2026-12-24T11:59:39Z
client-build zsmbd 0.5.0 aarch64-linux-musl safe, hardware AES
client-os Linux 6.18.56 aarch64
client-cpu 5 threads
client-mount cifs vers=3.1.1 cache=strict actimeo=1 rsize=4194304 wsize=4194304
client-session SMB 3.1.1, signed
write-seq 407.8 MiB/s
read-seq 100.4 MiB/s
create-small 1229.0 files/s
stat-small 1348390.4 files/s
list-small 235636.0 entries/s
read-small 22.5 files/s
delete-small 571.9 files/s
stat-latency-p50 0.4 us
stat-latency-p99 0.5 us
```

On Windows, run `zsmbw bench run Z:\`
([test/clients](test/clients/README.md#zsmbw-bench)). Reseed before
repeating; clients cache.

**3. Clean up:** unmount, stop the server, and remove the share:

| Client | Unmount |
|---|---|
| macOS | `umount /var/tmp/bench && rmdir /var/tmp/bench` |
| Linux | `sudo umount /var/tmp/bench && rmdir /var/tmp/bench` |
| Windows | `net use Z: /delete` |

```bash
rm -r /var/tmp/bench
```

Options, output, and limits: [reference](docs/reference.md#bench).

## Limits worth knowing

zsmbd's memory and descriptors stay bounded whatever clients send.
A host is an IPv4 address or an IPv6 /64:

| What | Each | In all |
|---|---|---|
| Connections | 256 per host | 1,024 |
| Failed sign-ins | one answered per 500 ms per host | |
| Open files and folders | a quarter of the descriptor limit per connection (16 to 16,384) | the descriptor limit, less one per allowed connection and 64 more |
| Web console connections | 16 per host | 64 |

- **Sign-in deadline:** a connection that hasn't signed in within 60
  seconds is dropped.
- **Slow clients:** once a message starts, it must arrive (or be taken)
  within 60 seconds plus its size at 16 KiB/s.
- **Passwords:** the config file keeps each password's NT hash, which is
  as good as the password, so it stays mode 0600, and zsmbd warns when
  group or others have any access to it.
- **Hard links:** a file with more than one hard link is refused where
  a local user could have linked in one they can't read: anywhere when
  the server runs as root, otherwise in folders others can write. Run
  the server with `--run-as` or as a service user.
- **Web console:** only on this machine by default, without TLS; its
  sign-in link is as good as a password until `zsmbd web` stops.

The rest, with every accepted weakness, is in the
[reference](docs/reference.md); what has been tested, and with which
clients, is in [ARCHITECTURE.md](ARCHITECTURE.md) section 13.

## How it was made

zsmbd was written with [Claude](https://claude.com).

## License

[BSD 3-Clause](LICENSE)
