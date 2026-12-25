# zsmbd

[![CI](https://github.com/idiomatic/zsmbd/actions/workflows/ci.yml/badge.svg)](https://github.com/idiomatic/zsmbd/actions/workflows/ci.yml)

zsmbd shares folders from a Linux or macOS machine with Macs, Windows
PCs, and Linux machines over SMB 3.1.1, signed by default and encrypted
on request. It's one program with no dependencies, and everything it
knows is in one text file you can read and edit.

> **USE AT YOUR OWN RISK &mdash; DO NOT USE IN PRODUCTION YET**
>
> This is largely written in a pre-1.0 language: Zig 0.17.

> **USE AT YOUR OWN RISK &mdash; DO NOT USE IN PRODUCTION YET**
>
> Significant portions of this code have been authored by AI.

The complete reference is [docs/reference.md](docs/reference.md); what
it trusts, [SECURITY.md](SECURITY.md). The server is libsmbd, a library
other Zig or C programs can embed ([its guide](src/smb/README.md)).

## Install

Download `zsmbd-VERSION-PLATFORM.tar.gz` for your system from the
[releases page](https://github.com/idiomatic/zsmbd/releases), then:

```bash
tar -xzf zsmbd-VERSION-PLATFORM.tar.gz
sudo install zsmbd-VERSION-PLATFORM/bin/zsmbd /usr/local/bin/
```

Each needs only the system's C library (the `musl` ones, nothing):

| PLATFORM | For |
|---|---|
| `aarch64-macos` | macOS 13 or later, Apple silicon |
| `x86_64-macos` | macOS 13 or later, Intel |
| `x86_64-linux-gnu` | Fedora, Debian, Ubuntu, and other glibc 2.34+ systems, on x86_64 |
| `aarch64-linux-gnu` | the same, on 64-bit ARM |
| `x86_64-linux-musl` | Alpine on x86_64 |
| `aarch64-linux-musl` | Alpine on 64-bit ARM |
| `x86_64-linux-gnu-compat`, `x86_64-linux-musl-compat` | x86_64 CPUs without AVX (below) |

- **Older x86_64 CPUs:** the standard archives need AES-NI and AVX
  (`aes` and `avx` in `/proc/cpuinfo`), which Atom-class NAS chips
  (Goldmont, Tremont) lack; `-compat` runs there, but signs and
  encrypts many times slower.
- **64-bit ARM:** the Linux archives need the Crypto Extension, which
  the Raspberry Pi 4 lacks; there, build from source.
- **Checking a download:** `SHA256SUMS` lists each archive's checksum,
  and `gh attestation verify ARCHIVE --repo idiomatic/zsmbd` shows this
  project's CI built it.
- **Developers:** `zsmbd-dev-VERSION-PLATFORM.tar.gz` holds libsmbd as
  a C library ([include/smbd.h](include/smbd.h)).
- **From source:** `zig build`, with [Zig](https://ziglang.org/) 0.17.1
  or later, makes `zig-out/bin/zsmbd`; for cross-compiling, see
  [DEVELOPMENT.md](DEVELOPMENT.md#building-and-testing) and the
  [libsmbd guide](src/smb/README.md#performance).

## Walkthrough

**1. Share a folder.** `zsmbd.conf` is made on the first change and
holds the shares, users, and settings:

```
$ mkdir -p ~/Shared
$ zsmbd --config zsmbd.conf share files ~/Shared
zsmbd: added share files
```

**2. Add yourself as a user,** with the password clients will sign in
with:

```
$ zsmbd --config zsmbd.conf user "$USER" passwd
SMB password:
zsmbd: added user hal
```

**3. Start the server,** as root to open SMB's port, 445; it then runs
as you:

```
$ sudo zsmbd --config zsmbd.conf serve --run-as "$USER"
info: zsmbd: SMB on 0.0.0.0:445 as PERIHELION
info: zsmbd: control socket zsmbd.conf.sock
info: zsmbd: running as hal (user ID 501, group ID 20)
```

**4. Connect** from another machine, with the server's name or address
as HOST:

| Client | How |
|---|---|
| macOS | Finder ▸ Go ▸ Connect to Server ▸ `smb://HOST/files` |
| Windows | File Explorer ▸ `\\HOST\files`, or `net use Z: \\HOST\files /user:NAME` |
| Linux | `sudo mount -t cifs //HOST/files /mnt -o username=NAME,vers=3.1.1` |

Ctrl-C (or SIGTERM) stops the server: it disconnects its clients,
closing their files, and exits 0; a second signal ends it at once.

## Usage

`zsmbd help` prints every command's synopsis, as does the
[reference](docs/reference.md#usage), with exit codes under
[CLI](docs/reference.md#cli); `--help` after a command prints its own.

### Shares, users, and settings

Every command below takes `--config zsmbd.conf`, left out here, and
reads like the line it writes in that file:

```bash
zsmbd share photos /srv/photos       # add
zsmbd share photos ro                # read-only (rw: writable)
zsmbd share photos comment="Family"  # describe
zsmbd share photos /mnt/disk2/photos # move
zsmbd share photos del               # stop sharing
zsmbd share                          # list
zsmbd user art passwd                # add, or set the password
zsmbd user art nopasswd              # can't sign in
zsmbd user art del                   # remove
zsmbd user                           # list
zsmbd set                            # show all settings
zsmbd set encrypt yes                # encrypt everything
```

- **Changes:** a share command sets only what it gives; PATH is the
  field after NAME that starts with `/`.
- **Passwords:** typed when asked, never on the command line; lists
  never show a hash.
- **Access:** every user signed in reaches every share; a read-only
  share is read-only for everyone.
- **Guests:** `zsmbd share pub guest` lets people in without signing in,
  but only with `signing_required` and `encrypt` both `no`, since guests
  can do neither. Turn signing off only on a network you trust.

| Setting | Default | Meaning |
|---|---|---|
| `server_name` | the host name, upper-cased, up to its first dot, at most 15 characters | the name clients see |
| `workgroup` | `WORKGROUP` | the workgroup clients see |
| `signing_required` | `yes` | require signed messages (tamper-proof) |
| `encrypt` | `no` | require encryption for every connection |

**When a change takes effect:** at once. One that takes access away
(read-only, a changed password; [the full list](docs/reference.md#serve))
disconnects the clients it affects, and they reconnect under the new
rules; one that gives access reaches a client when it next connects:

```
$ zsmbd share photos ro
zsmbd: photos: 1 connection dropped; each reconnects under the new rules
```

### The config file

It's mode 0600, since it holds password hashes; each line is one
setting, user, or share, as the commands write them
([example](examples/zsmbd.conf)):

```
set workgroup HOME
user hal 942ebbe1a8d15349adc17914761007a3
user art
share docs "/srv/Team Docs" ro comment="Team files"
```

- **`user NAME [NT_HASH]`:** the password's hash, 32 hex digits;
  without one, the user can't sign in.
- **`share NAME PATH [OPTION...]`:** PATH is absolute; OPTIONs, each at
  most once: `ro` or `rw` (the default), `guest` or `noguest` (the
  default), and `comment=TEXT`.
- **Spelling:** fields are separated by spaces; quote one that holds
  spaces (`"…"`, with `\"` and `\\` inside); `#` starts a comment line.
- **Hand edits:** allowed while the server runs: users and shares apply
  at once, settings at the next restart, `set`, or console change; they
  disconnect no one. A bad line is reported as `FILE:LINE`, and changes
  are refused until it's fixed. zsmbd's edits keep comments and order.
- **A user from another machine:** `zsmbd hash hal >> zsmbd.conf`, run
  there, asks for the password and prints the line, so the password
  never travels.

### Serving

- **Ports:** as root, `serve` listens on 445, the one clients use;
  otherwise on 4450, which macOS reaches as `smb://HOST:4450/files` and
  Linux with `-o port=4450`, but Windows can't easily.
  `--smb [ADDR:]PORT` picks another.
- **`--run-as NAME`:** opens the port as root, then becomes NAME before
  handling any request; NAME must be able to read the config file, else
  `serve` exits 1, so keep it in a directory NAME owns. Without it, a
  root `serve` handles every request as root, and warns.
- **Commands reach the server** through a socket beside the config file
  (`zsmbd.conf.sock`; `--socket PATH|none` moves or disables it), so
  give them the server's `--config`; with no server, changes wait in
  the file.
- **From stdin:** `--config -` reads config-file lines from stdin, and
  `--share 'NAME PATH [OPTION...]'` (repeatable; PATH may be relative)
  adds a share; both stay in memory, unchangeable, until `serve` stops.
  Without `--config`, `serve` starts empty, in memory. This keeps
  password hashes out of version control:

```bash
cat zsmbd.conf users.conf | zsmbd --config - serve
zsmbd --config - serve --share 'docs /srv/docs ro' < users.conf
```

### The web console

```bash
zsmbd --config zsmbd.conf web 8445
```

It prints a sign-in link, `http://127.0.0.1:8445/#token=…`, new each
run. The page switches shares read-only or guest and sets users'
passwords. It listens only on this machine, without TLS; from
elsewhere, tunnel to it (`ssh -L 8445:127.0.0.1:8445 HOST`).

### Run it as a service

Each example serves as a user who owns the config file's directory and
can read the shared files, and who owns the files clients create.
Change shares and users with the same `--config` path.

**systemd (Fedora, Debian, Ubuntu):** make a system user `zsmbd` that
owns `/var/lib/zsmbd`, save this as `/etc/systemd/system/zsmbd.service`,
and run `sudo systemctl enable --now zsmbd`:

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

Or start as that user, allowed to open port 445: in `[Service]`, set
`User=zsmbd`, `AmbientCapabilities=CAP_NET_BIND_SERVICE`, and
`StateDirectory=zsmbd` (which makes `/var/lib/zsmbd`), and end
`ExecStart` with `serve --smb 445`.

**OpenRC (Alpine):** make the user and its directory, save the script
as `/etc/init.d/zsmbd`, mode 755, and start it:

```bash
addgroup -S zsmbd
adduser -S -D -H -h /var/lib/zsmbd -s /sbin/nologin -G zsmbd zsmbd
install -d -o zsmbd -g zsmbd -m 700 /var/lib/zsmbd
rc-update add zsmbd default && rc-service zsmbd start
```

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

**launchd (macOS):** run zsmbd as the user who owns the shared files
(`hal` here), who may open port 445 without root once File Sharing is
off (System Settings ▸ General ▸ Sharing). Make the directory, save the
plist as `/Library/LaunchDaemons/zsmbd.plist`, owned by root, mode 644,
and load it (`sudo launchctl bootout system/zsmbd` stops it):

```bash
sudo install -d -o hal -g staff -m 700 /usr/local/var/zsmbd
sudo launchctl bootstrap system /Library/LaunchDaemons/zsmbd.plist
```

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

**Elsewhere:** `sudo setcap cap_net_bind_service=+ep /usr/local/bin/zsmbd`
lets any user run `serve --smb 445` until a new binary is installed;
or start it as root with `--run-as NAME`.

### What to expect

zsmbd on an Apple M2 Mac, its clients in VMs on the same Mac; over
gigabit Ethernet, the link's 110 MB/s or so is the ceiling:

| Work | macOS client, signed | macOS client, encrypted | Linux client, signed | Linux client, encrypted |
|---|---|---|---|---|
| Write a 1 GiB file (MiB/s) | 233–268 | 281 | 401–455 | 257–264 |
| Read a 1 GiB file (MiB/s) | 277–314 | 379 | 426–441 | 260–273 |
| Create 1,000 small files (s) | 58.8 | 58.0 | 0.5 | 1.7 |
| `find` of a source tree (s) | 19.9 | 19.4 | 0.5 | 0.5 |

- **Small files from a Mac:** macOS takes about 50 ms to create each
  file, whatever the server (Apple's own included).
- **Over 2.5GbE:** an Intel N150 server and a Linux client wrote 1 GiB
  at 262 MiB/s signed and 227 encrypted, and read at 248 and 214, near
  the link's 280.

How they were measured:
[DEVELOPMENT.md](DEVELOPMENT.md#performance-baseline).

### Measure your own network

This serves an empty `/var/tmp/bench` to user `bench`, password `bench`;
anyone on the network can sign in meanwhile.

**1. Seed and serve**, as yourself:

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
| Linux | `mkdir -p /var/tmp/bench && sudo mount -t cifs //HOST/bench /var/tmp/bench -o username=bench,password=bench,port=4450,uid=$(id -u),gid=$(id -g),vers=3.1.1,actimeo=0` |
| Windows | `net use Z: \\HOST\bench bench /user:bench` |

```
$ zsmbd bench run /var/tmp/bench
server-build zsmbd 0.5.0 aarch64-macos-none ReleaseSafe, hardware AES
…
client-session SMB 3.1.1, signed
write-seq 413.4 MiB/s
read-seq 420.1 MiB/s
create-small 2495.5 files/s
…
```

On Windows, run `zsmbw bench run Z:\`
([test/clients](test/clients/README.md#zsmbw-bench)). Reseed before
repeating, since clients cache. Options, output, and limits are in the
[reference](docs/reference.md#bench).

**3. Clean up:** unmount (`umount /var/tmp/bench`, with `sudo` on
Linux, then `rmdir /var/tmp/bench`; on Windows, `net use Z: /delete`),
stop the server, and `rm -r /var/tmp/bench`.

## Limits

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
- **Not supported:** SMB 1, 2, and 3.0; domains and Kerberos; per-file
  permissions (Windows ACLs); oplocks, and leases beyond read caching;
  multichannel; DFS; named streams; and durable handles.
- **Passwords:** the config file's NT hashes are as good as passwords,
  so it stays mode 0600, and zsmbd warns when group or others can
  access it.
- **Hard links:** a file with more than one hard link is refused where
  a local user could have linked in one they can't read: anywhere when
  the server runs as root, otherwise in folders others can write. Run
  the server with `--run-as` or as a service user.
- **Folders macOS guards:** for a share in Desktop, Documents,
  Downloads, or a removable or network volume, macOS asks on the
  server's screen whether zsmbd may read it, and the client waits;
  unless someone allows it, listing fails with "Permission denied".
  Share folders elsewhere (`/Users/Shared`), or give zsmbd Full Disk
  Access.
- **Web console:** its sign-in link is as good as a password until
  `zsmbd web` stops.

The rest, with every accepted weakness, is in the
[reference](docs/reference.md); what has been tested, and with which
clients, is in [ARCHITECTURE.md](ARCHITECTURE.md) section 13.

## How it was made

zsmbd was written with [Claude](https://claude.com).

## License

[BSD 3-Clause](LICENSE)
