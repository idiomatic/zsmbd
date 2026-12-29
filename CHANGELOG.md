# Changelog

All notable changes to zsmbd are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/); the version lives in [build.zig.zon](build.zig.zon), and each release is tagged `vX.Y.Z`.

## Unreleased

### Changed
- The README's performance figures are from two Intel N100 and N150 hosts over 10GbE.

## 0.5.0 (2026-12-25)

### Added
- `zsmbd bench seed DIR` and `bench run ROOT` (and `zsmbw bench run` on Windows) time any SMB client against a mounted share, reporting the server's and client's build, OS, CPU, and file system; neither follows a link planted where it works.
- README sections on running `serve` under OpenRC and launchd, macOS's privacy prompt for protected folders, and what performance to expect.
- Service files for systemd, OpenRC, and launchd in `examples/`, shipped in each release archive.

### Changed
- Clients that ask get read-caching leases, broken when another connection changes the file, so Linux clients cache and read ahead (buffered 1 MiB reads: about 100 MiB/s to 427 signed, 263 encrypted, in a local test).
- On Linux, each write starts writeback at once (1 MiB writes from Linux: about 150 MB/s to 270).
- **Breaking:** one config file, mode 0600, holds settings, users, and shares, a record per line (`set KEY VALUE`, `user NAME [NT_HASH]`, `share NAME PATH [OPTION...]`), replacing the INI file and users file; `--users` is gone, `serve --config -` reads stdin, and `zsmbd hash LOGIN` prints a `user` line. See [Converting from 0.4](#converting-from-04).
- **Breaking:** `serve --user NAME` is now `serve --run-as NAME`.
- **Breaking:** commands read as config-file lines, `zsmbd KIND NAME [FIELD...]` (`zsmbd share docs /srv/docs ro`, `zsmbd user hal passwd`, `zsmbd share docs del`), `zsmbd set` replaces `get`, listings print config-file lines, and share options are `ro`/`rw`, `guest`/`noguest`, and `comment=TEXT` everywhere. See [Converting from 0.4](#converting-from-04).
- Usage errors say what was wrong, then print the synopsis to stderr with exit 2; `--help` after a command prints its synopsis; a CLI password over 1,023 bytes is refused in words.
- Adding a user or share prints `zsmbd: added user NAME` or `zsmbd: added share NAME` on stderr.
- `zsmbd share NAME` shows shares `serve` was given with `--share`, and says why they can't be changed.
- User and share names may not start with `-`.
- `zsmbd set` shows the default server name upper-cased, as clients see it.
- `zsmbd help` fits 78 columns and ends with examples; [docs/reference.md](docs/reference.md#usage) holds the same text.
- The control socket's `list sources` answers one line: the config file's path, `memory`, or `stdin`.
- The server archive carries the reference, SECURITY.md, and the example config.
- README rewritten for end users, quick start first; the full reference is now [docs/reference.md](docs/reference.md).

### Removed
- The hint for 0.3's `serve --user LOGIN:PASSWORD`.
- 0.4's name rules: user names may hold `:`, start with `#` or `;`, or start or end with a space; `global` is no longer a reserved share name, and share names and paths may start or end with a space.

### Fixed
- Replies go out at once (`TCP_NODELAY`), rather than some waiting about 40 ms for the client's delayed ACK (small-file reads from Linux: 293–1,865 files/s run to run, to about 2,400).
- Under `serve --run-as NAME`, files with another hard link are refused in directories anyone but root and NAME can write, so a local user can't link in NAME's files.
- A sign-in with the right password but a bad mechListMIC, or a key exchange without its key, now waits its turn like any failure, rather than confirming the password at once.
- While encryption is required, a logon on a connection without a cipher is refused before its password is checked.
- A host's successful logon no longer shortens the wait of its later failed ones.
- Names, paths, comments, setting values, and control socket requests refuse C1 control characters, and messages escape the config file's text, so a file another user writes can't send escape sequences to root's terminal.
- A client could change another file's times or read-only attribute by swapping a hard link in between open and change; such changes now check the name still holds the opened file.
- The console's share API refuses unknown fields, so a misspelled `read_only` no longer saves a writable share with its comment cleared.
- One client renaming files in a loop no longer makes other clients' renames fail, and a share root replaced repeatedly holds at most 8 directories open.
- `serve` warns about guest shares while encryption is required, and names the setting that admits guests.
- A config file that can't be read, or whose directory can't be checked, is reported once and its last good contents kept; a file written while read is read again; a replaced config directory is followed; I/O errors read in everyday words.
- Reading or failing to write a file of NT hashes no longer leaves unwiped copies or unsaved changes in memory.
- When `serve` can't listen, it says so once; on macOS, port 445 in use points to File Sharing.
- Release archives' docs link to the repository at the release's tag for files the archive lacks, and the library archive's guide links to its own `include/smbd.h`.

### Converting from 0.4
0.5 refuses 0.4's files, naming the first line it can't read. Write one file in their place, mode 0600, line for line:

| 0.4 | 0.5 |
|---|---|
| `workgroup = HOME` | `set workgroup HOME` |
| `[data]` with `path = /srv/data` | `share data /srv/data` |
| `read_only = yes` (or `true`, `on`, `1`) | `ro` on the share's line |
| `guest_ok = yes` (or `true`, `on`, `1`) | `guest` on the share's line |
| `comment = Team files` | `comment="Team files"` on the share's line (a `"` in it as `\"`) |
| `; note` or `# note` | `# note` |
| users file: `hal:HASH` (or `hal:`) | `user hal HASH` (or `user hal`) |

Quote a name or path with a space (`share "My Share" "/srv/My Share"`). The users file's lines convert with `sed` (a name with a space needs quotes added by hand):

```sh
sed -n \
  -e 's/[[:blank:]]*:[[:blank:]]*/:/g' \
  -e 's/^[[:blank:]]*//' \
  -e 's/^\([^#;:][^:]*\):\([0-9a-fA-F]*\).*/user \1 \2/p' \
  users >> zsmbd.conf
```

Then pass `--config zsmbd.conf` alone, without `--users`. Commands change likewise:

| 0.4 | 0.5 |
|---|---|
| `share list`, `user list`, `get [KEY]` | `share`, `user`, `set [KEY]` |
| `share add NAME PATH` | `share NAME PATH` |
| `share readonly NAME`, `readwrite` | `share NAME ro`, `rw` |
| `share guest NAME`, `noguest` | `share NAME guest`, `noguest` |
| `share comment NAME TEXT` | `share NAME comment=TEXT` |
| `share del NAME` | `share NAME del` |
| `user add NAME` | `user NAME` |
| `user passwd NAME`, `nopasswd` | `user NAME passwd`, `nopasswd` |
| `user del NAME` | `user NAME del` |
| `serve --share NAME:PATH:ro,guest:TEXT` | `serve --share 'NAME PATH ro guest comment="TEXT"'` |
| `serve --user NAME` | `serve --run-as NAME` |

## 0.4.0 (2026-12-08)

### Added
- AES-GMAC signing, when the client offers it first as macOS and Windows do: signed transfers from macOS about 60 to 90% faster.
- `serve --user NAME`: started as root, `serve` binds its port, then runs as NAME; a root `serve` without it warns.
- x86_64 Linux `-compat` archives (glibc and musl) for CPUs without AVX, such as NAS Atoms.
- `zsmbw`, a client workload that checks macOS's and Windows's own SMB clients ([test/clients](test/clients/README.md)).

### Changed
- Building needs Zig 0.17.1 or later.
- Interim (`STATUS_PENDING`) responses are no longer signed, as MS-SMB2 advises.
- Each share's root is opened once, at connect: `stat` about a fifth faster, small-file creation and listing about twice as fast.
- libsmbd: `smbd_set_config` returns the number of connections it dropped (check `>= 0`); in Zig, `Server.setConfig` returns the count, `Server.activity` returns a snapshot for `smbd.writeActivityJson` (replacing `writeActivity`), logging takes an `EventKind`, and `Server.deinitMonitor` is gone.
- zsmbd needs no library beyond libc, so a musl build is fully static; several features are gone (see Removed).
- The web console is its own process, `zsmbd --config FILE --users FILE web [ADDR:]PORT`, beside `serve`, which it reaches through the control socket (new: `kick ID`, `list activity`).
- The web console signs in with a per-run token printed as a link (`http://ADDR/#token=TOKEN`), as Jupyter does, instead of web passwords.
- Ephemeral entries can't be changed or deleted, and one that takes a stored entry's name stops `serve` (exit 1).
- The console's SMB password form sends the password to the server, which hashes it.
- `user list` prints `password` or `no password` for each user.
- Settings' booleans are written `yes` or `no`; `true`, `false`, `on`, `off`, `1`, and `0` are still read.
- Case-insensitive matching folds Unicode case, and `?` matches one character, not one byte.
- Console change responses give `disconnected` for every change, and a `warning` when `serve` didn't apply it.

### Removed
- SQLite and `--db`: settings and shares live in `--config FILE`, users in `--users FILE`. To move a 0.3 database to files, with the `sqlite3` tool:
  - users: `sqlite3 -list -noheader z.db "select name||':'||lower(hex(nt_hash)) from users" > users`, then `chmod 600 users`;
  - settings: `sqlite3 -list -noheader z.db "select key||' = '||value from settings" > zsmbd.conf`;
  - shares: `sqlite3 -list -noheader z.db "select '['||name||']'||char(10)||'path = '||path||char(10)||'comment = '||comment||char(10)||'read_only = '||read_only||char(10)||'guest_ok = '||guest_ok||char(10) from shares" >> zsmbd.conf`.
- Web passwords (`--web` and `--both` on `user passwd`, `user nopasswd`, and `hash`) and the first-run `admin` user; a users file's third field is read and dropped at the next rewrite.
- 0.3's `serve --user LOGIN:PASSWORD`, `--smb-user`, and `--web-user`: give logins in `--users FILE`, or on stdin with `--users -`.
- `--kick` on `share readwrite` and `share guest`, and the control socket's `share-kick`; clients pick up a relaxing change when they reconnect.
- The password strength meter and the console's WebAssembly NT hasher.
- `serve --web`, `zsmbd web start`, and `web stop`: run `zsmbd web` instead.

### Fixed
- The package embedders fetch now carries LICENSE.
- Releases publish only the 16 expected archives, and a bad tag stops before anything is built.
- A local user who could write in a share could swap a directory for a symlink to reach outside it; paths are now walked a component at a time, and the kernel follows no link.
- As root, files with more than one hard link are refused.
- A share's path follows a symlink only where root or the server's user put it.
- Root's CLI and console follow a link to the users or config file only where root put it, read only regular files, refuse an edit to a changed file, and give a file in another user's directory to that user.
- Each edit of the config or users file keeps a trusted symlink, the owner, and the mode (users file at most 0600); read-only commands create no directories.
- A file swapped for a FIFO or device as it's opened is refused rather than stalling the connection.
- A slow or stalled client can no longer hold a connection: each frame has a deadline (60 s plus 16 KiB/s), and writes over 2 KiB time out.
- A failed sign-in no longer outlives the 60 s sign-in deadline, so more connections don't buy more guesses.
- Failed logons are paced per host (an IPv4 address or IPv6 /64), one per 500 ms, not per connection.
- Resource limits: 60 s to sign in, 256 connections per host, file opens per connection (a quarter of the descriptor limit, 16 to 16,384) and server-wide, 16 pipe opens, and locks (64 per request, 1,024 per open, 4,096 per file); `serve` raises its soft descriptor limit.
- A frame's copy-chunk requests may move at most 16 MiB, the activity view is capped (`truncated`, `sessions_omitted`, `trees_omitted`), and error replies on a signing session are signed.
- Changing a user's password drops their sessions signed in with the old one, including one signing in during the change.
- Turning `signing_required` on drops connections negotiated without it; turning `encrypt` on refuses a session whose sign-in straddled the change.
- Secrets are wiped in more places (session keys for pending notifies, sign-in hash contexts, stdin buffers, NT hash lists, rewritten users files), and a password prompt restores echo on SIGQUIT and SIGHUP.
- Console: 30 s per request, 16 connections per host, a CSP admitting only its own script, `[::ffff:127.0.0.1]` counted as loopback, and sessions in an `Authorization: Bearer` header, not a cookie.
- Console API failures always get a JSON error, naming the file and line of a broken file.
- `zsmbd web` and the CLI refuse a change to files a running `serve` doesn't read.
- A change `serve` can't apply is reported as saved but not applied, not as applied.
- `zsmbd set` and the console report the connections a tightened setting dropped.
- Hand edits to the config and users files are checked by the CLI's rules, reported as `file:line`.
- A change to the config or users file fails if it can't be synced, and the directory is synced after the rename.
- A console settings change with several keys is written all at once or not at all.
- The console keeps a share save's error when the list can't reload, and its switches work again.
- When `serve` can't read its files, the CLI and console give its reason.
- `user list` and `share list` escape a running `serve`'s lines and messages.
- An unknown `share` or `user` verb, and a listen address whose host isn't an IP address, are usage errors (exit 2).
- A share renamed in another case, Unicode included, reconnects its clients; share names differing only in Unicode case can't both exist.
- On macOS, a file named in another normalization or case is tracked under one name, so renames and deletes see opens through any spelling.
- Deleting or renaming a symlink acts on the link, as on Windows and Samba; renaming a file onto another name of itself is a collision.
- A directory can't be renamed while a delete is pending beneath it.
- Byte-range locks reaching the last byte of a file's range conflict as they should.
- A symlink whose target goes through another link and then `..` reaches the file the host does.
- Clients can delete a read-only file when they ask to ignore the attribute (FileDispositionInformationEx), as on Windows.
- Deleting a symlink to a read-only file works however delete-on-close is requested.
- LOCK needs read or write data access, as on Windows.
- File handling: a failed CREATE leaves nothing behind, lock ranges past 2^64 − 1 get `STATUS_INVALID_LOCK_RANGE`, listing errors are reported, overwrites notify watchers, far-future timestamps no longer crash, and MAXIMUM_ALLOWED on a read-only file keeps DELETE.
- Deletes, renames, and failed creates no longer hold the server-wide lock while walking long paths.
- Many sessions and trees no longer slow other connections' teardown or the activity view.
- Invalid UTF-8 names no longer break the console's activity view, and its open count includes `IPC$` opens.
- A failed reply write is logged once per connection, with its cause.
- Interrupted system calls are retried in every file operation.
- A failed SMB listen's hint fits the error.
- `serve` and `zsmbd web` stop cleanly on SIGTERM and exit 0.

## 0.3.0 (2026-11-30)

### Added
- `user list` and `share list` show a running `serve`'s ephemeral users and shares, marked `ephemeral`.
- `zsmbt` suites `create`, `readwrite`, `dir`, `info`, `rename`, `lock`, `notify`, and `copychunk`.

### Changed
- `serve --web` on a non-loopback address warns that the console is plain HTTP.
- Release archives get a build provenance attestation (`gh attestation verify`).
- The console's WebAssembly NT hasher is built ReleaseSafe.

### Fixed
- One host may hold at most 256 of the 1,024 connections.
- Before sign-in, connections are capped at 1,024, frame buffers grow as data arrives, and a session keeps at most 1 KiB each of NTLM NEGOTIATE and SPNEGO mechTypes.
- A client can no longer hold a connection without signing in, or by stopping mid-frame or mid-read: frames and writes time out after 60 s.
- Failed logons wait 500 ms, and unknown users cost the same as wrong passwords.
- A compound's responses past 16 MiB fail with `STATUS_INSUFFICIENT_RESOURCES` rather than buffering without limit.
- An anonymous client could exhaust CPU and memory through `srvsvc`; requests are refused before a bind and once 256 KiB of responses wait.
- Pre-sign-in user and workstation names reach the log with control characters as `?`.
- The web console caps connections at 64, runs sign-ins one at a time with a shared 750 ms failure delay, times out reads and writes after 30 s, and answers only loopback `Host` names on loopback (others get 421).
- Web sessions end when the web password changes outside the console or the user is deleted.
- New SQLite databases are created mode 0600, and an existing one readable by others gets a warning.
- Secrets no longer linger in argv, stdin and request buffers, or the stack, Ctrl-C at a prompt restores echo, and tokens come from the OS's entropy.
- Turning on `signing_required` or `encrypt` drops guests on shares (signing) or every session (encryption).
- Settings parse consistently: booleans read the same everywhere, unknown settings are errors with their line, and an empty text setting means its default.
- Rewriting the users file keeps comments, blank lines, and order, and a line starting with `;` parses.
- Share names `global` or with edge spaces, and similar user names, are refused rather than panicking; a file that doesn't parse reports its bad line rather than crashing.
- `share add` of an existing name refuses rather than replacing the share.
- Extra arguments to `set`, `user list`, and `share list` are usage errors.
- A refused `PUT /api/users` no longer half-applies.
- The console's Read-only and Allow guests switches work again (broken since 0.2.0).
- The first-run `admin` gets the both-passwords warning, and a hidden `admin` no web password; `--db none` with a users file counts it as stored.
- `zsmbd web start` binds before setting an `admin` password.
- CREATE with an overwriting disposition but no write access, or asking no access, fails with `STATUS_ACCESS_DENIED`, as on Windows.
- QUERY_DIRECTORY and CHANGE_NOTIFY need `FILE_LIST_DIRECTORY`, QUERY_INFO's basic classes need `FILE_READ_ATTRIBUTES`, and a short buffer for a variable-size class gets `STATUS_INFO_LENGTH_MISMATCH`.
- A rename with a nonzero `RootDirectory` fails with `STATUS_INVALID_PARAMETER`; across file systems, `STATUS_NOT_SAME_DEVICE`.
- Renames and deletes no longer race other connections, and notifies follow a renamed directory.
- On Linux, a case-only rename on a case-insensitive file system works.
- On case-insensitive host file systems, notifies and rename checks ignore case.
- CANCEL is verified only when flagged signed, and found on the connection, so notifies always get their final response.
- A CHANGE_NOTIFY watcher that stops reading no longer freezes other clients; at most 1,024 per connection; one sent encrypted completes sealed.
- A CHANGE_NOTIFY's completion no longer arrives before its interim response.
- In a compound, a related CLOSE after a failure reports its own status, saving macOS a round trip.
- The `QFid` create context carries the listing's file ID, so macOS no longer merges files on nested file systems.
- Listing through a symlink to the share root shows the root as `..`.
- An unlock with `FAIL_IMMEDIATELY` succeeds, as MS-SMB2 allows.
- On Intel Macs, free and total space are right.
- libsmbd: `smbd_share_changed` and `smbd_user_changed` return errors on failure, and `smbd_adopt_fd` no longer races `smbd_stop`.
- Out of descriptors, the accept loop waits instead of spinning.
- Memory errors no longer leak, double-free, or use freed memory in listing, CREATE, TREE_CONNECT, or store and config parsing.

## 0.2.2 (2026-11-11)

### Fixed
- A file system mounted inside a share (a child ZFS dataset) no longer goes missing from macOS listings: file IDs on other devices are a hash of device and inode.

## 0.2.1 (2026-11-11)

### Added
- `zsmbt` (`zig build torture`): a protocol test client for SMB 3.1.1 servers.
- `smbd.hardware_aes` and `smbd_hardware_aes()` say whether libsmbd was built with AES instructions, and `serve` warns when it wasn't.

### Fixed
- Release archives are built for CPUs with AES instructions; the glibc and Intel macOS archives used software AES, about 15 times slower.

## 0.2.0 (2026-11-10)

### Added
- libsmbd: the SMB server as an embeddable Zig module, with a `Host` interface for shares, NT hashes, and logging ([guide](src/smb/README.md)).
- libsmbd for C: `zig build lib` builds static and shared libraries with [include/smbd.h](include/smbd.h).
- Release downloads: a `zsmbd` and a `zsmbd-dev` archive for Linux (glibc 2.34+ and musl, x86_64 and aarch64) and macOS 13+ (Apple silicon and Intel), with checksums, as a GitHub Release.
- SIGTERM and SIGINT stop `serve` cleanly with exit 0; a second signal ends it at once.
- `share readwrite --kick` and `share guest --kick` drop clients still on the old rules after a relaxing change.
- A warning for each guest share while signing is required.
- Linux interoperability tests with `smbclient` and the kernel CIFS client.

### Fixed
- `ls -l` on a Linux kernel CIFS mount works: extended-attribute queries answer `STATUS_NO_EAS_ON_FILE`.
- A directory removed through the Linux kernel client no longer survives and blocks its parent's removal.
- The control socket no longer crashes when a request arrives as it stops.

## 0.1.1 (2026-11-02)

### Fixed
- Directory entries for names that aren't valid UTF-8 have correct lengths.
- Replies to signed requests, LOGOFF, and errors on signing sessions are signed.
- A session's signing mode follows what NEGOTIATE advertised.
- NEGOTIATE answers `STATUS_SMB_NO_SIGNING_ALGORITHM_OVERLAP` when the client omits AES-CMAC.
- Web logins for users without a web password take as long as other failures.
- Setting attributes refuses a symlink on every host, and works on musl hosts without /proc.
- A rejected DCE/RPC PDU no longer blocks the pipe.
- Web error bodies are complete JSON, and a rejected setting is named.
- `treeConnect` no longer leaks the share name when allocation fails.

## 0.1.0 (2026-10-31)

First version.

### Added
- SMB 3.1.1 only, with preauthentication integrity (SHA-512), AES-CMAC signing, and AES-128-GCM or AES-128-CCM encryption.
- SESSION_SETUP with SPNEGO or raw NTLMSSP (NTLMv2 only), mechListMIC and MIC checks, anonymous sessions, `signing_required` and `encrypt`, 64 sessions per connection, and 256 trees per session.
- File commands: CREATE, CLOSE, FLUSH, READ, WRITE, LOCK, IOCTL, QUERY_DIRECTORY, CHANGE_NOTIFY, QUERY_INFO, and SET_INFO, with share modes, delete-on-close, byte-range locks, rename, server-side copy, and srvsvc share enumeration.
- `serve` with `--smb [ADDR:]PORT` (default `0.0.0.0:445`, or 4450 unless root) and an opt-in web console (`--web [ADDR:]PORT`).
- Ephemeral shares and logins for `serve`: `--share`, `--user`, `--smb-user`, `--web-user`, and `--users -`.
- A control socket (`PATH.sock`, mode 0600) through which CLI changes reach a running `serve`, dropping affected connections; `--socket PATH|none`.
- CLI: `user`, `share`, `get`, `set`, `hash`, `help`, and `--version`; passwords from one unechoed line of stdin; usage errors exit 2.
- Users with an SMB password, a web password, both, or neither, with password strength reported.
- Storage in SQLite (`--db PATH`, or `none`), or in plain text: `--config FILE` for settings and shares, `--users FILE` for users, edited by hand and picked up without a restart.
- Web console: argon2id sign-in, session cookies, a CSRF header guard, live activity with kicks, a Shares panel, and in-browser NT hashing; a first-run `admin` with a random password.
- Fuzz targets for the file commands, NTLM, SPNEGO, DCE/RPC, UTF-16, paths, wildcards, the config and users files, and the web parsers.
- CI for Fedora, Alpine, and macOS.
