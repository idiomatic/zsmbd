# Changelog

All notable changes to zsmbd are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/); the version lives in [build.zig.zon](build.zig.zon), and each release is tagged `vX.Y.Z`.

## Unreleased

### Added
- README examples for running `serve` under OpenRC (Alpine) and launchd (macOS) beside systemd's, and a note that macOS asks before zsmbd may serve a privacy-protected folder (Documents, say).
- A README section on what performance to expect, from macOS and Linux clients, and what hasn't been measured.
- `zsmbd bench seed DIR` and `bench run ROOT`: time any SMB client against a mounted share, from any server; `zsmbw bench run` runs the same on Windows. `seed` records the server host's build, OS, CPU, and file system (warning when it's in memory), and `run` prints them before its own, with, on Linux, the mount's options and the session's dialect, signing, and encryption. Neither follows a link planted in the directory it works in: `seed` refuses a directory another user owns or can write, and `run` reads only regular files.

### Changed
- Files opened by clients that ask for a lease get a read-caching lease, broken when another connection changes the file, so Linux clients cache and read ahead: buffered 1 MiB reads from Linux went from about 100 MiB/s to 427 (signed) and 263 (encrypted) in a local test.
- On Linux, each write starts its data's writeback at once, so the disk keeps up with the network instead of starting at the client's flush: 1 MiB writes and fsync from Linux over 2.5GbE went from about 150 MB/s to 270.
- **Breaking:** one config file holds settings, users, and shares, a record per line (`set KEY VALUE`, `user NAME [NT_HASH]`, `share NAME PATH [OPTION...]`), replacing 0.4's INI config file and its users file; see [Converting from 0.4](#converting-from-04). `--users` is gone, `serve --config -` reads the records from stdin in place of `--users -`, and `zsmbd hash LOGIN` prints a `user` line. The file is written mode 0600, since it holds NT hashes, and zsmbd warns when group or others have any access to it; setting values are checked as it loads, as `set` checks them.
- **Breaking:** `serve --user NAME` is now `serve --run-as NAME`, as in znfsd, so it can't be mistaken for the `user` command, which manages SMB logins.
- **Breaking:** commands read as config-file lines, `zsmbd KIND NAME [FIELD...]`: `zsmbd share docs /srv/docs ro`, `zsmbd share docs guest` (a change sets only what it gives), `zsmbd share docs del`, `zsmbd user hal passwd` (adds a missing user), `zsmbd user hal nopasswd`, `zsmbd user hal del`, and `zsmbd set [KEY [VALUE]]`, which replaces `get`. `zsmbd user`, `zsmbd share`, and `zsmbd set` list as config-file lines (users with `passwd` or `nopasswd`, never a hash; ephemeral shares commented out). `serve --share` takes a share line without its `share` (`'docs /srv/docs ro comment="Team"'`). Share options are `ro` or `rw`, `guest` or `noguest`, and `comment=TEXT` everywhere, the file included. See [Converting from 0.4](#converting-from-04).
- `zsmbd set` shows the default server name upper-cased, as clients see it.
- Usage errors say what was wrong before the usage, and go to stderr with exit 2, `zsmbd` alone included; `--help` after a command prints its synopsis (exit 0); `set` with an unknown key is a usage error, and a bad value names its key; a misplaced share path says PATH comes right after NAME; `serve --share` with a missing directory exits 1, not 2; a CLI password over 1,023 bytes is refused in words.
- User and share names may not start with `-`, which the command line would take for an option.
- `zsmbd share NAME` shows a share `serve` was given (`--share`), and changing or deleting one says why it can't; `zsmbd user` and `zsmbd share` list from `serve` only when it reads the same store.
- `zsmbd help` wraps at 60 columns, and [docs/reference.md](docs/reference.md#usage) gives the same text, checked by a test; the README links to it instead of repeating it.
- Adding a user or share prints `zsmbd: added user NAME` or `zsmbd: added share NAME` on stderr, so a mistyped name shows.
- The control socket's `list sources` answers one line: the config file's path, `memory`, or `stdin`; its error for an unreadable store says "its config file".
- The server archive carries the reference, SECURITY.md, and the example config, which its README links to.
- The web console changes a user without asking `serve` for its users, since none is ephemeral now; it still checks that `serve` reads the same file.
- README rewritten for end users: a quick start from download to a connected client, everyday tasks, the web console, running as a service, choosing an archive, and the config file, with the command reference, security, and status after; protocol and storage internals are left to [docs/reference.md](docs/reference.md) and [ARCHITECTURE.md](ARCHITECTURE.md).
- The reference moved from AGENTS.md to [docs/reference.md](docs/reference.md), word for word: scope, protocol, limits, files, store, CLI, `serve`, control socket, and web console, with every `Limit:` line; build and CI rules joined ARCHITECTURE.md section 12, libsmbd's contract its guide, and AGENTS.md is now a map of the docs for agents.

### Removed
- The 60-column limit on Markdown code blocks, with its test and `<!-- wide -->` marks.
- The hint for 0.3's `serve --user LOGIN:PASSWORD` (the flag is now `--run-as NAME`).
- 0.4's users-file rules for user names: a name may now hold `:`, start with `#` or `;`, or start or end with a space.
- 0.4's rules for shares: `global` is no longer reserved, and a share name or path may start or end with a space.

### Fixed
- Under `serve --run-as NAME`, a file with another hard link is refused where its directory is writable by anyone but root and NAME, so a local user can no longer link in a file of NAME's from elsewhere on the volume for clients to read or overwrite; NAME's own links are still served.
- A sign-in with the right password but a bad mechListMIC, or a key exchange without its key, is answered at the host's next slot like any failure, rather than at once, which confirmed the password without making a session.
- Names, paths, comments, and setting values, and the control socket's requests, refuse C1 control characters (U+0080 to U+009F), and messages about the config file escape the text it supplies, so a file another user can write can't send escape sequences to root's terminal; `zsmbd user` and `zsmbd share` refuse a running `serve`'s list lines that hold them.
- The console's share API refuses unknown fields, so a misspelled `read_only` no longer saves a share writable with its comment cleared; the page sends only the share's own fields.
- One client renaming files in a loop no longer makes other clients' renames fail: only a directory's rename sends another to walk its paths again. A share root replaced over and over holds at most 8 directories for the trees still using them, rather than one per tree, which could fill the server's opens.
- `serve` warns about a guest share while encryption is required, as it did while signing is, and names the command that admits guests (`zsmbd set signing_required no`, or `encrypt no`).
- A config file whose read is refused (a FIFO, or a link another user could have made), or whose directory can't be checked for a change, is reported once, as a file that fails to parse is, keeping the last good contents, rather than reread and logged, or failing, at every sign-in; a file written while read is read again rather than taken by a prefix; and a config directory replaced while `serve` or `web` runs is followed, where reloads stopped and every change failed as "changed while being edited".
- A config file found unchanged once its directory can be checked again is no longer read again, so a parse error or a permissions warning isn't logged twice; the config file's I/O errors read in everyday words ("permission denied", not `AccessDenied`).
- Reading a file that holds NT hashes no longer leaves unwiped copies behind: it is read into one buffer of its size, not one that grew.
- A change whose write failed no longer stays in memory when the file was missing: changes are made to a copy, installed only once written.
- Release archives' docs link to the repository at the release's tag for files the archive doesn't carry (the README's developer docs, the library guide's sources), and the library archive's guide, moved up from `src/smb/`, links to its own `include/smbd.h`.
- When `serve` can't listen, it says so once, without a second bare error name; on macOS, port 445 in use points to File Sharing, which holds that port while it's on.
- A client could change the times or read-only attribute of another of the server user's files by renaming a hard link to it over a file the server couldn't read, between opening and changing it; such changes now check the name still holds the opened file.
- A host's successful logon could shorten the failed-logon wait of its later logons, once its earlier turns had run out; it now gives back only its own turn.
- While encryption was required, a client that negotiated no cipher learned at once whether a password was right, without waiting its turn; such logons are now refused before the password is checked, and refusals after it wait their turn.
- Tests and CI: the release tag's version is compared as fixed text; [zig.sh](.github/zig.sh)'s pin check works under bash 3.2; the package check packs only Git's files; the interoperability tests keep console tokens out of their output and `curl`'s arguments; a timing test passes on slow machines; `zig build test` no longer prints the CLI's expected messages under `failed command:`; and it checks more docs against the code: the source layout, the fuzz targets' rows, four more limits, and every Markdown file's code-block widths and relative links.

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
- AES-GMAC signing, chosen when the client offers it first, as macOS and Windows do: signed transfers from macOS ran about 60 to 90% faster in a benchmark.
- `serve --user NAME`: started as root, `serve` binds its port, then runs as NAME, so SMB parsing and file access no longer run as root. A root `serve` without it warns.
- x86_64 Linux `-compat` release archives (glibc and musl) for CPUs without AVX, such as NAS Atoms (Goldmont, Tremont), which the standard archives can't run.
- `zsmbw`, the client workload ([test/clients](test/clients/README.md)): `zig build clients` cross-compiles it for macOS and Windows guests, where it checks the OS's own SMB client step by step through file APIs; `zsmbw client` also mounts the shares, checks the connection, and runs the OS's copy tools.

### Changed
- Building needs Zig 0.17.1 or later, and CI and release builds use it: 0.17.0's IPv6 parser refuses valid addresses, so its console refused the loopback `Host` `[::ffff:7f00:1]`.
- Interim (`STATUS_PENDING`) responses are no longer signed, as MS-SMB2 advises; clients don't verify them.
- Each share's root is opened once, at connect, and held, so a request no longer walks the root's path: in a benchmark, `stat` latency fell by about a fifth and small-file creation and listing ran about twice as fast.
- CI pins its Fedora and Alpine images by digest in every job.
- libsmbd's header says which calls run host callbacks on the caller's thread, and states the Linux limit on writes of up to 2 KiB under TCP memory pressure.
- Console change responses (shares, users, and settings) give `disconnected` for every change and add a `warning` when `serve` didn't apply it.
- Case-insensitive name matching folds Unicode case (simple case folding), not just ASCII, and `?` in a pattern matches one character, not one byte.
- libsmbd: `smbd_set_config` returns the number of connections it dropped (check `>= 0`, not `== SMBD_OK`); in Zig, `Server.setConfig` returns the count, `Server.activity` returns a snapshot that `smbd.writeActivityJson` serializes (replacing `writeActivity`), `Host.log`, `Server.log`, and `Server.logAt` take an `EventKind` instead of a string, and `Server.deinitMonitor` is gone (`deinit` does its work). The rest of the C interface is unchanged.
- zsmbd is simpler, and several features are gone; the list below says what to do instead. zsmbd now needs no library beyond libc, so a musl build is fully static.
- The web console is its own process: `zsmbd --config FILE --users FILE web [ADDR:]PORT` runs it in the foreground until Ctrl-C, beside `serve`, which no longer contains it. It works as the CLI does, editing the files and telling `serve` through the control socket, from which it also gets `serve`'s shares, users, and activity (control socket: `kick ID` and `list activity`). It can't manage a part `serve` keeps in memory.
- The web console signs in with a token, as Jupyter does, instead of web passwords. Each run of `zsmbd web` makes a new one and prints a sign-in link (`http://ADDR/#token=TOKEN`); the token and every session end with the process.
- Ephemeral entries (`serve --share`, `--users -`) can't be changed or deleted, the web console included, and one that takes a stored entry's name is refused at startup (`serve` exits 1).
- The web console's SMB password form sends the password to the server, which hashes it.
- `user list` prints `password` or `no password` for each user.
- Settings' booleans are written `yes` or `no` (`get` prints them so); `true`, `false`, `on`, `off`, `1`, and `0` are still read.
- The code is reorganized: `serve` in its own file, CREATE and rename in named steps, enums for protection, dialect, and cipher in place of flags, and dead fields removed.

### Removed
- SQLite and `--db`. Settings and shares live in `--config FILE`, and users in `--users FILE`; `serve` keeps a part with no file in memory. To move a 0.3 database to files, with the `sqlite3` tool:
  - users: `sqlite3 -list -noheader z.db "select name||':'||lower(hex(nt_hash)) from users" > users`, then `chmod 600 users`;
  - settings: `sqlite3 -list -noheader z.db "select key||' = '||value from settings" > zsmbd.conf`;
  - shares: `sqlite3 -list -noheader z.db "select '['||name||']'||char(10)||'path = '||path||char(10)||'comment = '||comment||char(10)||'read_only = '||read_only||char(10)||'guest_ok = '||guest_ok||char(10) from shares" >> zsmbd.conf`.
- Web passwords: `user passwd --web` and `--both`, `user nopasswd --web` and `--both`, `hash --web` and `--both`, the both-passwords and same-password warnings, and the first-run `admin` user. Users files keep working: a third field (the web password hash) is read and dropped at the next rewrite.
- 0.3's `serve --user LOGIN:PASSWORD`, `--smb-user`, and `--web-user`, and their masking in argv: no secret goes on a command line (`serve --user NAME` now names the account to run as). Give logins in `--users FILE`, or as `name:nt_hash` lines on stdin with `--users -` (`zsmbd hash LOGIN` makes one).
- `share readwrite --kick` and `share guest --kick`, the control socket's `share-kick`, and the console's offer to disconnect clients after a relaxing change; clients pick up a relaxing change when they reconnect. libsmbd's kicks (`SMBD_KICK_*`) are unchanged.
- The password strength meter, in the CLI and the console, and the console's WebAssembly NT hasher.
- `serve --web`, `zsmbd web start` and `web stop`, and the control socket's `web start`, `web stop`, and `msg` replies: run `zsmbd web` instead.

### Fixed
- The package embedders fetch (`build.zig.zon`'s `.paths`) now carries LICENSE.
- A share changed under a name spelled in another case, Unicode included, now reconnects the clients using it, as connecting matches names.
- Releases publish and attest only the 16 expected archives, and a tag that isn't on `main`, doesn't match the version, or has no changelog section now stops before anything is built or attested.
- The interoperability tests time out every `smbclient` and console request, and a stop that hangs, instead of stalling, and write the kernel client's big file with direct I/O, as buffered writes through a loopback mount could stall the server past the client's send limit.
- A file swapped for a FIFO or a device just as a client opens it is refused at once, instead of stalling that client's connection.
- Deleting a file when its last handle closes, renaming, and cleaning up after a failed create no longer hold the server-wide lock while walking long paths, so one deep or slow path doesn't stall other clients.
- Share names that differ only in Unicode case (such as `É` and `é`) can no longer both be configured, and a client always reaches the share spelled exactly as it asked.
- A directory can't be renamed while a delete is pending on a name beneath it, so that delete can't later remove something else.
- Byte-range locks that reach the last byte of a file's range now conflict as they should.
- A symbolic link whose target goes through another link and then `..` now reaches the same file the host does.
- Deleting a symbolic link to a read-only file works the same whether delete-on-close is requested at open or later.
- Clients can delete a read-only file when they ask to ignore the read-only attribute (FileDispositionInformationEx), as Windows allows.
- A password changed while a client was signing in with the old one no longer leaves that client signed in.
- A failed sign-in no longer keeps a connection open past the 60-second sign-in deadline: a logon whose turn in its host's queue would come later isn't checked at all, and the client is dropped without an answer at the deadline, so opening more connections doesn't check more guesses.
- Session keys copied for pending change notifications, and the hashing contexts of a sign-in, are wiped from memory when no longer needed.
- Share, user, and server names that aren't valid UTF-8 no longer break the web console's activity view; they show with replacement characters.
- The activity view's open count now includes named-pipe (`IPC$`) opens.
- A failed reply write is logged once per connection, with its cause, and a write that times out just as it completes is reported.
- `user list` and `share list` print a running `serve`'s lists only after reading each line, with control characters escaped, and show its error messages escaped too.
- A change to the config or users file fails if it can't be synced to disk, and the directory is synced after the rename, so a crash leaves the old file or the new one.
- A web console settings change with several keys is written all at once, or not at all.
- After saving a share, the console keeps the error if the list can't be reloaded, and the share's switches work again.
- When `serve` can't read its files, the CLI and console now give its reason, and say that `serve` couldn't list its users or shares instead of that it wasn't asked.
- Rewriting the users file leaves no unwiped copies of its hashes in memory.
- On macOS, a file named in another Unicode normalization (or case) is tracked under its one stored name, so renaming a directory through one spelling sees opens made through another, and a pending delete removes only the file it was asked for.
- Run as root, the server refuses to open a file with more than one hard link, which a local user could have linked into a share from elsewhere on its volume; `serve --user` serves such files.
- A local user who could write inside a share could swap a directory for a symlink between zsmbd's check and its use, reaching outside the share when `serve` ran as root; every operation now walks its path one component at a time through descriptors, and the kernel never follows a symlink.
- A client that sent a frame a few bytes at a time, or stopped reading a large reply, could hold its connection indefinitely; each frame now has a deadline (60 s plus 16 KiB/s), and every write over 2 KiB, console and control-socket replies included, is cut off at its timeout.
- `zsmbd set` and the console now report the connections a tightened setting dropped (`settings` replied `ok 0`).
- Many sessions and trees no longer slow every connection's teardown, or the activity view: each connection's rows are kept apart, so dropping or listing them costs only its own.
- A share's path follows a symbolic link only where root or the server's own user put it, so another user who can write beside a share's root can't redirect the share; a share reached through anyone else's link, or through a link inside another share (which that share's clients could have moved there), is unavailable until given its real path.
- Reads and edits by root's CLI and console follow a symbolic link to the users or config file only where root put it, read only a regular file (in a directory another user owns, not a hard-linked one), refuse an edit when the file was replaced or changed since it was read, and a file in a directory another user owns goes to that user (so `serve --user NAME`'s users file stays readable by NAME).
- A change `serve` can't apply (it can't read its files, say) is no longer counted as applied: the control socket answers `err`, the CLI warns that the change is saved but not applied, and the console shows a warning.
- Interrupted system calls are retried in every file operation, not just opens, reads, and writes.
- A failed SMB listen blamed missing root for any error; the hint now fits the error.
- Resource limits: a connection must sign in, or reach a guest share, within 60 s of connecting; connections count per IPv4 address or IPv6 /64 (256 each); file opens are capped per connection (a quarter of the descriptor limit, 16 to 16,384) and server-wide (keeping a descriptor for every allowed connection), pipe opens at 16 per connection, and byte-range locks at 64 per request, 1,024 per open, and 4,096 per file; closing many opens takes linear time. Past a limit, clients get `STATUS_INSUFFICIENT_RESOURCES`. `serve` raises its soft descriptor limit to the hard one at start.
- LOCK now needs read or write data access, as on Windows.
- Deleting or renaming a symlink now acts on the link, not its target, as on Windows and Samba; a rename gives the file's other handles its new name in any spelling; and a hard link reached through two shares is changed only through the share it was opened in. Renaming a file onto another name of itself is a name collision, not a silent change.
- `zsmbd web` and the CLI could write files a running `serve` doesn't read and report success; they now ask `serve` for its files (`list sources` on the control socket) and refuse such a change.
- Some console API failures closed the connection without a response; every failure now gets a JSON error, naming the file and line of a broken file.
- Hand edits to the configuration and users files are checked by the same rules as the CLI, reported as `file:line`.
- Changing a user's SMB password (CLI or console) now drops their sessions that signed in with the old one; sessions keep only a keyed digest of the NT hash.
- Failed logons are paced per host (an IPv4 address or IPv6 /64), one answer per 500 ms across its connections, instead of per connection.
- A frame's copy-chunk requests may move at most 16 MiB; large reply buffers are freed after use; the activity view is capped (new `truncated`, `sessions_omitted`, and `trees_omitted` fields); error replies on a signing session are signed; and more key material is wiped.
- File handling: a failed CREATE leaves nothing behind and deletes nothing; a replacing rename checks its target under the lock it renames in, and a rename whose destination's directory another client moved meanwhile walks again; a case-only rename's temporary name is random and replaces nothing; MAXIMUM_ALLOWED on a read-only file keeps DELETE; DELETE no longer needs the host to open the file; a directory listing error is reported, not a shortened list; lock ranges past 2^64 − 1 get `STATUS_INVALID_LOCK_RANGE`; CREATE's overwrite notifies watchers; far-future timestamps no longer crash. Lookups on case-insensitive macOS volumes no longer list the directory.
- Console limits: each request must arrive within 30 s, at most 16 console connections per host, and the page's CSP admits only its own script, by hash. `[::ffff:127.0.0.1]` counts as loopback. Stopping `zsmbd web` no longer waits on a blocked request, and accept errors no longer spin or stop a listener.
- Each edit of the configuration or users file keeps a trusted symlink, the file's owner, and its mode (the users file at most 0600); read-only commands no longer create directories.
- An unknown `share` or `user` verb, and a listen address whose host isn't an IP address, are usage errors (exit 2).
- Secrets are wiped in more places: stdin buffers, NT hash lists, an overlong password line, and `ntHash`'s buffer. A password prompt restores echo on SIGQUIT and SIGHUP too.
- CI: documentation-only pushes skip the builds (tags never do), Zig is pinned by SHA-256 on macOS too (checked by CI itself, refusing a malformed pin), checkouts keep no credentials, and CI builds a host against libsmbd fetched as a package; a test enforces the layering rule.
- Turning `signing_required` on now drops every connection that negotiated without it, and refuses guests on shares even on connections opened before the change. Turning `encrypt` on now refuses a session whose sign-in straddled the change.
- The control socket no longer crashes a Debug build when a peer goes silent: its 2 s timeouts go through `std.Io`.
- Web console sessions travel in an `Authorization: Bearer` header the page keeps in `sessionStorage` (per tab), not a cookie, which browsers would also send to other servers on `localhost`.
- A CREATE that ran out of memory could leave a newly made file behind; the handle is now allocated first.
- `serve` stopped the SMB server and the control socket twice on SIGTERM, hidden by its forced exit; `serve` and `zsmbd web` now unwind and exit 0.
- The signal pipe could spin on an empty read and leaked into child processes (no close-on-exec).
- Opening a directory didn't retry after a signal interrupted it, as opening a file did.

## 0.3.0 (2026-11-30)

### Added
- `user list` and `share list` show a running `serve`'s ephemeral users and shares, marked `ephemeral` and hiding the stored entries they shadow (control socket: `list users`, `list shares`).
- `zsmbt` suites `create`, `readwrite`, `dir`, `info`, `rename`, and `lock`.
- `zsmbt` suite `notify`: CHANGE_NOTIFY and CANCEL, checking each pending notify gets exactly one final response.
- `zsmbt` suite `copychunk`: server-side copies, including between two shares of one session, with `--share2` naming the second share (`--server` makes one).

### Changed
- `serve --web` on a non-loopback address warns that the console is plain HTTP.
- CI pins others' code: GitHub actions by commit (current majors, on Node.js 24), Zig in the Linux containers by SHA-256, and release build images by digest; its token is read-only except when publishing. Release archives get a build provenance attestation (`gh attestation verify`).
- The web console's WebAssembly NT hasher is built ReleaseSafe (11 KB instead of 6 KB): a failed safety check traps, and the page falls back to server hashing.

### Fixed
- Documentation: every file mention is a link, ARCHITECTURE.md describes what exists (plans moved to DEVELOPMENT.md), AGENTS.md states the dependency rule as transitive and lists the release floors, SECURITY.md's tables are in order, and the specification index adds MS-FSA, FIPS 180-4, and FIPS 197, links the PHC string format, and sources every document.
- Documentation that contradicted the code: `set` applies at once on a running `serve`, `--users -` users can be changed in the web console, README examples lacked `--db` or quoting, the help marked only two of the four ephemeral flags, and the 0.2.1 note put the software-AES slowdown at 25 times (it is about 15).
- Listing a directory leaked a name when memory ran out partway.
- `zsmbt`: `dir.entry-fields` passed on an empty listing, a `-f` pattern matching no test passed (it now exits 2), `--server` could take another listener on its random port for `zsmbd` (it now reads the port from the log, and `serve` logs the address it bound), and five tests cited the wrong MS-FSCC sections.
- libsmbd: `smbd_share_changed` and `smbd_user_changed` returned 0, not `SMBD_EFAIL` or `SMBD_ENOMEM`, when a host callback or memory failed. The header now says `smbd_free` comes after every `smbd_wait` returns.
- CREATE with an overwriting disposition but no write access truncated a read-only file, and CREATE asking for no access opened the file for reading attributes. Both now fail with `STATUS_ACCESS_DENIED`, as on Windows (MS-SMB2 3.3.5.9).
- Running out of memory while reading the store could leak a name, and while parsing the config file could double-free a path, comment, or setting value.
- The first-run `admin` password skipped the both-passwords warning when the stored `admin` had an SMB password, and an ephemeral SMB-only `admin` hiding the stored one could get the web password while `serve` said it was stored. Now the warning prints, and a hidden `admin` gets none.
- A refused web `PUT /api/users` (an SMB password given as both text and hash) could already have created the user or cleared a password; it now checks everything first.
- `set KEY VALUE extra`, `user list extra`, and `share list extra` ignored the extra argument; they now print the synopsis and exit 2.
- Settings parsing was inconsistent: `read_only = on` worked but `encrypt = on` stopped `serve`; misspelled config settings were ignored; a hand-edited `server_name` skipped `set`'s checks; `set server_name ""` (or `workgroup`) set an empty name; and "share [x] has no path" named no line. Now booleans read the same everywhere (yes, true, on, 1, and their opposites), unknown settings are errors with their line number, every source is checked, and an empty text setting means its default.
- Changing the users file dropped its comments and blank lines, and a line starting with `;` failed to parse. Rewrites now keep comments, blank lines, and order.
- Secrets lingered: `serve` masked argv logins only after opening the store (and, for `--web-user`, hashing); the CLI's stdin buffer kept the password line; web request buffers and bodies weren't wiped; Ctrl-C at a password prompt left echo off; and session tokens and the first-run password came from a process-held RNG, the password slightly biased. Each is fixed.
- The web console's in-browser NT hasher overran its input buffer with a password over 1024 bytes before refusing it; it now checks the length first and leaves such passwords to the server.
- Turning on `signing_required` or `encrypt` didn't affect connected clients; it now drops guests on shares (signing) or every session (encryption), so each reconnects under the new setting.
- A plain CANCEL naming an unknown session could end a CHANGE_NOTIFY requested sealed, SET_INFO's payload wasn't charged credits (MS-SMB2 3.3.5.2.5), and NTLM verification left the NT hash and derived keys on the stack.
- One host could take all 1024 connections; an address may now hold at most 256.
- Failed SMB logons were answered at once, and unknown users faster than wrong passwords, so guessing was unthrottled and timing revealed user names. Unknown users now cost the same work, and a failed logon waits 500 ms.
- User and workstation names sent before signing in reached the log raw, so control characters could forge log lines; they now become `?`, and a truncated message no longer ends mid-character.
- Listing a directory reached through a symlink to the share root showed the directory above the share as `..`; it now shows the root.
- Renames and deletes raced other connections: a rename without replace could overwrite a target created after the check (now `RENAME_NOREPLACE` on Linux, `RENAME_EXCL` on macOS), a rename could act on a path another connection had just moved, a CREATE could open a file delete-on-close was about to unlink, and CHANGE_NOTIFYs on a renamed directory kept watching its old path.
- An unlock with `FAIL_IMMEDIATELY` failed with `STATUS_INVALID_PARAMETER`; the flag is now ignored, as MS-SMB2 3.3.5.14.1 allows. QUERY_DIRECTORY and path lookups leaked memory when allocation failed partway.
- CHANGE_NOTIFY now needs `FILE_LIST_DIRECTORY` (MS-SMB2 3.3.5.19), a connection may queue at most 1024, and one sent encrypted completes sealed even on a session not requiring encryption (MS-SMB2 3.3.4.1.4).
- A few half-sent requests (slowloris) could hold the web console forever; its reads and writes now time out after 30 s.
- A client could hold a connection forever without signing in, stop mid-frame, or stop reading. Now each frame before sign-in must arrive within 60 s, any frame must finish within 60 s of its length, and a write not taken within 60 s drops the connection. Signed-in clients may still idle.
- On a case-insensitive host file system (APFS by default), a change through one spelling of a directory (`FOO\x`) didn't complete a CHANGE_NOTIFY on another (`foo`), and a directory could be renamed while something beneath it was open under another spelling. Both now ignore case.
- A CHANGE_NOTIFY watcher that stopped reading froze every client changing that directory; completions for other connections' changes now go through the watcher's own sender task.
- Running out of memory while answering a CREATE or TREE_CONNECT could cause a use-after-free when the connection closed, and a TREE_CONNECT to a share whose path had become a file, or was gone, leaked memory.
- The web console took unlimited connections, ran every sign-in's 19 MiB argon2id hash at once, and slowed only the failing connection, so parallel guessing was unthrottled and a burst of sign-ins could exhaust memory. Now sign-ins run one at a time with the 750 ms failure delay shared by all, connections are capped at 64, and a refused body closes its connection unread.
- Before signing in, a client could make the server hold unlimited memory: unlimited connections, a 4 MiB buffer per pending frame, and up to 64 sessions per connection each keeping a NEGOTIATE of up to 4 MiB. Now connections are capped at 1024, frame buffers grow as data arrives, and a session keeps at most 1 KiB each of NTLM NEGOTIATE and SPNEGO mechTypes.
- `--db none --users FILE serve --web` gave an ephemeral `admin` a web password even when FILE had a web login, and reported only what the run created. A users file now counts as stored, and `--db none` with a file says the rest is in memory.
- `zsmbd web start` with no web login set an `admin` password before binding, so if the port was taken, no one saw it and the next `web start` made none. The console now binds first.
- A web console session survived a web password change made outside the console (`zsmbd user passwd --web`, a users-file edit), or the user's deletion when the CLI couldn't reach the control socket. Each request now checks the current web password.
- A DNS-rebinding page could reach a loopback web console as same-origin and try passwords. On loopback the console now answers only a `Host` of `localhost`, `127.x.x.x`, or `[::1]` (others get 421).
- Out of file descriptors, the accept loop spun a CPU and flooded the event log; it now waits 100 ms between tries.
- On Intel Macs, clients saw wrong free and total space (zsmbd read the legacy `fstatfs` layout as the 64-bit one); it now calls `fstatfs$INODE64`. Not seen on hardware.
- libsmbd: a connection adopted (`smbd_adopt_fd`) during `smbd_stop` could start after `stop` returned, so `smbd_free` freed a server still in use; they no longer race.
- `share add` of an existing name replaced that share with a writable, guest-less, comment-less one; it now refuses, as `user add` does.
- A compound's responses were buffered without limit (a chain of 4 MiB READs could hold over 100 GiB). Past the 16 MiB a frame can carry, the rest of the chain now fails with `STATUS_INSUFFICIENT_RESOURCES`.
- With settings in `--config`, a share named `global` (any case), or with a leading or trailing space, panicked zsmbd. Such names are now refused, as are share paths ending in a space and user names that start or end with a space or start with `#` or `;`, which the plain-text files would misread.
- A `--config` or `--users` file that doesn't parse crashed zsmbd with a double free instead of reporting the bad line and exiting 1.
- The web console's Read-only and Allow guests switches failed ("kick must be ...") unless the user chose to disconnect clients. The API now also takes a missing `kick` as `"none"`. Broken since 0.2.0.
- An anonymous client could pin a CPU and grow memory without limit through the `srvsvc` pipe. Its input is now parsed in one pass, and requests are refused before a bind and once 256 KiB of responses wait unread.
- A new SQLite database, holding password-equivalent NT hashes, was created with the umask's mode, usually world-readable. zsmbd now creates it with mode 0600 (its journal too) and warns when an existing one is readable by others.
- The weekly CI fuzz run hit the job's 6-hour limit and always failed; it now stops after 5 hours, passes if nothing crashed, and keeps only crashing inputs.
- QUERY_DIRECTORY now needs `FILE_LIST_DIRECTORY` on the handle (MS-SMB2 3.3.5.18).
- QUERY_INFO of the basic, all, network-open, and attribute-tag classes now needs `FILE_READ_ATTRIBUTES` (MS-SMB2 3.3.5.20.1).
- QUERY_INFO of a variable-size class (all, name, stream, volume, file system attribute) with a buffer smaller than its fixed part now fails with `STATUS_INFO_LENGTH_MISMATCH` instead of returning a truncated structure.
- A rename with a nonzero `RootDirectory` now fails with `STATUS_INVALID_PARAMETER` (MS-SMB2 3.3.5.21.1).
- On Linux, a case-only rename (`name.txt` to `NAME.TXT`) in a share on a case-insensitive file system did nothing but reported success; it now works.
- CANCEL was ignored unless signed (on signing sessions) and naming the target's session, leaving the client waiting forever for the notify's final response. As MS-SMB2 3.3.5.16 says, only a CANCEL flagged signed is verified, and the target is found on the connection. A suspect in macOS unmount hangs reported by Humboldt.
- The `QFid` create context carried the raw inode, not the listing's file ID, so with a file system mounted inside a share (a child ZFS dataset) macOS could take two files for one and drop one. It now carries the listing's ID. Reported by Humboldt.
- A rename across file systems inside a share failed with `STATUS_UNEXPECTED_IO_ERROR`; it now returns `STATUS_NOT_SAME_DEVICE`, telling clients to copy instead. Reported by Humboldt.
- In a compound, a related CLOSE after a failed request closed the handle but reported the failure, so macOS closed it again: an extra round trip on many Finder lookups. It now reports its own status, as Samba does. Found with macOS 27.2.
- A CHANGE_NOTIFY completed while its frame was still being answered could reach the client before its interim `STATUS_PENDING`; completions now wait for the frame's responses.
- `zig build test` printed expected warnings from bad-input tests under a misleading `failed command:` label; those tests now silence them.
- `zsmbt` panicked when a response never came; it now reports a failure.

## 0.2.2 (2026-11-11)

### Fixed
- A file system mounted inside a share (such as a child ZFS dataset) could be missing from macOS directory listings: 64-bit file IDs were inode numbers alone, so its root collided with its parent's. IDs on other devices than the share root's are now a hash of device and inode with the top bit set; IDs on the root's device are unchanged.

## 0.2.1 (2026-11-11)

### Added
- `zsmbt` (`zig build torture`, `test/torture`): a protocol test client for SMB 3.1.1 servers, with its own encoders and the `negotiate`, `session`, and `tcon` suites; it starts a `zsmbd` or tests one given with `--target` and `--profile`.
- `smbd.hardware_aes` and `smbd_hardware_aes()` tell an embedder whether libsmbd was built with AES instructions, and `serve` warns when zsmbd wasn't.

### Fixed
- Release archives are built for CPUs with AES instructions (`-Dcpu`): AES-NI and AVX on x86_64, the Crypto Extension on aarch64, and `apple_m1` on Apple silicon. The glibc and Intel macOS archives were built for generic CPUs, so SMB signing and encryption used software AES and ran about 15 times slower. The musl archives were built for the CI runner's own CPU.

## 0.2.0 (2026-11-10)

### Added
- Linux interoperability tests (`test/interop`): `smbclient` and the kernel CIFS client against a running server, run by the Fedora and Alpine CI jobs.
- `share readwrite --kick` and `share guest --kick` (the control socket's `share-kick`, and a `kick` field in the console's share `PUT`) drop, once, the clients still acting on the old rules after a relaxing change; the console offers it.
- A warning for each guest share while signing is required, since anonymous sessions can't sign.
- libsmbd: the SMB server as an embeddable Zig module (`smbd`), with a `Host` interface for shares, NT hashes, and logging, and `start`, `adopt`, `stop`, and `wait`. It links no SQLite. zsmbd now uses it, and its tests run in a binary of their own. Guide: [src/smb/README.md](src/smb/README.md).
- SIGTERM and SIGINT stop `serve` cleanly: SMB clients are dropped with their files closed, the web console stops, the control socket file is removed, and the exit status is 0. A second signal ends it at once.
- Release downloads: a `vX.Y.Z` tag builds, on each platform's own runner (Linux glibc 2.34+ and musl, x86_64 and aarch64; macOS 13+, Apple silicon and Intel), a `zsmbd` archive with the server and a `zsmbd-dev` archive with libsmbd and its header, and publishes them, with checksums, as a GitHub Release.
- libsmbd for C: `zig build lib` builds `libsmbd.a` and a shared library with the header [include/smbd.h](include/smbd.h) (servers, a callback host, listening and adopted sockets, stop, settings, kicks, stats, and the activity JSON), tested from C by [test/c/smoke.c](test/c/smoke.c) in `zig build test`. CI builds it on every platform.

### Fixed
- The control socket's accept thread outlived its listener, and a request arriving as the listener was freed could crash (seen in the unit tests). `Listener.stop` now cancels the loop before freeing the listener.
- `ls -l` on a Linux kernel CIFS mount failed with an I/O error: a query for extended attributes now answers "none" (`STATUS_NO_EAS_ON_FILE`) instead of an invalid-class error.
- A directory removed through the Linux kernel client could survive, and then block its parent's removal: the client's open, set-info, close compound leaked its handle when the directory was not empty. A related CLOSE after a failure now still releases the handle.

### Changed
- The specifications and their index moved to [docs/specifications/](docs/specifications/) (`REFERENCES.md` is now its [README.md](README.md)).
- AES-128-GCM and the preauth hash chain moved into [shared/crypto.zig](src/shared/crypto.zig) as thin wrappers over `std`, so every SMB primitive lives in one module.
- ARCHITECTURE.md's process overview is an SVG instead of ASCII art, and shows the control socket.

## 0.1.1 (2026-11-02)

### Fixed
- Directory entries and other UTF-16 length fields for names that are not valid UTF-8 (`wire.utf16Len` now counts what `appendUtf16` writes).
- The reply to a request the client signed is signed, even on a session that does not require signing, and so are the reply to LOGOFF on a signing session and an error reply on one.
- A session's signing mode follows what NEGOTIATE advertised, not the setting as it is at SESSION_SETUP or TREE_CONNECT.
- NEGOTIATE answers STATUS_SMB_NO_SIGNING_ALGORITHM_OVERLAP when the client's signing context omits AES-CMAC.
- Web logins for users without a web password take as long as other failures.
- Setting attributes on a handle without a file descriptor refuses a symlink, on every host alike, and works on musl hosts without /proc.
- A rejected DCE/RPC PDU is dropped instead of blocking every later write on the pipe.
- Web error bodies are complete JSON however long the message, and a rejected setting is reported by name.
- `treeConnect` no longer leaks the share name when allocation fails.

### Changed
- CI installs Zig with `mlugg/setup-zig`.
- README attributes the authorship to Claude.

## 0.1.0 (2026-10-31)

First version.

### Added
- SMB 3.1.1 only: 2.0.2, 2.1, 3.0, and 3.0.2 are not negotiated, preauthentication integrity is required, and signing is AES-CMAC.
- NEGOTIATE ([smb/handshake.zig](src/smb/handshake.zig)): the preauthentication hash (SHA-512 required), AES-128-GCM or AES-128-CCM by context, and the SMB1 upgrade through the wildcard dialect.
- SESSION_SETUP (`handshake.sessionSetup`): SPNEGO or raw NTLMSSP with NTLMv2, the per-session preauth hash, 3.1.1 key derivation, mechListMIC checks, a signed final response, anonymous sessions, `signing_required` and `encrypt` policy, and at most 64 sessions per connection; binding and reauthentication are refused.
- TREE_CONNECT: share lookup with `realpath`, synthesized `IPC$`, read-only maximal access, guest rules for anonymous sessions, and at most 256 trees per session.
- Signature verification (`conn.signatureValid`): requests on signing sessions, or flagged signed, need a valid AES-CMAC signature, compared in constant time; anonymous and unfinished sessions never verify.
- Decryption (`conn.handleFrame`): transform frames are checked, decrypted with AES-128-GCM or AES-128-CCM, and answered sealed; any failure closes the connection, and every unrelated request inside must name the transform's session.
- SMB request loop (`conn.serve`): frame reading with the 4 MiB + 64 KiB limit, compound chains (related requests inherit the session, tree, and file ID, and fail after a failed predecessor), the credit window with per-payload charges, ECHO, LOGOFF, TREE_DISCONNECT, CANCEL of pending CHANGE_NOTIFY requests, dispatch to the file commands, and a log line saying why each connection ended.
- Live activity for the admin console (`web.Live`): `GET /api/activity` lists connections with their sessions, trees, and open handles, the recent events, and counters; `POST /api/kick` drops a connection; saving settings in the web console reloads them without a restart.
- `--db none` (serve only) keeps the store in memory, as `serve` does when it is given ephemeral entries and no `--db`.
- NTLM: the AUTHENTICATE MIC is verified when the client sent one (`MsvAvFlags`), and a session key exchange needs sign or seal and a 16-byte key, as MS-NLMP 3.2.5.1.2 says.
- Control socket: `serve` listens on a Unix socket beside the store (`PATH.sock`, mode 0600, same user or root), and the CLI tells it about `share`, `user`, and `set` changes, so tightening a share or removing a user's SMB password drops the affected connections at once. `--socket PATH|none` overrides the location; the protocol is one line each way and can grow.
- `zsmbd web start [[ADDR:]PORT]` and `web stop` start and stop a running server's web console through that socket. The last web login can now be deleted or lose its password: the console stops and ends that user's sessions (CLI changes end them too).
- Web console: a Shares panel with Read-only and Allow guests switches for each share. Making a share read-only, moving or deleting it, or removing its guests disconnects the connections using it (guests only, for guests); the panel asks first. Other changes apply to new connections.
- The web console is opt-in: `serve --web [ADDR:]PORT` starts it (a bare port listens on `127.0.0.1`; there is no default port). Without it there is no HTTP listener and no first-run `admin`, and `--web-user` is refused.
- Ephemeral shares and logins for `serve`, kept in memory: `--share NAME:PATH[:OPTIONS[:TEXT]]` (PATH may be relative), `--user LOGIN:NT_HASH:WEB_HASH`, `--smb-user` and `--web-user LOGIN:PASSWORD`, and `--users -` (users-file text from stdin, replacing stored users). They hide stored entries of the same name, show as `ephemeral` in lists, and behave like stored ones in the web console (edit, delete, and with `--users -` create, in memory until exit, with a warning); the secrets in the arguments are masked with `X` in the process's argv after parsing (the login stays visible), with a warning.
- `--db PATH` has no default: it is required for any part not in a file, and `serve` given only ephemeral entries runs with an in-memory store and creates no database.
- `serve` runs the SMB listener (`--smb [ADDR:]PORT`, default `0.0.0.0:445`, or 4450 unless run as root), one thread per connection, and, with `--web [ADDR:]PORT`, the web console; it fails clearly when a port can't be bound.
- SMB file commands ([src/smb/files.zig](src/smb/files.zig)): CREATE, CLOSE, FLUSH, READ, WRITE, LOCK, IOCTL (validate negotiate, pipe transceive, server-side copy, set sparse), QUERY_DIRECTORY, CHANGE_NOTIFY, QUERY_INFO, and SET_INFO, with share modes, delete-on-close, byte-range locks, and rename.
- Connection core in [src/smb/conn.zig](src/smb/conn.zig): reference counting, the open-handle table, the CHANGE_NOTIFY queue, and signed or encrypted message writes.
- SMB building blocks: protocol constants, wire codec, MD4/RC4/AES-CCM/KDF, SPNEGO, NTLMv2 verification, share-confined file system layer, and srvsvc share enumeration.
- Users have an SMB password, a web password, both, or neither; `smb`, `web`, `both`, and `none` are display names. Users with both get password hygiene warnings, and a stronger one when the passwords match.
- Password strength is reported, not enforced (only empty passwords are refused): the CLI prints it, the web page shows a live meter, and the API warns about weak passwords.
- CLI: `user list|add|passwd [--web|--both]|nopasswd [--web|--both]|del`, `share list|add|comment|readonly|readwrite|guest|noguest|del`, `get`, `set`, `hash`, `help`, and `--version`. Passwords come from one line of stdin and aren't echoed at a terminal; a usage error prints that command's synopsis and exits with status 2, and an unknown command opens no store.
- `zsmbd hash` hashes one password from stdin without opening a store, for a users file on another machine: `hash [--web] [LOGIN]` prints the SMB (or web) hash, or with LOGIN a users-file line, and `hash --both LOGIN` a line with both hashes.
- SQLite-backed store for users, shares, and settings.
- Plain-text storage, independently for each part: `--config FILE` keeps settings and shares in an INI-style file, and `--users FILE` keeps users in a `name:nt_hash:web_hash` file (mode 0600); a blank hash disables sign-in to that service. Either, both, or neither may replace the SQLite database. The files may be edited by hand, and changes are picked up without a restart.
- Admin web server JSON API with argon2id login, session cookies, and a CSRF header guard. `PUT /api/users` takes `smb_password`, `nt_hash`, `web_password`, `no_smb_password`, and `no_web_password`, and returns `warnings`; `GET /api/users` reports `has_smb`, `has_web`, and `access`. Changing a user's web password ends their web sessions.
- Web console page with sign-in and an SMB password form that hashes the password in the browser using the server's NT hash code compiled to WebAssembly (`/nthash.wasm`), falling back to server-side hashing when WebAssembly is unavailable.
- The first-run `admin` user gets a random web password, printed once; with no database (no `--db`, or `--users -`) and no web login given, it is ephemeral and gone when `serve` exits.
- Fuzz targets for SMB file commands, NTLM, SPNEGO, DCE/RPC, UTF-16, path normalization, wildcards, the text configuration and users files, and the web cookie and query parsers, on a shared harness that also runs under `zig build test --fuzz`.
- CI workflow: Fedora and Alpine (x86_64, aarch64) and macOS builds and tests, Linux type checks, and fuzzing.
- Documentation: [README.md](README.md), [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md) (trust boundaries, guards, secrets, review checklist, known gaps), [docs/specifications/README.md](docs/specifications/README.md) (specifications, copied beside it), and the example files [examples/zsmbd.conf](examples/zsmbd.conf) and [examples/users](https://github.com/idiomatic/zsmbd/blob/v0.1.0/examples/users).
