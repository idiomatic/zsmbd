# zsmbd

## Requirements
* **Server:** an SMB 3.1.1 (or later) file server daemon with few options and sensible defaults.
* **Platforms:** hosts: recent Linux and macOS; clients: recent Linux, Windows, and macOS.
* **Admin console:** an admin web server in the same binary (`zsmbd web`): settings, shares, user credentials, and live activity.
* **libsmbd:** the SMB server is also an embeddable Zig module (`smbd`, root [src/smbd.zig](src/smbd.zig); guide [src/smb/README.md](src/smb/README.md)), and zsmbd is its host.
* **Language:** all code in Zig 0.17+; this is non-negotiable. Builds need 0.17.1 or later (`minimum_zig_version`, CI's pin): 0.17.0's IPv6 parser refuses valid addresses (`::ffff:7f00:1`), so its console would refuse a loopback `Host`.
* **Release floors:** release archives run on glibc 2.34 or later, musl, and macOS 13 or later.
* **No external library:** zsmbd links only libc, so a musl build is fully static.
* **Code blocks:** Markdown code blocks are at most 60 columns wide (a Claude desktop app bug).
* **Docs:** keep this file, [README.md](README.md), [ARCHITECTURE.md](ARCHITECTURE.md), [CHANGELOG.md](CHANGELOG.md), [DEVELOPMENT.md](DEVELOPMENT.md), and [SECURITY.md](SECURITY.md) current with each change.

## Build
* **Steps:** `zig build` makes `zsmbd`; `zig build lib` makes libsmbd for C (`libsmbd.a`, the shared library, [smbd.h](include/smbd.h)); `zig build test` runs zsmbd's and libsmbd's unit tests (separate binaries) and the C test, [test/c/smoke.c](test/c/smoke.c).
* **Type checks:** `zig build check -Dtarget=T` (`x86_64-linux-gnu`, `aarch64-linux-gnu`, and in CI `x86_64-macos`) compiles and links, without running, `zsmbd`, the zsmbd, libsmbd, and `zsmbw` test binaries, `zsmbt`, `libsmbd.a`, and `zsmbw` for T and its four guest targets.
* **Package:** [build.zig.zon](build.zig.zon)'s `.paths` is what embedders fetch; it carries [LICENSE](LICENSE) and [CaseFolding.txt](src/shared/CaseFolding.txt), kept beside [shared/fold.zig](src/shared/fold.zig), which embeds it.
* **Version:** semantic, in [build.zig.zon](build.zig.zon) only (code reads `build_options.version`; `zsmbd --version` prints it); releases get a [CHANGELOG.md](CHANGELOG.md) section and a `vX.Y.Z` tag.
* **Hardware AES:** release builds name a CPU with hardware AES (`-Dcpu`, per target in [ci.yml](.github/workflows/ci.yml)), and `serve` warns when a build has none; x86_64 Linux also gets `-compat` archives (baseline `x86_64`, software AES), as Zig's AES needs AVX.
* **Local files:** local configuration and users files, logs, and test shares go in `var/` (git-ignored).
* **Specifications:** copied to [docs/specifications/](docs/specifications/) and indexed in its [README.md](docs/specifications/README.md), as are the code's own data files, which stay beside their code.

## Structure
* **Layering:** components ([src/](src/) folders) depend one way: main → cli → web, control, policy, smbd; web → control, policy; policy → store → shared; control → store; smbd (`smb/`) → shared only. Arrows are transitive; [serve.zig](src/serve.zig), [runas.zig](src/runas.zig), and [shutdown.zig](src/shutdown.zig) sit with cli, [smbd.zig](src/smbd.zig) and [smbd_c.zig](src/smbd_c.zig) with smbd.
* **Layering test:** [test/layering/](test/layering/layering.zig) (in `zig build test`) checks every `@import` (found by Zig's tokenizer, escapes decoded), refuses named modules but `std`, `builtin`, and `build_options`, and refuses symlinks under [src/](src/).
* **Untrusted input:** mapped, with secrets, in [SECURITY.md](SECURITY.md); each new parser of it gets a fuzz target ([src/shared/fuzz.zig](src/shared/fuzz.zig)) and a row there. A fuzz target lives in one test binary: a `shared/` one in a file only [smbd.zig](src/smbd.zig) imports (like [shared/wire_fuzz.zig](src/shared/wire_fuzz.zig)); zsmbd's tests don't reach `serve`.

## Test tools
* **zsmbt:** `zig build torture` makes the protocol test client ([test/torture/](test/torture/README.md)); it imports only [smb/proto.zig](src/smb/proto.zig), [shared/crypto.zig](src/shared/crypto.zig), and [shared/wire.zig](src/shared/wire.zig); its self-tests run in `zig build test`. `zsmbt --server zig-out/bin/zsmbd` tests a `zsmbd` of its own; `--target` requires `--profile` (zsmbd, samba, windows).
* **zsmbw:** `zig build clients` makes the client workload ([test/clients/](test/clients/README.md)) for aarch64 and x86_64 macOS and Windows guests (`zig-out/clients/TARGET/`, ReleaseSafe; libc only on macOS) and the host (`zig-out/bin/zsmbw`); it imports only `std`, and its unit tests run in `zig build test`. No shell or PowerShell scripts run in a guest.
* **zsmbw commands:** `seed RW_DIR RO_DIR` makes the fixture on the server host; `run RW_ROOT RO_ROOT` checks the guest's SMB client through file APIs (`PASS`, `FAIL`, or `SKIP` per step; exit 1 on a failure, 2 on a usage error).
* **zsmbw client:** `client HOST [--expect signed|encrypted] [--user NAME] [--port N]` (defaults signed, hal, 4450; macOS and Windows only, else a usage error) mounts `pub` and `ro` (macOS `mount_smbfs`; Windows `New-SmbMapping` through PowerShell on stdin), checks the dialect and signing or encryption, runs the OS's copy tools and the steps, and unmounts, also after a failure. The password is one line of stdin; HOST, NAME, and the password must be UTF-8 (else a usage error, or exit 1 for the password).
* **Limit:** the test password is exposed: on macOS in `mount_smbfs`'s URL argument (no other way in), on Windows in PowerShell script-block logging where a policy enables it (Base64); use test-only passwords.

## CI and releases
* **CI:** [.github/workflows/ci.yml](.github/workflows/ci.yml) runs Fedora, Alpine, and macOS builds and tests, type checks, fuzzing, Linux interoperability tests ([test/interop/](test/interop/README.md)), `zsmbt`, and a host built against this checkout fetched as a package ([test/package/](test/package/build.zig), [.github/package.sh](.github/package.sh)). Documentation-only branch pushes (`**.md`, `docs/**`) are skipped; tags and pull requests always build.
* **Pinning:** actions by commit, Zig by SHA-256 on every runner ([.github/zig.sh](.github/zig.sh) compares it and refuses a pin that isn't 64 lowercase hex digits), and every container image by digest; no checkout keeps credentials, and the token is read-only outside the release job.
* **Releases:** a `vX.Y.Z` tag builds, on each platform's own runner ([.github/dist.sh](.github/dist.sh)), a `zsmbd` archive (the server) and a `zsmbd-dev` archive (libsmbd and [smbd.h](include/smbd.h)), and publishes a GitHub Release with its [CHANGELOG.md](CHANGELOG.md) section and build provenance.
* **Release gate:** a `tag` job first refuses a tag not on `main` (`refs/remotes/origin/main`), not naming [build.zig.zon](build.zig.zon)'s version, or without a [CHANGELOG.md](CHANGELOG.md) section, so nothing builds or is attested. The release job takes only the eight dist artifacts, exactly two archives each (16), before attesting them; `SHA256SUMS` isn't attested.

## libsmbd
* **Stores nothing:** its host supplies shares, NT hashes, and the log (`Host`) and pushes settings (`setConfig`); nothing in `smb/` calls `std.log`. `start`, `adopt`, `stop`, and `wait` bound its life; `stop` returns once every connection (an `Io.Group` task) has ended.
* **C interface:** [src/smbd_c.zig](src/smbd_c.zig) and the hand-written [include/smbd.h](include/smbd.h): an opaque `smbd_server`; callbacks that copy in (`smbd_shares_add`), so no memory crosses the boundary; activity as JSON (`smbd_activity_json`, an accepted exception to native types); negative `SMBD_E*` codes (`smbd_set_config` returns the connections it dropped); event kinds to the `log` callback as strings (`smb`, `auth`, `tree`, `share`, `user`; Zig hosts get `smbd.EventKind`); `malloc`ed memory; one refcounted `std.Io.Threaded` per process. Unstable before 1.0.
* **Relaxing kicks:** libsmbd keeps relaxing-change kicks (`reconcileShare`'s `kick`, `SMBD_KICK_*`) for embedders; zsmbd doesn't use them.

## Protocol
* **Dialect:** SMB 3.1.1 or later only; signing required by default.
* **Signing:** AES-GMAC when the client's SIGNING_CAPABILITIES context (MS-SMB2 2.2.3.1.7) lists it before AES-CMAC, else AES-CMAC (also without the context); a list with neither gets `STATUS_SMB_NO_SIGNING_ALGORITHM_OVERLAP`; no HMAC-SHA256. Interim responses go unsigned (MS-SMB2 3.3.4.2), which also keeps a GMAC nonce from repeating.
* **Authentication:** SPNEGO with NTLMv2 only; no Kerberos.
* **Guests:** anonymous sessions can't sign, so guest shares work only with `signing_required = no`; otherwise `serve` and share changes warn about each one.
* **Not supported:** SMB before 3.1.1, oplocks and leases, multichannel, DFS, named streams, durable handles, and Windows ACLs.
* **Limit:** a CANCEL is verified only when flagged signed (MS-SMB2 3.3.5.16), so an on-path attacker can end a pending CHANGE_NOTIFY, forcing a re-list; refusing unsigned ones left clients waiting forever.

## Resource limits
* **Connections:** at most 1,024, and 256 per IPv4 address or IPv6 /64; one that hasn't signed in (or, anonymously, reached a share other than IPC$) within 60 s of accept is dropped.
* **Opens:** file and directory opens at most a quarter of the soft `RLIMIT_NOFILE` per connection (16 to 16,384), and server-wide that limit less one per allowed connection and 64 more (at least a quarter); 16 pipe opens per connection. libsmbd never changes `RLIMIT_NOFILE`; `serve` raises its soft limit to the hard one (on macOS, at most `kern.maxfilesperproc`).
* **Requests:** 64 lock elements per LOCK, 1,024 locks per open, and 4,096 per file (LOCK needs read or write data access); 16 MiB of copy-chunk requests per frame; the activity view's session and tree rows at most 256 KiB (`truncated`, `sessions_omitted`, `trees_omitted` say what was left out). Past a limit, `STATUS_INSUFFICIENT_RESOURCES`.
* **Frames:** once a frame's first byte arrives, or its write begins, it must finish within 60 s plus its size at 16 KiB/s, else the connection is dropped; idle time between frames isn't limited.
* **Logons:** proofs are checked at most one per 500 ms per host (IPv4 address or IPv6 /64), across its connections: a failure is answered at its turn, a success takes no turn, and one whose turn would come after the sign-in deadline isn't checked, its connection dropped unanswered at the deadline.
* **Write watchdog:** a socket write over 2 KiB (an SMB frame, a console response, a control reply) is cut off at its timeout, failing even if it completes as the watchdog fires; without a task to spare, it goes unwatched. A connection's first failed SMB write is logged, with its cause; later ones on it (notifies completed at stop) aren't.
* **Limit:** failed logons are paced per host, so a host flooding failures delays a real user's behind the same NAT; pacing per user would let one guess at every user's password at once.
* **Limit:** with Linux's 1,048,576 descriptors, the server-wide cap bounds descriptors more than memory: about a million opens at a few hundred bytes each.
* **Limit:** on Linux, while all of TCP is short of memory (`tcp_mem`), a write of up to 2 KiB can block past its deadline; watching every write would cost each small reply a task hand-off.

## Files
* **Confinement:** each share is confined to its real path: `..` and stream names are refused, symlinks are followed only inside the share (at most 40, by zsmbd, never the kernel), and every operation walks its path a component at a time through descriptors, beneath the share root's descriptor held from TREE_CONNECT (one per directory, counted against the server-wide opens).
* **Names:** lookups fall back to Unicode simple case folding (statuses C and S); a macOS volume answers first with its own matching. On macOS, host paths use the names stored on disk, so a file reached by any spelling has one host path.
* **Opens:** each acts on its own name in its own share: deleting or renaming a symlink acts on the link, as Windows and Samba do, and a hard link reached through two shares changes only through the share it was opened in. A rename gives every handle of the name its new name, in any spelling the file system folds together.
* **Share roots:** resolved at each TREE_CONNECT as realpath(3) does (relative paths from the current directory), following a symlink only where trusted ([shared/trust.zig](src/shared/trust.zig)): its directory belongs to root or the server's effective user, no group or others can write it, and it isn't at or beneath another share's root. Otherwise the share is unavailable (`STATUS_BAD_NETWORK_NAME`, logged).
* **Hard links as root:** while running as root, opening a file (not a directory) with more than one hard link is refused (`STATUS_ACCESS_DENIED`), checked on the opened descriptor before anything acts on it; a local user may have linked in any file on the volume. `serve --user NAME` serves them.
* **Races:** a final name swapped for a FIFO, a device, or another kind than planned is refused; a rename walks again when another rename came between its walk and the server lock (up to 8 times, then `STATUS_ACCESS_DENIED`).
* **Deletes:** the read-only attribute refuses delete-on-close and FileDispositionInformation; FileDispositionInformationEx with `FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE` (MS-FSCC 2.4.11.2) deletes anyway.
* **Limit:** as root, files hard-linked within a share (backups, `git clone --local`) can't be opened either, though they are listed; run `serve --user NAME`.
* **Limit:** a share's path, or a store file's, through a symlink in a directory another user owns or can write (`/tmp`, a user's home under a root `serve`) is refused; give the real path. On macOS, an ACL letting others write a directory isn't seen, so a link there counts as trusted.
* **Limit:** an open's descriptor follows its file if a local user moves it out of the share; an absolute link target must spell the share's root canonically; and file system calls bypass `std.Io` (it lacks device numbers, birth times, allocated sizes, `statvfs`, and `pathconf`), so they can't be canceled.
* **Limit:** a share root moved or replaced while trees are connected keeps serving those trees from the directory they connected to, while their opens' saved paths are re-walked at the old path; clients see the change on reconnecting.
* **Limit:** in a Linux casefolding directory (`chattr +F`), a name found in another case keeps the client's spelling, so path checks can miss an open made through another spelling.
* **Limit:** the server lock still covers a walk from `/` when a pending delete's name changed since the close's walk, and a Linux casefolding rename check; on a hung file system, one call under the lock stalls every connection.
* **Limit:** an open through a symlink shares its target's state, so a pending delete of the link makes opens of the target answer `STATUS_DELETE_PENDING` until the link's last handle closes, and a delete of the target meanwhile replaces the link's (one name stays).
* **Limit:** pending deletes still run when a tightening change drops their connection, as Windows deletes at handle close: the client asked while it had the right.
* **Limit:** on macOS, a share in a folder privacy protection guards (Desktop, Documents, Downloads, removable and network volumes) makes the system ask on the server's screen before zsmbd may read it, and the client waits until someone answers; that's the OS's rule, and Full Disk Access lifts it.
* **Limit:** names Windows's upcase table tells apart may fold equal here (the Kelvin sign and `k`, `ẞ` and `ß`, letters beyond the BMP).
* **Limit:** a rename through a path no other handle shares (a bind mount, or a share whose root doesn't hold the new name) leaves those handles on the old name; their descriptors work, but a pending delete or descriptor-less attribute change fails as not found.

## Store
* **Storage:** two plain-text files, no database: settings and shares in `--config FILE`, users in `--users FILE`; `serve` keeps a part with no file in memory, for the run only.
* **Settings:** the complete list, with defaults: server_name (host name up to its first dot, upper-cased, at most 15 characters), workgroup (`WORKGROUP`), signing_required (yes), encrypt (no). Booleans are written `yes` or `no` (true/false, on/off, and 1/0 are read too). Console changes and `set` apply at once.
* **Config file:** `key = value` settings, then a `[name]` section per share with `path`, `comment`, `read_only`, and `guest_ok`.
* **Users file:** one `name:nt_hash` line per user, blank for no password (a third field, 0.3's web password hash, is read and dropped). `#` and `;` start whole-line comments in both files, which edits keep.
* **Users:** an SMB password, stored as its NT hash, or none, and then no sign-in. Only an empty password is refused. NT hashes are password-equivalent: the users file is written 0600, and zsmbd warns when group or others can read it.
* **Share names:** names equal under Unicode simple case folding are one share's: the config file, `share add`, and `serve --share` refuse a second. TREE_CONNECT takes the share spelled as asked, else one that folds equal.
* **Hand edits:** apply without a restart (settings when `serve` next restarts or reloads them, after a `set` or console change), checked by the CLI's rules (names, comments, absolute paths, no control characters); a failing file is reported as `file:line`; a share's directory may be missing.
* **Reads:** walk the path as writes do, open only a regular file without waiting (a FIFO is refused), and, in a directory whose links aren't trusted, refuse a file with another hard link.
* **Writes:** replace the file atomically, synced, then its directory synced (a failed sync is an error, unless the file system refuses directory syncs), after walking from `/` and keeping a symlink only where trusted (by the writer's effective user; a link elsewhere, to a missing file, or past 40 is refused). A file replaced or changed since it was read (inode, size, or modification time) is refused: try again. A users file is built in one buffer sized up front, so no unwiped copy is left.
* **Modes and owners:** an edit keeps the file's mode (the users file at most 0600) and, in a directory whose links aren't trusted, clears group and others' write; new files are 0600 (users) and 0644 (config); only a write makes a missing directory. As root, a file in a root-owned directory no group or others can write keeps its owner (new files are root's); elsewhere it gets the directory's owner and group, so `serve --user NAME`'s files stay NAME's.
* **Limit:** in a root-owned, group-writable directory (`root:GROUP 2770`), a root edit leaves the users file `root:GROUP` 0600, which `serve --user NAME` can't read, so its next start exits 1; give NAME the directory.

## CLI
* **Commands:** `--version`, `--help` (the full usage, as `help` prints), `serve`, `user` (`list`, `add`, `passwd`, `nopasswd`, `del`), `share` (`list`, `add`, `comment`, `readonly`, `readwrite`, `guest`, `noguest`, `del`), `web`, `get`, `set`, `hash [LOGIN]`, `help`; `user add` sets no password. Synopses are in [README.md](README.md).
* **Storage flags:** `--config FILE` and `--users FILE`, required by the commands that change them (`share`, `get`, `set`: config; `user`: users; `web`: both); `--users -` (serve only) reads users-file lines from stdin, at most 1 MiB. Other flags: listen addresses, `--socket`, `serve --share`, and `serve --user`; each new flag needs a reason.
* **Secrets:** never in argv. SMB passwords enter only through the CLI (one line of stdin, unechoed at a terminal) or the console, and are hashed; NT hashes enter only through the users file and `--users -`.
* **Exit codes:** usage errors (an unknown verb, a listen host that isn't an IP address) print that command's synopsis and exit 2; other failures exit 1.
* **Behavior:** unknown commands and `hash` open no store; `share comment SHARE ""` clears a comment; without a running `serve` the CLI says nothing about it; `user list` and `share list` print a running `serve`'s list (ephemeral entries marked), else the store's.

## serve
* **Defaults:** SMB `0.0.0.0:445` for root, else `:4450`.
* **Ephemeral entries:** `serve --share NAME:PATH[:OPTIONS[:TEXT]]` (PATH may be relative and has no colon; OPTIONS from ro, rw, guest, noguest) and `--users -` (then the only users) live in memory; nothing changes or deletes them (the console answers 409 and disables their controls). One given a stored share's name is refused, and `serve` exits 1.
* **Privileges:** as root, `serve --user NAME` raises `RLIMIT_NOFILE`, binds SMB, makes the control socket and gives it to NAME (never through a path NAME could redirect; if a step fails there is no socket and `serve` warns), then calls `initgroups`, `setgid`, and `setuid` and verifies them (real and effective IDs NAME's; `setuid(0)` fails) before handling any request. NAME must be able to read `--config` and `--users` (else exit 1); `--users -` is read before the drop.
* **--user NAME:** a user name; one with `:` is a usage error with a hint; naming yourself is a no-op; naming another user without root exits 1. A root `serve` without `--user` warns once.
* **Signals:** SIGTERM and SIGINT stop `serve` (libsmbd `stop`, then the control socket) and `web`, exiting 0; a second signal kills at once.
* **Tightening changes:** share, user, and settings changes that tighten disconnect the affected connections: read-only on, guests off, a moved or deleted share, a user without an SMB password or with a changed one (an overlapping logon checks the hash again), `signing_required` on (connections whose NEGOTIATE didn't require signing), or `encrypt` on (every session). Relaxing changes apply to new connections.
* **Limit:** when NAME can't write the socket's directory, the socket stays behind at stop and the next start replaces it; on musl, NAME comes from `/etc/passwd` and `/etc/group` only (no NSS).
* **Limit:** a stored entry that later takes an ephemeral entry's name (a hand edit, or the CLI, which can't see ephemeral entries) is left out of `serve`'s lists until it restarts.

## Control socket
* **Where:** a Unix socket beside `serve`'s first file (`FILE.sock` for `--config`, else `--users`; none for an in-memory store); `--socket PATH|none` overrides; a path over 100 bytes disables it with a warning.
* **Trust:** mode 0600; `serve` answers only its own user or root. A client trusts a socket bound by itself or root (so `serve --user`'s); a root client also one bound by the socket file's owner when every directory up to `/` belongs to root or that owner and no group or others can write it.
* **Requests:** one line: `share NAME`, `user NAME`, `settings`, `kick ID`, `list users`, `list shares`, `list activity`, or `list sources` (`config` and `users`: a canonical absolute path, `memory`, or, for users, `stdin`). A change re-reads the store and applies the tightening rule. Each read and write gives up after 2 s at both ends.
* **Replies:** `ok N` (for `settings`, the connections a tightened setting dropped); `err TEXT` (a refusal, or a change or list `serve` couldn't make: `it can't read its files: PROBLEM`, or `; its log says why`, `out of memory`, or an error name); or `list N` and N lines (shares and users as `share list` and `user list` print them; activity as one line of JSON).
* **Clients:** escape a reply's control characters (C0, DEL, C1) and non-UTF-8 bytes as `\xNN`, refuse list lines with control characters, and print lists re-formatted from parsed lines; an `err` is reported as `serve`'s answer ("couldn't list"), apart from failing to ask ("couldn't be asked"). After an `err` to a change, the CLI warns that it is saved but not applied (still exit 0), and the console answers with a `warning`.
* **Changes reach `serve`:** before each change, the CLI and the console ask a running `serve` for its sources and refuse a change to a file it doesn't read (CLI exit 1, console 409), or when it can't be asked properly (exit 1, or 502; `--socket none` skips asking); with no `serve` answering, or permission denied, the change goes ahead.

## Web console
* **Process:** `zsmbd web [ADDR:]PORT` (a bare port is `127.0.0.1`; no default port; no TLS) runs in the foreground until SIGTERM or SIGINT. Like the CLI, it edits the two files and tells `serve` through the control socket, from which it takes shares, users (ephemeral ones marked), and activity; with no `serve`, it lists the files and shows no activity.
* **API:** PUT `/api/settings` (every key in one rewrite: all or none) and PUT and DELETE `/api/shares` and `/api/users` answer `{"ok":true,"disconnected":N}`, plus `"warning":"TEXT"` when a running `serve` didn't apply the change or wasn't told, which the page shows. POST `/api/kick` answers 404 for no such connection and 503 when no `serve` runs.
* **Errors:** a JSON `{"error"}`: 404 not found, 409 for ephemeral entries or a `serve` reading other files, 500 for a store error (with file and line) or out of memory, 502 when `serve` can't be asked or sends an unreadable list. With a control path set, nothing is written unless `serve`'s lists came back or no `serve` answers.
* **Limits:** 30 s for each request to arrive and each response write; at most 64 console connections, 16 per host. The page's CSP admits only its own script, by a SHA-256 computed at build time.
* **Sign-in:** each run makes a random 32-byte token in a link (`http://ADDR/#token=TOKEN`) printed to the terminal, as Jupyter does. The page trades it for a session token kept in `sessionStorage` and sent as `Authorization: Bearer SESSION`; no cookies. A session lasts 12 hours, extended on use; token and sessions end with the process; a 401 signs the page out, saying the session ended.
* **Requests:** every POST, PUT, and DELETE must send `X-Zsmbd: 1`; no CORS; a loopback console (127/8, `::1`, IPv4-mapped 127/8) answers only to loopback `Host` names.
* **Limit:** the console manages only files; a part `serve` keeps in memory is out of reach, and changes to it are refused.
* **Limit:** the per-host cap does nothing on loopback: a local user can hold all 64 connections, reconnecting at least every 30 s.
* **Limit:** whoever holds the token is the administrator; no per-person accounts or roles.

## Status
* **Status:** see [ARCHITECTURE.md](ARCHITECTURE.md) section 13; unbuilt plans are in [DEVELOPMENT.md](DEVELOPMENT.md) until built. macOS 27.2 and Windows 11 clients are checked in VMs with `zsmbw` ([test/clients/](test/clients/README.md)), and Finder and Explorer by hand. Next: the browser UI.
