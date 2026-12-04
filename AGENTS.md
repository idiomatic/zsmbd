# zsmbd

## Requirements
* An SMB 3.1.1 (or later) file server daemon with few options and sensible defaults.
* Hosts: recent Linux and macOS. Clients: recent Linux, Windows, and macOS.
* An embedded admin web server: settings, shares, user credentials, and live activity.
* libsmbd: the SMB server is also an embeddable Zig module (`smbd`, root [src/smbd.zig](src/smbd.zig); guide [src/smb/README.md](src/smb/README.md)), and zsmbd is its host.
* All code in Zig 0.17+; this is non-negotiable.
* Release archives run on glibc 2.34 or later, musl, and macOS 13 or later.
* Markdown code blocks are at most 60 columns wide (a Claude desktop app bug).
* Keep this file, [README.md](README.md), [ARCHITECTURE.md](ARCHITECTURE.md), [CHANGELOG.md](CHANGELOG.md), [DEVELOPMENT.md](DEVELOPMENT.md), and [SECURITY.md](SECURITY.md) current with each change.

## Build
* `zig build` makes `zsmbd`; `zig build lib` makes libsmbd for C (`libsmbd.a`, the shared library, [smbd.h](include/smbd.h)); `zig build test` runs the unit tests (zsmbd's, and libsmbd's in a binary of its own) and the C test, [test/c/smoke.c](test/c/smoke.c).
* `zig build torture` makes `zsmbt`, the protocol test client ([test/torture/](test/torture/README.md)); it imports only [smb/proto.zig](src/smb/proto.zig) and [shared/crypto.zig](src/shared/crypto.zig) (and its [shared/wire.zig](src/shared/wire.zig)), its self-tests run in `zig build test`, and `zsmbt --server zig-out/bin/zsmbd` tests a `zsmbd` of its own. `--target` requires `--profile` (zsmbd, samba, windows).
* Local configuration and users files, logs, and test shares go in `var/` (git-ignored).
* Version: semantic, in [build.zig.zon](build.zig.zon) only (code reads `build_options.version`; `zsmbd --version` prints it); releases get a [CHANGELOG.md](CHANGELOG.md) section and a `vX.Y.Z` tag.
* `zig build check -Dtarget=x86_64-linux-gnu` (and `aarch64-linux-gnu`, and in CI `x86_64-macos`) type-checks zsmbd, both test binaries, `zsmbt`, and `libsmbd.a`.
* Components ([src/](src/) folders) depend one way: main → cli → web, control, policy, smbd; web → control, policy; policy → store → shared; control → store; smbd (`smb/`) → shared only. Arrows are transitive (cli and web use store directly). `web/`, `control/`, and `policy/` never import `smb/`.
* Untrusted input and secrets are mapped in [SECURITY.md](SECURITY.md); every new parser of untrusted input gets a fuzz target ([src/shared/fuzz.zig](src/shared/fuzz.zig)) and a row there. Each fuzz target is in one test binary only: a `shared/` one goes in a file only [smbd.zig](src/smbd.zig) imports (like [shared/wire_fuzz.zig](src/shared/wire_fuzz.zig)), and zsmbd's tests don't reach `serve`, which would pull in libsmbd's.
* CI: [.github/workflows/ci.yml](.github/workflows/ci.yml) (Fedora, Alpine, macOS; type checks; fuzzing; Linux interoperability tests, [test/interop/](test/interop/README.md); `zsmbt`; a `vX.Y.Z` tag also builds, on each platform's own runner ([.github/dist.sh](.github/dist.sh)), a `zsmbd` archive (the server) and a `zsmbd-dev` archive (libsmbd and [smbd.h](include/smbd.h)) and publishes a GitHub Release with its [CHANGELOG.md](CHANGELOG.md) section and build provenance). Others' code runs pinned: actions by commit, Zig by SHA-256 ([.github/zig.sh](.github/zig.sh)), and release images by digest; the token is read-only outside the release job.
* Specifications used are copied to [docs/specifications/](docs/specifications/) and indexed in its [README.md](docs/specifications/README.md); add new ones there.
* Release builds name a CPU with hardware AES (`-Dcpu`, per target in [ci.yml](.github/workflows/ci.yml)); `serve` warns when a build has none.
* No external library: zsmbd links only libc, so a musl build is fully static.

## Decisions
* libsmbd stores nothing: its host supplies shares, NT hashes, and the log (`Host`) and pushes settings (`setConfig`); nothing in `smb/` calls `std.log`. `start`, `adopt`, `stop`, and `wait` bound its life; connections are `Io.Group` tasks, and `stop` returns once they have ended.
* libsmbd's C interface: [src/smbd_c.zig](src/smbd_c.zig) and the hand-written [include/smbd.h](include/smbd.h); opaque `smbd_server`, callbacks that copy in (`smbd_shares_add`) so no memory crosses the boundary, activity as JSON (`smbd_activity_json`, for hosts to show or forward; an accepted exception to native types), negative `SMBD_E*` codes, `malloc`ed memory, and one `std.Io.Threaded` per process (refcounted). Unstable before 1.0.
* SMB 3.1.1 or later (no older dialect); signing required by default.
* Authentication: SPNEGO with NTLMv2 only; no Kerberos.
* Anonymous sessions can't sign, so guest shares work only with `signing_required = no`; otherwise `serve` and share changes warn about each one.
* Not supported: SMB before 3.1.1, oplocks and leases, multichannel, DFS, named streams, durable handles, and Windows ACLs.
* Shares are confined to their real path: `..` and stream names are rejected, symlinks are followed only inside the share, and lookups fall back to case-insensitive matching.
* Settings (the complete list, with defaults): server_name (host name up to its first dot, upper-cased, at most 15 characters), workgroup (`WORKGROUP`), signing_required (yes), encrypt (no). Web-console changes and `set` (through the control socket) apply at once; hand edits to settings apply when `serve` restarts.
* Storage: two plain-text files, no database. Settings with shares live in `--config FILE`, users in `--users FILE`; `serve` keeps a part with no file in memory, so it ends with the run.
* Users have an SMB password, stored as its NT hash, or none, and then can't sign in. Only an empty password is refused; strength isn't rated.
* NT hashes are password-equivalent: the users file is written with mode 0600, and zsmbd warns when others can read it.
* Plain-text files: the config file is `key = value` settings, then a `[name]` share section per share with `path`, `comment`, `read_only`, and `guest_ok`; the users file is one `name:nt_hash` line per user, blank for no password (a third field, 0.3's web password hash, is read and dropped). `#` and `;` start whole-line comments, which zsmbd's edits keep. Hand edits apply without a restart (settings excepted); a file that doesn't parse is reported with its line number.
* SMB passwords enter only through the CLI (stdin) or the web console, and the server hashes them; NT hashes enter through the users file and `--users -`.
* CLI commands: `--version`, `serve`, `user` (`list`, `add`, `passwd`, `nopasswd`, `del`), `share` (`list`, `add`, `comment`, `readonly`, `readwrite`, `guest`, `noguest`, `del`), `web`, `get`, `set`, `hash [LOGIN]`, `help`; `user add` sets no password. Synopses are in [README.md](README.md).
* CLI storage flags: `--config FILE` and `--users FILE`, required by the commands that change them (`share`, `get`, and `set`; `user`; both for `web`); `--users -` (serve only) reads users-file lines from stdin. Other flags cover listen addresses, `--socket`, and `serve --share`; each new flag needs a reason.
* No secrets in argv: logins reach `serve` only through the users file or stdin.
* CLI I/O: each password is one line of stdin, unechoed at a terminal. Usage errors print that command's synopsis and exit 2; other failures exit 1. Unknown commands and `hash` open no store. `share comment SHARE ""` clears a comment. Without a running `serve` the CLI says nothing about it. `user list` and `share list` print a running `serve`'s list (its ephemeral entries marked), else the store's.
* `serve` defaults: SMB `0.0.0.0:445` for root, else `:4450`; web `127.0.0.1`, no default port.
* SIGTERM and SIGINT stop `serve` (libsmbd `stop`, then the control socket) and `web`, and exit 0; a second signal kills at once.
* Ephemeral entries: `serve --share NAME:PATH[:OPTIONS[:TEXT]]` (PATH may be relative to the starting directory and has no colon; OPTIONS from ro, rw, guest, noguest) and `--users -` (users-file lines from stdin, the only users). They live in memory, and nothing changes or deletes them (the web console answers 409, and shows their controls disabled). An ephemeral share given a stored share's name is refused, and `serve` exits 1.
* Limit: a stored entry that later takes an ephemeral entry's name, by a hand edit or the CLI (which can't see `serve`'s ephemeral entries), is left out of `serve`'s lists until it restarts; nothing checks those edits against a running `serve`.
* Share, user, and settings changes (web console or control socket) that tighten disconnect the affected connections: read-only on, guests off, a moved or deleted share, a user without an SMB password, `signing_required` on (guests on shares), or `encrypt` on (every session). Relaxing changes apply to new connections; clients reconnect to pick them up.
* libsmbd keeps its relaxing-change kicks (`reconcileShare`'s `kick`, `SMBD_KICK_*`) for embedders; zsmbd doesn't use them.
* Control socket: `serve` listens on a Unix socket (mode 0600; same user or root only) beside its first file (`FILE.sock` for `--config`, else `--users`; none for an in-memory store), for the CLI and the web console: `share NAME`, `user NAME`, `settings`, `kick ID`, `list users`, `list shares`, and `list activity`; the reply is `ok N`, `err TEXT`, or `list N` and N lines (shares and users as `share list` and `user list` print them; activity as one line of JSON). It re-reads the store and applies the rule above. `--socket PATH|none` overrides; a path over 100 bytes disables it with a warning.
* Web console: `zsmbd web [ADDR:]PORT` (a bare port is `127.0.0.1`; no default port; no TLS), a process of its own, in the foreground until SIGTERM or SIGINT. It works as the CLI does: it edits the two files and tells `serve` through the control socket, from which it also takes `serve`'s shares, users (ephemeral ones marked, and refused change with 409), and activity; with no `serve` answering, it lists the files and shows no activity.
* Web sign-in: each run makes a random 32-byte token, in a link (`http://ADDR/#token=TOKEN`) that `zsmbd web` prints to the terminal, as Jupyter does; the fragment keeps it out of request logs. The page trades it for a session cookie (HttpOnly, SameSite=Strict, 12 hours, extended on use); the token and the sessions end with the process. Every POST, PUT, and DELETE must send `X-Zsmbd: 1`; no CORS; a loopback console answers only to loopback `Host` names.
* Limit: the console manages only what is in files; a part `serve` keeps in memory (no `--config` or `--users`, or `--users -`) is out of its reach.
* Limit: whoever holds the token is the console's administrator; there are no per-person accounts or roles, which a console reachable only by the server's own user doesn't need.

## Status
* See [ARCHITECTURE.md](ARCHITECTURE.md) section 13; unbuilt plans are in [DEVELOPMENT.md](DEVELOPMENT.md), and leave it once built. macOS 27.2 and Windows 11 clients are tried by hand. Next: the browser UI.
