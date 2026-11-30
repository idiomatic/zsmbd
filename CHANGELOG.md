# Changelog

All notable changes to zsmbd. Versions follow [Semantic Versioning](https://semver.org/);
the version lives in [build.zig.zon](build.zig.zon), and each release is tagged `vX.Y.Z`.

## Unreleased

### Added
- `user list` and `share list` show a running `serve`'s ephemeral users and shares (marked `ephemeral`, hiding the stored entries they shadow), through the control socket's new `list users` and `list shares`. Before, the CLI never saw them, and its `ephemeral` mark never printed.
- `zsmbt` suites `create`, `readwrite`, `dir`, `info`, `rename`, and `lock`.
- `zsmbt` suite `notify`: CHANGE_NOTIFY and CANCEL, checking that each pending notify gets exactly one final response.
- `zsmbt` suite `copychunk`: server-side copies, including between two shares of one session, and `--share2`, the second share those tests need (`--server` makes one).

### Changed
- `serve --web` on an address other than loopback warns that the console is plain HTTP.
- CI runs others' code pinned: GitHub actions by commit (at their current majors, which run on Node.js 24), Zig in the Linux containers by SHA-256, and the release build images by digest; its token is read-only except where the release is published. Release archives get a build provenance attestation (`gh attestation verify`).
- The web console's WebAssembly NT hasher is built ReleaseSafe (stripped, 11 KB instead of 6 KB), so a failed safety check traps instead of being undefined behavior; the page then drops it and has the server hash the password.

### Fixed
- Documentation: every file mention is a link, ARCHITECTURE.md describes what exists (plans moved to DEVELOPMENT.md), AGENTS.md states the dependency rule as transitive and lists the release floors, SECURITY.md's tables are in order, and the specification index collects MS-FSA, FIPS 180-4, and FIPS 197, links the PHC string format, and gives each document's source.
- Documentation that contradicted the code: `set` takes effect at once on a running `serve` (not at restart), `--users -` users can be changed in the web console (not read-only), README examples lacked `--db` or quoting, the help marked two of the four ephemeral flags, and the 0.2.1 note gave the software-AES slowdown as 25 times (it is about 15).
- Listing a directory leaked a name when memory ran out partway. Found by a new test that runs QUERY_DIRECTORY out of memory at every allocation; new tests also drive the web API over a socket and connect to a share whose path is a file.
- `zsmbt`: `dir.entry-fields` passed on an empty listing; a `-f` pattern matching no test reported success; `--server` started `zsmbd` on a random port and took any listener there for it; and five tests cited the wrong MS-FSCC sections. Now the listing must hold every expected entry, an unmatched pattern exits 2, `--server` reads the port `zsmbd` picked from its log (`serve` now logs the address it bound), and the citations are right. The C smoke test checks that the log callback is called.
- libsmbd: `smbd_share_changed` and `smbd_user_changed` returned 0 when a host callback or memory failed, though the header promised a negative error; they return `SMBD_EFAIL` or `SMBD_ENOMEM` now. The header now says that `smbd_free` comes after every `smbd_wait` has returned.
- CREATE with an overwriting disposition truncated a file with the read-only attribute when it asked for no write access (and `serve` as root could), and CREATE asking for no access at all opened the file for reading attributes. Both are refused with `STATUS_ACCESS_DENIED` now, as Windows does (MS-SMB2 3.3.5.9).
- Running out of memory while reading the store could leak a copied name, and while parsing the config file could leave a freed path, comment, or setting value behind to be freed again.
- The first-run `admin` password skipped the both-passwords warning when the stored `admin` already had an SMB password, and an ephemeral SMB-only `admin` (hiding the stored one) could get the web password while `serve` said it was stored. The warning is printed now, and a hidden `admin` gets none, as in memory.
- A web `PUT /api/users` that was refused (an SMB password given both as text and as a hash) could already have created the user or cleared a password. Everything it can refuse is now checked before the first change.
- `set KEY VALUE extra`, `user list extra`, and `share list extra` ignored the extra argument; like other usage errors, they now print the synopsis and exit 2.
- Settings parsing disagreed with itself: `read_only = on` worked but `encrypt = on` stopped `serve`; a misspelled setting in the config file was silently ignored; a hand-edited `server_name` skipped the checks `set` makes; `set server_name ""` (or `workgroup`) set an empty name instead of the default; and "share [x] has no path" named no line. Booleans now read one way everywhere (yes, true, on, 1, and their opposites), unknown settings are errors with their line number, settings from any source are checked, and an empty text setting means its default.
- The users file lost its comments and blank lines whenever zsmbd changed it, and a line starting with `;` made it fail to parse, though both were documented as kept comments. Rewrites now keep the file's comments, blank lines, and order, changing users' lines in place.
- Secrets lingered or leaked a little longer than needed: `serve` masked logins in argv only after opening the store (and, for `--web-user`, after hashing); the CLI's password line stayed in its stdin buffer; web request buffers and bodies weren't wiped; Ctrl-C at a password prompt left the terminal not echoing; and session tokens and the first-run password came from a process-held RNG, the password slightly biased. Each is fixed.
- The web console's in-browser NT hasher copied a password over 1024 bytes past its input buffer, into the rest of the WebAssembly module's memory, before refusing it. It now checks the length first and leaves such a password to the server.
- Turning on `signing_required` or `encrypt` left existing clients as they were: guests kept their shares, and unencrypted sessions kept working, until they reconnected. Now the change drops them (guests on shares for signing, every session for encryption), so each reconnects under the new setting.
- A plain CANCEL naming an unknown session could end a CHANGE_NOTIFY requested sealed, SET_INFO's payload wasn't charged credits (MS-SMB2 3.3.5.2.5), and NTLM verification left the NT hash and its derived keys on the stack.
- One host could take all 1024 connections. A single address may now hold at most 256.
- A failed SMB logon was answered at once, and an unknown user faster than a wrong password, so guessing was unthrottled and timing told which user names exist. An unknown user now costs the same HMAC work, and a failed logon waits 500 ms before its answer.
- The user and workstation names a client sends before signing in reached the log raw, so newlines or terminal escapes in them could forge log lines. Control characters in SMB events now become `?`, and a message cut at the event's length no longer ends mid-character.
- Listing a directory reached through a symlink to the share root showed, as its `..`, the directory above the share. It now shows the root itself.
- Renames and deletes raced other connections: a rename without replace could overwrite a target created after the check (it now uses `RENAME_NOREPLACE` on Linux and `RENAME_EXCL` on macOS), a rename could act on a path another connection had just moved, delete-on-close unlinked after releasing the lock so a CREATE in between opened a file about to vanish, and CHANGE_NOTIFYs pending on a renamed directory kept watching its old path.
- An unlock that also set `FAIL_IMMEDIATELY` was refused with `STATUS_INVALID_PARAMETER`; MS-SMB2 3.3.5.14.1 lets the server ignore that flag, and now it does. QUERY_DIRECTORY and path lookups leaked memory when allocation failed partway.
- CHANGE_NOTIFY worked through a directory handle without `FILE_LIST_DIRECTORY` (MS-SMB2 3.3.5.19 refuses it), a connection could queue any number of them, and one sent encrypted on a session that didn't require encryption completed unsealed (MS-SMB2 3.3.4.1.4). Now it needs list access, a connection holds at most 1024, and the completion is sealed like its request.
- The web console waited forever for a request to finish, so a few connections that sent half a request each (slowloris) could hold it. Every console read and write now gives up after 30 s.
- A client could hold a connection forever without signing in, stop halfway through a frame, or stop reading so that writes to it blocked. Before signing in, each frame must now arrive within 60 s; any frame must be finished within 60 s of its length; and a write not taken within 60 s drops the connection. Signed-in clients may still idle indefinitely.
- On a case-insensitive host file system (APFS by default), a change made through one spelling of a directory (`FOO\x`) didn't complete a CHANGE_NOTIFY on another (`foo`), and a directory could be renamed while something beneath it was open under another spelling. Both now ignore case.
- A client watching a directory (CHANGE_NOTIFY) that stopped reading its socket froze every other client that changed that directory: the changer's own thread wrote the completion, and blocked. Completions caused by another connection now go to a sender task of the watcher's own.
- Running out of memory while answering a CREATE (of a file or the `srvsvc` pipe) or a TREE_CONNECT, after the handle or tree was registered, freed it while the connection's tables still held it, a use-after-free when the connection closed. A TREE_CONNECT to a share whose path had become a file, or was gone, leaked the resolved path.
- The web console took any number of connections, each a thread, ran every sign-in's argon2id hash (19 MiB) at once, and slowed only the connection that failed, so parallel guessing was unthrottled and a burst of sign-ins could exhaust memory. Sign-ins now run one at a time with the 750 ms failure delay held across all of them, connections are capped at 64, and a refused body closes its connection instead of being read in full.
- Before signing in, a client could make the server hold memory without limit: any number of connections, a 4 MiB frame buffer for a frame that never arrived, and up to 64 in-progress sessions per connection each keeping a NEGOTIATE of up to 4 MiB. Connections are now capped at 1024, frame buffers grow as data arrives, and the NTLM NEGOTIATE and SPNEGO mechTypes a session keeps are capped at 1 KiB each.
- `--db none --users FILE serve --web` gave an ephemeral `admin` a web password even when FILE already had a web login, and said that only what the run created existed. A users file counts as stored now, and `--db none` with a file says the rest is in memory.
- `zsmbd web start` with no web login gave `admin` a password before binding, so when the port was taken, the password was shown to no one and the next `web start` made none. The console now binds first.
- A web console session outlived a web password change made outside the console (`zsmbd user passwd --web`, a hand edit of the users file), and outlived deleting the user when the CLI couldn't reach the control socket. Each request now checks the user's current web password, so such a change signs them out.
- A web page whose name was made to resolve to 127.0.0.1 (DNS rebinding) could reach a loopback web console as same-origin and try passwords. On a loopback address the console now answers only requests whose `Host` is `localhost`, a `127.x.x.x` address, or `[::1]`, and others get 421.
- Out of file descriptors, the accept loop retried at once forever, spinning a CPU and flooding the event log. It now waits 100 ms between tries.
- On Intel Macs, zsmbd called the legacy `fstatfs`, which fills a 32-bit layout that zsmbd read as the 64-bit one, so clients saw wrong free and total space. It now calls `fstatfs$INODE64`. Found by review; not seen on hardware.
- libsmbd: a connection adopted (`smbd_adopt_fd`) while another thread called `smbd_stop` could start its task after `stop` returned, so `smbd_free` freed a server still in use. Registering and starting the task now happen under one lock.
- `share add` of a name that already exists quietly replaced that share, making it writable, closed to guests, and without its comment. It now refuses, as `user add` does.
- A compound's responses were buffered without limit: a frame of related 4 MiB READs could make the server hold over 100 GiB before failing to send it. Once the responses near the 16 MiB a frame can carry, the rest of the chain now fails with `STATUS_INSUFFICIENT_RESOURCES`.
- With settings in `--config`, adding a share named `global` (any case), or with a leading or trailing space, panicked zsmbd, from the CLI or any web login. Such share names are refused now, as are share paths ending in a space and user names that start or end with a space or start with `#` or `;`: the plain-text files would read each back as another name, or as a comment.
- A `--config` or `--users` file that doesn't parse crashed zsmbd at startup with a double free (undefined behavior in release builds) instead of reporting the bad line and exiting 1.
- The web console's Read-only and Allow guests switches always failed ("kick must be ...") unless the user agreed to disconnect clients: the page sent `kick: ""`, which the API refused. The page now sends `"none"`, and the API takes a missing `kick` as `"none"` too. Broken since 0.2.0.
- An anonymous client could pin a CPU and grow memory without limit through the `srvsvc` pipe: each PDU was removed from the front of the input (copying the rest), and every response was queued with no cap, so 4 MiB of 16-byte PDUs cost about 5×10¹¹ bytes of copying. The input is now parsed in one pass, requests are refused before a bind and once 256 KiB of responses wait unread.
- A new SQLite database, which holds NT hashes (password-equivalent), was created with the umask's mode, usually readable by every local user. zsmbd now creates it with mode 0600 (SQLite gives its journal the same mode) and warns when an existing one is readable by others, as it does for the users file.
- The weekly CI fuzz run (`--fuzz=20M`, about 20 hours) ran into the job's 6-hour limit and failed every time; it now stops after 5 hours and passes if nothing crashed, and a failure keeps only the crashing inputs, not the whole corpus.
- QUERY_DIRECTORY lists a directory only through a handle opened with `FILE_LIST_DIRECTORY` (MS-SMB2 3.3.5.18); it used to list through any directory handle, even one opened only to read attributes. Found by `zsmbt`.
- QUERY_INFO of the basic, all, network-open, and attribute-tag classes needs `FILE_READ_ATTRIBUTES` on the handle (MS-SMB2 3.3.5.20.1). Found by `zsmbt`.
- QUERY_INFO of a variable-size class (all, name, stream, volume, file system attribute) with a buffer smaller than its fixed part fails with `STATUS_INFO_LENGTH_MISMATCH` instead of returning a truncated structure. Found by `zsmbt`.
- A rename with a nonzero `RootDirectory` fails with `STATUS_INVALID_PARAMETER` instead of ignoring it (MS-SMB2 3.3.5.21.1). Found by `zsmbt`.
- A case-only rename (`name.txt` to `NAME.TXT`) on Linux, of a share on a case-insensitive file system, reported success and changed nothing; it now goes through a temporary name. Found by `zsmbt`.
- CANCEL was ignored unless signed when the session signs, and unless it named the target's session; MS-SMB2 3.3.5.16 verifies only a CANCEL flagged signed and finds the target on the connection. A client whose CANCEL was ignored waited forever for the notify's final response, a suspect in macOS unmount hangs reported by Humboldt.
- The `QFid` create context carried the raw inode, not the file ID of directory listings, so on a file system mounted inside a share (a child ZFS dataset) macOS could take two files for one and drop one. It now carries the same ID, with the share root's device as its volume ID. Reported by Humboldt.
- A rename across file systems inside a share failed with `STATUS_UNEXPECTED_IO_ERROR` (an I/O error on the Mac); it is now `STATUS_NOT_SAME_DEVICE`, which tells clients to copy instead. Reported by Humboldt.
- A related CLOSE after a failed request in a compound (a name probe answered `STATUS_NO_SUCH_FILE`, a refused delete) closed the handle but reported the failure, so macOS closed it again and got `STATUS_FILE_CLOSED`: an extra round trip on each of the many lookups Finder makes. It now reports its own status, as Samba does. Found with macOS 27.2.
- A CHANGE_NOTIFY completed while its frame was still being answered (by a later request in the same compound, or by another connection's change) could reach the client before its interim `STATUS_PENDING`. Completions now wait until the frame's responses are written.
- `zig build test` printed the warnings that tests of bad input expect, under the build runner's misleading `failed command:` label, though every test passed; those tests now silence them.
- `zsmbt` panicked instead of failing when a response never came: its socket timeout made reads fail with `EAGAIN`, which Debug builds treat as a bug. Reads now wait with `poll`.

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
- Documentation: [README.md](README.md), [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md) (trust boundaries, guards, secrets, review checklist, known gaps), [docs/specifications/README.md](docs/specifications/README.md) (specifications, copied beside it), and the example files [examples/zsmbd.conf](examples/zsmbd.conf) and [examples/users](examples/users).
