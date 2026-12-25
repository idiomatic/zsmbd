# zsmbd reference

What zsmbd does, completely: its scope, protocol, limits, files, store, command line, control socket, and web console, with exact values, decisions, and accepted weaknesses as `Limit:` lines. [README.md](../README.md) is the guide, with examples and the commands' synopses; [ARCHITECTURE.md](../ARCHITECTURE.md) holds the mechanisms, cited here by section (§); [SECURITY.md](../SECURITY.md) the trust boundaries and secrets; and [libsmbd's guide](../src/smb/README.md) the library.

## Scope
* **Server:** an SMB 3.1.1 (or later) file server daemon with few options and sensible defaults.
* **Platforms:** hosts: recent Linux and macOS; clients: recent Linux, Windows, and macOS.
* **Admin console:** an admin web server in the same binary (`zsmbd web`): settings, shares, user credentials, and live activity.
* **libsmbd:** the SMB server is also an embeddable Zig module (`smbd`, root [src/smbd.zig](../src/smbd.zig); guide [src/smb/README.md](../src/smb/README.md)), and zsmbd is its host.
* **Release floors:** release archives run on glibc 2.34 or later, musl, and macOS 13 or later.

## Usage

`zsmbd help` prints this, and `--help` too; a usage error prints the header and that command's lines ([src/usage.txt](../src/usage.txt), which a test holds identical to this block).

```
usage: zsmbd [--config FILE|-] [--socket PATH] COMMAND
       zsmbd --version

  serve [--smb [ADDR:]PORT]
          default: 0.0.0.0:445 (0.0.0.0:4450 as user)
        [--share 'NAME PATH [OPTION...]']
          ephemeral
        [--run-as NAME]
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
  bench seed DIR [--mib N]
      on the server: write N MiB (default 1024) to
      DIR/zsmbd-bench.bin, for bench run to read, and
      the host's facts to DIR/zsmbd-bench.txt, making
      DIR if missing
  bench run ROOT [--mib N] [--block KiB] [--files N]
      on a client: time the share mounted at ROOT
      (defaults: 1024 MiB, 1024 KiB, 1000 files)
  help

Commands read as config-file lines, which hold
settings (set KEY VALUE), users (user NAME [NT_HASH]),
and shares (share NAME PATH [OPTION...]). Share
OPTIONs, each at most once: ro or rw, guest or noguest,
and comment=TEXT; a change sets only those given. Lists
print config-file lines; a user's password shows as
passwd or nopasswd, never its hash.

--config FILE keeps the settings, users, and shares in
a plain-text file, which may be edited by hand. It
holds password hashes, so it is mode 0600. user, share,
set, and web need it; without it, serve keeps the store
in memory, so it ends with the run. --config - (serve
only) reads the file's lines from stdin: in memory, and
unchangeable until serve exits.

Ephemeral shares (--share, repeatable, a share line
without its "share"; PATH may be relative) live in
memory, can't change, and can't take a stored share's
name.

serve --run-as NAME, started as root, binds its ports,
then runs as NAME (with NAME's groups) before handling
any request, so NAME must be able to read the --config
file; without --run-as, a root serve warns at start.

Passwords are read from stdin, one per line, without
echo at a terminal.

A running serve is told of share, user, and setting
changes, by the CLI and the web console, through a
control socket beside its config file (FILE.sock);
--socket PATH moves it, none disables it. The web
console signs in with a token, new each run, printed in
a link when it starts.
```

## Protocol
* **Dialect:** SMB 3.1.1 or later only; signing required by default (§7.3).
* **Signing:** AES-GMAC when the client's SIGNING_CAPABILITIES context (MS-SMB2 2.2.3.1.7) lists it before AES-CMAC, else AES-CMAC (also without the context); a list with neither gets `STATUS_SMB_NO_SIGNING_ALGORITHM_OVERLAP`; no HMAC-SHA256. Interim responses go unsigned (MS-SMB2 3.3.4.2), which also keeps a GMAC nonce from repeating (§7.3, §7.4).
* **Authentication:** SPNEGO with NTLMv2 only; no Kerberos (§7.4).
* **Guests:** anonymous sessions can neither sign nor encrypt, so guest shares work only with `signing_required` and `encrypt` both `no`; while either is required, `serve`, share changes, and setting changes warn about each one, naming what to turn off (§7.4).
* **Locks:** byte-range locks never wait: a conflicting LOCK is refused at once with `STATUS_LOCK_NOT_GRANTED`, all or nothing, whether or not it asked to fail immediately; they bind SMB clients only, not the host's own processes (§7.6).
* **Leases:** a CREATE of a file asking for a lease (OplockLevel `LEASE` and an `RqLs` context, V1 or V2) gets `READ_CACHING` when it asks for it, else none, answered in the context's version, a V2 reply with the ParentLeaseKey of the context that made the lease (MS-SMB2 3.3.5.9.11); never handle or write caching or directory leases, and none while the file has byte-range locks. NEGOTIATE advertises `SMB2_GLOBAL_CAP_LEASING`. With a read lease, Linux's client caches and reads ahead instead of sending one READ at a time (§7.6).[^user-leases]
* **Lease keys:** a connection holds at most 8 leases on one file; a CREATE under another key gets lease state 0, not an error, since every grant, break, and close scans the file's leases under the server lock, and a client uses one key per file.[^agent]
* **Limit:** while any byte-range lock is held on a file, no lease is granted on it, and each LOCK breaks those held, so a user who can only read the file (LOCK needs read or write data access) can keep every client from caching it, Linux's back to one READ at a time: a cached read would bypass the lock. MS-FSA 2.1.4.12 breaks on LOCK too; refusing grants is zsmbd's choice.[^agent]
* **Lease contexts:** an `RqLs` context's data is exactly 32 bytes (V1) or 52 (V2); any other length fails the CREATE with `STATUS_INVALID_PARAMETER` (MS-SMB2 3.3.5.9, Create Context Validation), as does a second `RqLs` context, about which MS-SMB2 says nothing.[^agent]
* **Lease breaks:** before an open under another lease key, or on another connection, writes, locks, sets the end of file or allocation of, copies chunks into, or supersedes or overwrites a leased file (MS-FSA 2.1.4.12), the lease is broken to none with a Lease Break Notification: unsigned, unsealed (it has no session), and needing no acknowledgment (MS-SMB2 3.3.4.7), so the change goes on at once. No lease is granted from the breaks until the change is done, and a LOCK breaks leases only once its locks are granted, so an unlock or a refused lock breaks none. A break that can't be queued (no memory, or 1,024 already waiting to be sent) drops the holder's connection instead (§7.6).[^user-leases] None goes out while the reply to a frame that may have granted a lease is unwritten, since a client ignores a break for a lease it doesn't hold yet (MS-SMB2 3.2.5.19.2) and would then trust the grant; the wait ends when the reply is written or the connection dropped (§7.6).[^agent]
* **Limit:** changes made on the host, not through zsmbd, break no lease, so a client may read stale data until it closes the file; Samba's Linux default (`kernel oplocks = no`) shares the weakness, and macOS has nothing like Linux's `F_SETLEASE`.[^agent]
* **Limit:** leases are kept per connection, not per client GUID, so a client's two connections to one file break each other's lease; and a lease key reused for another file isn't refused (MS-SMB2 3.3.5.9.8's `STATUS_INVALID_PARAMETER`).[^agent]
* **Limit:** lease breaks go out unsigned and unsealed even to a signed or encrypted session, so an on-path attacker learns a lease key and that its file changed, could forge a break, which only makes the client read again, and could drop one, leaving the client reading its stale cache until it closes the file: MS-SMB2 3.3.4.1.4 seals responses, which a break isn't, and 3.3.4.7 sends it with SessionId 0, unsigned. Samba sends its breaks plain too (`smbd_smb2_break_send`), though with the session's SessionId. macOS 27.2's and Windows 11's (build 26300) clients act on them while encrypted: a file held open rereads new data within a second of the break, and without the break stays stale.[^agent]
* **Writeback:** on Linux, each WRITE not asking to write through starts its data's writeback (`sync_file_range` with `SYNC_FILE_RANGE_WRITE`) without waiting for it, so the disk works while the network does, and a client's FLUSH doesn't wait for gigabytes the kernel held dirty; a write-through WRITE, or one to a file opened write-through, waits for `fsync` instead. Elsewhere the kernel's own writeback decides. Over 2.5GbE this took Linux's 1 MiB writes and fsync from about 150 MB/s to the link's 270.[^user-writeback]
* **Limit:** a file written and deleted within the kernel's writeback delay (30 s on Linux) still reaches the disk, and a WRITE can wait while the disk's queue is full.[^user-writeback]
* **Not supported:** SMB before 3.1.1, oplocks, handle and write caching, directory leases, multichannel, DFS, named streams, durable handles, and Windows ACLs.
* **Limit:** a CANCEL is verified only when flagged signed (MS-SMB2 3.3.5.16), so an on-path attacker can end a pending CHANGE_NOTIFY, forcing a re-list; refusing unsigned ones left clients waiting forever.
* **Limit:** AES nonces are random, not counters (11 bytes for CCM, 12 for GCM, per message): a repeat under one key is negligible, not impossible.
* **Limit:** each pending CHANGE_NOTIFY keeps a copy of its session's signing or encryption key until it completes, which may be after a LOGOFF wiped the session's own (until the handle's CLOSE or the connection's end).
* **Limit:** the NTLM AUTHENTICATE MIC (MS-NLMP 3.2.5.1.2) is verified only when the client says it sent one (MsvAvFlags); otherwise SPNEGO's mechListMIC and the preauthentication-bound keys cover tampering.

## Resource limits
* **Connections:** at most 1,024, and 256 per IPv4 address or IPv6 /64; one that hasn't signed in (or, anonymously, reached a share other than IPC$) within 60 s of accept is dropped (§7.2).
* **Opens:** file and directory opens at most a quarter of the soft `RLIMIT_NOFILE` per connection (16 to 16,384), and server-wide that limit less one per allowed connection and 64 more (at least a quarter); 16 pipe opens per connection. libsmbd never changes `RLIMIT_NOFILE`; `serve` raises its soft limit to the hard one (on macOS, at most `kern.maxfilesperproc`) (§6).
* **Requests:** 64 lock elements per LOCK, 1,024 locks per open, and 4,096 per file (LOCK needs read or write data access); a copy-chunk request at most 256 chunks of 1 MiB, 16 MiB in all (else `STATUS_INVALID_PARAMETER` with those limits), and 16 MiB of them per frame; the activity view's session and tree rows at most 256 KiB (`truncated`, `sessions_omitted`, `trees_omitted` say what was left out). Past a limit, `STATUS_INSUFFICIENT_RESOURCES` (§7.6).
* **Sessions, trees, and notifies:** 64 sessions (finished or in progress) per connection, 256 trees per session, and 1,024 pending CHANGE_NOTIFYs per connection; past a limit, `STATUS_INSUFFICIENT_RESOURCES` (§6, §7.4, §7.5).
* **Frames:** once a frame's first byte arrives, or its write begins, it must finish within 60 s plus its size at 16 KiB/s, else the connection is dropped; idle time between frames isn't limited (§7.2).
* **Logons:** failed logons are answered at most one per 500 ms per host (IPv4 address or IPv6 /64), across its connections, so guesses average one per 500 ms however many a host sends together (§5, §7.4).
* **Logon turns:** each proof takes the host's next turn and is checked at once; a failure (any, once the proof is checked) is answered at its turn, and a success takes no turn.
* **Logons without a cipher:** while encryption is required, a logon on a connection that negotiated no cipher is refused (`STATUS_ACCESS_DENIED`) before its proof is checked.
* **Logons past the deadline:** a logon whose turn would come after its sign-in deadline isn't checked; its connection is dropped unanswered at the deadline.
* **Write watchdog:** a socket write over 2 KiB (an SMB frame, a console response, a control reply) is cut off at its timeout, failing even if it completes as the watchdog fires; without a task to spare, it goes unwatched. A connection's first failed SMB write is logged, with its cause; later ones on it (notifies completed at stop) aren't (§7.2).
* **Limit:** failed logons are paced per host, so a host behind the same NAT (or in the same /64) sending two guesses a second delays a real user's logon past its 60 s sign-in deadline, which then isn't checked: a lockout while the flood lasts. Pacing per user would let one guess at every user's password at once.
* **Limit:** with Linux's 1,048,576 descriptors, the server-wide cap bounds descriptors more than memory: about a million opens at a few hundred bytes each.
* **Limit:** on Linux, while all of TCP is short of memory (`tcp_mem`), a write of up to 2 KiB can block past its deadline; watching every write would cost each small reply a task hand-off.
* **Limit:** a write left unwatched, for want of a task, to a client that stops reading blocks its connection (and its write lock) until the client leaves or is kicked.
* **Limit:** sessions in progress don't expire: a connection keeps up to 64, each at most 2 KiB, while it sends a frame a minute; the connection caps bound the total.
* **Limit:** directory work for signed-in users is linear but unbounded by a cache: a wildcard of up to 1,024 bytes costs its length times each name's, per entry, and a missed lookup lists the directory for other spellings.

## Files
* **Confinement:** each share is confined to its real path: `..` and stream names are refused, symlinks are followed only inside the share (at most 40, by zsmbd, never the kernel), and every operation walks its path a component at a time through descriptors, beneath the share root's descriptor held from TREE_CONNECT (§7.7).
* **Held roots:** one descriptor per directory and root path, shared by its trees and counted against the server-wide opens; at most 8 per root path (the directory it names, and those it named before that trees still hold), else `STATUS_INSUFFICIENT_RESOURCES` (§7.7).
* **Limit:** the 8 count every client's trees, so a user who can write an outer share holding another share's root, replacing that root again and again while keeping 8 trees on the old ones, shuts others out of the inner share until those trees close (`kick` ends them); counting per connection would track every holder of a shared descriptor for a layout to avoid anyway.
* **Names:** lookups fall back to Unicode simple case folding (statuses C and S); a macOS volume answers first with its own matching. On macOS, host paths use the names stored on disk, so a file reached by any spelling has one host path (§7.7).
* **Opens:** each acts on its own name in its own share: deleting or renaming a symlink acts on the link, as Windows and Samba do, and a hard link reached through two shares changes only through the share it was opened in. A rename gives every handle of the name its new name, in any spelling the file system folds together (§6, §7.6).
* **Share roots:** resolved at each TREE_CONNECT as realpath(3) does (relative paths from the current directory), following a symlink only where trusted ([shared/trust.zig](../src/shared/trust.zig)): its directory belongs to root or the server's effective user, no group or others can write it, and it isn't at or beneath another share's root. Otherwise the share is unavailable (`STATUS_BAD_NETWORK_NAME`, logged) (§7.5, §7.7).
* **Limit:** each TREE_CONNECT walks every share's root to find links inside them, so its cost grows with the number of shares; caching the roots would miss a hand edit, which `serve` isn't told of.
* **Limit:** a share whose root is unavailable now isn't counted as another share's root, though trees connected before may still use its old directory.
* **Hard links:** opening a file (not a directory) with more than one hard link is refused (`STATUS_ACCESS_DENIED`), checked on the opened descriptor before anything acts on it: always while running as root, else when its directory is writable by anyone but root and the server's user (group or others' write, or another owner) (§7.7).
* **Why links are refused:** a local user who can write such a directory may have linked in any file of the server's user's on the volume; under `serve --run-as NAME`, links in NAME's own directories are served.
* **Changes by name:** an open the host let through without a descriptor (a file the server can't read) changes times and the read-only attribute by name, only while the name still holds the file it opened.
* **Limit:** for such an open, a file swapped in between that check and the change (`fchmodat`, `utimensat`) goes unseen; only files the server can't read take this way.
* **Races:** a final name swapped for a FIFO, a device, or another kind than planned is refused; a rename walks again when another rename came between its walk and the server lock (up to 8 times, then `STATUS_ACCESS_DENIED`) (§7.7).
* **Deletes:** the read-only attribute refuses delete-on-close and FileDispositionInformation; FileDispositionInformationEx with `FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE` (MS-FSCC 2.4.11.2) deletes anyway (§7.6).
* **Limit:** files hard-linked within a share (backups, `git clone --local`) can't be opened either where refused, though they are listed: as root anywhere, and in directories others can write; run `serve --run-as NAME`, and keep such files in NAME's own directories.
* **Limit:** a share's path, or a store file's, through a symlink in a directory another user owns or can write (`/tmp`, a user's home under a root `serve`) is refused; give the real path. On macOS, an ACL letting others write a directory isn't seen, so a link there counts as trusted, and, not as root, a file with another hard link there is served.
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
* **Storage:** one plain-text file, no database: settings, users, and shares in `--config FILE`. `serve` without it keeps the store in memory, for the run only; `--config -` (serve only) starts it from stdin's lines, at most 1 MiB (§4).
* **Settings:** the complete list, with defaults: server_name (host name up to its first dot, upper-cased, at most 15 characters), workgroup (`WORKGROUP`), signing_required (yes), encrypt (no). Booleans are written `yes` or `no` (true/false, on/off, and 1/0 are read too). Console changes and `set` apply at once (§5).
* **Config file:** one record per line, named by its first word, as the CLI command that makes it: `set KEY VALUE`; `user NAME [NT_HASH]` (32 hex digits; none, no sign-in); `share NAME PATH [OPTION...]`, OPTIONs in any order, each at most once: `ro` or `rw` (the default), `guest` or `noguest` (the default), `comment=TEXT`; zsmbd writes neither default. At most 16 MiB (§4).
* **Comments and edits:** blank lines, and lines whose first non-blank character is `#`, are comments. Edits keep them, the order, and unchanged records as written, put a changed record in its place, and a new one after the last of its kind (else before the first of a later kind, set, user, then share, or at the end).
* **Syntax:** fields split on spaces and tabs; `"…"` quotes a field or part of one (shell-like), with `\"` and `\\` its only escapes; zsmbd quotes a field that is empty or holds a space, tab, or quote. A line may end in CRLF. An unknown record, setting, or option, a record given twice, an option repeated or contradicted (`ro rw`), or a malformed field is an error.
* **Users:** an SMB password, stored as its NT hash, or none, and then no sign-in. Only an empty password is refused. NT hashes are password-equivalent: the config file is written 0600, zsmbd warns when group or others have any access to it, and every copy of its text (reads, rewrites, `--config -`) is held in a buffer sized up front and wiped before it's freed (§4).
* **Name rules:** UTF-8, without control characters (C0, DEL, or C1, which a terminal may take as an escape). A user name is 1 to 64 bytes, without `\`, `/`, `@`, or `"`. A share name is 1 to 80 bytes, without `\ / : * ? " < > |`, and isn't `IPC$` in any case. Neither starts with `-`, which the command line would take for an option. A share path is absolute. A comment is at most 256 bytes. User names equal but for ASCII case are one user's (§5).
* **Share names:** names equal under Unicode simple case folding are one share's: the config file and `serve --share` refuse a second, and `zsmbd share` changes the one there is. TREE_CONNECT takes the share spelled as asked, else one that folds equal.
* **Hand edits:** apply without a restart (settings when `serve` next restarts or reloads them, after a `set` or console change), checked by the CLI's rules (names, comments, absolute paths, setting values, no control characters); a failing file is reported as `file:line`; a share's directory may be missing.
* **Hand edits and connections:** a hand edit tells `serve` nothing, so one that tightens disconnects no one; clients keep what they have until they reconnect. Make tightening changes with the CLI or console.
* **Setting values:** booleans are `yes` or `no` (as read: true/false, on/off, 1/0); text values are UTF-8, at most 64 bytes (`server_name` 15), without `\ / : * ? " < > |` or control characters, empty meaning the default. A file holding another value fails to load, as any malformed line does. Text a file supplies is escaped in messages.
* **Reads:** walk the path as writes do, open only a regular file without waiting (a FIFO is refused), and, in a directory whose links aren't trusted, refuse a file with another hard link; a file that changes while read is read again later. A refused read is reported once, as a file that fails to parse is: lookups keep the last good contents, and changes are refused, until the file changes; so is a failed look for a change (its directory unreachable, say), until a look succeeds (§4).
* **Writes:** replace the file atomically, synced, then its directory synced (a failed sync is an error, unless the file system refuses directory syncs), after walking from `/` and keeping a symlink only where trusted (by the writer's effective user; a link elsewhere, to a missing file, or past 40 is refused). A file replaced or changed since it was read (inode, size, or modification time) is refused: try again. Every write renders the whole file, then parses it back before writing, so nothing is written that wouldn't load (§4).
* **Modes and owners:** an edit keeps the file's mode, at most 0600, and, in a directory whose links aren't trusted, clears group and others' write; a new file is 0600; only a write makes a missing directory. As root, a file in a root-owned directory no group or others can write keeps its owner (new files are root's); elsewhere it gets the directory's owner and group, so `serve --run-as NAME`'s files stay NAME's (§4).
* **Limit:** making a missing directory for the config file follows symlinks on the way, so one another user planted can make root create empty directories where it points; the write that follows walks again and refuses the link.
* **Limit:** in a root-owned, group-writable directory (`root:GROUP 2770`), a root edit leaves the config file `root:GROUP` 0600, which `serve --run-as NAME` can't read, so its next start exits 1; give NAME the directory.
* **Limit:** keeping a config in version control keeps its NT hashes there too; serve one from stdin (`--config -`) to keep them out.
* **Limit:** two processes writing the config file at once can lose one's change.

## CLI
* **Commands as records:** `zsmbd KIND NAME [FIELD...]` reads as the config file's line of that kind, same words, same order, so a line of the file runs as a command (but for a hash, never in argv); its `"…"` quoting isn't a shell's, so a field holding `$`, `` ` ``, or `\` needs the shell's own quoting when pasted. Synopses are in [Usage](#usage).
* **Commands:** `--version`, `--help` (the full usage, as `help` prints; after a command, that command's synopsis, exit 0), `serve`, `set [KEY [VALUE]]`, `user [NAME [passwd|nopasswd|del]]`, `share [NAME [PATH] [OPTION...]]` and `share NAME del`, `web`, `hash [LOGIN]`, `bench seed DIR` and `bench run ROOT`, `help`.
* **set:** no KEY lists the four settings as `set` lines, values in effect (defaults included, the default server name as clients see it); KEY alone shows one; KEY VALUE sets it. An unknown KEY is a usage error; a bad VALUE fails, naming the key.
* **user:** no NAME lists users as `user NAME passwd` or `user NAME nopasswd` (whether it has a password; never a hash); NAME alone shows it, or adds it without a password; `passwd` (prompted; at most 1,023 bytes) and `nopasswd` set or clear the password, adding a missing user in the same write; `del` deletes. Adding prints `zsmbd: added user NAME` on stderr, so a mistyped name shows.
* **share:** no NAME lists shares as `share` lines, ephemeral ones commented out after a note; NAME alone shows it, an ephemeral one from `serve`'s list (changing or deleting one fails, as only a restart can).
* **share changes:** PATH (the field after NAME, if it starts with `/`; an existing directory) and OPTIONs (`ro` or `rw`, `guest` or `noguest`, `comment=TEXT`, empty clearing; each at most once) change only what they give; a missing share needs PATH, and adding prints `zsmbd: added share NAME`; `del` alone deletes.
* **Storage flag:** `--config FILE`, required by `user`, `share`, `set`, and `web`; `--config -` works only with `serve`. Other flags: listen addresses, `--socket`, `serve --share`, and `serve --run-as`; each new flag needs a reason.
* **Secrets:** never in argv. SMB passwords enter only through the CLI (one line of stdin, unechoed at a terminal) or the console, and are hashed; NT hashes enter only through the config file and `--config -`.
* **Exit codes:** usage errors (no command, an unknown command, option, field, or setting, a missing value, an extra argument, a malformed `--share`, a listen host that isn't an IP address) say what was wrong, print that command's synopsis (or the whole usage), and exit 2; other failures (a missing directory, a name or value the rules refuse) exit 1.
* **Behavior:** unknown commands, `hash`, and `bench` open no store; without a running `serve` the CLI says nothing about it; `zsmbd user` and `zsmbd share` list a running `serve`'s users and shares when it reads this store (`list sources`), else the store's, with a warning when one answers for another; `hash LOGIN` prints a `user` line.

## bench
* **Purpose:** times an SMB client, through the OS's file APIs, against a share it has mounted, from any server, so a user can measure their own network and compare servers.[^user-bench]
* **seed DIR [--mib N]:** on the server host, makes DIR (and its parents) if missing and writes `DIR/zsmbd-bench.bin`, N MiB (default 1,024) of bytes from a fixed seed, replacing it; DIR is the share's directory. The read then crosses the network instead of coming from the client's cache, which a file the client just wrote would.[^user-bench]
* **Server facts:** `seed` also writes `DIR/zsmbd-bench.txt`, `NAME VALUE` lines about its host: `build` (program, version, target, optimize mode, and hardware or software AES), `os` (uname's system, release, and machine), `cpu` (model where the OS gives one, and threads), `fs` (DIR's file system type and free GiB), and `seeded-at` (UTC). A DIR in memory (tmpfs, ramfs) gets a warning, since `write-seq` wouldn't reach a disk.[^user-bench-info]
* **Seed's DIR:** `seed` makes a missing DIR mode 0755, and refuses (exit 1) one that a user other than the caller and root owns, or that group or others can write, where that user could plant a link; it writes each file aside and renames it over the name, so a symbolic or hard link already there is replaced, never written through.[^review-15af5df]
* **run ROOT [--mib N] [--block KiB] [--files N]:** on a client, works in `ROOT/zsmbd-bench`, removing one an interrupted run left, and removes it after; defaults 1,024 MiB, 1,024 KiB, and 1,000 files.[^user-bench]
* **Bounds:** `--mib` 1 to 65,536; `--block` 4 to 16,384 KiB; `--files` 1 to 100,000; each flag at most once, and `seed` takes only `--mib`; anything else is a usage error (exit 2), which says what was wrong (`zsmbd: bench: --mib takes 1 to 65536`) before the synopsis. A failed step prints `zsmbd: bench: STEP: WHY` and exits 1; zsmbw's messages start `zsmbw: bench:`.[^agent]
* **Facts:** `run` first prints the share's `zsmbd-bench.txt` as `server-NAME VALUE` lines (a note on stderr if it's missing), then its own host's as `client-build`, `client-os`, `client-cpu`, and `client-mount` (on Linux, the mount's type and its `vers`, `seal`, `sign`, `cache`, `actimeo`, `rsize`, `wsize`, and `rasize` options, from `/proc/self/mountinfo`; on macOS, its type), and on Linux `client-session` (`SMB DIALECT, signed`, `unsigned`, or `encrypted (CIPHER)`, from `/proc/fs/cifs/DebugData`). No host, user, or path names, since results are shared.[^user-bench-info]
* **Share's links:** whoever serves the share can plant links and special files in it, so `run` follows ROOT as given but no symbolic link inside it: it enters `zsmbd-bench` and its `small` only if they're still the directories it made, creates `big`, `lat`, and each small file new (failing if one is there), and opens `zsmbd-bench.txt` and `zsmbd-bench.bin` only as regular files (a link, FIFO, device, or directory fails the run), reading `zsmbd-bench.bin` only up to its size when opened.[^review-15af5df]
* **Untrusted facts:** whoever serves the share writes `zsmbd-bench.txt`, so `run` reads at most 4,096 bytes and 32 lines of it, keeps only `NAME VALUE` lines whose NAME is at most 32 lowercase letters, digits, and `-`, and escapes anything in VALUE but printable ASCII (`\xNN`, `\\`).[^agent]
* **Measurements:** one `NAME VALUE UNIT` line each, one decimal, in this order, small files being 4 KiB and the latencies from 1,000 stats of one file:[^agent]
  * `write-seq` (MiB/s): N MiB written in `--block` writes, then synced.
  * `read-seq` (MiB/s): `zsmbd-bench.bin` read in `--block` reads; without it, a note on stderr instead.
  * `create-small`, `stat-small`, `read-small`, `delete-small` (files/s): `--files` small files.
  * `list-small` (entries/s): listing their directory.
  * `stat-latency-p50`, `stat-latency-p99` (us): the stats' median and 99th percentile.
* **Repeating:** run `seed` again (or remount) before each repeat, so the client's cache, which keeps `zsmbd-bench.bin` until the file changes, doesn't answer `read-seq`.[^agent]
* **Prior art:** the measurements follow the 2026-12-07 baseline's ([DEVELOPMENT.md](../DEVELOPMENT.md#performance-baseline)); reads aren't direct I/O, which allows one request in flight and so measured round trips there.[^agent]
* **Limit:** only Linux says what the client negotiated, and not its signing algorithm (`DebugData` doesn't); zsmbd runs no other program, so on macOS and Windows ask the OS (`smbutil statshares -a`, `Get-SmbConnection`).[^agent]
* **Limit:** `client-session` finds the mount's session by `\\HOST\SHARE`, as `DebugData` lists shares, without the port, so of two mounts of one share through different ports, both report the first's.[^agent]
* **Limit:** the `server-` lines describe the host as `seed` found it, whatever then serves the share, Samba included; on Windows, zsmbw's `client-` lines give only its build, OS, and threads.[^agent]
* **Limit:** the client's attribute cache answers what it can, so the stat lines may measure it rather than the server (on Linux, mount with `actimeo=0` to reach the server).[^agent]
* **Limit:** `seed` follows DIR's own path as given, links included, so whoever can write a directory on it can send the new files elsewhere, though never through an existing file; Windows' ACLs aren't checked, as zsmbd doesn't run there.[^review-15af5df]
* **Limit:** the server can still stall `run`, with a FIFO swapped in for a small file after it was made; interrupt it.[^review-15af5df]
* **Limit:** zsmbd doesn't run on Windows; there, `zsmbw bench run` runs the same code ([test/clients/](../test/clients/README.md)).[^agent]

## serve
* **Defaults:** SMB `0.0.0.0:445` for root, else `:4450`.
* **File Sharing:** on macOS, launchd holds port 445 (IPv4 and IPv6) while File Sharing is on, `smbd` running or not, so `serve` can't listen there; its error says to turn File Sharing off. With it off, any user may listen on 445 at the wildcard addresses (`0.0.0.0`, `[::]`); a particular address, loopback included, needs root (macOS 27.2).
* **Ephemeral shares:** `serve --share 'NAME PATH [OPTION...]'`, a share line without its `share` (split and quoted as the file is; PATH always second, and may be relative), live in memory; nothing changes or deletes them (the console answers 409 and disables their controls). One given a stored share's name, or a missing directory, is refused, and `serve` exits 1; a malformed one is a usage error (§4).
* **Privileges:** as root, `serve --run-as NAME` raises `RLIMIT_NOFILE`, binds SMB, makes the control socket and gives it to NAME (never through a path NAME could redirect; if a step fails there is no socket and `serve` warns), then calls `initgroups`, `setgid`, and `setuid` and verifies them (real and effective IDs NAME's; `setuid(0)` fails) before handling any request. NAME must be able to read `--config` (else exit 1); `--config -` is read before the drop (§2).
* **--run-as NAME:** a user name (empty is a usage error); naming yourself is a no-op; naming another user without root exits 1. A root `serve` without `--run-as` warns once.
* **Signals:** SIGTERM and SIGINT stop `serve` (libsmbd `stop`, then the control socket) and `web`, exiting 0; a second signal kills at once.
* **Tightening changes:** share, user, and settings changes that tighten disconnect the affected connections: read-only on, guests off, a moved or deleted share, a user without an SMB password or with a changed one (an overlapping logon checks the hash again), `signing_required` on (connections whose NEGOTIATE didn't require signing), or `encrypt` on (every session). Relaxing changes apply to new connections (§6, §8).
* **Limit:** when NAME can't write the socket's directory, the socket stays behind at stop and the next start replaces it; on musl, NAME comes from `/etc/passwd` and `/etc/group` only (no NSS).
* **Limit:** a stored share that later takes an ephemeral share's name (a hand edit, or the CLI, which can't see ephemeral shares) is left out of `serve`'s lists until it restarts.
* **Limit:** a root `serve` without `--run-as` handles requests as root: SMB parsing runs as root, file access inside a share is root's (files with another hard link refused), a share may be `/`, and the console's token then amounts to root on the host; bind port 445 as a user instead with `setcap cap_net_bind_service` or systemd's `AmbientCapabilities`, or use `--run-as`.

## Control socket
* **Where:** a Unix socket beside `serve`'s config file (`FILE.sock`; none for an in-memory store); `--socket PATH|none` overrides; a path over 100 bytes disables it (`serve` warns) (§8).
* **Trust:** mode 0600; `serve` answers only its own user or root. A client trusts a socket bound by itself or root (so `serve --run-as`'s); a root client also one bound by the socket file's owner when every directory up to `/` belongs to root or that owner and no group or others can write it (§8).
* **Requests:** one line of at most 256 bytes: `share NAME`, `user NAME` (NAME 1 to 128 bytes, no control characters), `settings`, `kick ID`, `list users`, `list shares`, `list activity`, or `list sources` (one line: the config file's canonical absolute path, `memory`, or `stdin`). A change re-reads the store and applies the tightening rule. Each read and write gives up after 2 s at both ends.
* **Replies:** `ok N` (for `settings`, the connections a tightened setting dropped); `err TEXT`; or `list N` and N lines, at most 1 MiB in all.
* **Errors:** `err` is a refusal (`empty request`, `bad request`, `unknown command`, `no such connection`, `the config file's path has control characters`) or a change or list `serve` couldn't make (`it can't read its config file: PROBLEM`, or `; its log says why`, `out of memory`, or an error name).
* **List lines:** fields separated by tabs. A share: `NAME`, `PATH`, then `read-only`, `guest`, and `ephemeral` where they hold, then `# COMMENT` if any. A user: `NAME`, then `password` or `no password`. Activity: one line of JSON.
* **Clients:** escape a reply's control characters (C0, DEL, C1) and non-UTF-8 bytes as `\xNN`, refuse list lines with control characters, and print lists re-formatted from parsed lines; an `err` is reported as `serve`'s answer ("couldn't list"), apart from failing to ask ("couldn't be asked"). After an `err` to a change, the CLI warns that it is saved but not applied (still exit 0), and the console answers with a `warning`.
* **Changes reach `serve`:** before each change, the CLI and the console ask a running `serve` for its source and refuse a change to a file it doesn't read (CLI exit 1, console 409), or when it can't be asked properly (exit 1, or 502; `--socket none` skips asking); with no `serve` answering, or permission denied, the change goes ahead.

## Web console
* **Process:** `zsmbd web [ADDR:]PORT` (a bare port is `127.0.0.1`; no default port; no TLS) runs in the foreground until SIGTERM or SIGINT. Like the CLI, it edits the config file and tells `serve` through the control socket, from which it takes shares (ephemeral ones marked), users, and activity; with no `serve`, it lists the file and shows no activity (§8).
* **Routes:** POST `/api/login` (`{"token"}`, answering `{"ok":true,"session"}`) needs no session; the rest do: POST `/api/logout`, GET `/api/me`, GET `/api/activity`, POST `/api/kick` (`{"id"}`), GET, PUT, and DELETE `/api/shares` and `/api/users` (DELETE by `?name=`), and GET and PUT `/api/settings`. Bodies are JSON, at most 64 KiB (§8).
* **Share bodies:** PUT `/api/shares` takes `name`, `path`, `comment`, `read_only`, and `guest_ok`, and replaces every field (unlike the CLI, which changes only what it's given); unknown fields are refused (400), so a misspelled one can't leave a share writable.
* **User bodies:** PUT `/api/users` takes `name`, `password` (empty or absent: unchanged), and `no_password`, adding a missing user; unknown fields are refused, so a misspelled password isn't dropped.
* **Settings bodies:** PUT `/api/settings` takes keys with string or boolean values, every key in one rewrite: all or none.
* **Answers:** PUT and DELETE answer `{"ok":true,"disconnected":N}`, plus `"warning":"TEXT"` when a running `serve` didn't apply the change or wasn't told, which the page shows. POST `/api/kick` answers 404 for no such connection and 503 when no `serve` runs.
* **Permission denied** on the control socket: lists come from the file, as with no `serve`, and changes go ahead, but activity and kick answer 502, as only `serve` knows them.
* **Errors:** a JSON `{"error"}`: 400 a malformed or invalid request, 401 no session or a wrong sign-in token, 403 no `X-Zsmbd` header, 404 not found, 409 for ephemeral shares or a `serve` reading another file, 413 a body over 64 KiB, 417 an `Expect` header, 421 a foreign `Host` on a loopback console, 500 for a store error (with file and line) or out of memory, 502 when `serve` can't be asked or sends an unreadable list.
* **Writes wait for `serve`:** with a control path set, nothing is written unless `serve` said where it reads (and, for a share change, sent its shares) or no `serve` answers.
* **Limits:** 30 s for each request to arrive and each response write; at most 64 console connections, 16 per host. The page's CSP admits only its own script, by a SHA-256 computed at build time.
* **Sign-in:** each run makes a random 32-byte token in a link (`http://ADDR/#token=TOKEN`) printed to the terminal, as Jupyter does. The page trades it for a session token kept in `sessionStorage` and sent as `Authorization: Bearer SESSION`; no cookies. A session lasts 12 hours, extended on use; token and sessions end with the process; a 401 signs the page out, saying the session ended (§8).
* **Requests:** every POST, PUT, and DELETE must send `X-Zsmbd: 1`; no CORS; a loopback console (127/8, `::1`, IPv4-mapped 127/8) answers only to loopback `Host` names.
* **Limit:** the console manages only a file; a store `serve` keeps in memory is out of reach, and changes to it are refused.
* **Limit:** the per-host cap does nothing on loopback: a local user can hold all 64 connections, reconnecting at least every 30 s.
* **Limit:** whoever holds the token is the administrator; no per-person accounts or roles. It is printed to the terminal that started `zsmbd web` (a service manager's journal, perhaps) and lasts until it exits; restart `zsmbd web` to retire it.
* **Limit:** no TLS: off loopback, the sign-in token, session tokens, and SMB passwords cross plain HTTP; tunnel to a loopback console instead.
* **Limit:** off loopback, any `Host` is answered, so a DNS-rebinding page reaches the console as same-origin, but without a token it can't sign in.

## Status
* **Status:** built, but for the rest of the browser UI; results in [ARCHITECTURE.md](../ARCHITECTURE.md) §13. macOS 27.2 and Windows 11 clients are checked in VMs with `zsmbw` ([test/clients/](../test/clients/README.md)), and Finder and Explorer by hand. Next: the browser UI.
* **Deferred:** the rest of the browser UI, per-share user lists (one-user mode), console privilege separation, a hard-link override, and file ID generations, each planned in [DEVELOPMENT.md](../DEVELOPMENT.md); a pluggable file system for libsmbd is considered there but not planned.
* **Removed since 0.4.0:** the INI config file and the users file (`--users`), `get`, 0.4's subcommands (`share add`, `user list`, and the rest), the hints for 0.3's and 0.4's syntax, and the name rules kept for 0.4's files (`global` reserved; `:`, a leading `#` or `;`, and edge spaces refused); see [CHANGELOG.md](../CHANGELOG.md).
* **Removed in 0.4.0:** SQLite and `--db`, web passwords and the first-run `admin` user, secrets in argv, relaxing-change kicks in zsmbd, the password strength meter, the console's WebAssembly hasher, and `serve --web`.
* **Unresolved:** none.

[^user-bench]: The user's request, 2026-12-24: a portable benchmark in the next release, its server step named (`seed`) rather than a flag.
[^user-bench-info]: The user's request, 2026-12-24: `seed` writes the server's facts, and `run` relays them, then gives its own.
[^user-leases]: The user's go-ahead, 2026-12-24, to fix Linux's one-READ-at-a-time reads with read leases, after a measurement showed Samba as slow without them.
[^user-writeback]: The user's go-ahead, 2026-12-25, to improve write speed, choosing this over tuning advice once a lower `vm.dirty_background_bytes` confirmed the gain (DEVELOPMENT.md, P7).
[^review-15af5df]: The security review of `15af5df`, 2026-12-25 (R51, R52, R57): its proposed fixes.
[^agent]: Suggested by an agent, with no source.
