# zsmbd reference

What zsmbd does, with exact values, and accepted weaknesses as `Limit:` lines. [README.md](../README.md) is the guide; [ARCHITECTURE.md](../ARCHITECTURE.md) holds the mechanisms, cited by section (§); [SECURITY.md](../SECURITY.md) the trust boundaries; [libsmbd's guide](../src/smb/README.md) the library.

## Scope
* **Server:** an SMB 3.1.1 (or later) file server daemon with few options and sensible defaults.
* **Platforms:** hosts: recent Linux and macOS; clients: recent Linux, Windows, and macOS. Release archives run on glibc 2.34 or later, musl, and macOS 13 or later.
* **Admin console:** `zsmbd web`, in the same binary: settings, shares, user credentials, and live activity.
* **libsmbd:** the SMB server is an embeddable Zig module (`smbd`, root [src/smbd.zig](../src/smbd.zig)), and zsmbd is its host.

## Usage

`zsmbd help` and `--help` print this; a usage error prints the header and that command's lines ([src/usage.txt](../src/usage.txt), which a test holds identical to this block, at most 78 columns wide).[^user-usage-width]

```
usage: zsmbd [--config FILE|-] [--socket PATH] COMMAND
       zsmbd --version

  serve [--smb [ADDR:]PORT]       default 0.0.0.0:445 (0.0.0.0:4450 as user)
        [--share 'NAME PATH [OPTION...]']
                                  ephemeral
        [--run-as NAME]           as root: run as NAME once its ports are
                                  bound
  set [KEY [VALUE]]               show the settings, or one; or set one
  user [NAME]                     list the users; show one, or add it
  user NAME passwd|nopasswd       set its SMB password (prompted), or clear
                                  it; adds a missing user
  user NAME del                   delete it
  share [NAME]                    list the shares, or show one
  share NAME [PATH] [OPTION...]   add it (PATH needed), or change it
  share NAME del                  delete it
  web [ADDR:]PORT                 run the admin web console (ADDR: 127.0.0.1)
                                  until stopped; prints its sign-in link
  hash [LOGIN]                    hash an SMB password; with LOGIN, print a
                                  config-file user line
  bench seed DIR [--mib N]        on the server: write N MiB (default 1024) to
                                  DIR/zsmbd-bench.bin, for bench run to read,
                                  and the host's facts to DIR/zsmbd-bench.txt,
                                  making DIR if missing
  bench run ROOT [--mib N] [--block KiB] [--files N]
                                  on a client: time the share mounted at ROOT
                                  (defaults: 1024 MiB, 1024 KiB, 1000 files)
  help

Examples, in part:
  set encrypt yes                 a setting: commands take config-file lines
                                  like these, and lists print them
  user hal NT_HASH                a user; listed as user hal passwd (or
                                  nopasswd), never with its hash
  share docs /srv/docs ro guest comment=Team
                                  a share; OPTIONs at most once each: ro or
                                  rw, guest or noguest, comment=TEXT; a change
                                  sets only those given
  --config /etc/zsmbd.conf        keeps settings, users, and shares in a
                                  plain-text file, editable by hand, mode 0600
                                  (it holds password hashes); user, share,
                                  set, and web need it
  serve                           without --config: the store is in memory,
                                  ending with the run
  --config - serve --run-as ftp < zsmbd.conf
                                  serve only: the file's lines from stdin, in
                                  memory, unchangeable until serve exits; as
                                  root, read before it binds its ports and
                                  runs as ftp (with its groups), so ftp never
                                  reads the file, as it must with --config
                                  FILE; a root serve without --run-as warns
  serve --share 'tmp ./tmp ro'    ephemeral: a share line without its "share",
                                  repeatable, PATH maybe relative; in memory,
                                  unchangeable, and never a stored share's
                                  name
  user hal passwd < pw.txt        passwords come from stdin, one per line,
                                  unechoed at a terminal
  --socket /run/zsmbd.sock        where a running serve hears share, user, and
                                  setting changes from the CLI and web console
                                  (default: FILE.sock, beside the config file;
                                  none disables it)
  web 8080                        signs in with a token, new each run, printed
                                  in a link when it starts
```

## Protocol
* **Dialect:** SMB 3.1.1 or later only; signing required by default (§7.3).
* **Signing:** AES-GMAC if the client's SIGNING_CAPABILITIES (MS-SMB2 2.2.3.1.7) lists it before AES-CMAC, else AES-CMAC; neither listed gets `STATUS_SMB_NO_SIGNING_ALGORITHM_OVERLAP`; no HMAC-SHA256. Interim responses go unsigned (MS-SMB2 3.3.4.2) (§7.4).
* **Authentication:** SPNEGO with NTLMv2 only; no Kerberos (§7.4).
* **Guests:** anonymous sessions can't sign or encrypt, so guest shares work only with `signing_required` and `encrypt` both `no`; while either is on, `serve` and share and setting changes warn, naming what to turn off (§7.4).
* **Locks:** byte-range locks never wait: a conflicting LOCK gets `STATUS_LOCK_NOT_GRANTED` at once, all or nothing, whatever its flags; they bind SMB clients only, not the host's processes (§7.6).
* **Unlocks:** an unlock must match one of the handle's locks exactly, else `STATUS_RANGE_NOT_LOCKED`; a range past 2^64 − 1 is `STATUS_INVALID_LOCK_RANGE`, checked for every element first (MS-FSA 2.1.5.8, 2.1.5.9) (§7.6).
* **Leases:** a file CREATE asking for a lease (OplockLevel `LEASE` and an `RqLs` context, V1 or V2) gets `READ_CACHING` if asked, else none; never handle or write caching, directory leases, or a lease on a file with byte-range locks (§7.6).[^user-leases]
* **Lease replies:** in the context's version; V2 with the ParentLeaseKey of the context that made the lease (MS-SMB2 3.3.5.9.11). NEGOTIATE advertises `SMB2_GLOBAL_CAP_LEASING`. Read leases let Linux's client cache and read ahead.[^user-leases]
* **Lease keys:** a connection holds at most 8 leases on one file; a CREATE under another key gets lease state 0, not an error, as clients use one key per file (§7.6).[^agent]
* **Lease contexts:** an `RqLs` context's data is exactly 32 bytes (V1) or 52 (V2), else the CREATE fails with `STATUS_INVALID_PARAMETER` (MS-SMB2 3.3.5.9), as it does for a second `RqLs` context, which MS-SMB2 leaves open.[^agent]
* **Lease breaks:** a lease breaks to none before an open under another key or connection writes, locks, resizes, copies chunks into, supersedes, or overwrites its file (MS-FSA 2.1.4.12); a break that can't be queued (no memory, or 1,024 already waiting) drops its connection (§7.6).[^user-leases]
* **Break notifications:** unsigned, unsealed (no session), and needing no acknowledgment (MS-SMB2 3.3.4.7), so the change goes on at once, with no grant until it's done. A LOCK breaks leases once its locks are granted; an unlock or a refused lock breaks none.[^user-leases]
* **Break timing:** none goes out before the reply to a frame that may have granted a lease is written or its connection drops, as a client ignores a break for a lease it doesn't hold yet (MS-SMB2 3.2.5.19.2) and would trust the grant (§7.6).[^agent]
* **Limit:** a byte-range lock blocks lease grants on its file and breaks those held, so a user who can only read a file can keep every client from caching it, as a cached read would bypass the lock. MS-FSA 2.1.4.12 breaks on LOCK too; refusing grants is zsmbd's choice.[^agent]
* **Limit:** changes made on the host, not through zsmbd, break no lease, so a client may read stale data until it closes the file; so does Samba's Linux default (`kernel oplocks = no`), and macOS has nothing like Linux's `F_SETLEASE`.[^agent]
* **Limit:** leases are per connection, not client GUID, so a client's two connections to one file break each other's lease; a lease key reused for another file isn't refused (MS-SMB2 3.3.5.9.8).[^agent]
* **Limit:** breaks go unsigned and unsealed to signed and encrypted sessions too (MS-SMB2 3.3.4.1.4 seals responses, which a break isn't; 3.3.4.7 sends it with SessionId 0), so an on-path attacker learns a lease key and that its file changed, and can forge or drop breaks.[^agent]
* **Unsealed breaks:** a forged break only makes the client read again; a dropped one leaves its cache stale until it closes the file. Samba's breaks are plain too (`smbd_smb2_break_send`); macOS 27.2 and Windows 11 (build 26300) act on them while encrypted.[^agent]
* **Writeback:** on Linux, a WRITE not asking to write through starts its writeback (`sync_file_range`, `SYNC_FILE_RANGE_WRITE`) without waiting, so a FLUSH doesn't wait for gigabytes held dirty; a write-through WRITE or file waits for `fsync`. Elsewhere the kernel decides.[^user-writeback]
* **Limit:** a file written and deleted within the kernel's writeback delay (30 s on Linux) still reaches the disk, and a WRITE can wait while the disk's queue is full.[^user-writeback]
* **CREATE contexts:** only `MxAc` (maximal access), `QFid` (file ID), and `RqLs` are answered; others are ignored, as not granted (§7.6).
* **Directory classes:** directory, full, both, ID-both, ID-full, and names; others are `STATUS_INVALID_INFO_CLASS` (§7.6).
* **File classes:** basic, standard, internal, EA, access, position, mode, alignment, all, network open, attribute tag, stream, normalized name, name, and full EA (`STATUS_NO_EAS_ON_FILE`); basic, all, network open, and attribute tag need `FILE_READ_ATTRIBUTES` (§7.6).
* **File system classes:** volume, size, full size, device, attribute, and sector size; security queries get a synthesized descriptor granting Everyone the tree's access (§7.6).
* **Short buffers:** short of a class's fixed part is `STATUS_INFO_LENGTH_MISMATCH`; a variable-size class gets what fits and `STATUS_BUFFER_OVERFLOW` (§7.6).
* **SET_INFO:** times, size (end of file, allocation), disposition, rename, position, mode, and read-only (the owner write bit); security descriptors are accepted and ignored; hard links are `STATUS_NOT_SUPPORTED`, EAs `STATUS_EAS_NOT_SUPPORTED`; the share root can't be renamed or deleted (§7.6).
* **IOCTLs:** validate-negotiate-info (drops the connection, §7.3), pipe transceive, server-side copy (`FSCTL_SRV_COPYCHUNK`, `FSCTL_SRV_COPYCHUNK_WRITE`, `FSCTL_SRV_REQUEST_RESUME_KEY`; the source needs read, the target write, and read too for `FSCTL_SRV_COPYCHUNK`), and set-sparse (no-op); DFS referrals are `STATUS_FS_DRIVER_REQUIRED`, others `STATUS_NOT_SUPPORTED` (§7.6).
* **Not supported:** SMB before 3.1.1, oplocks, handle and write caching, directory leases, multichannel, DFS, named streams, durable handles, and Windows ACLs.
* **Limit:** a CANCEL is verified only when flagged signed (MS-SMB2 3.3.5.16), so an on-path attacker can end a pending CHANGE_NOTIFY, forcing a re-list; refusing unsigned ones left clients waiting forever.
* **Limit:** AES nonces are random (11 bytes for CCM, 12 for GCM), not counters: a repeat under one key is negligible, not impossible.
* **Limit:** a pending CHANGE_NOTIFY keeps a copy of its session's signing or encryption key until it completes, at its handle's CLOSE or the connection's end, perhaps after a LOGOFF wiped the session's.
* **Limit:** the NTLM AUTHENTICATE MIC (MS-NLMP 3.2.5.1.2) is verified only when the client's MsvAvFlags say it sent one; otherwise SPNEGO's mechListMIC and the preauthentication-bound keys cover tampering.

## Resource limits
* **Connections:** at most 1,024, and 256 per IPv4 address or IPv6 /64; one not signed in (or, anonymously, on a share other than IPC$) within 60 s of accept is dropped (§7.2).
* **Opens:** per connection, file and directory opens up to a quarter of the soft `RLIMIT_NOFILE` (16 to 16,384); server-wide, that limit less one per allowed connection and 64 more (at least a quarter); 16 pipe opens per connection (§7.6).
* **Descriptor limit:** libsmbd never changes `RLIMIT_NOFILE`; `serve` raises the soft limit to the hard one (§2).
* **Requests:** 64 lock elements per LOCK, 1,024 locks per open, and 4,096 per file; at most 256 chunks of 1 MiB, 16 MiB in all, per copy-chunk request (else `STATUS_INVALID_PARAMETER`), and 16 MiB per frame; activity rows at most 256 KiB (§7.6, §8).
* **Sessions, trees, and notifies:** 64 sessions (finished or in progress) per connection, 256 trees per session, and 1,024 pending CHANGE_NOTIFYs per connection (§7.4).
* **Past a limit:** `STATUS_INSUFFICIENT_RESOURCES`, but for copy-chunk's own limits.
* **Frames:** once a frame's first byte arrives, or its write begins, it must finish within 60 s plus its size at 16 KiB/s, else the connection drops. A signed-in connection may idle; after a logoff, each frame must start within 60 s (§7.2).
* **Logons:** failed logons are answered at most one per 500 ms per host (IPv4 address or IPv6 /64), each at its turn; a success takes none; one whose turn would come after its sign-in deadline isn't checked, and its connection drops unanswered then (§5).
* **Logons without a cipher:** while encryption is required, refused (`STATUS_ACCESS_DENIED`) before the proof is checked.
* **Write watchdog:** a socket write over 2 KiB (an SMB frame, a console response, a control reply) fails at its timeout, even if it completes as the watchdog fires; without a task to spare, it goes unwatched (§7.2).
* **Limit:** a host behind the same NAT (or in the same /64) sending two guesses a second delays a real user's logon past its sign-in deadline: a lockout while it lasts. Pacing per user would let one guess at every user's password at once.
* **Limit:** with Linux's 1,048,576 descriptors, the server-wide cap bounds descriptors more than memory: about a million opens at a few hundred bytes each.
* **Limit:** on Linux, while all of TCP is short of memory (`tcp_mem`), a write of up to 2 KiB can block past its deadline; watching every write would cost each small reply a task hand-off.
* **Limit:** an unwatched write to a client that stops reading blocks its connection until the client leaves or is kicked.
* **Limit:** sessions in progress don't expire: a connection keeps up to 64, each at most 2 KiB, while it sends a frame a minute; the connection caps bound the total.
* **Limit:** directory work is linear but uncached: a wildcard of up to 1,024 bytes costs its length times each name's, per entry, and a missed lookup lists the directory for other spellings.

## Files
* **Confinement:** each share is confined to its real path: `..` and stream names are refused, and symlinks are followed only inside it (at most 40, by zsmbd, never the kernel) (§7.7).
* **Held roots:** one descriptor per directory and root path, shared by its trees and counted against the server-wide opens; at most 8 per root path (its directory now, and those trees still hold), else `STATUS_INSUFFICIENT_RESOURCES` (§7.7).
* **Limit:** the 8 count every client's trees, so a user who can write an outer share holding another's root can, by replacing it while keeping 8 trees on old ones, shut others out of the inner share until those trees close (`kick` ends them).
* **Names:** lookups fall back to Unicode simple case folding (statuses C and S), after a macOS volume's own matching; on macOS a file has one host path however it's spelled (§7.7).
* **Opens:** each acts on its own name in its own share: deleting or renaming a symlink acts on the link, and a hard link reached through two shares changes only through the share it was opened in (§7.7).
* **Renames:** every handle of the name, in any spelling the file system folds together, takes the new name (§7.6).
* **Share roots:** resolved at each TREE_CONNECT as realpath(3) does (relative to the current directory), following a symlink only where trusted, else the share is unavailable (`STATUS_BAD_NETWORK_NAME`, logged) (§7.5).
* **Trusted links:** in a directory of root's or the server's effective user's that no group or others can write, not at or beneath another share's root ([shared/trust.zig](../src/shared/trust.zig)).
* **Limit:** each TREE_CONNECT walks every share's root to find links inside them, so its cost grows with the shares; caching would miss hand edits, which `serve` isn't told of.
* **Limit:** a share whose root is unavailable isn't counted as another's root, though trees connected before may still use its old directory.
* **Hard links:** a file (not a directory) with more than one link is refused (`STATUS_ACCESS_DENIED`) before anything acts on it: always as root, else when its directory is writable by anyone but root and the server's user (§7.7).
* **Why links are refused:** whoever can write such a directory may have linked in any of the server's user's files on the volume; under `serve --run-as NAME`, links in NAME's own directories are served.
* **Changes by name:** an open without a descriptor (of a file the server can't read) changes times and the read-only attribute by name, only while the name still holds the file it opened.
* **Limit:** for such an open, a file swapped in between that check and the change (`fchmodat`, `utimensat`) goes unseen.
* **Races:** a final name swapped for a FIFO, a device, or another kind than planned is refused; a rename walks again when another came between its walk and the server lock (up to 8 times, then `STATUS_ACCESS_DENIED`) (§7.7).
* **Deletes:** the read-only attribute refuses delete-on-close and FileDispositionInformation; FileDispositionInformationEx with `FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE` (MS-FSCC 2.4.11.2) deletes anyway (§7.6).
* **Limit:** files hard-linked within a share (backups, `git clone --local`) are listed but refused where links are; use `serve --run-as NAME` and keep them in NAME's own directories.
* **Limit:** a share's or store file's path through a symlink in a directory another user owns or can write (`/tmp`, a user's home under a root `serve`) is refused; give the real path.
* **Limit:** on macOS, ACLs letting others write a directory aren't seen, so a link there is trusted and, not as root, a file with another link there is served.
* **Limit:** an open's descriptor follows its file if a local user moves it out of the share; an absolute link target must spell the share's root canonically.
* **Limit:** file system calls bypass `std.Io` (it lacks device numbers, birth times, allocated sizes, `statvfs`, and `pathconf`), so they can't be canceled.
* **Limit:** a share root moved or replaced keeps serving connected trees from their old directory, while their opens' saved paths are re-walked at the old path; clients see the change on reconnecting.
* **Limit:** in a Linux casefolding directory (`chattr +F`), a name found in another case keeps the client's spelling, so path checks can miss an open made through another spelling.
* **Limit:** the server lock covers a walk from `/` when a pending delete's name changed since its close's walk, and a Linux casefolding rename check; on a hung file system, that stalls every connection.
* **Limit:** an open through a symlink shares its target's state: a pending delete of the link makes opens of the target `STATUS_DELETE_PENDING` until the link's last handle closes, and deleting the target meanwhile replaces it.
* **Limit:** pending deletes still run when a tightening change drops their connection, as Windows deletes at handle close: the client asked while it had the right.
* **Limit:** on macOS, a share in a privacy-protected folder (Desktop, Documents, Downloads, removable and network volumes) waits for someone to answer the system's prompt on the server; Full Disk Access lifts it.
* **Limit:** names Windows's upcase table tells apart may fold equal here (the Kelvin sign and `k`, `ẞ` and `ß`, letters beyond the BMP).
* **Limit:** a rename through a path other handles don't share (a bind mount, or a share whose root lacks the new name) leaves them on the old name: their descriptors work, but a pending delete or descriptor-less attribute change fails as not found.

## Store
* **Storage:** one plain-text file, `--config FILE`, holding settings, users, and shares; without it `serve` keeps them in memory for the run; `--config -` (serve only) reads them from stdin, at most 1 MiB (§4).
* **Settings:** server_name (default: the host name to its first dot, upper-cased, at most 15 characters), workgroup (`WORKGROUP`), signing_required (yes), and encrypt (no); `set` and console changes apply at once (§5).
* **Setting values:** booleans `yes` or `no` (true/false, on/off, and 1/0 read too); text UTF-8, at most 64 bytes (`server_name` 15), without `\ / : * ? " < > |` or control characters, empty meaning the default.
* **Config file:** a record per line, named by its first word as the CLI command is: `set KEY VALUE`; `user NAME [NT_HASH]` (32 hex digits; none, no sign-in); `share NAME PATH [OPTION...]`. At most 16 MiB (§4).
* **Share options:** in any order, each at most once: `ro` or `rw` (default), `guest` or `noguest` (default), and `comment=TEXT`; zsmbd writes neither default.
* **Syntax:** fields split on spaces and tabs; `"…"` quotes all or part of one, with `\"` and `\\` its only escapes; zsmbd quotes a field that is empty or holds a space, tab, or quote. Lines may end in CRLF.
* **Errors:** an unknown record, setting, or option, a record given twice, an option repeated or contradicted (`ro rw`), or a malformed field fails the file, reported as `file:line`; file text in messages is escaped.
* **Comments:** blank lines and lines starting `#` after blanks. Edits keep them, the order, and unchanged records as written, rewrite a changed record in place, and add a new one after the last of its kind (§4).
* **Users:** an SMB password, stored as its NT hash, or none (no sign-in); only an empty password is refused. NT hashes are password-equivalent: the file is written 0600, zsmbd warns when group or others can access it, and copies of its text are wiped (§4).
* **Name rules:** UTF-8 without control characters (C0, DEL, or C1). A user name is 1 to 64 bytes, without `\`, `/`, `@`, or `"`. A share name is 1 to 80 bytes, without `\ / : * ? " < > |`, not `IPC$`. A comment is at most 256 bytes.
* **More name rules:** no name starts with `-`; `IPC$` is refused in any case; user names equal but for ASCII case are one user's; a share path is absolute (§5).
* **Share names:** names equal under Unicode simple case folding are one share's: the file and `serve --share` refuse a second, and `zsmbd share` changes the one there is. TREE_CONNECT takes the share as spelled, else one that folds equal.
* **Hand edits:** apply without a restart (settings at `serve`'s next reload, after a `set` or console change), checked by the CLI's rules, though a share's directory may be missing.
* **Hand edits and connections:** `serve` isn't told, so a tightening edit disconnects no one; clients keep what they have until they reconnect. Tighten with the CLI or console.
* **Reads:** only a regular file, walked as writes are, and, where links aren't trusted, without another hard link; a refused or unparsable file is reported once, and lookups keep the last good contents, refusing changes, until it changes (§4).
* **Writes:** replace the file atomically, synced, then its directory (a failed sync fails, unless the file system refuses directory syncs), walking from `/`; a symlink is followed only where the writer trusts it, and one elsewhere, to a missing file, or past 40 is refused (§4).
* **Edit conflicts:** a file replaced or changed since it was read (inode, size, or modification time) is refused: try again. Nothing is written that wouldn't load (§4).
* **Modes:** an edit keeps the file's mode, at most 0600, clearing group and others' write where links aren't trusted; a new file is 0600; only a write makes a missing directory.
* **Owners:** as root, a file in a root-owned directory no group or others can write keeps its owner (new files are root's); elsewhere it takes the directory's owner and group, so `serve --run-as NAME`'s files stay NAME's (§4).
* **Limit:** making a missing directory for the config file follows symlinks, so one another user planted can make root create empty directories where it points; the write that follows refuses the link.
* **Limit:** in a root-owned, group-writable directory (`root:GROUP 2770`), a root edit leaves the file `root:GROUP` 0600, which `serve --run-as NAME` can't read, so its next start exits 1; give NAME the directory.
* **Limit:** a config in version control keeps its NT hashes there too; serve one from stdin (`--config -`) to keep them out.
* **Limit:** two processes writing the config file at once can lose one's change.

## CLI
* **Commands as records:** `zsmbd KIND NAME [FIELD...]` reads as the config file's line of that kind, so a line runs as a command (but for a hash, never in argv); its quoting isn't a shell's, so `$`, `` ` ``, and `\` need shell quoting.
* **Help:** `--help` prints the full usage, as `help` does, or after a command its synopsis; exit 0. Synopses are in [Usage](#usage).
* **set:** no KEY lists the four settings as `set` lines with the values in effect (the default server name as clients see it); KEY alone shows one; KEY VALUE sets it. An unknown KEY is a usage error; a bad VALUE fails, naming the key.
* **user:** NAME alone shows it, or adds it without a password; `passwd` (prompted; at most 1,023 bytes) and `nopasswd` set or clear the password, adding a missing user; `del` deletes.
* **Adding:** prints `zsmbd: added user NAME` or `zsmbd: added share NAME` on stderr, so a mistyped name shows.
* **share:** lists ephemeral shares commented out after a note; NAME alone shows one, ephemeral ones from `serve`'s list; changing or deleting one fails. A change's PATH is the field after NAME if it starts with `/`, an existing directory; `comment=` clears.
* **Flags:** `--config FILE` or `-`, `--socket`, listen addresses, `serve --share`, and `serve --run-as`; each new flag needs a reason.
* **Secrets:** never in argv. SMB passwords enter only through the CLI (a line of stdin, unechoed at a terminal) or the console, and are hashed; NT hashes enter only through the config file and `--config -`.
* **Usage errors:** no command; an unknown command, option, field, or setting; a missing value; an extra argument; a malformed `--share`; a listen host that isn't an IP address: say what's wrong, print the synopsis (or whole usage), and exit 2.
* **Failures:** others (a missing directory, a name or value the rules refuse) exit 1.
* **Stores:** unknown commands, `hash`, and `bench` open none; `user` and `share` list a running `serve`'s users and shares if it reads this store (`list sources`), else the store's, warning when one answers for another; with no `serve`, nothing is said of it.

## bench
* **Purpose:** times an SMB client, through the OS's file APIs, against a mounted share from any server, so users can measure their network and compare servers.[^user-bench]
* **seed:** on the server, writes `DIR/zsmbd-bench.bin`, N MiB from a fixed seed, replacing it; DIR is in the share. `run` then reads across the network, not from the client's cache.[^user-bench]
* **Server facts:** `seed` also writes `DIR/zsmbd-bench.txt`, `NAME VALUE` lines: `build` (program, version, target, optimize mode, hardware or software AES), `os` (uname's system, release, machine), `cpu` (model if known, threads), `fs` (type, free GiB), `seeded-at` (UTC).[^user-bench-info]
* **Memory file systems:** `seed` warns of a DIR in memory (tmpfs, ramfs), where `write-seq` wouldn't reach a disk.[^user-bench-info]
* **Seed's DIR:** made, with its parents, mode 0755 if missing; refused (exit 1) if a user other than the caller and root owns it or group or others can write it; files are written aside and renamed over, so a link there is replaced, never written through.[^review-15af5df]
* **run:** works in `ROOT/zsmbd-bench`, removing one an interrupted run left, and removes it after.[^user-bench]
* **Bounds:** `--mib` 1 to 65,536; `--block` 4 to 16,384 KiB; `--files` 1 to 100,000; each flag at most once, `seed` only `--mib`; else a usage error (exit 2) saying what's wrong (`zsmbd: bench: --mib takes 1 to 65536`) before the synopsis.[^agent]
* **Failures:** a failed step prints `zsmbd: bench: STEP: WHY` and exits 1; zsmbw's start `zsmbw: bench:`.[^agent]
* **Facts:** `run` first prints the share's `zsmbd-bench.txt` as `server-NAME VALUE` lines (a note on stderr if missing), then `client-build`, `client-os`, `client-cpu`, and `client-mount`; no host, user, or path names, since results are shared.[^user-bench-info]
* **Client mount:** on Linux, `client-mount` gives the mount's type and `vers`, `seal`, `sign`, `cache`, `actimeo`, `rsize`, `wsize`, and `rasize` (`/proc/self/mountinfo`); on macOS, its type.[^user-bench-info]
* **Client session:** on Linux, `client-session` is `SMB DIALECT, signed`, `unsigned`, or `encrypted (CIPHER)`, from `/proc/fs/cifs/DebugData`.[^user-bench-info]
* **Share's links:** `run` follows ROOT as given but no symlink inside it: it enters `zsmbd-bench` and `small` only if still the directories it made, and creates `big`, `lat`, and small files new, failing if one is there.[^review-15af5df]
* **Share's files:** `run` opens `zsmbd-bench.txt` and `zsmbd-bench.bin` only as regular files (else the run fails), reading the `.bin` only up to its size when opened.[^review-15af5df]
* **Untrusted facts:** the server writes `zsmbd-bench.txt`, so `run` reads at most 4,096 bytes and 32 lines of it, keeps only `NAME VALUE` lines whose NAME is at most 32 lowercase letters, digits, and `-`, and escapes VALUE but for printable ASCII (`\xNN`, `\\`).[^agent]
* **Measurements:** one `NAME VALUE UNIT` line each, one decimal, in this order, small files being 4 KiB and the latencies from 1,000 stats of one file:[^agent]
  * `write-seq` (MiB/s): N MiB written in `--block` writes, then synced.
  * `read-seq` (MiB/s): `zsmbd-bench.bin` read in `--block` reads; without it, a note on stderr instead.
  * `create-small`, `stat-small`, `read-small`, `delete-small` (files/s): `--files` small files.
  * `list-small` (entries/s): listing their directory.
  * `stat-latency-p50`, `stat-latency-p99` (us): the stats' median and 99th percentile.
* **Repeating:** `seed` again (or remount) before each repeat, else the client's cache answers `read-seq`.[^agent]
* **Prior art:** the measurements follow the [performance baseline's](../DEVELOPMENT.md#performance-baseline); reads aren't direct I/O, which allowed one request in flight and so measured round trips there.[^agent]
* **Limit:** only Linux says what the client negotiated, and not its signing algorithm; on macOS and Windows ask the OS (`smbutil statshares -a`, `Get-SmbConnection`), as zsmbd runs no other program.[^agent]
* **Limit:** `client-session` finds the mount's session by `\\HOST\SHARE`, without the port, as `DebugData` does, so two mounts of one share through different ports both report the first's.[^agent]
* **Limit:** `server-` lines describe the host as `seed` found it, whatever then serves the share; on Windows, zsmbw's `client-` lines give only build, OS, and threads.[^agent]
* **Limit:** the client's attribute cache may answer the stats instead of the server (on Linux, mount with `actimeo=0`).[^agent]
* **Limit:** `seed` follows DIR's path as given, so whoever can write a directory on it can send the new files elsewhere, though never through an existing file; Windows ACLs aren't checked, as zsmbd doesn't run there.[^review-15af5df]
* **Limit:** the server can still stall `run` by swapping a FIFO in for a small file after it's made; interrupt it.[^review-15af5df]
* **Limit:** zsmbd doesn't run on Windows; there, `zsmbw bench run` runs the same code ([test/clients/](../test/clients/README.md)).[^agent]

## serve
* **Defaults:** SMB `0.0.0.0:445` for root, else `:4450`.
* **File Sharing:** on macOS, launchd holds port 445 while File Sharing is on, and `serve`'s error says to turn it off; with it off, anyone may listen on 445 at `0.0.0.0` or `[::]`, but a particular address, loopback included, needs root (macOS 27.2).
* **Ephemeral shares:** `serve --share`'s, split and quoted as the file is, PATH perhaps relative, live in memory and can't be changed (the console answers 409, its controls disabled); a stored name or missing directory exits 1, a malformed one 2 (§4).
* **Privileges:** as root, `serve --run-as NAME` raises `RLIMIT_NOFILE`, binds SMB, makes the control socket NAME's, then drops to NAME and its groups, verified, before any request (§2, §8).
* **--run-as NAME:** empty is a usage error; NAME must be able to read `--config` (else exit 1); `--config -` is read first. Naming yourself is a no-op; another user without root exits 1.
* **Signals:** SIGTERM and SIGINT stop `serve` (libsmbd `stop`, then the control socket) and `web`, exiting 0; a second signal kills at once.
* **Tightening changes:** disconnect the affected connections: read-only on, guests off, a share moved or deleted, a password cleared or changed (an overlapping logon checks again), `signing_required` on, or `encrypt` on (§7.4, §8).
* **Affected connections:** for `signing_required`, those whose NEGOTIATE didn't require signing; for `encrypt`, every session. Relaxing changes apply to new connections.
* **Limit:** when NAME can't write the socket's directory, the socket stays at stop and the next start replaces it; on musl, NAME comes from `/etc/passwd` and `/etc/group` only.
* **Limit:** a stored share given an ephemeral share's name (a hand edit, or the CLI, which can't see ephemeral shares) is left out of `serve`'s lists until it restarts.
* **Limit:** a root `serve` without `--run-as` warns once and handles requests as root: parsing, file access (linked files refused), a share of `/`, and a console token worth root; bind 445 with `setcap cap_net_bind_service` or `AmbientCapabilities` instead.

## Control socket
* **Where:** a Unix socket beside `serve`'s config file (`FILE.sock`; none for an in-memory store); `--socket PATH|none` overrides; a path over 100 bytes disables it, with a warning (§8).
* **Trust:** mode 0600; `serve` answers only its own user and root. Clients trust a socket bound by themselves or root; root also one bound by the file's owner if every directory up to `/` is root's or the owner's, not group- or other-writable (§8).
* **Requests:** one line of at most 256 bytes: `share NAME`, `user NAME` (NAME 1 to 128 bytes), `settings`, `kick ID`, `list users`, `list shares`, `list activity`, or `list sources`; each read and write gives up after 2 s at both ends.
* **Changes:** re-read the store and apply the tightening rule.
* **Replies:** `ok N` (for `settings`, the connections dropped); `err TEXT`; or `list N` and N lines, at most 1 MiB in all.
* **Errors:** refusals (`empty request`, `bad request`, `unknown command`, `no such connection`, `the config file's path has control characters`) or failures (`it can't read its config file: PROBLEM` or `; its log says why`, `out of memory`, an error name).
* **List lines:** tab-separated. A share: `NAME`, `PATH`, `read-only`, `guest`, and `ephemeral` where they hold, `# COMMENT` if any. A user: `NAME`, then `password` or `no password`. Activity: one line of JSON. Sources: the config file's canonical path, `memory`, or `stdin`.
* **Clients:** escape a reply's control characters and non-UTF-8 bytes as `\xNN`, refuse list lines with control characters, and report an `err` apart from failing to ask; after an `err` to a change, the CLI warns it's saved but not applied (exit 0), the console with a `warning`.
* **Changes reach `serve`:** the CLI and console first ask a running `serve` its source, refusing a change to a file it doesn't read (exit 1, or 409) or when it can't be asked (exit 1, or 502); with no answer, permission denied, or `--socket none`, it goes ahead.

## Web console
* **Process:** `zsmbd web [ADDR:]PORT` (a bare port is `127.0.0.1`; no default port; no TLS) runs until SIGTERM or SIGINT. It edits the file as the CLI does, and takes shares, users, and activity from `serve`; with none, the file's lists and no activity (§8).
* **Routes:** POST `/api/login` (`{"token"}`, answering `{"ok":true,"session"}`); with a session, POST `/api/logout`, GET `/api/me` and `/api/activity`, POST `/api/kick` (`{"id"}`), GET, PUT, and DELETE (`?name=`) `/api/shares` and `/api/users`, GET and PUT `/api/settings`. JSON, at most 64 KiB.
* **Share bodies:** PUT `/api/shares` takes `name`, `path`, `comment`, `read_only`, and `guest_ok`, replacing every field; unknown fields are refused (400), so a misspelled one can't leave a share writable.
* **User bodies:** PUT `/api/users` takes `name`, `password` (empty or absent: unchanged), and `no_password`, adding a missing user; unknown fields are refused.
* **Settings bodies:** PUT `/api/settings` takes keys with string or boolean values, all in one rewrite.
* **Share changes:** need `serve`'s shares from a running `serve`, else 502.
* **Answers:** PUT and DELETE answer `{"ok":true,"disconnected":N}`, plus `"warning":"TEXT"`, shown on the page, when a running `serve` didn't apply the change or wasn't told. Kick answers 404 for no such connection, 503 with no `serve`.
* **Permission denied** on the control socket: lists come from the file and changes go ahead, but activity and kick answer 502.
* **Errors:** `{"error"}`: 400 bad request, 401 no session or wrong token, 403 no `X-Zsmbd`, 404 not found, 409 ephemeral share or `serve` reading another file, 413 body over 64 KiB, 417 `Expect`, 421 foreign `Host` on loopback.
* **Server errors:** 500 a store error (with file and line) or no memory; 502 `serve` can't be asked or sends an unreadable list.
* **Limits:** 30 s for each request to arrive and each response write; at most 64 console connections, 16 per host. The page's CSP admits only its own script, by a SHA-256 computed at build time.
* **Sign-in:** each run prints a random 32-byte token in a link (`http://ADDR/#token=TOKEN`), as Jupyter does; the page trades it for a session, which lasts 12 hours, extended on use, kept in `sessionStorage` and sent as `Authorization: Bearer SESSION`; no cookies (§8).
* **Sessions:** the token and sessions end with the process; a 401 signs the page out, saying the session ended.
* **Requests:** every POST, PUT, and DELETE must send `X-Zsmbd: 1`; no CORS; a loopback console (127/8, `::1`, IPv4-mapped 127/8) answers only to loopback `Host` names.
* **Limit:** the console manages only a file; a store `serve` keeps in memory is out of reach.
* **Limit:** the per-host cap does nothing on loopback: a local user can hold all 64 connections, reconnecting at least every 30 s.
* **Limit:** whoever holds the token is the administrator; no accounts or roles. It is on the terminal that started `zsmbd web` (a service's journal, perhaps) until that exits; restart it to retire the token.
* **Limit:** no TLS: off loopback, tokens and SMB passwords cross plain HTTP; tunnel to a loopback console instead.
* **Limit:** off loopback, any `Host` is answered, so a DNS-rebinding page reaches the console as same-origin, but can't sign in without the token.

## Status
* **Status:** built, but for the rest of the browser UI; results in [DEVELOPMENT.md](../DEVELOPMENT.md#test-results). macOS 27.2 and Windows 11 clients are checked in VMs with [`zsmbw`](../test/clients/README.md), and Finder and Explorer by hand.
* **Deferred:** the rest of the browser UI (next), per-share user lists (one-user mode), console privilege separation, a hard-link override, and file ID generations, planned in [DEVELOPMENT.md](../DEVELOPMENT.md); a pluggable file system for libsmbd is considered there.
* **Removed:** 0.4's INI config file, users file (`--users`), `get`, subcommands, name rules, and syntax hints; 0.3's SQLite (`--db`), web passwords and `admin`, secrets in argv, relaxing-change kicks, strength meter, WebAssembly hasher, and `serve --web` ([CHANGELOG.md](../CHANGELOG.md)).
* **Unresolved:** none.

[^user-bench]: The user's request, 2026-12-24: a portable benchmark in the next release, its server step named (`seed`) rather than a flag.
[^user-bench-info]: The user's request, 2026-12-24: `seed` writes the server's facts, and `run` relays them, then gives its own.
[^user-leases]: The user's go-ahead, 2026-12-24, to fix Linux's one-READ-at-a-time reads with read leases, after a measurement showed Samba as slow without them.
[^user-writeback]: The user's go-ahead, 2026-12-25, to improve write speed, choosing this over tuning advice once a lower `vm.dirty_background_bytes` confirmed the gain (DEVELOPMENT.md, P7).
[^review-15af5df]: The security review of `15af5df`, 2026-12-25 (R51, R52, R57): its proposed fixes.
[^agent]: Suggested by an agent, with no source.
[^user-usage-width]: The user's limit, 2026-12-25: help's text may be up to 78 columns wide.
