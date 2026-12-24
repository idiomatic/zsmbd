# zsmbw: the client workload

`zsmbw` runs in a macOS or Windows guest and exercises the guest's own
SMB client against a running zsmbd through the OS's file APIs, one
`PASS`, `FAIL`, or `SKIP` line per step. Where
[zsmbt](../torture/README.md) speaks SMB itself and
[test/interop](../interop/README.md) automates Linux's clients, `zsmbw`
covers the redirectors of macOS (`mount_smbfs`) and Windows. It is Zig,
cross-compiled, and imports only `std` and zsmbd's
[src/bench/](../../src/bench/root.zig): a guest may lack Python or Perl
(the macOS 27.2 image has no `python3`), so nothing else runs there, no
shell or PowerShell script included (agentic's Guest tools rule).
`zsmbw client` mounts the shares, checks the connection, runs the
client tools whose own I/O patterns matter, runs the steps, and
unmounts.

```bash
zig build clients
```

This installs `zig-out/clients/TARGET/zsmbw` (`zsmbw.exe` on Windows)
for `aarch64-macos`, `x86_64-macos`, `aarch64-windows`, and
`x86_64-windows` (ReleaseSafe; libc only on macOS), and
`zig-out/bin/zsmbw` for this host, for `seed`.

## Seed, then run

```bash
zig-out/bin/zsmbw seed var/clients/pub var/clients/ro
```

`seed`, on the server host, makes the fixture in two empty or missing
directories (a non-empty one is refused, exit 1): the read-write share
gets `f1.txt` to `f200.txt` (`file N`), `big.bin` (20,000,000 bytes from
a fixed-seed SplitMix64, so the guest knows its SHA-256 without asking
the host), and `sub/deep/x.txt`; the read-only share gets `r.txt`.
Serve them as `pub` and `ro`, with a user:

```bash
(umask 077; zsmbd hash hal > var/clients/zsmbd.conf)
zsmbd --config var/clients/zsmbd.conf serve \
  --share 'pub var/clients/pub' \
  --share 'ro var/clients/ro ro'
```

`zsmbw run RW_ROOT RO_ROOT` runs every step against shares mounted
already (by hand, or as `client` does it), then prints a summary to
stderr. Each step works in a directory of its own,
`zsmbw-work/STEP` in the read-write share, which it must leave empty (a
passing step that leaves files, such as AppleDouble `._` files, fails,
naming them); a failed step's leftovers are removed, and the run ends by
removing `zsmbw-work`, leaving the share as seeded. A run stopped midway
leaves `zsmbw-work`, which the next run removes first. The exit status
is 0 if no step failed, 1 if any did, and 2 for a usage error; `--help`
and `--version` print to stdout.

## zsmbw bench

`zsmbw bench run ROOT [--mib N] [--block KiB] [--files N]` is
`zsmbd bench run`, the same code, for Windows guests, where zsmbd
doesn't run; seed with `zsmbd bench seed` on the server host. Its
lines and limits are in the
[reference](../../docs/reference.md#bench).

## zsmbw client

```
zsmbw client HOST [--expect signed|encrypted]
                  [--user NAME] [--port N] < password
```

Defaults: `signed`, `hal`, and 4450. The password is one line of stdin
(unechoed when typed). HOST, the user, and the password must be UTF-8:
the host, user, and password reach PowerShell as UTF-8, and a password
typed in another console code page would become another password, so
it is refused (exit 1; `chcp 65001` sets the console to UTF-8), as is a
HOST or user that isn't (exit 2). `client` runs on macOS and Windows only, a usage
error elsewhere. Its own lines come before and after the steps':

```bash
# macOS guest (the password: yours)
printf '%s\n' PASSWORD | ./zsmbw client 192.168.64.1
```

```powershell
# Windows guest
'PASSWORD' | .\zsmbw.exe client 192.168.64.1 `
  --expect encrypted
```

| Line | macOS | Windows |
|---|---|---|
| `mount-pub`, `mount-ro` / `map-pub`, `map-ro` | `mount_smbfs -N //USER:PASSWORD@HOST:PORT/pub` on a new directory under `$TMPDIR` (the note: where) | `New-SmbMapping -TcpPort PORT` (omitted at 445) to the highest free drive letters, `Z:` down (the note: which) |
| `dialect` | `smbutil statshares -m`: `SMB_VERSION SMB_3.1.1` | `Get-SmbConnection`, a row each for `pub` and `ro`: `Dialect 3.1.1` |
| `signed` or `encrypted` | `SIGNING_ON TRUE`, or `SMB_CURR_ENCRYPT_ALGORITHM` other than `OFF` (macOS 27.2: `AES-128-GCM`); a FAIL lists the lines naming `SIGN` or `ENCRYPT` | `Signed`, or `Encrypted`, `True` |
| Tools | `rsync`, `ditto`, and `cp-c`: `rsync -a` and `ditto` of a 50-file tree, and `cp -c` of `f1.txt`, each compared by `zsmbw` and removed | `robocopy`: `/E` of a 50-file tree (exit below 8), compared and removed |
| Then | the steps, as `run`; `unmount` (`umount`) | the steps, as `run`; `unmap` (`Remove-SmbMapping`) |

The shares are unmounted after a failure too; a failed mount ends the
run before the steps. A tool that can't be started (missing, say) is a
`FAIL` of its line, and the run goes on; anything else that stops
`client` early is a `FAIL client` line, and the summary still follows.

On Windows, PowerShell runs with `-Command -` and gets its script,
password included, on stdin, so no process's arguments hold the
password. PowerShell reads that stdin in the console's code page, so
the host, user, and password go in as Base64, decoded as UTF-8 in the
script, which is then ASCII whatever they hold. On macOS the password
can't stay out of the arguments:

* **Limit:** `mount_smbfs` takes the password only in its URL, so it is
  in that process's arguments, visible to the guest's other processes;
  use a test-only password.
* **Limit:** on Windows, PowerShell script-block logging (event 4104),
  where a policy turns it on, records the script, and in it the
  password, Base64-encoded; use a test-only password.
* **Limit:** `zsmbw` reads the password as UTF-8 bytes, which is what
  arrives from `printf` on macOS. Windows PowerShell 5.1 pipes text to
  a program in `$OutputEncoding` (ASCII by default, so other
  characters become `?`), and a password typed at the console arrives
  in its code page; for a non-ASCII password there, set
  `$OutputEncoding = [Text.UTF8Encoding]::new($false)` before piping
  it.

Notes:

* `HOST` is the Mac's address on its VMs' bridge, here `192.168.64.1`,
  but it can differ between boots (`ifconfig bridge100` shows it), and it
  exists only while a VM runs: start the VM, then `serve` on it.
* On macOS, a process's first access to a network volume waits on a
  privacy prompt ("would like to access files on a network volume");
  allow it once in the guest's window before scripting.
* A Windows mapping belongs to the logon session that made it, here
  `zsmbw`'s own; Explorer in another session doesn't see it.

## Steps

Expected errors are std.Io's names for the OS's codes (macOS errno,
Windows Win32 errors), or the Win32 error itself where `zsmbw` calls
kernel32. A note after `PASS` says which outcome was seen.

| Step | Checks | macOS | Windows |
|---|---|---|---|
| `list` | The root's listing holds all 202 fixture names | | |
| `stat-deep` | `sub/deep/x.txt` is a 5-byte file | | |
| `read-big` | `big.bin`: 20,000,000 bytes and the known SHA-256 | | |
| `write-big` | 20 MB written, read back, the same SHA-256 | | |
| `copy` | The OS's copy of `big.bin`, then its SHA-256 | `copyfile(3)`, `COPYFILE_ALL \| COPYFILE_CLONE` (clone, else copy) | `CopyFileW` (a server-side copy) |
| `mkdir` | A directory made, stat as one, removed | | |
| `write-append` | A second line written at the end; both read back | | |
| `rename` | Old name gone, content under the new | | |
| `case-rename` | `b.txt` to `B.txt`: the listing shows `B.txt` exactly | | |
| `case-lookup` | `Mixed.txt` opened as `CASE-LOOKUP/mIXED.TXT` | | |
| `rmdir-nonempty` | Removing a directory with a file: `DirNotEmpty` | | |
| `rm`, `rmdir` | Deleted, then stat: `FileNotFound` | | |
| `unicode` | `café ☃.txt` (NFC): created, stat, deleted by that name, with no listing between | See [macOS client oddities](../../DEVELOPMENT.md#macos-client-oddities) | |
| `unicode-listing` | The name is listed as NFC or NFD (noted), and deleted by the name listed | NFD (macOS 27.2) | NFC (Windows 11) |
| `longname` | A 200-character name: created, stat, deleted | | |
| `tree` | 50 files in `src/a/b`, copied file by file as a walk finds them, compared, removed | | |
| `timestamps` | Modification time set through an open file (std.Io can't set a path's on Windows) to 2020-01-02 03:04:05 UTC reads back to the nanosecond | | |
| `delete-open-file` | Deleted while open, then closed: gone | `unlink`, gone at once | `FILE_SHARE_DELETE`, `DeleteFileW`, then `ERROR_FILE_NOT_FOUND` |
| `dir-rename` | A directory with a file, renamed | | |
| `big-move` | 20 MB written, moved into `sub/`, size checked, deleted | | |
| `ro-read` | `r.txt` read from the read-only share | | |
| `ro-write-refused` | Creating a file in the read-only share is refused (noted) | `ReadOnlyFileSystem` (`EROFS`, macOS 27.2) | `AccessDenied` |
| `free-space` | More than 0 bytes free (noted) | `statfs`, and the file system's type | `GetDiskFreeSpaceExW` |
| `readonly-attr` | `FILE_ATTRIBUTE_READONLY` set; overwrite and delete refused, `ERROR_ACCESS_DENIED`; content kept; cleared (on a failure too, so the step's files can be removed); deleted | SKIP | |
| `sharing-violation` | An open with no sharing; a second open: `ERROR_SHARING_VIOLATION` | SKIP | |
| `byte-range-lock` | `LockFileEx` of 0–3 on one handle; 2–5 on another: `ERROR_LOCK_VIOLATION`; granted once unlocked | SKIP | |
| `named-stream-refused` | Creating `s.txt:extra`: `ERROR_INVALID_NAME` (zsmbd has no named streams) | SKIP | |
| `rename-dir-with-open-file-refused` | `MoveFileExW` of a directory holding an open file: `ERROR_ACCESS_DENIED` | SKIP | |
| `flock` | `LOCK_EX \| LOCK_NB` held; the same from another process (a child, `zsmbw flock-probe`, internal): `EWOULDBLOCK`; a second descriptor of this process is tried too, and noted | macOS 27.2 grants the same process locally | SKIP |
| `xattr` | `com.example.t` set, read back, removed (then `ENOATTR`) | | SKIP |
| `tags` | `com.apple.metadata:_kMDItemUserTags` (a Red tag's property list), likewise | | SKIP |
| `fcntl-lock` | An `F_SETLK` write lock: granted, or `ENOTSUP` (macOS 27.2's known answer), noted | | SKIP |

macOS 27.2's `flock`, from a capture: the first lock sends one SMB LOCK
(exclusive, fail-immediately, the whole file); a second descriptor of the
same process is then granted, and another process refused
(`EWOULDBLOCK`), both locally, with nothing on the wire. So `flock`
expects the refusal from another process, not from a second descriptor.

On a local file system, the steps mostly pass for other reasons: an
APFS directory clones in `copy`, grants `fcntl-lock`, keeps NFC names,
and needs `chmod 555` on the read-only directory for
`ro-write-refused`.

## Layout

* [main.zig](main.zig): arguments, `seed`, the step table, the runner,
  and the panic handler (a panic still ends the run, after a `FAIL` line
  naming its step).
* [fixture.zig](fixture.zig): the fixture's names and contents, the
  generator, and `big.bin`'s SHA-256, with unit tests (`zig build test`).
* [steps.zig](steps.zig): `Ctx` (the roots, the step's directory, the
  failure message, file helpers) and the steps every OS runs, through
  `std.Io`.
* [client.zig](client.zig): `client`'s shared parts (the password, running
  tools, comparing copies); [trees.zig](trees.zig): the 50-file tree;
  [report.zig](report.zig): the output lines.
* [macos.zig](macos.zig), [windows.zig](windows.zig), and
  [other.zig](other.zig): each OS's own calls (libc on macOS, kernel32
  on Windows) and its own steps and `client` part; elsewhere (Linux, for
  `seed`), `copy` uses `std.Io` and `free-space` skips.

A step is a function `fn (*Ctx) Error!void` in the table in
[main.zig](main.zig), working in `c.dir`; `c.fail` and `c.failed` record
why it failed (the call, the path, the error), `c.note` how it passed.
