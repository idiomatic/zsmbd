# zsmbw: the client workload

`zsmbw` runs in a macOS or Windows guest and exercises the guest's own
SMB client (`mount_smbfs`, or Windows's redirector) against a running
zsmbd through the OS's file APIs, one `PASS`, `FAIL`, or `SKIP` line per
step. [zsmbt](../torture/README.md) speaks SMB itself, and
[test/interop](../interop/README.md) drives Linux's clients.

```bash
zig build clients
```

This installs `zig-out/clients/TARGET/zsmbw` (`zsmbw.exe` on Windows)
for `aarch64-macos`, `x86_64-macos`, `aarch64-windows`, and
`x86_64-windows` (ReleaseSafe; libc only on macOS), and
`zig-out/bin/zsmbw` for this host, for `seed`.

## Files

* **Guest tool:** Zig, cross-compiled, importing only `std` and [src/bench/](../../src/bench/root.zig), as agentic's Guest tools rule asks (the macOS 27.2 image has no `python3`).
* **[main.zig](main.zig):** arguments and `--help`'s text, `seed`, the step table, the runner, and the panic handler (a panic ends the run after a `FAIL` line naming its step).
* **[fixture.zig](fixture.zig):** the fixture's names and contents, the generator, and `big.bin`'s SHA-256, with unit tests (`zig build test`).
* **[steps.zig](steps.zig):** `Ctx` (the roots, the step's directory, the failure message, file helpers) and the steps every OS runs, through `std.Io`.
* **[client.zig](client.zig):** `client`'s shared parts (the password, running tools, comparing copies); [trees.zig](trees.zig) the 50-file tree; [report.zig](report.zig) the output lines.
* **[macos.zig](macos.zig), [windows.zig](windows.zig), [other.zig](other.zig):** each OS's calls (libc on macOS, kernel32 on Windows), steps, and `client` part; elsewhere (Linux, for `seed`), `copy` uses `std.Io` and `free-space` skips.
* **A step:** a function `fn (*Ctx) Error!void` in [main.zig](main.zig)'s table, working in `c.dir`; `c.fail` and `c.failed` record why it failed (the call, the path, the error), `c.note` how it passed.

## Specification

### Seed, then run

```bash
zig-out/bin/zsmbw seed var/clients/pub var/clients/ro
(umask 077; zsmbd hash hal > var/clients/zsmbd.conf)
zsmbd --config var/clients/zsmbd.conf serve \
  --share 'pub var/clients/pub' \
  --share 'ro var/clients/ro ro'
```

* **`seed RW_DIR RO_DIR`:** on the server host, makes the fixture in two empty or missing directories (a non-empty one is refused, exit 1); serve them as `pub` and `ro`, with a user.
* **Fixture:** the read-write share gets `f1.txt` to `f200.txt` (`file N`), `big.bin` (20,000,000 bytes from a fixed-seed SplitMix64, so the guest knows its SHA-256), and `sub/deep/x.txt`; the read-only share gets `r.txt`.
* **`run RW_ROOT RO_ROOT`:** runs every step against shares mounted already (by hand, or as `client` does), then prints a summary to stderr.
* **Work directories:** each step works in `zsmbw-work/STEP` in the read-write share and must leave it empty (a passing step that leaves files, such as AppleDouble `._` files, fails, naming them); a failed step's leftovers are removed.
* **Cleanup:** the run ends by removing `zsmbw-work`, leaving the share as seeded; a run stopped midway leaves it, and the next run removes it first.
* **Exit status:** 0 if no step failed, 1 if any did (or `seed` failed), 2 on a usage error; `--help` and `--version` print to stdout.

### zsmbw bench

* **`zsmbw bench run ROOT [--mib N] [--block KiB] [--files N]`:** `zsmbd bench run`, the same code, for Windows guests, where zsmbd doesn't run; seed with `zsmbd bench seed` on the server host. Its lines and limits are in the [reference](../../docs/reference.md#bench).

### zsmbw client

```
zsmbw client HOST [--expect signed|encrypted]
                  [--user NAME] [--port N] < password
```

```bash
# macOS guest (the password: yours)
printf '%s\n' PASSWORD | ./zsmbw client 192.168.64.1
```

```powershell
# Windows guest
'PASSWORD' | .\zsmbw.exe client 192.168.64.1 `
  --expect encrypted
```

* **Defaults:** `signed`, `hal`, and 4450; the password is one line of stdin (unechoed when typed).
* **Platforms:** macOS and Windows only, a usage error elsewhere.
* **UTF-8:** HOST, the user, and the password must be UTF-8; a password that isn't (typed in another console code page; `chcp 65001` sets UTF-8) exits 1, a HOST or user that isn't exits 2.
* **Failures:** the shares are unmounted after a failure too; a failed mount ends the run before the steps; a tool that can't start is a `FAIL` of its line and the run goes on; anything else that stops `client` early is a `FAIL client` line, and the summary still follows.

Its own lines come before and after the steps':

| Line | macOS | Windows |
|---|---|---|
| `mount-pub`, `mount-ro` / `map-pub`, `map-ro` | `mount_smbfs -N //USER:PASSWORD@HOST:PORT/pub` on a new directory under `$TMPDIR` (the note: where) | `New-SmbMapping -TcpPort PORT` (omitted at 445) to the highest free drive letters, `Z:` down (the note: which) |
| `dialect` | `smbutil statshares -m`: `SMB_VERSION SMB_3.1.1` | `Get-SmbConnection`, a row each for `pub` and `ro`: `Dialect 3.1.1` |
| `signed` or `encrypted` | `SIGNING_ON TRUE`, or `SMB_CURR_ENCRYPT_ALGORITHM` other than `OFF` (macOS 27.2: `AES-128-GCM`); a FAIL lists the lines naming `SIGN` or `ENCRYPT` | `Signed`, or `Encrypted`, `True` |
| Tools | `rsync`, `ditto`, and `cp-c`: `rsync -a` and `ditto` of a 50-file tree, and `cp -c` of `f1.txt`, each compared by `zsmbw` and removed | `robocopy`: `/E` of a 50-file tree (exit below 8), compared and removed |
| Then | the steps, as `run`; `unmount` (`umount`) | the steps, as `run`; `unmap` (`Remove-SmbMapping`) |

### Passwords

* **Windows:** PowerShell runs with `-Command -` and gets its script on stdin, so no process's arguments hold the password; the host, user, and password go in as Base64, decoded as UTF-8 in the script, so the script is ASCII whatever the console's code page.
* **Limit:** on macOS, `mount_smbfs` takes the password only in its URL, so it is in that process's arguments, visible to the guest's other processes; use a test-only password.
* **Limit:** on Windows, PowerShell script-block logging (event 4104), where a policy turns it on, records the script, and in it the password, Base64-encoded; use a test-only password.
* **Limit:** `zsmbw` reads the password as UTF-8 bytes, as `printf` sends on macOS; Windows PowerShell 5.1 pipes text in `$OutputEncoding` (ASCII by default, other characters becoming `?`), so for a non-ASCII password set `$OutputEncoding = [Text.UTF8Encoding]::new($false)` first.

### Guests

* **HOST:** the Mac's address on its VMs' bridge, here `192.168.64.1`, which can differ between boots (`ifconfig bridge100`) and exists only while a VM runs: start the VM, then `serve` on it.
* **macOS privacy prompt:** a process's first access to a network volume waits on "would like to access files on a network volume"; allow it once in the guest's window before scripting.
* **Windows mappings:** belong to the logon session that made them, here `zsmbw`'s own; Explorer in another session doesn't see them.

### Steps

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

* **macOS `flock`:** a capture of macOS 27.2 shows the first lock sending one SMB LOCK (exclusive, fail-immediately, the whole file), then a second descriptor of the same process granted and another process refused (`EWOULDBLOCK`), both locally; so the step expects the refusal from another process.
* **Local file systems:** the steps mostly pass for other reasons: an APFS directory clones in `copy`, grants `fcntl-lock`, keeps NFC names, and needs `chmod 555` on the read-only directory for `ro-write-refused`.
