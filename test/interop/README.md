# Interoperability tests

[run.sh](run.sh) starts a real `zsmbd serve` and web console and drives
them with Linux's own SMB clients and `curl`, as root on Fedora or
Alpine; CI runs it on both, x86_64 and aarch64, after the unit tests.
Windows and macOS clients are tested in VMs with
[zsmbw](../clients/README.md).

```bash
zig build
sh test/interop/run.sh            # or: ... PATH/TO/zsmbd
```

## Files

* **[run.sh](run.sh):** the tests, in POSIX `sh`; the server's config file lives in a temporary directory, and the console (`zsmbd web 127.0.0.1:8445`) logs to `web.log` there.

## Specification

### Running

* **Needs:** `smbclient`, `cifs-utils`, `rsync`, `git`, `diff`, `flock`, `setpriv` (util-linux), `timeout` (coreutils), `curl`, a `nobody` user, and optionally `python3` (the `fcntl` lock test, else skipped).
* **Kernel tests:** need root, the host's `cifs` module, and a privileged container (`--privileged`, or `--cap-add ALL` for Apple's `container`); without them the group is skipped, or fails if `INTEROP_REQUIRE_KERNEL=1` (as in CI).
* **On a Mac:** build a static binary, `zig build -Dtarget=aarch64-linux-musl --prefix var/linux`, and run [run.sh](run.sh) with `var/linux/bin/zsmbd` in a container; nothing compiles inside, so 1 GB of memory is enough.
* **APFS:** a share on a bind-mounted APFS volume is case-insensitive, unlike CI's.
* **Output:** a `PASS` or `FAIL` line per test with the tail of its output, then a summary, and the server log's last 30 lines after a failure; exit status 1 on any failure.

### Groups

47 tests in all, with the kernel group.

| Group | Client | Covers |
|---|---|---|
| signing required | `smbclient`, `curl` | 100 MiB round trip, rename and case-insensitive lookup, 100 small files, Unicode and 200-character names, wrong password, read-only share, a root `serve` without `--run-as` warning, guest warning and refusal, 100 parallel sessions, web console sign-in with the token `zsmbd web` printed (and refusal of a wrong one), its session then sent as a bearer token, the console listing `serve`'s shares, an ephemeral share refused a stored share's name |
| kernel CIFS | `mount -t cifs` | dialect 3.1.1, `cp -a`, `rsync`, `git clone`, `dd`, `truncate`, `touch`, `ls -l`, `df`, directory rename, `rm -rf` of a clone, `flock`, `fcntl` locks |
| control socket | CLI and web console against the mount | `share NAME ro` denies writes, `rw` keeps the old view, a remount picks up the change, the console's activity shows the mount, the console's Read-only drops it, `user NAME nopasswd` drops the client |
| encryption required | `smbclient` | traffic is encrypted, 20 parallel sessions |
| signing off | `smbclient` | guests read a guest share, are refused elsewhere, and get no warning |
| stopping | `kill` | each time the server is stopped (3 times), SIGTERM ends `serve` with status 0 and it removes its control socket; then `zsmbd web` exits 0 |
| `serve --run-as nobody` | `smbclient`, CLI as `nobody` | with `--run-as`, on port 445, every thread's user and group IDs are `nobody`'s and no capability is left (`CapEff` and `CapPrm` 0), a client's new file is `nobody`'s, a file with another hard link is served in its own directory and refused in one anyone can write (a root `serve` refuses every one), the CLI as `nobody` lists `serve`'s shares through the socket, and SIGTERM ends it with status 0; an unreadable config file exits 1 and `--run-as root` from `nobody` exits 1 |

### Harness rules

* **Starts:** each server start waits for `serve`'s own control-socket line in its log; the console runs as the `zsmbd` process itself, so its stop can be checked.
* **Timeouts:** a test expecting a refusal runs under `timeout -k 5 30` (status 124 fails it), each parallel session under `timeout -k 5 90`, other `smbclient` runs under `timeout -k 5 300`, and `curl` with `--max-time 30`; a stop not ended 30 s after SIGTERM is killed (SIGKILL) and fails.
* **Kernel client:** its commands (`mount`, `cp`, `rsync`, `dd`) have no time limit, as a process stuck in the kernel can't be killed anyway.
* **Direct I/O:** `dd`'s 200 MB write uses `oflag=direct`: with client and server on one host, the client's dirty pages throttled the server's writes, and a stall past CIFS's 15 s send limit made the client reconnect.
* **Regression tests:** tests written for a fix (`ls -l` and `rm -rf` on a kernel mount, and the guest warning) fail on the code before it.
