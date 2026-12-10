# Interoperability tests

[run.sh](run.sh), in POSIX `sh`, starts a real `zsmbd serve` and web
console (`zsmbd web 127.0.0.1:8445`, logging to `web.log`) and drives
them with Linux's own SMB clients and `curl`. It runs as root on Fedora
or Alpine; CI runs it on both, x86_64 and aarch64, after the unit tests:

```bash
zig build
sh test/interop/run.sh            # or: ... PATH/TO/zsmbd
```

It needs `smbclient`, `cifs-utils`, `rsync`, `git`, `diff`, `flock`,
`setpriv` (util-linux), `timeout` (coreutils), `curl`, a `nobody` user,
and optionally `python3` (the `fcntl` lock test). The server keeps its
config file in a temporary directory.

| Group | Client | Covers |
|---|---|---|
| signing required | `smbclient`, `curl` | 100 MiB round trip, rename and case-insensitive lookup, 100 small files, Unicode and 200-character names, wrong password, read-only share, a root `serve` without `--run-as` warning, guest warning and refusal, 100 parallel sessions, web console sign-in with the token `zsmbd web` printed (and refusal of a wrong one), its session then sent as a bearer token, the console listing `serve`'s shares, an ephemeral share refused a stored share's name |
| kernel CIFS | `mount -t cifs` | dialect 3.1.1, `cp -a`, `rsync`, `git clone`, `dd`, `truncate`, `touch`, `ls -l`, `df`, directory rename, `rm -rf` of a clone, `flock`, `fcntl` locks |
| control socket | CLI and web console against the mount | `share NAME ro` denies writes, `rw` keeps the old view, a remount picks up the change, the console's activity shows the mount, the console's Read-only drops it, `user NAME nopasswd` drops the client |
| encryption required | `smbclient` | traffic is encrypted, 20 parallel sessions |
| signing off | `smbclient` | guests read a guest share, are refused elsewhere, and get no warning |
| stopping | `kill` | each time the server is stopped (3 times), SIGTERM ends `serve` with status 0 and it removes its control socket; then `zsmbd web` exits 0 |
| `serve --run-as nobody` | `smbclient`, CLI as `nobody` | with `--run-as`, on port 445, every thread's user and group IDs are `nobody`'s and no capability is left, a client's new file is `nobody`'s, a file with another hard link is served in its own directory and refused in one anyone can write (a root `serve` refuses every one), the CLI as `nobody` lists `serve`'s shares through the socket, and SIGTERM ends it with status 0; an unreadable config file exits 1 and `--run-as root` from `nobody` exits 1 |

47 tests in all (with the kernel group). Each server start waits for
`serve`'s own control-socket line in its log, and the console is started
as the `zsmbd` process itself, so its stop can be checked.

No SMB or console client waits forever: a test expecting a refusal runs
its command under `timeout -k 5 30` (coreutils; a timeout, status 124,
fails the test), other `smbclient` runs under `timeout -k 5 300` (for
transfers), and `curl` with `--max-time 30`; a stop that hasn't ended
30 s after SIGTERM is killed (SIGKILL) and fails. The kernel client's
commands (`mount`, `cp`, `rsync`, `dd`) have no limit, as a process
stuck in the kernel can't be killed anyway.
"No capability is left" means `CapEff` and `CapPrm` are both 0 in every
thread.

`dd`'s 200 MB write uses direct I/O (`oflag=direct`): with the kernel
client and the server on one host, the client's dirty pages throttle the
server's own writes while only the server can clean them, and a stall
past CIFS's 15 s send limit made the client reconnect.

Kernel tests need root, the host's `cifs` module, and a privileged
container (`--privileged`, or `--cap-add ALL` for Apple's `container`).
Without them the group is skipped, or fails if `INTEROP_REQUIRE_KERNEL=1`
(as in CI).

On a Mac, build a static Linux binary on the host:

```bash
zig build -Dtarget=aarch64-linux-musl \
  --prefix var/linux
```

Then run [run.sh](run.sh) with `var/linux/bin/zsmbd` in a container; nothing
compiles inside it, so 1 GB of memory is enough. A share on a
bind-mounted APFS volume is case-insensitive, unlike CI's.

Output is a `PASS` or `FAIL` line per test with the tail of its output,
then a summary, and the server log after a failure; the exit status is 1
on any failure. Tests written for a fix (`ls -l` and `rm -rf` on a kernel
mount, and the guest warning) fail on the code before it.

Windows and macOS clients are tested in VMs with [zsmbw](../clients/README.md), not here.
