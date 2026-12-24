# libsmbd

libsmbd is zsmbd's SMB 3.1.1 file server, for Zig and C programs to
embed. It handles connections, sessions, signing, encryption, and files;
the embedding program, the *host*, supplies shares and users and receives
the log, so libsmbd stores nothing. zsmbd is a host too (`storeHost` in
[serve.zig](../serve.zig)).

The library is [src/smbd.zig](../smbd.zig) (the `smbd` module), this
directory, and [src/shared/](../shared/); it links only libc. Its design
is in [ARCHITECTURE.md](../../ARCHITECTURE.md) section 6, "Embedding".

## Contract

* **Stores nothing:** its host supplies shares, NT hashes, and the log (`Host`) and pushes settings (`setConfig`); nothing in `smb/` calls `std.log`. `start`, `adopt`, `stop`, and `wait` bound its life; `stop` returns once every connection (an `Io.Group` task) has ended.
* **C interface:** [src/smbd_c.zig](../smbd_c.zig) and the hand-written [include/smbd.h](../../include/smbd.h): an opaque `smbd_server`; callbacks that copy in (`smbd_shares_add`), so no memory crosses the boundary; activity as JSON (`smbd_activity_json`, an accepted exception to native types); negative `SMBD_E*` codes (`smbd_set_config` returns the connections it dropped); event kinds to the `log` callback as strings (`smb`, `auth`, `tree`, `share`, `user`; Zig hosts get `smbd.EventKind`); `malloc`ed memory; one refcounted `std.Io.Threaded` per process. Unstable before 1.0.
* **Relaxing kicks:** libsmbd keeps relaxing-change kicks (`reconcileShare`'s `kick`, `SMBD_KICK_*`) for embedders; zsmbd doesn't use them.

## Using it

Depend on zsmbd (package name `smbd_agentic`) in the host's
[build.zig.zon](../../build.zig.zon), then in [build.zig](../../build.zig):

```zig
const dep = b.dependency("smbd_agentic", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("smbd", dep.module("smbd"));
```

A host implements `smbd.Host`, whose three functions run on connection
tasks and must be thread-safe:

| Function | Returns |
|---|---|
| `listShares(ctx, gpa)` | every share, allocated with `gpa` (libsmbd frees it with `smbd.freeShares`) |
| `ntHash(ctx, name)` | the user's NT hash (`smbd.ntHash` of the password), or null |
| `log(ctx, level, conn_id, kind, msg)` | nothing; `kind` is an `smbd.EventKind` (`.smb`, `.auth`, `.tree`, `.share`, or `.user`), and `msg` lasts only for the call; `conn_id` 0 is the server |

Errors are `smbd.Error`: `OutOfMemory`, or `HostFailed`, which fails the
request, not the server. Share and user names match case-insensitively:
a share by its exact spelling first, then by Unicode simple case folding,
so a host should list no two names that fold equal (zsmbd's store refuses
them); each such share is still reached by its own spelling.
A share's `path` must be an absolute directory; libsmbd resolves it on
every TREE_CONNECT, so changes reach the next connection unannounced. It
resolves as realpath(3) does, but walks from `/` a component at a time
and follows a symlink (at most 40) only in a directory that root or the
process's effective user owns and no group or others can write
([shared/trust.zig](../shared/trust.zig)); through any other link the
share is unavailable (`STATUS_BAD_NETWORK_NAME`, and a `.tree` log
line), so a local user who can write beside a share's root can't swap
it for a link elsewhere. Give the real path where a link would be
refused.

```zig
var srv: smbd.Server = try .init(gpa, io, host, .{
    .server_name = "perihelion",
});
defer srv.deinit();
var listener = try addr.listen(io, .{
    .reuse_address = true,
});
defer listener.deinit(io);
try srv.start(&listener);
// ... until the host wants to quit:
srv.stop();
```

`io` must support concurrency (`std.Io.Threaded` does); each client is a
task in the server's `Io.Group`.

## API

- `Server.init(gpa, io, host, config)` creates a server that serves nothing
  yet; it must not move once started.
- `start(&listener)` accepts clients until `stop`; `adopt(stream)` serves
  one the host accepted, which stays the host's on error (`Stopped`,
  `TooManyConnections`: 1,024 in all, 256 per host, an IPv4 address or an
  IPv6 /64).
- `stop()` refuses new clients, drops every client, and returns once their
  tasks end. Call it once, never from a `Host` function. `wait()` blocks
  until `stop` has finished; `deinit()` frees the server.
- `setConfig(config)` replaces the settings: `server_name`, `workgroup`,
  `signing_required` (default true), and `encrypt` (default false). A
  session keeps the signing rule it negotiated, but turning
  `signing_required` on drops every client whose NEGOTIATE didn't require
  signing, and turning `encrypt` on drops every client with a session;
  it returns how many it dropped. `OutOfMemory` may come after the
  settings applied, if finding those clients ran out of memory.
- `reconcileShare(name, kick)` and `reconcileUser(name)`, called after a
  share or user changes, drop the clients whose access tightened and return
  how many. `kick` (`smbd.Kick`: `.none`, `.writable`, or `.guests`) also
  drops those still on stricter rules after a relaxing change.
  `reconcileUser` drops the user's clients when `ntHash` returns null, and
  otherwise those whose sessions signed in with another NT hash (a changed
  password), logging "NAME changed password: N connection(s) dropped"; a
  session keeps only a keyed SHA-256 of its hash, not the hash. A logon
  that a `reconcileUser` overlapped looks the hash up again, so none
  signs in with a password just changed. Both run the host's callbacks
  (`log`, and `listShares` or `ntHash`) on the caller's thread, as
  `setConfig` runs `log`; don't hold a lock those take. Both fail
  with the host's error (`listShares` or `ntHash`) or `OutOfMemory`,
  dropping no one.
- `kick(conn_id)` drops one client.
- `activity(gpa)` returns an `smbd.Activity`, a snapshot in native
  types: the server, connections with their sessions and trees, the last
  512 events (`smbd.Event`, its `kind` an `smbd.EventKind`), and
  `smbd.Counters`; it owns an arena, freed by `deinit()`. Session and
  tree rows take at most 256 KiB (`Server.max_activity_rows`); past that
  they are left out, counted by each connection's `sessions_omitted` and
  each session's `trees_omitted`, and `truncated` is true.
  `smbd.writeActivityJson(&activity, writer)` writes it as the JSON that
  zsmbd's console and `smbd_activity_json` give (under about 720 KiB),
  with U+FFFD for each byte of text that isn't UTF-8. `opens` counts
  pipe opens too.
- `countersNow()` returns the `smbd.Counters` alone; `stats` holds them
  as atomics.

## From C

`zig build lib` installs `zig-out/lib/libsmbd.a`, the shared library
(`libsmbd.so` or `libsmbd.dylib`), and `zig-out/include/smbd.h`
([source](../../include/smbd.h)), which documents every function; each
release's `zsmbd-dev` archive has the same files for its platform. Link
with `-lsmbd`; it needs only libc.

```c
static int shares(void *ctx, smbd_shares *out) {
    smbd_share s = {.name = "docs", .path = ctx};
    return smbd_shares_add(out, &s);
}

static int hash(void *ctx, const char *user,
                unsigned char nt[16]) {
    if (strcmp(user, "hal") != 0) return 0;
    return smbd_nt_hash("daisy", nt) == SMBD_OK
               ? 1 : -1;
}

smbd_host host = {.ctx = "/srv/docs",
                  .list_shares = shares,
                  .nt_hash = hash};
smbd_config cfg;
smbd_config_init(&cfg);
cfg.server_name = "perihelion";
smbd_server *srv = smbd_new(&host, &cfg);
smbd_listen(srv, NULL, 4450);
/* ... */
smbd_free(srv); /* stops, then frees */
```

`smbd_set_config` returns how many clients it dropped (>= 0) or a
negative `SMBD_E*` code, so check it with `>= 0`, not `== SMBD_OK`. The
`log` callback gets the event kind as a string (`smb`, `auth`, `tree`,
`share`, or `user`), not Zig's enum, so C hosts need no constants for
it.

Callbacks run on libsmbd's threads and must be thread-safe. While any
server exists, libsmbd installs do-nothing SIGIO and SIGPIPE handlers,
restoring the previous ones after the last. The C interface is unstable
before 1.0; [test/c/smoke.c](../../test/c/smoke.c) exercises all of it.

## Performance

`std.crypto` picks hardware or software AES (for signing and encryption)
at compile time from the target CPU. A generic-CPU build (`-Dtarget`
without `-Dcpu`: `generic` on aarch64, `x86_64` on x86_64) gets software
AES: in one test, signed writes to an aarch64 Linux (musl) guest ran at
about 20 MB/s with such a ReleaseSafe build, against 290–356 MB/s with the
0.2.1 release archive. Native builds (no `-Dtarget`) are fast; when
cross-compiling, name a CPU with AES:

| Architecture | `-Dcpu` |
|---|---|
| aarch64 (Crypto Extension) | `generic+aes+sha2` |
| x86_64 (AES-NI and AVX) | `x86_64_v2+aes+avx+pclmul` |

On x86_64, `std.crypto` uses AES-NI only with AVX, so `+aes` alone isn't
enough, and `x86_64_v3` has no AES. On CPUs without AES instructions, such
as the Raspberry Pi 4's, a build that assumes them dies with an illegal
instruction; build for those with `-Dcpu=native`. `smbd.hardware_aes` (in
C, `smbd_hardware_aes()`) reports whether a build has hardware AES.
Release archives name the CPUs above (`apple_m1` and
`x86_64_v3+aes+pclmul` on macOS). x86_64 CPUs without AVX (Goldmont and
Tremont, for two) get software AES, GHASH, and SHA-256 at any `-Dcpu`,
since `std.crypto` uses AES-NI only with AVX, PCLMUL only with AVX, and
SHA-NI only with AVX2; the x86_64 Linux `-compat` archives, built for
baseline `x86_64`, are for them.

## Files

- **Confinement:** names are walked one component at a time beneath a
  descriptor for the share root (opened at TREE_CONNECT and held, one per
  root directory, counted among the server's opens), and later operations on an open re-walk
  its stored path from `/` following no symlink, so the kernel never
  walks more than one component: a local user who swaps a directory for
  a symlink gets the client `STATUS_ACCESS_DENIED`, not a path outside
  the share. Each walk costs about 2 system calls per component of the
  root and of the name.
- **Symlinks** are followed only when their target (libsmbd reads the
  link) stays in the share, a `..` after one of the target's names taken
  physically, as the kernel does when that name is itself a link; one
  leaving it is `STATUS_ACCESS_DENIED`, even when the target doesn't
  exist. Chains end
  at 40 links. Deleting or renaming a symlink acts on the link, not its
  target, as on Windows and in Samba; a replacing rename replaces a link
  at the destination, not its target (even one leading out of the share,
  whose target isn't touched).
- **Hard links:** a server refuses to open a file with more than one
  hard link (`STATUS_ACCESS_DENIED`), which a local user could have
  linked in from anywhere on the volume: every one while running as
  root, and otherwise one whose directory someone besides root and the
  server's user can write (`Server.linked_files` overrides).
  **Limit:** that includes files hard-linked within the share there.
- **Limit:** an absolute link target must spell the share root as its
  canonical path (`/tmp/…` for a share under `/private/tmp` is refused),
  since a target's leading part is compared with the root as text.
- **One path per file on macOS:** host paths are built from the names
  stored on disk, since macOS volumes find a name in either Unicode
  normalization (and, by default, any case), so every spelling of a name
  reaches the same opens and locks.
- **Case:** a name not found as given is matched by Unicode simple case
  folding ([CaseFolding.txt](../shared/CaseFolding.txt)),
  and `?` matches one code point. **Limit:** NTFS upper-cases each UTF-16
  unit instead, so the Kelvin sign and `k`, `ẞ` and `ß`, the Ångström sign
  and `å`, and names beyond the BMP match here but not on Windows.
- **Renames** give every handle of the renamed name its new name, other
  clients' included, in any spelling where the file system folds case;
  pending change notifications on a renamed directory follow it.
- **Several names for one file** (hard links, shares that overlap, bind
  mounts) share its share modes, locks, and delete-pending, but each
  handle deletes and renames only its own name.
- **Read-only files** (no write bits): `MAXIMUM_ALLOWED`, and the `MxAc`
  answer, leave out write data, append data, and delete child, keeping
  `DELETE` (MS-FSA 2.1.5.1.2.1).
- **Failed CREATEs** delete nothing (delete-on-close takes effect only
  once the CREATE succeeds), and remove a file or directory they made
  unless another handle has it or it was replaced.
- **Limit:** a file a failed CREATE made stays if its `stat` failed right
  after creation, since it can't then be identified safely.
- **Byte-range locks** ending past 2^64 − 1 get
  `STATUS_INVALID_LOCK_RANGE`, checked for every element of a LOCK before
  any applies (MS-FSA 2.1.5.8 and 2.1.5.9).
- **Limit:** a lock check and the READ or WRITE it allows take the server
  lock separately, so a lock taken in between doesn't stop that I/O;
  accepted, as the locks are advisory to the host anyway.
- **Limit:** a rename through a path no other handle shares (a bind mount,
  or another share whose root doesn't hold the new path) leaves those
  handles on the old path: reads and writes keep working, but a pending
  delete or a change of attributes without a descriptor fails with "not
  found" rather than reach another name.
- **Limit:** an attribute change (times, read-only) through a symlink's
  handle with no descriptor goes to the link's target.
- **Limit:** an open's descriptor follows its file or directory if a
  local user moves it out of the share, as any descriptor does.
- **Limit:** a read-only change without a descriptor is
  `STATUS_ACCESS_DENIED` where `fchmodat` can't refuse a symlink (Linux
  before 6.6 without `/proc`).
- **Limit:** file system calls bypass `std.Io` (its `File.Stat` lacks the
  device number, birth time, and allocated size, and it has no
  `statvfs` or `fpathconf`), so they can't be canceled; each retries on
  `EINTR`, except `close`.
- **Limit:** macOS 13's `O_EXEC` (walking a directory with search
  permission only) is unverified; where it fails with `EINVAL`, the walk
  opens the directory read-only, which needs read permission.

## Limits

A client must sign in (or reach a guest share) within 60 s of connecting,
or it is dropped. Once a frame's first byte arrives, the whole frame must
arrive within 60 s (`Server.io_timeout`) plus its size at 16 KiB/s
(`Server.min_frame_rate`), about 5.3 minutes for the largest; a reply
frame must be taken as fast; else the client is dropped. A write of over
2 KiB has a watchdog task that shuts the socket down at its deadline.
**Limit:** without a task to spare, a write goes unwatched. **Limit:** on
Linux, while all of TCP is short of memory, a write of up to 2 KiB can
block past its deadline. Failed logons are answered one per 500 ms per
host (an IPv4 address or IPv6 /64), across all its connections, for at
most 1,024 hosts at once; a logon whose turn would come after the
sign-in deadline isn't checked, and the client is dropped unanswered then;
successes never wait. **Limit:** a
host flooding failures delays its own later ones, a real user's behind the same NAT too.

Past these limits a request gets `STATUS_INSUFFICIENT_RESOURCES`:

| What | Limit |
|---|---|
| File and directory opens per connection | soft RLIMIT_NOFILE ÷ 4, from 16 to 16,384 |
| File and directory opens in all | max(soft limit − 1,088, soft limit ÷ 4) |
| Pipe opens per connection | 16 |
| Lock elements per LOCK request | 64 |
| Locks per open | 1,024 |
| Locks per file | 4,096 |
| Server-side copy bytes per frame (all its copy-chunk requests) | 16 MiB |

libsmbd reads the soft RLIMIT_NOFILE at the first file open and never
changes it, so a host raises it first (zsmbd's `serve` raises it to the
hard limit), on macOS no higher than `kern.maxfilesperproc`. The 1,088
leaves a descriptor for each of 1,024 connections and 64 for the
listeners, the host, and brief opens.

Only POSIX directories on Linux and macOS can be served; there is no
pluggable file system. Not supported: Kerberos, SMB before 3.1.1, oplocks,
leases beyond read caching, multichannel, DFS, named streams, durable
handles, and Windows ACLs (see [docs/reference.md](../../docs/reference.md)).
