# libsmbd

libsmbd is zsmbd's SMB 3.1.1 file server, for Zig and C programs to
embed. It handles connections, sessions, signing, encryption, and files;
the embedding program, the *host*, supplies shares and users and receives
the log, so libsmbd stores nothing. zsmbd is a host too (`storeHost` in
[serve.zig](../serve.zig)).

The library is [src/smbd.zig](../smbd.zig) (the `smbd` module), this
directory, and [src/shared/](../shared/); it links only libc. Its design
is in [ARCHITECTURE.md](../../ARCHITECTURE.md) section 6, "Embedding".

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
| `log(ctx, level, conn_id, kind, msg)` | nothing; `kind` (`smb`, `auth`, `tree`, `share`, or `user`) and `msg` last only for the call; `conn_id` 0 is the server |

Errors are `smbd.Error`: `OutOfMemory`, or `HostFailed`, which fails the
request, not the server. Share and user names match case-insensitively.
A share's `path` must be an absolute directory; libsmbd resolves it with
`realpath` on every TREE_CONNECT, so changes reach the next connection
unannounced.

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
  signing, and turning `encrypt` on drops every client with a session.
  `OutOfMemory` may come after the settings applied, if finding those
  clients ran out of memory.
- `reconcileShare(name, kick)` and `reconcileUser(name)`, called after a
  share or user changes, drop the clients whose access tightened and return
  how many. `kick` (`smbd.Kick`: `.none`, `.writable`, or `.guests`) also
  drops those still on stricter rules after a relaxing change.
  `reconcileUser` drops the user's clients when `ntHash` returns null, and
  otherwise those whose sessions signed in with another NT hash (a changed
  password), logging "NAME changed password: N connection(s) dropped"; a
  session keeps only a keyed SHA-256 of its hash, not the hash. Both fail
  with the host's error (`listShares` or `ntHash`) or `OutOfMemory`,
  dropping no one.
- `kick(conn_id)` drops one client.
- `writeActivity(gpa, writer)` writes the JSON activity view: connections,
  sessions, trees, the last 512 events, and counters; `stats` holds the
  counters as atomics. Session and tree rows take at most 256 KiB
  (`Server.max_activity_rows`; the whole view stays under about 720 KiB);
  past that they are left out, counted by each connection's
  `sessions_omitted` and each session's `trees_omitted` (always present, 0
  when none), and the top-level `truncated` is true.
- `smbd.Event`'s `kind` is an enum (`smb`, `auth`, `tree`, `share`,
  `user`); the host's `log` gets its name.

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
`x86_64_v3+aes+pclmul` on macOS).

## Files

- **Symlinks** are followed only when their target stays in the share.
  Deleting or renaming a symlink acts on the link, not its target, as on
  Windows and in Samba; a replacing rename replaces a link at the
  destination, not its target.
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

## Limits

A client must sign in (or reach a guest share) within 60 s of connecting,
or it is dropped. Failed logons are answered one per 500 ms per host (an
IPv4 address or IPv6 /64), across all its connections, for at most 1,024
hosts at once; successes never wait. **Limit:** a host flooding failures
delays its own later ones, a real user's behind the same NAT too.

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
pluggable file system. Not supported: Kerberos, SMB before 3.1.1, oplocks
and leases, multichannel, DFS, named streams, durable handles, and Windows
ACLs (see [AGENTS.md](../../AGENTS.md)).
