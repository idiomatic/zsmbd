# libsmbd

zsmbd's SMB 3.1.1 file server, for Zig and C programs to embed. The
embedding program, the *host*, supplies shares and users and receives
the log; libsmbd handles connections, sessions, signing, encryption, and
files. zsmbd is a host too (`storeHost` in [serve.zig](../serve.zig));
the design is in [ARCHITECTURE.md](../../ARCHITECTURE.md) section 6,
"Embedding", and what the server does, as zsmbd, in
[docs/reference.md](../../docs/reference.md).

## Files

* **Zig root:** [src/smbd.zig](../smbd.zig), the `smbd` module; the server is this directory and [src/shared/](../shared/), linking only libc.
* **C interface:** [src/smbd_c.zig](../smbd_c.zig) and [include/smbd.h](../../include/smbd.h), which documents every function; [test/c/smoke.c](../../test/c/smoke.c) exercises all of it.

## Specification

### Contract

* **Stores nothing:** its host supplies shares, NT hashes, and the log (`Host`) and pushes settings (`setConfig`); nothing in `smb/` calls `std.log`. `start`, `adopt`, `stop`, and `wait` bound its life; `stop` returns once every connection (an `Io.Group` task) has ended.
* **C interface:** `src/smbd_c.zig` and the hand-written `include/smbd.h`: an opaque `smbd_server`; callbacks that copy in (`smbd_shares_add`), so no memory crosses the boundary; `malloc`ed memory; one refcounted `std.Io.Threaded` per process. Unstable before 1.0.
* **C values:** activity as JSON (`smbd_activity_json`, an accepted exception to native types); negative `SMBD_E*` codes (`smbd_set_config` returns the connections it dropped); event kinds to `log` callbacks as strings (`smb`, `auth`, `tree`, `share`, `user`; Zig hosts get `smbd.EventKind`).
* **Relaxing kicks:** libsmbd keeps relaxing-change kicks (`reconcileShare`'s `kick`, `SMBD_KICK_*`) for embedders; zsmbd doesn't use them.

### Using it

Depend on zsmbd (package `smbd_agentic`) in the host's
[build.zig.zon](../../build.zig.zon), then in [build.zig](../../build.zig):

```zig
const dep = b.dependency("smbd_agentic", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("smbd", dep.module("smbd"));
```

A host implements `smbd.Host`, whose functions run on connection tasks
and must be thread-safe:

| Function | Returns |
|---|---|
| `listShares(ctx, gpa)` | every share, allocated with `gpa` (libsmbd frees it with `smbd.freeShares`) |
| `ntHash(ctx, name)` | the user's NT hash (`smbd.ntHash` of the password), or null |
| `log(ctx, level, conn_id, kind, msg)` | nothing; `kind` is an `smbd.EventKind`, `msg` lasts only for the call, and `conn_id` 0 is the server |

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

* **Errors:** `smbd.Error` is `OutOfMemory`, or `HostFailed`, which fails the request, not the server.
* **Names:** share and user names match case-insensitively; a share by its exact spelling, else by Unicode simple case folding, so list no two names that fold equal (zsmbd's store refuses them); each is still reached by its own spelling.
* **Share paths:** absolute directories, resolved at every TREE_CONNECT, so changes reach the next connection unannounced; through an untrusted symlink ([shared/trust.zig](../shared/trust.zig)) a share is unavailable, as the reference's [Share roots](../../docs/reference.md#files) says.
* **`io`:** must support concurrency (`std.Io.Threaded` does); each client is a task in the server's `Io.Group`.

### API

* **`Server.init(gpa, io, host, config)`:** a server that serves nothing yet; it must not move once started.
* **`start(&listener)`:** accepts clients until `stop`.
* **`adopt(stream)`:** serves one the host accepted, which stays the host's on error (`Stopped`, `TooManyConnections`: 1,024 in all, 256 per host, an IPv4 address or an IPv6 /64).
* **`stop()`:** refuses new clients, drops every client, and returns once their tasks end; call it once, never from a `Host` function. `wait()` blocks until `stop` has finished; `deinit()` frees the server.
* **`setConfig(config)`:** replaces `server_name`, `workgroup`, `signing_required` (default true), and `encrypt` (default false); returns how many clients it dropped. `OutOfMemory` may come after the settings applied.
* **Tightened settings:** a session keeps the signing rule it negotiated, but turning `signing_required` on drops every client whose NEGOTIATE didn't require signing, and turning `encrypt` on every client with a session.
* **`reconcileShare(name, kick)`:** after a share changes, drops the clients whose access tightened and returns how many; `kick` (`smbd.Kick`: `.none`, `.writable`, or `.guests`) also drops those still on stricter rules after a relaxing change.
* **`reconcileUser(name)`:** drops the user's clients when `ntHash` returns null, else those signed in with another NT hash, logging "NAME changed password: N connection(s) dropped"; returns how many.
* **Password changes:** a session keeps only a keyed SHA-256 of its hash; a logon a `reconcileUser` overlapped looks the hash up again, so none signs in with a password just changed.
* **Callbacks on the caller's thread:** both reconciles run `log` and `listShares` or `ntHash` there, as `setConfig` runs `log`, so hold no lock those take; they fail with the host's error or `OutOfMemory`, dropping no one.
* **`kick(conn_id)`:** drops one client.
* **`activity(gpa)`:** an `smbd.Activity` snapshot in native types (the server, connections with sessions and trees, the last 512 events, `smbd.Counters`), owning an arena freed by `deinit()`; `opens` counts pipe opens too.
* **Activity rows:** session and tree rows take at most 256 KiB (`Server.max_activity_rows`); past that they're left out, counted by `sessions_omitted` and `trees_omitted`, and `truncated` is true.
* **`smbd.writeActivityJson(&activity, writer)`:** the JSON zsmbd's console and `smbd_activity_json` give (under about 720 KiB), with U+FFFD for each byte of text that isn't UTF-8.
* **`countersNow()`:** the `smbd.Counters` alone; `stats` holds them as atomics.

### From C

`zig build lib` installs `zig-out/lib/libsmbd.a`, the shared library
(`libsmbd.so` or `libsmbd.dylib`), and `zig-out/include/smbd.h`; each
release's `zsmbd-dev` archive has the same for its platform. Link with
`-lsmbd`.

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

* **`smbd_set_config`:** returns a count (>= 0) or a negative `SMBD_E*` code, so check it with `>= 0`, not `== SMBD_OK`.
* **Threads:** callbacks run on libsmbd's threads and must be thread-safe.
* **Signals:** while any server exists, libsmbd installs do-nothing SIGIO and SIGPIPE handlers, restoring the previous ones after the last.

### Performance

* **AES at compile time:** `std.crypto` picks hardware or software AES (signing and encryption) from the target CPU; native builds (no `-Dtarget`) are fast, and `smbd.hardware_aes` (C: `smbd_hardware_aes()`) reports which a build has.
* **Generic CPUs:** `-Dtarget` without `-Dcpu` (`generic` on aarch64, `x86_64` on x86_64) gets software AES: signed writes to an aarch64 Linux (musl) guest ran at about 20 MB/s with such a ReleaseSafe build, against 290–356 MB/s with the 0.2.1 release archive.
* **Cross-compiling:** name a CPU with AES, as below; release archives do (`apple_m1` and `x86_64_v3+aes+pclmul` on macOS).

| Architecture | `-Dcpu` |
|---|---|
| aarch64 (Crypto Extension) | `generic+aes+sha2` |
| x86_64 (AES-NI and AVX) | `x86_64_v2+aes+avx+pclmul` |

* **x86_64:** `std.crypto` uses AES-NI and PCLMUL only with AVX, and SHA-NI only with AVX2, so `+aes` alone isn't enough and `x86_64_v3` has no AES; CPUs without AVX (Goldmont, Tremont) get software crypto at any `-Dcpu`, and the x86_64 Linux `-compat` archives (baseline `x86_64`) are for them.
* **No AES instructions:** a build assuming them dies with an illegal instruction (the Raspberry Pi 4's CPU, say); build for those with `-Dcpu=native`.

### File system

* **Behavior:** zsmbd's, in [docs/reference.md](../../docs/reference.md#files); mechanisms and their limits in [ARCHITECTURE.md](../../ARCHITECTURE.md) sections 7.6 and 7.7.
* **Confinement cost:** each walk, one component at a time beneath the held share root's descriptor, costs about 2 system calls per component of the root and of the name.
* **Hard links:** `Server.linked_files` overrides which files with more than one hard link opens refuse (by default, every one as root, else those in directories someone besides root and the server's user can write).
* **Platforms:** only POSIX directories on Linux and macOS; there is no pluggable file system.

### Limits

* **Resource limits:** as zsmbd's, in [docs/reference.md](../../docs/reference.md#resource-limits): connections, sign-in and frame deadlines (`Server.io_timeout`, 60 s, plus a frame's size at `Server.min_frame_rate`, 16 KiB/s), the write watchdog, and logon pacing.
* **Descriptors:** libsmbd reads the soft RLIMIT_NOFILE at the first file open and never changes it, so a host raises it first, on macOS no higher than `kern.maxfilesperproc`.

Past these a request gets `STATUS_INSUFFICIENT_RESOURCES`:

| What | Limit |
|---|---|
| File and directory opens per connection | soft RLIMIT_NOFILE ÷ 4, from 16 to 16,384 |
| File and directory opens in all | max(soft limit − 1,088, soft limit ÷ 4): one per 1,024 connections, 64 for listeners, the host, and brief opens |
| Pipe opens per connection | 16 |
| Lock elements per LOCK request | 64 |
| Locks per open | 1,024 |
| Locks per file | 4,096 |
| Server-side copy bytes per frame (all its copy-chunk requests) | 16 MiB |

* **Not supported:** Kerberos, SMB before 3.1.1, oplocks, leases beyond read caching, multichannel, DFS, named streams, durable handles, and Windows ACLs.
