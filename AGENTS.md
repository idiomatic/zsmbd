# zsmbd

An SMB 3.1.1 file server daemon, with an admin web console, built on libsmbd, an embeddable Zig module. A guide for agents: what zsmbd does is specified in the docs below and in the code, each fact once, and this file restates none.

## Where each part is specified

* **Behavior** (scope, protocol, resource limits, files, the store and config file, the CLI, `serve`, the control socket, the web console, and status): [docs/reference.md](docs/reference.md); its Usage block is `help`'s text, which [layering.zig](test/layering/layering.zig) holds identical to [src/usage.txt](src/usage.txt); it also checks [README.md](README.md)'s tables, the reference's limits and control requests, and [examples/zsmbd.conf](examples/zsmbd.conf) against the code.
* **Mechanisms:** [ARCHITECTURE.md](ARCHITECTURE.md); its module dependencies (section 3) are what [test/layering/](test/layering/layering.zig) enforces.
* **Build, tests, CI, and releases:** [ARCHITECTURE.md](ARCHITECTURE.md) section 12 (Rules, then How); commands, test tiers, and fuzzing in [DEVELOPMENT.md](DEVELOPMENT.md).
* **Trust boundaries, secrets, and parsers of untrusted input:** [SECURITY.md](SECURITY.md).
* **The library:** [libsmbd's guide](src/smb/README.md), whose Contract section is binding; the C header [include/smbd.h](include/smbd.h).
* **Test tools:** [zsmbt](test/torture/README.md), [zsmbw](test/clients/README.md), and the [interoperability tests](test/interop/README.md).
* **Users' guide and command synopses:** [README.md](README.md).
* **Plans, findings, and measurements:** [DEVELOPMENT.md](DEVELOPMENT.md).

## Rules here

* **Language:** all code in Zig 0.17+; this is non-negotiable. Builds need 0.17.1 or later (`minimum_zig_version`, CI's pin): 0.17.0's IPv6 parser refuses valid addresses (`::ffff:7f00:1`), so its console would refuse a loopback `Host`.
* **No external library:** zsmbd links only libc, so a musl build is fully static.
* **Code blocks:** Markdown code blocks are at most 60 columns wide (a Claude desktop app bug), but for a block right after a `<!-- wide -->` line, the user's exception for commands and output that read better unbroken (the README's bench walkthrough).
* **Docs:** keep [docs/reference.md](docs/reference.md), [README.md](README.md), [ARCHITECTURE.md](ARCHITECTURE.md), [CHANGELOG.md](CHANGELOG.md), [DEVELOPMENT.md](DEVELOPMENT.md), and [SECURITY.md](SECURITY.md) current with each change, and this file's map when a part moves.
* **Local files:** local config files, logs, and test shares go in `var/` (git-ignored).
* **Citations:** a test of zsmbd's own choices names the reference line it checks, as `docs/reference.md, Section, Term`, beside any MS-SMB2 section.
* **Specifications:** copied to [docs/specifications/](docs/specifications/) and indexed in its [README.md](docs/specifications/README.md), as are the code's own data files, which stay beside their code.

## Agent hazards

* **Test passwords:** `zsmbw client` exposes its password (in `mount_smbfs`'s URL on macOS, in PowerShell script-block logging on Windows), so use test-only passwords ([test/clients/](test/clients/README.md)).
* **Port 445:** `serve` as root listens on `0.0.0.0:445`; run tests as a user, on `:4450`, or in a VM.
