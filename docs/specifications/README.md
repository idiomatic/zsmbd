# Specifications

The specifications zsmbd relies on, each title linked to its copy here, made on 2026-10-31 (MS-FSA and the FIPS on 2026-11-30; Microsoft's in the release current then) unless a row says otherwise. Where a copy and the code disagree, check the online version for errata.

## SMB and file system

| Document | Source | Used for |
|---|---|---|
| [MS-SMB2](MS-SMB2.pdf): Server Message Block Protocol Versions 2 and 3 | <https://learn.microsoft.com/openspecs/windows_protocols/ms-smb2> | Message formats, dialects, signing, encryption, key derivation, credits, and every command ([smb/proto.zig](../../src/smb/proto.zig), [smb/conn.zig](../../src/smb/conn.zig), [smb/handshake.zig](../../src/smb/handshake.zig), [smb/files.zig](../../src/smb/files.zig)) |
| [MS-FSCC](MS-FSCC.pdf): File System Control Codes | <https://learn.microsoft.com/openspecs/windows_protocols/ms-fscc> | Information classes, FSCTLs, attributes, and directory entries ([smb/files.zig](../../src/smb/files.zig)) |
| [MS-ERREF](MS-ERREF.pdf): Windows Error Codes | <https://learn.microsoft.com/openspecs/windows_protocols/ms-erref> | NTSTATUS values ([smb/proto.zig](../../src/smb/proto.zig), [smb/vfs.zig](../../src/smb/vfs.zig)) |
| [MS-FSA](MS-FSA.pdf): File System Algorithms | <https://learn.microsoft.com/openspecs/windows_protocols/ms-fsa> | Windows file system behavior: share modes, delete-pending, renames, the read-only attribute (cited by `zsmbt`'s tests, [test/torture](../../test/torture/README.md)) |
| [MS-DTYP](MS-DTYP.pdf): Windows Data Types | <https://learn.microsoft.com/openspecs/windows_protocols/ms-dtyp> | FILETIME, SIDs, ACLs, and security descriptors ([smb/files.zig](../../src/smb/files.zig)) |
| Unicode [CaseFolding.txt](../../src/shared/CaseFolding.txt) (Unicode 18.0.0), copied 2026-12-05 beside [fold.zig](../../src/shared/fold.zig), which embeds it, so libsmbd's package carries it | <https://www.unicode.org/Public/18.0.0/ucd/CaseFolding.txt> | Simple case folding (statuses C and S), built into a table at compile time, for case-insensitive lookup, wildcards, rename checks, and duplicate share names in the store |

## Authentication

| Document | Source | Used for |
|---|---|---|
| [MS-NLMP](MS-NLMP.pdf): NT LAN Manager Authentication Protocol | <https://learn.microsoft.com/openspecs/windows_protocols/ms-nlmp> | NTLMv2, the NT hash, MIC, and the section 4.2.4 test vectors ([smb/auth/ntlm.zig](../../src/smb/auth/ntlm.zig)) |
| [MS-SPNG](MS-SPNG.pdf): SPNEGO Extension | <https://learn.microsoft.com/openspecs/windows_protocols/ms-spng> | Windows SPNEGO behavior ([smb/auth/spnego.zig](../../src/smb/auth/spnego.zig)) |
| [RFC 4178](rfc4178.txt): SPNEGO | <https://www.rfc-editor.org/rfc/rfc4178> | NegTokenInit, NegTokenResp, and mechListMIC ([smb/auth/spnego.zig](../../src/smb/auth/spnego.zig)) |
| [RFC 1320](rfc1320.txt): MD4 | <https://www.rfc-editor.org/rfc/rfc1320> | NT hashes ([shared/crypto.zig](../../src/shared/crypto.zig)) |
| [RFC 2104](rfc2104.txt): HMAC | <https://www.rfc-editor.org/rfc/rfc2104> | HMAC-MD5 (NTLMv2) and HMAC-SHA256 (KDF) |

## Cryptography

| Document | Source | Used for |
|---|---|---|
| [NIST SP 800-108r1](NIST.SP.800-108r1.pdf): Key Derivation Using Pseudorandom Functions | <https://doi.org/10.6028/NIST.SP.800-108r1> | SMB 3 key derivation, counter mode ([shared/crypto.zig](../../src/shared/crypto.zig)) |
| [NIST SP 800-38C](NIST.SP.800-38C.pdf): CCM Mode | <https://doi.org/10.6028/NIST.SP.800-38C> | AES-128-CCM with SMB's 11-byte nonce ([shared/crypto.zig](../../src/shared/crypto.zig)) |
| [NIST SP 800-38D](NIST.SP.800-38D.pdf): GCM Mode | <https://doi.org/10.6028/NIST.SP.800-38D> | AES-128-GCM, and AES-GMAC signing (its tag) ([shared/crypto.zig](../../src/shared/crypto.zig)) |
| [RFC 4493](rfc4493.txt): AES-CMAC | <https://www.rfc-editor.org/rfc/rfc4493> | SMB 3 signing ([shared/crypto.zig](../../src/shared/crypto.zig)) |
| [FIPS 180-4](NIST.FIPS.180-4.pdf): Secure Hash Standard | <https://doi.org/10.6028/NIST.FIPS.180-4> | SHA-512, the preauthentication integrity hash ([smb/handshake.zig](../../src/smb/handshake.zig), through `std.crypto`) |
| [FIPS 197](NIST.FIPS.197-upd1.pdf): AES | <https://doi.org/10.6028/NIST.FIPS.197-upd1> | AES-128 under CMAC, CCM, and GCM (through `std.crypto`) |

## RPC

| Document | Source | Used for |
|---|---|---|
| [MS-SRVS](MS-SRVS.pdf): Server Service Remote Protocol | <https://learn.microsoft.com/openspecs/windows_protocols/ms-srvs> | NetrShareEnum and NetrShareGetInfo ([smb/rpc.zig](../../src/smb/rpc.zig)) |
| [MS-RPCE](MS-RPCE.pdf): RPC Protocol Extensions | <https://learn.microsoft.com/openspecs/windows_protocols/ms-rpce> | Bind-time feature negotiation and Windows DCE/RPC behavior ([smb/rpc.zig](../../src/smb/rpc.zig)) |
| C706: DCE 1.1 RPC (no copy: The Open Group's terms) | <https://pubs.opengroup.org/onlinepubs/9629399/> | PDU formats and NDR encoding ([smb/rpc.zig](../../src/smb/rpc.zig)) |

## Admin web server

| Document | Source | Used for |
|---|---|---|
| [RFC 9110](rfc9110.txt): HTTP Semantics | <https://www.rfc-editor.org/rfc/rfc9110> | Methods and status codes ([web/server.zig](../../src/web/server.zig)) |
| [RFC 9112](rfc9112.txt): HTTP/1.1 | <https://www.rfc-editor.org/rfc/rfc9112> | Message framing (through `std.http`) |
| [RFC 6750](rfc6750.txt): OAuth 2.0 Bearer Token Usage, copied 2026-12-07 | <https://www.rfc-editor.org/rfc/rfc6750> | The `Authorization: Bearer` header's syntax, which carries the console's session token ([web/server.zig](../../src/web/server.zig)) |
| [RFC 4291](rfc4291.txt): IP Version 6 Addressing Architecture, copied 2026-12-07 | <https://www.rfc-editor.org/rfc/rfc4291> | IPv4-mapped IPv6 addresses, for the loopback `Host` check ([web/server.zig](../../src/web/server.zig)) |
| Content Security Policy Level 3 (W3C; no copy: a living draft) | <https://www.w3.org/TR/CSP3/> | The page's CSP, admitting its script by SHA-256 ([web/server.zig](../../src/web/server.zig)) |

## Sources and terms

- **Microsoft Open Specifications:** <https://learn.microsoft.com/openspecs/windows_protocols/>; each document's intellectual property notice permits copies for implementing the protocols.
- **RFCs:** <https://www.rfc-editor.org/>, under the IETF Trust's legal provisions.
- **NIST Special Publications and FIPS:** <https://csrc.nist.gov/publications>, works of the U.S. government.

- **New specifications:** add the copy here and a row above.
