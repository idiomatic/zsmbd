# Specifications

The specifications that shaped zsmbd, copied here on 2026-10-31 (MS-FSA and the FIPS on 2026-11-30), Microsoft's in the release current then. Where a copy and the code disagree, check the online version for errata.

## SMB and file system

| Document | Source | Local copy | Used for |
|---|---|---|---|
| [MS-SMB2]: Server Message Block Protocol Versions 2 and 3 | <https://learn.microsoft.com/openspecs/windows_protocols/ms-smb2> | [MS-SMB2.pdf](MS-SMB2.pdf) | Message formats, dialects, signing, encryption, key derivation, credits, and every command ([smb/proto.zig](../../src/smb/proto.zig), [smb/conn.zig](../../src/smb/conn.zig), [smb/handshake.zig](../../src/smb/handshake.zig), [smb/files.zig](../../src/smb/files.zig)) |
| [MS-FSCC]: File System Control Codes | <https://learn.microsoft.com/openspecs/windows_protocols/ms-fscc> | [MS-FSCC.pdf](MS-FSCC.pdf) | Information classes, FSCTLs, attributes, and directory entries ([smb/files.zig](../../src/smb/files.zig)) |
| [MS-ERREF]: Windows Error Codes | <https://learn.microsoft.com/openspecs/windows_protocols/ms-erref> | [MS-ERREF.pdf](MS-ERREF.pdf) | NTSTATUS values ([smb/proto.zig](../../src/smb/proto.zig), [smb/vfs.zig](../../src/smb/vfs.zig)) |
| [MS-FSA]: File System Algorithms | <https://learn.microsoft.com/openspecs/windows_protocols/ms-fsa> | [MS-FSA.pdf](MS-FSA.pdf) | Windows file system behavior: share modes, delete-pending, renames, the read-only attribute (cited by `zsmbt`'s tests, [test/torture](../../test/torture/README.md)) |
| [MS-DTYP]: Windows Data Types | <https://learn.microsoft.com/openspecs/windows_protocols/ms-dtyp> | [MS-DTYP.pdf](MS-DTYP.pdf) | FILETIME, SIDs, ACLs, and security descriptors ([smb/files.zig](../../src/smb/files.zig)) |
| Unicode Character Database: CaseFolding.txt (Unicode 18.0.0), copied 2026-12-05 | <https://www.unicode.org/Public/18.0.0/ucd/CaseFolding.txt> | [CaseFolding.txt](../../src/shared/CaseFolding.txt), kept beside [fold.zig](../../src/shared/fold.zig), which embeds it, so libsmbd's package carries it | Simple case folding (statuses C and S) for case-insensitive name lookup, wildcard matching, and rename checks, built into a table at compile time ([shared/fold.zig](../../src/shared/fold.zig)), and duplicate share names in the store |

## Authentication

| Document | Source | Local copy | Used for |
|---|---|---|---|
| [MS-NLMP]: NT LAN Manager Authentication Protocol | <https://learn.microsoft.com/openspecs/windows_protocols/ms-nlmp> | [MS-NLMP.pdf](MS-NLMP.pdf) | NTLMv2, the NT hash, MIC, and the section 4.2.4 test vectors ([smb/auth/ntlm.zig](../../src/smb/auth/ntlm.zig)) |
| [MS-SPNG]: SPNEGO Extension | <https://learn.microsoft.com/openspecs/windows_protocols/ms-spng> | [MS-SPNG.pdf](MS-SPNG.pdf) | Windows SPNEGO behavior ([smb/auth/spnego.zig](../../src/smb/auth/spnego.zig)) |
| RFC 4178: SPNEGO | <https://www.rfc-editor.org/rfc/rfc4178> | [rfc4178.txt](rfc4178.txt) | NegTokenInit, NegTokenResp, and mechListMIC ([smb/auth/spnego.zig](../../src/smb/auth/spnego.zig)) |
| RFC 1320: MD4 | <https://www.rfc-editor.org/rfc/rfc1320> | [rfc1320.txt](rfc1320.txt) | NT hashes ([shared/crypto.zig](../../src/shared/crypto.zig)) |
| RFC 2104: HMAC | <https://www.rfc-editor.org/rfc/rfc2104> | [rfc2104.txt](rfc2104.txt) | HMAC-MD5 (NTLMv2) and HMAC-SHA256 (KDF) |

## Cryptography

| Document | Source | Local copy | Used for |
|---|---|---|---|
| NIST SP 800-108r1: Key Derivation Using Pseudorandom Functions | <https://doi.org/10.6028/NIST.SP.800-108r1> | [NIST.SP.800-108r1.pdf](NIST.SP.800-108r1.pdf) | SMB 3 key derivation, counter mode ([shared/crypto.zig](../../src/shared/crypto.zig)) |
| NIST SP 800-38C: CCM Mode | <https://doi.org/10.6028/NIST.SP.800-38C> | [NIST.SP.800-38C.pdf](NIST.SP.800-38C.pdf) | AES-128-CCM with SMB's 11-byte nonce ([shared/crypto.zig](../../src/shared/crypto.zig)) |
| NIST SP 800-38D: GCM Mode | <https://doi.org/10.6028/NIST.SP.800-38D> | [NIST.SP.800-38D.pdf](NIST.SP.800-38D.pdf) | AES-128-GCM, and AES-GMAC signing (its tag) ([shared/crypto.zig](../../src/shared/crypto.zig)) |
| RFC 4493: AES-CMAC | <https://www.rfc-editor.org/rfc/rfc4493> | [rfc4493.txt](rfc4493.txt) | SMB 3 signing ([shared/crypto.zig](../../src/shared/crypto.zig)) |
| FIPS 180-4: Secure Hash Standard | <https://doi.org/10.6028/NIST.FIPS.180-4> | [NIST.FIPS.180-4.pdf](NIST.FIPS.180-4.pdf) | SHA-512, the preauthentication integrity hash ([smb/handshake.zig](../../src/smb/handshake.zig), through `std.crypto`) |
| FIPS 197: AES | <https://doi.org/10.6028/NIST.FIPS.197-upd1> | [NIST.FIPS.197-upd1.pdf](NIST.FIPS.197-upd1.pdf) | AES-128 under CMAC, CCM, and GCM (through `std.crypto`) |

## RPC

| Document | Source | Local copy | Used for |
|---|---|---|---|
| [MS-SRVS]: Server Service Remote Protocol | <https://learn.microsoft.com/openspecs/windows_protocols/ms-srvs> | [MS-SRVS.pdf](MS-SRVS.pdf) | NetrShareEnum and NetrShareGetInfo ([smb/rpc.zig](../../src/smb/rpc.zig)) |
| [MS-RPCE]: RPC Protocol Extensions | <https://learn.microsoft.com/openspecs/windows_protocols/ms-rpce> | [MS-RPCE.pdf](MS-RPCE.pdf) | Bind-time feature negotiation and Windows DCE/RPC behavior ([smb/rpc.zig](../../src/smb/rpc.zig)) |
| C706: DCE 1.1 RPC | <https://pubs.opengroup.org/onlinepubs/9629399/> | none (The Open Group's terms) | PDU formats and NDR encoding ([smb/rpc.zig](../../src/smb/rpc.zig)) |

## Admin web server

| Document | Source | Local copy | Used for |
|---|---|---|---|
| RFC 9110: HTTP Semantics | <https://www.rfc-editor.org/rfc/rfc9110> | [rfc9110.txt](rfc9110.txt) | Methods and status codes ([web/server.zig](../../src/web/server.zig)) |
| RFC 9112: HTTP/1.1 | <https://www.rfc-editor.org/rfc/rfc9112> | [rfc9112.txt](rfc9112.txt) | Message framing (through `std.http`) |
| RFC 6750: OAuth 2.0 Bearer Token Usage, copied 2026-12-07 | <https://www.rfc-editor.org/rfc/rfc6750> | [rfc6750.txt](rfc6750.txt) | The `Authorization: Bearer` header's syntax, which carries the console's session token ([web/server.zig](../../src/web/server.zig)) |
| RFC 4291: IP Version 6 Addressing Architecture, copied 2026-12-07 | <https://www.rfc-editor.org/rfc/rfc4291> | [rfc4291.txt](rfc4291.txt) | IPv4-mapped IPv6 addresses, for the loopback `Host` check ([web/server.zig](../../src/web/server.zig)) |
| Content Security Policy Level 3 (W3C) | <https://www.w3.org/TR/CSP3/> | none (a living draft; link only) | The page's CSP, admitting its script by SHA-256 ([web/server.zig](../../src/web/server.zig)) |

## Sources and terms

- Microsoft Open Specifications: <https://learn.microsoft.com/openspecs/windows_protocols/>. Each document's intellectual property notice permits copies for implementing the protocols.
- RFCs: <https://www.rfc-editor.org/>, under the IETF Trust's legal provisions.
- NIST Special Publications and FIPS: <https://csrc.nist.gov/publications>, works of the U.S. government.

When a new specification shapes the code, add its copy here and a row above.
