//! NEGOTIATE (SMB 3.1.1 only, plus the SMB1 upgrade), SESSION_SETUP, and
//! TREE_CONNECT (ARCHITECTURE.md sections 7.3 to 7.5).

const std = @import("std");
const Allocator = std.mem.Allocator;
const Sha512 = std.crypto.hash.sha2.Sha512; // the test below recomputes the chain independently

const proto = @import("proto.zig");
const Status = proto.Status;
const wire = @import("../shared/wire.zig");
const Buf = wire.Buf;
const crypto = @import("../shared/crypto.zig");
const ntlm = @import("auth/ntlm.zig");
const spnego = @import("auth/spnego.zig");
const vfs = @import("vfs.zig");
const conn_mod = @import("conn.zig");
const host_mod = @import("host.zig");
const Conn = conn_mod.Conn;
const Cipher = conn_mod.Cipher;
const Session = conn_mod.Session;
const Signer = conn_mod.Signer;
const SignAlg = conn_mod.SignAlg;
const Tree = conn_mod.Tree;

const hdr = proto.header_size;

/// SHA-512, the only preauthentication hash (MS-SMB2 2.2.3.1.1).
const sha512_id: u16 = 0x0001;
/// Trees one session may hold.
pub const max_trees = 256;
/// Sessions, finished or in progress, one connection may hold.
pub const max_sessions = 64;
const max_mech_types = 1024;
/// Longest share component of a TREE_CONNECT path (MS-SMB2 2.2.9).
const max_share_name = 80;

/// Current time as a Windows FILETIME (100 ns units since 1601).
fn ntNow(c: *Conn) u64 {
    const ns = std.Io.Clock.real.now(c.srv.io).nanoseconds;
    return @intCast(@divTrunc(ns, 100) + proto.nt_epoch_delta);
}

// ---------------------------------------------------------------- NEGOTIATE

pub const Outcome = struct {
    status: u32,
    /// Close the connection after the reply.
    disconnect: bool = false,
};

/// The fixed NEGOTIATE response body and the SPNEGO NegTokenInit, after the
/// 64-byte header already in `out`. Returns the position of
/// NegotiateContextOffset, for the caller to patch.
fn negotiateBody(c: *Conn, out: *Buf, dialect: u16, ctx_count: u16, signing_required: bool) !usize {
    var mode: u16 = proto.SecurityMode.signing_enabled;
    if (signing_required) mode |= proto.SecurityMode.signing_required;
    try out.u16_(65);
    try out.u16_(mode);
    try out.u16_(dialect);
    try out.u16_(ctx_count);
    try out.bytes(&c.srv.guid);
    try out.u32_(proto.Cap.large_mtu | proto.Cap.leasing);
    try out.u32_(conn_mod.max_io_size); // MaxTransactSize
    try out.u32_(conn_mod.max_io_size); // MaxReadSize
    try out.u32_(conn_mod.max_io_size); // MaxWriteSize
    try out.u64_(ntNow(c));
    try out.u64_(0); // ServerStartTime
    const token = try spnego.negTokenInit(c.gpa);
    defer c.gpa.free(token);
    try out.u16_(hdr + 64); // SecurityBufferOffset
    try out.u16_(@intCast(token.len));
    const ctx_pos = out.len();
    try out.u32_(0); // NegotiateContextOffset
    try out.bytes(token);
    return ctx_pos;
}

/// The SMB2 NEGOTIATE response, header included, that answers an SMB1
/// NEGOTIATE offering `SMB 2.???` (MS-SMB2 3.3.5.3.1). The client then sends
/// an SMB2 NEGOTIATE with message ID 1.
pub fn wildcardResponse(c: *Conn, out: *Buf) !void {
    _ = c.credits.consume(0, 1);
    const credits = c.credits.grant(1);
    try out.bytes(&proto.protocol_id);
    try out.u16_(hdr);
    try out.u16_(0); // CreditCharge
    try out.u32_(Status.success);
    try out.u16_(@backingInt(proto.Command.negotiate));
    try out.u16_(credits);
    try out.u32_(proto.Flags.server_to_redir);
    try out.zeros(4 + 8 + 4 + 4 + 8 + 16); // NextCommand through Signature
    _ = try negotiateBody(c, out, proto.Dialect.wildcard, 0, c.srv.signingRequired());
    c.neg.dialect = .wildcard;
}

fn putContext(out: *Buf, ctx_type: u16, data: []const u8) !void {
    try out.alignTo(8);
    try out.u16_(ctx_type);
    try out.u16_(@intCast(data.len));
    try out.u32_(0);
    try out.bytes(data);
}

/// A context listing the one algorithm `id` (ENCRYPTION, SIGNING).
fn putIdContext(out: *Buf, ctx_type: u16, id: u16) !void {
    var d: [4]u8 = undefined;
    wire.put16(&d, 0, 1);
    wire.put16(&d, 2, id);
    try putContext(out, ctx_type, &d);
}

fn hasId(list: []const u8, id: u16) bool {
    var i: usize = 0;
    while (i + 2 <= list.len) : (i += 2) if (wire.get16(list, i) == id) return true;
    return false;
}

/// What a NEGOTIATE request's contexts offer (MS-SMB2 2.2.3.1).
const Offer = struct {
    /// Null without a PREAUTH_INTEGRITY context, else whether it lists
    /// SHA-512.
    sha512: ?bool = null,
    /// An ENCRYPTION context came; `cipher` is the best it lists, if any.
    encryption: bool = false,
    cipher: ?Cipher = null,
    /// A SIGNING context came: the algorithm chosen from it.
    signing: ?SignAlg = null,
};

/// The `count` negotiate contexts of `msg` starting at `first`. Each kind
/// may come once.
fn parseContexts(msg: []const u8, first: usize, count: u16) error{ Invalid, NoSigningOverlap }!Offer {
    var o: Offer = .{};
    var compression = false;
    var rdma = false;
    var pos = first;
    for (0..count) |_| {
        pos = std.mem.alignForward(usize, pos, 8);
        const head = wire.slice(msg, pos, 8) catch return error.Invalid;
        const d = wire.slice(msg, pos + 8, wire.get16(head, 2)) catch return error.Invalid;
        pos += 8 + d.len;
        switch (wire.get16(head, 0)) {
            proto.NegCtx.preauth_integrity => {
                if (o.sha512 != null or d.len < 6) return error.Invalid;
                const algs = wire.slice(d, 4, @as(usize, wire.get16(d, 0)) * 2) catch return error.Invalid;
                _ = wire.slice(d, 4 + algs.len, wire.get16(d, 2)) catch return error.Invalid; // Salt
                o.sha512 = hasId(algs, sha512_id);
            },
            proto.NegCtx.encryption => {
                if (o.encryption or d.len < 4) return error.Invalid;
                const ids = try idList(d);
                o.encryption = true;
                o.cipher = if (hasId(ids, proto.Cipher.aes128_gcm)) .aes128_gcm else if (hasId(ids, proto.Cipher.aes128_ccm)) .aes128_ccm else null;
            },
            proto.NegCtx.signing => {
                if (o.signing != null or d.len < 4 or wire.get16(d, 0) == 0) return error.Invalid;
                o.signing = pickSigning(try idList(d)) orelse return error.NoSigningOverlap;
            },
            proto.NegCtx.compression => {
                if (compression) return error.Invalid;
                compression = true;
            },
            proto.NegCtx.rdma_transform => {
                if (rdma) return error.Invalid;
                rdma = true;
            },
            else => {},
        }
    }
    return o;
}

/// The first algorithm in a SIGNING context's list (the client's order of
/// preference) that the server supports: AES-GMAC or AES-CMAC.
fn pickSigning(ids: []const u8) ?SignAlg {
    var i: usize = 0;
    while (i + 2 <= ids.len) : (i += 2) switch (wire.get16(ids, i)) {
        proto.SigningAlg.aes_gmac => return .gmac,
        proto.SigningAlg.aes_cmac => return .cmac,
        else => {},
    };
    return null;
}

/// The algorithm IDs of an ENCRYPTION or SIGNING context, after their count.
fn idList(d: []const u8) error{Invalid}![]const u8 {
    return wire.slice(d, 2, @as(usize, wire.get16(d, 0)) * 2) catch error.Invalid;
}

/// SMB2 NEGOTIATE (MS-SMB2 3.3.5.4) for a request that is a whole frame.
/// On success the connection's dialect, cipher, and signing rule are set,
/// and its preauthentication hash covers the request; the caller hashes the
/// response once it is complete.
pub fn negotiate(c: *Conn, msg: []const u8, out: *Buf) !Outcome {
    const invalid: Outcome = .{ .status = Status.invalid_parameter };
    const b = msg[hdr..];
    if (b.len < 36 or wire.get16(b, 0) != 36) return invalid;
    const count = wire.get16(b, 2);
    if (count == 0) return invalid;
    const dialects = wire.slice(b, 36, @as(usize, count) * 2) catch return invalid;
    if (!hasId(dialects, proto.Dialect.smb311)) return .{ .status = Status.not_supported, .disconnect = true };
    const offer = parseContexts(msg, wire.get32(b, 28), wire.get16(b, 32)) catch |e| return switch (e) {
        error.Invalid => invalid,
        error.NoSigningOverlap => .{ .status = Status.no_signing_algorithm_overlap },
    };
    const sha512 = offer.sha512 orelse return invalid;
    if (!sha512) return .{ .status = Status.no_preauth_integrity_hash_overlap };

    const signing_required = c.srv.negotiateSigning(c);
    const ctx_count: u16 = 1 + @as(u16, @intFromBool(offer.encryption)) + @intFromBool(offer.signing != null);
    const ctx_pos = try negotiateBody(c, out, proto.Dialect.smb311, ctx_count, signing_required);
    try out.alignTo(8);
    out.set32(ctx_pos, @intCast(out.len()));
    var pre: [4 + 2 + 32]u8 = undefined;
    wire.put16(&pre, 0, 1); // HashAlgorithmCount
    wire.put16(&pre, 2, 32); // SaltLength
    wire.put16(&pre, 4, sha512_id);
    c.srv.io.random(pre[6..]);
    try putContext(out, proto.NegCtx.preauth_integrity, &pre);
    // No common cipher is answered with ID 0: negotiated, without encryption.
    if (offer.encryption) try putIdContext(out, proto.NegCtx.encryption, if (offer.cipher) |x| @backingInt(x) else 0);
    if (offer.signing) |alg| try putIdContext(out, proto.NegCtx.signing, switch (alg) {
        .cmac => proto.SigningAlg.aes_cmac,
        .gmac => proto.SigningAlg.aes_gmac,
    });

    c.neg = .{ .dialect = .smb311, .cipher = offer.cipher, .signing_required = signing_required, .sign_alg = offer.signing orelse .cmac };
    crypto.preauthExtend(&c.neg.preauth, msg);
    return .{ .status = Status.success };
}

// ---------------------------------------------------------------- SESSION_SETUP

pub const SetupOutcome = struct {
    status: u32,
    /// What signs the response: the new key, on the final 3.1.1 response.
    signer: ?Signer = null,
    /// The preauthentication hash that takes the finished response.
    preauth: ?*[64]u8 = null,
};

/// SMB2 SESSION_SETUP (MS-SMB2 3.3.5.5): SPNEGO-wrapped or raw NTLMSSP,
/// NTLMv2 only. `alone` says the request is a whole frame; the preauth hash
/// covers whole messages, so SESSION_SETUP is never compounded. A new
/// session's ID is patched into the response header. A session whose
/// exchange fails is removed.
pub fn sessionSetup(c: *Conn, msg: []const u8, alone: bool, out: *Buf) !SetupOutcome {
    const gpa = c.gpa;
    const b = msg[hdr..];
    if (b.len < 24 or wire.get16(b, 0) != 25 or !alone) return .{ .status = Status.invalid_parameter };
    // Binding needs multichannel, which is not supported.
    if (b[2] & proto.SetupFlags.binding != 0) return .{ .status = Status.request_not_accepted };
    const token = wire.slice(msg, wire.get16(b, 12), wire.get16(b, 14)) catch return .{ .status = Status.invalid_parameter };
    const sid = wire.get64(msg, 40);
    var s: *Session = undefined;
    if (sid == 0) {
        if (c.sessions.count() >= max_sessions) return .{ .status = Status.insufficient_resources };
        var id = c.srv.newId();
        while (c.sessions.contains(id)) id = c.srv.newId();
        s = try gpa.create(Session);
        s.* = .{ .id = id, .preauth = c.neg.preauth };
        c.sessions.put(gpa, s.id, s) catch |e| {
            gpa.destroy(s);
            return e;
        };
        out.set64(40, s.id);
    } else {
        s = c.sessions.get(sid) orelse return .{ .status = Status.user_session_deleted };
        // Reauthentication is not supported.
        if (s.state == .valid) return .{ .status = Status.request_not_accepted };
    }
    crypto.preauthExtend(&s.preauth, msg);
    const r = setupStep(c, s, b[3], token, out) catch |e| {
        conn_mod.logoff(c, s);
        return e;
    };
    if (r.status != Status.success and r.status != Status.more_processing_required) conn_mod.logoff(c, s);
    return r;
}

/// The SESSION_SETUP response body carrying `token`.
fn setupBody(out: *Buf, flags: u16, token: []const u8) !void {
    try out.u16_(9);
    try out.u16_(flags);
    try out.u16_(hdr + 8);
    try out.u16_(@intCast(token.len));
    try out.bytes(token);
}

/// One leg of the exchange on session `s`. The body is written only on
/// success or MORE_PROCESSING_REQUIRED.
fn setupStep(c: *Conn, s: *Session, client_mode: u8, token: []const u8, out: *Buf) !SetupOutcome {
    const gpa = c.gpa;
    const more: SetupOutcome = .{ .status = Status.more_processing_required, .preauth = &s.preauth };
    if (token.len == 0) {
        // An empty token asks for the server's mechanism list.
        if (s.auth != null) return logonFailure(c, null);
        const init = try spnego.negTokenInit(gpa);
        defer gpa.free(init);
        try setupBody(out, 0, init);
        return more;
    }
    const ct = spnego.parseClientToken(token) catch return logonFailure(c, null);
    if (!ct.offers_ntlm) return logonFailure(c, null);
    // Kept for the mechListMIC; a few OIDs in practice.
    if (ct.mech_types_raw.len > max_mech_types) return logonFailure(c, null);
    if (ct.mech_types_raw.len != 0 and s.mech_types.len == 0) s.mech_types = try gpa.dupe(u8, ct.mech_types_raw);
    const nm = ct.mech_token;
    const kind: u32 = if (nm.len >= 12 and std.mem.eql(u8, nm[0..8], "NTLMSSP\x00")) wire.get32(nm, 8) else 0;

    if (s.auth == null) {
        if (kind == 0 and ct.spnego) {
            // An optimistic token for another mechanism: name NTLMSSP and
            // wait for its NEGOTIATE.
            const resp = try spnego.negTokenResp(gpa, .accept_incomplete, true, null, null);
            defer gpa.free(resp);
            try setupBody(out, 0, resp);
            return more;
        }
        if (kind != 1) return logonFailure(c, null);
        s.auth = .{ .gpa = gpa };
        const cfg = try c.srv.configCopy(gpa);
        defer cfg.free(gpa);
        const dns = try std.ascii.allocLowerString(gpa, cfg.server_name);
        defer gpa.free(dns);
        const chal = s.auth.?.challengeFor(c.srv.io, nm, cfg.server_name, cfg.workgroup, dns, ntNow(c)) catch |e| switch (e) {
            error.Malformed => return logonFailure(c, null),
            else => return e,
        };
        const resp = if (ct.spnego) try spnego.negTokenResp(gpa, .accept_incomplete, true, chal, null) else try gpa.dupe(u8, chal);
        defer gpa.free(resp);
        try setupBody(out, 0, resp);
        return more;
    }

    if (kind != 3) return logonFailure(c, null);
    // Known before any proof: refused at once, whatever the password.
    if (c.neg.cipher == null and c.srv.encryptRequired()) {
        c.srv.log(c.id, .auth, "refused a logon: encryption is required, and the client negotiated no cipher", .{});
        return .{ .status = Status.access_denied };
    }
    var lookup: Lookup = .{ .c = c };
    defer std.crypto.secureZero(u8, &lookup.digest);
    const epoch = c.srv.userEpoch();
    // Slow guessing: each proof takes a slot behind the client host's
    // earlier ones on any connection (`Server.logonWait`), and a failure's
    // answer waits for it; each guess needs a new session, so a host's
    // guesses average one per `logon_delay`, however many it sends at
    // once. A slot past the sign-in deadline isn't taken, nor the proof
    // checked: the connection waits for its deadline, when `serve` drops
    // it unanswered.
    const io = c.srv.io;
    const now = std.Io.Clock.awake.now(io);
    const by: ?std.Io.Clock.Timestamp = if (c.pendingDeadline()) |d| d.toClock(io, .awake) else null;
    const wait = c.srv.logonWait(c.host, now, if (by) |b| b.raw else null) orelse {
        const deadline: std.Io.Timeout = .{ .deadline = by.? };
        deadline.sleep(io) catch {};
        return logonFailure(c, nm);
    };
    // Every failure once the proof is checked waits for the slot, so none
    // is answered sooner than a wrong password, which would confirm a
    // right one without a session.
    const slot: Slot = .{ .io = io, .at = now.addDuration(wait) };
    var failed = false;
    defer if (!failed) c.srv.logonRelease(c.host, now);
    var res = ntlm.authenticate(&s.auth.?, nm, &lookup, lookupNtHash) catch |e| switch (e) {
        error.LogonFailure => return slot.fail(c, nm, &failed),
        // Refused before any proof was checked.
        error.Malformed => return logonFailure(c, nm),
        else => return e,
    };
    defer res.deinit(gpa);
    defer std.crypto.secureZero(u8, &res.session_key);
    // A mechListMIC, when sent, must verify (RFC 4178 5).
    const check_mic = ct.mech_list_mic.len != 0 and !res.anonymous;
    if (check_mic) {
        if (ct.mech_list_mic.len != 16) return slot.fail(c, nm, &failed);
        const want = res.mic(.client_to_server, s.mech_types);
        if (!std.crypto.timing_safe.eql([16]u8, want, ct.mech_list_mic[0..16].*)) return slot.fail(c, nm, &failed);
    }
    const encrypt = c.srv.encryptRequired();
    // No cipher: turned on since the check before the proof.
    if (encrypt and (res.anonymous or c.neg.cipher == null)) return slot.refuse(c, &res, &failed);

    var flags: u16 = 0;
    s.anonymous = res.anonymous;
    if (res.anonymous) {
        flags |= proto.SessionFlags.is_null;
    } else {
        s.signing_key = crypto.kdf(&res.session_key, "SMBSigningKey\x00", &s.preauth);
        s.sign_alg = c.neg.sign_alg;
        s.enc_key = crypto.kdf(&res.session_key, "SMBS2CCipherKey\x00", &s.preauth);
        s.dec_key = crypto.kdf(&res.session_key, "SMBC2SCipherKey\x00", &s.preauth);
        const sign = c.neg.signing_required or client_mode & proto.SecurityMode.signing_required != 0;
        s.protect = if (encrypt) .seal else if (sign) .sign else .none;
        if (encrypt) flags |= proto.SessionFlags.encrypt_data;
    }
    const digest: [32]u8 = if (res.anonymous) @splat(0) else lookup.digest;
    c.srv.admitSession(c.id, s.id, res.user, digest, s.protect == .seal) catch |e| switch (e) {
        // Turned on since `encrypt` was read.
        error.EncryptionRequired => return slot.refuse(c, &res, &failed),
        error.OutOfMemory => return error.OutOfMemory,
    };
    if (!res.anonymous and c.srv.userEpoch() != epoch and !hashStill(c, res.user, &digest)) {
        // The user changed while this logon ran, and that change's scan may
        // have missed the row: the password it signed in with is gone.
        // `sessionSetup` removes the session and its row.
        slot.wait(&failed);
        _ = c.srv.stats.logon_failures.fetchAdd(1, .monotonic);
        c.srv.log(c.id, .auth, "logon failure for {s}: the user changed during the logon", .{res.user});
        return .{ .status = Status.logon_failure };
    }
    const mic: ?[16]u8 = if (check_mic) res.mic(.server_to_client, s.mech_types) else null;
    const resp: []u8 = if (ct.spnego)
        try spnego.negTokenResp(gpa, .accept_completed, false, null, if (mic) |*m| m[0..] else null)
    else
        try gpa.alloc(u8, 0);
    defer gpa.free(resp);
    try setupBody(out, flags, resp);

    std.mem.swap([]u8, &s.user, &res.user);
    s.auth.?.deinit();
    s.auth = null;
    s.state = .valid;
    if (s.anonymous) {
        c.srv.log(c.id, .auth, "anonymous logon", .{});
        return .{ .status = Status.success };
    }
    c.srv.log(c.id, .auth, "{s} logged on from {s}", .{ s.user, res.workstation });
    return .{ .status = Status.success, .signer = .{ .key = s.signKey(), .always = true } };
}

/// A host's logon slot (`Server.logonWait`), which a failure's answer
/// waits for.
const Slot = struct {
    io: std.Io,
    at: std.Io.Timestamp,

    /// Waits for the slot, which a failure keeps (`failed`).
    fn wait(slot: Slot, failed: *bool) void {
        failed.* = true;
        const until: std.Io.Timeout = .{ .deadline = .{ .raw = slot.at, .clock = .awake } };
        until.sleep(slot.io) catch {};
    }

    /// A failure answered at the slot.
    fn fail(slot: Slot, c: *Conn, authenticate: []const u8, failed: *bool) SetupOutcome {
        slot.wait(failed);
        return logonFailure(c, authenticate);
    }

    /// A proof refused at the slot as encryption is required.
    fn refuse(slot: Slot, c: *Conn, res: *const ntlm.AuthResult, failed: *bool) SetupOutcome {
        slot.wait(failed);
        c.srv.log(c.id, .auth, "refused {s}: encryption is required", .{if (res.anonymous) "anonymous logon" else res.user});
        return .{ .status = Status.access_denied };
    }
};

/// Count and log a failed logon; the status never says which part was wrong.
fn logonFailure(c: *Conn, authenticate: ?[]const u8) SetupOutcome {
    _ = c.srv.stats.logon_failures.fetchAdd(1, .monotonic);
    const user = if (authenticate) |m| ntlm.userName(c.gpa, m) else null;
    defer if (user) |u| c.gpa.free(u);
    c.srv.log(c.id, .auth, "logon failure for {s}", .{user orelse "(unknown user)"});
    return .{ .status = Status.logon_failure };
}

/// The lookup context of `ntlm.authenticate`.
const Lookup = struct {
    c: *Conn,
    /// `Server.hashDigest` of the hash found, which the session keeps so
    /// `reconcileUser` can see the password change.
    digest: [32]u8 = @splat(0),
};

/// NT hash for SMB logins; admins and unknown users look alike.
fn lookupNtHash(l: *Lookup, name: []const u8) ntlm.LookupError![16]u8 {
    const c = l.c;
    var h = c.srv.host.ntHash(name) catch |e| {
        c.srv.log(c.id, .auth, "user lookup failed: {s}", .{@errorName(e)});
        return error.NoSuchUser;
    };
    defer if (h) |*x| std.crypto.secureZero(u8, x);
    const nt = if (h) |*x| x else return error.NoSuchUser;
    l.digest = c.srv.hashDigest(nt);
    return nt.*;
}

/// Whether user `name` still has the NT hash whose digest is `digest`;
/// false when they have none, or the host can't say.
fn hashStill(c: *Conn, name: []const u8, digest: *const [32]u8) bool {
    var h = (c.srv.host.ntHash(name) catch return false) orelse return false;
    defer std.crypto.secureZero(u8, &h);
    var now = c.srv.hashDigest(&h);
    defer std.crypto.secureZero(u8, &now);
    return std.crypto.timing_safe.eql([32]u8, now, digest.*);
}

// ---------------------------------------------------------------- TREE_CONNECT

pub const TreeOutcome = struct {
    status: u32,
    tree: ?*Tree = null,
};

/// What a TREE_CONNECT reaches, owned: the share's name, its resolved root
/// and device, and its path as configured (for the activity view, and for
/// noticing that the share has since changed).
const Target = struct {
    share: []u8,
    root: [:0]u8,
    configured: []u8 = &.{},
    dev: u64 = 0,
    read_only: bool = true,
};

fn ipcTarget(gpa: Allocator) !Target {
    const share = try gpa.dupe(u8, "IPC$");
    errdefer gpa.free(share);
    return .{ .share = share, .root = try gpa.dupeSentinel(u8, "", 0) };
}

/// Share `name` as session `s` may reach it, or the status that refuses it.
fn shareTarget(c: *Conn, s: *const Session, name: []const u8) !union(enum) { ok: Target, refused: u32 } {
    const gpa = c.gpa;
    // An anonymous session cannot sign, so with signing required, as
    // promised at NEGOTIATE or since, it reaches only IPC$.
    if (s.anonymous and (c.neg.signing_required or c.srv.signingRequired())) return .{ .refused = Status.access_denied };
    const shares = try c.srv.host.listShares(gpa);
    defer host_mod.freeShares(gpa, shares);
    const sh = host_mod.findShare(shares, name) orelse return .{ .refused = Status.bad_network_name };
    if (s.anonymous and !sh.guest_ok) return .{ .refused = Status.access_denied };
    // The other shares' roots, where a client may have moved a link.
    var others: std.ArrayList([:0]u8) = .empty;
    defer {
        for (others.items) |o| gpa.free(o);
        others.deinit(gpa);
    }
    for (shares) |o| {
        if (std.mem.eql(u8, o.name, sh.name)) continue;
        const r = vfs.shareRoot(gpa, o.path, &.{}) catch |e| switch (e) {
            error.OutOfMemory => return e,
            // One unavailable holds nothing a client could have moved.
            else => continue,
        };
        others.append(gpa, r) catch |e| {
            gpa.free(r);
            return e;
        };
    }
    const zones = try gpa.alloc([]const u8, others.items.len);
    defer gpa.free(zones);
    for (others.items, zones) |o, *z| z.* = o;
    const root = vfs.shareRoot(gpa, sh.path, zones) catch |e| switch (e) {
        error.OutOfMemory => return e,
        error.UntrustedLink => {
            c.srv.log(c.id, .tree, "share {s}: path {s} unavailable: it goes through a symbolic link that another user, or another share's client, could have put there", .{ sh.name, sh.path });
            return .{ .refused = Status.bad_network_name };
        },
        else => {
            c.srv.log(c.id, .tree, "share {s}: path {s} unavailable: {s}", .{ sh.name, sh.path, @errorName(e) });
            return .{ .refused = Status.bad_network_name };
        },
    };
    const dev = dirDevice(root) orelse {
        gpa.free(root);
        return .{ .refused = Status.bad_network_name };
    };
    errdefer gpa.free(root);
    const share = try gpa.dupe(u8, sh.name);
    errdefer gpa.free(share);
    return .{ .ok = .{ .share = share, .root = root, .configured = try gpa.dupe(u8, sh.path), .dev = dev, .read_only = sh.read_only } };
}

/// The device of directory `path`, or null when it is no directory.
fn dirDevice(path: [:0]const u8) ?u64 {
    const info = vfs.statPath(path) catch return null;
    return if (info.isDir()) info.dev else null;
}

/// SMB2 TREE_CONNECT (MS-SMB2 3.3.5.7) on a valid session. The response
/// header's TreeId is patched to the new tree's.
pub fn treeConnect(c: *Conn, s: *Session, msg: []const u8, out: *Buf) !TreeOutcome {
    const gpa = c.gpa;
    const b = msg[hdr..];
    if (b.len < 8 or wire.get16(b, 0) != 9) return .{ .status = Status.invalid_parameter };
    // PathOffset counts from the header with or without the request extension.
    const raw = wire.slice(msg, wire.get16(b, 4), wire.get16(b, 6)) catch return .{ .status = Status.invalid_parameter };
    const path = try wire.utf16ToUtf8(gpa, raw);
    defer gpa.free(path);
    const name = shareName(path) orelse return .{ .status = Status.bad_network_name };
    if (s.trees.count() >= max_trees) return .{ .status = Status.insufficient_resources };

    const ipc = vfs.eqlFold(name, "IPC$");
    const target = if (ipc) try ipcTarget(gpa) else switch (try shareTarget(c, s, name)) {
        .ok => |x| x,
        .refused => |status| return .{ .status = status },
    };
    defer gpa.free(target.configured);
    errdefer gpa.free(target.root);
    errdefer gpa.free(target.share);
    // Names resolve beneath a descriptor held for the root from now on.
    // A refusal isn't an error, so it frees what the errdefers would.
    const root_fd: vfs.Fd = if (ipc) -1 else c.srv.holdRoot(target.root) catch |e| switch (e) {
        error.OutOfMemory => return e,
        error.TooManyOpens => {
            gpa.free(target.root);
            gpa.free(target.share);
            return .{ .status = Status.insufficient_resources };
        },
        else => {
            c.srv.log(c.id, .tree, "share {s}: path {s} unavailable: {s}", .{ target.share, target.configured, @errorName(e) });
            gpa.free(target.root);
            gpa.free(target.share);
            return .{ .status = Status.bad_network_name };
        },
    };
    errdefer if (root_fd >= 0) c.srv.releaseRoot(root_fd);

    const id = nextTreeId(s);
    const t = try gpa.create(Tree);
    errdefer gpa.destroy(t);
    t.* = .{ .id = id, .share = target.share, .root = target.root, .dev = target.dev, .root_fd = root_fd, .ipc = ipc, .read_only = target.read_only };
    try s.trees.put(gpa, id, t);
    // Once in the table, `t` must leave it before the errdefers above free it.
    errdefer _ = s.trees.remove(id);
    c.srv.watchTree(c.id, s.id, id, target.share, target.configured, target.read_only);
    errdefer c.srv.unwatchTree(c.id, s.id, id);

    var flags: u32 = proto.ShareFlags.no_caching;
    if (s.protect == .seal or c.srv.encryptRequired()) flags |= proto.ShareFlags.encrypt_data;
    try out.u16_(16);
    try out.u8_(if (ipc) proto.ShareType.pipe else proto.ShareType.disk);
    try out.u8_(0);
    try out.u32_(flags);
    try out.u32_(0); // Capabilities
    try out.u32_(t.maxAccess());
    out.set32(36, id);
    c.srv.log(c.id, .tree, "{s} connected to {s}", .{ s.user, target.share });
    return .{ .status = Status.success, .tree = t };
}

/// The share component of `\\server\share`, or null when malformed.
pub fn shareName(path: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, path, "\\\\")) return null;
    const rest = path[2..];
    const sep = std.mem.indexOfScalar(u8, rest, '\\') orelse return null;
    if (sep == 0) return null;
    const name = rest[sep + 1 ..];
    if (name.len == 0 or name.len > max_share_name) return null;
    if (std.mem.indexOfAny(u8, name, "\\/:*?\"<>|") != null) return null;
    for (name) |ch| if (ch < 0x20) return null;
    return name;
}

fn nextTreeId(s: *Session) u32 {
    while (true) {
        const id = s.next_tree_id;
        s.next_tree_id +%= 1;
        if (id == 0 or id == std.math.maxInt(u32) or s.trees.contains(id)) continue;
        return id;
    }
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

test "shareName" {
    try testing.expectEqualStrings("data", shareName("\\\\hal9000\\data").?);
    try testing.expectEqualStrings("IPC$", shareName("\\\\10.0.0.1\\IPC$").?);
    try testing.expect(shareName("\\\\hal9000") == null);
    try testing.expect(shareName("\\\\\\data") == null);
    try testing.expect(shareName("\\\\hal9000\\") == null);
    try testing.expect(shareName("\\\\hal9000\\a\\b") == null);
    try testing.expect(shareName("hal9000\\data") == null);
    try testing.expect(shareName("\\\\hal9000\\da:ta") == null);
}

test "a share name finds its own spelling before another case's" {
    const shares = [_]host_mod.Share{
        .{ .name = "key", .path = "/srv/key" },
        .{ .name = "\u{212A}ey", .path = "/srv/kelvin" },
        .{ .name = "\u{c9}t\u{c9}", .path = "/srv/ete" },
    };
    try testing.expectEqualStrings("/srv/key", host_mod.findShare(&shares, "key").?.path);
    try testing.expectEqualStrings("/srv/kelvin", host_mod.findShare(&shares, "\u{212A}ey").?.path);
    try testing.expectEqualStrings("/srv/key", host_mod.findShare(&shares, "KEY").?.path);
    try testing.expectEqualStrings("/srv/ete", host_mod.findShare(&shares, "\u{e9}t\u{e9}").?.path);
    try testing.expect(host_mod.findShare(&shares, "keys") == null);
}

const TestConn = conn_mod.TestConn;

/// A NEGOTIATE request offering `dialects`, with a SHA-512 preauth context
/// (unless `preauth_alg` is null), and `ciphers` and `signing` contexts when
/// non-empty.
fn negotiateRequest(gpa: Allocator, msg_id: u64, dialects: []const u16, preauth_alg: ?u16, ciphers: []const u16, signing: []const u16) ![]u8 {
    var b = Buf.init(gpa);
    errdefer b.deinit();
    try b.zeros(hdr);
    conn_mod.testHeader(b.items(), .negotiate, msg_id, 0, 0);
    try b.u16_(36);
    try b.u16_(@intCast(dialects.len));
    try b.u16_(proto.SecurityMode.signing_enabled);
    try b.u16_(0);
    try b.u32_(0); // Capabilities
    try b.bytes("perihelion-guid!");
    const off_pos = b.len();
    try b.u32_(0);
    const count_pos = b.len();
    try b.u16_(0);
    try b.u16_(0);
    for (dialects) |d| try b.u16_(d);
    var count: u16 = 0;
    try b.alignTo(8);
    b.set32(off_pos, @intCast(b.len()));
    if (preauth_alg) |alg| {
        var d: [4 + 2 + 8]u8 = @splat(0x5a);
        wire.put16(&d, 0, 1);
        wire.put16(&d, 2, 8);
        wire.put16(&d, 4, alg);
        try putContext(&b, proto.NegCtx.preauth_integrity, &d);
        count += 1;
    }
    for ([_]struct { t: u16, ids: []const u16 }{ .{ .t = proto.NegCtx.encryption, .ids = ciphers }, .{ .t = proto.NegCtx.signing, .ids = signing } }) |cx| {
        if (cx.ids.len == 0) continue;
        var d: [2 + 2 * 8]u8 = undefined;
        wire.put16(&d, 0, @intCast(cx.ids.len));
        for (cx.ids, 0..) |id, i| wire.put16(&d, 2 + 2 * i, id);
        try putContext(&b, cx.t, d[0 .. 2 + 2 * cx.ids.len]);
        count += 1;
    }
    b.set16(count_pos, count);
    return b.list.toOwnedSlice(gpa);
}

fn run(t: *TestConn, req: []const u8, out: *Buf) !bool {
    out.clear();
    return conn_mod.processChain(t.conn, req, out);
}

test "NEGOTIATE settles 3.1.1, the cipher, and the preauth hash" {
    const gpa = testing.allocator;
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    t.conn.neg = .{};
    var out = Buf.init(gpa);
    defer out.deinit();

    const req = try negotiateRequest(gpa, 0, &.{ 0x0300, 0x0302, 0x0311 }, sha512_id, &.{ proto.Cipher.aes128_ccm, proto.Cipher.aes128_gcm }, &.{ proto.SigningAlg.aes_gmac, proto.SigningAlg.aes_cmac });
    defer gpa.free(req);
    try testing.expect(try run(&t, req, &out));
    const r = out.items();
    try testing.expectEqual(Status.success, conn_mod.statusAt(&out, 0));
    try testing.expectEqual(proto.Dialect.smb311, wire.get16(r, hdr + 4));
    try testing.expectEqual(@as(u16, 3), wire.get16(r, hdr + 6));
    try testing.expectEqual(@as(u8, 0x60), r[wire.get16(r, hdr + 56)]); // SPNEGO
    const ctx_off = wire.get32(r, hdr + 60);
    try testing.expectEqual(@as(u32, 0), ctx_off % 8);
    try testing.expectEqual(proto.NegCtx.preauth_integrity, wire.get16(r, ctx_off));
    try testing.expectEqual(@as(?Cipher, .aes128_gcm), t.conn.neg.cipher);
    try testing.expect(!t.conn.neg.signing_required); // as the settings say

    // The hash chains the request and then the response.
    var want: [64]u8 = @splat(0);
    var h = Sha512.init(.{});
    h.update(&want);
    h.update(req);
    h.final(&want);
    h = Sha512.init(.{});
    h.update(&want);
    h.update(r);
    h.final(&want);
    try testing.expectEqualSlices(u8, &want, &t.conn.neg.preauth);
}

/// The algorithm a NEGOTIATE response's SIGNING context names, if any.
fn signingAnswer(r: []const u8) ?u16 {
    var pos: usize = wire.get32(r, hdr + 60);
    for (0..wire.get16(r, hdr + 6)) |_| {
        pos = std.mem.alignForward(usize, pos, 8);
        const len = wire.get16(r, pos + 2);
        if (wire.get16(r, pos) == proto.NegCtx.signing) {
            std.debug.assert(wire.get16(r, pos + 8) == 1);
            return wire.get16(r, pos + 10);
        }
        pos += 8 + len;
    }
    return null;
}

test "NEGOTIATE refusals" {
    const gpa = testing.allocator;
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    var out = Buf.init(gpa);
    defer out.deinit();
    const Case = struct { dialects: []const u16, alg: ?u16, ciphers: []const u16 = &.{}, signing: []const u16 = &.{}, status: u32, keep: bool };
    const cases = [_]Case{
        .{ .dialects = &.{ 0x0202, 0x0300 }, .alg = sha512_id, .status = Status.not_supported, .keep = false },
        .{ .dialects = &.{0x0311}, .alg = null, .status = Status.invalid_parameter, .keep = true },
        .{ .dialects = &.{0x0311}, .alg = 0x0002, .status = Status.no_preauth_integrity_hash_overlap, .keep = true },
        .{ .dialects = &.{0x0311}, .alg = sha512_id, .signing = &.{proto.SigningAlg.hmac_sha256}, .status = Status.no_signing_algorithm_overlap, .keep = true },
        .{ .dialects = &.{}, .alg = sha512_id, .status = Status.invalid_parameter, .keep = true },
    };
    for (cases) |cs| {
        t.conn.neg = .{};
        t.conn.credits = .{};
        const req = try negotiateRequest(gpa, 0, cs.dialects, cs.alg, cs.ciphers, cs.signing);
        defer gpa.free(req);
        try testing.expectEqual(cs.keep, try run(&t, req, &out));
        try testing.expectEqual(cs.status, conn_mod.statusAt(&out, 0));
        try testing.expectEqual(.none, t.conn.neg.dialect);
    }

    // No common cipher: negotiated, but without encryption.
    t.conn.neg = .{};
    t.conn.credits = .{};
    const req = try negotiateRequest(gpa, 0, &.{0x0311}, sha512_id, &.{proto.Cipher.aes256_gcm}, &.{});
    defer gpa.free(req);
    _ = try run(&t, req, &out);
    try testing.expectEqual(Status.success, conn_mod.statusAt(&out, 0));
    try testing.expect(t.conn.neg.cipher == null);

    // Signing: the first of AES-GMAC and AES-CMAC in the client's order,
    // answered in the response's SIGNING context; AES-CMAC without one.
    const Pick = struct { offered: []const u16, alg: conn_mod.SignAlg, answer: ?u16 };
    const picks = [_]Pick{
        .{ .offered = &.{ proto.SigningAlg.aes_gmac, proto.SigningAlg.aes_cmac }, .alg = .gmac, .answer = proto.SigningAlg.aes_gmac },
        .{ .offered = &.{ proto.SigningAlg.hmac_sha256, proto.SigningAlg.aes_cmac, proto.SigningAlg.aes_gmac }, .alg = .cmac, .answer = proto.SigningAlg.aes_cmac },
        .{ .offered = &.{proto.SigningAlg.aes_gmac}, .alg = .gmac, .answer = proto.SigningAlg.aes_gmac },
        .{ .offered = &.{}, .alg = .cmac, .answer = null },
    };
    for (picks) |pk| {
        t.conn.neg = .{};
        t.conn.credits = .{};
        const sreq = try negotiateRequest(gpa, 0, &.{0x0311}, sha512_id, &.{}, pk.offered);
        defer gpa.free(sreq);
        _ = try run(&t, sreq, &out);
        try testing.expectEqual(Status.success, conn_mod.statusAt(&out, 0));
        try testing.expectEqual(pk.alg, t.conn.neg.sign_alg);
        try testing.expectEqual(pk.answer, signingAnswer(out.items()));
    }

    // Other commands before NEGOTIATE end the connection.
    t.conn.neg = .{};
    t.conn.credits = .{};
    var echo: [hdr + 4]u8 = @splat(0);
    conn_mod.testHeader(&echo, .echo, 0, 0, 0);
    try testing.expectError(error.NotNegotiated, run(&t, &echo, &out));
}

test "an SMB1 NEGOTIATE upgrades through the wildcard dialect" {
    const gpa = testing.allocator;
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    t.conn.neg = .{};
    var out = Buf.init(gpa);
    defer out.deinit();
    var smb1: [35 + 11]u8 = @splat(0);
    @memcpy(smb1[0..5], "\xFFSMB\x72");
    wire.put16(&smb1, 33, 11);
    @memcpy(smb1[35..], "\x02SMB 2.???\x00");
    try testing.expect((try conn_mod.handleFrame(t.conn, &smb1, &out)).keep);
    try testing.expectEqual(proto.Dialect.wildcard, wire.get16(out.items(), hdr + 4));
    try testing.expectEqual(@as(u16, 1), wire.get16(out.items(), 14)); // credits
    // A second SMB1 frame is refused; the SMB2 NEGOTIATE uses message ID 1.
    out.clear();
    try testing.expectError(error.Smb1, conn_mod.handleFrame(t.conn, &smb1, &out));
    const req = try negotiateRequest(gpa, 1, &.{0x0311}, sha512_id, &.{}, &.{});
    defer gpa.free(req);
    _ = try run(&t, req, &out);
    try testing.expectEqual(Status.success, conn_mod.statusAt(&out, 0));
    try testing.expectEqual(.smb311, t.conn.neg.dialect);
}

fn treeRequest(gpa: Allocator, msg_id: u64, path: []const u8) ![]u8 {
    var b = Buf.init(gpa);
    errdefer b.deinit();
    try b.zeros(hdr);
    conn_mod.testHeader(b.items(), .tree_connect, msg_id, 0, 0);
    wire.put64(b.items(), 40, 7);
    try b.u16_(9);
    try b.u16_(0);
    try b.u16_(hdr + 8);
    const len_pos = b.len();
    try b.u16_(0);
    const n = try b.utf16(path);
    b.set16(len_pos, @intCast(n));
    return b.list.toOwnedSlice(gpa);
}

/// A SESSION_SETUP request on session `sid` carrying `token`.
fn setupRequest(gpa: Allocator, msg_id: u64, sid: u64, flags: u8, token: []const u8) ![]u8 {
    var b = Buf.init(gpa);
    errdefer b.deinit();
    try b.zeros(hdr);
    conn_mod.testHeader(b.items(), .session_setup, msg_id, 0, 0);
    wire.put64(b.items(), 40, sid);
    try b.u16_(25);
    try b.u8_(flags);
    try b.u8_(proto.SecurityMode.signing_enabled);
    try b.u32_(0); // Capabilities
    try b.u32_(0); // Channel
    try b.u16_(hdr + 24);
    try b.u16_(@intCast(token.len));
    try b.u64_(0); // PreviousSessionId
    try b.bytes(token);
    return b.list.toOwnedSlice(gpa);
}

/// The security buffer of a SESSION_SETUP response.
fn setupToken(resp: []const u8) []const u8 {
    return wire.slice(resp, wire.get16(resp, hdr + 4), wire.get16(resp, hdr + 6)) catch &.{};
}

fn derTlv(b: *Buf, tag: u8, parts: []const []const u8) !void {
    var n: usize = 0;
    for (parts) |p| n += p.len;
    try b.u8_(tag);
    if (n < 0x80) try b.u8_(@intCast(n)) else {
        try b.u8_(0x82);
        try b.u16be(@intCast(n));
    }
    for (parts) |p| try b.bytes(p);
}

/// A client NegTokenInit offering `mech_types` with an optimistic `token`.
fn clientInit(gpa: Allocator, mech_types: []const u8, token: []const u8) ![]u8 {
    var os = Buf.init(gpa);
    defer os.deinit();
    try derTlv(&os, 0x04, &.{token});
    var a0 = Buf.init(gpa);
    defer a0.deinit();
    try derTlv(&a0, 0xa0, &.{mech_types});
    var a2 = Buf.init(gpa);
    defer a2.deinit();
    try derTlv(&a2, 0xa2, &.{os.items()});
    var seq = Buf.init(gpa);
    defer seq.deinit();
    try derTlv(&seq, 0x30, &.{ a0.items(), a2.items() });
    var init_ = Buf.init(gpa);
    defer init_.deinit();
    try derTlv(&init_, 0xa0, &.{seq.items()});
    var oid = Buf.init(gpa);
    defer oid.deinit();
    try derTlv(&oid, 0x06, &.{&spnego.oid_spnego});
    var b = Buf.init(gpa);
    errdefer b.deinit();
    try derTlv(&b, 0x60, &.{ oid.items(), init_.items() });
    return b.list.toOwnedSlice(gpa);
}

const client_flags = ntlm.Flag.unicode | ntlm.Flag.ntlm | ntlm.Flag.extended_session_security |
    ntlm.Flag.key_exch | ntlm.Flag.sign | ntlm.Flag.n128;

fn ntlmNegotiate() [32]u8 {
    var m: [32]u8 = @splat(0);
    @memcpy(m[0..8], "NTLMSSP\x00");
    wire.put32(&m, 8, 1);
    wire.put32(&m, 12, client_flags);
    return m;
}

/// An NTLMv2 AUTHENTICATE answering `chal`, or an anonymous one when
/// `password` is null. `key` gets the exported session key.
fn ntlmAuthenticate(gpa: Allocator, chal: []const u8, user: []const u8, password: ?[]const u8, key: *[16]u8) ![]u8 {
    const HmacMd5 = std.crypto.auth.hmac.HmacMd5;
    var dom = Buf.init(gpa);
    defer dom.deinit();
    var usr = Buf.init(gpa);
    defer usr.deinit();
    _ = try usr.utf16(user);
    var nt = Buf.init(gpa);
    defer nt.deinit();
    var enc: [16]u8 = undefined;
    var enc_s: []const u8 = &.{};
    key.* = @splat(0);
    if (password) |pw| {
        _ = try dom.utf16("WORKGROUP");
        const nth = try crypto.ntHash(gpa, pw);
        const up = try wire.upperUtf16(gpa, user);
        defer gpa.free(up);
        var owf: [16]u8 = undefined;
        var h = HmacMd5.init(&nth);
        h.update(up);
        h.update(dom.items());
        h.final(&owf);
        const ti = try wire.slice(chal, wire.get32(chal, 44), wire.get16(chal, 40));
        var blob = Buf.init(gpa);
        defer blob.deinit();
        try blob.bytes(&.{ 1, 1, 0, 0, 0, 0, 0, 0 });
        try blob.u64_(0);
        try blob.bytes(&@as([8]u8, @splat(0xaa)));
        try blob.u32_(0);
        try blob.bytes(ti);
        try blob.u32_(0);
        var proof: [16]u8 = undefined;
        var h2 = HmacMd5.init(&owf);
        h2.update(chal[24..32]);
        h2.update(blob.items());
        h2.final(&proof);
        try nt.bytes(&proof);
        try nt.bytes(blob.items());
        var base: [16]u8 = undefined;
        HmacMd5.create(&base, &proof, &owf);
        key.* = @splat(0x42);
        enc = key.*;
        var rc = crypto.Rc4.init(&base);
        rc.apply(&enc);
        enc_s = &enc;
    }
    var m = Buf.init(gpa);
    errdefer m.deinit();
    try m.bytes("NTLMSSP\x00");
    try m.u32_(3);
    const parts = [_][]const u8{ &.{}, nt.items(), dom.items(), usr.items(), &.{}, enc_s };
    var off: u32 = 64;
    for (parts) |p| {
        try m.u16_(@intCast(p.len));
        try m.u16_(@intCast(p.len));
        try m.u32_(off);
        off += @intCast(p.len);
    }
    try m.u32_(client_flags);
    for (parts) |p| try m.bytes(p);
    return m.list.toOwnedSlice(gpa);
}

/// Run both legs for `user` through SPNEGO, starting at message ID `id`.
/// Returns the final status; `out` holds the final response.
fn logon(t: *TestConn, id: u64, user: []const u8, password: ?[]const u8, out: *Buf) !u32 {
    return logonVia(t, id, user, password, out);
}

/// A client on a socket of a server's own connection: each request goes out
/// as a frame, and its answer comes back into `out`.
const Wire = struct {
    w: *std.Io.Writer,
    r: *std.Io.Reader,

    fn send(x: Wire, msg: []const u8) !void {
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, @intCast(msg.len), .big);
        try x.w.writeAll(&len);
        try x.w.writeAll(msg);
        try x.w.flush();
    }

    fn exchange(x: Wire, req: []const u8, out: *Buf) !void {
        try x.send(req);
        out.clear();
        const n = std.mem.readInt(u32, try x.r.takeArray(4), .big);
        try out.bytes(try x.r.take(n));
    }
};

/// `logon` through `link`: a `*TestConn`, or a `Wire`.
fn logonVia(link: anytype, id: u64, user: []const u8, password: ?[]const u8, out: *Buf) !u32 {
    const gpa = testing.allocator;
    const mech_types = try spnego.mechTypesNtlm(gpa);
    defer gpa.free(mech_types);
    const neg = ntlmNegotiate();
    const init_tok = try clientInit(gpa, mech_types, &neg);
    defer gpa.free(init_tok);
    const r1 = try setupRequest(gpa, id, 0, 0, init_tok);
    defer gpa.free(r1);
    try exchange(link, r1, out);
    if (conn_mod.statusAt(out, 0) != Status.more_processing_required) return conn_mod.statusAt(out, 0);
    const sid = wire.get64(out.items(), 40);
    const chal = try gpa.dupe(u8, (try spnego.parseClientToken(setupToken(out.items()))).mech_token);
    defer gpa.free(chal);
    var key: [16]u8 = undefined;
    const auth = try ntlmAuthenticate(gpa, chal, user, password, &key);
    defer gpa.free(auth);
    const ar: ntlm.AuthResult = .{ .user = &.{}, .domain = &.{}, .workstation = &.{}, .anonymous = false, .session_key = key, .flags = client_flags };
    const mic = ar.mic(.client_to_server, mech_types);
    const tok = try spnego.negTokenResp(gpa, .accept_incomplete, false, auth, &mic);
    defer gpa.free(tok);
    const r2 = try setupRequest(gpa, id + 1, sid, 0, tok);
    defer gpa.free(r2);
    try exchange(link, r2, out);
    return conn_mod.statusAt(out, 0);
}

fn exchange(link: anytype, req: []const u8, out: *Buf) !void {
    if (@TypeOf(link) == Wire) return link.exchange(req, out);
    _ = try run(link, req, out);
}

test "SESSION_SETUP: NTLMv2 through SPNEGO, keys, MICs, and the signed response" {
    const gpa = testing.allocator;
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    t.conn.neg.signing_required = true;
    try t.host.putUser("hal", "daisy");
    var out = Buf.init(gpa);
    defer out.deinit();
    const mech_types = try spnego.mechTypesNtlm(gpa);
    defer gpa.free(mech_types);
    var preauth = t.conn.neg.preauth;

    // Leg 1: NegTokenInit with the NTLM NEGOTIATE.
    const neg = ntlmNegotiate();
    const init_tok = try clientInit(gpa, mech_types, &neg);
    defer gpa.free(init_tok);
    const r1 = try setupRequest(gpa, 0, 0, 0, init_tok);
    defer gpa.free(r1);
    _ = try run(&t, r1, &out);
    try testing.expectEqual(Status.more_processing_required, conn_mod.statusAt(&out, 0));
    const sid = wire.get64(out.items(), 40);
    try testing.expect(sid != 0);
    try testing.expect(wire.get32(out.items(), 16) & proto.Flags.signed == 0);
    crypto.preauthExtend(&preauth, r1);
    crypto.preauthExtend(&preauth, out.items());
    const chal = try gpa.dupe(u8, (try spnego.parseClientToken(setupToken(out.items()))).mech_token);
    defer gpa.free(chal);
    try testing.expectEqual(@as(u32, 2), wire.get32(chal, 8));

    // Leg 2: AUTHENTICATE with a mechListMIC.
    var key: [16]u8 = undefined;
    const auth = try ntlmAuthenticate(gpa, chal, "hal", "daisy", &key);
    defer gpa.free(auth);
    const ar: ntlm.AuthResult = .{ .user = &.{}, .domain = &.{}, .workstation = &.{}, .anonymous = false, .session_key = key, .flags = client_flags };
    const mic = ar.mic(.client_to_server, mech_types);
    const tok = try spnego.negTokenResp(gpa, .accept_incomplete, false, auth, &mic);
    defer gpa.free(tok);
    const r2 = try setupRequest(gpa, 1, sid, 0, tok);
    defer gpa.free(r2);
    _ = try run(&t, r2, &out);
    try testing.expectEqual(Status.success, conn_mod.statusAt(&out, 0));
    crypto.preauthExtend(&preauth, r2);

    // The keys come from the session key and the preauth hash, and the final
    // response is signed and carries the server's MIC.
    const o = out.items();
    const sk = crypto.kdf(&key, "SMBSigningKey\x00", &preauth);
    try testing.expectEqual(@as(u16, 0), wire.get16(o, hdr + 2));
    try testing.expect(wire.get32(o, 16) & proto.Flags.signed != 0);
    try testing.expectEqualSlices(u8, &crypto.cmacSigZeroed(&sk, o), o[48..64]);
    const fin = try spnego.parseClientToken(setupToken(o));
    try testing.expectEqualSlices(u8, &ar.mic(.server_to_client, mech_types), fin.mech_list_mic);
    const s = t.conn.sessions.get(sid).?;
    try testing.expect(s.state == .valid and s.protect == .sign and s.auth == null);
    try testing.expectEqualStrings("hal", s.user);
    try testing.expectEqualSlices(u8, &sk, &s.signing_key);
    try testing.expectEqualSlices(u8, &crypto.kdf(&key, "SMBC2SCipherKey\x00", &preauth), &s.dec_key);
    try testing.expectEqualSlices(u8, &crypto.kdf(&key, "SMBS2CCipherKey\x00", &preauth), &s.enc_key);
    // The activity row keeps the digest of the hash it signed in with, so a
    // password change can find it.
    const row = t.srv.watch.values()[0].items[0].row.session;
    try testing.expectEqualSlices(u8, &t.srv.hashDigest(&t.host.users.items[0].nt), &row.digest);

    // A signed TREE_CONNECT on the new session succeeds; reauthentication
    // is refused.
    const tree = try treeRequest(gpa, 2, "\\\\hal9000\\IPC$");
    defer gpa.free(tree);
    wire.put64(tree, 40, sid);
    conn_mod.signMessage(tree, .{ .key = sk, .alg = .cmac });
    _ = try run(&t, tree, &out);
    try testing.expectEqual(Status.success, conn_mod.statusAt(&out, 0));
    const again = try setupRequest(gpa, 3, sid, 0, tok);
    defer gpa.free(again);
    _ = try run(&t, again, &out);
    try testing.expectEqual(Status.request_not_accepted, conn_mod.statusAt(&out, 0));
}

test "a signed request gets a signed reply on a session that does not sign" {
    const gpa = testing.allocator;
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    try t.host.putUser("hal", "daisy");
    var out = Buf.init(gpa);
    defer out.deinit();
    try testing.expectEqual(Status.success, try logon(&t, 0, "hal", "daisy", &out));
    const sid = wire.get64(out.items(), 40);
    const s = t.conn.sessions.get(sid).?;
    try testing.expectEqual(.none, s.protect);
    const sk = s.signing_key;

    // Unsigned request, unsigned reply.
    const plain = try treeRequest(gpa, 2, "\\\\hal9000\\IPC$");
    defer gpa.free(plain);
    wire.put64(plain, 40, sid);
    _ = try run(&t, plain, &out);
    try testing.expectEqual(Status.success, conn_mod.statusAt(&out, 0));
    try testing.expect(wire.get32(out.items(), 16) & proto.Flags.signed == 0);

    // Signed request, signed reply.
    const signed = try treeRequest(gpa, 3, "\\\\hal9000\\IPC$");
    defer gpa.free(signed);
    wire.put64(signed, 40, sid);
    conn_mod.signMessage(signed, .{ .key = sk, .alg = .cmac });
    _ = try run(&t, signed, &out);
    try testing.expectEqual(Status.success, conn_mod.statusAt(&out, 0));
    try testing.expect(wire.get32(out.items(), 16) & proto.Flags.signed != 0);
    try testing.expectEqualSlices(u8, &crypto.cmacSigZeroed(&sk, out.items()), out.items()[48..64]);

    // A signed LOGOFF is answered signed although the session is gone.
    var off: [hdr + 4]u8 = @splat(0);
    conn_mod.testHeader(&off, .logoff, 4, 0, 0);
    wire.put64(&off, 40, sid);
    wire.put16(&off, hdr, 4);
    conn_mod.signMessage(&off, .{ .key = sk, .alg = .cmac });
    _ = try run(&t, &off, &out);
    try testing.expectEqual(Status.success, conn_mod.statusAt(&out, 0));
    try testing.expect(wire.get32(out.items(), 16) & proto.Flags.signed != 0);
    try testing.expectEqualSlices(u8, &crypto.cmacSigZeroed(&sk, out.items()), out.items()[48..64]);
    try testing.expect(t.conn.sessions.get(sid) == null);
}

test "SESSION_SETUP: failures, anonymous logons, and policy" {
    const gpa = testing.allocator;
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    try t.host.putUser("hal", "daisy");
    var out = Buf.init(gpa);
    defer out.deinit();

    // A wrong password and a user without an SMB password (the host has
    // no hash for art) fail alike, and leave no session.
    try testing.expectEqual(Status.logon_failure, try logon(&t, 0, "hal", "dave", &out));
    try testing.expectEqual(Status.logon_failure, try logon(&t, 2, "art", "x", &out));
    try testing.expectEqual(Status.logon_failure, try logon(&t, 4, "skynet", "x", &out));
    try testing.expectEqual(@as(u32, 0), t.conn.sessions.count());
    try testing.expectEqual(@as(u64, 3), t.srv.stats.logon_failures.load(.monotonic));

    // Encryption required, but no cipher was negotiated: refused before
    // the proof, so a right password and a wrong one are answered alike.
    t.srv.cfg.encrypt = true;
    try testing.expectEqual(Status.access_denied, try logon(&t, 6, "hal", "daisy", &out));
    try testing.expectEqual(Status.access_denied, try logon(&t, 8, "hal", "dave", &out));
    try testing.expectEqual(@as(u64, 3), t.srv.stats.logon_failures.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), t.conn.sessions.count());
    // With a cipher, the session encrypts.
    t.conn.neg.cipher = .aes128_gcm;
    try testing.expectEqual(Status.success, try logon(&t, 10, "hal", "daisy", &out));
    try testing.expectEqual(proto.SessionFlags.encrypt_data, wire.get16(out.items(), hdr + 2));
    try testing.expect(t.conn.sessions.get(wire.get64(out.items(), 40)).?.protect == .seal);
    t.srv.cfg.encrypt = false;

    // Raw NTLMSSP, anonymous: a null session with an unsigned response.
    var id: u64 = 12;
    const neg = ntlmNegotiate();
    const r1 = try setupRequest(gpa, id, 0, 0, &neg);
    defer gpa.free(r1);
    _ = try run(&t, r1, &out);
    try testing.expectEqual(Status.more_processing_required, conn_mod.statusAt(&out, 0));
    const sid = wire.get64(out.items(), 40);
    const chal = try gpa.dupe(u8, setupToken(out.items()));
    defer gpa.free(chal);
    var key: [16]u8 = undefined;
    const auth = try ntlmAuthenticate(gpa, chal, "", null, &key);
    defer gpa.free(auth);
    const r2 = try setupRequest(gpa, id + 1, sid, 0, auth);
    defer gpa.free(r2);
    _ = try run(&t, r2, &out);
    try testing.expectEqual(Status.success, conn_mod.statusAt(&out, 0));
    try testing.expectEqual(proto.SessionFlags.is_null, wire.get16(out.items(), hdr + 2));
    try testing.expect(wire.get32(out.items(), 16) & proto.Flags.signed == 0);
    try testing.expect(t.conn.sessions.get(sid).?.anonymous);
    id += 2;

    // An empty token gets the server's NegTokenInit.
    const empty = try setupRequest(gpa, id, 0, 0, &.{});
    defer gpa.free(empty);
    _ = try run(&t, empty, &out);
    id += 1;
    try testing.expectEqual(Status.more_processing_required, conn_mod.statusAt(&out, 0));
    try testing.expect((try spnego.parseClientToken(setupToken(out.items()))).offers_ntlm);

    // Binding, an unknown session, and an AUTHENTICATE out of turn.
    const bind = try setupRequest(gpa, id, 0, proto.SetupFlags.binding, &neg);
    defer gpa.free(bind);
    _ = try run(&t, bind, &out);
    id += 1;
    try testing.expectEqual(Status.request_not_accepted, conn_mod.statusAt(&out, 0));
    const unknown = try setupRequest(gpa, id, 999999, 0, &neg);
    defer gpa.free(unknown);
    _ = try run(&t, unknown, &out);
    id += 1;
    try testing.expectEqual(Status.user_session_deleted, conn_mod.statusAt(&out, 0));
    const early = try setupRequest(gpa, id, 0, 0, auth);
    defer gpa.free(early);
    _ = try run(&t, early, &out);
    id += 1;
    try testing.expectEqual(Status.logon_failure, conn_mod.statusAt(&out, 0));
}

test "a nested share's root follows no link inside another share" {
    const gpa = testing.allocator;
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    // By name: on Linux the test directory is an O_PATH descriptor,
    // which glibc's fchmod refuses (EBADF).
    try tmp.dir.setFilePermissions(testing.io, ".", .fromMode(0o755), .{});
    try tmp.dir.createDirPath(testing.io, "data/real");
    try tmp.dir.createDir(testing.io, "out", .default_dir);
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = buf[0..try tmp.dir.realPath(testing.io, &buf)];
    var pb: [3][std.fs.max_path_bytes]u8 = undefined;
    const data = try std.fmt.bufPrint(&pb[0], "{s}/data", .{dir});
    const nested = try std.fmt.bufPrint(&pb[1], "{s}/data/pub", .{dir});
    const real = try std.fmt.bufPrint(&pb[2], "{s}/data/real", .{dir});
    try t.host.putShare(.{ .name = "data", .path = data });
    try t.host.putShare(.{ .name = "pub", .path = nested });
    try t.host.putShare(.{ .name = "real", .path = real });
    _ = try t.addSession();
    t.conn.credits.high = 64;
    var out = Buf.init(gpa);
    defer out.deinit();
    // A link a client of `data` could have moved there, though this
    // process (the server's user) owns the directory: refused.
    try tmp.dir.symLink(testing.io, "../out", "data/pub", .{ .is_directory = true });
    const req = try treeRequest(gpa, 0, "\\\\hal9000\\pub");
    defer gpa.free(req);
    _ = try run(&t, req, &out);
    try testing.expectEqual(Status.bad_network_name, conn_mod.statusAt(&out, 0));
    // A nested share reached without a link, and the outer one, are fine.
    for ([_][]const u8{ "\\\\hal9000\\real", "\\\\hal9000\\data" }, 1..) |path, id| {
        const ok = try treeRequest(gpa, id, path);
        defer gpa.free(ok);
        _ = try run(&t, ok, &out);
        try testing.expectEqual(Status.success, conn_mod.statusAt(&out, 0));
    }
}

test "TREE_CONNECT: shares, IPC$, read-only, and anonymous sessions" {
    const gpa = testing.allocator;
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = buf[0..try tmp.dir.realPath(testing.io, &buf)];
    try t.host.putShare(.{ .name = "Data", .path = dir });
    try t.host.putShare(.{ .name = "pub", .path = dir, .read_only = true, .guest_ok = true });
    try t.host.putShare(.{ .name = "gone", .path = "/nonexistent/skynet" });
    // A share whose directory became a file (its resolved path was leaked).
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "file", .data = "x" });
    var fbuf: [std.fs.max_path_bytes]u8 = undefined;
    const file = try std.fmt.bufPrint(&fbuf, "{s}/file", .{dir});
    try t.host.putShare(.{ .name = "file", .path = file });
    const s = try t.addSession();
    t.conn.credits.high = 64;
    var out = Buf.init(gpa);
    defer out.deinit();
    var id: u64 = 0;

    const Case = struct { path: []const u8, status: u32, access: u32 = 0, kind: u8 = 0 };
    const cases = [_]Case{
        .{ .path = "\\\\hal9000\\data", .status = Status.success, .access = proto.Access.file_all, .kind = proto.ShareType.disk },
        .{ .path = "\\\\hal9000\\PUB", .status = Status.success, .access = proto.Access.read_only_max, .kind = proto.ShareType.disk },
        .{ .path = "\\\\hal9000\\ipc$", .status = Status.success, .access = proto.Access.read_only_max, .kind = proto.ShareType.pipe },
        .{ .path = "\\\\hal9000\\nope", .status = Status.bad_network_name },
        .{ .path = "\\\\hal9000\\gone", .status = Status.bad_network_name },
        .{ .path = "\\\\hal9000\\file", .status = Status.bad_network_name },
        .{ .path = "data", .status = Status.bad_network_name },
    };
    for (cases) |cs| {
        const req = try treeRequest(gpa, id, cs.path);
        defer gpa.free(req);
        id += 1;
        _ = try run(&t, req, &out);
        const r = out.items();
        try testing.expectEqual(cs.status, conn_mod.statusAt(&out, 0));
        if (cs.status != Status.success) continue;
        try testing.expectEqual(cs.kind, r[hdr + 2]);
        try testing.expectEqual(cs.access, wire.get32(r, hdr + 12));
        const tree = s.trees.get(wire.get32(r, 36)).?;
        try testing.expectEqual(cs.kind == proto.ShareType.pipe, tree.ipc);
    }
    // 1 plus the existing IPC$ tree from addSession.
    try testing.expectEqual(@as(u32, 4), s.trees.count());

    // Anonymous: IPC$ always; shares only when signing is optional and the
    // share allows guests.
    s.anonymous = true;
    t.conn.neg.signing_required = true;
    const anon = [_]Case{
        .{ .path = "\\\\hal9000\\IPC$", .status = Status.success },
        .{ .path = "\\\\hal9000\\pub", .status = Status.access_denied },
    };
    for (anon) |cs| {
        const req = try treeRequest(gpa, id, cs.path);
        defer gpa.free(req);
        id += 1;
        _ = try run(&t, req, &out);
        try testing.expectEqual(cs.status, conn_mod.statusAt(&out, 0));
    }
    t.conn.neg.signing_required = false;
    for ([_]Case{
        .{ .path = "\\\\hal9000\\pub", .status = Status.success },
        .{ .path = "\\\\hal9000\\data", .status = Status.access_denied },
    }) |cs| {
        const req = try treeRequest(gpa, id, cs.path);
        defer gpa.free(req);
        id += 1;
        _ = try run(&t, req, &out);
        try testing.expectEqual(cs.status, conn_mod.statusAt(&out, 0));
    }
}

test "requiring signing shuts guests out of connections that negotiated without it" {
    const gpa = testing.allocator;
    const io = testing.io;
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = buf[0..try tmp.dir.realPath(io, &buf)];
    try t.host.putShare(.{ .name = "pub", .path = dir, .read_only = true, .guest_ok = true });
    // A real socket, so the drop can be seen.
    const addr: std.Io.net.IpAddress = try .parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    const client = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    t.conn.stream = try listener.accept(io);
    defer t.conn.stream.close(io);
    try t.srv.conns.append(gpa, t.conn);
    defer t.srv.removeConn(t.conn);
    var out = Buf.init(gpa);
    defer out.deinit();

    // NEGOTIATE while signing is optional, then an anonymous logon.
    t.conn.neg = .{};
    const neg = try negotiateRequest(gpa, 0, &.{0x0311}, sha512_id, &.{}, &.{});
    defer gpa.free(neg);
    _ = try run(&t, neg, &out);
    try testing.expectEqual(Status.success, conn_mod.statusAt(&out, 0));
    try testing.expect(!t.conn.neg.signing_required);
    t.conn.credits.high = 64;
    try testing.expectEqual(Status.success, try logon(&t, 1, "", null, &out));
    const sid = wire.get64(out.items(), 40);

    // The setting tightens: the connection is stale, and dropped.
    try testing.expectEqual(@as(usize, 1), try t.srv.setConfig(.{ .server_name = "", .workgroup = "", .signing_required = true }));
    const stale = try t.srv.staleOnSettings(gpa, true, false);
    defer gpa.free(stale);
    try testing.expectEqualSlices(u64, &.{t.conn.id}, stale);
    var rbuf: [1]u8 = undefined;
    var r = client.reader(io, &rbuf);
    try testing.expectError(error.EndOfStream, r.interface.takeByte());

    // A request already in flight is refused a guest share all the same.
    const req = try treeRequest(gpa, 3, "\\\\hal9000\\pub");
    defer gpa.free(req);
    wire.put64(req, 40, sid);
    _ = try run(&t, req, &out);
    try testing.expectEqual(Status.access_denied, conn_mod.statusAt(&out, 0));

    // A setting that tightens reports running out of memory finding whom to
    // drop: the name, the workgroup, then the list of connections.
    _ = try t.srv.setConfig(.{ .server_name = "", .workgroup = "", .signing_required = false });
    var failing: std.testing.FailingAllocator = .init(gpa, .{ .fail_index = 2 });
    t.srv.gpa = failing.allocator();
    defer t.srv.gpa = gpa;
    try testing.expectError(error.OutOfMemory, t.srv.setConfig(.{ .server_name = "hal9000", .signing_required = true }));
}

test "tightened settings drop signed-in clients of a running server" {
    const gpa = testing.allocator;
    const io = testing.io;
    var th: host_mod.TestHost = .{ .gpa = gpa };
    defer th.deinit();
    try th.putUser("hal", "daisy");
    const Server = @import("server.zig").Server;
    var srv: Server = try .init(gpa, io, th.host(), .{ .server_name = "hal9000", .signing_required = false });
    defer srv.deinit();
    const addr: std.Io.net.IpAddress = try .parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    try srv.start(&listener);
    defer {
        srv.stop();
        srv.wait() catch {};
    }
    const T = struct {
        /// A client that negotiated (signing optional) and signed in as hal.
        fn signIn(i: std.Io, l: *std.Io.net.Server, out: *Buf, rb: []u8, wb: []u8) !struct { std.Io.net.Stream, std.Io.net.Stream.Reader } {
            const stream = try l.socket.address.connect(i, .{ .mode = .stream });
            errdefer stream.close(i);
            var r = stream.reader(i, rb);
            var w = stream.writer(i, wb);
            const link: Wire = .{ .w = &w.interface, .r = &r.interface };
            const neg = try negotiateRequest(testing.allocator, 0, &.{0x0311}, sha512_id, &.{proto.Cipher.aes128_gcm}, &.{});
            defer testing.allocator.free(neg);
            try link.exchange(neg, out);
            try testing.expectEqual(Status.success, conn_mod.statusAt(out, 0));
            try testing.expectEqual(Status.success, try logonVia(link, 1, "hal", "daisy", out));
            return .{ stream, r };
        }
        /// The client sees its connection end, and the server forgets it.
        fn dropped(r: *std.Io.net.Stream.Reader, s: *Server) !void {
            try testing.expectError(error.EndOfStream, r.interface.takeByte());
            for (0..1000) |_| {
                if (s.countersNow().connections_now == 0) return;
                try testing.io.sleep(.fromMilliseconds(2), .awake);
            }
            return error.TestUnexpectedResult;
        }
    };
    var out = Buf.init(gpa);
    defer out.deinit();
    var rb: [64 * 1024]u8 = undefined;
    var wb: [4096]u8 = undefined;

    // Requiring encryption drops every client with a session.
    const a, var ra = try T.signIn(io, &listener, &out, &rb, &wb);
    defer a.close(io);
    try testing.expectEqual(@as(usize, 1), try srv.setConfig(.{ .server_name = "hal9000", .signing_required = false, .encrypt = true }));
    try T.dropped(&ra, &srv);

    // Requiring signing drops a client that negotiated while it was
    // optional, signed in or not.
    try testing.expectEqual(@as(usize, 0), try srv.setConfig(.{ .server_name = "hal9000", .signing_required = false }));
    const b, var rb2 = try T.signIn(io, &listener, &out, &rb, &wb);
    defer b.close(io);
    try testing.expectEqual(@as(usize, 1), try srv.setConfig(.{ .server_name = "hal9000", .signing_required = true }));
    try T.dropped(&rb2, &srv);
    // Nothing tighter: nobody to drop.
    try testing.expectEqual(@as(usize, 0), try srv.setConfig(.{ .server_name = "hal9000", .signing_required = true }));
}

test "a client that only echoes is dropped at its sign-in deadline" {
    const gpa = testing.allocator;
    const io = testing.io;
    var th: host_mod.TestHost = .{ .gpa = gpa };
    defer th.deinit();
    var srv: @import("server.zig").Server = try .init(gpa, io, th.host(), .{ .server_name = "hal9000" });
    defer srv.deinit();
    // Each frame comes well within `io_timeout`; only the deadline drops it.
    srv.signin_timeout = .{ .raw = .fromMilliseconds(300), .clock = .awake };
    const addr: std.Io.net.IpAddress = try .parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    const client = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    const start: std.Io.Clock.Timestamp = .now(io, .awake);
    try srv.adopt(try listener.accept(io));
    defer {
        srv.stop();
        srv.wait() catch {};
    }

    var wbuf: [256]u8 = undefined;
    var w = client.writer(io, &wbuf);
    var rbuf: [1024]u8 = undefined;
    var r = client.reader(io, &rbuf);
    const T = struct {
        fn send(wr: *std.Io.Writer, msg: []const u8) !void {
            var len: [4]u8 = undefined;
            std.mem.writeInt(u32, &len, @intCast(msg.len), .big);
            try wr.writeAll(&len);
            try wr.writeAll(msg);
            try wr.flush();
        }
        fn recv(rd: *std.Io.Reader) !void {
            const n = std.mem.readInt(u32, try rd.takeArray(4), .big);
            try rd.discardAll(n);
        }
    };
    const neg = try negotiateRequest(gpa, 0, &.{0x0311}, sha512_id, &.{}, &.{});
    defer gpa.free(neg);
    try T.send(&w.interface, neg);
    try T.recv(&r.interface);
    var echo: [hdr + 4]u8 = undefined;
    var id: u64 = 1;
    // Without a deadline the echoes would go on; give up after 5 s.
    const dropped = while (id < 250) : (id += 1) {
        conn_mod.testHeader(&echo, .echo, id, 0, 0);
        wire.put16(&echo, hdr, 4);
        wire.put16(&echo, hdr + 2, 0);
        T.send(&w.interface, &echo) catch break true;
        T.recv(&r.interface) catch break true;
        try io.sleep(.fromMilliseconds(20), .awake);
    } else false;
    try testing.expect(dropped);
    // Dropped at the deadline, not sooner, after answering an echo (how
    // many fit depends on the machine's timers; `io_timeout`, a minute,
    // can't be what dropped it).
    const took = start.untilNow(io).raw.toMilliseconds();
    try testing.expect(took >= 250);
    try testing.expect(id > 1);
}

test "a password changed during a logon refuses the session the old one signed in" {
    const gpa = testing.allocator;
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    try t.host.putUser("hal", "daisy");
    // A host whose first lookup returns the old hash and, at that moment,
    // changes the password and tells the server, as `serve` does: the
    // reconcile's scan comes before the logon's row is added.
    const Racing = struct {
        th: *host_mod.TestHost,
        srv: *@import("server.zig").Server,
        raced: bool = false,
        dropped: usize = 0,

        fn ntHash(ctx: ?*anyopaque, name: []const u8) host_mod.Error!?[16]u8 {
            const r: *@This() = @ptrCast(@alignCast(ctx.?));
            const old = try r.th.host().ntHash(name);
            if (!r.raced) {
                r.raced = true;
                r.th.users.items[0].nt = crypto.ntHash(testing.allocator, "open the pod bay doors") catch return error.OutOfMemory;
                r.dropped = r.srv.reconcileUser(name) catch return error.HostFailed;
            }
            return old;
        }
        fn listShares(ctx: ?*anyopaque, a: Allocator) host_mod.Error![]host_mod.Share {
            const r: *@This() = @ptrCast(@alignCast(ctx.?));
            return r.th.host().listShares(a);
        }
        fn log(_: ?*anyopaque, _: host_mod.Level, _: u64, _: host_mod.EventKind, _: []const u8) void {}
    };
    var racing: Racing = .{ .th = &t.host, .srv = &t.srv };
    t.srv.host = .{ .ctx = &racing, .vtable = &.{ .listShares = Racing.listShares, .ntHash = Racing.ntHash, .log = Racing.log } };
    var out = Buf.init(gpa);
    defer out.deinit();
    try testing.expectEqual(Status.logon_failure, try logon(&t, 0, "hal", "daisy", &out));
    try testing.expect(racing.raced);
    // The reconcile found nobody to drop; the logon itself gave up.
    try testing.expectEqual(@as(usize, 0), racing.dropped);
    try testing.expectEqual(@as(u32, 0), t.conn.sessions.count());
    try testing.expectEqual(@as(usize, 0), t.srv.watchRows());
    // The new password signs in.
    try testing.expectEqual(Status.success, try logon(&t, 2, "hal", "open the pod bay doors", &out));
}

test "a logon whose slot is past the sign-in deadline goes unchecked and unanswered" {
    const gpa = testing.allocator;
    const io = testing.io;
    var th: host_mod.TestHost = .{ .gpa = gpa };
    defer th.deinit();
    try th.putUser("hal", "daisy");
    var srv: @import("server.zig").Server = try .init(gpa, io, th.host(), .{ .server_name = "hal9000", .signing_required = false });
    defer srv.deinit();
    // Its slot would come in 5 s; the deadline comes first, so the proof
    // isn't checked: even the right password gets no answer.
    srv.signin_timeout = .{ .raw = .fromMilliseconds(500), .clock = .awake };
    srv.logon_delay = .fromSeconds(5);
    const addr: std.Io.net.IpAddress = try .parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    const client = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    const start: std.Io.Clock.Timestamp = .now(io, .awake);
    try srv.adopt(try listener.accept(io));
    defer {
        srv.stop();
        srv.wait() catch {};
    }
    var rb: [64 * 1024]u8 = undefined;
    var wb: [4096]u8 = undefined;
    var r = client.reader(io, &rb);
    var w = client.writer(io, &wb);
    const link: Wire = .{ .w = &w.interface, .r = &r.interface };
    var out = Buf.init(gpa);
    defer out.deinit();
    const neg = try negotiateRequest(gpa, 0, &.{0x0311}, sha512_id, &.{}, &.{});
    defer gpa.free(neg);
    try link.exchange(neg, &out);
    try testing.expectError(error.EndOfStream, logonVia(link, 1, "hal", "daisy", &out));
    const took = start.untilNow(io).raw.toMilliseconds();
    try testing.expect(took >= 400 and took < 3000);
}

test "a right password whose mechListMIC fails waits for its slot, as a wrong one does" {
    const gpa = testing.allocator;
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    try t.host.putUser("hal", "daisy");
    t.srv.logon_delay = .fromMilliseconds(300);
    var out = Buf.init(gpa);
    defer out.deinit();
    const mech_types = try spnego.mechTypesNtlm(gpa);
    defer gpa.free(mech_types);
    const neg = ntlmNegotiate();
    const init_tok = try clientInit(gpa, mech_types, &neg);
    defer gpa.free(init_tok);
    const r1 = try setupRequest(gpa, 0, 0, 0, init_tok);
    defer gpa.free(r1);
    _ = try run(&t, r1, &out);
    const sid = wire.get64(out.items(), 40);
    const chal = try gpa.dupe(u8, (try spnego.parseClientToken(setupToken(out.items()))).mech_token);
    defer gpa.free(chal);
    var key: [16]u8 = undefined;
    const auth = try ntlmAuthenticate(gpa, chal, "hal", "daisy", &key);
    defer gpa.free(auth);
    // The proof is right; the MIC isn't.
    const bad: [16]u8 = @splat(0x5a);
    const tok = try spnego.negTokenResp(gpa, .accept_incomplete, false, auth, &bad);
    defer gpa.free(tok);
    const r2 = try setupRequest(gpa, 1, sid, 0, tok);
    defer gpa.free(r2);
    const start: std.Io.Clock.Timestamp = .now(testing.io, .awake);
    _ = try run(&t, r2, &out);
    const took = start.untilNow(testing.io).raw.toMilliseconds();
    try testing.expectEqual(Status.logon_failure, conn_mod.statusAt(&out, 0));
    try testing.expect(took >= 250);
}

test "a refusal once the proof is checked waits for its slot" {
    const gpa = testing.allocator;
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    t.srv.logon_delay = .fromMilliseconds(300);
    t.srv.cfg.encrypt = true;
    t.conn.neg.cipher = .aes128_gcm;
    var out = Buf.init(gpa);
    defer out.deinit();
    // An anonymous logon, refused as encryption is required.
    const start: std.Io.Clock.Timestamp = .now(testing.io, .awake);
    try testing.expectEqual(Status.access_denied, try logon(&t, 0, "", null, &out));
    try testing.expect(start.untilNow(testing.io).raw.toMilliseconds() >= 250);
}

test "a session is refused if encryption became required since its logon began" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    t.srv.cfg.encrypt = true;
    try testing.expectError(error.EncryptionRequired, t.srv.admitSession(t.conn.id, 7, "hal", @splat(0), false));
    try t.srv.admitSession(t.conn.id, 8, "hal", @splat(0), true);
    try testing.expectEqual(@as(usize, 1), t.srv.watchRows());
}

test "fuzz: NEGOTIATE, SESSION_SETUP, and TREE_CONNECT" {
    const gpa = testing.allocator;
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    try t.host.putShare(.{ .name = "data", .path = "/" });

    const neg = try negotiateRequest(gpa, 0, &.{ 0x0300, 0x0311 }, sha512_id, &.{ proto.Cipher.aes128_ccm, proto.Cipher.aes128_gcm }, &.{proto.SigningAlg.aes_cmac});
    defer gpa.free(neg);
    const tree = try treeRequest(gpa, 0, "\\\\hal9000\\data");
    defer gpa.free(tree);
    const ipc = try treeRequest(gpa, 0, "\\\\hal9000\\IPC$");
    defer gpa.free(ipc);
    const mech_types = try spnego.mechTypesNtlm(gpa);
    defer gpa.free(mech_types);
    const ntlm_neg = ntlmNegotiate();
    const init_tok = try clientInit(gpa, mech_types, &ntlm_neg);
    defer gpa.free(init_tok);
    const setup1 = try setupRequest(gpa, 0, 0, 0, init_tok);
    defer gpa.free(setup1);
    const setup_raw = try setupRequest(gpa, 0, 0, 0, &ntlm_neg);
    defer gpa.free(setup_raw);
    const seeds = [_][]const u8{ neg, tree, ipc, setup1, setup_raw };

    try @import("../shared/fuzz.zig").run(&t, struct {
        fn one(tc: *TestConn, in: []const u8) !void {
            _ = try tc.addSession();
            defer tc.dropSessions();
            const s = tc.conn.sessions.get(7).?;
            // Keep the tree table small: drop all but the original IPC$ tree.
            while (s.trees.count() > 1) {
                var it = s.trees.valueIterator();
                const victim = while (it.next()) |x| {
                    if (x.*.id != 3) break x.*;
                } else break;
                conn_mod.disconnectTree(tc.conn, s, victim);
            }
            var out = Buf.init(testing.allocator);
            defer out.deinit();
            // Once on a fresh connection (NEGOTIATE), once negotiated.
            for ([_]conn_mod.Negotiated.Dialect{ .none, .smb311 }) |d| {
                tc.conn.neg = .{ .dialect = d };
                tc.conn.credits = .{ .high = conn_mod.Credits.window };
                out.clear();
                _ = conn_mod.handleFrame(tc.conn, in, &out) catch {};
            }
        }
    }.one, &seeds);
}
