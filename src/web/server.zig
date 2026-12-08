//! The admin web console, `zsmbd web`: a single-page UI plus a small JSON
//! API for shares, users, settings, and live activity. It runs in a process
//! of its own and works as the CLI does: it edits the configuration and
//! users files, then tells a running `serve` through its control socket,
//! which also gives it `serve`'s shares, users, and activity.
//!
//! Security model: each start of the console makes a random sign-in token,
//! which `zsmbd web` prints in a sign-in link, as Jupyter does. The page
//! trades the token for a session token, which it keeps in sessionStorage
//! (per origin, so per port, unlike a cookie) and sends as
//! `Authorization: Bearer TOKEN` on every API request; nothing the browser
//! sends on its own (a cookie) signs a request in. The sign-in token and
//! the sessions end with the process. Every state-changing request must
//! also carry the header `X-Zsmbd: 1`; browsers won't send a custom header
//! cross-origin without a CORS preflight, which this server never
//! approves. Bind to localhost unless you put TLS in front of it.

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const http = std.http;
const Allocator = std.mem.Allocator;
const db_mod = @import("../store/store.zig");
const Db = db_mod.Db;
const auth = @import("../policy/auth.zig");
const timed = @import("../shared/timed.zig");
const accept = @import("../shared/accept.zig");
const crypto = @import("../shared/crypto.zig");
const control = @import("../control/control.zig");

const index_html = @embedFile("index.html");
const session_ttl_ms: i64 = 12 * 60 * 60 * 1000;
const max_body = 64 * 1024;
/// Open console connections; a browser keeps about six per origin, so this
/// leaves room for several tabs and `curl`.
const max_conns = 64;
/// Open console connections from one host (`HostKey`), so one can't hold
/// all `max_conns`: room for a browser's six per origin, two or three
/// times over.
const max_host_conns = 16;

/// The page's one inline script, as the CSP's hash source names it
/// (`'sha256-BASE64'`), so the browser runs that script and no other: an
/// injected `<script>` or `on…` attribute doesn't match. Computed from the
/// embedded page, so it follows every edit.
const script_hash = blk: {
    @setEvalBranchQuota(10_000_000);
    const open_tag = "<script>";
    if (std.mem.count(u8, index_html, "<script") != 1) @compileError("index.html must have exactly one <script> element");
    const start = (std.mem.indexOf(u8, index_html, open_tag) orelse @compileError("index.html's script must open with a bare <script>")) + open_tag.len;
    const end = std.mem.indexOfPos(u8, index_html, start, "</script>").?;
    var digest: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(index_html[start..end], &digest, .{});
    var b64: [std.base64.standard.Encoder.calcSize(digest.len)]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&b64, &digest);
    const out = "'sha256-" ++ b64 ++ "'";
    break :blk out;
};

/// The page's Content-Security-Policy: its own script (by hash) and inline
/// styles, requests to this origin only, and no framing.
const page_csp = "default-src 'none'; script-src " ++ script_hash ++ "; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'";

/// What the activity view shows when no `serve` answers.
const no_activity =
    \\{"connections":[],"events":[],"stats":{},"smb_running":false}
;

/// A sign-in or session token: 32 random bytes as hex.
pub const Token = [64]u8;

/// The host a console connection comes from, as `serve` counts SMB ones: an
/// IPv4 address (in IPv4-mapped form) or an IPv6 /64, so one host's many
/// addresses count once.
const HostKey = [16]u8;

fn hostKey(addr: net.IpAddress) HostKey {
    return switch (addr) {
        .ip4 => |x| (@as([10]u8, @splat(0)) ++ [2]u8{ 0xff, 0xff }) ++ x.bytes,
        .ip6 => |x| if (isMapped(x.bytes)) x.bytes else x.bytes[0..8].* ++ @as([8]u8, @splat(0)),
    };
}

/// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`, RFC 4291 2.5.5.2).
fn isMapped(b: [16]u8) bool {
    return std.mem.allEqual(u8, b[0..10], 0) and b[10] == 0xff and b[11] == 0xff;
}

/// A listening console: its socket, its sign-in token, its accept loop,
/// and its connections' tasks.
const Running = struct {
    server: net.Server,
    addr: net.IpAddress,
    token: Token,
    accepting: Io.Future(void) = undefined,
    conns: Io.Group = .init,
};

/// The body of `PUT /api/shares`.
const ShareIn = struct { name: []const u8, path: []const u8, comment: []const u8 = "", read_only: bool = false, guest_ok: bool = false };

/// 32 bytes from the OS's entropy (no process-held RNG state), as hex.
fn randomToken(io: Io) !Token {
    var raw: [32]u8 = undefined;
    try io.randomSecure(&raw);
    defer std.crypto.secureZero(u8, &raw);
    return std.fmt.bytesToHex(raw, .lower);
}

pub const Admin = struct {
    gpa: Allocator,
    io: Io,
    db: *Db,
    /// The control socket of the `serve` this console manages; null for none.
    control: ?[]const u8 = null,
    mutex: Io.Mutex = .init,
    /// Session token to expiry time (ms), for every signed-in browser.
    sessions: std.StringHashMapUnmanaged(i64) = .empty,
    /// The listening console, null while stopped (guarded by `mutex`).
    running: ?*Running = null,
    /// The console listens on a loopback address, so requests must name it.
    loopback: std.atomic.Value(bool) = .init(false),
    /// A console connection waits this long for a request (idle, on a
    /// kept-alive one); the request's head and body, from its first byte,
    /// must then all arrive within this, so a client trickling bytes can't
    /// hold a connection (a request takes milliseconds); and each write of
    /// the response gives up after this.
    request_timeout: Io.Clock.Duration = .{ .raw = .fromSeconds(30), .clock = .awake },
    /// Open HTTP connections, each a task; at most `max_conns` (guarded by
    /// `mutex`, with `hosts`).
    conns: u32 = 0,
    /// Open HTTP connections by host; at most `max_host_conns` each.
    hosts: std.AutoHashMapUnmanaged(HostKey, u32) = .empty,

    fn nowMs(a: *Admin) i64 {
        return Io.Clock.real.now(a.io).toMilliseconds();
    }

    /// Starts the console on `addr` in tasks of its own. Fails if it is
    /// already running or the address can't be bound.
    pub fn start(a: *Admin, addr: net.IpAddress) !void {
        a.mutex.lockUncancelable(a.io);
        defer a.mutex.unlock(a.io);
        if (a.running != null) return error.AlreadyRunning;
        const r = try a.gpa.create(Running);
        errdefer a.gpa.destroy(r);
        const token = try randomToken(a.io);
        const server = try addr.listen(a.io, .{ .reuse_address = true });
        // The bound address: port 0 becomes a real one.
        r.* = .{ .server = server, .addr = server.socket.address, .token = token };
        errdefer r.server.deinit(a.io);
        // Before the first request can arrive.
        a.loopback.store(isLoopback(r.addr), .release);
        r.accepting = try a.io.concurrent(acceptLoop, .{ a, r });
        a.running = r;
        std.log.info("zsmbd {s}: admin web UI on http://{f}/", .{ @import("build_options").version, r.addr });
        if (!isLoopback(r.addr)) std.log.warn("the web console on {f} is plain HTTP: its sign-in token, session tokens, and passwords cross the network readable; put TLS in front of it or reach it through an SSH tunnel", .{r.addr});
    }

    /// The running console's sign-in link (`http://ADDR/#token=TOKEN`), in
    /// `buf`; null while stopped. The token is in the fragment, which
    /// browsers don't send, so it stays out of request logs and Referer.
    pub fn signInLink(a: *Admin, buf: []u8) ?[]const u8 {
        a.mutex.lockUncancelable(a.io);
        defer a.mutex.unlock(a.io);
        const r = a.running orelse return null;
        return std.fmt.bufPrint(buf, "http://{f}/#token={s}", .{ r.addr, &r.token }) catch null;
    }

    /// Stops the console: no new connections, no sessions, and every
    /// connection ended before it returns. Returns false if it wasn't
    /// running.
    pub fn stop(a: *Admin) bool {
        a.mutex.lockUncancelable(a.io);
        const r = a.running orelse {
            a.mutex.unlock(a.io);
            return false;
        };
        a.running = null;
        a.clearSessionsLocked();
        a.mutex.unlock(a.io);
        // The accept loop first, so no connection starts after the group's
        // cancel.
        r.accepting.cancel(a.io);
        r.conns.cancel(a.io);
        r.server.deinit(a.io);
        a.gpa.destroy(r);
        std.log.info("zsmbd: admin web UI stopped", .{});
        return true;
    }

    /// Stops the console and frees its sessions.
    pub fn deinit(a: *Admin) void {
        _ = a.stop();
        a.clearSessionsLocked();
        a.sessions.deinit(a.gpa);
        a.hosts.deinit(a.gpa);
    }

    fn acceptLoop(a: *Admin, r: *Running) void {
        while (true) {
            const stream = r.server.accept(a.io) catch |e| {
                if (accept.handle(a.io, "admin", e)) continue;
                return;
            };
            if (!a.admit(stream.socket.address)) {
                stream.close(a.io);
                continue;
            }
            r.conns.concurrent(a.io, connMain, .{ a, stream }) catch {
                a.release(stream.socket.address);
                stream.close(a.io);
            };
        }
    }

    /// Counts a connection from `peer`; false, counting nothing, when the
    /// console or that host is at its limit.
    fn admit(a: *Admin, peer: net.IpAddress) bool {
        a.mutex.lockUncancelable(a.io);
        defer a.mutex.unlock(a.io);
        if (a.conns >= max_conns) return false;
        const got = a.hosts.getOrPut(a.gpa, hostKey(peer)) catch return false;
        if (!got.found_existing) got.value_ptr.* = 0;
        if (got.value_ptr.* >= max_host_conns) return false;
        got.value_ptr.* += 1;
        a.conns += 1;
        return true;
    }

    /// Uncounts a connection `admit` counted.
    fn release(a: *Admin, peer: net.IpAddress) void {
        a.mutex.lockUncancelable(a.io);
        defer a.mutex.unlock(a.io);
        a.conns -= 1;
        const key = hostKey(peer);
        const n = a.hosts.getPtr(key).?;
        n.* -= 1;
        if (n.* == 0) _ = a.hosts.remove(key);
    }

    /// Serves one connection `admit` counted, and uncounts it.
    fn connMain(a: *Admin, stream: net.Stream) void {
        defer a.release(stream.socket.address);
        defer stream.close(a.io);
        var rbuf: [16 * 1024]u8 = undefined;
        // Requests carry tokens and passwords.
        defer std.crypto.secureZero(u8, &rbuf);
        var wbuf: [16 * 1024]u8 = undefined;
        var r: timed.Reader = .init(stream, a.io, &rbuf);
        var w: timed.Writer = .init(stream, a.io, &wbuf, .none);
        var hs = http.Server.init(&r.interface, &w.interface);
        while (true) {
            // The wait for a request (idle, on a kept-alive connection).
            r.timeout = .{ .duration = a.request_timeout };
            _ = r.interface.peekByte() catch return;
            // Then one deadline for its head and body, however they
            // trickle in, and for each write of its response one of its
            // own, so a request that came late in the idle wait still
            // gets its answer.
            r.timeout = (Io.Timeout{ .duration = a.request_timeout }).toDeadline(a.io);
            w.timeout = .{ .duration = a.request_timeout };
            var req = hs.receiveHead() catch return;
            a.handle(&req) catch |e| {
                if (e != error.Canceled) std.log.warn("admin request failed: {s}", .{@errorName(e)});
                return;
            };
            // A response that left the body unread closes the connection.
            if (!req.head.keep_alive or hs.reader.state != .ready) return;
        }
    }

    // ------------------------------------------------------------ sessions

    /// A new session if `token` is the running console's sign-in token.
    fn signIn(a: *Admin, token: []const u8) !?Token {
        const session = try randomToken(a.io);
        const key = try a.gpa.dupe(u8, &session);
        errdefer a.gpa.free(key);
        a.mutex.lockUncancelable(a.io);
        defer a.mutex.unlock(a.io);
        const r = a.running orelse {
            a.gpa.free(key);
            return null;
        };
        if (token.len != r.token.len or !std.crypto.timing_safe.eql(Token, token[0..r.token.len].*, r.token)) {
            a.gpa.free(key);
            return null;
        }
        a.pruneLocked();
        try a.sessions.put(a.gpa, key, a.nowMs() + session_ttl_ms);
        return session;
    }

    fn pruneLocked(a: *Admin) void {
        const now = a.nowMs();
        var it = a.sessions.iterator();
        while (it.next()) |e| {
            if (e.value_ptr.* < now) {
                const k = e.key_ptr.*;
                a.sessions.removeByPtr(e.key_ptr);
                a.gpa.free(k);
                it = a.sessions.iterator();
            }
        }
    }

    /// Whether `token` names a live session, which it extends.
    fn validSession(a: *Admin, token: []const u8) bool {
        a.mutex.lockUncancelable(a.io);
        defer a.mutex.unlock(a.io);
        const exp = a.sessions.getPtr(token) orelse return false;
        const now = a.nowMs();
        if (exp.* < now) return false;
        exp.* = now + session_ttl_ms;
        return true;
    }

    fn endSession(a: *Admin, token: []const u8) void {
        a.mutex.lockUncancelable(a.io);
        defer a.mutex.unlock(a.io);
        if (a.sessions.fetchRemove(token)) |kv| a.gpa.free(kv.key);
    }

    fn clearSessionsLocked(a: *Admin) void {
        var it = a.sessions.keyIterator();
        while (it.next()) |k| a.gpa.free(k.*);
        a.sessions.clearRetainingCapacity();
    }

    // ------------------------------------------------------------ request handling

    /// Answers one request. Every failure gets a response, so the page
    /// shows what went wrong rather than "Failed to fetch"; only a broken
    /// connection (or the console stopping) ends one unanswered.
    fn handle(a: *Admin, req: *http.Server.Request) !void {
        a.handleOrFail(req) catch |e| switch (e) {
            error.WriteFailed, error.Canceled => return e,
            else => return a.respondFailure(req, e),
        };
    }

    fn handleOrFail(a: *Admin, req: *http.Server.Request) !void {
        var arena_state = std.heap.ArenaAllocator.init(a.gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        // A request without Content-Length or chunked encoding has no body
        // (RFC 9112 6.3); std.http asserts one of the two is present.
        if (req.head.method.requestHasBody() and req.head.content_length == null and req.head.transfer_encoding == .none)
            req.head.content_length = 0;

        const target = try arena.dupe(u8, req.head.target);
        const qpos = std.mem.indexOfScalar(u8, target, '?');
        const path = target[0 .. qpos orelse target.len];
        const query = if (qpos) |q| target[q + 1 ..] else "";
        const method = req.head.method;

        // Read headers we need before the body invalidates them.
        var token: ?[]const u8 = null;
        var csrf_ok = false;
        var host: ?[]const u8 = null;
        var it = req.iterateHeaders();
        while (it.next()) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "host")) {
                host = h.value;
            } else if (std.ascii.eqlIgnoreCase(h.name, "authorization")) {
                if (bearerToken(h.value)) |v| token = try arena.dupe(u8, v);
            } else if (std.ascii.eqlIgnoreCase(h.name, "x-zsmbd")) {
                csrf_ok = std.mem.eql(u8, h.value, "1");
            }
        }

        // On a loopback address, a page from any site whose name resolves
        // to 127.0.0.1 (DNS rebinding) would be same-origin with the
        // console; its requests name that site in Host.
        if (a.loopback.load(.acquire) and !loopbackHost(host orelse ""))
            return respondError(req, .misdirected_request, "the console answers only to localhost, 127.x.x.x, and [::1]");

        if (method == .GET and (std.mem.eql(u8, path, "/") or std.mem.eql(u8, path, "/index.html"))) {
            return req.respond(index_html, .{ .extra_headers = &.{
                .{ .name = "content-type", .value = "text/html; charset=utf-8" },
                .{ .name = "cache-control", .value = "no-store" },
                .{ .name = "x-frame-options", .value = "DENY" },
                .{ .name = "x-content-type-options", .value = "nosniff" },
                .{ .name = "content-security-policy", .value = page_csp },
                .{ .name = "referrer-policy", .value = "no-referrer" },
            } });
        }
        if (!std.mem.startsWith(u8, path, "/api/")) return respondError(req, .not_found, "not found");

        const mutating = method != .GET and method != .HEAD;
        if (mutating and !csrf_ok) return respondError(req, .forbidden, "missing X-Zsmbd header");

        var body: []const u8 = "";
        const has_body = req.head.content_length != null or req.head.transfer_encoding == .chunked;
        if (method.requestHasBody() and has_body) {
            if (req.head.expect != null) return respondError(req, .expectation_failed, "expect not supported");
            // Close after refusing a body rather than read it all to keep
            // the connection alive.
            if ((req.head.content_length orelse 0) > max_body) return respondErrorClose(req, .payload_too_large, "body too large");
            var bbuf: [4096]u8 = undefined;
            const br = req.readerExpectNone(&bbuf);
            body = br.allocRemaining(arena, .limited(max_body)) catch return respondErrorClose(req, .bad_request, "cannot read body");
        }
        // Bodies carry tokens and passwords; the JSON parsed from them
        // lives in the arena too, which is freed but not wiped.
        defer std.crypto.secureZero(u8, @constCast(body));

        if (method == .POST and std.mem.eql(u8, path, "/api/login")) return a.login(req, arena, body);

        if (!(if (token) |t| a.validSession(t) else false)) return respondError(req, .unauthorized, "not signed in");

        const R = struct {
            fn is(m: http.Method, p: []const u8, want_m: http.Method, want_p: []const u8) bool {
                return m == want_m and std.mem.eql(u8, p, want_p);
            }
        };
        if (R.is(method, path, .POST, "/api/logout")) {
            a.endSession(token.?);
            return respondJson(req, arena, .{ .ok = true });
        }
        if (R.is(method, path, .GET, "/api/me")) return respondJson(req, arena, .{ .ok = true });
        if (R.is(method, path, .GET, "/api/activity")) return a.activity(req, arena);
        if (R.is(method, path, .POST, "/api/kick")) return a.kick(req, arena, body);
        if (R.is(method, path, .GET, "/api/shares")) return a.listShares(req, arena);
        if (R.is(method, path, .PUT, "/api/shares")) return a.putShare(req, arena, body);
        if (R.is(method, path, .DELETE, "/api/shares")) return a.deleteShare(req, arena, query);
        if (R.is(method, path, .GET, "/api/users")) return a.listUsers(req, arena);
        if (R.is(method, path, .PUT, "/api/users")) return a.putUser(req, arena, body);
        if (R.is(method, path, .DELETE, "/api/users")) return a.deleteUser(req, arena, query);
        if (R.is(method, path, .GET, "/api/settings")) return a.getSettings(req, arena);
        if (R.is(method, path, .PUT, "/api/settings")) return a.putSettings(req, arena, body);
        return respondError(req, .not_found, "not found");
    }

    fn login(a: *Admin, req: *http.Server.Request, arena: Allocator, body: []const u8) !void {
        const In = struct { token: []const u8 };
        const in = std.json.parseFromSliceLeaky(In, arena, body, .{ .ignore_unknown_fields = true }) catch
            return respondError(req, .bad_request, "expected {\"token\"}");
        const session = try a.signIn(in.token) orelse
            return respondError(req, .unauthorized, "wrong or old sign-in token; use the link `zsmbd web` printed");
        // In the body, for the page to send back as a bearer token; never a
        // cookie, which the browser would send to every port on this host.
        return respondJson(req, arena, .{ .ok = true, .session = @as([]const u8, &session) });
    }

    // ------------------------------------------------------------ serve

    /// What telling `serve` of a saved change came to, as a change's
    /// response gives it: `{"ok":true,"disconnected":N}`, with `"warning"`
    /// when a running `serve` didn't apply the change or wasn't told.
    const Told = struct {
        ok: bool = true,
        disconnected: usize = 0,
        warning: ?[]const u8 = null,
    };

    /// Tells `serve` about a change (`share NAME`, `user NAME`, or
    /// `settings`): how many connections it dropped, or why it didn't
    /// apply the change (in `arena`). No warning when no `serve` answers,
    /// which then sees the change at its next connection.
    fn tell(a: *Admin, arena: Allocator, comptime fmt: []const u8, args: anytype) (error{Canceled} || Allocator.Error)!Told {
        const path = a.control orelse return .{};
        var line: [control.max_line]u8 = undefined;
        const text = std.fmt.bufPrint(&line, fmt, args) catch return .{};
        var buf: [control.reply_max]u8 = undefined;
        const warning = switch (try control.notify(a.io, path, text, &buf)) {
            .done => |n| return .{ .disconnected = n },
            .no_server => return .{},
            .refused => |why| try std.fmt.allocPrint(arena, "The change is saved, but the running serve didn't apply it: {s}", .{why}),
            .denied => "The change is saved, but the running serve wasn't told (permission denied on its control socket); it reaches clients on their next connection.",
            .failed => |why| try std.fmt.allocPrint(arena, "The change is saved, but the running serve wasn't told ({s}); it reaches clients on their next connection.", .{why}),
        };
        std.log.warn("`{s}`: {s}", .{ text, warning });
        return .{ .warning = warning };
    }

    /// What `serve` gave for a `list`.
    const FromServe = union(enum) {
        /// Its lines, in the arena.
        lines: []u8,
        /// No `serve` answers (or this user may not ask it, as `reaches`
        /// treats that): the files are all there is.
        none,
        /// A `serve` runs but couldn't be asked, or couldn't list them,
        /// with why, a clause (in the arena).
        unavailable: []const u8,
    };

    /// The lines `serve` gives for `what`, in `arena`.
    fn fromServe(a: *Admin, arena: Allocator, what: control.List) !FromServe {
        const path = a.control orelse return .none;
        var buf: [control.reply_max]u8 = undefined;
        return switch (try control.fetchList(a.io, arena, path, what, &buf)) {
            .lines => |l| .{ .lines = l },
            .no_server => .none,
            .denied => blk: {
                std.log.warn("serve was not asked for its {t}: permission denied on {s}", .{ what, path });
                break :blk .none;
            },
            .refused => |why| blk: {
                std.log.warn("serve couldn't list its {t}: {s}", .{ what, why });
                break :blk .{ .unavailable = try std.fmt.allocPrint(arena, "the running serve couldn't list its {t}: {s}", .{ what, why }) };
            },
            .failed => |why| blk: {
                std.log.warn("serve was not asked for its {t}: {s}", .{ what, why });
                break :blk .{ .unavailable = try std.fmt.allocPrint(arena, "the running serve couldn't be asked for its {t} ({s})", .{ what, why }) };
            },
        };
    }

    /// A list from the running `serve`, or from the files when none runs;
    /// `unavailable` (why) when one runs but couldn't be asked, so nobody
    /// takes the files' list, which lacks its ephemeral entries, for it.
    fn Listed(comptime T: type) type {
        return union(enum) { listed: []T, unavailable: []const u8 };
    }

    /// The running `serve`'s shares, ephemeral ones included; else the
    /// configuration file's.
    fn shares(a: *Admin, arena: Allocator) !Listed(db_mod.Share) {
        const lines = switch (try a.fromServe(arena, .shares)) {
            .lines => |l| l,
            .none => return .{ .listed = try a.db.listShares(arena) },
            .unavailable => |why| return .{ .unavailable = why },
        };
        var out: std.ArrayList(db_mod.Share) = .empty;
        var it = std.mem.splitScalar(u8, lines, '\n');
        while (it.next()) |l| if (l.len > 0) try out.append(arena, control.parseShareLine(l) orelse return error.BadReply);
        return .{ .listed = out.items };
    }

    /// The running `serve`'s users, ephemeral ones included; else the
    /// users file's.
    fn users(a: *Admin, arena: Allocator) !Listed(db_mod.User) {
        const lines = switch (try a.fromServe(arena, .users)) {
            .lines => |l| l,
            .none => return .{ .listed = try a.db.listUsers(arena) },
            .unavailable => |why| return .{ .unavailable = why },
        };
        var out: std.ArrayList(db_mod.User) = .empty;
        var it = std.mem.splitScalar(u8, lines, '\n');
        while (it.next()) |l| if (l.len > 0) try out.append(arena, control.parseUserLine(l) orelse return error.BadReply);
        return .{ .listed = out.items };
    }

    /// Whether share `name` may change; if not, answers 409 (it's one of
    /// the running `serve`'s ephemeral shares) or 502 (that `serve`
    /// couldn't be asked whether it is) and returns false.
    fn shareChangeable(a: *Admin, req: *http.Server.Request, arena: Allocator, name: []const u8) !bool {
        switch (try a.shares(arena)) {
            .listed => |list| for (list) |x| if (x.ephemeral and db_mod.names.sameShare(x.name, name)) {
                try a.respondStoreError(req, error.Ephemeral);
                return false;
            },
            .unavailable => |why| {
                try respondUnchanged(req, arena, why);
                return false;
            },
        }
        return true;
    }

    /// As `shareChangeable`, for user `name`.
    fn userChangeable(a: *Admin, req: *http.Server.Request, arena: Allocator, name: []const u8) !bool {
        switch (try a.users(arena)) {
            .listed => |list| for (list) |x| if (x.ephemeral and std.ascii.eqlIgnoreCase(x.name, name)) {
                try a.respondStoreError(req, error.Ephemeral);
                return false;
            },
            .unavailable => |why| {
                try respondUnchanged(req, arena, why);
                return false;
            },
        }
        return true;
    }

    /// Whether a change to `part` reaches the running `serve` (or none
    /// runs); if not, answers 409 (it reads that part elsewhere) or 502
    /// (it couldn't be asked) and returns false, before anything changes.
    fn reaches(a: *Admin, req: *http.Server.Request, arena: Allocator, part: db_mod.Part) !bool {
        const path = a.control orelse return true;
        const mine = try a.db.source(arena, part);
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        switch (try control.reach(a.io, arena, path, part, mine, &buf)) {
            .same, .no_server, .denied => return true,
            .elsewhere => |theirs| {
                var msg: [2 * std.fs.max_path_bytes + 256]u8 = undefined;
                try respondError(req, .conflict, control.elsewhereMessage(&msg, part, theirs, mine));
            },
            .refused => |why| try respondError(req, .bad_gateway, try std.fmt.allocPrint(arena, "nothing was changed: the running serve couldn't say which files it reads: {s}", .{why})),
            .failed => |why| try respondError(req, .bad_gateway, try std.fmt.allocPrint(arena, "nothing was changed: the running serve couldn't be asked which files it reads ({s})", .{why})),
        }
        return false;
    }

    /// The response to a failure a handler didn't answer itself.
    fn respondFailure(a: *Admin, req: *http.Server.Request, e: anyerror) !void {
        switch (e) {
            error.BadReply => return respondError(req, .bad_gateway, "the running serve sent a list the console can't read"),
            error.OutOfMemory => return respondError(req, .internal_server_error, "the console ran out of memory"),
            error.Store, error.Ephemeral, error.NoUserStore, error.NameTaken, error.NotFound => return a.respondStoreError(req, e),
            else => {
                std.log.warn("admin request failed: {s}", .{@errorName(e)});
                return respondError(req, .internal_server_error, @errorName(e));
            },
        }
    }

    /// A refused change: 409 for an entry that can't change, 404 for one
    /// that isn't there, 500 for a file that can't be read, parsed, or
    /// written (with the store's message, which names the file and line),
    /// else 400.
    fn respondStoreError(a: *Admin, req: *http.Server.Request, e: anyerror) !void {
        if (e == error.OutOfMemory) return e;
        const status: http.Status = switch (e) {
            error.Ephemeral, error.NoUserStore => .conflict,
            error.NotFound => .not_found,
            error.Store => .internal_server_error,
            else => .bad_request,
        };
        var buf: [db_mod.Problem.max]u8 = undefined;
        const problem = if (e == error.Store) a.db.problem(&buf) else "";
        return respondError(req, status, if (problem.len > 0) problem else auth.describe(e));
    }

    // ------------------------------------------------------------ API

    /// The running `serve`'s activity; `no_activity` when none runs; 502
    /// when one runs but its activity can't be read (which isn't "not
    /// running": the page then can't count the connections a change drops).
    fn activity(a: *Admin, req: *http.Server.Request, arena: Allocator) !void {
        const path = a.control orelse return req.respond(no_activity, .{ .extra_headers = &json_headers });
        var buf: [control.reply_max]u8 = undefined;
        const json = switch (try control.fetchList(a.io, arena, path, .activity, &buf)) {
            .lines => |l| std.mem.trimEnd(u8, l, "\n"),
            .no_server => no_activity,
            .denied => return respondError(req, .bad_gateway, "serve's activity is unavailable: permission denied on its control socket"),
            .refused => |why| return respondError(req, .bad_gateway, try std.fmt.allocPrint(arena, "serve's activity is unavailable: {s}", .{why})),
            .failed => |why| return respondError(req, .bad_gateway, try std.fmt.allocPrint(arena, "serve's activity is unavailable ({s})", .{why})),
        };
        return req.respond(json, .{ .extra_headers = &json_headers });
    }

    fn kick(a: *Admin, req: *http.Server.Request, arena: Allocator, body: []const u8) !void {
        const In = struct { id: u64 };
        const in = std.json.parseFromSliceLeaky(In, arena, body, .{ .ignore_unknown_fields = true }) catch
            return respondError(req, .bad_request, "expected {\"id\"}");
        const path = a.control orelse return respondError(req, .service_unavailable, "serve isn't running");
        var line: [control.max_line]u8 = undefined;
        var buf: [control.reply_max]u8 = undefined;
        return switch (try control.notify(a.io, path, try std.fmt.bufPrint(&line, "kick {d}", .{in.id}), &buf)) {
            .done => respondJson(req, arena, .{ .ok = true }),
            .refused => respondError(req, .not_found, "no such connection"),
            // Nothing to kick: 503. One that runs but can't be asked: 502,
            // as for the lists and activity.
            .no_server => respondError(req, .service_unavailable, "serve isn't running"),
            .denied => respondError(req, .bad_gateway, "permission denied on serve's control socket"),
            .failed => |why| respondError(req, .bad_gateway, why),
        };
    }

    fn listShares(a: *Admin, req: *http.Server.Request, arena: Allocator) !void {
        return switch (try a.shares(arena)) {
            .listed => |l| respondJson(req, arena, l),
            .unavailable => |why| respondError(req, .bad_gateway, why),
        };
    }

    fn putShare(a: *Admin, req: *http.Server.Request, arena: Allocator, body: []const u8) !void {
        const in = std.json.parseFromSliceLeaky(ShareIn, arena, body, .{ .ignore_unknown_fields = true }) catch
            return respondError(req, .bad_request, "expected {\"name\",\"path\",...}");
        auth.validateShareName(in.name) catch |e| return respondError(req, .bad_request, auth.describe(e));
        auth.validateSharePath(arena, in.path) catch |e| return respondError(req, .bad_request, auth.describe(e));
        auth.validateComment(in.comment) catch |e| return respondError(req, .bad_request, auth.describe(e));
        if (!try a.shareChangeable(req, arena, in.name)) return;
        if (!try a.reaches(req, arena, .config)) return;
        a.db.putShare(.{ .name = in.name, .path = in.path, .comment = in.comment, .read_only = in.read_only, .guest_ok = in.guest_ok }) catch |e|
            return a.respondStoreError(req, e);
        // Tightening revokes access clients already have, so they reconnect
        // under the new rules; relaxing changes apply to new connections.
        return respondTold(req, arena, try a.tell(arena, "share {s}", .{in.name}));
    }

    fn deleteShare(a: *Admin, req: *http.Server.Request, arena: Allocator, query: []const u8) !void {
        const name = try queryParam(arena, query, "name") orelse return respondError(req, .bad_request, "missing name");
        if (!try a.shareChangeable(req, arena, name)) return;
        if (!try a.reaches(req, arena, .config)) return;
        if (!(a.db.deleteShare(name) catch |e| return a.respondStoreError(req, e))) return respondError(req, .not_found, "no such share");
        return respondTold(req, arena, try a.tell(arena, "share {s}", .{name}));
    }

    fn listUsers(a: *Admin, req: *http.Server.Request, arena: Allocator) !void {
        return switch (try a.users(arena)) {
            .listed => |l| respondJson(req, arena, l),
            .unavailable => |why| respondError(req, .bad_gateway, why),
        };
    }

    fn putUser(a: *Admin, req: *http.Server.Request, arena: Allocator, body: []const u8) !void {
        // `password` sets the SMB password (empty or absent: unchanged);
        // `no_password` clears it. A missing user is created first. Unknown
        // fields are refused, so a misspelled password isn't silently
        // dropped.
        const In = struct { name: []const u8, password: ?[]const u8 = null, no_password: bool = false };
        const in = std.json.parseFromSliceLeaky(In, arena, body, .{}) catch
            return respondError(req, .bad_request, "expected {\"name\",\"password\",\"no_password\"}");
        const pw = if (in.password) |p| (if (p.len > 0) p else null) else null;
        if (in.no_password and pw != null) return respondError(req, .bad_request, "a password can't be both set and cleared");
        // Everything that can be refused is, before the one write, so a
        // refused request changes nothing.
        if (pw) |p| auth.validatePassword(p) catch |e| return respondError(req, .bad_request, auth.describe(e));
        if (!try a.userChangeable(req, arena, in.name)) return;
        const existing = a.db.findUser(arena, in.name) catch |e| return a.respondStoreError(req, e);
        if (existing == null) auth.validateUserName(in.name) catch |e| return respondError(req, .bad_request, auth.describe(e));
        if (!try a.reaches(req, arena, .users)) return;
        var change: db_mod.Change([16]u8) = if (in.no_password) .clear else if (pw) |p| .{ .set = try crypto.ntHash(a.gpa, p) } else .keep;
        // The hash is password-equivalent.
        defer if (change == .set) std.crypto.secureZero(u8, &change.set);
        // A new user is created with the change; an existing one keeps the
        // name as stored.
        if (existing == null or change != .keep)
            a.db.putUser(if (existing) |u| u.name else in.name, change) catch |e| return a.respondStoreError(req, e);
        // A new or cleared password ends the user's SMB sessions: a new
        // one, because whoever knew the old one may be among them.
        return respondTold(req, arena, if (change == .keep) .{} else try a.tell(arena, "user {s}", .{in.name}));
    }

    fn deleteUser(a: *Admin, req: *http.Server.Request, arena: Allocator, query: []const u8) !void {
        const name = try queryParam(arena, query, "name") orelse return respondError(req, .bad_request, "missing name");
        if (!try a.userChangeable(req, arena, name)) return;
        if (!try a.reaches(req, arena, .users)) return;
        auth.deleteUser(a.db, name) catch |e| switch (e) {
            error.NotFound => return respondError(req, .not_found, "no such user"),
            else => return a.respondStoreError(req, e),
        };
        return respondTold(req, arena, try a.tell(arena, "user {s}", .{name}));
    }

    fn getSettings(a: *Admin, req: *http.Server.Request, arena: Allocator) !void {
        const Out = struct { key: []const u8, value: []const u8, default: []const u8, kind: []const u8, help: []const u8 };
        var out: [auth.settings.len]Out = undefined;
        for (auth.settings, &out) |s, *o| {
            const v = a.db.getSetting(arena, s.key) catch |e| return a.respondStoreError(req, e);
            o.* = .{ .key = s.key, .value = v orelse s.default, .default = s.default, .kind = @tagName(s.kind), .help = s.help };
        }
        return respondJson(req, arena, &out);
    }

    fn putSettings(a: *Admin, req: *http.Server.Request, arena: Allocator, body: []const u8) !void {
        const parsed = std.json.parseFromSliceLeaky(std.json.Value, arena, body, .{}) catch
            return respondError(req, .bad_request, "expected a JSON object");
        if (parsed != .object) return respondError(req, .bad_request, "expected a JSON object");
        // Every value is checked first, then all are written in one
        // rewrite: a bad value, or a failed write, changes nothing.
        var values: std.ArrayList(db_mod.SettingValue) = .empty;
        var it = parsed.object.iterator();
        while (it.next()) |e| {
            const raw: []const u8 = switch (e.value_ptr.*) {
                .string => |s| s,
                .bool => |b| if (b) "true" else "false",
                else => return respondError(req, .bad_request, "setting values must be strings or booleans"),
            };
            const v = auth.normalizeSetting(e.key_ptr.*, raw) catch |err|
                return respondError(req, .bad_request, try std.fmt.allocPrint(arena, "{s}: {s}", .{ e.key_ptr.*, auth.describe(err) }));
            try values.append(arena, .{ .key = e.key_ptr.*, .value = v });
        }
        if (!try a.reaches(req, arena, .config)) return;
        a.db.setSettings(values.items) catch |e| return a.respondStoreError(req, e);
        return respondTold(req, arena, try a.tell(arena, "settings", .{}));
    }
};

const json_headers = [_]http.Header{
    .{ .name = "content-type", .value = "application/json" },
    .{ .name = "cache-control", .value = "no-store" },
};

fn respondJson(req: *http.Server.Request, arena: Allocator, value: anytype) !void {
    const json = try std.json.Stringify.valueAlloc(arena, value, .{});
    return req.respond(json, .{ .extra_headers = &json_headers });
}

/// The response to a saved change: `Told`, its `warning` left out when
/// there is none.
fn respondTold(req: *http.Server.Request, arena: Allocator, told: Admin.Told) !void {
    const json = try std.json.Stringify.valueAlloc(arena, told, .{ .emit_null_optional_fields = false });
    return req.respond(json, .{ .extra_headers = &json_headers });
}

/// 502 for a change refused because the running `serve` couldn't say
/// whether the entry is one of its ephemeral ones (`why`, a clause).
fn respondUnchanged(req: *http.Server.Request, arena: Allocator, why: []const u8) !void {
    return respondError(req, .bad_gateway, try std.fmt.allocPrint(arena, "nothing was changed: {s}", .{why}));
}

/// 127.0.0.0/8, ::1, or 127.0.0.0/8 mapped into IPv6.
fn isLoopback(addr: net.IpAddress) bool {
    return switch (addr) {
        .ip4 => |x| x.bytes[0] == 127,
        .ip6 => |x| std.mem.eql(u8, &x.bytes, &(@as([15]u8, @splat(0)) ++ [_]u8{1})) or (isMapped(x.bytes) and x.bytes[12] == 127),
    };
}

/// A Host header naming this machine by its loopback name or address,
/// with or without a port.
fn loopbackHost(host: []const u8) bool {
    if (std.mem.startsWith(u8, host, "[")) {
        const end = std.mem.indexOfScalar(u8, host, ']') orelse return false;
        const rest = host[end + 1 ..];
        if (rest.len > 0 and rest[0] != ':') return false;
        const ip = net.Ip6Address.parse(host[1..end], 0) catch return false;
        return isLoopback(.{ .ip6 = ip });
    }
    const name = host[0 .. std.mem.indexOfScalar(u8, host, ':') orelse host.len];
    if (std.ascii.eqlIgnoreCase(name, "localhost")) return true;
    const ip = net.Ip4Address.parse(name, 0) catch return false;
    return isLoopback(.{ .ip4 = ip });
}

fn respondError(req: *http.Server.Request, status: http.Status, msg: []const u8) !void {
    return respondErrorKeep(req, status, msg, true);
}

/// An error after which the connection closes, leaving any body unread.
fn respondErrorClose(req: *http.Server.Request, status: http.Status, msg: []const u8) !void {
    return respondErrorKeep(req, status, msg, false);
}

fn respondErrorKeep(req: *http.Server.Request, status: http.Status, msg: []const u8, keep_alive: bool) !void {
    // Escaping grows a message at most sixfold; the cut keeps it in `buf`.
    var buf: [4096]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    std.json.Stringify.value(.{ .@"error" = cutUtf8(msg, 512) }, .{}, &w) catch {};
    return req.respond(w.buffered(), .{ .status = status, .keep_alive = keep_alive, .extra_headers = &json_headers });
}

/// At most `max` bytes of `s`, cut between characters so the result stays
/// valid UTF-8.
fn cutUtf8(s: []const u8, max: usize) []const u8 {
    var cut = @min(s.len, max);
    while (cut < s.len and cut > 0 and s[cut] & 0xC0 == 0x80) cut -= 1;
    return s[0..cut];
}

/// The token of an `Authorization: Bearer TOKEN` header's value (RFC 6750
/// section 2.1; the scheme is case-insensitive), or null for any other.
fn bearerToken(value: []const u8) ?[]const u8 {
    const scheme = "Bearer ";
    if (!std.ascii.startsWithIgnoreCase(value, scheme)) return null;
    const t = std.mem.trim(u8, value[scheme.len..], " \t");
    return if (t.len > 0) t else null;
}

/// Returns the percent-decoded value of `key` in a query string.
fn queryParam(arena: Allocator, query: []const u8, key: []const u8) !?[]u8 {
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |kv| {
        const eq = std.mem.indexOfScalar(u8, kv, '=') orelse continue;
        if (!std.mem.eql(u8, kv[0..eq], key)) continue;
        const raw = kv[eq + 1 ..];
        var out = try arena.alloc(u8, raw.len);
        var n: usize = 0;
        var i: usize = 0;
        while (i < raw.len) : (i += 1) {
            if (raw[i] == '%' and i + 2 < raw.len) {
                out[n] = std.fmt.parseInt(u8, raw[i + 1 .. i + 3], 16) catch return null;
                i += 2;
            } else if (raw[i] == '+') {
                out[n] = ' ';
            } else out[n] = raw[i];
            n += 1;
        }
        return out[0..n];
    }
    return null;
}

test "cutUtf8 cuts between characters" {
    try std.testing.expectEqualStrings("ab", cutUtf8("ab\xc3\xa9", 3));
    try std.testing.expectEqualStrings("ab\xc3\xa9", cutUtf8("ab\xc3\xa9", 4));
    try std.testing.expectEqualStrings("a", cutUtf8("a\xf0\x9f\x98\x80", 4));
    try std.testing.expectEqualStrings("a\xf0\x9f\x98\x80", cutUtf8("a\xf0\x9f\x98\x80", 9));
    try std.testing.expectEqualStrings("", cutUtf8("\xc3\xa9", 1));
}

test "authorization and query parsing" {
    try std.testing.expectEqualStrings("abc", bearerToken("Bearer abc").?);
    try std.testing.expectEqualStrings("abc", bearerToken("bearer  abc ").?);
    try std.testing.expect(bearerToken("Bearer ") == null);
    try std.testing.expect(bearerToken("Bearerabc") == null);
    try std.testing.expect(bearerToken("Basic YWJjOmRlZg==") == null);
    try std.testing.expect(bearerToken("") == null);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const v = (try queryParam(arena.allocator(), "a=1&name=My%20Share", "name")).?;
    try std.testing.expectEqualStrings("My Share", v);
}

test "fuzz: query and authorization parsing" {
    try @import("../shared/fuzz.zig").run({}, struct {
        fn one(_: void, in: []const u8) !void {
            var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
            defer arena.deinit();
            if (bearerToken(in)) |v| try std.testing.expect(v.len > 0 and v.len < in.len);
            if (try queryParam(arena.allocator(), in, "name")) |v| try std.testing.expect(v.len <= in.len);
        }
    }.one, &.{ "Bearer abc", "bearer \t", "name=hal%20art&x=%zz", "name=%4", "name=+%41" });
}

test "a loopback console answers only to loopback names" {
    for ([_][]const u8{ "localhost", "LOCALHOST:8445", "127.0.0.1:8445", "127.0.0.1", "127.0.0.2:8445", "[::1]", "[::1]:8445" }) |h|
        try std.testing.expect(loopbackHost(h));
    for ([_][]const u8{ "", "skynet.example", "skynet.example:8445", "127.0.0.1.skynet.example", "localhost.skynet.example:8445", "[::1]x", "10.0.0.1" }) |h|
        try std.testing.expect(!loopbackHost(h));
    try std.testing.expect(isLoopback(try net.IpAddress.parse("127.0.0.1", 8445)));
    try std.testing.expect(isLoopback(try net.IpAddress.parse("::1", 8445)));
    try std.testing.expect(!isLoopback(try net.IpAddress.parse("0.0.0.0", 8445)));
    try std.testing.expect(!isLoopback(try net.IpAddress.parse("192.168.64.1", 8445)));
    // IPv4-mapped loopback is loopback, and browsers name it so.
    try std.testing.expect(isLoopback(try net.IpAddress.parse("::ffff:127.0.0.1", 8445)));
    try std.testing.expect(!isLoopback(try net.IpAddress.parse("::ffff:10.0.0.1", 8445)));
    try std.testing.expect(!isLoopback(try net.IpAddress.parse("::127.0.0.1", 8445)));
    for ([_][]const u8{ "[::ffff:127.0.0.1]:8445", "[::ffff:7f00:1]", "[0:0:0:0:0:0:0:1]:8445" }) |h|
        try std.testing.expect(loopbackHost(h));
    for ([_][]const u8{ "[::ffff:a00:1]:8445", "[::2]", "[skynet]", "[::1" }) |h|
        try std.testing.expect(!loopbackHost(h));
}

test "one host can't take every console connection" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var db = try Db.memory(gpa, io);
    defer db.close();
    var a: Admin = .{ .gpa = gpa, .io = io, .db = &db };
    defer a.deinit();
    const hal = try net.IpAddress.parse("10.0.0.1", 50000);
    for (0..max_host_conns) |_| try std.testing.expect(a.admit(hal));
    // Another port of the same host, and the same host mapped into IPv6.
    try std.testing.expect(!a.admit(try net.IpAddress.parse("10.0.0.1", 50001)));
    try std.testing.expect(!a.admit(try net.IpAddress.parse("::ffff:10.0.0.1", 50001)));
    try std.testing.expect(a.admit(try net.IpAddress.parse("10.0.0.2", 50000)));
    // An IPv6 host is its /64.
    for (0..max_host_conns) |i| try std.testing.expect(a.admit(try net.IpAddress.parse("2001:db8::1", @intCast(i))));
    try std.testing.expect(!a.admit(try net.IpAddress.parse("2001:db8::2:3", 1)));
    try std.testing.expect(a.admit(try net.IpAddress.parse("2001:db8:0:1::1", 1)));
    a.release(hal);
    try std.testing.expect(a.admit(hal));
    // And the console as a whole.
    while (a.conns < max_conns) {
        var b: [4]u8 = .{ 10, 1, 0, 0 };
        b[3] = @intCast(a.conns);
        try std.testing.expect(a.admit(.{ .ip4 = .{ .bytes = b, .port = 1 } }));
    }
    try std.testing.expect(!a.admit(try net.IpAddress.parse("10.2.0.1", 1)));
}

test "only the running console's token signs in, and stopping ends sessions" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var db = try Db.memory(gpa, io);
    defer db.close();
    var a: Admin = .{ .gpa = gpa, .io = io, .db = &db };
    defer a.deinit();
    var buf: [128]u8 = undefined;
    try std.testing.expectEqual(null, a.signInLink(&buf));
    try std.testing.expectEqual(null, try a.signIn(&@as(Token, @splat('0'))));
    try a.start(try net.IpAddress.parse("127.0.0.1", 0));
    const link = a.signInLink(&buf).?;
    const token = link[std.mem.indexOf(u8, link, "#token=").? + 7 ..];
    try std.testing.expectEqual(null, try a.signIn("wrong"));
    try std.testing.expectEqual(null, try a.signIn(&@as(Token, @splat('0'))));
    const session = (try a.signIn(token)).?;
    try std.testing.expect(a.validSession(&session));
    try std.testing.expect(!a.validSession(token));
    try std.testing.expect(a.stop());
    try std.testing.expect(!a.validSession(&session));
    try std.testing.expectEqual(null, try a.signIn(token));
}

test "a console connection that stalls is closed" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var db = try Db.memory(gpa, io);
    defer db.close();
    var a: Admin = .{ .gpa = gpa, .io = io, .db = &db, .request_timeout = .{ .raw = .fromMilliseconds(100), .clock = .awake } };
    defer a.deinit();
    // One connection, as the accept loop starts it.
    var listener = try (try net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{});
    defer listener.deinit(io);
    const s = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer s.close(io);
    const conn = try listener.accept(io);
    try std.testing.expect(a.admit(conn.socket.address));
    var t = try io.concurrent(Admin.connMain, .{ &a, conn });
    defer t.await(io);
    var wbuf: [64]u8 = undefined;
    var w = s.writer(io, &wbuf);
    try w.interface.writeAll("GET / HTTP/1.1\r\nHost: localhost\r\n");
    try w.interface.flush();
    var buf: [1]u8 = undefined;
    var r = s.reader(io, &buf);
    try std.testing.expectError(error.EndOfStream, r.interface.takeByte());
}

/// Sends a request head a byte at a time, 20 a second, until a write
/// fails or it has sent `n`.
fn trickle(io: Io, s: net.Stream, n: usize) void {
    var buf: [1]u8 = undefined;
    var w = s.writer(io, &buf);
    w.interface.writeAll("GET / HTTP/1.1\r\nHost: localhost\r\nX-Slow: ") catch return;
    w.interface.flush() catch return;
    for (0..n) |_| {
        io.sleep(.fromMilliseconds(50), .awake) catch return;
        w.interface.writeAll("a") catch return;
        w.interface.flush() catch return;
    }
}

test "a console request must finish in time, however its bytes trickle in" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var db = try Db.memory(gpa, io);
    defer db.close();
    var a: Admin = .{ .gpa = gpa, .io = io, .db = &db, .request_timeout = .{ .raw = .fromMilliseconds(300), .clock = .awake } };
    defer a.deinit();
    var listener = try (try net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{});
    defer listener.deinit(io);
    const s = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer s.close(io);
    const conn = try listener.accept(io);
    try std.testing.expect(a.admit(conn.socket.address));
    var t = try io.concurrent(Admin.connMain, .{ &a, conn });
    defer t.await(io);
    const start = Io.Clock.awake.now(io);
    // A byte every 50 ms, each well within the 300 ms, for 5 s.
    var slow = try io.concurrent(trickle, .{ io, s, 100 });
    defer slow.cancel(io);
    var buf: [1]u8 = undefined;
    var r = s.reader(io, &buf);
    try std.testing.expectError(error.EndOfStream, r.interface.takeByte());
    const ms = start.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
    try std.testing.expect(ms < 2000);
}

test "the API answers over a socket: sign-in, then a share change by bearer token, not cookie" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var db = try Db.memory(gpa, io);
    defer db.close();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const share_path = pbuf[0..try tmp.dir.realPath(io, &pbuf)];
    var a: Admin = .{ .gpa = gpa, .io = io, .db = &db };
    defer a.deinit();
    // A running console, for its token, served here on a socket of the
    // test's own.
    try a.start(try net.IpAddress.parse("127.0.0.1", 0));
    var link_buf: [128]u8 = undefined;
    const link = a.signInLink(&link_buf).?;
    const sign_in = link[std.mem.indexOf(u8, link, "#token=").? + 7 ..];
    var listener = try (try net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{});
    defer listener.deinit(io);
    const s = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer s.close(io);
    const conn = try listener.accept(io);
    try std.testing.expect(a.admit(conn.socket.address));
    var t = try io.concurrent(Admin.connMain, .{ &a, conn });
    defer t.await(io);
    var wbuf: [1024]u8 = undefined;
    var w = s.writer(io, &wbuf);
    var rbuf: [4096]u8 = undefined;
    var r = s.reader(io, &rbuf);

    var login_buf: [128]u8 = undefined;
    const login = try std.fmt.bufPrint(&login_buf, "{{\"token\":\"{s}\"}}", .{sign_in});
    try w.interface.print("POST /api/login HTTP/1.1\r\nHost: localhost\r\nX-Zsmbd: 1\r\nContent-Length: {d}\r\n\r\n{s}", .{ login.len, login });
    try w.interface.flush();
    const head = try readHead(&r.interface);
    try std.testing.expect(std.mem.startsWith(u8, head, "HTTP/1.1 200"));
    // The session comes in the body, never as a cookie.
    try std.testing.expect(std.ascii.findIgnoreCase(head, "set-cookie") == null);
    const reply = try readBody(&r.interface, head);
    const k = "\"session\":\"";
    const c = std.mem.indexOf(u8, reply, k).?;
    var tok: [64]u8 = undefined;
    @memcpy(&tok, reply[c + k.len ..][0..64]);

    var body_buf: [512]u8 = undefined;
    const body = try std.fmt.bufPrint(&body_buf, "{{\"name\":\"docs\",\"path\":\"{s}\",\"read_only\":true}}", .{share_path});
    // The session as a cookie, as the console once took it, signs nothing in.
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    try w.interface.print("PUT /api/shares HTTP/1.1\r\nHost: localhost\r\nX-Zsmbd: 1\r\nCookie: zsmbd_session={s}\r\nContent-Length: {d}\r\n\r\n{s}", .{ &tok, body.len, body });
    try w.interface.flush();
    const refused = try readHead(&r.interface);
    try std.testing.expect(std.mem.startsWith(u8, refused, "HTTP/1.1 401"));
    _ = try readBody(&r.interface, refused);
    try std.testing.expectEqual(@as(usize, 0), (try db.listShares(arena.allocator())).len);

    try w.interface.print("PUT /api/shares HTTP/1.1\r\nHost: localhost\r\nX-Zsmbd: 1\r\nAuthorization: Bearer {s}\r\nConnection: close\r\nContent-Length: {d}\r\n\r\n{s}", .{ &tok, body.len, body });
    try w.interface.flush();
    const head2 = try readHead(&r.interface);
    try std.testing.expect(std.mem.startsWith(u8, head2, "HTTP/1.1 200"));
    const shares = try db.listShares(gpa);
    defer db_mod.freeShares(gpa, shares);
    try std.testing.expect(shares.len == 1 and shares[0].read_only);
}

/// The status line and headers of a response, through the blank line.
fn readHead(r: *Io.Reader) ![]const u8 {
    var n: usize = 0;
    while (true) {
        const buf = try r.peekGreedy(n + 1);
        if (std.mem.indexOf(u8, buf, "\r\n\r\n")) |i| {
            const head = buf[0 .. i + 4];
            return head;
        }
        n = buf.len;
    }
}

/// The body of a response whose head `readHead` returned, by its
/// Content-Length; valid until the next read.
fn readBody(r: *Io.Reader, head: []const u8) ![]const u8 {
    const k = "content-length: ";
    var len: usize = 0;
    var it = std.mem.splitSequence(u8, head, "\r\n");
    while (it.next()) |line| if (std.ascii.startsWithIgnoreCase(line, k)) {
        len = try std.fmt.parseInt(usize, line[k.len..], 10);
    };
    r.toss(head.len);
    return r.take(len);
}

/// A console on files in a temporary directory, beside a stand-in `serve`
/// on a real control socket, with one kept-alive connection to send
/// requests on.
const TestConsole = struct {
    tmp: std.testing.TmpDir,
    db: Db,
    serve: Serve,
    admin: Admin,
    sock_buf: [std.fs.max_path_bytes]u8,
    listener: *control.Listener,
    http_listener: net.Server,
    client: net.Stream,
    task: Io.Future(void),
    wbuf: [2048]u8,
    rbuf: [8192]u8,
    w: net.Stream.Writer,
    r: net.Stream.Reader,
    session: Token,

    /// The stand-in `serve`: by default, settings and shares from
    /// /etc/zsmbd.conf, users from stdin, and one share whose name a hand
    /// edit gave a tab.
    const Serve = struct {
        db: *Db,
        /// It reads the console's own files.
        same_files: bool = false,
        /// Its lists of shares, users, and activity fail, as when it
        /// couldn't answer in time; `list sources` still answers.
        lists_fail: bool = false,
        tabbed_share: bool = true,
        /// It can't apply a settings change (it can't read its files).
        settings_fail: bool = false,
        /// `user NAME` requests, each dropping one connection.
        user_calls: std.atomic.Value(usize) = .init(0),

        fn from(ctx: ?*anyopaque) *Serve {
            return @ptrCast(@alignCast(ctx.?));
        }
        fn share(_: ?*anyopaque, _: []const u8) anyerror!usize {
            return 0;
        }
        fn user(ctx: ?*anyopaque, _: []const u8) anyerror!usize {
            _ = from(ctx).user_calls.fetchAdd(1, .acq_rel);
            return 1;
        }
        /// A settings reload drops two connections.
        fn settings(ctx: ?*anyopaque) anyerror!usize {
            if (from(ctx).settings_fail) return error.Store;
            return 2;
        }
        fn kick(_: ?*anyopaque, _: u64) bool {
            return false;
        }
        fn users(ctx: ?*anyopaque, gpa: Allocator) anyerror![]db_mod.User {
            if (from(ctx).lists_fail) return error.Unavailable;
            return gpa.alloc(db_mod.User, 0);
        }
        fn shares(ctx: ?*anyopaque, gpa: Allocator) anyerror![]db_mod.Share {
            const sv = from(ctx);
            if (sv.lists_fail) return error.Unavailable;
            if (!sv.tabbed_share) return gpa.alloc(db_mod.Share, 0);
            const out = try gpa.alloc(db_mod.Share, 1);
            errdefer gpa.free(out);
            out[0] = try (db_mod.Share{ .name = "da\tta", .path = "/srv" }).dupe(gpa);
            return out;
        }
        fn activity(ctx: ?*anyopaque, gpa: Allocator) anyerror![]u8 {
            if (from(ctx).lists_fail) return error.Unavailable;
            return gpa.dupe(u8, "{}\n");
        }
        fn source(ctx: ?*anyopaque, gpa: Allocator, part: db_mod.Part) anyerror!db_mod.Source {
            const sv = from(ctx);
            if (sv.same_files) return sv.db.source(gpa, part);
            return switch (part) {
                .config => .{ .file = try gpa.dupe(u8, "/etc/zsmbd.conf") },
                .users => .stdin,
            };
        }
        fn hooks(sv: *Serve) control.Hooks {
            return .{ .ctx = sv, .share = share, .user = user, .settings = settings, .kick = kick, .users = users, .shares = shares, .activity = activity, .source = source };
        }
    };

    fn init(t: *TestConsole) !void {
        const gpa = std.testing.allocator;
        const io = std.testing.io;
        t.tmp = std.testing.tmpDir(.{});
        errdefer t.tmp.cleanup();
        var dbuf: [std.fs.max_path_bytes]u8 = undefined;
        const dir = dbuf[0..try t.tmp.dir.realPath(io, &dbuf)];
        var cbuf: [std.fs.max_path_bytes]u8 = undefined;
        var ubuf: [std.fs.max_path_bytes]u8 = undefined;
        t.db = try Db.openAt(gpa, io, .{
            .config = try std.fmt.bufPrint(&cbuf, "{s}/c.conf", .{dir}),
            .users = .{ .file = try std.fmt.bufPrint(&ubuf, "{s}/users", .{dir}) },
        });
        errdefer t.db.close();
        const sock = try std.fmt.bufPrint(&t.sock_buf, "{s}/c.sock", .{dir});
        if (sock.len > control.max_path) return error.SkipZigTest;
        t.serve = .{ .db = &t.db };
        t.listener = try control.Listener.start(gpa, io, sock, t.serve.hooks(), null);
        errdefer t.listener.stop();
        t.admin = .{ .gpa = gpa, .io = io, .db = &t.db, .control = sock };
        errdefer t.admin.deinit();
        // A running console, for its token, served on a socket of the
        // test's own.
        try t.admin.start(try net.IpAddress.parse("127.0.0.1", 0));
        var link_buf: [128]u8 = undefined;
        const link = t.admin.signInLink(&link_buf).?;
        const sign_in = link[std.mem.indexOf(u8, link, "#token=").? + 7 ..];
        t.session = (try t.admin.signIn(sign_in)).?;
        t.http_listener = try (try net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{});
        t.client = try t.http_listener.socket.address.connect(io, .{ .mode = .stream });
        const conn = try t.http_listener.accept(io);
        if (!t.admin.admit(conn.socket.address)) return error.Unexpected;
        t.task = try io.concurrent(Admin.connMain, .{ &t.admin, conn });
        t.w = t.client.writer(io, &t.wbuf);
        t.r = t.client.reader(io, &t.rbuf);
    }

    fn deinit(t: *TestConsole) void {
        const io = std.testing.io;
        t.client.close(io);
        t.task.await(io);
        t.http_listener.deinit(io);
        t.admin.deinit();
        t.listener.stop();
        t.db.close();
        t.tmp.cleanup();
    }

    /// Sends one request; returns its status (`HTTP/1.1 200`) and body,
    /// valid until the next request.
    fn request(t: *TestConsole, method: []const u8, target: []const u8, body: []const u8) !struct { status: [12]u8, body: []const u8 } {
        try t.w.interface.print("{s} {s} HTTP/1.1\r\nHost: localhost\r\nX-Zsmbd: 1\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n{s}", .{ method, target, &t.session, body.len, body });
        try t.w.interface.flush();
        const head = try readHead(&t.r.interface);
        const status = head[0..12].*;
        return .{ .status = status, .body = try readBody(&t.r.interface, head) };
    }
};

test "the console refuses a change that wouldn't reach serve, and answers every failure" {
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    var t: TestConsole = undefined;
    try t.init();
    defer t.deinit();

    // serve takes its users from stdin: a user written to the console's
    // file would never sign in.
    const add = try t.request("PUT", "/api/users", "{\"name\":\"hal\"}");
    try std.testing.expectEqualStrings("HTTP/1.1 409", &add.status);
    try std.testing.expect(std.mem.indexOf(u8, add.body, "from stdin (--users -)") != null);
    try std.testing.expectEqual(null, try t.db.findUser(std.testing.allocator, "hal"));
    // Its settings come from another file.
    const set = try t.request("PUT", "/api/settings", "{\"workgroup\":\"HOME\"}");
    try std.testing.expectEqualStrings("HTTP/1.1 409", &set.status);
    try std.testing.expect(std.mem.indexOf(u8, set.body, "from /etc/zsmbd.conf, not ") != null);
    try std.testing.expectEqual(null, try t.db.getSetting(std.testing.allocator, "workgroup"));

    // A list serve sends that doesn't parse is a 502, not a dropped
    // connection.
    const list = try t.request("GET", "/api/shares", "");
    try std.testing.expectEqualStrings("HTTP/1.1 502", &list.status);

    // Without a serve, a file with errors is a 500 naming its line.
    t.admin.control = null;
    try t.tmp.dir.writeFile(std.testing.io, .{ .sub_path = "c.conf", .data = "workgroup = HOME\nbogus\n" });
    const broken = try t.request("PUT", "/api/settings", "{\"workgroup\":\"PERIHELION\"}");
    try std.testing.expectEqualStrings("HTTP/1.1 500", &broken.status);
    try std.testing.expect(std.mem.indexOf(u8, broken.body, "c.conf:2: expected `key = value`") != null);
    try std.testing.expect(std.mem.indexOf(u8, broken.body, "see above") == null);
    // And with no serve to ask, changes go to the files.
    const ok = try t.request("PUT", "/api/users", "{\"name\":\"hal\"}");
    try std.testing.expectEqualStrings("HTTP/1.1 200", &ok.status);
}

test "the console refuses changes when serve can't be asked for its lists" {
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    var t: TestConsole = undefined;
    try t.init();
    defer t.deinit();
    // A serve reading the console's own files, whose lists fail: it could
    // have ephemeral entries of any name.
    t.serve.same_files = true;
    t.serve.lists_fail = true;
    const gpa = std.testing.allocator;
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = pbuf[0..try t.tmp.dir.realPath(std.testing.io, &pbuf)];
    var bbuf: [std.fs.max_path_bytes + 64]u8 = undefined;
    const share = try t.request("PUT", "/api/shares", try std.fmt.bufPrint(&bbuf, "{{\"name\":\"docs\",\"path\":\"{s}\"}}", .{dir}));
    try std.testing.expectEqualStrings("HTTP/1.1 502", &share.status);
    try std.testing.expect(std.mem.indexOf(u8, share.body, "nothing was changed") != null);
    const stored = try t.db.listShares(gpa);
    defer db_mod.freeShares(gpa, stored);
    try std.testing.expectEqual(@as(usize, 0), stored.len);
    const user = try t.request("PUT", "/api/users", "{\"name\":\"hal\",\"password\":\"perihelion\"}");
    try std.testing.expectEqualStrings("HTTP/1.1 502", &user.status);
    try std.testing.expectEqual(null, try t.db.findUser(gpa, "hal"));
    try std.testing.expectEqualStrings("HTTP/1.1 502", &(try t.request("DELETE", "/api/users?name=hal", "")).status);
    try std.testing.expectEqualStrings("HTTP/1.1 502", &(try t.request("DELETE", "/api/shares?name=docs", "")).status);
    // Nor are the files' lists passed off as serve's.
    try std.testing.expectEqualStrings("HTTP/1.1 502", &(try t.request("GET", "/api/shares", "")).status);
    try std.testing.expectEqualStrings("HTTP/1.1 502", &(try t.request("GET", "/api/users", "")).status);
    // And activity it can't read is unavailable, not "serve isn't running".
    const act = try t.request("GET", "/api/activity", "");
    try std.testing.expectEqualStrings("HTTP/1.1 502", &act.status);
    try std.testing.expect(std.mem.indexOf(u8, act.body, "unavailable") != null);
    try std.testing.expect(std.mem.indexOf(u8, act.body, "smb_running") == null);

    // Once it answers, the change goes through.
    t.serve.lists_fail = false;
    t.serve.tabbed_share = false;
    try std.testing.expectEqualStrings("HTTP/1.1 200", &(try t.request("PUT", "/api/users", "{\"name\":\"hal\",\"password\":\"perihelion\"}")).status);
}

test "a kick says whether serve runs, couldn't be asked, or has no such connection" {
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    var t: TestConsole = undefined;
    try t.init();
    defer t.deinit();
    const sock = t.admin.control;
    defer t.admin.control = sock;
    // serve answers, and has no connection 9.
    try std.testing.expectEqualStrings("HTTP/1.1 404", &(try t.request("POST", "/api/kick", "{\"id\":9}")).status);
    // serve can't be asked: 502, as for its lists.
    const long: [200]u8 = @splat('x');
    t.admin.control = &long;
    try std.testing.expectEqualStrings("HTTP/1.1 502", &(try t.request("POST", "/api/kick", "{\"id\":9}")).status);
    // No serve: nothing to kick.
    t.admin.control = null;
    try std.testing.expectEqualStrings("HTTP/1.1 503", &(try t.request("POST", "/api/kick", "{\"id\":9}")).status);
}

test "a new password ends the user's SMB sessions" {
    var t: TestConsole = undefined;
    try t.init();
    defer t.deinit();
    t.serve.same_files = true;
    t.serve.tabbed_share = false;
    const first = try t.request("PUT", "/api/users", "{\"name\":\"hal\",\"password\":\"perihelion\"}");
    try std.testing.expectEqualStrings("HTTP/1.1 200", &first.status);
    try std.testing.expectEqual(@as(usize, 1), t.serve.user_calls.load(.acquire));
    // Rotating it drops whoever signed in with the old one.
    const rotated = try t.request("PUT", "/api/users", "{\"name\":\"HAL\",\"password\":\"aphelion\"}");
    try std.testing.expectEqualStrings("HTTP/1.1 200", &rotated.status);
    try std.testing.expect(std.mem.indexOf(u8, rotated.body, "\"disconnected\":1") != null);
    try std.testing.expectEqual(@as(usize, 2), t.serve.user_calls.load(.acquire));
    // The name keeps its stored spelling.
    const u = (try t.db.findUser(std.testing.allocator, "hal")).?;
    defer std.testing.allocator.free(u.name);
    try std.testing.expectEqualStrings("hal", u.name);
    try std.testing.expect(u.has_password);
    // No password given changes nothing, and tells nothing.
    try std.testing.expectEqualStrings("HTTP/1.1 200", &(try t.request("PUT", "/api/users", "{\"name\":\"hal\"}")).status);
    try std.testing.expectEqual(@as(usize, 2), t.serve.user_calls.load(.acquire));
    try std.testing.expectEqualStrings("HTTP/1.1 200", &(try t.request("PUT", "/api/users", "{\"name\":\"hal\",\"no_password\":true}")).status);
    // A settings change reports the connections serve dropped.
    const set = try t.request("PUT", "/api/settings", "{\"encrypt\":true}");
    try std.testing.expectEqualStrings("HTTP/1.1 200", &set.status);
    try std.testing.expectEqualStrings("{\"ok\":true,\"disconnected\":2}", set.body);
    try std.testing.expectEqual(@as(usize, 3), t.serve.user_calls.load(.acquire));
}

test "a change serve didn't apply is saved, with a warning saying so" {
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    var t: TestConsole = undefined;
    try t.init();
    defer t.deinit();
    t.serve.same_files = true;
    t.serve.tabbed_share = false;
    t.serve.settings_fail = true;
    // Two keys, written together.
    const set = try t.request("PUT", "/api/settings", "{\"encrypt\":true,\"workgroup\":\"HOME\"}");
    try std.testing.expectEqualStrings("HTTP/1.1 200", &set.status);
    try std.testing.expectEqualStrings("{\"ok\":true,\"disconnected\":0,\"warning\":\"The change is saved, but the running serve didn't apply it: it can't read its files; its log says why\"}", set.body);
    const wg = (try t.db.getSetting(std.testing.allocator, "workgroup")).?;
    defer std.testing.allocator.free(wg);
    try std.testing.expectEqualStrings("HOME", wg);
    // A serve that has gone: no warning, the next one reads the files.
    t.admin.control = null;
    try std.testing.expectEqualStrings("{\"ok\":true,\"disconnected\":0}", (try t.request("PUT", "/api/settings", "{\"encrypt\":false}")).body);
}

test "a list serve couldn't make says so, not that it wasn't asked" {
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    var t: TestConsole = undefined;
    try t.init();
    defer t.deinit();
    t.serve.lists_fail = true;
    const list = try t.request("GET", "/api/users", "");
    try std.testing.expectEqualStrings("HTTP/1.1 502", &list.status);
    try std.testing.expectEqualStrings("{\"error\":\"the running serve couldn't list its users: Unavailable\"}", list.body);
}

test "the page runs only its own script, named by hash" {
    // The policy's script-src is the hash alone.
    var it = std.mem.splitSequence(u8, page_csp, "; ");
    var script_src: ?[]const u8 = null;
    while (it.next()) |d| if (std.mem.startsWith(u8, d, "script-src ")) {
        script_src = d;
    };
    try std.testing.expectEqualStrings("script-src " ++ script_hash, script_src.?);
    // The hash is of exactly the script element's text, as browsers take it
    // (CSP 3, "does element match source list").
    const start = std.mem.indexOf(u8, index_html, "<script>").? + "<script>".len;
    const end = std.mem.indexOf(u8, index_html, "</script>").?;
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(index_html[start..end], &digest, .{});
    var b64: [44]u8 = undefined;
    try std.testing.expectEqualStrings(std.base64.standard.Encoder.encode(&b64, &digest), script_hash["'sha256-".len .. script_hash.len - 1]);
    // Nothing else on the page is script the hash would have to allow: no
    // event-handler attributes and no javascript: URLs.
    const markup = index_html[0..start];
    try std.testing.expect(std.ascii.findIgnoreCase(markup, "javascript:") == null);
    var i: usize = 0;
    while (std.mem.indexOfPos(u8, markup, i, " on")) |at| : (i = at + 1) {
        var j = at + 3;
        while (j < markup.len and std.ascii.isAlphabetic(markup[j])) j += 1;
        try std.testing.expect(!(j > at + 3 and j < markup.len and markup[j] == '='));
    }

    // And the page is served with it.
    var t: TestConsole = undefined;
    try t.init();
    defer t.deinit();
    try t.w.interface.writeAll("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    try t.w.interface.flush();
    const head = try readHead(&t.r.interface);
    try std.testing.expect(std.mem.indexOf(u8, head, "content-security-policy: " ++ page_csp ++ "\r\n") != null);
}

test "stopping the console doesn't wait out a request blocked on serve" {
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dbuf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = dbuf[0..try tmp.dir.realPath(io, &dbuf)];
    var sbuf: [std.fs.max_path_bytes]u8 = undefined;
    const sock = try std.fmt.bufPrint(&sbuf, "{s}/c.sock", .{dir});
    if (sock.len > control.max_path) return error.SkipZigTest;
    // A serve that takes requests and never answers.
    var silent = try (try net.UnixAddress.init(sock)).listen(io, .{});
    defer silent.deinit(io);
    var db = try Db.memory(gpa, io);
    defer db.close();
    var a: Admin = .{ .gpa = gpa, .io = io, .db = &db, .control = sock };
    defer a.deinit();
    try a.start(try net.IpAddress.parse("127.0.0.1", 0));
    var link_buf: [128]u8 = undefined;
    const link = a.signInLink(&link_buf).?;
    const session = (try a.signIn(link[std.mem.indexOf(u8, link, "#token=").? + 7 ..])).?;
    var listener = try (try net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{});
    defer listener.deinit(io);
    const s = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer s.close(io);
    const conn = try listener.accept(io);
    try std.testing.expect(a.admit(conn.socket.address));
    var task = try io.concurrent(Admin.connMain, .{ &a, conn });
    var wbuf: [256]u8 = undefined;
    var w = s.writer(io, &wbuf);
    try w.interface.print("DELETE /api/shares?name=docs HTTP/1.1\r\nHost: localhost\r\nX-Zsmbd: 1\r\nAuthorization: Bearer {s}\r\n\r\n", .{&session});
    try w.interface.flush();
    // The console is asking serve.
    const held = try silent.accept(io);
    defer held.close(io);
    const start = Io.Clock.awake.now(io);
    task.cancel(io);
    const ms = start.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
    try std.testing.expect(ms < 1000);
}
