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
const control = @import("../control/control.zig");

const index_html = @embedFile("index.html");
const session_ttl_ms: i64 = 12 * 60 * 60 * 1000;
const max_body = 64 * 1024;
const max_conns = 64;

/// What the activity view shows when no `serve` answers.
const no_activity =
    \\{"connections":[],"events":[],"stats":{},"smb_running":false}
;

/// A sign-in or session token: 32 random bytes as hex.
pub const Token = [64]u8;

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
    /// Every read and write on a console connection, including the wait for
    /// the next request on a kept-alive one, gives up after this, so idle or
    /// stalled clients can't hold the `max_conns` connections.
    io_timeout: Io.Clock.Duration = .{ .raw = .fromSeconds(30), .clock = .awake },
    /// Open HTTP connections, each a task; at most `max_conns`.
    conns: std.atomic.Value(u32) = .init(0),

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
        r.accepting = try a.io.concurrent(acceptLoop, .{ a, r });
        a.running = r;
        a.loopback.store(isLoopback(addr), .release);
        std.log.info("zsmbd {s}: admin web UI on http://{f}/", .{ @import("build_options").version, addr });
        if (!isLoopback(addr)) std.log.warn("the web console on {f} is plain HTTP: its sign-in token, session tokens, and passwords cross the network readable; put TLS in front of it or reach it through an SSH tunnel", .{addr});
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
    }

    fn acceptLoop(a: *Admin, r: *Running) void {
        while (true) {
            const stream = r.server.accept(a.io) catch |e| {
                if (e == error.Canceled) return;
                std.log.warn("admin accept: {s}", .{@errorName(e)});
                continue;
            };
            if (a.conns.fetchAdd(1, .acq_rel) >= max_conns) {
                _ = a.conns.fetchSub(1, .acq_rel);
                stream.close(a.io);
                continue;
            }
            r.conns.concurrent(a.io, connMain, .{ a, stream }) catch {
                _ = a.conns.fetchSub(1, .acq_rel);
                stream.close(a.io);
            };
        }
    }

    fn connMain(a: *Admin, stream: net.Stream) void {
        defer _ = a.conns.fetchSub(1, .acq_rel);
        defer stream.close(a.io);
        var rbuf: [16 * 1024]u8 = undefined;
        // Requests carry tokens and passwords.
        defer std.crypto.secureZero(u8, &rbuf);
        var wbuf: [16 * 1024]u8 = undefined;
        var r: timed.Reader = .init(stream, a.io, &rbuf);
        r.timeout = .{ .duration = a.io_timeout };
        var w: timed.Writer = .init(stream, a.io, &wbuf, .{ .duration = a.io_timeout });
        var hs = http.Server.init(&r.interface, &w.interface);
        while (true) {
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
                .{ .name = "content-security-policy", .value = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'" },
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

    /// Tells `serve` about a change (`share NAME`, `user NAME`, or
    /// `settings`) and returns how many connections it dropped; 0 when no
    /// `serve` answers, which then sees the change at its next connection.
    fn tell(a: *Admin, comptime fmt: []const u8, args: anytype) usize {
        const path = a.control orelse return 0;
        var line: [control.max_line]u8 = undefined;
        const text = std.fmt.bufPrint(&line, fmt, args) catch return 0;
        var buf: [control.reply_max]u8 = undefined;
        switch (control.notify(a.io, path, text, &buf)) {
            .done => |n| return n,
            .no_server => {},
            .refused => |why| std.log.warn("serve refused `{s}`: {s}", .{ text, why }),
            .denied => std.log.warn("serve was not told `{s}`: permission denied on {s}", .{ text, path }),
            .failed => |why| std.log.warn("serve was not told `{s}`: {s}", .{ text, why }),
        }
        return 0;
    }

    /// The lines `serve` gives for `what`, in `arena`; null when none answers.
    fn fromServe(a: *Admin, arena: Allocator, what: control.List) ?[]u8 {
        const path = a.control orelse return null;
        var buf: [control.reply_max]u8 = undefined;
        return switch (control.fetchList(a.io, arena, path, what, &buf)) {
            .lines => |l| l,
            .no_server => null,
            .denied => blk: {
                std.log.warn("serve was not asked for its {t}: permission denied on {s}", .{ what, path });
                break :blk null;
            },
            .failed => |why| blk: {
                std.log.warn("serve was not asked for its {t}: {s}", .{ what, why });
                break :blk null;
            },
        };
    }

    /// The running `serve`'s shares, ephemeral ones included; else the
    /// configuration file's.
    fn shares(a: *Admin, arena: Allocator) ![]db_mod.Share {
        const lines = a.fromServe(arena, .shares) orelse return a.db.listShares(arena);
        var out: std.ArrayList(db_mod.Share) = .empty;
        var it = std.mem.splitScalar(u8, lines, '\n');
        while (it.next()) |l| if (l.len > 0) try out.append(arena, control.parseShareLine(l) orelse return error.BadReply);
        return out.items;
    }

    /// The running `serve`'s users, ephemeral ones included; else the
    /// users file's.
    fn users(a: *Admin, arena: Allocator) ![]db_mod.User {
        const lines = a.fromServe(arena, .users) orelse return a.db.listUsers(arena);
        var out: std.ArrayList(db_mod.User) = .empty;
        var it = std.mem.splitScalar(u8, lines, '\n');
        while (it.next()) |l| if (l.len > 0) try out.append(arena, control.parseUserLine(l) orelse return error.BadReply);
        return out.items;
    }

    /// Whether `name` is one of the running `serve`'s ephemeral shares,
    /// which can't change.
    fn ephemeralShare(a: *Admin, arena: Allocator, name: []const u8) !bool {
        for (try a.shares(arena)) |x| if (x.ephemeral and std.ascii.eqlIgnoreCase(x.name, name)) return true;
        return false;
    }

    fn ephemeralUser(a: *Admin, arena: Allocator, name: []const u8) !bool {
        for (try a.users(arena)) |x| if (x.ephemeral and std.ascii.eqlIgnoreCase(x.name, name)) return true;
        return false;
    }

    /// Whether a change to `part` reaches the running `serve` (or none
    /// runs); if not, answers 409 (it reads that part elsewhere) or 502
    /// (it couldn't be asked) and returns false, before anything changes.
    fn reaches(a: *Admin, req: *http.Server.Request, arena: Allocator, part: db_mod.Part) !bool {
        const path = a.control orelse return true;
        const mine = try a.db.source(arena, part);
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        switch (control.reach(a.io, arena, path, part, mine, &buf)) {
            .same, .no_server, .denied => return true,
            .elsewhere => |theirs| {
                var msg: [2 * std.fs.max_path_bytes + 256]u8 = undefined;
                try respondError(req, .conflict, control.elsewhereMessage(&msg, part, theirs, mine));
            },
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

    fn activity(a: *Admin, req: *http.Server.Request, arena: Allocator) !void {
        const json = if (a.fromServe(arena, .activity)) |l| std.mem.trimEnd(u8, l, "\n") else no_activity;
        return req.respond(json, .{ .extra_headers = &json_headers });
    }

    fn kick(a: *Admin, req: *http.Server.Request, arena: Allocator, body: []const u8) !void {
        const In = struct { id: u64 };
        const in = std.json.parseFromSliceLeaky(In, arena, body, .{ .ignore_unknown_fields = true }) catch
            return respondError(req, .bad_request, "expected {\"id\"}");
        const path = a.control orelse return respondError(req, .service_unavailable, "serve isn't running");
        var line: [control.max_line]u8 = undefined;
        var buf: [control.reply_max]u8 = undefined;
        return switch (control.notify(a.io, path, try std.fmt.bufPrint(&line, "kick {d}", .{in.id}), &buf)) {
            .done => respondJson(req, arena, .{ .ok = true }),
            .refused => respondError(req, .not_found, "no such connection"),
            .no_server => respondError(req, .service_unavailable, "serve isn't running"),
            .denied => respondError(req, .service_unavailable, "permission denied on serve's control socket"),
            .failed => |why| respondError(req, .service_unavailable, why),
        };
    }

    fn listShares(a: *Admin, req: *http.Server.Request, arena: Allocator) !void {
        return respondJson(req, arena, try a.shares(arena));
    }

    fn putShare(a: *Admin, req: *http.Server.Request, arena: Allocator, body: []const u8) !void {
        const in = std.json.parseFromSliceLeaky(ShareIn, arena, body, .{ .ignore_unknown_fields = true }) catch
            return respondError(req, .bad_request, "expected {\"name\",\"path\",...}");
        auth.validateShareName(in.name) catch |e| return respondError(req, .bad_request, auth.describe(e));
        auth.validateSharePath(arena, in.path) catch |e| return respondError(req, .bad_request, auth.describe(e));
        auth.validateComment(in.comment) catch |e| return respondError(req, .bad_request, auth.describe(e));
        if (try a.ephemeralShare(arena, in.name)) return a.respondStoreError(req, error.Ephemeral);
        if (!try a.reaches(req, arena, .config)) return;
        a.db.putShare(.{ .name = in.name, .path = in.path, .comment = in.comment, .read_only = in.read_only, .guest_ok = in.guest_ok }) catch |e|
            return a.respondStoreError(req, e);
        // Tightening revokes access clients already have, so they reconnect
        // under the new rules; relaxing changes apply to new connections.
        const disconnected = a.tell("share {s}", .{in.name});
        return respondJson(req, arena, .{ .ok = true, .disconnected = disconnected });
    }

    fn deleteShare(a: *Admin, req: *http.Server.Request, arena: Allocator, query: []const u8) !void {
        const name = try queryParam(arena, query, "name") orelse return respondError(req, .bad_request, "missing name");
        if (try a.ephemeralShare(arena, name)) return a.respondStoreError(req, error.Ephemeral);
        if (!try a.reaches(req, arena, .config)) return;
        if (!(a.db.deleteShare(name) catch |e| return a.respondStoreError(req, e))) return respondError(req, .not_found, "no such share");
        const disconnected = a.tell("share {s}", .{name});
        return respondJson(req, arena, .{ .ok = true, .disconnected = disconnected });
    }

    fn listUsers(a: *Admin, req: *http.Server.Request, arena: Allocator) !void {
        return respondJson(req, arena, try a.users(arena));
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
        // Everything that can be refused is, before the first change, so a
        // refused request changes nothing.
        if (try a.ephemeralUser(arena, in.name)) return a.respondStoreError(req, error.Ephemeral);
        const existing = a.db.findUser(arena, in.name) catch |e| return a.respondStoreError(req, e);
        if (existing == null) auth.validateUserName(in.name) catch |e| return respondError(req, .bad_request, auth.describe(e));
        if (!try a.reaches(req, arena, .users)) return;
        if (existing == null) auth.addUser(a.db, in.name) catch |e| return a.respondStoreError(req, e);
        if (in.no_password) auth.clearPassword(a.gpa, a.db, in.name) catch |e| return a.respondStoreError(req, e);
        if (pw) |p| auth.setPassword(a.gpa, a.db, in.name, p) catch |e| return a.respondStoreError(req, e);
        // Losing the password ends the user's SMB connections.
        if (in.no_password) _ = a.tell("user {s}", .{in.name});
        return respondJson(req, arena, .{ .ok = true });
    }

    fn deleteUser(a: *Admin, req: *http.Server.Request, arena: Allocator, query: []const u8) !void {
        const name = try queryParam(arena, query, "name") orelse return respondError(req, .bad_request, "missing name");
        if (try a.ephemeralUser(arena, name)) return a.respondStoreError(req, error.Ephemeral);
        if (!try a.reaches(req, arena, .users)) return;
        auth.deleteUser(a.db, name) catch |e| switch (e) {
            error.NotFound => return respondError(req, .not_found, "no such user"),
            else => return a.respondStoreError(req, e),
        };
        _ = a.tell("user {s}", .{name});
        return respondJson(req, arena, .{ .ok = true });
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
        // Validate everything first so a bad value changes nothing.
        var values: std.ArrayList(struct { key: []const u8, value: []const u8 }) = .empty;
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
        for (values.items) |kv| a.db.setSetting(kv.key, kv.value) catch |e| return a.respondStoreError(req, e);
        _ = a.tell("settings", .{});
        return respondJson(req, arena, .{ .ok = true });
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

fn isLoopback(addr: net.IpAddress) bool {
    return switch (addr) {
        .ip4 => |x| x.bytes[0] == 127,
        .ip6 => |x| std.mem.eql(u8, &x.bytes, &(@as([15]u8, @splat(0)) ++ [_]u8{1})),
    };
}

/// A Host header naming this machine by its loopback name or address,
/// with or without a port.
fn loopbackHost(host: []const u8) bool {
    const name = if (std.mem.startsWith(u8, host, "[")) blk: {
        const end = std.mem.indexOfScalar(u8, host, ']') orelse return false;
        const rest = host[end + 1 ..];
        if (rest.len > 0 and rest[0] != ':') return false;
        break :blk host[0 .. end + 1];
    } else host[0 .. std.mem.indexOfScalar(u8, host, ':') orelse host.len];
    if (std.ascii.eqlIgnoreCase(name, "localhost") or std.mem.eql(u8, name, "[::1]")) return true;
    const ip = net.Ip4Address.parse(name, 0) catch return false;
    return ip.bytes[0] == 127;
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
    var a: Admin = .{ .gpa = gpa, .io = io, .db = &db, .io_timeout = .{ .raw = .fromMilliseconds(100), .clock = .awake } };
    defer a.deinit();
    // One connection, as the accept loop starts it.
    var listener = try (try net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{});
    defer listener.deinit(io);
    const s = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer s.close(io);
    a.conns.store(1, .release);
    var t = try io.concurrent(Admin.connMain, .{ &a, try listener.accept(io) });
    defer t.await(io);
    var wbuf: [64]u8 = undefined;
    var w = s.writer(io, &wbuf);
    try w.interface.writeAll("GET / HTTP/1.1\r\nHost: localhost\r\n");
    try w.interface.flush();
    var buf: [1]u8 = undefined;
    var r = s.reader(io, &buf);
    try std.testing.expectError(error.EndOfStream, r.interface.takeByte());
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
    a.conns.store(1, .release);
    var t = try io.concurrent(Admin.connMain, .{ &a, try listener.accept(io) });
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

    /// The stand-in `serve`: settings and shares from /etc/zsmbd.conf,
    /// users from stdin, and one share whose name a hand edit gave a tab.
    const Serve = struct {
        fn share(_: ?*anyopaque, _: []const u8) usize {
            return 0;
        }
        fn settings(_: ?*anyopaque) void {}
        fn kick(_: ?*anyopaque, _: u64) bool {
            return false;
        }
        fn users(_: ?*anyopaque, gpa: Allocator) anyerror![]db_mod.User {
            return gpa.alloc(db_mod.User, 0);
        }
        fn shares(_: ?*anyopaque, gpa: Allocator) anyerror![]db_mod.Share {
            const out = try gpa.alloc(db_mod.Share, 1);
            errdefer gpa.free(out);
            out[0] = try (db_mod.Share{ .name = "da\tta", .path = "/srv" }).dupe(gpa);
            return out;
        }
        fn activity(_: ?*anyopaque, gpa: Allocator) anyerror![]u8 {
            return gpa.dupe(u8, "{}\n");
        }
        fn source(_: ?*anyopaque, gpa: Allocator, part: db_mod.Part) anyerror!db_mod.Source {
            return switch (part) {
                .config => .{ .file = try gpa.dupe(u8, "/etc/zsmbd.conf") },
                .users => .stdin,
            };
        }
        const hooks: control.Hooks = .{ .share = share, .user = share, .settings = settings, .kick = kick, .users = users, .shares = shares, .activity = activity, .source = source };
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
        t.listener = try control.Listener.start(gpa, io, sock, Serve.hooks);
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
        t.admin.conns.store(1, .release);
        t.task = try io.concurrent(Admin.connMain, .{ &t.admin, try t.http_listener.accept(io) });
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
