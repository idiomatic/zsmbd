//! Embedded admin web server: a single-page UI plus a small JSON API for
//! shares, users, settings and live activity.
//!
//! Security model: admin users log in with their password (argon2id) and get
//! an HttpOnly, SameSite=Strict session cookie. Every state-changing request
//! must also carry the header `X-Zsmbd: 1`; browsers won't send a custom
//! header cross-origin without a CORS preflight, which this server never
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

const index_html = @embedFile("index.html");
/// crypto.ntHash compiled to WebAssembly (src/nthash_wasm.zig), so the page
/// can hash SMB passwords before sending them.
const nthash_wasm = @import("nthash_wasm").bytes;
const cookie_name = "zsmbd_session";
const session_ttl_ms: i64 = 12 * 60 * 60 * 1000;
const max_body = 64 * 1024;
const max_conns = 64;

/// Hooks into the running SMB server. The defaults report no activity, so the
/// admin server works on its own (e.g. before the SMB side is wired up).
pub const Live = struct {
    ctx: ?*anyopaque = null,
    /// Write a JSON object of the form
    /// {"connections":[...],"events":[...],"stats":{...}} — see index.html
    /// (`renderActivity`) for the fields the UI reads.
    writeActivity: *const fn (ctx: ?*anyopaque, gpa: Allocator, w: *Io.Writer) anyerror!void = emptyActivity,
    /// Drop a client connection; returns false if it no longer exists.
    kick: *const fn (ctx: ?*anyopaque, conn_id: u64) bool = noKick,
    /// Settings changed in the database; reload them.
    reload: *const fn (ctx: ?*anyopaque) void = noReload,
    /// A share changed in the store (or was deleted): drop the connections
    /// whose access that tightens, and with `kick`, those that a relaxing
    /// change leaves acting on the old rules. Returns how many were dropped.
    shareChanged: *const fn (ctx: ?*anyopaque, share: []const u8, kick: db_mod.Kick) usize = noShareChange,
    /// A user changed in the store (or was deleted): drop their connections
    /// if they lost SMB access. Returns how many were dropped.
    userChanged: *const fn (ctx: ?*anyopaque, name: []const u8) usize = noChange,

    fn emptyActivity(_: ?*anyopaque, _: Allocator, w: *Io.Writer) anyerror!void {
        try w.writeAll(
            \\{"connections":[],"events":[],"stats":{},"smb_running":false}
        );
    }
    fn noKick(_: ?*anyopaque, _: u64) bool {
        return false;
    }
    fn noReload(_: ?*anyopaque) void {}
    fn noChange(_: ?*anyopaque, _: []const u8) usize {
        return 0;
    }
    fn noShareChange(_: ?*anyopaque, _: []const u8, _: db_mod.Kick) usize {
        return 0;
    }
};

/// `password` fingerprints the user's web password hash at sign-in, so a
/// session ends once that password changes, however it changed.
const WebSession = struct { user: []u8, expires_ms: i64, password: [32]u8 };

fn passwordPrint(web_hash: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(web_hash, &out, .{});
    return out;
}

/// A listening console: its socket and whether it is being stopped.
const Running = struct {
    server: net.Server,
    addr: net.IpAddress,
    stopping: std.atomic.Value(bool) = .init(false),
};

/// The body of `PUT /api/shares`. `kick` ("writable" or "guests"; "none" or
/// absent for neither) also drops the clients a relaxing change leaves on
/// the old rules; it is not stored.
const ShareIn = struct { name: []const u8, path: []const u8, comment: []const u8 = "", read_only: bool = false, guest_ok: bool = false, kick: db_mod.Kick = .none };

fn parseShareIn(arena: Allocator, body: []const u8) !ShareIn {
    return std.json.parseFromSliceLeaky(ShareIn, arena, body, .{ .ignore_unknown_fields = true });
}

pub const Admin = struct {
    gpa: Allocator,
    io: Io,
    db: *Db,
    live: Live = .{},
    mutex: Io.Mutex = .init,
    sessions: std.StringHashMapUnmanaged(WebSession) = .empty,
    /// The listening console, null while stopped (guarded by `mutex`).
    running: ?*Running = null,
    /// Where the console last listened, for a restart without an address.
    last_addr: ?net.IpAddress = null,
    /// Counts stops, so connections of an earlier run end.
    generation: std.atomic.Value(u32) = .init(0),
    /// The console listens on a loopback address, so requests must name it.
    loopback: std.atomic.Value(bool) = .init(false),
    /// Every read and write on a console connection, including the wait for
    /// the next request on a kept-alive one, gives up after this, so idle or
    /// stalled clients can't hold the `max_conns` connections.
    io_timeout: Io.Clock.Duration = .{ .raw = .fromSeconds(30), .clock = .awake },
    /// Open HTTP connections, each a thread; at most `max_conns`.
    conns: std.atomic.Value(u32) = .init(0),
    /// One sign-in at a time: each costs an argon2id hash (19 MiB), and a
    /// failure's delay is served while holding it, so password guesses
    /// can't run in parallel.
    login_mutex: Io.Mutex = .init,

    fn nowMs(a: *Admin) i64 {
        return Io.Clock.real.now(a.io).toMilliseconds();
    }

    /// Starts the console on `addr` on its own thread. Fails if it is
    /// already running or the address can't be bound.
    pub fn start(a: *Admin, addr: net.IpAddress) !void {
        a.mutex.lockUncancelable(a.io);
        defer a.mutex.unlock(a.io);
        if (a.running != null) return error.AlreadyRunning;
        const r = try a.gpa.create(Running);
        errdefer a.gpa.destroy(r);
        const server = try addr.listen(a.io, .{ .reuse_address = true });
        // The bound address (port 0 becomes a real one), which `stop` dials
        // to wake the accept thread.
        r.* = .{ .server = server, .addr = server.socket.address };
        errdefer r.server.deinit(a.io);
        const t = try std.Thread.spawn(.{}, acceptMain, .{ a, r });
        t.detach();
        a.running = r;
        a.last_addr = addr;
        a.loopback.store(isLoopback(addr), .release);
        std.log.info("zsmbd {s}: admin web UI on http://{f}/", .{ @import("build_options").version, addr });
        if (!isLoopback(addr)) std.log.warn("the web console on {f} is plain HTTP: passwords and session cookies cross the network readable; put TLS in front of it or reach it through an SSH tunnel", .{addr});
    }

    /// Stops the console: no new connections, no sessions. Returns false if
    /// it wasn't running.
    pub fn stop(a: *Admin) bool {
        a.mutex.lockUncancelable(a.io);
        const r = a.running orelse {
            a.mutex.unlock(a.io);
            return false;
        };
        a.running = null;
        r.stopping.store(true, .release);
        _ = a.generation.fetchAdd(1, .acq_rel);
        a.clearSessionsLocked();
        a.mutex.unlock(a.io);
        // Wake the accept thread, which closes the listener and frees `r`.
        var wake = r.addr;
        switch (wake) {
            .ip4 => |*x| if (std.mem.allEqual(u8, &x.bytes, 0)) {
                x.bytes = .{ 127, 0, 0, 1 };
            },
            .ip6 => |*x| if (std.mem.allEqual(u8, &x.bytes, 0)) {
                x.bytes[15] = 1;
            },
        }
        if (wake.connect(a.io, .{ .mode = .stream })) |s| s.close(a.io) else |_| {}
        std.log.info("zsmbd: admin web UI stopped", .{});
        return true;
    }

    pub fn isRunning(a: *Admin) bool {
        a.mutex.lockUncancelable(a.io);
        defer a.mutex.unlock(a.io);
        return a.running != null;
    }

    /// Stops the console when no user can sign in to it any more, since
    /// nothing could use it. Returns true if it stopped.
    pub fn stopIfNoLogins(a: *Admin) bool {
        const stored = a.db.countWebUsers() catch return false;
        if (stored > 0 or a.db.hasEphemeralWebLogin()) return false;
        return a.stop();
    }

    fn acceptMain(a: *Admin, r: *Running) void {
        defer {
            r.server.deinit(a.io);
            a.gpa.destroy(r);
        }
        while (!r.stopping.load(.acquire)) {
            const stream = r.server.accept(a.io) catch |e| {
                if (r.stopping.load(.acquire)) return;
                std.log.warn("admin accept: {s}", .{@errorName(e)});
                continue;
            };
            if (r.stopping.load(.acquire)) {
                stream.close(a.io);
                return;
            }
            if (a.conns.fetchAdd(1, .acq_rel) >= max_conns) {
                _ = a.conns.fetchSub(1, .acq_rel);
                stream.close(a.io);
                continue;
            }
            const t = std.Thread.spawn(.{}, connMain, .{ a, stream }) catch {
                _ = a.conns.fetchSub(1, .acq_rel);
                stream.close(a.io);
                continue;
            };
            t.detach();
        }
    }

    fn connMain(a: *Admin, stream: net.Stream) void {
        defer _ = a.conns.fetchSub(1, .acq_rel);
        defer stream.close(a.io);
        var rbuf: [16 * 1024]u8 = undefined;
        // Requests carry passwords (sign-in, password changes).
        defer std.crypto.secureZero(u8, &rbuf);
        var wbuf: [16 * 1024]u8 = undefined;
        var r: timed.Reader = .init(stream, a.io, &rbuf);
        r.timeout = .{ .duration = a.io_timeout };
        var w: timed.Writer = .init(stream, a.io, &wbuf, .{ .duration = a.io_timeout });
        var hs = http.Server.init(&r.interface, &w.interface);
        const gen = a.generation.load(.acquire);
        while (true) {
            var req = hs.receiveHead() catch return;
            if (a.generation.load(.acquire) != gen) return;
            a.handle(&req) catch |e| {
                std.log.warn("admin request failed: {s}", .{@errorName(e)});
                return;
            };
            // A response that left the body unread closes the connection.
            if (!req.head.keep_alive or hs.reader.state != .ready) return;
        }
    }

    // ------------------------------------------------------------ sessions

    fn newSession(a: *Admin, user: []const u8, web_hash: []const u8) ![64]u8 {
        // From the OS's entropy, not a process-held RNG.
        var raw: [32]u8 = undefined;
        try a.io.randomSecure(&raw);
        const token = std.fmt.bytesToHex(raw, .lower);
        const key = try a.gpa.dupe(u8, &token);
        errdefer a.gpa.free(key);
        const u = try a.gpa.dupe(u8, user);
        errdefer a.gpa.free(u);
        a.mutex.lockUncancelable(a.io);
        defer a.mutex.unlock(a.io);
        a.pruneLocked();
        try a.sessions.put(a.gpa, key, .{ .user = u, .expires_ms = a.nowMs() + session_ttl_ms, .password = passwordPrint(web_hash) });
        return token;
    }

    fn pruneLocked(a: *Admin) void {
        const now = a.nowMs();
        var it = a.sessions.iterator();
        while (it.next()) |e| {
            if (e.value_ptr.expires_ms < now) {
                const k = e.key_ptr.*;
                a.gpa.free(e.value_ptr.user);
                a.sessions.removeByPtr(e.key_ptr);
                a.gpa.free(k);
                it = a.sessions.iterator();
            }
        }
    }

    /// Returns a copy of the logged-in user's name and extends the session,
    /// or ends it if the user is gone or has another web password now (a
    /// change from the CLI, a hand edit, or another process).
    fn sessionUser(a: *Admin, gpa: Allocator, token: []const u8) !?[]u8 {
        const user, const password = blk: {
            a.mutex.lockUncancelable(a.io);
            defer a.mutex.unlock(a.io);
            const s = a.sessions.getPtr(token) orelse return null;
            const now = a.nowMs();
            if (s.expires_ms < now) return null;
            s.expires_ms = now + session_ttl_ms;
            break :blk .{ try gpa.dupe(u8, s.user), s.password };
        };
        const current = try a.db.userAuth(a.gpa, user);
        defer if (current) |u| u.free(a.gpa);
        const same = if (current) |u| u.web_hash.len > 0 and std.crypto.timing_safe.eql([32]u8, passwordPrint(u.web_hash), password) else false;
        if (!same) {
            a.endSession(token);
            gpa.free(user);
            return null;
        }
        return user;
    }

    fn endSession(a: *Admin, token: []const u8) void {
        a.mutex.lockUncancelable(a.io);
        defer a.mutex.unlock(a.io);
        if (a.sessions.fetchRemove(token)) |kv| {
            a.gpa.free(kv.value.user);
            a.gpa.free(kv.key);
        }
    }

    /// A user changed in the store by another process (the control socket):
    /// end their sessions if they lost the web password, and stop the
    /// console if nobody can sign in any more.
    pub fn userChanged(a: *Admin, name: []const u8) void {
        const u = a.db.userAuth(a.gpa, name) catch return;
        if (u) |x| {
            defer x.free(a.gpa);
            if (x.web_hash.len == 0) a.endUserSessions(name);
        } else a.endUserSessions(name);
        _ = a.stopIfNoLogins();
    }

    fn clearSessionsLocked(a: *Admin) void {
        var it = a.sessions.iterator();
        while (it.next()) |e| {
            a.gpa.free(e.value_ptr.user);
            a.gpa.free(e.key_ptr.*);
        }
        a.sessions.clearRetainingCapacity();
    }

    /// Drop sessions of a user (after deletion or demotion).
    fn endUserSessions(a: *Admin, user: []const u8) void {
        a.mutex.lockUncancelable(a.io);
        defer a.mutex.unlock(a.io);
        var again = true;
        while (again) {
            again = false;
            var it = a.sessions.iterator();
            while (it.next()) |e| {
                if (std.ascii.eqlIgnoreCase(e.value_ptr.user, user)) {
                    const k = e.key_ptr.*;
                    a.gpa.free(e.value_ptr.user);
                    a.sessions.removeByPtr(e.key_ptr);
                    a.gpa.free(k);
                    again = true;
                    break;
                }
            }
        }
    }

    // ------------------------------------------------------------ request handling

    fn handle(a: *Admin, req: *http.Server.Request) !void {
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
            } else if (std.ascii.eqlIgnoreCase(h.name, "cookie")) {
                if (cookieValue(h.value, cookie_name)) |v| token = try arena.dupe(u8, v);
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
                .{ .name = "content-security-policy", .value = "default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'" },
            } });
        }
        if (method == .GET and std.mem.eql(u8, path, "/nthash.wasm")) {
            return req.respond(nthash_wasm, .{ .extra_headers = &.{
                .{ .name = "content-type", .value = "application/wasm" },
                .{ .name = "x-content-type-options", .value = "nosniff" },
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
        // Bodies carry passwords; the JSON parsed from them lives in the
        // arena too, which is freed but not wiped.
        defer std.crypto.secureZero(u8, @constCast(body));

        if (method == .POST and std.mem.eql(u8, path, "/api/login")) return a.login(req, arena, body);

        const user = if (token) |t| try a.sessionUser(arena, t) else null;
        if (user == null) return respondError(req, .unauthorized, "not logged in");

        const R = struct {
            fn is(m: http.Method, p: []const u8, want_m: http.Method, want_p: []const u8) bool {
                return m == want_m and std.mem.eql(u8, p, want_p);
            }
        };
        if (R.is(method, path, .POST, "/api/logout")) {
            a.endSession(token.?);
            return req.respond("{}", .{ .extra_headers = &.{
                .{ .name = "content-type", .value = "application/json" },
                .{ .name = "set-cookie", .value = cookie_name ++ "=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0" },
            } });
        }
        if (R.is(method, path, .GET, "/api/me")) return respondJson(req, arena, .{ .user = user.? });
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
        const In = struct { user: []const u8, password: []const u8 };
        const in = std.json.parseFromSliceLeaky(In, arena, body, .{ .ignore_unknown_fields = true }) catch
            return respondError(req, .bad_request, "expected {\"user\",\"password\"}");
        const checked = blk: {
            a.login_mutex.lockUncancelable(a.io);
            defer a.login_mutex.unlock(a.io);
            const n = try auth.checkWebLogin(a.gpa, a.io, a.db, in.user, in.password);
            // Slow down password guessing, for every connection at once.
            if (n == null) a.io.sleep(.fromMilliseconds(750), .awake) catch {};
            break :blk n;
        };
        // Replies go out after the lock: a client that doesn't read them
        // must not hold up everyone else's sign-in.
        const name = checked orelse return respondError(req, .unauthorized, "wrong user name or password, or no web console access");
        defer a.gpa.free(name);
        const u = try a.db.userAuth(a.gpa, name) orelse return respondError(req, .unauthorized, "wrong user name or password, or no web console access");
        defer u.free(a.gpa);
        const token = try a.newSession(name, u.web_hash);
        const cookie = try std.fmt.allocPrint(arena, "{s}={s}; HttpOnly; SameSite=Strict; Path=/; Max-Age={d}", .{ cookie_name, token, @divTrunc(session_ttl_ms, 1000) });
        const json = try std.json.Stringify.valueAlloc(arena, .{ .user = name }, .{});
        return req.respond(json, .{ .extra_headers = &.{
            .{ .name = "content-type", .value = "application/json" },
            .{ .name = "cache-control", .value = "no-store" },
            .{ .name = "set-cookie", .value = cookie },
        } });
    }

    fn activity(a: *Admin, req: *http.Server.Request, arena: Allocator) !void {
        var aw: Io.Writer.Allocating = .init(arena);
        try a.live.writeActivity(a.live.ctx, arena, &aw.writer);
        return req.respond(aw.written(), .{ .extra_headers = &json_headers });
    }

    fn kick(a: *Admin, req: *http.Server.Request, arena: Allocator, body: []const u8) !void {
        const In = struct { id: u64 };
        const in = std.json.parseFromSliceLeaky(In, arena, body, .{ .ignore_unknown_fields = true }) catch
            return respondError(req, .bad_request, "expected {\"id\"}");
        if (!a.live.kick(a.live.ctx, in.id)) return respondError(req, .not_found, "no such connection");
        return respondJson(req, arena, .{ .ok = true });
    }

    fn listShares(a: *Admin, req: *http.Server.Request, arena: Allocator) !void {
        const shares = try a.db.listShares(arena);
        return respondJson(req, arena, shares);
    }

    fn putShare(a: *Admin, req: *http.Server.Request, arena: Allocator, body: []const u8) !void {
        const in = parseShareIn(arena, body) catch
            return respondError(req, .bad_request, "expected {\"name\",\"path\",...}, kick \"none\", \"writable\", or \"guests\"");
        auth.validateShareName(in.name) catch |e| return respondError(req, .bad_request, auth.describe(e));
        auth.validateSharePath(arena, in.path) catch |e| return respondError(req, .bad_request, auth.describe(e));
        auth.validateComment(in.comment) catch |e| return respondError(req, .bad_request, auth.describe(e));
        const ephemeral = a.db.isEphemeralShare(in.name);
        try a.db.putShare(.{ .name = in.name, .path = in.path, .comment = in.comment, .read_only = in.read_only, .guest_ok = in.guest_ok });
        // Tightening revokes access clients already have, so they reconnect
        // under the new rules; relaxing changes apply to new connections,
        // unless `kick` asks for the old ones to be dropped too.
        const disconnected = a.live.shareChanged(a.live.ctx, in.name, in.kick);
        return respondJson(req, arena, .{ .ok = true, .warnings = ephemeralWarning(ephemeral), .disconnected = disconnected });
    }

    fn deleteShare(a: *Admin, req: *http.Server.Request, arena: Allocator, query: []const u8) !void {
        const name = try queryParam(arena, query, "name") orelse return respondError(req, .bad_request, "missing name");
        const ephemeral = a.db.isEphemeralShare(name);
        if (!try a.db.deleteShare(name)) return respondError(req, .not_found, "no such share");
        const disconnected = a.live.shareChanged(a.live.ctx, name, .none);
        return respondJson(req, arena, .{ .ok = true, .warnings = ephemeralWarning(ephemeral), .disconnected = disconnected });
    }

    fn listUsers(a: *Admin, req: *http.Server.Request, arena: Allocator) !void {
        const users = try a.db.listUsers(arena);
        const Out = struct { name: []const u8, access: []const u8, has_smb: bool, has_web: bool, created: i64, ephemeral: bool };
        const out = try arena.alloc(Out, users.len);
        for (users, out) |u, *o| o.* = .{ .name = u.name, .access = auth.accessName(u.has_smb, u.has_web), .has_smb = u.has_smb, .has_web = u.has_web, .created = u.created, .ephemeral = u.ephemeral };
        return respondJson(req, arena, out);
    }

    fn putUser(a: *Admin, req: *http.Server.Request, arena: Allocator, body: []const u8) !void {
        // `smb_password` is the SMB password, or `nt_hash` its NT hash computed in
        // the browser (32 hex digits); `web_password` is the web console
        // password. Empty or absent means unchanged. `no_smb_password` and
        // `no_web_password` clear them. A missing user is created first.
        // Unknown fields are refused, so a misspelled password isn't silently
        // dropped.
        const In = struct { name: []const u8, smb_password: ?[]const u8 = null, nt_hash: ?[]const u8 = null, web_password: ?[]const u8 = null, no_smb_password: bool = false, no_web_password: bool = false };
        const in = std.json.parseFromSliceLeaky(In, arena, body, .{}) catch
            return respondError(req, .bad_request, "expected {\"name\",\"smb_password\" or \"nt_hash\",\"web_password\",\"no_smb_password\",\"no_web_password\"}");
        var nt_hash: ?[16]u8 = null;
        if (in.nt_hash) |h| if (h.len > 0) {
            var nt: [16]u8 = undefined;
            const ok = h.len == 32 and if (std.fmt.hexToBytes(&nt, h)) |_| true else |_| false;
            if (!ok) return respondError(req, .bad_request, auth.describe(error.InvalidNtHash));
            nt_hash = nt;
        };
        const pw: auth.Passwords = .{
            .smb = if (in.smb_password) |p| (if (p.len > 0) p else null) else null,
            .nt_hash = nt_hash,
            .web = if (in.web_password) |p| (if (p.len > 0) p else null) else null,
        };
        if ((in.no_smb_password and pw.hasSmb()) or (in.no_web_password and pw.web != null))
            return respondError(req, .bad_request, "a password can't be both set and cleared");
        // Everything that can be refused is, before the first change, so a
        // refused request changes nothing.
        auth.validatePasswords(pw) catch |e| return respondError(req, .bad_request, auth.describe(e));
        const existing = try a.db.userAuth(arena, in.name);
        if (existing == null) auth.validateUserName(in.name) catch |e| return respondError(req, .bad_request, auth.describe(e));
        const warning = a.changeUser(in.name, existing == null, in.no_smb_password, in.no_web_password, pw) catch |e|
            return respondError(req, .bad_request, auth.describe(e));
        if (existing) |u| if (in.no_web_password or pw.web != null) a.endUserSessions(u.name);
        // Losing the SMB password ends the user's SMB connections.
        if (in.no_smb_password) _ = a.live.userChanged(a.live.ctx, in.name);
        var texts: std.ArrayList([]const u8) = .empty;
        var it = warning.iterator();
        while (it.next()) |w| try texts.append(arena, w.text());
        try respondJson(req, arena, .{ .ok = true, .warnings = texts.items });
        // Clearing the last web password shuts the console, after the reply.
        if (in.no_web_password) _ = a.stopIfNoLogins();
    }

    /// Create (when `create`), then clear, then set passwords.
    fn changeUser(a: *Admin, name: []const u8, create: bool, no_smb: bool, no_web: bool, pw: auth.Passwords) !auth.Warnings {
        if (create) try auth.addUser(a.io, a.db, name);
        if (no_smb or no_web) try auth.revokePasswords(a.gpa, a.io, a.db, name, no_smb, no_web);
        return auth.grantPasswords(a.gpa, a.io, a.db, name, pw);
    }

    fn deleteUser(a: *Admin, req: *http.Server.Request, arena: Allocator, query: []const u8) !void {
        const name = try queryParam(arena, query, "name") orelse return respondError(req, .bad_request, "missing name");
        const ephemeral = a.db.isEphemeralUser(name);
        auth.deleteUser(a.gpa, a.db, name) catch |e| switch (e) {
            error.NotFound => return respondError(req, .not_found, "no such user"),
            else => return respondError(req, .bad_request, auth.describe(e)),
        };
        a.endUserSessions(name);
        _ = a.live.userChanged(a.live.ctx, name);
        try respondJson(req, arena, .{ .ok = true, .warnings = ephemeralWarning(ephemeral) });
        // Deleting the last web login shuts the console, after the reply.
        _ = a.stopIfNoLogins();
    }

    fn getSettings(a: *Admin, req: *http.Server.Request, arena: Allocator) !void {
        const Out = struct { key: []const u8, value: []const u8, default: []const u8, kind: []const u8, help: []const u8 };
        var out: [auth.settings.len]Out = undefined;
        for (auth.settings, &out) |s, *o| {
            const v = try a.db.getSetting(arena, s.key);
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
        for (values.items) |kv| try a.db.setSetting(kv.key, kv.value);
        a.live.reload(a.live.ctx);
        return respondJson(req, arena, .{ .ok = true });
    }
};

/// The warning list of a response about an ephemeral share or user.
fn ephemeralWarning(ephemeral: bool) []const []const u8 {
    return if (ephemeral) &.{auth.Warning.ephemeral.text()} else &.{};
}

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

fn cookieValue(header: []const u8, name: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, header, ';');
    while (it.next()) |part| {
        const p = std.mem.trim(u8, part, " ");
        if (p.len > name.len and std.mem.startsWith(u8, p, name) and p[name.len] == '=') return p[name.len + 1 ..];
    }
    return null;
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

test "cookie and query parsing" {
    try std.testing.expectEqualStrings("abc", cookieValue("x=1; zsmbd_session=abc; y=2", cookie_name).?);
    try std.testing.expect(cookieValue("zsmbd_sessionx=1", cookie_name) == null);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const v = (try queryParam(arena.allocator(), "a=1&name=My%20Share", "name")).?;
    try std.testing.expectEqualStrings("My Share", v);
}

test "fuzz: cookie and query parsing" {
    try @import("../shared/fuzz.zig").run({}, struct {
        fn one(_: void, in: []const u8) !void {
            var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
            defer arena.deinit();
            if (cookieValue(in, "zsmbd_session")) |v| try std.testing.expect(v.len < in.len);
            if (try queryParam(arena.allocator(), in, "name")) |v| try std.testing.expect(v.len <= in.len);
        }
    }.one, &.{ "zsmbd_session=abc; other=1", "name=hal%20art&x=%zz", "name=%4", "name=+%41" });
}

test "a share change parses kick as none, writable, or guests" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const base = "{\"name\":\"docs\",\"path\":\"/srv\",\"read_only\":true";
    try std.testing.expectEqual(db_mod.Kick.none, (try parseShareIn(a, base ++ "}")).kick);
    try std.testing.expectEqual(db_mod.Kick.none, (try parseShareIn(a, base ++ ",\"kick\":\"none\"}")).kick);
    try std.testing.expectEqual(db_mod.Kick.writable, (try parseShareIn(a, base ++ ",\"kick\":\"writable\"}")).kick);
    try std.testing.expectEqual(db_mod.Kick.guests, (try parseShareIn(a, base ++ ",\"kick\":\"guests\"}")).kick);
    try std.testing.expectError(error.InvalidEnumTag, parseShareIn(a, base ++ ",\"kick\":\"\"}"));
    // The page sends one of the accepted values.
    try std.testing.expect(std.mem.indexOf(u8, index_html, "let kick = \"none\";") != null);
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

test "a session ends when its user's web password changes elsewhere" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var db = try Db.open(io, ":memory:");
    defer db.close();
    try auth.addUser(io, &db, "hal");
    _ = try auth.grantPasswords(gpa, io, &db, "hal", .{ .web = "perihelion-one" });
    var a: Admin = .{ .gpa = gpa, .io = io, .db = &db };
    defer a.sessions.deinit(gpa);
    defer a.clearSessionsLocked();
    const hash = (try db.userAuth(gpa, "hal")).?;
    const token = try a.newSession("hal", hash.web_hash);
    hash.free(gpa);

    const u = (try a.sessionUser(gpa, &token)).?;
    gpa.free(u);
    // As `zsmbd user passwd --web hal` does, with no word to the console.
    _ = try auth.grantPasswords(gpa, io, &db, "hal", .{ .web = "perihelion-two" });
    try std.testing.expectEqual(null, try a.sessionUser(gpa, &token));
    try std.testing.expectEqual(@as(u32, 0), a.sessions.count());
}

test "a console connection that stalls is closed" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var db = try Db.open(io, ":memory:");
    defer db.close();
    var a: Admin = .{ .gpa = gpa, .io = io, .db = &db, .io_timeout = .{ .raw = .fromMilliseconds(100), .clock = .awake } };
    defer a.sessions.deinit(gpa);
    // One connection's thread, as the accept loop starts it.
    var listener = try (try net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{});
    defer listener.deinit(io);
    const s = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer s.close(io);
    a.conns.store(1, .release);
    const t = try std.Thread.spawn(.{}, Admin.connMain, .{ &a, try listener.accept(io) });
    defer t.join();
    var wbuf: [64]u8 = undefined;
    var w = s.writer(io, &wbuf);
    try w.interface.writeAll("GET / HTTP/1.1\r\nHost: localhost\r\n");
    try w.interface.flush();
    var buf: [1]u8 = undefined;
    var r = s.reader(io, &buf);
    try std.testing.expectError(error.EndOfStream, r.interface.takeByte());
}

test "the API answers over a socket: sign-in, then a share change without a kick" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var db = try Db.open(io, ":memory:");
    defer db.close();
    try auth.addUser(io, &db, "hal");
    _ = try auth.grantPasswords(gpa, io, &db, "hal", .{ .web = "perihelion-pw" });
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const share_path = pbuf[0..try tmp.dir.realPath(io, &pbuf)];
    var a: Admin = .{ .gpa = gpa, .io = io, .db = &db };
    defer a.sessions.deinit(gpa);
    defer a.clearSessionsLocked();
    var listener = try (try net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{});
    defer listener.deinit(io);
    const s = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer s.close(io);
    a.conns.store(1, .release);
    const t = try std.Thread.spawn(.{}, Admin.connMain, .{ &a, try listener.accept(io) });
    defer t.join();
    var wbuf: [1024]u8 = undefined;
    var w = s.writer(io, &wbuf);
    var rbuf: [4096]u8 = undefined;
    var r = s.reader(io, &rbuf);

    const login = "{\"user\":\"hal\",\"password\":\"perihelion-pw\"}";
    try w.interface.print("POST /api/login HTTP/1.1\r\nHost: localhost\r\nX-Zsmbd: 1\r\nContent-Length: {d}\r\n\r\n{s}", .{ login.len, login });
    try w.interface.flush();
    const head = try readHead(&r.interface);
    try std.testing.expect(std.mem.startsWith(u8, head, "HTTP/1.1 200"));
    const c = std.mem.indexOf(u8, head, "zsmbd_session=").?;
    const token = head[c + "zsmbd_session=".len ..][0..64];
    var tok: [64]u8 = undefined;
    @memcpy(&tok, token);
    try skipBody(&r.interface, head);

    var body_buf: [512]u8 = undefined;
    const body = try std.fmt.bufPrint(&body_buf, "{{\"name\":\"docs\",\"path\":\"{s}\",\"read_only\":true}}", .{share_path});
    try w.interface.print("PUT /api/shares HTTP/1.1\r\nHost: localhost\r\nX-Zsmbd: 1\r\nCookie: zsmbd_session={s}\r\nConnection: close\r\nContent-Length: {d}\r\n\r\n{s}", .{ &tok, body.len, body });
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

/// Past a response whose head `readHead` returned, by its Content-Length.
fn skipBody(r: *Io.Reader, head: []const u8) !void {
    const k = "content-length: ";
    var len: usize = 0;
    var it = std.mem.splitSequence(u8, head, "\r\n");
    while (it.next()) |line| if (std.ascii.startsWithIgnoreCase(line, k)) {
        len = try std.fmt.parseInt(usize, line[k.len..], 10);
    };
    r.toss(head.len);
    try r.discardAll(len);
}
