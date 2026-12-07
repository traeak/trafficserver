//  Licensed to the Apache Software Foundation (ASF) under one
//  or more contributor license agreements.  See the NOTICE file
//  distributed with this work for additional information
//  regarding copyright ownership.  The ASF licenses this file
//  to you under the Apache License, Version 2.0 (the
//  "License"); you may not use this file except in compliance
//  with the License.  You may obtain a copy of the License at
//
//  http://www.apache.org/licenses/LICENSE-2.0
//
//  Unless required by applicable law or agreed to in writing, software
//  distributed under the License is distributed on an "AS IS" BASIS,
//  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//  See the License for the specific language governing permissions and
//  limitations under the License.

//! Microbenchmark of the interpreter: the time to run a loaded plan for one
//! request, against a host whose header calls are as cheap as possible. It
//! measures what the engine adds around ATS's own header calls, not those
//! calls. Each case runs every hook its rules have, in order, and is also
//! run as hand-written Zig making the same host calls, checked to leave the
//! same headers, so the difference is the cost of interpreting the plans.
//!
//! Build in this directory with:
//!   zig build-exe -lc -lpcre2-8 -O ReleaseSafe -mcpu=baseline bench.zig

const std = @import("std");
const cast = @import("cast.zig").cast;
const plan = @import("plan.zig");
const interp = @import("interp.zig");
const loader = @import("loader.zig");
const regex = @import("regex.zig");

const Target = plan.Target;

/// A request with a few fixed-size header slots. Lookups are linear and
/// case-insensitive like the MIME API; nothing allocates.
const BenchHost = struct {
    pub const Error = error{HostFailure};
    pub const Hdr = Target;
    pub const Field = u8;
    pub const Url = u8;

    // Room for the heavy case: its request's headers and the 31 it adds.
    const max_fields = 48;
    const Slot = struct {
        name: [32]u8 = undefined,
        name_len: u8 = 0,
        value: [128]u8 = undefined,
        value_len: u8 = 0,
        used: bool = false,
        linked: bool = false,
    };

    slots: [max_fields]Slot = @splat(.{}),
    path: []const u8 = "static/app.css",
    host: []const u8 = "origin.internal",
    method_name: []const u8 = "GET",
    status_code: u16 = 200,

    fn add(self: *BenchHost, name: []const u8, value: []const u8) void {
        for (&self.slots) |*s| {
            if (!s.used) {
                s.* = .{ .used = true, .linked = true };
                @memcpy(s.name[0..name.len], name);
                s.name_len = cast(u8, name.len);
                @memcpy(s.value[0..value.len], value);
                s.value_len = cast(u8, value.len);
                return;
            }
        }
    }

    fn findFrom(self: *BenchHost, name: []const u8, start: usize) ?Field {
        for (self.slots[start..], start..) |*s, i| {
            if (s.used and s.linked and std.ascii.eqlIgnoreCase(s.name[0..s.name_len], name)) {
                return @intCast(i);
            }
        }
        return null;
    }

    pub fn hdrGet(_: *BenchHost, target: Target) Error!Hdr {
        return target;
    }
    pub fn hdrRelease(_: *BenchHost, _: Hdr) void {}
    pub fn fieldFind(self: *BenchHost, _: Hdr, name: []const u8) Error!?Field {
        return self.findFrom(name, 0);
    }
    pub fn fieldNextDup(self: *BenchHost, _: Hdr, field: Field) Error!?Field {
        const s = &self.slots[field];
        return self.findFrom(s.name[0..s.name_len], @as(usize, field) + 1);
    }
    pub fn fieldRelease(_: *BenchHost, _: Hdr, _: Field) void {}
    pub fn fieldValue(self: *BenchHost, _: Hdr, field: Field) Error![]const u8 {
        const s = &self.slots[field];
        return s.value[0..s.value_len];
    }
    pub fn fieldCreate(self: *BenchHost, _: Hdr, name: []const u8) Error!Field {
        for (&self.slots, 0..) |*s, i| {
            if (!s.used) {
                s.* = .{ .used = true };
                const n = @min(name.len, s.name.len);
                @memcpy(s.name[0..n], name[0..n]);
                s.name_len = cast(u8, n);
                return @intCast(i);
            }
        }
        return error.HostFailure;
    }
    pub fn fieldSetValue(self: *BenchHost, _: Hdr, field: Field, value: []const u8) Error!void {
        const s = &self.slots[field];
        const n = @min(value.len, s.value.len);
        @memcpy(s.value[0..n], value[0..n]);
        s.value_len = cast(u8, n);
    }
    pub fn fieldAppend(self: *BenchHost, _: Hdr, field: Field) Error!void {
        self.slots[field].linked = true;
    }
    pub fn fieldDestroy(self: *BenchHost, _: Hdr, field: Field) Error!void {
        self.slots[field].used = false;
    }
    pub fn urlGet(_: *BenchHost, _: Hdr) Error!Url {
        return 0;
    }
    pub fn urlRelease(_: *BenchHost, _: Hdr, _: Url) void {}
    pub fn urlHost(self: *BenchHost, _: Hdr, _: Url) Error![]const u8 {
        return self.host;
    }
    pub fn urlPath(self: *BenchHost, _: Hdr, _: Url) Error![]const u8 {
        return self.path;
    }
    pub fn urlWhole(_: *BenchHost, _: Hdr, _: Url) Error![]const u8 {
        return error.HostFailure;
    }

    pub fn urlQuery(_: *BenchHost, _: Hdr, _: Url) Error![]const u8 {
        return "";
    }
    pub fn urlScheme(_: *BenchHost, _: Hdr, _: Url) Error![]const u8 {
        return "http";
    }
    pub fn urlPort(_: *BenchHost, _: Hdr, _: Url) Error!u16 {
        return 80;
    }
    pub fn urlSet(_: *BenchHost, _: Hdr, _: Url, _: plan.UrlPart, _: []const u8) Error!void {}
    pub fn urlSetPort(_: *BenchHost, _: Hdr, _: Url, _: u16) Error!void {}
    pub fn redirect(_: *BenchHost, _: u16, _: []const u8) Error!void {}
    pub fn setBody(_: *BenchHost, _: u16, _: []const u8, _: []const u8) Error!void {}
    pub fn setBodyFrom(_: *BenchHost, _: []const u8, _: ?[]const u8) Error!void {}
    pub fn addr(_: *BenchHost, _: plan.Addr) Error!?interp.ConnAddr {
        return null;
    }
    pub fn txnText(_: *BenchHost, _: plan.TxnText) Error!?[]const u8 {
        return null;
    }
    pub fn now(_: *BenchHost) Error!i64 {
        return 1796428800;
    }
    pub fn cacheStatus(_: *BenchHost) Error![]const u8 {
        return "miss";
    }
    pub fn increment(_: *BenchHost, _: u16) Error!void {}
    pub fn setStrategy(_: *BenchHost, _: ?u16) Error!void {}
    pub fn setCacheKey(_: *BenchHost, _: []const u8) Error!void {}
    pub fn setParentSelectionUrl(_: *BenchHost, _: []const u8) Error!void {}
    pub fn txnNumber(_: *BenchHost, _: plan.TxnNumber) Error!?u64 {
        return 1;
    }
    pub fn processId(_: *BenchHost) Error![]const u8 {
        return "8f0e7a52-5d1c-4a8e-9b1a-2c3d4e5f6a7b";
    }
    pub fn random(_: *BenchHost, _: u16) Error!u16 {
        return 0;
    }
    pub fn stateGet(_: *BenchHost, _: u16) Error!?[]const u8 {
        return null;
    }
    pub fn stateSet(_: *BenchHost, _: u16, _: ?[]const u8) Error!void {}
    pub fn sessionGet(_: *BenchHost, _: plan.SessionField) Error!u16 {
        return 0;
    }
    pub fn sessionSet(_: *BenchHost, _: plan.SessionField, _: u16) Error!void {}
    pub fn setDscp(_: *BenchHost, _: u6) Error!void {}
    pub fn setMark(_: *BenchHost, _: u32) Error!void {}
    pub fn setCongestionControl(_: *BenchHost, _: []const u8) Error!void {}
    pub fn setDebug(_: *BenchHost) Error!void {}
    pub fn setIpSource(_: *BenchHost, _: plan.IpSource) Error!void {}
    pub fn setEffectiveAddress(_: *BenchHost, _: plan.Address) Error!void {}
    pub fn setHttpCntl(_: *BenchHost, _: plan.HttpCntl, _: bool) Error!void {}
    pub fn httpCntl(_: *BenchHost, _: plan.HttpCntl) Error!bool {
        return false;
    }
    pub fn fileReadable(_: *BenchHost, _: u16) Error!bool {
        return true;
    }
    pub fn geoText(_: *BenchHost, _: plan.GeoRead) Error!?[]const u8 {
        return null;
    }
    pub fn geoAsn(_: *BenchHost, _: u8) Error!?u64 {
        return null;
    }
    pub fn setOriginTimeout(_: *BenchHost, _: plan.OriginTimeout, _: u32) Error!void {}
    pub fn cacheKey(_: *BenchHost, _: []u8) Error!?usize {
        return null;
    }
    pub fn method(self: *BenchHost, _: Hdr) Error![]const u8 {
        return self.method_name;
    }
    pub fn status(self: *BenchHost, _: Hdr) Error!u16 {
        return self.status_code;
    }
    pub fn setStatus(self: *BenchHost, _: Hdr, code: u16) Error!void {
        self.status_code = code;
    }
    pub fn setReason(_: *BenchHost, _: Hdr, _: []const u8) Error!void {}
    pub fn callPlugin(_: *BenchHost, _: u16) Error!interp.PluginResult {
        return .{ .status = 0 };
    }
    pub fn setConfig(_: *BenchHost, _: u16, _: interp.ConfigArg) Error!void {}
    pub fn failTransaction(_: *BenchHost) void {}
    pub fn recordError(_: *BenchHost, _: anyerror, _: usize) void {}
};

/// The doc example's remap rules, with the plugin calls kept: the bench
/// host answers them instantly.
const example_rules =
    \\const ats = @import("ats");
    \\const cachekey = ats.plugin("cachekey.so", .{});
    \\const s3_auth = ats.plugin("s3_auth.so", .{});
    \\pub fn remap(req: ats.ClientRequest) void {
    \\    if (req.path().startsWith("static/") or req.path().endsWith(".css")) {
    \\        req.setHeader("X-Route", "static");
    \\        s3_auth.run();
    \\    } else if (req.method().eql("POST") and req.header("Content-Type").startsWithNoCase("application/json")) {
    \\        req.setHeader("X-Route", "api");
    \\        req.rmHeader("Cookie");
    \\    } else {
    \\        req.setHeader("X-Route", "web");
    \\    }
    \\    req.addHeader("X-Request-Info", .{ "m=", req.method(), ";p=", req.path() });
    \\    if (req.header("X-Debug").exists()) {
    \\        cachekey.run();
    \\    }
    \\}
;

/// heavy.rw4u, as e2e.py's heavy ruleset: 32 remap tests, 8 each of a
/// header equality, a path prefix, a pattern with a capture and a set of
/// three, then 4 headers built in send_request and 10 in send_response.
fn heavyRules(a: std.mem.Allocator) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    try buf.appendSlice(a, "const ats = @import(\"ats\");\npub fn remap(req: ats.ClientRequest) void {\n");
    for (0..8) |i| {
        try buf.print(a, "    if (req.header(\"X-H{d}\").eql(\"v{d}\")) {{ req.setHeader(\"X-Eq{d}\", \"1\"); }}\n", .{ i, i, i });
    }
    for (0..8) |i| {
        try buf.print(a, "    if (req.path().startsWith(\"p{d}/\")) {{ req.setHeader(\"X-Pre{d}\", \"1\"); }}\n", .{ i, i });
    }
    for (0..8) |i| {
        try buf.print(a, "    if (req.path().matches(\"^r{d}/([^.]+)\\\\.ts$\")) |m| {{ req.setHeader(\"X-Re{d}\", m.group(1)); }}\n", .{ i, i });
    }
    for (0..8) |i| {
        try buf.print(a, "    if (req.header(\"X-H{d}\").oneOf(.{{ \"a{d}\", \"b{d}\", \"v{d}\" }})) {{ req.setHeader(\"X-In{d}\", \"1\"); }}\n", .{ i, i, i, i, i });
    }
    try buf.appendSlice(a, "}\npub fn send_request(sreq: ats.ServerRequest, req: ats.ClientRequest) void {\n");
    for (0..4) |i| {
        try buf.print(a, "    sreq.setHeader(\"X-S{d}\", .{{ \"s{d}-\", req.header(\"X-H{d}\") }});\n", .{ i, i, i });
    }
    try buf.appendSlice(a, "}\npub fn send_response(resp: ats.ClientResponse, req: ats.ClientRequest) void {\n");
    for (0..10) |i| {
        try buf.print(a, "    resp.setHeader(\"X-T{d}\", .{{ \"t{d}-\", req.header(\"X-H{d}\") }});\n", .{ i, i, i });
    }
    try buf.appendSlice(a, "}\n");
    return buf.toOwnedSlice(a);
}

/// Strings numbered 0 to n - 1, as hand-written code would spell them.
fn names(comptime prefix: []const u8, comptime n: usize, comptime suffix: []const u8) [n][]const u8 {
    @setEvalBranchQuota(100_000);
    var out: [n][]const u8 = undefined;
    for (&out, 0..) |*name, i| {
        name.* = std.fmt.comptimePrint("{s}{d}{s}", .{ prefix, i, suffix });
    }
    return out;
}

const empty_rules =
    \\const ats = @import("ats");
    \\pub fn remap(req: ats.ClientRequest) void {}
;

fn now() u64 {
    var ts: std.c.timespec = undefined;
    _ = std.c.clock_gettime(.MONOTONIC, &ts);
    return cast(u64, ts.sec) * std.time.ns_per_s + cast(u64, ts.nsec);
}

/// A routing table of n else-if branches on the X-Tenant header, where the
/// request matches the last one: the cost of a long chain of conditions.
fn routingRules(a: std.mem.Allocator, n: usize) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    try buf.appendSlice(a, "const ats = @import(\"ats\");\npub fn remap(req: ats.ClientRequest) void {\n");
    for (0..n) |i| {
        try buf.print(a, "    {s}if (req.header(\"X-Tenant\").eql(\"tenant-{d}\")) {{ req.setHeader(\"X-Backend\", \"pool-{d}\"); }}\n", .{ if (i == 0) "" else "else ", i, i });
    }
    try buf.appendSlice(a, "}\n");
    return buf.toOwnedSlice(a);
}

/// n independent ifs, each testing its own header and setting another, as
/// e2e.py's flat400 ruleset: the cost of loading many rules.
fn flatRules(a: std.mem.Allocator, n: usize) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    try buf.appendSlice(a, "const ats = @import(\"ats\");\npub fn remap(req: ats.ClientRequest) void {\n");
    for (0..n) |i| {
        try buf.print(a, "    if (req.header(\"X-Flag-{d}\").eql(\"on\")) {{ req.setHeader(\"X-Out-{d}\", \"v{d}\"); }}\n", .{ i, i, i });
    }
    try buf.appendSlice(a, "}\n");
    return buf.toOwnedSlice(a);
}

/// The example ruleset e2e.py loads 500 times, whose plugin calls are
/// replaced by a header so that loading it needs no other plugin.
const load_example_rules =
    \\const ats = @import("ats");
    \\
    \\pub fn remap(req: ats.ClientRequest) void {
    \\    if (req.path().startsWith("static/") or req.path().endsWith(".css")) {
    \\        req.setHeader("X-Route", "static");
    \\    } else if (req.method().eql("POST") and req.header("Content-Type").startsWithNoCase("application/json")) {
    \\        req.setHeader("X-Route", "api");
    \\        req.rmHeader("Cookie");
    \\    } else {
    \\        req.setHeader("X-Route", "web");
    \\    }
    \\    req.addHeader("X-Request-Info", .{ "m=", req.method(), ";p=", req.path() });
    \\    if (req.header("X-Debug").exists()) {
    \\        req.setHeader("X-Dbg", "1");
    \\    }
    \\}
    \\
;

/// Times loading @a source the way the plugin does, with its allocator, and
/// prints the best of @a runs: the loader's share of each instance's load,
/// without reading the file or creating the instance.
fn benchLoad(name: []const u8, source: []const u8, rule_count: usize, runs: usize) !void {
    var best: u64 = std.math.maxInt(u64);
    for (0..runs) |_| {
        var diag: loader.Diagnostic = .{};
        const start = now();
        var rules = loader.load(std.heap.c_allocator, source, &diag) catch |err| {
            std.debug.print("{s}: {d}:{d}: {s}\n", .{ name, diag.line, diag.column, diag.message() });
            return err;
        };
        const elapsed = now() - start;
        rules.deinit();
        best = @min(best, elapsed);
    }
    const us = cast(f64, best) / std.time.ns_per_us;
    std.debug.print("load {s:<23} {d:>6} bytes  best of {d}  {d:>8.1} us  {d:.2} us/rule\n", .{
        name,
        source.len,
        runs,
        us,
        us / cast(f64, rule_count),
    });
}

/// The doc example's remap rules as hand-written code, making the host calls
/// the interpreter makes for a request on the static branch.
fn nativeExample(host: *BenchHost, scratch: []u8) !void {
    const hd = try host.hdrGet(.client_request);
    const url = try host.urlGet(hd);
    const path = try host.urlPath(hd, url);
    if (std.mem.startsWith(u8, path, "static/") or std.mem.endsWith(u8, path, ".css")) {
        try nativeSet(host, hd, "X-Route", "static");
        _ = try host.callPlugin(1);
    } else {
        const m = try host.method(hd);
        var json = false;
        if (std.mem.eql(u8, m, "POST")) {
            if (try host.fieldFind(hd, "Content-Type")) |f| {
                const v = try host.fieldValue(hd, f);
                json = std.ascii.startsWithIgnoreCase(v, "application/json");
            }
        }
        if (json) {
            try nativeSet(host, hd, "X-Route", "api");
            while (try host.fieldFind(hd, "Cookie")) |f| {
                try host.fieldDestroy(hd, f);
            }
        } else {
            try nativeSet(host, hd, "X-Route", "web");
        }
    }
    const value = try std.fmt.bufPrint(scratch, "m={s};p={s}", .{ try host.method(hd), try host.urlPath(hd, url) });
    const f = try host.fieldCreate(hd, "X-Request-Info");
    try host.fieldSetValue(hd, f, value);
    try host.fieldAppend(hd, f);
    if (try host.fieldFind(hd, "X-Debug") != null) {
        _ = try host.callPlugin(0);
    }
}

fn nativeSet(host: *BenchHost, hd: BenchHost.Hdr, name: []const u8, value: []const u8) !void {
    if (try host.fieldFind(hd, name)) |first| {
        try host.fieldSetValue(hd, first, value);
        var next = try host.fieldNextDup(hd, first);
        while (next) |d| {
            next = try host.fieldNextDup(hd, d);
            try host.fieldDestroy(hd, d);
        }
        return;
    }
    const f = try host.fieldCreate(hd, name);
    try host.fieldSetValue(hd, f, value);
    try host.fieldAppend(hd, f);
}

/// The routing table as hand-written code: it looks the header up once, as
/// the plan does through its read cache.
fn nativeRouting(host: *BenchHost, n: usize) !void {
    const hd = try host.hdrGet(.client_request);
    const f = try host.fieldFind(hd, "X-Tenant") orelse return;
    const tenant = try host.fieldValue(hd, f);
    var want: [32]u8 = undefined;
    for (0..n) |i| {
        const expected = try std.fmt.bufPrint(&want, "tenant-{d}", .{i});
        if (std.mem.eql(u8, tenant, expected)) {
            var pool: [32]u8 = undefined;
            try nativeSet(host, hd, "X-Backend", try std.fmt.bufPrint(&pool, "pool-{d}", .{i}));
            return;
        }
    }
}

/// heavy.rw4u's three hooks as hand-written code. Like the plan with its
/// read cache, remap looks each client header and the path up once; the
/// patterns are the plan's, compiled once as hand-written code would.
fn nativeHeavy(host: *BenchHost, scratch: []u8, patterns: []const regex.Regex) !void {
    const h = comptime names("X-H", 10, "");
    const eq = comptime names("X-Eq", 8, "");
    const pre = comptime names("X-Pre", 8, "");
    const re = comptime names("X-Re", 8, "");
    const in = comptime names("X-In", 8, "");
    const s = comptime names("X-S", 4, "");
    const t = comptime names("X-T", 10, "");
    const v = comptime names("v", 8, "");
    const a = comptime names("a", 8, "");
    const b = comptime names("b", 8, "");
    const p = comptime names("p", 8, "/");

    const hd = try host.hdrGet(.client_request);
    var values: [8]?[]const u8 = undefined;
    for (0..8) |i| {
        values[i] = if (try host.fieldFind(hd, h[i])) |f| try host.fieldValue(hd, f) else null;
    }
    const path = try host.urlPath(hd, try host.urlGet(hd));
    for (0..8) |i| {
        if (values[i]) |value| {
            if (std.mem.eql(u8, value, v[i])) {
                try nativeSet(host, hd, eq[i], "1");
            }
        }
    }
    for (0..8) |i| {
        if (std.mem.startsWith(u8, path, p[i])) {
            try nativeSet(host, hd, pre[i], "1");
        }
    }
    for (0..8) |i| {
        if (try regex.match(patterns[i], path)) |groups| {
            try nativeSet(host, hd, re[i], groups.get(path, 1) orelse "");
        }
    }
    for (0..8) |i| {
        if (values[i]) |value| {
            if (std.mem.eql(u8, value, a[i]) or std.mem.eql(u8, value, b[i]) or std.mem.eql(u8, value, v[i])) {
                try nativeSet(host, hd, in[i], "1");
            }
        }
    }

    const server = try host.hdrGet(.server_request);
    for (0..4) |i| {
        try nativeSet(host, server, s[i], try nativeBuilt(host, hd, scratch, "s", i, h[i]));
    }
    const response = try host.hdrGet(.client_response);
    for (0..10) |i| {
        try nativeSet(host, response, t[i], try nativeBuilt(host, hd, scratch, "t", i, h[i]));
    }
}

/// "<letter><i>-" and the client's header name, or nothing when it has none.
fn nativeBuilt(host: *BenchHost, hd: BenchHost.Hdr, scratch: []u8, letter: []const u8, i: usize, name: []const u8) ![]const u8 {
    const value = if (try host.fieldFind(hd, name)) |f| try host.fieldValue(hd, f) else "";
    return std.fmt.bufPrint(scratch, "{s}{d}-{s}", .{ letter, i, value });
}

fn baseHost(tenant: []const u8) BenchHost {
    var host: BenchHost = .{};
    host.add("Host", "example.com");
    host.add("User-Agent", "bench/1.0");
    host.add("Accept", "*/*");
    host.add("Cookie", "session=abc");
    host.add("X-Debug", "1");
    host.add("X-Tenant", tenant);
    return host;
}

/// Whether a and b hold the same headers, names and values, in order.
fn sameHeaders(a: *const BenchHost, b: *const BenchHost) bool {
    var i: usize = 0;
    var j: usize = 0;
    while (true) {
        while (i < a.slots.len and !(a.slots[i].used and a.slots[i].linked)) i += 1;
        while (j < b.slots.len and !(b.slots[j].used and b.slots[j].linked)) j += 1;
        if (i == a.slots.len or j == b.slots.len) {
            return i == a.slots.len and j == b.slots.len;
        }
        const x = &a.slots[i];
        const y = &b.slots[j];
        if (!std.mem.eql(u8, x.name[0..x.name_len], y.name[0..y.name_len]) or !std.mem.eql(u8, x.value[0..x.value_len], y.value[0..y.value_len])) {
            return false;
        }
        i += 1;
        j += 1;
    }
}

const Native = union(enum) { none, example, routing: usize, heavy };

/// Best-of-7 nanoseconds per request for runs of body over a fresh copy of
/// the request.
fn timeRuns(initial: BenchHost, iterations: usize, ctx: anytype, comptime body: fn (@TypeOf(ctx), *BenchHost) void) f64 {
    var best: u64 = std.math.maxInt(u64);
    for (0..7) |_| {
        const start = now();
        for (0..iterations) |_| {
            // Copying the request is part of the measured time; the empty
            // plan measures that floor.
            var host = initial;
            body(ctx, &host);
            std.mem.doNotOptimizeAway(&host);
        }
        best = @min(best, now() - start);
    }
    return cast(f64, best) / cast(f64, iterations);
}

var floor_ns: f64 = 0;

/// Times every hook the rules have, run in order on one request, against
/// native, hand-written code making the same host calls.
fn bench(name: []const u8, source: []const u8, initial: BenchHost, native: Native, iterations: usize) !void {
    var diag: loader.Diagnostic = .{};
    var rules = loader.load(std.heap.page_allocator, source, &diag) catch |err| {
        std.debug.print("{s}: {d}:{d}: {s}\n", .{ name, diag.line, diag.column, diag.message() });
        return err;
    };
    defer rules.deinit();
    var plans_buf: [std.enums.values(plan.Hook).len]plan.Plan = undefined;
    var plans: std.ArrayList(plan.Plan) = .initBuffer(&plans_buf);
    var op_count: usize = 0;
    for (std.enums.values(plan.Hook)) |hook| {
        if (rules.planFor(hook)) |p| {
            plans.appendAssumeCapacity(p);
            op_count += p.ops.len;
        }
    }

    var scratch: [8192]u8 = undefined;
    const Ctx = struct { plans: []const plan.Plan, regexes: []const regex.Regex, scratch: []u8, native: Native };
    const ctx: Ctx = .{ .plans = plans.items, .regexes = rules.planFor(.remap).?.regexes, .scratch = &scratch, .native = native };
    const Interpreted = struct {
        fn f(c: Ctx, host: *BenchHost) void {
            for (c.plans) |p| {
                std.mem.doNotOptimizeAway(interp.run(BenchHost, host, p, c.scratch));
            }
        }
    };
    const Hand = struct {
        fn f(c: Ctx, host: *BenchHost) void {
            const r = switch (c.native) {
                .none => unreachable,
                .example => nativeExample(host, c.scratch),
                .routing => |n| nativeRouting(host, n),
                .heavy => nativeHeavy(host, c.scratch, c.regexes),
            };
            r catch |err| @panic(@errorName(err));
        }
    };
    if (native != .none) {
        // The comparison means something only if every plan runs to the
        // end and both leave the same request.
        var by_plan = initial;
        for (plans.items) |p| {
            const result = interp.run(BenchHost, &by_plan, p, &scratch);
            if (result.outcome != .completed) {
                std.debug.print("{s}: the {s} plan ended {s}\n", .{ name, @tagName(p.hook), @tagName(result.outcome) });
                return error.PlanFailed;
            }
        }
        var by_hand = initial;
        Hand.f(ctx, &by_hand);
        if (!sameHeaders(&by_plan, &by_hand)) {
            std.debug.print("{s}: the plan and the hand-written code leave different headers\n", .{name});
            return error.NotTheSame;
        }
    }
    const interpreted = timeRuns(initial, iterations, ctx, Interpreted.f);
    if (native == .none) {
        floor_ns = interpreted;
        std.debug.print("{s:<28} {d:>4} ops  copy floor {d:>6.1} ns\n", .{ name, op_count, interpreted });
        return;
    }
    const hand = timeRuns(initial, iterations, ctx, Hand.f);
    std.debug.print("{s:<28} {d:>4} ops  plan {d:>6.1} ns  hand-written {d:>6.1} ns  interpreting {d:>6.1} ns ({d:.1} ns/op)\n", .{
        name,
        op_count,
        interpreted - floor_ns,
        hand - floor_ns,
        interpreted - hand,
        (interpreted - hand) / cast(f64, op_count),
    });
}

pub fn main() !void {
    const a = std.heap.page_allocator;
    const n = 200_000;
    try bench("empty plan", empty_rules, baseHost("tenant-0"), .none, n);
    try bench("doc example", example_rules, baseHost("tenant-0"), .example, n);
    for ([_]usize{ 10, 40 }) |branches| {
        const source = try routingRules(a, branches);
        defer a.free(source);
        var name_buf: [64]u8 = undefined;
        var tenant_buf: [32]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buf, "routing, {d} branches, last", .{branches});
        const tenant = try std.fmt.bufPrint(&tenant_buf, "tenant-{d}", .{branches - 1});
        try bench(name, source, baseHost(tenant), .{ .routing = branches }, n);
    }
    const heavy = try heavyRules(a);
    defer a.free(heavy);
    var heavy_host = baseHost("tenant-0");
    heavy_host.path = "r3/clip.ts";
    inline for (0..8) |i| {
        heavy_host.add(std.fmt.comptimePrint("X-H{d}", .{i}), std.fmt.comptimePrint("v{d}", .{i}));
    }
    try bench("heavy.rw4u, all hooks", heavy, heavy_host, .heavy, n / 10);

    const load_runs = 200;
    try benchLoad("example", load_example_rules, 3, load_runs);
    const route40 = try routingRules(a, 40);
    defer a.free(route40);
    try benchLoad("route40", route40, 40, load_runs);
    const flat400 = try flatRules(a, 400);
    defer a.free(flat400);
    try benchLoad("flat400", flat400, 400, load_runs);
}
