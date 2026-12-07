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

//! Engine side of the zig_dsl remap plugin. ATS reaches it only through the
//! zds_engine_* functions declared in zig_dsl_abi.h; everything here must
//! report failure through return values and never panic, because a panic
//! takes down traffic_server.

const std = @import("std");
const cast = @import("cast.zig").cast;
const abi = @import("abi");
const plan = @import("plan.zig");
const interp = @import("interp.zig");
const regex = @import("regex.zig");
const loader = @import("loader.zig");
const TsHost = @import("ts_host.zig");
const overridable = @import("overridable.zig");
const file_check = @import("file_check.zig");

const allocator = std.heap.c_allocator;

/// Bounds the size of one built header value. It lives on the stack so a
/// transaction never allocates.
const scratch_size = 8192;

comptime {
    if (abi.ZDS_MAX_RULES_SIZE != loader.max_source_len) {
        @compileError("ZDS_MAX_RULES_SIZE in zig_dsl_abi.h must equal loader.max_source_len");
    }
    const numbers = .{
        .{ abi.ZDS_TXN_NUMBER_TXN_ID, plan.TxnNumber.txn_id },
        .{ abi.ZDS_TXN_NUMBER_SESSION_ID, plan.TxnNumber.session_id },
        .{ abi.ZDS_TXN_NUMBER_TXN_COUNT, plan.TxnNumber.txn_count },
        .{ abi.ZDS_TXN_NUMBER_SERVER_TXN_COUNT, plan.TxnNumber.server_txn_count },
        .{ abi.ZDS_TXN_NUMBER_CLIENT_PORT, plan.TxnNumber.client_port },
        .{ abi.ZDS_TXN_NUMBER_LOCAL_PORT, plan.TxnNumber.local_port },
        .{ abi.ZDS_TXN_NUMBER_NEXT_HOP_PORT, plan.TxnNumber.next_hop_port },
        .{ abi.ZDS_TXN_NUMBER_INTERNAL, plan.TxnNumber.internal },
        .{ abi.ZDS_TXN_NUMBER_TCP_RTT, plan.TxnNumber.tcp_rtt },
        .{ abi.ZDS_TXN_NUMBER_TCP_RETRANS, plan.TxnNumber.tcp_retrans },
    };
    for (numbers) |n| {
        if (n[0] != @backingInt(n[1])) {
            @compileError("ZDS_TXN_NUMBER_* in zig_dsl_abi.h must match plan.TxnNumber");
        }
    }
    const addrs = .{
        .{ abi.ZDS_ADDR_CLIENT, plan.Addr.client },
        .{ abi.ZDS_ADDR_LOCAL, plan.Addr.local },
        .{ abi.ZDS_ADDR_SERVER, plan.Addr.server },
        .{ abi.ZDS_ADDR_OUTBOUND, plan.Addr.outbound },
    };
    for (addrs) |a| {
        if (a[0] != @backingInt(a[1])) {
            @compileError("ZDS_ADDR_* in zig_dsl_abi.h must match plan.Addr");
        }
    }
    const fields = .{
        .{ abi.ZDS_CERT_PEM, plan.CertField.pem },
        .{ abi.ZDS_CERT_SIGNATURE, plan.CertField.signature },
        .{ abi.ZDS_CERT_SUBJECT, plan.CertField.subject },
        .{ abi.ZDS_CERT_ISSUER, plan.CertField.issuer },
        .{ abi.ZDS_CERT_SERIAL, plan.CertField.serial },
        .{ abi.ZDS_CERT_NOT_BEFORE, plan.CertField.not_before },
        .{ abi.ZDS_CERT_NOT_AFTER, plan.CertField.not_after },
        .{ abi.ZDS_CERT_VERSION, plan.CertField.version },
        .{ abi.ZDS_CERT_SAN_DNS, plan.CertField.san_dns },
        .{ abi.ZDS_CERT_SAN_IP, plan.CertField.san_ip },
        .{ abi.ZDS_CERT_SAN_EMAIL, plan.CertField.san_email },
        .{ abi.ZDS_CERT_SAN_URI, plan.CertField.san_uri },
    };
    for (fields) |f| {
        if (f[0] != @backingInt(f[1])) {
            @compileError("ZDS_CERT_* in zig_dsl_abi.h must match plan.CertField");
        }
    }
    const texts = .{
        .{ abi.ZDS_TXN_TEXT_PROTOCOL_STACK, plan.TxnText.protocol_stack },
        .{ abi.ZDS_TXN_TEXT_NEXT_HOP_HOST, plan.TxnText.next_hop_host },
        .{ abi.ZDS_TXN_TEXT_NEXT_HOP_STRATEGY, plan.TxnText.next_hop_strategy },
        .{ abi.ZDS_TXN_TEXT_FROM_SCHEME, plan.TxnText.from_scheme },
        .{ abi.ZDS_TXN_TEXT_TO_SCHEME, plan.TxnText.to_scheme },
        .{ abi.ZDS_TXN_TEXT_TO_SCHEME + 4, plan.TxnText.to_query },
        .{ abi.ZDS_TXN_TEXT_SERVER_SCHEME, plan.TxnText.server_scheme },
        .{ abi.ZDS_TXN_TEXT_SERVER_SCHEME + 4, plan.TxnText.server_query },
        .{ abi.ZDS_TXN_TEXT_CLIENT_CERT, plan.TxnText.client_cert_pem },
        .{ abi.ZDS_TXN_TEXT_LOCAL_CERT, plan.TxnText.local_cert_pem },
        .{ abi.ZDS_TXN_TEXT_LOCAL_CERT + abi.ZDS_CERT_SAN_URI, plan.TxnText.local_cert_san_uri },
        .{ abi.ZDS_TXN_TEXT_FROM_URL, plan.TxnText.from_url },
        .{ abi.ZDS_TXN_TEXT_TO_URL, plan.TxnText.to_url },
        .{ abi.ZDS_TXN_TEXT_SERVER_URL, plan.TxnText.server_url },
        .{ abi.ZDS_TXN_TEXT_PRISTINE_SCHEME, plan.TxnText.pristine_scheme },
        .{ abi.ZDS_TXN_TEXT_PRISTINE_SCHEME + 4, plan.TxnText.pristine_query },
        .{ abi.ZDS_TXN_TEXT_PRISTINE_URL, plan.TxnText.pristine_url },
    };
    for (texts) |t| {
        if (t[0] != @backingInt(t[1])) {
            @compileError("ZDS_TXN_TEXT_* in zig_dsl_abi.h must match plan.TxnText");
        }
    }
    const geos = .{
        .{ abi.ZDS_GEO_COUNTRY, plan.GeoText.country },
        .{ abi.ZDS_GEO_CONTINENT, plan.GeoText.continent },
        .{ abi.ZDS_GEO_ASN_NAME, plan.GeoText.asn_name },
    };
    for (geos) |g| {
        if (g[0] != @backingInt(g[1])) {
            @compileError("ZDS_GEO_* in zig_dsl_abi.h must match plan.GeoText");
        }
    }
    // The glue names hooks and messages by these values.
    const hooks = .{
        .{ abi.ZDS_HOOK_READ_REQUEST, plan.Hook.read_request },
        .{ abi.ZDS_HOOK_POST_REMAP, plan.Hook.post_remap },
        .{ abi.ZDS_HOOK_SEND_REQUEST, plan.Hook.send_request },
        .{ abi.ZDS_HOOK_READ_RESPONSE, plan.Hook.read_response },
        .{ abi.ZDS_HOOK_SEND_RESPONSE, plan.Hook.send_response },
    };
    for (hooks) |h| {
        if (h[0] != @backingInt(h[1])) {
            @compileError("ZDS_HOOK_* in zig_dsl_abi.h must match plan.Hook");
        }
    }
    const targets = .{
        .{ abi.ZDS_TARGET_CLIENT_REQUEST, plan.Target.client_request },
        .{ abi.ZDS_TARGET_SERVER_REQUEST, plan.Target.server_request },
        .{ abi.ZDS_TARGET_SERVER_RESPONSE, plan.Target.server_response },
        .{ abi.ZDS_TARGET_CLIENT_RESPONSE, plan.Target.client_response },
    };
    for (targets) |t| {
        if (t[0] != @backingInt(t[1])) {
            @compileError("ZDS_TARGET_* in zig_dsl_abi.h must match plan.Target");
        }
    }
    const url_parts = .{
        .{ abi.ZDS_URL_HOST, plan.UrlPart.host },
        .{ abi.ZDS_URL_PATH, plan.UrlPart.path },
        .{ abi.ZDS_URL_QUERY, plan.UrlPart.query },
        .{ abi.ZDS_URL_SCHEME, plan.UrlPart.scheme },
    };
    for (url_parts) |u| {
        if (u[0] != @backingInt(u[1])) {
            @compileError("ZDS_URL_* in zig_dsl_abi.h must match plan.UrlPart");
        }
    }
    const types = .{
        .{ abi.ZDS_CONFIG_INT, overridable.Type.int },
        .{ abi.ZDS_CONFIG_FLOAT, overridable.Type.float },
        .{ abi.ZDS_CONFIG_STRING, overridable.Type.string },
    };
    for (types) |t| {
        if (t[0] != @backingInt(t[1])) {
            @compileError("ZDS_CONFIG_* in zig_dsl_abi.h must match overridable.Type");
        }
    }
}

/// The hooks a remap rule's rules run on after remap, attached to each
/// transaction the rule remaps.
const txn_hooks = [_]plan.Hook{ .send_request, .read_response, .send_response };

/// The hooks plugin.config's rules run on, for every transaction.
const global_hooks = [_]plan.Hook{ .read_request, .post_remap, .send_request, .read_response, .send_response };

/// The state of one remap rule's rules file, or of one named in
/// plugin.config: the rules, and an instance of each plugin they call,
/// indexed like rules.plugins.
///
/// Core keeps the remap table that owns a remap rule's instance until every
/// transaction that used the table closes, and remap runs at most once per
/// transaction, so hooks attached at remap never outlive the instance. A
/// plugin.config instance is never freed.
const Instance = struct {
    rules: loader.Rules,
    plugins: []const *anyopaque,
    /// The continuation the hooks outside remap run on, or null when the
    /// rules define none of them.
    cont: ?*anyopaque = null,
    /// How the running traffic_server applies each of rules.configs.
    config_keys: []const TsHost.ConfigKey = &.{},
    /// The statistic id of each of rules.counters.
    counter_ids: []const c_int = &.{},
    /// The handle of each of rules.strategies, from the remap configuration
    /// this instance was loaded with.
    strategies: []const *anyopaque = &.{},
    /// The name of each of rules.states, which the transaction keeps them by.
    state_names: []const []const u8 = &.{},
    /// The check of each of rules.checks, which every transaction shares.
    file_checks: []file_check.FileCheck = &.{},
    /// The open database of each of rules.geo_dbs.
    geo_dbs: []const *anyopaque = &.{},
};

const max_plugins = loader.max_plugins;

// The exports below must keep the signatures zig_dsl_abi.h declares. The C++
// glue calls them through that header, so a mismatch would be a silent ABI
// break rather than a compile error without this check.
comptime {
    checkAbi("zds_engine_new_instance", zds_engine_new_instance);
    checkAbi("zds_engine_load_global", zds_engine_load_global);
    checkAbi("zds_engine_delete_instance", zds_engine_delete_instance);
    checkAbi("zds_engine_do_remap", zds_engine_do_remap);
    checkAbi("zds_engine_os_response", zds_engine_os_response);
    checkAbi("zds_engine_run_hook", zds_engine_run_hook);
}

fn checkAbi(comptime name: []const u8, comptime func: anytype) void {
    const Declared = @TypeOf(@field(abi, name));
    const Exported = @TypeOf(func);
    if (Declared != Exported) {
        @compileError(name ++ " is " ++ @typeName(Exported) ++ " but zig_dsl_abi.h declares " ++ @typeName(Declared));
    }
}

fn debug(msg: []const u8) void {
    abi.zds_ts_debug(msg.ptr, msg.len);
}

/// Formats a message into the caller's error buffer, truncating and always
/// NUL terminating when there is room for at least the terminator.
fn setError(errbuf: [*c]u8, errbuf_size: usize, comptime fmt: []const u8, args: anytype) void {
    if (errbuf == null or errbuf_size == 0) {
        return;
    }
    var w: std.Io.Writer = .fixed(errbuf[0 .. errbuf_size - 1]);
    w.print(fmt, args) catch {};
    errbuf[w.end] = 0;
}

/// Reads each file ats.file names, from the rules file's directory unless
/// its path is absolute. One larger than core sends in a response it makes
/// is refused, since core would send an empty body in its place.
fn readFiles(rules: *loader.Rules, path: []const u8, errbuf: [*c]u8, errbuf_size: usize) bool {
    if (rules.files.len == 0) {
        return true;
    }
    const max = cast(usize, @max(abi.zds_ts_body_max_size(), 0));
    // One byte more tells a file over the limit from one at it.
    const buf = allocator.alloc(u8, max + 1) catch {
        setError(errbuf, errbuf_size, "[zig_dsl] {s}: out of memory", .{path});
        return false;
    };
    defer allocator.free(buf);
    const dir = std.fs.path.dirname(path) orelse ".";
    for (rules.files, 0..) |f, i| {
        var full_buf: [4096]u8 = undefined;
        const full: [:0]const u8 = if (std.fs.path.isAbsolute(f.path)) f.path else std.fmt.bufPrintSentinel(&full_buf, "{s}/{s}", .{ dir, f.path }, 0) catch {
            setError(errbuf, errbuf_size, "[zig_dsl] {s}:{d}:{d}: the path of {s} is too long", .{ path, f.line, f.column, f.path });
            return false;
        };
        var len: usize = 0;
        if (abi.zds_ts_file_read(full.ptr, buf.ptr, buf.len, &len) != 0) {
            setError(errbuf, errbuf_size, "[zig_dsl] {s}:{d}:{d}: cannot read body file {s}", .{ path, f.line, f.column, full });
            return false;
        }
        if (max < len) {
            setError(errbuf, errbuf_size, "[zig_dsl] {s}:{d}:{d}: body file {s} is larger than proxy.config.body_factory.response_max_size, {d} bytes", .{ path, f.line, f.column, full, max });
            return false;
        }
        rules.setFile(i, buf[0..len]) catch {
            setError(errbuf, errbuf_size, "[zig_dsl] {s}: out of memory", .{path});
            return false;
        };
    }
    return true;
}

/// Makes the check of each file ats.fileReadable names, from the rules
/// file's directory unless its path is absolute, each taking its first
/// answer now.
fn makeChecks(rules: *loader.Rules, path: []const u8, errbuf: [*c]u8, errbuf_size: usize) ?[]file_check.FileCheck {
    const a = rules.arena.allocator();
    const checks = a.alloc(file_check.FileCheck, rules.checks.len) catch {
        setError(errbuf, errbuf_size, "[zig_dsl] {s}: out of memory", .{path});
        return null;
    };
    const dir = std.fs.path.dirname(path) orelse ".";
    const now_s = file_check.monotonicSeconds();
    for (rules.checks, checks) |c, *check| {
        const full = if (std.fs.path.isAbsolute(c.path)) c.path else std.fmt.allocPrintSentinel(a, "{s}/{s}", .{ dir, c.path }, 0) catch {
            setError(errbuf, errbuf_size, "[zig_dsl] {s}: out of memory", .{path});
            return null;
        };
        check.* = .init(full, now_s, file_check.canRead);
    }
    return checks;
}

/// Creates an instance of every plugin the rules declare. Each gets the
/// remap rule's from and to URLs followed by its own arguments, as
/// remap.config and run-plugin pass them. On failure, the plugins already
/// created are released and errbuf says which one failed.
fn loadPlugins(rules: *loader.Rules, from_to: [2][*:0]const u8, path: []const u8, errbuf: [*c]u8, errbuf_size: usize) ?[]const *anyopaque {
    const a = rules.arena.allocator();
    const handles = a.alloc(*anyopaque, rules.plugins.len) catch {
        setError(errbuf, errbuf_size, "[zig_dsl] {s}: out of memory", .{path});
        return null;
    };
    for (rules.plugins, 0..) |p, i| {
        const argv = a.alloc([*:0]const u8, 2 + p.args.len) catch {
            releasePlugins(handles[0..i]);
            setError(errbuf, errbuf_size, "[zig_dsl] {s}: out of memory", .{path});
            return null;
        };
        argv[0] = from_to[0];
        argv[1] = from_to[1];
        for (p.args, 2..) |arg, j| {
            argv[j] = arg.ptr;
        }
        var reason: [256]u8 = undefined;
        reason[0] = 0;
        // argv.len is at most 2 plus the args of one declaration, which the
        // file size bounds well below maxInt(c_int).
        const handle = abi.zds_ts_plugin_load(p.path.ptr, cast(c_int, argv.len), @ptrCast(argv.ptr), &reason, reason.len) orelse {
            releasePlugins(handles[0..i]);
            setError(errbuf, errbuf_size, "[zig_dsl] {s}:{d}:{d}: cannot load plugin {s}: {s}", .{ path, p.line, p.column, p.path, std.mem.sliceTo(&reason, 0) });
            return null;
        };
        handles[i] = handle;
    }
    return handles;
}

fn warn(comptime fmt: []const u8, args: anytype) void {
    var buf: [512]u8 = undefined;
    const msg = std.fmt.bufPrint(&buf, fmt, args) catch return;
    abi.zds_ts_warning(msg.ptr, msg.len);
}

/// Looks up every setting the rules change in the running traffic_server,
/// which may not be the one the plugin was built with. A setting this server
/// lacks, or types differently, is skipped with a warning rather than
/// rejecting the file, so one rules file can serve several versions.
fn resolveConfigs(rules: *loader.Rules, path: []const u8, errbuf: [*c]u8, errbuf_size: usize) ?[]const TsHost.ConfigKey {
    const keys = rules.arena.allocator().alloc(TsHost.ConfigKey, rules.configs.len) catch {
        setError(errbuf, errbuf_size, "[zig_dsl] {s}: out of memory", .{path});
        return null;
    };
    for (rules.configs, rules.config_decls, keys) |c, decl, *entry| {
        entry.* = .{ .key = TsHost.ConfigKey.skip, .float = false };
        var key: c_int = -1;
        var found_type: c_int = -1;
        if (abi.zds_ts_config_find(decl.name.ptr, decl.name.len, &key, &found_type) != 0) {
            warn("[zig_dsl] {s}:{d}:{d}: this traffic_server cannot override {s}; setConfig skips it", .{ path, decl.line, decl.column, decl.name });
            continue;
        }
        const value_type = std.meta.activeTag(c.value);
        if (found_type == @backingInt(value_type)) {
            entry.key = key;
        } else if (found_type == abi.ZDS_CONFIG_FLOAT and value_type == .int) {
            // A whole number written for a float setting.
            entry.* = .{ .key = key, .float = true };
        } else {
            warn("[zig_dsl] {s}:{d}:{d}: {s} is not a {s} setting in this traffic_server; setConfig skips it", .{ path, decl.line, decl.column, decl.name, @tagName(value_type) });
        }
    }
    return keys;
}

/// Finds or creates the statistic behind each declared counter. Rules that
/// declare one with the same name share its statistic, as header_rewrite's
/// counters do.
fn resolveCounters(rules: *loader.Rules, path: []const u8, errbuf: [*c]u8, errbuf_size: usize) ?[]const c_int {
    const ids = rules.arena.allocator().alloc(c_int, rules.counters.len) catch {
        setError(errbuf, errbuf_size, "[zig_dsl] {s}: out of memory", .{path});
        return null;
    };
    for (rules.counters, ids) |decl, *id| {
        id.* = abi.zds_ts_stat_create(decl.name.ptr, decl.name.len);
        if (id.* < 0) {
            setError(errbuf, errbuf_size, "[zig_dsl] {s}:{d}:{d}: cannot create the statistic {s}", .{ path, decl.line, decl.column, decl.name });
            return null;
        }
    }
    return ids;
}

/// Looks up each strategy the rules name in the strategies.yaml of the remap
/// configuration being loaded. A name it lacks rejects the file, where
/// header_rewrite would leave the call doing nothing. The handles stay valid
/// as long as that configuration, which holds this instance.
fn resolveStrategies(rules: *loader.Rules, path: []const u8, errbuf: [*c]u8, errbuf_size: usize) ?[]const *anyopaque {
    const handles = rules.arena.allocator().alloc(*anyopaque, rules.strategies.len) catch {
        setError(errbuf, errbuf_size, "[zig_dsl] {s}: out of memory", .{path});
        return null;
    };
    for (rules.strategies, handles) |decl, *handle| {
        handle.* = abi.zds_ts_strategy_find(decl.name.ptr) orelse {
            setError(errbuf, errbuf_size, "[zig_dsl] {s}:{d}:{d}: no next-hop strategy named {s} in strategies.yaml", .{ path, decl.line, decl.column, decl.name });
            return null;
        };
    }
    return handles;
}

/// Opens each geolocation database the rules declare, from the rules
/// file's directory unless its path is absolute. Each instance opens its
/// own, so a reload picks up a database the operator replaced. On failure,
/// the databases already opened are closed and errbuf says which one
/// failed.
fn openGeoDbs(rules: *loader.Rules, path: []const u8, errbuf: [*c]u8, errbuf_size: usize) ?[]const *anyopaque {
    const a = rules.arena.allocator();
    const handles = a.alloc(*anyopaque, rules.geo_dbs.len) catch {
        setError(errbuf, errbuf_size, "[zig_dsl] {s}: out of memory", .{path});
        return null;
    };
    const dir = std.fs.path.dirname(path) orelse ".";
    for (rules.geo_dbs, 0..) |g, i| {
        const full = (if (std.fs.path.isAbsolute(g.path))
            a.dupeSentinel(u8, g.path, 0)
        else
            std.fmt.allocPrintSentinel(a, "{s}/{s}", .{ dir, g.path }, 0)) catch {
            closeGeoDbs(handles[0..i]);
            setError(errbuf, errbuf_size, "[zig_dsl] {s}: out of memory", .{path});
            return null;
        };
        var reason: [256]u8 = undefined;
        reason[0] = 0;
        handles[i] = abi.zds_ts_geo_open(full.ptr, &reason, reason.len) orelse {
            closeGeoDbs(handles[0..i]);
            setError(errbuf, errbuf_size, "[zig_dsl] {s}:{d}:{d}: cannot open {s}: {s}", .{ path, g.line, g.column, full, std.mem.sliceTo(&reason, 0) });
            return null;
        };
    }
    return handles;
}

fn closeGeoDbs(handles: []const *anyopaque) void {
    for (handles) |h| {
        abi.zds_ts_geo_close(h);
    }
}

fn releasePlugins(handles: []const *anyopaque) void {
    for (handles) |h| {
        abi.zds_ts_plugin_done(h);
    }
}

/// How deeply zig_dsl instances on this thread are creating each other
/// through called plugins. The loader rejects calling zig_dsl.so by name, but
/// a copy under another name, or a cycle through another plugin such as
/// header_rewrite's run-plugin, would recurse until the stack overflowed.
threadlocal var nesting: u8 = 0;
const max_nesting = 4;

pub export fn zds_engine_new_instance(argc: c_int, argv: [*c]const [*c]const u8, rules_path: [*c]const u8, rules: [*c]const u8, rules_len: usize, instance: [*c]?*anyopaque, errbuf: [*c]u8, errbuf_size: usize) c_int {
    // argv[0] and argv[1] are the remap rule's from and to URLs, which called
    // plugins receive too.
    if (argc < 2 or argv == null or argv[0] == null or argv[1] == null) {
        setError(errbuf, errbuf_size, "[zig_dsl] missing the remap rule's URLs", .{});
        return 1;
    }
    if (instance == null) {
        setError(errbuf, errbuf_size, "[zig_dsl] invalid arguments", .{});
        return 1;
    }
    instance.* = newInstance(.{ argv[0], argv[1] }, rules_path, rules, rules_len, errbuf, errbuf_size) orelse return 1;
    return 0;
}

pub export fn zds_engine_load_global(rules_path: [*c]const u8, rules: [*c]const u8, rules_len: usize, errbuf: [*c]u8, errbuf_size: usize) c_int {
    const self = newInstance(null, rules_path, rules, rules_len, errbuf, errbuf_size) orelse return 1;
    const c = self.cont orelse {
        warn("[zig_dsl] {s}: these rules define no hooks, so they do nothing", .{std.mem.span(rules_path)});
        return 0;
    };
    for (global_hooks) |hook| {
        if (self.rules.planFor(hook) != null) {
            abi.zds_ts_global_hook_add(c, @backingInt(hook));
        }
    }
    return 0;
}

/// Loads a rules file. from_to is the remap rule's URLs, or null for a file
/// plugin.config names. On failure errbuf says why.
fn newInstance(from_to: ?[2][*:0]const u8, rules_path: [*c]const u8, rules: [*c]const u8, rules_len: usize, errbuf: [*c]u8, errbuf_size: usize) ?*Instance {
    if (rules_path == null or (rules == null and rules_len != 0)) {
        setError(errbuf, errbuf_size, "[zig_dsl] invalid arguments", .{});
        return null;
    }
    const path = std.mem.span(rules_path);
    const source: []const u8 = if (rules_len == 0) "" else rules[0..rules_len];
    if (max_nesting <= nesting) {
        setError(errbuf, errbuf_size, "[zig_dsl] {s}: zig_dsl rules nest more than {d} deep through called plugins; a rules file probably calls itself", .{ path, max_nesting });
        return null;
    }

    var diag: loader.Diagnostic = .{};
    var loaded = loader.load(allocator, source, &diag) catch |err| {
        switch (err) {
            error.OutOfMemory => setError(errbuf, errbuf_size, "[zig_dsl] {s}: out of memory", .{path}),
            error.InvalidRules => setError(errbuf, errbuf_size, "[zig_dsl] {s}:{d}:{d}: {s}", .{ path, diag.line, diag.column, diag.message() }),
        }
        return null;
    };
    const checked = if (from_to == null) loader.checkGlobalRules(&loaded, &diag) else loader.checkRemapRule(&loaded, &diag);
    checked catch {
        setError(errbuf, errbuf_size, "[zig_dsl] {s}:{d}:{d}: {s}", .{ path, diag.line, diag.column, diag.message() });
        loaded.deinit();
        return null;
    };
    if (!readFiles(&loaded, path, errbuf, errbuf_size)) {
        loaded.deinit();
        return null;
    }

    const config_keys = resolveConfigs(&loaded, path, errbuf, errbuf_size) orelse {
        loaded.deinit();
        return null;
    };
    const counter_ids = resolveCounters(&loaded, path, errbuf, errbuf_size) orelse {
        loaded.deinit();
        return null;
    };
    const strategies = resolveStrategies(&loaded, path, errbuf, errbuf_size) orelse {
        loaded.deinit();
        return null;
    };
    const file_checks = makeChecks(&loaded, path, errbuf, errbuf_size) orelse {
        loaded.deinit();
        return null;
    };

    // header_rewrite takes its session arg the same way, only for rules
    // that use one: core has 8 for every plugin together.
    if (loaded.sessions.len != 0 and abi.zds_ts_ssn_reserve() != 0) {
        loaded.deinit();
        setError(errbuf, errbuf_size, "[zig_dsl] {s}: cannot reserve the session user arg its session fields need; core has 8 for all plugins together", .{path});
        return null;
    }

    const state_names = loaded.arena.allocator().alloc([]const u8, loaded.states.len) catch {
        loaded.deinit();
        setError(errbuf, errbuf_size, "[zig_dsl] {s}: out of memory", .{path});
        return null;
    };
    for (loaded.states, state_names) |decl, *name| {
        name.* = decl.name;
    }

    const self = allocator.create(Instance) catch {
        loaded.deinit();
        setError(errbuf, errbuf_size, "[zig_dsl] {s}: out of memory", .{path});
        return null;
    };
    self.* = .{ .rules = loaded, .plugins = &.{}, .config_keys = config_keys, .counter_ids = counter_ids, .strategies = strategies, .state_names = state_names, .file_checks = file_checks };
    var hook_ops: usize = 0;
    for (global_hooks) |hook| {
        if (self.rules.planFor(hook)) |p| {
            hook_ops += p.ops.len;
            if (self.cont == null) {
                self.cont = abi.zds_ts_cont_create(self) orelse {
                    self.rules.deinit();
                    allocator.destroy(self);
                    setError(errbuf, errbuf_size, "[zig_dsl] {s}: cannot create a continuation", .{path});
                    return null;
                };
            }
        }
    }
    // The databases and then the plugins come last, so every failure
    // before here leaves only the continuation to release.
    self.geo_dbs = openGeoDbs(&self.rules, path, errbuf, errbuf_size) orelse {
        if (self.cont) |c| {
            abi.zds_ts_cont_destroy(c);
        }
        self.rules.deinit();
        allocator.destroy(self);
        return null;
    };
    nesting += 1;
    // checkGlobalRules leaves a file without URLs no plugins to load.
    const loaded_plugins = if (from_to) |urls| loadPlugins(&self.rules, urls, path, errbuf, errbuf_size) else &.{};
    nesting -= 1;
    self.plugins = loaded_plugins orelse {
        closeGeoDbs(self.geo_dbs);
        if (self.cont) |c| {
            abi.zds_ts_cont_destroy(c);
        }
        self.rules.deinit();
        allocator.destroy(self);
        return null;
    };

    var msg_buf: [256]u8 = undefined;
    const ops = if (self.rules.planFor(.remap)) |p| p.ops.len else 0;
    debug(std.fmt.bufPrint(&msg_buf, "loaded {s}: {d} remap ops, {d} plugins, {d} hook ops", .{ path, ops, self.plugins.len, hook_ops }) catch "loaded rules file");
    return self;
}

pub export fn zds_engine_delete_instance(instance: ?*anyopaque) void {
    const self: *Instance = @ptrCast(@alignCast(instance orelse return));
    if (self.cont) |c| {
        abi.zds_ts_cont_destroy(c);
    }
    releasePlugins(self.plugins);
    closeGeoDbs(self.geo_dbs);
    self.rules.deinit();
    allocator.destroy(self);
}

pub export fn zds_engine_done() void {
    regex.releaseAll();
}

pub export fn zds_engine_do_remap(instance: ?*anyopaque, txn: ?*anyopaque, rri: ?*anyopaque) c_int {
    const no_remap: c_int = @backingInt(interp.RemapStatus.no_remap);
    // With safety on, Zig fills the undefined scratch buffer with 0xAA on
    // every request, about 1% of a request's CPU under load. The interpreter
    // only reads bytes it has written, and keeps its own safety checks.
    @setRuntimeSafety(false);
    const self: *Instance = @ptrCast(@alignCast(instance orelse return no_remap));
    const t = txn orelse return no_remap;
    if (self.cont) |c| {
        for (txn_hooks) |hook| {
            if (self.rules.planFor(hook) != null) {
                abi.zds_ts_txn_hook_add(t, c, @backingInt(hook));
            }
        }
    }
    const remap_plan = self.rules.planFor(.remap) orelse return no_remap;
    var host: TsHost = .{ .txn = t, .rri = rri orelse return no_remap, .instance = self, .plugins = self.plugins, .config_keys = self.config_keys, .counter_ids = self.counter_ids, .strategies = self.strategies, .state_names = self.state_names, .file_checks = self.file_checks, .geo_dbs = self.geo_dbs };
    var scratch: [scratch_size]u8 = undefined;
    const result = interp.run(TsHost, &host, remap_plan, &scratch);
    return @backingInt(result.remap_status);
}

pub export fn zds_engine_os_response(instance: ?*anyopaque, txn: ?*anyopaque, os_response_type: c_int) void {
    const self: *Instance = @ptrCast(@alignCast(instance orelse return));
    const t = txn orelse return;
    // Another zig_dsl instance in the same remap rule may have recorded the
    // calls, with its own plugin indices.
    if (abi.zds_ts_txn_slot_get(t, abi.ZDS_TXN_SLOT_OWNER) != instance) {
        return;
    }
    const called = @intFromPtr(abi.zds_ts_txn_slot_get(t, abi.ZDS_TXN_SLOT_CALLED));
    // loader.checkRemapRule limits plugins to the bits in called.
    for (self.plugins[0..@min(self.plugins.len, max_plugins)], 0..) |handle, i| {
        if (called & (@as(usize, 1) << @intCast(i)) != 0) {
            abi.zds_ts_plugin_os_response(handle, t, os_response_type);
        }
    }
}

pub export fn zds_engine_run_hook(instance: ?*anyopaque, txn: ?*anyopaque, hook: c_int) c_int {
    // As in zds_engine_do_remap: no per-request fill of the scratch buffer.
    @setRuntimeSafety(false);
    const self: *Instance = @ptrCast(@alignCast(instance orelse return 0));
    const t = txn orelse return 0;
    const h = std.enums.fromInt(plan.Hook, hook) orelse return 0;
    const hook_plan = self.rules.planFor(h) orelse return 0;
    var host: TsHost = .{ .txn = t, .rri = null, .instance = self, .plugins = self.plugins, .config_keys = self.config_keys, .counter_ids = self.counter_ids, .state_names = self.state_names, .file_checks = self.file_checks, .geo_dbs = self.geo_dbs };
    var scratch: [scratch_size]u8 = undefined;
    const result = interp.run(TsHost, &host, hook_plan, &scratch);
    // respond is the one op that stops later plugins here. Resuming with an
    // error makes core answer now, as .skip_remap would otherwise send the
    // request on to the origin.
    const answered = h == .read_request and result.remap_status.stops();
    const fetch = host.body_fetch orelse
        return if (answered or result.outcome == .failed_closed) abi.ZDS_RUN_ERROR else abi.ZDS_RUN_CONTINUE;
    if (result.outcome == .failed_closed) {
        abi.zds_ts_body_fetch_free(fetch);
        return abi.ZDS_RUN_ERROR;
    }
    return if (abi.zds_ts_body_fetch_start(t, fetch) == 0) abi.ZDS_RUN_HELD else abi.ZDS_RUN_CONTINUE;
}
