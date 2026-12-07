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

//! The interpreter's Host for one live transaction: each method is one
//! zds_ts_* call, so handle ownership is decided in interp.zig, where the
//! mock tests check it.

const std = @import("std");
const cast = @import("cast.zig").cast;
const abi = @import("abi");
const plan = @import("plan.zig");
const interp = @import("interp.zig");
const file_check = @import("file_check.zig");

const Target = plan.Target;

const TsHost = @This();

pub const Error = error{HostFailure};

pub const Hdr = struct { bufp: *anyopaque, loc: *anyopaque };
pub const Field = *anyopaque;
pub const Url = *anyopaque;

txn: *anyopaque,
/// The TSRemapRequestInfo core passed the engine, handed on to called
/// plugins; null outside remap, where the validator forbids plugin calls.
rri: ?*anyopaque,
/// The engine instance running the plan, which owns the record of the
/// plugins this transaction called.
instance: *anyopaque,
/// Called plugin instances, indexed like the plan's call_plugin ops.
plugins: []const *anyopaque,
/// How the running server applies each setting, indexed like the plan's
/// set_config ops.
config_keys: []const ConfigKey,
/// Each declared counter's statistic id, indexed like the plan's increment
/// ops.
counter_ids: []const c_int,
/// Each named strategy's handle, indexed like the plan's set_strategy ops.
strategies: []const *anyopaque = &.{},
/// Each declared state's name, indexed like the plan's set_state ops and
/// state reads. The transaction keeps its states by name, so the zig_dsl
/// instances it runs share one they both declare.
state_names: []const []const u8 = &.{},
/// The instance's check of each file ats.fileReadable names, indexed like
/// the plan's file_readable numbers; every transaction shares them.
file_checks: []file_check.FileCheck = &.{},
/// The instance's open geolocation databases, indexed like the plan's geo
/// reads.
geo_dbs: []const *anyopaque = &.{},
/// The fetch the last setBodyFrom prepared, which the engine starts or
/// frees once the rules finish.
body_fetch: ?*anyopaque = null,
/// The address text from the last addr call; long enough for any IPv6
/// address (INET6_ADDRSTRLEN).
addr_text: [46]u8 = undefined,
/// Text txnText builds rather than points to: the protocol stack, joined,
/// or a remap URL's port.
txn_text: [128]u8 = undefined,

/// A setting's TSOverridableConfigKey in the running server.
pub const ConfigKey = struct {
    /// skip for a setting this server lacks, so setting it does nothing.
    key: c_int,
    /// The value is an integer but the server's setting is a float.
    float: bool,

    pub const skip: c_int = -1;
};

pub fn hdrGet(self: *TsHost, target: Target) Error!Hdr {
    var bufp: ?*anyopaque = null;
    var loc: ?*anyopaque = null;
    if (abi.zds_ts_hdr_get(self.txn, @backingInt(target), &bufp, &loc) != 0) {
        return error.HostFailure;
    }
    return .{ .bufp = bufp orelse return error.HostFailure, .loc = loc orelse return error.HostFailure };
}

pub fn hdrRelease(self: *TsHost, hdr: Hdr) void {
    _ = self;
    abi.zds_ts_handle_release(hdr.bufp, null, hdr.loc);
}

pub fn fieldFind(self: *TsHost, hdr: Hdr, name: []const u8) Error!?Field {
    _ = self;
    return abi.zds_ts_field_find(hdr.bufp, hdr.loc, name.ptr, name.len);
}

pub fn fieldNextDup(self: *TsHost, hdr: Hdr, field: Field) Error!?Field {
    _ = self;
    return abi.zds_ts_field_next_dup(hdr.bufp, hdr.loc, field);
}

pub fn fieldRelease(self: *TsHost, hdr: Hdr, field: Field) void {
    _ = self;
    abi.zds_ts_handle_release(hdr.bufp, hdr.loc, field);
}

pub fn fieldValue(self: *TsHost, hdr: Hdr, field: Field) Error![]const u8 {
    _ = self;
    var len: usize = 0;
    return slice(abi.zds_ts_field_value(hdr.bufp, hdr.loc, field, &len), len);
}

/// How many values core's list parser finds in field; 1 for a field, such as
/// User-Agent, whose commas core doesn't split on.
pub fn fieldValuesCount(self: *TsHost, hdr: Hdr, field: Field) Error!usize {
    _ = self;
    return abi.zds_ts_field_values_count(hdr.bufp, hdr.loc, field);
}

/// The value at index of those fieldValuesCount counts. Core parses the
/// whole field for each one.
pub fn fieldValueAt(self: *TsHost, hdr: Hdr, field: Field, index: usize) Error![]const u8 {
    _ = self;
    var len: usize = 0;
    return slice(abi.zds_ts_field_value_at(hdr.bufp, hdr.loc, field, index, &len), len);
}

pub fn fieldCreate(self: *TsHost, hdr: Hdr, name: []const u8) Error!Field {
    _ = self;
    var field: ?*anyopaque = null;
    if (abi.zds_ts_field_create(hdr.bufp, hdr.loc, name.ptr, name.len, &field) != 0) {
        return error.HostFailure;
    }
    return field orelse error.HostFailure;
}

pub fn fieldSetValue(self: *TsHost, hdr: Hdr, field: Field, value: []const u8) Error!void {
    _ = self;
    try check(abi.zds_ts_field_set_value(hdr.bufp, hdr.loc, field, value.ptr, value.len));
}

pub fn fieldAppend(self: *TsHost, hdr: Hdr, field: Field) Error!void {
    _ = self;
    try check(abi.zds_ts_field_append(hdr.bufp, hdr.loc, field));
}

pub fn fieldDestroy(self: *TsHost, hdr: Hdr, field: Field) Error!void {
    _ = self;
    try check(abi.zds_ts_field_destroy(hdr.bufp, hdr.loc, field));
}

pub fn urlGet(self: *TsHost, hdr: Hdr) Error!Url {
    _ = self;
    var url: ?*anyopaque = null;
    if (abi.zds_ts_url_get(hdr.bufp, hdr.loc, &url) != 0) {
        return error.HostFailure;
    }
    return url orelse error.HostFailure;
}

pub fn urlRelease(self: *TsHost, hdr: Hdr, url: Url) void {
    _ = self;
    abi.zds_ts_handle_release(hdr.bufp, hdr.loc, url);
}

/// The URL's host. Until remap, an HTTP/1 request's URL usually has none, and
/// core takes it from the Host header, so this does too.
pub fn urlHost(self: *TsHost, hdr: Hdr, url: Url) Error![]const u8 {
    if (try self.headerTarget(hdr, url)) |target| {
        return target.host;
    }
    var len: usize = 0;
    return slice(abi.zds_ts_url_host(hdr.bufp, url, &len), len);
}

/// What the Host header names when the URL has no host, or null when it has
/// one and core ignores the header. Empty without a header. The slice stays
/// valid until the request changes.
fn headerTarget(self: *TsHost, hdr: Hdr, url: Url) Error!?plan.Authority {
    var len: usize = 0;
    if (abi.zds_ts_url_host(hdr.bufp, url, &len) != null and len != 0) {
        return null;
    }
    const field = (try self.fieldFind(hdr, "Host")) orelse return .{ .host = "", .port = 0 };
    defer self.fieldRelease(hdr, field);
    return plan.splitAuthority(try self.fieldValue(hdr, field));
}

pub fn urlPath(self: *TsHost, hdr: Hdr, url: Url) Error![]const u8 {
    _ = self;
    var len: usize = 0;
    return slice(abi.zds_ts_url_path(hdr.bufp, url, &len), len);
}

pub fn urlQuery(self: *TsHost, hdr: Hdr, url: Url) Error![]const u8 {
    _ = self;
    var len: usize = 0;
    return slice(abi.zds_ts_url_query(hdr.bufp, url, &len), len);
}

/// The whole URL, valid until the next call of this or txnText.
pub fn urlWhole(self: *TsHost, hdr: Hdr, url: Url) Error![]const u8 {
    _ = self;
    var len: usize = 0;
    return slice(abi.zds_ts_url_whole(hdr.bufp, url, &len), len);
}

pub fn urlScheme(self: *TsHost, hdr: Hdr, url: Url) Error![]const u8 {
    _ = self;
    var len: usize = 0;
    return slice(abi.zds_ts_url_scheme(hdr.bufp, url, &len), len);
}

/// The URL's port, or the Host header's as in urlHost.
pub fn urlPort(self: *TsHost, hdr: Hdr, url: Url) Error!u16 {
    if (try self.headerTarget(hdr, url)) |target| {
        if (target.port != 0) {
            return target.port;
        }
    }
    return std.math.cast(u16, abi.zds_ts_url_port(hdr.bufp, url)) orelse error.HostFailure;
}

pub fn urlSet(self: *TsHost, hdr: Hdr, url: Url, part: plan.UrlPart, value: []const u8) Error!void {
    if (part == .host) {
        // Core ignores the Host header once the URL has a host, so its port
        // would be lost.
        if (try self.headerTarget(hdr, url)) |target| {
            if (target.port != 0) {
                try check(abi.zds_ts_url_set_port(hdr.bufp, url, target.port));
            }
        }
    }
    try check(abi.zds_ts_url_set(hdr.bufp, url, @backingInt(part), value.ptr, value.len));
}

pub fn addr(self: *TsHost, which: plan.Addr) Error!?interp.ConnAddr {
    var got: interp.ConnAddr = .{ .v4 = false, .bytes = undefined, .text = "" };
    var is_v4: c_int = 0;
    // sliceTo scans for the NUL a vector at a time, past it into bytes the
    // glue never wrote; valgrind then marks the length, and every header
    // built from it, as uninitialized.
    self.addr_text = @splat(0);
    if (abi.zds_ts_addr(self.txn, @backingInt(which), &got.bytes, &is_v4, &self.addr_text, self.addr_text.len) == 0) {
        return null;
    }
    got.v4 = is_v4 != 0;
    got.text = std.mem.sliceTo(&self.addr_text, 0);
    return got;
}

/// The transaction's text which; null when it has none, as before core
/// picks the next hop.
pub fn txnText(self: *TsHost, which: plan.TxnText) Error!?[]const u8 {
    var text: [*]const u8 = undefined;
    var len: usize = 0;
    if (abi.zds_ts_txn_text(self.txn, self.rri, @backingInt(which), &self.txn_text, self.txn_text.len, @ptrCast(&text), &len) != 0) {
        return null;
    }
    return text[0..len];
}

/// The wall clock, in seconds since 1970 UTC.
pub fn now(self: *TsHost) Error!i64 {
    _ = self;
    var ts: std.c.timespec = undefined;
    if (std.c.clock_gettime(.REALTIME, &ts) != 0) {
        return error.HostFailure;
    }
    return ts.sec;
}

pub fn increment(self: *TsHost, index: u16) Error!void {
    // The validator bounds index by the plan's counter count, which matches
    // counter_ids.len; checking again keeps a mismatch from indexing out of
    // range.
    if (self.counter_ids.len <= index) {
        return error.HostFailure;
    }
    abi.zds_ts_stat_increment(self.counter_ids[index]);
}

pub fn setStrategy(self: *TsHost, index: ?u16) Error!void {
    const i = index orelse {
        abi.zds_ts_txn_strategy_set(self.txn, null);
        return;
    };
    // As in increment: the validator bounds index by strategies.len.
    if (self.strategies.len <= i) {
        return error.HostFailure;
    }
    abi.zds_ts_txn_strategy_set(self.txn, self.strategies[i]);
}

/// The transaction's number which; null when it has none, as with no
/// connection to the origin.
pub fn txnNumber(self: *TsHost, which: plan.TxnNumber) Error!?u64 {
    var value: u64 = 0;
    if (abi.zds_ts_txn_number(self.txn, @backingInt(which), &value) != 0) {
        return null;
    }
    return value;
}

/// The UUID traffic_server made when it started.
pub fn processId(_: *TsHost) Error![]const u8 {
    var len: usize = 0;
    const id = abi.zds_ts_process_id(&len);
    return id[0..len];
}

/// A random number from 0 to n - 1.
pub fn random(_: *TsHost, n: u16) Error!u16 {
    if (n == 0) {
        return error.HostFailure;
    }
    return cast(u16, abi.zds_ts_random(n));
}

/// The transaction's value of the indexth declared state, or null when it
/// isn't set. The value lasts until the state is next set or cleared.
pub fn stateGet(self: *TsHost, index: u16) Error!?[]const u8 {
    // As in increment: the validator bounds index by the states declared.
    if (self.state_names.len <= index) {
        return error.HostFailure;
    }
    const name = self.state_names[index];
    var len: usize = 0;
    const value = abi.zds_ts_txn_state_get(self.txn, name.ptr, name.len, &len) orelse return null;
    return value[0..len];
}

pub fn setDscp(self: *TsHost, value: u6) Error!void {
    if (abi.zds_ts_txn_client_dscp_set(self.txn, value) != 0) return error.HostFailure;
}

pub fn setMark(self: *TsHost, value: u32) Error!void {
    if (abi.zds_ts_txn_client_mark_set(self.txn, value) != 0) return error.HostFailure;
}

pub fn setCongestionControl(self: *TsHost, name: []const u8) Error!void {
    if (abi.zds_ts_txn_client_congestion_set(self.txn, name.ptr, name.len) != 0) return error.HostFailure;
}

pub fn setOriginTimeout(self: *TsHost, kind: plan.OriginTimeout, ms: u32) Error!void {
    if (abi.zds_ts_txn_origin_timeout_set(self.txn, @backingInt(kind), ms) != 0) return error.HostFailure;
}

pub fn setHttpCntl(self: *TsHost, cntl: plan.HttpCntl, on: bool) Error!void {
    if (abi.zds_ts_txn_cntl_set(self.txn, @backingInt(cntl), @intFromBool(on)) != 0) return error.HostFailure;
}

pub fn httpCntl(self: *TsHost, cntl: plan.HttpCntl) Error!bool {
    return abi.zds_ts_txn_cntl_get(self.txn, @backingInt(cntl)) != 0;
}

pub fn fileReadable(self: *TsHost, index: u16) Error!bool {
    // The validator bounds index by the plan's check count, which matches
    // file_checks.len; checking again keeps a mismatch from indexing out
    // of bounds.
    if (self.file_checks.len <= index) {
        return error.HostFailure;
    }
    return self.file_checks[index].isReadable(file_check.monotonicSeconds());
}

pub fn geoText(self: *TsHost, read: plan.GeoRead) Error!?[]const u8 {
    // The validator bounds db by the plan's geo count, which matches
    // geo_dbs.len; checking again keeps a mismatch from indexing out of
    // bounds.
    if (self.geo_dbs.len <= read.db) {
        return error.HostFailure;
    }
    var text: [*]const u8 = undefined;
    var len: usize = 0;
    if (abi.zds_ts_geo_text(self.txn, self.geo_dbs[read.db], @backingInt(read.field), @ptrCast(&text), &len) != 0) {
        return null;
    }
    return text[0..len];
}

pub fn geoAsn(self: *TsHost, db: u8) Error!?u64 {
    if (self.geo_dbs.len <= db) {
        return error.HostFailure;
    }
    var value: u64 = 0;
    if (abi.zds_ts_geo_asn(self.txn, self.geo_dbs[db], &value) != 0) {
        return null;
    }
    return value;
}

pub fn setEffectiveAddress(self: *TsHost, address: plan.Address) Error!void {
    if (abi.zds_ts_txn_effective_addr_set(self.txn, &address.bytes, @intFromBool(address.v4)) != 0) return error.HostFailure;
}

pub fn setIpSource(self: *TsHost, source: plan.IpSource) Error!void {
    if (abi.zds_ts_txn_ip_source_set(self.txn, @backingInt(source)) != 0) return error.HostFailure;
}

pub fn setDebug(self: *TsHost) Error!void {
    if (abi.zds_ts_txn_debug_set(self.txn) != 0) return error.HostFailure;
}

/// A field of the client session's word, which every transaction on the
/// connection shares; 0 when never set.
pub fn sessionGet(self: *TsHost, field: plan.SessionField) Error!u16 {
    var word: u64 = 0;
    if (abi.zds_ts_ssn_word_get(self.txn, &word) != 0) return error.HostFailure;
    return field.get(word);
}

pub fn sessionSet(self: *TsHost, field: plan.SessionField, value: u16) Error!void {
    if (abi.zds_ts_ssn_word_set(self.txn, field.mask(), @as(u64, value) << field.shift()) != 0) return error.HostFailure;
}

/// Sets the indexth declared state to a copy of value, or with null clears it.
pub fn stateSet(self: *TsHost, index: u16, value: ?[]const u8) Error!void {
    if (self.state_names.len <= index) {
        return error.HostFailure;
    }
    const name = self.state_names[index];
    const v = value orelse {
        abi.zds_ts_txn_state_clear(self.txn, name.ptr, name.len);
        return;
    };
    try check(abi.zds_ts_txn_state_set(self.txn, name.ptr, name.len, v.ptr, v.len));
}

/// Core keeps a transaction's first cache key, as cachekey.so finds when
/// it runs after another plugin set one, so a later key is dropped with a
/// debug message rather than failing the transaction.
pub fn setCacheKey(self: *TsHost, key: []const u8) Error!void {
    if (abi.zds_ts_cache_url_set(self.txn, key.ptr, key.len) != 0) {
        const msg = "setCacheKey: the transaction already has a cache key; keeping it";
        abi.zds_ts_debug(msg.ptr, msg.len);
    }
}

pub fn setParentSelectionUrl(self: *TsHost, url: []const u8) Error!void {
    try check(abi.zds_ts_parent_selection_url_set(self.txn, url.ptr, url.len));
}

/// Copies the URL the cache lookup used into dst; null when there was no
/// lookup. A key longer than dst fails.
pub fn cacheKey(self: *TsHost, dst: []u8) Error!?usize {
    var len: usize = 0;
    return switch (abi.zds_ts_cache_key(self.txn, dst.ptr, dst.len, &len)) {
        0 => len,
        1 => null,
        else => error.HostFailure,
    };
}

/// The cache lookup's result, as plan.cache_statuses names it.
pub fn cacheStatus(self: *TsHost) Error![]const u8 {
    return plan.cacheStatusName(abi.zds_ts_cache_status(self.txn));
}

/// A remap redirect: core answers with status and a Location of location.
pub fn redirect(self: *TsHost, status_code: u16, location: []const u8) Error!void {
    const rri = self.rri orelse return error.HostFailure;
    try check(abi.zds_ts_remap_redirect(self.txn, rri, status_code, location.ptr, location.len));
}

/// The body of the response core generates, and with a status other than 0
/// that response's status.
pub fn setBody(self: *TsHost, status_code: u16, body: []const u8, content_type: []const u8) Error!void {
    try check(abi.zds_ts_txn_body_set(self.txn, status_code, body.ptr, body.len, content_type.ptr, content_type.len));
}

/// Prepares a fetch of url for the engine to start once the rules finish,
/// since a fetch that answered at once would resume the transaction while
/// the rules still change it.
pub fn setBodyFrom(self: *TsHost, url: []const u8, content_type: ?[]const u8) Error!void {
    const parts = plan.splitUrl(url) orelse return error.HostFailure;
    const ct = content_type orelse "";
    const fetch = abi.zds_ts_body_fetch_create(url.ptr, url.len, parts.host.ptr, parts.host.len, parts.port, ct.ptr, ct.len) orelse
        return error.HostFailure;
    if (self.body_fetch) |old| {
        abi.zds_ts_body_fetch_free(old);
    }
    self.body_fetch = fetch;
}

pub fn urlSetPort(self: *TsHost, hdr: Hdr, url: Url, port: u16) Error!void {
    // Core ignores the port of a URL without a host, so the Host header's
    // moves there with it, held to the rules setHost's value is.
    if (try self.headerTarget(hdr, url)) |target| {
        if (!plan.urlValueAllowed(.host, target.host)) {
            return error.HostFailure;
        }
        try check(abi.zds_ts_url_set(hdr.bufp, url, abi.ZDS_URL_HOST, target.host.ptr, target.host.len));
    }
    try check(abi.zds_ts_url_set_port(hdr.bufp, url, port));
}

pub fn method(self: *TsHost, hdr: Hdr) Error![]const u8 {
    _ = self;
    var len: usize = 0;
    return slice(abi.zds_ts_method(hdr.bufp, hdr.loc, &len), len);
}

pub fn status(self: *TsHost, hdr: Hdr) Error!u16 {
    _ = self;
    const raw = abi.zds_ts_status(hdr.bufp, hdr.loc);
    // 0 means the message has no status; anything outside a u16 is not one
    // ATS would produce.
    if (raw == 0) {
        return error.HostFailure;
    }
    return std.math.cast(u16, raw) orelse error.HostFailure;
}

pub fn setStatus(self: *TsHost, hdr: Hdr, code: u16) Error!void {
    _ = self;
    try check(abi.zds_ts_status_set(hdr.bufp, hdr.loc, code));
}

pub fn setReason(self: *TsHost, hdr: Hdr, reason: []const u8) Error!void {
    _ = self;
    try check(abi.zds_ts_reason_set(hdr.bufp, hdr.loc, reason.ptr, reason.len));
}

pub fn callPlugin(self: *TsHost, index: u16) Error!interp.PluginResult {
    // The validator bounds index by the plan's plugin count, which matches
    // plugins.len; checking again keeps a mismatch from indexing out of range.
    if (self.plugins.len <= index) {
        return error.HostFailure;
    }
    const rri = self.rri orelse return error.HostFailure;
    var redirected: c_int = 0;
    const raw = abi.zds_ts_plugin_do_remap(self.plugins[index], self.txn, rri, &redirected);
    self.recordCall(index);
    // The glue logged the exception; fail the plan under on_error.
    if (raw == abi.ZDS_PLUGIN_THREW) {
        return error.HostFailure;
    }
    return .{ .status = raw, .redirect = redirected != 0 };
}

/// Records that this transaction called plugin index, so the engine can
/// forward TSRemapOSResponse to it. Only the first zig_dsl instance to call
/// a plugin in the transaction records; core sends OSResponse only to the
/// first plugin of a remap rule, and a second instance's indices would name
/// different plugins.
fn recordCall(self: *TsHost, index: u16) void {
    const owner = abi.zds_ts_txn_slot_get(self.txn, abi.ZDS_TXN_SLOT_OWNER);
    if (owner == null) {
        abi.zds_ts_txn_slot_set(self.txn, abi.ZDS_TXN_SLOT_OWNER, self.instance);
    } else if (owner != self.instance) {
        return;
    }
    // The engine rejects rules files with more plugins than the mask has bits.
    if (@bitSizeOf(usize) <= index) {
        return;
    }
    const called = @intFromPtr(abi.zds_ts_txn_slot_get(self.txn, abi.ZDS_TXN_SLOT_CALLED));
    abi.zds_ts_txn_slot_set(self.txn, abi.ZDS_TXN_SLOT_CALLED, @ptrFromInt(called | (@as(usize, 1) << @intCast(index))));
}

pub fn setConfig(self: *TsHost, index: u16, value: interp.ConfigArg) Error!void {
    if (self.config_keys.len <= index) {
        return error.HostFailure;
    }
    const entry = self.config_keys[index];
    if (entry.key == ConfigKey.skip) {
        return;
    }
    const key = entry.key;
    try check(switch (value) {
        .int => |v| if (entry.float)
            abi.zds_ts_config_set_float(self.txn, key, cast(f32, v))
        else
            abi.zds_ts_config_set_int(self.txn, key, v),
        .float => |v| abi.zds_ts_config_set_float(self.txn, key, v),
        .string => |v| abi.zds_ts_config_set_string(self.txn, key, v.ptr, v.len),
    });
}

pub fn failTransaction(self: *TsHost) void {
    abi.zds_ts_txn_fail(self.txn);
}

pub fn recordError(self: *TsHost, err: anyerror, op_index: usize) void {
    _ = self;
    var buf: [128]u8 = undefined;
    const msg = std.fmt.bufPrint(&buf, "plan stopped at op {d}: {s}", .{ op_index, @errorName(err) }) catch "plan stopped";
    abi.zds_ts_debug(msg.ptr, msg.len);
}

fn check(rc: c_int) Error!void {
    if (rc != 0) {
        return error.HostFailure;
    }
}

/// The wrappers return NULL only on failure, so a non-NULL pointer is safe
/// to slice even when len is 0.
fn slice(ptr: [*c]const u8, len: usize) Error![]const u8 {
    if (ptr == null) {
        return error.HostFailure;
    }
    return ptr[0..len];
}
