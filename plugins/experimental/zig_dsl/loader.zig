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

//! Turns a rules file into validated plans.
//!
//! A rules file is Zig syntax, parsed with std.zig.Ast, but only a small
//! allowlist of constructs means anything: the ats import, on_error, plugin
//! declarations, and one pub fn per hook whose body is if/else, method calls
//! on the hook's messages and the ats module's setConfig, setDebug, setHttpCntl, setOriginTimeout and setPluginCntl. Everything else
//! is rejected with a line and
//! column, so a rule set either lowers completely or not at all.
//!
//! The source is untrusted text. Its size is capped, and a token pre-scan
//! rejects every token pattern that makes std.zig's recursive descent
//! parser recurse without bound, before the parser sees the text (see
//! prescan). The lowering walks long and/or chains with a loop and stops
//! at a depth limit of its own.

const std = @import("std");
const cast = @import("cast.zig").cast;
const plan = @import("plan.zig");
const regex = @import("regex.zig");
const overridable = @import("overridable.zig");

const Allocator = std.mem.Allocator;
const Ast = std.zig.Ast;
const Node = Ast.Node;
const TokenIndex = Ast.TokenIndex;
const Hook = plan.Hook;
const Target = plan.Target;
const Op = plan.Op;
const Part = plan.Part;

pub const max_source_len: usize = 1 << 20;

/// Bounds parser and lowering recursion: bracket depth plus open else-if
/// chains plus a run of `!`.
pub const max_nesting: usize = 48;

const hook_count = std.meta.tags(Hook).len;

/// A remap plugin the rules call, as declared with ats.plugin(path, args).
/// path and args are NUL terminated because they are handed to the plugin
/// as a C argv.
pub const PluginDecl = struct {
    name: []const u8,
    path: [:0]const u8,
    args: []const [:0]const u8,
    /// Position of the declaration's name, 1-based.
    line: usize,
    column: usize,
};

/// Plugins one rules file may declare: a transaction records the ones it
/// called as bits of a pointer-sized mask.
pub const max_plugins = @bitSizeOf(usize);

/// The plugin's own DSO. A rules file calling it would load itself again
/// from the same file, recursing until traffic_server runs out of stack.
pub const own_plugin = "zig_dsl.so";

/// A loaded rule set. Every slice is owned by arena.
pub const Rules = struct {
    arena: std.heap.ArenaAllocator,
    /// The plan for each hook the file defines, indexed by Hook.
    plans: [hook_count]?plan.Plan,
    plugins: []const PluginDecl,
    on_error: plan.ErrorPolicy,
    /// Position of each defined hook's name, 1-based, indexed by Hook.
    hook_positions: [hook_count]Position,
    /// The setting changes every plan's set_config ops index, and the
    /// setConfig call each came from.
    configs: []const plan.ConfigSet,
    config_decls: []const ConfigDecl,
    /// The counters every plan's increment ops index.
    counters: []const CounterDecl,
    /// The states every plan's set_state ops and state reads index.
    states: []const StateDecl,
    /// The session fields the file declares; the caller provides the
    /// session's word when there is any.
    sessions: []const SessionDecl,
    /// The next-hop strategies every plan's set_strategy ops index, each
    /// name once.
    strategies: []const StrategyDecl,
    /// Every compiled pattern, which every plan's regex conditions index.
    regexes: []const plan.Regex,
    /// The files ats.file names, each path once.
    files: []const FileDecl,
    /// The files ats.fileReadable checks, each path once, which every
    /// plan's file_readable numbers index.
    checks: []const CheckDecl,
    /// The geolocation databases the rules declare, which every plan's geo
    /// reads index.
    geo_dbs: []const GeoDecl,
    /// The strings every plan indexes, which setFile writes.
    strings: [][]const u8,

    /// Gives the indexth file its contents, copied.
    pub fn setFile(self: *Rules, index: usize, contents: []const u8) error{OutOfMemory}!void {
        self.strings[self.files[index].string] = try self.arena.allocator().dupe(u8, contents);
    }

    pub fn deinit(self: *Rules) void {
        for (self.regexes) |re| {
            re.deinit();
        }
        self.arena.deinit();
    }

    pub fn planFor(self: *const Rules, hook: Hook) ?plan.Plan {
        return self.plans[@backingInt(hook)];
    }
};

pub const Position = struct { line: usize = 0, column: usize = 0 };

/// A setConfig call: the setting's name and the call's position, 1-based.
pub const ConfigDecl = struct { name: []const u8, line: usize, column: usize };

/// A ats.counter("name") declaration: name is the statistic's, decl_name
/// the constant the rules increment it through. Position is the
/// declaration's name, 1-based.
pub const CounterDecl = struct { decl_name: []const u8, name: []const u8, line: usize, column: usize };

/// A ats.state("name") declaration: name is what the rules files of a
/// request share the state by, decl_name the constant the rules use.
pub const StateDecl = struct { decl_name: []const u8, name: []const u8 };

/// A field of the client session's word, ats.sessionFlag(n),
/// ats.sessionInt8(n) or ats.sessionInt16(), declared as decl_name.
pub const SessionDecl = struct { decl_name: []const u8, field: plan.SessionField };

/// A file whose contents are a body, from ats.file(path): Rules.strings
/// holds them at `string`, empty until whoever loads the rules reads the
/// file and calls Rules.setFile. A relative path is relative to the rules
/// file's directory.
pub const FileDecl = struct { path: [:0]const u8, string: plan.StrId, line: usize, column: usize };

/// A path ats.fileReadable checks, as the rules give it, and where it is
/// first named, 1-based.
pub const CheckDecl = struct { path: [:0]const u8, line: usize, column: usize };

/// A ats.geoDb("path") declaration: the database's path as the rules give
/// it, decl_name the constant the rules read it through, and the
/// declaration's position, 1-based.
pub const GeoDecl = struct { decl_name: []const u8, path: []const u8, line: usize, column: usize };

/// A strategy name setNextHopStrategy uses, and the position, 1-based, of
/// its first use. The engine passes name to C, so it ends in a NUL.
pub const StrategyDecl = struct { name: [:0]const u8, line: usize, column: usize };

/// Checks what a rules file run by a remap rule cannot use, though the
/// language allows it. On error.InvalidRules, diag says where and why.
pub fn checkRemapRule(rules: *const Rules, diag: *Diagnostic) error{InvalidRules}!void {
    if (max_plugins < rules.plugins.len) {
        const p = rules.plugins[max_plugins];
        diag.set(p.line, p.column, "a rules file may declare at most {d} plugins", .{max_plugins});
        return error.InvalidRules;
    }
    for (rules.plugins) |p| {
        if (std.mem.eql(u8, std.fs.path.basename(p.path), own_plugin)) {
            diag.set(p.line, p.column, "a rules file cannot call {s} itself", .{own_plugin});
            return error.InvalidRules;
        }
    }
    // Core runs remap after the read-request hook has fired, so a remap rule
    // can never attach it.
    if (rules.planFor(.read_request) != null) {
        const at = rules.hook_positions[@backingInt(Hook.read_request)];
        diag.set(at.line, at.column, "read_request runs before remap, so a remap rule cannot use it; use remap", .{});
        return error.InvalidRules;
    }
    if (rules.planFor(.post_remap) != null) {
        const at = rules.hook_positions[@backingInt(Hook.post_remap)];
        diag.set(at.line, at.column, "post_remap is for rules in plugin.config, so a remap rule cannot use it; use remap", .{});
        return error.InvalidRules;
    }
}

/// Checks what a rules file loaded from plugin.config cannot use, though the
/// language allows it. On error.InvalidRules, diag says where and why.
pub fn checkGlobalRules(rules: *const Rules, diag: *Diagnostic) error{InvalidRules}!void {
    if (rules.planFor(.remap) != null) {
        const at = rules.hook_positions[@backingInt(Hook.remap)];
        diag.set(at.line, at.column, "remap runs for a remap rule, so rules in plugin.config cannot use it; use read_request or post_remap", .{});
        return error.InvalidRules;
    }
    // Only remap can run one, so a declaration alone is a mistake too.
    if (rules.plugins.len != 0) {
        const p = rules.plugins[0];
        diag.set(p.line, p.column, "only a remap rule's rules can call plugins, so rules in plugin.config cannot declare one", .{});
        return error.InvalidRules;
    }
}

/// Where and why loading failed. line and column are 1-based.
pub const Diagnostic = struct {
    line: usize = 0,
    column: usize = 0,
    buf: [256]u8 = undefined,
    len: usize = 0,

    pub fn message(self: *const Diagnostic) []const u8 {
        return self.buf[0..self.len];
    }

    fn set(self: *Diagnostic, line: usize, column: usize, comptime fmt: []const u8, args: anytype) void {
        self.line = line;
        self.column = column;
        var w: std.Io.Writer = .fixed(&self.buf);
        // A message too long for buf is kept truncated.
        w.print(fmt, args) catch {};
        self.len = w.end;
    }
};

pub const Error = error{ OutOfMemory, InvalidRules };

/// Loads source. On error.InvalidRules, diag says where and why.
pub fn load(gpa: Allocator, source: []const u8, diag: *Diagnostic) Error!Rules {
    if (max_source_len < source.len) {
        diag.set(1, 1, "rules file is larger than {d} bytes", .{max_source_len});
        return error.InvalidRules;
    }

    var arena: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();

    const text = try a.allocSentinel(u8, source.len, 0);
    @memcpy(text, source);
    if (std.mem.indexOfScalar(u8, source, 0)) |offset| {
        setAt(diag, text, offset, "NUL byte in rules file", .{});
        return error.InvalidRules;
    }
    try prescan(text, diag);

    var tree = try Ast.parse(gpa, text, .{});
    defer tree.deinit(gpa);
    if (tree.errors.len != 0) {
        const err = tree.errors[0];
        const loc = tree.tokenLocation(0, err.token);
        diag.line = loc.line + 1;
        diag.column = loc.column + 1;
        var w: std.Io.Writer = .fixed(&diag.buf);
        tree.renderError(err, &w) catch {};
        diag.len = w.end;
        return error.InvalidRules;
    }

    var lowerer: Lowerer = .{ .tree = &tree, .a = a, .diag = diag };
    errdefer for (lowerer.regexes.items) |re| {
        re.deinit();
    };
    try lowerer.lowerFile();

    return .{
        .arena = arena,
        .plans = lowerer.plans,
        .plugins = lowerer.plugins.items,
        .on_error = lowerer.on_error,
        .hook_positions = lowerer.hook_positions,
        .configs = lowerer.configs.items,
        .config_decls = lowerer.config_decls.items,
        .counters = lowerer.counters.items,
        .states = lowerer.states.items,
        .sessions = lowerer.sessions.items,
        .strategies = lowerer.strategies.items,
        .regexes = lowerer.regexes.items,
        .files = lowerer.files.items,
        .checks = lowerer.checks.items,
        .geo_dbs = lowerer.geo_dbs.items,
        .strings = lowerer.strings.items,
    };
}

fn setAt(diag: *Diagnostic, text: []const u8, offset: usize, comptime fmt: []const u8, args: anytype) void {
    var line: usize = 1;
    var line_start: usize = 0;
    for (text[0..offset], 0..) |ch, i| {
        if (ch == '\n') {
            line += 1;
            line_start = i + 1;
        }
    }
    diag.set(line, offset - line_start + 1, fmt, args);
}

/// Rejects tokens the DSL never uses and nesting deep enough to threaten
/// the stack, before the recursive parser runs.
///
/// Depth alone does not bound the parser: it also recurses on prefix `!`,
/// on binary `!` in error union types, on an `if` used as an expression or
/// as another `if`'s unbraced body, on else-if chains, and on `fn` types
/// whose return type is another `fn` type. So `!` is allowed only as a
/// prefix and counted, `if` only where a statement starts, else-if chains
/// are counted, and `fn` only in a top-level `pub fn`.
fn prescan(text: [:0]const u8, diag: *Diagnostic) Error!void {
    var tokenizer: std.zig.Tokenizer = .init(text);
    // Open else-if chains per bracket depth; each adds a level of parser
    // recursion that no closing token marks.
    var chains: [max_nesting + 1]usize = @splat(0);
    var depth: usize = 0;
    var chain_total: usize = 0;
    var bangs: usize = 0;
    // Where a capture `) |name| {` has got to: 1 after the first '|', 2 after
    // the name, 3 after the second '|'.
    var capture: u2 = 0;
    var prev: std.zig.Token.Tag = .invalid;
    while (true) {
        const tok = tokenizer.next();
        switch (tok.tag) {
            .eof => return,
            .identifier, .string_literal, .number_literal, .builtin, .equal, .semicolon, .period, .comma, .colon, .doc_comment, .container_doc_comment, .keyword_and, .keyword_or, .keyword_else, .keyword_const, .keyword_pub, .keyword_fn, .bang, .keyword_if, .minus, .pipe => {},
            .l_paren, .l_brace => {
                depth += 1;
                if (max_nesting < depth) {
                    setAt(diag, text, tok.loc.start, "rules nest more than {d} levels deep", .{max_nesting});
                    return error.InvalidRules;
                }
                chain_total -= chains[depth];
                chains[depth] = 0;
            },
            .r_paren, .r_brace => {
                if (0 < depth) {
                    chain_total -= chains[depth];
                    chains[depth] = 0;
                    depth -= 1;
                }
            },
            else => {
                setAt(diag, text, tok.loc.start, "'{s}' is not allowed in rules", .{text[tok.loc.start..tok.loc.end]});
                return error.InvalidRules;
            },
        }
        switch (tok.tag) {
            .keyword_if => switch (prev) {
                .l_brace, .r_brace, .semicolon, .keyword_else => {},
                else => {
                    setAt(diag, text, tok.loc.start, "'if' must start a statement", .{});
                    return error.InvalidRules;
                },
            },
            .keyword_fn => if (prev != .keyword_pub) {
                setAt(diag, text, tok.loc.start, "'fn' is only allowed in 'pub fn hook(...)'", .{});
                return error.InvalidRules;
            },
            // Only the sign of a number argument, so negation never nests.
            .minus => switch (prev) {
                .l_paren, .comma => {},
                else => {
                    setAt(diag, text, tok.loc.start, "'-' is only allowed as the sign of a number", .{});
                    return error.InvalidRules;
                },
            },
            .keyword_pub => if (depth != 0) {
                setAt(diag, text, tok.loc.start, "'pub' is only allowed at the top level", .{});
                return error.InvalidRules;
            },
            .bang => switch (prev) {
                .l_paren, .bang, .keyword_and, .keyword_or, .comma, .equal => {},
                else => {
                    setAt(diag, text, tok.loc.start, "'!' is only allowed as 'not', before a condition", .{});
                    return error.InvalidRules;
                },
            },
            else => {},
        }
        // Each state allows exactly one next token: `|` after `)`, a name,
        // `|`, then the body's `{`.
        const expected: ?std.zig.Token.Tag = switch (capture) {
            0 => null,
            1 => .identifier,
            2 => .pipe,
            3 => .l_brace,
        };
        if (expected) |tag| {
            if (tok.tag != tag) {
                setAt(diag, text, tok.loc.start, "a capture is written `) |name| {{`", .{});
                return error.InvalidRules;
            }
            capture +%= 1;
        } else if (tok.tag == .pipe) {
            if (prev != .r_paren) {
                setAt(diag, text, tok.loc.start, "'|' is only allowed around a capture, as in `if (x.matches(\"re\")) |m| {{`", .{});
                return error.InvalidRules;
            }
            capture = 1;
        }
        if (prev == .minus and tok.tag != .number_literal) {
            setAt(diag, text, tok.loc.start, "'-' is only allowed as the sign of a number", .{});
            return error.InvalidRules;
        }
        if (tok.tag == .keyword_if) {
            if (prev == .keyword_else) {
                chains[depth] += 1;
                chain_total += 1;
            } else {
                chain_total -= chains[depth];
                chains[depth] = 0;
            }
        }
        bangs = if (tok.tag == .bang) bangs + 1 else 0;
        if (max_nesting < depth + chain_total + bangs) {
            setAt(diag, text, tok.loc.start, "rules nest more than {d} levels deep", .{max_nesting});
            return error.InvalidRules;
        }
        prev = tok.tag;
    }
}

const Param = struct { name: []const u8, target: Target };

/// What an accessor call such as req.header("X") or resp.status() reads.
const Accessor = union(enum) {
    header: struct { target: Target, name: plan.StrId },
    method,
    url: plan.UrlPart,
    status,
    ip: plan.Addr,
    ip_prefix: plan.AddrPrefix,
    txn_text: plan.TxnText,
    geo: plan.GeoRead,
    cookie: struct { target: Target, name: plan.StrId },
    query_param: plan.StrId,
    query_suffix,
    cache_status,
    sorted_query,
    cachekey_query: struct { is_pristine: bool, is_sorted: bool },
    cachekey_headers: plan.HeaderList,
    cachekey_capture: u16,
    cachekey_path: plan.KeyPath,
    cachekey_ua_class: u16,
    cachekey_cookies: plan.CookieList,
    cache_key,
    state: u16,
    number: plan.Number,
    process_id,
    unique_id,
    http_date,
};

/// Jump ops whose target is the position of a later op, filled in once
/// that op is emitted.
const Patches = std.ArrayList(usize);

const Lowerer = struct {
    tree: *const Ast,
    a: Allocator,
    diag: *Diagnostic,

    ats_name: ?[]const u8 = null,
    // querySuffix() decides between '?' and '&' from the value before it,
    // which is right for a URL but would put "?" inside a path or query, so
    // only values that can be whole URLs may use it.
    query_suffix_ok: bool = false,
    // A client controls the values rules build, so it could otherwise make
    // a failure skip rules that strip its headers or call an auth plugin.
    on_error: plan.ErrorPolicy = .fail_closed,
    /// Where on_error was declared, so a second declaration is an error
    /// rather than a silent change of policy.
    on_error_token: ?TokenIndex = null,
    plugins: std.ArrayList(PluginDecl) = .empty,
    strings: std.ArrayList([]const u8) = .empty,
    string_ids: std.StringHashMapUnmanaged(plan.StrId) = .empty,
    parts: std.ArrayList(Part) = .empty,
    configs: std.ArrayList(plan.ConfigSet) = .empty,
    config_decls: std.ArrayList(ConfigDecl) = .empty,
    counters: std.ArrayList(CounterDecl) = .empty,
    states: std.ArrayList(StateDecl) = .empty,
    sessions: std.ArrayList(SessionDecl) = .empty,
    strategies: std.ArrayList(StrategyDecl) = .empty,
    files: std.ArrayList(FileDecl) = .empty,
    checks: std.ArrayList(CheckDecl) = .empty,
    geo_dbs: std.ArrayList(GeoDecl) = .empty,
    regexes: std.ArrayList(plan.Regex) = .empty,
    query_filters: std.ArrayList(plan.QueryFilter) = .empty,
    key_captures: std.ArrayList(plan.KeyCapture) = .empty,
    ua_classifiers: std.ArrayList([]const plan.UaClass) = .empty,
    captures: std.ArrayList(plan.Capture) = .empty,
    cidr_lists: std.ArrayList([]const plan.Cidr) = .empty,
    string_sets: std.ArrayList([]const plan.StrId) = .empty,
    plans: [hook_count]?plan.Plan = @splat(null),
    hook_positions: [hook_count]Position = @splat(.{}),
    /// Source token of each op in plans, for validator errors.
    op_tokens: [hook_count][]const TokenIndex = @splat(&.{}),

    // The hook being lowered.
    hook: Hook = .remap,
    params: [4]Param = undefined,
    param_count: usize = 0,
    ops: std.ArrayList(Op) = .empty,
    tokens: std.ArrayList(TokenIndex) = .empty,
    /// Recursion depth of lowerStatement and lowerCond. The pre-scan already
    /// bounds it; this keeps a gap in the pre-scan from becoming a stack
    /// overflow.
    depth: usize = 0,
    /// The captures in scope, innermost last; a capture's slot is its index.
    scopes: [plan.max_capture_slots]Scope = undefined,
    scope_count: usize = 0,

    const Scope = struct {
        name: []const u8,
        /// The regex condition whose capture groups this scope collects.
        op: usize,
        groups: u8,
        used: u16 = 0,
    };

    fn scopeIndex(self: *const Lowerer, name: []const u8) ?usize {
        for (self.scopes[0..self.scope_count], 0..) |sc, i| {
            if (std.mem.eql(u8, sc.name, name)) {
                return i;
            }
        }
        return null;
    }

    fn fail(self: *Lowerer, token: TokenIndex, comptime fmt: []const u8, args: anytype) error{InvalidRules} {
        const loc = self.tree.tokenLocation(0, token);
        self.diag.set(loc.line + 1, loc.column + 1, fmt, args);
        return error.InvalidRules;
    }

    fn failNode(self: *Lowerer, node: Node.Index, comptime fmt: []const u8, args: anytype) error{InvalidRules} {
        return self.fail(self.tree.firstToken(node), fmt, args);
    }

    /// The error for status() or setStatus() on a message without a status
    /// this hook can use.
    fn statusUnavailable(self: *Lowerer, token: TokenIndex, comptime method: []const u8) error{InvalidRules} {
        if (plan.statusTarget(self.hook)) |target| {
            return self.fail(token, method ++ "() in {s} is only available on the {s}", .{ @tagName(self.hook), targetName(target) });
        }
        return self.fail(token, method ++ "() is only available in read_response and send_response, which have a response", .{});
    }

    /// The source text of token. A plain identifier, the commonest token the
    /// lowerer reads, ends at its first character that can't continue a
    /// name; tokenSlice runs the tokenizer to find that, which loading many
    /// rules pays for on every name.
    fn tokenText(self: *const Lowerer, token: TokenIndex) []const u8 {
        const source = self.tree.source;
        const start = self.tree.tokenStart(token);
        if (self.tree.tokenTag(token) == .identifier and (std.ascii.isAlphabetic(source[start]) or source[start] == '_')) {
            var end = start + 1;
            while (std.ascii.isAlphanumeric(source[end]) or source[end] == '_') {
                end += 1;
            }
            return source[start..end];
        }
        return self.tree.tokenSlice(token);
    }

    fn lowerFile(self: *Lowerer) Error!void {
        const decls = self.tree.rootDecls();
        // Declarations first: Zig lets a function use a const declared below it.
        for (decls) |decl| {
            switch (self.tree.nodeTag(decl)) {
                .fn_decl => {},
                .simple_var_decl => try self.lowerConst(decl),
                else => return self.failNode(decl, "only const declarations and hook functions are allowed at the top level", .{}),
            }
        }
        for (decls) |decl| {
            if (self.tree.nodeTag(decl) == .fn_decl) {
                try self.lowerHook(decl);
            }
        }
        for (&self.plans, 0..) |*slot, i| {
            if (slot.*) |*p| {
                p.strings = self.strings.items;
                p.parts = self.parts.items;
                p.configs = self.configs.items;
                p.plugin_count = cast(u16, self.plugins.items.len);
                p.counter_count = cast(u16, self.counters.items.len);
                p.state_count = cast(u16, self.states.items.len);
                p.check_count = cast(u16, self.checks.items.len);
                p.geo_count = cast(u8, self.geo_dbs.items.len);
                p.strategy_count = cast(u16, self.strategies.items.len);
                p.on_error = self.on_error;
                p.regexes = self.regexes.items;
                p.captures = self.captures.items;
                p.cidr_lists = self.cidr_lists.items;
                p.string_sets = self.string_sets.items;
                p.query_filters = self.query_filters.items;
                p.key_captures = self.key_captures.items;
                p.ua_classifiers = self.ua_classifiers.items;
                p.cache_flags = try plan.markRepeatedReads(self.a, p.*);
                var vd: plan.Diagnostic = .{};
                plan.validate(p.*, &vd) catch |err| {
                    const tokens = self.op_tokens[i];
                    const token = if (vd.op_index < tokens.len) tokens[vd.op_index] else 0;
                    return self.fail(token, "{s}", .{validationMessage(err)});
                };
            }
        }
    }

    fn lowerConst(self: *Lowerer, decl: Node.Index) Error!void {
        const vd = self.tree.fullVarDecl(decl).?;
        const mut_token = vd.ast.mut_token;
        if (self.tree.tokenTag(mut_token) != .keyword_const) {
            return self.fail(mut_token, "only const declarations are allowed", .{});
        }
        if (vd.extern_export_token != null or vd.threadlocal_token != null or vd.comptime_token != null or vd.ast.type_node != .none or vd.ast.align_node != .none or vd.ast.addrspace_node != .none or vd.ast.section_node != .none) {
            return self.fail(mut_token, "a declaration is only 'const name = value;'", .{});
        }
        const name_token = mut_token + 1;
        const name = self.tokenText(name_token);
        const init = vd.ast.init_node.unwrap() orelse return self.fail(name_token, "'{s}' has no value", .{name});

        if (std.mem.eql(u8, name, "on_error")) {
            if (self.on_error_token) |first| {
                const loc = self.tree.tokenLocation(0, first);
                return self.fail(name_token, "on_error is already declared, on line {d}", .{loc.line + 1});
            }
            self.on_error_token = name_token;
            if (self.tree.nodeTag(init) != .enum_literal) {
                return self.failNode(init, "on_error must be .fail_open or .fail_closed", .{});
            }
            self.on_error = std.meta.stringToEnum(plan.ErrorPolicy, self.tokenText(self.tree.nodeMainToken(init))) orelse
                return self.failNode(init, "on_error must be .fail_open or .fail_closed", .{});
            return;
        }
        if (self.isNameTaken(name)) {
            return self.fail(name_token, "'{s}' is already declared", .{name});
        }
        if (self.tree.nodeTag(init) == .builtin_call_two) {
            var buf: [2]Node.Index = undefined;
            const args = self.tree.builtinCallParams(&buf, init).?;
            if (!std.mem.eql(u8, self.tokenText(self.tree.nodeMainToken(init)), "@import") or args.len != 1 or
                !std.mem.eql(u8, try self.stringLiteral(args[0]), "ats"))
            {
                return self.failNode(init, "the only import allowed is @import(\"ats\")", .{});
            }
            if (self.ats_name != null) {
                return self.failNode(init, "ats is already imported", .{});
            }
            self.ats_name = name;
            return;
        }
        var buf: [1]Node.Index = undefined;
        if (self.tree.fullCall(&buf, init)) |call| {
            if (self.isDslMember(call.ast.fn_expr, "plugin")) {
                return self.lowerPluginDecl(name, name_token, init, call.ast.params);
            }
            if (self.isDslMember(call.ast.fn_expr, "counter")) {
                return self.lowerCounterDecl(name, name_token, init, call.ast.params);
            }
            if (self.isDslMember(call.ast.fn_expr, "state")) {
                return self.lowerStateDecl(name, name_token, init, call.ast.params);
            }
            if (self.isDslMember(call.ast.fn_expr, "geoDb")) {
                return self.lowerGeoDecl(name, name_token, init, call.ast.params);
            }
            const kinds = [_]struct { []const u8, plan.SessionField.Kind }{ .{ "sessionFlag", .flag }, .{ "sessionInt8", .int8 }, .{ "sessionInt16", .int16 } };
            for (kinds) |k| {
                if (self.isDslMember(call.ast.fn_expr, k[0])) {
                    return self.lowerSessionDecl(name, init, k[1], call.ast.params);
                }
            }
        }
        return self.failNode(init, "a declaration must be @import(\"ats\"), ats.plugin(...), ats.counter(...), ats.state(...), ats.geoDb(...), ats.sessionFlag(n), ats.sessionInt8(n), ats.sessionInt16() or on_error", .{});
    }

    fn isNameTaken(self: *const Lowerer, name: []const u8) bool {
        if (self.ats_name) |d| {
            if (std.mem.eql(u8, d, name)) {
                return true;
            }
        }
        return self.pluginIndex(name) != null or self.counterIndex(name) != null or self.stateIndex(name) != null or self.sessionIndex(name) != null or self.geoIndex(name) != null;
    }

    fn geoIndex(self: *const Lowerer, name: []const u8) ?u8 {
        for (self.geo_dbs.items, 0..) |g, i| {
            if (std.mem.eql(u8, g.decl_name, name)) {
                return cast(u8, i);
            }
        }
        return null;
    }

    /// The geolocation database an identifier names, if it names one.
    fn geoRef(self: *const Lowerer, node: Node.Index) ?u8 {
        if (self.tree.nodeTag(node) != .identifier) {
            return null;
        }
        return self.geoIndex(self.tokenText(self.tree.nodeMainToken(node)));
    }

    fn lowerGeoDecl(self: *Lowerer, name: []const u8, name_token: TokenIndex, call: Node.Index, args: []const Node.Index) Error!void {
        const usage = "ats.geoDb takes the path of a MaxMind database, relative to the rules file's directory, as a string literal";
        if (args.len != 1 or self.tree.nodeTag(args[0]) != .string_literal) {
            return self.failNode(call, usage, .{});
        }
        const path = try self.stringLiteral(args[0]);
        if (path.len == 0 or std.mem.indexOfScalar(u8, path, 0) != null) {
            return self.failNode(args[0], usage, .{});
        }
        for (self.geo_dbs.items) |g| {
            if (std.mem.eql(u8, g.path, path)) {
                return self.failNode(args[0], "database \"{s}\" is already declared, as {s}", .{ path, g.decl_name });
            }
        }
        if (plan.max_geo_dbs <= self.geo_dbs.items.len) {
            return self.fail(name_token, "a rules file may declare at most {d} geolocation databases", .{plan.max_geo_dbs});
        }
        const loc = self.tree.tokenLocation(0, name_token);
        try self.geo_dbs.append(self.a, .{ .decl_name = name, .path = path, .line = loc.line + 1, .column = loc.column + 1 });
    }

    /// Lowers a read of a geolocation database, such as geo.country(), for
    /// the client's address.
    fn geoRead(self: *Lowerer, db: u8, method_token: TokenIndex, args: []const Node.Index) Error!Accessor {
        const method = self.tokenText(method_token);
        const fields = [_]struct { []const u8, ?plan.GeoText }{ .{ "country", .country }, .{ "continent", .continent }, .{ "asnName", .asn_name }, .{ "asn", null } };
        for (fields) |f| {
            if (std.mem.eql(u8, method, f[0])) {
                try self.expectArgs(method_token, args, 0);
                const field = f[1] orelse return .{ .number = .{ .geo_asn = db } };
                return .{ .geo = .{ .db = db, .field = field } };
            }
        }
        return self.fail(method_token, "a geolocation database has country(), continent(), asn() and asnName()", .{});
    }

    fn sessionIndex(self: *const Lowerer, name: []const u8) ?usize {
        for (self.sessions.items, 0..) |s, i| {
            if (std.mem.eql(u8, s.decl_name, name)) {
                return i;
            }
        }
        return null;
    }

    /// The session field an identifier names, if it names one.
    fn sessionRef(self: *const Lowerer, node: Node.Index) ?plan.SessionField {
        if (self.tree.nodeTag(node) != .identifier) {
            return null;
        }
        const i = self.sessionIndex(self.tokenText(self.tree.nodeMainToken(node))) orelse return null;
        return self.sessions.items[i].field;
    }

    fn lowerSessionDecl(self: *Lowerer, name: []const u8, call: Node.Index, kind: plan.SessionField.Kind, args: []const Node.Index) Error!void {
        var field: plan.SessionField = .{ .kind = kind };
        switch (kind) {
            .flag, .int8 => {
                const count: u16 = if (kind == .flag) plan.SessionField.flag_count else plan.SessionField.int8_count;
                const what = if (kind == .flag) "ats.sessionFlag(n)" else "ats.sessionInt8(n)";
                if (args.len != 1) {
                    return self.failNode(call, "{s} takes which one, 0-{d}", .{ what, count - 1 });
                }
                const n = try self.numberBound(args[0], what, u16);
                if (count <= n) {
                    return self.failNode(args[0], "{s} takes which one, 0-{d}", .{ what, count - 1 });
                }
                field.index = @intCast(n);
            },
            else => if (args.len != 0) {
                return self.failNode(call, "ats.sessionInt16() takes no argument: a session has one", .{});
            },
        }
        for (self.sessions.items) |s| {
            if (s.field == field) {
                return self.failNode(call, "this session field is already declared, as {s}", .{s.decl_name});
            }
        }
        try self.sessions.append(self.a, .{ .decl_name = name, .field = field });
    }

    fn stateIndex(self: *const Lowerer, name: []const u8) ?usize {
        for (self.states.items, 0..) |s, i| {
            if (std.mem.eql(u8, s.decl_name, name)) {
                return i;
            }
        }
        return null;
    }

    /// The state an identifier names, if it names one.
    fn stateRef(self: *const Lowerer, node: Node.Index) ?u16 {
        if (self.tree.nodeTag(node) != .identifier) {
            return null;
        }
        const i = self.stateIndex(self.tokenText(self.tree.nodeMainToken(node))) orelse return null;
        return cast(u16, i);
    }

    fn lowerStateDecl(self: *Lowerer, name: []const u8, name_token: TokenIndex, call: Node.Index, args: []const Node.Index) Error!void {
        if (args.len != 1) {
            return self.failNode(call, "ats.state takes the state's name", .{});
        }
        if (plan.max_states <= self.states.items.len) {
            return self.fail(name_token, "a rules file may declare at most {d} states", .{plan.max_states});
        }
        const state_name = try self.stringLiteral(args[0]);
        if (!plan.stateNameAllowed(state_name)) {
            return self.failNode(args[0], "a state's name is 1-64 letters, digits and \"._-\"", .{});
        }
        for (self.states.items) |s| {
            if (std.mem.eql(u8, s.name, state_name)) {
                return self.failNode(args[0], "state \"{s}\" is already declared, as {s}", .{ state_name, s.decl_name });
            }
        }
        try self.states.append(self.a, .{ .decl_name = name, .name = state_name });
    }

    fn counterIndex(self: *const Lowerer, name: []const u8) ?usize {
        for (self.counters.items, 0..) |c, i| {
            if (std.mem.eql(u8, c.decl_name, name)) {
                return i;
            }
        }
        return null;
    }

    fn lowerCounterDecl(self: *Lowerer, name: []const u8, name_token: TokenIndex, call: Node.Index, args: []const Node.Index) Error!void {
        if (args.len != 1) {
            return self.failNode(call, "ats.counter takes the statistic's name", .{});
        }
        if (plan.max_counters <= self.counters.items.len) {
            return self.fail(name_token, "a rules file may declare at most {d} counters", .{plan.max_counters});
        }
        const stat_name = try self.stringLiteral(args[0]);
        if (!plan.counterNameAllowed(stat_name)) {
            return self.failNode(args[0], "a counter's name is 1-255 letters, digits and \"._-\", and not core's \"proxy.\" statistics; use one such as \"plugin.zig_dsl.denied\"", .{});
        }
        const loc = self.tree.tokenLocation(0, name_token);
        try self.counters.append(self.a, .{ .decl_name = name, .name = stat_name, .line = loc.line + 1, .column = loc.column + 1 });
    }

    fn pluginIndex(self: *const Lowerer, name: []const u8) ?usize {
        for (self.plugins.items, 0..) |p, i| {
            if (std.mem.eql(u8, p.name, name)) {
                return i;
            }
        }
        return null;
    }

    /// Whether node is ats.<member>. The ats import may be declared after
    /// the use, so the receiver is matched by the name the file imports it as
    /// once known, and otherwise by its conventional name.
    fn isDslMember(self: *const Lowerer, node: Node.Index, member: []const u8) bool {
        if (self.tree.nodeTag(node) != .field_access) {
            return false;
        }
        const lhs, const field = self.tree.nodeData(node).node_and_token;
        if (self.tree.nodeTag(lhs) != .identifier) {
            return false;
        }
        return self.tokenIs(self.tree.nodeMainToken(lhs), self.ats_name orelse "ats") and self.tokenIs(field, member);
    }

    /// Whether identifier token is text. It compares in place without
    /// finding where the token ends, which matters on paths that test every
    /// call against several names.
    fn tokenIs(self: *const Lowerer, token: TokenIndex, text: []const u8) bool {
        const rest = self.tree.source[self.tree.tokenStart(token)..];
        if (!std.mem.startsWith(u8, rest, text)) {
            return false;
        }
        return rest.len == text.len or !(std.ascii.isAlphanumeric(rest[text.len]) or rest[text.len] == '_');
    }

    fn lowerPluginDecl(self: *Lowerer, name: []const u8, name_token: TokenIndex, call: Node.Index, args: []const Node.Index) Error!void {
        if (args.len < 1 or 2 < args.len) {
            return self.failNode(call, "ats.plugin takes a path and an optional tuple of arguments", .{});
        }
        if (std.math.maxInt(u16) <= self.plugins.items.len) {
            return self.fail(name_token, "too many plugins", .{});
        }
        const path = try self.cString(args[0]);
        if (path.len == 0) {
            return self.failNode(args[0], "plugin path is empty", .{});
        }
        var plugin_args: std.ArrayList([:0]const u8) = .empty;
        if (args.len == 2) {
            for (try self.tupleElements(args[1])) |arg| {
                try plugin_args.append(self.a, try self.cString(arg));
            }
        }
        const loc = self.tree.tokenLocation(0, name_token);
        try self.plugins.append(self.a, .{
            .name = name,
            .path = path,
            .args = plugin_args.items,
            .line = loc.line + 1,
            .column = loc.column + 1,
        });
    }

    /// The elements of a tuple literal .{ a, b }; .{} is the empty tuple.
    fn tupleElements(self: *Lowerer, node: Node.Index) Error![]const Node.Index {
        if (self.tree.nodeTag(node) == .struct_init_dot_two) {
            var buf: [2]Node.Index = undefined;
            const init = self.tree.fullStructInit(&buf, node).?;
            if (init.ast.fields.len == 0) {
                return &.{};
            }
        }
        var buf: [2]Node.Index = undefined;
        const init = self.tree.fullArrayInit(&buf, node) orelse return self.failNode(node, "expected a tuple such as .{{ \"a\", \"b\" }}", .{});
        if (init.ast.type_expr != .none) {
            return self.failNode(node, "expected a tuple such as .{{ \"a\", \"b\" }}", .{});
        }
        // buf may back the result, so copy it out of this frame.
        return self.a.dupe(Node.Index, init.ast.elements);
    }

    fn stringLiteral(self: *Lowerer, node: Node.Index) Error![]const u8 {
        if (self.tree.nodeTag(node) != .string_literal) {
            return self.failNode(node, "expected a string literal", .{});
        }
        const token = self.tree.nodeMainToken(node);
        // A literal without escapes is its source text between the quotes,
        // which the arena already holds for as long as the rules.
        const source = self.tree.source;
        const start = self.tree.tokenStart(token) + 1;
        if (std.mem.indexOfAnyPos(u8, source, start, "\"\\\n")) |end| {
            if (source[end] == '"') {
                return source[start..end];
            }
        }
        return std.zig.string_literal.parseAlloc(self.a, self.tokenText(token)) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidLiteral => return self.fail(token, "invalid escape sequence in string literal", .{}),
        };
    }

    /// A string literal for a C API, which would silently cut it at a NUL.
    fn cString(self: *Lowerer, node: Node.Index) Error![:0]const u8 {
        const s = try self.stringLiteral(node);
        if (std.mem.indexOfScalar(u8, s, 0) != null) {
            return self.failNode(node, "plugin path and arguments may not contain NUL", .{});
        }
        return self.a.dupeSentinel(u8, s, 0);
    }

    fn intern(self: *Lowerer, node: Node.Index) Error!plan.StrId {
        return self.internText(try self.stringLiteral(node), node);
    }

    /// Interns s; at names the source node an error points to.
    fn internText(self: *Lowerer, s: []const u8, at: Node.Index) Error!plan.StrId {
        const entry = try self.string_ids.getOrPut(self.a, s);
        if (!entry.found_existing) {
            const id = std.math.cast(plan.StrId, self.strings.items.len) orelse return self.failNode(at, "too many distinct strings", .{});
            try self.strings.append(self.a, s);
            entry.value_ptr.* = id;
        }
        return entry.value_ptr.*;
    }

    /// In remap, a redirect that core answers before contacting the origin. In
    /// the response hooks, it is shorthand for setStatus and a Location header
    /// on the response; the body stays what it was.
    fn lowerRedirect(self: *Lowerer, target: Target, method_token: TokenIndex, status_node: Node.Index, location_node: Node.Index, token: TokenIndex) Error!void {
        const code = try self.statusCode(status_node);
        if (self.hook == .remap and target == .client_request) {
            // Core adds the Location header only for these.
            if (!plan.isRemapRedirectStatus(code)) {
                return self.failNode(status_node, "in remap, redirect takes 301, 302, 307 or 308, not {d}", .{code});
            }
            try self.redirectTarget(location_node);
            _ = try self.emit(.{ .redirect = .{ .status = code, .value = try self.lowerUrlValue(location_node) } }, token);
            return;
        }
        if (plan.statusTarget(self.hook) == target) {
            if (!plan.isResponseRedirectStatus(code)) {
                return self.failNode(status_node, "redirect takes 301, 302, 303, 307 or 308, not {d}", .{code});
            }
            try self.redirectTarget(location_node);
            _ = try self.emit(.{ .response_redirect = .{ .target = target, .status = code, .value = try self.lowerUrlValue(location_node) } }, token);
            return;
        }
        return self.fail(method_token, "redirect() is available on the client request in remap, and on the response in read_response and send_response", .{});
    }

    /// Refuses a literal redirect target now; a built one is checked as it
    /// is built.
    fn redirectTarget(self: *Lowerer, node: Node.Index) Error!void {
        if (self.tree.nodeTag(node) == .string_literal and !plan.redirectValueAllowed(try self.stringLiteral(node))) {
            return self.failNode(node, "a redirect target can't be empty, start with \"//\", have a scheme other than http or https, have a scheme without \"://\" and a host, have a user before the host, or contain spaces, control characters or backslashes", .{});
        }
    }

    /// A body's Content-Type, which must be written out: a type taken from
    /// the request would let a client choose how its own text is shown.
    fn contentType(self: *Lowerer, node: Node.Index) Error!plan.StrId {
        if (self.tree.nodeTag(node) != .string_literal or !plan.contentTypeAllowed(try self.stringLiteral(node))) {
            return self.failNode(node, "a content type is a non-empty string literal without control characters, such as \"text/plain\"", .{});
        }
        return self.intern(node);
    }

    fn portNumber(self: *Lowerer, node: Node.Index) Error!u16 {
        if (self.tree.nodeTag(node) != .number_literal) {
            return self.failNode(node, "setPort takes a port number", .{});
        }
        const text = self.tokenText(self.tree.nodeMainToken(node));
        for (text) |ch| {
            if (!std.ascii.isDigit(ch)) {
                return self.failNode(node, "a port is a plain decimal number", .{});
            }
        }
        const port = std.fmt.parseInt(u16, text, 10) catch 0;
        if (port == 0) {
            return self.failNode(node, "port {s} is outside 1-65535", .{text});
        }
        return port;
    }

    /// A DSCP (RFC 2474): a plain decimal 0-63.
    fn dscpValue(self: *Lowerer, node: Node.Index) Error!u6 {
        if (self.tree.nodeTag(node) != .number_literal) {
            return self.failNode(node, "setDscp takes a number, 0-63", .{});
        }
        const text = self.tokenText(self.tree.nodeMainToken(node));
        for (text) |ch| {
            if (!std.ascii.isDigit(ch)) {
                return self.failNode(node, "a DSCP is a plain decimal number, 0-63", .{});
            }
        }
        return std.fmt.parseInt(u6, text, 10) catch self.failNode(node, "DSCP {s} is outside 0-63", .{text});
    }

    /// The name of an enum literal; expected says what belongs there.
    fn enumArg(self: *Lowerer, node: Node.Index, comptime expected: []const u8) Error![]const u8 {
        if (self.tree.nodeTag(node) != .enum_literal) {
            return self.failNode(node, expected, .{});
        }
        return self.tokenText(self.tree.nodeMainToken(node));
    }

    /// A control for setHttpCntl or httpCntl, named what, as an enum literal.
    fn httpCntl(self: *Lowerer, node: Node.Index, comptime what: []const u8) Error!plan.HttpCntl {
        const expected = what ++ " takes a control: .logging, .intercept_retry, .resp_cacheable, .req_cacheable, .server_no_store, .txn_debug or .skip_remap";
        if (self.tree.nodeTag(node) != .enum_literal) {
            return self.failNode(node, expected, .{});
        }
        return std.meta.stringToEnum(plan.HttpCntl, self.tokenText(self.tree.nodeMainToken(node))) orelse
            self.failNode(node, expected, .{});
    }

    /// A timeout kind for setOriginTimeout, as an enum literal.
    fn originTimeout(self: *Lowerer, node: Node.Index) Error!plan.OriginTimeout {
        const expected = "setOriginTimeout takes a timeout: .active, .inactive, .connect or .dns";
        if (self.tree.nodeTag(node) != .enum_literal) {
            return self.failNode(node, expected, .{});
        }
        return std.meta.stringToEnum(plan.OriginTimeout, self.tokenText(self.tree.nodeMainToken(node))) orelse
            self.failNode(node, expected, .{});
    }

    /// A timeout in milliseconds: a plain decimal from 1 to the largest
    /// core takes.
    fn timeoutMs(self: *Lowerer, node: Node.Index) Error!u32 {
        if (self.tree.nodeTag(node) != .number_literal) {
            return self.failNode(node, "setOriginTimeout takes a number of milliseconds", .{});
        }
        const text = self.tokenText(self.tree.nodeMainToken(node));
        for (text) |ch| {
            if (!std.ascii.isDigit(ch)) {
                return self.failNode(node, "a timeout is a plain decimal number of milliseconds", .{});
            }
        }
        const ms = std.fmt.parseInt(u32, text, 10) catch 0;
        if (ms == 0 or plan.max_timeout_ms < ms) {
            return self.failNode(node, "a timeout is 1 to {d} milliseconds", .{plan.max_timeout_ms});
        }
        return ms;
    }

    fn isNull(self: *Lowerer, node: Node.Index) bool {
        return self.tree.nodeTag(node) == .identifier and std.mem.eql(u8, self.tokenText(self.tree.nodeMainToken(node)), "null");
    }

    fn isBoolLiteral(self: *Lowerer, node: Node.Index) bool {
        if (self.tree.nodeTag(node) != .identifier) {
            return false;
        }
        const text = self.tokenText(self.tree.nodeMainToken(node));
        return std.mem.eql(u8, text, "true") or std.mem.eql(u8, text, "false");
    }

    fn boolLiteral(self: *Lowerer, node: Node.Index, comptime what: []const u8) Error!bool {
        if (self.tree.nodeTag(node) == .identifier) {
            const text = self.tokenText(self.tree.nodeMainToken(node));
            if (std.mem.eql(u8, text, "true")) {
                return true;
            }
            if (std.mem.eql(u8, text, "false")) {
                return false;
            }
        }
        return self.failNode(node, what ++ " takes true or false", .{});
    }

    /// A socket mark, in decimal or with 0x in hex as netfilter rules
    /// usually write it.
    fn markValue(self: *Lowerer, node: Node.Index) Error!u32 {
        if (self.tree.nodeTag(node) != .number_literal) {
            return self.failNode(node, "setMark takes a number, 0-4294967295", .{});
        }
        const text = self.tokenText(self.tree.nodeMainToken(node));
        const is_hex = std.mem.startsWith(u8, text, "0x");
        const digits = if (is_hex) text[2..] else text;
        for (digits) |ch| {
            const ok = if (is_hex) std.ascii.isHex(ch) else std.ascii.isDigit(ch);
            if (!ok) {
                return self.failNode(node, "a mark is a decimal or 0x hex number, without underscores", .{});
            }
        }
        if (digits.len == 0) {
            return self.failNode(node, "a mark is a decimal or 0x hex number, without underscores", .{});
        }
        return std.fmt.parseInt(u32, digits, if (is_hex) 16 else 10) catch
            self.failNode(node, "mark {s} is outside 32 bits", .{text});
    }

    fn statusCode(self: *Lowerer, node: Node.Index) Error!u16 {
        if (self.tree.nodeTag(node) != .number_literal) {
            return self.failNode(node, "expected a status code", .{});
        }
        const text = self.tokenText(self.tree.nodeMainToken(node));
        for (text) |ch| {
            if (!std.ascii.isDigit(ch)) {
                return self.failNode(node, "a status code is a plain decimal number", .{});
            }
        }
        const code = std.fmt.parseInt(u16, text, 10) catch return self.failNode(node, "status code {s} is out of range", .{text});
        if (code < 100 or 599 < code) {
            return self.failNode(node, "status code {d} is outside 100-599", .{code});
        }
        return code;
    }

    fn lowerHook(self: *Lowerer, decl: Node.Index) Error!void {
        var buf: [1]Node.Index = undefined;
        const proto = self.tree.fullFnProto(&buf, decl).?;
        const fn_token = proto.ast.fn_token;
        const name_token = proto.name_token orelse return self.fail(fn_token, "a hook function needs a name", .{});
        const name = self.tokenText(name_token);
        const hook = std.meta.stringToEnum(Hook, name) orelse
            return self.fail(name_token, "'{s}' is not a hook; hooks are remap, read_request, post_remap, send_request, read_response and send_response", .{name});
        if (proto.visib_token == null) {
            return self.fail(fn_token, "hook function '{s}' must be pub", .{name});
        }
        if (proto.extern_export_inline_token != null or proto.lib_name != null or proto.ast.align_expr != .none or
            proto.ast.addrspace_expr != .none or proto.ast.section_expr != .none or proto.ast.callconv_expr != .none)
        {
            return self.fail(fn_token, "a hook function is only 'pub fn {s}(...) void'", .{name});
        }
        const ret = proto.ast.return_type.unwrap() orelse return self.fail(name_token, "hook '{s}' must return void", .{name});
        if (self.tree.nodeTag(ret) != .identifier or !std.mem.eql(u8, self.tokenText(self.tree.nodeMainToken(ret)), "void")) {
            return self.failNode(ret, "hook '{s}' must return void", .{name});
        }
        if (self.plans[@backingInt(hook)] != null) {
            return self.fail(name_token, "hook '{s}' is defined twice", .{name});
        }

        const loc = self.tree.tokenLocation(0, name_token);
        self.hook_positions[@backingInt(hook)] = .{ .line = loc.line + 1, .column = loc.column + 1 };
        self.hook = hook;
        self.param_count = 0;
        var it = proto.iterate(self.tree);
        while (it.next()) |param| {
            try self.lowerParam(param);
        }

        self.ops = .empty;
        self.tokens = .empty;
        const body = self.tree.nodeData(decl).node_and_node[1];
        try self.lowerBlock(body);
        // An empty hook is still recorded so a duplicate is caught.
        self.plans[@backingInt(hook)] = .{ .hook = hook, .ops = self.ops.items, .strings = &.{}, .parts = &.{} };
        self.op_tokens[@backingInt(hook)] = self.tokens.items;
    }

    fn lowerParam(self: *Lowerer, param: Ast.full.FnProto.Param) Error!void {
        const name_token = param.name_token orelse {
            const at = if (param.type_expr) |t| self.tree.firstToken(t) else param.first_doc_comment orelse 0;
            return self.fail(at, "a hook parameter needs a name", .{});
        };
        const name = self.tokenText(name_token);
        if (param.comptime_noalias != null or param.anytype_ellipsis3 != null) {
            return self.fail(name_token, "parameter '{s}' must be 'name: ats.Message'", .{name});
        }
        const type_expr = param.type_expr orelse return self.fail(name_token, "parameter '{s}' needs a type", .{name});
        const target: Target = blk: {
            inline for (.{
                .{ "ClientRequest", Target.client_request },
                .{ "ServerRequest", Target.server_request },
                .{ "ServerResponse", Target.server_response },
                .{ "ClientResponse", Target.client_response },
            }) |pair| {
                if (self.isDslMember(type_expr, pair[0])) {
                    break :blk pair[1];
                }
            }
            return self.failNode(type_expr, "parameter type must be ats.ClientRequest, ats.ServerRequest, ats.ServerResponse or ats.ClientResponse", .{});
        };
        if (!plan.canRead(self.hook, target)) {
            return self.fail(name_token, "{s} cannot see the {s}", .{ @tagName(self.hook), targetName(target) });
        }
        if (self.isNameTaken(name) or self.paramIndex(name) != null) {
            return self.fail(name_token, "'{s}' is already declared", .{name});
        }
        for (self.params[0..self.param_count]) |p| {
            if (p.target == target) {
                return self.fail(name_token, "the {s} is already parameter '{s}'", .{ targetName(target), p.name });
            }
        }
        // Distinct targets bound this, and there are only four.
        self.params[self.param_count] = .{ .name = name, .target = target };
        self.param_count += 1;
    }

    fn paramIndex(self: *const Lowerer, name: []const u8) ?usize {
        for (self.params[0..self.param_count], 0..) |p, i| {
            if (std.mem.eql(u8, p.name, name)) {
                return i;
            }
        }
        return null;
    }

    fn emit(self: *Lowerer, op: Op, token: TokenIndex) Error!usize {
        if (plan.max_ops <= self.ops.items.len) {
            return self.fail(token, "{s} has more than {d} operations", .{ @tagName(self.hook), plan.max_ops });
        }
        try self.ops.append(self.a, op);
        try self.tokens.append(self.a, token);
        return self.ops.items.len - 1;
    }

    /// Points every jump in patches at the next op to be emitted.
    fn patchHere(self: *Lowerer, patches: *const Patches) void {
        // emit caps ops at max_ops, which fits a u16.
        const here = cast(u16, self.ops.items.len);
        for (patches.items) |i| {
            switch (self.ops.items[i]) {
                .jump => |*t| t.* = here,
                .jump_if_true => |*t| t.* = here,
                .jump_if_false => |*t| t.* = here,
                else => {},
            }
        }
    }

    fn lowerBlock(self: *Lowerer, node: Node.Index) Error!void {
        var buf: [2]Node.Index = undefined;
        const statements = self.tree.blockStatements(&buf, node) orelse return self.failNode(node, "expected a block", .{});
        // Statements may recurse into lowerBlock, which reuses buf in a
        // new frame, so this frame's slice stays intact.
        for (statements) |statement| {
            try self.lowerStatement(statement);
        }
    }

    fn enter(self: *Lowerer, node: Node.Index) Error!void {
        // Each level the pre-scan counts can cost two levels here, such as
        // `!(` or a brace around a nested if.
        if (2 * max_nesting <= self.depth) {
            return self.failNode(node, "rules nest more than {d} levels deep", .{max_nesting});
        }
        self.depth += 1;
    }

    fn lowerStatement(self: *Lowerer, node: Node.Index) Error!void {
        try self.enter(node);
        defer self.depth -= 1;
        switch (self.tree.nodeTag(node)) {
            .block, .block_semicolon, .block_two, .block_two_semicolon => try self.lowerBlock(node),
            .if_simple, .@"if" => try self.lowerIf(node),
            .call_one, .call_one_comma, .call, .call_comma => try self.lowerCallStatement(node),
            else => return self.failNode(node, "only if/else and method calls are allowed in a hook", .{}),
        }
    }

    fn lowerIf(self: *Lowerer, node: Node.Index) Error!void {
        const full = self.tree.fullIf(node).?;
        if (full.error_token != null) {
            return self.fail(full.ast.if_token, "if conditions cannot capture errors", .{});
        }
        var on_false: Patches = .empty;
        if (full.payload_token) |payload| {
            try self.lowerCapturingIf(full.ast.cond_expr, payload, full.ast.then_expr, &on_false);
        } else {
            try self.lowerCond(full.ast.cond_expr, &on_false, false);
            try self.lowerStatement(full.ast.then_expr);
        }
        if (full.ast.else_expr.unwrap()) |else_expr| {
            var to_end: Patches = .empty;
            try to_end.append(self.a, try self.emit(.{ .jump = 0 }, full.else_token));
            self.patchHere(&on_false);
            try self.lowerStatement(else_expr);
            self.patchHere(&to_end);
        } else {
            self.patchHere(&on_false);
        }
    }

    /// Lowers `if (x.matches("re")) |m| body`: the match keeps the groups
    /// body uses, through m.group(n), in the capture slot for this depth.
    fn lowerCapturingIf(self: *Lowerer, cond: Node.Index, payload: TokenIndex, body: Node.Index, on_false: *Patches) Error!void {
        if (self.tree.tokenTag(payload) != .identifier) {
            return self.fail(payload, "a capture is a name, as in |m|", .{});
        }
        const name = self.tokenText(payload);
        if (std.mem.eql(u8, name, "_")) {
            return self.fail(payload, "a capture that is never used isn't needed; drop |_|", .{});
        }
        if (self.isNameTaken(name) or self.paramIndex(name) != null or self.scopeIndex(name) != null) {
            return self.fail(payload, "'{s}' is already declared", .{name});
        }
        if (plan.max_capture_slots <= self.scope_count) {
            return self.fail(payload, "captures nest at most {d} deep", .{plan.max_capture_slots});
        }
        const tag = self.tree.nodeTag(cond);
        if (tag != .call_one and tag != .call_one_comma and tag != .call and tag != .call_comma) {
            return self.failNode(cond, "only a single matches(...) test can capture, without !, and or or", .{});
        }
        const token = self.tree.firstToken(cond);
        var op = try self.lowerTest(cond);
        if (op != .cond or op.cond.match.kind != .regex) {
            return self.failNode(cond, "only matches(...) and matchesNoCase(...) can capture", .{});
        }
        const slot = self.scope_count;
        if (plan.no_capture <= self.captures.items.len) {
            return self.fail(payload, "a rules file may capture at most {d} times", .{plan.no_capture});
        }
        op.cond.capture = cast(u8, self.captures.items.len);
        try self.captures.append(self.a, .{ .slot = cast(u8, slot), .groups = 0 });
        const index = try self.emit(op, token);
        try on_false.append(self.a, try self.emit(.{ .jump_if_false = 0 }, token));

        self.scopes[slot] = .{ .name = name, .op = index, .groups = self.regexes.items[op.cond.match.value].groups };
        self.scope_count += 1;
        try self.lowerStatement(body);
        self.scope_count -= 1;
        const used = self.scopes[slot].used;
        if (used == 0) {
            return self.fail(payload, "capture '{s}' is never used; drop |{s}| or use {s}.group(n)", .{ name, name, name });
        }
        self.captures.items[self.ops.items[index].cond.capture].groups = used;
    }

    /// Emits code for a condition. With jump_when false, control falls
    /// through when cond holds and jumps (via exits) when it does not; with
    /// true, the reverse. Every jump goes forward.
    fn lowerCond(self: *Lowerer, node: Node.Index, exits: *Patches, jump_when: bool) Error!void {
        try self.enter(node);
        defer self.depth -= 1;
        switch (self.tree.nodeTag(node)) {
            .grouped_expression => try self.lowerCond(self.tree.nodeData(node).node_and_token[0], exits, jump_when),
            .bool_not => try self.lowerCond(self.tree.nodeData(node).node, exits, !jump_when),
            .bool_and, .bool_or => {
                const tag = self.tree.nodeTag(node);
                const is_and = tag == .bool_and;
                // "a or b or c" parses left-deep, one level per operand, so
                // the chain is walked with a loop rather than recursion.
                var operands: std.ArrayList(Node.Index) = .empty;
                var left = node;
                while (self.tree.nodeTag(left) == tag) {
                    const lhs, const rhs = self.tree.nodeData(left).node_and_node;
                    try operands.append(self.a, rhs);
                    left = lhs;
                }
                try operands.append(self.a, left);
                std.mem.reverse(Node.Index, operands.items);

                // "a and b" exits on false if any operand is false; "a or b"
                // exits on true if any is true. Otherwise every operand but
                // the last decides the result early by skipping the rest,
                // through a local label.
                if (is_and != jump_when) {
                    for (operands.items) |operand| {
                        try self.lowerCond(operand, exits, jump_when);
                    }
                } else {
                    var skip: Patches = .empty;
                    const last = operands.items.len - 1;
                    for (operands.items[0..last]) |operand| {
                        try self.lowerCond(operand, &skip, !jump_when);
                    }
                    try self.lowerCond(operands.items[last], exits, jump_when);
                    self.patchHere(&skip);
                }
            },
            .call_one, .call_one_comma, .call, .call_comma => {
                const token = self.tree.firstToken(node);
                _ = try self.emit(try self.lowerTest(node), token);
                const jump: Op = if (jump_when) .{ .jump_if_true = 0 } else .{ .jump_if_false = 0 };
                try exits.append(self.a, try self.emit(jump, token));
            },
            else => return self.failNode(node, "a condition is a test such as req.header(\"X\").exists(), combined with and, or and !", .{}),
        }
    }

    /// Lowers one test, such as req.path().startsWith("api/"), to the op
    /// that sets the condition flag.
    fn lowerTest(self: *Lowerer, node: Node.Index) Error!Op {
        var buf: [1]Node.Index = undefined;
        const call = self.tree.fullCall(&buf, node).?;
        const args = call.ast.params;
        const subject_node, const method_token = try self.methodCall(call.ast.fn_expr);
        const method = self.tokenText(method_token);
        if (try self.lowerDslFlag(call.ast.fn_expr, method_token, args)) |number| {
            return .{ .number_in = .{ .number = number, .lo = 1, .hi = 1 } };
        }
        // req.header("A") alone reads a value but tests nothing.
        if (self.tree.nodeTag(subject_node) == .identifier and self.stateRef(subject_node) == null and self.sessionRef(subject_node) == null) {
            return self.failNode(node, "a condition is a test such as req.header(\"X\").exists(), not a value", .{});
        }
        if (try self.timeField(subject_node)) |field| {
            return self.lowerTimeTest(field, method_token, args);
        }
        const accessor, const decode = try self.lowerSource(subject_node);

        if (accessor == .status) {
            if (std.mem.eql(u8, method, "in")) {
                try self.expectArgs(method_token, args, 2);
                const lo = try self.statusCode(args[0]);
                const hi = try self.statusCode(args[1]);
                if (hi < lo) {
                    return self.failNode(args[0], "status range {d}-{d} is empty", .{ lo, hi });
                }
                return .{ .status_in = .{ .lo = lo, .hi = hi } };
            }
            if (std.mem.eql(u8, method, "eql")) {
                try self.expectArgs(method_token, args, 1);
                const code = try self.statusCode(args[0]);
                return .{ .status_in = .{ .lo = code, .hi = code } };
            }
            return self.fail(method_token, "status() supports in(lo, hi) and eql(code)", .{});
        }
        if (accessor == .number) {
            return self.lowerNumberTest(accessor.number, method_token, args);
        }
        // A state tested against a number reads its text as one; eql of
        // a string stays a text test.
        if (accessor == .state and (std.mem.eql(u8, method, "lt") or std.mem.eql(u8, method, "gt") or std.mem.eql(u8, method, "in") or
            (std.mem.eql(u8, method, "eql") and args.len == 1 and self.tree.nodeTag(args[0]) == .number_literal)))
        {
            return self.lowerNumberTest(.{ .state = accessor.state }, method_token, args);
        }

        const subject: plan.Subject = switch (accessor) {
            .header => |h| if (decode) .{ .header_decoded = .{ .target = h.target, .name = h.name } } else .{ .header = .{ .target = h.target, .name = h.name } },
            .method => .method,
            .url => |u| if (decode) .{ .url_decoded = u } else .{ .url = u },
            .ip => |which| .{ .ip = which },
            .ip_prefix => |p| .{ .ip_prefix = p },
            .txn_text => |which| .{ .txn_text = which },
            .geo => |g| .{ .geo = g },
            .cookie => |c| .{ .cookie = .{ .target = c.target, .name = c.name } },
            .query_param => |name| if (decode) .{ .query_param_decoded = name } else .{ .query_param = name },
            .query_suffix => return self.fail(method_token, "querySuffix() is part of a value; test query() instead", .{}),
            .sorted_query => return self.fail(method_token, "sortedQuery() is part of a value; test query() or queryParam() instead", .{}),
            .cachekey_query => |q| return if (q.is_pristine) self.fail(method_token, "the query as cachekey.so orders it is part of a value; test ats.pristineUrl(.query) instead", .{}) else self.fail(method_token, "the query as cachekey.so orders it is part of a value; test query() or queryParam() instead", .{}),
            .cachekey_headers => return self.fail(method_token, "cachekeyHeaders() is part of a value; test header() instead", .{}),
            .cachekey_capture => return self.fail(method_token, "cachekeyCapture() and the other captures for keys are part of a value; test header(), host(), port() or path() instead", .{}),
            .cachekey_path => return self.fail(method_token, "cachekeyPath() is part of a value; test path() instead", .{}),
            .cachekey_ua_class => return self.fail(method_token, "cachekeyUaClass() is part of a value; test header(\"User-Agent\") instead", .{}),
            .cachekey_cookies => return self.fail(method_token, "cachekeyCookies() is part of a value; test cookie() instead", .{}),
            .cache_key => return self.fail(method_token, "cacheKey() is part of a value, such as a header's, and can't be tested", .{}),
            .status => return self.fail(method_token, "status() supports in(lo, hi) and eql(code)", .{}),
            .cache_status => .cache_status,
            .state => |i| .{ .state = i },
            .number => unreachable,
            .process_id, .unique_id => return self.fail(method_token, "{s} is part of a value, such as a header's, and can't be tested", .{if (accessor == .process_id) "ats.processId()" else "ats.uniqueId()"}),
            .http_date => return self.fail(method_token, "ats.now().httpDate() is part of a value, such as a Date or Expires header's; test the time with its parts or epoch()", .{}),
        };
        if (accessor == .cache_status and (std.mem.eql(u8, method, "eql") or std.mem.eql(u8, method, "eqlNoCase"))) {
            try self.expectArgs(method_token, args, 1);
            try self.checkCacheStatus(args[0], std.mem.eql(u8, method, "eqlNoCase"));
        }
        if (decode and (std.mem.eql(u8, method, "exists") or std.mem.eql(u8, method, "inCidr"))) {
            return self.fail(method_token, "{s}() tests a value that decoded() doesn't change; drop decoded()", .{method});
        }
        if (std.mem.eql(u8, method, "inCidr")) {
            if (accessor != .ip) {
                return self.fail(method_token, "inCidr() applies to an address: req.clientIp(), req.localIp(), ats.serverIp() or ats.outboundIp()", .{});
            }
            try self.expectArgs(method_token, args, 1);
            return .{ .cond = .{ .subject = subject, .match = .{ .kind = .cidr, .value = try self.lowerCidrList(args[0]) } } };
        }
        // isSet() reads a state as a flag; it is set to anything at all.
        if (accessor == .state and std.mem.eql(u8, method, "isSet")) {
            try self.expectArgs(method_token, args, 0);
            return .{ .cond = .{ .subject = subject, .match = .{ .kind = .exists } } };
        }
        if (std.mem.eql(u8, method, "exists")) {
            if (accessor != .header and accessor != .cookie and accessor != .query_param and accessor != .state and accessor != .txn_text and accessor != .geo) {
                return self.fail(method_token, "exists() applies to header(...), cookie(...), queryParam(...), states, req.protocolStack(), ats.nextHopHost(), ats.nextHopStrategy(), ats.fromUrl(...), ats.toUrl(...), ats.serverUrl(...), ats.pristineUrl(...), req.clientCert(...), req.localCert(...) and a geolocation database's text", .{});
            }
            try self.expectArgs(method_token, args, 0);
            return .{ .cond = .{ .subject = subject, .match = .{ .kind = .exists } } };
        }
        const matches = [_]struct { []const u8, plan.MatchKind, bool }{
            .{ "eql", .equals, false },        .{ "eqlNoCase", .equals, true },
            .{ "startsWith", .prefix, false }, .{ "startsWithNoCase", .prefix, true },
            .{ "endsWith", .suffix, false },   .{ "endsWithNoCase", .suffix, true },
            .{ "contains", .contains, false }, .{ "containsNoCase", .contains, true },
        };
        for (matches) |m| {
            if (std.mem.eql(u8, method, m[0])) {
                try self.expectArgs(method_token, args, 1);
                return .{ .cond = .{ .subject = subject, .match = .{ .kind = m[1], .value = try self.intern(args[0]), .nocase = m[2] } } };
            }
        }
        if (std.mem.eql(u8, method, "oneOf") or std.mem.eql(u8, method, "oneOfNoCase")) {
            try self.expectArgs(method_token, args, 1);
            const nocase = method.len != "oneOf".len;
            const id = try self.lowerStringSet(args[0], if (accessor == .cache_status) nocase else null);
            return .{ .cond = .{ .subject = subject, .match = .{ .kind = .one_of, .value = id, .nocase = nocase } } };
        }
        if (std.mem.eql(u8, method, "matches") or std.mem.eql(u8, method, "matchesNoCase")) {
            try self.expectArgs(method_token, args, 1);
            const id = try self.compilePattern(args[0], method.len != "matches".len);
            return .{ .cond = .{ .subject = subject, .match = .{ .kind = .regex, .value = id } } };
        }
        return self.fail(method_token, "unknown test '{s}'; tests are exists, eql, oneOf, startsWith, endsWith, contains and matches, each also NoCase, and inCidr", .{method});
    }

    /// Fails unless node names a cache status cacheStatus() can take, so
    /// that a typo isn't a test that is always false.
    fn checkCacheStatus(self: *Lowerer, node: Node.Index, nocase: bool) Error!void {
        const expected = try self.stringLiteral(node);
        for (plan.cache_statuses) |name| {
            if (if (nocase) std.ascii.eqlIgnoreCase(name, expected) else std.mem.eql(u8, name, expected)) {
                return;
            }
        }
        return self.failNode(node, "cacheStatus() is miss, hit-stale, hit-fresh, skipped or none, not \"{s}\"", .{expected});
    }

    /// Lowers oneOf's argument, a tuple of string literals such as
    /// .{ "gold", "silver" }, to an index into Plan.string_sets.
    /// cache_status_nocase is set for a test of cacheStatus(), whose
    /// strings must each be a cache status.
    fn lowerStringSet(self: *Lowerer, node: Node.Index, cache_status_nocase: ?bool) Error!plan.StrId {
        if (self.tree.nodeTag(node) == .string_literal) {
            return self.failNode(node, "oneOf takes a tuple of strings, such as .{{ \"a\", \"b\" }}; for one string use eql", .{});
        }
        const elements = try self.tupleElements(node);
        if (elements.len == 0) {
            return self.failNode(node, "oneOf needs at least one string", .{});
        }
        if (plan.max_set_strings < elements.len) {
            return self.failNode(node, "oneOf takes at most {d} strings", .{plan.max_set_strings});
        }
        const ids = try self.a.alloc(plan.StrId, elements.len);
        for (elements, ids) |element, *id| {
            if (self.tree.nodeTag(element) != .string_literal) {
                return self.failNode(element, "oneOf lists string literals", .{});
            }
            if (cache_status_nocase) |nocase| {
                try self.checkCacheStatus(element, nocase);
            }
            id.* = try self.intern(element);
        }
        const id = std.math.cast(plan.StrId, self.string_sets.items.len) orelse return self.failNode(node, "too many oneOf tests", .{});
        try self.string_sets.append(self.a, ids);
        return id;
    }

    /// The field a ats.now().<field>() call reads, or null when node is
    /// some other expression.
    fn timeField(self: *Lowerer, node: Node.Index) Error!?plan.TimeField {
        var buf: [1]Node.Index = undefined;
        const call = self.tree.fullCall(&buf, node) orelse return null;
        if (self.tree.nodeTag(call.ast.fn_expr) != .field_access) {
            return null;
        }
        const recv, const field_token = self.tree.nodeData(call.ast.fn_expr).node_and_token;
        if (!try self.isNowCall(recv)) {
            return null;
        }
        // epoch() is a number, tested as other numbers are, and httpDate()
        // is refused as other value-only reads are.
        if (std.mem.eql(u8, self.tokenText(field_token), "epoch") or std.mem.eql(u8, self.tokenText(field_token), "httpDate")) {
            return null;
        }
        try self.expectArgs(field_token, call.ast.params, 0);
        return try self.timeFieldNamed(field_token);
    }

    /// The field ats.now().<name>() reads, where the name is at token.
    fn timeFieldNamed(self: *Lowerer, token: TokenIndex) Error!plan.TimeField {
        const names = [_]struct { []const u8, plan.TimeField }{
            .{ "year", .year },        .{ "month", .month },   .{ "day", .day },
            .{ "hour", .hour },        .{ "minute", .minute }, .{ "weekday", .weekday },
            .{ "yearDay", .year_day },
        };
        const name = self.tokenText(token);
        for (names) |n| {
            if (std.mem.eql(u8, name, n[0])) {
                return n[1];
            }
        }
        return self.fail(token, "ats.now() has year(), month(), day(), hour(), minute(), weekday(), yearDay(), epoch() and httpDate(), not '{s}'", .{name});
    }

    /// Lowers ats.now().<part>() read as a number: a part of the time, or
    /// epoch(), the seconds since 1970. Null when recv isn't ats.now().
    fn lowerNowRead(self: *Lowerer, recv: Node.Index, method_token: TokenIndex, args: []const Node.Index) Error!?Accessor {
        if (!try self.isNowCall(recv)) {
            return null;
        }
        try self.expectArgs(method_token, args, 0);
        if (std.mem.eql(u8, self.tokenText(method_token), "epoch")) {
            return .{ .number = .epoch };
        }
        if (std.mem.eql(u8, self.tokenText(method_token), "httpDate")) {
            return .http_date;
        }
        return .{ .number = .{ .time = try self.timeFieldNamed(method_token) } };
    }

    /// Whether node is ats.now(), the current time in UTC.
    fn isNowCall(self: *Lowerer, node: Node.Index) Error!bool {
        var buf: [1]Node.Index = undefined;
        const call = self.tree.fullCall(&buf, node) orelse return false;
        if (!self.isDslMember(call.ast.fn_expr, "now")) {
            return false;
        }
        try self.expectArgs(self.tree.nodeData(call.ast.fn_expr).node_and_token[1], call.ast.params, 0);
        return true;
    }

    /// Lowers in(lo, hi) or eql(n) on a part of the current UTC time.
    fn lowerTimeTest(self: *Lowerer, field: plan.TimeField, method_token: TokenIndex, args: []const Node.Index) Error!Op {
        const method = self.tokenText(method_token);
        if (std.mem.eql(u8, method, "eql")) {
            try self.expectArgs(method_token, args, 1);
            const value = try self.timeValue(field, args[0]);
            return .{ .time_in = .{ .field = field, .lo = value, .hi = value } };
        }
        if (std.mem.eql(u8, method, "in")) {
            try self.expectArgs(method_token, args, 2);
            const lo = try self.timeValue(field, args[0]);
            const hi = try self.timeValue(field, args[1]);
            if (hi < lo) {
                const min, const max = field.range();
                return self.failNode(args[0], "range {d}-{d} is empty; to wrap around, test in({d}, {d}) or in({d}, {d})", .{ lo, hi, lo, max, min, hi });
            }
            return .{ .time_in = .{ .field = field, .lo = lo, .hi = hi } };
        }
        return self.fail(method_token, "a time supports in(lo, hi) and eql(n)", .{});
    }

    /// Lowers ats.isInternal(), ats.httpCntl(.control) and
    /// ats.fileReadable("path"), tests on their own, to the number that is
    /// 1 when they hold; null for any other call.
    fn lowerDslFlag(self: *Lowerer, fn_expr: Node.Index, method_token: TokenIndex, args: []const Node.Index) Error!?plan.Number {
        if (self.isDslMember(fn_expr, "isInternal")) {
            try self.expectArgs(method_token, args, 0);
            return .{ .txn = .internal };
        }
        if (self.isDslMember(fn_expr, "fileReadable")) {
            try self.expectArgs(method_token, args, 1);
            return .{ .file_readable = try self.checkIndex(args[0]) };
        }
        if (self.isDslMember(fn_expr, "httpCntl")) {
            try self.expectArgs(method_token, args, 1);
            return .{ .http_cntl = try self.httpCntl(args[0], "httpCntl") };
        }
        return null;
    }

    /// The index of the file ats.fileReadable checks at the path node
    /// gives, adding it the first time it is named.
    fn checkIndex(self: *Lowerer, node: Node.Index) Error!u16 {
        const usage = "ats.fileReadable takes the path of a file, relative to the rules file's directory, as a string literal";
        if (self.tree.nodeTag(node) != .string_literal) {
            return self.failNode(node, usage, .{});
        }
        const path = try self.stringLiteral(node);
        if (path.len == 0 or std.mem.indexOfScalar(u8, path, 0) != null) {
            return self.failNode(node, usage, .{});
        }
        for (self.checks.items, 0..) |c, i| {
            if (std.mem.eql(u8, c.path, path)) {
                return cast(u16, i);
            }
        }
        if (plan.max_checks <= self.checks.items.len) {
            return self.failNode(node, "a rules file may check at most {d} files with ats.fileReadable", .{plan.max_checks});
        }
        const loc = self.tree.tokenLocation(0, self.tree.firstToken(node));
        try self.checks.append(self.a, .{ .path = try self.a.dupeSentinel(u8, path, 0), .line = loc.line + 1, .column = loc.column + 1 });
        return cast(u16, self.checks.items.len - 1);
    }

    /// Lowers the ats calls that read a value: the transaction's ids,
    /// counts and random numbers, the origin's addresses, the next hop and
    /// the remap rule's URLs; null for any other call.
    fn lowerDslRead(self: *Lowerer, fn_expr: Node.Index, method_token: TokenIndex, args: []const Node.Index) Error!?Accessor {
        const ids = [_]struct { []const u8, Accessor }{
            .{ "txnId", .{ .number = .{ .txn = .txn_id } } },
            .{ "sessionId", .{ .number = .{ .txn = .session_id } } },
            .{ "txnCount", .{ .number = .{ .txn = .txn_count } } },
            .{ "serverTxnCount", .{ .number = .{ .txn = .server_txn_count } } },
            .{ "nextHopPort", .{ .number = .{ .txn = .next_hop_port } } },
            .{ "processId", .process_id },
            .{ "uniqueId", .unique_id },
            .{ "serverIp", .{ .ip = .server } },
            .{ "outboundIp", .{ .ip = .outbound } },
            .{ "nextHopHost", .{ .txn_text = .next_hop_host } },
            .{ "nextHopStrategy", .{ .txn_text = .next_hop_strategy } },
        };
        for (ids) |id| {
            if (self.isDslMember(fn_expr, id[0])) {
                try self.expectArgs(method_token, args, 0);
                const available = switch (id[1]) {
                    .number => |n| plan.numberAvailable(self.hook, n),
                    .ip => |which| plan.addrAvailable(which, self.hook),
                    .txn_text => |which| plan.txnTextAvailable(which, self.hook),
                    else => true,
                };
                if (!available) {
                    if (id[1] == .number and id[1].number.txn == .server_txn_count) {
                        return self.fail(method_token, "ats.serverTxnCount() counts the origin connection's transactions, which only send_request and read_response have", .{});
                    }
                    return self.fail(method_token, "ats.{s}() is about the origin, which Traffic Server picks after remap; use it in send_request, read_response or send_response", .{id[0]});
                }
                return id[1];
            }
        }
        const urls = [_]struct { []const u8, plan.TxnText.Url }{ .{ "fromUrl", .from }, .{ "toUrl", .to }, .{ "serverUrl", .server }, .{ "pristineUrl", .pristine } };
        for (urls) |u| {
            if (self.isDslMember(fn_expr, u[0])) {
                try self.expectArgs(method_token, args, 1);
                if (u[1] == .server and !plan.originAvailable(self.hook)) {
                    return self.fail(method_token, "ats.serverUrl() is the request to the origin, which Traffic Server builds after remap; use it in send_request, read_response or send_response", .{});
                }
                if (u[1] == .pristine and self.hook == .read_request) {
                    return self.fail(method_token, "ats.pristineUrl() is the request's URL as remap found it, so it comes after read_request; use req.host(), req.path() and the like there", .{});
                }
                if ((u[1] == .from or u[1] == .to) and self.hook != .remap) {
                    return self.fail(method_token, "ats.{s}() is the remap rule's URL, which only remap has", .{u[0]});
                }
                const expected = "takes a URL part: .scheme, .host, .port, .path or .query, or .url for the whole URL";
                const name = try self.enumArg(args[0], "ats.fromUrl, ats.toUrl, ats.serverUrl and ats.pristineUrl " ++ expected);
                if (u[1] == .pristine) {
                    const is_sorted = std.mem.eql(u8, name, "cachekey_query");
                    if (is_sorted or std.mem.eql(u8, name, "cachekey_query_unsorted")) {
                        return .{ .cachekey_query = .{ .is_pristine = true, .is_sorted = is_sorted } };
                    }
                }
                if (std.mem.eql(u8, name, "url")) {
                    return .{ .txn_text = plan.TxnText.wholeUrl(u[1]) };
                }
                const part = std.meta.stringToEnum(plan.UrlPart, name) orelse
                    return self.failNode(args[0], "ats.{s} {s}", .{ u[0], expected });
                return .{ .txn_text = plan.TxnText.urlPart(u[1], part) };
            }
        }
        if (self.isDslMember(fn_expr, "isInternal") or self.isDslMember(fn_expr, "httpCntl") or self.isDslMember(fn_expr, "fileReadable")) {
            const name = self.tokenText(method_token);
            return self.fail(method_token, "ats.{s}() is a test on its own, as in if (ats.{s}(...)), not a value", .{ name, name });
        }
        if (self.isDslMember(fn_expr, "now")) {
            return self.fail(method_token, "ats.now() is the current time; read a part of it, such as ats.now().hour() or ats.now().epoch()", .{});
        }
        if (self.isDslMember(fn_expr, "random")) {
            try self.expectArgs(method_token, args, 1);
            const n = try self.numberBound(args[0], "ats.random(n)", u16);
            if (n == 0) {
                return self.failNode(args[0], "ats.random(n) draws from 0 to n - 1, so n is at least 1", .{});
            }
            return .{ .number = .{ .random = n } };
        }
        return null;
    }

    /// A session field's new value: true or false for a flag, a number
    /// literal checked now, or a value checked as it is built.
    fn lowerSessionValue(self: *Lowerer, field: plan.SessionField, node: Node.Index) Error!plan.Value {
        const text: []const u8 = if (field.kind == .flag)
            (if (try self.boolLiteral(node, "a session flag's set")) "1" else "0")
        else if (self.tree.nodeTag(node) == .number_literal) blk: {
            const n = try self.numberBound(node, "a session field's set", u16);
            if (field.max() < n) {
                return self.failNode(node, "this session field holds 0-{d}", .{field.max()});
            }
            break :blk self.tokenText(self.tree.nodeMainToken(node));
        } else if (self.isBoolLiteral(node))
            return self.failNode(node, "this session field holds a number, 0-{d}; only a flag is true or false", .{field.max()})
        else
            return self.lowerValue(node);
        return self.literalValue(text, node);
    }

    /// A value of one literal part, text, written at node.
    fn literalValue(self: *Lowerer, text: []const u8, node: Node.Index) Error!plan.Value {
        const start = std.math.cast(u16, self.parts.items.len) orelse return self.failNode(node, "too many value parts", .{});
        try self.parts.append(self.a, .{ .literal = try self.internText(text, node) });
        if (std.math.maxInt(u16) < self.parts.items.len) {
            return self.failNode(node, "too many value parts", .{});
        }
        return .{ .start = start, .len = 1 };
    }

    /// Lowers in(lo, hi), eql(n), lt(n) and gt(n) on a number, and isSet()
    /// on a session flag, as one range; gt on a number with no largest
    /// value is every number above n. A transaction's ids are for values: no range of them
    /// means anything.
    fn lowerNumberTest(self: *Lowerer, number: plan.Number, method_token: TokenIndex, args: []const Node.Index) Error!Op {
        if (number == .txn and (number.txn == .txn_id or number.txn == .session_id)) {
            return self.fail(method_token, "{s} is part of a value, such as a header's, and can't be tested", .{if (number.txn == .txn_id) "ats.txnId()" else "ats.sessionId()"});
        }
        const method = self.tokenText(method_token);
        if (number == .session and number.session.kind == .flag and std.mem.eql(u8, method, "isSet")) {
            try self.expectArgs(method_token, args, 0);
            return .{ .number_in = .{ .number = number, .lo = 1, .hi = 1 } };
        }
        var lo: u32 = undefined;
        var hi: u32 = undefined;
        if (std.mem.eql(u8, method, "eql")) {
            try self.expectArgs(method_token, args, 1);
            lo = try self.numberBound(args[0], "a number", u32);
            hi = lo;
        } else if (std.mem.eql(u8, method, "in")) {
            try self.expectArgs(method_token, args, 2);
            lo = try self.numberBound(args[0], "a number", u32);
            hi = try self.numberBound(args[1], "a number", u32);
            if (hi < lo) {
                return self.failNode(args[0], "range {d}-{d} is empty", .{ lo, hi });
            }
        } else if (std.mem.eql(u8, method, "lt")) {
            try self.expectArgs(method_token, args, 1);
            const n = try self.numberBound(args[0], "a number", u32);
            if (n == 0) {
                return self.failNode(args[0], "no number is less than 0", .{});
            }
            lo = 0;
            hi = n - 1;
        } else if (std.mem.eql(u8, method, "gt")) {
            try self.expectArgs(method_token, args, 1);
            const n = try self.numberBound(args[0], "a number", u32);
            const max: u16 = switch (number) {
                .session => |f| f.max(),
                .random => |limit| limit - 1,
                .http_cntl, .file_readable => 1,
                .time => |f| f.range()[1],
                .txn, .state, .geo_asn, .epoch => return .{ .number_in = .{ .number = number, .lo = 0, .hi = n, .greater = true } },
            };
            if (max <= n) {
                return self.failNode(args[0], "{s} is at most {d}, so nothing is greater than {d}", .{ if (number == .random) "ats.random(n)" else "this session field", max, n });
            }
            lo = n + 1;
            hi = max;
        } else {
            return self.fail(method_token, "a number supports in(lo, hi), eql(n), lt(n) and gt(n)", .{});
        }
        if (number == .random and number.random <= hi) {
            return self.failNode(args[args.len - 1], "ats.random({d}) is 0-{d}, so {d} is outside it", .{ number.random, number.random - 1, hi });
        }
        if (number == .session and number.session.max() < hi) {
            return self.failNode(args[args.len - 1], "this session field holds 0-{d}, so {d} is outside it", .{ number.session.max(), hi });
        }
        return .{ .number_in = .{ .number = number, .lo = lo, .hi = hi } };
    }

    /// A plain decimal literal that fits T, for what.
    fn numberBound(self: *Lowerer, node: Node.Index, what: []const u8, comptime T: type) Error!T {
        if (self.tree.nodeTag(node) != .number_literal) {
            return self.failNode(node, "{s} takes a plain decimal number", .{what});
        }
        const text = self.tokenText(self.tree.nodeMainToken(node));
        for (text) |ch| {
            if (!std.ascii.isDigit(ch)) {
                return self.failNode(node, "{s} takes a plain decimal number", .{what});
            }
        }
        return std.fmt.parseInt(T, text, 10) catch self.failNode(node, "{s} is at most {d}, not {s}", .{ what, std.math.maxInt(T), text });
    }

    /// A value a time field can hold, as a plain decimal literal.
    fn timeValue(self: *Lowerer, field: plan.TimeField, node: Node.Index) Error!u16 {
        if (self.tree.nodeTag(node) != .number_literal) {
            return self.failNode(node, "expected a number", .{});
        }
        const text = self.tokenText(self.tree.nodeMainToken(node));
        const min, const max = field.range();
        for (text) |ch| {
            if (!std.ascii.isDigit(ch)) {
                return self.failNode(node, "a time is a plain decimal number", .{});
            }
        }
        const value = std.fmt.parseInt(u16, text, 10) catch max + 1;
        if (value < min or max < value) {
            return self.failNode(node, "{s} is {d}-{d}, in UTC; {s} is outside it", .{ fieldName(field), min, max, text });
        }
        return value;
    }

    fn fieldName(field: plan.TimeField) []const u8 {
        return switch (field) {
            .year_day => "yearDay()",
            inline else => |f| @tagName(f) ++ "()",
        };
    }

    /// Lowers inCidr's argument, one range or a tuple of them, such as
    /// "10.0.0.0/8" or "2001:db8::/32". An address without a prefix length
    /// is a range of one.
    fn lowerCidrList(self: *Lowerer, node: Node.Index) Error!plan.StrId {
        var one = [1]Node.Index{node};
        const elements: []const Node.Index = if (self.tree.nodeTag(node) == .string_literal) &one else try self.tupleElements(node);
        if (elements.len == 0) {
            return self.failNode(node, "inCidr needs at least one range", .{});
        }
        if (plan.max_cidrs < elements.len) {
            return self.failNode(node, "inCidr takes at most {d} ranges", .{plan.max_cidrs});
        }
        const ranges = try self.a.alloc(plan.Cidr, elements.len);
        for (elements, ranges) |element, *range| {
            if (self.tree.nodeTag(element) != .string_literal) {
                return self.failNode(element, "a range is a string literal such as \"10.0.0.0/8\"", .{});
            }
            const text = try self.stringLiteral(element);
            range.* = parseCidr(text) orelse return self.failNode(element, "'{s}' is not an address range such as 10.0.0.0/8 or 2001:db8::/32", .{text});
        }
        const id = std.math.cast(plan.StrId, self.cidr_lists.items.len) orelse return self.failNode(node, "too many inCidr tests", .{});
        try self.cidr_lists.append(self.a, ranges);
        return id;
    }

    /// Interns a cookie name literal, which must be an HTTP token.
    fn cookieName(self: *Lowerer, node: Node.Index) Error!plan.StrId {
        if (self.tree.nodeTag(node) != .string_literal) {
            return self.failNode(node, "a cookie name is a string literal", .{});
        }
        const name = try self.stringLiteral(node);
        if (!plan.cookie.nameAllowed(name)) {
            return self.failNode(node, "'{s}' is not a cookie name; names are tokens, without spaces or separators such as '=' and ';'", .{name});
        }
        return self.intern(node);
    }

    /// Interns a query parameter name literal; see query.nameAllowed.
    fn queryParamName(self: *Lowerer, node: Node.Index) Error!plan.StrId {
        return self.internText(try self.checkedQueryParamName(node, .sent), node);
    }

    /// A name for a parameter of a query read in order; see
    /// query.filterNameAllowed.
    fn checkedQueryParamName(self: *Lowerer, node: Node.Index, order: plan.query.Order) Error![]const u8 {
        if (self.tree.nodeTag(node) != .string_literal) {
            return self.failNode(node, "a query parameter name is a string literal", .{});
        }
        const name = try self.stringLiteral(node);
        if (order.isCachekey()) {
            if (!plan.query.filterNameAllowed(name, order)) {
                return self.failNode(node, "'{s}' is not a query parameter name; names are not empty and have no spaces, controls, '&', '=' or '#'", .{name});
            }
        } else if (!plan.query.nameAllowed(name)) {
            return self.failNode(node, "'{s}' is not a query parameter name; names are not empty, have no spaces, controls, '&', '=' or '#', and use '%' only in escapes such as %20 for a space", .{name});
        }
        return name;
    }

    /// Interns one name or a tuple of them, joined with '&', which no name
    /// holds, for a query read in order.
    fn queryParamNames(self: *Lowerer, node: Node.Index, order: plan.query.Order) Error!plan.StrId {
        var one = [1]Node.Index{node};
        const elements: []const Node.Index = if (self.tree.nodeTag(node) == .string_literal) &one else try self.tupleElements(node);
        if (elements.len == 0) {
            return self.failNode(node, "name at least one query parameter; setQuery(\"\") removes them all", .{});
        }
        var joined: std.ArrayList(u8) = .empty;
        for (elements, 0..) |element, i| {
            if (i != 0) {
                try joined.append(self.a, '&');
            }
            try joined.appendSlice(self.a, try self.checkedQueryParamName(element, order));
        }
        return self.internText(joined.items, node);
    }

    /// Interns one header name or a tuple of them as plan.HeaderList has
    /// them: ordered, without duplicates, joined with ':'.
    fn cachekeyNames(self: *Lowerer, node: Node.Index) Error!plan.StrId {
        var one = [1]Node.Index{node};
        const elements: []const Node.Index = if (self.tree.nodeTag(node) == .string_literal) &one else try self.tupleElements(node);
        if (elements.len == 0) {
            return self.failNode(node, "name at least one header", .{});
        }
        var names: std.ArrayList([]const u8) = .empty;
        for (elements) |element| {
            const name = try self.stringLiteral(element);
            if (std.mem.indexOfScalar(u8, name, ':') != null) {
                return self.failNode(element, "'{s}' is not a header name", .{name});
            }
            const is_listed = for (names.items) |listed| {
                if (std.mem.eql(u8, listed, name)) break true;
            } else false;
            if (!is_listed) {
                try names.append(self.a, name);
            }
        }
        std.mem.sort([]const u8, names.items, {}, plan.cachekeyNameLessThan);
        return self.internText(try std.mem.join(self.a, ":", names.items), node);
    }

    /// Interns one cookie name or a tuple of them as plan.CookieList has
    /// them: without duplicates, joined with ':'.
    fn cachekeyCookieNames(self: *Lowerer, node: Node.Index) Error!plan.StrId {
        var one = [1]Node.Index{node};
        const elements: []const Node.Index = if (self.tree.nodeTag(node) == .string_literal) &one else try self.tupleElements(node);
        if (elements.len == 0) {
            return self.failNode(node, "name at least one cookie", .{});
        }
        var names: std.ArrayList([]const u8) = .empty;
        for (elements) |element| {
            _ = try self.cookieName(element);
            const name = try self.stringLiteral(element);
            const is_listed = for (names.items) |listed| {
                if (std.mem.eql(u8, listed, name)) break true;
            } else false;
            if (!is_listed) {
                try names.append(self.a, name);
            }
        }
        return self.internText(try std.mem.join(self.a, ":", names.items), node);
    }

    /// The URL text cachekeyPathCapture (is_path) or cachekeyPrefixCapture
    /// reads, checked against its separator.
    fn keyUrl(self: *Lowerer, comptime is_path: bool, separator: Node.Index, node: Node.Index) Error!plan.KeyUrl {
        const expected = if (is_path)
            "cachekeyPathCapture reads .path, .url, .pristine_path or .pristine_url"
        else
            "cachekeyPrefixCapture reads .host_port, .scheme_host_port or .url, or one of them with pristine_ before it";
        const source = std.meta.stringToEnum(plan.KeyUrl, try self.enumArg(node, expected)) orelse
            return self.failNode(node, "{s}", .{expected});
        const is_allowed = switch (source) {
            .url, .pristine_url => true,
            .path, .pristine_path => is_path,
            .host_port, .scheme_host_port, .pristine_host_port, .pristine_scheme_host_port => !is_path,
        };
        if (!is_allowed) {
            return self.failNode(node, "{s}", .{expected});
        }
        if (source.isPristine() and !plan.txnTextAvailable(.pristine_host, self.hook)) {
            return self.failNode(node, "the URL as remap found it comes after read_request; read the request's there, without pristine_", .{});
        }
        if (source.isCanonical() and (try self.stringLiteral(separator)).len != 0) {
            return self.failNode(separator, "with a scheme the separator is \"\": cachekey.so adds none with --canonical-prefix", .{});
        }
        return source;
    }

    /// Lowers one capture definition, spelled as cachekey.so's options spell
    /// it, or a tuple of them.
    fn capturePatterns(self: *Lowerer, node: Node.Index) Error![]const plan.CapturePattern {
        var one = [1]Node.Index{node};
        const elements: []const Node.Index = if (self.tree.nodeTag(node) == .string_literal) &one else try self.tupleElements(node);
        if (elements.len == 0) {
            return self.failNode(node, "give at least one pattern", .{});
        }
        const patterns = try self.a.alloc(plan.CapturePattern, elements.len);
        for (elements, patterns) |element, *p| {
            p.* = try self.capturePattern(element, try self.stringLiteral(element));
        }
        return patterns;
    }

    /// Reads a tuple of User-Agent classes, each .{ name, .allow or .deny,
    /// its patterns }, which a key has after separator.
    fn uaClasses(self: *Lowerer, separator: Node.Index, node: Node.Index) Error![]const plan.UaClass {
        const form = "a class is .{{ \"name\", .allow, patterns }} or .{{ \"name\", .deny, patterns }}";
        const elements = try self.tupleElements(node);
        if (elements.len == 0) {
            return self.failNode(node, "give at least one class; " ++ form, .{});
        }
        const before = try self.stringLiteral(separator);
        const classes = try self.a.alloc(plan.UaClass, elements.len);
        for (elements, classes) |element, *class| {
            // The classes' own tuple is easy to leave out.
            if (self.tree.nodeTag(element) == .string_literal) {
                return self.failNode(element, "cachekeyUaClass takes a tuple of classes; " ++ form, .{});
            }
            const fields = try self.tupleElements(element);
            if (fields.len != 3) {
                return self.failNode(element, form, .{});
            }
            const name = try self.stringLiteral(fields[0]);
            if (name.len == 0) {
                return self.failNode(fields[0], "a class name can't be empty", .{});
            }
            const kind = std.meta.stringToEnum(enum { allow, deny }, try self.enumArg(fields[1], form)) orelse
                return self.failNode(fields[1], form, .{});
            const entry = try self.a.alloc(u8, before.len + 3 * name.len);
            @memcpy(entry[0..before.len], before);
            @memcpy(entry[before.len..][0..name.len], name);
            const end = plan.percentEncodeTail(entry, before.len, before.len + name.len).?;
            // A replacement is allowed, since a cachekey.so file may have
            // one, but a class has no use for it.
            const definitions = try self.capturePatterns(fields[2]);
            const patterns = try self.a.alloc(u16, definitions.len);
            for (definitions, patterns) |d, *p| {
                p.* = d.pattern;
            }
            class.* = .{ .entry = try self.internText(entry[0..end], fields[0]), .is_deny = kind == .deny, .patterns = patterns };
        }
        return classes;
    }

    /// Reads a definition: a pattern, or /pattern/replacement/ with any '/'
    /// inside either written "\/".
    fn capturePattern(self: *Lowerer, node: Node.Index, text: []const u8) Error!plan.CapturePattern {
        if (text.len == 0) {
            return self.failNode(node, "a pattern can't be empty", .{});
        }
        if (text[0] != '/') {
            return .{ .pattern = try self.compilePatternText(node, text, false), .replacement = null };
        }
        const form = "a definition that starts with '/' is /pattern/replacement/, with any other '/' written \"\\\\/\"";
        const middle = unescapedSlash(text, 1) orelse return self.failNode(node, form, .{});
        const end = unescapedSlash(text, middle + 1) orelse return self.failNode(node, form, .{});
        if (middle == 1 or end + 1 != text.len) {
            return self.failNode(node, form, .{});
        }
        const pattern = try self.compilePatternText(node, try std.mem.replaceOwned(u8, self.a, text[1..middle], "\\/", "/"), false);
        const replacement = try std.mem.replaceOwned(u8, self.a, text[middle + 1 .. end], "\\/", "/");
        const groups = self.regexes.items[pattern].groups;
        if (!plan.replacementValid(replacement, groups)) {
            return self.failNode(node, "'$' in a replacement names a group of the pattern, here $0 to ${d}, at most {d} times in all", .{ groups, plan.max_replacement_refs });
        }
        return .{ .pattern = pattern, .replacement = try self.internText(replacement, node) };
    }

    fn unescapedSlash(text: []const u8, start: usize) ?usize {
        for (text[start..], start..) |ch, i| {
            if (ch == '/' and text[i - 1] != '\\') return i;
        }
        return null;
    }

    /// Compiles a pattern literal, so a bad one is an error at load.
    fn compilePattern(self: *Lowerer, node: Node.Index, nocase: bool) Error!plan.StrId {
        if (self.tree.nodeTag(node) != .string_literal) {
            return self.failNode(node, "a pattern is a string literal", .{});
        }
        return self.compilePatternText(node, try self.stringLiteral(node), nocase);
    }

    fn compilePatternText(self: *Lowerer, node: Node.Index, pattern: []const u8, nocase: bool) Error!plan.StrId {
        const id = std.math.cast(plan.StrId, self.regexes.items.len) orelse return self.failNode(node, "too many patterns", .{});
        var err: regex.CompileError = .{ .offset = 0 };
        const re = regex.compile(pattern, nocase, &err) catch |e| switch (e) {
            error.InvalidPattern => return self.failNode(node, "invalid pattern at offset {d}: {s}", .{ err.offset, err.text() }),
            error.TooManyGroups => return self.failNode(node, "a pattern may have at most {d} capture groups", .{plan.max_groups}),
            error.NoJit => return self.failNode(node, "pattern can't be JIT compiled: remove (*NO_JIT), or use a PCRE2 built with JIT", .{}),
        };
        self.regexes.append(self.a, re) catch |e| {
            re.deinit();
            return e;
        };
        return id;
    }

    /// Splits recv.method into the receiver node and the method name token.
    fn methodCall(self: *Lowerer, fn_expr: Node.Index) Error!struct { Node.Index, TokenIndex } {
        if (self.tree.nodeTag(fn_expr) != .field_access) {
            return self.failNode(fn_expr, "expected a method call such as req.setHeader(...)", .{});
        }
        return self.tree.nodeData(fn_expr).node_and_token;
    }

    fn expectArgs(self: *Lowerer, method_token: TokenIndex, args: []const Node.Index, n: usize) Error!void {
        if (args.len != n) {
            return self.fail(method_token, "{s} takes {d} argument(s), not {d}", .{ self.tokenText(method_token), n, args.len });
        }
    }

    /// The message a parameter name stands for.
    fn message(self: *Lowerer, node: Node.Index) Error!Target {
        if (try self.isNowCall(node)) {
            return self.failNode(node, "ats.now() is the current time; read a part of it, such as ats.now().hour() or ats.now().epoch()", .{});
        }
        if (self.tree.nodeTag(node) != .identifier) {
            return self.failNode(node, "expected a hook parameter such as req", .{});
        }
        const name = self.tokenText(self.tree.nodeMainToken(node));
        if (self.scopeIndex(name) != null) {
            return self.failNode(node, "'{s}' holds captures; use {s}.group(n) as part of a value", .{ name, name });
        }
        const i = self.paramIndex(name) orelse return self.failNode(node, "'{s}' is not a parameter of {s}", .{ name, @tagName(self.hook) });
        return self.params[i].target;
    }

    /// Lowers req.header("X"), req.method(), the URL parts such as req.path(),
    /// and resp.status().
    /// Lowers an accessor, or an accessor followed by .decoded(), which
    /// percent-decodes a header or the path, query or host once, as
    /// header_rewrite's [NORM] does.
    fn lowerSource(self: *Lowerer, node: Node.Index) Error!struct { Accessor, bool } {
        if (self.stateRef(node)) |i| {
            return .{ .{ .state = i }, false };
        }
        if (self.sessionRef(node)) |f| {
            return .{ .{ .number = .{ .session = f } }, false };
        }
        var buf: [1]Node.Index = undefined;
        if (self.tree.fullCall(&buf, node)) |call| {
            if (self.tree.nodeTag(call.ast.fn_expr) == .field_access) {
                const recv, const method_token = try self.methodCall(call.ast.fn_expr);
                if (std.mem.eql(u8, self.tokenText(method_token), "decoded")) {
                    try self.expectArgs(method_token, call.ast.params, 0);
                    const accessor = try self.lowerAccessor(recv);
                    const decodable = switch (accessor) {
                        .header, .query_param => true,
                        .url => |u| u == .path or u == .query or u == .host,
                        else => false,
                    };
                    if (!decodable) {
                        return self.fail(method_token, "decoded() applies to header(...), queryParam(...), path(), query() and host()", .{});
                    }
                    return .{ accessor, true };
                }
            }
        }
        return .{ try self.lowerAccessor(node), false };
    }

    /// Lowers addr.prefix(v4, v6), an address cut to a prefix as
    /// header_rewrite's %{CIDR:v4,v6}.
    fn lowerPrefix(self: *Lowerer, recv: Node.Index, method_token: TokenIndex, args: []const Node.Index) Error!Accessor {
        const what = "prefix() applies to an address: req.clientIp(), req.localIp(), ats.serverIp() or ats.outboundIp()";
        var buf: [1]Node.Index = undefined;
        if (self.tree.fullCall(&buf, recv) == null) {
            return self.fail(method_token, what, .{});
        }
        const inner = try self.lowerAccessor(recv);
        if (inner != .ip) {
            return self.fail(method_token, what, .{});
        }
        if (args.len != 2) {
            return self.fail(method_token, "prefix takes the bits to keep of an IPv4 address and of an IPv6 one, as prefix(24, 48)", .{});
        }
        const v4 = try self.numberBound(args[0], "an IPv4 prefix", u8);
        if (32 < v4) {
            return self.failNode(args[0], "an IPv4 prefix is at most 32 bits, not {d}", .{v4});
        }
        const v6 = try self.numberBound(args[1], "an IPv6 prefix", u8);
        if (128 < v6) {
            return self.failNode(args[1], "an IPv6 prefix is at most 128 bits, not {d}", .{v6});
        }
        return .{ .ip_prefix = .{ .addr = inner.ip, .v4 = v4, .v6 = v6 } };
    }

    fn lowerAccessor(self: *Lowerer, node: Node.Index) Error!Accessor {
        var buf: [1]Node.Index = undefined;
        const call = self.tree.fullCall(&buf, node) orelse {
            if (self.tree.nodeTag(node) == .identifier) {
                const name = self.tokenText(self.tree.nodeMainToken(node));
                if (self.counterIndex(name) != null) {
                    return self.failNode(node, "'{s}' is a counter, which has only increment(); it has no value to read", .{name});
                }
                if (self.stateRef(node) != null) {
                    return self.failNode(node, "decoded() applies to header(...), queryParam(...), path(), query() and host(), not a state", .{});
                }
            }
            return self.failNode(node, "expected header(...), method(), path(), host() or status()", .{});
        };
        const args = call.ast.params;
        const recv, const method_token = try self.methodCall(call.ast.fn_expr);
        if (std.mem.eql(u8, self.tokenText(method_token), "prefix")) {
            return self.lowerPrefix(recv, method_token, args);
        }
        if (queryFilterMethod(self.tokenText(method_token)) != null) {
            return self.fail(method_token, "{s}() is part of a value, such as a cache key; test query() or queryParam() instead", .{self.tokenText(method_token)});
        }
        if (std.mem.eql(u8, self.tokenText(method_token), "encoded")) {
            return self.fail(method_token, "encoded() comes last, on part of a value such as a cache key; it can't be tested", .{});
        }
        if (self.isDslMember(call.ast.fn_expr, "cacheStatus")) {
            try self.expectArgs(method_token, args, 0);
            if (!plan.cacheStatusAvailable(self.hook)) {
                return self.fail(method_token, "cacheStatus() is the cache lookup's result, which comes after remap; use it in send_request, read_response or send_response", .{});
            }
            return .cache_status;
        }
        if (self.isDslMember(call.ast.fn_expr, "cacheKey")) {
            try self.expectArgs(method_token, args, 0);
            if (!plan.cacheStatusAvailable(self.hook)) {
                return self.fail(method_token, "cacheKey() is the key the cache lookup used, which comes after remap; use it in send_request, read_response or send_response", .{});
            }
            return .cache_key;
        }
        if (try self.lowerDslRead(call.ast.fn_expr, method_token, args)) |accessor| {
            return accessor;
        }
        if (try self.lowerNowRead(recv, method_token, args)) |accessor| {
            return accessor;
        }
        if (self.geoRef(recv)) |db| {
            return self.geoRead(db, method_token, args);
        }
        const target = try self.message(recv);
        const method = self.tokenText(method_token);

        if (std.mem.eql(u8, method, "header")) {
            try self.expectArgs(method_token, args, 1);
            return .{ .header = .{ .target = target, .name = try self.intern(args[0]) } };
        }
        if (std.mem.eql(u8, method, "cookie")) {
            try self.expectArgs(method_token, args, 1);
            if (target != .client_request and target != .server_request) {
                return self.fail(method_token, "cookie() is only available on requests; a response's cookies are in its Set-Cookie fields", .{});
            }
            return .{ .cookie = .{ .target = target, .name = try self.cookieName(args[0]) } };
        }
        if (std.mem.eql(u8, method, "queryParam")) {
            try self.expectArgs(method_token, args, 1);
            if (target != .client_request) {
                return self.fail(method_token, "queryParam() is only available on the client request", .{});
            }
            return .{ .query_param = try self.queryParamName(args[0]) };
        }
        if (std.mem.eql(u8, method, "cachekeyHeaders")) {
            try self.expectArgs(method_token, args, 2);
            if (target != .client_request) {
                return self.fail(method_token, "cachekeyHeaders() is only available on the client request", .{});
            }
            return .{ .cachekey_headers = .{ .separator = try self.intern(args[0]), .names = try self.cachekeyNames(args[1]) } };
        }
        if (std.mem.eql(u8, method, "cachekeyCookies")) {
            try self.expectArgs(method_token, args, 2);
            if (target != .client_request) {
                return self.fail(method_token, "cachekeyCookies() is only available on the client request", .{});
            }
            return .{ .cachekey_cookies = .{ .separator = try self.intern(args[0]), .names = try self.cachekeyCookieNames(args[1]) } };
        }
        if (std.mem.eql(u8, method, "cachekeyPath")) {
            try self.expectArgs(method_token, args, 2);
            if (target != .client_request) {
                return self.fail(method_token, "cachekeyPath() is only available on the client request", .{});
            }
            const expected = "cachekeyPath reads .path or .pristine_path";
            const source = std.meta.stringToEnum(enum { path, pristine_path }, try self.enumArg(args[1], expected)) orelse
                return self.failNode(args[1], "{s}", .{expected});
            const is_pristine = source == .pristine_path;
            if (is_pristine and !plan.txnTextAvailable(.pristine_path, self.hook)) {
                return self.failNode(args[1], "the URL as remap found it comes after read_request; read the request's there, with .path", .{});
            }
            return .{ .cachekey_path = .{ .separator = try self.intern(args[0]), .is_pristine = is_pristine } };
        }
        if (std.mem.eql(u8, method, "cachekeyUaClass")) {
            try self.expectArgs(method_token, args, 2);
            if (target != .client_request) {
                return self.fail(method_token, "cachekeyUaClass() is only available on the client request", .{});
            }
            const index = std.math.cast(u16, self.ua_classifiers.items.len) orelse return self.fail(method_token, "too many cachekeyUaClass() calls", .{});
            try self.ua_classifiers.append(self.a, try self.uaClasses(args[0], args[1]));
            return .{ .cachekey_ua_class = index };
        }
        const is_ua_capture = std.mem.eql(u8, method, "cachekeyUaCapture");
        const is_prefix_capture = std.mem.eql(u8, method, "cachekeyPrefixCapture");
        const is_path_capture = std.mem.eql(u8, method, "cachekeyPathCapture");
        if (is_ua_capture or is_prefix_capture or is_path_capture or std.mem.eql(u8, method, "cachekeyCapture")) {
            try self.expectArgs(method_token, args, if (is_ua_capture) 2 else 3);
            if (target != .client_request) {
                return self.fail(method_token, "{s}() is only available on the client request", .{method});
            }
            const index = std.math.cast(u16, self.key_captures.items.len) orelse return self.fail(method_token, "too many {s}() calls", .{method});
            const definition = args[args.len - 1];
            const source: @FieldType(plan.KeyCapture, "source") = if (is_ua_capture)
                .{ .first_field = try self.internText("User-Agent", definition) }
            else if (is_prefix_capture)
                .{ .url = try self.keyUrl(false, args[0], args[1]) }
            else if (is_path_capture)
                .{ .url = try self.keyUrl(true, args[0], args[1]) }
            else
                .{ .values = try self.intern(args[1]) };
            try self.key_captures.append(self.a, .{
                .separator = try self.intern(args[0]),
                .source = source,
                // Only --capture-header adds up when given more than once;
                // cachekey.so uses the last of the other options, so a tuple
                // is refused for them.
                .patterns = if (source == .values)
                    try self.capturePatterns(definition)
                else
                    try self.a.dupe(plan.CapturePattern, &.{try self.capturePattern(definition, try self.stringLiteral(definition))}),
            });
            return .{ .cachekey_capture = index };
        }
        if (std.mem.eql(u8, method, "tcpInfo")) {
            try self.expectArgs(method_token, args, 1);
            if (target != .client_request) {
                return self.fail(method_token, "tcpInfo() is the client connection's, so only available on the client request", .{});
            }
            const expected = "tcpInfo takes a field: .rtt, .rto, .snd_cwnd or .retrans";
            const field = std.meta.stringToEnum(plan.TcpInfo, try self.enumArg(args[0], expected)) orelse
                return self.failNode(args[0], "{s}", .{expected});
            return .{ .number = .{ .txn = plan.TxnNumber.tcpInfo(field) } };
        }
        if (std.mem.eql(u8, method, "clientCert") or std.mem.eql(u8, method, "localCert")) {
            try self.expectArgs(method_token, args, 1);
            if (target != .client_request) {
                return self.fail(method_token, "{s}() is the client connection's, so only available on the client request", .{method});
            }
            const expected = "takes a field: .pem, .signature, .subject, .issuer, .serial, .not_before, .not_after, .version, .san_dns, .san_ip, .san_email or .san_uri";
            const field = std.meta.stringToEnum(plan.CertField, try self.enumArg(args[0], "clientCert and localCert " ++ expected)) orelse
                return self.failNode(args[0], "{s} {s}", .{ method, expected });
            return .{ .txn_text = plan.TxnText.cert(method[0] == 'l', field) };
        }
        if (std.mem.eql(u8, method, "status")) {
            try self.expectArgs(method_token, args, 0);
            if (plan.statusTarget(self.hook) != target) {
                return self.statusUnavailable(method_token, "status");
            }
            return .status;
        }
        const kind: Accessor = if (std.mem.eql(u8, method, "method"))
            .method
        else if (std.mem.eql(u8, method, "clientIp"))
            .{ .ip = .client }
        else if (std.mem.eql(u8, method, "localIp"))
            .{ .ip = .local }
        else if (std.mem.eql(u8, method, "clientPort"))
            .{ .number = .{ .txn = .client_port } }
        else if (std.mem.eql(u8, method, "localPort"))
            .{ .number = .{ .txn = .local_port } }
        else if (std.mem.eql(u8, method, "protocolStack"))
            .{ .txn_text = .protocol_stack }
        else if (std.mem.eql(u8, method, "querySuffix"))
            .query_suffix
        else if (std.mem.eql(u8, method, "sortedQuery"))
            .sorted_query
        else if (std.mem.eql(u8, method, "cachekeyQuery"))
            .{ .cachekey_query = .{ .is_pristine = false, .is_sorted = true } }
        else if (std.mem.eql(u8, method, "cachekeyQueryUnsorted"))
            .{ .cachekey_query = .{ .is_pristine = false, .is_sorted = false } }
        else if (std.meta.stringToEnum(plan.UrlPart, method)) |part|
            .{ .url = part }
        else
            return self.fail(method_token, "unknown accessor '{s}'; accessors are header, cookie, method, host, path, query, queryParam, querySuffix, sortedQuery, cachekeyQuery, cachekeyQueryUnsorted, cachekeyHeaders, cachekeyCookies, cachekeyCapture, cachekeyUaClass, cachekeyUaCapture, cachekeyPrefixCapture, cachekeyPathCapture, cachekeyPath, scheme, port, clientIp, clientPort, localIp, localPort, protocolStack, tcpInfo, clientCert, localCert and status", .{method});
        try self.expectArgs(method_token, args, 0);
        if (target != .client_request) {
            return self.fail(method_token, "{s}() is only available on the client request", .{method});
        }
        return kind;
    }

    fn lowerCallStatement(self: *Lowerer, node: Node.Index) Error!void {
        var buf: [1]Node.Index = undefined;
        const call = self.tree.fullCall(&buf, node).?;
        const args = call.ast.params;
        const recv, const method_token = try self.methodCall(call.ast.fn_expr);
        const method = self.tokenText(method_token);
        const token = self.tree.firstToken(node);

        if (self.isDslMember(call.ast.fn_expr, "setConfig")) {
            try self.expectArgs(method_token, args, 2);
            return self.lowerSetConfig(args[0], args[1], token);
        }
        if (self.isDslMember(call.ast.fn_expr, "setDebug")) {
            try self.expectArgs(method_token, args, 0);
            _ = try self.emit(.set_debug, token);
            return;
        }
        if (self.isDslMember(call.ast.fn_expr, "setHttpCntl")) {
            try self.expectArgs(method_token, args, 2);
            const cntl = try self.httpCntl(args[0], "setHttpCntl");
            const on = try self.boolLiteral(args[1], "setHttpCntl");
            if (!plan.httpCntlAvailable(cntl, self.hook)) {
                return self.failNode(args[0], ".{s} {s}", .{ @tagName(cntl), httpCntlTooLate(cntl) });
            }
            _ = try self.emit(.{ .set_http_cntl = .{ .cntl = cntl, .on = on } }, token);
            return;
        }
        if (self.isDslMember(call.ast.fn_expr, "setPluginCntl")) {
            try self.expectArgs(method_token, args, 2);
            const controls = "setPluginCntl takes a control: .inbound_ip_source or .timezone";
            const control = try self.enumArg(args[0], controls);
            if (std.mem.eql(u8, control, "timezone")) {
                return self.failNode(args[0], "zig_dsl times are always UTC, so .timezone has nothing to set; see ats.now()", .{});
            }
            if (!std.mem.eql(u8, control, "inbound_ip_source")) {
                return self.failNode(args[0], controls, .{});
            }
            const sources = ".inbound_ip_source is .peer, .proxy or .plugin";
            const source = std.meta.stringToEnum(plan.IpSource, try self.enumArg(args[1], sources)) orelse
                return self.failNode(args[1], sources, .{});
            _ = try self.emit(.{ .set_ip_source = source }, token);
            return;
        }
        if (self.isDslMember(call.ast.fn_expr, "setOriginTimeout")) {
            try self.expectArgs(method_token, args, 2);
            const kind = try self.originTimeout(args[0]);
            const ms = try self.timeoutMs(args[1]);
            if (!plan.originTimeoutAvailable(kind, self.hook)) {
                return self.failNode(args[0], ".{s} {s}", .{ @tagName(kind), originTimeoutTooLate(kind) });
            }
            _ = try self.emit(.{ .set_origin_timeout = .{ .kind = kind, .ms = ms } }, token);
            return;
        }
        if (self.isDslMember(call.ast.fn_expr, self.tokenText(method_token))) {
            return self.fail(method_token, "unknown function 'ats.{s}'; in a hook ats has setConfig, setDebug, setHttpCntl, setOriginTimeout and setPluginCntl, and ats.plugin, ats.counter, ats.state, ats.geoDb and the session fields such as ats.sessionFlag(n) are declared at the top level, as const name = ats.counter(\"...\");", .{self.tokenText(method_token)});
        }
        if (self.tree.nodeTag(recv) == .identifier) {
            if (self.counterIndex(self.tokenText(self.tree.nodeMainToken(recv)))) |i| {
                if (!std.mem.eql(u8, method, "increment")) {
                    return self.fail(method_token, "a counter only has increment()", .{});
                }
                try self.expectArgs(method_token, args, 0);
                _ = try self.emit(.{ .increment = cast(u16, i) }, token);
                return;
            }
            if (self.stateIndex(self.tokenText(self.tree.nodeMainToken(recv)))) |i| {
                if (std.mem.eql(u8, method, "set")) {
                    try self.expectArgs(method_token, args, 1);
                    // As a flag, as header_rewrite's set-state-flag: true
                    // sets "1", false clears.
                    const value: ?plan.Value = if (self.isBoolLiteral(args[0]))
                        (if (try self.boolLiteral(args[0], "a state's set")) try self.literalValue("1", args[0]) else null)
                    else
                        try self.lowerValue(args[0]);
                    _ = try self.emit(.{ .set_state = .{ .index = cast(u16, i), .value = value } }, token);
                    return;
                }
                if (std.mem.eql(u8, method, "clear")) {
                    try self.expectArgs(method_token, args, 0);
                    _ = try self.emit(.{ .set_state = .{ .index = cast(u16, i), .value = null } }, token);
                    return;
                }
                return self.fail(method_token, "a state has set(value), set(true), set(false) and clear(), and is tested and used in values as it is: if (tier.eql(\"gold\")), if (paid.isSet()), setHeader(\"X\", tier)", .{});
            }
            if (self.sessionRef(recv)) |field| {
                if (!std.mem.eql(u8, method, "set")) {
                    return self.fail(method_token, "a session field has set(value), and is tested with eql, in and, for a flag, isSet()", .{});
                }
                try self.expectArgs(method_token, args, 1);
                _ = try self.emit(.{ .set_session = .{ .field = field, .value = try self.lowerSessionValue(field, args[0]) } }, token);
                return;
            }
            if (self.pluginIndex(self.tokenText(self.tree.nodeMainToken(recv)))) |i| {
                if (!std.mem.eql(u8, method, "run")) {
                    return self.fail(method_token, "a plugin only has run()", .{});
                }
                try self.expectArgs(method_token, args, 0);
                if (self.hook != .remap) {
                    return self.fail(method_token, "plugins can only run in remap", .{});
                }
                _ = try self.emit(.{ .call_plugin = cast(u16, i) }, token);
                return;
            }
        }

        const target = try self.message(recv);
        if (std.mem.eql(u8, method, "setStatus")) {
            try self.expectArgs(method_token, args, 1);
            if (plan.statusTarget(self.hook) != target) {
                return self.statusUnavailable(method_token, "setStatus");
            }
            _ = try self.emit(.{ .set_status = try self.statusCode(args[0]) }, token);
            return;
        }

        if (std.mem.eql(u8, method, "setCookieAttribute")) {
            try self.expectArgs(method_token, args, 3);
            if (target != .server_response and target != .client_response) {
                return self.fail(method_token, "setCookieAttribute changes a response's Set-Cookie fields; a request's cookies change with setCookie and rmCookie", .{});
            }
            if (!plan.canWrite(self.hook, target)) {
                return self.fail(method_token, "{s} cannot change the {s}", .{ @tagName(self.hook), targetName(target) });
            }
            const name: ?plan.StrId = if (self.isNull(args[0])) null else try self.cookieName(args[0]);
            const attributes = "a cookie attribute is Expires, Max-Age, Domain, Path, SameSite, Secure, HttpOnly or Partitioned";
            if (self.tree.nodeTag(args[1]) != .string_literal) {
                return self.failNode(args[1], attributes, .{});
            }
            const attr = plan.cookie.Attribute.parse(try self.stringLiteral(args[1])) orelse return self.failNode(args[1], attributes, .{});
            var on = true;
            var value: plan.Value = .{ .start = 0, .len = 0 };
            if (attr.isFlag()) {
                on = try self.boolLiteral(args[2], "setCookieAttribute with " ++ "a flag such as Secure");
            } else if (self.isNull(args[2])) {
                on = false;
            } else {
                if (self.tree.nodeTag(args[2]) == .string_literal and !plan.cookie.attributeLiteralAllowed(attr, try self.stringLiteral(args[2]))) {
                    return self.failNode(args[2], "not a {s} value: {s}", .{ attr.name(), attributeHint(attr) });
                }
                value = try self.lowerValue(args[2]);
            }
            _ = try self.emit(.{ .set_cookie_attribute = .{ .target = target, .attr = attr, .on = on, .cookie = name, .value = value } }, token);
            return;
        }

        if (std.mem.eql(u8, method, "setReason")) {
            try self.expectArgs(method_token, args, 1);
            if (plan.statusTarget(self.hook) != target) {
                return self.statusUnavailable(method_token, "setReason");
            }
            _ = try self.emit(.{ .set_reason = try self.lowerValue(args[0]) }, token);
            return;
        }

        if (std.mem.eql(u8, method, "setDscp")) {
            try self.expectArgs(method_token, args, 1);
            const want = plan.dscpTarget(self.hook) orelse
                return self.fail(method_token, "setDscp marks the connection to the client, so it is only available in read_request, remap, post_remap and send_response", .{});
            if (target != want) {
                return self.fail(method_token, "in {s}, setDscp is on the {s}", .{ @tagName(self.hook), targetName(want) });
            }
            _ = try self.emit(.{ .set_dscp = try self.dscpValue(args[0]) }, token);
            return;
        }

        if (std.mem.eql(u8, method, "setMark")) {
            try self.expectArgs(method_token, args, 1);
            const want = plan.dscpTarget(self.hook) orelse
                return self.fail(method_token, "setMark marks the connection to the client, so it is only available in read_request, remap, post_remap and send_response", .{});
            if (target != want) {
                return self.fail(method_token, "in {s}, setMark is on the {s}", .{ @tagName(self.hook), targetName(want) });
            }
            _ = try self.emit(.{ .set_mark = try self.markValue(args[0]) }, token);
            return;
        }

        if (std.mem.eql(u8, method, "setCongestionControl")) {
            try self.expectArgs(method_token, args, 1);
            const want = plan.dscpTarget(self.hook) orelse
                return self.fail(method_token, "setCongestionControl is on the connection to the client, so it is only available in read_request, remap, post_remap and send_response", .{});
            if (target != want) {
                return self.fail(method_token, "in {s}, setCongestionControl is on the {s}", .{ @tagName(self.hook), targetName(want) });
            }
            const name = args[0];
            if (self.tree.nodeTag(name) != .string_literal or !plan.congestionControlAllowed(try self.stringLiteral(name))) {
                return self.failNode(name, "setCongestionControl takes an algorithm's name as a string literal, such as \"cubic\" or \"bbr\": lowercase letters, digits, _ and -, at most {d}", .{plan.max_congestion_control_len});
            }
            _ = try self.emit(.{ .set_congestion_control = try self.intern(name) }, token);
            return;
        }

        if (std.mem.eql(u8, method, "redirect")) {
            try self.expectArgs(method_token, args, 2);
            return self.lowerRedirect(target, method_token, args[0], args[1], token);
        }
        if (std.mem.eql(u8, method, "respond")) {
            try self.expectArgs(method_token, args, 3);
            if (!plan.beforeLookup(self.hook) or target != .client_request) {
                return self.fail(method_token, "respond() answers in place of the origin, so it is only available on the client request in read_request and remap; send_response has setBody()", .{});
            }
            const code = try self.statusCode(args[0]);
            if (!plan.isRespondStatus(self.hook, code)) {
                if (self.hook == .read_request) {
                    return self.failNode(args[0], "in read_request, respond takes an error status, 400-599, not {d}; in remap it takes others", .{code});
                }
                return self.failNode(args[0], "respond takes a status that has a body: 200-599, but not 204, 304 or a redirect, which is redirect(); not {d}", .{code});
            }
            const content_type = try self.contentType(args[2]);
            _ = try self.emit(.{ .respond = .{ .status = code, .body = try self.lowerBody(args[1]), .content_type = content_type } }, token);
            return;
        }
        if (std.mem.eql(u8, method, "setBody")) {
            try self.expectArgs(method_token, args, 2);
            if (self.hook != .send_response or target != .client_response) {
                return self.fail(method_token, "setBody() replaces the body of a response Traffic Server generates, so it is only available on the response in send_response; read_request and remap have respond()", .{});
            }
            const content_type = try self.contentType(args[1]);
            _ = try self.emit(.{ .set_body = .{ .body = try self.lowerBody(args[0]), .content_type = content_type } }, token);
            return;
        }
        if (std.mem.eql(u8, method, "setBodyFrom")) {
            if (args.len < 1 or 2 < args.len) {
                return self.fail(method_token, "setBodyFrom takes a URL and an optional content type", .{});
            }
            if (self.hook != .read_response or target != .server_response) {
                return self.fail(method_token, "setBodyFrom() answers with another URL's body in place of the origin's response, so it is only available on the server response in read_response", .{});
            }
            if (self.tree.nodeTag(args[0]) == .string_literal and plan.splitUrl(try self.stringLiteral(args[0])) == null) {
                return self.failNode(args[0], "setBodyFrom takes an absolute http or https URL with no user, fragment, spaces or controls", .{});
            }
            const content_type: ?plan.StrId = if (args.len == 2) try self.contentType(args[1]) else null;
            _ = try self.emit(.{ .set_body_from = .{ .url = try self.lowerUrlValue(args[0]), .content_type = content_type } }, token);
            return;
        }
        if (std.mem.eql(u8, method, "setNextHopStrategy")) {
            try self.expectArgs(method_token, args, 1);
            if (self.hook != .remap or target != .client_request) {
                return self.fail(method_token, "setNextHopStrategy() must run before parent selection, so it is only available on the client request in remap", .{});
            }
            _ = try self.emit(.{ .set_strategy = try self.strategyIndex(args[0]) }, token);
            return;
        }
        if (std.mem.eql(u8, method, "setCacheKey")) {
            try self.expectArgs(method_token, args, 1);
            if (!plan.keysAvailable(self.hook) or target != .client_request) {
                return self.fail(method_token, "setCacheKey() must run between remap and the cache lookup, so it is only available on the client request in remap and post_remap", .{});
            }
            if (self.tree.nodeTag(args[0]) == .string_literal and !plan.cacheKeyAllowed(try self.stringLiteral(args[0]))) {
                return self.failNode(args[0], "a cache key is not empty and has no spaces or control characters", .{});
            }
            _ = try self.emit(.{ .set_cache_key = try self.lowerUrlValue(args[0]) }, token);
            return;
        }
        if (std.mem.eql(u8, method, "setParentSelectionUrl")) {
            try self.expectArgs(method_token, args, 1);
            if (!plan.keysAvailable(self.hook) or target != .client_request) {
                return self.fail(method_token, "setParentSelectionUrl() must run between remap and parent selection, so it is only available on the client request in remap and post_remap", .{});
            }
            if (self.tree.nodeTag(args[0]) == .string_literal and !plan.cacheKeyAllowed(try self.stringLiteral(args[0]))) {
                return self.failNode(args[0], "a parent selection URL is not empty and has no spaces or control characters", .{});
            }
            _ = try self.emit(.{ .set_parent_selection_url = try self.lowerUrlValue(args[0]) }, token);
            return;
        }
        if (std.mem.eql(u8, method, "setEffectiveAddress")) {
            try self.expectArgs(method_token, args, 1);
            if (!plan.beforeLookup(self.hook) or target != .client_request) {
                return self.fail(method_token, "setEffectiveAddress() is only available on the client request in read_request and remap, so every later hook and plugin sees the same client", .{});
            }
            if (self.tree.nodeTag(args[0]) == .string_literal and plan.parseAddress(try self.stringLiteral(args[0])) == null) {
                return self.failNode(args[0], "an effective address is an IPv4 or IPv6 address, without a port or prefix", .{});
            }
            _ = try self.emit(.{ .set_effective_address = try self.lowerValue(args[0]) }, token);
            return;
        }
        if (std.mem.eql(u8, method, "setUrl")) {
            try self.expectArgs(method_token, args, 1);
            if (!plan.beforeLookup(self.hook) or target != .client_request) {
                return self.fail(method_token, "setUrl() changes the client request URL, so it is only available in read_request and remap", .{});
            }
            if (self.tree.nodeTag(args[0]) == .string_literal and plan.splitUrl(try self.stringLiteral(args[0])) == null) {
                return self.failNode(args[0], "setUrl takes an absolute http or https URL with no user, fragment, spaces or controls, and parts the URL setters allow", .{});
            }
            _ = try self.emit(.{ .replace_url = try self.lowerUrlValue(args[0]) }, token);
            return;
        }
        if (urlSetter(method)) |part| {
            try self.expectArgs(method_token, args, 1);
            if (!plan.beforeLookup(self.hook) or target != .client_request) {
                return self.fail(method_token, "{s}() changes the client request URL, so it is only available in read_request and remap", .{method});
            }
            const op: Op = switch (part) {
                .port => .{ .set_port = try self.portNumber(args[0]) },
                .scheme => blk: {
                    if (self.tree.nodeTag(args[0]) != .string_literal or !plan.urlValueAllowed(.scheme, try self.stringLiteral(args[0]))) {
                        return self.failNode(args[0], "setScheme takes \"http\" or \"https\"", .{});
                    }
                    break :blk .{ .set_url = .{ .part = .scheme, .value = try self.lowerValue(args[0]) } };
                },
                else => .{ .set_url = .{ .part = part, .value = try self.lowerValue(args[0]) } },
            };
            _ = try self.emit(op, token);
            return;
        }

        const query_op: ?enum { set, rm, keep } = if (std.mem.eql(u8, method, "setQueryParam"))
            .set
        else if (std.mem.eql(u8, method, "rmQueryParam"))
            .rm
        else if (std.mem.eql(u8, method, "keepQueryParams"))
            .keep
        else
            null;
        if (query_op) |op| {
            if (!plan.beforeLookup(self.hook) or target != .client_request) {
                return self.fail(method_token, "{s}() changes the client request URL, so it is only available in read_request and remap", .{method});
            }
            if (op == .set) {
                try self.expectArgs(method_token, args, 2);
                const name = try self.queryParamName(args[0]);
                if (self.tree.nodeTag(args[1]) == .string_literal and !plan.query.valueAllowed(try self.stringLiteral(args[1]))) {
                    return self.failNode(args[1], "a query parameter value can't contain spaces, controls, '&' or '#'", .{});
                }
                _ = try self.emit(.{ .set_query_param = .{ .name = name, .value = try self.lowerValue(args[1]) } }, token);
                return;
            }
            try self.expectArgs(method_token, args, 1);
            _ = try self.emit(.{ .rm_query_params = .{ .names = try self.queryParamNames(args[0], .sent), .keep = op == .keep } }, token);
            return;
        }

        const is_set = std.mem.eql(u8, method, "setHeader");
        const is_add = std.mem.eql(u8, method, "addHeader");
        const is_rm = std.mem.eql(u8, method, "rmHeader");
        const cookie_op: ?enum { set, add, rm } = if (std.mem.eql(u8, method, "setCookie"))
            .set
        else if (std.mem.eql(u8, method, "addCookie"))
            .add
        else if (std.mem.eql(u8, method, "rmCookie"))
            .rm
        else
            null;
        if (!is_set and !is_add and !is_rm and cookie_op == null) {
            return self.fail(method_token, "unknown method '{s}'; messages have setHeader, addHeader, rmHeader, setCookie, addCookie, rmCookie, setCookieAttribute, setStatus, setReason, setDscp, setMark, setCongestionControl, respond, setBody, setBodyFrom, setUrl, setHost, setPath, setQuery, setQueryParam, rmQueryParam, keepQueryParams, setScheme, setPort, setNextHopStrategy, setCacheKey, setParentSelectionUrl and setEffectiveAddress", .{method});
        }
        if (!plan.canWrite(self.hook, target)) {
            return self.fail(method_token, "{s} cannot change the {s}", .{ @tagName(self.hook), targetName(target) });
        }
        if (cookie_op) |op| {
            if (target != .client_request and target != .server_request) {
                return self.fail(method_token, "{s} applies to requests; a response sets cookies with Set-Cookie fields", .{method});
            }
            if (op == .rm) {
                try self.expectArgs(method_token, args, 1);
                _ = try self.emit(.{ .rm_cookie = .{ .target = target, .name = try self.cookieName(args[0]) } }, token);
                return;
            }
            try self.expectArgs(method_token, args, 2);
            const name = try self.cookieName(args[0]);
            if (self.tree.nodeTag(args[1]) == .string_literal) {
                const text = try self.stringLiteral(args[1]);
                if (!plan.cookie.valueAllowed(text)) {
                    return self.failNode(args[1], "a cookie value can't contain spaces, controls, '\"', ',', ';' or '\\'", .{});
                }
            }
            _ = try self.emit(.{ .set_cookie = .{ .target = target, .name = name, .value = try self.lowerValue(args[1]), .add = op == .add } }, token);
            return;
        }
        if (is_rm) {
            try self.expectArgs(method_token, args, 1);
            _ = try self.emit(.{ .rm_header = .{ .target = target, .name = try self.intern(args[0]) } }, token);
            return;
        }
        try self.expectArgs(method_token, args, 2);
        const name = try self.intern(args[0]);
        const value = try self.lowerUrlValue(args[1]);
        const op: Op = if (is_set)
            .{ .set_header = .{ .target = target, .name = name, .value = value } }
        else
            .{ .add_header = .{ .target = target, .name = name, .value = value } };
        _ = try self.emit(op, token);
    }

    /// The index of a strategy name in the rules' table, adding it at its
    /// first use, or null for null, which clears the strategy. The name is a
    /// literal so that it is looked up once, when the rules load.
    fn strategyIndex(self: *Lowerer, node: Node.Index) Error!?u16 {
        if (self.isNull(node)) {
            return null;
        }
        if (self.tree.nodeTag(node) != .string_literal) {
            return self.failNode(node, "setNextHopStrategy takes a strategy's name as a string literal, or null to clear it", .{});
        }
        const name = try self.stringLiteral(node);
        if (!plan.strategyNameAllowed(name)) {
            return self.failNode(node, "a strategy's name is 1-255 characters, with no spaces or control characters", .{});
        }
        for (self.strategies.items, 0..) |s, i| {
            if (std.mem.eql(u8, s.name, name)) {
                return cast(u16, i);
            }
        }
        if (plan.max_strategies <= self.strategies.items.len) {
            return self.failNode(node, "a rules file may name at most {d} strategies", .{plan.max_strategies});
        }
        const loc = self.tree.tokenLocation(0, self.tree.nodeMainToken(node));
        // NUL-terminated: the engine passes the name to Traffic Server as a C string.
        try self.strategies.append(self.a, .{ .name = try self.a.dupeSentinel(u8, name, 0), .line = loc.line + 1, .column = loc.column + 1 });
        return cast(u16, self.strategies.items.len - 1);
    }

    /// ats.setConfig("proxy.config.x", value), with a literal value of the
    /// setting's type. String values are literals so that they outlive every
    /// transaction: core keeps the pointer for some string settings.
    ///
    /// A name the table doesn't have still loads, so one rules file works
    /// across traffic_server versions that add settings; its type comes from
    /// the literal, and traffic_server warns and skips it if it lacks it too.
    fn lowerSetConfig(self: *Lowerer, name_node: Node.Index, value_node: Node.Index, token: TokenIndex) Error!void {
        const name = try self.stringLiteral(name_node);
        if (name.len == 0) {
            return self.failNode(name_node, "setting name is empty", .{});
        }
        const setting = plan.findSetting(name);
        const value_type = if (setting) |s| overridable.settings[s].type else try self.literalType(value_node, name);
        const value: plan.ConfigValue = switch (value_type) {
            .int => .{ .int = try self.intLiteral(value_node, name) },
            .float => .{ .float = try self.floatLiteral(value_node, name) },
            .string => blk: {
                if (self.tree.nodeTag(value_node) != .string_literal) {
                    return self.failNode(value_node, "{s} takes a string literal", .{name});
                }
                const literal = try self.stringLiteral(value_node);
                if (!plan.configStringAllowed(literal)) {
                    return self.failNode(value_node, "a setting's string may not contain control characters such as CR, LF or NUL", .{});
                }
                // Not interned: core reads some string settings as C strings,
                // so this copy has a NUL after it.
                const id = std.math.cast(plan.StrId, self.strings.items.len) orelse return self.failNode(value_node, "too many distinct strings", .{});
                try self.strings.append(self.a, try self.a.dupeSentinel(u8, literal, 0));
                break :blk .{ .string = id };
            },
        };
        const index = std.math.cast(u16, self.configs.items.len) orelse return self.fail(token, "too many setConfig calls", .{});
        const loc = self.tree.tokenLocation(0, token);
        try self.configs.append(self.a, .{ .setting = setting, .value = value });
        try self.config_decls.append(self.a, .{ .name = name, .line = loc.line + 1, .column = loc.column + 1 });
        _ = try self.emit(.{ .set_config = index }, token);
    }

    /// The type a literal gives a setting the table doesn't know: a string,
    /// a number with a fraction or exponent, or otherwise an integer.
    fn literalType(self: *Lowerer, node: Node.Index, name: []const u8) Error!overridable.Type {
        if (self.tree.nodeTag(node) == .string_literal) {
            return .string;
        }
        if (self.numberText(node)) |number| {
            return if (std.zig.parseNumberLiteral(number[1]) == .float) .float else .int;
        }
        if (self.tree.nodeTag(node) == .identifier) {
            return .int;
        }
        return self.failNode(node, "{s} takes a number, true, false or a string literal", .{name});
    }

    /// An integer setting's value: a decimal or 0x number, optionally
    /// negative, or true and false for the many settings that are switches.
    fn intLiteral(self: *Lowerer, node: Node.Index, name: []const u8) Error!i64 {
        if (self.tree.nodeTag(node) == .identifier) {
            const text = self.tokenText(self.tree.nodeMainToken(node));
            if (std.mem.eql(u8, text, "true")) {
                return 1;
            }
            if (std.mem.eql(u8, text, "false")) {
                return 0;
            }
        }
        const negative, const text = self.numberText(node) orelse
            return self.failNode(node, "{s} takes an integer, true or false", .{name});
        switch (std.zig.parseNumberLiteral(text)) {
            .int => |v| {
                const magnitude: i65 = v;
                return std.math.cast(i64, if (negative) -magnitude else magnitude) orelse
                    self.failNode(node, "{s} is out of range for {s}", .{ text, name });
            },
            .big_int => return self.failNode(node, "{s} is out of range for {s}", .{ text, name }),
            .float => return self.failNode(node, "{s} takes an integer, not {s}", .{ name, text }),
            .failure => return self.failNode(node, "invalid number {s}", .{text}),
        }
    }

    fn floatLiteral(self: *Lowerer, node: Node.Index, name: []const u8) Error!f32 {
        const negative, const text = self.numberText(node) orelse
            return self.failNode(node, "{s} takes a number", .{name});
        if (std.zig.parseNumberLiteral(text) == .failure) {
            return self.failNode(node, "invalid number {s}", .{text});
        }
        const v = std.fmt.parseFloat(f32, text) catch return self.failNode(node, "invalid number {s}", .{text});
        if (!std.math.isFinite(v)) {
            return self.failNode(node, "{s} is out of range for {s}", .{ text, name });
        }
        return if (negative) -v else v;
    }

    /// A number literal, or one negated, as its sign and digits.
    fn numberText(self: *Lowerer, node: Node.Index) ?struct { bool, []const u8 } {
        var n = node;
        var negative = false;
        if (self.tree.nodeTag(n) == .negation) {
            negative = true;
            n = self.tree.nodeData(n).node;
        }
        if (self.tree.nodeTag(n) != .number_literal) {
            return null;
        }
        return .{ negative, self.tokenText(self.tree.nodeMainToken(n)) };
    }

    /// Adds a value's piece to parts: one part, or two for one followed by
    /// .encoded().
    fn appendPart(self: *Lowerer, node: Node.Index) Error!void {
        var buf: [1]Node.Index = undefined;
        if (self.tree.fullCall(&buf, node)) |call| {
            if (self.tree.nodeTag(call.ast.fn_expr) == .field_access) {
                const recv, const method_token = try self.methodCall(call.ast.fn_expr);
                if (std.mem.eql(u8, self.tokenText(method_token), "encoded")) {
                    try self.expectArgs(method_token, call.ast.params, 0);
                    const part = try self.lowerPart(recv);
                    if (!plan.encodable(part)) {
                        return self.fail(method_token, "encoded() applies to header(...), cookie(...), queryParam(...), path(), query(), host(), a capture's group(n) and ats.pristineUrl's .host, .path, .query and .url", .{});
                    }
                    try self.parts.appendSlice(self.a, &.{ part, .encode_last });
                    return;
                }
            }
        }
        try self.parts.append(self.a, try self.lowerPart(node));
    }

    /// A value is a string, an accessor, or a tuple of them to concatenate.
    fn lowerValue(self: *Lowerer, node: Node.Index) Error!plan.Value {
        const start = std.math.cast(u16, self.parts.items.len) orelse return self.failNode(node, "too many value parts", .{});
        switch (self.tree.nodeTag(node)) {
            .array_init_dot_two, .array_init_dot_two_comma, .array_init_dot, .array_init_dot_comma, .struct_init_dot_two => {
                const elements = try self.tupleElements(node);
                if (plan.max_value_parts < elements.len) {
                    return self.failNode(node, "a value joins at most {d} parts", .{plan.max_value_parts});
                }
                for (elements) |element| {
                    try self.appendPart(element);
                }
            },
            else => try self.appendPart(node),
        }
        const len = std.math.cast(u8, self.parts.items.len - start) orelse return self.failNode(node, "a value joins at most {d} parts", .{plan.max_value_parts});
        // The next value's start must also fit a u16.
        if (std.math.maxInt(u16) < self.parts.items.len) {
            return self.failNode(node, "too many value parts", .{});
        }
        return .{ .start = start, .len = len };
    }

    /// Lowers a body: a value, or ats.file(path), whose contents the
    /// rules' loader reads, so the body costs nothing to build.
    fn lowerBody(self: *Lowerer, node: Node.Index) Error!plan.Value {
        var buf: [1]Node.Index = undefined;
        const call = self.tree.fullCall(&buf, node) orelse return self.lowerValue(node);
        if (!self.isDslMember(call.ast.fn_expr, "file")) {
            return self.lowerValue(node);
        }
        const usage = "ats.file takes the path of a file, relative to the rules file's directory, as a string literal";
        if (call.ast.params.len != 1 or self.tree.nodeTag(call.ast.params[0]) != .string_literal) {
            return self.failNode(node, usage, .{});
        }
        const path = try self.stringLiteral(call.ast.params[0]);
        if (path.len == 0 or std.mem.indexOfScalar(u8, path, 0) != null) {
            return self.failNode(call.ast.params[0], usage, .{});
        }
        const id = for (self.files.items) |f| {
            if (std.mem.eql(u8, f.path, path)) {
                break f.string;
            }
        } else blk: {
            // A slot of its own, never shared with an equal literal, for
            // Rules.setFile to fill.
            const id = std.math.cast(plan.StrId, self.strings.items.len) orelse return self.failNode(node, "too many distinct strings", .{});
            try self.strings.append(self.a, "");
            const loc = self.tree.tokenLocation(0, self.tree.firstToken(call.ast.params[0]));
            try self.files.append(self.a, .{ .path = try self.a.dupeSentinel(u8, path, 0), .string = id, .line = loc.line + 1, .column = loc.column + 1 });
            break :blk id;
        };
        const start = std.math.cast(u16, self.parts.items.len) orelse return self.failNode(node, "too many value parts", .{});
        try self.parts.append(self.a, .{ .literal = id });
        if (std.math.maxInt(u16) < self.parts.items.len) {
            return self.failNode(node, "too many value parts", .{});
        }
        return .{ .start = start, .len = 1 };
    }

    /// Lowers a value that may be a whole URL, and so may use querySuffix().
    fn lowerUrlValue(self: *Lowerer, node: Node.Index) Error!plan.Value {
        self.query_suffix_ok = true;
        defer self.query_suffix_ok = false;
        return self.lowerValue(node);
    }

    fn lowerPart(self: *Lowerer, node: Node.Index) Error!Part {
        if (self.tree.nodeTag(node) == .string_literal) {
            return .{ .literal = try self.intern(node) };
        }
        var buf: [1]Node.Index = undefined;
        if (self.tree.fullCall(&buf, node)) |call| {
            if (self.isDslMember(call.ast.fn_expr, "file")) {
                return self.failNode(node, "ats.file is a whole body, of respond or setBody, and can't be part of a value", .{});
            }
        }
        if (try self.capturePart(node)) |part| {
            return part;
        }
        if (try self.queryFilterPart(node)) |part| {
            return part;
        }
        const accessor, const decode = try self.lowerSource(node);
        return switch (accessor) {
            .header => |h| if (decode) .{ .header_decoded = .{ .target = h.target, .name = h.name } } else .{ .header = .{ .target = h.target, .name = h.name } },
            .method => .method,
            .url => |u| if (decode) .{ .url_decoded = u } else .{ .url = u },
            .ip => |which| .{ .ip = which },
            .ip_prefix => |p| .{ .ip_prefix = p },
            .txn_text => |which| .{ .txn_text = which },
            .geo => |g| .{ .geo = g },
            .cookie => |c| .{ .cookie = .{ .target = c.target, .name = c.name } },
            .query_param => |name| if (decode) .{ .query_param_decoded = name } else .{ .query_param = name },
            .query_suffix => if (self.query_suffix_ok) .query_suffix else self.failNode(node, "querySuffix() is for whole URLs, in redirect, setUrl, setCacheKey, setParentSelectionUrl and header values such as Location", .{}),
            .status => self.failNode(node, "status() cannot be part of a header value", .{}),
            .cache_status => .cache_status,
            .sorted_query => .sorted_query,
            .cachekey_query => |q| if (!q.is_sorted)
                self.failNode(node, "without(), only(), withoutMatching() or onlyMatching() must follow cachekey.so's unsorted query; the whole query is {s}", .{if (q.is_pristine) "ats.pristineUrl(.query)" else "req.query()"})
            else
                try self.addQueryFilter(node, .{ .order = .cachekey, .is_pristine = q.is_pristine }),
            .cachekey_headers => |h| .{ .cachekey_headers = h },
            .cachekey_capture => |i| .{ .cachekey_capture = i },
            .cachekey_path => |p| .{ .cachekey_path = p },
            .cachekey_ua_class => |i| .{ .cachekey_ua_class = i },
            .cachekey_cookies => |c| .{ .cachekey_cookies = c },
            .cache_key => .cache_key,
            .state => |i| .{ .state = i },
            .number => |n| .{ .number = n },
            .process_id => .process_id,
            .unique_id => .unique_id,
            .http_date => .http_date,
        };
    }

    /// The methods that pick a query's parameters for a value: `without`
    /// and `only` take names, the `Matching` ones a pattern.
    const query_filter_methods = [_]struct { []const u8, bool, bool }{
        .{ "without", false, false },
        .{ "only", true, false },
        .{ "withoutMatching", false, true },
        .{ "onlyMatching", true, true },
    };

    fn queryFilterMethod(name: []const u8) ?struct { keep: bool, pattern: bool } {
        for (query_filter_methods) |f| {
            if (std.mem.eql(u8, name, f[0])) return .{ .keep = f[1], .pattern = f[2] };
        }
        return null;
    }

    fn addQueryFilter(self: *Lowerer, node: Node.Index, filter: plan.QueryFilter) Error!Part {
        const index = std.math.cast(u16, self.query_filters.items.len) orelse return self.failNode(node, "too many query filters", .{});
        try self.query_filters.append(self.a, filter);
        return .{ .query_filter = index };
    }

    /// Lowers query().without(...) and the like, one or more of them on
    /// query(), sortedQuery() or cachekeyQuery(); null for anything else.
    fn queryFilterPart(self: *Lowerer, node: Node.Index) Error!?Part {
        // The names are checked once the order is known.
        const Pending = struct { keep: bool, pattern: bool, arg: Node.Index };
        var pending: std.ArrayList(Pending) = .empty;
        var recv = node;
        var method_token: std.zig.Ast.TokenIndex = undefined;
        while (true) {
            var buf: [1]Node.Index = undefined;
            const call = self.tree.fullCall(&buf, recv) orelse break;
            if (self.tree.nodeTag(call.ast.fn_expr) != .field_access) {
                break;
            }
            const inner, const token = self.tree.nodeData(call.ast.fn_expr).node_and_token;
            const how = queryFilterMethod(self.tokenText(token)) orelse break;
            try self.expectArgs(token, call.ast.params, 1);
            // Last method first; a filter's picks have no order.
            try pending.append(self.a, .{ .keep = how.keep, .pattern = how.pattern, .arg = call.ast.params[0] });
            recv = inner;
            method_token = token;
        }
        if (pending.items.len == 0) {
            return null;
        }
        const Order = plan.query.Order;
        const source = try self.lowerAccessor(recv);
        const is_pristine = source == .txn_text or (source == .cachekey_query and source.cachekey_query.is_pristine);
        const order = switch (source) {
            .txn_text => |t| if (t == .pristine_query) Order.sent else null,
            .url => |u| if (u == .query) Order.sent else null,
            .sorted_query => Order.name,
            .cachekey_query => |q| if (q.is_sorted) Order.cachekey else Order.cachekey_sent,
            else => null,
        } orelse return self.fail(method_token, "{s}() applies to query(), sortedQuery(), cachekeyQuery(), cachekeyQueryUnsorted() and ats.pristineUrl's .query, .cachekey_query and .cachekey_query_unsorted", .{self.tokenText(method_token)});
        const picks = try self.a.alloc(plan.QueryPick, pending.items.len);
        for (pending.items, picks) |p, *pick| {
            pick.* = .{ .keep = p.keep, .by = if (p.pattern)
                .{ .pattern = try self.compilePattern(p.arg, false) }
            else
                .{ .names = try self.queryParamNames(p.arg, order) } };
        }
        return try self.addQueryFilter(node, .{ .order = order, .is_pristine = is_pristine, .picks = picks });
    }

    /// Lowers m.group(n) for a capture m in scope; null for anything else.
    fn capturePart(self: *Lowerer, node: Node.Index) Error!?Part {
        var buf: [1]Node.Index = undefined;
        const call = self.tree.fullCall(&buf, node) orelse return null;
        if (self.tree.nodeTag(call.ast.fn_expr) != .field_access) {
            return null;
        }
        const recv, const method_token = self.tree.nodeData(call.ast.fn_expr).node_and_token;
        if (self.tree.nodeTag(recv) != .identifier) {
            return null;
        }
        const name = self.tokenText(self.tree.nodeMainToken(recv));
        const slot = self.scopeIndex(name) orelse return null;
        if (!std.mem.eql(u8, self.tokenText(method_token), "group")) {
            return self.fail(method_token, "a capture has only group(n)", .{});
        }
        try self.expectArgs(method_token, call.ast.params, 1);
        const arg = call.ast.params[0];
        const groups = self.scopes[slot].groups;
        const group = if (self.tree.nodeTag(arg) == .number_literal)
            std.fmt.parseInt(u8, self.tokenText(self.tree.nodeMainToken(arg)), 10) catch null
        else
            null;
        const g = group orelse return self.failNode(arg, "group takes a number from 0 to {d}", .{groups});
        if (groups < g) {
            return self.failNode(arg, "the pattern has {d} capture group(s), so group takes 0 to {d}", .{ groups, groups });
        }
        self.scopes[slot].used |= @as(u16, 1) << @intCast(g);
        return .{ .capture = .{ .slot = cast(u8, slot), .group = g } };
    }
};

/// Parses "a.b.c.d", "a.b.c.d/n", an IPv6 address, or one with "/n". Bits
/// past the prefix must be zero, so a typo such as 10.1.0.0/8 is caught.
fn parseCidr(text: []const u8) ?plan.Cidr {
    const slash = std.mem.indexOfScalar(u8, text, '/');
    const addr_text = text[0 .. slash orelse text.len];
    var range: plan.Cidr = .{ .v4 = true, .bytes = @splat(0), .prefix = 0 };
    if (std.Io.net.Ip4Address.parse(addr_text, 0)) |a| {
        @memcpy(range.bytes[0..4], &a.bytes);
    } else |_| {
        const a = std.Io.net.Ip6Address.parse(addr_text, 0) catch return null;
        range.v4 = false;
        range.bytes = a.bytes;
    }
    const max: u8 = if (range.v4) 32 else 128;
    if (slash) |i| {
        const digits = text[i + 1 ..];
        if (digits.len == 0 or 3 < digits.len) {
            return null;
        }
        for (digits) |ch| {
            if (!std.ascii.isDigit(ch)) {
                return null;
            }
        }
        range.prefix = std.fmt.parseInt(u8, digits, 10) catch return null;
    } else {
        range.prefix = max;
    }
    if (max < range.prefix) {
        return null;
    }
    // Every bit past the prefix is zero.
    var bit: usize = range.prefix;
    while (bit < max) : (bit += 1) {
        if (range.bytes[bit / 8] & (@as(u8, 0x80) >> @intCast(bit % 8)) != 0) {
            return null;
        }
    }
    return range;
}

/// The URL part a setter method such as setPath changes.
fn urlSetter(method: []const u8) ?plan.UrlPart {
    const setters = [_]struct { []const u8, plan.UrlPart }{
        .{ "setHost", .host }, .{ "setPath", .path }, .{ "setQuery", .query }, .{ "setScheme", .scheme }, .{ "setPort", .port },
    };
    for (setters) |s| {
        if (std.mem.eql(u8, method, s[0])) {
            return s[1];
        }
    }
    return null;
}

fn targetName(target: Target) []const u8 {
    return switch (target) {
        .client_request => "client request",
        .server_request => "server request",
        .server_response => "server response",
        .client_response => "client response",
    };
}

/// Why setting cntl in a hook httpCntlAvailable refuses would do nothing.
/// What a literal value of attr must be.
fn attributeHint(attr: plan.cookie.Attribute) []const u8 {
    return switch (attr) {
        .same_site => "SameSite is Strict, Lax or None",
        .max_age => "Max-Age is a whole number of seconds",
        else => "a value is not empty, and has no ';' or control characters",
    };
}

/// Why setting kind in a hook originTimeoutAvailable refuses would do
/// nothing.
fn originTimeoutTooLate(kind: plan.OriginTimeout) []const u8 {
    return switch (kind) {
        .active, .connect, .dns => "is only available in read_request and remap: core looks the origin up and connects to it right after",
        .inactive => "is only available in read_request, remap and send_request: core applies it as it sends the request",
    };
}

fn httpCntlTooLate(cntl: plan.HttpCntl) []const u8 {
    return switch (cntl) {
        .skip_remap => "is only available in read_request, in rules plugin.config loads: core decides whether to remap before any remap plugin runs",
        .req_cacheable => "is only available in read_request and remap: core reads it right after remap",
        .intercept_retry => "is only available in read_request, remap, post_remap and send_request: core reads it when an intercept fails, before any response",
        .resp_cacheable, .server_no_store => "is not available in send_response: core decided whether to cache the response before it",
        .logging, .txn_debug => unreachable,
    };
}

fn validationMessage(err: plan.ValidationError) []const u8 {
    return switch (err) {
        error.TooManyOps => "too many operations",
        error.JumpNotForward => "internal error: backward jump",
        error.StringOutOfRange, error.PartsOutOfRange, error.PluginOutOfRange, error.CounterOutOfRange, error.StateOutOfRange, error.CheckOutOfRange, error.GeoOutOfRange, error.PrefixOutOfRange, error.StrategyOutOfRange => "internal error: index out of range",
        error.StrategyNotAllowed => "a next-hop strategy can only be set in remap",
        error.CacheKeyNotAllowed => "the cache key and the parent selection URL can only be set in remap and post_remap",
        error.InvalidCacheKey => "a cache key or parent selection URL has no spaces or control characters",
        error.QueryFilterOutOfRange => "internal error: index out of range",
        error.EffectiveAddressNotAllowed => "setEffectiveAddress is only available in read_request and remap",
        error.InvalidAddress => "an effective address is an IPv4 or IPv6 address",
        error.TooManyParts => "a value joins too many parts",
        error.TargetNotReadable => "this hook cannot read that message",
        error.TargetNotWritable => "this hook cannot change that message",
        error.StatusNotAvailable => "this hook has no response status",
        error.PluginCallNotAllowed => "plugins can only run in remap",
        error.EmptyHeaderName => "header name is empty",
        error.InvalidHeaderName => "header name may only contain token characters (RFC 9110), after a leading @ for an internal header",
        error.FramingHeader => "Traffic Server frames each message from its Content-Length or Transfer-Encoding, so rules cannot set, add or remove them",
        error.InvalidHeaderValue => "header value may not contain CR, LF or NUL",
        error.InvalidStatusRange => "status range is empty",
        error.InvalidTimeRange => "time range is empty or outside the field's values",
        error.InvalidNumberRange => "number range is empty or outside ats.random(n)'s values or a session field's",
        error.InvalidSessionField => "no such session field",
        error.InvalidSessionValue => "a session field holds a plain decimal number from 0 to its max: 1 for a flag, 255 for an int8, 65535 for the int16",
        error.NumberNotAvailable => "ats.serverTxnCount() is only available in send_request and read_response, and ats.nextHopPort() in send_request, read_response and send_response",
        error.AddrNotAvailable => "ats.serverIp() and ats.outboundIp() are only available once the origin is picked: in send_request, read_response and send_response",
        error.TxnTextNotAvailable => "ats.fromUrl() and ats.toUrl() are only available in remap, ats.pristineUrl() in remap and later hooks, and ats.nextHopHost() and ats.serverUrl() in send_request, read_response and send_response",
        error.DscpNotAllowed => "setDscp marks the connection to the client, so it is only available in read_request, remap, post_remap and send_response",
        error.MarkNotAllowed => "setMark marks the connection to the client, so it is only available in read_request, remap, post_remap and send_response",
        error.CongestionControlNotAllowed => "setCongestionControl is on the connection to the client, so it is only available in read_request, remap, post_remap and send_response",
        error.InvalidCongestionControl => "invalid congestion control algorithm name",
        error.HttpCntlNotAllowed => "setHttpCntl's control is read before this hook runs",
        error.OriginTimeoutNotAllowed => "setOriginTimeout's timeout is applied before this hook runs",
        error.InvalidTimeout => "timeout is outside 1 to 2147483647 milliseconds",
        error.InvalidStatus => "status code is outside 100-599",
        error.ConfigOutOfRange => "internal error: setting out of range",
        error.ConfigTypeMismatch => "the value does not match the setting's type",
        error.InvalidConfigString => "a setting's string may not contain control characters such as CR, LF or NUL",
        error.UrlChangeNotAllowed => "the URL can only change in read_request and remap",
        error.InvalidUrlValue => "that value can't be this part of a URL: no spaces or control characters, no '?' or '#' in a path, no '#' in a query, and a host without '/', '?', '#', '@' or a ':' outside [IPv6] brackets",
        error.InvalidPort => "port is outside 1-65535",
        error.InvalidRedirectStatus => "in remap, redirect takes 301, 302, 307 or 308",
        error.RegexOutOfRange, error.InvalidCapture, error.KeyCaptureOutOfRange, error.UaClassifierOutOfRange, error.InvalidReplacement => "internal error: invalid pattern or capture",
        error.InvalidCidr => "internal error: invalid address range",
        error.InvalidStringSet => "internal error: invalid oneOf strings",
        error.InvalidDecode => "internal error: decoding a value that can't be decoded",
        error.InvalidEncode => "internal error: encoding a value that can't be encoded",
        error.InvalidCookie => "invalid cookie name or value",
        error.InvalidQueryParam => "invalid query parameter name or value",
        error.BodyNotAllowed => "a body can only be set in read_request and remap (respond), read_response (setBodyFrom) or send_response (setBody)",
        error.InvalidContentType => "invalid content type",
        error.CacheStatusNotAvailable => "cacheStatus() is only available after the cache lookup: in send_request, read_response and send_response",
        error.InvalidCacheStatus => "cacheStatus() is miss, hit-stale, hit-fresh, skipped or none, and has no exists()",
    };
}
