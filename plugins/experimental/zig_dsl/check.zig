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

//! zig_dsl_check: checks rules files with the same loader and checks
//! traffic_server runs when a remap rule, or with --global plugin.config,
//! loads them, without starting traffic_server. A file it accepts loads, except for what only a running
//! server can tell: whether each called plugin accepts its arguments.
//!
//! A setting this checker's traffic_server version can't override is a
//! warning, not an error: traffic_server loads the file and skips that
//! setting with a warning of its own, unless its version has it.
//!
//! Errors and warnings use the compiler's format, path:line:column: error:
//! message, followed by the source line and a caret. The exit status is 0 when every
//! file passes, 1 when any fails and 2 for a usage error.

const std = @import("std");
const loader = @import("loader.zig");
const plan = @import("plan.zig");

const usage =
    \\usage: zig_dsl_check [-q] [--global] [--plugin-dir DIR] FILE...
    \\
    \\Checks zig_dsl rules files as traffic_server loads them for a remap rule.
    \\
    \\  -q                 print only errors
    \\  --global           check them as it loads them from plugin.config
    \\  --plugin-dir DIR   also check that each plugin the rules call exists,
    \\                     with a relative plugin path resolved against DIR as
    \\                     traffic_server resolves it against its plugin directory
    \\
;

const Options = struct {
    quiet: bool = false,
    global: bool = false,
    plugin_dir: ?[]const u8 = null,
};

pub fn main(init: std.process.Init) !u8 {
    var out_buf: [4096]u8 = undefined;
    var out_writer = std.Io.File.stdout().writerStreaming(init.io, &out_buf);
    const out = &out_writer.interface;
    defer out.flush() catch {};
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var options: Options = .{};
    var files: std.ArrayList([]const u8) = .empty;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-q")) {
            options.quiet = true;
        } else if (std.mem.eql(u8, arg, "--global")) {
            options.global = true;
        } else if (std.mem.eql(u8, arg, "--plugin-dir")) {
            i += 1;
            if (i == args.len) {
                std.debug.print("{s}", .{usage});
                return 2;
            }
            options.plugin_dir = args[i];
        } else if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            try out.print("{s}", .{usage});
            return 0;
        } else if (std.mem.startsWith(u8, arg, "-")) {
            std.debug.print("unknown option {s}\n{s}", .{ arg, usage });
            return 2;
        } else {
            try files.append(init.arena.allocator(), arg);
        }
    }
    if (files.items.len == 0) {
        std.debug.print("{s}", .{usage});
        return 2;
    }

    var failed = false;
    for (files.items) |path| {
        if (!try checkFile(init.gpa, init.io, out, path, options)) {
            failed = true;
        }
    }
    return @intFromBool(failed);
}

/// Checks one rules file, reporting errors on stderr and a passing file on
/// out. Returns whether it passed.
fn checkFile(gpa: std.mem.Allocator, io: std.Io, out: *std.Io.Writer, path: []const u8, options: Options) !bool {
    // One byte past the limit is enough for the loader to reject the file.
    const source = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(loader.max_source_len + 1)) catch |err| switch (err) {
        error.StreamTooLong => {
            std.debug.print("{s}:1:1: error: rules file is larger than {d} bytes\n", .{ path, loader.max_source_len });
            return false;
        },
        error.OutOfMemory => return err,
        else => {
            std.debug.print("{s}: error: cannot read: {s}\n", .{ path, @errorName(err) });
            return false;
        },
    };
    defer gpa.free(source);

    var diag: loader.Diagnostic = .{};
    var rules = loader.load(gpa, source, &diag) catch |err| switch (err) {
        error.OutOfMemory => return err,
        error.InvalidRules => {
            report(path, source, diag.line, diag.column, diag.message());
            return false;
        },
    };
    defer rules.deinit();
    const checked = if (options.global) loader.checkGlobalRules(&rules, &diag) else loader.checkRemapRule(&rules, &diag);
    checked catch {
        report(path, source, diag.line, diag.column, diag.message());
        return false;
    };
    for (rules.configs, rules.config_decls) |c, decl| {
        if (c.setting == null) {
            var msg: [512]u8 = undefined;
            const text = std.fmt.bufPrint(&msg, "{s} is not a setting a transaction can override in the traffic_server version this checker was built with; a traffic_server without it skips it", .{decl.name}) catch "unknown setting";
            reportKind("warning", path, source, decl.line, decl.column, text);
        }
    }
    if (options.plugin_dir) |dir| {
        if (!try checkPlugins(gpa, io, path, source, &rules, dir)) {
            return false;
        }
    }
    if (!try checkFiles(gpa, io, path, source, &rules)) {
        return false;
    }

    if (!options.quiet) {
        try out.print("{s}: ok", .{path});
        var first = true;
        for (std.meta.tags(plan.Hook)) |hook| {
            if (rules.planFor(hook)) |p| {
                try out.print("{s} {s} ({d} ops)", .{ if (first) ":" else ",", @tagName(hook), p.ops.len });
                first = false;
            }
        }
        try out.print("; {d} plugins; {d} settings; on_error {s}\n", .{ rules.plugins.len, rules.configs.len, @tagName(rules.on_error) });
    }
    return true;
}

fn checkPlugins(gpa: std.mem.Allocator, io: std.Io, path: []const u8, source: []const u8, rules: *const loader.Rules, dir: []const u8) !bool {
    var ok = true;
    for (rules.plugins) |p| {
        const full = if (std.fs.path.isAbsolute(p.path)) try gpa.dupe(u8, p.path) else try std.fs.path.join(gpa, &.{ dir, p.path });
        defer gpa.free(full);
        std.Io.Dir.cwd().access(io, full, .{}) catch {
            var msg: [512]u8 = undefined;
            report(path, source, p.line, p.column, std.fmt.bufPrint(&msg, "plugin {s} not found (looked for {s})", .{ p.path, full }) catch "plugin not found");
            ok = false;
        };
    }
    return ok;
}

/// The default of proxy.config.body_factory.response_max_size, which the
/// checker can't read: Traffic Server refuses a larger body file unless the
/// setting is raised.
const default_body_max_size = 8192;

/// Reads each file ats.file names, from the rules file's directory unless
/// its path is absolute, as the plugin does when it loads the rules.
fn checkFiles(gpa: std.mem.Allocator, io: std.Io, path: []const u8, source: []const u8, rules: *const loader.Rules) !bool {
    var ok = true;
    const dir = std.fs.path.dirname(path) orelse ".";
    for (rules.files) |f| {
        const full = if (std.fs.path.isAbsolute(f.path)) try gpa.dupe(u8, f.path) else try std.fs.path.join(gpa, &.{ dir, f.path });
        defer gpa.free(full);
        var msg: [512]u8 = undefined;
        const contents = std.Io.Dir.cwd().readFileAlloc(io, full, gpa, .limited(default_body_max_size + 1)) catch |err| switch (err) {
            error.OutOfMemory => return err,
            error.StreamTooLong => {
                reportKind("warning", path, source, f.line, f.column, std.fmt.bufPrint(&msg, "body file {s} is larger than {d} bytes, proxy.config.body_factory.response_max_size's default; Traffic Server refuses it unless that is raised", .{ full, default_body_max_size }) catch "body file too large");
                continue;
            },
            else => {
                report(path, source, f.line, f.column, std.fmt.bufPrint(&msg, "cannot read body file {s}: {s}", .{ full, @errorName(err) }) catch "cannot read body file");
                ok = false;
                continue;
            },
        };
        gpa.free(contents);
    }
    return ok;
}

fn report(path: []const u8, source: []const u8, line: usize, column: usize, message: []const u8) void {
    reportKind("error", path, source, line, column, message);
}

/// Prints an error or warning in the compiler's format, with the source line
/// and a caret under the column.
fn reportKind(kind: []const u8, path: []const u8, source: []const u8, line: usize, column: usize, message: []const u8) void {
    std.debug.print("{s}:{d}:{d}: {s}: {s}\n", .{ path, line, column, kind, message });
    var it = std.mem.splitScalar(u8, source, '\n');
    var n: usize = 1;
    while (it.next()) |text| : (n += 1) {
        if (n == line) {
            std.debug.print("{s}\n", .{text});
            for (1..column) |c| {
                // Keep tabs so the caret lines up under them.
                std.debug.print("{c}", .{if (c - 1 < text.len and text[c - 1] == '\t') @as(u8, '\t') else ' '});
            }
            std.debug.print("^\n", .{});
            return;
        }
    }
}
