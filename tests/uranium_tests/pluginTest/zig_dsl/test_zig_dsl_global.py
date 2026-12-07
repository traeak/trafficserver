#  Licensed to the Apache Software Foundation (ASF) under one
#  or more contributor license agreements.  See the NOTICE file
#  distributed with this work for additional information
#  regarding copyright ownership.  The ASF licenses this file
#  to you under the Apache License, Version 2.0 (the
#  "License"); you may not use this file except in compliance
#  with the License.  You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.

"""Verify how zig_dsl rules in plugin.config load, and that they outlive remap reloads."""

import socket

import pytest

from tools.uranium.services import ATS, ATSFactory

from ...jsonrpc.config_reload_helpers import wait_for_reload

HOOK_RULES = """\
const ats = @import("ats");

pub fn read_request(req: ats.ClientRequest) void {
    req.setHeader("X-A", "1");
}
"""

# What plugin.config's line names after zig_dsl.so, the contents of bad.zig,
# and the error the log must show.
STARTUP_REJECTIONS = [
    ("ts-global-no-file", "", HOOK_RULES, "missing rules file in plugin.config"),
    ("ts-global-missing-file", "nowhere.zig", HOOK_RULES, "cannot open rules file .*/nowhere.zig"),
    ("ts-global-extra-file", "bad.zig other.zig", HOOK_RULES, "takes one rules file in plugin.config; found extra other.zig"),
    (
        "ts-global-bad-rules",
        "bad.zig",
        'const ats = @import("ats");\npub fn read_request(req: ats.ClientRequest) void {\n    req.setHeader("Bad Name", "v");\n}\n',
        "bad.zig:3:5: header name may only contain token characters",
    ),
    (
        "ts-global-remap",
        "bad.zig",
        'const ats = @import("ats");\npub fn remap(req: ats.ClientRequest) void {\n    req.setHeader("X-A", "1");\n}\n',
        "bad.zig:2:8: remap runs for a remap rule, so rules in plugin.config cannot use it; use read_request",
    ),
    (
        "ts-global-plugin",
        "bad.zig",
        'const ats = @import("ats");\nconst p = ats.plugin("header_rewrite.so", .{"a.conf"});\n',
        "bad.zig:2:7: only a remap rule's rules can call plugins",
    ),
]

# Both files match patterns, whose per-thread state the plugin frees when the
# last remap rule using its copy of the plugin goes.
GLOBAL_RULES = """\
const ats = @import("ats");
pub const on_error = .fail_closed;

pub fn read_request(req: ats.ClientRequest) void {
    if (req.header("X-Port").exists()) {
        req.setPort(8081);
    }
    if (req.path().eql("empty")) {
        req.respond(404, "", "text/plain");
    }
}

pub fn send_response(resp: ats.ClientResponse, req: ats.ClientRequest) void {
    if (req.path().matches("^r[0-9]+$")) {
        resp.setHeader("X-Global", "matched");
    } else {
        resp.setHeader("X-Global", .{ "path=", req.path() });
    }
}
"""

REMAP_RULES = """\
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    if (req.path().matches("^r[0-9]+$")) {
        req.respond(403, "remap\\n", "text/plain");
    }
}
"""


def exchange(*, _ats: ATS, request: bytes) -> str:
    """Send bytes on a new connection and return everything that comes back.

    :param _ats: Test-local ats configured by the test.
    :param request: The bytes to send, which need not be a valid request.
    """

    with socket.create_connection(("127.0.0.1", _ats.http_port), timeout=10) as connection:
        connection.sendall(request)
        response = b""
        while data := connection.recv(4096):
            response += data
    return response.decode(errors="replace")


def get(*, _ats: ATS, host: str) -> str:
    """Request /r1 from host and return the response.

    :param _ats: Test-local ats configured by the test.
    :param host: The Host header's value.
    """

    return exchange(_ats=_ats, request=f"GET /r1 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())


@pytest.mark.parametrize(("name", "args", "rules", "marker"), STARTUP_REJECTIONS, ids=[case[0] for case in STARTUP_REJECTIONS])
def test_zig_dsl_global_rejected_at_startup(ats_factory: ATSFactory, name: str, args: str, rules: str, marker: str) -> None:
    """Traffic Server doesn't start without plugin.config's rules, and the log says why.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param name: Unique name for this Traffic Server instance.
    :param args: What follows zig_dsl.so in plugin.config.
    :param rules: The contents of bad.zig.
    :param marker: Regular expression the startup failure must log.
    """

    ats = ats_factory.create(name, enable_cache=False)
    if not ats.plugin_exists("zig_dsl.so"):
        pytest.skip("zig_dsl.so is required")
    ats.write_config_file("bad.zig", rules)
    ats.plugin_config.add_line(f"zig_dsl.so {args}".rstrip())
    ats.expect_start_failure(marker)
    ats.start()
    assert "Traffic Server is fully initialized" not in ats.traffic_out.read_text(errors="replace")


@pytest.mark.parametrize("reload_mode", [0, 1], ids=["shared-copy", "own-copy"])
def test_zig_dsl_global_with_remap_reloads(ats_factory: ATSFactory, reload_mode: int) -> None:
    """plugin.config's rules answer bad requests, and keep running when remap rules using the plugin go.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param reload_mode: proxy.config.plugin.dynamic_reload_mode; with 0, remap rules share the copy of the plugin that
        plugin.config loaded.
    """

    ats = ats_factory.create(f"ts-global-{reload_mode}", enable_cache=False)
    if not ats.plugin_exists("zig_dsl.so"):
        pytest.skip("zig_dsl.so is required")
    ats.records.update({"proxy.config.plugin.dynamic_reload_mode": reload_mode})
    ats.write_config_file("global.zig", GLOBAL_RULES)
    ats.write_config_file("remap.zig", REMAP_RULES)
    ats.plugin_config.add_line("zig_dsl.so global.zig")
    with_plugin = "map http://a.example/ http://127.0.0.1:1/ @plugin=zig_dsl.so @pparam=remap.zig\n"
    ats.remap_config.add_line(with_plugin.rstrip())
    ats.start()

    for request in (b"GET /r1 HTTP/1.1\r\nConnection: close\r\n\r\n", b"\x01\x02 nonsense\r\n\r\n"):
        response = exchange(_ats=ats, request=request)
        assert response.split(" ", 2)[1] == "400", response
        assert "X-Global: " in response, response

    # Before remap, core has no page of its own to send for an empty body.
    response = exchange(_ats=ats, request=b"GET /empty HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n")
    assert response.startswith("HTTP/1.1 404"), response
    assert response.endswith("\r\n\r\n"), response

    # setPort puts the Host header's host in the URL, so a host setHost would
    # refuse fails the rules, and one it takes goes on to find no remap rule.
    for host, status in (("a%2eexample", "500"), ("a.example", "404")):
        request = f"GET /r1 HTTP/1.1\r\nHost: {host}\r\nX-Port: 1\r\nConnection: close\r\n\r\n".encode()
        response = exchange(_ats=ats, request=request)
        assert response.split(" ", 2)[1] == status, response

    # The third configuration loads the plugin again after its last remap rule went.
    for generation, remap in enumerate((with_plugin, "map http://b.example/ http://127.0.0.1:1/\n", with_plugin)):
        if generation != 0:
            ats.remap_config.path.write_text(remap)
            token = f"zig-dsl-global-{generation}"
            result = ats.traffic_ctl("config", "reload", "--token", token)
            assert result.returncode == 0, result.output
            assert wait_for_reload(ats, token) == "success"
        for _ in range(20):
            response = get(_ats=ats, host="a.example")
            assert "X-Global: matched" in response, response
            assert response.startswith("HTTP/1.1 403" if remap == with_plugin else "HTTP/1.1 404"), response
