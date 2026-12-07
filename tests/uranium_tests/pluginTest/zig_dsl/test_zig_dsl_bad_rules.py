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

import time

import pytest

from tools.uranium.services import ATS, ATSFactory, Curl, OriginServer, ServiceFactory

from ...jsonrpc.config_reload_helpers import wait_for_reload

# Both good generations call a plugin and run a response hook, so a reload from
# one to the other releases the first generation's plugin instance and its
# continuation.
GOOD_RULES = """\
const ats = @import("ats");
const tag = ats.plugin("header_rewrite.so", .{"tag.conf"});

pub fn remap(req: ats.ClientRequest) void {
    tag.run();
}

pub fn send_response(resp: ats.ClientResponse) void {
    resp.setHeader("X-Rules", "good");
}
"""

# Good rules that call no plugin, so a reload to them releases the last
# instance of the plugin the other generations call.
PLAIN_RULES = """\
const ats = @import("ats");

pub fn send_response(resp: ats.ClientResponse) void {
    resp.setHeader("X-Rules", "good");
}
"""

# header_rewrite's TSRemapInit logs this each time its DSO is loaded.
HEADER_REWRITE_INIT = "Remap plugin is successfully initialized"

TAG_CONF = """\
set-header X-Called "tag"
"""

# header_rewrite configuration that runs zig_dsl on bad.zig again, so rules
# that call header_rewrite with it load themselves through another plugin.
CYCLE_CONF = """\
run-plugin zig_dsl.so "bad.zig"
"""

# A header name may not contain a space, so line 4 is rejected at load.
BAD_RULES = """\
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    req.setHeader("Bad Name", "v");
}
"""

BAD_RULES_MARKER = "bad.zig:4:5: header name may only contain token characters"

EXTRA_PPARAM_MARKER = "[zig_dsl] takes one @pparam, the rules file; found extra good2.zig"


def plugin_rules(path: str, args: str) -> str:
    """Rules whose line 2 declares one plugin, called at remap.

    :param path: The plugin's path as the rules file names it.
    :param args: The plugin's arguments, as the inside of a Zig tuple.
    """

    return f"""\
const ats = @import("ats");
const p = ats.plugin("{path}", .{{{args}}});

pub fn remap(req: ats.ClientRequest) void {{
    p.run();
}}
"""


def body_file_rules(path: str) -> str:
    """Rules whose line 3 answers with the body file at path, from column 31.

    :param path: The body file's path as the rules file names it.
    """

    return f"""\
const ats = @import("ats");
pub fn remap(req: ats.ClientRequest) void {{
    req.respond(403, ats.file("{path}"), "text/html");
}}
"""


# One byte over proxy.config.body_factory.response_max_size's default.
BIG_BODY = "x" * 8193


def oversized_rules() -> str:
    """Valid rules padded with comment lines to one byte over the 1 MiB limit."""

    rules = plugin_rules("header_rewrite.so", '"tag.conf"')
    line = "// " + "x" * 76 + "\n"
    rules += line * (((1 << 20) - len(rules)) // len(line))
    return rules + "/" * ((1 << 20) + 1 - len(rules))


# Rules files rejected at startup, each with the error the log must show.
STARTUP_REJECTIONS = [
    ("ts-bad-rules", BAD_RULES, BAD_RULES_MARKER),
    (
        "ts-missing-plugin",
        plugin_rules("no_such_plugin.so", ""),
        "bad.zig:2:7: cannot load plugin no_such_plugin.so: failed to find plugin",
    ),
    # A geolocation database that isn't there, or that a build without
    # libmaxminddb can't open.
    (
        "ts-missing-geo-db",
        'const ats = @import("ats");\nconst geo = ats.geoDb("no_such.mmdb");\n',
        "bad.zig:2:7: cannot open .*no_such.mmdb",
    ),
    # header_rewrite.so loads but rejects its missing configuration file.
    (
        "ts-plugin-rejects-config",
        plugin_rules("header_rewrite.so", '"no_such.conf"'),
        "bad.zig:2:7: cannot load plugin header_rewrite.so",
    ),
    ("ts-self-call", plugin_rules("zig_dsl.so", '"bad.zig"'), "bad.zig:2:7: a rules file cannot call zig_dsl.so itself"),
    (
        "ts-indirect-self-call",
        plugin_rules("header_rewrite.so", '"cycle.conf"'),
        "zig_dsl rules nest more than 4 deep through called plugins",
    ),
    ("ts-oversized", oversized_rules(), "bad.zig:1:1: rules file is larger than 1048576 bytes"),
    (
        "ts-read-request",
        'const ats = @import("ats");\npub fn read_request(req: ats.ClientRequest) void {\n    req.setHeader("X-A", "1");\n}\n',
        "bad.zig:2:8: read_request runs before remap, so a remap rule cannot use it; use remap",
    ),
    (
        "ts-unknown-strategy",
        'const ats = @import("ats");\npub fn remap(req: ats.ClientRequest) void {\n    req.setNextHopStrategy("nemo");\n}\n',
        "bad.zig:3:28: no next-hop strategy named nemo in strategies.yaml",
    ),
    ("ts-missing-body-file", body_file_rules("missing.html"), "bad.zig:3:31: cannot read body file .*/missing.html"),
    (
        "ts-oversized-body-file",
        body_file_rules("big.html"),
        "bad.zig:3:31: body file .*/big.html is larger than proxy.config.body_factory.response_max_size, 8192 bytes",
    ),
]


def require_plugin(*, _ats: ATS) -> None:
    """Skip when the plugin under test, or the plugin its rules call, is not installed.

    :param _ats: Test-local ats configured by the test.
    """

    if not _ats.plugin_exists("zig_dsl.so") or not _ats.plugin_exists("header_rewrite.so"):
        pytest.skip("zig_dsl.so and header_rewrite.so are required")


def configure_origin(services: ServiceFactory) -> OriginServer:
    """Create the origin used before and after the rejected reload.

    :param services: Factory owning support services and their cleanup.
    """

    origin = services.origin("origin")
    origin.add_response(
        {"headers": "GET / HTTP/1.1\r\nHost: reload.example.com\r\n\r\n", "body": ""},
        {"headers": "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", "body": ""},
    )
    return origin


def verify_startup_rejection(*, _ats_factory: ATSFactory, name: str, rules: str, marker: str) -> None:
    """Confirm a rules file that cannot load stops startup, logging where and why.

    :param _ats_factory: Test-local ats factory configured by the test.
    :param name: Unique name for this Traffic Server instance.
    :param rules: The rules file's contents.
    :param marker: Regular expression the startup failure must log.
    """

    ats = _ats_factory.create(name, enable_cache=False)
    require_plugin(_ats=ats)
    ats.write_config_file("bad.zig", rules)
    ats.write_config_file("cycle.conf", CYCLE_CONF)
    ats.write_config_file("big.html", BIG_BODY)
    ats.remap_config.add_line("map http://startup.example.com/ http://127.0.0.1/ @plugin=zig_dsl.so @pparam=bad.zig")
    ats.expect_start_failure(marker)
    ats.start()
    assert "Traffic Server is fully initialized" not in ats.traffic_out.read_text(errors="replace")


def configure_reload_ats(*, _ats_factory: ATSFactory, _origin: OriginServer) -> ATS:
    """Configure a live server whose rules load, to reload with bad rules later.

    :param _ats_factory: Test-local ats factory configured by the test.
    :param _origin: Test-local origin configured by the test.
    """

    # The rejected reload logs an ERROR, which is the point of the test.
    ats = _ats_factory.create("ts-reload", enable_cache=False, disable_log_checks=True)
    ats.records.update({"proxy.config.diags.debug.enabled": 1, "proxy.config.diags.debug.tags": "zig_dsl|header_rewrite"})
    ats.write_config_file("good.zig", GOOD_RULES)
    ats.write_config_file("good2.zig", GOOD_RULES)
    ats.write_config_file("plain.zig", PLAIN_RULES)
    ats.write_config_file("tag.conf", TAG_CONF)
    ats.write_config_file("bad.zig", BAD_RULES)
    ats.remap_config.add_line(f"map http://reload.example.com http://127.0.0.1:{_origin.port} @plugin=zig_dsl.so @pparam=good.zig")
    return ats


def request(*, _ats: ATS, _curl: Curl) -> None:
    """Verify the active remap generation still serves traffic.

    :param _ats: Test-local ats configured by the test.
    :param _curl: Test-local curl configured by the test.
    """

    result = _curl.get(_ats, headers={"Host": "reload.example.com"}, options="--verbose")
    assert result.returncode == 0, result.output
    assert "200 OK" in result.stderr
    assert "X-Rules: good" in result.stderr, result.stderr


def reload(*, _ats: ATS, _origin: OriginServer, rules: str, token: str) -> str:
    """Point the rule at a rules file, reload, and return the reload's final status, such as "success" or "fail".

    :param _ats: Test-local ats configured by the test.
    :param _origin: Test-local origin configured by the test.
    :param rules: Rules file name in the configuration directory.
    :param token: Reload token, unique per reload.
    """

    _ats.remap_config.path.write_text(
        f"map http://reload.example.com http://127.0.0.1:{_origin.port} @plugin=zig_dsl.so @pparam={rules}\n"
    )
    result = _ats.traffic_ctl("config", "reload", "--token", token)
    assert result.returncode == 0, result.output
    return wait_for_reload(_ats, token)


@pytest.mark.parametrize(("name", "rules", "marker"), STARTUP_REJECTIONS, ids=[case[0] for case in STARTUP_REJECTIONS])
def test_zig_dsl_bad_rules_at_startup(ats_factory: ATSFactory, name: str, rules: str, marker: str) -> None:
    """A rules file that cannot load stops startup, and the log says where and why.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param name: Unique name for this Traffic Server instance.
    :param rules: The rules file's contents.
    :param marker: Regular expression the startup failure must log.
    """

    verify_startup_rejection(_ats_factory=ats_factory, name=name, rules=rules, marker=marker)


def test_zig_dsl_bad_rules(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """Rules that cannot load are rejected on reload; reloads between good rules release called plugins.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    :param curl: Transport-aware curl command runner.
    """

    _origin = configure_origin(services)
    _ats = configure_reload_ats(_ats_factory=ats_factory, _origin=_origin)
    require_plugin(_ats=_ats)

    _origin.start()
    _ats.start()
    request(_ats=_ats, _curl=curl)
    assert reload(_ats=_ats, _origin=_origin, rules="good2.zig", token="zig-dsl-good") == "success"
    request(_ats=_ats, _curl=curl)
    # The old generation is freed once no transaction uses it, which releases its called plugin.
    wait_for_log(_ats=_ats, text="releasing called plugin instance", what="the replaced rules' plugin instance was not released")
    # Releasing the plugin's last instance unloads it, so calling it again
    # loads it afresh and runs its TSRemapInit, which its TSRemapDone undid.
    assert reload(_ats=_ats, _origin=_origin, rules="plain.zig", token="zig-dsl-plain") == "success"
    request(_ats=_ats, _curl=curl)
    wait_for_log(_ats=_ats, text="releasing called plugin instance", what="the plugin's last instance was not released", count=2)
    assert reload(_ats=_ats, _origin=_origin, rules="good.zig", token="zig-dsl-good-again") == "success"
    request(_ats=_ats, _curl=curl)
    wait_for_log(
        _ats=_ats,
        text=HEADER_REWRITE_INIT,
        what="the plugin was not initialized again after its last instance was released",
        count=2,
    )
    # A second rules file on one rule would otherwise be ignored without a word.
    assert reload(_ats=_ats, _origin=_origin, rules="good.zig @pparam=good2.zig", token="zig-dsl-extra") == "fail"
    request(_ats=_ats, _curl=curl)
    wait_for_diags(_ats=_ats, text=EXTRA_PPARAM_MARKER, what="The rejected reload did not log the extra @pparam")
    assert reload(_ats=_ats, _origin=_origin, rules="bad.zig", token="zig-dsl-bad") == "fail"
    request(_ats=_ats, _curl=curl)
    wait_for_diags(_ats=_ats, text=BAD_RULES_MARKER, what="The rejected reload did not log the rules file error")


def wait_for_diags(*, _ats: ATS, text: str, what: str) -> None:
    """Wait for text to appear in diags.log.

    :param _ats: Test-local ats configured by the test.
    :param text: Text that must appear.
    :param what: What failed, for the assertion message.
    """

    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if text in _ats.diags_log.read_text(errors="replace"):
            return
        time.sleep(0.1)
    raise AssertionError(what)


def wait_for_log(*, _ats: ATS, text: str, what: str, count: int = 1) -> None:
    """Wait for text to appear in traffic.out at least count times.

    :param _ats: Test-local ats configured by the test.
    :param text: Text that must appear.
    :param what: What failed, for the assertion message.
    :param count: How many times text must appear.
    """

    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if _ats.traffic_out.read_text(errors="replace").count(text) >= count:
            return
        time.sleep(0.1)
    raise AssertionError(what)
