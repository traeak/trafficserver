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


import shlex

import pytest

from tools.uranium.services import ATS, ATSFactory, Curl, DNSServer, OriginServer, ServiceFactory

# Each origin answers with its own name, so a response tells which next hop
# served it: nh0 and nh1 through their strategies, nh2 through parent.config.
ORIGINS = ("nh0", "nh1", "nh2")

# The client picks a strategy with X-Strategy; "clear" falls back to
# parent.config, and no header leaves the remap rule's own strategy.
RULES = """\
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    if (req.header("X-Strategy").eql("nh0")) {
        req.setNextHopStrategy("nh0");
    } else if (req.header("X-Strategy").eql("nh1")) {
        req.setNextHopStrategy("nh1");
    } else if (req.header("X-Strategy").eql("clear")) {
        req.setNextHopStrategy(null);
    }
}
"""


def configure_dns(services: ServiceFactory) -> DNSServer:
    """Resolve every next hop's name to this host.

    :param services: Factory owning support services and their cleanup.
    """

    dns = services.dns("dns")
    dns.add_records({name: ["127.0.0.1"] for name in ORIGINS})
    return dns


def configure_origins(services: ServiceFactory) -> dict[str, OriginServer]:
    """Create one origin per next hop, each naming itself in its body.

    :param services: Factory owning support services and their cleanup.
    """

    origins = {}
    for name in ORIGINS:
        origin = services.origin(name)
        origin.add_response(
            {"headers": "GET /path HTTP/1.1\r\nHost: origin\r\n\r\n"},
            {"headers": "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", "body": name},
        )
        origins[name] = origin
    return origins


def strategies_config(*, _origins: dict[str, OriginServer]) -> str:
    """Render a one-host strategy for nh0 and for nh1.

    :param _origins: Test-local origins configured by the test.
    """

    lines = ["groups:"]
    for name in ("nh0", "nh1"):
        lines += [
            f"  - &{name}",
            f"    - host: {name}",
            "      protocol:",
            "        - scheme: http",
            f"          port: {_origins[name].port}",
            "      weight: 1.0",
        ]
    lines.append("strategies:")
    for name in ("nh0", "nh1"):
        lines += [
            f"  - strategy: {name}",
            "    policy: consistent_hash",
            "    hash_key: path",
            "    go_direct: false",
            "    parent_is_proxy: false",
            "    ignore_self_detect: true",
            "    groups:",
            f"      - *{name}",
            "    scheme: http",
        ]
    return "\n".join(lines) + "\n"


def configure_ats(ats_factory: ATSFactory, *, _dns: DNSServer, _origins: dict[str, OriginServer]) -> ATS:
    """Configure two remap rules, with and without a strategy of their own, and the parent.config fallback.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param _dns: Test-local dns configured by the test.
    :param _origins: Test-local origins configured by the test.
    """

    ats = ats_factory.create("ts", enable_cache=False)
    if not ats.plugin_exists("zig_dsl.so"):
        pytest.skip("zig_dsl.so is required")
    ats.records.update(
        {
            "proxy.config.dns.nameservers": f"127.0.0.1:{_dns.port}",
            "proxy.config.dns.resolv_conf": "NULL",
            "proxy.config.http.uncacheable_requests_bypass_parent": 0,
            "proxy.config.http.no_dns_just_forward_to_parent": 1,
            "proxy.config.http.parent_proxy.mark_down_hostdb": 0,
            "proxy.config.http.parent_proxy.self_detect": 0,
        }
    )
    ats.write_config_file("strategy.zig", RULES)
    ats.write_config_file("strategies.yaml", strategies_config(_origins=_origins))
    ats.parent_config.add_line(
        f'dest_domain=. parent="nh2:{_origins["nh2"].port}" round_robin=false go_direct=false parent_is_proxy=false'
    )
    ats.remap_config.add_lines(
        [
            "map http://plain.example http://origin @plugin=zig_dsl.so @pparam=strategy.zig",
            "map http://nh0.example http://origin @strategy=nh0 @plugin=zig_dsl.so @pparam=strategy.zig",
        ]
    )
    return ats


def request(host: str, strategy: str | None, expected: str, *, _ats: ATS, _curl: Curl) -> None:
    """Send one request and check which next hop answered it.

    :param host: The remap rule's host.
    :param strategy: The X-Strategy header's value, or None to send none.
    :param expected: The origin that must answer.
    :param _ats: Test-local ats configured by the test.
    :param _curl: Test-local curl configured by the test.
    """

    arguments = ["--silent", "--show-error", "--proxy", f"http://127.0.0.1:{_ats.http_port}"]
    if strategy is not None:
        arguments += ["--header", f"X-Strategy: {strategy}"]
    arguments.append(f"http://{host}/path")
    result = _curl.run_for(_ats, shlex.join(arguments))
    assert result.returncode == 0, result.output
    assert result.stdout == expected, f"{host} with X-Strategy {strategy}: {result.output}"


def test_zig_dsl_strategy(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """setNextHopStrategy picks a strategy for the transaction, and null falls back to parent.config.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    :param curl: Transport-aware curl command runner.
    """

    _dns = configure_dns(services)
    _origins = configure_origins(services)
    _ats = configure_ats(ats_factory, _dns=_dns, _origins=_origins)

    _dns.start()
    for origin in _origins.values():
        origin.start()
    _ats.start()
    for host, strategy, expected in (
        ("plain.example", None, "nh2"),
        ("plain.example", "nh0", "nh0"),
        ("plain.example", "nh1", "nh1"),
        ("plain.example", "clear", "nh2"),
        ("nh0.example", None, "nh0"),
        ("nh0.example", "nh1", "nh1"),
        ("nh0.example", "clear", "nh2"),
    ):
        request(host, strategy, expected, _ats=_ats, _curl=curl)
