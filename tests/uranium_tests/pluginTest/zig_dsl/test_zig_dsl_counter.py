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

"""Counters declared in rules files, read back as Traffic Server statistics."""

import time

import pytest

from tools.uranium.services import ATS, ATSFactory, Curl, ServiceFactory

# Every request counts as seen; a private one is also denied, and respond()
# ends the remap rules, so its send_response count still runs.
RULES = """\
const ats = @import("ats");
const seen = ats.counter("plugin.zig_dsl_test.seen");
const denied = ats.counter("plugin.zig_dsl_test.denied");
const answered = ats.counter("plugin.zig_dsl_test.answered");

pub fn remap(req: ats.ClientRequest) void {
    seen.increment();
    if (req.path().startsWith("private/")) {
        denied.increment();
        req.respond(403, "denied", "text/plain");
    }
}

pub fn send_response() void {
    answered.increment();
}
"""

# A second rules file naming the same statistic adds to it.
SHARED_RULES = """\
const ats = @import("ats");
const seen = ats.counter("plugin.zig_dsl_test.seen");

pub fn remap() void {
    seen.increment();
}
"""


def wait_for_metrics(ats: ATS, expected: dict[str, int]) -> None:
    """Wait until each statistic has its expected value.

    :param ats: Running Traffic Server to query.
    :param expected: Statistic names and the values they should reach.
    """

    deadline = time.monotonic() + 10
    while True:
        result = ats.traffic_ctl("metric", "get", *expected)
        assert result.returncode == 0, result.output
        values = dict(line.split()[:2] for line in result.stdout.splitlines() if line.strip())
        actual = {name: int(values.get(name, -1)) for name in expected}
        if actual == expected:
            return
        assert time.monotonic() < deadline, f"expected {expected}, got {actual}"
        time.sleep(0.1)


def test_zig_dsl_counter(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """Verify counters count in every hook and share a statistic by name.

    :param ats_factory: Factory for the Traffic Server under test.
    :param services: Factory owning support services and their cleanup.
    :param curl: Transport-aware curl command runner.
    """

    origin = services.origin("origin")
    for host, path in [("counter.example.com", f"/public/{i}") for i in range(3)] + [("shared.example.com", "/")]:
        origin.add_response(
            {"headers": f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n", "body": ""},
            {"headers": "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", "body": ""},
        )
    ats = ats_factory.create("ts-counter", enable_cache=False)
    if not ats.plugin_exists("zig_dsl.so"):
        pytest.skip("zig_dsl.so is required")
    ats.write_config_file("counter.zig", RULES)
    ats.write_config_file("shared.zig", SHARED_RULES)
    ats.remap_config.add_line(
        f"map http://counter.example.com http://127.0.0.1:{origin.port} @plugin=zig_dsl.so @pparam=counter.zig"
    )
    ats.remap_config.add_line(f"map http://shared.example.com http://127.0.0.1:{origin.port} @plugin=zig_dsl.so @pparam=shared.zig")
    origin.start()
    ats.start()

    for path, status in [(f"/public/{i}", "200 OK") for i in range(3)] + [("/private/a", "403"), ("/private/b", "403")]:
        result = curl.get(ats, path=path, headers={"Host": "counter.example.com"}, options="--verbose")
        assert result.returncode == 0, result.output
        assert status in result.stderr, result.stderr
    result = curl.get(ats, headers={"Host": "shared.example.com"}, options="--verbose")
    assert result.returncode == 0, result.output

    wait_for_metrics(
        ats,
        {
            "plugin.zig_dsl_test.seen": 6,
            "plugin.zig_dsl_test.denied": 2,
            "plugin.zig_dsl_test.answered": 5,
        },
    )
