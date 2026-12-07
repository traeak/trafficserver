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

"""Values for string settings that core parses, which the rules loader can't check."""

import re
import time

import pytest

from tools.uranium.services import ATSFactory, Curl, ServiceFactory

# Each value is one core cannot parse. Core logs an error per value and keeps
# going, so even rules that fail closed still answer the request.
RULES = """\
const ats = @import("ats");

pub const on_error = .fail_closed;

pub fn remap() void {
    ats.setConfig("proxy.config.http.negative_caching_list", "x y 99999");
    ats.setConfig("proxy.config.http.insert_forwarded", "nonsense");
    ats.setConfig("proxy.config.hostdb.ip_resolve", "nonsense");
    ats.setConfig("proxy.config.http.server_session_sharing.match", "nonsense");
    ats.setConfig("proxy.config.http.cache.targeted_cache_control_headers", ",,,");
}
"""

# The errors core logs for RULES, which show the values reached its parsers.
EXPECTED_ERRORS = [
    r"ERROR: Invalid status code 'x': not a number",
    r"ERROR: Invalid status code '99999': out of range",
    r'ERROR: HTTP "Forwarded" configuration: "nonsense" is a bad option',
]


def test_zig_dsl_unparsed_settings(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """Verify setting values core cannot parse are logged and leave the transaction running.

    :param ats_factory: Factory for the Traffic Server under test.
    :param services: Factory owning support services and their cleanup.
    :param curl: Transport-aware curl command runner.
    """

    origin = services.origin("origin")
    origin.add_response(
        {"headers": "GET / HTTP/1.1\r\nHost: unparsed.example.com\r\n\r\n", "body": ""},
        {"headers": "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", "body": ""},
    )
    ats = ats_factory.create("ts-unparsed", enable_cache=False)
    if not ats.plugin_exists("zig_dsl.so"):
        pytest.skip("zig_dsl.so is required")
    # Core's own wording for the other values may change; any error naming
    # one of the values is expected.
    ats.allow_errors(r"ERROR: .*(Invalid status code|\"Forwarded\" configuration|nonsense)")
    ats.write_config_file("unparsed.zig", RULES)
    ats.remap_config.add_line(
        f"map http://unparsed.example.com http://127.0.0.1:{origin.port} @plugin=zig_dsl.so @pparam=unparsed.zig"
    )
    origin.start()
    ats.start()

    result = curl.get(ats, headers={"Host": "unparsed.example.com"}, options="--verbose")
    assert result.returncode == 0, result.output
    assert "200 OK" in result.stderr, result.stderr
    deadline = time.monotonic() + 5
    missing = EXPECTED_ERRORS
    while missing and time.monotonic() < deadline:
        log = ats.diags_log.read_text(errors="replace")
        missing = [e for e in EXPECTED_ERRORS if not re.search(e, log)]
        time.sleep(0.1)
    assert not missing, f"core did not log {missing}"
