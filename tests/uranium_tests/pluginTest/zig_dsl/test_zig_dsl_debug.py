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

"""ats.setDebug turns on core's debug output for one transaction."""

import re

import pytest

from tools.uranium.services import ATSFactory, Curl, ServiceFactory
from tools.uranium.services.service_utils import wait_for_file_lines

RULES = """\
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    if (req.path().startsWith("debug/")) {
        ats.setDebug();
    }
}
"""

# A plain request on each side of the flagged one: neither may log.
PATHS = ["/plain", "/debug/a", "/plain/again"]

# Core's state machine prefixes its debug messages with the transaction's id.
SM_LINE = r"\((http\w*)\) \[(\d+)\]"


def test_zig_dsl_debug(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """Verify only the transaction setDebug flags logs core's debug messages.

    :param ats_factory: Factory for the Traffic Server under test.
    :param services: Factory owning support services and their cleanup.
    :param curl: Transport-aware curl command runner.
    """

    origin = services.origin("origin")
    for path in PATHS:
        origin.add_response(
            {"headers": f"GET {path} HTTP/1.1\r\nHost: debug.example.com\r\n\r\n", "body": ""},
            {"headers": "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "body": ""},
        )
    ats = ats_factory.create("ts-debug", enable_cache=False)
    if not ats.plugin_exists("zig_dsl.so"):
        pytest.skip("zig_dsl.so is required")
    ats.write_config_file("debug.zig", RULES)
    # Debugging is on, but no tag matches: only a flagged transaction logs.
    ats.records.update({"proxy.config.diags.debug.enabled": 1, "proxy.config.diags.debug.tags": "zig_dsl_no_such_tag"})
    ats.remap_config.add_line(f"map http://debug.example.com http://127.0.0.1:{origin.port} @plugin=zig_dsl.so @pparam=debug.zig")
    origin.start()
    ats.start()

    for path in PATHS:
        result = curl.run_for(
            ats, f"--silent --show-error --fail --header 'Host: debug.example.com' 'http://127.0.0.1:{ats.http_port}{path}'"
        )
        assert result.returncode == 0, result.output

    log = wait_for_file_lines(ats.traffic_out, r"\(http\) \[\d+\] State Transition", 1)
    # Core numbers transactions from 0 as they arrive, and the requests run
    # one after another, so the flagged one is 1.
    ids = {m.group(2) for m in re.finditer(SM_LINE, log)}
    assert ids == {"1"}, f"debug messages from transactions {sorted(ids)}"
