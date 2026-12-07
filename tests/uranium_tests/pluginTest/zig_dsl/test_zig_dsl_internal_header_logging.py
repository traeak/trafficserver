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

"""An internal @ header a rule sets can be written to the access log."""

import pytest

from tools.uranium.services import ATSFactory, Curl, ServiceFactory
from tools.uranium.services.service_utils import wait_for_file_lines

RULES = """\
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    req.setHeader("@Tag", .{ "tag-", req.path() });
}
"""


def test_zig_dsl_internal_header_logging(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """Verify a log format reads the @ header a rule set.

    :param ats_factory: Factory for the Traffic Server under test.
    :param services: Factory owning support services and their cleanup.
    :param curl: Transport-aware curl command runner.
    """

    origin = services.origin("origin")
    origin.add_response(
        {"headers": "GET /a HTTP/1.1\r\nHost: log.example.com\r\n\r\n", "body": ""},
        {"headers": "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "body": ""},
    )
    ats = ats_factory.create("ts-internal-header-logging", enable_cache=False)
    if not ats.plugin_exists("zig_dsl.so"):
        pytest.skip("zig_dsl.so is required")
    ats.write_config_file("internal.zig", RULES)
    ats.set_logging_yaml(
        {
            "logging": {
                "formats": [{"name": "tags", "format": "tag=%<{@Tag}cqh>"}],
                "logs": [{"filename": "tags", "format": "tags"}],
            }
        }
    )
    ats.remap_config.add_line(f"map http://log.example.com http://127.0.0.1:{origin.port} @plugin=zig_dsl.so @pparam=internal.zig")
    origin.start()
    ats.start()

    result = curl.run_for(
        ats, f"--silent --show-error --fail --header 'Host: log.example.com' 'http://127.0.0.1:{ats.http_port}/a'"
    )
    assert result.returncode == 0, result.output

    log = wait_for_file_lines(ats.log_directory / "tags.log", r"^tag=", 1)
    assert log.splitlines() == ["tag=tag-a"], log
