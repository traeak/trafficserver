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

"""ats.setHttpCntl(.logging, false) keeps a transaction out of the access log."""

import pytest

from tools.uranium.services import ATSFactory, Curl, ServiceFactory
from tools.uranium.services.service_utils import wait_for_file_lines

RULES = """\
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    if (req.path().startsWith("quiet/")) {
        ats.setHttpCntl(.logging, false);
    }
}
"""

# The quiet request between two logged ones: once the last is logged, the
# quiet one would have been too.
PATHS = ["/loud/a", "/quiet/b", "/loud/c"]


def test_zig_dsl_http_cntl_logging(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """Verify a transaction whose logging the rules turn off isn't logged.

    :param ats_factory: Factory for the Traffic Server under test.
    :param services: Factory owning support services and their cleanup.
    :param curl: Transport-aware curl command runner.
    """

    origin = services.origin("origin")
    for path in PATHS:
        origin.add_response(
            {"headers": f"GET {path} HTTP/1.1\r\nHost: log.example.com\r\n\r\n", "body": ""},
            {"headers": "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "body": ""},
        )
    ats = ats_factory.create("ts-http-cntl-logging", enable_cache=False)
    if not ats.plugin_exists("zig_dsl.so"):
        pytest.skip("zig_dsl.so is required")
    ats.write_config_file("logging.zig", RULES)
    ats.set_logging_yaml(
        {
            "logging": {
                "formats": [{"name": "paths", "format": "path=%<cqup>"}],
                "logs": [{"filename": "paths", "format": "paths"}],
            }
        }
    )
    ats.remap_config.add_line(f"map http://log.example.com http://127.0.0.1:{origin.port} @plugin=zig_dsl.so @pparam=logging.zig")
    origin.start()
    ats.start()

    for path in PATHS:
        result = curl.run_for(
            ats, f"--silent --show-error --fail --header 'Host: log.example.com' 'http://127.0.0.1:{ats.http_port}{path}'"
        )
        assert result.returncode == 0, result.output

    log = wait_for_file_lines(ats.log_directory / "paths.log", r"^path=loud/c$", 1)
    assert log.splitlines() == ["path=loud/a", "path=loud/c"], log
