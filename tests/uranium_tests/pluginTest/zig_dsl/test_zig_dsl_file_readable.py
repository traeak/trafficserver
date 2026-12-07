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

"""ats.fileReadable: taking a server out of rotation with a file, unloaded."""

import time
from collections.abc import Callable

import pytest

from tools.uranium.services import ATS, ATSFactory, Curl

# Answered locally, so no origin is asked: 200 while the health file is
# there, 503 once it is gone, and a header while a drain file is there.
RULES = """\
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    if (ats.fileReadable("healthy")) {
        req.respond(200, "in rotation", "text/plain");
    } else {
        req.respond(503, "out of rotation", "text/plain");
    }
}

pub fn send_response(resp: ats.ClientResponse) void {
    if (ats.fileReadable("draining")) {
        resp.setHeader("X-Draining", "1");
    }
}
"""


def wait_for(ats: ATS, curl: Curl, holds: Callable[[str, str], bool]) -> None:
    """Send requests until one's answer satisfies a test.

    :param ats: Running Traffic Server to ask.
    :param curl: Transport-aware curl command runner.
    :param holds: Takes a response's body and curl's verbose output, which
        holds its status line and headers, and says whether it is the one
        expected.
    """

    deadline = time.monotonic() + 10
    while True:
        result = curl.get(ats, headers={"Host": "health.example"}, options="--verbose")
        assert result.returncode == 0, result.output
        if holds(result.stdout, result.stderr):
            return
        assert time.monotonic() < deadline, result.output
        time.sleep(0.1)


def test_zig_dsl_file_readable(ats_factory: ATSFactory, curl: Curl) -> None:
    """Verify the rules see files come and go without a reload.

    :param ats_factory: Factory for the Traffic Server under test.
    :param curl: Transport-aware curl command runner.
    """

    ats = ats_factory.create("ts-file-readable", enable_cache=False)
    if not ats.plugin_exists("zig_dsl.so"):
        pytest.skip("zig_dsl.so is required")
    ats.write_config_file("health.zig", RULES)
    ats.write_config_file("healthy", "")
    ats.remap_config.add_line("map http://health.example http://127.0.0.1:1 @plugin=zig_dsl.so @pparam=health.zig")
    ats.start()
    healthy = ats.config_directory / "healthy"
    draining = ats.config_directory / "draining"

    # Read when the rules load: in rotation, not draining.
    wait_for(ats, curl, lambda body, verbose: body == "in rotation" and "X-Draining" not in verbose)

    # Gone and added while the server runs: seen within the check's second.
    healthy.unlink()
    draining.write_text("")
    wait_for(ats, curl, lambda body, verbose: body == "out of rotation" and "< X-Draining: 1" in verbose)

    healthy.write_text("")
    draining.unlink()
    wait_for(ats, curl, lambda body, verbose: body == "in rotation" and "X-Draining" not in verbose)
