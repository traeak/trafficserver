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

"""ats.now() in values, against the real clock, Python's HTTP dates and header_rewrite's %{NOW}."""

import email.utils
import math
import time

import pytest

from tools.uranium.services import ATSFactory, Curl

# The parts and the epoch all come from one instant, so the parts can be
# checked exactly against the epoch beside them.
RULES = """\
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    req.respond(200, "now", "text/plain");
}

pub fn send_response(resp: ats.ClientResponse) void {
    resp.setHeader("X-Zig-Epoch", ats.now().epoch());
    resp.setHeader("X-Zig-Date", ats.now().httpDate());
    resp.setHeader("X-Zig-Parts", .{ ats.now().year(), " ", ats.now().month(), " ", ats.now().day(), " ", ats.now().hour(), " ", ats.now().minute(), " ", ats.now().weekday(), " ", ats.now().yearDay() });
    if (ats.now().epoch().gt(1700000000)) {
        resp.setHeader("X-Zig-After-2023", "1");
    }
}
"""

# header_rewrite reads the clock again for each %{NOW}, so only its day-level
# parts are compared, which change only at midnight UTC.
HEADER_REWRITE = """\
cond %{SEND_RESPONSE_HDR_HOOK}
    set-header X-HR-Epoch %{NOW}
    set-header X-HR-Day "%{NOW:YEAR} %{NOW:MONTH} %{NOW:DAY} %{NOW:WEEKDAY} %{NOW:YEARDAY}"
"""


def header(verbose: str, name: str) -> str:
    """Return a response header's value from curl's verbose output.

    :param verbose: curl's --verbose output, which holds the response head.
    :param name: The header's name, as the rules write it.
    """

    prefix = f"< {name}: "
    for line in verbose.splitlines():
        if line.startswith(prefix):
            return line[len(prefix) :].strip()
    raise AssertionError(f"no {name} in:\n{verbose}")


def test_zig_dsl_now_values(ats_factory: ATSFactory, curl: Curl) -> None:
    """Verify ats.now()'s parts, epoch() and httpDate() as values match the clock and header_rewrite.

    :param ats_factory: Factory for the Traffic Server under test.
    :param curl: Transport-aware curl command runner.
    """

    ats = ats_factory.create("ts-now-values", enable_cache=False)
    if not ats.plugin_exists("zig_dsl.so"):
        pytest.skip("zig_dsl.so is required")
    ats.write_config_file("now.zig", RULES)
    ats.write_config_file("now_hrw.conf", HEADER_REWRITE)
    # header_rewrite first: zig_dsl answers in remap, which ends the chain.
    ats.remap_config.add_line(
        "map http://now.example http://127.0.0.1:1 "
        "@plugin=header_rewrite.so @pparam=--timezone=GMT @pparam=now_hrw.conf "
        "@plugin=zig_dsl.so @pparam=now.zig"
    )
    ats.start()

    before = math.floor(time.time())
    result = curl.get(ats, headers={"Host": "now.example"}, options="--verbose")
    after = math.ceil(time.time())
    assert result.returncode == 0, result.output
    assert result.stdout == "now", result.output
    verbose = result.stderr

    epoch = int(header(verbose, "X-Zig-Epoch"))
    assert before <= epoch <= after, verbose
    assert header(verbose, "X-Zig-After-2023") == "1"

    # Months and days of the year count from 1 in zig_dsl; Python's weekday
    # counts from Monday, zig_dsl's and header_rewrite's from Sunday.
    t = time.gmtime(epoch)
    sunday_weekday = (t.tm_wday + 1) % 7
    want = f"{t.tm_year} {t.tm_mon} {t.tm_mday} {t.tm_hour} {t.tm_min} {sunday_weekday} {t.tm_yday}"
    assert header(verbose, "X-Zig-Parts") == want
    # RFC 9110's IMF-fixdate, as Python writes it for the same second.
    assert header(verbose, "X-Zig-Date") == email.utils.formatdate(epoch, usegmt=True)

    hr_epoch = int(header(verbose, "X-HR-Epoch"))
    assert abs(hr_epoch - epoch) <= 2, verbose
    hr = time.gmtime(hr_epoch)
    hr_want = f"{hr.tm_year} {hr.tm_mon - 1} {hr.tm_mday} {(hr.tm_wday + 1) % 7} {hr.tm_yday - 1}"
    assert header(verbose, "X-HR-Day") == hr_want, verbose
