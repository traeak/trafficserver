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

"""Rules that header_rewrite and zig_dsl write alike, and the requests they answer differently."""

import http.server
import socket
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field

import pytest

from tools.uranium.services import ATS, ATSFactory, Curl

RULES = """\
const ats = @import("ats");
%s
pub fn remap(req: ats.ClientRequest) void {
%s
}
"""

Headers = list[tuple[str, str]]

# The headers the rules set and the origin sends back.
MARKERS = ("X-Seen", "X-After")


@dataclass
class Seen:
    """What a client saw: the status, and the marker headers the origin echoed, by name."""

    status: int
    markers: dict[str, str] = field(default_factory=dict)


@dataclass
class Request:
    """One request, sent to both plugins, and what each answered.

    target is its path and query, headers are its extra header lines, sent
    one per line as written, so a name can repeat.
    """

    target: str
    headers: Headers
    header_rewrite: Seen
    zig_dsl: Seen


@dataclass
class Case:
    """A header_rewrite configuration, the zig_dsl rules that stand for it, and requests.

    The first request is a control that both answer alike, so a rule that
    failed to load can't pass for a difference. declarations go before
    zig_dsl's remap function.
    """

    name: str
    header_rewrite: str
    zig_dsl: str
    requests: list[Request]
    declarations: str = ""


LONG = "a" * 5000 + "b"

CASES = [
    Case(
        "duplicate-value",
        "set-header X-Seen %{CLIENT-HEADER:X-In}\n",
        '    req.setHeader("X-Seen", req.header("X-In"));',
        [
            Request("/", [("X-In", "a")], Seen(200, {"X-Seen": "a"}), Seen(200, {"X-Seen": "a"})),
            # header_rewrite joins the fields with a comma; zig_dsl reads the first.
            Request("/", [("X-In", "a"), ("X-In", "b")], Seen(200, {"X-Seen": "a,b"}), Seen(200, {"X-Seen": "a"})),
        ],
    ),
    Case(
        "duplicate-test",
        'cond %{CLIENT-HEADER:X-In} ="a"\nset-header X-Seen yes\n',
        """\
    if (req.header("X-In").eql("a")) {
        req.setHeader("X-Seen", "yes");
    }""",
        [
            Request("/", [("X-In", "a")], Seen(200, {"X-Seen": "yes"}), Seen(200, {"X-Seen": "yes"})),
            Request("/", [("X-In", "a"), ("X-In", "b")], Seen(200), Seen(200, {"X-Seen": "yes"})),
        ],
    ),
    Case(
        "query-param",
        'set-header X-Seen "v=%{CLIENT-URL:QUERY:k}"\n',
        '    req.setHeader("X-Seen", .{ "v=", req.queryParam("k") });',
        [
            Request("/?k=1", [], Seen(200, {"X-Seen": "v=1"}), Seen(200, {"X-Seen": "v=1"})),
            # header_rewrite keeps the last duplicate; zig_dsl the first.
            Request("/?k=1&k=2", [], Seen(200, {"X-Seen": "v=2"}), Seen(200, {"X-Seen": "v=1"})),
            # header_rewrite compares names as sent; zig_dsl decodes them.
            Request("/?%6B=1", [], Seen(200, {"X-Seen": "v="}), Seen(200, {"X-Seen": "v=1"})),
        ],
    ),
    Case(
        "decoded-path",
        'set-header X-Seen "p=%{CLIENT-URL:PATH [NORM]}"\n',
        '    req.setHeader("X-Seen", .{ "p=", req.path().decoded() });',
        [
            Request("/a%20b", [], Seen(200, {"X-Seen": "p=a b"}), Seen(200, {"X-Seen": "p=a b"})),
            # zig_dsl keeps ? and # encoded, so a decoded path can't start a query or fragment.
            Request("/a%3Fb%23c", [], Seen(200, {"X-Seen": "p=a?b#c"}), Seen(200, {"X-Seen": "p=a%3Fb%23c"})),
        ],
    ),
    Case(
        "long-value",
        "cond %{CLIENT-HEADER:X-In} /b$/\nset-header X-Seen matched\n",
        """\
    if (req.header("X-In").matches("b$")) {
        req.setHeader("X-Seen", "matched");
    }""",
        [
            Request("/", [("X-In", "ab")], Seen(200, {"X-Seen": "matched"}), Seen(200, {"X-Seen": "matched"})),
            # zig_dsl matches at most 4 KiB, and fails closed past it.
            Request("/", [("X-In", LONG)], Seen(200, {"X-Seen": "matched"}), Seen(500)),
        ],
    ),
    Case(
        "long-value-fail-open",
        "cond %{CLIENT-HEADER:X-In} /b$/\nset-header X-Seen matched\ncond %{TRUE}\nset-header X-After yes\n",
        """\
    if (req.header("X-In").matches("b$")) {
        req.setHeader("X-Seen", "matched");
    }
    req.setHeader("X-After", "yes");""",
        [
            Request(
                "/",
                [("X-In", "ab")],
                Seen(200, {"X-Seen": "matched", "X-After": "yes"}),
                Seen(200, {"X-Seen": "matched", "X-After": "yes"}),
            ),
            # Failing open skips the rest of the hook's rules, the later ones too.
            Request("/", [("X-In", LONG)], Seen(200, {"X-Seen": "matched", "X-After": "yes"}), Seen(200)),
        ],
        declarations="pub const on_error = .fail_open;\n",
    ),
    Case(
        "backtracking",
        "cond %{CLIENT-HEADER:X-In} /^(a+)+$/\nset-header X-Seen matched\n",
        """\
    if (req.header("X-In").matches("^(a+)+$")) {
        req.setHeader("X-Seen", "matched");
    }""",
        [
            Request("/", [("X-In", "aaa")], Seen(200, {"X-Seen": "matched"}), Seen(200, {"X-Seen": "matched"})),
            # zig_dsl stops at 10,000 steps and fails closed; header_rewrite
            # finishes the search and finds no match.
            Request("/", [("X-In", "a" * 20 + "b")], Seen(200), Seen(500)),
        ],
    ),
]


class Origin(http.server.ThreadingHTTPServer):
    """An origin that answers every request and sends back the marker headers it got."""

    daemon_threads = True

    def __init__(self) -> None:
        """Listen on a free loopback port."""

        super().__init__(("127.0.0.1", 0), OriginHandler)


class OriginHandler(http.server.BaseHTTPRequestHandler):
    """Answer one GET for Origin."""

    server: Origin
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        """Send the response to a GET, with the markers the request had."""

        self.send_response(200)
        for name in MARKERS:
            for value in self.headers.get_all(name, []):
                self.send_header(name, value)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format: str, *args: object) -> None:
        """Keep requests out of the test's output.

        :param format: The message's format.
        :param args: The values format takes.
        """


@pytest.fixture
def origin() -> Iterator[Origin]:
    """Run an origin for one test."""

    server = Origin()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()
    thread.join()


def send(ats: ATS, host: str, request: Request) -> Seen:
    """Send one request and return what came back.

    The request goes over a socket so that a repeated header goes out as
    separate fields.

    :param ats: The Traffic Server under test.
    :param host: The Host header, which picks the remap rule.
    :param request: The request.
    """

    lines = [f"GET {request.target} HTTP/1.1", f"Host: {host}", "Connection: close"]
    lines += [f"{name}: {value}" for name, value in request.headers]
    with socket.create_connection(("127.0.0.1", ats.http_port), timeout=20) as client:
        client.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
        received = b""
        while chunk := client.recv(65536):
            received += chunk
    head = received.partition(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
    seen = Seen(int(head[0].split(" ")[1]))
    for line in head[1:]:
        name, _, value = line.partition(": ")
        for marker in MARKERS:
            if name.lower() == marker.lower():
                assert marker not in seen.markers, f"{host}: {marker} came back twice: {head}"
                seen.markers[marker] = value
    return seen


def test_zig_dsl_header_rewrite(ats_factory: ATSFactory, curl: Curl, origin: Origin) -> None:
    """Verify where rules written alike for the two plugins answer alike, and where they don't.

    :param ats_factory: Factory for the Traffic Server under test.
    :param curl: Transport-aware curl command runner.
    :param origin: The origin every rule maps to.
    """

    if curl.uses_uds:
        pytest.skip("the requests need a TCP port")
    ats = ats_factory.create("ts-header-rewrite")
    for plugin in ("zig_dsl.so", "header_rewrite.so"):
        if not ats.plugin_exists(plugin):
            pytest.skip(f"{plugin} is required")
    to = f"http://127.0.0.1:{origin.server_address[1]}/"
    for case in CASES:
        ats.write_config_file(f"{case.name}.conf", case.header_rewrite)
        ats.write_config_file(f"{case.name}.zig", RULES % (case.declarations, case.zig_dsl))
        ats.remap_config.add_line(
            f"map http://header-rewrite-{case.name}.example/ {to} @plugin=header_rewrite.so @pparam={case.name}.conf"
        )
        ats.remap_config.add_line(f"map http://zig-dsl-{case.name}.example/ {to} @plugin=zig_dsl.so @pparam={case.name}.zig")
    ats.start()
    for case in CASES:
        for request in case.requests:
            shown = f"{case.name} {request.target} {[(name, value[:20]) for name, value in request.headers]}"
            assert send(ats, f"header-rewrite-{case.name}.example", request) == request.header_rewrite, f"header_rewrite: {shown}"
            assert send(ats, f"zig-dsl-{case.name}.example", request) == request.zig_dsl, f"zig_dsl: {shown}"
