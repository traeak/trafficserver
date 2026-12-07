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

"""setCongestionControl sets the TCP congestion control of Traffic Server's
client connection."""

import re
import shutil
import socket
import subprocess
from pathlib import Path

import pytest

from tools.uranium.services import ATSFactory, ServiceFactory

# remap sets reno on slow paths; send_response sets cubic on late answers,
# after remap left the connection's algorithm as it was. No kernel has an
# algorithm named nosuchalg, so the default .fail_closed answers 500.
RULES = """\
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    if (req.path().startsWith("slow/")) {
        req.setCongestionControl("reno");
    } else if (req.path().startsWith("bad/")) {
        req.setCongestionControl("nosuchalg");
    }
}

pub fn send_response(resp: ats.ClientResponse, req: ats.ClientRequest) void {
    if (req.path().startsWith("late/")) {
        resp.setCongestionControl("cubic");
    }
}
"""

PATHS = ["/slow/a", "/late/b", "/plain", "/bad/c"]

ALLOWED = Path("/proc/sys/net/ipv4/tcp_allowed_congestion_control")
DEFAULT = Path("/proc/sys/net/ipv4/tcp_congestion_control")


def request(conn: socket.socket, path: str, status: int = 200) -> None:
    """Send a request on a kept-alive connection and read its whole response.

    :param conn: Client connection to Traffic Server.
    :param path: Request path.
    :param status: The response status the request must get.
    """

    conn.sendall(f"GET {path} HTTP/1.1\r\nHost: cc.example.com\r\n\r\n".encode())
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        assert chunk, f"connection closed before the response to {path}: {data!r}"
        data += chunk
    head, body = data.split(b"\r\n\r\n", 1)
    head_text = head.decode()
    assert head_text.startswith(f"HTTP/1.1 {status}"), head_text
    length = re.search(r"(?im)^content-length: (\d+)\r?$", head_text)
    assert length, head_text
    while len(body) < int(length.group(1)):
        chunk = conn.recv(4096)
        assert chunk, f"connection closed in the body of the response to {path}"
        body += chunk


def server_algorithm(ats_port: int, conn: socket.socket) -> str:
    """Read the congestion control of Traffic Server's side of a client connection.

    :param ats_port: Traffic Server's HTTP port.
    :param conn: Client connection to Traffic Server.
    :returns: The algorithm's name, as ss shows it.
    """

    client_port = conn.getsockname()[1]
    out = subprocess.run(
        ["ss", "-Htni", "state", "established", f"( sport = :{ats_port} and dport = :{client_port} )"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert out.strip(), f"no connection from port {client_port}"
    match = re.search(r"(?m)^\s+(?:ts\s+)?(?:sack\s+)?(?:ecn\s+)?(?:ecnseen\s+)?(?:fastopen\s+)?([a-z][a-z0-9_-]*)\s+wscale:", out)
    assert match, out
    return match.group(1)


def test_zig_dsl_congestion(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """Verify setCongestionControl sets the client connection's algorithm in remap and send_response.

    :param ats_factory: Factory for the Traffic Server under test.
    :param services: Factory owning support services and their cleanup.
    """

    if shutil.which("ss") is None:
        pytest.skip("ss is required to read a socket's congestion control")
    if not ALLOWED.exists() or not {"reno", "cubic"} <= set(ALLOWED.read_text().split()):
        pytest.skip("Linux allowing reno and cubic to unprivileged processes is required")
    default = DEFAULT.read_text().strip()
    if default == "reno":
        # A connection would show reno whether or not the rule set it.
        pytest.skip("a default congestion control other than reno is required")
    origin = services.origin("origin")
    for path in PATHS:
        origin.add_response(
            {"headers": f"GET {path} HTTP/1.1\r\nHost: cc.example.com\r\n\r\n", "body": ""},
            {"headers": "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "body": ""},
        )
    ats = ats_factory.create("ts-congestion", enable_cache=False)
    if not ats.plugin_exists("zig_dsl.so"):
        pytest.skip("zig_dsl.so is required")
    ats.write_config_file("cc.zig", RULES)
    ats.remap_config.add_line(f"map http://cc.example.com http://127.0.0.1:{origin.port} @plugin=zig_dsl.so @pparam=cc.zig")
    origin.start()
    ats.start()

    with socket.create_connection(("127.0.0.1", ats.http_port), timeout=10) as conn:
        request(conn, "/slow/a")
        assert server_algorithm(ats.http_port, conn) == "reno"
        # The algorithm is the connection's: a later request keeps it until
        # a rule sets another.
        request(conn, "/late/b")
        assert server_algorithm(ats.http_port, conn) == "cubic"

    with socket.create_connection(("127.0.0.1", ats.http_port), timeout=10) as conn:
        request(conn, "/plain")
        assert server_algorithm(ats.http_port, conn) == default
        request(conn, "/bad/c", status=500)
