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

"""setDscp marks the packets Traffic Server sends its client."""

import re
import shutil
import socket
import subprocess

import pytest

from tools.uranium.services import ATSFactory, ServiceFactory

# remap marks video with AF41 (34); send_response marks late answers with
# AF11 (10), after remap left the connection's mark as it was.
RULES = """\
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    if (req.path().startsWith("video/")) {
        req.setDscp(34);
    }
}

pub fn send_response(resp: ats.ClientResponse, req: ats.ClientRequest) void {
    if (req.path().startsWith("late/")) {
        resp.setDscp(10);
    }
}
"""

PATHS = ["/video/a", "/late/b", "/plain"]


def request(conn: socket.socket, path: str) -> None:
    """Send a request on a kept-alive connection and read its whole response.

    :param conn: Client connection to Traffic Server.
    :param path: Request path.
    """

    conn.sendall(f"GET {path} HTTP/1.1\r\nHost: dscp.example.com\r\n\r\n".encode())
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        assert chunk, f"connection closed before the response to {path}: {data!r}"
        data += chunk
    head = data.split(b"\r\n\r\n", 1)[0].decode()
    assert head.startswith("HTTP/1.1 200"), head
    assert re.search(r"(?im)^content-length: 0\r?$", head), head


def server_tos(ats_port: int, conn: socket.socket) -> int:
    """Read the TOS byte of Traffic Server's side of a client connection.

    :param ats_port: Traffic Server's HTTP port.
    :param conn: Client connection to Traffic Server.
    :returns: The TOS byte: the DSCP shifted left by two.
    """

    client_port = conn.getsockname()[1]
    out = subprocess.run(
        ["ss", "-Htn", "--tos", "state", "established", f"( sport = :{ats_port} and dport = :{client_port} )"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    match = re.search(r"\btos:(0x[0-9a-f]+|\d+)", out)
    assert match, f"no TOS for the connection from port {client_port}: {out!r}"
    return int(match.group(1), 0)


def test_zig_dsl_dscp(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """Verify setDscp marks the client connection in remap and send_response.

    :param ats_factory: Factory for the Traffic Server under test.
    :param services: Factory owning support services and their cleanup.
    """

    if shutil.which("ss") is None:
        pytest.skip("ss is required to read a socket's TOS")
    origin = services.origin("origin")
    for path in PATHS:
        origin.add_response(
            {"headers": f"GET {path} HTTP/1.1\r\nHost: dscp.example.com\r\n\r\n", "body": ""},
            {"headers": "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "body": ""},
        )
    ats = ats_factory.create("ts-dscp", enable_cache=False)
    if not ats.plugin_exists("zig_dsl.so"):
        pytest.skip("zig_dsl.so is required")
    ats.write_config_file("dscp.zig", RULES)
    # Core applies a client connection's mark only with PACKET_TOS (32) in
    # the inbound socket options; TCP_NODELAY (1) is the default's.
    ats.records.update({"proxy.config.net.sock_option_flag_in": 0x21})
    ats.remap_config.add_line(f"map http://dscp.example.com http://127.0.0.1:{origin.port} @plugin=zig_dsl.so @pparam=dscp.zig")
    origin.start()
    ats.start()

    with socket.create_connection(("127.0.0.1", ats.http_port), timeout=10) as conn:
        request(conn, "/video/a")
        assert server_tos(ats.http_port, conn) == 34 << 2
        # The mark is the connection's: a later request keeps it until a
        # rule sets another.
        request(conn, "/late/b")
        assert server_tos(ats.http_port, conn) == 10 << 2

    with socket.create_connection(("127.0.0.1", ats.http_port), timeout=10) as conn:
        request(conn, "/plain")
        assert server_tos(ats.http_port, conn) == 0
