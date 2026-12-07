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

"""setMark sets the SO_MARK of Traffic Server's client connection."""

import re
import shutil
import socket
import subprocess

import pytest

from tools.uranium.services import ATSFactory, ServiceFactory

# remap marks video; send_response marks late answers, after remap left the
# connection's mark as it was.
RULES = """\
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    if (req.path().startsWith("video/")) {
        req.setMark(0x1f00);
    }
}

pub fn send_response(resp: ats.ClientResponse, req: ats.ClientRequest) void {
    if (req.path().startsWith("late/")) {
        resp.setMark(4294967295);
    }
}
"""

PATHS = ["/video/a", "/late/b", "/plain"]


def can_set_so_mark() -> bool:
    """Return whether this process may set and read SO_MARK.

    Both need CAP_NET_ADMIN in the network namespace's user namespace, so
    the test also runs unprivileged under ``unshare -rn``.
    """

    if not hasattr(socket, "SO_MARK"):
        return False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 1)
        return True
    except OSError:
        return False


def request(conn: socket.socket, path: str) -> None:
    """Send a request on a kept-alive connection and read its whole response.

    :param conn: Client connection to Traffic Server.
    :param path: Request path.
    """

    conn.sendall(f"GET {path} HTTP/1.1\r\nHost: mark.example.com\r\n\r\n".encode())
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        assert chunk, f"connection closed before the response to {path}: {data!r}"
        data += chunk
    head = data.split(b"\r\n\r\n", 1)[0].decode()
    assert head.startswith("HTTP/1.1 200"), head
    assert re.search(r"(?im)^content-length: 0\r?$", head), head


def server_mark(ats_port: int, conn: socket.socket) -> int:
    """Read the SO_MARK of Traffic Server's side of a client connection.

    :param ats_port: Traffic Server's HTTP port.
    :param conn: Client connection to Traffic Server.
    :returns: The mark; ss leaves it out when it is 0.
    """

    client_port = conn.getsockname()[1]
    out = subprocess.run(
        ["ss", "-Htne", "state", "established", f"( sport = :{ats_port} and dport = :{client_port} )"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert out.strip(), f"no connection from port {client_port}"
    match = re.search(r"\bfwmark:(0x[0-9a-f]+)", out)
    return int(match.group(1), 16) if match else 0


def test_zig_dsl_mark(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """Verify setMark sets the client connection's mark in remap and send_response.

    :param ats_factory: Factory for the Traffic Server under test.
    :param services: Factory owning support services and their cleanup.
    """

    if shutil.which("ss") is None:
        pytest.skip("ss is required to read a socket's mark")
    if not can_set_so_mark():
        pytest.skip("SO_MARK requires Linux with CAP_NET_ADMIN")
    origin = services.origin("origin")
    for path in PATHS:
        origin.add_response(
            {"headers": f"GET {path} HTTP/1.1\r\nHost: mark.example.com\r\n\r\n", "body": ""},
            {"headers": "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "body": ""},
        )
    ats = ats_factory.create("ts-mark", enable_cache=False)
    if not ats.plugin_exists("zig_dsl.so"):
        pytest.skip("zig_dsl.so is required")
    ats.write_config_file("mark.zig", RULES)
    # Core applies a client connection's mark only with PACKET_MARK (16) in
    # the inbound socket options; TCP_NODELAY (1) is the default's. Traffic
    # Server keeps the privileged user it starts as, which it needs to set
    # SO_MARK.
    ats.records.update({"proxy.config.net.sock_option_flag_in": 0x11, "proxy.config.admin.user_id": "#-1"})
    ats.remap_config.add_line(f"map http://mark.example.com http://127.0.0.1:{origin.port} @plugin=zig_dsl.so @pparam=mark.zig")
    origin.start()
    ats.start()

    with socket.create_connection(("127.0.0.1", ats.http_port), timeout=10) as conn:
        request(conn, "/video/a")
        assert server_mark(ats.http_port, conn) == 0x1F00
        # The mark is the connection's: a later request keeps it until a
        # rule sets another.
        request(conn, "/late/b")
        assert server_mark(ats.http_port, conn) == 0xFFFFFFFF

    with socket.create_connection(("127.0.0.1", ats.http_port), timeout=10) as conn:
        request(conn, "/plain")
        assert server_mark(ats.http_port, conn) == 0
