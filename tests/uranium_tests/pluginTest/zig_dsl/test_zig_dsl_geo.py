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

"""ats.geoDb: geolocation of the client from MaxMind databases."""

import ipaddress
import shlex
import struct
from pathlib import Path

import pytest

from tools.uranium.services import ATS, ATSFactory, Curl, ProceduralContext

# Answered locally, so no origin is asked. The test client is on loopback,
# which each database but elsewhere.mmdb places; with X-Source: proxy, the
# rules look up the address its PROXY protocol header claims instead. DIR is
# the databases' directory, since config files can only be text.
RULES = """\
const ats = @import("ats");
const nested = ats.geoDb("DIR/nested.mmdb");
const flat = ats.geoDb("DIR/flat.mmdb");
const elsewhere = ats.geoDb("DIR/elsewhere.mmdb");

pub fn remap(req: ats.ClientRequest) void {
    if (req.header("X-Source").eql("proxy")) {
        ats.setPluginCntl(.inbound_ip_source, .proxy);
    }
    if (nested.country().eql("US") and flat.asn().eql(64500)) {
        req.respond(200, "placed", "text/plain");
    } else {
        req.respond(403, "not placed", "text/plain");
    }
}

pub fn send_response(resp: ats.ClientResponse) void {
    resp.setHeader("X-Nested", .{ nested.country(), "|", nested.continent() });
    resp.setHeader("X-Flat", .{ flat.country(), "|", flat.continent(), "|", flat.asn(), "|", flat.asnName() });
    resp.setHeader("X-Elsewhere", .{ "[", elsewhere.country(), "|", elsewhere.asn(), "|", elsewhere.asnName(), "]" });
    if (!elsewhere.country().exists()) {
        resp.setHeader("X-Unplaced", "1");
    }
}
"""


class _Uint16(int):
    """An unsigned integer written as the MaxMind DB format's uint16."""


class _Uint64(int):
    """An unsigned integer written as the MaxMind DB format's uint64."""


def _control(kind: int, size: int) -> bytes:
    """The MaxMind DB format's control bytes for a field.

    :param kind: The field's type number.
    :param size: The field's size: bytes for a string or number, entries for a
        map or array.
    """

    if size < 29:
        head, extra = size, b""
    elif size < 285:
        head, extra = 29, bytes([size - 29])
    elif size < 65821:
        head, extra = 30, struct.pack(">H", size - 285)
    else:
        head, extra = 31, struct.pack(">I", size - 65821)[1:]
    if kind <= 7:
        return bytes([kind << 5 | head]) + extra
    # Types past 7 are extended: a zero type, then the type less 7.
    return bytes([head, kind - 7]) + extra


def _encode(value: object) -> bytes:
    """A value in the MaxMind DB format's data section.

    :param value: A string, map, list or unsigned integer; integers are uint32
        unless typed _Uint16 or _Uint64.
    """

    if isinstance(value, str):
        data = value.encode()
        return _control(2, len(data)) + data
    if isinstance(value, dict):
        return _control(7, len(value)) + b"".join(_encode(k) + _encode(v) for k, v in value.items())
    if isinstance(value, list):
        return _control(11, len(value)) + b"".join(_encode(v) for v in value)
    if isinstance(value, int):
        kind = 5 if isinstance(value, _Uint16) else 9 if isinstance(value, _Uint64) else 6
        data = value.to_bytes(8, "big").lstrip(b"\0")
        return _control(kind, len(data)) + data
    raise TypeError(f"cannot encode {value!r}")


def mmdb(networks: dict[str, dict[str, object]]) -> bytes:
    """A MaxMind database holding an entry for each network.

    Written here so the test needs no MaxMind tooling: an IPv6 tree with
    24-bit records, the layout MaxMind's own databases use.

    :param networks: Each network, such as ``127.0.0.0/8``, and its entry.
        The networks must not overlap.
    """

    nodes: list[list[tuple[str, int] | None]] = [[None, None]]
    entries: list[bytes] = []
    for network, entry in networks.items():
        net = ipaddress.ip_network(network)
        # IPv4 networks live under ::/96, where lookups of IPv4 addresses
        # start.
        key = int(net.network_address)
        length = net.prefixlen + (96 if net.version == 4 else 0)
        node = 0
        for i in range(length - 1):
            bit = key >> (127 - i) & 1
            child = nodes[node][bit]
            if child is None:
                nodes.append([None, None])
                child = ("node", len(nodes) - 1)
                nodes[node][bit] = child
            node = child[1]
        nodes[node][key >> (128 - length) & 1] = ("data", len(entries))
        entries.append(_encode(entry))

    count = len(nodes)
    offsets = [sum(len(e) for e in entries[:i]) for i in range(len(entries))]

    def record(target: tuple[str, int] | None) -> bytes:
        """A 24-bit record pointing at a node, an entry or nothing.

        The node count means nothing; past it, 16 more than the entry's
        offset in the data section.

        :param target: ``("node", index)``, ``("data", index)`` into the
            entries, or None.
        """

        if target is None:
            value = count
        elif target[0] == "node":
            value = target[1]
        else:
            value = count + 16 + offsets[target[1]]
        return value.to_bytes(3, "big")

    tree = b"".join(record(left) + record(right) for left, right in nodes)
    metadata = {
        "binary_format_major_version": _Uint16(2),
        "binary_format_minor_version": _Uint16(0),
        "build_epoch": _Uint64(1700000000),
        "database_type": "zig_dsl-test",
        "description": {"en": "zig_dsl test database"},
        "ip_version": _Uint16(6),
        "languages": ["en"],
        "node_count": count,
        "record_size": _Uint16(24),
    }
    return tree + bytes(16) + b"".join(entries) + b"\xab\xcd\xefMaxMind.com" + _encode(metadata)


# MaxMind's layout, as its GeoIP2 and GeoLite2 country databases have it.
NESTED_DB = {
    "127.0.0.0/8": {"country": {"iso_code": "US"}, "continent": {"code": "NA"}},
    "2001:db8::/32": {"country": {"iso_code": "JP"}, "continent": {"code": "AS"}},
}

# The flat layout other vendors use, with the ASN fields MaxMind's ASN
# database also has.
FLAT_DB = {
    "127.0.0.0/8": {
        "country_code": "DE",
        "continent": "EU",
        "autonomous_system_number": 64500,
        "autonomous_system_organization": "Example Net",
    },
}

# A database with no entry for the test client.
ELSEWHERE_DB = {
    "192.0.2.0/24": {"country": {"iso_code": "FR"}, "autonomous_system_number": 64501},
}


def get(ats: ATS, curl: Curl, proxied_ip: str | None = None) -> tuple[str, dict[str, str]]:
    """Send a request for geo.example and gather what came back.

    :param ats: Running Traffic Server to ask.
    :param curl: Transport-aware curl command runner.
    :param proxied_ip: The client address a PROXY protocol header claims,
        with the rules told to use it; None for a plain request.
    """

    arguments = ["--verbose", "--header", "Host: geo.example"]
    port = ats.http_port
    if proxied_ip is not None:
        arguments += ["--haproxy-clientip", proxied_ip, "--header", "X-Source: proxy"]
        port = ats.proxy_protocol_port
    result = curl.run_for(ats, shlex.join([*arguments, f"http://127.0.0.1:{port}/"]))
    assert result.returncode == 0, result.output
    headers = {}
    for line in result.stderr.splitlines():
        if line.startswith("< X-"):
            name, _, value = line[2:].partition(": ")
            headers[name] = value
    return result.stdout, headers


def test_zig_dsl_geo(procedural_context: ProceduralContext, ats_factory: ATSFactory, curl: Curl, tmp_path: Path) -> None:
    """Verify geoDb reads both layouts, and finds nothing for an unknown client.

    :param procedural_context: Context whose runtime locates the installed
        plugins.
    :param tmp_path: Directory for the databases.
    :param ats_factory: Factory for the Traffic Server under test.
    :param curl: Transport-aware curl command runner.
    """

    if curl.uses_uds:
        pytest.skip("Geolocation needs the client's IP address, which a Unix socket has none of")
    plugin = Path(procedural_context.runtime.layout["PLUGINDIR"]) / "zig_dsl.so"
    if not plugin.is_file():
        pytest.skip("zig_dsl.so is required")
    # Built without libmaxminddb, zig_dsl refuses rules that declare a
    # database, which test_zig_dsl_bad_rules covers.
    if b"MMDB_open" not in plugin.read_bytes():
        pytest.skip("zig_dsl.so was built without libmaxminddb")
    ats = ats_factory.create("ts-geo", enable_cache=False, enable_proxy_protocol=True)
    ats.records.update({"proxy.config.http.proxy_protocol_allowlist": "127.0.0.1"})
    (tmp_path / "nested.mmdb").write_bytes(mmdb(NESTED_DB))
    (tmp_path / "flat.mmdb").write_bytes(mmdb(FLAT_DB))
    (tmp_path / "elsewhere.mmdb").write_bytes(mmdb(ELSEWHERE_DB))
    ats.write_config_file("geo.zig", RULES.replace("DIR", str(tmp_path)))
    ats.remap_config.add_line("map http://geo.example http://127.0.0.1:1 @plugin=zig_dsl.so @pparam=geo.zig")
    ats.start()

    # Loopback, which only elsewhere.mmdb can't place.
    body, headers = get(ats, curl)
    assert body == "placed", headers
    assert headers == {"X-Nested": "US|NA", "X-Flat": "DE|EU|64500|Example Net", "X-Elsewhere": "[||]", "X-Unplaced": "1"}

    # The addresses PROXY protocol headers claim: only elsewhere.mmdb places
    # 192.0.2.9, and only nested.mmdb has IPv6 entries.
    body, headers = get(ats, curl, "192.0.2.9")
    assert body == "not placed", headers
    assert headers == {"X-Nested": "|", "X-Flat": "|||", "X-Elsewhere": "[FR|64501|]"}

    body, headers = get(ats, curl, "2001:db8::7")
    assert body == "not placed", headers
    assert headers == {"X-Nested": "JP|AS", "X-Flat": "|||", "X-Elsewhere": "[||]", "X-Unplaced": "1"}
