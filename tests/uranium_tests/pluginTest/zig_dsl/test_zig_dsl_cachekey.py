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

"""Rules with setCacheKey() give the cache keys cachekey.so does, and where they don't."""

import http.server
import json
import socket
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field

import pytest

from tools.uranium.services import ATS, ATSFactory, Curl

RULES = """\
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
%s
}
"""

ONE_HOST_RULES = """\
const ats = @import("ats");

const cachekey = ats.plugin("cachekey.so", .{%s});

pub fn remap(req: ats.ClientRequest) void {
    if (req.header("X-Plugin").eql("cachekey")) {
        cachekey.run();
    } else {
%s
    }
}
"""

Headers = list[tuple[str, str]]


@dataclass
class Request:
    """One request, sent to both plugins.

    target is its path and query, headers are its extra header lines, as
    sent. The keys are for the cases whose keys can differ; {to} in
    zig_dsl_key stands for the URL the rule maps to.
    """

    target: str
    headers: Headers
    cachekey_key: str = ""
    zig_dsl_key: str = ""


@dataclass
class Case:
    """A cachekey.so configuration, the remap rules that stand for it, and requests to key.

    Without has_port, the rule maps to a URL that names no port, and the
    origin's port is set after the key. With one_host, one rule stands for
    both plugins, since the key holds the host: the X-Plugin header picks
    whether its rules call cachekey.so or set the key. The files, by name,
    are the configuration files cachekey.so reads.
    """

    name: str
    cachekey: list[str]
    rules: str
    requests: list[Request]
    to_path: str = "base/"
    has_port: bool = True
    one_host: bool = False
    files: dict[str, str] = field(default_factory=dict)


SAME = [
    Case(
        "default",
        [],
        '    req.setCacheKey(.{ "/", req.host().encoded(), "/", req.port(), "/", req.path().encoded(), "?", req.query() });',
        [
            Request("/a/b?x=1&y=%20,~", []),
            Request("/", []),
            Request("/a%20b", []),
            Request("/a%2Fb", []),
            Request("/a~b,c[d]|{e}", []),
        ],
    ),
    Case(
        "header",
        ["--static-prefix=pre", "--include-headers=X-H"],
        """\
    if (req.header("X-H").exists() and !req.header("X-H").eql("")) {
        req.setCacheKey(.{ "/pre/X-H:", req.header("X-H").encoded(), "/", req.path().encoded() });
    } else {
        req.setCacheKey(.{ "/pre/", req.path().encoded() });
    }""",
        [
            Request("/a", [("X-H", "one")]),
            Request("/a", [("X-H", "one two")]),
            Request("/a", [("X-H", "a/b%2Fc;d")]),
            Request("/a", [("X-H", "caf\xe9 \\ ^")]),
            Request("/a", [("X-H", "")]),
            Request("/a", []),
        ],
    ),
    Case(
        "separator",
        ["--separator=/x/", "--include-headers=X-H"],
        """\
    req.setCacheKey(.{ "/", req.host().encoded(), "/", req.port(), "/x/X-H:", req.header("X-H").encoded(), "/x/", req.path().encoded() });""",
        [Request("/a", [("X-H", "one two")])],
    ),
    Case(
        "cookie",
        ["--static-prefix=pre", "--include-cookies=c,c2"],
        '    req.setCacheKey(.{ "/pre", req.cachekeyCookies("/", .{ "c", "c2" }), req.cachekeyPath("/", .path) });',
        [
            # '2' sorts before '=', so c2 goes first.
            Request("/a", [("Cookie", "c2=b; X=1; c=a")]),
            Request("/a", [("Cookie", "c=a%2Fb c; c2=z|")]),
            Request("/a", [("Cookie", "c=9; c=1"), ("Cookie", "c=1")]),
            Request("/a", [("Cookie", "x=0;  c=a b ; c2")]),
            Request("/a", [("Cookie", "cc=1; c =2")]),
            Request("/a", [("Cookie", "c2=b")]),
            Request("/a", []),
        ],
    ),
    Case(
        "capture",
        ["--static-prefix=pre", "--capture-path=^base/([^/]+)/([^/]+)/(.*)$"],
        """\
    if (req.path().matches("^base/([^/]+)/([^/]+)/(.*)$")) |m| {
        req.setCacheKey(.{ "/pre/", m.group(1).encoded(), "/", m.group(2).encoded(), "/", m.group(3).encoded(), "?", req.query() });
    } else {
        req.setCacheKey(.{ "/pre?", req.query() });
    }""",
        [
            Request("/one/two", []),
            Request("/o%2Fne/t~o", []),
            Request("/one/", []),
        ],
    ),
    Case(
        "query",
        ["--static-prefix=pre", "--exclude-match-params=^utm_", "--sort-params=true"],
        '    req.setCacheKey(.{ "/pre/", req.path().encoded(), "?", req.sortedQuery().withoutMatching("^utm_") });',
        [Request("/a?b=2&utm_x=1&a=%20~", []), Request("/a?utm_x=1", []), Request("/a?", []), Request("/a", [])],
    ),
    Case(
        "header-list",
        ["--static-prefix=pre", "--include-headers=X-H,X-H2,X-H-B,User-Agent"],
        """\
    req.setCacheKey(.{ "/pre", req.cachekeyHeaders("/", .{ "X-H", "X-H2", "X-H-B", "User-Agent" }), "/", req.path().encoded() });""",
        [
            Request("/a", [("X-H", "fr, en,fr")]),
            Request("/a", [("X-H", "b"), ("x-h", "a, b")]),
            Request("/a", [("X-H", "z"), ("X-H2", "y"), ("X-H-B", "x")]),
            Request("/a", [("X-H", "")]),
            Request("/a", [("X-H", " , ,")]),
            Request("/a", [("X-H", ""), ("X-H", "a")]),
            Request("/a", []),
            # A space sorts before '!', and its escape after it.
            Request("/a", [("X-H", "a!b, a b, caf\xe9, a/b")]),
            Request("/a", [("X-H", '"a, b", "c", d"e,f"g, "h')]),
            # Core keeps the commas of this one.
            Request("/a", [("User-Agent", "One/1 (x, y), b")]),
        ],
    ),
    Case(
        "header-separator",
        ["--static-prefix=pre", "--separator=/|", "--include-headers=X-H"],
        """\
    req.setCacheKey(.{ "/|pre", req.cachekeyHeaders("/|", "X-H"), "/|", req.path().encoded() });""",
        [Request("/a", [("X-H", "b, a")])],
    ),
    Case(
        "capture-header",
        [
            "--static-prefix=pre",
            "--include-headers=X-H",
            "--capture-header=X-H:^(a)(x)?(b)?(y)?$",
            "--capture-header=X-Auth:/AWS\\s(?<id>[^:]+).*/id:$1/",
            "--capture-header=X-H:/c(.)?/<$1,$0>/",
            "--capture-header=User-Agent:[^/]+",
        ],
        """\
    req.setCacheKey(.{
        "/pre",
        req.cachekeyHeaders("/", "X-H"),
        req.cachekeyCapture("/", "User-Agent", "[^/]+"),
        req.cachekeyCapture("/", "X-Auth", "/AWS\\\\s(?<id>[^:]+).*/id:$1/"),
        req.cachekeyCapture("/", "X-H", .{ "^(a)(x)?(b)?(y)?$", "/c(.)?/<$1,$0>/" }),
        "/",
        req.path().encoded(),
    });""",
        [
            Request("/a", [("X-Auth", "AWS KEY:sig=")]),
            Request("/a", [("X-Auth", "AWS KEY")]),
            Request("/a", [("X-Auth", "Basic eA==")]),
            Request("/a", [("X-H", "a")]),
            Request("/a", [("X-H", "ab")]),
            Request("/a", [("X-H", "axby")]),
            Request("/a", [("X-H", "c, ab, cd"), ("X-H", "a, a")]),
            Request("/a", [("X-H", "c d, c\xe9")]),
            Request("/a", [("X-H", " , ")]),
            Request("/a", [("User-Agent", "One, two/1 (x, y)"), ("X-H", "ab"), ("X-Auth", "AWS K:s")]),
            Request("/a", []),
        ],
    ),
    Case(
        "capture-header-separator",
        ["--static-prefix=pre", "--separator=/|", "--capture-header=X-H:(a)(b)"],
        """\
    req.setCacheKey(.{ "/|pre", req.cachekeyCapture("/|", "X-H", "(a)(b)"), "/|", req.path().encoded() });""",
        [Request("/a", [("X-H", "ab")]), Request("/a", [("X-H", "ba")])],
    ),
    Case(
        "ua-capture",
        [
            "--static-prefix=pre",
            "--include-headers=X-H",
            "--capture-header=X-H:b",
            "--ua-capture=unused",
            "--ua-capture=(Mozilla\\/[^\\s]*).*?(AppleWebKit\\/[^\\s]*)?$",
        ],
        """\
    req.setCacheKey(.{
        "/pre",
        req.cachekeyUaCapture("/", "(Mozilla\\\\/[^\\\\s]*).*?(AppleWebKit\\\\/[^\\\\s]*)?$"),
        req.cachekeyHeaders("/", "X-H"),
        req.cachekeyCapture("/", "X-H", "b"),
        "/",
        req.path().encoded(),
    });""",
        [
            Request("/a", [("User-Agent", "Mozilla/5.0 (X, y) AppleWebKit/537.36"), ("X-H", "abc")]),
            Request("/a", [("User-Agent", "Mozilla/5.0,x (X; y)")]),
            Request("/a", [("User-Agent", "Mozilla/1"), ("User-Agent", "Mozilla/2")]),
            Request("/a", [("User-Agent", "other"), ("User-Agent", "Mozilla/2")]),
            Request("/a", [("User-Agent", ""), ("User-Agent", "Mozilla/2")]),
            Request("/a", [("X-H", "abc")]),
        ],
    ),
    Case(
        "ua-capture-replace",
        ["--static-prefix=pre", "--separator=/|", "--ua-capture=/(Mozilla\\/[^\\s]*).*(AppleWebKit\\/[^\\s]*)/$1_$2/"],
        """\
    req.setCacheKey(.{
        "/|pre",
        req.cachekeyUaCapture("/|", "/(Mozilla\\\\/[^\\\\s]*).*(AppleWebKit\\\\/[^\\\\s]*)/$1_$2/"),
        "/|",
        req.path().encoded(),
    });""",
        [Request("/a", [("User-Agent", "Mozilla/5.0 (X, y) AppleWebKit/537.36 Z")]), Request("/a", [("User-Agent", "curl/8")])],
    ),
    Case(
        "ua-class",
        [
            "--static-prefix=pre",
            "--ua-allowlist=br~wser:browsers.config",
            "--ua-denylist=unused:no_patterns.config",
            "--ua-denylist=other:tools.config",
            "--ua-capture=^[^/]+",
            "--include-headers=X-H",
        ],
        """\
    req.setCacheKey(.{
        "/pre",
        req.cachekeyUaClass("/", .{
            .{ "br~wser", .allow, .{ "^Mozilla", "Opera ", "/^(Lynx)/$1/" } },
            .{ "other", .deny, .{ "^curl", "^Wget" } },
        }),
        req.cachekeyUaCapture("/", "^[^/]+"),
        req.cachekeyHeaders("/", "X-H"),
        "/",
        req.path().encoded(),
    });""",
        [
            Request("/a", [("User-Agent", "Mozilla/5.0 (X, y)"), ("X-H", "h")]),
            Request("/a", [("User-Agent", "Opera 9")]),
            Request("/a", [("User-Agent", "Opera/9")]),
            Request("/a", [("User-Agent", "Lynx/2")]),
            Request("/a", [("User-Agent", "curl/8")]),
            Request("/a", [("User-Agent", "curl/8"), ("User-Agent", "Mozilla/5.0")]),
            Request("/a", [("User-Agent", "other, curl/8")]),
            Request("/a", [("User-Agent", "")]),
            Request("/a", [("User-Agent", ""), ("User-Agent", "x")]),
            Request("/a", []),
        ],
        files={
            "browsers.config": "# Browsers\n^Mozilla\n\nOpera # with a space\n/^(Lynx)/$1/\n",
            "no_patterns.config": "# None yet\n",
            "tools.config": "^curl\n^Wget\n",
        },
    ),
    Case(
        "ua-class-order",
        ["--separator=/|", "--ua-denylist=not-x:x.config", "--ua-allowlist=any:any.config"],
        """\
    req.setCacheKey(.{
        "/",
        req.host().encoded(),
        "/",
        req.port(),
        req.cachekeyUaClass("/|", .{ .{ "not-x", .deny, "x*" }, .{ "any", .allow, "." } }),
        "/|",
        req.path().encoded(),
    });""",
        [Request("/a", [("User-Agent", "ab")]), Request("/a", [("User-Agent", "axb")]), Request("/a", [])],
        files={"x.config": "x*\n", "any.config": ".\n"},
    ),
    Case(
        "empty-match",
        ["--static-prefix=pre", "--sort-params=true", "--exclude-match-params=x*"],
        '    req.setCacheKey(.{ "/pre/", req.path().encoded(), "?", req.cachekeyQuery().withoutMatching("x*") });',
        [Request("/a?x=1&b=2&&ax=3", [])],
    ),
    Case(
        "sort",
        ["--static-prefix=pre", "--sort-params=true"],
        '    req.setCacheKey(.{ "/pre/", req.path().encoded(), "?", req.cachekeyQuery() });',
        [
            Request("/a?a=1&a1=0&a-b=3&a", []),
            Request("/a?b=1&a=1&b=1&a=2", []),
            Request("/a?a&&b", []),
            Request("/a?&a", []),
            Request("/a?b&a&", []),
            Request("/a?&", []),
            Request("/a?=1&b=%2f,~", []),
            Request("/a?", []),
            Request("/a", []),
        ],
    ),
    Case(
        "sort-exclude",
        ["--static-prefix=pre", "--sort-params=true", "--exclude-params=id,x"],
        '    req.setCacheKey(.{ "/pre/", req.path().encoded(), "?", req.cachekeyQuery().without(.{ "id", "x" }) });',
        [Request("/a?x=1&b=2&%69d=3&id=4&&id2=5&b=2", []), Request("/a?id=1", [])],
    ),
    Case(
        "sort-include",
        ["--static-prefix=pre", "--sort-params=true", "--include-params=id,x"],
        '    req.setCacheKey(.{ "/pre/", req.path().encoded(), "?", req.cachekeyQuery().only(.{ "id", "x" }) });',
        [Request("/a?x=1&b=2&%69d=3&id=4&&id2=5&x=1", []), Request("/a?b=1", [])],
    ),
    Case(
        "sort-exclude-match",
        ["--static-prefix=pre", "--sort-params=true", "--exclude-match-params=^utm_"],
        '    req.setCacheKey(.{ "/pre/", req.path().encoded(), "?", req.cachekeyQuery().withoutMatching("^utm_") });',
        [Request("/a?utm_x=1&b&&a=1&%75tm_x=1&a1=2&a=1", []), Request("/a?utm_x=1", [])],
    ),
    Case(
        "sort-include-match",
        ["--static-prefix=pre", "--sort-params=true", "--include-match-params=^utm_"],
        '    req.setCacheKey(.{ "/pre/", req.path().encoded(), "?", req.cachekeyQuery().onlyMatching("^utm_") });',
        [Request("/a?utm_x=1&b&&a=1&%75tm_x=1&utm_a=2&utm_x=1", []), Request("/a?a=1", [])],
    ),
    Case(
        "unsorted-exclude",
        ["--static-prefix=pre", "--exclude-params=id,x"],
        '    req.setCacheKey(.{ "/pre/", req.path().encoded(), "?", req.cachekeyQueryUnsorted().without(.{ "id", "x" }) });',
        [
            Request("/a?b=1&x=1&&a=2&%69d=3&id=4&b=1&", []),
            Request("/a?&b&x", []),
            Request("/a?&&b", []),
            Request("/a?&&", []),
            Request("/a?&", []),
            Request("/a?id=1", []),
            Request("/a", []),
        ],
    ),
    Case(
        "unsorted-include",
        ["--static-prefix=pre", "--include-params=id,x"],
        '    req.setCacheKey(.{ "/pre/", req.path().encoded(), "?", req.cachekeyQueryUnsorted().only(.{ "id", "x" }) });',
        [Request("/a?x=1&b=2&&%69d=3&id=4&x=1", []), Request("/a?b=1", [])],
    ),
    Case(
        "unsorted-exclude-match",
        ["--static-prefix=pre", "--exclude-match-params=^utm_"],
        '    req.setCacheKey(.{ "/pre/", req.path().encoded(), "?", req.cachekeyQueryUnsorted().withoutMatching("^utm_") });',
        [Request("/a?utm_x=1&b&&a=1&%75tm_x=1&b", []), Request("/a?utm_x=1", [])],
    ),
    Case(
        "unsorted-include-match",
        ["--static-prefix=pre", "--include-match-params=^utm_"],
        '    req.setCacheKey(.{ "/pre/", req.path().encoded(), "?", req.cachekeyQueryUnsorted().onlyMatching("^utm_") });',
        [Request("/a?utm_x=1&b&&%75tm_x=1&utm_a=2&utm_x=1", []), Request("/a?a=1", [])],
    ),
    Case(
        "whole-url",
        ["--separator=", "--remove-all-params=true", "--remove-path=true", "--capture-prefix-uri=/^([^?]*)/$1/"],
        '    req.setCacheKey(.{ req.scheme(), "://", req.host().encoded(), ":", req.port(), "/", req.path().encoded() });',
        [
            Request("/a/b?x=1", []),
            Request("/a", []),
            Request("/", []),
            Request("/?x=1", []),
            Request("/a%20b,c~d%3Fe", []),
            Request("/a;p=1?x", []),
        ],
    ),
    Case(
        "whole-url-no-port",
        ["--separator=", "--remove-all-params=true", "--remove-path=true", "--capture-prefix-uri=/^([^?]*)/$1/"],
        '    req.setCacheKey(.{ req.scheme(), "://", req.host().encoded(), "/", req.path().encoded() });',
        [Request("/a/b?x=1", []), Request("/", [])],
        has_port=False,
    ),
    Case(
        "capture-prefix",
        ["--capture-prefix=unused", "--capture-prefix=(.*):(.*)"],
        '    req.setCacheKey(.{ req.cachekeyPrefixCapture("/", .host_port, "(.*):(.*)"), "/", req.path().encoded(), "?", req.query() });',
        [Request("/a?x=1", [])],
    ),
    Case(
        "capture-prefix-replace",
        ["--static-prefix=pre", "--separator=/|", "--capture-prefix=/^([^.]*)\\..*:(\\d+)$/$2\\/$1,$0/"],
        """\
    req.setCacheKey(.{
        "/|pre",
        req.cachekeyPrefixCapture("/|", .host_port, "/^([^.]*)\\\\..*:(\\\\d+)$/$2\\\\/$1,$0/"),
        "/|",
        req.path().encoded(),
    });""",
        [Request("/a", [])],
    ),
    Case(
        "capture-prefix-no-match",
        ["--capture-prefix=^nothing"],
        '    req.setCacheKey(.{ req.cachekeyPrefixCapture("/", .host_port, "^nothing"), "/", req.path().encoded() });',
        [Request("/a", [])],
    ),
    Case(
        "capture-prefix-no-port",
        ["--capture-prefix=.*"],
        '    req.setCacheKey(.{ req.cachekeyPrefixCapture("/", .host_port, ".*"), "/", req.path().encoded() });',
        [Request("/a", [])],
        has_port=False,
    ),
    Case(
        "canonical-capture-prefix",
        ["--canonical-prefix=true", "--capture-prefix=/^(https?):\\/\\/([^:]+):(.*)$/$1:\\/\\/x.$2:$3\\/b,c~d/"],
        """\
    req.setCacheKey(.{
        req.cachekeyPrefixCapture("", .scheme_host_port, "/^(https?):\\\\/\\\\/([^:]+):(.*)$/$1:\\\\/\\\\/x.$2:$3\\\\/b,c~d/"),
        "/",
        req.path().encoded(),
        "?",
        req.query(),
    });""",
        [Request("/a?x=1", []), Request("/a%20b", [])],
    ),
    Case(
        "pristine-capture-prefix",
        ["--uri-type=pristine", "--capture-prefix=/^([^.]+)\\.example:(\\d+)$/$1_$2/"],
        """\
    req.setCacheKey(.{
        req.cachekeyPrefixCapture("/", .pristine_host_port, "/^([^.]+)\\\\.example:(\\\\d+)$/$1_$2/"),
        "/",
        ats.pristineUrl(.path).encoded(),
    });""",
        [Request("/a", [])],
        one_host=True,
    ),
    Case(
        "pristine-canonical-capture-prefix",
        ["--uri-type=pristine", "--canonical-prefix=true", "--capture-prefix=^(https?://[^.]+)(\\.example)"],
        """\
    req.setCacheKey(.{
        req.cachekeyPrefixCapture("", .pristine_scheme_host_port, "^(https?://[^.]+)(\\\\.example)"),
        "/",
        ats.pristineUrl(.path).encoded(),
    });""",
        [Request("/a", [])],
        one_host=True,
    ),
    Case(
        "capture-path-groups",
        ["--static-prefix=pre", "--capture-path=unused", "--capture-path=^(base)(/z)?/([^/]+)/(a)?(q)?"],
        """\
    req.setCacheKey(.{ "/pre", req.cachekeyPathCapture("/", .path, "^(base)(/z)?/([^/]+)/(a)?(q)?"), "?", req.query() });""",
        [Request("/a?x=1", []), Request("/q", []), Request("/%20b", [])],
    ),
    Case(
        "capture-path-uri",
        [
            "--static-prefix=pre",
            "--separator=/|",
            "--capture-path=/^base(.*)$/p$1/",
            "--capture-path-uri=/^(https?):\\/\\/[^\\/]+\\/([^?]*)\\??(.*)$/$3,$1\\/$2/",
        ],
        """\
    req.setCacheKey(.{
        "/|pre",
        req.cachekeyPathCapture("/|", .url, "/^(https?):\\\\/\\\\/[^\\\\/]+\\\\/([^?]*)\\\\??(.*)$/$3,$1\\\\/$2/"),
        req.cachekeyPathCapture("/|", .path, "/^base(.*)$/p$1/"),
        "?",
        req.query(),
    });""",
        [Request("/a?x=1&y=%20~", []), Request("/a%20b,c", []), Request("/a?", []), Request("/a;p=1?x", [])],
    ),
    Case(
        "capture-path-no-match",
        ["--capture-path=^nothing", "--capture-path-uri=[^/]+/a$"],
        """\
    req.setCacheKey(.{
        "/",
        req.host().encoded(),
        "/",
        req.port(),
        req.cachekeyPathCapture("/", .url, "[^/]+/a$"),
        req.cachekeyPathCapture("/", .path, "^nothing"),
    });""",
        [Request("/a", [])],
    ),
    Case(
        "capture-uri-no-port",
        ["--capture-prefix-uri=/^[a-z]+:\\/\\/([^\\/]+)(.*)$/$1/", "--capture-path-uri=.*"],
        """\
    req.setCacheKey(.{
        req.cachekeyPrefixCapture("/", .url, "/^[a-z]+:\\\\/\\\\/([^\\\\/]+)(.*)$/$1/"),
        req.cachekeyPathCapture("/", .url, ".*"),
    });""",
        [Request("/a", [])],
        has_port=False,
    ),
    Case(
        "canonical-capture-prefix-uri",
        [
            "--canonical-prefix=true",
            "--capture-prefix=^https?://",
            "--capture-prefix-uri=/^[a-z]+:\\/\\/([^\\/]+).*$/$1\\/b,c~d/",
        ],
        """\
    req.setCacheKey(.{
        req.cachekeyPrefixCapture("", .scheme_host_port, "^https?://"),
        req.cachekeyPrefixCapture("", .url, "/^[a-z]+:\\\\/\\\\/([^\\\\/]+).*$/$1\\\\/b,c~d/"),
        "/",
        req.path().encoded(),
    });""",
        [Request("/a", [])],
    ),
    Case(
        "pristine-capture-path",
        [
            "--uri-type=pristine",
            "--capture-prefix-uri=^[a-z]+",
            "--capture-path=([^/]+)/(a)",
            "--capture-path-uri=/^.*\\.example([^?]*).*$/$1/",
        ],
        """\
    req.setCacheKey(.{
        req.cachekeyPrefixCapture("/", .pristine_url, "^[a-z]+"),
        req.cachekeyPathCapture("/", .pristine_url, "/^.*\\\\.example([^?]*).*$/$1/"),
        req.cachekeyPathCapture("/", .pristine_path, "([^/]+)/(a)"),
        "?",
        ats.pristineUrl(.query),
    });""",
        [Request("/a?x=1", []), Request("/a", [])],
        one_host=True,
    ),
    Case(
        "canonical",
        ["--canonical-prefix=true"],
        """\
    req.setCacheKey(.{ req.scheme(), "://", req.host().encoded(), ":", req.port(), "/", req.path().encoded(), "?", req.query() });""",
        [Request("/a/b?x=1&y=%20,~", []), Request("/", []), Request("/a%20b,c~d", []), Request("/a?", [])],
    ),
    Case(
        "canonical-no-port",
        ["--canonical-prefix=true"],
        """\
    req.setCacheKey(.{ req.scheme(), "://", req.host().encoded(), ":", req.port(), "/", req.path().encoded(), "?", req.query() });""",
        [Request("/a?x=1", [])],
        has_port=False,
    ),
    Case(
        "canonical-static",
        ["--canonical-prefix=true", "--static-prefix=http://pre.example/b,c~d"],
        '    req.setCacheKey(.{ "http://pre.example/b,c~d/", req.path().encoded(), "?", req.query() });',
        [Request("/a?x=1", []), Request("/a%20b", [])],
    ),
    Case(
        "canonical-separator",
        ["--canonical-prefix=true", "--separator=/x/", "--include-headers=X-H", "--ua-capture=^[a-z]+"],
        """\
    req.setCacheKey(.{
        req.scheme(),
        "://",
        req.host().encoded(),
        ":",
        req.port(),
        req.cachekeyUaCapture("/x/", "^[a-z]+"),
        req.cachekeyHeaders("/x/", "X-H"),
        "/x/",
        req.path().encoded(),
    });""",
        [Request("/a", [("X-H", "b, a"), ("User-Agent", "curl/8")]), Request("/a", [])],
    ),
    Case(
        "canonical-uri",
        ["--canonical-prefix=true", "--remove-all-params=true", "--remove-path=true", "--capture-prefix-uri=/^([^?]*)/$1/"],
        '    req.setCacheKey(.{ req.scheme(), "://", req.host().encoded(), ":", req.port(), "/", req.path().encoded() });',
        [Request("/a/b?x=1", []), Request("/a%20b,c~d%3Fe", []), Request("/", [])],
    ),
    Case(
        "pristine-canonical",
        ["--uri-type=pristine", "--canonical-prefix=true"],
        """\
    req.setCacheKey(.{
        ats.pristineUrl(.scheme),
        "://",
        ats.pristineUrl(.host).encoded(),
        ":",
        ats.pristineUrl(.port),
        "/",
        ats.pristineUrl(.path).encoded(),
        "?",
        ats.pristineUrl(.query),
    });""",
        [Request("/a/b?x=1", []), Request("/a%20b", [])],
        one_host=True,
    ),
    Case(
        "pristine",
        ["--uri-type=pristine"],
        """\
    req.setCacheKey(.{ "/", ats.pristineUrl(.host).encoded(), "/", ats.pristineUrl(.port), "/", ats.pristineUrl(.path).encoded(), "?", ats.pristineUrl(.query) });""",
        [Request("/a/b?x=1&&y=%20,~", []), Request("/a%20b,c~d%2Fe", []), Request("/a?", [])],
        one_host=True,
    ),
    Case(
        "include-and-exclude",
        ["--static-prefix=pre", "--include-params=id,x,y", "--exclude-params=x,b"],
        """\
    req.setCacheKey(.{ "/pre/", req.path().encoded(), "?", req.cachekeyQueryUnsorted().only(.{ "id", "x", "y" }).without(.{ "x", "b" }) });""",
        [Request("/a?y=1&x=2&b=3&%69d=4&id=5&y=1&c=6", []), Request("/a?x=1", []), Request("/a?b=1", [])],
    ),
    Case(
        "include-match-and-exclude",
        ["--static-prefix=pre", "--sort-params=true", "--include-match-params=^u", "--exclude-params=uid"],
        """\
    req.setCacheKey(.{ "/pre/", req.path().encoded(), "?", req.cachekeyQuery().without("uid").onlyMatching("^u") });""",
        [Request("/a?uz=1&uid=2&b=3&ua=4&%75id=5&uid2=6", []), Request("/a?uid=1&b=2", [])],
    ),
    Case(
        "all-param-options",
        [
            "--static-prefix=pre",
            "--sort-params=true",
            "--include-params=id",
            "--include-params=v",
            "--include-match-params=^utm_",
            "--include-match-params=^g",
            "--exclude-params=gid",
            "--exclude-match-params=_x$",
        ],
        """\
    req.setCacheKey(.{
        "/pre/",
        req.path().encoded(),
        "?",
        req.cachekeyQuery().only(.{ "id", "v" }).onlyMatching("^utm_").onlyMatching("^g").without("gid").withoutMatching("_x$"),
    });""",
        [
            Request("/a?v=1&utm_x=2&utm_a=3&id=4&gid=5&g=6&b=7&&g_x=8&v=1", []),
            Request("/a?id=1", []),
            Request("/a?g=1", []),
            Request("/a?b=1&gid=2", []),
        ],
    ),
    Case(
        "pristine-include-and-exclude",
        ["--uri-type=pristine", "--static-prefix=pre", "--include-match-params=^[a-c]", "--exclude-params=b"],
        """\
    req.setCacheKey(.{
        "/pre/",
        ats.pristineUrl(.path).encoded(),
        "?",
        ats.pristineUrl(.cachekey_query_unsorted).onlyMatching("^[a-c]").without("b"),
    });""",
        [Request("/a?c=1&b=2&a=3&d=4&%62=5&c=1", [])],
        one_host=True,
    ),
    Case(
        "pristine-sort",
        ["--uri-type=pristine", "--include-headers=X-H", "--sort-params=true", "--exclude-match-params=^utm_"],
        """\
    req.setCacheKey(.{ "/", ats.pristineUrl(.host).encoded(), "/", ats.pristineUrl(.port), req.cachekeyHeaders("/", "X-H"), "/", ats.pristineUrl(.path).encoded(), "?", ats.pristineUrl(.cachekey_query).withoutMatching("^utm_") });""",
        [Request("/a?b=1&&a=1&%75tm_x=1&utm_y=1&b=1", [("X-H", "fr, en")]), Request("/a?utm_x=1", []), Request("/a", [])],
        one_host=True,
    ),
    Case(
        "pristine-unsorted",
        ["--uri-type=pristine", "--static-prefix=pre", "--exclude-params=x"],
        """\
    req.setCacheKey(.{ "/pre/", ats.pristineUrl(.path).encoded(), "?", ats.pristineUrl(.cachekey_query_unsorted).without("x") });""",
        [Request("/a?b=1&&x=1&a=1&b=1&%78=2", [])],
        one_host=True,
    ),
    Case(
        "pristine-capture",
        ["--uri-type=pristine", "--static-prefix=pre", "--capture-path=^(.*)/([^/]+)$", "--remove-all-params=true"],
        """\
    if (ats.pristineUrl(.path).matches("^(.*)/([^/]+)$")) |m| {
        req.setCacheKey(.{ "/pre/", m.group(1).encoded(), "/", m.group(2).encoded() });
    }""",
        [Request("/one?x=1", []), Request("/o%2Fne~/two", [])],
        one_host=True,
    ),
    Case(
        "pristine-whole-url",
        [
            "--uri-type=pristine",
            "--separator=",
            "--remove-all-params=true",
            "--remove-path=true",
            "--capture-prefix-uri=/^([^?]*)/$1/",
        ],
        """\
    if (ats.pristineUrl(.url).matches("^([^?]*)")) |m| {
        req.setCacheKey(.{m.group(1).encoded()});
    }""",
        [Request("/a/b?x=1", []), Request("/a%20b", []), Request("/", [])],
        one_host=True,
    ),
    Case(
        "remove-prefix",
        ["--remove-prefix=true", "--include-headers=X-H"],
        '    req.setCacheKey(.{ req.cachekeyHeaders("/", "X-H"), req.cachekeyPath("/", .path), "?", req.query() });',
        [
            Request("/a?b=1", [("X-H", "v")]),
            Request("/a/b", [("X-H", "x, y")]),
            Request("/a", []),
        ],
    ),
    Case(
        "remove-prefix-capture",
        ["--remove-prefix=true", "--capture-prefix=(.*):(.*)"],
        '    req.setCacheKey(.{ req.cachekeyPath("/", .path), "?", req.query() });',
        [Request("/a?b=1", []), Request("/a/b", [])],
    ),
]

DIFFERENT = [
    Case(
        "lists",
        ["--static-prefix=pre", "--include-headers=X-H"],
        '    req.setCacheKey(.{ "/pre/X-H:", req.header("X-H").encoded(), "/", req.path().encoded() });',
        [
            # cachekey.so takes each value of a list, and each field, apart.
            Request("/a", [("X-H", "fr, en")], "/pre/X-H:en/X-H:fr/base/a", "/pre/X-H:fr%2C%20en/base/a"),
            Request("/a", [("X-H", "b"), ("X-H", "a")], "/pre/X-H:a/X-H:b/base/a", "/pre/X-H:b/base/a"),
            # It skips an empty value.
            Request("/a", [("X-H", "")], "/pre/base/a", "/pre/X-H:/base/a"),
        ],
    ),
    Case(
        "no-match",
        ["--static-prefix=pre", "--capture-path=^base/(z+)$"],
        """\
    if (req.path().matches("^base/(z+)$")) |m| {
        req.setCacheKey(.{ "/pre/", m.group(1).encoded() });
    }""",
        # cachekey.so drops the path when its pattern doesn't match; these
        # rules set no key then, so core's own stays.
        [Request("/zz", [], "/pre/zz", "/pre/zz"), Request("/a", [], "/pre", "{to}a")],
    ),
    Case(
        "empty",
        ["--static-prefix=pre"],
        '    req.setCacheKey(.{ "/pre/", req.path().encoded(), "?", req.query() });',
        # cachekey.so adds no separator for an empty path.
        [Request("/?q=1", [], "/pre?q=1", "/pre/?q=1"), Request("/a", [], "/pre/a", "/pre/a")],
        to_path="",
    ),
    Case(
        "params",
        ["--static-prefix=pre", "--exclude-match-params=^utm_", "--sort-params=true"],
        '    req.setCacheKey(.{ "/pre/", req.path().encoded(), "?", req.sortedQuery().withoutMatching("^utm_") });',
        [
            # cachekey.so orders whole parameters, so '=' sorts after '-' and digits.
            Request("/a?a=1&a1=0&a-b=3", [], "/pre/base/a?a-b=3&a1=0&a=1", "/pre/base/a?a=1&a-b=3&a1=0"),
            # It keeps one of equal parameters, and an empty one.
            Request("/a?a=1&a=1", [], "/pre/base/a?a=1", "/pre/base/a?a=1&a=1"),
            Request("/a?a&&b", [], "/pre/base/a?&a&b", "/pre/base/a?a&b"),
            # It matches a name as sent.
            Request("/a?%75tm_x=1&a=1", [], "/pre/base/a?%75tm_x=1&a=1", "/pre/base/a?a=1"),
        ],
    ),
]

PARENT_SELECTION = [
    Case(
        "parent-url",
        ["--key-type=parent_selection_url", "--sort-params=true", "--exclude-params=x"],
        """\
    req.setParentSelectionUrl("/replaced");
    req.setParentSelectionUrl(.{ "/", req.host().encoded(), "/", req.port(), "/", req.path().encoded(), "?", req.cachekeyQuery().without("x") });""",
        [Request("/a%20b,c?x=1&b=2&a=1", []), Request("/a", [])],
    ),
    Case(
        "parent-url-canonical",
        ["--key-type=parent_selection_url", "--canonical-prefix=true", "--include-headers=X-H"],
        """\
    req.setParentSelectionUrl(.{
        req.scheme(),
        "://",
        req.host().encoded(),
        ":",
        req.port(),
        req.cachekeyHeaders("/", "X-H"),
        "/",
        req.path().encoded(),
        "?",
        req.query(),
    });""",
        [Request("/a?b=1&a=2", [("X-H", "fr, en")]), Request("/a", [])],
    ),
    Case(
        "parent-url-and-cache-key",
        ["--key-type=parent_selection_url,cache_key", "--static-prefix=pre", "--remove-all-params=true"],
        """\
    req.setParentSelectionUrl(.{ "/pre/", req.path().encoded() });
    req.setCacheKey(.{ "/pre/", req.path().encoded() });""",
        [Request("/a?b=1", [])],
    ),
]

# Each request's path is empty in the URL the key reads.
EMPTY_PATH = [
    Case(
        "empty-default",
        [],
        """\
    req.setCacheKey(.{ "/", req.host().encoded(), "/", req.port(), req.cachekeyPath("/", .path), "?", req.query() });""",
        [Request("/", []), Request("/?q=1", [])],
        to_path="",
    ),
    Case(
        "empty-separator",
        ["--static-prefix=pre", "--separator=/|", "--include-headers=X-H", "--sort-params=true"],
        """\
    req.setCacheKey(.{ "/|pre", req.cachekeyHeaders("/|", "X-H"), req.cachekeyPath("/|", .path), "?", req.cachekeyQuery() });""",
        [Request("/", []), Request("/?b=1&a=2", [("X-H", "h")])],
        to_path="",
    ),
    Case(
        "empty-pristine",
        ["--static-prefix=pristine", "--uri-type=pristine"],
        '    req.setCacheKey(.{ "/pristine", req.cachekeyPath("/", .pristine_path), "?", ats.pristineUrl(.query) });',
        [Request("/", []), Request("/?q=1", [])],
    ),
]

# A remap rule's own key and parent selection URL, beside the global ones.
OWN_KEYS = """\
    req.setCacheKey("/own");
    req.setParentSelectionUrl("/own");"""


@dataclass
class GlobalCase:
    """A cachekey.so line in plugin.config and the post_remap rules that stand for it."""

    name: str
    cachekey: list[str]
    rules: str


GLOBAL = [
    GlobalCase(
        "default",
        ["--include-headers=X-H", "--sort-params=true", "--exclude-params=x"],
        """\
    req.setCacheKey(.{
        "/",
        req.host().encoded(),
        "/",
        req.port(),
        req.cachekeyHeaders("/", "X-H"),
        "/",
        req.path().encoded(),
        "?",
        req.cachekeyQuery().without("x"),
    });""",
    ),
    GlobalCase(
        "pristine",
        ["--uri-type=pristine", "--static-prefix=pre"],
        '    req.setCacheKey(.{ "/pre/", ats.pristineUrl(.path).encoded(), "?", ats.pristineUrl(.query) });',
    ),
    GlobalCase(
        "both-keys",
        ["--key-type=cache_key,parent_selection_url", "--static-prefix=pre", "--remove-all-params=true"],
        """\
    req.setCacheKey(.{ "/pre/", req.path().encoded() });
    req.setParentSelectionUrl(.{ "/pre/", req.path().encoded() });""",
    ),
]


class Origin(http.server.ThreadingHTTPServer):
    """An origin that gives every path a cacheable response and counts the requests."""

    daemon_threads = True

    def __init__(self) -> None:
        """Listen on a free loopback port."""

        super().__init__(("127.0.0.1", 0), OriginHandler)
        self.served = 0


class OriginHandler(http.server.BaseHTTPRequestHandler):
    """Answer one GET for Origin."""

    server: Origin
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        """Send the response to a GET."""

        self.server.served += 1
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.send_header("Cache-Control", "max-age=300")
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


def debug_headers(ats: ATS, host: str, target: str, headers: Headers) -> dict[str, str]:
    """Send one request and return the keys xdebug reports for it, by lowercase header name.

    The request goes over a socket because curl rewrites some targets and
    headers.

    :param ats: The Traffic Server under test.
    :param host: The Host header, which picks the remap rule.
    :param target: The path and query, as sent.
    :param headers: Extra header lines, sent as Latin-1.
    """

    lines = [f"GET {target} HTTP/1.1", f"Host: {host}", "X-Debug: x-cache-key, x-parentselection-key", "Connection: close"]
    lines += [f"{name}: {value}" for name, value in headers]
    with socket.create_connection(("127.0.0.1", ats.http_port), timeout=20) as client:
        client.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
        received = b""
        while chunk := client.recv(65536):
            received += chunk
    head = received.partition(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
    assert " 200 " in head[0], f"{host} {target} {headers}: {head}"
    found = {}
    for line in head[1:]:
        name, _, value = line.partition(": ")
        if name.lower() in ("x-cache-key", "x-parentselection-key"):
            found[name.lower()] = value
    assert "x-cache-key" in found, f"no X-Cache-Key for {host} {target}: {head}"
    return found


def cache_key(ats: ATS, host: str, target: str, headers: Headers) -> str:
    """Send one request and return the cache key xdebug reports for it.

    :param ats: The Traffic Server under test.
    :param host: The Host header, which picks the remap rule.
    :param target: The path and query, as sent.
    :param headers: Extra header lines, sent as Latin-1.
    """

    return debug_headers(ats, host, target, headers)["x-cache-key"]


def send(ats: ATS, case: Case, plugin: str, target: str, headers: Headers) -> str:
    """Send one request keyed by one of the plugins and return its cache key.

    :param ats: The Traffic Server under test.
    :param case: The case whose rules handle it.
    :param plugin: The plugin, cachekey or zig-dsl.
    :param target: The path and query, as sent.
    :param headers: Extra header lines.
    """

    if case.one_host:
        return cache_key(ats, f"{case.name}.example", target, [*headers, ("X-Plugin", plugin)])
    return cache_key(ats, f"{plugin}-{case.name}.example", target, headers)


def start_ats(ats_factory: ATSFactory, curl: Curl, origin: Origin, cases: list[Case]) -> ATS:
    """Start a Traffic Server with two remap rules per case, differing only in the plugin.

    :param ats_factory: Factory for the Traffic Server under test.
    :param curl: Transport-aware curl command runner.
    :param origin: The origin every rule maps to.
    :param cases: The cases, which name the rules' hosts.
    """

    if curl.uses_uds:
        pytest.skip("the requests need a TCP port")
    ats = ats_factory.create("ts-cachekey", enable_cache=True)
    for plugin in ("zig_dsl.so", "cachekey.so", "xdebug.so"):
        if not ats.plugin_exists(plugin):
            pytest.skip(f"{plugin} is required")
    ats.plugin_config.add_line("xdebug.so --enable=x-cache-key,x-parentselection-key")
    ats.write_config_file("port.zig", RULES % f"    req.setPort({origin.server_address[1]});")
    for case in cases:
        for name, text in case.files.items():
            ats.write_config_file(name, text)
        to = f"http://127.0.0.1:{origin.server_address[1]}/{case.to_path}"
        set_port = ""
        if not case.has_port:
            to = f"http://127.0.0.1/{case.to_path}"
            set_port = " @plugin=zig_dsl.so @pparam=port.zig"
        if case.one_host:
            args = ", ".join(json.dumps(arg) for arg in case.cachekey)
            ats.write_config_file(f"{case.name}.zig", ONE_HOST_RULES % (args, case.rules))
            ats.remap_config.add_line(f"map http://{case.name}.example/ {to} @plugin=zig_dsl.so @pparam={case.name}.zig")
            continue
        ats.write_config_file(f"{case.name}.zig", RULES % case.rules)
        args = " ".join(f"@pparam={arg}" for arg in case.cachekey)
        ats.remap_config.add_line(f"map http://cachekey-{case.name}.example/ {to} @plugin=cachekey.so {args}{set_port}")
        ats.remap_config.add_line(
            f"map http://zig-dsl-{case.name}.example/ {to} @plugin=zig_dsl.so @pparam={case.name}.zig{set_port}"
        )
    ats.start()
    return ats


def test_zig_dsl_cachekey_same(ats_factory: ATSFactory, curl: Curl, origin: Origin) -> None:
    """Verify an object stored through either plugin's key is a hit through the other's.

    :param ats_factory: Factory for the Traffic Server under test.
    :param curl: Transport-aware curl command runner.
    :param origin: The origin both remap rules of a case map to.
    """

    ats = start_ats(ats_factory, curl, origin, SAME)
    for case in SAME:
        for number, request in enumerate(case.requests):
            for first, second in (("cachekey", "zig-dsl"), ("zig-dsl", "cachekey")):
                # A path of its own, so nothing else can have stored it.
                target = f"/{case.name}-{number}-{first}{request.target}"
                served = origin.served
                stored = send(ats, case, first, target, request.headers)
                assert origin.served == served + 1, f"{first} {target} {request.headers} was already stored as {stored}"
                found = send(ats, case, second, target, request.headers)
                assert found == stored, f"{first}, then {second}: {target} {request.headers}"
                assert origin.served == served + 1, f"{second} missed what {first} stored as {stored}"


def test_zig_dsl_cachekey_different(ats_factory: ATSFactory, curl: Curl, origin: Origin) -> None:
    """Verify the keys where the documentation says the two plugins differ.

    :param ats_factory: Factory for the Traffic Server under test.
    :param curl: Transport-aware curl command runner.
    :param origin: The origin both remap rules of a case map to.
    """

    ats = start_ats(ats_factory, curl, origin, DIFFERENT)
    for case in DIFFERENT:
        for request in case.requests:
            assert cache_key(ats, f"cachekey-{case.name}.example", request.target, request.headers) == request.cachekey_key
            expected = request.zig_dsl_key.format(to=f"http://127.0.0.1:{origin.server_address[1]}/{case.to_path}")
            assert cache_key(ats, f"zig-dsl-{case.name}.example", request.target, request.headers) == expected


def test_zig_dsl_cachekey_empty_path(ats_factory: ATSFactory, curl: Curl, origin: Origin) -> None:
    """Verify cachekeyPath() gives cachekey.so's key for an empty path, and for one that isn't.

    :param ats_factory: Factory for the Traffic Server under test.
    :param curl: Transport-aware curl command runner.
    :param origin: The origin both remap rules of a case map to.
    """

    ats = start_ats(ats_factory, curl, origin, EMPTY_PATH)
    for case in EMPTY_PATH:
        for request in [*case.requests, Request("/a%20b,c?q=1", [])]:
            served = origin.served
            stored = send(ats, case, "cachekey", request.target, request.headers)
            assert origin.served == served + 1, f"{case.name} {request} was already stored as {stored}"
            assert send(ats, case, "zig-dsl", request.target, request.headers) == stored, f"{case.name} {request}"
            assert origin.served == served + 1, f"zig_dsl missed what cachekey.so stored as {stored}"


def test_zig_dsl_parent_selection_url(ats_factory: ATSFactory, curl: Curl, origin: Origin) -> None:
    """Verify both plugins set the same parent selection URL, and the same cache key or none.

    :param ats_factory: Factory for the Traffic Server under test.
    :param curl: Transport-aware curl command runner.
    :param origin: The origin both remap rules of a case map to.
    """

    ats = start_ats(ats_factory, curl, origin, PARENT_SELECTION)
    for case in PARENT_SELECTION:
        for request in case.requests:
            expected = debug_headers(ats, f"cachekey-{case.name}.example", request.target, request.headers)
            assert "x-parentselection-key" in expected, f"cachekey.so set no URL for {case.name} {request}"
            assert debug_headers(ats, f"zig-dsl-{case.name}.example", request.target, request.headers) == expected, case.name


@pytest.fixture
def parents() -> Iterator[list[Origin]]:
    """Run two origins for one test, as the parents a request can go to."""

    servers = [Origin(), Origin()]
    threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in servers]
    for thread in threads:
        thread.start()
    yield servers
    for server, thread in zip(servers, threads):
        server.shutdown()
        server.server_close()
        thread.join()


def status(ats: ATS, host: str, target: str, headers: Headers) -> int:
    """Send one request and return its response's status.

    :param ats: The Traffic Server under test.
    :param host: The Host header, which picks the remap rule.
    :param target: The path and query, as sent.
    :param headers: Extra header lines, sent as Latin-1.
    """

    lines = [f"GET {target} HTTP/1.1", f"Host: {host}", "Connection: close"]
    lines += [f"{name}: {value}" for name, value in headers]
    with socket.create_connection(("127.0.0.1", ats.http_port), timeout=20) as client:
        client.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
        received = b""
        while chunk := client.recv(65536):
            received += chunk
    return int(received.split(b" ", 2)[1])


def test_zig_dsl_parent_choice(ats_factory: ATSFactory, curl: Curl, parents: list[Origin]) -> None:
    """Verify both plugins' parent selection URLs send a request to the same parent.

    The key holds only the X-H header, so the requests for one value, whatever
    their paths, must all reach one parent under consistent hashing, and the
    values must between them reach both.

    :param ats_factory: Factory for the Traffic Server under test.
    :param curl: Transport-aware curl command runner.
    :param parents: The two parents.
    """

    if curl.uses_uds:
        pytest.skip("the requests need a TCP port")
    ats = ats_factory.create("ts-parent-choice")
    for plugin in ("zig_dsl.so", "cachekey.so"):
        if not ats.plugin_exists(plugin):
            pytest.skip(f"{plugin} is required")
    ats.records.update({"proxy.config.http.parent_proxy.self_detect": 0})
    # The hash ring places a parent by its name, so the two need names of their own.
    listed = ",".join(f"127.0.0.1:{parent.server_address[1]}|1.0&parent{i}" for i, parent in enumerate(parents))
    ats.parent_config.add_line(
        f'dest_domain=origin.example parent="{listed}" round_robin=consistent_hash go_direct=false parent_is_proxy=false'
    )
    ats.write_config_file("choice.zig", RULES % '    req.setParentSelectionUrl(.{ "/pre", req.cachekeyHeaders("/", "X-H") });')
    args = " ".join(
        f"@pparam={arg}"
        for arg in ("--key-type=parent_selection_url", "--static-prefix=pre", "--include-headers=X-H", "--remove-path=true")
    )
    # The parents stand in for this origin, which has no address.
    to = "http://origin.example/"
    ats.remap_config.add_line(f"map http://cachekey-choice.example/ {to} @plugin=cachekey.so {args}")
    ats.remap_config.add_line(f"map http://zig-dsl-choice.example/ {to} @plugin=zig_dsl.so @pparam=choice.zig")
    ats.start()
    chosen = set()
    for value in range(12):
        reached = set()
        for number in range(2):
            for plugin in ("cachekey", "zig-dsl"):
                before = [parent.served for parent in parents]
                target = f"/{plugin}-{value}-{number}"
                assert status(ats, f"{plugin}-choice.example", target, [("X-H", f"v{value}")]) == 200, target
                reached |= {i for i, parent in enumerate(parents) if parent.served != before[i]}
        assert len(reached) == 1, f"X-H: v{value} reached parents {reached}"
        chosen |= reached
    assert chosen == {0, 1}, f"every value reached parent {chosen}"


@pytest.mark.parametrize("case", GLOBAL, ids=[case.name for case in GLOBAL])
def test_zig_dsl_cachekey_global(ats_factory: ATSFactory, curl: Curl, origin: Origin, case: GlobalCase) -> None:
    """Verify post_remap rules in plugin.config set the keys a cachekey.so line there does.

    :param ats_factory: Factory for the Traffic Servers under test, one for each plugin.
    :param curl: Transport-aware curl command runner.
    :param origin: The origin every rule maps to.
    :param case: The cachekey.so line and the rules.
    """

    if curl.uses_uds:
        pytest.skip("the requests need a TCP port")
    to = f"http://127.0.0.1:{origin.server_address[1]}"
    servers = []
    for plugin, line in (("cachekey", " ".join(["cachekey.so", *case.cachekey])), ("zig-dsl", "zig_dsl.so global.zig")):
        ats = ats_factory.create(f"ts-{plugin}-{case.name}", enable_cache=True)
        for name in ("zig_dsl.so", "cachekey.so", "xdebug.so"):
            if not ats.plugin_exists(name):
                pytest.skip(f"{name} is required")
        ats.records.update({"proxy.config.url_remap.remap_required": 0})
        ats.plugin_config.add_line("xdebug.so --enable=x-cache-key,x-parentselection-key")
        ats.plugin_config.add_line(line)
        ats.write_config_file("global.zig", (RULES % case.rules).replace("fn remap(", "fn post_remap("))
        ats.write_config_file("own.zig", RULES % OWN_KEYS)
        ats.remap_config.add_line(f"map http://plain.example/ {to}/base/")
        ats.remap_config.add_line(f"map http://own.example/ {to}/base/ @plugin=zig_dsl.so @pparam=own.zig")
        if plugin == "cachekey":
            # It logs this where a remap rule has set the key already.
            ats.allow_errors(r"\(cachekey\) failed to set cache key for url ")
        ats.start()
        servers.append(ats)

    # No remap rule matches the origin's own address.
    for host in ("plain.example", "own.example", f"127.0.0.1:{origin.server_address[1]}"):
        for target, headers in (("/a%20b?x=1&b=2&a=1", [("X-H", "fr, en")]), ("/a", [])):
            expected, found = (debug_headers(ats, host, target, headers) for ats in servers)
            assert found == expected, f"{host} {target}"
            # A remap rule's cache key stays, and the last parent selection URL counts.
            assert (found["x-cache-key"] == "/own") == (host == "own.example"), f"{host} {target}: {found}"
            if case.name == "both-keys":
                assert found["x-parentselection-key"].startswith("/pre/"), f"{host} {target}: {found}"
