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
"""End-to-end benchmarks of zig_dsl against header_rewrite, Lua, Cripts and Prism, as reported in BENCHMARKS.md.

Every command builds a runroot from an installed Traffic Server under the work
directory, writes the rulesets and remap rules there, and starts and stops its
own traffic_server, so the installation itself is never changed.

    equiv     Sends the same requests through header_rewrite and each other
              engine to an echo origin and compares what came back.
    request   CPU time and requests per second per request, under h2load.
    load      Time to load remap.config with 500 instances of each ruleset.
"""

from __future__ import annotations

import argparse
import glob
import http.client
import http.server
import re
import shutil
import statistics
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path

PROXY_PORT = 18080
ORIGIN_PORT = 18081
LOAD_INSTANCES = 500

EXAMPLE_ZIG = """\
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    if (req.path().startsWith("static/") or req.path().endsWith(".css")) {
        req.setHeader("X-Route", "static");
    } else if (req.method().eql("POST") and req.header("Content-Type").startsWithNoCase("application/json")) {
        req.setHeader("X-Route", "api");
        req.rmHeader("Cookie");
    } else {
        req.setHeader("X-Route", "web");
    }
    req.addHeader("X-Request-Info", .{ "m=", req.method(), ";p=", req.path() });
    if (req.header("X-Debug").exists()) {
        req.setHeader("X-Dbg", "1");
    }
}
"""

EXAMPLE_CONF = """\
cond %{REMAP_PSEUDO_HOOK} [AND]
cond %{CLIENT-URL:PATH} ="static/" [PRE,OR]
cond %{CLIENT-URL:PATH} =".css" [SUF]
  set-header X-Route "static"
elif
  cond %{METHOD} ="POST" [AND]
  cond %{CLIENT-HEADER:Content-Type} ="application/json" [PRE,NOCASE]
    set-header X-Route "api"
    rm-header Cookie
else
  set-header X-Route "web"

cond %{REMAP_PSEUDO_HOOK}
  add-header X-Request-Info "m=%{METHOD};p=%{CLIENT-URL:PATH}"

cond %{REMAP_PSEUDO_HOOK} [AND]
cond %{CLIENT-HEADER:X-Debug} ="" [NOT]
  set-header X-Dbg "1"
"""

# Patterns with captures, the most common use of regular expressions in
# header_rewrite. The benchmark's request, /static/app.css, takes the first
# branch, so both engines match a pattern and build a value from its groups.
# header_rewrite ends a pattern at its next '/', so the slash is \\x2f.
REGEX_ZIG = """\
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    if (req.path().matches("^static\\\\x2f([a-z]+)\\\\.(css|js)$")) |m| {
        req.setHeader("X-Asset", .{ m.group(1), ":", m.group(2) });
    } else if (req.header("User-Agent").matchesNoCase("bot|crawler")) {
        req.setHeader("X-Robot", "1");
    }
}
"""

REGEX_CONF = """\
cond %{REMAP_PSEUDO_HOOK} [AND]
cond %{CLIENT-URL:PATH} /^static\\x2f([a-z]+)\\.(css|js)$/
  set-header X-Asset "%{LAST-CAPTURE:1}:%{LAST-CAPTURE:2}"
elif
  cond %{CLIENT-HEADER:User-Agent} /bot|crawler/ [NOCASE]
    set-header X-Robot "1"
"""


# Each of these exercises one feature added after the first comparison, in
# the form the zig_dsl doc's header_rewrite table gives. Their requests are
# in WORKLOADS.
COOKIE_ZIG = """\
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    if (req.cookie("session").eql("abc")) {
        req.setHeader("X-Session", "valid");
        req.setCookie("lang", "en");
    } else {
        req.rmCookie("session");
    }
}
"""

COOKIE_CONF = """\
cond %{REMAP_PSEUDO_HOOK} [AND]
cond %{COOKIE:session} ="abc"
  set-header X-Session "valid"
  set-cookie lang en
else
  rm-cookie session
"""

QUERY_ZIG = """\
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    if (req.queryParam("v").eql("2")) {
        req.setHeader("X-Version", "2");
    }
    req.rmQueryParam(.{ "utm_source", "utm_medium" });
}
"""

QUERY_CONF = """\
cond %{REMAP_PSEUDO_HOOK} [AND]
cond %{CLIENT-URL:QUERY:v} ="2"
  set-header X-Version "2"

cond %{REMAP_PSEUDO_HOOK}
  rm-destination QUERY utm_source,utm_medium
"""

URL_ZIG = """\
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    if (req.path().startsWith("static/")) {
        req.setPath(.{ "v2/", req.path() });
    }
}
"""

URL_CONF = """\
cond %{REMAP_PSEUDO_HOOK} [AND]
cond %{CLIENT-URL:PATH} ="static/" [PRE]
  set-destination PATH "v2/%{CLIENT-URL:PATH}"
"""

IP_ZIG = """\
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    if (req.clientIp().inCidr(.{ "10.0.0.0/8", "192.168.0.0/16", "127.0.0.0/8" })) {
        req.setHeader("X-Internal", "1");
    }
    req.setHeader("X-Real-IP", req.clientIp());
}
"""

IP_CONF = """\
cond %{REMAP_PSEUDO_HOOK} [AND]
cond %{IP:CLIENT} {10.0.0.0/8,192.168.0.0/16,127.0.0.0/8}
  set-header X-Internal "1"

cond %{REMAP_PSEUDO_HOOK}
  set-header X-Real-IP %{IP:CLIENT}
"""

# Time conditions; header_rewrite takes --timezone=GMT (see HR_OPTIONS),
# since zig_dsl's times are always UTC.
TIME_ZIG = """\
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    if (ats.now().weekday().in(0, 6) and ats.now().hour().in(0, 23)) {
        req.setHeader("X-Window", "open");
    }
}
"""

TIME_CONF = """\
cond %{REMAP_PSEUDO_HOOK} [AND]
cond %{NOW:WEEKDAY} <7 [AND]
cond %{NOW:HOUR} <24
  set-header X-Window "open"
"""


def headers_rules(n: int) -> tuple[str, str]:
    """n unconditional header sets and two removals, as zig_dsl and header_rewrite rules."""

    zig = ['const ats = @import("ats");', "pub fn remap(req: ats.ClientRequest) void {"]
    conf = ["cond %{REMAP_PSEUDO_HOOK}"]
    for i in range(n):
        zig.append(f'    req.setHeader("X-Set-{i}", "value-{i}");')
        conf.append(f'  set-header X-Set-{i} "value-{i}"')
    zig += ['    req.rmHeader("X-Debug");', '    req.rmHeader("Cookie");', "}"]
    conf += ["  rm-header X-Debug", "  rm-header Cookie"]
    return "\n".join(zig) + "\n", "\n".join(conf) + "\n"


# Security headers on successful responses to the client, in the
# send_response hook rather than remap.
RESPONSE_ZIG = """\
const ats = @import("ats");

pub fn send_response(resp: ats.ClientResponse) void {
    if (resp.status().in(200, 299)) {
        resp.setHeader("Strict-Transport-Security", "max-age=63072000");
        resp.setHeader("X-Content-Type-Options", "nosniff");
        resp.setHeader("X-Frame-Options", "DENY");
        resp.setHeader("Referrer-Policy", "no-referrer");
    }
    resp.rmHeader("X-Powered-By");
}
"""

RESPONSE_CONF = """\
cond %{SEND_RESPONSE_HDR_HOOK} [AND]
cond %{STATUS} >199 [AND]
cond %{STATUS} <300
  set-header Strict-Transport-Security "max-age=63072000"
  set-header X-Content-Type-Options "nosniff"
  set-header X-Frame-Options "DENY"
  set-header Referrer-Policy "no-referrer"

cond %{SEND_RESPONSE_HDR_HOOK}
  rm-header X-Powered-By
"""

# These two answer the client themselves, so their rules have no statichit.
REDIRECT_ZIG = """\
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    req.redirect(301, .{ "https://www.example.com/", req.path(), req.querySuffix() });
}
"""

REDIRECT_CONF = """\
cond %{REMAP_PSEUDO_HOOK}
  set-redirect 301 "https://www.example.com/%{CLIENT-URL:PATH}" [QSA]
"""

# header_rewrite's body is text/html, so zig_dsl names the same type.
RESPOND_ZIG = """\
const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    if (req.path().startsWith("static/")) {
        req.respond(403, "denied", "text/html");
    }
}
"""

RESPOND_CONF = """\
cond %{REMAP_PSEUDO_HOOK} [AND]
cond %{CLIENT-URL:PATH} ="static/" [PRE]
  set-status 403
  set-body "denied"
"""

# Cripts versions of the rulesets Cripts can express in the same shape:
# C++ compiled into a remap plugin of its own. They are built only with
# --cripts (see build_cripts).
CRIPTS_PREAMBLE = "#include <cripts/Preamble.hpp>\n#include <strings.h>\n\n"
CRIPTS_EPILOGUE = "\n#include <cripts/Epilogue.hpp>\n"

CRIPTS = {
    "example": """\
do_remap()
{
  borrow req = cripts::Client::Request::Get();
  borrow url = cripts::Client::URL::Get();
  cripts::string_view path = url.path.GetSV();
  cripts::string_view method = req.method.GetSV();
  cripts::string_view type = req["Content-Type"].GetSV();

  if (path.starts_with("static/") || path.ends_with(".css")) {
    req["X-Route"] = "static";
  } else if (method == "POST" && 16 <= type.size() && strncasecmp(type.data(), "application/json", 16) == 0) {
    req["X-Route"] = "api";
    req["Cookie"] = "";
  } else {
    req["X-Route"] = "web";
  }
  req["X-Request-Info"] = fmt::format("m={};p={}", method, path);
  if (!req["X-Debug"].GetSV().empty()) {
    req["X-Dbg"] = "1";
  }
}
""",
    "regex": """\
do_remap()
{
  static cripts::Matcher::PCRE asset("^static/([a-z]+)\\\\.(css|js)$");
  static cripts::Matcher::PCRE robot("bot|crawler", PCRE2_CASELESS);
  borrow req = cripts::Client::Request::Get();
  borrow url = cripts::Client::URL::Get();

  if (auto m = asset.Match(url.path.GetSV()); m) {
    req["X-Asset"] = fmt::format("{}:{}", m[1], m[2]);
  } else if (robot.Match(req["User-Agent"].GetSV())) {
    req["X-Robot"] = "1";
  }
}
""",
    "response": """\
do_send_response()
{
  borrow resp = cripts::Client::Response::Get();

  if (200 <= resp.status && resp.status < 300) {
    resp["Strict-Transport-Security"] = "max-age=63072000";
    resp["X-Content-Type-Options"] = "nosniff";
    resp["X-Frame-Options"] = "DENY";
    resp["Referrer-Policy"] = "no-referrer";
  }
  resp["X-Powered-By"] = "";
}
""",
}


def cripts_route(n: int) -> str:
    """The route table as a Cript: an if/else-if chain on X-Tenant."""

    body = [
        "do_remap()",
        "{",
        "  borrow req = cripts::Client::Request::Get();",
        '  cripts::string_view tenant = req["X-Tenant"].GetSV();',
        "",
    ]
    for i in range(n):
        body.append(f'  {"" if i == 0 else "} else "}if (tenant == "tenant-{i}") {{')
        body.append(f'    req["X-Backend"] = "pool-{i}";')
    body += ["  }", "}"]
    return "\n".join(body) + "\n"


def cripts_headers(n: int) -> str:
    """The header-writing ruleset as a Cript."""

    body = ["do_remap()", "{", "  borrow req = cripts::Client::Request::Get();", ""]
    body += [f'  req["X-Set-{i}"] = "value-{i}";' for i in range(n)]
    body += ['  req["X-Debug"] = "";', '  req["Cookie"] = "";', "}"]
    return "\n".join(body) + "\n"


def cripts_heavy() -> str:
    """heavy.rw4u as a Cript, the patterns compiled once, as statics."""

    body = ["do_remap()", "{"]
    body += [f'  static cripts::Matcher::PCRE re{i}("^r{i}/([^.]+)\\\\.ts$");' for i in range(8)]
    body += [
        "  borrow req = cripts::Client::Request::Get();",
        "  borrow url = cripts::Client::URL::Get();",
        "",
    ]
    for i in range(8):
        body += [f'  if (req["X-H{i}"].GetSV() == "v{i}") {{', f'    req["X-Eq{i}"] = "1";', "  }"]
    for i in range(8):
        body += [f'  if (url.path.GetSV().starts_with("p{i}/")) {{', f'    req["X-Pre{i}"] = "1";', "  }"]
    for i in range(8):
        body += [f"  if (auto m = re{i}.Match(url.path.GetSV()); m) {{", f'    req["X-Re{i}"] = m[1];', "  }"]
    for i in range(8):
        body += [
            f'  if (auto v = req["X-H{i}"].GetSV(); v == "a{i}" || v == "b{i}" || v == "v{i}") {{',
            f'    req["X-In{i}"] = "1";',
            "  }",
        ]
    body += [
        "}",
        "",
        "do_send_request()",
        "{",
        "  borrow sreq = cripts::Server::Request::Get();",
        "  borrow req = cripts::Client::Request::Get();",
        "",
    ]
    body += [f'  sreq["X-S{i}"] = fmt::format("s{i}-{{}}", req["X-H{i}"].GetSV());' for i in range(4)]
    body += [
        "}",
        "",
        "do_send_response()",
        "{",
        "  borrow resp = cripts::Client::Response::Get();",
        "  borrow req = cripts::Client::Request::Get();",
        "",
    ]
    body += [f'  resp["X-T{i}"] = fmt::format("t{i}-{{}}", req["X-H{i}"].GetSV());' for i in range(10)]
    body.append("}")
    return "\n".join(body) + "\n"


CRIPTS["route40"] = cripts_route(40)
CRIPTS["headers20"] = cripts_headers(20)
CRIPTS["heavy"] = cripts_heavy()

# Cripts has no cookie API, so the Cript parses and rebuilds the header the
# way header_rewrite's cookie operators do.
CRIPTS["cookie"] = """\
static cripts::string_view
cookie_value(cripts::string_view cookies, cripts::string_view name)
{
  while (!cookies.empty()) {
    cripts::string_view pair = cookies.substr(0, cookies.find(';'));
    cookies.remove_prefix(pair.size() < cookies.size() ? pair.size() + 1 : pair.size());
    while (pair.starts_with(' ')) {
      pair.remove_prefix(1);
    }
    if (pair.size() > name.size() && pair.starts_with(name) && pair[name.size()] == '=') {
      return pair.substr(name.size() + 1);
    }
  }
  return {};
}

static cripts::string
without_cookie(cripts::string_view cookies, cripts::string_view name)
{
  cripts::string kept;

  while (!cookies.empty()) {
    cripts::string_view pair = cookies.substr(0, cookies.find(';'));
    cookies.remove_prefix(pair.size() < cookies.size() ? pair.size() + 1 : pair.size());
    while (pair.starts_with(' ')) {
      pair.remove_prefix(1);
    }
    if (!(pair.size() > name.size() && pair.starts_with(name) && pair[name.size()] == '=')) {
      kept += kept.empty() ? "" : "; ";
      kept += pair;
    }
  }
  return kept;
}

do_remap()
{
  borrow req = cripts::Client::Request::Get();
  cripts::string_view cookies = req["Cookie"].GetSV();

  if (cookie_value(cookies, "session") == "abc") {
    req["X-Session"] = "valid";
    req["Cookie"] = fmt::format("{}; lang=en", cookies);
  } else {
    req["Cookie"] = without_cookie(cookies, "session");
  }
}
"""

CRIPTS["query"] = """\
do_remap()
{
  borrow req = cripts::Client::Request::Get();
  borrow url = cripts::Client::URL::Get();

  if (url.query["v"].GetSV() == "2") {
    req["X-Version"] = "2";
  }
  url.query.Erase({"utm_source", "utm_medium"});
  // Erase marks only the query as changed, and the remap epilogue writes
  // the URL back only when the URL itself is marked, so flush it here.
  url.query.Flush();
}
"""

CRIPTS["url"] = """\
do_remap()
{
  borrow url = cripts::Client::URL::Get();
  cripts::string_view path = url.path.GetSV();

  if (path.starts_with("static/")) {
    url.path = fmt::format("v2/{}", path);
  }
}
"""

CRIPTS["ip"] = """\
do_remap()
{
  static cripts::Matcher::Range::IP internal({"10.0.0.0/8", "192.168.0.0/16", "127.0.0.0/8"});
  borrow req = cripts::Client::Request::Get();
  borrow conn = cripts::Client::Connection::Get();
  auto ip = conn.IP();

  if (internal.Contains(ip)) {
    req["X-Internal"] = "1";
  }
  req["X-Real-IP"] = ip.GetSV();
}
"""

CRIPTS["time"] = """\
do_remap()
{
  borrow req = cripts::Client::Request::Get();
  auto now = cripts::Time::UTC::Now();

  // WeekDay() counts Sunday as 1, where header_rewrite counts it as 0.
  if (now.WeekDay() - 1 < 7 && now.Hour() < 24) {
    req["X-Window"] = "open";
  }
}
"""

# A Cript redirects by failing the request with a 3xx: Traffic Server then
# answers with the request's URL as the Location, so the Cript rewrites it.
CRIPTS["redirect"] = """\
do_remap()
{
  borrow url = cripts::Client::URL::Get();

  url.scheme = "https";
  url.host = "www.example.com";
  // The request URL has the map's target port by now; 0 removes it.
  url.port = 0;
  cripts::Error::Status::Set(301);
}
"""

# Lua versions, for the Lua plugin (tslua.so), which runs each request in
# one of a pool of LuaJIT states. Lua has no PCRE, so the regex ruleset uses
# Lua patterns and string searches for the same matches.
LUA = {
    "example": """\
function do_remap()
  local req = ts.client_request
  local path = string.sub(req.get_uri(), 2)
  local method = req.get_method()
  local ctype = req.header["Content-Type"]

  if string.sub(path, 1, 7) == "static/" or string.sub(path, -4) == ".css" then
    req.header["X-Route"] = "static"
  elseif method == "POST" and ctype and string.lower(string.sub(ctype, 1, 16)) == "application/json" then
    req.header["X-Route"] = "api"
    req.header["Cookie"] = nil
  else
    req.header["X-Route"] = "web"
  end
  req.header["X-Request-Info"] = "m=" .. method .. ";p=" .. path
  if req.header["X-Debug"] then
    req.header["X-Dbg"] = "1"
  end
  return 0
end
""",
    "regex": """\
function do_remap()
  local req = ts.client_request
  local name, ext = string.match(req.get_uri(), "^/static/([a-z]+)%.([a-z]+)$")

  if name and (ext == "css" or ext == "js") then
    req.header["X-Asset"] = name .. ":" .. ext
  else
    local ua = string.lower(req.header["User-Agent"] or "")
    if string.find(ua, "bot", 1, true) or string.find(ua, "crawler", 1, true) then
      req.header["X-Robot"] = "1"
    end
  end
  return 0
end
""",
    "cookie": """\
function do_remap()
  local req = ts.client_request
  local cookies = req.header["Cookie"] or ""
  local session

  for name, value in string.gmatch(cookies, "([^=;%s]+)=([^;]*)") do
    if name == "session" then
      session = value
      break
    end
  end
  if session == "abc" then
    req.header["X-Session"] = "valid"
    req.header["Cookie"] = cookies .. "; lang=en"
  else
    local kept = {}
    for pair in string.gmatch(cookies, "[^;]+") do
      pair = string.match(pair, "^%s*(.-)$")
      if not string.match(pair, "^session=") then
        kept[#kept + 1] = pair
      end
    end
    req.header["Cookie"] = table.concat(kept, "; ")
  end
  return 0
end
""",
    "query": """\
function do_remap()
  local req = ts.client_request
  local kept = {}

  for pair in string.gmatch(req.get_uri_args() or "", "[^&]+") do
    local name, value = string.match(pair, "^([^=]*)=?(.*)$")
    if name == "v" and value == "2" then
      req.header["X-Version"] = "2"
    end
    if name ~= "utm_source" and name ~= "utm_medium" then
      kept[#kept + 1] = pair
    end
  end
  req.set_uri_args(table.concat(kept, "&"))
  return 0
end
""",
    "url": """\
function do_remap()
  local path = ts.client_request.get_uri()

  if string.sub(path, 1, 8) == "/static/" then
    ts.client_request.set_uri("/v2" .. path)
  end
  return 0
end
""",
    "ip": """\
function do_remap()
  local ip = ts.client_request.client_addr.get_addr()

  if string.find(ip, "^10%.") or string.find(ip, "^192%.168%.") or string.find(ip, "^127%.") then
    ts.client_request.header["X-Internal"] = "1"
  end
  ts.client_request.header["X-Real-IP"] = ip
  return 0
end
""",
    "time": """\
function do_remap()
  local now = os.date("!*t", ts.now())

  if now.wday - 1 < 7 and now.hour < 24 then
    ts.client_request.header["X-Window"] = "open"
  end
  return 0
end
""",
    "response": """\
local function send_response()
  local resp = ts.client_response
  local status = resp.get_status()

  if 200 <= status and status < 300 then
    resp.header["Strict-Transport-Security"] = "max-age=63072000"
    resp.header["X-Content-Type-Options"] = "nosniff"
    resp.header["X-Frame-Options"] = "DENY"
    resp.header["Referrer-Policy"] = "no-referrer"
  end
  resp.header["X-Powered-By"] = nil
end

function do_remap()
  ts.hook(TS_LUA_HOOK_SEND_RESPONSE_HDR, send_response)
  return 0
end
""",
    "redirect": """\
function do_remap()
  local query = ts.client_request.get_uri_args()
  local location = "https://www.example.com" .. ts.client_request.get_uri()

  if query and query ~= "" then
    location = location .. "?" .. query
  end
  ts.http.set_resp(301)
  ts.ctx["location"] = location
  ts.hook(TS_LUA_HOOK_SEND_RESPONSE_HDR, function()
    ts.client_response.header["Location"] = ts.ctx["location"]
  end)
  return 0
end
""",
    "respond": """\
function do_remap()
  if string.sub(ts.client_request.get_uri(), 1, 8) == "/static/" then
    ts.http.set_resp(403, "denied")
  end
  return 0
end
""",
}


def lua_route(n: int) -> str:
    """The route table as Lua: an if/elseif chain on X-Tenant."""

    body = ["function do_remap()", '  local tenant = ts.client_request.header["X-Tenant"]']
    for i in range(n):
        body.append(f'  {"if" if i == 0 else "elseif"} tenant == "tenant-{i}" then')
        body.append(f'    ts.client_request.header["X-Backend"] = "pool-{i}"')
    body += ["  end", "  return 0", "end"]
    return "\n".join(body) + "\n"


def lua_headers(n: int) -> str:
    """The header-writing ruleset as Lua."""

    body = ["function do_remap()", "  local h = ts.client_request.header"]
    body += [f'  h["X-Set-{i}"] = "value-{i}"' for i in range(n)]
    body += ['  h["X-Debug"] = nil', '  h["Cookie"] = nil', "  return 0", "end"]
    return "\n".join(body) + "\n"


def lua_flat(n: int) -> str:
    """n independent ifs as Lua, for load time."""

    body = ["function do_remap()", "  local h = ts.client_request.header"]
    for i in range(n):
        body.append(f'  if h["X-Flag-{i}"] == "on" then h["X-Out-{i}"] = "v{i}" end')
    body += ["  return 0", "end"]
    return "\n".join(body) + "\n"


LUA["route40"] = lua_route(40)
LUA["headers20"] = lua_headers(20)
# heavy.rw4u in Lua, written with loops as a Lua user would. Lua patterns
# match ^r<i>/([^.]+)%.ts$ as PCRE does the rw4u's pattern.
LUA["heavy"] = """\
local function send_request()
  local req = ts.client_request
  for i = 0, 3 do
    ts.server_request.header["X-S" .. i] = "s" .. i .. "-" .. (req.header["X-H" .. i] or "")
  end
end

local function send_response()
  local req = ts.client_request
  for i = 0, 9 do
    ts.client_response.header["X-T" .. i] = "t" .. i .. "-" .. (req.header["X-H" .. i] or "")
  end
end

function do_remap()
  local req = ts.client_request
  local path = string.sub(req.get_uri(), 2)

  for i = 0, 7 do
    if req.header["X-H" .. i] == "v" .. i then
      req.header["X-Eq" .. i] = "1"
    end
  end
  for i = 0, 7 do
    local prefix = "p" .. i .. "/"
    if string.sub(path, 1, #prefix) == prefix then
      req.header["X-Pre" .. i] = "1"
    end
  end
  for i = 0, 7 do
    local m = string.match(path, "^r" .. i .. "/([^.]+)%.ts$")
    if m then
      req.header["X-Re" .. i] = m
    end
  end
  for i = 0, 7 do
    local v = req.header["X-H" .. i]
    if v == "a" .. i or v == "b" .. i or v == "v" .. i then
      req.header["X-In" .. i] = "1"
    end
  end
  ts.hook(TS_LUA_HOOK_SEND_REQUEST_HDR, send_request)
  ts.hook(TS_LUA_HOOK_SEND_RESPONSE_HDR, send_response)
  return 0
end
"""
LUA["flat400"] = lua_flat(400)

# header_rewrite options a ruleset needs, before its rules file.
HR_OPTIONS = {"time": ["--timezone=GMT"]}


def route_rules(n: int) -> tuple[str, str]:
    """An if/else-if table of n branches on X-Tenant, as zig_dsl and header_rewrite rules."""

    zig = ['const ats = @import("ats");', "pub fn remap(req: ats.ClientRequest) void {"]
    conf = ["cond %{REMAP_PSEUDO_HOOK} [AND]"]
    for i in range(n):
        zig.append(
            f'    {"" if i == 0 else "else "}if (req.header("X-Tenant").eql("tenant-{i}")) '
            f'{{ req.setHeader("X-Backend", "pool-{i}"); }}'
        )
        if 0 < i:
            conf.append("elif")
        conf += [f'  cond %{{CLIENT-HEADER:X-Tenant}} ="tenant-{i}"', f'    set-header X-Backend "pool-{i}"']
    zig.append("}")
    return "\n".join(zig) + "\n", "\n".join(conf) + "\n"


def flat_rules(n: int) -> tuple[str, str]:
    """n independent ifs, each on its own header, as zig_dsl and header_rewrite rules."""

    zig = ['const ats = @import("ats");', "pub fn remap(req: ats.ClientRequest) void {"]
    conf: list[str] = []
    for i in range(n):
        zig.append(f'    if (req.header("X-Flag-{i}").eql("on")) {{ req.setHeader("X-Out-{i}", "v{i}"); }}')
        conf += [
            "cond %{REMAP_PSEUDO_HOOK} [AND]",
            f'cond %{{CLIENT-HEADER:X-Flag-{i}}} ="on"',
            f'  set-header X-Out-{i} "v{i}"',
            "",
        ]
    zig.append("}")
    return "\n".join(zig) + "\n", "\n".join(conf) + "\n"


def heavy_rules() -> tuple[str, str]:
    """heavy.rw4u: 32 remap tests (header equalities, path prefixes, regexes
    with a capture, set memberships, 8 of each), then 4 interpolated sets
    in send_request and 10 in send_response, as zig_dsl and as the
    header_rewrite rules hrw4u compiles it to.
    """

    zig = ['const ats = @import("ats");', "", "pub fn remap(req: ats.ClientRequest) void {"]
    conf: list[str] = []

    def remap_rule(cond: str, op: str) -> None:
        conf.extend(["cond %{REMAP_PSEUDO_HOOK} [AND]", cond, f"    {op}", ""])

    for i in range(8):
        zig.append(f'    if (req.header("X-H{i}").eql("v{i}")) {{ req.setHeader("X-Eq{i}", "1"); }}')
        remap_rule(f'cond %{{CLIENT-HEADER:X-H{i}}} ="v{i}"', f'set-header X-Eq{i} "1"')
    for i in range(8):
        zig.append(f'    if (req.path().startsWith("p{i}/")) {{ req.setHeader("X-Pre{i}", "1"); }}')
        remap_rule(f'cond %{{CLIENT-URL:PATH}} ="p{i}/" [PRE]', f'set-header X-Pre{i} "1"')
    for i in range(8):
        zig.append(f'    if (req.path().matches("^r{i}/([^.]+)\\\\.ts$")) |m| {{ req.setHeader("X-Re{i}", m.group(1)); }}')
        remap_rule(f"cond %{{CLIENT-URL:PATH}} /^r{i}\\/([^.]+)\\.ts$/", f'set-header X-Re{i} "%{{LAST-CAPTURE:1}}"')
    for i in range(8):
        zig.append(f'    if (req.header("X-H{i}").oneOf(.{{ "a{i}", "b{i}", "v{i}" }})) {{ req.setHeader("X-In{i}", "1"); }}')
        remap_rule(f'cond %{{CLIENT-HEADER:X-H{i}}} ("a{i}","b{i}","v{i}")', f'set-header X-In{i} "1"')
    zig += ["}", "", "pub fn send_request(sreq: ats.ServerRequest, req: ats.ClientRequest) void {"]
    conf.append("cond %{SEND_REQUEST_HDR_HOOK} [AND]")
    for i in range(4):
        zig.append(f'    sreq.setHeader("X-S{i}", .{{ "s{i}-", req.header("X-H{i}") }});')
        conf.append(f'    set-header X-S{i} "s{i}-%{{CLIENT-HEADER:X-H{i}}}"')
    zig += ["}", "", "pub fn send_response(resp: ats.ClientResponse, req: ats.ClientRequest) void {"]
    conf += ["", "cond %{SEND_RESPONSE_HDR_HOOK} [AND]"]
    for i in range(10):
        zig.append(f'    resp.setHeader("X-T{i}", .{{ "t{i}-", req.header("X-H{i}") }});')
        conf.append(f'    set-header X-T{i} "t{i}-%{{CLIENT-HEADER:X-H{i}}}"')
    zig.append("}")
    return "\n".join(zig) + "\n", "\n".join(conf) + "\n"


# hrw4u versions, for Prism (prism.so), which runs the Typed IR the hrw4u
# compiler writes for them; --prism compiles them (see build_prism). Prism
# runs only part of hrw4u: it has no method, cookie, query removal, URL
# write, redirect or status-and-body answer, so it has no version of the
# rulesets that need one.
def prism_route(n: int) -> str:
    out = ["REMAP {"]
    for i in range(n):
        out += [
            f'    {"if" if i == 0 else "} elif"} inbound.req.X-Tenant == "tenant-{i}" {{',
            f'        inbound.req.X-Backend = "pool-{i}";',
        ]
    out += ["    }", "}"]
    return "\n".join(out) + "\n"


def prism_headers(n: int) -> str:
    out = ["REMAP {"] + [f'    inbound.req.X-Set-{i} = "value-{i}";' for i in range(n)]
    out += ['    inbound.req.X-Debug = "";', '    inbound.req.Cookie = "";', "}"]
    return "\n".join(out) + "\n"


def prism_heavy() -> str:
    """heavy.rw4u, with the rules heavy_rules writes for the other engines."""

    out = ["REMAP {"]

    def rule(cond: str, op: str) -> None:
        out.extend([f"    if {cond} {{", f"        {op};", "    }"])

    for i in range(8):
        rule(f'inbound.req.X-H{i} == "v{i}"', f'inbound.req.X-Eq{i} = "1"')
    for i in range(8):
        rule(f'inbound.url.path == "p{i}/" with PRE', f'inbound.req.X-Pre{i} = "1"')
    for i in range(8):
        rule(f"inbound.url.path ~ /^r{i}\\/([^.]+)\\.ts$/", f'inbound.req.X-Re{i} = "{{capture.1}}"')
    for i in range(8):
        rule(f'inbound.req.X-H{i} in ["a{i}", "b{i}", "v{i}"]', f'inbound.req.X-In{i} = "1"')
    out += ["}", "", "SEND_REQUEST {"]
    out += [f'    outbound.req.X-S{i} = "s{i}-{{inbound.req.X-H{i}}}";' for i in range(4)]
    out += ["}", "", "SEND_RESPONSE {"]
    out += [f'    inbound.resp.X-T{i} = "t{i}-{{inbound.req.X-H{i}}}";' for i in range(10)]
    out.append("}")
    return "\n".join(out) + "\n"


PRISM = {
    "route40": prism_route(40),
    "regex": """\
REMAP {
    if inbound.url.path ~ /^static\\/([a-z]+)\\.(css|js)$/ {
        inbound.req.X-Asset = "{capture.1}:{capture.2}";
    } elif inbound.req.User-Agent ~ /bot|crawler/ with NOCASE {
        inbound.req.X-Robot = "1";
    }
}
""",
    "ip": """\
REMAP {
    if inbound.ip in {10.0.0.0/8, 192.168.0.0/16, 127.0.0.0/8} {
        inbound.req.X-Internal = "1";
    }
    inbound.req.X-Real-IP = "{inbound.ip}";
}
""",
    "time": """\
REMAP {
    if now.weekday < 7 && now.hour < 24 {
        inbound.req.X-Window = "open";
    }
}
""",
    "headers20": prism_headers(20),
    "heavy": prism_heavy(),
    "response": """\
SEND_RESPONSE {
    if inbound.status > 199 && inbound.status < 300 {
        inbound.resp.Strict-Transport-Security = "max-age=63072000";
        inbound.resp.X-Content-Type-Options = "nosniff";
        inbound.resp.X-Frame-Options = "DENY";
        inbound.resp.Referrer-Policy = "no-referrer";
    }
    inbound.resp.X-Powered-By = "";
}
""",
}


class Runroot:
    """A runroot copy of an installed Traffic Server, configured for benchmarking."""

    def __init__(self, prefix: Path, work: Path, exec_threads: int) -> None:
        self.path = work / "runroot"
        if self.path.exists():
            shutil.rmtree(self.path)
        subprocess.run(
            [str(prefix / "bin" / "traffic_layout"), "init", "--absolute", "--path", str(self.path)],
            check=True,
            capture_output=True,
        )
        self.etc = self.path / "etc" / "trafficserver"
        self.diags = self.path / "var" / "log" / "trafficserver" / "diags.log"
        state = self.path / "var" / "trafficserver"
        state.mkdir(parents=True, exist_ok=True)
        # An installation's runtime directory may not exist or be writable; the
        # runroot's setting wins over records.yaml, so point it into the runroot.
        layout = self.path / "runroot.yaml"
        layout.write_text(re.sub(r"(?m)^runtimedir:.*$", f"runtimedir: {state}", layout.read_text()))
        (self.etc / "records.yaml").write_text(f"""\
records:
  local_state_dir: {state}
  http:
    server_ports: {PROXY_PORT}
    cache:
      http: 0
  exec_thread:
    autoconfig:
      enabled: 0
    limit: {exec_threads}
  accept_threads: 1
  log:
    logging_enabled: 0
  diags:
    debug:
      enabled: 0
  url_remap:
    remap_required: 1
""")
        (self.etc / "body.txt").write_text("ok body\n")
        (self.etc / "example.zig").write_text(EXAMPLE_ZIG)
        (self.etc / "example.conf").write_text(EXAMPLE_CONF)
        (self.etc / "regex.zig").write_text(REGEX_ZIG)
        (self.etc / "regex.conf").write_text(REGEX_CONF)
        rulesets = {
            "route40": route_rules(40),
            "flat400": flat_rules(400),
            "cookie": (COOKIE_ZIG, COOKIE_CONF),
            "query": (QUERY_ZIG, QUERY_CONF),
            "url": (URL_ZIG, URL_CONF),
            "ip": (IP_ZIG, IP_CONF),
            "time": (TIME_ZIG, TIME_CONF),
            "headers20": headers_rules(20),
            "heavy": heavy_rules(),
            "response": (RESPONSE_ZIG, RESPONSE_CONF),
            "redirect": (REDIRECT_ZIG, REDIRECT_CONF),
            "respond": (RESPOND_ZIG, RESPOND_CONF),
        }
        for name, (zig, conf) in rulesets.items():
            (self.etc / f"{name}.zig").write_text(zig)
            (self.etc / f"{name}.conf").write_text(conf)
        for name, lua in LUA.items():
            (self.etc / f"{name}.lua").write_text(lua)
        self.process: subprocess.Popen[bytes] | None = None

    def start(self, remap_lines: list[str]) -> None:
        (self.etc / "remap.config").write_text("".join(line + "\n" for line in remap_lines))
        self.diags.parent.mkdir(parents=True, exist_ok=True)
        self.diags.write_text("")
        self.process = subprocess.Popen(
            [str(self.path / "bin" / "traffic_server"), f"--run-root={self.path}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 60
        while "Traffic Server is fully initialized" not in self.diags.read_text(errors="replace"):
            if self.process.poll() is not None or deadline < time.monotonic():
                # A server still starting would keep the port for the next run.
                self.stop()
                raise RuntimeError(f"traffic_server did not start; see {self.diags}")
            time.sleep(0.05)

    def stop(self) -> None:
        if self.process is not None:
            self.process.terminate()
            try:
                self.process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
            self.process = None


def build_cripts(prefix: Path, out: Path) -> None:
    """Compiles each Cript into out/<ruleset>.so against the installation's Cripts headers and library."""

    out.mkdir(parents=True, exist_ok=True)
    for ruleset, body in CRIPTS.items():
        src = out / f"{ruleset}.cc"
        src.write_text(CRIPTS_PREAMBLE + body + CRIPTS_EPILOGUE)
        subprocess.run(
            [
                "c++",
                "-std=c++20",
                "-O3",
                "-shared",
                "-fPIC",
                "-Wall",
                "-Werror",
                f"-I{prefix / 'include'}",
                str(src),
                "-o",
                str(out / f"{ruleset}.so"),
                f"-L{prefix / 'lib'}",
                f"-Wl,-rpath,{prefix / 'lib'}",
                "-lcripts",
            ],
            check=True,
        )


def build_prism(hrw4u: Path, prefix: Path, out: Path) -> None:
    """Compiles each hrw4u version into out/<ruleset>.ir with the hrw4u compiler, under the sandbox policy that
    refuses what prism.so would refuse at load."""

    sandbox = prefix / "share" / "trafficserver" / "hrw4u" / "prism-vm-support.sandbox.yaml"
    out.mkdir(parents=True, exist_ok=True)
    for ruleset, source in PRISM.items():
        src = out / f"{ruleset}.hrw4u"
        src.write_text(source)
        ir = subprocess.run(
            [str(hrw4u), "--output", "ir", "--ir-version", "1.1", "--sandbox", str(sandbox), str(src)],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        (out / f"{ruleset}.ir").write_text(ir)


# Where build_cripts put the compiled Cripts, once --cripts asks for them.
CRIPTS_DIR: Path | None = None

# Where build_prism put the compiled IR, once --prism asks for it, and the
# rulesets also run with Prism's JIT. The JIT is a spike that lowers the
# steps heavy needs; on other rulesets it may answer wrongly or crash, so
# it runs only where --prism-jit names them.
PRISM_DIR: Path | None = None
PRISM_JIT: set[str] = set()

# Where the runroot keeps the Lua scripts, when the installation has the Lua
# plugin.
LUA_DIR: Path | None = None


def engines(ruleset: str) -> list[str]:
    """The engines that run ruleset: Lua, Cripts and Prism only where they have a version of it and are available."""

    prism = PRISM_DIR is not None and ruleset in PRISM
    return (
        ["header_rewrite", "zig_dsl"]
        + (["lua"] if LUA_DIR and ruleset in LUA else [])
        + (["cripts"] if CRIPTS_DIR and ruleset in CRIPTS else [])
        + (["prism"] if prism else [])
        + (["prism-jit"] if prism and ruleset in PRISM_JIT else [])
    )


def plugin_args(engine: str, ruleset: str) -> str:
    """The remap plugin parameters running ruleset with engine, or none for the baseline."""

    if engine == "cripts":
        return f"@plugin={CRIPTS_DIR / ruleset}.so"
    if engine == "lua":
        return f"@plugin=tslua.so @pparam={LUA_DIR / ruleset}.lua"
    if engine == "prism":
        return f"@plugin=prism.so @pparam={PRISM_DIR / ruleset}.ir"
    if engine == "prism-jit":
        return f"@plugin=prism.so @pparam={PRISM_DIR / ruleset}.ir @pparam=--jit"

    if engine == "header_rewrite":
        options = "".join(f"@pparam={o} " for o in HR_OPTIONS.get(ruleset, []))
        return f"@plugin=header_rewrite.so {options}@pparam={ruleset}.conf"
    if engine == "zig_dsl":
        return f"@plugin=zig_dsl.so @pparam={ruleset}.zig"
    return ""


class Echo(http.server.BaseHTTPRequestHandler):
    """Answers with the request path and the headers it received, one per line, sorted.

    The response carries X-Powered-By so the response ruleset has one to remove.
    """

    def do_GET(self) -> None:
        lines = [f"path: {self.path}"] + [f"{k}: {v}" for k, v in sorted(self.headers.items(), key=lambda kv: kv[0].lower())]
        body = "".join(line + "\n" for line in lines).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Powered-By", "echo")
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET

    def log_message(self, *args: object) -> None:
        pass


# What each case compares: "origin" the request the origin received (path
# and headers), "response" the response headers the client received, and
# "answer" a response the proxy made itself, status, headers and body.
EQUIV_CASES: list[tuple[str, str, str, list[tuple[str, str]], str]] = [
    ("example", "GET", "/static/app.css", [("X-Debug", "1")], "origin"),
    ("example", "GET", "/index.html", [], "origin"),
    ("example", "GET", "/x.css", [("X-Route", "old"), ("X-Route", "older")], "origin"),
    (
        "example",
        "POST",
        "/api",
        [("Content-Type", "Application/JSON; x"), ("Cookie", "a=1"), ("Cookie", "b=2"), ("Content-Length", "0")],
        "origin",
    ),
    ("example", "POST", "/api", [("Content-Type", "text/plain"), ("Cookie", "a=1"), ("Content-Length", "0")], "origin"),
    ("route40", "GET", "/", [("X-Tenant", "tenant-0")], "origin"),
    ("route40", "GET", "/", [("X-Tenant", "tenant-17")], "origin"),
    ("route40", "GET", "/", [("X-Tenant", "tenant-39")], "origin"),
    ("route40", "GET", "/", [("X-Tenant", "nobody")], "origin"),
    ("flat400", "GET", "/", [("X-Flag-0", "on"), ("X-Flag-399", "on"), ("X-Flag-7", "off")], "origin"),
    ("regex", "GET", "/static/app.css", [], "origin"),
    ("regex", "GET", "/static/App.css", [("User-Agent", "GoogleBot")], "origin"),
    ("regex", "GET", "/static/app.png", [("User-Agent", "curl")], "origin"),
    ("cookie", "GET", "/", [("Cookie", "session=abc; theme=dark")], "origin"),
    ("cookie", "GET", "/", [("Cookie", "session=xyz; theme=dark")], "origin"),
    ("query", "GET", "/a?v=2&utm_source=x&id=7&utm_medium=y", [], "origin"),
    ("query", "GET", "/a?v=3", [], "origin"),
    ("url", "GET", "/static/app.css?x=1", [], "origin"),
    ("url", "GET", "/other", [], "origin"),
    ("ip", "GET", "/", [], "origin"),
    ("time", "GET", "/", [], "origin"),
    ("headers20", "GET", "/", [("X-Debug", "1"), ("Cookie", "a=1"), ("X-Set-3", "old")], "origin"),
    ("heavy", "GET", "/r3/clip.ts", [(f"X-H{i}", f"v{i}") for i in range(8)], "origin"),
    ("heavy", "GET", "/r3/clip.ts", [(f"X-H{i}", f"v{i}") for i in range(8)], "response"),
    ("heavy", "GET", "/p5/x", [("X-H0", "a0"), ("X-H1", "zz"), ("X-H9", "nine")], "origin"),
    ("heavy", "GET", "/p5/x", [("X-H0", "a0"), ("X-H1", "zz"), ("X-H9", "nine")], "response"),
    ("heavy", "GET", "/r0/a.b.ts", [], "origin"),
    ("response", "GET", "/", [], "response"),
    ("redirect", "GET", "/static/app.css?v=2", [], "answer"),
    ("redirect", "GET", "/", [], "answer"),
    ("respond", "GET", "/static/app.css", [], "answer"),
]


# Engines whose answer for a ruleset is Traffic Server's generic error page
# rather than the page header_rewrite gets: tslua can set a 3xx but not the
# "moved" page that goes with it. Their bodies aren't compared.
OTHER_BODY = {("lua", "redirect")}


def without_body(answer: str) -> str:
    return "\n".join(line for line in answer.splitlines() if not line.startswith(("body: ", "content-length: ")))


# Headers that differ between any two rules or requests, whatever the engine.
VARYING = {"host", "via", "x-forwarded-for", "client-ip", "connection", "date", "age", "server", "content-length"}


def exchange(host: str, method: str, path: str, headers: list[tuple[str, str]], mode: str) -> str:
    """What mode compares (see EQUIV_CASES) for one request through host's remap rule."""

    c = http.client.HTTPConnection("127.0.0.1", PROXY_PORT, timeout=30)
    c.putrequest(method, f"http://{host}{path}", skip_host=True, skip_accept_encoding=True)
    c.putheader("Host", host)
    for k, v in headers:
        c.putheader(k, v)
    c.endheaders()
    r = c.getresponse()
    body = r.read().decode()
    c.close()
    if mode == "answer":
        kept = sorted(f"{k.lower()}: {v}" for k, v in r.getheaders() if k.lower() not in VARYING - {"content-length"})
        return "\n".join([f"status: {r.status}", *kept, f"body: {body!r}"])
    if r.status != 200:
        raise RuntimeError(f"{host}{path}: status {r.status}")
    if mode == "response":
        return "\n".join(sorted(f"{k.lower()}: {v}" for k, v in r.getheaders() if k.lower() not in VARYING))
    lines = [line for line in body.splitlines() if line.split(":")[0].lower() not in VARYING]
    # header_rewrite's set-cookie joins a new cookie with ";", zig_dsl with
    # "; " as RFC 6265 writes it; both mean the same to an origin.
    return "\n".join(line.replace("; ", ";") if line.lower().startswith("cookie:") else line for line in lines)


def equiv(root: Runroot, _: argparse.Namespace) -> int:
    origin = http.server.ThreadingHTTPServer(("127.0.0.1", ORIGIN_PORT), Echo)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    lines = []
    for ruleset in dict.fromkeys(case[0] for case in EQUIV_CASES):
        for engine in engines(ruleset):
            lines.append(f"map http://{engine}-{ruleset}.ex/ http://127.0.0.1:{ORIGIN_PORT}/ {plugin_args(engine, ruleset)}")
    root.start(lines)
    differ = 0
    try:
        for ruleset, method, path, headers, mode in EQUIV_CASES:
            hr = exchange(f"header_rewrite-{ruleset}.ex", method, path, headers, mode)
            for other in engines(ruleset)[1:]:
                got = exchange(f"{other}-{ruleset}.ex", method, path, headers, mode)
                want = hr
                if (other, ruleset) in OTHER_BODY:
                    want, got = without_body(hr), without_body(got)
                print("same" if want == got else "DIFFERENT", other, ruleset, method, path, headers)
                if want != got:
                    print(f"  header_rewrite: {want!r}\n  {other + ':':<15} {got!r}")
                    differ += 1
    finally:
        root.stop()
        origin.shutdown()
    return 1 if differ else 0


REQUEST_RULESETS = [
    "example",
    "route40",
    "regex",
    "cookie",
    "query",
    "url",
    "ip",
    "time",
    "headers20",
    "heavy",
    "response",
    "redirect",
    "respond",
]


def request_configs(rulesets: list[str]) -> list[tuple[str, str]]:
    return [("none", "example")] + [(e, r) for r in rulesets for e in engines(r)]


REQUEST_HEADERS = ["X-Debug: 1", "User-Agent: bench/1.0", "Cookie: session=abc", "X-Tenant: tenant-39"]


class Workload:
    """The request h2load sends for a ruleset, and what the proxy answers."""

    def __init__(
        self, path: str = "/static/app.css", status: str = "2xx", serve: bool = True, headers: list[str] | None = None
    ) -> None:
        self.path = path
        # The request's headers, as h2load's -H takes them.
        self.headers = REQUEST_HEADERS if headers is None else headers
        # The status class every response must have.
        self.status = status
        # Whether statichit answers after the rules; rules that answer the
        # client themselves run without it.
        self.serve = serve


WORKLOADS = {
    "query": Workload(path="/static/app.css?v=2&utm_source=x&id=7"),
    "redirect": Workload(status="3xx", serve=False),
    "respond": Workload(status="4xx", serve=False),
    # Every equality and membership holds and one regex captures, so each
    # rule that can do work does.
    "heavy": Workload(path="/r3/clip.ts", headers=[f"X-H{i}: v{i}" for i in range(8)]),
}


def workload(ruleset: str) -> Workload:
    return WORKLOADS.get(ruleset, Workload())


def cpu_ns(pid: int) -> int:
    """CPU time pid has used so far, summed over all its threads."""

    total = 0
    for f in glob.glob(f"/proc/{pid}/task/*/schedstat"):
        try:
            total += int(Path(f).read_text().split()[0])
        except (FileNotFoundError, ProcessLookupError):
            pass
    return total


def h2load(host: str, work: Workload, n: int, cpus: str, pid: int) -> tuple[float, float]:
    """Runs n requests through host's rule; returns traffic_server CPU ns per request and requests per second."""

    cmd = ["taskset", "-c", cpus, "h2load", "--h1", "-n", str(n), "-c", "64", "-t", "4", "-H", f":authority: {host}"]
    for h in work.headers:
        cmd += ["-H", h]
    cmd.append(f"http://127.0.0.1:{PROXY_PORT}{work.path}")
    before = cpu_ns(pid)
    run = subprocess.run(cmd, capture_output=True, text=True)
    out = run.stdout
    used = cpu_ns(pid) - before
    ok = re.search(rf"(\d+) {work.status}", out)
    if run.returncode != 0 or not ok or int(ok.group(1)) != n:
        raise RuntimeError(f"not every request succeeded:\n{out}{run.stderr}")
    finished = re.search(r"finished in [\d.]+\w+, ([\d.]+) req/s", out)
    if not finished:
        raise RuntimeError(f"h2load printed no request rate:\n{out}")
    return used / n, float(finished.group(1))


def request(root: Runroot, args: argparse.Namespace) -> int:
    configs = request_configs(args.rulesets.split(",") if args.rulesets else REQUEST_RULESETS)
    # statichit answers every request, so no origin is involved.
    serve = "@plugin=statichit.so @pparam=--file-path=body.txt @pparam=--disable-exact"
    root.start(
        [
            f"map http://{e}-{r}.ex/ http://127.0.0.1:{ORIGIN_PORT}/ {plugin_args(e, r)} {serve if workload(r).serve else ''}"
            for e, r in configs
        ]
    )
    try:
        pid = root.process.pid
        subprocess.run(["taskset", "-a", "-c", "-p", args.ats_cpus, str(pid)], capture_output=True, check=True)
        for e, r in configs:
            h2load(f"{e}-{r}.ex", workload(r), args.requests // 3, args.client_cpus, pid)
        results: dict[tuple[str, str], list[tuple[float, float]]] = {c: [] for c in configs}
        for i in range(args.rounds):
            # Alternating the order keeps drift from favouring one configuration.
            for e, r in configs if i % 2 == 0 else list(reversed(configs)):
                results[(e, r)].append(h2load(f"{e}-{r}.ex", workload(r), args.requests, args.client_cpus, pid))
    finally:
        root.stop()
    base = statistics.median(c for c, _ in results[configs[0]])
    print(f"{'engine':<16}{'ruleset':<10}{'CPU us/request':>16}{'range':>15}{'added':>9}{'requests/s':>12}")
    for (e, r), vals in results.items():
        cpu = [c / 1000 for c, _ in vals]
        med = statistics.median(cpu)
        added = "" if e == "none" else f"{med - base / 1000:+.1f}"
        print(
            f"{e:<16}{r if e != 'none' else '-':<10}{med:>16.1f}{min(cpu):>8.1f}-{max(cpu):<6.1f}{added:>9}"
            f"{statistics.median(x for _, x in vals):>12.0f}"
        )
    return 0


def load_plugin_args(root: Runroot, engine: str, ruleset: str, i: int) -> str:
    """The plugin parameters of the i-th of LOAD_INSTANCES rules.

    tslua loads a script once for every rule naming the same file, so each
    Lua rule gets a copy of its own, as each instance of the other engines
    loads its rules itself.
    """

    if engine != "lua":
        return plugin_args(engine, ruleset)
    copy = root.etc / "load" / f"{ruleset}-{i}.lua"
    if not copy.exists():
        copy.parent.mkdir(exist_ok=True)
        copy.write_text(LUA[ruleset])
    return f"@plugin=tslua.so @pparam={copy}"


def remap_load_ms(root: Runroot, engine: str, ruleset: str) -> float:
    """Milliseconds from the start of remap loading to its end, with LOAD_INSTANCES rules running ruleset with engine."""

    root.start(
        [
            f"map http://h{i}.ex/ http://127.0.0.1:{ORIGIN_PORT}/ {load_plugin_args(root, engine, ruleset, i)}"
            for i in range(LOAD_INSTANCES)
        ]
    )
    root.stop()
    lines = root.diags.read_text(errors="replace").splitlines()
    # remap.yaml is tried first; its absence marks the start of remap.config loading.
    start = next(line for line in lines if "remap.yaml failed to load" in line)
    end = next(line for line in lines if "remap.config finished loading" in line)

    def stamp(line: str) -> datetime:
        return datetime.strptime("2000 " + re.match(r"\[(\w+ +\d+ [\d:.]+)\]", line).group(1), "%Y %b %d %H:%M:%S.%f")

    return (stamp(end) - stamp(start)).total_seconds() * 1000


def load(root: Runroot, args: argparse.Namespace) -> int:
    configs = [("none", "-")] + [(e, r) for r in ["example", "route40", "flat400"] for e in engines(r) if e != "cripts"]
    results: dict[tuple[str, str], list[float]] = {c: [] for c in configs}
    for _ in range(args.rounds):
        for e, r in configs:
            results[(e, r)].append(remap_load_ms(root, e, r))
    base = statistics.median(results[("none", "-")])
    print(f"{'engine':<16}{'ruleset':<10}{'remap load ms':>15}{'range':>13}{'us/instance':>13}")
    for (e, r), vals in results.items():
        med = statistics.median(vals)
        per = "" if e == "none" else f"{(med - base) / LOAD_INSTANCES * 1000:.0f}"
        print(f"{e:<16}{r:<10}{med:>15.0f}{min(vals):>7.0f}-{max(vals):<5.0f}{per:>13}")
    return 0


def main() -> int:
    global PROXY_PORT, ORIGIN_PORT
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["equiv", "request", "load"])
    parser.add_argument("--prefix", type=Path, required=True, help="Traffic Server installation to copy into a runroot")
    parser.add_argument("--work", type=Path, default=Path("zig_dsl_bench"), help="directory for the runroot")
    parser.add_argument("--rounds", type=int, default=7)
    parser.add_argument("--requests", type=int, default=300_000, help="requests per configuration per round")
    parser.add_argument("--exec-threads", type=int, default=4)
    parser.add_argument("--ats-cpus", default="0-3", help="CPUs for traffic_server, as taskset takes them")
    parser.add_argument("--client-cpus", default="4-7", help="CPUs for h2load; keep them off the SMT siblings of --ats-cpus")
    parser.add_argument("--proxy-port", type=int, default=PROXY_PORT, help="port traffic_server listens on")
    parser.add_argument("--origin-port", type=int, default=ORIGIN_PORT, help="port of the echo origin, for equiv")
    parser.add_argument("--rulesets", help=f"request: comma-separated rulesets to run; default {','.join(REQUEST_RULESETS)}")
    parser.add_argument(
        "--cripts",
        type=Path,
        help="also compare Cripts, built against the Cripts headers and library under this prefix (include/, lib/)",
    )
    parser.add_argument(
        "--prism",
        type=Path,
        help="also compare Prism: the hrw4u compiler that writes its IR; the installation must have prism.so",
    )
    parser.add_argument(
        "--prism-jit",
        default="",
        help="with --prism, comma-separated rulesets to also run with Prism's JIT, such as heavy",
    )
    args = parser.parse_args()
    PROXY_PORT, ORIGIN_PORT = args.proxy_port, args.origin_port
    root = Runroot(args.prefix.resolve(), args.work.resolve(), args.exec_threads)
    if glob.glob(str(args.prefix.resolve() / "**" / "tslua.so"), recursive=True):
        global LUA_DIR
        LUA_DIR = root.etc
    if args.cripts:
        global CRIPTS_DIR
        CRIPTS_DIR = args.work.resolve() / "cripts"
        build_cripts(args.cripts.resolve(), CRIPTS_DIR)
    if args.prism:
        global PRISM_DIR, PRISM_JIT
        PRISM_DIR = args.work.resolve() / "prism"
        PRISM_JIT = {r for r in args.prism_jit.split(",") if r}
        build_prism(args.prism.resolve(), args.prefix.resolve(), PRISM_DIR)
    return {"equiv": equiv, "request": request, "load": load}[args.command](root, args)


if __name__ == "__main__":
    raise SystemExit(main())
