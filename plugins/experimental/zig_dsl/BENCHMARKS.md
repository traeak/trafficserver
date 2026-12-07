<!--
  Licensed to the Apache Software Foundation (ASF) under one
  or more contributor license agreements.  See the NOTICE file
  distributed with this work for additional information
  regarding copyright ownership.  The ASF licenses this file
  to you under the Apache License, Version 2.0 (the
  "License"); you may not use this file except in compliance
  with the License.  You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
-->

# zig_dsl benchmarks

This compares zig_dsl with header_rewrite, the Lua plugin and Cripts running
the same rules, in the same release build of Traffic Server. It covers what
each costs per request, and what zig_dsl, header_rewrite and Lua cost to load.

## Summary

- **Per request:** zig_dsl adds less CPU than header_rewrite where running the rules is a large share of the cost, and the same elsewhere.
  - Doc example: 3.0 µs against 3.6 µs.
  - 40-branch table: 4.0 µs against 5.3 µs, about 25% less.
  - Regular expressions with captures: the same, 3.1 µs against 3.2 µs.
  - heavy.rw4u, 46 rules over three hooks: 19.3 µs against 19.8 µs.
  - A request with no plugin costs 22.8 µs.
- **Cripts**, compiled C++:
  - within 0.5 µs of zig_dsl on every ruleset but one;
  - on the 40-branch table, about half of zig_dsl, 2.2 µs, since it compares in native code rather than interpreting a plan;
  - on heavy, 0.5 µs less than zig_dsl, 18.8 µs.
- **Lua** (the Lua plugin, LuaJIT):
  - adds 6.5-35 µs, 1.7 to 4.3 times what zig_dsl adds;
  - costs 5-7 µs more than zig_dsl on every ruleset that serves the page but the 40-branch table and heavy, even one that compares a single string, so most of it is the plugin's per-request work rather than the rules;
  - costs 15.4 µs more than zig_dsl on heavy.
- **Other rulesets:** cookies, query parameters, URL changes, client IP, time of day, response headers, redirects and answering without the origin.
  - zig_dsl, header_rewrite and Cripts are within 0.9 µs of each other on all of them.
  - Writing 20 headers costs those three the same, about 8 µs: that cost is Traffic Server's header API, not the engine.
- **Many rules cost zig_dsl, header_rewrite and Cripts about the same:** on heavy, about 0.4 µs a rule, nearly all of it Traffic Server's header calls and PCRE2.
- **Load:** a matter of milliseconds per reload for zig_dsl and header_rewrite.
  - Small files: zig_dsl costs 4 µs more per instance.
  - 40-branch table: zig_dsl is about 38% slower.
  - 400 rules: zig_dsl is about 2% faster.
  - Lua loads each rule's script into each of its 256 Lua states: 4.0 ms per rule for the example, and 73 ms per rule for 400 ifs. Rules that name the same script share one load.
- **Where the time goes:** most of the cost per request is Traffic Server itself (the plugin chain and the header API), not the engine.
  - Interpreting the plans costs zig_dsl about 55 ns per request for the example, and 1.2 µs for heavy's 142 operations.

## Setup

- **Machine:**
  - AMD Ryzen 7 5700X (8 cores, 16 threads).
  - Linux 7.3.
  - Loopback only.
- **Build:**
  - Traffic Server 11.0.0, master at 761e97caf with this plugin added.
  - CMake Release (-O3), with ENABLE_CRIPTS=ON: a Cripts plugin only runs in a traffic_server built with Cripts, whose threads keep a Cripts allocator.
  - Cripts compiled with the system C++ compiler at -O3, linked against the installed libcripts.
  - zig_dsl's Zig code in ReleaseSafe with -mcpu=baseline, as the plugin ships.
  - The Lua plugin with LuaJIT 2.1.1785192264, its default 256 Lua states.
  - Zig 0.17.1.
- **Traffic Server configuration:**
  - 4 exec threads, 1 accept thread.
  - Cache, logging and debug off.
  - Plugin dynamic reload off.
- **Load generator:** h2load (nghttp2 1.70.0), HTTP/1.1, 64 connections, 4 threads.
- **CPU pinning:**
  - traffic_server on CPUs 0-3.
  - h2load on CPUs 4-7, which are other physical cores, not SMT siblings of 0-3.

### Rulesets

The harness, `bench/e2e.py`, generates each ruleset in every engine's language.

- **example:** the remap function of `examples/overview.zig`, without its plugin calls. It:
  - routes on path prefix and suffix, method and a case-insensitive Content-Type prefix;
  - sets a header in each branch, and removes Cookie in one of them;
  - adds a header built from the method and path;
  - sets one more header when X-Debug is present.

  The header_rewrite version uses `elif` and `else`.
- **route40:** an if/else-if table of 40 branches on X-Tenant, each setting X-Backend (`elif` in header_rewrite). The request matches the last branch, so both engines test all 40 conditions.
- **flat400:** 400 independent ifs, each testing its own header and setting another. Used only for load time.
- **regex:** a path pattern with two capture groups, built into a header, and an `else if` with a case-insensitive pattern on User-Agent. The request takes the first branch.

These cover the features added since, one each, in the form the admin doc's header_rewrite table gives:
- **cookie:** tests a cookie, then sets a header and another cookie, or removes the cookie.
- **query:** tests a query parameter and removes `utm_source` and `utm_medium`.
- **url:** rewrites the path with a value built from the path.
- **ip:** tests the client address against three ranges and copies it into a header.
- **time:** tests the weekday and hour; header_rewrite runs with `--timezone=GMT`, since zig_dsl's times are UTC.
- **headers20:** sets 20 headers and removes two.
- **response:** sets four security headers on 2xx responses and removes one, in send_response rather than remap.
- **redirect:** a 301 that keeps the query. No statichit: Traffic Server answers itself.
- **respond:** a 403 with a body. No statichit either.
- **heavy:** heavy.rw4u, an hrw4u file, in every hook: in remap 32 independent ifs, 8 each of a header equality, a path prefix, an anchored pattern with a capture built into a header, and a header in a set of three; then 4 headers in send_request and 10 in send_response, each built from a client header. The header_rewrite version is what hrw4u compiles it to, an `in [...]` as a `("a","b")` set. The request matches every equality and set and one pattern, so each rule that can do work does.

**Lua versions:** every ruleset. Lua has no PCRE, so the regex ruleset uses a Lua pattern and plain string searches that match the same requests.

**Cripts versions:** every ruleset but respond: Cripts can set a status but not a response body.
- Cripts has no cookie API, so the cookie Cript parses and rebuilds the header itself.
- `url.query.Erase()` alone is lost in `do_remap`: it marks the query as changed but not its URL, and the remap epilogue writes the URL back only when the URL is marked. The query Cript calls `url.query.Flush()` to write it.
- A Cript redirects by setting a 3xx status and rewriting the request URL, which Traffic Server sends as the Location.

`e2e.py equiv` checks that each ruleset behaves the same in every engine. It sends each request through each engine and compares what came back:
- for rules that change the request, the path and headers an echo origin received;
- for response, the response headers;
- for redirect and respond, the status, headers and body Traffic Server sent.

The cases:
- each branch of the example;
- duplicate headers;
- the first, middle, last and no route in the table;
- a mix of matching and non-matching flags;
- each regex branch, and neither;
- for each newer ruleset, the branch taken and, where there is one, the branch not taken;
- for heavy, a request every equality, set and one pattern match, one that matches a prefix and a set but not an equality, and one a pattern just fails, comparing both what the origin received and the response headers.

All 31 cases match between header_rewrite and each of zig_dsl and Lua, and all 29 Cripts cases match header_rewrite. Two differences are normalized rather than counted:
- header_rewrite's set-cookie joins the new cookie with `;`, and the other engines with `; ` as RFC 6265 writes it.
- Lua's redirect body is Traffic Server's generic error page rather than its "moved" page: the Lua plugin can set the status but not choose the page. Its status and headers are compared, its body isn't.

## Cost per request

Each remap rule ends in statichit.so, so Traffic Server answers by itself and no origin is involved. The redirect and respond rules are the exception: the rules answer the client themselves.
- **Runs:** each rule served 300,000 requests in each of 7 rounds, alternating the order every round.
- **CPU:** traffic_server's CPU time over the run, summed over all its threads from `/proc/<pid>/task/*/schedstat`, divided by the request count.
- **Added:** the median minus the median of the rule with no plugin.

| Engine | Ruleset | CPU per request (median) | Range over 7 rounds | Added by the plugin | Requests/s (median) |
|---|---|---|---|---|---|
| none | - | 22.8 µs | 22.7-23.4 | - | 163k |
| header_rewrite | example | 26.5 µs | 26.1-27.9 | 3.6 µs | 142k |
| zig_dsl | example | 25.8 µs | 25.6-28.9 | 3.0 µs | 144k |
| Lua | example | 32.5 µs | 32.3-36.4 | 9.7 µs | 116k |
| Cripts | example | 25.7 µs | 25.6-30.8 | 2.8 µs | 146k |
| header_rewrite | route40 | 28.1 µs | 28.0-37.2 | 5.3 µs | 134k |
| zig_dsl | route40 | 26.8 µs | 26.6-40.2 | 4.0 µs | 139k |
| Lua | route40 | 30.3 µs | 30.2-46.5 | 7.5 µs | 124k |
| Cripts | route40 | 25.0 µs | 24.9-38.8 | 2.2 µs | 149k |
| header_rewrite | regex | 26.0 µs | 25.4-39.6 | 3.2 µs | 143k |
| zig_dsl | regex | 26.0 µs | 25.4-45.1 | 3.1 µs | 143k |
| Lua | regex | 32.0 µs | 31.2-48.0 | 9.2 µs | 117k |
| Cripts | regex | 25.7 µs | 25.4-39.5 | 2.8 µs | 144k |
| header_rewrite | heavy | 42.6 µs | 42.2-43.1 | 19.8 µs | 89k |
| zig_dsl | heavy | 42.1 µs | 41.8-42.6 | 19.3 µs | 90k |
| Lua | heavy | 57.6 µs | 57.2-58.8 | 34.7 µs | 67k |
| Cripts | heavy | 41.7 µs | 41.5-42.7 | 18.8 µs | 91k |

For route40 and the example zig_dsl's median is lower; their ranges overlap, as some rounds of this run were slowed by other programs (see [Caveats](#caveats)). For regex they overlap: header_rewrite, zig_dsl and Cripts all match with PCRE2, which dominates that case.

**heavy:** zig_dsl costs about 0.5 µs less than header_rewrite, and Cripts about 0.5 µs less than zig_dsl; their ranges overlap. For the benchmark's request its 46 rules make 31 header sets, 30 header lookups and 8 PCRE2 matches, and those cost the same whichever engine asks for them. The interpreter alone adds about 1.2 µs over hand-written code (see [The interpreter alone](#the-interpreter-alone)).

**Cripts:**
- On the 40-branch table it adds about half what zig_dsl does. Each branch is a compiled string compare, where zig_dsl runs four plan ops per branch.
- On the example and regex it is no faster than zig_dsl: there, Traffic Server's header calls and PCRE2 cost more than running the rules.
- On heavy it is about 0.5 µs faster than zig_dsl and 1 µs faster than header_rewrite: zig_dsl's difference is the cost of running 142 operations' worth of rules rather than compiled code.

**Lua:**
- It adds 5.0-7.1 µs more than zig_dsl on every ruleset that serves the page but route40 and heavy, including url, which compares one string and sets the path. A cost that doesn't grow with the rules is the plugin's work for each request, not running them.
- On the 40-branch table the gap is smallest, 3.5 µs: Lua strings are interned, so each of the 40 comparisons compares two pointers.
- On heavy the gap is 15.4 µs. Its rules run in three hooks, and the Lua version builds each header name and value as a new Lua string.

header_rewrite ends a pattern at its next `/`, so in the regex ruleset the path's slash is written `\x2f` in both engines. Written as `/`, header_rewrite matched every path and captured nothing. heavy's header_rewrite patterns write it `\/`, as hrw4u does, which header_rewrite also reads as a slash.

**Where the time goes:** `perf record` on traffic_server during the route40 runs, on an earlier build of this branch.
- **Each engine's own code** is about 5% of traffic_server's CPU.
- **Traffic Server's API library:** header_rewrite spends 11.3% of CPU there, zig_dsl 9.2%. For each header condition header_rewrite reads every duplicate of the header (`TSMimeHdrFieldNextDup`) and joins them into a `std::string`. zig_dsl compares the first field's value in place.
- **The rest** is Traffic Server: the remap plugin chain, header parsing and the header API calls both engines make.

### More rulesets

From the same run as the table above: the CPU each plugin adds over the 22.8 µs of a request with no plugin.

| Ruleset | header_rewrite | zig_dsl | Lua | Cripts |
|---|---|---|---|---|
| cookie | 2.7 µs | 2.8 µs | 9.2 µs | 2.5 µs |
| query | 3.3 µs | 3.1 µs | 10.2 µs | 3.6 µs |
| url | 1.6 µs | 1.5 µs | 6.5 µs | 1.5 µs |
| ip | 3.0 µs | 3.2 µs | 8.3 µs | 2.8 µs |
| time | 2.8 µs | 2.2 µs | 8.4 µs | 1.9 µs |
| headers20 | 8.0 µs | 8.1 µs | 13.6 µs | 8.1 µs |
| response | 2.5 µs | 2.4 µs | 8.8 µs | 2.9 µs |

Most ranges over the 7 rounds are under 1 µs wide, and some reach 10-20 µs from one slow round, so differences under about 0.5 µs are within them.

**The rules that answer the client themselves cost far less than serving the page:**

| Ruleset | header_rewrite | zig_dsl | Lua | Cripts |
|---|---|---|---|---|
| redirect | 12.3 µs | 12.2 µs | 13.6 µs | 11.8 µs |
| respond | 7.8 µs | 7.7 µs | 9.5 µs | - |

These figures are each request's whole CPU cost; statichit serving a page costs 22.8 µs.

### The interpreter alone

`bench.zig` runs each case's plans, every hook its rules have, against an in-memory request whose header calls cost almost nothing. It also runs hand-written Zig that makes the same calls, and checks that both leave the same headers, so the difference is the cost of interpreting. Best of 7 runs, ReleaseSafe, pinned to one CPU; times are net of copying the request (132 ns, for a request with room for heavy's 45 headers).

| Plans | Ops | Interpreted | Hand-written | Cost of interpreting |
|---|---|---|---|---|
| example | 19 | 112 ns | 57 ns | 55 ns (2.9 ns/op) |
| route, 10 branches | 39 | 233 ns | 245 ns | -11 ns |
| route, 40 branches | 159 | 782 ns | 823 ns | -42 ns |
| heavy.rw4u, all three hooks | 142 | 4,719 ns | 3,519 ns | 1,200 ns (8.5 ns/op) |

The hand-written routing formats each branch's expected value on every request, which the plan has ready-made, and that formatting costs more than interpreting: the plan is the faster of the two. In heavy, most of both times is 8 PCRE2 matches and the bench host's lookups among the request's headers.

## Cost to load

traffic_server starts with 500 remap rules, each creating its own instance of the plugin with the same rules file. The cost per instance is:
- **Load time:** from "remap.yaml failed to load" (which starts the remap.config load) to "remap.config finished loading" in diags.log.
- **Baseline:** minus the same 500 rules with no plugin.
- **Per instance:** that difference divided by 500.

7 runs each.

| Engine | Ruleset | remap.config load (median) | Range | Per instance |
|---|---|---|---|---|
| none | - | 5 ms | 4-5 | - |
| header_rewrite | example | 19 ms | 18-20 | 28 µs |
| zig_dsl | example | 21 ms | 20-22 | 32 µs |
| Lua | example | 1982 ms | 1818-2624 | 3954 µs |
| header_rewrite | route40 | 45 ms | 44-47 | 80 µs |
| zig_dsl | route40 | 60 ms | 57-62 | 110 µs |
| Lua | route40 | 4574 ms | 4324-5488 | 9138 µs |
| header_rewrite | flat400 (33 KB) | 438 ms | 427-457 | 866 µs |
| zig_dsl | flat400 (33 KB) | 429 ms | 423-438 | 848 µs |
| Lua | flat400 | 36594 ms | 35846-38310 | 73178 µs |

**Lua:** each rule names its own copy of the script. The Lua plugin loads a script once for all the rules naming the same file, so 500 rules sharing one script cost one load. Each load runs the script in each of the plugin's Lua states, 256 by default; `--states` sets fewer.

The loader alone (`loader.load` with the plugin's allocator, best of 200, ReleaseSafe) takes:
- 12 µs for example;
- 77 µs for route40;
- 758 µs for flat400.

So zig_dsl's loader costs about 1.9 µs per rule, against header_rewrite's 2.2 µs. The rest of zig_dsl's time per instance is reading the file and creating the instance. Under perf, Zig's tokenizer is the largest single cost of loading. That is partly because the loader's safety pre-scan and std.zig's parser each tokenize the file.

## Fixes found by these measurements

All four are in the numbers above.

- **The 8 KiB scratch buffer.** The buffer that builds header values is declared `undefined`, and in ReleaseSafe Zig fills undefined memory with 0xAA. That fill ran on every request and was 1.1% of traffic_server's CPU under load.
  - `zds_engine_do_remap` now turns runtime safety off for its own body; the interpreter it calls keeps its checks.
  - This saved about 0.3 µs per request.
- **The rules file buffer.** The glue read the rules file into a buffer of the 1 MiB limit, zero-filled for every instance. That was 29% of startup with 500 instances.
  - It now reads in chunks, and the buffer grows only to the file's size.
  - This took the example from 40 to 22-26 µs per instance.
- **The URL handle.** Every test of the path or query fetched the client request's URL handle from Traffic Server and released it, 16 times per request on a 32-rule ruleset.
  - The handle is now fetched once per run, like the header handles, and dropped before a call to another plugin, which may replace the URL object.
  - This saved about 0.4 µs per request on that ruleset.
- **Stack probes in `buildValue`.** Building a header value with a sorted query keeps every parameter on the stack. Inlined into `buildValue`, that made its frame 12.6 KB, and Zig probes each page of a frame that large on every call, for every interpolated value.
  - Sorting now runs in its own function, and `buildValue` no longer probes.
  - This saved about 0.7 µs per request on that ruleset, which builds 14 values; on heavy.rw4u the two fixes together took zig_dsl from 20.0 to 19.3 µs.

## Reproducing

From a Release build, installed anywhere:

```sh
# The ruleset pairs behave the same.
python3 bench/e2e.py equiv --prefix <install prefix>
# Cost per request; --rulesets picks some, --cripts adds Cripts.
python3 bench/e2e.py request --prefix <install prefix> --ats-cpus 0-3 --client-cpus 4-7
# Cost to load.
python3 bench/e2e.py load --prefix <install prefix>
# The interpreter alone; run from this directory.
zig build-exe -lc -lpcre2-8 -O ReleaseSafe -mcpu=baseline bench.zig && ./bench
```

- **What e2e.py changes:** it copies the installation into a runroot under `--work` (default `./zig_dsl_bench`) and configures and runs traffic_server there. The installation is not changed.
- **Ports:** 18080 for the proxy, 18081 for the echo origin; `--proxy-port` and `--origin-port` choose others.
- **Tools needed:** `request` needs h2load and taskset.
- **Lua:** the Lua versions run when the installation has the Lua plugin (`tslua.so`, built when LuaJIT is found).
- **Cripts:** `--cripts <prefix>` compiles the Cripts against the Cripts headers and library under that prefix (`include/`, `lib/`) with `c++`, and adds them to `equiv` and `request`. The installation given with `--prefix` must be built with ENABLE_CRIPTS=ON.
- **CPU choice:** choose `--client-cpus` on physical cores other than `--ats-cpus`. `lscpu -e=CPU,CORE` shows which CPUs share a core.

## Caveats

- **One machine, over loopback.** The comparison between engines should carry over to other hardware; the absolute numbers won't.
- **Small effect, short runs.** Each engine adds a few microseconds to a 23 µs request, so requests per second varies more than CPU per request. CPU time is the number to compare.
- **Little I/O per request.** With statichit answering, each request does little I/O. With a real origin, the engine is a smaller share of each request.
- **Not run under load:** the flat400 ruleset was only timed for loading, and rules that call other plugins weren't measured.
- **Lua as written:** the Lua versions are written as a Lua user would, with the plugin's defaults. Fewer Lua states, or other tuning, would change its load time and may change its cost per request.
- **Cripts load time:** not measured. Here each Cript was compiled ahead of time; when Traffic Server compiles a `.cript` itself, loading includes a C++ compile.
- **Other programs:** a game running on the same machine during an earlier attempt made rounds vary by 2-3 µs. These numbers are from a run while other programs' tests were running, with a load average of 1.3 to 6.9: their medians agree within about 0.5 µs with an earlier run on an idle machine, except where the fixes above changed them, but some ranges are 10-20 µs wide.
