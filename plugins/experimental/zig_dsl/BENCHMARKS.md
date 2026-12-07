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

- **Per request:** zig_dsl adds about what header_rewrite adds, and less where running the rules is a large share of the cost.
  - Doc example: about the same, 0.8 µs against 0.9 µs.
  - 40-branch table: 1.0 µs against 2.5 µs, 60% less. zig_dsl reads X-Tenant from Traffic Server once for its 40 tests; header_rewrite reads it for each.
  - Regular expressions with captures: the same, 0.5 µs.
  - heavy.rw4u, 46 rules over three hooks: 10.0 µs against 11.0 µs, 1.0 µs less.
  - A request with no plugin costs 11.2 µs.
- **Cripts**, compiled C++:
  - within 0.2 µs of zig_dsl on every ruleset but two;
  - on the 40-branch table, under half of zig_dsl, 0.4 µs, since it compares in native code rather than interpreting a plan;
  - on heavy, 0.3 µs less than zig_dsl, 9.7 µs.
- **Lua** (the Lua plugin, LuaJIT):
  - adds 2.0-17.4 µs, 1.7 to about 7 times what zig_dsl adds;
  - costs 1.6-2.4 µs more than zig_dsl on every ruleset that serves the page but the 40-branch table and heavy, even one that compares a single string, so most of it is the plugin's per-request work rather than the rules;
  - costs 7.4 µs more than zig_dsl on heavy.
- **Other rulesets:** cookies, query parameters, URL changes, client IP, time of day, response headers, redirects and answering without the origin.
  - zig_dsl, header_rewrite and Cripts are within 0.3 µs of each other on all of them.
  - Writing 20 headers costs those three the same, about 4 µs: that cost is Traffic Server's header API, not the engine.
- **Many rules cost zig_dsl, header_rewrite and Cripts about the same:** on heavy, about 0.2 µs a rule, nearly all of it Traffic Server's header calls and PCRE2.
- **Load:** a matter of milliseconds per reload for zig_dsl and header_rewrite.
  - Small files: zig_dsl costs 2 µs more per instance.
  - 40-branch table: zig_dsl is 22% slower.
  - 400 rules: about the same; zig_dsl is 2% slower.
  - Lua loads each rule's script into each of its 256 Lua states: 3.2 ms per instance for the example, and 53 ms per instance for 400 ifs. Rules that name the same script share one load.
- **Where the time goes:** most of the cost per request is Traffic Server itself (the plugin chain and the header API), not the engine.
  - Interpreting the plans costs zig_dsl about 45 ns per request for the example, and about 0.3 µs for heavy's 110 operations. On the routing tables the plan is a little faster than hand-written code.
- **Prism**, which runs hrw4u's Typed IR, was measured in a build of its own branch: see [Prism](#prism).

## Setup

- **Machine:**
  - AMD Ryzen AI Max+ 395 (16 cores, 32 threads), 128 GB.
  - Void Linux, kernel 7.3.
  - Loopback only.
- **Build:**
  - Traffic Server 11.0.0, master at 2bae2ed8a with this plugin added, as in this commit.
  - CMake Release (-O3), GCC 14.2, with ENABLE_CRIPTS=ON: a Cripts plugin only runs in a traffic_server built with Cripts, whose threads keep a Cripts allocator.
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
  - h2load on CPUs 4-7, which are other physical cores, not SMT siblings of 0-3 (those are 16-19).
- **A quiet machine:** each benchmark started only once the CPUs had been under 1% busy for 10 seconds; they were under 0.1% each time.
- **Power:** the machine is limited to 75 W, with the powersave governor, and shares that with its GPU, so its speed varies between runs (see [Caveats](#caveats)).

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
- **heavy:** heavy.rw4u, an hrw4u file, in every hook: in remap 32 independent ifs, 8 each of a header equality, a path prefix, an anchored pattern with a capture built into a header, and a header in a set of three; then 4 headers in send_request and 10 in send_response, each built from a client header. The header_rewrite version is what hrw4u compiles it to, an `in [...]` as a `("a","b")` set; the zig_dsl version tests each set with `oneOf`. The request matches every equality and set and one pattern, so each rule that can do work does.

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
| none | - | 11.2 µs | 10.9-11.4 | - | 331k |
| header_rewrite | example | 12.1 µs | 11.9-12.3 | 0.9 µs | 309k |
| zig_dsl | example | 12.1 µs | 11.7-12.3 | 0.8 µs | 309k |
| Lua | example | 14.3 µs | 13.9-14.3 | 3.0 µs | 263k |
| Cripts | example | 12.0 µs | 11.7-12.2 | 0.8 µs | 310k |
| header_rewrite | route40 | 13.8 µs | 13.6-14.0 | 2.5 µs | 273k |
| zig_dsl | route40 | 12.2 µs | 11.9-12.3 | 1.0 µs | 305k |
| Lua | route40 | 13.5 µs | 13.1-13.6 | 2.3 µs | 277k |
| Cripts | route40 | 11.7 µs | 11.5-11.9 | 0.4 µs | 318k |
| header_rewrite | regex | 11.8 µs | 11.4-11.9 | 0.5 µs | 316k |
| zig_dsl | regex | 11.8 µs | 11.7-12.0 | 0.5 µs | 318k |
| Lua | regex | 13.8 µs | 13.5-13.8 | 2.5 µs | 272k |
| Cripts | regex | 11.7 µs | 11.4-11.9 | 0.5 µs | 319k |
| header_rewrite | heavy | 22.2 µs | 22.0-22.3 | 11.0 µs | 172k |
| zig_dsl | heavy | 21.2 µs | 20.9-21.4 | 10.0 µs | 180k |
| Lua | heavy | 28.6 µs | 28.2-28.8 | 17.4 µs | 135k |
| Cripts | heavy | 20.9 µs | 20.7-21.2 | 9.7 µs | 182k |

The added column subtracts the unrounded medians, so it can differ by 0.1 µs from the difference of the rounded figures beside it.

The ranges over the 7 rounds, in this table and in More rulesets, are at most 0.6 µs wide, so differences under about 0.2 µs are within them.

**route40:** zig_dsl adds 60% less than header_rewrite. Its read cache gives the 40 tests of X-Tenant one lookup between them, where header_rewrite looks the header up and joins its duplicates for each. **Example and regex:** the two are about the same; header_rewrite, zig_dsl and Cripts all match the regex ruleset with PCRE2, which dominates that case.

**heavy:** zig_dsl costs about 1.0 µs less than header_rewrite, and Cripts 0.3 µs less than zig_dsl. zig_dsl was 0.7-1.1 µs under header_rewrite in every run of heavy on this machine since it tests sets with `oneOf`, the Prism builds' included. For the benchmark's request its 46 rules make 31 header sets and 8 PCRE2 matches, and those cost the same whichever engine asks for them. The read cache saves zig_dsl 8 header lookups: the set tests read the headers the equality tests read. Interpreting heavy's plans costs about 0.3 µs, about zig_dsl's difference from Cripts (see [The interpreter alone](#the-interpreter-alone)).

**Cripts:**
- On the 40-branch table it adds under half of what zig_dsl does. Each branch is a compiled string compare, where zig_dsl runs four plan ops per branch.
- On the example and regex it is no faster than zig_dsl: there, Traffic Server's header calls and PCRE2 cost more than running the rules.
- On heavy it is 0.3 µs faster than zig_dsl and 1.3 µs faster than header_rewrite.

**Lua:**
- It adds 1.6-2.4 µs more than zig_dsl on every ruleset that serves the page but route40 and heavy, including url, which compares one string and sets the path. A cost that doesn't grow with the rules is the plugin's work for each request, not running them.
- On the 40-branch table the gap is 1.3 µs, less than on the rulesets that test one string: Lua strings are interned, so each of the 40 comparisons compares two pointers.
- On heavy the gap is 7.4 µs. Its rules run in three hooks, and the Lua version builds each header name and value as a new Lua string.

header_rewrite ends a pattern at its next `/`, so in the regex ruleset the path's slash is written `\x2f` in both engines. Written as `/`, header_rewrite matched every path and captured nothing. heavy's header_rewrite patterns write it `\/`, as hrw4u does, which header_rewrite also reads as a slash.

**Where the time goes:** `perf record` on traffic_server during the route40 runs, on an earlier build of this branch on an AMD Ryzen 7 5700X.
- **Each engine's own code** is about 5% of traffic_server's CPU.
- **Traffic Server's API library:** header_rewrite spends 11.3% of CPU there, zig_dsl 9.2%. For each header condition header_rewrite reads every duplicate of the header (`TSMimeHdrFieldNextDup`) and joins them into a `std::string`. zig_dsl compares the first field's value in place.
- **The rest** is Traffic Server: the remap plugin chain, header parsing and the header API calls both engines make.

### More rulesets

From the same run as the table above: the CPU each plugin adds over the 11.2 µs of a request with no plugin.

| Ruleset | header_rewrite | zig_dsl | Lua | Cripts |
|---|---|---|---|---|
| cookie | 0.5 µs | 0.7 µs | 2.6 µs | 0.6 µs |
| query | 0.6 µs | 0.7 µs | 3.0 µs | 0.7 µs |
| url | 0.3 µs | 0.3 µs | 2.0 µs | 0.2 µs |
| ip | 0.8 µs | 0.9 µs | 2.5 µs | 0.7 µs |
| time | 0.5 µs | 0.5 µs | 2.5 µs | 0.3 µs |
| headers20 | 4.3 µs | 4.3 µs | 6.6 µs | 4.2 µs |
| response | 1.0 µs | 1.0 µs | 3.4 µs | 1.1 µs |

**The rules that answer the client themselves cost far less than serving the page:**

| Ruleset | header_rewrite | zig_dsl | Lua | Cripts |
|---|---|---|---|---|
| redirect | 6.4 µs | 6.4 µs | 7.0 µs | 6.2 µs |
| respond | 4.4 µs | 4.4 µs | 5.2 µs | - |

These figures are each request's whole CPU cost; statichit serving a page costs 11.2 µs.

### The interpreter alone

`bench.zig` runs each case's plans, every hook its rules have, against an in-memory request whose header calls cost almost nothing. It also runs hand-written Zig that makes the same calls, reading each value once as the plan does through its read cache, and checks that both leave the same headers, so the difference is the cost of interpreting. ReleaseSafe, pinned to one CPU; each figure is the median of 5 runs of the binary, each the best of 7 timings, net of copying the request (66 ns, for a request with room for heavy's 45 headers). The cost column is the median of each run's own difference, which runs that were faster or slower as a whole leave alone, so it need not equal the difference of the two medians beside it.

| Plans | Ops | Interpreted | Hand-written | Cost of interpreting |
|---|---|---|---|---|
| example | 19 | 70 ns | 27 ns | 43 ns (2.3 ns/op) |
| route, 10 branches | 39 | 131 ns | 137 ns | -11 ns (-0.3 ns/op) |
| route, 40 branches | 159 | 343 ns | 395 ns | -48 ns (-0.3 ns/op) |
| heavy.rw4u, all three hooks | 110 | 2,467 ns | 2,136 ns | 331 ns (3.0 ns/op) |

The routing plans cost a little less than hand-written code, which formats each branch's expected value on every request where the plan has it ready-made. The example's cost includes copying the values it reads twice into the read cache. In heavy, most of both times is 8 PCRE2 matches and the bench host's lookups among the request's headers. Both columns also depend on where the compiler places the code: changes to load-time code alone have moved heavy's plan by about 130 ns either way, with the same instructions executed (`perf stat`) and different branch mispredictions, and the example's hand-written code by 12 ns. Figures a few percent apart between builds are not a change in the work the plan does.

## Cost to load

traffic_server starts with 500 remap rules, each creating its own instance of the plugin with the same rules file. The cost per instance is:
- **Load time:** from "remap.yaml failed to load" (which starts the remap.config load) to "remap.config finished loading" in diags.log.
- **Baseline:** minus the same 500 rules with no plugin.
- **Per instance:** that difference divided by 500.

7 runs each, in a build of this commit on master at 22df42960, a later build than the tables above.

| Engine | Ruleset | remap.config load (median) | Range | Per instance |
|---|---|---|---|---|
| none | - | 4 ms | 3-6 | - |
| header_rewrite | example | 16 ms | 15-18 | 24 µs |
| zig_dsl | example | 17 ms | 17-18 | 26 µs |
| Lua | example | 1580 ms | 1569-1618 | 3152 µs |
| header_rewrite | route40 | 44 ms | 42-45 | 80 µs |
| zig_dsl | route40 | 53 ms | 52-53 | 98 µs |
| Lua | route40 | 3281 ms | 3252-3351 | 6554 µs |
| header_rewrite | flat400 (33 KB) | 309 ms | 302-316 | 610 µs |
| zig_dsl | flat400 (33 KB) | 315 ms | 304-323 | 622 µs |
| Lua | flat400 | 26375 ms | 26180-27763 | 52742 µs |

**Lua:** each rule names its own copy of the script. The Lua plugin loads a script once for all the rules naming the same file, so 500 rules sharing one script cost one load. Each load runs the script in each of the plugin's Lua states, 256 by default; `--states` sets fewer.

The loader alone (`loader.load` with the plugin's allocator, best of 200, ReleaseSafe; `bench.zig` times it) takes:
- 7.3 µs for example;
- 46 µs for route40;
- 490 µs for flat400.

So zig_dsl's loader costs about 1.2 µs per rule, against header_rewrite's 1.5 µs per rule for loading the whole instance. The rest of zig_dsl's time per instance is reading the file, creating the instance, and caches that are colder than in `bench.zig`'s repeated loads. Under perf, about a third of the loader's time is std.zig's parser and tokenizer; the loader's safety pre-scan tokenizes the file a second time. Most of the rest is lowering the syntax tree to plans.

## Fixes found by these measurements

All six are in the numbers above. The savings given for the first four were measured on an earlier build of this branch on an AMD Ryzen 7 5700X, where a request with no plugin cost 22.8 µs.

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
- **One lookup per set.** heavy's 8 rules that test a header against a set of three were written as three `eql` tests joined by `or`, since zig_dsl had no set test. Each test looked the header up again: 16 lookups per request more than header_rewrite, whose set is one condition, as counting the API calls each plugin made showed.
  - `oneOf` tests a set with one lookup, and the zig_dsl version of heavy now uses it.
  - On this machine that took zig_dsl from 0.4 µs over header_rewrite on heavy (11.1 µs against 10.7 µs) to 0.7 µs under it.
- **One read per value.** Each test read its header or URL part from Traffic Server again, so the 40-branch table looked X-Tenant up 40 times per request.
  - The loader marks each read that repeats before anything changes the value, and those reads go through a cache that lasts one hook's run. The cache keeps a copy of each value, since Traffic Server may move a value when its message changes. A change forgets what it may have changed: one header, or everything after a URL change or a call to another plugin.
  - In one run with both builds side by side, this took zig_dsl from 2.0 to 1.0 µs on route40 and from 10.2 to 9.9 µs on heavy, and the other rulesets moved 0.1 µs or less.

## Reproducing

From a Release build, installed anywhere:

```sh
# The ruleset pairs behave the same.
python3 bench/e2e.py equiv --prefix <install prefix>
# Cost per request; --rulesets picks some, --cripts adds Cripts.
python3 bench/e2e.py request --prefix <install prefix> --ats-cpus 0-3 --client-cpus 4-7
# Cost to load.
python3 bench/e2e.py load --prefix <install prefix>
# The interpreter and the loader alone; run from this directory.
zig build-exe -lc -lpcre2-8 -O ReleaseSafe -mcpu=baseline -femit-bin=zig_dsl_bench bench.zig && ./zig_dsl_bench
```

- **What e2e.py changes:** it copies the installation into a runroot under `--work` (default `./zig_dsl_bench`) and configures and runs traffic_server there. The installation is not changed.
- **Ports:** 18080 for the proxy, 18081 for the echo origin; `--proxy-port` and `--origin-port` choose others.
- **Tools needed:** `request` needs h2load and taskset.
- **Lua:** the Lua versions run when the installation has the Lua plugin (`tslua.so`, built when LuaJIT is found).
- **Cripts:** `--cripts <prefix>` compiles the Cripts against the Cripts headers and library under that prefix (`include/`, `lib/`) with `c++`, and adds them to `equiv` and `request`. The installation given with `--prefix` must be built with ENABLE_CRIPTS=ON.
- **Prism:** `--prism <hrw4u>` compiles the hrw4u versions with that hrw4u compiler and adds `prism.so` to all three commands; the installation must have Prism. `--prism-jit <rulesets>` also runs those rulesets with Prism's JIT.
- **CPU choice:** choose `--client-cpus` on physical cores other than `--ats-cpus`. `lscpu -e=CPU,CORE` shows which CPUs share a core.


## Prism

Prism (`prism.so`, on the `asf-master-prism-vm-jit` branch of masaori335/trafficserver-underground) runs the Typed IR the hrw4u compiler writes, with an interpreter or an experimental LLVM JIT. It is not in this tree, so it was measured in a build of that branch at ee9379d476 with this plugin added, every engine built again there, on the machine above. That commit shares a section's repeated header reads, which is what changed route40 from the earlier run at d2885c7ca. Its numbers are kept here for comparison; they come from a different build from the tables above.

- **Rulesets:** Prism runs part of hrw4u. It has no method, cookie, query removal, URL write, redirect or status-and-body answer, so it runs 7 of the rulesets.
- **Local patches:** that branch built with GCC needed `#include <limits>` in `lib/swoc/include/swoc/IPAddr.h`. Its JIT assumed libc++'s `std::string_view` layout, pointer then length; with libstdc++ it crashed or set no header. The JIT here is patched to follow the library's layout.
- **Checked first:** `equiv` matched header_rewrite in all 16 cases for Prism, and in all 16 for its JIT.
- **Quiet machine:** this machine's GPU runs other work, and a round taken while it was busy had a range 10.9 µs wide. The table is from a round with the GPU idle throughout; its widest range was 0.5 µs.

The CPU each plugin adds over the 11.3 µs of a request with no plugin, in that build:

| Ruleset | header_rewrite | zig_dsl | Cripts | Prism | Prism, JIT |
|---|---|---|---|---|---|
| route40 | 2.6 µs | 0.8 µs | 0.4 µs | 0.7 µs | 0.4 µs |
| regex | 0.6 µs | 0.6 µs | 0.5 µs | 0.6 µs | 0.6 µs |
| ip | 0.7 µs | 0.9 µs | 0.6 µs | 0.8 µs | 0.8 µs |
| time | 0.6 µs | 0.4 µs | 0.4 µs | 0.5 µs | 0.6 µs |
| headers20 | 4.3 µs | 4.2 µs | 4.5 µs | 4.8 µs | 4.6 µs |
| heavy | 11.1 µs | 9.8 µs | 10.4 µs | 11.7 µs | 11.0 µs |
| response | 1.0 µs | 1.0 µs | 1.3 µs | 1.3 µs | 1.4 µs |

- **route40:** reading each header once puts Prism's interpreter 1.9 µs under header_rewrite and level with zig_dsl; its JIT ties Cripts. At d2885c7ca they cost 2.3 µs and 2.2 µs.
- **Prism's interpreter** elsewhere is within 0.1 µs of header_rewrite on regex, ip and time, and 0.3-0.6 µs above it on headers20, heavy and response.
- **Its JIT** is 0.7 µs under its interpreter on heavy, level with header_rewrite there, and within 0.2 µs of its interpreter on the other rulesets.
- **Load:** 500 instances of route40 cost Prism 92 µs per instance, zig_dsl 98 µs and header_rewrite 82 µs in the same run. The JIT compiles each instance's rules at load: 8.4 ms per instance.
- **The other engines** agree with the tables above within 0.3 µs, except Cripts on heavy, 0.7 µs higher here: that branch changes Cripts.

### Code size

Prism's code at ee9379d476, counted against its merge base with master (5dd1476b52): cloc's code lines, without blank lines, comments or build files.

| | Prism | zig_dsl |
|---|---|---|
| Plugin | 6,660 C++ | 10,023 Zig and C++ |
| Plugin tests (unit and Uranium) | 7,003 | 13,704 |
| Compiler added to hrw4u | 2,237 Python | none: rules are loaded as data |
| hrw4u tests added | 2,361 Python, plus 2,810 of test data | none |
| Library it links | libcripts, 9,035 (+153 on the branch, +295 of tests) | none beyond PCRE2, OpenSSL and MaxMind, which Traffic Server links already |

- **Prism's plugin:** reading the Typed IR 1,513; interpreter 1,316; LLVM JIT 1,107; entry point, config, manifest, registry and variables 1,181; libprism, its runtime and bridge to Cripts, 912; extension interface, example and `hrw4u-extern` 444; shared header reads 187. A build has the interpreter or the JIT, not both (CMake builds the JIT when it finds LLVM), so it carries about 5,550 of these lines; the JIT also needs libLLVM.
- **hrw4u:** grows from 9,991 to 12,228 lines. New: lowering to Typed IR 894, writing a cript 346, IR nodes and emitter 270, interpolation, externs and features 210; changes to existing files 517.
- **Cripts:** `prism.cc` is a cript (it includes `cripts/Preamble.hpp`), so Prism links the whole library. The headers it calls directly (Headers, Urls, Context, Time, Connections, Crypto, Files) are 3,673 lines.
- **zig_dsl:** the 10,023 lines include its 2,455-line shim to `ts.h`.
- **Not counted:** Prism's benchmarks (1,212) and docs (484); zig_dsl's benchmarks (1,218), checker and settings generator (315).

## Caveats

- **One machine, over loopback.** The comparison between engines should carry over to other hardware; the absolute numbers won't.
- **Small effect, short runs.** Each engine adds a few microseconds to an 11 µs request, so requests per second varies more than CPU per request. CPU time is the number to compare.
- **Little I/O per request.** With statichit answering, each request does little I/O. With a real origin, the engine is a smaller share of each request.
- **Not run under load:** the flat400 ruleset was only timed for loading, and rules that call other plugins weren't measured.
- **Lua as written:** the Lua versions are written as a Lua user would, with the plugin's defaults. Fewer Lua states, or other tuning, would change its load time and may change its cost per request.
- **Cripts load time:** not measured. Here each Cript was compiled ahead of time; when Traffic Server compiles a `.cript` itself, loading includes a C++ compile.
- **The machine's speed varies between runs.** It is limited to 75 W and shares that with its GPU. Of three runs of the full table, one came out higher for every engine on the rulesets that write many headers: heavy cost 12.6 µs for zig_dsl and 13.3 µs for header_rewrite, and headers20 5.6 µs and 5.5 µs. The engines kept their order. The tables above are from the second of two runs made back to back; the first had one range 1.5 µs wide, Lua on heavy, and its figures were the same or lower, by up to 0.9 µs on heavy.
