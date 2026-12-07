.. Licensed to the Apache Software Foundation (ASF) under one
   or more contributor license agreements.  See the NOTICE file
   distributed with this work for additional information
   regarding copyright ownership.  The ASF licenses this file
   to you under the Apache License, Version 2.0 (the
   "License"); you may not use this file except in compliance
   with the License.  You may obtain a copy of the License at

   http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing,
   software distributed under the License is distributed on an
   "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
   KIND, either express or implied.  See the License for the
   specific language governing permissions and limitations
   under the License.

.. include:: ../../common.defs

.. _admin-plugins-zig_dsl:

Zig DSL Plugin
**************

The ``zig_dsl`` plugin runs rules written in a small language that uses Zig
syntax, for a remap rule or, from :file:`plugin.config`, for every request. The
rules can:

* read and change request and response headers;
* change response status codes;
* call other remap plugins, so one rules file can replace a chain of plugins
  on a remap rule.

Rules are data, not code. When a remap rule loads, the plugin parses and
checks its rules file and turns each function into a flat list of operations.
A fixed interpreter runs that list for each transaction. Nothing is compiled:
the rules themselves never become native code. A rules file can still name
remap plugins to call (see `Calling other plugins`_), and a reload loads
them, so a rules file is trusted as a :file:`remap.config` ``@plugin`` line
is. A rules file with any error is rejected as a whole, with the file, line
and column of the error.

The language has no loops, recursion, variables or arithmetic. Each rule is a
straight sequence of ``if``/``else`` statements and method calls, so its cost
per transaction is bounded and known when it loads.

.. contents::
   :local:
   :depth: 2

Building
========

``zig_dsl`` is an experimental plugin. It builds when a Zig 0.17 release
(0.17.x) is installed and experimental plugins are enabled. Zig changes
between releases, so another version, or a development build, leaves the
plugin out:

.. code-block:: bash

   cmake --preset <preset> -DBUILD_EXPERIMENTAL_PLUGINS=ON
   # or, to build only this experimental plugin:
   cmake --preset <preset> -DENABLE_ZIG_DSL=ON

The build produces ``zig_dsl.so`` and the ``zig_dsl_check`` program (see
`Checking rules files`_). When CMake finds libmaxminddb, as for
header_rewrite, ``zig_dsl.so`` links it for `Geolocation`_.

The plugin has been built and run on Linux. The engine also compiles for
FreeBSD and macOS, on x86-64 and ARM, but the plugin hasn't been run there
yet. Zig builds for the machine it runs on; when cross-compiling Traffic
Server, name the target as a Zig triple:

.. code-block:: bash

   cmake --preset <preset> -DENABLE_ZIG_DSL=ON -DZIG_DSL_TARGET=aarch64-linux-gnu

Quick start
===========

Add the plugin to a remap rule in :file:`remap.config`, with the rules file
as its parameter:

.. code-block:: text

   map http://www.example.com/ http://origin.example.com/ @plugin=zig_dsl.so @pparam=hello.zig

The rules file is the plugin's only parameter; a rule with a second
``@pparam`` is rejected. A relative path is relative to the |TS|
configuration directory, as for other plugins. :file:`hello.zig` could be:

.. literalinclude:: ../../../plugins/experimental/zig_dsl/examples/hello.zig
   :language: zig
   :start-after: limitations under the License.

Every request this rule remaps reaches the origin with ``X-Proxied-By: ats``.

Check a rules file before deploying it:

.. code-block:: text

   $ zig_dsl_check hello.zig
   hello.zig: ok: remap (1 ops); 0 plugins; 0 settings; on_error fail_closed

Then reload with ``traffic_ctl config reload``.

Rules for every request
=======================

A rules file named in :file:`plugin.config` runs for every transaction, as
header_rewrite does as a global plugin:

.. code-block:: text

   zig_dsl.so front_door.zig

Its rules can use ``read_request``, which runs before |TS| picks a remap rule:

.. literalinclude:: ../../../plugins/experimental/zig_dsl/examples/global/front_door.zig
   :language: zig
   :start-after: limitations under the License.

* **Restart to change the rules.** They load once, as |TS| starts;
  ``traffic_ctl config reload`` doesn't read them again.
* **A bad file stops |TS| from starting,** as a bad one on a remap rule does,
  so that rules that refuse requests can't go missing unnoticed.
  header_rewrite instead logs an error and runs without the file. Check the
  file first with ``zig_dsl_check --global``.
* **One file a line.** List ``zig_dsl.so`` again for another file. Each hook
  runs the files in :file:`plugin.config`'s order, and then the rules of the
  remap rule.
* **No remap hook and no other plugins.** Those, and next-hop strategies and
  ``redirect`` on the request, belong to a remap rule, so a file that uses
  them is refused. A transaction can have both kinds of
  rules; they share its states (see `Transaction state`_), session fields and
  client address source.
* **Every transaction** includes ones no remap rule matches, requests |TS|
  refuses itself, and those plugins make, such as a ``setBodyFrom`` fetch.
  ``ats.isInternal()`` tells the last.

In ``read_request``:

* **The URL is the client's.** ``host()`` and ``port()`` come from the
  ``Host`` header when the URL names no host, as in most HTTP/1 requests.
* **Changes choose the remap rule.** |TS| looks one up with the host, port,
  scheme and path the rules leave, whether they change the URL or the
  ``Host`` header. If the URL names a host, such as after ``setHost``, the
  header no longer counts.
* **respond answers at once,** with a status of 400-599: no remap rule runs.
* **.skip_remap** sends the request on without a remap rule. Anyone who can
  reach |TS| then chooses where it connects, unless the rules set the URL's
  host themselves.

``post_remap`` runs once a remap rule and its plugins are done, and before
the cache lookup. It sets a cache key for every request, as a cachekey.so line
in :file:`plugin.config` does:

.. literalinclude:: ../../../plugins/experimental/zig_dsl/examples/global/cache_key.zig
   :language: zig
   :start-after: limitations under the License.

* **The URL is final.** ``req.host()``, ``req.path()`` and the like are the
  URL the remap rule left, and ``ats.pristineUrl()`` is the one before it.
  The URL can't change here, nor can ``respond`` answer; the request's
  headers can still change.
* **A remap rule's cache key wins**, since the first key stays. Its parent
  selection URL doesn't: the last one counts.
* **It doesn't run** for a request that |TS| or a remap rule answers itself,
  that no remap rule matches where one is required, or that ``.skip_remap``
  sends on.
* **Rules that fail closed** answer with a 500, as in ``remap``.

Rules files
===========

A rules file is valid Zig syntax, which editors, ``zig fmt`` and ``zig
ast-check`` understand. It is never compiled: ``@import("ats")`` names the
plugin's language, not a Zig module. The plugin accepts only the constructs
described here. Anything else is an error.

A rules file contains, in any order:

* ``const ats = @import("ats");``, which every file needs.
* Optionally, ``pub const on_error = .fail_closed;`` or ``.fail_open``. See
  `When an operation fails`_.
* Plugin declarations, such as ``const cachekey = ats.plugin("cachekey.so",
  .{"--include-headers=Accept-Language"});``. See `Calling other plugins`_.
* Counter declarations, such as ``const denied =
  ats.counter("plugin.zig_dsl.denied");``. See `Counters`_.
* State declarations, such as ``const tier = ats.state("tier");``. See
  `Transaction state`_.
* Session field declarations, such as ``const vip = ats.sessionFlag(3);``.
  See `Session fields`_.
* One ``pub fn`` for each hook the rules use, such as ``pub fn
  send_response(resp: ats.ClientResponse) void { ... }``.

Comments (``//``, ``///`` and ``//!``) can go anywhere.

The limits are:

* a rules file of at most 1 MiB;
* at most 4,096 operations per hook;
* nesting at most 48 deep, counting brackets, ``else if`` chains and runs of
  ``!``;
* at most 16 parts in a built header value, and 8 KiB in all;
* at most 64 plugin declarations;
* at most 64 counter declarations;
* at most 64 state declarations;
* at most 64 distinct strategy names in ``setNextHopStrategy`` calls;
* at most 256 query parameters for ``sortedQuery()`` and ``cachekeyQuery()``
  to order, or for ``withoutMatching()`` and ``onlyMatching()`` to test;
* at most 128 header values in one ``cachekeyHeaders()``,
  ``cachekeyCapture()`` or ``cachekeyCookies()``, and 128 cookies it keeps;
* at most 9 capture groups in a pattern, and captures nested at most 4 deep;
* a value of at most 4 KiB matched against a pattern;
* a ``Cookie`` header, all its fields together, of about 16 KiB that a
  cookie change can rewrite (see `Cookies`_);
* a query of at most 32 KiB after a query change (see `Query parameters`_).

Hooks
=====

Each hook function runs at one point in the transaction. It names its
parameters by type, in any order, with any names. A hook can always read the
client request. Apart from that it can read only the message that hook is
processing, and only that message can be changed.

.. list-table::
   :header-rows: 1
   :widths: 18 42 40

   * - Function
     - Runs
     - Parameters
   * - ``remap``
     - During remap, after core has applied the rule's target URL. The only
       hook that can call other plugins. Only for a remap rule.
     - ``ats.ClientRequest`` (can change it)
   * - ``read_request``
     - When the request's headers have arrived, before remap. Only in
       :file:`plugin.config`'s rules; see `Rules for every request`_.
     - ``ats.ClientRequest`` (can change it)
   * - ``post_remap``
     - After remap and before the cache lookup. Only in
       :file:`plugin.config`'s rules; see `Rules for every request`_.
     - ``ats.ClientRequest`` (can change its headers)
   * - ``send_request``
     - Just before the request goes to the origin. Not on a cache hit.
     - ``ats.ServerRequest`` (can change it), ``ats.ClientRequest``
   * - ``read_response``
     - When the origin's response headers arrive, before |TS| decides whether
       to cache the response. Not on a cache hit.
     - ``ats.ServerResponse`` (can change it), ``ats.ClientRequest``
   * - ``send_response``
     - Just before the response goes to the client, including cached and
       error responses.
     - ``ats.ClientResponse`` (can change it), ``ats.ClientRequest``

A remap rule's file that defines ``read_request`` is rejected, as remap
plugins first run after it, and so is one that defines ``post_remap``; use
``remap``. So is a file in :file:`plugin.config` that
defines ``remap``.

A remap rule's hooks after remap are attached to each transaction it remaps,
as header_rewrite does for its hook conditions. A rules file without a
``remap`` function still runs its other hooks.

Only declare the parameters a hook uses. The plugin accepts unused
parameters, but ``zig ast-check`` reports them as errors.

Reading values
==============

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Accessor
     - Value
   * - ``msg.header("Name")``
     - The value of the first field named ``Name`` in that message. The name
       is not case sensitive. Duplicate fields after the first are ignored.
   * - ``req.method()``
     - The client request's method, such as ``GET``.
   * - ``req.path()``
     - The client request's URL path, with no leading slash (``a/b`` for
       ``/a/b``), as header_rewrite presents it. After remap, this is the
       remapped path.
   * - ``req.host()``
     - The client request's URL host. After remap, this is the target's
       host, not the one the client asked for. In ``read_request``, it is
       the ``Host`` header's when the URL names none.
   * - ``req.query()``
     - The URL query, without the ``?``.
   * - ``req.queryParam("name")``
     - The value of the URL query parameter ``name``. See
       `Query parameters`_.
   * - ``req.querySuffix()``
     - The URL query with the ``?`` or ``&`` that joins it to a URL, or
       nothing when there is none. Only in whole URLs: redirect targets,
       ``setUrl``, ``setCacheKey``, ``setParentSelectionUrl`` and header
       values. See `Redirects`_.
   * - ``req.sortedQuery()``
     - The URL query, without the ``?``, with its parameters ordered by
       name. Only in values. See `Cache key`_.
   * - ``req.cachekeyQuery()``
     - The URL query, without the ``?``, ordered as cachekey.so orders it.
       Only in values. See `Keys that match cachekey.so`_.
   * - ``req.cachekeyQueryUnsorted().without("name")``, ``only``,
       ``withoutMatching``, ``onlyMatching``
     - The URL query with only some of its parameters, as cachekey.so leaves
       it without sorting. Only in values. See `Keys that match
       cachekey.so`_.
   * - ``req.cachekeyHeaders("/", .{"name"})``
     - The values of the named headers, as cachekey.so adds them to a key.
       Only in values. See `Keys that match cachekey.so`_.
   * - ``req.cachekeyCapture("/", "name", "pattern")``
     - What a pattern captures from the named header's values, as cachekey.so
       adds it to a key. Only in values. See `Keys that match
       cachekey.so`_.
   * - ``req.cachekeyCookies("/", .{"name"})``
     - The named cookies, as cachekey.so adds them to a key. Only in values.
       See `Keys that match cachekey.so`_.
   * - ``req.cachekeyUaClass("/", .{.{ "name", .allow, "pattern" }})``
     - The name of the first class that takes the client's ``User-Agent``, as
       cachekey.so adds it to a key. Only in values. See `Keys that match
       cachekey.so`_.
   * - ``req.cachekeyUaCapture("/", "pattern")``
     - What a pattern captures from ``User-Agent``, as cachekey.so adds it to
       a key. Only in values. See `Keys that match cachekey.so`_.
   * - ``req.cachekeyPrefixCapture("/", .host_port, "pattern")``
     - What a pattern captures from the URL's host and port, as cachekey.so
       adds it to a key. Only in values. See `Keys that match
       cachekey.so`_.
   * - ``req.cachekeyPathCapture("/", .path, "pattern")``
     - The same from the URL's path.
   * - ``req.cachekeyPath("/", .path)``
     - The URL's path with a separator before it, or nothing when it is
       empty, as cachekey.so adds it to a key. Only in values. See `Keys that
       match cachekey.so`_.
   * - ``req.query().without("name")``, ``only``, ``withoutMatching``,
       ``onlyMatching``
     - The URL query, ``sortedQuery()`` or ``cachekeyQuery()``, with only
       some of its parameters. Only in values. See `Picking a key's query
       parameters`_.
   * - ``req.scheme()``
     - The URL scheme, such as ``http``.
   * - ``req.port()``
     - The URL port in decimal, or the scheme's default port when the URL
       names none.
   * - ``req.cookie("name")``
     - The value of the cookie ``name`` in the request's ``Cookie`` header.
       See `Cookies`_.
   * - ``req.clientIp()``
     - The address of the client's connection, as |TS| logs it, such as
       ``192.0.2.7`` or ``2001:db8::1``. An IPv4 client on an IPv6 socket
       (``::ffff:192.0.2.7``) is given as IPv4. On a port with the ``pp-clnt``
       option it is the source address from the PROXY protocol header; on
       any other port behind a load balancer it is the load balancer's.
       Rules can take it from elsewhere; see `Client address source`_.
       Empty, and matching no test, when the transaction has none.
   * - ``req.clientIp().prefix(24, 48)``
     - The client address cut to a prefix, as header_rewrite's
       ``%{CIDR:24,48}``: the first 24 bits of an IPv4 address, or 48 of an
       IPv6 one, kept and the rest zeroed, so ``192.0.2.7`` gives
       ``192.0.2.0`` and ``2001:db8:abcd:12::1`` gives ``2001:db8:abcd::``.
       It is text, written as |TS| writes addresses; test it with ``eql`` and
       the other text tests, or use it in a value. Both numbers are always
       given, at most 32 and 128. Any address takes it, as for ``inCidr``.
       Empty, and matching no test, when the transaction has no address,
       where header_rewrite gives ``0.0.0.0``.
   * - ``req.clientPort()``
     - The port of the client's address, from the same source as
       ``clientIp()``. A number: see `Transaction ids, counts and random
       numbers`_ for its tests.
   * - ``req.localIp()``, ``req.localPort()``
     - |TS|'s address and port that the client connected to, as
       header_rewrite's ``%{IP:INBOUND}`` and ``%{INBOUND:LOCAL-PORT}``.
   * - ``req.protocolStack()``
     - The client connection's protocols, joined by commas, as
       header_rewrite's ``%{INBOUND:STACK}``, the HTTP version first, such
       as ``h2,tls/1.3,tcp,ipv4``. Test one with ``contains``:
       ``contains("tls/")`` for TLS, ``contains("h2")`` for HTTP/2.
   * - ``req.tcpInfo(.rtt)``
     - A field of the kernel's ``TCP_INFO`` for the client connection, as
       header_rewrite's ``%{TCP-INFO}``: ``.rtt``, the smoothed round-trip
       time, and ``.rto``, the retransmission timeout, both in
       microseconds; ``.snd_cwnd``, the congestion window in segments; and
       ``.retrans``, the segments sent again and not yet acknowledged. A
       number: see `Transaction ids, counts and random numbers`_ for its
       tests. Missing for a request |TS| or a plugin made itself, a client
       not on TCP (HTTP/3), and on systems without ``TCP_INFO``.
   * - ``req.clientCert(.subject)``, ``req.localCert(.subject)``
     - A field of the certificate the client presented, or of |TS|'s own
       on the client connection, as header_rewrite's
       ``%{INBOUND:CLIENT-CERT:SUBJECT}`` and ``SERVER-CERT``. See
       `Certificates`_.
   * - ``resp.status()``
     - The status of the response the hook is processing. Only in
       ``read_response`` and ``send_response``. Usable only in conditions.

``method()``, the client connection's values and the URL parts are only
available on the client request. ``clientIp()`` is the same in every hook
unless the rules choose another source for it. ``ats.txnId()``
and the transaction's other ids and counts are in `Transaction ids, counts
and random numbers`_; the origin's side, the next hop and the remap rule's
URLs are in `Origin, next hop and remap rule`_.

.. warning::

   ``header("Name")`` reads only the first ``Name`` field, and the origin
   may read a different one: many read the last. A client that sends
   ``X-Auth`` twice can get past a rule that tests the first copy, while
   the origin trusts the second. When a rule decides access or routing on
   a header the client sent, also pass on only the copy it tested:

   .. code-block:: zig

      if (!req.header("X-Auth").eql("expected")) {
          req.respond(403, "forbidden\n", "text/plain");
      }
      req.setHeader("X-Auth", req.header("X-Auth"));

   ``setHeader`` keeps the first field and removes the others, so the
   origin sees the value the rule tested.

Certificates
------------

``req.clientCert(field)`` reads the certificate a client presented for
mutual TLS, and ``req.localCert(field)`` |TS|'s own certificate on the
client connection, which header_rewrite calls ``SERVER-CERT``; it is not
the origin's. Both work in every hook, in conditions and in values, and
give the field as header_rewrite does:

.. list-table::
   :header-rows: 1
   :widths: 20 80

   * - Field
     - Value
   * - ``.pem``
     - The certificate in PEM, its line breaks made spaces so it fits in a
       header.
   * - ``.signature``
     - The signature in upper-case hex.
   * - ``.subject``, ``.issuer``
     - The name on one line, as ``O = Example, CN = client``.
   * - ``.serial``
     - The serial number in hex, as ``5A17``.
   * - ``.not_before``, ``.not_after``
     - When the certificate starts and stops being valid, as
       ``Nov 21 16:14:42 2126 GMT``.
   * - ``.version``
     - X.509's version number, which counts from 0: ``2`` for a v3
       certificate.
   * - ``.san_dns``, ``.san_ip``, ``.san_email``, ``.san_uri``
     - The subject alternative names of that kind, joined by ``;``, as
       ``client.example.com;api.example.com``. An IPv6 address is in its
       short form, as ``2001:db8::10``.

.. code-block:: zig

   pub fn remap(req: ats.ClientRequest) void {
       if (!req.clientCert(.pem).exists()) {
           req.respond(403, "a client certificate is required\n", "text/plain");
       }
       if (req.clientCert(.san_dns).matches("(^|;)api\\.example\\.com($|;)")) {
           req.setHeader("X-Client", req.clientCert(.subject));
       }
   }

* **Asking for one.** |TS| asks a client for a certificate only when
  ``verify_client`` in :file:`sni.yaml`, or
  :ts:cv:`proxy.config.ssl.client.certification_level`, is ``MODERATE``
  or ``STRICT``, and then verifies any it gets or fails the handshake. So
  a certificate the rules can read is one |TS| verified.
* **Missing.** Without TLS, on an internal request, or when the client sent
  none, every field is missing, as is a kind of subject alternative name
  the certificate has none of. A missing field matches no test, so
  ``exists()`` tells whether there is one, and in a value it is empty.
* **Lists.** Test one name of a list with a regular expression anchored on
  the ``;`` around it, as above: ``contains("api.example.com")`` also
  matches ``api.example.com.evil``.
* **The client chose the text.** A client's certificate holds what the
  client put in it, within what the CA signed. A field that would end a
  header line fails the operation that uses it, as a header value read
  from a request does.

Cookies
-------

``cookie("name")`` reads one cookie of a request's ``Cookie`` header, and
``setCookie``, ``addCookie`` and ``rmCookie`` change it. They work on the
client request and, in ``send_request``, on the server request:

.. code-block:: zig

   if (req.cookie("beta").eql("1")) {
       req.setHost("beta.origin.example");
   }
   req.rmCookie("tracking");
   req.setCookie("edge", .{ "v", req.header("X-Version") });

* **Names** are case sensitive, as :rfc:`6265` says: ``cookie("Session")``
  doesn't read ``session``. header_rewrite's ``COOKIE`` condition ignores
  case, so check converted names against what clients send.
* **Missing cookies** are like missing headers: a test on one is false,
  ``exists()`` tells whether it is there, and in a value it is empty.
* **Several fields.** A request may carry more than one ``Cookie`` field,
  as HTTP/2 clients may send. A read looks through all of them, in order,
  and a change rewrites them as one field, with the cookies separated by
  ``; ``. Removing the last cookie removes the field.
* **Values** must be valid cookie values: no spaces, controls, ``"``,
  ``,``, ``;`` or ``\``. A literal that breaks this is an error when the
  rules load. A built value that does, for example one copied from a client
  header holding ``;``, fails the operation, so a client can't add cookies
  of its own through it.
* **Size.** Reading has no limit. A change fails the operation when the
  request's ``Cookie`` fields total more than about 16 KiB.
* Response cookies are ``Set-Cookie`` fields: change their attributes with
  ``setCookieAttribute``, below, and the rest with the header operations.

``resp.setCookieAttribute(cookie, attribute, value)`` changes one
attribute of a response's ``Set-Cookie`` fields, in ``read_response`` and
``send_response``. ``cookie`` names the cookie, or is ``null`` for every
one the response sets:

.. code-block:: zig

   pub fn send_response(resp: ats.ClientResponse) void {
       resp.setCookieAttribute(null, "Secure", true);
       resp.setCookieAttribute(null, "HttpOnly", true);
       resp.setCookieAttribute("session", "SameSite", "Lax");
       resp.setCookieAttribute("session", "Max-Age", null);
   }

* **Attributes** are those of :rfc:`6265`'s update (RFC 6265bis):
  ``Expires``, ``Max-Age``, ``Domain``, ``Path`` and ``SameSite`` take a
  value, or ``null`` to remove the attribute; ``Secure``, ``HttpOnly`` and
  ``Partitioned`` take ``true`` to add the flag and ``false`` to remove it.
  A name in any case matches, and is written as listed here.
* **Changes.** An attribute already in the field is replaced where it is,
  and later copies of it are dropped; a missing one is added at the end.
  The cookie's name and value, and its other attributes, are kept.
* **Values.** A literal is checked when the rules load: ``SameSite`` is
  ``Strict``, ``Lax`` or ``None``, ``Max-Age`` a whole number of seconds,
  and none may hold ``;`` or control characters. A built value that is
  empty, such as a missing header's, changes nothing; one holding ``;`` or
  a control character fails the operation, so a client can't add
  attributes of its own through it.

Query parameters
----------------

``queryParam("name")`` reads one parameter of the client request URL's
query, and in ``remap`` ``setQueryParam``, ``rmQueryParam`` and
``keepQueryParams`` change the query:

.. code-block:: zig

   if (req.queryParam("v").eql("2")) {
       req.setHost("v2.origin.example");
   }
   req.rmQueryParam(.{ "utm_source", "utm_medium" });
   req.setQueryParam("lang", req.header("X-Lang"));

``rmQueryParam`` and ``keepQueryParams`` take one name or a tuple of them.
``keepQueryParams`` removes every parameter it doesn't name.

* **Parameters** are separated by ``&``. A parameter without ``=``, such as
  ``debug`` in ``?debug&v=2``, exists and has an empty value.
* **Names** are case sensitive, and are written as in a URL: a name
  holding a space or one of ``&``, ``=``, ``#`` and ``%`` escapes it, as
  ``req.queryParam("first%20name")`` or ``"100%25"``. A request's name and
  the rule's are compared once both are percent-decoded, so ``%64ebug`` is
  ``debug`` and a client can't escape a character to get past a test or a
  removal. ``+`` is not a space, and a name is decoded once: ``%2541`` is
  ``%41``, not ``A``. A ``%`` that doesn't start an escape is an error when
  the rules load, except after ``cachekeyQuery()``; see `Cache key`_.
  ``setQueryParam`` writes the name as the rule gives it.
* **Values** are as the client sent them; add ``.decoded()`` to decode one,
  as in ``req.queryParam("next").decoded()``.
* **Duplicates.** A read gives the first parameter of a name, and
  ``setQueryParam`` replaces the first and removes the others, or appends
  one. Origins differ on which duplicate they use, so a rule that tests a
  parameter and passes the query on can be fooled by a second copy; remove
  or set the parameter to be sure the origin sees the value tested. Some
  origins also split parameters on ``;``, which zig_dsl doesn't: to them
  ``?x=1;debug=1`` holds a ``debug`` that ``rmQueryParam("debug")`` and
  ``keepQueryParams`` leave in place.
* **Missing parameters** are like missing headers: a test on one is false,
  ``exists()`` tells whether it is there, and in a value it is empty.
* **Changes** keep the other parameters' bytes and order, and drop empty
  ones between ``&&``. Removing every parameter removes the ``?``. A change
  that leaves the query as it was doesn't count as a remap.
* **Values set** can't contain spaces, controls, ``&`` or ``#``. A literal
  that does is an error when the rules load. A built value that does, for
  example one copied from a client header holding ``&``, fails the
  operation, so a client can't add parameters of its own through it.
* **Size.** Reading has no limit. A change fails the operation when the
  changed query would be over 32 KiB.

Decoded values
--------------

``.decoded()`` after ``header(...)``, ``queryParam(...)``, ``path()``,
``query()`` or ``host()`` gives that value percent-decoded once, as
header_rewrite's ``[NORM]`` does. It works in conditions and in values, and
leaves the message unchanged:

.. code-block:: zig

   // Also catches /pr%69vate/, which the raw path doesn't.
   if (req.path().decoded().startsWith("private/")) {
       req.redirect(302, "https://www.example.com/");
   }
   req.setHeader("X-Decoded-Path", req.path().decoded());

Test decoded values wherever a client could otherwise escape a character to
get past a rule. The decoding follows header_rewrite's:

* Decoding happens once, as :rfc:`3986` section 2.4 requires, so
  ``pr%2569vate`` becomes ``pr%69vate``, not ``private``. A decoded value
  can therefore still contain ``%``; test for it if that matters.
* Escaped control characters, ``%00`` to ``%1F`` and ``%7F``, stay encoded,
  so a decoded value can't carry CR or LF into a header.
* ``%3F`` and ``%23`` stay encoded too, so a decoded path placed in a whole
  URL can't start its query (``?``) or fragment (``#``). Unlike
  header_rewrite's ``[NORM]``, a decoded query parameter therefore keeps
  them: ``next=%2Fa%3Fb%3D1`` decodes to ``/a%3Fb=1``.
* A malformed escape, such as ``%4z`` or a trailing ``%``, is kept as it is.
* A decoded value used in a condition is limited to 8 KiB, the same as a
  built value; a longer one fails the operation.
* Decoding can make dot segments: ``pub/%2e%2e%2fadmin`` decodes to
  ``pub/../admin``, which still starts with ``pub/``. Passed to ``setPath``,
  it reaches the origin as is, and many origins resolve it to ``admin``.
  Test for ``..`` before using a decoded path that a prefix test let
  through.

Conditions
==========

Conditions go in ``if`` statements, with ``else if`` and ``else``. They
combine with ``and``, ``or``, ``!`` and parentheses, and are evaluated left
to right, stopping as soon as the result is known.

.. list-table::
   :header-rows: 1
   :widths: 45 55

   * - Test
     - True when the value
   * - ``.eql("v")``, ``.eqlNoCase("v")``
     - equals ``v``
   * - ``.oneOf(.{ "a", "b" })``, ``.oneOfNoCase(.{ "a", "b" })``
     - equals one of the strings. The value is read once for the whole
       list, where ``x.eql("a") or x.eql("b")`` looks a header up again for
       each test.
   * - ``.startsWith("v")``, ``.startsWithNoCase("v")``
     - starts with ``v``
   * - ``.endsWith("v")``, ``.endsWithNoCase("v")``
     - ends with ``v``
   * - ``.contains("v")``, ``.containsNoCase("v")``
     - contains ``v``
   * - ``.matches("re")``, ``.matchesNoCase("re")``
     - matches the regular expression ``re``. See `Regular expressions`_.
   * - ``.exists()``
     - is present. For a header: the message has the field, even if its
       value is empty; for a cookie or query parameter, the request has one
       of that name; for ``ats.nextHopStrategy()`` and the like, the
       transaction has one. Always true for ``method()``, ``path()`` and
       ``host()``.
   * - ``req.clientIp().inCidr("10.0.0.0/8")``,
       ``.inCidr(.{ "10.0.0.0/8", "2001:db8::/32" })``
     - is in one of the ranges. Any address takes it: ``clientIp()``,
       ``localIp()``, ``ats.serverIp()`` and ``ats.outboundIp()``. A range
       without a prefix length, such as ``"192.0.2.7"``, is that address
       alone. Ranges are checked when the rules load: bits past the prefix
       must be zero, so ``10.1.0.0/8`` is an error. An IPv4 range never
       matches an IPv6 address.
   * - ``resp.status().eql(404)``
     - the status is 404
   * - ``resp.status().in(500, 599)``
     - the status is between 500 and 599, inclusive

Any test on a missing header is false, so ``!req.header("X").eql("a")`` is
true when ``X`` is missing. The ``NoCase`` forms compare ASCII letters without
regard to case.

Time of day
-----------

``ats.now()`` is the current time in UTC, in every hook. Its parts take
``.in(lo, hi)``, inclusive, and ``.eql(n)`` in conditions, and each can be
part of a value, written in decimal without leading zeros:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Part
     - Values
   * - ``ats.now().year()``
     - 1970-9999
   * - ``ats.now().month()``
     - 1-12, 1 is January
   * - ``ats.now().day()``
     - 1-31, the day of the month
   * - ``ats.now().hour()``
     - 0-23
   * - ``ats.now().minute()``
     - 0-59
   * - ``ats.now().weekday()``
     - 0-6, 0 is Sunday
   * - ``ats.now().yearDay()``
     - 1-366, 1 is January 1
   * - ``ats.now().epoch()``
     - Seconds since 1970-01-01 00:00 UTC, as header_rewrite's ``%{NOW}``.
       A number: see `Transaction ids, counts and random numbers`_ for its
       tests, such as ``ats.now().epoch().gt(1798761599)``.
   * - ``ats.now().httpDate()``
     - The time as an HTTP date, RFC 9110's IMF-fixdate, such as
       ``Wed, 16 Dec 2026 15:36:38 GMT``: the form ``Date``, ``Expires`` and
       ``Last-Modified`` take. Only in values; header_rewrite has none.

.. code-block:: zig

   pub fn remap(req: ats.ClientRequest) void {
       // Monday to Friday, 09:00 to 16:59 UTC.
       if (ats.now().weekday().in(1, 5) and ats.now().hour().in(9, 16)) {
           req.setHeader("X-Hours", "office");
       }
       req.setHeader("X-Served-At", .{ ats.now().hour(), ":", ats.now().minute() });
       req.setHeader("X-Epoch", ats.now().epoch());
       req.setHeader("X-Sent", ats.now().httpDate());
   }

* Times are always UTC, so rules mean the same on every server whatever its
  time zone, and never shift when daylight saving time starts or ends.
  Convert local times to UTC when writing a rule.
* A range can't wrap around: ``hour().in(22, 6)`` is an error. Write
  ``hour().in(22, 23) or hour().in(0, 6)``.
* A value outside the part's values is an error when the rules load.
* The clock is read once per hook, at the first time test or value, so
  every test and value in one hook sees the same instant. Each hook reads
  it again.

Cache status
------------

``ats.cacheStatus()`` is the result of |TS|'s cache lookup for the
transaction, as header_rewrite's ``%{CACHE}`` names it. It works in
conditions and in values:

.. list-table::
   :header-rows: 1
   :widths: 20 80

   * - Value
     - Meaning
   * - ``miss``
     - Not in the cache; the request goes to the origin.
   * - ``hit-fresh``
     - Served from the cache.
   * - ``hit-stale``
     - In the cache but stale; |TS| revalidates it with the origin.
   * - ``skipped``
     - The cache was off for the transaction, for example through
       ``ats.setConfig("proxy.config.http.cache.http", 0)``.
   * - ``none``
     - No lookup ran, as when remap answered with ``respond`` or a
       redirect.

.. code-block:: zig

   pub fn send_response(resp: ats.ClientResponse) void {
       resp.setHeader("X-Cache", ats.cacheStatus());
       if (ats.cacheStatus().startsWith("hit")) {
           resp.setHeader("Cache-Status", "edge; hit");
       }
   }

* **Hooks.** The lookup comes after remap, so ``cacheStatus()`` is an error
  in ``remap``. It is available in ``send_request``, ``read_response`` and
  ``send_response``.
* **read_response stores what it sets.** A header set there from
  ``cacheStatus()`` is cached with the response, so later hits replay its
  ``miss``. Set such headers in ``send_response``.
* **Typos are errors.** ``eql`` takes one of the five values; anything
  else, such as ``eql("hit")``, is an error when the rules load. Test a
  prefix with ``startsWith("hit")``. It has no ``exists()``.

Transaction ids, counts and random numbers
------------------------------------------

These read what |TS| knows about the transaction and its connections, and
draw random numbers. Each works in every hook unless the table says
otherwise.

.. list-table::
   :header-rows: 1
   :widths: 30 50 20

   * - Function
     - Value
     - Use
   * - ``ats.txnId()``
     - |TS|'s id for the transaction, unique while it runs.
     - Values
   * - ``ats.sessionId()``
     - |TS|'s id for the client connection.
     - Values
   * - ``ats.processId()``
     - The UUID |TS| made when it started.
     - Values
   * - ``ats.uniqueId()``
     - ``processId()``, ``-`` and ``txnId()``: |TS|'s unique id for the
       transaction, as its logs show it.
     - Values
   * - ``ats.txnCount()``
     - How many transactions the client connection has carried, this one
       included: 1 for the first.
     - Values and ranges
   * - ``ats.serverTxnCount()``
     - How many transactions the connection to the origin carried before
       this one: 0 on a new connection. Only in ``send_request`` and
       ``read_response``, which have one.
     - Values and ranges
   * - ``ats.random(n)``
     - A random number from 0 to ``n - 1``, drawn again each time it is
       read. ``n`` is 1 to 65535.
     - Values and ranges

.. code-block:: zig

   pub fn remap(req: ats.ClientRequest) void {
       req.setHeader("X-Request-Id", ats.uniqueId());
       // Sample 1 request in 100.
       if (ats.random(100).eql(0)) {
           req.setHeader("X-Trace", "1");
       }
   }

   pub fn send_request(sreq: ats.ServerRequest) void {
       if (ats.serverTxnCount().gt(0)) {
           sreq.setHeader("X-Reused-Connection", "1");
       }
   }

* **Ranges** are ``in(lo, hi)``, both ends included, ``eql(n)``, ``lt(n)``
  and ``gt(n)``, with plain decimal numbers of at most 4294967295. A range
  ``ats.random(n)`` can't reach, such as ``ats.random(10).in(0, 10)``, is an
  error when the rules load.
* **gt has no upper end** on a count, so ``ats.txnCount().gt(5)`` holds for
  any count past 5, however large. On ``ats.random(n)`` or a session field
  it stops at the largest value, and one past it is an error.
* **Each read draws again.** ``ats.random(100)`` in a condition and again in
  a value are two numbers. To put one draw in several values, keep it in a
  state with ``roll.set(ats.random(100))`` and use ``roll``, tested with
  ``roll.lt(10)`` and the like, as `Transaction state`_ says.
  The numbers come from a generator on each thread, seeded at random; they
  suit sampling, not secrets.
* **Ids are for values.** Ranges of ids mean nothing, so testing
  ``txnId()``, ``sessionId()``, ``processId()`` or ``uniqueId()`` is an
  error.

Files on disk
-------------

``ats.fileReadable("path")`` is a test on its own: true while |TS| can read
the file, as header_rewrite's ``%{ACCESS:path}``. It lets an operator take a
server out of rotation, or start draining it, by removing or adding a file,
with no reload:

.. code-block:: zig

   pub fn remap(req: ats.ClientRequest) void {
       // The load balancer's health check fails once the file is gone.
       if (req.path().eql("health") and !ats.fileReadable("/var/run/trafficserver/in-rotation")) {
           req.respond(503, "out of rotation", "text/plain");
       }
   }

   pub fn send_response(resp: ats.ClientResponse) void {
       // Clients move off while the file is there.
       if (ats.fileReadable("drain")) {
           resp.setHeader("Connection", "close");
       }
   }

* **The path** is a string literal. A relative one is from the rules
  file's directory, as for ``ats.file``; header_rewrite takes it from
  wherever |TS| runs.
* **Checked once a second.** The file is looked at when the rules load,
  then at most once a second, with the last answer in between, so a busy
  server doesn't touch the disk on every request. A change shows within
  about a second; header_rewrite's can take two to three.
* **Readable** means ``access(path, R_OK)`` succeeds for the |TS| user: a
  missing file, or one |TS| may not read, is not readable. A directory it
  may read is.
* **Any hook.** Each path is checked once however often the rules name it,
  and every transaction shares the answer. A rules file may check up to
  64 files.
* **Not for values.** As header_rewrite's ``%{ACCESS}`` gives ``OK`` or
  ``NOT OK``, use the test to pick a value: ``if (ats.fileReadable("x"))``.

Geolocation
-----------

``ats.geoDb("path")`` declares a MaxMind database at the top level, as
header_rewrite's ``--geo-db-path`` names one. Its reads place the client:

.. code-block:: zig

   const ats = @import("ats");
   const country = ats.geoDb("GeoLite2-Country.mmdb");
   const asn = ats.geoDb("/var/db/GeoLite2-ASN.mmdb");

   pub fn remap(req: ats.ClientRequest) void {
       if (country.country().eql("KP")) {
           req.respond(451, "unavailable here", "text/plain");
       }
       req.setHeader("X-Client-Geo", .{ country.country(), "/", country.continent(), "/", asn.asn() });
   }

``country()``
   The country's ISO 3166-1 code, such as ``US``.
``continent()``
   The continent's two-letter code, such as ``NA``.
``asnName()``
   The name of the autonomous system's organization.
``asn()``
   The autonomous system's number: a number, with the tests of `Transaction
   ids, counts and random numbers`_, such as ``asn.asn().eql(15169)``.

* **The address** is the client's, from the same source as
  ``req.clientIp()``; see `Client address source`_. An IPv4 client on an
  IPv6 socket is looked up as IPv4.
* **Missing, not "unknown".** A field the database has no entry or value
  for is missing: empty in a value, and matching no test, so
  ``!country.country().exists()`` finds a client the database can't place.
  header_rewrite gives ``(unknown)`` and ``-1``.
* **Either layout.** Each text field is read as MaxMind lays it out
  (``country.iso_code``, ``continent.code``) and then as flat databases do
  (``country_code``, ``continent``). The ASN fields are
  ``autonomous_system_number`` and ``autonomous_system_organization`` in
  both. GeoLite2 has the country and the ASN in separate databases, so a
  rules file may declare up to 8.
* **The path** is a string literal. A relative one is from the rules
  file's directory, as for ``ats.file``.
* **Opened when the rules load.** A database that won't open rejects the
  rules file, with its line. Each remap rule opens its own, mapped into
  memory, so a reload reads a replaced file. ``zig_dsl_check`` doesn't open
  them, and accepts rules that declare one even where libmaxminddb is
  missing; ``zig_dsl.so`` built without it rejects them.

Origin, next hop and remap rule
-------------------------------

These read the origin's side of the transaction, the next hop |TS| picked
for it, the remap rule's own URLs, and whether a client sent the request
at all. Each works in conditions and in values unless the table says
otherwise.

.. list-table::
   :header-rows: 1
   :widths: 30 50 20

   * - Function
     - Value
     - Hooks
   * - ``ats.serverIp()``
     - The address of the origin, or of the parent when one is used, as
       header_rewrite's ``%{IP:SERVER}``.
     - ``send_request``, ``read_response``, ``send_response``
   * - ``ats.outboundIp()``
     - |TS|'s address on its connection to the origin, as
       ``%{IP:OUTBOUND}``.
     - ``send_request``, ``read_response``, ``send_response``
   * - ``ats.nextHopHost()``
     - The name of the parent or origin |TS| picked, as
       ``%{NEXT-HOP:HOST}``.
     - ``send_request``, ``read_response``, ``send_response``
   * - ``ats.nextHopPort()``
     - Its port. A number, tested as ``ats.txnCount()`` is.
     - ``send_request``, ``read_response``, ``send_response``
   * - ``ats.nextHopStrategy()``
     - The name of the transaction's next-hop strategy, as
       ``%{NEXT-HOP:STRATEGY}``; see `Next-hop strategies`_.
     - any
   * - ``ats.fromUrl(.host)``, ``ats.toUrl(.host)``
     - A part of the remap rule's source or target URL, as header_rewrite's
       ``%{FROM-URL:HOST}`` and ``%{TO-URL:HOST}``: ``.scheme``,
       ``.host``, ``.port`` (in decimal), ``.path`` or ``.query``. The
       path has no leading slash, as ``req.path()``. ``.url`` is the whole
       URL, as ``%{FROM-URL:URL}`` or ``%{FROM-URL}``.
     - ``remap``
   * - ``ats.serverUrl(.path)``
     - The same parts of the URL of the request |TS| sends, as
       ``%{SERVER-URL:PATH}``. Sent to an origin, that URL is the path and
       query alone: ``.host`` is empty and ``.port`` is the scheme's
       default, not the origin's, and ``.url`` is the path and query alone,
       as ``/items?id=7``. Use ``ats.nextHopHost()`` and
       ``ats.nextHopPort()`` for where the request goes.
     - ``send_request``, ``read_response``, ``send_response``
   * - ``ats.pristineUrl(.host)``
     - The same parts of the request's URL as remap found it, before the
       remap rule and its plugins changed it. ``.host`` and ``.port`` come
       from the ``Host`` header when the client's URL has none.
       ``.cachekey_query`` and ``.cachekey_query_unsorted`` are the query as
       ``req.cachekeyQuery()`` and ``req.cachekeyQueryUnsorted()`` give the
       request's; see `Keys that match cachekey.so`_.
     - all but ``read_request``
   * - ``ats.isInternal()``
     - A test on its own: true for a request |TS| or a plugin made itself,
       such as a ``setBodyFrom`` fetch, as ``%{INTERNAL-TRANSACTION}``.
       Not for values.
     - any

.. code-block:: zig

   pub fn remap(req: ats.ClientRequest) void {
       // One rules file for several remap rules, told apart by their source.
       if (ats.fromUrl(.host).eql("api.example.com")) {
           req.setHeader("X-Tier", "api");
       }
       if (ats.isInternal()) {
           req.setHeader("X-Internal", "1");
       }
   }

   pub fn send_response(resp: ats.ClientResponse) void {
       // A cache hit has no next hop.
       if (ats.nextHopHost().exists()) {
           resp.setHeader("X-Served-By", .{ ats.nextHopHost(), ":", ats.nextHopPort() });
       }
   }

* **Hooks.** |TS| picks the origin and builds the request to it after
  remap, so the origin's side and ``serverUrl`` are errors in ``remap`` and
  ``post_remap``, and the remap rule's URLs are an error in the other hooks,
  which don't have them.
* **Missing is empty.** On a cache hit no origin is picked and no request
  is sent, so in ``send_response`` the origin's side and ``serverUrl`` can
  be missing. So can the
  addresses and ports of an internal request, which has no client
  connection. A missing value matches no test and adds nothing to a value.

Regular expressions
-------------------

``matches`` takes a Perl-compatible regular expression, as header_rewrite
does, and is true when it matches anywhere in the value; anchor it with ``^``
and ``$`` to match the whole value. The pattern is a string literal, so a
backslash is written twice: ``"^v(\\d+)/"``. Each pattern is compiled when the
rules load, and a pattern that doesn't compile is an error there, with its
position.

To use what a pattern matched, name the match after the condition. Inside
the body, ``m.group(n)`` is group ``n``, and ``m.group(0)`` the whole match.
It can be any part of a value:

.. code-block:: zig

   if (req.path().matches("^api/v1/(.*)$")) |m| {
       req.setPath(.{ "api/v2/", m.group(1) });
   }

* Only a single ``matches`` test can capture: not one under ``!``, nor one
  combined with ``and`` or ``or``. The name is only valid in the body, not
  in an ``else``.
* The groups are copied when the pattern matches, so they keep what the
  client sent even after the rules change the message, as ``setPath`` does
  above.
* A group that took no part in the match, such as an optional one, is
  empty.
* A capture that is never used is an error, as an unused capture is in Zig.

The value being matched usually comes from the client, so each match is
bounded, and one that reaches a bound fails the operation, as ``on_error``
says, instead of reading as no match:

* **Length.** A value over 4 KiB is not matched. Even with the other bounds,
  two adjacent repeats such as ``(\w+)(\w+)/`` take time that grows with
  the square of the value's length: a few milliseconds at 4 KiB, half a
  second at 64 KiB. A test on a value that may be longer, such as a long
  query or ``Cookie`` header, fails for those requests; a literal test such
  as ``contains`` has no such limit.
* **Backtracking.** A pattern that nests repetition, such as ``^(a+)+$``
  against a long run of ``a`` followed by ``b``, or that has three or more
  adjacent repeats, such as ``^(\w*?)(\w+)(\w+)$``, can reach PCRE2's
  match limit of 10,000 steps, after about 5 ms at most on a 4 KiB value.
  Ordinary patterns, such as ``^api/(\w+)/(.*)$``, stay far below it.
* **JIT.** Every pattern is compiled to machine code with PCRE2's JIT, so a
  pattern can't contain ``(*NO_JIT)``, and the plugin's patterns don't load
  with a PCRE2 built without JIT.
* **Bytes.** Patterns match bytes, not UTF-8 characters, and can't switch
  with ``(*UTF)`` or ``(*UCP)``.

With ``on_error = .fail_open``, a failed match skips the rest of the hook's
rules, so a client that sends a long value gets past any rule after the
test. Keep enforcing rules ahead of patterns, or use ``.fail_closed``.

Changing messages
=================

These are methods of the message the hook can change:

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Operation
     - Effect
   * - ``msg.setHeader("Name", value)``
     - Sets the first ``Name`` field to ``value`` and removes the others, or
       adds the field if there is none.
   * - ``msg.addHeader("Name", value)``
     - Adds a ``Name`` field, keeping any already there.
   * - ``msg.rmHeader("Name")``
     - Removes every ``Name`` field.
   * - ``req.setCookie("name", value)``
     - Sets the cookie ``name`` in the request's ``Cookie`` header, adding it
       if there is none. See `Cookies`_.
   * - ``req.addCookie("name", value)``
     - Adds the cookie ``name`` unless the request already has one.
   * - ``req.rmCookie("name")``
     - Removes every cookie named ``name``.
   * - ``resp.setCookieAttribute("name", "SameSite", "Lax")``
     - Sets an attribute of the response's ``Set-Cookie`` field for
       ``name``, or every one with ``null``. Only in ``read_response`` and
       ``send_response``. See `Cookies`_.
   * - ``resp.setStatus(410)``
     - Sets the response status and its standard reason phrase. Only in
       ``read_response`` and ``send_response``.
   * - ``resp.setReason(value)``
     - Sets the reason phrase after the status, as in ``HTTP/1.1 503 Down
       For Maintenance``, in the same hooks as ``setStatus``. An empty
       value leaves the reason as it is, so a missing header changes
       nothing; a later ``setStatus`` puts the standard one back. HTTP/2
       and HTTP/3 have no reason phrase, so clients using them never see
       it.
   * - ``req.respond(403, body, "text/plain")``
     - In ``remap``, answers the client with this status and body instead of
       contacting the origin. See `Answering without the origin`_.
   * - ``resp.setBody(body, "text/plain")``
     - In ``send_response``, replaces the body of a response |TS| made
       itself. See `Answering without the origin`_.
   * - ``sresp.setBodyFrom(url)``
     - In ``read_response``, answers with the body fetched from ``url`` in
       place of the origin's response. See `Answering without the origin`_.

A value is a string literal, an accessor, or a tuple of them, joined in order:

.. code-block:: zig

   req.setHeader("X-Route", "static");
   resp.setHeader("Access-Control-Allow-Origin", req.header("Origin"));
   sreq.setHeader("X-Original-Request", .{ req.method(), " /", req.path() });

A missing header contributes nothing to a value. Header names may contain
only token characters, after a leading ``@`` for an `internal header
<Internal headers_>`_, and values may not contain CR, LF or NUL. Names and
literal values are checked when the rules load; a value built from a message
is checked as it is built, and one holding CR, LF or NUL fails the operation
as ``on_error`` says.

Rules can read ``Content-Length`` and ``Transfer-Encoding`` but cannot set,
add or remove them; the rules fail to load if they try. |TS| decides where
each message's body ends from those fields, so a rule that changed them
could make the next hop read the body differently, which is how requests
are smuggled. header_rewrite allows the change.

Internal headers
================

A header whose name starts with ``@`` is internal: |TS| keeps it with the
message but never sends it to the origin or the client. Other plugins and
the logs can read it, so it passes values between them and the rules:

.. code-block:: zig

   const cachekey = ats.plugin("cachekey.so", .{"--include-headers=@Tier"});

   pub fn remap(req: ats.ClientRequest) void {
       if (req.cookie("plan").eql("paid")) {
           req.setHeader("@Tier", "paid");
       } else {
           req.setHeader("@Tier", "free");
       }
       cachekey.run();
   }

Here the cache keeps a copy for each tier. Every call that takes a header
name takes an internal one, and a log format reads this one as
``%<{@Tier}cqh>``.

* **Forged headers.** |TS| removes the ``@`` headers a client or an origin
  sends before any plugin runs, so one that a rule reads was set by a plugin
  or by the rules.
* **Which message.** An internal header belongs to the message it was set
  on. One set on the client request can be read from ``req`` in every later
  hook.
* **Cached responses.** One set in ``read_response`` is stored with the
  response, so a cache hit has it too, with the value from when the response
  was stored.
* **Within the rules,** a value no other plugin needs can use
  `Transaction state`_ instead.

Changing the URL
================

In ``remap``, these change the client request's URL:

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Operation
     - Effect
   * - ``req.setUrl(value)``
     - Replaces the whole URL: an absolute ``http`` or ``https`` URL. A
       URL that names no port gets the scheme's default.
   * - ``req.setHost(value)``
     - Sets the host.
   * - ``req.setPort(8080)``
     - Sets the port, a number from 1 to 65535.
   * - ``req.setPath(value)``
     - Sets the path. A leading slash is optional: ``"a/b"`` and ``"/a/b"``
       both give ``/a/b``.
   * - ``req.setQuery(value)``
     - Sets the query, without the ``?``. ``""`` removes it.
   * - ``req.setQueryParam("name", value)``
     - Sets the query parameter ``name``. See `Query parameters`_.
   * - ``req.rmQueryParam("name")``
     - Removes every query parameter named ``name``, or named in a tuple
       of names.
   * - ``req.keepQueryParams(.{ "a", "b" })``
     - Removes every query parameter not named.
   * - ``req.setScheme("https")``
     - Sets the scheme, ``http`` or ``https``.

Values are built as for headers, so a path can extend the current one:

.. code-block:: zig

   req.setPath(.{ "v3/", req.path() });
   req.setUrl(.{ "https://origin.example/v3/", req.path(), req.querySuffix() });

* **Order.** Core copies the remap rule's target into the URL before the
  rules run, so the changes start from the target. Later rules, and plugins
  called later, see the changed URL.
* **Effect.** The origin request and the cache key both use the changed URL.
  Unless :ts:cv:`proxy.config.url_remap.pristine_host_hdr` is on, core then
  rewrites the ``Host`` header from the new host and port, as it does for any
  remap.
* **Only in remap and read_request.** The other hooks run after the cache
  lookup, so a URL change there would make the origin's answer be cached
  under a different URL.
* **Checked values.** A value can't contain spaces or control characters. A
  path can't contain ``?`` or ``#``, nor start with ``//``. A query can't
  contain ``#``. A host is at most 255 letters, digits and ``-._~``, or an
  IPv6 address in brackets; percent escapes are refused, because the cache
  key unescapes the host but not the path. ``setUrl`` checks each part the
  same way, and refuses a URL naming a user (``user@host``) or a fragment;
  the scheme's case doesn't matter. It checks the whole URL before changing
  any part, so a refused one leaves the URL as it was.
  A literal is checked when the rules load. A value built from a header is
  checked as it is built, and a bad one fails the operation as ``on_error``
  says, so a client can't use a header to add a second request line, nor
  through ``setPath`` a query.
* **Client text in setUrl** can set the query. ``setUrl`` splits the whole
  URL at its first ``?``, so a header holding ``a?admin=1`` placed before
  the query becomes one. A decoded path can't, as ``decoded()`` keeps
  ``%3F`` encoded. Build the path from a header with ``setPath``, or test
  the header for ``?`` first.
* **Swapping part of a path** takes a ``matches`` test with a capture, as in
  `Regular expressions`_: the new path is built from the groups.

Next-hop strategies
===================

In ``remap``, ``req.setNextHopStrategy("name")`` sends the transaction to its
parents through a strategy from :file:`strategies.yaml`, in place of the
remap rule's ``@strategy`` or :file:`parent.config`.
``req.setNextHopStrategy(null)`` clears the strategy, so
:file:`parent.config` applies:

.. code-block:: zig

   if (req.path().startsWith("video/")) {
       req.setNextHopStrategy("video");
   } else if (req.header("X-Legacy").exists()) {
       req.setNextHopStrategy(null);
   }

* **Checked at load.** The name is a literal, looked up in the
  :file:`strategies.yaml` of the remap configuration the rules load with. A
  name it doesn't have rejects the rules file, with the line and column of
  the call. header_rewrite's ``set-next-hop-strategy`` instead logs an error
  and does nothing.
* **Only in remap**, as in header_rewrite: parent selection reads the
  strategy before any later hook runs.
* **A name built from the request**, as header_rewrite's
  ``set-next-hop-strategy %{CLIENT-HEADER:X-Strategy}`` allows, isn't
  supported: test the header and name each strategy, as above.

Cache key
=========

|TS| caches a response under its request's URL, after remap. In ``remap``, and
in ``post_remap`` for :file:`plugin.config`'s rules, ``req.setCacheKey(value)``
gives it another key, so that requests whose URLs differ in ways the origin
ignores share one cached object:

.. code-block:: zig

   if (req.path().startsWith("static/")) {
       // The origin ignores a static file's query.
       req.setCacheKey(.{ "/", req.host(), "/", req.path() });
   } else {
       // "?a=1&b=2" and "?b=2&a=1" are one object.
       req.setCacheKey(.{ "/", req.host(), "/", req.path(), "?", req.sortedQuery() });
   }

``ats.cacheKey()`` is the key the cache lookup used: the one
``setCacheKey`` set, or the remapped URL. As with ``cacheStatus()``, it is
available in ``send_request``, ``read_response`` and ``send_response``, and
can be part of a value but not tested. It is mostly for checking keys, as
in ``resp.setHeader("X-Cache-Key", ats.cacheKey())``.

* **The first key stays.** Core keeps the first key a transaction sets. A
  later ``setCacheKey``, or a called cachekey.so after it, changes nothing,
  and the same holds the other way round.
* **The key is only a key.** It doesn't change the request sent to the
  origin; use ``setUrl`` and the URL setters for that. It must parse as a
  URL, so it can't be empty or hold spaces or control characters. A literal
  is checked when the rules load, a built key as it is built, and a bad one
  fails the operation as ``on_error`` says.
* **Start the key with** ``/``, or with a whole ``http://`` or ``https://``
  URL. Core can drop all the text of another key when it parses it: it
  reads both ``|site|a`` and ``|site|b`` as ``/``, so one URL's object is
  served for the other. cachekey.so's ``--separator=|`` does the same.
* **Sorting** orders parameters by name as the client sent them, without
  decoding, then by value, and keeps duplicates. ``sortedQuery()`` works in
  any value, so ``req.setQuery(req.sortedQuery())`` sorts the query sent to
  the origin too. A query of more than 256 parameters fails the operation.
* **Changing a key** points every request at new objects; the ones stored
  under the old keys stay until they expire or are evicted.

Parent selection URL
--------------------

Where |TS| picks a parent by a consistent hash, it hashes the request's URL.
In ``remap`` and ``post_remap``, ``req.setParentSelectionUrl(value)`` gives it
another URL to hash, so that requests for one cached object go to the same
parent:

.. code-block:: zig

   // "?utm_source=mail" goes to the parent that has the object already.
   req.setCacheKey(.{ "/", req.host(), "/", req.path() });
   req.setParentSelectionUrl(.{ "/", req.host(), "/", req.path() });

* **The same values** work as in ``setCacheKey``, with the same checks, and
  the URL should start the same way. One that core can't parse fails the
  operation as ``on_error`` says.
* **The last one counts**, unlike the cache key, where the first does.
* **Which parents.** :file:`parent.config` with ``consistent_hash`` always
  hashes all of it. A strategy in :file:`strategies.yaml` uses it only with
  ``hash_url: parent``, and then hashes its path alone unless ``hash_key``
  says otherwise; ``hash_key: url`` hashes all of it.
* **It only picks the parent.** The request sent there stays the same.

Picking a key's query parameters
--------------------------------

A key can leave out parameters that don't change the response, such as
tracking parameters, while the origin still gets them all:

.. code-block:: zig

   if (req.path().startsWith("search")) {
       // Only the parameters the search page reads.
       req.setCacheKey(.{ "/", req.host(), "/", req.path(), "?", req.query().only(.{ "q", "page" }) });
   } else {
       // "?id=1&utm_source=mail" and "?utm_campaign=x&id=1" are one object.
       req.setCacheKey(.{ "/", req.host(), "/", req.path(), "?", req.sortedQuery().withoutMatching("^utm_") });
   }

Each method follows ``req.query()``, ``req.sortedQuery()``,
``req.cachekeyQuery()``, ``req.cachekeyQueryUnsorted()`` or
``ats.pristineUrl``'s ``.query``, ``.cachekey_query`` and
``.cachekey_query_unsorted``:

.. list-table::
   :header-rows: 1

   * - Method
     - Keeps
     - cachekey.so
   * - ``.without(names)``
     - every parameter not named
     - ``--exclude-params``
   * - ``.only(names)``
     - only the parameters named
     - ``--include-params``
   * - ``.withoutMatching("re")``
     - every parameter whose name the pattern doesn't match
     - ``--exclude-match-params``
   * - ``.onlyMatching("re")``
     - only the parameters whose names the pattern matches
     - ``--include-match-params``

* **Leave out only what the origin ignores.** Requests that differ only in a
  parameter the key leaves out get the same cached response. If the origin
  does use it, one client's response is served to others.
* **Names** are one string or a tuple of them, compared as ``rmQueryParam``
  compares them: percent-decoded, with case. A pattern is matched against
  each decoded name, as `Regular expressions`_ describes. cachekey.so
  compares names as they were sent, so it keeps ``%75tm_source`` where these
  methods see ``utm_source``. After ``cachekeyQuery()`` and
  ``cachekeyQueryUnsorted()`` they compare names as sent too, so a name is
  written as sent there: ``only("50%")`` is ``--include-params=50%``.
* **Kept parameters** keep their bytes, duplicates and order;
  ``sortedQuery()`` orders what is left. With none left the value is empty.
* **Limits.** A pattern is tested against at most 256 parameters, each with
  a name of at most 4 KiB. A query past either fails the operation, as
  ``on_error`` says.
* **Only in values.** They can't be tested, and they don't change the query
  sent to the origin; ``rmQueryParam`` and ``keepQueryParams`` do.
* **Several methods** can follow one query, in any order, as in
  ``req.query().onlyMatching("^q").without("qid")``. A parameter is kept if
  any ``only`` or ``onlyMatching`` picks it, or if there are none, and no
  ``without`` or ``withoutMatching`` does. So a second ``only`` method keeps
  more parameters, not fewer. cachekey.so combines its options the same way.

Encoding parts of a key
-----------------------

A header, a cookie or a captured group can hold characters that a key can't,
such as a space. ``.encoded()`` percent-encodes one part of a value:

.. code-block:: zig

   if (req.header("X-Client").exists()) {
       // "X-Client: app 2" gives "/X-Client:app%202/...".
       req.setCacheKey(.{ "/X-Client:", req.header("X-Client").encoded(), "/", req.path().encoded() });
   }

* **What it follows.** ``header(...)``, ``cookie(...)``, ``queryParam(...)``,
  ``path()``, ``query()``, ``host()`` and a capture's ``group(n)``, with or
  without ``.decoded()`` where that applies, and ``ats.pristineUrl``'s
  ``.path``, ``.query``, ``.host`` and ``.url``. It comes last, and works in any
  value but not in a test.
* **What it encodes.** Control characters, space and
  ``" # % , < > [ \ ] ^ ` { | } ~``, the characters cachekey.so encodes. A
  ``%`` is encoded too, so ``a%20b`` becomes ``a%2520b`` and can't share a
  key with ``a b``. ``/``, ``?``, ``&`` and bytes outside ASCII stay as they
  are. CR, LF and NUL still fail the operation.
* **Size.** An encoded character takes three bytes, and the whole value is
  still limited to 8 KiB.

Keys that match cachekey.so
---------------------------

With the same key, objects stored through cachekey.so stay usable after a
remap rule changes to zig_dsl. For a cachekey.so line in :file:`plugin.config`,
set the same key in ``post_remap``; see `Rules for every request`_. cachekey.so
encodes everything it adds except the query, so use ``.encoded()`` on every
part except the query and the ``cachekey`` accessors, which encode already:

.. list-table::
   :header-rows: 1
   :widths: 45 55

   * - cachekey.so
     - zig_dsl
   * - no options
     - ``.{ "/", req.host().encoded(), "/", req.port(),
       req.cachekeyPath("/", .path), "?", req.query() }``
   * - ``--static-prefix=pre``
     - ``"/pre"`` in place of the host and port
   * - ``--capture-prefix=(a)(b)``
     - ``req.cachekeyPrefixCapture("/", .host_port, "(a)(b)")`` in place of
       the host and port, after any static prefix
   * - ``--canonical-prefix=true``
     - ``req.scheme(), "://", req.host().encoded(), ":", req.port()`` in
       place of ``"/"``, the host, ``"/"`` and the port
   * - ``--canonical-prefix=true``
       ``--static-prefix=http://pre.example``
     - ``"http://pre.example"`` in place of the host and port: the prefix as
       written, with no separator before it
   * - ``--include-headers=A,B``
     - ``req.cachekeyHeaders("/", .{ "A", "B" })`` before the path
   * - ``--ua-allowlist=A:file``, ``--ua-denylist=B:file``
     - ``req.cachekeyUaClass("/", .{ .{ "A", .allow, patterns },
       .{ "B", .deny, patterns } })`` before the ``--ua-capture``, with the
       files' patterns
   * - ``--ua-capture=(a)(b)``
     - ``req.cachekeyUaCapture("/", "(a)(b)")`` before the headers
   * - ``--capture-header=A:(a)(b)``
     - ``req.cachekeyCapture("/", "A", "(a)(b)")`` after the headers and
       before the cookies
   * - ``--include-cookies=C1,C2``
     - ``req.cachekeyCookies("/", .{ "C1", "C2" })`` after the header
       captures and before the path
   * - ``--capture-path=(a)(b)``
     - ``req.cachekeyPathCapture("/", .path, "(a)(b)")`` in place of the path
       and the separator before it
   * - ``--capture-path-uri=(a)(b)``
     - ``req.cachekeyPathCapture("/", .url, "(a)(b)")`` in place of the path
       and the separator before it, and before a ``--capture-path``
   * - ``--capture-prefix-uri=(a)(b)``
     - ``req.cachekeyPrefixCapture("/", .url, "(a)(b)")`` in place of the host
       and port, after any static prefix and ``--capture-prefix``
   * - ``--remove-prefix=true``, ``--remove-path=true``
     - The same key without its prefix, or without its path, and the
       separator before it. Captures from that part go too
   * - ``--separator=/x/``
     - ``"/x/"`` in place of the ``"/"`` before a static prefix, the
       headers, the cookies, a captured group and the path, but not before
       the host and port
   * - ``--sort-params=true``
     - ``req.cachekeyQuery()``, followed by the method for each option in the
       table above
   * - options in the table above without ``--sort-params``
     - ``req.cachekeyQueryUnsorted()``, followed by the method for each
   * - ``--separator= --remove-path=true --remove-all-params=true``
       ``--capture-prefix-uri=/^([^?]*)/$1/``
     - ``.{ req.scheme(), "://", req.host().encoded(), "/",
       req.path().encoded() }``, with ``":", req.port()`` after the host
       when the URL the rule maps to names a port. The same with
       ``--canonical-prefix=true`` in place of ``--separator=``
   * - ``--key-type=parent_selection_url``
     - ``req.setParentSelectionUrl(...)`` in place of
       ``req.setCacheKey(...)``, with the same value. For a line that lists
       ``cache_key`` too, call both
   * - ``--uri-type=pristine``
     - ``ats.pristineUrl(.scheme)``, ``.host``, ``.port``, ``.path``,
       ``.query``, ``.cachekey_query`` and ``.cachekey_query_unsorted`` in
       place of ``req.scheme()`` and the others, and ``.pristine_path`` in
       place of ``.path`` in ``cachekeyPath``. The headers and cookies stay
       the request's

``req.cachekeyHeaders(separator, names)`` is what
``--include-headers`` adds to a key, the separator before it included, or
nothing when no header has a value. Each value is an entry of its own, sorted
and without duplicates, so ``X-H: fr, en`` and ``X-H: en, fr`` both give
``/X-H:en/X-H:fr``:

* **The names** are one string or a tuple, spelled as in the option, since
  the key holds them as written.
* **Lists** are split as |TS| splits them: at commas outside quotes, over
  every field with the name. Headers such as ``User-Agent`` and ``Date``
  aren't lists, so their commas stay.
* **It is encoded already**, so ``.encoded()`` can't follow it.
* **Limits.** More than 128 values, counting empty ones, or a field over
  8 KiB fails the operation, as ``on_error`` says.

``req.cachekeyCapture(separator, name, definition)`` is what
``--capture-header`` adds, or nothing when no value matches. The definition is
the text after the header's name in the option, with each ``\`` doubled as in
any string:

.. code-block:: zig

   // --capture-header=X-Auth:/AWS\s([^:]+).*/client:$1/
   // "X-Auth: AWS KEY:signature" gives "/client:KEY".
   req.cachekeyCapture("/", "X-Auth", "/AWS\\s([^:]+).*/client:$1/")

* **A pattern alone** adds an entry for each capture group, or the whole
  match when no group took part. A skipped group adds an empty entry, as in
  ``/a//b``, unless no later one took part.
* **/pattern/replacement/** adds one entry, with ``$0`` to ``$9`` standing for
  the groups. A ``/`` in either is written ``"\\/"``. A definition that
  cachekey.so would log an error about and skip is an error when the rules
  load.
* **Lists** are split as for ``cachekeyHeaders()``, but the values stay in the
  order sent, duplicates included.
* **Several options for one header** go in one call, as a tuple in the same
  order, because cachekey.so tries them all on each value in turn.
* **Several headers** take a call each, ordered by name with upper case before
  lower, whatever the order of the options.
* **Limits** are those of ``cachekeyHeaders()``, and of patterns: at most 9
  groups and 4 KiB a value. It is encoded already too.

``req.cachekeyCookies(separator, names)`` is what ``--include-cookies``
adds: the separator and the named cookies, or nothing when the request has
none of them. It reads them as cachekey.so does, which differs from
``req.cookie()``:

* **Every cookie counts.** Each ``name=value`` text of every ``Cookie``
  field is kept, duplicates included, with its leading spaces dropped and its
  trailing ones kept. A cookie whose name has a space before its ``=`` isn't
  taken.
* **The order** is that of the whole texts, one of each, so ``c=1; c2=2``
  gives ``/c2=2;c=1``: ``2`` sorts before ``=``. The option's order of
  names doesn't matter.
* **It is encoded already**, the ``;`` between cookies included.
* **Limits.** More than 128 ``Cookie`` values or 128 cookies kept fails the
  operation, as ``on_error`` says.

``req.cachekeyUaClass(separator, classes)`` is what ``--ua-allowlist`` and
``--ua-denylist`` add: the separator and one class's name, or nothing when no
class takes the request. The patterns stand in the rules rather than in files:

.. code-block:: zig

   req.setCacheKey(.{
       "/pre",
       req.cachekeyUaClass("/", .{
           .{ "browser", .allow, .{ "^Mozilla", "^Opera" } },
           .{ "app", .deny, .{ "^curl", "^Wget" } },
       }),
       req.cachekeyPath("/", .path),
   });

* **An** ``.allow`` **class** takes a ``User-Agent`` that one of its patterns
  matches, and a ``.deny`` class one that none of them does. The first class
  in the tuple that takes it counts, so keep the order of the options, with
  both kinds in one tuple.
* **Several** ``User-Agent`` **fields** are tried in turn until a class takes
  one. An empty field, or none, has no class.
* **From a file,** take each line up to the first ``#``, with any space before
  it, and leave out empty lines. cachekey.so skips a pattern that doesn't
  compile, where here it rejects the rules, and a class without patterns.
  A change to a file no longer changes the key: change the rules.

``req.cachekeyUaCapture(separator, definition)`` is what ``--ua-capture``
adds. It differs from ``cachekeyCapture()`` on ``User-Agent``, which is what
``--capture-header=User-Agent:`` adds, in two ways: it reads only the first
``User-Agent`` field, and it takes one definition. Where the option is given
more than once, use the last, as cachekey.so does.

``req.cachekeyPrefixCapture(separator, source, definition)`` is what
``--capture-prefix`` and ``--capture-prefix-uri`` add, and
``req.cachekeyPathCapture(separator, source, definition)`` what
``--capture-path`` and ``--capture-path-uri`` do, or nothing when the pattern
doesn't match. They take one definition too. The source is the text the
pattern sees:

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Source
     - Text
   * - ``.host_port``
     - ``www.example.com:80``, always with the port, for a prefix
   * - ``.scheme_host_port``
     - ``http://www.example.com:80``, for ``--capture-prefix`` with
       ``--canonical-prefix=true``
   * - ``.path``
     - ``a/b``, without the first ``/``, for a path
   * - ``.url``
     - ``http://www.example.com/a/b?c=1``, the whole URL, with a port only
       when the URL names one, for either
   * - ``.pristine_host_port``, ``.pristine_path`` and so on
     - The same from the URL before remap, for ``--uri-type=pristine``

A URL or path over 4 KiB fails the operation, as ``on_error`` says. With
``--canonical-prefix=true``, ``""`` is the separator for
``--capture-prefix-uri`` too, and what it captures is still encoded.

With ``.scheme_host_port``, the separator must be ``""``, since cachekey.so
adds none, and what is captured goes into the key as it is. The host in that
text is encoded before the pattern sees it, so an IPv6 host's ``[`` is
``%5B``. Make sure that such a key starts with ``/``, ``http://`` or
``https://``.

``req.cachekeyQuery()`` sorts whole ``name=value`` texts, so ``a1=0``
comes before ``a=1``, and keeps one of equal parameters and one empty
parameter, as in ``a&&b``. ``without`` and the other methods after it
compare names as the client sent them, so a client can get ``%75tm_source``
past a rule about ``utm_source``. A pattern there never matches an empty
string, so ``x*`` picks only names with an ``x``. Use ``sortedQuery()``,
which decodes names, where keeping cachekey.so's keys doesn't matter. A query
of more than 256 parameters, counting empty ones, fails the operation.

``req.cachekeyQueryUnsorted()`` compares names the same way, and keeps the
client's order, duplicates and empty parameters. One of the methods must
follow it: without sorting or filtering, cachekey.so takes the query as it
is, which is ``req.query()``.

``req.cachekeyPath(separator, source)`` is the path as cachekey.so adds it. For
an empty path, as of a request for ``/`` whose rule maps to a URL without one,
it adds no separator: the key is ``/pre``, where
``"/pre/", req.path().encoded()`` gives ``/pre/``. The source is ``.path`` or
``.pristine_path``. A path over 4 KiB is fine here, as long as the whole key
fits in 8 KiB.

Redirects
---------

``msg.redirect(status, target)`` answers with a redirect. The target is
built like any value:

.. code-block:: zig

   req.redirect(308, .{ "https://www.example.com/", req.path(), req.querySuffix() });

``req.querySuffix()`` keeps the client's query, as header_rewrite's ``[QSA]``
does. A request for ``/a?id=7`` goes to ``https://www.example.com/a?id=7``,
and one for ``/a`` to ``https://www.example.com/a`` with no ``?``. When the
target built so far has a ``?`` already, it joins with ``&`` instead:
``.{ "https://www.example.com/?src=edge", req.querySuffix() }`` gives
``?src=edge&id=7``. Put any ``#fragment`` after it. It is for redirect
targets, ``setUrl`` and header values such as ``Location``; anywhere else
it is an error when the rules load, because a ``?`` in a path or query would be
taken as data.

* **In remap,** on the client request, |TS| answers the client itself with
  the redirect and its own body, without contacting the origin. The status
  is 301, 302, 307 or 308, the ones for which |TS| adds the ``Location``
  header. The rest of the remap rules don't run, as after a plugin's
  redirect, but ``send_response`` still runs on the answer. A target that
  core can't parse as a URL fails the operation as ``on_error`` says.
* **In read_response and send_response,** on the response, it sets the
  status (301, 302, 303, 307 or 308) and the ``Location`` header, as
  ``setStatus`` and ``setHeader`` would. The body stays the origin's. In
  ``read_response`` the redirect is cached like any other response from the
  origin. When :ts:cv:`proxy.config.http.number_of_redirections` is above 0,
  |TS| follows the redirect itself rather than passing it on, so a target
  built from the request lets a client choose where |TS| connects.
* **Targets that lead elsewhere** fail the operation as ``on_error`` says,
  in every hook. A target built as ``.{ "/", req.queryParam("next") }``
  would otherwise send browsers to another site for a ``next`` of
  ``/evil.com`` or ``\evil.com``. A target fails when it is empty, starts
  with ``//``, has a scheme other than ``http`` or ``https``, such as
  ``ftp:`` or ``file:``, has a scheme not followed by ``://`` and a host (browsers
  read ``https:evil.com`` as ``https://evil.com``), has a user before the
  host, as in ``https://www.example.com@evil.com``, or contains spaces,
  control characters or a backslash, which browsers read as a slash.
  ``setHeader("Location", ...)`` has none of these checks; use
  ``redirect``.
* **The public host.** Write it out. After remap, ``req.host()`` is the
  origin's host, and the ``Host`` header is whatever the client sent: a
  redirect built from it is an open redirect.
* **The path.** ``req.path()`` has no leading slash, so a target that adds
  it after a host needs the ``/``: ``.{ "https://www.example.com",
  req.path() }`` with a request for ``/.evil.com/`` names the host
  ``www.example.com.evil.com``.

Answering without the origin
----------------------------

``req.respond(status, body, content_type)`` in ``remap`` answers the client
with ``status`` and ``body``, and |TS| never contacts the origin. The body is
built like any value; the content type is a string literal:

.. code-block:: zig

   pub fn remap(req: ats.ClientRequest) void {
       if (req.path().eql("health")) {
           req.respond(200, "ok\n", "text/plain");
       } else if (req.path().startsWith("internal/")) {
           req.respond(403, "{\"error\": \"forbidden\"}\n", "application/json");
       }
   }

* **The rest of the remap rules don't run,** as after a redirect, but
  ``send_response`` still runs on the answer.
* **The status** is 200-599, except 204 and 304, which have no body, and
  the redirects, which are ``redirect``'s. In ``read_request`` it is 400-599.
* **An empty body** leaves |TS|'s own page for that status, from the body
  factory, and its content type. In ``read_request`` there is no such page,
  so the answer has no body.
* **The content type** must be written out. Taken from the request, it
  would let a client choose how its own text is shown.
* **Client text in the body,** such as the path, is shown as the content
  type says: in ``text/html`` it is a cross-site scripting hole. Use
  ``text/plain``, or a literal body.
* **A body built from the request can fail,** for example when a client
  sends a path long enough to make it over 8 KiB. With ``.fail_open`` the
  ``respond`` is then skipped with the rest of the hook and the request goes
  on to the origin, so a ``respond`` that refuses access needs a literal
  body or ``.fail_closed``.
* **Size:** a built body over 8 KiB fails the operation as ``on_error``
  says, like any value. |TS| itself sends an empty body when the body is
  larger than :ts:cv:`proxy.config.body_factory.response_max_size`, and
  none when :ts:cv:`proxy.config.body_factory.response_suppression_mode`
  suppresses its responses.

``resp.setBody(body, content_type)`` in ``send_response`` replaces the body
of a response |TS| made itself: a ``respond``, a redirect, or one of its
error pages. |TS| keeps the body of a response from the origin or the
cache, so the operation does nothing there. An empty body removes the body.
It isn't available in ``read_response``, whose response comes from the
origin.

The body of ``respond`` or ``setBody`` can be a file, ``ats.file(path)``:

.. code-block:: zig

   req.respond(403, ats.file("errors/403.html"), "text/html");

* **The file is read when the rules load,** so a change to it takes a
  reload, and it costs nothing per request. A relative path is relative to
  the rules file's directory.
* **The rules don't load** if the file can't be read, or is larger than
  :ts:cv:`proxy.config.body_factory.response_max_size`, since |TS| would
  send an empty body in its place. ``zig_dsl_check`` reports a file it
  can't read, and warns about one larger than that setting's default,
  8192 bytes.
* **It is the whole body:** it can't be joined with other values.

``sresp.setBodyFrom(url)`` in ``read_response`` answers the client with
the body of another URL in place of the origin's response, for example a
custom error page kept on another server:

.. code-block:: zig

   pub fn read_response(sresp: ats.ServerResponse, req: ats.ClientRequest) void {
       if (sresp.status().eql(404)) {
           sresp.setBodyFrom(.{ "http://errors.example/", req.host(), "/404.html" });
       }
   }

* **The fetch** starts once the hook's rules finish, so the rules after it
  still run, and a later ``setBodyFrom`` replaces an earlier one. The
  transaction waits for the fetch.
* **The URL** is an absolute ``http`` or ``https`` URL. |TS| fetches it
  as an internal ``GET``, through its remap rules, so it needs a remap
  rule of its own. A built value that isn't such a URL fails the operation
  as ``on_error`` says.
* **The answer** keeps the origin's status if it is 400 or more; any other
  becomes 500, since the body now stands for an error. Its content type is
  the fetched response's, or the optional second argument,
  ``sresp.setBodyFrom(url, "text/html")``, a string literal. |TS| sends it
  as one of its own error responses, so ``send_response`` runs on it, and
  the body factory's suppression applies as for ``respond``.
* **Size:** a page larger than
  :ts:cv:`proxy.config.body_factory.response_max_size`, the most |TS| sends
  in a response it makes, is not used: the fetch stops reading there.
* **When the fetch fails,** times out, answers with a status other than 200
  or with no body, or is too large, the origin's response goes to the client
  unchanged.
* **The fetch itself** runs the remap rule's rules too, but
  ``setBodyFrom`` fetches nothing for an internal request, so a page that
  maps back to the same rules can't fetch itself without end.

Marking packets
===============

``setDscp(n)`` marks the packets |TS| sends the client with the DSCP ``n``
(RFC 2474), for routers that queue by class, as header_rewrite's
``set-conn-dscp`` does. It is set on the client connection: the upper six
bits of IPv4's TOS byte, or of IPv6's Traffic Class.

.. code-block:: zig

   pub fn remap(req: ats.ClientRequest) void {
       if (req.path().startsWith("live/")) {
           req.setDscp(46); // EF: expedited forwarding
       }
   }

   pub fn send_response(resp: ats.ClientResponse) void {
       if (resp.status().in(500, 599)) {
           resp.setDscp(0); // errors go best effort
       }
   }

* **It needs a setting.** Core applies the mark only when
  :ts:cv:`proxy.config.net.sock_option_flag_in` has ``PACKET_TOS`` (32) set,
  for example ``0x21`` with the default ``TCP_NODELAY``. Without it,
  ``setDscp`` succeeds and the packets go out unmarked; header_rewrite's
  ``set-conn-dscp`` is the same.
* **In read_request, remap, post_remap and send_response only,** on the client
  request and the client response, before the response goes out. burrow,
  which runs the same rules, shares one fetch among several clients in
  ``send_request`` and ``read_response``, so the language keeps the mark
  out of those hooks.
* **The mark stays with the connection.** Later requests on a kept-alive
  connection keep it until a rule sets another. Over HTTP/2 every stream on
  the connection shares it.
* **The value** is a plain decimal 0-63, checked when the rules load. Common
  ones: 0 best effort, 8 CS1 (bulk), 10 AF11, 18 AF21, 26 AF31, 34 AF41
  (video), 46 EF.
* **Before an answer.** ``respond`` and redirects end the ``remap`` rules, so
  a ``setDscp`` after one in the same hook doesn't run. Put it first.

``setMark(n)`` sets the Linux socket mark (``SO_MARK``) of the client
connection to ``n``, as header_rewrite's ``set-conn-mark`` does. The mark
never leaves the host: routing rules (``ip rule add fwmark``) and netfilter
match it, for example to send some clients' answers out another interface.

.. code-block:: zig

   pub fn remap(req: ats.ClientRequest) void {
       if (req.path().startsWith("bulk/")) {
           req.setMark(0x100);
       }
   }

``setMark`` follows ``setDscp`` on hooks, on staying with the connection and
on coming before an answer. It differs in two ways:

* **It needs a setting and a privilege.** Core applies the mark only when
  :ts:cv:`proxy.config.net.sock_option_flag_in` has ``PACKET_MARK`` (16) set,
  for example ``0x11`` with the default ``TCP_NODELAY``, and the kernel only
  lets a process with ``CAP_NET_ADMIN`` set one. |TS| keeps that capability
  when it starts as root and switches to
  :ts:cv:`proxy.config.admin.user_id`. Without either, ``setMark`` succeeds
  and the connection stays unmarked.
* **The value** is 0-4294967295, in decimal or in hex with ``0x``, checked
  when the rules load.

Congestion control
==================

``setCongestionControl(name)`` sets the TCP congestion control algorithm of
the client connection (``TCP_CONGESTION``), as header_rewrite's
``set-cc-alg`` does, for example to send large objects with BBR:

.. code-block:: zig

   pub fn remap(req: ats.ClientRequest) void {
       if (req.path().startsWith("video/")) {
           req.setCongestionControl("bbr");
       }
   }

* **It takes effect at once,** on the socket, with no setting.
* **In read_request, remap and send_response only,** and it stays with the
  connection, as ``setDscp`` does: see `Marking packets`_. Over HTTP/2 every
  stream on the connection shares it.
* **The name** is a string literal of lowercase letters, digits, ``_`` and
  ``-``, at most 15, checked when the rules load. Which algorithms there are
  depends on the kernel: on Linux,
  ``/proc/sys/net/ipv4/tcp_available_congestion_control`` lists them, and a
  process without ``CAP_NET_ADMIN`` may only set those in
  ``tcp_allowed_congestion_control``.
* **A name the kernel refuses fails the operation,** as ``on_error`` says,
  so with the default ``.fail_closed`` the client gets a 500. header_rewrite
  logs the error and goes on, as ``.fail_open`` does.
* **There is nothing to set** on an HTTP/3 connection, which is UDP, or for
  an internal request, which has no socket; the operation does nothing
  there. On a platform without ``TCP_CONGESTION``, such as macOS, it fails.

Changing settings
=================

``ats.setConfig(name, value)`` overrides a :file:`records.yaml` setting for
the current transaction only, in any hook:

.. code-block:: zig

   pub fn remap(req: ats.ClientRequest) void {
       if (req.path().startsWith("live/")) {
           ats.setConfig("proxy.config.http.cache.http", false);
           ats.setConfig("proxy.config.http.transaction_no_activity_timeout_out", 120);
       }
   }

* **Which settings.** Settings a transaction can override; see
  :ref:`ts-overridable-config`.
* **Values.** The value is a literal of the setting's type, checked when the
  rules load if the setting is a known one:

  * an integer setting takes a number such as ``120``, ``-1`` or ``0x1E``, or
    ``true`` and ``false`` for 1 and 0;
  * a floating-point setting takes a number such as ``0.5`` or ``1``;
  * a string setting takes a string literal.

  A value can't be read from a header.
* **When.** A setting only has an effect if core reads it after the rules
  run. Most are read late enough when set in ``remap``, which is the safe
  place. For example, the ``Server`` header is built before
  ``send_response``, so :ts:cv:`proxy.config.http.response_server_str` set
  there comes too late.
* **Other versions.** Which settings can be overridden depends on the |TS|
  version, so one rules file can name a setting that only some versions
  have. A name the plugin doesn't know still loads, typed by its literal.
  When the rules load, a traffic_server that lacks the setting, or has it
  with another type, logs a warning with the call's position, such as::

     WARNING: [zig_dsl] rules.zig:6:9: this traffic_server cannot override proxy.config.http.new_setting; setConfig skips it

  That call then does nothing, and the rest of the rules run. An integer
  written for a floating-point setting is converted. Because a misspelled
  name is skipped the same way, check the warnings after a reload, or run
  ``zig_dsl_check``, which warns about names it doesn't know.
* **Failures.** If core refuses a value while the rules run, the hook stops
  as ``on_error`` says, like any other failed operation. A string that core
  parses, such as a status code list, is not refused: core logs an error for
  a value it can't parse and keeps its own.

Transaction controls
====================

``ats.setHttpCntl(control, on)`` sets one of the switches |TS| keeps for
each transaction, as header_rewrite's ``set-http-cntl`` does. ``on`` is
``true`` or ``false``:

.. code-block:: zig

   pub fn remap(req: ats.ClientRequest) void {
       if (req.path().startsWith("healthz")) {
           ats.setHttpCntl(.logging, false); // keep probes out of the log
       }
   }

   pub fn read_response(resp: ats.ServerResponse) void {
       if (resp.header("Set-Cookie").exists()) {
           ats.setHttpCntl(.server_no_store, true);
       }
   }

Core reads each control at one point of the transaction, so a control is
only available in the hooks before it, checked when the rules load:

.. list-table::
   :header-rows: 1
   :widths: 20 25 55

   * - Control
     - Hooks
     - Effect when ``true``
   * - ``.logging``
     - any
     - The transaction is logged; ``false`` keeps it out of every
       transaction log. On by default.
   * - ``.txn_debug``
     - any
     - Core logs the transaction's debug messages; see `Debugging`_.
   * - ``.server_no_store``
     - ``read_request``, ``remap``, ``post_remap``, ``send_request``,
       ``read_response``
     - The origin's response isn't written to the cache.
   * - ``.resp_cacheable``
     - ``read_request``, ``remap``, ``post_remap``, ``send_request``,
       ``read_response``
     - The response may be cached even though the request's method, such as
       ``POST``, is one core doesn't cache. Its other rules, such as
       ``Cache-Control``, still apply.
   * - ``.req_cacheable``
     - ``read_request``, ``remap``, ``post_remap``
     - The request is looked up in the cache and may be stored even though
       its method is one core doesn't cache. Use it with
       ``.resp_cacheable``.
   * - ``.intercept_retry``
     - ``read_request``, ``remap``, ``post_remap``, ``send_request``
     - If a plugin that took over the origin's part fails, the request goes
       to the origin instead.
   * - ``.skip_remap``
     - ``read_request``
     - The request goes on without a remap rule. Only
       :file:`plugin.config`'s rules can set it: core decides before any
       remap plugin runs. See `Rules for every request`_.

Caching a ``POST`` this way keys it on its URL alone, never its body, so
only do it for requests whose answer doesn't depend on the body.

``ats.httpCntl(control)`` is a test on its own, true while the control is
on, in any hook, as header_rewrite's ``%{HTTP-CNTL}``. It sees what an
earlier ``setHttpCntl`` set, in these rules or another plugin's:

.. code-block:: zig

   if (!ats.httpCntl(.logging)) {
       req.setHeader("X-Unlogged", "1");
   }

Client address source
=====================

``ats.setPluginCntl(.inbound_ip_source, source)`` chooses where
``clientIp()`` takes the client's address from, as header_rewrite's
``set-plugin-cntl INBOUND_IP_SOURCE`` does. The choice holds from that call
to the end of the transaction, in every hook and every zig_dsl rule set the
transaction runs, and not for the next transaction on the connection:

.. code-block:: zig

   pub fn remap(req: ats.ClientRequest) void {
       ats.setPluginCntl(.inbound_ip_source, .proxy);
       if (!req.clientIp().inCidr("10.0.0.0/8")) {
           req.setHeader("X-External", "1");
       }
   }

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Source
     - ``clientIp()`` is
   * - ``.peer``
     - The client connection's address, as described in `Reading values`_.
       The default.
   * - ``.proxy``
     - The source address in the connection's PROXY protocol header, on a
       port that accepts one, even without the port's ``pp-clnt`` option.
       Empty when the connection sent none.
   * - ``.plugin``
     - The address a plugin, or ``setEffectiveAddress``, verified for the
       transaction with :func:`TSHttpTxnVerifiedAddrSet`. Empty when none did.

``req.setEffectiveAddress(value)``, in ``read_request`` and ``remap``, gives
the transaction an address of the rules' choosing as its verified one, as
header_rewrite's ``set-effective-address`` does, and switches ``clientIp()``
to ``.plugin``:

.. code-block:: zig

   pub fn remap(req: ats.ClientRequest) void {
       if (req.clientIp().inCidr("10.0.0.0/8")) { // our own load balancers
           req.setEffectiveAddress(req.header("X-Real-IP"));
       }
   }

The value is an IPv4 or IPv6 address, without a port or prefix. A built
value that is empty or not an address, such as a client's malformed header,
changes nothing; a literal that isn't one is an error when the rules load.
Besides ``clientIp()``, the address is what the log field ``%<chiv>`` shows
and what later plugins read with :func:`TSHttpTxnVerifiedAddrGet`. Remap
ACLs that use it (``PLUGIN`` in :ts:cv:`proxy.config.acl.subjects`) are
checked before any remap plugin runs, so they only see one set in
``read_request``.

.. note::

   |TS| keeps a verified address for the rest of an HTTP/1.1 connection, so
   ``%<chiv>`` and other plugins see it in the connection's later
   transactions too, as with header_rewrite. ``clientIp()`` doesn't: its
   source goes back to ``.peer`` with each transaction, unless the rules
   choose ``.plugin`` again.

header_rewrite's other control, ``TIMEZONE``, has no counterpart: times in
zig_dsl are always UTC, so ``ats.setPluginCntl(.timezone, ...)`` is an
error when the rules load.

Origin timeouts
===============

``ats.setOriginTimeout(timeout, ms)`` sets one of the transaction's
timeouts toward the origin, in milliseconds, as header_rewrite's
``set-timeout-out`` does. ``ms`` is a plain decimal from 1 to 2147483647:

.. code-block:: zig

   pub fn remap(req: ats.ClientRequest) void {
       if (req.path().startsWith("reports/")) {
           ats.setOriginTimeout(.active, 120000); // slow reports get two minutes
       }
       ats.setOriginTimeout(.connect, 2000);
   }

It takes the place of the :file:`records.yaml` setting for this transaction,
and of a ``ats.setConfig`` of that setting. Core applies each timeout as it
looks the origin up, connects or sends the request, so each is only
available in the hooks before that, checked when the rules load:

.. list-table::
   :header-rows: 1
   :widths: 15 25 60

   * - Timeout
     - Hooks
     - Replaces
   * - ``.active``
     - ``read_request``, ``remap``, ``post_remap``
     - :ts:cv:`proxy.config.http.transaction_active_timeout_out`: the
       longest the whole exchange with the origin may take.
   * - ``.inactive``
     - ``read_request``, ``remap``, ``post_remap``,
       ``send_request``
     - :ts:cv:`proxy.config.http.transaction_no_activity_timeout_out`: the
       longest the origin may go without sending or taking bytes.
   * - ``.connect``
     - ``read_request``, ``remap``, ``post_remap``
     - :ts:cv:`proxy.config.http.connect_attempts_timeout`: the longest
       each attempt to connect may take.
   * - ``.dns``
     - ``read_request``, ``remap``, ``post_remap``
     - :ts:cv:`proxy.config.dns.lookup_timeout`: the longest the origin's
       name lookup may take.

When a timeout runs out before the origin answers, the client gets a 504.

Counters
========

A counter is a |TS| statistic that rules add to, as header_rewrite's
``counter`` operator does. Declare it at the top of the file, then call
``increment()`` in any hook:

.. code-block:: zig

   const ats = @import("ats");
   const denied = ats.counter("plugin.zig_dsl.denied");

   pub fn remap(req: ats.ClientRequest) void {
       if (req.path().startsWith("internal/")) {
           denied.increment();
           req.respond(403, "forbidden\n", "text/plain");
       }
   }

Read it like any statistic, for example with ``traffic_ctl metric get
plugin.zig_dsl.denied`` or the :ref:`Stats Over HTTP plugin
<admin-plugins-stats-over-http>`.

* **It starts at 0** when |TS| starts, counts up by 1, and isn't saved
  across restarts. A reload keeps its value.
* **Names** are letters, digits and ``._-``, at most 255 of them. Names
  starting with ``proxy.`` are refused: those are core's statistics, and a
  counter with one of their names would add to it. A name used in several
  rules files, or by another plugin, is one shared statistic.
* **Order.** ``respond`` and redirects end the remap rules, so an
  ``increment()`` after one in the same hook doesn't run. Put it first.
* A rules file that declares a counter |TS| can't create fails to load.

Transaction state
=================

A state is a value a transaction carries from hook to hook. It is never part
of a message: nothing has to strip it, a client can't set it, and it reaches
no origin, client or cache. Declare it at the top of the file, then set it,
test it, and use it in values:

.. code-block:: zig

   const ats = @import("ats");
   const tier = ats.state("tier");

   pub fn remap(req: ats.ClientRequest) void {
       tier.set("gold");
       if (req.path().startsWith("free/")) {
           tier.set(.{ "free-", req.header("X-Plan") });
       }
   }

   pub fn send_response(resp: ats.ClientResponse) void {
       if (tier.startsWith("free")) {
           resp.setHeader("Cache-Control", "no-store");
       }
       resp.setHeader("X-Tier", tier);
   }

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Operation
     - What it does
   * - ``tier.set(value)``
     - Sets the state to a value, built as a header's is.
   * - ``tier.clear()``
     - Unsets it.
   * - ``paid.set(true)``, ``paid.set(false)``, ``paid.isSet()``
     - The state as a flag, as header_rewrite's ``STATE-FLAG``:
       ``set(true)`` sets it to ``1``, ``set(false)`` unsets it as
       ``clear()`` does, and ``isSet()`` tests that it is set to anything,
       as ``exists()`` does.
   * - ``tier.exists()``, ``tier.eql("gold")``, ``tier.matches(...)``, ...
     - Tests it, as a header's value. One not set doesn't exist and matches
       nothing.
   * - ``level.eql(2)``, ``level.lt(n)``, ``level.gt(n)``, ``level.in(lo, hi)``
     - Tests it as a number, as header_rewrite's ``STATE-INT8`` and
       ``STATE-INT16``: one not set is 0, so ``level.lt(1)`` holds, and one
       that isn't plain decimal digits, such as ``"-1"`` or ``"2a"``, is no
       number and passes none of them. ``eql`` with a number compares
       numbers, so ``"02"`` is 2; with a string, as ``eql("2")``, it
       compares text.
   * - ``tier`` in a value, as in ``setHeader("X-Tier", tier)``
     - Its value, or nothing when it isn't set.

* **It lasts one transaction.** Every transaction starts with no states
  set, and a state set in a hook can be read in the hooks after it.
* **Set what send_response needs in remap.** ``send_request`` and
  ``read_response`` run only when |TS| asks the origin, not on a cache hit,
  so a state set only there is unset in ``send_response`` then.
* **Names** are letters, digits and ``._-``, at most 64 of them. The name,
  not the constant, is what the state is: two zig_dsl instances in one remap
  rule's plugin chain share a state they both declare as
  ``ats.state("tier")``. Two declarations of one name in a file are an
  error.
* **Not header_rewrite's.** header_rewrite keeps its ``STATE-FLAG``,
  ``STATE-INT8`` and ``STATE-INT16`` apart, so a header_rewrite rule in the
  same chain neither sees nor sets zig_dsl's states.
* **Size.** A value is at most 8 KiB, like any value rules build. |TS|
  frees a transaction's states when it closes.

Session fields
==============

A session field is a small number every transaction on one client
connection shares, as header_rewrite's ``SESSION-FLAG``, ``SESSION-INT8``
and ``SESSION-INT16`` are: set in one request, a later request on the same
kept-alive or HTTP/2 connection sees it. A session has 16 flags, four 8-bit
numbers and one 16-bit number. Declare the ones the rules use at the top of
the file:

.. code-block:: zig

   const ats = @import("ats");
   const logged_in = ats.sessionFlag(0);
   const user = ats.sessionInt16();

   pub fn remap(req: ats.ClientRequest) void {
       // X-User-Id comes from the login service in front of this proxy,
       // which strips any the client sent.
       if (req.path().eql("login") and req.header("X-User-Id").exists()) {
           // The id first: a header that isn't a number fails here, before
           // the flag says the connection is logged in.
           user.set(req.header("X-User-Id"));
           logged_in.set(true);
       } else if (!logged_in.isSet() and req.path().startsWith("account/")) {
           req.respond(403, "log in first\n", "text/plain");
       }
   }

   pub fn send_response(resp: ats.ClientResponse) void {
       if (logged_in.isSet()) {
           resp.setHeader("X-User-Id", user);
       }
   }

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Declaration and operation
     - What it does
   * - ``ats.sessionFlag(n)``, ``n`` 0-15
     - A flag, 0 or 1. ``f.set(true)`` and ``f.set(false)`` set it, and
       ``f.isSet()`` tests it.
   * - ``ats.sessionInt8(n)``, ``n`` 0-3
     - A number, 0-255.
   * - ``ats.sessionInt16()``
     - A number, 0-65535.
   * - ``f.set(value)`` on a number
     - Sets it to a number literal, checked when the rules load, or to a
       value built as a header's is, which must be a plain decimal number in
       the field's range when it is built, or the operation fails.
   * - ``f.eql(n)``, ``f.in(lo, hi)``, ``f.lt(n)``, ``f.gt(n)``
     - Tests it, as ``ats.txnCount()``: equal to ``n``, from ``lo`` to
       ``hi``, less than ``n``, greater than ``n``.
   * - ``f`` in a value, as in ``setHeader("X-Tries", tries)``
     - Its value, in decimal.

* **It lasts the client session.** A new connection's fields are all 0,
  and |TS| keeps them, in any hook, until the connection closes. Over
  HTTP/2 every stream on the connection shares them.
* **Fields are numbered, not named.** Two rules files, or two zig_dsl
  instances in one remap rule's plugin chain, mean the same field by the
  same number, whatever each calls it, as header_rewrite's numbered
  ``SESSION-FLAG`` slots are.
* **Not header_rewrite's.** zig_dsl keeps its fields in a session slot of
  its own, so a header_rewrite rule neither sees nor sets them.
* **A slot of 8.** |TS| has 8 session slots for all plugins together;
  zig_dsl takes one when rules that declare a session field first load,
  and the rules fail to load if none is left.

Calling other plugins
=====================

``ats.plugin(path, .{args})`` declares a remap plugin, and ``name.run()``
calls it, only in ``remap``:

.. code-block:: zig

   const cachekey = ats.plugin("cachekey.so", .{"--include-headers=Accept-Language"});

   pub fn remap(req: ats.ClientRequest) void {
       if (req.path().startsWith("i18n/")) {
           cachekey.run();
       }
   }

* **Loading.** Each declared plugin loads once, when the rules load, from the
  same plugin directory as plugins in :file:`remap.config`. It gets the
  remap rule's two URLs followed by the declared arguments, as it would as
  ``@plugin=cachekey.so @pparam=...``. If a plugin is missing or rejects its
  arguments, the whole rules file is rejected. Like ``@plugin``, the path
  may name any plugin the server can read, so whoever can change a rules
  file can load native code.
* **Running.** Plugins run in the order the rules call them, and only when
  called. One plugin may be declared several times with different arguments.
* **Chaining.** Between calls the plugin does what core does between chained
  plugins: each plugin sees the request URL as the previous one left it. A
  redirect a plugin sets counts only if it also reports that it remapped
  the request. After a redirect, the remaining remap rules don't run.
* **OS responses.** Plugins that handle ``TSRemapOSResponse``, such as
  ``slice`` and ``lua``, get it for each transaction that called them.
  zig_dsl must then be the first plugin on its remap rule, because core sends
  it only to the first plugin.
* **Not allowed:** a rules file cannot call ``zig_dsl.so`` itself.

When an operation fails
=======================

Operations can fail while rules run, for example when a built value is
longer than 8 KiB, when a value copied from a message contains CR, LF or NUL,
or when a called plugin throws an exception. ``on_error`` says what happens
then:

``.fail_closed`` (the default)
   The client gets a 500 response.

``.fail_open``
   The rest of that hook's rules are skipped and the transaction continues.

A client controls much of what rules build values from, such as the path
and its own headers, so it can make an operation fail on purpose, for
example by sending a path longer than 8 KiB. With ``.fail_open`` that
skips every later rule in the hook, including a ``setHeader`` that replaces
a header the client sent, an ``rmHeader``, or a call to an authentication
plugin. Use ``.fail_open`` only for rules that are safe to skip.

Every failure is logged under the ``zig_dsl`` debug tag, with the operation
that failed.

Errors when loading
===================

Every error in a rules file is found when it loads, with its position, for
example::

   [zig_dsl] /etc/trafficserver/rules.zig:12:9: send_response cannot change the client request

At startup, a rules file with an error stops |TS|, as any remap plugin that
fails to load does. On ``traffic_ctl config reload``, the new remap
configuration is rejected and the previous one keeps serving requests.

Checking rules files
====================

``zig_dsl_check`` runs the plugin's own loader on rules files without
starting |TS|. A file it accepts loads in |TS|, except for what only a
running server can tell: whether each called plugin accepts its arguments,
whether :file:`strategies.yaml` has each strategy ``setNextHopStrategy``
names, and whether that |TS| version overrides the same settings, which only
causes warnings. Some string
settings, such as status code lists, are parsed by core while the
transaction runs; core logs an error for a value it can't parse and keeps its
own.

.. code-block:: text

   zig_dsl_check [-q] [--global] [--plugin-dir DIR] FILE...

``-q``
   Prints only errors.

``--global``
   Checks the files as :file:`plugin.config` loads them, which allows
   ``read_request`` and ``post_remap`` and refuses ``remap``, rather than as a
   remap rule does.

``--plugin-dir DIR``
   Also checks that each plugin the rules call exists, resolving relative
   paths against ``DIR``, for example ``/opt/ats/libexec/trafficserver``.

Errors and warnings go to standard error, in the compiler's format so
editors can jump to them. The ``ok`` line for each passing file goes to
standard output. For example:

.. code-block:: text

   $ zig_dsl_check rules.zig
   rules.zig:3:9: error: send_response cannot change the client request
       req.setHeader("X-A", "1");
           ^

The exit status is 0 when every file passes, 1 when any fails and 2 for a
usage error. Run it before every reload or restart, for example in a deployment
pipeline.

``zig ast-check FILE`` from the Zig toolchain checks only Zig syntax, plus
Zig's own rule against unused parameters. It is useful in an editor, but it
passes files the plugin rejects, such as one using ``while`` or calling an
unknown method. ``zig fmt`` formats rules files.

Debugging
=========

Enable the ``zig_dsl`` debug tag:

.. code-block:: yaml

   records:
     diags:
       debug:
         enabled: 1
         tags: zig_dsl

The log then shows each rules file as it loads, such as ``loaded
/etc/trafficserver/rules.zig: 7 remap ops, 1 plugins, 3 hook ops``. It also
shows every operation that fails while rules run, and each called plugin
instance as it is released after a reload.

To follow chosen transactions through core instead, ``ats.setDebug()``
turns on a transaction's debug flag, as header_rewrite's ``set-debug`` does.
Core then logs that transaction's debug messages whatever the tags say, so
the tags can match nothing and only the flagged transactions show:

.. code-block:: zig

   pub fn remap(req: ats.ClientRequest) void {
       if (req.header("X-Debug-Token").eql("open-sesame")) {
           ats.setDebug();
       }
   }

* **Debugging must be on.** The flag only lifts the tag filter:
  :ts:cv:`proxy.config.diags.debug.enabled` must still be 1, or 2 with a
  matching :ts:cv:`proxy.config.diags.debug.client_ip`.
* **From then on.** It is available in every hook and stays on for the
  rest of the transaction, so set it in ``remap`` to see the most. What
  core did before the rules ran, such as reading the request, isn't
  logged.
* **Plugins' own messages** follow their tags as before, unless a plugin
  checks the flag itself.
* **Mind who can turn it on.** Each flagged transaction writes dozens of
  lines, so key it on something a client can't guess, or on its address.

Examples
========

Each example is a complete rules file. The plugin's unit tests and
``zig_dsl_check`` load every one of them, so they stay valid.

Overview
--------

All the features together: plugin declarations, routing at remap with values
built from the request, and a response hook.

.. literalinclude:: ../../../plugins/experimental/zig_dsl/examples/overview.zig
   :language: zig
   :start-after: limitations under the License.

Security headers
----------------

.. literalinclude:: ../../../plugins/experimental/zig_dsl/examples/security_headers.zig
   :language: zig
   :start-after: limitations under the License.

CORS
----

A value can come from another message: here the response echoes the
request's ``Origin`` when it is one of ours.

.. literalinclude:: ../../../plugins/experimental/zig_dsl/examples/cors.zig
   :language: zig
   :start-after: limitations under the License.

Routing by tenant
-----------------

An ``else if`` chain; the first match wins.

.. literalinclude:: ../../../plugins/experimental/zig_dsl/examples/tenants.zig
   :language: zig
   :start-after: limitations under the License.

Cleaning up the origin request
------------------------------

.. literalinclude:: ../../../plugins/experimental/zig_dsl/examples/origin_request.zig
   :language: zig
   :start-after: limitations under the License.

Fixing origin responses before they are cached
----------------------------------------------

.. literalinclude:: ../../../plugins/experimental/zig_dsl/examples/origin_errors.zig
   :language: zig
   :start-after: limitations under the License.

Replacing a plugin chain
------------------------

This replaces a remap rule such as::

   map http://www.example.com/ http://origin.example.com/ \
       @plugin=cachekey.so @pparam=--include-headers=Accept-Language \
       @plugin=header_rewrite.so @pparam=legacy.conf

with ``cachekey`` running only for some paths:

.. literalinclude:: ../../../plugins/experimental/zig_dsl/examples/plugins.zig
   :language: zig
   :start-after: limitations under the License.

Rules that are safe to skip
---------------------------

.. literalinclude:: ../../../plugins/experimental/zig_dsl/examples/best_effort.zig
   :language: zig
   :start-after: limitations under the License.

Rewriting with patterns
-----------------------

.. literalinclude:: ../../../plugins/experimental/zig_dsl/examples/patterns.zig
   :language: zig
   :start-after: limitations under the License.

Changing the URL
----------------

.. literalinclude:: ../../../plugins/experimental/zig_dsl/examples/urls.zig
   :language: zig
   :start-after: limitations under the License.

Leaving query parameters out of the cache key
---------------------------------------------

.. literalinclude:: ../../../plugins/experimental/zig_dsl/examples/cache_key.zig
   :language: zig
   :start-after: limitations under the License.

Moving clients to HTTPS and new sites
-------------------------------------

.. literalinclude:: ../../../plugins/experimental/zig_dsl/examples/redirects.zig
   :language: zig
   :start-after: limitations under the License.

Settings per path
-----------------

.. literalinclude:: ../../../plugins/experimental/zig_dsl/examples/settings.zig
   :language: zig
   :start-after: limitations under the License.

Reporting on the cache
----------------------

.. literalinclude:: ../../../plugins/experimental/zig_dsl/examples/cache_report.zig
   :language: zig
   :start-after: limitations under the License.

Debug headers on request
------------------------

.. literalinclude:: ../../../plugins/experimental/zig_dsl/examples/debug.zig
   :language: zig
   :start-after: limitations under the License.

Coming from header_rewrite
==========================

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - header_rewrite
     - zig_dsl
   * - ``cond %{READ_REQUEST_HDR_HOOK}``, in :file:`plugin.config`
     - ``pub fn read_request(req: ats.ClientRequest) void``; see `Rules for
       every request`_
   * - A rule in :file:`plugin.config`'s file with no hook condition
     - ``pub fn read_response(resp: ats.ServerResponse) void``
   * - ``cond %{READ_REQUEST_HDR_HOOK}`` with ``set-status 403``
     - ``req.respond(403, "denied", "text/plain")`` in ``read_request``.
       Only an error status, 400-599, can answer there.
   * - ``cond %{READ_REQUEST_PRE_REMAP_HOOK}``
     - None; ``read_request`` runs just before it
   * - ``cond %{POST_REMAP_HOOK}``, in :file:`plugin.config`
     - ``pub fn post_remap(req: ats.ClientRequest) void``
   * - ``cond %{TXN_START_HOOK}`` and ``cond %{TXN_CLOSE_HOOK}``
     - None
   * - ``cond %{REMAP_PSEUDO_HOOK}``
     - ``pub fn remap(req: ats.ClientRequest) void``
   * - ``cond %{SEND_REQUEST_HDR_HOOK}``
     - ``pub fn send_request(sreq: ats.ServerRequest) void``
   * - ``cond %{READ_RESPONSE_HDR_HOOK}``
     - ``pub fn read_response(resp: ats.ServerResponse) void``
   * - ``cond %{SEND_RESPONSE_HDR_HOOK}``
     - ``pub fn send_response(resp: ats.ClientResponse) void``
   * - ``cond %{CLIENT-HEADER:X} ="a"``
     - ``if (req.header("X").eql("a"))``
   * - ``cond %{CLIENT-HEADER:X} ("a","b")``
     - ``if (req.header("X").oneOf(.{ "a", "b" }))``
   * - ``cond %{CLIENT-URL:PATH} ="static/" [PRE]``
     - ``if (req.path().startsWith("static/"))``
   * - ``cond %{CLIENT-URL:PATH} =".css" [SUF,NOCASE]``
     - ``if (req.path().endsWithNoCase(".css"))``
   * - ``cond %{CLIENT-URL:PATH} /^v1\x2f(.*)/`` then ``%{LAST-CAPTURE:1}``
     - ``if (req.path().matches("^v1/(.*)")) |m| {`` then ``m.group(1)``.
       header_rewrite ends a pattern at its next ``/``, so its patterns spell
       a slash another way; zig_dsl patterns can use ``/`` as is.
   * - ``cond %{METHOD} =POST``
     - ``if (req.method().eql("POST"))``
   * - ``cond %{STATUS} >499``
     - ``if (resp.status().in(500, 599))``
   * - ``[AND]``, ``[OR]``, ``[NOT]``
     - ``and``, ``or``, ``!``
   * - ``elif``, ``else``
     - ``else if``, ``else``
   * - ``set-header X "v"``
     - ``msg.setHeader("X", "v")``
   * - ``add-header X "m=%{METHOD}"``
     - ``msg.addHeader("X", .{ "m=", req.method() })``
   * - ``rm-header X``
     - ``msg.rmHeader("X")``
   * - ``cond %{COOKIE:session} ="abc"``
     - ``if (req.cookie("session").eql("abc"))`` (names are case sensitive)
   * - ``set-cookie lang en``, ``add-cookie lang en``, ``rm-cookie lang``
     - ``req.setCookie("lang", "en")``, ``req.addCookie("lang", "en")``,
       ``req.rmCookie("lang")``
   * - ``set-status 410``
     - ``resp.setStatus(410)``
   * - ``set-status-reason "Down For Maintenance"``
     - ``resp.setReason("Down For Maintenance")``
   * - ``cond %{REMAP_PSEUDO_HOOK}`` with ``set-status 403`` and
       ``set-body "denied" "text/plain"``
     - ``req.respond(403, "denied", "text/plain")``. header_rewrite's
       content type defaults to ``text/html``; ``respond`` needs one.
   * - ``cond %{SEND_RESPONSE_HDR_HOOK}`` with ``set-body "..."``
     - ``resp.setBody("...", "text/html")``
   * - ``set-status 403`` with
       ``set-body-from-file errors/403.json "application/json"``
     - ``req.respond(403, ats.file("errors/403.json"), "application/json")``
       in ``remap``, or ``resp.setBody(ats.file(...), ...)`` in
       ``send_response``. The content type is required.
   * - ``cond %{READ_RESPONSE_HDR_HOOK}`` with
       ``set-body-from http://errors.example/404.html``
     - ``sresp.setBodyFrom("http://errors.example/404.html")``. Unlike
       header_rewrite, a fetch that answers other than 200, or with a page
       larger than :ts:cv:`proxy.config.body_factory.response_max_size`,
       leaves the origin's response, and a chunked body arrives whole.
   * - ``set-destination PATH "v2/items"``
     - ``req.setPath("v2/items")``
   * - ``set-destination URL https://new.example/%{CLIENT-URL:PATH}``
     - ``req.setUrl(.{ "https://new.example/", req.path() })``; add
       ``req.querySuffix()`` to keep the query. header_rewrite skips a URL
       it can't parse; ``setUrl`` fails the operation.
   * - ``set-destination HOST``, ``PORT``, ``QUERY``, ``SCHEME``
     - ``req.setHost(...)``, ``req.setPort(...)``, ``req.setQuery(...)``,
       ``req.setScheme(...)``
   * - ``set-redirect 301 https://new.example/%{CLIENT-URL:PATH}``
     - ``req.redirect(301, .{ "https://new.example/", req.path() })``
   * - ``set-redirect 301 https://new.example/%{CLIENT-URL:PATH} [QSA]``
     - ``req.redirect(301, .{ "https://new.example/", req.path(), req.querySuffix() })``
   * - ``set-destination QUERY a=1 [QSA]``
     - ``req.setQuery(.{ "a=1&", req.query() })``, which like header_rewrite
       leaves a trailing ``&`` when there is no query; or
       ``req.setQueryParam("a", "1")``, which also replaces an ``a`` the
       client sent
   * - ``rm-destination QUERY``
     - ``req.setQuery("")``
   * - ``rm-destination QUERY utm_source,utm_medium``
     - ``req.rmQueryParam(.{ "utm_source", "utm_medium" })``
   * - ``rm-destination QUERY id,page [I]``
     - ``req.keepQueryParams(.{ "id", "page" })``
   * - ``cond %{CLIENT-URL:QUERY}``, ``SCHEME``, ``PORT``
     - ``req.query()``, ``req.scheme()``, ``req.port()``
   * - ``cond %{CLIENT-URL:QUERY:v} ="2"``
     - ``if (req.queryParam("v").eql("2"))`` (names are compared decoded)
   * - ``cond %{CLIENT-URL:PATH} ="private/" [PRE,NORM]``
     - ``if (req.path().decoded().startsWith("private/"))`` (but see the
       ``[NORM]`` note below)
   * - ``set-header X %{CLIENT-URL:PATH [NORM]}``
     - ``msg.setHeader("X", req.path().decoded())`` (see the ``[NORM]``
       note below)
   * - ``cond %{IP:CLIENT} {192.168.201.0/24,10.0.0.0/8}``
     - ``if (req.clientIp().inCidr(.{ "192.168.201.0/24", "10.0.0.0/8" }))``
   * - ``set-header X-Client-IP %{IP:CLIENT}``
     - ``msg.setHeader("X-Client-IP", req.clientIp())``
   * - ``set-header X-Client-Net %{CIDR}``, ``%{CIDR:16}``,
       ``%{CIDR:,64}``
     - ``msg.setHeader("X-Client-Net", req.clientIp().prefix(24, 48))``,
       ``prefix(16, 48)``, ``prefix(24, 64)``: header_rewrite's defaults,
       24 and 48, written out
   * - ``%{IP:INBOUND}``, ``%{IP:SERVER}``, ``%{IP:OUTBOUND}``
     - ``req.localIp()``, ``ats.serverIp()``, ``ats.outboundIp()``; the
       last two from ``send_request`` on. See `Origin, next hop and remap
       rule`_.
   * - ``%{INBOUND:LOCAL-ADDR}``, ``LOCAL-PORT``, ``REMOTE-ADDR``,
       ``REMOTE-PORT``
     - ``req.localIp()``, ``req.localPort()``, ``req.clientIp()``,
       ``req.clientPort()``
   * - ``%{INBOUND:STACK}``
     - ``req.protocolStack()``
   * - ``%{TCP-INFO}``
     - ``.{ req.tcpInfo(.rtt), ";", req.tcpInfo(.rto), ";",
       req.tcpInfo(.snd_cwnd), ";", req.tcpInfo(.retrans) }``. Each field
       is a number, so rules can test one: ``if
       (req.tcpInfo(.rtt).gt(100000))``. Where there is no ``TCP_INFO``,
       header_rewrite gives ``-`` and zig_dsl's fields are missing.
   * - ``cond %{INBOUND:TLS} ="" [NOT]``, and ``H2``, ``IPV4``, ``IPV6``
       and ``IP-FAMILY``
     - ``if (req.protocolStack().contains("tls/"))``, and
       ``contains("h2")``, ``contains("ipv4")``, ``contains("ipv6")``.
       These are tests: header_rewrite's value, such as ``tls/1.3`` for
       ``TLS``, is part of ``req.protocolStack()``.
   * - ``%{INBOUND:CLIENT-CERT:SUBJECT}``, ``SERVER-CERT:SAN:DNS``, and
       the other fields
     - ``req.clientCert(.subject)``, ``req.localCert(.san_dns)``; see
       `Certificates`_
   * - ``cond %{INTERNAL-TRANSACTION}``
     - ``if (ats.isInternal())``
   * - ``cond %{ACCESS:/path/to/file}``
     - ``if (ats.fileReadable("/path/to/file"))``; see `Files on disk`_
   * - ``%{GEO:COUNTRY}``, ``CONTINENT``, ``ASN`` and ``ASN-NAME``, with
       ``--geo-db-path``
     - ``geo.country()``, ``geo.continent()``, ``geo.asn()`` and
       ``geo.asnName()``, with ``const geo = ats.geoDb("path");``; see
       `Geolocation`_. ``%{GEO:COUNTRY-ISO}`` isn't supported: with a
       MaxMind database header_rewrite gives -1 for it too.
   * - ``cond %{HTTP-CNTL:LOGGING} [NOT]``, and the other controls
     - ``if (!ats.httpCntl(.logging))``; see `Transaction controls`_
   * - ``%{NEXT-HOP:HOST}``, ``PORT``, ``STRATEGY``
     - ``ats.nextHopHost()``, ``ats.nextHopPort()``,
       ``ats.nextHopStrategy()``; host and port from ``send_request`` on
   * - ``cond %{FROM-URL:HOST}``, ``%{TO-URL:PATH}``, and the other parts
     - ``ats.fromUrl(.host)``, ``ats.toUrl(.path)``, in ``remap``
   * - ``%{FROM-URL}``, ``%{TO-URL}``, or with ``:URL``
     - ``ats.fromUrl(.url)``, ``ats.toUrl(.url)``, in ``remap``
   * - ``cond %{SERVER-URL:PATH}``, and the other parts
     - ``ats.serverUrl(.path)``, from ``send_request`` on
   * - ``%{SERVER-URL}``, or with ``:URL``
     - ``ats.serverUrl(.url)``, from ``send_request`` on
   * - ``skip-remap``
     - ``ats.setHttpCntl(.skip_remap, true)`` in ``read_request``; see
       `Rules for every request`_
   * - ``set-plugin-cntl INBOUND_IP_SOURCE PROXY``, and ``PEER`` and
       ``PLUGIN``
     - ``ats.setPluginCntl(.inbound_ip_source, .proxy)``; see `Client
       address source`_. header_rewrite's ``--inbound-ip-source`` option
       becomes that call at the start of the first hook.
   * - ``set-effective-address %{HEADER:X-Real-IP}``
     - ``req.setEffectiveAddress(req.header("X-Real-IP"))``, in
       ``read_request`` or ``remap``; see `Client address source`_
   * - ``set-plugin-cntl TIMEZONE GMT``, ``cond %{NOW:HOUR} >8`` and
       ``cond %{NOW:HOUR} <17``
     - ``if (ats.now().hour().in(9, 16))``
   * - ``cond %{NOW:WEEKDAY}``, ``YEAR``, ``DAY``, ``MINUTE``
     - ``ats.now().weekday()``, ``year()``, ``day()``, ``minute()``
   * - ``cond %{NOW:MONTH} =0``
     - ``if (ats.now().month().eql(1))``: zig_dsl counts months from 1
   * - ``cond %{NOW:YEARDAY} =0``
     - ``if (ats.now().yearDay().eql(1))``: zig_dsl counts days from 1
   * - ``set-header X-Hour %{NOW:HOUR}``, and the other parts
     - ``msg.setHeader("X-Hour", ats.now().hour())``; a month or a day of the
       year in a value counts from 1, as in a test
   * - ``set-header X-Now %{NOW}``, ``%{NOW:EPOCH}``, ``cond %{NOW} >1798761599``
     - ``msg.setHeader("X-Now", ats.now().epoch())``,
       ``if (ats.now().epoch().gt(1798761599))``
   * - ``cond %{CACHE} =hit-fresh``
     - ``if (ats.cacheStatus().eql("hit-fresh"))``; not in remap
   * - ``set-header X-Cache %{CACHE}``
     - ``resp.setHeader("X-Cache", ats.cacheStatus())``
   * - ``set-config proxy.config.http.cache.http 0``
     - ``ats.setConfig("proxy.config.http.cache.http", 0)``
   * - ``set-next-hop-strategy video``
     - ``req.setNextHopStrategy("video")``; ``null`` in place of the name
       clears it
   * - ``run-plugin cachekey.so ...``
     - ``const ck = ats.plugin("cachekey.so", .{...});`` and ``ck.run()``
   * - ``set-conn-dscp 34``
     - ``req.setDscp(34)`` in ``remap``, or ``resp.setDscp(34)`` in
       ``send_response``; see `Marking packets`_ for the setting it needs
   * - ``set-conn-mark 256``
     - ``req.setMark(256)`` in ``remap``, or ``resp.setMark(256)`` in
       ``send_response``; see `Marking packets`_ for what it needs
   * - ``set-cc-alg bbr``
     - ``req.setCongestionControl("bbr")`` in ``remap``, or
       ``resp.setCongestionControl("bbr")`` in ``send_response``; see
       `Congestion control`_
   * - ``set-debug``
     - ``ats.setDebug()``; see `Debugging`_
   * - ``set-http-cntl LOGGING off``, and the other controls
     - ``ats.setHttpCntl(.logging, false)``; see `Transaction controls`_
       for the names and where each is available
   * - ``set-timeout-out active 120000``, and ``inactive``, ``connect``
       and ``dns``
     - ``ats.setOriginTimeout(.active, 120000)``; see `Origin timeouts`_
       for where each is available
   * - ``counter plugin.denied``
     - ``const denied = ats.counter("plugin.denied");`` and
       ``denied.increment()``
   * - ``%{ID:REQUEST}``, ``%{ID:PROCESS}``, ``%{ID:UNIQUE}``
     - ``ats.txnId()``, ``ats.processId()``, ``ats.uniqueId()``; in values
       only
   * - ``cond %{RANDOM:100} <10``
     - ``if (ats.random(100).in(0, 9))``
   * - ``cond %{TXN-COUNT} =1``
     - ``if (ats.txnCount().eql(1))``
   * - ``cond %{SSN-TXN-COUNT} >0``
     - ``if (ats.serverTxnCount().gt(0))``, in ``send_request`` or
       ``read_response``
   * - ``set-state-flag 3 true``, ``set-state-flag 3 false`` and
       ``cond %{STATE-FLAG:3}``
     - ``const paid = ats.state("paid");``, then ``paid.set(true)``,
       ``paid.set(false)`` and ``if (paid.isSet())``; ``[NOT]`` is
       ``!paid.isSet()``. In a value the flag is ``1`` or nothing, not
       header_rewrite's ``TRUE`` or ``FALSE``.
   * - ``set-state-int8 0 2`` and ``cond %{STATE-INT8:0} =2``; likewise
       ``STATE-INT16``
     - ``const level = ats.state("level");``, then ``level.set("2")`` and
       ``if (level.eql(2))``; ``>1`` is ``level.gt(1)`` and ``<1`` is
       ``level.lt(1)``. A state not set is 0, as in header_rewrite.
   * - ``set-session-flag 3 true`` and ``cond %{SESSION-FLAG:3}``
     - ``const vip = ats.sessionFlag(3);``, then ``vip.set(true)`` and
       ``if (vip.isSet())``; see `Session fields`_
   * - ``set-session-int8 0 2`` and ``cond %{SESSION-INT8:0} >1``; likewise
       ``set-session-int16`` and ``SESSION-INT16``
     - ``const level = ats.sessionInt8(0);``, then ``level.set(2)`` and
       ``if (level.gt(1))``; ``<1`` is ``level.lt(1)`` and ``=2`` is
       ``level.eql(2)``. ``ats.sessionInt16()`` has no number. A set such
       as ``(1,3)`` is ``level.eql(1) or level.eql(3)``.

Seven differences matter when converting:

* A header condition in zig_dsl tests the first field with that name.
  header_rewrite joins all the duplicates into one value, with commas, so
  ``%{CLIENT-HEADER:X}`` is ``a,b`` where ``req.header("X")`` is ``a``.
* zig_dsl refuses to set, add or remove ``Content-Length`` and
  ``Transfer-Encoding``; header_rewrite allows it.
* The hooks after remap are functions, so their rules are grouped by hook
  rather than tagged one by one.
* ``%{NOW}`` is in the server's local time unless ``--timezone=GMT`` or
  ``set-plugin-cntl TIMEZONE GMT`` says otherwise; ``ats.now()`` is always
  UTC.
* ``%{CLIENT-URL:QUERY:name}`` compares names as the client sent them, and
  of duplicates it reads the last, though its documentation says the
  first. ``queryParam`` reads the first, with the name decoded.
* ``[NORM]`` decodes ``%3F`` and ``%23``; ``decoded()`` keeps them
  encoded, so a decoded path can't add a query or fragment to a URL.
* A pattern tested on a value over 4 KiB, or one that backtracks past
  10,000 steps, fails the operation in zig_dsl: the client gets a 500, or
  with ``.fail_open`` the rest of the hook's rules don't run. header_rewrite
  matches the long value, and searches up to PCRE2's own, much larger limit
  for the other; either way its later rules run. See `Regular
  expressions`_.

Performance
===========

The plugin was measured against header_rewrite running equivalent rules, in
one release build:

* **Per request:** zig_dsl added about what header_rewrite added, and less
  where running the rules is a large share of the cost. That was 0.8 µs
  against 0.9 µs for the overview example's remap rules, 1.0 µs against
  2.5 µs for a 40-branch table, and 10.0 µs against 11.0 µs for 46 rules over
  three hooks, on a request costing 11.2 µs. zig_dsl reads a header or URL
  part from Traffic Server once while nothing changes it, however many
  conditions test it. Rules that use regular expressions with captures cost
  the same in both, 0.5 µs, because PCRE2 does most of the work. Rules
  using cookies, query parameters, URL changes, client addresses, times,
  response headers, redirects and ``respond`` were within 0.2 µs of
  header_rewrite.
* **Loading:** about the same for small files, 24-26 µs per remap rule
  using them. A 40-branch table loads 22% slower in zig_dsl, and a file
  of 400 rules 2% slower.

The report and the harness that reproduces it are in
``plugins/experimental/zig_dsl/BENCHMARKS.md``.
