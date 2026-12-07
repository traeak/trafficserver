//  Licensed to the Apache Software Foundation (ASF) under one
//  or more contributor license agreements.  See the NOTICE file
//  distributed with this work for additional information
//  regarding copyright ownership.  The ASF licenses this file
//  to you under the Apache License, Version 2.0 (the
//  "License"); you may not use this file except in compliance
//  with the License.  You may obtain a copy of the License at
//
//  http://www.apache.org/licenses/LICENSE-2.0
//
//  Unless required by applicable law or agreed to in writing, software
//  distributed under the License is distributed on an "AS IS" BASIS,
//  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//  See the License for the specific language governing permissions and
//  limitations under the License.

//! Rules for plugin.config, which run on every request before a remap rule
//! is chosen:
//!
//!     zig_dsl.so front_door.zig

const ats = @import("ats");

pub fn read_request(req: ats.ClientRequest) void {
    // No remap rule or origin sees these.
    if (req.method().oneOf(.{ "TRACE", "TRACK" })) {
        req.respond(405, "method not allowed\n", "text/plain");
    }

    // Only Traffic Server may say who the client is.
    req.setHeader("X-Client-IP", req.clientIp());

    // Both names use the remap rules of the first.
    if (req.host().eql("www.example.com")) {
        req.setHost("example.com");
    }
}

pub fn send_response(resp: ats.ClientResponse) void {
    resp.rmHeader("X-Powered-By");
}
