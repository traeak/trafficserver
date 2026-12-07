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

//! A cache key for every request, set once remap rules have run, as a
//! cachekey.so line in plugin.config does. This one stands for
//!
//!     cachekey.so --sort-params=true --exclude-params=utm_source
//!
//! A remap rule that sets a key of its own keeps it.

const ats = @import("ats");

pub fn post_remap(req: ats.ClientRequest) void {
    req.setCacheKey(.{
        "/",
        req.host().encoded(),
        "/",
        req.port(),
        req.cachekeyPath("/", .path),
        "?",
        req.cachekeyQuery().without("utm_source"),
    });
}
