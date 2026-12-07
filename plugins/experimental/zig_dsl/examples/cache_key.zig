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

//! Keying cached objects by only the query parameters that change the
//! response, and by a header that does. The origin still gets the whole
//! query.

const ats = @import("ats");

pub fn remap(req: ats.ClientRequest) void {
    if (req.path().startsWith("search")) {
        // Only the parameters the search page reads.
        req.setCacheKey(.{ "/", req.host(), "/", req.path(), "?", req.sortedQuery().only(.{ "q", "page" }) });
    } else if (req.path().startsWith("app/") and req.header("X-Client").exists()) {
        // A header can hold spaces, which a key can't, so it is encoded.
        req.setCacheKey(.{ "/", req.host(), "/X-Client:", req.header("X-Client").encoded(), "/", req.path() });
    } else {
        // Everything but the tracking parameters.
        req.setCacheKey(.{ "/", req.host(), "/", req.path(), "?", req.sortedQuery().withoutMatching("^utm_") });
    }
}
