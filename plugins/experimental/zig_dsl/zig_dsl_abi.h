/*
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
*/

/*
  The C ABI between the C++ glue and the Zig engine. ts.h is C++ only and its
  functions have C++ linkage, so Zig cannot call the ATS API directly: every
  ATS call the engine makes goes through a zds_ts_* function implemented in
  zig_dsl_glue.cc. The engine implements the zds_engine_* functions.

  Handles cross this boundary as opaque pointers so neither side depends on
  the other's struct layouts.
*/

#pragma once

#include <stddef.h>
#include <stdint.h>

/* Transaction slots, kept in transaction user args, that record which plugins
   one engine instance called for the transaction: the instance, and a bit mask of
   plugin indices. */
#define ZDS_TXN_SLOT_OWNER  0
#define ZDS_TXN_SLOT_CALLED 1

/* The hooks the engine runs outside remap, numbered as the engine's plan.Hook. */
#define ZDS_HOOK_READ_REQUEST  1
#define ZDS_HOOK_POST_REMAP    2
#define ZDS_HOOK_SEND_REQUEST  3
#define ZDS_HOOK_READ_RESPONSE 4
#define ZDS_HOOK_SEND_RESPONSE 5

/* What zds_engine_run_hook asks of the hook's caller. */
#define ZDS_RUN_CONTINUE 0 /* resume the transaction */
#define ZDS_RUN_ERROR    1 /* resume it with an error */
#define ZDS_RUN_HELD     2 /* leave it: a fetch resumes it when done */

/* The four messages of a transaction, numbered as the engine's plan.Target. */
#define ZDS_TARGET_CLIENT_REQUEST  0
#define ZDS_TARGET_SERVER_REQUEST  1
#define ZDS_TARGET_SERVER_RESPONSE 2
#define ZDS_TARGET_CLIENT_RESPONSE 3

/* The parts of a URL zds_ts_url_set changes, numbered as the engine's
   plan.UrlPart. */
#define ZDS_URL_HOST   0
#define ZDS_URL_PATH   1
#define ZDS_URL_QUERY  2
#define ZDS_URL_SCHEME 3

/* The types of a setting a transaction can override, numbered as the engine's
   overridable.Type. */
#define ZDS_CONFIG_INT    0
#define ZDS_CONFIG_FLOAT  1
#define ZDS_CONFIG_STRING 2

/* Largest rules file the engine accepts. The glue reads one byte more so the
   engine can tell an oversized file from one exactly at the limit. */
#define ZDS_MAX_RULES_SIZE (1u << 20)

#ifdef __cplusplus
extern "C" {
#endif

/* Implemented in C++, called by the engine. */

/* Emits msg under the zig_dsl debug tag. msg need not be NUL terminated. */
void zds_ts_debug(const char *msg, size_t len);
/* TSWarning with msg, which need not be NUL terminated. */
void zds_ts_warning(const char *msg, size_t len);

/*
  Each wrapper below is one ts.h call. bufp, hdr, field and url are TSMBuffer
  and TSMLoc values. Functions returning int return 0 on success. Functions
  returning a string return NULL on failure and otherwise set *len; a zero
  length string may still come back as NULL from ATS, so the wrappers return
  a non-NULL pointer whenever they succeed. Lengths are never negative.
*/

/* TSHttpTxnClientReqGet, TSHttpTxnServerReqGet, TSHttpTxnServerRespGet or
   TSHttpTxnClientRespGet, by target, one of the ZDS_TARGET_* values. */
int zds_ts_hdr_get(void *txn, int target, void **bufp, void **hdr);
/* TSHandleMLocRelease; parent is NULL for a header. */
void zds_ts_handle_release(void *bufp, void *parent, void *loc);

/* TSMimeHdrFieldFind; NULL when there is no such field. */
void *zds_ts_field_find(void *bufp, void *hdr, const char *name, size_t len);
/* TSMimeHdrFieldNextDup; NULL after the last duplicate. */
void *zds_ts_field_next_dup(void *bufp, void *hdr, void *field);
/* TSMimeHdrFieldValueStringGet of the whole value. */
const char *zds_ts_field_value(void *bufp, void *hdr, void *field, size_t *len);
/* TSMimeHdrFieldValuesCount */
size_t zds_ts_field_values_count(void *bufp, void *hdr, void *field);
/* TSMimeHdrFieldValueStringGet of one value of a list, from 0. */
const char *zds_ts_field_value_at(void *bufp, void *hdr, void *field, size_t index, size_t *len);
/* TSMimeHdrFieldCreateNamed */
int zds_ts_field_create(void *bufp, void *hdr, const char *name, size_t len, void **field);
/* TSMimeHdrFieldValueStringSet of the whole value. */
int zds_ts_field_set_value(void *bufp, void *hdr, void *field, const char *value, size_t len);
/* TSMimeHdrFieldAppend */
int zds_ts_field_append(void *bufp, void *hdr, void *field);
/* TSMimeHdrFieldDestroy */
int zds_ts_field_destroy(void *bufp, void *hdr, void *field);

/* TSHttpHdrUrlGet */
int zds_ts_url_get(void *bufp, void *hdr, void **url);
/* TSUrlHostGet */
const char *zds_ts_url_host(void *bufp, void *url, size_t *len);
/* TSUrlPathGet; the path has no leading slash. */
const char *zds_ts_url_path(void *bufp, void *url, size_t *len);
/* TSUrlHttpQueryGet; the query has no leading '?'. */
const char *zds_ts_url_query(void *bufp, void *url, size_t *len);
/* TSUrlStringGet: the whole URL, kept for the thread until this is called
   again or zds_ts_txn_text builds a text. */
const char *zds_ts_url_whole(void *bufp, void *url, size_t *len);
/* TSUrlSchemeGet */
const char *zds_ts_url_scheme(void *bufp, void *url, size_t *len);
/* TSUrlPortGet: the URL's port, or the scheme's default when it names none. */
int zds_ts_url_port(void *bufp, void *url);
/* TSUrlHostSet, TSUrlPathSet, TSUrlHttpQuerySet or TSUrlSchemeSet, by part, one
   of the ZDS_URL_* values. A path has no leading slash. The value is copied. */
int zds_ts_url_set(void *bufp, void *url, int part, const char *value, size_t len);
/* The addresses zds_ts_addr reads, numbered as the engine's plan.Addr. */
#define ZDS_ADDR_CLIENT   0
#define ZDS_ADDR_LOCAL    1
#define ZDS_ADDR_SERVER   2
#define ZDS_ADDR_OUTBOUND 3

/* One of the transaction's addresses, which, one of ZDS_ADDR_*: bytes in
   network order (4 for IPv4, 16 for IPv6), *is_v4, and its text, NUL
   terminated, in text. An IPv4 address reached over IPv6 is given as IPv4.
   The client's comes from the source zds_ts_txn_ip_source_set chose for the
   transaction, by default the connection's; the local one is TSHttpTxnIncomingAddrGet,
   the server's TSHttpTxnServerAddrGet and the outbound one
   TSHttpTxnOutgoingAddrGet. Returns 0 if the transaction has no such
   address. */
int zds_ts_addr(void *txn, int which, unsigned char bytes[16], int *is_v4, char *text, size_t text_len);

/* The text zds_ts_txn_text reads, numbered as the engine's plan.TxnText. */
#define ZDS_TXN_TEXT_PROTOCOL_STACK    0
#define ZDS_TXN_TEXT_NEXT_HOP_HOST     1
#define ZDS_TXN_TEXT_NEXT_HOP_STRATEGY 2
#define ZDS_TXN_TEXT_FROM_SCHEME       3
#define ZDS_TXN_TEXT_TO_SCHEME         8
#define ZDS_TXN_TEXT_SERVER_SCHEME     13
#define ZDS_TXN_TEXT_CLIENT_CERT       18
#define ZDS_TXN_TEXT_LOCAL_CERT        30
#define ZDS_TXN_TEXT_FROM_URL          42
#define ZDS_TXN_TEXT_TO_URL            43
#define ZDS_TXN_TEXT_SERVER_URL        44
#define ZDS_TXN_TEXT_PRISTINE_SCHEME   45
#define ZDS_TXN_TEXT_PRISTINE_URL      50

/* The fields of a certificate, numbered from ZDS_TXN_TEXT_CLIENT_CERT and
   ZDS_TXN_TEXT_LOCAL_CERT as the engine's plan.CertField. */
#define ZDS_CERT_PEM        0
#define ZDS_CERT_SIGNATURE  1
#define ZDS_CERT_SUBJECT    2
#define ZDS_CERT_ISSUER     3
#define ZDS_CERT_SERIAL     4
#define ZDS_CERT_NOT_BEFORE 5
#define ZDS_CERT_NOT_AFTER  6
#define ZDS_CERT_VERSION    7
#define ZDS_CERT_SAN_DNS    8
#define ZDS_CERT_SAN_IP     9
#define ZDS_CERT_SAN_EMAIL  10
#define ZDS_CERT_SAN_URI    11

/* Sets *text and *len to the transaction's text which, one of
   ZDS_TXN_TEXT_*: the client's protocol stack (TSHttpTxnClientProtocolStackGet)
   joined by ',', written into buf; the next hop's name
   (TSHttpTxnNextHopNameGet); its strategy's name (TSNextHopStrategyNameGet);
   or a part of rri's mapFromUrl or mapToUrl, or of the server request's URL
   (TSHttpTxnServerReqGet), or of the request's before remap
   (TSHttpTxnPristineUrlGet), in the order scheme, host, port, path, query from
   ZDS_TXN_TEXT_FROM_SCHEME, ZDS_TXN_TEXT_TO_SCHEME,
   ZDS_TXN_TEXT_SERVER_SCHEME and ZDS_TXN_TEXT_PRISTINE_SCHEME, with the port
   written into buf in decimal; or the whole of one of those URLs
   (ZDS_TXN_TEXT_FROM_URL, ZDS_TXN_TEXT_TO_URL, ZDS_TXN_TEXT_SERVER_URL,
   ZDS_TXN_TEXT_PRISTINE_URL), as TSUrlStringGet gives it; or a ZDS_CERT_*
   field of the client's certificate (ZDS_TXN_TEXT_CLIENT_CERT on) or Traffic
   Server's own on the client connection (ZDS_TXN_TEXT_LOCAL_CERT on),
   formatted as header_rewrite's CLIENT-CERT and SERVER-CERT.

   A whole URL and a certificate field are in text the glue keeps. rri is a
   TSRemapRequestInfo *, or NULL outside remap. The text lasts until the next
   zds_ts_* call. Returns nonzero when the transaction has none, or buf_len
   is too short. */
int zds_ts_txn_text(void *txn, void *rri, int which, char *buf, size_t buf_len, const char **text, size_t *len);
/* The id of the statistic named name, created as a counter starting at 0 if
   there is none, as header_rewrite's counter does; -1 if it can't be made. */
int zds_ts_stat_create(const char *name, size_t len);
/* Adds 1 to the statistic id from zds_ts_stat_create. */
void zds_ts_stat_increment(int id);
/* TSRemapNextHopStrategyFind: the strategy named name, a C string, in the
   remap configuration being loaded, or NULL if there is none. Only while an
   instance is being created. */
void *zds_ts_strategy_find(const char *name);
/* TSHttpTxnNextHopStrategySet; NULL clears the strategy, so parent.config
   applies. */
void zds_ts_txn_strategy_set(void *txn, void *strategy);
/* TSCacheUrlSet. Fails when the transaction already has a cache key, which
   core keeps. */
int zds_ts_cache_url_set(void *txn, const char *key, size_t len);
/* TSHttpTxnParentSelectionUrlSet, with url parsed. Replaces one set earlier;
   fails, keeping that one, when core can't parse url. */
int zds_ts_parent_selection_url_set(void *txn, const char *url, size_t len);
/* The URL the cache lookup used, TSHttpTxnCacheLookupUrlGet, as text in buf
   and its length in *len. Returns 0, 1 when there was no lookup, or -1 when
   it does not fit in cap bytes or can't be read. */
int zds_ts_cache_key(void *txn, char *buf, size_t cap, size_t *len);
/* The cache lookup's result, a TSCacheLookupResult, or -1 when no lookup ran. */
int zds_ts_cache_status(void *txn);
/* A remap redirect, as header_rewrite's set-redirect does it: parses location
   into rri's request URL, sets the transaction status and sets rri->redirect.
   rri is a TSRemapRequestInfo *. Fails if location does not parse. */
int zds_ts_remap_redirect(void *txn, void *rri, int status, const char *location, size_t len);
/* The body core sends in a response it generates, with TSHttpTxnErrorBodySet,
   and unless status is 0 that response's status, with TSHttpTxnStatusSet. Body
   and content type are copied; an empty body passes none, as header_rewrite's
   set-body does. */
int zds_ts_txn_body_set(void *txn, int status, const char *body, size_t len, const char *content_type, size_t type_len);
/* A fetch of url, an absolute http or https URL whose host and port (0 if
   the URL has none) are given apart, for setBodyFrom. An empty content type
   keeps the fetched response's. Everything is copied. Returns NULL on
   failure. */
void *zds_ts_body_fetch_create(const char *url, size_t url_len, const char *host, size_t host_len, int port,
                               const char *content_type, size_t type_len);
void  zds_ts_body_fetch_free(void *fetch);
/* Starts fetch for txn, taking it over. Returns 0 if txn now waits for the
   fetch, which resumes it, or 1 if the fetch was not started, as for an
   internal request, which could fetch itself without end. The fetch reads
   no more than proxy.config.body_factory.response_max_size of the body. */
int zds_ts_body_fetch_start(void *txn, void *fetch);
/* Reads up to cap bytes of the file at path into buf, setting *len to how
   many. Returns 1 if the file cannot be opened or read. */
int zds_ts_file_read(const char *path, char *buf, size_t cap, size_t *len);
/* proxy.config.body_factory.response_max_size: the largest body core sends
   in a response it makes; 0 if unknown. */
int64_t zds_ts_body_max_size(void);
/* TSUrlPortSet */
int zds_ts_url_set_port(void *bufp, void *url, int port);
/* TSHttpHdrMethodGet */
const char *zds_ts_method(void *bufp, void *hdr, size_t *len);

/* TSHttpHdrStatusGet; 0 if hdr has no status. */
int zds_ts_status(void *bufp, void *hdr);
/* TSHttpHdrStatusSet, and TSHttpHdrReasonSet with the status's standard reason. */
int zds_ts_status_set(void *bufp, void *hdr, int status);
/* TSHttpHdrReasonSet: sets the response's reason phrase. */
int zds_ts_reason_set(void *bufp, void *hdr, const char *reason, size_t len);

/* TSUserArgGet and TSUserArgSet on the transaction user arg behind slot, one of
   the ZDS_TXN_SLOT_* values. A slot is NULL until set. */
void *zds_ts_txn_slot_get(void *txn, int slot);
void  zds_ts_txn_slot_set(void *txn, int slot, void *value);

/* Chooses where zds_ts_client_addr takes the transaction's client address
   from, numbered as the engine's plan.IpSource: 0 the connection, 1 its PROXY
   protocol header, 2 the address a plugin verified. Returns nonzero for
   another source. */
int zds_ts_txn_ip_source_set(void *txn, int source);
/* Gives the transaction bytes (network order; IPv4 in the first 4 when is_v4)
   as the client address a plugin verified, with TSHttpTxnVerifiedAddrSet, and
   makes zds_ts_client_addr take it from there from then on. Returns nonzero if
   core refuses it. */
int zds_ts_txn_effective_addr_set(void *txn, const unsigned char bytes[16], int is_v4);

/* The client session's word of session fields (ats.sessionFlag,
   ats.sessionInt8 and ats.sessionInt16), kept in one session user arg as
   header_rewrite keeps its SESSION-FLAG and the like, so there is nothing
   to free when the session closes. zds_ts_ssn_reserve reserves that arg,
   once per process however often it is called, and returns nonzero when
   core has none left. zds_ts_ssn_word_get sets *word to the transaction's
   session's word, 0 if never set; zds_ts_ssn_word_set replaces the bits
   of it in mask with bits, one zig_dsl update at a time. Both return
   nonzero when the arg isn't reserved or the transaction has no session. */
int zds_ts_ssn_reserve(void);
int zds_ts_ssn_word_get(void *txn, uint64_t *word);
int zds_ts_ssn_word_set(void *txn, uint64_t mask, uint64_t bits);

/* The transaction's states (ats.state), by name, which every zig_dsl
   instance the transaction runs shares. zds_ts_txn_state_get returns the
   value of the state named name and sets *len, or returns NULL when the
   transaction hasn't set it; the value lasts until that state is next set
   or cleared, or the transaction closes. zds_ts_txn_state_set sets it to a
   copy of value, and returns nonzero when it cannot allocate the copy.
   zds_ts_txn_state_clear unsets it. */
const char *zds_ts_txn_state_get(void *txn, const char *name, size_t name_len, size_t *len);
int         zds_ts_txn_state_set(void *txn, const char *name, size_t name_len, const char *value, size_t len);
void        zds_ts_txn_state_clear(void *txn, const char *name, size_t name_len);

/* The numbers zds_ts_txn_number reads, numbered as the engine's
   plan.TxnNumber. */
#define ZDS_TXN_NUMBER_TXN_ID           0
#define ZDS_TXN_NUMBER_SESSION_ID       1
#define ZDS_TXN_NUMBER_TXN_COUNT        2
#define ZDS_TXN_NUMBER_SERVER_TXN_COUNT 3
#define ZDS_TXN_NUMBER_CLIENT_PORT      4
#define ZDS_TXN_NUMBER_LOCAL_PORT       5
#define ZDS_TXN_NUMBER_NEXT_HOP_PORT    6
#define ZDS_TXN_NUMBER_INTERNAL         7
#define ZDS_TXN_NUMBER_TCP_RTT          8
#define ZDS_TXN_NUMBER_TCP_RTO          9
#define ZDS_TXN_NUMBER_TCP_SND_CWND     10
#define ZDS_TXN_NUMBER_TCP_RETRANS      11

/* Sets *value to the transaction's number which, one of ZDS_TXN_NUMBER_*:
   TSHttpTxnIdGet, TSHttpSsnIdGet, TSHttpSsnTransactionCount,
   TSHttpTxnServerSsnTransactionCount, the port of the client's address (from
   the same source as zds_ts_addr's) or of TSHttpTxnIncomingAddrGet,
   TSHttpTxnNextHopPortGet, TSHttpTxnIsInternal as 0 or 1, or a field of
   the client connection's TCP_INFO (tcpi_rtt, tcpi_rto, tcpi_snd_cwnd,
   tcpi_retrans). Returns nonzero when the transaction has none, as with no
   connection to the origin, or no TCP_INFO for an internal request, a
   client not on TCP or a system without it. */
int zds_ts_txn_number(void *txn, int which, uint64_t *value);
/* The text of TSProcessUuidGet, the UUID traffic_server made at startup;
   it lasts as long as the process. */
const char *zds_ts_process_id(size_t *len);
/* A uniformly random number from 0 to n - 1, from a generator each thread
   seeds from std::random_device; n is at least 1. */
uint32_t zds_ts_random(uint32_t n);

/* TSHttpTxnClientPacketDscpSet: marks the packets sent to the transaction's
   client with dscp, 0-63, from now on. Returns nonzero when the transaction
   has no client connection. */
int zds_ts_txn_client_dscp_set(void *txn, int dscp);
/* TSHttpTxnClientPacketMarkSet: sets the SO_MARK of the transaction's
   client connection to mark from now on. Returns nonzero when the
   transaction has no client connection. */
int zds_ts_txn_client_mark_set(void *txn, uint32_t mark);
/* Sets the TCP congestion control algorithm (TCP_CONGESTION) of the
   transaction's client connection to the name, len bytes. A connection
   that isn't TCP, such as HTTP/3's, or an internal transaction's, has
   none to set. Returns nonzero when the kernel refuses the name, the
   platform has no TCP_CONGESTION, or the transaction has no client
   connection. */
int zds_ts_txn_client_congestion_set(void *txn, const char *name, size_t len);
/* Turns on the transaction's debug flag (TS_HTTP_CNTL_TXN_DEBUG). Returns
   nonzero when core refuses. */
int zds_ts_txn_debug_set(void *txn);
/* TSHttpTxnCntlSet: sets control cntl, a TSHttpCntlType, to on (0 or 1).
   Returns nonzero when core refuses. */
int zds_ts_txn_cntl_set(void *txn, int cntl, int on);
/* TSHttpTxnCntlGet: 1 while control cntl, a TSHttpCntlType, is on, else 0. */
int zds_ts_txn_cntl_get(void *txn, int cntl);
/* Sets a timeout to the origin, in milliseconds: kind 0 active
   (TSHttpTxnActiveTimeoutSet), 1 inactive (TSHttpTxnNoActivityTimeoutSet),
   2 connect (TSHttpTxnConnectTimeoutSet), 3 dns (TSHttpTxnDNSTimeoutSet).
   Returns nonzero for another kind or a value outside an int. */
int zds_ts_txn_origin_timeout_set(void *txn, int kind, uint32_t ms);

/* TSHttpTxnStatusSet with 500, which makes ATS answer the client with an
   error instead of continuing the transaction. */
void zds_ts_txn_fail(void *txn);

/* A continuation whose data is instance. On each hook it calls
   zds_engine_run_hook and does what that asks. Returns NULL on failure. */
void *zds_ts_cont_create(void *instance);
void  zds_ts_cont_destroy(void *cont);
/* TSHttpTxnHookAdd for hook, one of the ZDS_HOOK_* values. */
void zds_ts_txn_hook_add(void *txn, void *cont, int hook);
/* TSHttpHookAdd for hook, one of the ZDS_HOOK_* values. */
void zds_ts_global_hook_add(void *cont, int hook);

/* TSHttpTxnConfigFind: sets *key to the setting's TSOverridableConfigKey and
   *type to its ZDS_CONFIG_* type. Fails for a name the running traffic_server
   cannot override, or a type the engine does not know. */
int zds_ts_config_find(const char *name, size_t len, int *key, int *type);
/* TSHttpTxnConfigIntSet, TSHttpTxnConfigFloatSet and TSHttpTxnConfigStringSet.
   Core may keep value's pointer for the transaction's lifetime. */
int zds_ts_config_set_int(void *txn, int key, int64_t value);
int zds_ts_config_set_float(void *txn, int key, float value);
int zds_ts_config_set_string(void *txn, int key, const char *value, size_t len);

/*
  Remap plugins the rules call, through ATS's PluginFactory as header_rewrite's
  run-plugin does. A plugin handle is a RemapPluginInst.
*/

/* Loads the remap plugin at path (searched for like a remap.config plugin) and
   creates an instance with argv, whose first two entries are the rule's from and
   to URLs. Returns NULL and writes a NUL-terminated reason into errbuf on failure. */
void *zds_ts_plugin_load(const char *path, int argc, const char *const *argv, char *errbuf, size_t errbuf_size);
/* Returned by zds_ts_plugin_do_remap when the plugin threw; outside TSRemapStatus. */
#define ZDS_PLUGIN_THREW 0x7fff
/* Runs the plugin's TSRemapDoRemap for txn with rri, a TSRemapRequestInfo *. Returns
   its raw TSRemapStatus and sets *redirect if it redirected, which, as in core, only
   counts when it also reported a remap. Returns ZDS_PLUGIN_THREW if it threw. */
int zds_ts_plugin_do_remap(void *plugin, void *txn, void *rri, int *redirect);
/* Runs the plugin's TSRemapOSResponse, if it has one. */
void zds_ts_plugin_os_response(void *plugin, void *txn, int os_response_type);
/* Calls the plugin's TSRemapDeleteInstance and deletes the instance. For its DSO's
   last instance this also calls TSRemapDone and unloads the DSO, so a later load
   runs TSRemapInit again. */
void zds_ts_plugin_done(void *plugin);

/* The text fields of a geolocation database's entry, numbered as the
   engine's plan.GeoText. */
#define ZDS_GEO_COUNTRY   0
#define ZDS_GEO_CONTINENT 1
#define ZDS_GEO_ASN_NAME  2
/* Opens the MaxMind database at path, mapped into memory, for the lookups
   below. Returns NULL and writes a NUL-terminated reason into errbuf when it
   can't, or when this build has no libmaxminddb. */
void *zds_ts_geo_open(const char *path, char *errbuf, size_t errbuf_size);
/* Closes a database zds_ts_geo_open opened. */
void zds_ts_geo_close(void *db);
/* Sets *text and *len to a ZDS_GEO_* field of db's entry for the client's
   address, from the same source as zds_ts_addr's: the country's or the
   continent's code, or the autonomous system's organization. The text is
   the database's own, valid while it is open. Each field is tried as
   MaxMind lays it out (country.iso_code) and then as flat databases do
   (country_code). Returns nonzero when there is none: no address, no
   entry, or an entry without the field as text. */
int zds_ts_geo_text(void *txn, void *db, int field, const char **text, size_t *len);
/* Sets *value to the autonomous system number in db's entry for the client's
   address. Returns nonzero when there is none. */
int zds_ts_geo_asn(void *txn, void *db, uint64_t *value);

/* Implemented in Zig, called by the C++ glue. */

/* Creates an engine instance for one remap rule from the text of its rules file.
   argv follows TSRemapNewInstance: argv[0] and argv[1] are the rule's from and to
   URLs. rules_path names the file in messages; rules need not be NUL terminated.
   On failure returns nonzero and writes a NUL-terminated reason into errbuf. */
int zds_engine_new_instance(int argc, const char *const *argv, const char *rules_path, const char *rules, size_t rules_len,
                            void **instance, char *errbuf, size_t errbuf_size);

/* Loads the text of a rules file named in plugin.config and adds its hooks to
   every transaction. Its instance lives until the process ends. On failure
   returns nonzero, having added no hook, and writes a NUL-terminated reason
   into errbuf. */
int zds_engine_load_global(const char *rules_path, const char *rules, size_t rules_len, char *errbuf, size_t errbuf_size);

void zds_engine_delete_instance(void *instance);

/* Frees what the engine keeps per thread for matching patterns. Called from
   TSRemapDone, when no instance of this copy of the plugin remains. */
void zds_engine_done(void);

/* Runs the engine for one transaction. txn and rri are TSHttpTxn and
   TSRemapRequestInfo *, passed back unchanged to zds_ts_* calls. Returns a
   TSRemapStatus value. */
int zds_engine_do_remap(void *instance, void *txn, void *rri);

/* Core calls this instance's TSRemapOSResponse when it is the first plugin of its
   remap rule; the engine forwards it to the plugins it called for txn. */
void zds_engine_os_response(void *instance, void *txn, int os_response_type);

/* Runs the rules for hook, one of the ZDS_HOOK_* values, on txn. Returns a
   ZDS_RUN_* value: ZDS_RUN_ERROR if they failed closed or, in
   ZDS_HOOK_READ_REQUEST, answered the request, and ZDS_RUN_HELD if they
   started a fetch that resumes txn. */
int zds_engine_run_hook(void *instance, void *txn, int hook);

#ifdef __cplusplus
}
#endif
