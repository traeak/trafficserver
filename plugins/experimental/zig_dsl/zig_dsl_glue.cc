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

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <climits>
#include <cstdio>
#include <cinttypes>
#include <cstring>
#include <fstream>
#include <memory>
#include <mutex>
#include <new>
#include <random>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#if defined(ZIG_DSL_HAS_MAXMINDDB)
#include <maxminddb.h>
#endif

#include "ts/ts.h"
#include "ts/remap.h"

#include "proxy/Plugin.h"
#include "proxy/http/remap/PluginFactory.h"
#include "records/RecCore.h"
#include "tscore/ink_cap.h"
#include "tscore/ink_config.h"
#include "tscore/ink_platform.h"

#include "zig_dsl_abi.h"

namespace
{
DbgCtl dbg_ctl{"zig_dsl"};

// A factory that can release one instance. PluginFactory itself only calls done()
// on its instances and deletes them in its destructor, so an instance released early
// would keep its DSO loaded: a later load would reuse that DSO without running
// TSRemapInit again, after TSRemapDone already ran.
class InstanceFactory : public PluginFactory
{
public:
  // Guards the instance list. Core frees an old remap table on a task thread,
  // which releases its instances, while a reload may be creating new ones. It
  // is recursive because a called plugin may load zig_dsl again on the same
  // thread, and a failed nested load releases what it loaded.
  std::recursive_mutex mutex;

  // Ends inst and deletes it, dropping its reference to its DSO.
  void
  release(RemapPluginInst *inst)
  {
    std::lock_guard lock{mutex};

    _instList.erase(inst);
    try {
      inst->done();
    } catch (const std::exception &e) {
      TSError("[zig_dsl] a called plugin threw while releasing its instance: %s", e.what());
    } catch (...) {
      TSError("[zig_dsl] a called plugin threw while releasing its instance");
    }
    delete inst;
  }
};

// One factory per loaded copy of this DSO, as header_rewrite does. It loads each
// called plugin from a runtime copy and sets the plugin's thread context around its
// calls. Its destructor runs when core unloads this copy of zig_dsl.so after an
// upgrade, deleting instances not released by then.
std::once_flag  plugin_factory_once;
InstanceFactory plugin_factory;

// Transaction user arg indices behind ZDS_TXN_SLOT_OWNER and ZDS_TXN_SLOT_CALLED.
// Reserving by name returns the same index for every loaded copy of this DSO.
int txn_slot_index[2] = {-1, -1};

// Transaction user arg index of a transaction's TxnStates, reserved by name as
// the slots above are.
int txn_states_index = -1;

// Transaction user arg index of the client address source ats.setPluginCntl
// chose, as a plan.IpSource value; unset (0) is the connection's.
int txn_ip_source_index = -1;

constexpr int IP_SOURCE_PEER   = 0;
constexpr int IP_SOURCE_PROXY  = 1;
constexpr int IP_SOURCE_PLUGIN = 2;

// Session user arg index of the client session's word of session fields;
// -1 until rules that declare one load. Rules load on a config thread while
// event threads read it.
std::atomic<int> ssn_word_index{-1};

// Orders zig_dsl's reads and updates of a session's word: HTTP/2 streams
// of one connection can run on different threads.
std::mutex ssn_word_mutex;

// The word lives in the arg's pointer itself, as header_rewrite's does.
static_assert(sizeof(void *) >= sizeof(uint64_t));

// The states a transaction's rules set, as name and value. Rules declare at
// most a few, so a list searched in order beats a map.
using TxnStates = std::vector<std::pair<std::string, std::string>>;

// Deletes the transaction's states when it closes. One per loaded copy of
// this DSO; core keeps a copy loaded while a transaction that used it is open.
TSCont txn_states_close = nullptr;

int
close_txn_states(TSCont, TSEvent, void *edata)
{
  auto txn = static_cast<TSHttpTxn>(edata);

  delete static_cast<TxnStates *>(TSUserArgGet(txn, txn_states_index));
  TSUserArgSet(txn, txn_states_index, nullptr);
  TSHttpTxnReenable(txn, TS_EVENT_HTTP_CONTINUE);
  return 0;
}

TxnStates::iterator
find_state(TxnStates &states, std::string_view name)
{
  return std::find_if(states.begin(), states.end(), [name](auto const &state) { return state.first == name; });
}

InstanceFactory &
get_plugin_factory()
{
  std::call_once(plugin_factory_once,
                 [] { plugin_factory.setRuntimeDir(RecConfigReadRuntimeDir()).addSearchDir(RecConfigReadPluginDir()); });
  return plugin_factory;
}

TSReturnCode
set_error(char *errbuf, int errbuf_size, const char *msg)
{
  if (errbuf != nullptr && 0 < errbuf_size) {
    snprintf(errbuf, errbuf_size, "%s", msg);
  }
  return TS_ERROR;
}

TSMBuffer
buf(void *p)
{
  return static_cast<TSMBuffer>(p);
}

TSMLoc
loc(void *p)
{
  return static_cast<TSMLoc>(p);
}

int
status_of(TSReturnCode rc)
{
  return rc == TS_SUCCESS ? 0 : 1;
}

// ATS takes int lengths; anything that does not fit is refused rather than truncated.
bool
to_int(size_t len, int &out)
{
  if (static_cast<size_t>(INT_MAX) < len) {
    return false;
  }
  out = static_cast<int>(len);
  return true;
}

// ATS may return NULL for an empty string, and the engine treats NULL as failure.
const char *
string_result(const char *str, int len, size_t *out_len)
{
  if (len <= 0) {
    *out_len = 0;
    return "";
  }
  *out_len = static_cast<size_t>(len);
  return str;
}
} // namespace

void
zds_ts_debug(const char *msg, size_t len)
{
  Dbg(dbg_ctl, "%.*s", static_cast<int>(len), msg);
}

void
zds_ts_warning(const char *msg, size_t len)
{
  TSWarning("%.*s", static_cast<int>(len), msg);
}

int
zds_ts_hdr_get(void *txn, int target, void **bufp, void **hdr)
{
  TSMBuffer    b = nullptr;
  TSMLoc       h = TS_NULL_MLOC;
  TSHttpTxn    t = static_cast<TSHttpTxn>(txn);
  TSReturnCode rc;

  switch (target) {
  case ZDS_TARGET_CLIENT_REQUEST:
    rc = TSHttpTxnClientReqGet(t, &b, &h);
    break;
  case ZDS_TARGET_SERVER_REQUEST:
    rc = TSHttpTxnServerReqGet(t, &b, &h);
    break;
  case ZDS_TARGET_SERVER_RESPONSE:
    rc = TSHttpTxnServerRespGet(t, &b, &h);
    break;
  case ZDS_TARGET_CLIENT_RESPONSE:
    rc = TSHttpTxnClientRespGet(t, &b, &h);
    break;
  default:
    return 1;
  }
  if (rc != TS_SUCCESS) {
    return 1;
  }
  *bufp = b;
  *hdr  = h;
  return 0;
}

void
zds_ts_handle_release(void *bufp, void *parent, void *field)
{
  TSHandleMLocRelease(buf(bufp), parent == nullptr ? TS_NULL_MLOC : loc(parent), loc(field));
}

void *
zds_ts_field_find(void *bufp, void *hdr, const char *name, size_t len)
{
  int n = 0;

  if (!to_int(len, n)) {
    return nullptr;
  }
  return TSMimeHdrFieldFind(buf(bufp), loc(hdr), name, n);
}

void *
zds_ts_field_next_dup(void *bufp, void *hdr, void *field)
{
  return TSMimeHdrFieldNextDup(buf(bufp), loc(hdr), loc(field));
}

const char *
zds_ts_field_value(void *bufp, void *hdr, void *field, size_t *len)
{
  int         n   = 0;
  const char *str = TSMimeHdrFieldValueStringGet(buf(bufp), loc(hdr), loc(field), -1, &n);

  return string_result(str, n, len);
}

size_t
zds_ts_field_values_count(void *bufp, void *hdr, void *field)
{
  int const count = TSMimeHdrFieldValuesCount(buf(bufp), loc(hdr), loc(field));

  return count < 0 ? 0 : static_cast<size_t>(count);
}

const char *
zds_ts_field_value_at(void *bufp, void *hdr, void *field, size_t index, size_t *len)
{
  int idx = 0;
  int n   = 0;

  if (!to_int(index, idx)) {
    return nullptr;
  }

  const char *str = TSMimeHdrFieldValueStringGet(buf(bufp), loc(hdr), loc(field), idx, &n);

  return string_result(str, n, len);
}

int
zds_ts_field_create(void *bufp, void *hdr, const char *name, size_t len, void **field)
{
  int    n = 0;
  TSMLoc f = TS_NULL_MLOC;

  if (!to_int(len, n) || TSMimeHdrFieldCreateNamed(buf(bufp), loc(hdr), name, n, &f) != TS_SUCCESS) {
    return 1;
  }
  *field = f;
  return 0;
}

int
zds_ts_field_set_value(void *bufp, void *hdr, void *field, const char *value, size_t len)
{
  int n = 0;

  if (!to_int(len, n)) {
    return 1;
  }
  return status_of(TSMimeHdrFieldValueStringSet(buf(bufp), loc(hdr), loc(field), -1, value, n));
}

int
zds_ts_field_append(void *bufp, void *hdr, void *field)
{
  return status_of(TSMimeHdrFieldAppend(buf(bufp), loc(hdr), loc(field)));
}

int
zds_ts_field_destroy(void *bufp, void *hdr, void *field)
{
  return status_of(TSMimeHdrFieldDestroy(buf(bufp), loc(hdr), loc(field)));
}

int
zds_ts_url_get(void *bufp, void *hdr, void **url)
{
  TSMLoc u = TS_NULL_MLOC;

  if (TSHttpHdrUrlGet(buf(bufp), loc(hdr), &u) != TS_SUCCESS) {
    return 1;
  }
  *url = u;
  return 0;
}

const char *
zds_ts_url_host(void *bufp, void *url, size_t *len)
{
  int         n   = 0;
  const char *str = TSUrlHostGet(buf(bufp), loc(url), &n);

  return string_result(str, n, len);
}

const char *
zds_ts_url_path(void *bufp, void *url, size_t *len)
{
  int         n   = 0;
  const char *str = TSUrlPathGet(buf(bufp), loc(url), &n);

  return string_result(str, n, len);
}

const char *
zds_ts_url_query(void *bufp, void *url, size_t *len)
{
  int         n   = 0;
  const char *str = TSUrlHttpQueryGet(buf(bufp), loc(url), &n);

  return string_result(str, n, len);
}

const char *
zds_ts_url_scheme(void *bufp, void *url, size_t *len)
{
  int         n   = 0;
  const char *str = TSUrlSchemeGet(buf(bufp), loc(url), &n);

  return string_result(str, n, len);
}

int
zds_ts_url_port(void *bufp, void *url)
{
  return TSUrlPortGet(buf(bufp), loc(url));
}

int
zds_ts_url_set(void *bufp, void *url, int part, const char *value, size_t len)
{
  TSReturnCode (*set)(TSMBuffer, TSMLoc, const char *, int);

  switch (part) {
  case ZDS_URL_HOST:
    set = TSUrlHostSet;
    break;
  case ZDS_URL_PATH:
    set = TSUrlPathSet;
    break;
  case ZDS_URL_QUERY:
    set = TSUrlHttpQuerySet;
    break;
  case ZDS_URL_SCHEME:
    set = TSUrlSchemeSet;
    break;
  default:
    return 1;
  }
  if (INT_MAX < len) {
    return 1;
  }
  return set(buf(bufp), loc(url), value, static_cast<int>(len)) == TS_SUCCESS ? 0 : 1;
}

namespace
{
// The client's address, from the source zds_ts_txn_ip_source_set chose for
// t; null when it has none.
const sockaddr *
client_sockaddr(TSHttpTxn t)
{
  auto const      source = reinterpret_cast<intptr_t>(TSUserArgGet(t, txn_ip_source_index));
  const sockaddr *sa     = nullptr;

  switch (source) {
  case IP_SOURCE_PROXY: {
    int len = 0;
    if (TSVConnPPInfoGet(TSHttpSsnClientVConnGet(TSHttpTxnSsnGet(t)), TS_PP_INFO_SRC_ADDR, reinterpret_cast<const char **>(&sa),
                         &len) != TS_SUCCESS) {
      sa = nullptr;
    }
    break;
  }
  case IP_SOURCE_PLUGIN:
    if (TSHttpTxnVerifiedAddrGet(t, &sa) != TS_SUCCESS) {
      sa = nullptr;
    }
    break;
  default:
    sa = TSHttpTxnClientAddrGet(t);
    break;
  }
  return sa;
}

// t's address which, one of ZDS_ADDR_*; null when it has none.
const sockaddr *
txn_sockaddr(TSHttpTxn t, int which)
{
  switch (which) {
  case ZDS_ADDR_CLIENT:
    return client_sockaddr(t);
  case ZDS_ADDR_LOCAL:
    return TSHttpTxnIncomingAddrGet(t);
  case ZDS_ADDR_SERVER:
    // Core gives an address of family AF_UNSPEC until it picks the origin.
    return TSHttpTxnServerAddrGet(t);
  case ZDS_ADDR_OUTBOUND:
    return TSHttpTxnOutgoingAddrGet(t);
  default:
    return nullptr;
  }
}

// sa's port; false unless sa is an IPv4 or IPv6 address.
bool
sockaddr_port(const sockaddr *sa, uint64_t *port)
{
  if (sa == nullptr) {
    return false;
  }
  if (sa->sa_family == AF_INET) {
    *port = ntohs(reinterpret_cast<const sockaddr_in *>(sa)->sin_port);
    return true;
  }
  if (sa->sa_family == AF_INET6) {
    *port = ntohs(reinterpret_cast<const sockaddr_in6 *>(sa)->sin6_port);
    return true;
  }
  return false;
}

// Sets *value to a field of the client connection's TCP_INFO, numbered as
// ZDS_TXN_NUMBER_TCP_*; false when there is none: an internal request, a
// client not on TCP (getsockopt refuses its socket), or a system without
// TCP_INFO.
bool
tcp_info_field(TSHttpTxn t, int which, uint64_t *value)
{
#if defined(TCP_INFO) && defined(HAVE_STRUCT_TCP_INFO)
  int fd = -1;

  if (TSHttpTxnIsInternal(t) || TSHttpTxnClientFdGet(t, &fd) != TS_SUCCESS || fd < 0) {
    return false;
  }
  tcp_info  info{};
  socklen_t len = sizeof(info);

  if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len) != 0) {
    return false;
  }
  switch (which) {
  case ZDS_TXN_NUMBER_TCP_RTT:
    *value = info.tcpi_rtt;
    return true;
  case ZDS_TXN_NUMBER_TCP_RTO:
    *value = info.tcpi_rto;
    return true;
  case ZDS_TXN_NUMBER_TCP_SND_CWND:
    *value = info.tcpi_snd_cwnd;
    return true;
  case ZDS_TXN_NUMBER_TCP_RETRANS:
    // As header_rewrite's TCP-INFO: tcpi_total_retrans marks Linux's
    // layout, which also has tcpi_retrans; FreeBSD names it __tcpi_retrans.
#if defined(HAVE_STRUCT_TCP_INFO_TCPI_TOTAL_RETRANS)
    *value = info.tcpi_retrans;
    return true;
#elif defined(HAVE_STRUCT_TCP_INFO___TCPI_RETRANS)
    *value = info.__tcpi_retrans;
    return true;
#else
    return false;
#endif
  default:
    return false;
  }
#else
  (void)t;
  (void)which;
  (void)value;
  return false;
#endif
}

/// Text the glue builds and keeps for the thread until the next: a
/// certificate field or a whole URL, either too long for the engine's buffer.
thread_local std::string kept_text;

/// The url_part that is the whole URL rather than a part of it.
constexpr int WHOLE_URL = 5;

/// Sets *text and *len to part of url, numbered as zds_ts_txn_text's URL
/// parts are from a URL's scheme, or to all of it for WHOLE_URL: the port in
/// decimal, written into buf; the whole URL in kept_text. Returns nonzero
/// when buf is too short or core can't give the URL.
int
url_part(TSMBuffer bufp, TSMLoc url, int part, char *buf, size_t buf_len, const char **text, size_t *len)
{
  int         n   = 0;
  const char *str = nullptr;

  switch (part) {
  case WHOLE_URL: {
    char *whole = TSUrlStringGet(bufp, url, &n);
    if (whole == nullptr) {
      return 1;
    }
    kept_text.assign(whole, static_cast<size_t>(n));
    TSfree(whole);
    *text = kept_text.data();
    *len  = kept_text.size();
    return 0;
  }
  case 0:
    str = TSUrlSchemeGet(bufp, url, &n);
    break;
  case 1:
    str = TSUrlHostGet(bufp, url, &n);
    break;
  case 2: {
    auto const [end, ec] = std::to_chars(buf, buf + buf_len, TSUrlPortGet(bufp, url));
    if (ec != std::errc{}) {
      return 1;
    }
    *text = buf;
    *len  = static_cast<size_t>(end - buf);
    return 0;
  }
  case 3:
    str = TSUrlPathGet(bufp, url, &n);
    break;
  default:
    str = TSUrlHttpQueryGet(bufp, url, &n);
    break;
  }
  // Core gives no pointer for a part the URL lacks.
  *text = str == nullptr ? "" : str;
  *len  = str == nullptr ? 0 : static_cast<size_t>(n);
  return 0;
}

/// The TLS connection of the transaction's client, or null for one
/// without TLS or without a client connection, as an internal request.
SSL *
client_ssl(TSHttpTxn txnp)
{
  TSHttpSsn const ssn = TSHttpTxnSsnGet(txnp);
  if (ssn == nullptr) {
    return nullptr;
  }
  TSVConn const vc = TSHttpSsnClientVConnGet(ssn);
  if (vc == nullptr) {
    return nullptr;
  }
  return reinterpret_cast<SSL *>(TSVConnSslConnectionGet(vc));
}

/// Writes the subject alternative names of kind (GEN_DNS and the like)
/// into bio, joined by ';'. Returns how many it wrote.
int
write_sans(X509 *cert, int kind, BIO *bio)
{
  auto *names = static_cast<GENERAL_NAMES *>(X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr));
  int   count = 0;

  if (names == nullptr) {
    return 0;
  }
  for (int i = 0; i < sk_GENERAL_NAME_num(names); ++i) {
    GENERAL_NAME const *name = sk_GENERAL_NAME_value(names, i);
    if (name->type != kind) {
      continue;
    }
    std::array<char, INET6_ADDRSTRLEN> ip{};
    std::string_view                   value;
    if (kind == GEN_IPADD) {
      int const len = ASN1_STRING_length(name->d.iPAddress);
      // Four bytes or sixteen: any other length is no address.
      if (len != 4 && len != 16) {
        continue;
      }
      if (inet_ntop(len == 4 ? AF_INET : AF_INET6, ASN1_STRING_get0_data(name->d.iPAddress), ip.data(), ip.size()) == nullptr) {
        continue;
      }
      value = ip.data();
    } else {
      // rfc822Name, dNSName and uniformResourceIdentifier are all IA5Strings.
      ASN1_IA5STRING const *str = name->d.ia5;
      value = std::string_view(reinterpret_cast<const char *>(ASN1_STRING_get0_data(str)), ASN1_STRING_length(str));
    }
    if (count != 0) {
      BIO_write(bio, ";", 1);
    }
    BIO_write(bio, value.data(), static_cast<int>(value.size()));
    ++count;
  }
  GENERAL_NAMES_free(names);
  return count;
}

/// Writes cert's field (ZDS_CERT_*) into bio as header_rewrite's
/// CLIENT-CERT and SERVER-CERT give it. Returns false when the
/// certificate has none, as no subject alternative name of that kind.
bool
write_cert_field(X509 *cert, int field, BIO *bio)
{
  switch (field) {
  case ZDS_CERT_PEM:
    return PEM_write_bio_X509(bio, cert) == 1;
  case ZDS_CERT_SIGNATURE: {
    ASN1_BIT_STRING const *sig = nullptr;
    X509_get0_signature(&sig, nullptr, cert);
    if (sig == nullptr) {
      return false;
    }
    unsigned char const *bytes = ASN1_STRING_get0_data(sig);
    for (int i = 0; i < ASN1_STRING_length(sig); ++i) {
      BIO_printf(bio, "%02X", bytes[i]);
    }
    return true;
  }
  case ZDS_CERT_SUBJECT:
  case ZDS_CERT_ISSUER: {
    X509_NAME const *name = field == ZDS_CERT_SUBJECT ? X509_get_subject_name(cert) : X509_get_issuer_name(cert);
    return name != nullptr && 0 <= X509_NAME_print_ex(bio, name, 0, XN_FLAG_ONELINE);
  }
  case ZDS_CERT_SERIAL:
    return 0 <= i2a_ASN1_INTEGER(bio, X509_get0_serialNumber(cert));
  case ZDS_CERT_NOT_BEFORE:
  case ZDS_CERT_NOT_AFTER: {
    ASN1_TIME const *t = field == ZDS_CERT_NOT_BEFORE ? X509_get0_notBefore(cert) : X509_get0_notAfter(cert);
    return t != nullptr && ASN1_TIME_print(bio, t) == 1;
  }
  case ZDS_CERT_VERSION:
    BIO_printf(bio, "%ld", X509_get_version(cert));
    return true;
  case ZDS_CERT_SAN_DNS:
    return write_sans(cert, GEN_DNS, bio) != 0;
  case ZDS_CERT_SAN_IP:
    return write_sans(cert, GEN_IPADD, bio) != 0;
  case ZDS_CERT_SAN_EMAIL:
    return write_sans(cert, GEN_EMAIL, bio) != 0;
  case ZDS_CERT_SAN_URI:
    return write_sans(cert, GEN_URI, bio) != 0;
  default:
    return false;
  }
}

/// Sets *text and *len to a field of the client's certificate, or of
/// Traffic Server's own when local. Returns nonzero when there is none.
int
cert_field(TSHttpTxn txnp, bool local, int field, const char **text, size_t *len)
{
  SSL *const ssl = client_ssl(txnp);
  if (ssl == nullptr) {
    return 1;
  }
  // The peer's certificate is the caller's to free; the local one is the
  // connection's.
  std::unique_ptr<X509, decltype(&X509_free)> peer(nullptr, X509_free);
  X509                                       *cert = nullptr;
  if (local) {
    cert = SSL_get_certificate(ssl);
  } else {
#ifdef OPENSSL_IS_AT_LEAST_OPENSSL3
    peer.reset(SSL_get1_peer_certificate(ssl));
#else
    peer.reset(SSL_get_peer_certificate(ssl));
#endif
    cert = peer.get();
  }
  if (cert == nullptr) {
    return 1;
  }
  std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), BIO_free);
  if (bio == nullptr || !write_cert_field(cert, field, bio.get())) {
    return 1;
  }
  char      *data  = nullptr;
  long const count = BIO_get_mem_data(bio.get(), &data);
  kept_text.assign(data, static_cast<size_t>(count));
  if (field == ZDS_CERT_PEM) {
    // A PEM's lines, made one for a header, as header_rewrite does.
    std::replace(kept_text.begin(), kept_text.end(), '\n', ' ');
  }
  *text = kept_text.data();
  *len  = kept_text.size();
  return 0;
}
} // namespace

const char *
zds_ts_url_whole(void *bufp, void *url, size_t *len)
{
  const char *text = nullptr;

  return url_part(buf(bufp), loc(url), WHOLE_URL, nullptr, 0, &text, len) == 0 ? text : nullptr;
}

int
zds_ts_addr(void *txn, int which, unsigned char bytes[16], int *is_v4, char *text, size_t text_len)
{
  const sockaddr *sa = txn_sockaddr(static_cast<TSHttpTxn>(txn), which);

  if (sa == nullptr) {
    return 0;
  }
  std::memset(bytes, 0, 16);
  if (sa->sa_family == AF_INET) {
    std::memcpy(bytes, &reinterpret_cast<const sockaddr_in *>(sa)->sin_addr, 4);
    *is_v4 = 1;
  } else if (sa->sa_family == AF_INET6) {
    const in6_addr &a6 = reinterpret_cast<const sockaddr_in6 *>(sa)->sin6_addr;
    if (IN6_IS_ADDR_V4MAPPED(&a6)) {
      std::memcpy(bytes, a6.s6_addr + 12, 4);
      *is_v4 = 1;
    } else {
      std::memcpy(bytes, a6.s6_addr, 16);
      *is_v4 = 0;
    }
  } else {
    return 0;
  }
  return inet_ntop(*is_v4 ? AF_INET : AF_INET6, bytes, text, text_len) != nullptr ? 1 : 0;
}

int
zds_ts_stat_create(const char *name, size_t len)
{
  // Core takes a C string, and the rules file's text has no NUL after it.
  std::string const stat_name{name, len};
  int               id = -1;

  if (TSStatFindName(stat_name.c_str(), &id) != TS_SUCCESS) {
    id = TSStatCreate(stat_name.c_str(), TS_RECORDDATATYPE_INT, TS_STAT_NON_PERSISTENT, TS_STAT_SYNC_COUNT);
  }
  return TSStatIdIsValid(id) ? id : -1;
}

void
zds_ts_stat_increment(int id)
{
  TSStatIntIncrement(id, 1);
}

void *
zds_ts_strategy_find(const char *name)
{
  return TSRemapNextHopStrategyFind(name);
}

void
zds_ts_txn_strategy_set(void *txn, void *strategy)
{
  TSHttpTxnNextHopStrategySet(static_cast<TSHttpTxn>(txn), static_cast<TSStrategy>(strategy));
}

int
zds_ts_cache_url_set(void *txn, const char *key, size_t len)
{
  if (len > static_cast<size_t>(INT_MAX)) {
    return 1;
  }
  return TSCacheUrlSet(static_cast<TSHttpTxn>(txn), key, static_cast<int>(len)) == TS_SUCCESS ? 0 : 1;
}

int
zds_ts_parent_selection_url_set(void *txn, const char *url, size_t len)
{
  // A buffer of its own: in the request's, the URL would stay until the
  // transaction ends.
  TSMBuffer   scratch = TSMBufferCreate();
  TSMLoc      parsed  = TS_NULL_MLOC;
  const char *start   = url;
  bool is_set = TSUrlCreate(scratch, &parsed) == TS_SUCCESS && TSUrlParse(scratch, parsed, &start, url + len) == TS_PARSE_DONE &&
                TSHttpTxnParentSelectionUrlSet(static_cast<TSHttpTxn>(txn), scratch, parsed) == TS_SUCCESS;

  if (parsed != TS_NULL_MLOC) {
    TSHandleMLocRelease(scratch, TS_NULL_MLOC, parsed);
  }
  TSMBufferDestroy(scratch);
  return is_set ? 0 : 1;
}

int
zds_ts_cache_key(void *txn, char *buf, size_t cap, size_t *len)
{
  TSMBuffer bufp = TSMBufferCreate();
  TSMLoc    url  = TS_NULL_MLOC;
  int       rc   = -1;

  if (TSUrlCreate(bufp, &url) == TS_SUCCESS) {
    if (TSHttpTxnCacheLookupUrlGet(static_cast<TSHttpTxn>(txn), bufp, url) != TS_SUCCESS) {
      rc = 1;
    } else {
      int   n    = 0;
      char *text = TSUrlStringGet(bufp, url, &n);

      if (text != nullptr && n >= 0 && static_cast<size_t>(n) <= cap) {
        memcpy(buf, text, n);
        *len = n;
        rc   = 0;
      }
      TSfree(text);
    }
    TSHandleMLocRelease(bufp, TS_NULL_MLOC, url);
  }
  TSMBufferDestroy(bufp);
  return rc;
}

int
zds_ts_cache_status(void *txn)
{
  int status = -1;

  if (TSHttpTxnCacheLookupStatusGet(static_cast<TSHttpTxn>(txn), &status) != TS_SUCCESS) {
    return -1;
  }
  return status;
}

int
zds_ts_remap_redirect(void *txn, void *rri, int status, const char *location, size_t len)
{
  auto       *info   = static_cast<TSRemapRequestInfo *>(rri);
  const char *start  = location;
  TSMLoc      parsed = nullptr;
  TSMLoc      url    = TS_NULL_MLOC;

  // A called plugin may have replaced the request's URL object without
  // updating rri->requestUrl, which then names a freed object.
  if (TSHttpHdrUrlGet(info->requestBufp, info->requestHdrp, &url) != TS_SUCCESS) {
    return 1;
  }

  // TSUrlParse clears the URL first, so parsing into the request URL itself
  // would leave it empty on failure, and the rules may continue (fail open).
  // The scratch URL gets a buffer of its own: in the request's, it would
  // stay until the transaction ends, as plugins cannot free a URL.
  TSMBuffer scratch = TSMBufferCreate();
  bool ok = TSUrlCreate(scratch, &parsed) == TS_SUCCESS && TSUrlParse(scratch, parsed, &start, location + len) == TS_PARSE_DONE &&
            TSUrlCopy(info->requestBufp, url, scratch, parsed) == TS_SUCCESS;

  if (parsed != nullptr) {
    TSHandleMLocRelease(scratch, TS_NULL_MLOC, parsed);
  }
  TSMBufferDestroy(scratch);
  TSHandleMLocRelease(info->requestBufp, info->requestHdrp, url);
  if (!ok) {
    return 1;
  }
  TSHttpTxnStatusSet(static_cast<TSHttpTxn>(txn), static_cast<TSHttpStatus>(status), "zig_dsl");
  info->redirect = 1;
  return 0;
}

int
zds_ts_txn_body_set(void *txn, int status, const char *body, size_t len, const char *content_type, size_t type_len)
{
  auto  t         = static_cast<TSHttpTxn>(txn);
  char *msg       = nullptr;
  char *mime_type = nullptr;

  // Core frees both with ats_free, so they must be its own allocations. The
  // body may hold NULs; the type is read as a C string.
  if (0 < len) {
    msg = static_cast<char *>(TSmalloc(len));
    std::memcpy(msg, body, len);
    mime_type = TSstrndup(content_type, type_len);
  }
  if (status != 0) {
    TSHttpTxnStatusSet(t, static_cast<TSHttpStatus>(status), "zig_dsl");
  }
  TSHttpTxnErrorBodySet(t, msg, len, mime_type);
  return 0;
}

namespace
{
// A setBodyFrom fetch: the request core sends itself, what has come back,
// and what answering with it needs.
struct BodyFetch {
  std::string url;
  std::string host;         ///< The Host field: the URL's host, and its port if it has one.
  std::string content_type; ///< From the rules; empty keeps the fetched response's.
  std::string fetched_type; ///< The fetched response's Content-Type.
  std::string body;
  int64_t     max_size = 0; ///< The largest body core sends in a response it makes.
  TSHttpTxn   txn      = nullptr;
};

// Whether the fetched response's head allows its body: a 200 whose length,
// if it says one, is within the limit.
bool
fetch_head_usable(BodyFetch &fetch, TSFetchSM sm)
{
  TSMBuffer  buf = TSFetchRespHdrMBufGet(sm);
  TSMLoc     hdr = TSFetchRespHdrMLocGet(sm);
  bool const ok  = TSHttpHdrStatusGet(buf, hdr) == TS_HTTP_STATUS_OK;

  if (!ok) {
    Dbg(dbg_ctl, "setBodyFrom: the fetch answered %d, not 200; keeping the origin's response", TSHttpHdrStatusGet(buf, hdr));
    return false;
  }
  if (TSMLoc field = TSMimeHdrFieldFind(buf, hdr, TS_MIME_FIELD_CONTENT_LENGTH, TS_MIME_LEN_CONTENT_LENGTH);
      field != TS_NULL_MLOC) {
    int64_t const length = TSMimeHdrFieldValueInt64Get(buf, hdr, field, -1);

    TSHandleMLocRelease(buf, hdr, field);
    if (fetch.max_size < length) {
      Dbg(dbg_ctl,
          "setBodyFrom: the fetched body is %" PRId64 " bytes, over the %" PRId64 " core sends; keeping the origin's response",
          length, fetch.max_size);
      return false;
    }
  }
  if (TSMLoc field = TSMimeHdrFieldFind(buf, hdr, TS_MIME_FIELD_CONTENT_TYPE, TS_MIME_LEN_CONTENT_TYPE); field != TS_NULL_MLOC) {
    int         len   = 0;
    const char *value = TSMimeHdrFieldValueStringGet(buf, hdr, field, -1, &len);

    if (value != nullptr) {
      fetch.fetched_type.assign(value, len);
    }
    TSHandleMLocRelease(buf, hdr, field);
  }
  return true;
}

// Takes the body that has arrived, dechunked. False once it is over the
// limit, which a chunked body or a wrong Content-Length only shows here.
bool
read_fetch_body(BodyFetch &fetch, TSFetchSM sm)
{
  char buf[4096];

  for (;;) {
    auto const n = TSFetchReadData(sm, buf, sizeof(buf));

    if (n <= 0) {
      return true;
    }
    if (fetch.max_size - static_cast<int64_t>(fetch.body.size()) < n) {
      Dbg(dbg_ctl, "setBodyFrom: the fetched body is over the %" PRId64 " bytes core sends; keeping the origin's response",
          fetch.max_size);
      return false;
    }
    fetch.body.append(buf, n);
  }
}

// Gives the transaction the fetched body, to send in place of the origin's
// response, with the origin's status if it is an error and otherwise 500,
// since the body now stands for one.
void
set_fetched_body(BodyFetch const &fetch)
{
  TSMBuffer resp_buf;
  TSMLoc    resp;
  int       status = TS_HTTP_STATUS_INTERNAL_SERVER_ERROR;

  if (TSHttpTxnServerRespGet(fetch.txn, &resp_buf, &resp) == TS_SUCCESS) {
    if (int const origin = TSHttpHdrStatusGet(resp_buf, resp); 400 <= origin && origin <= 599) {
      status = origin;
    }
    TSHandleMLocRelease(resp_buf, TS_NULL_MLOC, resp);
  }
  // Core frees the body and type with ats_free.
  auto const &type         = fetch.content_type.empty() ? fetch.fetched_type : fetch.content_type;
  char       *content_type = type.empty() ? nullptr : TSstrndup(type.data(), type.size());
  char       *body         = static_cast<char *>(TSmalloc(fetch.body.size()));

  std::memcpy(body, fetch.body.data(), fetch.body.size());
  TSHttpTxnStatusSet(fetch.txn, static_cast<TSHttpStatus>(status), "zig_dsl");
  TSHttpTxnErrorBodySet(fetch.txn, body, fetch.body.size(), content_type);
}

int
body_fetch_event(TSCont cont, TSEvent event, void *edata)
{
  std::unique_ptr<BodyFetch> fetch{static_cast<BodyFetch *>(TSContDataGet(cont))};
  auto const                 sm          = static_cast<TSFetchSM>(edata);
  bool                       is_complete = false;

  switch (static_cast<int>(event)) {
  case TS_FETCH_EVENT_EXT_HEAD_DONE:
    if (fetch_head_usable(*fetch, sm)) {
      fetch.release();
      return 0;
    }
    break;
  case TS_FETCH_EVENT_EXT_BODY_READY:
    if (read_fetch_body(*fetch, sm)) {
      fetch.release();
      return 0;
    }
    break;
  case TS_FETCH_EVENT_EXT_BODY_DONE:
    is_complete = read_fetch_body(*fetch, sm) && !fetch->body.empty();
    break;
  default:
    // An error, a timeout, or the connection closing before the head.
    Dbg(dbg_ctl, "setBodyFrom: the fetch failed (event %d); keeping the origin's response", static_cast<int>(event));
    break;
  }
  // Both are freed once this returns, and neither calls again.
  TSFetchDestroy(sm);
  TSContDestroy(cont);
  if (is_complete) {
    set_fetched_body(*fetch);
  }
  // An error makes core send its error response, which carries the body.
  TSHttpTxnReenable(fetch->txn, is_complete ? TS_EVENT_HTTP_ERROR : TS_EVENT_HTTP_CONTINUE);
  return 0;
}
} // namespace

void *
zds_ts_body_fetch_create(const char *url, size_t url_len, const char *host, size_t host_len, int port, const char *content_type,
                         size_t type_len)
{
  auto *fetch = new (std::nothrow) BodyFetch;

  if (fetch == nullptr) {
    return nullptr;
  }
  try {
    fetch->url.assign(url, url_len);
    fetch->host.assign(host, host_len);
    if (port != 0) {
      fetch->host.append(":").append(std::to_string(port));
    }
    fetch->content_type.assign(content_type, type_len);
  } catch (...) {
    delete fetch;
    return nullptr;
  }
  return fetch;
}

void
zds_ts_body_fetch_free(void *fetch)
{
  delete static_cast<BodyFetch *>(fetch);
}

int
zds_ts_body_fetch_start(void *txn, void *fetch)
{
  std::unique_ptr<BodyFetch> f{static_cast<BodyFetch *>(fetch)};
  auto const                 t = static_cast<TSHttpTxn>(txn);

  if (TSHttpTxnIsInternal(t)) {
    Dbg(dbg_ctl, "setBodyFrom: not fetching for an internal request");
    return 1;
  }
  // Core sends an empty body in place of a larger one, so a larger page is
  // no use, and is not read past this.
  TSMgmtInt max_size = 0;

  if (TSMgmtIntGet("proxy.config.body_factory.response_max_size", &max_size) != TS_SUCCESS || max_size <= 0) {
    return 1;
  }
  TSCont cont = TSContCreate(body_fetch_event, TSMutexCreate());

  if (cont == nullptr) {
    return 1;
  }
  sockaddr_in addr{};

  addr.sin_family      = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

  f->max_size = max_size;
  f->txn      = t;
  TSFetchSM const sm =
    TSFetchCreate(cont, "GET", f->url.c_str(), "HTTP/1.1", reinterpret_cast<sockaddr const *>(&addr), TS_FETCH_FLAGS_DECHUNK);

  TSFetchHeaderAdd(sm, "Host", 4, f->host.data(), static_cast<int>(f->host.size()));
  TSContDataSet(cont, f.release());
  // The fetch may finish, and resume txn, before this returns.
  TSFetchLaunch(sm);
  return 0;
}

int
zds_ts_file_read(const char *path, char *buf, size_t cap, size_t *len)
{
  std::ifstream file(path, std::ios::binary);

  if (!file) {
    return 1;
  }
  // A short file sets failbit as well as eofbit; only badbit is an error.
  file.read(buf, static_cast<std::streamsize>(cap));
  *len = static_cast<size_t>(file.gcount());
  return file.bad() ? 1 : 0;
}

int64_t
zds_ts_body_max_size()
{
  TSMgmtInt max_size = 0;

  return TSMgmtIntGet("proxy.config.body_factory.response_max_size", &max_size) == TS_SUCCESS ? max_size : 0;
}

int
zds_ts_url_set_port(void *bufp, void *url, int port)
{
  return TSUrlPortSet(buf(bufp), loc(url), port) == TS_SUCCESS ? 0 : 1;
}

const char *
zds_ts_method(void *bufp, void *hdr, size_t *len)
{
  int         n   = 0;
  const char *str = TSHttpHdrMethodGet(buf(bufp), loc(hdr), &n);

  // A request always has a method, so NULL here means hdr is not a request.
  if (str == nullptr) {
    return nullptr;
  }
  return string_result(str, n, len);
}

int
zds_ts_status(void *bufp, void *hdr)
{
  return static_cast<int>(TSHttpHdrStatusGet(buf(bufp), loc(hdr)));
}

int
zds_ts_status_set(void *bufp, void *hdr, int status)
{
  auto const code = static_cast<TSHttpStatus>(status);

  if (TSHttpHdrStatusSet(buf(bufp), loc(hdr), code) != TS_SUCCESS) {
    return 1;
  }
  // As header_rewrite's set-status does; a status without a standard reason keeps the old one.
  if (const char *reason = TSHttpHdrReasonLookup(code); reason != nullptr) {
    return status_of(TSHttpHdrReasonSet(buf(bufp), loc(hdr), reason, static_cast<int>(std::strlen(reason))));
  }
  return 0;
}

int
zds_ts_reason_set(void *bufp, void *hdr, const char *reason, size_t len)
{
  if (len > static_cast<size_t>(INT_MAX)) {
    return 1;
  }
  return status_of(TSHttpHdrReasonSet(buf(bufp), loc(hdr), reason, static_cast<int>(len)));
}

void *
zds_ts_txn_slot_get(void *txn, int slot)
{
  return TSUserArgGet(txn, txn_slot_index[slot]);
}

void
zds_ts_txn_slot_set(void *txn, int slot, void *value)
{
  TSUserArgSet(txn, txn_slot_index[slot], value);
}

int
zds_ts_txn_number(void *txn, int which, uint64_t *value)
{
  auto const txnp = static_cast<TSHttpTxn>(txn);

  switch (which) {
  case ZDS_TXN_NUMBER_TXN_ID:
    *value = TSHttpTxnIdGet(txnp);
    return 0;
  case ZDS_TXN_NUMBER_SESSION_ID:
    if (TSHttpSsn ssn = TSHttpTxnSsnGet(txnp); ssn != nullptr) {
      *value = static_cast<uint64_t>(TSHttpSsnIdGet(ssn));
      return 0;
    }
    return 1;
  case ZDS_TXN_NUMBER_TXN_COUNT:
    if (TSHttpSsn ssn = TSHttpTxnSsnGet(txnp); ssn != nullptr) {
      *value = static_cast<uint64_t>(TSHttpSsnTransactionCount(ssn));
      return 0;
    }
    return 1;
  case ZDS_TXN_NUMBER_SERVER_TXN_COUNT:
    // Negative when the transaction has no connection to the origin.
    if (int const count = TSHttpTxnServerSsnTransactionCount(txnp); 0 <= count) {
      *value = static_cast<uint64_t>(count);
      return 0;
    }
    return 1;
  case ZDS_TXN_NUMBER_CLIENT_PORT:
    return sockaddr_port(client_sockaddr(txnp), value) ? 0 : 1;
  case ZDS_TXN_NUMBER_LOCAL_PORT:
    return sockaddr_port(TSHttpTxnIncomingAddrGet(txnp), value) ? 0 : 1;
  case ZDS_TXN_NUMBER_NEXT_HOP_PORT:
    // Negative until core picks the next hop.
    if (int const port = TSHttpTxnNextHopPortGet(txnp); 0 <= port) {
      *value = static_cast<uint64_t>(port);
      return 0;
    }
    return 1;
  case ZDS_TXN_NUMBER_INTERNAL:
    *value = TSHttpTxnIsInternal(txnp) != 0 ? 1 : 0;
    return 0;
  case ZDS_TXN_NUMBER_TCP_RTT:
  case ZDS_TXN_NUMBER_TCP_RTO:
  case ZDS_TXN_NUMBER_TCP_SND_CWND:
  case ZDS_TXN_NUMBER_TCP_RETRANS:
    return tcp_info_field(txnp, which, value) ? 0 : 1;
  default:
    return 1;
  }
}

int
zds_ts_txn_text(void *txn, void *rri, int which, char *buf, size_t buf_len, const char **text, size_t *len)
{
  auto const txnp = static_cast<TSHttpTxn>(txn);

  switch (which) {
  case ZDS_TXN_TEXT_PROTOCOL_STACK: {
    std::array<const char *, 10> tags{};
    int                          count = 0;
    size_t                       used  = 0;

    TSHttpTxnClientProtocolStackGet(txnp, static_cast<int>(tags.size()), tags.data(), &count);
    for (int i = 0; i < count; ++i) {
      size_t const tag_len = std::strlen(tags[i]);
      size_t const need    = tag_len + (i == 0 ? 0 : 1);
      if (buf_len - used < need) {
        return 1;
      }
      if (i != 0) {
        buf[used++] = ',';
      }
      std::memcpy(buf + used, tags[i], tag_len);
      used += tag_len;
    }
    if (count == 0) {
      return 1;
    }
    *text = buf;
    *len  = used;
    return 0;
  }
  case ZDS_TXN_TEXT_NEXT_HOP_HOST:
    if (const char *name = TSHttpTxnNextHopNameGet(txnp); name != nullptr) {
      *text = name;
      *len  = std::strlen(name);
      return 0;
    }
    return 1;
  case ZDS_TXN_TEXT_NEXT_HOP_STRATEGY:
    if (TSStrategy const strategy = TSHttpTxnNextHopStrategyGet(txnp); strategy != nullptr) {
      if (const char *name = TSNextHopStrategyNameGet(strategy); name != nullptr) {
        *text = name;
        *len  = std::strlen(name);
        return 0;
      }
    }
    return 1;
  default:
    break;
  }

  if (ZDS_TXN_TEXT_CLIENT_CERT <= which && which <= ZDS_TXN_TEXT_LOCAL_CERT + ZDS_CERT_SAN_URI) {
    bool const local = ZDS_TXN_TEXT_LOCAL_CERT <= which;
    return cert_field(txnp, local, which - (local ? ZDS_TXN_TEXT_LOCAL_CERT : ZDS_TXN_TEXT_CLIENT_CERT), text, len);
  }
  // The URL as the number of its first part, and the part of it to read.
  int first = 0;
  int part  = 0;
  switch (which) {
  case ZDS_TXN_TEXT_FROM_URL:
    first = ZDS_TXN_TEXT_FROM_SCHEME;
    part  = WHOLE_URL;
    break;
  case ZDS_TXN_TEXT_TO_URL:
    first = ZDS_TXN_TEXT_TO_SCHEME;
    part  = WHOLE_URL;
    break;
  case ZDS_TXN_TEXT_SERVER_URL:
    first = ZDS_TXN_TEXT_SERVER_SCHEME;
    part  = WHOLE_URL;
    break;
  case ZDS_TXN_TEXT_PRISTINE_URL:
    first = ZDS_TXN_TEXT_PRISTINE_SCHEME;
    part  = WHOLE_URL;
    break;
  default:
    if (ZDS_TXN_TEXT_PRISTINE_SCHEME <= which && which <= ZDS_TXN_TEXT_PRISTINE_SCHEME + 4) {
      first = ZDS_TXN_TEXT_PRISTINE_SCHEME;
      part  = which - first;
      break;
    }
    if (which < ZDS_TXN_TEXT_FROM_SCHEME || ZDS_TXN_TEXT_SERVER_SCHEME + 4 < which) {
      return 1;
    }
    first = which < ZDS_TXN_TEXT_TO_SCHEME     ? ZDS_TXN_TEXT_FROM_SCHEME :
            which < ZDS_TXN_TEXT_SERVER_SCHEME ? ZDS_TXN_TEXT_TO_SCHEME :
                                                 ZDS_TXN_TEXT_SERVER_SCHEME;
    part  = which - first;
    break;
  }
  if (first == ZDS_TXN_TEXT_SERVER_SCHEME) {
    TSMBuffer bufp = nullptr;
    TSMLoc    hdr  = TS_NULL_MLOC;
    TSMLoc    url  = TS_NULL_MLOC;

    // None until core builds the request, and none for a cache hit.
    if (TSHttpTxnServerReqGet(txnp, &bufp, &hdr) != TS_SUCCESS) {
      return 1;
    }
    int rc = 1;
    if (TSHttpHdrUrlGet(bufp, hdr, &url) == TS_SUCCESS) {
      // The text stays in bufp's heap once the handles go.
      rc = url_part(bufp, url, part, buf, buf_len, text, len);
      TSHandleMLocRelease(bufp, hdr, url);
    }
    TSHandleMLocRelease(bufp, TS_NULL_MLOC, hdr);
    return rc;
  }
  if (first == ZDS_TXN_TEXT_PRISTINE_SCHEME) {
    TSMBuffer bufp = nullptr;
    TSMLoc    url  = TS_NULL_MLOC;

    if (TSHttpTxnPristineUrlGet(txnp, &bufp, &url) != TS_SUCCESS) {
      return 1;
    }
    int const rc = url_part(bufp, url, part, buf, buf_len, text, len);
    TSHandleMLocRelease(bufp, TS_NULL_MLOC, url);
    return rc;
  }
  if (rri == nullptr) {
    return 1;
  }
  auto const   info = static_cast<TSRemapRequestInfo *>(rri);
  TSMLoc const url  = first == ZDS_TXN_TEXT_TO_SCHEME ? info->mapToUrl : info->mapFromUrl;

  if (url == nullptr) {
    return 1;
  }
  return url_part(info->requestBufp, url, part, buf, buf_len, text, len);
}

const char *
zds_ts_process_id(size_t *len)
{
  const char *id = TSUuidStringGet(TSProcessUuidGet());

  *len = id == nullptr ? 0 : std::strlen(id);
  return id == nullptr ? "" : id;
}

uint32_t
zds_ts_random(uint32_t n)
{
  // Rules draw on every event thread, so each has its own generator.
  thread_local std::mt19937 generator{std::random_device{}()};

  return std::uniform_int_distribution<uint32_t>{0, n - 1}(generator);
}

const char *
zds_ts_txn_state_get(void *txn, const char *name, size_t name_len, size_t *len)
{
  auto *states = static_cast<TxnStates *>(TSUserArgGet(txn, txn_states_index));

  if (states == nullptr) {
    return nullptr;
  }
  auto const it = find_state(*states, {name, name_len});
  if (it == states->end()) {
    return nullptr;
  }
  *len = it->second.size();
  return it->second.data();
}

int
zds_ts_txn_state_set(void *txn, const char *name, size_t name_len, const char *value, size_t len)
{
  auto const txnp   = static_cast<TSHttpTxn>(txn);
  auto      *states = static_cast<TxnStates *>(TSUserArgGet(txnp, txn_states_index));

  try {
    if (states == nullptr) {
      states = new TxnStates;
      TSUserArgSet(txnp, txn_states_index, states);
      TSHttpTxnHookAdd(txnp, TS_HTTP_TXN_CLOSE_HOOK, txn_states_close);
    }
    if (auto const it = find_state(*states, {name, name_len}); it != states->end()) {
      it->second.assign(value, len);
    } else {
      states->emplace_back(std::string{name, name_len}, std::string{value, len});
    }
  } catch (const std::bad_alloc &) {
    return 1;
  }
  return 0;
}

int
zds_ts_ssn_reserve()
{
  int index = -1;

  if (TSUserArgIndexReserve(TS_USER_ARGS_SSN, "zig_dsl.session", "the session fields zig_dsl rules set", &index) != TS_SUCCESS) {
    return 1;
  }
  ssn_word_index.store(index);
  return 0;
}

int
zds_ts_ssn_word_get(void *txn, uint64_t *word)
{
  auto const ssn   = TSHttpTxnSsnGet(static_cast<TSHttpTxn>(txn));
  int const  index = ssn_word_index.load();

  if (index < 0 || ssn == nullptr) {
    return 1;
  }
  std::lock_guard lock{ssn_word_mutex};
  *word = reinterpret_cast<uintptr_t>(TSUserArgGet(ssn, index));
  return 0;
}

int
zds_ts_ssn_word_set(void *txn, uint64_t mask, uint64_t bits)
{
  auto const ssn   = TSHttpTxnSsnGet(static_cast<TSHttpTxn>(txn));
  int const  index = ssn_word_index.load();

  if (index < 0 || ssn == nullptr) {
    return 1;
  }
  std::lock_guard lock{ssn_word_mutex};
  auto const      word = reinterpret_cast<uintptr_t>(TSUserArgGet(ssn, index));
  TSUserArgSet(ssn, index, reinterpret_cast<void *>(static_cast<uintptr_t>((word & ~mask) | bits)));
  return 0;
}

int
zds_ts_txn_client_dscp_set(void *txn, int dscp)
{
  return TSHttpTxnClientPacketDscpSet(static_cast<TSHttpTxn>(txn), dscp) == TS_SUCCESS ? 0 : 1;
}

int
zds_ts_txn_client_mark_set(void *txn, uint32_t mark)
{
  // The API takes an int but stores it as the uint32_t SO_MARK wants, so
  // the conversion keeps every bit.
  return TSHttpTxnClientPacketMarkSet(static_cast<TSHttpTxn>(txn), static_cast<int>(mark)) == TS_SUCCESS ? 0 : 1;
}

int
zds_ts_txn_client_congestion_set(void *txn, const char *name, size_t len)
{
  auto const t  = static_cast<TSHttpTxn>(txn);
  int        fd = -1;

  if (TSHttpTxnClientFdGet(t, &fd) != TS_SUCCESS || fd < 0) {
    return TSHttpTxnIsInternal(t) ? 0 : 1;
  }
  int       type     = 0;
  socklen_t type_len = sizeof(type);
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &type_len) != 0) {
    return 1;
  }
  if (type != SOCK_STREAM) {
    return 0;
  }
#ifdef TCP_CONGESTION
  if (setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, name, static_cast<socklen_t>(len)) != 0) {
    Dbg(dbg_ctl, "cannot set congestion control %.*s: %s", static_cast<int>(len), name, strerror(errno));
    return 1;
  }
  return 0;
#else
  return 1;
#endif
}

// plan.HttpCntl passes core's values through.
static_assert(TS_HTTP_CNTL_LOGGING_MODE == 0 && TS_HTTP_CNTL_INTERCEPT_RETRY_MODE == 1 && TS_HTTP_CNTL_RESPONSE_CACHEABLE == 2 &&
              TS_HTTP_CNTL_REQUEST_CACHEABLE == 3 && TS_HTTP_CNTL_SERVER_NO_STORE == 4 && TS_HTTP_CNTL_TXN_DEBUG == 5 &&
              TS_HTTP_CNTL_SKIP_REMAPPING == 6);

int
zds_ts_txn_effective_addr_set(void *txn, const unsigned char bytes[16], int is_v4)
{
  sockaddr_storage storage{};

  if (is_v4) {
    auto *sin       = reinterpret_cast<sockaddr_in *>(&storage);
    sin->sin_family = AF_INET;
    std::memcpy(&sin->sin_addr, bytes, 4);
  } else {
    auto *sin6        = reinterpret_cast<sockaddr_in6 *>(&storage);
    sin6->sin6_family = AF_INET6;
    std::memcpy(&sin6->sin6_addr, bytes, 16);
  }
  auto const t = static_cast<TSHttpTxn>(txn);
  if (TSHttpTxnVerifiedAddrSet(t, reinterpret_cast<const sockaddr *>(&storage)) != TS_SUCCESS) {
    return 1;
  }
  return zds_ts_txn_ip_source_set(txn, IP_SOURCE_PLUGIN);
}

int
zds_ts_txn_ip_source_set(void *txn, int source)
{
  if (source != IP_SOURCE_PEER && source != IP_SOURCE_PROXY && source != IP_SOURCE_PLUGIN) {
    return 1;
  }
  TSUserArgSet(static_cast<TSHttpTxn>(txn), txn_ip_source_index, reinterpret_cast<void *>(static_cast<intptr_t>(source)));
  return 0;
}

int
zds_ts_txn_origin_timeout_set(void *txn, int kind, uint32_t ms)
{
  if (ms > static_cast<uint32_t>(INT_MAX)) {
    return 1;
  }
  auto const t       = static_cast<TSHttpTxn>(txn);
  auto const timeout = static_cast<int>(ms);

  switch (kind) {
  case 0:
    TSHttpTxnActiveTimeoutSet(t, timeout);
    return 0;
  case 1:
    TSHttpTxnNoActivityTimeoutSet(t, timeout);
    return 0;
  case 2:
    TSHttpTxnConnectTimeoutSet(t, timeout);
    return 0;
  case 3:
    TSHttpTxnDNSTimeoutSet(t, timeout);
    return 0;
  default:
    return 1;
  }
}

int
zds_ts_txn_cntl_set(void *txn, int cntl, int on)
{
  return TSHttpTxnCntlSet(static_cast<TSHttpTxn>(txn), static_cast<TSHttpCntlType>(cntl), on != 0) == TS_SUCCESS ? 0 : 1;
}

int
zds_ts_txn_cntl_get(void *txn, int cntl)
{
  return TSHttpTxnCntlGet(static_cast<TSHttpTxn>(txn), static_cast<TSHttpCntlType>(cntl)) ? 1 : 0;
}

int
zds_ts_txn_debug_set(void *txn)
{
  return TSHttpTxnCntlSet(static_cast<TSHttpTxn>(txn), TS_HTTP_CNTL_TXN_DEBUG, true) == TS_SUCCESS ? 0 : 1;
}

void
zds_ts_txn_state_clear(void *txn, const char *name, size_t name_len)
{
  auto *states = static_cast<TxnStates *>(TSUserArgGet(txn, txn_states_index));

  if (states == nullptr) {
    return;
  }
  if (auto const it = find_state(*states, {name, name_len}); it != states->end()) {
    states->erase(it);
  }
}

void
zds_ts_txn_fail(void *txn)
{
  TSHttpTxnStatusSet(static_cast<TSHttpTxn>(txn), TS_HTTP_STATUS_INTERNAL_SERVER_ERROR, "zig_dsl");
}

namespace
{
int
hook_handler(TSCont cont, TSEvent event, void *edata)
{
  auto txn = static_cast<TSHttpTxn>(edata);
  int  hook;

  switch (event) {
  case TS_EVENT_HTTP_READ_REQUEST_HDR:
    hook = ZDS_HOOK_READ_REQUEST;
    break;
  case TS_EVENT_HTTP_POST_REMAP:
    hook = ZDS_HOOK_POST_REMAP;
    break;
  case TS_EVENT_HTTP_SEND_REQUEST_HDR:
    hook = ZDS_HOOK_SEND_REQUEST;
    break;
  case TS_EVENT_HTTP_READ_RESPONSE_HDR:
    hook = ZDS_HOOK_READ_RESPONSE;
    break;
  case TS_EVENT_HTTP_SEND_RESPONSE_HDR:
    hook = ZDS_HOOK_SEND_RESPONSE;
    break;
  default:
    TSHttpTxnReenable(txn, TS_EVENT_HTTP_CONTINUE);
    return 0;
  }
  switch (zds_engine_run_hook(TSContDataGet(cont), txn, hook)) {
  case ZDS_RUN_HELD:
    break;
  case ZDS_RUN_ERROR:
    // An error makes core replace the response with an error page, using the
    // status the rules set, at every hook including send-response.
    TSHttpTxnReenable(txn, TS_EVENT_HTTP_ERROR);
    break;
  default:
    TSHttpTxnReenable(txn, TS_EVENT_HTTP_CONTINUE);
    break;
  }
  return 0;
}
} // namespace

void *
zds_ts_cont_create(void *instance)
{
  TSCont cont = TSContCreate(hook_handler, nullptr);

  if (cont != nullptr) {
    TSContDataSet(cont, instance);
  }
  return cont;
}

void
zds_ts_cont_destroy(void *cont)
{
  TSContDestroy(static_cast<TSCont>(cont));
}

namespace
{
// Core's id for one of the ZDS_HOOK_* values, or TS_HTTP_LAST_HOOK for any
// other.
TSHttpHookID
hook_id(int hook)
{
  switch (hook) {
  case ZDS_HOOK_READ_REQUEST:
    return TS_HTTP_READ_REQUEST_HDR_HOOK;
  case ZDS_HOOK_POST_REMAP:
    return TS_HTTP_POST_REMAP_HOOK;
  case ZDS_HOOK_SEND_REQUEST:
    return TS_HTTP_SEND_REQUEST_HDR_HOOK;
  case ZDS_HOOK_READ_RESPONSE:
    return TS_HTTP_READ_RESPONSE_HDR_HOOK;
  case ZDS_HOOK_SEND_RESPONSE:
    return TS_HTTP_SEND_RESPONSE_HDR_HOOK;
  default:
    return TS_HTTP_LAST_HOOK;
  }
}
} // namespace

void
zds_ts_txn_hook_add(void *txn, void *cont, int hook)
{
  if (TSHttpHookID const id = hook_id(hook); id != TS_HTTP_LAST_HOOK) {
    TSHttpTxnHookAdd(static_cast<TSHttpTxn>(txn), id, static_cast<TSCont>(cont));
  }
}

void
zds_ts_global_hook_add(void *cont, int hook)
{
  if (TSHttpHookID const id = hook_id(hook); id != TS_HTTP_LAST_HOOK) {
    TSHttpHookAdd(id, static_cast<TSCont>(cont));
  }
}

int
zds_ts_config_find(const char *name, size_t len, int *key, int *type)
{
  TSOverridableConfigKey conf;
  TSRecordDataType       data_type;

  if (INT_MAX < len || TSHttpTxnConfigFind(name, static_cast<int>(len), &conf, &data_type) != TS_SUCCESS) {
    return 1;
  }
  switch (data_type) {
  case TS_RECORDDATATYPE_INT:
    *type = ZDS_CONFIG_INT;
    break;
  case TS_RECORDDATATYPE_FLOAT:
    *type = ZDS_CONFIG_FLOAT;
    break;
  case TS_RECORDDATATYPE_STRING:
    *type = ZDS_CONFIG_STRING;
    break;
  default:
    return 1;
  }
  *key = conf;
  return 0;
}

int
zds_ts_config_set_int(void *txn, int key, int64_t value)
{
  return TSHttpTxnConfigIntSet(static_cast<TSHttpTxn>(txn), static_cast<TSOverridableConfigKey>(key), value) == TS_SUCCESS ? 0 : 1;
}

int
zds_ts_config_set_float(void *txn, int key, float value)
{
  return TSHttpTxnConfigFloatSet(static_cast<TSHttpTxn>(txn), static_cast<TSOverridableConfigKey>(key), value) == TS_SUCCESS ? 0 :
                                                                                                                               1;
}

int
zds_ts_config_set_string(void *txn, int key, const char *value, size_t len)
{
  if (INT_MAX < len) {
    return 1;
  }
  return TSHttpTxnConfigStringSet(static_cast<TSHttpTxn>(txn), static_cast<TSOverridableConfigKey>(key), value,
                                  static_cast<int>(len)) == TS_SUCCESS ?
           0 :
           1;
}

void *
zds_ts_plugin_load(const char *path, int argc, const char *const *argv, char *errbuf, size_t errbuf_size)
{
  std::string error;

  // A C++ exception must not unwind through the Zig engine's frames.
  try {
    // Plugins may run getopt on argv, which permutes it, so each load gets its own copy.
    std::vector<std::string> args(argv, argv + argc);
    std::vector<char *>      cargs;
    for (auto &arg : args) {
      cargs.push_back(arg.data());
    }
    cargs.push_back(nullptr);

    RemapPluginInst *inst = nullptr;
    {
      // Elevate access while loading, as remap.config and run-plugin do.
      ElevateAccess    access(RecGetRecordInt("proxy.config.plugin.load_elevated").value_or(0) ? ElevateAccess::FILE_PRIVILEGE : 0);
      InstanceFactory &factory = get_plugin_factory();
      std::lock_guard  lock{factory.mutex};
      inst = factory.getRemapPlugin(swoc::file::path(path), argc, cargs.data(), error, isPluginDynamicReloadEnabled());
    }
    if (inst != nullptr) {
      return inst;
    }
  } catch (const std::exception &e) {
    error = e.what();
  } catch (...) {
    error = "unknown exception";
  }
  if (errbuf != nullptr && 0 < errbuf_size) {
    snprintf(errbuf, errbuf_size, "%s", error.c_str());
  }
  return nullptr;
}

int
zds_ts_plugin_do_remap(void *plugin, void *txn, void *rri_ptr, int *redirect)
{
  auto *inst = static_cast<RemapPluginInst *>(plugin);
  auto *rri  = static_cast<TSRemapRequestInfo *>(rri_ptr);

  // As core does between chained plugins (RemapPlugins.cc): a previous plugin may have
  // replaced the request URL object, so hand this one the current URL, and a redirect
  // flag left by a plugin that did not remap must not carry over.
  TSMLoc url = TS_NULL_MLOC;
  if (TSHttpHdrUrlGet(rri->requestBufp, rri->requestHdrp, &url) == TS_SUCCESS) {
    rri->requestUrl = url;
  }
  rri->redirect = 0;

  inst->_plugin.countInvocation();
  TSRemapStatus status;
  // A C++ exception must not unwind through the Zig engine's frames. A redirect
  // the plugin flagged before throwing must not reach core.
  try {
    status = inst->doRemap(static_cast<TSHttpTxn>(txn), rri);
  } catch (const std::exception &e) {
    TSError("[zig_dsl] called plugin %s threw: %s", inst->_plugin.effectivePath().c_str(), e.what());
    rri->redirect = 0;
    return ZDS_PLUGIN_THREW;
  } catch (...) {
    TSError("[zig_dsl] called plugin %s threw", inst->_plugin.effectivePath().c_str());
    rri->redirect = 0;
    return ZDS_PLUGIN_THREW;
  }

  // Core reads rri->redirect after the engine returns, so a redirect that does not
  // count is cleared rather than left for a later remap to trigger.
  bool remapped = status == TSREMAP_DID_REMAP || status == TSREMAP_DID_REMAP_STOP;
  if (!remapped) {
    rri->redirect = 0;
  }
  *redirect = rri->redirect ? 1 : 0;
  return static_cast<int>(status);
}

void
zds_ts_plugin_os_response(void *plugin, void *txn, int os_response_type)
{
  auto *inst = static_cast<RemapPluginInst *>(plugin);

  try {
    inst->osResponse(static_cast<TSHttpTxn>(txn), os_response_type);
  } catch (const std::exception &e) {
    TSError("[zig_dsl] called plugin %s threw: %s", inst->_plugin.effectivePath().c_str(), e.what());
  } catch (...) {
    TSError("[zig_dsl] called plugin %s threw", inst->_plugin.effectivePath().c_str());
  }
}

void
zds_ts_plugin_done(void *plugin)
{
  auto *inst = static_cast<RemapPluginInst *>(plugin);

  Dbg(dbg_ctl, "releasing called plugin instance %p", inst);
  get_plugin_factory().release(inst);
}

#if defined(ZIG_DSL_HAS_MAXMINDDB)
namespace
{
// db's entry for t's client address; found_entry is false when there is
// none. An IPv4 client on an IPv6 socket is looked up as IPv4, as
// clientIp() gives it, so an IPv4-only database finds it.
MMDB_lookup_result_s
geo_lookup(TSHttpTxn t, MMDB_s *db)
{
  MMDB_lookup_result_s none{};
  const sockaddr      *sa = client_sockaddr(t);
  sockaddr_in          v4{};

  if (sa == nullptr) {
    return none;
  }
  if (sa->sa_family == AF_INET6) {
    auto const *v6 = reinterpret_cast<const sockaddr_in6 *>(sa);
    if (IN6_IS_ADDR_V4MAPPED(&v6->sin6_addr)) {
      v4.sin_family = AF_INET;
      memcpy(&v4.sin_addr, &v6->sin6_addr.s6_addr[12], sizeof(v4.sin_addr));
      sa = reinterpret_cast<const sockaddr *>(&v4);
    }
  } else if (sa->sa_family != AF_INET) {
    return none;
  }
  // An IPv6 address in an IPv4-only database is an error here; like any
  // other failed lookup, it finds nothing.
  int  mmdb_error = MMDB_SUCCESS;
  auto result     = MMDB_lookup_sockaddr(db, sa, &mmdb_error);

  if (mmdb_error != MMDB_SUCCESS) {
    return none;
  }
  return result;
}

// The value at path, a NULL-terminated list of keys, in entry; false unless
// it is there with the given MMDB_DATA_TYPE_*.
bool
geo_value(MMDB_entry_s *entry, const char *const *path, uint32_t type, MMDB_entry_data_s *data)
{
  return MMDB_aget_value(entry, data, path) == MMDB_SUCCESS && data->has_data && data->type == type;
}
} // namespace
#endif

void *
zds_ts_geo_open(const char *path, char *errbuf, size_t errbuf_size)
{
#if defined(ZIG_DSL_HAS_MAXMINDDB)
  auto db = std::make_unique<MMDB_s>();

  if (int const status = MMDB_open(path, MMDB_MODE_MMAP, db.get()); status != MMDB_SUCCESS) {
    if (status == MMDB_IO_ERROR) {
      snprintf(errbuf, errbuf_size, "%s: %s", MMDB_strerror(status), strerror(errno));
    } else {
      snprintf(errbuf, errbuf_size, "%s", MMDB_strerror(status));
    }
    return nullptr;
  }
  return db.release();
#else
  (void)path;
  snprintf(errbuf, errbuf_size, "this zig_dsl was built without libmaxminddb");
  return nullptr;
#endif
}

void
zds_ts_geo_close(void *db)
{
#if defined(ZIG_DSL_HAS_MAXMINDDB)
  std::unique_ptr<MMDB_s> owned(static_cast<MMDB_s *>(db));
  MMDB_close(owned.get());
#else
  (void)db;
#endif
}

int
zds_ts_geo_text(void *txn, void *db, int field, const char **text, size_t *len)
{
#if defined(ZIG_DSL_HAS_MAXMINDDB)
  // Each field as MaxMind lays it out, then as flat databases do.
  static constexpr const char *country[]        = {"country", "iso_code", nullptr};
  static constexpr const char *country_flat[]   = {"country_code", nullptr};
  static constexpr const char *continent[]      = {"continent", "code", nullptr};
  static constexpr const char *continent_flat[] = {"continent", nullptr};
  static constexpr const char *asn_name[]       = {"autonomous_system_organization", nullptr};
  const char *const           *paths[2]         = {nullptr, nullptr};

  switch (field) {
  case ZDS_GEO_COUNTRY:
    paths[0] = country;
    paths[1] = country_flat;
    break;
  case ZDS_GEO_CONTINENT:
    paths[0] = continent;
    paths[1] = continent_flat;
    break;
  case ZDS_GEO_ASN_NAME:
    paths[0] = asn_name;
    break;
  default:
    return 1;
  }
  auto result = geo_lookup(static_cast<TSHttpTxn>(txn), static_cast<MMDB_s *>(db));

  if (!result.found_entry) {
    return 1;
  }
  for (auto const *path : paths) {
    MMDB_entry_data_s data{};
    if (path != nullptr && geo_value(&result.entry, path, MMDB_DATA_TYPE_UTF8_STRING, &data)) {
      *text = data.utf8_string;
      *len  = data.data_size;
      return 0;
    }
  }
  return 1;
#else
  (void)txn;
  (void)db;
  (void)field;
  (void)text;
  (void)len;
  return 1;
#endif
}

int
zds_ts_geo_asn(void *txn, void *db, uint64_t *value)
{
#if defined(ZIG_DSL_HAS_MAXMINDDB)
  static constexpr const char *path[] = {"autonomous_system_number", nullptr};
  auto                         result = geo_lookup(static_cast<TSHttpTxn>(txn), static_cast<MMDB_s *>(db));
  MMDB_entry_data_s            data{};

  if (!result.found_entry || MMDB_aget_value(&result.entry, &data, path) != MMDB_SUCCESS || !data.has_data) {
    return 1;
  }
  // MaxMind's is a uint32; other databases' may be any width.
  switch (data.type) {
  case MMDB_DATA_TYPE_UINT16:
    *value = data.uint16;
    return 0;
  case MMDB_DATA_TYPE_UINT32:
    *value = data.uint32;
    return 0;
  case MMDB_DATA_TYPE_UINT64:
    *value = data.uint64;
    return 0;
  default:
    return 1;
  }
#else
  (void)txn;
  (void)db;
  (void)value;
  return 1;
#endif
}

namespace
{
// Whether plugin.config loaded rules into this copy of the DSO. With
// proxy.config.plugin.dynamic_reload_mode off, remap rules share the copy.
bool has_global_rules = false;

// Reserves what rules keep on a transaction. Safe to repeat: plugin.config may
// name the plugin more than once, and remap rules may share its copy. Returns
// what failed, or nullptr.
const char *
init_txn_state()
{
  if (TSUserArgIndexReserve(TS_USER_ARGS_TXN, "zig_dsl.owner", "zig_dsl instance that called plugins for this transaction",
                            &txn_slot_index[ZDS_TXN_SLOT_OWNER]) != TS_SUCCESS ||
      TSUserArgIndexReserve(TS_USER_ARGS_TXN, "zig_dsl.called", "bit mask of the plugins zig_dsl called for this transaction",
                            &txn_slot_index[ZDS_TXN_SLOT_CALLED]) != TS_SUCCESS ||
      TSUserArgIndexReserve(TS_USER_ARGS_TXN, "zig_dsl.states", "states zig_dsl rules set for this transaction",
                            &txn_states_index) != TS_SUCCESS ||
      TSUserArgIndexReserve(TS_USER_ARGS_TXN, "zig_dsl.ip_source",
                            "where zig_dsl rules take this transaction's client address from",
                            &txn_ip_source_index) != TS_SUCCESS) {
    return "[zig_dsl] cannot reserve transaction user args";
  }
  if (txn_states_close == nullptr) {
    txn_states_close = TSContCreate(close_txn_states, nullptr);
    if (txn_states_close == nullptr) {
      return "[zig_dsl] cannot create the continuation that frees transaction states";
    }
  }
  return nullptr;
}

// Makes path absolute, from the configuration directory as for other plugins,
// and reads the rules file there into rules. Returns what failed, or an empty
// string.
std::string
read_rules(std::string &path, std::string &rules)
{
  if (path[0] != '/') {
    path = std::string(TSConfigDirGet()) + "/" + path;
  }

  std::ifstream file(path, std::ios::binary);
  if (!file) {
    return "[zig_dsl] cannot open rules file " + path;
  }
  // Reads in chunks so the buffer grows only to the file's size: one byte past
  // the engine's limit is enough for the engine to reject an oversized file.
  char chunk[16384];

  while (rules.size() <= ZDS_MAX_RULES_SIZE && 0 < file.read(chunk, sizeof(chunk)).gcount()) {
    rules.append(chunk, static_cast<size_t>(file.gcount()));
  }
  if (file.bad()) {
    return "[zig_dsl] cannot read rules file " + path;
  }
  return {};
}
} // namespace

// Traffic Server doesn't start without the rules, as when a remap rule's are
// bad: rules that deny requests must not go missing unnoticed.
void
TSPluginInit(int argc, const char *argv[])
{
  TSPluginRegistrationInfo info;

  info.plugin_name   = "zig_dsl";
  info.vendor_name   = "Apache Software Foundation";
  info.support_email = "dev@trafficserver.apache.org";
  if (TSPluginRegister(&info) != TS_SUCCESS) {
    TSEmergency("[zig_dsl] plugin registration failed");
    return;
  }
  if (argc < 2 || argv[1][0] == '\0') {
    TSEmergency("[zig_dsl] missing rules file in plugin.config");
    return;
  }
  // As for a remap rule, a second file would otherwise be ignored.
  if (2 < argc) {
    TSEmergency("[zig_dsl] takes one rules file in plugin.config; found extra %s", argv[2]);
    return;
  }
  if (const char *error = init_txn_state(); error != nullptr) {
    TSEmergency("%s", error);
    return;
  }

  std::string path = argv[1];
  std::string rules;

  if (std::string const error = read_rules(path, rules); !error.empty()) {
    TSEmergency("%s", error.c_str());
    return;
  }
  has_global_rules = true;

  char errbuf[1024] = "";

  if (zds_engine_load_global(path.c_str(), rules.data(), rules.size(), errbuf, sizeof(errbuf)) != 0) {
    TSEmergency("%s", errbuf);
  }
}

TSReturnCode
TSRemapInit(TSRemapInterface *api_info, char *errbuf, int errbuf_size)
{
  if (api_info == nullptr) {
    return set_error(errbuf, errbuf_size, "[zig_dsl] invalid TSRemapInterface argument");
  }
  if (api_info->size < sizeof(TSRemapInterface)) {
    return set_error(errbuf, errbuf_size, "[zig_dsl] TSRemapInterface is smaller than this plugin was built for");
  }
  if (api_info->tsremap_version < TSREMAP_VERSION) {
    return set_error(errbuf, errbuf_size, "[zig_dsl] remap API version is older than this plugin was built for");
  }
  if (const char *error = init_txn_state(); error != nullptr) {
    return set_error(errbuf, errbuf_size, error);
  }
  return TS_SUCCESS;
}

TSReturnCode
TSRemapNewInstance(int argc, char *argv[], void **instance, char *errbuf, int errbuf_size)
{
  // argv[0] and argv[1] are the rule's from and to URLs.
  if (argc < 3 || argv[2] == nullptr || argv[2][0] == '\0') {
    return set_error(errbuf, errbuf_size, "[zig_dsl] missing rules file parameter");
  }
  // One rules file per rule; a second @pparam is a mistake, such as a second rules file that would
  // otherwise be ignored.
  if (argc > 3) {
    return set_error(errbuf, errbuf_size,
                     ("[zig_dsl] takes one @pparam, the rules file; found extra " + std::string(argv[3])).c_str());
  }

  std::string path = argv[2];
  std::string rules;

  if (std::string const error = read_rules(path, rules); !error.empty()) {
    return set_error(errbuf, errbuf_size, error.c_str());
  }

  if (errbuf_size < 0) {
    errbuf_size = 0;
  }
  if (zds_engine_new_instance(argc, argv, path.c_str(), rules.data(), rules.size(), instance, errbuf,
                              static_cast<size_t>(errbuf_size)) != 0) {
    return TS_ERROR;
  }
  return TS_SUCCESS;
}

void
TSRemapDeleteInstance(void *instance)
{
  zds_engine_delete_instance(instance);
}

void
TSRemapDone()
{
  // plugin.config's rules in this copy may be matching on other threads.
  if (!has_global_rules) {
    zds_engine_done();
  }
}

TSRemapStatus
TSRemapDoRemap(void *instance, TSHttpTxn txn, TSRemapRequestInfo *rri)
{
  return static_cast<TSRemapStatus>(zds_engine_do_remap(instance, txn, rri));
}

void
TSRemapOSResponse(void *instance, TSHttpTxn txn, int os_response_type)
{
  zds_engine_os_response(instance, txn, os_response_type);
}
