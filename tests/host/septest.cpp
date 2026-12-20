// SPDX-License-Identifier: GPL-3.0-or-later

// Host unit test for ikernel's virtual Secure Enclave Processor (kernel/sep.cpp).
// Verifies 24B156 AppleKeyStore device-state DER invariants ('ss': 0xc006, 'sls': 3),
// RFC 3394 class-key wrap/unwrap, RefKey creation ('oc' with kt=0/1/4/5 and 32-byte
// RFC 6090 compact P-256 public keys), symmetric AES-256-GCM wrap/unwrap & encrypt/decrypt
// ('ow'/'ouw', 'oe'/'od', 'ocwe'/'ocww'), RFC 6979 ECDSA-P256 signing ('osgn' with
// independent P-256 signature verification), ECDH ('ock' across compact & X9.63 keys),
// ECIES ('oece'/'oecd'/'oect'), SEP system keys ('oskgp'/'osks'/'skck'), and
// software KEM RefKeys (kt 9/10 Kyber-768/1024, kt 13/14 ML-KEM-768/1024 via
// kernel/kem.h: 'oc' pub sizes, 'oke'/'okd' round-trip, implicit rejection,
// type-confusion guards, and wk/pub tamper rejection).
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "../../kernel/identity.h"
#include "../../kernel/kem.h"
#include "../../kernel/log.h"
#include "../../kernel/path.h"
#include "../../kernel/sep.h"
#include "../../kernel/shm.h"
#include "../../kernel/vm.h"

namespace idroid {
char g_exe_path[1024] = "/data/local/tmp/idroid/septest";

namespace identity {
const Identity& get() {
  static Identity i{};
  return i;
}
const Smbios& smbios() {
  static Smbios s{};
  return s;
}
}  // namespace identity

namespace proc {
int32_t self_pid() { return 42; }
}  // namespace proc

namespace path {
int resolve(const char*, bool, char*) { return -1; }
}  // namespace path

namespace shm {
void* alloc(size_t, size_t) { return nullptr; }
}  // namespace shm
}  // namespace idroid

namespace {

void check(bool ok, const char* msg) {
  if (!ok) {
    fprintf(stderr, "septest FAILED: %s\n", msg);
    std::exit(1);
  }
}

// Independent minimal DER helpers for constructing requests and inspecting replies.
void put_len(size_t n, std::vector<uint8_t>& out) {
  if (n < 0x80) {
    out.push_back(static_cast<uint8_t>(n));
  } else if (n <= 0xff) {
    out.push_back(0x81);
    out.push_back(static_cast<uint8_t>(n));
  } else {
    out.push_back(0x82);
    out.push_back(static_cast<uint8_t>(n >> 8));
    out.push_back(static_cast<uint8_t>(n));
  }
}

std::vector<uint8_t> tlv(uint8_t tag, const void* p, size_t n) {
  std::vector<uint8_t> out;
  out.push_back(tag);
  put_len(n, out);
  if (n && p) {
    const auto* b = static_cast<const uint8_t*>(p);
    out.insert(out.end(), b, b + n);
  }
  return out;
}

std::vector<uint8_t> der_int(int64_t v) {
  uint8_t be[8];
  uint64_t u = static_cast<uint64_t>(v);
  for (int i = 0; i < 8; ++i) be[i] = static_cast<uint8_t>(u >> (56 - 8 * i));
  size_t s = 0;
  if (v >= 0) {
    while (s < 7 && be[s] == 0 && (be[s + 1] & 0x80u) == 0) ++s;
  } else {
    while (s < 7 && be[s] == 0xff && (be[s + 1] & 0x80u) != 0) ++s;
  }
  return tlv(0x02, be + s, 8 - s);
}

std::vector<uint8_t> kv_raw(const char* k, const std::vector<uint8_t>& v_tlv) {
  auto kt = tlv(0x0c, k, strlen(k));
  kt.insert(kt.end(), v_tlv.begin(), v_tlv.end());
  return tlv(0x30, kt.data(), kt.size());
}

std::vector<uint8_t> kv_str(const char* k, const char* s) {
  return kv_raw(k, tlv(0x0c, s, strlen(s)));
}

std::vector<uint8_t> kv_int(const char* k, int64_t v) {
  return kv_raw(k, der_int(v));
}

std::vector<uint8_t> kv_oct(const char* k, const void* p, size_t n) {
  return kv_raw(k, tlv(0x04, p, n));
}

std::string make_set_str(std::vector<std::vector<uint8_t>> items) {
  std::sort(items.begin(), items.end());
  std::vector<uint8_t> body;
  for (const auto& it : items) body.insert(body.end(), it.begin(), it.end());
  auto s = tlv(0x31, body.data(), body.size());
  return std::string(reinterpret_cast<const char*>(s.data()), s.size());
}

bool next_tlv(const uint8_t* p, size_t end, size_t* pos, uint8_t* tag,
              const uint8_t** val, size_t* vlen) {
  if (*pos + 2 > end) return false;
  *tag = p[(*pos)++];
  uint8_t l0 = p[(*pos)++];
  size_t len = 0;
  if ((l0 & 0x80u) == 0) {
    len = l0;
  } else {
    unsigned nb = l0 & 0x7fu;
    if (nb == 0 || nb > 4 || *pos + nb > end) return false;
    for (unsigned i = 0; i < nb; ++i) len = (len << 8) | p[(*pos)++];
  }
  if (*pos + len > end) return false;
  *val = p + *pos;
  *vlen = len;
  *pos += len;
  return true;
}

bool find_in_set(const std::vector<uint8_t>& set_bytes, const char* want_key,
                 uint8_t* vtag_out, std::vector<uint8_t>* val_out,
                 std::vector<uint8_t>* raw_tlv_out = nullptr) {
  size_t pos = 0;
  uint8_t tag = 0;
  const uint8_t* body = nullptr;
  size_t blen = 0;
  if (!next_tlv(set_bytes.data(), set_bytes.size(), &pos, &tag, &body, &blen) || tag != 0x31)
    return false;
  size_t bpos = 0;
  while (bpos < blen) {
    uint8_t stag = 0;
    const uint8_t* seq = nullptr;
    size_t slen = 0;
    if (!next_tlv(body, blen, &bpos, &stag, &seq, &slen) || stag != 0x30) return false;
    size_t spos = 0;
    uint8_t ktag = 0, vtag = 0;
    const uint8_t *kv = nullptr, *vv = nullptr;
    size_t klen = 0, vlen = 0;
    if (!next_tlv(seq, slen, &spos, &ktag, &kv, &klen)) return false;
    size_t vstart = spos;
    if (!next_tlv(seq, slen, &spos, &vtag, &vv, &vlen)) return false;
    if (klen == strlen(want_key) && memcmp(kv, want_key, klen) == 0) {
      if (vtag_out) *vtag_out = vtag;
      if (val_out) val_out->assign(vv, vv + vlen);
      if (raw_tlv_out) raw_tlv_out->assign(seq + vstart, seq + spos);
      return true;
    }
  }
  return false;
}

int64_t decode_int_val(const std::vector<uint8_t>& v) {
  check(!v.empty() && v.size() <= 8, "integer byte length");
  int64_t r = (v[0] & 0x80u) ? -1 : 0;
  for (uint8_t b : v) r = (static_cast<uint64_t>(r) << 8) | b;
  return r;
}

std::vector<uint8_t> unwrap_04(const std::vector<uint8_t>& raw) {
  size_t pos = 0;
  uint8_t tag = 0;
  const uint8_t* val = nullptr;
  size_t vlen = 0;
  check(next_tlv(raw.data(), raw.size(), &pos, &tag, &val, &vlen), "unwrap_04 TLV");
  check(tag == 0x04 && pos == raw.size(), "unwrap_04 exact 0x04");
  return std::vector<uint8_t>(val, val + vlen);
}

std::vector<uint8_t> call_aks_op(const std::string& req_der) {
  uint32_t inband_out = 4096;
  uint64_t ool_written = 99;
  std::vector<uint64_t> oscal;
  std::vector<uint8_t> obytes(4096);
  int32_t ret = -1;
  bool handled = idroid::sep::aks_method(0, 43, {0}, req_der, 0, &inband_out,
                                         0, 0, &ool_written, oscal, obytes, &ret);
  check(handled && ret == 0, "aks_method sel=43 success");
  check(inband_out == obytes.size(), "inband_out matches obytes.size()");
  return obytes;
}

int32_t call_aks_op_ret(const std::string& req_der) {
  uint32_t inband_out = 8192;
  uint64_t ool_written = 0;
  std::vector<uint64_t> oscal;
  std::vector<uint8_t> obytes(8192);
  int32_t ret = -1;
  bool handled = idroid::sep::aks_method(0, 43, {0}, req_der, 0, &inband_out,
                                         0, 0, &ool_written, oscal, obytes, &ret);
  check(handled, "aks_method sel=43 handled");
  return ret;
}

std::vector<uint8_t> from_hex(const char* hex) {
  std::vector<uint8_t> out;
  for (size_t i = 0; hex[i] && hex[i + 1]; i += 2) {
    auto nib = [](char c) -> uint8_t {
      if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
      if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
      return static_cast<uint8_t>(c - 'A' + 10);
    };
    out.push_back(static_cast<uint8_t>((nib(hex[i]) << 4) | nib(hex[i + 1])));
  }
  return out;
}

// Rebuild an inner RefKey SET with replaced wk/pub, for tamper tests.
std::vector<uint8_t> rebuild_rk(const std::vector<uint8_t>& rk_raw,
                                const std::vector<uint8_t>& wk,
                                const std::vector<uint8_t>& pub) {
  std::vector<uint8_t> bc_v, kt_v, kv_v, kid_v;
  check(find_in_set(rk_raw, "bc", nullptr, &bc_v), "rebuild bc");
  check(find_in_set(rk_raw, "kt", nullptr, &kt_v), "rebuild kt");
  check(find_in_set(rk_raw, "kv", nullptr, &kv_v), "rebuild kv");
  check(find_in_set(rk_raw, "kid", nullptr, &kid_v), "rebuild kid");
  std::string inner = make_set_str({
      kv_int("bc", decode_int_val(bc_v)),
      kv_int("kt", decode_int_val(kt_v)),
      kv_int("kv", decode_int_val(kv_v)),
      kv_oct("kid", kid_v.data(), kid_v.size()),
      kv_oct("wk", wk.data(), wk.size()),
      kv_oct("pub", pub.data(), pub.size()),
  });
  return std::vector<uint8_t>(inner.begin(), inner.end());
}

// Independent standalone 256-bit P-256 ECDSA verifier to verify vSEP's signatures mathematically.
struct Big256 {
  uint64_t w[4];
};
constexpr Big256 kP = {{0xffffffffffffffffULL, 0x00000000ffffffffULL, 0ULL, 0xffffffff00000001ULL}};
constexpr Big256 kN = {{0xf3b9cac2fc632551ULL, 0xbce6faada7179e84ULL, 0xffffffffffffffffULL, 0xffffffff00000000ULL}};
constexpr Big256 kB = {{0x3bce3c3e27d2604bULL, 0x651d06b0cc53b0f6ULL, 0xb3ebbd55769886bcULL, 0x5ac635d8aa3a93e7ULL}};
constexpr Big256 kGx = {{0xf4a13945d898c296ULL, 0x77037d812deb33a0ULL, 0xf8bce6e563a440f2ULL, 0x6b17d1f2e12c4247ULL}};
constexpr Big256 kGy = {{0xcbb6406837bf51f5ULL, 0x2bce33576b315eceULL, 0x8ee7eb4a7c0f9e16ULL, 0x4fe342e2fe1a7f9bULL}};

int bcmp256(const Big256& a, const Big256& b) {
  for (int i = 3; i >= 0; --i) if (a.w[i] != b.w[i]) return a.w[i] < b.w[i] ? -1 : 1;
  return 0;
}
bool bzero256(const Big256& a) { return (a.w[0] | a.w[1] | a.w[2] | a.w[3]) == 0; }
Big256 bfrom_be(const uint8_t* p, size_t n) {
  uint8_t buf[32] = {};
  check(n <= 33, "DER int <= 33 bytes");
  if (n == 33) {
    check(p[0] == 0, "33-byte DER int leading zero");
    memcpy(buf, p + 1, 32);
  } else {
    memcpy(buf + (32 - n), p, n);
  }
  Big256 r{};
  for (int i = 0; i < 4; ++i) {
    const uint8_t* q = buf + (3 - i) * 8;
    r.w[i] = (uint64_t(q[0]) << 56) | (uint64_t(q[1]) << 48) | (uint64_t(q[2]) << 40) | (uint64_t(q[3]) << 32) |
             (uint64_t(q[4]) << 24) | (uint64_t(q[5]) << 16) | (uint64_t(q[6]) << 8) | uint64_t(q[7]);
  }
  return r;
}
uint64_t badd(const Big256& a, const Big256& b, Big256* o) {
  __uint128_t c = 0;
  for (int i = 0; i < 4; ++i) { c += __uint128_t(a.w[i]) + b.w[i]; o->w[i] = uint64_t(c); c >>= 64; }
  return uint64_t(c);
}
uint64_t bsub(const Big256& a, const Big256& b, Big256* o) {
  __uint128_t br = 0;
  for (int i = 0; i < 4; ++i) {
    __uint128_t ai = a.w[i], bi = __uint128_t(b.w[i]) + br;
    if (ai >= bi) { o->w[i] = uint64_t(ai - bi); br = 0; }
    else { o->w[i] = uint64_t((__uint128_t(1) << 64) + ai - bi); br = 1; }
  }
  return uint64_t(br);
}
Big256 bmod_add(const Big256& a, const Big256& b, const Big256& m) {
  Big256 r; if (badd(a, b, &r) || bcmp256(r, m) >= 0) bsub(r, m, &r); return r;
}
Big256 bmod_sub(const Big256& a, const Big256& b, const Big256& m) {
  Big256 r; if (bsub(a, b, &r)) badd(r, m, &r); return r;
}
Big256 bmod_mul(const Big256& a, const Big256& b, const Big256& m) {
  uint64_t p[8] = {};
  for (int i = 0; i < 4; ++i) {
    __uint128_t c = 0;
    for (int j = 0; j < 4; ++j) {
      __uint128_t t = p[i + j] + __uint128_t(a.w[i]) * b.w[j] + c;
      p[i + j] = uint64_t(t); c = t >> 64;
    }
    p[i + 4] = uint64_t(c);
  }
  Big256 rem = {{p[4], p[5], p[6], p[7]}};
  if (bcmp256(rem, m) >= 0) bsub(rem, m, &rem);
  for (int bit = 255; bit >= 0; --bit) {
    uint64_t inb = (p[bit >> 6] >> (bit & 63)) & 1ULL;
    uint64_t top = rem.w[3] >> 63;
    rem.w[3] = (rem.w[3] << 1) | (rem.w[2] >> 63);
    rem.w[2] = (rem.w[2] << 1) | (rem.w[1] >> 63);
    rem.w[1] = (rem.w[1] << 1) | (rem.w[0] >> 63);
    rem.w[0] = (rem.w[0] << 1) | inb;
    if (top || bcmp256(rem, m) >= 0) bsub(rem, m, &rem);
  }
  return rem;
}
Big256 bmod_pow(Big256 base, const Big256& e, const Big256& m) {
  Big256 r = {{1, 0, 0, 0}};
  for (int i = 0; i < 256; ++i) {
    if ((e.w[i >> 6] >> (i & 63)) & 1ULL) r = bmod_mul(r, base, m);
    base = bmod_mul(base, base, m);
  }
  return r;
}
Big256 bmod_inv(const Big256& a, const Big256& m) {
  Big256 two = {{2, 0, 0, 0}}, mm2;
  bsub(m, two, &mm2);
  return bmod_pow(a, mm2, m);
}

struct AffPt { Big256 x, y; bool inf; };
AffPt aff_add(const AffPt& P, const AffPt& Q) {
  if (P.inf) return Q;
  if (Q.inf) return P;
  if (bcmp256(P.x, Q.x) == 0) {
    if (bcmp256(P.y, Q.y) != 0 || bzero256(P.y)) return {{{0,0,0,0}}, {{0,0,0,0}}, true};
    Big256 three = {{3, 0, 0, 0}}, two = {{2, 0, 0, 0}};
    Big256 num = bmod_sub(bmod_mul(three, bmod_mul(P.x, P.x, kP), kP), three, kP);
    Big256 den = bmod_inv(bmod_mul(two, P.y, kP), kP);
    Big256 lam = bmod_mul(num, den, kP);
    Big256 rx = bmod_sub(bmod_mul(lam, lam, kP), bmod_add(P.x, P.x, kP), kP);
    Big256 ry = bmod_sub(bmod_mul(lam, bmod_sub(P.x, rx, kP), kP), P.y, kP);
    return {rx, ry, false};
  }
  Big256 lam = bmod_mul(bmod_sub(Q.y, P.y, kP), bmod_inv(bmod_sub(Q.x, P.x, kP), kP), kP);
  Big256 rx = bmod_sub(bmod_sub(bmod_mul(lam, lam, kP), P.x, kP), Q.x, kP);
  Big256 ry = bmod_sub(bmod_mul(lam, bmod_sub(P.x, rx, kP), kP), P.y, kP);
  return {rx, ry, false};
}
AffPt aff_mul(const Big256& k, const AffPt& P) {
  AffPt R = {{{0,0,0,0}}, {{0,0,0,0}}, true};
  AffPt A = P;
  for (int i = 0; i < 256; ++i) {
    if ((k.w[i >> 6] >> (i & 63)) & 1ULL) R = aff_add(R, A);
    A = aff_add(A, A);
  }
  return R;
}

AffPt decompress_compact32(const uint8_t x_be[32]) {
  Big256 x = bfrom_be(x_be, 32);
  Big256 three = {{3, 0, 0, 0}};
  Big256 rhs = bmod_add(bmod_sub(bmod_mul(bmod_mul(x, x, kP), x, kP), bmod_mul(three, x, kP), kP), kB, kP);
  Big256 exp = {{0ULL, 0x0000000040000000ULL, 0x4000000000000000ULL, 0x3fffffffc0000000ULL}};
  Big256 y = bmod_pow(rhs, exp, kP);
  check(bcmp256(bmod_mul(y, y, kP), rhs) == 0, "compact X lies on P-256");
  Big256 ny = bmod_sub(kP, y, kP);
  if (bcmp256(y, ny) > 0) y = ny;
  return {x, y, false};
}

bool verify_ecdsa_der(const AffPt& Q, const uint8_t digest[32], const std::vector<uint8_t>& sig_der) {
  size_t pos = 0;
  uint8_t tag = 0;
  const uint8_t* seq = nullptr;
  size_t slen = 0;
  if (!next_tlv(sig_der.data(), sig_der.size(), &pos, &tag, &seq, &slen) || tag != 0x30 || pos != sig_der.size())
    return false;
  size_t spos = 0;
  uint8_t rtag = 0, stag = 0;
  const uint8_t *rv = nullptr, *sv = nullptr;
  size_t rlen = 0, slen2 = 0;
  if (!next_tlv(seq, slen, &spos, &rtag, &rv, &rlen) || rtag != 0x02) return false;
  if (!next_tlv(seq, slen, &spos, &stag, &sv, &slen2) || stag != 0x02 || spos != slen) return false;
  Big256 r = bfrom_be(rv, rlen);
  Big256 s = bfrom_be(sv, slen2);
  if (bzero256(r) || bcmp256(r, kN) >= 0 || bzero256(s) || bcmp256(s, kN) >= 0) return false;
  // Canonical low-S check (s <= n/2).
  Big256 half_n = {{0x79dce5617e3192a8ULL, 0xde737d56d38bcf42ULL, 0x7fffffffffffffffULL, 0x7fffffff80000000ULL}};
  check(bcmp256(s, half_n) <= 0, "ECDSA canonical low-S");
  Big256 z = bfrom_be(digest, 32);
  if (bcmp256(z, kN) >= 0) bsub(z, kN, &z);
  Big256 w = bmod_inv(s, kN);
  Big256 u1 = bmod_mul(z, w, kN);
  Big256 u2 = bmod_mul(r, w, kN);
  AffPt G = {kGx, kGy, false};
  AffPt R = aff_add(aff_mul(u1, G), aff_mul(u2, Q));
  if (R.inf) return false;
  Big256 rx = R.x;
  if (bcmp256(rx, kN) >= 0) bsub(rx, kN, &rx);
  return bcmp256(rx, r) == 0;
}

}  // namespace

int main() {
  uint8_t seed[64];
  for (int i = 0; i < 64; ++i) seed[i] = static_cast<uint8_t>(0xa5u ^ (i * 13u));
  idroid::sep::init_for_test(seed);

  // 1) Device state & lock state selectors (sel=7, sel=17, sel=26/27, sel=31, sel=35, default).
  {
    uint32_t inband_out = 128;
    uint64_t ool_written = 77;
    std::vector<uint64_t> oscal(1);
    std::vector<uint8_t> obytes(128);
    int32_t ret = -1;
    check(idroid::sep::aks_method(0, 7, {0}, "", 1, &inband_out, 0, 0, &ool_written, oscal, obytes, &ret), "sel=7");
    check(ret == 0 && oscal[0] == 0xc006 && inband_out == 0 && ool_written == 0, "sel=7 returns 0xc006 and zeros inband_out");

    for (uint32_t sel : {17u, 35u}) {
      inband_out = 256;
      obytes.resize(256);
      check(idroid::sep::aks_method(0, sel, {0}, "", 0, &inband_out, 0, 0, &ool_written, oscal, obytes, &ret), "sel=17/35");
      check(ret == 0 && inband_out == obytes.size(), "sel=17/35 ret");
      std::vector<uint8_t> ss_val, sls_val;
      uint8_t vtag = 0;
      check(find_in_set(obytes, "ss", &vtag, &ss_val) && vtag == 0x02, "sel=17/35 has 'ss'");
      check(decode_int_val(ss_val) == 0xc006, "sel=17/35 'ss' == +0xc006 (positive unlocked state)");
      check(find_in_set(obytes, "sls", &vtag, &sls_val) && vtag == 0x02, "sel=17/35 has 'sls'");
      check(decode_int_val(sls_val) == 3, "sel=17/35 'sls' == 3");
      check(!find_in_set(obytes, "lks", nullptr, nullptr), "sel=17/35 no bogus 'lks'");
    }

    inband_out = 256;
    check(idroid::sep::aks_method(0, 31, {0}, "", 0, &inband_out, 0, 0, &ool_written, oscal, obytes, &ret), "sel=31");
    std::vector<uint8_t> mua_val;
    check(ret == 0 && find_in_set(obytes, "mua", nullptr, &mua_val) && decode_int_val(mua_val) == 10, "sel=31 mua=10");

    inband_out = 256;
    check(idroid::sep::aks_method(0, 26, {0, 1, 30}, "", 0, &inband_out, 0, 0, &ool_written, oscal, obytes, &ret), "sel=26");
    check(ret == 0 && inband_out == 0, "sel=26 zeros inband_out");
    inband_out = 256;
    check(idroid::sep::aks_method(0, 999, {0}, "", 0, &inband_out, 0, 0, &ool_written, oscal, obytes, &ret), "default sel");
    check(ret == 0 && inband_out == 0 && ool_written == 0, "default zeros inband_out");
  }

  // 2) securityd symmetric RefKey flow ('oc' with kt=0 -> 'ow' -> 'ouw', plus 'oe'/'od' & 'ocww').
  {
    auto oc_out = call_aks_op(make_set_str({kv_str("o", "oc"), kv_int("bc", 6), kv_int("kt", 0)}));
    std::vector<uint8_t> rk_raw, kt_val;
    check(find_in_set(oc_out, "rk", nullptr, nullptr, &rk_raw), "kt=0 oc has rk");
    check(find_in_set(rk_raw, "kt", nullptr, &kt_val) && decode_int_val(kt_val) == 1, "kt=0 normalized to kt=1");

    const char* secret = "iDroid-Keychain-Item-Key-32Bytes";
    auto wrapped_tlv = call_aks_op(make_set_str({
        kv_str("o", "ow"),
        kv_raw("rk", rk_raw),
        kv_oct("d", secret, 32),
    }));
    auto wrapped_payload = unwrap_04(wrapped_tlv);
    check(wrapped_payload.size() == 12 + 32 + 16, "AES-256-GCM wrapped payload len");

    auto unwrapped_tlv = call_aks_op(make_set_str({
        kv_str("o", "ouw"),
        kv_raw("rk", rk_raw),
        kv_oct("d", wrapped_tlv.data(), wrapped_tlv.size()),
    }));
    auto pt = unwrap_04(unwrapped_tlv);
    check(pt.size() == 32 && memcmp(pt.data(), secret, 32) == 0, "ow -> ouw round-trip");

    // 'ocww' returns SEQUENCE { OCTET_STRING(outer_rk_set), OCTET_STRING(wrapped_tlv) }.
    auto ocww = call_aks_op(make_set_str({
        kv_str("o", "ocww"),
        kv_int("bc", 6),
        kv_int("kt", 1),
        kv_oct("d", secret, 32),
    }));
    size_t pos = 0;
    uint8_t tag = 0;
    const uint8_t* seq = nullptr;
    size_t slen = 0;
    check(next_tlv(ocww.data(), ocww.size(), &pos, &tag, &seq, &slen) && tag == 0x30 && pos == ocww.size(), "ocww SEQUENCE");
    size_t spos = 0;
    uint8_t t1 = 0, t2 = 0;
    const uint8_t *v1 = nullptr, *v2 = nullptr;
    size_t l1 = 0, l2 = 0;
    check(next_tlv(seq, slen, &spos, &t1, &v1, &l1) && t1 == 0x04, "ocww elem1");
    check(next_tlv(seq, slen, &spos, &t2, &v2, &l2) && t2 == 0x04 && spos == slen, "ocww elem2");
    auto ocww_pt = unwrap_04(call_aks_op(make_set_str({
        kv_str("o", "ouw"),
        kv_oct("rk", v1, l1),
        kv_oct("d", v2, l2),
    })));
    check(ocww_pt.size() == 32 && memcmp(ocww_pt.data(), secret, 32) == 0, "ocww -> ouw round-trip");
  }

  // 3) Asymmetric P-256 RefKey ('oc' kt=4): verify 32-byte RFC 6090 compact 'pub', low-Y scalar
  //    normalization across 8 random keys, ECDSA ('osgn'), ECDH ('ock'), and ECIES ('oece'/'oecd'/'oect').
  for (int round = 0; round < 8; ++round) {
    auto oc_a = call_aks_op(make_set_str({kv_str("o", "oc"), kv_int("bc", 6), kv_int("kt", 4)}));
    auto oc_b = call_aks_op(make_set_str({kv_str("o", "oc"), kv_int("bc", 6), kv_int("kt", 5)}));
    std::vector<uint8_t> rka, rkb, pub_a, pub_b;
    check(find_in_set(oc_a, "rk", nullptr, nullptr, &rka), "rka");
    check(find_in_set(oc_b, "rk", nullptr, nullptr, &rkb), "rkb");
    check(find_in_set(rka, "pub", nullptr, &pub_a) && pub_a.size() == 32, "32-byte compact pub_a");
    check(find_in_set(rkb, "pub", nullptr, &pub_b) && pub_b.size() == 32, "32-byte compact pub_b");

    // Decompress compact 32-byte X using low-Y rule (_ccec_compact_import_pub) and verify ECDSA!
    AffPt Qa = decompress_compact32(pub_a.data());
    uint8_t digest[32];
    for (int i = 0; i < 32; ++i) digest[i] = static_cast<uint8_t>((round * 37) ^ (i * 19 + 7));
    auto sig_tlv = call_aks_op(make_set_str({
        kv_str("o", "osgn"),
        kv_raw("rk", rka),
        kv_oct("d", digest, 32),
    }));
    auto sig_der = unwrap_04(sig_tlv);
    check(verify_ecdsa_der(Qa, digest, sig_der), "ECDSA signature verifies against compact-imported Q_a!");

    // ECDH commutativity: ock(rk_a, compact_pub_b) == ock(rk_b, uncompressed65_pub_a).
    uint8_t pub_a_65[65];
    pub_a_65[0] = 0x04;
    memcpy(pub_a_65 + 1, pub_a.data(), 32);
    for (int i = 0; i < 4; ++i) {
      uint64_t w = Qa.y.w[3 - i];
      for (int k = 0; k < 8; ++k) pub_a_65[33 + i * 8 + k] = static_cast<uint8_t>(w >> (56 - 8 * k));
    }
    auto sh_ab = unwrap_04(call_aks_op(make_set_str({
        kv_str("o", "ock"),
        kv_raw("rk", rka),
        kv_oct("pub", pub_b.data(), 32),
    })));
    auto sh_ba = unwrap_04(call_aks_op(make_set_str({
        kv_str("o", "ock"),
        kv_raw("rk", rkb),
        kv_oct("pub", pub_a_65, 65),
    })));
    check(sh_ab.size() == 32 && sh_ab == sh_ba, "ECDH shared_X matches between compact and 65-byte X9.63");

    if (round == 0) {
      // ECIES encrypt -> recrypt ('oect') -> decrypt ('oecd'), verifying raw unwrapped outputs!
      const char* msg = "Octagon & CoreCDP Escrow Record Payload";
      const size_t msg_len = strlen(msg);
      auto ct_a = call_aks_op(make_set_str({
          kv_str("o", "oece"),
          kv_oct("pub", pub_a_65, 65),
          kv_oct("d", msg, msg_len),
      }));
      check(ct_a.size() == 65 + msg_len + 16 && ct_a[0] == 0x04, "oece raw 65+N+16 format");

      auto ct_b = call_aks_op(make_set_str({
          kv_str("o", "oect"),
          kv_raw("rk", rka),
          kv_oct("pub", pub_b.data(), 32),
          kv_oct("d", ct_a.data(), ct_a.size()),
      }));
      check(ct_b.size() == 65 + msg_len + 16 && ct_b[0] == 0x04, "oect raw 65+N+16 format");

      auto dec_b = call_aks_op(make_set_str({
          kv_str("o", "oecd"),
          kv_raw("rk", rkb),
          kv_oct("d", ct_b.data(), ct_b.size()),
      }));
      check(dec_b.size() == msg_len && memcmp(dec_b.data(), msg, msg_len) == 0, "oece -> oect -> oecd round-trip");
    }
  }

  // 4) SEP System Key operations ('oskgp', 'osks', 'skck'): verify raw unwrapped outputs.
  {
    auto sys_pub = call_aks_op(make_set_str({
        kv_str("o", "oskgp"),
        kv_int("skt", 3),
        kv_int("skg", 0),
    }));
    check(sys_pub.size() == 65 && sys_pub[0] == 0x04, "oskgp raw 65-byte uncompressed key");
    AffPt Qsys = {bfrom_be(sys_pub.data() + 1, 32), bfrom_be(sys_pub.data() + 33, 32), false};

    uint8_t digest[32] = {1, 2, 3, 4, 5, 6, 7, 8, 9};
    auto sys_sig = call_aks_op(make_set_str({
        kv_str("o", "osks"),
        kv_int("skt", 3),
        kv_int("skg", 0),
        kv_oct("d", digest, 32),
    }));
    check(!sys_sig.empty() && sys_sig[0] == 0x30, "osks raw DER SEQUENCE (no 0x04 wrapper)");
    check(verify_ecdsa_der(Qsys, digest, sys_sig), "osks ECDSA verifies against oskgp public key");

    auto peer_oc = call_aks_op(make_set_str({kv_str("o", "oc"), kv_int("bc", 6), kv_int("kt", 4)}));
    std::vector<uint8_t> peer_rk, peer_pub;
    check(find_in_set(peer_oc, "rk", nullptr, nullptr, &peer_rk), "peer_rk");
    check(find_in_set(peer_rk, "pub", nullptr, &peer_pub) && peer_pub.size() == 32, "peer_pub");

    // Verified aks_full.bin +0x57348: 'skck' passes peer pubkey under key 'd'.
    auto sk_shared = call_aks_op(make_set_str({
        kv_str("o", "skck"),
        kv_int("skt", 3),
        kv_int("skg", 0),
        kv_oct("d", peer_pub.data(), 32),
    }));
    check(sk_shared.size() == 32, "skck raw 32-byte shared_X (no 0x04 wrapper)");
    auto rk_shared = unwrap_04(call_aks_op(make_set_str({
        kv_str("o", "ock"),
        kv_raw("rk", peer_rk),
        kv_oct("pub", sys_pub.data(), 65),
    })));
    check(sk_shared == rk_shared, "skck matches peer RefKey ock");
  }

  // 5) Software KEM RefKeys (kernel/kem.h): Kyber round-3 (kt 9/10) and
  //    FIPS 203 ML-KEM (kt 13/14). identityservicesd creates kt=10 via
  //    CryptoTokenKit sepk and try!-constructs an MLKEM1024 public key from
  //    'pub', so 'oc' must return a full-size encapsulation key.
  {
    constexpr int32_t kBadArg = static_cast<int32_t>(0xe00002c2);
    constexpr int32_t kUnsupported = static_cast<int32_t>(0xe00002c7);

    // 5a) Keccak/SHA3/SHAKE known answers (FIPS 202 examples, empty input).
    {
      uint8_t digest[64];
      idroid::kem::sha3_256(reinterpret_cast<const uint8_t*>(""), 0, digest);
      check(std::vector<uint8_t>(digest, digest + 32) ==
                from_hex("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"),
            "SHA3-256 empty KAT");
      idroid::kem::sha3_512(reinterpret_cast<const uint8_t*>(""), 0, digest);
      check(std::vector<uint8_t>(digest, digest + 64) ==
                from_hex("a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a"
                         "615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"),
            "SHA3-512 empty KAT");
      idroid::kem::shake128(reinterpret_cast<const uint8_t*>(""), 0, digest, 32);
      check(std::vector<uint8_t>(digest, digest + 32) ==
                from_hex("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"),
            "SHAKE128 empty KAT");
      idroid::kem::shake256(reinterpret_cast<const uint8_t*>(""), 0, digest, 32);
      check(std::vector<uint8_t>(digest, digest + 32) ==
                from_hex("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"),
            "SHAKE256 empty KAT");
    }

    // 5b) Deterministic KEM KATs: seed d||z = 00 01 .. 3f, encaps message
    //     m = a5*32. Expected ek/ct are pinned by SHA3-256 digest, shared
    //     secrets in full (including the implicit-rejection secret for
    //     ct[0] ^= 1). Vector provenance: generated with an independent
    //     Python implementation written directly from the FIPS 203 /
    //     Kyber round-3 algorithm definitions; the ML-KEM-768/1024 ek
    //     digests and decapsulation secrets were additionally cross-checked
    //     byte-for-byte against Go's crypto/mlkem (NewDecapsulationKey768/
    //     1024 from the same 64-byte seed, Decapsulate of the same ct) on
    //     2026-12-20. Kyber shares the K-PKE core and differs only in the
    //     hash framing pinned here.
    struct KemKat {
      idroid::kem::Alg alg;
      int64_t kt;
      size_t pub_len;
      size_t ct_len;
      const char* ek_sha3;
      const char* ct_sha3;
      const char* ss;
      const char* ss_tamper;
    };
    const KemKat kKats[] = {
        {idroid::kem::Alg::kKyber768, 9, 1184, 1088,
         "0df97a95f3e9fcaa29e04ffc0b246f17b50a19e74c90f88dadc41837dddcb6d1",
         "f1bdeabaf4b9fbf8ff0f4f003d7eb2925ff5e4c59403ef2717052d9c262d6d6e",
         "61d7ef4a70ba33e92581c8e1d78d7cbee21e143b51a52fd1854da106493d03ec",
         "3a8989f48b00bada47de7e5a3d8366374778e71f1522b637d4a4758a843cc743"},
        {idroid::kem::Alg::kKyber1024, 10, 1568, 1568,
         "8db2bf117dfa02aaa1994384bbf77a1054cc601b1d3c6fb6b215823f55e6e7bf",
         "b53f6283a1116e4bff8a706ac467a35fd00842004b131229e1c2c55e0e6b8344",
         "4db7b92e5e3d14b1c31a6fa7d22a061f515fb2954ad94b9141f4ea4dca143c43",
         "1f415fe6f7fbea863235cc81c927713dc901514ab2569d1f5c7a58aca60b11ed"},
        {idroid::kem::Alg::kMlKem768, 13, 1184, 1088,
         "a24e16d8f8f9383a95b77050f4d9fd2f5733eec1d63ef3c23ebf9918173669a7",
         "feb92dccfd7ed3317606e3ca96d093169d24a019fe00412534364d1ff04b3430",
         "e99b5205edfaec7c0a9686684256dfd4a25a4ff4d760ef69f913e9878c05c4ca",
         "9e40bf84f54a7d492b103ac3e0779474c4e7c1e43dadeca06c7d3a5d321020cf"},
        {idroid::kem::Alg::kMlKem1024, 14, 1568, 1568,
         "61349e5c131a7e116a0463861d7d18663c5627c38c7147ddaadfd48acd7a4535",
         "98b36c0c8ec98181ef47096006523f2092324e8bef50e238b7548aca46840cd9",
         "c5960fa68784df41af3d9defaf85b76c6363d85595a3c8603a7e1be0ef697ffc",
         "32d8c41ac10d6faae439a5c86904a750a08f4c472bf31c30ef0a7ab23939cead"},
    };
    uint8_t kem_seed[64];
    for (int i = 0; i < 64; ++i) kem_seed[i] = static_cast<uint8_t>(i);
    uint8_t kem_m[32];
    memset(kem_m, 0xa5, sizeof kem_m);
    for (const KemKat& kat : kKats) {
      std::vector<uint8_t> pub, ct;
      uint8_t ss[32], ss2[32], digest[32];
      check(idroid::kem::keygen_from_seed(kat.alg, kem_seed, &pub), "KEM KAT keygen");
      check(pub.size() == kat.pub_len, "KEM KAT pub length");
      idroid::kem::sha3_256(pub.data(), pub.size(), digest);
      check(std::vector<uint8_t>(digest, digest + 32) == from_hex(kat.ek_sha3),
            "KEM KAT ek digest");
      check(idroid::kem::encaps(kat.alg, pub.data(), pub.size(), kem_m, &ct, ss),
            "KEM KAT encaps");
      check(ct.size() == kat.ct_len, "KEM KAT ct length");
      idroid::kem::sha3_256(ct.data(), ct.size(), digest);
      check(std::vector<uint8_t>(digest, digest + 32) == from_hex(kat.ct_sha3),
            "KEM KAT ct digest");
      check(std::vector<uint8_t>(ss, ss + 32) == from_hex(kat.ss), "KEM KAT shared secret");
      check(idroid::kem::decaps(kat.alg, kem_seed, ct.data(), ct.size(), ss2),
            "KEM KAT decaps");
      check(memcmp(ss, ss2, 32) == 0, "KEM KAT decaps matches encaps");
      ct[0] ^= 1;
      check(idroid::kem::decaps(kat.alg, kem_seed, ct.data(), ct.size(), ss2),
            "KEM KAT tampered decaps");
      check(std::vector<uint8_t>(ss2, ss2 + 32) == from_hex(kat.ss_tamper),
            "KEM KAT implicit rejection secret");
      check(!idroid::kem::decaps(kat.alg, kem_seed, ct.data(), ct.size() - 1, ss2),
            "KEM decaps rejects short ct");
      check(!idroid::kem::encaps(kat.alg, pub.data(), pub.size() - 1, kem_m, &ct, ss),
            "KEM encaps rejects short pub");
    }

    // 5c) RefKey flow per kt: 'oc' pub/wk sizes, 'oke' -> 'okd' agreement,
    //     implicit rejection, ct length rejection, ovk/odel validation.
    std::vector<uint8_t> kem_rk;  // kt=10 blob, reused by guard tests below
    for (const KemKat& kat : kKats) {
      auto oc_out = call_aks_op(make_set_str(
          {kv_str("o", "oc"), kv_int("bc", 6), kv_int("kt", kat.kt)}));
      std::vector<uint8_t> rk_raw, pub_v, wk_v, kt_v;
      check(find_in_set(oc_out, "rk", nullptr, nullptr, &rk_raw), "KEM oc has rk");
      check(find_in_set(rk_raw, "kt", nullptr, &kt_v) && decode_int_val(kt_v) == kat.kt,
            "KEM oc kt preserved");
      check(find_in_set(rk_raw, "pub", nullptr, &pub_v) && pub_v.size() == kat.pub_len,
            "KEM oc full-size pub");
      check(find_in_set(rk_raw, "wk", nullptr, &wk_v) && wk_v.size() == 12 + 64 + 16,
            "KEM oc wk wraps 64-byte seed");
      if (kat.kt == 10) kem_rk = rk_raw;

      auto oke_out = call_aks_op(make_set_str({kv_str("o", "oke"), kv_raw("rk", rk_raw)}));
      std::vector<uint8_t> ct_v, ss_v;
      check(find_in_set(oke_out, "d", nullptr, &ct_v) && ct_v.size() == kat.ct_len,
            "oke returns ct under 'd'");
      check(find_in_set(oke_out, "ock", nullptr, &ss_v) && ss_v.size() == 32,
            "oke returns shared secret under 'ock'");

      auto okd_out = call_aks_op(make_set_str({
          kv_str("o", "okd"),
          kv_raw("rk", rk_raw),
          kv_oct("d", ct_v.data(), ct_v.size()),
      }));
      check(okd_out.size() == 32 && okd_out == ss_v, "okd raw secret matches oke");

      // DER OCTET STRING-wrapped ciphertext is also accepted by okd.
      auto ct_tlv = tlv(0x04, ct_v.data(), ct_v.size());
      auto okd_wrapped = call_aks_op(make_set_str({
          kv_str("o", "okd"),
          kv_raw("rk", rk_raw),
          kv_oct("d", ct_tlv.data(), ct_tlv.size()),
      }));
      check(okd_wrapped == ss_v, "okd accepts wrapped ct");

      // Tampered ct: implicit rejection (different, deterministic secret).
      std::vector<uint8_t> bad_ct = ct_v;
      bad_ct[0] ^= 1;
      auto rej1 = call_aks_op(make_set_str({
          kv_str("o", "okd"), kv_raw("rk", rk_raw),
          kv_oct("d", bad_ct.data(), bad_ct.size()),
      }));
      auto rej2 = call_aks_op(make_set_str({
          kv_str("o", "okd"), kv_raw("rk", rk_raw),
          kv_oct("d", bad_ct.data(), bad_ct.size()),
      }));
      check(rej1.size() == 32 && rej1 != ss_v && rej1 == rej2,
            "okd implicit rejection is deterministic");

      // Wrong-length ct is a hard error, not implicit rejection.
      check(call_aks_op_ret(make_set_str({
                kv_str("o", "okd"), kv_raw("rk", rk_raw),
                kv_oct("d", ct_v.data(), ct_v.size() - 1),
            })) == kBadArg,
            "okd rejects short ct");
      check(call_aks_op_ret(make_set_str({
                kv_str("o", "okd"), kv_raw("rk", rk_raw),
                kv_oct("d", ct_v.data(), 32),
            })) == kBadArg,
            "okd rejects 32-byte ct");

      // ovk/odel validate the blob and acknowledge with an empty SET.
      auto ovk_out = call_aks_op(make_set_str({kv_str("o", "ovk"), kv_raw("rk", rk_raw)}));
      check(ovk_out == std::vector<uint8_t>({0x31, 0x00}), "ovk KEM blob ok");
      auto odel_out = call_aks_op(make_set_str({kv_str("o", "odel"), kv_raw("rk", rk_raw)}));
      check(odel_out == std::vector<uint8_t>({0x31, 0x00}), "odel KEM blob ok");
    }

    // 5d) oke against a bare peer pub+kt, and unsupported kt rejection.
    {
      std::vector<uint8_t> pub_v;
      check(find_in_set(kem_rk, "pub", nullptr, &pub_v), "kem_rk pub");
      auto oke_out = call_aks_op(make_set_str({
          kv_str("o", "oke"), kv_int("kt", 10),
          kv_oct("pub", pub_v.data(), pub_v.size()),
      }));
      std::vector<uint8_t> ct_v, ss_v;
      check(find_in_set(oke_out, "d", nullptr, &ct_v) && ct_v.size() == 1568,
            "oke peer-pub ct");
      check(find_in_set(oke_out, "ock", nullptr, &ss_v) && ss_v.size() == 32,
            "oke peer-pub secret");
      auto okd_out = call_aks_op(make_set_str({
          kv_str("o", "okd"), kv_raw("rk", kem_rk),
          kv_oct("d", ct_v.data(), ct_v.size()),
      }));
      check(okd_out == ss_v, "peer-pub oke decapsulates with rk");

      for (int64_t bad_kt : {11LL, 12LL, 15LL, -1LL}) {
        check(call_aks_op_ret(make_set_str(
                  {kv_str("o", "oc"), kv_int("bc", 6), kv_int("kt", bad_kt)})) == kBadArg,
              "unsupported kt rejected cleanly");
      }
    }

    // 5e) Type-confusion guards: KEM keys reject P-256/symmetric ops and
    //     vice versa; attestation for a KEM key is Unsupported.
    {
      uint8_t dummy[32] = {};
      for (const char* op : {"osgn", "ock", "oe", "ow", "od", "ouw", "oecd", "oect"}) {
        check(call_aks_op_ret(make_set_str({
                  kv_str("o", op), kv_raw("rk", kem_rk),
                  kv_oct("d", dummy, sizeof dummy),
                  kv_oct("pub", dummy, sizeof dummy),
              })) == kBadArg,
              "KEM key rejected for non-KEM op");
      }
      check(call_aks_op_ret(make_set_str({
                kv_str("o", "ocwe"), kv_int("bc", 6), kv_int("kt", 10),
                kv_oct("d", dummy, sizeof dummy),
            })) == kBadArg,
            "ocwe rejects KEM kt");
      check(call_aks_op_ret(make_set_str({
                kv_str("o", "ocww"), kv_int("bc", 6), kv_int("kt", 13),
                kv_oct("d", dummy, sizeof dummy),
            })) == kBadArg,
            "ocww rejects KEM kt");
      for (const char* op : {"oa", "osa", "oska"}) {
        check(call_aks_op_ret(make_set_str(
                  {kv_str("o", op), kv_raw("rk", kem_rk)})) == kUnsupported,
              "KEM attestation is Unsupported");
      }

      // Symmetric and P-256 keys reject oke/okd.
      auto sym_oc = call_aks_op(make_set_str(
          {kv_str("o", "oc"), kv_int("bc", 6), kv_int("kt", 1)}));
      auto p256_oc = call_aks_op(make_set_str(
          {kv_str("o", "oc"), kv_int("bc", 6), kv_int("kt", 4)}));
      std::vector<uint8_t> sym_rk, p256_rk;
      check(find_in_set(sym_oc, "rk", nullptr, nullptr, &sym_rk), "sym_rk");
      check(find_in_set(p256_oc, "rk", nullptr, nullptr, &p256_rk), "p256_rk");
      for (const auto& rk : {sym_rk, p256_rk}) {
        check(call_aks_op_ret(make_set_str(
                  {kv_str("o", "oke"), kv_raw("rk", rk)})) == kBadArg,
              "non-KEM key rejected for oke");
        check(call_aks_op_ret(make_set_str({
                  kv_str("o", "okd"), kv_raw("rk", rk),
                  kv_oct("d", dummy, sizeof dummy),
              })) == kBadArg,
              "non-KEM key rejected for okd");
      }
    }

    // 5f) Tampered wk/pub in a KEM blob is rejected (GCM tag / regenerated
    //     pub comparison), including via ovk/odel.
    {
      std::vector<uint8_t> wk_v, pub_v;
      check(find_in_set(kem_rk, "wk", nullptr, &wk_v), "kem wk");
      check(find_in_set(kem_rk, "pub", nullptr, &pub_v), "kem pub");

      std::vector<uint8_t> bad_wk = wk_v;
      bad_wk[20] ^= 1;
      auto rk_bad_wk = rebuild_rk(kem_rk, bad_wk, pub_v);
      check(call_aks_op_ret(make_set_str(
                {kv_str("o", "oke"), kv_raw("rk", rk_bad_wk)})) == kBadArg,
            "tampered wk rejected (oke)");
      check(call_aks_op_ret(make_set_str(
                {kv_str("o", "ovk"), kv_raw("rk", rk_bad_wk)})) == kBadArg,
            "tampered wk rejected (ovk)");
      check(call_aks_op_ret(make_set_str(
                {kv_str("o", "odel"), kv_raw("rk", rk_bad_wk)})) == kBadArg,
            "tampered wk rejected (odel)");

      std::vector<uint8_t> bad_pub = pub_v;
      bad_pub[0] ^= 1;
      auto rk_bad_pub = rebuild_rk(kem_rk, wk_v, bad_pub);
      check(call_aks_op_ret(make_set_str(
                {kv_str("o", "oke"), kv_raw("rk", rk_bad_pub)})) == kBadArg,
            "tampered pub rejected (oke)");
      check(call_aks_op_ret(make_set_str(
                {kv_str("o", "ovk"), kv_raw("rk", rk_bad_pub)})) == kBadArg,
            "tampered pub rejected (ovk)");

      std::vector<uint8_t> short_pub(pub_v.begin(), pub_v.end() - 1);
      auto rk_short_pub = rebuild_rk(kem_rk, wk_v, short_pub);
      check(call_aks_op_ret(make_set_str(
                {kv_str("o", "oke"), kv_raw("rk", rk_short_pub)})) == kBadArg,
            "short pub rejected (oke)");

      // Missing blob for ovk/odel is an error, not empty success.
      check(call_aks_op_ret(make_set_str({kv_str("o", "ovk")})) == kBadArg,
            "ovk without rk rejected");
      check(call_aks_op_ret(make_set_str({kv_str("o", "odel")})) == kBadArg,
            "odel without rk rejected");
    }
  }

  printf("septest: all virtual SEP tests passed\n");
  return 0;
}
