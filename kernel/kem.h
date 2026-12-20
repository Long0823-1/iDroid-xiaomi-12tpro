// SPDX-License-Identifier: GPL-3.0-or-later

// Clean-room software KEM for the virtual SEP: CRYSTALS-Kyber round-3
// (Kyber-768 / Kyber-1024) and FIPS 203 ML-KEM (ML-KEM-768 / ML-KEM-1024).
//
// Implemented from the algorithm specifications (Kyber round-3 submission
// specification; FIPS 203) only: Keccak-f[1600], SHA3-256/512, SHAKE128/256,
// and the shared K-PKE core (module-LWE over R_q = Z_3329[x]/(x^256+1)).
// The two families share the K-PKE core and differ only in hash framing,
// selected by a flag:
//   * key generation: ML-KEM hashes G(d || k) with the module rank k as a
//     domain-separation byte; Kyber hashes G(d).
//   * encapsulation: ML-KEM uses K = Kbar directly; Kyber derives
//     K = SHAKE256(Kbar || H(ct), 32).
//   * implicit rejection: ML-KEM uses K = SHAKE256(z || ct, 32); Kyber uses
//     K = SHAKE256(z || H(ct), 32).
//
// Secret material is the 64-byte seed (d || z) for both families; the
// expanded decapsulation key is regenerated from the seed on demand and is
// never stored. Public keys are 1184 (768) / 1568 (1024) bytes, ciphertexts
// 1088 (768) / 1568 (1024) bytes, shared secrets 32 bytes.
//
// This is a straightforward, non-optimized implementation: the NTT and its
// inverse are evaluated directly from their definitions (FIPS 203
// Algorithms 9/10 semantics) with naive O(n^2) sums, which keeps the code
// auditable. It is not constant-time with respect to secret-dependent
// rejection sampling in SampleNTT (public rho only) or CBD bit sums; the
// re-encryption comparison in decapsulation is constant-time.
#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <utility>
#include <vector>

namespace idroid::kem {

enum class Alg { kKyber768, kKyber1024, kMlKem768, kMlKem1024 };

struct Params {
  int k;           // module rank: 3 (768) or 4 (1024)
  int du;          // ciphertext u compression bits
  int dv;          // ciphertext v compression bits
  bool mlkem;      // FIPS 203 framing (true) vs Kyber round-3 framing
  size_t pub_len;  // encapsulation key bytes
  size_t ct_len;   // ciphertext bytes
};

inline Params params(Alg alg) {
  switch (alg) {
    case Alg::kKyber768: return {3, 10, 4, false, 1184, 1088};
    case Alg::kKyber1024: return {4, 11, 5, false, 1568, 1568};
    case Alg::kMlKem768: return {3, 10, 4, true, 1184, 1088};
    case Alg::kMlKem1024: return {4, 11, 5, true, 1568, 1568};
  }
  return {3, 10, 4, false, 1184, 1088};
}

// AppleKeyStore RefKey key-type (kt) mapping for SEP KEM keys.
inline bool alg_from_kt(int64_t kt, Alg* alg_out) {
  switch (kt) {
    case 9: *alg_out = Alg::kKyber768; return true;
    case 10: *alg_out = Alg::kKyber1024; return true;
    case 13: *alg_out = Alg::kMlKem768; return true;
    case 14: *alg_out = Alg::kMlKem1024; return true;
    default: return false;
  }
}

inline bool is_kem_kt(int64_t kt) {
  Alg alg;
  return alg_from_kt(kt, &alg);
}

namespace detail {

// ---------------------------------------------------------------------------
// Keccak-f[1600] sponge (FIPS 202): SHA3-256/512 and SHAKE128/256.
// ---------------------------------------------------------------------------
inline uint64_t rotl64(uint64_t x, unsigned n) {
  return n ? ((x << n) | (x >> (64 - n))) : x;
}

inline void keccak_f1600(uint64_t st[25]) {
  static constexpr uint64_t kRc[24] = {
      0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
      0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
      0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
      0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
      0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
      0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
      0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
      0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
  };
  // Rotation offsets r[x][y] and lane permutation pi, flattened as [x + 5y].
  static constexpr unsigned kRot[25] = {
      0, 1, 62, 28, 27,   // y = 0
      36, 44, 6, 55, 20,  // y = 1
      3, 10, 43, 25, 39,  // y = 2
      41, 45, 15, 21, 8,  // y = 3
      18, 2, 61, 56, 14,  // y = 4
  };
  static constexpr unsigned kPi[25] = {
      0, 10, 20, 5, 15,   // destination index for source lane x + 5y
      16, 1, 11, 21, 6,
      7, 17, 2, 12, 22,
      23, 8, 18, 3, 13,
      14, 24, 9, 19, 4,
  };
  for (int round = 0; round < 24; ++round) {
    uint64_t c[5], d[5], b[25];
    for (int x = 0; x < 5; ++x)
      c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
    for (int x = 0; x < 5; ++x) d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
    for (int i = 0; i < 25; ++i) st[i] ^= d[i % 5];
    for (int i = 0; i < 25; ++i) b[kPi[i]] = rotl64(st[i], kRot[i]);
    for (int y = 0; y < 5; ++y) {
      for (int x = 0; x < 5; ++x) {
        st[x + 5 * y] = b[x + 5 * y] ^
                        ((~b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y]);
      }
    }
    st[0] ^= kRc[round];
  }
}

// One-shot sponge: absorb `in`, apply pad10*1 with the given domain suffix
// byte (0x06 for SHA3, 0x1f for SHAKE), squeeze `out_len` bytes.
inline void sponge(size_t rate, uint8_t suffix, const uint8_t* in, size_t in_len,
                   uint8_t* out, size_t out_len) {
  uint64_t st[25] = {};
  auto absorb_block = [&](const uint8_t* blk, size_t len) {
    for (size_t i = 0; i < len; ++i)
      st[i / 8] ^= static_cast<uint64_t>(blk[i]) << (8 * (i % 8));
    keccak_f1600(st);
  };
  while (in_len >= rate) {
    absorb_block(in, rate);
    in += rate;
    in_len -= rate;
  }
  uint8_t last[200] = {};
  if (in_len) memcpy(last, in, in_len);
  last[in_len] = suffix;
  last[rate - 1] |= 0x80;
  absorb_block(last, rate);
  while (out_len > 0) {
    const size_t take = out_len < rate ? out_len : rate;
    for (size_t i = 0; i < take; ++i)
      out[i] = static_cast<uint8_t>(st[i / 8] >> (8 * (i % 8)));
    out += take;
    out_len -= take;
    if (out_len) keccak_f1600(st);
  }
}

inline void secure_zero(void* p, size_t n) {
  volatile uint8_t* v = static_cast<volatile uint8_t*>(p);
  while (n--) *v++ = 0;
}

// ---------------------------------------------------------------------------
// Polynomial arithmetic over R_q, q = 3329, n = 256.
// ---------------------------------------------------------------------------
constexpr int32_t kQ = 3329;
constexpr int kN = 256;
using Poly = std::array<int32_t, kN>;

inline int32_t mod_q(int64_t x) {
  int64_t r = x % kQ;
  return static_cast<int32_t>(r < 0 ? r + kQ : r);
}

inline unsigned bitrev7(unsigned i) {
  unsigned r = 0;
  for (int t = 0; t < 7; ++t) r = (r << 1) | ((i >> t) & 1u);
  return r;
}

// gamma_i = zeta^(2*BitRev7(i)+1), zeta = 17 (primitive 256th root of unity).
inline const std::array<int32_t, 128>& gamma_table() {
  static const std::array<int32_t, 128> table = [] {
    std::array<int32_t, 128> t{};
    for (int i = 0; i < 128; ++i) {
      int32_t g = 1;
      const unsigned e = 2 * bitrev7(static_cast<unsigned>(i)) + 1;
      for (unsigned u = 0; u < e; ++u) g = (g * 17) % kQ;
      t[static_cast<size_t>(i)] = g;
    }
    return t;
  }();
  return table;
}

inline int32_t gamma_i(int i) { return gamma_table()[static_cast<size_t>(i)]; }

// gamma_i^-1 table (Fermat inverse of each gamma_i).
inline const std::array<int32_t, 128>& gamma_inv_table() {
  static const std::array<int32_t, 128> table = [] {
    std::array<int32_t, 128> t{};
    for (int i = 0; i < 128; ++i) {
      int64_t r = 1, base = gamma_i(i);
      for (int e = kQ - 2; e > 0; e >>= 1) {
        if (e & 1) r = (r * base) % kQ;
        base = (base * base) % kQ;
      }
      t[static_cast<size_t>(i)] = static_cast<int32_t>(r);
    }
    return t;
  }();
  return table;
}

// NTT from its definition: for each i, the pair (f_hat[2i], f_hat[2i+1]) is
// f mod (x^2 - gamma_i) written as a + b*x, i.e.
//   a = sum_j f[2j]   * gamma_i^j
//   b = sum_j f[2j+1] * gamma_i^j
inline Poly ntt(const Poly& f) {
  Poly out{};
  for (int i = 0; i < 128; ++i) {
    const int32_t g = gamma_i(i);
    int64_t a = 0, b = 0;
    for (int j = 127; j >= 0; --j) {
      a = (a * g + f[2 * j]) % kQ;
      b = (b * g + f[2 * j + 1]) % kQ;
    }
    out[2 * i] = mod_q(a);
    out[2 * i + 1] = mod_q(b);
  }
  return out;
}

// Inverse NTT: the gamma_i are exactly the odd powers of zeta, i.e. the
// roots of y^128 + 1, so even/odd parts interpolate by the orthogonality
// sum_i gamma_i^(j-l) = 128 * [j == l] (mod q). 128^-1 mod 3329 = 3303.
inline Poly intt(const Poly& fh) {
  constexpr int32_t kInv128 = 3303;
  const auto& gamma_inv = gamma_inv_table();
  int64_t ea[128] = {};
  int64_t ob[128] = {};
  for (int i = 0; i < 128; ++i) {
    int64_t w = 1;  // gamma_i^-j, iterated over j
    for (int j = 0; j < 128; ++j) {
      ea[j] = (ea[j] + fh[2 * i] * w) % kQ;
      ob[j] = (ob[j] + fh[2 * i + 1] * w) % kQ;
      w = (w * gamma_inv[static_cast<size_t>(i)]) % kQ;
    }
  }
  Poly out{};
  for (int j = 0; j < 128; ++j) {
    out[2 * j] = mod_q(ea[j] * kInv128);
    out[2 * j + 1] = mod_q(ob[j] * kInv128);
  }
  return out;
}

// Pointwise multiplication in the NTT domain (base-case multiply mod
// x^2 - gamma_i for each pair).
inline Poly mul_ntt(const Poly& a, const Poly& b) {
  Poly out{};
  for (int i = 0; i < 128; ++i) {
    const int64_t g = gamma_i(i);
    const int64_t a0 = a[2 * i], a1 = a[2 * i + 1];
    const int64_t b0 = b[2 * i], b1 = b[2 * i + 1];
    out[2 * i] = mod_q(a0 * b0 + a1 * b1 * g);
    out[2 * i + 1] = mod_q(a0 * b1 + a1 * b0);
  }
  return out;
}

inline Poly add_poly(const Poly& a, const Poly& b) {
  Poly out{};
  for (int i = 0; i < kN; ++i) out[i] = mod_q(a[i] + b[i]);
  return out;
}

inline Poly sub_poly(const Poly& a, const Poly& b) {
  Poly out{};
  for (int i = 0; i < kN; ++i) out[i] = mod_q(a[i] - b[i]);
  return out;
}

// SampleNTT: rejection-sample NTT-domain coefficients from
// SHAKE128(rho || j || i). The XOF stream is generated in blocks; 3 bytes
// yield two 12-bit candidates. (rho is public, so the data-dependent
// rejection loop leaks nothing secret.)
inline Poly sample_ntt(const uint8_t rho[32], uint8_t j, uint8_t i) {
  uint8_t input[34];
  memcpy(input, rho, 32);
  input[32] = j;
  input[33] = i;
  // Expected stream use is ~504 bytes; generate generously and extend the
  // (deterministic) XOF output if a pathological rho ever needs more.
  std::vector<uint8_t> stream(3 * 512);
  sponge(168, 0x1f, input, sizeof input, stream.data(), stream.size());
  Poly out{};
  int filled = 0;
  size_t pos = 0;
  while (filled < kN) {
    if (pos + 3 > stream.size()) {
      std::vector<uint8_t> bigger(stream.size() + 3 * 256);
      sponge(168, 0x1f, input, sizeof input, bigger.data(), bigger.size());
      stream.swap(bigger);
    }
    const uint32_t b0 = stream[pos], b1 = stream[pos + 1], b2 = stream[pos + 2];
    pos += 3;
    const uint32_t d1 = b0 + 256 * (b1 & 0x0f);
    const uint32_t d2 = (b1 >> 4) + 16 * b2;
    if (d1 < static_cast<uint32_t>(kQ)) out[filled++] = static_cast<int32_t>(d1);
    if (d2 < static_cast<uint32_t>(kQ) && filled < kN)
      out[filled++] = static_cast<int32_t>(d2);
  }
  return out;
}

// SamplePolyCBD with eta = 2 (both 768 and 1024 parameter sets), from
// PRF(sigma, nonce) = SHAKE256(sigma || nonce, 128).
inline Poly sample_cbd_eta2(const uint8_t sigma[32], uint8_t nonce) {
  uint8_t input[33];
  memcpy(input, sigma, 32);
  input[32] = nonce;
  uint8_t buf[128];
  sponge(136, 0x1f, input, sizeof input, buf, sizeof buf);
  Poly out{};
  for (int i = 0; i < kN; ++i) {
    // 4 bits per coefficient, LSB-first: coeff = (b0+b1) - (b2+b3).
    const unsigned byte_idx = static_cast<unsigned>(i) / 2;
    const unsigned shift = (static_cast<unsigned>(i) % 2) * 4;
    const unsigned nib = (buf[byte_idx] >> shift) & 0x0f;
    const int a = static_cast<int>((nib & 1) + ((nib >> 1) & 1));
    const int b = static_cast<int>(((nib >> 2) & 1) + ((nib >> 3) & 1));
    out[i] = mod_q(a - b);
  }
  secure_zero(buf, sizeof buf);
  return out;
}

// ByteEncode_d / ByteDecode_d: d bits per coefficient, LSB-first.
inline void encode_polys(const Poly* polys, int count, int d, uint8_t* out) {
  memset(out, 0, static_cast<size_t>(count) * 32 * static_cast<size_t>(d));
  size_t bitpos = 0;
  for (int p = 0; p < count; ++p) {
    for (int i = 0; i < kN; ++i) {
      const uint32_t v = static_cast<uint32_t>(polys[p][i]);
      for (int t = 0; t < d; ++t, ++bitpos) {
        if ((v >> t) & 1u) out[bitpos / 8] |= static_cast<uint8_t>(1u << (bitpos % 8));
      }
    }
  }
}

inline void decode_polys(const uint8_t* in, int count, int d, Poly* polys) {
  size_t bitpos = 0;
  for (int p = 0; p < count; ++p) {
    for (int i = 0; i < kN; ++i) {
      uint32_t v = 0;
      for (int t = 0; t < d; ++t, ++bitpos) {
        v |= static_cast<uint32_t>((in[bitpos / 8] >> (bitpos % 8)) & 1u) << t;
      }
      polys[p][i] = static_cast<int32_t>(v);
    }
  }
}

inline int32_t compress_coeff(int32_t x, int d) {
  // round(2^d / q * x) mod 2^d
  const uint32_t v = (static_cast<uint32_t>(x) << (d + 1)) + static_cast<uint32_t>(kQ);
  return static_cast<int32_t>((v / (2u * static_cast<uint32_t>(kQ))) &
                              ((1u << d) - 1u));
}

inline int32_t decompress_coeff(int32_t y, int d) {
  // round(q / 2^d * y)
  return static_cast<int32_t>(
      (static_cast<uint32_t>(kQ) * static_cast<uint32_t>(y) + (1u << (d - 1))) >> d);
}

inline Poly compress_poly(const Poly& p, int d) {
  Poly out{};
  for (int i = 0; i < kN; ++i) out[i] = compress_coeff(p[i], d);
  return out;
}

inline Poly decompress_poly(const Poly& p, int d) {
  Poly out{};
  for (int i = 0; i < kN; ++i) out[i] = decompress_coeff(p[i], d);
  return out;
}

// ---------------------------------------------------------------------------
// K-PKE core shared by Kyber round-3 and ML-KEM.
// ---------------------------------------------------------------------------
struct ExpandedKey {
  std::vector<uint8_t> ek;    // encapsulation (public) key
  std::array<Poly, 4> s_hat;  // NTT-domain secret vector
};

inline ExpandedKey kpke_keygen(const Params& prm, const uint8_t rho[32],
                               const uint8_t sigma[32]) {
  const int k = prm.k;
  std::array<Poly, 4> s_hat{}, t_hat{};
  for (int i = 0; i < k; ++i) s_hat[i] = ntt(sample_cbd_eta2(sigma, static_cast<uint8_t>(i)));
  for (int i = 0; i < k; ++i) {
    Poly acc{};
    acc.fill(0);
    for (int j = 0; j < k; ++j) {
      // A[i][j] = SampleNTT(rho || j || i)
      acc = add_poly(acc, mul_ntt(sample_ntt(rho, static_cast<uint8_t>(j),
                                             static_cast<uint8_t>(i)),
                                  s_hat[j]));
    }
    const Poly e_hat = ntt(sample_cbd_eta2(sigma, static_cast<uint8_t>(k + i)));
    t_hat[i] = add_poly(acc, e_hat);
  }
  ExpandedKey out;
  out.ek.assign(384 * static_cast<size_t>(k) + 32, 0);
  encode_polys(t_hat.data(), k, 12, out.ek.data());
  memcpy(out.ek.data() + 384 * static_cast<size_t>(k), rho, 32);
  out.s_hat = s_hat;
  return out;
}

// K-PKE.Encrypt(ek, m, r): deterministic given message m and coins r.
inline std::vector<uint8_t> kpke_encrypt(const Params& prm, const uint8_t* ek,
                                         const uint8_t m[32], const uint8_t r[32]) {
  const int k = prm.k;
  std::array<Poly, 4> t_hat{};
  decode_polys(ek, k, 12, t_hat.data());
  const uint8_t* rho = ek + 384 * static_cast<size_t>(k);

  std::array<Poly, 4> r_hat{};
  for (int i = 0; i < k; ++i) r_hat[i] = ntt(sample_cbd_eta2(r, static_cast<uint8_t>(i)));

  std::array<Poly, 4> u{};
  for (int i = 0; i < k; ++i) {
    Poly acc{};
    acc.fill(0);
    for (int j = 0; j < k; ++j) {
      // (A^T)[i][j] = A[j][i] = SampleNTT(rho || i || j)
      acc = add_poly(acc, mul_ntt(sample_ntt(rho, static_cast<uint8_t>(i),
                                             static_cast<uint8_t>(j)),
                                  r_hat[j]));
    }
    const Poly e1 = sample_cbd_eta2(r, static_cast<uint8_t>(k + i));
    u[i] = add_poly(intt(acc), e1);
  }
  Poly acc{};
  acc.fill(0);
  for (int j = 0; j < k; ++j) acc = add_poly(acc, mul_ntt(t_hat[j], r_hat[j]));
  const Poly e2 = sample_cbd_eta2(r, static_cast<uint8_t>(2 * k));
  Poly mu{};
  for (int i = 0; i < kN; ++i)
    mu[i] = ((m[i / 8] >> (i % 8)) & 1) ? 1665 : 0;  // Decompress_1(bit)
  const Poly v = add_poly(add_poly(intt(acc), e2), mu);

  std::array<Poly, 4> u_comp{};
  for (int i = 0; i < k; ++i) u_comp[i] = compress_poly(u[i], prm.du);
  const Poly v_comp = compress_poly(v, prm.dv);
  std::vector<uint8_t> ct(prm.ct_len, 0);
  encode_polys(u_comp.data(), k, prm.du, ct.data());
  encode_polys(&v_comp, 1, prm.dv, ct.data() + 32 * static_cast<size_t>(prm.du * k));
  return ct;
}

// K-PKE.Decrypt(s_hat, ct) -> m.
inline void kpke_decrypt(const Params& prm, const std::array<Poly, 4>& s_hat,
                         const uint8_t* ct, uint8_t m_out[32]) {
  const int k = prm.k;
  std::array<Poly, 4> u{};
  decode_polys(ct, k, prm.du, u.data());
  for (int i = 0; i < k; ++i) u[i] = decompress_poly(u[i], prm.du);
  Poly v{};
  decode_polys(ct + 32 * static_cast<size_t>(prm.du * k), 1, prm.dv, &v);
  v = decompress_poly(v, prm.dv);

  Poly acc{};
  acc.fill(0);
  for (int j = 0; j < k; ++j) acc = add_poly(acc, mul_ntt(s_hat[j], ntt(u[j])));
  const Poly w = sub_poly(v, intt(acc));
  memset(m_out, 0, 32);
  for (int i = 0; i < kN; ++i) {
    if (compress_coeff(w[i], 1)) m_out[i / 8] |= static_cast<uint8_t>(1u << (i % 8));
  }
}

inline void hash_h(const uint8_t* in, size_t len, uint8_t out[32]) {
  sponge(136, 0x06, in, len, out, 32);  // SHA3-256
}

inline void hash_g(const uint8_t* in, size_t len, uint8_t out64[64]) {
  sponge(72, 0x06, in, len, out64, 64);  // SHA3-512
}

// Expand the 64-byte seed (d || z) into (ek, s_hat); z is used separately
// for implicit rejection.
inline ExpandedKey expand_seed(const Params& prm, const uint8_t seed[64]) {
  uint8_t g_in[33];
  memcpy(g_in, seed, 32);  // d
  size_t g_len = 32;
  if (prm.mlkem) g_in[g_len++] = static_cast<uint8_t>(prm.k);  // domain byte
  uint8_t rho_sigma[64];
  hash_g(g_in, g_len, rho_sigma);
  ExpandedKey out = kpke_keygen(prm, rho_sigma, rho_sigma + 32);
  secure_zero(rho_sigma, sizeof rho_sigma);
  return out;
}

}  // namespace detail

// ---------------------------------------------------------------------------
// Public one-shot hash helpers (also used by tests).
// ---------------------------------------------------------------------------
inline void sha3_256(const uint8_t* in, size_t len, uint8_t out[32]) {
  detail::sponge(136, 0x06, in, len, out, 32);
}
inline void sha3_512(const uint8_t* in, size_t len, uint8_t out[64]) {
  detail::sponge(72, 0x06, in, len, out, 64);
}
inline void shake128(const uint8_t* in, size_t len, uint8_t* out, size_t out_len) {
  detail::sponge(168, 0x1f, in, len, out, out_len);
}
inline void shake256(const uint8_t* in, size_t len, uint8_t* out, size_t out_len) {
  detail::sponge(136, 0x1f, in, len, out, out_len);
}

// Key generation from the 64-byte seed (d || z): writes the public
// (encapsulation) key. The seed itself is the stored secret material.
inline bool keygen_from_seed(Alg alg, const uint8_t seed[64],
                             std::vector<uint8_t>* pub_out) {
  if (!seed || !pub_out) return false;
  detail::ExpandedKey expanded = detail::expand_seed(params(alg), seed);
  *pub_out = std::move(expanded.ek);
  return pub_out->size() == params(alg).pub_len;
}

// Encapsulation with explicit message randomness m (32 bytes), so callers
// supply OS randomness and tests can pin deterministic vectors. Validates
// the public-key length and that all t coefficients are reduced mod q
// (FIPS 203 encapsulation-key check).
inline bool encaps(Alg alg, const uint8_t* pub, size_t pub_len, const uint8_t m[32],
                   std::vector<uint8_t>* ct_out, uint8_t ss_out[32]) {
  const Params prm = params(alg);
  if (!pub || !m || !ct_out || !ss_out || pub_len != prm.pub_len) return false;
  std::array<detail::Poly, 4> t_hat{};
  detail::decode_polys(pub, prm.k, 12, t_hat.data());
  for (int i = 0; i < prm.k; ++i)
    for (int j = 0; j < detail::kN; ++j)
      if (t_hat[i][j] >= detail::kQ) return false;

  uint8_t h_ek[32];
  detail::hash_h(pub, pub_len, h_ek);
  uint8_t g_in[64];
  memcpy(g_in, m, 32);
  memcpy(g_in + 32, h_ek, 32);
  uint8_t kbar_r[64];
  detail::hash_g(g_in, sizeof g_in, kbar_r);  // (Kbar, r) = G(m || H(ek))

  *ct_out = detail::kpke_encrypt(prm, pub, m, kbar_r + 32);
  if (prm.mlkem) {
    memcpy(ss_out, kbar_r, 32);  // K = Kbar
  } else {
    uint8_t h_ct[32];
    detail::hash_h(ct_out->data(), ct_out->size(), h_ct);
    uint8_t kdf_in[64];
    memcpy(kdf_in, kbar_r, 32);
    memcpy(kdf_in + 32, h_ct, 32);
    shake256(kdf_in, sizeof kdf_in, ss_out, 32);  // K = KDF(Kbar || H(ct))
    detail::secure_zero(kdf_in, sizeof kdf_in);
  }
  detail::secure_zero(kbar_r, sizeof kbar_r);
  return true;
}

// Decapsulation from the 64-byte seed (d || z) with implicit rejection:
// a ciphertext that does not re-encrypt to itself yields a pseudorandom
// secret derived from z instead of an error.
inline bool decaps(Alg alg, const uint8_t seed[64], const uint8_t* ct, size_t ct_len,
                   uint8_t ss_out[32]) {
  const Params prm = params(alg);
  if (!seed || !ct || !ss_out || ct_len != prm.ct_len) return false;
  detail::ExpandedKey expanded = detail::expand_seed(prm, seed);

  uint8_t m_prime[32];
  detail::kpke_decrypt(prm, expanded.s_hat, ct, m_prime);

  uint8_t h_ek[32];
  detail::hash_h(expanded.ek.data(), expanded.ek.size(), h_ek);
  uint8_t g_in[64];
  memcpy(g_in, m_prime, 32);
  memcpy(g_in + 32, h_ek, 32);
  uint8_t kbar_r[64];
  detail::hash_g(g_in, sizeof g_in, kbar_r);

  const std::vector<uint8_t> ct_prime =
      detail::kpke_encrypt(prm, expanded.ek.data(), m_prime, kbar_r + 32);
  uint8_t diff = 0;
  for (size_t i = 0; i < ct_len; ++i) diff |= static_cast<uint8_t>(ct[i] ^ ct_prime[i]);
  const bool match = (diff == 0);

  if (prm.mlkem) {
    if (match) {
      memcpy(ss_out, kbar_r, 32);
    } else {
      // K = J(z || ct) = SHAKE256(z || ct, 32)
      std::vector<uint8_t> j_in(32 + ct_len);
      memcpy(j_in.data(), seed + 32, 32);  // z
      memcpy(j_in.data() + 32, ct, ct_len);
      shake256(j_in.data(), j_in.size(), ss_out, 32);
      detail::secure_zero(j_in.data(), j_in.size());
    }
  } else {
    uint8_t h_ct[32];
    detail::hash_h(ct, ct_len, h_ct);
    uint8_t kdf_in[64];
    memcpy(kdf_in, match ? kbar_r : seed + 32, 32);  // Kbar or z
    memcpy(kdf_in + 32, h_ct, 32);
    shake256(kdf_in, sizeof kdf_in, ss_out, 32);  // K = KDF(Kbar|z || H(ct))
    detail::secure_zero(kdf_in, sizeof kdf_in);
  }
  detail::secure_zero(m_prime, sizeof m_prime);
  detail::secure_zero(kbar_r, sizeof kbar_r);
  return true;
}

}  // namespace idroid::kem
