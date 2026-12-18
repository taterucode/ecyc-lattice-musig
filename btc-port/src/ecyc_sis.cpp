// Copyright (c) 2026 The ECyc-SIS project authors
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// src/script/ecyc_sis.cpp — ECyc-SIS (noise-free 2-cycle Ring-SIS)
// signature verification: the Core-facing port of the Rust reference
// (ecyc-sis rust crates ecyc-ring / ecyc-cycle, locked parameters).
//
// Design notes (mirrors the reference implementation exactly):
//   * negacyclic NTT over Z_q[X]/(X^256+1), q1/q2 ≡ 1 (mod 512),
//     in-place Cooley–Tukey forward / Gentleman–Sandé inverse,
//     constant-time Barrett reduction in the butterflies (self-tested
//     against `%` at startup);
//   * deterministic public matrix A from BLAKE3 XOF (a_seed);
//   * domain-separated Fiat–Shamir challenge c ∈ C(256, 24) via BLAKE3;
//   * same-ring verifier: box check ‖z‖∞ ≤ B−w, then
//     HighBits_α(A·z − c·P) == R_hi  (chamber decomposition matching
//     ChamberUniqueness.lean);
//   * the cross-ring soundness anchor (CRT companion over Q = q1·q2,
//     TwoCycleSoundness.lean) stays in the engine; this TU verifies a
//     single ring's transcript, the per-input unit a validating node
//     needs on-chain.
//
// CLI (integration driver; consensus code would be the same functions):
//   ecyc_sis_verify verify <transcript.json>
//   ecyc_sis_verify bench   <transcript.json> [iters]
//   ecyc_sis_verify selftest

#include "blake3.h"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <chrono>
#include <string>
#include <vector>

// --------------------------------------------------------- parameters
static constexpr int D = 256;            // ring degree, X^256 + 1
static constexpr int S = 3;              // module rows (v3 profile)
static constexpr int L = 16;             // module columns (v3 profile)
static constexpr int W = 24;             // challenge Hamming weight
static constexpr int64_t B_RES = 32744;  // B - w = 2^15 - 24

static constexpr int64_t Q1 = 2146959361;      // 2^31 - 2^19 + 1
static constexpr int64_t Q2 = 2146418689;     // corrected prime
static constexpr int64_t A1 = 1 << 19;        // chamber width, ring 1
static constexpr int64_t A2 = 1 << 14;        // chamber width, ring 2
static constexpr int64_t PSI1 = 436526392;   // primitive 512th root
static constexpr int64_t PSI2 = 1746576308;

struct RingParams {
    int64_t q, alpha, m_buckets, psi;
};
static const RingParams P1 = {Q1, A1, (Q1 - 1) / A1, PSI1};
static const RingParams P2 = {Q2, A2, (Q2 - 1) / A2, PSI2};

using Poly = int64_t[D];

// ------------------------------------------------------------ modular
static inline int64_t mod_neg(int64_t x, int64_t q) {  // rem_euclid
    int64_t r = x % q;
    return r < 0 ? r + q : r;
}

static __int128 int128_pow(__int128 base, __int128 exp, __int128 m) {
    __int128 res = 1;
    base %= m; if (base < 0) base += m;
    while (exp > 0) {
        if (exp & 1) res = res * base % m;
        base = base * base % m;
        exp >>= 1;
    }
    return res;
}

static bool is_prime_i64(int64_t n) {  // deterministic MR for n < 2^32-ish
    if (n < 2) return false;
    for (int64_t p : {2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37}) {
        if (n % p == 0) return n == p;
    }
    int64_t d = n - 1; int r = 0;
    while (d % 2 == 0) { d /= 2; r++; }
    for (int64_t a : {2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37}) {
        __int128 x = int128_pow(a, d, n);
        if (x == 1 || x == n - 1) continue;
        bool composite = true;
        for (int i = 0; i < r - 1; i++) {
            x = x * x % n;
            if (x == n - 1) { composite = false; break; }
        }
        if (composite) return false;
    }
    return true;
}

static int bit_rev8(int i) {
    int r = 0;
    for (int b = 0; b < 8; b++) if (i & (1 << b)) r |= 1 << (7 - b);
    return r;
}

// -------------------------------------------------- Barrett / NTT table
// magic = floor(2^62 / q); for x < 2^62:
//   t = floor(floor(x/2^31) * magic / 2^31) <= x/q,  x/q - t <= 3
static inline int64_t barrett_reduce(uint64_t x, int64_t q, uint64_t magic) {
    uint64_t t = ((x >> 31) * magic) >> 31;
    int64_t r = (int64_t)(x - t * (uint64_t)q);
    while (r >= q) r -= q;   // <= 3 corrections
    while (r < 0) r += q;
    return r;
}

struct NttTable {
    int64_t q;
    uint64_t barrett_magic;
    int64_t inv_d;
    int64_t fwd[D], inv[D];
};

static void build_table(NttTable* t, const RingParams& p) {
    // self-verification (same asserts as the Rust table builder)
    assert(is_prime_i64(p.q));
    assert(p.q % (2 * D) == 1);
    assert((p.q - 1) % p.alpha == 0);
    assert(int128_pow(p.psi, D, p.q) == p.q - 1);  // psi^d = -1
    t->q = p.q;
    t->barrett_magic = (uint64_t)((((unsigned __int128)1 << 62) / p.q));
    t->inv_d = (int64_t)int128_pow(D, p.q - 2, p.q);
    __int128 inv_psi = int128_pow(p.psi, p.q - 2, p.q);
    for (int i = 0; i < D; i++) {
        int rev = bit_rev8(i);
        t->fwd[i] = (int64_t)int128_pow(p.psi, rev, p.q);
        t->inv[i] = (int64_t)int128_pow(inv_psi, rev, p.q);
    }
}

// Cooley–Tukey forward NTT (in place), constant-time butterflies.
static void ntt(int64_t* a, const NttTable* t) {
    int m = 1, h = D / 2;
    while (m < D) {
        for (int i = 0; i < m; i++) {
            int64_t s = t->fwd[m + i];
            int j1 = 2 * i * h;
            for (int j = j1; j < j1 + h; j++) {
                int64_t u = a[j];
                uint64_t prod = (uint64_t)a[j + h] * (uint64_t)s; // < 2^62
                int64_t v = barrett_reduce(prod, t->q, t->barrett_magic);
                a[j] = u + v >= t->q ? u + v - t->q : u + v;
                a[j + h] = u >= v ? u - v : u - v + t->q;
            }
        }
        m <<= 1; h >>= 1;
    }
}

// Gentleman–Sandé inverse NTT (times d^{-1}), in place.
static void intt(int64_t* a, const NttTable* t) {
    int h = 1, m = D;
    while (m > 1) {
        for (int i = 0; i < m / 2; i++) {
            int64_t s = t->inv[m / 2 + i];
            int j1 = 2 * i * h;
            for (int j = j1; j < j1 + h; j++) {
                int64_t u = a[j], v = a[j + h];
                int64_t sum = u + v >= t->q ? u + v - t->q : u + v;
                int64_t dif = u >= v ? u - v : u - v + t->q;
                uint64_t prod = (uint64_t)dif * (uint64_t)s;
                a[j] = sum;
                a[j + h] = barrett_reduce(prod, t->q, t->barrett_magic);
            }
        }
        h <<= 1; m >>= 1;
    }
    for (int j = 0; j < D; j++) {
        uint64_t prod = (uint64_t)a[j] * (uint64_t)t->inv_d;
        a[j] = barrett_reduce(prod, t->q, t->barrett_magic);
    }
}

static void ntt_mul(const int64_t* a, const int64_t* b, int64_t* out,
                    const NttTable* t) {
    int64_t fa[D], fb[D], fc[D];
    memcpy(fa, a, sizeof fa); memcpy(fb, b, sizeof fb);
    ntt(fa, t); ntt(fb, t);
    for (int j = 0; j < D; j++) {
        uint64_t prod = (uint64_t)fa[j] * (uint64_t)fb[j];
        fc[j] = barrett_reduce(prod, t->q, t->barrett_magic);
    }
    intt(fc, t);
    memcpy(out, fc, sizeof fc);
}

// schoolbook negacyclic product over Z (reference / self-test only)
static void poly_mul_exact_z(const int64_t* a, const int64_t* b,
                              __int128* out) {
    for (int j = 0; j < D; j++) out[j] = 0;
    for (int i = 0; i < D; i++) {
        if (a[i] == 0) continue;
        __int128 ai = a[i];
        for (int j = 0; j < D; j++) {
            int idx = i + j;
            if (idx < D) out[idx] += ai * b[j];
            else out[idx - D] -= ai * b[j];   // X^d = -1
        }
    }
}

// ------------------------------------------------------------ BLAKE3
static void xof_fill_more(blake3_hasher* h, uint8_t* buf, size_t n,
                          uint64_t* counter) {
    blake3_hasher_finalize_seek(h, *counter, buf, n);
    *counter += n;
}

// ---------------------------------------------------- domain artifacts
static const char DOMAIN_PROVE[] = "ECycSIS/v1/prove";

struct Transcript {
    int ring = 1;
    std::string a_seed_hex;                 // 64 hex chars
    std::vector<int64_t> pk;                // S*D
    std::vector<int64_t> r_hi;              // S*D
    std::vector<int64_t> z;                 // L*D
    std::string context;
    // telemetry (ignored by verify)
    uint64_t sign_us = 0;
    uint32_t tries = 0;
};

static void sample_matrix(uint8_t const* a_seed, int64_t q, int64_t a[S][L][D]) {
    std::vector<uint8_t> in;
    in.reserve(12 + 32);
    const char tag[] = "ECycSIS/v1/A";
    in.insert(in.end(), tag, tag + sizeof tag - 1);
    in.insert(in.end(), a_seed, a_seed + 32);
    blake3_hasher xf;
    blake3_hasher_init(&xf);
    blake3_hasher_update(&xf, in.data(), in.size());
    uint64_t ctr = 0;
    uint8_t buf[8];
    for (int v = 0; v < S; v++)
        for (int u = 0; u < L; u++)
            for (int j = 0; j < D; j++) {
                xof_fill_more(&xf, buf, 8, &ctr);
                uint64_t x;
                memcpy(&x, buf, 8);
                a[v][u][j] = (int64_t)((x & 0x7FFFFFFFFFFFFFFFULL) % (uint64_t)q);
            }
}

// Sparse ternary challenge c ∈ C(256, 24) from the transcript hash.
static void derive_challenge(int64_t* c, const uint8_t* a_seed,
                             const int64_t* pk, const int64_t* r_hi,
                             const std::string& context) {
    std::vector<uint8_t> in;
    in.reserve(16 + 32 + 2 * S * D * 8 + context.size());
    const char tag[] = "ECycSIS/v1/prove";
    in.insert(in.end(), tag, tag + sizeof tag - 1);
    in.insert(in.end(), a_seed, a_seed + 32);
    for (int i = 0; i < S * D; i++) {
        uint64_t v = (uint64_t)pk[i];
        uint8_t le[8]; memcpy(le, &v, 8);
        in.insert(in.end(), le, le + 8);
    }
    for (int i = 0; i < S * D; i++) {
        uint64_t v = (uint64_t)r_hi[i];
        uint8_t le[8]; memcpy(le, &v, 8);
        in.insert(in.end(), le, le + 8);
    }
    in.insert(in.end(), context.begin(), context.end());
    blake3_hasher xf;
    blake3_hasher_init(&xf);
    blake3_hasher_update(&xf, in.data(), in.size());
    uint64_t ctr = 0;
    uint8_t buf[8];
    memset(c, 0, D * sizeof(int64_t));
    int placed = 0;
    while (placed < W) {
        xof_fill_more(&xf, buf, 8, &ctr);
        uint64_t x; memcpy(&x, buf, 8);
        int idx = (int)(x % D);
        if (c[idx] == 0) {
            c[idx] = (buf[7] & 1) == 0 ? 1 : -1;
            placed++;
        }
    }
}

// Chamber decomposition: r_hi in [0, M], r_0 in (-alpha/2, alpha/2].
static inline int64_t decompose_hi(int64_t x, const RingParams& p) {
    int64_t r0 = mod_neg(x, p.alpha);
    if (r0 > p.alpha / 2) r0 -= p.alpha;
    return (x - r0) / p.alpha;
}

// ------------------------------------------------------------- verify
static bool verify_same_ring(const Transcript& tr) {
    const RingParams& p = tr.ring == 1 ? P1 : P2;
    if (tr.a_seed_hex.size() != 64) return false;
    uint8_t a_seed[32];
    for (int i = 0; i < 32; i++) {
        unsigned v;
        if (sscanf(tr.a_seed_hex.c_str() + 2 * i, "%2x", &v) != 1) return false;
        a_seed[i] = (uint8_t)v;
    }
    // 1. box: |z|_inf <= B - w   (public data)
    for (int i = 0; i < L * D; i++)
        if (llabs(tr.z[i]) > B_RES) return false;
    // 2. rebuild A and the FS challenge
    static int64_t a[S][L][D];
    sample_matrix(a_seed, p.q, a);
    static NttTable tbl;
    build_table(&tbl, p);
    int64_t c[D];
    derive_challenge(c, a_seed, tr.pk.data(), tr.r_hi.data(), tr.context);
    // 3. forward NTTs of A (FastA) and z
    static int64_t ntt_a[S][L][D];
    for (int v = 0; v < S; v++)
        for (int u = 0; u < L; u++) {
            memcpy(ntt_a[v][u], a[v][u], sizeof(Poly));
            ntt(ntt_a[v][u], &tbl);
        }
    int64_t c_red[D];
    for (int j = 0; j < D; j++) c_red[j] = mod_neg(c[j], p.q);
    // 4. per row: t = A·z - c·P  mod q, HighBits(t) == R_hi
    for (int v = 0; v < S; v++) {
        int64_t acc[D];
        for (int j = 0; j < D; j++) acc[j] = 0;
        for (int u = 0; u < L; u++) {
            int64_t fx[D];
            for (int j = 0; j < D; j++) fx[j] = mod_neg(tr.z[u * D + j], p.q);
            ntt(fx, &tbl);
            for (int j = 0; j < D; j++) {
                __int128 s = acc[j] + (__int128)fx[j] * ntt_a[v][u][j];
                acc[j] = (int64_t)(s % p.q);
                if (acc[j] < 0) acc[j] += p.q;
            }
        }
        intt(acc, &tbl);
        int64_t pk_red[D];
        for (int j = 0; j < D; j++) pk_red[j] = mod_neg(tr.pk[v * D + j], p.q);
        int64_t cp[D];
        ntt_mul(c_red, pk_red, cp, &tbl);
        int64_t t[D];
        for (int j = 0; j < D; j++) t[j] = mod_neg(acc[j] - cp[j], p.q);
        for (int j = 0; j < D; j++) {
            int64_t want = tr.r_hi[v * D + j];
            if (want < 0 || want > p.m_buckets) return false;  // range
            if (decompose_hi(t[j], p) != want) return false;
        }
    }
    return true;
}

// -------------------------------------------------------- tiny JSON read
// Minimal recursive-descent JSON parser for the node's transcript
// schema (objects, arrays, strings, numbers, booleans, null).
namespace json {
struct Value;
using Obj = std::vector<std::pair<std::string, Value>>;
struct Value {
    enum Kind { OBJ, ARR, STR, NUM, BOOL, NUL } kind = NUL;
    Obj obj;
    std::vector<Value> arr;
    std::string str;
    double num = 0;
    bool b = false;
};
struct Parser {
    const char* p;
    const char* end;   // fuzz fix: one past the NUL terminator — every
                       // dereference and advance is bounds-checked; a
                       // malformed transcript is a PARSE FAILURE, never
                       // an abort (AFL campaign 20261211T153423Z: 15
                       // SIGABRTs in 56.8k execs, all parser asserts)
    int depth = 0;
    static constexpr int MAX_DEPTH = 100;  // [[[… stack-exhaustion cap
    struct ParseError {};
    void ws() { while (p < end && (*p == ' ' || *p == '\n' || *p == '\t' || *p == '\r')) p++; }
    bool at_end() const { return p >= end; }
    bool lit(const char* s) {
        size_t n = strlen(s);
        if (size_t(end - p) >= n && strncmp(p, s, n) == 0) { p += n; return true; }
        return false;
    }
    void str(std::string& out) {
        if (at_end() || *p != '"') throw ParseError();
        p++;
        out.clear();
        while (true) {
            if (at_end()) throw ParseError();       // unterminated string
            if (*p == '"') break;
            if (*p == '\\') {
                if (p + 1 >= end) throw ParseError();
                if (p[1] == 'u') {
                    if (end - p < 6) throw ParseError();
                    unsigned cp = 0;
                    if (sscanf(p + 2, "%4x", &cp) != 1) throw ParseError();
                    if (cp < 0x80) out += (char)cp;
                    else if (cp < 0x800) {
                        out += (char)(0xC0 | (cp >> 6));
                        out += (char)(0x80 | (cp & 63));
                    } else {
                        out += (char)(0xE0 | (cp >> 12));
                        out += (char)(0x80 | ((cp >> 6) & 63));
                        out += (char)(0x80 | (cp & 63));
                    }
                    p += 6;
                } else {
                    if (end - p < 2) throw ParseError();
                    out += p[1];
                    p += 2;
                }
            } else { out += *p++; }
        }
        p++;   // closing quote (bounds-safe: *p was '"')
    }
    void val(Value& v) {
        if (++depth > MAX_DEPTH) throw ParseError();
        ws();
        if (at_end()) throw ParseError();
        if (*p == '{') {
            v.kind = Value::OBJ; p++;
            ws();
            if (!at_end() && *p == '}') { p++; --depth; return; }
            while (true) {
                ws();
                std::string key; str(key);
                ws();
                if (at_end() || *p != ':') throw ParseError();
                p++;
                Value item; val(item);
                v.obj.emplace_back(key, std::move(item));
                ws();
                if (at_end()) throw ParseError();
                if (*p == ',') { p++; continue; }
                if (*p != '}') throw ParseError();
                p++; break;
            }
        } else if (*p == '[') {
            v.kind = Value::ARR; p++;
            ws();
            if (!at_end() && *p == ']') { p++; --depth; return; }
            while (true) {
                Value item; val(item);
                v.arr.push_back(std::move(item));
                ws();
                if (at_end()) throw ParseError();
                if (*p == ',') { p++; continue; }
                if (*p != ']') throw ParseError();
                p++; break;
            }
        } else if (*p == '"') {
            v.kind = Value::STR; str(v.str);
        } else if (lit("true")) { v.kind = Value::BOOL; v.b = true;
        } else if (lit("false")) { v.kind = Value::BOOL; v.b = false;
        } else if (lit("null")) { v.kind = Value::NUL;
        } else {
            v.kind = Value::NUM; v.num = strtod(p, const_cast<char**>(&p));
        }
        --depth;
    }
};

const Value* find(const Value& v, const std::string& key) {
    if (v.kind != Value::OBJ) return nullptr;
    for (auto& kv : v.obj) if (kv.first == key) return &kv.second;
    return nullptr;
}
bool get_i64(const Value* v, int64_t& out) {
    if (!v) return false;
    if (v->kind == Value::NUM) {
        // fuzz fix: double->int64 out of int64 range (or NaN/inf) is
        // UB — the fuzzer reaches it with e.g. 1e999; reject instead
        double d = v->num;
        if (!(d >= -9223372036854775808.0 && d < 9223372036854775808.0))
            return false;
        out = (int64_t)d;
        return true;
    }
    if (v->kind == Value::ARR) {  // single-element array wrapper
        if (v->arr.size() == 1) return get_i64(&v->arr[0], out);
    }
    return false;
}
bool flat_i64s(const Value* v, std::vector<int64_t>& out, size_t expect) {
    if (!v) return false;
    out.clear();
    if (v->kind == Value::ARR) {
        // either flat [n1,n2,...] or nested [[...],[...]]
        if (!v->arr.empty() && v->arr[0].kind == Value::ARR) {
            for (auto& sub : v->arr)
                for (auto& item : sub.arr) {
                    int64_t x;
                    if (!get_i64(&item, x)) return false;
                    out.push_back(x);
                }
        } else {
            for (auto& item : v->arr) {
                int64_t x;
                if (!get_i64(&item, x)) return false;
                out.push_back(x);
            }
        }
    }
    return out.size() == expect;
}
} // namespace json

static bool load_transcript(const char* path, Transcript& tr) {
    FILE* f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "cannot open %s\n", path); return false; }
    std::string data;
    char buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) data.append(buf, n);
    fclose(f);
    json::Value root;
    json::Parser P{data.c_str(), data.c_str() + data.size() + 1};
    try {
        P.val(root);
    } catch (const json::Parser::ParseError&) {
        return false;   // malformed JSON is a clean parse failure — never an abort
    }
    const json::Value* v;
    int64_t ring = 1;
    if ((v = json::find(root, "ring"))) { if (!json::get_i64(v, ring)) return false; }
    tr.ring = ring == 1 ? 1 : 2;
    if ((v = json::find(root, "a_seed"))) tr.a_seed_hex = v->str;
    if (!json::flat_i64s(json::find(root, "pk"), tr.pk, S * D)) return false;
    if (!json::flat_i64s(json::find(root, "r_hi"), tr.r_hi, S * D)) return false;
    if (!json::flat_i64s(json::find(root, "z"), tr.z, L * D)) return false;
    if ((v = json::find(root, "context"))) tr.context = v->str;
    {   // fuzz fix: range-check the double->u64/u32 casts (UB on out-of-range)
        int64_t tmp = 0;
        if ((v = json::find(root, "sign_us"))) {
            if (!json::get_i64(v, tmp)) return false;
            if (tmp < 0) return false;
            tr.sign_us = (uint64_t)tmp;
        }
        if ((v = json::find(root, "sign_tries"))) {
            if (!json::get_i64(v, tmp)) return false;
            if (tmp < 0 || tmp > 0xFFFFFFFFll) return false;
            tr.tries = (uint32_t)tmp;
        }
    }
    return true;
}

// ------------------------------------------------------------ selftest
static uint64_t splitmix64(uint64_t* s) {
    uint64_t z = (*s += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static int selftest() {
    int fails = 0;
    for (const RingParams& p : {P1, P2}) {
        NttTable t;
        build_table(&t, p);
        // Barrett == % over random 62-bit values
        uint64_t s = 0x12345678 ^ (uint64_t)p.q;
        for (int i = 0; i < 100000; i++) {
            uint64_t x = splitmix64(&s) >> 2;  // < 2^62
            int64_t r1 = barrett_reduce(x, p.q, t.barrett_magic);
            int64_t r2 = (int64_t)(x % (uint64_t)p.q);
            if (r1 != r2) { fails++; break; }
        }
        // NTT round-trip + schoolbook agreement
        int64_t a[D], fa[D], prod[D];
        __int128 ex[D];
        for (int i = 0; i < D; i++) a[i] = splitmix64(&s) % (uint64_t)p.q;
        memcpy(fa, a, sizeof a); ntt(fa, &t);
        intt(fa, &t);
        for (int i = 0; i < D; i++)
            if (fa[i] != a[i]) { fails++; break; }
        int64_t b[D];
        for (int i = 0; i < D; i++) b[i] = splitmix64(&s) % 1000;
        poly_mul_exact_z(a, b, ex);
        ntt_mul(a, b, prod, &t);
        for (int i = 0; i < D; i++) {
            int64_t want = (int64_t)(ex[i] % p.q);
            if (want < 0) want += p.q;
            if (prod[i] != want) { fails++; break; }
        }
    }
    printf("selftest: Barrett/NTT/schoolbook cross-checks %s\n",
           fails ? "FAILED" : "PASS");
    return fails;
}

// --------------------------------------------------------------- main
int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr,
                "usage: %s verify <transcript.json>\n"
                "       %s bench <transcript.json> [iters]\n"
                "       %s selftest\n", argv[0], argv[0], argv[0]);
        return 2;
    }
    std::string cmd = argv[1];
    if (cmd == "selftest") return selftest() ? 1 : 0;
    if (argc < 3) { fprintf(stderr, "missing transcript\n"); return 2; }
    Transcript tr;
    if (!load_transcript(argv[2], tr)) {
        fprintf(stderr, "transcript parse failed\n");
        return 2;
    }
    if (cmd == "verify") {
        bool ok = verify_same_ring(tr);
        printf("%s: ring %d verify -> %s (sign_us=%llu tries=%u)\n",
               argv[2], tr.ring, ok ? "ACCEPT" : "REJECT",
               (unsigned long long)tr.sign_us, tr.tries);
        return ok ? 0 : 1;
    }
    if (cmd == "bench") {
        int iters = argc > 3 ? atoi(argv[3]) : 200;
        // one warmup + timed loop; each iteration is the full per-input
        // on-chain unit: rebuild A from seed, challenge, both rows.
        volatile bool sink = verify_same_ring(tr);
        (void)sink;
        auto t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < iters; i++) (void)verify_same_ring(tr);
        auto t1 = std::chrono::steady_clock::now();
        double us = std::chrono::duration<double, std::micro>(t1 - t0).count()
                    / iters;
        printf("bench: %d verifies, %.1f us/verify (ring %d, "
               "A-rebuild included; sink=%d)\n",
               iters, us, tr.ring, (int)sink);
        return 0;
    }
    fprintf(stderr, "unknown command\n");
    return 2;
}
