// rise_fast.cpp - plugin nativo de REFramework para MH Rise (Steam). Version 1.2.
// Sustituye la funcion de Citrus.dll que envuelve con ElGamal de curva eliptica las claves AES de cada
// bloque de la partida (Citrus+0x43ED10, ~55 ms por bloque) y la que las desenvuelve al cargar
// (Citrus+0x43FBB0, ~60 ms por bloque) por implementaciones rapidas.
//
// Capas de seguridad (todas deben pasar; si algo falla se usa el codigo original del juego):
//  1. Solo se instala si el prologo y una instruccion caracteristica de cada funcion coinciden.
//  2. En CADA llamada se comprueba el contexto del juego: curva (p, a), generador G y clave publica Q
//     deben ser exactamente los de unas claves ya verificadas. Si no, se preparan de nuevo:
//     la curva debe estar en la tabla, G debe estar en el contexto, y Q del contexto debe ser d*G con
//     d = ~SteamID64 de la cuenta (lo que el juego usa para descifrar).
//  3. Cada segmento cifrado se descifra antes de entregarlo y debe devolver exactamente la entrada.
//  4. Al cargar, el primer bloque de cada carga se descifra tambien con el codigo del juego y se compara.
//     Si alguna vez no coincide, el plugin se desactiva por completo.
//  5. Despues de cada guardado se lee el archivo escrito y se comprueba entero como lo hace el juego al
//     cargarlo (cabecera, MurmurHash3, y por bloque: claves -> AES -> SHA3-256). Si pasa, se guarda una copia
//     en reframework/data/rise_fast_copias. Si no pasa, el plugin deja de sustituir y pide al juego que
//     vuelva a guardar con su propio cifrado.
//  6. Antes del primer guardado rapido de la sesion, las partidas existentes deben pasar esa comprobacion
//     (asi se sabe que el comprobador funciona en este equipo) y la carpeta de partidas debe encontrarse.
#include <windows.h>
#include <bcrypt.h>
#include <intrin.h>
#include <wmmintrin.h>
#include <emmintrin.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdarg>
#include <cstdlib>
#include <share.h>
#include <vector>
#include <string>
#include <tlhelp32.h>
#include "curves.h"
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")

// ---------------------------------------------------------------- registro
static FILE* g_log = nullptr;
static CRITICAL_SECTION g_cs;
static char g_lastLog[256] = "";
static void logf(const char* fmt, ...) {
    EnterCriticalSection(&g_cs);
    char msg[1024];
    va_list ap; va_start(ap, fmt); vsnprintf(msg, sizeof msg, fmt, ap); va_end(ap);
    strncpy_s(g_lastLog, msg, _TRUNCATE);
    if (g_log) {
        SYSTEMTIME st; GetLocalTime(&st);
        fprintf(g_log, "[%02d:%02d:%02d.%03d] %s\n", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, msg);
        fflush(g_log);
    }
    LeaveCriticalSection(&g_cs);
}

// ---------------------------------------------------------------- enteros de 256 bits
struct U { uint64_t w[4]; };
static const U kZero = { {0,0,0,0} };
static U fromU64(uint64_t v) { U r = kZero; r.w[0] = v; return r; }
static bool isZero(const U& a) { return !(a.w[0] | a.w[1] | a.w[2] | a.w[3]); }
static bool eq(const U& a, const U& b) { return !memcmp(&a, &b, sizeof(U)); }
static int cmp(const U& a, const U& b) { for (int i = 3; i >= 0; i--) { if (a.w[i] != b.w[i]) return a.w[i] < b.w[i] ? -1 : 1; } return 0; }
static unsigned char addU(U& r, const U& a, const U& b) { unsigned char c = 0; for (int i = 0; i < 4; i++) c = _addcarry_u64(c, a.w[i], b.w[i], &r.w[i]); return c; }
static unsigned char subU(U& r, const U& a, const U& b) { unsigned char c = 0; for (int i = 0; i < 4; i++) c = _subborrow_u64(c, a.w[i], b.w[i], &r.w[i]); return c; }
static void shr1(U& a) { for (int i = 0; i < 3; i++) a.w[i] = (a.w[i] >> 1) | (a.w[i + 1] << 63); a.w[3] >>= 1; }
static bool bitAt(const U& a, int i) { return (a.w[i >> 6] >> (i & 63)) & 1; }
static int bitLen(const U& a) { for (int i = 255; i >= 0; i--) if (bitAt(a, i)) return i + 1; return 0; }
static uint64_t divSmall(U& a, uint64_t d) { uint64_t rem = 0; for (int i = 3; i >= 0; i--) a.w[i] = _udiv128(rem, a.w[i], d, &rem); return rem; }
static U fromHexLE(const char* h) {
    U r = kZero;
    for (int i = 0; i < 32; i++) {
        auto nib = [](char c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; };
        uint64_t byte = (uint64_t)(nib(h[2 * i]) * 16 + nib(h[2 * i + 1]));
        r.w[i / 8] |= byte << (8 * (i % 8));
    }
    return r;
}

// ---------------------------------------------------------------- cuerpo primo con Montgomery
struct Field {
    U p, r2, one; uint64_t n0;
    U pm1half, sqrtExp, tsQ, tsZ; int tsS; bool p3mod4;
    void init(const U& prime) {
        p = prime;
        uint64_t x = p.w[0]; for (int i = 0; i < 6; i++) x *= 2 - p.w[0] * x; n0 = (uint64_t)0 - x;
        U r = fromU64(1);
        for (int i = 0; i < 512; i++) { U t; addU(t, r, r); if (cmp(t, p) >= 0) subU(t, t, p); r = t; }
        r2 = r; one = mul(fromU64(1), r2);
        U pm1; subU(pm1, p, fromU64(1));
        pm1half = pm1; shr1(pm1half);
        p3mod4 = (p.w[0] & 3) == 3;
        if (p3mod4) { U t; addU(t, p, fromU64(1)); shr1(t); shr1(t); sqrtExp = t; }
        else {
            tsQ = pm1; tsS = 0; while (!(tsQ.w[0] & 1)) { shr1(tsQ); tsS++; }
            U mone = neg(one);
            for (uint64_t z = 2;; z++) { U zm = toM(fromU64(z)); if (eq(pow(zm, pm1half), mone)) { tsZ = zm; break; } }
        }
    }
    U add(const U& a, const U& b) const { U r; unsigned char c = addU(r, a, b); if (c || cmp(r, p) >= 0) subU(r, r, p); return r; }
    U sub(const U& a, const U& b) const { U r; if (subU(r, a, b)) addU(r, r, p); return r; }
    U neg(const U& a) const { return isZero(a) ? a : sub(kZero, a); }
    U mul(const U& a, const U& b) const {
        uint64_t t[6] = { 0 };
        for (int i = 0; i < 4; i++) {
            uint64_t c = 0, hi, lo; unsigned char cf;
            for (int j = 0; j < 4; j++) {
                lo = _umul128(a.w[j], b.w[i], &hi);
                cf = _addcarry_u64(0, t[j], lo, &t[j]); hi += cf;
                cf = _addcarry_u64(0, t[j], c, &t[j]); hi += cf; c = hi;
            }
            cf = _addcarry_u64(0, t[4], c, &t[4]); t[5] = cf;
            uint64_t m = t[0] * n0;
            lo = _umul128(m, p.w[0], &hi); cf = _addcarry_u64(0, t[0], lo, &t[0]); c = hi + cf;
            for (int j = 1; j < 4; j++) {
                lo = _umul128(m, p.w[j], &hi);
                cf = _addcarry_u64(0, t[j], lo, &t[j]); hi += cf;
                cf = _addcarry_u64(0, t[j], c, &t[j]); hi += cf;
                t[j - 1] = t[j]; c = hi;
            }
            cf = _addcarry_u64(0, t[4], c, &t[3]); t[4] = t[5] + cf;
        }
        U r = { { t[0], t[1], t[2], t[3] } };
        if (t[4] || cmp(r, p) >= 0) subU(r, r, p);
        return r;
    }
    U sqr(const U& a) const { return mul(a, a); }
    U toM(const U& a) const { return mul(a, r2); }
    U fromM(const U& a) const { return mul(a, fromU64(1)); }
    U pow(const U& a, const U& e) const { U r = one; for (int i = bitLen(e) - 1; i >= 0; i--) { r = sqr(r); if (bitAt(e, i)) r = mul(r, a); } return r; }
    U inv(const U& a) const { U e; subU(e, p, fromU64(2)); return pow(a, e); }
    bool sqrt(const U& n, U& out) const {
        if (isZero(n)) { out = n; return true; }
        if (!eq(pow(n, pm1half), one)) return false;
        if (p3mod4) { out = pow(n, sqrtExp); return true; }
        int m = tsS; U c = pow(tsZ, tsQ), t = pow(n, tsQ); U q1; addU(q1, tsQ, fromU64(1)); shr1(q1); U r = pow(n, q1);
        while (!eq(t, one)) {
            int i = 0; U t2 = t; while (!eq(t2, one)) { t2 = sqr(t2); i++; if (i >= m) return false; }
            U b = c; for (int k = 0; k < m - i - 1; k++) b = sqr(b);
            m = i; c = sqr(b); t = mul(t, c); r = mul(r, b);
        }
        out = r; return true;
    }
};

// ---------------------------------------------------------------- curva eliptica (coordenadas jacobianas)
struct Curve { int idx; Field F; U a, b; U gx, gy; U pN, aN, gxN, gyN; };   // a, b, gx, gy en Montgomery; *N normales
struct J { U X, Y, Z; bool inf; };
static J dbl(const Curve& c, const J& q) {
    const Field& F = c.F;
    if (q.inf || isZero(q.Y)) return { kZero, kZero, kZero, true };
    U yy = F.sqr(q.Y);
    U s = F.mul(q.X, yy); s = F.add(s, s); s = F.add(s, s);
    U zz = F.sqr(q.Z);
    U xx = F.sqr(q.X);
    U m = F.add(F.add(xx, xx), xx); m = F.add(m, F.mul(c.a, F.sqr(zz)));
    U x3 = F.sub(F.sqr(m), F.add(s, s));
    U yyyy = F.sqr(yy); U e8 = F.add(yyyy, yyyy); e8 = F.add(e8, e8); e8 = F.add(e8, e8);
    U y3 = F.sub(F.mul(m, F.sub(s, x3)), e8);
    U z3 = F.mul(q.Y, q.Z); z3 = F.add(z3, z3);
    return { x3, y3, z3, false };
}
static J addJ(const Curve& c, const J& q, const J& r) {
    const Field& F = c.F;
    if (q.inf) return r; if (r.inf) return q;
    U z1z1 = F.sqr(q.Z), z2z2 = F.sqr(r.Z);
    U u1 = F.mul(q.X, z2z2), u2 = F.mul(r.X, z1z1);
    U s1 = F.mul(F.mul(q.Y, r.Z), z2z2), s2 = F.mul(F.mul(r.Y, q.Z), z1z1);
    if (eq(u1, u2)) return eq(s1, s2) ? dbl(c, q) : J{ kZero, kZero, kZero, true };
    U h = F.sub(u2, u1), rr = F.sub(s2, s1);
    U hh = F.sqr(h), hhh = F.mul(h, hh), v = F.mul(u1, hh);
    U x3 = F.sub(F.sub(F.sqr(rr), hhh), F.add(v, v));
    U y3 = F.sub(F.mul(rr, F.sub(v, x3)), F.mul(s1, hhh));
    U z3 = F.mul(F.mul(q.Z, r.Z), h);
    return { x3, y3, z3, false };
}
static bool toAff(const Curve& c, const J& q, U& x, U& y) {
    if (q.inf || isZero(q.Z)) return false;
    U zi = c.F.inv(q.Z), zi2 = c.F.sqr(zi);
    x = c.F.mul(q.X, zi2); y = c.F.mul(c.F.mul(q.Y, zi2), zi);
    return true;
}
static J aff(const Curve& c, const U& x, const U& y) { return { x, y, c.F.one, false }; }
static bool mulPt(const Curve& c, uint64_t k, const U& x, const U& y, U& ox, U& oy) {
    J res = { kZero, kZero, kZero, true }, add = aff(c, x, y);
    while (k) { if (k & 1) res = addJ(c, res, add); add = dbl(c, add); k >>= 1; }
    return toAff(c, res, ox, oy);
}
static bool onCurve(const Curve& c, const U& x, const U& y) {
    const Field& F = c.F;
    U rhs = F.add(F.add(F.mul(F.sqr(x), x), F.mul(c.a, x)), c.b);
    return eq(F.sqr(y), rhs);
}
static bool initCurve(Curve& c, int i) {
    c.idx = i;
    c.pN = fromHexLE(kCurves[i][0]); c.aN = fromHexLE(kCurves[i][1]);
    U bN = fromHexLE(kCurves[i][2]); c.gxN = fromHexLE(kCurves[i][3]); c.gyN = fromHexLE(kCurves[i][4]);
    c.F.init(c.pN);
    c.a = c.F.toM(c.aN); c.b = c.F.toM(bN); c.gx = c.F.toM(c.gxN); c.gy = c.F.toM(c.gyN);
    return onCurve(c, c.gx, c.gy);
}

// ---------------------------------------------------------------- ElGamal (formato del juego)
// 0 = el generador del sistema fallo (el que llama usa entonces la funcion original del juego)
static uint64_t randNonZero() {
    for (int i = 0; i < 8; i++) {
        uint64_t k = 0;
        if (BCryptGenRandom(nullptr, (PUCHAR)&k, sizeof k, BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0 && k) return k;
    }
    return 0;
}
static void put32(uint8_t* o, const U& v) { memcpy(o, v.w, 32); }
static U get32(const uint8_t* s) { U v; memcpy(v.w, s, 32); return v; }

// Cifra un valor de 64 bits en un segmento de 128 bytes: c1.x | c1.y | c2.x | c2.y (32 bytes LE cada uno)
static bool encSeg(const Curve& c, const U& qx, const U& qy, uint64_t value, uint8_t* out) {
    const Field& F = c.F;
    U px, py; bool ok = false;
    for (uint64_t j = 0; j < 100 && !ok; j++) {
        U x = kZero; uint64_t hi; x.w[0] = _umul128(value, 100, &hi); x.w[1] = hi;
        U t; addU(t, x, fromU64(j)); x = t;
        if (cmp(x, c.pN) >= 0) return false;
        U xm = F.toM(x);
        U rhs = F.add(F.add(F.mul(F.sqr(xm), xm), F.mul(c.a, xm)), c.b);
        U ym;
        if (F.sqrt(rhs, ym) && eq(F.sqr(ym), rhs)) { px = xm; py = ym; ok = true; }
    }
    if (!ok) return false;
    uint64_t k = randNonZero();
    if (!k) return false;
    U c1x, c1y, kqx, kqy, c2x, c2y;
    if (!mulPt(c, k, c.gx, c.gy, c1x, c1y)) return false;
    if (!mulPt(c, k, qx, qy, kqx, kqy)) return false;
    if (!toAff(c, addJ(c, aff(c, px, py), aff(c, kqx, kqy)), c2x, c2y)) return false;
    if (!onCurve(c, c1x, c1y) || !onCurve(c, c2x, c2y)) return false;
    put32(out, F.fromM(c1x)); put32(out + 32, F.fromM(c1y)); put32(out + 64, F.fromM(c2x)); put32(out + 96, F.fromM(c2y));
    return true;
}
// Descifra como el juego: Pm = c2 - d*c1 ; valor = x(Pm) / 100. Estricto: cualquier cosa fuera de rango -> false.
static bool decSeg(const Curve& c, uint64_t d, const uint8_t* s, uint64_t& value) {
    const Field& F = c.F;
    U c1x = get32(s), c1y = get32(s + 32), c2x = get32(s + 64), c2y = get32(s + 96);
    if (cmp(c1x, c.pN) >= 0 || cmp(c1y, c.pN) >= 0 || cmp(c2x, c.pN) >= 0 || cmp(c2y, c.pN) >= 0) return false;
    c1x = F.toM(c1x); c1y = F.toM(c1y); c2x = F.toM(c2x); c2y = F.toM(c2y);
    if (!onCurve(c, c1x, c1y) || !onCurve(c, c2x, c2y)) return false;
    U shx, shy; if (!mulPt(c, d, c1x, c1y, shx, shy)) return false;
    U mx, my; if (!toAff(c, addJ(c, aff(c, c2x, c2y), aff(c, shx, F.neg(shy))), mx, my)) return false;
    U x = F.fromM(mx); divSmall(x, 100);
    if (x.w[1] | x.w[2] | x.w[3]) return false;          // el valor no cabe en 64 bits: no es una clave del juego
    value = x.w[0];
    return true;
}

// ---------------------------------------------------------------- AES-128 (AES-NI), SHA3-256, MurmurHash3
static bool cpuHasAes() { int r[4]; __cpuid(r, 1); return (r[2] >> 25) & 1; }
static __m128i expStep(__m128i k, __m128i kg) {
    kg = _mm_shuffle_epi32(kg, 0xFF);
    k = _mm_xor_si128(k, _mm_slli_si128(k, 4)); k = _mm_xor_si128(k, _mm_slli_si128(k, 4)); k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
    return _mm_xor_si128(k, kg);
}
struct AesDecKey { __m128i k[11]; };
static void aesDecKey(const uint8_t key[16], AesDecKey& dk) {
    __m128i e[11];
    e[0] = _mm_loadu_si128((const __m128i*)key);
    e[1] = expStep(e[0], _mm_aeskeygenassist_si128(e[0], 0x01)); e[2] = expStep(e[1], _mm_aeskeygenassist_si128(e[1], 0x02));
    e[3] = expStep(e[2], _mm_aeskeygenassist_si128(e[2], 0x04)); e[4] = expStep(e[3], _mm_aeskeygenassist_si128(e[3], 0x08));
    e[5] = expStep(e[4], _mm_aeskeygenassist_si128(e[4], 0x10)); e[6] = expStep(e[5], _mm_aeskeygenassist_si128(e[5], 0x20));
    e[7] = expStep(e[6], _mm_aeskeygenassist_si128(e[6], 0x40)); e[8] = expStep(e[7], _mm_aeskeygenassist_si128(e[7], 0x80));
    e[9] = expStep(e[8], _mm_aeskeygenassist_si128(e[8], 0x1B)); e[10] = expStep(e[9], _mm_aeskeygenassist_si128(e[9], 0x36));
    dk.k[0] = e[10]; for (int i = 1; i < 10; i++) dk.k[i] = _mm_aesimc_si128(e[10 - i]); dk.k[10] = e[0];
}
static __m128i aesDecBlock(const AesDecKey& dk, __m128i x) {
    x = _mm_xor_si128(x, dk.k[0]);
    for (int i = 1; i < 10; i++) x = _mm_aesdec_si128(x, dk.k[i]);
    return _mm_aesdeclast_si128(x, dk.k[10]);
}
// AES-128-CBC descifrado en sitio + el parche del juego (xor key^iv a cada bloque de 16 salvo el primero)
static void citrusAesDec(uint8_t* buf, size_t len, const uint8_t key[16], const uint8_t iv[16]) {
    AesDecKey dk; aesDecKey(key, dk);
    __m128i prev = _mm_loadu_si128((const __m128i*)iv);
    __m128i patch = _mm_xor_si128(_mm_loadu_si128((const __m128i*)key), prev);
    for (size_t i = 0; i + 16 <= len; i += 16) {
        __m128i c = _mm_loadu_si128((const __m128i*)(buf + i));
        __m128i p = _mm_xor_si128(aesDecBlock(dk, c), prev);
        if (i) p = _mm_xor_si128(p, patch);
        _mm_storeu_si128((__m128i*)(buf + i), p);
        prev = c;
    }
}

static const uint64_t kRC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL, 0x8000000080008000ULL, 0x000000000000808BULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008AULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
    0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL, 0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800AULL, 0x800000008000000AULL, 0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL };
static const int kRot[24] = { 1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44 };
static const int kPi[24] = { 10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1 };
static void keccakF(uint64_t s[25]) {
    for (int r = 0; r < 24; r++) {
        uint64_t C[5];
        for (int x = 0; x < 5; x++) C[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
        for (int x = 0; x < 5; x++) { uint64_t D = C[(x + 4) % 5] ^ _rotl64(C[(x + 1) % 5], 1); for (int y = 0; y < 25; y += 5) s[y + x] ^= D; }
        uint64_t t = s[1];
        for (int i = 0; i < 24; i++) { int j = kPi[i]; uint64_t tmp = s[j]; s[j] = _rotl64(t, kRot[i]); t = tmp; }
        for (int y = 0; y < 25; y += 5) {
            uint64_t a0 = s[y], a1 = s[y + 1], a2 = s[y + 2], a3 = s[y + 3], a4 = s[y + 4];
            s[y] = a0 ^ (~a1 & a2); s[y + 1] = a1 ^ (~a2 & a3); s[y + 2] = a2 ^ (~a3 & a4); s[y + 3] = a3 ^ (~a4 & a0); s[y + 4] = a4 ^ (~a0 & a1);
        }
        s[0] ^= kRC[r];
    }
}
struct Sha3 {
    uint64_t s[25]; uint8_t buf[136]; size_t n;
    void init() { memset(s, 0, sizeof s); n = 0; }
    void absorb() { for (int i = 0; i < 17; i++) { uint64_t w; memcpy(&w, buf + 8 * i, 8); s[i] ^= w; } keccakF(s); n = 0; }
    void update(const uint8_t* p, size_t len) {
        while (len) { size_t k = 136 - n; if (k > len) k = len; memcpy(buf + n, p, k); n += k; p += k; len -= k; if (n == 136) absorb(); }
    }
    void final(uint8_t out[32]) {
        memset(buf + n, 0, 136 - n); buf[n] ^= 0x06; buf[135] ^= 0x80; absorb();
        memcpy(out, s, 32);
    }
};
static uint32_t murmur3(const uint8_t* d, size_t len, uint32_t seed) {
    const uint32_t c1 = 0xcc9e2d51, c2 = 0x1b873593; uint32_t h = seed; size_t n = len / 4;
    for (size_t i = 0; i < n; i++) {
        uint32_t k; memcpy(&k, d + 4 * i, 4);
        k *= c1; k = _rotl(k, 15); k *= c2; h ^= k; h = _rotl(h, 13); h = h * 5 + 0xe6546b64;
    }
    uint32_t t = 0; const uint8_t* tail = d + 4 * n;
    switch (len & 3) { case 3: t ^= (uint32_t)tail[2] << 16; [[fallthrough]]; case 2: t ^= (uint32_t)tail[1] << 8; [[fallthrough]];
                       case 1: t ^= tail[0]; t *= c1; t = _rotl(t, 15); t *= c2; h ^= t; }
    h ^= (uint32_t)len; h ^= h >> 16; h *= 0x85ebca6b; h ^= h >> 13; h *= 0xc2b2ae35; h ^= h >> 16;
    return h;
}

// ---------------------------------------------------------------- lectura del contexto del juego
static bool readable(const void* p, size_t n) {
    if ((uint64_t)p < 0x10000) return false;
    MEMORY_BASIC_INFORMATION m{};
    if (!VirtualQuery(p, &m, sizeof m) || m.State != MEM_COMMIT || (m.Protect & (PAGE_NOACCESS | PAGE_GUARD))) return false;
    return (uint64_t)m.BaseAddress + m.RegionSize >= (uint64_t)p + n;
}
// Entero grande del juego: +0x08 puntero a limbs de 32 bits, +0x10 numero de limbs, +0x15 marca
static bool readBig(const uint8_t* at, U& out) {
    if (!readable(at, 0x18)) return false;
    if (at[0x15] != 0) return false;
    const uint32_t* limbs = *(const uint32_t* const*)(at + 8);
    uint32_t n = *(const uint32_t*)(at + 0x10);
    if (n == 0 || n > 8 || !readable(limbs, n * 4)) return false;
    out = kZero;
    for (uint32_t i = 0; i < n; i++) out.w[i / 2] |= (uint64_t)limbs[i] << (32 * (i % 2));
    return true;
}

// ---------------------------------------------------------------- claves verificadas (inmutables una vez creadas)
struct Keys {
    Curve curve;
    U qx, qy;              // clave publica (Montgomery)
    U qxN, qyN;            // clave publica (normal)
    uint64_t d;            // clave privada = ~SteamID64
    int offG, offQ;        // donde estan G y Q en este tipo de contexto
    const char* src;       // de donde salio la cuenta
};
static Keys* g_keys[8];
static volatile long g_nKeys = 0;

// Comprueba que el contexto del juego contiene exactamente estas claves (p, a, G, Q)
static bool ctxMatches(const uint8_t* ctx, const Keys* k) {
    U v;
    return readBig(ctx, v) && eq(v, k->curve.pN) && readBig(ctx + 0x18, v) && eq(v, k->curve.aN)
        && readBig(ctx + k->offG, v) && eq(v, k->curve.gxN) && readBig(ctx + k->offG + 0x30, v) && eq(v, k->curve.gyN)
        && readBig(ctx + k->offQ, v) && eq(v, k->qxN) && readBig(ctx + k->offQ + 0x30, v) && eq(v, k->qyN);
}

// ---------------------------------------------------------------- configuracion y estado
static bool g_replace = false, g_replaceLoad = false;
static uint64_t g_cfgSteamId = 0;
static char g_cfgSaveDir[MAX_PATH] = "";   // "carpeta=": carpeta de partidas indicada a mano
static volatile bool g_cfgTestFail = false;
static volatile bool g_testFailUsed = false;   // la simulacion solo se hace una vez por sesion    // "prueba_fallo": simula UNA comprobacion fallida (para probar la recuperacion)
static char g_cfgPath[MAX_PATH], g_statusPath[MAX_PATH], g_dataDir[MAX_PATH];
static char g_detail[256] = "Esperando a que el juego cargue Citrus.dll";
static int g_installed = 0;                       // 1 enganchado, -1 no instalado
static volatile long g_disabled = 0;              // 1 = desactivado para toda la sesion (seguridad)
static char g_disabledWhy[256] = "";
static volatile long g_prepFails = 0;
static volatile long g_encDone = 0, g_decDone = 0, g_fallbacks = 0, g_decFallbacks = 0, g_decChecks = 0;
static char g_batchKind[16] = ""; static int g_batchBlocks = 0; static double g_batchMs = 0; static ULONGLONG g_batchLast = 0;
static char g_lastOp[192] = "None yet";
// comprobacion de archivos
static volatile long g_verifierReady = 0;         // 0 pendiente, 1 listo, -1 no disponible
static char g_verifierWhy[256] = "Pending";
static volatile long g_verifiedOk = 0, g_resaveCount = 0;
static char g_lastVerify[256] = "None yet";
static char g_failedFile[64] = "";
static wchar_t g_saveDir[MAX_PATH] = L"";
// Lotes de guardado: el gancho de cifrado los anota; el hilo comprobador los verifica al terminar
static volatile long g_pendingBlocks = 0;       // bloques cifrados (por el plugin o por el juego) aun sin comprobar
static volatile long g_pendingMine = 0;         // de ellos, cuantos cifro el plugin
static volatile ULONGLONG g_lastEncTick = 0;
static volatile long g_statusDirty = 0;          // 1 = la ultima escritura del estado no llego al archivo (se reintenta)

static void writeStatus();
static void readConfig() {
    std::string all;
    FILE* f = nullptr;
    if (fopen_s(&f, g_cfgPath, "rb") == 0 && f) {
        char chunk[1024]; size_t n;
        while ((n = fread(chunk, 1, sizeof chunk, f)) > 0 && all.size() < 65536) all.append(chunk, n);
        fclose(f);
    }
    const char* buf = all.c_str();
    if ((unsigned char)buf[0] == 0xEF && (unsigned char)buf[1] == 0xBB && (unsigned char)buf[2] == 0xBF) buf += 3;   // BOM UTF-8
    const char* fl = buf; while (*fl == ' ' || *fl == '\t') fl++;
    bool rep = strncmp(fl, "replace", 7) == 0;
    const char* eol = strpbrk(fl, "\r\n");
    size_t firstLen = eol ? (size_t)(eol - fl) : strlen(fl);
    char first[64] = { 0 }; memcpy(first, fl, firstLen < 63 ? firstLen : 63);
    bool repLoad = rep && strstr(first, "load") != nullptr;
    uint64_t sid = 0; bool testFail = false; char saveDir[MAX_PATH] = "";
    for (const char* line = buf; line && *line; ) {
        while (*line == ' ' || *line == '\t') line++;
        if (*line != '#' && strncmp(line, "steamid", 7) == 0) {          // las lineas que empiezan por # se ignoran
            const char* s = line + 7; while (*s == ' ' || *s == '=' || *s == ':' || *s == '\t') s++;
            uint64_t v = 0; while (*s >= '0' && *s <= '9') { v = v * 10 + (uint64_t)(*s - '0'); s++; }
            if (v && v < 0x100000000ULL) v += 76561197960265728ULL;   // numero de cuenta -> SteamID64
            sid = v;
        }
        if (*line != '#' && (strncmp(line, "prueba_fallo", 12) == 0 || strncmp(line, "test_failure", 12) == 0)) testFail = true;
        size_t dk = strncmp(line, "carpeta", 7) == 0 ? 7 : strncmp(line, "folder", 6) == 0 ? 6 : 0;   // "folder=" (o "carpeta=")
        if (*line != '#' && dk) {
            const char* s = line + dk; while (*s == ' ' || *s == '=' || *s == '\t') s++;
            size_t n = strcspn(s, "\r\n"); if (n >= MAX_PATH) n = MAX_PATH - 1;
            memcpy(saveDir, s, n); saveDir[n] = 0;
        }
        line = strchr(line, '\n'); if (line) line++;
    }
    bool changed = rep != g_replace || repLoad != g_replaceLoad;
    EnterCriticalSection(&g_cs);
    g_replace = rep; g_replaceLoad = repLoad; g_cfgSteamId = sid; g_cfgTestFail = testFail; strcpy_s(g_cfgSaveDir, saveDir);
    LeaveCriticalSection(&g_cs);
    if (changed && g_log) { logf("mode: %s", repLoad ? "fast saving and loading" : rep ? "fast saving only" : "off (original game code)"); writeStatus(); }
}

static void jsonStr(FILE* f, const char* key, const char* v, bool comma = true) {
    fprintf(f, "  \"%s\": \"", key);
    for (const char* p = v; *p; p++) { if (*p == '"' || *p == '\\') fputc('\\', f); if ((unsigned char)*p >= 0x20) fputc(*p, f); }
    fprintf(f, "\"%s\n", comma ? "," : "");
}
static void writeStatus() {
    EnterCriticalSection(&g_cs);
    const char* estado = g_installed < 0 ? "no_instalado" : g_disabled ? "desactivado" : (!g_replace && !g_replaceLoad) ? "apagado"
                       : (g_installed == 1 && g_nKeys > 0) ? (g_verifierReady == 1 ? "activo" : g_verifierReady < 0 ? "sin_comprobador" : "esperando")
                       : "esperando";
    const char* modo = g_replaceLoad ? "Saving and loading" : g_replace ? "Saving only" : "Off (original game code)";
    char detail[300];
    if (g_disabled) sprintf_s(detail, "%s", g_disabledWhy);
    else if (g_installed == 1 && g_verifierReady < 0) sprintf_s(detail, "Saves use the game's code: %s", g_verifierWhy);
    else if (g_nKeys > 0) sprintf_s(detail, "Curve %d; your account key verified (account from %s)", g_keys[0]->curve.idx, g_keys[0]->src);
    else sprintf_s(detail, "%s", g_detail);
    char tmp[MAX_PATH]; sprintf_s(tmp, "%s.tmp", g_statusPath);
    FILE* f = nullptr;
    if (fopen_s(&f, tmp, "w") == 0 && f) {
        fprintf(f, "{\n");
        jsonStr(f, "estado", estado); jsonStr(f, "modo", modo); jsonStr(f, "detalle", detail); jsonStr(f, "ultima", g_lastOp);
        jsonStr(f, "comprobador", g_verifierReady == 1 ? "ready" : g_verifierReady < 0 ? g_verifierWhy : "pending");
        jsonStr(f, "comprobacion", g_lastVerify); jsonStr(f, "archivo_fallido", g_failedFile);
        fprintf(f, "  \"curva\": %d,\n  \"bloques_guardados\": %ld,\n  \"bloques_cargados\": %ld,\n  \"fallos\": %ld,\n"
                   "  \"archivos_comprobados\": %ld,\n  \"volver_a_guardar\": %ld,\n  \"por_comprobar\": %ld,\n  \"version\": \"1.4\"\n}\n",
                g_nKeys > 0 ? g_keys[0]->curve.idx : -1, g_encDone, g_decDone, g_fallbacks + g_decFallbacks, g_verifiedOk, g_resaveCount, g_pendingBlocks);
        fclose(f);
        // el script puede tener el archivo abierto justo ahora: se reintenta, y si no, el hilo comprobador lo reenvia
        bool moved = false;
        for (int i = 0; i < 20 && !(moved = MoveFileExA(tmp, g_statusPath, MOVEFILE_REPLACE_EXISTING) != 0); i++) Sleep(5);
        g_statusDirty = moved ? 0 : 1;
    } else g_statusDirty = 1;
    LeaveCriticalSection(&g_cs);
}
static void disableAll(const char* fmt, ...) {
    EnterCriticalSection(&g_cs);
    char msg[256]; va_list ap; va_start(ap, fmt); vsnprintf(msg, sizeof msg, fmt, ap); va_end(ap);
    if (!g_disabled) { strcpy_s(g_disabledWhy, msg); g_disabled = 1; }
    LeaveCriticalSection(&g_cs);
    logf("DISABLED: %s", msg);
    writeStatus();
}
static void noteBlock(const char* kind, double ms) {
    EnterCriticalSection(&g_cs);
    ULONGLONG now = GetTickCount64();
    if (now - g_batchLast > 1500 || strcmp(kind, g_batchKind)) { strcpy_s(g_batchKind, kind); g_batchBlocks = 0; g_batchMs = 0; }
    g_batchBlocks++; g_batchMs += ms; g_batchLast = now;
    double gameMs = g_batchBlocks * (strcmp(kind, "Save") == 0 ? 55.0 : 60.0);
    SYSTEMTIME st; GetLocalTime(&st);
    sprintf_s(g_lastOp, "%s %02d:%02d: %d blocks, keys in %.0f ms (game ~%.0f ms)", kind, st.wHour, st.wMinute, g_batchBlocks, g_batchMs, gameMs);
    LeaveCriticalSection(&g_cs);
    writeStatus();
}

// ---------------------------------------------------------------- cuenta de Steam
static void* steamUser() {
    HMODULE h = GetModuleHandleW(L"steam_api64.dll");
    if (!h) return nullptr;
    typedef void* (__cdecl* GetUserFn)();
    void* user = nullptr;
    for (int v = 30; v >= 17 && !user; v--) {
        char name[48]; sprintf_s(name, "SteamAPI_SteamUser_v%03d", v);
        GetUserFn fn = (GetUserFn)GetProcAddress(h, name);
        if (fn) user = fn();
    }
    if (!user) {
        typedef int(__cdecl* HUserFn)();
        typedef void* (__cdecl* FindFn)(int, const char*);
        HUserFn hu = (HUserFn)GetProcAddress(h, "SteamAPI_GetHSteamUser");
        FindFn fi = (FindFn)GetProcAddress(h, "SteamInternal_FindOrCreateUserInterface");
        if (hu && fi) for (int v = 23; v >= 17 && !user; v--) { char n2[32]; sprintf_s(n2, "SteamUser%03d", v); user = fi(hu(), n2); }
    }
    return user;
}
static uint64_t steamIdFromApi() {
    HMODULE h = GetModuleHandleW(L"steam_api64.dll");
    if (!h) return 0;
    typedef uint64_t(__cdecl* GetIdFn)(void*);
    GetIdFn getId = (GetIdFn)GetProcAddress(h, "SteamAPI_ISteamUser_GetSteamID");
    void* user = steamUser();
    return (getId && user) ? getId(user) : 0;
}
static uint64_t steamIdFromRegistry() {
    DWORD acc = 0, sz = sizeof acc;
    if (RegGetValueW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", L"ActiveUser", RRF_RT_REG_DWORD, nullptr, &acc, &sz) != ERROR_SUCCESS || !acc) return 0;
    return 76561197960265728ULL + acc;
}

// Prepara unas claves para este contexto. Devuelve nullptr si algo no cuadra.
static Keys* prepare(const uint8_t* ctx) {
    U p, a;
    if (!readBig(ctx, p) || !readBig(ctx + 0x18, a)) { logf("unreadable context"); return nullptr; }
    int ci = -1;
    for (int i = 0; i < 128; i++) if (eq(fromHexLE(kCurves[i][0]), p) && eq(fromHexLE(kCurves[i][1]), a)) { ci = i; break; }
    if (ci < 0) { logf("context curve not in table"); return nullptr; }
    Keys* k = new Keys();
    if (!initCurve(k->curve, ci)) { logf("invalid curve %d", ci); delete k; return nullptr; }
    // el generador de la tabla debe estar en el contexto (esto fija tambien b: G esta en la curva con la b de la tabla)
    k->offG = -1;
    for (int o = 0x30; o <= 0x1C0 && k->offG < 0; o += 8) {
        U v, w;
        if (readBig(ctx + o, v) && eq(v, k->curve.gxN) && readBig(ctx + o + 0x30, w) && eq(w, k->curve.gyN)) k->offG = o;
    }
    if (k->offG < 0) { logf("generator of curve %d not found in context", ci); delete k; return nullptr; }
    uint64_t cfgSid; EnterCriticalSection(&g_cs); cfgSid = g_cfgSteamId; LeaveCriticalSection(&g_cs);
    struct Cand { uint64_t id; const char* src; } cands[3] = {
        { cfgSid, "config (steamid=)" }, { steamIdFromApi(), "Steam API" }, { steamIdFromRegistry(), "Steam registry" } };
    k->offQ = -1; int tried = 0;
    for (auto& c : cands) {
        if (!c.id || k->offQ >= 0) continue;
        bool dup = false; for (auto& c2 : cands) { if (&c2 == &c) break; if (c2.id == c.id) dup = true; }
        if (dup) continue;
        tried++;
        uint64_t d = ~c.id; U qx, qy;
        if (!mulPt(k->curve, d, k->curve.gx, k->curve.gy, qx, qy)) continue;
        U qxN = k->curve.F.fromM(qx), qyN = k->curve.F.fromM(qy);
        for (int o = 0x30; o <= 0x1C0; o += 8) {
            U v, w;
            if (readBig(ctx + o, v) && eq(v, qxN) && readBig(ctx + o + 0x30, w) && eq(w, qyN)) { k->offQ = o; break; }   // (valor, modulo): y va 0x30 despues
        }
        logf("account %llu (%s): %s", c.id - 76561197960265728ULL, c.src, k->offQ >= 0 ? "matches the game key" : "does NOT match");
        if (k->offQ >= 0) { k->d = d; k->src = c.src; k->qx = qx; k->qy = qy; k->qxN = qxN; k->qyN = qyN; }
    }
    if (!tried) { logf("could not get the Steam account (no API, no registry, no steamid= in rise_fast.txt)"); delete k; return nullptr; }
    if (k->offQ < 0) { logf("the game key matches no account found: nothing is replaced"); delete k; return nullptr; }
    // autocomprobacion: varios valores, incluidos los extremos
    const uint64_t probes[4] = { 0, ~0ULL, 0x0123456789ABCDEFULL, randNonZero() | 1 };
    for (uint64_t pv : probes) {
        uint8_t seg[128]; uint64_t back = ~pv;
        if (!encSeg(k->curve, k->qx, k->qy, pv, seg) || !decSeg(k->curve, k->d, seg, back) || back != pv) { logf("self-test failed"); delete k; return nullptr; }
    }
    logf("keys ready: curve %d, G at ctx+0x%X, Q at ctx+0x%X, account from %s", ci, k->offG, k->offQ, k->src);
    return k;
}

// Claves verificadas para este contexto (comprobado en cada llamada). nullptr = usar el original.
static const Keys* keysFor(uint64_t a) {
    const uint8_t* ctx = (const uint8_t*)a;
    long n = g_nKeys;
    for (long i = 0; i < n; i++) if (ctxMatches(ctx, g_keys[i])) return g_keys[i];
    EnterCriticalSection(&g_cs);
    const Keys* found = nullptr;
    for (long i = 0; i < g_nKeys && !found; i++) if (ctxMatches(ctx, g_keys[i])) found = g_keys[i];
    if (!found && g_prepFails < 20) {
        Keys* k = prepare(ctx);
        if (k && g_nKeys < 8) { g_keys[g_nKeys] = k; MemoryBarrier(); g_nKeys++; found = k; }
        else if (k) delete k;
        if (!found) { g_prepFails++; sprintf_s(g_detail, "Not active: %s", g_lastLog); }
    }
    LeaveCriticalSection(&g_cs);
    if (found && n == 0) writeStatus();
    return found;
}

// ---------------------------------------------------------------- comprobador de archivos de partida
// Comprueba un archivo DSSS/CITRUS como lo hace el juego al cargarlo. Devuelve true si todo cuadra.
// blocksOut: bloques CITRUS comprobados (0 si el archivo no es CITRUS).
static bool verifyBuffer(const uint8_t* f, size_t len, int& blocksOut, char* why, size_t wn) {
    const size_t kBlock = 0x40240, kData = 0x40000;
    blocksOut = 0;
    if (len < 16 + 12 + 4 || memcmp(f, "DSSS", 4)) { sprintf_s(why, wn, "not a DSSS file"); return false; }
    uint32_t ver, flags; memcpy(&ver, f + 4, 4); memcpy(&flags, f + 8, 4);
    if (ver != 2) { sprintf_s(why, wn, "DSSS version %u", ver); return false; }
    uint32_t stored; memcpy(&stored, f + len - 4, 4);
    if (murmur3(f, len - 4, 0xFFFFFFFF) != stored) { sprintf_s(why, wn, "file MurmurHash3 mismatch"); return false; }
    if (!(flags & 4)) { sprintf_s(why, wn, "no CITRUS (flags %u)", flags); return true; }   // el plugin no toca estos
    uint64_t decLen; memcpy(&decLen, f + len - 12, 8);
    size_t encLen = len - 12 - 16;
    size_t nb = encLen / kBlock;
    if (nb == 0 || encLen % kBlock != 0x1000) { sprintf_s(why, wn, "unexpected block layout"); return false; }
    if (decLen > nb * kData || decLen <= (nb - 1) * kData) { sprintf_s(why, wn, "inconsistent decrypted length"); return false; }
    long nk = g_nKeys;
    if (nk == 0) { sprintf_s(why, wn, "no keys ready"); return false; }
    std::vector<uint8_t> work(0x200 + kData);
    const Keys* use = nullptr;
    for (size_t b = 0; b < nb; b++) {
        const uint8_t* blk = f + 16 + b * kBlock;
        bool okBlock = false;
        for (long ki = 0; ki < nk && !okBlock; ki++) {
            const Keys* k = use ? use : g_keys[ki];
            memcpy(work.data(), blk + 0x20, 0x200);
            citrusAesDec(work.data(), 0x200, blk, blk + 16);
            uint64_t v[4]; bool okSeg = true;
            for (int s = 0; s < 4 && okSeg; s++) okSeg = decSeg(k->curve, k->d, work.data() + 128 * s, v[s]);
            if (okSeg) {
                uint8_t rk[16], riv[16]; memcpy(rk, &v[0], 8); memcpy(rk + 8, &v[1], 8); memcpy(riv, &v[2], 8); memcpy(riv + 8, &v[3], 8);
                memcpy(work.data() + 0x200, blk + 0x220, kData);
                citrusAesDec(work.data() + 0x200, kData, rk, riv);
                // como el juego: lo que pasa de la longitud real (ultimo bloque) cuenta como ceros en el SHA3
                uint64_t used = decLen - (uint64_t)b * kData; if (used < kData) memset(work.data() + 0x200 + used, 0, kData - (size_t)used);
                Sha3 h; h.init(); h.update(blk, 32); h.update(work.data(), 0x200 + kData - 0x20);
                uint8_t dig[32]; h.final(dig);
                if (!memcmp(dig, blk + 0x40220, 32)) { okBlock = true; use = k; }
            }
            if (use && !okBlock) break;      // con la clave ya elegida no hay que probar otras
        }
        if (!okBlock) { sprintf_s(why, wn, "block %zu of %zu does not check out (keys/AES/SHA3)", b + 1, nb); return false; }
    }
    blocksOut = (int)nb;
    sprintf_s(why, wn, "%zu blocks correct", nb);
    return true;
}
static bool readWholeFile(const wchar_t* path, std::vector<uint8_t>& out, FILETIME* mt) {
    for (int attempt = 0; attempt < 20; attempt++) {
        HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) { Sleep(100); continue; }
        LARGE_INTEGER sz; bool ok = GetFileSizeEx(h, &sz) && sz.QuadPart > 0 && sz.QuadPart < 64 * 1024 * 1024;
        if (ok) {
            out.resize((size_t)sz.QuadPart); DWORD rd = 0; size_t got = 0;
            while (ok && got < out.size()) { ok = ReadFile(h, out.data() + got, (DWORD)(out.size() - got), &rd, nullptr) && rd > 0; got += rd; }
            if (mt) GetFileTime(h, nullptr, nullptr, mt);
        }
        CloseHandle(h);
        if (ok) return true;
        Sleep(100);
    }
    return false;
}
// Copia el contenido YA COMPROBADO (el mismo buffer) a reframework/data/rise_fast_copias/<nombre>
static void backupVerified(const wchar_t* name, const std::vector<uint8_t>& data) {
    wchar_t dir[MAX_PATH], dst[MAX_PATH], prev[MAX_PATH], tmp[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, g_dataDir, -1, dir, MAX_PATH);
    wcscat_s(dir, L"\\rise_fast_backups"); CreateDirectoryW(dir, nullptr);
    swprintf_s(dst, L"%s\\%s", dir, name); swprintf_s(prev, L"%s\\%s.prev", dir, name); swprintf_s(tmp, L"%s\\%s.tmp", dir, name);
    HANDLE h = CreateFileW(tmp, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0; bool ok = WriteFile(h, data.data(), (DWORD)data.size(), &wr, nullptr) && wr == data.size();
    FlushFileBuffers(h); CloseHandle(h);
    if (!ok) { DeleteFileW(tmp); return; }
    MoveFileExW(dst, prev, MOVEFILE_REPLACE_EXISTING);
    MoveFileExW(tmp, dst, MOVEFILE_REPLACE_EXISTING);
}

// Carpeta de partidas: la que da Steam (userdata/<cuenta>/1446780/local -> .../remote/win64_save)
static bool resolveSaveDir(const char* cfgDir) {
    if (g_saveDir[0]) return true;
    if (cfgDir && cfgDir[0]) {
        wchar_t w[MAX_PATH] = L"";
        if (!MultiByteToWideChar(CP_UTF8, 0, cfgDir, -1, w, MAX_PATH) || wcslen(w) > MAX_PATH - 70) { logf("folder= in rise_fast.txt is too long"); return false; }
        DWORD at = GetFileAttributesW(w);
        if (at != INVALID_FILE_ATTRIBUTES && (at & FILE_ATTRIBUTE_DIRECTORY)) { wcscpy_s(g_saveDir, w); return true; }
        logf("folder= in rise_fast.txt does not exist: %s", cfgDir);
        return false;
    }
    HMODULE h = GetModuleHandleW(L"steam_api64.dll");
    void* user = steamUser();
    typedef bool(__cdecl* GetUDF)(void*, char*, int);
    GetUDF fn = h ? (GetUDF)GetProcAddress(h, "SteamAPI_ISteamUser_GetUserDataFolder") : nullptr;
    wchar_t cand[2][MAX_PATH] = { L"", L"" };
    char buf[MAX_PATH] = "";
    if (fn && user && fn(user, buf, MAX_PATH) && buf[0]) {
        logf("Steam user data folder: %s", buf);
        wchar_t w[MAX_PATH]; MultiByteToWideChar(CP_UTF8, 0, buf, -1, w, MAX_PATH);
        size_t L = wcslen(w); while (L && (w[L - 1] == L'\\' || w[L - 1] == L'/')) w[--L] = 0;
        wchar_t* sl = wcsrchr(w, L'\\'); wchar_t* sl2 = wcsrchr(w, L'/'); if (sl2 > sl) sl = sl2;
        if (sl) { *sl = 0; swprintf_s(cand[0], L"%s\\remote\\win64_save", w); }
    }
    wchar_t sp[MAX_PATH]; DWORD sz = sizeof sp;
    uint64_t sid = steamIdFromApi(); if (!sid) sid = steamIdFromRegistry();
    if (sid && RegGetValueW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"SteamPath", RRF_RT_REG_SZ, nullptr, sp, &sz) == ERROR_SUCCESS)
        swprintf_s(cand[1], L"%s\\userdata\\%llu\\1446780\\remote\\win64_save", sp, sid - 76561197960265728ULL);
    for (auto& c : cand) {
        if (!c[0] || wcslen(c) > MAX_PATH - 70) continue;
        DWORD at = GetFileAttributesW(c);
        if (at != INVALID_FILE_ATTRIBUTES && (at & FILE_ATTRIBUTE_DIRECTORY)) { wcscpy_s(g_saveDir, c); return true; }
    }
    return false;
}

// Contenido ya comprobado de cada archivo (por su MurmurHash3, que cambia en cada guardado porque las claves son aleatorias)
struct Seen { wchar_t name[64]; uint32_t murmur; uint64_t size; ULONGLONG mtime; };
static std::vector<Seen> g_seen;     // solo lo usa el hilo comprobador
static Seen* seenFind(const wchar_t* name) { for (auto& s : g_seen) if (!_wcsicmp(s.name, name)) return &s; return nullptr; }

struct Backup { wchar_t name[64]; std::vector<uint8_t> data; };
struct ScanResult { int newFiles, newBlocks; bool fail; wchar_t failName[64]; char why[200]; char lastOk[200]; std::vector<Backup> backups; };
// Busca archivos CITRUS con contenido nuevo (no comprobado antes), los comprueba y hace copia de los correctos.
// notBefore: los archivos sin cambios de fecha/tamano y anteriores a este instante no se releen
static void scanNew(ScanResult& r, ULONGLONG notBefore) {
    r.newFiles = r.newBlocks = 0; r.fail = false; r.failName[0] = 0; r.why[0] = 0; r.lastOk[0] = 0; r.backups.clear();
    wchar_t pat[MAX_PATH]; swprintf_s(pat, L"%s\\*.bin", g_saveDir);
    WIN32_FIND_DATAW fd; HANDLE hf = FindFirstFileW(pat, &fd);
    if (hf == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        if (wcslen(fd.cFileName) >= 64) continue;
        ULONGLONG mt = ((ULONGLONG)fd.ftLastWriteTime.dwHighDateTime << 32) | fd.ftLastWriteTime.dwLowDateTime;
        uint64_t sz = ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
        Seen* s = seenFind(fd.cFileName);
        if (s && s->mtime == mt && s->size == sz && mt < notBefore) continue;   // sin cambios y antiguo: no hace falta leerlo
        wchar_t path[MAX_PATH]; swprintf_s(path, L"%s\\%s", g_saveDir, fd.cFileName);
        std::vector<uint8_t> data;
        if (!readWholeFile(path, data, nullptr) || data.size() < 32 || memcmp(data.data(), "DSSS", 4)) continue;
        uint32_t flags; memcpy(&flags, data.data() + 8, 4);
        if (!(flags & 4)) continue;                                            // solo archivos CITRUS (los unicos que toca el plugin)
        uint32_t mh; memcpy(&mh, data.data() + data.size() - 4, 4);
        if (s && s->murmur == mh && s->size == data.size()) { s->mtime = mt; continue; }   // mismo contenido ya comprobado
        int blocks = 0; char why[200];
        LARGE_INTEGER t0, t1, fq; QueryPerformanceFrequency(&fq); QueryPerformanceCounter(&t0);
        bool ok = verifyBuffer(data.data(), data.size(), blocks, why, sizeof why);
        QueryPerformanceCounter(&t1);
        if (!ok) {
            // puede que se estuviera escribiendo: si al releerlo es distinto, se comprueba de nuevo
            Sleep(500);
            std::vector<uint8_t> again;
            if (readWholeFile(path, again, nullptr) && again != data) {
                data.swap(again);
                ok = data.size() >= 32 && verifyBuffer(data.data(), data.size(), blocks, why, sizeof why);
                if (data.size() >= 4) memcpy(&mh, data.data() + data.size() - 4, 4);
            }
        }
        if (ok && notBefore) {
            bool testFail = false;
            EnterCriticalSection(&g_cs); if (g_cfgTestFail && !g_testFailUsed) { testFail = true; g_testFailUsed = true; } LeaveCriticalSection(&g_cs);
            if (testFail) { ok = false; strcpy_s(why, "SIMULATED FAILURE (test_failure in rise_fast.txt)"); }
        }
        char nameA[64]; WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, nameA, sizeof nameA, nullptr, nullptr);
        logf("check of %s: %s (%s) in %.0f ms", nameA, ok ? "OK" : "FAILED", why, (t1.QuadPart - t0.QuadPart) * 1000.0 / fq.QuadPart);
        if (ok) {
            if (!s) { g_seen.push_back({}); s = &g_seen.back(); wcscpy_s(s->name, fd.cFileName); }
            s->murmur = mh; s->size = data.size(); s->mtime = mt;
            r.newFiles++; r.newBlocks += blocks;
            sprintf_s(r.lastOk, "%s: %s", nameA, why);
            r.backups.push_back({}); wcscpy_s(r.backups.back().name, fd.cFileName); r.backups.back().data.swap(data);
        } else if (!r.fail) {
            r.fail = true; wcscpy_s(r.failName, fd.cFileName); sprintf_s(r.why, "%s: %s", nameA, why);
        }
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
}


static void onVerifyFailure(const wchar_t* name, const char* why) {
    char nameA[64]; WideCharToMultiByte(CP_UTF8, 0, name, -1, nameA, sizeof nameA, nullptr, nullptr);
    EnterCriticalSection(&g_cs); strcpy_s(g_failedFile, nameA); LeaveCriticalSection(&g_cs);
    InterlockedIncrement(&g_resaveCount);
    disableAll("Check of %s failed (%s). The game saves again with its own encryption.", nameA[0] ? nameA : "the save", why);
}
static ULONGLONG nowFT() { FILETIME ft; GetSystemTimeAsFileTime(&ft); return ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime; }

static DWORD WINAPI VerifierThread(void*) {
    bool startupDone = false;
    long credit = 0;                       // bloques ya comprobados de mas (un archivo de un lote que se adelanto)
    ULONGLONG lastBatchEnd = 0, lastSweep = 0;
    for (;;) {
        Sleep(30);
        if (g_statusDirty) writeStatus();
        if (!startupDone && g_nKeys > 0) {
            startupDone = true;
            char cfgDir[MAX_PATH]; EnterCriticalSection(&g_cs); strcpy_s(cfgDir, g_cfgSaveDir); LeaveCriticalSection(&g_cs);
            if (!cpuHasAes()) { strcpy_s(g_verifierWhy, "the CPU has no AES-NI"); g_verifierReady = -1; }
            else if (!resolveSaveDir(cfgDir)) { strcpy_s(g_verifierWhy, "save folder not found (set it with folder= in rise_fast.txt)"); g_verifierReady = -1; }
            if (g_verifierReady < 0) { logf("checker unavailable: %s. Fast saving stays off.", g_verifierWhy); writeStatus(); continue; }
            char d8[MAX_PATH * 3]; WideCharToMultiByte(CP_UTF8, 0, g_saveDir, -1, d8, sizeof d8, nullptr, nullptr);
            logf("save folder: %s", d8);
            ScanResult r; scanNew(r, 0);
            if (r.fail) {
                sprintf_s(g_verifierWhy, "startup check failed (%s)", r.why); g_verifierReady = -1;
                logf("startup check FAILED (%s): fast saving stays off", r.why);
            } else if (r.newFiles == 0) {
                strcpy_s(g_verifierWhy, "waiting to check a first save made by the game");
                logf("startup check: no encrypted files yet; enabled after checking the first save made by the game");
            } else {
                InterlockedAdd(&g_verifiedOk, r.newFiles);
                sprintf_s(g_lastVerify, "At startup: %d files OK", r.newFiles);
                logf("startup check: %d encrypted files OK; fast saving allowed", r.newFiles);
                g_verifierReady = 1;
            }
            writeStatus();
            for (auto& bk : r.backups) backupVerified(bk.name, bk.data);
        }
        long want = g_pendingBlocks;
        if (want == 0) {
            if (lastBatchEnd && GetTickCount64() - lastBatchEnd > 30000) credit = 0;
            // Barrido de seguridad: los lotes se cuentan por bloques, no por archivo, asi que un archivo puede
            // quedar sin comprobar (escrito tarde, o un lote dado por cubierto con bloques de otro archivo).
            // De 2 s a 2 min despues del ultimo cifrado, cada segundo se comprueba todo contenido nuevo en disco.
            ULONGLONG sinceEnc = GetTickCount64() - g_lastEncTick;
            if (startupDone && g_verifierReady == 1 && g_lastEncTick && sinceEnc > 2000 && sinceEnc < 120000
                && GetTickCount64() - lastSweep > 1000) {
                lastSweep = GetTickCount64();
                ScanResult r; scanNew(r, 0);
                if (r.fail && g_pendingBlocks == 0) {
                    if (!g_disabled) onVerifyFailure(r.failName, r.why);   // primera vez: el juego vuelve a guardar
                    else {   // el plugin ya esta apagado (lo ultimo lo guardo el juego): sin bucle de re-guardados
                        g_verifierReady = -1; sprintf_s(g_verifierWhy, "rejects a save made by the game itself (%s)", r.why);
                        logf("sweep: a save made by the game itself does not pass (%s): checker turned off", r.why);
                        writeStatus();
                    }
                }
                else if (r.newFiles) {
                    InterlockedAdd(&g_verifiedOk, r.newFiles);
                    SYSTEMTIME tm; GetLocalTime(&tm);
                    sprintf_s(g_lastVerify, "%02d:%02d:%02d %d file(s) OK: %s", tm.wHour, tm.wMinute, tm.wSecond, r.newFiles, r.lastOk);
                    logf("sweep: %d more file(s) checked OK", r.newFiles);
                    writeStatus();
                }
                for (auto& bk : r.backups) backupVerified(bk.name, bk.data);
            }
            continue;
        }
        if (GetTickCount64() - g_lastEncTick < 150) continue;          // aun esta cifrando
        long mine = g_pendingMine;
        if (g_verifierReady < 0 || !startupDone) {
            if (mine > 0) onVerifyFailure(L"", "saved without being able to check the file");   // no deberia pasar: sin comprobador no se sustituye
            InterlockedAdd(&g_pendingBlocks, -want); InterlockedAdd(&g_pendingMine, -mine); writeStatus(); continue;
        }
        // esperar a que el juego escriba contenido nuevo que cubra los bloques cifrados (hasta ~15 s)
        ULONGLONG notBefore = nowFT() - 600000000ULL;                  // lo modificado en el ultimo minuto se relee siempre
        long need = want - credit; if (need < 0) need = 0;
        int gotBlocks = 0, gotFiles = 0; bool fail = false; ScanResult r; char lastOk[200] = ""; char failWhy[200] = ""; wchar_t failName[64] = L"";
        std::vector<Backup> backups;
        for (ULONGLONG t0 = GetTickCount64(); gotBlocks < need && !fail && GetTickCount64() - t0 < 15000; ) {
            scanNew(r, notBefore);
            gotBlocks += r.newBlocks; gotFiles += r.newFiles; if (r.newFiles) strcpy_s(lastOk, r.lastOk);
            for (auto& bk : r.backups) backups.push_back(std::move(bk));
            if (r.fail) { fail = true; strcpy_s(failWhy, r.why); wcscpy_s(failName, r.failName); }
            else if (gotBlocks < need) Sleep(40);
        }
        if (!fail && need > 0 && gotBlocks >= need) {   // otra pasada enseguida: otro archivo del lote ya escrito
            scanNew(r, notBefore);
            gotBlocks += r.newBlocks; gotFiles += r.newFiles; if (r.newFiles) strcpy_s(lastOk, r.lastOk);
            for (auto& bk : r.backups) backups.push_back(std::move(bk));
            if (r.fail) { fail = true; strcpy_s(failWhy, r.why); wcscpy_s(failName, r.failName); }
        }
        credit += gotBlocks - want; if (credit < 0) credit = 0;
        lastBatchEnd = GetTickCount64();
        InterlockedAdd(&g_pendingBlocks, -want); InterlockedAdd(&g_pendingMine, -mine);
        if (fail) {
            if (mine > 0) onVerifyFailure(failName, failWhy);
            else {   // lo escribio el propio juego y no pasa: el que falla es el comprobador
                g_verifierReady = -1; sprintf_s(g_verifierWhy, "rejects a save made by the game itself (%s)", failWhy);
                disableAll("The checker rejects a save made by the game itself (%s): fast saving turned off", failWhy);
            }
        } else if (gotBlocks < need) {
            if (mine > 0) {   // no se pudo comprobar lo que cifro el plugin: como un fallo, el juego vuelve a guardar todo
                char w2[120]; sprintf_s(w2, "only %d of %ld saved blocks could be read back from disk", gotBlocks, need);
                onVerifyFailure(L"", w2);
            }
            else logf("warning: a save made by the game did not fully appear on disk (%d of %ld blocks)", gotBlocks, need);
            writeStatus();
        } else {
            InterlockedAdd(&g_verifiedOk, gotFiles);
            if (g_verifierReady == 0 && gotFiles > 0 && mine == 0) {
                g_verifierReady = 1; logf("first save made by the game checked: fast saving allowed");
            }
            if (gotFiles) {
                SYSTEMTIME tm; GetLocalTime(&tm);
                sprintf_s(g_lastVerify, "%02d:%02d:%02d %d file(s) OK: %s%s", tm.wHour, tm.wMinute, tm.wSecond, gotFiles, lastOk, mine ? "" : " (game encryption)");
            }
            writeStatus();
        }
        for (auto& bk : backups) backupVerified(bk.name, bk.data);
    }
}

// ---------------------------------------------------------------- ganchos
typedef uint64_t(__fastcall* Fn6)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
static Fn6 g_orig = nullptr, g_decOrig = nullptr;
static uint8_t* g_base = nullptr;
static volatile long g_calls = 0, g_dcalls = 0;
static volatile ULONGLONG g_lastDecTick = 0;

// Descifrado de claves al cargar (Citrus+0x43FBB0): a = contexto, b = valores (salida), c = segmentos, d = bytes de valores
static uint64_t __fastcall HookDec(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) {
    long n = InterlockedIncrement(&g_dcalls);
    ULONGLONG now = GetTickCount64();
    bool newBatch = n == 1 || now - g_lastDecTick > 3000; g_lastDecTick = now;
    if (newBatch) readConfig();             // el modo (activado / desactivado) se aplica a cargas enteras
    size_t kk = (size_t)(d >> 3);
    bool shapeOk = (d & 7) == 0 && kk >= 1 && kk <= 8 && readable((const void*)c, kk * 128) && readable((const void*)b, kk * 8);
    const Keys* k = (!g_disabled && shapeOk) ? keysFor(a) : nullptr;
    uint64_t mine[8]; bool okMine = false;
    if (k) { okMine = true; for (size_t i = 0; i < kk && okMine; i++) okMine = decSeg(k->curve, k->d, (const uint8_t*)c + 128 * i, mine[i]); }
    bool replace = g_replaceLoad && g_installed == 1 && k && okMine && !g_disabled;
    if (replace && !newBatch) {
        memcpy((void*)b, mine, kk * 8);
        InterlockedIncrement(&g_decDone);
        noteBlock("Load", 0.3 * kk / 4);
        return kk;
    }
    // original del juego: siempre en el primer bloque de cada carga, en modo sombra y si algo no cuadra
    uint64_t r = g_decOrig(a, b, c, d, e, f);
    if (k && okMine && r == kk) {
        InterlockedIncrement(&g_decChecks);
        if (memcmp((const void*)b, mine, kk * 8) != 0) disableAll("Own decryption does not match the game's (load %ld)", n);
        else logf("dec #%ld compared with the game code: identical (%zu segments)", n, kk);
    } else if (g_replaceLoad && shapeOk && !g_disabled) {
        InterlockedIncrement(&g_decFallbacks);
        logf("dec #%ld: using the original function (keys=%d own=%d ret=%llu)", n, k != nullptr, okMine, r);
    }
    return r;
}

// Cifrado de claves al guardar (Citrus+0x43ED10): a = contexto, b = segmentos (salida), c = valores, d = bytes de valores
static uint64_t __fastcall Hook(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) {
    long n = InterlockedIncrement(&g_calls);
    if (n == 1 || GetTickCount64() - g_lastEncTick > 3000) readConfig();   // el modo se aplica a guardados enteros
    const uint8_t* in = (const uint8_t*)c; uint8_t* out = (uint8_t*)b;
    size_t nseg = (size_t)(d >> 3);
    bool shapeOk = (d & 7) == 0 && nseg >= 1 && nseg <= 8 && readable(in, d) && readable(out, nseg * 128);
    // lote de guardado (para el comprobador de archivos)
    g_lastEncTick = GetTickCount64();
    if (InterlockedIncrement(&g_pendingBlocks) == 1) writeStatus();     // "por_comprobar" > 0 mientras no se haya comprobado
    const Keys* k = (!g_disabled && shapeOk) ? keysFor(a) : nullptr;
    if (g_replace && k && g_verifierReady == 1 && !g_disabled) {
        LARGE_INTEGER fq, t0, t1; QueryPerformanceFrequency(&fq); QueryPerformanceCounter(&t0);
        uint8_t tmp[8 * 128]; bool ok = true;
        for (size_t i = 0; i < nseg && ok; i++) {
            uint64_t v; memcpy(&v, in + 8 * i, 8);
            uint64_t back = ~v;
            ok = encSeg(k->curve, k->qx, k->qy, v, tmp + 128 * i) && decSeg(k->curve, k->d, tmp + 128 * i, back) && back == v;
        }
        // el contexto no debe haber cambiado mientras se cifraba
        if (ok && !ctxMatches((const uint8_t*)a, k)) ok = false;
        QueryPerformanceCounter(&t1);
        if (ok) {
            memcpy(out, tmp, nseg * 128);
            InterlockedIncrement(&g_pendingMine);
            InterlockedIncrement(&g_encDone);
            noteBlock("Save", (t1.QuadPart - t0.QuadPart) * 1000.0 / fq.QuadPart);
            g_lastEncTick = GetTickCount64();
            return nseg;
        }
        InterlockedIncrement(&g_fallbacks);
        logf("#%ld verification failed: using the original function", n);
        writeStatus();
    }
    uint64_t r = g_orig(a, b, c, d, e, f);
    if (k && !g_replace) {
        // modo sombra: lo que cifra el juego debe descifrarse con estas claves
        int okGame = 0; for (size_t i = 0; i < nseg; i++) { uint64_t v, back; memcpy(&v, in + 8 * i, 8); if (decSeg(k->curve, k->d, out + 128 * i, back) && back == v) okGame++; }
        if ((size_t)okGame != nseg) disableAll("What the game encrypts does not decrypt with the prepared keys (save %ld)", n);
    }
    g_lastEncTick = GetTickCount64();
    return r;
}

// ---------------------------------------------------------------- instalacion
// Copia memoria que otro hilo podria liberar en cualquier momento: si falla, se salta (sin cerrar el juego)
static bool safeCopy(void* dst, const void* src, size_t n) {
    __try { memcpy(dst, src, n); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
static uint8_t* findCitrus() {
    uint8_t* a = nullptr; MEMORY_BASIC_INFORMATION m{};
    while (VirtualQuery(a, &m, sizeof m)) {
        if (m.State == MEM_COMMIT && m.Type == MEM_PRIVATE && m.BaseAddress == m.AllocationBase && m.RegionSize >= 0x1000
            && !(m.Protect & (PAGE_NOACCESS | PAGE_GUARD))) {
            uint8_t* b = (uint8_t*)m.BaseAddress;
            int32_t lfa = 0; uint16_t mach = 0; uint32_t er = 0, nameRva = 0; char name[11] = { 0 };
            if (safeCopy(&lfa, b + 0x3C, 4) && lfa > 0 && lfa < 0x300 && safeCopy(&mach, b + lfa + 4, 2) && mach == 0x8664
                && safeCopy(&er, b + lfa + 24 + 112, 4) && er && er < 0x10000000
                && safeCopy(&nameRva, b + er + 12, 4) && nameRva && nameRva < 0x10000000
                && safeCopy(name, b + nameRva, 10) && _strnicmp(name, "Citrus.dll", 10) == 0) return b;
        }
        a = (uint8_t*)m.BaseAddress + m.RegionSize;
    }
    return nullptr;
}

static const uint8_t kProlog[12] = { 0x40,0x55, 0x56, 0x57, 0x41,0x54, 0x41,0x55, 0x41,0x56, 0x41,0x57 };
// Trampolin: el prologo original y un salto de vuelta a fn+12. No toca la funcion del juego.
static Fn6 makeTrampoline(uint8_t* fn) {
    uint8_t* tr = (uint8_t*)VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!tr) return nullptr;
    memcpy(tr, kProlog, 12);
    uint8_t* back = fn + 12;
    tr[12] = 0x48; tr[13] = 0xB8; memcpy(tr + 14, &back, 8); tr[22] = 0xFF; tr[23] = 0xE0;
    FlushInstructionCache(GetCurrentProcess(), tr, 64);
    return (Fn6)tr;
}
// Escribe los saltos "mov rax, hook; jmp rax" sobre los prologos con los demas hilos del juego en pausa
// (como MinHook), para que ningun hilo ejecute una instruccion a medio escribir. Si un hilo esta justo dentro
// de esos 12 bytes, se reanuda todo y se reintenta. Mientras hay hilos en pausa no se reserva memoria ni se escribe
// el registro (un hilo pausado podria tener el bloqueo). Devuelve false sin tocar nada si no se pudo.
static bool patchAll(uint8_t* const* fns, void* const* hooks, int count) {
    for (int attempt = 0; attempt < 50; attempt++) {
        std::vector<DWORD> tids; std::vector<HANDLE> hs;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == INVALID_HANDLE_VALUE) return false;
        THREADENTRY32 te{}; te.dwSize = sizeof te;
        DWORD pid = GetCurrentProcessId(), me = GetCurrentThreadId();
        if (Thread32First(snap, &te)) do {
            if (te.th32OwnerProcessID == pid && te.th32ThreadID != me) tids.push_back(te.th32ThreadID);
        } while (Thread32Next(snap, &te));
        CloseHandle(snap);
        hs.reserve(tids.size());
        // --- desde aqui, sin reservas de memoria hasta reanudar ---
        for (DWORD t : tids) {
            HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, FALSE, t);
            if (!h) continue;
            if (SuspendThread(h) == (DWORD)-1) { CloseHandle(h); continue; }
            hs.push_back(h);
        }
        bool busy = false;
        for (HANDLE h : hs) {
            CONTEXT c{}; c.ContextFlags = CONTEXT_CONTROL;
            if (!GetThreadContext(h, &c)) continue;
            for (int i = 0; i < count; i++) if (c.Rip > (DWORD64)fns[i] && c.Rip < (DWORD64)fns[i] + 12) busy = true;
        }
        bool ok = !busy;
        DWORD old[8];
        if (ok) for (int i = 0; i < count && ok; i++) ok = VirtualProtect(fns[i], 12, PAGE_EXECUTE_READWRITE, &old[i]) != 0;
        if (ok) {
            for (int i = 0; i < count; i++) {
                uint8_t code[12] = { 0x48, 0xB8 }; memcpy(code + 2, &hooks[i], 8); code[10] = 0xFF; code[11] = 0xE0;
                memcpy(fns[i], code, 12);
                VirtualProtect(fns[i], 12, old[i], &old[i]);
                FlushInstructionCache(GetCurrentProcess(), fns[i], 12);
            }
        }
        for (HANDLE h : hs) { ResumeThread(h); CloseHandle(h); }
        // --- hilos reanudados ---
        if (ok) return true;
        if (!busy) return false;      // VirtualProtect fallo: no se ha escrito nada
        Sleep(2);
    }
    return false;
}

static DWORD WINAPI Worker(void*) {
    for (int i = 0; i < 600 && !g_base; i++) { g_base = findCitrus(); if (!g_base) Sleep(500); }
    if (!g_base) { logf("Citrus.dll not found"); g_installed = -1; strcpy_s(g_detail, "Game encryption module not found"); writeStatus(); return 0; }
    uint8_t* fe = g_base + 0x43ED10;   // cifrado: prologo + "mov dword [rbp-68h], 100" en +0x5A
    uint8_t* fd = g_base + 0x43FBB0;   // descifrado: prologo + "shr r15,3" en +0x4E
    static const uint8_t kMark[7] = { 0xC7,0x45,0x98,0x64,0x00,0x00,0x00 };
    static const uint8_t kMarkDec[4] = { 0x49,0xC1,0xEF,0x03 };
    // Otra copia del mod (p. ej. la version antigua citrus_fast.dll) ya engancho estas funciones:
    // su salto "mov rax, imm64; jmp rax" sustituye al prologo. No se toca nada y se avisa con claridad.
    auto hooked = [](uint8_t* f) { return readable(f, 12) && f[0] == 0x48 && f[1] == 0xB8 && f[10] == 0xFF && f[11] == 0xE0; };
    char oldDll[MAX_PATH]; sprintf_s(oldDll, "%s\\..\\plugins\\citrus_fast.dll", g_dataDir);
    bool oldPresent = GetFileAttributesA(oldDll) != INVALID_FILE_ATTRIBUTES;
    if (hooked(fe) || hooked(fd)) {
        logf("the Citrus functions are already hooked by another copy of this mod%s: nothing installed",
             oldPresent ? " (old citrus_fast.dll found in reframework/plugins)" : "");
        g_installed = -1;
        strcpy_s(g_detail, oldPresent ? "Old version installed: delete citrus_fast.dll and citrus_fast_menu.lua"
                                      : "Another copy of this mod is installed: keep only rise_fast.dll");
        writeStatus(); return 0;
    }
    bool encOk = readable(fe, 0x80) && !memcmp(fe, kProlog, 12) && !memcmp(fe + 0x5A, kMark, 7);
    bool decOk = readable(fd, 0x80) && !memcmp(fd, kProlog, 12) && !memcmp(fd + 0x4E, kMarkDec, 4);
    // las dos o ninguna: el descifrado del juego hace falta para las comprobaciones
    if (!encOk || !decOk) {
        logf("Citrus functions are not the expected ones (different game version?)%s: nothing installed",
             oldPresent ? "; old citrus_fast.dll found in reframework/plugins" : "");
        g_installed = -1;
        strcpy_s(g_detail, oldPresent ? "Old version installed: delete citrus_fast.dll and citrus_fast_menu.lua"
                                      : "Different game version: nothing was changed");
        writeStatus(); return 0;
    }
    readConfig();
    // las dos funciones se enganchan juntas o ninguna (el comprobador necesita el descifrado del juego)
    Fn6 trDec = makeTrampoline(fd), trEnc = makeTrampoline(fe);
    g_decOrig = trDec; g_orig = trEnc;           // listos antes de que un hilo pueda entrar en los ganchos
    uint8_t* fns[2] = { fd, fe }; void* hooks[2] = { (void*)&HookDec, (void*)&Hook };
    if (!trDec || !trEnc || !patchAll(fns, hooks, 2)) {
        logf("could not install the hooks: nothing changed");
        g_installed = -1; strcpy_s(g_detail, "Could not install the hook"); writeStatus(); return 0;
    }
    logf("installed at Citrus+0x43ED10 and +0x43FBB0 (base %p), mode %s%s", g_base, g_replace ? "replace" : "shadow", g_replaceLoad ? "+load" : "");
    g_installed = g_orig ? 1 : -1;
    if (g_nKeys == 0) strcpy_s(g_detail, "Installed; activates on the first load or save");
    writeStatus();
    CloseHandle(CreateThread(nullptr, 0, VerifierThread, nullptr, 0, nullptr));
    return 0;
}

#ifdef CITRUS_TEST
// Pruebas sin el juego:
//   citrus_test.exe                          -> ida y vuelta en las 128 curvas, vectores de AES y SHA3
//   citrus_test.exe verify <sid> <archivos>  -> comprueba archivos reales y copias corrompidas a proposito
//   citrus_test.exe makesegs <sid> <salida>  -> segmentos cifrados aqui para descifrarlos con CitrusPoC (C#)
//   citrus_test.exe checksegs <sid> <entrada>-> descifra aqui segmentos cifrados por CitrusPoC
static bool hexEq(const uint8_t* b, const char* hex) { for (int i = 0; hex[2 * i]; i++) { unsigned v; sscanf_s(hex + 2 * i, "%2x", &v); if (b[i] != v) return false; } return true; }
static Keys* testKeys(int ci, uint64_t sid) {
    Keys* k = new Keys(); initCurve(k->curve, ci); k->d = ~sid; k->src = "prueba";
    mulPt(k->curve, k->d, k->curve.gx, k->curve.gy, k->qx, k->qy); k->qxN = k->curve.F.fromM(k->qx); k->qyN = k->curve.F.fromM(k->qy);
    return k;
}
int main(int argc, char** argv) {
    InitializeCriticalSection(&g_cs);
    int bad = 0;
    // SHA3-256 y AES-128 contra vectores oficiales
    { Sha3 h; h.init(); uint8_t o[32]; h.final(o); bool a = hexEq(o, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
      h.init(); h.update((const uint8_t*)"abc", 3); h.final(o); bool b = hexEq(o, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
      std::vector<uint8_t> m(200, 0xA3); h.init(); h.update(m.data(), 200); h.final(o); bool c = hexEq(o, "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787");
      printf("SHA3-256 vectores: %s %s %s\n", a ? "ok" : "MAL", b ? "ok" : "MAL", c ? "ok" : "MAL"); if (!a || !b || !c) bad++; }
    { uint8_t key[16], ct[16] = { 0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a };
      for (int i = 0; i < 16; i++) key[i] = (uint8_t)i;
      AesDecKey dk; aesDecKey(key, dk); uint8_t pt[16]; _mm_storeu_si128((__m128i*)pt, aesDecBlock(dk, _mm_loadu_si128((const __m128i*)ct)));
      bool a = hexEq(pt, "00112233445566778899aabbccddeeff"); printf("AES-128 FIPS-197: %s (AES-NI %s)\n", a ? "ok" : "MAL", cpuHasAes() ? "si" : "no"); if (!a) bad++; }
    if (argc >= 4 && !strcmp(argv[1], "verify")) {
        uint64_t sid = _strtoui64(argv[2], nullptr, 10);
        for (int ci = 0; ci < 128; ci++) g_keys[0] = nullptr;
        // la curva se averigua probando el primer bloque
        for (int fi = 3; fi < argc; fi++) {
            std::vector<uint8_t> f; wchar_t w[MAX_PATH]; MultiByteToWideChar(CP_ACP, 0, argv[fi], -1, w, MAX_PATH);
            if (!readWholeFile(w, f, nullptr)) { printf("%s: no se puede leer\n", argv[fi]); bad++; continue; }
            int found = -1; char why[200]; int blocks = 0;
            for (int ci = 0; ci < 128 && found < 0; ci++) {
                Keys* k = testKeys(ci, sid); g_keys[0] = k; g_nKeys = 1;
                std::vector<uint8_t> one(f); // solo para elegir curva: basta con que pase
                if (verifyBuffer(one.data(), one.size(), blocks, why, sizeof why)) found = ci;
                else delete k;
            }
            if (found < 0) { printf("%s: FALLO con todas las curvas (%s)\n", argv[fi], why); bad++; continue; }
            LARGE_INTEGER fq, t0, t1; QueryPerformanceFrequency(&fq); QueryPerformanceCounter(&t0);
            bool ok = verifyBuffer(f.data(), f.size(), blocks, why, sizeof why);
            QueryPerformanceCounter(&t1);
            printf("%s: curva %d, %s (%s) en %.1f ms\n", argv[fi], found, ok ? "CORRECTO" : "FALLO", why, (t1.QuadPart - t0.QuadPart) * 1000.0 / fq.QuadPart);
            if (!ok) bad++;
            // corrupciones a proposito: todas deben detectarse
            uint32_t flags; memcpy(&flags, f.data() + 8, 4);
            if (flags & 4) {
                size_t nb = (f.size() - 28) / 0x40240;
                struct { const char* what; size_t off; bool fixMurmur; } cases[] = {
                    { "1 byte de las claves envueltas, bloque 1", 16 + 0x20 + 5, true },
                    { "1 byte de las claves envueltas, ultimo bloque", 16 + (nb - 1) * 0x40240 + 0x20 + 0x1FF, true },
                    { "1 byte de los datos, bloque 2", 16 + 1 * 0x40240 % (nb * 0x40240) + 0x220 + 12345, true },
                    { "1 byte del hash SHA3, bloque 1", 16 + 0x40220, true },
                    { "1 byte de la clave AES exterior", 16 + 3, true },
                    { "1 byte sin arreglar MurmurHash", 16 + 0x220 + 7, false } };
                for (auto& cs : cases) {
                    std::vector<uint8_t> g(f); g[cs.off] ^= 0x01;
                    if (cs.fixMurmur) { uint32_t mh = murmur3(g.data(), g.size() - 4, 0xFFFFFFFF); memcpy(g.data() + g.size() - 4, &mh, 4); }
                    bool r = verifyBuffer(g.data(), g.size(), blocks, why, sizeof why);
                    printf("   corrupcion '%s': %s (%s)\n", cs.what, r ? "NO DETECTADA" : "detectada", why);
                    if (r) bad++;
                }
                // claves validas pero de otro bloque: se copia clave AES exterior + IV + claves envueltas (0x220 bytes)
                // del bloque 2 al bloque 1. Los segmentos ElGamal se descifran bien (son de la misma cuenta), pero dan
                // las claves del bloque 2: los datos del bloque 1 salen mal y el SHA3 debe rechazarlo.
                if (nb >= 2) {
                    std::vector<uint8_t> g(f);
                    memcpy(g.data() + 16, g.data() + 16 + 0x40240, 0x220);
                    uint32_t mh = murmur3(g.data(), g.size() - 4, 0xFFFFFFFF); memcpy(g.data() + g.size() - 4, &mh, 4);
                    std::vector<uint8_t> ek(g.data() + 16 + 0x20, g.data() + 16 + 0x220); citrusAesDec(ek.data(), 0x200, g.data() + 16, g.data() + 32);
                    uint64_t v; Keys* k = g_keys[0]; int segsOk = 0; for (int q = 0; q < 4; q++) segsOk += decSeg(k->curve, k->d, ek.data() + 128 * q, v);
                    bool r = verifyBuffer(g.data(), g.size(), blocks, why, sizeof why);
                    printf("   claves validas de otro bloque (%d/4 segmentos se descifran): %s (%s)\n", segsOk, r ? "NO DETECTADA" : "detectada", why);
                    if (r || segsOk != 4) bad++;
                }
            }
        }
        printf("%s\n", bad ? "HAY FALLOS" : "todo correcto");
        return bad ? 1 : 0;
    }
    if (argc >= 4 && !strcmp(argv[1], "makesegs")) {
        // formato por linea: curva valor_hex segmento_hex(256)
        uint64_t sid = _strtoui64(argv[2], nullptr, 10); FILE* o = nullptr; fopen_s(&o, argv[3], "w");
        int cnt = 0;
        for (int ci = 0; ci < 128; ci++) {
            Keys* k = testKeys(ci, sid);
            for (int r = 0; r < 40; r++) {
                uint64_t v = r == 0 ? 0 : r == 1 ? ~0ULL : r == 2 ? 1 : randNonZero(); uint8_t seg[128];
                if (!encSeg(k->curve, k->qx, k->qy, v, seg)) { printf("encSeg fallo curva %d\n", ci); bad++; continue; }
                fprintf(o, "%d %016llx ", ci, v); for (int i = 0; i < 128; i++) fprintf(o, "%02x", seg[i]); fprintf(o, "\n"); cnt++;
            }
            delete k;
        }
        fclose(o); printf("%d segmentos escritos\n", cnt); return bad;
    }
    if (argc >= 4 && !strcmp(argv[1], "checksegs")) {
        uint64_t sid = _strtoui64(argv[2], nullptr, 10); FILE* in = nullptr; fopen_s(&in, argv[3], "r");
        char line[600]; int cnt = 0, ok = 0; Keys* ks[128] = { 0 };
        while (in && fgets(line, sizeof line, in)) {
            int ci; unsigned long long v; char hex[300];
            if (sscanf_s(line, "%d %llx %299s", &ci, &v, hex, (unsigned)sizeof hex) != 3) continue;
            uint8_t seg[128]; for (int i = 0; i < 128; i++) { unsigned b; sscanf_s(hex + 2 * i, "%2x", &b); seg[i] = (uint8_t)b; }
            if (!ks[ci]) ks[ci] = testKeys(ci, sid);
            uint64_t back; cnt++; if (decSeg(ks[ci]->curve, ks[ci]->d, seg, back) && back == v) ok++; else printf("fallo curva %d valor %llx\n", ci, v);
        }
        if (in) fclose(in);
        printf("segmentos de CitrusPoC descifrados aqui: %d/%d correctos\n", ok, cnt); return ok == cnt && cnt > 0 ? 0 : 1;
    }
    int total = 0, p1 = 0;
    for (int ci = 0; ci < 128; ci++) {
        Curve c; if (!initCurve(c, ci)) { printf("curva %d: G no esta en la curva\n", ci); bad++; continue; }
        if (!c.F.p3mod4) p1++;
        uint64_t d = randNonZero(); U qx, qy; mulPt(c, d, c.gx, c.gy, qx, qy);
        for (int r = 0; r < 20; r++) {
            uint64_t v = randNonZero(); if (r == 0) v = 0; if (r == 1) v = ~0ULL;
            uint8_t seg[128]; uint64_t back = 1; total++;
            if (!encSeg(c, qx, qy, v, seg) || !decSeg(c, d, seg, back) || back != v) { bad++; printf("fallo curva %d valor %llx\n", ci, v); }
        }
    }
    printf("128 curvas (%d con p = 1 mod 4): %d/%d ida y vuelta correctas\n", p1, total - bad, total);
    return bad ? 1 : 0;
}
#else
// Red de seguridad: con un parametro no valido (p. ej. una ruta demasiado larga), las funciones _s de la CRT
// de este plugin devuelven error en vez de cerrar el juego. Solo afecta a la CRT propia del plugin (/MT).
static void __cdecl noInvalidParam(const wchar_t*, const wchar_t*, const wchar_t*, unsigned, uintptr_t) {}
BOOL APIENTRY DllMain(HMODULE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        _set_invalid_parameter_handler(noInvalidParam);
        InitializeCriticalSection(&g_cs);
        char dir[MAX_PATH] = ""; DWORD dl = GetModuleFileNameA(nullptr, dir, MAX_PATH);
        if (dl == 0 || dl >= MAX_PATH - 1) return TRUE;
        char* s = strrchr(dir, '\\'); if (s) *s = 0;
        // la ruta mas larga que se construye es <dir>\reframework\data\rise_fast_backups\<nombre de 63>.prev
        if (strlen(dir) > MAX_PATH - 120) return TRUE;   // carpeta del juego demasiado larga: el plugin no hace nada
        char path[MAX_PATH]; sprintf_s(path, "%s\\reframework\\data\\rise_fast.log", dir);
        sprintf_s(g_dataDir, "%s\\reframework\\data", dir);
        sprintf_s(g_cfgPath, "%s\\reframework\\data\\rise_fast.txt", dir);
        sprintf_s(g_statusPath, "%s\\reframework\\data\\rise_fast_status.json", dir);
        g_log = _fsopen(path, "a", _SH_DENYNO);
        logf("Rise Fast Save & Load 1.4 loaded");
        readConfig(); writeStatus();
        CloseHandle(CreateThread(nullptr, 0, Worker, nullptr, 0, nullptr));
    }
    return TRUE;
}
#endif
