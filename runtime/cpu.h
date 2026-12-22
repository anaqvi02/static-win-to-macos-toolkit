#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <math.h>
#include <float.h>

typedef union {
    uint8_t  u8[32];
    int8_t   i8[32];
    uint16_t u16[16];
    int16_t  i16[16];
    uint32_t u32[8];
    int32_t  i32[8];
    uint64_t u64[4];
    int64_t  i64[4];
    float    f32[8];
    double   f64[4];
    __uint128_t u128[2];
} XMMReg;

typedef struct CPUState {
    uint64_t r[16];    // 0:RAX 1:RCX 2:RDX 3:RBX 4:RSP 5:RBP 6:RSI 7:RDI 8..15:R8..R15
    XMMReg   xmm[16];
    uint64_t rip;
    uint8_t  cf, pf, af, zf, sf, of, df;
    uint32_t mxcsr;
    uint64_t gs_base;
    uint64_t fs_base;
    double   st[8];
    int      fp_top;
    uint16_t fp_sw;
    uint16_t fp_cw;
    uint64_t call_depth;
} CPUState;

// Register index helpers
enum {
    R_RAX = 0, R_RCX = 1, R_RDX = 2, R_RBX = 3,
    R_RSP = 4, R_RBP = 5, R_RSI = 6, R_RDI = 7,
    R_R8  = 8, R_R9  = 9, R_R10 = 10, R_R11 = 11,
    R_R12 = 12, R_R13 = 13, R_R14 = 14, R_R15 = 15
};

// Direct flat memory access (PE mapped at 0x140000000, heap/stack native pointers)
static inline uint8_t  ld8 (uint64_t a) { return *(const uint8_t  *)(uintptr_t)a; }
static inline uint16_t ld16(uint64_t a) { uint16_t v; memcpy(&v, (const void *)(uintptr_t)a, 2); return v; }
static inline uint32_t ld32(uint64_t a) { uint32_t v; memcpy(&v, (const void *)(uintptr_t)a, 4); return v; }
static inline uint64_t ld64(uint64_t a) { uint64_t v; memcpy(&v, (const void *)(uintptr_t)a, 8); return v; }
static inline __uint128_t ld128(uint64_t a) { __uint128_t v; memcpy(&v, (const void *)(uintptr_t)a, 16); return v; }

static inline void st8 (uint64_t a, uint8_t  v) { *(uint8_t *)(uintptr_t)a = v; }
static inline void st16(uint64_t a, uint16_t v) { memcpy((void *)(uintptr_t)a, &v, 2); }
static inline void st32(uint64_t a, uint32_t v) { memcpy((void *)(uintptr_t)a, &v, 4); }
static inline void st64(uint64_t a, uint64_t v) { memcpy((void *)(uintptr_t)a, &v, 8); }
static inline void st128(uint64_t a, __uint128_t v) { memcpy((void *)(uintptr_t)a, &v, 16); }

static inline float  ldf32(uint64_t a) { float  v; memcpy(&v, (const void *)(uintptr_t)a, 4); return v; }
static inline double ldf64(uint64_t a) { double v; memcpy(&v, (const void *)(uintptr_t)a, 8); return v; }
static inline void   stf32(uint64_t a, float  v) { memcpy((void *)(uintptr_t)a, &v, 4); }
static inline void   stf64(uint64_t a, double v) { memcpy((void *)(uintptr_t)a, &v, 8); }

static inline float  u32_to_f32(uint32_t u) { float  f; memcpy(&f, &u, 4); return f; }
static inline uint32_t f32_to_u32(float  f) { uint32_t u; memcpy(&u, &f, 4); return u; }
static inline double u64_to_f64(uint64_t u) { double d; memcpy(&d, &u, 8); return d; }
static inline uint64_t f64_to_u64(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }

static inline void push64(CPUState *s, uint64_t v) {
    s->r[R_RSP] -= 8;
    st64(s->r[R_RSP], v);
}
static inline uint64_t pop64(CPUState *s) {
    uint64_t v = ld64(s->r[R_RSP]);
    s->r[R_RSP] += 8;
    return v;
}

static inline uint8_t calc_pf(uint8_t x) {
    x ^= x >> 4;
    x ^= x >> 2;
    x ^= x >> 1;
    return (uint8_t)((~x) & 1);
}

static inline uint64_t get_flags(const CPUState *s) {
    return 0x202ULL
        | ((uint64_t)s->cf << 0)
        | ((uint64_t)s->pf << 2)
        | ((uint64_t)s->af << 4)
        | ((uint64_t)s->zf << 6)
        | ((uint64_t)s->sf << 7)
        | ((uint64_t)s->df << 10)
        | ((uint64_t)s->of << 11);
}

static inline void set_flags(CPUState *s, uint64_t f) {
    s->cf = (uint8_t)((f >> 0) & 1);
    s->pf = (uint8_t)((f >> 2) & 1);
    s->af = (uint8_t)((f >> 4) & 1);
    s->zf = (uint8_t)((f >> 6) & 1);
    s->sf = (uint8_t)((f >> 7) & 1);
    s->df = (uint8_t)((f >> 10) & 1);
    s->of = (uint8_t)((f >> 11) & 1);
}

static inline uint64_t mask_sz(int sz) {
    if (sz == 1) return 0xffULL;
    if (sz == 2) return 0xffffULL;
    if (sz == 4) return 0xffffffffULL;
    return 0xffffffffffffffffULL;
}

static inline uint64_t sign_bit(int sz) {
    return 1ULL << (sz * 8 - 1);
}

static inline void set_szp(CPUState *s, uint64_t res, int sz) {
    uint64_t m = mask_sz(sz);
    res &= m;
    s->zf = (res == 0);
    s->sf = ((res & sign_bit(sz)) != 0);
    s->pf = calc_pf((uint8_t)res);
}

static inline uint64_t do_add(CPUState *s, uint64_t a, uint64_t b, int sz, uint64_t cin) {
    uint64_t m = mask_sz(sz);
    a &= m; b &= m;
    uint64_t r = a + b + cin;
    uint64_t rm = r & m;
    if (sz == 8) {
        s->cf = cin ? (rm <= a) : (rm < a);
    } else {
        s->cf = (r > m);
    }
    uint64_t sb = sign_bit(sz);
    s->of = (((~(a ^ b)) & (a ^ rm) & sb) != 0);
    s->af = (((a ^ b ^ rm) & 0x10) != 0);
    set_szp(s, rm, sz);
    return rm;
}

static inline uint64_t do_sub(CPUState *s, uint64_t a, uint64_t b, int sz, uint64_t bin) {
    uint64_t m = mask_sz(sz);
    a &= m; b &= m;
    uint64_t r = a - b - bin;
    uint64_t rm = r & m;
    s->cf = bin ? (a <= b) : (a < b);
    uint64_t sb = sign_bit(sz);
    s->of = (((a ^ b) & (a ^ rm) & sb) != 0);
    s->af = (((a ^ b ^ rm) & 0x10) != 0);
    set_szp(s, rm, sz);
    return rm;
}

static inline uint64_t do_logic(CPUState *s, uint64_t r, int sz) {
    uint64_t rm = r & mask_sz(sz);
    s->cf = 0;
    s->of = 0;
    s->af = 0;
    set_szp(s, rm, sz);
    return rm;
}

static inline uint64_t do_inc(CPUState *s, uint64_t a, int sz) {
    uint8_t old_cf = s->cf;
    uint64_t r = do_add(s, a, 1, sz, 0);
    s->cf = old_cf;
    return r;
}

static inline uint64_t do_dec(CPUState *s, uint64_t a, int sz) {
    uint8_t old_cf = s->cf;
    uint64_t r = do_sub(s, a, 1, sz, 0);
    s->cf = old_cf;
    return r;
}

static inline uint64_t do_neg(CPUState *s, uint64_t a, int sz) {
    return do_sub(s, 0, a, sz, 0);
}

static inline uint64_t do_shl(CPUState *s, uint64_t a, uint64_t cnt, int sz) {
    uint64_t m = mask_sz(sz);
    uint64_t c = cnt & ((sz == 8) ? 63 : 31);
    if (c == 0) return a & m;
    a &= m;
    uint64_t r = (a << c) & m;
    int bits = sz * 8;
    if (c <= (uint64_t)bits) {
        s->cf = (uint8_t)((a >> (bits - c)) & 1);
    } else {
        s->cf = 0;
    }
    if (c == 1) {
        s->of = (uint8_t)(((r >> (bits - 1)) & 1) ^ s->cf);
    }
    set_szp(s, r, sz);
    return r;
}

static inline uint64_t do_shr(CPUState *s, uint64_t a, uint64_t cnt, int sz) {
    uint64_t m = mask_sz(sz);
    uint64_t c = cnt & ((sz == 8) ? 63 : 31);
    if (c == 0) return a & m;
    a &= m;
    uint64_t r = (c >= (uint64_t)(sz * 8)) ? 0 : (a >> c);
    if (c <= (uint64_t)(sz * 8)) {
        s->cf = (uint8_t)((a >> (c - 1)) & 1);
    } else {
        s->cf = 0;
    }
    if (c == 1) {
        s->of = (uint8_t)((a >> (sz * 8 - 1)) & 1);
    }
    set_szp(s, r, sz);
    return r;
}

static inline uint64_t do_sar(CPUState *s, uint64_t a, uint64_t cnt, int sz) {
    uint64_t m = mask_sz(sz);
    uint64_t c = cnt & ((sz == 8) ? 63 : 31);
    if (c == 0) return a & m;
    int64_t sa;
    if (sz == 1) sa = (int8_t)a;
    else if (sz == 2) sa = (int16_t)a;
    else if (sz == 4) sa = (int32_t)a;
    else sa = (int64_t)a;
    uint64_t r;
    if (c >= (uint64_t)(sz * 8)) {
        s->cf = (sa < 0) ? 1 : 0;
        r = (sa < 0) ? m : 0;
    } else {
        s->cf = (uint8_t)((sa >> (c - 1)) & 1);
        r = ((uint64_t)(sa >> c)) & m;
    }
    if (c == 1) s->of = 0;
    set_szp(s, r, sz);
    return r;
}

static inline uint64_t do_rol(CPUState *s, uint64_t a, uint64_t cnt, int sz) {
    uint64_t m = mask_sz(sz);
    int bits = sz * 8;
    uint64_t c = (cnt & ((sz == 8) ? 63 : 31)) % bits;
    if (c == 0) return a & m;
    a &= m;
    uint64_t r = ((a << c) | (a >> (bits - c))) & m;
    s->cf = (uint8_t)(r & 1);
    if (c == 1) s->of = (uint8_t)(((r >> (bits - 1)) & 1) ^ s->cf);
    return r;
}

static inline uint64_t do_ror(CPUState *s, uint64_t a, uint64_t cnt, int sz) {
    uint64_t m = mask_sz(sz);
    int bits = sz * 8;
    uint64_t c = (cnt & ((sz == 8) ? 63 : 31)) % bits;
    if (c == 0) return a & m;
    a &= m;
    uint64_t r = ((a >> c) | (a << (bits - c))) & m;
    s->cf = (uint8_t)((r >> (bits - 1)) & 1);
    if (c == 1) s->of = (uint8_t)(((r >> (bits - 1)) & 1) ^ ((r >> (bits - 2)) & 1));
    return r;
}

static inline uint64_t do_rcr(CPUState *s, uint64_t a, uint64_t cnt, int sz) {
    uint64_t m = mask_sz(sz);
    int bits = sz * 8;
    uint64_t c = (cnt & ((sz == 8) ? 63 : 31)) % (bits + 1);
    a &= m;
    for (uint64_t i = 0; i < c; i++) {
        uint8_t lsb = (uint8_t)(a & 1);
        a = (a >> 1) | ((uint64_t)s->cf << (bits - 1));
        s->cf = lsb;
    }
    return a & m;
}

static inline void do_ucomiss(CPUState *s, float a, float b) {
    if (isnan(a) || isnan(b)) { s->zf = 1; s->pf = 1; s->cf = 1; }
    else if (a > b) { s->zf = 0; s->pf = 0; s->cf = 0; }
    else if (a < b) { s->zf = 0; s->pf = 0; s->cf = 1; }
    else { s->zf = 1; s->pf = 0; s->cf = 0; }
    s->of = 0; s->af = 0; s->sf = 0;
}

static inline void do_ucomisd(CPUState *s, double a, double b) {
    if (isnan(a) || isnan(b)) { s->zf = 1; s->pf = 1; s->cf = 1; }
    else if (a > b) { s->zf = 0; s->pf = 0; s->cf = 0; }
    else if (a < b) { s->zf = 0; s->pf = 0; s->cf = 1; }
    else { s->zf = 1; s->pf = 0; s->cf = 0; }
    s->of = 0; s->af = 0; s->sf = 0;
}

static inline void do_mul_u(CPUState *s, uint64_t b, int sz) {
    if (sz == 1) {
        uint16_t r = (uint16_t)(uint8_t)s->r[R_RAX] * (uint16_t)(uint8_t)b;
        s->r[R_RAX] = (s->r[R_RAX] & ~0xffffULL) | r;
        s->cf = s->of = ((r >> 8) != 0);
    } else if (sz == 2) {
        uint32_t r = (uint32_t)(uint16_t)s->r[R_RAX] * (uint32_t)(uint16_t)b;
        s->r[R_RAX] = (s->r[R_RAX] & ~0xffffULL) | (r & 0xffffU);
        s->r[R_RDX] = (s->r[R_RDX] & ~0xffffULL) | ((r >> 16) & 0xffffU);
        s->cf = s->of = ((r >> 16) != 0);
    } else if (sz == 4) {
        uint64_t r = (uint64_t)(uint32_t)s->r[R_RAX] * (uint64_t)(uint32_t)b;
        s->r[R_RAX] = (uint32_t)r;
        s->r[R_RDX] = (uint32_t)(r >> 32);
        s->cf = s->of = ((r >> 32) != 0);
    } else {
        __uint128_t r = (__uint128_t)s->r[R_RAX] * (__uint128_t)b;
        s->r[R_RAX] = (uint64_t)r;
        s->r[R_RDX] = (uint64_t)(r >> 64);
        s->cf = s->of = (s->r[R_RDX] != 0);
    }
}

static inline void do_imul_1(CPUState *s, uint64_t b, int sz) {
    if (sz == 1) {
        int16_t r = (int16_t)(int8_t)s->r[R_RAX] * (int16_t)(int8_t)b;
        s->r[R_RAX] = (s->r[R_RAX] & ~0xffffULL) | (uint16_t)r;
        s->cf = s->of = (r != (int8_t)r);
    } else if (sz == 2) {
        int32_t r = (int32_t)(int16_t)s->r[R_RAX] * (int32_t)(int16_t)b;
        s->r[R_RAX] = (s->r[R_RAX] & ~0xffffULL) | (uint16_t)r;
        s->r[R_RDX] = (s->r[R_RDX] & ~0xffffULL) | (uint16_t)((uint32_t)r >> 16);
        s->cf = s->of = (r != (int16_t)r);
    } else if (sz == 4) {
        int64_t r = (int64_t)(int32_t)s->r[R_RAX] * (int64_t)(int32_t)b;
        s->r[R_RAX] = (uint32_t)r;
        s->r[R_RDX] = (uint32_t)((uint64_t)r >> 32);
        s->cf = s->of = (r != (int32_t)r);
    } else {
        __int128_t r = (__int128_t)(int64_t)s->r[R_RAX] * (__int128_t)(int64_t)b;
        s->r[R_RAX] = (uint64_t)r;
        s->r[R_RDX] = (uint64_t)((__uint128_t)r >> 64);
        s->cf = s->of = (r != (int64_t)r);
    }
}

static inline uint64_t do_imul_2(CPUState *s, uint64_t a, uint64_t b, int sz) {
    if (sz == 2) {
        int32_t r = (int32_t)(int16_t)a * (int32_t)(int16_t)b;
        s->cf = s->of = (r != (int16_t)r);
        return (uint16_t)r;
    } else if (sz == 4) {
        int64_t r = (int64_t)(int32_t)a * (int64_t)(int32_t)b;
        s->cf = s->of = (r != (int32_t)r);
        return (uint32_t)r;
    } else {
        __int128_t r = (__int128_t)(int64_t)a * (__int128_t)(int64_t)b;
        s->cf = s->of = (r != (int64_t)r);
        return (uint64_t)r;
    }
}

static inline void do_div_u(CPUState *s, uint64_t d, int sz) {
    if (d == 0) { fprintf(stderr, "[FATAL] div by zero at RIP=0x%llx\n", (unsigned long long)s->rip); abort(); }
    if (sz == 1) {
        uint16_t n = (uint16_t)s->r[R_RAX];
        uint8_t q = (uint8_t)(n / (uint8_t)d), r = (uint8_t)(n % (uint8_t)d);
        s->r[R_RAX] = (s->r[R_RAX] & ~0xffffULL) | q | ((uint16_t)r << 8);
    } else if (sz == 2) {
        uint32_t n = ((uint32_t)(uint16_t)s->r[R_RDX] << 16) | (uint16_t)s->r[R_RAX];
        s->r[R_RAX] = (s->r[R_RAX] & ~0xffffULL) | (uint16_t)(n / (uint16_t)d);
        s->r[R_RDX] = (s->r[R_RDX] & ~0xffffULL) | (uint16_t)(n % (uint16_t)d);
    } else if (sz == 4) {
        uint64_t n = ((uint64_t)(uint32_t)s->r[R_RDX] << 32) | (uint32_t)s->r[R_RAX];
        s->r[R_RAX] = (uint32_t)(n / (uint32_t)d);
        s->r[R_RDX] = (uint32_t)(n % (uint32_t)d);
    } else {
        __uint128_t n = ((__uint128_t)s->r[R_RDX] << 64) | s->r[R_RAX];
        s->r[R_RAX] = (uint64_t)(n / d);
        s->r[R_RDX] = (uint64_t)(n % d);
    }
}

static inline void do_idiv(CPUState *s, uint64_t d, int sz) {
    if (d == 0) { fprintf(stderr, "[FATAL] idiv by zero at RIP=0x%llx\n", (unsigned long long)s->rip); abort(); }
    if (sz == 1) {
        int16_t n = (int16_t)s->r[R_RAX];
        int8_t dd = (int8_t)d;
        uint8_t q = (uint8_t)(int8_t)(n / dd), r = (uint8_t)(int8_t)(n % dd);
        s->r[R_RAX] = (s->r[R_RAX] & ~0xffffULL) | q | ((uint16_t)r << 8);
    } else if (sz == 2) {
        int32_t n = (int32_t)(((uint32_t)(uint16_t)s->r[R_RDX] << 16) | (uint16_t)s->r[R_RAX]);
        int16_t dd = (int16_t)d;
        s->r[R_RAX] = (s->r[R_RAX] & ~0xffffULL) | (uint16_t)(n / dd);
        s->r[R_RDX] = (s->r[R_RDX] & ~0xffffULL) | (uint16_t)(n % dd);
    } else if (sz == 4) {
        int64_t n = (int64_t)(((uint64_t)(uint32_t)s->r[R_RDX] << 32) | (uint32_t)s->r[R_RAX]);
        int32_t dd = (int32_t)d;
        s->r[R_RAX] = (uint32_t)(n / dd);
        s->r[R_RDX] = (uint32_t)(n % dd);
    } else {
        __int128_t n = (__int128_t)(((__uint128_t)s->r[R_RDX] << 64) | s->r[R_RAX]);
        int64_t dd = (int64_t)d;
        s->r[R_RAX] = (uint64_t)(n / dd);
        s->r[R_RDX] = (uint64_t)(n % dd);
    }
}

static inline uint32_t do_cmp_ss(float a, float b, int pred) {
    int res = 0;
    switch (pred & 7) {
        case 0: res = (a == b); break;
        case 1: res = (a < b); break;
        case 2: res = (a <= b); break;
        case 3: res = (isnan(a) || isnan(b)); break;
        case 4: res = !(a == b); break;
        case 5: res = !(a < b); break;
        case 6: res = !(a <= b); break;
        case 7: res = !(isnan(a) || isnan(b)); break;
    }
    return res ? 0xffffffffU : 0U;
}

static inline uint64_t do_cmp_sd(double a, double b, int pred) {
    int res = 0;
    switch (pred & 7) {
        case 0: res = (a == b); break;
        case 1: res = (a < b); break;
        case 2: res = (a <= b); break;
        case 3: res = (isnan(a) || isnan(b)); break;
        case 4: res = !(a == b); break;
        case 5: res = !(a < b); break;
        case 6: res = !(a <= b); break;
        case 7: res = !(isnan(a) || isnan(b)); break;
    }
    return res ? 0xffffffffffffffffULL : 0ULL;
}

// Runtime hooks
void rt_call_indirect(CPUState *s, uint64_t target, uint64_t ret_addr);
int  rt_jmp_indirect(CPUState *s, uint64_t target);
void rt_unimpl(CPUState *s, uint64_t pc, const char *mnem);
void rt_cpuid(CPUState *s);
void rt_xgetbv(CPUState *s);
uint64_t rt_rdtsc(void);
void rt_call_iat(CPUState *s, uint64_t iat_va, uint64_t ret_addr);

typedef void (*LiftedFn)(CPUState *s);
