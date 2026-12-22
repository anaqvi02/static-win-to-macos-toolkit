#pragma once
#include "cpu.h"
#include "../gen/pe_info.h"

typedef void (*WinThunk)(CPUState *s);

typedef struct {
    uint64_t va;
    LiftedFn fn;
} FuncEntry;

extern const FuncEntry g_func_table[PE_NUM_FUNCS];

// Helpers to access Win64 ABI args cleanly
static inline uint64_t arg_u64(const CPUState *s, int i) {
    if (i == 0) return s->r[R_RCX];
    if (i == 1) return s->r[R_RDX];
    if (i == 2) return s->r[R_R8];
    if (i == 3) return s->r[R_R9];
    return ld64(s->r[R_RSP] + 0x28 + (uint64_t)(i - 4) * 8);
}
static inline uint32_t arg_u32(const CPUState *s, int i) { return (uint32_t)arg_u64(s, i); }
static inline void *arg_ptr(const CPUState *s, int i) { return (void *)(uintptr_t)arg_u64(s, i); }
static inline void ret_u64(CPUState *s, uint64_t v) { s->r[R_RAX] = v; }
static inline void ret_ptr(CPUState *s, const void *p) { s->r[R_RAX] = (uint64_t)(uintptr_t)p; }

// Synthetic thunk pool for COM vtables & GetProcAddress
uint64_t rt_alloc_thunk(const char *name, WinThunk fn);
WinThunk rt_lookup_thunk(uint64_t va, const char **out_name);
LiftedFn rt_lookup_func(uint64_t va);

// Subsystems
WinThunk kernel32_lookup(const char *name);
WinThunk user32_lookup(const char *name);
WinThunk d3d12_lookup(const char *name, int is_ord, uint16_t ord);
WinThunk dxgi_lookup(const char *name);
WinThunk xaudio2_lookup(const char *name, int is_ord, uint16_t ord);
WinThunk misc_lookup(const char *dll, const char *name, int is_ord, uint16_t ord);

void rt_set_last_error(uint32_t err);
uint32_t rt_get_last_error(void);
void *rt_get_pe_base(void);
void *rt_get_process_heap(void);
