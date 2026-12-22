#include "runtime.h"
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <mach/mach_time.h>
#include <signal.h>
#include <execinfo.h>
#include <mach-o/dyld.h>
#include <libgen.h>

#define THUNK_BASE 0x150000000ULL
#define MAX_THUNKS 4096

typedef struct {
    uint64_t va;
    const char *name;
    WinThunk fn;
} ThunkEntry;

static ThunkEntry g_thunks[MAX_THUNKS];
static int g_nthunks = 0;
static _Thread_local uint32_t g_last_error = 0;
static uint8_t g_teb[0x2000];
static uint8_t g_peb[0x1000];
static uint64_t g_tls_slots[64];
static uint64_t g_tls_array[8];
static uint8_t g_tls_block[0x1000];
static int g_trace_iat = 0;

void rt_set_last_error(uint32_t err) { g_last_error = err; }
uint32_t rt_get_last_error(void) { return g_last_error; }
void *rt_get_pe_base(void) { return (void *)(uintptr_t)PE_IMAGE_BASE; }
void *rt_get_process_heap(void) { return (void *)0x160000000ULL; }

uint64_t rt_alloc_thunk(const char *name, WinThunk fn) {
    for (int i = 0; i < g_nthunks; i++) {
        if (g_thunks[i].fn == fn && strcmp(g_thunks[i].name, name) == 0) {
            return g_thunks[i].va;
        }
    }
    if (g_nthunks >= MAX_THUNKS) {
        fprintf(stderr, "[FATAL] thunk pool exhausted\n");
        abort();
    }
    uint64_t va = THUNK_BASE + (uint64_t)g_nthunks * 16;
    g_thunks[g_nthunks].va = va;
    g_thunks[g_nthunks].name = strdup(name);
    g_thunks[g_nthunks].fn = fn;
    g_nthunks++;
    return va;
}

WinThunk rt_lookup_thunk(uint64_t va, const char **out_name) {
    if (va < THUNK_BASE || va >= THUNK_BASE + (uint64_t)g_nthunks * 16) return NULL;
    int idx = (int)((va - THUNK_BASE) / 16);
    if (idx >= 0 && idx < g_nthunks && g_thunks[idx].va == va) {
        if (out_name) *out_name = g_thunks[idx].name;
        return g_thunks[idx].fn;
    }
    return NULL;
}

extern LiftedFn rt_lookup_extra(uint64_t va);

LiftedFn rt_lookup_func(uint64_t va) {
    LiftedFn ex = rt_lookup_extra(va);
    if (ex) return ex;
    int lo = 0, hi = PE_NUM_FUNCS - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (g_func_table[mid].va == va) return g_func_table[mid].fn;
        if (g_func_table[mid].va < va) lo = mid + 1;
        else hi = mid - 1;
    }
    return NULL;
}

static void default_stub(CPUState *s) {
    fprintf(stderr, "[WARN] hit unimplemented import stub (rcx=0x%llx rdx=0x%llx)\n",
            (unsigned long long)s->r[R_RCX], (unsigned long long)s->r[R_RDX]);
    ret_u64(s, 0);
}

static WinThunk resolve_iat(const IATDesc *d) {
    WinThunk fn = NULL;
    if (strcasecmp(d->dll, "KERNEL32.dll") == 0) fn = kernel32_lookup(d->func);
    else if (strcasecmp(d->dll, "USER32.dll") == 0) fn = user32_lookup(d->func);
    else if (strcasecmp(d->dll, "d3d12.dll") == 0) fn = d3d12_lookup(d->func, d->is_ord, d->ord);
    else if (strcasecmp(d->dll, "dxgi.dll") == 0) fn = dxgi_lookup(d->func);
    else if (strcasecmp(d->dll, "XAudio2_9.dll") == 0) fn = xaudio2_lookup(d->func, d->is_ord, d->ord);
    else fn = misc_lookup(d->dll, d->func, d->is_ord, d->ord);
    return fn;
}

void rt_call_iat(CPUState *s, uint64_t iat_va, uint64_t ret_addr) {
    push64(s, ret_addr);
    for (int i = 0; i < PE_NUM_IAT; i++) {
        if (g_iat_table[i].va == iat_va) {
            const IATDesc *d = &g_iat_table[i];
            if (g_trace_iat) {
                fprintf(stderr, "[IAT] %s!%s (rcx=0x%llx rdx=0x%llx r8=0x%llx r9=0x%llx)\n",
                        d->dll, d->func,
                        (unsigned long long)s->r[R_RCX], (unsigned long long)s->r[R_RDX],
                        (unsigned long long)s->r[R_R8], (unsigned long long)s->r[R_R9]);
            }
            WinThunk fn = resolve_iat(d);
            if (fn) {
                fn(s);
            } else {
                fprintf(stderr, "[UNIMPL IAT] %s!%s\n", d->dll, d->func);
                ret_u64(s, 0);
            }
            s->r[R_RSP] += 8;
            return;
        }
    }
    fprintf(stderr, "[FATAL] unknown IAT slot 0x%llx\n", (unsigned long long)iat_va);
    abort();
}

void rt_call_indirect(CPUState *s, uint64_t target, uint64_t ret_addr) {
    if (target == 0) {
        fprintf(stderr, "[FATAL] NULL indirect call from 0x%llx\n", (unsigned long long)ret_addr);
        abort();
    }
    const char *tname = NULL;
    WinThunk th = rt_lookup_thunk(target, &tname);
    if (th) {
        if (g_trace_iat) {
            fprintf(stderr, "[THUNK] %s (rcx=0x%llx rdx=0x%llx r8=0x%llx r9=0x%llx)\n",
                    tname,
                    (unsigned long long)s->r[R_RCX], (unsigned long long)s->r[R_RDX],
                    (unsigned long long)s->r[R_R8], (unsigned long long)s->r[R_R9]);
        }
        push64(s, ret_addr);
        th(s);
        s->r[R_RSP] += 8;
        return;
    }
    LiftedFn fn = rt_lookup_func(target);
    if (fn) {
        push64(s, ret_addr);
        fn(s);
        return;
    }
    // Check if it's a direct IAT slot pointer mistakenly loaded
    fprintf(stderr, "[UNRESOLVED CALL] target=0x%llx from ret=0x%llx (rcx=0x%llx rdx=0x%llx)\n",
            (unsigned long long)target, (unsigned long long)ret_addr,
            (unsigned long long)s->r[R_RCX], (unsigned long long)s->r[R_RDX]);
    abort();
}

int rt_jmp_indirect(CPUState *s, uint64_t target) {
    const char *tname = NULL;
    WinThunk th = rt_lookup_thunk(target, &tname);
    if (th) {
        if (g_trace_iat) fprintf(stderr, "[JMP THUNK] %s\n", tname);
        th(s);
        s->r[R_RSP] += 8;
        return 1;
    }
    LiftedFn fn = rt_lookup_func(target);
    if (fn) {
        fn(s);
        return 1;
    }
    fprintf(stderr, "[UNRESOLVED JMP] target=0x%llx\n", (unsigned long long)target);
    void *frames[16];
    int nf = backtrace(frames, 16);
    backtrace_symbols_fd(frames, nf, 2);
    abort();
    return 0;
}

void rt_unimpl(CPUState *s, uint64_t pc, const char *mnem) {
    (void)s;
    fprintf(stderr, "[UNIMPL INSN] 0x%llx: %s\n", (unsigned long long)pc, mnem);
    void *frames[16];
    int nf = backtrace(frames, 16);
    backtrace_symbols_fd(frames, nf, 2);
    abort();
}

void rt_cpuid(CPUState *s) {
    uint32_t leaf = (uint32_t)s->r[R_RAX];
    if (leaf == 0) {
        s->r[R_RAX] = 7;
        s->r[R_RBX] = 0x756e6547; // "Genu"
        s->r[R_RDX] = 0x49656e69; // "ineI"
        s->r[R_RCX] = 0x6c65746e; // "ntel"
    } else if (leaf == 1) {
        s->r[R_RAX] = 0x000306a9;
        s->r[R_RBX] = 0x00010800;
        // SSE3, SSSE3, SSE4.1, SSE4.2, POPCNT (NO AVX to steer CRT math to SSE2 path!)
        s->r[R_RCX] = (1u << 0) | (1u << 9) | (1u << 19) | (1u << 20);
        // FPU, TSC, CX8, CMOV, MMX, FXSR, SSE, SSE2
        s->r[R_RDX] = (1u << 0) | (1u << 4) | (1u << 8) | (1u << 15) | (1u << 23) | (1u << 24) | (1u << 25) | (1u << 26);
    } else {
        s->r[R_RAX] = 0; s->r[R_RBX] = 0; s->r[R_RCX] = 0; s->r[R_RDX] = 0;
    }
}

void rt_xgetbv(CPUState *s) {
    s->r[R_RAX] = 3; // x87 + SSE only
    s->r[R_RDX] = 0;
}

uint64_t rt_rdtsc(void) {
    return mach_absolute_time();
}

static void segv_handler(int sig, siginfo_t *info, void *ctx) {
    (void)ctx;
    fprintf(stderr, "[SIGNAL %d] fault addr=%p\n", sig, info ? info->si_addr : NULL);
    void *frames[24];
    int nf = backtrace(frames, 24);
    backtrace_symbols_fd(frames, nf, 2);
    _exit(128 + sig);
}

int main(int argc, char **argv) {
    (void)argc; (void)argv;
    struct sigaction sa = {0};
    sa.sa_sigaction = segv_handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);

    if (getenv("AW_TRACE")) g_trace_iat = 1;

    // 1. Map PE image directly at 0x140000000 (retry via execv if ASLR collided)
    void *base = mmap((void *)PE_IMAGE_BASE, PE_SIZE_OF_IMAGE,
                      PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (base != (void *)PE_IMAGE_BASE) {
        munmap(base, PE_SIZE_OF_IMAGE);
        int tries = getenv("AW_REEXEC") ? atoi(getenv("AW_REEXEC")) : 0;
        if (tries < 15) {
            char nb[16]; snprintf(nb, sizeof(nb), "%d", tries + 1);
            setenv("AW_REEXEC", nb, 1);
            execv(argv[0], argv);
        }
        fprintf(stderr, "[FATAL] could not map PE at 0x%llx (got %p)\n",
                (unsigned long long)PE_IMAGE_BASE, base);
        return 1;
    }

    // Load gen/image_data.bin (check bundle Resources, cwd, or project dir)
    char app_img[1024] = "";
    uint32_t esz = sizeof(app_img);
    if (_NSGetExecutablePath(app_img, &esz) == 0) {
        char *d = dirname(app_img);
        char tmp[1024];
        snprintf(tmp, sizeof(tmp), "%s/../Resources/image_data.bin", d);
        strncpy(app_img, tmp, sizeof(app_img) - 1);
    }
    const char *img_candidates[] = {
        app_img,
        "gen/image_data.bin",
        "../Resources/image_data.bin",
        "/Users/alinaqvi/.gemini/antigravity/scratch/animal-well-macos/gen/image_data.bin",
        NULL
    };
    int fd = -1;
    for (int i = 0; img_candidates[i]; i++) {
        fd = open(img_candidates[i], O_RDONLY);
        if (fd >= 0) break;
    }
    if (fd < 0) {
        perror("open image_data.bin");
        return 1;
    }
    ssize_t total = 0;
    while ((size_t)total < PE_SIZE_OF_IMAGE) {
        ssize_t n = read(fd, (uint8_t *)base + total, PE_SIZE_OF_IMAGE - (size_t)total);
        if (n <= 0) break;
        total += n;
    }
    close(fd);
    printf("[AW-NATIVE] Loaded Animal Well PE image (%zd bytes) at %p (ARM64 static translation)\n", total, base);

    // 2. Patch IAT slots with synthetic thunk addresses (for indirect loads of IAT function pointers)
    for (int i = 0; i < PE_NUM_IAT; i++) {
        const IATDesc *d = &g_iat_table[i];
        char label[200];
        snprintf(label, sizeof(label), "%s!%s", d->dll, d->func);
        WinThunk fn = resolve_iat(d);
        uint64_t tva = rt_alloc_thunk(label, fn ? fn : default_stub);
        st64(d->va, tva);
    }

    // 3. Allocate 16 MB aligned stack
    size_t stack_sz = 16 * 1024 * 1024;
    uint8_t *stack = mmap(NULL, stack_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    uint64_t stack_top = (uint64_t)(uintptr_t)(stack + stack_sz - 0x100);
    stack_top &= ~0xfULL;

    // 4. Initialize fake Win64 TEB & PEB
    g_tls_array[0] = (uint64_t)(uintptr_t)g_tls_block;
    *(uint64_t *)(g_teb + 0x08) = stack_top;                            // StackBase
    *(uint64_t *)(g_teb + 0x10) = (uint64_t)(uintptr_t)stack;           // StackLimit
    *(uint64_t *)(g_teb + 0x30) = (uint64_t)(uintptr_t)g_teb;           // Self (NtCurrentTeb)
    *(uint32_t *)(g_teb + 0x40) = (uint32_t)getpid();                   // ProcessId
    *(uint32_t *)(g_teb + 0x48) = 1;                                    // ThreadId
    *(uint64_t *)(g_teb + 0x58) = (uint64_t)(uintptr_t)g_tls_array;     // ThreadLocalStoragePointer
    *(uint64_t *)(g_teb + 0x60) = (uint64_t)(uintptr_t)g_peb;           // ProcessEnvironmentBlock
    *(uint64_t *)(g_teb + 0x1480) = (uint64_t)(uintptr_t)g_tls_slots;
    // _tls_index = 0
    st32(PE_TLS_IDX_VA, 0);

    CPUState cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.r[R_RSP] = stack_top;
    cpu.mxcsr = 0x1f80;
    cpu.gs_base = (uint64_t)(uintptr_t)g_teb;
    cpu.fp_cw = 0x027f;

    // 5. Jump directly into the statically translated entry point!
    printf("[AW-NATIVE] Entering statically translated entry fn_%llx...\n", (unsigned long long)PE_ENTRY_VA);
    fflush(stdout);
    push64(&cpu, 0);
    LiftedFn entry = rt_lookup_func(PE_ENTRY_VA);
    if (!entry) {
        fprintf(stderr, "[FATAL] entry point 0x%llx not found in func table!\n", (unsigned long long)PE_ENTRY_VA);
        return 1;
    }
    entry(&cpu);
    printf("[AW-NATIVE] Entry returned cleanly! RAX=0x%llx\n", (unsigned long long)cpu.r[R_RAX]);
    return (int)cpu.r[R_RAX];
}
