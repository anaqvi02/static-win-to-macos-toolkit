#include "runtime.h"
#include <mach/mach_time.h>
#include <sys/stat.h>

static void m_zero(CPUState *s) { ret_u64(s, 0); }
static void m_one(CPUState *s) { ret_u64(s, 1); }
static void m_timeGetTime(CPUState *s) {
    static mach_timebase_info_data_t tb;
    if (!tb.denom) mach_timebase_info(&tb);
    uint64_t ns = mach_absolute_time() * tb.numer / tb.denom;
    ret_u64(s, (uint32_t)(ns / 1000000ULL));
}
static void m_timeGetDevCaps(CPUState *s) {
    uint32_t *caps = arg_ptr(s, 0);
    if (caps) { caps[0] = 1; caps[1] = 1000000; }
    ret_u64(s, 0);
}
static void m_SHGetKnownFolderPath(CPUState *s) {
    uint16_t **out = arg_ptr(s, 3);
    if (out) {
        const char *home = getenv("HOME");
        char path[512];
        snprintf(path, sizeof(path), "%s/Library/Application Support/Animal Well", home ? home : "/tmp");
        mkdir(path, 0755);
        size_t len = strlen(path);
        uint16_t *w = calloc(len + 1, sizeof(uint16_t));
        for (size_t i = 0; i < len; i++) w[i] = (uint8_t)path[i];
        *out = w;
    }
    ret_u64(s, 0); // S_OK
}
static void m_CoTaskMemFree(CPUState *s) { free(arg_ptr(s, 0)); }
static uint64_t g_steam_vtbl[64];
static uint64_t g_steam_iface;
static uint64_t g_steam_ctx[4];

static void steam_stub_ok(CPUState *s) { ret_u64(s, 1); }

static void init_steam_stubs(void) {
    if (g_steam_iface) return;
    uint64_t t = rt_alloc_thunk("ISteam::stub", steam_stub_ok);
    for (int i = 0; i < 64; i++) g_steam_vtbl[i] = t;
    g_steam_iface = (uint64_t)(uintptr_t)g_steam_vtbl;
    g_steam_ctx[0] = (uint64_t)(uintptr_t)&g_steam_iface;
}

static void m_SteamInternal_ContextInit(CPUState *s) {
    init_steam_stubs();
    // struct { void (*fn)(void*); uintptr_t counter; void *iface; } *ctx = rcx;
    uint64_t *p = arg_ptr(s, 0);
    if (p) {
        p[1] = 1;
        p[2] = (uint64_t)(uintptr_t)&g_steam_iface;
        ret_ptr(s, &p[2]);
        return;
    }
    ret_ptr(s, g_steam_ctx);
}

static void m_SteamInternal_FindOrCreateUserInterface(CPUState *s) {
    init_steam_stubs();
    ret_ptr(s, &g_steam_iface);
}

static void m_SteamAPI_Init(CPUState *s) {
    init_steam_stubs();
    fprintf(stderr, "[STEAM] SteamAPI_Init() -> true (native offline stub)\n");
    ret_u64(s, 1);
}
static void m_SteamAPI_RestartAppIfNecessary(CPUState *s) { (void)s; ret_u64(s, 0); }
static void m_XInputGetState(CPUState *s) { (void)s; ret_u64(s, 1167); /* ERROR_DEVICE_NOT_CONNECTED */ }
static void m_SetupDiGetClassDevsW(CPUState *s) { (void)s; ret_u64(s, 0xffffffffffffffffULL); }

WinThunk misc_lookup(const char *dll, const char *name, int is_ord, uint16_t ord) {
    (void)is_ord; (void)ord;
    if (strcasecmp(dll, "WINMM.dll") == 0) {
        if (strcmp(name, "timeGetTime") == 0) return m_timeGetTime;
        if (strcmp(name, "timeGetDevCaps") == 0) return m_timeGetDevCaps;
        return m_zero;
    }
    if (strcasecmp(dll, "ole32.dll") == 0) {
        if (strcmp(name, "CoTaskMemFree") == 0) return m_CoTaskMemFree;
        return m_zero; // S_OK for CoInitializeEx, etc.
    }
    if (strcasecmp(dll, "SHELL32.dll") == 0) {
        if (strcmp(name, "SHGetKnownFolderPath") == 0) return m_SHGetKnownFolderPath;
        return m_zero;
    }
    if (strcasecmp(dll, "steam_api64.dll") == 0) {
        if (strcmp(name, "SteamAPI_Init") == 0) return m_SteamAPI_Init;
        if (strcmp(name, "SteamAPI_RestartAppIfNecessary") == 0) return m_SteamAPI_RestartAppIfNecessary;
        if (strcmp(name, "SteamAPI_GetHSteamUser") == 0) return m_one;
        if (strcmp(name, "SteamInternal_ContextInit") == 0) return m_SteamInternal_ContextInit;
        if (strcmp(name, "SteamInternal_FindOrCreateUserInterface") == 0) return m_SteamInternal_FindOrCreateUserInterface;
        return m_zero;
    }
    if (strcasecmp(dll, "XINPUT9_1_0.dll") == 0) {
        if (strcmp(name, "XInputGetState") == 0) return m_XInputGetState;
        return m_zero;
    }
    if (strcasecmp(dll, "SETUPAPI.dll") == 0) {
        if (strcmp(name, "SetupDiGetClassDevsW") == 0) return m_SetupDiGetClassDevsW;
        return m_zero;
    }
    return m_zero;
}
