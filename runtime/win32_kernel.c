#include "runtime.h"
#include <mach/mach_time.h>
#include <pthread.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <errno.h>

static _Thread_local uint64_t t_tls_vals[128];
static int g_tls_next = 1;
static uint64_t g_tls_main_vals[128];
static mach_timebase_info_data_t g_tb;
static uint8_t g_env_w[128];
static uint16_t g_cmdline_w[256];
static char g_cmdline_a[256] = "\"Animal Well.exe\"";
static uint16_t g_mod_path_w[512];

static size_t wlen(const uint16_t *w) {
    if (!w) return 0;
    size_t n = 0;
    while (w[n]) n++;
    return n;
}

static void w_to_utf8(const uint16_t *w, char *out, size_t max_out) {
    size_t i = 0, o = 0;
    if (!w || max_out == 0) { if (max_out) out[0] = 0; return; }
    while (w[i] && o + 1 < max_out) {
        char c = (w[i] < 128) ? (char)w[i] : '?';
        if (c == '\\') c = '/';
        out[o++] = c;
        i++;
    }
    out[o] = 0;
}

static void ensure_parent_dirs(const char *path) {
    char tmp[512];
    strncpy(tmp, path, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = 0;
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = 0;
            mkdir(tmp, 0755);
            *p = '/';
        }
    }
}

static void utf8_to_w(const char *s, uint16_t *out, size_t max_out) {
    size_t i = 0;
    while (s[i] && i + 1 < max_out) {
        out[i] = (uint8_t)s[i];
        i++;
    }
    out[i] = 0;
}

static void k_GetSystemTimeAsFileTime(CPUState *s) {
    uint64_t *ft = arg_ptr(s, 0);
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t t = (uint64_t)ts.tv_sec * 10000000ULL + (uint64_t)ts.tv_nsec / 100ULL + 116444736000000000ULL;
    if (ft) *ft = t;
}
static void k_QueryPerformanceCounter(CPUState *s) {
    uint64_t *out = arg_ptr(s, 0);
    if (!g_tb.denom) mach_timebase_info(&g_tb);
    if (out) *out = mach_absolute_time();
    ret_u64(s, 1);
}
static void k_QueryPerformanceFrequency(CPUState *s) {
    uint64_t *out = arg_ptr(s, 0);
    if (!g_tb.denom) mach_timebase_info(&g_tb);
    if (out) *out = (uint64_t)(1000000000.0 * (double)g_tb.denom / (double)g_tb.numer);
    ret_u64(s, 1);
}
static void k_GetCurrentProcessId(CPUState *s) { ret_u64(s, (uint32_t)getpid()); }
static void k_GetCurrentThreadId(CPUState *s) {
    uint64_t tid = 0;
    pthread_threadid_np(NULL, &tid);
    ret_u64(s, (uint32_t)tid);
}
static void k_GetCurrentProcess(CPUState *s) { ret_u64(s, 0xffffffffffffffffULL); }
static void k_GetCurrentThread(CPUState *s) { ret_u64(s, 0xfffffffffffffffeULL); }
static void k_GetLastError(CPUState *s) { ret_u64(s, rt_get_last_error()); }
static void k_SetLastError(CPUState *s) { rt_set_last_error(arg_u32(s, 0)); }
static void k_IsDebuggerPresent(CPUState *s) { ret_u64(s, 0); }
static void k_IsProcessorFeaturePresent(CPUState *s) {
    uint32_t f = arg_u32(s, 0);
    // SSE/SSE2/SSE3/CMPXCHG16B etc.
    if (f == 6 || f == 10 || f == 13 || f == 14 || f == 17 || f == 23) ret_u64(s, 1);
    else ret_u64(s, 0);
}
static void k_GetModuleHandleW(CPUState *s) {
    uint16_t *name = arg_ptr(s, 0);
    if (!name) ret_u64(s, PE_IMAGE_BASE);
    else ret_u64(s, PE_IMAGE_BASE);
}
static void k_GetModuleHandleA(CPUState *s) {
    const char *name = arg_ptr(s, 0);
    if (!name) ret_u64(s, PE_IMAGE_BASE);
    else ret_u64(s, 0);
}
static void k_GetModuleHandleExW(CPUState *s) {
    uint64_t *out = arg_ptr(s, 2);
    if (out) *out = PE_IMAGE_BASE;
    ret_u64(s, 1);
}
static void k_GetModuleFileNameW(CPUState *s) {
    uint16_t *buf = arg_ptr(s, 1);
    uint32_t sz = arg_u32(s, 2);
    const char *p = "/Users/alinaqvi/Downloads/Animal-well/ANIMAL WELL/Animal Well.exe";
    utf8_to_w(p, buf, sz);
    ret_u64(s, (uint32_t)wlen(buf));
}
static void k_GetCommandLineA(CPUState *s) { ret_ptr(s, g_cmdline_a); }
static void k_GetCommandLineW(CPUState *s) {
    if (!g_cmdline_w[0]) utf8_to_w(g_cmdline_a, g_cmdline_w, 255);
    ret_ptr(s, g_cmdline_w);
}
static void k_GetStartupInfoW(CPUState *s) {
    uint8_t *si = arg_ptr(s, 0);
    if (si) { memset(si, 0, 104); *(uint32_t *)si = 104; }
}
static void k_GetEnvironmentStringsW(CPUState *s) {
    g_env_w[0] = g_env_w[1] = g_env_w[2] = g_env_w[3] = 0;
    ret_ptr(s, g_env_w);
}
static void k_FreeEnvironmentStringsW(CPUState *s) { ret_u64(s, 1); }
static void k_GetStdHandle(CPUState *s) {
    uint32_t id = arg_u32(s, 0);
    if (id == (uint32_t)-10) ret_u64(s, 0x10);
    else if (id == (uint32_t)-11) ret_u64(s, 0x11);
    else if (id == (uint32_t)-12) ret_u64(s, 0x12);
    else ret_u64(s, 0xffffffffffffffffULL);
}
static void k_GetFileType(CPUState *s) { ret_u64(s, 2); /* FILE_TYPE_CHAR */ }
static void k_GetConsoleMode(CPUState *s) { ret_u64(s, 0); }
static void k_GetConsoleOutputCP(CPUState *s) { ret_u64(s, 65001); }
static void k_GetACP(CPUState *s) { ret_u64(s, 65001); }
static void k_GetOEMCP(CPUState *s) { ret_u64(s, 65001); }
static void k_IsValidCodePage(CPUState *s) { (void)s; ret_u64(s, 1); }
static void k_GetCPInfo(CPUState *s) {
    uint8_t *out = arg_ptr(s, 1);
    if (out) { memset(out, 0, 20); *(uint32_t *)out = 4; out[4] = '?'; }
    ret_u64(s, 1);
}
static void k_GetProcessHeap(CPUState *s) { ret_ptr(s, rt_get_process_heap()); }
static void k_HeapAlloc(CPUState *s) {
    uint32_t flags = arg_u32(s, 1);
    size_t sz = (size_t)arg_u64(s, 2);
    if (sz == 0) sz = 1;
    void *p = (flags & 8) ? calloc(1, sz) : malloc(sz);
    ret_ptr(s, p);
}
static void k_HeapReAlloc(CPUState *s) {
    void *p = arg_ptr(s, 2);
    size_t sz = (size_t)arg_u64(s, 3);
    ret_ptr(s, realloc(p, sz ? sz : 1));
}
static void k_HeapFree(CPUState *s) {
    free(arg_ptr(s, 2));
    ret_u64(s, 1);
}
static void k_HeapSize(CPUState *s) { (void)s; ret_u64(s, 0); }
static void k_InitializeSListHead(CPUState *s) {
    uint64_t *h = arg_ptr(s, 0);
    if (h) { h[0] = 0; h[1] = 0; }
}
static void k_InitializeCriticalSection(CPUState *s) {
    void *cs = arg_ptr(s, 0);
    if (cs) memset(cs, 0, 40);
}
static void k_InitializeCriticalSectionAndSpinCount(CPUState *s) {
    k_InitializeCriticalSection(s);
    ret_u64(s, 1);
}
static void k_InitializeCriticalSectionEx(CPUState *s) {
    k_InitializeCriticalSection(s);
    ret_u64(s, 1);
}
static pthread_mutex_t g_cs_global = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_cs_map_lock = PTHREAD_MUTEX_INITIALIZER;
typedef struct { uint64_t key; pthread_mutex_t mtx; int used; } CSNode;
static CSNode g_cs_map[256];

static pthread_mutex_t *get_cs_mutex(uint64_t key) {
    pthread_mutex_lock(&g_cs_map_lock);
    for (int i = 0; i < 256; i++) {
        if (g_cs_map[i].used && g_cs_map[i].key == key) {
            pthread_mutex_unlock(&g_cs_map_lock);
            return &g_cs_map[i].mtx;
        }
    }
    for (int i = 0; i < 256; i++) {
        if (!g_cs_map[i].used) {
            g_cs_map[i].used = 1;
            g_cs_map[i].key = key;
            pthread_mutexattr_t attr;
            pthread_mutexattr_init(&attr);
            pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
            pthread_mutex_init(&g_cs_map[i].mtx, &attr);
            pthread_mutexattr_destroy(&attr);
            pthread_mutex_unlock(&g_cs_map_lock);
            return &g_cs_map[i].mtx;
        }
    }
    pthread_mutex_unlock(&g_cs_map_lock);
    return &g_cs_global;
}

static void k_EnterCriticalSection(CPUState *s) {
    uint64_t cs = arg_u64(s, 0);
    if (cs) pthread_mutex_lock(get_cs_mutex(cs));
}
static void k_LeaveCriticalSection(CPUState *s) {
    uint64_t cs = arg_u64(s, 0);
    if (cs) pthread_mutex_unlock(get_cs_mutex(cs));
}
static void k_DeleteCriticalSection(CPUState *s) { (void)s; }
static void k_TlsAlloc(CPUState *s) {
    if (g_tls_next >= 128) ret_u64(s, 0xffffffffU);
    else ret_u64(s, (uint32_t)g_tls_next++);
}
static void k_TlsGetValue(CPUState *s) {
    uint32_t idx = arg_u32(s, 0);
    rt_set_last_error(0);
    uint64_t v = (idx < 128) ? t_tls_vals[idx] : 0;
    if (!v && idx < 128) v = g_tls_main_vals[idx];
    ret_u64(s, v);
}
static void k_TlsSetValue(CPUState *s) {
    uint32_t idx = arg_u32(s, 0);
    uint64_t val = arg_u64(s, 1);
    if (idx < 128) {
        t_tls_vals[idx] = val;
        if (!g_tls_main_vals[idx]) g_tls_main_vals[idx] = val;
        ret_u64(s, 1);
    } else ret_u64(s, 0);
}
static void k_TlsFree(CPUState *s) { (void)s; ret_u64(s, 1); }
static void k_EncodePointer(CPUState *s) { ret_u64(s, arg_u64(s, 0)); }
static void k_SetUnhandledExceptionFilter(CPUState *s) { ret_u64(s, 0); }
static void k_UnhandledExceptionFilter(CPUState *s) { ret_u64(s, 0); }
static void k_RtlCaptureContext(CPUState *s) {
    uint8_t *ctx = arg_ptr(s, 0);
    if (ctx) memset(ctx, 0, 1232);
}
static void k_RtlLookupFunctionEntry(CPUState *s) { ret_u64(s, 0); }
static void k_RtlVirtualUnwind(CPUState *s) { ret_u64(s, 0); }
static void k_RtlPcToFileHeader(CPUState *s) {
    uint64_t *out = arg_ptr(s, 1);
    if (out) *out = PE_IMAGE_BASE;
    ret_u64(s, PE_IMAGE_BASE);
}
static void k_ExitProcess(CPUState *s) {
    uint32_t code = arg_u32(s, 0);
    printf("[AW-NATIVE] ExitProcess(%u)\n", code);
    exit((int)code);
}
static void k_TerminateProcess(CPUState *s) {
    uint32_t code = arg_u32(s, 1);
    printf("[AW-NATIVE] TerminateProcess(%u)\n", code);
    exit((int)code);
}
static void k_OutputDebugStringA(CPUState *s) {
    const char *msg = arg_ptr(s, 0);
    if (msg) fprintf(stderr, "[ODS] %s", msg);
}
static void k_OutputDebugStringW(CPUState *s) {
    const uint16_t *w = arg_ptr(s, 0);
    char buf[512];
    w_to_utf8(w, buf, sizeof(buf));
    fprintf(stderr, "[ODS] %s", buf);
}
static void k_Sleep(CPUState *s) {
    uint32_t ms = arg_u32(s, 0);
    if (ms > 0) usleep(ms * 1000);
}
static void k_MultiByteToWideChar(CPUState *s) {
    const char *src = arg_ptr(s, 2);
    int cb = (int)arg_u32(s, 3);
    uint16_t *dst = arg_ptr(s, 4);
    int cch = (int)arg_u32(s, 5);
    if (!src) { ret_u64(s, 0); return; }
    int len = (cb < 0) ? ((int)strlen(src) + 1) : cb;
    if (cch == 0 || !dst) { ret_u64(s, (uint32_t)len); return; }
    int n = (len < cch) ? len : cch;
    for (int i = 0; i < n; i++) dst[i] = (uint8_t)src[i];
    ret_u64(s, (uint32_t)n);
}
static void k_WideCharToMultiByte(CPUState *s) {
    const uint16_t *src = arg_ptr(s, 2);
    int cch = (int)arg_u32(s, 3);
    char *dst = arg_ptr(s, 4);
    int cb = (int)arg_u32(s, 5);
    if (!src) { ret_u64(s, 0); return; }
    int len = (cch < 0) ? ((int)wlen(src) + 1) : cch;
    if (cb == 0 || !dst) { ret_u64(s, (uint32_t)len); return; }
    int n = (len < cb) ? len : cb;
    for (int i = 0; i < n; i++) dst[i] = (src[i] < 128) ? (char)src[i] : '?';
    ret_u64(s, (uint32_t)n);
}
static void k_GetStringTypeW(CPUState *s) {
    const uint16_t *src = arg_ptr(s, 1);
    int cch = (int)arg_u32(s, 2);
    uint16_t *out = arg_ptr(s, 3);
    if (src && out) {
        if (cch < 0) cch = (int)wlen(src) + 1;
        for (int i = 0; i < cch; i++) out[i] = 0;
    }
    ret_u64(s, 1);
}
static void k_LCMapStringW(CPUState *s) { ret_u64(s, 0); }
static void k_GetLocaleInfoEx(CPUState *s) { ret_u64(s, 0); }
static void k_lstrlenA(CPUState *s) {
    const char *p = arg_ptr(s, 0);
    ret_u64(s, p ? strlen(p) : 0);
}
static void k_lstrcmpiW(CPUState *s) {
    char a[256], b[256];
    w_to_utf8(arg_ptr(s, 0), a, sizeof(a));
    w_to_utf8(arg_ptr(s, 1), b, sizeof(b));
    ret_u64(s, (uint32_t)strcasecmp(a, b));
}
static void k_LoadLibraryExW(CPUState *s) {
    char name[256];
    w_to_utf8(arg_ptr(s, 0), name, sizeof(name));
    fprintf(stderr, "[KERNEL32] LoadLibraryExW(\"%s\")\n", name);
    if (strcasecmp(name, "kernel32") == 0 || strcasecmp(name, "kernel32.dll") == 0 ||
        strncasecmp(name, "api-ms-win-core-", 16) == 0) {
        ret_u64(s, 0x170000001ULL);
        return;
    }
    ret_u64(s, 0);
}
static void k_LoadLibraryExA(CPUState *s) {
    const char *name = arg_ptr(s, 0);
    fprintf(stderr, "[KERNEL32] LoadLibraryExA(\"%s\")\n", name ? name : "");
    if (name && (strcasecmp(name, "xaudio2_9.dll") == 0 || strcasecmp(name, "d3d12.dll") == 0 ||
                 strcasecmp(name, "dxgi.dll") == 0 || strcasecmp(name, "xinput9_1_0.dll") == 0 ||
                 strcasecmp(name, "kernel32.dll") == 0 || strcasecmp(name, "user32.dll") == 0)) {
        ret_u64(s, 0x170000002ULL);
        return;
    }
    ret_u64(s, 0);
}
static void k_FreeLibrary(CPUState *s) { (void)s; ret_u64(s, 1); }
static void k_GetProcAddress(CPUState *s) {
    const char *name = arg_ptr(s, 1);
    if (!name || ((uint64_t)(uintptr_t)name < 0x10000)) { ret_u64(s, 0); return; }
    WinThunk fn = kernel32_lookup(name);
    if (!fn) fn = user32_lookup(name);
    if (!fn && (strstr(name, "D3D12") || strstr(name, "d3d12"))) fn = d3d12_lookup(name, 0, 0);
    if (!fn && (strstr(name, "DXGI") || strstr(name, "dxgi"))) fn = dxgi_lookup(name);
    if (!fn && strstr(name, "XAudio2")) fn = xaudio2_lookup(name, 0, 0);
    if (fn) {
        ret_u64(s, rt_alloc_thunk(name, fn));
        return;
    }
    fprintf(stderr, "[KERNEL32] GetProcAddress(\"%s\") -> NULL\n", name);
    ret_u64(s, 0);
}
static void k_CreateEventA(CPUState *s) { ret_u64(s, 0x1001); }
static void k_CreateEventW(CPUState *s) { ret_u64(s, 0x1002); }
static void k_SetEvent(CPUState *s) { (void)s; ret_u64(s, 1); }
static void k_ResetEvent(CPUState *s) { (void)s; ret_u64(s, 1); }
static void k_CreateSemaphoreW(CPUState *s) { ret_u64(s, 0x1003); }
static void k_ReleaseSemaphore(CPUState *s) { (void)s; ret_u64(s, 1); }
static void k_WaitForSingleObject(CPUState *s) { (void)s; ret_u64(s, 0); /* WAIT_OBJECT_0 */ }
static void k_WaitForSingleObjectEx(CPUState *s) { (void)s; ret_u64(s, 0); }
static void k_CloseHandle(CPUState *s) {
    uint64_t h = arg_u64(s, 0);
    if (h >= 0x2000 && h < 0x3000) close((int)(h - 0x2000));
    ret_u64(s, 1);
}
static void k_WriteFile(CPUState *s) {
    uint64_t h = arg_u64(s, 0);
    const void *buf = arg_ptr(s, 1);
    uint32_t len = arg_u32(s, 2);
    uint32_t *written = arg_ptr(s, 3);
    int fd = (h == 0x11) ? 1 : (h == 0x12) ? 2 : (h >= 0x2000 && h < 0x3000) ? (int)(h - 0x2000) : -1;
    if (fd >= 0 && buf) {
        ssize_t n = write(fd, buf, len);
        if (n >= 0) { if (written) *written = (uint32_t)n; ret_u64(s, 1); return; }
    }
    ret_u64(s, 0);
}
static void k_ReadFile(CPUState *s) {
    uint64_t h = arg_u64(s, 0);
    void *buf = arg_ptr(s, 1);
    uint32_t len = arg_u32(s, 2);
    uint32_t *nread = arg_ptr(s, 3);
    int fd = (h == 0x10) ? 0 : (h >= 0x2000 && h < 0x3000) ? (int)(h - 0x2000) : -1;
    if (fd >= 0 && buf) {
        ssize_t n = read(fd, buf, len);
        if (n >= 0) { if (nread) *nread = (uint32_t)n; ret_u64(s, 1); return; }
    }
    ret_u64(s, 0);
}
static void k_CreateFileW(CPUState *s) {
    char path[512];
    w_to_utf8(arg_ptr(s, 0), path, sizeof(path));
    uint32_t access = arg_u32(s, 1);
    uint32_t disp = arg_u32(s, 4);
    int flags = 0;
    if ((access & 0xC0000000U) == 0xC0000000U) flags = O_RDWR;
    else if (access & 0x40000000U) flags = O_WRONLY;
    else flags = O_RDONLY;
    if (disp == 2) flags |= O_CREAT | O_TRUNC;
    else if (disp == 4) flags |= O_CREAT;
    if (flags & O_CREAT) ensure_parent_dirs(path);
    int fd = open(path, flags, 0644);
    if (fd < 0) {
        rt_set_last_error(2);
        ret_u64(s, 0xffffffffffffffffULL);
        return;
    }
    ret_u64(s, 0x2000ULL + (uint64_t)fd);
}
static void k_GetFileAttributesW(CPUState *s) {
    char path[512];
    w_to_utf8(arg_ptr(s, 0), path, sizeof(path));
    struct stat st;
    if (stat(path, &st) != 0) { ret_u64(s, 0xffffffffU); return; }
    ret_u64(s, S_ISDIR(st.st_mode) ? 0x10 : 0x80);
}
static void k_GetFileSizeEx(CPUState *s) {
    uint64_t h = arg_u64(s, 0);
    uint64_t *out = arg_ptr(s, 1);
    if (h >= 0x2000 && h < 0x3000) {
        struct stat st;
        if (fstat((int)(h - 0x2000), &st) == 0) {
            if (out) *out = (uint64_t)st.st_size;
            ret_u64(s, 1);
            return;
        }
    }
    ret_u64(s, 0);
}
static void k_SetFilePointerEx(CPUState *s) {
    uint64_t h = arg_u64(s, 0);
    int64_t dist = (int64_t)arg_u64(s, 1);
    int64_t *out = arg_ptr(s, 2);
    uint32_t method = arg_u32(s, 3);
    if (h >= 0x2000 && h < 0x3000) {
        int whence = (method == 0) ? SEEK_SET : (method == 1) ? SEEK_CUR : SEEK_END;
        off_t r = lseek((int)(h - 0x2000), dist, whence);
        if (r >= 0) { if (out) *out = (int64_t)r; ret_u64(s, 1); return; }
    }
    ret_u64(s, 0);
}
static void k_FlushFileBuffers(CPUState *s) { (void)s; ret_u64(s, 1); }
static void k_DeleteFileW(CPUState *s) {
    char path[512];
    w_to_utf8(arg_ptr(s, 0), path, sizeof(path));
    ret_u64(s, unlink(path) == 0 ? 1 : 0);
}
static void k_GetLocalTime(CPUState *s) {
    uint16_t *st = arg_ptr(s, 0);
    if (!st) return;
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    st[0] = (uint16_t)(tm.tm_year + 1900);
    st[1] = (uint16_t)(tm.tm_mon + 1);
    st[2] = (uint16_t)tm.tm_wday;
    st[3] = (uint16_t)tm.tm_mday;
    st[4] = (uint16_t)tm.tm_hour;
    st[5] = (uint16_t)tm.tm_min;
    st[6] = (uint16_t)tm.tm_sec;
    st[7] = 0;
}
static void k_FindFirstFileExW(CPUState *s) { ret_u64(s, 0xffffffffffffffffULL); }
static void k_FindNextFileW(CPUState *s) { ret_u64(s, 0); }
static void k_FindClose(CPUState *s) { ret_u64(s, 1); }
typedef struct {
    uint64_t start_va;
    uint64_t param;
    uint32_t tid;
} ThreadArgs;

static uint32_t g_next_tid = 2;

static void *win_thread_trampoline(void *arg) {
    ThreadArgs *ta = (ThreadArgs *)arg;
    uint64_t start_va = ta->start_va;
    uint64_t param = ta->param;
    uint32_t tid = ta->tid;
    free(ta);

    size_t stack_sz = 8 * 1024 * 1024;
    uint8_t *stack = calloc(1, stack_sz);
    uint64_t stack_top = ((uint64_t)(uintptr_t)(stack + stack_sz - 0x100)) & ~0xfULL;

    uint8_t *teb = calloc(1, 0x2000);
    uint64_t *tls_arr = calloc(8, sizeof(uint64_t));
    uint8_t *tls_blk = calloc(1, 0x1000);
    tls_arr[0] = (uint64_t)(uintptr_t)tls_blk;
    *(uint64_t *)(teb + 0x08) = stack_top;
    *(uint64_t *)(teb + 0x10) = (uint64_t)(uintptr_t)stack;
    *(uint64_t *)(teb + 0x30) = (uint64_t)(uintptr_t)teb;
    *(uint32_t *)(teb + 0x40) = (uint32_t)getpid();
    *(uint32_t *)(teb + 0x48) = tid;
    *(uint64_t *)(teb + 0x58) = (uint64_t)(uintptr_t)tls_arr;

    CPUState ts;
    memset(&ts, 0, sizeof(ts));
    ts.r[R_RSP] = stack_top;
    ts.r[R_RCX] = param;
    ts.mxcsr = 0x1f80;
    ts.gs_base = (uint64_t)(uintptr_t)teb;
    ts.fp_cw = 0x027f;

    uint64_t entry_va = start_va;
    uint64_t entry_arg = param;
    if (start_va == 0x140119020ULL && param) {
        entry_va = ld64(param);
        entry_arg = ld64(param + 8);
    }
    ts.r[R_RCX] = entry_arg;
    LiftedFn fn = rt_lookup_func(entry_va);
    if (fn) {
        fprintf(stderr, "[THREAD %u] Entering fn_%llx (arg=0x%llx)\n",
                tid, (unsigned long long)entry_va, (unsigned long long)entry_arg);
        push64(&ts, 0);
        fn(&ts);
        fprintf(stderr, "[THREAD %u] Exited cleanly rax=0x%llx\n", tid, (unsigned long long)ts.r[R_RAX]);
    } else {
        fprintf(stderr, "[THREAD %u] ERROR: entry_va=0x%llx not found!\n", tid, (unsigned long long)entry_va);
    }
    return NULL;
}

static void k_CreateThread(CPUState *s) {
    uint64_t start_va = arg_u64(s, 2);
    uint64_t param = arg_u64(s, 3);
    uint32_t flags = arg_u32(s, 4);
    uint32_t *tid_out = arg_ptr(s, 5);
    uint32_t tid = __sync_fetch_and_add(&g_next_tid, 1);
    if (tid_out) *tid_out = tid;
    // Note: Animal Well creates background worker threads with flags=0x4 (CREATE_SUSPENDED)
    // and its main render/update thread at 0x140119020 with flags=0!
    uint64_t real_fn = (param && start_va == 0x140119020ULL) ? ld64(param) : start_va;
    if ((getenv("AW_NO_THREADS") && strcmp(getenv("AW_NO_THREADS"), "1") == 0) ||
        (flags & 4) || real_fn == 0x140061a20ULL) {
        fprintf(stderr, "[KERNEL32] CreateThread(start=0x%llx, real_fn=0x%llx, flags=0x%x) -> tid=%u [deferred]\n",
                (unsigned long long)start_va, (unsigned long long)real_fn, flags, tid);
        ret_u64(s, 0x3000ULL + tid);
        return;
    }
    ThreadArgs *ta = calloc(1, sizeof(ThreadArgs));
    ta->start_va = start_va;
    ta->param = param;
    ta->tid = tid;
    pthread_t pt;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 8 * 1024 * 1024);
    fprintf(stderr, "[KERNEL32] CreateThread(start=0x%llx, param=0x%llx, flags=0x%x) -> tid=%u [SPAWNED]\n",
            (unsigned long long)start_va, (unsigned long long)param, flags, tid);
    pthread_create(&pt, &attr, win_thread_trampoline, ta);
    pthread_detach(pt);
    pthread_attr_destroy(&attr);
    ret_u64(s, 0x3000ULL + tid);
}
static void k_SetThreadPriority(CPUState *s) { (void)s; ret_u64(s, 1); }
static void k_ResumeThread(CPUState *s) { (void)s; ret_u64(s, 0); }
static void k_GetExitCodeThread(CPUState *s) { uint32_t *o = arg_ptr(s, 1); if (o) *o = 0; ret_u64(s, 1); }
static void k_FormatMessageA(CPUState *s) { ret_u64(s, 0); }
static void k_RaiseException(CPUState *s) {
    fprintf(stderr, "[KERNEL32] RaiseException(code=0x%x)\n", arg_u32(s, 0));
}
static void k_DebugBreak(CPUState *s) { (void)s; fprintf(stderr, "[KERNEL32] DebugBreak()\n"); }
static void k_WriteConsoleW(CPUState *s) {
    const uint16_t *w = arg_ptr(s, 1);
    uint32_t n = arg_u32(s, 2);
    uint32_t *written = arg_ptr(s, 3);
    for (uint32_t i = 0; i < n; i++) putchar((w[i] < 128) ? (char)w[i] : '?');
    if (written) *written = n;
    ret_u64(s, 1);
}
static void k_FlsAlloc(CPUState *s) { k_TlsAlloc(s); }
static void k_FlsGetValue(CPUState *s) { k_TlsGetValue(s); }
static void k_FlsSetValue(CPUState *s) { k_TlsSetValue(s); }
static void k_FlsFree(CPUState *s) { k_TlsFree(s); }
static void k_SetStdHandle(CPUState *s) { (void)s; ret_u64(s, 1); }
static void k_CancelIo(CPUState *s) { (void)s; ret_u64(s, 1); }
static void k_GetOverlappedResult(CPUState *s) { (void)s; ret_u64(s, 0); }
static void k_GetOverlappedResultEx(CPUState *s) { (void)s; ret_u64(s, 0); }

WinThunk kernel32_lookup(const char *name) {
#define M(fn) if (strcmp(name, #fn) == 0) return k_##fn
    M(GetSystemTimeAsFileTime);
    M(QueryPerformanceCounter);
    M(QueryPerformanceFrequency);
    M(GetCurrentProcessId);
    M(GetCurrentThreadId);
    M(GetCurrentProcess);
    M(GetCurrentThread);
    M(GetLastError);
    M(SetLastError);
    M(IsDebuggerPresent);
    M(IsProcessorFeaturePresent);
    M(GetModuleHandleW);
    M(GetModuleHandleA);
    M(GetModuleHandleExW);
    M(GetModuleFileNameW);
    M(GetCommandLineA);
    M(GetCommandLineW);
    M(GetStartupInfoW);
    M(GetEnvironmentStringsW);
    M(FreeEnvironmentStringsW);
    M(GetStdHandle);
    M(GetFileType);
    M(GetConsoleMode);
    M(GetConsoleOutputCP);
    M(GetACP);
    M(GetOEMCP);
    M(IsValidCodePage);
    M(GetCPInfo);
    M(GetProcessHeap);
    M(HeapAlloc);
    M(HeapReAlloc);
    M(HeapFree);
    M(HeapSize);
    M(InitializeSListHead);
    M(InitializeCriticalSection);
    M(InitializeCriticalSectionAndSpinCount);
    M(InitializeCriticalSectionEx);
    M(EnterCriticalSection);
    M(LeaveCriticalSection);
    M(DeleteCriticalSection);
    M(TlsAlloc);
    M(TlsGetValue);
    M(TlsSetValue);
    M(TlsFree);
    M(FlsAlloc);
    M(FlsGetValue);
    M(FlsSetValue);
    M(FlsFree);
    M(EncodePointer);
    M(SetUnhandledExceptionFilter);
    M(UnhandledExceptionFilter);
    M(RtlCaptureContext);
    M(RtlLookupFunctionEntry);
    M(RtlVirtualUnwind);
    M(RtlPcToFileHeader);
    M(ExitProcess);
    M(TerminateProcess);
    M(OutputDebugStringA);
    M(OutputDebugStringW);
    M(Sleep);
    M(MultiByteToWideChar);
    M(WideCharToMultiByte);
    M(GetStringTypeW);
    M(LCMapStringW);
    M(GetLocaleInfoEx);
    M(lstrlenA);
    M(lstrcmpiW);
    M(LoadLibraryExW);
    M(LoadLibraryExA);
    M(FreeLibrary);
    M(GetProcAddress);
    M(CreateEventA);
    M(CreateEventW);
    M(SetEvent);
    M(ResetEvent);
    M(CreateSemaphoreW);
    M(ReleaseSemaphore);
    M(WaitForSingleObject);
    M(WaitForSingleObjectEx);
    M(CloseHandle);
    M(WriteFile);
    M(ReadFile);
    M(CreateFileW);
    M(GetFileAttributesW);
    M(GetFileSizeEx);
    M(SetFilePointerEx);
    M(FlushFileBuffers);
    M(DeleteFileW);
    M(GetLocalTime);
    M(FindFirstFileExW);
    M(FindNextFileW);
    M(FindClose);
    M(CreateThread);
    M(SetThreadPriority);
    M(ResumeThread);
    M(GetExitCodeThread);
    M(FormatMessageA);
    M(RaiseException);
    M(DebugBreak);
    M(WriteConsoleW);
    M(SetStdHandle);
    M(CancelIo);
    M(GetOverlappedResult);
    M(GetOverlappedResultEx);
#undef M
    return NULL;
}
