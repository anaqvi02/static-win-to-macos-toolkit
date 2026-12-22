/*
 * convert_shaders.c
 *
 * Ahead-of-time DXBC -> DXIL -> Apple Metal IR (.metallib) converter
 * using Apple's D3DMetal libdxilconv.dylib and libmetalirconverter.dylib.
 *
 * Build (x86_64 because D3DMetal dylibs are x86_64):
 *   clang -arch x86_64 -O2 -Wall -Wextra -o tools/convert_shaders tools/convert_shaders.c -ldl
 *
 * Run:
 *   arch -x86_64 ./tools/convert_shaders shaders shaders/metal
 */

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <wchar.h>

#define D3DMETAL_RESOURCES \
    "/Users/alinaqvi/Library/Application Support/com.isaacmarovitz.Whisky/" \
    "Libraries/Wine/lib/external/D3DMetal.framework/Versions/A/Resources"

/* ---- Minimal COM / dxilconv definitions ---- */
typedef struct {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t  Data4[8];
} GUID;

/* Verified from libdxilconv.dylib @ 0x1654d0 */
static const GUID kCLSID_DxbcConverter = {
    0x4900391e, 0xb752, 0x4edd, {0xa8, 0x85, 0x6f, 0xb7, 0x6e, 0x25, 0xad, 0xdb}
};
/* Verified from libdxilconv.dylib @ 0x165600 / 0x1655f0 */
static const GUID kIID_IDxbcConverter = {
    0x5f956ed5, 0x78d1, 0x4b15, {0x82, 0x47, 0xf7, 0x18, 0x76, 0x14, 0xa0, 0x41}
};
static const GUID kIID_IDxbcConverter2 = {
    0xecc8691b, 0xc1db, 0x4dc0, {0x85, 0x5e, 0x65, 0xf6, 0xc5, 0x51, 0xaf, 0x49}
};

typedef int32_t (*DxcCreateInstance_fn)(const GUID *rclsid, const GUID *riid, void **ppv);

typedef struct IDxbcConverter IDxbcConverter;
typedef struct IDxbcConverterVtbl {
    int32_t (*QueryInterface)(IDxbcConverter *self, const GUID *riid, void **ppv);
    uint32_t (*AddRef)(IDxbcConverter *self);
    uint32_t (*Release)(IDxbcConverter *self);
    int32_t (*Convert)(IDxbcConverter *self,
                       const void *pDxbc, uint32_t dxbcSize,
                       const wchar_t *pExtraOptions,
                       void **ppDxil, uint32_t *pDxilSize,
                       wchar_t **ppDiag);
} IDxbcConverterVtbl;

struct IDxbcConverter {
    IDxbcConverterVtbl *lpVtbl;
};

/* ---- Apple Metal Shader Converter (libmetalirconverter.dylib) C API ---- */
typedef struct IRCompiler IRCompiler;
typedef struct IRObject IRObject;
typedef struct IRMetalLibBinary IRMetalLibBinary;
typedef struct IRError IRError;
typedef struct IRShaderReflection IRShaderReflection;

typedef enum {
    IRBytecodeOwnershipNone = 0,
    IRBytecodeOwnershipCopy = 1
} IRBytecodeOwnership;

typedef enum {
    IRShaderStageInvalid  = 0,
    IRShaderStageVertex   = 1,
    IRShaderStageFragment = 2,
    IRShaderStageGeometry = 3,
    IRShaderStageHull     = 4,
    IRShaderStageDomain   = 5,
    IRShaderStageCompute  = 6
} IRShaderStage;

typedef enum {
    IROperatingSystem_macOS = 0,
    IROperatingSystem_iOS   = 1
} IROperatingSystem;

typedef struct {
    IRCompiler *(*CompilerCreate)(void);
    void (*CompilerDestroy)(IRCompiler *);
    void (*CompilerSetEntryPointName)(IRCompiler *, const char *);
    void (*CompilerSetMinimumDeploymentTarget)(IRCompiler *, IROperatingSystem, const char *);
    void (*CompilerIgnoreRootSignature)(IRCompiler *, int);
    void (*CompilerIgnoreDebugInformation)(IRCompiler *, int);
    IRObject *(*ObjectCreateFromDXIL)(const uint8_t *, size_t, IRBytecodeOwnership);
    void (*ObjectDestroy)(IRObject *);
    IRShaderStage (*ObjectGetMetalIRShaderStage)(const IRObject *);
    IRObject *(*CompilerAllocCompileAndLink)(IRCompiler *, const char *, const IRObject *, IRError **);
    int (*ObjectGetMetalLibBinary)(const IRObject *, IRShaderStage, IRMetalLibBinary *);
    int (*ObjectGetReflection)(const IRObject *, IRShaderStage, IRShaderReflection *);
    IRMetalLibBinary *(*MetalLibBinaryCreate)(void);
    void (*MetalLibBinaryDestroy)(IRMetalLibBinary *);
    size_t (*MetalLibGetBytecodeSize)(const IRMetalLibBinary *);
    size_t (*MetalLibGetBytecode)(const IRMetalLibBinary *, uint8_t *);
    IRShaderReflection *(*ShaderReflectionCreate)(void);
    void (*ShaderReflectionDestroy)(IRShaderReflection *);
    const char *(*ShaderReflectionCopyJSONString)(const IRShaderReflection *);
    void (*ShaderReflectionReleaseString)(const char *);
    const char *(*ShaderReflectionGetEntryPointFunctionName)(const IRShaderReflection *);
    uint32_t (*ErrorGetCode)(const IRError *);
    const void *(*ErrorGetPayload)(const IRError *);
    void (*ErrorDestroy)(IRError *);
} IRAPI;

static int load_ir_api(void *lib, IRAPI *api) {
#define LOAD(field, sym) \
    api->field = dlsym(lib, sym); \
    if (!api->field) { fprintf(stderr, "Missing symbol: %s\n", sym); return -1; }

    LOAD(CompilerCreate, "IRCompilerCreate");
    LOAD(CompilerDestroy, "IRCompilerDestroy");
    LOAD(CompilerSetEntryPointName, "IRCompilerSetEntryPointName");
    LOAD(CompilerSetMinimumDeploymentTarget, "IRCompilerSetMinimumDeploymentTarget");
    LOAD(CompilerIgnoreRootSignature, "IRCompilerIgnoreRootSignature");
    LOAD(CompilerIgnoreDebugInformation, "IRCompilerIgnoreDebugInformation");
    LOAD(ObjectCreateFromDXIL, "IRObjectCreateFromDXIL");
    LOAD(ObjectDestroy, "IRObjectDestroy");
    LOAD(ObjectGetMetalIRShaderStage, "IRObjectGetMetalIRShaderStage");
    LOAD(CompilerAllocCompileAndLink, "IRCompilerAllocCompileAndLink");
    LOAD(ObjectGetMetalLibBinary, "IRObjectGetMetalLibBinary");
    LOAD(ObjectGetReflection, "IRObjectGetReflection");
    LOAD(MetalLibBinaryCreate, "IRMetalLibBinaryCreate");
    LOAD(MetalLibBinaryDestroy, "IRMetalLibBinaryDestroy");
    LOAD(MetalLibGetBytecodeSize, "IRMetalLibGetBytecodeSize");
    LOAD(MetalLibGetBytecode, "IRMetalLibGetBytecode");
    LOAD(ShaderReflectionCreate, "IRShaderReflectionCreate");
    LOAD(ShaderReflectionDestroy, "IRShaderReflectionDestroy");
    LOAD(ShaderReflectionCopyJSONString, "IRShaderReflectionCopyJSONString");
    LOAD(ShaderReflectionReleaseString, "IRShaderReflectionReleaseString");
    LOAD(ShaderReflectionGetEntryPointFunctionName, "IRShaderReflectionGetEntryPointFunctionName");
    LOAD(ErrorGetCode, "IRErrorGetCode");
    LOAD(ErrorGetPayload, "IRErrorGetPayload");
    LOAD(ErrorDestroy, "IRErrorDestroy");
#undef LOAD
    return 0;
}

static uint8_t *read_file(const char *path, size_t *out_size) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0) { fclose(f); return NULL; }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) { fclose(f); return NULL; }
    size_t n = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (n != (size_t)sz) { free(buf); return NULL; }
    *out_size = (size_t)sz;
    return buf;
}

static int write_file(const char *path, const void *data, size_t size) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    size_t n = fwrite(data, 1, size, f);
    fclose(f);
    return (n == size) ? 0 : -1;
}

static int ends_with(const char *s, const char *suffix) {
    size_t ls = strlen(s), lf = strlen(suffix);
    return ls >= lf && strcmp(s + ls - lf, suffix) == 0;
}

static int cmp_strp(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static int mkdir_p(const char *path) {
    struct stat st;
    if (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) return 0;
    return mkdir(path, 0755);
}

typedef struct {
    int index;
    char filename[256];
    char stem[256];
    char stage[16];
    uint32_t pe_offset;
    size_t dxbc_size;
    size_t dxil_size;
    size_t metallib_size;
    char entry_point[128];
    int dxil_ok;
    int metal_ok;
    char error[256];
} ShaderResult;

static void parse_filename_meta(const char *filename, ShaderResult *r) {
    /* e.g. shader_00_ps_5_0_0x1618f00.dxbc */
    snprintf(r->filename, sizeof(r->filename), "%s", filename);
    snprintf(r->stem, sizeof(r->stem), "%s", filename);
    char *dot = strrchr(r->stem, '.');
    if (dot) *dot = '\0';

    int idx = 0;
    char stage[16] = {0};
    unsigned int off = 0;
    if (sscanf(filename, "shader_%d_%15[a-z0-9_]_%x.dxbc", &idx, stage, &off) == 3) {
        r->index = idx;
        snprintf(r->stage, sizeof(r->stage), "%s", stage);
        r->pe_offset = off;
    } else {
        /* Fallback parse: find _0x */
        const char *p = strstr(filename, "_0x");
        if (p) r->pe_offset = (uint32_t)strtoul(p + 1, NULL, 16);
        if (strstr(filename, "_vs_5_0_")) snprintf(r->stage, sizeof(r->stage), "vs_5_0");
        else if (strstr(filename, "_ps_5_0_")) snprintf(r->stage, sizeof(r->stage), "ps_5_0");
        else snprintf(r->stage, sizeof(r->stage), "unknown");
        sscanf(filename, "shader_%d_", &r->index);
    }
}

int main(int argc, char **argv) {
    const char *in_dir = (argc > 1) ? argv[1] : "shaders";
    const char *out_dir = (argc > 2) ? argv[2] : "shaders/metal";

    if (mkdir_p(out_dir) != 0 && errno != EEXIST) {
        fprintf(stderr, "Failed to create output dir %s: %s\n", out_dir, strerror(errno));
        return 1;
    }

    char dxil_lib_path[512], ir_lib_path[512];
    snprintf(dxil_lib_path, sizeof(dxil_lib_path), "%s/libdxilconv.dylib", D3DMETAL_RESOURCES);
    snprintf(ir_lib_path, sizeof(ir_lib_path), "%s/libmetalirconverter.dylib", D3DMETAL_RESOURCES);

    void *dxil_lib = dlopen(dxil_lib_path, RTLD_NOW);
    if (!dxil_lib) {
        fprintf(stderr, "dlopen libdxilconv failed: %s\n", dlerror());
        return 1;
    }
    DxcCreateInstance_fn DxcCreateInstance = (DxcCreateInstance_fn)dlsym(dxil_lib, "DxcCreateInstance");
    if (!DxcCreateInstance) {
        fprintf(stderr, "dlsym DxcCreateInstance failed\n");
        return 1;
    }

    void *ir_lib = dlopen(ir_lib_path, RTLD_NOW);
    if (!ir_lib) {
        fprintf(stderr, "dlopen libmetalirconverter failed: %s\n", dlerror());
        return 1;
    }
    IRAPI ir;
    if (load_ir_api(ir_lib, &ir) != 0) return 1;

    IDxbcConverter *conv = NULL;
    int32_t hr = DxcCreateInstance(&kCLSID_DxbcConverter, &kIID_IDxbcConverter, (void **)&conv);
    if (hr != 0 || !conv) {
        hr = DxcCreateInstance(&kCLSID_DxbcConverter, &kIID_IDxbcConverter2, (void **)&conv);
    }
    if (hr != 0 || !conv) {
        fprintf(stderr, "DxcCreateInstance(CLSID_DxbcConverter) failed: 0x%08x\n", (unsigned)hr);
        return 1;
    }

    DIR *d = opendir(in_dir);
    if (!d) {
        fprintf(stderr, "opendir(%s) failed: %s\n", in_dir, strerror(errno));
        return 1;
    }

    char *files[256];
    int count = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ends_with(ent->d_name, ".dxbc") && count < 256) {
            files[count++] = strdup(ent->d_name);
        }
    }
    closedir(d);
    qsort(files, (size_t)count, sizeof(char *), cmp_strp);

    fprintf(stdout, "Found %d DXBC shaders in %s\n", count, in_dir);

    ShaderResult *results = (ShaderResult *)calloc((size_t)count, sizeof(ShaderResult));
    int dxil_ok_count = 0, metal_ok_count = 0;

    for (int i = 0; i < count; i++) {
        ShaderResult *r = &results[i];
        parse_filename_meta(files[i], r);

        char in_path[512];
        snprintf(in_path, sizeof(in_path), "%s/%s", in_dir, files[i]);
        uint8_t *dxbc = read_file(in_path, &r->dxbc_size);
        if (!dxbc) {
            snprintf(r->error, sizeof(r->error), "failed to read dxbc");
            fprintf(stderr, "[%02d/%02d] %s: %s\n", i + 1, count, files[i], r->error);
            continue;
        }

        /* Step 1: DXBC -> DXIL */
        void *dxil = NULL;
        uint32_t dxil_size = 0;
        wchar_t *diag = NULL;
        hr = conv->lpVtbl->Convert(conv, dxbc, (uint32_t)r->dxbc_size, NULL, &dxil, &dxil_size, &diag);
        free(dxbc);

        if (hr != 0 || !dxil || dxil_size == 0) {
            snprintf(r->error, sizeof(r->error), "DXBC->DXIL failed hr=0x%08x", (unsigned)hr);
            if (diag) {
                fprintf(stderr, "[%02d/%02d] %s: %s diag=%ls\n", i + 1, count, files[i], r->error, diag);
                free(diag);
            } else {
                fprintf(stderr, "[%02d/%02d] %s: %s\n", i + 1, count, files[i], r->error);
            }
            continue;
        }
        if (diag) free(diag);

        r->dxil_size = dxil_size;
        r->dxil_ok = 1;
        dxil_ok_count++;

        char dxil_path[512];
        snprintf(dxil_path, sizeof(dxil_path), "%s/%s.dxil", out_dir, r->stem);
        write_file(dxil_path, dxil, dxil_size);

        /* Step 2: DXIL -> Metal IR (.metallib) */
        IRCompiler *compiler = ir.CompilerCreate();
        ir.CompilerSetMinimumDeploymentTarget(compiler, IROperatingSystem_macOS, "13.0.0");
        ir.CompilerIgnoreRootSignature(compiler, 1);
        ir.CompilerIgnoreDebugInformation(compiler, 1);

        IRObject *dxil_obj = ir.ObjectCreateFromDXIL((const uint8_t *)dxil, dxil_size, IRBytecodeOwnershipNone);
        if (!dxil_obj) {
            snprintf(r->error, sizeof(r->error), "IRObjectCreateFromDXIL returned NULL");
            fprintf(stderr, "[%02d/%02d] %s: %s\n", i + 1, count, files[i], r->error);
            ir.CompilerDestroy(compiler);
            free(dxil);
            continue;
        }

        IRShaderStage ir_stage = ir.ObjectGetMetalIRShaderStage(dxil_obj);
        if (ir_stage == IRShaderStageInvalid) {
            if (strcmp(r->stage, "vs_5_0") == 0) ir_stage = IRShaderStageVertex;
            else if (strcmp(r->stage, "ps_5_0") == 0) ir_stage = IRShaderStageFragment;
        }

        IRError *err = NULL;
        IRObject *out_obj = ir.CompilerAllocCompileAndLink(compiler, NULL, dxil_obj, &err);
        if (!out_obj) {
            uint32_t code = err ? ir.ErrorGetCode(err) : 0;
            const char *payload = err ? (const char *)ir.ErrorGetPayload(err) : NULL;
            snprintf(r->error, sizeof(r->error), "MetalIR compile failed code=%u%s%s",
                     code, payload ? " msg=" : "", payload ? payload : "");
            fprintf(stderr, "[%02d/%02d] %s: %s\n", i + 1, count, files[i], r->error);
            if (err) ir.ErrorDestroy(err);
            ir.ObjectDestroy(dxil_obj);
            ir.CompilerDestroy(compiler);
            free(dxil);
            continue;
        }

        IRMetalLibBinary *bin = ir.MetalLibBinaryCreate();
        if (ir.ObjectGetMetalLibBinary(out_obj, ir_stage, bin)) {
            size_t bc_sz = ir.MetalLibGetBytecodeSize(bin);
            uint8_t *bc = (uint8_t *)malloc(bc_sz);
            if (bc) {
                size_t got = ir.MetalLibGetBytecode(bin, bc);
                char mlib_path[512];
                snprintf(mlib_path, sizeof(mlib_path), "%s/%s.metallib", out_dir, r->stem);
                if (got > 0 && write_file(mlib_path, bc, got) == 0) {
                    r->metallib_size = got;
                    r->metal_ok = 1;
                    metal_ok_count++;
                } else {
                    snprintf(r->error, sizeof(r->error), "failed writing metallib (%zu bytes)", got);
                }
                free(bc);
            }
        } else {
            snprintf(r->error, sizeof(r->error), "IRObjectGetMetalLibBinary failed (stage=%d)", (int)ir_stage);
        }

        /* Optional reflection JSON */
        IRShaderReflection *refl = ir.ShaderReflectionCreate();
        if (ir.ObjectGetReflection(out_obj, ir_stage, refl)) {
            const char *ep = ir.ShaderReflectionGetEntryPointFunctionName(refl);
            if (ep) snprintf(r->entry_point, sizeof(r->entry_point), "%s", ep);
            const char *json = ir.ShaderReflectionCopyJSONString(refl);
            if (json) {
                char refl_path[512];
                snprintf(refl_path, sizeof(refl_path), "%s/%s.reflection.json", out_dir, r->stem);
                write_file(refl_path, json, strlen(json));
                ir.ShaderReflectionReleaseString(json);
            }
        }
        ir.ShaderReflectionDestroy(refl);
        ir.MetalLibBinaryDestroy(bin);
        ir.ObjectDestroy(out_obj);
        if (err) ir.ErrorDestroy(err);
        ir.ObjectDestroy(dxil_obj);
        ir.CompilerDestroy(compiler);
        free(dxil);

        if (r->metal_ok) {
            fprintf(stdout, "[%02d/%02d] OK  %-38s dxbc=%5zu dxil=%5zu metallib=%5zu ep=%s\n",
                    i + 1, count, files[i], r->dxbc_size, r->dxil_size, r->metallib_size,
                    r->entry_point[0] ? r->entry_point : "main");
        } else {
            fprintf(stderr, "[%02d/%02d] ERR %s: %s\n", i + 1, count, files[i], r->error);
        }
    }

    /* Write manifest.json */
    char json_path[512];
    snprintf(json_path, sizeof(json_path), "%s/manifest.json", out_dir);
    FILE *jf = fopen(json_path, "w");
    if (jf) {
        fprintf(jf, "{\n");
        fprintf(jf, "  \"total\": %d,\n", count);
        fprintf(jf, "  \"dxil_ok\": %d,\n", dxil_ok_count);
        fprintf(jf, "  \"metallib_ok\": %d,\n", metal_ok_count);
        fprintf(jf, "  \"shaders\": [\n");
        for (int i = 0; i < count; i++) {
            ShaderResult *r = &results[i];
            fprintf(jf, "    {\n");
            fprintf(jf, "      \"index\": %d,\n", r->index);
            fprintf(jf, "      \"stage\": \"%s\",\n", r->stage);
            fprintf(jf, "      \"pe_offset\": \"0x%x\",\n", r->pe_offset);
            fprintf(jf, "      \"dxbc_path\": \"shaders/%s\",\n", r->filename);
            fprintf(jf, "      \"dxbc_size\": %zu,\n", r->dxbc_size);
            fprintf(jf, "      \"dxil_ok\": %s,\n", r->dxil_ok ? "true" : "false");
            fprintf(jf, "      \"dxil_path\": \"%s/%s.dxil\",\n", out_dir, r->stem);
            fprintf(jf, "      \"dxil_size\": %zu,\n", r->dxil_size);
            fprintf(jf, "      \"metallib_ok\": %s,\n", r->metal_ok ? "true" : "false");
            fprintf(jf, "      \"metallib_path\": \"%s/%s.metallib\",\n", out_dir, r->stem);
            fprintf(jf, "      \"metallib_size\": %zu,\n", r->metallib_size);
            fprintf(jf, "      \"reflection_path\": \"%s/%s.reflection.json\",\n", out_dir, r->stem);
            fprintf(jf, "      \"entry_point\": \"%s\"%s\n",
                    r->entry_point[0] ? r->entry_point : "main",
                    r->error[0] ? "," : "");
            if (r->error[0]) {
                fprintf(jf, "      \"error\": \"%s\"\n", r->error);
            }
            fprintf(jf, "    }%s\n", (i + 1 < count) ? "," : "");
        }
        fprintf(jf, "  ]\n}\n");
        fclose(jf);
    }

    /* Write shaders/shader_manifest.h */
    char hdr_path[512];
    snprintf(hdr_path, sizeof(hdr_path), "%s/shader_manifest.h", in_dir);
    FILE *hf = fopen(hdr_path, "w");
    if (hf) {
        fprintf(hf, "/* Auto-generated by tools/convert_shaders.c -- do not edit */\n");
        fprintf(hf, "#ifndef ANIMAL_WELL_SHADER_MANIFEST_H\n");
        fprintf(hf, "#define ANIMAL_WELL_SHADER_MANIFEST_H\n\n");
        fprintf(hf, "#include <stddef.h>\n#include <stdint.h>\n\n");
        fprintf(hf, "typedef struct {\n");
        fprintf(hf, "    uint32_t    index;\n");
        fprintf(hf, "    uint32_t    pe_offset;\n");
        fprintf(hf, "    const char *stage;\n");
        fprintf(hf, "    size_t      dxbc_size;\n");
        fprintf(hf, "    size_t      dxil_size;\n");
        fprintf(hf, "    size_t      metallib_size;\n");
        fprintf(hf, "    const char *entry_point;\n");
        fprintf(hf, "    const char *dxbc_path;\n");
        fprintf(hf, "    const char *metallib_path;\n");
        fprintf(hf, "    const char *reflection_path;\n");
        fprintf(hf, "} AWShaderEntry;\n\n");
        fprintf(hf, "#define AW_SHADER_COUNT %d\n\n", count);
        fprintf(hf, "static const AWShaderEntry g_aw_shaders[AW_SHADER_COUNT] = {\n");
        for (int i = 0; i < count; i++) {
            ShaderResult *r = &results[i];
            fprintf(hf,
                    "    { %2d, 0x%07x, \"%s\", %5zu, %5zu, %5zu, \"%s\", "
                    "\"shaders/%s\", \"%s/%s.metallib\", \"%s/%s.reflection.json\" },\n",
                    r->index, r->pe_offset, r->stage,
                    r->dxbc_size, r->dxil_size, r->metallib_size,
                    r->entry_point[0] ? r->entry_point : "main",
                    r->filename,
                    out_dir, r->stem,
                    out_dir, r->stem);
        }
        fprintf(hf, "};\n\n");
        fprintf(hf, "#endif /* ANIMAL_WELL_SHADER_MANIFEST_H */\n");
        fclose(hf);
    }

    conv->lpVtbl->Release(conv);
    free(results);
    for (int i = 0; i < count; i++) free(files[i]);

    fprintf(stdout, "\nSummary: %d/%d DXIL OK, %d/%d MetalLib OK\n",
            dxil_ok_count, count, metal_ok_count, count);
    return (dxil_ok_count == count && metal_ok_count == count) ? 0 : 2;
}
