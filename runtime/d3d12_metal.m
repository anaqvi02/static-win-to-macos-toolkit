#import <Metal/Metal.h>
#import <QuartzCore/CAMetalLayer.h>
#include <mach-o/dyld.h>
#include <libgen.h>
#include "runtime.h"
#include "../shaders/shader_manifest.h"
#include "../shaders/shader_tlab.h"

extern void *aw_get_metal_layer(void);

#define MAX_PSO_VARIANTS 8
typedef struct {
    uint32_t fmt;
    CFTypeRef pso;
} PSOVariant;

typedef struct {
    uint64_t *vtbl;
    uint32_t ref_count;
    const char *label;
    void *extra;
    uint64_t u64[4];
    // Metal backing
    CFTypeRef mtl_obj;        // MTLBuffer / MTLTexture / MTLRenderPipelineState / MTLSamplerState
    CFTypeRef mtl_array_view; // cached 1-slice MTLTextureType2DArray view for IRConverter shaders
    PSOVariant pso_variants[MAX_PSO_VARIANTS];
    int pso_variant_count;
    uint32_t res_dim;    // 1=buffer, 3=texture2d
    uint32_t res_width;
    uint32_t res_height;
    uint32_t res_format;
    uint32_t mtl_format;
    uint32_t is_backbuf;
    uint64_t buf_size;
    uint64_t synth_va;   // collision-free synthetic GPUVirtualAddress for buffers
    // PSO metadata
    int vs_idx;
    int ps_idx;
    uint32_t blend_enable;
    uint32_t src_blend, dst_blend, blend_op;
    uint32_t src_blend_a, dst_blend_a, blend_op_a;
    uint8_t write_mask;
    uint32_t rtv_fmt;
} COMObj;

typedef struct {
    uint64_t gpu_va;
    uint64_t tex_view_id;
    uint64_t metadata;
} IRDescriptorTableEntry;

typedef struct {
    uint32_t vertex_or_index_count;
    uint32_t instance_count;
    uint32_t vertex_or_index_start;
    int32_t  base_vertex_or_instance;
    uint32_t base_instance;
} IRDrawArguments;

static id<MTLDevice> g_mtl_device = nil;
static id<MTLCommandQueue> g_mtl_queue = nil;
static id<MTLFunction> g_mtl_shaders[AW_SHADER_COUNT];
static id<MTLTexture> g_dummy_tex = nil;
static id<MTLBuffer> g_dummy_cbv = nil;
static id<MTLSamplerState> g_samplers[2]; // 0=point clamp, 1=linear clamp
static id<CAMetalDrawable> g_cur_drawable = nil;
static id<MTLCommandBuffer> g_cur_cb = nil;
static id<MTLRenderCommandEncoder> g_cur_enc = nil;
static id<MTLTexture> g_cur_rt_tex = nil;
static uint32_t g_cur_rt_w = 1280, g_cur_rt_h = 720;
static uint32_t g_cur_rt_fmt = 28; // DXGI_FORMAT_R8G8B8A8_UNORM
static id<MTLTexture> g_backbuf_tex = nil; // offscreen shadow of swapchain if drawn before present

static int g_mtl_shaders_loaded = 0;
static int g_pso_compiled = 0;
static int g_pso_requested = 0;
static uint32_t g_frame_count = 0;
static uint32_t g_draw_count = 0;
static uint32_t g_clear_count = 0;
static uint32_t g_tex_count = 0;
static uint32_t g_buf_count = 0;

// Dynamic command-list state (D3D12 immediate replay into Metal command buffer)
#define MAX_ROOT_PARAMS 16
#define MAX_CBV_SLOTS 8
#define MAX_SRV_SLOTS 16
#define MAX_SMP_SLOTS 4
#define MAX_INLINE_CONSTS 64

typedef struct {
    COMObj *pso;
    COMObj *rt_obj;
    COMObj *vb_obj;
    uint64_t vb_off;
    uint32_t vb_stride;
    uint32_t vb_size;
    COMObj *ib_obj;
    uint64_t ib_off;
    uint32_t ib_size;
    uint32_t ib_fmt; // 57=R16_UINT, 42=R32_UINT
    uint32_t topo;   // D3D_PRIMITIVE_TOPOLOGY
    float vp_x, vp_y, vp_w, vp_h, vp_minz, vp_maxz;
    int has_vp;
    int sc_l, sc_t, sc_r, sc_b;
    int has_sc;
    // Root bindings
    uint64_t root_table[MAX_ROOT_PARAMS];
    uint8_t  root_table_set[MAX_ROOT_PARAMS];
    uint64_t root_cbv_addr[MAX_ROOT_PARAMS];
    uint32_t root_cbv_off[MAX_ROOT_PARAMS];
    COMObj  *root_cbv_obj[MAX_ROOT_PARAMS];
    uint32_t root_consts[MAX_INLINE_CONSTS];
    // Resolved slot caches
    COMObj  *cbv_res[MAX_CBV_SLOTS];
    uint64_t cbv_off[MAX_CBV_SLOTS];
    COMObj  *srv_res[MAX_SRV_SLOTS];
    id<MTLSamplerState> smp_res[MAX_SMP_SLOTS];
    // Active descriptor heap tracking
    COMObj  *cur_heap;
    uint32_t cur_heap_idx;
} CmdState;

static CmdState g_cmd;

// Descriptor slot tracking (table keyed by synthetic CPU/GPU handle)
#define MAX_DESCS 4096
typedef struct {
    uint64_t handle;
    COMObj *res;
    uint32_t kind; // 1=SRV, 2=RTV, 3=CBV, 4=Sampler
    uint64_t cbv_buf_addr;
    uint32_t cbv_size;
    uint64_t cbv_off;
} DescSlot;
static DescSlot g_descs[MAX_DESCS];
static int g_ndesc = 0;

static void record_desc_full(uint64_t handle, COMObj *res, uint32_t kind, uint64_t cbv_addr, uint64_t cbv_off, uint32_t cbv_size) {
    for (int i = 0; i < g_ndesc; i++) {
        if (g_descs[i].handle == handle) {
            g_descs[i].res = res;
            g_descs[i].kind = kind;
            g_descs[i].cbv_buf_addr = cbv_addr;
            g_descs[i].cbv_off = cbv_off;
            g_descs[i].cbv_size = cbv_size;
            return;
        }
    }
    if (g_ndesc < MAX_DESCS) {
        g_descs[g_ndesc].handle = handle;
        g_descs[g_ndesc].res = res;
        g_descs[g_ndesc].kind = kind;
        g_descs[g_ndesc].cbv_buf_addr = cbv_addr;
        g_descs[g_ndesc].cbv_off = cbv_off;
        g_descs[g_ndesc].cbv_size = cbv_size;
        g_ndesc++;
    }
}

static DescSlot *find_desc(uint64_t handle) {
    for (int i = 0; i < g_ndesc; i++) {
        if (g_descs[i].handle == handle) return &g_descs[i];
    }
    return NULL;
}

// Track created buffer resources so we can resolve GPUVirtualAddress -> (MTLBuffer, offset)
#define MAX_BUFS 256
typedef struct {
    uint64_t base_va;
    uint64_t size;
    COMObj *obj;
} BufRec;
static BufRec g_bufs[MAX_BUFS];
static int g_nbufs = 0;

static uint64_t g_next_buf_va = 0x200000000ULL;

static void register_buf(COMObj *o) {
    if (!o || o->res_dim != 1 || g_nbufs >= MAX_BUFS) return;
    uint64_t sz = o->buf_size ? o->buf_size : (16ULL * 1024 * 1024);
    uint64_t stride = (sz + 0xFFFFULL) & ~0xFFFFULL;
    o->synth_va = g_next_buf_va;
    g_next_buf_va += stride + 0x10000ULL; // guard gap
    g_bufs[g_nbufs].base_va = o->synth_va;
    g_bufs[g_nbufs].size = sz;
    g_bufs[g_nbufs].obj = o;
    g_nbufs++;
}

static COMObj *resolve_buf_va(uint64_t va, uint64_t *out_off) {
    if (!va) { if (out_off) *out_off = 0; return NULL; }
    for (int i = 0; i < g_nbufs; i++) {
        if (va >= g_bufs[i].base_va && va < g_bufs[i].base_va + g_bufs[i].size) {
            if (out_off) *out_off = va - g_bufs[i].base_va;
            return g_bufs[i].obj;
        }
    }
    if (out_off) *out_off = 0;
    return NULL;
}

static MTLPixelFormat dxgi_to_mtl_format(uint32_t fmt) {
    switch (fmt) {
        case 2:  return MTLPixelFormatRGBA32Float;
        case 10: return MTLPixelFormatRGBA16Float;
        case 16: return MTLPixelFormatRG32Float;
        case 24: return MTLPixelFormatRGB10A2Unorm;
        case 26: return MTLPixelFormatRG11B10Float;
        case 28: return MTLPixelFormatRGBA8Unorm;
        case 29: return MTLPixelFormatRGBA8Unorm_sRGB;
        case 34: return MTLPixelFormatRG16Float;
        case 35: return MTLPixelFormatRG16Unorm;
        case 41: return MTLPixelFormatR32Float;
        case 49: return MTLPixelFormatRG8Unorm;
        case 54: return MTLPixelFormatR16Float;
        case 56: return MTLPixelFormatR16Unorm;
        case 61: return MTLPixelFormatR8Unorm;
        case 65: return MTLPixelFormatA8Unorm;
        case 87: return MTLPixelFormatBGRA8Unorm;
        case 91: return MTLPixelFormatBGRA8Unorm_sRGB;
        default: return MTLPixelFormatRGBA8Unorm;
    }
}

static uint32_t mtl_bpp(MTLPixelFormat fmt) {
    switch (fmt) {
        case MTLPixelFormatRGBA32Float: return 16;
        case MTLPixelFormatRGBA16Float:
        case MTLPixelFormatRG32Float:   return 8;
        case MTLPixelFormatRG16Float:
        case MTLPixelFormatRG16Unorm:
        case MTLPixelFormatR32Float:
        case MTLPixelFormatRGBA8Unorm:
        case MTLPixelFormatRGBA8Unorm_sRGB:
        case MTLPixelFormatBGRA8Unorm:
        case MTLPixelFormatBGRA8Unorm_sRGB:
        case MTLPixelFormatRGB10A2Unorm:
        case MTLPixelFormatRG11B10Float: return 4;
        case MTLPixelFormatRG8Unorm:
        case MTLPixelFormatR16Float:
        case MTLPixelFormatR16Unorm:    return 2;
        case MTLPixelFormatR8Unorm:
        case MTLPixelFormatA8Unorm:     return 1;
        default: return 4;
    }
}

static MTLBlendFactor d3d_to_mtl_blend(uint32_t b) {
    switch (b) {
        case 1: return MTLBlendFactorZero;
        case 2: return MTLBlendFactorOne;
        case 3: return MTLBlendFactorSourceColor;
        case 4: return MTLBlendFactorOneMinusSourceColor;
        case 5: return MTLBlendFactorSourceAlpha;
        case 6: return MTLBlendFactorOneMinusSourceAlpha;
        case 7: return MTLBlendFactorDestinationAlpha;
        case 8: return MTLBlendFactorOneMinusDestinationAlpha;
        case 9: return MTLBlendFactorDestinationColor;
        case 10: return MTLBlendFactorOneMinusDestinationColor;
        case 11: return MTLBlendFactorSourceAlphaSaturated;
        case 14: return MTLBlendFactorBlendColor;
        case 15: return MTLBlendFactorOneMinusBlendColor;
        default: return MTLBlendFactorOne;
    }
}

static MTLBlendOperation d3d_to_mtl_blend_op(uint32_t op) {
    switch (op) {
        case 1: return MTLBlendOperationAdd;
        case 2: return MTLBlendOperationSubtract;
        case 3: return MTLBlendOperationReverseSubtract;
        case 4: return MTLBlendOperationMin;
        case 5: return MTLBlendOperationMax;
        default: return MTLBlendOperationAdd;
    }
}

static void ensure_helpers(void) {
    if (!g_mtl_device) return;
    if (!g_dummy_tex) {
        MTLTextureDescriptor *td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA8Unorm width:1 height:1 mipmapped:NO];
        td.usage = MTLTextureUsageShaderRead | MTLTextureUsageRenderTarget;
        g_dummy_tex = [g_mtl_device newTextureWithDescriptor:td];
        uint32_t white = 0xFFFFFFFF;
        [g_dummy_tex replaceRegion:MTLRegionMake2D(0, 0, 1, 1) mipmapLevel:0 withBytes:&white bytesPerRow:4];
        if (g_dummy_tex && g_dummy_tex.textureType == MTLTextureType2D) {
            id<MTLTexture> dv = [g_dummy_tex newTextureViewWithPixelFormat:g_dummy_tex.pixelFormat
                                                               textureType:MTLTextureType2DArray
                                                                    levels:NSMakeRange(0, 1)
                                                                    slices:NSMakeRange(0, 1)];
            if (dv) g_dummy_tex = dv;
        }
    }
    if (!g_dummy_cbv) {
        g_dummy_cbv = [g_mtl_device newBufferWithLength:4096 options:MTLResourceStorageModeShared];
        memset([g_dummy_cbv contents], 0, 4096);
    }
    if (!g_samplers[0]) {
        MTLSamplerDescriptor *sd = [[MTLSamplerDescriptor alloc] init];
        sd.minFilter = MTLSamplerMinMagFilterNearest;
        sd.magFilter = MTLSamplerMinMagFilterNearest;
        sd.sAddressMode = MTLSamplerAddressModeClampToEdge;
        sd.tAddressMode = MTLSamplerAddressModeClampToEdge;
        sd.supportArgumentBuffers = YES;
        g_samplers[0] = [g_mtl_device newSamplerStateWithDescriptor:sd];
    }
    if (!g_samplers[1]) {
        MTLSamplerDescriptor *sd = [[MTLSamplerDescriptor alloc] init];
        sd.minFilter = MTLSamplerMinMagFilterLinear;
        sd.magFilter = MTLSamplerMinMagFilterLinear;
        sd.sAddressMode = MTLSamplerAddressModeClampToEdge;
        sd.tAddressMode = MTLSamplerAddressModeClampToEdge;
        sd.supportArgumentBuffers = YES;
        g_samplers[1] = [g_mtl_device newSamplerStateWithDescriptor:sd];
    }
    if (!g_backbuf_tex) {
        MTLTextureDescriptor *td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm width:1280 height:720 mipmapped:NO];
        td.usage = MTLTextureUsageShaderRead | MTLTextureUsageRenderTarget;
        g_backbuf_tex = [g_mtl_device newTextureWithDescriptor:td];
    }
}

static void end_cur_encoder(void) {
    if (g_cur_enc) {
        [g_cur_enc endEncoding];
        g_cur_enc = nil;
    }
}

static id<MTLCommandBuffer> ensure_cmd_buf(void) {
    if (!g_cur_cb && g_mtl_queue) {
        g_cur_cb = [g_mtl_queue commandBuffer];
    }
    return g_cur_cb;
}

static id<MTLRenderCommandEncoder> begin_render_pass(id<MTLTexture> tex, MTLLoadAction load, MTLClearColor cc) {
    end_cur_encoder();
    if (!tex) return nil;
    id<MTLCommandBuffer> cb = ensure_cmd_buf();
    if (!cb) return nil;
    MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
    rpd.colorAttachments[0].texture = tex;
    rpd.colorAttachments[0].loadAction = load;
    rpd.colorAttachments[0].clearColor = cc;
    rpd.colorAttachments[0].storeAction = MTLStoreActionStore;
    g_cur_enc = [cb renderCommandEncoderWithDescriptor:rpd];
    g_cur_rt_tex = tex;
    g_cur_rt_w = (uint32_t)tex.width;
    g_cur_rt_h = (uint32_t)tex.height;
    return g_cur_enc;
}

static id<MTLRenderPipelineState> get_or_compile_pso(COMObj *pso, MTLPixelFormat rt_fmt) {
    if (!pso || !g_mtl_device || pso->vs_idx < 0 || pso->ps_idx < 0) return nil;
    for (int i = 0; i < pso->pso_variant_count; i++) {
        if (pso->pso_variants[i].fmt == (uint32_t)rt_fmt && pso->pso_variants[i].pso) {
            return (__bridge id<MTLRenderPipelineState>)pso->pso_variants[i].pso;
        }
    }
    id<MTLFunction> vf = g_mtl_shaders[pso->vs_idx];
    id<MTLFunction> ff = g_mtl_shaders[pso->ps_idx];
    if (!vf || !ff) return nil;

    MTLRenderPipelineDescriptor *rpd = [[MTLRenderPipelineDescriptor alloc] init];
    rpd.vertexFunction = vf;
    rpd.fragmentFunction = ff;
    MTLRenderPipelineColorAttachmentDescriptor *ca = rpd.colorAttachments[0];
    ca.pixelFormat = rt_fmt;
    ca.writeMask = pso->write_mask ? (MTLColorWriteMask)pso->write_mask : MTLColorWriteMaskAll;
    if (pso->blend_enable) {
        ca.blendingEnabled = YES;
        ca.sourceRGBBlendFactor = d3d_to_mtl_blend(pso->src_blend);
        ca.destinationRGBBlendFactor = d3d_to_mtl_blend(pso->dst_blend);
        ca.rgbBlendOperation = d3d_to_mtl_blend_op(pso->blend_op);
        ca.sourceAlphaBlendFactor = d3d_to_mtl_blend(pso->src_blend_a);
        ca.destinationAlphaBlendFactor = d3d_to_mtl_blend(pso->dst_blend_a);
        ca.alphaBlendOperation = d3d_to_mtl_blend_op(pso->blend_op_a);
    }

    // Apple Metal IRConverter assigns stage-in attribute indices starting at 11
    MTLVertexDescriptor *vd = [MTLVertexDescriptor vertexDescriptor];
    for (MTLVertexAttribute *a in vf.vertexAttributes) {
        NSUInteger idx = a.attributeIndex;
        if (idx < 31) {
            int is_color = (a.name && [a.name containsString:@"color"]);
            vd.attributes[idx].format = is_color ? MTLVertexFormatUChar4Normalized : MTLVertexFormatFloat4;
            vd.attributes[idx].offset = is_color ? 16 : 0;
            vd.attributes[idx].bufferIndex = 0;
        }
    }
    vd.layouts[0].stride = 32;
    rpd.vertexDescriptor = vd;

    NSError *err = nil;
    id<MTLRenderPipelineState> rps = [g_mtl_device newRenderPipelineStateWithDescriptor:rpd error:&err];
    if (rps) {
        if (pso->pso_variant_count < MAX_PSO_VARIANTS) {
            pso->pso_variants[pso->pso_variant_count].fmt = (uint32_t)rt_fmt;
            pso->pso_variants[pso->pso_variant_count].pso = (__bridge_retained CFTypeRef)rps;
            pso->pso_variant_count++;
        }
        if (!pso->mtl_obj) {
            pso->mtl_obj = (__bridge_retained CFTypeRef)rps;
            pso->mtl_format = (uint32_t)rt_fmt;
        }
        return rps;
    } else if (err) {
        fprintf(stderr, "[D3D12->METAL] PSO variant compile err (vi=%d pi=%d fmt=%lu): %s\n",
                pso->vs_idx, pso->ps_idx, (unsigned long)rt_fmt, [[err localizedDescription] UTF8String]);
    }
    return nil;
}

static void load_all_metallibs(id<MTLDevice> dev) {
    if (!dev || g_mtl_shaders_loaded) return;
    char exe_dir[1024] = "";
    uint32_t esz = sizeof(exe_dir);
    if (_NSGetExecutablePath(exe_dir, &esz) == 0) {
        char *d = dirname(exe_dir);
        strncpy(exe_dir, d, sizeof(exe_dir) - 1);
    }
    int ok = 0;
    for (size_t i = 0; i < AW_SHADER_COUNT; i++) {
        const AWShaderEntry *se = &g_aw_shaders[i];
        const char *slash = strrchr(se->metallib_path, '/');
        const char *base = slash ? (slash + 1) : se->metallib_path;
        char app_path[1280];
        snprintf(app_path, sizeof(app_path), "%s/../Resources/shaders/%s", exe_dir, base);
        const char *candidates[] = { app_path, se->metallib_path, NULL };
        NSData *data = nil;
        for (int c = 0; candidates[c]; c++) {
            data = [NSData dataWithContentsOfFile:[NSString stringWithUTF8String:candidates[c]]];
            if (data) break;
        }
        if (!data) continue;
        dispatch_data_t dd = dispatch_data_create(data.bytes, data.length,
                                                  dispatch_get_main_queue(),
                                                  DISPATCH_DATA_DESTRUCTOR_DEFAULT);
        NSError *err = nil;
        id<MTLLibrary> lib = [dev newLibraryWithData:dd error:&err];
        if (lib) {
            id<MTLFunction> fn = [lib newFunctionWithName:@"main"];
            if (!fn && lib.functionNames.count > 0) {
                fn = [lib newFunctionWithName:lib.functionNames[0]];
            }
            if (fn) {
                g_mtl_shaders[i] = fn;
                ok++;
            }
        }
    }
    g_mtl_shaders_loaded = 1;
    fprintf(stderr, "[D3D12->METAL] Loaded %d/%d ahead-of-time Metal shader libraries (.metallib)!\n",
            ok, AW_SHADER_COUNT);
}

static int find_shader_idx_by_ptr(uint64_t ptr, uint64_t size) {
    if (!ptr || !size) return -1;
    if (ptr < PE_IMAGE_BASE || ptr >= PE_IMAGE_BASE + PE_SIZE_OF_IMAGE) return -1;
    uint32_t off = (uint32_t)(ptr - PE_IMAGE_BASE);
    for (int i = 0; i < AW_SHADER_COUNT; i++) {
        uint32_t se_off = g_aw_shaders[i].pe_offset;
        if (g_aw_shaders[i].dxbc_size == size &&
            (se_off == off || se_off + 0x1000 == off || off + 0x1000 == se_off)) {
            return i;
        }
    }
    for (int i = 0; i < AW_SHADER_COUNT; i++) {
        if (g_aw_shaders[i].dxbc_size == size) return i;
    }
    return -1;
}

static void com_qi(CPUState *s) {
    uint64_t *out = arg_ptr(s, 2);
    if (out) *out = arg_u64(s, 0);
    ret_u64(s, 0);
}
static void com_addref(CPUState *s) {
    COMObj *o = arg_ptr(s, 0);
    ret_u64(s, o ? ++o->ref_count : 1);
}
static void com_release(CPUState *s) {
    COMObj *o = arg_ptr(s, 0);
    ret_u64(s, (o && o->ref_count > 0) ? --o->ref_count : 0);
}
static void com_stub_ok(CPUState *s) { ret_u64(s, 0); }

static COMObj *make_com_obj(const char *label, int nslots);

// --- ID3D12Resource ---
static void res_map(CPUState *s) {
    COMObj *o = arg_ptr(s, 0);
    uint64_t *ppData = arg_ptr(s, 3);
    if (ppData && o) {
        if (o->res_dim == 1 && o->mtl_obj) {
            id<MTLBuffer> buf = (__bridge id<MTLBuffer>)o->mtl_obj;
            *ppData = (uint64_t)(uintptr_t)[buf contents];
            ret_u64(s, 0);
            return;
        }
        if (!o->extra) {
            size_t sz = o->buf_size ? (size_t)o->buf_size : (16 * 1024 * 1024);
            o->extra = calloc(1, sz);
        }
        *ppData = (uint64_t)(uintptr_t)o->extra;
    }
    ret_u64(s, 0);
}
static void res_get_gpu_va(CPUState *s) {
    COMObj *o = arg_ptr(s, 0);
    if (!o) { ret_u64(s, 0); return; }
    ret_u64(s, o->synth_va ? o->synth_va : (uint64_t)(uintptr_t)o);
}
static void res_get_desc(CPUState *s) {
    COMObj *o = arg_ptr(s, 0);
    uint8_t *out = arg_ptr(s, 1);
    if (out) {
        memset(out, 0, 56);
        *(uint32_t *)(out + 0) = (o && o->res_dim) ? o->res_dim : 3;
        *(uint64_t *)(out + 16) = (o && o->res_width) ? o->res_width : 1280;
        *(uint32_t *)(out + 24) = (o && o->res_height) ? o->res_height : 720;
        *(uint16_t *)(out + 28) = 1;
        *(uint16_t *)(out + 30) = 1;
        *(uint32_t *)(out + 32) = (o && o->res_format) ? o->res_format : 28;
        *(uint32_t *)(out + 36) = 1;
    }
    ret_ptr(s, out);
}

// --- ID3D12DescriptorHeap ---
static void heap_get_cpu_start(CPUState *s) {
    COMObj *o = arg_ptr(s, 0);
    uint64_t *out = arg_ptr(s, 1);
    if (out) *out = (o ? o->u64[0] : 0x180000000ULL);
    ret_ptr(s, out);
}
static void heap_get_gpu_start(CPUState *s) {
    COMObj *o = arg_ptr(s, 0);
    uint64_t *out = arg_ptr(s, 1);
    if (out) *out = (o ? o->u64[0] : 0x180000000ULL);
    ret_ptr(s, out);
}

// --- ID3D12Fence ---
static void fence_get_completed(CPUState *s) {
    COMObj *o = arg_ptr(s, 0);
    ret_u64(s, o ? o->u64[0] : 0);
}
static void fence_signal(CPUState *s) {
    COMObj *o = arg_ptr(s, 0);
    if (o) o->u64[0] = arg_u64(s, 1);
    ret_u64(s, 0);
}

// --- ID3D12CommandQueue ---
static void queue_signal(CPUState *s) {
    COMObj *fence = arg_ptr(s, 1);
    uint64_t val = arg_u64(s, 2);
    if (fence) fence->u64[0] = val;
    ret_u64(s, 0);
}
static void queue_get_timestamp_freq(CPUState *s) {
    uint64_t *out = arg_ptr(s, 1);
    if (out) *out = 1000000000ULL;
    ret_u64(s, 0);
}

// --- ID3D12GraphicsCommandList ---
static void cmd_copy_buffer_region(CPUState *s) {
    COMObj *dst = arg_ptr(s, 1);
    uint64_t dst_off = arg_u64(s, 2);
    COMObj *src = arg_ptr(s, 3);
    uint64_t src_off = arg_u64(s, 4);
    uint64_t num_bytes = arg_u64(s, 5);
    static uint32_t cbr_n = 0; (void)cbr_n;
    if (!dst || !src || !num_bytes) return;
    uint8_t *dp = NULL, *sp = NULL;
    if (dst->res_dim == 1 && dst->mtl_obj) dp = [(__bridge id<MTLBuffer>)dst->mtl_obj contents];
    else dp = dst->extra;
    if (src->res_dim == 1 && src->mtl_obj) sp = [(__bridge id<MTLBuffer>)src->mtl_obj contents];
    else sp = src->extra;
    if (dp && sp) {
        uint64_t dsz = dst->buf_size ? dst->buf_size : (16ULL * 1024 * 1024);
        uint64_t ssz = src->buf_size ? src->buf_size : (16ULL * 1024 * 1024);
        if (dst_off + num_bytes <= dsz && src_off + num_bytes <= ssz) {
            memcpy(dp + dst_off, sp + src_off, (size_t)num_bytes);
        }
    }
}

static void cmd_copy_texture_region(CPUState *s) {
    const uint8_t *dst_loc = arg_ptr(s, 1);
    const uint8_t *src_loc = arg_ptr(s, 5);
    if (!dst_loc || !src_loc) return;
    COMObj *dst = (COMObj *)(uintptr_t)ld64((uint64_t)(uintptr_t)dst_loc);
    COMObj *src = (COMObj *)(uintptr_t)ld64((uint64_t)(uintptr_t)src_loc);
    if (!dst || !src || !dst->mtl_obj || dst->res_dim != 3) return;
    // D3D12_TEXTURE_COPY_LOCATION::PlacedFootprint (x64): Offset@16, Format@24, Width@28, Height@32, Depth@36, RowPitch@40
    uint64_t off       = ld64((uint64_t)(uintptr_t)(src_loc + 16));
    uint32_t src_w     = ld32((uint64_t)(uintptr_t)(src_loc + 28));
    uint32_t src_h     = ld32((uint64_t)(uintptr_t)(src_loc + 32));
    uint32_t row_pitch = ld32((uint64_t)(uintptr_t)(src_loc + 40));
    uint32_t dst_x     = arg_u32(s, 2);
    uint32_t dst_y     = arg_u32(s, 3);
    uint32_t w = src_w ? src_w : dst->res_width;
    uint32_t h = src_h ? src_h : dst->res_height;
    if (dst_x + w > dst->res_width) w = dst->res_width - dst_x;
    if (dst_y + h > dst->res_height) h = dst->res_height - dst_y;
    uint32_t bpp = mtl_bpp((MTLPixelFormat)dst->mtl_format);
    if (row_pitch < w * bpp) return;
    uint8_t *sp = NULL;
    if (src->res_dim == 1 && src->mtl_obj) sp = [(__bridge id<MTLBuffer>)src->mtl_obj contents];
    else sp = src->extra;
    if (sp && w > 0 && h > 0 && row_pitch > 0 && off + (uint64_t)row_pitch * h <= (src->buf_size ? src->buf_size : (16ULL * 1024 * 1024))) {
        @autoreleasepool {
            id<MTLTexture> tex = (__bridge id<MTLTexture>)dst->mtl_obj;
            [tex replaceRegion:MTLRegionMake2D(dst_x, dst_y, w, h)
                   mipmapLevel:0
                     withBytes:sp + off
                   bytesPerRow:row_pitch];
        }
    }
}

static void cmd_copy_resource(CPUState *s) {
    COMObj *dst = arg_ptr(s, 1);
    COMObj *src = arg_ptr(s, 2);
    if (!dst || !src) return;
    if (dst->res_dim == 1 && src->res_dim == 1 && dst->mtl_obj && src->mtl_obj) {
        uint64_t n = dst->buf_size < src->buf_size ? dst->buf_size : src->buf_size;
        memcpy([(__bridge id<MTLBuffer>)dst->mtl_obj contents],
               [(__bridge id<MTLBuffer>)src->mtl_obj contents], (size_t)n);
    } else if (dst->res_dim == 3 && src->res_dim == 3 && dst->mtl_obj && src->mtl_obj) {
        @autoreleasepool {
            end_cur_encoder();
            id<MTLCommandBuffer> cb = ensure_cmd_buf();
            id<MTLBlitCommandEncoder> blit = [cb blitCommandEncoder];
            id<MTLTexture> dt = (__bridge id<MTLTexture>)dst->mtl_obj;
            id<MTLTexture> st = (__bridge id<MTLTexture>)src->mtl_obj;
            NSUInteger w = dt.width < st.width ? dt.width : st.width;
            NSUInteger h = dt.height < st.height ? dt.height : st.height;
            [blit copyFromTexture:st sourceSlice:0 sourceLevel:0 sourceOrigin:MTLOriginMake(0,0,0)
                       sourceSize:MTLSizeMake(w, h, 1) toTexture:dt destinationSlice:0 destinationLevel:0
                destinationOrigin:MTLOriginMake(0,0,0)];
            [blit endEncoding];
        }
    }
}

static void cmd_set_pso(CPUState *s) {
    g_cmd.pso = arg_ptr(s, 1);
}

static void cmd_set_topo(CPUState *s) {
    g_cmd.topo = arg_u32(s, 1);
}

static void cmd_set_viewports(CPUState *s) {
    uint32_t n = arg_u32(s, 1);
    const float *vp = arg_ptr(s, 2);
    if (n > 0 && vp) {
        g_cmd.vp_x = vp[0]; g_cmd.vp_y = vp[1];
        g_cmd.vp_w = vp[2]; g_cmd.vp_h = vp[3];
        g_cmd.vp_minz = vp[4]; g_cmd.vp_maxz = vp[5];
        g_cmd.has_vp = 1;
    }
}

static void cmd_set_scissors(CPUState *s) {
    uint32_t n = arg_u32(s, 1);
    const int32_t *rc = arg_ptr(s, 2);
    if (n > 0 && rc) {
        g_cmd.sc_l = rc[0]; g_cmd.sc_t = rc[1];
        g_cmd.sc_r = rc[2]; g_cmd.sc_b = rc[3];
        g_cmd.has_sc = 1;
    }
}

static void cmd_set_vb(CPUState *s) {
    uint32_t num = arg_u32(s, 2);
    const uint8_t *views = arg_ptr(s, 3);
    if (num > 0 && views) {
        uint64_t va = ld64((uint64_t)(uintptr_t)(views + 0));
        uint32_t sz = ld32((uint64_t)(uintptr_t)(views + 8));
        uint32_t stride = ld32((uint64_t)(uintptr_t)(views + 12));
        uint64_t off = 0;
        g_cmd.vb_obj = resolve_buf_va(va, &off);
        g_cmd.vb_off = off;
        g_cmd.vb_size = sz;
        g_cmd.vb_stride = stride;
        if (g_frame_count == 0 && g_draw_count == 0) {
            (void)off;
        }
    }
}

static void cmd_set_ib(CPUState *s) {
    const uint8_t *view = arg_ptr(s, 1);
    if (view) {
        uint64_t va = ld64((uint64_t)(uintptr_t)(view + 0));
        uint32_t sz = ld32((uint64_t)(uintptr_t)(view + 8));
        uint32_t fmt = ld32((uint64_t)(uintptr_t)(view + 12));
        uint64_t off = 0;
        g_cmd.ib_obj = resolve_buf_va(va, &off);
        g_cmd.ib_off = off;
        g_cmd.ib_size = sz;
        g_cmd.ib_fmt = fmt;
    }
}

static void cmd_set_root_table(CPUState *s) {
    uint32_t idx = arg_u32(s, 1);
    uint64_t handle = arg_u64(s, 2);
    if (idx < MAX_ROOT_PARAMS) {
        g_cmd.root_table[idx] = handle;
        g_cmd.root_table_set[idx] = 1;
        // Walk descriptor table starting at handle to capture SRVs/CBVs
        DescSlot *d = find_desc(handle);
        // Map RTBL[4+s] -> SRV t[s]
        if (idx >= 4 && d && d->kind == 1 && d->res && (idx - 4) < MAX_SRV_SLOTS) {
            g_cmd.srv_res[idx - 4] = d->res;
        }
        // Also remember the latest SRV descriptor table base at slot 0 so shaders using t0..t9 resolve properly
        if (idx == 4 && d && d->kind == 1) {
            g_cmd.root_table[0] = handle;
            g_cmd.root_table_set[0] = 1;
        }
    }
}

static void cmd_set_root_cbv(CPUState *s) {
    uint32_t idx = arg_u32(s, 1);
    uint64_t va = arg_u64(s, 2);
    if (idx < MAX_ROOT_PARAMS) {
        uint64_t off = 0;
        COMObj *buf = resolve_buf_va(va, &off);
        g_cmd.root_cbv_addr[idx] = va;
        g_cmd.root_cbv_off[idx] = (uint32_t)off;
        g_cmd.root_cbv_obj[idx] = buf;
    }
}

static void cmd_set_root_consts(CPUState *s) {
    uint32_t idx = arg_u32(s, 1);
    uint32_t num = arg_u32(s, 2);
    const uint32_t *src = arg_ptr(s, 3);
    uint32_t dst_off = arg_u32(s, 4);
    (void)idx;
    if (src && dst_off + num <= MAX_INLINE_CONSTS) {
        memcpy(&g_cmd.root_consts[dst_off], src, num * 4);
    }
}

static void cmd_set_rtv(CPUState *s) {
    uint32_t n = arg_u32(s, 1);
    const uint64_t *rtvs = arg_ptr(s, 2);
    if (n > 0 && rtvs) {
        uint64_t h = rtvs[0];
        DescSlot *d = find_desc(h);
        if (d && d->res) {
            if (g_cmd.rt_obj != d->res) {
                end_cur_encoder();
                g_cmd.rt_obj = d->res;
            }
            if (g_clear_count < 3 && g_draw_count == 0) {
                fprintf(stderr, "[D3D12-TRACE] OMSetRenderTargets n=%u h=0x%llx res=%p is_bb=%u %ux%u fmt=%u\n",
                        n, (unsigned long long)h, d->res, d->res->is_backbuf,
                        d->res->res_width, d->res->res_height, d->res->res_format);
            }
        }
    }
}

static id<MTLTexture> resolve_rt_texture(COMObj *rt) {
    ensure_helpers();
    if (!rt) return g_backbuf_tex;
    if (rt->is_backbuf) return g_backbuf_tex;
    if (rt->mtl_obj && rt->res_dim == 3) return (__bridge id<MTLTexture>)rt->mtl_obj;
    return g_backbuf_tex;
}

static void cmd_clear_rtv(CPUState *s) {
    uint64_t h = arg_u64(s, 1);
    const float *rgba = arg_ptr(s, 2);
    g_clear_count++;
    @autoreleasepool {
        DescSlot *d = find_desc(h);
        COMObj *rt = d ? d->res : g_cmd.rt_obj;
        id<MTLTexture> tex = resolve_rt_texture(rt);
        MTLClearColor cc = rgba ? MTLClearColorMake(rgba[0], rgba[1], rgba[2], rgba[3])
                                : MTLClearColorMake(0.0, 0.0, 0.0, 1.0);
        begin_render_pass(tex, MTLLoadActionClear, cc);
        end_cur_encoder();
    }
}

static void fill_tlab_buffer(id<MTLRenderCommandEncoder> enc, int shader_idx, int is_vertex) {
    if (shader_idx < 0 || shader_idx >= AW_SHADER_COUNT) return;
    const AWShaderTLAB *tl = &g_aw_tlab[shader_idx];
    if (tl->count == 0 || tl->byte_size == 0) return;

    uint8_t ab[512];
    memset(ab, 0, sizeof(ab));
    size_t ab_sz = tl->byte_size <= sizeof(ab) ? tl->byte_size : sizeof(ab);

    for (int i = 0; i < tl->count; i++) {
        const AWTLABEntry *e = &tl->entries[i];
        if (e->offset + sizeof(IRDescriptorTableEntry) > sizeof(ab)) continue;
        IRDescriptorTableEntry *dst = (IRDescriptorTableEntry *)(ab + e->offset);

        if (e->type == AW_BIND_CBV) {
            // Try root CBV at slot, then root_cbv_obj[0..3], then dummy
            COMObj *buf_obj = NULL;
            uint64_t off = 0;
            if (e->slot < MAX_ROOT_PARAMS && g_cmd.root_cbv_obj[e->slot]) {
                buf_obj = g_cmd.root_cbv_obj[e->slot];
                off = g_cmd.root_cbv_off[e->slot];
            } else if (e->slot == 2 && g_cmd.root_cbv_obj[0]) {
                buf_obj = g_cmd.root_cbv_obj[0];
                off = g_cmd.root_cbv_off[0];
            } else if (e->slot == 3 && g_cmd.root_cbv_obj[1]) {
                buf_obj = g_cmd.root_cbv_obj[1];
                off = g_cmd.root_cbv_off[1];
            }
            if (buf_obj && buf_obj->mtl_obj) {
                id<MTLBuffer> mb = (__bridge id<MTLBuffer>)buf_obj->mtl_obj;
                dst->gpu_va = [mb gpuAddress] + off;
                [enc useResource:mb usage:MTLResourceUsageRead stages:is_vertex ? MTLRenderStageVertex : MTLRenderStageFragment];
            } else {
                dst->gpu_va = [g_dummy_cbv gpuAddress];
                [enc useResource:g_dummy_cbv usage:MTLResourceUsageRead stages:is_vertex ? MTLRenderStageVertex : MTLRenderStageFragment];
            }
        } else if (e->type == AW_BIND_SRV) {
            COMObj *srv_obj = NULL;
            id<MTLTexture> tex = g_dummy_tex;
            if (e->slot < MAX_SRV_SLOTS && g_cmd.srv_res[e->slot] && g_cmd.srv_res[e->slot]->mtl_obj && g_cmd.srv_res[e->slot]->res_dim == 3) {
                srv_obj = g_cmd.srv_res[e->slot];
                tex = (__bridge id<MTLTexture>)srv_obj->mtl_obj;
            } else if (g_cmd.root_table_set[0]) {
                DescSlot *d = find_desc(g_cmd.root_table[0] + (uint64_t)e->slot * 32);
                if (d && d->res && d->res->mtl_obj && d->res->res_dim == 3) {
                    srv_obj = d->res;
                    tex = (__bridge id<MTLTexture>)srv_obj->mtl_obj;
                }
            }
            if (srv_obj && tex && tex != g_dummy_tex) {
                if (!srv_obj->mtl_array_view) {
                    id<MTLTexture> av = [tex newTextureViewWithPixelFormat:tex.pixelFormat
                                                               textureType:MTLTextureType2DArray
                                                                    levels:NSMakeRange(0, 1)
                                                                    slices:NSMakeRange(0, 1)];
                    if (av) srv_obj->mtl_array_view = (__bridge_retained CFTypeRef)av;
                }
                if (srv_obj->mtl_array_view) {
                    tex = (__bridge id<MTLTexture>)srv_obj->mtl_array_view;
                }
            }
            dst->gpu_va = 0;
            dst->tex_view_id = tex.gpuResourceID._impl;
            dst->metadata = 0;
            [enc useResource:tex usage:MTLResourceUsageRead stages:is_vertex ? MTLRenderStageVertex : MTLRenderStageFragment];
        } else if (e->type == AW_BIND_SAMPLER) {
            id<MTLSamplerState> smp = g_samplers[e->slot == 1 ? 1 : 0];
            dst->gpu_va = smp.gpuResourceID._impl;
            dst->tex_view_id = smp.gpuResourceID._impl;
            dst->metadata = 0;
        }
    }

    if (is_vertex) {
        [enc setVertexBytes:ab length:ab_sz atIndex:2];
    } else {
        [enc setFragmentBytes:ab length:ab_sz atIndex:2];
    }
}

static void encode_draw_common(uint32_t count, uint32_t inst_count, uint32_t start, int32_t base_v, uint32_t base_inst, int indexed) {
    g_draw_count++;
    if (!g_mtl_device || !g_mtl_queue || !g_cmd.pso || count == 0) return;

    @autoreleasepool {
        ensure_helpers();
        id<MTLTexture> rt_tex = resolve_rt_texture(g_cmd.rt_obj);
        if (!rt_tex) return;

        if (!g_cur_enc || g_cur_rt_tex != rt_tex) {
            begin_render_pass(rt_tex, MTLLoadActionLoad, MTLClearColorMake(0, 0, 0, 1));
        }
        id<MTLRenderCommandEncoder> enc = g_cur_enc;
        if (!enc) return;

        id<MTLRenderPipelineState> rps = get_or_compile_pso(g_cmd.pso, rt_tex.pixelFormat);
        if (!rps) return;
        [enc setRenderPipelineState:rps];

        if (g_cmd.has_vp && g_cmd.vp_w > 0 && g_cmd.vp_h > 0) {
            MTLViewport vp = { g_cmd.vp_x, g_cmd.vp_y, g_cmd.vp_w, g_cmd.vp_h, g_cmd.vp_minz, g_cmd.vp_maxz };
            [enc setViewport:vp];
        } else {
            MTLViewport vp = { 0, 0, (double)rt_tex.width, (double)rt_tex.height, 0.0, 1.0 };
            [enc setViewport:vp];
        }

        if (g_cmd.has_sc && g_cmd.sc_r > g_cmd.sc_l && g_cmd.sc_b > g_cmd.sc_t) {
            NSUInteger x = (NSUInteger)(g_cmd.sc_l < 0 ? 0 : g_cmd.sc_l);
            NSUInteger y = (NSUInteger)(g_cmd.sc_t < 0 ? 0 : g_cmd.sc_t);
            NSUInteger w = (NSUInteger)(g_cmd.sc_r - (int)x);
            NSUInteger h = (NSUInteger)(g_cmd.sc_b - (int)y);
            if (x < rt_tex.width && y < rt_tex.height) {
                if (x + w > rt_tex.width) w = rt_tex.width - x;
                if (y + h > rt_tex.height) h = rt_tex.height - y;
                if (w > 0 && h > 0) {
                    MTLScissorRect sr = { x, y, w, h };
                    [enc setScissorRect:sr];
                }
            }
        }

        // Bind vertex buffer
        if (g_cmd.vb_obj && g_cmd.vb_obj->mtl_obj) {
            id<MTLBuffer> vb = (__bridge id<MTLBuffer>)g_cmd.vb_obj->mtl_obj;
            NSUInteger voff = (g_cmd.vb_off < vb.length) ? (NSUInteger)g_cmd.vb_off : 0;
            [enc setVertexBuffer:vb offset:voff atIndex:0];
        } else {
            [enc setVertexBuffer:g_dummy_cbv offset:0 atIndex:0];
        }

        // Bind top-level argument buffers (index 2 for VS and FS)
        fill_tlab_buffer(enc, g_cmd.pso->vs_idx, 1);
        fill_tlab_buffer(enc, g_cmd.pso->ps_idx, 0);

        // Bind DrawArguments (index 4) & uniforms (index 5) for VS
        IRDrawArguments da = { count, inst_count ? inst_count : 1, start, base_v, base_inst };
        [enc setVertexBytes:&da length:sizeof(da) atIndex:4];
        uint32_t uniforms[4] = { indexed ? (g_cmd.ib_fmt == 42 ? 1u : 0u) : 0u, 0, 0, 0 };
        [enc setVertexBytes:uniforms length:sizeof(uniforms) atIndex:5];

        MTLPrimitiveType ptype = MTLPrimitiveTypeTriangle;
        if (g_cmd.topo == 2) ptype = MTLPrimitiveTypeLine;
        else if (g_cmd.topo == 3) ptype = MTLPrimitiveTypeLineStrip;
        else if (g_cmd.topo == 5) ptype = MTLPrimitiveTypeTriangleStrip;
        else if (g_cmd.topo == 1) ptype = MTLPrimitiveTypePoint;

        if (indexed && g_cmd.ib_obj && g_cmd.ib_obj->mtl_obj) {
            id<MTLBuffer> ib = (__bridge id<MTLBuffer>)g_cmd.ib_obj->mtl_obj;
            MTLIndexType it = (g_cmd.ib_fmt == 42) ? MTLIndexTypeUInt32 : MTLIndexTypeUInt16;
            NSUInteger isz = (it == MTLIndexTypeUInt32) ? 4 : 2;
            [enc drawIndexedPrimitives:ptype
                            indexCount:count
                             indexType:it
                           indexBuffer:ib
                     indexBufferOffset:(NSUInteger)start * isz
                         instanceCount:inst_count ? inst_count : 1
                            baseVertex:base_v
                          baseInstance:base_inst];
        } else {
            [enc drawPrimitives:ptype
                    vertexStart:start
                    vertexCount:count
                  instanceCount:inst_count ? inst_count : 1
                   baseInstance:base_inst];
        }
    }

    if (g_draw_count <= 5 || (g_draw_count % 300) == 0) {
        fprintf(stderr, "[D3D12->METAL] Draw #%u (%s count=%u frames=%u psos=%d/%d)\n",
                g_draw_count, indexed ? "IDX" : "NONIDX", count, g_frame_count, g_pso_compiled, g_pso_requested);
    }
}

static void cmd_draw_instanced(CPUState *s) {
    encode_draw_common(arg_u32(s, 1), arg_u32(s, 2), arg_u32(s, 3), 0, arg_u32(s, 4), 0);
}
static void cmd_draw_indexed_instanced(CPUState *s) {
    encode_draw_common(arg_u32(s, 1), arg_u32(s, 2), arg_u32(s, 3), (int32_t)arg_u32(s, 4), arg_u32(s, 5), 1);
}

static void cmd_close(CPUState *s) {
    end_cur_encoder();
    if (g_cur_cb) {
        [g_cur_cb commit];
        g_cur_cb = nil;
    }
    ret_u64(s, 0);
}
static void cmd_reset(CPUState *s) {
    ret_u64(s, 0);
}
static void cmd_exec(CPUState *s) {
    (void)s;
    end_cur_encoder();
    if (g_cur_cb) {
        [g_cur_cb commit];
        g_cur_cb = nil;
    }
}

// --- IDXGISwapChain3 ---
static void sc_present(CPUState *s) {
    (void)s;
    g_frame_count++;
    @autoreleasepool {
        end_cur_encoder();
        ensure_helpers();
        CAMetalLayer *layer = (__bridge CAMetalLayer *)aw_get_metal_layer();
        if (layer && g_mtl_device && g_mtl_queue) {
            layer.device = g_mtl_device;
            id<CAMetalDrawable> drawable = [layer nextDrawable];
            if (drawable) {
                id<MTLCommandBuffer> cb = ensure_cmd_buf();
                if (g_backbuf_tex && drawable.texture) {
                    static id<MTLRenderPipelineState> s_present_pso = nil;
                    if (!s_present_pso) {
                        NSError *err = nil;
                        NSString *src =
                            @"#include <metal_stdlib>\n"
                             "using namespace metal;\n"
                             "struct VOut { float4 pos [[position]]; float2 uv; };\n"
                             "vertex VOut vs_present(uint vid [[vertex_id]]) {\n"
                             "  float2 p = float2((vid << 1) & 2, vid & 2);\n"
                             "  VOut o;\n"
                             "  o.pos = float4(p * 2.0 - 1.0, 0.0, 1.0);\n"
                             "  o.uv  = float2(p.x, 1.0 - p.y);\n"
                             "  return o;\n"
                             "}\n"
                             "fragment float4 fs_present(VOut in [[stage_in]], texture2d<float> tex [[texture(0)]]) {\n"
                             "  constexpr sampler s(filter::linear, address::clamp_to_edge);\n"
                             "  return tex.sample(s, in.uv);\n"
                             "}\n";
                        id<MTLLibrary> lib = [g_mtl_device newLibraryWithSource:src options:nil error:&err];
                        if (lib) {
                            MTLRenderPipelineDescriptor *rpd = [[MTLRenderPipelineDescriptor alloc] init];
                            rpd.vertexFunction = [lib newFunctionWithName:@"vs_present"];
                            rpd.fragmentFunction = [lib newFunctionWithName:@"fs_present"];
                            rpd.colorAttachments[0].pixelFormat = drawable.texture.pixelFormat;
                            s_present_pso = [g_mtl_device newRenderPipelineStateWithDescriptor:rpd error:&err];
                        }
                    }
                    if (s_present_pso) {
                        MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
                        rpd.colorAttachments[0].texture = drawable.texture;
                        rpd.colorAttachments[0].loadAction = MTLLoadActionClear;
                        rpd.colorAttachments[0].clearColor = MTLClearColorMake(0.0, 0.0, 0.0, 1.0);
                        rpd.colorAttachments[0].storeAction = MTLStoreActionStore;
                        id<MTLRenderCommandEncoder> penc = [cb renderCommandEncoderWithDescriptor:rpd];
                        [penc setRenderPipelineState:s_present_pso];
                        [penc setFragmentTexture:g_backbuf_tex atIndex:0];
                        [penc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
                        [penc endEncoding];
                    }
                }
                [cb presentDrawable:drawable];
                [cb commit];
                g_cur_cb = nil;
            }
        }
    }
    if (g_frame_count == 1 || (g_frame_count % 60) == 0) {
        fprintf(stderr, "[D3D12->METAL] Present() frame=%u draws=%u clears=%u psos=%d/%d tex=%u buf=%u\n",
                g_frame_count, g_draw_count, g_clear_count, g_pso_compiled, g_pso_requested, g_tex_count, g_buf_count);
    }
    ret_u64(s, 0);
}
static void sc_get_buffer(CPUState *s) {
    uint64_t *pp = arg_ptr(s, 3);
    if (pp) {
        COMObj *bb = make_com_obj("ID3D12Resource", 32);
        bb->res_dim = 3;
        bb->res_width = 1280;
        bb->res_height = 720;
        bb->res_format = 87; // BGRA8Unorm
        bb->mtl_format = (uint32_t)MTLPixelFormatBGRA8Unorm;
        bb->is_backbuf = 1;
        *pp = (uint64_t)(uintptr_t)bb;
    }
    ret_u64(s, 0);
}
static void sc_get_current_idx(CPUState *s) {
    (void)s;
    ret_u64(s, g_frame_count % 2);
}

// --- ID3D12Device ---
static void dev_create_cmd_queue(CPUState *s) {
    uint64_t *pp = arg_ptr(s, 3);
    if (pp) *pp = (uint64_t)(uintptr_t)make_com_obj("ID3D12CommandQueue", 24);
    ret_u64(s, 0);
}
static void dev_create_cmd_alloc(CPUState *s) {
    uint64_t *pp = arg_ptr(s, 3);
    if (pp) *pp = (uint64_t)(uintptr_t)make_com_obj("ID3D12CommandAllocator", 16);
    ret_u64(s, 0);
}
static void dev_create_gpso(CPUState *s) {
    const uint8_t *desc = arg_ptr(s, 1);
    uint64_t *pp = arg_ptr(s, 3);
    COMObj *pso = make_com_obj("ID3D12PipelineState", 16);
    pso->vs_idx = -1;
    pso->ps_idx = -1;
    g_pso_requested++;
    if (desc && g_mtl_device) {
        uint64_t vs_ptr = ld64((uint64_t)(uintptr_t)(desc + 8));
        uint64_t vs_sz  = ld64((uint64_t)(uintptr_t)(desc + 16));
        uint64_t ps_ptr = ld64((uint64_t)(uintptr_t)(desc + 24));
        uint64_t ps_sz  = ld64((uint64_t)(uintptr_t)(desc + 32));
        // BlendState.RenderTarget[0] starts at offset 128 on x64
        pso->blend_enable = ld32((uint64_t)(uintptr_t)(desc + 128));
        pso->src_blend    = ld32((uint64_t)(uintptr_t)(desc + 136));
        pso->dst_blend    = ld32((uint64_t)(uintptr_t)(desc + 140));
        pso->blend_op     = ld32((uint64_t)(uintptr_t)(desc + 144));
        pso->src_blend_a  = ld32((uint64_t)(uintptr_t)(desc + 148));
        pso->dst_blend_a  = ld32((uint64_t)(uintptr_t)(desc + 152));
        pso->blend_op_a   = ld32((uint64_t)(uintptr_t)(desc + 156));
        pso->write_mask   = *(desc + 164);

        int vi = find_shader_idx_by_ptr(vs_ptr, vs_sz);
        int pi = find_shader_idx_by_ptr(ps_ptr, ps_sz);
        pso->vs_idx = vi;
        pso->ps_idx = pi;
        @autoreleasepool {
            id<MTLRenderPipelineState> rps = get_or_compile_pso(pso, MTLPixelFormatBGRA8Unorm);
            if (rps) g_pso_compiled++;
        }
    }
    if (g_pso_requested == 1 || g_pso_requested == 45) {
        fprintf(stderr, "[D3D12->METAL] PSO progress: compiled=%d requested=%d tex=%u buf=%u\n",
                g_pso_compiled, g_pso_requested, g_tex_count, g_buf_count);
    }
    if (pp) *pp = (uint64_t)(uintptr_t)pso;
    ret_u64(s, 0);
}
static void dev_create_cmd_list(CPUState *s) {
    uint64_t *pp = arg_ptr(s, 6);
    if (pp) *pp = (uint64_t)(uintptr_t)make_com_obj("ID3D12GraphicsCommandList", 64);
    ret_u64(s, 0);
}
static void dev_create_desc_heap(CPUState *s) {
    uint64_t *pp = arg_ptr(s, 3);
    if (pp) {
        COMObj *h = make_com_obj("ID3D12DescriptorHeap", 16);
        static uint64_t g_heap_addr = 0x180000000ULL;
        h->u64[0] = g_heap_addr;
        g_heap_addr += 0x100000ULL;
        *pp = (uint64_t)(uintptr_t)h;
    }
    ret_u64(s, 0);
}
static void dev_get_desc_inc(CPUState *s) { (void)s; ret_u64(s, 32); }
static void dev_create_root_sig(CPUState *s) {
    uint64_t *pp = arg_ptr(s, 5);
    if (pp) *pp = (uint64_t)(uintptr_t)make_com_obj("ID3D12RootSignature", 16);
    ret_u64(s, 0);
}
static void dev_create_cbv(CPUState *s) {
    const uint8_t *desc = arg_ptr(s, 1);
    uint64_t dst = arg_u64(s, 2);
    if (desc) {
        uint64_t va = ld64((uint64_t)(uintptr_t)(desc + 0));
        uint32_t sz = ld32((uint64_t)(uintptr_t)(desc + 8));
        uint64_t off = 0;
        COMObj *buf = resolve_buf_va(va, &off);
        record_desc_full(dst, buf, 3, va, off, sz);
    }
    ret_u64(s, 0);
}
static void dev_create_srv(CPUState *s) {
    COMObj *res = arg_ptr(s, 1);
    uint64_t dst = arg_u64(s, 3);
    record_desc_full(dst, res, 1, 0, 0, 0);
    ret_u64(s, 0);
}
static void dev_create_rtv(CPUState *s) {
    COMObj *res = arg_ptr(s, 1);
    uint64_t dst = arg_u64(s, 3);
    record_desc_full(dst, res, 2, 0, 0, 0);
    ret_u64(s, 0);
}
static void dev_create_committed_res(CPUState *s) {
    const uint8_t *desc = arg_ptr(s, 3);
    uint64_t *pp = arg_ptr(s, 7);
    COMObj *res = make_com_obj("ID3D12Resource", 32);
    if (desc && g_mtl_device) {
        uint32_t dim = ld32((uint64_t)(uintptr_t)(desc + 0));
        uint64_t width = ld64((uint64_t)(uintptr_t)(desc + 16));
        uint32_t height = ld32((uint64_t)(uintptr_t)(desc + 24));
        uint32_t fmt = ld32((uint64_t)(uintptr_t)(desc + 32));
        MTLPixelFormat mfmt = dxgi_to_mtl_format(fmt);
        res->res_dim = dim;
        res->res_width = (uint32_t)(width > 16384 ? 16384 : width);
        res->res_height = height ? height : 1;
        res->res_format = fmt;
        res->mtl_format = (uint32_t)mfmt;
        @autoreleasepool {
            if (dim == 1 && width > 0 && width <= 64 * 1024 * 1024) {
                res->buf_size = width;
                id<MTLBuffer> buf = [g_mtl_device newBufferWithLength:(NSUInteger)width
                                                              options:MTLResourceStorageModeShared];
                if (buf) res->mtl_obj = (__bridge_retained CFTypeRef)buf;
                register_buf(res);
                g_buf_count++;
            } else if (dim == 3 && width > 0 && height > 0 && width <= 8192 && height <= 8192) {
                MTLTextureDescriptor *td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:mfmt
                                                                                              width:(NSUInteger)width
                                                                                             height:(NSUInteger)height
                                                                                          mipmapped:NO];
                td.usage = MTLTextureUsageShaderRead | MTLTextureUsageRenderTarget;
                id<MTLTexture> tex = [g_mtl_device newTextureWithDescriptor:td];
                if (tex) res->mtl_obj = (__bridge_retained CFTypeRef)tex;
                g_tex_count++;
            }
        }
    }
    if (pp) *pp = (uint64_t)(uintptr_t)res;
    ret_u64(s, 0);
}
static void dev_create_fence(CPUState *s) {
    uint64_t *pp = arg_ptr(s, 4);
    if (pp) {
        COMObj *f = make_com_obj("ID3D12Fence", 16);
        f->u64[0] = arg_u64(s, 1);
        *pp = (uint64_t)(uintptr_t)f;
    }
    ret_u64(s, 0);
}
static void dev_get_copyable_footprints(CPUState *s) {
    const uint8_t *desc = arg_ptr(s, 1);
    uint8_t *layouts = arg_ptr(s, 5);
    uint32_t *num_rows = arg_ptr(s, 6);
    uint64_t *row_sizes = arg_ptr(s, 7);
    uint64_t *total_bytes = arg_ptr(s, 8);
    uint64_t w = desc ? ld64((uint64_t)(uintptr_t)(desc + 16)) : 1;
    uint32_t h = desc ? ld32((uint64_t)(uintptr_t)(desc + 24)) : 1;
    uint32_t fmt = desc ? ld32((uint64_t)(uintptr_t)(desc + 32)) : 28;
    uint32_t bpp = mtl_bpp(dxgi_to_mtl_format(fmt));
    if (w == 0) w = 1;
    if (h == 0) h = 1;
    uint32_t pitch = (uint32_t)((w * bpp + 255) & ~255ULL);
    if (layouts) {
        *(uint64_t *)(layouts + 0) = 0;
        *(uint32_t *)(layouts + 8) = fmt;
        *(uint32_t *)(layouts + 12) = (uint32_t)w;
        *(uint32_t *)(layouts + 16) = h;
        *(uint32_t *)(layouts + 20) = 1;
        *(uint32_t *)(layouts + 24) = pitch;
    }
    if (num_rows) *num_rows = h;
    if (row_sizes) *row_sizes = w * bpp;
    if (total_bytes) *total_bytes = (uint64_t)pitch * h;
}

// --- IDXGIFactory4 ---
static void fac_create_swapchain(CPUState *s) {
    uint64_t *pp = arg_ptr(s, 3);
    fprintf(stderr, "[DXGI->METAL] CreateSwapChain()\n");
    if (pp) *pp = (uint64_t)(uintptr_t)make_com_obj("IDXGISwapChain3", 48);
    ret_u64(s, 0);
}
static void fac_create_swapchain_hwnd(CPUState *s) {
    uint64_t *pp = arg_ptr(s, 6);
    fprintf(stderr, "[DXGI->METAL] CreateSwapChainForHwnd()\n");
    if (pp) *pp = (uint64_t)(uintptr_t)make_com_obj("IDXGISwapChain3", 48);
    ret_u64(s, 0);
}
static void fac_enum_adapters1(CPUState *s) {
    uint32_t idx = arg_u32(s, 1);
    uint64_t *pp = arg_ptr(s, 2);
    if (idx > 0) { ret_u64(s, 0x887A0002ULL); return; }
    if (pp) *pp = (uint64_t)(uintptr_t)make_com_obj("IDXGIAdapter1", 24);
    ret_u64(s, 0);
}
static void fac_enum_by_luid(CPUState *s) {
    uint64_t *pp = arg_ptr(s, 3);
    if (pp) *pp = (uint64_t)(uintptr_t)make_com_obj("IDXGIAdapter1", 24);
    ret_u64(s, 0);
}

static COMObj *make_com_obj(const char *label, int nslots) {
    COMObj *o = calloc(1, sizeof(COMObj));
    o->vtbl = calloc((size_t)nslots, sizeof(uint64_t));
    o->ref_count = 1;
    o->label = label;
    o->vtbl[0] = rt_alloc_thunk("IUnknown::QueryInterface", com_qi);
    o->vtbl[1] = rt_alloc_thunk("IUnknown::AddRef", com_addref);
    o->vtbl[2] = rt_alloc_thunk("IUnknown::Release", com_release);
    for (int i = 3; i < nslots; i++) {
        char buf[128];
        snprintf(buf, sizeof(buf), "%s::slot_%d", label, i);
        o->vtbl[i] = rt_alloc_thunk(buf, com_stub_ok);
    }
    if (strcmp(label, "ID3D12Device") == 0) {
        o->vtbl[8]  = rt_alloc_thunk("ID3D12Device::CreateCommandQueue", dev_create_cmd_queue);
        o->vtbl[9]  = rt_alloc_thunk("ID3D12Device::CreateCommandAllocator", dev_create_cmd_alloc);
        o->vtbl[10] = rt_alloc_thunk("ID3D12Device::CreateGraphicsPipelineState", dev_create_gpso);
        o->vtbl[11] = rt_alloc_thunk("ID3D12Device::CreateComputePipelineState", dev_create_gpso);
        o->vtbl[12] = rt_alloc_thunk("ID3D12Device::CreateCommandList", dev_create_cmd_list);
        o->vtbl[14] = rt_alloc_thunk("ID3D12Device::CreateDescriptorHeap", dev_create_desc_heap);
        o->vtbl[15] = rt_alloc_thunk("ID3D12Device::GetDescriptorHandleIncrementSize", dev_get_desc_inc);
        o->vtbl[16] = rt_alloc_thunk("ID3D12Device::CreateRootSignature", dev_create_root_sig);
        o->vtbl[17] = rt_alloc_thunk("ID3D12Device::CreateConstantBufferView", dev_create_cbv);
        o->vtbl[18] = rt_alloc_thunk("ID3D12Device::CreateShaderResourceView", dev_create_srv);
        o->vtbl[20] = rt_alloc_thunk("ID3D12Device::CreateRenderTargetView", dev_create_rtv);
        o->vtbl[27] = rt_alloc_thunk("ID3D12Device::CreateCommittedResource", dev_create_committed_res);
        o->vtbl[36] = rt_alloc_thunk("ID3D12Device::CreateFence", dev_create_fence);
        o->vtbl[38] = rt_alloc_thunk("ID3D12Device::GetCopyableFootprints", dev_get_copyable_footprints);
        o->vtbl[43] = rt_alloc_thunk("ID3D12Device::GetAdapterLuid", com_stub_ok);
    } else if (strcmp(label, "ID3D12DescriptorHeap") == 0) {
        o->vtbl[9]  = rt_alloc_thunk("ID3D12DescriptorHeap::GetCPUStart", heap_get_cpu_start);
        o->vtbl[10] = rt_alloc_thunk("ID3D12DescriptorHeap::GetGPUStart", heap_get_gpu_start);
    } else if (strcmp(label, "ID3D12Resource") == 0) {
        o->vtbl[8]  = rt_alloc_thunk("ID3D12Resource::Map", res_map);
        o->vtbl[9]  = rt_alloc_thunk("ID3D12Resource::Unmap", com_stub_ok);
        o->vtbl[10] = rt_alloc_thunk("ID3D12Resource::GetDesc", res_get_desc);
        o->vtbl[11] = rt_alloc_thunk("ID3D12Resource::GetGPUVirtualAddress", res_get_gpu_va);
    } else if (strcmp(label, "ID3D12Fence") == 0) {
        o->vtbl[8]  = rt_alloc_thunk("ID3D12Fence::GetCompletedValue", fence_get_completed);
        o->vtbl[10] = rt_alloc_thunk("ID3D12Fence::Signal", fence_signal);
    } else if (strcmp(label, "ID3D12CommandQueue") == 0) {
        o->vtbl[10] = rt_alloc_thunk("ID3D12CommandQueue::ExecuteCommandLists", cmd_exec);
        o->vtbl[14] = rt_alloc_thunk("ID3D12CommandQueue::Signal", queue_signal);
        o->vtbl[16] = rt_alloc_thunk("ID3D12CommandQueue::GetTimestampFrequency", queue_get_timestamp_freq);
    } else if (strcmp(label, "ID3D12GraphicsCommandList") == 0) {
        o->vtbl[9]  = rt_alloc_thunk("ID3D12GraphicsCommandList::Close", cmd_close);
        o->vtbl[10] = rt_alloc_thunk("ID3D12GraphicsCommandList::Reset", cmd_reset);
        o->vtbl[12] = rt_alloc_thunk("ID3D12GraphicsCommandList::DrawInstanced", cmd_draw_instanced);
        o->vtbl[13] = rt_alloc_thunk("ID3D12GraphicsCommandList::DrawIndexedInstanced", cmd_draw_indexed_instanced);
        o->vtbl[15] = rt_alloc_thunk("ID3D12GraphicsCommandList::CopyBufferRegion", cmd_copy_buffer_region);
        o->vtbl[16] = rt_alloc_thunk("ID3D12GraphicsCommandList::CopyTextureRegion", cmd_copy_texture_region);
        o->vtbl[17] = rt_alloc_thunk("ID3D12GraphicsCommandList::CopyResource", cmd_copy_resource);
        o->vtbl[20] = rt_alloc_thunk("ID3D12GraphicsCommandList::IASetPrimitiveTopology", cmd_set_topo);
        o->vtbl[21] = rt_alloc_thunk("ID3D12GraphicsCommandList::RSSetViewports", cmd_set_viewports);
        o->vtbl[22] = rt_alloc_thunk("ID3D12GraphicsCommandList::RSSetScissorRects", cmd_set_scissors);
        o->vtbl[25] = rt_alloc_thunk("ID3D12GraphicsCommandList::SetPipelineState", cmd_set_pso);
        o->vtbl[32] = rt_alloc_thunk("ID3D12GraphicsCommandList::SetGraphicsRootDescriptorTable", cmd_set_root_table);
        o->vtbl[36] = rt_alloc_thunk("ID3D12GraphicsCommandList::SetGraphicsRoot32BitConstants", cmd_set_root_consts);
        o->vtbl[38] = rt_alloc_thunk("ID3D12GraphicsCommandList::SetGraphicsRootConstantBufferView", cmd_set_root_cbv);
        o->vtbl[43] = rt_alloc_thunk("ID3D12GraphicsCommandList::IASetIndexBuffer", cmd_set_ib);
        o->vtbl[44] = rt_alloc_thunk("ID3D12GraphicsCommandList::IASetVertexBuffers", cmd_set_vb);
        o->vtbl[46] = rt_alloc_thunk("ID3D12GraphicsCommandList::OMSetRenderTargets", cmd_set_rtv);
        o->vtbl[48] = rt_alloc_thunk("ID3D12GraphicsCommandList::ClearRenderTargetView", cmd_clear_rtv);
    } else if (strcmp(label, "IDXGIFactory4") == 0) {
        o->vtbl[10] = rt_alloc_thunk("IDXGIFactory::CreateSwapChain", fac_create_swapchain);
        o->vtbl[12] = rt_alloc_thunk("IDXGIFactory1::EnumAdapters1", fac_enum_adapters1);
        o->vtbl[15] = rt_alloc_thunk("IDXGIFactory2::CreateSwapChainForHwnd", fac_create_swapchain_hwnd);
        o->vtbl[26] = rt_alloc_thunk("IDXGIFactory4::EnumAdapterByLuid", fac_enum_by_luid);
    } else if (strcmp(label, "IDXGISwapChain3") == 0) {
        o->vtbl[8]  = rt_alloc_thunk("IDXGISwapChain::Present", sc_present);
        o->vtbl[9]  = rt_alloc_thunk("IDXGISwapChain::GetBuffer", sc_get_buffer);
        o->vtbl[36] = rt_alloc_thunk("IDXGISwapChain3::GetCurrentBackBufferIndex", sc_get_current_idx);
    }
    return o;
}

static void d3d12_CreateDevice(CPUState *s) {
    uint64_t *ppDev = arg_ptr(s, 3);
    @autoreleasepool {
        if (!g_mtl_device) {
            g_mtl_device = MTLCreateSystemDefaultDevice();
            g_mtl_queue = [g_mtl_device newCommandQueue];
            fprintf(stderr, "[D3D12->METAL] Initialized Metal device: %s\n",
                    g_mtl_device ? [[g_mtl_device name] UTF8String] : "NONE");
            load_all_metallibs(g_mtl_device);
            ensure_helpers();
        }
    }
    if (ppDev) *ppDev = (uint64_t)(uintptr_t)make_com_obj("ID3D12Device", 64);
    ret_u64(s, 0);
}

static void d3d12_SerializeRootSignature(CPUState *s) {
    uint64_t *ppBlob = arg_ptr(s, 2);
    if (ppBlob) *ppBlob = (uint64_t)(uintptr_t)make_com_obj("ID3DBlob", 8);
    ret_u64(s, 0);
}

static void dxgi_CreateDXGIFactory1(CPUState *s) {
    uint64_t *ppFactory = arg_ptr(s, 1);
    fprintf(stderr, "[DXGI->METAL] CreateDXGIFactory1()\n");
    if (ppFactory) *ppFactory = (uint64_t)(uintptr_t)make_com_obj("IDXGIFactory4", 32);
    ret_u64(s, 0);
}

WinThunk d3d12_lookup(const char *name, int is_ord, uint16_t ord) {
    if ((is_ord && ord == 101) || strcmp(name, "D3D12CreateDevice") == 0) return d3d12_CreateDevice;
    if (strcmp(name, "D3D12SerializeRootSignature") == 0) return d3d12_SerializeRootSignature;
    return com_stub_ok;
}

WinThunk dxgi_lookup(const char *name) {
    if (strcmp(name, "CreateDXGIFactory1") == 0) return dxgi_CreateDXGIFactory1;
    return com_stub_ok;
}
