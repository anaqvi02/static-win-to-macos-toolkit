---
name: static-win-to-macos
description: Statically translate Windows PE32+ x86-64 apps and games into standalone native macOS ARM64 Mach-O binaries (no Wine wrapper, no Rosetta, no runtime JIT). Use when porting/translating a Windows `.exe` ahead-of-time to native macOS ARM64 with C lifting, DXBC->DXIL->Metal shader conversion, and native Cocoa/Metal/CoreAudio shims.
---

# Static Windows x86-64 → macOS ARM64 Translation

End-to-end playbook for ahead-of-time static translation of a Windows PE32+ x86-64 executable into a standalone native macOS ARM64 `.app` bundle (zero Wine wrapper, zero Rosetta, zero JIT at runtime).

Reference toolkit: `https://github.com/anaqvi02/static-win-to-macos-toolkit`

## Architecture Overview

1. **PE analysis (`tools/analyze_pe.c`)**: Inspect `ImageBase`, `SizeOfImage`, entry point, sections, `.pdata` function count, IAT DLLs/imports, and embedded DXBC shader offsets.
2. **Static x86-64 → C lifting (`tools/lift.c`, Capstone 5)**:
   - Seed functions from `.pdata`, aligned 8-byte `.rdata`/`.data` code pointers, and multi-pass `call`/`jmp` fixpoint discovery.
   - Emit sharded C files (`gen/funcs_00.c`..`funcs_NN.c`) operating on `CPUState *s` (16 GPRs, 16 XMM/YMM, exact flags, `gs_base`) with universal intra-function `switch (__jt_target)` jump-table dispatch.
   - Generate `gen/dispatch.c` and `gen/funcs_decl.h`.
3. **Ahead-of-time shader translation (`tools/convert_shaders.c`, run under `arch -x86_64` at build time only)**:
   - Convert `DXBC` → `DXIL` (`libdxilconv.dylib`) → `.metallib` (`libmetalirconverter.dylib`) + `*.reflection.json` + `shader_manifest.h`.
   - Generate `shaders/shader_tlab.h` from `TopLevelArgumentBuffer` offsets using `scripts/gen_shader_tlab.py`.
4. **Native macOS runtime (`runtime/`)**:
   - `runtime.c`: `mmap` the PE image at its preferred `ImageBase` (`0x140000000`) with automatic `execv` retry (`AW_REEXEC`) if ASLR collides; fake Win64 TEB/PEB/TLS; `_Thread_local` `g_last_error`; IAT thunk pool; signal/unimpl backtrace handler.
   - `win32_kernel.c`: recursive `pthread_mutex_t` critical sections, `_Thread_local` TLS, `LoadLibraryEx*` fake core handles, `GetModuleHandleA` returning `0` for unknown DLLs (avoids false positives like `renderdoc.dll`), `pthread_create` threads.
   - `win32_user.m`: Cocoa `NSWindow` + `CAMetalLayer`, Retina backing scale sync, keyboard `NSEvent` → Win32 `VK_*`, mouse tracking, `usleep(1000)` idle throttle in `PeekMessageA`.
   - `xaudio2_core.c`: 48 kHz stereo `float32` CoreAudio `AudioQueue` mixer with per-voice ring buffers, PCM16/F32 support, linear resampling.
   - `d3d12_metal.m`: D3D12/DXGI command-list replay onto Metal with real `MTLBuffer`/`MTLTexture`/`MTLRenderPipelineState` and fullscreen triangle present pass.
5. **App bundle packaging**: Assemble `MyApp.app/Contents/{Info.plist,MacOS/<bin>,Resources/shaders/*.metallib,Resources/AppIcon.icns}`. Extract icon from `.rsrc` with `tools/extract_icon.py`.

## Workflow

### Phase 1: Inspect & Lift
1. Run `analyze_pe` on the target `.exe` and extract `image_data.bin` and embedded `DXBC` blobs.
2. Run `lift` to produce `gen/funcs_*.c`, `gen/dispatch.c`, and `gen/funcs_decl.h`.
3. **Clang optimization rule**: Huge lifted shards containing large `switch (__jt_target)` tables can hang Clang at `-O1`. Compile those shards at **`-O0`**. Compile audio/DSP-heavy shards (e.g. `stb_vorbis` IMDCT) at **`-O3 -mcpu=apple-m3 -ffast-math`** — this gives 2–3× faster cold boot.
4. Override hot CRT primitives natively where lifted jump tables hurt correctness or speed: `memcpy`/`memmove`, `memset`, `qsort`, `exp`/`floor`/`pow`, `_Thread_local` MSVC `rand()`.

### Phase 2: AOT Shaders & D3D12 → Metal Replay
1. Convert all `DXBC` shaders to `.metallib` + `*.reflection.json` ahead of time, then generate `shader_tlab.h`.
2. **Always compile `d3d12_metal.m` with `-fobjc-arc`** so `__bridge_retained` actually retains `MTLBuffer`/`MTLTexture`/`MTLRenderPipelineState` across `@autoreleasepool` pops.
3. **Link frameworks**: `-framework Cocoa -framework Metal -framework QuartzCore -framework AudioToolbox`.

### Phase 3: Critical Pitfalls (Learned the Hard Way)

- **Apple `metal-irconverter` `MTLTextureType2DArray` requirement**: Converted fragment shaders emit `air.sample_texture_2d_array.v4f32` even for HLSL `Texture2D`. Binding a plain `MTLTextureType2D` makes `tex.sample()` return `(0, 0)`! Cache a 1-slice `MTLTextureType2DArray` view per texture resource.
- **`IRDescriptorTableEntry` layout (24 bytes per slot)**:
  - `offset 0` (`gpuVA`): `[MTLBuffer gpuAddress] + offset` for CBVs.
  - `offset 8` (`textureViewID`): `texture.gpuResourceID._impl` for SRVs.
  - `offset 16` (`metadata`): `0` (or sampler LOD bias float bits).
  - Top-level argument buffer binds at index `2` (VS & FS), `vertexBuffer.0` at index `0`, `drawArguments` at index `4`, `uniforms` at index `5`.
- **Vertex attribute indices**: `IRConverter` assigns stage-in attribute indices starting at `11` (not `0`). Read `vertexFunction.vertexAttributes` dynamically when building `MTLVertexDescriptor`, and honor `D3D12_INPUT_LAYOUT_DESC` formats (e.g. `DXGI_FORMAT_R8G8B8A8_UNORM` → `MTLVertexFormatUChar4Normalized`, NOT `Float4` or `0xFFFFFFFF` becomes `NaN`).
- **Collision-free synthetic buffer `GPUVirtualAddress`**: Do NOT return `(uintptr_t)COMObj*` from `GetGPUVirtualAddress()` — malloc adjacency causes offset lookups to collide with other structs. Bump-allocate non-overlapping synthetic VA ranges with guard gaps.
- **`D3D12_TEXTURE_COPY_LOCATION::PlacedFootprint` offsets (x64)**: `Offset @ 16`, `Format @ 24`, `Width @ 28`, `Height @ 32`, `Depth @ 36`, `RowPitch @ 40`. And in `CopyTextureRegion`, `pSrc` is Win64 arg index `5` (not `4`).
- **`ID3D12GraphicsCommandList` vtable indices**: `IASetIndexBuffer` is slot `43`, `IASetVertexBuffers` is `44`, `OMSetRenderTargets` is `46`, `ClearRenderTargetView` is `48`, `SetGraphicsRoot32BitConstants` is `36`.
- **Retina `CAMetalLayer` present**: Never `copyFromTexture` a `1280×720` backbuffer directly into a `2560×1440` Retina drawable (leaves 3/4 uninitialized hot magenta). Draw a fullscreen triangle pass onto `drawable.texture` with `MTLLoadActionClear` to black.
- **Win64 ABI**: `XAudio2` `SetVolume`/`SetFrequencyRatio` pass floats in `s->xmm[1].f32[0]`; `IXAudio2Voice` does NOT inherit `IUnknown`. Tail-call wrappers calling `rt_call_indirect` must restore `s->r[4] += 8;`.

### Phase 4: Empirical Verification & Exhaustive Coverage Audit
Run `scripts/audit_coverage.py` against the original `.exe` and `gen/`:
1. Categorize every remaining `rt_unimpl` (separate CPUID-gated AVX2/FMA/AES and jump-table data bytes from real x86/SSE ops — patch all real ones, e.g. `cmpltss`, `cmpless`, `cmpltps`, `packsswb`, `movmskpd`, `pinsrw`, `shld`, `hsubps`, `cwd`).
2. Find every 16-byte-aligned `0xCC`-preceded function start in `.text` not in `dispatch.c` that is referenced by `LEA [rip+disp32]` or `.rdata`/`.data` pointers (Windows omits tiny leaf/thunk helpers from `.pdata`) and implement them in `extra_funcs.c`.
3. Verify `file` reports `Mach-O 64-bit executable arm64` and `otool -L` lists only Apple system frameworks.
4. Run a timed live soak test checking for zero `UNIMPL`, `UNRESOLVED`, or `SIGNAL` lines, real non-zero rendered frame pixels, and started `AudioQueue`.
