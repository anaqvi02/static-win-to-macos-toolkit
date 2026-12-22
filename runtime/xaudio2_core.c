#include "runtime.h"
#include <AudioToolbox/AudioToolbox.h>
#include <math.h>
#include <pthread.h>

#define XA_OUTPUT_RATE       48000
#define XA_OUTPUT_CHANNELS   2
#define XA_AQ_NUM_BUFFERS    4
#define XA_AQ_BUFFER_FRAMES  2048
#define XA_MAX_VOICES        64
#define XA_MAX_BUF_META      256
#define XA_INIT_RING_FRAMES  65536
#define XA_MAX_RING_FRAMES   (4 * 1024 * 1024)

enum {
    XA_KIND_OTHER     = 0,
    XA_KIND_SOURCE    = 1,
    XA_KIND_SUBMIX    = 2,
    XA_KIND_MASTERING = 3,
};

typedef struct {
    void     *context;
    uint64_t  frames_left;
} XA2BufMeta;

typedef struct XA2Obj {
    uint64_t *vtbl;
    uint32_t  ref_count;
    int       kind;

    // Voice audio state (used when kind != XA_KIND_OTHER)
    pthread_mutex_t lock;
    int       lock_init;
    int       started;
    int       destroyed;
    uint32_t  channels;
    uint32_t  sample_rate;
    uint32_t  bits_per_sample;
    uint32_t  block_align;
    int       is_float;
    float     volume;
    float     freq_ratio;

    // Interleaved stereo float32 ring buffer (frames)
    float    *ring;
    size_t    ring_cap;
    size_t    ring_read;
    size_t    ring_write;
    size_t    ring_count;
    double    read_frac;
    float     last_l;
    float     last_r;

    // Submitted buffer queue for GetState
    XA2BufMeta meta[XA_MAX_BUF_META];
    uint32_t   meta_head;
    uint32_t   meta_tail;
    uint32_t   meta_count;
    uint64_t   samples_played;
} XA2Obj;

static pthread_mutex_t g_xa_lock = PTHREAD_MUTEX_INITIALIZER;
static AudioQueueRef   g_aq = NULL;
static int             g_aq_started = 0;
static int             g_aq_failed = 0;
static float           g_master_volume = 1.0f;
static XA2Obj         *g_voices[XA_MAX_VOICES];

static int voice_ring_ensure(XA2Obj *v, size_t extra_frames) {
    size_t needed = v->ring_count + extra_frames;
    if (needed <= v->ring_cap) return 1;

    size_t new_cap = v->ring_cap ? v->ring_cap : XA_INIT_RING_FRAMES;
    while (new_cap < needed && new_cap < XA_MAX_RING_FRAMES) {
        new_cap *= 2;
    }
    if (new_cap < needed) {
        return 0;
    }

    float *new_ring = calloc(new_cap * XA_OUTPUT_CHANNELS, sizeof(float));
    if (!new_ring) return 0;

    for (size_t i = 0; i < v->ring_count; i++) {
        size_t idx = (v->ring_read + i) % v->ring_cap;
        new_ring[i * 2 + 0] = v->ring[idx * 2 + 0];
        new_ring[i * 2 + 1] = v->ring[idx * 2 + 1];
    }

    free(v->ring);
    v->ring = new_ring;
    v->ring_cap = new_cap;
    v->ring_read = 0;
    v->ring_write = v->ring_count;
    return 1;
}

static void voice_consume_frames(XA2Obj *v, uint64_t n) {
    if (n == 0) return;
    v->samples_played += n;
    uint64_t rem = n;
    while (rem > 0 && v->meta_count > 0) {
        XA2BufMeta *m = &v->meta[v->meta_head];
        if (m->frames_left <= rem) {
            rem -= m->frames_left;
            m->frames_left = 0;
            v->meta_head = (v->meta_head + 1) % XA_MAX_BUF_META;
            v->meta_count--;
        } else {
            m->frames_left -= rem;
            rem = 0;
        }
    }
}

static void xa_aq_callback(void *user_data, AudioQueueRef aq, AudioQueueBufferRef buf) {
    (void)user_data;
    float *out = (float *)buf->mAudioData;
    uint32_t out_frames = buf->mAudioDataBytesCapacity / (XA_OUTPUT_CHANNELS * sizeof(float));
    memset(out, 0, (size_t)out_frames * XA_OUTPUT_CHANNELS * sizeof(float));

    pthread_mutex_lock(&g_xa_lock);
    float master_vol = g_master_volume;

    for (int i = 0; i < XA_MAX_VOICES; i++) {
        XA2Obj *v = g_voices[i];
        if (!v || v->kind != XA_KIND_SOURCE) continue;

        pthread_mutex_lock(&v->lock);
        if (!v->started || v->destroyed || v->ring_count == 0 || v->ring_cap == 0) {
            pthread_mutex_unlock(&v->lock);
            continue;
        }

        float vol = v->volume * master_vol;
        double step = ((double)v->sample_rate * (double)v->freq_ratio) / (double)XA_OUTPUT_RATE;
        if (!(step > 0.0)) step = 1.0;

        for (uint32_t f = 0; f < out_frames; f++) {
            if (v->ring_count == 0) {
                // Smoothly decay last sample on underrun to avoid hard pop/crackle
                v->last_l *= 0.96f;
                v->last_r *= 0.96f;
                out[f * 2 + 0] += v->last_l * vol;
                out[f * 2 + 1] += v->last_r * vol;
                continue;
            }

            size_t i0 = v->ring_read;
            size_t i1 = (v->ring_count > 1) ? ((i0 + 1) % v->ring_cap) : i0;
            float t = (float)v->read_frac;

            float l = v->ring[i0 * 2 + 0] + (v->ring[i1 * 2 + 0] - v->ring[i0 * 2 + 0]) * t;
            float r = v->ring[i0 * 2 + 1] + (v->ring[i1 * 2 + 1] - v->ring[i0 * 2 + 1]) * t;
            if (!isfinite(l)) l = 0.0f;
            if (!isfinite(r)) r = 0.0f;
            v->last_l = l;
            v->last_r = r;

            out[f * 2 + 0] += l * vol;
            out[f * 2 + 1] += r * vol;

            v->read_frac += step;
            uint64_t advance = (uint64_t)v->read_frac;
            if (advance > 0) {
                v->read_frac -= (double)advance;
                if (advance > v->ring_count) {
                    advance = v->ring_count;
                    v->read_frac = 0.0;
                }
                v->ring_read = (v->ring_read + advance) % v->ring_cap;
                v->ring_count -= (size_t)advance;
                voice_consume_frames(v, advance);
            }
        }

        pthread_mutex_unlock(&v->lock);
    }

    pthread_mutex_unlock(&g_xa_lock);

    for (uint32_t i = 0; i < out_frames * XA_OUTPUT_CHANNELS; i++) {
        float s = out[i];
        if (!isfinite(s)) s = 0.0f;
        // Soft-knee limiter avoids harsh digital clipping buzz when voices sum > 1.0
        if (s > 0.9f || s < -0.9f) s = tanhf(s);
        out[i] = s;
    }

    buf->mAudioDataByteSize = out_frames * XA_OUTPUT_CHANNELS * sizeof(float);
    AudioQueueEnqueueBuffer(aq, buf, 0, NULL);
}

static void xa_ensure_audio_queue_locked(void) {
    if (g_aq_started || g_aq_failed) return;

    AudioStreamBasicDescription fmt;
    memset(&fmt, 0, sizeof(fmt));
    fmt.mSampleRate       = (Float64)XA_OUTPUT_RATE;
    fmt.mFormatID         = kAudioFormatLinearPCM;
    fmt.mFormatFlags      = kLinearPCMFormatFlagIsFloat | kLinearPCMFormatFlagIsPacked;
    fmt.mBitsPerChannel   = 32;
    fmt.mChannelsPerFrame = XA_OUTPUT_CHANNELS;
    fmt.mBytesPerFrame    = XA_OUTPUT_CHANNELS * sizeof(float);
    fmt.mFramesPerPacket  = 1;
    fmt.mBytesPerPacket   = fmt.mBytesPerFrame;

    OSStatus st = AudioQueueNewOutput(&fmt, xa_aq_callback, NULL, NULL, NULL, 0, &g_aq);
    if (st != noErr || !g_aq) {
        fprintf(stderr, "[XAUDIO2->COREAUDIO] AudioQueueNewOutput failed (%d); continuing silently\n", (int)st);
        g_aq = NULL;
        g_aq_failed = 1;
        return;
    }

    UInt32 buf_bytes = XA_AQ_BUFFER_FRAMES * XA_OUTPUT_CHANNELS * sizeof(float);
    for (int i = 0; i < XA_AQ_NUM_BUFFERS; i++) {
        AudioQueueBufferRef abuf = NULL;
        st = AudioQueueAllocateBuffer(g_aq, buf_bytes, &abuf);
        if (st != noErr || !abuf) {
            fprintf(stderr, "[XAUDIO2->COREAUDIO] AudioQueueAllocateBuffer failed (%d); continuing silently\n", (int)st);
            AudioQueueDispose(g_aq, true);
            g_aq = NULL;
            g_aq_failed = 1;
            return;
        }
        memset(abuf->mAudioData, 0, buf_bytes);
        abuf->mAudioDataByteSize = buf_bytes;
        AudioQueueEnqueueBuffer(g_aq, abuf, 0, NULL);
    }

    st = AudioQueueStart(g_aq, NULL);
    if (st != noErr) {
        fprintf(stderr, "[XAUDIO2->COREAUDIO] AudioQueueStart failed (%d); continuing silently\n", (int)st);
        AudioQueueDispose(g_aq, true);
        g_aq = NULL;
        g_aq_failed = 1;
        return;
    }

    g_aq_started = 1;
    fprintf(stderr, "[XAUDIO2->COREAUDIO] AudioQueue started (%d Hz stereo float32)\n", XA_OUTPUT_RATE);
}

static void xa_register_voice(XA2Obj *v) {
    pthread_mutex_lock(&g_xa_lock);
    for (int i = 0; i < XA_MAX_VOICES; i++) {
        if (!g_voices[i]) {
            g_voices[i] = v;
            break;
        }
    }
    pthread_mutex_unlock(&g_xa_lock);
}

static void xa_unregister_voice(XA2Obj *v) {
    pthread_mutex_lock(&g_xa_lock);
    for (int i = 0; i < XA_MAX_VOICES; i++) {
        if (g_voices[i] == v) {
            g_voices[i] = NULL;
            break;
        }
    }
    pthread_mutex_unlock(&g_xa_lock);
}

static void xa_ok(CPUState *s) { ret_u64(s, 0); }

static void xa_addref(CPUState *s) {
    XA2Obj *o = arg_ptr(s, 0);
    ret_u64(s, o ? ++o->ref_count : 1);
}

static void xa_release(CPUState *s) {
    XA2Obj *o = arg_ptr(s, 0);
    ret_u64(s, (o && o->ref_count > 0) ? --o->ref_count : 0);
}

static void xa_qi(CPUState *s) {
    uint64_t *out = arg_ptr(s, 2);
    if (out) *out = arg_u64(s, 0);
    ret_u64(s, 0);
}

static XA2Obj *make_xa_obj(const char *label, int nslots, int kind);

static void xa_create_source_voice(CPUState *s) {
    uint64_t *out = arg_ptr(s, 1);
    const uint8_t *wfx = arg_ptr(s, 2);

    XA2Obj *v = make_xa_obj("IXAudio2SourceVoice", 32, XA_KIND_SOURCE);
    v->channels        = 2;
    v->sample_rate     = XA_OUTPUT_RATE;
    v->bits_per_sample = 16;
    v->block_align     = 4;
    v->is_float        = 0;

    if (wfx) {
        uint16_t format_tag  = ld16((uint64_t)(uintptr_t)(wfx + 0));
        uint16_t channels    = ld16((uint64_t)(uintptr_t)(wfx + 2));
        uint32_t sample_rate = ld32((uint64_t)(uintptr_t)(wfx + 4));
        uint16_t block_align = ld16((uint64_t)(uintptr_t)(wfx + 12));
        uint16_t bits        = ld16((uint64_t)(uintptr_t)(wfx + 14));
        uint16_t cb_size     = ld16((uint64_t)(uintptr_t)(wfx + 16));

        int is_float = (format_tag == 3);
        if (format_tag == 0xFFFE && cb_size >= 22) {
            uint32_t subfmt = ld32((uint64_t)(uintptr_t)(wfx + 24));
            if (subfmt == 3) is_float = 1;
        }

        if (channels > 0)    v->channels = channels;
        if (sample_rate > 0) v->sample_rate = sample_rate;
        if (bits > 0)        v->bits_per_sample = bits;
        if (block_align > 0) v->block_align = block_align;
        else                 v->block_align = (v->channels * v->bits_per_sample) / 8;
        v->is_float = is_float;
    }

    xa_register_voice(v);
    if (out) *out = (uint64_t)(uintptr_t)v;
    ret_u64(s, 0);
}

static void xa_create_submix_voice(CPUState *s) {
    uint64_t *out = arg_ptr(s, 1);
    XA2Obj *v = make_xa_obj("IXAudio2SubmixVoice", 32, XA_KIND_SUBMIX);
    if (out) *out = (uint64_t)(uintptr_t)v;
    ret_u64(s, 0);
}

static void xa_create_mastering_voice(CPUState *s) {
    uint64_t *out = arg_ptr(s, 1);
    XA2Obj *v = make_xa_obj("IXAudio2MasteringVoice", 32, XA_KIND_MASTERING);
    if (out) *out = (uint64_t)(uintptr_t)v;
    ret_u64(s, 0);
}

static void xa_voice_set_volume(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    float vol = s->xmm[1].f32[0];
    if (!isfinite(vol) || vol < 0.0f) vol = 0.0f;
    if (vol > 4.0f) vol = 4.0f;
    if (v && v->lock_init) {
        pthread_mutex_lock(&v->lock);
        v->volume = vol;
        pthread_mutex_unlock(&v->lock);
        if (v->kind == XA_KIND_MASTERING) {
            pthread_mutex_lock(&g_xa_lock);
            g_master_volume = vol;
            pthread_mutex_unlock(&g_xa_lock);
        }
    }
    ret_u64(s, 0);
}

static void xa_voice_get_volume(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    float *out = arg_ptr(s, 1);
    if (out) {
        if (v && v->lock_init) {
            pthread_mutex_lock(&v->lock);
            *out = v->volume;
            pthread_mutex_unlock(&v->lock);
        } else {
            *out = 1.0f;
        }
    }
    ret_u64(s, 0);
}

static void xa_voice_destroy(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    if (v && v->lock_init) {
        xa_unregister_voice(v);
        pthread_mutex_lock(&v->lock);
        v->started = 0;
        v->destroyed = 1;
        v->ring_read = 0;
        v->ring_write = 0;
        v->ring_count = 0;
        v->meta_head = 0;
        v->meta_tail = 0;
        v->meta_count = 0;
        pthread_mutex_unlock(&v->lock);
    }
    ret_u64(s, 0);
}

static void xa_source_start(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    if (v && v->lock_init) {
        pthread_mutex_lock(&g_xa_lock);
        xa_ensure_audio_queue_locked();
        pthread_mutex_unlock(&g_xa_lock);

        pthread_mutex_lock(&v->lock);
        if (!v->destroyed) v->started = 1;
        pthread_mutex_unlock(&v->lock);
    }
    ret_u64(s, 0);
}

static void xa_source_stop(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    if (v && v->lock_init) {
        pthread_mutex_lock(&v->lock);
        v->started = 0;
        pthread_mutex_unlock(&v->lock);
    }
    ret_u64(s, 0);
}

static void xa_source_submit_buffer(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    const uint8_t *buf = arg_ptr(s, 1);
    if (!v || !v->lock_init || !buf) {
        ret_u64(s, 0);
        return;
    }

    uint32_t audio_bytes = ld32((uint64_t)(uintptr_t)(buf + 4));
    uint64_t data_addr   = ld64((uint64_t)(uintptr_t)(buf + 8));
    uint32_t play_begin  = ld32((uint64_t)(uintptr_t)(buf + 16));
    uint32_t play_len    = ld32((uint64_t)(uintptr_t)(buf + 20));
    void    *ctx         = (void *)(uintptr_t)ld64((uint64_t)(uintptr_t)(buf + 40));

    const uint8_t *data = (const uint8_t *)(uintptr_t)data_addr;
    if (!data || audio_bytes == 0) {
        ret_u64(s, 0);
        return;
    }

    pthread_mutex_lock(&v->lock);
    if (v->destroyed || v->block_align == 0 || v->channels == 0) {
        pthread_mutex_unlock(&v->lock);
        ret_u64(s, 0);
        return;
    }

    uint32_t total_frames = audio_bytes / v->block_align;
    uint32_t start_frame = (play_begin < total_frames) ? play_begin : total_frames;
    uint32_t avail_frames = total_frames - start_frame;
    uint32_t nframes = (play_len > 0 && play_len < avail_frames) ? play_len : avail_frames;

    if (nframes > 0 && voice_ring_ensure(v, nframes)) {
        const uint32_t ch = v->channels;
        const uint32_t stride = v->block_align;
        const uint32_t bits = v->bits_per_sample;
        const int is_float = v->is_float;

        for (uint32_t f = 0; f < nframes; f++) {
            const uint8_t *fp = data + (size_t)(start_frame + f) * stride;
            float l = 0.0f, r = 0.0f;

            if (is_float && bits == 32) {
                memcpy(&l, fp, 4);
                if (ch >= 2) memcpy(&r, fp + 4, 4);
                else r = l;
                if (!isfinite(l)) l = 0.0f;
                if (!isfinite(r)) r = 0.0f;
            } else if (!is_float && bits == 16) {
                int16_t s0 = 0, s1 = 0;
                memcpy(&s0, fp, 2);
                l = (float)s0 / 32768.0f;
                if (ch >= 2) {
                    memcpy(&s1, fp + 2, 2);
                    r = (float)s1 / 32768.0f;
                } else {
                    r = l;
                }
            } else {
                // Unsupported sample format; push silence to preserve frame count
                l = 0.0f;
                r = 0.0f;
            }

            size_t wi = v->ring_write;
            v->ring[wi * 2 + 0] = l;
            v->ring[wi * 2 + 1] = r;
            v->ring_write = (wi + 1) % v->ring_cap;
            v->ring_count++;
        }

        if (v->meta_count < XA_MAX_BUF_META) {
            XA2BufMeta *m = &v->meta[v->meta_tail];
            m->context = ctx;
            m->frames_left = nframes;
            v->meta_tail = (v->meta_tail + 1) % XA_MAX_BUF_META;
            v->meta_count++;
        }
    }

    pthread_mutex_unlock(&v->lock);
    ret_u64(s, 0);
}

static void xa_source_flush_buffers(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    if (v && v->lock_init) {
        pthread_mutex_lock(&v->lock);
        v->ring_read = 0;
        v->ring_write = 0;
        v->ring_count = 0;
        v->read_frac = 0.0;
        v->meta_head = 0;
        v->meta_tail = 0;
        v->meta_count = 0;
        pthread_mutex_unlock(&v->lock);
    }
    ret_u64(s, 0);
}

static void xa_source_get_state(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    uint8_t *st = arg_ptr(s, 1);
    uint32_t flags = arg_u32(s, 2);
    if (st) {
        uint64_t ctx = 0;
        uint32_t queued = 0;
        uint64_t played = 0;
        if (v && v->lock_init) {
            pthread_mutex_lock(&v->lock);
            if (v->meta_count > 0) {
                ctx = (uint64_t)(uintptr_t)v->meta[v->meta_head].context;
            }
            queued = v->meta_count;
            played = v->samples_played;
            pthread_mutex_unlock(&v->lock);
        }
        st64((uint64_t)(uintptr_t)(st + 0), ctx);
        st32((uint64_t)(uintptr_t)(st + 8), queued);
        st32((uint64_t)(uintptr_t)(st + 12), 0);
        if (!(flags & 0x0100u)) {
            st64((uint64_t)(uintptr_t)(st + 16), played);
        } else {
            st64((uint64_t)(uintptr_t)(st + 16), 0);
        }
    }
    ret_u64(s, 0);
}

static void xa_source_set_freq_ratio(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    float ratio = s->xmm[1].f32[0];
    if (v && v->lock_init) {
        if (!(ratio > 0.0f)) ratio = 1.0f;
        if (ratio < 0.0005f) ratio = 0.0005f;
        if (ratio > 4.0f) ratio = 4.0f;
        pthread_mutex_lock(&v->lock);
        v->freq_ratio = ratio;
        pthread_mutex_unlock(&v->lock);
    }
    ret_u64(s, 0);
}

static void xa_source_get_freq_ratio(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    float *out = arg_ptr(s, 1);
    if (out) {
        if (v && v->lock_init) {
            pthread_mutex_lock(&v->lock);
            *out = v->freq_ratio;
            pthread_mutex_unlock(&v->lock);
        } else {
            *out = 1.0f;
        }
    }
    ret_u64(s, 0);
}

static void xa_source_set_sample_rate(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    uint32_t sr = arg_u32(s, 1);
    if (v && v->lock_init && sr >= 8000 && sr <= 192000) {
        pthread_mutex_lock(&v->lock);
        v->sample_rate = sr;
        pthread_mutex_unlock(&v->lock);
    }
    ret_u64(s, 0);
}

static void xa_voice_get_details(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    uint8_t *out = arg_ptr(s, 1);
    if (out) {
        st32((uint64_t)(uintptr_t)(out + 0), 0); // CreationFlags
        st32((uint64_t)(uintptr_t)(out + 4), 0); // ActiveFlags
        st32((uint64_t)(uintptr_t)(out + 8), v ? v->channels : XA_OUTPUT_CHANNELS);
        st32((uint64_t)(uintptr_t)(out + 12), v ? v->sample_rate : XA_OUTPUT_RATE);
    }
    ret_u64(s, 0);
}

static XA2Obj *make_xa_obj(const char *label, int nslots, int kind) {
    XA2Obj *o = calloc(1, sizeof(XA2Obj));
    o->vtbl = calloc((size_t)nslots, sizeof(uint64_t));
    o->ref_count = 1;
    o->kind = kind;
    o->volume = 1.0f;
    o->freq_ratio = 1.0f;
    o->sample_rate = XA_OUTPUT_RATE;
    o->channels = XA_OUTPUT_CHANNELS;
    if (kind != XA_KIND_OTHER) {
        pthread_mutex_init(&o->lock, NULL);
        o->lock_init = 1;
    }

    for (int i = 0; i < nslots; i++) {
        char buf[64];
        snprintf(buf, sizeof(buf), "%s::slot_%d", label, i);
        o->vtbl[i] = rt_alloc_thunk(buf, xa_ok);
    }

    if (kind == XA_KIND_OTHER) {
        o->vtbl[0] = rt_alloc_thunk("IXAudio2::QI", xa_qi);
        o->vtbl[1] = rt_alloc_thunk("IXAudio2::AddRef", xa_addref);
        o->vtbl[2] = rt_alloc_thunk("IXAudio2::Release", xa_release);
    }

    if (strcmp(label, "IXAudio2") == 0) {
        o->vtbl[5] = rt_alloc_thunk("IXAudio2::CreateSourceVoice", xa_create_source_voice);
        o->vtbl[6] = rt_alloc_thunk("IXAudio2::CreateSubmixVoice", xa_create_submix_voice);
        o->vtbl[7] = rt_alloc_thunk("IXAudio2::CreateMasteringVoice", xa_create_mastering_voice);
    } else if (kind == XA_KIND_SOURCE || kind == XA_KIND_SUBMIX || kind == XA_KIND_MASTERING) {
        o->vtbl[0]  = rt_alloc_thunk("IXAudio2Voice::GetVoiceDetails", xa_voice_get_details);
        o->vtbl[12] = rt_alloc_thunk("IXAudio2Voice::SetVolume", xa_voice_set_volume);
        o->vtbl[13] = rt_alloc_thunk("IXAudio2Voice::GetVolume", xa_voice_get_volume);
        o->vtbl[18] = rt_alloc_thunk("IXAudio2Voice::DestroyVoice", xa_voice_destroy);
        if (kind == XA_KIND_SOURCE) {
            o->vtbl[19] = rt_alloc_thunk("IXAudio2SourceVoice::Start", xa_source_start);
            o->vtbl[20] = rt_alloc_thunk("IXAudio2SourceVoice::Stop", xa_source_stop);
            o->vtbl[21] = rt_alloc_thunk("IXAudio2SourceVoice::SubmitSourceBuffer", xa_source_submit_buffer);
            o->vtbl[22] = rt_alloc_thunk("IXAudio2SourceVoice::FlushSourceBuffers", xa_source_flush_buffers);
            o->vtbl[25] = rt_alloc_thunk("IXAudio2SourceVoice::GetState", xa_source_get_state);
            o->vtbl[26] = rt_alloc_thunk("IXAudio2SourceVoice::SetFrequencyRatio", xa_source_set_freq_ratio);
            o->vtbl[27] = rt_alloc_thunk("IXAudio2SourceVoice::GetFrequencyRatio", xa_source_get_freq_ratio);
            o->vtbl[28] = rt_alloc_thunk("IXAudio2SourceVoice::SetSourceSampleRate", xa_source_set_sample_rate);
        }
    }
    return o;
}

static void xa_Create(CPUState *s) {
    uint64_t *pp = arg_ptr(s, 0);
    fprintf(stderr, "[XAUDIO2->COREAUDIO] XAudio2Create()\n");
    if (pp) *pp = (uint64_t)(uintptr_t)make_xa_obj("IXAudio2", 32, XA_KIND_OTHER);
    ret_u64(s, 0);
}

static void xa_CreateReverb(CPUState *s) {
    uint64_t *pp = arg_ptr(s, 0);
    if (pp) *pp = (uint64_t)(uintptr_t)make_xa_obj("IXAudio2Reverb", 16, XA_KIND_OTHER);
    ret_u64(s, 0);
}

WinThunk xaudio2_lookup(const char *name, int is_ord, uint16_t ord) {
    if (is_ord && ord == 2) return xa_CreateReverb;
    if (name && strcmp(name, "ord_2") == 0) return xa_CreateReverb;
    return xa_Create;
}
