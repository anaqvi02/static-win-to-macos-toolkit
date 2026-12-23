#include "runtime.h"
#include <AudioToolbox/AudioToolbox.h>
#include <math.h>
#include <pthread.h>

#define XA_OUTPUT_RATE       48000
#define XA_OUTPUT_CHANNELS   2
#define XA_AQ_NUM_BUFFERS    4
#define XA_AQ_BUFFER_FRAMES  2048
#define XA_MAX_VOICES        64
#define XA_MAX_SENDS         8
#define XA_MAX_EFFECTS       8
#define XA_MAX_BUF_META      256
#define XA_INIT_RING_FRAMES  65536
#define XA_MAX_RING_FRAMES   (4 * 1024 * 1024)

// Schroeder stereo reverb delay lengths (48 kHz tuned, mutually prime)
#define REV_NUM_COMBS        4
#define REV_NUM_ALLPASS      2
static const size_t k_comb_len_l[REV_NUM_COMBS] = { 1687, 1601, 2053, 2251 };
static const size_t k_comb_len_r[REV_NUM_COMBS] = { 1723, 1627, 2081, 2287 };
static const size_t k_ap_len_l[REV_NUM_ALLPASS] = { 347, 113 };
static const size_t k_ap_len_r[REV_NUM_ALLPASS] = { 359, 127 };

enum {
    XA_KIND_OTHER     = 0,
    XA_KIND_SOURCE    = 1,
    XA_KIND_SUBMIX    = 2,
    XA_KIND_MASTERING = 3,
    XA_KIND_REVERB_FX = 4,
};

enum {
    XA_FILTER_LPF = 0,
    XA_FILTER_BPF = 1,
    XA_FILTER_HPF = 2,
    XA_FILTER_NOTCH = 3,
};

typedef struct {
    void     *context;
    uint64_t  frames_left;
} XA2BufMeta;

struct XA2Obj;

typedef struct {
    struct XA2Obj *dst; // NULL = mastering voice
    float          mat[4]; // ll, lr, rl, rr
} XA2Send;

typedef struct {
    int   enabled;
    int   type;      // XA_FILTER_*
    float freq;      // normalized XAudio2 frequency (2*sin(pi*fc/fs))
    float one_over_q;
    float low[2];
    float band[2];
} XA2Filter;

typedef struct {
    int    allocated;
    int    enabled;
    float  wet_mix;     // 0..1
    float  feedback;    // 0..0.95
    float  damp;        // 0..0.9
    float  room_scale;  // 0.25..1.5
    float *comb_l[REV_NUM_COMBS];
    float *comb_r[REV_NUM_COMBS];
    float  comb_lp_l[REV_NUM_COMBS];
    float  comb_lp_r[REV_NUM_COMBS];
    size_t comb_pos_l[REV_NUM_COMBS];
    size_t comb_pos_r[REV_NUM_COMBS];
    float *ap_l[REV_NUM_ALLPASS];
    float *ap_r[REV_NUM_ALLPASS];
    size_t ap_pos_l[REV_NUM_ALLPASS];
    size_t ap_pos_r[REV_NUM_ALLPASS];
} XA2Reverb;

typedef struct {
    struct XA2Obj *effect;
    int            enabled;
    int            is_reverb;
} XA2EffectSlot;

typedef struct XA2Obj {
    uint64_t *vtbl;
    uint32_t  ref_count;
    int       kind;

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
    float     ch_vol[2];
    float     freq_ratio;

    // Routing graph
    XA2Send   sends[XA_MAX_SENDS];
    uint32_t  send_count;
    int       has_explicit_sends;
    float     default_mat[4]; // fallback when send_count == 0

    // DSP: filter & effect chain
    XA2Filter     filter;
    XA2EffectSlot effects[XA_MAX_EFFECTS];
    uint32_t      effect_count;
    XA2Reverb     reverb;

    // Submix accumulation buffer (allocated for XA_KIND_SUBMIX)
    float    *mix_buf;
    size_t    mix_frames;

    // Interleaved stereo float32 ring buffer (frames)
    float    *ring;
    size_t    ring_cap;
    size_t    ring_read;
    size_t    ring_write;
    size_t    ring_count;
    double    read_frac;
    float     last_l;
    float     last_r;

    // Interleaved stereo float32 loop buffer (for XAUDIO2_BUFFER LoopCount > 0)
    float    *loop_buf;
    size_t    loop_total_frames;
    size_t    loop_begin;
    size_t    loop_end;
    size_t    loop_pos;
    uint32_t  loop_count_left; // 255 = XAUDIO2_LOOP_INFINITE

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
static float           g_scratch_buf[XA_AQ_BUFFER_FRAMES * XA_OUTPUT_CHANNELS];

static void reverb_alloc(XA2Reverb *rv) {
    if (rv->allocated) return;
    for (int i = 0; i < REV_NUM_COMBS; i++) {
        rv->comb_l[i] = calloc(k_comb_len_l[i], sizeof(float));
        rv->comb_r[i] = calloc(k_comb_len_r[i], sizeof(float));
    }
    for (int i = 0; i < REV_NUM_ALLPASS; i++) {
        rv->ap_l[i] = calloc(k_ap_len_l[i], sizeof(float));
        rv->ap_r[i] = calloc(k_ap_len_r[i], sizeof(float));
    }
    rv->wet_mix = 0.25f;
    rv->feedback = 0.72f;
    rv->damp = 0.35f;
    rv->room_scale = 1.0f;
    rv->allocated = 1;
}

static void reverb_free(XA2Reverb *rv) {
    if (!rv->allocated) return;
    for (int i = 0; i < REV_NUM_COMBS; i++) {
        free(rv->comb_l[i]); rv->comb_l[i] = NULL;
        free(rv->comb_r[i]); rv->comb_r[i] = NULL;
    }
    for (int i = 0; i < REV_NUM_ALLPASS; i++) {
        free(rv->ap_l[i]); rv->ap_l[i] = NULL;
        free(rv->ap_r[i]); rv->ap_r[i] = NULL;
    }
    rv->allocated = 0;
    rv->enabled = 0;
}

static void apply_svf(XA2Filter *flt, float *buf, uint32_t frames) {
    if (!flt->enabled) return;
    float f = flt->freq;
    if (!(f > 0.0001f)) f = 0.0001f;
    if (f > 0.99f) f = 0.99f;
    float q = flt->one_over_q;
    if (!(q > 0.05f)) q = 0.707f;
    if (q > 2.0f) q = 2.0f;

    for (uint32_t n = 0; n < frames; n++) {
        for (int ch = 0; ch < 2; ch++) {
            float x = buf[n * 2 + ch];
            float low = flt->low[ch] + f * flt->band[ch];
            float high = x - low - q * flt->band[ch];
            float band = f * high + flt->band[ch];
            if (!isfinite(low) || !isfinite(band)) {
                low = 0.0f; band = 0.0f;
            }
            flt->low[ch] = low;
            flt->band[ch] = band;
            float y = low;
            if (flt->type == XA_FILTER_BPF) y = band;
            else if (flt->type == XA_FILTER_HPF) y = high;
            else if (flt->type == XA_FILTER_NOTCH) y = low + high;
            buf[n * 2 + ch] = isfinite(y) ? y : 0.0f;
        }
    }
}

static void apply_reverb(XA2Reverb *rv, float *buf, uint32_t frames) {
    if (!rv->allocated || !rv->enabled || rv->wet_mix <= 0.0001f) return;
    float wet = rv->wet_mix;
    if (wet > 1.0f) wet = 1.0f;
    float dry = 1.0f - wet * 0.5f;
    float fb = rv->feedback;
    float damp = rv->damp;
    float damp_inv = 1.0f - damp;

    for (uint32_t n = 0; n < frames; n++) {
        float in_l = buf[n * 2 + 0];
        float in_r = buf[n * 2 + 1];
        float mono = (in_l + in_r) * 0.25f;
        float acc_l = 0.0f, acc_r = 0.0f;

        for (int c = 0; c < REV_NUM_COMBS; c++) {
            float *cl = rv->comb_l[c];
            float *cr = rv->comb_r[c];
            size_t pl = rv->comb_pos_l[c];
            size_t pr = rv->comb_pos_r[c];
            float ol = cl[pl];
            float or_ = cr[pr];
            rv->comb_lp_l[c] = ol * damp_inv + rv->comb_lp_l[c] * damp;
            rv->comb_lp_r[c] = or_ * damp_inv + rv->comb_lp_r[c] * damp;
            cl[pl] = mono + rv->comb_lp_l[c] * fb;
            cr[pr] = mono + rv->comb_lp_r[c] * fb;
            if (++pl >= k_comb_len_l[c]) pl = 0;
            if (++pr >= k_comb_len_r[c]) pr = 0;
            rv->comb_pos_l[c] = pl;
            rv->comb_pos_r[c] = pr;
            acc_l += ol;
            acc_r += or_;
        }

        for (int a = 0; a < REV_NUM_ALLPASS; a++) {
            float *al = rv->ap_l[a];
            float *ar = rv->ap_r[a];
            size_t pl = rv->ap_pos_l[a];
            size_t pr = rv->ap_pos_r[a];
            float bl = al[pl];
            float br = ar[pr];
            al[pl] = acc_l + bl * 0.5f;
            ar[pr] = acc_r + br * 0.5f;
            acc_l = bl - acc_l;
            acc_r = br - acc_r;
            if (++pl >= k_ap_len_l[a]) pl = 0;
            if (++pr >= k_ap_len_r[a]) pr = 0;
            rv->ap_pos_l[a] = pl;
            rv->ap_pos_r[a] = pr;
        }

        float ol = in_l * dry + acc_l * wet * 0.25f;
        float or_ = in_r * dry + acc_r * wet * 0.25f;
        buf[n * 2 + 0] = isfinite(ol) ? ol : 0.0f;
        buf[n * 2 + 1] = isfinite(or_) ? or_ : 0.0f;
    }
}

static void route_voice_buffer(XA2Obj *v, const float *src, uint32_t frames, float *master_out) {
    float vl = v->volume * v->ch_vol[0];
    float vr = v->volume * v->ch_vol[1];
    if (v->has_explicit_sends) {
        for (uint32_t s = 0; s < v->send_count; s++) {
            XA2Obj *dst = v->sends[s].dst;
            float *dbuf = master_out;
            if (dst && dst->kind == XA_KIND_SUBMIX && dst->mix_buf && frames <= dst->mix_frames) {
                dbuf = dst->mix_buf;
            }
            float m00 = v->sends[s].mat[0] * vl;
            float m01 = v->sends[s].mat[1] * vr;
            float m10 = v->sends[s].mat[2] * vl;
            float m11 = v->sends[s].mat[3] * vr;
            for (uint32_t n = 0; n < frames; n++) {
                float sl = src[n * 2 + 0];
                float sr = src[n * 2 + 1];
                dbuf[n * 2 + 0] += sl * m00 + sr * m01;
                dbuf[n * 2 + 1] += sl * m10 + sr * m11;
            }
        }
    } else {
        float m00 = v->default_mat[0] * vl;
        float m01 = v->default_mat[1] * vr;
        float m10 = v->default_mat[2] * vl;
        float m11 = v->default_mat[3] * vr;
        for (uint32_t n = 0; n < frames; n++) {
            float sl = src[n * 2 + 0];
            float sr = src[n * 2 + 1];
            master_out[n * 2 + 0] += sl * m00 + sr * m01;
            master_out[n * 2 + 1] += sl * m10 + sr * m11;
        }
    }
}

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
    if (out_frames > XA_AQ_BUFFER_FRAMES) out_frames = XA_AQ_BUFFER_FRAMES;
    memset(out, 0, (size_t)out_frames * XA_OUTPUT_CHANNELS * sizeof(float));

    pthread_mutex_lock(&g_xa_lock);
    float master_vol = g_master_volume;

    // 1. Clear submix buffers
    for (int i = 0; i < XA_MAX_VOICES; i++) {
        XA2Obj *v = g_voices[i];
        if (v && v->kind == XA_KIND_SUBMIX && v->mix_buf && v->mix_frames >= out_frames) {
            memset(v->mix_buf, 0, (size_t)out_frames * XA_OUTPUT_CHANNELS * sizeof(float));
        }
    }

    // 2. Render source voices -> scratch -> filter -> route to submix/master
    for (int i = 0; i < XA_MAX_VOICES; i++) {
        XA2Obj *v = g_voices[i];
        if (!v || v->kind != XA_KIND_SOURCE) continue;

        pthread_mutex_lock(&v->lock);
        int has_loop = (v->loop_buf && v->loop_count_left > 0 && v->loop_end > v->loop_begin);
        if (!v->started || v->destroyed || (v->ring_count == 0 && !has_loop)) {
            pthread_mutex_unlock(&v->lock);
            continue;
        }

        double step = ((double)v->sample_rate * (double)v->freq_ratio) / (double)XA_OUTPUT_RATE;
        if (!(step > 0.0)) step = 1.0;

        for (uint32_t f = 0; f < out_frames; f++) {
            float l = 0.0f, r = 0.0f;
            if (v->ring_count == 0) {
                if (v->loop_buf && v->loop_count_left > 0 && v->loop_end > v->loop_begin) {
                    size_t li0 = v->loop_pos;
                    size_t li1 = li0 + 1;
                    if (li1 >= v->loop_end) li1 = v->loop_begin;
                    float t = (float)v->read_frac;
                    l = v->loop_buf[li0 * 2 + 0] + (v->loop_buf[li1 * 2 + 0] - v->loop_buf[li0 * 2 + 0]) * t;
                    r = v->loop_buf[li0 * 2 + 1] + (v->loop_buf[li1 * 2 + 1] - v->loop_buf[li0 * 2 + 1]) * t;
                    if (!isfinite(l)) l = 0.0f;
                    if (!isfinite(r)) r = 0.0f;
                    v->last_l = l;
                    v->last_r = r;

                    v->read_frac += step;
                    uint64_t advance = (uint64_t)v->read_frac;
                    if (advance > 0) {
                        v->read_frac -= (double)advance;
                        v->samples_played += advance;
                        v->loop_pos += (size_t)advance;
                        while (v->loop_pos >= v->loop_end) {
                            size_t span = v->loop_end - v->loop_begin;
                            if (v->loop_count_left == 255) {
                                v->loop_pos = v->loop_begin + ((v->loop_pos - v->loop_begin) % span);
                            } else if (v->loop_count_left > 1) {
                                v->loop_count_left--;
                                v->loop_pos -= span;
                            } else {
                                v->loop_count_left = 0;
                                if (v->meta_count > 0) {
                                    v->meta_head = (v->meta_head + 1) % XA_MAX_BUF_META;
                                    v->meta_count--;
                                }
                                break;
                            }
                        }
                    }
                } else {
                    v->last_l *= 0.96f;
                    v->last_r *= 0.96f;
                    l = v->last_l;
                    r = v->last_r;
                }
            } else {
                size_t i0 = v->ring_read;
                size_t i1 = (v->ring_count > 1) ? ((i0 + 1) % v->ring_cap) : i0;
                float t = (float)v->read_frac;
                l = v->ring[i0 * 2 + 0] + (v->ring[i1 * 2 + 0] - v->ring[i0 * 2 + 0]) * t;
                r = v->ring[i0 * 2 + 1] + (v->ring[i1 * 2 + 1] - v->ring[i0 * 2 + 1]) * t;
                if (!isfinite(l)) l = 0.0f;
                if (!isfinite(r)) r = 0.0f;
                v->last_l = l;
                v->last_r = r;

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
            g_scratch_buf[f * 2 + 0] = l;
            g_scratch_buf[f * 2 + 1] = r;
        }

        apply_svf(&v->filter, g_scratch_buf, out_frames);
        route_voice_buffer(v, g_scratch_buf, out_frames, out);
        pthread_mutex_unlock(&v->lock);
    }

    // 3. Process submix voices -> filter -> reverb -> route to master/next submix
    for (int i = 0; i < XA_MAX_VOICES; i++) {
        XA2Obj *v = g_voices[i];
        if (!v || v->kind != XA_KIND_SUBMIX || !v->mix_buf || v->mix_frames < out_frames) continue;

        pthread_mutex_lock(&v->lock);
        if (!v->destroyed) {
            apply_svf(&v->filter, v->mix_buf, out_frames);
            apply_reverb(&v->reverb, v->mix_buf, out_frames);
            route_voice_buffer(v, v->mix_buf, out_frames, out);
        }
        pthread_mutex_unlock(&v->lock);
    }

    pthread_mutex_unlock(&g_xa_lock);

    // 4. Master volume & soft-knee limiter
    for (uint32_t i = 0; i < out_frames * XA_OUTPUT_CHANNELS; i++) {
        float s = out[i] * master_vol;
        if (!isfinite(s)) s = 0.0f;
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
    fprintf(stderr, "[XAUDIO2->COREAUDIO] AudioQueue started (%d Hz stereo float32, submix+filter+reverb DSP)\n", XA_OUTPUT_RATE);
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
    uint32_t in_ch = arg_u32(s, 2);
    uint32_t in_sr = arg_u32(s, 3);
    XA2Obj *v = make_xa_obj("IXAudio2SubmixVoice", 32, XA_KIND_SUBMIX);
    v->channels = in_ch ? in_ch : XA_OUTPUT_CHANNELS;
    v->sample_rate = in_sr ? in_sr : XA_OUTPUT_RATE;
    v->mix_frames = XA_AQ_BUFFER_FRAMES;
    v->mix_buf = calloc(v->mix_frames * XA_OUTPUT_CHANNELS, sizeof(float));
    xa_register_voice(v);
    if (out) *out = (uint64_t)(uintptr_t)v;
    ret_u64(s, 0);
}

static void xa_create_mastering_voice(CPUState *s) {
    uint64_t *out = arg_ptr(s, 1);
    XA2Obj *v = make_xa_obj("IXAudio2MasteringVoice", 32, XA_KIND_MASTERING);
    if (out) *out = (uint64_t)(uintptr_t)v;
    ret_u64(s, 0);
}

// --- IXAudio2Voice routing & DSP ---
static void xa_voice_set_output_voices(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    const uint8_t *list = arg_ptr(s, 1);
    if (v && v->lock_init) {
        pthread_mutex_lock(&v->lock);
        v->send_count = 0;
        if (list) {
            // XAudio2 structs use #pragma pack(push, 1)!
            uint32_t cnt = ld32((uint64_t)(uintptr_t)(list + 0));
            const uint8_t *sends = (const uint8_t *)(uintptr_t)ld64((uint64_t)(uintptr_t)(list + 4));
            if (cnt > XA_MAX_SENDS) cnt = XA_MAX_SENDS;
            if (sends && cnt > 0) {
                v->has_explicit_sends = 1;
                for (uint32_t i = 0; i < cnt; i++) {
                    XA2Obj *dst = (XA2Obj *)(uintptr_t)ld64((uint64_t)(uintptr_t)(sends + i * 12 + 4));
                    v->sends[i].dst = dst;
                    v->sends[i].mat[0] = 1.0f; v->sends[i].mat[1] = 0.0f;
                    v->sends[i].mat[2] = 0.0f; v->sends[i].mat[3] = 1.0f;
                }
                v->send_count = cnt;
            } else {
                v->has_explicit_sends = 0;
            }
        } else {
            v->has_explicit_sends = 0;
        }
        pthread_mutex_unlock(&v->lock);
    }
    ret_u64(s, 0);
}

static void xa_voice_set_effect_chain(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    const uint8_t *chain = arg_ptr(s, 1);
    if (v && v->lock_init) {
        pthread_mutex_lock(&v->lock);
        v->effect_count = 0;
        int want_reverb = 0;
        if (chain) {
            // XAudio2 structs use #pragma pack(push, 1)!
            uint32_t cnt = ld32((uint64_t)(uintptr_t)(chain + 0));
            const uint8_t *descs = (const uint8_t *)(uintptr_t)ld64((uint64_t)(uintptr_t)(chain + 4));
            if (cnt > XA_MAX_EFFECTS) cnt = XA_MAX_EFFECTS;
            for (uint32_t i = 0; i < cnt && descs; i++) {
                XA2Obj *fx = (XA2Obj *)(uintptr_t)ld64((uint64_t)(uintptr_t)(descs + i * 16 + 0));
                int init_state = (ld32((uint64_t)(uintptr_t)(descs + i * 16 + 8)) != 0);
                int is_rev = (fx && fx->kind == XA_KIND_REVERB_FX);
                v->effects[i].effect = fx;
                v->effects[i].enabled = init_state;
                v->effects[i].is_reverb = is_rev;
                if (is_rev) {
                    want_reverb = 1;
                    reverb_alloc(&v->reverb);
                    v->reverb.enabled = init_state;
                }
                v->effect_count++;
            }
        }
        if (!want_reverb) {
            v->reverb.enabled = 0;
        }
        pthread_mutex_unlock(&v->lock);
    }
    ret_u64(s, 0);
}

static void xa_voice_enable_effect(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    uint32_t idx = arg_u32(s, 1);
    if (v && v->lock_init && idx < v->effect_count) {
        pthread_mutex_lock(&v->lock);
        v->effects[idx].enabled = 1;
        if (v->effects[idx].is_reverb) v->reverb.enabled = 1;
        pthread_mutex_unlock(&v->lock);
    }
    ret_u64(s, 0);
}

static void xa_voice_disable_effect(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    uint32_t idx = arg_u32(s, 1);
    if (v && v->lock_init && idx < v->effect_count) {
        pthread_mutex_lock(&v->lock);
        v->effects[idx].enabled = 0;
        if (v->effects[idx].is_reverb) v->reverb.enabled = 0;
        pthread_mutex_unlock(&v->lock);
    }
    ret_u64(s, 0);
}

static void xa_voice_get_effect_state(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    uint32_t idx = arg_u32(s, 1);
    uint32_t *out = arg_ptr(s, 2);
    if (out) {
        *out = (v && idx < v->effect_count && v->effects[idx].enabled) ? 1 : 0;
    }
    ret_u64(s, 0);
}

static void xa_voice_set_effect_params(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    uint32_t idx = arg_u32(s, 1);
    const uint8_t *params = arg_ptr(s, 2);
    uint32_t size = arg_u32(s, 3);
    if (v && v->lock_init && idx < v->effect_count && params && v->effects[idx].is_reverb) {
        pthread_mutex_lock(&v->lock);
        if (!v->reverb.allocated) reverb_alloc(&v->reverb);
        // XAUDIO2FX_REVERB_PARAMETERS (57 bytes packed) starts with float WetDryMix (0..100)
        if (size >= 4) {
            float wet = ldf32((uint64_t)(uintptr_t)(params + 0)) / 100.0f;
            if (isfinite(wet)) {
                if (wet < 0.0f) wet = 0.0f;
                if (wet > 1.0f) wet = 1.0f;
                v->reverb.wet_mix = wet;
            }
        }
        // Optional RoomSize / Decay mapped softly into feedback (offset 20 = RoomFilterMain etc.)
        if (size >= 48) {
            uint8_t density = ld8((uint64_t)(uintptr_t)(params + 45));
            uint8_t room_hf = ld8((uint64_t)(uintptr_t)(params + 43));
            float fb = 0.45f + (float)density * (0.42f / 100.0f);
            if (fb > 0.88f) fb = 0.88f;
            v->reverb.feedback = fb;
            v->reverb.damp = 0.15f + (float)room_hf * (0.60f / 100.0f);
        }
        pthread_mutex_unlock(&v->lock);
    }
    ret_u64(s, 0);
}

static void xa_voice_set_filter_params(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    const uint8_t *p = arg_ptr(s, 1);
    if (v && v->lock_init && p) {
        uint32_t type = ld32((uint64_t)(uintptr_t)(p + 0));
        float freq = ldf32((uint64_t)(uintptr_t)(p + 4));
        float one_over_q = ldf32((uint64_t)(uintptr_t)(p + 8));
        pthread_mutex_lock(&v->lock);
        v->filter.type = (int)(type & 3);
        v->filter.freq = freq;
        v->filter.one_over_q = one_over_q;
        v->filter.enabled = (freq > 0.0f && freq < 0.999f);
        pthread_mutex_unlock(&v->lock);
    }
    ret_u64(s, 0);
}

static void xa_voice_get_filter_params(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    uint8_t *out = arg_ptr(s, 1);
    if (out) {
        uint32_t type = 0; float freq = 1.0f; float q = 1.0f;
        if (v && v->lock_init) {
            pthread_mutex_lock(&v->lock);
            type = (uint32_t)v->filter.type;
            freq = v->filter.freq;
            q = v->filter.one_over_q;
            pthread_mutex_unlock(&v->lock);
        }
        st32((uint64_t)(uintptr_t)(out + 0), type);
        stf32((uint64_t)(uintptr_t)(out + 4), freq);
        stf32((uint64_t)(uintptr_t)(out + 8), q);
    }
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

static void xa_voice_set_channel_volumes(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    uint32_t ch = arg_u32(s, 1);
    const float *vols = arg_ptr(s, 2);
    if (v && v->lock_init && vols && ch > 0) {
        float l = isfinite(vols[0]) ? vols[0] : 1.0f;
        float r = (ch >= 2 && isfinite(vols[1])) ? vols[1] : l;
        if (l < 0.0f) l = 0.0f; if (l > 4.0f) l = 4.0f;
        if (r < 0.0f) r = 0.0f; if (r > 4.0f) r = 4.0f;
        pthread_mutex_lock(&v->lock);
        v->ch_vol[0] = l;
        v->ch_vol[1] = r;
        pthread_mutex_unlock(&v->lock);
    }
    ret_u64(s, 0);
}

static void xa_voice_set_output_matrix(CPUState *s) {
    XA2Obj *v = arg_ptr(s, 0);
    XA2Obj *dst = arg_ptr(s, 1);
    uint32_t src_ch = arg_u32(s, 2);
    uint32_t dst_ch = arg_u32(s, 3);
    const float *mat = arg_ptr(s, 4);
    if (v && v->lock_init && mat && src_ch > 0 && dst_ch > 0) {
        float ll = 0.0f, lr = 0.0f, rl = 0.0f, rr = 0.0f;
        if (src_ch == 1 && dst_ch >= 2) {
            ll = mat[0]; rl = mat[1];
        } else if (src_ch >= 2 && dst_ch >= 2) {
            ll = mat[0]; lr = mat[1];
            rl = mat[src_ch]; rr = mat[src_ch + 1];
        } else {
            ll = mat[0]; rr = mat[0];
        }
        if (!isfinite(ll)) ll = 0.0f;
        if (!isfinite(lr)) lr = 0.0f;
        if (!isfinite(rl)) rl = 0.0f;
        if (!isfinite(rr)) rr = 0.0f;

        pthread_mutex_lock(&v->lock);
        if (v->has_explicit_sends) {
            for (uint32_t i = 0; i < v->send_count; i++) {
                if (v->sends[i].dst == dst || !dst) {
                    v->sends[i].mat[0] = ll; v->sends[i].mat[1] = lr;
                    v->sends[i].mat[2] = rl; v->sends[i].mat[3] = rr;
                }
            }
        } else {
            v->default_mat[0] = ll; v->default_mat[1] = lr;
            v->default_mat[2] = rl; v->default_mat[3] = rr;
        }
        pthread_mutex_unlock(&v->lock);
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
        free(v->loop_buf);
        v->loop_buf = NULL;
        v->loop_total_frames = 0;
        v->loop_begin = 0;
        v->loop_end = 0;
        v->loop_pos = 0;
        v->loop_count_left = 0;
        reverb_free(&v->reverb);
        free(v->mix_buf);
        v->mix_buf = NULL;
        v->mix_frames = 0;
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
    uint32_t loop_begin  = ld32((uint64_t)(uintptr_t)(buf + 24));
    uint32_t loop_len    = ld32((uint64_t)(uintptr_t)(buf + 28));
    uint32_t loop_count  = ld32((uint64_t)(uintptr_t)(buf + 32));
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

        if (loop_count > 0) {
            uint32_t lb = (loop_begin >= start_frame) ? (loop_begin - start_frame) : 0;
            uint32_t le = (loop_len > 0) ? (lb + loop_len) : nframes;
            if (lb >= nframes) lb = 0;
            if (le > nframes) le = nframes;
            if (le > lb) {
                float *copy = malloc((size_t)nframes * XA_OUTPUT_CHANNELS * sizeof(float));
                if (copy) {
                    size_t base = (v->ring_write + v->ring_cap - nframes) % v->ring_cap;
                    for (uint32_t f = 0; f < nframes; f++) {
                        size_t idx = (base + f) % v->ring_cap;
                        copy[f * 2 + 0] = v->ring[idx * 2 + 0];
                        copy[f * 2 + 1] = v->ring[idx * 2 + 1];
                    }
                    free(v->loop_buf);
                    v->loop_buf = copy;
                    v->loop_total_frames = nframes;
                    v->loop_begin = lb;
                    v->loop_end = le;
                    v->loop_pos = lb;
                    v->loop_count_left = loop_count;
                }
            }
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
        free(v->loop_buf);
        v->loop_buf = NULL;
        v->loop_total_frames = 0;
        v->loop_begin = 0;
        v->loop_end = 0;
        v->loop_pos = 0;
        v->loop_count_left = 0;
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
        st32((uint64_t)(uintptr_t)(out + 0), 0);
        st32((uint64_t)(uintptr_t)(out + 4), 0);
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
    o->ch_vol[0] = 1.0f;
    o->ch_vol[1] = 1.0f;
    o->default_mat[0] = 1.0f; o->default_mat[1] = 0.0f;
    o->default_mat[2] = 0.0f; o->default_mat[3] = 1.0f;
    o->freq_ratio = 1.0f;
    o->sample_rate = XA_OUTPUT_RATE;
    o->channels = XA_OUTPUT_CHANNELS;
    if (kind == XA_KIND_SOURCE || kind == XA_KIND_SUBMIX || kind == XA_KIND_MASTERING) {
        pthread_mutex_init(&o->lock, NULL);
        o->lock_init = 1;
    }

    for (int i = 0; i < nslots; i++) {
        char buf[64];
        snprintf(buf, sizeof(buf), "%s::slot_%d", label, i);
        o->vtbl[i] = rt_alloc_thunk(buf, xa_ok);
    }

    if (kind == XA_KIND_OTHER || kind == XA_KIND_REVERB_FX) {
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
        o->vtbl[1]  = rt_alloc_thunk("IXAudio2Voice::SetOutputVoices", xa_voice_set_output_voices);
        o->vtbl[2]  = rt_alloc_thunk("IXAudio2Voice::SetEffectChain", xa_voice_set_effect_chain);
        o->vtbl[3]  = rt_alloc_thunk("IXAudio2Voice::EnableEffect", xa_voice_enable_effect);
        o->vtbl[4]  = rt_alloc_thunk("IXAudio2Voice::DisableEffect", xa_voice_disable_effect);
        o->vtbl[5]  = rt_alloc_thunk("IXAudio2Voice::GetEffectState", xa_voice_get_effect_state);
        o->vtbl[6]  = rt_alloc_thunk("IXAudio2Voice::SetEffectParameters", xa_voice_set_effect_params);
        o->vtbl[8]  = rt_alloc_thunk("IXAudio2Voice::SetFilterParameters", xa_voice_set_filter_params);
        o->vtbl[9]  = rt_alloc_thunk("IXAudio2Voice::GetFilterParameters", xa_voice_get_filter_params);
        o->vtbl[12] = rt_alloc_thunk("IXAudio2Voice::SetVolume", xa_voice_set_volume);
        o->vtbl[13] = rt_alloc_thunk("IXAudio2Voice::GetVolume", xa_voice_get_volume);
        o->vtbl[14] = rt_alloc_thunk("IXAudio2Voice::SetChannelVolumes", xa_voice_set_channel_volumes);
        o->vtbl[16] = rt_alloc_thunk("IXAudio2Voice::SetOutputMatrix", xa_voice_set_output_matrix);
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
    fprintf(stderr, "[XAUDIO2->COREAUDIO] XAudio2CreateReverb() -> Schroeder stereo reverb\n");
    if (pp) *pp = (uint64_t)(uintptr_t)make_xa_obj("IXAudio2Reverb", 16, XA_KIND_REVERB_FX);
    ret_u64(s, 0);
}

WinThunk xaudio2_lookup(const char *name, int is_ord, uint16_t ord) {
    if (is_ord && ord == 2) return xa_CreateReverb;
    if (name && strcmp(name, "ord_2") == 0) return xa_CreateReverb;
    return xa_Create;
}
