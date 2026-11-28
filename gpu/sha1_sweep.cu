// Creation time sweep on the GPU. Prepended with sha1_core.h and the generated
// sha1_ed25519_gen.h before NVRTC compiles it (see modal_gpu.py).
//
// Block (x, y) of the grid works on template row y; each thread tries ITER
// consecutive creation times, from ts_newest downwards, never reaching
// ts_newest - ts_count (the exclusive oldest time, as in search.go).
//
// A hit is (template index, creation time), written to hits[] after an atomic
// increment of hit_count. The prefix test is (h0 & m0) == t0 && (h1 & m1) == t1.
//
// sweep:         generic, rows of 16 words (the padded SHA-1 block). Kernel v1.
// sweep_ed25519: Ed25519 templates only, rows of 9 words (block words 5..13).
//                The schedule part that does not depend on the creation time
//                is computed once per thread. Kernel v2.

#ifndef ITER
#define ITER 32
#endif

#define RECORD_HIT(ts)                                                     \
    if ((h0 & m0) == t0 && (h1 & m1) == t1) {                              \
        u32 slot = atomicAdd(hit_count, 1u);                               \
        if (slot < max_hits) {                                             \
            hits[2 * slot] = tmpl_base + row;                              \
            hits[2 * slot + 1] = (ts);                                     \
        }                                                                  \
    }

extern "C" __global__ void sweep_ed25519(const u32 *__restrict__ tmpl, u32 tmpl_base,
                                         u32 ts_newest, u32 ts_count,
                                         u32 t0, u32 m0, u32 t1, u32 m1,
                                         u32 *hit_count, u32 *hits, u32 max_hits)
{
    const u32 row = blockIdx.y;
    const u32 *src = tmpl + (unsigned long long)row * 9;
    u32 v[9], C[64];
#pragma unroll
    for (int i = 0; i < 9; i++)
        v[i] = src[i];
    sha1_ed25519_schedule(v, C);

    const u32 first = (blockIdx.x * blockDim.x + threadIdx.x) * ITER;
    for (int j = 0; j < ITER; j++) {
        const u32 off = first + j;
        if (off >= ts_count)
            return;
        const u32 x = ts_newest - off;
        u32 h0, h1;
        sha1_ed25519_h01(v, C, x, &h0, &h1);
        RECORD_HIT(x)
    }
}

extern "C" __global__ void sweep(const u32 *__restrict__ tmpl, u32 tmpl_base,
                                 u32 ts_newest, u32 ts_count,
                                 u32 t0, u32 m0, u32 t1, u32 m1,
                                 u32 *hit_count, u32 *hits, u32 max_hits)
{
    const u32 row = blockIdx.y;
    const u32 *src = tmpl + (unsigned long long)row * 16;
    u32 base[16];
#pragma unroll
    for (int i = 0; i < 16; i++)
        base[i] = src[i];

    const u32 first = (blockIdx.x * blockDim.x + threadIdx.x) * ITER;
    for (int j = 0; j < ITER; j++) {
        const u32 off = first + j;
        if (off >= ts_count)
            return;
        u32 w[16];
#pragma unroll
        for (int i = 0; i < 16; i++)
            w[i] = base[i];
        w[1] = ts_newest - off;
        u32 h0, h1;
        sha1_block_h01(w, &h0, &h1);
        RECORD_HIT(ts_newest - off)
    }
}
