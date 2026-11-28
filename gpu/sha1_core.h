// SHA-1 of a single, already padded 64 byte block.
//
// Shared by the CUDA kernel (sha1_sweep.cu, compiled with NVRTC) and the local
// C test harness (test_core.c, compiled with gcc), so the hash code that runs on
// the GPU is checked against Python's hashlib without a GPU.
//
// No includes on purpose: NVRTC has no system headers.

#ifndef GPGFORCE_SHA1_CORE_H
#define GPGFORCE_SHA1_CORE_H

#ifdef __CUDACC__
#define SHA1_FN __device__ __forceinline__
#else
#define SHA1_FN static inline
#endif

typedef unsigned int u32;

#define SHA1_ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

// w holds the 16 message words (big endian byte order already decoded) and is
// used as the message schedule, so it is modified. Returns the first two words
// of the digest, enough to compare prefixes of up to 16 hex digits.
SHA1_FN void sha1_block_h01(u32 w[16], u32 *h0, u32 *h1)
{
    u32 a = 0x67452301u, b = 0xEFCDAB89u, c = 0x98BADCFEu, d = 0x10325476u, e = 0xC3D2E1F0u;

#ifdef __CUDACC__
#pragma unroll
#endif
    for (int t = 0; t < 80; t++) {
        u32 wt;
        if (t < 16) {
            wt = w[t];
        } else {
            wt = SHA1_ROTL(w[(t - 3) & 15] ^ w[(t - 8) & 15] ^ w[(t - 14) & 15] ^ w[t & 15], 1);
            w[t & 15] = wt;
        }
        u32 f, k;
        if (t < 20) {
            f = d ^ (b & (c ^ d));
            k = 0x5A827999u;
        } else if (t < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        } else if (t < 60) {
            f = (b & c) | (d & (b | c));
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        u32 tmp = SHA1_ROTL(a, 5) + f + e + k + wt;
        e = d;
        d = c;
        c = SHA1_ROTL(b, 30);
        b = a;
        a = tmp;
    }
    *h0 = a + 0x67452301u;
    *h1 = b + 0xEFCDAB89u;
}

#endif
