# GPU search on Modal

Optional GPU backend for Ed25519 keys, run on [Modal](https://modal.com). The CPU search in the main program is fast enough up to about 9 hex digits; this is for 10 to 12.

## How it works

The search is the same creation time sweep as on the CPU, but each GPU thread hashes creation times. An Ed25519 fingerprint input is 54 bytes, so one SHA-1 block, and only the word holding the creation time changes.

The private keys never leave your machine:

1. `gpgforce -gpu-pipe` runs locally. It keeps a random master seed in memory and derives the seed of key *i* as HMAC-SHA256(master, *i*).
2. `modal_gpu.py` asks it for batches of *public* templates (the 54 byte fingerprint inputs) and sends only those to the GPUs.
3. A GPU reports (key index, creation time). The hit is re-checked locally, then `gpgforce` rebuilds key *i* from its seed, checks that it really is the key whose template was hashed, and saves it encrypted with `GPG_KEY_PASSWORD`, like the CPU search.

### The kernel

`sweep` (v1) is a plain single-block SHA-1. `sweep_ed25519` (v2, the default) uses what is known about the input:

- Of the 16 message words, 6 are the same for every Ed25519 key (they become compile-time constants, which removes the first round entirely), 9 hold the public key and 1 (W1) is the creation time *x*.
- The SHA-1 message schedule only XORs and rotates, so each schedule word splits into `C[t] ^ D[t]`: `C[t]` is the schedule with W1 = 0, computed once per thread for its key, and `D[t]` is an XOR of rotations of *x* (21 distinct rotations; 17 of the 64 words do not depend on *x* at all). That cuts the schedule from about 192 instructions per hash to about 89.
- The round constant is pre-added to every word that stays fixed during a thread's loop.

`gpgsweep.ed25519_sha1_source()` writes these 80 rounds out as C, which is compiled together with the kernel, and the same code is tested locally against `hashlib` with gcc.

Files:

| File | Purpose |
|---|---|
| `sha1_core.h` | SHA-1 of one block (v1), shared by the CUDA kernel and the local C test |
| `sha1_sweep.cu` | CUDA kernels v1 and v2, compiled at run time by CuPy (NVRTC) |
| `gpgsweep.py` | Template, padding and prefix helpers, hashlib reference, v2 code generator |
| `modal_gpu.py` | Modal app: `selftest_main`, `bench_main`, `search_main` |
| `test_core.c`, `test_local.py` | Checks that need no GPU |

## Usage

Requires the `modal` CLI with a token (`~/.modal.toml`, or `modal token set`), and the `gpgforce` binary built from this repository.

```bash
# No GPU, no cost: both hash implementations vs hashlib, helpers
python3 gpu/test_local.py /tmp/gpgforce-build

# GPU correctness of v1 and v2 on a T4 (known answer, exhaustive comparison with hashlib).
# Needs an Ed25519 public key made by gpgforce and its fingerprint.
modal run gpu/modal_gpu.py::selftest_main --key-file keys/AA_public.gpg --fingerprint <its fingerprint>

# Speed of several GPU types, 60 seconds each; --compare also runs v1 for comparison
modal run gpu/modal_gpu.py::bench_main --gpus T4,L40S,H100 --seconds 60

# Real search: NAME, EMAIL and GPG_KEY_PASSWORD as for the CPU search.
# Keys are saved to keys/ in the current directory.
modal run -q gpu/modal_gpu.py::search_main --gpgforce ./gpgforce --prefix DEADBEEFCAF \
    --gpu L40S --n 8 --max-minutes 10
```

`--max-minutes` stops the search and its GPUs; it is the cost limit. `modal run` stops the app when the command ends, and `-q` hides Modal's own progress output.

### Upload bandwidth

Your machine uploads 32 bytes (one public key) per 31.5 million candidates with the default 365 day window. One L40S at 45 GH/s needs about 46 KB/s, so 8 of them need about 3 Mbit/s of upload, which is close to what a home connection offers. The driver therefore uploads from a separate thread and keeps a second batch queued for every GPU, and the progress line shows how much of the time it spends uploading. If that stays near 100%, the upload is the limit: use fewer GPUs or a longer `--max-age` (more creation times per key).

## Measured (2026-11-28)

GH/s per kernel, each pair measured in the same container one after the other, with list prices from `modal billing rates`:

| GPU | v1 | v2 | Speedup | v2 GH/s per $/hour |
|---|---|---|---|---|
| T4 | 5.0 | 7.4 | 1.48x | 12.5 |
| L4 | 8.0 | 12.4 | 1.55x | 15.5 |
| A10G | 9.6 | 14.2 | 1.47x | 12.9 |
| **L40S** | **30.6** | **45.0** | **1.47x** | **23.1** |
| A100 80 GB | 14.1 | 20.8 | 1.47x | 8.3 |
| H100 | 27.2 | 39.8 | 1.46x | 10.1 |
| H200 | 27.2 | not measured | | |
| B200 | 37.4 | 44.1 | 1.18x | 7.1 |

For comparison, the CPU search does 0.15 GH/s on an 8-core Ryzen 7 5800H, so one L40S is about 300 times faster. L40S is the best value by far; with v2 it is as fast as a B200 at a third of the price. H200 is no faster than H100, since SHA-1 uses neither its memory nor its tensor cores. On B200 the generic kernel already compiled to 56 registers instead of 80, and v2 gains less there.

Tried and dropped: 32, 64 or 128 creation times per thread differ by at most 4% (128 is the default, best or within 0.2% of best on every GPU); unrolling the per-thread loop by 2 gave nothing; forcing more resident blocks with `__launch_bounds__` made the compiler spill registers and was 3 to 17% slower.

End to end: 8x L40S found `DEADBEEFCAF` (11 hex digits) in 36 seconds with v1, and in 42 seconds with v2 for the demonstration in the main README, over a 3.6 Mbit/s uplink that was busy 80% of the time; 1x L40S found `C0FFEEC0DE`. The keys imported and signed with GnuPG 2.4. All GPU tests together, including the kernel comparison and the demonstration takes, cost about $5.

## Expected cost and time

The cost of a search hardly depends on how many GPUs share it; more GPUs only make it faster. Averages with v2 on L40S, without the roughly 30 second start of each container:

| Prefix | Average cost | Average time on 8x L40S |
|---|---|---|
| 10 | ~$0.01 | ~3 s |
| 11 | ~$0.21 | ~50 s |
| 12 | ~$3.40 | ~13 min |
| 13 | ~$54 | ~3.5 h |

Each extra digit costs 16 times more. The time to a hit varies a lot: about 1 search in 7 takes more than twice the average.
