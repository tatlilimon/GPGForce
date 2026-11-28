"""GPGForce creation time sweep on Modal GPUs.

Only public data goes to the GPU: 54 byte fingerprint inputs of Ed25519 public
keys. The GPU answers with (template index, creation time) pairs.

    modal run gpu/modal_gpu.py::selftest_main --key-file K.gpg --fingerprint FP
    modal run gpu/modal_gpu.py::bench_main --gpus T4,L4 --seconds 60 [--compare]
    modal run gpu/modal_gpu.py::search_main --gpgforce ./gpgforce --prefix P --gpu L40S --n 8

See README.md in this directory.
"""

import json
import pathlib
import threading
import time

import modal

import gpgsweep as g

HERE = pathlib.Path(__file__).parent
app = modal.App("gpgforce-gpu")

image = (
    # devel: CuPy needs the CUDA headers even for raw kernels.
    modal.Image.from_registry("nvidia/cuda:12.8.1-devel-ubuntu22.04", add_python="3.12")
    .pip_install("cupy-cuda12x", "numpy")
    # Quiet containers: no NVIDIA license banner from the image entrypoint, and no
    # warning from every GPU that gets cancelled once another one found the key.
    .entrypoint([])
    .env({"MODAL_LOGLEVEL": "ERROR"})
    .add_local_file(HERE / "sha1_core.h", "/root/gpu/sha1_core.h")
    .add_local_file(HERE / "sha1_sweep.cu", "/root/gpu/sha1_sweep.cu")
    .add_local_python_source("gpgsweep")
)

BLOCK = 256
MAX_HITS = 1 << 16

# kernel name -> CUDA function (see sha1_sweep.cu)
KERNELS = {"v1": "sweep", "v2": "sweep_ed25519"}
DEFAULT = {"kernel": "v2", "iter": 128}

_kernel_cache = {}


def _kernel(kernel: str, iters: int):
    import cupy as cp

    key = (kernel, iters)
    if key not in _kernel_cache:
        src = (pathlib.Path("/root/gpu/sha1_core.h").read_text()
               + g.ed25519_sha1_source()
               + pathlib.Path("/root/gpu/sha1_sweep.cu").read_text())
        mod = cp.RawModule(code=src, options=(f"-DITER={iters}",))
        _kernel_cache[key] = mod.get_function(KERNELS[kernel])
    return _kernel_cache[key]


def _device_name() -> str:
    import cupy as cp

    name = cp.cuda.runtime.getDeviceProperties(0)["name"]
    return name.decode() if isinstance(name, bytes) else name


class Sweeper:
    """Runs the kernel over rows of templates for one creation time window."""

    def __init__(self, newest: int, count: int, prefix: str, kernel: str = DEFAULT["kernel"],
                 iters: int = DEFAULT["iter"]):
        import cupy as cp

        self.cp = cp
        self.kernel = kernel
        self.kern = _kernel(kernel, iters)
        self.newest, self.count = newest, count
        self.targets = g.prefix_targets(prefix)
        self.hit_count = cp.zeros(1, dtype=cp.uint32)
        self.hits = cp.zeros(2 * MAX_HITS, dtype=cp.uint32)
        self.grid_x = (count + BLOCK * iters - 1) // (BLOCK * iters)

    def upload(self, templates: list):
        import numpy as np

        if self.kernel == "v2":
            rows = [g.ed25519_var_words(t) for t in templates]  # refuses other layouts
        else:
            rows = [g.block_words(g.pad_block(t)) for t in templates]
        return self.cp.asarray(np.array(rows, dtype=np.uint32))

    def info(self) -> dict:
        return {"regs": self.kern.num_regs, "spill_bytes": self.kern.local_size_bytes}

    def run(self, dev_words, base: int):
        """One launch over all uploaded rows. Returns (total hit count, hits)."""
        np_u32 = self.cp.uint32
        rows = dev_words.shape[0]
        self.hit_count.fill(0)
        t0, m0, t1, m1 = self.targets
        self.kern((self.grid_x, rows, 1), (BLOCK, 1, 1),
                  (dev_words, np_u32(base), np_u32(self.newest), np_u32(self.count),
                   np_u32(t0), np_u32(m0), np_u32(t1), np_u32(m1),
                   self.hit_count, self.hits, np_u32(MAX_HITS)))
        total = int(self.hit_count.get()[0])
        n = min(total, MAX_HITS)
        flat = self.hits[: 2 * n].get().tolist() if n else []
        return total, [(flat[2 * i], flat[2 * i + 1]) for i in range(n)]


# (kernel, ITER) combinations that the self test and bench_main --compare run.
# Results and the variants that lost (unrolling, __launch_bounds__) are in README.md.
VARIANTS = [("v1", 32), ("v2", 128)]


@app.function(image=image, gpu="T4", timeout=600)
def selftest(kat_template: bytes, kat_fingerprint: str) -> dict:
    out = {"gpu": _device_name()}
    ts = int.from_bytes(kat_template[4:8], "big")
    newest2, count2 = 1_700_000_000, 1_000_003
    tmpls2 = g.random_templates(3, newest2)
    want2 = g.sweep_reference(tmpls2, 7, newest2, count2, "AB")
    newest3, count3 = 1_764_320_000, 365 * 86400
    tmpls3 = g.random_templates(64, newest3)

    for kernel, iters in VARIANTS:
        name = f"{kernel}/iter{iters}"
        opts = {"kernel": kernel, "iters": iters}

        # 1. Known answer: the kernel must find the creation time of a real key.
        s = Sweeper(newest=ts + 5000, count=10007, prefix=kat_fingerprint[:16], **opts)
        total, hits = s.run(s.upload([kat_template]), base=42)
        assert (total, hits) == (1, [(42, ts)]), (name, total, hits)

        # 2. Exhaustive comparison with hashlib: 3 templates, a window that is not
        # a multiple of the per-block span, many hits.
        s = Sweeper(newest=newest2, count=count2, prefix="AB", **opts)
        total, hits = s.run(s.upload(tmpls2), base=7)
        assert total == len(hits) == len(want2) and set(hits) == want2, (name, total, len(want2))

        # 3. Full-size window, every hit re-checked with hashlib.
        s = Sweeper(newest=newest3, count=count3, prefix="C0FFEE0", **opts)
        total, hits = s.run(s.upload(tmpls3), base=0)
        assert total == len(hits)
        for row, hts in hits:
            assert g.fingerprint(tmpls3[row], hts).startswith("C0FFEE0"), name
            assert newest3 - count3 < hts <= newest3, name
        out[name] = (f"ok: known answer, exhaustive {len(want2)} hits, "
                     f"random window {total} hits (expected ~{64 * count3 / 16**7:.1f})")
    return out


def _bench_one(seconds: float, rows: int, kernel: str, iters: int) -> dict:
    newest, count = 1_764_320_000, 365 * 86400
    s = Sweeper(newest=newest, count=count, prefix="ABCDEF", kernel=kernel, iters=iters)
    s.run(s.upload(g.random_templates(rows, newest)), 0)  # compile and warm up
    per_launch = rows * count
    launches = hits = 0
    start = time.perf_counter()
    while time.perf_counter() - start < seconds:
        # Fresh templates per launch keep the hit counts independent.
        total, _ = s.run(s.upload(g.random_templates(rows, newest)), 0)
        hits += total
        launches += 1
    elapsed = time.perf_counter() - start
    candidates = launches * per_launch
    return {"variant": f"{kernel}/iter{iters}", "rate": candidates / elapsed,
            # A 6 digit prefix hits once per 16^6 candidates; a big gap would mean
            # the kernel skips work.
            "hits": hits, "expected_hits": candidates / 16**6,
            "launch_ms": 1000 * elapsed / launches, **s.info()}


@app.function(image=image, gpu="T4", timeout=900)
def bench(seconds: float = 60.0, variants: list | None = None, rows: int = 128) -> dict:
    """Runs each variant in turn on the same GPU, then the first one again to
    show how much the clock drifted while warming up."""
    variants = variants or [tuple(DEFAULT.values())]
    runs = [_bench_one(seconds, rows, *v) for v in variants]
    if len(variants) > 1:
        again = _bench_one(seconds, rows, *variants[0])
        again["variant"] += " (again)"
        runs.append(again)
    return {"gpu": _device_name(), "runs": runs}


@app.function(image=image, gpu="L40S", timeout=600)
def search_batch(keys: bytes, base: int, newest: int, count: int, prefix: str) -> dict:
    """Sweep Ed25519 public keys (n*32 bytes, key indexes base..base+n-1); stops
    at the first launch with a hit."""
    tmpls = g.templates_from_pubkeys(keys, newest)
    s = Sweeper(newest=newest, count=count, prefix=prefix)
    rows = 128
    start = time.perf_counter()
    done, hits = 0, []
    for i in range(0, len(tmpls), rows):
        chunk = tmpls[i:i + rows]
        _, hits = s.run(s.upload(chunk), base + i)
        done += len(chunk)
        if hits:
            break
    return {"hits": hits, "templates_done": done, "seconds": time.perf_counter() - start,
            "gpu": _device_name()}


# GH/s of the default kernel (v2) measured by bench_main on 2026-11-28, used to
# size batches. H200 was not measured with v2; it matched H100 with v1.
RATES = {"T4": 7.4, "L4": 12.4, "A10G": 14.2, "L40S": 45.0, "A100-40GB": 20.8, "A100-80GB": 20.8,
         "H100": 39.8, "H200": 39.8, "B200": 44.6}


def _read_exact(f, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = f.read(n - len(buf))
        if not chunk:
            raise RuntimeError("gpgforce closed its output")
        buf += chunk
    return bytes(buf)


@app.local_entrypoint()
def search_main(gpgforce: str, prefix: str, gpu: str = "L40S", n: int = 8, max_age: int = 365,
                batch_seconds: float = 45.0, max_minutes: float = 15.0):
    """Real search: keys stay in the local gpgforce -gpu-pipe process."""
    import subprocess
    import sys

    prefix = prefix.upper()
    g.prefix_targets(prefix)  # validates
    proc = subprocess.Popen([gpgforce, "-gpu-pipe", "-max-age", str(max_age), prefix],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    assert proc.stdin is not None and proc.stdout is not None
    while True:  # lines before the handshake (e.g. a missing .env notice) are just shown
        line = proc.stdout.readline().decode()
        if not line:
            raise SystemExit("gpgforce exited before the handshake")
        if line.startswith("ready "):
            break
        print("gpgforce:", line.rstrip(), file=sys.stderr)
    _, newest, count = line.split()
    newest, count = int(newest), int(count)

    per_call = max(1, int(RATES.get(gpu, 10.0) * 1e9 * batch_seconds / count))
    next_index = 0
    pipe_lock = threading.Lock()  # the gpgforce pipe is shared with the uploader thread

    def fetch(k: int):
        nonlocal next_index
        with pipe_lock:
            start = next_index
            next_index += k
            proc.stdin.write(f"templates {start} {k}\n".encode())
            proc.stdin.flush()
            return start, _read_exact(proc.stdout, k * g.TEMPLATE_LEN)

    # The upload from a home connection is the slow part (about 3.5 Mbit/s here;
    # 8 L40S need about 2.9). So only the 32 byte public keys are sent, and an
    # uploader thread keeps up to two batches per GPU queued or running while
    # this thread only collects results. The first round is a quarter size so
    # that every GPU starts within seconds.
    fn = search_batch.with_options(gpu=gpu, max_containers=n)
    inflight = {}
    inflight_lock = threading.Lock()
    slots = threading.Semaphore(2 * n)
    stop = threading.Event()
    upload_seconds = [0.0]
    upload_errors = []

    def uploader():
        k, launched = max(1, per_call // 4), 0
        try:
            while True:
                slots.acquire()
                if stop.is_set():
                    return
                start, blob = fetch(k)
                keys = g.ed25519_pubkeys(blob, newest)
                t = time.time()
                call = fn.spawn(keys, start, newest, count, prefix)
                upload_seconds[0] += time.time() - t
                with inflight_lock:
                    inflight[call] = (start, keys)
                launched += 1
                if launched == n:
                    k = per_call
        except Exception as e:  # reported by the main loop
            upload_errors.append(e)

    expected = 16 ** len(prefix)
    print(f"{n}x {gpu}, {per_call} keys per batch, window {count} s, "
          f"expected {expected:.3g} candidates", flush=True)
    t0 = time.time()
    up = threading.Thread(target=uploader, daemon=True)
    up.start()

    def report(now):
        el = max(now - t0, 1e-9)
        return (f"swept {swept:.3g} ({swept / expected:.2f}x expected), "
                f"{swept / el / 1e9:.0f} GH/s in total, uploading {min(1, upload_seconds[0] / el):.0%} of the time")

    last_report = t0
    swept = failures = 0
    result = None
    try:
        while result is None:
            if upload_errors:
                raise upload_errors[0]
            if time.time() - t0 > max_minutes * 60:
                print("time limit reached, stopping", flush=True)
                break
            with inflight_lock:
                calls = list(inflight)
            for call in calls:
                try:
                    r = call.get(timeout=0)
                except TimeoutError:  # builtin: not finished yet
                    continue
                except Exception as e:
                    with inflight_lock:
                        inflight.pop(call)
                    slots.release()
                    failures += 1
                    print(f"batch failed ({failures}): {e!r}", flush=True)
                    if failures > 3:
                        raise
                    continue
                with inflight_lock:
                    start, keys = inflight.pop(call)
                slots.release()
                swept += r["templates_done"] * count
                for idx, ts in r["hits"]:
                    tmpl = g.ed25519_template(keys[(idx - start) * 32:(idx - start + 1) * 32], newest)
                    if g.fingerprint(tmpl, ts).startswith(prefix):  # re-check on the CPU
                        result = (idx, ts, r["gpu"])
                        break
                if result:
                    break
            now = time.time()
            if result is None and now - last_report >= 15:
                last_report = now
                print(f"  {now - t0:5.0f}s  {report(now)}", flush=True)
            time.sleep(1)
    finally:
        stop.set()
        slots.release()  # wake the uploader if it waits for a slot
        up.join(timeout=60)  # an upload in progress finishes first
        with inflight_lock:
            for call in inflight:
                call.cancel()

    if result is None:
        proc.stdin.close()
        proc.wait()
        raise SystemExit(f"no hit after {time.time() - t0:.0f}s, swept {swept:.3g}")
    idx, ts, gpu_name = result
    with pipe_lock:
        proc.stdin.write(f"hit {idx} {ts}\n".encode())
        proc.stdin.flush()
    reply = proc.stdout.readline().decode().strip()
    proc.wait()
    print(f"hit on {gpu_name}: key {idx}, ts {ts}; gpgforce: {reply}")
    print(f"wall {time.time() - t0:.0f}s, {report(time.time())}", flush=True)


@app.local_entrypoint()
def selftest_main(key_file: str, fingerprint: str):
    tmpl = g.template_from_public_key_file(key_file)
    print(json.dumps(selftest.remote(tmpl, fingerprint), indent=2))


@app.local_entrypoint()
def bench_main(gpus: str = "T4", seconds: float = 60.0, compare: bool = False):
    """--compare runs all VARIANTS on every GPU; otherwise only the default kernel."""
    variants = VARIANTS if compare else None
    calls = {name: bench.with_options(gpu=name).spawn(seconds, variants) for name in gpus.split(",")}
    for name, call in calls.items():
        try:
            r = call.get()
        except Exception as e:  # report and continue with the other GPUs
            print(json.dumps({"requested": name, "error": repr(e)}))
            continue
        r["requested"] = name
        print(json.dumps(r))
