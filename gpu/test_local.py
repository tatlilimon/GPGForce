"""Local checks without a GPU.

    python3 -I gpu/test_local.py <build-dir> [<public-key.gpg> <fingerprint>]

Compiles sha1_core.h through test_core.c with gcc into <build-dir> and checks
it against hashlib; checks the template and prefix helpers. With a public key
file and its known fingerprint, also checks the template extraction.
"""

import hashlib
import os
import random
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gpgsweep as g  # noqa: E402


def build(build_dir: str) -> str:
    os.makedirs(build_dir, exist_ok=True)
    with open(os.path.join(build_dir, "sha1_ed25519_gen.h"), "w") as f:
        f.write(g.ed25519_sha1_source())
    exe = os.path.join(build_dir, "test_core")
    subprocess.run(["gcc", "-O2", "-Wall", "-Werror", "-I", HERE, "-I", build_dir, "-o", exe,
                    os.path.join(HERE, "test_core.c")], check=True)
    return exe


def check_ed25519_kernel(exe: str) -> None:
    """The generated v2 hash (schedule split into C and rotations of x) against hashlib."""
    cases = []
    for _ in range(3000):
        t = g.ed25519_template(os.urandom(32), 0)
        cases.append((t, random.randint(0, 2**32 - 1)))
    cases += [(g.ed25519_template(bytes(32), 0), 0), (g.ed25519_template(b"\xff" * 32, 0), 2**32 - 1)]
    inp = "".join("".join(f"{w:08x}" for w in g.ed25519_var_words(t)) + f"{ts:08x}\n" for t, ts in cases)
    out = subprocess.run([exe, "ed25519"], input=inp, capture_output=True, text=True,
                         check=True).stdout.split()
    assert len(out) == len(cases), (len(out), len(cases))
    for (t, ts), got in zip(cases, out):
        want = hashlib.sha1(g.with_creation_time(t, ts)).hexdigest()[:16]
        assert got == want, (t.hex(), ts, got, want)
    try:
        g.ed25519_var_words(b"\x99\x00\x33\x05" + bytes(50))  # version 5: not ours
    except ValueError:
        pass
    else:
        raise AssertionError("non-Ed25519 template accepted")
    print(f"generated Ed25519 SHA-1 matches hashlib on {len(cases)} keys")


def check_core(exe: str) -> None:
    msgs = [os.urandom(random.randint(0, 55)) for _ in range(2000)]
    msgs += [g.ed25519_template(os.urandom(32), random.randint(0, 2**32 - 1)) for _ in range(2000)]
    msgs += [b"", b"abc", b"\xff" * 55]
    inp = "".join(g.pad_block(m).hex() + "\n" for m in msgs)
    out = subprocess.run([exe, "block"], input=inp, capture_output=True, text=True,
                         check=True).stdout.split()
    assert len(out) == len(msgs), (len(out), len(msgs))
    for m, got in zip(msgs, out):
        want = hashlib.sha1(m).hexdigest()[:16]
        assert got == want, (m.hex(), got, want)
    print(f"sha1_core.h matches hashlib on {len(msgs)} blocks")


def check_helpers() -> None:
    assert g.prefix_targets("DEADBEEF") == (0xDEADBEEF, 0xFFFFFFFF, 0, 0)
    assert g.prefix_targets("ABC") == (0xABC00000, 0xFFF00000, 0, 0)
    assert g.prefix_targets("0123456789") == (0x01234567, 0xFFFFFFFF, 0x89000000, 0xFF000000)
    assert g.prefix_targets("F" * 16) == (0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF)
    for bad in ["", "G", "1" * 17]:
        try:
            g.prefix_targets(bad)
        except ValueError:
            continue
        raise AssertionError(f"prefix {bad!r} accepted")

    t = g.ed25519_template(bytes(range(32)), 0x01020304)
    assert len(t) == g.TEMPLATE_LEN and t[4:8] == b"\x01\x02\x03\x04"
    assert g.with_creation_time(t, 0x0A0B0C0D)[4:8] == b"\x0a\x0b\x0c\x0d"
    block = g.pad_block(t)
    assert len(block) == 64 and g.block_words(block)[1] == 0x01020304 and block[-2:] == b"\x01\xb0"

    # Only the 32 byte public keys travel to Modal; the GPU side rebuilds the
    # templates, and anything that is not an Ed25519 template at that time is refused.
    pubs = [os.urandom(32) for _ in range(3)]
    blob = b"".join(g.ed25519_template(p, 1_700_000_000) for p in pubs)
    keys = g.ed25519_pubkeys(blob, 1_700_000_000)
    assert keys == b"".join(pubs)
    assert g.templates_from_pubkeys(keys, 1_700_000_000) == [blob[i:i + 54] for i in range(0, 162, 54)]
    for bad_blob, created in [(blob, 1_700_000_001), (blob[:-1], 1_700_000_000),
                              (b"\x98" + blob[1:], 1_700_000_000)]:
        try:
            g.ed25519_pubkeys(bad_blob, created)
        except ValueError:
            continue
        raise AssertionError("bad template blob accepted")

    # The reference sweep agrees with a direct scan.
    tmpls = g.random_templates(2, 1_700_000_000)
    hits = g.sweep_reference(tmpls, 10, 1_700_000_000, 3000, "A")
    direct = {(10 + r, 1_700_000_000 - o) for r in range(2) for o in range(3000)
              if g.fingerprint(tmpls[r], 1_700_000_000 - o).startswith("A")}
    assert hits == direct and 250 < len(hits) < 500, len(hits)
    print("helper checks passed")


def check_key_file(path: str, fp: str) -> None:
    t = g.template_from_public_key_file(path)
    assert len(t) == g.TEMPLATE_LEN, len(t)
    ts = int.from_bytes(t[4:8], "big")
    assert g.fingerprint(t, ts) == fp.upper(), (g.fingerprint(t, ts), fp)
    print(f"template of {os.path.basename(path)} reproduces {fp} at ts={ts}")


if __name__ == "__main__":
    exe = build(sys.argv[1])
    check_core(exe)
    check_ed25519_kernel(exe)
    check_helpers()
    if len(sys.argv) == 4:
        check_key_file(sys.argv[2], sys.argv[3])
