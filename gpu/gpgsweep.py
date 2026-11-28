"""Pure Python helpers shared by the Modal app and the local tests.

Nothing here needs a GPU: hashlib is the reference the CUDA kernel is checked
against.
"""

import hashlib
import os
import struct

# v4 EdDSA (legacy) public key packet as hashed for the fingerprint:
# 0x99 | len=51 | version 4 | creation time | algo 22 | OID len 9 | OID ed25519
# | MPI bit count 263 | 0x40 | 32 byte public key  -> 54 bytes, one SHA-1 block.
ED25519_OID = bytes.fromhex("2b06010401da470f01")
ED25519_HEADER = b"\x99\x00\x33\x04"
TEMPLATE_LEN = 54


def ed25519_template(pub: bytes, created: int) -> bytes:
    if len(pub) != 32:
        raise ValueError("ed25519 public key must be 32 bytes")
    return (ED25519_HEADER + struct.pack(">I", created) + b"\x16\x09" + ED25519_OID
            + b"\x01\x07\x40" + pub)


def ed25519_pubkeys(blob: bytes, created: int) -> bytes:
    """The 32 byte public keys of concatenated templates, which must all be
    Ed25519 templates with this creation time. Only these keys are uploaded,
    since the rest of every template is the same."""
    if len(blob) % TEMPLATE_LEN:
        raise ValueError("template blob length is not a multiple of 54")
    keys = []
    for i in range(0, len(blob), TEMPLATE_LEN):
        t = blob[i:i + TEMPLATE_LEN]
        if ed25519_template(t[22:], created) != t:
            raise ValueError(f"template {i // TEMPLATE_LEN} is not an Ed25519 template created at {created}")
        keys.append(t[22:])
    return b"".join(keys)


def templates_from_pubkeys(keys: bytes, created: int) -> list:
    return [ed25519_template(keys[i:i + 32], created) for i in range(0, len(keys), 32)]


def pad_block(msg: bytes) -> bytes:
    """SHA-1 padding for a message that fits in one block (at most 55 bytes)."""
    if len(msg) > 55:
        raise ValueError("message does not fit in one SHA-1 block")
    return msg + b"\x80" + b"\x00" * (55 - len(msg)) + struct.pack(">Q", len(msg) * 8)


def block_words(block: bytes) -> list:
    return list(struct.unpack(">16I", block))


def with_creation_time(template: bytes, ts: int) -> bytes:
    return template[:4] + struct.pack(">I", ts) + template[8:]


def fingerprint(template: bytes, ts: int) -> str:
    return hashlib.sha1(with_creation_time(template, ts)).hexdigest().upper()


def prefix_targets(prefix: str):
    """(t0, m0, t1, m1) so that a digest matches when
    (h0 & m0) == t0 and (h1 & m1) == t1. Supports up to 16 hex digits."""
    p = prefix.upper()
    if not 1 <= len(p) <= 16 or any(c not in "0123456789ABCDEF" for c in p):
        raise ValueError("prefix must be 1 to 16 hex digits")
    bits = 4 * len(p)
    mask = ((1 << bits) - 1) << (64 - bits)
    value = int(p.ljust(16, "0"), 16) & mask
    return value >> 32, mask >> 32, value & 0xFFFFFFFF, mask & 0xFFFFFFFF


def random_templates(n: int, created: int) -> list:
    """Realistic but throwaway templates (random 32 byte keys) for benchmarks."""
    return [ed25519_template(os.urandom(32), created) for _ in range(n)]


def sweep_reference(templates: list, base: int, newest: int, count: int, prefix: str) -> set:
    """Every (template index, creation time) the kernel must report."""
    p = prefix.upper()
    hits = set()
    for row, tmpl in enumerate(templates):
        for off in range(count):
            ts = newest - off
            if fingerprint(tmpl, ts).startswith(p):
                hits.add((base + row, ts))
    return hits


# --- Generated SHA-1 for Ed25519 templates (kernel v2) ----------------------
#
# In an Ed25519 template only words 5..13 of the block (the public key) differ
# between keys, words 0, 2, 3, 4, 14 and 15 are the same for every key, and
# word 1 (the creation time x) changes per candidate. The message schedule is
# linear (XOR and rotate), so every schedule word splits into
#     W[t] = C[t] ^ D[t]
# where C[t] is the schedule of the block with W1 = 0 (per key, computed once
# per thread) and D[t] is the schedule of a block that is zero except W1 = x,
# which is an XOR of rotations of x. ed25519_sha1_source() writes the 80 rounds
# out with those expressions, and folds the round constant K into the words
# that stay fixed during a thread's loop.

SHA1_IV = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
SHA1_K = [0x5A827999] * 20 + [0x6ED9EBA1] * 20 + [0x8F1BBCDC] * 20 + [0xCA62C1D6] * 20
ED25519_VAR_WORDS = range(5, 14)  # words holding the public key
ED25519_FIXED_WORDS = (0, 2, 3, 4, 14, 15)


def ed25519_fixed_words() -> dict:
    words = block_words(pad_block(ed25519_template(bytes(32), 0)))
    return {i: words[i] for i in ED25519_FIXED_WORDS}


def w1_rotations() -> list:
    """D[t] as the set of rotation amounts of x whose XOR it is."""
    d = [frozenset() for _ in range(80)]
    d[1] = frozenset([0])
    for t in range(16, 80):
        s = set()
        for k in (3, 8, 14, 16):
            s ^= set(d[t - k])
        d[t] = frozenset((r + 1) % 32 for r in s)
    return d


def ed25519_sha1_source() -> str:
    fixed = ed25519_fixed_words()
    d = w1_rotations()
    rots = sorted(set().union(*d[16:]))
    out = ["// Generated by gpgsweep.ed25519_sha1_source(). Needs sha1_core.h.", ""]

    # Per key: v = words 5..13, C[t-16] = schedule word t with W1 = 0. Afterwards
    # K is added to the words the rounds use as they are.
    out.append("SHA1_FN void sha1_ed25519_schedule(u32 v[9], u32 C[64])")
    out.append("{")
    out.append("    u32 w[80];")
    for i in range(16):
        if i in fixed:
            out.append(f"    w[{i}] = 0x{fixed[i]:08X}u;")
        elif i == 1:
            out.append("    w[1] = 0u;")
        else:
            out.append(f"    w[{i}] = v[{i - 5}];")
    out.append("#ifdef __CUDACC__\n#pragma unroll\n#endif")
    out.append("    for (int t = 16; t < 80; t++)")
    out.append("        w[t] = SHA1_ROTL(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1);")
    for t in ED25519_VAR_WORDS:
        out.append(f"    v[{t - 5}] += 0x{SHA1_K[t]:08X}u;")
    for t in range(16, 80):
        k = "" if d[t] else f" + 0x{SHA1_K[t]:08X}u"
        out.append(f"    C[{t - 16}] = w[{t}]{k};")
    out.append("}")
    out.append("")

    out.append("SHA1_FN void sha1_ed25519_h01(const u32 v[9], const u32 C[64], u32 x, u32 *h0, u32 *h1)")
    out.append("{")
    for r in rots:
        out.append(f"    const u32 x{r} = SHA1_ROTL(x, {r});")
    a, b, c, dd, e = SHA1_IV
    out.append(f"    u32 a = 0x{a:08X}u, b = 0x{b:08X}u, c = 0x{c:08X}u, d = 0x{dd:08X}u, e = 0x{e:08X}u, tmp;")
    for t in range(80):
        if t < 20:
            f = "(d ^ (b & (c ^ d)))"
        elif t < 40 or t >= 60:
            f = "(b ^ c ^ d)"
        else:
            f = "((b & c) | (d & (b | c)))"
        if t in fixed:
            kw = f"0x{(SHA1_K[t] + fixed[t]) & 0xFFFFFFFF:08X}u"
        elif t == 1:
            kw = f"0x{SHA1_K[1]:08X}u + x"
        elif t < 16:
            kw = f"v[{t - 5}]"
        elif not d[t]:
            kw = f"C[{t - 16}]"
        else:
            terms = " ^ ".join([f"C[{t - 16}]"] + [f"x{r}" if r else "x" for r in sorted(d[t])])
            kw = f"0x{SHA1_K[t]:08X}u + ({terms})"
        out.append(f"    tmp = SHA1_ROTL(a, 5) + {f} + e + {kw}; "
                   "e = d; d = c; c = SHA1_ROTL(b, 30); b = a; a = tmp;")
    out.append(f"    *h0 = a + 0x{SHA1_IV[0]:08X}u;")
    out.append(f"    *h1 = b + 0x{SHA1_IV[1]:08X}u;")
    out.append("}")
    return "\n".join(out) + "\n"


def ed25519_var_words(template: bytes) -> list:
    """Words 5..13 of the padded block; refuses blocks whose fixed words differ."""
    words = block_words(pad_block(template))
    fixed = ed25519_fixed_words()
    if any(words[i] != v for i, v in fixed.items()):
        raise ValueError("not an Ed25519 v4 fingerprint template")
    return words[5:14]


def template_from_public_key_file(path: str) -> bytes:
    """Fingerprint input of the first (primary) key packet in a binary .gpg file."""
    data = open(path, "rb").read()
    tag = data[0]
    if tag & 0x40:  # new format
        if tag & 0x3F != 6:
            raise ValueError("first packet is not a public key")
        first = data[1]
        if first < 192:
            length, off = first, 2
        elif first < 224:
            length, off = ((first - 192) << 8) + data[2] + 192, 3
        else:
            raise ValueError("unsupported packet length encoding")
    else:  # old format
        if (tag >> 2) & 0xF != 6:
            raise ValueError("first packet is not a public key")
        ltype = tag & 3
        if ltype == 0:
            length, off = data[1], 2
        elif ltype == 1:
            length, off = struct.unpack(">H", data[1:3])[0], 3
        else:
            raise ValueError("unsupported packet length encoding")
    body = data[off:off + length]
    return b"\x99" + struct.pack(">H", length) + body
