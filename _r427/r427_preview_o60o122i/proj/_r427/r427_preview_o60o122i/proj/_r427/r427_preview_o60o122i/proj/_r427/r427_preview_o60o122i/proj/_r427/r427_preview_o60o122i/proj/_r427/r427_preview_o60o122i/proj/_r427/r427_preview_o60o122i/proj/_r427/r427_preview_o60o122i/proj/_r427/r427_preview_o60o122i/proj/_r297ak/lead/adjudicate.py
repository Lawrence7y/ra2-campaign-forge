#!/usr/bin/env python3
"""R297AK lead adjudication: resolve Card A H1 versus Card B H2 caller-vptr conflict."""
from pathlib import Path
import hashlib
import struct
import re
import collections
import bisect

root = Path("/home/t628/projects/ra2-campaign-forge")
tsv = root / "_r281_lead/insn.tsv"
rows = []
for line in open(tsv, encoding="utf-8", errors="replace"):
    p = line.rstrip("\n").split("\t")
    if len(p) < 4:
        continue
    try:
        rows.append((int(p[0], 16), p[1], p[2], p[3]))
    except ValueError:
        continue
addrs = [r[0] for r in rows]
ret_idx = [i for i, r in enumerate(rows) if r[2].startswith("ret")]


def body_of(idx):
    li = bisect.bisect_right(ret_idx, idx) - 1
    start_i = ret_idx[li] + 1 if li >= 0 else 0
    end_i = ret_idx[li + 1] if li + 1 < len(ret_idx) else len(rows) - 1
    return start_i, end_i


edges = collections.defaultdict(list)
for a, b, m, o in rows:
    if len(b) == 10 and b[:2] in ("e8", "e9"):
        disp = struct.unpack("<i", bytes.fromhex(b[2:]))[0]
        edges[(a + 5 + disp) & 0xffffffff].append(a)

VPTR = re.compile(r"^dword ptr \[[^\]]+\], 0x(7[e-f][0-9a-f]{4}|80[0-9a-f]{4})$")
IMMST = re.compile(r"^dword ptr \[[^\]]+\], 0x([0-9a-f]+)$")


def vptr_stores(start_i, end_i):
    out = []
    for i in range(start_i, end_i + 1):
        a, b, m, o = rows[i]
        if m != "mov":
            continue
        mm = IMMST.match(o)
        if not mm:
            continue
        lit = int(mm.group(1), 16)
        if 0x7e0000 <= lit <= 0x810000:
            out.append((a, lit))
    return out


# 34 stores -> 30 bodies
ST = re.compile(r"^byte ptr \[(eax|ecx|edi|edx|esi) \+ 0x2d\], (0x[0-9a-f]+|[0-9]+|[a-z]{2})$")
store_rows = [(i, r) for i, r in enumerate(rows) if r[2] == "mov" and ST.match(r[3])]
bodies = {}
for i, r in store_rows:
    s, e = body_of(i)
    bodies.setdefault(s, e)
print("store_rows", len(store_rows), "distinct_bodies", len(bodies))
with_vp = [s for s in bodies if vptr_stores(s, bodies[s])]
print("writer_bodies_with_local_vptr", len(with_vp), [hex(rows[s][0]) for s in with_vp])

# direct callers of the two wrappers, and vptr stores in each caller body
callers = sorted(set(edges[0x723ea0] + edges[0x723eb0]))
caller_bodies = {}
for va in callers:
    i = bisect.bisect_left(addrs, va)
    s, e = body_of(i)
    caller_bodies.setdefault(s, e)
print("direct_callers", len(callers), "caller_bodies", len(caller_bodies))
for s in sorted(caller_bodies):
    vp = vptr_stores(s, caller_bodies[s])
    print("CALLER_BODY", hex(rows[s][0]), hex(rows[caller_bodies[s]][0]),
          "vptr_stores", len(vp), [hex(x[0]) for x in vp[:6]])

# the disputed 0x4b74a7 caller body
i = bisect.bisect_left(addrs, 0x4b74a7)
s, e = body_of(i)
vp = vptr_stores(s, e)
print("DISPUTE_0x4b74a7 body", hex(rows[s][0]), hex(rows[e][0]), "rows", e - s + 1,
      "vptr_stores", len(vp), [hex(x[0]) for x in vp[:20]])

# Card A claim: 0x4b6c2c body contains 18 vptr stores
i2 = bisect.bisect_left(addrs, 0x4b6c2c)
s2, e2 = body_of(i2)
vp2 = vptr_stores(s2, e2)
print("CLAIM_0x4b6c2c body", hex(rows[s2][0]), hex(rows[e2][0]), "rows", e2 - s2 + 1,
      "vptr_stores", len(vp2), [hex(x[0]) for x in vp2[:20]])

# 0x723e9e body in-range edges vs exact-start edges
i3 = bisect.bisect_left(addrs, 0x723e9e)
s3, e3 = body_of(i3)
lo, hi = rows[s3][0], rows[e3][0]
inrange = []
exact = []
for tgt, srcs in edges.items():
    for src in srcs:
        if lo <= tgt <= hi:
            inrange.append((src, tgt))
        if tgt == lo:
            exact.append(src)
print("BODY_723e9e", hex(lo), hex(hi), "inrange_edges", len(inrange),
      "exact_start_edges", len(exact))
print("INRANGE_CALLERS", sorted(set(hex(x[0]) for x in inrange))[:30])

# controls
print("TSV_SHA256", hashlib.sha256(tsv.read_bytes()).hexdigest())
print("ROWS", len(rows))
