#!/usr/bin/env python3
"""R297AK lead rule-D recomputation from raw PE bytes and insn.tsv only."""
from pathlib import Path
import hashlib
import struct
import re
import collections
import bisect
import pefile

root = Path("/home/t628/projects/ra2-campaign-forge")
tsv = root / "_r281_lead/insn.tsv"
exe = root / "ra2bench/gamemd.exe"
data = exe.read_bytes()
pe = pefile.PE(str(exe), fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
secs = [
    (s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData),
     s.PointerToRawData, s.SizeOfRawData,
     s.Name.rstrip(b"\0").decode("ascii", "replace"))
    for s in pe.sections
]


def va_bytes(va, size):
    rva = va - ib
    for v, vs, pr, rs, nm in secs:
        if v <= rva and rva + size <= v + vs:
            o = pr + rva - v
            assert o + size <= pr + rs, (hex(va), nm)
            return data[o:o + size], nm
    raise KeyError(hex(va))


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


def idx(va):
    return bisect.bisect_left(addrs, va)


edges = collections.defaultdict(list)
ops = collections.defaultdict(list)
for a, b, m, o in rows:
    if len(b) == 10 and b[:2] in ("e8", "e9"):
        disp = struct.unpack("<i", bytes.fromhex(b[2:]))[0]
        edges[(a + 5 + disp) & 0xffffffff].append(a)
    for tok in o.replace(",", " ").split():
        try:
            ops[int(tok, 16)].append(a)
        except ValueError:
            pass

checks = []


def ck(cond, label, detail=""):
    ok = bool(cond)
    checks.append((ok, label, detail))
    print(("PASS" if ok else "FAIL"), label, detail)


ck(hashlib.sha256(tsv.read_bytes()).hexdigest()
   == "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
   "tsv_sha256")
ck(hashlib.sha256(data).hexdigest()
   == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
   "exe_sha256")
ck(len(rows) == 1392706, "tsv_rows", str(len(rows)))
b, sec = va_bytes(0x40100a, 5)
ck(b.hex() == "e8f1600000"
   and (0x40100a + 5 + struct.unpack("<i", b[1:])[0]) == 0x407100,
   "positive_control", sec + ":" + b.hex())
b, sec = va_bytes(0x6d024e, 1)
ck(b == b"\x8b", "negative_control", sec + ":" + b.hex())

for va, val, n in ((0x723ea0, 1, 10), (0x723eb0, 0, 9)):
    i = idx(va)
    body = rows[i:i + 3]
    got = " ".join(r[1] for r in body)
    want = "%s %s %s" % ("8b01", "c6412d%02x" % val, "ff6048")
    ck(got == want, "wrapper_%x_bytes" % va, got)
    ck(len(edges[va]) == n, "wrapper_%x_decoded_edges" % va,
       "%d edges: %s" % (len(edges[va]), ",".join(hex(x) for x in edges[va])))
    ck(len(ops[va]) == n, "wrapper_%x_operand_rows" % va, str(len(ops[va])))
    ck(len(edges[va + 1]) == 0 and len(ops[va + 1]) == 0,
       "fake_%x_zero" % (va + 1), "edges=%d rows=%d" % (len(edges[va + 1]), len(ops[va + 1])))
ck(len(edges[0x6d1770]) == 0, "dispatch_6d1770_zero_edges", str(len(edges[0x6d1770])))
ck(len(edges[0x6d0a20]) == 0, "method_6d0a20_zero_edges", str(len(edges[0x6d0a20])))

i = idx(0x6d0a20)
end = next(x for x in range(i, len(rows)) if rows[x][2].startswith("ret"))
body = rows[i:end + 1]
ck(addrs[i - 1] == 0x6d0a1f, "method_prev_nop", hex(addrs[i - 1]))
ck(body[-1][0] == 0x6d0e44 and body[-1][1] == "c20400",
   "method_ret", "%x:%s" % (body[-1][0], body[-1][1]))
ck(len(body) == 354, "method_body_rows", str(len(body)))
b, sec = va_bytes(0x6d0a20, 16)
ck(b[:3] == b"\x83\xec\x3c", "method_entry_bytes", sec + ":" + b[:8].hex())
ck(sum(1 for r in body if "0x2d" in r[3]) == 0, "method_2d_operands", "0")
stk = [r for r in body if "[esp + 0x50]" in r[3]]
ck(len(stk) == 4, "method_stack_0x50_reads",
   str(len(stk)) + ":" + ",".join(hex(r[0]) for r in stk))

for va, opcnt in ((0x7e195c, 4), (0x7edfac, 2), (0x7f108c, 1)):
    ck(len(ops[va]) == opcnt, "table_%x_operand_rows" % va, str(len(ops[va])))
    rawcnt = data.count(struct.pack("<I", va))
    ck(rawcnt == opcnt, "table_%x_raw_dwords" % va, str(rawcnt))
    s0, _ = va_bytes(va, 4)
    s48, _ = va_bytes(va + 0x48, 4)
    ck(struct.unpack("<I", s0)[0] == 0x6d1770,
       "table_%x_slot0" % va, s0.hex())
    ck(struct.unpack("<I", s48)[0] == 0x6d0a20,
       "table_%x_slot48" % va, s48.hex())

imm = re.compile(r"^byte ptr \[(eax|ecx|edi|edx|esi) \+ 0x2d\], (0x[0-9a-f]+|[0-9]+)$")
reg = re.compile(r"^byte ptr \[(eax|ecx|edi|edx|esi) \+ 0x2d\], ([a-z]{2})$")
ci = collections.Counter()
cr = collections.Counter()
stores = []
for a, b, m, o in rows:
    if m != "mov":
        continue
    mi = imm.match(o)
    if mi:
        ci[mi.group(1)] += 1
        stores.append((a, mi.group(1), "imm", mi.group(2)))
        continue
    mr = reg.match(o)
    if mr:
        cr[mr.group(1)] += 1
        stores.append((a, mr.group(1), "reg", mr.group(2)))
ck(sum(ci.values()) == 9 and sum(cr.values()) == 25,
   "store_forms_immediate_register", "imm=%d reg=%d" % (sum(ci.values()), sum(cr.values())))
groups = {k: ci[k] + cr[k] for k in ("eax", "ecx", "edi", "edx", "esi")}
ck(groups == {"eax": 2, "ecx": 4, "edi": 2, "edx": 1, "esi": 25},
   "store_base_groups", str(groups))
ck(len(stores) == 34, "store_total", str(len(stores)))
fake = [r for r in rows if r[2] == "mov"
        and re.search(r"byte ptr \[(eax|ecx|edi|edx|esi) \+ 0x2e\],", r[3])]
ck(len(fake) == 6 and len(fake) != len(stores),
   "fake_0x2e_control", "fake=%d real=%d" % (len(fake), len(stores)))

np_ = sum(1 for ok, _, _ in checks if ok)
print("SUMMARY %d / %d PASS" % (np_, len(checks)))
print("EXE_SHA256", hashlib.sha256(data).hexdigest())
print("TSV_SHA256", hashlib.sha256(tsv.read_bytes()).hexdigest())
