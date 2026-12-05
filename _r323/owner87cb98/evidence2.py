#!/usr/bin/env python3
"""R323 owner-87cb98 second batched pass: call chains, helper details, names.

Single streaming TSV pass + bounded PE/symbols reads. No runtime.
"""
import hashlib
import json
import os
import re
import struct
from collections import defaultdict

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PEF = os.path.join(ROOT, "ra2bench", "gamemd.exe")
SYM = os.path.join(ROOT, "out", "reverse", "symbols.json")
OUT = os.path.join(ROOT, "_r323", "owner87cb98", "result2.txt")
IB = 0x400000

def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()

hashes = {p: sha(p) for p in (TSV, PEF, SYM)}
lines = []
def emit(s=""):
    lines.append(s)

sym = json.load(open(SYM, encoding="utf-8"))
classes = sym["classes"]
import pefile
pe = pefile.PE(PEF, fast_load=False)
data = pe.__data__
def sec_off(va):
    rva = va - IB
    for s in pe.sections:
        vs = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + vs:
            return s.PointerToRawData + (rva - s.VirtualAddress), s.Name.rstrip(b"\x00").decode(errors="replace")
    return None, None
def read_va(va, n):
    o, sn = sec_off(va)
    return (data[o:o+n], sn) if o is not None and o+n <= len(data) else (None, sn)
def u32(va):
    b, _ = read_va(va, 4)
    return struct.unpack("<I", b)[0] if b else None

# Targets for exact raw-rel32 edges and operand tokens
EDGE_T = [0x7D482C, 0x7D4A10, 0x7D4975, 0x7D58F0, 0x7D140B, 0x7CD9F5, 0x7CDA56, 0x7C9430, 0x7D0A20,
          0x7D4B92, 0x7D5A2E, 0x7D49AE, 0x7D1697, 0x7D168E]
edge_e8 = {v: [] for v in EDGE_T}
edge_e9 = {v: [] for v in EDGE_T}
tokmap = {}
for v in EDGE_T + [0x87CB20, 0xB782DC, 0xB782E0, 0xB782E4, 0xB782E8, 0xB782EC]:
    tokmap["%x" % v] = v
TOKPAT = re.compile(r"(?<![0-9a-f])(" + "|".join(sorted(tokmap, key=len, reverse=True)) + r")(?![0-9a-f])", re.I)
tok = {v: [] for v in tokmap.values()}

# windows to retain for bounded bodies: include prologues and helper bodies
KEEP = [(0x7D482C, 0x7D4975), (0x7D4975, 0x7D4A10), (0x7D4A10, 0x7D4B92), (0x7D58F0, 0x7D5A2E),
        (0x7D4B92, 0x7D4C40), (0x7D5A2E, 0x7D5ADC), (0x7D140B, 0x7D14A0), (0x7CD9F5, 0x7CDA60),
        (0x7CDA56, 0x7CDAB0), (0x7C9430, 0x7C9490), (0x7D0A20, 0x7D0A80)]
rows = {}
nrows = 0
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        nrows += 1
        p = line.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        a = int(p[0], 16); b = p[1]; m = p[2]; o = p[3]
        if any(lo <= a < hi for lo, hi in KEEP):
            rows[a] = (b, m, o)
        for mt in TOKPAT.finditer(o):
            v = tokmap[mt.group(1).lower()]
            tok[v].append((a, b, m, o))
        if m in ("call", "jmp") and len(b) >= 10 and b[:2] in ("e8", "e9"):
            try:
                rel = int.from_bytes(bytes.fromhex(b[2:10]), "little", signed=True)
            except ValueError:
                continue
            t = (a + 5 + rel) & 0xFFFFFFFF
            if t in edge_e8:
                (edge_e8 if m == "call" else edge_e9)[t].append((a, b))

def body(start, cap=256):
    out = []
    hit = False
    for a in sorted(rows):
        if a < start:
            continue
        if len(out) >= cap:
            hit = True
            break
        b, m, o = rows[a]
        out.append((a, b, m, o))
        if m == "ret" and b[:2] in ("c3", "c2"):
            break
    return out, hit

emit("=== R323 OWNER-87CB98 SECOND PASS ===")
emit("TSV rows %d PE %s TSV %s SYM %s" % (nrows, hashes[PEF][:16], hashes[TSV][:16], hashes[SYM][:16]))
emit("retained rows %d" % len(rows))

emit("")
emit("=== 1. IN-EDGES TO ALL RELEVANT ROUTINES ===")
for v in EDGE_T:
    emit("0x%x E8 %d: %s | E9 %d: %s" % (v, len(edge_e8[v]), " ".join("0x%x" % x[0] for x in edge_e8[v]),
                                          len(edge_e9[v]), " ".join("0x%x" % x[0] for x in edge_e9[v])))
emit("operand-token hits for call targets / globals:")
for v, h in tok.items():
    if h:
        emit("  0x%x %d: %s" % (v, len(h), " ".join("0x%x" % x[0] for x in h)))

emit("")
emit("=== 2. BOUNDED BODIES OF SUPPORT ROUTINES AND HELPERS ===")
for start in [0x7D140B, 0x7CD9F5, 0x7CDA56, 0x7C9430, 0x7D0A20, 0x7D4B92, 0x7D5A2E]:
    rr, hit = body(start)
    emit("BODY 0x%x rows %d cap %s last 0x%x" % (start, len(rr), hit, rr[-1][0] if rr else 0))
    for a, b, m, o in rr:
        emit("  0x%x\t%s\t%s\t%s" % (a, b, m, o))

emit("")
emit("=== 3. HELPER COMPARISON DETAIL (capstone targeted, detail only on 2 bodies) ===")
import capstone
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True
for start, end in [(0x7D4B92, 0x7D4C40), (0x7D5A2E, 0x7D5ADC)]:
    o, sn = sec_off(start)
    code = data[o:o + (end - start)]
    emit("detail 0x%x bytes %d" % (start, len(code)))
    count = 0
    for ins in md.disasm(code, start):
        ops = ins.op_str
        if ins.mnemonic in ("cmp", "test", "call", "ret", "mov", "lea", "add", "inc", "jne", "je"):
            emit("  0x%x\t%s\t%s\t%s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ops))
        count += 1
        if ins.mnemonic == "ret" or count > 90:
            break

emit("")
emit("=== 4. SYMBOLS NAME RESOLUTION ===")
def sv(x):
    return int(x, 16) if isinstance(x, str) else x
probe = [0x7D482C, 0x7D4A10, 0x7D4975, 0x7D58F0, 0x7D140B, 0x7CD9F5, 0x7CDA56, 0x7C9430, 0x7D0A20,
         0x7D4B92, 0x7D5A2E, 0x87CB20, 0xB782DC, 0xB782E0, 0xB782E4, 0xB782E8, 0xB782EC]
exact = []
for cn, c in classes.items():
    vals = []
    for k in ("vtable_va", "col_va", "type_descriptor_va"):
        v = sv(c.get(k))
        if v is not None:
            vals.append((k, v))
    vf = [(i, sv(x)) for i, x in enumerate(c.get("vfuncs", [])) if sv(x) is not None]
    for k, v in vals + [("vfunc[%d]" % i, v) for i, v in vf]:
        if v in probe:
            exact.append((cn, k, v))
emit("exact class/vfunc/COL/type hits for probe addresses: %d" % len(exact))
for e in exact:
    emit("  %s %s 0x%x" % e)
for center in probe:
    hits = []
    for cn, c in classes.items():
        for k in ("vtable_va", "col_va", "type_descriptor_va"):
            v = sv(c.get(k))
            if v is not None and abs(v - center) <= 0x200:
                hits.append((abs(v-center), v, cn, k))
        for i, x in enumerate(c.get("vfuncs", [])):
            v = sv(x)
            if v is not None and abs(v-center) <= 0x200:
                hits.append((abs(v-center), v, cn, "vfunc[%d]" % i))
    hits.sort()
    if hits:
        emit("near 0x%x:" % center)
        for d, v, cn, k in hits[:5]:
            emit("  0x%x %s %s delta 0x%x" % (v, cn, k, d))
# class name keyword census
kw = ["Vector", "DynamicVector", "List", "Tab", "Control", "Dialog", "Sidebar", "Brief", "Map", "Ini", "Galaxy", "UIB", "Button"]
for k in kw:
    names = [n for n in classes if k.lower() in n.lower()]
    emit("class name contains %s: %d" % (k, len(names)))
    if names:
        emit("  " + " ".join(names[:12]))

emit("")
emit("=== 5. PE DATA SLOTS AND STRINGS ===")
for v in [0x87CB20, 0x87CB98, 0x87CB9C, 0x87CBA0, 0x87CBA4, 0xB782DC, 0xB782E0, 0xB782E4, 0xB782E8, 0xB782EC]:
    b, sn = read_va(v, 16)
    uv = u32(v)
    emit("VA 0x%x sec %s hex %s dword %s" % (v, sn, b.hex() if b else "NONE", ("0x%x" % uv) if uv is not None else "NONE"))
def cstr(va, n=160):
    b, sn = read_va(va, n)
    if not b:
        return None, sn
    z = b.find(b"\x00")
    return b[:z].decode("latin-1", errors="replace"), sn
for va in [0x7D49AE]:
    s, sn = cstr(va)
    emit("string 0x%x sec %s: %r" % (va, sn, s))

emit("")
emit("=== 6. STRUCTURE SUMMARY FROM BODIES ===")
for st in [0x7D482C, 0x7D4A10, 0x7D58F0]:
    rr, hit = body(st)
    calls = [(a, o) for a, b, m, o in rr if m == "call"]
    globs = [(a, o) for a, b, m, o in rr if "0x87c" in o.lower() or "0xb782" in o.lower()]
    off50 = [(a, o) for a, b, m, o in rr if "+ 0x50" in o or "+0x50" in o]
    push12 = [(a, o) for a, b, m, o in rr if o.lower() in ("2", "1")]
    emit("body 0x%x calls %d globals %d off50 %d push1or2 %d" % (st, len(calls), len(globs), len(off50), len(push12)))
    emit("  calls: " + " ".join("0x%x:%s" % x for x in calls))
    emit("  globals: " + " ".join("0x%x:%s" % x for x in globs))
    emit("  off50: " + " ".join("0x%x:%s" % x for x in off50))
    emit("  push1or2: " + " ".join("0x%x:%s" % x for x in push12))

with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(lines) + "\n")
d = open(OUT, "rb").read()
print("wrote %s bytes=%d lines=%d CR=%d backticks=%d" % (OUT, len(d), len(lines), d.count(b"\r"), d.count(b"`")))
for v in (0x7D482C, 0x7D4A10, 0x7D4975, 0x7D58F0):
    print("in_edges 0x%x = %d" % (v, len(edge_e8[v])))
print("done")
