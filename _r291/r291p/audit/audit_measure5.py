#!/usr/bin/env python3
# R291P audit pass 5: closing measurements.
# (a) 4-column row count / last addr / sortedness of insn.tsv
# (b) vtable 0x7eee34 identity + words, and slot3 of both vector vtables
# (c) +8 accesses with non-esi/edi bases inside the two claimed functions
# (d) final sha256 re-pin of the four evidence files
import hashlib, json, os, time

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
FILES = ["_r291/r291p/cardA/cardA.py", "_r291/r291p/cardA/cardA.txt",
         "_r291/r291p/cardB/cardB.py", "_r291/r291p/cardB/cardB.txt"]

import pefile
pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
def dw(va):
    return pe.get_dword_at_rva(va - IB)

print("=== A. TSV SHAPE ===")
n4 = 0
nall = 0
prev = -1
inv = 0
first = None
last = None
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        nall += 1
        p = line.rstrip("\n").split("\t")
        if len(p) != 4:
            continue
        n4 += 1
        a = int(p[0], 16)
        if first is None:
            first = a
        if a <= prev:
            inv += 1
        prev = a
        last = a
print("total_lines=%d four_column_rows=%d inversions=%d first=0x%08x last=0x%08x" % (
    nall, n4, inv, first, last))

print("=== B. VECTOR VTABLE FAMILY ===")
for vt in (0x7EEE34, 0x7EEE54):
    print("vt=0x%08x words=%s" % (vt, ",".join("0x%08x" % dw(vt + 4 * i) for i in range(8))))
    print("   slot0=0x%08x slot3=0x%08x" % (dw(vt), dw(vt + 0xc)))
sym = json.load(open(SYM))
for vt in ("007EEE34", "007EEE54"):
    hits = [(k, v) for k, v in sym["classes"].items() if str(v.get("vtable_va", "")).upper() == vt]
    print("symbols vtable %s hits=%d %s" % (
        vt, len(hits), [(k, v.get("name"), v.get("vfunc_count"), v.get("bases")) for k, v in hits]))

print("=== C. +8 ACCESS BASES INSIDE BOTH FUNCTIONS ===")
import re
pat = re.compile(r"\[(\w+) \+ 8\]")
rows = []
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        p = line.rstrip("\n").split("\t")
        if len(p) != 4:
            continue
        a = int(p[0], 16)
        if 0x5D5B60 <= a <= 0x5D5D1D or 0x5D67B0 <= a <= 0x5D688D:
            rows.append((a, p[2], p[3]))
for lo, hi, tag in ((0x5D5B60, 0x5D5D1D, "fn_5d5b60"), (0x5D67B0, 0x5D688D, "fn_5d67b0")):
    sub = [(a, m, o) for a, m, o in rows if lo <= a <= hi]
    bases = {}
    for a, m, o in sub:
        for b in pat.findall(o):
            bases.setdefault(b, []).append((a, m, o))
    print("%s total_insn=%d plus8_by_base=%s" % (
        tag, len(sub),
        {b: ["%08x %s %s" % r for r in v] for b, v in bases.items()}))

print("=== D. FINAL SHA256 RE-PIN ===")
print("now=%s" % time.strftime("%Y-%m-%dT%H:%M:%S"))
for rel in FILES:
    p = os.path.join(ROOT, rel)
    b = open(p, "rb").read()
    print("%s sha256=%s bytes=%d bt=%d cr=%d mtime=%s" % (
        rel, hashlib.sha256(b).hexdigest(), len(b), b.count(b"\x60"), b.count(b"\x0d"),
        time.strftime("%H:%M:%S", time.localtime(os.stat(p).st_mtime))))
print("=== DONE ===")
