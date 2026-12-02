#!/usr/bin/env python3
# R291P audit pass 4: final-file hygiene, exact instruction counts per claimed
# function bound, xref to 0x5d5b5b, and cardB E4-E7 text extraction bounds.
import hashlib, os

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
FILES = ["_r291/r291p/cardA/cardA.py", "_r291/r291p/cardA/cardA.txt",
         "_r291/r291p/cardB/cardB.py", "_r291/r291p/cardB/cardB.txt"]

print("=== A. FINAL HYGIENE (sha-pinned) ===")
for rel in FILES:
    p = os.path.join(ROOT, rel)
    b = open(p, "rb").read()
    bt_lines = [i for i, L in enumerate(b.split(b"\n"), 1) if b"\x60" in L]
    print("%s bytes=%d lines=%d bt=%d bt_lines=%s cr=%d nonascii=%d sha256=%s" % (
        rel, len(b), b.count(b"\n"), b.count(b"\x60"), bt_lines[:5],
        b.count(b"\x0d"), sum(1 for x in b if x > 126 or (x < 32 and x not in (9, 10))),
        hashlib.sha256(b).hexdigest()))

print("=== B. EXACT INSTRUCTION COUNTS IN CLAIMED BOUNDS ===")
BOUNDS = [("A_pathA", 0x5D5B60, 0x5D5D1D), ("A_pathB", 0x5D67B0, 0x5D688D),
          ("B_tail", 0x5D5D20, 0x5D5DAD), ("B_ctor_0x5d5b5b", 0x5D5B5B, 0x5D5D1D)]
cnt = {k: 0 for k, _, _ in BOUNDS}
inb = {k: [] for k, _, _ in BOUNDS}
xref_5b5b = []
region = []
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        p = line.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        a = int(p[0], 16)
        m, o = p[2], p[3]
        for k, lo, hi in BOUNDS:
            if lo <= a <= hi:
                cnt[k] += 1
                inb[k].append((a, m, o))
        if m in ("call", "jmp") and o in ("0x5d5b5b", "0x5d5b60"):
            xref_5b5b.append((a, m, o))
        if 0x5D5B20 <= a < 0x5D5B60:
            region.append((a, m, o))
for k, lo, hi in BOUNDS:
    rows = inb[k]
    print("%s 0x%08x..0x%08x insn=%d first=%s last=%s" % (
        k, lo, hi, len(rows),
        ("%08x %s %s" % rows[0]) if rows else "-",
        ("%08x %s %s" % rows[-1]) if rows else "-"))
print("xrefs to 0x5d5b5b/0x5d5b60: %s" % ",".join("%08x/%s/%s" % r for r in xref_5b5b))
print("rows 0x5d5b20-0x5d5b5f:")
for a, m, o in region:
    print("  %08x %-7s %s" % (a, m, o))

print("=== C. CARD B E4-E7 TEXT ===")
txt = open(os.path.join(ROOT, "_r291/r291p/cardB/cardB.txt"), encoding="utf-8").read().split("\n")
start = next(i for i, L in enumerate(txt) if L.startswith("E4 "))
for L in txt[start:]:
    print("B| " + L)
print("=== D. CARD A RUNTIME/LABEL SENTENCES ===")
ta = open(os.path.join(ROOT, "_r291/r291p/cardA/cardA.txt"), encoding="utf-8").read().split("\n")
for i, L in enumerate(ta, 1):
    low = L.lower()
    if any(k in low for k in ("allocator", "runtime", "undecidable", "heap", "instantiat",
                              "landing", "argument", "parameter", "size-like")):
        print("A| L%d: %s" % (i, L.strip()[:240]))
print("=== DONE ===")
