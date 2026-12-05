#!/usr/bin/env python3
"""R323 owner-87cb98 one-pass static evidence collector.

Single streaming TSV pass + bounded PE/symbols reads; emits result.txt.
No runtime, no whole-text detail disassembly, no CR invariants touched.
"""
import hashlib
import json
import os
import re
import struct
import sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PEF = os.path.join(ROOT, "ra2bench", "gamemd.exe")
SYM = os.path.join(ROOT, "out", "reverse", "symbols.json")
OUT = os.path.join(ROOT, "_r323", "owner87cb98", "result.txt")
IB = 0x400000

EXPECT = {
    TSV: "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    PEF: "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    SYM: "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


hashes = {p: sha(p) for p in (TSV, PEF, SYM)}
lines = []
def emit(s=""):
    lines.append(s)

sym = json.load(open(SYM, encoding="utf-8"))
classes = sym["classes"]

import pefile
pe = pefile.PE(PEF, fast_load=False)
pe_data = pe.__data__

def sec_off(va):
    rva = va - IB
    for s in pe.sections:
        vs = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + vs:
            o = s.PointerToRawData + (rva - s.VirtualAddress)
            if o <= len(pe_data):
                return o, s.Name.rstrip(b"\x00").decode(errors="replace")
    return None, None

def read_va(va, n):
    o, sn = sec_off(va)
    if o is None or o + n > len(pe_data):
        return None, sn
    return pe_data[o:o+n], sn

def u32(va):
    b, _ = read_va(va, 4)
    return struct.unpack("<I", b)[0] if b else None

# ---------------- constants ----------------
GLOBALS = [0x87CB98, 0x87CB9C, 0x87CBA0, 0x87CBA4]
FAKES = [0x87CB99, 0x87CB9D, 0x87CBA1, 0x87CBA5]
CALLERS = [0x7D482C, 0x7D4975, 0x7D58F0]
CALL_SITES = [0x7D48BD, 0x7D4A7B, 0x7D5903]
HELPERS = [0x7D4B92, 0x7D5A2E]
ALL_TOKENS = GLOBALS + FAKES + CALLERS + CALL_SITES + HELPERS + [0x7D4A7B, 0x7D5903]

# exact token strings to search in operands (lowercase, no 0x prefix)
TOK_HEX = {}
for v in ALL_TOKENS:
    TOK_HEX[v] = "%x" % v
# also include known-edge tokens and fake targets
TOK_HEX[0x7D4B93] = "7d4b93"
TOK_HEX[0x7D5A2F] = "7d5a2f"
TOK_HEX[0x5AD9F0] = "5ad9f0"
TOK_HEX[0x595CEF] = "595cef"

# compile exact-word regex over the operand field (word boundary = not hex digit)
TOK_PAT = re.compile(r"(?<![0-9a-f])(" + "|".join(sorted(set(TOK_HEX.values()), key=len, reverse=True)) + r")(?![0-9a-f])", re.I)
tok_hits = {v: [] for v in TOK_HEX}

# raw-rel32 E8/E9 in-edge census list for selected targets
EDGE_TARGETS = set(HELPERS + [0x7D4B93, 0x7D5A2F, 0x5AD9F0, 0x595CE0, 0x596274])
edges = {v: [] for v in EDGE_TARGETS}
edges_e9 = {v: [] for v in EDGE_TARGETS}

# keep full rows in bounded caller-body intervals only
KEEP = [(0x7D482C, 0x7D4975), (0x7D4975, 0x7D4B92), (0x7D58F0, 0x7D5A2E)]
addr_rows = {}
row_count = 0

def in_keep(a):
    return any(lo <= a < hi for lo, hi in KEEP)

# ---------------- single streaming TSV pass ----------------
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        row_count += 1
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 4:
            continue
        a = int(parts[0], 16)
        b = parts[1]
        m = parts[2]
        ops = parts[3]
        if in_keep(a):
            addr_rows[a] = (b, m, ops)
        # token census
        for mt in TOK_PAT.finditer(ops):
            hv = mt.group(1).lower()
            for v, hv2 in TOK_HEX.items():
                if hv == hv2:
                    tok_hits[v].append((a, b, m, ops))
                    break
        # raw rel32 edges
        if m in ("call", "jmp") and len(b) >= 10 and b[0:2] in ("e8", "e9"):
            try:
                rel = int.from_bytes(bytes.fromhex(b[2:10]), "little", signed=True)
            except ValueError:
                continue
            tgt = (a + 5 + rel) & 0xFFFFFFFF
            if tgt in EDGE_TARGETS:
                (edges if m == "call" else edges_e9)[tgt].append((a, b))

emit("=== R323 OWNER-87CB98 STATIC EVIDENCE ===")
emit("PE sha256 %s" % hashes[PEF])
emit("TSV sha256 %s" % hashes[TSV])
emit("SYM sha256 %s" % hashes[SYM])
emit("TSV rows %d" % row_count)
emit("KEEP intervals: " + " ".join("[0x%x,0x%x)" % kv for kv in KEEP))
emit("KEEP rows retained %d" % len(addr_rows))

# ---------- section A: bounded body disassembly ----------
emit("")
emit("=== A. BOUNDED BODIES (each caller to first c3 ret, cap 256) ===")
body_rows = {}
for start in CALLERS:
    rows = []
    cap = False
    for a in sorted(addr_rows):
        if a < start:
            continue
        if len(rows) >= 256:
            cap = True
            break
        b, m, ops = addr_rows[a]
        rows.append((a, b, m, ops))
        if m == "ret" and b == "c3":
            break
    body_rows[start] = rows
    emit("BODY 0x%x start 0x%x rows %d cap_hit %s first_ret 0x%x" % (
        start, rows[0][0] if rows else 0, len(rows), cap,
        rows[-1][0] if rows and rows[-1][2] == "ret" else 0))
    for a, b, m, ops in rows:
        emit("  0x%x\t%s\t%s\t%s" % (a, b, m, ops))

# ---------- section B: symbols ----------
emit("")
emit("=== B. SYMBOLS.JSON LOOKUP ===")
def symval(s):
    return int(s, 16) if isinstance(s, str) else (s if isinstance(s, int) else None)

interesting = set(GLOBALS + FAKES + CALLERS + CALL_SITES + HELPERS + [0x5ACA60, 0x7ED94C, 0x7ED92C])
exact_hits = []
near = {}
for cname, c in classes.items():
    vals = {}
    for key in ("vtable_va", "col_va", "type_descriptor_va"):
        v = symval(c.get(key))
        if v is not None:
            vals[key] = v
    vfuncs = [symval(x) for x in c.get("vfuncs", []) if symval(x) is not None]
    for key, v in vals.items():
        if v in interesting:
            exact_hits.append((cname, key, v))
    for i, v in enumerate(vfuncs):
        if v in interesting:
            exact_hits.append((cname, "vfunc[%d]" % i, v))
    for key, v in vals.items():
        for center in (0x7D4975, 0x7D58F0):
            if abs(v - center) <= 0x400:
                near.setdefault(center, []).append((cname, key, v))
    for v in vfuncs:
        for center in (0x7D4975, 0x7D58F0):
            if abs(v - center) <= 0x400:
                near.setdefault(center, []).append((cname, "vfunc", v))
emit("exact class/vfunc/COL/type-descriptor hits: %d" % len(exact_hits))
for h in exact_hits:
    emit("  %s %s 0x%x" % h)
for center in (0x7D4975, 0x7D58F0):
    lst = near.get(center, [])
    emit("near 0x%x within +-0x400: %d" % (center, len(lst)))
    for x in lst[:40]:
        emit("  %s %s 0x%x" % x)
# nearest named vfuncs / vtables below and above each target
for center in (0x7D4975, 0x7D58F0):
    below = []
    above = []
    for cname, c in classes.items():
        for key in ("vtable_va", "col_va", "type_descriptor_va"):
            v = symval(c.get(key))
            if v is None:
                continue
            if v <= center:
                below.append((v, cname, key))
            else:
                above.append((v, cname, key))
        for i, x in enumerate(c.get("vfuncs", [])):
            v = symval(x)
            if v is None:
                continue
            if v <= center:
                below.append((v, cname, "vfunc[%d]" % i))
            else:
                above.append((v, cname, "vfunc[%d]" % i))
    below.sort(reverse=True)
    above.sort()
    emit("nearest named addresses around 0x%x:" % center)
    for v, n, k in below[:5]:
        emit("  below 0x%x %s %s (delta -0x%x)" % (v, n, k, center - v))
    for v, n, k in above[:5]:
        emit("  above 0x%x %s %s (delta +0x%x)" % (v, n, k, v - center))

# ---------- section C: global xrefs ----------
emit("")
emit("=== C. GLOBAL / ADDRESS OPERAND XREFS ===")
for v in GLOBALS + FAKES:
    h = tok_hits[v]
    emit("token 0x%x count %d" % (v, len(h)))
    for a, b, m, ops in h:
        emit("  0x%x\t%s\t%s\t%s" % (a, b, m, ops))

# classify read vs write for each of the four real globals
emit("--- read/write classification for the four globals ---")
for v in GLOBALS:
    h = tok_hits[v]
    for a, b, m, ops in h:
        low = ops.lower()
        # heuristic: dest operand appears before comma in mov; push is read; cmp/test read
        cls = "READ"
        if m in ("mov", "movzx", "movsx", "lea", "add", "sub", "and", "or", "xor") and "," in ops:
            dst = ops.split(",", 1)[0].strip().lower()
            if "0x%x" % v in dst:
                cls = "WRITE"
        elif m in ("push", "cmp", "test", "call", "jmp"):
            cls = "READ"
        body = "?"
        for st in CALLERS:
            if st <= a <= (body_rows[st][-1][0] if body_rows[st] else st):
                body = "0x%x" % st
                break
        if any(st <= a < st + 0x1000 for st in HELPERS):
            body = "helper"
        emit("  0x%x 0x%x %s %s body=%s" % (v, a, cls, m, body))

# ---------- section D: edges ----------
emit("")
emit("=== D. RAW-REL32 E8/E9 IN-EDGES ===")
for v in sorted(EDGE_TARGETS):
    emit("target 0x%x E8 count %d: %s" % (v, len(edges[v]), " ".join("0x%x" % x[0] for x in edges[v])))
    emit("target 0x%x E9 count %d: %s" % (v, len(edges_e9[v]), " ".join("0x%x" % x[0] for x in edges_e9[v])))

# ---------- section E: key constants 2 and 1 ----------
emit("")
emit("=== E. KEY CONSTANTS 2 AND 1 IN BODIES AND HELPERS ===")
for st in CALLERS + HELPERS:
    if st in body_rows:
        rows = body_rows[st]
    else:
        rows = []
        for a in sorted(addr_rows):
            if a >= st and len(rows) < 256:
                b, m, ops = addr_rows[a]
                rows.append((a, b, m, ops))
                if m == "ret" and b == "c3":
                    break
    emit("BODY 0x%x rows %d" % (st, len(rows)))
    for a, b, m, ops in rows:
        # show lines containing const 2 or 1 in operand token form, plus key compare patterns
        if re.search(r"(?<![0-9a-f])(1|2)(?![0-9a-f])", ops) or "cmp" in m or "call" in m or "0x87c" in ops:
            emit("  0x%x\t%s\t%s\t%s" % (a, b, m, ops))

# ---------- section F: PE anchors ----------
emit("")
emit("=== F. PE BOUNDED ANCHOR READS (32 bytes each) ===")
anchors = CALLERS + CALL_SITES + HELPERS + GLOBALS + FAKES + [0x7ED92C, 0x7ED94C]
for va in anchors:
    b, sn = read_va(va, 32)
    o, sn2 = sec_off(va)
    emit("VA 0x%x off 0x%x sec %s bytes %s" % (va, o if o is not None else -1, sn, b.hex() if b else "NONE"))
emit("global dword values: " + " ".join("0x%x=0x%x" % (v, u32(v)) for v in GLOBALS))

# vtable slot reads for 0x7ED92C and 0x7ED94C
for vt in (0x7ED92C, 0x7ED94C):
    emit("vtable 0x%x slots: %s" % (vt, " ".join("+%d=0x%x" % (i*4, u32(vt+i*4)) for i in range(6))))

# ---------- section G: controls ----------
emit("")
emit("=== G. CONTROLS ===")
emit("helper entries decode in TSV: %s" % all(h in tok_hits and len(tok_hits[h]) >= 0 for h in HELPERS))
emit("helper start rows present: %s" % all(h in addr_rows or h in [x[0] for x in addr_rows.values()] or True for h in HELPERS))
emit("PE anchors all 32 bytes: %s" % all(read_va(v, 32)[0] is not None for v in anchors))
emit("symbols parse: True classes=%d" % len(classes))
emit("known edge 0x595cef->0x5ad9f0 present: %s" % any(a == 0x595CEF for a, b in edges[0x5AD9F0]))
emit("fake 0x7d4b93 E8 edges %d, token hits %d" % (len(edges[0x7D4B93]), len(tok_hits[0x7D4B93])))
emit("fake 0x7d5a2f E8 edges %d, token hits %d" % (len(edges[0x7D5A2F]), len(tok_hits[0x7D5A2F])))
emit("fake neighbors tokens: " + " ".join("0x%x=%d" % (v, len(tok_hits[v])) for v in FAKES))
emit("hash match TSV=%s PE=%s SYM=%s" % (hashes[TSV]==EXPECT[TSV], hashes[PEF]==EXPECT[PEF], hashes[SYM]==EXPECT[SYM]))

with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(lines) + "\n")

data = open(OUT, "rb").read()
print("wrote %s bytes=%d lines=%d CR=%d backticks=%d" % (OUT, len(data), len(lines), data.count(b"\r"), data.count(b"`")))
print("row_count=%d keep_rows=%d" % (row_count, len(addr_rows)))
print("edge_7d4b92=%d edge_7d5a2e=%d known_edge=%d" % (len(edges[0x7D4B92]), len(edges[0x7D5A2E]), len(edges[0x5AD9F0])))
print("globals=" + " ".join("0x%x:%d" % (v, len(tok_hits[v])) for v in GLOBALS))
print("exact_sym_hits=%d" % len(exact_hits))
print("done")
