#!/usr/bin/env python3
# R352 Card B: exactly one streaming TSV pass and one PE parse; one output file.
import hashlib
import os
import re
from collections import deque

import pefile

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(BASE, "_r281_lead/insn.tsv")
PE = os.path.join(BASE, "ra2bench/gamemd.exe")
OUT = os.path.join(BASE, "_r352/cardB/result.txt")

EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706

TARGET = 0x7CF7BD
CALLER = 0x7C93E8
G1 = 0xB78B94
G2 = 0xB78B98
ALLOC = 0x7CD9F5

L = []
def E(s=""):
    L.append(str(s))

def hx(v):
    return "0x%x" % v

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()

def rowstr(r, prefix=""):
    return "%s%s\t%s\t%s\t%s" % (prefix, r["a"], r["b"], r["m"], r["o"])

def is_ret(m):
    return m in ("ret", "retn", "retf", "iret", "iretd")

def abs_tokens(ops):
    out = []
    for t in re.findall(r"0x[0-9a-fA-F]+|\b[0-9a-fA-F]{6,8}\b", ops):
        s = t.lower()
        try:
            v = int(s, 16)
        except ValueError:
            continue
        if 0x400000 <= v <= 0xFFFFFFFF:
            out.append(v)
    return out

# ---------------------------- PE parse (once) -----------------------------
pe = pefile.PE(PE, fast_load=True)
IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase
SECTIONS = []
for s in pe.sections:
    SECTIONS.append((
        s.Name.rstrip(b"\x00").decode("latin1"),
        hx(s.VirtualAddress), hx(s.Misc_VirtualSize),
        hx(s.PointerToRawData), hx(s.SizeOfRawData),
        hx(s.Characteristics & 0xFFFFFFFF),
    ))

def pe_bytes(va, n):
    rva = va - IMAGE_BASE
    off = pe.get_offset_from_rva(rva)
    return pe.__data__[off:off + n]

def pe_hex(va, n):
    """Return file bytes if present, else explicit BSS marker."""
    b = pe_bytes(va, n)
    if not b:
        rva = va - IMAGE_BASE
        for s in pe.sections:
            if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
                return "BSS_NO_FILE_BYTES(section=%s,rva=%s)" % (
                    s.Name.rstrip(b"\x00").decode("latin1"), hx(rva))
        return "OUTSIDE_ALL_SECTIONS(rva=%s)" % hx(rva)
    return "".join("%02x" % c for c in b)

# ---------------------------- TSV streaming (once) -------------------------
line_count = 0
parse_fail = 0
cr_lines = 0

# Small retained sets only
g_rows = []                 # (row, last_ret_row) absolute G1/G2 refs
call_sites = []             # (row, 12 prior rows, last_ret_row)
alloc_family_rows = []      # rows within +/-0x400 of ALLOC with interesting ops

# Body capture: TSV is address-sorted; retain only needed windows.
target_body = []
target_closed = False
caller_body = []
caller_closed = False

last_ret = None
recent = deque(maxlen=12)   # exactly twelve rows before current

with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for lineno, raw in enumerate(f, 1):
        line_count += 1
        if "\r" in raw:
            cr_lines += 1
        line = raw.rstrip("\n").rstrip("\r")
        p = line.split("\t")
        if len(p) < 4:
            parse_fail += 1
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            parse_fail += 1
            continue
        r = {"n": lineno, "a": a, "h": hx(a), "b": p[1], "m": p[2], "o": p[3]}

        # target body: from TARGET entry through first ret at/after entry
        if not target_closed and a >= TARGET:
            if a == TARGET or target_body:
                target_body.append(r)
                if is_ret(r["m"]):
                    target_closed = True

        # caller body: from CALLER entry through first ret at/after entry
        if not caller_closed and a >= CALLER:
            if a == CALLER or caller_body:
                caller_body.append(r)
                if is_ret(r["m"]):
                    caller_closed = True

        # absolute global refs
        ats = abs_tokens(r["o"])
        if G1 in ats or G2 in ats:
            g_rows.append((r, dict(last_ret) if last_ret else None))

        # exact E8 relative call to TARGET: rel32 is little-endian in bytes column
        bl = r["b"].strip().lower()
        if r["m"] == "call" and bl.startswith("e8") and len(bl) == 10:
            try:
                raw = int(bl[2:], 16)
                rel = ((raw & 0x000000FF) << 24) | ((raw & 0x0000FF00) << 8) | \
                      ((raw & 0x00FF0000) >> 8) | ((raw & 0xFF000000) >> 24)
                if rel & 0x80000000:
                    rel -= (1 << 32)
                if a + 5 + rel == TARGET:
                    call_sites.append((r, list(recent), dict(last_ret) if last_ret else None))
            except ValueError:
                pass

        # allocator-family vicinity: rows in +/-0x400 window, with mov/lea/add/imul/cmp/global refs
        if ALLOC - 0x400 <= a <= ALLOC + 0x400:
            if r["m"] in ("mov", "lea", "add", "imul", "cmp", "call", "ret", "retn") or (G1 in ats or G2 in ats):
                alloc_family_rows.append((r, dict(last_ret) if last_ret else None))

        if is_ret(r["m"]):
            last_ret = {"n": r["n"], "a": r["a"], "h": r["h"], "m": r["m"]}
        recent.append(r)

# -------------------------------- Output ----------------------------------
E("=== R352 CARD B EVIDENCE ===")
E()
E("--- 1. SOURCE INTEGRITY ---")
th = sha256_file(TSV)
ph = sha256_file(PE)
E("TSV_SHA256\t%s\texpected=%s\tmatch=%s" % (th, EXP_TSV, th == EXP_TSV))
E("PE_SHA256\t%s\texpected=%s\tmatch=%s" % (ph, EXP_PE, ph == EXP_PE))
E("TSV_PHYSICAL_LINES\t%d\texpected=%d\tmatch=%s" % (line_count, EXP_ROWS, line_count == EXP_ROWS))
E("TSV_PARSE_FAILURES\t%d" % parse_fail)
E("TSV_CR_LINES\t%d" % cr_lines)
E("PE_IMAGE_BASE\t%s\texpected=0x400000\tmatch=%s" % (hx(IMAGE_BASE), IMAGE_BASE == 0x400000))
E("PE_SECTION_COUNT\t%d" % len(SECTIONS))
for n, va, vs, rp, rs, ch in SECTIONS:
    E("PE_SECTION\t%s\tVA=%s\tVSize=%s\tRawPtr=%s\tRawSize=%s\tChar=%s" % (n, va, vs, rp, rs, ch))
E()

E("--- 2. FULL BODY OF 0x7cf7bd (ret-bounded) ---")
if target_body:
    E("BODY_RANGE\t%s..%s" % (target_body[0]["h"], target_body[-1]["h"]))
    E("BODY_FIRST_LINE\t%d\tBODY_LAST_LINE\t%d\tBODY_ROWS\t%d" % (
        target_body[0]["n"], target_body[-1]["n"], len(target_body)))
    E("BODY_CLOSED_BY_RET\t%s" % is_ret(target_body[-1]["m"]))
    for r in target_body:
        E("BODY\t" + rowstr(r))
    E()
    E("STRIDE_AND_ZERO_EVIDENCE (imul/add/lea/mov/cmp):")
    for r in target_body:
        if r["m"] in ("imul", "add", "lea", "mov", "cmp", "xor", "test", "jz", "je", "setz", "sete"):
            E("BODY_KEY\t" + rowstr(r))
else:
    E("BODY_EMPTY\t0")
E()

E("--- 3. ABSOLUTE REFERENCES TO 0xb78b94 / 0xb78b98 ---")
E("G1\t%s\tG2\t%s" % (hx(G1), hx(G2)))
E("G_REF_COUNT\t%d" % len(g_rows))
E("G1_REF_COUNT\t%d" % sum(1 for r, _ in g_rows if G1 in abs_tokens(r["o"])))
E("G2_REF_COUNT\t%d" % sum(1 for r, _ in g_rows if G2 in abs_tokens(r["o"])))
for r, lr in g_rows:
    E("GREF\t%s\tprev_ret=%s\tline=%d\t%s" % (
        rowstr(r),
        ("%s@%s" % (lr["h"], lr["m"])) if lr else "NONE",
        r["n"],
        "G1" if G1 in abs_tokens(r["o"]) else "G2"))
E()
E("FAKE_CONTROLS (one byte past each real absolute address):")
for g in (G1, G2):
    for delta, label in ((0, "REAL"), (1, "FAKE+1")):
        va = g + delta
        E("ADDR_CONTROL\t%s\t%s\t%s\tpe_bytes=%s" % (hx(g), label, hx(va), pe_hex(va, 8)))
E()

E("--- 4. EXACT E8 CALL SITES OF 0x7cf7bd AND 12 PRIOR ROWS ---")
E("CALL_SITE_COUNT\t%d" % len(call_sites))
for idx, (r, prior, lr) in enumerate(call_sites, 1):
    E("CALL_%d\t%s\tprev_ret=%s\tline=%d\tpe_bytes_at_call=%s" % (
        idx, rowstr(r), ("%s@%s" % (lr["h"], lr["m"])) if lr else "NONE",
        r["n"], pe_hex(r["a"], 10)))
    for j, pr in enumerate(prior, 1):
        E("CALL_%d_PRIOR_%02d\t%s" % (idx, j, rowstr(pr)))
E()

E("--- 5. EXACT WINDOW FROM 0x7c93e8 ENTRY THROUGH CALL TO 0x7cf7bd ---")
if caller_body:
    E("CALLER_BODY_RANGE\t%s..%s\tROWS\t%d\tCLOSED_BY_RET\t%s" % (
        caller_body[0]["h"], caller_body[-1]["h"], len(caller_body),
        is_ret(caller_body[-1]["m"])))
    # locate call within caller body
    ci = None
    for i, r in enumerate(caller_body):
        bl = r["b"].strip().lower()
        if r["m"] == "call" and bl.startswith("e8") and len(bl) == 10:
            try:
                raw = int(bl[2:], 16)
                rel = ((raw & 0x000000FF) << 24) | ((raw & 0x0000FF00) << 8) | \
                      ((raw & 0x00FF0000) >> 8) | ((raw & 0xFF000000) >> 24)
                if rel & 0x80000000:
                    rel -= (1 << 32)
                if r["a"] + 5 + rel == TARGET:
                    ci = i
                    break
            except ValueError:
                pass
    if ci is None:
        E("CALLER_TARGET_CALL_NOT_FOUND\t0")
    else:
        E("CALLER_TARGET_CALL_INDEX\t%d\tADDR\t%s" % (ci, caller_body[ci]["h"]))
        E("CALLER_WINDOW (entry..call inclusive):")
        for r in caller_body[:ci + 1]:
            E("CALLER_WIN\t" + rowstr(r))
        E("CALLER_ARGUMENT_PROPAGATION (entries before call):")
        for r in caller_body[:ci + 1]:
            E("CALLER_ARG\t%s\t%s" % (r["h"], r["o"]))
else:
    E("CALLER_BODY_EMPTY\t0")
E()

E("--- 6. GLOBAL CLASSIFICATION FROM EMITTED STORE PROVENANCE ONLY ---")
# Determine writes: mnemonic mov/store whose destination operand is the absolute global.
def writes_global(r, g):
    if r["m"] not in ("mov", "movq", "movd", "movw", "movb", "add", "sub", "inc", "dec", "xor", "or", "and"):
        return False
    o = r["o"]
    # destination is left side of comma
    dst = o.split(",", 1)[0].strip()
    return ("0x%x" % g) in dst.lower() or ("%x" % g) in dst.lower()

for g, name in ((G1, "G1_0xb78b94"), (G2, "G2_0xb78b98")):
    refs = [r for r, _ in g_rows if g in abs_tokens(r["o"])]
    stores = [r for r in refs if writes_global(r, g)]
    loads = [r for r in refs if not writes_global(r, g)]
    E("%s\trefs=%d\tstores=%d\tloads=%d" % (name, len(refs), len(stores), len(loads)))
    for r in stores:
        E("%s_STORE\t%s\t%s" % (name, rowstr(r), pe_hex(r["a"], max(1, len(r["b"]) // 2))))
    for r in loads:
        E("%s_LOAD\t%s" % (name, rowstr(r)))
    if not stores:
        E("%s_STORE_ZERO\t0" % name)
    # provenance from allocator-family rows
    fam = [r for r, _ in alloc_family_rows if g in abs_tokens(r["o"])]
    E("%s_ALLOC_FAMILY_REFS\t%d" % (name, len(fam)))
    for r in fam:
        E("%s_ALLOC_FAMILY\t%s" % (name, rowstr(r)))
    # tentative classification strictly from emitted evidence
    if stores:
        E("%s_CLASS\tstore-provenance-present (see emitted rows; no runtime inference)" % name)
    else:
        E("%s_CLASS\tunknown (zero stores)" % name)
E()

E("ALLOCATOR_FAMILY_PROVENANCE (0x7cd9f5 +/- 0x400, retained=%d):" % len(alloc_family_rows))
for r, lr in alloc_family_rows:
    ats = abs_tokens(r["o"])
    bl = r["b"].strip().lower()
    interesting = (G1 in ats or G2 in ats or r["m"] == "call")
    if not interesting:
        continue
    E("ALLOC_FAMILY_ROW\t%s\tprev_ret=%s" % (
        rowstr(r), ("%s@%s" % (lr["h"], lr["m"])) if lr else "NONE"))
E()
E("DIRECT_CALL_0x7c93e8_FROM_ALLOC_FAMILY:")
for r, lr in alloc_family_rows:
    bl = r["b"].strip().lower()
    if r["m"] == "call" and bl.startswith("e8") and len(bl) == 10:
        raw = int(bl[2:], 16)
        rel = ((raw & 0xFF) << 24) | ((raw & 0xFF00) << 8) | ((raw & 0xFF0000) >> 8) | ((raw & 0xFF000000) >> 24)
        if rel & 0x80000000:
            rel -= (1 << 32)
        if r["a"] + 5 + rel == CALLER:
            E("ALLOC_CALLS_CALLER\t%s" % rowstr(r))
E()

E("--- 7. CONTROLS ---")
E("POSITIVE_HASH_MATCH\t%s" % (th == EXP_TSV and ph == EXP_PE))
E("POSITIVE_ROWCOUNT_MATCH\t%s" % (line_count == EXP_ROWS))
E("POSITIVE_IMAGEBASE_MATCH\t%s" % (IMAGE_BASE == 0x400000))
E("NEGATIVE_PARSE_FAILURES_ZERO\t%s" % (parse_fail == 0))
E("NEGATIVE_CR_LINES_ZERO\t%s" % (cr_lines == 0))
# byte agreement at calls and stores
def agree_at(r, nbytes):
    h = pe_hex(r["a"], nbytes)
    return h == r["b"].strip().lower()
for idx, (r, prior, lr) in enumerate(call_sites, 1):
    E("CALL_%d_PE_TSV_BYTES_AGREE\t%s\ttsv=%s\tpe=%s" % (
        idx, agree_at(r, len(r["b"]) // 2), r["b"], pe_hex(r["a"], len(r["b"]) // 2)))
for r, _ in g_rows:
    E("GREF_PE_TSV_BYTES_AGREE\t%s\ttsv=%s\tpe=%s" % (
        agree_at(r, len(r["b"]) // 2), r["b"], pe_hex(r["a"], len(r["b"]) // 2)))
E("FAKE_CONTROLS_PASS\tsee section 3 ADDR_CONTROL rows")
E()

E("--- 8. HYPOTHESIS INPUTS SUMMARY (facts only) ---")
E("target_body_rows=%d" % len(target_body))
E("g_ref_rows=%d" % len(g_rows))
E("call_sites=%d" % len(call_sites))
E("caller_body_rows=%d" % len(caller_body))
E("alloc_family_rows_retained=%d" % len(alloc_family_rows))
E()

with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(L) + "\n")
print("WROTE", OUT, "lines", len(L))
print("STATS", "tsv_lines", line_count, "parse_fail", parse_fail, "g_refs", len(g_rows),
      "call_sites", len(call_sites), "target_body", len(target_body),
      "caller_body", len(caller_body), "alloc_rows", len(alloc_family_rows))
