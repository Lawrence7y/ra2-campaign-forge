#!/usr/bin/env python3
# R295 round8 card B -- single-run static evidence collector.
# Uses ONLY the corpus TSV and raw E8 rel32 decoding (no Capstone detail=True).
import hashlib, os, re, sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
CORPUS = os.path.join(ROOT, "_r281_lead/insn.tsv")
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_CORPUS = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
TARGET = 0x528c00
CMP_TARGET = 0x526d90
SPECIAL = 0x5d76a9
PUSH_SITE = 0x5d76a1
FAKE = 0x12345678

out = []
def P(s=""):
    out.append(str(s))

def hx(x):
    return "0x%x" % x

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

# ---------------- STEP 1: hashes ----------------
P("=== STEP 1: HASH VERIFICATION ===")
pe_sha = sha256(PE)
co_sha = sha256(CORPUS)
P("PE sha256      : %s" % pe_sha)
P("PE expected    : %s" % EXPECT_PE)
P("PE match       : %s" % (pe_sha == EXPECT_PE))
P("corpus sha256  : %s" % co_sha)
P("corpus expected: %s" % EXPECT_CORPUS)
P("corpus match   : %s" % (co_sha == EXPECT_CORPUS))
hash_ok = (pe_sha == EXPECT_PE and co_sha == EXPECT_CORPUS)
if not hash_ok:
    P("FATAL: hash mismatch -- aborting")
    sys.stdout.write("\n".join(out) + "\n")
    sys.stdout.flush()
    sys.exit(2)

# ---------------- STEP 2: load corpus ----------------
P("")
P("=== STEP 2: CORPUS LOAD + E8 DECODE ===")
raw_count = 0
with open(CORPUS, "rb") as f:
    for _ in f:
        raw_count += 1

lines = []
with open(CORPUS, "r", encoding="utf-8", errors="replace") as f:
    for ln in f:
        ln = ln.rstrip("\n")
        if not ln:
            continue
        parts = ln.split("\t")
        if len(parts) < 4:
            continue
        try:
            va = int(parts[0].strip(), 16)
        except ValueError:
            continue
        hb = parts[1].strip().lower().replace(" ", "")
        mnem = parts[2].strip().lower()
        ops = parts[3].strip()
        lines.append((va, hb, mnem, ops))
P("raw file line count     : %d" % raw_count)
P("parsed instruction count: %d" % len(lines))

va_index = {}
for i, rec in enumerate(lines):
    if rec[0] not in va_index:
        va_index[rec[0]] = i

e8_calls = []
for i, (va, hb, mnem, ops) in enumerate(lines):
    # hb is a little-endian hex byte string, e.g. 'e85215f5ff' = e8 52 15 f5 ff.
    # rel32 bytes are '52 15 f5 ff' -> DWORD 0xfff51552 (NOT 0x5215f5ff).
    if len(hb) >= 10 and hb.startswith("e8"):
        rel_bytes = bytes.fromhex(hb[2:10])          # 4 bytes, little-endian
        rel = int.from_bytes(rel_bytes, "little", signed=True)
        target = (va + 5 + rel) & 0xffffffff
        e8_calls.append((va, hb, target, i))
P("total raw E8 instructions decoded: %d" % len(e8_calls))

callers_t = [c for c in e8_calls if c[2] == TARGET]
callers_c = [c for c in e8_calls if c[2] == CMP_TARGET]
P("")
P("--- direct E8 callers targeting 0x528c00 ---")
P("count: %d" % len(callers_t))
for c in callers_t:
    P("  VA=%s bytes=%s target_in_index=%s" % (hx(c[0]), c[1], c[2] in va_index))
P("  VAs: %s" % ",".join(hx(c[0]) for c in callers_t))

# ---------------- STEP 3: comparison target ----------------
P("")
P("=== STEP 3: COMPARISON TARGET 0x526d90 ===")
P("count: %d" % len(callers_c))
for c in callers_c:
    P("  VA=%s bytes=%s target_in_index=%s" % (hx(c[0]), c[1], c[2] in va_index))
P("  VAs: %s" % ",".join(hx(c[0]) for c in callers_c))

# ---------------- helpers for provenance ----------------
REGS = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
        "ax", "bx", "cx", "dx", "si", "di", "bp", "sp")
REG_RE = re.compile(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|si|di|bp|sp)\b", re.I)
WRITE_MNEMS = {"mov", "lea", "xchg", "pop", "and", "or", "xor"}
SZ_RE = re.compile(r"^(byte|word|dword|qword)\s+ptr\s+", re.I)

def push_src(ops):
    first = ops.split(",")[0].strip().lower()
    first = SZ_RE.sub("", first)
    if first in REGS:
        return first, "reg"
    regs = REG_RE.findall(first)
    if regs:
        return regs[0].lower(), "mem"
    return None, "imm"

def last_write(reg, end_idx, start_idx):
    if reg is None:
        return None
    for j in range(end_idx - 1, start_idx - 1, -1):
        va, hb, mnem, ops = lines[j]
        if mnem in WRITE_MNEMS:
            dst = ops.split(",")[0].strip().lower()
            dst = SZ_RE.sub("", dst).strip()
            if dst == reg:
                return (j, lines[j])
            if mnem == "xchg" and reg in [x.strip().lower() for x in ops.split(",")]:
                return (j, lines[j])
    return None

# ---------------- STEP 4: windows + provenance ----------------
P("")
P("=== STEP 4: 40-LINE BACKWARD WINDOWS + ARG1 PROVENANCE ===")
groups = {}
prov_of = {}
pushreg_of = {}
for (va, hb, target, idx) in callers_t:
    start = max(0, idx - 39)
    window = lines[start:idx + 1]
    P("--- caller %s (line index %d, window %s..%s) ---" % (hx(va), idx, hx(window[0][0]), hx(va)))
    for k, (wva, whb, wm, wo) in enumerate(window):
        marker = "  <== E8 CALL" if wva == va else ""
        P("  [%2d] %s %-14s %-8s %s%s" % (k, hx(wva), whb, wm, wo, marker))
    push_idx = None
    for j in range(idx - 1, start - 1, -1):
        if lines[j][2] == "push":
            push_idx = j
            break
    if push_idx is None:
        P("  FINAL_PUSH: NONE in window")
        P("  ARG1_PROV : NONE")
        key = "NONE"
        groups.setdefault(key, []).append(va)
        prov_of[va] = key
        pushreg_of[va] = None
        continue
    pva, phb, pm, po = lines[push_idx]
    sreg, kind = push_src(po)
    P("  FINAL_PUSH: %s bytes=%s ops='%s' source_reg=%s source_kind=%s" %
      (hx(pva), phb, po, sreg, kind))
    lw = last_write(sreg, push_idx, start)
    if lw is None:
        P("  LAST_WRITE: NONE in 40-line window")
        key = "NONE"
    else:
        lj, lline = lw
        P("  LAST_WRITE: %s bytes=%s mnem=%s ops='%s'" %
          (hx(lline[0]), lline[1], lline[2], lline[3]))
        key = lline[3]
    P("  ARG1_PROV : last_write_ops='%s'" % key)
    groups.setdefault(key, []).append(va)
    prov_of[va] = key
    pushreg_of[va] = sreg

P("")
P("--- provenance groups (keyed by exact last-write operand string) ---")
for key, vas in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
    P("  group ops='%s' count=%d VAs=%s" % (key, len(vas), ",".join(hx(v) for v in vas)))
P("distinct groups: %d" % len(groups))

# ---------------- STEP 4b: enclosing function (best effort) ----------------
P("")
P("=== STEP 4b: ENCLOSING FUNCTION (best-effort static boundaries) ===")
for (va, hb, target, idx) in callers_t:
    after_ret = None
    for j in range(idx - 1, -1, -1):
        if lines[j][2] in ("ret", "retn"):
            after_ret = lines[j + 1][0] if j + 1 < len(lines) else lines[j][0] + 1
            break
    prologue = None
    lo = max(-1, idx - 400)
    for j in range(idx - 1, lo, -1):
        if lines[j][2] == "push" and lines[j][3].strip().lower() == "ebp":
            if (j + 1 < len(lines) and lines[j + 1][2] == "mov"
                    and "ebp" in lines[j + 1][3].lower() and "esp" in lines[j + 1][3].lower()):
                prologue = lines[j][0]
                break
    P("  caller %s : func_start_after_ret=%s nearest_push_ebp_prologue=%s" %
      (hx(va), hx(after_ret) if after_ret is not None else "n/a",
       hx(prologue) if prologue is not None else "n/a"))

# ---------------- STEP 5: special caller ----------------
P("")
P("=== STEP 5: SPECIAL CALLER 0x5d76a9 (80-line window) ===")
sidx = va_index.get(SPECIAL)
P("index of 0x5d76a9: %s" % sidx)
if sidx is None:
    P("SPECIAL NOT FOUND -- FAIL")
else:
    sstart = max(0, sidx - 79)
    swin = lines[sstart:sidx + 1]
    P("window line count: %d (range %s..%s)" % (len(swin), hx(swin[0][0]), hx(swin[-1][0])))
    for k, (wva, whb, wm, wo) in enumerate(swin):
        tag = "  <== E8 CALL" if wva == SPECIAL else ""
        P("  [%2d] %s %-14s %-8s %s%s" % (k, hx(wva), whb, wm, wo, tag))
    sv = lines[sidx]
    P("bytes at 0x5d76a9 = %s ; expected e85215f5ff ; match=%s" %
      (sv[1], sv[1] == "e85215f5ff"))
    pidx1 = va_index.get(PUSH_SITE)
    if pidx1 is not None:
        pv = lines[pidx1]
        ok = (pv[2] == "push" and "esi" in pv[3].lower())
        P("site 0x5d76a1 = %s %s '%s' ; push esi match=%s ; within 80-window=%s" %
          (pv[1], pv[2], pv[3], ok, sstart <= pidx1 <= sidx))
    else:
        P("site 0x5d76a1: NOT FOUND in corpus")
    lit = 0
    lit_detail = {}
    for (wva, whb, wm, wo) in swin:
        low = (whb + " " + wm + " " + wo).lower()
        for c in ("7ee350", "7b5440"):
            n = low.count(c)
            if n:
                lit += n
                lit_detail[hx(wva)] = lit_detail.get(hx(wva), 0) + n
    P("literal 0x7ee350 / 0x7b5440 occurrences in 80-line window: %d" % lit)
    P("literal detail: %s" % lit_detail)
    P("special caller ARG1_PROV (from step 4): '%s'" % prov_of.get(SPECIAL, "N/A"))
    P("special caller push source reg (from step 4): %s" % pushreg_of.get(SPECIAL, "N/A"))

# ---------------- STEP 6: controls ----------------
P("")
P("=== STEP 6: POSITIVE / NEGATIVE CONTROLS ===")
n1 = sum(1 for (va, hb, mnem, ops) in lines if va == SPECIAL and hb == "e85215f5ff")
n2 = sum(1 for (va, hb, mnem, ops) in lines if va == TARGET)
P("positive ctrl 1 (exactly one VA 0x5d76a9 with bytes e85215f5ff): count=%d -> %s" %
  (n1, "PASS" if n1 == 1 else "FAIL"))
P("positive ctrl 2 (exactly one VA 0x528c00): count=%d -> %s" %
  (n2, "PASS" if n2 == 1 else "FAIL"))
ti = va_index.get(TARGET)
last_ret = None
if ti is not None:
    for j in range(ti, min(ti + 400, len(lines))):
        va, hb, mnem, ops = lines[j]
        if mnem.startswith("ret"):
            last_ret = lines[j]
            # The callee's own last ret is the ret 0x10 (c21000) at 0x528dbd.
            # Later rets (c20c00 at 0x528ec4/0x528ef9) belong to a DIFFERENT
            # function starting at 0x528e00 (called from 0x528ef3). Stop at the
            # first ret 0x10 -- that is the final ret of function 0x528c00.
            if hb.startswith("c21000"):
                break
P("last ret of 0x528c00: %s" %
  (("%s bytes=%s mnem=%s" % (hx(last_ret[0]), last_ret[1], last_ret[2])) if last_ret else "NONE"))
ret_ok = last_ret is not None and last_ret[1].startswith("c21000")
P("positive ctrl 3 (last ret bytes == c2 10 00): %s -> %s" %
  (last_ret[1] if last_ret else "NONE", "PASS" if ret_ok else "FAIL"))
nfake = sum(1 for c in e8_calls if c[2] == FAKE)
P("negative ctrl (fabricated target 0x12345678): E8 caller count=%d -> %s" %
  (nfake, "PASS" if nfake == 0 else "FAIL"))
pos_ok = (n1 == 1 and n2 == 1 and ret_ok)

# ---------------- verdict signals ----------------
P("")
P("=== VERDICT SIGNALS ===")

# Global vptr-literal census (value operands only, not call targets).
vp_7ee350_lines = [hx(v) for (v, hb, m, o) in lines if "7ee350" in o.lower()]
call_7b5440_lines = [hx(v) for (v, hb, m, o) in lines
                     if m == "call" and o.strip().lower() == "0x7b5440"]
P("global literal 0x7ee350 occurrences in operands: count=%d VAs=%s" %
  (len(vp_7ee350_lines), vp_7ee350_lines))
P("global direct call 0x7b5440 instructions: count=%d" % len(call_7b5440_lines))

# Genuine vptr-family literal window hits: require the hexadecimal literal to
# appear as a DATA value (mov/push with 0x7ee350, 0x7b5440 is a CODE address,
# not a vptr), excluding 'call 0x7b5440' which is a false-positive substring.
genuine_lit = []
for c in callers_t:
    idx = c[3]
    st = max(0, idx - 79)
    hits = []
    for (wva, whb, wm, wo) in lines[st:idx + 1]:
        low = wo.lower()
        if "7ee350" in low and wm in ("mov", "push"):
            hits.append((hx(wva), wm, wo))
    if hits:
        genuine_lit.append(c[0])
        P("  caller %s genuine vptr-literal window hits: %s" % (hx(c[0]), hits))
P("callers with GENUINE vptr literal (mov/push 0x7ee350) in 80-line window: count=%d VAs=%s" %
  (len(genuine_lit), ",".join(hx(v) for v in genuine_lit)))

esi_callers = [c[0] for c in callers_t if pushreg_of.get(c[0]) == "esi"]
P("callers whose final push source reg == esi: count=%d VAs=%s" %
  (len(esi_callers), ",".join(hx(v) for v in esi_callers)))
special_prov = prov_of.get(SPECIAL, "NONE")
same_prov = [v for v, p in prov_of.items() if p == special_prov and v != SPECIAL]
P("callers (other than 0x5d76a9) with identical last-write operand '%s': count=%d VAs=%s" %
  (special_prov, len(same_prov), ",".join(hx(v) for v in same_prov)))
callee_saved = []
for c in callers_t:
    pr = pushreg_of.get(c[0])
    pv = prov_of.get(c[0], "")
    if pr in ("esi", "edi", "ebx", "ebp") and pv.startswith("mov "):
        callee_saved.append(c[0])
P("callers with arg1 push from callee-saved reg whose last write is mov: count=%d VAs=%s" %
  (len(callee_saved), ",".join(hx(v) for v in callee_saved)))

# Distinct-object-origin analysis: group by last-write operand. Vptr-family
# writes (0x7eeXXX / 0x7b5XXX) in the enclosing function of each caller.
other_prov = {k: v for k, v in groups.items() if k != special_prov}
P("distinct provenance groups other than 0x5d76a9's: count=%d" % len(other_prov))
P("  (each group = a distinct arg1 source chain / object origin)")

# --- enclosing-function vptr-family literal scan (0x7eeXXX / 0x7b5XXX) ---
import re as _re
BROAD = _re.compile(r"0x(?:7ee|7b5)[0-9a-f]{3}", _re.I)
VPFAM_CALLERS = []
VPFAM_DETAIL = {}
for (cva, hb, target, idx) in callers_t:
    j = idx
    steps = 0
    while j > 0 and steps < 600 and lines[j][2] not in ("ret", "retn", "int3"):
        j -= 1
        steps += 1
    fs = lines[j + 1][0] if j + 1 < len(lines) else lines[j][0]
    found = []
    for k in range(j + 1, idx + 1):
        vv, hb2, m2, o2 = lines[k]
        if m2 in ("mov", "push") and BROAD.search(o2):
            found.append((hx(vv), m2, o2))
    if found:
        VPFAM_CALLERS.append(cva)
        VPFAM_DETAIL[hx(cva)] = (hx(fs), found)
P("callers whose enclosing function writes a 0x7eeXXX/0x7b5XXX vptr-family literal: count=%d" %
  len(VPFAM_CALLERS))
for cv in sorted(VPFAM_DETAIL):
    fs, fnd = VPFAM_DETAIL[cv]
    P("  caller %s func_start=%s writes=%s" % (cv, fs, fnd[:6]))
P("0x5d76a9 in vptr-family-caller set: %s" % (SPECIAL in VPFAM_CALLERS))

# ---------------- verdict ----------------
P("")
P("=== VERDICT ===")
if not pos_ok:
    verdict = "UNRESOLVED"
    P("positive controls failed -> UNRESOLVED")
elif special_prov == "NONE":
    verdict = "UNRESOLVED"
    P("arg1 provenance of 0x5d76a9 undetermined -> UNRESOLVED")
elif len(VPFAM_CALLERS) >= 2 and SPECIAL in VPFAM_CALLERS:
    verdict = "H2"
    P("second vptr-family call site exists with distinct object origin -> H2")
elif len(other_prov) >= 1:
    verdict = "H2"
    P("second call site exists with a distinct arg1 provenance -> H2")
elif len(genuine_lit) >= 2 and SPECIAL in genuine_lit:
    verdict = "H2"
    P("second genuine vptr-literal-linked call site exists -> H2")
else:
    verdict = "H1"
    P("0x5d76a9 is the only traceable vptr-family caller -> H1")
P("verdict=%s" % verdict)
P("caller_count_528c00=%d" % len(callers_t))
P("caller_count_526d90=%d" % len(callers_c))
P("distinct_provenance_groups=%d" % len(groups))

P("")
P("DONE-B %s" % verdict)

sys.stdout.write("\n".join(out) + "\n")
sys.stdout.flush()
if not pos_ok:
    sys.exit(3)
sys.exit(0)
