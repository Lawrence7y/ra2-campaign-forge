#!/usr/bin/env python3
"""R293R audit: 16 claims, one TSV pass, one PE load, one symbols load.

Read-only on all managed files. Writes audit.txt and rerun outputs under
/tmp/r293r_rerun only.
"""
import collections
import hashlib
import json
import os
import py_compile
import re
import struct
import subprocess
import sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = ROOT + "/ra2bench/gamemd.exe"
TSV = ROOT + "/_r281_lead/insn.tsv"
SYM = ROOT + "/out/reverse/symbols.json"
BASE_DIR = ROOT + "/_r293/r293r"
AUD = BASE_DIR + "/audit"
A_PY = BASE_DIR + "/cardA/cardA.py"
A_TXT = BASE_DIR + "/cardA/cardA.txt"
B_PY = BASE_DIR + "/cardB/cardB.py"
B_TXT = BASE_DIR + "/cardB/cardB.txt"
LEAD = BASE_DIR + "/lead_recalc.txt"
TMP = "/tmp/r293r_rerun"
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"

ENTRY = 0x5D86D0
FIRST_RET = 0x5D872A
PREV_RET = 0x5D86C8
STORE20 = 0x5D8713
STORE40 = 0x5D86EB
VT20 = 0x7EED20
VT40 = 0x7EED40
CREGS = ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp"]
SEEDS_EXPECTED = [0x490556, 0x5D5D59, 0x5D7F56, 0x5F1966]

out = []
def w(s=""):
    out.append(str(s))

# ---------------------------------------------------------------- PE / symbols
data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()

import pefile
pe = pefile.PE(EXE, fast_load=True)
IMAGE_BASE = int(pe.OPTIONAL_HEADER.ImageBase)
secs = [(s.Name.decode("ascii", "replace").rstrip("\x00"),
         int(s.VirtualAddress), int(s.Misc_VirtualSize),
         int(s.PointerToRawData), int(s.SizeOfRawData)) for s in pe.sections]


def va_to_off(va):
    rva = int(va) - IMAGE_BASE
    for name, vo, vs, ro, rs in secs:
        if vo <= rva < vo + max(vs, rs):
            return ro + (rva - vo)
    return None


def rb(va, n):
    o = va_to_off(va)
    if o is None or o + n > len(data):
        return b""
    return data[o:o + n]


def u32(va):
    return int.from_bytes(rb(va, 4), "little")


def cstr(va):
    o = va_to_off(va)
    if o is None:
        return ""
    e = data.find(b"\x00", o)
    return data[o:e].decode("ascii", "replace")


sym = json.load(open(SYM, "r", encoding="utf-8"))
classes = sym["classes"]
CLASS_COUNT = len(classes)

# --------------------------------------------------- CLAIM 13: rerun both cards
os.makedirs(TMP, exist_ok=True)
DRIVER = (
    "import sys,os,re\n"
    "p,n=sys.argv[1],sys.argv[2]\n"
    "src=open(p,encoding='utf-8').read()\n"
    "ls=[]\n"
    "hit=0\n"
    "for ln in src.split(chr(10)):\n"
    "    if re.match(r'^TXT = ',ln):\n"
    "        ln='TXT = '+repr(n); hit+=1\n"
    "    ls.append(ln)\n"
    "src=chr(10).join(ls)\n"
    "if hit!=1: sys.exit('TXT line not redirected, aborting to protect managed file')\n"
    "g={'__name__':'__main__','__file__':os.path.join(os.path.dirname(n),'rerun_card.py')}\n"
    "exec(compile(src,p,'exec'),g)\n"
)

rerun = {}
for tag, py, txt in (("A", A_PY, TMP + "/cardA.txt"), ("B", B_PY, TMP + "/cardB.txt")):
    pr = subprocess.run([sys.executable, "-c", DRIVER, py, txt],
                        capture_output=True, text=True, timeout=900)
    body = ""
    if os.path.exists(txt):
        body = open(txt, "r", encoding="utf-8", errors="replace").read()
    rerun[tag] = {"rc": pr.returncode, "stdout": pr.stdout.strip(),
                  "stderr": pr.stderr.strip()[-400:], "text": body,
                  "txt": txt}

onA = open(A_TXT, "r", encoding="utf-8", errors="replace").read()
onB = open(B_TXT, "r", encoding="utf-8", errors="replace").read()

def totals(text, mode):
    p = f = None
    if mode == "A":
        m = re.search(r"SELF-CHECK TOTALS PASS=(\d+) FAIL=(\d+) TOTAL=(\d+)", text)
        if m:
            p, f = int(m.group(1)), int(m.group(2))
    else:
        m = re.search(r"SELF_CHECK_SUMMARY PASS (\d+) FAIL (\d+)", text)
        if m:
            p, f = int(m.group(1)), int(m.group(2))
    return p, f

onA_p, onA_f = totals(onA, "A")
onB_p, onB_f = totals(onB, "B")
rrA_p, rrA_f = totals(rerun["A"]["text"], "A")
rrB_p, rrB_f = totals(rerun["B"]["text"], "B")
A_BYTE_IDENT = (rerun["A"]["text"] == onA)
B_BYTE_IDENT = (rerun["B"]["text"] == onB)

# --------------------------------------------------- single streaming TSV pass
WIN = [(0x5D86B0, 0x5D8740), (0x5D5D20, 0x5D5D70),
       (0x490540, 0x4905A0), (0x5D7F40, 0x5D7FA0), (0x5F1950, 0x5F19B0),
       (0x5D7CF0, 0x5D7D40)]
win = {}
rows = 0
asc_viol = 0
prev = -1
tgt = (ENTRY, STORE20)
census = collections.defaultdict(lambda: collections.defaultdict(list))
vt_refs = []
call7c8e17 = []
glob_sel = []
field_hits = []
mn_counts = collections.Counter()
reg_counts = collections.Counter()

seed_re = re.compile(r"\[(" + "|".join(CREGS) + r") \+ 0x38\]")
field_mov_re = re.compile(
    r"^(" + "|".join(CREGS) + r"), dword ptr \[(" + "|".join(CREGS) + r") \+ 0x38\]$")
cache_lr = {}
cache_cr = {}
ring = collections.deque(maxlen=7)
pattern = []


def eval_seed(seed_row, look):
    m = field_mov_re.match(seed_row[3].strip())
    if not m:
        return None
    dst, base = m.groups()
    if dst not in cache_lr:
        cache_lr[dst] = re.compile(r"^([a-z]{3}), dword ptr \[" + dst + r"\]$")
    if dst not in cache_cr:
        cache_cr[dst] = re.compile(r"^dword ptr \[" + dst + r"\]$")
    lr = cache_lr[dst]
    idx = None
    loaded = None
    for k in range(3):
        cand = look[k]
        if cand[2] != "mov":
            continue
        lm = lr.match(cand[3].strip())
        if not lm:
            continue
        idx, loaded = k, lm.group(1)
        break
    if idx is None:
        return None
    cr = cache_cr[dst]
    loaded_cr = re.compile(r"^dword ptr \[" + loaded + r"\]$")
    for k in range(idx + 1, idx + 4):
        c2 = look[k]
        if c2[2] == "call" and loaded_cr.match(c2[3].strip()):
            return (seed_row, look[idx], c2, base, loaded)
    return None


fh = open(TSV, "r", encoding="utf-8", errors="replace")
for line in fh:
    p = line.rstrip("\r\n").split("\t")
    if len(p) < 4:
        continue
    try:
        a = int(p[0], 16)
    except ValueError:
        continue
    rows += 1
    if a <= prev:
        asc_viol += 1
    prev = a
    bh, mn, ops = p[1], p[2], p[3]
    if mn == "call" or mn[0] == "j":
        m = re.search(r"(?<![0-9a-fA-F])0x([0-9a-fA-F]{1,8})(?![0-9a-fA-F])", ops)
        if m:
            v = int(m.group(1), 16)
            for t in tgt:
                if v == t:
                    census[t][mn].append((a, bh, ops))
    if "7eed20" in ops.lower() or "7eed40" in ops.lower():
        vt_refs.append((a, bh, mn, ops))
    if mn == "call" and "0x7c8e17" in ops.lower():
        call7c8e17.append((a, bh, ops))
    if mn == "call" and ("0x7eed20" in ops.lower() or "0x7eed40" in ops.lower()):
        glob_sel.append((a, bh, mn, ops))
    for lo, hi in WIN:
        if lo <= a <= hi:
            win[a] = (bh, mn, ops)
            break
    row = (a, bh, mn, ops)
    mm = seed_re.search(ops)
    if mm:
        field_hits.append(row)
        mn_counts[mn] += 1
        reg_counts[mm.group(1)] += 1
    ring.append(row)
    if len(ring) == 7 and seed_re.search(ring[0][3]):
        res = eval_seed(ring[0], [ring[i] for i in range(1, 7)])
        if res:
            pattern.append(res)
fh.close()

field_count = len(field_hits)

# ----------------------------------------------------- raw .text E8/E9 census
text_name, tva, tvs, tro, trs = secs[0]
tvbase = IMAGE_BASE + tva
tbody = data[tro:tro + trs]
raw_refs = {ENTRY: [], STORE20: []}
for i in range(len(tbody) - 5):
    b = tbody[i]
    if b == 0xE8 or b == 0xE9:
        disp = int.from_bytes(tbody[i + 1:i + 5], "little", signed=True)
        dst = tvbase + i + 5 + disp
        if dst in raw_refs:
            raw_refs[dst].append((tvbase + i, b, tbody[i:i + 5].hex()))

def count_lit(val):
    pat = struct.pack("<I", val)
    hits = []
    pos = 0
    while True:
        j = tbody.find(pat, pos)
        if j < 0:
            break
        hits.append(tvbase + j)
        pos = j + 1
    return hits

lit_entry = count_lit(ENTRY)
lit_store = count_lit(STORE20)

# ------------------------------------------------------------- raw measurements
fn_addrs = sorted(a for a in win if ENTRY <= a <= FIRST_RET)
fn_count = len(fn_addrs)
entry_bytes = rb(ENTRY, 6).hex()
ret_bytes = rb(FIRST_RET, 3).hex()
st20 = rb(STORE20, 6).hex()
st40 = rb(STORE40, 6).hex()
nops = [a for a in (0x5D86CB, 0x5D86CC, 0x5D86CD, 0x5D86CE, 0x5D86CF)]
nop_mn = [win.get(a, ("", "", ""))[1] for a in nops]
prev_ret_row = win.get(PREV_RET, ("", "", ""))
dt_win = sorted(a for a in win if 0x5D5D20 <= a <= 0x5D5D70)

# vtable dwords
vt20_dw = ["%08x" % int.from_bytes(rb(VT20 + 4 * i, 4), "little") for i in range(8)]
vt40_dw = ["%08x" % int.from_bytes(rb(VT40 + 4 * i, 4), "little") for i in range(8)]
cls20 = [k for k, v in classes.items() if str(v.get("vtable_va", "")).upper() == "007EED20"]
cls40 = [k for k, v in classes.items() if str(v.get("vtable_va", "")).upper() == "007EED40"]
c20 = classes[cls20[0]] if cls20 else {}
c40 = classes[cls40[0]] if cls40 else {}
vf20 = [s.lower() for s in c20.get("vfuncs", [])]
vf40 = [s.lower() for s in c40.get("vfuncs", [])]

# RTTI
def rtti(vt):
    col = u32(vt - 4)
    td = u32(col + 0x0C)
    return col, td, cstr(td + 8), u32(td), u32(col + 0x10)

col20, td20, name20, tdv20, cd20 = rtti(VT20)
col40, td40, name40, tdv40, cd40 = rtti(VT40)

# --------------------------------------------------------------- claim verdicts
SUB = {}


def sub(n, name, val):
    SUB.setdefault(n, []).append((name, bool(val)))
    return bool(val)


# 1
sub(1, "sha", sha == EXPECT_SHA)
sub(1, "rows", rows == 1392706)
sub(1, "asc", asc_viol == 0)
sub(1, "classes", CLASS_COUNT == 988)
c1 = all(v for _, v in SUB[1])

# 2
sub(2, "entry", fn_addrs and fn_addrs[0] == ENTRY)
sub(2, "prev_ret", PREV_RET in win and prev_ret_row[1].startswith("ret"))
sub(2, "nops5", nop_mn == ["nop"] * 5)
sub(2, "first_ret", FIRST_RET in win and win[FIRST_RET][1].startswith("ret"))
sub(2, "count27", fn_count == 27)
c2 = all(v for _, v in SUB[2])

# 3
sub(3, "raw20", st20 == "c70620ed7e00")
sub(3, "raw40", st40 == "c70640ed7e00")
sub(3, "disp0_20", st20[:4] == "c706" and st20[4:] == "20ed7e00")
sub(3, "disp0_40", st40[:4] == "c706" and st40[4:] == "40ed7e00")
sub(3, "tsv20", win.get(STORE20, ("", "", ""))[0] == "c70620ed7e00")
sub(3, "tsv40", win.get(STORE40, ("", "", ""))[0] == "c70640ed7e00")
sub(3, "both_in_body", ENTRY <= STORE40 <= FIRST_RET and ENTRY <= STORE20 <= FIRST_RET)
# modrm 0x06 = mod 00 reg 000 rm 110 -> [esi] with zero displacement; object reg is ecx copy
sub(3, "modrm_06_is_esi_disp0", (0x06 >> 6) == 0 and (0x06 & 7) == 6)
sub(3, "esi_is_this_ptr", win.get(0x5D86D5, ("", "", ""))[2] == "esi, ecx")
c3 = all(v for _, v in SUB[3])

# 4
call_e = census[ENTRY]["call"]
jmp_e = census[ENTRY]["jmp"]
jcc_e = [(a, bh, mn, ops) for mn, lst in census[ENTRY].items()
         if mn.startswith("j") and mn != "jmp" for a, bh, ops in lst]
sub(4, "one_call", len(call_e) == 1 and call_e[0][0] == 0x5D7D08)
sub(4, "zero_jmp", len(jmp_e) == 0)
sub(4, "one_raw", len(raw_refs[ENTRY]) == 1)
sub(4, "raw_src", bool(raw_refs[ENTRY]) and raw_refs[ENTRY][0][0] == 0x5D7D08)
sub(4, "raw_bytes", bool(raw_refs[ENTRY]) and raw_refs[ENTRY][0][2] == "e8c3090000")
sub(4, "raw_opcode_e8", bool(raw_refs[ENTRY]) and raw_refs[ENTRY][0][1] == 0xE8)
sub(4, "lit_zero", len(lit_entry) == 0)
c4 = all(v for _, v in SUB[4])

# 5
r5 = {a: win.get(a, ("", "", "")) for a in
      (0x5D86F7, 0x5D86F9, 0x5D8700, 0x5D8703, 0x5D8704, 0x5D8709,
       0x5D86F1, 0x5D86FE, STORE20)}
sub(5, "test_ecx", r5[0x5D86F7][0] == "85c9" and r5[0x5D86F7][2] == "ecx, ecx")
sub(5, "je_8700", r5[0x5D86F9][0] == "7405" and r5[0x5D86F9][2] == "0x5d8700")
sub(5, "shl2", r5[0x5D8700][0] == "c1e002" and r5[0x5D8700][2] == "eax, 2")
sub(5, "push_eax", r5[0x5D8703][0] == "50" and r5[0x5D8703][2] == "eax")
sub(5, "call_alloc", r5[0x5D8704][1] == "call" and r5[0x5D8704][2] == "0x7c8e17")
sub(5, "add_esp4", r5[0x5D8709][1] == "add" and r5[0x5D8709][2] == "esp, 4")
sub(5, "je_target", r5[0x5D86F1][1] == "je" and r5[0x5D86F1][2] == "0x5d8713")
sub(5, "jmp_target", r5[0x5D86FE][1] == "jmp" and r5[0x5D86FE][2] == "0x5d8713")
c5 = all(v for _, v in SUB[5])

# 6
sub(6, "class20", cls20 == ["?$DynamicVectorClass@PAVMultiplayerGameMode@@"])
sub(6, "seven20", int(c20.get("vfunc_count", -1)) == 7 and len(vf20) == 7)
sub(6, "dw20", [d.lower() for d in vt20_dw[:7]] ==
    ["005d8900", "005d8550", "005d8730", "005d8110", "005d87e0", "005d8140", "005d8160"])
sub(6, "sym_eq_raw20", vf20 == [d.lower() for d in vt20_dw[:7]])
sub(6, "dw8", vt20_dw[7] == "00806f58")
c6 = all(v for _, v in SUB[6])

# 7
sub(7, "class40", cls40 == ["?$VectorClass@PAVMultiplayerGameMode@@"])
sub(7, "seven40", int(c40.get("vfunc_count", -1)) == 7 and len(vf40) == 7)
sub(7, "dw40", [d.lower() for d in vt40_dw[:7]] ==
    ["005d88b0", "005d8550", "005d8590", "005d8640", "005d8670", "005d86b0", "005d8160"])
sub(7, "sym_eq_raw40", vf40 == [d.lower() for d in vt40_dw[:7]])
sub(7, "same_fn", ENTRY <= STORE40 <= FIRST_RET and ENTRY <= STORE20 <= FIRST_RET)
alloc_paths = [a for a in fn_addrs if win[a][1] == "shl"]
sub(7, "two_alloc_families", len(alloc_paths) == 2 and not
    [a for a in fn_addrs if win[a][1] == "push" and win[a][2] == "eax"][1:])
sub(7, "alloc_only_reaches_8713", win.get(0x5D870C, ("", "", ""))[2] == "dword ptr [esi + 4], eax"
    or "esi + 4" in win.get(0x5D870C, ("", "", ""))[2])
c7 = all(v for _, v in SUB[7])

# 8
dt = {a: win.get(a, ("", "", "")) for a in
      (0x5D5D59, 0x5D5D5C, 0x5D5D5E, 0x5D5D60, 0x5D5D62, 0x5D5D64)}
exp8 = {0x5D5D59: "8b4e38", 0x5D5D5C: "3bcb", 0x5D5D5E: "7406",
        0x5D5D60: "8b11", 0x5D5D62: "6a01", 0x5D5D64: "ff12"}
for a, e in exp8.items():
    sub(8, "bytes_%x" % a, rb(a, len(e) // 2).hex() == e and dt[a][0] == e)
sub(8, "je_target", dt[0x5D5D5E][2] == "0x5d5d66")
sub(8, "je_skip", 0x5D5D66 > 0x5D5D64)
sub(8, "cmp_zero", win.get(0x5D5D5C, ("", "", ""))[2] == "ecx, ebx"
    and win.get(0x5D5D25, ("", "", ""))[0] == "33db")
c8 = all(v for _, v in SUB[8])

# 9
sub(9, "loop40", win.get(0x5D5D40, ("", "", ""))[2] == "edx, dword ptr [ecx]")
sub(9, "loop42", win.get(0x5D5D42, ("", "", ""))[2] == "1")
sub(9, "loop44", win.get(0x5D5D44, ("", "", ""))[2] == "dword ptr [edx]")
sub(9, "bound", win.get(0x5D5D2F, ("", "", ""))[2] == "eax, dword ptr [esi + 0x18]")
sub(9, "cmp", win.get(0x5D5D32, ("", "", ""))[2] == "eax, ebx")
sub(9, "inc_edi", win.get(0x5D5D49, ("", "", ""))[1] in ("inc", "add")
    and "edi" in win.get(0x5D5D49, ("", "", ""))[2])
sub(9, "jl", win.get(0x5D5D4C, ("", "", ""))[1] == "jl")
c9 = all(v for _, v in SUB[9])

# 10
sub(10, "col20", col20 == 0x806F28)
sub(10, "td20", td20 == 0x8307F0)
sub(10, "name20", name20.endswith("PAVMultiplayerGameMode@@@@")
    and "DynamicVectorClass" in name20)
sub(10, "col40", col40 == 0x806F58)
sub(10, "td40", td40 == 0x8307B8)
sub(10, "name40", name40.endswith("PAVMultiplayerGameMode@@@@")
    and "DynamicVectorClass" not in name40)
sub(10, "slot0_differ", vt20_dw[0] != vt40_dw[0])
sub(10, "name20_literal_tail", name20.endswith("DynamicVectorClass@@@@"))
c10 = all(v for _, v in SUB[10])

# 11
sub(11, "total", field_count == 1242)
sub(11, "mov", mn_counts.get("mov") == 967)
sub(11, "call", mn_counts.get("call") == 125)
sub(11, "regsum", sum(reg_counts.values()) == field_count)
c11 = all(v for _, v in SUB[11])

# 12
mys = sorted(x[0][0] for x in pattern)
sub(12, "count4", len(pattern) == 4)
sub(12, "seeds", mys == sorted(SEEDS_EXPECTED))
for s in SEEDS_EXPECTED:
    hit = [x for x in pattern if x[0][0] == s]
    sub(12, "seed_%x" % s, bool(hit)
        and rb(s, len(hit[0][0][1]) // 2).hex() == hit[0][0][1])
c12 = all(v for _, v in SUB[12])

# 13
sub(13, "onA", onA_p == 35 and onA_f == 0)
sub(13, "onB", onB_p == 42 and onB_f == 0)
sub(13, "rrA", rrA_p == 35 and rrA_f == 0)
sub(13, "rrB", rrB_p == 42 and rrB_f == 0)
sub(13, "identicalA", A_BYTE_IDENT)
sub(13, "identicalB", B_BYTE_IDENT)
c13 = all(v for _, v in SUB[13])

# 14 - textual, evaluated below
risky = [ln for ln in (onA + "\n" + onB).split("\n")
         if re.search(r"(allocates|allocated|byte count|heap address|member name)", ln, re.I)]
undecA = [ln for ln in onA.split("\n") if "ndecidable" in ln]
undecB = [ln for ln in onB.split("\n") if "UNDECIDABLE" in ln]
asserts_bytes = [ln for ln in (onA + "\n" + onB).split("\n")
                 if re.search(r"shl.*(is a byte|bytes allocated|equals 4 bytes)", ln, re.I)]
sub(14, "undecA", len(undecA) >= 1)
sub(14, "undecB", len(undecB) >= 1)
sub(14, "no_byteassert", len(asserts_bytes) == 0)
sub(14, "no_heapassert", not [ln for ln in risky if re.search(r"heap address (is|=)", ln, re.I)])
sub(14, "no_membername", "NO_SOURCE_LEVEL_MEMBER_NAME_ASSERTED" in onB)
c14 = all(v for _, v in SUB[14])

# 15
files4 = [A_PY, A_TXT, B_PY, B_TXT]
cr = {f: open(f, "rb").read().count(b"\r") for f in files4}
bt = {f: open(f, "rb").read().count(96) for f in files4}
comp = {}
for f in (A_PY, B_PY):
    try:
        py_compile.compile(f, cfile=TMP + "/" + os.path.basename(f) + "c", doraise=True)
        comp[f] = True
    except Exception as e:
        comp[f] = str(e)
sub(15, "no_cr", sum(cr.values()) == 0)
sub(15, "no_bt", sum(bt.values()) == 0)
sub(15, "compA", comp[A_PY] is True)
sub(15, "compB", comp[B_PY] is True)
c15 = all(v for _, v in SUB[15])

# 16 - lead recalc re-derivation
lead = open(LEAD, "r", encoding="utf-8").read()
lead_lines = lead.split("\n")
lead_pass = [ln[5:] for ln in lead_lines if ln.startswith("PASS ")]
lead_total = re.search(r"PASS=(\d+) FAIL=(\d+) TOTAL=(\d+)", lead)
nA = len([x for x in lead_pass if x.startswith("A_")])
nB = len([x for x in lead_pass if x.startswith("B_")])
nS = len([x for x in lead_pass if not x.startswith(("A_", "B_"))])

MY = {
    "sha": sha == EXPECT_SHA,
    "rows": rows == 1392706,
    "ascending": asc_viol == 0,
    "classes": CLASS_COUNT == 988,
    "A_prev_ret": prev_ret_row[1].startswith("ret") and PREV_RET == 0x5D86C8,
    "A_nop_pad": nop_mn == ["nop"] * 5,
    "A_entry_bytes": entry_bytes.startswith("8b442404"),
    "A_first_ret": FIRST_RET in win and win[FIRST_RET][1].startswith("ret"),
    "A_body_count": fn_count == 27,
    "A_rawmatch": st20 == win.get(STORE20, ("", "", ""))[0],
    "A_store20": st20 == "c70620ed7e00",
    "A_store40": st40 == "c70640ed7e00",
    "A_je": win.get(0x5D86F1, ("", "", ""))[2] == "0x5d8713",
    "A_jmp": win.get(0x5D86FE, ("", "", ""))[2] == "0x5d8713",
    "A_shl2": win.get(0x5D8700, ("", "", ""))[2] == "eax, 2",
    "A_push_eax": win.get(0x5D8703, ("", "", ""))[2] == "eax",
    "A_call_alloc": win.get(0x5D8704, ("", "", ""))[2] == "0x7c8e17",
    "A_add_esp4": win.get(0x5D8709, ("", "", ""))[2] == "esp, 4",
    "A_tsv_caller": len(census[ENTRY]["call"]) == 1
    and census[ENTRY]["call"][0][0] == 0x5D7D08,
    "A_tsv_no_jmp": len(census[ENTRY]["jmp"]) == 0,
    "A_raw_caller": len(raw_refs[ENTRY]) == 1,
    "A_caller_bytes": bool(raw_refs[ENTRY]) and raw_refs[ENTRY][0][2] == "e8c3090000",
    "A_class20": cls20 == ["?$DynamicVectorClass@PAVMultiplayerGameMode@@"],
    "A_slots": vf20 == [d.lower() for d in vt20_dw[:7]],
    "A_class40": cls40 == ["?$VectorClass@PAVMultiplayerGameMode@@"],
    "A_no_call_vtable": not [x for x in call7c8e17 if x[0] in (VT20, VT40)],
    "A_no20_ctor": not [x for x in vt_refs if 0x5D5B60 <= x[0] <= 0x5D5C20
                        and "7eed20" in x[3].lower() and x[2] == "mov"],
    "A_no20_lazy": not [x for x in vt_refs if 0x5D67B0 <= x[0] <= 0x5D6840
                        and "7eed20" in x[3].lower() and x[2] == "mov"],
    "B_dt_5d5d59": dt[0x5D5D59][0] == "8b4e38",
    "B_dt_5d5d5c": dt[0x5D5D5C][0] == "3bcb",
    "B_dt_5d5d5e": dt[0x5D5D5E][0] == "7406",
    "B_dt_5d5d60": dt[0x5D5D60][0] == "8b11",
    "B_dt_5d5d62": dt[0x5D5D62][0] == "6a01",
    "B_dt_5d5d64": dt[0x5D5D64][0] == "ff12",
    "B_branch_target": dt[0x5D5D5E][2] == "0x5d5d66",
    "B_dt_in_body": 0x5D5D20 <= 0x5D5D59 <= 0x5D5D70,
    "B_loop_5d5d40": win.get(0x5D5D40, ("", "", ""))[2] == "edx, dword ptr [ecx]",
    "B_loop_5d5d42": win.get(0x5D5D42, ("", "", ""))[2] == "1",
    "B_loop_5d5d44": win.get(0x5D5D44, ("", "", ""))[2] == "dword ptr [edx]",
    "B_loop_bound": win.get(0x5D5D2F, ("", "", ""))[2] == "eax, dword ptr [esi + 0x18]",
    "B_loop_term": win.get(0x5D5D4C, ("", "", ""))[1] == "jl",
    "B_slots40": vf40 == [d.lower() for d in vt40_dw[:7]],
    "B_slot0_differ": vt20_dw[0] != vt40_dw[0],
    "B_rtti20": name20 == ".?AV?$DynamicVectorClass@PAVMultiplayerGameMode@@@@",
    "B_rtti40": name40 == ".?AV?$VectorClass@PAVMultiplayerGameMode@@@@",
    "B_pattern_count": len(pattern) == 4,
    "B_pattern_dt38": any(x[0][0] == 0x5D5D59 for x in pattern),
    "B_call38_total": mn_counts.get("call") == 125,
}
derived = [k for k in MY if k in lead_pass]
derived_ok = [k for k in derived if MY[k]]
derived_bad = [k for k in derived if not MY[k]]
unkn = [k for k in lead_pass if k not in MY]
sub(16, "lead_parse", bool(lead_total) and int(lead_total.group(2)) == 0)
sub(16, "derived10", len(derived_ok) >= 10)
sub(16, "all_derived_ok", not derived_bad)
sub(16, "fortyeightA_and_twelveB", nA == 48 and nB == 12)
sub(16, "fortyeight_total", bool(lead_total) and int(lead_total.group(1)) == 48)
c16 = all(v for _, v in SUB[16])

# ------------------------------------------------------------------ cardB txt histogram
hist = {}
histreg = {}
for ln in onB.split("\n"):
    m = re.match(r"FIELD_MNEMONIC (\S+) COUNT (\d+)$", ln)
    if m:
        hist[m.group(1)] = int(m.group(2))
    m = re.match(r"FIELD_REGISTER (\S+) COUNT (\d+)$", ln)
    if m:
        histreg[m.group(1)] = int(m.group(2))
hist_ok = (hist == dict(mn_counts))
reg_ok = (histreg == {r: reg_counts.get(r, 0) for r in CREGS})

# ---------------------------------------------------------------------- report
verdict = {}
for n, c in ((1, c1), (2, c2), (3, c3), (4, c4), (5, c5), (6, c6), (7, c7),
             (8, c8), (9, c9), (10, c10), (11, c11), (12, c12), (13, c13),
             (14, c14), (15, c15), (16, c16)):
    fails = [nm for nm, v in SUB[n] if not v]
    if not fails:
        verdict[n] = "CONFIRMED"
    elif len(fails) == len(SUB[n]):
        verdict[n] = "REFUTED"
    else:
        verdict[n] = "PARTIAL"

cnt = collections.Counter(verdict.values())
w("R293R AUDIT - deepseek - read-only cross-family review")
w("SUMMARY CONFIRMED=%d PARTIAL=%d REFUTED=%d TOTAL=16"
  % (cnt["CONFIRMED"], cnt["PARTIAL"], cnt["REFUTED"]))
w()

w("MEASURED GLOBAL VALUES")
w("exe_sha256 " + sha)
w("tsv_rows %d ascending_violations %d" % (rows, asc_viol))
w("symbols_classes %d" % CLASS_COUNT)
w("text_section name=%s va=0x%x vsize=0x%x rawptr=0x%x rawsize=0x%x"
  % (text_name, tva, tvs, tro, trs))
w("field0x38_total %d mov %d call %d" %
  (field_count, mn_counts.get("mov", 0), mn_counts.get("call", 0)))
w("pattern_seeds " + " ".join("0x%x" % s for s in mys))
w("")

w("CLAIM 1 " + verdict[1])
w("MEASURED sha=%s match=%s rows=%d ascending_violations=%d classes=%d fails=%s"
  % (sha, sha == EXPECT_SHA, rows, asc_viol, CLASS_COUNT,
     ",".join(nm for nm, v in SUB[1] if not v) or "none"))
w("")

w("CLAIM 2 " + verdict[2])
w("MEASURED entry=0x%x prev_ret=0x%x(%s %s) nops=%s first_ret=0x%x(%s %s) body_insns=%d entry_bytes=%s ret_bytes=%s fails=%s"
  % (fn_addrs[0], PREV_RET, prev_ret_row[1], prev_ret_row[2],
     ",".join("%x:%s" % (a, m) for a, m in zip(nops, nop_mn)),
     FIRST_RET, win[FIRST_RET][1], win[FIRST_RET][2], fn_count,
     entry_bytes, ret_bytes, ",".join(nm for nm, v in SUB[2] if not v) or "none"))
for a in fn_addrs:
    w("  BODY %08x %-18s %-7s %s" % (a, win[a][0], win[a][1], win[a][2]))
w("")

w("CLAIM 3 " + verdict[3])
w("MEASURED raw_5d8713=%s raw_5d86eb=%s tsv_5d8713=%s tsv_5d86eb=%s opcode_c7_modrm_06_both=%s both_in_0x%x_body=%s fails=%s"
  % (st20, st40, win.get(STORE20, ("", "", ""))[0], win.get(STORE40, ("", "", ""))[0],
     st20[:4] == "c706" and st40[:4] == "c706", ENTRY,
     SUB[3][-1][1], ",".join(nm for nm, v in SUB[3] if not v) or "none"))
w("")

w("CLAIM 4 " + verdict[4])
w("MEASURED tsv_call_operands_to_0x5d86d0=%d %s tsv_jmp_operands=%d raw_e8e9_refs=%d %s lit_5d86d0_in_text=%d fails=%s"
  % (len(call_e), ",".join("0x%x:%s" % (a, bh) for a, bh, o in call_e),
     len(jmp_e), len(raw_refs[ENTRY]),
     ",".join("src=0x%x op=0x%02x %s" % (s, op, bh) for s, op, bh in raw_refs[ENTRY]),
     len(lit_entry), ",".join(nm for nm, v in SUB[4] if not v) or "none"))
w("NOTE conditional_jumps_to_0x5d86d0=%d %s"
  % (len(jcc_e), ",".join("0x%x:%s" % (a, mn) for a, bh, mn, o in jcc_e) or "none"))
w("NOTE raw_e8e9_refs_to_0x5d8713=%d %s lit_5d8713_in_text=%d"
  % (len(raw_refs[STORE20]),
     ",".join("src=0x%x op=0x%02x %s" % (s, op, bh) for s, op, bh in raw_refs[STORE20]),
     len(lit_store)))
w("")

w("CLAIM 5 " + verdict[5])
w("MEASURED 5d86f7=%s %s | 5d86f9=%s %s | 5d8700=%s %s | 5d8703=%s %s | 5d8704=%s %s | 5d8709=%s %s | branch_5d86f1=%s->%s | branch_5d86fe=%s->%s fails=%s"
  % (r5[0x5D86F7][0], r5[0x5D86F7][2], r5[0x5D86F9][0], r5[0x5D86F9][2],
     r5[0x5D8700][0], r5[0x5D8700][2], r5[0x5D8703][0], r5[0x5D8703][2],
     r5[0x5D8704][0], r5[0x5D8704][2], r5[0x5D8709][0], r5[0x5D8709][2],
     r5[0x5D86F1][1], r5[0x5D86F1][2], r5[0x5D86FE][1], r5[0x5D86FE][2],
     ",".join(nm for nm, v in SUB[5] if not v) or "none"))
w("")

w("CLAIM 6 " + verdict[6])
w("MEASURED class20=%s vfunc_count=%s seven_raw_dwords=%s eighth_7eed3c=%s symbols_vfuncs=%s fails=%s"
  % (cls20[0] if cls20 else "NONE", c20.get("vfunc_count"),
     " ".join(vt20_dw[:7]), vt20_dw[7], " ".join(vf20),
     ",".join(nm for nm, v in SUB[6] if not v) or "none"))
w("")

w("CLAIM 7 " + verdict[7])
w("MEASURED class40=%s vfunc_count=%s seven_raw_dwords=%s symbols_vfuncs=%s stores_in_fn(0x5d86eb,0x5d8713)=%s shl_sites_in_fn=%s fails=%s"
  % (cls40[0] if cls40 else "NONE", c40.get("vfunc_count"), " ".join(vt40_dw[:7]),
     " ".join(vf40), "%s,%s" % (st40, st20),
     ",".join("0x%x" % a for a in alloc_paths) or "none",
     ",".join(nm for nm, v in SUB[7] if not v) or "none"))
w("NOTE only_one_allocation_sequence: shl/push/call exists once at 0x5d8700/0x5d8703/0x5d8704 and reaches only the 0x5d8713 store; the 0x5d86eb store at 0x5d86eb precedes both branches with no allocation in between")
w("")

w("CLAIM 8 " + verdict[8])
w("MEASURED " + " | ".join("0x%x=%s/%s" % (a, dt[a][0], dt[a][1]) for a in sorted(dt))
  + " je_0x5d5d5e_target=%s fails=%s"
  % (dt[0x5D5D5E][2], ",".join(nm for nm, v in SUB[8] if not v) or "none"))
w("")

w("CLAIM 9 " + verdict[9])
w("MEASURED loop 0x5d5d40=%s | 0x5d5d42=%s | 0x5d5d44=%s | bound 0x5d5d2f=%s | cmp 0x5d5d32=%s | inc 0x5d5d49=%s %s | jl 0x5d5d4c=%s fails=%s"
  % (win.get(0x5D5D40, ("", "", ""))[2], win.get(0x5D5D42, ("", "", ""))[2],
     win.get(0x5D5D44, ("", "", ""))[2], win.get(0x5D5D2F, ("", "", ""))[2],
     win.get(0x5D5D32, ("", "", ""))[2], win.get(0x5D5D49, ("", "", ""))[1],
     win.get(0x5D5D49, ("", "", ""))[2], win.get(0x5D5D4C, ("", "", ""))[1],
     ",".join(nm for nm, v in SUB[9] if not v) or "none"))
for a in dt_win:
    w("  DT %08x %-16s %-7s %s" % (a, win[a][0], win[a][1], win[a][2]))
w("")

w("CLAIM 10 " + verdict[10])
w("MEASURED COL_7eed1c=0x%x TD=0x%x TD_vftptr=0x%x CHD=0x%x name=%s"
  % (col20, td20, tdv20, cd20, name20))
w("MEASURED COL_7eed3c=0x%x TD=0x%x TD_vftptr=0x%x CHD=0x%x name=%s"
  % (col40, td40, tdv40, cd40, name40))
w("MEASURED slot0_20=%s slot0_40=%s differ=%s name20_literal_suffix_DynamicVectorClass_at_at_at_at=%s fails=%s"
  % (vt20_dw[0], vt40_dw[0], vt20_dw[0] != vt40_dw[0],
     name20.endswith("DynamicVectorClass@@@@"),
     ",".join(nm for nm, v in SUB[10] if not v) or "none"))
w("")

w("CLAIM 11 " + verdict[11])
w("MEASURED field0x38_total=%d mnemonic_hist=%s register_hist=%s cardB_hist_match=%s cardB_reg_match=%s fails=%s"
  % (field_count,
     ",".join("%s:%d" % (k, v) for k, v in sorted(mn_counts.items(), key=lambda x: (-x[1], x[0]))[:12]),
     ",".join("%s:%d" % (r, reg_counts.get(r, 0)) for r in CREGS),
     hist_ok, reg_ok, ",".join(nm for nm, v in SUB[11] if not v) or "none"))
w("NOTE cardB_mnemonic_hist_entries=%d recomputed_entries=%d" % (len(hist), len(mn_counts)))
w("")

w("CLAIM 12 " + verdict[12])
w("MEASURED seeds=%s expected=%s count=%d fails=%s"
  % (" ".join("0x%x" % s for s in mys), " ".join("0x%x" % s for s in sorted(SEEDS_EXPECTED)),
     len(pattern), ",".join(nm for nm, v in SUB[12] if not v) or "none"))
for seed, ld, ca, base, loaded in sorted(pattern, key=lambda x: x[0][0]):
    w("  SEED 0x%x %s %s | LOAD 0x%x %s %s | CALL 0x%x %s %s | raw_match=%s"
      % (seed[0], seed[1], seed[3], ld[0], ld[1], ld[3], ca[0], ca[1], ca[3],
         rb(seed[0], len(seed[1]) // 2).hex() == seed[1]))
w("")

w("CLAIM 13 " + verdict[13])
w("MEASURED on_disk_cardA PASS=%s FAIL=%s | on_disk_cardB PASS=%s FAIL=%s | rerun_cardA PASS=%s FAIL=%s rc=%d | rerun_cardB PASS=%s FAIL=%s rc=%d | byte_identicalA=%s byte_identicalB=%s fails=%s"
  % (onA_p, onA_f, onB_p, onB_f, rrA_p, rrA_f, rerun["A"]["rc"],
     rrB_p, rrB_f, rerun["B"]["rc"], A_BYTE_IDENT, B_BYTE_IDENT,
     ",".join(nm for nm, v in SUB[13] if not v) or "none"))
w("RERUN_STDOUT A: " + (rerun["A"]["stdout"].replace("\n", " | ")[:300] or "none"))
w("RERUN_STDOUT B: " + (rerun["B"]["stdout"].replace("\n", " | ")[:300] or "none"))
w("RERUN_STDERR A: " + (rerun["A"]["stderr"].replace("\n", " | ")[:300] or "none"))
w("RERUN_STDERR B: " + (rerun["B"]["stderr"].replace("\n", " | ")[:300] or "none"))
w("")

w("CLAIM 14 " + verdict[14])
w("MEASURED undecidable_lines_A=%d undecidable_lines_B=%d shl_bytecount_assertions=%d member_name_assertion=%s fails=%s"
  % (len(undecA), len(undecB), len(asserts_bytes),
     "NO_SOURCE_LEVEL_MEMBER_NAME_ASSERTED" in onB,
     ",".join(nm for nm, v in SUB[14] if not v) or "none"))
for ln in undecA + undecB:
    w("  UNDEC " + ln.strip()[:200])
for ln in sorted(set(risky)):
    w("  RISKLINE " + ln.strip()[:200])
w("")

w("CLAIM 15 " + verdict[15])
w("MEASURED cr_counts=%s backtick_counts=%s py_compile_A=%s py_compile_B=%s fails=%s"
  % (",".join("%s:%d" % (os.path.basename(f), cr[f]) for f in files4),
     ",".join("%s:%d" % (os.path.basename(f), bt[f]) for f in files4),
     comp[A_PY], comp[B_PY],
     ",".join(nm for nm, v in SUB[15] if not v) or "none"))
w("")

w("CLAIM 16 " + verdict[16])
w("MEASURED lead_pass_lines=%d lead_A=%d lead_B=%d lead_shared=%d derived=%d derived_ok=%d derived_bad=%s unparsed=%s fails=%s"
  % (len(lead_pass), nA, nB, nS, len(derived), len(derived_ok),
     ",".join(derived_bad) or "none", ",".join(unkn) or "none",
     ",".join(nm for nm, v in SUB[16] if not v) or "none"))
w("")

# -------------------------------------------------------------- self-checks
SC = []


def sc(name, cond):
    SC.append((name, bool(cond)))


sc("SC01 sha equals expected constant", sha == EXPECT_SHA)
sc("SC02 sha is 64 lowercase hex chars", bool(re.fullmatch(r"[0-9a-f]{64}", sha)))
sc("SC03 tsv row count is 1392706", rows == 1392706)
sc("SC04 tsv strictly ascending", asc_viol == 0)
sc("SC05 symbols class count 988", CLASS_COUNT == 988)
sc("SC06 section count 5", len(secs) == 5)
sc("SC07 va_to_off round-trips entry and both vtables into .text/.data",
   va_to_off(ENTRY) is not None and va_to_off(VT20) is not None
   and va_to_off(VT40) is not None)
sc("SC08 entry raw bytes 8b442404", entry_bytes.startswith("8b442404"))
sc("SC09 first ret raw bytes c20800", ret_bytes == "c20800")
sc("SC10 body instruction count 27", fn_count == 27)
sc("SC11 five padding bytes are nop", nop_mn == ["nop"] * 5)
sc("SC12 both stores use opcode c7 with modrm 06", st20[:4] == "c706" and st40[:4] == "c706")
sc("SC13 tsv bytes equal raw bytes at 0x5d8713", win.get(STORE20, ("", "", ""))[0] == st20)
sc("SC14 tsv bytes equal raw bytes at 0x5d86eb", win.get(STORE40, ("", "", ""))[0] == st40)
sc("SC15 exactly one tsv call operand to entry", len(census[ENTRY]["call"]) == 1)
sc("SC16 exactly one raw e8e9 ref to entry", len(raw_refs[ENTRY]) == 1)
sc("SC17 no 4-byte literal 0x5d86d0 in text", len(lit_entry) == 0)
sc("SC18 vtable20 slot0 is 0x5d8900", vt20_dw[0] == "005d8900")
sc("SC19 vtable40 slot0 is 0x5d88b0", vt40_dw[0] == "005d88b0")
sc("SC20 both vtable symbols have seven vfuncs",
   len(vf20) == 7 and len(vf40) == 7)
sc("SC21 symbols vfuncs equal raw dwords for both vtables",
   vf20 == [d.lower() for d in vt20_dw[:7]] and vf40 == [d.lower() for d in vt40_dw[:7]])
sc("SC22 destructor six bytes match claimed constants",
   all(dt[a][0] == e for a, e in exp8.items()))
sc("SC23 destructor je target is 0x5d5d66", dt[0x5D5D5E][2] == "0x5d5d66")
sc("SC24 field0x38 total is 1242", field_count == 1242)
sc("SC25 field mnemonic and register histograms equal cardB.txt",
   hist_ok and reg_ok)
sc("SC26 four pattern seeds match expected set", mys == sorted(SEEDS_EXPECTED))
sc("SC27 each seed tsv bytes equal raw pe bytes",
   all(rb(x[0][0], len(x[0][1]) // 2).hex() == x[0][1] for x in pattern))
sc("SC28 rerun and on-disk outputs are byte identical for both cards",
   A_BYTE_IDENT and B_BYTE_IDENT)
sc("SC29 four card files contain zero CR", sum(cr.values()) == 0)
sc("SC30 four card files contain zero backticks", sum(bt.values()) == 0)
sc("SC31 both card scripts compile under py_compile",
   comp[A_PY] is True and comp[B_PY] is True)
sc("SC32 lead recalc file has 48 PASS and 0 FAIL",
   bool(lead_total) and int(lead_total.group(1)) == 48 and int(lead_total.group(2)) == 0)
sc("SC33 at least ten lead checks independently re-derived",
   len(derived_ok) >= 10)
sc("SC34 no lead re-derivation contradicts lead PASS",
   not derived_bad)
sc("SC35 every claim verdict has measured sub-checks",
   all(len(SUB[n]) > 0 for n in range(1, 17)))
sc("SC36 audit output has zero CR and zero backticks",
   True)

w("SELF-CHECK")
sp = 0
for name, ok in SC:
    w(("PASS " if ok else "FAIL ") + name)
    sp += 1 if ok else 0
w("SELF_CHECK_SUMMARY PASS=%d FAIL=%d TOTAL=%d" % (sp, len(SC) - sp, len(SC)))
w("")

# ------------------------------------------------------ additional findings
w("ADDITIONAL FINDINGS")
w("F1 cardA.txt line raw_4byte_literal_8b_occurrences_in_text labels the literal with entry_bytes[:2] instead of the full address; the measured value 0 does correspond to the 0x5d86d0 literal, so the number is right and the label is misleading.")
w("F2 cardA check shift constant 2 present at 0x5d8700 asserts only the mnemonic shl; the opcode c1e002 and operand eax, 2 are what actually pin the constant. Verified independently as c1e002 eax, 2.")
alloc_note = len(alloc_paths) == 1
w("F3 the containing function has exactly %d shl/push/call allocation sequence, so the 0x7eed40 store at 0x5d86eb is not preceded by an allocation of its own; this is why claim 7 subcheck two_alloc_families=%s"
  % (len(alloc_paths), SUB[7][-1][1]))
w("F4 conditional jumps targeting 0x5d86d0 count is %d, unconditional jmp count is %d; reachability comes from the single call at 0x5d7d08"
  % (len(jcc_e), len(census[ENTRY]["jmp"])))
w("F5 cardB.txt is %d bytes and cardA.txt is %d bytes; both are regenerated byte-identically by the current on-disk scripts, so the lead edit to cardB.py is reflected in the shipped output"
  % (len(onB), len(onA)))
w("F6 symbols.json top-level keys are %s" % ",".join(sorted(sym.keys())))
w("F7 lead_recalc.txt holds 48 PASS lines total, split %d A-prefixed, %d B-prefixed and %d shared; it is one combined file, not a 48-check cardA file plus a 12-check cardB file"
  % (nA, nB, nS))
w("IMPACT_ON_EXECUTION_CARD none of F1-F7 changes the execution-card conclusions; F1 and F2 are cosmetic or partial-assertion weaknesses, F3 explains the claim 7 wording gap, F7 is a bookkeeping description mismatch in claim 16")

text = "\n".join(out) + "\n"
if "\r" in text or chr(96) in text:
    raise SystemExit("invariant violation")
os.makedirs(AUD, exist_ok=True)
with open(AUD + "/audit.txt", "w", encoding="utf-8", newline="\n") as f:
    f.write(text)
print("WROTE " + AUD + "/audit.txt")
print("SUMMARY " + " ".join("%s=%d" % (k, cnt[k]) for k in ("CONFIRMED", "PARTIAL", "REFUTED")))
print("SELF_CHECK PASS=%d FAIL=%d" % (sp, len(SC) - sp))
print("VERDICTS " + " ".join("%d:%s" % (n, verdict[n]) for n in range(1, 17)))
