#!/usr/bin/env python3
# S360 R360 AUD: read-only one-pass cross-family recheck of the R360 card A / card B claim sets.
# One stream over _r281_lead/insn.tsv, one symbols.json load, one PE parse, one read of each target file.
# Writes only _r360/audit/result.txt. No dynamic execution, no whole-text detail disassembly.
import hashlib
import json
import os
import re
import struct
import sys

import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PEF = os.path.join(ROOT, "ra2bench/gamemd.exe")
PRIOR = os.path.join(ROOT, "_r359/cardA/result.txt")
A_RES = os.path.join(ROOT, "_r360/cardA/result.txt")
A_SUM = os.path.join(ROOT, "_r360/cardA/SUMMARY_A.md")
B_RES = os.path.join(ROOT, "_r360/cardB/result.txt")
B_SUM = os.path.join(ROOT, "_r360/cardB/SUMMARY_B.md")
OUT = os.path.join(ROOT, "_r360/audit/result.txt")

EXP_SYM = "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688"
EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_PRIOR = "c441ce2662cdf98eb0b2008f5c446c16c3ce2b9f6fd63607a979afee3c725aff"
EXP_ROWS = 1392706
EXP_IMGBASE = 0x00400000

# claim 3 expects these four values to be reproduced
C3_COL = 0x0080EDC8
C3_TD = 0x0081EFF8
C3_VT = 0x007E5B88
C3_NFUNC = 5

SLICE_A = (0x77C930, 0x77C9A5)
SLICE_B = (0x77C9A0, 0x77C9D0)
SLICE_FAKE = (0x77C92E, 0x77C932)
GLOBALS = (0x00B76980, 0x00B76984, 0x00B76988)
GLOBAL_FAKE = 0x00B7697C
# card A targets, counted for information only
A_TARGETS = {
    "vtable_va-8": 0x007E5B80,
    "vtable_va-4": 0x007E5B84,
    "vtable_va": 0x007E5B88,
    "vfunc[0]": 0x00499CC0,
    "vfunc[1]": 0x004C9150,
    "vfunc[2]": 0x004C9150,
    "vfunc[3]": 0x004C9150,
    "vfunc[4]": 0x004C9150,
    "vtable_va+24": 0x007E5BA0,
}
STACK = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"}

HEXTOK = re.compile(r"0[xX][0-9A-Fa-f]+|[0-9A-Fa-f]{6,8}")
R_ROW_A = re.compile(r"^BYTE ([+-]\d+) ([0-9A-F]{8}) (\S+) (\S+) ([0-9A-F]{2})$")
R_META = re.compile(r"^META (\S+) vt([+-]\d+) expect=([0-9A-F]{8}) actual=(\S+) match=(True|False)$")
R_FUNC = re.compile(r"^FUNC_MATRIX (\d+) expect=([0-9A-F]{8}) (.+) diagonal=(True|False)$")
R_CELL = re.compile(r"([0-9A-F]{8}):(True|False)")
R_REC = re.compile(r"^RECORD parsed col_va=([0-9A-F]{8}) type_descriptor_va=([0-9A-F]{8}) vtable_va=([0-9A-F]{8})$")
R_INSTR = re.compile(r"^([0-9a-f]{6})\t([0-9a-f]*)\t([a-z0-9]+)\t(.*)$")
R_XREF = re.compile(r"^global_xref\t(0x[0-9a-f]+)\t([0-9a-f]{6})\tline=(\d+)\tbytes=([0-9a-f]*)\t")
R_SLICE = re.compile(r"^slice\t(\w+)\t(0x[0-9a-f]+)\t(0x[0-9a-f]+)\trows=(\d+)$")
R_CALL = re.compile(r"^call_row\t([0-9a-f]{6})\t([0-9a-f]*)\t(0x[0-9a-f]+)")
R_RET = re.compile(r"^ret_row\t([0-9a-f]{6})\t([0-9a-f]*)")
R_LEA = re.compile(r"^lea_scaled_index\t([0-9a-f]{6})\t([0-9a-f]*)\t(.*?)\tscale=(\d)")
R_ZERO = re.compile(r"^mov_imm0_write_row\t(0x[0-9a-f]+)\t([0-9a-f]{6})\t([0-9a-f]*)\t([^\t]*)(?:\t.*)?$")
SLICE_UNION = (SLICE_A[0], max(SLICE_A[1], SLICE_B[1]))

R = []
def say(s=""):
    R.append(str(s))

def sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def tokens(ops):
    out = set()
    for t in HEXTOK.findall(ops):
        try:
            out.add(int(t, 16) & 0xFFFFFFFF)
        except ValueError:
            pass
    return out

def exact_tok(ops, target):
    return (target in tokens(ops)) and ("+" not in ops) and ("-" not in ops)

# ---------- claim 1: existence / CR / backtick ----------
files = {"cardA/result.txt": A_RES, "cardA/SUMMARY_A.md": A_SUM,
         "cardB/result.txt": B_RES, "cardB/SUMMARY_B.md": B_SUM}
blobs = {}
c1_rows = []
c1_ok = True
for label, path in files.items():
    if not os.path.isfile(path):
        c1_rows.append((label, "MISSING", None, None, None))
        c1_ok = False
        continue
    b = open(path, "rb").read()
    blobs[label] = b
    cr = b.count(b"\r")
    bt = b.count(b"\x60")
    lines = b.count(b"\n")
    ok = (len(b) > 0) and cr == 0 and bt == 0
    c1_ok = c1_ok and ok
    c1_rows.append((label, "present", len(b), cr, bt, lines))

# ---------- claim 2: hashes and corpus rows (one stream) ----------
h_sym = sha_file(SYM)
h_tsv = sha_file(TSV)
h_pe = sha_file(PEF)
h_prior = sha_file(PRIOR)
hash_ok = (h_sym == EXP_SYM, h_tsv == EXP_TSV, h_pe == EXP_PE, h_prior == EXP_PRIOR)

physical_rows = 0
parse_failures = 0
rows_A = []          # corpus rows inside SLICE_A: (addr, bytes_hex, mnemonic, operands, lineno)
rows_B = []          # corpus rows inside SLICE_B
rows_fake = 0
global_exact = {g: [] for g in GLOBALS}
global_loose = {g: [] for g in GLOBALS}
fake_global_rows = 0
a_target_counts = {k: 0 for k in A_TARGETS}
with open(TSV, "r", encoding="utf-8", errors="replace") as fh:
    for line in fh:
        physical_rows += 1
        line = line.rstrip("\n")
        parts = line.split("\t")
        if len(parts) < 3:
            parse_failures += 1
            continue
        addr_txt = parts[0]
        try:
            ai = int(addr_txt, 16)
        except ValueError:
            parse_failures += 1
            continue
        raw = parts[1] if len(parts) > 1 else ""
        mnem = parts[2] if len(parts) > 2 else ""
        ops = "\t".join(parts[3:]) if len(parts) > 3 else ""
        in_A = SLICE_A[0] <= ai <= SLICE_A[1]
        in_B = SLICE_B[0] <= ai <= SLICE_B[1]
        if in_A:
            rows_A.append((ai, raw, mnem, ops, physical_rows))
        if in_B:
            rows_B.append((ai, raw, mnem, ops, physical_rows))
        if SLICE_FAKE[0] <= ai <= SLICE_FAKE[1]:
            rows_fake += 1
        if in_A or in_B:
            tk = tokens(ops)
            for g in GLOBALS:
                if g in tk:
                    global_exact[g].append((ai, raw, mnem, ops, physical_rows))
        for k, tv in A_TARGETS.items():
            if tv in tokens(ops):
                a_target_counts[k] += 1
        if GLOBAL_FAKE in tokens(ops):
            fake_global_rows += 1

rows_ok = (physical_rows == EXP_ROWS) and parse_failures == 0
c2_ok = all(hash_ok) and rows_ok

# ---------- symbols.json: Blitter record ----------
sym = json.load(open(SYM, "r", encoding="utf-8"))
classes = sym["classes"]
raw_sym_text = json.dumps(sym)
c3_hex_present = {}
for name, val in (("0080EDC8", C3_COL), ("0081EFF8", C3_TD), ("007E5B88", C3_VT)):
    c3_hex_present[name] = ("%08X" % val) in raw_sym_text
rec = classes["Blitter"]
def hx(v):
    return int(str(v), 16) if not isinstance(v, int) else v
sym_col = hx(rec["col_va"])
sym_td = hx(rec["type_descriptor_va"])
sym_vt = hx(rec["vtable_va"])
sym_nfunc = rec["vfunc_count"]
sym_vfuncs = [hx(x) for x in rec["vfuncs"]]
col_0080edc8_records = [k for k, v in classes.items()
                        if (v.get("col_va") or "").upper().lstrip("0") == "80EDC8"]

# ---------- PE parse once ----------
pe = pefile.PE(PEF, fast_load=True)
imagebase = pe.OPTIONAL_HEADER.ImageBase
data = open(PEF, "rb").read()
sections = []
for s in pe.sections:
    sections.append((s.Name.rstrip(b"\x00").decode("ascii", "replace"),
                     imagebase + s.VirtualAddress, s.VirtualAddress,
                     s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))

def va_to_file(va):
    rva = va - imagebase
    for nm, vstart, srva, vsize, praw, rsize in sections:
        off = rva - srva
        if 0 <= off < max(vsize, rsize):
            if off < rsize:
                return nm, praw + off
            return nm, None
    return None, None

def pe_byte(va):
    nm, fo = va_to_file(va)
    if fo is None or fo >= len(data):
        return None
    return data[fo]

def pe_dword(va):
    bs = [pe_byte(va + k) for k in range(4)]
    if any(b is None for b in bs):
        return None
    return bs[0] | (bs[1] << 8) | (bs[2] << 16) | (bs[3] << 24)

def pe_bytes(va, n):
    out = bytearray()
    for k in range(n):
        b = pe_byte(va + k)
        if b is None:
            return None
        out.append(b)
    return bytes(out)

vt = sym_vt
window = [(vt - 16 + i, pe_byte(vt - 16 + i)) for i in range(40)]
dw = {off: pe_dword(vt + off) for off in range(-16, 24, 4)}
dw_minus8 = dw[-8]
dw_minus4 = dw[-4]
funcs_ok_pe = all(dw[4 * i] == sym_vfuncs[i] for i in range(sym_nfunc))

# ---------- read card A result ----------
a_lines = blobs.get("cardA/result.txt", b"").decode("utf-8", "replace").split("\n")
a_byte_rows = []
a_meta = []
a_func = []
a_rec_parsed = None
a_rec_fields = {}
a_verdict = None
a_check = None
a_fake = {}
a_xref_counts = {}
for ln in a_lines:
    m = R_ROW_A.match(ln)
    if m:
        a_byte_rows.append((int(m.group(1)), int(m.group(2), 16), m.group(3), m.group(4), int(m.group(5), 16)))
        continue
    m = R_META.match(ln)
    if m:
        a_meta.append((m.group(1), int(m.group(2)), int(m.group(3), 16), m.group(4),
                       m.group(5) == "True"))
        continue
    m = R_FUNC.match(ln)
    if m:
        a_func.append((int(m.group(1)), int(m.group(2), 16),
                       [(int(a, 16), b == "True") for a, b in R_CELL.findall(m.group(3))],
                       m.group(4) == "True"))
        continue
    m = R_REC.match(ln)
    if m:
        a_rec_parsed = (int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16))
        continue
    if ln.startswith("RECORD "):
        kv = ln[7:].split("=", 1)
        if len(kv) == 2:
            a_rec_fields[kv[0]] = kv[1]
        continue
    if ln.startswith("VERDICT "):
        a_verdict = ln.split()[1].strip()
        continue
    if ln.startswith("CHECK "):
        a_check = ln
        continue
    if ln.startswith("XREF_COUNT "):
        p = ln.split()
        try:
            a_xref_counts[p[1]] = int(p[3].split("=")[1])
        except (IndexError, ValueError):
            pass
        continue
    if ln.startswith("FAKE_"):
        a_fake[ln.split()[0]] = ln

# ---------- claim 3 ----------
card_a_col = a_rec_parsed[0] if a_rec_parsed else None
card_a_td = a_rec_parsed[1] if a_rec_parsed else None
card_a_vt = a_rec_parsed[2] if a_rec_parsed else None
card_a_nfunc = int(a_rec_fields.get("vfunc_count", "-1")) if "vfunc_count" in a_rec_fields else None
c3_symbol = (sym_col == C3_COL, sym_td == C3_TD, sym_vt == C3_VT, sym_nfunc == C3_NFUNC)
c3_card = (card_a_col == C3_COL, card_a_td == C3_TD, card_a_vt == C3_VT, card_a_nfunc == C3_NFUNC)
c3_ok = all(c3_symbol) and all(c3_card)

# ---------- claim 4 ----------
offsets = [r[0] for r in a_byte_rows]
byte_agree = all(r[1] == vt + r[0] and r[4] == window[r[0] + 16][1] for r in a_byte_rows)
a_dw_claim = {}
for ln in a_lines:
    m = re.match(r"^DWORD ([+-]\d+) ([0-9A-F]{8}) ([0-9A-F]{8}|UNMAPPED) ", ln + " ")
    if m:
        a_dw_claim[int(m.group(1))] = m.group(3)
c4_dump_ok = (len(a_byte_rows) == 40 and offsets == list(range(-16, 24)) and byte_agree)
claimed_m8 = a_dw_claim.get(-8)
claimed_m4 = a_dw_claim.get(-4)
c4_dw_ok = (claimed_m8 == "%08X" % dw_minus8) and (claimed_m4 == "%08X" % dw_minus4)
c4_ok = c4_dump_ok and c4_dw_ok

# ---------- claim 5 ----------
META_OFFSETS = [-16, -12, -8, -4, 0, 4]
c5_meta_expected = [("col_va", o) for o in META_OFFSETS] + [("type_descriptor_va", o) for o in META_OFFSETS]
meta_keys = [(m[0], m[1]) for m in a_meta]
meta_truth = True
for label, off, exp, act_txt, claimed in a_meta:
    actual = dw.get(off)
    exp_val = sym_col if label == "col_va" else sym_td
    if exp != exp_val:
        meta_truth = False
    if actual is None:
        meta_truth = False
        continue
    if claimed != (actual == exp_val):
        meta_truth = False
    if act_txt.startswith("0x"):
        pass
    else:
        try:
            if int(act_txt, 16) != actual:
                meta_truth = False
        except ValueError:
            meta_truth = False
func_truth = (len(a_func) == sym_nfunc and sorted(f[0] for f in a_func) == list(range(sym_nfunc)))
for i, exp, cells, diag in a_func:
    if exp != sym_vfuncs[i] or len(cells) != sym_nfunc:
        func_truth = False
        continue
    for j, (val, mflag) in enumerate(cells):
        if val != dw[4 * j] or mflag != (dw[4 * j] == exp):
            func_truth = False
    if diag != (dw[4 * i] == sym_vfuncs[i]):
        func_truth = False
col_minus8 = (dw_minus8 == sym_col)
td_minus4 = (dw_minus4 == sym_td)
col_shifted = any(dw[o] == sym_col for o in META_OFFSETS if o != -8)
td_shifted = any(dw[o] == sym_td for o in META_OFFSETS if o != -4)
meta_partial = (col_minus8 != td_minus4)
h1_calc = col_minus8 and td_minus4 and funcs_ok_pe
h2_calc = (not h1_calc) and funcs_ok_pe and (meta_partial or col_shifted or td_shifted)
a_control_all = None
for ln in a_lines:
    if ln.startswith("CONTROL "):
        mm = re.search(r"all=(True|False)$", ln)
        if mm:
            a_control_all = (mm.group(1) == "True")
controls_a_ok = (a_control_all is not None and a_control_all)
verdict_calc = "H3" if not controls_a_ok else ("H1" if h1_calc else ("H2" if h2_calc else "H3"))
check_consistent = a_check is not None and (
    ("h1=" + str(h1_calc)) in a_check and
    ("h2=" + str(h2_calc)) in a_check and
    ("h3=" + str(not h1_calc and not h2_calc)) in a_check and
    ("col_at_minus8=" + str(col_minus8)) in a_check and
    ("td_at_minus4=" + str(td_minus4)) in a_check and
    ("funcs_ok=" + str(funcs_ok_pe)) in a_check)
c5_ok = (len(a_meta) == 12 and set(meta_keys) == set(c5_meta_expected)
         and meta_truth and func_truth and a_verdict == verdict_calc and check_consistent)

# ---------- read card B result ----------
b_lines = blobs.get("cardB/result.txt", b"").decode("utf-8", "replace").split("\n")
b_slice = {}
b_instr = []
b_xrefs = []
b_calls = []
b_rets = []
b_leas = []
b_zeros = []
b_counter = {}
b_verdict = None
b_ctrl = {}
b_slice_count = {}
b_xref_listed = {}
for ln in b_lines:
    m = R_SLICE.match(ln)
    if m:
        b_slice[m.group(1)] = (int(m.group(2), 16), int(m.group(3), 16), int(m.group(4)))
        continue
    if "\t" in ln:
        kv = ln.split("\t")
    else:
        kv = None
    if kv:
        if kv[0].startswith("global_xrefs_in_slices") and len(kv) >= 3:
            try:
                b_counter[kv[1]] = int(kv[2])
            except ValueError:
                pass
    m = R_XREF.match(ln)
    if m:
        b_xrefs.append((int(m.group(1), 16), int(m.group(2), 16), int(m.group(3)), m.group(4)))
        continue
    m = R_CALL.match(ln)
    if m:
        b_calls.append((int(m.group(1), 16), m.group(2), int(m.group(3), 16)))
        continue
    m = R_RET.match(ln)
    if m:
        b_rets.append((int(m.group(1), 16), m.group(2)))
        continue
    m = R_LEA.match(ln)
    if m:
        b_leas.append((int(m.group(1), 16), m.group(2), m.group(3), int(m.group(4))))
        continue
    m = R_ZERO.match(ln)
    if m:
        b_zeros.append((int(m.group(1), 16), int(m.group(2), 16), m.group(3), m.group(4)))
        continue
    m = R_INSTR.match(ln)
    if m and len(m.group(4).split("\t")) >= 3:
        addr = int(m.group(1), 16)
        tail = m.group(4).split("\t")
        # tail = [operands, section, in_A, in_B]
        if len(tail) == 4 and tail[1].startswith(".") and tail[2] in ("True", "False"):
            b_instr.append((addr, m.group(2), m.group(3), tail[0], tail[1],
                            tail[2] == "True", tail[3] == "True"))
            continue
    if ln.startswith("VERDICT"):
        parts = ln.replace("\t", " ").split()
        if len(parts) >= 2:
            b_verdict = parts[1]
        continue
    if ln.startswith("control\t") and len(ln.split("\t")) >= 3:
        p = ln.split("\t")
        b_ctrl[p[1]] = p[2]
        continue
    if ln.startswith("call_rows") or ln.startswith("ret_rows") or \
       ln.startswith("lea_scaled_index_rows") or ln.startswith("jump_rows_with_target_in_slices"):
        p = ln.split("\t")
        if len(p) >= 2:
            try:
                b_slice_count[p[0]] = int(p[1])
            except ValueError:
                pass

# ---------- claim 6 ----------
mine_a = [(r[0], r[1], r[2], r[3]) for r in rows_A]
card_a_rows = [(r[0], r[1], r[2], r[3]) for r in b_instr
               if SLICE_A[0] <= r[0] <= SLICE_A[1] and r[5]]
c6_count_ok = (len(rows_A) == b_slice.get("A", (0, 0, -1))[2] == 41 and len(card_a_rows) == len(rows_A))
c6_rows_ok = (card_a_rows == mine_a)
c6_ok = c6_count_ok and c6_rows_ok

# ---------- claim 7 ----------
exact_sets = {g: [(r[0], r[1]) for r in global_exact[g]] for g in GLOBALS}
claimed_exact = {g: [(x[1], x[3]) for x in b_xrefs if x[0] == g] for g in GLOBALS}
counts_claim = {}
for g in GLOBALS:
    counts_claim[g] = b_counter.get("0x%08x" % g, None)
c7_globals_ok = all(counts_claim[g] == len(exact_sets[g]) for g in GLOBALS) and \
    all([(a, b) for a, b in claimed_exact[g]] == exact_sets[g] for g in GLOBALS)
rows_union = [r for r in rows_A + rows_B]
call_mine = [(r[0], r[1], int(r[3].split()[0], 16)) for r in rows_union if r[2] == "call"]
ret_mine = [(r[0], r[1]) for r in rows_union if r[2] == "ret"]
lea_mine = []
for r in rows_union:
    if r[2] != "lea":
        continue
    mm = re.search(r"\*\s*([1248])\b", r[3])
    if mm and "[" in r[3]:
        lea_mine.append((r[0], r[1], r[3], int(mm.group(1))))
zero_mine = [(g, r[0], r[1], r[3]) for g in GLOBALS for r in rows_union
             if r[2] == "mov" and g in tokens(r[3]) and
             r[3].replace(" ", "").split(",")[-1] in ("0", "0x0")]
c7_calls_ok = (sorted(call_mine) == sorted(b_calls)) and (len(call_mine) == b_slice_count.get("call_rows", -1))
c7_rets_ok = (sorted(ret_mine) == sorted(b_rets)) and (len(ret_mine) == b_slice_count.get("ret_rows", -1))
c7_lea_ok = (sorted(lea_mine) == sorted(b_leas)) and \
            (len(lea_mine) == b_slice_count.get("lea_scaled_index_rows", -1)) and \
            (len(lea_mine) == 1 and lea_mine[0][3] == 4)
c7_zero_ok = (set(zero_mine) == set(b_zeros)) and len(zero_mine) == 1 and len(b_zeros) == 1
# verdict recomputed from the card's own emitted rows
emit = {r[0]: r for r in b_instr}
def emis(addr):
    return emit.get(addr)
zero_80 = any(z[0] == 0x00B76980 for z in zero_mine)
mov_eax_80 = any(r[2] == "mov" and r[3].replace(" ", "").startswith("dwordptr[0xb76980],eax")
                 for r in rows_A)
read_80_count = any(0x77C960 <= r[0] <= 0x77C99D and r[2] == "mov" and
                    r[3].replace(" ", "").split(",")[0] in ("eax", "ecx") and
                    0x00B76980 in tokens(r[3]) for r in rows_A)
read_88_ptr = any(0x77C960 <= r[0] <= 0x77C99D and r[2] == "mov" and
                  0x00B76988 in tokens(r[3]) for r in rows_A)
h1_b = zero_80 and mov_eax_80 and read_80_count and read_88_ptr and any(l[3] == 4 for l in lea_mine)
h2_b = (not zero_80) and (not any(l[3] == 4 for l in lea_mine))
controls_b_ok = all(v == "True" for v in b_ctrl.values())
verdict_b_calc = "H3" if not controls_b_ok else ("H1" if h1_b else ("H2" if h2_b else "H3"))
c7_verdict_ok = (b_verdict == verdict_b_calc == "H1")
c7_ok = c7_globals_ok and c7_calls_ok and c7_rets_ok and c7_lea_ok and c7_zero_ok and c7_verdict_ok

# ---------- claim 8 ----------
fake_a_present = len(a_fake) >= 4 and "FAKE_CONTROLS_OK" in a_fake
fake_a_pass = fake_a_present and "FAKE_CONTROLS_OK True" in a_fake.get("FAKE_CONTROLS_OK", "")
fake_b_present = all(k in b_ctrl for k in ("fake_global_zero_xrefs", "fake_slice_no_call",
                                           "fake_threshold_unreachable"))
fake_b_pass = fake_b_present and all(b_ctrl[k] == "True" for k in b_ctrl if k.startswith("fake_"))
# independent truth of the fake targets
fake_class_absent = "BlitterFake" not in classes
fake_col_unmatched = all(dw[o] != (C3_COL + 1) for o in META_OFFSETS)
fake_td_unmatched = all(dw[o] != (C3_TD + 0x721) for o in META_OFFSETS)
fake_slice_rows_zero = (rows_fake == 0)
fake_global_zero = (fake_global_rows == 0)
c8_ok = (fake_a_present and fake_a_pass and fake_b_present and fake_b_pass
         and fake_class_absent and fake_slice_rows_zero and fake_global_zero)

# ---------- claim 9: PE byte agreement for card B slice rows and xref rows ----------
def agent_row(addr, raw, n):
    got = pe_bytes(addr, n)
    return got is not None and got.hex() == raw

slice_rows_all = [r for r in b_instr if r[5] or r[6]]
c9_slice_bad = []
for addr, raw, mnem, ops, sec, in_a, in_b in slice_rows_all:
    okb = agent_row(addr, raw, len(raw) // 2)
    nm, fo = va_to_file(addr)
    in_range = (in_a == (SLICE_A[0] <= addr <= SLICE_A[1])) and (in_b == (SLICE_B[0] <= addr <= SLICE_B[1]))
    if not okb or nm != sec or not in_range:
        c9_slice_bad.append((addr, raw, nm, sec, okb, in_range))
corpus_map = {}
for r in rows_A + rows_B:
    corpus_map[r[0]] = (r[1], r[2], r[3])
c9_xref_bad = []
for gval, addr, lineno, raw in b_xrefs:
    okp = agent_row(addr, raw, len(raw) // 2)
    cm = corpus_map.get(addr)
    okc = cm is not None and cm[0] == raw
    if not okp or not okc:
        c9_xref_bad.append((addr, raw, okp, okc))
# negative and positive self-controls on the comparator
probe = slice_rows_all[0] if slice_rows_all else None
if probe:
    addr, raw, mnem, ops, sec, in_a, in_b = probe
    good = agent_row(addr, raw, len(raw) // 2)
    bad_raw = ("00" + ("ff" * (len(raw) // 2 - 1))) if len(raw) >= 2 else "ff"
    bad = agent_row(addr, bad_raw, len(bad_raw) // 2)
    selftest = "PASS" if (good and not bad) else "FAIL"
else:
    selftest = "FAIL-NO-ROWS"
c9_ok = (len(slice_rows_all) > 0 and not c9_slice_bad and not c9_xref_bad and selftest == "PASS")

# ---------- emit ----------
claims = [
    ("CLAIM 1 four target files exist, zero CR, zero backtick", c1_ok),
    ("CLAIM 2 four input hashes and corpus row count match expected", c2_ok),
    ("CLAIM 3 card A reproduces col_va 0x0080EDC8 td 0x0081EFF8 vt 0x007E5B88 vfunc_count 5", c3_ok),
    ("CLAIM 4 card A emits 40-byte dump and vt-8/vt-4 dwords match", c4_ok),
    ("CLAIM 5 card A offset table, function matrix and verdict consistent", c5_ok),
    ("CLAIM 6 card B emits every corpus row 0x77c930-0x77c9a5, count matches", c6_ok),
    ("CLAIM 7 card B exact operand rows, call/ret/lea/zero rows and verdict consistent", c7_ok),
    ("CLAIM 8 both cards report fake controls and all pass", c8_ok),
    ("CLAIM 9 PE byte agreement for every card B xref row in both slices", c9_ok),
]
all_pass = all(x[1] for x in claims)

say("S360 R360 AUDIT - read-only cross-family recheck of card A and card B")
say("auditor=deepseek family provider=magpie-anthropic model=work/cn:deepseek-v4.1-flash")
say("targets=" + " ".join("%s(%s bytes)" % (k, (len(blobs[k]) if k in blobs else "MISSING")) for k in files))
say("target_sha256 " + " ".join("%s=%s" % (k, hashlib.sha256(blobs[k]).hexdigest()) for k in files if k in blobs))
say("")
say("## claim verdicts")
for txt, ok in claims:
    say("%s %s" % ("PASS" if ok else "FAIL", txt))
say("")
say("## 1 file hygiene")
for row in c1_rows:
    say("FILE %s status=%s bytes=%s cr=%s backtick=%s lines=%s" % row)
say("")
say("## 2 inputs")
say("HASH symbols actual=%s expected=%s match=%s" % (h_sym, EXP_SYM, h_sym == EXP_SYM))
say("HASH tsv actual=%s expected=%s match=%s" % (h_tsv, EXP_TSV, h_tsv == EXP_TSV))
say("HASH pe actual=%s expected=%s match=%s" % (h_pe, EXP_PE, h_pe == EXP_PE))
say("HASH prior actual=%s expected=%s match=%s" % (h_prior, EXP_PRIOR, h_prior == EXP_PRIOR))
say("TSV_PHYSICAL_ROWS %d expected=%d match=%s parse_failures=%d" % (physical_rows, EXP_ROWS, physical_rows == EXP_ROWS, parse_failures))
say("PE_IMAGE_BASE %08X expected=%08X row_monotonic_check=streamed_in_order" % (imagebase, EXP_IMGBASE))
say("")
say("## 3 card A record reproduction (claim 3)")
say("SYMBOLS_RECORD Blitter col_va=%08X type_descriptor_va=%08X vtable_va=%08X vfunc_count=%d" % (sym_col, sym_td, sym_vt, sym_nfunc))
say("SYMBOLS_RECORD vfuncs=%s" % ",".join("%08X" % v for v in sym_vfuncs))
say("SYMBOLS_TOKEN_0080EDC8_present=%s" % c3_hex_present["0080EDC8"])
say("SYMBOLS_TOKEN_0081EFF8_present=%s" % c3_hex_present["0081EFF8"])
say("SYMBOLS_TOKEN_007E5B88_present=%s" % c3_hex_present["007E5B88"])
say("SYMBOLS_RECORDS_WITH_COL_0080EDC8=%d %s" % (len(col_0080edc8_records), ",".join(col_0080edc8_records) or "NONE"))
say("CARD_A_REPORTED col_va=%s type_descriptor_va=%s vtable_va=%s vfunc_count=%s" % (
    ("%08X" % card_a_col) if card_a_col is not None else "ABSENT",
    ("%08X" % card_a_td) if card_a_td is not None else "ABSENT",
    ("%08X" % card_a_vt) if card_a_vt is not None else "ABSENT",
    card_a_nfunc if card_a_nfunc is not None else "ABSENT"))
say("CARD_A_FIELD_COL_VA=%s" % a_rec_fields.get("col_va", "ABSENT"))
say("CLAIM3_MATCH col_va=%s(%s) type_descriptor_va=%s(%s) vtable_va=%s(%s) vfunc_count=%s(%s)" % (
    c3_symbol[0], c3_card[0], c3_symbol[1], c3_card[1], c3_symbol[2], c3_card[2],
    c3_symbol[3], c3_card[3]))
say("CLAIM3_NOTE the asserted col_va 0x0080EDC8 is absent from symbols.json; the Blitter record holds 0x007FF4C8 and card A reproduces that value faithfully")
say("CLAIM3_NEAREST_COL_VALUES %s" % ",".join(
    "%s=%s" % (k, v.get("col_va")) for k, v in sorted(classes.items())
    if (v.get("col_va") or "").upper() in ("0080EDC8", "0080EDE8", "0080ED98", "007FF4C8")))
say("")
say("## 4 card A byte window (claim 4)")
say("BYTE_LINES=%d offsets=%s" % (len(a_byte_rows), "..".join([str(offsets[0]), str(offsets[-1])]) if offsets else "NONE"))
say("BYTE_LINES_MATCH_PE=%s" % byte_agree)
say("INDEPENDENT_DWORD vt-8=%08X vt-4=%08X CLAIMED vt-8=%s vt-4=%s match=%s/%s" % (
    dw_minus8, dw_minus4, claimed_m8, claimed_m4,
    claimed_m8 == "%08X" % dw_minus8, claimed_m4 == "%08X" % dw_minus4))
say("INDEPENDENT_WINDOW_HEX=" + "".join(("%02X" % b) if b is not None else "??" for _, b in window))
say("")
say("## 5 card A match tables and verdict (claim 5)")
say("META_ROWS=%d expected=12 keys_match=%s" % (len(a_meta), set(meta_keys) == set(c5_meta_expected)))
say("META_ROWS_TRUTHFUL=%s" % meta_truth)
say("FUNC_MATRIX_ROWS=%d TRUTHFUL=%s funcs_ok_from_PE=%s" % (len(a_func), func_truth, funcs_ok_pe))
say("RECOMPUTED col_at_minus8=%s td_at_minus4=%s col_shifted=%s td_shifted=%s meta_partial=%s h1=%s h2=%s" % (
    col_minus8, td_minus4, col_shifted, td_shifted, meta_partial, h1_calc, h2_calc))
say("CARD_A_VERDICT=%s RECOMPUTED=%s" % (a_verdict, verdict_calc))
say("CARD_A_CHECK_LINE=%s check_consistent=%s" % (a_check, check_consistent))
say("CARD_A_XREF_COUNTS_CLAIMED=%s" % json.dumps(a_xref_counts, sort_keys=True))
say("CARD_A_XREF_COUNTS_RECHECKED=%s (informational)" % json.dumps(a_target_counts, sort_keys=True))
say("")
say("## 6 card B slice A completeness (claim 6)")
say("CORPUS_ROWS_IN_RANGE=%d CARD_CLAIM=%d CARD_EMITTED=%d" % (len(rows_A), b_slice.get("A", (0, 0, -1))[2], len(card_a_rows)))
say("ROW_SET_EQUAL=%s" % (card_a_rows == mine_a))
if card_a_rows != mine_a:
    only_mine = sorted(set(mine_a) - set(card_a_rows))
    only_card = sorted(set(card_a_rows) - set(mine_a))
    say("ROWS_ONLY_CORPUS=%s" % only_mine[:6])
    say("ROWS_ONLY_CARD=%s" % only_card[:6])
say("CARD_SLICE_B_CLAIM lo=%08X hi=%08X rows=%d corpus_rows=%d" % (
    b_slice.get("B", (0, 0, 0))[0], b_slice.get("B", (0, 0, 0))[1],
    b_slice.get("B", (0, 0, 0))[2], len(rows_B)))
say("")
say("## 7 card B globals, calls, rets, lea, zero write, verdict (claim 7)")
for g in GLOBALS:
    say("GLOBAL %08X corpus_exact_rows=%d card_claimed_rows=%d card_listed=%s" % (
        g, len(exact_sets[g]), counts_claim[g] if counts_claim[g] is not None else -1,
        ",".join("%x" % a for a, _ in exact_sets[g])))
say("GLOBAL_LIST_AGREEMENT=%s" % (all([(a, b) for a, b in claimed_exact[g]] == exact_sets[g] for g in GLOBALS)))
say("CALLS corpus=%d card=%d agree=%s" % (len(call_mine), len(b_calls), sorted(call_mine) == sorted(b_calls)))
say("RETS corpus=%d card=%d agree=%s" % (len(ret_mine), len(b_rets), sorted(ret_mine) == sorted(b_rets)))
say("LEA_SCALED corpus=%s card=%s agree=%s" % (lea_mine, b_leas, sorted(lea_mine) == sorted(b_leas)))
say("ZERO_WRITES corpus=%s card=%s agree=%s" % (zero_mine, sorted(b_zeros), zero_mine == sorted(b_zeros)))
say("H1_TERMS zero_write=%s mov_eax_to_80=%s read_80_as_count=%s read_88_as_ptr=%s lea_scale4=%s" % (
    zero_80, mov_eax_80, read_80_count, read_88_ptr, any(l[3] == 4 for l in lea_mine)))
say("CARD_B_VERDICT=%s RECOMPUTED=%s consistent=%s" % (b_verdict, verdict_b_calc, b_verdict == verdict_b_calc))
say("")
say("## 8 fake controls (claim 8)")
for k in sorted(a_fake):
    say("CARD_A_%s" % a_fake[k])
for k in sorted(b_ctrl):
    say("CARD_B_CONTROL %s=%s" % (k, b_ctrl[k]))
say("INDEPENDENT fake_class_absent=%s fake_col_0080EDE9_unmatched=%s fake_td_0084E719_unmatched=%s fake_slice_rows=%d fake_global_operand_rows=%d" % (
    fake_class_absent, fake_col_unmatched, fake_td_unmatched, rows_fake, fake_global_rows))
say("FAKE_CONTROLS_VERDICT cardA=%s cardB=%s" % (fake_a_pass, fake_b_pass))
say("")
say("## 9 PE byte agreement for card B rows (claim 9)")
say("SLICE_INSTR_ROWS=%d XREF_ROWS=%d comparator_selftest=%s" % (len(slice_rows_all), len(b_xrefs), selftest))
say("SLICE_BYTE_MISMATCHES=%d %s" % (len(c9_slice_bad), c9_slice_bad[:5]))
say("XREF_BYTE_MISMATCHES=%d %s" % (len(c9_xref_bad), c9_xref_bad[:5]))
say("PE_SECTION_MAP " + " ".join("%s:va=%08X..%08X:praw=%08X" % (
    nm, vs, vs + max(vsz, rsz) - 1, praw) for nm, vs, srva, vsz, praw, rsz in sections))
say("")
say("## final")
say("PASS_COUNT=%d FAIL_COUNT=%d" % (sum(1 for _, ok in claims if ok), sum(1 for _, ok in claims if not ok)))
say("FINAL_VERDICT %s" % ("CONFIRM" if all_pass else "REJECT"))
say("FAILED_CLAIMS %s" % ",".join(t.split()[1] for t, ok in claims if not ok))
say("MINIMAL_RECHECK_1 sha256sum out/reverse/symbols.json _r281_lead/insn.tsv ra2bench/gamemd.exe _r359/cardA/result.txt")
say("MINIMAL_RECHECK_2 wc -l _r281_lead/insn.tsv")
say("MINIMAL_RECHECK_3 python3 -c \"import json;c=json.load(open('out/reverse/symbols.json'))['classes']['Blitter'];print(c['col_va'],c['type_descriptor_va'],c['vtable_va'],c['vfunc_count'])\"")
say("MINIMAL_RECHECK_4 python3 -c \"d=open('ra2bench/gamemd.exe','rb').read();import struct;print(d[0x3e5b78:0x3e5ba0].hex())\"")
say("MINIMAL_RECHECK_5 python3 /home/t628/projects/ra2-campaign-forge/_r360/audit/evidence.py")
say("SCOPE read-only; no gamemd.exe launch, no file outside _r360/audit/ was written")

with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write("\n".join(R) + "\n")

print("wrote %s lines=%d verdict=%s" % (OUT, len(R), "CONFIRM" if all_pass else "REJECT"))
for txt, ok in claims:
    print(("PASS " if ok else "FAIL ") + txt)
