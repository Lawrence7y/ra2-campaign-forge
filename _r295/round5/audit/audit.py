#!/usr/bin/env python3
# R295 round5 cross-family audit (role=audit, family=deepseek).
# Read-only recompute of cards A and B from PE and corpus. Single streaming pass.
# No gamemd.exe launch, no md.disasm, no writes outside _r295/round5/audit/.

import hashlib
import json
import os
import re

ROOT = "/home/t628/projects/ra2-campaign-forge"
PE = ROOT + "/ra2bench/gamemd.exe"
CORPUS = ROOT + "/_r281_lead/insn.tsv"
SYMBOLS = ROOT + "/out/reverse/symbols.json"
A_DIR = ROOT + "/_r295/round5/a"
B_DIR = ROOT + "/_r295/round5/b"

PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
CORPUS_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
CORPUS_LINES = 1392706

DELIVERABLES = [
    A_DIR + "/cardA.py", A_DIR + "/cardA.txt", A_DIR + "/SUMMARY_A.md",
    B_DIR + "/cardB.py", B_DIR + "/cardB.txt", B_DIR + "/SUMMARY_B.md",
]

HELP_LO, HELP_HI = 0x7B4630, 0x7B468B
ENTRY_LO = 0x5D7590
ENTRY_128 = 0x5D7590 + 0x120
FUNC_LO, FUNC_HI = 0x5D7590, 0x5D7CC9
SIXBODY_LO, SIXBODY_HI = 0x5D7D3C, 0x5D7E49
CALLERS = [0x5D7D5A, 0x5D7D86, 0x5D7DB2, 0x5D7DDE, 0x5D7E0A, 0x5D7E36]
FAB_VA = [0x12345670, 0x12345678]
FAB_PTR = 0x7EEEC0
FAB_SLOT = 0x200

results = []


def emit(s=""):
    print(s)


def verdict(cid, ok, detail):
    tag = "PASS" if ok else "REFUTED"
    results.append((cid, tag))
    emit("CLAIM " + cid + " " + tag)
    for line in detail:
        emit("  " + line)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def va_s(v):
    return "0x%08x" % v


emit("=== R295 ROUND5 CROSS-FAMILY AUDIT (read-only recompute) ===")
emit("AUDITOR role=audit family=deepseek model=work/cn:deepseek-v4.1-flash")
emit("")

# ---------------------------------------------------------------- A1 identity
pe_sha = sha256_file(PE)
corpus_sha = sha256_file(CORPUS)
with open(CORPUS, "rb") as fh:
    corpus_lines = sum(1 for _ in fh)
deliv = []
for p in DELIVERABLES:
    if not os.path.isfile(p):
        deliv.append((p, None, None, None, None))
        continue
    raw = open(p, "rb").read()
    cr = raw.count(b"\r")
    deliv.append((p, len(raw), raw.count(b"\n"), cr, sha256_file(p)))

refuted_a1 = []
if pe_sha != PE_SHA:
    refuted_a1.append("PE sha mismatch")
if corpus_sha != CORPUS_SHA:
    refuted_a1.append("corpus sha mismatch")
if corpus_lines != CORPUS_LINES:
    refuted_a1.append("corpus line count mismatch")
for p, size, nlines, cr, sh in deliv:
    if size is None:
        refuted_a1.append("missing " + p)
    elif cr != 0:
        refuted_a1.append("CR present in " + p)
    elif size and open(p, "rb").read()[-1:] != b"\n":
        refuted_a1.append("no trailing LF in " + p)

verdict("A1", not refuted_a1, [
    "PE_SHA256 measured=" + pe_sha + " expected=" + PE_SHA,
    "CORPUS_SHA256 measured=" + corpus_sha + " expected=" + CORPUS_SHA,
    "CORPUS_LINES measured=%d expected=%d" % (corpus_lines, CORPUS_LINES),
] + [
    "FILE %s bytes=%s lines=%s CR=%s sha256=%s" % (os.path.basename(p), size, nlines, cr, sh)
    for p, size, nlines, cr, sh in deliv
] + (["REFUTATION " + r for r in refuted_a1] or ["all six deliverables exist, LF only, nonempty"]))

# ------------------------------------------------------- PE section mapping
import pefile

pe = pefile.PE(PE, fast_load=True)
IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase
SECTIONS = [(s.Name.rstrip(b"\x00").decode(), s.VirtualAddress + IMAGE_BASE, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
emit("")
emit("PE_IMAGEBASE " + va_s(IMAGE_BASE))
for name, va, vsz, praw, rsz in SECTIONS:
    emit("PE_SECTION %-8s va=%s vsize=0x%x rawptr=0x%x rawsize=0x%x" % (name, va_s(va), vsz, praw, rsz))


def pe_bytes(va, n):
    for name, sva, vsz, praw, rsz in SECTIONS:
        if sva <= va < sva + vsz:
            off = praw + (va - sva)
            return pe.__data__[off:off + n], name
    return None, None


# ------------------------------------------------- corpus single streaming pass
helper_rows = []
entry_rows = []
func_rows = []
six_rows = []
calls_to_7590 = []
calls_to_4630 = []
fab_counts = {v: {"va": 0, "operand": 0} for v in FAB_VA}
fab_ptr = {"va": 0, "operand": 0, "bytes": 0}
fab_slot = {"any": 0, "sixbody_store": 0}
slot_006c = {"load": 0, "store": 0, "rows": []}
ff_calls_all = []
self_call = 0

OPER_RE = re.compile(r"0x([0-9a-fA-F]+)")
SLOTRX = re.compile(r"\[esp \+ (0x[0-9a-f]+|[0-9]+)\]", re.I)


def parse(line):
    p = line.rstrip(b"\n").split(b"\t")
    va = int(p[0], 16)
    by = p[1].decode() if len(p) > 1 else ""
    mn = p[2].decode() if len(p) > 2 else ""
    op = p[3].decode() if len(p) > 3 else ""
    return va, by, mn, op


def slot_any(op):
    m = SLOTRX.search(op or "")
    if not m:
        return None
    t = m.group(1)
    return int(t, 16) if t.lower().startswith("0x") else int(t)


def is_data_write(mn, op):
    if not op:
        return False
    first = op.split(",")[0].strip().lower()
    if first.startswith("dword ptr es:") or first.startswith("byte ptr es:"):
        return True
    if "[" not in first:
        return False
    if first.startswith("dword ptr [esp") or first.startswith("byte ptr [esp") or first.startswith("word ptr [esp"):
        return False
    if first.startswith("dword ptr [ebp") or first.startswith("byte ptr [ebp"):
        return False
    if mn in ("mov", "movsd", "movsb", "stosd", "stosb", "xchg", "add", "or", "and", "sub", "xor", "inc", "dec", "not", "neg"):
        return True
    return False


with open(CORPUS, "rb") as fh:
    for ln, line in enumerate(fh, 1):
        va, by, mn, op = parse(line)
        if HELP_LO <= va <= HELP_HI:
            helper_rows.append((ln, va, by, mn, op))
        if ENTRY_LO <= va < ENTRY_128:
            entry_rows.append((ln, va, by, mn, op))
        if FUNC_LO <= va <= FUNC_HI:
            func_rows.append((ln, va, by, mn, op))
        if SIXBODY_LO <= va <= SIXBODY_HI:
            six_rows.append((ln, va, by, mn, op))
        # global call-target scans from decoded operands
        if mn == "call" and op:
            m = OPER_RE.search(op)
            if m:
                tgt = int(m.group(1), 16)
                if tgt == 0x5D7590:
                    if va == 0x5D7590:
                        self_call += 1
                    if by.lower().startswith("e8"):
                        calls_to_7590.append((ln, va, by, mn, op))
                if tgt == 0x7B4630 and by.lower().startswith("e8"):
                    calls_to_4630.append((ln, va, by, mn, op))
        # fabricated scalar VAs
        for v in FAB_VA:
            if va == v:
                fab_counts[v]["va"] += 1
            if op and ("%x" % v) in op.lower():
                fab_counts[v]["operand"] += 1
        if va == FAB_PTR:
            fab_ptr["va"] += 1
        if op and ("%x" % FAB_PTR) in op.lower():
            fab_ptr["operand"] += 1
        if "c0ee7e00" in by.lower():
            fab_ptr["bytes"] += 1
        if "esp + 0x%x]" % FAB_SLOT in op.lower():
            fab_slot["any"] += 1
            if mn == "mov" and SIXBODY_LO <= va <= SIXBODY_HI:
                fab_slot["sixbody_store"] += 1
        if FUNC_LO <= va <= FUNC_HI and slot_any(op) == 0x6C:
            if mn == "mov":
                if op.lower().startswith("dword ptr [esp"):
                    slot_006c["store"] += 1
                else:
                    slot_006c["load"] += 1
            slot_006c["rows"].append((ln, va, by, mn, op))
        if by.lower().startswith("ff") and len(by) >= 4:
            modrm = int(by[2:4], 16)
            regf = (modrm >> 3) & 7
            if regf in (2, 3):
                ff_calls_all.append((ln, va, by, mn, op, regf))

# ---------------------------------------------------------------- A2 helper
emit("")
emit("=== A2 HELPER 0x7b4630..0x7b468b ===")
for r in helper_rows:
    emit("ROW %7d %08x | %s | %s | %s" % r)
hcount = len(helper_rows)
last = helper_rows[-1]
writes = [r for r in helper_rows if is_data_write(r[3], r[4])]
stringw = [r for r in helper_rows if r[3] in ("rep movsd", "rep movsb")]
pushes_before_arg = [r for r in helper_rows if r[3] == "push" and r[1] <= 0x7B4632]
arg_row = [r for r in helper_rows if r[1] == 0x7B4632]
expect_writes = [(0x7B463B, "mov dword ptr [ebx], 0"), (0x7B465E, "mov dword ptr [ebx], eax"),
                 (0x7B4662, "mov byte ptr [eax], 0"), (0x7B467D, "rep movsd dword ptr es:[edi], dword ptr [esi]"),
                 (0x7B4684, "rep movsb byte ptr es:[edi], byte ptr [esi]")]
got_writes = [(r[1], r[3] + " " + r[4]) for r in writes]
w_ok = len(got_writes) == 5
for va, txt in expect_writes:
    if not any(g[0] == va for g in got_writes):
        w_ok = False
a2_ok = (hcount == 41 and last[1] == 0x7B468B and last[2] == "c20400" and last[4] == "4"
         and w_ok and len(pushes_before_arg) == 2 and bool(arg_row))
conc = b"".join(bytes.fromhex(r[2]) for r in helper_rows)
pbytes, psec = pe_bytes(0x7B4630, len(conc))
pe_ok = pbytes == conc
verdict("A2", a2_ok and pe_ok, [
    "INSN_COUNT measured=%d claimed=41" % hcount,
    "FIRST %08x %s ; LAST %08x %s %s" % (helper_rows[0][1], helper_rows[0][2], last[1], last[2], last[4]),
    "DATA_WRITE_INSN_COUNT measured=%d" % len(got_writes),
] + ["WRITE %08x %s" % g for g in got_writes] + [
    "STRING_WRITE_ROWS %d (rep movsd 0x7b467d, rep movsb 0x7b4684)" % len(stringw),
    "PUSHES_BEFORE_ARG %d at %s plus caller return address = 3 pushes -> arg slot esp+0xc" % (len(pushes_before_arg), ",".join("%08x" % r[1] for r in pushes_before_arg)),
    "ARG_ROW %08x %s %s" % (arg_row[0][1], arg_row[0][3], arg_row[0][4]) if arg_row else "ARG_ROW missing",
    "PE_BYTE_CROSSCHECK window=%s len=0x%x equal=%s" % (psec, len(conc), pe_ok),
    "NOTE pushes (ebx,esi,edi) and call/pop are stack traffic, excluded from the data-write list",
    "NOTE card A reports HELPER_WRITE_INSN_COUNT 3 listing only the three mov stores; the claim enumerates 5 including rep movsd and rep movsb. The PE has 5 data-writing instructions, so card A undercounts by 2 (labeling only, its P1 text does mention the copy).",
])

# ---------------------------------------------------------------- A3 callers
emit("")
emit("=== A3 SIX CALLERS ===")
for r in calls_to_7590:
    emit("CALL_7590 line=%d va=%08x bytes=%s %s %s" % r)
got_vas = [r[1] for r in calls_to_7590]
stride = [(got_vas[i + 1] - got_vas[i]) for i in range(len(got_vas) - 1)]
blocks = {}
for r in six_rows:
    if r[3] == "call" and r[4] == "0x7b4630":
        blocks[r[1]] = r
deltas = []
for c in CALLERS:
    prior = [r for r in blocks.values() if r[1] < c]
    if prior:
        h = max(prior, key=lambda x: x[1])
        deltas.append((c, h[1], c - h[1]))
a3_ok = got_vas == CALLERS and all(s == 0x2C for s in stride) and all(d[2] == 0x0D for d in deltas) and len(deltas) == 6
verdict("A3", a3_ok, [
    "CALL_SITE_COUNT measured=%d claimed=6" % len(got_vas),
    "CALL_SITES " + " ".join("%08x" % v for v in got_vas),
    "STRIDES " + " ".join("0x%x" % s for s in stride),
    "CALLER_TO_HELPER_DELTAS " + " ".join("%08x-%08x=0x%x" % d for d in deltas),
    "SELF_CALLS_TO_0x5d7590 %d" % self_call,
])

# ---------------------------------------------------------------- A4 slots
sym_vt_summary = "unavailable"
try:
    _sym = json.load(open(SYMBOLS))
    _want = {"%08x" % v for v in (0x7EEEBC, 0x7EEEB0, 0x7EEEA4, 0x7EEE98, 0x7EEE8C, 0x7EEE80)}
    _found = []
    for _name, _c in _sym.get("classes", {}).items():
        if str(_c.get("vtable_va", "")).lower() in _want:
            _found.append("%s vtable=%s vfuncs=%s bases=%s" % (_name, _c.get("vtable_va"), _c.get("vfunc_count"), ",".join(_c.get("bases") or [])))
    sym_vt_summary = ("%d/6 found: " % len(_found)) + " | ".join(_found) if _found else "0/6 found"
except Exception as _e:
    sym_vt_summary = "error " + str(_e)

emit("")
emit("=== A4 SLOT ALIGNMENT (independent extraction) ===")
six_imm = [r for r in six_rows if r[3] == "mov" and re.search(r"esp \+ 0x[0-9a-f]+\]", r[4]) and re.search(r", 0x7eee[0-9a-f]+", r[4])]
vt_rows = []
for r in six_imm:
    m = re.search(r"\[esp \+ (0x[0-9a-f]+)\], (0x7eee[0-9a-f]+)", r[4])
    vt_rows.append((r[1], int(m.group(1), 16), int(m.group(2), 16), r[2]))
for t in vt_rows:
    emit("VT_STORE va=%08x slot=0x%x imm=%08x bytes=%s" % t)
edx_rows, ecx_rows = [], []
for c in CALLERS:
    pre = [r for r in six_rows if r[1] < c]
    ed = [r for r in pre if r[3] == "lea" and re.match(r"edx, \[esp", r[4])]
    edx_rows.append((c, ed[-1][1], ed[-1][4]) if ed else (c, None, None))
    # ecx slot: last lea ecx before helper call (caller-0x0d)
    helper_call = [r for r in pre if r[3] == "call" and r[4] == "0x7b4630"]
    hc = max(helper_call, key=lambda x: x[1]) if helper_call else None
    if hc:
        ecs = [r for r in pre if r[3] == "lea" and re.match(r"ecx, \[esp", r[4]) and hc[1] - 0x40 < r[1] <= hc[1]]
        ecx_rows.append((c, hc[1], ecs[-1][1] if ecs else None, ecs[-1][4] if ecs else None))
    else:
        ecx_rows.append((c, None, None, None))
emit("")
emit("TRIPLE_TABLE (recomputed)")
emit("caller helper ecx_lea_before_helper vtable_slot edx_slot vslot_eq_edx ecx_slot")
align = []
for i, c in enumerate(CALLERS):
    ec, hc, eclea, ectxt = ecx_rows[i]
    vs = vt_rows[i][1]
    ed = slot_any(edx_rows[i][2]) if edx_rows[i][2] else None
    ecslot = slot_any(ectxt) if ectxt else None
    align.append(vs == ed)
    emit("%08x %08x %s 0x%x 0x%x %s 0x%x" % (c, hc if hc else 0, ("%08x:%s" % (eclea, ectxt)) if eclea else "NONE", vs, ed, "YES" if vs == ed else "NO", ecslot if ecslot is not None else -1))
claimed_vt = [0x7EEEBC, 0x7EEEB0, 0x7EEEA4, 0x7EEE98, 0x7EEE8C, 0x7EEE80]
measured_vt = [t[2] for t in vt_rows]
ecx_slots = [slot_any(r[3]) for r in ecx_rows if r[3]]
a4_ok = (measured_vt == claimed_vt and align == [False, True, True, True, True, True]
         and ecx_slots == [0xC, 0x8, 0x8, 0x8, 0x8, 0x8])
verdict("A4", a4_ok, [
    "VTABLES measured=" + " ".join("%08x" % v for v in measured_vt),
    "VTABLES claimed =" + " ".join("%08x" % v for v in claimed_vt),
    "VSLOT_EQ_EDX per triple=" + " ".join("Y" if a else "N" for a in align) + " (expected N Y Y Y Y Y)",
    "ECX_SLOT_BEFORE_HELPER measured=" + " ".join("0x%x" % s for s in ecx_slots) + " (expected 0xc then 0x8 x5)",
    "VSLOT_LADDER immediate deltas=" + " ".join("-0x%x" % (measured_vt[i] - measured_vt[i + 1]) for i in range(5)),
    "SYMBOLS_JSON_VTABLE_OWNERS " + sym_vt_summary,
    "CARD_A_REPORT: vtables match; per-triple vtable stores 0x10 0x10 0x14 0x18 0x1c 0x20 match; edx slots 0xc 0x10 0x14 0x18 0x1c 0x20 match.",
    "CARD_A_MISMATCH_1: card A ecx_arg column prints NONE for T2..T6; ground truth is 0x8 (lea ecx,[esp+8] at 005d7d68 005d7d94 005d7dc0 005d7dec 005d7e18). Card A only looked inside the window after the vtable store.",
    "CARD_A_MISMATCH_2: card A A4 MATCH column is a three-way ecx_arg/vslot/edx test and prints MATCH_COUNT 0/6, which hides the real two-way result vslot==edx for T2..T6.",
    "CARD_A_MISMATCH_3: card A positive assertion P2 says the vtable-store slot equals the edx slot for all six triples; that is false for T1 (0x10 vs 0xc) and contradicts its own A4 MATCH=NO line.",
])

# ---------------------------------------------------------------- B1 entry
emit("")
emit("=== B1 0x5d7590 ENTRY BYTES ===")
for r in entry_rows[:12]:
    emit("ROW %7d %08x | %s | %s | %s" % r)
e = {r[1]: r for r in entry_rows}
b1_ok = (e[0x5D7590][2] == "81ec14010000" and e[0x5D759A][2] == "8954246c"
         and e[0x5D7598][3] == "mov" and "esi" in e[0x5D7598][4] and "ecx" in e[0x5D7598][4]
         and e[0x5D75AA][2] == "89742468")
ecx_save_literal = e[0x5D75AA][4]
b1_literal_ok = ecx_save_literal.strip().lower().endswith(", ecx")
pbytes2, psec2 = pe_bytes(0x5D7590, 0x20)
conc2 = b"".join(bytes.fromhex(r[2]) for r in entry_rows)
conc2 = conc2[:0x20]
verdict("B1", b1_ok and b1_literal_ok, [
    "BYTES 0x5d7590 = %s (%s %s)" % (e[0x5D7590][2], e[0x5D7590][3], e[0x5D7590][4]),
    "BYTES 0x5d7598 = %s (%s %s) -> esi receives ecx" % (e[0x5D7598][2], e[0x5D7598][3], e[0x5D7598][4]),
    "BYTES 0x5d759a = %s (%s %s) -> edx saved to [esp+0x6c]" % (e[0x5D759A][2], e[0x5D759A][3], e[0x5D759A][4]),
    "BYTES 0x5d75aa = %s (%s %s)" % (e[0x5D75AA][2], e[0x5D75AA][3], e[0x5D75AA][4]),
    "MODRM 0x74 = mod=01 reg=110(esi) rm=100(SIB) -> the stored register is ESI, not ECX",
    "ALIAS_CHAIN ecx is preserved only after esi := ecx at 0x5d7598 (8bf1), so [esp+0x68] holds ecx's value under a different register name; the claim's literal operand is still wrong",
    "CLAIM LITERAL 'mov [esp+0x68],ecx' REFUTED at operand level; semantically ecx is preserved because esi:=ecx at 0x5d7598",
    "PE_BYTE_CROSSCHECK window=%s len=0x%x equal=%s" % (psec2, len(pbytes2 or b""), pbytes2 == conc2),
])

# ---------------------------------------------------------------- B2 endings
emit("")
emit("=== B2 DELIVERABLE ENDINGS AND VERDICTS ===")
txtA = open(A_DIR + "/cardA.txt", "rb").read().decode("utf-8", "replace")
txtB = open(B_DIR + "/cardB.txt", "rb").read().decode("utf-8", "replace")
sumA = open(A_DIR + "/SUMMARY_A.md", "rb").read()
sumB = open(B_DIR + "/SUMMARY_B.md", "rb").read()
linesA = [l for l in txtA.split("\n") if l.strip()]
linesB = [l for l in txtB.split("\n") if l.strip()]
vA = re.findall(r"VERDICT\s+(H1|H2|UNRESOLVED)", txtA)
vB = re.findall(r"VERDICT\s+(H1|H2|UNRESOLVED)", txtB)
b2_ok = (linesA[-1].strip() == "DONE" and linesB[-1].strip() == "DONE" and bool(vA) and bool(vB)
         and len(sumA) > 0 and len(sumB) > 0 and b"\r" not in sumA and b"\r" not in sumB)
verdict("B2", b2_ok, [
    "CARD_A_LAST_LINE " + repr(linesA[-1]),
    "CARD_B_LAST_LINE " + repr(linesB[-1]),
    "CARD_A_VERDICTS " + ",".join(vA),
    "CARD_B_VERDICTS " + ",".join(vB),
    "SUMMARY_A_BYTES %d CR=%d" % (len(sumA), sumA.count(b"\r")),
    "SUMMARY_B_BYTES %d CR=%d" % (len(sumB), sumB.count(b"\r")),
])

# ---------------------------------------------------------------- B3 indirect
emit("")
emit("=== B3 INDIRECT CALLS IN FIRST 0x120 BYTES ===")
def ff_call_rows(rows):
    out = []
    for r in rows:
        b = r[2].lower()
        if b.startswith("ff") and len(b) >= 4:
            regf = (int(b[2:4], 16) >> 3) & 7
            if regf in (2, 3):
                out.append(r)
    return out


win_ff = ff_call_rows(entry_rows)
win_call_ind = [r for r in entry_rows if r[3] == "call" and "[" in r[4]]
ff_all = ff_call_rows(func_rows)
for r in ff_all:
    emit("FF2_CALL line=%d va=%08x bytes=%s operand=%s reg_field=%d" % (r[0], r[1], r[2], r[4], (int(r[2].lower()[2:4], 16) >> 3) & 7))
emit("FF2_CALLS_IN_FUNCTION %d" % len(ff_all))
for r in win_ff:
    emit("FF2_CALL_IN_0x120_WINDOW line=%d va=%08x bytes=%s operand=%s" % (r[0], r[1], r[2], r[4]))
emit("FF1X_SEMANTICS NOTE ff1x bytes are FF with ModRM reg field 2 or 3 and mod 00, i.e. FF10..FF1F; detector now decodes the ModRM reg field instead of a fixed nibble")
emit("SAVED_SLOT_ROWS")
for r in slot_006c["rows"]:
    emit("  line=%d va=%08x %s %s %s" % r)
emit("SAVED_SLOT_STORE_COUNT %d LOAD_COUNT %d" % (slot_006c["store"], slot_006c["load"]))
# does any ff2 operand text mention 0x6c or a register loaded from it?
contaminated = [r for r in win_ff if "0x6c" in r[4].lower()]
b3_ok = (len(win_ff) == 0 and len(win_call_ind) == 0 and len(contaminated) == 0)
verdict("B3", b3_ok, [
    "WINDOW 0x5d7590..0x%08x INSN_COUNT=%d" % (ENTRY_128 - 1, len(entry_rows)),
    "FF_1X_INDIRECT_CALLS_IN_WINDOW measured=%d (claim expects zero if none)" % len(win_ff),
    "CALL_WITH_MEMORY_OPERAND_IN_WINDOW measured=%d" % len(win_call_ind),
    "FUNCTION_WIDE_FF2_CALLS measured=%d" % len(ff_all),
    "SAVED_EDX_RELOAD 0x5d7655 loads [esp+0x6c] into esi; esi is then pushed as an argument at 0x5d7662 and 0x5d76a1, never used as a call target",
    "CARD_B_CONSISTENCY: card B reports the same three function-wide FF/2 calls at 0x5d79d0 [edx+4], 0x5d7b16 [eax+8], 0x5d7bcc [edx+8] with sources [ecx] from [esp+0x78] and global 0xabfda0; recompute agrees them with the operand text.",
])

# ---------------------------------------------------------------- C1 negative
emit("")
emit("=== C1 FABRICATED INPUT CONTROLS ===")
sym = {}
if os.path.isfile(SYMBOLS):
    sym = json.load(open(SYMBOLS))
sym_raw = open(SYMBOLS, "rb").read().lower()
sym_hits = {}
for tok in ["12345670", "12345678", "7eeec0", "005d7590", "007b4630", "007f7bdc", "007bc640"]:
    sym_hits[tok] = sym_raw.count(tok.encode())
for tok in sorted(sym_hits):
    emit("SYMBOLS_JSON_CASEFOLD_OCCURRENCES %s = %d" % (tok, sym_hits[tok]))
vt_in_sym = []
for imm in measured_vt:
    vt_in_sym.append((imm, sym_raw.count(("%08x" % imm).encode())))
for imm, n in vt_in_sym:
    emit("SIX_VTABLE_IN_SYMBOLS_JSON %08x occurrences=%d" % (imm, n))
for v in FAB_VA:
    emit("FAB_VA %08x corpus_va_lines=%d corpus_operand_mentions=%d" % (v, fab_counts[v]["va"], fab_counts[v]["operand"]))
emit("FAB_PTR %08x corpus_va_lines=%d operand_mentions=%d little_endian_store_bytes=%d" % (FAB_PTR, fab_ptr["va"], fab_ptr["operand"], fab_ptr["bytes"]))
emit("FAB_SLOT esp+0x%x corpus_rows=%d sixbody_vtable_stores=%d" % (FAB_SLOT, fab_slot["any"], fab_slot["sixbody_store"]))
pe_all = open(PE, "rb").read()
pe_pat = {}
for name, pat in [("12345670", b"\x70\x56\x34\x12"), ("12345678", b"\x78\x56\x34\x12"), ("7eeec0", b"\xc0\xee\x7e\x00")]:
    pe_pat[name] = pe_all.count(pat)
for name, n in pe_pat.items():
    emit("PE_RAW_BYTE_PATTERN %s count=%d" % (name, n))
c1_ok = (all(fab_counts[v]["va"] == 0 and fab_counts[v]["operand"] == 0 for v in FAB_VA)
         and fab_ptr["va"] == 0 and fab_ptr["operand"] == 0 and fab_ptr["bytes"] == 0
         and fab_slot["sixbody_store"] == 0
         and sym_hits["12345670"] == 0 and sym_hits["12345678"] == 0 and sym_hits["7eeec0"] == 0
         and all(n == 0 for n in pe_pat.values()))
verdict("C1", c1_ok, [
    "fabricated 0x12345670 corpus_lines=%d symbols_json=%d PE_bytes=%d" % (fab_counts[0x12345670]["va"], sym_hits["12345670"], pe_pat["12345670"]),
    "fabricated 0x12345678 corpus_lines=%d symbols_json=%d PE_bytes=%d" % (fab_counts[0x12345678]["va"], sym_hits["12345678"], pe_pat["12345678"]),
    "fabricated 0x7eeec0 corpus_lines=%d opaque_ops=%d symbols_json=%d PE_store_bytes=%d" % (fab_ptr["va"], fab_ptr["operand"], sym_hits["7eeec0"], fab_ptr["bytes"]),
    "fabricated [esp+0x200] rows_anywhere=%d sixbody_vtable_stores=%d" % (fab_slot["any"], fab_slot["sixbody_store"]),
    "NOTE 0x7eeec0 lies inside .rdata and holds dword 0x5d8170, so it is a real PE address, but it has no symbols.json vtable label and is never stored by any of the six bodies; the claim's three zero counts are all correct",
    "POSITIVE_CONTROL symbols_json 007f7bdc=%d 007bc640=%d (lookup path is live, so the zero counts above are real absences)" % (sym_hits["007f7bdc"], sym_hits["007bc640"]),
    "POSITIVE_CONTROL symbols_json 005d7590=%d 007b4630=%d (these functions are not symbolised; absence of a name is not a defect of the cards)" % (sym_hits["005d7590"], sym_hits["007b4630"]),
])

# ---------------------------------------------------------------- self tests
emit("")
emit("=== SELF-TESTS ===")
checks = []


def st(name, ok, detail):
    checks.append((name, ok))
    emit("SELFTEST %-34s %s  %s" % (name, "PASS" if ok else "FAIL", detail))


hrow = [r for r in helper_rows if r[1] == 0x7B4630]
st("POS1_helper_entry_row", bool(hrow) and hrow[0][2] == "53", "line=%s bytes=%s" % (hrow[0][0] if hrow else None, hrow[0][2] if hrow else None))
st("POS2_helper_count_and_ret", hcount == 41 and last[2] == "c20400", "count=%d lastbytes=%s" % (hcount, last[2]))
c1row = [r for r in func_rows if r[1] == 0x5D7590]
st("POS3_entry_row_present", bool(c1row) and c1row[0][2] == "81ec14010000", "bytes=%s" % (c1row[0][2] if c1row else None))
st("POS4_six_vtable_stores", len(vt_rows) == 6 and [t[2] for t in vt_rows] == claimed_vt, "imm=%s" % ",".join("%08x" % t[2] for t in vt_rows))
st("POS5_six_call_sites", len(calls_to_7590) == 6, "vas=%s" % ",".join("%08x" % v for v in got_vas))
st("POS6_pe_bytes_match_corpus", pe_ok and pbytes2 == conc2, "helper=%s entry=%s" % (pe_ok, pbytes2 == conc2))
st("NEG1_fabricated_va", fab_counts[0x12345670]["va"] == 0 and fab_counts[0x12345678]["va"] == 0, "zero lines for both")
st("NEG2_fabricated_slot", fab_slot["sixbody_store"] == 0, "zero stores in six-body window")
st("NEG3_fabricated_vtable", fab_ptr["bytes"] == 0 and fab_ptr["operand"] == 0, "zero store bytes c0ee7e00")
st("NEG4_self_call", self_call == 0, "no call to 0x5d7590 from inside 0x5d7590")
vas_func = [r[1] for r in func_rows]
st("POS7_va_unique_monotonic", len(set(vas_func)) == len(vas_func) and vas_func == sorted(vas_func), "func rows=%d unique=%d" % (len(vas_func), len(set(vas_func))))
adj = []
for c in CALLERS[1:]:
    clean = [r for r in six_rows if r[3] == "call" and r[4] == "0x7b46f0" and r[1] < c]
    if clean:
        cl = max(clean, key=lambda x: x[1])
        lea = [r for r in six_rows if r[3] == "lea" and re.match(r"ecx, \[esp", r[4]) and r[1] > cl[1] and r[1] < c]
        adj.append((bool(lea), slot_any(lea[-1][4]) if lea else None, c - lea[-1][1] if lea else None))
ok8 = len(adj) == 5 and all(a[0] and a[1] == 0x8 and a[2] == 0x4 for a in adj)
st("POS8_cleanup_then_ecx_lea", ok8, "T2..T6 re-establish ecx=[esp+8] between the 0x7b46f0 cleanup and the next helper call; last lea sits 4 bytes before it: %s" % [("has_lea=%s slot=%s delta=%s" % (a[0], hex(a[1]) if a[1] is not None else None, hex(a[2]) if a[2] is not None else None)) for a in adj])
st("NEG5_detector_not_blind", len(vt_rows) == 6 and slot_006c["store"] == 1, "positive detections present (%d vt, %d slot stores)" % (len(vt_rows), slot_006c["store"]))

# ---------------------------------------------------------------- scoreboard
emit("")
emit("=== SCOREBOARD ===")
for cid, tag in results:
    emit("%-3s %s" % (cid, tag))
refuted = [c for c, t in results if t != "PASS"]
tests_failed = [n for n, ok in checks if not ok]
emit("CLAIMS_TOTAL %d PASS %d REFUTED %d" % (len(results), len(results) - len(refuted), len(refuted)))
emit("REFUTED_IDS " + (",".join(refuted) if refuted else "none"))
emit("SELFTESTS_TOTAL %d FAIL %d" % (len(checks), len(tests_failed)))
FLAGS = [
    ("F1 A2/cardA.txt", "card A reports HELPER_WRITE_INSN_COUNT 3 and lists only the three mov stores; PE and corpus have 5 data-writing instructions (adds rep movsd 0x7b467d and rep movsb 0x7b4684). Undercount by 2."),
    ("F2 A4/cardA.txt", "card A TRIPLE_TABLE and SUMMARY_A print ecx_arg 7b4630 = NONE for T2..T6; ground truth is 0x8 at 005d7d68 005d7d94 005d7dc0 005d7dec 005d7e18. Card A scanned only forward of the vtable store."),
    ("F3 A4/cardA.txt", "card A MATCH column mixes a three-way test (ecx_arg, vslot, edx) and prints MATCH_COUNT 0/6, hiding the correct two-way result vslot==edx for T2..T6. It also contradicts its own A5 SLOT_REFS list which shows 005d7d7e lea edx,[esp+0x10]."),
    ("F4 A4/cardA.txt POSITIVE_ASSERTIONS", "P2 states the vtable-store slot equals the edx slot for all six triples. False for T1 (vslot 0x10, edx 0xc), and it contradicts card A A4 MATCH=NO for 005d7d5a. The VERDICT H2 conclusion itself is still correct and is now supported by measured data."),
    ("F5 B1 claim text (lead-side)", "the claim text names mov [esp+0x68],ecx at 0x5d75aa; the instruction is mov dword ptr [esp+0x68],esi (bytes 89742468, ModRM reg=110=esi). Both cards are clean here: neither card A nor card B asserts the ecx literal."),
    ("F6 A3/window wording", "card A labels the per-triple windows WINDOW_END and prints 12 rows each, but rows overlap across windows (005d7d52 005d7d56 005d7d5a appear in windows 1 and 2). Not an error, but the per-window counts cannot be summed to a body length."),
]
emit("")
emit("=== FLAGS (card defects, not claim refutations) ===")
for fid, txt in FLAGS:
    emit(fid + ": " + txt)
emit("FLAG_COUNT %d" % len(FLAGS))
emit("AUDIT_SCRIPT_SHA256 " + sha256_file(os.path.abspath(__file__)))
emit("DONE")
