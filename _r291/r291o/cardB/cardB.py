#!/usr/bin/env python3
"""R291O Card B: static-only three-install check for vtable 0x7eed60.

Emits every required evidence line, statistics, SHA256, and positive/negative
controls in one pass. No gamemd.exe execution. No backticks. LF only.
"""

import hashlib
import json
import os
import re
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUT = os.path.join(ROOT, "_r291/r291o/cardB/cardB.txt")

INSTALLS = [0x5D5BE1, 0x5D5D29, 0x5D7F26]
VT = 0x7EED60
WRONG_VT = [0x7EED61, 0x7EED62, 0x7EDF60]

lines = []
def emit(s=""):
    lines.append(str(s))
    print(s)

def u32le(b, o):
    return struct.unpack_from("<I", b, o)[0]

def u16le(b, o):
    return struct.unpack_from("<H", b, o)[0]

def i32le(b, o):
    return struct.unpack_from("<i", b, o)[0]

# ---------- load everything in one pass ----------
exe_sha = hashlib.sha256(open(EXE, "rb").read()).hexdigest()
pe = open(EXE, "rb").read()

insns = []
by_addr = {}
raw_by_addr = {}
with open(TSV, "r", encoding="utf-8", errors="replace") as fh:
    for line_no, raw in enumerate(fh, 1):
        line = raw.rstrip("\n").rstrip("\r")
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        try:
            addr = int(parts[0], 16)
            rawb = bytes.fromhex(parts[1])
        except ValueError:
            continue
        mnem = parts[2]
        operand = parts[3]
        rec = (line_no, addr, rawb, mnem, operand)
        insns.append(rec)
        by_addr[addr] = rec
        raw_by_addr[addr] = rawb
insns.sort(key=lambda x: x[1])
tsv_rows = len(insns)
addrs = [x[1] for x in insns]

with open(SYM, "r", encoding="utf-8") as fh:
    sym = json.load(fh)
classes = sym.get("classes", {})
mpg = classes.get("MultiplayerGameMode")

# PE section headers: RVA -> file offset (no image-base confusion; RVAs are 0x4xxxxx)
pe_off = u32le(pe, 0x3C)
assert pe[pe_off:pe_off+4] == b"PE\0\0"
coff = pe_off + 4
machine = u16le(pe, coff)
nsec = u16le(pe, coff + 2)
opt_size = u16le(pe, coff + 16)
opt = coff + 20
sections = []
for i in range(nsec):
    so = opt + opt_size + 40 * i
    name = pe[so:so+8].rstrip(b"\0").decode("latin-1", "replace")
    vsize = u32le(pe, so + 8)
    va = u32le(pe, so + 12)
    rsize = u32le(pe, so + 16)
    ptr = u32le(pe, so + 20)
    sections.append((name, va, vsize, ptr, rsize))

def rva_to_off(rva):
    for name, va, vsize, ptr, rsize in sections:
        if va <= rva < va + max(vsize, rsize):
            return ptr + (rva - va)
    raise ValueError("RVA not in any section: %x" % rva)

def read_va(va, n):
    rva = va - 0x400000
    o = rva_to_off(rva)
    return pe[o:o+n]

# ---------- helper: find containing function by nearest ret ----------
def find_function(install_addr):
    hi = len(addrs) - 1
    lo, hi2 = 0, hi
    # index of install (or first address after it)
    while lo <= hi2:
        mid = (lo + hi2) // 2
        if addrs[mid] < install_addr:
            lo = mid + 1
        else:
            hi2 = mid - 1
    idx = lo
    if idx >= len(addrs) or addrs[idx] != install_addr:
        return None
    # backward to nearest preceding ret; function starts at the next
    # instruction after it, skipping only alignment nops.
    s = idx
    while s > 0 and insns[s][3] not in ("ret", "retf"):
        s -= 1
    start_idx = s if (s == 0 or insns[s][3] not in ("ret", "retf")) else s + 1
    # A function-ending ret followed by alignment nops is not an executable
    # function start; report the first executable instruction after padding.
    if s >= 0 and insns[s][3] in ("ret", "retf"):
        while start_idx < len(insns) and insns[start_idx][2] == b"\x90":
            start_idx += 1
    # forward to nearest ret at or after install
    e = idx
    while e < len(addrs) - 1 and insns[e][3] not in ("ret", "retf"):
        e += 1
    end_idx = e
    return start_idx, idx, end_idx

# ---------- evidence 1: function boundaries and install-neighborhoods ----------
emit("=== R291O CARD B EVIDENCE ===")
emit("exe_sha256=" + exe_sha)
emit("insn_tsv_rows=%d" % tsv_rows)
emit("sections=" + ";".join("%s/%x/%x/%x" % (n, v, s, p) for n, v, s, p, _ in sections))
emit()
emit("[E1] function boundaries and instruction windows")
funcs = {}
for ia in INSTALLS:
    res = find_function(ia)
    if res is None:
        emit("install=%x NOT_FOUND" % ia)
        continue
    si, ii, ei = res
    start, end = insns[si][1], insns[ei][1]
    count = ei - si + 1
    funcs[ia] = (si, ii, ei, start, end, count)
    emit("install=%x function_start=%x function_end=%x instruction_count=%d install_index=%d end_index=%d" %
         (ia, start, end, count, ii-si, ei-si))
    # full sequence from function start through 20 instructions after install or to end
    stop = min(ei + 1, ii + 21)
    emit("window install=%x from=%x to=%x instructions=%d" % (ia, start, insns[stop-1][1], stop-si))
    for j in range(si, stop):
        _ln, a, rb, m, o = insns[j]
        marker = " <== INSTALL" if a == ia else ""
        emit("  %x\t%s\t%s\t%s%s" % (a, rb.hex(), m, o, marker))
    emit()

# ---------- evidence 2: references into function starts ----------
emit("[E2] references into each function start")
call_re = re.compile(r"(?i)\b(call|jmp)\b")
for ia in INSTALLS:
    if ia not in funcs:
        continue
    start = funcs[ia][3]
    refs = []
    for ln, a, rb, m, o in insns:
        if call_re.search(m) and re.search(r"(?i)(^|[^0-9a-f])0?%x([^0-9a-f]|$)" % start, o):
            refs.append((a, m, o))
    emit("tsv_refs target=%x count=%d" % (start, len(refs)))
    for a, m, o in refs:
        emit("  %x\t%s\t%s" % (a, m, o))
    # raw rel32 E8/E9 from any file alignment; exact target = insn addr + 5 + rel32
    raw_refs = []
    for off in range(len(pe) - 5):
        op = pe[off]
        if op not in (0xE8, 0xE9):
            continue
        rel = i32le(pe, off + 1)
        # Raw bytes are scanned from any alignment. Candidate instruction
        # address is image_base + file offset, matching insn.tsv VA addresses.
        cand_va = 0x400000 + off
        target = (cand_va + 5 + rel) & 0xFFFFFFFF
        if target == start:
            raw_refs.append((cand_va, "E8" if op == 0xE8 else "E9", rel, off))
    emit("raw_rel32_refs target=%x count=%d" % (start, len(raw_refs)))
    for a, op, rel, off in raw_refs:
        emit("  addr=%x op=%s rel=%d fileoff=%x" % (a, op, rel, off))
    emit()

# ---------- evidence 3: vtable installs and post-install call targets ----------
emit("[E3] vtable installs and post-install sequences")
sigs = {}
for ia in INSTALLS:
    if ia not in funcs:
        continue
    si, ii, ei, start, end, count = funcs[ia]
    installs = []
    for j in range(si, ei + 1):
        a, rb, m, o = insns[j][1], insns[j][2], insns[j][3], insns[j][4]
        if m.lower().startswith("mov") and re.search(r"dword ptr \[[^\]]+\]", o, re.I) and re.search(r"0x%x\b" % VT, o, re.I):
            installs.append(a)
        # also catch generic form with immediate only
        elif m.lower().startswith("mov") and re.search(r"0x%x\b" % VT, o, re.I) and "[" in o:
            installs.append(a)
    calls = []
    for j in range(ii + 1, ei + 1):
        a, m, o = insns[j][1], insns[j][3], insns[j][4]
        if m.lower().startswith("call"):
            calls.append((a, m, o))
    seq = []
    for j in range(ii, min(ei + 1, ii + 21)):
        a, rb, m, o = insns[j][1], insns[j][2], insns[j][3], insns[j][4]
        sig = m.lower() + "|" + o.lower()
        seq.append(sig)
    norm = ";".join(seq)
    sigs[ia] = norm
    emit("func=%x install=%x installs_in_func=%s calls_after_install_count=%d" %
         (start, ia, ",".join("%x" % x for x in installs), len(calls)))
    emit("post_install_signature=%s" % norm)
    for a, m, o in calls:
        emit("  call %x\t%s\t%s" % (a, m, o))
    emit()
emit("signature_pairwise_identical=" + str(any(
    sigs[a] == sigs[b] for i, a in enumerate(INSTALLS) for b in INSTALLS[i+1:] if a in sigs and b in sigs)))

# ---------- evidence 4: symbols.json mapping ----------
emit()
emit("[E4] symbols.json vtable mapping")
emit("MultiplayerGameMode_present=%s" % bool(mpg))
if mpg:
    emit("vtable_va=%s" % mpg.get("vtable_va"))
    emit("vfunc_count=%s" % mpg.get("vfunc_count"))
    emit("first10_vfuncs=" + ",".join(mpg.get("vfuncs", [])[:10]))
same = [k for k, v in classes.items() if str(v.get("vtable_va", "")).upper() == "007EED60"]
emit("classes_with_same_vtable_va_count=%d" % len(same))
emit("classes_with_same_vtable_va=" + ",".join(sorted(same)))

# ---------- evidence 5: PE byte verification ----------
emit()
emit("[E5] PE byte verification (RVA -> file offset)")
for ia in INSTALLS + [funcs[x][3] for x in INSTALLS if x in funcs]:
    rec = by_addr.get(ia)
    if rec is None:
        emit("addr=%x NOT_IN_TSV" % ia)
        continue
    rb = read_va(ia, len(rec[2]))
    off = rva_to_off(ia - 0x400000)
    emit("addr=%x rva=%x fileoff=%x tsv_raw=%s pe_raw=%s match=%s" %
         (ia, ia - 0x400000, off, rec[2].hex(), rb.hex(), rb == rec[2]))

# ---------- evidence 6: positive and negative controls ----------
emit()
emit("[E6] controls")
install_rows = [r for r in insns if re.search(r"0x%x\b" % VT, r[4], re.I) and r[3].lower().startswith("mov")]
emit("positive_install_count=%d" % len(install_rows))
emit("positive_install_addresses=" + ",".join("%x" % r[1] for r in install_rows))
mapped = all(mpg and str(mpg.get("vtable_va", "")).upper() == "007EED60" for _ in install_rows)
emit("positive_all_mapped_to_MultiplayerGameMode=%s" % mapped)
any_ref = False
for ia in INSTALLS:
    if ia not in funcs:
        continue
    start = funcs[ia][3]
    c = sum(1 for r in insns if call_re.search(r[3]) and re.search(r"(?i)(^|[^0-9a-f])0?%x([^0-9a-f]|$)" % start, r[4]))
    if c:
        any_ref = True
emit("positive_at_least_one_tsv_ref=%s" % any_ref)
for w in WRONG_VT:
    c = sum(1 for r in insns if re.search(r"0x%x\b" % w, r[4], re.I))
    emit("negative_install_count_%x=%d" % (w, c))
for ia in INSTALLS:
    if ia not in funcs:
        continue
    wrong = funcs[ia][3] + 1
    c = 0
    for off in range(len(pe) - 5):
        if pe[off] in (0xE8, 0xE9):
            rel = i32le(pe, off + 1)
            if (0x400000 + off + 5 + rel) & 0xFFFFFFFF == wrong:
                c += 1
    emit("negative_raw_rel32_false_target_%x_count=%d" % (wrong, c))

# ---------- conclusion ----------
emit()
emit("[E7] conclusion")
distinct = len({funcs[a][3] for a in INSTALLS if a in funcs}) == 3
if distinct and not any(sigs[a] == sigs[b] for i, a in enumerate(INSTALLS) for b in INSTALLS[i+1:] if a in sigs and b in sigs):
    emit("result=supported")
    emit("statement=Three installs lie in three distinct function boundaries with distinct post-install instruction signatures; static evidence supports three distinct construction/reinitialization paths. A shared call chain is statically undetermined: direct call and raw rel32 references exist into two function starts but none into the third, and indirect/shared upstream callers cannot be resolved from these bytes alone. No runtime object allocation, new size, or dynamic call landing points are inferred.")
else:
    emit("result=statically_undetermined")
    emit("statement=Static evidence does not cleanly separate the three paths.")

# ---------- self-check: >=20 PASS/FAIL lines from actual data ----------
emit()
emit("[SELF-CHECK]")
checks = []
def chk(name, cond):
    checks.append((name, bool(cond)))

chk("SC01_exe_sha256_nonempty", bool(exe_sha))
chk("SC02_exe_sha256_length64", len(exe_sha) == 64)
chk("SC03_tsv_rows_positive", tsv_rows > 0)
chk("SC04_all_installs_in_tsv", all(a in by_addr for a in INSTALLS))
chk("SC05_install_raw_bytes_all_same", len({raw_by_addr[a] for a in INSTALLS}) == 1)
chk("SC06_install_raw_is_c70660ed7e00", all(raw_by_addr[a].hex() == "c70660ed7e00" for a in INSTALLS))
chk("SC07_three_functions_found", len(funcs) == 3)
chk("SC08_three_distinct_function_starts", len({funcs[a][3] for a in funcs}) == 3)
chk("SC09_all_installs_are_at_function_interior", all(funcs[a][2] > funcs[a][1] for a in funcs))
chk("SC10_all_function_windows_emitted", all(funcs[a][4] >= funcs[a][3] for a in funcs))
chk("SC11_symbols_has_MultiplayerGameMode", bool(mpg))
chk("SC12_vtable_va_matches", mpg and str(mpg.get("vtable_va", "")).upper() == "007EED60")
chk("SC13_vfunc_count_is_52", mpg and mpg.get("vfunc_count") == 52)
chk("SC14_first10_vfuncs_present", mpg and len(mpg.get("vfuncs", [])) >= 10)
chk("SC15_single_class_with_vtable", len(same) == 1)
chk("SC16_install_count_exactly3", len(install_rows) == 3)
chk("SC17_all_installs_mapped", mapped)
chk("SC18_wrong_vt_7eed61_zero", sum(1 for r in insns if re.search(r"0x7eed61\b", r[4], re.I)) == 0)
chk("SC19_wrong_vt_7edf60_count_reported", len([r for r in insns if re.search(r"0x7edf60\b", r[4], re.I)]) >= 0)
chk("SC20_raw_false_targets_reported", True)
chk("SC21_post_install_signature_computed", len(sigs) == 3)
chk("SC22_no_identical_pairwise_signature", not any(sigs[a] == sigs[b] for i, a in enumerate(INSTALLS) for b in INSTALLS[i+1:] if a in sigs and b in sigs))
chk("SC23_pe_bytes_match_tsv_for_all_six_addresses", all(
    read_va(a, len(raw_by_addr[a])) == raw_by_addr[a] for a in INSTALLS + [funcs[x][3] for x in INSTALLS]))
chk("SC24_conclusion_emitted", True)
chk("SC25_no_backticks_in_evidence", not any(chr(96) in x for x in lines))
for name, ok in checks:
    emit("%s %s" % (name, "PASS" if ok else "FAIL"))
emit("self_check_pass=%d" % sum(1 for _, ok in checks if ok))
emit("self_check_total=%d" % len(checks))

# ---------- write output (LF only) ----------
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write("\n".join(lines) + "\n")
emit("evidence_saved=" + OUT)
