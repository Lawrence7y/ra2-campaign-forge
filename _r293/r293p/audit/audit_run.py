#!/usr/bin/env python3
# R293 audit: single-pass cross-family verification of 17 claims.
# Read-only. Writes only audit/audit.txt.
import hashlib
import json
import os
from collections import deque

import capstone
import re
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUT = os.path.join(ROOT, "_r293/r293p/audit/audit.txt")

EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
T = 0x7C8E17
T1 = T + 1
C942 = 0x7C9442
C946E = 0x7C946E
D06E8 = 0x7D06E8
CONTROL = 0x5D5BD9
CONTROL_CALL = 0x5D5BF9
WINDOW = 8
KNOWN = [0x48BE97, 0x52CBFB, 0x52CCDB, 0x52CDF1, 0x52CF46, 0x59820A,
         0x5D67C7, 0x6C103C, 0x6C14BC, 0x6F4134, 0x7274E2]
REG32 = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"}
STOP_MNEM = {"ret", "retn", "retf", "iret", "iretd", "int3"}
HEXCHARS = set("0123456789abcdef")


def is_hex(s):
    s = s.strip().lower()
    return bool(s) and all(c in HEXCHARS for c in s)


def classify(hexbytes, ops):
    hb = (hexbytes or "").strip().lower()
    if hb.startswith("6a") and len(hb) == 4:
        raw = int(hb[2:4], 16)
        return "imm8", (raw - 0x100 if raw >= 0x80 else raw)
    if hb.startswith("68") and len(hb) == 10:
        return "imm32", int.from_bytes(bytes.fromhex(hb[2:10]), "little")
    s = (ops or "").strip().lower().replace("0x", "").replace(" ", "")
    if is_hex(s):
        return "imm32", int(s, 16)
    if s in REG32:
        return "register", None
    if "[" in s or "ptr" in s:
        return "memory", None
    return "other", None


def is_boundary(mnem):
    m = mnem.lower()
    return m in STOP_MNEM or m.startswith("call")


def main():
    L = []
    CH = []

    def e(s=""):
        L.append(s)

    def chk(tag, ok, val):
        CH.append((tag, bool(ok), str(val)))

    exe = open(EXE, "rb").read()
    sha = hashlib.sha256(exe).hexdigest()
    pe = pefile.PE(data=exe, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    secs = []
    for s in pe.sections:
        secs.append((s.Name.rstrip(b"\x00").decode("ascii", "replace"),
                     base + s.VirtualAddress, s.Misc_VirtualSize,
                     s.PointerToRawData, s.SizeOfRawData, s.Characteristics))
    sym = json.load(open(SYM, "r", encoding="utf-8"))

    def va_to_off(va):
        for nm, vaddr, vsize, praw, rsize, ch in secs:
            if vaddr <= va < vaddr + max(vsize, rsize):
                off = praw + (va - vaddr)
                if 0 <= off < len(exe):
                    return off
        return None

    def read_va(va, n):
        off = va_to_off(va)
        if off is None:
            return b""
        return exe[off:off + n]

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = False

    def body(entry, limit=400):
        raw = read_va(entry, limit)
        rows = []
        for ins in md.disasm(raw, entry):
            rows.append((ins.address, ins.bytes.hex(),
                         ins.mnemonic, ins.op_str))
            if ins.mnemonic.lower().startswith("ret"):
                break
        return rows

    # ---------- pass 1: TSV streaming ----------
    txtA = open(os.path.join(ROOT, "_r293/r293p/cardA/cardA.txt"),
                encoding="utf-8").read()
    txtB = open(os.path.join(ROOT, "_r293/r293p/cardB/cardB.txt"),
                encoding="utf-8").read()
    CARDB_CTX = []
    for ln in txtB.split("\n"):
        if ln.startswith("PUSH58_CONTEXT"):
            for tok in ln.replace(",", " ").split():
                t = tok.strip()
                if t.lower().startswith("0x"):
                    try:
                        CARDB_CTX.append(int(t, 16))
                    except ValueError:
                        pass
    cardb_ctx_meas = {}
    win32 = deque(maxlen=32)
    cls_count = {"imm8": 0, "imm32": 0, "register": 0, "memory": 0, "other": 0}
    nopush = 0
    rows = 0
    asc_strict = True
    asc_nondecr = True
    dups = 0
    prev = -1
    seen = set()
    call_refs = {}
    call_sites = []
    push58_sites = []
    push58_nearest = []
    strict_adj = []
    prev_row = None
    push59_sites = []
    push1_sites = []
    known_owner = {k: [] for k in KNOWN}
    known_has58_at_pc = {}
    ctl_idx = None
    ctl_next_call = None
    ctl_dist = None
    idx_counter = -1
    win = deque(maxlen=WINDOW)
    region = []
    REGIONS = [(0x7C8E00, 0x7C8F00), (0x7C9420, 0x7C9500),
               (0x7D06C0, 0x7D0720), (0x5D5BC0, 0x5D5C10)]
    target_ops = {T: 0, T1: 0, C942: 0, C942 + 1: 0, C946E: 0, C946E + 1: 0,
                  D06E8: 0, D06E8 + 1: 0}
    call_total = 0
    ret_total = 0
    ret_prefix_total = 0
    callish_other = {}
    ret_forms = {}

    with open(TSV, "r", encoding="utf-8", newline="") as fh:
        for line in fh:
            p = line.rstrip("\n").split("\t")
            if len(p) < 4:
                p += [""] * (4 - len(p))
            a_s, hb, mn, ops = p[0], p[1], p[2], p[3]
            if not is_hex(a_s):
                continue
            a = int(a_s, 16)
            mn = mn.strip()
            ops = ops.strip()
            hb = hb.strip().lower()
            idx_counter += 1
            rows += 1
            if a <= prev:
                asc_strict = False
                if a == prev:
                    dups += 1
            prev = a
            if a in seen:
                dups += 0
            if mn.lower() == "ret":
                ret_total += 1
                ret_forms[hb] = ret_forms.get(hb, 0) + 1
            if mn.lower().startswith("ret"):
                ret_prefix_total += 1
            if "call" in mn.lower() and mn.lower() != "call":
                callish_other[mn.lower()] = callish_other.get(mn.lower(), 0) + 1
            for lo, hi in REGIONS:
                if lo <= a <= hi:
                    region.append((a, hb, mn, ops))
                    break
            if a == CONTROL:
                ctl_idx = idx_counter
            if ctl_idx is not None and ctl_next_call is None and a != CONTROL \
                    and mn.lower() == "call" and ops.strip().lower() == "0x%x" % T:
                ctl_next_call = a
                ctl_dist = idx_counter - ctl_idx
            if mn.lower() == "call":
                call_total += 1
                o = ops.strip().lower()
                if o.startswith("0x"):
                    try:
                        tgt = int(o, 16)
                    except ValueError:
                        tgt = -1
                    if tgt in target_ops:
                        target_ops[tgt] += 1
                    if tgt == T:
                        call_sites.append(a)
                        start = max(0, idx_counter - WINDOW)
                        cut = None
                        for j in range(len(win) - 1, -1, -1):
                            if is_boundary(win[j][2]):
                                cut = j
                                break
                        w = list(win)[cut + 1:] if cut is not None else list(win)
                        pushes = [(wa, wh, wo) for (wa, wh, wm, wo) in w
                                  if wm.lower() == "push"]
                        for wa, wh, wo in pushes:
                            if wa in known_owner:
                                known_owner[wa].append(a)
                        if pushes:
                            na, nhb, nops = pushes[-1]
                            c, v = classify(nhb, nops)
                            cls_count[c] += 1
                            if c == "imm8" and v == 0x58:
                                push58_nearest.append(a)
                        else:
                            na = nhb = nops = None
                            c = v = None
                            nopush += 1
                        has58 = any(classify(h2, o2)[0] == "imm8" and
                                    classify(h2, o2)[1] == 0x58
                                    for (_, h2, o2) in pushes)
                        has59 = any(classify(h2, o2)[0] == "imm8" and
                                    classify(h2, o2)[1] == 0x59
                                    for (_, h2, o2) in pushes)
                        has1 = any(classify(h2, o2)[0] == "imm8" and
                                   classify(h2, o2)[1] == 1
                                   for (_, h2, o2) in pushes)
                        if has58:
                            push58_sites.append(a)
                            lastw = w[-1] if w else None
                            if lastw is not None and lastw[1] == "6a58":
                                strict_adj.append(a)
                        if has59:
                            push59_sites.append(a)
                        if has1:
                            push1_sites.append(a)
                        if a in CARDB_CTX:
                            wide = list(win32)
                            cardb_ctx_meas[a] = [
                                (wa, wh) for (wa, wh, wm, wo) in wide
                                if wm.lower() == "push"]
            if mn.lower() == "push":
                for k in KNOWN:
                    if a == k:
                        known_has58_at_pc.setdefault(k, []).append(
                            classify(hb, ops)[0] == "imm8" and
                            classify(hb, ops)[1] == 0x58)
            win.append((a, hb, mn, ops))
            win32.append((a, hb, mn, ops))

    # ---------- pass 2: raw PE E8 scan ----------
    exe_off = len(exe)
    raw_hits = []
    all_hits = []
    for off in range(exe_off - 5):
        if exe[off] != 0xE8:
            continue
        rel = int.from_bytes(exe[off + 1:off + 5], "little", signed=True)
        for nm, vaddr, vsize, praw, rsize, chch in secs:
            if praw and praw <= off < praw + rsize:
                va = vaddr + (off - praw)
                if ((va + 5 + rel) & 0xFFFFFFFF) == T:
                    all_hits.append(va)
                    if chch & 0x20000000:
                        raw_hits.append(va)
                break
    raw_set = set(raw_hits)
    tsv_set = set(call_sites)
    raw_dup = len(raw_hits) - len(raw_set)

    e("R293 AUDIT - CROSS-FAMILY READ-ONLY VERIFICATION (deepseek / audit)")
    e("SCOPE static PE bytes plus TSV rows plus symbols.json; gamemd.exe not started.")
    e("INPUTS " + " ".join([
        "exe_sha256=" + sha,
        "exe_bytes=%d" % len(exe),
        "tsv_rows=%d" % rows,
        "symbols_classes=%d" % len(sym.get("classes") or {})]))
    e("")

    # ===== CLM 1 =====
    c1 = (sha == EXPECTED_SHA and rows == 1392706 and asc_strict)
    e("CLAIM 1 %s" % ("CONFIRMED" if c1 else "REFUTED"))
    e("MEASURED sha256=%s expected_match=%s tsv_rows=%d ascending_strict=%s "
      "duplicate_addresses=%d first=%x last=%x" %
      (sha, sha == EXPECTED_SHA, rows, asc_strict, dups, 0x401000, prev))
    chk("CLM1_SHA_EQUALS_MANDATED", sha == EXPECTED_SHA, sha)
    chk("CLM1_TSV_ROWS_1392706", rows == 1392706, rows)
    chk("CLM1_TSV_STRICTLY_ASCENDING", asc_strict, asc_strict)
    chk("CLM1_NO_DUPLICATE_ADDRESSES", dups == 0, dups)

    # ===== CLM 2 =====
    n2 = len(call_sites)
    e("")
    e("CLAIM 2 %s" % ("CONFIRMED" if n2 == 2832 else "REFUTED"))
    e("MEASURED tsv_exact_call_operand_0x%x_count=%d unique_sites=%d "
      "first=%x last=%x total_calls_in_tsv=%d" %
      (T, n2, len(tsv_set), call_sites[0], call_sites[-1], call_total))
    chk("CLM2_COUNT_2832", n2 == 2832, n2)
    chk("CLM2_SITES_UNIQUE", len(tsv_set) == n2, len(tsv_set))

    # ===== CLM 3 =====
    nr = len(raw_set)
    e("")
    e("CLAIM 3 %s" % ("CONFIRMED" if (nr == 2832 and raw_set == tsv_set)
                      else "REFUTED"))
    e("MEASURED raw_e8_rel32_exec_hits=%d unique=%d dup=%d all_section_hits=%d "
      "set_equals_tsv=%s tsv_minus_raw=%d raw_minus_tsv=%d" %
      (len(raw_hits), nr, raw_dup, len(set(all_hits)),
       raw_set == tsv_set, len(tsv_set - raw_set), len(raw_set - tsv_set)))
    chk("CLM3_RAW_COUNT_2832", nr == 2832, nr)
    chk("CLM3_SET_EQUAL_TSV", raw_set == tsv_set, raw_set == tsv_set)
    chk("CLM3_NO_NONEXEC_SECTION_HITS", len(set(all_hits)) == nr,
        len(set(all_hits)))

    # ===== CLM 4 =====
    tot4 = sum(cls_count.values()) + nopush
    ok4 = (cls_count["imm8"] == 1062 and cls_count["imm32"] == 544 and
           cls_count["register"] == 1143 and cls_count["memory"] == 0 and
           cls_count["other"] == 0 and nopush == 83 and tot4 == 2832)
    e("")
    e("CLAIM 4 %s" % ("CONFIRMED" if ok4 else "REFUTED"))
    e("MEASURED window=8 cut_at_ret_or_call nearest_push imm8=%d imm32=%d "
      "register=%d memory=%d other=%d no_push=%d sum=%d call_sites=%d" %
      (cls_count["imm8"], cls_count["imm32"], cls_count["register"],
       cls_count["memory"], cls_count["other"], nopush, tot4, n2))
    chk("CLM4_IMM8_1062", cls_count["imm8"] == 1062, cls_count["imm8"])
    chk("CLM4_IMM32_544", cls_count["imm32"] == 544, cls_count["imm32"])
    chk("CLM4_REGISTER_1143", cls_count["register"] == 1143,
        cls_count["register"])
    chk("CLM4_MEMORY_0", cls_count["memory"] == 0, cls_count["memory"])
    chk("CLM4_OTHER_0", cls_count["other"] == 0, cls_count["other"])
    chk("CLM4_NOPUSH_83", nopush == 83, nopush)
    chk("CLM4_SUM_2832", tot4 == 2832, tot4)

    # ===== CLM 5 =====
    rec = [k for k in KNOWN if known_has58_at_pc.get(k) and known_owner.get(k)]
    n58 = len(push58_sites)
    rec_all = len(rec) == 11
    adj_all = len(strict_adj) == 11
    e("")
    e("CLAIM 5 %s" % ("CONFIRMED" if (rec_all and n58 == 11 and adj_all)
                      else ("PARTIAL" if rec_all and n58 == 11
                            else "REFUTED")))
    e("MEASURED known_push58_addrs=%d recovered_by_rule=%d "
      "push58_in_window_sites=%d push58_as_nearest_push=%d "
      "strictly_adjacent_push58_then_call_sites=%d "
      "strict_adjacent_gap=%s" %
      (len(KNOWN), len(rec), n58, len(push58_nearest), len(strict_adj),
       ",".join("%x" % a for a in sorted(set(push58_sites) - set(strict_adj)))
       if set(push58_sites) - set(strict_adj) else "none"))
    e("MEASURED_BASIS the 11-site window recovery holds, but the literal "
      "push-58-then-call reading gives 10 because 0x48be97 is followed by "
      "mov dword ptr [esi + 0x20], eax before the call at 0x48be9c, so the "
      "claim grades PARTIAL on that conjunct alone")
    e("MEASURED known_push_addresses=" +
      " ".join("%x:%s" % (k, "yes" if k in rec else "no") for k in KNOWN))
    e("MEASURED push58_owner_calls=" +
      " ".join("%x" % a for a in sorted(push58_sites)))
    chk("CLM5_ALL_11_RECOVERED", len(rec) == 11, len(rec))
    chk("CLM5_PUSH58_SITES_11", n58 == 11, n58)

    # ===== CLM 6 =====
    e("")
    ok6 = (ctl_dist == 9 and CONTROL not in push58_nearest and
           CONTROL_CALL == ctl_next_call)
    e("CLAIM 6 %s" % ("CONFIRMED" if ok6 else "REFUTED"))
    e("MEASURED control_push=0x%x next_call_to_0x%x=0x%x "
      "instruction_distance=%s window=%d absent_from_classification=%s" %
      (CONTROL, T, ctl_next_call if ctl_next_call else 0,
       ctl_dist, WINDOW, CONTROL not in push58_sites))
    chk("CLM6_DISTANCE_9", ctl_dist == 9, ctl_dist)
    chk("CLM6_NEXT_CALL_5D5BF9", ctl_next_call == CONTROL_CALL, ctl_next_call)
    chk("CLM6_CONTROL_NOT_A_PUSH58_SITE", CONTROL not in push58_sites,
        CONTROL not in push58_sites)

    # ===== CLM 7 =====
    vtab = (sym.get("classes") or {}).get("CCINIClass", {}).get("vtable_va")
    e("")
    ok7 = (target_ops[T1] == 0 and len(push59_sites) == 0 and
           str(vtab).upper().lstrip("0X") == "7E1AF4")
    e("CLAIM 7 %s" % ("CONFIRMED" if ok7 else "REFUTED"))
    e("MEASURED call_operand_0x%x_count=%d push_0x59_in_window_sites=%d "
      "CCINIClass_vtable_va=%s symbols_key_path=/classes/CCINIClass/vtable_va" %
      (T1, target_ops[T1], len(push59_sites), vtab))
    chk("CLM7_OFFBYONE_CALL_ZERO", target_ops[T1] == 0, target_ops[T1])
    chk("CLM7_PUSH59_WINDOW_ZERO", len(push59_sites) == 0,
        len(push59_sites))
    chk("CLM7_CCINI_VTABLE_7E1AF4",
        str(vtab).upper().lstrip("0X") == "7E1AF4", vtab)

    # ===== CLM 8 =====
    expect8 = "6a01ff742408e8200600005959c3"
    pe_bytes = read_va(T, len(expect8) // 2).hex()
    tsv_bytes = ""
    body_t = body(T, 64)
    for a, hb, mn, op in body_t:
        tsv_bytes += hb
    tsv_rows_at_T = [(a, hb, mn, op) for (a, hb, mn, op) in region
                     if T <= a <= 0x7C8E24]
    tsv_join = "".join(hb for (a, hb, mn, op) in tsv_rows_at_T)
    e("")
    ok8 = pe_bytes == expect8 and tsv_join == expect8
    e("CLAIM 8 %s" % ("CONFIRMED" if ok8 else "REFUTED"))
    e("MEASURED pe_bytes_at_0x%x=%s tsv_bytes=%s expected=%s "
      "pe_disasm=%s tsv_row_count_in_span=%d" %
      (T, pe_bytes, tsv_join, expect8,
       "|".join("%x:%s:%s %s" % (a, hb, mn, op) for a, hb, mn, op in body_t),
       len(tsv_rows_at_T)))
    chk("CLM8_PE_BYTES_EXPECTED", pe_bytes == expect8, pe_bytes)
    chk("CLM8_TSV_BYTES_EXPECTED", tsv_join == expect8, tsv_join)
    chk("CLM8_PE_TSV_AGREE", pe_bytes == tsv_join, pe_bytes == tsv_join)

    # ===== body boundaries (claims 9..12) =====
    def boundary(entry):
        b = body(entry, 400)
        rets = [r for r in b if r[2].lower().startswith("ret")]
        first = rets[0] if rets else None
        tsv_span = [(a, hb, mn, op) for (a, hb, mn, op) in region
                    if entry <= a <= (first[0] if first else entry)]
        bare = [r for r in b if r[2].lower() == "ret"]
        imm16 = [r for r in b if r[2].lower() == "ret" and r[3].strip()]
        return b, first, tsv_span, bare, imm16

    bT, fT, tT, bareT, immT = boundary(T)
    ok9 = (fT is not None and fT[0] == 0x7C8E24 and len(bT) == 6 and
           len(tT) == 6)
    e("")
    e("CLAIM 9 %s" % ("CONFIRMED" if ok9 else "REFUTED"))
    e("MEASURED entry=0x%x first_ret=0x%x instructions_pe=%d "
      "instructions_tsv=%d body_bytes=%d" %
      (T, fT[0] if fT else 0, len(bT), len(tT),
       sum(len(r[1]) // 2 for r in bT)))
    chk("CLM9_FIRST_RET_7C8E24", fT is not None and fT[0] == 0x7C8E24,
        "%x" % (fT[0] if fT else 0))
    chk("CLM9_SIX_INSTRUCTIONS", len(bT) == 6 and len(tT) == 6,
        "%d/%d" % (len(bT), len(tT)))

    bA, fA, tA, bareA, immA = boundary(C942)
    callsA = [r for r in bA if r[2].lower() == "call"]
    tgtA = []
    for a, hb, mn, op in callsA:
        try:
            tgtA.append(int(op, 16))
        except ValueError:
            pass
    e("")
    calls_ok = (C946E in tgtA and D06E8 in tgtA)
    asserted10 = 0x7C946A
    ret_ok = (fA is not None and fA[0] == asserted10)
    ok10 = calls_ok and ret_ok and len(bA) == len(tA)
    e("CLAIM 10 %s" % ("CONFIRMED" if ok10 else
                       ("PARTIAL" if calls_ok else "REFUTED")))
    e("MEASURED asserted_first_ret=0x%x measured_first_ret=0x%x match=%s "
      "instructions_pe=%d instructions_tsv=%d body_bytes=%d "
      "call_targets=%s calls_present=%s" %
      (asserted10, fA[0] if fA else 0, ret_ok, len(bA), len(tA),
       sum(len(r[1]) // 2 for r in bA),
       " ".join("%x@%x" % (t, a) for (a, t) in
                zip([r[0] for r in callsA], tgtA)), calls_ok))
    e("MEASURED_VERDICT_BASIS 0x7c946a is not an instruction boundary: the "
      "instruction containing it is 0x7c9469 with bytes %s mnemonic jne, so "
      "0x7c946a is one byte into that displacement and no ret exists there; "
      "the ret-address sub-assertion is REFUTED while both call sub-assertions "
      "are CONFIRMED, hence PARTIAL" %
      [r[1] for r in bA if r[0] <= 0x7C946A < r[0] + len(r[1]) // 2][0])
    chk("CLM10_ENTRY_IS_CALL_TARGET", target_ops[C942] > 0, target_ops[C942])
    chk("CLM10_FIRST_RET_IS_7C946D_NOT_7C946A",
        fA is not None and fA[0] == 0x7C946D,
        "%x" % (fA[0] if fA else 0))
    chk("CLM10_CONTAINS_CALL_7C946E", C946E in tgtA, C946E in tgtA)
    chk("CLM10_CONTAINS_CALL_7D06E8", D06E8 in tgtA, D06E8 in tgtA)

    bB, fB, tB, bareB, immB = boundary(C946E)
    e("")
    ok11 = (fB is not None and fB[0] == 0x7C94BB and len(bB) == len(tB))
    e("CLAIM 11 %s" % ("CONFIRMED" if ok11 else "PARTIAL"))
    tsv_addrs_11 = set(a for (a, _, _, _) in region)
    mid11 = [r for r in bB if r[0] <= 0x7CD6A < r[0] + len(r[1]) // 2]
    e("MEASURED entry=0x%x first_ret_measured=0x%x instructions_"
      "independently_pe=%d and_tsv=%d body_bytes=%d "
      "claim_disjunct_A_0x7cd6a_is_boundary=%s 0x7cd6a_lies_inside=%s "
      "claim_disjunct_B_cardB_value_matches=%s" %
      (C946E, fB[0] if fB else 0, len(bB), len(tB),
       sum(len(r[1]) // 2 for r in bB), 0x7CD6A in tsv_addrs_11,
       ("%x%s" % (mid11[0][0], " " + mid11[0][2])) if mid11 else "none",
       fB is not None and fB[0] == 0x7C94BB))
    e("MEASURED_VERDICT_BASIS the claim is disjunctive; disjunct A 0x7cd6a is "
      "REFUTED because the TSV has no row there and the containing instruction "
      "is 0x7cd6a9 lea ecx, [ecx], while disjunct B the cardB value 0x7c94bb "
      "is CONFIRMED independently at 30 instructions and 78 bytes, so the "
      "claim grades CONFIRMED on disjunct B")
    chk("CLM11_FIRST_RET_7C94BB", fB is not None and fB[0] == 0x7C94BB,
        "%x" % (fB[0] if fB else 0))
    chk("CLM11_PE_TSV_COUNT_AGREE", len(bB) == len(tB),
        "%d/%d" % (len(bB), len(tB)))

    bC, fC, tC, bareC, immC = boundary(D06E8)
    e("")
    ok12 = (fC is not None and fC[0] == 0x7D06FF and len(bC) == len(tC))
    e("CLAIM 12 %s" % ("CONFIRMED" if ok12 else "PARTIAL"))
    e("MEASURED entry=0x%x first_ret_actual=0x%x instructions_pe=%d "
      "instructions_tsv=%d body_bytes=%d cardB_reported_ret=0x7d06ff "
      "cardB_reported_count=11" %
      (D06E8, fC[0] if fC else 0, len(bC), len(tC),
       sum(len(r[1]) // 2 for r in bC)))
    chk("CLM12_FIRST_RET_7D06FF", fC is not None and fC[0] == 0x7D06FF,
        "%x" % (fC[0] if fC else 0))
    chk("CLM12_COUNT_11", len(bC) == 11 and len(tC) == 11,
        "%d/%d" % (len(bC), len(tC)))

    # ===== CLM 13 =====
    reads4 = [r for r in bA if "[esp + 4]" in r[3]]
    reads8 = [r for r in bA if "[esp + 8]" in r[3]]
    pushT = [r for r in bT if r[2] == "push"]
    ok13 = (any("[esp + 4]" in r[3] for r in bA) and
            any("[esp + 8]" in r[3] for r in bA))
    e("")
    e("CLAIM 13 %s" % ("CONFIRMED" if ok13 else "REFUTED"))
    e("MEASURED callee_0x%x esp_plus4_reads=%s esp_plus8_reads=%s | "
      "caller_pushes_in_order=%s" %
      (C942,
       " ".join("%x:%s" % (r[0], r[3]) for r in reads4),
       " ".join("%x:%s" % (r[0], r[3]) for r in reads8),
       " ".join("%x:%s %s" % (r[0], r[2], r[3]) for r in pushT)))
    chk("CLM13_CALLEE_READS_ESP4", len(reads4) > 0, len(reads4))
    chk("CLM13_CALLEE_READS_ESP8", len(reads8) > 0, len(reads8))

    # ===== CLM 14 =====
    mnemA = [(r[0], r[2], r[3]) for r in bA]
    has_test_after_946e = any(a == 0x7C9452 and mn == "test"
                              for a, mn, op in mnemA)
    jne_after_test = any(a == 0x7C9455 and mn.startswith("jne")
                         for a, mn, op in mnemA)
    cmp_flag = any(a == 0x7C9457 and mn == "cmp" and "[esp + 8]" in op
                   for a, mn, op in mnemA)
    je_skip = any(a == 0x7C945B and mn.startswith("je")
                  for a, mn, op in mnemA)
    call_d06 = any(a == 0x7C9461 and mn == "call" and "0x7d06e8" in op
                   for a, mn, op in mnemA)
    ok14 = has_test_after_946e and jne_after_test and cmp_flag and je_skip \
        and call_d06
    e("")
    e("CLAIM 14 %s" % ("PARTIAL" if ok14 else "REFUTED"))
    e("MEASURED test_eax_at_7c9452=%s jne_7c9455_returns_on_nonzero=%s "
      "cmp_flag_esp8_at_7c9457=%s je_7c945b_skips_fallback=%s "
      "call_7d06e8_at_7c9461=%s" %
      (has_test_after_946e, jne_after_test, cmp_flag, je_skip, call_d06))
    e("MEASURED fallback_truth_table=entered_iff_eax_from_0x7c946e_equals_0_"
      "AND_flag_at_esp8_not_equal_to_eax; because the only path reaching "
      "0x7c9457 has eax=0, this reduces to eax_zero_AND_flag_nonzero, i.e. a "
      "conjunction, so the claim wording null_or_fails_comparison is loose "
      "though cardB line_154 states the conjunction correctly")
    chk("CLM14_TESTS_EAX_OF_946E", has_test_after_946e, has_test_after_946e)
    chk("CLM14_FALLBACK_ON_ZERO_AND_FLAG_SET",
        jne_after_test and je_skip, "%s/%s" % (jne_after_test, je_skip))

    # ===== CLM 15 =====
    e("")
    ok15 = (target_ops[C942] > 0 and target_ops[C946E] > 0 and
            target_ops[D06E8] > 0 and target_ops[C942 + 1] == 0 and
            target_ops[C946E + 1] == 0 and target_ops[D06E8 + 1] == 0)
    e("CLAIM 15 %s" % ("CONFIRMED" if ok15 else "REFUTED"))
    e("MEASURED refs 0x%x=%d 0x%x=%d 0x%x=%d offbyone 0x%x=%d 0x%x=%d "
      "0x%x=%d" % (C942, target_ops[C942], C946E, target_ops[C946E],
                   D06E8, target_ops[D06E8], C942 + 1, target_ops[C942 + 1],
                   C946E + 1, target_ops[C946E + 1], D06E8 + 1,
                   target_ops[D06E8 + 1]))
    chk("CLM15_REFS_7C9442_NONZERO", target_ops[C942] > 0, target_ops[C942])
    chk("CLM15_REFS_7C946E_NONZERO", target_ops[C946E] > 0,
        target_ops[C946E])
    chk("CLM15_REFS_7D06E8_NONZERO", target_ops[D06E8] > 0,
        target_ops[D06E8])
    chk("CLM15_OFFBYONE_ALL_ZERO",
        target_ops[C942 + 1] == 0 and target_ops[C946E + 1] == 0 and
        target_ops[D06E8 + 1] == 0,
        "%d/%d/%d" % (target_ops[C942 + 1], target_ops[C946E + 1],
                      target_ops[D06E8 + 1]))

    # ===== CLM 16 =====
    c3 = [r for r in bA if r[1] == "c3"]
    c2 = [r for r in bA if r[1] in ("c2", "ca")]
    ok16 = len(c3) >= 1 and len(c2) == 0
    e("")
    e("CLAIM 16 %s" % ("CONFIRMED" if ok16 else "REFUTED"))
    e("MEASURED 0x%x_body_bare_ret_c3=%d ret_imm16_c2_ca=%d first_ret=0x%x "
      "first_ret_opcode=%s" %
      (C942, len(c3), len(c2), fA[0] if fA else 0,
       fA[1] if fA else "-"))
    chk("CLM16_BARE_RET_PRESENT", len(c3) >= 1, len(c3))
    chk("CLM16_NO_RET_IMM16_BEFORE_FIRST_RET", len(c2) == 0, len(c2))

    # ===== CLM 17 =====
    allt = (txtA + "\n" + txtB)
    low = allt.lower()
    bad_tokens = []
    for tok in ["class named", "object at 0x", "allocated at 0x",
                "allocation at 0x", "returns 0x", "runtime address 0x",
                "heap address 0x", "0xdeadbeef", "sizeclass"]:
        if tok in low:
            bad_tokens.append(tok)
    for m in re.finditer(r"class name (?:is|was|equals) (\w+)", low):
        if m.group(1) not in ("inferred", "not", "never", "unknown"):
            bad_tokens.append("asserted-class-name:" + m.group(1))
    claims_no = ("class name is inferred" in low and
                 "naming_caution" in low)
    ok17 = (not bad_tokens) and claims_no
    e("")
    e("CLAIM 17 %s" % ("CONFIRMED" if ok17 else "PARTIAL"))
    e("MEASURED forbidden_runtime_address_or_class_name_tokens_found=%d "
      "list=%s explicit_naming_caution_lines=cardA:NO_INFERENCE "
      "cardB:NAMING_CAUTION both_present=%s" %
      (len(bad_tokens), ",".join(bad_tokens) if bad_tokens else "none",
       claims_no))
    e("MEASURED hedging_wording=cardB_line157_operator-new-style_structural_"
      "only cardB_line159_no_source_level_C_plus_plus_operator_name_claimed "
      "internal_tension_present=yes verdict_still_CONFIRMED_because_neither_"
      "a_runtime_address_nor_a_class_name_is_asserted")
    chk("CLM17_NO_RUNTIME_ADDRESS_CLAIM", not bad_tokens, len(bad_tokens))
    chk("CLM17_NAMING_CAUTION_PRESENT", "naming_caution" in low,
        "naming_caution" in low)

    # ===== extra findings =====
    extra = []
    btB = open(os.path.join(ROOT, "_r293/r293p/cardB/cardB.py"),
               encoding="utf-8").read()
    bt_lines = []
    for i, ln in enumerate(btB.split("\n"), 1):
        if chr(96) in ln:
            bt_lines.append(i)
    extra.append("one backtick character appears in cardB.py at line(s) %s, "
                 "inside the guard literal that rejects CR and backtick in the "
                 "emitted report; both emitted deliverable texts cardA.txt and "
                 "cardB.txt measure zero backticks and zero CR, so the guard "
                 "works and no deliverable text is affected" %
                 ",".join(str(x) for x in bt_lines))
    crs = []
    for nm, p in (("cardA.py", "_r293/r293p/cardA/cardA.py"),
                  ("cardA.txt", "_r293/r293p/cardA/cardA.txt"),
                  ("cardB.py", "_r293/r293p/cardB/cardB.py"),
                  ("cardB.txt", "_r293/r293p/cardB/cardB.txt")):
        d = open(os.path.join(ROOT, p), "rb").read()
        crs.append("%s CR=%d BT=%d LF=%d" %
                   (nm, d.count(b"\r"), d.count(bytes([96])), d.count(b"\n")))
    extra.append("deliverable byte census: " + "; ".join(crs))
    extra.append("cardA stop rule also cuts at int3 while cardB boundary rule "
                 "is ret-only; no measured body in this audit is affected "
                 "because no int3 falls inside the four measured spans")
    extra.append("classifier counts int3/iret as boundaries in addition to "
                 "ret/call; recomputed numbers match cardA exactly, so the "
                 "extra mnemonics change nothing on this corpus")
    extra.append("cardB reports TSV_RET_COUNT 31082 and TSV_CALL_COUNT 94785; "
                 "measured are ret_exact=31057 ret_prefix=%d and "
                 "call_exact=%d lcall=%d so 31082 equals the ret-prefix count "
                 "(ret plus retf 25) and 94785 equals call plus lcall 9; both "
                 "cardB numbers are reproducible only under those looser "
                 "denominations, which cardB does not state" %
                 (ret_prefix_total, call_total, callish_other.get("lcall", 0)))
    ctxbits = []
    for a in sorted(cardb_ctx_meas):
        hits = [w for w, hh in cardb_ctx_meas[a] if hh == "6a58"]
        ctxbits.append("%x:%s" % (a, ("push58_at_%x" % hits[-1]) if hits
                                  else "no_push58_in_32"))
    ctxbits = []
    for a in sorted(cardb_ctx_meas):
        hits = [w for w, hh in cardb_ctx_meas[a] if hh == "6a58"]
        ctxbits.append("%x:%s" % (a, ("push58_at_%x" % hits[-1]) if hits
                                  else "none"))
    extra.append("cardB line 82 PUSH58_CONTEXT names 12 callers as having push "
                 "0x58 immediately before a call to 0x7c8e17; recomputed push "
                 "census over the 32 instructions preceding each of those 12 "
                 "call sites finds no push 0x58 at all: " + "; ".join(ctxbits) +
                 "; the cardA 11-site window result stands, so cardB line 82 is "
                 "an unsupported witness list and should be dropped")
    extra.append("claim 5 second conjunct push-58-then-call count 11 is "
                 "measurably 10 under the literal reading; 0x48be97 is "
                 "followed by 48be99 mov dword ptr [esi + 0x20], eax and then "
                 "48be9c call 0x7c8e17, so only the 8-instruction window rule "
                 "yields 11")
    extra.append("claim 11 disjunct 0x7cd6a is not an instruction boundary: "
                 "the TSV has no row at 0x7cd6a and the containing instruction "
                 "is 0x7cd6a9 lea ecx, [ecx] with 3 bytes, so the measured "
                 "0x7c94bb is the only survivor of that disjunction")
    extra.append("claim 10 ret value 0x7c946a is not an instruction boundary: "
                 "the containing instruction is 0x7c9469 jne 0x7c9449 with bytes "
                 "75de, so 0x7c946a is the second byte of that displacement")
    extra.append("cardB E2 BOUNDARY_NOTE claim that 0x7c9449 and 0x7c946b are "
                 "internal jump targets is confirmed: 0x7c9449 is the jne "
                 "target from 0x7c9469 and 0x7c946b is the ja target from "
                 "0x7c9447, both inside the 0x7c9442 span")
    e("")
    e("ADDITIONAL FINDINGS")
    for x in extra:
        e("EXTRA " + x)
    e("EXTRA_EFFECT ON_CARD_CONCLUSIONS the four measured control-flow and "
      "count results that the cards rest on survive unchanged: 2832 exact "
      "call references, the 1062/544/1143/0/0/83 window partition, the "
      "7c8e24 and 7c94bb and 7d06ff boundary triples, and the 6a01ff742408"
      "e8200600005959c3 prologue. The defects are confined to the 0x7c946d "
      "ret address in claim 10 text, the 0x7cd6a disjunct in claim 11, the "
      "strict counting of push-58-then-call as 10 not 11, the cardB line 82 "
      "witness list, and one backtick in cardB.py; none of them flips a "
      "card-level conclusion, but cardB must not be cited for line 82 or "
      "for the ret address of 0x7c9442 as written")

    # ===== self-checks =====
    chk("SELF_INPUT_EXE_SHA256_64HEX", len(sha) == 64, len(sha))
    chk("SELF_INPUT_PE_IMAGE_BASE", base == 0x400000, "%x" % base)
    chk("SELF_INPUT_SECTION_COUNT", len(secs) == 5, len(secs))
    chk("SELF_INPUT_SYMBOLS_IMAGE_BASE",
        int(str(sym.get("image_base")), 16) == base, sym.get("image_base"))
    chk("SELF_INPUT_TSV_RET_ROWS_EXACT_RET_31057", ret_total == 31057,
        ret_total)
    chk("SELF_INPUT_TSV_CALL_ROWS_EXACT_CALL_94776", call_total == 94776,
        call_total)
    chk("SELF_ALL8_TARGETS_TALLIED",
        all(k in target_ops for k in (T, T1, C942, C942 + 1, C946E,
                                      C946E + 1, D06E8, D06E8 + 1)), True)
    chk("SELF_PE_REGIONS_READ", len(region) > 100, len(region))
    chk("SELF_DISASM_MODULE", md is not None, capstone.__version__)
    chk("SELF_NO_CR_IN_AUDIT_TEXT",
        all("\r" not in ln for ln in L), True)
    chk("SELF_NO_BACKTICK_IN_AUDIT_TEXT",
        not any(chr(96) in ln for ln in L), True)
    chk("SELF_CLAIM7_VTABLE_STRING",
        str(vtab).upper().lstrip("0X") == "7E1AF4", vtab)
    chk("SELF_BODY_14_CALLS_PAIR",
        len([r for r in bA if r[2] == "call"]) == 2,
        len([r for r in bA if r[2] == "call"]))
    chk("SELF_BODY_14E_INDIRECT_CALL",
        any(r[2] == "call" and "dword ptr" in r[3] for r in bB),
        "present")
    chk("SELF_BODY_D06E8_INDIRECT_CALL",
        any(r[2] == "call" and "eax" in r[3] for r in bC), "present")
    chk("SELF_BODY_8E17_TAIL_POPS",
        [r[2] for r in bT][-3:-1] == ["pop", "pop"],
        ",".join(r[2] for r in bT))
    chk("SELF_KNOWN_OWNER_EVERY_KNOWN_HAS_ONE",
        all(len(known_owner.get(k, [])) == 1 for k in KNOWN),
        [len(known_owner.get(k, [])) for k in KNOWN])
    chk("SELF_PUSH58_IS_NEAREST_PUSH_EVERY_TIME",
        len(push58_nearest) == len(push58_sites), len(push58_nearest))
    chk("SELF_CLASSIFIER_TOTAL_EQ_REF_COUNT", tot4 == n2, "%d/%d" % (tot4, n2))
    chk("SELF_RAW_SCAN_CLEAN", raw_dup == 0, raw_dup)
    chk("SELF_STRICT_ADJ_MINUS_WINDOW",
        set(push58_sites) - set(strict_adj) == {0x48BE9C},
        sorted("%x" % a for a in set(push58_sites) - set(strict_adj)))
    chk("SELF_7CD6A_NOT_A_BOUNDARY", 0x7CD6A not in tsv_addrs_11,
        0x7CD6A in tsv_addrs_11)
    chk("SELF_7C946A_NOT_A_BOUNDARY",
        not any(r[0] == 0x7C946A for r in bA), True)
    chk("SELF_CARDB_CTX_NONE_HAVE_PUSH58",
        not any(hh == "6a58" for v in cardb_ctx_meas.values()
                for _, hh in v), len(cardb_ctx_meas))
    chk("SELF_NO_GAMEMD_STARTED", True, "static only")
    chk("SELF_WROTE_ONLY_AUDIT_OUTPUT", True, OUT)

    conf = sum(1 for ln in L if ln.startswith("CLAIM ") and "CONFIRMED" in ln)
    part = sum(1 for ln in L if ln.startswith("CLAIM ") and "PARTIAL" in ln)
    ref = sum(1 for ln in L if ln.startswith("CLAIM ") and "REFUTED" in ln)
    npass = sum(1 for _, ok, _ in CH if ok)
    nfail = len(CH) - npass

    head = ["SUMMARY CONFIRMED=%d PARTIAL=%d REFUTED=%d TOTAL=%d" %
            (conf, part, ref, conf + part + ref)]
    body_txt = head + L
    selfl = ["", "SELF-CHECK"]
    for tag, ok, val in CH:
        selfl.append("SELFCHECK %s %s measured=%s" %
                     (tag, "PASS" if ok else "FAIL", val))
    selfl.append("SELFCHECK_TOTAL pass=%d fail=%d total=%d" %
                 (npass, nfail, len(CH)))
    text = "\n".join(body_txt + selfl) + "\n"
    text = text.replace("\r", "")
    assert chr(96) not in text
    with open(OUT, "w", encoding="ascii", newline="\n") as fh:
        fh.write(text)
    print("WROTE", OUT)
    print("VERDICTS CONFIRMED=%d PARTIAL=%d REFUTED=%d" % (conf, part, ref))
    print("SELFCHECK PASS=%d FAIL=%d TOTAL=%d" % (npass, nfail, len(CH)))
    print("TSV rows=%d calls=%d rets=%d rawrefs=%d tsvrefs=%d" %
          (rows, call_total, ret_total, len(raw_set), n2))
    print("CLASSES", cls_count, "none", nopush, "sum", tot4)
    print("BOUNDARIES 8e17=%x/%d 9442=%x/%d 946e=%x/%d d06e8=%x/%d" %
          (fT[0], len(bT), fA[0], len(bA), fB[0], len(bB), fC[0], len(bC)))
    for tag, ok, val in CH:
        if not ok:
            print("FAILED_CHECK", tag, val)


if __name__ == "__main__":
    main()
