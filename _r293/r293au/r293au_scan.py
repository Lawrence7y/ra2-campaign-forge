#!/usr/bin/env python3
# R293AU static evidence generator. Streams .text with capstone disasm_lite;
# detail=True is only used for small local windows. No gamemd.exe execution.
import os
import sys
import json
import time
import signal
import hashlib
import subprocess
from collections import Counter, defaultdict

ROOT = "/home/t628/projects/ra2-campaign-forge"
BIN = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT = os.path.join(ROOT, "_r293", "r293au")
EXE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"

import pefile
import capstone
from capstone import x86_const

BASES = [
    0x7E1964, 0x7E6114, 0x7EA6FC, 0x7ED404, 0x7EDFB4,
    0x7EFF54, 0x7F0344, 0x7F1094, 0x7F3058,
]
AUX_BASE = 0x7E195C
NEG_IMM = 0x5BDB00
FOCUS = [0x40D1B2, 0x40D295, 0x5BDA4A, 0x5BE0AD]
SITES_A = {0x429331, 0x42933E}
SITES_B = {0x6933A4, 0x6933B1}
SITE_B_REQ = 0x6933AC
FN_QI = (0x429270, 0x429359, "TiberianSunClassFactory::QueryInterface-like")
FN_B = (0x693366, 0x6933DF, "unknown MouseClass method-like function")
FUNC_RANGES = [
    (0x40D1B0, 0x40D1FF, "atexit callback registration helper"),
    (0x40D290, 0x40D2EE, "MouseClass placement-like constructor"),
    (0x5BDA40, 0x5BDA75, "MouseClass constructor"),
    (0x5BDF70, 0x5BE6BF, "MouseClass initialize-like function"),
    FN_QI[:2] + (FN_QI[2],),
    FN_B[:2] + (FN_B[2],),
]


def hx(v):
    return "0x%X" % v


def sec_of(va, sections, image_base):
    rva = va - image_base
    for s in sections:
        name = s.Name.decode("latin1").rstrip("\0")
        begin = s.VirtualAddress
        end = begin + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if begin <= rva < end:
            return name
    return "?"


def raw_off(va, sections, image_base):
    rva = va - image_base
    for s in sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + s.SizeOfRawData:
            return s.PointerToRawData + rva - s.VirtualAddress
    return None


def func_of(va):
    for lo, hi, name in FUNC_RANGES:
        if lo <= va <= hi:
            return lo, hi, name
    return None, None, "unclassified"


def cs_insn(md, blob, va):
    return list(md.disasm(blob, va))


def main():
    timeout_s = int(os.environ.get("R293AU_TIMEOUT", "900"))
    signal.alarm(timeout_s)
    os.makedirs(OUT, exist_ok=True)
    t0 = time.time()
    lines = []
    def emit(s=""):
        lines.append(str(s))

    raw = open(BIN, "rb").read()
    exe_sha = hashlib.sha256(raw).hexdigest()
    pe = pefile.PE(BIN)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    sections = pe.sections
    text = next(s for s in sections if s.Name.rstrip(b"\0") == b".text")
    text_start = image_base + text.VirtualAddress
    text_size = min(text.Misc_VirtualSize, text.SizeOfRawData)
    text_blob = raw[text.PointerToRawData:text.PointerToRawData + text_size]
    md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md_lite.detail = False
    md_lite.skipdata = True
    md_detail = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md_detail.detail = True
    md_detail.skipdata = True

    emit("R293AU RAW STATISTICS")
    emit("exe=" + BIN)
    emit("exe_sha256=" + exe_sha)
    emit("exe_size=%d" % len(raw))
    emit("image_base=%s" % hx(image_base))
    emit(".text VA=%s size=%d raw=%s sha256=%s" % (
        hx(text_start), text_size, hx(text.PointerToRawData),
        hashlib.sha256(text_blob).hexdigest()))
    emit("scanner=capstone %s disasm_lite, md.detail only for local windows" % capstone.__version__)
    emit("nine_bases=" + ",".join(hx(x) for x in BASES))
    emit("aux_base=%s neg_control_imm=%s" % (hx(AUX_BASE), hx(NEG_IMM)))

    # Pass 1: all dot-text instructions, no detail objects retained.
    all_addr = []
    calls = []
    family_refs = []
    family_imm_writes = []
    refs_87f7e8 = []
    imm_writes_targets = defaultdict(list)
    n_insn = 0
    n_skipdata = 0
    family_set = set(BASES) | {AUX_BASE}
    for a, sz, m, ops in md_lite.disasm_lite(text_blob, text_start):
        n_insn += 1
        if m == ".byte" and sz == 1:
            n_skipdata += 1
        all_addr.append(a)
        if m == "call" and ops.startswith("0x"):
            try:
                calls.append((a, int(ops, 16)))
            except ValueError:
                pass
        if "0x87f7e8" in ops:
            refs_87f7e8.append((a, m, ops))
        hit = None
        for b in family_set:
            if ("0x%x" % b) in ops:
                hit = b
                break
        if hit is not None:
            family_refs.append((a, hit, m, ops))
            if m.startswith("mov") and ops.count(",") >= 1:
                dst, src = ops.split(",", 1)
                src = src.strip()
                if src.lstrip("0x") == ("%x" % hit) or src == hx(hit):
                    if "[" in dst and "]" in dst:
                        family_imm_writes.append((a, hit, m, dst, ops))
                        imm_writes_targets[hit].append((a, dst))
    emit("pass1_instructions=%d skipdata_bytes=%d" % (n_insn, n_skipdata))
    emit("pass1_0x87f7e8_operand_refs=%d" % len(refs_87f7e8))
    emit("pass1_family_operand_refs=%d" % len(family_refs))
    emit("pass1_family_imm_writes=%d" % len(family_imm_writes))
    emit("pass1_call_instructions=%d" % len(calls))

    emit("PASS1_FAMILY_IMM_WRITES")
    for a, b, m, dst, ops in family_imm_writes:
        lo, hi, fname = func_of(a)
        emit("%s base=%s insn=%s target=%s func=%s..%s (%s)" % (
            hx(a), hx(b), m + " " + ops, dst, hx(lo) if lo else "?", hx(hi) if hi else "?", fname))
    family_counts = Counter(b for a, b, m, dst, ops in family_imm_writes)
    emit("family_imm_writes_by_base=" + ",".join("%s:%d" % (hx(b), family_counts[b]) for b in family_set))
    near = set()
    near_nine = set()
    for focus in FOCUS:
        for a, b, m, dst, ops in family_imm_writes:
            if abs(a - focus) <= 0x20:
                near.add(a)
                if b in BASES:
                    near_nine.add(a)
    def offset_kind(dst):
        s = dst.replace(" ", "")
        if "[" not in s:
            return "none"
        inside = s[s.find("[") + 1:s.find("]")]
        if inside.startswith("0x"):
            return "ABS"
        if "+" in inside:
            return "REG+" + inside.split("+", 1)[1]
        return "REG+0"
    kinds = sorted(set(offset_kind(dst) for a, b, m, dst, ops in family_imm_writes))
    emit("family_imm_writes_total=%d nine_base=%d aux_base=%d near_four_pm32=%d nine_near_four_pm32=%d offset_kind_count=%d kinds=%s" % (
        len(family_imm_writes),
        sum(1 for a, b, m, dst, ops in family_imm_writes if b in BASES),
        sum(1 for a, b, m, dst, ops in family_imm_writes if b == AUX_BASE),
        len(near), len(near_nine), len(kinds), ",".join(kinds)))

    emit("REF_87F7E8_BREAKDOWN")
    by_mn = Counter(m for a, m, o in refs_87f7e8)
    emit("by_mnemonic=" + ",".join("%s:%d" % (k, v) for k, v in sorted(by_mn.items())))
    non_ecx = [(a, m, o) for a, m, o in refs_87f7e8 if not (m == "mov" and o.replace(" ", "") == "ecx,0x87f7e8")]
    emit("non_mov_ecx_count=%d" % len(non_ecx))
    for a, m, o in non_ecx[:40]:
        emit("  %s %s %s" % (hx(a), m, o))

    # Function ranges from linear instruction boundaries (heuristic, stated as such).
    valid_addr = set(all_addr)
    def nearest_prev_ret(va):
        candidates = [x for x in all_addr if x < va and x in valid_addr]
        # Only explicit RET mnemonics are gathered in a second cheap pass below.
        return candidates
    ret_addrs = []
    for a, sz, m, ops in md_lite.disasm_lite(text_blob, text_start):
        if m == "ret":
            ret_addrs.append(a)
    emit("ret_count=%d" % len(ret_addrs))

    # Detail decode around every family imm-write, to give a local nearest-ret
    # function entry and local set of later reads/indirect calls.
    detail_writes = []
    write_vas = sorted(a for a, b, m, dst, ops in family_imm_writes)
    for va in write_vas:
        off = raw_off(va, sections, image_base)
        if off is None:
            continue
        start = max(0, off - 0x100)
        blob = raw[start:off + 0x100]
        ids = cs_insn(md_detail, blob, text_start + start - text.PointerToRawData)
        idx = next((j for j, ii in enumerate(ids) if ii.address == va), None)
        if idx is None:
            continue
        i = ids[idx]
        mnemonic = i.mnemonic
        dst = i.op_str.split(",")[0].strip() if "," in i.op_str else i.op_str
        imm = None
        if len(i.operands) >= 2 and i.operands[1].type == x86_const.X86_OP_IMM:
            imm = i.operands[1].imm
        lo, hi, fname = func_of(va)
        last_ret = max([ii.address for ii in ids[:idx] if ii.mnemonic == "ret"], default=None)
        local_entry = None
        if last_ret is not None:
            after = [ii for ii in ids if ii.address > last_ret and ii.mnemonic != "nop"]
            local_entry = after[0].address if after else last_ret + 1
        base = dst[dst.find("[") + 1:].split("+", 1)[0].split("]", 1)[0].strip() if "[" in dst else ""
        reads = []
        calls_ind = []
        for ii in ids[idx + 1:]:
            if target_hit := (dst.replace(" ", "") in ii.op_str.replace(" ", "")):
                reads.append(hx(ii.address))
            if ii.mnemonic == "call" and "[" in ii.op_str and base and base in ii.op_str:
                calls_ind.append(hx(ii.address))
            if ii.mnemonic == "ret" and ii.address - va > 0x200:
                break
        detail_writes.append({
            "va": hx(va), "bytes": i.bytes.hex(),
            "insn": i.mnemonic + " " + i.op_str, "target": dst,
            "imm": hx(imm) if imm is not None else "?",
            "func": hx(lo) if lo else "?", "func_name": fname,
            "local_entry_after_prev_ret": hx(local_entry) if local_entry else "unresolved",
            "later_exact_refs_256B": ",".join(reads) or "none",
            "later_indirect_calls_256B": ",".join(calls_ind) or "none",
            "section": sec_of(va, sections, image_base),
        })
    emit("DETAIL_WRITES")
    for d in detail_writes:
        emit(json.dumps(d, ensure_ascii=False, sort_keys=True))

    # Same-function follow-up reads/calls. For the four focus functions the
    # whole decoded function is inspected; for all writes the +/-256B window
    # result above is retained.
    emit("SAME_FUNC_FOLLOWUP")
    func_windows = {}
    for lo, hi, name in FUNC_RANGES:
        off = raw_off(lo, sections, image_base)
        if off is None:
            continue
        blob = raw[off:off + (hi - lo + 1)]
        ids = cs_insn(md_detail, blob, lo)
        func_windows[lo] = ids
        emit("%s..%s %s insns=%d" % (hx(lo), hx(hi), name, len(ids)))
        if lo in (0x40D1B0, 0x40D290, 0x5BDA40, 0x5BDF70):
            for d in detail_writes:
                if d["func"] != hx(lo):
                    continue
                target = d["target"]
                base = target[target.find("[") + 1:].split("+", 1)[0].split("]", 1)[0].strip()
                reads = []
                calls_ind = []
                for ii in ids:
                    if ii.address <= int(d["va"], 16):
                        continue
                    if target.replace(" ", "") in ii.op_str.replace(" ", ""):
                        reads.append(hx(ii.address))
                    if ii.mnemonic == "call" and "[" in ii.op_str and base and base in ii.op_str:
                        calls_ind.append(hx(ii.address))
                emit("  write=%s target=%s later_exact_refs=%s later_indirect_calls=%s" % (
                    d["va"], target, ",".join(reads) or "none", ",".join(calls_ind) or "none"))

    # Detailed call-site windows, +/-0x100 bytes around each requested address,
    # decoded from a slightly wider aligned window and filtered by address.
    site_windows = {}
    for label, lo, hi, fn in (
        ("A", 0x429331, 0x42933E, FN_QI),
        ("B", 0x6933A4, 0x6933B1, FN_B),
    ):
        anchor = 0x429360 if label == "A" else 0x693440
        want = anchor - 0x100
        starts = [x for x in all_addr if x <= want]
        start = max(starts) if starts else want
        off = raw_off(start, sections, image_base)
        blob = raw[off:off + (anchor + 0x120 - start)]
        ids = cs_insn(md_detail, blob, start)
        site_windows[label] = ids
        emit("SITE_%s_WINDOW anchor=%s range=%s..%s insns=%d start_boundary=%s" % (
            label, hx(anchor), hx(want), hx(anchor + 0x120), len(ids), hx(start)))
        for ii in ids:
            if lo - 0x100 <= ii.address <= hi + 0x100:
                emit("  %s %-24s %-7s %s" % (hx(ii.address), ii.bytes.hex(), ii.mnemonic, ii.op_str))

    # Static edx propagation: find last def before each call in the function window.
    emit("EDX_PROPAGATION")
    for label, call_va, fn in (("A", 0x42933E, FN_QI), ("B", 0x6933B1, FN_B)):
        ids = site_windows[label]
        defs = []
        for ii in ids:
            if not (fn[0] <= ii.address < call_va):
                continue
            ops = ii.op_str
            if ops.startswith("edx,") or ops.startswith("edx "):
                defs.append((ii.address, ii.mnemonic + " " + ops))
            elif ii.mnemonic == "call" and "edx" not in ops:
                pass
        emit("%s call=%s last_edx_defs=%s" % (
            label, hx(call_va), "; ".join("%s:%s" % (hx(a), s) for a, s in defs[-5:]) or "none"))

    # Family references inside each indirect-call function.
    emit("SITE_FUNCTION_FAMILY_REFS")
    for label, fn in (("A", FN_QI), ("B", FN_B)):
        ids = func_windows.get(fn[0], [])
        rs = []
        for ii in ids:
            for b in family_set:
                if ("0x%x" % b) in ii.op_str:
                    rs.append((ii.address, b, ii.mnemonic, ii.op_str))
        emit("%s func=%s..%s family_refs=%d detail=%s" % (
            label, hx(fn[0]), hx(fn[1]), len(rs),
            "; ".join("%s %s %s %s" % (hx(a), hx(b), m, o) for a, b, m, o in rs[:12]) or "none"))
    cnt_a = sum(1 for a, m, o in refs_87f7e8 if FN_QI[0] <= a <= FN_QI[1])
    cnt_b = sum(1 for a, m, o in refs_87f7e8 if FN_B[0] <= a <= FN_B[1])
    emit("ref_87f7e8_total=%d in_siteA_func=%d in_siteB_func=%d sum=%d" % (
        len(refs_87f7e8), cnt_a, cnt_b, cnt_a + cnt_b))

    # One-level direct callers of the two containing functions.
    emit("ONE_LEVEL_CALLERS")
    for fn in (FN_QI, FN_B):
        callers = [a for a, t in calls if t == fn[0]]
        emit("%s direct_E8_callers=%d %s" % (
            hx(fn[0]), len(callers), ",".join(hx(x) for x in callers[:100]) or "none"))
    # Cross-check the initialization functions and registration helper.
    for t in (0x40D1B0, 0x40D290, 0x5BDA40, 0x5BDF70, 0x693366, 0x693440):
        callers = [a for a, x in calls if x == t]
        emit("caller_of_%s=%d %s" % (
            hx(t), len(callers), ",".join(hx(x) for x in callers[:100]) or "none"))

    # Positive/negative controls.
    emit("CONTROLS")
    write_addrs = {int(d["va"], 16) for d in detail_writes}
    pos = 0x40D1B2 in write_addrs and 0x40D295 in write_addrs and 0x5BDA4A in write_addrs and 0x5BE0AD in write_addrs
    emit("POS_known_0x7e1964_writes_found=%s count=%d" % ("PASS" if pos else "FAIL", len(write_addrs)))
    neg_lit = [x for x in refs_87f7e8 if hx(NEG_IMM) in x[2]]
    emit("NEG_random_0x5bdb00_refs=%d result=%s" % (len(neg_lit), "PASS" if not neg_lit else "FAIL"))
    raw_neg = raw.count((NEG_IMM - image_base).to_bytes(4, "little"))
    emit("NEG_random_0x5bdb00_plain_little_endian_in_exe=%d" % raw_neg)
    emit("POS_known_0x87f7e8_refs=%d result=%s" % (
        len(refs_87f7e8), "PASS" if len(refs_87f7e8) > 0 else "FAIL"))
    emit("POS_known_0x40d1b2_bytes=%s result=%s" % (
        raw[raw_off(0x40D1B2, sections, image_base):raw_off(0x40D1B2, sections, image_base) + 10].hex(),
        "PASS" if raw[raw_off(0x40D1B2, sections, image_base):raw_off(0x40D1B2, sections, image_base) + 10].hex() == "c705e8f7870064197e00" else "FAIL"))

    emit("ELAPSED_SEC=%.2f" % (time.time() - t0))
    emit("ORPHAN_CHECK=script_single_process_timeout=%d" % timeout_s)

    text_out = "\n".join(lines) + "\n"
    with open(os.path.join(OUT, "RAW_STATS.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write(text_out)
    print(text_out, end="")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print("R293AU_ERROR=%r" % (e,), file=sys.stderr)
        raise
