#!/usr/bin/env python3
# S323 R5B2 independent static audit - one-pass streaming evidence collector.
# Reads only: insn.tsv, gamemd.exe, symbols.json, executor result/script/summary files.
# Emits result.txt once. No gamemd.exe launch. No whole-text detail disassembly.
# All output is LF only, zero CR, zero backticks.

import hashlib
import json
import os
import re
import struct
from collections import defaultdict

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE = BASE + "/ra2bench/gamemd.exe"
SYM = BASE + "/out/reverse/symbols.json"
AUD = BASE + "/_r323_ab/audit"
OUT = AUD + "/result.txt"

EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_SYM_CARDB = "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688"
EXPECT_ROWS = 1392706

# Card A constants from the executor claim under audit.
A_TARGETS = (0x66FE06, 0x66FE0C, 0x66FE26)
A_FAKES = (0x66FE07, 0x66FE0D, 0x66FE27)
A_PARENT_WRITES = (0x66714A, 0x667157)
A_EXTRA = (0x66D527, 0x66D542, 0x66D547, 0x671E41, 0x671E86, 0x671E8B)
A_WINDOW = (0x66D000, 0x672000)
CLAIM_A_LO, CLAIM_A_HI, CLAIM_A_ROWS = 0x66D527, 0x671E8B, 5069
CLAIM_A_EST = 0x66D547

# Card B constants from the executor claim under audit.
B_VTABLES = (0x7E4E78, 0x7E4DB8)
B_ANCHORS = (0x477BF8, 0x477DF3, 0x477DF9, 0x477E00)
B_KEY_ANCHORS = (0x477DF3, 0x477DF9, 0x477E00)
B_FAKES = (0x477DF4, 0x477DFA, 0x477E01)
SLOT_CAP = 64

BASE_DISP_RE = re.compile(r"\[esi\s*\+\s*0x(13e8|13ec)\s*\]", re.I)
ESI_DEF_MNEMONICS = {
    "mov", "movzx", "movsx", "lea", "add", "sub", "adc", "sbb", "inc", "dec",
    "xor", "and", "or", "neg", "not", "imul", "shl", "shr", "sal", "sar",
    "rol", "ror", "bswap", "xchg",
}
GP_REGS = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hygiene(path):
    d = open(path, "rb").read()
    return (len(d), d.count(bytes([10])), d.count(bytes([13])), d.count(bytes([96])))


def parse_pe():
    with open(PE, "rb") as f:
        hdr = f.read(0x400)
    e_lfanew = struct.unpack_from("<I", hdr, 0x3C)[0]
    machine, nsec, _td, _ts, _sp, szopt, _chars = struct.unpack_from(
        "<HHIIIHH", hdr, e_lfanew + 4
    )
    opt = e_lfanew + 24
    magic = struct.unpack_from("<H", hdr, opt)[0]
    if magic == 0x10B:
        imagebase = struct.unpack_from("<I", hdr, opt + 28)[0]
    elif magic == 0x20B:
        imagebase = struct.unpack_from("<Q", hdr, opt + 24)[0]
    else:
        raise ValueError("unsupported PE optional header magic")
    secs = []
    so = opt + szopt
    for i in range(nsec):
        o = so + i * 40
        name = hdr[o:o + 8].rstrip(b"\x00").decode("latin1")
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", hdr, o + 8)
        secs.append((name, vaddr, vsize, rawptr, rawsize))
    return machine, nsec, magic, imagebase, secs


def section_for(secs, rva):
    for name, vaddr, vsize, rawptr, rawsize in secs:
        if vaddr <= rva < vaddr + max(vsize, rawsize):
            return name, vaddr, vsize, rawptr, rawsize
    return None


def read_slots(imagebase, secs, va):
    out = []
    with open(PE, "rb") as f:
        for i in range(SLOT_CAP):
            cur = va + 4 * i
            rva = cur - imagebase
            sec = section_for(secs, rva)
            if sec is None:
                out.append((i, cur, rva, None, "NO_SECTION", None))
                break
            name, vaddr, vsize, rawptr, rawsize = sec
            off = rawptr + (rva - vaddr)
            if off + 4 > rawptr + rawsize:
                out.append((i, cur, rva, off, name + "_RAW_EOF", None))
                break
            f.seek(off)
            dword = struct.unpack("<I", f.read(4))[0]
            out.append((i, cur, rva, off, name, dword))
            if dword == 0:
                break
    return out


def rowstr(r):
    return hex(r[0]) + " | " + r[1] + " | " + r[2] + " | " + r[3]


def is_esi_def(r):
    """Base-defining write candidate: destination operand is exactly esi.
    Stack push/pop are deliberately reported separately, never as base writes."""
    first = r[3].split(",")[0].strip().lower()
    mn = r[2].lower()
    return first == "esi" and mn in ESI_DEF_MNEMONICS


def main():
    os.makedirs(AUD, exist_ok=True)
    tsv_sha = sha256_file(TSV)
    pe_sha = sha256_file(PE)
    sym_sha = sha256_file(SYM)
    machine, nsec, magic, imagebase, secs = parse_pe()
    slots = {v: read_slots(imagebase, secs, v) for v in B_VTABLES}

    sym = json.load(open(SYM, "r", encoding="utf-8"))
    symrecs = {}
    for name, rec in sym.get("classes", {}).items():
        raw = rec.get("vtable_va", "")
        try:
            va = int(str(raw), 16)
        except (ValueError, TypeError):
            continue
        if va in B_VTABLES:
            symrecs[va] = (name, rec)

    slot_target_set = set()
    for va in B_VTABLES:
        for entry in slots[va]:
            d = entry[5]
            if d not in (None, 0):
                slot_target_set.add(d)

    wanted = set(A_TARGETS) | set(A_FAKES) | set(A_PARENT_WRITES) | set(A_EXTRA)
    wanted |= set(B_ANCHORS) | set(B_FAKES)
    ret_targets = set(A_TARGETS) | set(B_ANCHORS)

    rows_wanted = defaultdict(list)
    ret_before, ret_after = {}, {}
    window = []
    census = []
    census_other = []
    esi_defs_window = []
    esi_stack_window = []
    callx = defaultdict(list)
    call_fake = defaultdict(list)
    phys = pf = 0

    with open(TSV, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            phys += 1
            s = line.rstrip("\n")
            p = s.split("\t")
            if len(p) != 4:
                pf += 1
                continue
            try:
                a = int(p[0], 16)
            except ValueError:
                pf += 1
                continue
            r = (a, p[1], p[2], p[3])

            if a in wanted:
                rows_wanted[a].append(r)
            if r[2].startswith("ret"):
                for t in ret_targets:
                    if a <= t:
                        ret_before[t] = r
                    elif a > t and t not in ret_after:
                        ret_after[t] = r

            in_window = A_WINDOW[0] <= a <= A_WINDOW[1]
            if in_window:
                window.append(r)
                if is_esi_def(r):
                    esi_defs_window.append(r)
                if re.match(r"^(push|pop)\s+esi$", r[2] + " " + r[3], re.I):
                    esi_stack_window.append(r)

            opl = p[3].lower()
            if "esi" in opl and ("0x13e8" in opl or "0x13ec" in opl):
                m = BASE_DISP_RE.search(p[3])
                if m:
                    census.append((r, m.group(1).lower()))
                else:
                    census_other.append(r)

            if r[2].lower().startswith("call"):
                m = re.match(r"^0x([0-9a-fA-F]+)$", r[3].strip())
                if m:
                    t = int(m.group(1), 16)
                    if t in slot_target_set:
                        callx[t].append(r)
                    if t in B_FAKES:
                        call_fake[t].append(r)

    # ---- Card A recompute ----
    lo = ret_before[A_TARGETS[0]][0] if A_TARGETS[0] in ret_before else None
    hi = ret_after[A_TARGETS[0]][0] if A_TARGETS[0] in ret_after else None
    bounds_same = all(
        t in ret_before and ret_before[t][0] == lo
        and t in ret_after and ret_after[t][0] == hi
        for t in A_TARGETS
    )
    body = [r for r in window if lo is not None and hi is not None and lo <= r[0] <= hi]
    body_rets = [r for r in body if r[2].startswith("ret")]
    body_esi_defs = [r for r in esi_defs_window if lo is not None and hi is not None and lo <= r[0] <= hi]
    body_esi_stack = [r for r in esi_stack_window if lo is not None and hi is not None and lo <= r[0] <= hi]

    est = None
    for r in body_esi_defs:
        m = re.match(r"^mov\s+esi,\s*([a-z0-9]+)$", r[2] + " " + r[3], re.I)
        if m and m.group(1).lower() in GP_REGS:
            est = r
            break
    est_addr = est[0] if est else None
    defs_upto = [r for r in body_esi_defs if lo is not None and lo <= r[0] <= A_TARGETS[-1]]
    rewrites_after_est = [r for r in body_esi_defs if est_addr is not None and est_addr < r[0] <= A_TARGETS[-1]]
    stack_upto = [r for r in body_esi_stack if lo is not None and lo <= r[0] <= A_TARGETS[-1]]

    census_parent = [x for x in census if 0x665647 <= x[0][0] <= 0x667A26]
    census_consumer = [x for x in census if lo is not None and hi is not None and lo <= x[0][0] <= hi]

    disp_hex = {}
    for a in A_PARENT_WRITES + A_TARGETS:
        rows = rows_wanted.get(a, [])
        disp_hex[a] = rows[0][1][-8:] if rows else "NONE"

    a_checks = {}
    a_checks["target_rows_unique"] = all(len(rows_wanted.get(t, [])) == 1 for t in A_TARGETS)
    a_checks["fake_rows_absent"] = all(len(rows_wanted.get(t, [])) == 0 for t in A_FAKES)
    a_checks["bounds_identical"] = bounds_same
    a_checks["lo_claim"] = (lo == CLAIM_A_LO)
    a_checks["hi_claim"] = (hi == CLAIM_A_HI)
    a_checks["body_rows_5069"] = (len(body) == CLAIM_A_ROWS)
    a_checks["body_rets_two"] = (len(body_rets) == 2)
    a_checks["establishment_at_66d547"] = (est_addr == CLAIM_A_EST)
    a_checks["est_bytes_8bf1"] = bool(est and est[1].lower() == "8bf1" and "mov esi, ecx" in est[2] + " " + est[3])
    a_checks["only_one_esi_def_upto_target"] = (len(defs_upto) == 1 and defs_upto[0][0] == CLAIM_A_EST)
    a_checks["zero_rewrite_after_est_to_target"] = (len(rewrites_after_est) == 0)
    a_checks["push_pop_not_base_defs"] = (all(r not in body_esi_defs for r in body_esi_stack))
    a_checks["census_count_five"] = (len(census) == 5)
    a_checks["census_other_zero"] = (len(census_other) == 0)
    a_checks["parent_writes_two"] = (
        len(census_parent) == 2
        and {x[0][0] for x in census_parent} == set(A_PARENT_WRITES)
    )
    a_checks["consumer_accesses_three"] = (
        len(census_consumer) == 3
        and {x[0][0] for x in census_consumer} == set(A_TARGETS)
    )
    a_checks["disp_parent_13e8_e8130000"] = (disp_hex[0x66714A] == "e8130000")
    a_checks["disp_parent_13ec_ec130000"] = (disp_hex[0x667157] == "ec130000")
    a_checks["disp_66fe06_ec130000"] = (disp_hex[0x66FE06] == "ec130000")
    a_checks["disp_66fe0c_e8130000"] = (disp_hex[0x66FE0C] == "e8130000")
    a_checks["disp_66fe26_e8130000"] = (disp_hex[0x66FE26] == "e8130000")
    a_verdict = "AGREE" if all(a_checks.values()) else "DISAGREE"

    # ---- Card B recompute ----
    slots_4e78 = slots[0x7E4E78]
    slots_4db8 = slots[0x7E4DB8]
    pe_list_4e78 = [x[5] for x in slots_4e78 if x[5] not in (None, 0)]
    zero_4e78 = [x for x in slots_4e78 if x[5] == 0]
    rec_4e78 = symrecs.get(0x7E4E78)
    rec_4db8 = symrecs.get(0x7E4DB8)
    sym_list_4e78 = [int(x, 16) for x in rec_4e78[1].get("vfuncs", [])] if rec_4e78 else []
    sym_list_4db8 = [int(x, 16) for x in rec_4db8[1].get("vfuncs", [])] if rec_4db8 else []
    sym_eq_4e78 = (len(pe_list_4e78) == 7 and pe_list_4e78 == sym_list_4e78)
    sym_eq_4db8 = (len(sym_list_4db8) == 7 and [x[5] for x in slots_4db8[:7]] == sym_list_4db8)
    seven_targets = [0x477B10, 0x477C30, 0x477E10, 0x477840, 0x477F10, 0x477870, 0x477890]
    seven_counts = {t: len(callx.get(t, [])) for t in seven_targets}
    anchor_exact = {
        0x477DF3: ("c706784e7e00", "mov dword ptr [esi], 0x7e4e78"),
        0x477DF9: ("c746140a000000", "mov dword ptr [esi + 0x14], 0xa"),
        0x477E00: ("c7461000000000", "mov dword ptr [esi + 0x10], 0"),
    }
    anchor_ok = {}
    for a, (bb, tail) in anchor_exact.items():
        rr = rows_wanted.get(a, [])
        anchor_ok[a] = (len(rr) == 1 and rr[0][1].lower() == bb and tail in rr[0][2] + " " + rr[0][3])

    overlap = []
    for va in B_VTABLES:
        for entry in slots[va]:
            cur, d = entry[1], entry[5]
            if d in (None, 0):
                continue
            if lo is not None and hi is not None and lo <= d <= hi:
                overlap.append(("slot_target", hex(cur), hex(d)))
    for a in B_ANCHORS:
        if lo is not None and hi is not None and lo <= a <= hi:
            overlap.append(("anchor", hex(a), ""))
    fake_call_total = sum(len(v) for v in call_fake.values())

    b_checks = {}
    b_checks["slots_4e78_seven_nonzero"] = (len(pe_list_4e78) == 7)
    b_checks["zero_terminator_4e94"] = (
        len(zero_4e78) == 1 and zero_4e78[0][1] == 0x7E4E94
    )
    b_checks["symbols_4e78_exact_list"] = sym_eq_4e78
    b_checks["symbols_4db8_first_seven"] = sym_eq_4db8
    b_checks["anchors_exact"] = all(anchor_ok.values())
    b_checks["anchor_rows_unique"] = all(len(rows_wanted.get(a, [])) == 1 for a in B_KEY_ANCHORS)
    b_checks["fake_rows_absent"] = all(len(rows_wanted.get(a, [])) == 0 for a in B_FAKES)
    b_checks["fake_calls_absent"] = (fake_call_total == 0)
    b_checks["seven_slot_targets_all_zero_calls"] = all(v == 0 for v in seven_counts.values())
    b_checks["overlap_zero"] = (len(overlap) == 0)
    b_checks["consumer_bounds_identical"] = bounds_same
    b_verdict = "AGREE" if all(b_checks.values()) else "DISAGREE"

    # ---- Cross-file hygiene ----
    audit_files = [
        BASE + "/_r323_ab/cardA/evidence.py",
        BASE + "/_r323_ab/cardA/result.txt",
        BASE + "/_r323_ab/cardA/SUMMARY_A.md",
        BASE + "/_r323_ab/cardB/evidence.py",
        BASE + "/_r323_ab/cardB/result.txt",
        BASE + "/_r323_ab/cardB/SUMMARY_B.md",
    ]
    hyg = {os.path.basename(p): hygiene(p) for p in audit_files}

    L = []
    a = L.append
    a("[S0] AUDIT SCOPE AND CORPUS INTEGRITY")
    a("tsv_sha256=" + tsv_sha + " expected=" + EXPECT_TSV + " match=" + str(tsv_sha == EXPECT_TSV))
    a("pe_sha256=" + pe_sha + " expected=" + EXPECT_PE + " match=" + str(pe_sha == EXPECT_PE))
    a("symbols_sha256=" + sym_sha + " cardB_reported=" + EXPECT_SYM_CARDB
      + " match=" + str(sym_sha == EXPECT_SYM_CARDB))
    a("physical_lines=" + str(phys) + " expected=" + str(EXPECT_ROWS)
      + " match=" + str(phys == EXPECT_ROWS))
    a("parse_failures=" + str(pf))
    a("pe_machine=" + hex(machine) + " optional_magic=" + hex(magic)
      + " sections=" + str(nsec) + " image_base=" + hex(imagebase))
    a("")

    a("[S1] CARD A INDEPENDENT RECOMPUTE")
    for t in A_TARGETS:
        rr = rows_wanted.get(t, [])
        a("TARGET " + hex(t) + " count=" + str(len(rr))
          + (" row=" + rowstr(rr[0]) if rr else " row=NONE"))
        a("  prev_ret=" + (rowstr(ret_before[t]) if t in ret_before else "NONE")
          + " next_ret=" + (rowstr(ret_after[t]) if t in ret_after else "NONE"))
    for t in A_FAKES:
        a("FAKE " + hex(t) + " count=" + str(len(rows_wanted.get(t, []))))
    for t in A_PARENT_WRITES:
        rr = rows_wanted.get(t, [])
        a("PARENT_WRITE " + hex(t) + " count=" + str(len(rr))
          + (" row=" + rowstr(rr[0]) if rr else " row=NONE"))
    a("bounds_identical_across_targets=" + str(bounds_same))
    a("body_lo=" + (hex(lo) if lo is not None else "NONE")
      + " body_hi=" + (hex(hi) if hi is not None else "NONE")
      + " body_rows=" + str(len(body))
      + " body_rets=" + str(len(body_rets)))
    for r in body_rets:
        a("BODYRET " + rowstr(r))
    for t in A_EXTRA:
        rr = rows_wanted.get(t, [])
        if rr:
            a("EXTRA " + hex(t) + " count=" + str(len(rr)) + " row=" + rowstr(rr[0]))
    a("body_base_defining_esi_writes=" + str(len(body_esi_defs)))
    for r in body_esi_defs:
        a("ESI_DEF " + rowstr(r))
    a("body_push_or_pop_esi_rows=" + str(len(body_esi_stack)))
    for r in body_esi_stack:
        a("ESI_STACK " + rowstr(r))
    a("earliest_mov_esi_from_reg=" + (rowstr(est) if est else "NONE"))
    a("base_defs_from_body_start_to_0x66fe26=" + str(len(defs_upto)))
    for r in defs_upto:
        a("DEFUPTO " + rowstr(r))
    a("rewrites_after_establishment_to_0x66fe26=" + str(len(rewrites_after_est)))
    for r in rewrites_after_est:
        a("REWRITE " + rowstr(r))
    a("push_pop_esi_to_0x66fe26=" + str(len(stack_upto)))
    for r in stack_upto:
        a("STACKUPTO " + rowstr(r))
    a("whole_corpus_base_esi_disp_13e8_or_13ec=" + str(len(census)))
    for r, d in census:
        inpar = 0x665647 <= r[0] <= 0x667A26
        incon = lo is not None and hi is not None and lo <= r[0] <= hi
        a("CENSUS " + rowstr(r) + " disp=" + d + " disp32=" + r[1][-8:]
          + " parent=" + str(inpar) + " consumer=" + str(incon))
    a("other_esi_hex_mentions_not_base_disp=" + str(len(census_other)))
    for r in census_other:
        a("OTHER " + rowstr(r))
    a("displacement_bytes_comparison")
    for t in A_PARENT_WRITES + A_TARGETS:
        a("  " + hex(t) + " disp32=" + disp_hex[t])
    for k in sorted(a_checks):
        a("CHECK " + k + "=" + str(a_checks[k]))
    a("CARD_A_VERDICT=" + a_verdict)
    a("")

    a("[S2] CARD B INDEPENDENT RECOMPUTE")
    for va in B_VTABLES:
        a("--- vtable " + hex(va) + " ---")
        for i, cur, rva, off, sec, dword in slots[va]:
            a("slot_index=" + str(i) + " va=" + hex(cur) + " rva=" + hex(rva)
              + " file_off=" + (hex(off) if off is not None else "NONE")
              + " section=" + sec
              + " dword=" + (hex(dword) if dword is not None else "NONE"))
        a("nonzero_count=" + str(sum(1 for x in slots[va] if x[5] not in (None, 0))))
    a("symbols_4e78_class=" + (rec_4e78[0] if rec_4e78 else "NONE"))
    a("symbols_4e78_vfuncs=" + json.dumps(sym_list_4e78))
    a("pe_4e78_vfuncs=" + json.dumps(pe_list_4e78))
    a("symbols_4e78_exact_list_equality=" + str(sym_eq_4e78))
    a("symbols_4db8_class=" + (rec_4db8[0] if rec_4db8 else "NONE"))
    a("symbols_4db8_vfuncs=" + json.dumps(sym_list_4db8))
    a("symbols_4db8_first_seven_equality=" + str(sym_eq_4db8))
    for t in B_ANCHORS:
        rr = rows_wanted.get(t, [])
        a("ANCHOR " + hex(t) + " count=" + str(len(rr))
          + (" row=" + rowstr(rr[0]) if rr else " row=NONE"))
    for t in B_FAKES:
        a("FAKE " + hex(t) + " count=" + str(len(rows_wanted.get(t, []))))
    a("fake_call_targets_total=" + str(fake_call_total))
    for t in seven_targets:
        a("SEVEN_TARGET " + hex(t) + " direct_call_count=" + str(seven_counts[t]))
    for t in sorted(set(slot_target_set)):
        if t not in seven_targets:
            a("OTHER_TARGET " + hex(t) + " direct_call_count=" + str(len(callx.get(t, []))))
    a("overlap_count=" + str(len(overlap)))
    for x in overlap:
        a("OVERLAP " + " | ".join(x))
    for k in sorted(b_checks):
        a("CHECK " + k + "=" + str(b_checks[k]))
    a("CARD_B_VERDICT=" + b_verdict)
    a("")

    a("[S3] OUTPUT FILE HYGIENE")
    for name in sorted(hyg):
        nbytes, nlines, ncr, nbt = hyg[name]
        a("FILE " + name + " bytes=" + str(nbytes) + " lf_lines=" + str(nlines)
          + " cr=" + str(ncr) + " backticks=" + str(nbt))
    a("all_executor_outputs_lf_only_zero_cr_zero_backtick="
      + str(all(v[2] == 0 and v[3] == 0 for v in hyg.values())))
    a("")

    a("[S4] FINAL")
    a("CARD_A_VERDICT=" + a_verdict)
    a("CARD_B_VERDICT=" + b_verdict)
    a("CHECKS_TOTAL=" + str(len(a_checks) + len(b_checks))
      + " CHECKS_FAILED=" + str(sum(1 for v in list(a_checks.values()) + list(b_checks.values()) if not v)))

    text = "\n".join(L) + "\n"
    cr = text.count("\r")
    bt = text.count(chr(96))
    text += ("LF_ONLY=" + str(cr == 0) + " CR_COUNT=" + str(cr)
             + " BACKTICK_COUNT=" + str(bt) + "\n")
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print("wrote", OUT, "bytes", len(text.encode("utf-8")), "lines", text.count("\n"),
          "cardA", a_verdict, "cardB", b_verdict, "rows", phys, "pf", pf,
          "sym_sha", sym_sha, "overlap", len(overlap))


if __name__ == "__main__":
    main()
