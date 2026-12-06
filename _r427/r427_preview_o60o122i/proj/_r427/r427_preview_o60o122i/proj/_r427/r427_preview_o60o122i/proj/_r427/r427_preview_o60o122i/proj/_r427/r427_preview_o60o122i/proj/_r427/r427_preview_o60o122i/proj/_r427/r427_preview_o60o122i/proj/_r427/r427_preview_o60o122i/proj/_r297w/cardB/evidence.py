#!/usr/bin/env python3
# S297W Card B evidence: one streaming pass over insn.tsv plus bounded PE seeks.
# Emits result.txt and SUMMARY_B.md. No backticks, LF only.
import hashlib
import os
import re
import struct

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
CARD_B = os.path.join(ROOT, "_r297w", "cardB")
RESULT = os.path.join(CARD_B, "result.txt")
SUMMARY = os.path.join(CARD_B, "SUMMARY_B.md")

TARGET = 0x7D06E8
FAKE = 0x7D06E9
SITES = [0x7C9461, 0x7D1063, 0x7D33DF]
EXPECTED = {0x7C9461: "e882720000", 0x7D1063: "e880f6ffff", 0x7D33DF: "e804d3ffff"}

BT = chr(96)
TARGET_RE = re.compile(r"(?<![0-9A-Za-z_])0x7d06e8(?![0-9A-Za-z_])")
FAKE_RE = re.compile(r"(?<![0-9A-Za-z_])0x7d06e9(?![0-9A-Za-z_])")
IMM_RE = re.compile(r"0x[0-9a-fA-F]+")

SANITIZED = 0


def clean(s):
    global SANITIZED
    s = str(s)
    if BT in s:
        SANITIZED += s.count(BT)
        s = s.replace(BT, "'")
    return s


out = []


def emit(s=""):
    out.append(clean(s))


def fmtaddr(row):
    a = row[0]
    return a if a.lower().startswith("0x") else "0x" + a


def rowstr(row, marker="  "):
    return "%sL%d %s %s %s %s" % (marker, row[4], fmtaddr(row), row[1], row[2], row[3])


def classify(op):
    o = op.strip()
    if "[" in o and "]" in o:
        return "memory"
    if IMM_RE.match(o):
        return "immediate"
    if re.match(r"^[a-zA-Z][a-zA-Z0-9_]*$", o):
        return "register"
    if "," in o:
        return "composite"
    return "other"


# ---------- single streaming pass over TSV ----------
tsv_hasher = hashlib.sha256()
row_count = 0
target_rows = []
fake_rows = []
block = []
call_indices = []
last_ret_row = None
site_evidence = {}

with open(TSV, "rb") as fh:
    for raw in fh:
        tsv_hasher.update(raw)
        row_count += 1
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        parts = line.split("\t")
        addr_s = parts[0] if len(parts) > 0 else ""
        bs = parts[1] if len(parts) > 1 else ""
        mnem = parts[2] if len(parts) > 2 else ""
        ops = parts[3] if len(parts) > 3 else ""
        try:
            addr = int(addr_s, 16)
        except ValueError:
            addr = -1
        row = (addr_s, bs, mnem, ops, row_count, addr)

        is_target = bool(TARGET_RE.search(ops))
        if is_target:
            target_rows.append(row)
        if FAKE_RE.search(ops):
            fake_rows.append(row)

        if mnem.startswith("ret"):
            for ci in call_indices:
                crow = block[ci]
                ca = crow[5]
                site_evidence[ca] = {
                    "prev_ret": last_ret_row,
                    "next_ret": row,
                    "body": list(block),
                    "call_index": ci,
                    "twelve": block[max(0, ci - 12):ci],
                    "callrow": crow,
                }
            last_ret_row = row
            block = []
            call_indices = []
        else:
            idx = len(block)
            block.append(row)
            if is_target:
                call_indices.append(idx)

tsv_hash = tsv_hasher.hexdigest()
unclosed = [(block[i], last_ret_row) for i in call_indices]

# ---------- bounded PE hash and section map ----------
pe_hasher = hashlib.sha256()
with open(PE, "rb") as pf:
    while True:
        chunk = pf.read(65536)
        if not chunk:
            break
        pe_hasher.update(chunk)
pe_hash = pe_hasher.hexdigest()

pe = pefile.PE(PE, fast_load=True)
image_base = int(pe.OPTIONAL_HEADER.ImageBase)
sections = []
for sec in pe.sections:
    try:
        sname = sec.Name.decode("utf-8", "replace").rstrip("\x00")
    except Exception:
        sname = "?"
    sections.append((sname, int(sec.VirtualAddress), int(sec.Misc_VirtualSize),
                     int(sec.SizeOfRawData), int(sec.PointerToRawData)))


def map_addr(a):
    rva = a - image_base
    for sname, va, vs, rs, raw in sections:
        span = max(vs, rs)
        if va <= rva < va + span:
            return sname, rva, raw + (rva - va), va, vs, rs
    return None


# ---------- assemble evidence ----------
emit("=== S297W-CARD-B STATIC EVIDENCE ===")
emit("TSV=" + TSV)
emit("PE=" + PE)
emit("target=0x%x fake_negative_control=0x%x" % (TARGET, FAKE))
emit("row_count=%d" % row_count)
emit("tsv_sha256=" + tsv_hash)
emit("pe_sha256=" + pe_hash)
emit("image_base=0x%x" % image_base)
emit()

emit("=== SECTION TABLE (bounded lookup) ===")
for sname, va, vs, rs, raw in sections:
    emit("section=%s VA=0x%x VSize=0x%x RawSize=0x%x RawPtr=0x%x" % (sname, va, vs, rs, raw))
emit()

emit("=== 1. TARGET OPERAND HITS / NEGATIVE CONTROL ===")
emit("target_rows_total=%d" % len(target_rows))
for r in target_rows:
    emit(rowstr(r))
addrs = [r[5] for r in target_rows]
emit("target_rows_at_expected_sites=%s" % (sorted(addrs) == sorted(SITES)))
for s in SITES:
    emit("site=0x%x hit_count=%d" % (s, addrs.count(s)))
emit("fake_rows_total=%d (expected 0)" % len(fake_rows))
for r in fake_rows:
    emit(rowstr(r))
emit("unclosed_call_blocks=%d" % len(unclosed))
for r, lr in unclosed:
    emit(rowstr(r) + " UNCLOSED prev_ret=" + (fmtaddr(lr) if lr else "none"))
emit()

facts = {}

for si, site in enumerate(SITES, 1):
    emit("=== 2/3/4. SITE %d 0x%x ===" % (si, site))
    ev = site_evidence.get(site)
    if not ev:
        emit("NO_EVIDENCE")
        continue
    prev = ev["prev_ret"]
    nxt = ev["next_ret"]
    body = ev["body"]
    ci = ev["call_index"]
    twelve = ev["twelve"]
    callrow = ev["callrow"]

    emit("nearest_preceding_ret=" + (rowstr(prev, "  RET_PREV ") if prev else "none"))
    emit("nearest_following_ret=" + (rowstr(nxt, "  RET_NEXT ") if nxt else "none"))
    emit("body_row_count=%d (excludes the two boundary ret rows)" % len(body))
    emit("--- full ret-bounded body in order ---")
    for i, r in enumerate(body):
        marker = ">> CALL" if i == ci else "       "
        emit(rowstr(r, marker + " "))
    emit("--- twelve rows immediately before call (count=%d) ---" % len(twelve))
    for r in twelve:
        emit(rowstr(r, "  PRE12 "))

    pushes_all = [(i, r) for i, r in enumerate(body) if r[2] == "push"]
    pushes_12 = [r for r in twelve if r[2] == "push"]
    emit("push_count_in_body=%d" % len(pushes_all))
    emit("push_count_in_twelve_before_call=%d" % len(pushes_12))
    emit("--- all pushes in body (source operands) ---")
    for i, r in pushes_all:
        emit(rowstr(r, "  PUSH body_idx=%d src=%s" % (i, classify(r[3]))))
    emit("--- pushes in twelve-before-call (source operands) ---")
    for r in pushes_12:
        emit(rowstr(r, "  PUSH12 src=%s" % classify(r[3])))
    run = 0
    j = ci - 1
    while j >= 0 and body[j][2] == "push":
        run += 1
        j -= 1
    emit("consecutive_push_run_ending_at_call=%d" % run)

    tests = [r for r in body if r[2] in ("test", "cmp")]
    mem_tests = [r for r in tests if "[" in r[3] and "]" in r[3]]
    emit("test_or_cmp_count_in_body=%d" % len(tests))
    emit("memory_operand_test_or_cmp_count=%d" % len(mem_tests))
    emit("--- test/cmp rows in body ---")
    for r in tests:
        emit(rowstr(r, "  TESTCMP "))

    reach = []
    all_jumps = []
    for bi, r in enumerate(body):
        if r[2].startswith("j"):
            all_jumps.append((bi, r))
    emit("--- conditional branches in body and relation to call ---")
    nearest = None
    gate_candidates = []
    for bi, r in all_jumps:
        if r[2] == "jmp":
            continue
        if bi >= ci:
            continue
        fall = (bi + 1 < len(body) and body[bi + 1][5] == site)
        m = IMM_RE.search(r[3])
        tgt = int(m.group(0), 16) if m else None
        direct = (tgt == site)
        if fall or direct:
            gate_candidates.append((bi, r, fall, direct))
            if nearest is None:
                nearest = (bi, r, fall, direct)
        emit(rowstr(r, "  JCC body_idx=%d fallthrough_to_call=%s target_to_call=%s"
                    % (bi, fall, direct)))
    if nearest:
        emit("nearest_reaching_conditional_branch=" + rowstr(nearest[1]))
        emit("reaches_call_by=%s" % ("fallthrough" if nearest[2] else "target"))
    else:
        emit("nearest_reaching_conditional_branch=none (no JCC fallthrough or direct target equals call site; see listed JCC targets)")
    emit("conditional_branch_count_before_call=%d" % sum(1 for bi, _ in all_jumps if bi < ci and not body[bi][2] == "jmp"))
    emit("gate_test_candidate_count=%d" % len(gate_candidates))
    emit("reaching_conditional_branch_count=%d" % len(reach))

    backward = []
    for bi, r in all_jumps:
        m = IMM_RE.search(r[3])
        if not m:
            continue
        tgt = int(m.group(0), 16)
        if tgt <= r[5]:
            backward.append((bi, r))
    emit("backward_branch_instruction_count_in_body=%d (includes unconditional jmp; syntactic, not proof of loop)" % len(backward))
    for bi, r in backward:
        emit(rowstr(r, "  BACKWARD body_idx=%d" % bi))
    emit("loop_or_retry_syntactic_present=%s" % ("yes" if backward else "no"))

    add_f = [r for r in body if r[2] == "add" and re.search(r"0xf(?![0-9a-fA-F])", r[3])]
    and_f0 = [r for r in body if r[2] == "and" and re.search(r"0xfffffff0", r[3])]
    emit("add_0xf_count=%d" % len(add_f))
    for r in add_f:
        emit(rowstr(r, "  ALIGN_ADD src_slot=%s" % r[3].split(",")[0].strip()))
    emit("and_0xfffffff0_count=%d" % len(and_f0))
    for r in and_f0:
        emit(rowstr(r, "  ALIGN_AND src_slot=%s" % r[3].split(",")[0].strip()))

    if si == 1:
        setup = [r for r in twelve if r[2] in
                 ("push", "mov", "lea", "add", "and", "sub", "xor", "or", "shl", "shr", "inc", "dec")]
        emit("--- site1 argument setup candidates in twelve-before (no equivalence assumed) ---")
        for r in setup:
            emit(rowstr(r, "  SETUP1 "))
    emit()

    facts[site] = {
        "push12_count": len(pushes_12),
        "push12_kinds": [classify(r[3]) for r in pushes_12],
        "has_mem_test": bool(mem_tests),
        "branch_reaches": bool(reach),
        "has_add_f": bool(add_f),
        "has_and_f0": bool(and_f0),
        "backward": bool(backward),
    }

emit("=== COMPARATIVE FACTS (syntactic only) ===")
emit("push12_count_by_site=" + repr([facts[s]["push12_count"] for s in SITES if s in facts]))
emit("push12_kinds_by_site=" + repr([facts[s]["push12_kinds"] for s in SITES if s in facts]))
emit("same_push12_count=%s" % (len(set(facts[s]["push12_count"] for s in SITES if s in facts)) == 1 and len(facts) == 3))
emit("same_push12_kind_sequence=%s" % (len(set(tuple(facts[s]["push12_kinds"]) for s in SITES if s in facts)) == 1 and len(facts) == 3))
emit("mem_test_present_all=%s" % all(facts[s]["has_mem_test"] for s in SITES if s in facts))
emit("branch_reaches_call_all=%s" % all(facts[s]["branch_reaches"] for s in SITES if s in facts))
emit("add_f_sites=" + repr([hex(s) for s in SITES if s in facts and facts[s]["has_add_f"]]))
emit("and_f0_sites=" + repr([hex(s) for s in SITES if s in facts and facts[s]["has_and_f0"]]))
emit("backward_branch_sites=" + repr([hex(s) for s in SITES if s in facts and facts[s]["backward"]]))
emit()

emit("=== 5. BOUNDED PE BYTE SEEKS / SECTION LOOKUP / CONTROLS ===")
md = Cs(CS_ARCH_X86, CS_MODE_32)
pe_controls = {}
for s in SITES:
    m = map_addr(s)
    emit("anchor=0x%x" % s)
    if not m:
        emit("SECTION_LOOKUP_FAILED")
        continue
    sname, rva, foff, va, vs, rs = m
    emit("section=%s rva=0x%x file_offset=0x%x section_VA=0x%x VSize=0x%x RawSize=0x%x" %
         (sname, rva, foff, va, vs, rs))
    with open(PE, "rb") as pf:
        pf.seek(foff)
        anchor = pf.read(5)
        pf.seek(foff + 1)
        plus1 = pf.read(5)
    ah = anchor.hex()
    ph = plus1.hex()
    disp = struct.unpack("<i", anchor[1:5])[0] if len(anchor) == 5 else 0
    computed = s + 5 + disp
    dec = list(md.disasm(anchor, s))
    dm = dec[0].mnemonic if dec else "?"
    dop = dec[0].op_str if dec else "?"
    emit("anchor_bytes=%s expected=%s match=%s" % (ah, EXPECTED[s], ah == EXPECTED[s]))
    emit("plus1_bytes=%s differs_from_anchor=%s" % (ph, ph != ah))
    emit("first_byte=0x%02x is_e8=%s" % (anchor[0] if anchor else 0, bool(anchor and anchor[0] == 0xE8)))
    emit("signed_disp=0x%x computed_target=0x%x target_ok=%s" % (disp & 0xFFFFFFFF, computed, computed == TARGET))
    emit("capstone_mnemonic=%s capstone_operand=%s" % (dm, dop))
    pe_controls[s] = (ah == EXPECTED[s] and anchor[0] == 0xE8 and computed == TARGET and ph != ah)
    emit()

emit("=== 5b. PE CONTROL SUMMARY ===")
emit("all_anchors_match_e8_target_plus1_differs=%s" % (len(pe_controls) == 3 and all(pe_controls.values())))
emit("fake_target_row_count=%d" % len(fake_rows))
emit()

h1 = (len(facts) == 3
      and len(set(facts[s]["push12_count"] for s in SITES)) == 1
      and len(set(tuple(facts[s]["push12_kinds"]) for s in SITES)) == 1
      and all(facts[s]["has_mem_test"] for s in SITES)
      and all(facts[s]["branch_reaches"] for s in SITES)
      and facts[0x7D1063]["has_add_f"] and facts[0x7D1063]["has_and_f0"]
      and facts[0x7D33DF]["has_add_f"] and facts[0x7D33DF]["has_and_f0"]
      and not facts[0x7C9461]["has_add_f"] and not facts[0x7C9461]["has_and_f0"])
verdict = "H1" if h1 else "H2"
emit("=== VERDICT INPUT ===")
emit("syntactic_verdict=%s" % verdict)
emit("verdict_rule=one_push_shape_and_one_gate_test_and_branch_reach_across_all_three_plus_align_only_on_two_and_three")
emit("no_runtime_value_or_callback_or_heap_inference_is_made")
emit()

HASH_MARK = "=== HASHES: result_sha256 covers all text above this line ==="
body_text = "\n".join(out) + "\n"
result_hash = hashlib.sha256(body_text.encode("utf-8")).hexdigest()
emit(HASH_MARK)
emit("result_sha256_over_body=" + result_hash)
emit("tsv_sha256=" + tsv_hash)
emit("pe_sha256=" + pe_hash)
emit("row_count=%d" % row_count)
final_text = "\n".join(out) + "\n"
emit("result_cr_count=%d" % final_text.count("\r"))
emit("result_backtick_count=%d" % final_text.count(BT))
emit("backtick_sanitizations=%d" % SANITIZED)
final_text = "\n".join(out) + "\n"

with open(RESULT, "w", encoding="utf-8", newline="\n") as rf:
    rf.write(final_text)

result_file_hash = hashlib.sha256(final_text.encode("utf-8")).hexdigest()

s = []
s.append("# SUMMARY_B - S297W Card B")
s.append("")
s.append("VERDICT: " + verdict)
s.append("")
s.append("## Counts")
s.append("TSV rows: %d" % row_count)
s.append("Target operand rows (0x7d06e8): %d" % len(target_rows))
s.append("Site hit counts: 0x7c9461=%d, 0x7d1063=%d, 0x7d33df=%d" %
         (addrs.count(0x7C9461), addrs.count(0x7D1063), addrs.count(0x7D33DF)))
s.append("Fake target rows (0x7d06e9): %d" % len(fake_rows))
s.append("Unclosed call blocks: %d" % len(unclosed))
s.append("")
s.append("## PE anchors (ImageBase=0x%x)" % image_base)
for x in SITES:
    s.append("0x%x anchor/expected/plus1/e8/target/control=%s" %
             (x, pe_controls.get(x, "missing")))
s.append("All anchors e8 + expected target + plus1 differs: %s" %
         (len(pe_controls) == 3 and all(pe_controls.values())))
s.append("")
s.append("## Comparative syntactic facts")
s.append("push counts in twelve-before-call: %s" % [facts[x]["push12_count"] for x in SITES if x in facts])
s.append("push operand kinds: %s" % [facts[x]["push12_kinds"] for x in SITES if x in facts])
s.append("memory test/cmp present all: %s" % all(facts[x]["has_mem_test"] for x in SITES if x in facts))
s.append("branch reaching call all: %s" % all(facts[x]["branch_reaches"] for x in SITES if x in facts))
s.append("add 0xf sites: %s" % [hex(x) for x in SITES if x in facts and facts[x]["has_add_f"]])
s.append("and 0xfffffff0 sites: %s" % [hex(x) for x in SITES if x in facts and facts[x]["has_and_f0"]])
s.append("")
s.append("## Hashes and controls")
s.append("result_sha256_over_body: " + result_hash)
s.append("result_sha256_whole_file: " + result_file_hash)
s.append("tsv_sha256: " + tsv_hash)
s.append("pe_sha256: " + pe_hash)
s.append("result CR count: %d" % final_text.count("\r"))
s.append("result backtick count: %d" % final_text.count(BT))
s.append("backtick sanitizations: %d" % SANITIZED)
s.append("")
s.append("## Turn budget")
s.append("Requested: 80")
s.append("Actual: recorded by executor session, not emitted by this script")
s.append("")
s.append("Files: _r297w/cardB/evidence.py, _r297w/cardB/result.txt, _r297w/cardB/SUMMARY_B.md")
summary_text = "\n".join(s) + "\n"
with open(SUMMARY, "w", encoding="utf-8", newline="\n") as sf:
    sf.write(summary_text.replace(BT, "'"))

print("verdict=" + verdict)
print("rows=%d target_rows=%d fake_rows=%d" % (row_count, len(target_rows), len(fake_rows)))
print("tsv_sha256=" + tsv_hash)
print("pe_sha256=" + pe_hash)
print("result_body_sha256=" + result_hash)
print("result_file_sha256=" + result_file_hash)
print("result_cr=%d result_backtick=%d sanitized=%d" %
      (final_text.count("\r"), final_text.count(BT), SANITIZED))
print("pe_controls=" + repr(pe_controls))
print("result_lines=%d result_bytes=%d" % (final_text.count("\n"), len(final_text.encode("utf-8"))))
