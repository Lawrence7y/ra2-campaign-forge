#!/usr/bin/env python3
import hashlib
import re
import sys

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_ROWS = 1392706
IMAGE_BASE = 0x400000
TEXT_RVA = 0x1000
TEXT_FILEOFF = 0x1000
TARGETS = (0x7D06BE, 0x7D06E2)
SLOT = 0xB782C8
SETTER_START = 0x7D06BE
SETTER_END = 0x7D06E1
ANCHORS = (0x7D06BE, 0x7D06C6, 0x7D06D2, 0x7D06E2, 0x7D06E8)
EXPECTED_SETTER_ADDRS = (0x7D06BE, 0x7D06BF, 0x7D06C1, 0x7D06C6, 0x7D06CA,
                         0x7D06D0, 0x7D06D2, 0x7D06D7, 0x7D06DC, 0x7D06DD,
                         0x7D06DF, 0x7D06E0, 0x7D06E1)
REGISTERS = set(("eax ebx ecx edx esi edi ebp esp ax bx cx dx si di bp sp "
                 "al bl cl dl ah bh ch dh").split())

out = []

def emit(text=""):
    out.append(str(text))

def hx(value):
    return "0x%x" % value

def addr_pattern(addr):
    return re.compile(r"(?<![0-9a-fA-F])0[xX]%x(?![0-9a-fA-F])" % addr)

def is_branch(mnem):
    return mnem == "call" or mnem.startswith("j") or mnem.startswith("loop")

tsv_sha = hashlib.sha256()
row_count = 0
direct_refs = {t: [] for t in TARGETS}
exact_imm = {t: [] for t in TARGETS}
text_hits = {t: [] for t in TARGETS}
loads = {t: [] for t in TARGETS}
predecessors = {t: [] for t in TARGETS}
pending = []
setter_rows = []
anchor_bytes = {}
slot_refs = []
callee_heads = []
callee_rets = []

patterns = {t: addr_pattern(t) for t in TARGETS}
slot_pattern = addr_pattern(SLOT)
exact_patterns = {t: re.compile(r"^0[xX]0*%x$" % t) for t in TARGETS}

with open(TSV, "rb") as handle:
    for raw in handle:
        tsv_sha.update(raw)
        row_count += 1
        line = raw.decode("ascii", "replace").rstrip("\n")
        parts = line.split("\t")
        addr = int(parts[0], 16)
        byte_col = parts[1] if len(parts) > 1 else ""
        mnem = (parts[2] if len(parts) > 2 else "").strip().lower()
        ops = parts[3] if len(parts) > 3 else ""
        clean_bytes = byte_col.strip()
        length = 0
        if clean_bytes and re.fullmatch(r"[0-9a-fA-F]+", clean_bytes) and len(clean_bytes) % 2 == 0:
            length = len(clean_bytes) // 2

        for pending_window in list(pending):
            if pending_window["remaining"] > 0:
                pending_window["rows"].append(line)
                pending_window["remaining"] -= 1
                if pending_window["remaining"] == 0:
                    pending.remove(pending_window)

        if addr in ANCHORS:
            anchor_bytes[addr] = clean_bytes

        if SETTER_START <= addr <= SETTER_END:
            setter_rows.append(line)

        if addr in (0x7CD9F5, 0x7CDA56):
            callee_heads.append(line)
        if 0x7CD9F5 <= addr < 0x7CDB40 and mnem.startswith("ret"):
            callee_rets.append(line)

        if slot_pattern.search(ops):
            left, sep, right = ops.partition(",")
            mem_left = bool(re.search(r"\[[^\]]*0[xX]0*b782c8[^\]]*\]", left, re.I))
            mem_right = bool(re.search(r"\[[^\]]*0[xX]0*b782c8[^\]]*\]", right, re.I))
            if mem_left and (mnem.startswith("mov") or mnem.startswith("xchg")):
                classification = "write"
            elif mem_left:
                classification = "read"
            elif mem_right:
                classification = "read"
            else:
                classification = "other"
            slot_refs.append((classification, line))

        for target in TARGETS:
            pat = patterns[target]
            if is_branch(mnem) and pat.search(ops):
                direct_refs[target].append(line)
            if exact_patterns[target].match(ops.strip()):
                exact_imm[target].append(line)
            if pat.search(ops):
                text_hits[target].append(line)
            if length and addr + length == target:
                predecessor_kind = "fallthrough"
                if mnem == "jmp" or mnem.startswith("ret") or mnem in ("call",):
                    predecessor_kind = "address_adjacent_but_control_transfer"
                predecessors[target].append((predecessor_kind, line))

            reg_match = re.match(r"^\s*([A-Za-z][A-Za-z0-9]{0,3})\s*,", ops)
            is_reg_load = mnem in ("mov", "movabs", "lea") and reg_match and reg_match.group(1).lower() in REGISTERS
            if is_reg_load and pat.search(ops):
                register = reg_match.group(1).lower()
                window = {"target": target, "register": register, "load": line, "remaining": 6, "rows": []}
                loads[target].append(window)
                pending.append(window)

emit("R296H_CARD_B_EVIDENCE")
emit("TSV_PATH " + TSV)
emit("PE_PATH " + PE)
emit("IMAGE_BASE 0x400000")
emit("TEXT_RVA 0x1000 TEXT_FILEOFF 0x1000")
emit("TARGETS 0x7d06be 0x7d06e2 SLOT 0xb782c8")
emit("")

emit("SECTION_1_DIRECT_BRANCH_REFERENCES")
for target in TARGETS:
    emit("TARGET %s direct_call_or_jmp_count %d" % (hx(target), len(direct_refs[target])))
    for line in direct_refs[target]:
        emit("  DIRECT " + line)
    emit("TARGET %s immediate_operand_exact_count %d" % (hx(target), len(exact_imm[target])))
    for line in exact_imm[target]:
        emit("  EXACT_IMM " + line)
    emit("TARGET %s operand_text_contains_address_count %d" % (hx(target), len(text_hits[target])))
    for line in text_hits[target]:
        emit("  TEXT_HIT " + line)
emit("")

emit("SECTION_2_ADDRESS_ADJACENT_PREDECESSORS")
for target in TARGETS:
    emit("TARGET %s address_plus_length_predecessor_count %d" % (hx(target), len(predecessors[target])))
    for kind, line in predecessors[target]:
        emit("  PREDECESSOR_KIND %s %s" % (kind, line))
emit("")

emit("SECTION_3_IMMEDIATE_ADDRESS_LOAD_WINDOWS")
for target in TARGETS:
    emit("TARGET %s register_immediate_load_count %d" % (hx(target), len(loads[target])))
    for window in loads[target]:
        register = window["register"]
        emit("  LOAD_REG %s %s" % (register, window["load"]))
    for window in loads[target]:
        register = window["register"]
        emit("  WINDOW_FOR %s %s" % (register, window["load"]))
        for index, wline in enumerate(window["rows"], 1):
            wparts = wline.split("\t")
            wmnem = (wparts[2] if len(wparts) > 2 else "").strip().lower()
            wops = wparts[3] if len(wparts) > 3 else ""
            indirect = bool(re.search(r"\b%s\b" % re.escape(register), wops, re.I)) and (wmnem == "call" or wmnem.startswith("j"))
            emit("    W%d %s%s" % (index, wline, " INDIRECT_BRANCH_USING_REG" if indirect else ""))
emit("")

emit("SECTION_4_SETTER_BODY_AND_ARGUMENT")
emit("SETTER_ROWS %d EXPECTED %d" % (len(setter_rows), len(EXPECTED_SETTER_ADDRS)))
for line in setter_rows:
    emit("  BODY " + line)
body_addrs = set(int(line.split("\t", 1)[0], 16) for line in setter_rows)
emit("EXPECTED_ADDRS_MISSING " + ",".join(hx(a) for a in EXPECTED_SETTER_ADDRS if a not in body_addrs))
contiguous = True
for index in range(len(setter_rows) - 1):
    left = setter_rows[index].split("\t")
    right = setter_rows[index + 1]
    lb = left[1].strip()
    if not (int(left[0], 16) + len(lb) // 2 == int(right.split("\t", 1)[0], 16)):
        contiguous = False
emit("SETTER_BODY_CONTIGUOUS %s" % contiguous)
emit("SLOT_WRITE_ROW_PRESENT %s" % any("a3c882b700" in line and line.startswith("7d06d2\t") for line in setter_rows))
emit("ARGUMENT_STACK_RECONSTRUCTION")
emit("  ENTRY [esp]=return_address [esp+4]=caller_arg1 [esp+8]=caller_arg2 [esp+0xc]=caller_arg3")
emit("  AFTER_PUSH_ESI_7d06be [esp]=saved_esi [esp+4]=return_address [esp+8]=caller_arg1 [esp+0xc]=caller_arg2")
emit("  AFTER_PUSH_9_7d06bf [esp]=0x9 [esp+4]=saved_esi [esp+8]=return_address [esp+0xc]=caller_arg1")
emit("  NEAREST_PRECEDING_PUSH 0x7d06bf push 9; pushed 0x9 is at [esp], not at [esp+0xc]")
emit("  READ_7d06c6 dword ptr [esp+0xc] maps to caller_arg1 if esp still points at pushed 0x9 after call 0x7cd9f5")
emit("  EPILOGUE three pops plus ret are consistent with two cdecl calls and two pushed dwords")
for line in callee_heads:
    emit("  CALLEE_HEAD " + line)
for line in callee_rets:
    emit("  CALLEE_RET " + line)
plain_rets = [line for line in callee_rets if re.search(r"\tret\t*$", line.strip())]
imm_rets = [line for line in callee_rets if line not in plain_rets]
emit("CALLEE_PLAIN_RET_COUNT %d CALLEE_RET_IMM_COUNT %d" % (len(plain_rets), len(imm_rets)))
if plain_rets and not imm_rets:
    emit("ARGUMENT_CONCLUSION caller_arg1 is the write source; no immediate 0x9 is written to the slot")
else:
    emit("ARGUMENT_CONCLUSION stack cleanup is not fully plain-ret; see CALLEE_RET rows above")
emit("")

emit("SECTION_5_SLOT_REFERENCE_CENSUS")
emit("SLOT_REFERENCE_ROW_COUNT %d" % len(slot_refs))
for classification, line in slot_refs:
    emit("  SLOT_%s %s" % (classification.upper(), line))
emit("SLOT_READ_COUNT %d SLOT_WRITE_COUNT %d SLOT_OTHER_COUNT %d" % (
    sum(1 for c, _ in slot_refs if c == "read"),
    sum(1 for c, _ in slot_refs if c == "write"),
    sum(1 for c, _ in slot_refs if c == "other")))
emit("")

pe_sha = hashlib.sha256()
with open(PE, "rb") as handle:
    while True:
        chunk = handle.read(1 << 20)
        if not chunk:
            break
        pe_sha.update(chunk)

emit("SECTION_6_PE_ANCHORS")
pe_rows = {}
with open(PE, "rb") as handle:
    for anchor in ANCHORS:
        offset = anchor - IMAGE_BASE - TEXT_RVA + TEXT_FILEOFF
        handle.seek(offset)
        aligned = handle.read(16)
        handle.seek(offset + 1)
        shifted = handle.read(16)
        pe_rows[anchor] = (aligned, shifted)
        tsv_bytes = anchor_bytes.get(anchor, "")
        matches = aligned.hex().startswith(tsv_bytes.lower()) if tsv_bytes else False
        emit("ANCHOR %s FILEOFF 0x%x PE16 %s PE_PLUS1_16 %s TSV_BYTES %s PE_MATCH_TSV %s PLUS1_DIFFERS %s" % (
            hx(anchor), offset, aligned.hex(), shifted.hex(), tsv_bytes,
            matches, shifted != aligned))
emit("")

emit("SECTION_7_CONTROLS")
emit("POSITIVE_SETTER_BODY_ALL_ROWS %s" % (len(setter_rows) == len(EXPECTED_SETTER_ADDRS)))
emit("POSITIVE_SLOT_WRITE_ROW %s" % any(line.startswith("7d06d2\t") for line in setter_rows))
emit("POSITIVE_PE_TSV_BYTES_MATCH %s" % all(
    pe_rows[a][0].hex().startswith(anchor_bytes.get(a, "").lower()) for a in ANCHORS if anchor_bytes.get(a)))
emit("NEGATIVE_PLUS1_DIFFERS_ALL %s" % all(pe_rows[a][1] != pe_rows[a][0] for a in ANCHORS))
emit("TSV_SHA_EXPECTED_MATCH %s" % (tsv_sha.hexdigest() == EXPECTED_TSV_SHA))
emit("PE_SHA_EXPECTED_MATCH %s" % (pe_sha.hexdigest() == EXPECTED_PE_SHA))
emit("TSV_ROWS_EXPECTED_MATCH %s" % (row_count == EXPECTED_ROWS))
emit("")

body = "\n".join(out) + "\n"
body_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
emit("SECTION_8_HASHES")
emit("TSV_SHA256 " + tsv_sha.hexdigest())
emit("TSV_ROWS %d" % row_count)
emit("PE_SHA256 " + pe_sha.hexdigest())
emit("RESULT_BODY_SHA256 " + body_hash)
sys.stdout.write("\n".join(out) + "\n")
