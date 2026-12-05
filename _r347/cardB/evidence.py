#!/usr/bin/env python3
import hashlib
import os
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
from capstone.x86 import X86_INS_CMP, X86_INS_CALL, X86_INS_JA

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE_PATH = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r347/cardB/result.txt")

EXP_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706
EXP_IMAGE_BASE = 0x400000

BODY_LO = 0x7C946E
BODY_HI = 0x7C94BB
JA_ADDR = 0x7C947A
FALL_ADDR = 0x7C947C
BRANCH_ADDR = 0x7C949D
RET_ADDR = 0x7C94BB
STATIC_ADDR = 0x87C584
CFB13_ADDR = 0x7CFB13
HEAP_ALLOC_ADDR = 0x7C94B3

out_lines = []


def emit(s=""):
    s = str(s).replace("\r", "").replace(chr(96), "'")
    out_lines.append(s)
    print(s)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def hx(bs):
    return bs.hex() if isinstance(bs, (bytes, bytearray)) else str(bs)


def u32le(bs):
    return int.from_bytes(bs[:4], "little", signed=False)


def i32le(bs):
    return int.from_bytes(bs[:4], "little", signed=True)


def op_detail(insn, op):
    if op.type == X86_OP_IMM:
        return "imm:0x%x size=%d" % (op.imm & 0xFFFFFFFF, op.size)
    if op.type == X86_OP_REG:
        return "reg:%s size=%d" % (insn.reg_name(op.reg), op.size)
    if op.type == X86_OP_MEM:
        m = op.mem
        return ("mem:base=%s index=%s scale=%d disp=0x%x size=%d"
                % (("-" if m.base == 0 else insn.reg_name(m.base)),
                   ("-" if m.index == 0 else insn.reg_name(m.index)),
                   m.scale, m.disp & 0xFFFFFFFF, op.size))
    return "type=%d size=%d" % (op.type, op.size)


def fmt_insn(insn):
    ops = "; ".join(op_detail(insn, op) for op in insn.operands[:3])
    return "%s %s | %s" % (insn.mnemonic, insn.op_str, ops)


emit("S347 R347 Card B static evidence")
emit("requested_turn_budget=80")
emit("actual_turn_count=not instrumented by harness")
emit("tsv_path=" + TSV)
emit("pe_path=" + PE_PATH)
emit("body_range=0x%x..0x%x" % (BODY_LO, BODY_HI))
emit("static_address=0x%x" % STATIC_ADDR)

tsv_sha = sha256_file(TSV)
pe_sha = sha256_file(PE_PATH)
emit("tsv_sha256=" + tsv_sha)
emit("pe_sha256=" + pe_sha)
emit("tsv_expected_sha256=" + EXP_TSV_SHA)
emit("pe_expected_sha256=" + EXP_PE_SHA)
emit("tsv_hash_match=%s" % (tsv_sha == EXP_TSV_SHA))
emit("pe_hash_match=%s" % (pe_sha == EXP_PE_SHA))

# One bounded streaming pass over the TSV. The full file is traversed because
# the physical line count is a required control; only body rows are retained.
body = {}
body_addr_counts = {}
ja_row_count = 0
physical_lines = 0
parse_failures = 0
with open(TSV, "rb") as fh:
    for raw in fh:
        physical_lines += 1
        line = raw.rstrip(b"\n")
        if line.endswith(b"\r"):
            line = line[:-1]
        parts = line.split(b"\t")
        if len(parts) != 4:
            parse_failures += 1
            continue
        try:
            addr = int(parts[0], 16)
            raw_bytes = bytes.fromhex(parts[1].decode("ascii"))
            mnemonic = parts[2].decode("ascii")
            operands = parts[3].decode("ascii")
        except Exception:
            parse_failures += 1
            continue
        if addr == JA_ADDR and mnemonic == "ja":
            ja_row_count += 1
        if BODY_LO <= addr <= BODY_HI:
            body_addr_counts[addr] = body_addr_counts.get(addr, 0) + 1
            body[addr] = (raw_bytes, mnemonic, operands, physical_lines)

emit("tsv_physical_lines=%d" % physical_lines)
emit("tsv_expected_rows=%d" % EXP_ROWS)
emit("tsv_row_count_match=%s" % (physical_lines == EXP_ROWS))
emit("tsv_parse_failures=%d" % parse_failures)
emit("body_rows_retained=%d" % len(body))
emit("body_duplicate_addresses=%d" % sum(1 for v in body_addr_counts.values() if v > 1))

# One bounded PE parse: headers plus the import directory only.
pe = pefile.PE(PE_PATH, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
image_base = int(pe.OPTIONAL_HEADER.ImageBase)
emit("pe_image_base=0x%x" % image_base)
emit("pe_expected_image_base=0x%x" % EXP_IMAGE_BASE)
emit("pe_image_base_match=%s" % (image_base == EXP_IMAGE_BASE))
emit("section_table:")
for idx, sec in enumerate(pe.sections):
    name = sec.Name.rstrip(b"\x00").decode("ascii", "replace")
    emit("  [%d] name=%s va=0x%x vend=0x%x raw_ptr=0x%x raw_size=0x%x"
         % (idx, name, image_base + sec.VirtualAddress,
            image_base + sec.VirtualAddress + max(sec.Misc_VirtualSize, sec.SizeOfRawData),
            sec.PointerToRawData, sec.SizeOfRawData))

pe_blob = pe.__data__


def map_rva(rva, size):
    if size < 0:
        return (None, None, None)
    if rva + size <= pe.OPTIONAL_HEADER.SizeOfHeaders:
        return ("headers", rva, pe_blob[rva:rva + size])
    for sec in pe.sections:
        name = sec.Name.rstrip(b"\x00").decode("ascii", "replace")
        sva = sec.VirtualAddress
        span = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
        if sva <= rva and rva + size <= sva + span:
            delta = rva - sva
            if delta + size <= sec.SizeOfRawData:
                off = sec.PointerToRawData + delta
                return (name, off, pe_blob[off:off + size])
            return (name, None, None)
    return (None, None, None)


def map_va(va, size):
    return map_rva(va - image_base, size)


# Import table mapping: IAT slot VA -> (dll, imported function).
iat_map = {}
import_desc_count = 0
import_slot_count = 0
for desc in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
    import_desc_count += 1
    dll = desc.dll.decode("ascii", "replace") if desc.dll else ""
    first_thunk = int(desc.struct.FirstThunk)
    for idx, imp in enumerate(desc.imports):
        fname = imp.name.decode("ascii", "replace") if imp.name else ("ordinal:%d" % imp.ordinal)
        slot_va = image_base + first_thunk + idx * 4
        iat_map[slot_va] = (dll, fname)
        import_slot_count += 1
        address = getattr(imp, "address", None)
        if address is not None:
            address = int(address)
            for candidate in (address, image_base + address if address < image_base else address):
                iat_map.setdefault(candidate, (dll, fname))
emit("import_descriptors=%d" % import_desc_count)
emit("import_slots=%d" % import_slot_count)
emit("iat_map_entries=%d" % len(iat_map))

# Detail decoding is restricted to the bounded body rows, never whole text.
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
decoded = {}
decode_failures = []
for addr in sorted(body):
    raw_bytes, mnemonic, operands, line_no = body[addr]
    insns = list(md.disasm(raw_bytes, addr))
    if len(insns) != 1:
        decode_failures.append(addr)
        continue
    decoded[addr] = insns[0]
emit("bounded_detail_decode_count=%d" % len(decoded))
emit("bounded_detail_decode_failures=%s" % decode_failures)

emit("body_rows:")
for addr in sorted(body):
    raw_bytes, mnemonic, operands, line_no = body[addr]
    tags = []
    if addr == BODY_LO:
        tags.append("BODY_START")
    if addr == JA_ADDR:
        tags.append("JA")
    if addr == FALL_ADDR:
        tags.append("FALLTHROUGH_TARGET")
    if addr == BRANCH_ADDR:
        tags.append("BRANCH_TARGET")
    if addr == HEAP_ALLOC_ADDR:
        tags.append("EXPECTED_HEAP_ALLOC_SITE")
    if addr == RET_ADDR:
        tags.append("RET")
    insn = decoded.get(addr)
    decoded_text = fmt_insn(insn) if insn else "decode_failed"
    emit("  addr=0x%x bytes=%s mnemonic=%s operands=%s line=%d tags=%s decode=%s"
         % (addr, hx(raw_bytes), mnemonic, operands, line_no,
            (",".join(tags) if tags else "-"), decoded_text))

ja_insn = decoded.get(JA_ADDR)
ja_taken_target = None
if ja_insn and ja_insn.operands and ja_insn.operands[0].type == X86_OP_IMM:
    ja_taken_target = int(ja_insn.operands[0].imm) & 0xFFFFFFFF
addrs = sorted(body)
prior = [a for a in addrs if a < JA_ADDR]
pred_addr = prior[-1] if prior else None

# Instruction immediately before ja, and the flag-setting compare in the body.
emit("instruction_before_ja_addr=%s" % ("none" if pred_addr is None else "0x%x" % pred_addr))
if pred_addr is not None:
    rb, mn, ops, ln = body[pred_addr]
    insn = decoded.get(pred_addr)
    emit("instruction_before_ja_bytes=%s mnemonic=%s operands=%s" % (hx(rb), mn, ops))
    emit("instruction_before_ja_decode=%s" % (fmt_insn(insn) if insn else "decode_failed"))
    if insn:
        emit("instruction_before_ja_id=%d" % insn.id)
        emit("instruction_before_ja_is_cmp=%s" % (insn.id == X86_INS_CMP))
        emit("instruction_before_ja_note=sets no flags; it is a push, not the compare driving ja")

CMP_ADDR = 0x7C9473
if CMP_ADDR in body:
    rb, mn, ops, ln = body[CMP_ADDR]
    insn = decoded.get(CMP_ADDR)
    emit("compare_driving_ja_addr=0x%x bytes=%s mnemonic=%s operands=%s"
         % (CMP_ADDR, hx(rb), mn, ops))
    emit("compare_driving_ja_decode=%s" % (fmt_insn(insn) if insn else "decode_failed"))
    if insn:
        emit("compare_driving_ja_id=%d is_cmp=%s" % (insn.id, insn.id == X86_INS_CMP))

ja_insn = decoded.get(JA_ADDR)
ja_taken_target = None
if ja_insn and ja_insn.operands and ja_insn.operands[0].type == X86_OP_IMM:
    ja_taken_target = int(ja_insn.operands[0].imm) & 0xFFFFFFFF
addrs = sorted(body)
if ja_insn and ja_insn.operands and ja_insn.operands[0].type == X86_OP_IMM:
    ja_taken_target = int(ja_insn.operands[0].imm) & 0xFFFFFFFF
emit("ja_row_count=%d" % ja_row_count)
emit("ja_decode=%s" % (fmt_insn(ja_insn) if ja_insn else "decode_failed"))
emit("ja_decoded_target=0x%s" % ("none" if ja_taken_target is None else "%x" % ja_taken_target))
emit("ja_target_control=%s" % (ja_taken_target == BRANCH_ADDR))
fall_next = [a for a in addrs if a > JA_ADDR]
fall_next_addr = fall_next[0] if fall_next else None
emit("fallthrough_next_addr=%s" % ("none" if fall_next_addr is None else "0x%x" % fall_next_addr))
emit("fallthrough_target_control=%s" % (fall_next_addr == FALL_ADDR))
if FALL_ADDR in decoded:
    emit("fallthrough_target_decode=%s" % fmt_insn(decoded[FALL_ADDR]))
if BRANCH_ADDR in decoded:
    emit("branch_target_decode=%s" % fmt_insn(decoded[BRANCH_ADDR]))
if RET_ADDR in decoded:
    emit("ret_decode=%s" % fmt_insn(decoded[RET_ADDR]))

# Static dword at the absolute address named in the card.
sec_name, file_off, static_raw = map_va(STATIC_ADDR, 4)
emit("static_dword_section=%s" % sec_name)
emit("static_dword_file_offset=%s" % ("none" if file_off is None else "0x%x" % file_off))
emit("static_dword_raw_bytes=%s" % hx(static_raw))
if static_raw is not None and len(static_raw) == 4:
    emit("static_dword_little_endian=0x%08x" % u32le(static_raw))
    emit("static_dword_big_endian=0x%08x" % int.from_bytes(static_raw, "big"))
    emit("static_byte_low=0x%02x" % static_raw[0])
else:
    emit("static_dword_read=failed")


# Operand static evaluators and call-edge classification.
def value_of_operand(insn, op, fallback_size):
    if op.type == X86_OP_IMM:
        return (int(op.imm) & 0xFFFFFFFF, True, "immediate")
    if op.type == X86_OP_MEM:
        m = op.mem
        if m.base == 0 and m.index == 0:
            size = op.size if op.size in (1, 2, 4, 8) else fallback_size
            sec, off, raw = map_va(m.disp & 0xFFFFFFFF, size)
            if raw is not None and len(raw) == size:
                return (int.from_bytes(raw, "little"), True,
                        "absolute memory 0x%x size=%d section=%s offset=%s"
                        % (m.disp & 0xFFFFFFFF, size, sec,
                           ("none" if off is None else "0x%x" % off)))
            return (None, False, "absolute memory 0x%x unreadable" % (m.disp & 0xFFFFFFFF))
        return (None, False, "memory with runtime base or index")
    if op.type == X86_OP_REG:
        return (None, False, "register %s" % insn.reg_name(op.reg))
    return (None, False, "unhandled operand type %d" % op.type)


def classify_calls(lo, hi, label):
    emit("path_edges_%s:" % label)
    result = []
    for addr in sorted(body):
        if not (lo <= addr <= hi):
            continue
        raw_bytes, mnemonic, operands, line_no = body[addr]
        insn = decoded.get(addr)
        if insn is None or insn.id != X86_INS_CALL:
            continue
        edge = {"addr": addr, "bytes": raw_bytes, "kind": "other", "target": None,
                "dll": "", "func": ""}
        if len(raw_bytes) >= 5 and raw_bytes[0] == 0xE8:
            target = (addr + 5 + i32le(raw_bytes[1:5])) & 0xFFFFFFFF
            edge["kind"] = "E8"
            edge["target"] = target
            emit("  addr=0x%x kind=E8 bytes=%s target=0x%x target_7cfb13=%s"
                 % (addr, hx(raw_bytes), target, target == CFB13_ADDR))
        elif len(raw_bytes) >= 6 and raw_bytes[:2] == b"\xff\x15":
            slot = u32le(raw_bytes[2:6])
            dll, func = iat_map.get(slot, ("", ""))
            edge["kind"] = "IAT"
            edge["target"] = slot
            edge["dll"] = dll
            edge["func"] = func
            emit("  addr=0x%x kind=IAT bytes=%s iat_slot=0x%x dll=%s func=%s heapalloc=%s"
                 % (addr, hx(raw_bytes), slot, (dll or "unresolved"),
                    (func or "unresolved"), ("HeapAlloc" in func))
                 )
        else:
            emit("  addr=0x%x kind=other bytes=%s decode=%s"
                 % (addr, hx(raw_bytes), fmt_insn(insn)))
        result.append(edge)
    if not result:
        emit("  none")
    return result


fall_calls = classify_calls(FALL_ADDR, BRANCH_ADDR - 1, "fallthrough")
branch_calls = classify_calls(BRANCH_ADDR, BODY_HI, "branch")

# Flag semantics from the decoded compare operands only.
cmp_static_ok = False
cmp_left = None
cmp_right = None
cmp_width = None
cmp_note = "flag-setting compare absent"
if CMP_ADDR in decoded:
    cmp_insn = decoded[CMP_ADDR]
    if cmp_insn.id != X86_INS_CMP:
        cmp_note = "predecessor is not cmp"
    elif len(cmp_insn.operands) < 2:
        cmp_note = "cmp has fewer than two operands"
    else:
        left, right = cmp_insn.operands[0], cmp_insn.operands[1]
        width = left.size if left.size in (1, 2, 4, 8) else right.size
        cmp_width = width
        lv, lok, ldesc = value_of_operand(cmp_insn, left, width)
        rv, rok, rdesc = value_of_operand(cmp_insn, right, width)
        cmp_left = lv
        cmp_right = rv
        cmp_static_ok = bool(lok and rok)
        cmp_note = "left=%s right=%s" % (ldesc, rdesc)
        emit("cmp_operand_left=%s" % op_detail(cmp_insn, left))
        emit("cmp_operand_right=%s" % op_detail(cmp_insn, right))
        emit("cmp_operand_left_static=%s value=%s" % (lok, ("none" if lv is None else "0x%x" % lv)))
        emit("cmp_operand_right_static=%s value=%s" % (rok, ("none" if rv is None else "0x%x" % rv)))
        emit("cmp_width_bytes=%d" % width)
        emit("cmp_note=%s" % cmp_note)

ja_taken = None
if cmp_static_ok:
    mask = (1 << (cmp_width * 8)) - 1
    l = cmp_left & mask
    r = cmp_right & mask
    cf = 1 if l < r else 0
    zf = 1 if l == r else 0
    ja_taken = bool(cf == 0 and zf == 0)
    emit("flag_arithmetic=cmp 0x%x - 0x%x width=%d" % (l, r, cmp_width))
    emit("CF=%d ZF=%d" % (cf, zf))
    emit("ja_condition=CF=0 and ZF=0")
    emit("ja_taken_static=%s" % ja_taken)
else:
    emit("flag_arithmetic=not fixed from static bytes")
    emit("CF=unknown ZF=unknown")
    emit("ja_condition=CF=0 and ZF=0")
    emit("ja_taken_static=unknown")

fall_has_7cfb13 = any(e["kind"] == "E8" and e["target"] == CFB13_ADDR for e in fall_calls)
branch_has_heapalloc = any(e["kind"] == "IAT" and "HeapAlloc" in e["func"] for e in branch_calls)
fall_has_heapalloc = any(e["kind"] == "IAT" and "HeapAlloc" in e["func"] for e in fall_calls)
emit("fallthrough_has_call_to_0x7cfb13=%s" % fall_has_7cfb13)
emit("branch_has_HeapAlloc_IAT_call=%s" % branch_has_heapalloc)
emit("fallthrough_has_HeapAlloc_IAT_call=%s" % fall_has_heapalloc)

# Byte anchors: compare, ja, direct E8 calls, and the HeapAlloc IAT call.
anchors = []
# The compare that precedes ja is the absolute-memory cmp at 0x7c9473;
# 0x7c9479 is only a push of edi, not the flag-setting compare.
CMP_ADDR = 0x7C9473
if CMP_ADDR in body:
    anchors.append(("cmp", CMP_ADDR, body[CMP_ADDR][0]))
if JA_ADDR in body:
    anchors.append(("ja", JA_ADDR, body[JA_ADDR][0]))
for edge in fall_calls + branch_calls:
    if edge["kind"] == "E8":
        anchors.append(("E8", edge["addr"], edge["bytes"]))
for edge in branch_calls + fall_calls:
    if edge["kind"] == "IAT" and "HeapAlloc" in edge["func"]:
        anchors.append(("HeapAlloc_IAT", edge["addr"], edge["bytes"]))
        break

emit("byte_anchors:")
real_anchor_ok = []
fake_anchor_matches = []
for label, addr, tsv_bytes in anchors:
    sec, off, pe_bytes = map_va(addr, len(tsv_bytes))
    equal = (pe_bytes == tsv_bytes) and len(tsv_bytes) > 0
    real_anchor_ok.append(equal)
    fake_addr = addr + 1
    fsec, foff, fake_bytes = map_va(fake_addr, len(tsv_bytes))
    fake_equal = (fake_bytes == tsv_bytes) and len(tsv_bytes) > 0
    if fake_equal:
        fake_anchor_matches.append(addr)
    emit("  anchor=%s addr=0x%x bytes=%s section=%s offset=%s pe_bytes=%s pe_equals_tsv=%s"
         % (label, addr, hx(tsv_bytes), sec,
            ("none" if off is None else "0x%x" % off), hx(pe_bytes), equal))
    emit("  negative addr=0x%x bytes=%s pe_bytes=%s fake_equals_anchor=%s"
         % (fake_addr, hx(tsv_bytes), hx(fake_bytes), fake_equal))

e8_anchor_count = sum(1 for a in anchors if a[0] == "E8")
emit("anchor_e8_count=%d" % e8_anchor_count)
emit("anchor_expected_e8_count=3")
emit("anchor_e8_count_control=%s" % (e8_anchor_count == 3))
emit("anchor_iat_count=%d" % sum(1 for a in anchors if a[0] == "HeapAlloc_IAT"))
emit("real_anchor_count=%d" % len(anchors))
emit("real_anchor_all_equal=%s" % all(real_anchor_ok))
emit("fake_anchor_exact_match_count=%d" % len(fake_anchor_matches))
emit("fake_anchor_all_zero=%s" % (len(fake_anchor_matches) == 0))

emit("positive_controls:")
emit("  P1_tsv_hash=%s" % (tsv_sha == EXP_TSV_SHA))
emit("  P2_pe_hash=%s" % (pe_sha == EXP_PE_SHA))
emit("  P3_row_count=%s" % (physical_lines == EXP_ROWS))
emit("  P4_parse_failures_zero=%s" % (parse_failures == 0))
emit("  P5_ja_row_exactly_once=%s" % (ja_row_count == 1))
emit("  P6_ja_target_0x7c949d=%s" % (ja_taken_target == BRANCH_ADDR))
emit("  P7_fallthrough_next_0x7c947c=%s" % (fall_next_addr == FALL_ADDR))
emit("  P8_real_anchors_pe_equals_tsv=%s" % all(real_anchor_ok))
emit("  P9_e8_anchor_count_three=%s" % (e8_anchor_count == 3))
emit("  P10_bounded_decode_no_failures=%s" % (len(decode_failures) == 0))
emit("  P11_image_base_0x400000=%s" % (image_base == EXP_IMAGE_BASE))
emit("negative_controls:")
emit("  N1_fake_anchor_zero_matches=%s" % (len(fake_anchor_matches) == 0))
emit("  N2_body_duplicate_addresses_zero=%s" % (sum(1 for v in body_addr_counts.values() if v > 1) == 0))

if not cmp_static_ok:
    verdict = "H3"
    verdict_reason = "one cmp operand depends on runtime register or state; ja flags cannot be fixed from static bytes"
elif ja_taken and branch_has_heapalloc and fall_has_7cfb13:
    verdict = "H1"
    verdict_reason = "static cmp fixes CF=ZF=0, ja takes branch path, skips 0x7cfb13 and reaches HeapAlloc"
elif (not ja_taken) and fall_has_7cfb13 and branch_has_heapalloc:
    verdict = "H2"
    verdict_reason = "static cmp fixes ja not taken, fallthrough reaches 0x7cfb13; decoded HeapAlloc edge remains on branch path"
else:
    verdict = "H3"
    verdict_reason = "static operands resolved but the resulting flags and decoded edges do not match H1 or H2"

emit("verdict=" + verdict)
emit("verdict_reason=" + verdict_reason)
emit("verdict_source=emitted_static_output_only")

with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write("\n".join(out_lines) + "\n")
pe.close()
print("wrote " + OUT)
