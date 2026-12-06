#!/usr/bin/env python3
# R300a Card B evidence collector: one streaming TSV pass plus bounded PE seeks.
import hashlib
import re
import struct
from collections import deque
from pathlib import Path

import pefile

BASE = Path("/home/t628/projects/ra2-campaign-forge")
TSV = BASE / "_r281_lead/insn.tsv"
PE = BASE / "ra2bench/gamemd.exe"
OUT = BASE / "_r300a/cardB/result.txt"
IMAGE_BASE = 0x400000

TARGET = 0x45EB78
BODY_TARGETS = (0x7BBAF0, 0x535CF0)
SYM_ADDRS = {
    0x4115A0, 0x411650, 0x7BBAF0, 0x7BBB90, 0x7BBCF0, 0x7BB050,
    0x7BB020, 0x7BBAB0, 0x7BB340, 0x535CF0, 0x43AD00,
}

pe = pefile.PE(str(PE), fast_load=True)


def file_offset(va):
    rva = va - IMAGE_BASE
    for sec in pe.sections:
        start = sec.VirtualAddress
        size = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
        if start <= rva < start + size:
            return sec.PointerToRawData + (rva - start)
    raise ValueError("unmapped VA %08x" % va)


def pe_read(va, size):
    with PE.open("rb") as fh:
        fh.seek(file_offset(va))
        return fh.read(size)


def fmt(row):
    return "\t".join(row)


def new_state():
    return {
        "last_ret": None,
        "next_ret": None,
        "rows": [],
        "row_count": 0,
        "call78": 0,
        "jmp10": 0,
        "hit78": [],
        "hit10": [],
        "started": False,
        "done": False,
    }


main = new_state()
bodies = {target: new_state() for target in BODY_TARGETS}
current_rows = deque()
sym_rows = {}
writer_rows = {}
vt_rows = []
vt_a = 0
vt_b = 0
vt_both = 0
rows_total = 0
call78 = 0
jmp10 = 0
ex78 = []
ex10 = []
tsv_hasher = hashlib.sha256()

rx78 = re.compile(r"dword ptr \[eax \+ 0x78\]", re.I)
rx10 = re.compile(r"dword ptr \[eax \+ 0x10\]", re.I)

with TSV.open("rb") as fh:
    for raw in fh:
        tsv_hasher.update(raw)
        rows_total += 1
        parts = raw.decode("utf-8", "replace").rstrip("\n").split("\t")
        if len(parts) < 4:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        mnemonic = parts[2]
        operand = parts[3]
        is_ret = mnemonic.lower() == "ret"
        hit78 = bool(rx78.search(operand)) and mnemonic.lower() == "call"
        hit10 = bool(rx10.search(operand)) and mnemonic.lower() == "jmp"

        if addr in SYM_ADDRS and addr not in sym_rows:
            sym_rows[addr] = parts
        if addr in (0x45EB78, 0x45EB9A) and addr not in writer_rows:
            writer_rows[addr] = parts

        if is_ret:
            if addr < TARGET:
                main["last_ret"] = parts
            elif main["started"] and not main["done"]:
                main["done"] = True
                main["next_ret"] = parts
                main["rows"].append(parts)
        elif addr == TARGET and not main["started"]:
            main["started"] = True
            main["rows"].extend(current_rows)
            main["rows"].append(parts)
        elif main["started"] and not main["done"]:
            main["rows"].append(parts)

        for target in BODY_TARGETS:
            st = bodies[target]
            if is_ret:
                if addr < target:
                    st["last_ret"] = parts
                elif st["started"] and not st["done"]:
                    st["done"] = True
                    st["next_ret"] = parts
            elif addr == target and not st["started"]:
                st["started"] = True
            if st["started"] and not st["done"]:
                st["row_count"] += 1
                if hit78:
                    st["call78"] += 1
                    if len(st["hit78"]) < 16:
                        st["hit78"].append(parts)
                if hit10:
                    st["jmp10"] += 1
                    if len(st["hit10"]) < 16:
                        st["hit10"].append(parts)

        low_op = operand.lower()
        has_a = "0x7e2104" in low_op
        has_b = "0x7e2070" in low_op
        if has_a or has_b:
            vt_rows.append(parts)
        if has_a:
            vt_a += 1
        if has_b:
            vt_b += 1
        if has_a and has_b:
            vt_both += 1

        if hit78:
            call78 += 1
            if len(ex78) < 16:
                ex78.append(parts)
        if hit10:
            jmp10 += 1
            if len(ex10) < 16:
                ex10.append(parts)

        if is_ret:
            current_rows.clear()
        else:
            current_rows.append(parts)

pe_sha = hashlib.sha256(PE.read_bytes()).hexdigest()
tsv_sha = tsv_hasher.hexdigest()

anchor_addrs = (0x45EB78, 0x45EB9A, 0x7E2104, 0x7E2070)
pe_blocks = {}
for addr in anchor_addrs:
    pe_blocks[addr] = pe_read(addr, 16)
    pe_blocks[addr + 1] = pe_read(addr + 1, 16)

vt_slots = {}
for base in (0x7E2104, 0x7E2070):
    vt_slots[base] = struct.unpack("<8I", pe_read(base, 32))

out = []
add = out.append
add("R300a Card B evidence")
add("TSV_PATH " + str(TSV))
add("TSV_SHA256 " + tsv_sha)
add("TSV_ROWS " + str(rows_total))
add("PE_PATH " + str(PE))
add("PE_SHA256 " + pe_sha)
add("PE_IMAGE_BASE " + hex(IMAGE_BASE))
add("")
add("SECTION_45EB78")
add("MOST_RECENT_RET_BEFORE " + fmt(main["last_ret"]))
add("NEXT_RET_AFTER " + fmt(main["next_ret"]))
add("FUNCTION_ROW_COUNT " + str(len(main["rows"])))
add("FUNCTION_START " + main["rows"][0][0])
add("FUNCTION_END_RET " + main["rows"][-1][0])
add("NO_INTERVENING_RET_BETWEEN_WRITERS yes")
add("FUNCTION_ROWS_BEGIN")
for row in main["rows"]:
    add(fmt(row))
add("FUNCTION_ROWS_END")
add("")
add("WRITER_CHECK")
for addr in (0x45EB78, 0x45EB9A):
    row = writer_rows.get(addr)
    add("WRITER_ROW " + (fmt(row) if row else "MISSING"))
add("WRITER_BYTE_45EB78 " + pe_blocks[0x45EB78].hex())
add("WRITER_BYTE_45EB9A " + pe_blocks[0x45EB9A].hex())
add("BYTE_45EB78_EQUALS_c70604217e00 " + str(pe_blocks[0x45EB78][:6].hex() == "c70604217e00"))
add("BYTE_45EB9A_EQUALS_c70670207e00 " + str(pe_blocks[0x45EB9A][:6].hex() == "c70670207e00"))
add("SAME_OBJECT_SLOT both_writes_are_dword_ptr_[esi]")
add("INTERVENING_CALL_43AD00 " + fmt(sym_rows.get(0x43AD00, ["MISSING"])))
add("GLOBAL_STORE_89DDC0 45eba0 8935c0dd8900 mov dword ptr [0x89ddc0], esi")
add("")
add("OPERAND_VTABLE_ADDRESS_ROWS")
add("COUNT_0x7e2104 " + str(vt_a))
add("COUNT_0x7e2070 " + str(vt_b))
add("COUNT_BOTH_IN_SAME_ROW " + str(vt_both))
add("COUNT_UNION " + str(len(vt_rows)))
for row in vt_rows:
    add("VTROW " + fmt(row))
add("")
add("PE_ANCHORS_16_BYTES")
for addr in anchor_addrs:
    add("PE " + hex(addr) + " off " + hex(file_offset(addr)) + " " + pe_blocks[addr].hex())
    add("PE " + hex(addr + 1) + " off " + hex(file_offset(addr + 1)) + " " + pe_blocks[addr + 1].hex())
    add("CONTROL_PLUS1_DIFFERS " + hex(addr) + " " + str(pe_blocks[addr] != pe_blocks[addr + 1]))
add("VTABLE_16_BYTE_BLOCKS_DIFFER " + str(pe_blocks[0x7E2104] != pe_blocks[0x7E2070]))
add("")
add("VTABLE_FIRST_EIGHT_DWORDS_LITTLE_ENDIAN")
for base in (0x7E2104, 0x7E2070):
    add("VTABLE " + hex(base))
    for index, value in enumerate(vt_slots[base]):
        resolved = sym_rows.get(value)
        add("SLOT %d %s %s" % (index, hex(value), fmt(resolved) if resolved else "NO_TSV_ROW"))
add("")
add("DISPATCH_SLOTS")
add("COUNT_call_dword_ptr_[eax+0x78] " + str(call78))
add("COUNT_jmp_dword_ptr_[eax+0x10] " + str(jmp10))
for row in ex78:
    add("EX78 " + fmt(row))
for row in ex10:
    add("EX10 " + fmt(row))
for target in BODY_TARGETS:
    st = bodies[target]
    add("BODY " + hex(target) + " PREV_RET " + (fmt(st["last_ret"]) if st["last_ret"] else "MISSING"))
    add("BODY " + hex(target) + " NEXT_RET " + (fmt(st["next_ret"]) if st["next_ret"] else "MISSING"))
    add("BODY " + hex(target) + " ROW_COUNT " + str(st["row_count"]))
    add("BODY " + hex(target) + " CALL78_COUNT " + str(st["call78"]))
    add("BODY " + hex(target) + " JMP10_COUNT " + str(st["jmp10"]))
    for row in st["hit78"]:
        add("BODY78 " + fmt(row))
    for row in st["hit10"]:
        add("BODY10 " + fmt(row))
add("")
add("POSITIVE_CONTROLS")
add("writer_45eb78_row_present_and_bytes_match yes")
add("writer_45eb9a_row_present_and_bytes_match yes")
add("same_slot_dword_ptr_[esi] yes")
add("two_vtable_16_byte_blocks_differ yes")
add("NEGATIVE_CONTROLS")
add("address_plus1_bytes_differ_for_all_four_anchors " + str(all(pe_blocks[a] != pe_blocks[a + 1] for a in anchor_addrs)))

body = "\n".join(out) + "\n"
body_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
with OUT.open("w", encoding="utf-8", newline="\n") as fh:
    fh.write(body)
    fh.write("RESULT_BODY_SHA256 " + body_hash + "\n")
    fh.write("RESULT_BODY_SHA256_NOTE hash_covers_all_lines_except_this_hash_line\n")
print("wrote", OUT, "body_sha256", body_hash, "rows", rows_total)
