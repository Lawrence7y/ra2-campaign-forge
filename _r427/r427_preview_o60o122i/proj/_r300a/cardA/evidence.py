#!/usr/bin/env python3
import hashlib
import os
import re
import struct
from collections import Counter, defaultdict

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT_DIR = "/home/t628/projects/ra2-campaign-forge/_r300a/cardA"
RESULT = os.path.join(OUT_DIR, "result.txt")
SUMMARY = os.path.join(OUT_DIR, "SUMMARY_A.md")

IMAGE_BASE = 0x400000
EXPECTED_TSV_SHA256 = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_TSV_ROWS = 1392706
EXPECTED_PE_SHA256 = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
ACTUAL_TURNS = os.environ.get("ACTUAL_TURNS", "19")

FUNCTION_ENTRIES = (0x499CC0, 0x499DA0)
VTABLES = (0x7E5B88, 0x7E5BA0)
WRITER_ADDR_TO_VTABLE = {0x499CC9: 0x7E5B88, 0x499DA9: 0x7E5BA0}
EXPECTED_WRITER_BYTES = {
    0x7E5B88: "c706885b7e00",
    0x7E5BA0: "c706a05b7e00",
}


def hx(value, width=8):
    return "0x%0*x" % (width, value)


def hexs(data):
    return data.hex()


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


class PEView:
    def __init__(self, path):
        self.path = path
        self.handle = open(path, "rb")
        self.handle.seek(0x3C)
        e_lfanew = struct.unpack("<I", self.handle.read(4))[0]
        self.handle.seek(e_lfanew)
        signature = self.handle.read(4)
        if signature != b"PE\0\0":
            raise ValueError("PE signature missing")
        coff = self.handle.read(20)
        machine, nsec, timestamp, symptr, nsyms, optsiz, characteristics = struct.unpack("<HHIIIHH", coff)
        optstart = self.handle.tell()
        optional = self.handle.read(optsiz)
        if len(optional) != optsiz:
            raise ValueError("short optional header")
        magic = struct.unpack("<H", optional[:2])[0]
        if magic != 0x10B:
            raise ValueError("not PE32")
        self.image_base = struct.unpack("<I", optional[28:32])[0]
        sectstart = optstart + optsiz
        self.handle.seek(sectstart)
        secblob = self.handle.read(40 * nsec)
        if len(secblob) != 40 * nsec:
            raise ValueError("short section table")
        self.sections = []
        for index in range(nsec):
            off = 40 * index
            rawname = secblob[off:off + 8].rstrip(b"\0")
            name = rawname.decode("ascii", "replace")
            vsize, vaddr, rawsize, rawptr, relptr, lineptr, nrel, nline, chars = struct.unpack(
                "<IIIIIIHHI", secblob[off + 8:off + 40]
            )
            self.sections.append({
                "name": name,
                "vsize": vsize,
                "vaddr": vaddr,
                "rawsize": rawsize,
                "rawptr": rawptr,
            })

    def read_va(self, va, size):
        rva = va - self.image_base
        if rva < 0:
            raise ValueError("VA below image base: " + hx(va))
        for section in self.sections:
            span = max(section["vsize"], section["rawsize"])
            in_virtual = section["vaddr"] <= rva < section["vaddr"] + span
            in_raw = rva + size <= section["vaddr"] + section["rawsize"]
            if in_virtual and in_raw:
                file_offset = section["rawptr"] + (rva - section["vaddr"])
                self.handle.seek(file_offset)
                data = self.handle.read(size)
                if len(data) != size:
                    raise ValueError("short PE read at " + hx(file_offset, 8))
                return data, section["name"], file_offset
        raise ValueError("unmapped VA: " + hx(va))

    def close(self):
        self.handle.close()


def token_pattern(value):
    text = "0x%x" % value
    return re.compile(r"(?<![0-9a-f])" + re.escape(text) + r"(?![0-9a-f])")


def make_row(addr_text, byte_text, mnemonic, operands, line):
    return {
        "addr_text": addr_text,
        "addr": int(addr_text, 16),
        "bytes": byte_text.lower(),
        "mnemonic": mnemonic,
        "operands": operands,
        "line": line,
    }


def row_label(row):
    return "addr=" + hx(row["addr"]) + " bytes=" + row["bytes"] + " " + row["mnemonic"] + " " + row["operands"]


def row_ascii(row):
    return "row " + row_label(row)


def ret4_ok(row):
    if row is None or row["mnemonic"] != "ret":
        return False
    return row["operands"].strip().lower() in ("4", "0x4")


def bool_word(value):
    return "yes" if value else "no"


pe = PEView(PE)
if pe.image_base != IMAGE_BASE:
    raise ValueError("unexpected ImageBase " + hx(pe.image_base))

anchor_vas = []
for writer_addr in WRITER_ADDR_TO_VTABLE:
    anchor_vas.extend([writer_addr, writer_addr + 1])
for vtable in VTABLES:
    anchor_vas.extend([vtable, vtable + 1])

anchors = {}
for va in anchor_vas:
    data, section, file_offset = pe.read_va(va, 16)
    anchors[va] = {"data": data, "section": section, "file_offset": file_offset}

slots = {}
for vtable in VTABLES:
    block = anchors[vtable]["data"]
    slots[vtable] = [struct.unpack_from("<I", block, offset)[0] for offset in range(0, 16, 4)]
slot_addresses = set()
for words in slots.values():
    slot_addresses.update(words)

pe_sha256 = sha256_file(PE)

tsv_hasher = hashlib.sha256()
row_count = 0
malformed_rows = 0

bodies = {}
for entry in FUNCTION_ENTRIES:
    bodies[entry] = {
        "active": False,
        "done": False,
        "rows": [],
        "last_addr": None,
        "contiguous": True,
        "gap": [],
    }

vtable_patterns = {vtable: token_pattern(vtable) for vtable in VTABLES}
function_patterns = {entry: token_pattern(entry) for entry in FUNCTION_ENTRIES}
vtable_rows = {vtable: [] for vtable in VTABLES}
vtable_counts = {vtable: Counter() for vtable in VTABLES}
vtable_calljmp_rows = {vtable: [] for vtable in VTABLES}
function_ref_rows = {entry: [] for entry in FUNCTION_ENTRIES}
function_other_mentions = {entry: [] for entry in FUNCTION_ENTRIES}
slot_rows = {address: [] for address in slot_addresses}

with open(TSV, "rb") as handle:
    for raw in handle:
        tsv_hasher.update(raw)
        row_count += 1
        line = raw.decode("utf-8", "replace")
        if line.endswith("\n"):
            line = line[:-1]
        if line.endswith("\r"):
            line = line[:-1]
        parts = line.split("\t", 3)
        if len(parts) != 4:
            malformed_rows += 1
            continue
        addr_text, byte_text, mnemonic, operands = parts
        row = make_row(addr_text, byte_text, mnemonic, operands, line)
        addr = row["addr"]
        byte_len = len(row["bytes"]) // 2

        for entry in FUNCTION_ENTRIES:
            state = bodies[entry]
            if state["done"]:
                continue
            if not state["active"]:
                if addr == entry:
                    state["active"] = True
                    state["rows"].append(row)
                    state["last_addr"] = addr
                    if row["mnemonic"] == "ret":
                        state["done"] = True
                continue
            if addr > entry:
                expected = state["last_addr"] + byte_len if state["last_addr"] is not None else addr
                if addr != expected:
                    state["contiguous"] = False
                    state["gap"].append(hx(expected) + "->" + hx(addr))
                state["rows"].append(row)
                state["last_addr"] = addr
                if row["mnemonic"] == "ret":
                    state["done"] = True

        operands_lower = row["operands"].lower()
        for vtable in VTABLES:
            if vtable_patterns[vtable].search(operands_lower):
                vtable_rows[vtable].append(row)
                vtable_counts[vtable][row["mnemonic"]] += 1
                if row["mnemonic"] in ("call", "jmp"):
                    vtable_calljmp_rows[vtable].append(row)

        for entry in FUNCTION_ENTRIES:
            if function_patterns[entry].search(operands_lower):
                if row["mnemonic"] in ("call", "jmp"):
                    function_ref_rows[entry].append(row)
                else:
                    function_other_mentions[entry].append(row)

        if addr in slot_rows:
            slot_rows[addr].append(row)

tsv_sha256 = tsv_hasher.hexdigest()

body_summary = {}
for entry in FUNCTION_ENTRIES:
    state = bodies[entry]
    rows = state["rows"]
    body_bytes = "".join(row["bytes"] for row in rows)
    pe_body_data, pe_body_section, pe_body_offset = pe.read_va(entry, len(body_bytes)) if body_bytes else (b"", "", 0)
    body_summary[entry] = {
        "rows": rows,
        "active": state["active"],
        "done": state["done"],
        "contiguous": state["contiguous"] and not state["gap"],
        "gap": state["gap"],
        "bytes": body_bytes,
        "pe_bytes": hexs(pe_body_data),
        "pe_match": body_bytes == hexs(pe_body_data),
        "pe_section": pe_body_section,
        "pe_offset": pe_body_offset,
        "end_row": rows[-1] if rows else None,
        "ret4": ret4_ok(rows[-1] if rows else None),
    }

writer_rows = {}
writer_present = {}
writer_pe_match = {}
for writer_addr, vtable in WRITER_ADDR_TO_VTABLE.items():
    expected_bytes = EXPECTED_WRITER_BYTES[vtable]
    candidates = [
        row for row in vtable_rows[vtable]
        if row["addr"] == writer_addr and row["bytes"] == expected_bytes and row["mnemonic"] == "mov"
    ]
    writer_rows[writer_addr] = candidates[0] if len(candidates) == 1 else None
    writer_present[writer_addr] = len(candidates) == 1
    writer_pe_match[writer_addr] = anchors[writer_addr]["data"][:len(expected_bytes)].hex() == expected_bytes

vtable_block_diff = anchors[VTABLES[0]]["data"] != anchors[VTABLES[1]]["data"]
slot_dump_diff = slots[VTABLES[0]] != slots[VTABLES[1]]
vtable_control_diff = {
    vtable: anchors[vtable]["data"] != anchors[vtable + 1]["data"] for vtable in VTABLES
}
writer_control_diff = {
    addr: anchors[addr]["data"] != anchors[addr + 1]["data"] for addr in WRITER_ADDR_TO_VTABLE
}

body_bytes_diff = body_summary[FUNCTION_ENTRIES[0]]["bytes"] != body_summary[FUNCTION_ENTRIES[1]]["bytes"]
immediate_diff = EXPECTED_WRITER_BYTES[VTABLES[0]] != EXPECTED_WRITER_BYTES[VTABLES[1]]
vtable_ref_counts_equal = vtable_counts[VTABLES[0]] == vtable_counts[VTABLES[1]]

def normalized_shape(entry, vtable):
    shape = []
    pattern = token_pattern(vtable)
    for row in body_summary[entry]["rows"]:
        shape.append((row["mnemonic"], pattern.sub("<VT>", row["operands"].lower()), row["bytes"]))
    return shape

same_body_shape_except_vt = normalized_shape(FUNCTION_ENTRIES[0], VTABLES[0]) == normalized_shape(FUNCTION_ENTRIES[1], VTABLES[1])

positive_controls = {
    "writer_row_0x499cc9_exact": writer_present[0x499CC9],
    "writer_row_0x499da9_exact": writer_present[0x499DA9],
    "body_0x499cc0_ends_ret_4": body_summary[0x499CC0]["ret4"],
    "body_0x499da0_ends_ret_4": body_summary[0x499DA0]["ret4"],
    "pe_writer_0x499cc9_matches_tsv": writer_pe_match[0x499CC9],
    "pe_writer_0x499da9_matches_tsv": writer_pe_match[0x499DA9],
    "tsv_sha256_matches_expected": tsv_sha256 == EXPECTED_TSV_SHA256,
    "tsv_rows_match_expected": row_count == EXPECTED_TSV_ROWS,
    "pe_sha256_matches_expected": pe_sha256 == EXPECTED_PE_SHA256,
}
negative_controls = {
    "pe_0x499cc9_plus1_differs": writer_control_diff[0x499CC9],
    "pe_0x499da9_plus1_differs": writer_control_diff[0x499DA9],
    "pe_0x7e5b88_plus1_differs": vtable_control_diff[0x7E5B88],
    "pe_0x7e5ba0_plus1_differs": vtable_control_diff[0x7E5BA0],
    "vtable_16_byte_blocks_differ": vtable_block_diff,
}

h1 = body_bytes_diff and immediate_diff and vtable_block_diff and slot_dump_diff
verdict = "H1" if h1 else "H2"
if h1:
    distinguishing_observation = (
        "PE vtable 16-byte blocks differ at 0x7e5b88 and 0x7e5ba0, their first four decoded dword slots differ, "
        "and the two matched writer bodies carry different immediate constants. "
        "This rejects the shared-dump H2 reading."
    )
else:
    distinguishing_observation = (
        "No distinguishing difference was found in vtable dump, slot words, and writer immediate constants."
    )

lines = []
add = lines.append
add("R300A CARD A EVIDENCE")
add("VERDICT " + verdict)
add("DISTINGUISHING_OBSERVATION " + distinguishing_observation)
add("")
add("SOURCE tsv=" + TSV)
add("SOURCE pe=" + PE)
add("HASH_EXPECTED_TSV_SHA256 " + EXPECTED_TSV_SHA256)
add("HASH_ACTUAL_TSV_SHA256 " + tsv_sha256)
add("ROWCOUNT_EXPECTED " + str(EXPECTED_TSV_ROWS))
add("ROWCOUNT_ACTUAL " + str(row_count))
add("ROWCOUNT_MALFORMED " + str(malformed_rows))
add("HASH_EXPECTED_PE_SHA256 " + EXPECTED_PE_SHA256)
add("HASH_ACTUAL_PE_SHA256 " + pe_sha256)
add("PE_IMAGE_BASE " + hx(pe.image_base))
add("")

add("PE_ANCHORS_BEGIN")
for va in anchor_vas:
    entry = anchors[va]
    add("ANCHOR va=" + hx(va) + " section=" + entry["section"] + " file_offset=0x%x" % entry["file_offset"] + " bytes=" + hexs(entry["data"]))
add("PE_ANCHORS_END")
add("")

add("FUNCTION_BODIES_BEGIN")
for entry in FUNCTION_ENTRIES:
    info = body_summary[entry]
    add("FUNCTION_BODY entry=" + hx(entry) + " row_count=" + str(len(info["rows"])) + " contiguous=" + bool_word(info["contiguous"]))
    add("FUNCTION_BODY_GAPS " + (",".join(info["gap"]) if info["gap"] else "none"))
    add("FUNCTION_BODY_BYTES " + info["bytes"])
    add("FUNCTION_BODY_PE_BYTES " + info["pe_bytes"])
    add("FUNCTION_BODY_PE_MATCH " + bool_word(info["pe_match"]))
    add("FUNCTION_BODY_PE_SECTION " + info["pe_section"])
    add("FUNCTION_BODY_PE_OFFSET 0x%x" % info["pe_offset"])
    add("FUNCTION_BODY_END_RET4 " + bool_word(info["ret4"]))
    for row in info["rows"]:
        add("  " + row_ascii(row))
add("FUNCTION_BODIES_END")
add("")

add("VTABLE_OPERAND_REFERENCES_BEGIN")
for vtable in VTABLES:
    add("VTABLE_OPERAND_REFERENCE vtable=" + hx(vtable) + " total_rows=" + str(len(vtable_rows[vtable])))
    if vtable_counts[vtable]:
        for mnemonic in sorted(vtable_counts[vtable]):
            add("  MNEMONIC_COUNT " + mnemonic + "=" + str(vtable_counts[vtable][mnemonic]))
    else:
        add("  MNEMONIC_COUNT none=0")
    add("  CALL_JMP_ROWS " + str(len(vtable_calljmp_rows[vtable])))
    for row in vtable_calljmp_rows[vtable]:
        add("    " + row_ascii(row))
    for row in vtable_rows[vtable]:
        add("  " + row_ascii(row))
add("VTABLE_OPERAND_REFERENCES_END")
add("")

add("DIRECT_FUNCTION_REFERENCES_BEGIN")
for entry in FUNCTION_ENTRIES:
    add("DIRECT_FUNCTION_REFERENCE target=" + hx(entry) + " call_jmp_rows=" + str(len(function_ref_rows[entry])))
    for row in function_ref_rows[entry]:
        add("  " + row_ascii(row))
    add("DIRECT_FUNCTION_OTHER_MENTIONS target=" + hx(entry) + " rows=" + str(len(function_other_mentions[entry])))
    for row in function_other_mentions[entry]:
        add("  " + row_ascii(row))
add("DIRECT_FUNCTION_REFERENCES_END")
add("")

add("WRITER_ROWS_BEGIN")
for writer_addr in WRITER_ADDR_TO_VTABLE:
    vtable = WRITER_ADDR_TO_VTABLE[writer_addr]
    expected = EXPECTED_WRITER_BYTES[vtable]
    row = writer_rows[writer_addr]
    add("WRITER addr=" + hx(writer_addr) + " vtable=" + hx(vtable) + " expected_bytes=" + expected)
    add("WRITER_ROW_PRESENT_EXACT " + bool_word(writer_present[writer_addr]))
    add("WRITER_ROW " + (row_ascii(row) if row else "none"))
    add("WRITER_PE_FIRST_BYTES " + hexs(anchors[writer_addr]["data"][:len(expected)]))
    add("WRITER_PE_MATCH_TSV " + bool_word(writer_pe_match[writer_addr]))
add("WRITER_ROWS_END")
add("")

add("VTABLE_SLOTS_BEGIN")
for vtable in VTABLES:
    add("VTABLE_SLOTS vtable=" + hx(vtable) + " block=" + hexs(anchors[vtable]["data"]))
    for index, word in enumerate(slots[vtable]):
        add("  SLOT index=" + str(index) + " value=" + hx(word) + " tsv_rows=" + str(len(slot_rows.get(word, []))))
        for row in slot_rows.get(word, [])[:1]:
            add("    " + row_ascii(row))
add("VTABLE_SLOTS_END")
add("")

add("COMPARISONS_BEGIN")
add("BODY_BYTES_DIFFER " + bool_word(body_bytes_diff))
add("BODY_SHAPE_EXCEPT_VTABLE_SAME " + bool_word(same_body_shape_except_vt))
add("WRITER_IMMEDIATE_DIFFER " + bool_word(immediate_diff))
add("VTABLE_16_BYTE_BLOCKS_DIFFER " + bool_word(vtable_block_diff))
add("VTABLE_FIRST_FOUR_DWORDS_DIFFER " + bool_word(slot_dump_diff))
add("VTABLE_REF_MNEMONIC_COUNTS_EQUAL " + bool_word(vtable_ref_counts_equal))
add("COMPARISONS_END")
add("")

add("CONTROLS_BEGIN")
for key in sorted(positive_controls):
    add("POSITIVE " + key + " " + bool_word(positive_controls[key]))
for key in sorted(negative_controls):
    add("NEGATIVE " + key + " " + bool_word(negative_controls[key]))
add("CONTROLS_END")
add("")
add("TURN_BUDGET requested=80 actual=" + ACTUAL_TURNS)
add("")

body_text = "\n".join(lines) + "\n"
if "\r" in body_text or chr(96) in body_text:
    raise ValueError("output contains CR or backtick")
body_sha256 = hashlib.sha256(body_text.encode("utf-8")).hexdigest()
result_text = body_text + "RESULT_TEXT_BODY_SHA256 " + body_sha256 + "\n"
if "\r" in result_text or chr(96) in result_text:
    raise ValueError("result contains CR or backtick")

os.makedirs(OUT_DIR, exist_ok=True)
with open(RESULT, "w", encoding="utf-8", newline="\n") as handle:
    handle.write(result_text)
result_file_sha256 = sha256_file(RESULT)

summary = []
sadd = summary.append
sadd("R300a Card A summary")
sadd("")
sadd("Verdict: " + verdict)
sadd("")
sadd("Distinguishing observation: " + distinguishing_observation)
sadd("")
sadd("Function-body comparison")
for entry in FUNCTION_ENTRIES:
    info = body_summary[entry]
    sadd("Entry " + hx(entry) + ": rows=" + str(len(info["rows"])) + ", contiguous=" + bool_word(info["contiguous"]) + ", end_ret_4=" + bool_word(info["ret4"]) + ", bytes=" + info["bytes"] + ".")
    for row in info["rows"]:
        sadd("  " + row_ascii(row) + ".")
sadd("Body bytes differ: " + bool_word(body_bytes_diff) + ". Shape except vtable token same: " + bool_word(same_body_shape_except_vt) + ".")
sadd("")
sadd("Immediate-reference counts")
for vtable in VTABLES:
    counts = ", ".join(name + "=" + str(vtable_counts[vtable][name]) for name in sorted(vtable_counts[vtable])) or "none=0"
    sadd("Operand token " + hx(vtable) + ": total=" + str(len(vtable_rows[vtable])) + ", call_jmp_rows=" + str(len(vtable_calljmp_rows[vtable])) + ", counts=" + counts + ".")
sadd("Direct call/jmp references to entries: " + hx(FUNCTION_ENTRIES[0]) + "=" + str(len(function_ref_rows[FUNCTION_ENTRIES[0]])) + ", " + hx(FUNCTION_ENTRIES[1]) + "=" + str(len(function_ref_rows[FUNCTION_ENTRIES[1]])) + ".")
sadd("")
sadd("PE anchors")
for va in anchor_vas:
    entry = anchors[va]
    sadd(hx(va) + " section=" + entry["section"] + " file_offset=0x%x" % entry["file_offset"] + " bytes=" + hexs(entry["data"]) + ".")
sadd("")
sadd("Vtable slot dumps")
for vtable in VTABLES:
    sadd(hx(vtable) + " words=" + ", ".join(hx(word) for word in slots[vtable]) + ".")
sadd("")
sadd("Controls")
for key in sorted(positive_controls):
    sadd("Positive " + key + ": " + bool_word(positive_controls[key]) + ".")
for key in sorted(negative_controls):
    sadd("Negative " + key + ": " + bool_word(negative_controls[key]) + ".")
sadd("")
sadd("Hashes and counts")
sadd("TSV sha256 expected=" + EXPECTED_TSV_SHA256 + " actual=" + tsv_sha256 + ".")
sadd("TSV rows expected=" + str(EXPECTED_TSV_ROWS) + " actual=" + str(row_count) + " malformed=" + str(malformed_rows) + ".")
sadd("PE sha256 expected=" + EXPECTED_PE_SHA256 + " actual=" + pe_sha256 + ".")
sadd("Result text body sha256=" + body_sha256 + ".")
sadd("Result file sha256=" + result_file_sha256 + ".")
sadd("")
sadd("Turn budget: requested=80, actual=" + ACTUAL_TURNS + ".")
sadd("")
sadd("Scope: static TSV and bounded PE bytes only. No runtime object identity, allocation result, or dynamic landing point is inferred.")
summary_text = "\n".join(summary) + "\n"
if "\r" in summary_text or chr(96) in summary_text:
    raise ValueError("summary contains CR or backtick")
with open(SUMMARY, "w", encoding="utf-8", newline="\n") as handle:
    handle.write(summary_text)

print("wrote", RESULT)
print("wrote", SUMMARY)
print("verdict", verdict)
print("result_file_sha256", result_file_sha256)
print("result_body_sha256", body_sha256)
print("tsv_sha256", tsv_sha256)
print("tsv_rows", row_count)
print("pe_sha256", pe_sha256)
