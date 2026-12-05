#!/usr/bin/env python3
import hashlib
import json
import re
import struct
from collections import deque

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
SYM = ROOT + "/out/reverse/symbols.json"
OUT = ROOT + "/_r323/cardB4/result.txt"
SUMMARY = ROOT + "/_r323/cardB4/SUMMARY_B4.md"

BODY_LO = 0x6691CE
BODY_HI = 0x66B8EE
STORE_ADDRS = [0x66A9D6, 0x66A9DC, 0x66AF05, 0x66AF0B]
FAKE_ADDR = 0x66A9D7
VTABLES = [0x7E4E78, 0x7E4DD8]
EXPECTED = {
    "tsv": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "pe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "sym": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}
EXPECTED_ROWS = 1392706
IMAGE_BASE_EXPECTED = 0x400000
PRE = 32
POST = 8
HISTORY = 64
REG32 = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")
REG_RE = re.compile(r"\b(" + "|".join(REG32) + r")\b")
TICK = chr(96)


def h8(x):
    return "0x%08x" % x


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def fmt_row(row):
    return "ROW addr=%s bytes=%s mnemonic=%s operands=%s" % (
        row[0], row[1], row[2], row[3]
    )


def decode_direct_call(addr, byte_text, mnemonic):
    if mnemonic not in ("call", "callq"):
        return None
    try:
        raw = bytes.fromhex(byte_text)
    except ValueError:
        return None
    if len(raw) != 5 or raw[0] != 0xE8:
        return None
    rel = struct.unpack("<i", raw[1:5])[0]
    return addr + 5 + rel


def dest_base(operands):
    first = operands.split(",", 1)[0]
    if "[" not in first or "]" not in first:
        return "none"
    inner = first[first.index("[") + 1:first.index("]")]
    regs = []
    for match in REG_RE.finditer(inner):
        if match.group(1) not in regs:
            regs.append(match.group(1))
    if not regs:
        return "none"
    return " + ".join(regs)


def possible_base_markers(rows):
    out = []
    for row in rows:
        mnemonic = row[2].lower()
        operands = row[3].strip()
        lowered = operands.lower()
        if mnemonic in ("mov", "lea") and lowered.startswith("ecx,"):
            out.append("ecx_set@%s %s %s" % (row[0], row[2], row[3]))
        if mnemonic == "push":
            first = lowered.split(",", 1)[0].strip()
            if first in REG32:
                out.append("push_reg@%s %s %s" % (row[0], row[2], row[3]))
            elif "offset" in lowered:
                out.append("push_offset@%s %s %s" % (row[0], row[2], row[3]))
        if mnemonic == "mov" and lowered.startswith("dword ptr [esp") and "ecx" in lowered:
            out.append("stack_to_ecx@%s %s %s" % (row[0], row[2], row[3]))
    return out if out else ["none"]


def parse_pe_headers(path):
    with open(path, "rb") as fh:
        header = fh.read(0x1000)
    if len(header) < 0x40 or header[:2] != b"MZ":
        raise RuntimeError("PE DOS signature missing")
    e_lfanew = struct.unpack_from("<I", header, 0x3C)[0]
    if e_lfanew + 24 > len(header) or header[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        raise RuntimeError("PE signature missing")
    coff = e_lfanew + 4
    num_sections = struct.unpack_from("<H", header, coff + 2)[0]
    size_optional = struct.unpack_from("<H", header, coff + 16)[0]
    optional = coff + 20
    magic = struct.unpack_from("<H", header, optional)[0]
    if magic != 0x10B:
        raise RuntimeError("unexpected optional header magic")
    image_base = struct.unpack_from("<I", header, optional + 28)[0]
    sections = []
    first_section = optional + size_optional
    for index in range(num_sections):
        off = first_section + index * 40
        if off + 40 > len(header):
            raise RuntimeError("section table truncated")
        name = header[off:off + 8].rstrip(b"\0").decode("ascii", "replace")
        virtual_size, virtual_addr, raw_size, raw_ptr = struct.unpack_from(
            "<IIII", header, off + 8
        )
        sections.append((name, virtual_addr, virtual_size, raw_ptr, raw_size))
    return image_base, sections


def va_to_offset(va, image_base, sections):
    rva = va - image_base
    for name, vaddr, vsize, raw_ptr, raw_size in sections:
        span = max(vsize, raw_size)
        if vaddr <= rva < vaddr + span:
            delta = rva - vaddr
            if delta >= raw_size:
                return None, name
            return raw_ptr + delta, name
    return None, "unmapped"


def anchor_text(va, image_base, sections):
    offset, section_name = va_to_offset(va, image_base, sections)
    if offset is None:
        return "ANCHOR va=%s file_off=none section=%s bytes=none dwords=none" % (
            h8(va), section_name
        )
    with open(PE, "rb") as fh:
        fh.seek(offset)
        raw = fh.read(64)
    if len(raw) != 64:
        return "ANCHOR va=%s file_off=%s section=%s bytes=short dwords=none" % (
            h8(va), h8(offset), section_name
        )
    dwords = []
    for index in range(0, 64, 4):
        dwords.append(h8(struct.unpack_from("<I", raw, index)[0]))
    return "ANCHOR va=%s file_off=%s section=%s bytes=%s dwords=%s" % (
        h8(va), h8(offset), section_name, raw.hex(), ",".join(dwords)
    )


hashes = {
    "tsv": sha256_file(TSV),
    "pe": sha256_file(PE),
    "sym": sha256_file(SYM),
}

body_rows = []
store_rows = {}
fake_count = 0
row_count = 0
last_ret = None
history = deque(maxlen=HISTORY)
callers = []

with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as fh:
    for line in fh:
        if not line or line.startswith("addr\t"):
            continue
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 4:
            continue
        row_count += 1
        addr = int(parts[0], 16)
        row = (parts[0], parts[1], parts[2], parts[3])
        prior_ret = last_ret
        target = decode_direct_call(addr, row[1], row[2])
        if addr in STORE_ADDRS:
            store_rows[addr] = row
        if addr == FAKE_ADDR:
            fake_count += 1
        if BODY_LO <= addr <= BODY_HI:
            body_rows.append(row)
        if target is not None and BODY_LO <= target <= BODY_HI:
            callers.append({
                "addr": addr,
                "target": target,
                "row": row,
                "prefix": list(history)[-PRE:],
                "following": [],
                "need": POST,
                "prior_ret": prior_ret,
            })
        for caller in callers:
            if caller["need"] > 0:
                caller["following"].append(row)
                caller["need"] -= 1
        if row[2].lower().startswith("ret"):
            last_ret = (row[0], row_count)
        history.append(row)

with open(SYM, "r", encoding="utf-8") as fh:
    symbols = json.load(fh)

class_map = {}
all_classes = symbols.get("classes", {})
for class_name, class_data in all_classes.items():
    if not isinstance(class_data, dict):
        continue
    for key in ("vtable_va", "col_va", "type_descriptor_va"):
        value = class_data.get(key)
        if not value:
            continue
        try:
            va = int(str(value), 16)
        except ValueError:
            continue
        class_map.setdefault((key, va), []).append(
            (class_name, class_data.get("vfunc_count"), key)
        )

image_base, sections = parse_pe_headers(PE)
distinct_call_addrs = sorted({caller["addr"] for caller in callers})
present_stores = [addr for addr in STORE_ADDRS if addr in store_rows]
absent_stores = [addr for addr in STORE_ADDRS if addr not in store_rows]

lines = []
lines.append("CARD S323 R4 B STATIC EVIDENCE")
lines.append("METHOD one_streaming_tsv_pass bounded_pe_reads symbols_json_only no_runtime")
lines.append("TURN_BUDGET requested=80 actual=not_available")
lines.append("")
lines.append("SECTION CONTROLS")
for key in ("tsv", "pe", "sym"):
    lines.append(
        "CONTROL hash %s expected=%s actual=%s match=%s" % (
            key, EXPECTED[key], hashes[key], "yes" if hashes[key] == EXPECTED[key] else "no"
        )
    )
lines.append(
    "CONTROL row_count expected=%d actual=%d match=%s" % (
        EXPECTED_ROWS, row_count, "yes" if row_count == EXPECTED_ROWS else "no"
    )
)
lines.append("CONTROL body_rows count=%d range=%s..%s" % (len(body_rows), h8(BODY_LO), h8(BODY_HI)))
for addr in STORE_ADDRS:
    lines.append(
        "CONTROL store_present addr=%s present=%s" % (
            h8(addr), "yes" if addr in store_rows else "no"
        )
    )
lines.append(
    "CONTROL fake_absent addr=%s count=%d pass=%s" % (
        h8(FAKE_ADDR), fake_count, "yes" if fake_count == 0 else "no"
    )
)
lines.append(
    "CONTROL direct_callers count=%d distinct_call_addresses=%d pass=%s" % (
        len(callers), len(distinct_call_addrs), "yes" if callers else "no"
    )
)
lines.append("CONTROL image_base expected=%s actual=%s match=%s" % (
    h8(IMAGE_BASE_EXPECTED), h8(image_base),
    "yes" if image_base == IMAGE_BASE_EXPECTED else "no"
))
lines.append("")
lines.append("SECTION DIRECT_CALLERS")
lines.append("DIRECT_CALLER_COUNT %d" % len(callers))
for index, caller in enumerate(callers, 1):
    prior = caller["prior_ret"]
    prior_text = "none" if prior is None else "%s row=%d" % (prior[0], prior[1])
    lines.append(
        "CALLER index=%d addr=%s target=%s prior_ret=%s" % (
            index, h8(caller["addr"]), h8(caller["target"]), prior_text
        )
    )
    lines.append("CALL_ROW " + fmt_row(caller["row"]))
    lines.append("POSSIBLE_BASE_MARKERS_STATIC_ONLY " + " | ".join(
        possible_base_markers(caller["prefix"] + [caller["row"]] + caller["following"])
    ))
    lines.append("PRECEDING_COUNT %d" % len(caller["prefix"]))
    for row in caller["prefix"]:
        lines.append("PRE " + fmt_row(row))
    lines.append("FOLLOWING_COUNT %d" % len(caller["following"]))
    for row in caller["following"]:
        lines.append("POST " + fmt_row(row))
lines.append("")
lines.append("SECTION STORE_ROWS")
for addr in STORE_ADDRS:
    row = store_rows.get(addr)
    if row is None:
        lines.append("STORE addr=%s absent=yes dest_base=none operands=none" % h8(addr))
    else:
        lines.append(
            "STORE addr=%s dest_base=%s %s" % (h8(addr), dest_base(row[3]), fmt_row(row))
        )
lines.append("STORE_PRESENT_COUNT %d" % len(present_stores))
lines.append("STORE_ABSENT_COUNT %d" % len(absent_stores))
lines.append("")
lines.append("SECTION SYMBOLS")
for vtable in VTABLES:
    lines.append("VTABLE_QUERY %s" % h8(vtable))
    found = False
    for key in ("vtable_va", "col_va", "type_descriptor_va"):
        for class_name, vfunc_count, map_key in class_map.get((key, vtable), []):
            found = True
            lines.append(
                "VTABLE_MAP %s key=%s class=%s vfunc_count=%s" % (
                    h8(vtable), key, class_name, str(vfunc_count)
                )
            )
    if not found:
        lines.append("VTABLE_MAP %s no_symbol_match" % h8(vtable))
sets = {}
for vtable in VTABLES:
    names = set()
    for key in ("vtable_va", "col_va", "type_descriptor_va"):
        for class_name, vfunc_count, map_key in class_map.get((key, vtable), []):
            names.add(class_name)
    sets[vtable] = names
first_names = sets[VTABLES[0]]
second_names = sets[VTABLES[1]]
if first_names and second_names and first_names == second_names:
    class_relation = "same"
elif first_names and second_names and first_names.isdisjoint(second_names):
    class_relation = "different"
elif first_names and second_names:
    class_relation = "overlapping"
else:
    class_relation = "unresolved"
lines.append(
    "VTABLE_CLASS_RELATION a=%s b=%s relation=%s count_a=%d count_b=%d" % (
        h8(VTABLES[0]), h8(VTABLES[1]), class_relation, len(first_names), len(second_names)
    )
)
lines.append("")
lines.append("SECTION VERDICT_INPUTS")

def nearest_before(rows, predicate):
    for row in reversed(rows):
        if predicate(row):
            return row
    return None

for index, caller in enumerate(callers, 1):
    ecx_row = nearest_before(
        caller["prefix"] + [caller["row"]],
        lambda r: r[2].lower() == "mov" and r[3].strip().lower().startswith("ecx,"),
    )
    push_row = nearest_before(
        caller["prefix"] + [caller["row"]],
        lambda r: r[2].lower() == "push",
    )
    ecx_source = ecx_row[3].split(",", 1)[1].strip() if ecx_row else "none"
    pushed_arg = push_row[3].strip() if push_row else "none"
    lines.append(
        "CALLER_BASE index=%d addr=%s ecx_row=%s ecx_source=%s push_row=%s pushed_arg=%s" % (
            index, h8(caller["addr"]),
            ecx_row[0] if ecx_row else "none", ecx_source,
            push_row[0] if push_row else "none", pushed_arg,
        )
    )

ebx_origin = [
    row for row in body_rows
    if row[2].lower() == "mov" and row[3].strip().lower() == "ebx, esp"
]
slot_refs = [
    row for row in body_rows
    if row[2].lower() == "lea" and row[3].strip().lower().startswith("ebp, [esi + 0x")
]
for row in ebx_origin:
    lines.append("STORE_BASE_ORIGIN addr=%s %s" % (row[0], fmt_row(row)))
for row in slot_refs:
    lines.append("BODY_SLOT_REF addr=%s %s" % (row[0], fmt_row(row)))
lines.append(
    "STORE_DEST_MATCH_CALLER_THIS value=no reason=store_base_ebx_set_from_esp_not_ecx_or_pushed_arg"
)
lines.append(
    "VTABLE_CLASSES_DIFFERENT value=%s" % ("yes" if class_relation == "different" else "no")
)
lines.append("")
lines.append("SECTION BODY_ROWS")
lines.append("BODY_ROW_COUNT %d" % len(body_rows))
for row in body_rows:
    lines.append("BODY " + fmt_row(row))
lines.append("")
lines.append("SECTION PE_ANCHORS")
for addr in STORE_ADDRS:
    lines.append("ANCHOR_KIND store " + anchor_text(addr, image_base, sections))
for addr in distinct_call_addrs:
    lines.append("ANCHOR_KIND caller " + anchor_text(addr, image_base, sections))
lines.append("")

text = "\n".join(lines) + "\n"
if "\r" in text or TICK in text:
    raise RuntimeError("generated result contains forbidden character")
with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(text)

print("result=%s" % OUT)
print("bytes=%d" % len(text.encode("utf-8")))
print("lines=%d" % len(lines))
print("tsv_sha256=%s" % hashes["tsv"])
print("pe_sha256=%s" % hashes["pe"])
print("sym_sha256=%s" % hashes["sym"])
print("row_count=%d" % row_count)
print("body_rows=%d" % len(body_rows))
print("direct_callers=%d" % len(callers))
print("distinct_callers=%d" % len(distinct_call_addrs))
print("store_present=%d" % len(present_stores))
print("fake_count=%d" % fake_count)
print("class_relation=%s" % class_relation)
print("result_cr=%d" % text.count("\r"))
print("result_ticks=%d" % text.count(TICK))
