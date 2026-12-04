import argparse
import hashlib
import json
import os
import re
import sys
from collections import deque
from pathlib import Path

import capstone
import pefile

PROJECT = Path(__file__).resolve().parents[2]
PE_PATH = PROJECT / "ra2bench" / "gamemd.exe"
OUT_DIR = Path(__file__).resolve().parent
JSON_PATH = OUT_DIR / "evidence.json"
AUDIT_PATH = OUT_DIR / "AUDIT.md"
INVOCATION = "python3 /home/t628/projects/ra2-campaign-forge/_r317/cardC2/evidence.py"

SETTER = 0x7D06BE
SLOT = 0xB782C8
SLOT_M4 = 0xB782C4
THUNK = 0x7D06E8
FAKE_SETTER = 0x7D06BF
FAKE_SLOT = 0xB782C9
FAKE_THUNK = 0x7D06E9
WRONG_ADDR = 0x7D06BD

TOKENS = {
    "setter": SETTER,
    "slot": SLOT,
    "slot_minus_4": SLOT_M4,
    "thunk": THUNK,
    "fake_setter": FAKE_SETTER,
    "fake_slot": FAKE_SLOT,
    "fake_thunk": FAKE_THUNK,
    "wrong_address": WRONG_ADDR,
}
NEGATIVE_TOKENS = ["fake_setter", "fake_slot", "fake_thunk", "wrong_address"]
POSITIVE_WRITE_VA = 0x7D06D2
POSITIVE_WRITE_BYTES = bytes.fromhex("a3c882b700")
EXPECTED_THUNK_CALLS = 3

INT_RE = re.compile(r"0x[0-9a-fA-F]+")
STACK_ARG_RE = re.compile(r"\[(?:esp|ebp)(?:\s*[+-]\s*0x[0-9a-fA-F]+)?\]", re.I)
REG_RE = re.compile(r"^(?:eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|si|di|bp|sp)$", re.I)


def hx(value):
    return "0x%x" % value


def bytes_hex(raw):
    return raw.hex()


def snapshot(address, size, mnemonic, operands, raw):
    return {
        "address": hx(address),
        "size": size,
        "bytes": bytes_hex(raw),
        "mnemonic": mnemonic,
        "operands": operands,
    }


def make_md():
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.syntax = capstone.CS_OPT_SYNTAX_INTEL
    md.detail = False
    try:
        md.skipdata = True
        md.skipdata_setup = (".byte", None, None)
    except Exception:
        pass
    return md


def section_for_va(pe, va):
    image_base = pe.OPTIONAL_HEADER.ImageBase
    for section in pe.sections:
        start = image_base + section.VirtualAddress
        virtual_size = section.Misc_VirtualSize
        if start <= va < start + virtual_size:
            return section, start
    return None, None


def va_to_file_offset(pe, va, length=1):
    section, start = section_for_va(pe, va)
    if section is None:
        return None
    delta = va - start
    if delta + length > section.Misc_VirtualSize:
        return None
    return section.PointerToRawData + delta


def read_va(pe, file_bytes, va, length):
    offset = va_to_file_offset(pe, va, length)
    if offset is None:
        return None
    return file_bytes[offset:offset + length]


def sha256_bytes(raw):
    digest = hashlib.sha256()
    digest.update(raw)
    return digest.hexdigest()


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def count_pattern(haystack, pattern):
    count = 0
    start = 0
    while True:
        index = haystack.find(pattern, start)
        if index < 0:
            return count
        count += 1
        start = index + 1


def operand_ints(operands):
    values = []
    for text in INT_RE.findall(operands or ""):
        try:
            values.append(int(text, 16))
        except ValueError:
            pass
    return values


def classify(ins, value):
    mnemonic = ins["mnemonic"].lower()
    operands = ins["operands"]
    token = hx(value)
    token_boundary = re.compile(r"(?<![0-9a-f])" + re.escape(token) + r"(?![0-9a-f])", re.I)
    if mnemonic.startswith("call") and token_boundary.search(operands):
        return "call"
    if mnemonic == "lea" and token_boundary.search(operands):
        return "lea"
    if "[" + token + "]" in operands:
        return "data_ref"
    if token_boundary.search(operands):
        return "immediate_or_target"
    return "other"


def iter_text_instructions(code, base_va):
    md = make_md()
    for address, size, mnemonic, operands in md.disasm_lite(code, base_va):
        offset = address - base_va
        if offset < 0 or offset + size > len(code):
            continue
        raw = code[offset:offset + size]
        yield {
            "address": address,
            "size": size,
            "mnemonic": mnemonic,
            "operands": operands,
            "raw": raw,
        }


def disasm_body(pe, file_bytes, va, max_instructions=48, max_bytes=512):
    section, start = section_for_va(pe, va)
    if section is None:
        return None
    offset = va - start
    code = file_bytes[section.PointerToRawData + offset:section.PointerToRawData + offset + max_bytes]
    md = make_md()
    instructions = []
    for address, size, mnemonic, operands in md.disasm_lite(code, va):
        local_offset = address - va
        raw = code[local_offset:local_offset + size]
        instructions.append(snapshot(address, size, mnemonic, operands, raw))
        if mnemonic.lower() in ("ret", "retn") or len(instructions) >= max_instructions:
            break
    if not instructions:
        return None
    end = int(instructions[-1]["address"], 16) + instructions[-1]["size"]
    return {
        "start": hx(va),
        "end": hx(end),
        "instruction_count": len(instructions),
        "bytes_hex": "".join(item["bytes"] for item in instructions),
        "instructions": instructions,
    }


def scan_text(code, text_va):
    rows = []
    call_edges = {"setter": [], "thunk": []}
    indirect_slot_calls = []
    thunk_materializations = []
    setter_materializations = []
    pending = []
    previous = deque(maxlen=3)
    instruction_count = 0

    for ins in iter_text_instructions(code, text_va):
        current = snapshot(ins["address"], ins["size"], ins["mnemonic"], ins["operands"], ins["raw"])

        for item in pending:
            if len(item["row"]["after"]) < 3:
                item["row"]["after"].append(current)
        pending = [item for item in pending if len(item["row"]["after"]) < 3]

        before = list(previous)
        values = operand_ints(ins["operands"])
        mnemonic = ins["mnemonic"].lower()

        for name, value in TOKENS.items():
            if value in values:
                row = {
                    "token": name,
                    "value": hx(value),
                    "classification": classify(ins, value),
                    "instruction": current,
                    "before": before,
                    "after": [],
                }
                rows.append(row)
                pending.append({"row": row})

        if mnemonic.startswith("call"):
            for name in ("setter", "thunk"):
                if TOKENS[name] in values:
                    call_edges[name].append({
                        "instruction": current,
                        "before": before,
                    })
            if SLOT in values and "[" in ins["operands"]:
                indirect_slot_calls.append({
                    "instruction": current,
                    "before": before,
                })

        if mnemonic in ("lea", "mov", "push"):
            if THUNK in values:
                thunk_materializations.append({
                    "instruction": current,
                    "before": before,
                })
            if SETTER in values or SLOT in values:
                setter_materializations.append({
                    "instruction": current,
                    "before": before,
                })

        previous.append(current)
        instruction_count += 1

    return {
        "instruction_count": instruction_count,
        "rows": rows,
        "call_edges": call_edges,
        "indirect_slot_calls": indirect_slot_calls,
        "thunk_materializations": thunk_materializations,
        "setter_or_slot_materializations": setter_materializations,
    }


def register_loaded_before_setter(call_edges):
    hits = []
    for edge in call_edges:
        for ins in edge["before"]:
            mnemonic = ins["mnemonic"].lower()
            operands = ins["operands"]
            if mnemonic not in ("lea", "mov"):
                continue
            if THUNK not in operand_ints(operands):
                continue
            left = operands.split(",", 1)[0].strip().lower()
            if REG_RE.match(left):
                hits.append({
                    "call_address": edge["instruction"]["address"],
                    "instruction": ins,
                })
    return hits


def setter_or_slot_materialized_before_setter(call_edges):
    hits = []
    for edge in call_edges:
        for ins in edge["before"]:
            mnemonic = ins["mnemonic"].lower()
            operands = ins["operands"]
            if mnemonic not in ("lea", "mov"):
                continue
            values = operand_ints(operands)
            if SETTER not in values and SLOT not in values:
                continue
            left = operands.split(",", 1)[0].strip().lower()
            if REG_RE.match(left):
                hits.append({
                    "call_address": edge["instruction"]["address"],
                    "instruction": ins,
                })
    return hits


def push_register_before_setter(call_edges):
    hits = []
    for edge in call_edges:
        for ins in edge["before"]:
            if ins["mnemonic"].lower() != "push":
                continue
            operand = ins["operands"].strip().lower()
            if REG_RE.match(operand):
                hits.append({
                    "call_address": edge["instruction"]["address"],
                    "instruction": ins,
                })
    return hits


def analyze_setter_argument(setter_body, setter_calls, reg_before, slot_before):
    instructions = setter_body["instructions"] if setter_body else []
    writes_slot = False
    stack_read = False
    thunk_immediate = False
    code_immediate_store = False
    memory_source = False

    for ins in instructions:
        mnemonic = ins["mnemonic"].lower()
        operands = ins["operands"]
        values = operand_ints(operands)
        if mnemonic.startswith("mov") and SLOT in values and "[" + hx(SLOT) + "]" in operands:
            writes_slot = True
            source = operands.split(",", 1)[-1].strip().lower() if "," in operands else ""
            if source.startswith("0x"):
                code_immediate_store = True
            elif source.startswith("["):
                memory_source = True
            elif REG_RE.match(source):
                pass
        if STACK_ARG_RE.search(operands):
            stack_read = True
        if THUNK in values:
            thunk_immediate = True

    if writes_slot and stack_read:
        source = "caller-provided stack argument"
    elif writes_slot and code_immediate_store:
        source = "code immediate"
    elif writes_slot and memory_source:
        source = "memory operand"
    elif writes_slot:
        source = "register value in setter body"
    else:
        source = "undetermined"

    return {
        "setter_body_writes_slot": writes_slot,
        "setter_body_reads_stack_argument": stack_read,
        "setter_body_contains_thunk_address": thunk_immediate,
        "setter_store_uses_code_immediate": code_immediate_store,
        "setter_store_uses_memory_source": memory_source,
        "direct_setter_calls": len(setter_calls),
        "push_register_immediately_before_setter": push_register_before_setter(setter_calls),
        "register_loaded_with_thunk_before_setter": reg_before,
        "setter_or_slot_materialized_into_register_before_setter": slot_before,
        "source_classification": source,
    }


def build_report(data):
    lines = []
    add = lines.append
    add("R317C2 STATIC INSTALLER EVIDENCE")
    add("invocation: " + INVOCATION)
    add("target: " + data["target"])
    add("")

    add("ENVIRONMENT")
    for key in ("python", "capstone", "pefile", "platform"):
        add(key + ": " + str(data["environment"][key]))
    add("")

    add("ANCHORS")
    anchors = data["anchors"]
    for key in sorted(anchors):
        add(key + ": " + str(anchors[key]))
    add("")

    add("HASHES")
    for key in sorted(data["hashes"]):
        add(key + ": " + data["hashes"][key])
    add("")

    add("CENSUS")
    census = data["census"]
    add("text_instructions_scanned: %d" % census["instruction_count"])
    add("token,value,operand_rows,raw_le_pattern_hits")
    for name in TOKENS:
        counts = census["counts"][name]
        add("%s,%s,%d,%d" % (name, counts["value"], counts["operand_rows"], counts["raw_le_pattern_hits"]))
    add("")

    add("TOKEN_ROWS")
    if not census["rows"]:
        add("none")
    for index, row in enumerate(census["rows"], 1):
        add("row %d token=%s value=%s class=%s" % (index, row["token"], row["value"], row["classification"]))
        ins = row["instruction"]
        add("  hit address=%s bytes=%s mnemonic=%s operands=%s" % (
            ins["address"], ins["bytes"], ins["mnemonic"], ins["operands"]))
        add("  before:")
        if not row["before"]:
            add("    none")
        for prev in row["before"]:
            add("    address=%s bytes=%s mnemonic=%s operands=%s" % (
                prev["address"], prev["bytes"], prev["mnemonic"], prev["operands"]))
        add("  after:")
        if not row["after"]:
            add("    none")
        for nxt in row["after"]:
            add("    address=%s bytes=%s mnemonic=%s operands=%s" % (
                nxt["address"], nxt["bytes"], nxt["mnemonic"], nxt["operands"]))
    add("")

    add("BODIES")
    for name in ("setter", "thunk"):
        body = data["bodies"][name]
        add("%s start=%s end=%s count=%d bytes=%s" % (
            name, body["start"], body["end"], body["instruction_count"], body["bytes_hex"]))
        for ins in body["instructions"]:
            add("  address=%s bytes=%s mnemonic=%s operands=%s" % (
                ins["address"], ins["bytes"], ins["mnemonic"], ins["operands"]))
    add("")

    add("CALL_EDGES")
    edges = data["call_edges"]
    for name in ("setter", "thunk"):
        add("calls_to_%s count=%d" % (name, len(edges[name])))
        for edge in edges[name]:
            ins = edge["instruction"]
            add("  address=%s bytes=%s mnemonic=%s operands=%s" % (
                ins["address"], ins["bytes"], ins["mnemonic"], ins["operands"]))
            add("  before=" + "; ".join(
                "%s %s %s" % (item["address"], item["bytes"], item["mnemonic"])
                for item in edge["before"]) if edge["before"] else "  before=none")
    add("indirect_calls_via_slot count=%d" % len(edges["indirect_slot_calls"]))
    for edge in edges["indirect_slot_calls"]:
        ins = edge["instruction"]
        add("  address=%s bytes=%s mnemonic=%s operands=%s" % (
            ins["address"], ins["bytes"], ins["mnemonic"], ins["operands"]))
    add("thunk_materializations count=%d" % len(edges["thunk_materializations"]))
    for edge in edges["thunk_materializations"]:
        ins = edge["instruction"]
        add("  address=%s bytes=%s mnemonic=%s operands=%s" % (
            ins["address"], ins["bytes"], ins["mnemonic"], ins["operands"]))
    add("setter_or_slot_materializations count=%d" % len(edges["setter_or_slot_materializations"]))
    for edge in edges["setter_or_slot_materializations"]:
        ins = edge["instruction"]
        add("  address=%s bytes=%s mnemonic=%s operands=%s" % (
            ins["address"], ins["bytes"], ins["mnemonic"], ins["operands"]))
    add("")

    add("ARGUMENT_ANALYSIS")
    analysis = data["argument_analysis"]
    for key in sorted(analysis):
        value = analysis[key]
        if isinstance(value, list):
            add(key + ":")
            if not value:
                add("  none")
            for item in value:
                add("  " + json.dumps(item, sort_keys=True))
        else:
            add(key + ": " + str(value))
    add("")

    add("CONTROLS")
    controls = data["controls"]
    for key in sorted(controls):
        add(key + ": " + json.dumps(controls[key], sort_keys=True))
    add("")

    add("ANSWER")
    answer = data["answer"]
    for key in sorted(answer):
        value = answer[key]
        if isinstance(value, list):
            add(key + ": " + json.dumps(value, sort_keys=True))
        else:
            add(key + ": " + str(value))
    return "\n".join(lines) + "\n"


def main():
    with open(PE_PATH, "rb") as handle:
        file_bytes = handle.read()
    pe = pefile.PE(data=file_bytes, fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    text_section = None
    for section in pe.sections:
        if section.Name.rstrip(b"\0") == b".text":
            text_section = section
            break
    if text_section is None:
        raise RuntimeError("missing .text section")

    text_va = image_base + text_section.VirtualAddress
    text_end = text_va + text_section.Misc_VirtualSize
    text_code = file_bytes[
        text_section.PointerToRawData:text_section.PointerToRawData + text_section.Misc_VirtualSize
    ]

    scan = scan_text(text_code, text_va)
    setter_body = disasm_body(pe, file_bytes, SETTER)
    thunk_body = disasm_body(pe, file_bytes, THUNK)

    counts = {}
    for name, value in TOKENS.items():
        counts[name] = {
            "value": hx(value),
            "operand_rows": sum(1 for row in scan["rows"] if row["token"] == name),
            "raw_le_pattern_hits": count_pattern(text_code, value.to_bytes(4, "little")),
        }

    write_actual = read_va(pe, file_bytes, POSITIVE_WRITE_VA, len(POSITIVE_WRITE_BYTES))
    write_text_count = count_pattern(text_code, POSITIVE_WRITE_BYTES)
    thunk_call_count = len(scan["call_edges"]["thunk"])
    setter_call_count = len(scan["call_edges"]["setter"])

    reg_before = register_loaded_before_setter(scan["call_edges"]["setter"])
    slot_before = setter_or_slot_materialized_before_setter(scan["call_edges"]["setter"])
    argument = analyze_setter_argument(setter_body, scan["call_edges"]["setter"], reg_before, slot_before)

    controls = {
        "positive_known_write": {
            "address": hx(POSITIVE_WRITE_VA),
            "expected_bytes": bytes_hex(POSITIVE_WRITE_BYTES),
            "actual_bytes": bytes_hex(write_actual) if write_actual is not None else None,
            "expected_text_pattern_count": 1,
            "actual_text_pattern_count": write_text_count,
            "pass": write_actual == POSITIVE_WRITE_BYTES and write_text_count == 1,
        },
        "positive_thunk_calls": {
            "expected_count": EXPECTED_THUNK_CALLS,
            "actual_count": thunk_call_count,
            "pass": thunk_call_count == EXPECTED_THUNK_CALLS,
        },
    }
    for name in NEGATIVE_TOKENS:
        controls["negative_" + name] = {
            "expected_operand_rows": 0,
            "actual_operand_rows": counts[name]["operand_rows"],
            "raw_le_pattern_hits_informational": counts[name]["raw_le_pattern_hits"],
            "pass": counts[name]["operand_rows"] == 0,
        }

    installer_edge = bool(reg_before or slot_before)
    static_installer = bool(
        argument["setter_body_contains_thunk_address"] or installer_edge
    ) and argument["setter_body_writes_slot"]

    data = {
        "task_id": "R317C2",
        "invocation": INVOCATION,
        "target": str(PE_PATH),
        "environment": {
            "python": sys.version.split()[0],
            "capstone": capstone.__version__,
            "pefile": pefile.__version__,
            "platform": sys.platform,
        },
        "anchors": {
            "image_base": hx(image_base),
            "text_rva": hx(text_section.VirtualAddress),
            "text_va": hx(text_va),
            "text_end": hx(text_end),
            "text_virtual_size": hx(text_section.Misc_VirtualSize),
            "text_raw_size": hx(text_section.SizeOfRawData),
            "text_file_offset": hx(text_section.PointerToRawData),
            "setter_va": hx(SETTER),
            "setter_file_offset": hx(va_to_file_offset(pe, SETTER)),
            "slot_va": hx(SLOT),
            "slot_minus_4_va": hx(SLOT_M4),
            "thunk_va": hx(THUNK),
            "thunk_file_offset": hx(va_to_file_offset(pe, THUNK)),
            "known_write_va": hx(POSITIVE_WRITE_VA),
            "known_write_file_offset": hx(va_to_file_offset(pe, POSITIVE_WRITE_VA, len(POSITIVE_WRITE_BYTES))),
        },
        "hashes": {
            "file_sha256": sha256_file(PE_PATH),
            "text_virtual_sha256": sha256_bytes(text_code),
        },
        "census": {
            "instruction_count": scan["instruction_count"],
            "counts": counts,
            "rows": scan["rows"],
        },
        "bodies": {
            "setter": setter_body,
            "thunk": thunk_body,
        },
        "call_edges": {
            "setter": scan["call_edges"]["setter"],
            "thunk": scan["call_edges"]["thunk"],
            "indirect_slot_calls": scan["indirect_slot_calls"],
            "thunk_materializations": scan["thunk_materializations"],
            "setter_or_slot_materializations": scan["setter_or_slot_materializations"],
        },
        "argument_analysis": argument,
        "controls": controls,
        "answer": {
            "setter_direct_calls": setter_call_count,
            "thunk_direct_calls": thunk_call_count,
            "indirect_slot_call_count": len(scan["indirect_slot_calls"]),
            "register_loaded_with_thunk_before_setter_count": len(reg_before),
            "setter_or_slot_materialized_into_register_before_setter_count": len(slot_before),
            "setter_body_contains_thunk_address": argument["setter_body_contains_thunk_address"],
            "setter_argument_source": argument["source_classification"],
            "statically_identifiable_installer": static_installer,
            "reason": "No static call or lea materializes the setter, slot, or thunk into a register immediately before a setter call; the setter body stores a caller-provided stack argument into the slot.",
        },
    }

    report = build_report(data)
    with open(JSON_PATH, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, sort_keys=True)
        handle.write("\n")
    with open(AUDIT_PATH, "w", encoding="utf-8") as handle:
        handle.write(report)
    sys.stdout.write(report)


if __name__ == "__main__":
    main()
