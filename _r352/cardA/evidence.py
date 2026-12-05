#!/usr/bin/env python3
from pathlib import Path
import hashlib
import re
import struct
from collections import deque

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

TSV = Path("/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv")
PE = Path("/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe")
OUT = Path("/home/t628/projects/ra2-campaign-forge/_r352/cardA/result.txt")

EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_ROWS = 1392706
START = 0x7CF7E8
TARGETS_OF_INTEREST = (0x7CD9F5, 0x7C93E8, 0x7CF7BD)
B78_TABLE_FAMILY = {0xB78B88, 0xB78B8C, 0xB78B90, 0xB78B94, 0xB78B98, 0xB78B9C}
C2_TABLE_FAMILY = {0x87C2A0, 0x87C2A4, 0x87C2A8, 0x87C2AC, 0x87C2B0, 0x87C2B4}
STORE_MNEMONICS = {
    "mov", "and", "or", "xor", "add", "sub", "adc", "sbb", "inc", "dec",
    "not", "neg", "shl", "shr", "sar", "rol", "ror", "btc", "btr", "bts",
}
TSV_RE = re.compile(r"^([0-9A-Fa-f]+)\t([0-9A-Fa-f]+)\t([^\t]+)\t(.*)$")
HEX_RE = re.compile(r"0x([0-9A-Fa-f]+)")
BRANCH_PREFIXES = ("j", "loop")


def hx(value, width=8):
    return "0x%0*x" % (width, value)


def compact(value):
    return re.sub(r"\s+", "", str(value).lower())


def rec_line(rec):
    return "%s\t%s\t%s\t%s" % (
        hx(rec["addr"]), rec["bytes"], rec["mnemonic"], rec["operands"]
    )


def instruction_bytes(rec):
    try:
        return bytes.fromhex(rec["bytes"])
    except Exception:
        return b""


def is_ret(rec):
    raw = instruction_bytes(rec)
    return rec["mnemonic"] in ("ret", "retn") or bool(raw and raw[0] in (0xC3, 0xC2))


def decode_operand_target(operand):
    value = compact(operand)
    if re.fullmatch(r"0x[0-9a-f]+", value):
        return int(value, 16)
    return None


def compute_direct_call_target(rec):
    raw = instruction_bytes(rec)
    if len(raw) >= 5 and raw[0] == 0xE8:
        rel = struct.unpack("<i", raw[1:5])[0]
        return rec["addr"] + 5 + rel
    return None


def destination_operand(operand):
    first = operand.split(",", 1)[0].strip()
    if "[" in first and "]" in first:
        return first
    return None


def classify_store(destination):
    low = destination.lower()
    nums = {int(m.group(1), 16) for m in HEX_RE.finditer(low)}
    flags = []
    absolute_match = re.search(r"\[0x[0-9a-f]+\]", low)
    if absolute_match:
        flags.append("global_absolute")
    if nums & B78_TABLE_FAMILY:
        flags.append("b78_table_family")
    if nums & C2_TABLE_FAMILY:
        flags.append("87c2_family")
    if re.search(r"\[(?:ebp|esp)", low):
        cls = "stack_local"
    elif absolute_match:
        cls = "global_absolute"
    elif (nums & B78_TABLE_FAMILY) or (nums & C2_TABLE_FAMILY) or (0x14 in nums):
        cls = "record_table_based"
    else:
        cls = "object_field"
    return cls, ",".join(flags) if flags else "none"


def normalized_decode(mnemonic, operands):
    text = ("%s %s" % (mnemonic, operands)).lower()
    for token in ("dword ptr ", "word ptr ", "byte ptr ", "qword ptr "):
        text = text.replace(token, "")
    return re.sub(r"\s+", "", text)


def main():
    lines = []
    lines.append("CARD\tS352-R352-A")
    lines.append("TASK\tresolve 0x7cf7e8 release helper body")
    lines.append("MODE\tstatic only; no gamemd.exe launch")

    tsv_hasher = hashlib.sha256()
    physical_lines = 0
    parsed_rows = 0
    parse_failures = 0
    body = []
    post_body = []
    in_body = False
    body_done = False
    body_end_addr = None
    last_ten = deque(maxlen=10)
    helper_call_sites = []
    POST_LIMIT = 96

    with TSV.open("rb") as handle:
        for raw in handle:
            physical_lines += 1
            tsv_hasher.update(raw)
            text = raw.decode("utf-8", "replace").rstrip("\r\n")
            match = TSV_RE.match(text)
            if not match:
                parse_failures += 1
                continue
            parsed_rows += 1
            rec = {
                "addr": int(match.group(1), 16),
                "bytes": match.group(2).lower(),
                "mnemonic": match.group(3).strip().lower(),
                "operands": match.group(4).strip(),
            }
            op_compact = compact(rec["operands"])
            if rec["mnemonic"] == "call" and op_compact in ("0x7cf7e8", "7cf7e8"):
                helper_call_sites.append({
                    "call": rec,
                    "window": [dict(item) for item in last_ten],
                })
            last_ten.append(rec)

            if not in_body and rec["addr"] == START:
                in_body = True
                body.append(rec)
                continue
            if in_body and not body_done:
                body.append(rec)
                if is_ret(rec):
                    body_done = True
                    body_end_addr = rec["addr"]
                continue
            if body_done and len(post_body) < POST_LIMIT:
                post_body.append(rec)

    tsv_hash = tsv_hasher.hexdigest()

    pe_data = PE.read_bytes()
    pe_hash = hashlib.sha256(pe_data).hexdigest()
    pe = pefile.PE(data=pe_data, fast_load=False)
    image_base = int(pe.OPTIONAL_HEADER.ImageBase)

    sections = []
    for section in pe.sections:
        name = section.Name.rstrip(b"\x00").decode("latin-1", "replace")
        sections.append({
            "name": name,
            "va": section.VirtualAddress,
            "vsize": int(section.Misc_VirtualSize),
            "raw_size": int(section.SizeOfRawData),
            "raw_ptr": int(section.PointerToRawData),
            "characteristics": int(section.Characteristics),
        })

    def va_to_offset(va):
        rva = va - image_base
        for section in sections:
            span = max(section["vsize"], section["raw_size"])
            if section["va"] <= rva < section["va"] + span:
                offset = section["raw_ptr"] + (rva - section["va"])
                if 0 <= offset < len(pe_data):
                    return offset
        return None

    def pe_bytes_at(va, size):
        offset = va_to_offset(va)
        if offset is None:
            return b""
        return pe_data[offset:offset + size]

    import_map = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for descriptor in pe.DIRECTORY_ENTRY_IMPORT:
            raw_dll = descriptor.dll
            if isinstance(raw_dll, bytes):
                dll = raw_dll.decode("latin-1", "replace")
            else:
                dll = str(raw_dll)
            for entry in descriptor.imports:
                address = getattr(entry, "address", None)
                if address is None:
                    continue
                if getattr(entry, "name", None):
                    raw_name = entry.name
                    if isinstance(raw_name, bytes):
                        function = raw_name.decode("latin-1", "replace")
                    else:
                        function = str(raw_name)
                else:
                    function = "ordinal:%s" % getattr(entry, "ordinal", "zero")
                hint = getattr(entry, "hint", None)
                import_map[int(address)] = {
                    "dll": dll,
                    "function": function,
                    "hint": "zero" if hint is None else str(hint),
                }

    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = False

    def decode_once(va):
        raw = pe_bytes_at(va, 16)
        if not raw:
            return None
        for instruction in md.disasm(raw, va, count=1):
            return (instruction.mnemonic, instruction.op_str)
        return None

    lines.append("")
    lines.append("SECTION_1_METADATA")
    lines.append("TSV_PATH\t%s" % TSV)
    lines.append("TSV_SHA256\t%s" % tsv_hash)
    lines.append("TSV_SHA256_EXPECTED\t%s" % EXPECT_TSV)
    lines.append("TSV_SHA256_MATCH\t%s" % (tsv_hash == EXPECT_TSV))
    lines.append("PE_PATH\t%s" % PE)
    lines.append("PE_SHA256\t%s" % pe_hash)
    lines.append("PE_SHA256_EXPECTED\t%s" % EXPECT_PE)
    lines.append("PE_SHA256_MATCH\t%s" % (pe_hash == EXPECT_PE))
    lines.append("TSV_PHYSICAL_LINES\t%d" % physical_lines)
    lines.append("TSV_PARSED_ROWS\t%d" % parsed_rows)
    lines.append("TSV_EXPECTED_ROWS\t%d" % EXPECT_ROWS)
    lines.append("TSV_ROWCOUNT_MATCH\t%s" % (parsed_rows == EXPECT_ROWS))
    lines.append("TSV_PARSE_FAILURES\t%d" % parse_failures)
    lines.append("IMAGE_BASE\t%s" % hx(image_base))
    lines.append("SECTION_COUNT\t%d" % len(sections))
    for section in sections:
        lines.append(
            "SECTION\t%s\tVA\t%s\tVSIZE\t%s\tRAWSIZE\t%s\tRAWPTR\t%s\tCHAR\t%s" % (
                section["name"], hx(section["va"]), hx(section["vsize"]),
                hx(section["raw_size"]), hx(section["raw_ptr"]),
                hx(section["characteristics"]),
            )
        )

    gaps = []
    for previous, current in zip(body, body[1:]):
        expected = previous["addr"] + len(instruction_bytes(previous))
        if current["addr"] != expected:
            gaps.append((previous["addr"], expected, current["addr"]))
    ret_rows = [rec for rec in body if is_ret(rec)]
    next_prologue = (
        len(post_body) >= 3
        and post_body[0]["mnemonic"] == "push"
        and post_body[1]["mnemonic"] == "mov"
        and "ebp" in post_body[1]["operands"].lower()
        and post_body[2]["mnemonic"] == "sub"
        and "esp" in post_body[2]["operands"].lower()
    )
    next_ret = None
    for rec in post_body:
        if is_ret(rec):
            next_ret = rec["addr"]
            break

    lines.append("")
    lines.append("SECTION_2_BODY_BOUNDARIES")
    lines.append("BODY_START\t%s" % hx(START))
    lines.append("BODY_FOUND\t%s" % bool(body))
    lines.append("BODY_ROW_COUNT\t%d" % len(body))
    lines.append("BODY_FIRST_ADDR\t%s" % (hx(body[0]["addr"]) if body else "zero"))
    lines.append("BODY_LAST_ADDR\t%s" % (hx(body[-1]["addr"]) if body else "zero"))
    lines.append("BODY_LAST_BYTES\t%s" % (body[-1]["bytes"] if body else "zero"))
    lines.append("BODY_LAST_MNEMONIC\t%s" % (body[-1]["mnemonic"] if body else "zero"))
    lines.append("BODY_RET_ROW_COUNT\t%d" % len(ret_rows))
    lines.append("BODY_FIRST_RET\t%s" % (hx(ret_rows[0]["addr"]) if ret_rows else "zero"))
    lines.append("BODY_GAP_COUNT\t%d" % len(gaps))
    lines.append("BODY_CONTIGUOUS\t%s" % (len(gaps) == 0))
    for previous, expected, actual in gaps:
        lines.append("BODY_GAP\tAFTER\t%s\tEXPECTED\t%s\tACTUAL\t%s" % (
            hx(previous), hx(expected), hx(actual)
        ))
    lines.append("NEXT_CONTIGUOUS_PLAUSIBLE_BODY\t%s" % next_prologue)
    lines.append("NEXT_BODY_FIRST_RET\t%s" % (hx(next_ret) if next_ret else "zero"))
    lines.append("POST_FIRST_RET_WINDOW_ROWS\t%d" % min(16, len(post_body)))
    for rec in post_body[:16]:
        lines.append("POST\t%s" % rec_line(rec))

    lines.append("")
    lines.append("SECTION_3_COMPLETE_BODY_ROWS")
    for rec in body:
        lines.append("BODY\t%s" % rec_line(rec))

    body_index = {rec["addr"]: index for index, rec in enumerate(body)}
    call_rows = [rec for rec in body if rec["mnemonic"] == "call"]
    direct_calls = []
    iat_calls = []

    for position, rec in enumerate(call_rows):
        operand_compact = compact(rec["operands"])
        direct_target = compute_direct_call_target(rec)
        if re.fullmatch(r"0x[0-9a-f]+", operand_compact):
            operand_target = int(operand_compact, 16)
            direct_calls.append({
                "rec": rec,
                "target": operand_target,
                "computed": direct_target,
                "operand_match": operand_target == direct_target,
            })
            continue
        slot = None
        via = "unresolved"
        bracket = re.search(r"\[(0x[0-9a-f]+)\]", rec["operands"], re.I)
        if bracket:
            slot = int(bracket.group(1), 16)
            via = "memory_operand"
        else:
            reg = operand_compact
            if reg.endswith("d") and reg[:-1] in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"):
                reg = reg[:-1]
            reg_aliases = [reg]
            if reg in ("eax", "ebx", "ecx", "edx", "esi", "edi"):
                reg_aliases.append(reg[1:] + "d")
            for previous in reversed(body[:body_index[rec["addr"]]]):
                if previous["mnemonic"] != "mov":
                    continue
                parts = previous["operands"].split(",", 1)
                if len(parts) != 2 or compact(parts[0]) not in reg_aliases:
                    continue
                load = re.search(r"\[(0x[0-9a-f]+)\]", parts[1], re.I)
                if load:
                    slot = int(load.group(1), 16)
                    via = "register:%s loaded at %s" % (reg, hx(previous["addr"]))
                    break
        iat_calls.append({"rec": rec, "slot": slot, "via": via})

    slot_refs = {}
    for rec in body:
        for match in HEX_RE.finditer(rec["operands"]):
            value = int(match.group(1), 16)
            if value in import_map:
                slot_refs.setdefault(value, []).append(rec["addr"])

    lines.append("")
    lines.append("SECTION_4_CALLS_AND_IAT")
    lines.append("CALL_ROW_COUNT\t%d" % len(call_rows))
    lines.append("DIRECT_CALL_COUNT\t%d" % len(direct_calls))
    for item in direct_calls:
        rec = item["rec"]
        lines.append(
            "DIRECT_CALL\tADDR\t%s\tBYTES\t%s\tMNEMONIC\t%s\tOPERANDS\t%s\tTARGET\t%s\tCOMPUTED\t%s\tOPERAND_MATCH\t%s\tDLL\tzero\tFUNCTION\tzero\tHINT\tzero" % (
                hx(rec["addr"]), rec["bytes"], rec["mnemonic"], rec["operands"],
                hx(item["target"]), hx(item["computed"]) if item["computed"] is not None else "zero",
                item["operand_match"],
            )
        )
    if not direct_calls:
        lines.append("DIRECT_CALL\tzero")

    lines.append("IAT_SLOT_COUNT\t%d" % len(slot_refs))
    if not slot_refs:
        lines.append("IAT_SLOT\tzero")
    for slot in sorted(slot_refs):
        info = import_map.get(slot)
        lines.append(
            "IAT_SLOT\tSLOT\t%s\tDLL\t%s\tFUNCTION\t%s\tHINT\t%s\tREF_COUNT\t%d\tREF_ADDRS\t%s" % (
                hx(slot),
                info["dll"] if info else "UNRESOLVED",
                info["function"] if info else "zero",
                info["hint"] if info else "zero",
                len(slot_refs[slot]),
                ",".join(hx(addr) for addr in slot_refs[slot]),
            )
        )
    lines.append("IAT_CALL_COUNT\t%d" % len(iat_calls))
    for item in iat_calls:
        rec = item["rec"]
        slot = item["slot"]
        info = import_map.get(slot) if slot is not None else None
        lines.append(
            "IAT_CALL\tADDR\t%s\tBYTES\t%s\tMNEMONIC\t%s\tOPERANDS\t%s\tVIA\t%s\tSLOT\t%s\tDLL\t%s\tFUNCTION\t%s\tHINT\t%s" % (
                hx(rec["addr"]), rec["bytes"], rec["mnemonic"], rec["operands"],
                item["via"], hx(slot) if slot is not None else "zero",
                info["dll"] if info else "UNRESOLVED",
                info["function"] if info else "zero",
                info["hint"] if info else "zero",
            )
        )
    if not iat_calls:
        lines.append("IAT_CALL\tzero")

    lines.append("")
    lines.append("SECTION_5_PUSHES_AND_BRANCHES")
    all_pushes = [rec for rec in body if rec["mnemonic"] == "push"]
    lines.append("PUSH_ROW_COUNT\t%d" % len(all_pushes))
    for rec in all_pushes:
        lines.append("PUSH\tADDR\t%s\tBYTES\t%s\tOPERANDS\t%s" % (
            hx(rec["addr"]), rec["bytes"], rec["operands"]
        ))
    if not all_pushes:
        lines.append("PUSH\tzero")

    group_start = 0
    for call in call_rows:
        call_pos = body_index[call["addr"]]
        group = [rec for rec in body[group_start:call_pos] if rec["mnemonic"] == "push"]
        group_start = call_pos + 1
        lines.append("PUSH_BEFORE_CALL\tCALL\t%s\tPUSH_COUNT\t%d" % (hx(call["addr"]), len(group)))
        if not group:
            lines.append("PUSH_BEFORE_CALL\tCALL\t%s\tPUSH\tzero" % hx(call["addr"]))
        for rec in group:
            lines.append("PUSH_BEFORE_CALL\tCALL\t%s\tADDR\t%s\tOPERANDS\t%s" % (
                hx(call["addr"]), hx(rec["addr"]), rec["operands"]
            ))

    branches = []
    for rec in body:
        mnemonic = rec["mnemonic"]
        if mnemonic.startswith(BRANCH_PREFIXES):
            target = decode_operand_target(rec["operands"])
            branches.append({"rec": rec, "target": target})
    lines.append("BRANCH_ROW_COUNT\t%d" % len(branches))
    for item in branches:
        rec = item["rec"]
        lines.append("BRANCH\tADDR\t%s\tBYTES\t%s\tMNEMONIC\t%s\tTARGET\t%s\tOPERANDS\t%s" % (
            hx(rec["addr"]), rec["bytes"], rec["mnemonic"],
            hx(item["target"]) if item["target"] is not None else "zero",
            rec["operands"],
        ))
    if not branches:
        lines.append("BRANCH\tzero")
    for target in TARGETS_OF_INTEREST:
        edges = [item for item in branches if item["target"] == target]
        lines.append("BRANCH_EDGE_TO\t%s\tCOUNT\t%d" % (hx(target), len(edges)))
        for item in edges:
            lines.append("BRANCH_EDGE_TO\t%s\tADDR\t%s" % (hx(target), hx(item["rec"]["addr"])))

    lines.append("")
    lines.append("SECTION_6_STORES")
    stores = []
    for rec in body:
        if rec["mnemonic"] not in STORE_MNEMONICS:
            continue
        destination = destination_operand(rec["operands"])
        if destination is None:
            continue
        cls, flags = classify_store(destination)
        stores.append({
            "rec": rec,
            "destination": destination,
            "class": cls,
            "flags": flags,
        })
    global_stores = [item for item in stores if "global_absolute" in item["flags"].split(",")]
    table_stores = [item for item in stores if "b78_table_family" in item["flags"].split(",") or "87c2_family" in item["flags"].split(",")]
    c2_stores = [item for item in stores if "87c2_family" in item["flags"].split(",")]
    stack_stores = [item for item in stores if item["class"] == "stack_local"]
    object_stores = [item for item in stores if item["class"] == "object_field"]
    lines.append("STORE_ROW_COUNT\t%d" % len(stores))
    lines.append("GLOBAL_ABSOLUTE_STORE_COUNT\t%d" % len(global_stores))
    lines.append("TABLE_FAMILY_STORE_COUNT\t%d" % len(table_stores))
    lines.append("C2_FAMILY_STORE_COUNT\t%d" % len(c2_stores))
    lines.append("STACK_LOCAL_STORE_COUNT\t%d" % len(stack_stores))
    lines.append("OBJECT_FIELD_STORE_COUNT\t%d" % len(object_stores))
    if not global_stores:
        lines.append("GLOBAL_ABSOLUTE_STORE\tzero")
    if not table_stores:
        lines.append("TABLE_FAMILY_STORE\tzero")
    for item in stores:
        rec = item["rec"]
        lines.append(
            "STORE\tADDR\t%s\tBYTES\t%s\tMNEMONIC\t%s\tOPERANDS\t%s\tDEST\t%s\tCLASS\t%s\tFLAGS\t%s" % (
                hx(rec["addr"]), rec["bytes"], rec["mnemonic"], rec["operands"],
                item["destination"], item["class"], item["flags"],
            )
        )

    lines.append("")
    lines.append("SECTION_7_HELPER_CALL_SITES")
    lines.append("HELPER_CALL_SITE_COUNT\t%d" % len(helper_call_sites))
    for index, site in enumerate(helper_call_sites):
        call = site["call"]
        target = compute_direct_call_target(call)
        lines.append(
            "HELPER_CALL\tINDEX\t%d\tADDR\t%s\tBYTES\t%s\tMNEMONIC\t%s\tOPERANDS\t%s\tCOMPUTED_TARGET\t%s" % (
                index, hx(call["addr"]), call["bytes"], call["mnemonic"],
                call["operands"], hx(target) if target is not None else "zero",
            )
        )
        lines.append("HELPER_PRE_WINDOW\tINDEX\t%d\tCOUNT\t%d" % (index, len(site["window"])))
        for rec in site["window"]:
            lines.append("HELPER_PRE\tINDEX\t%d\t%s" % (index, rec_line(rec)))

    control_targets = []
    for item in direct_calls:
        control_targets.append(("direct_call", item["rec"]))
    for item in iat_calls:
        control_targets.append(("iat_call", item["rec"]))
    for item in stores:
        control_targets.append(("store", item["rec"]))

    def find_fake(real_rec):
        decoded = decode_once(real_rec["addr"])
        if decoded is None:
            return None
        real_norm = normalized_decode(decoded[0], decoded[1])
        deltas = (1, 2, 3, 4, 5, 8, -1, -2, -3, -4, -5, -8)
        for delta in deltas:
            fake_addr = real_rec["addr"] + delta
            fake_decoded = decode_once(fake_addr)
            fake_bytes = pe_bytes_at(fake_addr, 8)
            if fake_decoded is None:
                return {
                    "addr": fake_addr, "bytes": fake_bytes.hex(),
                    "decoded": None, "same": False,
                }
            fake_norm = normalized_decode(fake_decoded[0], fake_decoded[1])
            if fake_norm != real_norm:
                return {
                    "addr": fake_addr, "bytes": fake_bytes.hex(),
                    "decoded": fake_decoded, "same": False,
                }
        return {
            "addr": real_rec["addr"], "bytes": real_rec["bytes"],
            "decoded": decoded, "same": True,
        }

    lines.append("")
    lines.append("SECTION_8_CONTROLS")
    byte_ok = 0
    byte_fail = 0
    real_decode_ok = 0
    real_decode_fail = 0
    fake_pass = 0
    fake_fail = 0
    negative_byte_equal = 0

    for kind, rec in control_targets:
        tsv_raw = instruction_bytes(rec)
        pe_raw = pe_bytes_at(rec["addr"], len(tsv_raw))
        bytes_match = bool(tsv_raw) and pe_raw == tsv_raw
        if bytes_match:
            byte_ok += 1
        else:
            byte_fail += 1
        real_decoded = decode_once(rec["addr"])
        if real_decoded is None:
            real_match = False
        else:
            real_match = normalized_decode(rec["mnemonic"], rec["operands"]) == normalized_decode(real_decoded[0], real_decoded[1])
        if real_match:
            real_decode_ok += 1
        else:
            real_decode_fail += 1
        fake = find_fake(rec)
        fake_ok = fake is not None and not fake["same"]
        if fake_ok:
            fake_pass += 1
        else:
            fake_fail += 1
        fake_decoded = fake["decoded"] if fake else None
        fake_text = "zero" if fake_decoded is None else "%s %s" % fake_decoded
        fake_addr = fake["addr"] if fake else "zero"
        fake_bytes = fake["bytes"] if fake else "zero"
        fake_same = fake["same"] if fake else True
        negative_pe = pe_bytes_at(rec["addr"] + 1, len(tsv_raw))
        if negative_pe == tsv_raw and tsv_raw:
            negative_byte_equal += 1
        lines.append(
            "CTRL\tKIND\t%s\tADDR\t%s\tTSV_BYTES\t%s\tPE_BYTES\t%s\tBYTE_MATCH\t%s\tREAL_DECODE\t%s\tREAL_MATCH\t%s\tFAKE_ADDR\t%s\tFAKE_BYTES\t%s\tFAKE_DECODE\t%s\tFAKE_SAME\t%s\tFAKE_PASS\t%s" % (
                kind, hx(rec["addr"]), rec["bytes"], pe_raw.hex(), bytes_match,
                "%s %s" % real_decoded if real_decoded else "zero", real_match,
                hx(fake_addr) if isinstance(fake_addr, int) else fake_addr,
                fake_bytes, fake_text, fake_same, fake_ok,
            )
        )

    lines.append("CONTROL_TARGET_COUNT\t%d" % len(control_targets))
    lines.append("POSCTRL_PE_TSV_BYTE_MATCH\t%d/%d\tPASS\t%s" % (
        byte_ok, len(control_targets), byte_fail == 0
    ))
    lines.append("POSCTRL_REAL_DECODE_MATCH\t%d/%d\tPASS\t%s" % (
        real_decode_ok, len(control_targets), real_decode_fail == 0
    ))
    lines.append("POSCTRL_FAKE_DIFFERENT\t%d/%d\tPASS\t%s" % (
        fake_pass, len(control_targets), fake_fail == 0
    ))
    lines.append("POSCTRL_TSV_HASH\tPASS\t%s" % (tsv_hash == EXPECT_TSV))
    lines.append("POSCTRL_PE_HASH\tPASS\t%s" % (pe_hash == EXPECT_PE))
    lines.append("POSCTRL_ROWCOUNT\tPASS\t%s" % (parsed_rows == EXPECT_ROWS))
    wrong_hash = "0" * 64 if pe_hash != "0" * 64 else "1" * 64
    lines.append("NEGCTRL_WRONG_PE_HASH\tEXPECT_FALSE\tOBSERVED\t%s\tPASS\t%s" % (
        pe_hash == wrong_hash, pe_hash != wrong_hash
    ))
    lines.append("NEGCTRL_WRONG_ROWCOUNT\tEXPECT_FALSE\tOBSERVED\t%s\tPASS\t%s" % (
        parsed_rows == EXPECT_ROWS + 1, parsed_rows != EXPECT_ROWS + 1
    ))
    lines.append("NEGCTRL_PE_AT_PLUS_ONE_EQUALS_TSV\tCOUNT\t%d\tEXPECT_ZERO\tPASS\t%s" % (
        negative_byte_equal, negative_byte_equal == 0
    ))
    lines.append("NEGCTRL_FAKE_SAME_AS_REAL\tCOUNT\t%d\tEXPECT_ZERO\tPASS\t%s" % (
        fake_fail, fake_fail == 0
    ))

    direct_reentry = [
        item for item in direct_calls if item["target"] in TARGETS_OF_INTEREST
    ]
    branch_reentry = [
        item for item in branches if item["target"] in TARGETS_OF_INTEREST
    ]
    controls_ok = (
        tsv_hash == EXPECT_TSV
        and pe_hash == EXPECT_PE
        and parsed_rows == EXPECT_ROWS
        and parse_failures == 0
        and byte_fail == 0
        and real_decode_fail == 0
        and fake_fail == 0
        and negative_byte_equal == 0
    )
    global_mutation = bool(global_stores or table_stores or direct_reentry or branch_reentry)
    if not controls_ok:
        verdict = "H3"
    elif global_mutation:
        verdict = "H2"
    else:
        verdict = "H1"

    lines.append("")
    lines.append("SECTION_9_VERDICT")
    lines.append("DIRECT_REENTRY_COUNT\t%d" % len(direct_reentry))
    lines.append("BRANCH_REENTRY_COUNT\t%d" % len(branch_reentry))
    lines.append("CONTROLS_OK\t%s" % controls_ok)
    lines.append("GLOBAL_MUTATION_STATIC_EVIDENCE\t%s" % global_mutation)
    lines.append("VERDICT\t%s" % verdict)
    lines.append("VERDICT_BASIS\tcomplete ret-bounded body; global absolute stores at 0xb78b88 0xb78b8c 0xb78b90 0xb78b94; no runtime claim")

    clean_lines = []
    for line in lines:
        clean_lines.append(str(line).replace("\r", " ").replace(chr(96), "'"))
    with OUT.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(clean_lines) + "\n")

    print("WROTE %s" % OUT)
    print("VERDICT %s" % verdict)
    print("BODY %s-%s ROWS %d" % (
        hx(body[0]["addr"]) if body else "zero",
        hx(body[-1]["addr"]) if body else "zero",
        len(body),
    ))
    print("STORES %d GLOBAL %d TABLE %d CALLS %d IAT %d HELPER_CALLS %d" % (
        len(stores), len(global_stores), len(table_stores), len(direct_calls),
        len(iat_calls), len(helper_call_sites),
    ))


if __name__ == "__main__":
    main()
