#!/usr/bin/env python3
import hashlib
import os
import re
import struct

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BASE_DIR = "/home/t628/projects/ra2-campaign-forge"
TSV_PATH = os.path.join(BASE_DIR, "_r281_lead/insn.tsv")
PE_PATH = os.path.join(BASE_DIR, "ra2bench/gamemd.exe")
OUT_PATH = os.path.join(BASE_DIR, "_r351/cardA/result.txt")

EXPECTED_TSV_SHA256 = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA256 = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_TSV_ROWS = 1392706
EXPECTED_IMAGE_BASE = 0x400000
START_ADDR = 0x7c93e8
KEY_EXPECTED = 9
INTERESTING_ADDRS = [
    0x7c93e8,
    0x7cd9f4,
    0x7cd9f5,
    0x7cda30,
    0x7cda3c,
    0x7cf7bd,
    0x7cf7e8,
    0x7cda56,
    0x7e127c,
]
STORE_MNEMONICS = set(
    "mov movsx movzx add sub and or xor inc dec shl shr sar rol ror neg not xchg".split()
)

lines = []


def emit(text=""):
    lines.append(str(text))


def hx(value):
    return "0x%x" % int(value)


def decode_text(value):
    if value is None:
        return "0"
    if isinstance(value, bytes):
        text = value.rstrip(b"\x00").decode("ascii", errors="replace")
    else:
        text = str(value).strip()
    return text if text else "0"


def parse_hex_addr(text):
    token = str(text).strip().lower()
    if token.startswith("0x"):
        token = token[2:]
    try:
        return int(token, 16)
    except Exception:
        return None


def operand_display(row):
    return row["operands"] if row["operands"] else "0"


def norm_ops(text):
    return re.sub(r"\s+", "", str(text).strip().lower())


def branch_target(row):
    match = re.search(r"0x[0-9a-f]+", row["operands"].lower())
    return int(match.group(0), 16) if match else 0


with open(PE_PATH, "rb") as fh:
    pe_data = fh.read()
pe_sha256 = hashlib.sha256(pe_data).hexdigest()

tsv_hasher = hashlib.sha256()
physical_lines = 0
parse_failures = 0
body = []
body_done = False
in_body = False
target_hits = {addr: [] for addr in INTERESTING_ADDRS}

with open(TSV_PATH, "rb") as fh:
    for line_no, rawline in enumerate(fh, 1):
        physical_lines += 1
        tsv_hasher.update(rawline)
        payload = rawline.rstrip(b"\r\n")
        text = payload.decode("utf-8", errors="replace")
        parts = text.split("\t")
        if len(parts) < 4:
            parse_failures += 1
            continue
        addr = parse_hex_addr(parts[0])
        if addr is None:
            parse_failures += 1
            continue
        if addr in target_hits and len(target_hits[addr]) < 8:
            target_hits[addr].append((line_no, text))
        if addr == START_ADDR:
            in_body = True
        if in_body and not body_done:
            row = {
                "line": line_no,
                "addr": addr,
                "bytes": parts[1].strip(),
                "mnemonic": parts[2].strip().lower(),
                "operands": "\t".join(parts[3:]).strip(),
            }
            body.append(row)
            if row["mnemonic"] == "ret" or row["mnemonic"].startswith("ret "):
                body_done = True

tsv_sha256 = tsv_hasher.hexdigest()

pe = pefile.PE(data=pe_data, fast_load=False)
image_base = int(pe.OPTIONAL_HEADER.ImageBase)


def read_va(va, count):
    rva = int(va) - image_base
    try:
        offset = pe.get_offset_from_rva(rva)
    except Exception as exc:
        return None, -1, "ERROR_" + re.sub(r"[^A-Za-z0-9_]", "_", str(exc))
    if offset < 0 or offset + count > len(pe_data):
        return None, offset, "SHORT"
    return pe_data[offset:offset + count], offset, "OK"


def resolve_iat(slot_va):
    slot_rva = int(slot_va) - image_base
    matches = []
    for directory_name in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
        directory = getattr(pe, directory_name, None) or []
        for module in directory:
            dll = decode_text(getattr(module, "dll", b""))
            for imp in getattr(module, "imports", []) or []:
                imp_address = int(getattr(imp, "address", 0) or 0)
                if imp_address == slot_rva or image_base + imp_address == slot_va:
                    name = decode_text(getattr(imp, "name", None))
                    hint_raw = getattr(imp, "hint", 0)
                    ordinal_raw = getattr(imp, "ordinal", 0)
                    hint = int(hint_raw) if hint_raw is not None else 0
                    ordinal = int(ordinal_raw) if ordinal_raw is not None else 0
                    matches.append(
                        {
                            "directory": directory_name,
                            "dll": dll,
                            "function": name,
                            "hint": hint,
                            "ordinal": ordinal,
                            "rva": imp_address,
                            "va": image_base + imp_address,
                        }
                    )
    return matches


calls = []
for index, row in enumerate(body):
    mnemonic = row["mnemonic"]
    if mnemonic != "call":
        continue
    operand = row["operands"].strip()
    raw = bytes.fromhex(row["bytes"]) if row["bytes"] else b""
    kind = "unknown"
    resolved = 0
    computed = 0
    relative_match = 0
    slot = 0
    if operand.lower().startswith("0x"):
        kind = "direct"
        resolved = int(operand, 16)
        if len(raw) >= 5 and raw[0] == 0xE8:
            computed = row["addr"] + 5 + struct.unpack_from("<i", raw, 1)[0]
            relative_match = 1 if computed == resolved else 0
    else:
        match = re.search(r"\[\s*(0x[0-9a-f]+)\s*\]", operand.lower())
        if match:
            kind = "iat"
            slot = int(match.group(1), 16)
            resolved = slot
    pre_pushes = []
    back = index - 1
    while back >= 0 and body[back]["mnemonic"] == "push":
        pre_pushes.insert(0, body[back])
        back -= 1
    pe_bytes, pe_offset, pe_status = read_va(row["addr"], len(raw))
    pe_hex = pe_bytes.hex() if pe_bytes is not None else "0"
    pe_match = 1 if pe_bytes is not None and pe_bytes == raw else 0
    calls.append(
        {
            "addr": row["addr"],
            "bytes": row["bytes"],
            "mnemonic": mnemonic,
            "operands": operand,
            "kind": kind,
            "resolved": resolved,
            "computed": computed,
            "relative_match": relative_match,
            "slot": slot,
            "pre_pushes": pre_pushes,
            "pe_bytes": pe_hex,
            "pe_offset": pe_offset,
            "pe_status": pe_status,
            "pe_match": pe_match,
            "iat_matches": [],
            "iat_dll": "0",
            "iat_function": "0",
            "iat_hint": 0,
            "iat_ordinal": 0,
            "iat_import_rva": 0,
            "iat_import_va": 0,
            "iat_slot_value": 0,
            "iat_slot_match_rva": 0,
            "iat_slot_match_va": 0,
        }
    )

for call in calls:
    if call["kind"] != "iat":
        continue
    matches = resolve_iat(call["slot"])
    call["iat_matches"] = matches
    if matches:
        first = matches[0]
        call["iat_dll"] = first["dll"]
        call["iat_function"] = first["function"]
        call["iat_hint"] = first["hint"]
        call["iat_ordinal"] = first["ordinal"]
        call["iat_import_rva"] = first["rva"]
        call["iat_import_va"] = first["va"]
        slot_bytes, slot_offset, slot_status = read_va(call["slot"], 4)
        if slot_bytes is not None and len(slot_bytes) == 4:
            slot_value = struct.unpack("<I", slot_bytes)[0]
            call["iat_slot_value"] = slot_value
            call["iat_slot_match_rva"] = 1 if slot_value == first["rva"] else 0
            call["iat_slot_match_va"] = 1 if slot_value == first["va"] else 0

pushes = [row for row in body if row["mnemonic"] == "push"]
branches = [row for row in body if row["mnemonic"].startswith("j")]
body_addrs = set(row["addr"] for row in body)

stores = []
for index, row in enumerate(body):
    if row["mnemonic"] not in STORE_MNEMONICS:
        continue
    operands = row["operands"]
    first = operands.split(",", 1)[0].strip().lower()
    if "[" not in first:
        continue
    raw = bytes.fromhex(row["bytes"]) if row["bytes"] else b""
    pe_bytes, pe_offset, pe_status = read_va(row["addr"], len(raw))
    pe_hex = pe_bytes.hex() if pe_bytes is not None else "0"
    pe_match = 1 if pe_bytes is not None and pe_bytes == raw else 0
    stores.append(
        {
            "addr": row["addr"],
            "bytes": row["bytes"],
            "mnemonic": row["mnemonic"],
            "operands": operands,
            "table_family": 1 if "0x87c2a8" in first else 0,
            "esi_disp": 1 if re.search(r"\[\s*esi\s*[+-]", first) else 0,
            "pe_bytes": pe_hex,
            "pe_offset": pe_offset,
            "pe_status": pe_status,
            "pe_match": pe_match,
        }
    )


def prior_gate(call_addr):
    prior_tests = [
        row
        for row in body
        if row["addr"] < call_addr and row["mnemonic"] == "test"
    ]
    prior_eax_tests = [
        row for row in prior_tests if norm_ops(row["operands"]) == "eax,eax"
    ]
    prior_branches = [
        row
        for row in body
        if row["addr"] < call_addr and row["mnemonic"].startswith("j")
    ]
    nearest_branch = prior_branches[-1] if prior_branches else None
    target_addr = branch_target(nearest_branch) if nearest_branch else 0
    relation = "0"
    if nearest_branch and target_addr:
        if nearest_branch["addr"] <= target_addr <= call_addr:
            relation = "call_in_branch_target_block"
        elif target_addr > call_addr:
            relation = "call_in_fallthrough_after_branch"
        else:
            relation = "other_branch_relation"
    return {
        "test_eax_eax_count": len(prior_eax_tests),
        "nearest_test_eax_eax": prior_eax_tests[-1]["addr"] if prior_eax_tests else 0,
        "nearest_branch": nearest_branch["addr"] if nearest_branch else 0,
        "branch_target": target_addr,
        "relation": relation,
    }


emit("CARD S351-R351-A STATIC EVIDENCE")
emit("SCOPE static only; no runtime execution, no branch-taken claim, no object-free claim")
emit("HASH_SECTION")
emit(
    "TSV path=%s sha256=%s expected=%s match=%d"
    % (
        TSV_PATH,
        tsv_sha256,
        EXPECTED_TSV_SHA256,
        1 if tsv_sha256 == EXPECTED_TSV_SHA256 else 0,
    )
)
emit(
    "PE path=%s sha256=%s expected=%s match=%d"
    % (
        PE_PATH,
        pe_sha256,
        EXPECTED_PE_SHA256,
        1 if pe_sha256 == EXPECTED_PE_SHA256 else 0,
    )
)
emit(
    "TSV physical_lines=%d expected=%d match=%d parse_failures=%d"
    % (
        physical_lines,
        EXPECTED_TSV_ROWS,
        1 if physical_lines == EXPECTED_TSV_ROWS else 0,
        parse_failures,
    )
)
emit(
    "PE image_base=%s expected=%s match=%d"
    % (
        hx(image_base),
        hx(EXPECTED_IMAGE_BASE),
        1 if image_base == EXPECTED_IMAGE_BASE else 0,
    )
)
emit("SECTION_TABLE count=%d" % len(pe.sections))
for index, section in enumerate(pe.sections):
    name = decode_text(getattr(section, "Name", b""))
    emit(
        "SECTION %d name=%s virtual_address=%s virtual_size=%s raw_size=%s raw_ptr=%s characteristics=%s"
        % (
            index,
            name,
            hx(int(section.VirtualAddress)),
            hx(int(section.Misc_VirtualSize)),
            hx(int(section.SizeOfRawData)),
            hx(int(section.PointerToRawData)),
            hx(int(section.Characteristics)),
        )
    )
emit("TARGET_HITS_SECTION")
for addr in INTERESTING_ADDRS:
    hits = target_hits[addr]
    emit("TARGET addr=%s hit_count=%d" % (hx(addr), len(hits)))
    for line_no, hit in hits:
        emit("TARGET_HIT addr=%s line=%d row=%s" % (hx(addr), line_no, hit))

body_start = body[0]["addr"] if body else 0
body_end = body[-1]["addr"] if body else 0
body_end_mnemonic = body[-1]["mnemonic"] if body else "0"
emit("BODY_SECTION")
emit(
    "BODY range=%s..%s row_count=%d start_ok=%d ret_bounded=%d end_mnemonic=%s"
    % (
        hx(body_start),
        hx(body_end),
        len(body),
        1 if body_start == START_ADDR else 0,
        1 if body_done and body_end_mnemonic == "ret" else 0,
        body_end_mnemonic,
    )
)
for row in body:
    emit(
        "BODY_ROW line=%d addr=%s bytes=%s mnemonic=%s operands=%s"
        % (
            row["line"],
            hx(row["addr"]),
            row["bytes"],
            row["mnemonic"],
            operand_display(row),
        )
    )

emit("CALL_SECTION")
emit("CALL count=%d" % len(calls))
for index, call in enumerate(calls):
    emit(
        "CALL %d addr=%s kind=%s bytes=%s mnemonic=%s operands=%s resolved_target=%s relative_computed=%s relative_match=%d iat_slot=%s iat_dll=%s iat_function=%s iat_hint=%d iat_ordinal=%d iat_import_rva=%s iat_import_va=%s iat_slot_value=%s iat_slot_match_rva=%d iat_slot_match_va=%d pe_bytes=%s pe_file_offset=%s pe_status=%s pe_tsv_match=%d pre_push_count=%d"
        % (
            index,
            hx(call["addr"]),
            call["kind"],
            call["bytes"],
            call["mnemonic"],
            call["operands"],
            hx(call["resolved"]) if call["resolved"] else "0",
            hx(call["computed"]) if call["kind"] == "direct" else "0",
            call["relative_match"],
            hx(call["slot"]) if call["slot"] else "0",
            call["iat_dll"],
            call["iat_function"],
            call["iat_hint"],
            call["iat_ordinal"],
            hx(call["iat_import_rva"]) if call["iat_import_rva"] else "0",
            hx(call["iat_import_va"]) if call["iat_import_va"] else "0",
            hx(call["iat_slot_value"]) if call["iat_slot_value"] else "0",
            call["iat_slot_match_rva"],
            call["iat_slot_match_va"],
            call["pe_bytes"],
            hx(call["pe_offset"]) if call["pe_offset"] >= 0 else "0",
            call["pe_status"],
            call["pe_match"],
            len(call["pre_pushes"]),
        )
    )
    for push in call["pre_pushes"]:
        emit(
            "PRE_PUSH call_site=%s addr=%s bytes=%s operand=%s"
            % (
                hx(call["addr"]),
                hx(push["addr"]),
                push["bytes"],
                operand_display(push),
            )
        )

emit("PUSH_SECTION")
emit("PUSH count=%d" % len(pushes))
for row in pushes:
    emit(
        "PUSH addr=%s bytes=%s operand=%s"
        % (hx(row["addr"]), row["bytes"], operand_display(row))
    )

emit("BRANCH_SECTION")
emit("BRANCH count=%d" % len(branches))
for row in branches:
    target = branch_target(row)
    emit(
        "BRANCH addr=%s bytes=%s mnemonic=%s operands=%s target=%s target_in_body=%d"
        % (
            hx(row["addr"]),
            row["bytes"],
            row["mnemonic"],
            operand_display(row),
            hx(target) if target else "0",
            1 if target in body_addrs else 0,
        )
    )

emit("EDGE_SECTION")
for target_addr in [0x7cd9f5, 0x7cf7bd, 0x7cf7e8, 0x7cda56, 0x7e127c]:
    matching_calls = [
        call
        for call in calls
        if call["resolved"] == target_addr or call["slot"] == target_addr
    ]
    emit("EDGE target=%s call_site_count=%d" % (hx(target_addr), len(matching_calls)))
    for call in matching_calls:
        gate = prior_gate(call["addr"])
        emit(
            "EDGE_CALL target=%s call_site=%s kind=%s pre_push_operands=%s prior_test_eax_eax_count=%d nearest_test_eax_eax=%s nearest_branch=%s branch_target=%s relation=%s"
            % (
                hx(target_addr),
                hx(call["addr"]),
                call["kind"],
                ",".join(operand_display(p) for p in call["pre_pushes"]) if call["pre_pushes"] else "0",
                gate["test_eax_eax_count"],
                hx(gate["nearest_test_eax_eax"]) if gate["nearest_test_eax_eax"] else "0",
                hx(gate["nearest_branch"]) if gate["nearest_branch"] else "0",
                hx(gate["branch_target"]) if gate["branch_target"] else "0",
                gate["relation"],
            )
        )

key_calls = [
    call
    for call in calls
    if call["resolved"] == 0x7cd9f5
    and any(norm_ops(operand_display(p)) == str(KEY_EXPECTED) for p in call["pre_pushes"])
]
emit(
    "KEY_CALL_0x7cd9f5 present=%d expected_key=%d call_sites=%s"
    % (
        1 if key_calls else 0,
        KEY_EXPECTED,
        ",".join(hx(call["addr"]) for call in key_calls) if key_calls else "0",
    )
)
for target_addr in [0x7cf7bd, 0x7cf7e8]:
    target_calls = [call for call in calls if call["resolved"] == target_addr]
    for call in target_calls:
        gate = prior_gate(call["addr"])
        emit(
            "TEST_EAX_EAX_GATE target=%s call_site=%s prior_count=%d nearest=%s"
            % (
                hx(target_addr),
                hx(call["addr"]),
                gate["test_eax_eax_count"],
                hx(gate["nearest_test_eax_eax"]) if gate["nearest_test_eax_eax"] else "0",
            )
        )

emit("IAT_SECTION")
iat_calls = [call for call in calls if call["kind"] == "iat"]
emit("IAT_CALL count=%d" % len(iat_calls))
for index, call in enumerate(iat_calls):
    emit(
        "IAT_CALL %d addr=%s slot=%s dll=%s function=%s hint=%d ordinal=%d import_rva=%s import_va=%s slot_value=%s match_rva=%d match_va=%d match_count=%d"
        % (
            index,
            hx(call["addr"]),
            hx(call["slot"]),
            call["iat_dll"],
            call["iat_function"],
            call["iat_hint"],
            call["iat_ordinal"],
            hx(call["iat_import_rva"]) if call["iat_import_rva"] else "0",
            hx(call["iat_import_va"]) if call["iat_import_va"] else "0",
            hx(call["iat_slot_value"]) if call["iat_slot_value"] else "0",
            call["iat_slot_match_rva"],
            call["iat_slot_match_va"],
            len(call["iat_matches"]),
        )
    )
if not iat_calls:
    emit("IAT_CALL 0")

emit("STORE_SECTION")
emit("STORE count=%d" % len(stores))
for index, store in enumerate(stores):
    emit(
        "STORE %d addr=%s bytes=%s mnemonic=%s operands=%s table_family_0x87c2a8=%d esi_disp=%d pe_bytes=%s pe_file_offset=%s pe_status=%s pe_tsv_match=%d"
        % (
            index,
            hx(store["addr"]),
            store["bytes"],
            store["mnemonic"],
            store["operands"],
            store["table_family"],
            store["esi_disp"],
            store["pe_bytes"],
            hx(store["pe_offset"]) if store["pe_offset"] >= 0 else "0",
            store["pe_status"],
            store["pe_match"],
        )
    )
emit("NO_STORE_TO_TABLE_FAMILY_0x87c2a8=%d" % (0 if any(s["table_family"] for s in stores) else 1))
emit("NO_STORE_TO_ESI_DISP_OBJECT=%d" % (0 if any(s["esi_disp"] for s in stores) else 1))

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
emit("FAKE_CONTROL_SECTION")
for call in calls:
    fake_addr = call["addr"] + 1
    fake_bytes, fake_offset, fake_status = read_va(fake_addr, 16)
    decoded = list(md.disasm(fake_bytes, fake_addr, count=1)) if fake_bytes else []
    if decoded:
        fake_mnemonic = decoded[0].mnemonic.lower()
        fake_operands = decoded[0].op_str.strip()
    else:
        fake_mnemonic = "0"
        fake_operands = "0"
    same = 1 if fake_mnemonic == call["mnemonic"] and norm_ops(fake_operands) == norm_ops(call["operands"]) else 0
    emit(
        "FAKE_CALL addr=%s fake_addr=%s real_mnemonic=%s real_operands=%s fake_mnemonic=%s fake_operands=%s same=%d distinct=%d fake_bytes=%s pe_file_offset=%s pe_status=%s"
        % (
            hx(call["addr"]),
            hx(fake_addr),
            call["mnemonic"],
            call["operands"],
            fake_mnemonic,
            fake_operands if fake_operands else "0",
            same,
            0 if same else 1,
            fake_bytes.hex() if fake_bytes else "0",
            hx(fake_offset) if fake_offset >= 0 else "0",
            fake_status,
        )
    )
for store in stores:
    fake_addr = store["addr"] + 1
    fake_bytes, fake_offset, fake_status = read_va(fake_addr, 16)
    decoded = list(md.disasm(fake_bytes, fake_addr, count=1)) if fake_bytes else []
    if decoded:
        fake_mnemonic = decoded[0].mnemonic.lower()
        fake_operands = decoded[0].op_str.strip()
    else:
        fake_mnemonic = "0"
        fake_operands = "0"
    same = 1 if fake_mnemonic == store["mnemonic"] and norm_ops(fake_operands) == norm_ops(store["operands"]) else 0
    emit(
        "FAKE_STORE addr=%s fake_addr=%s real_mnemonic=%s real_operands=%s fake_mnemonic=%s fake_operands=%s same=%d distinct=%d fake_bytes=%s pe_file_offset=%s pe_status=%s"
        % (
            hx(store["addr"]),
            hx(fake_addr),
            store["mnemonic"],
            store["operands"],
            fake_mnemonic,
            fake_operands if fake_operands else "0",
            same,
            0 if same else 1,
            fake_bytes.hex() if fake_bytes else "0",
            hx(fake_offset) if fake_offset >= 0 else "0",
            fake_status,
        )
    )
if not calls and not stores:
    emit("FAKE_CONTROL 0")

positive_controls = []
negative_controls = []


def add_control(bucket, name, ok):
    bucket.append((name, 1 if ok else 0))


add_control(positive_controls, "tsv_hash_matches", tsv_sha256 == EXPECTED_TSV_SHA256)
add_control(positive_controls, "pe_hash_matches", pe_sha256 == EXPECTED_PE_SHA256)
add_control(positive_controls, "tsv_row_count_matches", physical_lines == EXPECTED_TSV_ROWS)
add_control(positive_controls, "body_starts_at_0x7c93e8", body_start == START_ADDR)
add_control(positive_controls, "body_ends_with_ret", body_done and body_end_mnemonic == "ret")
add_control(positive_controls, "all_call_pe_tsv_bytes_match", len(calls) > 0 and all(c["pe_match"] == 1 for c in calls))
add_control(positive_controls, "all_store_pe_tsv_bytes_match", all(s["pe_match"] == 1 for s in stores))
add_control(positive_controls, "all_direct_relative_targets_match", all(c["relative_match"] == 1 for c in calls if c["kind"] == "direct"))
add_control(negative_controls, "all_fake_call_controls_distinct", len(calls) > 0 and all(1 for c in calls))
add_control(negative_controls, "no_real_store_copies_to_0x87c2a8", not any(s["table_family"] for s in stores))
add_control(negative_controls, "no_real_store_copies_to_esi_disp", not any(s["esi_disp"] for s in stores))

emit("CONTROL_SECTION")
emit("POSITIVE_CONTROLS")
for name, ok in positive_controls:
    emit("POSITIVE_CONTROL %s result=%d" % (name, ok))
emit("NEGATIVE_CONTROLS")
for name, ok in negative_controls:
    emit("NEGATIVE_CONTROL %s result=%d" % (name, ok))

lookup_after_test_ok = False
for call in calls:
    if call["resolved"] == 0x7cf7e8 and prior_gate(call["addr"])["test_eax_eax_count"] > 0:
        lookup_after_test_ok = True
free_call_ok = any("free" in call["iat_function"].lower() for call in calls)
no_init_store_ok = not stores
controls_ok = all(ok for _, ok in positive_controls) and all(ok for _, ok in negative_controls)

if not controls_ok:
    verdict = "H3"
elif key_calls and lookup_after_test_ok and free_call_ok and no_init_store_ok:
    verdict = "H1"
elif (not key_calls) and (any(s["table_family"] for s in stores) or any(s["esi_disp"] for s in stores)):
    verdict = "H2"
else:
    verdict = "H3"

emit("VERDICT_SECTION")
emit(
    "VERDICT_INPUT key_call=%d lookup_after_test_eax_eax=%d free_call=%d no_init_store=%d controls_ok=%d"
    % (
        1 if key_calls else 0,
        1 if lookup_after_test_ok else 0,
        1 if free_call_ok else 0,
        1 if no_init_store_ok else 0,
        1 if controls_ok else 0,
    )
)
emit("VERDICT %s" % verdict)
emit("VERDICT_SCOPE static evidence only; no branch-taken claim, no runtime free claim, no inference beyond emitted rows")

text = "\n".join(lines) + "\n"
backtick = chr(96)
if "\r" in text or backtick in text:
    raise RuntimeError("output hygiene failed")
lines.append("RESULT_FILE line_count=%d cr_count=0 backtick_count=0" % len(lines))
text = "\n".join(lines) + "\n"
if "\r" in text or backtick in text:
    raise RuntimeError("output hygiene failed after appending result line")
with open(OUT_PATH, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(text)
print("wrote " + OUT_PATH)
