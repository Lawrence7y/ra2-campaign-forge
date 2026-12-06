#!/usr/bin/env python3
from pathlib import Path
import hashlib
import re
import pefile

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
TSV = ROOT / "_r281_lead" / "insn.tsv"
PE = ROOT / "ra2bench" / "gamemd.exe"
OUTDIR = ROOT / "_r296r" / "cardB"
RESULT = OUTDIR / "result.txt"

EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_TSV_ROWS = 1392706
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE = 0x400000

RANGE_LO = 0x45EB40
RANGE_HI = 0x45EBC0
WRITER_1 = 0x45EB78
WRITER_2 = 0x45EB9A
SLOT0_ENTRIES = (0x4115A0, 0x411650)
VTABLES = (0x7E2104, 0x7E2070, 0x7E2198)
SUCCESSOR = 0x7E2198
WRITER_BYTES = {
    WRITER_1: "c70604217e00",
    WRITER_2: "c70670207e00",
}

TARGET_PATTERNS = {
    target: re.compile(r"(?<![0-9A-Fa-f])" + hex(target) + r"(?![0-9A-Fa-f])")
    for target in VTABLES
}
ESI_SUCCESSOR_WRITE = re.compile(
    r"^\s*dword\s+ptr\s+\[esi\]\s*,\s*0x7e2198\s*$", re.IGNORECASE
)


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_ret(mnemonic, operands):
    low = mnemonic.lower()
    if low in ("ret", "retn", "retf"):
        return True
    return low in ("ret", "retn", "retf") and operands.strip() != ""


def fmt_row(row):
    return (
        "row={row} addr={addr} bytes={bytes} mnemonic={mnemonic} operands={operands}"
    ).format(**row)


def compact_slots(slots):
    slots = sorted(slots)
    if not slots:
        return "none"
    parts = []
    start = previous = slots[0]
    for value in slots[1:]:
        if value == previous + 1:
            previous = value
            continue
        parts.append(str(start) if start == previous else f"{start}-{previous}")
        start = previous = value
    parts.append(str(start) if start == previous else f"{start}-{previous}")
    return ",".join(parts)


range_rows = []
ret_rows_in_range = []
last_ret_before_range = None
next_ret_after_range = None
bodies = {
    entry: {"rows": [], "active": False, "ret_found": False}
    for entry in SLOT0_ENTRIES
}
ref_counts = {
    target: {"total": 0, "by_mnemonic": {}, "rows": []} for target in VTABLES
}
tsv_digest = hashlib.sha256()
row_count = 0
malformed_rows = 0
out_of_order_count = 0
previous_addr = None

with TSV.open("rb") as handle:
    for raw in handle:
        row_count += 1
        tsv_digest.update(raw)
        line = raw.rstrip(b"\r\n")
        fields = line.split(b"\t", 3)
        if len(fields) < 4:
            malformed_rows += 1
            continue
        try:
            addr = int(fields[0], 16)
        except ValueError:
            malformed_rows += 1
            continue
        if previous_addr is not None and addr < previous_addr:
            out_of_order_count += 1
        previous_addr = addr
        bytes_hex = fields[1].decode("ascii", "replace")
        mnemonic = fields[2].decode("utf-8", "replace")
        operands = fields[3].decode("utf-8", "replace")
        row = {
            "row": row_count,
            "addr": hex(addr),
            "bytes": bytes_hex,
            "mnemonic": mnemonic,
            "operands": operands,
            "_addr_int": addr,
        }

        if RANGE_LO <= addr <= RANGE_HI:
            range_rows.append(row)
            if is_ret(mnemonic, operands):
                ret_rows_in_range.append(row)
        elif addr < RANGE_LO and is_ret(mnemonic, operands):
            last_ret_before_range = row
        elif addr > RANGE_HI and is_ret(mnemonic, operands) and next_ret_after_range is None:
            next_ret_after_range = row

        if addr in bodies:
            bodies[addr]["active"] = True
        for entry, body in bodies.items():
            if not body["active"]:
                continue
            body["rows"].append(row)
            if is_ret(mnemonic, operands):
                body["active"] = False
                body["ret_found"] = True

        operand_low = operands.lower()
        for target, pattern in TARGET_PATTERNS.items():
            hits = len(pattern.findall(operand_low))
            if hits:
                record = ref_counts[target]
                record["total"] += hits
                by_mnemonic = record["by_mnemonic"]
                by_mnemonic[mnemonic] = by_mnemonic.get(mnemonic, 0) + hits
                record["rows"].append(
                    {
                        "row": row_count,
                        "addr": hex(addr),
                        "bytes": bytes_hex,
                        "mnemonic": mnemonic,
                        "operands": operands,
                        "refs": hits,
                    }
                )

tsv_sha = tsv_digest.hexdigest()
pe_sha = sha256_file(PE)
pe = pefile.PE(str(PE), fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
sections = []
for section in pe.sections:
    sections.append(
        {
            "name": section.Name.rstrip(b"\x00").decode("ascii", "replace"),
            "virtual_address": hex(section.VirtualAddress),
            "virtual_size": hex(section.Misc_VirtualSize),
            "pointer_to_raw_data": hex(section.PointerToRawData),
            "size_of_raw_data": hex(section.SizeOfRawData),
        }
    )


def va_to_offset(virtual_address):
    rva = virtual_address - image_base
    for section in pe.sections:
        start = section.VirtualAddress
        span = max(section.Misc_VirtualSize, section.SizeOfRawData)
        if start <= rva < start + span:
            delta = rva - start
            if delta >= section.SizeOfRawData:
                raise ValueError(
                    f"virtual address {hex(virtual_address)} has no raw bytes"
                )
            return section.PointerToRawData + delta
    raise ValueError(f"virtual address {hex(virtual_address)} is outside all sections")


def nearest_ret_before(address):
    candidates = []
    if last_ret_before_range is not None:
        candidates.append(last_ret_before_range)
    candidates.extend(r for r in ret_rows_in_range if r["_addr_int"] < address)
    return max(candidates, key=lambda r: r["_addr_int"]) if candidates else None


def nearest_ret_after(address):
    candidates = [r for r in ret_rows_in_range if r["_addr_int"] > address]
    if next_ret_after_range is not None:
        candidates.append(next_ret_after_range)
    return min(candidates, key=lambda r: r["_addr_int"]) if candidates else None


def print_row_or_none(row):
    return "none" if row is None else fmt_row(row)


writer_rows = {}
for writer in (WRITER_1, WRITER_2):
    writer_rows[writer] = [
        r for r in range_rows if r["_addr_int"] == writer
    ]

ret_between_writers = [
    r
    for r in ret_rows_in_range
    if WRITER_1 < r["_addr_int"] < WRITER_2
]
function_start = nearest_ret_before(WRITER_1)
function_end = nearest_ret_after(WRITER_2)

anchor_labels = (
    ("writer_0x45eb78", WRITER_1),
    ("writer_0x45eb9a", WRITER_2),
    ("slot0_0x4115a0", 0x4115A0),
    ("slot0_0x411650", 0x411650),
)
anchor_data = {}

vtable_data = {}
with PE.open("rb") as handle:
    for virtual_address in VTABLES:
        offset = va_to_offset(virtual_address)
        handle.seek(offset)
        data = handle.read(48)
        if len(data) != 48:
            raise ValueError(f"short read at {hex(virtual_address)}")
        dwords = [
            int.from_bytes(data[index:index + 4], "little")
            for index in range(0, 48, 4)
        ]
        vtable_data[virtual_address] = {"bytes": data, "dwords": dwords}
    for label, virtual_address in anchor_labels:
        offset = va_to_offset(virtual_address)
        handle.seek(offset)
        aligned = handle.read(12)
        handle.seek(offset + 1)
        plus_one = handle.read(12)
        if len(aligned) != 12 or len(plus_one) != 12:
            raise ValueError(f"short anchor read at {hex(virtual_address)}")
        anchor_data[label] = {
            "addr": virtual_address,
            "aligned": aligned,
            "plus_one": plus_one,
        }

slot0_a = vtable_data[0x7E2104]["dwords"][0]
slot0_b = vtable_data[0x7E2070]["dwords"][0]
equal_slots_1_to_11 = []
for slot in range(1, 12):
    if vtable_data[0x7E2104]["dwords"][slot] == vtable_data[0x7E2070]["dwords"][slot]:
        equal_slots_1_to_11.append(slot)
equal_slots_1_to_7 = all(slot in equal_slots_1_to_11 for slot in range(1, 8))

body_summaries = []
for entry in SLOT0_ENTRIES:
    body = bodies[entry]
    successor_writes = [
        row
        for row in body["rows"]
        if hex(SUCCESSOR) in row["operands"].lower()
        and row["mnemonic"].lower().startswith("mov")
    ]
    esi_writes = [
        row for row in successor_writes if ESI_SUCCESSOR_WRITE.match(row["operands"])
    ]
    body_summaries.append(
        {
            "entry": entry,
            "rows": body["rows"],
            "ret_found": body["ret_found"],
            "capture_active_at_eof": body["active"],
            "successor_writes": successor_writes,
            "esi_writes": esi_writes,
        }
    )

writer_controls = {}
for writer, expected in WRITER_BYTES.items():
    rows = writer_rows[writer]
    writer_controls[writer] = {
        "exists": bool(rows),
        "exact_bytes_match": any(r["bytes"].lower() == expected for r in rows),
    }

anchor_controls = {
    label: data["aligned"] != data["plus_one"]
    for label, data in anchor_data.items()
}
slot0_values_differ = slot0_a != slot0_b
slot0_entries_match_bodies = (
    slot0_a in SLOT0_ENTRIES and slot0_b in SLOT0_ENTRIES
)
slot0_body_controls = all(
    summary["ret_found"] and summary["esi_writes"] for summary in body_summaries
)
no_ret_between_writers = not ret_between_writers
h1_conditions = {
    "slots_1_through_7_equal": equal_slots_1_to_7,
    "slot0_values_differ": slot0_values_differ,
    "slot0_values_match_requested_entries": slot0_entries_match_bodies,
    "both_slot0_bodies_end_in_ret_and_write_successor_to_esi": slot0_body_controls,
    "no_ret_between_the_two_writes": no_ret_between_writers,
    "both_writer_rows_have_expected_bytes": all(
        item["exact_bytes_match"] for item in writer_controls.values()
    ),
}
verdict = "H1" if all(h1_conditions.values()) else "H2"
distinguishing_slots = [
    slot for slot in range(1, 12) if slot in equal_slots_1_to_11
]
distinguishing_observation = (
    f"slots {compact_slots(distinguishing_slots)} of 0x7e2104 and 0x7e2070 are equal; "
    f"slot0 is {hex(slot0_a)} versus {hex(slot0_b)}; "
    f"both slot0 bodies write {hex(SUCCESSOR)} to dword ptr [esi]; "
    f"the two writer rows have {len(ret_between_writers)} intervening ret rows"
)

lines = []
lines.append("[EVIDENCE]")
lines.append(f"card_sha256 = 5b34f3fcbb8ee2cf23cc24a56f9dc0fc1d0147aa7d266e0a12054fd39dbe08d3")
lines.append(f"tsv_path = {TSV}")
lines.append(f"pe_path = {PE}")
lines.append(f"pe_image_base = {hex(IMAGE_BASE)}")
lines.append(f"pe_header_image_base = {hex(image_base)}")
lines.append(f"streaming_pass = one TSV line pass; PE evidence uses bounded seeks")
lines.append("")
lines.append("[PE SECTION MAP]")
for section in sections:
    lines.append(
        "section name={name} virtual_address={virtual_address} virtual_size={virtual_size} "
        "pointer_to_raw_data={pointer_to_raw_data} size_of_raw_data={size_of_raw_data}".format(
            **section
        )
    )
lines.append("")
lines.append(f"[TSV RANGE {hex(RANGE_LO)}..{hex(RANGE_HI)}]")
lines.append(f"row_count = {len(range_rows)}")
for row in range_rows:
    lines.append(fmt_row(row))
lines.append("")
lines.append("[RET BOUNDARIES AROUND THE TWO WRITES]")
lines.append(
    f"last_ret_before_range = {print_row_or_none(last_ret_before_range)}"
)
lines.append(f"ret_rows_in_range_count = {len(ret_rows_in_range)}")
for row in ret_rows_in_range:
    lines.append("ret_in_range " + fmt_row(row))
lines.append(
    f"first_ret_after_range = {print_row_or_none(next_ret_after_range)}"
)
for label, address in (("writer_0x45eb78", WRITER_1), ("writer_0x45eb9a", WRITER_2)):
    lines.append(f"{label}_nearest_ret_before = {print_row_or_none(nearest_ret_before(address))}")
    lines.append(f"{label}_nearest_ret_after = {print_row_or_none(nearest_ret_after(address))}")
lines.append(f"ret_rows_between_writers_count = {len(ret_between_writers)}")
for row in ret_between_writers:
    lines.append("ret_between_writers " + fmt_row(row))
lines.append(f"function_start_boundary = {print_row_or_none(function_start)}")
lines.append(f"function_end_boundary = {print_row_or_none(function_end)}")
lines.append("")
lines.append("[WRITER ROWS]")
for writer in (WRITER_1, WRITER_2):
    lines.append(f"writer={hex(writer)} expected_bytes={WRITER_BYTES[writer]} rows={len(writer_rows[writer])}")
    for row in writer_rows[writer]:
        lines.append(fmt_row(row))
lines.append("")
lines.append("[FIRST 12 PE DWORDS AT EACH VTABLE]")
for virtual_address in VTABLES:
    info = vtable_data[virtual_address]
    lines.append(f"vtable={hex(virtual_address)} pe_offset={hex(va_to_offset(virtual_address))}")
    lines.append(f"bytes48={info['bytes'].hex()}")
    for slot, value in enumerate(info["dwords"]):
        lines.append(f"slot_{slot:02d} = {hex(value)}")
lines.append("")
lines.append("[EXPLICIT EQUALITY MAP 0x7e2104 VERSUS 0x7e2070]")
for slot in range(12):
    value_a = vtable_data[0x7E2104]["dwords"][slot]
    value_b = vtable_data[0x7E2070]["dwords"][slot]
    lines.append(
        f"slot_{slot:02d} {hex(value_a)} {'==' if value_a == value_b else '!='} "
        f"{hex(value_b)} equal={value_a == value_b}"
    )
lines.append(f"equal_slots_1_through_11 = {compact_slots(equal_slots_1_to_11)}")
lines.append(f"slots_1_through_7_all_equal = {equal_slots_1_to_7}")
lines.append("")
lines.append("[SLOT0 FUNCTION BODIES FROM ENTRY THROUGH RET]")
for summary in body_summaries:
    lines.append(f"entry={hex(summary['entry'])} row_count={len(summary['rows'])} ret_found={summary['ret_found']} capture_active_at_eof={summary['capture_active_at_eof']}")
    for row in summary["rows"]:
        lines.append(fmt_row(row))
lines.append("")
lines.append("[ALL 0x7e2198 WRITES INSIDE SLOT0 BODIES]")
for summary in body_summaries:
    lines.append(f"entry={hex(summary['entry'])} mov_reference_count={len(summary['successor_writes'])} dword_ptr_esi_write_count={len(summary['esi_writes'])}")
    for row in summary["successor_writes"]:
        marker = "dword_ptr_esi_write=true" if row in summary["esi_writes"] else "dword_ptr_esi_write=false"
        lines.append(marker + " " + fmt_row(row))
lines.append("")
lines.append("[OPERAND REFERENCE COUNTS OVER WHOLE TSV]")
for target in VTABLES:
    record = ref_counts[target]
    lines.append(f"target={hex(target)} total_operand_references={record['total']}")
    for mnemonic in sorted(record["by_mnemonic"]):
        lines.append(f"  mnemonic={mnemonic} count={record['by_mnemonic'][mnemonic]}")
    lines.append(f"  reference_rows={len(record['rows'])}")
    for ref in record["rows"]:
        lines.append(
            "  row={row} addr={addr} bytes={bytes} mnemonic={mnemonic} operands={operands} refs={refs}".format(
                **ref
            )
        )
lines.append("")
lines.append("[PE ANCHOR BYTES]")
for label, data in anchor_data.items():
    lines.append(
        f"anchor={label} addr={hex(data['addr'])} pe_offset={hex(va_to_offset(data['addr']))} "
        f"aligned12={data['aligned'].hex()} plus1_12={data['plus_one'].hex()} "
        f"aligned_equals_plus1={data['aligned'] == data['plus_one']}"
    )
lines.append("")
lines.append("[CONTROLS]")
for writer, control in writer_controls.items():
    lines.append(
        f"positive writer={hex(writer)} row_exists={control['exists']} "
        f"expected_bytes_match={control['exact_bytes_match']}"
    )
for summary in body_summaries:
    lines.append(
        f"positive slot0={hex(summary['entry'])} ends_in_ret={summary['ret_found']} "
        f"dword_ptr_esi_successor_writes={len(summary['esi_writes'])}"
    )
lines.append(
    f"negative slot0_values_differ={slot0_values_differ} values={hex(slot0_a)},{hex(slot0_b)}"
)
for label, differs in anchor_controls.items():
    lines.append(f"negative anchor={label} plus1_differs_from_aligned={differs}")
lines.append(f"tsv_sha_matches_expected={tsv_sha == EXPECTED_TSV_SHA}")
lines.append(f"tsv_row_count_matches_expected={row_count == EXPECTED_TSV_ROWS}")
lines.append(f"pe_sha_matches_expected={pe_sha == EXPECTED_PE_SHA}")
lines.append(f"tsv_malformed_rows={malformed_rows}")
lines.append(f"tsv_out_of_order_rows={out_of_order_count}")
lines.append("")
lines.append("[VERDICT]")
for name, value in h1_conditions.items():
    lines.append(f"h1_condition {name} = {value}")
lines.append(f"verdict = {verdict}")
lines.append(f"distinguishing_observation = {distinguishing_observation}")
lines.append("verdict_scope = static evidence only; no runtime object identity or dynamic call target is inferred")

evidence_text = "\n".join(lines) + "\n"
evidence_sha = hashlib.sha256(evidence_text.encode("utf-8")).hexdigest()
manifest = []
manifest.append("[HASH MANIFEST]")
manifest.append(
    "result_text_sha256_scope = all bytes above, ending immediately before this manifest header"
)
manifest.append(f"result_text_sha256 = {evidence_sha}")
manifest.append(f"result_text_bytes = {len(evidence_text.encode('utf-8'))}")
manifest.append(f"tsv_sha256 = {tsv_sha}")
manifest.append(f"tsv_expected_sha256 = {EXPECTED_TSV_SHA}")
manifest.append(f"tsv_row_count = {row_count}")
manifest.append(f"tsv_expected_row_count = {EXPECTED_TSV_ROWS}")
manifest.append(f"pe_sha256 = {pe_sha}")
manifest.append(f"pe_expected_sha256 = {EXPECTED_PE_SHA}")
manifest.append("embedded_result_file_sha256 = omitted because the value is self-referential")
manifest_text = "\n".join(manifest) + "\n"
final_text = (evidence_text + manifest_text).replace("\r", "")
RESULT.write_bytes(final_text.encode("utf-8"))
print(f"wrote {RESULT} bytes={len(final_text.encode('utf-8'))} rows={row_count} verdict={verdict}")
print(f"result_text_sha256 = {evidence_sha}")
print(f"tsv_sha256 = {tsv_sha}")
print(f"pe_sha256 = {pe_sha}")
