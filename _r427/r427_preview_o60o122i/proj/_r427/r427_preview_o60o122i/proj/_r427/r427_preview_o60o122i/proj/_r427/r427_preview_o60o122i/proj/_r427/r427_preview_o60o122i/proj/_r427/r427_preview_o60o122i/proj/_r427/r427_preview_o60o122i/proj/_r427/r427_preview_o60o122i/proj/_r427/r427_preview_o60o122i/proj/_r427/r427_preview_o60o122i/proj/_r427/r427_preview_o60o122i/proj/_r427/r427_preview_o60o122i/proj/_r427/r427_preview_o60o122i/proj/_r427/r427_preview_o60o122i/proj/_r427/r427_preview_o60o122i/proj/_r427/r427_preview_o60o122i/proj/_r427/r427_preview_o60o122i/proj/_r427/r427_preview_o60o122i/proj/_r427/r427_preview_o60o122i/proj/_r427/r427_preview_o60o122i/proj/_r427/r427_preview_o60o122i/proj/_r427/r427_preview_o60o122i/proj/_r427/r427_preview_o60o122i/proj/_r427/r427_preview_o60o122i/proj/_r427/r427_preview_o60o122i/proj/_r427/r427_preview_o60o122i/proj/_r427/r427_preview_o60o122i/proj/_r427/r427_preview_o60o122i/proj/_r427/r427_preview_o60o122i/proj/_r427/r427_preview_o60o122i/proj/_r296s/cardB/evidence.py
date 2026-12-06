import hashlib
import os
import struct

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT_DIR = "/home/t628/projects/ra2-campaign-forge/_r296s/cardB"
RESULT = os.path.join(OUT_DIR, "result.txt")

EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_ROWS = 1392706
IMAGE_BASE = 0x400000
VTABLE = 0x7E2198
EXPECTED_WRITES = [
    0x4115A9,
    0x4115D9,
    0x41165F,
    0x4AEC70,
    0x4BA709,
    0x4C1B2B,
    0x5FF593,
    0x5FF715,
    0x753A3A,
    0x753ABA,
]
ESI_WRITES = [0x4115A9, 0x4115D9, 0x41165F]
GLOBAL_TARGETS = [0xB2D928, 0xB2D7F0]
OTHER_PE_ANCHORS = [
    0x4AEC70,
    0x4BA709,
    0x4C1B2B,
    0x5FF593,
    0x5FF715,
    0x753A3A,
    0x753ABA,
]


def hx(value):
    return "0x%x" % value


BACKTICK = chr(96)


def clean(text):
    return text.replace("\r", "").replace(BACKTICK, "'")


def u16(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def read_pe_layout(pe_path):
    sections = []
    with open(pe_path, "rb") as handle:
        dos = handle.read(0x40)
        if len(dos) < 0x40 or dos[:2] != b"MZ":
            raise RuntimeError("missing MZ signature")
        pe_offset = u32(dos, 0x3C)
        handle.seek(pe_offset)
        nt = handle.read(24)
        if len(nt) < 24 or nt[:4] != b"PE\0\0":
            raise RuntimeError("missing PE signature")
        section_count = u16(nt, 6)
        optional_size = u16(nt, 20)
        optional = handle.read(optional_size)
        if len(optional) < optional_size:
            raise RuntimeError("short optional header")
        magic = u16(optional, 0)
        if magic != 0x10B:
            raise RuntimeError("unexpected PE magic 0x%x" % magic)
        size_of_headers = u32(optional, 60)
        section_table_offset = pe_offset + 24 + optional_size
        handle.seek(section_table_offset)
        table = handle.read(section_count * 40)
        if len(table) < section_count * 40:
            raise RuntimeError("short section table")
        for index in range(section_count):
            base = index * 40
            name = table[base:base + 8].rstrip(b"\0").decode("ascii", "replace")
            virtual_size = u32(table, base + 8)
            virtual_address = u32(table, base + 12)
            raw_size = u32(table, base + 16)
            raw_offset = u32(table, base + 20)
            sections.append({
                "index": index,
                "name": name,
                "virtual_address": virtual_address,
                "virtual_size": virtual_size,
                "raw_size": raw_size,
                "raw_offset": raw_offset,
            })

    def locate(va, length):
        if va < IMAGE_BASE:
            raise RuntimeError("VA below ImageBase: %s" % hx(va))
        rva = va - IMAGE_BASE
        if rva < size_of_headers:
            offset = rva
            span = "headers"
        else:
            offset = None
            span = "none"
            for section in sections:
                start = section["virtual_address"]
                end = start + max(section["virtual_size"], section["raw_size"])
                if start <= rva < end:
                    delta = rva - start
                    if delta + length > section["raw_size"]:
                        return None, section["name"], rva
                    offset = section["raw_offset"] + delta
                    span = section["name"]
                    break
        if offset is None:
            raise RuntimeError("unmapped VA %s" % hx(va))
        return offset, span, rva

    def read(va, length):
        offset, span, rva = locate(va, length)
        if offset is None:
            return None, None, span, rva
        with open(pe_path, "rb") as handle:
            handle.seek(offset)
            data = handle.read(length)
        if len(data) != length:
            raise RuntimeError("short PE read at %s" % hx(va))
        return data, offset, span, rva

    return sections, size_of_headers, read


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def make_snapshot(row):
    return {
        "row": row["row"],
        "address": row["address"],
        "bytes": row["bytes"],
        "mnemonic": row["mnemonic"],
        "operands": row["operands"],
    }


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    lines = []
    lines.append("S296S_CARD_B_RESULT")
    lines.append("tsv_path " + TSV)
    lines.append("pe_path " + PE)
    lines.append("image_base " + hx(IMAGE_BASE))
    lines.append("vtable " + hx(VTABLE))
    lines.append("streaming_pass one_binary_line_iteration_over_tsv")
    lines.append("row_numbering one_based_tsv_line_numbering")

    tsv_hasher = hashlib.sha256()
    row_count = 0
    malformed_rows = 0
    target_rows = []
    last_ret = None
    unresolved = []
    references = {}
    for write_address in EXPECTED_WRITES:
        references[write_address] = {"direct_call": 0, "direct_jmp": 0, "other": 0, "total": 0}

    with open(TSV, "rb") as handle:
        for raw in handle:
            row_count += 1
            tsv_hasher.update(raw)
            fields = raw.rstrip(b"\r\n").split(b"\t")
            if len(fields) < 4:
                malformed_rows += 1
                continue
            address_text = fields[0].decode("utf-8", "replace")
            bytes_text = fields[1].decode("utf-8", "replace")
            mnemonic = fields[2].decode("utf-8", "replace")
            operands = b"\t".join(fields[3:]).decode("utf-8", "replace")
            operands_lower = operands.lower()
            mnemonic_lower = mnemonic.lower()
            try:
                address = int(address_text, 16)
            except ValueError:
                malformed_rows += 1
                continue

            row = {
                "row": row_count,
                "address": address,
                "bytes": bytes_text,
                "mnemonic": mnemonic,
                "operands": operands,
            }

            if "0x7e2198" in operands_lower:
                enriched = dict(row)
                enriched["preceding_ret"] = make_snapshot(last_ret) if last_ret else None
                enriched["following_ret"] = None
                target_rows.append(enriched)
                unresolved.append(enriched)

            if mnemonic_lower == "ret":
                ret_snapshot = make_snapshot(row)
                last_ret = ret_snapshot
                for pending in unresolved:
                    if pending["following_ret"] is None:
                        pending["following_ret"] = ret_snapshot
                unresolved = []

            for address_key in references:
                needle = "0x%x" % address_key
                if needle in operands_lower:
                    if mnemonic_lower == "call" and operands.strip().lower().startswith("0x"):
                        references[address_key]["direct_call"] += 1
                    elif mnemonic_lower == "jmp" and operands.strip().lower().startswith("0x"):
                        references[address_key]["direct_jmp"] += 1
                    else:
                        references[address_key]["other"] += 1
                    references[address_key]["total"] += 1

    actual_tsv_sha = tsv_hasher.hexdigest()

    lines.append("")
    lines.append("CORPUS_COUNTS")
    lines.append("tsv_row_count %d" % row_count)
    lines.append("tsv_row_count_expected %d" % EXPECTED_ROWS)
    lines.append("malformed_rows %d" % malformed_rows)
    lines.append("tsv_sha256 %s" % actual_tsv_sha)
    lines.append("tsv_sha256_expected %s" % EXPECTED_TSV_SHA)
    lines.append("pe_sha256 %s" % sha256_file(PE))
    lines.append("pe_sha256_expected %s" % EXPECTED_PE_SHA)

    lines.append("")
    lines.append("TARGET_ROWS_OPERAND_CONTAINS_0X7E2198")
    lines.append("count %d" % len(target_rows))
    for entry in target_rows:
        lines.append(
            "addr=%s row=%d bytes=%s mnemonic=%s operands=%s"
            % (hx(entry["address"]), entry["row"], entry["bytes"], entry["mnemonic"], entry["operands"])
        )

    lines.append("")
    lines.append("FUNCTION_BOUNDARIES_RET_DELIMITED")
    lines.append("rows_between_ret_rows_exclusive following_ret_row - preceding_ret_row - 1")
    lines.append("other_vtable_writes_in_function counts target rows strictly between the two ret rows")
    for entry in target_rows:
        previous = entry["preceding_ret"]
        following = entry["following_ret"]
        previous_text = "none"
        if previous:
            previous_text = "row=%d addr=%s bytes=%s" % (
                previous["row"], hx(previous["address"]), previous["bytes"]
            )
        following_text = "none"
        following_row = None
        if following:
            following_row = following["row"]
            following_text = "row=%d addr=%s bytes=%s" % (
                following["row"], hx(following["address"]), following["bytes"]
            )
        if previous and following_row is not None:
            between = following_row - previous["row"] - 1
        else:
            between = -1
        others = []
        for candidate in target_rows:
            if candidate["row"] == entry["row"]:
                continue
            if previous and following_row is not None and previous["row"] < candidate["row"] < following_row:
                others.append(hx(candidate["address"]))
        lines.append(
            "addr=%s row=%d preceding_ret %s following_ret %s rows_between_ret_rows_exclusive=%d other_vtable_writes_in_function=%d other_vtable_write_addresses=%s"
            % (
                hx(entry["address"]),
                entry["row"],
                previous_text,
                following_text,
                between,
                len(others),
                ",".join(others) if others else "none",
            )
        )

    lines.append("")
    lines.append("REFERENCE_COUNTS_BY_WRITE_ADDRESS")
    lines.append("direct_call_criterion mnemonic_equals_call_and_operand_starts_with_0x")
    lines.append("direct_jmp_criterion mnemonic_equals_jmp_and_operand_starts_with_0x")
    for address_key in sorted(references):
        counts = references[address_key]
        lines.append(
            "addr=%s direct_call=%d direct_jmp=%d other=%d total=%d"
            % (
                hx(address_key),
                counts["direct_call"],
                counts["direct_jmp"],
                counts["other"],
                counts["total"],
            )
        )

    sections, size_of_headers, pe_read = read_pe_layout(PE)
    lines.append("")
    lines.append("PE_LAYOUT")
    lines.append("size_of_headers %s" % hx(size_of_headers))
    for section in sections:
        lines.append(
            "section=%d name=%s va=%s vsize=%s raw_size=%s raw_offset=%s"
            % (
                section["index"],
                section["name"],
                hx(section["virtual_address"]),
                hx(section["virtual_size"]),
                hx(section["raw_size"]),
                hx(section["raw_offset"]),
            )
        )

    lines.append("")
    lines.append("PE_BLOCKS")
    lines.append("bytes_are_contiguous_little_endian_file_bytes_at_mapped_va")
    pe_blocks = {}

    def emit_block(va, length, role):
        data, offset, span, rva = pe_read(va, length)
        if data is None:
            lines.append(
                "va=%s role=%s rva=%s section=%s file_offset=none length=%d bytes=unavailable_bss_tail_no_raw_bytes"
                % (hx(va), role, hx(rva), span, length)
            )
            pe_blocks[va] = None
            return None
        pe_blocks[va] = data
        lines.append(
            "va=%s role=%s rva=%s section=%s file_offset=%s length=%d bytes=%s"
            % (hx(va), role, hx(rva), span, hx(offset), length, data.hex())
        )
        return data

    vtable_data = emit_block(VTABLE, 32, "vtable_first_eight_dwords")
    for index in range(8):
        lines.append("vtable_slot=%d va=%s value=%s" % (index, hx(VTABLE + index * 4), hx(u32(vtable_data, index * 4))))

    for target in GLOBAL_TARGETS:
        emit_block(target, 16, "global_target")
        emit_block(target + 1, 16, "negative_control_global_target_plus_1")
    for anchor in OTHER_PE_ANCHORS:
        emit_block(anchor, 16, "write_site_anchor")
        emit_block(anchor + 1, 16, "negative_control_write_site_plus_1")

    lines.append("")
    lines.append("PE_COMPARISONS")
    left_global = pe_blocks[GLOBAL_TARGETS[0]]
    right_global = pe_blocks[GLOBAL_TARGETS[1]]
    if left_global is None or right_global is None:
        lines.append("global_target_bytes_identical unavailable_bss_tail_no_raw_bytes")
        lines.append("global_target_bytes_differ unavailable_bss_tail_no_raw_bytes")
        global_bytes_differ = None
    else:
        lines.append("global_target_bytes_identical %s" % ("YES" if left_global == right_global else "NO"))
        lines.append("global_target_bytes_differ %s" % ("PASS" if left_global != right_global else "FAIL"))
        global_bytes_differ = left_global != right_global
    global_addresses_distinct = GLOBAL_TARGETS[0] != GLOBAL_TARGETS[1]
    lines.append("global_target_addresses_distinct %s" % ("PASS" if global_addresses_distinct else "FAIL"))

    lines.append("")
    lines.append("CONTROL_SUMMARY")
    lines.append("control target_row_count_equals_ten %s actual=%d" % ("PASS" if len(target_rows) == 10 else "FAIL", len(target_rows)))
    actual_write_addresses = sorted({entry["address"] for entry in target_rows})
    lines.append("control target_address_set_matches_expected %s" % ("PASS" if actual_write_addresses == sorted(EXPECTED_WRITES) else "FAIL"))

    by_address = {}
    for entry in target_rows:
        by_address.setdefault(entry["address"], []).append(entry)
    for address_key in ESI_WRITES:
        entries = by_address.get(address_key, [])
        all_match = bool(entries) and all(
            entry["bytes"].lower() == "c70698217e00" and "[esi]" in entry["operands"].lower()
            for entry in entries
        )
        lines.append(
            "control esi_write %s bytes_c70698217e00_and_operand_esi %s rows=%d"
            % (hx(address_key), "PASS" if all_match else "FAIL", len(entries))
        )

    lines.append("control global_targets_distinct %s" % ("PASS" if global_addresses_distinct else "FAIL"))
    if global_bytes_differ is None:
        lines.append("control global_target_bytes_not_identical UNAVAILABLE_BSS_TAIL_NO_RAW_BYTES")
    else:
        lines.append("control global_target_bytes_not_identical %s" % ("PASS" if global_bytes_differ else "FAIL"))
    lines.append("control tsv_sha256 %s" % ("PASS" if actual_tsv_sha == EXPECTED_TSV_SHA else "FAIL"))
    lines.append("control tsv_row_count %s" % ("PASS" if row_count == EXPECTED_ROWS else "FAIL"))
    lines.append("control pe_sha256 %s" % ("PASS" if sha256_file(PE) == EXPECTED_PE_SHA else "FAIL"))

    lines.append("")
    lines.append("RESULT_TEXT_SHA256_SCOPE all_bytes_before_RESULT_TEXT_SHA256_line")
    body = clean("\n".join(lines) + "\n")
    body_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
    final_text = body + "RESULT_TEXT_SHA256 " + body_hash + "\n"
    final_text = clean(final_text)
    if "\r" in final_text or BACKTICK in final_text:
        raise RuntimeError("unsafe character in result text")
    with open(RESULT, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(final_text)

    print("wrote " + RESULT)
    print("result_text_sha256 " + body_hash)
    print("target_rows %d" % len(target_rows))
    print("tsv_rows %d" % row_count)


if __name__ == "__main__":
    main()
