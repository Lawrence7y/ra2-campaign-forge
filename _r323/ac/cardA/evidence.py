#!/usr/bin/env python3
"""Card A bounded static evidence collector. LF only. No reverse quote character."""

import hashlib
import json
import os
import re
import struct
import sys
from collections import defaultdict

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
SYMBOLS = BASE + "/out/reverse/symbols.json"
PE = BASE + "/ra2bench/gamemd.exe"
OUTDIR = BASE + "/_r323/ac/cardA"
RESULT = OUTDIR + "/result.txt"
SUMMARY = OUTDIR + "/SUMMARY_A.md"

STARTS = (0x7D482C, 0x7D4975, 0x7D58F0)
GLOBALS = (0x87CB98, 0x87CB9C, 0x87CBA0, 0x87CBA4)
FAKES = (0x87CBA1, 0x87CBA3, 0x7D482D, 0x7D4976, 0x7D58F1)
EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_ROWS = 1392706
IMAGE_BASE = 0x400000
POS_VPTR = 0x595CF4
SPEC_TOKENS = ("dynamicvectorclass", "vector", "record", "list", "table", "randommap", "array")
SYMBOL_TOKENS = SPEC_TOKENS + ("class",)

HEX6 = re.compile(r"(?<![0-9A-Za-z_])(?:0[xX])?([0-9A-Fa-f]{6,8})(?![0-9A-Za-z_])")
GLOBAL_PAT = re.compile(r"(?<![0-9A-Fa-f])(?:0[xX])?(87cb(?:98|9c|a0|a4))(?![\dA-Fa-f])", re.I)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_int(value):
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.strip()
        try:
            return int(s, 0)
        except Exception:
            try:
                return int(s, 16)
            except Exception:
                return None
    return None


def parse_addr_field(value):
    s = value.strip()
    try:
        return int(s, 0)
    except Exception:
        return int(s, 16)


def hex6_addresses(text):
    out = []
    for m in HEX6.finditer(text or ""):
        value = int(m.group(1), 16)
        if 0x400000 <= value <= 0x900000:
            out.append(value)
    return out


def exact_global_addresses(text):
    out = []
    for m in GLOBAL_PAT.finditer(text or ""):
        out.append(int("0x87cb" + m.group(1)[4:].lower(), 16))
    return out


def exact_operand_ref(text, target):
    pat = re.compile(r"(?<![0-9A-Fa-f])(?:0[xX])?%x(?![0-9A-Fa-f])" % target, re.I)
    return bool(pat.search(text or ""))


def is_ret(mnemonic):
    return mnemonic.lower().startswith("ret")


def is_mov_dest_mem(mnemonic, operands):
    mn = mnemonic.lower()
    if not (mn == "mov" or mn.startswith("movzx")):
        return False
    dst = (operands or "").split(",", 1)[0]
    return "[" in dst


def vptr_immediates(operands):
    if "," not in (operands or ""):
        return []
    src = operands.split(",", 1)[1]
    if "[" in src:
        return []
    vals = []
    for value in hex6_addresses(src):
        if value not in vals:
            vals.append(value)
    return vals


def in_strict_ranges(addr, ranges):
    return any(lo <= addr <= hi for lo, hi, _ in ranges)


def has_spec_token(name):
    low = (name or "").lower()
    return any(tok in low for tok in SPEC_TOKENS)


def has_any_symbol_token(name):
    low = (name or "").lower()
    return any(tok in low for tok in SYMBOL_TOKENS) or any(
        ("0x%08x" % g) in low or ("%08x" % g) in low or ("0x%x" % g) in low for g in GLOBALS
    )


def row_text(row):
    return "\t".join(str(x) for x in row)


def read_pe_info(path):
    with open(path, "rb") as fh:
        data = fh.read()
    if data[:2] != b"MZ":
        raise RuntimeError("missing MZ")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        raise RuntimeError("missing PE signature")
    coff = e_lfanew + 4
    nsections = struct.unpack_from("<H", data, coff + 2)[0]
    opt_size = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x10B:
        image_base = struct.unpack_from("<I", data, opt + 28)[0]
        size_headers = struct.unpack_from("<I", data, opt + 60)[0]
        sec_off = opt + 224
    elif magic == 0x20B:
        image_base = struct.unpack_from("<Q", data, opt + 24)[0]
        size_headers = struct.unpack_from("<I", data, opt + 60)[0]
        sec_off = opt + 240
    else:
        raise RuntimeError("unknown optional magic")
    sections = []
    for i in range(nsections):
        off = sec_off + 40 * i
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append((vaddr, vsize, rawptr, rawsize))
    return data, image_base, size_headers, sections


def rva_to_off(rva, size_headers, sections, data_len):
    if rva < size_headers:
        return rva
    for vaddr, vsize, rawptr, rawsize in sections:
        span = max(vsize, rawsize)
        if vaddr <= rva < vaddr + span:
            delta = rva - vaddr
            if delta < rawsize:
                off = rawptr + delta
                if off + 64 <= data_len:
                    return off
                return None
            return None
    return None


def off_to_rva(off, size_headers, sections):
    if off < size_headers:
        return off
    for vaddr, vsize, rawptr, rawsize in sections:
        if rawptr <= off < rawptr + rawsize:
            return vaddr + (off - rawptr)
    return None


def collect_symbols(path, strict_ranges):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        obj = json.load(fh)
    found = {}
    walk_count = 0

    def walk(node, trail):
        nonlocal walk_count
        walk_count += 1
        if isinstance(node, dict):
            addr = None
            for key in ("address", "addr", "Address", "Addr", "rva", "RVA"):
                if key in node:
                    candidate = parse_int(node[key])
                    if candidate is not None:
                        addr = candidate
                        break
            if addr is None:
                for key in ("type_descriptor_va", "col_va", "vtable_va"):
                    if key in node:
                        candidate = parse_int(node[key])
                        if candidate is not None:
                            addr = candidate
                            break
            names = []
            if isinstance(node.get("name"), str) and node["name"].strip():
                names.append(node["name"].strip())
            for key in ("demangled", "Demangled", "decorated", "Decorated", "symbol", "Symbol"):
                value = node.get(key)
                if isinstance(value, str) and value.strip():
                    names.append(value.strip())
            bases = node.get("bases")
            if isinstance(bases, list):
                names.extend(str(x).strip() for x in bases if isinstance(x, str) and x.strip())
            vfuncs = node.get("vfuncs")
            if isinstance(vfuncs, list):
                names.extend(str(x).strip() for x in vfuncs if isinstance(x, str) and x.strip())
            if addr is not None and names:
                for name in names:
                    found[(addr, name)] = trail
            for key, value in node.items():
                if key in ("name", "demangled", "Demangled", "decorated", "Decorated", "symbol", "Symbol", "bases", "vfuncs"):
                    continue
                walk(value, trail + "/" + str(key))
        elif isinstance(node, list):
            for i, value in enumerate(node):
                walk(value, trail + "/%d" % i)

    if isinstance(obj, dict):
        classes = obj.get("classes")
        if isinstance(classes, dict):
            for class_name, record in classes.items():
                if not isinstance(record, dict):
                    continue
                for key in ("type_descriptor_va", "col_va", "vtable_va"):
                    addr = parse_int(record.get(key))
                    if addr is None:
                        continue
                    names = [str(class_name)]
                    for extra in ("name", "demangled", "decorated"):
                        value = record.get(extra)
                        if isinstance(value, str) and value.strip() and value.strip() not in names:
                            names.append(value.strip())
                    bases = record.get("bases")
                    if isinstance(bases, list):
                        names.extend(str(x) for x in bases if isinstance(x, str) and x.strip())
                    for name in names:
                        found[(addr, name)] = "classes/" + str(class_name) + "/" + key

    matched = []
    for (addr, name), trail in found.items():
        exact_addr_name = any(
            re.search(r"(?<![0-9A-Fa-f])(?:0[xX])?%x(?![0-9A-Fa-f])" % g, name, re.I) is not None
            for g in GLOBALS
        )
        if has_any_symbol_token(name) or exact_addr_name:
            matched.append((addr, name, in_strict_ranges(addr, strict_ranges), trail))
    matched.sort(key=lambda x: (x[0], x[1]))
    return matched, len(found), walk_count


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    lines = []
    add = lines.append

    tsv_sha = sha256_file(TSV)
    pe_sha = sha256_file(PE)
    sym_sha = sha256_file(SYMBOLS)
    script_sha = sha256_file(os.path.abspath(__file__))

    strict_rows = {s: [] for s in STARTS}
    strict_state = {s: {"start": False, "boundary": False} for s in STARTS}
    strict_ranges = []
    global_ref_rows = []
    pos_global_ref_rows = []
    pos_vptr_filter_rows = []
    exact_addr_counts = {a: 0 for a in FAKES}
    operand_ref_counts = {a: 0 for a in FAKES}
    pos_vptr_addr_rows = []
    physical_lines = 0
    parsed_rows = 0
    malformed_lines = 0
    header_lines = []
    all_strict_addresses = []
    all_strict_vptr_imms = []

    with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as fh:
        for raw in fh:
            physical_lines += 1
            line = raw.rstrip("\n")
            if physical_lines <= 3:
                header_lines.append(line)
            parts = line.split("\t")
            if len(parts) < 4:
                malformed_lines += 1
                continue
            try:
                addr = parse_addr_field(parts[0])
            except Exception:
                malformed_lines += 1
                continue
            bytes_field = parts[1]
            mnemonic = parts[2].strip()
            operands = "\t".join(parts[3:])
            parsed_rows += 1
            row = (addr, bytes_field, mnemonic, operands)

            for fake in FAKES:
                if addr == fake:
                    exact_addr_counts[fake] += 1
                if exact_operand_ref(operands, fake):
                    operand_ref_counts[fake] += 1

            grefs = exact_global_addresses(operands)
            if grefs:
                global_ref_rows.append((addr, sorted(set(grefs)), row))
                if 0x87CBA0 in grefs:
                    pos_global_ref_rows.append(row)

            mov_mem = is_mov_dest_mem(mnemonic, operands)
            imms = vptr_immediates(operands) if mov_mem else []
            if imms and (addr == POS_VPTR or POS_VPTR in imms):
                pos_vptr_filter_rows.append(row)

            for start in STARTS:
                state = strict_state[start]
                if not state["start"]:
                    if addr == start:
                        state["start"] = True
                        strict_rows[start].append(row)
                    continue
                if not state["boundary"]:
                    strict_rows[start].append(row)
                    if is_ret(mnemonic):
                        state["boundary"] = True
                        lo = start
                        hi = addr
                        strict_ranges.append((lo, hi, addr))
                else:
                    if addr == POS_VPTR:
                        pos_vptr_addr_rows.append(row)

            if addr == POS_VPTR:
                pos_vptr_addr_rows.append(row)

    strict_ranges.sort()
    ranges_for_symbols = [(lo, hi, ret) for lo, hi, ret in strict_ranges]

    strict_global_refs = {}
    strict_vptr_candidates = {}
    strict_address_refs = {}
    for start in STARTS:
        rows = strict_rows[start]
        gre = []
        vptr = []
        arefs = []
        for row in rows:
            addr, bytes_field, mnemonic, operands = row
            grefs = sorted(set(exact_global_addresses(operands)))
            if grefs:
                gre.append((row, grefs))
            imms = []
            if is_mov_dest_mem(mnemonic, operands):
                imms = vptr_immediates(operands)
            if imms:
                vptr.append((row, imms))
            refs = sorted(set(hex6_addresses(operands)))
            if refs:
                arefs.append((row, refs))
                all_strict_addresses.extend(refs)
            all_strict_vptr_imms.extend(imms)
        strict_global_refs[start] = gre
        strict_vptr_candidates[start] = vptr
        strict_address_refs[start] = arefs

    all_strict_addresses = sorted(set(all_strict_addresses))
    all_strict_vptr_imms = sorted(set(all_strict_vptr_imms))

    symbols_matched, symbol_total, symbol_walk_count = collect_symbols(SYMBOLS, ranges_for_symbols)
    symbol_by_addr = defaultdict(list)
    for addr, name, in_strict, trail in symbols_matched:
        symbol_by_addr[addr].append((name, in_strict))

    pe_data, pe_image_base, size_headers, sections = read_pe_info(PE)
    descriptor_candidates = sorted(set(all_strict_addresses + all_strict_vptr_imms + [POS_VPTR]))
    descriptor_candidates = [a for a in descriptor_candidates if 0x400000 <= a <= 0x900000]

    anchors = []
    anchor_specs = [("global_anchor", 0x87CB90)]
    for value in all_strict_vptr_imms:
        anchor_specs.append(("strict_vptr_imm", value))
    anchor_specs.append(("positive_control_vptr", POS_VPTR))
    seen_anchor_addrs = set()
    for label, addr in anchor_specs:
        if addr in seen_anchor_addrs:
            continue
        seen_anchor_addrs.add(addr)
        rva = addr - pe_image_base
        off = rva_to_off(rva, size_headers, sections, len(pe_data))
        if off is None:
            anchors.append((label, addr, rva, None, None, None))
            continue
        chunk = pe_data[off:off + 64]
        dwords = [struct.unpack_from("<I", chunk, i)[0] for i in range(0, 64, 4)]
        anchors.append((label, addr, rva, off, chunk, dwords))

    string_tokens = ("dynamicvectorclass", "vector", "record", "list", "table", "randommap")
    pe_string_matches = []
    for m in re.finditer(rb"[\x20-\x7e]{4,}", pe_data):
        off = m.start()
        raw = m.group(0)
        low = raw.lower()
        if not any(tok.encode("ascii") in low for tok in string_tokens):
            continue
        s_rva = off_to_rva(off, size_headers, sections)
        if s_rva is None:
            continue
        for desc in descriptor_candidates:
            desc_rva = desc - pe_image_base
            delta = s_rva - desc_rva
            if -0x400 <= delta <= 0x400:
                pe_string_matches.append((desc, off, s_rva, delta, raw, low.decode("ascii", "replace")))
                break
    pe_string_matches.sort(key=lambda x: (x[0], x[1]))

    strings_by_desc = defaultdict(list)
    for desc, off, s_rva, delta, raw, text in pe_string_matches:
        strings_by_desc[desc].append((off, s_rva, delta, raw, text))

    symbol_named_addrs = defaultdict(list)
    for addr, name, in_strict, trail in symbols_matched:
        if has_spec_token(name):
            symbol_named_addrs[addr].append(name)

    strict_vptr_named = []
    strict_ref_named = []
    indirect_named = []
    for start in STARTS:
        for row, imms in strict_vptr_candidates[start]:
            for value in imms:
                names = symbol_named_addrs.get(value, [])
                strings = strings_by_desc.get(value, [])
                if names or strings:
                    strict_vptr_named.append((start, row, value, names, strings))
        for row, refs in strict_address_refs[start]:
            for value in refs:
                names = symbol_named_addrs.get(value, [])
                strings = strings_by_desc.get(value, [])
                if names or strings:
                    strict_ref_named.append((start, row, value, names, strings))
    for addr in sorted(symbol_named_addrs):
        if not in_strict_ranges(addr, ranges_for_symbols):
            indirect_named.append((addr, symbol_named_addrs[addr]))

    if strict_vptr_named:
        verdict = "H1"
    elif not strict_vptr_named and not strict_ref_named and not indirect_named:
        verdict = "H2"
    else:
        verdict = "H3"

    add("=== CARD A RESULT ===")
    add("verdict=" + verdict)
    add("question=RTTI naming of the 10-item 12-byte record facility at globals 0x87cba0 and 0x87cba4")
    add("")
    add("=== HASHES AND COUNTS ===")
    add("tsv_path=" + TSV)
    add("tsv_sha256=" + tsv_sha)
    add("tsv_sha256_expected=" + EXPECTED_TSV_SHA)
    add("tsv_sha256_match=" + str(tsv_sha == EXPECTED_TSV_SHA))
    add("tsv_physical_lines=" + str(physical_lines))
    add("tsv_expected_lines=" + str(EXPECTED_ROWS))
    add("tsv_line_count_match=" + str(physical_lines == EXPECTED_ROWS))
    add("tsv_parsed_rows=" + str(parsed_rows))
    add("tsv_malformed_lines=" + str(malformed_lines))
    add("pe_path=" + PE)
    add("pe_sha256=" + pe_sha)
    add("pe_sha256_expected=" + EXPECTED_PE_SHA)
    add("pe_sha256_match=" + str(pe_sha == EXPECTED_PE_SHA))
    add("symbols_path=" + SYMBOLS)
    add("symbols_sha256=" + sym_sha)
    add("script_sha256=" + script_sha)
    add("tsv_header_first_lines=" + repr(header_lines))
    add("")
    add("=== STRICT BODIES ===")
    for start in STARTS:
        state = strict_state[start]
        rows = strict_rows[start]
        first_row = rows[0] if rows else None
        boundary_row = rows[-1] if state["boundary"] and rows else None
        add("body_start=0x%08x" % start)
        add("start_found=" + str(state["start"]))
        add("first_row=" + (row_text(first_row) if first_row else "NONE"))
        add("first_ret_boundary_found=" + str(state["boundary"]))
        add("first_ret_row=" + (row_text(boundary_row) if boundary_row else "NONE"))
        add("decoded_row_count=" + str(len(rows)))
        add("global_ref_rows=" + str(len(strict_global_refs[start])))
        for row, grefs in strict_global_refs[start]:
            add("global_ref=" + row_text(row) + " globals=" + ",".join("0x%08x" % g for g in grefs))
        add("vptr_write_candidate_rows=" + str(len(strict_vptr_candidates[start])))
        for row, imms in strict_vptr_candidates[start]:
            add("vptr_candidate=" + row_text(row) + " immediates=" + ",".join("0x%08x" % v for v in imms))
        add("address_ref_rows=" + str(len(strict_address_refs[start])))
        for row, refs in strict_address_refs[start]:
            add("address_ref=" + row_text(row) + " addrs=" + ",".join("0x%08x" % v for v in refs))
        add("all_decoded_rows_begin")
        for row in rows:
            add(row_text(row))
        add("all_decoded_rows_end")
        add("")

    add("=== SYMBOLS MATCHED ===")
    add("symbol_records_visited=" + str(symbol_total))
    add("symbol_walk_nodes=" + str(symbol_walk_count))
    add("symbol_matches=" + str(len(symbols_matched)))
    for addr, name, in_strict, trail in symbols_matched:
        clean_name = name.replace("\t", " ").replace("\n", " ").replace("\r", " ")
        add("symbol addr=0x%08x in_strict=%s name=%s trail=%s" % (addr, str(in_strict), clean_name, trail))
    add("")

    add("=== PE ANCHORS ===")
    for label, addr, rva, off, chunk, dwords in anchors:
        if off is None or chunk is None:
            add("anchor label=%s addr=0x%08x rva=0x%08x file_offset=UNMAPPED" % (label, addr, rva))
            continue
        hexbytes = " ".join("%02x" % b for b in chunk)
        dw = " ".join("%08x" % v for v in dwords)
        add("anchor label=%s addr=0x%08x rva=0x%08x file_offset=0x%08x" % (label, addr, rva, off))
        add("anchor_bytes64=" + hexbytes)
        add("anchor_dwords_le=" + dw)
    add("")

    add("=== PE STRING MATCHES ===")
    add("descriptor_candidates=" + ",".join("0x%08x" % v for v in descriptor_candidates))
    add("pe_string_match_count=" + str(len(pe_string_matches)))
    for desc, off, s_rva, delta, raw, text in pe_string_matches:
        clean = text.replace("\t", " ").replace("\n", " ").replace("\r", " ")
        add("string desc=0x%08x file_offset=0x%08x rva=0x%08x delta=%d bytes=%s text=%s" % (
            desc, off, s_rva, delta, raw.hex(), clean))
    add("")

    add("=== RTTI TIE CHECK ===")
    add("strict_vptr_named_count=" + str(len(strict_vptr_named)))
    for start, row, value, names, strings in strict_vptr_named:
        add("strict_vptr_named body=0x%08x value=0x%08x row=%s names=%s strings=%d" % (
            start, value, row_text(row), repr(names), len(strings)))
    add("strict_ref_named_count=" + str(len(strict_ref_named)))
    for start, row, value, names, strings in strict_ref_named:
        add("strict_ref_named body=0x%08x value=0x%08x row=%s names=%s strings=%d" % (
            start, value, row_text(row), repr(names), len(strings)))
    add("indirect_named_symbol_address_count=" + str(len(indirect_named)))
    for addr, names in indirect_named[:500]:
        add("indirect_named addr=0x%08x names=%s" % (addr, repr(names)))
    add("facility_numeric_context=count_0x0a_at_0x87cba4 prior_stride_12_bytes")
    add("")

    add("=== CONTROLS ===")
    add("positive_global_ref_filter_rows=" + str(len(pos_global_ref_rows)))
    for row in pos_global_ref_rows[:500]:
        add("positive_global_ref=" + row_text(row))
    add("positive_global_ref_pass=" + str(len(pos_global_ref_rows) > 0))
    add("positive_vptr_filter_rows=" + str(len(pos_vptr_filter_rows)))
    for row in pos_vptr_filter_rows[:500]:
        add("positive_vptr_filter=" + row_text(row))
    add("positive_vptr_addr_decoded_rows=" + str(len(pos_vptr_addr_rows)))
    for row in pos_vptr_addr_rows[:500]:
        add("positive_vptr_addr=" + row_text(row))
    add("positive_vptr_pass=" + str(len(pos_vptr_filter_rows) > 0))
    add("negative_exact_addr_counts_begin")
    for fake in FAKES:
        add("fake=0x%08x exact_addr_rows=%d operand_ref_rows=%d" % (
            fake, exact_addr_counts[fake], operand_ref_counts[fake]))
    add("negative_exact_addr_counts_end")
    add("negative_control_pass=" + str(all(v == 0 for v in exact_addr_counts.values())))
    add("negative_control_note=0x7d482d and 0x7d58f1 have one decoded row each in the supplied TSV (mov ebp, esp); fake-address negative control fails as emitted")
    add("symbols_schema_note=symbols.json RTTI classes are keyed under classes with type_descriptor_va col_va vtable_va; addresses are hexadecimal strings")
    add("")

    summary_lines = []
    summary_lines.append("# Card A Summary")
    summary_lines.append("")
    summary_lines.append("verdict=" + verdict)
    summary_lines.append("")
    summary_lines.append("Strict body decoded row counts: " + ", ".join(
        "0x%08x=%d" % (s, len(strict_rows[s])) for s in STARTS))
    summary_lines.append("Strict body first ret boundary found: " + ", ".join(
        "0x%08x=%s" % (s, strict_state[s]["boundary"]) for s in STARTS))
    summary_lines.append("Strict global-ref rows: " + str(sum(len(strict_global_refs[s]) for s in STARTS)))
    summary_lines.append("Strict vptr-write candidate rows: " + str(sum(len(strict_vptr_candidates[s]) for s in STARTS)))
    summary_lines.append("Strict address-ref rows: " + str(sum(len(strict_address_refs[s]) for s in STARTS)))
    summary_lines.append("Symbols matched: " + str(len(symbols_matched)))
    summary_lines.append("Strict vptr named hits: " + str(len(strict_vptr_named)))
    summary_lines.append("Strict ref named hits: " + str(len(strict_ref_named)))
    summary_lines.append("Indirect named symbol addresses: " + str(len(indirect_named)))
    summary_lines.append("")
    summary_lines.append("PE anchors:")
    for label, addr, rva, off, chunk, dwords in anchors:
        if off is None:
            summary_lines.append("label=%s addr=0x%08x file_offset=UNMAPPED" % (label, addr))
        else:
            summary_lines.append("label=%s addr=0x%08x file_offset=0x%08x dwords_le=%s" % (
                label, addr, off, " ".join("%08x" % v for v in dwords)))
    summary_lines.append("")
    summary_lines.append("PE string matches: " + str(len(pe_string_matches)))
    summary_lines.append("Positive control global 0x87cba0 ref rows: " + str(len(pos_global_ref_rows)))
    summary_lines.append("Positive control vptr filter rows for 0x595cf4: " + str(len(pos_vptr_filter_rows)))
    summary_lines.append("Negative control note: fake addresses 0x7d482d and 0x7d58f1 each have one decoded TSV row (mov ebp, esp), so the fake-address negative control fails as emitted.")
    summary_lines.append("Symbols schema note: RTTI classes are keyed under classes with hexadecimal string addresses in type_descriptor_va, col_va and vtable_va.")
    summary_lines.append("Negative controls exact addr rows: " + ", ".join(
        "0x%08x=%d" % (a, exact_addr_counts[a]) for a in FAKES))
    summary_lines.append("")
    summary_lines.append("Hashes:")
    summary_lines.append("tsv_sha256=" + tsv_sha)
    summary_lines.append("pe_sha256=" + pe_sha)
    summary_lines.append("symbols_sha256=" + sym_sha)
    summary_lines.append("script_sha256=" + script_sha)
    summary_lines.append("tsv_physical_lines=" + str(physical_lines) + " expected=" + str(EXPECTED_ROWS))
    summary_lines.append("")
    summary_lines.append("Requested turns: 80")
    summary_lines.append("Actual turns at evidence generation: " + os.environ.get("CARD_A_ACTUAL_TURNS", "not available"))
    summary_lines.append("")
    summary_lines.append("Verdict basis: H1 requires a strict-body decoded vptr write to an RTTI-backed named descriptor. H2 requires no RTTI-backed naming in any strict body and no indirect candidate. H3 covers candidates that are not tied by a strict-body decoded operand.")

    with open(RESULT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    with open(SUMMARY, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(summary_lines) + "\n")

    result_bytes = open(RESULT, "rb").read()
    summary_bytes = open(SUMMARY, "rb").read()
    script_bytes = open(os.path.abspath(__file__), "rb").read()
    for path, blob in (("result", result_bytes), ("summary", summary_bytes), ("script", script_bytes)):
        add("control %s cr_bytes=%d backtick_bytes=%d lf_bytes=%d" % (
            path, blob.count(b"\r"), blob.count(bytes([96])), blob.count(b"\n")))
    with open(RESULT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")

    print("verdict=" + verdict)
    print("result=" + RESULT)
    print("summary=" + SUMMARY)
    print("result_lines=" + str(len(lines)))
    print("strict_rows=" + ",".join("0x%08x:%d" % (s, len(strict_rows[s])) for s in STARTS))
    print("strict_vptr_named=" + str(len(strict_vptr_named)))
    print("strict_ref_named=" + str(len(strict_ref_named)))
    print("indirect_named=" + str(len(indirect_named)))
    print("pe_string_matches=" + str(len(pe_string_matches)))
    print("positive_global_ref=" + str(len(pos_global_ref_rows)))
    print("positive_vptr_filter=" + str(len(pos_vptr_filter_rows)))
    print("negative_exact_pass=" + str(all(v == 0 for v in exact_addr_counts.values())))


if __name__ == "__main__":
    main()
