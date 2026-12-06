#!/usr/bin/env python3
"""R322 Card A one-pass static evidence collector.

Writes a single result.txt using one streaming TSV pass, bounded pefile reads,
and one symbols.json read. No gamemd.exe execution and no whole-text detail
disassembly are used.
"""
import hashlib
import json
import os
import re
import pefile

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE = BASE + "/ra2bench/gamemd.exe"
SYM = BASE + "/out/reverse/symbols.json"
OUT = BASE + "/_r322/cardA/result.txt"

ANCHOR_SHA = {
    "tsv": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "pe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "symbols": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}
ANCHOR_ROWS = 1392706
IMAGE_BASE = 0x400000

XREF_TARGETS = ["0x595ce0", "0x5ad9f0", "0x596274", "0x7c8e17"]
CALLER_CALL_SITES = {"596274"}
EXACT_ADDRESS_ROWS = [
    "595ce0", "595cf4", "595cfc", "595d04", "5ad9f0", "5ada08", "5ada1e",
    "596274", "5962ff",
]
TOKEN_TARGETS = ["7ed94c", "7ed92c", "7ed94d", "7ed92d"]
VTABLES = ["007ED94C", "007ED92C"]
HEAPALLOC_IAT = 0x7E1278


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def parse_row(line):
    parts = line.rstrip("\n").split("\t")
    if len(parts) < 4:
        return None
    return parts[0], parts[1], parts[2], "\t".join(parts[3:])


def resolved_direct_target(addr, raw, mnemonic):
    if mnemonic not in ("call", "jmp"):
        return None
    low = raw.lower()
    if len(low) < 10 or low[:2] not in ("e8", "e9"):
        return None
    try:
        b = bytes.fromhex(low)
    except ValueError:
        return None
    rel = int.from_bytes(b[1:5], "little", signed=True)
    return (int(addr, 16) + len(b) + rel) & 0xFFFFFFFF


def is_immediate_or_global(operands):
    low = operands.lower()
    return ("0x" in low) or ("[" in low)


def add_operand_set(rows, only_special=False):
    out = []
    for row in rows:
        _a, _b, _m, ops = row
        if only_special:
            low = ops.lower()
            if ("0x" not in low) and ("[" not in low):
                continue
        for token in re.findall(r"0x[0-9a-fA-F]+|\[[^\]]+\]", ops):
            item = (token, row[0])
            if item not in out:
                out.append(item)
    return out


def va_to_file(pe, va):
    rva = va - IMAGE_BASE
    off = pe.get_offset_from_rva(rva)
    sec = pe.get_section_by_rva(rva)
    name = sec.Name.decode("latin1").rstrip("\x00") if sec else "NONE"
    return rva, off, name


def read_at_va(pe_fh, pe, va, count=32):
    _rva, off, sec = va_to_file(pe, va)
    pe_fh.seek(off)
    data = pe_fh.read(count)
    return "va=%s section=%s file_offset=%s bytes=%s" % (
        "0x%x" % va, sec, "0x%x" % off, data.hex()
    )


def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    lines = []

    def emit(s=""):
        lines.append(s)

    shas = {k: sha256(p) for k, p in (("pe", PE), ("tsv", TSV), ("symbols", SYM))}
    emit("R322 CARD A STATIC EVIDENCE")
    emit("METHOD one streaming TSV pass; bounded pefile reads; one symbols.json read")
    emit("")
    emit("== 1 CORPUS ANCHORS ==")
    for key in ("pe", "tsv", "symbols"):
        emit("%s_path=%s" % (key, {"pe": PE, "tsv": TSV, "symbols": SYM}[key]))
        emit("%s_sha256=%s" % (key, shas[key]))
        emit("%s_sha256_match=%s" % (key, shas[key] == ANCHOR_SHA[key]))
    with open(PE, "rb") as pe_fh:
        pe = pefile.PE(data=pe_fh.read(), fast_load=False)
        emit("pe_image_base=0x%x" % pe.OPTIONAL_HEADER.ImageBase)
        emit("pe_image_base_match=%s" % (pe.OPTIONAL_HEADER.ImageBase == IMAGE_BASE))
        for sec in pe.sections:
            emit("pe_section name=%s va=0x%x virtual_size=0x%x raw_ptr=0x%x raw_size=0x%x" % (
                sec.Name.decode("latin1").rstrip("\x00"),
                sec.VirtualAddress, sec.Misc_VirtualSize,
                sec.PointerToRawData, sec.SizeOfRawData,
            ))

    sym_size = os.path.getsize(SYM)
    with open(SYM, "r", encoding="utf-8") as fh:
        symbols = json.load(fh)
    emit("symbols_bytes=%d" % sym_size)
    emit("symbols_image_base=%s" % symbols.get("image_base"))

    exact_rows = {a: [] for a in EXACT_ADDRESS_ROWS}
    token_hits = {a: [] for a in TOKEN_TARGETS}
    token_re = {a: re.compile(r"(?<![0-9a-fA-F])0x" + a + r"(?![0-9a-fA-F])", re.I)
                for a in TOKEN_TARGETS}
    xrefs = {a: [] for a in XREF_TARGETS}
    bodies = {"595ce0": [], "5ad9f0": []}
    active_body = None
    body_caps = {"595ce0": 160, "5ad9f0": 96}
    trailing = []
    caller_body = []
    caller_tail = []
    caller_seen = False
    caller_capture_done = False

    physical_rows = 0
    malformed_rows = 0
    with open(TSV, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            physical_rows += 1
            parsed = parse_row(line)
            if parsed is None:
                malformed_rows += 1
                continue
            addr, raw, mnemonic, operands = parsed
            row = (addr, raw, mnemonic, operands)
            rowtext = line.rstrip("\n")

            if addr in exact_rows:
                exact_rows[addr].append(row)
            for tok, pattern in token_re.items():
                if pattern.search(rowtext):
                    token_hits[tok].append(row)

            target = resolved_direct_target(addr, raw, mnemonic)
            if target is not None:
                key = "0x%x" % target
                if key in xrefs:
                    xrefs[key].append(row)

            is_ret = mnemonic.startswith("ret")
            # Strict body rules: cap, but stop on the first ret inclusive.
            if active_body is not None:
                bodies[active_body].append(row)
                if is_ret or len(bodies[active_body]) >= body_caps[active_body]:
                    active_body = None
            elif addr in bodies and not bodies[addr]:
                bodies[addr].append(row)
                active_body = addr

            # Caller body: smallest ret-bounded body containing 0x596274,
            # from preceding ret-exclusive boundary to next ret inclusive.
            if is_ret:
                trailing = []
            else:
                trailing.append(row)
                if len(trailing) > 160:
                    trailing = trailing[-160:]
            if addr == "596274" and not caller_capture_done:
                caller_body = list(trailing)
                caller_tail = [row]
                caller_seen = True
            elif caller_seen and not caller_capture_done:
                caller_tail.append(row)
            if is_ret and caller_seen:
                caller_capture_done = True

    emit("tsv_physical_rows=%d" % physical_rows)
    emit("tsv_physical_rows_match=%s" % (physical_rows == ANCHOR_ROWS))
    emit("tsv_malformed_rows=%d" % malformed_rows)

    def print_body(title, key, rows, cap):
        emit("")
        emit("== %s ==" % title)
        emit("%s_cap=%d" % (key, cap))
        emit("%s_instruction_count=%d" % (key, len(rows)))
        if not rows:
            emit("%s_missing=YES" % key)
            return []
        start = int(rows[0][0], 16)
        last_raw = rows[-1][1]
        end = int(rows[-1][0], 16) + len(last_raw) // 2
        emit("%s_start_va=0x%x" % (key, start))
        emit("%s_last_va=0x%x" % (key, int(rows[-1][0], 16)))
        emit("%s_byte_span=0x%x" % (key, end - start))
        emit("%s_ends_with_ret=%s" % (key, rows[-1][2].startswith("ret")))
        emits = []
        for row in rows:
            emits.append("body %s %s %s %s" % row)
        emit("\n".join(emits))
        return rows

    b595 = print_body("2 ROUTINE 0x595ce0 STRICT BODY (CAP-REPORTED)", "595ce0", bodies["595ce0"], 160)
    b595_call_targets = []
    for a, r, m, o in b595:
        t = resolved_direct_target(a, r, m)
        if m == "call" and t is not None:
            b595_call_targets.append("0x%x" % t)
    emit("595ce0_first_ret_boundary_note=strict first-ret body exceeds cap; 160 cap rows are reported as required")
    emit("595ce0_cap_hit=%s" % (len(bodies["595ce0"]) == 160 and not bodies["595ce0"][-1][2].startswith("ret")))
    emit("595ce0_outbound_direct_calls_in_order=" + ",".join(b595_call_targets))
    emit("595ce0_outbound_direct_call_rows=")
    for a, r, m, o in b595:
        t = resolved_direct_target(a, r, m)
        if m == "call" and t is not None:
            emit("call_source=%s bytes=%s mnemonic=%s operands=%s target=0x%x" % (
                a, r, m, o, t))
    emit("595ce0_immediate_and_operands=")
    for token, addr in add_operand_set(b595, only_special=True):
        emit("operand=%s at=%s" % (token, addr))
    for target_addr in ("595cf4", "595cfc", "595d04"):
        rows = exact_rows[target_addr]
        emit("specific_row %s count=%d" % (target_addr, len(rows)))
        for row in rows:
            emit("specific %s %s %s %s" % row)

    b5ad = print_body("3 ROUTINE 0x5ad9f0 STRICT BODY", "5ad9f0", bodies["5ad9f0"], 96)
    emit("5ad9f0_base_vptr_write_rows=")
    for row in b5ad:
        if "0x7ed92c" in row[3].lower():
            emit("base_vptr %s %s %s %s" % row)
    emit("5ad9f0_conditional_branch_rows=")
    for row in b5ad:
        if row[2].startswith("j") and row[2] != "jmp":
            emit("cond_branch %s %s %s %s" % row)
    emit("5ad9f0_call_7c8e17_rows=")
    for row in b5ad:
        t = resolved_direct_target(row[0], row[1], row[2])
        if t == 0x7C8E17:
            emit("alloc_call %s %s %s %s" % row)

    emit("")
    emit("== 4 EXACT TOKEN CENSUS ==")
    for tok in TOKEN_TARGETS:
        emit("token=0x%s total=%d" % (tok, len(token_hits[tok])))
        for row in token_hits[tok]:
            emit("token_hit %s %s %s %s" % row)

    emit("")
    emit("== 5 DIRECT E8/E9 XREFS ==")
    for key in XREF_TARGETS:
        emit("xref_target=%s total=%d" % (key, len(xrefs[key])))
        for row in xrefs[key]:
            emit("xref source=%s bytes=%s mnemonic=%s operands=%s target=%s" % (
                row[0], row[1], row[2], row[3], key))

    emit("")
    emit("== 6 ROUTINE CONTAINING 0x596274 ==")
    emit("caller_capture_strategy=preceding_ret_exclusive_boundary_to_next_ret_inclusive")
    emit("caller_capture_cap_hit=%s" % (len(caller_body) + len(caller_tail) > 160))
    if len(caller_body) + len(caller_tail) > 160:
        caller_body = (caller_body + caller_tail)[-160:]
    else:
        caller_body = caller_body + caller_tail
    emit("caller_body_instruction_count=%d" % len(caller_body))
    if caller_body:
        emit("caller_body_start_va=0x%x" % int(caller_body[0][0], 16))
        emit("caller_body_end_va=0x%x" % int(caller_body[-1][0], 16))
        emit("caller_body_ends_with_ret=%s" % caller_body[-1][2].startswith("ret"))
        for row in caller_body:
            emit("caller %s %s %s %s" % row)
    emit("caller_global_reference_rows=")
    for row in caller_body:
        low = row[3].lower()
        full = (row[2] + " " + row[3]).lower()
        if "0xabe154" in low or "0xabe150" in low:
            global_addr = "0xabe154" if "0xabe154" in low else "0xabe150"
            m = re.search(r"\[0x(abe154|abe150)\]", low)
            if m and re.match(r"mov\s+dword ptr \[\s*0x(?:abe154|abe150)\s*\]\s*,", full):
                classification = "write"
            elif m:
                classification = "read"
            else:
                classification = "other"
            emit("global=%s classification=%s source=%s bytes=%s mnemonic=%s operands=%s" % (
                global_addr, classification, row[0], row[1], row[2], row[3]))

    emit("")
    emit("== 7 SYMBOLS.JSON CLASS MAPPING ==")
    emit("symbols_source=%s" % symbols.get("source"))
    emit("symbols_image_base=%s" % symbols.get("image_base"))
    matches = {v: [] for v in VTABLES}
    for class_name, obj in symbols.get("classes", {}).items():
        va = str(obj.get("vtable_va", "")).upper()
        if va in matches:
            matches[va].append((class_name, obj))
    for va in VTABLES:
        emit("vtable_va=%s matching_class_count=%d" % (va, len(matches[va])))
        for class_name, obj in matches[va]:
            emit("vtable_class=%s exact_json=%s" % (
                class_name,
                json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
            ))
            emit("vtable_name=%s" % obj.get("name"))
            emit("vtable_bases=%s" % json.dumps(obj.get("bases"), ensure_ascii=False))
            emit("vtable_vfuncs=%s" % json.dumps(obj.get("vfuncs"), ensure_ascii=False))
            emit("vtable_vfunc_count=%s" % obj.get("vfunc_count"))
    emit("vtable_cross_match_counts=" + ",".join(
        "%s:%d" % (v, len(matches[v])) for v in VTABLES))

    emit("")
    emit("== 8 BOUNDED PE READS ==")
    with open(PE, "rb") as pe_fh:
        for va in (0x595CF4, 0x5AD9F0, 0x5AD9F8):
            emit(read_at_va(pe_fh, pe, va, 32))

    emit("")
    emit("== 9 VERDICT AND CONTROLS ==")
    direct_heapalloc_rows = []
    for row in b595:
        t = resolved_direct_target(row[0], row[1], row[2])
        if row[2] == "call" and t == HEAPALLOC_IAT:
            direct_heapalloc_rows.append(row)
    pos_a1 = len(exact_rows["595cf4"]) == 1 and "0x7ed94c" in exact_rows["595cf4"][0][3].lower()
    pos_a2 = any("0x7ed92c" in r[3].lower() for r in b5ad)
    d_obj = matches["007ED94C"]
    v_obj = matches["007ED92C"]
    pos_a3 = (
        len(d_obj) == 1
        and len(v_obj) == 1
        and d_obj[0][1].get("name") == "?$DynamicVectorClass@PAU_WIN32_FIND_DATAA@@"
        and v_obj[0][1].get("name") == "?$VectorClass@PAU_WIN32_FIND_DATAA@@"
    )
    neg_a1 = len(direct_heapalloc_rows) == 0
    neg_a2 = len(token_hits["7ed94d"]) == 0 and len(token_hits["7ed92d"]) == 0
    h1 = pos_a1 and pos_a2 and pos_a3 and neg_a1 and neg_a2 and len(xrefs["0x595ce0"]) == 1
    emit("POS-A1_0x7ed94c_store_at_0x595cf4=%s" % pos_a1)
    emit("POS-A2_0x7ed92c_store_in_0x5ad9f0_body=%s" % pos_a2)
    emit("POS-A3_symbol_class_mapping=%s" % pos_a3)
    emit("NEG-A1_zero_direct_HeapAlloc_IAT_calls_in_0x595ce0_body=%s count=%d" % (
        neg_a1, len(direct_heapalloc_rows)))
    emit("NEG-A2_fake_vtable_addresses_zero_exact_hits=%s fake_7ed94d=%d fake_7ed92d=%d" % (
        neg_a2, len(token_hits["7ed94d"]), len(token_hits["7ed92d"])))
    emit("sole_direct_caller_0x595ce0_count=%d" % len(xrefs["0x595ce0"]))
    emit("sole_direct_caller_is_0x596274=%s" % (
        len(xrefs["0x595ce0"]) == 1 and xrefs["0x595ce0"][0][0] == "596274"))
    emit("caller_references_0xabe154=%s" % any("0xabe154" in r[3].lower() for r in caller_body))
    emit("caller_references_0xabe150=%s" % any("0xabe150" in r[3].lower() for r in caller_body))
    emit("VERDICT=%s" % ("H1" if h1 else "H2"))
    emit("VERDICT_REASON=derived_vptr_store_plus_base_vptr_store_plus_symbol_mapping_plus_sole_caller_controls")

    text = "\n".join(lines).replace("\r", "") + "\n"
    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print("wrote=%s bytes=%d lines=%d rows=%d verdict=%s" % (
        OUT, len(text.encode("utf-8")), text.count("\n"), physical_rows,
        "H1" if h1 else "H2"))


if __name__ == "__main__":
    main()
