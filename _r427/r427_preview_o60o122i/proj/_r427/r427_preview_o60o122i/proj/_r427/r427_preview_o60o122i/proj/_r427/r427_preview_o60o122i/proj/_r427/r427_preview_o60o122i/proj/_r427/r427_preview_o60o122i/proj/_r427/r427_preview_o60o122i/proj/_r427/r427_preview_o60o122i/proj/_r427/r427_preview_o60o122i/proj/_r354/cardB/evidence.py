#!/usr/bin/env python3
import hashlib
import os
import struct
import sys

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r354/cardB/result.txt"
EXPECTED_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
BODY_LO = 0x7CA090
BODY_HI = 0x7CA220
BYTE_LO = 0x7CA1D0
BYTE_HI = 0x7CA220
FLAGGED = [0x7CA1E8, 0x7CA1F0, 0x7CA1FC, 0x7CA210]
RELEASE = [0x7CF7E8, 0x7C93E8, 0x7CD9F5, 0x7CDA56]
# Independent from the card的四点: indirect jmp table bases actually referenced
# in the 0x7ca090 corpus body. Emit these to show where the real table slots are.
OBSERVED_TABLES = [0x7CA0F0, 0x7CA16C, 0x7CA1D8, 0x7CA1E8]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hx(v):
    return "0x%x" % v


def pe_va_to_off(pe, va):
    for s in pe.sections:
        start = pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress
        size = s.Misc_VirtualSize
        if start <= va < start + size:
            delta = va - start
            # PE section bytes are undefined beyond SizeOfRawData.
            if delta >= s.SizeOfRawData:
                return None
            return s.PointerToRawData + delta
    return None


def in_exec_section(pe, va):
    for s in pe.sections:
        start = pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress
        size = s.Misc_VirtualSize
        ch = s.Characteristics
        if start <= va < start + size and (ch & 0x20000000):
            return True
    return False


def section_for_va(pe, va):
    for s in pe.sections:
        start = pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress
        size = s.Misc_VirtualSize
        if start <= va < start + size:
            return s.Name.decode("ascii", "replace").rstrip("\x00")
    return "NONE"


def read_pe_bytes(pe, start, end):
    out = {}
    for va in range(start, end + 1):
        off = pe_va_to_off(pe, va)
        out[va] = None if off is None else pe.__data__[off]
    return out


def parse_operand_address(op):
    op = op.strip()
    forms = [("0x", 16)]
    for prefix, base in forms:
        if op.lower().startswith(prefix):
            token = op[len(prefix):].split()[0]
            try:
                return int(token, base)
            except ValueError:
                return None
    try:
        return int(op.split()[0], 10)
    except ValueError:
        return None


def contains_flagged_base(op, targets):
    s = op.lower().replace(" ", "")
    for t in targets:
        if ("0x%x" % t) in s:
            return t
    return None


def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    import pefile
    pe = pefile.PE(PE, fast_load=True)
    pe_bytes = read_pe_bytes(pe, BYTE_LO, BYTE_HI)

    tsv_sha = sha256(TSV)
    pe_sha = sha256(PE)
    lines_out = []

    def emit(s):
        lines_out.append(s)

    emit("R354 CARD B STATIC EVIDENCE")
    emit("")
    emit("SECTION 1 CORPUS PE IDENTITY")
    emit("TSV_PATH " + TSV)
    emit("TSV_SHA256 " + tsv_sha)
    emit("TSV_EXPECTED " + EXPECTED_TSV)
    emit("TSV_HASH_MATCH " + ("PASS" if tsv_sha == EXPECTED_TSV else "FAIL"))
    emit("PE_PATH " + PE)
    emit("PE_SHA256 " + pe_sha)
    emit("PE_EXPECTED " + EXPECTED_PE)
    emit("PE_HASH_MATCH " + ("PASS" if pe_sha == EXPECTED_PE else "FAIL"))
    emit("IMAGE_BASE " + hx(pe.OPTIONAL_HEADER.ImageBase))
    for s in pe.sections:
        emit("SECTION " + s.Name.decode("ascii", "replace").rstrip("\x00")
             + " VA " + hx(pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress)
             + " VSIZE " + hx(s.Misc_VirtualSize)
             + " RAW_PTR " + hx(s.PointerToRawData)
             + " RAW_SIZE " + hx(s.SizeOfRawData)
             + " CHAR " + hx(s.Characteristics)
             + " EXEC " + ("YES" if (s.Characteristics & 0x20000000) else "NO"))

    # Stream corpus exactly once. Store only the bounded window and the small
    # set of lookup/caller rows needed by the card.
    rows = {}
    body_rows = []
    tsv_bytes = {}
    tsv_byte_sources = {}
    phys_lines = 0
    parse_failures = 0
    e8_prefix_total = 0
    e8_prefix_body = 0
    e8_all_by_target = {}
    with open(TSV, "r", encoding="utf-8", errors="replace") as f:
        for raw in f:
            phys_lines += 1
            fields = raw.rstrip("\r\n").split("\t")
            if len(fields) < 4:
                parse_failures += 1
                continue
            try:
                addr = int(fields[0], 16)
                b = fields[1].strip()
                mnemonic = fields[2]
                operands = fields[3]
            except Exception:
                parse_failures += 1
                continue
            if len(b) >= 2 and b[0].lower() == "e" and b[1].lower() == "8":
                e8_prefix_total += 1
                if BODY_LO <= addr <= BODY_HI:
                    e8_prefix_body += 1
            if b.lower().startswith("e8"):
                target = parse_operand_address(operands)
                if target is not None:
                    e8_all_by_target.setdefault(target, []).append((addr, b, operands))
            if BODY_LO <= addr <= BODY_HI:
                body_rows.append((addr, b, mnemonic, operands))
            if addr <= BYTE_HI:
                try:
                    inst_bytes = bytes.fromhex(b)
                except ValueError:
                    parse_failures += 1
                    inst_bytes = b""
                for i, byte_val in enumerate(inst_bytes):
                    a = addr + i
                    if BYTE_LO <= a <= BYTE_HI:
                        tsv_bytes[a] = byte_val
                        tsv_byte_sources[a] = addr
            if (BODY_LO <= addr <= BODY_HI) or addr in RELEASE:
                rows[addr] = (b, mnemonic, operands)

    emit("")
    emit("SECTION 2 STREAM STATISTICS")
    emit("TSV_PHYSICAL_LINES " + str(phys_lines))
    emit("TSV_EXPECTED_ROWS 1392706")
    emit("TSV_ROW_COUNT_MATCH " + ("PASS" if phys_lines == 1392706 else "FAIL"))
    emit("TSV_PARSE_FAILURES " + str(parse_failures))
    emit("TSV_CORPUS_ROWS_STORED " + str(len(rows)))
    emit("BODY_ROWS_STORED " + str(len(body_rows)))
    emit("E8_PREFIX_ROWS_ALL " + str(e8_prefix_total))
    emit("E8_PREFIX_ROWS_IN_BODY_WINDOW " + str(e8_prefix_body))

    emit("")
    emit("SECTION 3 EXACT BYTE TABLE 0x7ca1d0 THROUGH 0x7ca220")
    emit("ADDR PE_BYTE PE_HEX TSV_BYTE TSV_HEX TSV_SOURCE AGREE SECTION")
    byte_agreement = True
    for va in range(BYTE_LO, BYTE_HI + 1):
        pb = pe_bytes[va]
        tb = tsv_bytes.get(va)
        agree = (pb is not None and tb == pb)
        if not agree:
            byte_agreement = False
        emit(hx(va) + " "
             + ("NA" if pb is None else str(pb)) + " "
             + ("NA" if pb is None else ("%02x" % pb)) + " "
             + ("NA" if tb is None else str(tb)) + " "
             + ("NA" if tb is None else ("%02x" % tb)) + " "
             + ("NA" if va not in tsv_byte_sources else hx(tsv_byte_sources[va])) + " "
             + ("PASS" if agree else "FAIL") + " "
             + section_for_va(pe, va))

    emit("")
    emit("SECTION 4 FLAGGED FOUR-BYTE AND EIGHT-BYTE CANDIDATES")
    emit("FLAG_ADDR WIDTH CANDIDATE RAW_LE IN_EXEC_SECTION SECTION EXACT_CORPUS_ROW RELEASE_FAMILY")
    candidate_set = set()
    candidate_list = []
    for flagged in FLAGGED:
        if flagged not in rows:
            emit(hx(flagged) + " 4 NA NO_ROW_AT_FLAG NONE NO NO NO")
            emit(hx(flagged) + " 8 NO_ROW_AT_FLAG NONE NO NO NO")
            continue
        b = rows[flagged][0]
        for width in (4, 8):
            raw = b[:width * 2]
            try:
                val = int.from_bytes(bytes.fromhex(raw), "little")
            except ValueError:
                emit(hx(flagged) + " " + str(width) + " " + raw + " PARSE_FAIL NONE NO NO NO")
                continue
            in_exec = in_exec_section(pe, val)
            exact = val in rows
            fam = val in RELEASE
            emit(hx(flagged) + " " + str(width) + " " + hx(val) + " " + raw + " "
                 + ("YES" if in_exec else "NO") + " " + section_for_va(pe, val) + " "
                 + ("YES" if exact else "NO") + " " + ("YES" if fam else "NO"))
            candidate_set.add(val)
            candidate_list.append((flagged, width, val))

    emit("")
    emit("SECTION 5 EXACT CORPUS ROWS FOR CANDIDATES")
    emit("CANDIDATE FLAG_SOURCES BYTES MNEMONIC OPERANDS RELEASE_FAMILY")
    resolved = []
    for val in sorted(candidate_set):
        if val not in rows:
            continue
        b, mnemonic, operands = rows[val]
        sources = ",".join(hx(flagged) + "/" + str(width)
                           for flagged, width, v in candidate_list if v == val)
        fam = val in RELEASE
        emit(hx(val) + " " + sources + " " + b + " " + mnemonic + " " + operands + " "
             + ("YES" if fam else "NO"))
        resolved.append(val)

    emit("")
    emit("SECTION 6 OBSERVED INDIRECT JMP TABLE BASES AND REAL SLOT TARGETS")
    emit("TABLE_BASE SLOT_INDEX SLOT_ADDR SLOT_BYTES SLOT_VALUE IN_EXEC EXACT_ROW RELEASE_FAMILY")
    real_targets = set()
    for base in OBSERVED_TABLES:
        for idx in range(8):
            slot_addr = base + idx * 4
            off = pe_va_to_off(pe, slot_addr)
            if off is None:
                continue
            raw = pe.__data__[off:off + 4]
            val = struct.unpack("<I", raw)[0]
            exact = val in rows
            fam = val in RELEASE
            emit(hx(base) + " " + str(idx) + " " + hx(slot_addr) + " "
                 + raw.hex() + " " + hx(val) + " "
                 + ("YES" if in_exec_section(pe, val) else "NO") + " "
                 + ("YES" if exact else "NO") + " " + ("YES" if fam else "NO"))
            if exact:
                real_targets.add(val)

    emit("")
    emit("SECTION 7 E8 CALL ROWS TARGETING ANY RESOLVED CANDIDATE")
    emit("CALL_ADDR CALL_BYTES CALL_OPERANDS TARGET")
    e8_calls = []
    if candidate_set or real_targets:
        targets = sorted(candidate_set | real_targets)
        for target in targets:
            for addr, b, operands in e8_all_by_target.get(target, []):
                e8_calls.append((addr, b, operands, target))
    for addr, b, operands, target in e8_calls:
        emit(hx(addr) + " " + b + " " + operands + " " + hx(target))
    if not e8_calls:
        emit("ZERO corpus E8 call rows target any resolved candidate")
    emit("E8_CALL_COUNT " + str(len(e8_calls)))
    emit("E8_CALL_SCOPE WHOLE_CORPUS_INDEX")

    emit("")
    emit("SECTION 8 JMP OR CALL ROWS IN BODY REFERENCING FLAGGED DATA ADDRESSES")
    emit("ADDR BYTES MNEMONIC OPERANDS FLAGGED_BASE")
    ref_rows = []
    for addr, b, mnemonic, operands in body_rows:
        if mnemonic.lower() not in ("jmp", "call"):
            continue
        base = contains_flagged_base(operands, FLAGGED)
        if base is not None:
            ref_rows.append((addr, b, mnemonic, operands, base))
    for addr, b, mnemonic, operands, base in ref_rows:
        emit(hx(addr) + " " + b + " " + mnemonic + " " + operands + " " + hx(base))
    if not ref_rows:
        emit("ZERO jmp or call rows in the 0x7ca090 body reference the flagged data addresses")
    emit("REFERENCE_ROW_COUNT " + str(len(ref_rows)))
    emit("ALL_INDIRECT_JMP_BASES_IN_BODY")
    for addr, b, mnemonic, operands in body_rows:
        if mnemonic.lower() == "jmp" and "dword ptr" in operands.lower():
            emit(hx(addr) + " " + b + " " + operands)

    emit("")
    emit("SECTION 9 FAKE CONTROLS")
    emit("CONTROL_TYPE TARGET BASE BYTES IN_EXEC EXACT_ROW EXPECTED RESULT")
    fake_results = []
    for flagged in FLAGGED:
        target = flagged + 1
        off = pe_va_to_off(pe, target)
        raw = None if off is None else pe.__data__[off:off + 4].hex()
        exact = target in rows
        ok = (not exact)
        fake_results.append(ok)
        emit("FLAG_PLUS_ONE " + hx(flagged) + " " + hx(target) + " "
             + ("NA" if raw is None else raw) + " "
             + ("YES" if in_exec_section(pe, target) else "NO") + " "
             + ("YES" if exact else "NO") + " NO_EXACT_ROW "
             + ("PASS" if ok else "FAIL"))
    for flagged, width, val in candidate_list:
        target = val + 1
        off = pe_va_to_off(pe, target)
        raw = None if off is None else pe.__data__[off:off + 4].hex()
        exact = target in rows
        ok = (not exact)
        fake_results.append(ok)
        emit("CANDIDATE_PLUS_ONE " + hx(flagged) + "/" + str(width) + " " + hx(target) + " "
             + ("NA" if raw is None else raw) + " "
             + ("YES" if in_exec_section(pe, target) else "NO") + " "
             + ("YES" if exact else "NO") + " NO_EXACT_ROW "
             + ("PASS" if ok else "FAIL"))
    emit("POSITIVE_CONTROL_COUNT " + str(len(candidate_list)))
    emit("NEGATIVE_CONTROL_COUNT " + str(len(fake_results)))
    emit("FAKE_CONTROLS_PASS " + ("PASS" if fake_results and all(fake_results) else "FAIL"))

    emit("")
    emit("SECTION 10 CONTROLS AND VERDICT INPUTS")
    emit("HASHES_AND_ROWS " + ("PASS" if (tsv_sha == EXPECTED_TSV and pe_sha == EXPECTED_PE and phys_lines == 1392706 and parse_failures == 0) else "FAIL"))
    emit("PE_TSV_BYTE_AGREEMENT " + ("PASS" if byte_agreement else "FAIL"))
    emit("FAKE_CONTROLS " + ("PASS" if fake_results and all(fake_results) else "FAIL"))
    emit("RESOLVED_CANDIDATE_COUNT " + str(len(resolved)))
    emit("RELEASE_FAMILY_EXACT_CANDIDATES " + str(sum(1 for v in resolved if v in RELEASE)))
    emit("RELEASE_FAMILY_EXACT_REAL_TABLE_TARGETS " + str(sum(1 for v in real_targets if v in RELEASE)))
    emit("REAL_TABLE_EXACT_TARGETS " + str(len(real_targets)))
    emit("VERDICT_RULE H1 if any resolved candidate is an exact release-family row; H2 if all resolved targets are internal or data-path rows and none is a release-family row; H3 if static bytes cannot resolve or a fake control fails")
    emit("VERDICT_INPUTS_END")

    text = "\n".join(lines_out) + "\n"
    if "\r" in text or chr(96) in text:
        sys.stderr.write("ERROR: CR or backtick in output\n")
        sys.exit(2)
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print("WROTE", OUT, "LINES", len(lines_out), "BYTES", len(text.encode()))


if __name__ == "__main__":
    main()
