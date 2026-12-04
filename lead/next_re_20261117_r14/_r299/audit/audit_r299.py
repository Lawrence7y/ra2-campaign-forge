#!/usr/bin/env python3
import hashlib
import re
import sys
from collections import defaultdict
from pathlib import Path

import pefile

EXPECTED_CORPUS_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_ROWS = 1392706
IMAGE_BASE = 0x400000

SLOT_QUERIES = [0x7E11A4, 0x7E11B0, 0x7E1250, 0x7E1240, 0x7E11A5, 0x7E11B1]
FAKE_SLOTS = [0x7E11A5, 0x7E11B1]
REAL_EDGE_TARGETS = [0x7CBEC1, 0x7CBECA, 0x7CBED3, 0x7CBE1C]
FAKE_EDGE_TARGETS = [0x7CBEC2, 0x7CBECB, 0x7CBED4, 0x7CBE1D]
EDGE_TARGETS = REAL_EDGE_TARGETS + FAKE_EDGE_TARGETS
BODY_STARTS = [0x7CBEC1, 0x7CBECA, 0x7CBED3, 0x7CBE1C, 0x7C970C]
REAL_GLOBALS = [0xB78BC0, 0xB78BBC]
FAKE_GLOBALS = [0xB78BC1, 0xB78BBD]
VTABLE_VALUES = [0x7E195C, 0x7EDFAC, 0x7F108C]
ANCHOR_VAS = [0x7CBEC1, 0x7CBECA, 0x7CBED3, 0x7CBE1C, 0x7CBDE4, 0x7CBDF5,
              0x815DC0, 0x815DD0, 0x815DD4, 0x815DDC]
WINDOW_VAS = [0x815DC0, 0x815DD0, 0x815DD4, 0x815DDC]
WINDOW_SIZE = 32

WRITE_MNEMONICS = {
    "mov", "movzx", "movsx", "movsxd", "lea", "add", "sub", "and", "or",
    "xor", "inc", "dec", "sar", "shl", "shr", "rol", "ror", "adc", "sbb",
    "neg", "not", "xchg", "cmpxchg", "pop", "imul", "bts", "btr", "btc"
}
RMW_MNEMONICS = {
    "add", "sub", "and", "or", "xor", "inc", "dec", "sar", "shl", "shr",
    "rol", "ror", "adc", "sbb", "neg", "not", "xchg", "cmpxchg", "bts",
    "btr", "btc"
}


def find_base():
    here = Path(__file__).resolve().parent
    for p in [here] + list(here.parents):
        if (p / "ra2bench" / "gamemd.exe").is_file() and (p / "_r281_lead" / "insn.tsv").is_file():
            return p
    raise SystemExit("base_not_found")


def split_operands(s):
    out = []
    depth = 0
    cur = ""
    for ch in s:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def has_token(s, value):
    pat = r"(?<![0-9a-fA-F])0x%x(?![0-9a-fA-F])" % value
    return re.search(pat, s, re.I) is not None


def classify_global(op, mnem, value):
    ops = split_operands(op)
    base = mnem.split()[0].lower()
    in_dest = bool(ops) and has_token(ops[0], value)
    in_src = any(has_token(o, value) for o in ops[1:])
    if not in_dest and not in_src:
        return None
    if in_dest and base in RMW_MNEMONICS:
        return "read_write"
    if in_dest and base in WRITE_MNEMONICS:
        return "write"
    return "read"


def decode_e8(addr, bs):
    if len(bs) < 5 or bs[0] != 0xE8:
        return None
    rel = int.from_bytes(bs[1:5], "little", signed=True)
    return (addr + 5 + rel) & 0xFFFFFFFF


def main():
    base = find_base()
    out_path = Path(__file__).resolve().parent / "audit_out.txt"
    corpus_path = base / "_r281_lead" / "insn.tsv"
    pe_path = base / "ra2bench" / "gamemd.exe"

    pe_bytes = pe_path.read_bytes()
    pe_sha = hashlib.sha256(pe_bytes).hexdigest()
    pe = pefile.PE(data=bytearray(pe_bytes), fast_load=False)

    sections = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin1")
        sections.append((name, s.VirtualAddress, s.Misc_VirtualSize,
                         s.PointerToRawData, s.SizeOfRawData))

    def va_to_offset(va, size):
        rva = va - IMAGE_BASE
        for name, sec_va, vsize, raw_ptr, raw_size in sections:
            span = max(vsize, raw_size)
            if sec_va <= rva < sec_va + span:
                delta = rva - sec_va
                off = raw_ptr + delta
                if delta + size <= raw_size and off + size <= len(pe_bytes):
                    return off, name
                return None, name
        return None, ""

    imports = defaultdict(list)
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll.decode("latin1") if entry.dll else ""
        for imp in entry.imports:
            name = imp.name.decode("latin1") if imp.name else "ordinal_%d" % imp.ordinal
            imports[int(imp.address)].append((dll, name))

    corpus_hasher = hashlib.sha256()
    rows = 0
    edges = defaultdict(list)
    body_rows = {s: [] for s in BODY_STARTS}
    active = {s: False for s in BODY_STARTS}

    with corpus_path.open("rb") as f:
        for raw in f:
            rows += 1
            corpus_hasher.update(raw)
            line = raw.rstrip(b"\n")
            if line.endswith(b"\r"):
                line = line[:-1]
            parts = line.split(b"\t", 3)
            if len(parts) < 4:
                continue
            try:
                addr = int(parts[0], 16)
                bs = bytes.fromhex(parts[1].decode("ascii"))
            except (ValueError, UnicodeDecodeError):
                continue
            mnem = parts[2].decode("latin1")
            op = parts[3].decode("latin1")

            target = decode_e8(addr, bs)
            if target in EDGE_TARGETS:
                edges[target].append((addr, bs, mnem, op))

            for start in BODY_STARTS:
                if not active[start] and addr == start:
                    active[start] = True
                if active[start]:
                    body_rows[start].append((addr, bs, mnem, op))
                    if mnem.split()[0].lower() == "ret":
                        active[start] = False

    corpus_sha = corpus_hasher.hexdigest()

    body_info = {}
    for start in BODY_STARTS:
        br = body_rows[start]
        if not br:
            body_info[start] = None
            continue
        joined = b"".join(x[1] for x in br)
        end_va = br[-1][0]
        end_exclusive = end_va + len(br[-1][1])
        off, sec_name = va_to_offset(start, len(joined))
        pe_match = off is not None and pe_bytes[off:off + len(joined)] == joined
        body_info[start] = {
            "rows": br,
            "count": len(br),
            "byte_count": len(joined),
            "end_va": end_va,
            "end_exclusive": end_exclusive,
            "section": sec_name,
            "offset": off,
            "pe_match": pe_match
        }

    anchors = {}
    for va in ANCHOR_VAS:
        off, sec_name = va_to_offset(va, WINDOW_SIZE)
        if off is None:
            anchors[va] = (b"", "", None)
        else:
            anchors[va] = (pe_bytes[off:off + WINDOW_SIZE], sec_name, off)

    ascii_results = {}
    for va in WINDOW_VAS:
        window = anchors[va][0]
        matches = []
        for m in re.finditer(rb"[\x20-\x7e]{4,}", window):
            matches.append((m.start(), m.group().decode("ascii")))
        ascii_results[va] = matches

    lines = []
    lines.append("R299_AUDIT_BEGIN record_kind=numbers_and_assertions")
    lines.append("INPUT corpus_path=_r281_lead/insn.tsv corpus_sha256=%s corpus_rows=%d" % (corpus_sha, rows))
    lines.append("INPUT pe_path=ra2bench/gamemd.exe pe_sha256=%s image_base=0x%x" % (pe_sha, IMAGE_BASE))
    lines.append("SECTIONS count=%d" % len(sections))
    for name, sec_va, vsize, raw_ptr, raw_size in sections:
        lines.append("SECTION name=%s va=0x%x vsize=0x%x raw_ptr=0x%x raw_size=0x%x" %
                     (name, sec_va, vsize, raw_ptr, raw_size))

    lines.append("IMPORTS query_count=%d" % len(SLOT_QUERIES))
    for slot in SLOT_QUERIES:
        vals = imports.get(slot, [])
        detail = " ".join("dll=%s name=%s" % (dll, name) for dll, name in vals)
        lines.append("IMPORT slot=0x%x count=%d%s" % (slot, len(vals), (" " + detail) if detail else ""))

    lines.append("EDGES query_count=%d" % len(EDGE_TARGETS))
    for target in EDGE_TARGETS:
        elist = edges.get(target, [])
        lines.append("EDGE target=0x%x count=%d" % (target, len(elist)))
        for addr, bs, mnem, op in elist:
            lines.append("EDGE_ROW target=0x%x source=0x%x bytes=%s mnem=%s op=%s" %
                         (target, addr, bs.hex(), mnem, op))

    lines.append("BODIES count=%d" % len(BODY_STARTS))
    for start in BODY_STARTS:
        info = body_info[start]
        if info is None:
            lines.append("BODY start=0x%x missing=1" % start)
            continue
        lines.append("BODY start=0x%x end_va=0x%x end_exclusive=0x%x insn_count=%d byte_count=%d section=%s offset=0x%x pe_match=%d" %
                     (start, info["end_va"], info["end_exclusive"], info["count"],
                      info["byte_count"], info["section"], info["offset"], int(info["pe_match"])))
        for addr, bs, mnem, op in info["rows"]:
            lines.append("BODY_ROW start=0x%x addr=0x%x bytes=%s mnem=%s op=%s" %
                         (start, addr, bs.hex(), mnem, op))

    lines.append("PATTERNS body_count=%d" % len(BODY_STARTS))
    fake_global_total = 0
    for start in BODY_STARTS:
        info = body_info[start]
        if info is None:
            continue
        rows_local = info["rows"]

        for value in REAL_GLOBALS:
            counts = {"read": 0, "write": 0, "read_write": 0}
            for addr, bs, mnem, op in rows_local:
                cls = classify_global(op, mnem, value)
                if cls:
                    counts[cls] += 1
                    lines.append("PATTERN_GLOBAL_REF start=0x%x addr=0x%x global=0x%x class=%s mnem=%s op=%s" %
                                 (start, addr, value, cls, mnem, op))
            lines.append("PATTERN_GLOBAL_COUNT start=0x%x global=0x%x read=%d write=%d read_write=%d total=%d" %
                         (start, value, counts["read"], counts["write"], counts["read_write"], sum(counts.values())))

        for value in FAKE_GLOBALS:
            n = 0
            for addr, bs, mnem, op in rows_local:
                if has_token(op, value):
                    n += 1
                    lines.append("PATTERN_FAKE_GLOBAL_REF start=0x%x addr=0x%x global=0x%x mnem=%s op=%s" %
                                 (start, addr, value, mnem, op))
            fake_global_total += n
            lines.append("PATTERN_FAKE_GLOBAL_COUNT start=0x%x global=0x%x count=%d" % (start, value, n))

        e8_targets = []
        for addr, bs, mnem, op in rows_local:
            target = decode_e8(addr, bs)
            if target is not None:
                e8_targets.append(target)
                lines.append("PATTERN_E8_CALL start=0x%x addr=0x%x target=0x%x bytes=%s" %
                             (start, addr, target, bs.hex()))
        lines.append("PATTERN_E8_COUNT start=0x%x count=%d targets=%s" %
                     (start, len(e8_targets), ",".join("0x%x" % x for x in e8_targets)))

        indirect_slots = []
        reg_indirect = 0
        for addr, bs, mnem, op in rows_local:
            base_mnem = mnem.split()[0].lower()
            if base_mnem != "call" or len(bs) < 2 or bs[0] != 0xFF:
                continue
            modrm = bs[1]
            if (modrm & 0x38) != 0x10:
                continue
            mod = modrm >> 6
            rm = modrm & 7
            if mod == 3:
                reg_indirect += 1
                continue
            slot = None
            if mod == 0 and rm == 5 and len(bs) >= 6:
                slot = int.from_bytes(bs[2:6], "little")
            else:
                m = re.search(r"\[(0x[0-9a-f]+)\]", op, re.I)
                if m:
                    slot = int(m.group(1), 16)
            if slot is not None:
                imported = imports.get(slot, [])
                imp_name = imported[0][1] if imported else ""
                indirect_slots.append(slot)
                lines.append("PATTERN_INDIRECT_SLOT start=0x%x addr=0x%x slot=0x%x bytes=%s import=%s" %
                             (start, addr, slot, bs.hex(), imp_name))
        lines.append("PATTERN_INDIRECT_SLOT_COUNT start=0x%x count=%d slots=%s" %
                     (start, len(indirect_slots), ",".join("0x%x" % x for x in indirect_slots)))
        lines.append("PATTERN_INDIRECT_REGISTER_COUNT start=0x%x count=%d" % (start, reg_indirect))

        rep_movs = 0
        for addr, bs, mnem, op in rows_local:
            low = mnem.lower()
            if "movs" in low and ("rep" in low or bs[:1] == b"\xf3"):
                rep_movs += 1
                lines.append("PATTERN_REP_MOVS start=0x%x addr=0x%x mnem=%s bytes=%s" %
                             (start, addr, mnem, bs.hex()))
        lines.append("PATTERN_REP_MOVS_COUNT start=0x%x count=%d" % (start, rep_movs))

        for value in VTABLE_VALUES:
            n = 0
            for addr, bs, mnem, op in rows_local:
                ops = split_operands(op)
                if mnem.split()[0].lower() in {"mov", "movq", "movabs"} and has_token(op, value) and ops and "[" in ops[0]:
                    n += 1
                    lines.append("PATTERN_VTABLE_IMM_STORE start=0x%x addr=0x%x value=0x%x mnem=%s op=%s" %
                                 (start, addr, value, mnem, op))
            lines.append("PATTERN_VTABLE_IMM_STORE_COUNT start=0x%x value=0x%x count=%d" % (start, value, n))

        n5518 = 0
        for addr, bs, mnem, op in rows_local:
            ops = split_operands(op)
            if has_token(op, 0x5518) and ops and has_token(ops[0], 0x5518) and mnem.split()[0].lower() in WRITE_MNEMONICS:
                n5518 += 1
                lines.append("PATTERN_5518_WRITE start=0x%x addr=0x%x mnem=%s op=%s" % (start, addr, mnem, op))
        lines.append("PATTERN_5518_WRITE_COUNT start=0x%x count=%d" % (start, n5518))

        nsubesp = 0
        for addr, bs, mnem, op in rows_local:
            ops = split_operands(op)
            if mnem.split()[0].lower() == "sub" and ops and ops[0].lower() == "esp":
                nsubesp += 1
                lines.append("PATTERN_SUB_ESP start=0x%x addr=0x%x mnem=%s op=%s" % (start, addr, mnem, op))
        lines.append("PATTERN_SUB_ESP_COUNT start=0x%x count=%d" % (start, nsubesp))

    lines.append("ANCHORS count=%d" % len(ANCHOR_VAS))
    for va in ANCHOR_VAS:
        window, sec_name, off = anchors[va]
        off_text = ("0x%x" % off) if off is not None else "none"
        lines.append("ANCHOR va=0x%x section=%s offset=%s length=%d bytes=%s" %
                     (va, sec_name, off_text, len(window), window.hex()))

    lines.append("ASCII_WINDOWS window_size=%d count=%d" % (WINDOW_SIZE, len(WINDOW_VAS)))
    for va in WINDOW_VAS:
        matches = ascii_results[va]
        lines.append("ASCII_WINDOW va=0x%x count=%d" % (va, len(matches)))
        for off, text in matches:
            lines.append("ASCII va=0x%x offset=0x%x substr=%s" % (va, off, text))

    assertions = []

    def add_assert(name, ok, detail=""):
        assertions.append((name, bool(ok), detail))

    add_assert("pe_sha256", pe_sha == EXPECTED_PE_SHA, "expected=%s actual=%s" % (EXPECTED_PE_SHA, pe_sha))
    add_assert("corpus_sha256", corpus_sha == EXPECTED_CORPUS_SHA, "expected=%s actual=%s" % (EXPECTED_CORPUS_SHA, corpus_sha))
    add_assert("corpus_rows", rows == EXPECTED_ROWS, "expected=%d actual=%d" % (EXPECTED_ROWS, rows))
    add_assert("image_base", IMAGE_BASE == pe.OPTIONAL_HEADER.ImageBase,
               "expected=0x%x actual=0x%x" % (IMAGE_BASE, pe.OPTIONAL_HEADER.ImageBase))

    names_7e11a4 = [n for d, n in imports.get(0x7E11A4, [])]
    names_7e11b0 = [n for d, n in imports.get(0x7E11B0, [])]
    names_7e1250 = [n for d, n in imports.get(0x7E1250, [])]
    add_assert("import_0x7e11a4", len(names_7e11a4) == 1 and names_7e11a4[0] != "GetProcAddress" and names_7e11a4 != names_7e11b0,
               "count=%d name=%s not_GetProcAddress=%d distinct_from_0x7e11b0=%d" %
               (len(names_7e11a4), names_7e11a4[0] if names_7e11a4 else "",
                int(bool(names_7e11a4) and names_7e11a4[0] != "GetProcAddress"),
                int(names_7e11a4 != names_7e11b0)))
    add_assert("import_0x7e11b0", len(names_7e11b0) == 1 and names_7e11b0[0] != "GetProcAddress" and names_7e11b0 != names_7e11a4,
               "count=%d name=%s not_GetProcAddress=%d distinct_from_0x7e11a4=%d" %
               (len(names_7e11b0), names_7e11b0[0] if names_7e11b0 else "",
                int(bool(names_7e11b0) and names_7e11b0[0] != "GetProcAddress"),
                int(names_7e11b0 != names_7e11a4)))
    add_assert("import_0x7e1250_GetProcAddress", "GetProcAddress" in names_7e1250,
               "count=%d names=%s" % (len(names_7e1250), ",".join(names_7e1250)))
    fake_slot_counts = [len(imports.get(s, [])) for s in FAKE_SLOTS]
    add_assert("fake_import_slots_zero", all(n == 0 for n in fake_slot_counts),
               "slots=%s counts=%s" % (",".join("0x%x" % s for s in FAKE_SLOTS), ",".join(str(n) for n in fake_slot_counts)))

    fake_target_counts = [len(edges.get(t, [])) for t in FAKE_EDGE_TARGETS]
    add_assert("fake_edge_targets_zero", all(n == 0 for n in fake_target_counts),
               "targets=%s counts=%s" %
               (",".join("0x%x" % t for t in FAKE_EDGE_TARGETS), ",".join(str(n) for n in fake_target_counts)))
    real_target_counts = [len(edges.get(t, [])) for t in REAL_EDGE_TARGETS]
    add_assert("real_edge_targets_nonempty", all(n > 0 for n in real_target_counts),
               "targets=%s counts=%s" %
               (",".join("0x%x" % t for t in REAL_EDGE_TARGETS), ",".join(str(n) for n in real_target_counts)))
    add_assert("fake_globals_zero", fake_global_total == 0, "total=%d" % fake_global_total)

    src_7cbde4 = [x for x in edges.get(0x7CBE1C, []) if x[0] == 0x7CBDE4]
    ok_7cbde4 = len(src_7cbde4) == 1 and src_7cbde4[0][1].hex() == "e833000000"
    add_assert("e8_at_0x7cbde4_decodes_0x7cbe1c", ok_7cbde4,
               "count=%d bytes=%s target=0x7cbe1c" %
               (len(src_7cbde4), src_7cbde4[0][1].hex() if src_7cbde4 else ""))

    body_counts = [body_info[s]["count"] if body_info[s] else 0 for s in BODY_STARTS]
    add_assert("body_rows_nonempty", all(n > 0 for n in body_counts),
               "starts=%s counts=%s" %
               (",".join("0x%x" % s for s in BODY_STARTS), ",".join(str(n) for n in body_counts)))
    body_matches = [int(body_info[s]["pe_match"]) if body_info[s] else 0 for s in BODY_STARTS]
    add_assert("body_pe_bytes_match", all(n == 1 for n in body_matches),
               "starts=%s matches=%s" %
               (",".join("0x%x" % s for s in BODY_STARTS), ",".join(str(n) for n in body_matches)))

    anchor_lengths = [len(anchors[va][0]) for va in ANCHOR_VAS]
    add_assert("anchors_nonempty", all(n == WINDOW_SIZE for n in anchor_lengths),
               "count=%d lengths=%s" % (len(anchor_lengths), ",".join(str(n) for n in anchor_lengths)))

    qafv_window = anchors[0x815DD0][0]
    qafv_index = qafv_window.find(b"?AV")
    qafv_hits = []
    if qafv_index >= 0:
        m = re.match(rb"[\x20-\x7e]+", qafv_window[qafv_index:])
        if m:
            qafv_hits.append((qafv_index, m.group().decode("ascii")))
    add_assert("window_0x815dd0_qAFV", len(qafv_hits) >= 1,
               "count=%d index=%d match=%s" %
               (len(qafv_hits), qafv_index, qafv_hits[0][1] if qafv_hits else ""))

    for name, ok, detail in assertions:
        lines.append("ASSERT name=%s status=%s %s" % (name, "PASS" if ok else "FAIL", detail))

    preliminary = ("\n".join(lines) + "\n").encode("utf-8")
    cr_count = preliminary.count(b"\r")
    backtick_count = preliminary.count(bytes([96]))
    lf_only = cr_count == 0
    add_assert("output_lf_only", lf_only and backtick_count == 0,
               "cr=%d backticks=%d lf_only=%d" % (cr_count, backtick_count, int(lf_only)))
    lines.append("ASSERT name=output_lf_only status=%s cr=%d backticks=%d lf_only=%d" %
                 ("PASS" if lf_only and backtick_count == 0 else "FAIL", cr_count, backtick_count, int(lf_only)))

    result_bytes = ("\n".join(lines) + "\n").encode("utf-8")
    result_sha = hashlib.sha256(result_bytes).hexdigest()
    lines.append("RESULT_SHA256 %s" % result_sha)
    final_bytes = ("\n".join(lines) + "\n").encode("utf-8")
    final_sha = hashlib.sha256(final_bytes).hexdigest()
    out_path.write_bytes(final_bytes)

    check_bytes = out_path.read_bytes()
    assert b"\r" not in check_bytes
    assert bytes([96]) not in check_bytes
    assert check_bytes.endswith(b"\n")

    failures = [name for name, ok, detail in assertions if not ok]
    print("AUDIT_OUT %s" % out_path)
    print("RESULT_SHA256 %s" % result_sha)
    print("FINAL_FILE_SHA256 %s" % final_sha)
    print("FINAL_BYTES %d" % len(check_bytes))
    print("ASSERTIONS %d FAILURES %d" % (len(assertions), len(failures)))
    if failures:
        print("FAILED " + ",".join(failures))
        sys.exit(1)


if __name__ == "__main__":
    main()
