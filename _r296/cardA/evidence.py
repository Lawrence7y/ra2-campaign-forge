#!/usr/bin/env python3
"""R296 Card A: one streaming pass over insn.tsv plus bounded PE seeks.

Emits _r296/cardA/result.txt and _r296/cardA/SUMMARY_A.md. No gamemd.exe
execution, no whole-.text detail disassembly. All output is LF only and
contains no backtick characters.
"""
import bisect
import hashlib
import re
from pathlib import Path

import pefile

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
TSV = ROOT / "_r281_lead/insn.tsv"
PE = ROOT / "ra2bench/gamemd.exe"
OUT = ROOT / "_r296/cardA/result.txt"
SUMMARY = ROOT / "_r296/cardA/SUMMARY_A.md"

EXPECTED_TSV_SHA256 = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_TSV_ROWS = 1392706
EXPECTED_PE_SHA256 = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_IMAGE_BASE = 0x400000
TARGET = "0x7e5bc4"
EXECUTOR_TOOL_TURNS = 25
FAKE_OPERANDS = ("0x7e5bc5", "0x7e5bc3")
RET_MNEMONICS = ("ret", "retf")
OPCODE_PREFIXES = ("c706", "c700", "c744", "c785")
DEST_PATTERNS = (
    ("dword ptr [esi]", re.compile(r"\Adword ptr \[esi\]\Z")),
    ("dword ptr [eax]", re.compile(r"\Adword ptr \[eax\]\Z")),
    ("dword ptr [esp + offset]", re.compile(r"\Adword ptr \[esp \+ 0x[0-9a-f]+\]\Z")),
    ("dword ptr [ebp + offset]", re.compile(r"\Adword ptr \[ebp \+ 0x[0-9a-f]+\]\Z")),
)
CALL_DIRECT_RE = re.compile(r"\A0x([0-9a-fA-F]+)\Z")


def fmt_row(r):
    return "line=%d addr=0x%x bytes=%s mnemonic=%s operands=%s" % r


def classify_dest(operands):
    dst = operands.split(",", 1)[0].strip()
    for label, pattern in DEST_PATTERNS:
        if pattern.match(dst):
            return label
    return "other:" + dst


def main():
    # ---------- one streaming pass over the TSV ----------
    tsv_hash = hashlib.sha256()
    store_rows = []
    fake_hits = {f: [] for f in FAKE_OPERANDS}
    ret_rows = []
    ret_counter = {}
    call_targets = {}
    current_body = []
    open_bodies = []  # (index_into_groups, body_dict) bodies containing target stores
    groups = []
    nrows = 0

    with open(TSV, "rb") as fh:
        for raw in fh:
            nrows += 1
            tsv_hash.update(raw)
            s = raw.decode("ascii", "replace").rstrip("\r\n")
            parts = s.split("\t", 3)
            if len(parts) < 4:
                continue
            addr_s, rawbytes, mnem, operands = parts
            try:
                addr = int(addr_s, 16)
            except ValueError:
                addr = -1
            row = (nrows, addr, rawbytes, mnem, operands)

            if mnem in RET_MNEMONICS:
                ret_counter[mnem] = ret_counter.get(mnem, 0) + 1
                ret_rows.append(row)
                if open_bodies:
                    for g in open_bodies:
                        g["rows"].append(row)
                        g["end_line"] = nrows
                        g["end_addr"] = addr
                        g["end_mnemonic"] = mnem
                    open_bodies = []
                current_body = []
                continue

            current_body.append(row)

            if TARGET in operands:
                store_rows.append(row)
                if not open_bodies:
                    g = {
                        "start_line": current_body[0][0],
                        "start_addr": current_body[0][1],
                        "rows": list(current_body),
                        "stores": [],
                        "end_line": None,
                        "end_addr": None,
                        "end_mnemonic": None,
                    }
                    groups.append(g)
                    open_bodies.append(g)
                open_bodies[0]["stores"].append(row)

            for fake in FAKE_OPERANDS:
                if fake in operands:
                    fake_hits[fake].append(row)

            if mnem == "call":
                m = CALL_DIRECT_RE.match(operands.strip())
                if m:
                    call_targets.setdefault(int(m.group(1), 16), []).append(addr)

    # ---------- bounded PE seeks ----------
    pe = pefile.PE(str(PE), fast_load=True)
    pe_data = pe.__data__
    image_base = pe.OPTIONAL_HEADER.ImageBase
    anchors = []
    for row in store_rows:
        _line, addr, rawbytes, mnem, operands = row
        rva = addr - image_base
        off = pe.get_offset_from_rva(rva)
        six = pe_data[off:off + 6]
        plus = pe_data[off + 1:off + 7]
        prefix = rawbytes[:4]
        immediate_check = "not_applicable"
        if prefix in ("c706", "c700"):
            imm = int.from_bytes(six[2:6], "little")
            immediate_check = "ok" if imm == 0x7E5BC4 else "MISMATCH:0x%x" % imm
        anchors.append((row, six.hex(), plus.hex(), six != plus, immediate_check))

    # ---------- assemble evidence ----------
    L = []
    A = L.append
    A("R296_CARD_A_EVIDENCE")
    A("TSV_PATH " + str(TSV))
    A("PE_PATH " + str(PE))
    A("TARGET_SUBSTRING " + TARGET)
    A("RET_BOUNDARY_DEFINITION mnemonic in (ret, retf); body = rows after preceding ret through the closing ret row inclusive")
    A("DIRECT_CALL_DEFINITION mnemonic=call and operands exactly 0xADDRESS (no register/indirect operands)")

    A("SECTION_1_STORE_ROWS_AND_NEGATIVE_CONTROLS")
    A("TSV_ROWS %d" % nrows)
    A("TARGET_STORE_ROW_COUNT %d" % len(store_rows))
    for row in store_rows:
        A("STORE " + fmt_row(row))
    for fake in FAKE_OPERANDS:
        A("FAKE_OPERAND_CONTROL operand=%s hits=%d" % (fake, len(fake_hits[fake])))
        for row in fake_hits[fake]:
            A("FAKE_OPERAND_HIT " + fmt_row(row))
    A("RET_MNEMONIC_COUNTS " + " ".join("%s=%d" % kv for kv in sorted(ret_counter.items())))

    A("SECTION_2_ENCLOSING_BODY_GROUPS")
    A("DISTINCT_BODY_COUNT %d" % len(groups))
    body_table = []
    for i, g in enumerate(groups, 1):
        gid = "B%02d" % i
        body_table.append((gid, g))
        A("BODY_GROUP id=%s start_line=%d start_addr=0x%x end_line=%s end_addr=%s end_mnemonic=%s row_count=%d store_count=%d" % (
            gid, g["start_line"], g["start_addr"], g["end_line"],
            ("0x%x" % g["end_addr"]) if g["end_addr"] is not None else "none",
            g["end_mnemonic"], len(g["rows"]), len(g["stores"])))
        for r in g["stores"]:
            A("BODY_STORE id=%s %s dest_class=%s" % (gid, fmt_row(r), classify_dest(r[4])))
        for r in g["rows"]:
            A("BODY_ROW id=%s %s" % (gid, fmt_row(r)))

    A("SECTION_3_BODY_SHAPE")
    all_push_esi = True
    all_mov_esi_ecx = True
    all_dest_esi = True
    shapes = []
    for gid, g in body_table:
        first4 = g["rows"][:4]
        push_esi = any(r[3] == "push" and r[4].strip() == "esi" for r in first4)
        mov_esi_ecx = any(r[3] == "mov" and r[4].strip() == "esi, ecx" for r in first4)
        dests = [classify_dest(r[4]) for r in g["stores"]]
        opcs = {p: sum(1 for r in g["stores"] if r[2].startswith(p)) for p in OPCODE_PREFIXES}
        all_push_esi = all_push_esi and push_esi
        all_mov_esi_ecx = all_mov_esi_ecx and mov_esi_ecx
        all_dest_esi = all_dest_esi and all(d == "dword ptr [esi]" for d in dests)
        shapes.append((gid, g, push_esi, mov_esi_ecx, dests, opcs))
        A("SHAPE id=%s entry=0x%x push_esi_in_first4=%s mov_esi_ecx_in_first4=%s dest_classes=%s target_store_opcodes=%s" % (
            gid, g["start_addr"], str(push_esi).lower(), str(mov_esi_ecx).lower(),
            ",".join(dests), ",".join("%s=%d" % kv for kv in opcs.items())))
        for r in first4:
            A("FIRST4 id=%s %s" % (gid, fmt_row(r)))

    A("SECTION_4_DIRECT_CALL_CENSUS")
    any_calls = False
    for gid, g in body_table:
        entry = g["start_addr"]
        hits = call_targets.get(entry, [])
        fake = entry + 1
        fake_hits_c = call_targets.get(fake, [])
        if hits:
            any_calls = True
        A("CALL_CENSUS id=%s entry=0x%x hits=%d addresses=%s" % (
            gid, entry, len(hits), ",".join("0x%x" % a for a in hits)))
        A("FAKE_ENTRY_CONTROL id=%s entry=0x%x hits=%d addresses=%s" % (
            gid, fake, len(fake_hits_c), ",".join("0x%x" % a for a in fake_hits_c)))

    A("SECTION_5_PE_ANCHORS")
    pe_ok = True
    for row, six, plus, differs, check in anchors:
        pe_ok = pe_ok and differs and check == "ok"
        A("PE_ANCHOR addr=0x%x bytes_from_tsv=%s six_byte_prefix=%s plus_one_six_bytes=%s differs=%s immediate_check=%s" % (
            row[1], row[2], six, plus, str(differs).lower(), check))
    A("PE_IMAGE_BASE 0x%x" % image_base)

    A("SECTION_6_VERDICT")
    h1_conditions = {
        "body_count_le_3": len(groups) <= 3,
        "all_push_esi_in_first4": all_push_esi,
        "all_mov_esi_ecx_in_first4": all_mov_esi_ecx,
        "all_dest_dword_ptr_esi": all_dest_esi,
        "no_direct_e8_callers": not any_calls,
    }
    verdict = "H1" if all(h1_conditions.values()) else "H2"
    A("H1_CONDITIONS " + " ".join("%s=%s" % (k, str(v).lower()) for k, v in h1_conditions.items()))
    A("VERDICT %s" % verdict)
    A("BODY_SHAPE_NOTE decoded syntactic structure only; no runtime object identity, allocation, slot value or dispatch inference")

    body = "\n".join(L) + "\n"
    body_sha = hashlib.sha256(body.encode("utf-8")).hexdigest()

    A("SECTION_7_HASHES_AND_COUNTS")
    A("RESULT_SHA256_BODY " + body_sha)
    A("RESULT_SHA256 " + body_sha)
    A("TSV_SHA256 " + tsv_hash.hexdigest())
    A("TSV_SHA256_EXPECTED " + EXPECTED_TSV_SHA256)
    A("TSV_SHA256_MATCH %s" % str(tsv_hash.hexdigest() == EXPECTED_TSV_SHA256).lower())
    A("TSV_ROW_COUNT %d" % nrows)
    A("TSV_ROW_COUNT_EXPECTED %d" % EXPECTED_TSV_ROWS)
    A("TSV_ROW_COUNT_MATCH %s" % str(nrows == EXPECTED_TSV_ROWS).lower())
    pe_sha = hashlib.sha256(pe_data).hexdigest()
    A("PE_SHA256 " + pe_sha)
    A("PE_SHA256_EXPECTED " + EXPECTED_PE_SHA256)
    A("PE_SHA256_MATCH %s" % str(pe_sha == EXPECTED_PE_SHA256).lower())
    A("IMAGE_BASE_MATCH %s" % str(image_base == EXPECTED_IMAGE_BASE).lower())
    A("RESULT_BODY_CR_COUNT %d" % body.count("\r"))
    A("RESULT_BODY_BACKTICK_COUNT %d" % body.count(chr(96)))
    final = "\n".join(L) + "\n"
    A("FINAL_TEXT_CR_COUNT %d" % final.count("\r"))
    A("FINAL_TEXT_BACKTICK_COUNT %d" % final.count(chr(96)))
    final = "\n".join(L) + "\n"
    assert final.count("\r") == 0 and final.count(chr(96)) == 0
    OUT.write_bytes(final.encode("utf-8"))
    result_file_sha256 = hashlib.sha256(OUT.read_bytes()).hexdigest()
    final = "\n".join(L) + "\n"
    assert final.count("\r") == 0 and final.count(chr(96)) == 0
    OUT.write_bytes(final.encode("utf-8"))

    # ---------- summary ----------
    S = []
    T = S.append
    T("R296 Card A summary")
    T("")
    T("Verdict: %s" % verdict)
    T("Question: can the 13 vptr stores to 0x7e5bc4 be grouped into a small number of ret-bounded bodies with constructor or assignment shape and direct callers")
    T("H1 conditions: %s" % " ".join("%s=%s" % (k, str(v).lower()) for k, v in h1_conditions.items()))
    T("")
    T("Counts")
    T("TSV rows: %d (expected %d)" % (nrows, EXPECTED_TSV_ROWS))
    T("Exact target stores: %d" % len(store_rows))
    T("Distinct ret-bounded bodies: %d" % len(groups))
    T("Fake operand 0x7e5bc5 hits: %d" % len(fake_hits["0x7e5bc5"]))
    T("Fake operand 0x7e5bc3 hits: %d" % len(fake_hits["0x7e5bc3"]))
    T("PE anchors with differing plus-one bytes and valid c706/c700 immediate: %d of %d" % (sum(1 for a in anchors if a[3] and a[4] == "ok"), len(anchors)))
    T("")
    T("Body table")
    for gid, g, push, mov, dests, opcs in shapes:
        hits = call_targets.get(g["start_addr"], [])
        T("%s entry=0x%x stores=%d rows=%d push_esi_first4=%s mov_esi_ecx_first4=%s dest=%s opcodes=%s direct_calls=%d" % (
            gid, g["start_addr"], len(g["stores"]), len(g["rows"]), str(push).lower(),
            str(mov).lower(), ",".join(dests), ",".join("%s=%d" % kv for kv in opcs.items()), len(hits)))
    T("")
    T("PE anchors")
    for row, six, plus, differs, check in anchors:
        T("0x%x %s plus_one=%s differs=%s immediate=%s" % (
            row[1], six, plus, str(differs).lower(), check))
    T("")
    T("Controls and hashes")
    T("RESULT_SHA256_BODY %s" % body_sha)
    T("RESULT_SHA256 %s" % body_sha)
    T("RESULT_FILE_SHA256 %s" % result_file_sha256)
    T("TSV_SHA256 %s match=%s" % (tsv_hash.hexdigest(), str(tsv_hash.hexdigest() == EXPECTED_TSV_SHA256).lower()))
    T("PE_SHA256 %s match=%s" % (pe_sha, str(pe_sha == EXPECTED_PE_SHA256).lower()))
    T("SUMMARY_CR_COUNT %d SUMMARY_BACKTICK_COUNT %d" % ("\n".join(S).count("\r"), "\n".join(S).count(chr(96))))
    T("Requested turns: 80; actual executor tool-call turns: %d" % EXECUTOR_TOOL_TURNS)
    summary_text = "\n".join(S) + "\n"
    assert summary_text.count("\r") == 0 and summary_text.count(chr(96)) == 0
    SUMMARY.write_bytes(summary_text.encode("utf-8"))

    print("VERDICT", verdict)
    print("STORES", len(store_rows), "BODIES", len(groups), "ROWS", nrows)
    print("RESULT", OUT, len(final), "SUMMARY", SUMMARY, len(summary_text))
    print("RESULT_SHA256_BODY", body_sha)


if __name__ == "__main__":
    main()
