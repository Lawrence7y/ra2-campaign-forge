#!/usr/bin/env python3
# R323U Card B evidence collector. One streaming TSV pass; bounded PE and symbols reads.
import hashlib
import os
import re
import sys

import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUT = os.path.join(ROOT, "_r323/cardU_B")
RES = os.path.join(OUT, "result.txt")
SUM = os.path.join(OUT, "SUMMARY_U_B.md")
SELF = os.path.abspath(__file__)

TARGETS = [0x665FE8, 0x665FF9, 0x66607D, 0x66608E]
FAKES = [0x665FE9, 0x66607E]
PAIRS = [(0x665FE8, 0x665FF9), (0x66607D, 0x66608E)]
BODY_LO, BODY_HI = 0x665647, 0x667A26
CHUNK = 65536

EXPECT = {
    "tsv": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "pe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "sym": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}
EXPECT_ROWS = 1392706

WRITE_MNEMONICS = {
    "mov", "lea", "pop", "add", "sub", "inc", "dec", "xor", "or", "and",
    "adc", "sbb", "neg", "not", "imul", "shl", "shr", "sar", "rol", "ror",
    "movzx", "movsx", "bsf", "bsr", "xchg", "cmov", "movd", "movq",
}


def hx(n):
    return "0x%X" % n


def writes_esi(mnem, ops):
    m = mnem.lower()
    base = "cmov" if m.startswith("cmov") else m
    if base not in WRITE_MNEMONICS:
        return False
    dst = ops.split(",")[0].strip().lower()
    # A memory destination uses ESI only as a base; it does not reassign ESI.
    if "[" in dst or "ptr" in dst:
        return False
    # The destination operand must be the ESI register itself.
    return dst == "esi"


def file_sha(path):
    d = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            d.update(b)
    return d.hexdigest()


def decompose(bs):
    b = bytes.fromhex(bs)
    if len(b) != 10:
        return None
    return {
        "bytes": b,
        "opcode": b[0:1].hex(),
        "modrm": b[1:2].hex(),
        "disp_bytes": b[2:6].hex(),
        "disp_val": int.from_bytes(b[2:6], "little"),
        "imm_bytes": b[6:10].hex(),
        "imm_val": int.from_bytes(b[6:10], "little"),
        "masked": (b[:2] + b"\x00\x00\x00\x00" + b[6:]).hex(),
    }


def main():
    actual_turns = sys.argv[1] if len(sys.argv) > 1 else "not supplied"

    rows, fake_rows = {}, {}
    interval_rows = {p: [] for p in PAIRS}
    calls, rets = [], []
    body_rows, body_gaps = 0, []
    prev = None
    row_count, parse_errors = 0, 0
    tsv_sha = hashlib.sha256()

    # Single streaming TSV pass: hashing and all collection happen together.
    with open(TSV, "rb") as f:
        for raw in f:
            tsv_sha.update(raw)
            row_count += 1
            txt = raw.rstrip(b"\n").rstrip(b"\r").decode("ascii", "replace")
            parts = txt.split("\t")
            if len(parts) < 4:
                parse_errors += 1
                continue
            addr = int(parts[0], 16)
            bs, mnem, ops = parts[1], parts[2], parts[3]
            rec = (addr, bs, mnem, ops)
            rlen = len(bs) // 2
            if addr in TARGETS:
                rows[addr] = rec
            if addr in FAKES:
                fake_rows[addr] = rec
            if BODY_LO <= addr <= BODY_HI:
                body_rows += 1
                if prev is not None and addr != prev[0] + prev[1]:
                    body_gaps.append((prev[0], addr))
                prev = (addr, rlen)
                if mnem == "call" and bs.lower().startswith("e8"):
                    calls.append(rec)
                if mnem.startswith("ret"):
                    rets.append(rec)
            for call, store in PAIRS:
                if call < addr < store:
                    interval_rows[(call, store)].append(rec)

    pe_sha = file_sha(PE)
    sym_sha = file_sha(SYM)

    # Bounded symbols.json read: fixed-size chunks, capped contexts.
    sym_hits, sym_chunks = [], 0
    with open(SYM, "rb") as f:
        base_off = 0
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            sym_chunks += 1
            low = b.lower()
            start = 0
            while True:
                i = low.find(b"7e4dd8", start)
                if i < 0:
                    break
                s, e = max(0, i - 100), min(len(b), i + 12)
                ctx = b[s:e].decode("ascii", "replace").replace("\n", " ").replace("\r", " ")
                sym_hits.append((base_off + i, ctx))
                start = i + 1
                if len(sym_hits) >= 8:
                    break
            if len(sym_hits) >= 8:
                break
            base_off += len(b)

    # Bounded PE reads: headers via pefile, then 64-byte anchors only.
    pe = pefile.PE(PE)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    anchors = {}
    with open(PE, "rb") as f:
        for a in TARGETS:
            rva = a - image_base
            ofs = pe.get_offset_from_rva(rva)
            f.seek(ofs)
            data = f.read(64)
            anchors[a] = (ofs, data, int.from_bytes(data[:4], "little"))

    dec = {}
    for a in (0x665FF9, 0x66608E):
        dec[a] = decompose(rows[a][1]) if a in rows else None

    out = []
    A = out.append
    A("R323U Card B - slot-store base derivation in the parent body")
    A("static only; no runtime execution-order claim; no object identity beyond symbols mapping")
    A("")
    A("[HASHES AND CORPUS CONTROLS]")
    A("insn.tsv sha256 actual " + tsv_sha.hexdigest() + " expected " + EXPECT["tsv"] + " match=" + str(tsv_sha.hexdigest() == EXPECT["tsv"]))
    A("gamemd.exe sha256 actual " + pe_sha + " expected " + EXPECT["pe"] + " match=" + str(pe_sha == EXPECT["pe"]))
    A("symbols.json sha256 actual " + sym_sha + " expected " + EXPECT["sym"] + " match=" + str(sym_sha == EXPECT["sym"]))
    A("row_count actual " + str(row_count) + " expected " + str(EXPECT_ROWS) + " match=" + str(row_count == EXPECT_ROWS))
    A("parse_errors " + str(parse_errors))
    A("")

    A("[1] EXACT TSV ROWS AT FOUR KNOWN ADDRESSES")
    for a in TARGETS:
        if a in rows:
            A(hx(a) + " bytes=" + rows[a][1] + " mnemonic=" + rows[a][2] + " operands=" + rows[a][3])
        else:
            A(hx(a) + " MISSING")
    A("positive_control_all_four_present " + str(all(a in rows for a in TARGETS)))
    A("negative_control_fake_0x665FE9_absent " + str(0x665FE9 not in fake_rows) + " fake_0x66607E_absent " + str(0x66607E not in fake_rows))
    A("")

    A("[2] DECODED ROWS BETWEEN EACH CONSTRUCTOR CALL AND ITS SLOT STORE")
    interval_verdict = {}
    for call, store in PAIRS:
        A("interval " + hx(call) + " .. " + hx(store))
        ir = interval_rows[(call, store)]
        A("intervening_row_count " + str(len(ir)))
        esi_rows = []
        for addr, bs, mnem, ops in ir:
            flag = writes_esi(mnem, ops)
            A("row " + hx(addr) + " bytes=" + bs + " mnemonic=" + mnem + " operands=" + ops + " operands_contain_esi=" + str("esi" in ops.lower()) + " writes_esi_decoded=" + str(flag))
            if "esi" in ops.lower():
                esi_rows.append((addr, mnem, ops, flag))
        A("esi_mentioning_row_count " + str(len(esi_rows)))
        A("decoded_esi_write_count " + str(sum(1 for x in esi_rows if x[3])))

        cb, sb = rows.get(call), rows.get(store)
        gap_list = []
        if cb and sb:
            expect = call + len(cb[1]) // 2
            pa, pl = call, len(cb[1]) // 2
            for addr, bs, _, _ in ir:
                if addr != pa + pl:
                    gap_list.append((pa, addr))
                pa, pl = addr, len(bs) // 2
            if pa + pl != store:
                gap_list.append((pa, store))
            contiguous = (len(gap_list) == 0)
        else:
            contiguous = False
        A("interval_contiguous_by_address_and_byte_length " + str(contiguous) + " gaps=" + repr(gap_list))
        rets_between = [r for r in rets if call < r[0] < store]
        A("ret_rows_inside_interval " + str(len(rets_between)) + " " + repr([(hx(r[0]), r[2]) for r in rets_between]))
        A("call_rows_inside_interval " + str(sum(1 for c in calls if call < c[0] < store)))
        interval_verdict[(call, store)] = {
            "contiguous": contiguous,
            "esi_writes": [x for x in esi_rows if x[3]],
        }
        A("")

    A("[3] ALL DIRECT E8 CALLS AND RET ROWS INSIDE " + hx(BODY_LO) + " .. " + hx(BODY_HI))
    A("body_row_count " + str(body_rows) + " body_address_gaps " + str(len(body_gaps)) + " first_gaps=" + repr(body_gaps[:8]))
    A("direct_e8_call_count " + str(len(calls)))
    for c in calls[:200]:
        A("call " + hx(c[0]) + " bytes=" + c[1] + " operands=" + c[3])
    if len(calls) > 200:
        A("call_list_truncated_after_200 total=" + str(len(calls)))
    A("ret_row_count " + str(len(rets)))
    for r in rets[:200]:
        A("ret " + hx(r[0]) + " bytes=" + r[1] + " mnemonic=" + r[2] + " operands=" + r[3])
    if len(rets) > 200:
        A("ret_list_truncated_after_200 total=" + str(len(rets)))
    A("")

    A("[4] RAW BYTE DECOMPOSITION OF THE TWO STORE ROWS")
    d1, d2 = dec[0x665FF9], dec[0x66608E]
    for a, d in ((0x665FF9, d1), (0x66608E, d2)):
        if d is None:
            A(hx(a) + " MISSING_OR_NOT_10_BYTES")
            continue
        A(hx(a) + " raw=" + d["bytes"].hex() + " length=" + str(len(d["bytes"])))
        A("  opcode=" + d["opcode"] + " modrm=" + d["modrm"] + " disp_bytes=" + d["disp_bytes"] + " disp_le=" + hx(d["disp_val"]) + " imm_bytes=" + d["imm_bytes"] + " imm_le=" + hx(d["imm_val"]))
    if d1 and d2:
        nums1 = re.findall(r"0x[0-9a-fA-F]+", rows[0x665FF9][3])
        nums2 = re.findall(r"0x[0-9a-fA-F]+", rows[0x66608E][3])
        A("operand_numbers_0x665FF9 " + repr(nums1) + " operand_numbers_0x66608E " + repr(nums2))
        A("disp_matches_operand " + str(int(nums1[0], 16) == d1["disp_val"] and int(nums2[0], 16) == d2["disp_val"]))
        A("imm_matches_operand " + str(int(nums1[1], 16) == d1["imm_val"] and int(nums2[1], 16) == d2["imm_val"]))
        A("opcode_equal " + str(d1["opcode"] == d2["opcode"]))
        A("modrm_equal " + str(d1["modrm"] == d2["modrm"]))
        A("imm_equal " + str(d1["imm_bytes"] == d2["imm_bytes"]))
        A("masked_equal_modulo_disp32 " + str(d1["masked"] == d2["masked"]))
        A("masked_0x665FF9 " + d1["masked"] + " masked_0x66608E " + d2["masked"])
    else:
        A("decomposition_incomplete")
    A("")

    A("[5] 64-BYTE PE ANCHORS")
    A("image_base " + hx(image_base))
    for a in TARGETS:
        ofs, data, dv = anchors[a]
        A(hx(a) + " rva=" + hx(a - image_base) + " file_offset=" + hx(ofs) + " read_len=" + str(len(data)))
        A("  bytes64=" + data.hex())
        A("  le_dword_at_anchor=" + hx(dv))
        if a in rows:
            rb = bytes.fromhex(rows[a][1])
            A("  tsv_bytes_prefix_matches_pe_anchor=" + str(data[:len(rb)] == rb) + " tsv_len=" + str(len(rb)))
    A("required_control_pe_anchor_0x665FF9_matches_tsv " + str(anchors[0x665FF9][1][:len(bytes.fromhex(rows[0x665FF9][1]))] == bytes.fromhex(rows[0x665FF9][1])))
    A("")

    A("[6] BOUNDED SYMBOLS.JSON READ (constant 0x7E4DD8 only)")
    A("chunk_size " + str(CHUNK) + " chunks_read " + str(sym_chunks) + " hits_capped_at_8 " + str(len(sym_hits)))
    for off, ctx in sym_hits:
        A("hit_offset " + str(off) + " context=" + ctx)
    if not sym_hits:
        A("no_7E4DD8_literal_mapping_in_bounded_read")
    A("")

    endpoints_ok = all(a in rows for a in TARGETS)
    hashes_ok = (tsv_sha.hexdigest() == EXPECT["tsv"] and pe_sha == EXPECT["pe"] and sym_sha == EXPECT["sym"] and row_count == EXPECT_ROWS)
    contiguous_ok = all(v["contiguous"] for v in interval_verdict.values())
    esi_written = any(v["esi_writes"] for v in interval_verdict.values())
    encodings_differ = not (d1 and d2 and d1["opcode"] == d2["opcode"] and d1["modrm"] == d2["modrm"])
    fakes_ok = (0x665FE9 not in fake_rows and 0x66607E not in fake_rows)
    anchor_ok = anchors[0x665FF9][1][:10] == bytes.fromhex(rows[0x665FF9][1]) if 0x665FF9 in rows else False

    if not (endpoints_ok and hashes_ok and contiguous_ok and fakes_ok and anchor_ok):
        verdict = "H3"
    elif esi_written or encodings_differ:
        verdict = "H2"
    else:
        verdict = "H1"

    A("[VERDICT]")
    A("verdict " + verdict)
    A("H1_condition ESI_not_reassigned_in_either_interval AND opcode_and_modrm_identical_modulo_disp32 = " + str((not esi_written) and (not encodings_differ)))
    A("H2_condition ESI_reassigned_on_a_path OR store_encodings_differ_beyond_disp = " + str(esi_written or encodings_differ))
    A("H3_condition decoded_rows_insufficient_or_controls_failed = " + str(not (endpoints_ok and hashes_ok and contiguous_ok and fakes_ok and anchor_ok)))
    A("esi_writes_between_call_and_store " + repr({hx(k[0]): [hx(x[0]) for x in v["esi_writes"]] for k, v in interval_verdict.items()}))
    A("store_opcode_equal " + str(bool(d1 and d2 and d1["opcode"] == d2["opcode"])) + " store_modrm_equal " + str(bool(d1 and d2 and d1["modrm"] == d2["modrm"])) + " equal_modulo_disp32 " + str(bool(d1 and d2 and d1["masked"] == d2["masked"])))
    A("controls_hash_match " + str(hashes_ok) + " endpoints " + str(endpoints_ok) + " fake_absent " + str(fakes_ok) + " interval_contiguous " + str(contiguous_ok) + " pe_anchor_match " + str(anchor_ok))
    A("")

    sum_lines = [
        "# R323U Card B Summary",
        "",
        "Verdict: " + verdict,
        "",
        "Question: do the decoded instructions between each constructor call and its following slot store reassign ESI, and do the two stores share opcode and modrm bytes apart from the displacement?",
        "",
        "Findings:",
        "- 0x665FE8 call 0x477be0, then 0x665FF9 store with bytes " + (rows[0x665FF9][1] if 0x665FF9 in rows else "MISSING") + ".",
        "- 0x66607D call 0x477be0, then 0x66608E store with bytes " + (rows[0x66608E][1] if 0x66608E in rows else "MISSING") + ".",
        "- Decoded ESI writes between call and store: " + repr({hx(k[0]): [hx(x[0]) for x in v["esi_writes"]] for k, v in interval_verdict.items()}) + ".",
        "- Store opcode equal: " + str(bool(d1 and d2 and d1["opcode"] == d2["opcode"])) + "; modrm equal: " + str(bool(d1 and d2 and d1["modrm"] == d2["modrm"])) + "; equal modulo disp32: " + str(bool(d1 and d2 and d1["masked"] == d2["masked"])) + ".",
        "- Displacements: " + (hx(d1["disp_val"]) + " versus " + hx(d2["disp_val"]) if d1 and d2 else "unavailable") + "; common immediate: " + (hx(d1["imm_val"]) if d1 else "unavailable") + ".",
        "- ret rows inside either interval: " + repr([(hx(r[0]), r[2]) for r in rets if any(c < r[0] < s for c, s in PAIRS)]) + ".",
        "",
        "PE anchors (image base " + hx(image_base) + "):",
    ]
    for a in TARGETS:
        ofs, data, dv = anchors[a]
        sum_lines.append("- " + hx(a) + " rva " + hx(a - image_base) + " file offset " + hx(ofs) + " le_dword " + hx(dv) + " first 16 anchor bytes " + data[:16].hex())
    sum_lines += [
        "",
        "Counts and hashes:",
        "- TSV rows: " + str(row_count) + " (expected " + str(EXPECT_ROWS) + ").",
        "- insn.tsv sha256: " + tsv_sha.hexdigest(),
        "- gamemd.exe sha256: " + pe_sha,
        "- symbols.json sha256: " + sym_sha,
        "- direct E8 calls in body: " + str(len(calls)) + "; ret rows in body: " + str(len(rets)) + "; body rows: " + str(body_rows) + ".",
        "- bounded symbols.json chunks read: " + str(sym_chunks) + "; 7E4DD8 literal hits: " + str(len(sym_hits)) + ".",
        "",
        "Controls:",
        "- Positive: all four exact rows present " + str(endpoints_ok) + "; three hashes and row count match " + str(hashes_ok) + "; PE anchor at 0x665FF9 matches TSV row " + str(anchor_ok) + "; both intervals contiguous " + str(contiguous_ok) + ".",
        "- Negative: fake 0x665FE9 and 0x66607E absent " + str(fakes_ok) + "; no ret splits either interval " + str(not any(c < r[0] < s for c, s in PAIRS for r in rets)) + ".",
        "- Requested turns: 80; actual turns: " + str(actual_turns) + ".",
        "",
        "Limits: static decoded rows only. No claim about runtime execution order, no object identity beyond any literal symbols.json mapping, no dynamic inference.",
        "",
    ]

    res_text = "\n".join(out) + "\n"
    sum_text = "\n".join(sum_lines) + "\n"
    self_bytes = open(SELF, "rb").read()
    payloads = {
        "result.txt": res_text.encode("utf-8"),
        "SUMMARY_U_B.md": sum_text.encode("utf-8"),
        "evidence.py": self_bytes,
    }
    cr_line = "output_file_CR_counts " + repr({k: v.count(b"\r") for k, v in payloads.items()})
    bt_line = "output_file_backtick_counts " + repr({k: v.count(bytes([96])) for k, v in payloads.items()})
    A(cr_line)
    A(bt_line)
    A("positive_control_zero_CR_and_backticks " + str(all(b"\r" not in v and bytes([96]) not in v for v in payloads.values())))
    res_text = "\n".join(out) + "\n"

    with open(RES, "w", encoding="utf-8", newline="") as f:
        f.write(res_text)
    with open(SUM, "w", encoding="utf-8", newline="") as f:
        f.write(sum_text)
    print("verdict=" + verdict)
    print("rows=" + str(row_count) + " endpoints=" + str(endpoints_ok) + " hashes=" + str(hashes_ok) + " contiguous=" + str(contiguous_ok) + " fakes_absent=" + str(fakes_ok) + " anchor=" + str(anchor_ok))
    print("esi_writes=" + repr({hx(k[0]): [hx(x[0]) for x in v["esi_writes"]] for k, v in interval_verdict.items()}))
    print("opcode_equal=" + str(bool(d1 and d2 and d1["opcode"] == d2["opcode"])) + " modrm_equal=" + str(bool(d1 and d2 and d1["modrm"] == d2["modrm"])) + " masked_equal=" + str(bool(d1 and d2 and d1["masked"] == d2["masked"])))
    print(cr_line)
    print(bt_line)
    print("wrote " + RES + " and " + SUM)


if __name__ == "__main__":
    main()
