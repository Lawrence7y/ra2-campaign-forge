#!/usr/bin/env python3
import hashlib
import re
import struct
import sys
from pathlib import Path

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
TSV = ROOT / "_r281_lead/insn.tsv"
PE = ROOT / "ra2bench/gamemd.exe"
RESULT_DIR = ROOT / "_r328"
TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_ROWS = 1392706
EXPECTED_ROWS_MAP = {
    0x7D4B0F: ("8b0d98cb8700", "mov", "ecx, dword ptr [0x87cb98]"),
    0x7D4B15: ("a19ccb8700", "mov", "eax, dword ptr [0x87cb9c]"),
    0x7D4B1A: ("03c1", "add", "eax, ecx"),
    0x7D4B20: ("8d0449", "lea", "eax, [ecx + ecx*2]"),
    0x7D4B23: ("c1e002", "shl", "eax, 2"),
    0x7D4B29: ("83c00c", "add", "eax, 0xc"),
    0x7D4B2C: ("836402fc00", "and", "dword ptr [edx + eax - 4], 0"),
    0x7D4B31: ("8b1598cb8700", "mov", "edx, dword ptr [0x87cb98]"),
    0x7D4B37: ("8b3d9ccb8700", "mov", "edi, dword ptr [0x87cb9c]"),
    0x7D4B3E: ("03fa", "add", "edi, edx"),
    0x7D4B46: ("890f", "mov", "dword ptr [edi], ecx"),
    0x7D5952: ("8b1598cb8700", "mov", "edx, dword ptr [0x87cb98]"),
    0x7D5958: ("8b0d9ccb8700", "mov", "ecx, dword ptr [0x87cb9c]"),
    0x7D595E: ("03ca", "add", "ecx, edx"),
    0x7D5965: ("8d0c52", "lea", "ecx, [edx + edx*2]"),
    0x7D5968: ("c1e102", "shl", "ecx, 2"),
    0x7D596E: ("83c10c", "add", "ecx, 0xc"),
    0x7D5971: ("836439fc00", "and", "dword ptr [ecx + edi - 4], 0"),
    0x7D5976: ("8b3d98cb8700", "mov", "edi, dword ptr [0x87cb98]"),
    0x7D597C: ("8b1d9ccb8700", "mov", "ebx, dword ptr [0x87cb9c]"),
    0x7D5983: ("03df", "add", "ebx, edi"),
    0x7D48DE: ("8b0da4cb8700", "mov", "ecx, dword ptr [0x87cba4]"),
    0x7D48EA: ("8d0c49", "lea", "ecx, [ecx + ecx*2]"),
    0x7D48ED: ("8d0c8a", "lea", "ecx, [edx + ecx*4]"),
    0x7D4B96: ("8b0da4cb8700", "mov", "ecx, dword ptr [0x87cba4]"),
    0x7D4BA9: ("8d3c49", "lea", "edi, [ecx + ecx*2]"),
    0x7D4BAC: ("8d3cba", "lea", "edi, [edx + edi*4]"),
    0x7D5A32: ("8b0da4cb8700", "mov", "ecx, dword ptr [0x87cba4]"),
    0x7D5A44: ("8d3c49", "lea", "edi, [ecx + ecx*2]"),
    0x7D5A47: ("8d3cba", "lea", "edi, [edx + edi*4]"),
}
UNIQUE = (0x7D48DE, 0x7D4B96, 0x7D5A32, 0x7D4B2C, 0x7D4B46, 0x7D5971)
FAKE = (0x7D4B30, 0x7D4B47, 0x7D5972, 0x7D48DF, 0x7D4B97, 0x7D5A33)
OWNERS = ((0x7D4A10, 0x7D4B91), (0x7D58F0, 0x7D5A2D))
ORDER = (
    (0x7D4B0F, 0x7D4B2C), (0x7D4B15, 0x7D4B2C),
    (0x7D4B31, 0x7D4B46), (0x7D4B37, 0x7D4B46),
    (0x7D5952, 0x7D5971), (0x7D5958, 0x7D5971),
    (0x7D5976, 0x7D5983), (0x7D597C, 0x7D5983),
)
FIRST_USE = ((0x7D48DE, 0x7D48EA), (0x7D4B96, 0x7D4BA9), (0x7D5A32, 0x7D5A44))
PE_DWORDS = ((0x87CB98, 3), (0x87CB9C, 7), (0x87CBA4, 10))
AUDIT_TOKENS = (
    "TALLY AGREE 2 DISAGREE 0 UNSUPPORTED 2",
    "Q1_H1",
    "Q2_H1",
    "A1 executor_A UNSUPPORTED",
    "B1 executor_A NOT_APPLICABLE executor_B AGREE Q2_H1",
    "B2 executor_A UNSUPPORTED executor_B AGREE",
)
HYGIENE = (
    "a/evidence.py", "a/result.txt", "a/SUMMARY_A.md",
    "b/evidence.py", "b/result.txt", "b/SUMMARY_B.md",
    "audit/AUDIT.md", "audit/evidence.py",
)
RESULTS = []


def check(name, condition, detail=""):
    ok = bool(condition)
    RESULTS.append((name, ok))
    print(("PASS" if ok else "FAIL"), name, detail)


def file_sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def is_ret(mnemonic):
    return mnemonic in ("ret", "retn", "retf") or mnemonic.endswith("ret")


def has_ecx_source(row):
    ops = row["ops"].lower()
    parts = [part.strip() for part in ops.split(",")]
    sources = parts[1:] if len(parts) > 1 else []
    if any("ecx" in part for part in sources):
        return True
    return len(parts) == 1 and row["mnem"] in ("lea", "add", "sub", "and", "or", "xor", "mov", "imul") and "ecx" in ops


def rva_to_offset(rva, sections):
    for virtual_address, virtual_size, raw_size, raw_address in sections:
        if virtual_address <= rva < virtual_address + max(virtual_size, raw_size):
            return raw_address + rva - virtual_address
    return None


def main():
    negative = "--negative" in sys.argv
    check("tsv_sha", file_sha(TSV) == TSV_SHA)
    check("pe_sha", file_sha(PE) == PE_SHA)
    rows = []
    with TSV.open(encoding="latin1") as handle:
        for line in handle:
            parts = line.rstrip("\n").split("\t")
            if len(parts) == 4:
                rows.append({
                    "addr": int(parts[0], 16),
                    "bytes": parts[1].strip().lower(),
                    "mnem": parts[2].strip().lower(),
                    "ops": parts[3].strip(),
                })
    index = {row["addr"]: i for i, row in enumerate(rows)}
    check("row_count", len(rows) == EXPECTED_ROWS, str(len(rows)))
    check("addr_monotonic", all(rows[i]["addr"] < rows[i + 1]["addr"] for i in range(len(rows) - 1)))
    for address, expected in EXPECTED_ROWS_MAP.items():
        row = rows[index[address]] if address in index else None
        check("row_%x" % address, row is not None and (row["bytes"], row["mnem"], row["ops"]) == expected)
    for address in UNIQUE:
        check("unique_%x" % address, sum(1 for row in rows if row["addr"] == address) == 1)
    for address in FAKE:
        check("fake_absent_%x" % address, address not in index)
    for address in (0x7D4B0F, 0x7D4B15, 0x7D4B31, 0x7D4B37, 0x7D4B2C, 0x7D4B46, 0x7D5952, 0x7D5958, 0x7D5971, 0x7D5976, 0x7D597C):
        position = index[address]
        left = position
        while left >= 0 and not is_ret(rows[left]["mnem"]):
            left -= 1
        right = position
        while right < len(rows) and not is_ret(rows[right]["mnem"]):
            right += 1
        owner = (rows[left + 1]["addr"], rows[right]["addr"])
        check("owner_%x" % address, owner in OWNERS, "%x-%x" % owner)
    for before, after in ORDER:
        check("order_%x_before_%x" % (before, after), index[before] < index[after])
    for reader, candidate in FIRST_USE:
        position = index[reader]
        found = None
        for i in range(position + 1, len(rows)):
            row = rows[i]
            if is_ret(row["mnem"]):
                break
            if has_ecx_source(row):
                found = row["addr"]
                break
        check("first_use_%x" % reader, found == candidate, hex(found) if found else "none")
    data = PE.read_bytes()
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    coff = pe_offset + 4
    section_count = struct.unpack_from("<H", data, coff + 2)[0]
    optional_size = struct.unpack_from("<H", data, coff + 16)[0]
    section_table = coff + 20 + optional_size
    sections = []
    for i in range(section_count):
        position = section_table + i * 40
        virtual_size, virtual_address, raw_size, raw_address = struct.unpack_from("<IIII", data, position + 8)
        sections.append((virtual_address, virtual_size, raw_size, raw_address))
    for virtual_address, value in PE_DWORDS:
        offset = rva_to_offset(virtual_address - 0x400000, sections)
        check("pe_%x" % virtual_address, offset is not None and struct.unpack_from("<I", data, offset)[0] == value, hex(offset) if offset else "none")
    audit = (RESULT_DIR / "audit/AUDIT.md").read_text()
    for token in AUDIT_TOKENS:
        check("audit_" + hashlib.md5(token.encode()).hexdigest()[:8], token in audit, token)
    for relative in HYGIENE:
        blob = (RESULT_DIR / relative).read_bytes()
        check("hygiene_" + relative.replace("/", "_"), blob.count(b"\r") == 0 and blob.count(b"`") == 0)
    results = RESULTS
    if negative:
        results = [(name, ok) for name, ok in results]
        for i, (name, ok) in enumerate(results):
            if name == "tsv_sha":
                results[i] = (name, False)
                print("NEGATIVE_CONTROL flipped", name)
                break
        for i, (name, ok) in enumerate(results):
            if name == "hygiene_audit_evidence.py":
                results[i] = (name, False)
                print("NEGATIVE_CONTROL flipped", name)
                break
    print("TOTAL", sum(1 for _, ok in results if ok), "/", len(results))
    return 0 if all(ok for _, ok in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
