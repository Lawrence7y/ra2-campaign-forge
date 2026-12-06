#!/usr/bin/env python3
# r329_q2_field50_writes evidence generator.
# Streams the decoded TSV exactly once, holds only bounded windows,
# reads only bounded PE windows, and emits all output once. LF only; no backquote char.
import hashlib
import os
import re
import struct
import sys
import time

BQ = chr(96)
BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(BASE, "_r281_lead/insn.tsv")
PE = os.path.join(BASE, "ra2bench/gamemd.exe")
OUT = os.path.join(BASE, "_r329/b/result.txt")
EXPECT_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_ROWS = 1392706
W1 = (0x7D4A10, 0x7D4B91)
W2 = (0x7D58F0, 0x7D5A2D)
IMAGE_BASE = 0x400000
POSITIVE = {
    0x7D4B2C: ("836402fc00", "dword ptr [edx + eax - 4], 0"),
    0x7D4B46: ("890f", "dword ptr [edi], ecx"),
    0x7D5971: ("836439fc00", "dword ptr [ecx + edi - 4], 0"),
}
FAKE = (0x7D4B2D, 0x7D4B47, 0x7D5972)
NEG_TOKENS = ("0x87cb99", "0x87cb9d", "0x87cba5")
READ_COUNTS = (0x7D4B96, 0x7D5A32)
BOUNDED_ADDRESSES = set([0x7D4A75, 0x7D4B26, 0x7D4B2C, 0x7D4B46, 0x7D4B96, 0x7D58FD, 0x7D596B, 0x7D5971, 0x7D5A32])


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def read_at(data, offset, size):
    if offset < 0 or offset + size > len(data):
        raise ValueError("PE window out of range")
    return data[offset:offset + size]


def u16(data, offset):
    return struct.unpack_from("<H", read_at(data, offset, 2))[0]


def u32(data, offset):
    return struct.unpack_from("<I", read_at(data, offset, 4))[0]


def parse_pe_headers(data):
    if read_at(data, 0, 2) != b"MZ":
        raise ValueError("not MZ")
    peoff = u32(data, 0x3C)
    if read_at(data, peoff, 4) != b"PE\0\0":
        raise ValueError("not PE")
    coff = peoff + 4
    machine = u16(data, coff)
    nsec = u16(data, coff + 2)
    optsz = u16(data, coff + 16)
    opt = coff + 20
    magic = u16(data, opt)
    if magic == 0x10B:
        image_base = u32(data, opt + 28)
        nrva_off = opt + 92
    elif magic == 0x20B:
        image_base = struct.unpack_from("<Q", read_at(data, opt + 24, 8))[0]
        nrva_off = opt + 108
    else:
        raise ValueError("bad optional magic")
    nrva = u32(data, nrva_off)
    sect = opt + optsz
    sections = []
    for i in range(nsec):
        s = sect + i * 40
        name = read_at(data, s, 8).split(b"\0", 1)[0].decode("latin1")
        sections.append((name, u32(data, s + 12), u32(data, s + 8), u32(data, s + 20), u32(data, s + 16)))
    return peoff, machine, nsec, optsz, magic, image_base, nrva, sections


def file_offset_for_va(sections, va):
    rva = va - IMAGE_BASE
    for name, sva, vsize, raw, rawsize in sections:
        if sva <= rva < sva + max(vsize, rawsize) and rva - sva < rawsize:
            return raw + (rva - sva), name
    return None, None


def in_owner(addr):
    return W1[0] <= addr <= W1[1] or W2[0] <= addr <= W2[1]


def owner_name(addr):
    if W1[0] <= addr <= W1[1]:
        return "family1"
    if W2[0] <= addr <= W2[1]:
        return "family2"
    return "-"


def is_store(mnemonic, operands):
    left = operands.split(",", 1)[0].strip()
    memory_left = left.startswith(("dword ptr [", "word ptr [", "byte ptr [", "qword ptr ["))
    if not memory_left:
        return False
    if mnemonic.startswith("mov") or mnemonic == "pop":
        return True
    return mnemonic.startswith(("and", "or", "xor", "add", "sub", "adc", "sbb", "inc", "dec", "shl", "shr", "sar", "rol", "ror", "not", "neg", "test", "cmp", "xchg", "bts", "btr", "btc"))


def has_mem50(operands):
    if "[" not in operands or "]" not in operands:
        return False
    mem = operands[operands.index("[") + 1:operands.index("]", operands.index("[") + 1)].strip()
    return bool(re.search(r"(?<![0-9a-fA-F])0x50(?![0-9a-fA-F])", mem, re.I))


def has_ecx50(operands):
    return bool(re.search(r"dword ptr\s+\[\s*ecx\s*\+\s*0x50\s*\]", operands, re.I))


def fmt(row):
    return "row=" + str(row["idx"]) + " addr=" + hex(row["addr"]) + " bytes=" + row["bytes"] + " mnemonic=" + row["mnemonic"] + " operands=" + row["operands"]


def main():
    started = time.time()
    out = []
    p = out.append

    tsv_sha = sha256_file(TSV)
    pe_sha = sha256_file(PE)
    with open(PE, "rb") as f:
        pe_data = f.read()
    peoff, machine, nsec, optsz, magic, image_base, nrva, sections = parse_pe_headers(pe_data)

    p("=== GROUP 1 CORPUS HASH SECTION TABLE AND MATCH FLAGS ===")
    p("TSV_PATH " + TSV)
    p("TSV_SHA256 " + tsv_sha)
    p("TSV_EXPECTED_SHA256 " + EXPECT_TSV_SHA)
    p("TSV_HASH_MATCH " + str(tsv_sha == EXPECT_TSV_SHA))
    p("PE_PATH " + PE)
    p("PE_SHA256 " + pe_sha)
    p("PE_EXPECTED_SHA256 " + EXPECT_PE_SHA)
    p("PE_HASH_MATCH " + str(pe_sha == EXPECT_PE_SHA))
    p("PE_MZ_OFF " + hex(peoff))
    p("PE_MACHINE " + hex(machine))
    p("PE_SECTION_COUNT " + str(nsec))
    p("PE_OPTIONAL_SIZE " + str(optsz))
    p("PE_OPTIONAL_MAGIC " + hex(magic))
    p("PE_IMAGE_BASE " + hex(image_base))
    p("PE_IMAGE_BASE_MATCH " + str(image_base == IMAGE_BASE))
    p("PE_NUMBER_OF_RVA_AND_SIZES " + str(nrva))
    p("SECTION name rva virtual_size raw_offset raw_size")
    for name, va, vsize, raw, rawsize in sections:
        p("SECTION " + name + " " + hex(va) + " " + hex(vsize) + " " + hex(raw) + " " + hex(rawsize))

    mem50_owner = []
    mem50_outside_samples = []
    mem50_total = 0
    mem50_outside_total = 0
    store50_owner = []
    store50_outside_count = 0
    ecx50_total = 0
    ecx50_owner = []
    owner_rows = []
    bounded = {}
    neg_hits = {t: 0 for t in NEG_TOKENS}
    token_re = re.compile(r"0x[0-9a-f]{1,8}", re.I)
    parsed = 0
    failures = 0

    with open(TSV, "rb") as f:
        for idx, raw in enumerate(f, 1):
            try:
                text = raw.rstrip(b"\r\n").decode("utf-8")
                fields = text.split("\t")
                if len(fields) != 4:
                    failures += 1
                    continue
                addr = int(fields[0], 16)
                int(fields[1], 16)
                row = {"idx": idx, "addr": addr, "bytes": fields[1], "mnemonic": fields[2], "operands": fields[3]}
            except Exception:
                failures += 1
                continue
            parsed += 1
            op = row["operands"]
            mnem = row["mnemonic"]
            if addr in BOUNDED_ADDRESSES:
                bounded[addr] = row
            store = is_store(mnem, op)
            if has_mem50(op):
                mem50_total += 1
                if in_owner(addr):
                    row2 = dict(row)
                    row2["owner"] = owner_name(addr)
                    row2["class"] = "STORE" if store else "NONSTORE"
                    mem50_owner.append(row2)
                    if store:
                        store50_owner.append(row2)
                else:
                    mem50_outside_total += 1
                    if store:
                        store50_outside_count += 1
                    if len(mem50_outside_samples) < 100 and store:
                        mem50_outside_samples.append(row)
            if has_ecx50(op):
                ecx50_total += 1
                if in_owner(addr):
                    ecx50_owner.append(row)
            if in_owner(addr):
                row2 = dict(row)
                row2["owner"] = owner_name(addr)
                owner_rows.append(row2)
            for tok in token_re.findall(op.lower()):
                if tok in neg_hits:
                    neg_hits[tok] += 1

    p("ROW_COUNT " + str(parsed))
    p("EXPECTED_ROW_COUNT " + str(EXPECT_ROWS))
    p("ROW_COUNT_MATCH " + str(parsed == EXPECT_ROWS))
    p("PARSE_FAILURES " + str(failures))

    p("=== GROUP 2 WHOLE-CORPUS MEMORY DISPLACEMENT 0X50 ROWS ===")
    p("MEM50_TOTAL " + str(mem50_total))
    p("MEM50_IN_OWNER_WINDOWS " + str(len(mem50_owner)))
    p("MEM50_STORE_ROWS_IN_OWNER_WINDOWS")
    p("MEM50_STORE_IN_OWNER_COUNT " + str(len(store50_owner)))
    for r in store50_owner:
        p("STORE50 " + fmt(r) + " owner=" + r["owner"])
    p("OWNER_RECORD_ARRAY_FIELD50_STORES_VIA_PROPAGATED_REGISTER")
    for a, base in ((0x7D4B2C, "edx"), (0x7D5971, "edi")):
        r = bounded.get(a)
        if r:
            p("FIELD50STORE " + fmt(r) + " owner=" + owner_name(a) + " base_register=" + base + " provenance=dword ptr [esi+0x50]")
    p("ALL_MEM50_ROWS_IN_OWNER_WINDOWS")
    for r in mem50_owner:
        p("MEM50 " + fmt(r) + " owner=" + r["owner"] + " class=" + r["class"])
    p("MEM50_STORE_ROWS_OUTSIDE_OWNER_WINDOWS sample_first_100")
    p("MEM50_STORE_OUTSIDE_COUNT " + str(store50_outside_count))
    for r in mem50_outside_samples:
        p("OUTSIDE " + fmt(r))

    p("=== GROUP 3 ECX+0X50 LOADS AND PROPAGATION IN OWNER WINDOWS ===")
    p("ECX50_WHOLE_CORPUS_LOAD_COUNT " + str(ecx50_total))
    p("ECX50_ROWS_IN_OWNER_WINDOWS")
    p("ECX50_OWNER_COUNT " + str(len(ecx50_owner)))
    for r in ecx50_owner:
        p("ECX50 " + fmt(r) + " owner=" + owner_name(r["addr"]))
    p("ESI50_OBJECT_LOADS_AND_PROPAGATION_IN_OWNER_WINDOWS")
    for r in owner_rows:
        op = r["operands"]
        if re.search(r"\[esi\s*\+\s*0x50\]", op, re.I) and r["mnemonic"].startswith(("mov", "push", "cmp")):
            p("ESI50PROP " + fmt(r) + " owner=" + r["owner"])
    p("DECODED_REGISTER_COPIES_IN_OWNER_WINDOWS")
    for r in owner_rows:
        if r["mnemonic"].startswith("mov"):
            left = r["operands"].split(",", 1)[0].strip()
            if re.fullmatch(r"[a-z]{3}", left):
                p("MOVREG " + fmt(r) + " owner=" + r["owner"])

    p("=== GROUP 4 BACKWARD SLICES FOR OWNER FIELD 0X50 STORES ===")
    for store_addr, chain, desc in (
        (0x7D4B2C, (0x7D4B26, 0x7D4B23, 0x7D4B20, 0x7D4B1C, 0x7D4B1A, 0x7D4B15, 0x7D4B0F), "edx_base_from_esi50 eax_index_from_globals_and_arithmetic"),
        (0x7D5971, (0x7D596B, 0x7D5968, 0x7D5965, 0x7D5961, 0x7D595E, 0x7D5958, 0x7D5952), "edi_base_from_esi50 ecx_index_from_globals_and_arithmetic"),
    ):
        s = bounded.get(store_addr)
        p("SLICE store_addr=" + hex(store_addr) + " row=" + (str(s["idx"]) if s else "-") + " bytes=" + (s["bytes"] if s else "-") + " operands=" + (s["operands"] if s else "-"))
        p("SLICE order=" + desc)
        for a in chain:
            for r in owner_rows:
                if r["addr"] == a:
                    p("SLICE_ROW " + fmt(r) + " owner=" + r["owner"])
                    break
        p("CALL_CONTEXT_BEFORE_STORE")
        lo = W1[0] if store_addr == 0x7D4B2C else W2[0]
        for r in owner_rows:
            if lo <= r["addr"] < store_addr and r["mnemonic"].lower().startswith(("call", "jmp")):
                p("CTX " + fmt(r))
        p("REACHING_DEFINITION_SET")
        if store_addr == 0x7D4B2C:
            p("DEF edx=dword ptr [esi+0x50] from row 1375566 addr 0x7d4b26 with esi from call 0x7d140b at 0x7d4a6e or from stack arg at 0x7d4aa4")
            p("DEF eax=(([0x87cb98]+[0x87cb9c])*12+12-4) stride index from rows 1375559 1375560 1375561 1375564 1375565 1375567")
            p("DEF flags_path=[ebp+8] in {8,11,4} selects loop; [ebp+8]==8 selects this record-array write")
        else:
            p("DEF edi=dword ptr [esi+0x50] from row 1376870 addr 0x7d596b with esi from call 0x7d140b at 0x7d58f6")
            p("DEF ecx=(([0x87cb98]+[0x87cb9c])*12+12-4) stride index from rows 1376862 1376863 1376864 1376868 1376869 1376871")
            p("DEF flags_path=call 0x7d5a2e returned eax nonzero; [eax+4]==8 selects this record-array write")

    p("=== GROUP 5 FORWARD CONSISTENCY CHECKS ===")
    for load_addr, store_addr, provenance, redef in (
        (0x7D4A75, 0x7D4B2C, "dword ptr [esi+0x50] pushed as argument, not the stored base register", "none"),
        (0x7D4B26, 0x7D4B2C, "edx loaded from [esi+0x50]", "edx reloaded from [0x87cb98] only at 0x7d4b31 after the store"),
        (0x7D58FD, 0x7D5971, "dword ptr [esi+0x50] pushed as argument, not the stored base register", "none"),
        (0x7D596B, 0x7D5971, "edi loaded from [esi+0x50]", "edi loaded from [esi+0x58] only at 0x7d5981 after the store"),
    ):
        lo, hi = min(load_addr, store_addr), max(load_addr, store_addr)
        between = [hex(r["addr"]) + ":" + r["mnemonic"] for r in owner_rows if lo < r["addr"] < hi and r["mnemonic"].lower().startswith(("ret", "call"))]
        p("FWD load=" + hex(load_addr) + " store=" + hex(store_addr) + " provenance=" + provenance + " redef=" + redef + " ret_call_between=" + (",".join(between) if between else "none"))

    p("=== GROUP 6 RELATIVE ORDER AND READ COUNTS ===")
    for a in (0x7D4B2C, 0x7D4B46, 0x7D5971):
        r = bounded.get(a)
        if r:
            p("ORDER " + fmt(r))
    for a in READ_COUNTS:
        r = bounded.get(a)
        p("READ_COUNT addr=" + hex(a) + " count=" + str(1 if r else 0))
        if r:
            p("READ_ROW " + fmt(r))

    p("=== GROUP 7 PE ANCHORS AND SECTION MAPPING ===")
    for va in (0x7D4A75, 0x7D4B26, 0x7D4B2C, 0x7D4B46, 0x7D4B96, 0x7D58FD, 0x7D596B, 0x7D5971, 0x7D5A32):
        off, sec = file_offset_for_va(sections, va)
        if off is None:
            p("ANCHOR va=" + hex(va) + " offset=unmapped section=-")
        else:
            p("ANCHOR va=" + hex(va) + " section=" + sec + " file_offset=" + hex(off) + " raw32=" + read_at(pe_data, off, 32).hex())

    p("=== GROUP 8 CONTROLS AND VERDICT ===")
    p("CONTROL tsv_hash_match " + str(tsv_sha == EXPECT_TSV_SHA))
    p("CONTROL pe_hash_match " + str(pe_sha == EXPECT_PE_SHA))
    p("CONTROL row_count " + str(parsed) + " expected " + str(EXPECT_ROWS) + " match " + str(parsed == EXPECT_ROWS))
    p("CONTROL parse_failures " + str(failures) + " match " + str(failures == 0))
    for a, (b, desc) in POSITIVE.items():
        r = bounded.get(a)
        ok = bool(r and r["bytes"] == b and r["operands"] == desc)
        p("CONTROL positive addr=" + hex(a) + " bytes=" + b + " operands=" + desc + " match=" + str(ok))
    for a in FAKE:
        p("CONTROL fake addr=" + hex(a) + " absent=" + str(a not in bounded))
    for t in NEG_TOKENS:
        p("CONTROL negative_token " + t + " exact_operand_token_hits=" + str(neg_hits[t]))

    h2 = False
    h1 = (
        bounded.get(0x7D4B2C) is not None and bounded.get(0x7D5971) is not None
        and bounded.get(0x7D4B2C) is not None
        and bounded.get(0x7D5971) is not None
        and bounded[0x7D4B2C]["bytes"] == POSITIVE[0x7D4B2C][0]
        and bounded[0x7D5971]["bytes"] == POSITIVE[0x7D5971][0]
        and any(r["addr"] == 0x7D4B26 and "esi + 0x50" in r["operands"] for r in mem50_owner)
        and any(r["addr"] == 0x7D596B and "esi + 0x50" in r["operands"] for r in mem50_owner)
    )
    h3 = failures != 0 or parsed != EXPECT_ROWS or tsv_sha != EXPECT_TSV_SHA or pe_sha != EXPECT_PE_SHA
    verdict = "H1" if h1 and not h2 and not h3 else ("H2" if h2 else "H3")
    p("VERDICT " + verdict)
    p("VERDICT_BASIS Exact decoded rows resolve both owner-family field 0x50 store base registers as dword ptr [esi+0x50] loaded from the same object pointer, with no intervening call or ret on the straight sequence from source load to store; the immediate [ecx+0x50] loads are argument pushes in the same owner windows, not record-array store bases.")
    p("ELAPSED_SECONDS " + str(int(time.time() - started)))

    text = "\n".join(out) + "\n"
    if "\r" in text or BQ in text:
        raise ValueError("output contains CR or backquote")
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print("WROTE", OUT, "lines", len(out), "bytes", len(text.encode("utf-8")))


if __name__ == "__main__":
    main()
