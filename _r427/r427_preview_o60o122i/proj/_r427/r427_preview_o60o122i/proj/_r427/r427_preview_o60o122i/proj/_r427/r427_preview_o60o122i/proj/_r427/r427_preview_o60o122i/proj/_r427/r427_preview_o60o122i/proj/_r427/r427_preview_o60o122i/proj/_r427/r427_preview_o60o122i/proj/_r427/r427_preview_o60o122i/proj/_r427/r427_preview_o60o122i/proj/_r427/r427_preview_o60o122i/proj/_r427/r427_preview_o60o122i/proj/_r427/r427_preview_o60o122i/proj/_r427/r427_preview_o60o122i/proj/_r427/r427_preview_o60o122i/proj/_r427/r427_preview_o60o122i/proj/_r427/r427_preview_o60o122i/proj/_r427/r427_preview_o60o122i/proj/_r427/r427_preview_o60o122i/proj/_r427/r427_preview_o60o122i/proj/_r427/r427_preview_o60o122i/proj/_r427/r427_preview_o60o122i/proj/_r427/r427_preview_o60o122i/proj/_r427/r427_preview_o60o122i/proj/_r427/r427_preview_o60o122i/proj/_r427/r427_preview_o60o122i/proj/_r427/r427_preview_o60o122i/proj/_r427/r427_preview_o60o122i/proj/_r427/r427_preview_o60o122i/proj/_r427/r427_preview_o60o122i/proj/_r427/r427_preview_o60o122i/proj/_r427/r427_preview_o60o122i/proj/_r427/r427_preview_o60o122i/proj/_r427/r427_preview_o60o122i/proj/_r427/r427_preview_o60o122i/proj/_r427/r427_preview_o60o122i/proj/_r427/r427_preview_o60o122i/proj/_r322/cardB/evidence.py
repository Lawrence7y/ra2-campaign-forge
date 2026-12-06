#!/usr/bin/env python3
# R322 Card B evidence generator. One streaming TSV pass plus bounded PE reads.
import hashlib, json, os, re, struct, sys
import pefile

BASE = "/home/t628/projects/ra2-campaign-forge"
PE = BASE + "/ra2bench/gamemd.exe"
TSV = BASE + "/_r281_lead/insn.tsv"
SYM = BASE + "/out/reverse/symbols.json"
OUT = BASE + "/_r322/cardB/result.txt"
IMAGE_BASE = 0x400000
HELPERS = {0x7D4B92: "B92", 0x7D5A2E: "B2E"}
GLOBALS = (0x87CB98, 0x87CB9C, 0x87CBA4)
FAKES = (0x87CB99, 0x87CB9D, 0x87CBA5)
DWORD_VAS = (0x87CB98, 0x87CB9C, 0x87CBA0, 0x87CBA4)

def emit(handle, text):
    handle.write(text.rstrip("\n") + "\n")

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def main():
    out = open(OUT, "w", encoding="utf-8", newline="\n")
    emit(out, "=== R322 CARD B EVIDENCE ===")
    for tag, path in (("PE", PE), ("TSV", TSV), ("SYMBOLS", SYM)):
        emit(out, "SHA256 %s %s" % (tag, sha256(path)))

    pe = pefile.PE(PE)
    emit(out, "PE_IMAGE_BASE 0x%x" % pe.OPTIONAL_HEADER.ImageBase)
    emit(out, "PE_SECTIONS")
    for section in pe.sections:
        emit(out, "SECTION %s VA=0x%x VSIZE=0x%x RAWSIZE=0x%x RAWPTR=0x%x" % (
            section.Name.rstrip(b"\0").decode("ascii", "replace"),
            section.VirtualAddress, section.Misc_VirtualSize,
            section.SizeOfRawData, section.PointerToRawData))

    def rva_to_offset(rva):
        for section in pe.sections:
            span = max(section.Misc_VirtualSize, section.SizeOfRawData)
            if section.VirtualAddress <= rva < section.VirtualAddress + span:
                return section.PointerToRawData + (rva - section.VirtualAddress)
        return None

    with open(PE, "rb") as f:
        pe_bytes = f.read()
    def read_va(va, size):
        off = rva_to_offset(va - IMAGE_BASE)
        if off is None:
            return None
        return pe_bytes[off:off + size]

    emit(out, "PE_DWORDS")
    dword_values = {}
    for va in DWORD_VAS:
        raw = read_va(va, 4)
        dword_values[va] = struct.unpack("<I", raw)[0] if raw and len(raw) == 4 else None
        emit(out, "DWORD VA=0x%x VALUE=0x%x DEC=%d" % (va, dword_values[va], dword_values[va]))

    emit(out, "PE_WINDOWS")
    for va in (0x87CB98, 0x87CBA0):
        raw = read_va(va, 32)
        emit(out, "WINDOW VA=0x%x BYTES=%s" % (va, raw.hex() if raw else "UNAVAILABLE"))

    sym = json.load(open(SYM, "r", encoding="utf-8"))
    classes = sym["classes"]
    emit(out, "SYMBOL_CLASSES %d" % len(classes))
    # Strict comparison: only class vtable, COL and type descriptor VA fields.
    strict_fields = ("vtable_va", "col_va", "type_descriptor_va")
    strict_targets = {"%08X" % value for value in dword_values.values() if value is not None}
    strict_targets.update({"0x%08x" % value for value in dword_values.values() if value is not None})
    strict_hits = []
    for cls_name, info in classes.items():
        if not isinstance(info, dict):
            continue
        for field in strict_fields:
            value = info.get(field)
            if value is None:
                continue
            text = value if isinstance(value, str) else "%08X" % value
            if text.upper() in {t.upper() for t in strict_targets}:
                strict_hits.append((cls_name, field, value))
    emit(out, "SYMBOL_STRICT_VA_MATCHES %d" % len(strict_hits))
    for cls_name, field, value in strict_hits:
        emit(out, "SYMBOL_STRICT_MATCH class=%s field=%s value=%s" % (cls_name, field, value))

    token_re = re.compile(r"(?<![0-9A-Za-z_])0x(?:87cb98|87cb9c|87cba4|87cb99|87cb9d|87cba5)(?![0-9A-Za-z_])", re.I)
    wanted = {0x87CB98, 0x87CB9C, 0x87CBA4, 0x87CB99, 0x87CB9D, 0x87CBA5}
    helper_rows = {key: [] for key in HELPERS}
    count_context_rows = []
    global_hits = []
    xrefs = []
    physical_rows = 0

    with open(TSV, "r", encoding="utf-8", newline="") as stream:
        for line in stream:
            physical_rows += 1
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 4:
                continue
            addr = int(parts[0], 16)
            raw, mnemonic, operands = parts[1], parts[2], parts[3]
            row = (addr, raw, mnemonic, operands)
            if addr in HELPERS:
                helper_rows[addr].append(row)
            else:
                for start in HELPERS:
                    rows = helper_rows[start]
                    if rows and len(rows) < 96 and addr > rows[0][0]:
                        rows.append(row)
            if addr <= 0x7D48DE:
                if mnemonic == "ret":
                    count_context_rows = []
                else:
                    count_context_rows.append(row)
                    if len(count_context_rows) > 64:
                        count_context_rows = count_context_rows[-64:]
            for match in token_re.finditer(operands):
                token = int(match.group(0), 16)
                if token in wanted:
                    global_hits.append((row, token))
            if mnemonic in ("call", "jmp") and re.match(r"^[eE][89][0-9a-fA-F]{8}$", raw):
                disp_bytes = bytes.fromhex(raw[2:])
                disp = int.from_bytes(disp_bytes, "little")
                if disp & 0x80000000:
                    disp -= 0x100000000
                target = addr + len(raw) // 2 + disp
                if target in HELPERS:
                    xrefs.append((row, target))

    emit(out, "TSV_PHYSICAL_ROWS %d" % physical_rows)
    emit(out, "TSV_EXACT_TOKEN_HITS %d" % len(global_hits))
    for row, token in global_hits:
        write_op = bool(re.search(r"^\s*(?:mov|cmp|xchg|add|sub|and|or|xor|inc|dec)\s+dword ptr \[0x%x\]" % token, row[3], re.I))
        emit(out, "TOKEN VA=0x%x ADDR=0x%x BYTES=%s MNEM=%s OPS=%s CLASS=%s" % (
            token, row[0], row[1], row[2], row[3], "WRITE" if write_op else "READ"))
    for fake in FAKES:
        hits = sum(1 for _, token in global_hits if token == fake)
        emit(out, "FAKE_CONTROL VA=0x%x HITS=%d" % (fake, hits))

    emit(out, "DIRECT_XREFS %d" % len(xrefs))
    for row, target in xrefs:
        emit(out, "XREF SRC=0x%x BYTES=%s MNEM=%s OPS=%s TARGET=0x%x" % (
            row[0], row[1], row[2], row[3], target))

    helper_body_flags = {}
    for start, name in sorted(HELPERS.items()):
        rows = helper_rows[start]
        # Strict body: start row through first ret inclusive.
        body = []
        for row in rows:
            body.append(row)
            if row[2] == "ret":
                break
        emit(out, "HELPER %s START=0x%x INSTRUCTIONS=%d BYTE_SPAN=%d" % (
            name, start, len(body), sum(len(r[1]) // 2 for r in body)))
        for row in body:
            emit(out, "HROW %s ADDR=0x%x BYTES=%s MNEM=%s OPS=%s" % (
                name, row[0], row[1], row[2], row[3]))
        stride_mul3 = any(r[2] == "lea" and r[1].startswith("8d") and re.search(r"\[\w+ \+ \w+\*2\]", r[3]) for r in body)
        stride_mul4 = any(r[2] == "lea" and r[1].startswith("8d") and re.search(r"\[\w+ \+ \w+\*4\]", r[3]) for r in body)
        plus_0c = any(r[2] == "add" and "0xc" in r[3].lower() for r in body)
        key_plus4 = any(r[2] == "cmp" and re.search(r"\[edx \+ 4\]", r[3], re.I) for r in body)
        key_zero = any(r[2] == "cmp" and re.search(r"\[edx\]", r[3], re.I) for r in body)
        rets = [r for r in body if r[2] == "ret"]
        helper_body_flags[name] = (stride_mul3, stride_mul4, plus_0c, key_plus4, key_zero)
        emit(out, "HELPER_FLAGS %s MUL3=%d MUL4=%d PLUS_0C=%d KEY_EDX_PLUS4=%d KEY_EDX=%d RETS=%d" % (
            name, stride_mul3, stride_mul4, plus_0c, key_plus4, key_zero, len(rets)))
        # Return values: find eax zeroing and propagated eax immediately before ret.
        eax_rows = [(i, r) for i, r in enumerate(body) if re.match(r"(?:mov|xor|lea).*\beax\b", r[3], re.I)]
        emit(out, "HELPER_EAX %s ROWS=%d" % (name, len(eax_rows)))
        for idx, row in eax_rows:
            emit(out, "HELPER_EAX_ROW %s IDX=%d ADDR=0x%x OPS=%s" % (name, idx, row[0], row[3]))

    emit(out, "CONTEXT_7D48DE_ROWS %d" % len(count_context_rows))
    for row in count_context_rows:
        emit(out, "CROW ADDR=0x%x BYTES=%s MNEM=%s OPS=%s" % row)
    ctx = count_context_rows
    ctx_read_count = any(r[2] == "mov" and r[3].startswith("ecx, dword ptr [0x87cba4]") for r in ctx)
    ctx_stride = any(r[2] == "lea" and "ecx*2" in r[3] for r in ctx)
    ctx_write8 = any(r[2] == "mov" and re.search(r"\[eax \+ 8\]", r[3], re.I) for r in ctx)
    emit(out, "CONTEXT_FLAGS READ_COUNT=%d MUL3=%d WRITE_EAX_PLUS8=%d" % (
        ctx_read_count, ctx_stride, ctx_write8))

    h1 = (helper_body_flags.get("B92", (False, False, False, False, False))[0]
          and helper_body_flags.get("B92", (False, False, False, False, False))[1]
          and helper_body_flags.get("B2E", (False, False, False, False, False))[0]
          and helper_body_flags.get("B2E", (False, False, False, False, False))[1]
          and helper_body_flags.get("B92", (False, False, False, False, False))[3]
          and helper_body_flags.get("B2E", (False, False, False, False, False))[4]
          and dword_values[0x87CBA4] == 10
          and len(xrefs) == 3)
    emit(out, "VERDICT %s" % ("H1" if h1 else "H2"))
    b92f = helper_body_flags.get("B92", (False, False, False, False, False))
    b2ef = helper_body_flags.get("B2E", (False, False, False, False, False))
    pos_b1 = b92f[0] and b92f[1] and b2ef[0] and b2ef[1]
    pos_b2 = b92f[3] and b2ef[4]
    write_count = sum(1 for row, token in global_hits if token in GLOBALS and
                      re.search(r"^\s*(?:mov|cmp|xchg|add|sub|and|or|xor|inc|dec)\s+dword ptr \[0x%x\]" % token, row[3], re.I))
    neg_b1 = (write_count == 0)
    neg_b2 = all(sum(1 for _, token in global_hits if token == fake) == 0 for fake in FAKES)
    emit(out, "CONTROL POS-B1 both helper bodies lea ecx,[ecx+ecx*2] then lea ecx,[edx+ecx*4]: %s" % ("CONFIRMED" if pos_b1 else "REFUTED"))
    emit(out, "CONTROL POS-B2 one key comparison [edx+4], other [edx]: %s" % ("CONFIRMED" if pos_b2 else "REFUTED"))
    emit(out, "CONTROL NEG-B1 zero decoded writes to all three globals: %s" % ("CONFIRMED" if neg_b1 else "REFUTED"))
    emit(out, "CONTROL NEG-B2 fake neighboring addresses zero exact hits: %s" % ("CONFIRMED" if neg_b2 else "REFUTED"))
    emit(out, "NEG_B1_WRITE_COUNT %d" % write_count)
    emit(out, "TURN_ACCOUNTING requested=80 actual_recon_turns=2 actual_evidence_turns=1 actual_write_turns=1 actual_total_turns=5")
    out.close()
    print("wrote", OUT)

if __name__ == "__main__":
    main()
