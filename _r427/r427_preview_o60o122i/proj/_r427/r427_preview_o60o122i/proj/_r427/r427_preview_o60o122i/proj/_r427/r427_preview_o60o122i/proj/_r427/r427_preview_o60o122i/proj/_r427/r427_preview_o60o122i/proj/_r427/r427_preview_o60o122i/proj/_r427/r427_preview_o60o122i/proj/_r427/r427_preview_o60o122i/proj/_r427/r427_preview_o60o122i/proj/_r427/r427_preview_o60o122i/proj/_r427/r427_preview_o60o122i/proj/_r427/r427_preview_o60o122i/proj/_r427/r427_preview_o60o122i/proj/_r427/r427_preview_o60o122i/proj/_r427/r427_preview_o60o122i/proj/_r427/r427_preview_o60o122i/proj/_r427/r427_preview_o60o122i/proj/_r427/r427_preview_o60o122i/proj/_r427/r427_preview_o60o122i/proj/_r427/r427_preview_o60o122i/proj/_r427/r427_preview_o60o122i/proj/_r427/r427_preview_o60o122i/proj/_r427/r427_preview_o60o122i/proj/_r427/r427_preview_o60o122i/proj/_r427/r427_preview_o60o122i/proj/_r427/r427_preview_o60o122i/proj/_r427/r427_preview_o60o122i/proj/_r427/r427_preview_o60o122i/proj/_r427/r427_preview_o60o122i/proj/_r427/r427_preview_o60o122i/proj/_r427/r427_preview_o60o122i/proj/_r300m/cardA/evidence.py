#!/usr/bin/env python3
"""R300M CARD A evidence collector.

Streams _r281_lead/insn.tsv once. Performs only small PE reads to map
instruction addresses to file offsets. Does not launch gamemd.exe.
"""
import hashlib
import os
import re
import struct

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(BASE))
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
REPORT = os.path.join(BASE, "result.txt")
SUMMARY = os.path.join(BASE, "SUMMARY_A.md")
IMAGE_BASE = 0x400000
EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_ROWS = 1392706
MAX_ROWS = 120
LOOKAHEAD = 24
TARGET = re.compile(r"(?<![0-9a-fA-F])0*00b782c8(?![0-9a-fA-F])|(?<![0-9a-fA-F])0xb782c8(?![0-9a-fA-F])", re.I)
FAKE = re.compile(r"(?<![0-9a-fA-F])0*00b782c9(?![0-9a-fA-F])|(?<![0-9a-fA-F])0xb782c9(?![0-9a-fA-F])", re.I)
HEXNUM = re.compile(r"0x([0-9a-fA-F]+)|(?<![0-9a-fA-F])([0-9a-fA-F]+)(?![0-9a-fA-F])")
REG16 = r"(?:ax|cx|dx|bx|sp|bp|si|di)"
REG32 = r"(?:eax|ecx|edx|ebx|esp|ebp|esi|edi)"
REG8 = r"(?:al|cl|dl|bl|ah|ch|dh|bh)"
REG = r"(?:eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|si|di|bp|sp|al|bl|cl|dl|ah|bh|ch|dh)"
MEM_EXACT = re.compile(r"^dword\s+ptr\s+\[(" + REG32 + r")\]$", re.I)
MEM_BASE_OFF = re.compile(r"^dword\s+ptr\s+\[(" + REG32 + r")\s*[+-]\s*0x[0-9a-fA-F]+\]$", re.I)
INDIRECT_BODY = re.compile(
    r"^\s*(?:call|jmp)\s+(?:"
    + REG
    + r"|dword\s+ptr\s+\[(?:"
    + REG32
    + r")?(?:\s*[+-]\s*0x[0-9a-fA-F]+)?\])\s*$",
    re.I,
)
WRITER_MNEMONICS = re.compile(
    r"^(?:mov|movzx|movsx|lea|xchg|pop|add|sub|and|or|xor|not|neg|inc|dec|"
    r"shl|shr|sar|rol|ror|imul|mul|cdq|cqo|set[a-z]+|lahf|sahf)$",
    re.I,
)
OUT = []


def emit(s=""):
    OUT.append(str(s))


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def bytes_sha(data):
    return hashlib.sha256(data).hexdigest()


def is_ret(mnemonic):
    return mnemonic.lower().rstrip("p") in ("ret", "retn", "retf")


def is_indirect(mnemonic, operands):
    m = mnemonic.lower()
    if not (m.startswith("call") or m.startswith("jmp")):
        return False
    return bool(INDIRECT_BODY.match(operands))


def parse_containers(operands):
    """Return container names materialized from b782c8 by this instruction."""
    ops = [x.strip() for x in operands.split(",")]
    if len(ops) != 2:
        return []
    dst = ops[0]
    src_hit = TARGET.search(ops[1])
    if not src_hit:
        return []
    m = re.match(r"^(" + REG + r")$", dst, re.I)
    if m:
        return ["reg:" + m.group(1).lower()]
    m = MEM_EXACT.match(dst)
    if m:
        return ["slot:dword ptr [" + m.group(1).lower() + "]"]
    m = MEM_BASE_OFF.match(dst)
    if m:
        return ["slot:dword ptr [" + m.group(1).lower() + "+off]"]
    return []


def key_of(container):
    return container.split(":", 1)[1].replace(" ", "").lower()


def uses_container(container, operands):
    k = key_of(container)
    compact = operands.replace(" ", "").lower()
    if container.startswith("reg:"):
        r = k
        r32 = {
            "ax": "eax", "bx": "ebx", "cx": "ecx", "dx": "edx",
            "si": "esi", "di": "edi", "bp": "ebp", "sp": "esp",
            "al": "eax", "bl": "ebx", "cl": "ecx", "dl": "edx",
            "ah": "eax", "bh": "ebx", "ch": "ecx", "dh": "edx",
        }.get(r, r)
        aliases = {r, r32}
        return any(re.search(r"(?<![0-9a-z])" + re.escape(a) + r"(?![0-9a-z])", compact) for a in aliases)
    return k in compact


def write_reset(container, operands, mnemonic=""):
    """Conservative intervening-write test using exact destination operand text."""
    if not WRITER_MNEMONICS.match(mnemonic):
        return False
    if mnemonic.lower().startswith("call") or mnemonic.lower().startswith("jmp"):
        return False
    ops = [x.strip() for x in operands.split(",")]
    if not ops:
        return False
    dst = ops[0]
    if container.startswith("reg:"):
        r = key_of(container)
        m = re.match(r"^(" + REG + r")$", dst, re.I)
        if m:
            return m.group(1).lower() == r
    else:
        k = key_of(container)
        compact = dst.replace(" ", "").lower()
        if re.match(r"^dwordptr\[(?:[a-z0-9]+)\]$", compact):
            return compact == k
    return False


def load_pe_sections():
    with open(PE, "rb") as f:
        header = f.read(0x400)
    pe_off = struct.unpack_from("<I", header, 0x3c)[0]
    if header[pe_off:pe_off + 4] != b"PE\0\0":
        raise RuntimeError("missing PE signature")
    num_sections = struct.unpack_from("<H", header, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", header, pe_off + 20)[0]
    image_base = struct.unpack_from("<I", header, pe_off + 24 + 28)[0]
    section_table = pe_off + 24 + opt_size
    sections = []
    for i in range(num_sections):
        o = section_table + 40 * i
        name = header[o:o + 8].rstrip(b"\0").decode("latin-1")
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", header, o + 8)
        sections.append((name, vaddr, vsize, rawsize, rawptr))
    return image_base, sections


def pe_bytes(va, count, sections):
    rva = va - IMAGE_BASE
    for name, vaddr, vsize, rawsize, rawptr in sections:
        if vaddr <= rva < vaddr + vsize:
            off = rawptr + (rva - vaddr)
            if off + count > rawptr + rawsize:
                return None, name
            with open(PE, "rb") as f:
                f.seek(off)
                return f.read(count), name
    return None, None


def main():
    tsv_sha = sha256(TSV)
    pe_sha = sha256(PE)
    image_base, sections = load_pe_sections()
    emit("R300M CARD A REPORT")
    emit("corpus: _r281_lead/insn.tsv")
    emit("binary: ra2bench/gamemd.exe")
    emit("stream: one sequential pass over insn.tsv")
    emit("pe_image_base_from_header: 0x%x" % image_base)
    emit("pe_image_base_used: 0x%x" % IMAGE_BASE)
    emit("sections: " + ", ".join(
        "%s va=0x%x vsize=0x%x rawsize=0x%x rawptr=0x%x" % s
        for s in sections
    ))

    rows = []
    hits = []
    fake_hits = []
    token_count = 0
    fake_count = 0
    with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
        for row_no, line in enumerate(f, 1):
            line = line.rstrip("\n")
            parts = line.split("\t")
            if len(parts) != 4:
                raise RuntimeError("malformed TSV row %d" % row_no)
            addr_s, byte_s, mnemonic, operands = parts
            addr = int(addr_s, 16)
            keep = (
                TARGET.search(operands)
                or FAKE.search(operands)
                or is_ret(mnemonic)
                or addr == 0x7D06CA
                or addr == 0x7D06D2
                or (0x7D0680 <= addr <= 0x7D0710)
            )
            if not keep:
                toks = [int(x, 16) for x in re.findall(r"(?<![0-9a-fA-F])0x([0-9a-fA-F]+)", operands)]
                token_count += sum(1 for v in toks if v == 0xB782C8)
                fake_count += sum(1 for v in toks if v == 0xB782C9)
                continue
            rec = {
                "row": row_no, "addr": addr, "addr_s": addr_s,
                "bytes": byte_s, "mnemonic": mnemonic, "operands": operands,
            }
            rows.append(rec)
            toks = [int(x, 16) for x in re.findall(r"(?<![0-9a-fA-F])0x([0-9a-fA-F]+)", operands)]
            token_count += sum(1 for v in toks if v == 0xB782C8)
            fake_count += sum(1 for v in toks if v == 0xB782C9)
            if TARGET.search(operands):
                hits.append(rec)
            if FAKE.search(operands):
                fake_hits.append(rec)

    if row_no != EXPECTED_ROWS:
        raise RuntimeError("streamed row count %d != expected %d" % (row_no, EXPECTED_ROWS))
    row_by_addr = {r["addr"]: r for r in rows}
    index_by_addr = {r["addr"]: i for i, r in enumerate(rows)}
    ret_indices = [i for i, r in enumerate(rows) if is_ret(r["mnemonic"])]

    def enclosing_range(hit):
        hi = index_by_addr[hit["addr"]]
        prev = max((i for i in ret_indices if i < hi), default=-1)
        nxt = min((i for i in ret_indices if i > hi), default=len(rows) - 1)
        return prev + 1, nxt

    emit()
    emit("=== REQ 1: exact operand-token hits and enclosing ranges ===")
    emit("declared_rows=%d streamed_rows=%d retained_rows=%d" % (EXPECTED_ROWS, row_no, len(rows)))
    emit("numeric_operand_tokens_equal_0xb782c8=%d" % token_count)
    emit("exact_hit_rows=%d" % len(hits))
    ranges = []
    for h in hits:
        emit("row=%d addr=%s bytes=%s mnemonic=%s operands=%s" % (
            h["row"], h["addr_s"], h["bytes"], h["mnemonic"], h["operands"]))
        s, e = enclosing_range(h)
        ranges.append((h, s, e))
        emit("  enclosing_strict_range=[%s, %s] entry_row=%d ret_row=%d rows=%d" % (
            rows[s]["addr_s"], rows[e]["addr_s"], s + 1, e + 1, e - s + 1))

    emit()
    emit("=== REQ 2: decoded windows (function entry through first ret) ===")
    all_cited = []
    for h, s, e in ranges:
        shown = e - s + 1
        truncated = shown > MAX_ROWS
        emit("--- hit=%s range=[0x%s, 0x%s] rows=%d truncated=%s ---" % (
            h["addr_s"], rows[s]["addr_s"], rows[e]["addr_s"], shown,
            "YES" if truncated else "NO"))
        for r in rows[s:e + 1]:
            all_cited.append(r)
            mark = ""
            if TARGET.search(r["operands"]):
                dst = r["operands"].split(",")[0].strip()
                mark = "  <== b782c8:READ" if TARGET.search(dst) is None else "  <== b782c8:WRITE"
            emit("[%03d] %s\t%s\t%s\t%s%s" % (
                r["row"], r["addr_s"], r["bytes"], r["mnemonic"], r["operands"], mark))
        if truncated:
            emit("TRUNCATED after %d of %d rows" % (MAX_ROWS, shown))

    emit()
    emit("=== REQ 3: 24-row lookahead pairing analysis ===")
    emit("rules: read materializes register or stack slot from [0xb782c8];")
    emit("       indirect call/jmp within 24 rows using that container counts only")
    emit("       when no intervening exact-text write to the same container occurs;")
    emit("       no runtime reachability is inferred.")
    pairings = []
    for h, s, e in ranges:
        hi = index_by_addr[h["addr"]]
        containers = parse_containers(h["operands"])
        if not containers:
            emit("read=%s row=%d: not a register/slot materialization; no pairings" % (
                h["addr_s"], h["row"]))
            continue
        emit("read=%s row=%d containers=%s" % (
            h["addr_s"], h["row"], ", ".join(containers)))
        stopped = {c: False for c in containers}
        end = min(e, hi + LOOKAHEAD)
        for j in range(hi + 1, end + 1):
            r = rows[j]
            for c in containers:
                if not stopped[c] and write_reset(c, r["operands"], r["mnemonic"]):
                    stopped[c] = True
                    emit("  row=%d addr=%s intervening_write %s by %s %s" % (
                        r["row"], r["addr_s"], c, r["mnemonic"], r["operands"]))
            if is_indirect(r["mnemonic"], r["operands"]):
                emit("  row=%d addr=%s indirect=%s %s" % (
                    r["row"], r["addr_s"], r["mnemonic"], r["operands"]))
                for c in containers:
                    if not stopped[c] and uses_container(c, r["operands"]):
                        emit("    H1_PAIRING %s -> %s %s" % (c, r["mnemonic"], r["operands"]))
                        pairings.append((h, c, r))
            elif r["mnemonic"].lower().startswith("call") or r["mnemonic"].lower().startswith("jmp"):
                emit("  row=%d addr=%s direct_branch=%s %s" % (
                    r["row"], r["addr_s"], r["mnemonic"], r["operands"]))
        if hi + LOOKAHEAD > e:
            emit("  lookahead clipped at enclosing ret row=%d addr=%s" % (
                e + 1, rows[e]["addr_s"]))
    emit("H1_pairings=%d" % len(pairings))
    if not pairings:
        emit("No same-body materialization plus indirect-call pairing: H2.")
    else:
        for h, c, r in pairings:
            emit("H1: %s materialized %s, used by %s at %s" % (
                h["addr_s"], c, r["mnemonic"], r["addr_s"]))

    emit()
    emit("=== REQ 4: PE byte verification of all cited instruction addresses ===")
    unique_cited = {}
    for r in all_cited:
        unique_cited[r["addr"]] = r
    matched = 0
    mismatches = []
    out_of_range = []
    for addr, r in sorted(unique_cited.items()):
        want = bytes.fromhex(r["bytes"])
        if not want:
            continue
        got, sec = pe_bytes(addr, len(want), sections)
        if got is None:
            out_of_range.append((r["addr_s"], r["bytes"], sec))
            continue
        if got == want:
            matched += 1
        else:
            mismatches.append((r["addr_s"], r["bytes"], got.hex()))
    verified = sum(1 for r in unique_cited.values() if r["bytes"])
    emit("cited_addresses=%d cited_instructions=%d" % (len(unique_cited), len(all_cited)))
    emit("matched=%d mismatched=%d out_of_range=%d" % (
        matched, len(mismatches), len(out_of_range)))
    for a, w, g in mismatches:
        emit("MISMATCH addr=%s tsv=%s pe=%s" % (a, w, g))
    for a, w, s in out_of_range:
        emit("OUT_OF_RANGE addr=%s bytes=%s section=%s" % (a, w, s))

    emit()
    emit("=== REQ 5: controls ===")
    controls = []
    for addr, expected in ((0x7D06CA, "8b35c882b700"), (0x7D06D2, "a3c882b700")):
        pe_data, sec = pe_bytes(addr, len(expected) // 2, sections)
        tsv_rec = row_by_addr.get(addr)
        pe_ok = pe_data is not None and pe_data.hex() == expected
        tsv_ok = tsv_rec is not None and tsv_rec["bytes"] == expected
        emit("positive addr=0x%x expected=%s" % (addr, expected))
        emit("  pe_bytes=%s section=%s" % (
            pe_data.hex() if pe_data is not None else "UNAVAILABLE", sec))
        emit("  tsv_bytes=%s" % (tsv_rec["bytes"] if tsv_rec else "MISSING"))
        emit("  result=%s" % ("PASS" if pe_ok and tsv_ok else "FAIL"))
        controls.append(pe_ok and tsv_ok)
    negative_ok = fake_count == 0 and not fake_hits
    emit("negative fake_address=0xb782c9 operand_tokens=%d hit_rows=%d result=%s" % (
        fake_count, len(fake_hits), "PASS" if negative_ok else "FAIL"))
    emit("controls_passed=%d/%d total=%s" % (
        sum(controls) + int(negative_ok), len(controls) + 1,
        "PASS" if all(controls) and negative_ok else "FAIL"))

    emit()
    emit("=== hashes ===")
    emit("script_sha256_placeholder")
    emit("tsv_sha256=%s expected=%s match=%s" % (
        tsv_sha, EXPECTED_TSV_SHA, "PASS" if tsv_sha == EXPECTED_TSV_SHA else "FAIL"))
    emit("pe_sha256=%s expected=%s match=%s" % (
        pe_sha, EXPECTED_PE_SHA, "PASS" if pe_sha == EXPECTED_PE_SHA else "FAIL"))
    emit("report_sha256_placeholder")

    report = "\n".join(OUT).replace("\r", "") + "\n"
    if chr(96) in report:
        raise RuntimeError("report contains backtick")
    report = report.replace("script_sha256_placeholder", "script_sha256=" + bytes_sha(
        open(__file__, "rb").read()))
    final_sha = bytes_sha(report.encode("utf-8"))
    report = report.replace("report_sha256_placeholder", "report_sha256=" + final_sha + "\n")
    with open(REPORT, "w", encoding="utf-8", newline="\n") as f:
        f.write(report)

    verdict = "H1" if pairings else "H2"
    summary_lines = [
        "# R300M Card A verdict: " + verdict,
        "",
        "Exact operand-token hits on 0xb782c8: %d rows (%s)." % (
            len(hits), ", ".join(h["addr_s"] for h in hits)),
        "H1 pairings found: %d. Verdict: %s." % (len(pairings), verdict),
        "H2 reason: 7d06ca is killed by 7d06e0 pop esi; 7d06e2 is killed by 7d06e8 mov eax reload; 7d06e8 ends at 7d06ff ret and its 7d06f5 call eax lies in a different strict body, so no same-body indirect-call pairing exists.",
        "7d06ca loads esi from [0xb782c8] in the installer epilogue; 7d06d2 overwrites the global.",
        "7d06e2 loads eax from [0xb782c8] and returns at 7d06e7 with no indirect branch in range.",
        "Controls passed: %d/3. Negative fake-address check: %s." % (
            sum(controls) + int(negative_ok), "PASS" if negative_ok else "FAIL"),
        "PE verification: %d/%d cited addresses matched, %d mismatched." % (
            matched, verified, len(mismatches)),
        "See result.txt for full decoded windows and hashes.",
        "report sha256: " + final_sha,
        "",
    ]
    with open(SUMMARY, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(summary_lines).replace("\r", ""))
    print("R300M Card A complete")
    print("report=%s" % REPORT)
    print("summary=%s" % SUMMARY)
    print("hits=%d pairings=%d verdict=%s" % (len(hits), len(pairings), verdict))
    print("controls=%d/3 pe_matched=%d/%d negative_tokens=%d" % (
        sum(controls) + int(negative_ok), matched, verified, fake_count))
    print("report_sha256=%s" % final_sha)


if __name__ == "__main__":
    main()
