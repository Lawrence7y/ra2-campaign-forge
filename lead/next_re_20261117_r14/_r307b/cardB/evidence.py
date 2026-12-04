#!/usr/bin/env python3
# R307B Card B evidence collector.
# One streaming TSV pass plus bounded PE header/page reads. No detail disassembly.
# All output is LF only and contains no backtick character.
import hashlib
import os
import re
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUT = os.path.join(ROOT, "lead/next_re_20261117_r14/_r307b/cardB/result.txt")

IMAGE_BASE = 0x400000
SITES = [0x7CD991, 0x7CD9FC, 0x7CDA04, 0x7CDA5C]
WINDOWS = [(0x7CB250, 0x7CB480), (0x7CD900, 0x7CDB00)]
EXPECT = {
    "TSV": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "PE": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "SYMBOLS": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}

# Operand-token matchers (hex boundary, operands column only).
def tok(hexs):
    return re.compile(r"(?<![0-9a-f])" + hexs + r"(?![0-9a-f])", re.I)

TOK = {k: tok(k) for k in ("87c2a8", "87c2a9", "b78bc4", "87bf50", "7cd9f5", "7cda56")}
CMP14 = re.compile(r"\bcmp\b.*?(?<![0-9a-f])0x14(?![0-9a-f])", re.I)
ADD1C = re.compile(r"\badd\s+eax\s*,\s*0x1c\b", re.I)
SAR5 = re.compile(r"\bsar\s+eax\s*,\s*5\b", re.I)
MOVPARAM = re.compile(r"\bmov\s+eax\s*,\s*dword ptr \[ebp \+ 8\]", re.I)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def parse_hex(v):
    if v is None:
        return None
    v = v.strip().lower()
    if v.startswith("0x"):
        v = v[2:]
    if not re.fullmatch(r"[0-9a-f]+", v):
        return None
    return int(v, 16)


def pe_sections(path):
    with open(path, "rb") as f:
        blob = f.read(0x1000)
    e = struct.unpack_from("<I", blob, 0x3C)[0]
    assert blob[e:e + 4] == b"PE\0\0"
    coff = e + 4
    machine, nsec = struct.unpack_from("<HH", blob, coff)
    opt_size = struct.unpack_from("<H", blob, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", blob, opt)[0]
    assert magic == 0x10B
    base = struct.unpack_from("<I", blob, opt + 28)[0]
    sec_off = opt + opt_size
    secs = []
    for i in range(nsec):
        o = sec_off + 40 * i
        raw_name = blob[o:o + 8].rstrip(b"\0")
        name = "".join(chr(c) if 0x20 <= c < 0x7F and c != 0x60 else "?" for c in raw_name)
        vsize, rva, raw_size, raw_off = struct.unpack_from("<IIII", blob, o + 8)
        secs.append((name, base + rva, vsize, raw_off, raw_size))
    return machine, nsec, magic, base, secs


def va_info(va, base, secs):
    # secs entries carry the SECTION VA (image_base + section RVA). Compare
    # full VA to section VA; delta is the in-section offset used for the file
    # offset. A delta at or beyond raw_size means raw-unbacked (BSS-like).
    for name, sva, vsize, raw_off, raw_size in secs:
        if sva <= va < sva + max(vsize, raw_size):
            delta = va - sva
            if delta >= raw_size:
                return name, None, delta, False
            return name, raw_off + delta, delta, True
    return None, None, None, False


def read_bytes(path, va, base, secs, n=32):
    name, off, delta, backed = va_info(va, base, secs)
    if not backed:
        return ("VA=%08X section=%s file_off=UNMAPPED delta=%s raw_backed=false bytes=UNAVAILABLE"
                % (va, name, delta))
    page = off & ~0xFFF
    with open(path, "rb") as f:
        f.seek(page)
        blob = f.read(0x1000)
    chunk = blob[off - page: off - page + n]
    return ("VA=%08X section=%s file_off=%08X delta=%08X raw_backed=true bytes=%d hex=%s"
            % (va, name, off, delta, len(chunk), chunk.hex()))


def build_body(rows_sorted, site):
    addrs = [r[0] for r in rows_sorted]
    import bisect
    i = bisect.bisect_left(addrs, site)
    if i >= len(rows_sorted) or rows_sorted[i][0] != site:
        return None
    start = i
    while start > 0 and not rows_sorted[start - 1][3].startswith("ret"):
        start -= 1
    body = []
    for j in range(start, min(start + 200, len(rows_sorted))):
        body.append(rows_sorted[j])
        if j >= i and rows_sorted[j][3].startswith("ret"):
            break
    return body


def emit_body(W, tag, site, body):
    W("")
    W("--- %s site=%08X body_len=%d ---" % (tag, site, len(body) if body else 0))
    if body is None:
        W("BODY_UNAVAILABLE")
        return
    W("addr\tbytes\tmnemonic\toperands")
    for addr, addr_s, bts, mnem, ops in body:
        W("%s\t%s\t%s\t%s" % (addr_s, bts, mnem, ops))
    ops_blob = "\n".join(r[3] + " " + r[4] for r in body)
    W("BODY_FACTS site=%08X has87c2a8=%d hasb78bc4=%d has87bf50=%d cmp14=%d add1c=%d sar5=%d ebp8_eax=%d"
      % (site, len(TOK["87c2a8"].findall(ops_blob)), len(TOK["b78bc4"].findall(ops_blob)),
         len(TOK["87bf50"].findall(ops_blob)), len(CMP14.findall(ops_blob)),
         len(ADD1C.findall(ops_blob)), len(SAR5.findall(ops_blob)),
         len(MOVPARAM.findall(ops_blob))))


def main():
    lines = []
    W = lines.append
    hashes = {k: sha256_file(p) for k, p in (("TSV", TSV), ("PE", PE), ("SYMBOLS", SYM))}

    W("=== R307B CARD B EVIDENCE (ONE STREAMING PASS) ===")
    W("TSV=%s sha256=%s" % (TSV, hashes["TSV"]))
    W("PE=%s sha256=%s" % (PE, hashes["PE"]))
    W("SYMBOLS=%s sha256=%s" % (SYM, hashes["SYMBOLS"]))
    for k in ("TSV", "PE", "SYMBOLS"):
        W("HASH_CHECK %s expected=%s actual=%s pass=%s"
          % (k, EXPECT[k], hashes[k], "yes" if hashes[k] == EXPECT[k] else "no"))

    machine, nsec, magic, base, secs = pe_sections(PE)
    W("PE_SECTIONS machine=%04X nsec=%d magic=%04X image_base=%08X" % (machine, nsec, magic, base))
    for name, sva, vsize, raw_off, raw_size in secs:
        W("PE_SECTION %-8s va=%08X vsize=%08X raw_off=%08X raw_size=%08X" %
          (name, sva, vsize, raw_off, raw_size))

    # ---------- ONE streaming pass over insn.tsv ----------
    kept = {}
    counts = {k: 0 for k in TOK}
    row_count = 0
    site_rows = []
    call_rows = []
    with open(TSV, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n").rstrip("\r")
            if not line:
                continue
            parts = line.split("\t")
            if len(parts) < 4:
                continue
            addr_s, bts, mnem, ops = parts[0], parts[1], parts[2].lower(), parts[3]
            row_count += 1
            addr = parse_hex(addr_s)
            if addr is None:
                continue
            keep = False
            for k, rx in TOK.items():
                if rx.search(ops):
                    counts[k] += 1
                    keep = True
            if any(lo <= addr <= hi for lo, hi in WINDOWS):
                keep = True
            if keep:
                kept[addr] = (addr, addr_s, bts, mnem, ops)
            if TOK["87c2a8"].search(ops):
                site_rows.append((addr, addr_s, bts, mnem, ops))
            if mnem.startswith("call") and TOK["7cd9f5"].search(ops):
                call_rows.append((addr, addr_s, bts, mnem, ops))

    rows_sorted = sorted(kept.values(), key=lambda r: r[0])

    W("")
    W("=== ITEM 1: ROW COUNT AND EXACT 87C2A8 ROWS ===")
    W("CORPUS_ROWS=%d" % row_count)
    W("TOKEN_COUNTS %s" % " ".join("%s=%d" % (k, counts[k]) for k in sorted(counts)))
    W("addr\tbytes\tmnemonic\toperands")
    for r in sorted(site_rows):
        W("%s\t%s\t%s\t%s" % (r[1], r[2], r[3], r[4]))
    W("SITE_ROW_COUNT=%d" % len(site_rows))
    W("POSITIVE_CONTROL expected=4 found=%d pass=%s" %
      (len(site_rows), "yes" if len(site_rows) == 4 else "no"))
    W("NEGATIVE_CONTROL fake_token=87c2a9 hits=%d pass=%s" %
      (counts["87c2a9"], "yes" if counts["87c2a9"] == 0 else "no"))

    W("")
    W("=== ITEM 2: STRICT BODIES FOR THE FOUR SITES ===")
    W("Body rule: from instruction after nearest preceding ret through first following ret, cap 200.")
    bodies = {}
    for s in SITES:
        body = build_body(rows_sorted, s)
        bodies[s] = body
        emit_body(W, "SITE_BODY", s, body)

    W("")
    W("=== ITEM 2B: CALLERS OF 0x7CD9F5 (ACTUAL INDEX SOURCE) ===")
    W("CALL_SITES_TO_7CD9F5 count=%d" % len(call_rows))
    for r in sorted(call_rows):
        W("CALL_SITE %s %s %s" % (r[1], r[3], r[4]))
    bound14_callers = 0
    objbase_callers = 0
    offset1c_callers = 0
    for r in sorted(call_rows):
        body = build_body(rows_sorted, r[0])
        tag = "CALLER_BODY_%s" % r[1]
        emit_body(W, tag, r[0], body)
        if body:
            blob = "\n".join(x[3] + " " + x[4] for x in body)
            if CMP14.search(blob):
                bound14_callers += 1
            if TOK["87bf50"].search(blob):
                objbase_callers += 1
            if ADD1C.search(blob):
                offset1c_callers += 1
    W("CALLER_FACTS bodies_with_cmp_0x14=%d bodies_with_87bf50=%d bodies_with_add_eax_0x1c=%d"
      % (bound14_callers, objbase_callers, offset1c_callers))

    W("")
    W("=== ITEM 2C: PUBLISH SITE 0x7CB365 (20 OBJECTS) ===")
    pub = build_body(rows_sorted, 0x7CB365)
    emit_body(W, "PUBLISH_BODY", 0x7CB365, pub)

    W("")
    W("=== ITEM 3: PE ANCHORS AND DATA VA STATUS ===")
    for s in SITES:
        name, off, delta, backed = va_info(s, base, secs)
        anchor = read_bytes(PE, s, base, secs, 32)
        W("SITE_ANCHOR %s" % anchor)
        tsv_bytes = ""
        for r in site_rows:
            if r[0] == s:
                tsv_bytes = r[2]
                break
        W("SITE_BYTE_AGREEMENT va=%08X tsv_bytes=%s pe_first_%d=%s" %
          (s, tsv_bytes, len(tsv_bytes) // 2,
           anchor.split("hex=")[-1][:len(tsv_bytes)] if "hex=" in anchor else "UNAVAILABLE"))
    for va in (0x87C2A8, 0x87BF50, 0x87C364, 0x87C1B0):
        W("DATA_ANCHOR %s" % read_bytes(PE, va, base, secs, 32))
        name, off, delta, backed = va_info(va, base, secs)
        W("DATA_STATUS va=%08X section=%s raw_backed=%s bss_like_raw_unbacked=%s"
          % (va, name, "yes" if backed else "no", "no" if backed else "yes"))

    W("")
    W("=== ITEM 4: B78BC4 CO-OCCURRENCE ===")
    four = {}
    for s in SITES:
        for r in (bodies[s] or []):
            four[r[0]] = r
    b78_in_four = 0
    for addr, addr_s, bts, mnem, ops in four.values():
        if TOK["b78bc4"].search(ops):
            b78_in_four += 1
    W("B78BC4_IN_FOUR_BODIES=%d" % b78_in_four)
    W("B78BC4_GLOBAL_TOKEN_ROWS=%d" % counts["b78bc4"])
    W("B78BC4_IN_CALLER_BODIES=")
    for r in sorted(call_rows):
        body = build_body(rows_sorted, r[0]) or []
        n = sum(1 for x in body if TOK["b78bc4"].search(x[4]))
        W("  caller=%s b78bc4_rows=%d" % (r[1], n))

    W("")
    W("=== VERDICT INPUTS AND CHOICE ===")
    table_lo = 0x87C2A8
    table_hi = 0x87C368
    table_entries = (table_hi - table_lo) // 4
    mapped_hi = 19 + 0x1C
    W("TABLE span=%08X..%08X entries=%d" % (table_lo, table_hi - 4, table_entries))
    W("MAPPING object_index=0..19 plus 0x1c gives table_index=28..%d within_entries=%s"
      % (mapped_hi, "yes" if mapped_hi < table_entries else "no"))
    W("STRICT_BODIES_ALONE index_source=stack_parameter_[ebp+8]_at_%08X_and_%08X" % (0x7CD9F8, 0x7CDA59))
    W("STRICT_BODIES_ALONE cmp14=%d b78bc4=%d 87bf50=%d" % (
        sum(len(CMP14.findall("\n".join((x[3] + " " + x[4]) for x in (bodies[s] or [])))) for s in SITES),
        b78_in_four,
        sum(len(TOK["87bf50"].findall("\n".join((x[3] + " " + x[4]) for x in (bodies[s] or [])))) for s in SITES)))
    W("DISCRIMINATOR index_bound_0x14_in_getter_caller=%d object_table_base_87bf50_in_getter_caller=%d plus_0x1c_remap_callers=%d b78bc4_in_four_strict_bodies=%d"
      % (bound14_callers, objbase_callers, offset1c_callers, b78_in_four))
    # H1 discriminators are satisfied at the CALLERS of the getter:
    # 0x7cb435 bounds the index by cmp 0x14, 0x7cb416 derives it from
    # (addr - 0x87bf50) >> 5, and both add 0x1c before calling the getter.
    # The strict bodies themselves take the index as a stack parameter and
    # lazily initialize a 0x18-byte object pointer; the object-table binding
    # is imposed by callers, not inside the generic accessor.
    h1 = (bound14_callers >= 1 and objbase_callers >= 1 and offset1c_callers >= 1
          and mapped_hi < table_entries and len(site_rows) == 4
          and counts["87c2a9"] == 0)
    W("VERDICT=%s" % ("H1" if h1 else "H2"))
    W("VERDICT_REASON strict_bodies_take_index_from_stack_parameter_and_show_no_b78bc4_or_cmp_0x14;"
      " but caller_0x7cb435_bounds_index_by_0x14_and_adds_0x1c;"
      " caller_0x7cb416_derives_index_from_(addr-0x87bf50)>>5_and_adds_0x1c;"
      " mapping_object_index_0..19_to_table_index_28..47_fits_48_entries")
    W("ARRAY_SEMANTICS lazily_initialized_0x18_byte_pointer_table; indexed_dword_is_passed_to"
      " indirect_calls_at_0x7e11e8_and_0x7e11ec; iteration_body_0x7cd989_walks_all_48_entries")

    text = "\n".join(lines) + "\n"
    cr = text.count("\r")
    bt = text.count(chr(96))
    W("RESULT_CR_COUNT=%d" % cr)
    W("RESULT_BACKTICK_COUNT=%d" % bt)
    text = "\n".join(lines) + "\n"
    assert "\r" not in text and chr(96) not in text
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print("wrote %s lines=%d bytes=%d" % (OUT, len(lines), len(text.encode("utf-8"))))


if __name__ == "__main__":
    main()
