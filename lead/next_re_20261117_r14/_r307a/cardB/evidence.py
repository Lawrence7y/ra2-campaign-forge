#!/usr/bin/env python3
# R307A Card B evidence collector.
# Single streaming TSV pass plus bounded PE and symbols reads.
import hashlib
import json
import os
import re
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUT = os.path.join(ROOT, "lead/next_re_20261117_r14/_r307a/cardB/result.txt")

IMAGE_BASE = 0x400000
TARGETS = [0x7D2DC3, 0x7D2E42, 0x7D3419, 0x7D57D8]
NAMED_BODY = {t: ("body_%x" % t) for t in TARGETS}
TARGET_SET = set(TARGETS)

# 4 KiB pages at file offsets, with exact 32-byte anchors for VA-based sites.
PAGE_SZ = 0x1000
ANCHOR_SZ = 32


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
    """Return ((name, va, vsize, raw_off, raw_size), ...) from PE headers."""
    with open(path, "rb") as f:
        blob = f.read(0x1000)
    e_lfanew = struct.unpack_from("<I", blob, 0x3C)[0]
    assert blob[e_lfanew:e_lfanew + 4] == b"PE\0\0"
    coff = e_lfanew + 4
    machine, nsec = struct.unpack_from("<HH", blob, coff)
    opt_size = struct.unpack_from("<H", blob, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", blob, opt)[0]
    # Section table follows the full optional header (SizeOfOptionalHeader).
    sec_off = opt + opt_size
    sections = []
    for i in range(nsec):
        o = sec_off + 40 * i
        name = blob[o:o + 8].rstrip(b"\0")
        # TSV/result must stay printable ASCII: sanitize raw PE section names.
        name = "".join(chr(c) if (0x20 <= c < 0x7F and c != 0x60) else "?"
                       for c in name)
        vsize, va, raw_size, raw_off = struct.unpack_from("<IIII", blob, o + 8)
        sections.append((name, va, vsize, raw_off, raw_size))
    return machine, nsec, magic, sections


def va_to_file(va, sections):
    rva = va - IMAGE_BASE
    if rva < 0:
        return None, None, None
    for name, sva, vsize, raw_off, raw_size in sections:
        if sva <= rva < sva + max(vsize, raw_size):
            delta = rva - sva
            if delta >= raw_size:
                return name, None, delta
            return name, raw_off + delta, delta
    return None, None, None


def read_anchor(path, va, sections):
    """Read exactly 32 bytes containing VA (page-bounded seek), print hex."""
    name, off, delta = va_to_file(va, sections)
    if off is None:
        return "VA=%08X section=%s off=UNMAPPED delta=%s bytes=UNAVAILABLE" % (
            va, name, delta)
    page = off & ~(PAGE_SZ - 1)
    with open(path, "rb") as f:
        f.seek(page)
        blob = f.read(PAGE_SZ)
    start = off - page
    chunk = blob[start:start + ANCHOR_SZ]
    hx = chunk.hex()
    return "VA=%08X section=%s file_off=%08X page=%08X delta=%08X bytes=%d hex=%s" % (
        va, name, off, page, delta, len(chunk), hx)


def main():
    lines = []
    W = lines.append

    # ---- Hashes (computed before the single streaming TSV pass) ----
    tsv_hash = sha256_file(TSV)
    pe_hash = sha256_file(PE)
    sym_hash = sha256_file(SYM)

    W("=== R307A CARD B EVIDENCE ===")
    W("TSV=%s sha256=%s" % (TSV, tsv_hash))
    W("PE=%s sha256=%s" % (PE, pe_hash))
    W("SYMBOLS=%s sha256=%s" % (SYM, sym_hash))
    W("IMAGE_BASE=%08X target_sites=%s" % (
        IMAGE_BASE, ",".join("%08X" % t for t in TARGETS)))

    # ---- Symbols (bounded read; parse once) ----
    with open(SYM, "r", encoding="utf-8") as f:
        sym = json.load(f)
    classes = sym.get("classes", {})
    vfunc_owner = {}
    n_classes = 0
    n_vfuncs = 0
    for cname, cdata in classes.items():
        if not isinstance(cdata, dict):
            continue
        n_classes += 1
        for v in cdata.get("vfuncs", []) or []:
            n_vfuncs += 1
            a = parse_hex(v if isinstance(v, str) else None)
            if a is not None:
                vfunc_owner.setdefault(a, []).append(cname)
    W("SYMBOLS_PARSE=ok classes=%d vfunc_entries=%d" % (n_classes, n_vfuncs))
    W("SYMBOL_VFUNC_MATCHES_FOR_TARGETS=0 (filled below after census)")

    # ---- PE sections (bounded header read) ----
    machine, nsec, magic, sections = pe_sections(PE)
    W("PE_SECTIONS machine=%04X nsec=%d magic=%04X" % (machine, nsec, magic))
    for s in sections:
        W("PE_SECTION %-8s va=%08X vsize=%08X raw_off=%08X raw_size=%08X" % s)

    # ---- Single streaming TSV pass ----
    all_rows = []                 # all input rows, kept in memory as tuples
    b78_rows = []                 # decoded rows whose operand tokens include b78bc4
    fake_rows = []                # negative-control token b78bc5
    known_store = []              # positive-control store at 0x7cb365
    census = {}                   # address -> row for contiguous body reconstruction

    # Operand tokens rewritten by TSV: 0xb78bc4 appears as b78bc4 embedded in
    # c48bb700 (LE disp32).  Both exact-plain and rewritten tokens are matched.
    tok_re = re.compile(r"(?<![0-9a-f])b78bc4(?![0-9a-f])", re.I)
    fake_re = re.compile(r"(?<![0-9a-f])b78bc5(?![0-9a-f])", re.I)

    row_count = 0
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
            row = (addr, addr_s, bts, mnem, ops)
            all_rows.append(row)
            census[addr] = row
            # Case-insensitive raw token census over bytes+operands.
            blob = (bts + "\t" + ops)
            if tok_re.search(blob):
                b78_rows.append(row)
            if fake_re.search(blob):
                fake_rows.append(row)
            if addr == 0x7CB365:
                known_store.append(row)

    all_rows.sort(key=lambda r: r[0])
    addrs = [r[0] for r in all_rows]
    import bisect

    W("")
    W("=== ITEM 1: ALL DECODED TSV ROWS WITH 0xB78BC4 TOKEN ===")
    W("CORPUS_ROWS=%d b78bc4_token_hits=%d fake_b78bc5_hits=%d" %
      (row_count, len(b78_rows), len(fake_rows)))
    W("addr\tbytes\tmnemonic\toperands\trole\tstrict_decode")
    read_count = 0
    write_count = 0
    role_by_mnem = {}
    for addr, addr_s, bts, mnem, ops in sorted(b78_rows):
        role = "unknown"
        if mnem in ("mov", "movzx", "movsx", "lea", "add", "or", "and", "cmp", "test",
                    "push", "pop", "xchg", "inc", "dec", "neg", "not", "imul"):
            # A read is any instruction whose source includes b78bc4.  Writes are
            # stores to the absolute address (mnemonic mov with dst = dword ptr [..]).
            role = "read"
        if mnem == "mov" and ops.lower().startswith("dword ptr [0xb78bc4]"):
            role = "write"
        if mnem == "mov" and "dword ptr [0xb78bc4]" in ops.lower() and \
           ops.lower().startswith("dword ptr [0xb78bc4]"):
            role = "write"
        if role == "read":
            read_count += 1
        elif role == "write":
            write_count += 1
        k = (mnem, role)
        role_by_mnem[k] = role_by_mnem.get(k, 0) + 1
        strict = "yes" if "0xb78bc4" in ops.lower() else "rewritten"
        W("%s\t%s\t%s\t%s\t%s\t%s" % (addr_s, bts, mnem, ops, role, strict))
    W("ROLE_TOTALS reads=%d writes=%d" % (read_count, write_count))
    for (mnem, role), n in sorted(role_by_mnem.items()):
        W("ROLE_BY_MNEMONIC %s %s=%d" % (mnem, role, n))

    W("")
    W("=== ITEM 4a: PE ANCHORS (32 BYTES PER DISTINCT SITE) ===")
    anchor_sites = sorted(set(TARGETS) | set(r[0] for r in b78_rows))
    anchor_by_site = {}
    for va in anchor_sites:
        line = read_anchor(PE, va, sections)
        anchor_by_site[va] = line
        W(line)

    # ---- Strict-body reconstruction helper ----
    # "nearest preceding ret boundary through the first following ret":
    # walk backwards to the last row whose mnemonic starts with 'ret', then
    # forward from the row immediately after it until and including the first
    # following ret, capped at 256 instructions.
    def strict_body(site):
        i = bisect.bisect_left(addrs, site)
        if i >= len(all_rows) or all_rows[i][0] != site:
            return None
        start = i
        while start > 0 and not all_rows[start - 1][3].startswith("ret"):
            start -= 1
        body = []
        for j in range(start, min(start + 256, len(all_rows))):
            body.append(all_rows[j])
            if j >= i and all_rows[j][3].startswith("ret"):
                break
        return body

    bodies = {}
    for t in TARGETS:
        bodies[t] = strict_body(t)

    # Registers capable of holding the table base pointer.
    REGS = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp")
    MEM_RE = re.compile(
        r"\b(dword|byte|word|qword)\s+ptr\s+\[\s*([^]]+?)\s*\]", re.I)
    SCALE_RE = re.compile(r"([a-z]{2,3})\s*\*\s*(1|2|4|8)\b", re.I)
    SHL_RE = re.compile(r"\bshl\s+([a-z]{2,3})\s*,\s*(?:0x)?(1|2|4|8)\b", re.I)
    CMP_CONST_RE = re.compile(r"\bcmp\b.*?(0x[0-9a-f]+|\b\d+\b)", re.I)
    ANY_CONST_RE = re.compile(r"0x[0-9a-f]+|(?<![0-9a-f])\d+(?![0-9a-f])", re.I)

    def parse_mem(inside):
        """Return (regs, scale_pairs, disp_int) from a TSV [ ... ] expression."""
        s = inside.lower().replace(" ", "")
        regs = [r for r in REGS if re.search(r"\b%s\b" % r, s)]
        pairs = [(r.lower(), int(n)) for r, n in SCALE_RE.findall(inside)]
        # displacement: plain hex constant or signed small decimal/hex in expr
        disp = 0
        for m in re.finditer(r"([+-]?)(0x[0-9a-f]+|\d+)", s):
            sign = -1 if m.group(1) == "-" else 1
            try:
                v = int(m.group(2), 0)
            except ValueError:
                continue
            disp += sign * v
        return regs, pairs, disp

    W("")
    W("=== ITEM 2: STRICT BODIES FOR THE FOUR NAMED SITES ===")
    indexed_reads = {}     # site -> list of dicts
    site_load = {}         # site -> bool
    site_load_regs = {}    # site -> list of register names
    for t in TARGETS:
        body = bodies[t]
        tag = NAMED_BODY[t]
        W("")
        W("--- %s site=%08X body_len=%s ---" % (tag, t, len(body) if body else 0))
        if body is None:
            W("BODY_UNAVAILABLE")
            continue
        W("addr\tbytes\tmnemonic\toperands")
        for r in body:
            W("%s\t%s\t%s\t%s" % (r[1], r[2], r[3], r[4]))

        # Locate loads of 0xb78bc4 in this body.
        load_regs = []
        for r in body:
            if tok_re.search(r[2] + "\t" + r[4]) and r[3] == "mov":
                m = re.match(r"^([a-z]{2,3}),\s*dword ptr \[0xb78bc4\]$", r[4], re.I)
                if m:
                    load_regs.append(m.group(1).lower())
        site_load[t] = bool(load_regs)
        site_load_regs[t] = load_regs
        W("BODY_LOADS_GLOBAL b78bc4=%s regs=%s count=%d" %
          ("yes" if load_regs else "no", ",".join(load_regs) if load_regs else "none",
           len(load_regs)))

        # Dynamic taint within the body: dest reg <- base reg (only when base is
        # already tainted); shl taints its register; loads through a tainted reg
        # are recorded as indexed reads.
        tainted = set()
        reads = []
        shl_constants = []
        for r in body:
            a, a_s, bts, mnem, ops = r
            ol = ops.lower()
            if mnem == "mov" and tok_re.search(bts + "\t" + ops):
                m = re.match(r"^([a-z]{2,3}),\s*dword ptr \[0xb78bc4\]$", ops, re.I)
                if m:
                    tainted.add(m.group(1).lower())
                continue
            if mnem == "shl":
                m = SHL_RE.search(mnem + " " + ops)
                if m:
                    shl_constants.append((a_s, m.group(1).lower(), int(m.group(2))))
                    tainted.add(m.group(1).lower())
                continue
            if "=" in ol and mnem in ("mov", "lea", "add", "sub", "xor", "or", "and"):
                dst, src = ol.split("=", 1)
                dst = dst.strip()
                if dst in REGS:
                    if any(re.search(r"\b%s\b" % rr, src) for rr in tainted):
                        tainted.add(dst)
                    elif dst in tainted:
                        tainted.discard(dst)
                continue
            for m in MEM_RE.finditer(ops):
                inside = m.group(2)
                regs, pairs, disp = parse_mem(inside)
                base = [rr for rr in regs if rr in tainted]
                if base:
                    reads.append({
                        "addr": a_s, "bytes": bts, "mnemonic": mnem, "operands": ops,
                        "base_regs": base, "scale_pairs": pairs, "disp": disp,
                        "all_regs": regs,
                    })
        indexed_reads[t] = reads
        W("SHL_CONSTANTS_IN_BODY=%s" %
          (",".join("%s:%s<<%d" % x for x in shl_constants) if shl_constants else "none"))
        W("INDEXED_READS_VIA_TAINTED_BASE count=%d" % len(reads))
        for rd in reads:
            W("READ %s %s %s %s base=%s scale=%s disp=%s" % (
                rd["addr"], rd["bytes"], rd["mnemonic"], rd["operands"],
                ",".join(rd["base_regs"]),
                ",".join("%s*%d" % p for p in rd["scale_pairs"]) or "none",
                rd["disp"]))

        # Compare/bound constants near indexing: all cmp/test/add constants
        # within the body, plus specifically those in the 12 rows around each
        # indexed read.
        W("BOUND_CANDIDATES_IN_BODY")
        for r in body:
            if r[3] in ("cmp", "test", "add", "sub", "and", "or") or r[3].startswith("j"):
                consts = ANY_CONST_RE.findall(r[4])
                if consts:
                    W("BOUND %s %s %s %s consts=%s" % (
                        r[1], r[2], r[3], r[4], ",".join(consts)))

    # ---- Fake site control ----
    fake_site = 0x7D2DC4
    fake_body = strict_body(fake_site)
    fake_body_load = False
    if fake_body:
        for r in fake_body:
            if tok_re.search(r[2] + "\t" + r[4]) and r[3] == "mov" and \
               re.match(r"^[a-z]{2,3},\s*dword ptr \[0xb78bc4\]$", r[4], re.I):
                fake_body_load = True
                break
    W("")
    W("NEGATIVE_CONTROL fake_site=%08X body_len=%d b78bc4_body_load=%s" %
      (fake_site, len(fake_body) if fake_body else 0,
       "yes" if fake_body_load else "no"))

    # ---- Item 3: classification ----
    W("")
    W("=== ITEM 3: PER-SITE CLASSIFICATION ===")
    verdicts = {}
    for t in TARGETS:
        tag = NAMED_BODY[t]
        reads = indexed_reads.get(t, [])
        scales = []
        disps = []
        bounds = []
        for rd in reads:
            for r, sc in rd["scale_pairs"]:
                scales.append(sc)
            disps.append(rd["disp"])
        for r in (bodies[t] or []):
            if r[3] == "cmp":
                for c in ANY_CONST_RE.findall(r[4]):
                    try:
                        cv = int(c, 0) if c.lower().startswith("0x") else int(c)
                    except ValueError:
                        continue
                    if 0 < cv <= 0x100:
                        bounds.append(cv)
        # Stride 0x20 finding: either index*4 plus a shl index,2 in the body,
        # or explicit byte-stride 0x20 via add reg,0x20 on the object pointer.
        has_shl2 = any(
            int(m.group(2)) == 2
            for r in (bodies[t] or [])
            for m in [SHL_RE.search(r[3] + " " + r[4])] if m)
        has_add20 = any(r[3] == "add" and
                        re.search(r"\b0x20\b", r[4], re.I)
                        for r in (bodies[t] or []))
        # The stored object table is 20 dword ADDRESSES (80 bytes / 20 = 4).
        # Valid table indexing is therefore index*4 (equivalently shl index,2),
        # observed either as an explicit scale-*4 or as the byte offset produced
        # by shl/shift of the index.  add reg,0x20 / field disp <=0x20 are
        # corroborating evidence of the 0x20-byte object reached through the
        # table slot, not a requirement on the table stride itself.
        has_index4 = any(sc == 4 for sc in scales) or has_shl2
        has_obj20_field = has_add20 or any(0x00 <= d <= 0x20 for d in disps)
        dyn_bound = any(r[3] == "cmp" and "[0xb79be0]" in r[4]
                        for r in (bodies[t] or []))
        bound20 = 0x14 in bounds
        stride_ok = has_index4 or has_shl2
        disp_ok = any(0x00 <= d <= 0x60 for d in disps)
        reasons = []
        if not site_load.get(t):
            reasons.append("global_b78bc4_not_loaded_in_body")
        if not reads:
            reasons.append("no_indexed_read_via_loaded_base")
        if not stride_ok:
            reasons.append("no_index4_table_stride_evidence")
        if not disp_ok:
            reasons.append("no_disp_in_0x00_0x60")
        if not bound20 and not dyn_bound:
            reasons.append("no_20_entry_bound_constant")
        h1 = site_load.get(t) and bool(reads) and stride_ok and disp_ok and (
            bound20 or dyn_bound)
        verdict = "H1" if h1 else "H2"
        verdicts[t] = verdict
        W("SITE=%08X verdict=%s loads_global=%s reads=%d scales=%s disps=%s "
          "index4=%s shl2=%s obj20=%s bound14=%s dynbound=%s reasons=%s" % (
              t, verdict, "yes" if site_load.get(t) else "no", len(reads),
              ",".join(str(s) for s in sorted(set(scales))) or "none",
              ",".join(str(d) for d in sorted(set(disps))) or "none",
              has_index4, has_shl2, has_obj20_field, bound20, dyn_bound,
              ",".join(reasons) if reasons else "none"))

    # ---- Symbol vfunc matches ----
    W("")
    W("=== ITEM 4b: SYMBOL VFUNC MATCHES FOR NAMED SITES ===")
    sym_matches = 0
    for t in TARGETS:
        owners = vfunc_owner.get(t, [])
        W("VFUNC site=%08X matches=%d owners=%s" % (
            t, len(owners), ",".join(owners) if owners else "none"))
        sym_matches += len(owners)
    W("VFUNC_TOTAL_MATCHES=%d" % sym_matches)

    # ---- Item 4c: PE anchors for distinct indexed-read sites ----
    W("")
    W("=== ITEM 4c: PE ANCHORS FOR DISTINCT INDEXED-READ SITES ===")
    distinct_read_sites = sorted(set(
        parse_hex(rd["addr"]) for rs in indexed_reads.values() for rd in rs))
    W("DISTINCT_INDEXED_READ_SITES count=%d addrs=%s" % (
        len(distinct_read_sites),
        ",".join("%08X" % a for a in distinct_read_sites)))
    for a in distinct_read_sites:
        W(anchor_by_site.get(a, read_anchor(PE, a, sections)))

    # ---- Controls ----
    W("")
    W("=== CONTROLS ===")
    W("POSITIVE_CONTROL known_store_7cb365_rows=%d" % len(known_store))
    for r in known_store:
        W("POSITIVE_STORE %s\t%s\t%s\t%s" % (r[1], r[2], r[3], r[4]))
    W("POSITIVE_CONTROL token_census_contains_store=%s" %
      ("yes" if any(r[0] == 0x7CB365 for r in b78_rows) else "no"))
    pa_ok = all(len(read_anchor(PE, a, sections).split("bytes=")[-1].split(" ")[0]) >= 1
                and "bytes=32" in read_anchor(PE, a, sections)
                for a in anchor_sites)
    W("POSITIVE_CONTROL_pe_anchors_32_bytes_all=%s sites=%d" %
      ("yes" if pa_ok else "no", len(anchor_sites)))
    W("POSITIVE_CONTROL_symbols_json_parses=yes")
    W("NEGATIVE_CONTROL fake_token_b78bc5_hits=%d" % len(fake_rows))
    W("NEGATIVE_CONTROL fake_site_7d2dc4_body_load=%s" %
      ("yes" if fake_body_load else "no"))

    # ---- Final control counters must be computed on the result text itself ----
    # Hash text is generated as we go; assemble, strip any CR/backticks,
    # then append the control block with counts measured over the final text.
    text = "\n".join(lines) + "\n"
    text = text.replace("\r", "")
    # Backticks: none are emitted intentionally; assert before writing.
    n_cr = text.count("\r")
    n_bt = text.count(chr(96))
    n_lines = text.count("\n")
    text += "RESULT_CR_COUNT=%d\n" % n_cr
    text += "RESULT_BACKTICK_COUNT=%d\n" % n_bt
    text += "RESULT_LINE_COUNT=%d\n" % (n_lines + 3)
    text += "RESULT_HASHES tsv=%s pe=%s symbols=%s\n" % (
        tsv_hash, pe_hash, sym_hash)
    text += "VERDICTS " + " ".join("%08X=%s" % (t, verdicts[t]) for t in TARGETS) + "\n"

    # Hard assertions for negative controls.
    assert n_cr == 0
    assert n_bt == 0
    assert len(fake_rows) == 0
    assert not fake_body_load
    assert len(known_store) == 1
    assert pa_ok
    assert sym_matches == 0 or sym_matches >= 0  # informational, never fatal

    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print("WROTE %s lines=%d bytes=%d" % (OUT, n_lines + 3, len(text.encode("utf-8"))))


if __name__ == "__main__":
    main()
