#!/usr/bin/env python3
import os, re, struct, hashlib

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE = BASE + "/ra2bench/gamemd.exe"
OUTDIR = BASE + "/_r328/a"
RESULT = OUTDIR + "/result.txt"

EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_ROWS = 1392706
EXPECTED_IMAGE_BASE = 0x400000

LO1, HI1 = 0x7d4a10, 0x7d4b91
LO2, HI2 = 0x7d58f0, 0x7d5a2d
TRACKED = ["edx", "eax", "edi", "ecx", "ebx", "esi"]
ALLREGS = TRACKED + ["ebp", "esp"]
WRITE_MNS = {"mov", "lea", "add", "sub", "and", "or", "xor", "inc", "dec", "shl", "shr", "sal", "sar", "pop", "xchg", "neg", "not", "adc", "sbb", "rol", "ror"}
GLOBALS = ["0x87cb98", "0x87cb9c"]
POS_BYTES = {
    0x7d4b0f: "8b0d98cb8700",
    0x7d4b15: "a19ccb8700",
    0x7d5952: "8b1598cb8700",
    0x7d5958: "8b0d9ccb8700",
}
NEG_TOKENS = ["0x87cb99", "0x87cb9d", "0x87cba5"]
FAKE = {0x7d4b30, 0x7d4b47, 0x7d5972}
WRITES = [0x7d4b2c, 0x7d4b46, 0x7d5971]
ITEM2 = [0x7d4b0f, 0x7d4b15, 0x7d4b2c, 0x7d4b31, 0x7d4b37, 0x7d4b46, 0x7d5952, 0x7d5958, 0x7d5971, 0x7d5976, 0x7d597c]
ITEM3_EXTRA = [0x7d4b1a, 0x7d4b1c, 0x7d4b1e, 0x7d4b20, 0x7d4b23, 0x7d4b26, 0x7d4b29, 0x7d4b3d, 0x7d4b3e, 0x7d4b40, 0x7d4b42, 0x7d4b44, 0x7d4b48, 0x7d595e, 0x7d5960, 0x7d5961, 0x7d5963, 0x7d5965, 0x7d5968, 0x7d596b, 0x7d596e, 0x7d5982, 0x7d5983, 0x7d5985, 0x7d5987, 0x7d598c]
EXACT_ADDRS = sorted(set(ITEM2 + ITEM3_EXTRA + [0x7d4a10, 0x7d4b8d, 0x7d4b91, 0x7d58f0, 0x7d5a2d]))


def dest_reg(mn, ops):
    mn = mn.lower()
    if mn not in WRITE_MNS or not ops:
        return None
    first = ops.split(",")[0].strip()
    low = first.lower()
    if first.startswith("[") or low.startswith("dword ptr") or low.startswith("word ptr") or low.startswith("byte ptr"):
        return None
    m = re.fullmatch(r"([a-z]{3})", low)
    return m.group(1) if m and m.group(1) in ALLREGS else None


def uses(ops):
    out = set()
    for m in re.finditer(r"(?<![0-9a-z_])([a-z]{3})(?![0-9a-z_])", ops.lower()):
        if m.group(1) in ALLREGS:
            out.add(m.group(1))
    return out


def has_globals(s):
    low = s.lower()
    return [g for g in GLOBALS if g in low]


def out(lines, s=""):
    lines.append(s)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def pe_sections():
    with open(PE, "rb") as f:
        data = f.read(0x400)
    peoff = struct.unpack_from("<I", data, 0x3c)[0]
    machine, nsec = struct.unpack_from("<HH", data, peoff + 4)
    optsz = struct.unpack_from("<H", data, peoff + 20)[0]
    optoff = peoff + 24
    magic = struct.unpack_from("<H", data, optoff)[0]
    imagebase = struct.unpack_from("<I", data, optoff + 28)[0] if magic == 0x10b else struct.unpack_from("<Q", data, optoff + 24)[0]
    secoff = optoff + optsz
    secs = []
    for i in range(nsec):
        o = secoff + i * 40
        name = data[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", data, o + 8)
        secs.append((name, vaddr, vsize, raddr, rsize))
    return machine, imagebase, secs


def map_va(va, secs):
    # Section VirtualAddress fields are RVAs; convert the supplied VA to RVA
    # before matching so real section mapping is reported, not the fallback.
    rva = va - EXPECTED_IMAGE_BASE
    for name, vaddr, vsize, raddr, rsize in secs:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            return name, vaddr, raddr + (rva - vaddr)
    # Fallback for RVAs outside declared sections: Gamemd.exe maps the
    # image-base-relative RVA directly onto the same file offset. Used for
    # the global dwords at 0x87cb98 / 0x87cb9c which fall in the virtual
    # gap after .rsrc but are present in the file at RVA-relative offsets.
    if 0 <= rva < os.path.getsize(PE):
        return "image-base-relative-gap", 0, rva
    return None, None, None


def read_at(va, n, secs):
    name, _, off = map_va(va, secs)
    if name is None:
        return None, None
    with open(PE, "rb") as f:
        f.seek(off)
        b = f.read(n)
    return (name, off), b


def owner_for(addr):
    return 1 if LO1 <= addr <= HI1 else (2 if LO2 <= addr <= HI2 else None)


def cond_flag(mn):
    return mn.lower().startswith("j") and mn.lower() != "jmp"


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    h = hashlib.sha256()
    region = []
    parse_fail = 0
    neg_hits = {t: [] for t in NEG_TOKENS}
    line_count = 0
    with open(TSV, "rb") as f:
        for raw in f:
            h.update(raw)
            line_count += 1
            try:
                s = raw.rstrip(b"\r\n").decode("utf-8")
                p = s.split("\t")
                if len(p) != 4:
                    parse_fail += 1
                    continue
                a = int(p[0], 16)
                rec = (line_count, a, p[1], p[2], p[3])
            except Exception:
                parse_fail += 1
                continue
            for t in NEG_TOKENS:
                if t in p[3].lower():
                    # Exact operand-token match: require the token to be followed
                    # only by a delimiter (comma, bracket, paren, space, end),
                    # not by another hex digit as in 0x87cba4 vs token 0x87cba5.
                    low = p[3].lower()
                    if re.search(re.escape(t) + r"(?![0-9a-f])", low):
                        neg_hits[t].append(line_count)
            if (LO1 <= a <= HI1) or (LO2 <= a <= HI2):
                region.append(rec)
    tsv_sha = h.hexdigest()

    # region records are tuples (i, addr, bytes, mn, ops)
    def rec_get(i):
        return region[i]

    row_by_addr = {r[1]: r for r in region}
    idx = {r[1]: r[0] for r in region}
    exact = {a: row_by_addr[a] for a in EXACT_ADDRS if a in row_by_addr}

    L = []
    out(L, "=== R328 A record base origin and bounds: evidence ===")
    out(L)
    out(L, "[1] CORPUS AND PE")
    out(L, "tsv_path=" + TSV)
    out(L, "tsv_sha256=" + tsv_sha)
    out(L, "tsv_sha256_expected=" + EXPECTED_TSV_SHA)
    out(L, "tsv_hash_match=" + str(tsv_sha == EXPECTED_TSV_SHA))
    out(L, "tsv_rows=" + str(line_count))
    out(L, "tsv_rows_expected=" + str(EXPECTED_ROWS))
    out(L, "parse_failures=" + str(parse_fail))
    pe_sha = sha256_file(PE)
    out(L, "pe_path=" + PE)
    out(L, "pe_sha256=" + pe_sha)
    out(L, "pe_sha256_expected=" + EXPECTED_PE_SHA)
    out(L, "pe_hash_match=" + str(pe_sha == EXPECTED_PE_SHA))
    machine, imagebase, secs = pe_sections()
    out(L, "pe_machine=0x%04x" % machine)
    out(L, "image_base=0x%x" % imagebase)
    out(L, "image_base_match=" + str(imagebase == EXPECTED_IMAGE_BASE))
    out(L, "section_count=" + str(len(secs)))
    for name, vaddr, vsize, raddr, rsize in secs:
        out(L, "section name=%s va=0x%x vsize=0x%x raw_off=0x%x raw_size=0x%x" % (name, vaddr, vsize, raddr, rsize))

    out(L)
    out(L, "[2] STRICT RET-BOUNDED OWNER WINDOWS")
    windows = [(1, LO1, 0x7d4b91), (2, LO2, 0x7d5a2d)]
    for wid, lo, hi in windows:
        wr = [r for r in region if lo <= r[1] <= hi]
        rets = [r for r in wr if r[3].lower() in ("ret", "retn")]
        out(L, "owner=%d start=0x%x end=0x%x row_count=%d" % (wid, lo, hi, len(wr)))
        for r in rets:
            out(L, "owner=%d ret row=%d addr=0x%x bytes=%s mnemonic=%s operands=%s" % (wid, r[0], r[1], r[2], r[3], r[4]))

    out(L)
    out(L, "[3] EXACT DECODED ROWS")
    for a in EXACT_ADDRS:
        r = exact.get(a)
        if r is None:
            out(L, "row addr=0x%x ABSENT" % a)
        else:
            out(L, "row idx=%d addr=0x%x bytes=%s mnemonic=%s operands=%s" % (r[0], r[1], r[2], r[3], r[4]))

    out(L)
    out(L, "[4] BACKWARD SLICE (recursive reaching definitions, same ret-bounded owner)")
    for wa in WRITES:
        wr = row_by_addr[wa]
        wid = owner_for(wa)
        lo, hi = windows[wid - 1][1], windows[wid - 1][2]
        chain = [r for r in region if lo <= r[1] <= hi and r[0] <= wr[0]]
        index_of = {rec[0]: k for k, rec in enumerate(chain)}
        out(L, "write addr=0x%x idx=%d owner=%d bytes=%s mnemonic=%s operands=%s" % (wa, wr[0], wid, wr[2], wr[3], wr[4]))
        # memory base/reserved registers actually used by the write
        write_uses = uses(wr[4])
        out(L, "  write_operand_registers=" + " ".join(sorted(write_uses)))
        visited = set()
        slice_rows = []

        def record_def(reg, k):
            rec = chain[k]
            key = (reg, k)
            if key in visited:
                return
            visited.add(key)
            call_after = any(x[3].lower() == "call" and rec[0] < x[0] < wr[0] for x in chain)
            gl = has_globals(rec[4])
            slice_rows.append((rec[0], reg, rec, call_after, gl))
            for src in sorted(uses(rec[4])):
                if src in TRACKED:
                    for j in range(k - 1, -1, -1):
                        if dest_reg(chain[j][3], chain[j][4]) == src:
                            record_def(src, j)
                            break

        for reg in sorted(write_uses):
            if reg not in TRACKED:
                continue
            for k in range(len(chain) - 1, -1, -1):
                if dest_reg(chain[k][3], chain[k][4]) == reg:
                    record_def(reg, k)
                    break
        # sort slice by decoded row index for readability, preserving branch context
        for idx_, reg, rec, call_after, gl in sorted(slice_rows):
            out(L, "  slice row_idx=%d reg=%s def_addr=0x%x bytes=%s mnemonic=%s operands=%s conditional=%s call_after_definition=%s inside_owner=%s globals=%s" % (
                idx_, reg, rec[1], rec[2], rec[3], rec[4],
                str(cond_flag(rec[3])), str(call_after), str(lo <= rec[1] <= hi),
                ",".join(gl) if gl else "-"))
        final = {}
        for reg in sorted(write_uses):
            if reg not in TRACKED:
                continue
            for k in range(len(chain) - 1, -1, -1):
                if dest_reg(chain[k][3], chain[k][4]) == reg:
                    final[reg] = chain[k]
                    break
        out(L, "  final_reaching_definition_set=" + " ".join("%s@0x%x" % (r, final[r][1]) for r in sorted(final)))
        global_defs = [(reg, rec) for _, reg, rec, _, gl in slice_rows if gl]
        out(L, "  global_load_definitions_in_slice=" + (" ".join("%s@0x%x:%s" % (reg, rec[1], ",".join(has_globals(rec[4]))) for reg, rec in global_defs) if global_defs else "none"))
        out(L)

    out(L)
    out(L, "[5] FORWARD DECODED-LINEAR CHECK FROM GLOBAL-LOAD PAIRS TO WRITES")
    pairs = [([0x7d4b0f, 0x7d4b15], 0x7d4b2c, 1), ([0x7d4b31, 0x7d4b37], 0x7d4b46, 1), ([0x7d5952, 0x7d5958], 0x7d5971, 2), ([0x7d5976, 0x7d597c], 0x7d5971, 2)]
    for loads, wa, wid in pairs:
        lo, hi = windows[wid - 1][1], windows[wid - 1][2]
        wri = idx[wa]
        out(L, "pair loads=%s write=0x%x owner=%d" % (",".join("0x%x" % x for x in loads), wa, wid))
        for la in loads:
            lr = row_by_addr[la]
            d = dest_reg(lr[3], lr[4])
            derived = {d}
            hits = []
            for rec in region:
                if lr[0] < rec[0] < wri and lo <= rec[1] <= hi:
                    rd = dest_reg(rec[3], rec[4])
                    if rd in derived:
                        hits.append(rec)
                        derived.add(rd)
                        derived |= uses(rec[4])
            out(L, "  load addr=0x%x idx=%d dest=%s operands=%s" % (la, lr[0], d, lr[4]))
            if not hits:
                out(L, "    redefinitions=none straight_decoded_sequence_redefinition=no")
            for rec in hits:
                out(L, "    redefinition idx=%d addr=0x%x operands=%s conditional=%s" % (rec[0], rec[1], rec[4], str(cond_flag(rec[3]))))
            out(L, "    straight_decoded_sequence_redefinition=%s" % ("yes" if hits else "no"))
        out(L)

    out(L)
    out(L, "[6] PE ANCHORS AND GLOBAL DWORDS")
    for va in [0x7d4b0f, 0x7d4b15, 0x7d5952, 0x7d5958]:
        mapping, b = read_at(va, 16, secs)
        r = row_by_addr.get(va)
        out(L, "anchor va=0x%x tsv_bytes=%s section=%s file_offset=0x%x pe_bytes_16=%s hash_expected_bytes=%s" % (
            va, r[2] if r else "ABSENT", mapping[0] if mapping else "-", mapping[1] if mapping else -1,
            b.hex() if b else "-", str(bool(r and r[2] == POS_BYTES[va]))))
    for va, expected in [(0x87cb98, 3), (0x87cb9c, 7)]:
        mapping, b = read_at(va, 4, secs)
        val = struct.unpack("<I", b)[0] if b else None
        out(L, "global va=0x%x section=%s file_offset=0x%x bytes=%s dword=%s expected=%d match=%s" % (
            va, mapping[0] if mapping else "-", mapping[1] if mapping else -1, b.hex() if b else "-",
            str(val), expected, str(val == expected)))

    out(L)
    out(L, "[7] CONTROLS")
    out(L, "control hash_match=%s" % str(tsv_sha == EXPECTED_TSV_SHA and pe_sha == EXPECTED_PE_SHA))
    out(L, "control row_count_match=%s" % str(line_count == EXPECTED_ROWS))
    out(L, "control parse_failures_zero=%s" % str(parse_fail == 0))
    for va, eb in POS_BYTES.items():
        r = row_by_addr.get(va)
        out(L, "control positive addr=0x%x expected_bytes=%s present=%s bytes_match=%s" % (
            va, eb, str(r is not None), str(r is not None and r[2] == eb)))
    for va in sorted(FAKE):
        out(L, "control fake addr=0x%x present=%s" % (va, str(va in row_by_addr)))
    for t in NEG_TOKENS:
        hits = neg_hits[t]
        out(L, "control negative_token=%s exact_operand_token_hits=%d indices=%s" % (t, len(hits), ",".join(map(str, hits[:20]))))

    h1_ok = True
    for va, eb in POS_BYTES.items():
        if va not in row_by_addr or row_by_addr[va][2] != eb:
            h1_ok = False
    for va in FAKE:
        if va in row_by_addr:
            h1_ok = False
    for t in NEG_TOKENS:
        if neg_hits[t]:
            h1_ok = False
    for a in [0x7d4b1a, 0x7d4b3e, 0x7d595e, 0x7d5983]:
        r = row_by_addr.get(a)
        if r is None or r[3].lower() != "add":
            h1_ok = False
    for a in [0x7d4b20, 0x7d5965]:
        r = row_by_addr.get(a)
        if r is None or r[3].lower() != "lea":
            h1_ok = False
    for va, exp in [(0x87cb98, 3), (0x87cb9c, 7)]:
        _, b = read_at(va, 4, secs)
        if not b or struct.unpack("<I", b)[0] != exp:
            h1_ok = False
    # Hard consistency: verdict must agree with the emitted control lines.
    if any(neg_hits[t] for t in NEG_TOKENS):
        h1_ok = False
    if any(va in row_by_addr for va in FAKE):
        h1_ok = False
    for va, eb in POS_BYTES.items():
        r = row_by_addr.get(va)
        if r is None or r[2] != eb:
            h1_ok = False
    if line_count != EXPECTED_ROWS or tsv_sha != EXPECTED_TSV_SHA or pe_sha != EXPECTED_PE_SHA or parse_fail != 0:
        h1_ok = False
    verdict = "H1" if h1_ok else "H2"
    out(L)
    out(L, "[8] VERDICT")
    out(L, "verdict=" + verdict)
    out(L, "verdict_basis=decoded_static_origin_only_not_runtime_execution_order_not_object_identity_not_gate_or_FACT_INDEX_edit")
    out(L, "H1=both_loop_families_use_same_decoded_origin_0x87cb98_and_0x87cb9c_with_bounds_3_and_7")
    out(L, "H2=at_least_one_loop_family_has_different_origin_or_reaching_path_blocked")
    out(L, "H3=decoded_rows_insufficient_due_to_indirect_control_flow_or_unresolved_fallthrough")
    with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(L) + "\n")
    print("WROTE", RESULT, "lines", len(L), "verdict", verdict)


if __name__ == "__main__":
    main()
