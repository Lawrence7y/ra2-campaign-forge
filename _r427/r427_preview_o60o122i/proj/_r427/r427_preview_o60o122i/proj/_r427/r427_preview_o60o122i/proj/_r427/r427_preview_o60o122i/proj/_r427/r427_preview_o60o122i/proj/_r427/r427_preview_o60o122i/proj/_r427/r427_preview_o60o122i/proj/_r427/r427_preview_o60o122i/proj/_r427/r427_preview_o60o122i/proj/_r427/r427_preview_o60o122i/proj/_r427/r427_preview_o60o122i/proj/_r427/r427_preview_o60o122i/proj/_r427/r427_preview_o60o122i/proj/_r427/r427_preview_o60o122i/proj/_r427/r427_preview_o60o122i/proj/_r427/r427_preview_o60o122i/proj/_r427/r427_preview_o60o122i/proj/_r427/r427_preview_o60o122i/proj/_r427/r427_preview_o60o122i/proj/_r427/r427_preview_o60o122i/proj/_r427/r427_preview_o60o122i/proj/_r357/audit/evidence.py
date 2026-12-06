"""R357 AUD - one bounded pass, read-only audit of R357 card A/B claim sets.

Writes only result.txt (it does not write itself). No CR and no grave accent.
"""
import os
import hashlib
import struct

BASE = "/home/t628/projects/ra2-campaign-forge"
T_SUM = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
T_ROWS = 1392706
PE_SUM = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
PRIOR_SUM = "2c533dced3b183874cf1428d701cad4c2fc7a00d784bc1c204b51214a064e18a"
PATHS = {
    "A_res": BASE + "/_r357/cardA/result.txt",
    "A_sum": BASE + "/_r357/cardA/SUMMARY_A.md",
    "B_res": BASE + "/_r357/cardB/result.txt",
    "B_sum": BASE + "/_r357/cardB/SUMMARY_B.md",
    "lead": BASE + "/_r357/lead/lead_recompute.txt",
    "tsv": BASE + "/_r281_lead/insn.tsv",
    "pe": BASE + "/ra2bench/gamemd.exe",
    "prior": BASE + "/_r356/cardA/result.txt",
}
CLAIMS = [
    "C1 four files exist and contain no CR bytes and no backticks",
    "C2 corpus/PE/prior sha256 and 1392706 physical TSV rows match expected values",
    "C3 card A has 26 E8 call 0x7ca090 sites with PE/TSV byte agreement and 18 nonzero-xref global bases",
    "C4 card A classes: 4 producers, top eax GLOBAL 46, 2 site classes, top esi eax|eax GLOBAL 20, verdict H1",
    "C5 card A fake target 0x7ca091 E8 calls zero and fake producer class matches zero",
    "C6 card B twelve targets: 6 DIRECT_E8_CALL, 6 LOCAL_REGISTER_OR_STACK_ONLY, all in 0x7ca090..0x7ca226",
    "C7 card B reports 188 E8 xrefs, 0 E9, 0 FF25, no repeated E8 only in direct group",
    "C8 card B verdict H2 and explicit fake-control collision disclosure",
    "C9 lead recompute reports CHECKS 32 PASS 32 FAIL 0 and no FAIL lines",
]


def text(path):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read().splitlines()


def rows(lines):
    return [line.split("\t") for line in lines]


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parsers():
    res = {}
    for key in ("A_res", "B_res", "lead", "A_sum", "B_sum"):
        res[key] = rows(text(PATHS[key]))

    # 1st field keyed scalar lines; value always at index 1.
    kv = {}
    for r in res["A_res"]:
        if len(r) >= 2 and r[0] in ("tsv_sha256", "pe_sha256", "prior_sha256", "image_base",
                                    "site_count", "top_producer_class", "top_site_class",
                                    "fake_target", "fake_target_e8_call_rows",
                                    "fake_producer_class_matches", "VERDICT"):
            kv[r[0]] = r[1:]
    res["A_kv"] = kv

    # A site rows: header has 15 columns.
    sites = []
    for r in res["A_res"]:
        if len(r) == 15 and r[0] == "site" and r[1] != "call_addr":
            sites.append(r)
    res["A_sites"] = sites

    # A producer chain rows: 10 columns; classes by normalized_class field index 8.
    chain = [r for r in res["A_res"] if len(r) == 10 and r[0] == "site" and r[1] != "call_addr"]
    res["A_chain"] = chain

    # A global bases: 5 columns, final field is whole_corpus_xrefs.
    gl = []
    for r in res["A_res"]:
        if len(r) == 5 and r[0] == "global" and r[1].startswith("0x"):
            gl.append((r[1], int(r[2])))
    res["A_globals"] = gl

    # A producer class count table: 3 columns, header rows skipped by int guard.
    pc = []
    for r in res["A_res"]:
        if len(r) == 3 and r[0] == "producer_class" and r[2].isdigit():
            pc.append((r[1], int(r[2])))
    res["A_pc"] = pc
    sc = []
    for r in res["A_res"]:
        if len(r) == 3 and r[0] == "site_class" and r[2].isdigit():
            sc.append((r[1], int(r[2])))
    res["A_sc"] = sc

    # B target table: 15 columns, prefix 0x.
    bt = []
    for r in res["B_res"]:
        if len(r) >= 2 and r[0].startswith("0x") and len(r[1]) > 2 and "_" in r[1]:
            bt.append(r)
    res["B_targets"] = bt

    return res


def verify(res):
    checks = []

    # C1 clean files.
    ok = True
    meta = []
    for k in ("A_res", "A_sum", "B_res", "B_sum"):
        data = open(PATHS[k], "rb").read()
        cr, bt = data.count(bytes([13])), data.count(bytes([96]))
        meta.append("%s:CR=%d,BT=%d" % (k, cr, bt))
        ok &= (cr == 0 and bt == 0)
    checks.append((ok, "; ".join(meta)))

    # C2 hashes + physical row count (with small line shape sanity).
    tsv_h, pe_h, prior_h, n, malformed = sha(PATHS["tsv"]), sha(PATHS["pe"]), sha(PATHS["prior"]), 0, 0
    with open(PATHS["tsv"], "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            n += 1
            if len(line.rstrip("\n").split("\t")) != 4:
                malformed += 1
    ok = (tsv_h == T_SUM and pe_h == PE_SUM and prior_h == PRIOR_SUM
          and n == T_ROWS and malformed == 0)
    checks.append((ok, "tsv_sha=%s pe_sha=%s prior_sha=%s rows=%d malformed=%d"
                   % (tsv_h, pe_h, prior_h, n, malformed)))

    # C3 site rows decoded E8 call 0x7ca090, PE/TSV bytes agree, globals nonzero.
    pe_data = open(PATHS["pe"], "rb").read()
    image_base = 0x400000
    sections = [(0x401000, 0x3df38d, 0x1000, 0x3e0000),
                (0x7e1000, 0x30074, 0x3e1000, 0x31000),
                (0x812000, 0x367be4, 0x412000, 0x6c000),
                (0xb7a000, 0x18128, 0x47e000, 0x19000),
                (0xb93000, 0x2718, 0x497000, 0x3000)]

    def va_to_off(va):
        for vsize, vsz, rawp, rawsz in sections:
            if vsize <= va < vsize + vsz:
                off = rawp + va - vsize
                return off if off < len(pe_data) and off < rawp + rawsz else None
        return None

    # Build only needed TSV byte map: site call/key addresses, B target addresses,
    # and all addresses containing the 4-byte global bases (bounded by exact hex).
    sites = res["A_sites"]
    site_addrs = set()
    for r in sites:
        site_addrs.update((r[1].lower().lstrip("0"), r[9].lower().lstrip("0")))
    b_addrs = set()
    for r in res["B_targets"]:
        b_addrs.add(r[0][2:].lower())
    globals_set = set(g.lower() for g, _ in res["A_globals"])
    global_bytes = set()
    for g in globals_set:
        try:
            v = int(g, 16)
        except ValueError:
            continue
        raw = struct.pack("<I", v)
        global_bytes.add(raw.hex())
    tsv_bytes = {}
    e8_xrefs = 0
    e9_xrefs = 0
    ff25_xrefs = 0
    # Count TSV operand references to each global directly from the disassembly text.
    global_hits = dict((g, 0) for g in globals_set)
    with open(PATHS["tsv"], "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            p = line.rstrip("\n").split("\t")
            if len(p) != 4:
                continue
            addr = p[0].lower()
            b = p[1].lower()
            if addr in site_addrs or addr in b_addrs or p[2] in ("call", "jmp"):
                tsv_bytes[addr] = b
            if p[2] == "call" and p[3].lower() in ("0x7ca090", "007ca090") and b.startswith("e8"):
                e8_xrefs += 1
            if p[2] == "jmp" and p[3].lower() in ("0x7ca090", "007ca090") and b.startswith("e9"):
                e9_xrefs += 1
            if p[2] == "jmp" and b.startswith("ff25"):
                ff25_xrefs += 1
            operands = p[3].lower()
            for g in globals_set:
                if "[" + g + "]" in operands:
                    global_hits[g] += 1

    site_ok = 0
    for r in sites:
        call_addr, call_bytes, mnem, operand, decoded = r[1], r[2], r[3], r[4], r[5]
        key_addr, key_bytes, key_pe = r[9], r[10], r[13]
        off = va_to_off(int(call_addr, 16))
        off2 = va_to_off(int(key_addr, 16))
        pe_call = pe_data[off:off + 5].hex() if off is not None else ""
        pe_key = pe_data[off2:off2 + 4].hex() if off2 is not None else ""
        ok_site = (mnem == "call" and operand == "0x7ca090" and decoded == "007ca090"
                   and r[6] == "True" and r[8] == "True" and r[14] == "True"
                   and call_bytes.startswith("e8") and pe_call == call_bytes
                   and tsv_bytes.get(call_addr.lower().lstrip("0")) == call_bytes
                   and tsv_bytes.get(key_addr.lower().lstrip("0")) == key_bytes == key_pe)
        site_ok += int(ok_site)
    globals_ok = sum(1 for g, c in res["A_globals"] if c > 0 and global_hits.get(g, 0) > 0)
    ok = (len(sites) == 26 and site_ok == 26 and len(set(r[1] for r in sites)) == 26
          and len(res["A_globals"]) == 18 and globals_ok == 18)
    checks.append((ok, "sites=%d sites_verified=%d unique_sites=%d globals=%d globals_nonzero=%d"
                   % (len(sites), site_ok, len(set(r[1] for r in sites)),
                      len(res["A_globals"]), globals_ok)))

    # C4 class counts.
    top_pc = max(res["A_pc"], key=lambda x: x[1])
    top_sc = max(res["A_sc"], key=lambda x: x[1])
    verdict_a = res["A_kv"].get("VERDICT", [])
    ok = (len(res["A_pc"]) == 4 and top_pc == ("eax, dword ptr [GLOBAL]", 46)
          and len(res["A_sc"]) == 2
          and top_sc == ("esi, eax|eax, dword ptr [GLOBAL]", 20)
          and verdict_a == ["H1"])
    checks.append((ok, "producer_classes=%d top=%s:%d site_classes=%d top=%s:%d verdict=%s"
                   % (len(res["A_pc"]), top_pc[0], top_pc[1], len(res["A_sc"]),
                      top_sc[0], top_sc[1], "/".join(verdict_a) if verdict_a else "NONE")))

    # C5 negative controls.
    kv = res["A_kv"]
    fake_target = kv.get("fake_target", [])
    fake_e8 = kv.get("fake_target_e8_call_rows", [])
    fake_pc = kv.get("fake_producer_class_matches", [])
    fake_e8_val = int(fake_e8[0]) if fake_e8 and fake_e8[0].isdigit() else -1
    fake_pc_val = int(fake_pc[0]) if fake_pc and fake_pc[0].isdigit() else -1
    controls = [r for r in res["A_res"] if len(r) >= 2 and r[0] == "control"]
    ok = (fake_target == ["0x7ca091"] and fake_e8_val == 0 and fake_pc_val == 0
          and any(r[1] == "fake_target_negative" and r[2] == "True" for r in controls if len(r) >= 3)
          and any(r[1] == "fake_producer_class_negative" and r[2] == "True" for r in controls if len(r) >= 3))
    checks.append((ok, "fake_target=0x7ca091 e8_rows=%d fake_class_matches=%d"
                   % (fake_e8_val, fake_pc_val)))

    # C6 target shapes and region.
    direct = [r for r in res["B_targets"] if r[1] == "DIRECT_E8_CALL"]
    local = [r for r in res["B_targets"] if r[1] == "LOCAL_REGISTER_OR_STACK_ONLY"]
    in_region = []
    for r in res["B_targets"]:
        v = int(r[0], 16)
        fstart, fend = int(r[15], 16), int(r[16], 16)
        in_region.append(0x7ca090 <= v <= 0x7ca226 and fstart == 0x7ca090 and fend == 0x7ca226)
    ok = (len(res["B_targets"]) == 12 and len(direct) == 6 and len(local) == 6
          and all(in_region))
    checks.append((ok, "targets=%d direct=%d local=%d in_region=%d"
                   % (len(res["B_targets"]), len(direct), len(local), sum(in_region))))

    # C7 xrefs + repeated call signature gate.
    xref = [r for r in res["B_res"] if len(r) >= 5 and r[0] == "XREF" and r[1] == "0x7ca090"]
    rep = [r for r in res["B_res"] if r and r[0] == "DIRECT_GROUP_REPEATED_E8_ONLY"]
    xvals = tuple(xref[0][2:5]) if xref else ("?", "?", "?")
    b_peek = "\n".join("\t".join(r) for r in res["B_res"])
    iat_line = [r for r in res["B_res"] if r and r[0] == "FUNC_IAT"]
    ok = (bool(xref) and xvals == ("188", "188", "0")
          and e8_xrefs == 188 and e9_xrefs == 0 and ff25_xrefs == 380
          and any(r[0] == "FUNC_VTABLE_INDIRECT_CALLS" and r[2] == "0" for r in res["B_res"])
          and bool(iat_line) and iat_line[0][-1] == "NO_IAT_MATCH"
          and bool(rep) and rep[0][1] == "NONE")
    checks.append((ok, "declared E8/E9/IAT=%s/%s/%s corpus E8=%d corpus E9=%d ff25_jmp=%d repeated=%s"
                   % (xvals[0], xvals[1], xvals[2], e8_xrefs, e9_xrefs, ff25_xrefs,
                      rep[0][1] if rep else "?")))

    # C8 verdict + disclosed fake-control collisions.
    verdict_b = any(r and r[0].startswith("VERDICT ") and r[0].split()[-1] == "H2" for r in res["B_res"])
    collision = ("COLLISION_WITH_REAL_ROW" in b_peek
                 and "FAKE_CONTROL_START_COLLISION_NOTE" in b_peek
                 and "disclosed" in b_peek
                 and "FAKE_CONTROL_PASS_COUNT" in b_peek)
    ok = verdict_b and collision
    checks.append((ok, "verdict=H2=%s disclosed_collision=%s" % (verdict_b, collision)))

    # C9 lead recompute gate.
    lead = res["lead"]
    checks_line = [line.split() for line in text(PATHS["lead"]) if line.startswith("CHECKS ")]
    fail_lines = [r for r in lead if r and r[0].startswith("FAIL")]
    cv = checks_line[0][1:] if checks_line else []
    ok = bool(checks_line) and cv == ["32", "PASS", "32", "FAIL", "0"] and not fail_lines
    checks.append((ok, "lead=%s fail_lines=%d" % (" ".join(checks_line[0]) if checks_line else "NONE",
                                                  len(fail_lines))))

    return checks


def main():
    res = parsers()
    checks = verify(res)
    lines = []
    for i, (ok, obs) in enumerate(checks, 1):
        lines.append("C%d\t%s\t%s" % (i, "PASS" if ok else "FAIL", obs))
    verdict = "CONFIRM" if all(ok for ok, _ in checks) else "REJECT"
    lines.append("VERDICT\t%s" % verdict)
    out = "\n".join(lines) + "\n"
    assert bytes([13]) not in out.encode("utf-8") and bytes([96]) not in out.encode("utf-8")
    with open(BASE + "/_r357/audit/result.txt", "w", encoding="utf-8", newline="\n") as fh:
        fh.write(out)
    print(out, end="")


if __name__ == "__main__":
    main()
