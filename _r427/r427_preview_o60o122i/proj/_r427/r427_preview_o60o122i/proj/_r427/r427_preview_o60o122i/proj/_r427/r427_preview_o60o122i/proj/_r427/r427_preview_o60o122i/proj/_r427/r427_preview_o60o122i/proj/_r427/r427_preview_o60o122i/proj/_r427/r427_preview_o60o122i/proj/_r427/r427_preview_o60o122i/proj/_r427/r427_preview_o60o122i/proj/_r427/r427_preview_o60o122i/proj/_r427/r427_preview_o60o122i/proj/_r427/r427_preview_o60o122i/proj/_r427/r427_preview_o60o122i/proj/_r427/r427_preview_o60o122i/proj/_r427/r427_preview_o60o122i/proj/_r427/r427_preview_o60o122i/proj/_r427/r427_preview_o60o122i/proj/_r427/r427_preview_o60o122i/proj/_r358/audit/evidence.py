#!/usr/bin/env python3
"""R358 cross-family audit: nine bounded static claim checks.

Streams the TSV once, parses the four target files and the lead recompute,
then emits nine PASS/FAIL lines with observed values and a final verdict.
No runtime, no detail disassembly, no shared-file writes.
"""
import os
import re
import sys
import struct
import bisect
import hashlib
from collections import defaultdict

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(BASE, "_r281_lead/insn.tsv")
PE = os.path.join(BASE, "ra2bench/gamemd.exe")
PRIOR_A = os.path.join(BASE, "_r357/cardA/result.txt")
PRIOR_B = os.path.join(BASE, "_r357/cardB/result.txt")
A_RES = os.path.join(BASE, "_r358/cardA/result.txt")
A_SUM = os.path.join(BASE, "_r358/cardA/SUMMARY_A.md")
B_RES = os.path.join(BASE, "_r358/cardB/result.txt")
B_SUM = os.path.join(BASE, "_r358/cardB/SUMMARY_B.md")
LEAD = os.path.join(BASE, "_r358/lead/lead_recompute.txt")
OUTDIR = os.path.join(BASE, "_r358/audit")
OUT = os.path.join(OUTDIR, "result.txt")

EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_PA = "6be360ee6ef187c5da25d3f5bc898fb78364d78649dd1047f2e05ce74dda548e"
EXPECT_PB = "2b8524b3b34fcdd4156db93e630eff16d763e031aaf1a6275aef115216d79c93"
EXPECT_ROWS = 1392706
TARGET = 0xF07D1E7E
BASES = [
    0x00B73708, 0x00B73710, 0x00B73AA8, 0x00B73AB0,
    0x00B76188, 0x00B76190, 0x00B76520, 0x00B76528,
    0x00B76980, 0x00B76988, 0x00B76AD0, 0x00B76AD8,
    0x00B777A0, 0x00B777A8, 0x00B77820, 0x00B77828,
    0x00B779B0, 0x00B779B8,
]


def read_text(path):
    with open(path, "rb") as fh:
        raw = fh.read()
    return raw, raw.decode("utf-8", "replace")


def one(text, key):
    for ln in text.splitlines():
        if "\t" in ln:
            k, v = ln.split("\t", 1)
            if k == key:
                return v
        if ln.startswith(key + " "):
            return ln[len(key):].strip()
    return None


def prefix_rows(text, prefix, minfields=1):
    out = []
    tag = prefix + "\t"
    for ln in text.splitlines():
        if ln.startswith(tag):
            f = ln.split("\t")[1:]
            if len(f) >= minfields:
                out.append(f)
    return out


def sha_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_pe(path):
    raw = open(path, "rb").read()
    e = struct.unpack_from("<I", raw, 0x3C)[0]
    if raw[e:e + 4] != b"PE\0\0":
        raise ValueError("bad PE signature")
    coff = e + 4
    nsec = struct.unpack_from("<H", raw, coff + 2)[0]
    optsz = struct.unpack_from("<H", raw, coff + 16)[0]
    opt = coff + 20
    image_base = struct.unpack_from("<I", raw, opt + 28)[0]
    sec_off = opt + optsz
    secs = []
    for i in range(nsec):
        o = sec_off + 40 * i
        name = raw[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize, va, rsize, rptr = struct.unpack_from("<IIII", raw, o + 8)
        secs.append((name, image_base + va, vsize, rptr, rsize))
    return raw, image_base, secs


def pe_bytes(raw, image_base, secs, va, n):
    for name, sva, vsize, rptr, rsize in secs:
        span = max(vsize, rsize)
        if sva <= va < sva + span:
            off = rptr + (va - sva)
            if off + n <= len(raw):
                return raw[off:off + n], name
    return None, None


def main():
    checks = []

    # ---- claim 1: target files present and clean ----
    targets = [A_RES, A_SUM, B_RES, B_SUM]
    raws = {}
    present = 0
    cr_total = 0
    bt_total = 0
    for p in targets:
        if os.path.exists(p):
            present += 1
            r, _ = read_text(p)
            raws[p] = r
            cr_total += r.count(b"\r")
            bt_total += r.count(bytes([96]))
    checks.append(("1", present == 4 and cr_total == 0 and bt_total == 0,
                   "files=%d/4 cr=%d backticks=%d" % (present, cr_total, bt_total)))

    # ---- claim 2: hashes and physical row count ----
    h_tsv = sha_of(TSV)
    h_pe = sha_of(PE)
    h_pa = sha_of(PRIOR_A)
    h_pb = sha_of(PRIOR_B)
    rows = 0
    with open(TSV, "rb") as fh:
        for _ in fh:
            rows += 1
    ok2 = (h_tsv == EXPECT_TSV and h_pe == EXPECT_PE and
           h_pa == EXPECT_PA and h_pb == EXPECT_PB and rows == EXPECT_ROWS)
    checks.append(("2", ok2,
                   "tsv=%s pe=%s priorA=%s priorB=%s rows=%d expected_rows=%d" %
                   (h_tsv[:12], h_pe[:12], h_pa[:12], h_pb[:12], rows, EXPECT_ROWS)))

    # ---- single bounded TSV pass for independent spot checks ----
    pe_raw, image_base, secs = parse_pe(PE)
    base_set = set(BASES)
    rets = []
    strict_writes = defaultdict(list)
    exact_sites = []
    with open(TSV, "rb") as fh:
        for bline in fh:
            try:
                parts = bline.decode("utf-8").rstrip("\n").split("\t", 3)
                if len(parts) != 4:
                    continue
                a = int(parts[0], 16)
                b = bytes.fromhex(parts[1])
                mn = parts[2]
                ops = parts[3]
            except Exception:
                continue
            if mn.lower().startswith("ret"):
                rets.append((a, a + len(b)))
            # strict c7 /0: mov dword ptr [imm32], imm32
            if mn == "mov" and len(b) >= 10 and b[0] == 0xC7 and b[1] == 0x05:
                v = struct.unpack_from("<I", b, 2)[0]
                if v in base_set:
                    strict_writes[v].append(a)
            if mn == "call" and len(b) == 5 and b[0] == 0xE8:
                t = (a + 5 + struct.unpack("<i", b[1:5])[0]) & 0xFFFFFFFF
                if t == TARGET:
                    site_pe, site_sec = pe_bytes(pe_raw, image_base, secs, a, 5)
                    exact_sites.append((a, parts[1], site_pe.hex() if site_pe else None,
                                        site_sec))

    rets.sort()
    ra = [x for x, _ in rets]
    re_ = [y for _, y in rets]

    def window_for(addr):
        j = bisect.bisect_left(ra, addr)
        start = re_[j - 1] if j > 0 else 0
        if j < len(ra) and ra[j] == addr:
            end = re_[j]
        elif j < len(ra):
            end = ra[j]
        else:
            end = addr + 1
        return (start, end)

    clusters = []
    cur = [BASES[0]]
    for v in BASES[1:]:
        if v - cur[-1] <= 0x40:
            cur.append(v)
        else:
            clusters.append(cur)
            cur = [v]
    clusters.append(cur)
    indep_max = 0
    for c in clusters:
        wm = defaultdict(set)
        for v in c:
            for a in strict_writes.get(v, []):
                wm[window_for(a)].add(v)
        if wm:
            indep_max = max(indep_max, max(len(s) for s in wm.values()))

    a_text = raws.get(A_RES, b"").decode("utf-8", "replace")
    b_text = raws.get(B_RES, b"").decode("utf-8", "replace")
    prior_a_text = open(PRIOR_A, "rb").read().decode("utf-8", "replace")

    # ---- claim 3: 18 bases match prior A, section and PE read rows present ----
    a_globals = prefix_rows(a_text, "global", 8)
    a_bases = set()
    section_ok = True
    read_ok = True
    for f in a_globals:
        va = f[0]
        if va.startswith("0x"):
            a_bases.add(int(va, 16))
            if ":" not in f[3] or not f[3]:
                section_ok = False
            if f[4] not in ("uninit", "raw") or not f[5] or not f[6] or f[7] != "True":
                read_ok = False
    prior_globals = prefix_rows(prior_a_text, "global", 5)
    prior_bases = set(int(f[0], 16) for f in prior_globals if f[0].startswith("0x"))
    reported_count = one(a_text, "base_count")
    ok3 = (reported_count == "18" and len(a_bases) == 18 and
           a_bases == prior_bases and section_ok and read_ok)
    checks.append(("3", ok3,
                   "reported=%s card_bases=%d prior_bases=%d match=%s sections=%s reads=%s" %
                   (reported_count, len(a_bases), len(prior_bases),
                    a_bases == prior_bases, section_ok, read_ok)))

    # ---- claim 4: cluster report and verdict consistent with own thresholds ----
    cc = one(a_text, "cluster_count")
    cs = one(a_text, "cluster_sizes")
    top3 = one(a_text, "top3_cluster_bases")
    maxw = one(a_text, "max_distinct_cluster_bases_written_in_one_window")
    h1c = one(a_text, "h1_clustering")
    h1w = one(a_text, "h1_writer")
    verdict_a = one(a_text, "VERDICT")
    expect_h1 = (top3 is not None and cc is not None and maxw is not None and
                 int(top3) >= 12 and int(cc) <= 3 and int(maxw) >= 3)
    expect_va = "H1" if expect_h1 else "H2"
    ok4 = (cc == "9" and cs == "2,2,2,2,2,2,2,2,2" and
           maxw is not None and int(maxw) == indep_max and
           verdict_a == expect_va and h1c == str(expect_h1 and int(top3) >= 12 and int(cc) <= 3) and
           h1w == str(expect_h1 and int(maxw) >= 3))
    checks.append(("4", ok4,
                   "clusters=%s sizes=%s top3=%s max_reported=%s max_independent=%d "
                   "h1_clustering=%s h1_writer=%s verdict=%s expected=%s" %
                   (cc, cs, top3, maxw, indep_max, h1c, h1w, verdict_a, expect_va)))

    # ---- claim 5: card A fake controls present and passing ----
    fk = {
        "fake_base_negative_control": one(a_text, "fake_base_negative_control"),
        "fake_cluster_unreachable": one(a_text, "fake_cluster_unreachable"),
        "fake_writer_negative_control": one(a_text, "fake_writer_negative_control"),
        "controls_all_pass": one(a_text, "controls_all_pass"),
        "fake_base_exact_operand_rows": one(a_text, "fake_base_exact_operand_rows"),
        "fake_writer_mnemonic_matches": one(a_text, "fake_writer_mnemonic_matches"),
    }
    ok5 = (fk["fake_base_negative_control"] == "True" and
           fk["fake_cluster_unreachable"] == "True" and
           fk["fake_writer_negative_control"] == "True" and
           fk["controls_all_pass"] == "True" and
           fk["fake_base_exact_operand_rows"] == "0" and
           fk["fake_writer_mnemonic_matches"] == "0")
    checks.append(("5", ok5, "fake_controls=%s" % fk))

    # ---- claim 6: at least 8 exact-target call sites ----
    site_rows = prefix_rows(b_text, "SITE", 10)
    exact_rows = [f for f in site_rows if len(f) >= 10 and f[4] == "0xf07d1e7e"]
    agree = all(f[7] == "YES" and f[5] == f[4] and f[1] == f[6] for f in exact_rows)
    membership = all(f[8] and f[9] for f in exact_rows)
    indep_exact = len(exact_sites)
    indep_agree = all(x[1] == x[2] for x in exact_sites)
    reported_site_count = one(b_text, "TARGET_SITE_COUNT")
    min8 = one(b_text, "TARGET_SITE_COUNT_MIN8")
    ok6 = (len(exact_rows) >= 8 and agree and membership and
           indep_exact >= 8 and indep_agree)
    checks.append(("6", ok6,
                   "reported_exact=%s reported_min8=%s exact_rows=%d independent_exact=%d "
                   "byte_agree=%s independent_byte_agree=%s section_membership=%s" %
                   (reported_site_count, min8, len(exact_rows), indep_exact,
                    agree, indep_agree, membership)))

    # ---- claim 7: import exact count, precall prefix, normalized forms ----
    imp = one(b_text, "IMPORT_EXACT_MATCH_COUNT")
    pref = one(b_text, "PRECALL_MAX_COMMON_PREFIX_LENGTH")
    forms = one(b_text, "DISTINCT_NORMALIZED_CALL_FORMS")
    ok7 = imp is not None and pref is not None and forms is not None
    checks.append(("7", ok7,
                   "import_exact=%s precall_max_prefix=%s distinct_normalized_forms=%s" %
                   (imp, pref, forms)))

    # ---- claim 8: outside-section top-10 table and verdict consistency ----
    rank_rows = []
    for ln in b_text.splitlines():
        f = ln.split("\t")
        if len(f) >= 6 and f[0].isdigit() and f[1].startswith("0x"):
            rank_rows.append(f)
    outside_distinct = one(b_text, "OUTSIDE_TARGET_DISTINCT")
    affected = one(b_text, "AFFECTED_OUTSIDE_SITE_COUNT")
    no_import = one(b_text, "AFFECTED_OUTSIDE_ALL_NO_IMPORT")
    no_write = one(b_text, "AFFECTED_OUTSIDE_ALL_NO_ABS_WRITE")
    top_write = one(b_text, "TOP10_OUTSIDE_WITH_ABS_WRITE")
    top_import = one(b_text, "TOP10_OUTSIDE_WITH_IMPORT_THUNK")
    verdict_b = one(b_text, "VERDICT")
    all_controls = one(b_text, "ALL_CONTROLS")
    h2_expected = (affected is not None and int(affected) >= 8 and
                   no_import == "PASS" and no_write == "PASS" and
                   top_write == "0" and top_import == "0" and
                   all_controls == "PASS")
    expect_vb = "H2" if h2_expected else "H3"
    ok8 = (1 <= len(rank_rows) <= 10 and outside_distinct == "9" and
           verdict_b == expect_vb)
    checks.append(("8", ok8,
                   "top10_rows=%d outside_distinct=%s affected=%s no_import=%s no_write=%s "
                   "verdict=%s expected=%s" %
                   (len(rank_rows), outside_distinct, affected, no_import,
                    no_write, verdict_b, expect_vb)))

    # ---- claim 9: lead recompute has zero FAIL ----
    _, lead_text = read_text(LEAD)
    lead_lines = lead_text.splitlines()
    checks_line = None
    for ln in lead_lines:
        if ln.startswith("CHECKS "):
            checks_line = ln
    fail_lines = [ln for ln in lead_lines if ln.startswith("FAIL")]
    m = re.match(r"CHECKS\s+(\d+)\s+PASS\s+(\d+)\s+FAIL\s+(\d+)", checks_line or "")
    declared_fail = int(m.group(3)) if m else -1
    ok9 = (m is not None and declared_fail == 0 and len(fail_lines) == 0)
    checks.append(("9", ok9,
                   "checks_line=%s fail_lines=%d fail_line_values=%s" %
                   (checks_line, len(fail_lines), [x.split("\t")[1:3] for x in fail_lines])))

    # ---- emit ----
    os.makedirs(OUTDIR, exist_ok=True)
    lines = []
    for num, ok, detail in checks:
        lines.append("%s\t%s\tclaim%s\t%s" % ("PASS" if ok else "FAIL", num, num, detail))
    npass = sum(1 for _, ok, _ in checks if ok)
    nfail = len(checks) - npass
    verdict = "CONFIRM" if nfail == 0 else "REJECT"
    lines.append("VERDICT\t%s\tPASS=%d FAIL=%d" % (verdict, npass, nfail))
    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    for ln in lines:
        print(ln)
    return 0 if verdict == "CONFIRM" else 2


if __name__ == "__main__":
    sys.exit(main())
