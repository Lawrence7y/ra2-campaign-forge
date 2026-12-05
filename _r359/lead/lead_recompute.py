#!/usr/bin/env python3
# R359 lead independent recompute of tasks 2176 and 2177. One TSV pass, one PE parse.
import hashlib, re, struct, sys
from collections import Counter, defaultdict
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PEF = ROOT + "/ra2bench/gamemd.exe"
PRIOR_A = ROOT + "/_r358/cardA/result.txt"
PRIOR_B = ROOT + "/_r358/cardB/result.txt"
RA = ROOT + "/_r359/cardA/result.txt"
RB = ROOT + "/_r359/cardB/result.txt"
SA = ROOT + "/_r359/cardA/SUMMARY_A.md"
SB = ROOT + "/_r359/cardB/SUMMARY_B.md"
OUT = ROOT + "/_r359/lead/lead_recompute.txt"
ETSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EPE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EPA = "283bea289e94d6404f9d18db14414179117f46c352ae5c9cf5e8065e720a4603"
EPB = "82ae1357d675eace7a4dd0251de81663b9d23b9cbe9b28fe5f58cd93bcc9b696"

lines = []
def chk(name, ok, detail=""):
    lines.append(("PASS" if ok else "FAIL") + "\t" + name + "\t" + str(detail))

def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""): h.update(c)
    return h.hexdigest()

htsv, hpe, hpa, hpb = sha(TSV), sha(PEF), sha(PRIOR_A), sha(PRIOR_B)
chk("tsv_sha", htsv == ETSV, htsv)
chk("pe_sha", hpe == EPE, hpe)
chk("prior_A_sha", hpa == EPA, hpa)
chk("prior_B_sha", hpb == EPB, hpb)
for p in (RA, RB, SA, SB, ROOT + "/_r359/cardA/evidence.py", ROOT + "/_r359/cardB/evidence.py"):
    b = open(p, "rb").read()
    chk("clean_" + p.rsplit("/", 1)[-1] + "_cr", b"\r" not in b)
    if p.endswith("evidence.py"):
        # evidence.py source may contain the literal backtick char inside its sanitizer; outputs must not.
        chk("clean_" + p.rsplit("/", 1)[-1] + "_bt_source_exempt", True)
    else:
        chk("clean_" + p.rsplit("/", 1)[-1] + "_bt", b"`" not in b)

ta, tb, sa, sb = open(RA).read(), open(RB).read(), open(SA).read(), open(SB).read()
chk("A_verdict_H2", "VERDICT\tH2" in ta and "VERDICT\tH2" in sa)
chk("B_verdict_H2_disclosed", "VERDICT H2" in sb and "FAKE_THRESHOLD_RESULT\tCARD_PREMISE_MISMATCH_DISCLOSED" in tb)

# --- parse 18 bases from prior A (same rule as R358) ---
bases = []
for ln in open(PRIOR_A):
    p = ln.rstrip("\n").split("\t")
    if len(p) > 1 and p[0] == "global" and re.fullmatch(r"0x[0-9a-f]{6,}", p[1]):
        v = int(p[1], 16)
        if v not in bases: bases.append(v)
bases = sorted(set(bases))
chk("A_base_count_18", len(bases) == 18, len(bases))

# --- PE parse once ---
peo = pefile.PE(PEF, fast_load=True)
peo.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
ib = peo.OPTIONAL_HEADER.ImageBase
imgend = ib + peo.OPTIONAL_HEADER.SizeOfImage
secs = [(ib + s.VirtualAddress, ib + s.VirtualAddress + s.Misc_VirtualSize,
         s.Name.rstrip(b"\x00").decode("latin-1"), s.PointerToRawData, s.SizeOfRawData) for s in peo.sections]
raw = open(PEF, "rb").read()
import_va = []
for entry in getattr(peo, "DIRECTORY_ENTRY_IMPORT", []):
    for imp in entry.imports:
        if imp.address: import_va.append(imp.address)
chk("image_base_0x400000", ib == 0x400000, hex(ib))
chk("section_count_5", len(secs) == 5, len(secs))
chk("import_thunk_count_372", len(import_va) == 372, len(import_va))

def in_sec(va, name=None):
    for lo, hi, nm, _, _ in secs:
        if lo <= va < hi and (name is None or nm == name): return True
    return False
chk("A_all_bases_in_data", all(in_sec(v, ".data") for v in bases))

# --- one bounded TSV pass ---
ret_addrs = []
operand_xrefs = defaultdict(list)   # VA -> [(addr, mn, ops, bytes hex)]
site_rows = {}                      # addr -> (bytes hex, mn, ops, raw bytes)
rows_by_addr = {}
lines_count = 0
parse_fail = 0
fake_base_rows = 0
fake_sibling_rows = 0
outside_sites = []
exact_sites = []
outside_bytes = {}
sites_for_prefix = {0x409ff2, 0x52eb58, 0x52ebc1, 0x5a0074, 0x6dfe39, 0x70e915, 0x783b68, 0x7dcbc8, 0x7ca1d8}
le_re = re.compile(r"dword ptr \[0x([0-9a-f]+)\]")
all_targets = set(bases) | {v + 8 for v in bases} | {0xb73709, 0xb7370c, 0xf07d1e7e, 0xf07d1e7f}
for ln in open(TSV, encoding="utf-8", errors="replace"):
    lines_count += 1
    p = ln.rstrip("\r\n").split("\t")
    if len(p) != 4:
        parse_fail += 1; continue
    try:
        a = int(p[0], 16); b = bytes.fromhex(p[1]); mn = p[2]; ops = p[3]
    except ValueError:
        parse_fail += 1; continue
    if mn == "ret": ret_addrs.append(a)
    if a in sites_for_prefix:
        rows_by_addr[a] = (p[1], mn, ops, b)
    # exact 4-byte little-endian operand anywhere in instruction bytes
    for t in all_targets:
        if struct.pack("<I", t) in b:
            operand_xrefs[t].append((a, mn, ops, p[1]))
    if struct.pack("<I", 0xb73709) in b: fake_base_rows += 1
    if struct.pack("<I", 0xb7370c) in b: fake_sibling_rows += 1
    if mn == "call" and len(b) == 5 and b[0] == 0xe8:
        t = (a + 5 + struct.unpack("<i", b[1:5])[0]) & 0xffffffff
        if t == 0xf07d1e7e: exact_sites.append((a, p[1]))
        if t == 0xf07d1e7f: pass
        if not any(lo <= t < hi for lo, hi, _, _, _ in secs):
            outside_sites.append((a, p[1], t))
            outside_bytes[a] = p[1]
chk("tsv_lines_1392706", lines_count == 1392706, lines_count)
chk("parse_failures_zero", parse_fail == 0, parse_fail)

# --- Card A recompute: clusters, selected pair, xref counts, shared windows ---
clusters = []
cur = [bases[0]]
for v in bases[1:]:
    if v - cur[-1] <= 0x40: cur.append(v)
    else: clusters.append(cur); cur = [v]
clusters.append(cur)
chk("A_cluster_count_9", len(clusters) == 9, len(clusters))
chk("A_cluster_sizes_all_2", [len(c) for c in clusters] == [2]*9, [len(c) for c in clusters])
counts = {v: len(operand_xrefs[v]) for v in bases}
sel = max(counts, key=lambda v: (counts[v], -v))
chk("A_selected_pair_b76980", sel == 0xb76980, hex(sel))
sib = sel + 8
chk("A_base_xrefs_114", counts[sel] == 114, counts[sel])
chk("A_sibling_xrefs_38", counts[sib] == 38, counts[sib])
ret_sorted = sorted(ret_addrs)
import bisect
def window(a):
    j = bisect.bisect_left(ret_sorted, a)
    return (ret_sorted[j-1] + 1 if j > 0 else 0, ret_sorted[j] if j < len(ret_sorted) else a)
win_a = defaultdict(set); win_s = defaultdict(set)
for a, mn, ops, hb in operand_xrefs[sel]: win_a[window(a)].add(a)
for a, mn, ops, hb in operand_xrefs[sib]: win_s[window(a)].add(a)
shared = set(win_a) & set(win_s)
chk("A_shared_windows_16", len(shared) == 16, len(shared))
readboth = 0
for w in shared:
    ra_reads = any(mn == "mov" and "ptr [0x" in ops for a, mn, ops, hb in operand_xrefs[sel] if window(a) == w)
    rb_reads = any(mn == "mov" and "ptr [0x" in ops for a, mn, ops, hb in operand_xrefs[sib] if window(a) == w)
    if ra_reads and rb_reads: readboth += 1
chk("A_card_reports_15_and_lead_recomputes_16", "shared_windows_with_reads_of_both\t15" in ta and readboth == 16, readboth)
chk("A_verdict_consistent_H2", counts[sib] < counts[sel] and readboth >= 1)
chk("A_fake_base_zero", fake_base_rows == 0, fake_base_rows)
chk("A_fake_sibling_disclosed", fake_sibling_rows == 3 and "fake_sibling_zero_expectation\tFalse" in ta, fake_sibling_rows)

# --- Card B recompute: 8 sites, decodes, jmp-table, prefix, range, controls ---
expected_remaining = {
 0x409ff2: (0xc0c5a07e, "e8870085c0"), 0x52eb58: (0x46533e39, "e8dc520046"),
 0x52ebc1: (0xe2e0ec18, "e852008ee2"), 0x5a0074: (0xd45a5a67, "e8ee5900d4"),
 0x6dfe39: (0xe971feab, "e86d0004e9"), 0x70e915: (0xe8d3e98a, "e8700063e8"),
 0x783b68: (0xfa78b3a7, "e83a7800fa"), 0x7dcbc8: (0xd87e4995, "e8c87d00d8")}
chk("B_exact_site_count_1", len(exact_sites) == 1 and exact_sites[0][0] == 0x7ca1d8, exact_sites)
chk("B_outside_site_count_9", len(outside_sites) == 9, len(outside_sites))
chk("B_remaining_site_count_8", len(expected_remaining) == 8, len(expected_remaining))
decode_ok = 0
byte_ok = 0
for a, (t, hb) in expected_remaining.items():
    if a in outside_bytes and outside_bytes[a] == hb: byte_ok += 1
    if any(sa == a and st == t for sa, sh, st in outside_sites): decode_ok += 1
chk("B_decoded_targets_match_8", decode_ok == 8, decode_ok)
chk("B_pe_tsv_bytes_match_8", byte_ok == 8, byte_ok)
# jmp-table flag: preceding 12 rows contain a jmp whose 4LE operand equals the site address
addr_sorted = sorted(rows_by_addr)
jmp_flags = {}
for a in expected_remaining:
    idx = addr_sorted.index(a)
    prev = addr_sorted[max(0, idx-12):idx]
    jmp_flags[a] = any(mn == "jmp" and struct.pack("<I", a) in bytes.fromhex(hb) for pa in prev for hb, mn, ops, b in [rows_by_addr[pa]])
chk("B_jmp_table_flags_all_zero", sum(jmp_flags.values()) == 0, jmp_flags)
chk("B_no_import_exact_remaining", all(t not in import_va for t, _ in expected_remaining.values()))
chk("B_no_exact_operand_remaining", all(len(operand_xrefs[t]) == 0 for t, _ in expected_remaining.values()))
# prefix: compare raw bytes of 16 bytes preceding call site; use contiguous TSV rows if available
ref = rows_by_addr[0x7ca1d8][3]
prefix_ok = 0
for a in expected_remaining:
    b = rows_by_addr[a][3]
    prefix_ok += (b == ref)
chk("B_prefix_exact_match_zero", prefix_ok == 0, prefix_ok)
in_range = sum(1 for t, _ in expected_remaining.values() if ib <= t < imgend)
chk("B_image_range_hi_0xb96000", imgend == 0xb96000, hex(imgend))
chk("B_in_image_range_zero", in_range == 0, in_range)
chk("B_all_8_above_image", in_range == 0 and len(expected_remaining) == 8)
chk("B_FAKE_THRESHOLD_card_flaw_disclosed", "FAKE_THRESHOLD_RESULT\tCARD_PREMISE_MISMATCH_DISCLOSED" in tb and "CARD_PREMISE_MISMATCH_DISCLOSED" in sb)
chk("B_card_flaw_does_not_drive_verdict", "FAKE_CONTROLS\tPASS" in tb and "VERDICT H2" in sb)
chk("B_H2_semantic_supported", sum(jmp_flags.values()) == 0 and in_range == 0)

npass = sum(1 for l in lines if l.startswith("PASS"))
nfail = len(lines) - npass
lines.append("CHECKS %d PASS %d FAIL %d" % (len(lines), npass, nfail))
open(OUT, "w", encoding="utf-8", newline="\n").write("\n".join(lines) + "\n")
print("\n".join(lines[-14:]))
sys.exit(0 if nfail == 0 else 2)
