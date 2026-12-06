#!/usr/bin/env python3
# R358 lead independent recompute of tasks 2172 and 2173. One TSV pass, one PE parse.
import hashlib, re, struct, sys
from collections import Counter, defaultdict
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PEF = ROOT + "/ra2bench/gamemd.exe"
PRIOR_A = ROOT + "/_r357/cardA/result.txt"
PRIOR_B = ROOT + "/_r357/cardB/result.txt"
RA = ROOT + "/_r358/cardA/result.txt"
RB = ROOT + "/_r358/cardB/result.txt"
SA = ROOT + "/_r358/cardA/SUMMARY_A.md"
SB = ROOT + "/_r358/cardB/SUMMARY_B.md"
OUT = ROOT + "/_r358/lead/lead_recompute.txt"
ETSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EPE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EPA = "6be360ee6ef187c5da25d3f5bc898fb78364d78649dd1047f2e05ce74dda548e"
EPB = "2b8524b3b34fcdd4156db93e630eff16d763e031aaf1a6275aef115216d79c93"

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
for p in (RA, RB, SA, SB, ROOT + "/_r358/cardA/evidence.py", ROOT + "/_r358/cardB/evidence.py"):
    b = open(p, "rb").read()
    chk("clean_" + p.rsplit("/", 1)[-1], b"\r" not in b and b"`" not in b)

ta, tb, sa, sb = open(RA).read(), open(RB).read(), open(SA).read(), open(SB).read()
chk("A_verdict_H2", "VERDICT\tH2" in ta and "VERDICT: H2" in sa)
chk("B_verdict_H2", "VERDICT H2" in tb and "VERDICT H2" in sb)
chk("B_exact_threshold_disclosed", "TARGET_SITE_COUNT_MIN8\tFAIL" in tb and "EXACT_TARGET_ROW_COUNT 1" in sb)

# --- 18 bases from prior A, independently parsed ---
bases = []
for ln in open(PRIOR_A):
    p = ln.rstrip("\n").split("\t")
    if len(p) > 1 and p[0] == "global" and re.fullmatch(r"0x[0-9a-f]{6,}", p[1]):
        v = int(p[1], 16)
        if v not in bases: bases.append(v)
bases = sorted(set(bases))
chk("A_base_count_18", len(bases) == 18, len(bases))

# --- PE parse once, including imports ---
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
chk("import_exact_target_zero", 0xf07d1e7e not in import_va)

def in_sec(va, name=None):
    for lo, hi, nm, _, _ in secs:
        if lo <= va < hi and (name is None or nm == name): return True
    return False
def pe_at(va, n):
    for lo, hi, nm, pr, sz in secs:
        if lo <= va < hi:
            off = pr + (va - lo)
            if off + n <= len(raw): return raw[off:off+n], nm
            return None, nm + ":uninit"
    return None, None
chk("A_all_bases_in_data", all(in_sec(v, ".data") for v in bases))

# --- one TSV pass ---
ret_addrs = []
rows_at = {}
abs_writes = defaultdict(list)
outside_sites = []
exact_sites = []
fake_target_calls = 0
fake_base_operand_rows = 0
fake_writer_rows = 0
call_to_7ca090 = 0
lines_count = 0
parse_fail = 0
le_re = re.compile(r"dword ptr \[0x([0-9a-f]+)\]")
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
    if a in (0x7ca1d8, 0x409ff2, 0x52eb58, 0x52ebc1, 0x5a0074, 0x6dfe39, 0x70e915, 0x783b68, 0x7dcbc8):
        rows_at[a] = (p[1], mn, ops, b)
    if mn == "mov" and len(b) >= 6 and b[0] == 0xc7 and b[1] == 0x05:
        # Strict absolute immediate write: c7 05 imm32 imm32.
        v = struct.unpack("<I", b[2:6])[0]
        if v in bases: abs_writes[v].append(a)
    m = le_re.search(ops)
    if m and int(m.group(1), 16) == 0xb73709 and struct.pack("<I", 0xb73709) in b:
        fake_base_operand_rows += 1
    if mn == "fake_mov_abs": fake_writer_rows += 1
    if mn == "call" and len(b) == 5 and b[0] == 0xe8:
        t = (a + 5 + struct.unpack("<i", b[1:5])[0]) & 0xffffffff
        if t == 0xf07d1e7e: exact_sites.append((a, p[1]))
        if t == 0xf07d1e7f: fake_target_calls += 1
        if t == 0x7ca090: call_to_7ca090 += 1
        if not any(lo <= t < hi for lo, hi, _, _, _ in secs):
            outside_sites.append((a, p[1], t, b[4]))
chk("tsv_lines_1392706", lines_count == 1392706, lines_count)
chk("parse_failures_zero", parse_fail == 0, parse_fail)
chk("call_xref_7ca090_188", call_to_7ca090 == 188, call_to_7ca090)

# --- Card A cluster/window recompute ---
clusters = []
cur = [bases[0]]
for v in bases[1:]:
    if v - cur[-1] <= 0x40: cur.append(v)
    else: clusters.append(cur); cur = [v]
clusters.append(cur)
cluster_sizes = [len(c) for c in clusters]
top3 = sum(sorted(cluster_sizes, reverse=True)[:3])
ret_sorted = sorted(ret_addrs)
import bisect
max_per_window = 0
for c in clusters:
    win_map = defaultdict(set)
    for v in c:
        for a in abs_writes.get(v, []):
            j = bisect.bisect_left(ret_sorted, a)
            lo = ret_sorted[j-1] + 1 if j > 0 else 0  # ret is one byte at these sites
            hi = ret_sorted[j] if j < len(ret_sorted) else a
            win_map[(lo, hi)].add(v)
    if win_map: max_per_window = max(max_per_window, max(len(s) for s in win_map.values()))
chk("A_cluster_count_9", len(clusters) == 9, len(clusters))
chk("A_cluster_sizes_all_2", cluster_sizes == [2]*9, cluster_sizes)
chk("A_top3_cluster_bases_6", top3 == 6, top3)
chk("A_max_written_in_window_1", max_per_window == 1, max_per_window)
chk("A_verdict_consistent_H2", not (top3 >= 12 and max_per_window >= 3))
chk("A_fake_base_zero", fake_base_operand_rows == 0, fake_base_operand_rows)
chk("A_fake_writer_zero", fake_writer_rows == 0, fake_writer_rows)
chk("A_abs_writes_present", sum(len(v) for v in abs_writes.values()) >= 12, sum(len(v) for v in abs_writes.values()))

# --- Card B target/site recompute ---
expect_sites = {
 0x7ca1d8: "e8a17c00f0", 0x409ff2: "e8870085c0", 0x52eb58: "e8dc520046",
 0x52ebc1: "e852008ee2", 0x5a0074: "e8ee5900d4", 0x6dfe39: "e86d0004e9",
 0x70e915: "e8700063e8", 0x783b68: "e83a7800fa", 0x7dcbc8: "e8c87d00d8"}
pe_agree = 0; targets_out = 0; highbyte_alias = 0
for a, hb, t, d4 in outside_sites:
    if a not in expect_sites: continue
    pb, nm = pe_at(a, 5)
    if pb is not None and pb.hex() == hb and hb == expect_sites[a]: pe_agree += 1
    if not in_sec(t): targets_out += 1
    if ((t >> 24) & 0xff) == d4: highbyte_alias += 1
chk("B_exact_site_count_1", len(exact_sites) == 1 and exact_sites[0][0] == 0x7ca1d8, exact_sites)
chk("B_exact_site_bytes", exact_sites and exact_sites[0][1] == "e8a17c00f0", exact_sites[:1])
pb, nm = pe_at(0x7ca1d8, 5)
chk("B_exact_site_pe_bytes", pb is not None and pb.hex() == "e8a17c00f0", pb.hex() if pb else None)
chk("B_exact_target_outside", not in_sec(0xf07d1e7e))
chk("B_outside_site_count_9", len(outside_sites) == 9, len(outside_sites))
chk("B_outside_targets_all_out", targets_out == 9, targets_out)
chk("B_outside_pe_tsv_bytes_9", pe_agree == 9, pe_agree)
chk("B_outside_highbyte_alias_9", highbyte_alias == 9, highbyte_alias)
chk("B_fake_target_zero", fake_target_calls == 0, fake_target_calls)
chk("B_verdict_consistent_H2", len(outside_sites) >= 8 and targets_out == 9 and 0xf07d1e7e not in import_va and pe_agree == 9)
chk("B_no_in_image_callee_claimed", "no in-image callee body is resolvable" in sb)
chk("B_scope_limit_disclosed", "9 distinct call sites" in sb and "EXACT_TARGET_ROW_COUNT 1" in sb)

npass = sum(1 for l in lines if l.startswith("PASS"))
nfail = len(lines) - npass
lines.append("CHECKS %d PASS %d FAIL %d" % (len(lines), npass, nfail))
open(OUT, "w", encoding="utf-8", newline="\n").write("\n".join(lines) + "\n")
print("\n".join(lines[-12:]))
sys.exit(0 if nfail == 0 else 2)
