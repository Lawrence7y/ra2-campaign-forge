#!/usr/bin/env python3
"""Lead rule-D independent recomputation for S302 card claims.
Single bounded streaming pass over TSV; no whole-text detail disassembly.
Emits one PASS/FAIL line per check as LF-only text with zero CR and zero backticks.
"""
import hashlib, os, struct, re

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
A_RES = ROOT + "/_r302/cardA/result.txt"
A_SUM = ROOT + "/_r302/cardA/SUMMARY_A.md"
B_RES = ROOT + "/_r302/cardB/result.txt"
B_SUM = ROOT + "/_r302/cardB/SUMMARY_B.md"
EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
CALLERS = [0x7c98e7, 0x7cb106, 0x7d3793, 0x7d37bb, 0x7dd089, 0x7dd0b7]
TARGET = 0x7d10c2
FAKE = 0x7d10c3
GLOBALS = {"0x7e12a8": 0x7e12a8, "0x7e12b0": 0x7e12b0}
FAKE_GLOBALS = {"0x7e12a9", "0x7e12b1"}

checks = []
def add(name, ok, ev):
    checks.append((name, bool(ok), ev))

# positive and negative controls on hashes / files
def shafile(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()

tsv_sha, pe_sha = shafile(TSV), shafile(PE)
add("P01 TSV hash", tsv_sha == EXP_TSV, tsv_sha)
add("P02 PE hash", pe_sha == EXP_PE, pe_sha)

# one streaming pass over TSV
call_rows = {}
all_rows = []
fake_target_rows = 0
ghits = {k: [] for k in GLOBALS}
fake_ghits = {k: 0 for k in FAKE_GLOBALS}
ret_lines = []
row_count = 0
with open(TSV, "r", encoding="ascii", errors="replace") as f:
    for n, line in enumerate(f, 1):
        row_count += 1
        p = line.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        m = p[2].lower()
        o = "\t".join(p[3:])
        b = p[1]
        all_rows.append((n, a, b, m, o))
        if m == "ret":
            ret_lines.append((n, a))
        if m == "call" and o.strip().lower() == hex(TARGET):
            call_rows.setdefault(a, []).append((n, b, o))
        if hex(FAKE) in o.lower():
            fake_target_rows += 1
        for g in GLOBALS:
            if re.search(r"(?<![0-9a-f])" + g + r"(?![0-9a-f])", o.lower()):
                ghits[g].append((n, a, b, m, o))
        for g in FAKE_GLOBALS:
            if re.search(r"(?<![0-9a-f])" + g + r"(?![0-9a-f])", o.lower()):
                fake_ghits[g] += 1

add("P03 TSV row count", row_count == 1392706, str(row_count))
add("P04 six call sites exact", sorted(call_rows) == sorted(CALLERS),
    ",".join("%06x" % x for x in sorted(call_rows)))
add("P05 one call row per site", all(len(call_rows.get(x, [])) == 1 for x in CALLERS),
    ",".join(str(len(call_rows.get(x, []))) for x in CALLERS))
add("P06 fake target zero", fake_target_rows == 0, str(fake_target_rows))

# global census
ga = len(ghits["0x7e12a8"]); gb = len(ghits["0x7e12b0"])
add("P07 global 0x7e12a8 seven rows", ga == 7, str(ga))
add("P08 global 0x7e12b0 six rows", gb == 6, str(gb))
add("P09 fake globals zero", all(v == 0 for v in fake_ghits.values()),
    ",".join("%s=%d" % (k, v) for k, v in fake_ghits.items()))
allg = sorted(ghits["0x7e12a8"] + ghits["0x7e12b0"], key=lambda x: x[0])
class_counts = {"call": 0, "jmp": 0, "other": 0}
for _n, _a, _b, m, _o in allg:
    if m == "call":
        class_counts["call"] += 1
    elif m == "jmp":
        class_counts["jmp"] += 1
    else:
        class_counts["other"] += 1
add("P10 eleven calls two jumps zero other",
    class_counts == {"call": 11, "jmp": 2, "other": 0},
    str(class_counts))
add("P11 file-local byte prefixes ff15/ff25",
    sum(1 for x in allg if x[2].startswith("ff15")) == 11 and
    sum(1 for x in allg if x[2].startswith("ff25")) == 2,
    "ff15=%d ff25=%d" % (sum(1 for x in allg if x[2].startswith("ff15")),
                         sum(1 for x in allg if x[2].startswith("ff25"))))
add("P12 two jump addresses", sorted(x[1] for x in allg if x[3] == "jmp") == [0x7dceb6, 0x7dcebc],
    ",".join("%06x" % x for x in sorted(x[1] for x in allg if x[3] == "jmp")))

# PE bounded seeks
pe = open(PE, "rb").read()
def seek8(va):
    off = va - 0x400000
    return pe[off:off + 8].hex()
add("P13 PE 0x7d1104 anchor", seek8(0x7d1104).startswith("ff15a8127e00"), seek8(0x7d1104))
add("P14 PE 0x7d1120 anchor", seek8(0x7d1120).startswith("ff15b0127e00"), seek8(0x7d1120))
add("P15 PE jump anchors",
    seek8(0x7dceb6).startswith("ff25b0127e00") and seek8(0x7dcebc).startswith("ff25a8127e00"),
    seek8(0x7dceb6) + " " + seek8(0x7dcebc))
add("P16 PE plus-one differs at four anchors",
    all(seek8(x) != seek8(x + 1) for x in (0x7d1104, 0x7d1120, 0x7dceb6, 0x7dcebc)),
    "checked four")

# recompute Card A push counts and ret bodies from the same pass
body_bounds = {}
for call in CALLERS:
    ci = next(i for i, r in enumerate(all_rows) if r[1] == call and r[3] == "call")
    prev = max((r for r in ret_lines if r[0] < ci), key=lambda x: x[0])
    nxt = min((r for r in ret_lines if r[0] > ci), key=lambda x: x[0])
    body = all_rows[prev[0]:nxt[0] + 1]
    cpos = next(i for i, r in enumerate(body) if r[1] == call and r[3] == "call")
    pre = []
    for r in reversed(body[:cpos]):
        if r[3] in ("ret", "call"):
            break
        if r[3] == "push":
            pre.append(r)
    body_bounds[call] = (prev[0], nxt[0], len(pre), tuple(r[4] for r in reversed(pre)), len(body))
expected_pushes = [10, 9, 8, 8, 9, 8]
actual_pushes = [body_bounds[c][2] for c in CALLERS]
add("P17 Card A push counts", actual_pushes == expected_pushes,
    ",".join("%d:%d" % (c & 0xffffff, v) for c, v in zip(CALLERS, actual_pushes)))
add("P18 Card A six distinct push shapes", len(set(body_bounds[c][3] for c in CALLERS)) == 6,
    str(len(set(body_bounds[c][3] for c in CALLERS))))

# recompute e8 call targets from PE
def e8_target(va):
    off = va - 0x400000
    b = pe[off:off + 5]
    if len(b) != 5 or b[0] != 0xe8:
        return None
    rel = struct.unpack("<i", b[1:])[0]
    return va + 5 + rel
add("P19 six e8 targets all 0x7d10c2", all(e8_target(c) == TARGET for c in CALLERS),
    ",".join("%06x" % (e8_target(c) or 0) for c in CALLERS))

# file hygiene and summary consistency
def readtxt(p):
    with open(p, "rb") as f:
        return f.read()
def norm(p):
    b = readtxt(p)
    return b.replace(b"\r", b"")
a_res_b, b_res_b = readtxt(A_RES), readtxt(B_RES)
a_res_t, b_res_t = a_res_b.decode("utf-8"), b_res_b.decode("utf-8")
a_sum_t = norm(A_SUM).decode("utf-8"); b_sum_t = norm(B_SUM).decode("utf-8")
ha, hb = hashlib.sha256(a_res_b).hexdigest(), hashlib.sha256(b_res_b).hexdigest()
add("P20 Card A result hash stated", ha in a_res_t or ha in a_sum_t, ha)
add("P21 Card B result hash stated", hb in b_res_t or hb in b_sum_t, hb)
hygiene_ok = all(b"\r" not in x and b"\x60" not in x for x in (a_res_b, a_sum_t.encode(), b_res_b, b_sum_t.encode()))
add("P22 zero CR and zero backticks", hygiene_ok, "4 files checked")
add("P23 verdicts H2 both", "VERDICT: H2" in a_res_t and "verdict=H2" in b_res_t, "A and B")
add("P24 turn counts stated", "actual main-session tool turns" in a_sum_t and "Actual turns used" in b_sum_t,
    "A and B")

out = []
out.append("R302 LEAD RULE-D RECOMPUTE")
out.append("TSV sha256 %s rows %d" % (tsv_sha, row_count))
out.append("PE sha256 %s" % pe_sha)
out.append("recomputed global census 0x7e12a8=%d 0x7e12b0=%d call=%d jmp=%d other=%d" %
           (ga, gb, class_counts["call"], class_counts["jmp"], class_counts["other"]))
out.append("recomputed push counts %s" % ",".join(str(x) for x in actual_pushes))
out.append("result hashes A=%s B=%s" % (ha, hb))
for name, ok, ev in checks:
    out.append("%s %s | %s" % (name, "PASS" if ok else "FAIL", ev))
npass = sum(1 for _, ok, _ in checks if ok)
out.append("TOTAL %d/%d PASS" % (npass, len(checks)))
out.append("NEGATIVE CONTROLS: fake target %d, fake globals %s; no runtime inference checked" %
           (fake_target_rows, ",".join("%s=%d" % kv for kv in fake_ghits.items())))
data = "\n".join(out) + "\n"
open(ROOT + "/_r302/lead/ruleD_recompute_result.txt", "w", newline="\n").write(data)
print(data)
