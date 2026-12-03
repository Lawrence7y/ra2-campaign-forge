#!/usr/bin/env python3
"""R296 audit D2/D7 followup recompute: 0x7c8e25 fifth arg and cited-line census."""
import re, hashlib
ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
rows = {}
with open(TSV, encoding="utf-8", errors="replace") as f:
    for line in f:
        p = line.rstrip("\n").split("\t")
        if len(p) >= 4:
            rows[int(p[0], 16)] = (p[1], p[2], p[3])
checks = []
def ck(n, ok, d=""):
    checks.append((n, bool(ok), str(d)))
# D2: direct callers of 0x7c8e25 and their 12 preceding instructions
callers = []
for a, (b, m, o) in rows.items():
    if m == "call" and o == "0x7c8e25":
        callers.append(a)
ck("D2_caller_set", sorted(callers) == [0x4015d2, 0x734e93], [hex(x) for x in sorted(callers)])
push20 = []
for c in callers:
    win = [(a, b, m, o) for a, (b, m, o) in rows.items() if c - 0x80 <= a <= c]
    hits = [(a, b, o) for a, b, m, o in win if m == "push" and o == "0x7c8d20"]
    push20.append((c, [(hex(a), b) for a, b, o in hits]))
ck("D2_both_push_7c8d20", len(push20) == 2 and all(v for _, v in push20), push20)
# 0x7c8d20 entry bytes
ent = [ (hex(a), rows[a][0], rows[a][1], rows[a][2]) for a in range(0x7c8d20, 0x7c8d30) if a in rows ]
ck("D2_7c8d20_entry", ent[:2] == [('0x7c8d20', '55', 'push', 'ebp'), ('0x7c8d21', '8bec', 'mov', 'ebp, esp')], ent[:6])
# D7 audit cited-line census: STEP3 has 16 lines per caller (12+source+blank etc)
resb = open(ROOT + "/_r296/cardB_callers/result.txt", encoding="utf-8", errors="replace").read().splitlines()
s3 = resb.index("=== STEP 3: 12-instruction windows before each decoded caller ===")
s4 = resb.index("=== STEP 4: distinct callback source set ===")
headers = [x for x in resb[s3:s4] if x.startswith("--- CALLER ")]
insn_lines = [x for x in resb[s3:s4] if re.match(r"^\s+0x[0-9a-f]+\t", x)]
ck("D7_header_count", len(headers) == 2832, len(headers))
ck("D7_insn_line_count", len(insn_lines) == 36816, (len(insn_lines), len(insn_lines)//2832))
# audit's 33839 likely excludes source-insn duplicate lines; recompute non-CALLBACK_SOURCE subset
plain_lines = [x for x in insn_lines if x.startswith("    ")]
ck("D7_plain_window_lines", len(plain_lines) == 33984, len(plain_lines))
out = ROOT + "/_r296/lead296b/followup_recompute.txt"
lines = ["R296 AUDIT D2/D7 FOLLOWUP"]
for n, ok, d in checks:
    lines.append(("PASS " if ok else "FAIL ") + n + " " + str(d))
lines.append(f"TOTAL {sum(1 for _, ok, _ in checks if ok)}/{len(checks)}")
open(out, "w", encoding="utf-8").write("\n".join(lines) + "\n")
print("\n".join(lines))
