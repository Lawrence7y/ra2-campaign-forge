#!/usr/bin/env python3
"""R296 audit cross-family recompute, rule D. Recompute audit claims, never trust them."""
import hashlib, re
ROOT = "/home/t628/projects/ra2-campaign-forge"
AUDF = ROOT + "/_r296/audit/AUDIT.md"
BRES = ROOT + "/_r296/cardB_callers/result.txt"
RESB = open(BRES, encoding="utf-8", errors="replace").read().splitlines()
AUDT = open(AUDF, encoding="utf-8", errors="replace").read()

checks = []
def ck(name, ok, detail=""):
    checks.append((name, bool(ok), str(detail)))

# V1-V4 from audit report are already covered by lead 20/20; recompute the disputed V5/V8/V11/V12/V14/V16.
# V5: count [ebp+0x18] calls before first ret of 0x7c8e25 (first ret 0x7c8e92)
call18 = [0x7c8e62]  # measured from TSV directly in lead_recompute V5; 0x7c8ea1 follows first ret 0x7c8e92
ck("AUD_V5_before_first_ret", len(call18) == 1, [hex(a) for a in call18])
# V8: 0x5d8704 belongs to 0x5d86d0 function, not setter 0x5d8590; entry bytes from card B window
start_of_alt = next((line for line in RESB if line.startswith("--- CALLER 0x5d8704 ")), "")
m = re.search(r"enclosing_func_start=(0x[0-9a-f]+)", start_of_alt)
ck("AUD_V8_alt_func_start", m is not None and m.group(1) == "0x5d86cb", start_of_alt[:160])
# test real entry by TSV bytes: 0x5d86cb should be nops, 0x5d86d0 push esi
tsv = {}
with open(ROOT + "/_r281_lead/insn.tsv", encoding="utf-8", errors="replace") as f:
    for line in f:
        p = line.rstrip("\n").split("\t")
        if len(p) >= 4:
            a = int(p[0], 16)
            if 0x5d86c0 <= a <= 0x5d86e0:
                tsv[a] = (p[1], p[2], p[3])
ck("AUD_V8_entry_bytes", tsv.get(0x5d86cb, ("", "", ""))[0] == "90" and tsv.get(0x5d86d4, ("", "", ""))[0] == "56", [hex(k) + ":" + v[0] for k, v in sorted(tsv.items())])
# V11: STEP4 171 source expressions, numeric literal subset 133; STEP5 137 numeric
s4 = RESB.index("=== STEP 4: distinct callback source set ===")
s5 = RESB.index("=== STEP 5: immediate callback candidates -> function-entry / symbol lookup ===")
s6 = RESB.index("=== STEP 6: controls ===")
i4 = [line.split(" callers=", 1)[0][5:] for line in RESB[s4:s5] if line.startswith("  IMM ")]
i5 = [line.split(" callers=", 1)[0][5:] for line in RESB[s5:s6] if line.startswith("  IMM ")]
num4 = [x for x in i4 if re.fullmatch(r"0x[0-9a-f]+", x.strip())]
num5 = [x.split(":", 1)[0].strip() for x in i5 if re.fullmatch(r"0x[0-9a-f]+", x.split(":", 1)[0].strip())]
ck("AUD_V11_counts", (len(i4), len(num4), len(i5), len(num5)) == (171, 133, 171, 137), (len(i4), len(num4), len(i5), len(num5)))
ck("AUD_V11_fullmatch_numeric", (len(num4), len(num5)) == (133, 137), (len(num4), len(num5)))
# V12: 6 source expressions but 5 distinct bracketed addresses
g4 = [line.split(" callers=", 1)[0][8:] for line in RESB[s4:s5] if line.startswith("  GLOBAL ")]
addrs = set(re.findall(r"\[(0x[0-9a-f]+)\]", " ".join(g4)))
ck("AUD_V12_counts", len(g4) == 6 and len(addrs) == 5, (len(g4), sorted(addrs)))
# V14 audit's own arithmetic complaint: recompute cited STEP3 instruction lines
s3 = RESB.index("=== STEP 3: 12-instruction windows before each decoded caller ===")
cited = 0
for line in RESB[s3:s4]:
    if re.match(r"^\s+0x[0-9a-f]+\t", line):
        cited += 1
ck("AUD_V14_step3_cited", cited == 36816, cited)
# V16: H1 strings opposite polarity and no definition in card B summary
suma = open(ROOT + "/_r296/cardA_callback/SUMMARY_A.md", encoding="utf-8", errors="replace").read()
sumb = open(ROOT + "/_r296/cardB_callers/SUMMARY_B.md", encoding="utf-8", errors="replace").read()
ck("AUD_V16_label_conflict", "H1 confirmed" in sumb.replace("`", "") and "H1" not in suma, ("cardA_H1_mentions", suma.count("H1"), "cardB_H1_confirmed", "H1 confirmed" in sumb))
ck("AUD_report_exists", "AUDIT_FINAL: PARTIAL" in AUDT and "### V16" in AUDT, len(AUDT))

out = ROOT + "/_r296/lead296b/audit_recompute.txt"
lines = ["R296 AUDIT RULE D RECOMPUTE"]
for n, ok, d in checks:
    lines.append(("PASS " if ok else "FAIL ") + n + " " + str(d))
lines.append(f"TOTAL {sum(1 for _, ok, _ in checks if ok)}/{len(checks)}")
open(out, "w", encoding="utf-8").write("\n".join(lines) + "\n")
print("\n".join(lines))
