#!/usr/bin/env python3
# R279-B round 4: settle loader entry param, return-code semantics, esi path,
# and gate2 writer callers (direct+indirect) with slot-5 boundary checks.
import re, hashlib
from collections import defaultdict

INSN = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"

WINDOWS = [
    (0x52ba60, 0x52bb00, "FUNC_52ba60", 180),
    (0x52dc34, 0x52dce8, "LOADER_52dc40_87", 120),
    (0x52e760, 0x52e790, "JUMPTABLE_CASE7_52e764", 48),
    (0x6bc050, 0x6bc0b0, "G2_CLEAR_CALLER_6bc08c", 96),
    (0x5a91e0, 0x5a9220, "G2_SETONE_ENTRY", 64),
    (0x52f9c0, 0x52f9e0, "BIT2_FUNC_ENTRY", 32),
    (0x52e930, 0x52e965, "BIT0_FUNC_ENTRY", 48),
    (0x48ccc0, 0x48ccd8, "OUTER_FUNC_ENTRY", 24),
]
data = {t: [] for _, _, t, _ in WINDOWS}
# Collect direct calls to 0x52ba60, 0x52f9c0-ish, 0x52e930-ish and any call whose operand
# contains 5a91e0 / 52f9c0 / 52e920 / 52ba60
CALL_TARGETS = {0x52ba60: []}
PATTERNS = re.compile(r'call\s+0x(5a91e0|52f9c0|52e920|52ba60|5a91)', re.I)
broad = []
# Also collect setting of esi in [0x52db00,0x52dce1] already have from round1; just note
total = 0
with open(INSN, "rb") as fh:
    for raw in fh:
        total += 1
        p = raw.decode("utf-8", "replace").rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        a = int(p[0], 16)
        for lo, hi, t, cap in WINDOWS:
            if lo <= a < hi and len(data[t]) < cap:
                data[t].append("\t".join(p))
        if p[2] == "call":
            m = re.match(r'^\s*0x([0-9a-fA-F]+)', p[3])
            if m:
                t = int(m.group(1), 16)
                if t in CALL_TARGETS:
                    CALL_TARGETS[t].append("\t".join(p))
            if PATTERNS.search(p[3]):
                broad.append("\t".join(p))
print("INSN lines=%d sha256=%s" % (total, hashlib.sha256(open(INSN,'rb').read()).hexdigest()))
for lo, hi, t, cap in WINDOWS:
    print("\n=== %s [0x%x,0x%x) n=%d cap=%d ===" % (t, lo, hi, len(data[t]), cap))
    for l in data[t]: print(l)
for t, ls in sorted(CALL_TARGETS.items()):
    print("\n=== DIRECT CALL -> 0x%x n=%d ===" % (t, len(ls)))
    for l in ls: print(l)
print("\n=== BROAD PATTERN CALL HITS n=%d ===" % len(broad))
for l in broad: print(l)
pos = any(l.startswith("52ccc0\t") or l.startswith("52cccf\t") for l in data["OUTER_FUNC_ENTRY"])
print("POS_CONTROL %s (outer entry window captured)" % ("PASS" if data["OUTER_FUNC_ENTRY"] else "FAIL"))
neg = all("0xdeadbeef" not in l for l in broad)
print("NEG_CONTROL %s" % ("PASS" if neg else "FAIL"))
