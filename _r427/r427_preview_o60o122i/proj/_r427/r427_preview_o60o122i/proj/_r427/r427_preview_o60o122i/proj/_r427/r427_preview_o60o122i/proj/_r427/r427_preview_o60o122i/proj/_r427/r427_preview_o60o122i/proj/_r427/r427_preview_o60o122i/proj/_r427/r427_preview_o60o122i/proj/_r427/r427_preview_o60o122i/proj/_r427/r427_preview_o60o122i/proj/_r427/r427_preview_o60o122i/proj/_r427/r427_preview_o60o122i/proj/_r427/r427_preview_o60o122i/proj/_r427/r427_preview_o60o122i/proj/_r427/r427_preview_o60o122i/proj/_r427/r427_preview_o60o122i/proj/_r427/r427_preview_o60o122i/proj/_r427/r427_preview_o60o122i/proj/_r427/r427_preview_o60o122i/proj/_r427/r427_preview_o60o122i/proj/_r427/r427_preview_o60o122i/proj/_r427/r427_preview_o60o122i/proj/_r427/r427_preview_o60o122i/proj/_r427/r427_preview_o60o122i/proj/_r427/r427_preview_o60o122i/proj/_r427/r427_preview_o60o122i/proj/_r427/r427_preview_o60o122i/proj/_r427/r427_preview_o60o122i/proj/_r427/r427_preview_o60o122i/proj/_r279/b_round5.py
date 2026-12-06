#!/usr/bin/env python3
# R279-B round 5: final cross-checks - gate2 writer totality, bit1 setter callers,
# slot5 function list, and case -1 reachability from 0x52dc40 path.
import re, hashlib
INSN = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"

# Enumerate ALL writers to flag/gate2 by mnemonic operand pattern in one pass,
# plus all direct calls to the bit1-setting function region and gate2 set-one function.
flag_write_re = re.compile(r'^(mov|bts|or|add|inc|xor|and)\b', re.I)
results = {t: [] for t in ["flag_write", "g2_write", "call_to_52dce8", "call_to_5a91e0", "call_to_52f620", "call_to_473c50"]}
total = 0
with open(INSN, "rb") as fh:
    for raw in fh:
        total += 1
        p = raw.decode("utf-8", "replace").rstrip("\n").split("\t")
        if len(p) < 4: continue
        a = int(p[0], 16); m = p[2].lower(); ops = p[3].lower()
        # flag writes: destination operand mentions a8d5f8 in a write mnemonic
        if flag_write_re.match(m) and ops.split(",")[0].strip().endswith("a8d5f8]"):
            results["flag_write"].append("\t".join(p))
        # gate2 writes
        if flag_write_re.match(m) and ops.split(",")[0].strip().endswith("a8ed6b]"):
            results["g2_write"].append("\t".join(p))
        if m == "call":
            mm = re.match(r'^\s*0x([0-9a-fA-F]+)', p[3])
            if mm:
                t = int(mm.group(1),16)
                mapping = {0x52dce8:"call_to_52dce8", 0x5a91e0:"call_to_5a91e0",
                           0x52f620:"call_to_52f620", 0x473c50:"call_to_473c50"}
                if t in mapping:
                    results[mapping[t]].append("\t".join(p))
print("INSN lines=%d sha256=%s" % (total, hashlib.sha256(open(INSN,'rb').read()).hexdigest()))
for k,v in results.items():
    print("\n=== %s n=%d ===" % (k,len(v)))
    for l in v: print(l)
# Controls
pos = any("52dd10" in l for l in results["flag_write"])
print("\nPOS_CONTROL %s (known writer 0x52dd10 detected)" % ("PASS" if pos else "FAIL"))
neg = all("a8d5f9" not in l for l in results["flag_write"])
print("NEG_CONTROL %s (no false a8d5f9 writes)" % ("PASS" if neg else "FAIL"))
