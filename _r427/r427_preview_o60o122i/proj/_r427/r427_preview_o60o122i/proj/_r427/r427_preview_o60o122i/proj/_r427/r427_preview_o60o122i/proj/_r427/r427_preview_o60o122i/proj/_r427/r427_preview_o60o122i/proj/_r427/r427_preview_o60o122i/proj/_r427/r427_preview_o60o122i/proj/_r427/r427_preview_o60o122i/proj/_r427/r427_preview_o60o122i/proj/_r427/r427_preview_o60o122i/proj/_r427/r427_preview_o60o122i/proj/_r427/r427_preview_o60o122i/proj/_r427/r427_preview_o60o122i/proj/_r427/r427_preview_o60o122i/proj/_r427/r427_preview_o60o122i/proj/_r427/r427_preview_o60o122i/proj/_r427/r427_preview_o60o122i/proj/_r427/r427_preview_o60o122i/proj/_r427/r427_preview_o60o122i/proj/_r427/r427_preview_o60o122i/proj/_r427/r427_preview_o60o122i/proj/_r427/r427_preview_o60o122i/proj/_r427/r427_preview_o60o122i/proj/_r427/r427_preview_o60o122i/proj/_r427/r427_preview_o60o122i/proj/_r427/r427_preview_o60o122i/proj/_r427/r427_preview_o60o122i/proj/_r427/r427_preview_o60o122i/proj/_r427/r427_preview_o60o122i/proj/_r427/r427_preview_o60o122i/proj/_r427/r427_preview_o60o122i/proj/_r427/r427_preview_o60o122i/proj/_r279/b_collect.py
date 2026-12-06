#!/usr/bin/env python3
# R279-B: one-pass evidence collection for 0xa8d5f8 flag semantics and replay gate.
# Streams insn.tsv once; stores only a small relevant subset in memory.
import re, sys, hashlib

INSN = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
FLAG = 0xa8d5f8
G2 = 0xa8ed6b
TARGETS = [0x52d9a0, 0x52db26, 0x52db33, 0x52dcf7, 0x52dd08, 0x52dd10, 0x473c50]
FUNC_LO, FUNC_HI = 0x52dc00, 0x52de00
LOAD_LO, LOAD_HI = 0x52d900, 0x52dc00

addr_re = re.compile(r'^(?:0x)?([0-9a-fA-F]+)$')


def norm_addresses(values):
    out = set()
    for v in values:
        m = addr_re.match(str(v).strip())
        if m:
            out.add(int(m.group(1), 16))
    return out


def parse_addr(s):
    return int(s, 16)


refs = []           # all instructions whose operands mention the flag address
g2refs = []         # all instructions mentioning 0xa8ed6b
targets = []        # exact-address instructions, plus neighbor windows later
func_window = []    # instructions in function boundary window
load_window = []    # instructions in loader function window
total = 0
sha = hashlib.sha256()

with open(INSN, "rb") as fh:
    for raw in fh:
        total += 1
        sha.update(raw)
        line = raw.decode("utf-8", "replace").rstrip("\n")
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        a = int(parts[0], 16)
        if a in TARGETS:
            targets.append(parts)
        if FUNC_LO <= a < FUNC_HI:
            func_window.append(parts)
        if LOAD_LO <= a < LOAD_HI:
            load_window.append(parts)
        ops = parts[3]
        if "a8d5f8" in ops.lower():
            refs.append(parts)
        if "a8ed6b" in ops.lower():
            g2refs.append(parts)

print("=== INSN FILE ===")
print("path=%s" % INSN)
print("lines=%d sha256=%s" % (total, sha.hexdigest()))
print("targets_expected=%s" % ",".join(hex(x) for x in sorted(TARGETS)))

print("\n=== FLAG REFS ALL (%d) ===" % len(refs))
for p in refs:
    print("\t".join(p))

# Positive control: all six known writer addresses must be detected.
known_writers = norm_addresses(["0x52dd10", "0x48cf9a", "0x52dc3b", "0x52dd2a", "0x52e96a", "0x52f9f2"])
refs_addrs = norm_addresses(p[0] for p in refs)
missing_writers = sorted(known_writers - refs_addrs)
print("\n=== CONTROL WRITERS ===")
print("known_writers=%d detected=%d missing=%s" % (len(known_writers), len(known_writers & refs_addrs), ",".join(hex(x) for x in missing_writers)))
print("POS_CONTROL %s" % ("PASS" if not missing_writers else "FAIL"))

# Negative control: impossible address must have zero hits.
neg = norm_addresses(["0xdeadbeef", "0xa8d5f7"])
neg_hits = [p for p in refs if parse_addr(p[0]) in neg]
print("NEG_CONTROL %s (hits=%d)" % ("PASS" if not neg_hits else "FAIL", len(neg_hits)))

print("\n=== G2 REFS 0xa8ed6b (%d) ===" % len(g2refs))
for p in g2refs:
    print("\t".join(p))

print("\n=== TARGET INSTRUCTIONS ===")
for p in targets:
    print("\t".join(p))

print("\n=== FUNC WINDOW 0x52dc00-0x52de00 (first 220 insns) ===")
for p in func_window[:220]:
    print("\t".join(p))

print("\n=== LOAD WINDOW 0x52d900-0x52dc00 (first 420 insns) ===")
for p in load_window[:420]:
    print("\t".join(p))

print("\n=== SUMMARY ===")
print("flag_refs=%d g2_refs=%d func_window=%d load_window=%d target_lines=%d" %
      (len(refs), len(g2refs), len(func_window), len(load_window), len(targets)))
