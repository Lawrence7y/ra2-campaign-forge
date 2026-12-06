#!/usr/bin/env python3
# R279-B round 2: function boundaries, callers, gate2 writers, slot5, jump table,
# and replay read-block tail. Streams insn.tsv once; bounded memory.
import re, hashlib

INSN = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"

# Windows to capture (lo, hi, tag, cap)
WINDOWS = [
    (0x473c50, 0x473ca0, "SLOT5_PROLOG", 80),
    (0x473d10, 0x473d60, "SLOT6_PROLOG", 80),
    (0x52f5e0, 0x52f680, "G2_WRITER_52f63e", 180),
    (0x5a9200, 0x5a95d0, "G2_WRITERS_5a92", 600),
    (0x52dcb6, 0x52dd40, "BRANCH_AND_TABLE_AREA", 140),
    (0x52eb50, 0x52eb80, "JUMP_TABLE_52eb58", 48),
    (0x52dbfd, 0x52dc10, "REPLAY_READ_TAIL", 32),
    (0x52e420, 0x52e480, "SET_BIT1_EXIT_TARGET", 96),
    (0x48cf70, 0x48cfa8, "BIT1_CLEAR_48cf9a", 64),
    (0x52e940, 0x52e980, "BIT0_CLEAR_52e96a", 64),
    (0x52f9d0, 0x52fa10, "BIT2_SET_52f9f2", 64),
]

CAPTURE_ADDRS = {0x473c50, 0x473d10, 0x52eb58}

# Exact call targets to collect across whole file
CALL_TARGETS = {
    0x473c50: [],
    0x473d10: [],
}
# Broad patterns for indirect/relative calls to function starts (unknown start yet):
# collect all call instructions whose operand contains 52dc/52dd/52d9 region hints.
CALL_HINTS = re.compile(r'(52d9a0|52dc34|52dce8|52dcf7|52dd08|52dd10)', re.I)

data = {tag: [] for _, _, tag, _ in WINDOWS}
call_hits = {hex(k): [] for k in CALL_TARGETS}
call_hint_hits = []
total = 0

with open(INSN, "rb") as fh:
    for raw in fh:
        total += 1
        parts = raw.decode("utf-8", "replace").rstrip("\n").split("\t")
        if len(parts) < 4:
            continue
        a = int(parts[0], 16)
        for lo, hi, tag, cap in WINDOWS:
            if lo <= a < hi and len(data[tag]) < cap:
                data[tag].append("\t".join(parts))
        m = parts[2]
        ops = parts[3]
        if m == "call":
            om = re.match(r'^\s*0x([0-9a-fA-F]+)', ops)
            if om:
                t = int(om.group(1), 16)
                if t in CALL_TARGETS:
                    CALL_TARGETS[t].append("\t".join(parts))
            if CALL_HINTS.search(ops):
                call_hint_hits.append("\t".join(parts))

print("=== INSN ===")
print("lines=%d sha256=%s" % (total, hashlib.sha256(open(INSN,'rb').read()).hexdigest()))

for lo, hi, tag, cap in WINDOWS:
    print("\n=== %s [0x%x,0x%x) n=%d cap=%d ===" % (tag, lo, hi, len(data[tag]), cap))
    for line in data[tag]:
        print(line)

for t, lines in sorted(CALL_TARGETS.items()):
    print("\n=== DIRECT CALL -> 0x%x n=%d ===" % (t, len(lines)))
    for line in lines:
        print(line)

print("\n=== CALL HINT HITS n=%d ===" % len(call_hint_hits))
for line in call_hint_hits:
    print(line)

# Positive control: known direct call site 0x52dcf7 -> 0x473c50 must be present.
pos = any(line.startswith("52dcf7\t") for line in CALL_TARGETS[0x473c50])
print("POS_CONTROL %s" % ("PASS" if pos else "FAIL"))
# Negative control: no direct call to impossible address.
neg = any(re.match(r'^\s*0xdeadbeef', line.split('\t')[3] or '', re.I) for line in call_hint_hits)
print("NEG_CONTROL %s" % ("FAIL" if neg else "PASS"))
