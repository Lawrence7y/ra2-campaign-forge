#!/usr/bin/env python3
# R291P Card A audit - pass 2: function boundaries, windowed field sites,
# exact-operand controls, address presence. Single streaming pass over insn.tsv.
import hashlib, os, sys, time

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
CARDS = [
    ("cardA.py", "_r291/r291p/cardA/cardA.py"),
    ("cardA.txt", "_r291/r291p/cardA/cardA.txt"),
    ("cardB.py", "_r291/r291p/cardB/cardB.py"),
    ("cardB.txt", "_r291/r291p/cardB/cardB.txt"),
]

print("=== A. CARD PRESENCE / MTIME / HYGIENE (recheck) ===")
print("now=%s" % time.strftime("%Y-%m-%dT%H:%M:%S"))
for nm, rel in CARDS:
    p = os.path.join(ROOT, rel)
    if not os.path.exists(p):
        print("%s ABSENT" % nm)
    else:
        b = open(p, "rb").read()
        st = os.stat(p)
        print("%s bytes=%d bt=%d cr=%d sha256=%s" % (
            nm, len(b), b.count(b"\x60"), b.count(b"\x0d"),
            hashlib.sha256(b).hexdigest()))
for rel in ("_r291/r291o/cardA/cardA.txt", "_r291/r291o/cardB/cardB.txt"):
    p = os.path.join(ROOT, rel)
    st = os.stat(p)
    print("fallback %s mtime=%s size=%d" % (rel, time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(st.st_mtime)), st.st_size))

WATCH = [0x7C8E17, 0x5C0E50, 0x5D7F20, 0x5C0E51, 0x5D7F21, 0x49E8E0, 0x49EA10,
         0x40E4A0, 0x5D8810, 0x5D5D89, 0x5D7F86, 0x5D8816, 0x5D8866,
         0x5D67B0, 0x5D5B5B, 0x5D5D20, 0x5D6826, 0x5D5C23, 0x5D7F00, 0x5C0E40,
         0x7EED60, 0x7EEE54, 0x7E1AF4]
present = {w: [] for w in WATCH}

ROWS = []          # rows in two regions of interest
W1 = (0x5D5A80, 0x5D5E40)   # install-ctor / path1 region
W2 = (0x5D6700, 0x5D6900)   # path2 region
exact_ctrl = {0x7EEE55: 0, 0x5C0E51: 0, 0x5D7F21: 0, 0x7E1AF5: 0, 0x5D5C24: 0, 0x5D6827: 0}
exact_const = {0x7EEE54: [], 0x7E1AF4: [], 0x5C0E50: [], 0x5D7F20: [], 0x7C8E17: []}
ctrl_sites = {k: [] for k in exact_ctrl}
const_substr = {0x7EEE55: 0, 0x5C0E51: 0, 0x5D7F21: 0}
call_targets = {}   # for call/jmp rows in regions

with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        line = line.rstrip("\n")
        if not line:
            continue
        p = line.split("\t")
        if len(p) < 4:
            continue
        a = int(p[0], 16)
        m = p[2]
        o = p[3]
        if a in present:
            present[a].append((a, m, o))
        if W1[0] <= a < W1[1] or W2[0] <= a < W2[1]:
            ROWS.append((a, m, o))
        ops = [x.strip() for x in o.split(",")]
        for v in list(exact_ctrl.keys()) + list(exact_const.keys()):
            hx = "0x%x" % v
            if o.strip() == hx or any(t == hx for t in ops):
                if v in exact_ctrl:
                    exact_ctrl[v] += 1
                    ctrl_sites[v].append((a, m, o))
                else:
                    exact_const[v].append((a, m, o))
        for v in const_substr:
            if "0x%x" % v in o:
                const_substr[v] += 1

ROWS.sort()
print("=== B. ADDRESS PRESENCE IN insn.tsv ===")
for w in WATCH:
    lst = present[w]
    if not lst:
        print("present 0x%08x NO_ROWS" % w)
    else:
        print("present 0x%08x rows=%d last_row_in_tsv_at_this_va: %s" % (
            w, len(lst), " | ".join("%08x %s %s" % r for r in lst[-3:])))

print("=== C. EXACT-OPERAND COUNTS ===")
for v in sorted(exact_ctrl):
    print("exact 0x%08x count=%d sites=%s" % (
        v, exact_ctrl[v], ",".join("%08x/%s/%s" % r for r in ctrl_sites[v][:6])))
for v in sorted(const_substr):
    print("substr_occurrences 0x%08x count=%d" % (v, const_substr[v]))
for v in sorted(exact_const):
    lst = exact_const[v]
    print("exact_const 0x%08x count=%d sites=%s" % (
        v, len(lst), ",".join("%08x/%s/%s" % r for r in lst[:12])))

print("=== D. REGION LAYOUT / FUNCTION BOUNDARIES ===")
def show_region(lo, hi):
    sub = [r for r in ROWS if lo <= r[0] < hi]
    print("region 0x%08x-0x%08x rows=%d" % (lo, hi, len(sub)))
    # padding runs and rets
    i = 0
    while i < len(sub):
        a, m, o = sub[i]
        if m in ("nop", "int3") or (m in ("add", "xchg") and "[" in o and False):
            j = i
            while j + 1 < len(sub) and sub[j + 1][1] in ("nop", "int3"):
                j += 1
            if j - i >= 3:
                print("  pad_run 0x%08x-0x%08x len=%d op=%s" % (sub[i][0], sub[j][0], j - i + 1, m))
            i = j + 1
            continue
        i += 1
    rets = [a for a, m, o in sub if m in ("ret", "retn")]
    print("  rets=%s" % ",".join("%08x" % r for r in rets))
show_region(*W1)
show_region(*W2)

def containing_start(va):
    # nearest preceding row after a >=3-instruction padding run, within ROWS
    lo = [r for r in ROWS if r[0] <= va]
    start = lo[0][0] if lo else None
    for idx in range(len(lo) - 1, 2, -1):
        if lo[idx][1] in ("nop", "int3") and lo[idx - 1][1] in ("nop", "int3") and lo[idx - 2][1] in ("nop", "int3"):
            start = lo[idx + 1][0] if idx + 1 < len(lo) else va
            break
    return start

for va in (0x5D5C23, 0x5D6826, 0x5D5D20, 0x5D5B5B, 0x5D67B0):
    print("containing_start_after_padding 0x%08x -> 0x%08x" % (va, containing_start(va)))

print("=== E. INSTRUCTION DUMP: 0x5d5b40-0x5d5d20 (path1 area, key rows only) ===")
for a, m, o in [r for r in ROWS if 0x5D5B40 <= r[0] < 0x5D5C40]:
    print("  %08x %-7s %s" % (a, m, o))
print("=== F. INSTRUCTION DUMP: 0x5d5d20-0x5d5dc0 (install ctor area) ===")
for a, m, o in [r for r in ROWS if 0x5D5D20 <= r[0] < 0x5D5DC0]:
    print("  %08x %-7s %s" % (a, m, o))
print("=== G. INSTRUCTION DUMP: 0x5d67b0-0x5d6860 (path2 head) ===")
for a, m, o in [r for r in ROWS if 0x5D67B0 <= r[0] < 0x5D6860]:
    print("  %08x %-7s %s" % (a, m, o))

print("=== H. [esi+8] / [edi+8] SITES INSIDE 0x5d5b5b AND 0x5d5d20 FUNCTIONS ===")
import re
pat8 = re.compile(r"\[(esi|edi) \+ 8\]")
pat38 = re.compile(r"\[(esi|edi|ebx) \+ 0x38\]")
for label, lo, hi in (("fn_5d5b5b", 0x5D5B5B, 0x5D5D20), ("fn_5d5d20", 0x5D5D20, 0x5D5DD0),
                      ("fn_5d67b0", 0x5D67B0, 0x5D6890)):
    s8 = [(a, m, o) for a, m, o in ROWS if lo <= a < hi and pat8.search(o)]
    s38 = [(a, m, o) for a, m, o in ROWS if lo <= a < hi and pat38.search(o)]
    print("%s plus8_count=%d %s" % (label, len(s8), " | ".join("%08x %s %s" % r for r in s8)))
    print("%s plus0x38_count=%d %s" % (label, len(s38), " | ".join("%08x %s %s" % r for r in s38)))
    # store direction classification
    for a, m, o in s8:
        if m.startswith("mov") and o.startswith("dword ptr ["):
            print("   WRITE %08x %s %s" % (a, m, o))
        elif m.startswith("mov") and m.endswith("mov") and o.startswith("dword ptr ["):
            print("   WRITE %08x %s %s" % (a, m, o))
        elif m in ("mov", "lea", "cmp", "add", "test", "push") and pat8.search(o):
            lhs = o.split(",")[0]
            if pat8.search(lhs):
                print("   WRITE %08x %s %s" % (a, m, o))
            else:
                print("   READ  %08x %s %s" % (a, m, o))
        else:
            print("   OTHER %08x %s %s" % (a, m, o))
print("=== DONE ===")
