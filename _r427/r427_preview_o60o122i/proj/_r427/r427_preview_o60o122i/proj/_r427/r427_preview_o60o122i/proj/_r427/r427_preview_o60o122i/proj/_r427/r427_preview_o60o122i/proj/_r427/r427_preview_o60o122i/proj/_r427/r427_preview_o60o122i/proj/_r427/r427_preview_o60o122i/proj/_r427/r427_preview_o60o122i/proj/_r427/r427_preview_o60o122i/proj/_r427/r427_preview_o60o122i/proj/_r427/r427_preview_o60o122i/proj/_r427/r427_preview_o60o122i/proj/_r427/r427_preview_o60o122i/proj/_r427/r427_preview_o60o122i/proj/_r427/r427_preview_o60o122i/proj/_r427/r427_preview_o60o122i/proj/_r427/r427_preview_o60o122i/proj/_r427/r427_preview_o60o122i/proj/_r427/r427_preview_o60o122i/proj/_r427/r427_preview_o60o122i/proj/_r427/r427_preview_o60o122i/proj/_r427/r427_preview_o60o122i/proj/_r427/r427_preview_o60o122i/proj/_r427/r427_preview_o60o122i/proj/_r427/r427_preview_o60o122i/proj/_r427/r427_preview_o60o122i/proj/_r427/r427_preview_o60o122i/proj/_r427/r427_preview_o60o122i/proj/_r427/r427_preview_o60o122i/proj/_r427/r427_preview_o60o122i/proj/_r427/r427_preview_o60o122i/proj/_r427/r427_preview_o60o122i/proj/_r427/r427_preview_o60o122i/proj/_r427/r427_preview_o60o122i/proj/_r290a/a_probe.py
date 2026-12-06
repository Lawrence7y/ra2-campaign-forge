#!/usr/bin/env python3
# R290 card A probe: 0x50c170 return semantics and 0x68ace9 index chain
# Usage: python3 _r290a/a_probe.py
# Prints ALL evidence in one run; no backtick characters anywhere.

import sys, os, bisect
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
sys.path.insert(0, "_r287b")
import lib

TSV = "_r281_lead/insn.tsv"

def load():
    rows = []
    with open(TSV) as f:
        for ln in f:
            p = ln.rstrip("\n").split("\t")
            if len(p) >= 4:
                rows.append((int(p[0], 16), p[1], p[2], p[3]))
    return rows

def wins(rows, ranges):
    addrs = [r[0] for r in rows]
    for s, e in ranges:
        i = bisect.bisect_left(addrs, s)
        while i < len(rows) and rows[i][0] <= e:
            a, b, m, o = rows[i]
            print("  %06x  %-20s %-6s %s" % (a, b, m, o))
            i += 1

def hdr(t):
    print("\n" + "=" * 72)
    print("== " + t)
    print("=" * 72)

def main():
    rows = load()
    print("TSV lines (parsed):", len(rows))
    print("Binary:", lib.PE, "size:", len(lib.DATA))

    hdr("P1: 0x68acd0-0x68acf1 full sequence (TSV)")
    wins(rows, [(0x68AC80, 0x68ACF1)])
    hdr("P1 VERIFY: capstone 0x68acd0 size 0x24")
    for a, sz, mn, op in lib.dis(0x68ACD0, 0x24):
        print("  %06x  %-20s %-6s %s" % (a, lib.rd(a, sz).hex(), mn, op))

    hdr("P2: 0x50c170 full function (TSV 0x50c170-0x50c210)")
    wins(rows, [(0x50C170, 0x50C210)])
    hdr("P2 VERIFY: capstone 0x50c170 size 0xa0")
    for a, sz, mn, op in lib.dis(0x50C170, 0xA0):
        print("  %06x  %-20s %-6s %s" % (a, lib.rd(a, sz).hex(), mn, op))
    rets = [(a, b, m, o) for a, b, m, o in rows if 0x50C170 <= a < 0x50C20D and m == "ret"]
    print("RET count in 0x50c170..0x50c20c:", len(rets), [hex(x[0]) for x in rets])

    hdr("P3: ecx this - writer of [esp+0x24] near 68acd0")
    wins(rows, [(0x68AC80, 0x68ACD4)])
    print("--- [esp+0x24] writes in 0x68a000-0x68acd4 ---")
    for a, b, m, o in rows:
        if 0x68A000 <= a <= 0x68ACD4 and "[esp + 0x24]" in o and m in ("mov", "lea"):
            print("  %06x  %-20s %-6s %s" % (a, b, m, o))
    print("--- 0x528a10 callee stack writes (first 0x100) ---")
    wins(rows, [(0x528A10, 0x528B10)])

    hdr("P4: all call sites of 0x50c170 + -1 checks")
    calls = [a for a, b, m, o in rows if m == "call" and "0x50c170" in o]
    print("CALL_SITES count:", len(calls), [hex(x) for x in calls])
    for c in calls:
        print("--- site %06x ---" % c)
        wins(rows, [(c, c + 72)])
    # classify
    print("--- classification summary ---")
    for c in calls:
        ctx = [(a, m, o) for a, b, m, o in rows if c <= a <= c + 72]
        has_cmp = any(m == "cmp" and "-1" in o for a, m, o in ctx)
        has_idx = any(m == "mov" and ("eax*4" in o or "esi*4" in o) and "a8022c" in " ".join(
            o2 for a2, m2, o2 in ctx if a2 < a) for a, m, o in ctx)
        print("  %06x cmpminus1=%s indexed=%s" % (c, has_cmp, has_idx))

    hdr("P5: .data raw bytes at 0xa8022c / 0xa80238")
    pe = lib._pe
    print("ImageBase:", hex(pe.OPTIONAL_HEADER.ImageBase), "file size:", len(lib.DATA))
    for s in pe.sections:
        print("  sec=%-8s VA=%08x VSz=%08x RawPtr=%08x RawSz=%08x" %
              (s.Name.rstrip(b"\x00").decode(), s.VirtualAddress,
               s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
    for va in (0xA8022C, 0xA80238):
        off = lib.r2o(va)
        data = lib.rd(va, 16)
        print("  VA=%08x sec=%s off=%s in_raw=%s bytes=%s" %
              (va, lib.sec_of(va), str(off), str(off is not None and off < len(lib.DATA)), data.hex()))
    print("--- all refs to 0xa8022c/0xa80238 containing mov to [a8022c] ---")
    for a, b, m, o in rows:
        if m == "mov" and o.startswith("dword ptr [0xa8022c]"):
            print("  %06x  %-20s %-6s %s" % (a, b, m, o))
    print("--- init context 0x4e6ce0-0x4e6d60 ---")
    wins(rows, [(0x4E6CE0, 0x4E6D60)])

    hdr("P6: step-4 verification at call sites")
    print("--- indexed loads using a8022c with *4 ---")
    for a, b, m, o in rows:
        if m == "mov" and ("a8022c" in o or True):
            if "*4" in o and ("[ebp" in o or "[edx" in o or "[ecx" in o):
                # only print ones near call sites
                if any(abs(a - c) < 100 for c in calls):
                    print("  %06x  %-20s %-6s %s" % (a, b, m, o))

    hdr("DONE")

if __name__ == "__main__":
    main()
