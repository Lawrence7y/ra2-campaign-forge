#!/usr/bin/env python3
# R291P audit pass 3: xref fans, vtable-base constants, byte-level dumps from PE,
# instruction-boundary check for negative controls. Single streaming pass.
import hashlib, os, json, time

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")

import pefile, capstone
pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
def raw(va, n):
    try:
        return pe.get_data(va - IB, n)
    except Exception:
        return b""
def dword(va):
    return pe.get_dword_at_rva(va - IB)

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = False

print("=== A. CARD DIR STATE (final check) ===")
print("now=%s" % time.strftime("%Y-%m-%dT%H:%M:%S"))
for rel in ("_r291/r291p/cardA", "_r291/r291p/cardB"):
    p = os.path.join(ROOT, rel)
    ents = sorted(os.listdir(p))
    print("%s entries=%s" % (rel, ents))
    for e in ents:
        fp = os.path.join(p, e)
        b = open(fp, "rb").read()
        print("   %s bytes=%d bt=%d cr=%d sha256=%s" % (
            e, len(b), b.count(b"\x60"), b.count(b"\x0d"),
            hashlib.sha256(b).hexdigest()[:16]))
print("--- fallback r291o hygiene (informational) ---")
for rel in ("_r291/r291o/cardA/cardA.py", "_r291/r291o/cardA/cardA.txt",
            "_r291/r291o/cardB/cardB.py", "_r291/r291o/cardB/cardB.txt"):
    p = os.path.join(ROOT, rel)
    b = open(p, "rb").read()
    print("%s bytes=%d bt=%d cr=%d lines=%d" % (rel, len(b), b.count(b"\x60"),
                                                b.count(b"\x0d"), b.count(b"\x0a")))

print("=== B. PE BYTES / DWORD ANCHORS ===")
for va, n in ((0x7E1AF4, 16), (0x7EEE54, 32), (0x7EED60, 16), (0x5D6826, 6),
              (0x5D5C23, 6), (0x5D5D89, 6), (0x5C0E50, 8), (0x5C0E30, 48),
              (0x7C8E17, 24), (0x5D7F20, 16)):
    print("va=0x%08x bytes=%s dwords=%s" % (
        va, raw(va, n).hex(),
        ",".join("0x%08x" % dword(va + 4 * i) for i in range(min(4, n // 4)))))

print("=== C. CAPSTONE ALIGNMENT CHECK AT CONTROLS ===")
for va in (0x5C0E50, 0x5C0E51, 0x5D7F20, 0x5D7F21, 0x7C8E17, 0x5D5B60, 0x5D5D20, 0x5D67B0):
    b = raw(va, 16)
    ins = list(md.disasm(b, va))
    print("va=0x%08x first=%s" % (va, "; ".join("%s %s" % (i.mnemonic, i.op_str) for i in ins[:3])))

print("=== D. FUNCTION 0x7c8e17 SHAPE (raw scan backwards for padding) ===")
seg = raw(0x7C8DE0, 0x60)
print("bytes_7c8de0=%s" % seg.hex())
for i in md.disasm(seg, 0x7C8DE0):
    print("  %08x %-7s %s" % (i.address, i.mnemonic, i.op_str))

print("=== E. STREAM: xrefs + vtable-base constants ===")
BR = {"call", "jmp", "je", "jne", "jz", "jnz", "jl", "jle", "jg", "jge", "jb", "jbe",
      "ja", "jae", "js", "jns", "jo", "jno", "jp", "jnp", "loop", "loope", "loopne"}
FUNCSTARTS = [0x5D5B60, 0x5D5D20, 0x5D67B0, 0x5D5C23, 0x5D6826, 0x5C0E50, 0x5D7F20,
              0x5D8810, 0x40E4A0, 0x49E8E0, 0x49EA10, 0x40E320, 0x40E340]
xC = {t: [] for t in FUNCSTARTS}
VTB = [0x7EED60, 0x7EEE54, 0x7EEE34, 0x7E1AF4, 0x7E1AFC, 0x7E1B04, 0x7E1B0C, 0x7C8E17]
vC = {v: [] for v in VTB}
addr_rows = {}
WANT = list(range(0x5C0E40, 0x5C0E70)) + list(range(0x5D7F20, 0x5D7F40)) + \
       list(range(0x5D5D18, 0x5D5D24)) + list(range(0x5D5DE0, 0x5D5E10))
ws = set(WANT)
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        p = line.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        a = int(p[0], 16)
        m = p[2]
        o = p[3]
        if a in ws:
            addr_rows[a] = (m, o)
        if m in BR:
            try:
                t = int(o, 16)
            except ValueError:
                t = None
            if t in xC:
                xC[t].append((a, m))
        ops = [x.strip() for x in o.split(",")]
        for v in VTB:
            hx = "0x%x" % v
            if o.strip() == hx or any(t == hx for t in ops):
                vC[v].append((a, m, o))
print("--- xref fans (direct branch to address) ---")
for t in FUNCSTARTS:
    lst = sorted(xC[t])
    print("xref 0x%08x count=%d %s" % (t, len(lst),
          ",".join("%08x/%s" % r for r in lst[:25])))
print("--- exact-operand occurrences of vtable/allocator constants ---")
for v in VTB:
    lst = sorted(vC[v])
    print("const 0x%08x count=%d %s" % (v, len(lst),
          ",".join("%08x/%s" % (r[0], r[1]) for r in lst[:25])))
print("--- requested address rows ---")
for a in sorted(addr_rows):
    print("row %08x %-7s %s" % (a, addr_rows[a][0], addr_rows[a][1]))
print("=== DONE ===")
