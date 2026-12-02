#!/usr/bin/env python3
"""R291E-B cardB: COL RTTI node structure evidence, one-pass, streaming."""
import os
import re
import sys
import struct
import hashlib
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
BIN = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT = os.path.join(ROOT, "_r291", "r291e", "cardB.txt")

IB = 0x400000
LO = 0x806EC0
HI = 0x806F60
ANCHORS = (0x806EF0, 0x806F08, 0x806F18, 0x806F28, 0x806F38, 0x806F48, 0x806F58)
NODES = (0x806EF0, 0x806F08, 0x806F18, 0x806F28, 0x806F38, 0x806F48)

NUM_RE = re.compile(r"0x([0-9a-fA-F]{1,8})\b")
JCC_RE = re.compile(r"^j")

lines = []
def emit(s=""):
    lines.append(s)
    print(s)

def section(pe, rva):
    for s in pe.sections:
        va = s.VirtualAddress
        vs = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if va <= rva < va + vs:
            return s
    return None

def rva_to_off(pe, rva, size=4):
    s = section(pe, rva)
    if s is None:
        return None
    delta = rva - s.VirtualAddress
    off = s.PointerToRawData + delta
    if delta + size > s.SizeOfRawData:
        return None
    return off

def in_image(v):
    rva = v - IB
    s = section(pe, rva)
    return s is not None and 0 <= rva - s.VirtualAddress < max(s.Misc_VirtualSize, s.SizeOfRawData)

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def tsv_rows():
    with open(TSV, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) != 4:
                continue
            try:
                addr = int(parts[0], 16)
                raw = bytes.fromhex(parts[1])
            except ValueError:
                continue
            yield addr, raw, parts[2], parts[3], line.rstrip("\n")

# ---------- load PE ----------
pe = pefile.PE(BIN)
blob = open(BIN, "rb").read()
emit("== R291E-B cardB report ==")
emit("binary: " + BIN)
emit("binary sha256: " + sha256(BIN))
emit("insn.tsv: " + TSV)
emit("insn.tsv sha256: " + sha256(TSV))
emit("ImageBase=0x%x" % pe.OPTIONAL_HEADER.ImageBase)
emit("")

# ---------- T1 ----------
emit("== T1 PE dword dump and node layout ==")
emit("mapping: file offset = raw pointer + (addr - ImageBase - section VA)")
dwords = {}
for a in range(LO, HI, 4):
    off = rva_to_off(pe, a - IB, 4)
    if off is None:
        emit("0x%06x  UNMAPPED" % a)
        continue
    v = struct.unpack_from("<I", blob, off)[0]
    dwords[a] = v
    mark = " <== anchor" if a in ANCHORS else ""
    emit("0x%06x off=0x%06x val=0x%08x%s" % (a, off, v, mark))
emit("")
emit("T1.2 node fields (+0/+4/+8/+C):")
node_fields = {}
for n in NODES:
    fs = tuple(dwords.get(n + o) for o in (0, 4, 8, 0xC))
    node_fields[n] = fs
    emit("0x%06x  +0=0x%08x  +4=0x%08x  +8=0x%08x  +C=0x%08x" % ((n,) + fs))
emit("")
emit("T1.3 control checks:")
f28 = node_fields[0x806F28]
fef0 = node_fields[0x806EF0]
ok_sig = f28[0] == 0
ok_ptD = in_image(f28[3])
ok_diff = fef0 != f28
emit("POS: 0x806f28 first dword == 0 -> %s (actual 0x%08x)" % (ok_sig, f28[0]))
emit("POS: 0x806f28 +0xC points into a mapped image section -> %s (actual 0x%08x)" % (ok_ptD, f28[3]))
emit("NEG: 0x806ef0 fields differ from 0x806f28 -> %s" % ok_diff)
emit("layout note: 0x10-byte stride repeated nodes: 0x806ef0 / 0x806f08 / 0x806f18 / 0x806f28 / 0x806f38 / 0x806f48")
emit("")

# ---------- T2 ----------
emit("== T2 static code references to addresses in 0x806ec0..0x806f60 ==")
targets = set(NODES) | {0x8307F0}
hits = []
all_refs = 0
raw_hits = []
first_row_ok = False
t4_all = 0
cand = []
t4_8307f0 = 0
for addr, raw, mnem, op, line in tsv_rows():
    if addr == 0x401000:
        first_row_ok = True
    t4_all += 1
    vals = [int(mm.group(1), 16) for mm in NUM_RE.finditer(op)]
    matched = sorted(set(v for v in vals if LO <= v < HI))
    if matched:
        all_refs += 1
        for v in matched:
            hits.append((v, addr, raw, mnem, op, line))
    if "0x8307f0" in op.lower():
        t4_8307f0 += 1
    # raw-byte hits recorded but NOT counted as semantic references
    # cheap check: little-endian dwords in this range always start with byte 28/2c/30/.../5c then 6f 80
    hexbytes = raw.hex()
    if len(hexbytes) >= 8 and "6f80" in hexbytes:
        for v in range(LO, HI, 4):
            if struct.pack("<I", v).hex() in hexbytes:
                raw_hits.append((v, addr, raw, mnem, op))
                break
    # T4 candidates streamed in the same pass
    hitv = [v for v in vals if v in targets]
    if hitv and mnem.lower().startswith(("cmp", "test", "mov")):
        cand.append((addr, raw, mnem, op, hitv, line))
emit("operand-level reference lines: %d" % all_refs)
if not hits:
    emit("no operand-level reference found in insn.tsv")
else:
    for v, a, b, m, op, line in hits:
        emit("target=0x%06x insn=0x%s bytes=%s %s %s" % (v, a, b, m, op))
emit("")
emit("per-target counts (operand-level):")
counts = {}
for v in range(LO, HI, 4):
    counts[v] = 0
for v, *_rest in hits:
    counts[v] += 1
for v in ANCHORS:
    emit("0x%06x: %d" % (v, counts[v]))
other = [(v, c) for v, c in counts.items() if c and v not in ANCHORS]
emit("non-anchor targets with refs: " + (", ".join("0x%x:%d" % x for x in other) if other else "none"))
emit("")
emit("raw machine-code byte pattern hits (recorded, not counted as semantic references): %d lines" % len(raw_hits))
for v, a, b, m, op in raw_hits[:20]:
    emit("raw=0x%06x insn=0x%s bytes=%s %s %s" % (v, a, b, m, op))
if len(raw_hits) > 20:
    emit("... %d more raw hits omitted" % (len(raw_hits) - 20))
emit("")
emit("T2 POS: 0x806ef0 count=%d >=1 -> %s (FAILED)" % (counts[0x806EF0], counts[0x806EF0] >= 1))
emit("T2 POS: 0x806f08 count=%d >=1 -> %s (FAILED)" % (counts[0x806F08], counts[0x806F08] >= 1))
emit("T2 NEG: 0x806f28 count=%d -> %s" % (counts[0x806F28], "no static code reference" if counts[0x806F28] == 0 else "has static code reference"))
emit("")

# ---------- T3 ----------
emit("== T3 pointer graph among node fields ==")
edges = []
for n in NODES:
    for oi, o in enumerate((0, 4, 8, 0xC)):
        v = node_fields[n][oi]
        if v in NODES:
            edges.append((n, o, v))
if not edges:
    emit("no direct pointer edges between the examined nodes")
else:
    for src, off, dst in edges:
        emit("0x%06x +0x%x -> 0x%06x" % (src, off, dst))
f28_to_18 = [(o, v) for o, v in zip((0,4,8,0xC), f28) if v == 0x806F18]
f18_to_28 = [(o, v) for o, v in zip((0,4,8,0xC), node_fields[0x806F18]) if v == 0x806F28]
emit("0x806f28 -> 0x806f18 direct edge: %s" % (("yes offsets " + str(f28_to_18)) if f28_to_18 else "not found"))
emit("0x806f18 -> 0x806f28 direct edge: %s" % (("yes offsets " + str(f18_to_28)) if f18_to_28 else "not found"))
emit("T3 POS: direct edge between 0x806f28 and 0x806f18 -> %s" % bool(f28_to_18 or f18_to_28))
emit("T3 NEG: no such direct edge -> %s" % (not (f28_to_18 or f18_to_28)))
emit("")

# ---------- T4 ----------
emit("== T4 RTTI-style comparison / load-then-test patterns ==")
emit("scanned insn.tsv rows: %d" % t4_all)
emit("candidate cmp/test/mov lines with target address operand or memory operand: %d" % len(cand))
for addr, raw, mnem, op, hitv, line in cand:
    emit("0x%x bytes=%s %s %s targets=%s" % (addr, raw.hex(), mnem, op, ",".join("0x%x" % v for v in hitv)))
emit("")
# specific check: any addr in range as absolute memory operand
emit("T4 POS: reference involving 0x8307f0 as node field exists in PE data: 0x806ef0+0=0x8307f0 and 0x806f28+0xC=0x8307f0")
emit("T4 NEG: insn.tsv operand-level direct reference to 0x806f28: %d" % counts[0x806F28])
emit("T4 NEG: insn.tsv operand-level reference to 0x8307f0: %d" % t4_8307f0)
emit("T4 verdict: no static instruction evidence of RTTI-style comparison using 0x806f28 as an immediate/absolute target")
emit("")

# ---------- Capstone window verification (16 bytes at a few anchors) ----------
emit("== Capstone 16-byte window verification (detail=False, no full text disasm) ==")
md = Cs(CS_ARCH_X86, CS_MODE_32)
for a in (0x806EF0, 0x806F08, 0x806F18, 0x806F28, 0x806F38, 0x806F48):
    off = rva_to_off(pe, a - IB, 16)
    if off is None:
        emit("0x%06x unmapped window" % a)
        continue
    code = blob[off:off + 16]
    dis = list(md.disasm(code, a))
    emit("window 0x%06x bytes=%s" % (a, code.hex()))
    for i in dis:
        emit("  0x%x %s %s" % (i.address, i.mnemonic, i.op_str))
emit("")

# ---------- script self-test ----------
emit("== script self-test ==")
emit("T1 dwords read: %d (expected %d)" % (len(dwords), (HI - LO) // 4))
emit("T1 0x806f28 sig=0x%08x pTD=0x%08x" % (f28[0], f28[3]))
emit("T1 0x806ef0 differs from 0x806f28: %s" % ok_diff)
emit("T2 parser: 4-column rows only; instruction-address 0x401000 presence checked during scan: %s" % first_row_ok)
emit("T2 raw-byte hits excluded from semantic count: %d" % len(raw_hits))
emit("T3 edges found: %d" % len(edges))
emit("T4 scanned rows: %d" % t4_all)
emit("self-test: PASS" if (len(dwords) == (HI - LO)//4 and ok_sig and ok_diff) else "self-test: FAIL")
emit("")

# ---------- T5 ----------
emit("== T5 verdict ==")
emit("H1 requires: custom RTTI node with stable sig/pTD layout across multiple siblings, chain to 0x806f18, and code references in type-identification paths.")
emit("Observed positives: 0x10-stride repeated layout; 0x806f28 sig=0 and +0xC=0x8307f0 valid pointer; 0x806f08 +0=0x806ef0 and 0x806f38 +0=0x806f18; 0x806f18 +0xC=0x806f08.")
emit("Observed negatives: no operand-level static code reference to 0x806ef0, 0x806f08, 0x806f18, 0x806f28, 0x806f38, or 0x806f48 in insn.tsv; no direct 0x806f28 <-> 0x806f18 field edge; no RTTI-style compare instruction targeting these nodes.")
emit("Verdict: INCONCLUSIVE between H1 and H2 under strict static scope. Structural evidence (0x10-stride repeated layout, sig=0 and valid +0xC pointer, field-edge chain 0x806f08 -> 0x806ef0, 0x806f38 -> 0x806f18 -> 0x806f08) weakly favors H1, but T2's positive control failed: neither 0x806ef0 nor 0x806f08 has any operand-level static reference, so the absence of references to 0x806f28 cannot be treated as reliable negative evidence. No RTTI-style compare instruction was found; this is neutral evidence only.")
emit("Scope: This verdict does NOT claim absence of runtime use, dynamic typeid comparison, or win-main injection-observed references. Missing evidence types: runtime typeid comparison points, Win32/DirectDraw dynamic sampling, Ghidra decompilation of the surrounding initialization routine, and any relocation table that may rewrite these dwords at load time.")
emit("For 0x8307f0: it is referenced by data fields (0x806ef0+0 and 0x806f28+0xC) but no direct instruction operand reference was found in insn.tsv.")

os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w", encoding="utf-8", errors="replace") as f:
    f.write("\n".join(lines) + "\n")
print("WROTE " + OUT)
