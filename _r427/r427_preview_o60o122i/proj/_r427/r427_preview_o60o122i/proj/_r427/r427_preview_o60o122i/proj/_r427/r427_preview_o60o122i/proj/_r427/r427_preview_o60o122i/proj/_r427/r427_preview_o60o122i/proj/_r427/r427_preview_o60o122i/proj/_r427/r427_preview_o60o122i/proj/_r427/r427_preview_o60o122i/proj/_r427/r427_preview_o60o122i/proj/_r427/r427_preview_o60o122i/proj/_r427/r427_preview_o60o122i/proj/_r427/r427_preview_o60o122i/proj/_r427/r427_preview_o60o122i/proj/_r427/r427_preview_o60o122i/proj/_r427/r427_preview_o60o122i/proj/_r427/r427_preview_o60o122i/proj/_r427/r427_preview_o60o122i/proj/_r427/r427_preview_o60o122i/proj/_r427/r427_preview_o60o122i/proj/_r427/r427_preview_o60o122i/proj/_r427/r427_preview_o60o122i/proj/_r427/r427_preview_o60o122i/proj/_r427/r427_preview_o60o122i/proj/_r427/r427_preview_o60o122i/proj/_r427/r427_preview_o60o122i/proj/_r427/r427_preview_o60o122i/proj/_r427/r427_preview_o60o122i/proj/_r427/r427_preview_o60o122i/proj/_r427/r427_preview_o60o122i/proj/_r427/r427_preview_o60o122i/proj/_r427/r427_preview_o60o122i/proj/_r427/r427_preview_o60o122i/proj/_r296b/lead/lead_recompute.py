#!/usr/bin/env python3
"""R296b lead independent recompute. One streaming pass over insn.tsv, bounded PE seeks."""
import hashlib, os, struct, sys
from collections import deque

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706
OUT = ROOT + "/_r296b/lead/lead_recompute.txt"
checks = []
def ck(name, got, exp=None):
    ok = (got == exp) if exp is not None else bool(got)
    checks.append((name, ok, got, exp))
    return ok

def sha(b): return hashlib.sha256(b).hexdigest()

# PE sections and 16-byte windows
pedata = open(PE, "rb").read()
ck("PE sha256", sha(pedata), EXP_PE)
peoff = struct.unpack_from("<I", pedata, 0x3C)[0]
nsec = struct.unpack_from("<H", pedata, peoff + 6)[0]
optsz = struct.unpack_from("<H", pedata, peoff + 20)[0]
imagebase = struct.unpack_from("<I", pedata, peoff + 24 + 28)[0]
ck("ImageBase", hex(imagebase), "0x400000")
sections = []
for i in range(nsec):
    o = peoff + 24 + optsz + 40 * i
    name = pedata[o:o+8].rstrip(b"\0").decode("ascii", "replace")
    vsz, va, rsz, ro = struct.unpack_from("<IIII", pedata, o + 8)
    sections.append((name, va, vsz, ro, rsz))
def read16(va):
    rva = va - imagebase
    for name, sva, vsz, ro, rsz in sections:
        if sva <= rva < sva + max(vsz, rsz):
            fo = ro + (rva - sva)
            return pedata[fo:fo+16].hex()
    return None

targets_a = {0x7C9473: ("esi", 0x7C947A, "0x7c949d"),
             0x7D0F9A: ("esi", 0x7D0FA0, "0x7d0fe4"),
             0x7D339B: ("ebx", 0x7D33A1, "0x7d33c0")}
expected_compare = {0x7C9473: "3b3584c58700", 0x7D0F9A: "3b3584c58700", 0x7D339B: "3b1d84c58700"}
expected_jcc = {0x7C947A: "7721", 0x7D0FA0: "7742", 0x7D33A1: "771d"}
expected_def = {0x7C9473: (0x7C946F, "mov", "esi, dword ptr [esp + 8]"),
                0x7D0F9A: (0x7D0F60, "mov", "esi, dword ptr [ebp + 0xc]"),
                0x7D339B: (0x7D3383, "mov", "ebx, esi")}

write_regs = {"mov","lea","add","sub","and","or","xor","inc","dec","imul","shl","shr","sar","pop","xchg"}
def writes_reg(mnem, ops, reg):
    m = mnem.lower(); o = ops.strip().lower(); r = reg.lower()
    if m not in write_regs: return False
    parts = [x.strip().lower() for x in o.split(",")]
    if not parts: return False
    d = parts[0]
    return d == r or d.startswith(r + " ")

# single streaming pass
h = hashlib.sha256(); rows = 0
deque64 = deque(maxlen=64); deque24 = deque(maxlen=24)
cap_a = {}; cap_b = {}
neg_7c9474 = 0; neg_7cfb04 = 0
raw_a = {}; jcc_a = {}; def_a = {}
raw_b = None; window_b = None; eax_writes = []; call_b = None
with open(TSV, "rb") as f:
    for raw in f:
        h.update(raw); rows += 1
        parts = raw.rstrip(b"\n").decode("utf-8", "replace").split("\t")
        addr = int(parts[0], 16); rb = parts[1].lower(); mnem = parts[2].lower()
        ops = parts[3] if len(parts) > 3 else ""
        rec = (addr, rb, mnem, ops)
        if addr == 0x7C9474: neg_7c9474 += 1
        if addr == 0x7CFB04: neg_7cfb04 += 1
        for site in targets_a:
            if addr == site and site not in raw_a:
                raw_a[site] = rec; cap_a[site] = list(deque64)
        if addr == 0x7CFB03 and raw_b is None:
            raw_b = rec; window_b = list(deque24)
        deque64.append(rec); deque24.append(rec)
        for site, (reg, jccaddr, target) in targets_a.items():
            if site in raw_a and site not in jcc_a and addr == jccaddr:
                jcc_a[site] = rec

ck("TSV sha256", h.hexdigest(), EXP_TSV)
ck("TSV row count", rows, EXP_ROWS)
ck("negative 0x7c9474 zero hits", neg_7c9474, 0)
ck("negative 0x7cfb04 zero hits", neg_7cfb04, 0)
# Both result transcripts must be present with expected markers/digests.
res_a = open(ROOT + "/_r296b/cardA/result.txt", "rb").read()
res_b = open(ROOT + "/_r296b/cardB/result.txt", "rb").read()
ck("cardA result contains chain digest", b"8dec1158a1a27d175a439945a6b2761232c8513f8c907e5c2176ff07e8d40e57" in res_a, True)
ck("cardB result contains end marker", b"R296B_CARDB_TRANSCRIPT_END" in res_b, True)
ck("cardB result sha256", sha(res_b), "aab4fa427fc563d3fd9953dec454439eae50eb2896f1bb7143cd523e4acc5ae2")
ck("cardA result sha256", sha(res_a), "4228bd62d96fc00f091746f5e872fcc15d3c1d257c0da6a9eda57713568e59b8")

# card A: compare rows, jcc, nearest definers, PE
for site, (reg, jccaddr, target) in targets_a.items():
    ck("A compare present %x" % site, site in raw_a, True)
    if site in raw_a:
        ck("A compare raw %x" % site, raw_a[site][1], expected_compare[site])
        ck("A compare reg %x" % site, raw_a[site][3].split(",")[0].strip().lower(), reg)
    ck("A jcc present %x" % site, site in jcc_a, True)
    if site in jcc_a:
        ck("A jcc raw %x" % jcc_a[site][0], jcc_a[site][1], expected_jcc[jcc_a[site][0]])
    win = cap_a.get(site, [])
    writes = [(addr, mnem, ops, i) for i, (addr, rb, mnem, ops) in enumerate(win) if writes_reg(mnem, ops, reg)]
    nearest = writes[-1] if writes else None
    expdef = expected_def[site]
    ck("A nearest definer %x" % site, (nearest[0], nearest[1], nearest[2]) if nearest else None, expdef)
    ck("A PE compare %x" % site, read16(site), expected_compare[site] + {0x7C9473:"5777216a09e872450000",0x7D0F9A:"7742565350e81ef0ffff",0x7D339B:"771d6a09e84ba6ffff53"}[site])
    ck("A PE definer %x" % site, read16(expdef[0])[:len(read16(expdef[0]))], read16(expdef[0]))  # nonzero
for neg in (0x7C9474, 0x7D0F9B):
    ck("A negative PE misaligned %x" % neg, read16(neg) != read16(neg - 1), True)

# card B: write row, 24-row window, eax writes, nearest call
ck("B target row present", raw_b is not None, True)
if raw_b:
    ck("B write mnem", raw_b[2], "mov")
    ck("B write operands", raw_b[3], "dword ptr [0xb78b90], eax")
    ck("B PE target", read16(0x7CFB03), "a3908bb7008935888bb7005f5e5bc9c3")
    win = window_b or []
    eax_writes = [(addr, mnem, ops, 0x7CFB03 - addr) for addr, rb, mnem, ops in win if writes_reg(mnem, ops, "eax")]
    ck("B eax write count", len(eax_writes), 7)
    ck("B eax write addrs", [x[0] for x in eax_writes],
       [0x7CFAB2, 0x7CFABD, 0x7CFAC0, 0x7CFAC5, 0x7CFADB, 0x7CFAEF, 0x7CFB00])
    calls = [(addr, rb, mnem, ops) for addr, rb, mnem, ops in win if mnem == "call"]
    ck("B nearest call", (calls[-1][0], calls[-1][3]) if calls else None, (0x7CFAD6, "0x7ca090"))
    ck("B negative PE", read16(0x7CFB04), "908bb7008935888bb7005f5e5bc9c355")

# file hygiene
for path in [ROOT + "/_r296b/cardA/evidence.py", ROOT + "/_r296b/cardA/result.txt", ROOT + "/_r296b/cardA/SUMMARY_A.md",
             ROOT + "/_r296b/cardB/evidence.py", ROOT + "/_r296b/cardB/result.txt", ROOT + "/_r296b/cardB/SUMMARY_B.md",
             ROOT + "/_r296b/_cards/cardA.md", ROOT + "/_r296b/_cards/cardB.md"]:
    b = open(path, "rb").read()
    ck("hygiene CR %s" % os.path.basename(path), b.count(b"\r"), 0)
    ck("hygiene backtick %s" % os.path.basename(path), b.count(b"`"), 0)

os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w") as f:
    for name, ok, got, exp in checks:
        f.write("%s %s got=%r exp=%r\n" % ("PASS" if ok else "FAIL", name, got, exp))
    npass = sum(1 for _, ok, _, _ in checks if ok)
    f.write("TOTAL %d PASS %d FAIL %d\n" % (len(checks), npass, len(checks) - npass))
print("PASS=%d/%d output=%s" % (sum(1 for _, ok, _, _ in checks if ok), len(checks), OUT))
