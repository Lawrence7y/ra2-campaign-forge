#!/usr/bin/env python3
"""R293S lead recalc: independent verification of strict +0x38 vptr sites."""
import hashlib
import json
import re
import struct

import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = ROOT + "/ra2bench/gamemd.exe"
TSV = ROOT + "/_r281_lead/insn.tsv"
SYM = ROOT + "/out/reverse/symbols.json"
EXPECTED = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
SITES = (0x490556, 0x5D7F56, 0x5F1966, 0x5D5D59)
OUT = ROOT + "/_r293/r293s/audit/lead_recalc.txt"

L = []
P = 0
F = 0


def w(s=""):
    L.append(str(s))


def chk(name, cond, detail=""):
    global P, F
    if cond:
        P += 1
        w("PASS " + name + (" | " + detail if detail else ""))
    else:
        F += 1
        w("FAIL " + name + (" | " + detail if detail else ""))


raw = open(EXE, "rb").read()
sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(EXE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData)
        for s in pe.sections]


def va2off(va):
    rva = va - base
    for va0, vs, ro, rs in secs:
        if va0 <= rva < va0 + max(vs, rs):
            return ro + (rva - va0)
    return None


def rb(va, n):
    o = va2off(va)
    return b"" if o is None else raw[o:o + n]


rows = []
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for ln in f:
        p = ln.rstrip("\r\n").split("\t")
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        rows.append((a, p[1], p[2], p[3]))
asc = all(rows[i][0] < rows[i + 1][0] for i in range(len(rows) - 1))
idx = {r[0]: i for i, r in enumerate(rows)}

sym = json.load(open(SYM, "r", encoding="utf-8"))
classes = sym["classes"]
# normalize both with and without leading zero so we catch the Card A bug
vt = {}
for cn, cd in classes.items():
    if isinstance(cd, dict) and cd.get("vtable_va"):
        s = str(cd["vtable_va"]).upper()
        vt[s] = cn
        vt[s.lstrip("0") or "0"] = cn

w("== F1 INPUT INVENTORY ==")
w("EXE sha256 " + sha)
w("insn.tsv rows " + str(len(rows)))
w("symbols classes " + str(len(classes)))
chk("F1 exe hash", sha == EXPECTED)
chk("F1 image base", base == 0x400000, hex(base))
chk("F1 sections", len(secs) == 5, str(len(secs)))
chk("F1 tsv rows", len(rows) == 1392706, str(len(rows)))
chk("F1 tsv ascending", asc)
chk("F1 symbols classes", len(classes) == 988, str(len(classes)))
chk("F1 7EED20 vtable_va present", "007EED20" in vt, vt.get("007EED20", ""))

w()
w("== F2 TARGET SITE BYTES AND SEED ==")
for t in SITES:
    i = idx[t]
    b = rb(t, 3).hex()
    r = rows[i]
    prev_writer = None
    for j in range(i - 1, max(-1, i - 12), -1):
        if rows[j][2] in ("mov", "xor", "lea"):
            prev_writer = rows[j]
            break
    w("site %s bytes %s tsv=%s %s %s prev_writer=%s" %
      (hex(t), b, r[1], r[2], r[3],
       ("%08x %s %s %s" % prev_writer) if prev_writer else "none"))
    chk("F2 site %s bytes 8b4e38" % hex(t), b == "8b4e38", b)
    chk("F2 site %s seed esi" % hex(t), "[esi + 0x38]" in r[3], r[3])

w()
w("== F3 FUNCTION BOUNDARIES ==")
# measured by lead independently from TSV: nearest preceding ret followed by nops
EXP = {
    0x490556: (0x490490, 0x490B8A, 630),
    0x5D7F56: (0x5D7F20, 0x5D7FC7, 60),
    0x5F1966: (0x5F1960, 0x5F19B9, 37),
    0x5D5D59: (0x5D5D20, 0x5D5DAD, 55),
}
for t in SITES:
    i = idx[t]
    j = i - 1
    while j >= 0 and rows[j][2] != "ret":
        j -= 1
    prevret = rows[j][0]
    k = j + 1
    while k < len(rows) and rows[k][2] == "nop":
        k += 1
    entry = rows[k][0]
    m = i
    while m < len(rows) and rows[m][2] != "ret":
        m += 1
    fret = rows[m][0]
    cnt = k  # count from entry index to first ret index inclusive
    cnt = (m - k) + 1
    e_entry, e_fret, e_cnt = EXP[t]
    w("site %s prevret=%s entry=%s firstret=%s count=%d" %
      (hex(t), hex(prevret), hex(entry), hex(fret), cnt))
    chk("F3 site %s entry" % hex(t), entry == e_entry, "%s vs %s" % (hex(entry), hex(e_entry)))
    chk("F3 site %s first ret" % hex(t), fret == e_fret, "%s vs %s" % (hex(fret), hex(e_fret)))
    chk("F3 site %s count" % hex(t), cnt == e_cnt, "%d vs %d" % (cnt, e_cnt))
    w("  entry_bytes=%s first_ret_bytes=%s" % (rb(entry, 8).hex(), rb(fret, 8).hex()))

w()
w("== F4 VTABLE IMMEDIATES IN CONTAINING FUNCTIONS ==")
# normalized vt map catches 7EED60 which Card A missed due to leading-zero key mismatch
for t in SITES:
    ent, fret, _ = EXP[t]
    ie, ifret = idx[ent], idx[fret]
    hits = []
    d0 = []
    rx = re.compile(r"0x([0-9a-fA-F]+)")
    for a, bh, mn, ops in rows[ie:ifret + 1]:
        for mm in rx.finditer(ops):
            va = mm.group(1).upper()
            if va in vt:
                hits.append((hex(a), mn, ops, va, vt[va]))
        if mn == "mov" and re.match(r"dword ptr \[(?:esi|edi)\], 0x", ops):
            d0.append((hex(a), ops))
    w("site %s vtable immediate stores: %s" % (hex(t), hits))
    w("site %s disp0 stores: %s" % (hex(t), d0))
    if t in (0x5D7F56, 0x5D5D59):
        chk("F4 site %s has 7EED60" % hex(t), any(h[3] == "7EED60" for h in hits), str(hits))
        chk("F4 site %s has 7EEE54" % hex(t), any(h[3] == "7EEE54" for h in hits), str(hits))
    else:
        chk("F4 site %s no vtable immediate" % hex(t), len(hits) == 0, str(hits))

w()
w("== F5 CALLER CENSUS FOR CONTAINING FUNCTIONS ==")
# exact TSV operand match plus raw .text E8 rel32 scan
EXPCALL = {0x490490: 3, 0x5D7F20: 0, 0x5F1960: 6, 0x5D5D20: 7}
for ent, expn in EXPCALL.items():
    hexs = ("%08x" % ent).lower()
    tsv_sources = []
    textbase = None
    textva = None
    for name, va0, vs, ro, rs in [(s.Name.decode().rstrip("\x00"),) + (s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]:
        if name == ".text":
            textva, textbase = base + va0, ro
            textsize = rs
    tsv_sources = [a for a, bh, mn, ops in rows
                   if mn == "call" and re.search(r"\b0x%x\b" % ent, ops, re.I)]
    # raw E8 scan with streaming, no detail
    rawsrc = []
    if textbase is not None:
        data = raw[textbase:textbase + textsize]
        for off in range(len(data) - 4):
            if data[off] != 0xE8:
                continue
            rel = struct.unpack_from("<i", data, off + 1)[0]
            tgt = textva + off + 5 + rel
            if tgt == ent:
                rawsrc.append(textva + off)
    w("entry %s tsv_calls=%d raw_e8=%d tsv_sources=%s raw_sources=%s" %
      (hex(ent), len(tsv_sources), len(rawsrc), [hex(x) for x in tsv_sources], [hex(x) for x in rawsrc]))
    chk("F5 entry %s tsv caller count" % hex(ent), len(tsv_sources) == expn, str(len(tsv_sources)))
    chk("F5 entry %s raw E8 count" % hex(ent), len(rawsrc) == expn, str(len(rawsrc)))
    chk("F5 entry %s tsv/raw agree" % hex(ent), len(tsv_sources) == len(rawsrc))

w()
w("== F6 NEGATIVE CONTROLS ==")
chk("F6 wrong entry 0x100000 tsv calls zero",
    not [r for r in rows if r[2] == "call" and re.search(r"\b0x100000\b", r[3])])
chk("F6 no 7EED20 store in 5D5D59 destructor window",
    not [r for r in rows if idx[0x5D5D20] <= idx.get(r[0], -1) <= idx[0x5D5DAD]
         and "0x7eed20" in r[3].lower()])
# Card B correctly flagged that the card example negative window contains a real 7EED20 store
w("card-example negative window 5D8713..5D872A contains 7EED20 store at 0x5d8713")
chk("F6 card B negative-window correction accepted", rb(0x5D8713, 6).hex() == "c70620ed7e00")

w()
w("== F8 AUDITOR ADDITIONAL FINDINGS RECHECK ==")
# AF2: relaxed displacement census; count is definition-dependent, but sites at exactly 0x38 are four.
reg = r"(e(?:ax|bx|cx|dx|si|di|bp|sp))"
rx2 = re.compile(r"^(%s), dword ptr \[%s \+ 0x([0-9a-f]+)\]$" % (reg, reg))
relaxed = []
for i in range(len(rows) - 5):
    a, b, c = rows[i:i + 3]
    if a[2] != "mov":
        continue
    m = rx2.match(a[3])
    if not m:
        continue
    dst = m.group(1)
    disp = int(m.group(4), 16)
    if b[2] not in ("cmp", "test") or not re.search(r"\b%s\b" % dst, b[3]):
        continue
    if c[2] not in ("je", "jne", "jz", "jnz"):
        continue
    for j in range(i + 3, min(len(rows), i + 9)):
        if rows[j][2] == "call" and re.match(r"dword ptr \[%s\]$" % reg, rows[j][3]):
            relaxed.append((a[0], disp))
            break
run = [s for s in relaxed if 0x4904A6 <= s[0] <= 0x4908C8]
at38 = [s for s in relaxed if s[1] == 0x38]
w("AF2 relaxed=%d run=%d at_0x38=%d auditor_reported_relaxed=125 auditor_reported_run=40" %
  (len(relaxed), len(run), len(at38)))
chk("AF2 relaxed census larger than four", len(relaxed) > 4, str(len(relaxed)))
chk("AF2 unrolled run 4904a6..4908c8", len(run) >= 40, str(len(run)))
chk("AF2 lead run count is 57 not auditor 40", len(run) == 57, str(len(run)))
chk("AF2 exactly four at displacement 0x38", len(at38) == 4,
    ",".join(hex(x) for x, _ in at38))
# AF3: 0x7eee54 stored via edi that was set to this+8 earlier in each function.
for store, lea, anchor in ((0x5D7F86, 0x5D7F4E, 0x5D7F20), (0x5D5D89, 0x5D5D51, 0x5D5D20)):
    w("AF3 store=%s lea_edi_this8=%s ops=%s" %
      (hex(store), hex(lea), rows[idx[lea]][3]))
    chk("AF3 store %s operand" % hex(store), "0x7eee54" in rows[idx[store]][3].lower())
    chk("AF3 lea %s this+8" % hex(lea), "[esi + 8]" in rows[idx[lea]][3])
    chk("AF3 lea precedes store", idx[lea] < idx[store])
# AF5: decoy c b byte inside cmp ecx,ebx
i = idx[0x5D5D3C]
chk("AF5 5d5d3c is cmp ecx,ebx", rows[i][2] == "cmp" and rows[i][3] == "ecx, ebx",
    "%s %s" % (rows[i][2], rows[i][3]))
chk("AF5 second byte of 3bcb is cb", rows[i][1][2:4].lower() == "cb", rows[i][1])

w()
w("== F7 CARD CROSS-CHECK ==")
carda = open(ROOT + "/_r293/r293s/cardA/cardA.txt", "r", encoding="utf-8").read()
cardb = open(ROOT + "/_r293/r293s/cardB/cardB.txt", "r", encoding="utf-8").read()
chk("F7 Card A reports 23 PASS", "PASS=23" in carda or "PASS=23" in carda)
chk("F7 Card B reports 30 PASS", "PASS=30" in cardb)
chk("F7 Card A strict census four sites", "0x00490556" in carda and "0x005f1966" in carda)
chk("F7 Card B caller count zero for 5D7F20", "TSV_CALL_OPERAND_COUNT=0" in cardb)
chk("F7 Card B 7EED60 MultiplayerGameMode", "MultiplayerGameMode" in cardb)
chk("F7 Card A bug diagnosed: 7EED60 declared non-vtable", "neither a vtable_va" in carda)

w()
w("SELF-CHECK TOTALS PASS=%d FAIL=%d TOTAL=%d" % (P, F, P + F))
open(OUT, "w", encoding="utf-8", newline="\n").write("\n".join(L) + "\n")
print("PASS=%d FAIL=%d TOTAL=%d -> %s" % (P, F, P + F, OUT))
if F:
    print("\n".join(x for x in L if x.startswith("FAIL")))
