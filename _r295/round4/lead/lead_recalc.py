#!/usr/bin/env python3
# Lead independent recalc for R295 round4. One run, all numbers, PE + corpus only.
import hashlib, re, sys
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
PE = ROOT + "/ra2bench/gamemd.exe"
CORPUS = ROOT + "/_r281_lead/insn.tsv"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_CORPUS = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"

def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

results = []
def chk(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print(("PASS" if ok else "FAIL"), name, detail)

pe_sha = sha(PE)
co_sha = sha(CORPUS)
chk("PE sha256", pe_sha == EXP_PE, pe_sha)
chk("corpus sha256", co_sha == EXP_CORPUS, co_sha)

rows = []
with open(CORPUS) as f:
    for ln, line in enumerate(f, 1):
        p = line.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        rows.append((ln, int(p[0], 16), p[1], p[2].upper(), p[3]))
chk("corpus lines", len(rows) == 1392706, str(len(rows)))

pe = pefile.PE(PE)
ib = pe.OPTIONAL_HEADER.ImageBase
def rd(va, n):
    return pe.get_data(va - ib, n)
def s(va):
    return rd(va, 32).split(b"\0", 1)[0].decode("ascii", "replace")

WLO, WHI = 0x5d7ce0, 0x5d7e49
win = [r for r in rows if WLO <= r[1] <= WHI]
chk("window lines", len(win) == 89, str(len(win)))

# direct E8 edges by target, corpus-wide
edges = {}
for ln, va, b, m, o in rows:
    if m != "CALL" or not o.startswith("0x"):
        continue
    try:
        t = int(o, 16)
    except ValueError:
        continue
    edges.setdefault(t, []).append(va)

callers = edges.get(0x5d7590, [])
exp_callers = [0x5d7d5a, 0x5d7d86, 0x5d7db2, 0x5d7dde, 0x5d7e0a, 0x5d7e36]
chk("six 0x5d7590 callers", callers == exp_callers, " ".join(hex(x) for x in callers))
chk("callers in window", all(WLO <= x <= WHI for x in callers), "")

for tgt in (0x7b4630, 0x7b46f0):
    hits = [va for va in edges.get(tgt, []) if WLO <= va <= WHI]
    chk("window calls to %x" % tgt, len(hits) == 6, " ".join(hex(x) for x in hits))

lits, vts = [], []
for r in win:
    ln, va, b, m, o = r
    if m == "PUSH" and (o.startswith("0x830b") or o.startswith("0x830c")):
        lits.append((va, int(o, 16)))
    mm = re.match(r"dword ptr \[esp \+ 0x([0-9a-f]+)\], 0x([0-9a-f]+)$", o)
    if m == "MOV" and mm and 0x7eee80 <= int(mm.group(2), 16) <= 0x7eeebc:
        vts.append((va, int(mm.group(1), 16), int(mm.group(2), 16)))

exp_lits = [0x830c00, 0x830bf4, 0x830bec, 0x830be4, 0x830bd8, 0x830bcc]
exp_vts = [0x7eeebc, 0x7eeeb0, 0x7eeea4, 0x7eee98, 0x7eee8c, 0x7eee80]
chk("six descending labels", [v for _, v in lits] == exp_lits, " ".join(hex(v) for _, v in lits))
chk("six descending vtables", [v for _, _, v in vts] == exp_vts, " ".join(hex(v) for _, _, v in vts))
chk("label deltas", [a - b for a, b in zip(exp_lits, exp_lits[1:])] == [12, 8, 8, 12, 12], "")
chk("vtable deltas", [a - b for a, b in zip(exp_vts, exp_vts[1:])] == [12] * 5, "")

labels = [s(v) for _, v in lits]
chk("label strings", labels == ["Battle", "ManBattle", "Siege", "Unholy", "FreeForAll", "Cooperative"], str(labels))
chk("0x830bf0 interior", s(0x830bf0) == "e" and rd(0x830be4, 8) == b"Unholy\0\0", repr(rd(0x830be4, 8)))

slot0, slot1 = [], []
exp0 = [0x5d7ff0, 0x5d8010, 0x5d8030, 0x5d8050, 0x5d8070, 0x5d8090]
exp1 = [0x5d8170, 0x5d81b0, 0x5d81f0, 0x5d8230, 0x5d8270, 0x5d82b0]
for va in exp_vts:
    d = rd(va, 12)
    a, b = int.from_bytes(d[:4], "little"), int.from_bytes(d[4:8], "little")
    slot0.append(a)
    slot1.append(b)
chk("slot0 sequence", slot0 == exp0, " ".join(hex(x) for x in slot0))
chk("slot1 sequence", slot1 == exp1, " ".join(hex(x) for x in slot1))
chk("slot0 distinct", len(set(slot0)) == 6, "")
chk("slot1 distinct", len(set(slot1)) == 6, "")

# triples: for each caller, find preceding 7b4630 and following 7b46f0 inside window
triples = []
for c in exp_callers:
    pre = [va for ln, va, b, m, o in win if va < c and o == "0x7b4630"]
    post = [va for ln, va, b, m, o in win if va > c and o == "0x7b46f0"]
    triples.append((pre[-1] if pre else None, c, post[0] if post else None))
chk("six triples ordered", len(triples) == 6 and all(a and b for a, _, b in triples), str(triples))
chk("triple body stride", [t[1] - t[0] for t in triples] == [13] * 6, "")

# negative controls
chk("fabricated caller empty", not any(va == 0x12345670 for _, va, _, _, _ in rows), "")
chk("fabricated label empty", not any(va == 0x12345678 for _, va, _, _, _ in rows), "")
chk("fabricated vtable no store", not any(o.endswith(", 0x7eeec0") for _, _, _, m, o in win if m == "MOV"), "")
chk("fabricated target no edge", 0x5d7591 not in edges, "")

# T1 structural nuance: check offsets per triple
import re as _re
t1_offsets = []
for (va, lit) in [lits[0]]:
    # find mov immediate store after push and before 0x7b4630 call
    sub = [r for r in win if va <= r[1] <= 0x5d7d5a]
    store = [r for r in sub if r[3] == "MOV" and _re.search(r"\[esp \+ 0x([0-9a-f]+)\], 0x7eee", r[4])]
    lea_edx = [r for r in sub if r[3] == "LEA" and r[4].startswith("edx, [esp + 0x")]
    lea_ecx = [r for r in sub if r[3] == "LEA" and r[4].startswith("ecx, [esp + 0x")]
    store_off = int(_re.search(r"\[esp \+ 0x([0-9a-f]+)\]", store[0][4]).group(1), 16) if store else None
    edx_off = int(_re.search(r"0x([0-9a-f]+)\]", lea_edx[0][4]).group(1), 16) if lea_edx else None
    ecx_off = int(_re.search(r"0x([0-9a-f]+)\]", lea_ecx[0][4]).group(1), 16) if lea_ecx else None
    t1_offsets = (store_off, edx_off, ecx_off)
chk("T1 store/edx/ecx offsets", t1_offsets == (0x10, 0xc, 0xc), str(t1_offsets))
chk("T1 edx differs from store slot", t1_offsets[1] != t1_offsets[0], "")
# interior pointer check for 0x830bf0
chk("0x830bf0 interior of Siege", rd(0x830bec, 10) == b"Siege\0\0\0Ma" and rd(0x830bf0, 2) == b"e\0", repr(rd(0x830bec, 10)))

bad = [n for n, ok, _ in results if not ok]
print("TOTAL", len(results), "PASS", len(results) - len(bad), "FAIL", len(bad))
print("DONE")
sys.exit(1 if bad else 0)
