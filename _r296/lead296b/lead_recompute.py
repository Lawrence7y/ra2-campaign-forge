#!/usr/bin/env python3
import hashlib, json, struct, sys
from collections import Counter
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
BIN = ROOT + "/ra2bench/gamemd.exe"
TSV = ROOT + "/_r281_lead/insn.tsv"
SYM = ROOT + "/out/reverse/symbols.json"
CHK = ROOT + "/lead/next_re_20261117_r14/check_disc.py"
OUT = ROOT + "/_r296/lead296b/recompute.txt"
T = 0x7c8e17
B = 0x7c9442
Y = 0x7c8e25
FAKE = 0x7c8e18

def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()

rows = []
insn_by_addr = {}
with open(TSV, encoding="utf-8", errors="replace") as f:
    for lineno, line in enumerate(f, 1):
        p = line.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        a = int(p[0], 16)
        r = (a, bytes.fromhex(p[1]), p[2], p[3], lineno)
        rows.append(r)
        insn_by_addr[a] = r

pe = pefile.PE(BIN)
image_base = pe.OPTIONAL_HEADER.ImageBase
sec = pe.sections[0]
raw = open(BIN, "rb").read()

def va2off(va):
    for s in pe.sections:
        start = image_base + s.VirtualAddress
        if start <= va < start + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + va - start
    raise KeyError(hex(va))

def raw_bytes(va, n):
    o = va2off(va)
    return raw[o:o + n]

def body(start, cap=500):
    out = []
    for r in rows:
        if r[0] < start:
            continue
        out.append(r)
        if r[2] == "ret" or r[2] == "retf" or r[2] == "int3" or len(out) >= cap:
            break
    return out

def body_until_calls(start, marker, cap=500):
    out = []
    hits = 0
    for r in rows:
        if r[0] < start:
            continue
        out.append(r)
        if marker in r[3] and "call" in r[2]:
            hits += 1
            if hits >= 2:
                break
        if len(out) >= cap:
            break
    return out

def call_target(a, b, m):
    if m not in ("call", "jmp") or len(b) != 5 or b[0] not in (0xe8, 0xe9):
        return None
    return a + 5 + struct.unpack("<i", b[1:])[0]

checks = []
def ck(name, ok, detail=""):
    checks.append((name, bool(ok), detail))

# V1-V2 baseline hashes
ck("V1_binary_sha", sha(BIN) == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476", sha(BIN))
ck("V2_tsv_sha", sha(TSV) == "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e", sha(TSV))
# V3 thunk
th = body(T)
th_bytes = b"".join(r[1] for r in th)
ck("V3_thunk_bytes", len(th) == 6 and th_bytes.hex() == "6a01ff742408e8200600005959c3", f"{len(th)} {th_bytes.hex()}")
# V4 bridge no direct call/jmp to body
br = body(B)
br_targets = [call_target(r[0], r[1], r[2]) for r in br]
ck("V4_bridge_no_call_body", len(br) == 16 and Y not in br_targets, f"insns={len(br)} targets={[hex(x) for x in br_targets if x]}")
# V5 body two ebp+18 calls
bd = body_until_calls(Y, "[ebp + 0x18]")
ep = [r[0] for r in bd if "call" in r[2] and "[ebp + 0x18]" in r[3]]
ck("V5_body_two_callback_calls", ep == [0x7c8e62, 0x7c8ea1], f"insns={len(bd)} calls={[hex(x) for x in ep]}")
# V6/V7/V8 setter sites
setter = {}
for st in (0x5d8590, 0x5d8730, 0x5d86cb):
    sb = body(st, 200)
    setter[st] = [(r[0], r[1].hex(), r[2], r[3]) for r in sb if call_target(r[0], r[1], r[2]) == T]
    last = setter[st][-1][0] if setter[st] else st
    setter[st + 1] = [r for r in sb if r[0] <= last][-13:]
ck("V6_derived_call", setter[0x5d8730] and setter[0x5d8730][-1][0] == 0x5d8752, setter[0x5d8730])
ck("V7_base_call", setter[0x5d8590] and setter[0x5d8590][-1][0] == 0x5d85b6, setter[0x5d8590])
ck("V7b_derived_lea", any(r[2] == "lea" and "ebp*4" in r[3] for r in setter[0x5d8731]), [r[1].hex() + " " + r[3] for r in setter[0x5d8731]])
ck("V7c_base_lea", any(r[2] == "lea" and "ebp*4" in r[3] for r in setter[0x5d8591]), [r[1].hex() + " " + r[3] for r in setter[0x5d8591]])
ck("V8_base_alternate_call", any(r[0] == 0x5d8704 for r in setter[0x5d86cb]), setter[0x5d86cb])
# V9 direct caller set and fake
hits = []
fake = 0
for r in rows:
    t = call_target(r[0], r[1], r[2])
    if t == T:
        hits.append(r)
    elif t == FAKE:
        fake += 1
ck("V9_direct_hit_count", len(hits) == 2832, len(hits))
ck("V9b_fake_zero", fake == 0, fake)
site_set = {r[0] for r in hits}
ck("V10_setter_sites_exact", {0x5d85b6, 0x5d8704, 0x5d8752}.issubset(site_set), sorted(x for x in site_set if 0x5d8500 <= x <= 0x5d8800))
# V11/V12 parse card B STEP 3 classifications without trusting summary
resb = open(ROOT + "/_r296/cardB_callers/result.txt", encoding="utf-8", errors="replace").read().splitlines()
src_pairs = []
step4_start = next(i for i, x in enumerate(resb) if x.startswith("=== STEP 4"))
step4_end = next(i for i, x in enumerate(resb) if x.startswith("=== STEP 5"))
imm = []
glo = []
cls_counter = Counter()
for line in resb[step4_start:step4_end]:
    if line.startswith("  IMM "):
        imm.append(line.split(" callers=", 1)[0][5:])
    elif line.startswith("  GLOBAL "):
        glo.append(line.split(" callers=", 1)[0][8:])
    elif line.startswith("CLASS_COUNT ") or line.startswith("  class="):
        cls_counter[line] += 1
ck("V11_imm_distinct", len(imm) == 171, f"distinct={len(imm)}")
ck("V12_global_distinct", len(glo) == 6, f"globals={glo}")
# V13 symbols: immediate candidates never a function entry, hence no name
sym = json.load(open(SYM, encoding="utf-8"))
names = set()
def walk(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if k in ("vfuncs", "functions", "symbols") and isinstance(v, dict):
                for x in v:
                    try:
                        names.add(int(str(x), 16))
                    except Exception:
                        pass
            walk(v)
    elif isinstance(o, list):
        for x in o:
            walk(x)
walk(sym)
imm_as_int = []
for v in imm:
    try:
        imm_as_int.append(int(v, 16) if v.lower().startswith("0x") else int(v))
    except Exception:
        pass
ck("V13_imm_no_symbol", not (set(imm_as_int) & names), f"intersection={[hex(x) for x in set(imm_as_int) & names]}")
# V14 controls in card outputs
resa = open(ROOT + "/_r296/cardA_callback/result.txt", encoding="utf-8", errors="replace").read()
resb_text = "\n".join(resb)
ck("V14_controls", all(x in resa for x in ("POSCTRL_1", "POSCTRL_2", "NEGCTRL", "SELFCHECK cited=105 mismatch=0")) and all(x in resb_text for x in ("POSITIVE_CONTROL", "NEGATIVE_CONTROL", "mismatch_count=0", "SELFCHECK cited_count=36236")), "")
# V15 invariants and gate unchanged
ck("V15_gate_sha", sha(CHK) == "5bec8916326bc873dec3afdbec02ccc769294ba1585a137691964ca8ff62e153", sha(CHK))
r14 = open(ROOT + "/lead/next_re_20261117_r14/R14_COMMON.md", "rb").read()
ck("V15_r14_cr", r14.count(b"\r") == 1081, r14.count(b"\r"))
# V16 controls byte selfcheck on own cited values
all_cited = [T, B, Y, 0x7c946e, 0x7d06e8, 0x5d85b6, 0x5d8704, 0x5d8752, 0x5d85ae, 0x5d874a, 0x7c8e62, 0x7c8ea1]
mis = [hex(a) for a in all_cited if a not in insn_by_addr or raw_bytes(a, len(insn_by_addr[a][1])) != insn_by_addr[a][1]]
ck("V16_byte_selfcheck", not mis, mis)

lines = ["R296 LEAD RULE D RECOMPUTE", "binary=" + sha(BIN), "tsv=" + sha(TSV), "rows=" + str(len(rows))]
for n, ok, d in checks:
    lines.append(("PASS " if ok else "FAIL ") + n + " " + str(d))
lines.append(f"TOTAL {sum(1 for _, ok, _ in checks if ok)}/{len(checks)}")
open(OUT, "w", encoding="utf-8").write("\n".join(lines) + "\n")
print("\n".join(lines))
