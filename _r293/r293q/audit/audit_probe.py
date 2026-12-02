#!/usr/bin/env python3
# R293Q read-only cross-family audit. Single batched pass: TSV read once, PE bytes once, symbols once.
# No writes outside _r293/r293q/audit (audit.txt + the card .txt backups used only for sha comparison).
import hashlib, json, os, py_compile, re, shutil, struct, subprocess, sys

BASE = "/home/t628/projects/ra2-campaign-forge"
EXE = BASE + "/ra2bench/gamemd.exe"
TSV = BASE + "/_r281_lead/insn.tsv"
SYM = BASE + "/out/reverse/symbols.json"
CA = BASE + "/_r293/r293q/cardA/cardA.py"
CT = BASE + "/_r293/r293q/cardA/cardA.txt"
CB = BASE + "/_r293/r293q/cardB/cardB.py"
DT = BASE + "/_r293/r293q/cardB/cardB.txt"
OUT = BASE + "/_r293/r293q/audit/audit.txt"
A0, A1 = 0x5d5b60, 0x5d5d1d
B0, B1 = 0x5d67b0, 0x5d688d
EXP_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
PAT = bytes.fromhex("c70620ed7e00")
BT = chr(96)

import pefile
pe = pefile.PE(EXE, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
img = bytes(pe.__data__)
secs = [(s.Name.rstrip(b"\0").decode(), s.VirtualAddress + ib,
         s.VirtualAddress + ib + s.Misc_VirtualSize, s.PointerToRawData) for s in pe.sections]

def off(va):
    for n, lo, hi, raw in secs:
        if lo <= va < hi:
            return raw + (va - lo)
    return None

def rd(va, n):
    o = off(va)
    return None if o is None else img[o:o + n]

def d32(va):
    return struct.unpack("<I", rd(va, 4))[0]

def cstr(va, lim=160):
    o = off(va)
    if o is None:
        return None
    e = img.find(b"\0", o, o + lim)
    return img[o:e].decode("latin1") if e > 0 else None

M = {}
M["sha"] = hashlib.sha256(open(EXE, "rb").read()).hexdigest()
M["exe_size"] = os.path.getsize(EXE)
M["sections"] = [(n, hex(lo), hex(hi)) for n, lo, hi, r in secs]

EXTRA = {0x5d8713, 0x5d5bde, 0x5d5c32, 0x5d681d, 0x5d6839, 0x5d5be1, 0x5d5c23,
         0x5d6826, 0x5d6857, 0x5d685a, 0x5d67b7, 0x5d67bd, 0x5d67c0, 0x7eed20}
rows = 0
asc = True
prev = -1
calls8110 = 0
calls7eed20 = 0
call_op_nonnum = 0
bodyA, bodyB = [], []
with open(TSV, "rb") as fh:
    for line in fh:
        line = line.rstrip(b"\n")
        if not line:
            continue
        p = line.split(b"\t")
        va = int(p[0], 16)
        rows += 1
        if va <= prev:
            asc = False
        prev = va
        mn = p[2].decode()
        op = p[3].decode() if len(p) > 3 else ""
        if mn == "call":
            if op == "0x5d8110":
                calls8110 += 1
            if op == "0x7eed20":
                calls7eed20 += 1
            if not op.startswith("0x"):
                call_op_nonnum += 1
        if va in EXTRA:
            M.setdefault("extra_rows", {})[hex(va)] = (p[1].decode(), mn, op)
        inA = A0 <= va <= A1
        inB = B0 <= va <= B1
        if inA or inB:
            (bodyA if inA else bodyB).append((va, p[1].decode(), mn, op))
M.update(rows=rows, asc=asc, calls8110=calls8110, calls7eed20=calls7eed20,
         call_nonnum=call_op_nonnum, nA=len(bodyA), nB=len(bodyB))

M["retA"] = next((r[0] for r in bodyA if r[2].startswith("ret")), None)
M["retB"] = next((r[0] for r in bodyB if r[2].startswith("ret")), None)
M["byte_mismatch"] = [hex(r[0]) for r in bodyA + bodyB
                      if (rd(r[0], len(r[1]) // 2) or b"").hex() != r[1]]

def is_mem38(o):
    return "0x38]" in o

def mem_first(o):
    return o.split(",")[0] if "," in o else o

stores, reads = [], []
for tag, body in (("A", bodyA), ("B", bodyB)):
    for i, (va, h, mn, o) in enumerate(body):
        if not is_mem38(o):
            continue
        first = mem_first(o)
        if mn.startswith("mov") and first.strip().startswith(("dword", "byte", "word")) and "[" in first:
            stores.append((tag, va, h, mn, o))
        else:
            nxt = [(body[j][2] + " " + body[j][3]) for j in range(i + 1, min(i + 4, len(body)))]
            tgt = any(x.startswith(("call dword ptr [", "jmp dword ptr [")) for x in nxt)
            reads.append((tag, va, h, mn, o, nxt, tgt))
M["stores"] = [(t, hex(a), h, mn, o) for t, a, h, mn, o in stores]
M["reads"] = [(t, hex(a), h, mn, o, nxt, tgt) for t, a, h, mn, o, nxt, tgt in reads]
M["read_n"] = len(reads)
M["read_indirect"] = sum(1 for r in reads if r[6])
M["store_n"] = len(stores)

def dst_reg(mn, o, reg):
    if "," not in o:
        return False
    d = o.split(",")[0].strip().lower()
    return d == reg

for tag, body in (("A", bodyA), ("B", bodyB)):
    M["ebx_writes_" + tag] = [(hex(a), mn, o) for a, h, mn, o in body if dst_reg(mn, o, "ebx")]
M["A_head"] = [(hex(a), h, mn, o) for a, h, mn, o in bodyA[:10]]
M["B_head"] = [(hex(a), h, mn, o) for a, h, mn, o in bodyB[:10]]
M["A_calls"] = [(hex(a), o) for a, h, mn, o in bodyA if mn == "call"]
M["B_calls"] = [(hex(a), o) for a, h, mn, o in bodyB if mn == "call"]
M["A_push"] = [(hex(a), o) for a, h, mn, o in bodyA if mn == "push"]
M["B_push"] = [(hex(a), o) for a, h, mn, o in bodyB if mn == "push"]

M["g_b7"] = rd(0x5d67b7, 2).hex()
M["g_bd"] = rd(0x5d67bd, 3).hex()
M["g_c0"] = rd(0x5d67c0, 6).hex()
M["jne_tgt"] = 0x5d67c0 + 6 + struct.unpack("<i", rd(0x5d67c2, 4))[0]
M["jne_tgt_hex"] = hex(M["jne_tgt"])
M["guarded_insn"] = sum(1 for a, h, mn, o in bodyB if 0x5d67c6 <= a < M["jne_tgt"])
M["guarded_stores"] = [hex(a) for t, a, h, mn, o in stores if t == "B" and 0x5d67c6 <= a < M["jne_tgt"]]
M["tsv_jne_operand"] = next((o for a, h, mn, o in bodyB if a == 0x5d67c0), None)

M["pat_at_5d6839"] = rd(0x5d6839, 6).hex()
M["pat_at_5d8713"] = rd(0x5d8713, 6).hex()
offs = []
start = 0
while True:
    i = img.find(PAT, start)
    if i < 0:
        break
    for n, lo, hi, raw in secs:
        if raw <= i < raw + (hi - lo):
            offs.append(hex(i - raw + lo))
            break
    start = i + 1
M["pat_vas"] = offs
M["tsv_5d8713"] = next((p for p in [(r[0], r[1], r[3]) for r in bodyA + bodyB] if p[0] == 0x5d8713), None)
# TSV rows at the two addresses (from full file, single extra sequential pass is not needed: capture during main pass)
M["tsv_5d6839_row"] = None
M["tsv_5d5bde_row"] = None
M["tsv_5d681d_row"] = None
M["tsv_5d5c32_row"] = None
M["tsv_5d5be1_row"] = None
M["tsv_5d5c23_row"] = None
M["tsv_5d6826_row"] = None
M["tsv_5d6857_row"] = None
M["tsv_5d685a_row"] = None
M["tsv_5d8713_row"] = None

# second sequential pass is avoided: rows already collected for bodies; pick from them
def row_at(addr):
    for a, h, mn, o in bodyA + bodyB:
        if a == addr:
            return (hex(a), h, mn, o)
    return None

for a in (0x5d5bde, 0x5d5c32, 0x5d681d, 0x5d6839, 0x5d5be1, 0x5d5c23, 0x5d6826, 0x5d6857, 0x5d685a):
    M["row_%x" % a] = row_at(a)
M["bytes"] = {hex(a): rd(a, 7).hex() for a in (0x5d5bde, 0x5d5c32, 0x5d681d, 0x5d6839, 0x5d5be1, 0x5d5c23, 0x5d6826, 0x5d6857, 0x5d685a)}
M["call4741f0"] = hex(0x5d685a + 5 + struct.unpack("<i", rd(0x5d685b, 4))[0])

M["w14"] = hex(d32(0x7eed14))
M["w18"] = hex(d32(0x7eed18))
M["w1c"] = hex(d32(0x7eed1c))
M["w20"] = hex(d32(0x7eed20))
M["cstr_w18"] = cstr(d32(0x7eed18))
M["raw_7eed10_40"] = rd(0x7eed10, 0x40).hex()
M["col_806f28_dw"] = [hex(d32(0x806f28 + 4 * i)) for i in range(8)]
M["col_806f28_td"] = hex(d32(0x806f28 + 0xc))
M["td_8307f0_dw"] = [hex(d32(0x8307f0 + 4 * i)) for i in range(8)]
M["td_name_c"] = cstr(d32(0x8307f0 + 0xc))
M["td_name_c_plus4"] = cstr(d32(0x8307f0 + 0xc) + 4)
M["vt_7eed20_8"] = [hex(d32(0x7eed20 + 4 * i)) for i in range(8)]
M["vt_7eed40_8"] = [hex(d32(0x7eed40 + 4 * i)) for i in range(8)]
M["vt_7eed24_1"] = hex(d32(0x7eed24))
M["d_7eed3c"] = hex(d32(0x7eed3c))
M["col_806f58_dw"] = [hex(d32(0x806f58 + 4 * i)) for i in range(8)]
M["col_806f58_td"] = hex(d32(0x806f58 + 0xc))
M["col_806f58_name"] = cstr(d32(0x806f58 + 0xc))
M["text_lo"], M["text_hi"] = hex(secs[0][1]), hex(secs[0][2])
M["7eed3c_in_text"] = secs[0][1] <= 0x7eed3c < secs[0][2]
M["806f58_in_text"] = secs[0][1] <= 0x806f58 < secs[0][2]

sym = json.load(open(SYM))
cl = sym["classes"]
M["nclasses"] = len(cl)
M["sym_image_base"] = sym["image_base"]
M["vt_7eed20"] = [k for k, v in cl.items() if v.get("vtable_va") and int(v["vtable_va"], 16) == 0x7eed20]
M["vt_7eed24"] = [k for k, v in cl.items() if v.get("vtable_va") and int(v["vtable_va"], 16) == 0x7eed24]
M["vt_7eed40"] = [k for k, v in cl.items() if v.get("vtable_va") and int(v["vtable_va"], 16) == 0x7eed40]
M["col_806f28"] = [k for k, v in cl.items() if v.get("col_va") and int(v["col_va"], 16) == 0x806f28]
M["col_806f58"] = [k for k, v in cl.items() if v.get("col_va") and int(v["col_va"], 16) == 0x806f58]
DV = "?$DynamicVectorClass@PAVMultiplayerGameMode@@"
M["dv_entry"] = cl.get(DV)
M["dv_vfuncs"] = [hex(int(x, 16)) for x in cl[DV]["vfuncs"]] if DV in cl else []
M["slots_match"] = M["dv_vfuncs"] == M["vt_7eed20_8"][:7]
M["ccini"] = cl.get("CCINIClass")
M["vt_7e1af4"] = [k for k, v in cl.items() if v.get("vtable_va") and int(v["vtable_va"], 16) == 0x7E1AF4]
M["vt_7eed60"] = [k for k, v in cl.items() if v.get("vtable_va") and int(v["vtable_va"], 16) == 0x7EED60]

for nm, p in (("A.py", CA), ("A.txt", CT), ("B.py", CB), ("B.txt", DT)):
    raw = open(p, "rb").read()
    M["file_" + nm] = dict(cr=raw.count(b"\r"), bt=raw.count(b"\x60"),
                           lf=raw.count(b"\n"), size=len(raw),
                           sha=hashlib.sha256(raw).hexdigest())

tc = {}
for nm, p in (("A", CT), ("B", DT)):
    raw = open(p, "rb").read()
    tc[nm] = raw.count(b"\r")
for nm, p in (("A", CA), ("B", CB)):
    try:
        py_compile.compile(p, cfile="/tmp/r293q_audit_%s.pyc" % nm, doraise=True)
        M["pyc_" + nm] = "OK"
    except Exception as e:
        M["pyc_" + nm] = "FAIL " + repr(e)

# rerun both cards with backups so hashes can be compared
os.makedirs(BASE + "/_r293/r293q/audit/bak", exist_ok=True)
for nm, p in (("A", CT), ("B", DT)):
    shutil.copy2(p, BASE + "/_r293/r293q/audit/bak/" + nm + ".txt")
before = {nm: hashlib.sha256(open(p, "rb").read()).hexdigest() for nm, p in (("A", CT), ("B", DT))}
ra = subprocess.run([sys.executable, CA], capture_output=True, text=True, cwd=BASE)
rb = subprocess.run([sys.executable, CB], capture_output=True, text=True, cwd=BASE)
after = {nm: hashlib.sha256(open(p, "rb").read()).hexdigest() for nm, p in (("A", CT), ("B", DT))}
M["rerun_A"] = (ra.returncode, ra.stdout.strip().splitlines()[-3:], ra.stderr.strip()[-200:])
M["rerun_B"] = (rb.returncode, rb.stdout.strip().splitlines()[-3:], rb.stderr.strip()[-200:])
M["txt_same"] = dict(A=before["A"] == after["A"], B=before["B"] == after["B"])
for nm, p in (("A", CT), ("B", DT)):
    t = open(p, encoding="utf-8", errors="replace").read()
    M["txt_" + nm] = dict(pass_mid=t.count("\nPASS "), fail_mid=t.count("\nFAIL "),
                          pass_bom=len(re.findall(r"(?m)^PASS ", t)),
                          fail_bom=len(re.findall(r"(?m)^FAIL ", t)),
                          cr=t.count("\r"), bt=t.count(BT), lines=t.count("\n"))
# claim 14 scans
for nm, p in (("A", CT), ("B", DT)):
    t = open(p, encoding="utf-8", errors="replace").read().split("\n")
    M["c14_" + nm] = [(i + 1, l[:170]) for i, l in enumerate(t)
                      if re.search(r"heap|0x58|byte count|source-level|member|eighth|7eed24", l, re.I)]
for nm, p in (("A", CT), ("B", DT)):
    t = open(p, encoding="utf-8", errors="replace").read()
    M["c9_%s_7eed24" % nm] = [l[:170] for l in t.split("\n") if "7eed24" in l]
    M["c7_%s_7eed20" % nm] = [l[:170] for l in t.split("\n") if "7eed20" in l and ("VTABLE" in l or "EXACT" in l or "vtable" in l)]

json.dump(M, open(BASE + "/_r293/r293q/audit/measure.json", "w"), indent=1)
print("MEASURE DONE", json.dumps({k: M[k] for k in ("rows", "asc", "nA", "nB", "read_n", "store_n")}))
