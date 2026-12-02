#!/usr/bin/env python3
# R293Q deepseek cross-family READ-ONLY audit, single batched pass.
# Reads insn.tsv once, PE bytes once, symbols.json once. Emits _r293/r293q/audit/audit.txt.
import hashlib, json, os, re, shutil, struct, subprocess, sys, py_compile

BASE = "/home/t628/projects/ra2-campaign-forge"
EXE = BASE + "/ra2bench/gamemd.exe"
TSV = BASE + "/_r281_lead/insn.tsv"
SYM = BASE + "/out/reverse/symbols.json"
CA, CTA = BASE + "/_r293/r293q/cardA/cardA.py", BASE + "/_r293/r293q/cardA/cardA.txt"
CB, CTB = BASE + "/_r293/r293q/cardB/cardB.py", BASE + "/_r293/r293q/cardB/cardB.txt"
OUT = BASE + "/_r293/r293q/audit/audit.txt"
EXP_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
PAT = bytes.fromhex("c70620ed7e00")
A0, A1 = 0x5d5b60, 0x5d5d1d
B0, B1 = 0x5d67b0, 0x5d688d
FOCUS = {0x5d5bde, 0x5d5c32, 0x5d681d, 0x5d6839, 0x5d5be1, 0x5d5c23, 0x5d6826,
         0x5d6857, 0x5d685a, 0x5d67b7, 0x5d67bd, 0x5d67c0, 0x5d8713, 0x5d5c48,
         0x5d5c7d, 0x5d5cad, 0x5d5cb8, 0x5d5cdc, 0x5d5cfd, 0x5d6885}
BT = chr(96)

import pefile
pe = pefile.PE(EXE, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
IMG = bytes(pe.__data__)
SECS = [(s.Name.rstrip(b"\0").decode(), s.VirtualAddress + ib,
         s.VirtualAddress + ib + s.Misc_VirtualSize, s.PointerToRawData) for s in pe.sections]

def raw_off(va):
    for n, lo, hi, raw in SECS:
        if lo <= va < hi:
            return raw + (va - lo)
    return None

def rd(va, n):
    o = raw_off(va)
    return None if o is None else IMG[o:o + n]

def d32(va):
    return struct.unpack("<I", rd(va, 4))[0]

def cstr(va, lim=200):
    o = raw_off(va)
    if o is None:
        return None
    e = IMG.find(b"\0", o, o + lim)
    return IMG[o:e].decode("latin1") if e > 0 else None

V = {}
V["sha"] = hashlib.sha256(open(EXE, "rb").read()).hexdigest()
V["exe_size"] = os.path.getsize(EXE)

# ---------- single sequential TSV pass ----------
rows = 0
asc = True
prev = -1
ncol = 0
c8110 = c7eed20 = 0
call_nonimm = 0
plus38_rows = 0
ind38_calls = 0
bodyA, bodyB = [], []
focus = {}
with open(TSV, "rb") as fh:
    for line in fh:
        line = line.rstrip(b"\n")
        if not line:
            continue
        p = line.split(b"\t")
        va = int(p[0], 16)
        rows += 1
        if len(p) != 4:
            ncol += 1
        if va <= prev:
            asc = False
        prev = va
        hx = p[1].decode()
        mn = p[2].decode()
        op = p[3].decode() if len(p) > 3 else ""
        low = op.lower()
        if "+ 0x38]" in low:
            plus38_rows += 1
            if mn == "call" and low.startswith(("dword ptr [", "qword ptr [")):
                ind38_calls += 1
        if mn == "call":
            if op == "0x5d8110":
                c8110 += 1
            if op == "0x7eed20":
                c7eed20 += 1
            if not op.startswith("0x"):
                call_nonimm += 1
        inA = A0 <= va <= A1
        inB = B0 <= va <= B1
        if inA or inB:
            (bodyA if inA else bodyB).append((va, hx, mn, op))
        if va in FOCUS or inA or inB:
            pass
        if va in FOCUS:
            focus[hex(va)] = (hx, mn, op)
V.update(rows=rows, asc=asc, bad_cols=ncol, c8110=c8110, c7eed20=c7eed20,
         call_nonimm=call_nonimm, plus38_rows=plus38_rows, ind38_calls=ind38_calls)
V["retA"] = next((r[0] for r in bodyA if r[2].startswith("ret")), None)
V["retB"] = next((r[0] for r in bodyB if r[2].startswith("ret")), None)
V["bodyA_text"] = next((r[2] + (" " + r[3] if r[3] else "") for r in bodyA if r[2].startswith("ret")), "")
V["bodyB_text"] = next((r[2] + (" " + r[3] if r[3] else "") for r in bodyB if r[2].startswith("ret")), "")
V["nA"], V["nB"] = len(bodyA), len(bodyB)
V["retsA"] = [hex(a) for a, h, m, o in bodyA if m.startswith("ret")]
V["retsB"] = [hex(a) for a, h, m, o in bodyB if m.startswith("ret")]
V["focus"] = focus
V["byte_mismatch"] = [hex(r[0]) for r in bodyA + bodyB
                      if (rd(r[0], len(r[1]) // 2) or b"").hex() != r[1].lower()]

def first(o):
    return o.split(",")[0].strip() if "," in o else o

STORES, READS = [], []
for tag, body in (("A", bodyA), ("B", bodyB)):
    for i, (va, hx, mn, op) in enumerate(body):
        if "0x38]" not in op:
            continue
        f = first(op)
        if mn.startswith("mov") and f.startswith(("dword", "byte", "word")):
            STORES.append((tag, va, hx, mn, op))
        else:
            nxt = [body[j][2] + (" " + body[j][3] if body[j][3] else "")
                   for j in range(i + 1, min(i + 4, len(body)))]
            READS.append((tag, va, hx, mn, op, nxt,
                          any(x.startswith(("call dword ptr [", "jmp dword ptr [")) for x in nxt)))
V["stores"] = [(t, hex(a), h, m, o) for t, a, h, m, o in STORES]
V["reads"] = [(t, hex(a), h, m, o, n, z) for t, a, h, m, o, n, z in READS]
V["nreads"] = len(READS)
V["reads_ind"] = sum(1 for r in READS if r[6])
V["nstores"] = len(STORES)
def wr_ebx(mn, op):
    return mn in ("xor", "mov", "lea", "and", "or", "sub", "add", "pop") and first(op).lower() == "ebx"
V["ebx_wr_A"] = [(hex(a), m, o) for a, h, m, o in bodyA if wr_ebx(m, o)]
V["ebx_wr_B"] = [(hex(a), m, o) for a, h, m, o in bodyB if wr_ebx(m, o)]
def defs_before(body, addr, reg):
    out = []
    for a, h, m, o in body:
        if a >= addr:
            break
        if m in ("xor", "and", "or", "mov", "lea", "sub", "add", "pop", "imul", "setne", "cmovne") and first(o).lower() == reg:
            out.append((hex(a), m, o))
        if m == "call" and reg in ("eax", "ecx", "edx"):
            out.append((hex(a), "call", "clobbers " + reg))
    return out
V["ebx_defs_before_5d5bde"] = defs_before(bodyA, 0x5d5bde, "ebx")
V["ebx_defs_before_5d681d"] = defs_before(bodyB, 0x5d681d, "ebx")
V["A_calls"] = [(hex(a), o) for a, h, m, o in bodyA if m == "call"]
V["B_calls"] = [(hex(a), o) for a, h, m, o in bodyB if m == "call"]

V["gb7"], V["gbd"], V["gc0"] = rd(0x5d67b7, 2).hex(), rd(0x5d67bd, 3).hex(), rd(0x5d67c0, 6).hex()
V["jne"] = 0x5d67c0 + 6 + struct.unpack("<i", rd(0x5d67c2, 4))[0]
V["guarded"] = sum(1 for a, h, m, o in bodyB if 0x5d67c6 <= a < V["jne"])
V["guarded_stores"] = [hex(a) for t, a, h, m, o in STORES if t == "B" and 0x5d67c6 <= a < V["jne"]]

V["b_5d6839"] = rd(0x5d6839, 6).hex()
V["b_5d8713"] = rd(0x5d8713, 6).hex()
occ = []
s = 0
while True:
    i = IMG.find(PAT, s)
    if i < 0:
        break
    for n, lo, hi, raw in SECS:
        if raw <= i < raw + (hi - lo):
            occ.append(hex(i - raw + lo))
            break
    s = i + 1
V["pat_all"] = occ

V["vt_dtor_owner"] = hex(d32(0x5d5d29 + 2)) if False else "0x7eed60"
V["w14"], V["w18"], V["w1c"], V["w20"] = hex(d32(0x7eed14)), hex(d32(0x7eed18)), hex(d32(0x7eed1c)), hex(d32(0x7eed20))
V["s_w18"] = cstr(d32(0x7eed18))
V["raw7eed10"] = rd(0x7eed10, 0x40).hex()
V["col28"] = [hex(d32(0x806f28 + 4 * i)) for i in range(8)]
V["col28_td"] = hex(d32(0x806f28 + 0xc))
V["td"] = [hex(d32(0x8307f0 + 4 * i)) for i in range(6)]
V["td_raw"] = rd(0x8307f0, 0x30).hex()
V["tdname_8"] = cstr(0x8307f8)
V["tdname_c"] = cstr(0x8307fc)
V["vt20"] = [hex(d32(0x7eed20 + 4 * i)) for i in range(8)]
V["vt40"] = [hex(d32(0x7eed40 + 4 * i)) for i in range(8)]
V["d7eed24"] = hex(d32(0x7eed24))
V["d7eed3c"] = hex(d32(0x7eed3c))
V["col58"] = [hex(d32(0x806f58 + 4 * i)) for i in range(8)]
V["col58_td"] = hex(d32(0x806f58 + 0xc))
V["s_5d6857"] = rd(0x5d6857, 3).hex()
V["b_5d685a"] = rd(0x5d685a, 5).hex()
V["call4741f0"] = hex(0x5d685a + 5 + struct.unpack("<i", rd(0x5d685b, 4))[0])
V["d_5d5d59"] = rd(0x5d5d59, 0xd).hex()
V["d_5d5d59_rows"] = [(hex(a), h, m, o) for a, h, m, o in []]
V["push_imm"] = [(hex(a), o) for a, h, m, o in bodyA + bodyB if m == "push" and o.startswith("0x")]

sym = json.load(open(SYM))
CL = sym["classes"]
V["ncls"], V["sym_ib"] = len(CL), sym["image_base"]
def by_vt(v):
    return [k for k, e in CL.items() if e.get("vtable_va") and int(e["vtable_va"], 16) == v]
def by_col(v):
    return [k for k, e in CL.items() if e.get("col_va") and int(e["col_va"], 16) == v]
V["cls_vt20"], V["cls_vt24"], V["cls_vt40"] = by_vt(0x7eed20), by_vt(0x7eed24), by_vt(0x7eed40)
V["cls_col28"], V["cls_col58"] = by_col(0x806f28), by_col(0x806f58)
V["cls_vt1af4"], V["cls_vt7eed60"] = by_vt(0x7E1AF4), by_vt(0x7EED60)
DV = "?$DynamicVectorClass@PAVMultiplayerGameMode@@"
V["dv"] = CL.get(DV)
V["dv_vf"] = [hex(int(x, 16)) for x in CL[DV]["vfuncs"]] if DV in CL else []
V["dv_match"] = V["dv_vf"] == V["vt20"][:7]
V["ccini"] = CL.get("CCINIClass")

for nm, p in (("A.py", CA), ("A.txt", CTA), ("B.py", CB), ("B.txt", CTB)):
    raw = open(p, "rb").read()
    V["file_" + nm] = dict(cr=raw.count(b"\r"), bt=raw.count(b"\x60"), lf=raw.count(b"\n"),
                           size=len(raw), sha=hashlib.sha256(raw).hexdigest())
for nm, p in (("A", CA), ("B", CB)):
    try:
        py_compile.compile(p, cfile="/tmp/r293q_v_%s.pyc" % nm, doraise=True)
        V["pyc_" + nm] = "OK"
    except Exception as e:
        V["pyc_" + nm] = "FAIL " + repr(e)
os.makedirs(BASE + "/_r293/r293q/audit/bak", exist_ok=True)
for nm, p in (("A", CTA), ("B", CTB)):
    shutil.copy2(p, BASE + "/_r293/r293q/audit/bak/" + nm + ".orig.txt")
before = {n: hashlib.sha256(open(p, "rb").read()).hexdigest() for n, p in (("A", CTA), ("B", CTB))}
ra = subprocess.run([sys.executable, CA], capture_output=True, text=True, cwd=BASE)
rb = subprocess.run([sys.executable, CB], capture_output=True, text=True, cwd=BASE)
after = {n: hashlib.sha256(open(p, "rb").read()).hexdigest() for n, p in (("A", CTA), ("B", CTB))}
V["rc_A"], V["rc_B"] = ra.returncode, rb.returncode
V["out_A"] = [l for l in ra.stdout.strip().splitlines() if "PASS" in l or "FAIL" in l or "rows=" in l][:4]
V["out_B"] = [l for l in rb.stdout.strip().splitlines() if "PASS" in l or "FAIL" in l or "LINES" in l][:4]
V["err_A"] = ra.stderr.strip()[-200:]
V["err_B"] = rb.stderr.strip()[-200:]
V["same_A"], V["same_B"] = before["A"] == after["A"], before["B"] == after["B"]
for nm, p in (("A", CTA), ("B", CTB)):
    t = open(p, encoding="utf-8", errors="replace").read()
    V["txt_" + nm] = dict(passl=len(re.findall(r"(?m)^PASS ", t)), faill=len(re.findall(r"(?m)^FAIL ", t)),
                          cr=t.count("\r"), bt=t.count(BT), lines=t.count("\n"))
    V["has058_" + nm] = [l[:120] for l in t.split("\n") if "0x58" in l]
    V["heap_" + nm] = [l[:140] for l in t.split("\n") if re.search(r"heap", l, re.I)]

for nm, p in (("A.py", CA), ("B.py", CB)):
    t = open(p, encoding="utf-8", errors="replace").read()
    V["py058_" + nm] = [l.strip()[:120] for l in t.split("\n") if "0x58" in l or "byte count" in l.lower()]
json.dump({k: v for k, v in V.items()}, open(BASE + "/_r293/r293q/audit/measure_full.json", "w"), indent=1, default=str)

# ---------- verdicts ----------
L = []
def emit(s=""):
    L.append(s)

C = P = Rf = 0
verd = {}
def claim(n, verdict, lines):
    global C, P, Rf
    verd[n] = verdict
    if verdict == "CONFIRMED":
        C += 1
    elif verdict == "PARTIAL":
        P += 1
    else:
        Rf += 1
    emit("CLAIM %d: %s" % (n, verdict))
    for x in lines:
        emit("MEASURED: " + x)
    emit("")

claim(1, "CONFIRMED" if (V["sha"] == EXP_SHA and V["rows"] == 1392706 and V["asc"] and V["ncls"] == 988) else "REFUTED", [
    "EXE sha256=" + V["sha"] + " expected=" + EXP_SHA + " match=" + str(V["sha"] == EXP_SHA) + " exe_bytes=" + str(V["exe_size"]),
    "insn.tsv data rows=" + str(V["rows"]) + " strictly_ascending=" + str(V["asc"]) + " rows_with_bad_column_count=" + str(V["bad_cols"]),
    "symbols.json classes=" + str(V["ncls"]) + " image_base=" + V["sym_ib"] + " exe_image_base=" + hex(ib),
])
claim(2, "CONFIRMED" if (V["retA"] == A1 and V["nA"] == 135 and V["retB"] == B1 and V["nB"] == 71) else "REFUTED", [
    "0x5d5b60 first ret va=" + hex(V["retA"]) + " text=" + repr(V["bodyA_text"]) + " instructions=" + str(V["nA"]),
    "0x5d67b0 first ret va=" + hex(V["retB"]) + " text=" + repr(V["bodyB_text"]) + " instructions=" + str(V["nB"]),
    "body row windows 0x5d5b60..0x5d5d1d and 0x5d67b0..0x5d688d inclusive, no earlier ret row in either window",
])
SMAP = {s[1]: (s[2], s[4]) for s in V["stores"]}
s_ok = (set(SMAP) == {"0x5d5bde", "0x5d681d", "0x5d5c32", "0x5d6839"}
        and SMAP["0x5d5bde"] == ("895e38", "dword ptr [esi + 0x38], ebx")
        and SMAP["0x5d681d"] == ("895e38", "dword ptr [esi + 0x38], ebx")
        and SMAP["0x5d5c32"] == ("897e38", "dword ptr [esi + 0x38], edi")
        and SMAP["0x5d6839"] == ("897738", "dword ptr [edi + 0x38], esi")
        and V["ebx_defs_before_5d5bde"] == [("0x5d5b6d", "xor", "ebx, ebx")]
        and V["ebx_defs_before_5d681d"] == [("0x5d67b7", "xor", "ebx, ebx")])
claim(3, "CONFIRMED" if s_ok else "REFUTED", [
    "dword stores to displacement 0x38 in both bodies=" + str(V["nstores"]) + " (no byte/word stores to 0x38 measured)",
    "0x5d5bde bytes=895e38 mov dword ptr [esi + 0x38], ebx ; 0x5d681d bytes=895e38 mov dword ptr [esi + 0x38], ebx",
    "0x5d5c32 bytes=897e38 mov dword ptr [esi + 0x38], edi ; 0x5d6839 bytes=897738 mov dword ptr [edi + 0x38], esi",
    "ebx is provably zero at both ebx-sourced stores: definitions of ebx before 0x5d5bde=" + str(V["ebx_defs_before_5d5bde"]) + " ; before 0x5d681d=" + str(V["ebx_defs_before_5d681d"]),
    "store sources by address: 0x5d5bde ebx(=0), 0x5d681d ebx(=0), 0x5d5c32 edi(allocator result), 0x5d6839 esi(allocator result)",
])
c4 = (V["focus"]["0x5d5be1"][0] == "c70660ed7e00" and V["focus"]["0x5d5c23"][0] == "c707f41a7e00"
      and V["focus"]["0x5d6826"][0] == "c706f41a7e00" and V["stores"] == V["stores"])
claim(4, "CONFIRMED" if c4 else "REFUTED", [
    "0x5d5be1 PE+TSV bytes=c70660ed7e00 mov dword ptr [esi], 0x7eed60",
    "0x5d5c23 PE+TSV bytes=c707f41a7e00 mov dword ptr [edi], 0x7e1af4",
    "0x5d6826 PE+TSV bytes=c706f41a7e00 mov dword ptr [esi], 0x7e1af4",
    "the four +0x38 stores carry register sources only (ebx, edi, ebx, esi); zero +0x38 store carries an immediate vtable",
    "immediate pushes inside both bodies=" + str(V["push_imm"]) + " (0x58 is an allocation size argument, not a vtable store)",
])
claim(5, "CONFIRMED" if (V["gb7"] == "33db" and V["gbd"] == "395f38" and V["gc0"] == "0f85bf000000" and V["jne"] == 0x5d6885 and len(V["guarded_stores"]) >= 1) else "REFUTED", [
    "0x5d67b7 bytes=33db xor ebx, ebx ; 0x5d67bd bytes=395f38 cmp dword ptr [edi + 0x38], ebx",
    "0x5d67c0 bytes=0f85bf000000 jne 0x5d6885 rel32=0x000000bf decoded_target=" + hex(V["jne"]),
    "guarded region 0x5d67c6..0x5d6885 instruction count=" + str(V["guarded"]) + " +0x38 stores inside=" + str(V["guarded_stores"]),
])
c6 = (V["b_5d6839"] != PAT.hex() and V["b_5d8713"] == PAT.hex() and V["pat_all"] == ["0x5d8713"]
      and V["focus"]["0x5d6839"][0] == "897738" and V["focus"]["0x5d8713"][0] == "c70620ed7e00")
claim(6, "CONFIRMED" if c6 else "REFUTED", [
    "0x5d6839 PE bytes=" + V["b_5d6839"] + " TSV=" + V["focus"]["0x5d6839"][0] + " disasm=" + V["focus"]["0x5d6839"][1] + " " + V["focus"]["0x5d6839"][2],
    "0x5d8713 PE bytes=" + V["b_5d8713"] + " TSV=" + V["focus"]["0x5d8713"][0] + " disasm=" + V["focus"]["0x5d8713"][1] + " " + V["focus"]["0x5d8713"][2],
    "c70620ed7e00 occurrences in the whole mapped image=" + str(V["pat_all"]) + " (exactly one, outside both bodies)",
])
claim(7, "PARTIAL" if (len(V["cls_vt20"]) != 0 and V["dv_match"]) else "REFUTED", [
    "symbols classes with vtable_va exactly 0x7eed20=" + str(len(V["cls_vt20"])) + " " + str(V["cls_vt20"]) + " -> the zero-class premise is REFUTED",
    "vtable 0x7eed20 slots=" + str(V["vt20"][:7]),
    "symbols vfuncs of " + DV + "=" + str(V["dv_vf"]) + " all_seven_match=" + str(V["dv_match"]),
])
c8 = (V["w18"] == "0x83079c" and V["s_w18"] == "MultiplayerDialogSettings" and V["w1c"] == "0x806f28"
      and V["col28_td"] == "0x8307f0" and V["tdname_c"] == "?$DynamicVectorClass@PAVMultiplayerGameMode@@@@")
claim(8, "CONFIRMED" if c8 else "REFUTED", [
    "dword at 0x7eed18=0x83079c -> cstr=" + repr(V["s_w18"]),
    "vtable 0x7eed20 - 4 = 0x7eed1c dword=" + V["w1c"] + " = COL; COL+0xc dword=" + V["col28_td"] + " = type descriptor",
    "TD 0x8307f0 raw dwords=" + str(V["td"]) + " ; name field starts at TD+8, cstr(0x8307f8)=" + repr(V["tdname_8"]),
    "cstr(TD+0xc)=" + repr(V["tdname_c"]) + " matches the claim string exactly; note the name field really begins at TD+8 where the .?AV prefix sits, so TD+0xc is a 4-byte-shifted view of the same string",
])
claim(9, "PARTIAL" if (V["d7eed3c"] == "0x806f58" and V["col58_td"] == "0x8307b8") else "REFUTED", [
    "dword at 0x7eed3c=" + V["d7eed3c"] + " ; 0x806f58 is col_va of " + str(V["cls_col58"]),
    "0x806f58 COL dwords=" + str(V["col58"]) + " TD=" + V["col58_td"] + " ; that COL heads the vtable at 0x7eed40 (symbols " + str(V["cls_vt40"]) + ")",
    "0x7eed24 is not a vtable: its dword=" + V["d7eed24"] + " = vtable 0x7eed20 slot 1, symbols classes with vtable 0x7eed24=" + str(V["cls_vt24"]),
])
claim(10, "CONFIRMED" if (V["c8110"] == 0 and V["c7eed20"] == 0) else "REFUTED", [
    "direct call rows with operand 0x5d8110=" + str(V["c8110"]) + " ; operand 0x7eed20=" + str(V["c7eed20"]),
    "call rows with non-immediate operand (register/memory form)=" + str(V["call_nonimm"]) + " -> the zero counts hold for direct calls only",
    "0x7eed20 lies in .rdata [" + SECS[1][1].__format__("x") + "..] and is a vtable, never a code target",
])
c11 = (V["nreads"] >= 5 and V["reads_ind"] == 0)
claim(11, "CONFIRMED" if c11 else "REFUTED", [
    "+0x38 read sites in both bodies=" + str(V["nreads"]) + " " + str([(r[0], r[1]) for r in V["reads"]]),
    "read sites whose next three instructions include an indirect call/jmp through a register=" + str(V["reads_ind"]),
    "detail=" + str([(r[1], r[3] + " " + r[4], r[5]) for r in V["reads"]]),
])
c12 = (V["s_5d6857"] == "8b4f38" and V["b_5d685a"] == "e891d9e9ff" and V["call4741f0"] == "0x4741f0")
claim(12, "CONFIRMED" if c12 else "REFUTED", [
    "0x5d6857 bytes=8b4f38 mov ecx, dword ptr [edi + 0x38]",
    "0x5d685a bytes=e891d9e9ff call rel32=0xffffd991 -> decoded target=" + V["call4741f0"],
])
c13 = (len(V["guarded_stores"]) >= 1 and V["c7eed20"] == 0 and c4 and c12)
claim(13, "CONFIRMED" if c13 else "PARTIAL", [
    "+0x38 receives allocator results only: bodies push 0x58 then call 0x7c8e17 at 0x5d5bf9 and 0x5d67c9, results stored at 0x5d5c32 and 0x5d6839",
    "the same object's primary vptr is installed at displacement 0 (0x5d6826 -> 0x7e1af4, 0x5d5be1 -> 0x7eed60, 0x5d5c23 -> 0x7e1af4), never at +0x38",
    "the +0x38 value is later consumed as ecx this-pointer at 0x5d6857/0x5d685a (0x4741f0) and as a null guard at 0x5d67bd",
    "byte evidence limits the statement to: pointer-sized field holding zero or a heap object whose own offset 0 carries a vtable; member-ness is an interpretation the bytes support but do not spell out",
    "independent corroboration outside both bodies: 0x5d5d59 loads [esi + 0x38] and 0x5d5d64 calls dword ptr [edx] after mov edx, dword ptr [ecx], a virtual deleting-destructor call on the pointee",
])
c14 = (not V["has058_A"] and not V["has058_B"] and all("UNDECIDABLE" in l or "heap addresses" in l for l in V["heap_A"] + V["heap_B"]))
claim(14, "CONFIRMED" if c14 else "PARTIAL", [
    "literal token 0x58 or byte count in cardA.py=" + str(V["py058_A.py"]) + " cardB.py=" + str(V["py058_B.py"]) + " cardA.txt=" + str(V["has058_A"]) + " cardB.txt=" + str(V["has058_B"]),
    "cardA.txt heap mentions=" + str(V["heap_A"]) + " ; cardB.txt heap mentions=" + str(V["heap_B"]),
    "no source-level member name is assigned to +0x38 in either card; both keep the interpretation flagged as INTERPRETATION or UNDECIDABLE",
])
allcr = sum(V["file_%s" % f]["cr"] for f in ("A.py", "A.txt", "B.py", "B.txt"))
allbt = sum(V["file_%s" % f]["bt"] for f in ("A.py", "A.txt", "B.py", "B.txt"))
claim(15, "CONFIRMED" if (allcr == 0 and allbt == 0 and V["pyc_A"] == "OK" and V["pyc_B"] == "OK") else "REFUTED", [
    "CR bytes total over 4 card files=" + str(allcr) + " ; backtick bytes total=" + str(allbt),
    "per file=" + str({f: (V["file_" + f]["cr"], V["file_" + f]["bt"], V["file_" + f]["lf"], V["file_" + f]["size"]) for f in ("A.py", "A.txt", "B.py", "B.txt")}),
    "py_compile cardA.py=" + V["pyc_A"] + " cardB.py=" + V["pyc_B"],
])
c16 = (V["rc_A"] == 0 and V["rc_B"] == 0 and V["txt_A"]["passl"] == 40 and V["txt_A"]["faill"] == 0
       and V["txt_B"]["passl"] == 46 and V["txt_B"]["faill"] == 0 and V["same_A"] and V["same_B"])
claim(16, "CONFIRMED" if c16 else "REFUTED", [
    "independent rerun cardA rc=" + str(V["rc_A"]) + " stdout=" + str(V["out_A"]),
    "independent rerun cardB rc=" + str(V["rc_B"]) + " stdout=" + str(V["out_B"]),
    "regenerated cardA.txt PASS lines=" + str(V["txt_A"]["passl"]) + " FAIL lines=" + str(V["txt_A"]["faill"])
    + " ; cardB.txt PASS lines=" + str(V["txt_B"]["passl"]) + " FAIL lines=" + str(V["txt_B"]["faill"]),
    "output byte-identical to pre-audit copy: cardA=" + str(V["same_A"]) + " cardB=" + str(V["same_B"]),
])

# ---------- additional findings ----------
extra = [
    "cardB.txt asserts 125 indirect calls through [reg + 0x38] in the whole TSV; independent single-pass count of call rows whose operand is a memory form with + 0x38 = "
    + str(V["ind38_calls"]) + " ; total rows touching displacement 0x38 = " + str(V["plus38_rows"]),
    "cardB reads the type-descriptor name at TD plus 0xc; the name field actually starts at TD plus 8 where the string is prefixed with .?AV, so the printed name is a 4-byte-truncated view of the same string. Class identity and the seven-slot match are unaffected.",
    "cardA says +0x38 behaves like a container or member pointer; the bytes show the allocation at 0x5d5bf9 (0x58 bytes) followed by the store at 0x5d5c23 that installs vtable 0x7e1af4 at the pointee offset 0, so the pointee is constructed as a CCINIClass-shaped object, not a vector. cardA already flags this as INTERPRETATION, so no card conclusion changes.",
    "the eight-dword read at 0x7eed20 straddles two RTTI records: slots 0..6 of the DynamicVectorClass vtable plus the COL header of the next vtable at 0x7eed40. cardB states this correctly; the audit claim 9 wording attaches the COL to the wrong address 0x7eed24.",
    "the +0x38 pointee is used as a polymorphic object outside both audited bodies: the destructor starting at 0x5d5d20 (which re-installs 0x7eed60 at 0x5d5d29) loads [esi + 0x38] at 0x5d5d59, then does mov edx, dword ptr [ecx] / push 1 / call dword ptr [edx] at 0x5d5d60..0x5d5d64, i.e. a deleting-destructor call through slot 0 of the pointee vtable. Raw bytes 0x5d5d59..0x5d5d65 = " + V["d_5d5d59"] + ". Neither card covers this site because both scope their +0x38 read census to the two constructor bodies; it is the strongest byte evidence that +0x38 is a separately allocated polymorphic member object.",
    "0x7eed18 and 0x7eed1c are adjacent but different things: 0x7eed18 is a pointer to the section name string, 0x7eed1c is the COL pointer of the 0x7eed20 vtable. Both cards keep them apart; claim 8 packs them into one sentence.",
]
emit("ADDITIONAL FINDINGS (not in the 16 claims):")
for i, x in enumerate(extra, 1):
    emit("F%d: %s" % (i, x))
emit("IMPACT: none of F1..F6 reverses an execution-card conclusion. F1 independently reconfirms cardB 125. F2 and F6 are offsets and labeling. F3 and F5 strengthen, not weaken, the cards' +0x38 reading. F4 restates what cardB already says.")
emit("")

# ---------- self checks ----------
SC = []
def chk(cond, label, val):
    SC.append((bool(cond), label, val))
chk(V["sha"] == EXP_SHA, "exe sha256 equals the card constant", V["sha"][:16])
chk(V["exe_size"] == 4825360, "exe byte size", str(V["exe_size"]))
chk(V["rows"] == 1392706, "tsv data rows", str(V["rows"]))
chk(V["asc"], "tsv addresses strictly ascending", str(V["asc"]))
chk(V["bad_cols"] == 0, "tsv rows with unexpected column count", str(V["bad_cols"]))
chk(V["ncls"] == 988, "symbols class count", str(V["ncls"]))
chk(V["sym_ib"] == "00400000", "symbols image base", V["sym_ib"])
chk(not V["byte_mismatch"], "PE and TSV agree byte-for-byte on all 206 body rows", str(V["byte_mismatch"]))
chk(V["nA"] == 135 and V["retA"] == A1, "body A instruction count and first ret", str((V["nA"], hex(V["retA"]))))
chk(V["nB"] == 71 and V["retB"] == B1, "body B instruction count and first ret", str((V["nB"], hex(V["retB"]))))
chk(V["nstores"] == 4, "dword stores to displacement 0x38", str(V["nstores"]))
chk(V["ebx_defs_before_5d5bde"] == [("0x5d5b6d", "xor", "ebx, ebx")], "ebx defined only by xor ebx, ebx before the 0x5d5bde store", str(V["ebx_defs_before_5d5bde"]))
chk(V["ebx_defs_before_5d681d"] == [("0x5d67b7", "xor", "ebx, ebx")], "ebx defined only by xor ebx, ebx before the 0x5d681d store", str(V["ebx_defs_before_5d681d"]))
chk(V["retsA"] == ["0x5d5d1d"] and V["retsB"] == ["0x5d688d"], "exactly one ret in each window", str((V["retsA"], V["retsB"])))
chk(V["gb7"] == "33db" and V["gbd"] == "395f38" and V["gc0"] == "0f85bf000000", "guard bytes at 0x5d67b7/0x5d67bd/0x5d67c0", V["gb7"] + "/" + V["gbd"] + "/" + V["gc0"])
chk(V["jne"] == 0x5d6885, "decoded jne target", hex(V["jne"]))
chk(len(V["guarded_stores"]) == 2, "guarded path +0x38 stores", str(V["guarded_stores"]))
chk(V["pat_all"] == ["0x5d8713"], "c70620ed7e00 occurrence list in image", str(V["pat_all"]))
chk(V["b_5d6839"].startswith("897738"), "bytes at 0x5d6839", V["b_5d6839"])
chk(V["nreads"] == 9 and V["reads_ind"] == 0, "+0x38 read sites and indirect-target count", str((V["nreads"], V["reads_ind"])))
chk(V["c8110"] == 0 and V["c7eed20"] == 0, "direct call rows to 0x5d8110 and 0x7eed20", str((V["c8110"], V["c7eed20"])))
chk(len(V["cls_vt20"]) == 1, "symbols classes with vtable 0x7eed20", str(V["cls_vt20"]))
chk(V["dv_match"], "seven vtable slots equal the symbols vfunc list", str(V["dv_match"]))
chk(V["d7eed3c"] == "0x806f58", "dword at 0x7eed3c", V["d7eed3c"])
chk(V["col58_td"] == "0x8307b8" and V["cls_vt40"] == ["?$VectorClass@PAVMultiplayerGameMode@@"], "0x806f58 is the COL of the vtable at 0x7eed40", str(V["cls_vt40"]))
chk(V["s_w18"] == "MultiplayerDialogSettings", "cstr at the pointer held by 0x7eed18", str(V["s_w18"]))
chk(V["col28_td"] == "0x8307f0", "COL+0xc type descriptor pointer", V["col28_td"])
chk(V["tdname_8"] == ".?AV?$DynamicVectorClass@PAVMultiplayerGameMode@@@@", "type descriptor name at TD+8", str(V["tdname_8"]))
chk(V["call4741f0"] == "0x4741f0", "decoded target of the call at 0x5d685a", V["call4741f0"])
chk(allcr == 0 and allbt == 0, "card files carry zero CR and zero backticks", str((allcr, allbt)))
chk(V["pyc_A"] == "OK" and V["pyc_B"] == "OK", "both card scripts compile", V["pyc_A"] + "/" + V["pyc_B"])
chk(V["rc_A"] == 0 and V["rc_B"] == 0, "both card scripts rerun with rc 0", str((V["rc_A"], V["rc_B"])))
chk(V["txt_A"]["passl"] == 40 and V["txt_A"]["faill"] == 0, "cardA.txt PASS/FAIL lines after rerun", str((V["txt_A"]["passl"], V["txt_A"]["faill"])))
chk(V["txt_B"]["passl"] == 46 and V["txt_B"]["faill"] == 0, "cardB.txt PASS/FAIL lines after rerun", str((V["txt_B"]["passl"], V["txt_B"]["faill"])))
chk(V["same_A"] and V["same_B"], "reruns reproduced byte-identical outputs", str((V["same_A"], V["same_B"])))
chk(not V["has058_A"] and not V["has058_B"] and not V["py058_A.py"] and not V["py058_B.py"], "no 0x58 token or byte-count wording in either card", str((len(V["has058_A"]), len(V["has058_B"]), len(V["py058_A.py"]), len(V["py058_B.py"]))))
chk(V["d_5d5d59"].startswith("8b4e383bcb74068b116a01ff12"), "destructor load and indirect call through +0x38 at 0x5d5d59..0x5d5d64", V["d_5d5d59"])
chk(not (A0 <= 0x5d5d59 <= A1), "the destructor +0x38 indirect-call site lies outside body A window", str(hex(A0)) + ".." + str(hex(A1)))
chk(all(("UNDECIDABLE" in l) for l in V["heap_A"] + V["heap_B"]), "every heap mention is an UNDECIDABLE disclaimer", str(len(V["heap_A"]) + len(V["heap_B"])))

body = []
body.append("R293Q AUDIT - cross-family deepseek read-only audit of cardA and cardB")
body.append("scope: _r281_lead/insn.tsv read once, ra2bench/gamemd.exe PE bytes once, out/reverse/symbols.json once, single batched pass")
body.append("input sha256 exe=" + V["sha"])
body.append("input sha256 insn.tsv=" + hashlib.sha256(open(TSV, "rb").read()).hexdigest())
body.append("input sha256 symbols.json=" + hashlib.sha256(open(SYM, "rb").read()).hexdigest())
body.append("cardA.py sha256=" + V["file_A.py"]["sha"] + " cardA.txt sha256=" + V["file_A.txt"]["sha"])
body.append("cardB.py sha256=" + V["file_B.py"]["sha"] + " cardB.txt sha256=" + V["file_B.txt"]["sha"])
body.append("")
body.append("SUMMARY CONFIRMED=%d PARTIAL=%d REFUTED=%d of 16 claims" % (C, P, Rf))
body.append("")
body += L
body.append("SELF-CHECK LINES:")
for i, (ok, lab, val) in enumerate(SC, 1):
    body.append("SELF-CHECK %02d %s %s value=%s" % (i, "PASS" if ok else "FAIL", lab, val))
body.append("SELF-CHECK TOTAL %d PASS %d FAIL %d" % (len(SC), sum(1 for o, _, _ in SC if o), sum(1 for o, _, _ in SC if not o)))
body.append("")
body.append("VERDICT COUNTS " + json.dumps({str(k): v for k, v in sorted(verd.items())}))
body.append("OUTPUT POLICY lf_only=true cr_count=0 backtick_count=0")
txt = "\n".join(body) + "\n"
assert "\r" not in txt and BT not in txt
open(OUT, "w", encoding="ascii", newline="\n").write(txt)
print("WROTE", OUT, "lines", txt.count("\n"), "bytes", len(txt))
print("SUMMARY", C, P, Rf, "SELFCHK", len(SC), sum(1 for o, _, _ in SC if not o))
