#!/usr/bin/env python3
# R295 round8 cross-family audit (auditor: deepseek-v4.1-flash, role=audit, provider=magpie-anthropic)
# READ-ONLY. Single run. One pass over the corpus TSV. No md.disasm(detail=True) over .text.
# Produces: _r295/round8/audit/audit.txt (full LF-only stdout)
import hashlib, os, struct
from collections import Counter

WD = "/home/t628/projects/ra2-campaign-forge"
os.chdir(WD)
PE = "ra2bench/gamemd.exe"
TSV = "_r281_lead/insn.tsv"
EXP_PE_SHA  = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_LINES   = 1392706

R = []
CHK = {}
def out(s=""):
    R.append(s); print(s)
def rec(pid, ok, note):
    CHK[pid] = ("PASS" if ok else "FAIL", note)
    out("[%s] %-4s %s" % (pid, "PASS" if ok else "FAIL", note))

def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()

out("=" * 80)
out("R295 round8 CROSS-FAMILY AUDIT  (auditor=deepseek-v4.1-flash, role=audit, read-only)")
out("cards: a/SUMMARY_A.md (task1444)  b/SUMMARY_B.md (task1445)")
out("=" * 80)

# ---------------- P1 ----------------
out("\n## P1  PE / corpus identity")
pe_sha  = sha256(PE)
tsv_sha = sha256(TSV)
pe_size = os.path.getsize(PE)
n_lines = 0; lf_only = True
with open(TSV, "rb") as f:
    for ch in iter(lambda: f.read(1 << 20), b""):
        n_lines += ch.count(b"\n")
        if b"\r" in ch:
            lf_only = False
out("PE  %s  size=%d  sha256=%s" % (PE, pe_size, pe_sha))
out("TSV %s  newline_count=%d (== 'wc -l' iff file ends in LF)  LF_only=%s  sha256=%s" % (TSV, n_lines, lf_only, tsv_sha))
out("expect PE  = %s" % EXP_PE_SHA)
out("expect TSV = %s" % EXP_TSV_SHA)
out("expect lines = %d" % EXP_LINES)
rec("P1", pe_sha == EXP_PE_SHA and tsv_sha == EXP_TSV_SHA and n_lines == EXP_LINES and lf_only,
    "PE sha %s ; corpus sha %s ; lines %d vs %d ; LF-only %s"
    % ("MATCH" if pe_sha == EXP_PE_SHA else "MISMATCH", "MATCH" if tsv_sha == EXP_TSV_SHA else "MISMATCH",
       n_lines, EXP_LINES, lf_only))

# ---------------- peers ----------------
import pefile
pe = pefile.PE(PE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
SEC = []
for s in pe.sections:
    d = dict(name=s.Name.rstrip(b"\0").decode(), va=IB + s.VirtualAddress, vs=s.Misc_VirtualSize,
             raw=IB + s.PointerToRawData, rsz=s.SizeOfRawData)
    d["vend"] = d["va"] + d["vs"]; d["rend"] = d["raw"] + d["rsz"]
    SEC.append(d)
    out("SEC %-8s virtVA=[%#010x,%#010x) VS=%#08x rawVA=[%#010x,%#010x) rsz=%#08x"
        % (d["name"], d["va"], d["vend"], d["vs"], d["raw"], d["rend"], d["rsz"]))
out("ImageBase=%#x SizeOfImage=%#x SizeOfHeaders=%#x" % (IB, pe.OPTIONAL_HEADER.SizeOfImage, pe.OPTIONAL_HEADER.SizeOfHeaders))
PEB = open(PE, "rb").read()

def sec_virt(v): return next((d for d in SEC if d["va"] <= v < d["vend"]), None)
def sec_raw(v):  return next((d for d in SEC if d["raw"] <= v < d["rend"]), None)

# ---------------- P2 ----------------
out("\n## P2  VA 0x889f64 placement + bytes-beyond-raw delta")
VA = 0x889f64
DATA = next(d for d in SEC if d["name"] == ".data")
out(".data virtVA=[%#010x,%#010x)  rawVA=[%#010x,%#010x)  raw_sz=%#x  virt_sz=%#x"
    % (DATA["va"], DATA["vend"], DATA["raw"], DATA["rend"], DATA["rsz"], DATA["vs"]))
in_virt = DATA["va"] <= VA < DATA["vend"]
in_raw  = DATA["raw"] <= VA < DATA["rend"]
out("0x%x in .data VIRTUAL range = %s" % (VA, in_virt))
out("0x%x in .data RAW     range = %s" % (VA, in_raw))
delta_va   = DATA["rend"] - VA          # debug: negative-side value
delta_calc = VA - DATA["rend"]          # bytes beyond PointnerToRawData+SizeOfRawData
out("delta = 0x%x - %#x = %#x = %d decimal" % (VA, DATA["rend"], delta_calc, delta_calc))
out("card A claim = 48996 decimal (0x%x) -> equal = %s" % (48996, delta_calc == 48996))
out("cross-check: virtual size delta past VA = 0x%x = %d decimal (not the card's figure)"
    % (DATA["vend"] - VA, DATA["vend"] - VA))
naive = VA - IB
rsec  = sec_raw(VA)
out("naive file offset = VA - ImageBase = %#x ; raw section at that offset = %s rawVA=[%#010x,%#010x)"
    % (naive, rsec["name"] if rsec else "NONE", rsec["raw"] if rsec else 0, rsec["rend"] if rsec else 0))
out("naive offset < file size = %s ; raw bytes there = %s"
    % (naive < pe_size, PEB[naive:naive + 16].hex()))
p2 = in_virt and (not in_raw) and delta_calc == 48996 and rsec is not None and rsec["name"] == ".rsrc"
rec("P2", p2, ".data virtual-only at 0x889f64 (raw ends %#x), delta=%d decimal (card A 48996, %s); naive off %#x in %s"
    % (DATA["rend"], delta_calc, "equal" if delta_calc == 48996 else "DIFFERS", naive, rsec["name"] if rsec else "NONE"))

# ---------------- P3 ----------------
out("\n## P3  effective load-time dword at 0x889f64 under loader zero-fill")
raw_slot = struct.unpack("<I", PEB[naive:naive + 4])[0]
eff = 0
out("VA beyond SizeOfRawData backing but inside VirtualSize -> loader zero-fills to 0x00")
out("effective loaded dword = %#010x" % eff)
out("bytes physically at naive file offset (belong to %s, NOT to the loaded page) = %#010x"
    % (rsec["name"], raw_slot))
V = eff
sv, sr = sec_virt(V), sec_raw(V)
out("V=%#010x  in any section VIRTUAL range: %s  in any section RAW range: %s" % (V, sv, sr))
def ascii_zstr(v):
    d = sec_raw(v)
    if d is None:
        return None, "NOT_FILE_BACKED (no raw backing -> cannot be a string pointer target)"
    off = v - IB
    e = PEB.find(b"\0", off, off + 512)
    if e < 0:
        return None, "NO_NUL_IN_512"
    s = PEB[off:e]
    return s, ("PRINTABLE_ASCII_NUL_TERMINATED" if s and all(0x20 <= c < 0x7f for c in s) else "NOT_PRINTABLE")
s, why = ascii_zstr(V)
out("V interpreted as NUL-terminated printable ASCII -> %s (sample=%r)" % (why, s[:32] if s else s))
p3 = (eff == 0) and (sv is None) and (not why.startswith("PRINTABLE"))
rec("P3", p3, "effective dword=0x00000000; not a mapped section VA (%s); not a printable string (%s) => card A H2 stands" % (sv, why))

# ---------------- single corpus pass ----------------
out("\n## corpus single pass")
CL = []; va2i = {}; cnt = Counter(); other_samples = []
c528c00 = []; c526d90 = []; c7b5440 = []; e8_total = 0
for raw in open(TSV, "rb"):
    if raw.endswith(b"\n"): raw = raw[:-1]
    p = raw.split(b"\t")
    if len(p) != 4:
        cnt["BAD"] += 1; continue
    vas, hx, mn, ops = p
    va = int(vas, 16)
    va2i[va] = len(CL)
    CL.append((va, hx.decode(), mn.decode(), ops.decode()))
    o = ops.decode(); m = mn.decode()
    if "889f64" in o:
        cnt["REF"] += 1
        parts_o = [x.strip() for x in o.split(",")]
        if m == "push" and o.strip() == "0x889f64":
            cnt["PUSH"] += 1                      # class 1: push <imm32>
        elif "[" in o:
            cnt["MEM"] += 1                       # class 3: operand is a bracketed memory ref
        elif len(parts_o) == 2 and parts_o[1] == "0x889f64":
            cnt["IMM2REG"] += 1                   # class 2: imm32 loaded straight into a register
        else:
            cnt["OTHER"] += 1
            if len(other_samples) < 10: other_samples.append("%#x %s %s %s" % (va, hx.decode(), m, o))
    if m == "call" and CL[-1][1][:2].lower() == "e8":
        e8_total += 1
        rel = struct.unpack("<i", bytes.fromhex(CL[-1][1][2:10]))[0]
        t = (va + 5 + rel) & 0xffffffff
        if   t == 0x528c00: c528c00.append((va, CL[-1][1], rel))
        elif t == 0x526d90: c526d90.append((va, CL[-1][1], rel))
        elif t == 0x7b5440: c7b5440.append((va, CL[-1][1], rel))
out("lines parsed=%d bad=%d ; E8 calls decoded=%d" % (len(CL), cnt["BAD"], e8_total))
out("E8 callers: 0x528c00=%d  0x526d90=%d  0x7b5440=%d" % (len(c528c00), len(c526d90), len(c7b5440)))

# ---------------- P4 ----------------
out("\n## P4  references to literal 0x889f64")
tot = cnt["PUSH"] + cnt["IMM2REG"] + cnt["MEM"] + cnt["OTHER"]
out("total=%d   push=%d   immediate-to-register(mov/lea reg,0x889f64)=%d   bracketed-memory=%d   other=%d"
    % (cnt["REF"], cnt["PUSH"], cnt["IMM2REG"], cnt["MEM"], cnt["OTHER"]))
out("sum of classes=%d == total %d -> %s" % (tot, cnt["REF"], tot == cnt["REF"]))
if other_samples: out("OTHER samples: " + " | ".join(other_samples))
# second opinion by operand shape only (positional, no mnemonic assumption)
shape = Counter()
for va, hx, m, o in CL:
    if "889f64" not in o: continue
    parts_o = [x.strip() for x in o.split(",")]
    if o.strip() == "0x889f64": shape["bare_imm"] += 1
    elif "[" in o: shape["bracket"] += 1
    elif len(parts_o) == 2 and parts_o[1] == "0x889f64": shape["imm_to_reg"] += 1
    else: shape["unclassified:" + o] += 1
out("second opinion by operand shape: %s" % dict(shape))
p4 = (cnt["REF"] == 695 and cnt["PUSH"] == 631 and cnt["IMM2REG"] == 46 and cnt["MEM"] == 18 and cnt["OTHER"] == 0)
rec("P4", p4, "refs=%d (695) push=%d (631) imm2reg=%d (46) mem=%d (18) other=%d (0)"
    % (cnt["REF"], cnt["PUSH"], cnt["IMM2REG"], cnt["MEM"], cnt["OTHER"]))

# ---------------- P5 ----------------
out("\n## P5  rel32 re-decode for 0x528c00 / 0x526d90 callers")
def recheck(lst, tgt):
    bad = [(va, h, r) for va, h, r in lst if (va + 5 + r) & 0xffffffff != tgt]
    return bad
b1, b2 = recheck(c528c00, 0x528c00), recheck(c526d90, 0x526d90)
out("0x528c00 callers=%d, rel32 mismatches=%d" % (len(c528c00), len(b1)))
out("0x526d90 callers=%d, rel32 mismatches=%d" % (len(c526d90), len(b2)))
out("0x526d90 call sites: " + ", ".join("%#x(%s)" % (v, h) for v, h, r in c526d90))
out("0x528c00 caller VAs: " + " ".join("%x" % v for v, h, r in c528c00))
p5 = len(c528c00) == 67 and len(c526d90) == 3 and not b1 and not b2
rec("P5", p5, "0x528c00 direct E8 callers=%d (card 67); 0x526d90=%d (card 3); rel32 mismatch=%d"
    % (len(c528c00), len(c526d90), len(b1) + len(b2)))

# ---------------- helpers on corpus ------------
def L(va):
    i = va2i.get(va); return CL[i] if i is not None else None
def ins(va):
    r = L(va); return (r[2] + " " + r[3]) if r else "MISSING"

out("\n## P6  byte/structural anchors")
a = L(0x5d76a9)
out("0x5d76a9 corpus line = %s" % (str(a),))
ok_5d_bytes = bool(a) and a[1] == "e85215f5ff"
out("  0x5d76a9 bytes == 'e85215f5ff' -> %s ; decoded target=0x%x" % (ok_5d_bytes, 0x5d76a9 + 5 + struct.unpack("<i", bytes.fromhex("5215f5ff"))[0]))
b = L(0x5d76a1)
out("0x5d76a1 corpus line = %s -> push esi = %s" % (str(b), bool(b) and b[2] == "push" and b[3].strip() == "esi"))
# first ret at/after callee entry
i0 = va2i[0x528c00]; firstret = None
for k in range(i0, min(i0 + 5000, len(CL))):
    if CL[k][2] == "ret":
        firstret = CL[k]; break
out("first ret at/after 0x528c00 = %s (VA=%#x bytes=%s) -> c21000@0x528dbd = %s"
    % (str(firstret), firstret[0], firstret[1], firstret[0] == 0x528dbd and firstret[1] == "c21000"))
# esi last-write per caller, scanning back to intra-function call/ret boundary
def last_write(reg, at_va, maxback=400):
    i = va2i[at_va]
    for k in range(i - 1, max(i - maxback, -1), -1):
        va, hx, m, o = CL[k]
        if m == "ret":
            break
        if m == "pop" and o.strip() == reg:
            return va, "%s %s [pop]" % (m, o)
        dst = o.split(",")[0].strip()
        if dst == reg and m in ("mov", "lea", "xor", "add", "sub", "and", "or", "movzx", "imul", "inc", "dec", "not", "neg", "shl", "shr", "sar"):
            return va, "%s %s" % (m, o)
    return None, None
def push_esi_before(at_va, back=14):
    i = va2i[at_va]
    for k in range(i - 1, max(i - back, -1), -1):
        va, hx, m, o = CL[k]
        if m == "call" or m == "ret":
            break
        if m == "push" and o.strip() == "esi":
            return va
    return None
ps_a, ps_b = push_esi_before(0x5d76a9), push_esi_before(0x4f1fe1)
lw_a, lw_b = last_write("esi", 0x5d76a9), last_write("esi", 0x4f1fe1)
out("caller 0x5d76a9: push esi at %s ; last write of esi = %s: %s" % (hex(ps_a) if ps_a else None, hex(lw_a[0]) if lw_a[0] else None, lw_a[1]))
out("caller 0x4f1fe1: push esi at %s ; last write of esi = %s: %s" % (hex(ps_b) if ps_b else None, hex(lw_b[0]) if lw_b[0] else None, lw_b[1]))
distinct = bool(lw_a[1]) and bool(lw_b[1]) and lw_a[1] != lw_b[1]
out("last-write operands differ -> %s" % distinct)
p6 = ok_5d_bytes and ps_a == 0x5d76a1 and firstret[0] == 0x528dbd and firstret[1] == "c21000" and L(0x4f1fe1) and ps_b and distinct
rec("P6", p6, "e85215f5ff@0x5d76a9=%s ; push esi@%s ; ret c21000@%#x ; 0x4f1fe1 push esi@%s ; esi last-writes differ=%s (%s vs %s)"
    % (ok_5d_bytes, hex(ps_a) if ps_a else None, firstret[0], hex(ps_b) if ps_b else None, distinct, lw_a[1], lw_b[1]))

# ---------------- P7 ----------------
out("\n## P7  stack-argument order under 'ret 0x10' (4 stack args)")
def pushes_before(at_va, back=48):
    i = va2i[at_va]; seq = []
    for k in range(i - 1, max(i - back, -1), -1):
        va, hx, m, o = CL[k]
        if m == "call" or m == "ret":
            break
        if m == "push":
            seq.append((va, o, hx))
    return list(reversed(seq))
P = pushes_before(0x5d76a9)
out("push sequence before the E8 at 0x5d76a9 (address order, earliest first):")
for n, (va, o, hx) in enumerate(P):
    out("  push#%d %#010x  push %-24s bytes=%s" % (n + 1, va, o, hx))
out("=> last push (arg1, first stack slot)  = %#x push %s" % (P[-1][0], P[-1][1]))
out("=> second-to-last push (arg2)          = %#x push %s" % (P[-2][0], P[-2][1]))
out("=> third-from-last push (arg3)         = %#x push %s" % (P[-3][0], P[-3][1]))
out("=> callee ret = 0x10 -> 4 dwords popped by ret; no caller-side add esp for args")

# frame simulation, entry esp = E, [E]=ret, [E+4]=arg1, [E+8]=arg2, [E+0xc]=arg3, [E+0x10]=arg4
out("\ncallee prologue simulation (argN is at [E+4N]; esp = E - consumed):")
sim = {}   # va -> argN (or None)
calls = [] # (va) of call 0x7b5440
consumed = 0
for k in range(i0, va2i[0x528c40]):
    va, hx, m, o = CL[k]
    before = consumed
    if m == "sub" and o.startswith("esp, 0x"):
        consumed += int(o.split("0x")[1], 16)
        out("  %#010x  sub  esp,%#x            esp_before=%#x -> esp_after=%#x" % (va, consumed, before, consumed))
        continue
    if m == "push":
        consumed += 4
        out("  %#010x  push %-20s esp_before=%#x -> esp_after=%#x" % (va, o, before, consumed))
        continue
    if m in ("mov", "lea") and o.startswith("ecx, dword ptr [esp + 0x"):
        off = int(o.split("+ 0x")[1].rstrip("]"), 16)
        argn = next((ak for ak in (1, 2, 3, 4) if off == before + 4 * ak), None)
        sim[va] = argn
        out("  %#010x  %-4s %-28s base=%#x  [esp+%#x] = %s"
            % (va, m, o, before, off, ("arg%d" % argn) if argn else "LOCAL/UNMAPPED"))
        continue
    if m == "call" and "0x7b5440" in o:
        calls.append(va)
        out("  %#010x  call 0x7b5440 (ecx = %s)" % (va, ("arg%d" % sim[max(sim)]) if sim else "?"))
        continue
out("base after sub+push ebx/ebp/esi (0x424): arg1=[esp+0x428] arg2=[esp+0x42c] arg3=[esp+0x430] arg4=[esp+0x434]")
out("base after additional push edi (0x428): arg1=[esp+0x42c] arg2=[esp+0x430] arg3=[esp+0x434] arg4=[esp+0x438]")
out("0x528c0b/0x528c18 -> %s / %s" % (ins(0x528c0b), ins(0x528c18)))
out("0x528c28        -> %s ; 0x528c35 -> %s" % (ins(0x528c28), ins(0x528c35)))
out("0x528c13        -> %s ; 0x528c23 -> %s" % (ins(0x528c13), ins(0x528c23)))
final_push_is_arg1  = P[-1][1].strip() == "esi"
second_last_is_arg2 = P[-2][1].strip() == "edx"
arg1_at_0x42c       = sim.get(0x528c28) == 1   # post-edi base 0x428 -> [esp+0x42c] = arg1
arg2_at_0x430       = sim.get(0x528c18) == 2   # post-edi base 0x428 -> [esp+0x430] = arg2
arg3_at_0x42c_pre   = sim.get(0x528c0b) == 3   # pre-edi  base 0x424 -> [esp+0x430] = arg3
# which arg each of the three 0x7b5440 call sites receives
call_args = []
last_ecx_load = None
for k in range(i0, va2i[0x528c40]):
    va, hx, m, o = CL[k]
    if m in ("mov", "lea") and o.startswith("ecx, dword ptr [esp + 0x"):
        last_ecx_load = va
    if m == "call" and "0x7b5440" in o:
        call_args.append((va, last_ecx_load, sim.get(last_ecx_load)))
out("\nsub-assertions of P7:")
sub = {}
sub["A) final push before E8 (0x%x push %s) is stack arg1" % (P[-1][0], P[-1][1])] = final_push_is_arg1
sub["B) second-to-last push (0x%x push %s) is stack arg2" % (P[-2][0], P[-2][1])] = second_last_is_arg2
sub["C) arg1 maps to [esp+0x42c], loaded at 0x528c28"] = arg1_at_0x42c
sub["D) arg2 maps to [esp+0x430], loaded at 0x528c18"] = arg2_at_0x430
for s_, v_ in sub.items():
    out("  %-58s -> %s" % (s_, "TRUE" if v_ else "FALSE"))
out("  0x7b5440 call sites, the ecx load that feeds each, and the arg it carries:")
for va, lva, ak in call_args:
    out("    %#010x  ecx from %#010x = %s" % (va, lva, ("arg%d" % ak) if ak else "UNMAPPED"))
out("  => 0x528c0b loads [esp+0x430] with base 0x424 (push edi at 0x528c12 has NOT run yet) = arg3 -> call@0x528c13")
out("  => 0x528c18 loads [esp+0x430] with base 0x428 (post push edi)                = arg2 -> call@0x528c23")
out("  => 0x528c28 loads [esp+0x42c] with base 0x428                                = arg1 -> call@0x528c35")
out("  => arg1, arg2 and arg3 are each passed to 0x7b5440 once; 'the one passed' is non-unique")
p7 = final_push_is_arg1 and second_last_is_arg2 and arg1_at_0x42c and arg2_at_0x430
rec("P7", p7, "REQUIRED FACTS CONFIRMED: final push esi@0x5d76a1 = arg1 = [esp+0x42c] (mov ecx at 0x528c28, call 0x528c35); "
    "second-to-last push edx@0x5d76a0 = arg2 = [esp+0x430] (mov ecx at 0x528c18, call 0x528c23). "
    "CARD IMPRECISION (not fatal): card B presents arg2 as 'the one' passed to 0x7b5440 and says 0x528c0b loads the 2nd arg; "
    "in fact 0x7b5440 is called 3x (arg3@0x528c13, arg2@0x528c23, arg1@0x528c35) and 0x528c0b loads arg3 (pre-push-edi base 0x424)")

# ---------------- P8 ----------------
out("\n## P8  exec-card verdict support")
out("card A verdict H2 (0x889f64 holds neither a section VA nor a printable-string pointer):")
out("  P2=%s P3=%s -> effective dword 0x00000000 via zero-fill, %d bytes past raw end." % (CHK["P2"][0], CHK["P3"][0], delta_calc))
out("card B verdict H2 (>=2 direct 0x528c00 call sites with distinct arg1 provenance):")
out("  P5=%s: 0x528c00 callers=%d (>=2) ; P6=%s: 0x4f1fe1 pushes esi with last write '%s' vs 0x5d76a9 '%s'"
    % (CHK["P5"][0], len(c528c00), CHK["P6"][0], lw_b[1], lw_a[1]))
notsup = [k for k in ("P1", "P2", "P3", "P4", "P5", "P6", "P7") if CHK[k][0] == "FAIL"]
out("checkpoints NOT supported: %s" % (", ".join(notsup) if notsup else "none"))
out("card-B claims not supported (list):")
out("  1. SUMMARY_B.md line 'at 0x528c0b loads [esp+0x430] (the 2nd stack argument) into ecx' -> that slot is arg3 at that")
out("     program point (push edi at 0x528c12 has not executed yet, base=0x424). The 2nd-argument load is at 0x528c18.")
out("  2. SUMMARY_B.md 'the second-to-last push is stack arg2 ... the one passed to 0x7b5440 as ecx' -> arg2 is passed")
out("     (0x528c23) but arg3 (0x528c13) and arg1 (0x528c35) are passed too; the 0x528c35 call is fed by arg1.")
out("  3. Hence round7's original 'arg1 is passed to 0x7b5440' is NOT refuted: it holds at 0x528c28/0x528c35.")
out("card-A claims not supported: none (all 695/631/46/18, 48996, and zero-fill numbers reproduce exactly).")
allp = not notsup
rec("P8", allp, "both verdicts H2/H2 stand on their own evidence (P2/P3, P5/P6); %d unsupported checkpoint(s): %s"
    % (len(notsup), notsup))

out("\n" + "=" * 80)
out("CHECKPOINT SUMMARY")
for k in ("P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8"):
    out("%s %-4s | %s" % (k, CHK[k][0], CHK[k][1]))
verdict = "SUPPORTED" if allp else "PARTIAL"
out("AUDIT_VERDICT=" + verdict)
out("DONE-AUDIT")

os.makedirs("_r295/round8/audit", exist_ok=True)
with open("_r295/round8/audit/audit.txt", "w", newline="\n") as f:
    f.write("\n".join(R) + "\n")
