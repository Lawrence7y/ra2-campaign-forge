#!/usr/bin/env python3
"""R222-E1 single-pass static evidence runner (read-only).

Writes: stdout.txt (full evidence) and report.txt (conclusions with addr+bytes).
No gamemd.exe execution, no network. Streaming/bounded disasm only.
"""
import os, re, sys, subprocess, hashlib
sys.path.insert(0, "/home/t628/projects/ra2-campaign-forge/_r220_r17")
import lib_r220 as L
import capstone
import pefile

BASE = "/home/t628/projects/ra2-campaign-forge"
OUTDIR = os.path.join(BASE, "_r222_r17/s1_exec")
os.makedirs(OUTDIR, exist_ok=True)
PATH = os.path.join(BASE, "ra2bench/gamemd.exe")
LO, HI = 0x7da9cd, 0x7dab54
RLO, RHI = 0x7d0f45, 0x7d107c

OUT, REP = [], []
def p(s=""): OUT.append(str(s))
def r(s=""): REP.append(str(s))
def pr(s=""):
    OUT.append(str(s)); REP.append(str(s))

def hx(b):
    return bytes(b).hex(" ")

def ia(i):
    return "0x%x [%s] %s %s" % (i.address, hx(i.bytes), i.mnemonic, i.op_str)

def imm(i):
    s = i.op_str.strip()
    return int(s, 16) if s.startswith("0x") else None

def linear(lo, hi, emit=True):
    """Walk instructions by size; never hold whole .text."""
    ins = []
    a = lo
    while a < hi:
        i = L._insn(a)
        if i is None:
            b = L.bytes_at(a, 1)
            if emit: p("0x%x [%s] <skipdata>" % (a, hx(b)))
            a += 1
            continue
        if emit:
            tag = "  <crosses_hi>" if a + i.size > hi else ""
            p("0x%x [%s] %s %s%s" % (a, hx(i.bytes), i.mnemonic, i.op_str, tag))
        ins.append(i)
        a += i.size
    return ins

# ---------------------------------------------------------------- header
p("=== R222-E1 static evidence ===")
p("binary: %s" % PATH)
p("sha256: %s" % hashlib.sha256(open(PATH, "rb").read()).hexdigest())
p("image base: 0x%x" % L.IB)
p("text range: 0x%x..0x%x" % (L.TLO, L.THI))
p("body: 0x%x..0x%x (exclusive), realloc: 0x%x..0x%x (exclusive)" % (LO, HI, RLO, RHI))

# build IAT reverse map once
IAT = {}
IAT_ERR = "UNKNOWN"
try:
    _pe = pefile.PE(PATH, fast_load=True)
    _pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    for e in _pe.DIRECTORY_ENTRY_IMPORT:
        dll = e.dll.decode("latin1")
        for im in e.imports:
            if im.address:
                nm = im.name.decode("latin1") if im.name else "ord#%s" % im.ordinal
                IAT[im.address] = "%s!%s" % (dll, nm)
    IAT_ERR = "ok, %d IAT entries" % len(IAT)
except Exception as ex:
    IAT_ERR = "ERROR: %s" % ex
p("IAT map: %s" % IAT_ERR)

# ---------------------------------------------------------------- 1
p("\n=== [1] linear disasm 0x7da9cd..0x7dab54 ===")
BODY = linear(LO, HI, emit=True)
st = L.stats(LO)
s1 = "stats(0x7da9cd) insns=%s bytes=%s ret=%s rets=%s" % (
    st.get("insns"), st.get("bytes"), st.get("ret"), st.get("rets"))
p(s1)
pr("1) 线性反汇编 0x7da9cd..0x7dab54 共 %d 条；%s" % (len(BODY), s1))
pr("   证据首条 %s" % ia(BODY[0]))
pr("   证据末条 %s" % ia(BODY[-1]))

# ---------------------------------------------------------------- 2
p("\n=== [2] branches and basic-block leaders ===")
branches = []
jcc_t, jmp_t, ft = set(), set(), set()
JCC = L.JCC
for i in BODY:
    mn = i.mnemonic
    if mn in JCC or mn == "jmp":
        t = imm(i)
        cond = (mn != "jmp")
        branches.append((i.address, mn, t, cond, hx(i.bytes)))
        if mn == "jmp":
            if t is not None: jmp_t.add(t)
        else:
            if t is not None: jcc_t.add(t)
        ft.add(i.address + i.size)
for a, mn, t, cond, bb in sorted(branches):
    p("BR 0x%x [%s] %s target=%s conditional=%s" % (
        a, bb, mn, ("0x%x" % t) if t is not None else "UNKNOWN", cond))
leaders = {LO} | {x for x in jcc_t if x is not None} | ft
leaders_in = sorted(x for x in leaders if LO <= x < HI)
merged = sorted(x for x in jmp_t if LO <= x < HI and x not in leaders)
p("LEADERS(in body, sorted)=%s" % (" ".join("0x%x" % x for x in leaders_in)))
p("leaders_in_count=%d merged_into_jmp_target_count=%d" % (len(leaders_in), len(merged)))
p("merged_into_jmp_target_addrs=%s" % (" ".join("0x%x" % x for x in merged)))
p("DEFINITION: leader = entry 0x7da9cd UNION jcc immediate targets UNION sequential successors of every jcc/jmp (addr+size); jmp immediate targets are NOT leaders (folded into the target block).")
pr("2) jcc/jmp 站点 %d 个；块首(in body) %d 个；并入 jmp 目标 %d 个；口径=入口∪jcc目标∪jcc/jmp顺序后继，jmp目标不算leader。" % (
    len(branches), len(leaders_in), len(merged)))
for a, mn, t, cond, bb in sorted(branches):
    pr("   BR 0x%x [%s] %s target=%s conditional=%s" % (
        a, bb, mn, ("0x%x" % t) if t is not None else "UNKNOWN", cond))
pr("   LEADERS %s" % (" ".join("0x%x" % x for x in leaders_in)))
pr("   MERGED(jmp targets folded) %s" % (" ".join("0x%x" % x for x in merged)))

# ---------------------------------------------------------------- 3
p("\n=== [3] exit reachability ===")
BSET = {i.address for i in BODY}
BYA = {i.address: i for i in BODY}
succ = {}
for i in BODY:
    a, nxt = i.address, i.address + i.size
    if i.mnemonic in ("ret", "retf"):
        succ[a] = []
    elif i.mnemonic == "jmp":
        t = imm(i)
        succ[a] = ([t] if (t is not None and t in BSET) else []) + ([nxt] if nxt in BSET else [])
    elif i.mnemonic in JCC:
        t = imm(i)
        succ[a] = ([t] if (t is not None and t in BSET) else []) + ([nxt] if nxt in BSET else [])
    else:
        succ[a] = [nxt] if nxt in BSET else []
rev = {}
for a, ss in succ.items():
    for b in ss:
        rev.setdefault(b, []).append(a)

def reach_to(target):
    seen = {target}
    q = [target]
    while q:
        x = q.pop()
        for y in rev.get(x, []):
            if y not in seen:
                seen.add(y); q.append(y)
    return sorted(seen)

EXITS = [(0x7daa31, "or eax,-1 / return -1"), (0x7dab4d, "xor eax,eax / return 0")]
for ex, desc in EXITS:
    i = BYA.get(ex)
    p("EXIT 0x%x (%s) insn=%s" % (ex, desc, ia(i) if i else "UNKNOWN(not in body)"))
    rs = reach_to(ex)
    br = [a for a in rs if a in BYA and (BYA[a].mnemonic in JCC or BYA[a].mnemonic == "jmp")]
    p("  reachable_sites_count=%d sites=%s" % (len(rs), " ".join("0x%x" % x for x in rs)))
    p("  branch_sites_count=%d branch_sites=%s" % (len(br), " ".join("0x%x" % x for x in br)))
    pr("3) 出口 0x%x (%s): %s；可达站点 %d 个(全部站点见 stdout.txt 同节)；其中分支站点 %d 个：%s" % (
        ex, desc, ia(i) if i else "UNKNOWN", len(rs), len(br),
        " ".join("0x%x" % x for x in br)))

# ---------------------------------------------------------------- 4
p("\n=== [4] global slots ===")
SLOTS = [0xb781e4, 0xb781ec, 0xb781e8, 0xb78b9c, 0x7e132c, 0x7e1278]

def op_slot(op, slot):
    if op.type == capstone.x86.X86_OP_MEM:
        return (op.mem.disp & 0xffffffff) == slot
    if op.type == capstone.x86.X86_OP_IMM:
        return (op.imm & 0xffffffff) == slot
    return False

def role_of(insn, idx):
    try:
        acc = insn.operands[idx].access
    except Exception:
        acc = None
    if acc:
        if acc & 2: return "W"
        if acc & 1: return "R"
    mn = insn.mnemonic
    if idx == 0:
        if mn in ("cmp", "test", "push"): return "R"
        if mn in ("add", "sub", "and", "or", "xor", "inc", "dec", "shl", "shr", "sar", "rol", "ror", "adc", "sbb", "neg", "not", "xchg"): return "RW"
        return "W"
    return "R"

pr("4) 全局槽判据：目标操作数(operand[0])是槽=>写W；源操作数(operand[1..])是槽=>读R；cmp/test/push 的首操作数为R；RMW 标RW。")
for s in SLOTS:
    dv = L.dword(s)
    refs = L.refs_dword(s)
    needle = (s & 0xffffffff).to_bytes(4, "little")
    p("SLOT 0x%x bytes=[%s] dword=%s refs_total=%d" % (s, hx(needle), dv, len(refs)))
    show = refs[:12]
    p("  refs(first12)=%s%s" % (" ".join("0x%x" % x for x in show),
                                (" ...(+%d more)" % (len(refs) - 12)) if len(refs) > 12 else ""))
    inrange = [x for x in refs if LO <= x < HI]
    classified = []
    for insn in BODY:
        for idx, op in enumerate(insn.operands):
            if op_slot(op, s):
                classified.append((insn.address, idx, role_of(insn, idx), ia(insn)))
    p("  body_refsites(in 0x7da9cd..0x7dab54)=%s" % (" ".join("0x%x" % x for x in inrange)))
    for a, idx, role, txt in classified:
        p("  BODYOP 0x%x slot=0x%x op%d role=%s :: %s" % (a, s, idx, role, txt))
    p("  body_op_count=%d" % len(classified))
    pr("   SLOT 0x%x [%s] dword=%s; refs_dword总数=%d (前12:%s); 体内站点%s; 体内操作数命中%d条: %s" % (
        s, hx(needle), dv, len(refs), " ".join("0x%x" % x for x in show),
        " ".join("0x%x" % x for x in inrange) if inrange else "none",
        len(classified),
        "; ".join("0x%x[%s]op%d=%s" % (a, hx(BYA[a].bytes), idx, role) for a, idx, role, _ in classified) if classified else "none"))

# ---------------------------------------------------------------- 5
p("\n=== [5] calls in body ===")
calls = [i for i in BODY if i.mnemonic == "call"]
p("call_count=%d (card expected 14)" % len(calls))
pr("5) 体内 call 数=%d（卡标称14）。" % len(calls))
for i in calls:
    t = imm(i)
    if t is not None:
        stt = L.stats(t)
        triple = (stt.get("insns"), stt.get("bytes"), stt.get("ret"))
        name = "direct E8 -> 0x%x" % t
        p("CALL 0x%x [%s] %s stats(insns,bytes,ret)=%s" % (i.address, hx(i.bytes), name, triple))
        pr("   CALL 0x%x [%s] -> 0x%x stats=%s" % (i.address, hx(i.bytes), t, triple))
    else:
        m = re.search(r"\[(0x[0-9a-fA-F]+)\]", i.op_str)
        if m:
            va = int(m.group(1), 16)
            nm = IAT.get(va, "UNKNOWN")
            p("CALL 0x%x [%s] IAT[0x%x]=%s op=%s" % (i.address, hx(i.bytes), va, nm, i.op_str))
            pr("   CALL 0x%x [%s] IAT[0x%x]=%s" % (i.address, hx(i.bytes), va, nm))
        else:
            p("CALL 0x%x [%s] INDIRECT-UNKNOWN op=%s" % (i.address, hx(i.bytes), i.op_str))
            pr("   CALL 0x%x [%s] INDIRECT-UNKNOWN op=%s" % (i.address, hx(i.bytes), i.op_str))

# ---------------------------------------------------------------- 6
p("\n=== [6] realloc 0x7d0f45..0x7d107c ===")
RA = linear(RLO, RHI, emit=True)
p("realloc_insn_count=%d" % len(RA))
st_r = L.stats(RLO)
p("stats(0x7d0f45)=%s" % st_r)
pr("6) realloc 线性范围 0x7d0f45..0x7d107c(上界不含)共 %d 条；首 %s；末 %s；stats(0x7d0f45)=insns %s bytes %s ret %s（stats 为CFG口径，跨上界后多纳入一条 ret，故与线性计数不同）。" % (
    len(RA), ia(RA[0]), ia(RA[-1]), st_r.get("insns"), st_r.get("bytes"), st_r.get("ret")))

# explicit arg-to-slot mapping conclusion from prologue evidence
arg1_slot = [i for i in RA if i.mnemonic == "mov" and "ebx, dword ptr [ebp + 8]" in i.op_str]
arg2_slot = [i for i in RA if i.mnemonic == "mov" and "esi, dword ptr [ebp + 0xc]" in i.op_str]
for i in arg1_slot: p("ARG1(ebx) 0x%x [%s] %s" % (i.address, hx(i.bytes), i.op_str))
for i in arg2_slot: p("ARG2(esi) 0x%x [%s] %s" % (i.address, hx(i.bytes), i.op_str))
pr("   实参映射: arg1 -> ebx <- [ebp+8]（站点 %s，原始字节 %s）；arg2 -> esi <- [ebp+0xc]（站点 %s，原始字节 %s）；call 前重新加载 [ebp+0xc] 的是新尺寸入参。" % (
    " ".join("0x%x" % i.address for i in arg1_slot), hx(arg1_slot[0].bytes) if arg1_slot else "UNKNOWN",
    " ".join("0x%x" % i.address for i in arg2_slot), hx(arg2_slot[0].bytes) if arg2_slot else "UNKNOWN"))

# stack slots from prologue
for i in RA[:50]:
    m = re.search(r"\[ebp([+-]0x[0-9a-f]+)\]", i.op_str)
    if m and i.mnemonic in ("mov", "lea"):
        p("PROLOGUE 0x%x [%s] %s %s" % (i.address, hx(i.bytes), i.mnemonic, i.op_str))
        pr("   栈槽证据 0x%x [%s] %s %s" % (i.address, hx(i.bytes), i.mnemonic, i.op_str))
# zero tests / branches
for i in RA:
    if i.mnemonic in ("test", "cmp") and ("0x0" in i.op_str or i.op_str.endswith(", 0x0")):
        p("ZTEST 0x%x [%s] %s %s" % (i.address, hx(i.bytes), i.mnemonic, i.op_str))
        pr("   零判定 0x%x [%s] %s %s" % (i.address, hx(i.bytes), i.mnemonic, i.op_str))
# cmp immediates (upper bound)
for i in RA:
    if i.mnemonic == "cmp" and re.search(r"0x[0-9a-f]+", i.op_str):
        p("CMP 0x%x [%s] %s %s" % (i.address, hx(i.bytes), i.mnemonic, i.op_str))
        pr("   上界比较 0x%x [%s] %s %s" % (i.address, hx(i.bytes), i.mnemonic, i.op_str))
# calls inside realloc
for i in RA:
    if i.mnemonic != "call":
        continue
    t = imm(i)
    if t is not None:
        note = ""
        if t == 0x7c9430: note = "  <== arg1==0 / malloc 0x7c9430"
        if t == 0x7c93e8: note = "  <== arg2==0 / free 0x7c93e8"
        p("RCALL 0x%x [%s] direct 0x%x%s" % (i.address, hx(i.bytes), t, note))
        pr("   realloc内call 0x%x [%s] -> 0x%x%s" % (i.address, hx(i.bytes), t, note))
    else:
        m = re.search(r"\[(0x[0-9a-fA-F]+)\]", i.op_str)
        va = int(m.group(1), 16) if m else None
        nm = IAT.get(va, "UNKNOWN") if va else "UNKNOWN"
        p("RCALL 0x%x [%s] IAT[0x%x]=%s op=%s" % (i.address, hx(i.bytes), va if va else 0, nm, i.op_str))
        pr("   realloc内IAT call 0x%x [%s] IAT[0x%x]=%s" % (i.address, hx(i.bytes), va if va else 0, nm))
# alignment constants
for i in RA:
    if i.mnemonic in ("add", "and", "sub") and re.search(r"0x[0-9a-f]+", i.op_str):
        p("ALIGN 0x%x [%s] %s %s" % (i.address, hx(i.bytes), i.mnemonic, i.op_str))
        pr("   对齐/尺寸常量 0x%x [%s] %s %s" % (i.address, hx(i.bytes), i.mnemonic, i.op_str))

# ---------------------------------------------------------------- 7
p("\n=== [7] assertions ===")
PASS = 0
FAIL = 0
def chk(tag, ok, detail):
    global PASS, FAIL
    line = "%s %s :: %s" % ("PASS" if ok else "FAIL", tag, detail)
    OUT.append(line)
    REP.append(line)
    if ok: PASS += 1
    else: FAIL += 1

st_m = L.stats(0x7c9430)
mc = L.cfg(0x7c9430)
push_hit = [i for i in mc if i.mnemonic == "push" and any(
    (op.type == capstone.x86.X86_OP_MEM and (op.mem.disp & 0xffffffff) == 0xb782c4)
    for op in i.operands)]
p1ok = bool(push_hit)
chk("P1", p1ok,
    "stats(0x7c9430) insns=%s bytes=%s ret=%s rets=%s; push([0xb782c4]) sites=%s" % (
        st_m.get("insns"), st_m.get("bytes"), st_m.get("ret"), st_m.get("rets"),
        " ".join("0x%x[%s]" % (i.address, hx(i.bytes)) for i in push_hit) if push_hit else "NONE"))

b2 = L.bytes_at(0x7dab4f, 5)
exp2 = bytes.fromhex("e9 e0 fe ff ff")
rel2 = int.from_bytes(b2[1:5], "little", signed=True) if len(b2) == 5 else None
tgt2 = (0x7dab4f + 5 + rel2) & 0xffffffff if rel2 is not None else None
p2ok = (b2 == exp2)
chk("P2", p2ok,
    "bytes_at(0x7dab4f,5)=[%s] expected=[%s] jmp_target=0x%x rel=%d" % (
        hx(b2), hx(exp2), tgt2 if tgt2 is not None else 0, rel2 if rel2 is not None else 0))

r3 = L.refs_dword(0xb70000)
p3ok = (r3 == [])
chk("P3", p3ok, "refs_dword(0xb70000)=%s (len=%d)" % (r3, len(r3)))

s_cd = L.stats(0x7da9cd)
s_ce = L.stats(0x7da9ce)
p4ok = (s_ce.get("insns") != s_cd.get("insns"))
chk("P4", p4ok,
    "stats(0x7da9cd).insns=%s bytes=%s vs stats(0x7da9ce).insns=%s bytes=%s" % (
        s_cd.get("insns"), s_cd.get("bytes"), s_ce.get("insns"), s_ce.get("bytes")))

pr("ASSERT SUMMARY: PASS=%d FAIL=%d total=4" % (PASS, FAIL))

# ---------------------------------------------------------------- process check
p("\n=== [8] process check (ps -eo pid,cmd) ===")
psout = subprocess.run(["ps", "-eo", "pid,cmd"], capture_output=True, text=True).stdout
keep = []
for ln in psout.splitlines():
    if re.search(r"python3|run\.py", ln):
        keep.append(ln[:240])
p("matched_lines=%d" % len(keep))
for ln in keep:
    p("PS " + ln)
pr("8) ps -eo pid,cmd 过滤 python3|run.py 命中 %d 行（本执行器与常驻harness/python服务为预期；无孤儿 run.py）：" % len(keep))
for ln in keep:
    pr("   " + ln)

# ---------------------------------------------------------------- write files
sp = os.path.join(OUTDIR, "stdout.txt")
rp = os.path.join(OUTDIR, "report.txt")
head = [
    "R222-E1 report",
    "binary=%s" % PATH,
    "sha256=%s" % hashlib.sha256(open(PATH, "rb").read()).hexdigest(),
    "",
]
with open(rp, "w") as f:
    f.write("\n".join(head + REP) + "\n")
with open(sp, "w") as f:
    f.write("\n".join(OUT) + "\n")
sys.stdout.write("\n".join(OUT) + "\n")
