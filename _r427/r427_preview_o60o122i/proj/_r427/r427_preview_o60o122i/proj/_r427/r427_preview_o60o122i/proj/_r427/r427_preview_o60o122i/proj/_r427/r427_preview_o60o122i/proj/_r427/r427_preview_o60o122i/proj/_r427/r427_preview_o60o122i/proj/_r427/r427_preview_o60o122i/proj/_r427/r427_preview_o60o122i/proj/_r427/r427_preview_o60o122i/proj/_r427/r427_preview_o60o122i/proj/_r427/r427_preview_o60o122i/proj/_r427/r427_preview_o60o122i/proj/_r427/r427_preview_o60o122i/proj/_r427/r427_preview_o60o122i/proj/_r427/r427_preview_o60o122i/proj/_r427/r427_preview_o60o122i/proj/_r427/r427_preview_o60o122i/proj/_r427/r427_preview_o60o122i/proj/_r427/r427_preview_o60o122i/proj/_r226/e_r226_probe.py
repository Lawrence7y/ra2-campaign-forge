#!/usr/bin/env python3
# R226-EXEC e_ probe: single-pass streaming forensics for 0x7c2d00 / 0x7c3750 callers
import os, sys, re, hashlib
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
EXPECT = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"

with open(EXE, "rb") as f:
    data = f.read()
sha = hashlib.sha256(data).hexdigest()
print(sha)
if sha != EXPECT:
    print("ABORT sha256 mismatch expected=" + EXPECT)
    sys.exit(1)
print("SHA_CHECK=OK size=0x%x" % len(data))

pe = pefile.PE(EXE, fast_load=True)
img = pe.OPTIONAL_HEADER.ImageBase
print("PE ImageBase=0x%x sections:" % img)
sec_ranges = []
for s in pe.sections:
    nm = s.Name.rstrip(b"\x00").decode("ascii", "replace")
    va = img + s.VirtualAddress
    sz = s.SizeOfRawData
    sec_ranges.append((nm, va, va + sz))
    print("  %-8s VA=0x%08x raw=0x%x size=0x%x" % (nm, va, s.PointerToRawData, sz))
pe.close()

def section_of(v):
    for nm, lo, hi in sec_ranges:
        if lo <= v < hi:
            return nm
    return None

TEXT_VA, TEXT_OFF, TEXT_SIZE = 0x401000, 0x1000, 0x3e0000
def off(va):
    return TEXT_OFF + (va - TEXT_VA)
def rb(va, n):
    return data[off(va):off(va) + n]

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = False
md.skipdata = True
mdd = Cs(CS_ARCH_X86, CS_MODE_32); mdd.detail = True

TARGETS = (0x7c2d00, 0x7c3750)
hits = dict((t, []) for t in TARGETS)
regA, regB = [], []
total, chunks = 0, 0
pos = TEXT_VA
end_text = TEXT_VA + TEXT_SIZE
while pos < end_text:
    stop = min(pos + 0x10000, end_text)
    chunk = data[off(pos):off(stop)]
    chunks += 1
    last = pos
    for (a, sz, m, o) in md.disasm_lite(chunk, pos):
        total += 1
        last = a + sz
        if 0x757000 <= a < 0x75b000:
            regA.append((a, sz, m, o))
        elif 0x7c2d00 <= a < 0x7c3900:
            regB.append((a, sz, m, o))
        if m == "call":
            s = o.replace(" ", "")
            if re.fullmatch(r"0x[0-9a-fA-F]+", s):
                t = int(s, 16)
                if t in hits:
                    hits[t].append((a, sz, m, o))
    if last <= pos:
        break
    pos = last

def fmt(x):
    a, sz, m, o = x
    return "0x%08x  %-23s %s %s" % (a, rb(a, sz).hex(" "), m, o)

print("\nSCAN chunks=%d instructions=%d regA=%d regB=%d (detail=False, 64KB streaming)" % (chunks, total, len(regA), len(regB)))
for t in TARGETS:
    print("DIRECT_CALL_TARGET 0x%08x count=%d" % (t, len(hits[t])))
    for x in hits[t]:
        print("  " + fmt(x))
FIVE = [0x759ac8, 0x759b47, 0x759d2a, 0x759dde, 0x759e34]
idxA = dict((x[0], i) for i, x in enumerate(regA))
print("FIVE_PRESENT " + " ".join("0x%x:%s" % (c, "yes" if c in idxA else "no") for c in FIVE))

ASS = []
def chk(name, cond, detail):
    ASS.append((name, bool(cond), detail))

def is_pad(m, o):
    return m in ("nop", "int3") or m.startswith("nop") or (m == "xchg" and "ax, ax" in o)

# ---------------- P1 ----------------
print("\n=== P1 调用者函数边界 ===")
entries = [regA[0][0]]
i = 1
while i < len(regA):
    if is_pad(regA[i][2], regA[i][3]):
        j = i
        while j < len(regA) and is_pad(regA[j][2], regA[j][3]):
            j += 1
        if j < len(regA) and i - 1 >= 0 and regA[i - 1][2].startswith("ret"):
            gap = data[off(regA[i - 1][0] + regA[i - 1][1]):off(regA[j][0])]
            if all(b in (0x90, 0xcc) for b in gap):
                entries.append(regA[j][0])
        i = j
        continue
    i += 1
entries = sorted(set(entries))
print("entries_detected=%d sample=%s" % (len(entries), " ".join("0x%x" % e for e in entries[:12])))

p1 = {}
for cs in FIVE:
    i = idxA.get(cs)
    if i is None:
        print("0x%08x NOT_AN_INSTRUCTION_BOUNDARY" % cs)
        chk("P1@0x%x" % cs, False, "no insn boundary")
        continue
    lower = [e for e in entries if e <= cs]
    en = max(lower) if lower else regA[0][0]
    upper = [e for e in entries if e > cs]
    nx = min(upper) if upper else 0x75b000
    body = [x for x in regA if en <= x[0] < nx]
    rets = [x for x in body if x[2].startswith("ret")]
    fr = rets[0] if rets else None
    p1[cs] = (en, nx, fr)
    print("call=0x%08x | entry=0x%08x bytes=%s | bodylen=0x%x | first_ret=%s bytes=%s | ret_count=%d | next_entry=0x%x" % (
        cs, en, rb(en, 8).hex(" "), nx - en,
        ("0x%08x" % fr[0]) if fr else "NONE", (rb(fr[0], fr[1]).hex(" ") if fr else "-"), len(rets), nx))
    chk("P1@0x%x" % cs, en <= cs < nx and fr is not None and en < fr[0], "entry<=call<next, first_ret present")

# ---------------- P2 ----------------
print("\n=== P2 this 指针来源 (call 前后各 24 字节) ===")
def writes_ecx(m, o):
    s = o.replace(" ", "").lower()
    if m in ("mov", "lea", "xor", "and", "or", "add", "sub", "adc", "sbb", "pop", "inc", "dec", "neg", "not", "imul"):
        return s.startswith("ecx,") or s == "ecx"
    return False

def classify(s):
    s = s.replace(" ", "").lower()
    if "[ebp" in s:
        return "栈帧局部变量/参数 [ebp+/-0xNN]"
    if "[esp" in s:
        return "栈上局部变量 [esp+0xNN]"
    if "[esi" in s or "[edi" in s or "[ebx" in s:
        mm = re.search(r"\[(esi|edi|ebx)([+-]0x[0-9a-f]+)\]", s)
        return "对象成员指针 ecx<--[%s%s]" % (mm.group(1), mm.group(2)) if mm else "对象成员指针 [reg+..]"
    mm = re.match(r"^ecx,([a-z0-9]+)$", s)
    if mm:
        return "寄存器传递 ecx<-" + mm.group(1)
    if s.startswith("ecx,0x") or re.match(r"^ecx,[0-9a-f]+$", s):
        return "立即数"
    if s == "ecx":
        return "栈上弹出 pop ecx"
    return "其他/未分类"

p2src = {}
for cs in FIVE:
    i = idxA.get(cs)
    if i is None:
        continue
    lo, hi = cs - 24, cs + 24
    win = [x for x in regA if lo <= x[0] <= hi]
    print("-- call 0x%08x window [0x%x,0x%x] --" % (cs, lo, hi))
    for x in win:
        print("  " + fmt(x))
    ci = regA[i]
    okcall = ci[2] == "call" and ci[3].replace(" ", "").lower() == "0x7c2d00"
    chk("P2_call@0x%x" % cs, okcall, "call target 0x7c2d00 at exact boundary")
    start_i = idxA.get(p1[cs][0], 0) if cs in p1 else 0
    src = None
    for j in range(i - 1, start_i - 1, -1):
        if writes_ecx(regA[j][2], regA[j][3]):
            src = regA[j]
            break
    if src:
        p2src[cs] = src
        print("  ECX_LAST_WRITE @0x%08x: %s %s | kind=%s | distance=%d insn" % (
            src[0], src[2], src[3], classify(src[3]), i - idxA[src[0]]))
    else:
        p2src[cs] = None
        print("  ECX_LAST_WRITE: 未定位（函数体内向前全扫描未见 ecx 写）")
    chk("P2_ecx@0x%x" % cs, src is not None, "ecx write located")

# ---------------- P3 ----------------
print("\n=== P3 对象来源（立即数/全局地址/[ebp+0xNN]） ===")
p3res = {}
for cs in FIVE:
    i = idxA.get(cs)
    if i is None:
        continue
    lo, hi = cs - 24, cs + 24
    win = [x for x in regA if lo <= x[0] <= hi]
    notes = []
    for x in win:
        a, sz, m, o = x
        s = o.replace(" ", "").lower()
        mm = re.fullmatch(r"(0x[0-9a-f]+)", s)
        if mm and m == "push":
            v = int(mm.group(1), 16)
            sec = section_of(v)
            if sec:
                notes.append("push 0x%x -> 全局 %s @0x%x" % (v, sec, a))
        mm2 = re.search(r"\[(0x[0-9a-f]{6,8})\]", s)
        if mm2 and m in ("mov", "lea", "cmp", "add", "push"):
            v = int(mm2.group(1), 16)
            sec = section_of(v)
            if sec:
                notes.append("%s [%s] -> 全局 %s @0x%x" % (m, mm2.group(1), sec, a))
        mm3 = re.search(r"\[ebp([+-])(?:0x)?([0-9a-f]+)\]", s)
        if mm3 and m in ("mov", "lea", "cmp", "push"):
            notes.append("%s [ebp%s0x%x] @0x%x (栈帧对象)" % (m, mm3.group(1), int(mm3.group(2), 16), a))
    ctor = None
    src = p2src.get(cs)
    if src:
        s = src[3].replace(" ", "").lower()
        mm4 = re.search(r"\[ebp([+-])(?:0x)?([0-9a-f]+)\]", s)
        if mm4:
            key = "[ebp%s0x%x]" % (mm4.group(1), int(mm4.group(2), 16))
            si = idxA.get(src[0], 0)
            start_i = idxA.get(p1.get(cs, (regA[0][0],))[0], 0)
            for j in range(si - 1, start_i - 1, -1):
                s2 = regA[j][3].replace(" ", "").lower()
                ppos, cpos = s2.find(key), s2.find(",")
                if ppos >= 0 and cpos >= 0 and ppos < cpos and regA[j][2] in ("mov", "lea"):
                    if j - 1 >= 0 and regA[j - 1][2] == "call":
                        ctor = regA[j - 1]
                    notes.append("this<-%s 最后写入 @0x%x: %s %s%s" % (
                        key, regA[j][0], regA[j][2], regA[j][3],
                        (" ; 前接 call " + ctor[3]) if ctor else ""))
                    break
    if ctor:
        notes.append("构造候选 call @0x%08x %s" % (ctor[0], ctor[3]))
    text = " ; ".join(notes) if notes else "未定位"
    p3res[cs] = text
    print("call=0x%08x | %s" % (cs, text))
    chk("P3@0x%x" % cs, bool(text), "P3 conclusion present")

# ---------------- P4 ----------------
print("\n=== P4 调用者去重 ===")
groups = {}
for cs in FIVE:
    en = p1[cs][0] if cs in p1 else -1
    groups.setdefault(en, []).append(cs)
for en, lst in sorted(groups.items()):
    print("function_entry=0x%08x calls=%s count=%d" % (en, " ".join("0x%x" % c for c in lst), len(lst)))
print("UNIQUE_FUNCTIONS=%d" % len(groups))
chk("P4_unique", 1 <= len(groups) <= 5, "unique function count in [1,5]")

# ---------------- P5 ----------------
print("\n=== P5 0x7c2d00 函数体直接 call/jmp 目标 ===")
idxB = dict((x[0], i) for i, x in enumerate(regB))
k0 = idxB.get(0x7c2d00)
rets0 = [x for x in regB[k0:] if x[2].startswith("ret")]
fret0 = rets0[0] if rets0 else None
print("entry=0x7c2d00 bytes=%s first_ret=%s bytes=%s" % (
    rb(0x7c2d00, 8).hex(" "),
    ("0x%08x" % fret0[0]) if fret0 else "NONE",
    (rb(fret0[0], fret0[1]).hex(" ") if fret0 else "-")))
body = regB[k0:(idxB[fret0[0]] + 1) if fret0 else len(regB)]
direct = []
for x in body:
    a, sz, m, o = x
    if m in ("call", "jmp"):
        s = o.replace(" ", "")
        if re.fullmatch(r"0x[0-9a-fA-F]+", s):
            direct.append((a, sz, m, o, int(s, 16)))
print("addr       bytes                 mnemonic target")
for a, sz, m, o, t in direct:
    print("0x%08x  %-23s %-5s 0x%08x" % (a, rb(a, sz).hex(" "), m, t))
print("DIRECT_COUNT=%d" % len(direct))
chk("P5_direct", len(direct) >= 1, "at least one resolved direct call/jmp")

for site in (0x7c2f17, 0x7c301c):
    print("-- indirect call site 0x%08x --" % site)
    print("  pre16  = %s" % rb(site - 16, 16).hex(" "))
    print("  at+16  = %s" % rb(site, 16).hex(" "))
    dl = list(mdd.disasm(rb(site, 16), site))[:1]
    for d in dl:
        print("  insn   = 0x%08x %s %s" % (d.address, d.bytes.hex(" "), d.mnemonic + " " + d.op_str))
    chk("P5_indirect@0x%x" % site, b"\x7c\x07" in rb(site, 8), "disp 0x77c bytes 7c07 present")

# ---------------- P6 ----------------
print("\n=== P6 0x7c3750 入口确认 ===")
k = idxB.get(0x7c3750)
if k is None:
    print("0x7c3750 NOT_IN_REGISTRY")
    chk("P6_entry", False, "missing")
else:
    first = regB[k]
    rets = [x for x in regB[k:] if x[2].startswith("ret")]
    fr = rets[0] if rets else None
    print("entry=0x%08x bytes=%s disasm=%s %s" % (first[0], rb(first[0], first[1]).hex(" "), first[2], first[3]))
    print("first_ret=%s bytes=%s count_in_window=%d" % (
        ("0x%08x" % fr[0]) if fr else "NONE", (rb(fr[0], fr[1]).hex(" ") if fr else "-"), len(rets)))
    chk("P6_entry", first[2] not in ("nop", "int3"), "0x7c3750 is real instruction")
    chk("P6_ret", fr is not None and fr[0] - 0x7c3750 < 0x200, "first ret within 0x200")
site = 0x7c37c7
print("-- indirect call site 0x%08x --" % site)
print("  pre16  = %s" % rb(site - 16, 16).hex(" "))
print("  at+16  = %s" % rb(site, 16).hex(" "))
dl = list(mdd.disasm(rb(site, 16), site))[:1]
for d in dl:
    print("  insn   = 0x%08x %s %s" % (d.address, d.bytes.hex(" "), d.mnemonic + " " + d.op_str))
chk("P6_indirect", b"\x80\x07" in rb(site, 8), "disp 0x780 bytes 8007 present")

# ---------------- assertions ----------------
print("\n=== ASSERTIONS ===")
for nm, ok, dt in ASS:
    print("%s %s (%s)" % ("PASS" if ok else "FAIL", nm, dt))
pas = sum(1 for _, ok, _ in ASS if ok)
fail = len(ASS) - pas
print("SUMMARY PASS=%d FAIL=%d" % (pas, fail))
