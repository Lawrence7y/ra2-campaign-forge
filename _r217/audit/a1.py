#!/usr/bin/env python3
# R217 卡 C 跨家族审计员 (deepseek, audit) 只读复核脚本
# 一条命令跑完: python3 _r217/audit/a1.py > _r217/audit/a1.txt 2>&1
import sys, os, re, struct, hashlib
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = ROOT + "/ra2bench/gamemd.exe"
OUTDIR = ROOT + "/_r217/audit"

pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
SEC = []
for s in pe.sections:
    SEC.append((s.Name.rstrip(b"\x00").decode("latin1"), IB + s.VirtualAddress,
                s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
data = open(EXE, "rb").read()

def va2off(va):
    for name, va0, vsz, rawp, rawsz in SEC:
        if va0 <= va < va0 + rawsz:
            return rawp + (va - va0)
    return None

def read(va, n):
    off = va2off(va)
    if off is None or off + n > len(data):
        return None
    return data[off:off + n]

def rd32(va):
    b = read(va, 4)
    return None if b is None else struct.unpack_from("<I", b, 0)[0]

def cstr(va, maxn=80):
    out = b""
    for i in range(maxn):
        b = read(va + i, 1)
        if not b or b[0] == 0:
            break
        out += b
    return out.decode("latin1")

md = Cs(CS_ARCH_X86, CS_MODE_32)
TEXT_VA0 = IB + 0x1000     # 0x401000
TEXT_END = 0x7DF38D

def in_text(va):
    return TEXT_VA0 <= va < TEXT_END

def decode1(va):
    b = read(va, 15)
    if b is None:
        return None
    for ins in md.disasm_lite(b, va, 1):
        return ins
    return None

JCC = set("jo jno jb jae je jne jbe ja js jns jp jnp jl jge jle jg jcxz jecxz".split())

def cfg(entry, limit=8000):
    seen, work = {}, [entry]
    while work:
        a = work.pop()
        while True:
            if a in seen or not in_text(a) or len(seen) >= limit:
                break
            ins = decode1(a)
            if ins is None:
                break
            addr, size, mnem, ops = ins
            seen[a] = (addr, size, mnem, ops, read(addr, size))
            if mnem.startswith("ret") or mnem in ("iret", "iretd", "int3", "hlt", "ud2"):
                break
            if mnem == "jmp":
                tgt = None
                if ops and not ops.startswith(("dword", "word", "byte", "[")):
                    try:
                        tgt = int(ops, 16)
                    except ValueError:
                        tgt = None
                if tgt is not None and in_text(tgt):
                    work.append(tgt)
                break
            if mnem in JCC:
                try:
                    tgt = int(ops, 16)
                except ValueError:
                    tgt = None
                if tgt is not None and in_text(tgt):
                    work.append(tgt)
                a = addr + size
                continue
            a = addr + size
    insns = [seen[a] for a in sorted(seen)]
    total = sum(i[1] for i in insns)
    span = (max(i[0] + i[1] for i in insns) - entry) if insns else 0
    return insns, total, span

dumplines = []
CFG = {}
def dumpcf(label, entry):
    insns, total, span = cfg(entry)
    CFG[label] = (insns, total, span)
    dumplines.append("==== %s entry=0x%x n=%d bytes_sum=%d span=%d ====" % (label, entry, len(insns), total, span))
    for addr, size, mnem, ops, raw in insns:
        dumplines.append("0x%08x %2d %-8s %s" % (addr, size, mnem, ops))
    return insns, total, span

F = {"F1": 0x7cc6c3, "F2": 0x7cc752, "F3": 0x7cc7e7, "F4": 0x7cca34,
     "F5": 0x7ccb2e, "F6": 0x7ccf44, "F7": 0x7cca19}
for k in ("F1", "F2", "F3", "F4", "F5", "F6", "F7"):
    dumpcf(k, F[k])
for lbl, ent in (("H1", 0x7d15a0), ("H2", 0x7d0a20), ("H3", 0x7d4bf0), ("H4", 0x7c8e17)):
    dumpcf(lbl, ent)

res = []
def add(tag, verdict, measured, card):
    res.append((tag, verdict, measured, card))

def rets(insns):
    return [i[0] for i in insns if i[2].startswith("ret")]

# ---------------- A1..A7 ----------------
cardA = {
    "A1": ("F1", 61, 143, [0x7cc751]),
    "A2": ("F2", 62, 149, [0x7cc7e6]),
    "A3": ("F3", 166, 562, [0x7cca18]),
    "A4": ("F4", 96, 250, [0x7ccb29, 0x7ccb2d]),
    "A5": ("F5", 329, 1007, [0x7ccf1c]),
    "A6": ("F6", 51, 111, [0x7ccfb2]),
    "A7": ("F7", 8, 27, [0x7cca33]),
}
for tag, (k, n, by, rl) in cardA.items():
    insns, total, span = CFG[k]
    r = rets(insns)
    meas = "entry=0x%x n=%d bytes_sum=%d span=%d rets=%s" % (
        F[k], len(insns), total, span, ",".join("0x%x" % x for x in r))
    ok = (len(insns) == n and total == by and r == rl)
    if tag == "A7":
        first = insns[0]
        meas += " first='%s %s'" % (first[2], first[3])
        ok = ok and first[2] == "push" and first[3] == "0"
    add(tag, "TRUE" if ok else "FALSE", meas,
        "entry=0x%x n=%d bytes=%d rets=%s%s" % (F[k], n, by,
        ",".join("0x%x" % x for x in rl), " first=push 0" if tag == "A7" else ""))

# ---------------- A8 全节 dword 立即数扫描 ----------------
a8_meas, a8_ok = [], True
for k in ("F1", "F2", "F3", "F4", "F5", "F6", "F7"):
    pat = struct.pack("<I", F[k])
    cnt, where = 0, []
    for name, va0, vsz, rawp, rawsz in SEC:
        blob = data[rawp:rawp + rawsz]
        st = 0
        while True:
            j = blob.find(pat, st)
            if j < 0:
                break
            cnt += 1
            if len(where) < 4:
                where.append("%s+0x%x" % (name, va0 + j))
            st = j + 1
    a8_meas.append("%s=0x%x:cnt=%d%s" % (k, F[k], cnt, ("@" + ",".join(where)) if where else ""))
    if cnt:
        a8_ok = False
add("A8", "TRUE" if a8_ok else "FALSE", " ".join(a8_meas), "7 个入口 dword 引用数均 0")

# ---------------- A9/A10 F5 分派模拟 ----------------
f5 = CFG["F5"][0]
by = {i[0]: i for i in f5}
DEFAULT = 0x7ccf18

CHAIN = ("movsx", "sub", "add", "dec", "inc", "cmp", "je", "jne", "jg", "jge", "jl", "jle",
         "ja", "jb", "jae", "jbe", "jmp", "push", "pop")
NEUTRAL = ("push", "pop")   # 不影响 eax/标志位，分派链上可跳过

def sim(c):
    """只走 F5 的分派链（eax 算术 + je/jne/jcc），遇到非链指令即停：
       停在 je 命中 -> je-leaf；停在 jne 未命中 -> jne 落体；其余 -> handler/other。"""
    eax = c if c < 0x80 else c - 0x100
    rhs = None
    ip = F["F5"]
    last = None
    for _ in range(120):
        ins = by.get(ip)
        if ins is None:
            return ("ESCAPE", ip, last)
        addr, size, mnem, ops, raw = ins
        if addr == DEFAULT:
            return ("DEFAULT", addr, last)
        if mnem in NEUTRAL or (mnem == "mov" and not ops.startswith("eax,")):
            ip = addr + size
            continue
        if mnem not in CHAIN:
            if last and last[1] == "jne" and not last[2]:
                return ("JNE_FALL", addr, last)
            return ("HANDLER", addr, last)
        if mnem == "movsx":
            eax = c if c < 0x80 else c - 0x100
            rhs = None
        elif mnem == "sub" and ops.startswith("eax,"):
            eax -= int(ops.split(",", 1)[1].strip(), 16)
            rhs = 0
        elif mnem == "add" and ops.startswith("eax,"):
            eax += int(ops.split(",", 1)[1].strip(), 16)
            rhs = 0
        elif mnem in ("dec", "inc") and ops.strip() == "eax":
            eax += -1 if mnem == "dec" else 1
            rhs = 0
        elif mnem == "cmp" and ops.startswith("eax,"):
            rhs = int(ops.split(",", 1)[1].strip(), 16)
        elif mnem in JCC:
            if rhs is None:
                return ("UNKNOWN", addr, last)
            if mnem == "je":
                taken = (eax == rhs)
            elif mnem == "jne":
                taken = (eax != rhs)
            else:
                sa = eax if eax < 0x80000000 else eax - 0x100000000
                sb = rhs if rhs < 0x80000000 else rhs - 0x100000000
                taken = {"jg": sa > sb, "jge": sa >= sb, "jl": sa < sb, "jle": sa <= sb,
                         "ja": eax > rhs, "jb": eax < rhs, "jae": eax >= rhs,
                         "jbe": eax <= rhs}.get(mnem)
                if taken is None:
                    return ("UNKNOWN", addr, last)
            last = (addr, mnem, taken)
            ip = int(ops, 16) if taken else (addr + size)
            continue
        elif mnem == "jmp" and ops.startswith("0x"):
            ip = int(ops, 16)
            continue
        ip = addr + size
    return ("LOOP", ip, last)

spec = []
cls = {"je": [], "jne": [], "other": []}
for c in range(256):
    out, addr, last = sim(c)
    if out == "HANDLER":
        spec.append(c)
        if last and last[1] == "je" and last[2]:
            cls["je"].append(c)
        elif last and last[1] == "jne" and not last[2]:
            cls["jne"].append(c)
        else:
            cls["other"].append((c, last))
    elif out == "JNE_FALL":
        spec.append(c)
        cls["jne"].append(c)
    elif out == "DEFAULT":
        pass
    else:
        cls["other"].append((c, out, last))
chars = "".join(chr(c) for c in sorted(spec))
exp = "%ABHIMSUWXYZabcdjmpwxyz"
a9ok = (len(spec) == 23 and chars == exp)
add("A9", "TRUE" if a9ok else "FALSE",
    "size=%d set=%s other=%s" % (len(spec), chars, cls["other"]),
    "size=23 set=%ABHIMSUWXYZabcdjmpwxyz")

je_c = [chr(c) for c in cls["je"]]
jf_c = [chr(c) for c in cls["jne"]]
inter = set(je_c) & set(jf_c)
a10ok = len(je_c) == 19 and len(jf_c) == 4 and not inter
add("A10", "TRUE" if a10ok else "FALSE",
    "je_leaf=%d[%s] jne_fall=%d[%s] inter=%s other=%d" % (
        len(je_c), "".join(je_c), len(jf_c), "".join(jf_c),
        "".join(sorted(inter)) or "empty", len(cls["other"])),
    "je 叶 19 / jne 落体 4 / 交集为空")

# ---------------- A11 循环次数 ----------------
def loopcounts(k):
    insns = CFG[k][0]
    movs = [(i[0], i[3]) for i in insns
            if i[2] == "mov" and i[3].startswith("dword ptr [ebp")
            and re.search(r"\], (0x[0-9a-f]+|\d+)$", i[3])]
    seq = []
    for addr, ops in movs:
        v = int(ops.rsplit(",", 1)[1].strip(), 0)
        seq.append((addr, v))
    pushpop = []
    for i in range(len(insns) - 1):
        a, sz, m, o, r = insns[i]
        b = insns[i + 1]
        if m == "push" and o in ("7", "0xc") and b[2] == "pop":
            pushpop.append((a, int(o, 16)))
    return seq, pushpop

f1m, f1p = loopcounts("F1")
f2m, f2p = loopcounts("F2")
f3m, f3p = loopcounts("F3")
f3seq = [v for a, v in f3m]
a11ok = ([v for a, v in f1m] == [7] and [v for a, v in f2m] == [12] and f3seq == [7, 12, 7, 12])
add("A11", "TRUE" if a11ok else "FALSE",
    "F1 movimm=%s push/pop=%s | F2 movimm=%s push/pop=%s | F3 seq=%s @%s" % (
        [v for a, v in f1m], [v for a, v in f1p], [v for a, v in f2m],
        [v for a, v in f2p], f3seq, ["0x%x" % a for a, v in f3m]),
    "F1=7 F2=12 F3 执行序 7,12,7,12")

# ---------------- A12/A13 结构偏移 ----------------
MEMRE = re.compile(r"\[([^\]]+)\]")
REGS = re.compile(r"\b(eax|ebx|ecx|edx|esi|edi|esp|ebp)\b")
def structdisps(k):
    out = set()
    detail = []
    for addr, size, mnem, ops, raw in CFG[k][0]:
        if mnem not in ("mov", "movzx", "movsx", "push", "lea", "cmp", "test", "add", "sub", "and"):
            continue
        for m in MEMRE.finditer(ops):
            e = m.group(1)
            regs = REGS.findall(e)
            # 只取单寄存器加位移形式（结构字段寻址）；排除 ebp 栈帧与双寄存器算术
            if len(regs) != 1 or regs[0] == "ebp":
                continue
            mm = re.search(r"([+-]) (0x[0-9a-f]+)", e)
            if not mm:
                continue
            v = int(mm.group(2), 16)
            v = v if mm.group(1) == "+" else -v
            out.add(v)
            detail.append((addr, "%s %s" % (mnem, ops), v))
    return out, detail

f1d, f1a = structdisps("F1")
f2d, f2a = structdisps("F2")
f3d, f3a = structdisps("F3")
f1nz = {abs(x) for x in f1d if x != 0}
f2nz = {abs(x) for x in f2d if x != 0}
f3nz = {abs(x) for x in f3d if x != 0}
a12ok = (f1nz == {0x1c} and f2nz == {0x30, 0x38})
add("A12", "TRUE" if a12ok else "FALSE",
    "F1=%s F2=%s 0x38+0x30=0x%x" % (
        sorted("0x%x" % x for x in f1nz), sorted("0x%x" % x for x in f2nz), 0x38 + 0x30),
    "F1={0x1c} F2={0x30,0x38} 0x38+0x30=0x68")

exp13 = {0x1c, 0x30, 0x38, 0x68, 0x98, 0x9c, 0xa0, 0xa4, 0xa8, 0xac}
a13ok = (f3nz == exp13)
add("A13", "TRUE" if a13ok else "FALSE",
    "F3=%s count=%d 额外=%s 缺失=%s" % (
        sorted("0x%x" % x for x in f3nz), len(f3nz),
        sorted("0x%x" % x for x in (f3nz - exp13)), sorted("0x%x" % x for x in (exp13 - f3nz))),
    "F3={0x1c,0x30,0x38,0x68,0x98,0x9c,0xa0,0xa4,0xa8,0xac} 共 10")

# ---------------- A14 分配尺寸表达式 ----------------
def find_add2(k):
    hit = []
    for addr, size, mnem, ops, raw in CFG[k][0]:
        if mnem == "lea" and re.search(r"\+\s*2\s*\]\s*$", ops):
            hit.append((addr, "%s %s" % (mnem, ops)))
    return hit
f1_add2 = find_add2("F1")
f2_add2 = find_add2("F2")
f3_0xac = [(i[0], "%s %s" % (i[2], i[3])) for i in CFG["F3"][0] if re.search(r"0xac", i[3])]
alloc_ok = bool(f1_add2) and bool(f2_add2) and any(t == "add eax, 0xac" for a, t in f3_0xac)
site_cited = [t for a, t in f3_0xac if a == 0x7cc8cd]
site_is_alloc = bool(site_cited) and site_cited[0] == "add eax, 0xac"
if alloc_ok and site_is_alloc:
    v14 = "TRUE"
elif alloc_ok and not site_is_alloc:
    v14 = "DIFF"
else:
    v14 = "FALSE"
add("A14", v14,
    "F1_plus2=%s F2_plus2=%s F3_0xac=%s 卡面站点0x7cc8cd实测=%s 真正分配站点=%s" % (
        ["0x%x:%s" % t for t in f1_add2], ["0x%x:%s" % t for t in f2_add2],
        ["0x%x:%s" % t for t in f3_0xac], site_cited,
        ["0x%x:%s" % (a, t) for a, t in f3_0xac if t == "add eax, 0xac"]),
    "F1/F2 尺寸含 +2；F3 尺寸含 +0xac（卡面给站点 0x7cc8cd）")

# ---------------- A15 字节立即数写 ----------------
def byteimmwrites(k, value=None):
    hit = []
    for addr, size, mnem, ops, raw in CFG[k][0]:
        if mnem not in ("mov", "and", "or", "xor", "add", "sub"):
            continue
        if not ops.startswith("byte ptr"):
            continue
        tgt, _, src = ops.partition(",")
        src = src.strip()
        if not src.startswith("0x") and not src.isdigit():
            continue
        v = int(src, 0)
        if value is None or v == value:
            hit.append((addr, "%s %s" % (mnem, ops)))
    return hit
f1_3a = byteimmwrites("F1", 0x3a)
f2_3a = byteimmwrites("F2", 0x3a)
f3_any = byteimmwrites("F3", None)
a15ok = (len(f1_3a) == 2 and len(f2_3a) == 2 and len(f3_any) == 0)
add("A15", "TRUE" if a15ok else "FALSE",
    "F1_0x3a=%d%s F2_0x3a=%d%s F3_byte_writes=%d%s" % (
        len(f1_3a), ["0x%x" % a for a, t in f1_3a],
        len(f2_3a), ["0x%x" % a for a, t in f2_3a],
        len(f3_any), ["0x%x:%s" % t for t in f3_any]),
    "F1=2 F2=2 F3=0")

# ---------------- B 组 ----------------
p0 = rd32(0x87c1e0)
add("B1", "TRUE" if p0 == 0x87c1e8 else "FALSE",
    "dword[0x87c1e0]=0x%x" % p0 if p0 is not None else "unreadable", "0x87c1e8")

b2 = 0x87c1e8
slots, bad = [], []
for i in range(45):
    v = rd32(b2 + 4 * i)
    slots.append(v)
    if v is None:
        bad.append(i)
add("B2", "TRUE" if not bad else "FALSE",
    "读取 45 项 %s, 末项偏移=0x%x" % ("全部成功" if not bad else "失败 %s" % bad, 4 * 44),
    "45 项 0x000..0x0b0")

def slotstr(i):
    v = slots[i]
    if v is None:
        return None
    if va2off(v) is None:
        return "<badva 0x%x>" % v
    return cstr(v, 40)

exp_abbr = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]
exp_full = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]
exp_mab = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
exp_mfull = ["January", "February", "March", "April", "May", "June", "July", "August",
             "September", "October", "November", "December"]

def check(tag, idx, cnt, exp, card):
    got = [slotstr(idx + i) for i in range(cnt)]
    ok = got == exp
    s = ",".join("+0x%x=%s" % (4 * (idx + i), got[i]) for i in range(cnt))
    add(tag, "TRUE" if ok else "FALSE", s, card)

check("B3", 0, 7, exp_abbr, "+0x00..0x18 -> Sun..Sat")
check("B4", 7, 7, exp_full, "+0x1c..0x34 -> Sunday..Saturday")
check("B5", 14, 12, exp_mab, "+0x38..0x64 -> Jan..Dec")
check("B6", 26, 12, exp_mfull, "+0x68..0x94 -> January..December")
add("B7", "TRUE" if slotstr(38) == "AM" and slotstr(39) == "PM" else "FALSE",
    "+0x98=%r +0x9c=%r" % (slotstr(38), slotstr(39)), "AM / PM")
b8 = [slotstr(40), slotstr(41), slotstr(42)]
add("B8", "TRUE" if b8 == ["M/d/yy", "dddd, MMMM dd, yyyy", "H:mm:ss"] else "FALSE",
    "+0xa0=%r +0xa4=%r +0xa8=%r" % tuple(b8), "M/d/yy / dddd, MMMM dd, yyyy / H:mm:ss")
add("B9", "TRUE" if slots[43] == 0 and slots[44] == 0 else "FALSE",
    "+0xac=%s +0xb0=%s" % (slots[43], slots[44]), "0 / 0")
add("B10", "TRUE" if slots[18] == slots[30] else "FALSE",
    "+0x48=0x%x %r / +0x78=0x%x %r" % (slots[18], slotstr(18), slots[30], slotstr(30)),
    "+0x48 与 +0x78 同一地址")

# ---------------- C 组 ----------------
h1 = CFG["H1"]
h1r = rets(h1[0])
h1b = b"".join(i[4] for i in h1[0])
ok = (struct.pack("<I", 0x7efefeff) in h1b and struct.pack("<I", 0x81010100) in h1b
      and len(h1[0]) == 44 and h1[1] == 0x7b and h1r == [0x7d15fc, 0x7d1606, 0x7d1610, 0x7d161a])
add("C1", "TRUE" if ok else "FALSE",
    "magic=%s/%s n=%d bytes=%d rets=%s" % (
        struct.pack("<I", 0x7efefeff) in h1b, struct.pack("<I", 0x81010100) in h1b,
        len(h1[0]), h1[1], ",".join("0x%x" % x for x in h1r)),
    "两魔数/n=44/0x7b/4 ret(0x7d15fc,0x7d1606,0x7d1610,0x7d161a)")

h2 = CFG["H2"]
rep = [i for i in h2[0] if i[2].startswith("rep")]
bases = []
for i in h2[0]:
    if i[2] == "jmp" and "dword ptr [" in i[3] and "*4" in i[3]:
        seg = i[3].split("+")[-1].strip().rstrip("]").strip()
        try:
            bases.append(int(seg, 16))
        except ValueError:
            bases.append(seg)
uniq = sorted(set(bases))
ok = bool(rep) and len(uniq) == 7
add("C2", "TRUE" if ok else "FALSE",
    "rep_movsd=%d jmp_ind_sites=%d distinct_bases=%d[%s] sites=[%s]" % (
        len(rep), len(bases), len(uniq),
        ",".join("0x%x" % b if isinstance(b, int) else str(b) for b in uniq),
        ",".join("%s@0x%x" % (i[3], i[0]) for i in h2[0]
                 if i[2] == "jmp" and "dword ptr [" in i[3] and "*4" in i[3])),
    "含 rep movsd；7 个不同基址 jmp [reg*4+BASE]")

h3 = CFG["H3"]
h3r = rets(h3[0])
ok = len(h3[0]) == 52 and h3[1] == 134 and h3r == [0x7d4cc1, 0x7d4cce, 0x7d4cd7, 0x7d4cdf]
add("C3", "TRUE" if ok else "FALSE",
    "n=%d bytes=%d rets=%s" % (len(h3[0]), h3[1], ",".join("0x%x" % x for x in h3r)),
    "n=52/134/4 ret(0x7d4cc1,0x7d4cce,0x7d4cd7,0x7d4cdf)")

def callers(t):
    lo, hi = TEXT_VA0, TEXT_END
    blob = data[va2off(lo):va2off(lo) + (hi - lo)]
    out = []
    for i in range(len(blob) - 5):
        if blob[i] in (0xE8, 0xE9):
            rel = struct.unpack_from("<i", blob, i + 1)[0]
            if lo + i + 5 + rel == t:
                out.append(lo + i)
    return out

h4 = CFG["H4"]
h4r = rets(h4[0])
c4 = callers(0x7c8e17)
ok = len(h4[0]) == 6 and h4[1] == 0xe and h4r == [0x7c8e24] and len(c4) >= 2000
add("C4", "TRUE" if ok else "FALSE",
    "n=%d bytes=%d rets=%s callers=%d head=%s" % (
        len(h4[0]), h4[1], ",".join("0x%x" % x for x in h4r), len(c4),
        ",".join("0x%x" % x for x in c4[:3])),
    "n=6/0xe/ret 0x7c8e24/callers>=2000")

c5 = callers(0x7cca19)
add("C5", "TRUE" if c5 == [0x77a50a, 0x77a528, 0x77a6ad, 0x77a6d8] else "FALSE",
    "callers=%d[%s]" % (len(c5), ",".join("0x%x" % x for x in c5)),
    "恰 4: 0x77a50a,0x77a528,0x77a6ad,0x77a6d8")
c6 = callers(0x7ccb2e)
add("C6", "TRUE" if c6 == [0x7ccaf1, 0x7cd2c1] else "FALSE",
    "callers=%d[%s]" % (len(c6), ",".join("0x%x" % x for x in c6)),
    "恰 2: 0x7ccaf1,0x7cd2c1")

# ---------------- 输出 ----------------
print("# R217 卡 C 审计 (deepseek, audit) 独立复算")
print("# exe=%s sha256=%s" % (EXE, hashlib.sha256(data).hexdigest()))
print("# imagebase=0x%x" % IB)
for name, va0, vsz, rawp, rawsz in SEC:
    print("#   %-8s va=0x%08x vsize=0x%x raw=0x%x rawsize=0x%x" % (name, va0, vsz, rawp, rawsz))
print()
for tag, verdict, measured, card in res:
    print("%s %s | %s | %s" % (tag, verdict, measured, card))
nt = sum(1 for r in res if r[1] == "TRUE")
nf = sum(1 for r in res if r[1] == "FALSE")
nd = sum(1 for r in res if r[1] == "DIFF")
ns = sum(1 for r in res if r[1] == "SKIP")
print()
print("汇总: TRUE=%d FALSE=%d DIFF=%d SKIP=%d 共 %d 条" % (nt, nf, nd, ns, len(res)))
print()
print("## 非 TRUE 明细")
for tag, verdict, measured, card in res:
    if verdict != "TRUE":
        print("%s %s | 实测: %s | 卡面: %s" % (tag, verdict, measured, card))

with open(OUTDIR + "/dump.txt", "w") as f:
    f.write("\n".join(dumplines) + "\n")
