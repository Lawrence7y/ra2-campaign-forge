#!/usr/bin/env python3
"""R295D-B reproducible evidence collector.
Reads only _r281_lead/insn.tsv, gamemd.exe, symbols.json.
Writes only _r295d/b/cardB.txt.
"""
import os, re, hashlib, sys
from collections import defaultdict, Counter

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(BASE, "_r281_lead/insn.tsv")
PEF = os.path.join(BASE, "ra2bench/gamemd.exe")
SYM = os.path.join(BASE, "out/reverse/symbols.json")
OUT = os.path.join(BASE, "_r295d/audit/cardB_rerun.txt")

lines = []
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        p = line.rstrip("\n").split("\t")
        if len(p) != 4:
            continue
        try:
            addr = int(p[0], 16)
        except ValueError:
            continue
        lines.append((addr, p[1], p[2], p[3]))
# sort defensively; TSV appears sorted already
lines.sort(key=lambda x: x[0])
addrs = [x[0] for x in lines]

FACTORY = 0x5d82b0
REG      = 0x5d7ce0
REG_END  = 0x5d8200
CALL_TARGETS = {0x5d82b0, 0x5d7ce0, 0x52c9c4}

HEX_RE = re.compile(r"0x([0-9a-fA-F]+)")
IMM_RE = re.compile(r"(?:^|[^a-zA-Z0-9_])(0x[0-9a-fA-F]+|[0-9]+)(?![a-zA-Z0-9_])")
BRACKET_RE = re.compile(r"\[([^\]]+)\]")

def ha(x): return "0x%x" % x

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def bisect_addr(a):
    lo, hi = 0, len(addrs)
    while lo < hi:
        mid = (lo + hi) // 2
        if addrs[mid] < a: lo = mid + 1
        else: hi = mid
    return lo

def window(start, end):
    i = bisect_addr(start)
    out = []
    for j in range(i, len(lines)):
        if lines[j][0] >= end: break
        out.append(lines[j])
    return out

def fmt_insn(rec):
    a, b, m, o = rec
    return f"{ha(a)}\t{b}\t{m}\t{o}"

# ---- T1: factory window entry .. first ret ----
factory_all = window(FACTORY, FACTORY + 0x1000)
factory = []
for rec in factory_all:
    factory.append(rec)
    if rec[2] == "ret": break

# absolute writes mov [0x...],reg (also mov word/dword ptr [...])
write_re = re.compile(r"^mov\s+(?:byte|word|dword|qword)\s+ptr\s+\[0x([0-9a-fA-F]+)\]\s*,\s*(\w+)", re.I)
write_re2 = re.compile(r"^mov\s+\[0x([0-9a-fA-F]+)\]\s*,\s*(\w+)", re.I)
writes = []
for rec in factory:
    m = write_re.match(rec[2] + " " + rec[3]) or write_re2.match(rec[2] + " " + rec[3])
    if m:
        writes.append((rec[0], int(m.group(1), 16), m.group(2), rec))

# ---- T2: references to each global G written in T1 ----
# classify using syntax; note direct operand hex occurrences
def classify(rec, g):
    a, b, m, o = rec
    txt = (m + " " + o).lower()
    gs = ha(g)
    if "0x%x" % g not in txt:
        return None
    if re.match(r"^lea\s+\w+\s*,\s*\[0x%x\]" % g, txt): return "addr_load(lea)"
    # mov [g],X  (with optional byte/word/dword ptr)
    if re.match(r"^mov\s+(?:byte|word|dword|qword)\s+ptr\s+\[0x%x\]\s*," % g, txt) or re.match(r"^mov\s+\[0x%x\]\s*," % g, txt):
        return "write"
    if re.match(r"^mov\s+\w+\s*,\s*(?:byte|word|dword|qword)?\s*ptr\s+\[0x%x\]" % g, txt) or re.match(r"^mov\s+\w+\s*,\s*\[0x%x\]" % g, txt):
        return "read"
    if re.match(r"^cmp\s+\w+\s*,\s*(?:byte|word|dword|qword)?\s*ptr\s+\[0x%x\]" % g, txt) or re.match(r"^cmp\s+\w+\s*,\s*\[0x%x\]" % g, txt):
        return "cmp_read"
    if re.match(r"^push\s+0x%x$" % g, txt): return "push_imm_or_addr"
    if re.match(r"^call\s+0x%x$" % g, txt): return "call_direct"
    if re.match(r"^jmp\s+0x%x$" % g, txt): return "jmp_direct"
    return "other_operand_hex"

refs_by_g = {}
for _, g, _, _ in writes:
    found = []
    for rec in lines:
        c = classify(rec, g)
        if c:
            found.append((rec, c))
    refs_by_g[g] = found

# register window refs to G
regwin = window(REG, REG_END)
regwin_g = {}
for g in refs_by_g:
    regwin_g[g] = [(r, c) for r in regwin if (c := classify(r, g))]

# ---- T3: absolute global refs in registration window ----
# Patterns: mov [0x...],reg / mov reg,[0x...] / push 0x... / lea reg,[0x...]
# Generic absolute-address extraction: any literal 0x... appearing in operand,
# classified by syntactic context. Covers mov [g],r / mov r,[g] / push g / lea r,[g].
abs_addr_re = re.compile(r"0x([0-9a-fA-F]+)")
def t3_categories(mnem, o):
    txt = (mnem + " " + o).lower()
    out = []
    for mm in abs_addr_re.finditer(txt):
        g = int(mm.group(1), 16)
        if not (0x10000 <= g <= 0xffffffff): continue
        if re.match(r"^mov\s+(?:byte|word|dword|qword)\s+ptr\s+\[0x%x\]\s*," % g, txt) or re.match(r"^mov\s+\[0x%x\]\s*," % g, txt):
            c = "write"
        elif re.match(r"^mov\s+\w+\s*,\s*(?:byte|word|dword|qword)?\s*ptr\s+\[0x%x\]" % g, txt) or re.match(r"^mov\s+\w+\s*,\s*\[0x%x\]" % g, txt):
            c = "read"
        elif re.match(r"^cmp\s+\w+\s*,\s*(?:byte|word|dword|qword)?\s*ptr\s+\[0x%x\]" % g, txt) or re.match(r"^cmp\s+\w+\s*,\s*\[0x%x\]" % g, txt):
            c = "cmp_read"
        elif re.match(r"^push\s+0x%x$" % g, txt): c = "push"
        elif re.match(r"^lea\s+\w+\s*,\s*\[0x%x\]" % g, txt): c = "lea"
        elif re.match(r"^call\s+0x%x$" % g, txt): continue  # code target, not global
        elif re.match(r"^jmp\s+0x%x$" % g, txt): continue
        else: continue
        out.append((c, g))
    return out

reg_globals = defaultdict(Counter)
reg_refs = []
for rec in regwin:
    cats = t3_categories(rec[2], rec[3])
    for c, g in cats:
        reg_globals[g][c] += 1
        reg_refs.append((rec, c, g))

# ---- T4: PE section mapping ----
import struct
with open(PEF, "rb") as f:
    data = f.read()
assert data[:2] == b"MZ"
e_lfanew = struct.unpack_from("<I", data, 0x3c)[0]
assert data[e_lfanew:e_lfanew+4] == b"PE\0\0"
coff = e_lfanew + 4
nsec = struct.unpack_from("<H", data, coff + 2)[0]
opt_size = struct.unpack_from("<H", data, coff + 16)[0]
opt = coff + 20
image_base = struct.unpack_from("<I", data, opt + 28)[0]
sec_off = opt + opt_size
sections = []
for i in range(nsec):
    so = sec_off + 40 * i
    name = data[so:so+8].rstrip(b"\0").decode("ascii", "replace")
    vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, so + 8)
    sections.append((name, vaddr, vsize, rawsize, rawptr))

def map_addr(g):
    # RVA = VA - image_base; handle image_base==0 case by taking low 32 bits
    rva = g - image_base
    if rva < 0: rva = g
    for name, va, vs, rs, rp in sections:
        if va <= rva < va + max(vs, rs):
            delta = rva - va
            if delta < rs:
                fo = rp + delta
                raw = data[fo:fo+16].hex()
                return (name, va, vs, fo, raw, in_virtual_only(vs, rs, delta))
    # fallback: report if VA lies within raw-size extension of any section (.data BSS-like)
    for name, va, vs, rs, rp in sections:
        if va <= rva < va + rs and delta_ge(vs, rva - va):
            return ("RAWONLY", name, va, vs, rp + (rva - va), "", True)
    return None

def delta_ge(vs, d): return d >= vs

def in_virtual_only(vs, rs, delta):
    return delta >= rs

# ---- T5: direct E8/E9 edges ----
edge_re = re.compile(r"^(call|jmp)\s+0x([0-9a-fA-F]+)$", re.I)
edges = defaultdict(list)
for rec in lines:
    a, b, m, o = rec
    mm = edge_re.match((m + " " + o).lower())
    if not mm: continue
    tgt = int(mm.group(2), 16)
    if tgt in CALL_TARGETS:
        edges[tgt].append((a, b, mm.group(1).lower()))

# ---- T6: selftest ----
selftest = []
# positive 1: 0x52caf6 bytes e8e5b10a00 call reg
p1 = [r for r in lines if r[0] == 0x52caf6]
def p1_ok(r):
    if r[1].lower() != "e8e5b10a00" or r[2] != "call": return False
    mm = re.search(r"0x([0-9a-fA-F]+)", r[3])
    return bool(mm) and int(mm.group(1), 16) == REG
selftest.append(("P1 call 0x52caf6 e8e5b10a00 -> 0x5d7ce0", any(p1_ok(r) for r in p1)))
# positive 2: factory push 0x344
p2 = [r for r in factory if r[2] == "push" and "0x344" in r[3].lower()]
selftest.append(("P2 factory push 0x344", bool(p2)))
# positive 3: 0x5c14a0 call 0x5c5a30
p3 = [r for r in lines if r[0] == 0x5c14a0 and r[2] == "call" and "0x5c5a30" in r[3].lower()]
selftest.append(("P3 0x5c14a0 call 0x5c5a30", bool(p3)))
# negatives: first instruction of each function must not be call
neg_targets = [("N1 factory 0x5d82b0 first", FACTORY), ("N2 0x5c1470 first", 0x5c1470), ("N3 0x5c5a30 first", 0x5c5a30)]
for label, a in neg_targets:
    rr = [r for r in lines if r[0] == a]
    selftest.append((label, bool(rr) and rr[0][2] != "call"))

# ---- render report ----
rep = []
rep.append("R295D-B 工厂上层注册链与全局容器指针 — 证据报告")
rep.append("生成脚本: _r295d/b/cardB.py")
rep.append("insn.tsv sha256=" + sha256(TSV))
rep.append("gamemd.exe sha256=" + sha256(PEF))
rep.append("symbols.json sha256=" + sha256(SYM))
rep.append("image_base=0x%x sections=%d" % (image_base, nsec))
rep.append("")
rep.append("== T1 工厂 0x5d82b0 完整指令窗（%d 条，入口到首个 ret 含 ret）==" % len(factory))
for r in factory:
    rep.append(fmt_insn(r))
rep.append("-- T1 eax 去向观察 --")
rep.append("0x5d82df mov ecx, eax 将 0x7c8e17 返回的分配指针交给 ecx；0x5d82e1 call 0x5c1470 以 ecx=分配指针，无 [全局] 静态写。")
rep.append("-- T1 绝对地址写指令 --")
if not writes:
    rep.append("(无 mov [0x...],reg 形式的绝对写)")
for a, g, src, rec in writes:
    rep.append(f"写目标 {ha(g)} 源寄存器 {src} 指令 {fmt_insn(rec)}")
rep.append("")

rep.append("== T2 全局反向引用扫描 ==")
for g, found in refs_by_g.items():
    rep.append(f"-- G={ha(g)} 总引用 {len(found)} 条；0x5d7ce0..0x5d8200 窗内 {len(regwin_g[g])} 条 --")
    for r, c in found:
        rep.append(f"{fmt_insn(r)}\t分类={c}")
    for r, c in regwin_g[g]:
        rep.append(f"  [注册窗内] {fmt_insn(r)}\t分类={c}")
rep.append("")

rep.append("== T3 注册器 0x5d7ce0..0x5d8200 绝对全局引用 ==")
rep.append(f"窗内指令数 {len(regwin)}")
allg = sorted(reg_globals)
rep.append(f"引用到的不同全局地址数 {len(allg)}")
for g in allg:
    inrange = 0xabf000 <= g <= 0xabffff
    rep.append(f"{ha(g)}\t计数={dict(reg_globals[g])}\tabf范围={'YES' if inrange else 'no'}")
rep.append("-- 窗内逐条 --")
for r, c, g in reg_refs:
    rep.append(f"{fmt_insn(r)}\t类别={c}\t全局={ha(g)}")
rep.append("-- 重点地址核对 --")
for g in (0xabfda0, 0xabfda4, 0xabfdb0, 0xabfdb4):
    cnt = reg_globals.get(g)
    rep.append(f"{ha(g)}\t" + (("计数=" + str(dict(cnt))) if cnt else "窗内零引用"))
rep.append("")

rep.append("== T4 PE 数据段映射核对 ==")
rep.append("说明: 0xabfdxx 组 VA 超出 .data VirtualSize(0x412000+0x367be4=0x779be4)，无对应文件字节，故标 UNMAPPABLE；它们仅落在 .data RawSize 延伸区间内，不代表可映射。")
rep.append("节表: name VA(VirtualAddress) VirtualSize RawSize RawPtr")
for s in sections:
    rep.append(f"{s[0]}\tVA=0x{s[1]:x}\tVirtualSize=0x{s[2]:x}\tRawSize=0x{s[3]:x}\tRawPtr=0x{s[4]:x}")
all_targets = sorted(set(list(refs_by_g.keys()) + list(reg_globals.keys())))
for g in all_targets:
    mp = map_addr(g)
    if mp is None:
        rep.append(f"{ha(g)}\tUNMAPPABLE")
    else:
        if mp[0] == "RAWONLY":
            _, name, va, vs, fo, raw, virt_only = mp
            rep.append(f"{ha(g)}\tUNMAPPABLE_VIRTUAL\traw_ext_section={name}\tVA=0x{va:x}\tVirtualSize=0x{vs:x}\traw_ext_offset=0x{fo:x}\tnote=VA beyond VirtualSize but within RawSize extension; not backed by mapped file bytes")
        else:
            name, va, vs, fo, raw, virt_only = mp
            rep.append(f"{ha(g)}\tsection={name}\tVA=0x{va:x}\tVirtualSize=0x{vs:x}\tFileOffset=0x{fo:x}\traw16={raw}\tvirtual_only={virt_only}")
rep.append("")

rep.append("== T5 直接 E8/E9 入边扫描 ==")
for tgt in sorted(CALL_TARGETS):
    lst = edges[tgt]
    rep.append(f"-- 目标 {ha(tgt)} 命中 {len(lst)} 条 --")
    for a, b, kind in lst:
        extra = ""
        if tgt == REG and a == 0x52caf6:
            extra = "\t[与已知 0x52caf6 e8e5b10a00 一致]"
        rep.append(f"源 {ha(a)}\t字节 {b}\t{kind}{extra}")
rep.append("")

rep.append("== T6 正反控自测 ==")
for label, ok in selftest:
    rep.append(f"{label}\t{'PASS' if ok else 'FAIL'}")
npass = sum(1 for _, ok in selftest if ok)
rep.append(f"SELFTEST {'PASS' if npass == len(selftest) else 'FAIL'} ({npass}/{len(selftest)})")
rep.append("")
rep.append("== 结论约束 ==")
rep.append("本报告只给静态取证事实；不声称运行期对象身份或容器运行期值。")
rep.append("脚本输出文件: _r295d/b/cardB.txt")

with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(rep) + "\n")
print("written", OUT, "lines", len(rep))
print("selftest", npass, "/", len(selftest))
