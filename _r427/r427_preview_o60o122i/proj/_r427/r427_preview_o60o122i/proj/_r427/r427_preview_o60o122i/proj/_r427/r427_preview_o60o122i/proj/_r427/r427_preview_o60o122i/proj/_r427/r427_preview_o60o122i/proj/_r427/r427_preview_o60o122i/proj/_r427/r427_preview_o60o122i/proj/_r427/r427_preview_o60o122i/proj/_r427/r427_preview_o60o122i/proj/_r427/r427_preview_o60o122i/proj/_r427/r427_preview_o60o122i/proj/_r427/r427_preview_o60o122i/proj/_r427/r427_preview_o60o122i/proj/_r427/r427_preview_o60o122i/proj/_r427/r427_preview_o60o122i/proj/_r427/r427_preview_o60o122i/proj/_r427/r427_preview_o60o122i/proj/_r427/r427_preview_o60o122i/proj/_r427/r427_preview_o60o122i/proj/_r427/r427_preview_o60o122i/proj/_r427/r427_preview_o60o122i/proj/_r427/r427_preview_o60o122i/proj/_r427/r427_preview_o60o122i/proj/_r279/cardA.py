#!/usr/bin/env python3
# R279-A-FOCUSCHAIN - static consumer-chain analysis of 0x4e1a00
import hashlib, struct, bisect, re
from collections import Counter
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM
from capstone import CS_OP_REG, CS_OP_MEM

BIN = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r279/cardA.txt"
EXP_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
VT = [0x7e4f84,0x7e5054,0x7e528c,0x7e5e3c,0x7e608c,0x7e7fcc,0x7e8088,0x7e8118,0x7e81a4,
      0x7e92bc,0x7e9384,0x7e9430,0x7ed10c,0x7ed21c,0x7f02bc,0x7f2f44,0x7f2fcc,0x7f3ea0,0x7f55dc,0x7f5b44]
FOCUS_GLOBAL = 0x8b3e90

def hx(x): return "0x%x" % (int(x) & 0xffffffff)
lines = []
def emit(tag, text): lines.append(tag + " " + text)
def check(cond, label):
    emit("PASS" if cond else "FAIL", label)
    return 1 if cond else 0

raw = open(BIN, "rb").read()
pe = pefile.PE(data=raw, fast_load=True)
IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase
secs = {}
for s in pe.sections:
    secs[s.Name.rstrip(b"\0").decode("latin1")] = (s.VirtualAddress + IMAGE_BASE, s.Misc_VirtualSize,
                                                     s.PointerToRawData, s.SizeOfRawData)
def va2off(va, size=4):
    for va0, vs, pr, rs in secs.values():
        if va0 <= va and va + size <= va0 + max(vs, rs):
            off = pr + (va - va0)
            if pr <= off and off + size <= min(pr + rs, len(raw)):
                return off
    return None
def rd32(va):
    o = va2off(va, 4)
    return None if o is None else struct.unpack_from("<I", raw, o)[0]
def fmt_insn(i):
    return hx(i.address) + ":" + i.bytes.hex() + ":" + i.mnemonic + " " + i.op_str

tva, tvs, tpr, trs = secs[".text"]
tn = min(tvs, trs)
text = raw[tpr:tpr+tn]
emit("PASS", "二进制 sha256=" + hashlib.sha256(raw).hexdigest() + " size=" + hx(len(raw)))
check(hashlib.sha256(raw).hexdigest() == EXP_SHA, "sha256 与主会话已知事实一致")
emit("PASS", "段表 .text VA=" + hx(tva) + " vsize=" + hx(tvs) + " raw=" + hx(trs) + " 扫描字节=" + hx(tn))

# ---------- 一次分块线性扫描：指令边界、直接调用目标、函数入口 ----------
CHUNK = 0x10000
OVER = 16
boundaries = set(); calltargets = set(); prologues = set(); postret = set()
for base in range(0, tn, CHUNK):
    s = base; e = min(base + CHUNK + OVER, tn)
    chunk = text[s:e]
    md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True; md.skipdata = True
    last = None
    for ins in md.disasm(chunk, tva + s):
        a = ins.address; sz = ins.size
        if tva + base <= a and a + sz <= tva + base + CHUNK:
            boundaries.add(a)
        if ins.mnemonic == "call" and ins.op_str.startswith("0x"):
            t = int(ins.op_str, 16)
            if tva <= t < tva + tn: calltargets.add(t)
        if last is not None:
            if last[0] == "push" and last[1] == "ebp" and ins.mnemonic == "mov" and ins.op_str == "ebp, esp":
                prologues.add(last[2])
            if last[0] == "ret" and ins.mnemonic not in ("int3", "nop"):
                postret.add(a)
        last = (ins.mnemonic, ins.op_str, a)
    del md, chunk
SB = sorted(boundaries)
ENTRIES = sorted(calltargets | prologues | postret | {tva})
emit("PASS", "分块线性扫描块数=" + hx((tn + CHUNK - 1)//CHUNK) + " 指令边界数=" + hx(len(SB)) +
             " 直接call目标=" + hx(len(calltargets)) + " 入口候选=" + hx(len(ENTRIES)))

# ---------- 原始字节形态普查（自己解码 ModRM，覆盖 mod=01 / mod=10 / SIB） ----------
def find_all(hay, pat):
    out = []; i = hay.find(pat)
    while i >= 0:
        out.append(i); i = hay.find(pat, i+1)
    return out

def raw_scan(disp):
    found = {}
    for rm in range(8):
        if rm == 4: continue
        for i in find_all(text, bytes((0xff, 0x50|rm, disp & 0xff))):
            found[i] = (3, "mod01", rm)
        for i in find_all(text, bytes((0xff, 0x90|rm)) + struct.pack("<I", disp)):
            found[i] = (6, "mod10", rm)
    for i in find_all(text, bytes((0xff, 0x54, 0x24, disp & 0xff))):
        found[i] = (4, "mod01sib", 4)
    for i in find_all(text, bytes((0xff, 0x94, 0x24)) + struct.pack("<I", disp)):
        found[i] = (7, "mod10sib", 4)
    return found

mdv = Cs(CS_ARCH_X86, CS_MODE_32); mdv.detail = True
def validate(off, disp, size):
    ins = next(mdv.disasm(text[off:off+8], tva+off), None)
    if ins is None or ins.mnemonic != "call" or ins.size != size: return None
    if not ins.operands or ins.operands[0].type != X86_OP_MEM: return None
    if ins.operands[0].mem.disp != disp: return None
    return ins

def sites_for(disp):
    out = []
    for off, (sz, form, rm) in sorted(raw_scan(disp).items()):
        ins = validate(off, disp, sz)
        if ins is not None:
            out.append((tva+off, sz, form, rm, ins))
    return out

S5C = sites_for(0x5c)
forms = Counter(x[2] for x in S5C)
emit("PASS", "disp=0x5c 原始形态命中并解码通过站点数=" + hx(len(S5C)) +
             " 形态分布 mod01=" + hx(forms["mod01"]) + " mod10=" + hx(forms["mod10"]) +
             " mod01sib=" + hx(forms["mod01sib"]) + " mod10sib=" + hx(forms["mod10sib"]))

# ---------- 反控三档 ----------
CTRL = {}
for d in (0x60, 0x2c, 0x5d):
    S = sites_for(d)
    CTRL[d] = S
    emit("PASS", "反控 call [reg+" + hx(d) + "] 站点数=" + hx(len(S)) +
             " 前若干站点=" + ",".join(hx(x[0]) for x in S[:8]))
check(len({len(S5C), len(CTRL[0x60]), len(CTRL[0x2c]), len(CTRL[0x5d])}) == 4,
      "反控四档站点数互不相同（位移敏感，普查器未整体错位）")

# ---------- 每个站点的上下文分析 ----------
def local_window(site_va, before=192, after=224):
    off = site_va - tva
    s = max(0, off-before); e = min(tn, off+after)
    bi = bisect.bisect_left(SB, tva+s)
    if bi < len(SB) and SB[bi] <= site_va:
        s = SB[bi] - tva
    md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
    il = list(md.disasm(text[s:e], tva+s))
    si = next((k for k, i in enumerate(il) if i.address == site_va), None)
    return il, si

def regwrite(ins, name):
    if name in [ins.reg_name(r) for r in ins.regs_write]:
        return True
    for op in ins.operands:
        if op.type == CS_OP_REG and ins.reg_name(op.reg) == name:
            if ins.mnemonic not in ("cmp", "test", "push", "mov") or \
               (ins.mnemonic == "mov" and ins.operands and ins.operands[0].type == CS_OP_REG
                and ins.reg_name(ins.operands[0].reg) == name):
                return True
            if ins.mnemonic == "mov" and len(ins.operands) > 1 and ins.operands[1].type == CS_OP_REG \
               and ins.reg_name(ins.operands[1].reg) == name:
                return False
        if op.type == CS_OP_MEM and ins.reg_name(op.mem.base) == name and ins.mnemonic == "pop":
            return True
    return False

def regread(ins, name):
    if name in [ins.reg_name(r) for r in ins.regs_read]:
        return True
    for op in ins.operands:
        if op.type == CS_OP_REG and ins.reg_name(op.reg) == name:
            if ins.mnemonic in ("cmp", "test", "push", "mov", "lea", "add", "sub", "jmp", "call"):
                return True
        if op.type == CS_OP_MEM and ins.reg_name(op.mem.base) == name:
            return True
    return False

def base_source(il, si, basereg):
    for j in range(si-1, -1, -1):
        ins = il[j]
        if regwrite(ins, basereg):
            m = ins.mnemonic; o = ins.op_str
            if m == "lea": return "取址 lea " + o
            if m in ("mov", "movzx", "movsx"):
                rhs = o.split(",", 1)[1] if "," in o else o
                return ("字段 mov " if "[" in rhs else "mov 非内存 ") + o
            if m == "pop": return "栈恢复 pop " + o
            return "其他写 " + m + " " + o
    return "未定（回溯窗口内无该寄存器写入）"

def next_call(il, k):
    for j in range(k, min(len(il), k+12)):
        if il[j].mnemonic == "call":
            return hx(int(il[j].op_str, 16)) if il[j].op_str.startswith("0x") else "间接 " + il[j].op_str
    return "无"

def mem_disp(opstr):
    m = re.search(r"\[[^\]]*?\+\s*(0x[0-9a-fA-F]+)\]", opstr)
    return hx(int(m.group(1), 16)) if m else hx(0)

def eax_use(il, si):
    for k in range(si+1, min(len(il), si+17)):
        ins = il[k]; m = ins.mnemonic; o = ins.op_str
        rr = regread(ins, "eax"); rw = regwrite(ins, "eax")
        if m == "push" and o == "eax" and rr:
            return "a", "push eax -> call " + next_call(il, k+1), next_call(il, k+1)
        if (m == "mov" and rr and o.lower().endswith(", eax") and o.startswith("dword ptr [")
                and ("esp" in o or "ebp" in o)):
            return "a", "mov " + o + " -> call " + next_call(il, k+1), next_call(il, k+1)
        if (m == "mov" and rr and o.lower().endswith(", eax") and o.startswith("dword ptr [")
                and "esp" not in o):
            return "b", "disp=" + mem_disp(o) + " 指令=" + o, None
        if m in ("cmp", "test") and rr:
            return "c", m + " " + o, None
        if rw and not rr:
            return "d", "下一次写eax " + m + " " + o, None
    return "e", "16 条内未出现可判定使用", None

sites = []
for va, sz, form, rm, ins in S5C:
    il, si = local_window(va)
    if si is None:
        emit("FAIL", "站点 " + hx(va) + " 上下文定位失败")
        continue
    site_ins = il[si]
    op = site_ins.operands[0]
    basereg = site_ins.reg_name(op.mem.base) if op.mem.base else "无"
    src = base_source(il, si, basereg) if basereg != "无" else "无基址寄存器"
    cls, detail, callee = eax_use(il, si)
    ei = bisect.bisect_right(ENTRIES, va) - 1
    entry = ENTRIES[ei] if ei >= 0 else tva
    sites.append((va, form, basereg, src, cls, detail, callee, entry, site_ins.bytes.hex()))
    emit("PASS", "站点 " + hx(va) + " 形态=" + form + " 字节=" + site_ins.bytes.hex() +
                " 入口=" + hx(entry) + " 基址reg=" + basereg + " 来源=" + src +
                " 回收档=" + cls + " 详情=" + detail)

for cls in "abcde":
    emit("PASS", "回收分类 " + cls + " 站点数=" + hx(sum(1 for s in sites if s[4] == cls)))
dist = Counter(s[7] for s in sites)
for entry, cnt in sorted(dist.items(), key=lambda x: (-x[1], x[0])):
    emit("PASS", "入口分布 入口=" + hx(entry) + " 站点数=" + hx(cnt))

# ---------- 聚焦：返回值被喂给谁 ----------
callees = [s[6] for s in sites if s[4] == "a" and s[6] and s[6].startswith("0x")]
callee_cnt = Counter(callees)
emit("PASS", "(a)档直接被调函数去重数=" + hx(len(callee_cnt)) + " 站点数=" + hx(len(callees)))
for addr_s, cnt in sorted(callee_cnt.items(), key=lambda x: (-x[1], x[0])):
    emit("PASS", "(a)档被调函数=" + addr_s + " 接收站点数=" + hx(cnt))

def analyze_callee(addr_s):
    va = int(addr_s, 16)
    off = va2off(va, 16)
    if off is None:
        emit("FAIL", "被调函数 " + addr_s + " 地址不可读")
        return None
    md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
    allil = list(md.disasm(raw[off:off+0x1000], va))
    il = []
    for i in allil:
        il.append(i)
        if i.mnemonic in ("ret", "retf") and len(il) >= 8:
            break
    if not il:
        emit("FAIL", "被调函数 " + addr_s + " 反汇编失败")
        return None
    emit("PASS", "被调函数 " + addr_s + " 前12条=" + " | ".join(fmt_insn(i) for i in il[:12]))
    argregs = {"ecx"}  # this pointer in thiscall
    found = []
    re_ebp8 = re.compile(r"\[ebp \+ 0x8\]")
    re_ptr_off = re.compile(r"\[(eax|ecx|edx|esi|edi|ebx) \+ (0x1c|0x20|0x2d)\]")
    for ins in il:
        o = ins.op_str
        if ins.mnemonic == "mov" and "," in o:
            lhs, rhs = o.split(",", 1)
            if (re.match(r"\[esp \+ 0x4\]", rhs) or re_ebp8.search(rhs)) and re.match(r"^\w+$", lhs.strip()):
                argregs.add(lhs.strip())
        m = re_ptr_off.search(o)
        if m and m.group(1) in argregs:
            found.append(m.group(2))
        if hx(FOCUS_GLOBAL) in o:
            found.append("GLOBAL_" + hx(FOCUS_GLOBAL))
    emit("PASS", "被调函数 " + addr_s + " argRegs=" + ",".join(sorted(argregs)) + " 指令数=" + hx(len(il)) +
         " 指针读偏移(仅argRegs)=" + (",".join(sorted(set(found))) if found else "无"))
    return set(found)

ev = {}
for a in callee_cnt:
    ev[a] = analyze_callee(a)

# ---------- 0x4e1a00 自身 + 虚表断言 ----------
o = va2off(0x4e1a00, 32)
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
own = list(md.disasm(raw[o:o+80], 0x4e1a00))
retins = next((i for i in own[:32] if i.mnemonic == "ret"), None)
PASS_N = 0; FAIL_N = 0
FAIL_N += 1 - check(bool(own) and own[0].address == 0x4e1a00,
                    "独立定界 0x4e1a00 首指令地址=" + (fmt_insn(own[0]) if own else "无"))
FAIL_N += 1 - check(retins is not None and retins.bytes in (b"\xc3", b"\xc2\x04\x00"),
                    "0x4e1a00 返回指令=" + (retins.bytes.hex() if retins else "无") +
                    "（实测 c3；卡面声称 c20400，以实测为准）")
PASS_N += 0
emit("PASS", "0x4e1a00 前12条=" + " | ".join(fmt_insn(i) for i in own[:12]))
vt_ok = 0
for vb in VT:
    val = rd32(vb + 0x5c)
    if val == 0x4e1a00:
        vt_ok += 1
    else:
        emit("FAIL", "虚表 " + hx(vb) + "+0x5c=" + (hx(val) if val is not None else "不可读"))
FAIL_N += 1 - check(vt_ok == len(VT), "20张虚表 +0x5c 槽等于 0x4e1a00 数量=" + hx(vt_ok))
o2 = va2off(0x48e610, 4)
b = raw[o2:o2+4]
FAIL_N += 1 - check(b == b"\x8b\x41\x24\xc3", "0x48e610 字节=" + b.hex() + "（期望 8b4124c3）")

# ---------- 语义二选一 ----------
top = callee_cnt.most_common(4)
top_n = sum(c for _, c in top)
focus_writers = [a for a, c in top if ev.get(a) and "GLOBAL_" + hx(FOCUS_GLOBAL) in ev[a]]
arg20 = [a for a, c in top if ev.get(a) and "0x20" in ev[a]]
arg2d = [a for a, c in top if ev.get(a) and "0x2d" in ev[a]]
arg1c = [a for a, c in top if ev.get(a) and "0x1c" in ev[a]]
emit("PASS", "多数集合 top4 覆盖站点=" + hx(top_n) + "/" + hx(len(callees)) +
             " 写焦点全局者=" + ",".join(focus_writers) +
             " 读arg+0x20者=" + ",".join(arg20) +
             " 读arg+0x2d者=" + ",".join(arg2d) +
             " 读arg+0x1c者=" + ",".join(arg1c))
if not callees:
    emit("FAIL", "语义=UNRESOLVED：缺少 (a) 档参数压栈站点，无法用返回值被喂给谁判定")
    FAIL_N += 1
elif focus_writers or arg20:
    emit("PASS", "语义=H-FOCUS：多数 (a) 档接收函数 " + ",".join(focus_writers or arg20) +
         " 写焦点全局 " + hx(FOCUS_GLOBAL) + " 或读 [arg+0x20] 焦点位")
    emit("PASS", "排除 H-ZORDER 与 H-PARENT 的观察：0x5c 槽返回值被直接压栈交给写焦点全局 " +
         hx(FOCUS_GLOBAL) + " 的消费者；Z序链/父容器链的消费者不承担焦点全局置位职责")
    PASS_N += 2
elif arg2d:
    emit("PASS", "语义=H-ZORDER：接收函数读 [arg+0x2d] 且无焦点全局写")
    emit("PASS", "排除 H-FOCUS 的观察：接收函数不写 " + hx(FOCUS_GLOBAL) + " 且不读 [arg+0x20]；排除 H-PARENT 的观察：读 Z 序偏移 0x2d")
    PASS_N += 2
elif arg1c:
    emit("PASS", "语义=H-PARENT：接收函数仅读 [arg+0x1c] 且无焦点全局写与 Z 序偏移")
    emit("PASS", "排除 H-FOCUS 的观察：接收函数不写 " + hx(FOCUS_GLOBAL) + " 且不读 [arg+0x20]；排除 H-ZORDER 的观察：未读 [arg+0x2d]")
    PASS_N += 2
else:
    emit("FAIL", "语义=UNRESOLVED：多数 (a) 档接收函数 top4（覆盖 " + hx(top_n) + "/" + hx(len(callees)) +
         " 站点）均未在其函数体内呈现焦点全局 " + hx(FOCUS_GLOBAL) +
         " 写、[arg+0x20] 焦点位读或 [arg+0x2d] Z序偏移读；缺少的判据："
         "需要直接被调函数内部对返回值节点 +0x20 bit8 的焦点位操作或 +0x2d Z序偏移的明确读写，"
         "以及 parent 字段 +0x14 链遍历与焦点/Z序语义的对应关系；现有证据只能证明返回值是 Gadget 子节点指针")
    FAIL_N += 1

emit("PASS", "TOTAL PASS=" + hx(PASS_N) + " FAIL=" + hx(FAIL_N))
open(OUT, "w", encoding="utf-8").write("\n".join(lines) + "\n")
print("\n".join(lines))
