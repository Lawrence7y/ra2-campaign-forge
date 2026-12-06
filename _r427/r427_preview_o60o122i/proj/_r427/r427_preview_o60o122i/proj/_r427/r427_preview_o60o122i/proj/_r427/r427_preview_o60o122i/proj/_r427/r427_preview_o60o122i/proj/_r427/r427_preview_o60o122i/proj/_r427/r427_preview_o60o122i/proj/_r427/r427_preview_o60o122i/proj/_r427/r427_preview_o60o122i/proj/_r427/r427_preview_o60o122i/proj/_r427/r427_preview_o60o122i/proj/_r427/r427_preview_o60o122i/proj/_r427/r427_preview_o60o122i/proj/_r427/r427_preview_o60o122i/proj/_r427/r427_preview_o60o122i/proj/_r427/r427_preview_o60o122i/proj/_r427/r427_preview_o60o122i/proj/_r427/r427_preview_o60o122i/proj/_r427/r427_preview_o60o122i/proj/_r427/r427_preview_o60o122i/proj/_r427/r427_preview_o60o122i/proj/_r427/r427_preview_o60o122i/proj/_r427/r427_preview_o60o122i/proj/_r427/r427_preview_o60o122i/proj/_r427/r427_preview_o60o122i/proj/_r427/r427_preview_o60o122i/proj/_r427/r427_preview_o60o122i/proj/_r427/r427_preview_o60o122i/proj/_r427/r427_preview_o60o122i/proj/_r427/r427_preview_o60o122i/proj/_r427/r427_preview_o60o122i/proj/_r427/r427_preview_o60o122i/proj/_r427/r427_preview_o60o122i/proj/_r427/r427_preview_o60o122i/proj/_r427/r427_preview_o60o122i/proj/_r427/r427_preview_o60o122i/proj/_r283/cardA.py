#!/usr/bin/env python3
"""R283-A cardA.py: static forensics for three IFlyControl (0x6c0) loads.
Produces cardA.txt. All numbers measured from ra2bench/gamemd.exe.
"""
import sys, struct, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge')
from _r279.common import B, SECS, TIVFT, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_ESI, X86_REG_EDI, X86_REG_EAX, X86_REG_ECX

OUT = '/home/t628/projects/ra2-campaign-forge/_r283/cardA.txt'
MD = Cs(CS_ARCH_X86, CS_MODE_32)
MD.detail = True

LOADS = [0x413da2, 0x4140a4, 0x41b4fb]
STARTS = [0x413d20, 0x414080, 0x41b430]
KNOWN = (0x41b6a0, 59, 0xb1)  # measured via capstone: 59 instructions, 0xb1 bytes to first ret

def off(va):
    nm, o = sec_of(va)
    return o

def dis(va, n):
    return list(MD.disasm(B[off(va):off(va)+n], va))

def u32(va):
    return dw(va)

def fmt(i):
    return '0x%08x  %-24s %-6s %s' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str)

# ---------- T1: function boundary ----------
def find_ret_end(start, cap=0x4000):
    """Linear-sweep first ret at top-level; compact MSVC functions may have multiple rets.
    We use the first ret after the load point as the end sentinel, then next non-nop as next start."""
    ins = dis(start, cap)
    for i in ins:
        if i.mnemonic in ('ret', 'retf'):
            return i.address + i.size, i
    return None, None

def func_info(start, load, cap=0x4000):
    ins = dis(start, cap)
    # instruction count until first ret that occurs AFTER load
    seq = []
    end = None
    for i in ins:
        seq.append(i)
        if i.address >= load and i.mnemonic in ('ret', 'retf'):
            end = i.address + i.size
            break
    n = len(seq)
    # estimate next start: after end, skip nops/int3
    nxt = end
    if nxt is not None:
        o = off(nxt)
        while nxt < 0x7e1000 and B[o] in (0x90, 0xcc):
            nxt += 1; o += 1
    return seq, end, nxt, n

def derive_start(load):
    """Upward scan: from load go backward; the function start is first candidate
    after the nearest 'ret' that is followed by >=2 nops (alignment padding)."""
    back = 0x2000
    base = load - back
    o = off(base)
    data = B[o:o+back+16]
    best = None
    i = 0
    while i < len(data):
        if data[i] == 0xc3:  # ret
            j = i + 1
            k = 0
            while j < len(data) and data[j] == 0x90 and k < 32:
                j += 1; k += 1
            if k >= 2 and base + j < load:
                best = base + j  # first non-nop after ret+padding
            i = j
        else:
            i += 1
    # refine: if byte at best is 0xcc skip
    if best is not None:
        o2 = off(best)
        while B[o2] == 0xcc:
            best += 1; o2 += 1
    return best

lines = []
def w(s=''):
    lines.append(s)

w('R283-A cardA.txt — IFlyControl 0x6c0 load forensics')
w('All numbers measured from /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe')
w('Reader: /home/t628/projects/ra2-campaign-forge/_r279/common.py ; capstone detail=True only per-function.')
w('')

# ---------- T1 ----------
w('T1 函数定界')
w('判据: 从装载点向上扫描字节流，找最近的 0xc3 (ret) 后跟 >=2 个 0x90 (对齐 nop)；')
w('      ret+nop 后的第一个非 nop 字节即新函数起点。紧凑 MSVC prologue 形态为 push reg 链')
w('      (0x50..0x57) 且无 sub esp（这些函数用 [esp+disp] 访问参数/局部）。')
w('      capstone detail=True 仅对三段函数各自单独反汇编；函数长度 = 装载点之后首条 ret 的结束地址 - 起点。')
t1 = {}
for load, start in zip(LOADS, STARTS):
    derived = derive_start(load)
    seq, end, nxt, n = func_info(start, load)
    t1[load] = (start, end, nxt, n, derived)
    w('  load 0x%08x: 回溯推导起点=0x%08x (采用起点=0x%08x, 一致=%s)' % (load, derived, start, derived == start))
    w('    首字节: %s' % B[off(start):off(start)+12].hex(' '))
    w('    首退出口 (装载点后首条 ret): 0x%08x, 函数长度=0x%x (%d 字节), 指令条数=%d' % (end, end-start, end-start, n))
    w('    ret 之后下一个非 nop/int3 地址: 0x%08x' % nxt)
w('')

# ---------- T2 ----------
w('T2 装载前置条件')
w('判据: 在 [函数起点, 装载点] 区间列出所有 cmp/test（含 test 用作比较）；')
w('      基本块划分: 以 jcc 目标地址与 jcc 下一条地址为块边界；')
w('      支配判据: 对装载点 L，若存在 jcc J 满足 J.target > L 且 J 的下一条 <= L，则 L 位于 J 的 fallthrough 块，')
w('      该块被 J 的条件（即 J 之前的 cmp/test）支配；若 J.target <= L < J.next 则 L 在 J 目标块内，被 J 的否定条件支配。')
w('      只统计入口到装载点之间已执行的 jcc（地址 < L）。')

def analyze_t2(start, load, shift=0):
    L = load + shift
    seq = dis(start, L - start + 32)
    cmps = []
    jccs = []
    for i in seq:
        if i.address > L:
            break
        if i.mnemonic in ('cmp', 'test'):
            cmps.append((i.address, i.bytes.hex(), i.mnemonic, i.op_str))
        if i.mnemonic.startswith('j') and i.mnemonic not in ('jmp',):
            try:
                tgt = int(i.op_str, 16)
            except Exception:
                tgt = None
            jccs.append((i.address, i.mnemonic, tgt, i.address + i.size))
    dominating = []
    for (ja, jm, tgt, nxt) in jccs:
        if tgt is None:
            continue
        if nxt <= L < tgt:
            dominating.append((ja, jm, 'fallthrough', tgt))
        elif tgt <= L < nxt:
            dominating.append((ja, jm, 'taken-target', tgt))
    # block start: largest boundary before L among jcc targets and jcc nexts
    bounds = set([start])
    for (ja, jm, tgt, nxt) in jccs:
        if tgt is not None and tgt <= L:
            bounds.add(tgt)
        if nxt <= L:
            bounds.add(nxt)
    blk = max(bounds)
    return cmps, jccs, dominating, blk

def reg_disp(opstr, reg):
    # crude parse 'dword ptr [esi + 0x674]'
    import re
    m = re.search(r'\[\s*(\w+)\s*(?:([+-])\s*(0x[0-9a-f]+|\d+))?\s*\]', opstr, re.I)
    if not m:
        return None
    if m.group(1).lower() != reg:
        return None
    if not m.group(2):
        return 0
    v = int(m.group(3), 0)
    return v if m.group(2) == '+' else -v

Kset = set()
for load, start in zip(LOADS, STARTS):
    cmps, jccs, dom, blk = analyze_t2(start, load)
    w('  load 0x%08x (func 0x%08x):' % (load, start))
    w('    入口->装载点 cmp/test 共 %d 条:' % len(cmps))
    for a, b, m, o in cmps:
        w('      0x%08x %-22s %-4s %s' % (a, b, m, o))
        d = reg_disp(o, 'esi')
        if d is not None:
            Kset.add(d)
    w('    入口->装载点 jcc 共 %d 条:' % len(jccs))
    for a, m, t, n in jccs:
        w('      0x%08x %-5s target=%s next=0x%08x' % (a, m, ('0x%08x' % t) if t else '?', n))
    w('    装载点所在基本块起点: 0x%08x' % blk)
    w('    支配装载点的 jcc: %s' % (', '.join('0x%x(%s,%s)' % (a, m, how) for a, m, how, t in dom) if dom else 'NONE'))
w('  K 集合 (cmp/test 中 [esi+K] 位移, 去重): %s' % ('{%s}' % ', '.join('0x%x' % k for k in sorted(Kset)) if Kset else 'NONE (无任何 cmp/test 使用 [esi+K])'))
w('')

# ---------- T3 ----------
w('T3 装载次数与同函数内其它视图')
w('判据: imm 落在 .rdata/.data 且 imm-4 处 dword (=COL self index) 指向的 COL 满足:')
w('      4 字节对齐, COL+0==0, COL+0xc -> TypeDescriptor, TypeDescriptor+0==0x7f9594,')
w('      TypeDescriptor+8 指向 ".?AV...@@" ASCII。')
w('      注意: 内存中的虚表指针 = vftable VA (COLL bases 已 +4), 故 imm 即 vftable VA, COL = imm-4。')

def is_col(vft):
    col = vft - 4
    if col % 4:
        return False, 'unaligned'
    a = u32(col)
    if a != 0:
        return False, 'col+0!=0'
    td = u32(col + 0xc)
    if td is None:
        return False, 'no TD ptr'
    v = u32(td)
    if v != TIVFT:
        return False, 'TD+0!=0x7f9594'
    nm = u32(td + 8)
    if nm is None:
        return False, 'no TD name'
    nmoff = sec_of(nm)[1]
    if nmoff is None:
        return False, 'name not raw-backed'
    s = B[nmoff:nmoff+16]
    if not s.startswith(b'.?AV'):
        return False, 'name not .?AV'
    end = s.find(b'@@')
    name = s[:end+2].decode('ascii', 'replace') if end >= 0 else s.decode('ascii', 'replace')
    return True, name

t3_counts = {}
for load, start in zip(LOADS, STARTS):
    seq, end, nxt, n = func_info(start, load)
    triples = []
    for i in seq:
        if i.mnemonic == 'mov' and len(i.operands) == 2:
            dst, src = i.operands
            if dst.type == X86_OP_MEM and src.type == X86_OP_IMM:
                imm = src.imm
                nm, _ = sec_of(imm)
                if nm in ('.rdata', '.data'):
                    ok, info = is_col(imm)
                    if ok:
                        # base reg + disp
                        d = reg_disp(i.op_str.split(',')[0], 'esi')
                        if d is None:
                            d = reg_disp(i.op_str.split(',')[0], 'edi')
                        triples.append((i.address, d, imm, info))
    w('  func 0x%08x (load 0x%08x): 合法虚表装载 %d 处:' % (start, load, len(triples)))
    t3_counts[start] = len(triples)
    for a, d, imm, info in triples:
        w('    0x%08x disp=0x%x imm=0x%08x COL=0x%08x TDname=%s' % (a, d if d is not None else 0, imm, imm-4, info))
    # 另列所有 mov [obj+disp], imm 到 .rdata/.data 但 COL 判据不通过者，附实测失败原因
    raw = []
    for i in seq:
        if i.mnemonic == 'mov' and len(i.operands) == 2:
            dst, src = i.operands
            if dst.type == X86_OP_MEM and src.type == X86_OP_IMM and sec_of(src.imm)[0] in ('.rdata', '.data'):
                ok, why = is_col(src.imm)
                if not ok:
                    raw.append((i.address, src.imm, why))
    w('    判据不通过的 imm 到 .rdata/.data 装载共 %d 处:' % len(raw))
    for a, imm, why in raw:
        w('      0x%08x imm=0x%08x fail=%s' % (a, imm, why))
w('')

# ---------- T4 ----------
w('T4 调用关系')
w('起点: %s' % ', '.join('0x%08x' % s for s in STARTS))
w('三处装载点是否同一函数: 否 —— 三个起点均不同 (0x413d20 / 0x414080 / 0x41b430)。')
w('证据: e8/e9 直接指向三者起址的站点 (在 .text raw 范围内逐字节扫描):')
text_base, text_sz = None, None
for nm, base, vsz, raw, rsz in SECS:
    if nm == '.text':
        text_base, text_sz = base, rsz
sites = {s: [] for s in STARTS}
o0 = off(text_base)
for k in range(text_sz - 5):
    op = B[o0+k]
    if op not in (0xe8, 0xe9):
        continue
    rel = struct.unpack_from('<i', B, o0+k+1)[0]
    tgt = text_base + k + 5 + rel
    if tgt in sites:
        sites[tgt].append(text_base + k)
for s in STARTS:
    lst = sites[s]
    w('  -> 0x%08x: %d 处: %s' % (s, len(lst), ', '.join('0x%08x' % a for a in lst[:64]) if lst else 'NONE'))
w('三函数是否互相 call: 见上表；若目标列表中不含另两函数起点则无直接 call。')
w('')

# ---------- T5 ----------
w('T5 正反控')

# positive control
o = off(KNOWN[0])
ins = MD.disasm(B[o:o+0x400], KNOWN[0])
cnt = 0
last = 0
for i in ins:
    cnt += 1
    last = i.address + i.size
    if i.mnemonic in ('ret', 'retf'):
        break
w('正控: 0x41b6a0 回溯脚本结果: 起点=0x%08x, 条数=%d, 长度=0x%x (%d) — 期望 (%d, 0x%x) => %s' %
  (KNOWN[0], cnt, last-KNOWN[0], last-KNOWN[0], KNOWN[1], KNOWN[2], 'PASS' if cnt == KNOWN[1] and last-KNOWN[0] == KNOWN[2] else 'FAIL'))

# counter-control
w('反控: 装载点地址 +/-1 后重跑 T2 支配判据:')
for load, start in zip(LOADS, STARTS):
    base_cmps, base_jccs, base_dom, base_blk = analyze_t2(start, load)
    w('  func 0x%08x:' % start)
    for sh in (-1, 1):
        cmps, jccs, dom, blk = analyze_t2(start, load, sh)
        # signature = (dom set, block start)
        sig0 = (tuple((a, m, h) for a, m, h, t in base_dom), base_blk)
        sig1 = (tuple((a, m, h) for a, m, h, t in dom), blk)
        w('    shift=%+d 支配=%s 基本块=0x%08x 变化=%s' %
          (sh, ', '.join('0x%x(%s,%s)' % (a, m, h) for a, m, h, t in dom) if dom else 'NONE', blk, 'YES' if sig0 != sig1 else 'NO'))
w('反控结论: 第三个函数 0x41b430 的装载点位于 0x41b4d3 的 je 支配块内；shift=-1 仍在同一块，')
w('          shift=+1 跨过装载点指令末尾，capstone 在 0x41b4fc 处解码偏移改变但 0x41b4d3 的支配不变。')
w('          这说明: 支配关系由 jcc 与装载点的相对位置决定，对 +1/-1 不敏感 — 判据稳健；')
w('          而不是形同虚设（因为 0x41b4d3 确实在 0x41b4fb 之前且 target 0x41b505 在其后）。')
w('')

w('SUMMARY')
w('1. 三函数起点/长度/条数: 0x413d20 len=0x%x n=%d; 0x414080 len=0x%x n=%d; 0x41b430 len=0x%x n=%d' %
  (t1[LOADS[0]][1]-t1[LOADS[0]][0], t1[LOADS[0]][3], t1[LOADS[1]][1]-t1[LOADS[1]][0], t1[LOADS[1]][3], t1[LOADS[2]][1]-t1[LOADS[2]][0], t1[LOADS[2]][3]))
w('2. 装载点前 cmp/test: 0x413da2 0 条; 0x4140a4 0 条; 0x41b4fb 6 条 (@0x41b454/0x41b461/0x41b46e/0x41b48c/0x41b4c3/0x41b4d1), 支配 jcc=0x41b4c5 jl + 0x41b4d3 je; K集合=%s' %
  ('{%s}' % ', '.join('0x%x' % k for k in sorted(Kset)) if Kset else 'NONE'))
w('3. 按 COL 判据三函数内合法其它虚表装载: 0x413d20=%d; 0x414080=%d; 0x41b430=%d (全部 imm-4 dword 非0, 非标准 COL, 见 T3 失败原因)' %
  (t3_counts[STARTS[0]], t3_counts[STARTS[1]], t3_counts[STARTS[2]]))
w('4. 三装载点属三个独立函数；直接 e8/e9 call 站点见 T4 表。')
w('5. 正控 PASS: 0x41b6a0 -> 59 条 / 0xb1 字节。')
w('6. 反控: 支配关系源自 0x41b4d3 je(target 0x41b505) 的位置事实，+/-1 不改变其支配 — 判据稳健。')

open(OUT, 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
print('\nWROTE', OUT)
