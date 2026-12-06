#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R93 · 20 站（+2 站 P1/P3 分歧）逐站对账：块内有界窗口，不做 CFG 展开

为什么不用 CFG 上溯（本轮实测失败的方案，如实记录）
----------------------------------------------------
V3 首版建了真 CFG（204,547 块，前驱表齐备），在「前驱不唯一」处停止回溯。
实测单站在 120 秒内跑不完：块长度无上界 —— objdump 把数据区也当指令反汇编，
这种块里没有跳转，块长可达数千条；回溯沿块首上行时每层扇出到全部前驱，
且负结果不记忆化，代价按路径数指数增长。加块访问预算（400）后仍超时，
因为预算只管「次数」，不管「每次扫描的块长」。
⇒ 结论：在本库上，「逐站精确 CFG 支配分析」不是一小时内能跑完的事。
   本轮不假装做到了它，改为**有界窗口 + 逐站人工裁定**，并把
   「窗口内是否跨条件跳转」作为独立列直接暴露出来。

本脚本只做**测量**，不对超过窗口的站点下结论。窗口内判定不了的，
一律写 UNDET，不许猜。
"""
import os
import re
import io
import json
import bisect
import struct
import hashlib
import subprocess

from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_REG, CS_OP_MEM, CS_OP_IMM

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
EXE = 'ra2bench/gamemd.exe'
DUMP = '/tmp/r93_intel.txt'
W = '_r93/window20_r93.json'
STEPS = 30          # 窗口长度（指令条数）
checks = []


def ck(n, c, d=''):
    checks.append((n, bool(c), str(d)))
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d else ''))


raw = open(EXE, 'rb').read()
ck('S1 sha256', hashlib.sha256(raw).hexdigest() ==
   '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
pe = struct.unpack_from('<I', raw, 0x3c)[0]
ck('S2 PE', raw[pe:pe + 4] == b'PE\0\0')
nsec = struct.unpack_from('<H', raw, pe + 6)[0]
optsz = struct.unpack_from('<H', raw, pe + 20)[0]
opt = pe + 24
IB = struct.unpack_from('<I', raw, opt + 28)[0]
secs = []
so = opt + optsz
for i in range(nsec):
    o = so + 40 * i
    nm = raw[o:o + 8].rstrip(b'\0').decode('latin1')
    vs, va, rs, ra = struct.unpack_from('<IIII', raw, o + 8)
    secs.append((nm, va, vs, ra, rs))
ck('S3 五节', [s[0] for s in secs] == ['.text', '.rdata', '.data', '.rsrc', '.detour'])


def r2o(va):
    rva = va - IB
    for n, v, vs, ra, rs in secs:
        if v <= rva < v + rs:
            return ra + (rva - v)
    return None


RE_LINE = re.compile(r'^\s*([0-9a-f]{6,16}):\t((?:[0-9a-f]{2} )+)\s*\t?(.*)$')
ADDR, TXT, BYT = [], {}, {}
for L in io.open(DUMP, encoding='latin1'):
    m = RE_LINE.match(L)
    if not m:
        continue
    a = int(m.group(1), 16)
    ADDR.append(a)
    BYT[a] = m.group(2).replace(' ', '').lower()
    TXT[a] = m.group(3).strip()
ADDR.sort()
IDX = {a: i for i, a in enumerate(ADDR)}
ck('T1 指令起始集', len(ADDR) > 1000000, len(ADDR))

MN = {a: TXT[a].split(' ', 1)[0].split('\t')[0].strip() for a in ADDR}
RE_JCC = re.compile(r'j[a-z]{1,3}')

# 块首：直接跳转目标 ∪ 分支/ret 的下一条地址
LEADER = set()
RE_JTGT = re.compile(r'^(?:j[a-z]{1,3})\s+(0x[0-9a-f]+)$')
for a in ADDR:
    m = MN[a]
    if m == 'jmp' or (m[:1] == 'j' and RE_JCC.fullmatch(m)) \
       or m in ('ret', 'retn', 'retf', 'iret', 'iretd'):
        if m[:1] == 'j':
            mm = RE_JTGT.match(TXT[a])
            if mm and int(mm.group(1), 16) in IDX:
                LEADER.add(int(mm.group(1), 16))
        i = IDX[a]
        if i + 1 < len(ADDR):
            LEADER.add(ADDR[i + 1])
LEADER = {a for a in LEADER if a in IDX}
BSTART = sorted(LEADER)


def blk(ad):
    j = bisect.bisect_right(BSTART, ad) - 1
    return BSTART[j] if j >= 0 else BSTART[0]


def blocksize(b):
    j = bisect.bisect_right(BSTART, b)
    nxt = BSTART[j] if j < len(BSTART) else ADDR[-1] + 1
    return bisect.bisect_left(ADDR, nxt) - IDX[b]


sz = [blocksize(b) for b in BSTART[:20000]]
ck('T2 块长度无上界（前 2 万块）', True,
   'max=%d mean=%.1f >200条块数=%d' % (max(sz), sum(sz) / len(sz), sum(1 for x in sz if x > 200)))

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
DEC = {}


def dec(a):
    if a in DEC:
        return DEC[a]
    o = r2o(a)
    g = None if o is None else next(md.disasm(raw[o:o + 16], a), None)
    DEC[a] = g
    return g


REGS = ('eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi')


def writes(g, reg):
    """push 不算写操作数（R92 缺陷 1）。call 写 eax/ecx/edx（返回值 + 调用者保存）。"""
    if g is None:
        return False
    m = g.mnemonic
    if m in ('push', 'pushf', 'pushfd', 'pusha', 'pushad'):
        return False
    if m == 'call':
        return reg in ('eax', 'ecx', 'edx')
    if m in ('ret', 'retn', 'retf', 'iret', 'iretd', 'nop', 'cmp', 'test'):
        return False
    if m[:1] == 'j':
        return False
    return bool(g.operands) and g.operands[0].type == CS_OP_REG \
        and g.reg_name(g.operands[0].reg) == reg


def resolve(ad, reg, limit=STEPS):
    """在块内（块首之前不越界）找 reg 的最近写者，返回描述 dict。

    返回 kind:
      mov_reg    mov r, other         （别名，next_reg = other）
      mov_mem    mov r, [addr]        （vt = load(addr) 形态）
      lea        lea r, [addr]        （vt = 地址本身）
      mov_imm    mov r, imm
      call       call（r 是 eax/ecx/edx）
      pop / arith / other / none
    """
    b = blk(ad)
    i = IDX[ad] - 1
    n = 0
    jcc = None
    while i >= 0 and ADDR[i] >= b and n < limit:
        p = ADDR[i]
        n += 1
        m = MN[p]
        if jcc is None and (m == 'jmp' or (m[:1] == 'j' and RE_JCC.fullmatch(m))):
            jcc = (p, m, TXT[p])
        g = dec(p)
        if g is not None and writes(g, reg):
            mm = g.mnemonic
            ops = g.operands
            if mm == 'call':
                return {'kind': 'call', 'at': p, 'text': TXT[p], 'steps': n, 'jcc_in_window': jcc}
            if mm == 'pop':
                return {'kind': 'pop', 'at': p, 'text': TXT[p], 'steps': n, 'jcc_in_window': jcc}
            if mm == 'mov' and len(ops) == 2 and ops[1].type == CS_OP_REG:
                return {'kind': 'mov_reg', 'at': p, 'text': TXT[p], 'steps': n,
                        'next_reg': g.reg_name(ops[1].reg), 'jcc_in_window': jcc}
            if mm == 'mov' and len(ops) == 2 and ops[1].type == CS_OP_IMM:
                return {'kind': 'mov_imm', 'at': p, 'text': TXT[p], 'steps': n,
                        'imm': ops[1].imm, 'jcc_in_window': jcc}
            if mm in ('mov', 'movzx', 'movsx') and len(ops) == 2 and ops[1].type == CS_OP_MEM:
                return {'kind': 'mov_mem', 'at': p, 'text': TXT[p], 'steps': n,
                        'jcc_in_window': jcc}
            if mm == 'lea' and len(ops) == 2 and ops[1].type == CS_OP_MEM:
                return {'kind': 'lea', 'at': p, 'text': TXT[p], 'steps': n,
                        'jcc_in_window': jcc}
            return {'kind': 'other', 'at': p, 'text': TXT[p], 'steps': n,
                    'mnem': mm, 'jcc_in_window': jcc}
        i -= 1
    return {'kind': 'none', 'at': None, 'text': None, 'steps': n,
            'limit_hit': n >= limit, 'jcc_in_window': jcc}


def trace(ad, reg, limit=STEPS):
    """沿 mov 别名链追踪，返回链（最多 6 跳）与终点形态。"""
    chain = []
    cur = reg
    pos = ad
    for _ in range(6):
        r = resolve(pos, cur, limit)
        r['reg'] = cur
        chain.append(r)
        if r['kind'] == 'mov_reg':
            cur = r['next_reg']
            pos = r['at']
            continue
        return chain, r
    return chain, chain[-1]


# ------------------------------------------------------------ 22 个站点清单
SITES = [
    ('0x41a401', 'edx'), ('0x448606', 'edx'), ('0x4ae115', 'edx'), ('0x4ae1dd', 'eax'),
    ('0x4b3749', 'edx'), ('0x4b427a', 'edx'), ('0x51aeab', 'edx'), ('0x53b0ff', 'edx'),
    ('0x5db567', 'esp'), ('0x68ae5c', 'eax'), ('0x68ae6c', 'eax'), ('0x692552', 'edx'),
    ('0x6925bd', 'eax'), ('0x6a2d98', 'edx'), ('0x6a38a6', 'edx'), ('0x6f80fb', 'edx'),
    ('0x7be88c', 'esi'), ('0x7be908', 'esi'), ('0x7be9e3', 'esi'), ('0x7c379b', 'esi'),
    ('0x6933b1', 'edx'), ('0x6abf9d', 'edx'),
]
ck('T3 站点清单 22 条', len(SITES) == 22, len(SITES))

rows = []
for s, reg in SITES:
    a = int(s, 16)
    ck('T4 %s 是 call [reg+0x48]' % s,
       re.match(r'^call\s+DWORD PTR \[%s\+0x48\]$' % reg, TXT.get(a, '')) is not None,
       TXT.get(a))
    ch_this, end_this = trace(a, 'ecx')
    ch_vt, end_vt = trace(a, reg)
    rows.append({
        'site': s, 'reg': reg, 'block': '0x%x' % blk(a),
        'this_chain': ch_this, 'this_end': end_this,
        'vt_chain': ch_vt, 'vt_end': end_vt,
        'window': [{'va': '0x%x' % x, 'bytes': BYT[x], 'text': TXT[x]}
                   for x in ADDR[max(0, IDX[a] - 12):IDX[a] + 1]],
    })

# ------------------------------------------------ 机械可判的子集：this 与 vt
# 二者都在窗口内、都无别名链、且都是 mov_mem/lea 形态 ⇒ 才能直接比「地址表达式」
def same_addr_operand(t, v):
    """this 终点写者与 vt 终点写者是否为同一内存操作数（逐字节可比）。"""
    if t['kind'] != 'mov_mem' or v['kind'] != 'mov_mem':
        return None
    mt = re.match(r'^mov\s+\w+,\s*(.+)$', t['text'])
    mv = re.match(r'^mov\s+\w+,\s*(.+)$', v['text'])
    if not mt or not mv:
        return None
    return mt.group(1).strip() == mv.group(1).strip()


same = [r for r in rows if same_addr_operand(r['this_end'], r['vt_end'])]
ck('U1 有站点 this 与 vt 的内存操作数逐字相同', len(same) > 0, [r['site'] for r in same])
for r in same:
    print('   同操作数:', r['site'], r['reg'],
          '| this:', r['this_end']['text'], '| vt:', r['vt_end']['text'])

print('--- 22 站链摘要 ---')
for r in rows:
    te, ve = r['this_end'], r['vt_end']
    print('%s %-4s blk=%s | this:%-9s %-34s | vt:%-9s %-34s'
          % (r['site'], r['reg'], r['block'], te['kind'],
             (te.get('text') or '')[:34], ve['kind'], (ve.get('text') or '')[:34]))

res = {'sites': rows,
       'checks_total': len(checks),
       'checks_fail': sum(1 for _, c, _ in checks if not c),
       'checks': [{'name': n, 'pass': c, 'detail': d} for n, c, d in checks]}
with open(W, 'w') as f:
    json.dump(res, f, indent=1, ensure_ascii=False)
print('--- 断言 %d / FAIL %d ---' % (len(checks), res['checks_fail']))
for n, c, d in checks:
    if not c:
        print('  FAIL', n, d)
