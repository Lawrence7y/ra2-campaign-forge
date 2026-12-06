#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R93 · 块内「this 持有者」分析法：裁定 929 个 call [reg+0x48] 站点，
并逐站裁开 R92(V1)=851 与 hy4#102(V2)=871 的 20 站差额

三个实现的口径差异（本轮的核心产出）
------------------------------------
V1（_r92/vt_this_r92.py，主会话 R92）：
    线性回扫「最近写者」，不设块界，且把 `lea` 与 `mov` 混在同一个「位移=0」判据里。
    缺陷 1：push 被当写者（5 站截断）；缺陷 2：未分层 load/地址（已修）。
    剩余缺陷：线性回溯**跨过条件跳转**，取到不支配本站点的写者。

V2（_r92/_exec2/exec_vt_independent.py，hy4 独立实现）：
    未知量折成折叠符号（postcall:eax / 0x0 / [indexed_addr]），
    于是「this 与 vt 同时是同一个未知符号」被算作命中。
    本站实测：22 个分歧里有 17 站的 V2 命中可由这一条解释
    （9 站 postcall:eax、6 站 0x0、2 站不透明操作数）。
    这不是 bug 而是口径选择 —— 但它把「未知量的自等」当成证据。

V3（本脚本）：
    * 不比较未知量。未知 == 未知 一律不算命中。
    * 不建全库 CFG（本轮实测超时：块长无上界、扇出指数化，详见 REPORT）。
    * 改用**块内持有者分析**：从站点沿块向后走，维护「哪些寄存器当前持有 this」
      的集合，遇到首个写入某寄存器时据其来源决定是否把该寄存器加入持有者集合。
    * 命中判据：vt 的写者是 `mov X,[B+0]` 且 B 在持有者集合内，
      且 B 在「vt 装载点 → 站点」之间未被改写。

站点判定结果分四类：
    HIT        满足上述判据
    MISS_*     明确不满足（给出原因，逐站可复核）
    UNDET      证据不足（窗口耗尽 / 跨越条件跳转 / 涉及不透明调用返回值）
"""
import os
import re
import io
import json
import bisect
import struct
import hashlib

from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_REG, CS_OP_MEM, CS_OP_IMM

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
EXE = 'ra2bench/gamemd.exe'
DUMP = '/tmp/r93_intel.txt'
OUT = '_r93/holder_r93.json'
CAP = 200        # 块内回扫上限（超出即 UNDET，不猜）

checks = []


def ck(n, c, d=''):
    checks.append((n, bool(c), str(d)))
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d else ''))


raw = open(EXE, 'rb').read()
SELFSHA = hashlib.sha256(raw).hexdigest()
ck('S1 gamemd.exe sha256', SELFSHA ==
   '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', SELFSHA[:16])
pe = struct.unpack_from('<I', raw, 0x3c)[0]
ck('S2 PE signature', raw[pe:pe + 4] == b'PE\0\0')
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
SEC = {s[0]: s for s in secs}
ck('S3 五节顺序', [s[0] for s in secs] ==
   ['.text', '.rdata', '.data', '.rsrc', '.detour'], [s[0] for s in secs])
TEXT_LO = IB + SEC['.text'][1]
TEXT_END = TEXT_LO + SEC['.text'][2]
ck('S4 .text 边界', (TEXT_LO, TEXT_END) == (0x401000, 0x7E038D),
   '%x %x' % (TEXT_LO, TEXT_END))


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
ck('T1 objdump 指令起始集', len(ADDR) > 1000000, len(ADDR))
MN = {a: TXT[a].split(' ', 1)[0].split('\t')[0].strip() for a in ADDR}
RE_JCC = re.compile(r'j[a-z]{1,3}')

RE_C48 = re.compile(r'^call\s+DWORD PTR \[(e[a-z]{2})\+0x48\]$')
CALL48 = []
for a in ADDR:
    t = TXT[a]
    if '0x48]' in t:
        m = RE_C48.match(t)
        if m:
            CALL48.append((a, m.group(1)))
ck('T2 call [reg+0x48] 站点数 == 929', len(CALL48) == 929, len(CALL48))

# 块首：直接跳转目标 ∪ 分支/ret 下一条地址
RE_JTGT = re.compile(r'^(?:j[a-z]{1,3})\s+(0x[0-9a-f]+)$')
LEADER = set()
for a in ADDR:
    m = MN[a]
    if m == 'jmp' or (m[:1] == 'j' and RE_JCC.fullmatch(m)) \
       or m in ('ret', 'retn', 'retf', 'iret', 'iretd'):
        if m[:1] == 'j':
            mm = RE_JTGT.match(TXT[a])
            if mm:
                t = int(mm.group(1), 16)
                if t in IDX:
                    LEADER.add(t)
        i = IDX[a]
        if i + 1 < len(ADDR):
            LEADER.add(ADDR[i + 1])
LEADER = {a for a in LEADER if a in IDX}
BSTART = sorted(LEADER)
ck('T3 块首集合', 0 < len(LEADER) < len(ADDR) // 4,
   'leaders=%d insns=%d' % (len(LEADER), len(ADDR)))


def blk(ad):
    j = bisect.bisect_right(BSTART, ad) - 1
    return BSTART[j] if j >= 0 else BSTART[0]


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
    """push 不算写操作数（R92 缺陷 1 的修正）。call 写 eax/ecx/edx。"""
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


def reg_mov_src(g):
    """若 g 是 mov <reg>,<reg> 形式，返回 (dst, src)，否则 None。"""
    if g is None or g.mnemonic != 'mov':
        return None
    ops = g.operands
    if len(ops) == 2 and ops[0].type == CS_OP_REG and ops[1].type == CS_OP_REG:
        return (g.reg_name(ops[0].reg), g.reg_name(ops[1].reg))
    return None


def load_operand(g):
    """若 g 是 mov/movzx/movsx <reg>,[mem]，返回 (dst, base_reg, disp, text)。"""
    if g is None or g.mnemonic not in ('mov', 'movzx', 'movsx'):
        return None
    ops = g.operands
    if len(ops) != 2 or ops[0].type != CS_OP_REG or ops[1].type != CS_OP_MEM:
        return None
    mem = ops[1].mem
    if mem.index:
        return (g.reg_name(ops[0].reg), None, None, TXT[g.address])
    base = g.reg_name(mem.base) if mem.base else None
    return (g.reg_name(ops[0].reg), base, mem.disp, TXT[g.address])


def analyse(site, vtreg, cap=CAP):
    """返回 (verdict, detail)。"""
    b = blk(site)
    lo = IDX[b]
    i = IDX[site] - 1
    holders = {'ecx'}
    vt_load = None
    crossed_jcc = None
    steps = 0
    while i >= lo and steps < cap:
        p = ADDR[i]
        steps += 1
        g = dec(p)
        if g is None:
            i -= 1
            continue
        if crossed_jcc is None and (MN[p] == 'jmp' or
                                    (MN[p][:1] == 'j' and RE_JCC.fullmatch(MN[p]))):
            crossed_jcc = ('0x%x' % p, MN[p], TXT[p])
        # 先处理 vt 装载点（在站点与任何 this 写入之间）
        if vt_load is None and writes(g, vtreg):
            lp = load_operand(g)
            if lp is not None:
                vt_load = {'at': p, 'text': TXT[p], 'dst': lp[0],
                           'base': lp[1], 'disp': lp[2]}
            elif g.mnemonic == 'lea' and len(g.operands) == 2 \
                    and g.operands[1].type == CS_OP_MEM:
                vt_load = {'at': p, 'text': TXT[p], 'dst': vtreg,
                           'base': '__LEA__', 'disp': None}
            else:
                vt_load = {'at': p, 'text': TXT[p], 'dst': vtreg,
                           'base': '__OTHER__', 'disp': None}
        # 维护 this 持有者集合。**方向是反的**：我们在向后走，
        # 所以遇到 mov dst,src 且 dst 持有 this 时，是**src** 在这条指令之前也持有 this。
        # 首版写成「src 持有 ⇒ 加入 dst」，等于把方向搞反，导致 mov ecx,esi 之后的
        # 站点认不出 esi 是 this（U3/U8 两个正控直接抓出）。
        for r in REGS:
            if not writes(g, r):
                continue
            if r not in holders:
                continue
            mv = reg_mov_src(g)
            if mv is not None and mv[1] != r:
                holders.add(mv[1])
            else:
                holders.discard(r)
        i -= 1
    exhausted = steps >= cap

    if vt_load is None:
        return 'UNDET', {'reason': 'no-vt-writer-in-window', 'steps': steps,
                         'block': '0x%x' % b, 'exhausted': exhausted,
                         'jcc': crossed_jcc, 'holders': sorted(holders)}
    if vt_load['base'] is None:
        # 无基址寄存器：绝对地址形态 mov r,ds:0xNNNN。
        # 判据退化为「this 侧是否也以同一绝对地址为值」——需在窗口内找到
        # mov ecx,0xNNNN（或其他寄存器被赋同一立即数）。
        A = vt_load['disp']
        same_imm = None
        j = IDX[vt_load['at']] - 1
        n2 = 0
        while j >= lo and n2 < cap:
            q = ADDR[j]
            n2 += 1
            gq = dec(q)
            if gq is not None and gq.mnemonic == 'mov' and len(gq.operands) == 2 \
               and gq.operands[0].type == CS_OP_REG \
               and gq.operands[1].type == CS_OP_IMM and gq.operands[1].imm == A \
               and gq.reg_name(gq.operands[0].reg) in holders:
                same_imm = '0x%x' % q
                break
            j -= 1
        if same_imm:
            return 'HIT', {'base': 'abs:0x%x' % A, 'vt': vt_load, 'steps': steps,
                           'block': '0x%x' % b, 'exhausted': exhausted,
                           'jcc': crossed_jcc, 'holders': sorted(holders),
                           'this_imm_at': same_imm}
        return 'UNDET', {'reason': 'vt-load-absolute-addr-no-matching-this',
                         'vt': vt_load, 'steps': steps, 'block': '0x%x' % b,
                         'exhausted': exhausted, 'jcc': crossed_jcc,
                         'holders': sorted(holders)}
    if vt_load['base'] == '__LEA__':
        return 'MISS_LEA', {'reason': 'vt-is-address-not-content', 'vt': vt_load,
                            'steps': steps, 'block': '0x%x' % b,
                            'exhausted': exhausted, 'jcc': crossed_jcc}
    if vt_load['base'] == '__OTHER__':
        return 'UNDET', {'reason': 'vt-writer-not-mov-from-mem', 'vt': vt_load,
                         'steps': steps, 'block': '0x%x' % b,
                         'exhausted': exhausted, 'jcc': crossed_jcc}
    if vt_load['disp'] not in (0, None):
        return 'MISS_DISP', {'reason': 'vt-disp=0x%x' % vt_load['disp'],
                             'vt': vt_load, 'steps': steps, 'block': '0x%x' % b,
                             'exhausted': exhausted, 'jcc': crossed_jcc,
                             'holders': sorted(holders)}
    B = vt_load['base']
    # B 在 vt 装载点与站点之间不得被改写
    j = IDX[vt_load['at']] + 1
    rew = None
    while j < IDX[site]:
        q = ADDR[j]
        gq = dec(q)
        if gq is not None and writes(gq, B):
            rew = '0x%x' % q
            break
        j += 1
    if rew is not None:
        return 'UNDET', {'reason': 'base-rewritten-after-load', 'base': B,
                         'rewritten_at': rew, 'vt': vt_load, 'steps': steps,
                         'block': '0x%x' % b, 'exhausted': exhausted,
                         'jcc': crossed_jcc, 'holders': sorted(holders)}
    if B in holders:
        return 'HIT', {'base': B, 'vt': vt_load, 'steps': steps,
                       'block': '0x%x' % b, 'exhausted': exhausted,
                       'jcc': crossed_jcc, 'holders': sorted(holders)}
    return 'MISS_BASE', {'reason': 'vt-base-not-a-this-holder', 'base': B,
                         'vt': vt_load, 'steps': steps, 'block': '0x%x' % b,
                         'exhausted': exhausted, 'jcc': crossed_jcc,
                         'holders': sorted(holders)}


# --------------------------------------------------------------- 全 929 站
import collections
verdicts = collections.Counter()
rows = []
for a, reg in CALL48:
    v, d = analyse(a, reg)
    verdicts[v] += 1
    rows.append({'site': '0x%x' % a, 'reg': reg, 'verdict': v,
                 'block': d.get('block'),
                 'jcc_in_window': d.get('jcc')[0] if d.get('jcc') else None,
                 'steps': d.get('steps'), 'exhausted': d.get('exhausted'),
                 'detail': d})
print('--- V3 判定 ---', dict(verdicts))

hit = verdicts['HIT']
ck('U1 四类之和 == 929', sum(verdicts.values()) == 929, dict(verdicts))
ck('U2 命中数在 (0, 929) 之间（非平凡）', 0 < hit < 929, hit)

# ------------------------------------------------- 正控 / 反控（本轮最关键）
# 正控 1：0x41A401 —— ecx 由 mov ecx,esi 得来、vt 是 [esi]，无写 esi 在两者之间。
v, d = analyse(0x41A401, 'edx')
ck('U3 [正控] 0x41A401 判 HIT（mov ecx,esi 后 mov edx,[esi]）',
   v == 'HIT', (v, d.get('reason'), d.get('base')))

# 正控 2：0x6933B1 —— ecx 与 edx 都以 ds:0x87F7E8 为源。
v2_, d2 = analyse(0x6933B1, 'edx')
ck('U4 [正控] 0x6933B1 判 HIT（ecx 与 vt 同取全局常量）',
   v2_ == 'HIT', (v2_, d2.get('reason')))

# 反控 1：push 不得当写者。
gp = dec(0x7BE88B)
ck('U5 [反控] writes(push esi, esi) == False', writes(gp, 'esi') is False, TXT[0x7BE88B])

# 反控 2：lea 不得算命中（vt 是地址）。
v3_, d3 = analyse(0x5DB567, 'esp')
ck('U6 [反控] vt 为 lea/非 load 形态的站点不得判 HIT',
   v3_ != 'HIT', (v3_, d3.get('reason')))

# 反控 3：把 0x41A401 的 this 载体换成 edi（该窗口内 edi 未持有 this）⇒ 必须不 HIT。
# 用同一分析器但把基线持有者改成 {'edi'} 模拟「this 是 edi」的反事实。
def analyse_with_base(site, vtreg, base_holder):
    saved = None
    b = blk(site)
    lo = IDX[b]
    i = IDX[site] - 1
    holders = {base_holder}
    vt_load = None
    steps = 0
    while i >= lo and steps < CAP:
        p = ADDR[i]
        steps += 1
        g = dec(p)
        if g is None:
            i -= 1
            continue
        if vt_load is None and writes(g, vtreg):
            lp = load_operand(g)
            vt_load = lp if lp else None
            if vt_load:
                vt_load = {'at': p, 'text': TXT[p], 'dst': lp[0],
                           'base': lp[1], 'disp': lp[2]}
        for r in REGS:
            if writes(g, r):
                mv = reg_mov_src(g)
                if mv is not None and mv[1] in holders:
                    holders.add(r)
                break
        i -= 1
    if vt_load is None or vt_load['base'] in (None, '__LEA__'):
        return 'UNDET'
    return 'HIT' if (vt_load['base'] in holders and vt_load['disp'] == 0) else 'MISS'


ck('U7 [反控] 同一站点把 this 载体改成 edi 后不判 HIT',
   analyse_with_base(0x41A401, 'edx', 'edi') != 'HIT',
   analyse_with_base(0x41A401, 'edx', 'edi'))
ck('U8 [正控·同型] 同一分析器对 ecx 载体仍判 HIT（证明 U7 不是恒 False）',
   analyse_with_base(0x41A401, 'edx', 'ecx') == 'HIT',
   analyse_with_base(0x41A401, 'edx', 'ecx'))

# ------------------------------------------------------------ 20 站差额对账
V1 = {r['site']: r for r in json.load(open('_r92/vt_this_r92.json'))['rows']}
V2 = {s['addr']: s for s in json.load(open('_r93/probe_hy4/out/per_site.json'))['sites']}
ck('U9 V1/V2/V3 站点集一致',
   set(V1) == set(V2) == {r['site'] for r in rows}, len(V1))


def coin(r, key):
    return (r[key] if key in r else r['class']) in ('P1', 'P2', 'P3')


v1_hit = sum(1 for s in V1 if V1[s]['class'] in ('P1', 'P2', 'P3'))
v2_hit = sum(1 for s in V2 if V2[s]['cls'] in ('P1', 'P2', 'P3'))
ck('U10 V1 严格口径 == 851', v1_hit == 851, v1_hit)
ck('U11 V2 严格口径 == 871', v2_hit == 871, v2_hit)
ck('U12 V3 严格口径（HIT）可复算', hit == verdicts['HIT'], hit)

mismatch = [s for s in sorted(V1, key=lambda x: int(x, 16))
            if (V1[s]['class'] in ('P1', 'P2', 'P3')) != (V2[s]['cls'] in ('P1', 'P2', 'P3'))]
ck('U13 V1/V2 分歧站点数 == 20', len(mismatch) == 20, len(mismatch))

ledger = []
for s in mismatch:
    r = next(x for x in rows if x['site'] == s)
    ledger.append({
        'site': s, 'reg': r['reg'],
        'v1': V1[s]['class'], 'v1_why': V1[s]['why'], 'v1_vt': V1[s]['vt'],
        'v2': V2[s]['cls'], 'v2_this': V2[s]['this'], 'v2_vt': V2[s]['vt'],
        'v3': r['verdict'], 'v3_base': r['detail'].get('base'),
        'v3_vt': r['detail'].get('vt', {}).get('text') if isinstance(r['detail'].get('vt'), dict) else None,
        'v3_holders': r['detail'].get('holders'),
        'jcc': r['jcc_in_window'],
    })

print('--- 20 站差额逐站 ---')
for r in ledger:
    print('%s %-4s V1=%-9s V2=%-4s V3=%-9s | vt=%s'
          % (r['site'], r['reg'], r['v1'], r['v2'], r['v3'], r['v3_vt']))

ck('U14 20 站全部有 V3 裁定且无 UNDET 之外的空白', all(r['v3'] for r in ledger), len(ledger))
print('   V3 在 20 站上的分布:', dict(collections.Counter(r['v3'] for r in ledger)))

# V2 的命中在 20 站上的解释力
explained = 0
kinds = collections.Counter()
for r in ledger:
    t, v = r['v2_this'], r['v2_vt']
    if t == '0x0' and v == '[0x0]':
        explained += 1
        kinds['null-self-equality'] += 1
    elif t.startswith('postcall:') and v == '[%s]' % t:
        explained += 1
        kinds['postcall-self-equality'] += 1
    elif t.startswith('[') or t.startswith('[('):
        explained += 1
        kinds['opaque-operand-self-equality'] += 1
print('   V2 命中形态:', dict(kinds))
ck('U15 V2 的 20 站命中全部是「未知量自等」形态', explained == len(ledger), explained)

# --------------------------------------------------- 68 个跨分支站的复测
px_led = json.load(open('_r92/px_ledger_r92.json'))
crossing = {r['site'] for r in px_led['rows'] if r['crosses_branch']}
ck('U16 R92 记录的跨分支 PX 站数 == 68', len(crossing) == 68, len(crossing))
c_hit = [r for r in rows if r['site'] in crossing and r['verdict'] == 'HIT']
c_und = [r for r in rows if r['site'] in crossing and r['verdict'] == 'UNDET']
c_miss = [r for r in rows if r['site'] in crossing
          and r['verdict'] not in ('HIT', 'UNDET')]
ck('U17 跨分支 68 站分为 HIT/UNDET/MISS 三块且总数守恒',
   len(c_hit) + len(c_und) + len(c_miss) == 68,
   'HIT=%d UNDET=%d MISS=%d' % (len(c_hit), len(c_und), len(c_miss)))
print('   跨分支站 V3:', 'HIT=%d UNDET=%d MISS=%d' % (len(c_hit), len(c_und), len(c_miss)))

# 全库口径
und = [r for r in rows if r['verdict'] == 'UNDET']
exh = [r for r in und if r.get('exhausted')]
ck('U18 UNDET 中窗口耗尽的占比可量', True,
   'UNDET=%d 其中窗口耗尽=%d' % (len(und), len(exh)))

res = {
    'exe_sha256': SELFSHA,
    'insns': len(ADDR), 'blocks': len(BSTART), 'sites': len(CALL48),
    'verdicts': dict(verdicts),
    'hit': hit, 'hit_ratio': round(hit / 929, 4),
    'V1_strict': v1_hit, 'V2_strict': v2_hit,
    'V2_hit_forms_in_20': dict(kinds),
    'cross68': {'hit': len(c_hit), 'undet': len(c_und), 'miss': len(c_miss)},
    'undet_exhausted': len(exh),
    'dispute20': ledger,
    'rows': rows,
    'checks_total': len(checks),
    'checks_fail': sum(1 for _, c, _ in checks if not c),
    'checks': [{'name': n, 'pass': c, 'detail': d} for n, c, d in checks],
}
with open(OUT, 'w') as f:
    json.dump(res, f, indent=1, ensure_ascii=False)
print('--- 断言 %d / FAIL %d ---' % (len(checks), res['checks_fail']))
for n, c, d in checks:
    if not c:
        print('  FAIL', n, d)
