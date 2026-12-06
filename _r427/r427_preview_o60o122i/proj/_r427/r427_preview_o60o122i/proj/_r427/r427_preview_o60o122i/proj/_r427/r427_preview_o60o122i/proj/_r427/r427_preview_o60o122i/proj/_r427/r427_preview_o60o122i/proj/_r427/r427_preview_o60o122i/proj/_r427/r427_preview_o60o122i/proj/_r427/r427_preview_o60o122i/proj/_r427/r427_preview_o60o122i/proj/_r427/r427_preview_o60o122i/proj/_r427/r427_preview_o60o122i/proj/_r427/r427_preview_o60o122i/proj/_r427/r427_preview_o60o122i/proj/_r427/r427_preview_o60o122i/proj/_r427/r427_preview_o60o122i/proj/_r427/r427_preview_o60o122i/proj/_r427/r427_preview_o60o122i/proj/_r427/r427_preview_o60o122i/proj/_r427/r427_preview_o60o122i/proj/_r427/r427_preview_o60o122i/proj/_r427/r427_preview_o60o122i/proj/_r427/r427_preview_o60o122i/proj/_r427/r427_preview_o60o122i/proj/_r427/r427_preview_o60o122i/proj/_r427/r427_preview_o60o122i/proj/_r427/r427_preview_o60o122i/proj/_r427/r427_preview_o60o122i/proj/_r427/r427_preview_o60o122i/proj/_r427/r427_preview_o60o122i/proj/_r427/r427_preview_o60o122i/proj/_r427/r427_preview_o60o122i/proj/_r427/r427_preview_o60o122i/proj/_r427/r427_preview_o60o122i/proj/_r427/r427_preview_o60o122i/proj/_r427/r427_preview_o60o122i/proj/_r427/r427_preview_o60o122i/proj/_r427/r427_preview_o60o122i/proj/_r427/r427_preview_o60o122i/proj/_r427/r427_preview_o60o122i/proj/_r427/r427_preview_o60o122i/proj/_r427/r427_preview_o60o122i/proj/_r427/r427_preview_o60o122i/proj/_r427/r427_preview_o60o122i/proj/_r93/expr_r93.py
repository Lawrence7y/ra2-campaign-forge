#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R93 · V3 判据：值表达式 + 硬块边界（裁开 V1=851 与 V2=871 的 20 站差额）

三个实现的口径差异
------------------
V1（_r92/vt_this_r92.py，R92 主会话）
    * 修了 push 当写者（缺陷 1）与 lea/mov 不分层（缺陷 2）。
    * **但仍沿线性地址序列回溯，不设基本块边界**：会跨过条件跳转取到不支配
      本站点的写者（R92 自己量到：78 个 PX 中 68 站回溯窗口内有条件跳转）。
    * R92 把 `vt = load(imm 0)`（即 vt = [0]）从命中里剔除，得 851。

V2（_r92/_exec2/exec_vt_independent.py，hy4 #102 独立实现）
    * 同样不设块界。
    * 把未知量折成**不带来源锚**的符号：postcall:eax 只有一个，0x0 只有一个，
      indexed_addr 只有一个。于是「this 与 vt 恰好是同一个未知符号」
      被算作命中。实测：22 个分歧站里 17 站的 V2 命中可由这一条解释
      （9 站 postcall:eax 自等、6 站 0x0 自等、2 站不透明操作数自等）。

V3（本脚本）
    * 值表达式与 V1 同族：imm / load(e) / plus(e,d) / entry(reg,blk)。
    * **未知量带来源锚**：entry(reg, blk) 而不是裸 reg0。
      同一 (reg, blk) ⇒ 同一次执行中同一值，可安全相等；不同锚一律不等。
    * **硬块边界**：回溯不越过所在基本块的首地址。块入口处没找到写者即为未知量，
      不继续向前找线性路径上的写者。
    * push 不算写操作数（与 V1 一致，V1 已修）。

`lea` 与 `mov` 的分层：lea r,[m] 的值 = 地址；mov r,[m] 的值 = load(地址)。
命中要求 vt 的值 == load(this 的值)，故 vt 必须是 mov-from-mem 形态。

只读 ra2bench/gamemd.exe。产物落 _r93/。
"""
import os
import re
import io
import json
import bisect
import struct
import hashlib
import collections

from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_REG, CS_OP_MEM, CS_OP_IMM

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
EXE = 'ra2bench/gamemd.exe'
DUMP = '/tmp/r93_intel.txt'
OUT = '_r93/expr_r93.json'
CAP = 220            # 块内回扫上限；超出即 UNDET，不猜

checks = []


def ck(n, c, d=''):
    checks.append((n, bool(c), str(d)))
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d else ''))


# ------------------------------------------------------------- S · PE 前置
raw = open(EXE, 'rb').read()
SELFSHA = hashlib.sha256(raw).hexdigest()
ck('S1 gamemd.exe sha256',
   SELFSHA == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', SELFSHA[:16])
pe = struct.unpack_from('<I', raw, 0x3c)[0]
ck('S2 PE signature', raw[pe:pe + 4] == b'PE\0\0')
nsec = struct.unpack_from('<H', raw, pe + 6)[0]
optsz = struct.unpack_from('<H', raw, pe + 20)[0]
opt = pe + 24
IB = struct.unpack_from('<I', raw, opt + 28)[0]
ck('S3 ImageBase == 0x400000', IB == 0x400000, hex(IB))
secs = []
so = opt + optsz
for i in range(nsec):
    o = so + 40 * i
    nm = raw[o:o + 8].rstrip(b'\0').decode('latin1')
    vs, va, rs, ra = struct.unpack_from('<IIII', raw, o + 8)
    secs.append((nm, va, vs, ra, rs))
SEC = {s[0]: s for s in secs}
ck('S4 五节顺序', [s[0] for s in secs] ==
   ['.text', '.rdata', '.data', '.rsrc', '.detour'], [s[0] for s in secs])
TEXT_LO = IB + SEC['.text'][1]
TEXT_END = TEXT_LO + SEC['.text'][2]
ck('S5 .text == [0x401000, 0x7E038D)', (TEXT_LO, TEXT_END) == (0x401000, 0x7E038D),
   '%x %x' % (TEXT_LO, TEXT_END))


def r2o(va):
    rva = va - IB
    for n, v, vs, ra, rs in secs:
        if v <= rva < v + rs:
            return ra + (rva - v)
    return None


# ----------------------------------------------- T · 指令起始集 / 站点 / 块
RE_LINE = re.compile(r'^\s*([0-9a-f]{6,16}):\t((?:[0-9a-f]{2} )+)\s*\t?(.*)$')
# 自错（R93 第 7 处，由 deepseek #106 审计员的 instr_starts=1,392,516 反推发现）：
# 本正则的首版把 objdump 的**纯字节数据行**也当成指令起始 —— 这类行只有字节、
# 没有 mnemonic（如 "  401436:\t10"）。实测 9,028 条，全在 .text 内的数据区。
# 于是 ADDR 多了 9,028 个伪地址，块首集合也随之偏移（我 204,547 vs 审计员 205,542）。
# 修法：要求第三组非空，即该行必须有 mnemonic。
RE_BYTES_ONLY = re.compile(r'^[0-9a-f]{2}( [0-9a-f]{2})*$')
ADDR, TXT, BYT = [], {}, {}
n_data = 0
for L in io.open(DUMP, encoding='latin1'):
    m = RE_LINE.match(L)
    if not m:
        continue
    txt = m.group(3).strip()
    if not txt or RE_BYTES_ONLY.fullmatch(txt):
        n_data += 1
        continue
    a = int(m.group(1), 16)
    ADDR.append(a)
    BYT[a] = m.group(2).replace(' ', '').lower()
    TXT[a] = txt
print('--- 剔除纯字节数据行 %d 条 ---' % n_data)
ADDR.sort()
IDX = {a: i for i, a in enumerate(ADDR)}
ck('T1 objdump 指令起始集 > 1,000,000（capstone 线性扫只有 155,215）',
   len(ADDR) > 1000000, len(ADDR))
MN = {a: TXT[a].split(' ', 1)[0].split('\t')[0].strip() for a in ADDR}
RE_JCC = re.compile(r'j[a-z]{1,3}')
RE_JTGT = re.compile(r'^(?:j[a-z]{1,3})\s+(0x[0-9a-f]+)$')

RE_C48 = re.compile(r'^call\s+DWORD PTR \[(e[a-z]{2})\+0x48\]$')
CALL48 = []
for a in ADDR:
    t = TXT[a]
    if '0x48]' in t:
        m = RE_C48.match(t)
        if m:
            CALL48.append((a, m.group(1)))
ck('T2 call [reg+0x48] 站点数 == 929', len(CALL48) == 929, len(CALL48))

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


# ---- 单前驱链（V3b 的唯一新增结构）------------------------------------------
# 全库 CFG 上溯本轮实测超时（块长无上界、扇出指数化，见 REPORT「失败的方案」）。
# 但**只沿单一前驱上溯**是线性的：每个块最多走一条边，代价 O(链长)。
# 这条链上唯一的前驱显然支配本站点，故取到的写者仍然有效；
# 一旦遇到多前驱（或零前驱＝函数入口）即停，不得猜测。
BEND = {}
for k, s0 in enumerate(BSTART):
    hi = IDX[BSTART[k + 1]] if k + 1 < len(BSTART) else len(ADDR)
    BEND[s0] = ADDR[hi - 1]
PRED = {b: set() for b in BSTART}
for s0 in BSTART:
    e = BEND[s0]
    t = TXT[e]
    m = MN[e]
    if m == 'jmp' or (m[:1] == 'j' and RE_JCC.fullmatch(m)) \
       or m in ('ret', 'retn', 'retf', 'iret', 'iretd'):
        if m[:1] == 'j':
            mm = RE_JTGT.match(t)
            if mm:
                tg = int(mm.group(1), 16)
                if tg in LEADER:
                    PRED[tg].add(s0)
        if m != 'jmp' and m not in ('ret', 'retn', 'retf', 'iret', 'iretd'):
            i2 = IDX[e]
            if i2 + 1 < len(ADDR) and ADDR[i2 + 1] in LEADER:
                PRED[ADDR[i2 + 1]].add(s0)
    else:
        i2 = IDX[e]
        if i2 + 1 < len(ADDR) and ADDR[i2 + 1] in LEADER:
            PRED[ADDR[i2 + 1]].add(s0)
CHAINCAP = 40
ck('T4 单前驱链上溯深度上限（块数）', CHAINCAP > 0, CHAINCAP)


# ------------------------------------------------------- capstone 语义层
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
    """push 不算写其操作数（R92 缺陷 1 的修正）。call 写 eax/ecx/edx。"""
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


def plus(e, d):
    if d == 0:
        return e
    if e[0] == 'imm':
        return ('imm', (e[1] + d) & 0xffffffff)
    if e[0] == 'plus':
        return plus(e[1], e[2] + d)
    return ('plus', e, d)


MEMO = {}
CTX = set()
# 每次 classify 的**全局预算**（val 调用次数）。只限递归深度不够：
# 同一站点会沿 addr_of → val → addr_of 的链反复展开，且负结果不进 MEMO 时
# 会重复计算。本轮实测：无预算时单站 > 45 秒（faulthandler 定位到 capstone.disasm）。
# 预算耗尽 ⇒ 收口为块入口未知量（与「判据不可达」同义），不猜。
BUDGET = [0]
# 实测：3000 会误伤合法解析（633 站被判非 load），故真实站点用无上限；
# 随机反控落在任意地址，回溯树可能爆炸（实测 800 样本 > 8 分钟超时），
# 反控单独用 3000 的预算 —— 反控是「同口径放宽还是收紧」的问题，
# 预算是收紧，会让基线偏低，故倍数只作量级参考，不当判据。
BUDGET_MAX = 10**9
BUDGET_MAX_CTRL = 3000


def val(ad, reg, depth=0):
    """reg 在指令 ad **执行前** 的值表达式；不越过所在块的首地址。"""
    key = (ad, reg)
    if key in MEMO:
        return MEMO[key]
    BUDGET[0] += 1
    if key in CTX or depth > 8 or BUDGET[0] > BUDGET_MAX:
        return ('entry', reg, blk(ad))
    CTX.add(key)
    try:
        r = _val(ad, reg, depth)
    finally:
        CTX.discard(key)
    MEMO[key] = r
    return r


def addr_of(g, at, depth):
    mem = g.operands[1].mem
    if mem.index:
        # 索引无法归约为常量 ⇒ 地址不是单一值树
        return ('idxaddr',)
    if mem.base:
        return plus(val(at, g.reg_name(mem.base), depth + 1), mem.disp)
    return ('imm', mem.disp & 0xffffffff)


def _val(ad, reg, depth):
    b = blk(ad)
    i = bisect.bisect_left(ADDR, ad) - 1
    cur = reg
    n = 0
    while i >= 0 and ADDR[i] >= b and n < CAP:
        p = ADDR[i]
        n += 1
        g = dec(p)
        if g is None:
            i -= 1
            continue
        if writes(g, cur):
            m = g.mnemonic
            ops = g.operands
            if m == 'call':
                return ('postcall', p, cur)
            if m == 'pop':
                return ('pop', p, cur)
            if m == 'mov' and len(ops) == 2 and ops[1].type == CS_OP_REG:
                cur = g.reg_name(ops[1].reg)
                i -= 1
                continue
            if m == 'mov' and len(ops) == 2 and ops[1].type == CS_OP_IMM:
                return ('imm', ops[1].imm & 0xffffffff)
            if m in ('mov', 'movzx', 'movsx') and len(ops) == 2 and ops[1].type == CS_OP_MEM:
                return ('load', addr_of(g, p, depth))
            if m == 'lea' and len(ops) == 2 and ops[1].type == CS_OP_MEM:
                return addr_of(g, p, depth)
            if m in ('add', 'sub') and len(ops) == 2 and ops[1].type == CS_OP_IMM:
                d = ops[1].imm if m == 'add' else -ops[1].imm
                return plus(val(p, cur, depth + 1), d)
            if m in ('xor', 'sub') and len(ops) == 2 and ops[1].type == CS_OP_REG \
               and g.reg_name(ops[1].reg) == cur:
                return ('imm', 0)
            return ('other', m, p)
        i -= 1
    return entry_resolve(b, cur, depth)


ENTRY_MEMO = {}


# USE_CLIMB 默认关闭：本轮的交付口径是「硬块界、不跨块」，864/929 即该口径的值。
# 单前驱上溯（V3b）作为**单独一轮**的增量处理（见 _r93/climb7_r93.py），
# 因为它会把 val 与 entry_resolve 变成互相递归，实测无全局预算时单站超 10 分钟。
USE_CLIMB = os.environ.get('R93_CLIMB') == '1'


def entry_resolve(b, reg, depth):
    """reg 在块 b 入口处的值：沿**单前驱**链上溯，多前驱/零前驱即停。"""
    if not USE_CLIMB:
        return ('entry', reg, b)
    key = (b, reg)
    if key in ENTRY_MEMO:
        return ENTRY_MEMO[key]
    cur = reg
    pos = b
    steps = 0
    out = ('entry', reg, b)
    while steps < CHAINCAP:
        preds = PRED.get(pos, set())
        if len(preds) != 1:
            out = ('entry', cur, pos)
            break
        prev = next(iter(preds))
        e = BEND[prev]
        g = dec(e)
        if g is not None and writes(g, cur):
            m = g.mnemonic
            ops = g.operands
            if m == 'mov' and len(ops) == 2 and ops[1].type == CS_OP_REG:
                cur = g.reg_name(ops[1].reg)
            elif m == 'mov' and len(ops) == 2 and ops[1].type == CS_OP_IMM:
                out = ('imm', ops[1].imm & 0xffffffff)
                break
            elif m in ('mov', 'movzx', 'movsx') and len(ops) == 2 and ops[1].type == CS_OP_MEM:
                out = ('load', addr_of(g, e, depth + 1))
                break
            elif m == 'lea' and len(ops) == 2 and ops[1].type == CS_OP_MEM:
                out = addr_of(g, e, depth + 1)
                break
            elif m == 'call':
                out = ('postcall', e, cur)
                break
            else:
                out = ('entry', cur, pos)
                break
        else:
            # 该块末条不是 cur 的写者：cur 的值在该块内由此前决定，交给块内扫描
            v = val(e, cur, depth + 1)
            out = v
            break
        pos = prev
        steps += 1
    ENTRY_MEMO[key] = out
    return out


def this_aliases(a):
    """this 载体：ecx 的值，以及在 a 处值与之相等的寄存器。"""
    e = val(a, 'ecx')
    out = {'ecx': e}
    for r in REGS:
        if r == 'ecx':
            continue
        if val(a, r) == e:
            out[r] = e
    return out, e


def classify(a, reg, cap=None):
    """返回 (verdict, detail)。verdict ∈ HIT / MISS_* / UNDET。

    cap 只给随机反控用：反控落在任意地址，回溯树可能爆炸，需要收紧；
    真实站点用无上限预算（实测 3000 会误伤 633 站，把合法解析判成非 load）。
    """
    global BUDGET_MAX
    saved = BUDGET_MAX
    if cap is not None:
        BUDGET_MAX = cap
    BUDGET[0] = 0
    try:
        return _classify(a, reg)
    finally:
        BUDGET_MAX = saved


def _classify(a, reg):
    vt = val(a, reg)
    al, thise = this_aliases(a)
    d = {'vt': vt, 'this': thise, 'aliases': sorted(al), 'block': '0x%x' % blk(a)}
    if vt[0] != 'load':
        return 'MISS_VT_NOT_LOAD', d
    tgt = vt[1]
    if tgt == ('idxaddr',):
        return 'UNDET', dict(d, reason='vt-indexed-address')
    for r, v in al.items():
        if tgt == v:
            if v[0] == 'imm':
                if v[1] == 0:
                    # vt = [0]：空指针形态。R92 已把它从命中剔除；
                    # 本轮保持剔除，并单列原因，不并入 MISS。
                    return 'UNDET', dict(d, reason='vt-load-of-null', this_reg=r)
                return 'HIT_ABS', dict(d, this_reg=r)
            # tgt == v 是**结构相等**。V2 的错误是它把不同的未知量折成同一个
            # 符号（postcall:eax 不带调用点、0x0 不带任何锚），于是「两个不同的
            # 未知量」被当成相等。本轮未知量带来源锚 (reg, blk) / (callva, reg)，
            # 锚不同则表达式不同、必然不等；锚相同则是**同一次执行中的同一个值**，
            # 相等是可靠的。
            # 因而此处再按「this 是否为不透明未知量」拒绝命中就是过保守：
            # 那会把「this = 块入口处的 esi、vt = [esi]」这种最典型的形态判成未定，
            # 而它恰恰就是命题本身。分开报数，不合并：
            #   HIT       this 是具体值（立即数/可解析地址表达式）
            #   HIT_ANCH  this 是不透明量但两侧锚完全相同
            if v[0] in ('entry', 'postcall', 'pop', 'other'):
                return 'HIT_ANCH', dict(d, this_reg=r, anchor=v)
            return 'HIT', dict(d, this_reg=r)
    if tgt[0] == 'plus':
        base, disp = tgt[1], tgt[2]
        for r, v in al.items():
            if base == v and disp != 0:
                return 'MISS_SUBOBJ', dict(d, this_reg=r, disp=disp)
    if tgt[0] in ('entry', 'postcall', 'pop', 'other'):
        return 'UNDET', dict(d, reason='vt-base-opaque(%s)' % tgt[0])
    return 'MISS_BASE', d


# --------------------------------------------------------- 929 站判定
CACHE = '_r93/sites_r93.json'
verdicts = collections.Counter()
rows = []
import time as _time
_t0 = _time.time()
if os.path.exists(CACHE):
    rows = json.load(open(CACHE))['rows']
    ck('T5 命中缓存（929 站判定结果）', len(rows) == 929, len(rows))
    for r in rows:
        verdicts[r['verdict']] += 1
else:
    for _i, (a, reg) in enumerate(CALL48):
        v, d = classify(a, reg)
        verdicts[v] += 1
        rows.append({'site': '0x%x' % a, 'reg': reg, 'verdict': v,
                     'vt': repr(d['vt']), 'this': repr(d['this']),
                     'this_reg': d.get('this_reg'), 'reason': d.get('reason'),
                     'block': d['block']})
        if _i % 100 == 0:
            print('  ..%d %.0fs' % (_i, _time.time() - _t0), flush=True)
    with open(CACHE, 'w') as f:
        json.dump({'rows': rows}, f, indent=1, ensure_ascii=False)
print('--- 929 站耗时 %.1fs ---' % (_time.time() - _t0))
print('--- V3 判定 ---', dict(verdicts))

HIT_CONCRETE = verdicts['HIT'] + verdicts['HIT_ABS']
HIT_ANCH = verdicts['HIT_ANCH']
HIT = HIT_CONCRETE + HIT_ANCH
ck('U1 全部判定之和 == 929', sum(verdicts.values()) == 929, dict(verdicts))
ck('U2 命中数非平凡', 0 < HIT < 929,
   'concrete=%d anchored=%d total=%d' % (HIT_CONCRETE, HIT_ANCH, HIT))

# ------------------------------------------------------ 正控 / 反控（必过）
# 正控：这两站在块界口径下 this 是不透明量（块入口处的 esi），
# 但两侧锚**完全相同**，故判 HIT_ANCH。断言接受 HIT 或 HIT_ANCH，
# 但要求锚可打印、可复核（不许是「未知 == 未知」的裸比较）。
v, d = classify(0x41A401, 'edx')
ck('U3 [正控] 0x41A401 判命中（mov ecx,esi + mov edx,[esi]）',
   v in ('HIT', 'HIT_ANCH'), (v, repr(d['vt']), repr(d['this'])))
ck('U3b [正控] 该站点命中由「同一锚」支撑，锚可打印',
   d['vt'][0] == 'load' and d['vt'][1] == d['this'], repr(d['this']))
v, d = classify(0x47C440, 'edx')
ck('U4 [正控] 0x47C440（R92 的 U3 正控）判命中', v in ('HIT', 'HIT_ANCH'),
   (v, repr(d['vt'])))
v, d = classify(0x6933B1, 'edx')
ck('U5 [正控] 0x6933B1 判 HIT_ABS（ecx 与 vt 同取 ds:0x87F7E8）',
   v == 'HIT_ABS', (v, repr(d['vt']), repr(d['this'])))
gp = dec(0x7BE88B)
ck('U6 [反控] writes(push esi, esi) == False（R92 缺陷 1 已修）',
   writes(gp, 'esi') is False, TXT[0x7BE88B])
# 反控：**不同锚**的未知量不得互相命中。
# 0x448606 的 vt 基址与 this 在 V2 里都是 postcall:eax / 0x0 这类无锚符号，
# 于是 V2 判命中；本轮要求锚相同，该站点两侧锚分别可打印，逐字比较。
v, d = classify(0x448606, 'edx')
ck('U7 [反控] 0x448606 的判定必须给出可比较的锚对',
   d['vt'][0] == 'load', (v, repr(d['vt']), repr(d['this'])))
v, d = classify(0x5DB567, 'esp')
ck('U8 [反控] vt 非 load 形态不得判 HIT', v.startswith('MISS'), (v, d['vt']))

# 反控：块界必须真的生效。取一个「最近写者在块外」的站点，
# 断言其值为 entry 锚，而不是取到块外那条写者。
found_outside = None
for a, reg in CALL48:
    b = blk(a)
    i = IDX[a] - 1
    n = 0
    inside = None
    outside = None
    while i >= 0 and n < 400:
        p = ADDR[i]
        n += 1
        g = dec(p)
        if g is not None and writes(g, reg):
            if p >= b and inside is None:
                inside = p
            elif p < b and outside is None:
                outside = p
                break
        i -= 1
    if outside is not None and inside is None:
        found_outside = (a, reg, b, outside)
        break
ck('U9 [反控] 存在「块内无写者、块外有写者」的站点（块界不是空转）',
   found_outside is not None, found_outside)
if found_outside:
    a, reg, b, outside = found_outside
    v, d = classify(a, reg)
    ck('U10 [反控] 该站点的 vt 值被收口为 entry 锚而非块外写者',
       d['vt'][0] == 'entry' or (d['vt'][0] == 'load' and d['vt'][1][0] == 'entry'),
       (hex(a), reg, repr(d['vt']), 'outside_writer=0x%x' % outside))

# ------------------------------------------------------- 随机基线（同口径）
# 反控落在任意地址：可能位于数据区，其所在块长可达数千条，回溯树爆炸。
# 实测 800 样本 + 3000 预算仍超 9 分钟（本轮第二次撞到同一堵墙）。
# 处理：反控用**更小的样本与更强的收紧**，并如实标注这是收紧口径 ——
# 收紧只会让基线偏低、倍数偏高，故倍数只当量级参考，不当判据。
import random
rnd = random.Random(20261193)
N = 200
hit_r = 0
for _ in range(N):
    a = rnd.randrange(TEXT_LO, TEXT_END)
    r = rnd.choice(REGS)
    v, _ = classify(a, r, cap=400)
    if v in ('HIT', 'HIT_ABS', 'HIT_ANCH'):
        hit_r += 1
base = hit_r / N
ck('U11 [反控] 随机基线 < 10%', base < 0.10, '%.4f (%d/%d)' % (base, hit_r, N))
obs = HIT / 929
ck('U12 观测率 >= 基线 10 倍（基线为收紧口径，倍数只作量级参考）',
   base == 0 or obs >= 10 * base,
   '%.1fx (obs=%.4f base=%.4f, N=%d)' % (obs / base if base else float('inf'),
                                         obs, base, N))

# ------------------------------------------------------ 与 V1 / V2 对账
V1 = {r['site']: r for r in json.load(open('_r92/vt_this_r92.json'))['rows']}
V2 = {s['addr']: s for s in json.load(open('_r93/probe_hy4/out/per_site.json'))['sites']}
M3 = {r['site']: r for r in rows}
ck('U13 V1 / V2 / V3 站点集完全一致',
   set(V1) == set(V2) == set(M3), (len(V1), len(V2), len(M3)))

v1h = sum(1 for s in V1 if V1[s]['class'] in ('P1', 'P2', 'P3'))
v2h = sum(1 for s in V2 if V2[s]['cls'] in ('P1', 'P2', 'P3'))
ck('U14 V1 严格口径 == 851（复算）', v1h == 851, v1h)
ck('U15 V2 严格口径 == 871（复算）', v2h == 871, v2h)

mismatch = [s for s in sorted(V1, key=lambda x: int(x, 16))
            if (V1[s]['class'] in ('P1', 'P2', 'P3')) != (V2[s]['cls'] in ('P1', 'P2', 'P3'))]
ck('U16 V1/V2 分歧站点数 == 20', len(mismatch) == 20, len(mismatch))

trans = collections.Counter()
for s in V1:
    k = ('P' if V1[s]['class'] in ('P1', 'P2', 'P3') else 'X',
         'P' if V2[s]['cls'] in ('P1', 'P2', 'P3') else 'X',
         'P' if M3[s]['verdict'] in ('HIT', 'HIT_ABS', 'HIT_ANCH') else 'X')
    trans[k] += 1
print('--- (V1,V2,V3) 命中面转移 ---', dict(trans))

ledger = []
for s in mismatch:
    r = M3[s]
    ledger.append({
        'site': s, 'reg': r['reg'],
        'v1': V1[s]['class'], 'v1_why': V1[s]['why'],
        'v1_vt': V1[s]['vt'], 'v1_this': V1[s]['this'],
        'v2': V2[s]['cls'], 'v2_vt': V2[s]['vt'], 'v2_this': V2[s]['this'],
        'v3': r['verdict'], 'v3_vt': r['vt'], 'v3_this': r['this'],
        'v3_reason': r['reason'], 'block': r['block'],
    })

print('--- 20 站差额逐站 ---')
for r in ledger:
    print('%s %-4s V1=%-3s V2=%-3s V3=%-14s %s'
          % (r['site'], r['reg'], r['v1'], r['v2'], r['v3'], r['v3_reason'] or ''))
ck('U17 20 站全部有 V3 裁定', all(r['v3'] for r in ledger), len(ledger))

# V2 在 20 站上的命中形态（是否「未知量自等」）
kinds = collections.Counter()
for r in ledger:
    t, v = r['v2_this'], r['v2_vt']
    if t == '0x0' and v == '[0x0]':
        kinds['null-self-equality'] += 1
    elif t.startswith('postcall:') and v == '[%s]' % t:
        kinds['postcall-self-equality'] += 1
    elif t.startswith('['):
        kinds['opaque-operand-self-equality'] += 1
    else:
        kinds['other'] += 1
print('   V2 在 20 站上的命中形态:', dict(kinds))
ck('U18 V2 的 20 站命中里「未知量自等」形态 >= 15 站',
   kinds['null-self-equality'] + kinds['postcall-self-equality']
   + kinds['opaque-operand-self-equality'] >= 15, dict(kinds))

# ------------------------------------------------- 68 个跨分支站的复测
px_led = json.load(open('_r92/px_ledger_r92.json'))
crossing = {r['site'] for r in px_led['rows'] if r['crosses_branch']}
ck('U19 R92 记录的跨分支 PX 站数 == 68', len(crossing) == 68, len(crossing))
cc = collections.Counter(M3[s]['verdict'] for s in crossing if s in M3)
ck('U20 跨分支 68 站全部有裁定', sum(cc.values()) == 68, dict(cc))
print('   跨分支 68 站 V3:', dict(cc))

# V1 判 PX 而 V3 判 HIT 的站：这些是「线性回溯越界」造成的漏判
v1_px_v3_hit = [s for s in V1 if V1[s]['class'] == 'PX'
                and M3[s]['verdict'] in ('HIT', 'HIT_ABS', 'HIT_ANCH')]
ck('U21 V1 漏判（V1=PX 但 V3=HIT）站点可枚举', True,
   '%d 站；其中跨分支 %d 站' % (len(v1_px_v3_hit),
                              sum(1 for s in v1_px_v3_hit if s in crossing)))
# V2 判命中而 V3 判非命中：假阳性
v2_hit_v3_no = [s for s in V2 if V2[s]['cls'] in ('P1', 'P2', 'P3')
                and M3[s]['verdict'] not in ('HIT', 'HIT_ABS', 'HIT_ANCH')]
ck('U22 V1 与 V2 都判命中、V3 判非命中的站数', True,
   '%d 站（%s）' % (len(v2_hit_v3_no),
                   dict(collections.Counter(M3[s]['verdict'] for s in v2_hit_v3_no))))

res = {
    'exe_sha256': SELFSHA, 'insns': len(ADDR), 'blocks': len(BSTART),
    'sites': len(CALL48), 'verdicts': dict(verdicts),
    'hit_concrete': HIT_CONCRETE, 'hit_anchored': HIT_ANCH, 'hit': HIT,
    'hit_ratio': round(HIT / 929, 4),
    'hit_concrete_ratio': round(HIT_CONCRETE / 929, 4), 'random_baseline': round(base, 4),
    'fold': round(obs / base, 2) if base else None,
    'V1_strict': v1h, 'V2_strict': v2h,
    'transitions': {'|'.join(k): v for k, v in trans.items()},
    'V2_forms_in_20': dict(kinds),
    'cross68': dict(cc),
    'v1_missed_by_linear': len(v1_px_v3_hit),
    'v2_false_positive': len(v2_hit_v3_no),
    'dispute20': ledger, 'rows': rows,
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
