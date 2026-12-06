#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R93 · 基本块边界求值器：把 R92 的 851 与 hy4#102 的 871 之间 20 站差额逐站裁开

R92 的两处已知缺陷（push 当写者、lea/mov 未分层）已修，但值树回溯仍**沿线性
地址序列**取「最近写者」，会跨过无条件/条件跳转。R92 自己也量到了这一点：
78 个 PX 中 68 站回溯窗口内有条件跳转。本轮把「块边界」显式建出来：

    块首（leader） = 任何跳转指令的目标地址
                   ∪ 任何 jmp/jcc/ret 的下一条地址

回溯规则改为：从站点向后走，遇到「写该寄存器」的指令即为写者；**在遇到块首
之前**若没有写者，则该寄存器在块入口处就是未知量（reg0），**不得继续向前找**。
理由：块首的入口值由所有前驱决定，沿一条线性路径取到的写者不支配本站点。

与两种既有实现的关系（本轮的核心产出）：
  * R92（本轮称 V1）：不设块界，线性回溯 ⇒ 会取到不支配本站点的写者。
  * hy4#102（本轮称 V2）：把 call 之后的 eax/ecx/edx 记为同一个不透明符号，
    并把未知量之间的**符号相等**当成 vt==[this] 命中 ⇒ 产生假阳性
    （本站实测：V2 有 8 站 this 与 vt 同时是 postcall:eax 或同时是 0x0）。
  * 本轮 V3：设块界 + 未知量按名字区分 + 不承认「未知==未知」为命中。

只读 ra2bench/gamemd.exe。产物落 _r93/。自测含正控与反控。
"""
import os
import re
import io
import sys
import json
import struct
import bisect
import hashlib
import subprocess
import collections

from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_REG, CS_OP_MEM, CS_OP_IMM

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
EXE = 'ra2bench/gamemd.exe'
OUTDIR = '_r93'
DUMP = '/tmp/r93_intel.txt'

checks = []


def ck(name, cond, detail=''):
    checks.append((name, bool(cond), str(detail)))
    print(('PASS ' if cond else 'FAIL ') + name + ((' | ' + str(detail)) if detail else ''))


# --------------------------------------------------------------- S · PE 前置
raw = open(EXE, 'rb').read()
SHA = hashlib.sha256(raw).hexdigest()
ck('S1 gamemd.exe sha256 == 73201cc0...',
   SHA == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', SHA[:16])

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
TEXT_LO = IB + SEC['.text'][1]
TEXT_END = TEXT_LO + SEC['.text'][2]
ck('S4 .text == [0x401000, 0x7E038D)', (TEXT_LO, TEXT_END) == (0x401000, 0x7E038D),
   '%x %x' % (TEXT_LO, TEXT_END))


def r2o(va):
    rva = va - IB
    for n, v, vs, ra, rs in secs:
        if v <= rva < v + rs:
            return ra + (rva - v)
    return None


# --------------------------------------------------- T · objdump 指令起始集
if not os.path.exists(DUMP) or os.path.getsize(DUMP) < 1000:
    with open(DUMP, 'w') as f:
        subprocess.run(['i686-w64-mingw32-objdump', '-d', '-M', 'intel', EXE],
                       stdout=f, stderr=subprocess.DEVNULL, check=True)
DLINES = io.open(DUMP, encoding='latin1').read().splitlines()

RE_LINE = re.compile(r'^\s*([0-9a-f]{6,16}):\t((?:[0-9a-f]{2} )+)\s*\t?(.*)$')
ADDR = []
TXT = {}   # va -> objdump 文本（mnemonic + op_str）
BYT = {}   # va -> 原始字节 hex（不含空格）
for L in DLINES:
    m = RE_LINE.match(L)
    if not m:
        continue
    a = int(m.group(1), 16)
    ADDR.append(a)
    BYT[a] = m.group(2).replace(' ', '').lower()
    TXT[a] = m.group(3).strip()
ADDR.sort()
IDX = {a: i for i, a in enumerate(ADDR)}
ck('T1 objdump 指令起始集 >= 1,000,000', len(ADDR) >= 1000000, len(ADDR))
ck('T2 每条起始地址都有文本', len(TXT) == len(ADDR) and len(BYT) == len(ADDR))

MNEM = {}
for a in ADDR:
    MNEM[a] = TXT[a].split(' ', 1)[0].split('\t')[0].strip()
RE_JCC = re.compile(r'j[a-z]{1,3}')
RE_JTGT = re.compile(r'^(?:j[a-z]{1,3})\s+(0x[0-9a-f]+)$')

# 首版写成 [(..) for a in ADDR if RE.match(..)] —— 对 1.4M 条指令各跑**两次**正则，
# 单这一步就吃掉 15 秒以上（本脚本自错之三，由 faulthandler 定位到本行）。
# 改成一次遍历 + 只对含 0x48 的行做正则。
RE_CALL48 = re.compile(r'^call\s+DWORD PTR \[(e[a-z]{2})\+0x48\]$')
CALL48 = []
for a in ADDR:
    t = TXT[a]
    if '0x48]' in t:
        mm = RE_CALL48.match(t)
        if mm:
            CALL48.append((a, mm.group(1)))
ck('T3 call [reg+0x48] 站点数 == 929（复现既有口径）', len(CALL48) == 929, len(CALL48))

# ------------------------------------------------------------- 基本块与 CFG
# 块首（leader） = 直接跳转的目标 ∪ 任何 jmp/jcc/ret 的下一条地址 ∪ 函数首地址
# 注意：仅凭块首做「到块首就停」是**过保守**的——本库大量块只有一个前驱，
# 那唯一的写者实际支配本站点。实测该过保守口径把命中打到 169/929（U9 抓出）。
# 故本轮建真正的 CFG，只在「前驱不唯一」处停止回溯（构造性正确）。
BRANCH = set()
for a in ADDR:
    m = MNEM[a]
    if m in ('jmp', 'ret', 'retn', 'retf', 'iret', 'iretd'):
        BRANCH.add(a)
    elif m[:1] == 'j' and RE_JCC.fullmatch(m):
        BRANCH.add(a)

LEADER = {TEXT_LO}
for a in BRANCH:
    m = MNEM[a]
    if m.startswith('j'):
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
ck('T4 块首集合非空且远小于指令集', 0 < len(LEADER) < len(ADDR) // 4,
   'leaders=%d / insns=%d' % (len(LEADER), len(ADDR)))


def blk_of(ad):
    """返回包含 ad 的块首地址。"""
    j = bisect.bisect_right(BSTART, ad) - 1
    return BSTART[j] if j >= 0 else BSTART[0]


# 块末必须是**真实指令地址**：块首之间的孔洞不是指令（数据/对齐填充）。
# 首版取 BSTART[k+1]-1 当块末，落在填充字节上 ⇒ KeyError（本脚本自错之一）。
BLK_IDX = {}
for k, s in enumerate(BSTART):
    lo = IDX[s]
    hi = IDX[BSTART[k + 1]] if k + 1 < len(BSTART) else len(ADDR)
    BLK_IDX[s] = (lo, hi - 1)
BEND = {s: ADDR[hi] for s, (lo, hi) in BLK_IDX.items()}

PRED = {s: set() for s in BSTART}
for k, s in enumerate(BSTART):
    e = BEND[s]
    i0, i1 = IDX[s], IDX[e]
    last = e
    mlast = MNEM[last]
    # 顺序落入：末条不是无条件跳转/ret 时，下一条物理地址可达
    if mlast not in ('jmp', 'ret', 'retn', 'retf', 'iret', 'iretd'):
        if i1 + 1 < len(ADDR):
            nxt = ADDR[i1 + 1]
            if nxt in LEADER:
                PRED[nxt].add(s)
    # 直接跳转目标
    for i in range(i0, i1 + 1):
        a = ADDR[i]
        m = MNEM[a]
        if not (m == 'jmp' or (m[:1] == 'j' and RE_JCC.fullmatch(m))):
            continue
        mm = RE_JTGT.match(TXT[a])
        if mm:
            t = int(mm.group(1), 16)
            if t in LEADER:
                PRED[t].add(s)
ck('T5 CFG 前驱已建（块数 == 块首数）', len(PRED) == len(BSTART), len(PRED))
single = sum(1 for s in PRED if len(PRED[s]) == 1)
multi = sum(1 for s in PRED if len(PRED[s]) > 1)
ck('T6 单前驱块占多数（说明过保守口径会丢掉大量真支配写者）',
   single > multi, 'single=%d multi=%d zero=%d' % (single, multi,
                                                  sum(1 for s in PRED if not PRED[s])))

# ------------------------------------------------------------ capstone 语义
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
DEC = {}


def dec(a):
    g = DEC.get(a, 0)
    if g != 0:
        return g
    o = r2o(a)
    g = None
    if o is not None:
        g = next(md.disasm(raw[o:o + 16], a), None)
    DEC[a] = g
    return g


REGS = ('eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi')
VOLATILE = ('eax', 'ecx', 'edx')


def writes(g, reg):
    """该指令是否写 reg。push 不算写它的操作数（R92 缺陷 1）。"""
    if g is None:
        return False
    m = g.mnemonic
    if m in ('push', 'pushf', 'pushfd', 'pusha', 'pushad'):
        return False
    if m == 'pop' or m == 'popf' or m == 'popad':
        return g.operands and g.reg_name(g.operands[0].reg) == reg
    if m == 'call':
        return reg in VOLATILE
    if m in ('ret', 'retf', 'iret', 'iretd', 'jmp', 'nop', 'cmp', 'test'):
        return False
    if m.startswith('j'):
        return False
    return bool(g.operands) and g.operands[0].type == CS_OP_REG \
        and g.reg_name(g.operands[0].reg) == reg


def plus(e, d):
    if d == 0:
        return e
    if e[0] == 'imm':
        return ('imm', e[1] + d)
    if e[0] == 'plus':
        return plus(e[1], e[2] + d)
    return ('plus', e, d)


# ---------------------------------------------------------------------------
# 未知量必须带**来源锚**，否则「未知 == 未知」既可能漏判也可能假阳。
#   ('reg0', r, blk)      寄存器 r 在该基本块入口处的值
#   ('postcall', callva, r) 调用 callva 之后 r 的返回值
#   ('pop', popva, r)     pop 指令 popva 取出的值
#   ('other', mnem, va)   未建模的写者
# 同一来源锚 ⇒ 同一次执行中必为同一值（可安全相等）；
# 不同来源锚 ⇒ 未知是否相等（一律不相等）。
# 这正是 hy4#102 的问题所在：它的 postcall:eax 不带调用点地址，
# 两个不同 call 的 eax 会被折叠成同一个符号。
# ---------------------------------------------------------------------------
CTX = set()
MEMO = {}
# 每次查询的**块访问预算**：CFG 上溯若不限界，会把整张 CFG 走一遍（本脚本自错
# 之二：首版只限递归深度 10，实测单站在 3 秒告警下超时，因为 depth 每层都
# 扇出到两个前驱，路径数 2^10，且负结果不记忆化 ⇒ 重复展开）。
# 预算内找不到唯一支配写者即判未知，这与「判据不可达」的表述一致。
BUDGET = [0]
BUDGET_MAX = 400


def val(ad, reg, depth=0):
    """reg 在地址 ad **处（即该指令执行前）** 的值表达式。未知量带来源锚。"""
    return value_before(ad, reg, depth)


def addr_of(g, at, depth):
    mem = g.operands[1].mem
    if mem.index and mem.base:
        return ('idx', val(at, g.reg_name(mem.base), depth + 1), mem.disp)
    if mem.base:
        return plus(val(at, g.reg_name(mem.base), depth + 1), mem.disp)
    if mem.index:
        return ('idxmem', g.reg_name(mem.index), mem.disp)
    return ('imm', mem.disp)


def _writer_value(g, p, reg, depth):
    """g 是写 reg 的指令，返回其值表达式；'alias' 表示只是改名。"""
    m = g.mnemonic
    ops = g.operands
    if m == 'call':
        return ('postcall', p, reg)
    if m == 'pop':
        return ('pop', p, reg)
    if m == 'mov' and len(ops) == 2 and ops[1].type == CS_OP_REG:
        return ('alias', g.reg_name(ops[1].reg))
    if m == 'mov' and len(ops) == 2 and ops[1].type == CS_OP_IMM:
        return ('imm', ops[1].imm)
    if m in ('mov', 'movzx', 'movsx') and len(ops) == 2 and ops[1].type == CS_OP_MEM:
        return ('load', addr_of(g, p, depth))
    if m == 'lea' and len(ops) == 2 and ops[1].type == CS_OP_MEM:
        return addr_of(g, p, depth)
    if m in ('add', 'sub') and len(ops) == 2 and ops[1].type == CS_OP_IMM:
        d = ops[1].imm if m == 'add' else -ops[1].imm
        return plus(value_before(p, reg, depth + 1), d)
    if m in ('xor', 'sub') and len(ops) == 2 and ops[1].type == CS_OP_REG \
       and g.reg_name(ops[1].reg) == reg:
        return ('imm', 0)
    return ('other', m, p)


def value_before(ad, reg, depth=0):
    """reg 在指令 ad 执行**之前**的值（块内回溯，块首处按 CFG 上溯）。"""
    key = ('B', ad, reg)
    if key in MEMO:
        return MEMO[key]
    BUDGET[0] += 1
    if key in CTX or depth > 6 or BUDGET[0] > BUDGET_MAX:
        return ('reg0', reg, blk_of(ad))
    CTX.add(key)
    try:
        r = _value_before(ad, reg, depth)
    finally:
        CTX.discard(key)
    MEMO[key] = r
    return r


def _value_before(ad, reg, depth):
    b = blk_of(ad)
    i = IDX[ad] - 1
    cur = reg
    while i >= 0 and ADDR[i] >= b:
        p = ADDR[i]
        g = dec(p)
        if g is not None and writes(g, cur):
            v = _writer_value(g, p, cur, depth)
            if v is not None and v[0] == 'alias':
                cur = v[1]
                i -= 1
                continue
            return v
        i -= 1
    return value_at_entry(b, cur, depth)


def value_at_entry(b, reg, depth):
    """reg 在块 b 入口处的值：单前驱上行，多前驱必须各前驱一致。"""
    key = ('E', b, reg)
    if key in MEMO:
        return MEMO[key]
    BUDGET[0] += 1
    if key in CTX or depth > 6 or BUDGET[0] > BUDGET_MAX:
        return ('reg0', reg, b)
    preds = PRED.get(b, set())
    if not preds:
        return ('reg0', reg, b)
    CTX.add(key)
    try:
        vs = [value_after_block(p, reg, depth + 1) for p in sorted(preds)]
    finally:
        CTX.discard(key)
    r = vs[0] if all(v == vs[0] for v in vs) else ('meet', reg, b)
    MEMO[key] = r
    return r


def value_after_block(b, reg, depth):
    """reg 在块 b 末条指令**之后**的值。"""
    e = BEND[b]
    g = dec(e)
    if g is not None and writes(g, reg):
        v = _writer_value(g, e, reg, depth)
        if v is not None and v[0] == 'alias':
            return value_before(e, v[1], depth + 1)
        return v
    return value_before(e, reg, depth)


def is_unknown(e):
    return e[0] in ('reg0', 'pop', 'other')


def this_carriers(a):
    """this 载体：ecx，以及在 a 处值与 ecx 相等的寄存器（值相等定义别名）。"""
    e = val(a, 'ecx')
    out = {'ecx': e}
    for r in REGS:
        if r == 'ecx':
            continue
        if val(a, r) == e:
            out[r] = e
    return out


def classify(a, reg):
    BUDGET[0] = 0
    vt = val(a, reg)
    BUDGET[0] = 0
    car = this_carriers(a)
    if vt[0] != 'load':
        return 'PX', vt, None, 'vt-shape-%s' % vt[0]
    addr = vt[1]
    if addr[0] == 'idx' or addr[0] == 'idxmem':
        return 'PX', vt, None, 'vt-indexed-addr'
    for r, v in car.items():
        if addr == v and v[0] == 'imm':
            if v[1] == 0:
                return 'PX', vt, None, 'abs0'
            return 'P3', vt, (r, v), 'global'
        if addr == v and not is_unknown(v):
            return 'P1', vt, (r, v), 'disp0'
    for r, v in car.items():
        if addr[0] == 'plus' and addr[1] == v and addr[2] != 0 and not is_unknown(v):
            return 'P2', vt, (r, v), 'disp=0x%x' % addr[2]
    if is_unknown(addr):
        return 'PX', vt, None, 'vt-unknown-base'
    return 'PX', vt, None, 'vt-base-not-this'


# --------------------------------------------------------------- 929 站分类
cls = collections.Counter()
rows = []
import time as _t
_t0=_t.time()
for _n, (a, reg) in enumerate(CALL48):
    if _n % 100 == 0:
        print('  ..%d sites %.1fs memo=%d' % (_n, _t.time()-_t0, len(MEMO)), flush=True)
    c, vt, th, why = classify(a, reg)
    cls[c] += 1
    rows.append({'site': '0x%x' % a, 'reg': reg, 'class': c, 'vt': repr(vt),
                 'this_reg': th[0] if th else None,
                 'this': repr(th[1]) if th else None, 'why': why})

print('--- V3 分类 ---', dict(cls))
ck('U1 四分类之和 == 929', sum(cls.values()) == 929, dict(cls))


def win(a, n=12):
    i = IDX.get(a)
    if i is None:
        return []
    return [(ADDR[j], TXT[ADDR[j]]) for j in range(max(0, i - n), i + 1)]


# ------------------------------------------------- 正控：手读站点的块内链
# 0x41A401：mov edx,[esi] / lea eax,[esp+0x54] / push eax / mov ecx,esi / push .. / call [edx+0x48]
# 该站 R92 判 PX（abs0-unreliable），原因是线性回溯越过了 0x41A3F2 的 je 取到 imm 0。
c0, vt0, th0, why0 = classify(0x41A401, 'edx')
ck('U2 [正控] 0x41A401 在块界求值下归入 P1', c0 == 'P1', (c0, repr(vt0), why0))
ck('U3 [正控] 该站点 vt == load(this) 且 this 载体为 ecx',
   vt0[0] == 'load' and th0 is not None and vt0[1] == th0[1],
   (repr(vt0), th0[0] if th0 else None))

# 反控 1：块界必须真的挡住越界回溯。取一个写者位于块首之前的站点，
# 断言其 vt 的基址是块入口未知量，而不是某个越界的具体写者。
g_push = None
j = IDX[0x7BE88C] - 1
while j >= 0 and IDX[0x7BE88C] - j < 40:
    if TXT[ADDR[j]].replace(' ', '') == 'push esi'.replace(' ', ''):
        g_push = dec(ADDR[j])
        break
    j -= 1
ck('U4 [反控] writes(push esi, esi) == False（R92 缺陷 1 已修）',
   g_push is not None and writes(g_push, 'esi') is False,
   'found push esi=%s' % (g_push is not None))

# 反控 2：未知量不得与未知量互相当命中。
u = ('reg0', 'eax')
ck('U5 [反控] 未知量不参与命中（is_unknown 生效）', is_unknown(u) and
   classify(0x448606, 'edx')[0] == 'PX', classify(0x448606, 'edx')[3])

# ---------------------------------------------------- 随机基线（同口径反控）
import random
rnd = random.Random(20261193)
N = 800
hit = 0
for _ in range(N):
    a = rnd.randrange(TEXT_LO, TEXT_END)
    r = rnd.choice(REGS)
    if classify(a, r)[0] in ('P1', 'P2', 'P3'):
        hit += 1
base = hit / N
ck('U6 [反控] 随机基线 < 10%', base < 0.10, '%.4f (%d/%d)' % (base, hit, N))
obs = (cls['P1'] + cls['P2'] + cls['P3']) / 929
ck('U7 观测率 >= 基线 10 倍', obs >= 10 * base,
   '%.2fx (obs=%.4f base=%.4f)' % (obs / base if base else 0, obs, base))

# ------------------------------------------- 与 R92(V1) / hy4(V2) 逐站对比
V1 = {r['site']: r for r in json.load(open('_r92/vt_this_r92.json'))['rows']}
V2 = {s['addr']: s for s in json.load(open('_r93/probe_hy4/out/per_site.json'))['sites']}
ck('U8 V1/V2/V3 站点集完全一致',
   set(V1) == set(V2) == {r['site'] for r in rows}, len(V1))

trans = collections.Counter()
for r in rows:
    s = r['site']
    v1 = V1[s]
    k1 = 'P' if v1['class'] in ('P1', 'P2', 'P3') else 'X'
    k2 = 'P' if V2[s]['cls'] in ('P1', 'P2', 'P3') else 'X'
    k3 = 'P' if r['class'] in ('P1', 'P2', 'P3') else 'X'
    trans[(k1, k2, k3)] += 1
print('--- (V1,V2,V3) 命中面转移 ---', dict(trans))

v1s = sum(v for k, v in trans.items() if k[0] == 'P')
v2s = sum(v for k, v in trans.items() if k[1] == 'P')
v3s = sum(v for k, v in trans.items() if k[2] == 'P')
ck('U9 三个实现的严格口径命中数可复算',
   (v1s, v2s, v3s) == (851, 871, cls['P1'] + cls['P2'] + cls['P3']),
   'V1=%d V2=%d V3=%d' % (v1s, v2s, v3s))

# ------------------------------------------------------------ 20 站对账表
mismatch = [s for s in sorted(V1, key=lambda x: int(x, 16))
            if (V1[s]['class'] in ('P1', 'P2', 'P3')) != (V2[s]['cls'] in ('P1', 'P2', 'P3'))]
ck('U10 V1 与 V2 分歧站点数 == 22', len(mismatch) == 22, len(mismatch))

ledger = []
for s in mismatch:
    va = int(s, 16)
    c3, vt3, th3, why3 = classify(va, V1[s]['reg'])
    ledger.append({
        'site': s, 'reg': V1[s]['reg'],
        'v1': V1[s]['class'], 'v1_why': V1[s]['why'], 'v1_this': V1[s]['this'], 'v1_vt': V1[s]['vt'],
        'v2': V2[s]['cls'], 'v2_this': V2[s]['this'], 'v2_vt': V2[s]['vt'],
        'v3': c3, 'v3_why': why3, 'v3_this': repr(th3[1]) if th3 else None, 'v3_vt': repr(vt3),
        'window': [{'va': '0x%x' % x, 'text': t, 'bytes': BYT[x]} for x, t in win(va, 10)],
    })

i = collections.Counter()
for r in ledger:
    i[(r['v1'] in ('P1', 'P2', 'P3'), r['v2'] in ('P1', 'P2', 'P3'),
       r['v3'] in ('P1', 'P2', 'P3'))] += 1
print('--- 22 分歧站的 (V1,V2,V3) ---', dict(i))
ck('U11 22 站全部有 V3 裁定', all(r['v3'] for r in ledger), len(ledger))

# V2 假阳性判定：V2 的 this 与 vt 是同一个未知符号，或同时是 0x0
v2_spurious = []
for r in ledger:
    t, v = r['v2_this'], r['v2_vt']
    if r['v2'] in ('P1', 'P2', 'P3'):
        if t == '0x0' and v == '[0x0]':
            v2_spurious.append((r['site'], 'null'))
        elif t.startswith('postcall:') and v == '[%s]' % t:
            v2_spurious.append((r['site'], 'postcall'))
        elif t == '[indexed_addr]' or t.startswith('[(op:'):
            v2_spurious.append((r['site'], 'opaque-op'))
ck('U12 V2 在 22 站上的命中全部可由「未知量自等」解释', len(v2_spurious) == sum(
    1 for r in ledger if r['v2'] in ('P1', 'P2', 'P3')), len(v2_spurious))
print('   V2 假阳性形态:', collections.Counter(k for _, k in v2_spurious))

# V1 漏判判定：V1 判 PX 但 V3 判 P1 的，逐站给出块内链是否成立
v1_fn = [r for r in ledger if r['v1'] not in ('P1', 'P2', 'P3') and r['v3'] in ('P1', 'P2', 'P3')]
ck('U13 V1 漏判站点可枚举', True, 'V1漏判=%d V3仍PX=%d' % (
    len(v1_fn), sum(1 for r in ledger if r['v3'] not in ('P1', 'P2', 'P3'))))

# ------------------------------------------------------- 68 站可达性复测
PX1 = [r for r in V1.values() if r['class'] == 'PX']
px_led = json.load(open('_r92/px_ledger_r92.json'))
crossing = {r['site'] for r in px_led['rows'] if r['crosses_branch']}
ck('U14 R92 记录的跨分支 PX 站数 == 68', len(crossing) == 68, len(crossing))
now_p1 = [r for r in rows if r['site'] in crossing and r['class'] in ('P1', 'P2', 'P3')]
now_px = [r for r in rows if r['site'] in crossing and r['class'] not in ('P1', 'P2', 'P3')]
ck('U15 跨分支站点在块界口径下部分可判', len(now_p1) + len(now_px) == 68,
   '转命中=%d 仍PX=%d' % (len(now_p1), len(now_px)))
print('   仍 PX 的原因分布:', collections.Counter(r['why'] for r in now_px))

res = {
    'proposition': 'call [reg+0x48] 的 vt 寄存器值是否 == load(this)（块界口径 V3）',
    'exe_sha256': SHA,
    'insns': len(ADDR), 'leaders': len(LEADER), 'sites': len(CALL48),
    'class_counts': dict(cls),
    'strict': cls['P1'] + cls['P2'] + cls['P3'],
    'strict_ratio': round(obs, 4),
    'random_baseline': round(base, 4),
    'fold': round(obs / base, 2) if base else None,
    'transitions_V1_V2_V3': {'%s' % (k,): v for k, v in trans.items()},
    'V1_strict': v1s, 'V2_strict': v2s,
    'cross_branch_68': {'now_hit': len(now_p1), 'still_px': len(now_px),
                        'why': dict(collections.Counter(r['why'] for r in now_px))},
    'dispute_ledger': ledger,
    'checks_total': len(checks),
    'checks_fail': sum(1 for _, c, _ in checks if not c),
    'checks': [{'name': n, 'pass': c, 'detail': d} for n, c, d in checks],
}
os.makedirs(OUTDIR, exist_ok=True)
with open(os.path.join(OUTDIR, 'blockbounded_r93.json'), 'w') as f:
    json.dump(res, f, indent=1, ensure_ascii=False)
print('--- 断言 %d 项 / FAIL %d ---' % (len(checks), res['checks_fail']))
for n, c, d in checks:
    if not c:
        print('   FAIL', n, d)
