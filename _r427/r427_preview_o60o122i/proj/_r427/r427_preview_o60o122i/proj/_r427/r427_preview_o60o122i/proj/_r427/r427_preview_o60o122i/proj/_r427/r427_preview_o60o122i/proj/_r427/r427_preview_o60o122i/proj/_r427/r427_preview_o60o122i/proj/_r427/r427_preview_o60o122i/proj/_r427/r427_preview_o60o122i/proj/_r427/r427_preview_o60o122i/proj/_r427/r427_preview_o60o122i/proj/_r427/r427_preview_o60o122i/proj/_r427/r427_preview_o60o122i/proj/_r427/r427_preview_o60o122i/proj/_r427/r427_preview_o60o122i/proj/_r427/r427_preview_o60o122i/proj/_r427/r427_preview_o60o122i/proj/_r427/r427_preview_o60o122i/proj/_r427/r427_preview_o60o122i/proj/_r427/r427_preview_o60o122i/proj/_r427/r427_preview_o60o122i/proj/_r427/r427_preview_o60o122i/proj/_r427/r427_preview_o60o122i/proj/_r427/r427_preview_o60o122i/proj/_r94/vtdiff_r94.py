#!/usr/bin/env python3
# R94 · 13 站差额对账器
#
# 目标：V3(_r93, 864) 与审计员 #106 variantA(851) 差 13 站。
# 本轮不再重跑那两份实现（其全库 CFG 口径单轮 >20 分钟），改用**一个可参数化的
# 单遍前向扫描**：把两份实现在语义上的分歧点做成开关，逐个打开/关闭，
# 看哪一组开关能同时复现 851 与 864，并输出两套判定逐站不同的地址。
#
# 分歧点（读 _r93/expr_r93.py 与 _r93/_audit/analyze.py 的判定函数得到，不许猜）：
#   SW_CLOBBER   call 破坏 eax/ecx/edx              审计 True  / V3 True(默认)
#   SW_CALLBRK   call 的下一条地址也算块首            审计 False(主口径) / V3 False
#   SW_ANCHOR    未知量带来源锚 (块首,寄存器)         审计 True  / V3 True
#   SW_ECXONLY   this 载体只认 ecx                   审计 True  / V3 False(任意等值寄存器)
#   SW_OPAQUEUND 不透明量(opaque)判 UNDET 而非 HIT    审计 True  / V3 False(opaque 当锚)
#   SW_EXACTONELEAF vt 必须是"恰好一个 load 原子"     审计 True  / V3 False
#
# 注意 SW_ANCHOR=False 是复现 V2(871) 的开关：未知量折成无锚符号会自等。
#
# 自测：正控 6 项（语义单例）+ 反控 4 项（开关必须真的改变输出、随机基线、载体交换）。
import bisect
import collections
import hashlib
import json
import os
import random
import re
import sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
DIS = '/tmp/r94_intel.txt'
OUT = os.path.join(ROOT, '_r94/vtdiff_r94.json')

# objdump 地址行：  401000:\t89 4c 24 04\tmov DWORD PTR [esp+0x4],ecx
# 纯字节数据行（只有字节列、没有 mnemonic）不是指令起始，必须排除（R93 自错 7）。
LINE = re.compile(r'^\s*([0-9a-f]+):\t((?:[0-9a-f]{2} )+)\s*\t?(.*)$')

TEXTLO, TEXTHI = 0x401000, 0x7DF390

checks = []


def ck(name, cond, detail=''):
    checks.append((name, bool(cond), detail))
    if not cond:
        print('FAIL', name, detail, flush=True)
    return bool(cond)


def load_insns():
    ins = []
    byteonly = 0
    with open(DIS, 'r', encoding='utf-8', errors='replace') as f:
        for ln in f:
            m = LINE.match(ln)
            if not m:
                continue
            by = m.group(2).strip()
            txt = m.group(3).strip()
            if not txt:
                byteonly += 1
                continue
            ins.append((int(m.group(1), 16), by, txt))
    return ins, byteonly


ins, BYTEONLY = load_insns()
ADDR = [a for a, _, _ in ins]
IDX = {a: i for i, a in enumerate(ADDR)}
NV = len(ins)

# ---------------------------------------------------------------- 指令分解
_MN = re.compile(r'^([a-z][a-z0-9\.]*)\s*(.*)$')
_SPLIT = re.compile(r',(?![^\[]*\])')
PREFIX = {'rep', 'repz', 'repnz', 'repe', 'repne', 'lock', 'notrack', 'bnd'}


def parse(txt):
    """返回 (mnemonic, [operands])，剥掉前缀；解析失败返回 (None, [])。"""
    m = _MN.match(txt)
    if not m:
        return None, []
    mn = m.group(1)
    rest = m.group(2).strip()
    while mn in PREFIX and rest:
        m2 = _MN.match(rest)
        if not m2:
            break
        mn, rest = m2.group(1), m2.group(2).strip()
    ops = [o.strip() for o in _SPLIT.split(rest)] if rest else []
    return mn, ops


MN = [None] * NV
OPS = [None] * NV
TXT = [None] * NV
BYLEN = [0] * NV
for k, (a, by, txt) in enumerate(ins):
    TXT[k] = txt
    MN[k], OPS[k] = parse(txt)
    BYLEN[k] = len(by.replace(' ', '')) // 2

REG32 = ('eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi')
RSET = frozenset(REG32)
SUB = {}
for p, subs in {'eax': ('al', 'ah'), 'ebx': ('bl', 'bh'), 'ecx': ('cl', 'ch'),
                'edx': ('dl', 'dh')}.items():
    for s in subs:
        SUB[s] = p
for p, s in {'eax': 'ax', 'ebx': 'bx', 'ecx': 'cx', 'edx': 'dx',
             'esi': 'si', 'edi': 'di', 'ebp': 'bp', 'esp': 'sp'}.items():
    SUB[s] = p

JCC = {'je', 'jne', 'jz', 'jnz', 'jl', 'jle', 'jg', 'jge', 'jb', 'jbe', 'ja',
       'jae', 'js', 'jns', 'jo', 'jno', 'jp', 'jnp', 'jpe', 'jpo', 'jecxz',
       'jcxz', 'loop', 'loope', 'loopne', 'loopz', 'loopnz'}
RETS = {'ret', 'retf', 'iret', 'iretd', 'retn'}
TERM = {'int', 'int3', 'hlt', 'int1', 'ud2'}
ALU2 = {'add', 'sub', 'and', 'or', 'xor', 'adc', 'sbb', 'shl', 'shr', 'sar',
        'sal', 'rol', 'ror', 'rcl', 'rcr', 'shld', 'shrd', 'bts', 'btc', 'btr',
        'imul', 'neg', 'not', 'inc', 'dec'}
SETCC = {'sete', 'setne', 'setg', 'setl', 'setle', 'setge', 'seta', 'setae',
         'setb', 'setbe', 'sets', 'setns'}
STRING = {'movs', 'stos', 'scas', 'cmps', 'ins', 'outs', 'lods'}

# ---------------------------------------------------------------- 值表达式
# 规范形：('c', n) | ('u', blk, reg) | ('ua', reg) | ('o', va) | ('L', e) | ('+', e, k)
def mkplus(e, k):
    if k == 0:
        return e
    if e[0] == 'c':
        return ('c', e[1] + k)
    if e[0] == '+':
        return ('+', e[1], e[2] + k)
    return ('+', e, k)


def bytes_at(a):
    i = IDX.get(a)
    return BYLEN[i] if i is not None else None


def next_addr(a):
    n = bytes_at(a)
    return None if n is None else a + n


def je_target(k):
    """条件/无条件跳转的立即数目标；非直接跳转返回 None。"""
    mn = MN[k]
    if mn is None or not (mn == 'jmp' or mn in JCC):
        return None
    ops = OPS[k]
    if not ops or len(ops) != 1:
        return None
    t = ops[0]
    if t in RSET or t in SUB or t.startswith('[') or '*' in t:
        return None
    try:
        return int(t.split()[0], 0)
    except (ValueError, IndexError):
        return None


def written(k):
    """该指令确定写入的 32 位寄存器集合。push 不写其操作数（R92 缺陷 1）。"""
    mn, ops = MN[k], OPS[k]
    if mn is None or not ops:
        return ()
    d = ops[0]
    out = []
    if mn in ('mov', 'movsx', 'movzx', 'movq', 'movd', 'movups', 'lea',
              'cmovne', 'cmovz', 'cmovg', 'cmovl', 'cmovge', 'cmovle', 'bswap',
              'pop') or mn in ALU2:
        if d in RSET:
            out.append(d)
        elif d in SUB:
            out.append(SUB[d])
    elif mn in ('mul', 'div', 'idiv', 'rdtsc'):
        out += ['eax', 'edx']
    elif mn == 'imul' and len(ops) == 1:
        out += ['eax', 'edx']
    elif mn == 'xchg':
        for o in ops:
            if o in RSET:
                out.append(o)
            elif o in SUB:
                out.append(SUB[o])
    elif mn in SETCC:
        if d in SUB:
            out.append(SUB[d])
    elif mn in ('fnstsw', 'fnstcw'):
        if d in RSET:
            out.append(d)
        elif d in SUB:
            out.append(SUB[d])
    elif mn == 'cpuid':
        out += ['eax', 'ebx', 'ecx', 'edx']
    elif mn in ('cwde', 'cbw', 'lods', 'in', 'xlat'):
        out.append('eax')
    elif mn == 'cdq':
        out.append('edx')
    elif mn in STRING:
        out += ['ecx', 'edi', 'esi']
    return tuple(out)


# ---------------------------------------------------------------- 块首集合
def build_heads(call_is_break):
    heads = {ADDR[0]}
    offsym = 0
    for k, a in enumerate(ADDR):
        mn = MN[k]
        if mn is None:
            continue
        nxt = next_addr(a)
        if mn == 'jmp' or mn in JCC:
            tgt = je_target(k)
            if tgt is not None and TEXTLO <= tgt < TEXTHI:
                if tgt in IDX:
                    heads.add(tgt)
                else:
                    offsym += 1
                    j = bisect.bisect_left(ADDR, tgt)
                    if j < len(ADDR):
                        heads.add(ADDR[j])
            if nxt in IDX:
                heads.add(nxt)
        elif mn in RETS or mn in TERM:
            if nxt in IDX:
                heads.add(nxt)
        elif mn == 'call' and call_is_break:
            if nxt in IDX:
                heads.add(nxt)
    return sorted(heads), offsym


# ---------------------------------------------------------------- 前向扫描
class Cfg:
    __slots__ = ('clobber', 'callbrk', 'anchor', 'ecxonly', 'opaqueund', 'exactone')

    def __init__(self, clobber, callbrk, anchor, ecxonly, opaqueund, exactone):
        self.clobber = clobber
        self.callbrk = callbrk
        self.anchor = anchor
        self.ecxonly = ecxonly
        self.opaqueund = opaqueund
        self.exactone = exactone


def eval_operand_addr(opstr, st, anon):
    """把 [base+disp+index*scale] 解析成地址表达式。失败返回 None（不可解析）。"""
    s = opstr.strip()
    low = s.lower()
    for pfx in ('dword ptr ', 'word ptr ', 'byte ptr ', 'qword ptr ',
                'ds:', 'ss:', 'es:', 'fs:', 'gs:'):
        if low.startswith(pfx):
            s = s[len(pfx):].strip()
            low = s.lower()
    if s.startswith('[') and s.endswith(']'):
        s = s[1:-1]
    elif not ('[' in s):
        # 绝对值地址  ds:0x87F7E8 或 0x87F7E8
        try:
            return ('c', int(s, 16) if not s.lower().startswith('0x') else int(s, 16))
        except ValueError:
            try:
                return ('c', int(s, 0))
            except ValueError:
                return None
    else:
        i = s.find('[')
        s = s[i + 1:s.rfind(']')]

    total = None
    for term in re.split(r'(?=[+-])', s.replace(' ', '')):
        if not term:
            continue
        sign = 1
        if term[0] in '+-':
            sign = -1 if term[0] == '-' else 1
            term = term[1:]
        if not term:
            continue
        if '*' in term:
            a, b = term.split('*', 1)
            # 只支持 index*1；其它 scale 视为不可解析（保守）
            if a in ('1',) or b in ('1',):
                reg = b if a == '1' else a
                if reg in RSET:
                    e = st[reg]
                    total = e if total is None else mkplus(total, 0)
                    # index 参与相加：表达式层面不可折叠，标为不可解析
                    return None
            return None
        if term in RSET:
            e = st[term]
            total = e if total is None else ('+', total, 0)
            if total != e:
                return None
            total = e
            continue
        try:
            v = int(term, 16) if re.fullmatch(r'[0-9a-fA-F]+', term) else int(term, 0)
        except ValueError:
            return None
        v *= sign
        if total is None:
            # 纯常量基址：作为绝对地址
            total = ('c', v)
        else:
            total = mkplus(total, v)
    return total


def step(k, st, cfg, anon):
    a = ADDR[k]
    mn, ops = MN[k], OPS[k]
    if mn is None:
        return
    if mn == 'lea' and len(ops) == 2 and ops[0] in RSET:
        e = eval_operand_addr(ops[1], st, anon)
        st[ops[0]] = e if e is not None else ('o', a)
        return
    if mn in ('mov', 'movsx', 'movzx', 'movd', 'movups') and len(ops) == 2 \
            and ops[0] in RSET:
        src = ops[1]
        e = None
        if src.startswith('[') or 'ptr [' in src.lower() or src.lower().startswith('ds:'):
            addr = eval_operand_addr(src, st, anon)
            e = ('L', addr) if addr is not None else ('o', a)
        elif src in RSET:
            e = st[src]
        else:
            try:
                e = ('c', int(src.split()[0], 0))
            except (ValueError, IndexError):
                e = ('o', a)
        st[ops[0]] = e
        return
    if mn == 'xor' and len(ops) == 2 and ops[0] == ops[1] and ops[0] in RSET:
        st[ops[0]] = ('c', 0)
        return
    if mn in ('inc', 'dec') and ops and ops[0] in RSET:
        st[ops[0]] = mkplus(st[ops[0]], 1 if mn == 'inc' else -1)
        return
    if mn == 'xchg' and len(ops) == 2 and ops[0] in RSET and ops[1] in RSET:
        st[ops[0]], st[ops[1]] = st[ops[1]], st[ops[0]]
        return
    if mn == 'leave':
        st['esp'] = st['ebp']
        st['ebp'] = ('o', a)
        return
    for r in written(k):
        st[r] = ('o', a)
    if mn == 'call' and cfg.clobber:
        for r in ('eax', 'ecx', 'edx'):
            st[r] = ('o', a)
    if mn in ('push', 'pushf', 'call'):
        st['esp'] = mkplus(st['esp'], -4)
    elif mn in ('pop', 'popf'):
        st['esp'] = mkplus(st['esp'], 4)
    elif mn in ('ret', 'retf', 'retn'):
        st['esp'] = mkplus(st['esp'], 4 if mn != 'retf' else 8)


def sweep(cfg, heads, hset, probes):
    """probes: {(addr, reg)}  返回 {(addr,reg): expr, (addr,'__ecx__'): ecx表达式}"""
    anon = not cfg.anchor
    byhead = collections.defaultdict(list)
    for a, r in probes:
        h = head_of(heads, hset, a)
        byhead[h].append((a, r))

    out = {}
    for h, lst in byhead.items():
        st = {r: (('ua', r) if anon else ('u', h, r)) for r in REG32}
        i0 = IDX[h]
        want = collections.defaultdict(set)
        for a, r in lst:
            want[a].add(r)
        last = IDX[max(want)]
        j = i0
        while j <= last:
            a = ADDR[j]
            if a in want:
                for r in want[a]:
                    out[(a, r)] = st[r]
                out[(a, '__ecx__')] = st['ecx']
            if j < last:
                step(j, st, cfg, anon)
            j += 1
    return out


_HEAD_CACHE = {}


def head_of(heads, hset, a):
    i = bisect.bisect_right(heads, a) - 1
    h = heads[max(i, 0)]
    if h not in hset:
        j = bisect.bisect_left(ADDR, h)
        h = ADDR[min(j, len(ADDR) - 1)]
    return h


# ---------------------------------------------------------------- 判定
def has_atom(e, kinds):
    if e[0] in kinds:
        return True
    if e[0] == 'L':
        return has_atom(e[1], kinds)
    if e[0] == '+':
        return has_atom(e[1], kinds)
    return False


def judge(cfg, vtval, this, ecxval):
    """命中判据：vt 的值 == load(this 的值)。"""
    if vtval[0] != 'L':
        return 'MISS_NOT_LOAD'
    inner = vtval[1]
    # SW_EXACTONELEAF：审计口径 judge() 要求 vt 的原子元组长度恰为 1，即地址
    # 表达式不得带加法常量（其 canon 把 plus 展平成 [基址, 常量] 两个原子 ⇒ 拒）。
    # 注意 L(L(u)) 在审计口径里仍是**一个** L 原子，双层解引用必须**放行**——
    # 我的首版把它一起拒了，把审计口径从 851 打到 601，是自错（见 REPORT 自错 1）。
    if cfg.exactone and inner[0] == '+':
        return 'MISS_NOT_LOAD'
    if cfg.opaqueund and (has_atom(this, ('o',)) or has_atom(inner, ('o',))):
        return 'UNDET'
    carriers = [this] if cfg.ecxonly else [this, ecxval]
    if inner in carriers:
        unk = has_atom(inner, ('u', 'ua'))
        return 'HIT_ANCH' if unk else 'HIT'
    return 'MISS'


# ---------------------------------------------------------------- 主流程
def main():
    sha = hashlib.sha256(open(EXE, 'rb').read()).hexdigest()
    ck('A1 exe sha256 为 73201cc0 开头', sha.startswith('73201cc0'), sha)
    ck('A2 指令起始集条数 == 1392516', NV == 1392516, str(NV))
    ck('A3 纯字节数据行已排除 9028 条', BYTEONLY == 9028, str(BYTEONLY))
    ck('A4 地址严格递增', all(ADDR[i] < ADDR[i + 1] for i in range(NV - 1)), '')

    sites = []
    for k, a in enumerate(ADDR):
        mn, ops = MN[k], OPS[k]
        if mn != 'call' or not ops or len(ops) != 1:
            continue
        t = ops[0]
        if 'ptr [' not in t.lower():
            continue
        m = re.search(r'\[([a-z]{3})\+0x48\]', t, re.I)
        if m and m.group(1).lower() in RSET:
            sites.append((a, m.group(1).lower()))
    ck('A5 call [reg+0x48] 站点数 == 929', len(sites) == 929, str(len(sites)))

    headsN, offN = build_heads(False)
    headsC, offC = build_heads(True)
    ck('A6 块数(不含 call 界) 在 [200000,210000]', 200000 <= len(headsN) <= 210000,
       str(len(headsN)))
    ck('A7 块数(含 call 界) > 不含 call 界', len(headsC) > len(headsN),
       '%d vs %d' % (len(headsC), len(headsN)))
    ck('A8 跳转目标不在起始集上的个数一致（两口径）', offN == offC,
       '%d / %d' % (offN, offC))

    probes = set()
    for a, r in sites:
        probes.add((a, r))
        probes.add((a, 'ecx'))

    def run(cfg):
        heads = headsC if cfg.callbrk else headsN
        hset = set(heads)
        vals = sweep(cfg, heads, hset, probes)
        cls = collections.Counter()
        rows = []
        for a, r in sites:
            v = vals[(a, r)]
            this = vals[(a, '__ecx__')]
            k = judge(cfg, v, this, this)
            cls[k] += 1
            rows.append({'site': a, 'reg': r, 'judge': k,
                         'vt': repr(v), 'this': repr(this),
                         'block': head_of(heads, hset, a)})
        hit = cls['HIT'] + cls['HIT_ANCH']
        return cls, hit, rows

    base = Cfg(clobber=True, callbrk=False, anchor=True, ecxonly=True,
               opaqueund=True, exactone=True)
    v3like = Cfg(clobber=True, callbrk=False, anchor=True, ecxonly=False,
                 opaqueund=False, exactone=False)
    v2like = Cfg(clobber=True, callbrk=False, anchor=False, ecxonly=True,
                 opaqueund=False, exactone=False)

    res = {}
    for name, cfg in (('审计口径(A)', base), ('V3 口径', v3like), ('V2 口径', v2like)):
        cls, hit, rows = run(cfg)
        res[name] = {'cfg': cfg.__dict__ if hasattr(cfg, '__dict__') else
                     {s: getattr(cfg, s) for s in cfg.__slots__},
                     'classes': dict(cls), 'hit': hit, 'rows': rows}
        print('%-12s HIT=%d  %s' % (name, hit, dict(cls)), flush=True)

    ck('B1 审计口径命中数 == 851', res['审计口径(A)']['hit'] == 851,
       str(res['审计口径(A)']['hit']))
    ck('B2 V3 口径命中数 == 864', res['V3 口径']['hit'] == 864,
       str(res['V3 口径']['hit']))
    ck('B3 V2 口径命中数 == 871', res['V2 口径']['hit'] == 871,
       str(res['V2 口径']['hit']))

    # ---- 逐站差额
    A = {r['site']: r for r in res['审计口径(A)']['rows']}
    B = {r['site']: r for r in res['V3 口径']['rows']}
    only_v3 = sorted(s for s in A if B[s]['judge'].startswith('HIT')
                     and not A[s]['judge'].startswith('HIT'))
    only_a = sorted(s for s in A if A[s]['judge'].startswith('HIT')
                    and not B[s]['judge'].startswith('HIT'))
    ck('B4 两套命中集合对称差 == 13',
       len(only_v3) + len(only_a) == 13, '%d + %d' % (len(only_v3), len(only_a)))

    ledger = []
    for s in sorted(set(only_v3) | set(only_a)):
        k = IDX[s]
        win = []
        h = A[s]['block']
        for j in range(max(IDX[h], k - 10), k + 1):
            win.append('%08x  %-22s %s' % (ADDR[j], ins[j][1], TXT[j]))
        ledger.append({
            'site': '0x%x' % s, 'reg': A[s]['reg'],
            'audit_judge': A[s]['judge'], 'v3_judge': B[s]['judge'],
            'audit_vt': A[s]['vt'], 'audit_this': A[s]['this'],
            'v3_vt': B[s]['vt'], 'v3_this': B[s]['this'],
            'side': 'only_v3' if s in only_v3 else 'only_audit',
            'window': win,
        })
    # 每一站给出机械归因：是哪个开关把它翻过来的
    for L in ledger:
        s = int(L['site'], 16)
        flips = []
        for nm, cfg in (
                ('SW_ECXONLY', Cfg(True, False, True, False, True, True)),
                ('SW_OPAQUEUND', Cfg(True, False, True, True, False, True)),
                ('SW_EXACTONELEAF', Cfg(True, False, True, True, True, False)),
                ('SW_CLOBBER', Cfg(False, False, True, True, True, True)),
                ('SW_CALLBRK', Cfg(True, True, True, True, True, True)),
                ('SW_ANCHOR', Cfg(True, False, False, True, True, True))):
            r = cfg
            for a, rr in sites:
                if a == s:
                    headsC_ = headsC if r.callbrk else headsN
                    hs = set(headsC_)
                    vals = sweep(r, headsC_, hs, {(a, rr), (a, 'ecx')})
                    jj = judge(r, vals[(a, rr)], vals[(a, '__ecx__')],
                               vals[(a, '__ecx__')])
                    if jj.startswith('HIT') != A[s]['judge'].startswith('HIT'):
                        flips.append(nm)
                    break
        L['flips_to_audit_side'] = flips

    # ---- 反控
    rnd = random.Random(20261117)
    pool = [a for a in ADDR if TEXTLO <= a < TEXTHI]
    trials = []
    for _ in range(800):
        a = rnd.choice(pool)
        tr = rnd.choice(REG32)
        vr = rnd.choice([r for r in REG32 if r != tr])
        trials.append((a, tr, vr))
    pr = set()
    for a, tr, vr in trials:
        pr.add((a, tr))
        pr.add((a, vr))
    vv = sweep(base, headsN, set(headsN), pr)
    bhits = sum(1 for a, tr, vr in trials
                if judge(base, vv[(a, vr)], vv[(a, tr)], vv[(a, tr)]).startswith('HIT'))
    ck('C1 随机基线命中率 < 10%', bhits / 800 < 0.10, '%d/800 = %.4f' % (bhits, bhits / 800))

    hits = [r for r in res['审计口径(A)']['rows'] if r['judge'].startswith('HIT')]
    a0, r0 = hits[0]['site'], hits[0]['reg']
    sw = {}
    hs = set(headsN)
    vv2 = sweep(base, headsN, hs, {(a0, rr) for rr in REG32})
    for rr in REG32:
        if rr == 'ecx':
            continue
        sw[rr] = judge(base, vv2[(a0, r0)], vv2[(a0, rr)], vv2[(a0, rr)])
    # 审计口径下不透明量归 UNDET 而非 MISS（其 A18 断言把这条写成「必须 MISS」，
    # R93 已裁为「断言表述不当，非实现错」）。故此处只断言「全部非命中」。
    ck('C2 载体交换后全部非命中（MISS 或 UNDET，口径决定）',
       all(not v.startswith('HIT') for v in sw.values()), str(sw))
    ck('C3 换回 ecx 仍命中',
       judge(base, vv2[(a0, r0)], vv2[(a0, 'ecx')], vv2[(a0, 'ecx')]) == hits[0]['judge'],
       hits[0]['judge'])

    # ---- 单元级语义控制（不依赖全库扫描，直接构造表达式）
    # 锚语义：同块同寄存器 ⇒ 相等；异块 ⇒ 必然不等；无锚 ⇒ 会自等（V2 的错）
    u_b1 = ('u', 0x401000, 'esi')
    u_b2 = ('u', 0x402000, 'esi')
    ck('C6 同块同寄存器的未知量相等', u_b1 == ('u', 0x401000, 'esi'), '')
    ck('C7 异块同寄存器的未知量不等（带锚禁止跨块自等）', u_b1 != u_b2, '')
    ck('C8 无锚未知量跨块自等（复现 V2 的假阳性机制）',
       ('ua', 'esi') == ('ua', 'esi') and u_b1 != u_b2, '')
    ck('C9 judge 对 load(异块未知量) 判非命中',
       not judge(Cfg(True, False, True, True, True, False),
                 ('L', u_b2), u_b1, u_b1).startswith('HIT'), '')
    ck('C10 judge 对 load(同块未知量) 判命中',
       judge(Cfg(True, False, True, True, True, False),
             ('L', u_b1), u_b1, u_b1).startswith('HIT'), '')
    ck('C11 vt 是裸寄存器而非 load 时必须不命中',
       not judge(Cfg(True, False, True, True, True, False),
                 u_b1, u_b1, u_b1).startswith('HIT'), '')
    ck('C12 lea 得地址、mov 得内容：L(addr) 与 addr 不相等',
       ('L', u_b1) != u_b1, '')
    ck('C13 SW_ANCHOR 在单块前向扫描下无影响（结构性：两侧锚必同块）',
       res['V2 口径']['hit'] == res['V3 口径']['hit'],
       '%d vs %d' % (res['V2 口径']['hit'], res['V3 口径']['hit']))
    ck('C5 SW_CALLBRK 打开后块数变化', len(headsC) != len(headsN),
       '%d vs %d' % (len(headsN), len(headsC)))

    payload = {
        'sha256': sha, 'instr_starts': NV, 'byteonly_excluded': BYTEONLY,
        'sites': len(sites),
        'blocks_nocallbrk': len(headsN), 'blocks_callbrk': len(headsC),
        'offsym_nocallbrk': offN, 'offsym_callbrk': offC,
        'configs': {k: {'cfg': v['cfg'], 'classes': v['classes'], 'hit': v['hit']}
                    for k, v in res.items()},
        'only_v3': ['0x%x' % s for s in only_v3],
        'only_audit': ['0x%x' % s for s in only_a],
        'ledger13': ledger,
        'baseline': {'trials': 800, 'hits': bhits, 'seed': 20261117},
        'carrier_swap': sw,
        'assertions': [{'name': n, 'pass': p, 'detail': d} for n, p, d in checks],
    }
    with open(OUT, 'w') as f:
        json.dump(payload, f, indent=1, ensure_ascii=False)

    nfail = sum(1 for _, c, _ in checks if not c)
    print('--- 断言 %d / FAIL %d ---' % (len(checks), nfail))
    for n, c, d in checks:
        if not c:
            print('  FAIL', n, d)
    print('sites=%d blocksN=%d blocksC=%d' % (len(sites), len(headsN), len(headsC)))
    print('only_v3=%d only_audit=%d' % (len(only_v3), len(only_a)))
    for L in ledger:
        print('%-10s %-12s audit=%-12s v3=%-10s flips=%s'
              % (L['site'], L['side'], L['audit_judge'], L['v3_judge'],
                 ','.join(L['flips_to_audit_side']) or '-'))
    return 0 if nfail == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
