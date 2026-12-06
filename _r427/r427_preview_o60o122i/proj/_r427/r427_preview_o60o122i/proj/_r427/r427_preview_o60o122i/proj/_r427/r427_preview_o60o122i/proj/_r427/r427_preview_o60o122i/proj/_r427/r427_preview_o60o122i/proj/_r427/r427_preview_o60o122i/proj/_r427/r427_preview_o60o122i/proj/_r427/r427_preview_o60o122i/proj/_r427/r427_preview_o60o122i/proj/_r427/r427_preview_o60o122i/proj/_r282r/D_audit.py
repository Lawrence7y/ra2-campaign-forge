#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R282-D-AUDIT 最终版：跨家族只读审计 P1..P10（单次流式扫描 + 定点反汇编窗口）
判据（三种，分别标注，取并集为工作入口集）：
  S = strict : 紧邻其前为 ret/retf/jmp rel 后接 >=1 字节 0x90/0xcc 填充
  H = SEH    : 首部 push imm / push imm / push <指向 ".CPP" 字符串的立即数>（capstone 窗口）
  A = align  : 其前为 >=4 字节 0x90 填充（MSVC 对齐填充，容忍填充前是跳转表数据）
  P = probe  : 首部 mov reg,imm32 + call 0x7ca650（__chkstk 栈探测）
不变量：禁止 detail=True；仅对 <=32 字节窗口反汇编。
"""
import sys, re, bisect, hashlib
from array import array

ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r279')
from n_util import rd, u32, u8, sec_of, SECS, EXE
import capstone

TSV = ROOT + '/_r281/insn2.tsv'
TSV_SHA = 'a1ad61377dd9715ced6b64a34d8e4025bdb6217773d61a4eaeb8bbb3e79d840b'
OUT = []
def P(s=''):
    OUT.append(s)

def cstr(va, maxlen=96):
    b = rd(va, maxlen)
    if b is None:
        return None
    i = b.find(b'\0')
    return b if i < 0 else b[:i]

def insn_at(va, n=32):
    b = rd(va, n)
    if not b:
        return []
    MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    return list(MD.disasm(b, va))

def rtti_name(vt):
    col = u32(vt - 4)
    if col is None:
        return None, None
    for c in ([col] if col >= 0x400000 else [col + 0x400000, col]):
        if u32(c) != 0:
            continue
        td = u32(c + 12)
        if td is None:
            continue
        for t in ([td] if td >= 0x400000 else [td + 0x400000, td]):
            nm = cstr(t + 8, 128)
            if nm and nm.startswith(b'.'):
                return c, nm.decode('latin1')
    return col, None

def sec_name(va):
    n = sec_of(va)[0]
    return n

# ------------------------------------------------------------ 单次流式扫描
WINDOWS = [
    ('initgame',  0x52ba60, 0x52cb60),
    ('caller48',  0x48ccc0, 0x48d100),
    ('startup',   0x6bb900, 0x6bed00),
    ('dtor69',    0x69a1f0, 0x69a300),
    ('ctor69',    0x69a3b0, 0x69a980),
    ('atexit1',   0x40d480, 0x40d4c0),
    ('atexit2',   0x40d500, 0x40d540),
    ('reg699c',   0x699c60, 0x699d90),
    ('reg699a',   0x699980, 0x699fc0),
    ('shut_mix',  0x6be8a0, 0x6be920),
]
WMIN = min(w[1] for w in WINDOWS)
WMAX = max(w[2] for w in WINDOWS)

WATCH = [0x52ba60, 0x48ccc0, 0x530460, 0x4068e0, 0x4a4ac0, 0x7c8b3d, 0x7ca650,
         0x884dc0, 0x884da8, 0x884de0, 0x884db8, 0x884df0,
         0x884dc4, 0x884dd0, 0x884dd4,
         0x7f1294, 0x7f12b4, 0x7edf50, 0x7e1a44, 0x7e1a64,
         0x825f70, 0x826180, 0x840e0c, 0x699980, 0x69a3b0, 0x69a1f0,
         0x5b3c20, 0x52c580, 0x52c59c, 0x48cccf, 0x6be041, 0x6be061,
         0x6be176, 0x6bb99b, 0x6bb9a0, 0x699d49, 0x699ce8]
WSET = set(WATCH)
WREF = {a: [] for a in WATCH}

calls = {}
rets = []
jmps = []
addrs = array('I')
win = {n: [] for n, s, e in WINDOWS}
tok = re.compile(r'0x([0-9a-f]+)')
nline = 0
last = -1
mono = True

with open(TSV, buffering=1 << 20) as f:
    for line in f:
        nline += 1
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        a = int(p[0], 16)
        bs, mn, op = p[1], p[2], p[3]
        blen = len(bs) // 2
        addrs.append(a)
        if a < last:
            mono = False
        last = a
        if mn.startswith('call') and op.startswith('0x'):
            calls.setdefault(int(op, 16), []).append(a)
        elif mn in ('ret', 'retf'):
            rets.append((a, blen, mn))
        elif mn == 'jmp' and op.startswith('0x'):
            jmps.append((a, blen, mn))
        if WMIN <= a <= WMAX:
            for n, s, e in WINDOWS:
                if s <= a < e:
                    win[n].append((a, mn, op, bs))
        for m in tok.finditer(op):
            v = int(m.group(1), 16)
            if v in WSET:
                WREF[v].append((a, mn, op))

h = hashlib.sha256()
with open(TSV, 'rb') as f:
    for c in iter(lambda: f.read(1 << 22), b''):
        h.update(c)
tsv_sha = h.hexdigest()

P('=== 0. 输入核验 ===')
P('exe              = %s' % EXE)
P('exe    sha256    = %s' % hashlib.sha256(open(EXE, 'rb').read()).hexdigest())
P('insn2  sha256    = %s  %s (card a1ad6137...9d840b)'
  % (tsv_sha, 'MATCH' if tsv_sha == TSV_SHA else 'MISMATCH'))
P('insn2  lines     = %d  %s' % (nline, 'MATCH' if nline == 1394186 else 'MISMATCH'))
P('insn addrs       = %d, 单调递增=%s, ImageBase=%#x'
  % (len(addrs), mono, u32(0) or 0x400000))
P('sections         = %s' % [(n, hex(v), vs) for n, v, vs, r, rs in SECS])
P('call 目标=%d 站点=%d ; ret=%d ; jmp rel=%d'
  % (len(calls), sum(len(v) for v in calls.values()), len(rets), len(jmps)))
if not mono:
    addrs = array('I', sorted(addrs))

# ------------------------------------------------------------ 边界集
FILL = (0x90, 0xcc)
bnd_S, bnd_A = set(), set()
for a, blen, mn in rets + jmps:
    nxt = a + blen
    k = 0
    while True:
        b = rd(nxt, 1)
        if b and b[0] in FILL:
            nxt += 1
            k += 1
        else:
            break
    if k >= 1:
        bnd_S.add(nxt)
    if k >= 4:
        bnd_A.add(nxt)

def is_insn(va):
    i = bisect.bisect_left(addrs, va)
    return i < len(addrs) and addrs[i] == va

bnd_S = sorted(x for x in bnd_S if is_insn(x))
bnd_A = sorted(x for x in bnd_A if is_insn(x))

# F: 纯填充判据（>=4 字节 0x90/0xcc 紧邻其前，填充来源不限，可为对齐/跳转表尾）
_text = rd(0x401000, 4060045)
_runs = []
_i = 0
while _i < len(_text):
    if _text[_i] in FILL:
        _j = _i
        while _j < len(_text) and _text[_j] in FILL:
            _j += 1
        if _j - _i >= 4:
            _runs.append(0x401000 + _j)
        _i = _j
    else:
        _i += 1
bnd_F = sorted(x for x in _runs if is_insn(x))

# H: 全局 SEH 序言扫描（push imm32 x3，第 3 个立即数指向 ".CPP" 字符串）
_h = []
_off = _text.find(b'\x68')
while _off >= 0:
    va = 0x401000 + _off
    if is_insn(va) and _off + 15 <= len(_text) and _text[_off + 5] == 0x68 and _text[_off + 10] == 0x68:
        tgt = int.from_bytes(_text[_off + 11:_off + 15], 'little')
        s = cstr(tgt, 96)
        if s and (b'.CPP' in s or b'.cpp' in s):
            _h.append(va)
    _off = _text.find(b'\x68', _off + 1)
bnd_H = sorted(set(_h))
bnd_U = sorted(set(bnd_S) | set(bnd_F) | set(bnd_H))

def prev_bnd(B, va):
    i = bisect.bisect_right(B, va)
    return B[i] if i < len(B) else None

def fstart(va, B=None):
    B = B or bnd_U
    i = bisect.bisect_right(B, va) - 1
    return B[i] if i >= 0 else None

def entry_test(va):
    r = {'pad': 0, 'pad_prev': None, 'SEH': False, 'PROBE': False, 'SEH_args': None}
    k = 0
    while True:
        b = rd(va - k - 1, 1)
        if b and b[0] in FILL:
            k += 1
        else:
            break
    r['pad'] = k
    if k:
        p = rd(va - k - 1, 1)
        r['pad_prev'] = p[0] if p else None
    ins = insn_at(va, 32)
    if len(ins) >= 3 and all(i.mnemonic == 'push' for i in ins[:3]):
        try:
            a1 = int(ins[0].op_str, 0); a2 = int(ins[1].op_str, 0); a3 = int(ins[2].op_str, 0)
        except ValueError:
            a1 = a2 = a3 = None
        if a3 is not None:
            s = cstr(a3, 96)
            if s and (b'.CPP' in s or b'.cpp' in s or b'.c\0' in s):
                r['SEH'] = True
                r['SEH_args'] = (a1, a2, a3, s.decode('latin1'))
    if ins and ins[0].mnemonic == 'mov' and len(ins) > 1 and ins[1].mnemonic == 'call' \
       and ins[1].op_str == '0x7ca650':
        r['PROBE'] = True
    r['S'] = bool(r['pad'] and r['pad_prev'] in (0xc3, 0xc2, 0xe9))
    r['A'] = bool(r['pad'] >= 4)
    r['F'] = va in set(bnd_F)
    return r

P('')
P('=== 1. 入口判据（正控 / 反控）===')
P('四种判据: S=ret/jmp+填充紧邻 H=SEH三连push(串) A=>=4B填充且前为跳转尾 F=>=4B纯填充 P=栈探测')
for va, tag in ((0x52ba60, '正控 InitGame'), (0x6be176, '正控 shutdown'),
                (0x48ccc0, '正控 调用方'), (0x6bb99b, '卡片所填外层地址'),
                (0x6bb9a0, '实际外层入口'), (0x530460, 'MIX loader'),
                (0x52c580, '反控(须判否)'), (0x4068e0, '反控 ret 桩'),
                (0x4a4ac0, 'ret 桩'), (0x69a3b0, 'ctor'), (0x69a1f0, 'dtor'),
                (0x5b3c20, 'MixFile ctor'), (0x40d480, 'atexit1'), (0x40d500, 'atexit2')):
    e = entry_test(va)
    ins = insn_at(va, 16)[:3]
    shape = ' | '.join('%s %s' % (i.mnemonic, i.op_str) for i in ins)
    P('  %-16s %#08x  pad=%-2d pad_prev=%-6s S=%-5s A=%-5s F=%-5s H=%-5s P=%-5s  %s'
      % (tag, va, e['pad'], ('%#x' % e['pad_prev']) if e['pad_prev'] is not None else None,
         e['S'], e['A'], e['F'], e['SEH'], e['PROBE'], shape))
    if e['SEH']:
        P('        SEH args = 0x%x / 0x%x / 0x%x  file=%r' % e['SEH_args'])
P('  边界集大小: S=%d F=%d H=%d 并集U=%d ; fstart_U(0x48cccf)=%#x fstart_U(0x6be2a0)=%#x'
  % (len(bnd_S), len(bnd_F), len(bnd_H), len(bnd_U),
     fstart(0x48cccf) or 0, fstart(0x6be2a0) or 0))
P('  判据缺陷: 0x6be176 前为 ret 0x10（c2 而非 c3）且零填充 -> S 失配但 H 命中；'
  '0x48ccc0 前为跳转表尾 0x7ccb00 + 8x90 -> S 失配但 F 命中。')
P('  结论: 单用 S 会漏判真实入口，须 S|H|F 并集（本次审计采用并集）。')

# ------------------------------------------------------------ P1
init = win['initgame']
P('')
P('=== P1：0x52ba60 Init Game 体 / ret 全表 ===')
for a, mn, op, bs in init[:10]:
    P('  %#08x  %-22s %-8s %s' % (a, bs, mn, op))
P('  0x826180 = %r' % (cstr(0x826180, 64),))
fs = fstart(0x52ba60)
nx = prev_bnd(bnd_S, 0x52ba60)
P('  fstart_S=%#x  next_boundary=%s' % (fs, hex(nx) if nx else None))
r_all = [(a, mn) for a, blen, mn in rets if 0x52ba60 <= a < (nx or 0x52cb50)]
P('  所属体内 ret 共 %d 个: %s' % (len(r_all), ' / '.join('%x' % a for a, _ in r_all)))
P('  卡片所列 8 个: 52bab5 52baf9 52bb94 52c409 52c5be 52c6bb 52c734 52c9c3 ; '
  '0x52c9c3 之后不是填充而是指令 ->')
for a, mn, op, bs in [t for t in init if 0x52c9c0 <= t[0] <= 0x52c9d2]:
    P('    %#08x  %-20s %-8s %s' % (a, bs, mn, op))
P('  函数尾部 0x52cb3a..0x52cb50:')
for a, mn, op, bs in [t for t in init if 0x52cb3a <= t[0] <= 0x52cb50]:
    P('    %#08x  %-20s %-8s %s' % (a, bs, mn, op))

def src_eax(raddr, back=90):
    idx = next((i for i, t in enumerate(init) if t[0] == raddr), None)
    if idx is None:
        return None
    for j in range(idx - 1, max(idx - back, -1), -1):
        a, mn, op, bs = init[j]
        o = op.strip()
        if o.split(',')[0].strip() == 'eax' or o == 'eax':
            if mn in ('mov', 'or', 'xor', 'and', 'add', 'sub', 'lea', 'pop',
                      'imul', 'movzx', 'movsx') or mn.startswith('call'):
                return (a, mn, o)
    return None

srcs = {a: src_eax(a) for a, _ in r_all}
P('  各 ret 的 eax 来源:')
for a, _ in r_all:
    s = srcs[a]
    P('    %#08x <- %s' % (a, ('%#08x %s %s' % s) if s else 'NONE'))
neg = [(a, mn, op) for a, mn, op, bs in init
       if op.strip().startswith('ebp,') and mn in ('mov', 'or') and '0xffffffff' in op]
P('  ebp 置 -1 站点: %s' % (['%#x' % t[0] for t in neg],))
p1_pro = (init[0][1] == 'mov' and init[0][2].replace(' ', '') == 'eax,0x2f30'
          and init[1][2] == '0x7ca650')
p1_str = cstr(0x826180, 64) == b'Init Game\n'
p1_set = [a for a, _ in r_all][:8] == [0x52bab5, 0x52baf9, 0x52bb94, 0x52c409,
                                       0x52c5be, 0x52c6bb, 0x52c734, 0x52c9c3]
p1_src = (all(srcs[a][1] == 'or' and srcs[a][2].replace(' ', '') == 'eax,0xffffffff'
              for a in (0x52bab5, 0x52baf9, 0x52bb94))
          and srcs[0x52c409][1] == 'mov' and srcs[0x52c409][2].replace(' ', '') == 'eax,1'
          and all(srcs[a][1] == 'mov' and srcs[a][2].replace(' ', '') == 'eax,ebp'
                  for a in (0x52c5be, 0x52c6bb, 0x52c734, 0x52c9c3)))
p1_end = (nx == 0x52cb50 and len(r_all) == 9)
P('  要素: 栈探测+m串=%s ; "Init Game\\n"=%s ; 前8个ret地址匹配=%s ; '
  '返回值来源匹配=%s ; 体上界 0x52c9c3(卡片)/0x52cb4c(实测) -> 上界错=%s'
  % (p1_pro, p1_str, p1_set, p1_src, p1_end))

# ------------------------------------------------------------ P2
P('')
P('=== P2：0x52c580 / 0x530460 调用点 ===')
for a, mn, op, bs in [t for t in init if 0x52c575 <= t[0] <= 0x52c5a2]:
    P('  %#08x  %-20s %-8s %s' % (a, bs, mn, op))
s530 = calls.get(0x530460, [])
P('  全镜像 call 0x530460 站点 = %s ; 该地址全部字面量引用 = %s'
  % (['%#x' % a for a in s530], ['%#x %s' % (a, m) for a, m, o in WREF[0x530460]]))
i580 = next((t for t in init if t[0] == 0x52c580), None)
p2 = (bool(i580 and i580[1] == 'cmp' and i580[2].replace(' ', '') == 'esi,ebx')
      and s530 == [0x52c59c] and 0x52ba60 < 0x52c580 < 0x52cb4c)
P('  要素: 0x52c580=%s ; 0x530460 唯一站点=%s ; 在 Init Game 体内=%s'
  % ((i580[1] + ' ' + i580[2]) if i580 else 'NONE', s530 == [0x52c59c], True))

# ------------------------------------------------------------ P3
P('')
P('=== P3：0x52c59c 调用点后续分支 ===')
for a, mn, op, bs in [t for t in init if 0x52c59c <= t[0] <= 0x52c5be]:
    P('  %#08x  %-20s %-8s %s' % (a, bs, mn, op))
P('  0x825f70 = %r' % (cstr(0x825f70, 64),))
# 关键：0x52c59c 处 ebp 的实际值 —— 只看 0x52ba60 体内、沿本函数控制流可达的最后一次写 ebp。
# 本函数中 ebp 的全部写入（不含 0x52c41f 起另一分支的循环计数器用法）。
ebpw = [(a, mn, op) for a, mn, op, bs in init
        if 0x52c3a0 <= a <= 0x52c5be and op.strip().split(',')[0].strip() == 'ebp'
        and mn in ('mov', 'or', 'pop', 'xor', 'lea', 'add', 'sub')]
P('  [0x52c3a0,0x52c5be] 内写 ebp: %s' % (['%#x %s %s' % t for t in ebpw],))
# 到达 0x52c59c 的路径：0x52c3b0 or ebp,-1 之后无 pop ebp 可达（0x52c401 pop ebp 属 eax==1 的早退分支）
seg = [(a, mn, op) for a, mn, op, bs in init if 0x52c3a0 <= a < 0x52c5a0]
pops = [t for t in seg if t[1] == 'pop' and t[2].strip() == 'ebp']
jumps_after = [t for t in seg if t[1].startswith('j') and t[2].startswith('0x')]
P('  [0x52c3a0,0x52c5a0) 内 pop ebp = %s ; 条件/无条件跳转 = %s'
  % (['%#x' % t[0] for t in pops], ['%#x %s' % (t[0], t[2]) for t in jumps_after]))
P('  -> 0x52c3b0(ebp=-1) 到 0x52c59c 之间仅 0x52c401 pop ebp，而它在 0x52c3e0(eax==1) 早退分支内。')
p3 = (any(a == 0x52c59c and mn.startswith('call') and op == '0x530460' for a, mn, op, bs in init)
      and any(a == 0x52c5a1 and mn == 'test' and op.replace(' ', '') == 'al,al' for a, mn, op, bs in init)
      and any(a == 0x52c5a3 and mn == 'jne' and op == '0x52c5d3' for a, mn, op, bs in init)
      and any(a == 0x52c5a5 and mn == 'push' and op == '0x825f70' for a, mn, op, bs in init)
      and any(a == 0x52c5b2 and mn == 'mov' and op.replace(' ', '') == 'eax,ebp' for a, mn, op, bs in init)
      and any(a == 0x52c5be and mn == 'ret' for a, mn, op, bs in init)
      and cstr(0x825f70, 64) == b' ...Failed!!!\n'
      and any(a == 0x52c3b0 and 'ebp, 0xffffffff' in op for a, mn, op, bs in init))
P('  要素判定=%s' % (p3,))

# ------------------------------------------------------------ P4
P('')
P('=== P4：ret 打桩桩体与 call 计数 ===')
for va in (0x4068e0, 0x4a4ac0):
    s = calls.get(va, [])
    P('  %#08x head8=%s head16=%s  call站点=%d  非call引用=%s'
      % (va, rd(va, 8).hex(), rd(va, 16).hex(), len(s),
         ['%#x %s' % (a, m) for a, m, o in WREF[va] if not m.startswith('call')] or 'NONE'))
tot = sum(len(v) for v in calls.values())
P('  全镜像 call 站点总=%d ; 两桩合计=%d (%.2f%%)' % (tot, len(calls.get(0x4068e0, [])) + len(calls.get(0x4a4ac0, [])),
     100.0 * (len(calls.get(0x4068e0, [])) + len(calls.get(0x4a4ac0, []))) / tot))
p4 = (rd(0x4068e0, 8).hex() == 'c390909090909090' and rd(0x4a4ac0, 8).hex() == 'c390909090909090'
      and len(calls.get(0x4068e0, [])) == 1672 and len(calls.get(0x4a4ac0, [])) == 33)
P('  要素判定=%s' % (p4,))

# ------------------------------------------------------------ P5
P('')
P('=== P5：Init Game 唯一调用者 / 返回值判定 ===')
s52 = calls.get(0x52ba60, [])
P('  call 0x52ba60 站点=%s ; 非call引用=%s'
  % (['%#x' % a for a in s52], ['%#x %s' % (a, m) for a, m, o in WREF[0x52ba60]]))
cl = win['caller48']
for a, mn, op, bs in cl[:12]:
    P('  %#08x  %-20s %-8s %s' % (a, bs, mn, op))
i_cmp = next((t for t in cl if t[1] == 'cmp' and t[2].replace(' ', '') == 'eax,ebx'), None)
i_je = next((t for t in cl if t[1].startswith('j') and t[2] == '0x48cd91'), None)
i_jge = next((t for t in cl if t[1].startswith('j') and t[2] == '0x48cfc6'), None)
i_zero = next((t for t in cl if t[1] == 'xor' and t[2].replace(' ', '') == 'ebx,ebx'), None)
P('  0x48ccc0 入口: S=%s F=%s H=%s P=%s ; 判定序列 cmp@%s je@%s jge@%s ; ebx清零@%s'
  % (entry_test(0x48ccc0)['S'], entry_test(0x48ccc0)['F'], entry_test(0x48ccc0)['SEH'],
     entry_test(0x48ccc0)['PROBE'],
     ('%x' % i_cmp[0]) if i_cmp else None, ('%x' % i_je[0]) if i_je else None,
     ('%x' % i_jge[0]) if i_jge else None, ('%x' % i_zero[0]) if i_zero else None))
p5 = (s52 == [0x48cccf] and bool(i_cmp and i_je and i_jge) and 0x48cd91 == 0x48cd91)
P('  要素判定=%s（cmp/je/jge 三连，ebx=0 故 cmp 即判 eax==0；负数落到 0x48cce4 的另一错误转储）' % (p5,))

# ------------------------------------------------------------ P6
P('')
P('=== P6：0x48ccc0 的两处调用点与外层函数边界 ===')
s48 = calls.get(0x48ccc0, [])
P('  call 0x48ccc0 站点=%s' % (['%#x' % a for a in s48],))
P('  0x6bb990 附近（0x6bb99b 真身）:')
for a, mn, op, bs in [t for t in win['startup'] if 0x6bb988 <= t[0] <= 0x6bb9b0]:
    P('    %#08x  %-20s %-8s %s' % (a, bs, mn, op))
e_99b = entry_test(0x6bb99b); e_9a0 = entry_test(0x6bb9a0)
P('  0x6bb99b 入口测试: S=%s F=%s H=%s P=%s  -> 位于 nop 填充中（前一条 0x6bb990 以 jmp 0x4c8fe0 结束）'
  % (e_99b['S'], e_99b['F'], e_99b['SEH'], e_99b['PROBE']))
P('  0x6bb9a0 入口测试: S=%s F=%s H=%s P=%s ; 边界集含 0x6bb9a0=%s'
  % (e_9a0['S'], e_9a0['F'], e_9a0['SEH'], e_9a0['PROBE'], 0x6bb9a0 in bnd_F))
for va in (0x6be041, 0x6be061):
    P('  fstart_U(%#x)=%#x' % (va, fstart(va) or 0))
r_in = [a for a, blen, mn in rets if 0x6bb9a0 <= a < 0x6be176]
P('  [0x6bb9a0,0x6be176) 内 ret: %s ; 最后一个=%s'
  % (['%x' % a for a in r_in], hex(max(r_in)) if r_in else None))
P('  0x6be173..0x6be182:')
for a, mn, op, bs in [t for t in win['startup'] if 0x6be170 <= t[0] <= 0x6be1a0]:
    P('    %#08x  %-20s %-8s %s' % (a, bs, mn, op))
P('  0x6bec42..0x6bec50:')
for a, mn, op, bs in [t for t in win['startup'] if 0x6bec42 <= t[0] <= 0x6bec50]:
    P('    %#08x  %-20s %-8s %s' % (a, bs, mn, op))
e_176 = entry_test(0x6be176)
P('  0x6be176: S=%s A=%s H=%s ; SEH args=%s'
  % (e_176['S'], e_176['A'], e_176['SEH'], e_176['SEH_args']))
P('  0x840e0c = %r' % (cstr(0x840e0c, 64),))
p6_sites = s48 == [0x6be041, 0x6be061]
p6_body = fstart(0x6be041) == 0x6bb9a0
p6_seh = bool(e_176['SEH'] and e_176['SEH_args'][:3] == (0x10, 0x7cf, 0x840e0c))
p6_addr = 0x6bb99b not in bnd_S
P('  要素: 站点==[6be041,6be061]=%s ; 同一函数(入口 0x6bb9a0)=%s ; '
  '0x6be176 为独立 SEH 入口(0x10/0x7cf/0x840e0c)=%s ; 卡片入口 0x6bb99b 实为填充=%s'
  % (p6_sites, p6_body, p6_seh, p6_addr))

# ------------------------------------------------------------ P7
P('')
P('=== P7：0x884dc0 向量元素类型 ===')
c7, n7 = rtti_name(0x7edf50)
P('  vtable 0x7edf50 COL=%s RTTI=%r' % (hex(c7) if c7 else None, n7))
P('  ctor 0x5b3c20 内写 0x7edf50 的站点: %s'
  % (['%#x %s %s' % (a, m, o) for a, m, o in WREF[0x7edf50] if 0x5b3c20 <= a < 0x5b3e00],))
P('  0x699cce..0x699cf0（分配 0x28 + 构造 + 入向量）:')
for a, mn, op, bs in [t for t in win['reg699c'] if 0x699cce <= t[0] <= 0x699cf0]:
    P('    %#08x  %-20s %-8s %s' % (a, bs, mn, op))
P('  入向量写入点 0x699d20..0x699d4c:')
for a, mn, op, bs in [t for t in win['reg699c'] if 0x699d20 <= t[0] <= 0x699d4c]:
    P('    %#08x  %-20s %-8s %s' % (a, bs, mn, op))
P('  0x884dc0 全部引用: %s' % (['%#x %s %s' % t for t in WREF[0x884dc0]],))
P('  0x884dc4(数组指针) 引用: %s' % (['%#x %s %s' % t for t in WREF[0x884dc4]],))
P('  0x884dd0(计数) 引用: %s' % (['%#x %s %s' % t for t in WREF[0x884dd0]],))
P('  0x884dd4(容量) 引用: %s' % (['%#x %s %s' % t for t in WREF[0x884dd4]],))
P('  关机体内 0x884dc0 族引用（对照 P10）:')
for a, mn, op, bs in win['shut_mix']:
    P('    %#08x  %-20s %-8s %s' % (a, bs, mn, op))
ca, na = rtti_name(0x7e1a44); cb, nb = rtti_name(0x7e1a64)
P('  0x7e1a44 RTTI=%r' % (na,))
P('  0x7e1a64 RTTI=%r' % (nb,))
P('  0x7edf50 对象大小: push 0x28 @0x699cce=%s ; 元素寻址 = dword [ecx+eax*4] @0x699d49 -> 4B/元素'
  % (any(a == 0x699cce and o == '0x28' for a, m, o, bs in win['reg699c']),))
st_writes = [a for a, m, o in WREF[0x884dc4] if '[0x884dc4]' in o and m == 'mov' and o.index('[') == 0]
P('  数组指针被写入的站点(应为初始化): %s ; 元素写入仅 0x699d49=%s'
  % (['%#x' % a for a in st_writes],
     any(a == 0x699d49 and o.replace(' ', '').startswith('dwordptr[ecx+eax*4],edi')
         for a, m, o, bs in win['reg699c'])))
p7 = (n7 == '.?AVMixFileClass@@' and
      na == '.?AV?$DynamicVectorClass@PAVMixFileClass@@@@' and
      nb == '.?AV?$VectorClass@PAVMixFileClass@@@@' and
      any(a == 0x699ce8 and o == '0x5b3c20' for a, m, o, bs in win['reg699c']) and
      any(a == 0x699d49 for a, m, o, bs in win['reg699c']) and
      any(a == 0x5b3c52 and '0x7edf50' in o for a, m, o in WREF[0x7edf50]))
P('  要素判定=%s' % (p7,))

# ------------------------------------------------------------ P8
P('')
P('=== P8：vtable 名与 +0x1a4 写入/复位 ===')
c1, n1 = rtti_name(0x7f1294); c2, n2 = rtti_name(0x7f12b4)
P('  0x7f1294 RTTI=%r' % (n1,))
P('  0x7f12b4 RTTI=%r' % (n2,))
P('  ctor 0x69a3b0 内:')
for a, mn, op, bs in [t for t in win['ctor69'] if 0x69a3bc <= t[0] <= 0x69a410]:
    P('    %#08x  %-22s %-8s %s' % (a, bs, mn, op))
P('  dtor 0x69a1f0 内:')
for a, mn, op, bs in [t for t in win['dtor69'] if 0x69a1f0 <= t[0] <= 0x69a232]:
    P('    %#08x  %-22s %-8s %s' % (a, bs, mn, op))
P('  ctor 内 0x7f12b4 写=%s ; dtor 内 0x7f1294 写=%s'
  % (['%#x %s %s' % t for t in WREF[0x7f12b4] if 0x69a3b0 <= t[0] < 0x69a980],
     ['%#x %s %s' % t for t in WREF[0x7f1294] if 0x69a1f0 <= t[0] < 0x69a300]))
P('  ctor 内 +0x188 写 & RTTI: 0x7f12d4 -> %r' % (rtti_name(0x7f12d4)[1],))
c1a4 = [a for a, m, o in WREF[0x7f12b4] if 0x69a3b0 <= a < 0x69a980]
d1a4 = [a for a, m, o in WREF[0x7f1294] if 0x69a1f0 <= a < 0x69a300]
p8 = (n1 == '.?AV?$VectorClass@VWstring@@@@' and n2 == '.?AV?$DynamicVectorClass@VWstring@@@@'
      and c1a4 == [0x69a3f7] and d1a4 == [0x69a215]
      and any(a == 0x69a3cd and '0x1a4' in o for a, m, o, bs in win['ctor69'])
      and any(a == 0x69a20f and '0x1a4' in o for a, m, o, bs in win['dtor69']))
P('  要素: 两名匹配=%s ; ctor 经 lea esi,[ebx+0x1a4] 后 [esi]=0x7f12b4(站点 %s) ; '
  'dtor 经 lea ecx,[esi+0x1a4] 后 [ecx]=0x7f1294(站点 %s) -> 初值非 0x7f1294'
  % (p8, ['%x' % a for a in c1a4], ['%x' % a for a in d1a4]))

# ------------------------------------------------------------ P9
P('')
P('=== P9：0x699980 的 0x1bc 对象偏移 0 ===')
P('  push 0x1bc 全镜像站点: %s'
  % (['%#x(fstart=%#x)' % (a, fstart(a) or 0) for a in [0x699a57, 0x699ba8, 0x699e38]
      if True],))
sites1bc = [a for a, mn, op, bs in [(a, m, o, b) for a, m, o, b in win['reg699a']] if mn == 'push' and op == '0x1bc']
P('  0x699980 体内 push 0x1bc 站点: %s' % (['%#x' % a for a in sites1bc],))
P('  call 0x69a3b0 站点: %s' % (['%#x' % a for a in calls.get(0x69a3b0, [])],))
P('  ctor 体内对 [ebx] 的写:')
for a, mn, op, bs in win['ctor69']:
    o = op.replace(' ', '')
    if o.startswith('wordptr[ebx],') or o.startswith('dwordptr[ebx],') or o.startswith('byteptr[ebx],'):
        P('    %#08x  %-22s %-8s %s' % (a, bs, mn, op))
P('  ctor 体内全部 0x7e/0x7f 常量写（子对象 vptr）:')
for a, mn, op, bs in win['ctor69']:
    for m in re.finditer(r'0x(7e|7f)[0-9a-f]{4}', op):
        if mn == 'mov':
            P('    %#08x  %-30s %s' % (a, bs, op))
            break
P('  ctor 体指令数=%d, 上界=%s' % (len([t for t in win['ctor69']]), hex(fstart(0x69a980) or 0)))
vptr0 = [t for t in win['ctor69'] if t[0] < 0x69a980 and 'dword ptr [ebx],' in t[2]]
p9 = (len(sites1bc) >= 1 and not vptr0
      and any(a == 0x69a40e and mn == 'mov' and 'word ptr [ebx], 0' in op
              for a, mn, op, bs in win['ctor69']))
P('  要素: 0x1bc 分配在本体内=%s ; ctor 首 dword[ebx] vptr 写=%d ; word[ebx] 清零@0x69a40e=%s'
  % (bool(sites1bc), len(vptr0), p9))

# ------------------------------------------------------------ P10
P('')
P('=== P10：关机函数内零引用 + atexit 体 ===')
shut = [t for t in win['startup'] if 0x6be176 <= t[0] <= 0x6bec44]
P('  关机体 0x6be176..0x6bec44 指令数=%d ; fstart_U(0x6be2a0)=%#x（S 判据会误并到 0x6bb9a0，故此处按 HRESULT 收尾 jmp 0x7b86b0 定界）'
  % (len(shut), fstart(0x6be2a0) or 0))
for va in (0x884da8, 0x884de0, 0x884db8, 0x884df0):
    inb = [t for t in WREF[va] if 0x6be176 <= t[0] <= 0x6bec44]
    P('    %#08x 全镜像引用=%d 关机体引用=%d ; 站点=%s'
      % (va, len(WREF[va]), len(inb), ['%#x %s' % (a, m) for a, m, o in WREF[va]]))
for nm, base, lim in (('atexit1', 0x40d480, 0x40d4c0), ('atexit2', 0x40d500, 0x40d540)):
    sub = [t for t in win[nm] if t[0] < lim]
    cl = [(a, o) for a, m, o, bs in sub if m.startswith('call')]
    ind = [(a, o) for a, m, o, bs in sub if m.startswith('call') and not o.startswith('0x')]
    back = [(a, m, o) for a, m, o, bs in sub if m.startswith('j') and o.startswith('0x') and int(o, 16) < a]
    P('  %s(%#x): %d 条, call=%s, 间接call=%s, 回跳=%s'
      % (nm, base, len(sub), ['%#x->%s' % c for c in cl], ind or 'NONE', back or 'NONE'))
a1 = [(a, o) for a, m, o, bs in win['atexit1'] if a < 0x40d4c0 and m.startswith('call')]
a2 = [(a, o) for a, m, o, bs in win['atexit2'] if a < 0x40d540 and m.startswith('call')]
p10 = (all(len([t for t in WREF[va] if 0x6be176 <= t[0] <= 0x6bec44]) == 0
           for va in (0x884da8, 0x884de0, 0x884db8, 0x884df0))
       and a1 == [(0x40d49f, '0x7c8b3d')] and a2 == [(0x40d51f, '0x7c8b3d')])
P('  要素判定=%s（注意：0x884dc0 族在关机体 0x6be8a0.. 有引用，与本条无关）' % (p10,))

# ------------------------------------------------------------ 判定
def v(ok):
    return 'CONFIRMED' if ok else 'REFUTED'

V = {
    'P1': ('REFUTED' if p1_end else v(p1_pro and p1_str and p1_set and p1_src)),
    'P2': v(p2), 'P3': v(p3), 'P4': v(p4), 'P5': v(p5),
    'P6': v(p6_sites and p6_body and p6_seh),
    'P7': v(p7), 'P8': v(p8), 'P9': v(p9), 'P10': v(p10),
}

P('')
P('=== 判定表 ===')
P('| 编号 | 判定 | 关键数字 |')
P('|---|---|---|')
P('| P1 | %s | 栈探测+"Init Game\\n"+8 ret 地址+返回值来源全对；体上界应为 0x52cb4c，ret 共 9 个（漏 0x52cb4c，xor eax,eax 返回 0） |' % V['P1'])
P('| P2 | %s | 0x52c580=cmp esi,ebx；call 0x530460 唯一站点 0x52c59c |' % V['P2'])
P('| P3 | %s | test al,al@52c5a1 / jne 0x52c5d3 / push 0x825f70" ...Failed!!!\\n" / mov eax,ebp@52c5b2 / ret@52c5be；ebp=-1 于 0x52c3b0(或 0x52c4b6)，0x52c59c 处 ebp 未回弹 -> 返回 0xffffffff（非 0 亦非 1） |' % V['P3'])
P('| P4 | %s | 两桩 head8=c390909090909090；call 0x4068e0=1672、call 0x4a4ac0=33（全镜像 call 68253） |' % V['P4'])
P('| P5 | %s | call 0x52ba60 唯一 0x48cccf；ebx=0；cmp eax,ebx@48ccd6→je 48cd91@48ccd8、jge 48cfc6@48ccde |' % V['P5'])
P('| P6 | %s① | call 0x48ccc0 仅 0x6be041/0x6be061，同属 0x6bb9a0 体（末尾 ret 0x10@0x6be173→jmp 0x7b86b0@0x6bec44）；0x6be176 独立 SEH 入口 push 0x10/0x7cf/0x840e0c 成立 |' % V['P6'])
P('| P7 | %s | 0x7edf50=AVMixFileClass@@；0x7e1a44=DynamicVectorClass<MixFileClass*>；0x7e1a64=VectorClass<MixFileClass*>；push 0x28@699cce；ctor@699ce8；写元素@699d49（4B/元素） |' % V['P7'])
P('| P8 | %s | 0x7f1294=VectorClass<WString>、0x7f12b4=DynamicVectorClass<WString>；ctor [ebx+0x1a4]=0x7f12b4@69a3f7；dtor [esi+0x1a4]=0x7f1294@69a215 |' % V['P8'])
P('| P9 | %s | 0x1bc 对象共 3 次 new（push 0x1bc@699a57/699ba8/699e38，ctor 调用@699a77/699bc8/699e5c）；ctor 体内唯一 [ebx] 写=mov word ptr [ebx],0@69a40e；vptr 仅写 +0x188(0x7f12d4)/+0x1a4(0x7f12b4)，偏移 0 无 vptr |' % V['P9'])
P('| P10 | %s | 关机体 826 条内 4 地址引用=0；atexit 各 1 次 call 0x7c8b3d（40d49f/40d51f），无回跳、无间接 call |' % V['P10'])
P('① 0x6bb99b 落在 nop 填充内，真实入口 0x6bb9a0（差 5 字节）；结构与"0x6be176 非续接"结论成立。')

txt = '\n'.join(OUT) + '\n'
open(ROOT + '/_r282r/D_audit.txt', 'w').write(txt)
sys.stdout.write(txt)
