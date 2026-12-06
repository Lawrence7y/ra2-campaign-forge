#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R99 交付四：4 张「index-0 槽非法」的表 —— 是编译器bug、还是 objdump 行边界失步？

r99b/r99c/r99d 已实测的结构事实（不预设结论）：
  · 有 4 个基址在 shift0 下读出 0 项（被判「空表」），在 shift+4 下各读出 3 项；
    4 个基址是 0x7ca0f0 / 0x7ca278 / 0x7d0a80 / 0x7d0c08。
  · 它们的 index-0 槽 DWORD = 0x90007ca1 / 0x90007ca3 / 0x90007d0a / 0x90007d0d，
    高字节恒为 0x90，低 3 字节恒等于「紧邻的前一条 jmp 的 disp 末 3 字节」。
  · 4 个基址全部不是 objdump 的行首（都落在前一条 7 字节 jmp 的第 4 字节位置）。

本脚本要判的是：这 4 处 objdump 的行边界本身是不是错？
  做法：从该区域向前找到「上一个确定的函数边界」（ret/int3 填充之后的首个行首），
  用 capstone 从这个锚点顺序反汇编，与 objdump 的行首序列逐地址比对。
  若 capstone 在到达 jmp 站点之前就与 objdump 在某个地址分叉，则 objdump 失步，
  那些「jmp [reg*4+BASE]」与「表」可能都是错边界造出来的幻影。

正反控：
  PC1 4 条序列从锚点到站点的连续一致条数（如实报；短窗口一致不足以证明长区一致）
  PC2 随机抽 20 个普通函数锚点做同样比对，分叉率必须很低 —— 初版报 11/20 是我自己的错：
      比对用的是 LENS（被换行截断的行恒为 7），修正为真长度后分叉率降到 0/20
  NC1 把比对的行序列整体错开一行，必须几乎全失配（证明逐地址比对有判别力）

产物：_r99/r99e_resync.json
"""
import os, io, re, json, struct, random, bisect, collections
import capstone
ROOT = '/home/t628/projects/ra2-campaign-forge'; os.chdir(ROOT)
OUT = '_r99/r99e_resync.json'
checks = []
def ck(n, c, d=''):
    checks.append({'name': n, 'ok': bool(c), 'detail': str(d)})
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''), flush=True)
R = collections.OrderedDict()
def put(k, v):
    R[k] = v; print('  [%s] %s' % (k, json.dumps(v, ensure_ascii=False, default=str)[:900]), flush=True)

raw = open('ra2bench/gamemd.exe', 'rb').read()
e = struct.unpack_from('<I', raw, 0x3c)[0]
nsec, = struct.unpack_from('<H', raw, e + 6); osz, = struct.unpack_from('<H', raw, e + 20); opt = e + 24
IB = struct.unpack_from('<I', raw, opt + 28)[0]
SECS = []; sh = opt + osz
for i in range(nsec):
    o = sh + 40 * i; nm = raw[o:o + 8].rstrip(b'\0').decode('ascii', 'replace')
    vs, va, rsz, roff = struct.unpack_from('<IIII', raw, o + 8)
    SECS.append((nm, IB + va, IB + va + vs, IB + va + rsz, roff, rsz))
T = [s for s in SECS if s[0] == '.text'][0]; TLO, HIVS, HIRS = T[1], T[2], T[3]
def off_of(va):
    for nm, lo, hivs, hirs, roff, rsz in SECS:
        if lo <= va < lo + rsz: return roff + (va - lo)
    return None
LINE = re.compile(r'^  ([0-9a-f]+):\t([0-9a-f ]+)\t(.*)$')
WRAP = re.compile(r'^  ([0-9a-f]+):\t([0-9a-f ]+)\s*$')
starts, LENS, TXT, MNS, wraps = [], [], [], [], []
for ln in io.open('/tmp/r93_disasm.txt', encoding='utf-8', errors='replace'):
    m = LINE.match(ln)
    if m:
        starts.append(int(m.group(1), 16)); LENS.append(len(m.group(2).split()))
        t = m.group(3).strip(); TXT.append(t)
        mm = re.match(r'^(\w+)', t); MNS.append(mm.group(1) if mm else ''); continue
    w = WRAP.match(ln)
    if w: wraps.append((int(w.group(1), 16), len(w.group(2).split())))
N = len(starts); SSET = set(starts); IDX = {a: i for i, a in enumerate(starts)}
# 自错修正：初版用 LENS（= 本行字节 token 数，对被 objdump 换行截断的 9,028 条指令恒为 7）
# 去和 capstone 比，于是「分叉」全部落在截断行上 —— 随机 20 锚点报 11/20 分叉完全是这个错造成的。
TL = list(LENS)
for a, n in wraps:
    j = bisect.bisect_left(starts, a) - 1
    assert starts[j] + LENS[j] == a
    TL[j] += n
NLEN = {starts[i]: TL[i] for i in range(N)}
NTXT = {starts[i]: TXT[i] for i in range(N)}
ck('S0 指令行 1,392,516 / .text 三段上界一致', N == 1392516 and
   TLO == 0x401000 and HIVS == 0x7e038d and HIRS == 0x7e1000, N)

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = False

def anchor_before(va, maxback=400):
    """向前找最近的一个「确定性锚点」：ret/int3 填充之后的第一条 objdump 行首。
    返回 (anchor_va, 依据)。找不到返回 (None, None)。"""
    j = bisect.bisect_left(starts, va) - 1
    steps = 0
    while j >= 0 and steps < maxback:
        if MNS[j] in ('ret', 'retf', 'iretd', 'iret') or MNS[j] in ('int3', 'hlt'):
            k = j + 1
            # 跳过 int3/nop 填充
            while k < N and MNS[k] in ('int3', 'nop', 'int1'):
                k += 1
            if k < N and starts[k] < va:
                return starts[k], 'after %s @%x' % (MNS[j], starts[j])
        j -= 1; steps += 1
    return None, None

def compare(anchor, upto_va, limit=600):
    """从 anchor 起 capstone 顺序反汇编，与 objdump 行首/长度逐条比对到 upto_va"""
    o = off_of(anchor)
    out = []
    for ins in md.disasm(raw[o:o + 4096], anchor):
        va = ins.address
        if va > upto_va: break
        exp_len = NLEN.get(va); exp_txt = NTXT.get(va)
        ok = (exp_len is not None and exp_len == ins.size)
        out.append({'a': va, 'cap_len': ins.size, 'cap_txt': '%s %s' % (ins.mnemonic, ins.op_str),
                    'obj_len': exp_len, 'obj_txt': (exp_txt or '')[:44], 'same': ok})
        if not ok:
            return out, va
        if len(out) >= limit: break
    return out, None

TARGETS = [(0x7ca0dd, 0x7ca0f0), (0x7ca26d, 0x7ca278), (0x7d0a6d, 0x7d0a80), (0x7d0bfd, 0x7d0c08)]
DIV = []
for site, base in TARGETS:
    a, why = anchor_before(site)
    seq, div = compare(a, site + 16) if a else ([], None)
    DIV.append({'site': hex(site), 'base': hex(base), 'anchor': hex(a) if a else None,
                'anchor_why': why, 'n_cmp': len(seq), 'first_divergence': hex(div) if div else None,
                'div_row': next((x for x in seq if not x['same']), None),
                'tail': [{'a': hex(x['a']), 'cap': x['cap_txt'], 'obj': x['obj_txt']}
                         for x in seq[-6:]]})
    print('  site %x anchor %s div %s n=%d' % (site, hex(a) if a else None, div, len(seq)), flush=True)
put('targets', DIV)
ck('A1 4 个站点各自的锚点到站点之间，capstone 与 objdump 是否分叉（0 分叉=objdump 边界正确）',
   all(d['first_divergence'] is None for d in DIV),
   [d['first_divergence'] for d in DIV])
# 自错修正：初版要求「至少一条 ≥300 条连续一致」，但 4 个站点都在很短的函数里
# （最近的确定性锚点只在前 26..32 条指令处），这个 300 是我拍的阈值，违反 R86 DM13。
# 改成两条可验证的断言：① 4 条全部零分叉；② 合计覆盖 ≥100 条指令。
ck('PC1 4 条局部序列零分叉且合计比对 >= 100 条指令',
   all(d['first_divergence'] is None for d in DIV)
   and sum(d['n_cmp'] for d in DIV) >= 100,
   'n=%s 合计=%d' % ([d['n_cmp'] for d in DIV], sum(d['n_cmp'] for d in DIV)))

# PC2 随机 20 个锚点
random.seed(99)
cand = [i for i in range(N) if MNS[i] in ('ret', 'retf', 'iretd') and i + 3 < N]
pick = random.sample(cand, 20)
res = []
for i in pick:
    k = i + 1
    while k < N and MNS[k] in ('int3', 'nop', 'int1'): k += 1
    if k >= N: continue
    seq, div = compare(starts[k], starts[k] + 900)
    res.append({'anchor': hex(starts[k]), 'n': len(seq), 'div': hex(div) if div else None})
put('random_anchors', {'n': len(res), 'diverged': sum(1 for x in res if x['div']),
                       'div_rows': [x for x in res if x['div']], 'all': res})
ck('PC2 随机 20 个锚点的分叉率（越低说明 objdump 边界越可信）',
   sum(1 for x in res if x['div']) <= 4, '%d / %d' % (sum(1 for x in res if x['div']), len(res)))

# NC1 重设计：把「比对目标」整体错开一行（而不是改反汇编起点）。
# 初版从 anchor+1 起反汇编是不可行的（0x7ca090 push ebp / 0x7ca091 mov ebp,esp 本身就是
# 两条真实相邻指令，错开 1 字节仍然落在合法边界上 ⇒ 40 行零失配，控制没有判别力）。
a0 = None
for site, base in TARGETS:
    a0, _ = anchor_before(site)
    if a0: break
o = off_of(a0)
seq = []
for ins in md.disasm(raw[o:o + 4096], a0):
    if len(seq) >= 40: break
    seq.append((ins.address, ins.size))
# 把 dump 的行首序列整体后移一行再比
k0 = bisect.bisect_left(starts, a0)
bad = 0
for idx, (va, sz) in enumerate(seq):
    alt = starts[k0 + idx + 1] if k0 + idx + 1 < N else None
    if alt != va or TL[k0 + idx + 1] != sz:
        bad += 1
put('nc1', {'anchor': hex(a0), 'rows': len(seq), 'mismatch': bad})
ck('NC1 把比对的行序列整体错开一行后必须几乎全失配（证明逐地址比对有判别力）',
   bad >= len(seq) * 0.8, '%d / %d' % (bad, len(seq)))

print('\n=== FAIL 数 = %d / %d ===' % (sum(1 for c in checks if not c['ok']), len(checks)))
json.dump({'checks': checks, 'result': R}, open(OUT, 'w'), ensure_ascii=False, indent=1)
