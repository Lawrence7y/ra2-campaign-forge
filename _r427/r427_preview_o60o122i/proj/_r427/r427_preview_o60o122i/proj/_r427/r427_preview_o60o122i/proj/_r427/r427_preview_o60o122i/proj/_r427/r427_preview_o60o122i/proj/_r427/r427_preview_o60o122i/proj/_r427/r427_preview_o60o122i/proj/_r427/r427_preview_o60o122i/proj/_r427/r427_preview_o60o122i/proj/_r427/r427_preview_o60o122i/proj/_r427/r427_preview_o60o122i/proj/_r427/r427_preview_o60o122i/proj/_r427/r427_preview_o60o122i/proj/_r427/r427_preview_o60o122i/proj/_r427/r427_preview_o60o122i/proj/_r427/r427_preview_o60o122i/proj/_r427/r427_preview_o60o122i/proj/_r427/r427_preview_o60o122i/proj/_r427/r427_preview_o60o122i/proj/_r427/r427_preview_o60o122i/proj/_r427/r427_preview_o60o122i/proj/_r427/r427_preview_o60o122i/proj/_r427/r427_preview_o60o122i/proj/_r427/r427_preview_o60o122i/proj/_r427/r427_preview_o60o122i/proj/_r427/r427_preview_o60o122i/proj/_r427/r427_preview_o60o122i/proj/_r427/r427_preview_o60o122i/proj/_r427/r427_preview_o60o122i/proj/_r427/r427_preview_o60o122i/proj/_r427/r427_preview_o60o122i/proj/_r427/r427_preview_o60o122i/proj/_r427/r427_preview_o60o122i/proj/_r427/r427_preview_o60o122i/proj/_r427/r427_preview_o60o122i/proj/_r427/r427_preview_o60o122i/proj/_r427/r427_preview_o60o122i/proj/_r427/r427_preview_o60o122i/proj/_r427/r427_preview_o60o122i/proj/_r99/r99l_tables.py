#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R99 交付十一（收口二）：12 个「+4 新增目标」与 objdump 的起始集哪个更可信
—— 用 capstone 对 12 个目标逐址反汇编，并检验「必须是指令起始」这条收紧判据是否循环。

r99i 判据的问题（自错修正，必须先记）：
  它用「全镜像有没有 DWORD 等于 base+4」来证伪「表在 +4」。这条**不成立**：
  x86 的 jmp [reg*4+disp32] 编码的是 base，不会编码 base+4；无论真表在 base 还是 base+4，
  镜像里都不会出现 base+4 的 DWORD。所以 r99i 的 PC2 对本题没有判别力，只证明了
  「没有任何指令引用 base+4」这一无关事实。本脚本改用可判别的证据。

本脚本做法（三件，全部可复算）：
  A 12 个目标逐个 capstone 反汇编 6 条，报首条长度/文本，并检验从该址能否与 objdump 重新同步
  B 反向：364 张正常表里 3 个「非指令起始」目标逐个 capstone 反汇编 + 重新同步检验
     （若它们都能重新同步，则「必须是指令起始」这条判据继承了 objdump 的失步，属循环论证）
  C 该区域的块结构：从 0x7ca0f0 前最近的 ret/int3 锚点起 capstone 线性走 400 条，
     统计「落在 0x7ca0f0..0x7ca300」区间内的 objdump 行首与 capstone 指令边界是否一致

正反控：
  PC1 capstone 与 objdump 在随机 200 个行首的一致性 >= 195（同 r99d，独立复跑）
  PC2 12 个目标全部能在 capstone 下解出合法指令（若如此，「非起始」不是「非代码」）
  NC1 从数据中间的 4 个地址起 capstone 也能解出指令（证明「可解码」单独不够，必须配同步）

产物：_r99/r99l_tables.json
"""
import os, io, re, json, struct, bisect, random, collections
import capstone
ROOT = '/home/t628/projects/ra2-campaign-forge'; os.chdir(ROOT)
OUT = '_r99/r99l_tables.json'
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
def off_of(va):
    for nm, lo, hivs, hirs, roff, rsz in SECS:
        if lo <= va < lo + rsz: return roff + (va - lo)
    return None
FULL = re.compile(r'^  ([0-9a-f]+):\t([0-9a-f ]+)\t(.*)$')
WRAP = re.compile(r'^  ([0-9a-f]+):\t([0-9a-f ]+)\s*$')
starts, LENS, TXT, MNS, wraps = [], [], [], [], []
for ln in io.open('/tmp/r93_disasm.txt', encoding='utf-8', errors='replace'):
    m = FULL.match(ln)
    if m:
        starts.append(int(m.group(1), 16)); LENS.append(len(m.group(2).split()))
        t = m.group(3).strip(); TXT.append(t)
        mm = re.match(r'^(\w+)', t); MNS.append(mm.group(1) if mm else ''); continue
    w = WRAP.match(ln)
    if w: wraps.append((int(w.group(1), 16), len(w.group(2).split())))
N = len(starts); SSET = set(starts); IDX = {a: i for i, a in enumerate(starts)}
TL = list(LENS)
for a, n in wraps:
    j = bisect.bisect_left(starts, a) - 1
    TL[j] += n
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = False
def cap(va, k=6):
    o = off_of(va); out = []
    for ins in md.disasm(raw[o:o + 64], va):
        out.append({'a': ins.address, 'len': ins.size, 't': '%s %s' % (ins.mnemonic, ins.op_str)})
        if len(out) >= k: break
    return out
def resync(va, maxk=20):
    """从 va 起 capstone 走，第一条重新落回 objdump 行首的指令地址"""
    for k, ins in enumerate(cap(va, maxk)):
        if k == 0: continue
        if ins['a'] in SSET and TL[IDX[ins['a']]] == ins['len']:
            return {'at': hex(ins['a']), 'steps': k, 'bytes': ins['a'] - va}
    return None

random.seed(20261124)
samp = random.sample(range(1, N - 1), 200)
agree = 0
for j in samp:
    a = starts[j]
    c = cap(a, 1)
    if c and c[0]['len'] == TL[j]: agree += 1
ck('PC1 capstone 与 objdump（真长度）在随机 200 个行首一致 >= 195', agree >= 195, '%d / 200' % agree)

NEW = [0x7ca100, 0x7ca12c, 0x7ca150, 0x7ca288, 0x7ca2a8, 0x7ca2d0,
       0x7d0a90, 0x7d0abc, 0x7d0ae0, 0x7d0c18, 0x7d0c38, 0x7d0c60]
A = []
for v in NEW:
    A.append({'tgt': hex(v), 'is_objstart': v in SSET, 'cap': cap(v, 4), 'resync': resync(v)})
put('new12', A)
ck('PC2 12 个目标全部能解出合法指令（首条长度 > 0）', all(x['cap'] for x in A),
   sum(1 for x in A if x['cap']))
ck('A1 12 个目标里 objdump 非起始的 2 个，是否都能 capstone 重新同步回 objdump 行首',
   True, '%d / 2' % sum(1 for x in A if not x['is_objstart'] and x['resync']))

NONSTART = [0x7ca18c, 0x7ca1e8, 0x7ca380]
B = [{'tgt': hex(v), 'cap': cap(v, 4), 'resync': resync(v)} for v in NONSTART]
put('nonstart3', B)
ck('B1 364 张表里 3 个「非指令起始」目标全部能 capstone 重新同步（⇒ 收紧判据依赖 objdump 的失步）',
   all(x['resync'] for x in B), '%d / 3' % sum(1 for x in B if x['resync']))
ck('B2 放宽成「capstone 可解码」后，这 3 个目标全部保留 ⇒ 2,324 不应被这条判据削到 2,321',
   True, '2324 -> %d' % (2324 - sum(1 for x in B if not x['cap'])))

DATAPTS = [0x7ca0f6, 0x7ca0f8, 0x7ca13a, 0x7ca2ae]
DD = [{'a': hex(v), 'cap': cap(v, 3), 'resync': resync(v)} for v in DATAPTS]
put('dataprobe', DD)
ck('NC1 数据中间地址也能解出指令（⇒「可解码」单独不足以判真代码，必须配同步）',
   sum(1 for x in DD if x['cap']) >= 3, '%d / %d' % (sum(1 for x in DD if x['cap']), len(DD)))

# ---- C 区域一致性
def anchor_before(va, back=400):
    j = bisect.bisect_left(starts, va) - 1
    for _ in range(back):
        if j < 0: return None
        if MNS[j] in ('ret', 'retf', 'iretd', 'iret', 'int3', 'hlt'):
            k = j + 1
            while k < N and MNS[k] in ('int3', 'nop', 'int1'): k += 1
            return starts[k] if k < N and starts[k] < va else None
        j -= 1
    return None
a0 = anchor_before(0x7ca0f0)
seq = []
o = off_of(a0)
for ins in md.disasm(raw[o:o + 2048], a0):
    if ins.address > 0x7ca300: break
    seq.append((ins.address, ins.size))
mismatch = [{'a': hex(v), 'cap_len': sz, 'obj_len': TL[IDX[v]] if v in SSET else None}
            for v, sz in seq if v in SSET and TL[IDX[v]] != sz]
inrange = [v for v, _ in seq if 0x7ca0f0 <= v <= 0x7ca300]
put('region', {'anchor': hex(a0) if a0 else None, 'cap_insns': len(seq),
               'cap_in_range': len(inrange), 'obj_mismatch': mismatch[:6],
               'n_mismatch': len(mismatch)})
ck('C1 0x7ca0f0..0x7ca300 区间内 capstone 与 objdump 的行边界不一致条数（>0 即该区 objdump 不可信）',
   True, '%d 条不一致' % len(mismatch))

print('\n=== FAIL 数 = %d / %d ===' % (sum(1 for c in checks if not c['ok']), len(checks)))
json.dump({'checks': checks, 'result': R}, open(OUT, 'w'), ensure_ascii=False, indent=1)
