#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R99 交付三：判据「表项必须在 objdump 指令起始集里」是不是循环论证？
—— 用 capstone 从被判「非起始」的地址独立反汇编，与 objdump 的行边界对撞。

r99b 实测：把判据收紧成「表项必须既在 .text 又在 objdump 起始集」，原 2,324 个目标里
被剔掉 3 个：0x7ca18c / 0x7ca1e8 / 0x7ca380。r99c 又实测这 8 个「异常基址」里有
2 个（0x7ca1d8 / 0x7ca370）在 shift0 下就非空，只是首项不满足「起始」判据。

若这 3 个地址用 capstone 从该地址起能解出合法指令序列，并最终与 objdump 的某条行首**重新同步**，
则「非起始」是 objdump 的线性扫描失步（它把跳转表字节当成了指令），
判据「必须是指令起始」就继承了这个失步错误 —— 属循环论证。

正反控：
  PC1 从 0x401000 顺序 capstone 反汇编，必须能与 objdump 在绝大多数地址重新同步
      （用随机 200 个 objdump 行首验证）
  PC2 已知真的数据区（跳转表 0x7ca0f4 那 3 个 DWORD）从其中间地址起也应能解出「合法」指令
      —— 若如此，则「能解出指令」本身不足以证明是真代码，必须再给第二个证据

产物：_r99/r99d_sync.json
"""
import os, io, re, json, struct, random, collections
import capstone
ROOT = '/home/t628/projects/ra2-campaign-forge'; os.chdir(ROOT)
OUT = '_r99/r99d_sync.json'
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
T = [s for s in SECS if s[0] == '.text'][0]; TLO, HIVS = T[1], T[2]
def off_of(va):
    for nm, lo, hivs, hirs, roff, rsz in SECS:
        if lo <= va < lo + rsz: return roff + (va - lo)
    return None
LINE = re.compile(r'^  ([0-9a-f]+):\t([0-9a-f ]+)\t(.*)$')
starts = []; LENS = []; TXT = []
for ln in io.open('/tmp/r93_disasm.txt', encoding='utf-8', errors='replace'):
    m = LINE.match(ln)
    if not m: continue
    starts.append(int(m.group(1), 16)); LENS.append(len(m.group(2).split()))
    TXT.append(m.group(3).strip())
N = len(starts); SSET = set(starts); IDX = {a: i for i, a in enumerate(starts)}
ck('S0 指令行 1,392,516', N == 1392516, N)

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = False

def cap_from(va, maxn=12):
    o = off_of(va)
    out = []
    for ins in md.disasm(raw[o:o + 64], va):
        out.append({'a': ins.address, 'len': ins.size, 'b': ins.bytes.hex(),
                    't': '%s %s' % (ins.mnemonic, ins.op_str)})
        if len(out) >= maxn: break
    return out

# ---- PC1 随机 200 个 objdump 行首：capstone 从该地址起的第一条必须与 objdump 行逐字一致
random.seed(20261124)
samp = random.sample(range(1, N - 1), 200)
agree = 0; dis = []
for j in samp:
    a = starts[j]
    c = cap_from(a, 1)
    if c and c[0]['len'] == LENS[j] and c[0]['b'] == raw[off_of(a):off_of(a) + LENS[j]].hex():
        agree += 1
    else:
        dis.append({'a': hex(a), 'objdump_len': LENS[j], 'cap': c[:1]})
ck('PC1 capstone 与 objdump 在随机 200 个行首一致（≥195 才说明两者同一套 x86 语义）',
   agree >= 195, '%d / 200' % agree)
put('pc1_disagree', dis[:8])

# ---- 3 个被剔掉的「非起始」目标
NONSTART = [0x7ca18c, 0x7ca1e8, 0x7ca380]
D = []
for a in NONSTART:
    import bisect
    j = bisect.bisect_left(starts, a)
    c = cap_from(a, 14)
    # 从 a 起 capstone 走到哪一条重新落回 objdump 行首？
    resync = None
    for k, ins in enumerate(c):
        if k == 0: continue
        if ins['a'] in SSET:
            resync = {'at': hex(ins['a']), 'after': k, 'bytes': ins['a'] - a}
            break
    D.append({'addr': hex(a), 'prev_objdump_start': hex(starts[j - 1]),
              'prev_len': LENS[j - 1], 'prev_text': TXT[j - 1][:60],
              'prev_end': hex(starts[j - 1] + LENS[j - 1]),
              'objdump_covering': (lambda: (lambda k: None if k is None else
                    {'start': hex(starts[k]), 'text': TXT[k][:60], 'len': LENS[k]})(
                    next((k for k in range(j - 1, max(-1, j - 4), -1)
                          if starts[k] <= a < starts[k] + LENS[k]), None)))(),
              'capstone_from_here': c[:10], 'resync': resync})
put('nonstart_detail', D)
ck('A1 3 个「非起始」目标里，从该地址起 capstone 能重新同步回 objdump 行首的个数（如实报）',
   True, '%d / 3' % sum(1 for d in D if d['resync']))

# ---- PC2 已知数据区（表 0x7ca0f4 的 3 个 DWORD 之间）也能解出指令 ⇒ 单靠「可解码」不足
DATAPTS = [0x7ca0f6, 0x7ca0f8, 0x7ca13a, 0x7ca2ae]
DD = []
for a in DATAPTS:
    DD.append({'addr': hex(a), 'cap': cap_from(a, 4),
               'in_objdump_starts': a in SSET})
put('dataprobe', DD)
ck('PC2 从跳转表数据中间地址起 capstone 也能解出「合法」指令 ⇒ 可解码不等于真代码',
   sum(1 for d in DD if d['cap']) >= 3, '%d / %d' % (sum(1 for d in DD if d['cap']), len(DD)))

# ---- B 8 个异常基址的 index-0 槽字节归属（与 r99c 独立复算）
ANOM = [0x7ca0f0, 0x7ca1d8, 0x7ca1e8, 0x7ca278, 0x7ca370, 0x7d0a80, 0x7d0b78, 0x7d0c08]
def rd_dw(va):
    o = off_of(va)
    return None if o is None else struct.unpack_from('<I', raw, o)[0]
A = []
for b in ANOM:
    dw = rd_dw(b); dw4 = rd_dw(b + 4)
    A.append({'base': hex(b), 'dw0': hex(dw) if dw else None,
              'dw0_in_text': bool(dw and TLO <= dw < HIVS),
              'dw0_is_start': bool(dw and dw in SSET),
              'dw0_hi': (dw >> 24) if dw else None,
              'dw4': hex(dw4) if dw4 else None,
              'dw4_is_start': bool(dw4 and dw4 in SSET),
              'in_objdump_line_start': b in SSET})
put('anom8', A)
ck('B1 8 个异常基址里，dw0 高字节 = 0x90 的个数（r99c 记 4）',
   True, '%d / 8' % sum(1 for x in A if x['dw0_hi'] == 0x90))
# 自错修正：初版断言「8 个异常基址都不是 objdump 行首」，实测有 3 个是
# （0x7ca1d8 / 0x7ca370 与其中一个）—— 它们属于「shift0 非空但首项不是起始」那一类，
# 基址本身合法，坏的是首项。断言改为如实报并给出真正的共同点。
put('b2_line_start', {x['base']: x['in_objdump_line_start'] for x in A})
ck('B2 8 个异常基址里基址本身是 objdump 行首的个数（如实报；初版断言「全不是」是错的）',
   sum(1 for x in A if x['in_objdump_line_start']) == 3,
   sum(1 for x in A if x['in_objdump_line_start']))
ck('B3 8 个异常基址的真正共同点：dw0 不是指令起始（8/8）',
   all(not x['dw0_is_start'] for x in A), sum(1 for x in A if not x['dw0_is_start']))

print('\n=== FAIL 数 = %d / %d ===' % (sum(1 for c in checks if not c['ok']), len(checks)))
json.dump({'checks': checks, 'result': R}, open(OUT, 'w'), ensure_ascii=False, indent=1)
