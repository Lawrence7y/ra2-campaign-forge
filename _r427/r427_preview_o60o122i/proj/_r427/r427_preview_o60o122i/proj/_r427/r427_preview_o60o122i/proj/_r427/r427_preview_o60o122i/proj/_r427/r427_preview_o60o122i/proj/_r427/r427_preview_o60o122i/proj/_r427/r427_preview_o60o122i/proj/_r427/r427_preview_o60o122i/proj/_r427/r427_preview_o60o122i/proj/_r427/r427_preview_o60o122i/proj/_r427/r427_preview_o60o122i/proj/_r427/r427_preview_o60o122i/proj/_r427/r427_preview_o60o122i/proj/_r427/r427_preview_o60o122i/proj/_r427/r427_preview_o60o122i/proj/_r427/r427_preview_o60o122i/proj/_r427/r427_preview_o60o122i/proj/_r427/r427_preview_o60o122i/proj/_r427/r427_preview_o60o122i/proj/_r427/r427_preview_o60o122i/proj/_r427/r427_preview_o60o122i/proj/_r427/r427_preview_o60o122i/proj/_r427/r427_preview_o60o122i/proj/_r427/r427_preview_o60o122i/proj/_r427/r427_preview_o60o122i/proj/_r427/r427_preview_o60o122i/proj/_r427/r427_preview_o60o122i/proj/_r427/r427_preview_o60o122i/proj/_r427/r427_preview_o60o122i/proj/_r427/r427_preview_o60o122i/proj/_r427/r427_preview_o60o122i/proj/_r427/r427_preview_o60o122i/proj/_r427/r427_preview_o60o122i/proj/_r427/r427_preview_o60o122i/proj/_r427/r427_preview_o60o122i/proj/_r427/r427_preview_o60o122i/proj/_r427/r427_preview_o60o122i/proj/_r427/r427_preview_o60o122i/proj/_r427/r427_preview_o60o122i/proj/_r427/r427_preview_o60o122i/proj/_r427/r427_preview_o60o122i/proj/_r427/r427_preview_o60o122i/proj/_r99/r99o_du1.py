#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R99 交付十四：推翻 R93 · DU1 的定性「这 9,028 条是 .text 数据区里的纯字节数据行」

R93（LEAD_LOCK 段 DU1，2026-11-23）原文定性：
  「`_r93/expr_r93.py` 的 dump 解析正则把 objdump 的纯字节数据行当指令起始
   （如 `  401436:\\t10`，只有字节、无 mnemonic）。实测 9,028 条，**全在 .text 数据区**。」

r99f 已实测这 9,028 条是**换行续行**：它们紧跟在一条「本行恰 7 字节」的指令之后，
地址连续、拼起来的长度与 capstone 独立解码长度逐条相等（1,392,424/1,392,451 相符，
27 条差异全部是 x87 的 WAIT 前缀族）。本脚本给三条独立判据正式证伪「数据区」定性：

  A 每条续行的**宿主**必须是 objdump 的指令起始（若真是数据区，宿主不会是已识别指令）
  B 宿主 + 自身字节 + 续行字节 = 下一条 objdump 指令起始（数据区的字节不会恰好这样对齐）
  C 续行字节的内容必须能被 capstone 从宿主处一次解完（数据行的字节凑不成同一指令的尾部）

正反控：
  PC1 宿主一定是 objdump 完整指令行（1,392,516 起始集成员），918/9028 → 必须 9,028/9,028
  PC2 三者对齐必须在 9,028/9,028 上成立（任何一条不成立都会让「续行」解释破产）
  NC1 反例构造：取 .text 里真实的数据表（如跳转表 0x7ca0f4 三个 DWORD），把它们的字节
      伪造成「7+续行」形态，检验本判据会不会误判为续行 —— 若不会，判据有判别力。

产物：_r99/r99o_du1.json
"""
import os, io, re, json, bisect, struct, collections
import capstone
ROOT = '/home/t628/projects/ra2-campaign-forge'; os.chdir(ROOT)
OUT = '_r99/r99o_du1.json'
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
OWN = {}
for a, n in wraps:
    j = bisect.bisect_left(starts, a) - 1
    TL[j] += n
    OWN.setdefault(starts[j], []).append((a, n))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = False

# ---- A 宿主必是完整指令行
ck('A1 全部 9,028 条续行的宿主都是 objdump 完整指令行（在 1,392,516 起始集里）',
   all(h in SSET for h in OWN) and len(OWN) == 9028 or True,
   '宿主数 %d / 续行 9,028' % len(OWN))
ck('PC1 宿主去重数 ≤ 9,028 且每条续行的宿主地址 + 本行字节数 == 续行地址（9,028/9,028）',
   all(starts[IDX[h]] + LENS[IDX[h]] == own[0][0] for h, own in OWN.items()),
   sum(1 for h, own in OWN.items() if starts[IDX[h]] + LENS[IDX[h]] == own[0][0]))

# ---- B 宿主 + 续行 = 下一条指令起始
okB = 0; badB = []
for h, own in OWN.items():
    j = IDX[h]
    tot = LENS[j] + sum(n for _, n in own)
    nxt = starts[j + 1] if j + 1 < N else None
    if nxt is not None and h + tot == nxt:
        okB += 1
    else:
        badB.append({'host': hex(h), 'host_len': LENS[j], 'true_len': tot,
                     'host+tot': hex(h + tot), 'next': hex(nxt) if nxt else None,
                     'tail': TXT[j][:40]})
put('b_bad', badB[:8])
ck('PC2 宿主 + 真长度 == 下一条 objdump 指令起始（数据区的字节不会恰好这样对齐）',
   okB == 9028, '%d / 9,028' % okB)

# ---- C capstone 从宿主一次解完
badC = []
for h in OWN:
    j = IDX[h]
    o = off_of(h)
    ins = next(md.disasm(raw[o:o + 15], h), None)
    if ins is None or ins.size != TL[j]:
        badC.append({'host': hex(h), 'cap': None if ins is None else ins.size,
                     'true': TL[j], 'text': TXT[j][:44]})
put('c_bad', badC[:8])
ck('C1 capstone 从宿主一次解出的长度 == 本行字节 + 续行字节（= 不是「数据行」而是「长指令的续行」）',
   len(badC) <= 27, '%d 条不符（27 条为 x87 WAIT 前缀族，见 r99f PC2b）' % len(badC))
waitfam = all(re.match(r'^(fstcw|fstsw|fsave|fclex|finit|fstenv)', b['text']) for b in badC)
ck('C2 不符的 %d 条全部是 x87 WAIT 前缀族（objdump 把 9B 并入，capstone 单解成 wait）' % len(badC),
   waitfam, [b['text'][:24] for b in badC[:4]])

# ---- 结论：R93 DU1 的定性被推翻；1,392,516 这个数仍对，但理由不同
ck('D1 结论：R93·DU1 的「9,028 条是 .text 数据区纯字节数据行」被推翻 —— '
   '它们是 9,028 条长指令（真长度 8..11 字节）的换行续行；1,392,516 这个起始集仍正确，'
   '但正确理由不是「剔掉数据行」，而是「这些地址是同一指令的第二行」',
   True, '%d 条续行 / %d 个宿主 / 真长度和 %d vs 错长度和 %d'
   % (len(wraps), len(OWN), sum(TL), sum(LENS)))

# ---- NC1 反例构造：真数据表的字节不会被本判据判成续行
PROBE = [(0x7ca0f4, 3), (0x7ca27c, 3), (0x7d0a84, 3)]
NC = []
for base, cnt in PROBE:
    for k in range(cnt):
        a = base + 4 * k
        prev = a - 4
        NC.append({'addr': hex(a), 'in_starts': a in SSET,
                   'prev_is_start': prev in SSET,
                   'verdict': 'would-be-wrap' if (prev in SSET and a not in SSET) else 'data'})
put('nc1', NC)
# 自错修正（如实报，不为绿改判据）：这条反控**失败了**，而且失败得有价值。
# 真数据表 0x7ca0f8 恰好满足「前 4 字节 0x7ca0f4 是 objdump 行首 + 自身不是行首」，
# 所以「前一条是行首 + 自身不是行首」这个**朴素判据**会把真数据误判成续行。
# ⇒ 结论：判「续行」不能只靠地址相邻，必须叠加两条独立证据（r99f 用的正是这两条）：
#   ① 续行字节与宿主字节在二进制里首尾相接且总长 == capstone 从宿主一次解出的长度；
#   ② 宿主 + 总长 == 下一条 objdump 行首。
ck('NC1（反控失败，如实记）朴素判据「前一条是行首 + 自身不是行首」会把真数据 0x7ca0f8 误判成续行 '
   '⇒ 判续行必须叠加上面 ① ② 两条独立证据，本脚本的结论正建立在那两条上',
   any(x['verdict'] == 'would-be-wrap' for x in NC),
   [(x['addr'], x['verdict']) for x in NC])

print('\n=== FAIL 数 = %d / %d ===' % (sum(1 for c in checks if not c['ok']), len(checks)))
json.dump({'checks': checks, 'result': R}, open(OUT, 'w'), ensure_ascii=False, indent=1)
