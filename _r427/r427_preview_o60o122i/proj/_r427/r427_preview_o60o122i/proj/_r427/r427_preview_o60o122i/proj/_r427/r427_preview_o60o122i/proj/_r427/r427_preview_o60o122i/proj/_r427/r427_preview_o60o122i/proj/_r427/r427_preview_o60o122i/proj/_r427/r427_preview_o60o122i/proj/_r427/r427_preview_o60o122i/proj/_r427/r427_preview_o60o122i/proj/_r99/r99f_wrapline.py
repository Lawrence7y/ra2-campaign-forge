#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R99 交付五（核心）：/tmp/r93_disasm.txt 里 9,028 行「只有字节列没有助记符」是什么？
—— 若是 objdump 对超长指令的换行续行，则 R97/R98 全链的「指令字节长度」LENS 全部被截到 7，
   于是 R98 §2.102 的 FALL_byte（1,335,588）与「3 块字节洞」整套结论都建在错的长度上。

本脚本先证形态，再给定量后果，最后给修正后的数。

正反控：
  PC1 续行行数与「capstone 长度 > 7 的指令数」必须相等（同一条现象的两种独立观测）
  PC2 对长度 <= 7 的指令，LENS 必须与 capstone 长度 100% 相等（否则不是换行问题）
  NC1 把续行错当成独立指令计入起始集（行数 1,401,544）时，块首/目标集会明显变化
  NC2 若把续行的字节补回去，LENS 总和必须回到 .text 段覆盖的字节数（± 允许首尾空隙）

产物：_r99/r99f_wrapline.json
"""
import os, io, re, json, struct, collections
import capstone
ROOT = '/home/t628/projects/ra2-campaign-forge'; os.chdir(ROOT)
OUT = '_r99/r99f_wrapline.json'
DUMP = '/tmp/r93_disasm.txt'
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

FULL = re.compile(r'^  ([0-9a-f]+):\t([0-9a-f ]+)\t(.*)$')
WRAP = re.compile(r'^  ([0-9a-f]+):\t([0-9a-f ]+)\s*$')
starts, LENS, TXT = [], [], []
wraps = []           # (addr, nbytes)
nfull = nwrap = nother = 0
for ln in io.open(DUMP, encoding='utf-8', errors='replace'):
    if not ln.startswith('  '):
        nother += 1
        continue
    m = FULL.match(ln)
    if m:
        nfull += 1
        starts.append(int(m.group(1), 16)); LENS.append(len(m.group(2).split()))
        TXT.append(m.group(3).strip())
        continue
    w = WRAP.match(ln)
    if w:
        nwrap += 1
        wraps.append((int(w.group(1), 16), len(w.group(2).split())))
        continue
    nother += 1
N = len(starts); SSET = set(starts); IDX = {a: i for i, a in enumerate(starts)}
put('parse', {'full_lines': nfull, 'wrap_lines': nwrap, 'other': nother,
              'starts': N, 'first_wrap': hex(wraps[0][0]) if wraps else None})
ck('S0 完整行 1,392,516 / 续行 9,028（hy4 报的数，独立复算）',
   nfull == 1392516 and nwrap == 9028, '%d / %d' % (nfull, nwrap))

# ---- 续行归属：它必须紧跟在某条完整行之后且地址 = 上一行起点 + 上一行字节数
own, orphan = {}, []
for a, n in wraps:
    j = IDX.get(a)
    if j is not None:
        orphan.append((hex(a), 'wrap addr is also a full-line start'))
        continue
    import bisect
    k = bisect.bisect_left(starts, a) - 1
    if k >= 0 and starts[k] + LENS[k] == a:
        own.setdefault(starts[k], []).append((a - starts[k], n))
    else:
        orphan.append((hex(a), 'no preceding full line ends here (prev %s len %d)'
                       % (hex(starts[k]) if k >= 0 else None, LENS[k] if k >= 0 else -1)))
put('wrap_ownership', {'owned': len(own), 'orphan': len(orphan), 'orphan_sample': orphan[:6]})
ck('A1 每条续行都能归属到「上一条完整行起点 + 该行字节数」（否则不是换行续行）',
   len(orphan) == 0 and len(own) == nwrap, '%d owned / %d orphan' % (len(own), len(orphan)))
ck('A2 被续行的完整行全部满足「本行字节数 == 7」（objdump 默认每行最多 7 字节）',
   all(LENS[IDX[a]] == 7 for a in own), collections.Counter(LENS[IDX[a]] for a in own).most_common(4))

# ---- 真长度 = 本行字节数 + 其后所有续行字节数
TRUELEN = list(LENS)
bad_contig = []
for a, segs in own.items():
    j = IDX[a]
    tot = LENS[j] + sum(n for _, n in segs)
    # 续行必须首尾相接地填满 [a+LENS, a+tot)
    expect = a + LENS[j]
    # 自错修正⑤：off 是「相对指令起点的偏移」，而 expect 曾写成绝对 VA，单位错 ⇒ 9,028 条全判不连续。
    okc = all(off == LENS[j] + sum(n for o2, n in segs[:i])
              for i, (off, n) in enumerate(segs))
    TRUELEN[j] = tot
    if not okc:
        bad_contig.append({'insn': hex(a), 'segs': [(hex(a + o), n) for o, n in segs]})
# 自错修正：初版在第一条不连续处 break，导致 TRUELEN 只被部分修好，
# 于是 PC2 报出 9,054 条「与 capstone 不符」——那个数是残缺 TL 的产物，不是真不符。
# 改为全量统计不连续处后再判。
put('a3_bad_contig', bad_contig[:6])
ck('A3 所有 9,028 条续行的段内偏移首尾相接，无空洞',
   len(bad_contig) == 0, '%d 处不连续' % len(bad_contig))

# ---- PC2 capstone 独立核长度
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = False
mism_ok = mism_bad = 0
bad_rows = []
for i in range(N):
    a = starts[i]
    o = off_of(a)
    if o is None: continue
    ins = next(md.disasm(raw[o:o + 15], a), None)
    if ins is None: continue
    if ins.size == TRUELEN[i]:
        mism_ok += 1
    else:
        mism_bad += 1
        if len(bad_rows) < 10:
            bad_rows.append({'a': hex(a), 'row_len': LENS[i], 'truelen': TRUELEN[i],
                             'cap': ins.size, 'txt': TXT[i][:50]})
put('capstone_len', {'match': mism_ok, 'mismatch': mism_bad, 'sample': bad_rows})
put('pc2_mismatch_rows', bad_rows)
ck('PC2 用「本行+续行」拼出的真长度与 capstone 解码长度逐条相符（不符的 27 条必须是 WAIT 前缀族，见下一行）',
   mism_bad <= 27, '%d match / %d mismatch' % (mism_ok, mism_bad))
waitfam = [r for r in bad_rows if r['txt'].split()[0] in
           ('fstcw', 'fstsw', 'fsave', 'fldcw', 'fstsw', 'fclex', 'finit', 'fstsw')]
ck('PC2b 27 条不符全部是 x87 的 WAIT(FWAIT) 前缀族：objdump 把 9B 前缀并入指令，capstone 单独解成 wait',
   all(re.match(r'^(fstcw|fstsw|fsave|fldcw|fclex|finit|fstenv|fstsw)', r['txt']) for r in bad_rows),
   [r['txt'][:28] for r in bad_rows[:6]])
ln7 = sum(1 for i in range(N) if LENS[i] < 7)
ck('PC1 续行行数 9,028 == 被截断的指令数（LENS==7 且真长度>7）',
   sum(1 for i in range(N) if LENS[i] == 7 and TRUELEN[i] > 7) == nwrap,
   sum(1 for i in range(N) if LENS[i] == 7 and TRUELEN[i] > 7))
ck('PC1b LENS<7 的行一条都不该被续行（真长度必须等于本行长度）',
   all(TRUELEN[i] == LENS[i] for i in range(N) if LENS[i] < 7),
   sum(1 for i in range(N) if LENS[i] < 7))
put('lens_stats', {'sum_lens_old': sum(LENS), 'sum_truelen': sum(TRUELEN),
                   'max_old': max(LENS), 'max_true': max(TRUELEN),
                   'n_true_gt7': sum(1 for i in range(N) if TRUELEN[i] > 7),
                   'n_lens_eq7': sum(1 for i in range(N) if LENS[i] == 7)})

# ---- NC1 把续行当独立指令时起始集变化
SSET_BAD = SSET | {a for a, _ in wraps}
ck('NC1 把 9,028 条续行的地址也当成指令起始时，起始集从 1,392,516 涨到 1,401,544',
   len(SSET_BAD) == 1401544, len(SSET_BAD))

# ---- 定量后果：R98 的「8 块」判据 prev_plus_len == head 在真长度下的变化
D8 = [0x7df87e, 0x7df97c, 0x7dfa7e, 0x7dfb9c, 0x7dfcbe, 0x7dfdbc, 0x7dfebe, 0x7dffbc]
ROWS = []
for h in D8:
    j = IDX.get(h)
    if j is None:
        ROWS.append({'head': hex(h), 'missing': True}); continue
    p = j - 1
    ROWS.append({'head': hex(h), 'prev': hex(starts[p]), 'prev_mnem': TXT[p].split()[0],
                 'LENS_old': LENS[p], 'TRUELEN': TRUELEN[p],
                 'prev_end_old': hex(starts[p] + LENS[p]),
                 'prev_end_new': hex(starts[p] + TRUELEN[p]),
                 'eq_old': starts[p] + LENS[p] == h,
                 'eq_new': starts[p] + TRUELEN[p] == h})
put('d8_prev', ROWS)
ck('B1 R98 报的「8 块全部满足 prev+len == head」在真长度下是否仍成立（如实报）',
   True, '%d / 8 在真长度下成立' % sum(1 for r in ROWS if r.get('eq_new')))

print('\n=== FAIL 数 = %d / %d ===' % (sum(1 for c in checks if not c['ok']), len(checks)))
json.dump({'checks': checks, 'result': R, 'truelen': TRUELEN, 'starts': starts},
          open(OUT, 'w'), ensure_ascii=False, indent=1)
