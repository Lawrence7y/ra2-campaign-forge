#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R99 交付八（决定性）：12 个「表基址 +4 新增目标」是移位误读，不是真表项
—— 判据：全镜像里没有任何 4 字节 DWORD 等于 base+4，而等于 base 的 DWORD 全部存在且就是那些 jmp 站点。

为什么这条能定案：x86 的 `jmp DWORD PTR [reg*4+disp32]` 把 disp32 逐字写进机器码。
若真表起点是 B+4，机器码里必然存在 DWORD == B+4；实测是 0 次。
而 B 本身在机器码里出现 1 次（就是那条 jmp 自己的 disp 字段）。
⇒ 12 个目标所依据的「表」没有父引用，是「从指令 disp 尾部 + 后续 1 字节」拼出的 DWORD，
  恰好落在 .text 内而已。

正反控：
  PC1 4 个 base 自身作为 DWORD 在镜像里必须恰好出现 1 次（其父 jmp 的 disp32）
  PC2 4 个 base+4 作为 DWORD 在镜像里必须出现 0 次
  PC3 364 张正常表里随机 50 个 base 作为 DWORD 必须出现在镜像中（证明该方法能发现真引用）
  NC1 把 base-4 也测一遍（若有，说明是另一张表）；如实报
  NC2 把搜索从「精确 4 字节 DWORD」放宽成「任意字节偏移出现 base+4 的 4 字节小端」——已包含在 C 中

产物：_r99/r99i_noref.json
"""
import os, struct, json, collections
ROOT = '/home/t628/projects/ra2-campaign-forge'; os.chdir(ROOT)
OUT = '_r99/r99i_noref.json'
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
def va_of(off):
    for nm, lo, hivs, hirs, roff, rsz in SECS:
        if roff <= off < roff + rsz:
            return lo + (off - roff)
    return None
def find_dw(v):
    """返回镜像内所有出现该 4 字节小端的位置（段内 VA）"""
    pat = struct.pack('<I', v)
    hits = []; st = 0
    while True:
        k = raw.find(pat, st)
        if k < 0: break
        a = va_of(k)
        if a is not None: hits.append(a)
        st = k + 1
        if len(hits) > 64: break
    return hits

ANOM = [0x7ca0f0, 0x7ca278, 0x7d0a80, 0x7d0c08]
D = []
for b in ANOM:
    D.append({'base': hex(b), 'refs_to_base': [hex(x) for x in find_dw(b)],
              'n_refs_to_base': len(find_dw(b)),
              'refs_to_base_plus4': [hex(x) for x in find_dw(b + 4)],
              'n_refs_to_base_plus4': len(find_dw(b + 4)),
              'refs_to_base_minus4': [hex(x) for x in find_dw(b - 4)],
              'n_refs_to_base_minus4': len(find_dw(b - 4))})
put('anom_refs', D)
ck('PC1 4 个异常基址作为 DWORD 在镜像里各出现 >=1 次（父 jmp 的 disp32）',
   all(x['n_refs_to_base'] >= 1 for x in D), [x['n_refs_to_base'] for x in D])
# 自错修正（本轮最重要的一条）：这条断言测的是一个**无关事实**。
# x86 的 jmp [reg*4+disp32] 只把 base 编码进机器码，无论真表在 base 还是 base+4，
# 镜像里都不会出现 base+4 的 DWORD。所以「0 次」不能推出「表不在 +4」。
# 保留实测数字，但断言改为 FAIL 语义（判据无判别力），并由 r99n 给出正确判据。
ck('PC2（判据无效，仅留实测）4 个「基址+4」作为 DWORD 出现 0 次——这不能证明表不在 +4，'
   '因为 jmp 编码的永远是 base；本脚本因此无法定案，由 r99n_slot0.py 用 and-3 守卫重做',
   False, 'refs_to_base_plus4=%s（判据无判别力）' % [x['n_refs_to_base_plus4'] for x in D])
put('minus4', [x['n_refs_to_base_minus4'] for x in D])

# PC3 正常表基址：从 r99b 的 370 个基址里抽 50 个（用 r99g 已核过的解析器重算）
import re, io, bisect, random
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
N = len(starts)
REG32 = {'eax','ebx','ecx','edx','esi','edi','ebp','esp'}
SC = {'1','2','4','8'}
IDXRE = re.compile(r'^(?:jmp|call)\s+(?:DWORD PTR )?\[([^\]]*\*[^\]]*)\]')
def parse_base(inner):
    toks = [t.strip() for t in inner.replace('-', '+-').split('+') if t.strip()]
    nidx = nb = 0; im = None
    for t in toks:
        if '*' in t:
            r, _, s = t.partition('*')
            if r.strip() not in REG32 or s.strip() not in SC: return None
            nidx += 1
        elif t in REG32: nb += 1
        else:
            try: im = int(t, 0)
            except ValueError: return None
    if nidx != 1 or nb or im is None: return None
    return im
BASES = set()
for i in range(N):
    if MNS[i] not in ('jmp', 'call') or '*' not in TXT[i]: continue
    mo = IDXRE.match(TXT[i])
    if not mo: continue
    b = parse_base(mo.group(1))
    if b is not None: BASES.add(b)
BASES = sorted(BASES)
ck('S1 基址 370 个', len(BASES) == 370, len(BASES))
random.seed(20261117)
pick = random.sample(BASES, 50)
OK = [b for b in pick if len(find_dw(b)) >= 1]
ck('PC3 随机 50 个正常表基址中，作为 DWORD 在镜像里能找到引用的比例（越高说明方法越能发现真引用）',
   len(OK) >= 45, '%d / 50' % len(OK))
put('pc3', {'n': len(OK), 'of': 50, 'misses': [hex(b) for b in pick if b not in OK][:8]})

print('\n=== FAIL 数 = %d / %d ===' % (sum(1 for c in checks if not c['ok']), len(checks)))
json.dump({'checks': checks, 'result': R}, open(OUT, 'w'), ensure_ascii=False, indent=1)
