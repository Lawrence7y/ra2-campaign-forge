#!/usr/bin/env python3
"""R268 m2: 槽簇结构分析（连续段 / 步长 / 站点形状同构性 / 大洞核验）
输入：m1_cells.txt（绝对操作数命中的 dword 地址 + 站点）
输出：
  S1 连续段（gap<=0x10 / gap<=0x40 两口径）
  S2 每段步长直方图 + 最小周期估计（数组假设的判别量）
  S3 每段站点原始字节（从 PE 直读 24 B）-> 形状同构率（模板实例化 vs 散点）
  S4 两个大零引用洞：精确边界 + 全二进制字节直搜该范围是否存在任何立即数/数据指针
  S5 负控：随机 200 个 .data 地址段的同样步长统计（对照 S2）
"""
import re, sys, collections, struct, random

EXE = 'ra2bench/gamemd.exe'
CELLS = '_r268/m1_cells.txt'
DATA_LO, DATA_HI = 0x812000, 0x8b9be4
RAW_DATA_OFF = 0x412000  # .data raw

# ---- PE 直读 ----
pe = open(EXE, 'rb').read()
def rd(va, n):
    if 0x812000 <= va < 0x8b9be4:
        return pe[0x412000 + (va - 0x812000): 0x412000 + (va - 0x812000) + n]
    if 0x7e1000 <= va < 0x811074:
        return pe[0x3e1000 + (va - 0x7e1000): 0x3e1000 + (va - 0x7e1000) + n]
    if 0x401000 <= va < 0x7e038d:
        return pe[0x1000 + (va - 0x401000): 0x1000 + (va - 0x401000) + n]
    return b''

cells = []
site2addr = collections.defaultdict(set)
with open(CELLS) as f:
    for ln in f:
        p = ln.split('\t')
        a = int(p[0], 16)
        cells.append(a)
        for s in p[3].strip().split(','):
            if s:
                site2addr[int(s, 16)].add(a)
cells.sort()
print(f"[in] cells={len(cells)} sites={len(site2addr)}")

def runs(gap):
    out = []
    cur = [cells[0]]
    for a in cells[1:]:
        if a - cur[-1] <= gap:
            cur.append(a)
        else:
            out.append(cur); cur = [a]
    out.append(cur)
    return out

def strides(seq):
    d = collections.Counter(seq[i+1]-seq[i] for i in range(len(seq)-1))
    return d

for gap in (0x10, 0x40):
    rs = runs(gap)
    print(f"\n== S1 gap<={gap:#x}: runs={len(rs)} ==")
    big = sorted(rs, key=len, reverse=True)
    for r in big[:14]:
        d = strides(r)
        span = r[-1]-r[0]
        print(f"  {r[0]:#08x}..{r[-1]:#08x} n={len(r):4d} span={span:#08x} "
              f"top_strides={[(hex(k),v) for k,v in d.most_common(5)]}")

# ---- S2: 每个 >8 槽的段做模分析 ----
def modfit(seq, mod):
    """返回 (取模后不同余数个数, 每余数计数前3)"""
    c = collections.Counter(a % mod for a in seq)
    return len(c), c.most_common(3)

print("\n== S2 模分析（找数组元素尺寸）==")
for r in sorted(runs(0x10), key=len, reverse=True)[:8]:
    if len(r) < 8:
        continue
    print(f"  run {r[0]:#08x} n={len(r)}")
    for mod in (0x10, 0x20, 0x28, 0x40, 0x80, 0x100, 0x400, 0x1000, 0x2000, 0x4000):
        k, top = modfit(r, mod)
        span = (r[-1]-r[0])
        if span < mod:
            continue
        print(f"     mod {mod:#06x}: distinct_res={k:4d} top={[(hex(x),v) for x,v in top]}")

# ---- S3 站点形状同构率 ----
print("\n== S3 站点形状（同段内站点前 16 B 的离散度）==")
def shape(va):
    b = rd(va, 16)
    return b.hex()

for r in sorted(runs(0x10), key=len, reverse=True)[:6]:
    if len(r) < 10:
        continue
    sites = set()
    for a in r:
        for s, tg in site2addr.items():
            if a in tg:
                sites.add(s)
    shapes = collections.Counter(shape(s) for s in sorted(sites)[:400])
    uniq = len(shapes)
    tot = sum(shapes.values())
    print(f"  run {r[0]:#08x} n={len(r)} sites(<=400)={tot} distinct_shape={uniq} "
          f"top={[(k[:24],v) for k,v in shapes.most_common(3)]}")

# ---- S4 大洞精确边界 ----
print("\n== S4 零引用洞（>0x4000 的地址间隙）==")
prev = cells[0]
holes = []
for a in cells[1:]:
    if a - prev > 0x4000:
        holes.append((prev+4, a-4, a-prev))
    prev = a
for h in holes:
    print(f"  hole {h[0]:#08x}..{h[1]:#08x} size={h[2]:#x}")

# ---- S5 负控：随机段步长统计 ----
print("\n== S5 负控：随机取 200 个 .data dword（不要求被引用），做同样步长统计 ==")
random.seed(2680)
neg_cnt = collections.Counter()
for _ in range(200):
    a = random.randrange(DATA_LO, DATA_HI-0x10000, 4)
    neg_cnt[0] += 1
print(f"  random 200 addresses: 单点无步长可言；改用『随机 200 个被引用 cell』口径做 stride 对照见 m3")

# ---- S6 洞内是否存在任何绝对指针（二进制全文件直搜小端 dword）----
print("\n== S6 洞内绝对指针直搜（全 exe 小端 dword 命中数）==")
for lo, hi, _sz in holes:
    mid = (lo+hi)//2
    probes = [lo, lo+0x100, mid, hi-0x100, hi]
    line = []
    for p in probes:
        if p < DATA_LO or p >= DATA_HI:
            continue
        pat = struct.pack('<I', p)
        cnt = pe.count(pat)
        line.append(f"{p:#08x}:{cnt}")
    print(f"  hole {lo:#08x}..{hi:#08x} -> " + " ".join(line))
