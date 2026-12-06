#!/usr/bin/env python3
"""R260 m27（主会话 · 规则 D 校准审计 #861 的两条口径质疑）。

(1) 负控强度校准：`mov ecx,<addr>` 的基线密度。若 .data 内 4 对齐地址中只有极少数出现在
    「mov ecx,imm」立即数集合里，那么「随机 177 个 0 命中」的期望值本身就近 0 —— 该负控是弱证据。
    给出：.data 4 对齐地址总数、出现在 mov ecx,imm 中的 .data 地址数、期望命中数、
    以及「按表槽密度匹配」的随机抽样命中分布（1000 次）。
(2) 读取侧 457 vs 审计 560：把「无对 reg 的其他写」这一条去掉，看是否变成 560/136。
"""
import json, re, subprocess, bisect, collections, random

P = "ra2bench/gamemd.exe"
T = {t["V"]: t for t in json.load(open("_r255_r17/m7.json"))}
LINE = re.compile(r"^\s*([0-9a-f]{6}):\t((?:[0-9a-f]{2} )+)\s*\t?([a-z0-9.]+)\s*(.*)$")
out = subprocess.run(["i686-w64-mingw32-objdump", "-d", "-M", "intel", P],
                     capture_output=True, text=True, errors="replace").stdout
ins = []
for line in out.splitlines():
    m = LINE.match(line)
    if m:
        ins.append((int(m.group(1), 16), m.group(3), m.group(4).strip()))
ins.sort()
N = len(ins)
PAD = {"nop", "int3"}
BL = []
s = 0
for i in range(N):
    mn = ins[i][1]
    cut = -1
    if mn.startswith("ret"):
        cut = i
    elif mn == "jmp":
        k = i + 1
        c = 0
        while k < N and ins[k][1] in PAD:
            c += 1; k += 1
        if c >= 3:
            cut = i
    if cut >= 0:
        BL.append((s, cut)); s = cut + 1
if s < N:
    BL.append((s, N - 1))
START = [ins[a][0] for a, b in BL]
def body(a):
    return BL[bisect.bisect_right(START, a) - 1]

S = json.load(open("_r260_r17/m2_abs_sites.json"))
SS = {tgt for _, tgt, _, _ in S}
DATA = (0x812000, 0xb79be4)

# (1) 密度
ecximm = collections.Counter()
for a, mn, ops in ins:
    if mn != "mov":
        continue
    m = re.match(r"^ecx,0x([0-9a-f]+)$", ops)
    if m:
        ecximm[int(m.group(1), 16)] += 1
in_data = {k for k in ecximm if DATA[0] <= k < DATA[1]}
grid = len(range(DATA[0], DATA[1], 4))
print("[1] .data 4-aligned addresses:", grid)
print("    distinct .data addrs used as mov ecx,imm:", len(in_data))
print("    slots (177) vs that set: overlap", len(SS & in_data), "/", len(SS))
print("    expected random hits for 177 draws: %.2f" % (177.0 * len(in_data) / grid))
rnd = random.Random(20261130)
hits = []
for _ in range(1000):
    c = 0
    for _k in range(177):
        a = rnd.randrange(DATA[0], DATA[1]) & ~3
        if a in in_data:
            c += 1
    hits.append(c)
print("    1000-sample distribution of hits: max=%d mean=%.2f zeros=%.1f%%"
      % (max(hits), sum(hits) / len(hits), 100.0 * sum(1 for h in hits if h == 0) / len(hits)))
# 按槽密度匹配的更强负控：只抽「本批 177 槽的邻居（±0x2000）内的 4 对齐地址」
neigh = set()
for s in SS:
    for d in range(-0x2000, 0x2004, 4):
        a = (s + d) & ~3
        if DATA[0] <= a < DATA[1] and a not in SS:
            neigh.add(a)
neigh = sorted(neigh)
print("    neighbor pool size:", len(neigh))
rnd2 = random.Random(20261130)
h2 = []
for _ in range(1000):
    c = 0
    for _k in range(177):
        a = neigh[rnd2.randrange(len(neigh))]
        if a in in_data:
            c += 1
    h2.append(c)
print("    neighbor-matched control: max=%d mean=%.2f zeros=%.1f%%"
      % (max(h2), sum(h2) / len(h2), 100.0 * sum(1 for h in h2 if h == 0) / len(h2)))

# (2) 读取侧两种口径
calls = []
for i, (a, mn, ops) in enumerate(ins):
    if mn not in ("call", "jmp"):
        continue
    m = re.search(r"DWORD PTR \[(e[a-z]{2})(?:\+(0x[0-9a-f]+))?\]$", ops)
    if not m:
        continue
    calls.append((i, a, mn, m.group(1), int(m.group(2), 16) if m.group(2) else 0))
print("[2] indirect call/jmp [reg+disp] sites:", len(calls))

def strict(Tset, stop_on_write=True, win=24):
    hits = []
    for i, a, mn, rg, disp in calls:
        bs, be = body(a)
        for k in range(i - 1, max(bs - 1, i - win - 1), -1):
            mn2, ops2 = ins[k][1], ins[k][2]
            if mn2 == "call" or mn2.startswith("ret"):
                break
            m2 = re.match(r"^%s,DWORD PTR ds:0x([0-9a-f]+)$" % rg, ops2)
            if m2:
                if int(m2.group(1), 16) in Tset:
                    hits.append((a, int(m2.group(1), 16), disp, rg))
                break
            if stop_on_write and ops2.startswith(rg + ","):
                break
    return hits

a1 = strict(SS, True)
a2 = strict(SS, False)
print("[2a] with 'no other write to reg':", len(a1), "slots", len({h[1] for h in a1}),
      dict(collections.Counter(h[2] for h in a1).most_common(4)))
print("[2b] without that clause:", len(a2), "slots", len({h[1] for h in a2}),
      dict(collections.Counter(h[2] for h in a2).most_common(4)))
json.dump(dict(grid=grid, in_data=len(in_data), overlap=len(SS & in_data),
               rand_max=max(hits), neigh_max=max(h2),
               a1=[len(a1), len({h[1] for h in a1})],
               a2=[len(a2), len({h[1] for h in a2})]),
          open("_r260_r17/m27_calib.json", "w"), indent=1)
print("[done]")
