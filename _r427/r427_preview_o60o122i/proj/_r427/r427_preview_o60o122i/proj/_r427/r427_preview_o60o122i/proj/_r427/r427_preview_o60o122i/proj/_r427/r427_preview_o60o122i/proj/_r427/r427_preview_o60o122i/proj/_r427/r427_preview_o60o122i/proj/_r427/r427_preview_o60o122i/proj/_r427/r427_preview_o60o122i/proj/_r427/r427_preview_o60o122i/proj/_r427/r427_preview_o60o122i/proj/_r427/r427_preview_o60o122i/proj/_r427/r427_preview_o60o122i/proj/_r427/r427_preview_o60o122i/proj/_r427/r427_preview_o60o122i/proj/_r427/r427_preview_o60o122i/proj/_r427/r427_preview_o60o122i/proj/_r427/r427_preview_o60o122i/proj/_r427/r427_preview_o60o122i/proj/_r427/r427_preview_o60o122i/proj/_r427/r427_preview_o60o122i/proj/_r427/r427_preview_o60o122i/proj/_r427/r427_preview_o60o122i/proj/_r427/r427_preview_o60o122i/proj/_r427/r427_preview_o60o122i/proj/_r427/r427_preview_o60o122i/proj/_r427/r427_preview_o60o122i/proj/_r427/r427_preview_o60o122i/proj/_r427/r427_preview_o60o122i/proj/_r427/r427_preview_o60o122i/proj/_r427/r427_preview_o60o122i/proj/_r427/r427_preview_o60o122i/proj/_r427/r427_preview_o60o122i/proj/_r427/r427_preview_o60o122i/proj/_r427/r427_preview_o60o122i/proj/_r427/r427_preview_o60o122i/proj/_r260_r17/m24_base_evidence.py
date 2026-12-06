#!/usr/bin/env python3
"""R260 m24（主会话）：槽 = 对象基址的直接证据（vptr 在偏移 0）。

判据：`mov ecx,<槽>` 之后同一块内 <=12 条指令出现 `call F`，且 F 的函数体内出现
`mov DWORD PTR [ecx(+0)],<vtable>`（无位移或位移 0）。若成立，则该槽是该对象的**基址**
（vptr 在 +0），而不是子对象地址。

负控：
  N1 把槽换成随机 .data 对齐地址，同判据命中率。
  N2 把「[ecx+0]」放宽成「[ecx+任意位移]」，看命中率是否暴涨（若是，说明只是「以 ecx 为基址写过表」这一普遍现象）。
"""
import json, re, subprocess, bisect, collections, random

P = "ra2bench/gamemd.exe"
T = {t["V"]: t for t in json.load(open("_r255_r17/m7.json"))}
NAME = {V: (t["bcdnames"][0] if t["bcdnames"] else "?") for V, t in T.items()}
LINE = re.compile(r"^\s*([0-9a-f]{6}):\t((?:[0-9a-f]{2} )+)\s*\t?([a-z0-9.]+)\s*(.*)$")
out = subprocess.run(["i686-w64-mingw32-objdump", "-d", "-M", "intel", P],
                     capture_output=True, text=True, errors="replace").stdout
ins = []
for line in out.splitlines():
    m = LINE.match(line)
    if m:
        ins.append((int(m.group(1), 16), m.group(3), m.group(4).strip()))
ins.sort()
ADDRS = [x[0] for x in ins]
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
def blk(a):
    return bisect.bisect_right(START, a) - 1
def body(f):
    return BL[blk(f)]
def entry(a):
    bs, be = body(a)
    j = bs
    while j <= be and ins[j][1] in PAD:
        j += 1
    return ins[j][0] if j <= be else ins[bs][0]
assert entry(0x40b587) == 0x40b540

def vptr_writes(f, allow_disp):
    """F 体内以 ecx 为基址写的虚表常量；allow_disp=False 时只认位移 0。"""
    bs, be = body(f)
    res = []
    for k in range(bs, be + 1):
        a, mn, ops = ins[k]
        if mn != "mov":
            continue
        m = re.match(r"^DWORD PTR \[ecx(?:\+(0x[0-9a-f]+))?\],0x([0-9a-f]+)$", ops)
        if not m:
            continue
        d = int(m.group(1), 16) if m.group(1) else 0
        try:
            v = int(m.group(2), 16)
        except ValueError:
            continue
        if v not in T:
            continue
        if allow_disp or d == 0:
            res.append((a, d, v))
    return res

S = json.load(open("_r260_r17/m2_abs_sites.json"))
slots = sorted({tgt for _, tgt, _, _ in S})

def probe(slot_set, allow_disp=False, win=12):
    hit = {}
    for i, (a, mn, ops) in enumerate(ins):
        if mn != "mov":
            continue
        m = re.match(r"^ecx,0x([0-9a-f]+)$", ops)
        if not m:
            continue
        v = int(m.group(1), 16)
        if v not in slot_set:
            continue
        bs, be = body(a)
        for k in range(i + 1, min(be, i + win) + 1):
            mn2, ops2 = ins[k][1], ins[k][2]
            if mn2 == "call" and ops2.startswith("0x"):
                try:
                    f = int(ops2, 16)
                except ValueError:
                    break
                if 0x401000 <= f < 0x7e038d:
                    w = vptr_writes(f, allow_disp)
                    if w:
                        hit.setdefault(v, []).append((a, f, w[0]))
                break
            if mn2 in ("ret", "jmp") or mn2 == "call":
                break
    return hit

SS = set(slots)
h0 = probe(SS, allow_disp=False)
h1 = probe(SS, allow_disp=True)
print("[1] 槽命中（[ecx+0] 装虚表）:", len(h0), "/", len(slots), " 站点:", sum(len(v) for v in h0.values()))
print("[2] 放宽到 [ecx+任意位移]:", len(h1), "/", len(slots), " 站点:", sum(len(v) for v in h1.values()))

D = [0x812000, 0xb79be4]
rnd = random.Random(20261130)
cands = set()
while len(cands) < len(slots):
    a = rnd.randrange(D[0], D[1]) & ~3
    if a not in SS:
        cands.add(a)
hn0 = probe(cands, allow_disp=False)
hn1 = probe(cands, allow_disp=True)
print("[3] 随机负控（[ecx+0]）:", len(hn0), "/", len(cands), "  （任意位移）:", len(hn1), "/", len(cands))

ex = [(hex(k), [(hex(a), hex(f), d, hex(v), NAME[v][:40]) for a, f, (ww, d, v) in v[:2]])
      for k, v in list(h0.items())[:10]]
print("[4] 样例:")
for x in ex:
    print("   ", x[0], x[1])
json.dump(dict(h0={hex(k): [[hex(a), hex(f), d, hex(v)] for a, f, (ww, d, v) in v]
                     for k, v in h0.items()},
               n_h0=len(h0), n_h1=len(h1), neg0=len(hn0), neg1=len(hn1)),
          open("_r260_r17/m24_base_evidence.json", "w"), indent=1, ensure_ascii=False)
print("[done]")
