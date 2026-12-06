#!/usr/bin/env python3
"""R260 m19（主会话）：为 5 个「只有清理写」的槽补构造证据 ——
判据：槽 S 被 `mov ecx,S` 传入某函数 F，F 体内出现 `mov DWORD PTR [ecx(+disp)],<V>` 且 V 是虚表。
这直接证明 F 是「以 S 为 this」的构造函数，且 S 的 vptr 在 F 里被设为 V。

自测：正例 0x87f7e8 -> call 0x5bda40 内含 mov [ecx],0x7e1964；
反例：随便一个不相关函数不应命中。
"""
import json, struct, re, subprocess, bisect, collections, pefile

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
def blk_of(a):
    return bisect.bisect_right(START, a) - 1
def entry(a):
    bs, be = BL[blk_of(a)]
    j = bs
    while j <= be and ins[j][1] in PAD:
        j += 1
    return ins[j][0] if j <= be else ins[bs][0]

assert entry(0x40b587) == 0x40b540, hex(entry(0x40b587))

def ctor_of_slot(S, maxscan=40):
    """找 mov ecx,S 后紧接着（同块内 <=maxscan 条、中间无 call）的 call，逐个检查其函数体。"""
    res = []
    for i, (a, mn, ops) in enumerate(ins):
        if mn != "mov":
            continue
        if ops.replace(" ", "") not in ("ecx,0x%x" % S,):
            continue
        bs, be = BL[blk_of(a)]
        for k in range(i + 1, min(be, i + maxscan) + 1):
            mn2, ops2 = ins[k][1], ins[k][2]
            if mn2 == "call" and ops2.startswith("0x"):
                try:
                    f = int(ops2, 16)
                except ValueError:
                    break
                if not (0x401000 <= f < 0x7e038d):
                    break
                res.append((a, k, f))
                break
            if mn2 in ("ret", "jmp") or mn2 == "call":
                break
    return res

def vptr_writes_in(f):
    """函数体内以 ecx 为基址的虚表常量写，返回 [(addr, disp, V)]"""
    bs, be = BL[blk_of(f)]
    out = []
    for k in range(bs, be + 1):
        a, mn, ops = ins[k]
        if mn != "mov":
            continue
        m = re.match(r"^DWORD PTR \[ecx(?:\+(0x[0-9a-f]+))?\],0x([0-9a-f]+)$", ops)
        if not m:
            continue
        try:
            v = int(m.group(2), 16)
        except ValueError:
            continue
        if v in T:
            out.append((a, int(m.group(1), 16) if m.group(1) else 0, v))
    return out

S = json.load(open("_r260_r17/m2_abs_sites.json"))
per = collections.defaultdict(list)
for site, tgt, V, nm in S:
    per[tgt].append((site, V))

M16 = {r["target"]: r for r in json.load(open("_r260_r17/m16_fnfix.json"))["rows"]}
only = [t for t, r in M16.items() if not r["ctor"]]
print("[0] cleanup-only slots:", only)
report = {}
for ts in only:
    t = int(ts, 16)
    cs = ctor_of_slot(t)
    found = []
    for (site, kidx, f) in cs[:6]:
        vw = vptr_writes_in(f)
        if vw:
            found.append(dict(from_site=hex(site), fn=hex(f),
                              writes=[[hex(a), d, hex(v), NAME[v]] for a, d, v in vw]))
    report[ts] = found
    print("\n[1] slot %s  ctor-candidates=%d  with-vptr-write=%d" % (ts, len(cs), len(found)))
    for (site, kidx, f) in cs[:4]:
        print("     site %s -> fn %s" % (hex(site), hex(f)))
    for x in found[:3]:
        print("     🎯 fn %s writes: %s" % (x["fn"], [(w[0], w[1], w[3][:40]) for w in x["writes"]]))

# 反例：随机函数不应命中
import random
rnd = random.Random(20261130)
rndf = [entry(rnd.randrange(0x401000, 0x7e0000)) for _ in range(200)]
hitc = sum(1 for f in rndf if vptr_writes_in(f))
print("\n[2] negative control: random 200 fn entries with ecx-relative vptr write:", hitc)
json.dump(dict(report=report, neg=hitc), open("_r260_r17/m19_ctor_ecx.json", "w"), indent=1, ensure_ascii=False)
print("[done]")
