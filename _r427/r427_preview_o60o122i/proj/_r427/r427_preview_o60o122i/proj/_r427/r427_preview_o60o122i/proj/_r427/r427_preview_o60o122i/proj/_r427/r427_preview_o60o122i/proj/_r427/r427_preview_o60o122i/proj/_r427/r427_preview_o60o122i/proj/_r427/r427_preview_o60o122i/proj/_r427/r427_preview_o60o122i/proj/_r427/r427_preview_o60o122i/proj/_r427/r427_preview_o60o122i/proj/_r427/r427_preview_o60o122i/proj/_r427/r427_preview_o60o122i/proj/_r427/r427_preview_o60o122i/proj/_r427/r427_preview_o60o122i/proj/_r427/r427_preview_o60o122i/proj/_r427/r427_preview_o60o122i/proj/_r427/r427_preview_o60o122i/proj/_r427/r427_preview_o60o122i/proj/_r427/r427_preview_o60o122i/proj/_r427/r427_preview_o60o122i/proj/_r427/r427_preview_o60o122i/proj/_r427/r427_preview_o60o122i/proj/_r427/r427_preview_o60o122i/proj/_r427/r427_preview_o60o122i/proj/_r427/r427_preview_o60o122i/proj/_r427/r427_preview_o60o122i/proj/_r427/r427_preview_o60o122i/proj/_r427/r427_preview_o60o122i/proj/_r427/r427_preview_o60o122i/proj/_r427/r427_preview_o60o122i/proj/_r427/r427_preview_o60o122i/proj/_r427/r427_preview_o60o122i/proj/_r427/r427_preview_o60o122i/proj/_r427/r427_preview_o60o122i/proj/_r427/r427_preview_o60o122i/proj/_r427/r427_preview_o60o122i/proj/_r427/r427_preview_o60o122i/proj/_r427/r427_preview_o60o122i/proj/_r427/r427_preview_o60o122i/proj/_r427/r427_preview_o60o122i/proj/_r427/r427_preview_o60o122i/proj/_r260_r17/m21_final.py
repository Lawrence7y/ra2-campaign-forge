#!/usr/bin/env python3
"""R260 m21（主会话）：收口数字 —— 用判据 D（函数体内含 call 0x7c8b3d = operator delete）分构造写/清理写，
给出 177 槽的最终定性：
  S1 构造写入口在 CRT 启动表 [0x812000,0x815da4)∪[0x815da8,0x815dbc) 内的槽数
  S2 启动期 vptr（最后一次构造写装上的表）落在 1214 张虚表集合内的槽数
  S3 该路径当 this 使用的槽数（mov ecx,<slot>）与站点数
  S4 按构造函数聚合的静态对象簇（同函数写的槽、地址间隔 <=0x40 归一个对象）
自测见 assert。
"""
import json, struct, re, subprocess, bisect, collections, pefile

P = "ra2bench/gamemd.exe"
data = open(P, "rb").read()
pe = pefile.PE(P, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b"\0").decode(errors="replace"), base + s.VirtualAddress,
         s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData)
        for s in pe.sections]
def off(va):
    for n, v, vs, pr, rs in secs:
        if v <= va < v + vs:
            d = va - v
            if 0 <= d < rs:
                return pr + d
    return None
def dw(va):
    o = off(va)
    return None if o is None else struct.unpack("<I", data[o:o + 4])[0]

T = {t["V"]: t for t in json.load(open("_r255_r17/m7.json"))}
NAME = {V: (t["bcdnames"][0] if t["bcdnames"] else "?") for V, t in T.items()}
TSET = ({dw(a) for a in range(0x812000, 0x815da4, 4)} |
        {dw(a) for a in range(0x815da8, 0x815dbc, 4)}) - {0}
DEL = 0x7c8b3d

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
            c += 1
            k += 1
        if c >= 3:
            cut = i
    if cut >= 0:
        BL.append((s, cut))
        s = cut + 1
if s < N:
    BL.append((s, N - 1))
START = [ins[a][0] for a, b in BL]
def body(a):
    i = bisect.bisect_right(START, a) - 1
    return BL[i]
def entry(a):
    bs, be = body(a)
    j = bs
    while j <= be and ins[j][1] in PAD:
        j += 1
    return ins[j][0] if j <= be else ins[bs][0]

assert entry(0x40b587) == 0x40b540
assert 0x40b540 in TSET
assert entry(0x40e191) == 0x40e110

S = json.load(open("_r260_r17/m2_abs_sites.json"))
per = collections.defaultdict(list)
for site, tgt, V, nm in S:
    per[tgt].append((site, V))

def has_del(a):
    bs, be = body(a)
    return any(ins[k][1] == "call" and ins[k][2].strip() == hex(DEL) for k in range(bs, be + 1))

rows = []
for tgt, lst in sorted(per.items()):
    lst.sort()
    ctor = [(a, v) for a, v in lst if not has_del(a)]
    dtor = [(a, v) for a, v in lst if has_del(a)]
    rows.append(dict(target=tgt, ctor=ctor, dtor=dtor,
                     ctor_entry=entry(ctor[-1][0]) if ctor else None,
                     final=ctor[-1][1] if ctor else None))

s1 = [r for r in rows if r["ctor_entry"] in TSET]
s2 = [r for r in rows if r["final"] in T]
print("[S1] slots whose LAST ctor write sits in a fn listed in the CRT init tables:", len(s1), "/", len(rows))
print("[S2] startup vptr is a known vtable:", len(s2), "/", len(rows))
miss1 = [r for r in rows if r["ctor"] and r["ctor_entry"] not in TSET]
print("[S1b] ctor present but entry NOT in init table:", len(miss1))
for r in miss1:
    print("     ", hex(r["target"]), hex(r["ctor_entry"]), NAME[r["final"]][:52])

# S3 this 使用
this_sites = collections.defaultdict(list)
for a, mn, ops in ins:
    if mn != "mov":
        continue
    m = re.match(r"^ecx,0x([0-9a-f]+)$", ops)
    if not m:
        continue
    v = int(m.group(1), 16)
    if v in per:
        this_sites[v].append(a)
print("[S3] slots used as this:", len(this_sites), "/", len(rows),
      " sites:", sum(len(v) for v in this_sites.values()))

# S4 对象簇
byfn = collections.defaultdict(list)
for r in rows:
    if r["ctor"]:
        byfn[r["ctor_entry"]].append(r)
clusters = []
for f, lst in byfn.items():
    lst.sort(key=lambda x: x["target"])
    cur = [lst[0]]
    for x in lst[1:]:
        if x["target"] - cur[-1]["target"] <= 0x40:
            cur.append(x)
        else:
            clusters.append((f, cur)); cur = [x]
    clusters.append((f, cur))
big = [(f, c) for f, c in clusters if len(c) >= 2]
print("[S4] ctor functions:", len(byfn), " object clusters:", len(clusters),
      " clusters with >=2 slots:", len(big))
for f, c in sorted(big, key=lambda x: -len(x[1]))[:10]:
    b0 = c[0]["target"]
    print("     fn %s base 0x%x: %s" % (hex(f), b0,
          [(("+%d" % (x["target"] - b0)), NAME[x["final"]][:40]) for x in c]))
json.dump(dict(s1=len(s1), s2=len(s2), s3=len(this_sites),
               s3_sites=sum(len(v) for v in this_sites.values()),
               clusters=[[hex(f), [[hex(x["target"]), NAME[x["final"]]] for x in c]] for f, c in clusters],
               miss1=[[hex(r["target"]), hex(r["ctor_entry"])] for r in miss1]),
          open("_r260_r17/m21_final.json", "w"), indent=1, ensure_ascii=False)
print("[done]")
