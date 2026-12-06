#!/usr/bin/env python3
"""R260 m22（主会话）：两个判据的交集/并集，检验结论对判据选择的敏感性。

判据 R（注册）：该写点所在函数被某个函数 atexit 注册（push <其入口> + call 0x7c978a）=> 清理函数。
判据 D（删除）：该写点所在函数体内含 call 0x7c8b3d（operator delete）=> 清理函数。

实测两者都漏：R 会漏「未注册的析构」（如 0x4e7e50 是注册的，但 0x753ab0 只有 D... 反之亦然），
D 会漏「不调用 operator delete 的析构」。因此给出四格：
  both   = 同时被两个判据判为清理
  R_only = 只有 R 判为清理
  D_only = 只有 D 判为清理
  neither= 两个都判为构造
然后对「构造写入口是否在 CRT 启动表」在两套并集下各算一遍，看结论是否稳定。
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
TEXT = [s for s in secs if s[0] == ".text"][0]
TV, TVSZ = TEXT[1], TEXT[2]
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
DEL, ATEXIT = 0x7c8b3d, 0x7c978a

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
def body(a):
    return BL[bisect.bisect_right(START, a) - 1]
def entry(a):
    bs, be = body(a)
    j = bs
    while j <= be and ins[j][1] in PAD:
        j += 1
    return ins[j][0] if j <= be else ins[bs][0]
assert entry(0x40b587) == 0x40b540
assert entry(0x40e191) == 0x40e110
assert 0x40b540 in TSET

# 注册集合
ENT = set()
_s = 0
for _i, (_a, _mn, _o) in enumerate(ins):
    if _mn.startswith("ret"):
        _j = _s
        while _j <= _i and ins[_j][1] in PAD:
            _j += 1
        if _j <= _i:
            ENT.add(ins[_j][0])
        _s = _i + 1
reg = collections.defaultdict(set)
for i, (a, mn, ops) in enumerate(ins):
    if mn != "call" or ops.strip() != hex(ATEXIT):
        continue
    bs, be = body(a)
    for j in range(i - 1, bs - 1, -1):
        b = ins[j]
        if b[1] in ("ret", "jmp"):
            break
        if b[1] == "push" and b[2].startswith("0x"):
            try:
                g = int(b[2], 16)
            except ValueError:
                continue
            if g in ENT:
                reg[g].add(entry(a))
print("[0] registered cleanup fns:", len(reg))
assert 0x40b540 in reg.get(0x40b5c0, set())
assert 0x40e110 in reg.get(0x40e1b0, set())

S = json.load(open("_r260_r17/m2_abs_sites.json"))
per = collections.defaultdict(list)
for site, tgt, V, nm in S:
    per[tgt].append((site, V))

def flags(a):
    bs, be = body(a)
    hasdel = any(ins[k][1] == "call" and ins[k][2].strip() == hex(DEL) for k in range(bs, be + 1))
    isreg = entry(a) in reg
    return hasdel, isreg

quad = collections.Counter()
rows = []
for tgt, lst in sorted(per.items()):
    lst.sort()
    kinds = []
    for site, V in lst:
        hd, ir = flags(site)
        k = "both" if (hd and ir) else "R_only" if ir else "D_only" if hd else "neither"
        quad[k] += 1
        kinds.append((site, V, k))
    # 判据 U1：清理 = both（严格）=> 构造 = 其余
    c1 = [(a, v) for a, v, k in kinds if k != "both"]
    # 判据 U2：清理 = R_only|both（只看注册）=> 构造 = D_only|neither
    c2 = [(a, v) for a, v, k in kinds if k in ("D_only", "neither")]
    # 判据 U3：清理 = D_only|both
    c3 = [(a, v) for a, v, k in kinds if k in ("R_only", "neither")]
    rows.append(dict(target=tgt, c1=c1, c2=c2, c3=c3))
print("[1] write-site quad (del,reg):", dict(quad), " total", sum(quad.values()))
for tag, key in (("U1 both=cleanup", "c1"), ("U2 registered=cleanup", "c2"), ("U3 del=cleanup", "c3")):
    n_ctor = sum(1 for r in rows if r[key])
    n_init = sum(1 for r in rows if r[key] and entry(r[key][-1][0]) in TSET)
    n_final = sum(1 for r in rows if r[key] and r[key][-1][1] in T)
    print("[2] %-22s slots with ctor write: %3d   ctor entry in init table: %3d   final vptr known: %3d"
          % (tag, n_ctor, n_init, n_final))
json.dump(dict(quad=dict(quad),
               u1=[sum(1 for r in rows if r["c1"]), sum(1 for r in rows if r["c1"] and entry(r["c1"][-1][0]) in TSET)],
               u2=[sum(1 for r in rows if r["c2"]), sum(1 for r in rows if r["c2"] and entry(r["c2"][-1][0]) in TSET)],
               u3=[sum(1 for r in rows if r["c3"]), sum(1 for r in rows if r["c3"] and entry(r["c3"][-1][0]) in TSET)]),
          open("_r260_r17/m22_union.json", "w"), indent=1)
print("[done]")
