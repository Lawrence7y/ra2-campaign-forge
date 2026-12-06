#!/usr/bin/env python3
"""R260 m20（主会话）：订正 m16 的「清理函数」判据，改用字节判据 D。

m16 用「该函数自身被某个函数 atexit 注册」当作清理函数的标志，实测反例：
0x40d1b0 既在函数体里装 vptr（0x87f7e8→0x7e1964、0x884d00→0x7e195c）与构造 4 个对象，
又被 0x40d190 注册成 atexit 目标 ⇒ m16 把这 5 个槽全打成「只有清理写」，是误判。

字节判据 D（清理写）：写点所在函数体内出现 `call 0x7c8b3d`（operator delete）。
这条是 MSVC 析构/删除路径的机器可判特征，且不依赖任何调用图推断。

输出：341 个写点按 D 的二分类、177 槽的 (构造写表, 清理写表)、以及槽内表序是否为派生→基类的降链。
自测见 assert。
"""
import json, struct, re, subprocess, bisect, collections, pefile

P = "ra2bench/gamemd.exe"
T = {t["V"]: t for t in json.load(open("_r255_r17/m7.json"))}
NAME = {V: (t["bcdnames"][0] if t["bcdnames"] else "?") for V, t in T.items()}
BCD = {V: set(t["bcdnames"] or []) for V, t in T.items()}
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
def blk(a):
    return bisect.bisect_right(START, a) - 1
def body(a):
    bs, be = BL[blk(a)]
    return bs, be
def entry(a):
    bs, be = body(a)
    j = bs
    while j <= be and ins[j][1] in PAD:
        j += 1
    return ins[j][0] if j <= be else ins[bs][0]

assert entry(0x40b587) == 0x40b540
assert entry(0x40e191) == 0x40e110
# 自测判据 D 的正例：0x40b5c0 体内有 call 0x7c8b3d
bs, be = body(0x40b630)
has = any(ins[k][1] == "call" and ins[k][2].strip() == hex(DEL) for k in range(bs, be + 1))
assert has, "0x40b5c0 应有 operator delete"
bs2, be2 = body(0x40b587)
has2 = any(ins[k][1] == "call" and ins[k][2].strip() == hex(DEL) for k in range(bs2, be2 + 1))
assert not has2, "0x40b540 不应有 operator delete"
print("[0] selftest ok (criterion D)")

S = json.load(open("_r260_r17/m2_abs_sites.json"))
per = collections.defaultdict(list)
for site, tgt, V, nm in S:
    per[tgt].append((site, V))

def has_del(a):
    bs, be = body(a)
    return any(ins[k][1] == "call" and ins[k][2].strip() == hex(DEL) for k in range(bs, be + 1))

rows = []
n_del = 0
for tgt, lst in sorted(per.items()):
    lst.sort()
    ctor, dtor = [], []
    for site, V in lst:
        if has_del(site):
            dtor.append((site, V)); n_del += 1
        else:
            ctor.append((site, V))
    rows.append(dict(target=hex(tgt), n=len(lst),
                     ctor=[[hex(a), hex(v), NAME[v]] for a, v in ctor],
                     dtor=[[hex(a), hex(v), NAME[v]] for a, v in dtor],
                     final=hex(ctor[-1][1]) if ctor else None,
                     final_name=NAME[ctor[-1][1]] if ctor else None))
    # 槽内降链检验：构造写里表序是否「派生 → 基类」
print("[1] writes in functions containing operator delete:", n_del, "/", 341)
print("[2] slots with ctor write:", sum(1 for r in rows if r["ctor"]),
      " ctor-only slot count:", sum(1 for r in rows if r["ctor"] and not r["dtor"]),
      " both:", sum(1 for r in rows if r["ctor"] and r["dtor"]),
      " dtor-only:", sum(1 for r in rows if not r["ctor"]))

# 槽内构造写方向（派生→基类 或 基类→派生）
dirs = collections.Counter()
for r in rows:
    if len(r["ctor"]) < 2:
        continue
    vs = [int(x[1], 16) for x in r["ctor"]]
    if len(set(vs)) == 1:
        dirs["same_table"] += 1; continue
    a, b = vs[0], vs[-1]
    if NAME[b] in BCD[a]:
        dirs["derived_then_base"] += 1
    elif NAME[a] in BCD[b]:
        dirs["base_then_derived"] += 1
    else:
        dirs["unrelated"] += 1
print("[3] multi-ctor-write slot direction:", dict(dirs))
# 清理写方向
dirs2 = collections.Counter()
for r in rows:
    if len(r["dtor"]) < 2:
        continue
    vs = [int(x[1], 16) for x in r["dtor"]]
    if len(set(vs)) == 1:
        dirs2["same_table"] += 1; continue
    a, b = vs[0], vs[-1]
    if NAME[b] in BCD[a]:
        dirs2["derived_then_base"] += 1
    elif NAME[a] in BCD[b]:
        dirs2["base_then_derived"] += 1
    else:
        dirs2["unrelated"] += 1
print("[4] multi-dtor-write slot direction:", dict(dirs2))
# 同一槽：构造写最后写的表 vs 清理写最后写的表，关系
rel = collections.Counter()
for r in rows:
    if not (r["ctor"] and r["dtor"]):
        continue
    c = int(r["ctor"][-1][1], 16); d = int(r["dtor"][-1][1], 16)
    if c == d:
        rel["same"] += 1
    elif NAME[d] in BCD[c]:
        rel["ctor_derived__dtor_base"] += 1
    elif NAME[c] in BCD[d]:
        rel["ctor_base__dtor_derived"] += 1
    else:
        rel["unrelated"] += 1
print("[5] final ctor table vs final dtor table:", dict(rel))
json.dump(dict(rows=rows, n_del=n_del, dirs=dict(dirs), dirs2=dict(dirs2), rel=dict(rel)),
          open("_r260_r17/m20_del_criterion.json", "w"), indent=1, ensure_ascii=False)
print("[done]")
