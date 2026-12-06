#!/usr/bin/env python3
"""R260 m11（主会话）：用 _initterm 调用点给出的**精确表边界**重做静态全局对象定性，并做对象布局聚类。

确切证据（本脚本 [a] 段会重新打印）：
  0x7cbdd3 call 0x7cbed3  (initterm) 前 push 0x812000 / push 0x815da4  => 表1 = [0x812000, 0x815da4)
  0x7cbdc4 call 0x7cbed3                push 0x815da8 / push 0x815dbc  => 表2 = [0x815da8, 0x815dbc)
  0x7cbed3 体内: mov eax,[esi]; test eax,eax; je +2; call eax; add esi,4 => 逐个调用非零元素
因此「函数出现在表1/表2 里」== 「该函数在 CRT 启动时被调用」== 静态初始化。

输出：177 槽的静态性分类、对象布局聚类（同函数写的相邻槽构成一个全局对象的子对象布局）。
自测见 assert 段。"""
import json, struct, re, subprocess, bisect, collections, random, pefile

P = "ra2bench/gamemd.exe"; data = open(P, "rb").read()
pe = pefile.PE(P, fast_load=True); base = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b"\0").decode(errors="replace"), base + s.VirtualAddress,
         s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
TEXT = [s for s in secs if s[0] == ".text"][0]; TV, TVSZ = TEXT[1], TEXT[2]
def off(va):
    for n, v, vs, pr, rs in secs:
        if v <= va < v + vs:
            d = va - v
            if 0 <= d < rs: return pr + d
    return None
def dw(va):
    o = off(va)
    return None if o is None else struct.unpack("<I", data[o:o + 4])[0]

T1 = (0x812000, 0x815da4)
T2 = (0x815da8, 0x815dbc)
def tabset(t):
    s, e = t
    return {dw(a) for a in range(s, e, 4) if dw(a)}
S1, S2 = tabset(T1), tabset(T2)
S1.discard(0)
print("[a] table1 entries(非零):", len(S1), "range", hex(T1[0]), hex(T1[1]),
      "table2:", len(S2), hex(T2[0]), hex(T2[1]))
# 自测
assert dw(T1[0]) == 0, "table1 首元素应为 0（initterm 遇 0 跳过但仍计入）"
assert dw(T1[0] + 4) == 0x403ce0
assert len(S1) > 3000
assert 0x40b540 in S1        # 0x87f5d8/0x87f5f0 的 ctor
assert 0x40e1b0 not in S1    # CCINIClass 组（对照）
print("[a2] selftest ok: 0x40b540 in table1, 0x40e1b0 not")

m8 = {d["target"]: d for d in json.load(open("_r260_r17/m8_fix_fnstart.json"))["det"]}
M6 = {r["target"]: r for r in json.load(open("_r260_r17/m6_atexit_chain.json"))["rows"]}
NAME = {}
for t in json.load(open("_r255_r17/m7.json")):
    NAME["0x%x" % t["V"]] = (t["bcdnames"][0] if t["bcdnames"] else "?")

cats = collections.Counter(); rows = []
for tgt, d in m8.items():
    ctor = int(d["ctor"], 16)
    ins1 = ctor in S1
    ins2 = ctor in S2
    c = "T1" if ins1 else ("T2" if ins2 else "none")
    cats[c] += 1
    sites = M6[tgt]["sites"]
    rows.append(dict(target=tgt, ctor=hex(ctor), cls=c,
                     n_writes=len(sites),
                     tables=[s["name"] for s in sites],
                     Vs=[s["V"] for s in sites]))
print("[b] 177 槽静态初始化分类:", dict(cats), "=> in-table 合计",
      cats["T1"] + cats["T2"], "/", len(rows))
for r in rows:
    if r["cls"] == "none":
        print("   [none]", r["target"], r["ctor"], r["n_writes"], r["tables"])

# c) 对象布局聚类：同一 ctor 函数写的相邻槽 = 同一全局对象的子对象
byctor = collections.defaultdict(list)
for r in rows:
    byctor[r["ctor"]].append(r)
layouts = []
for ctor, lst in byctor.items():
    lst.sort(key=lambda x: int(x["target"], 16))
    cur = [lst[0]]
    for x in lst[1:]:
        if int(x["target"], 16) - int(cur[-1]["target"], 16) <= 0x40:
            cur.append(x)
        else:
            layouts.append((ctor, cur)); cur = [x]
    layouts.append((ctor, cur))
multi = [(c, l) for c, l in layouts if len(l) >= 2]
print("[c] ctor 分组 %d 个，其中含 >=2 槽的对象簇 %d 个：" % (len(byctor), len(multi)))
for c, l in sorted(multi, key=lambda x: -len(x[1]))[:12]:
    basev = int(l[0]["target"], 16)
    print("   ctor %s base 0x%x:" % (c, basev))
    for x in l:
        print("      +%-4d 0x%x  %s" % (int(x["target"], 16) - basev, int(x["target"], 16),
                                       x["tables"][-1][:64]))
# d) 单槽簇里 ctor 不在表的
json.dump(dict(cats=dict(cats), rows=rows,
               layouts=[[c, [[x["target"], x["tables"][-1]] for x in l]] for c, l in layouts]),
          open("_r260_r17/m11_initterm_exact.json", "w"), indent=1, ensure_ascii=False)
