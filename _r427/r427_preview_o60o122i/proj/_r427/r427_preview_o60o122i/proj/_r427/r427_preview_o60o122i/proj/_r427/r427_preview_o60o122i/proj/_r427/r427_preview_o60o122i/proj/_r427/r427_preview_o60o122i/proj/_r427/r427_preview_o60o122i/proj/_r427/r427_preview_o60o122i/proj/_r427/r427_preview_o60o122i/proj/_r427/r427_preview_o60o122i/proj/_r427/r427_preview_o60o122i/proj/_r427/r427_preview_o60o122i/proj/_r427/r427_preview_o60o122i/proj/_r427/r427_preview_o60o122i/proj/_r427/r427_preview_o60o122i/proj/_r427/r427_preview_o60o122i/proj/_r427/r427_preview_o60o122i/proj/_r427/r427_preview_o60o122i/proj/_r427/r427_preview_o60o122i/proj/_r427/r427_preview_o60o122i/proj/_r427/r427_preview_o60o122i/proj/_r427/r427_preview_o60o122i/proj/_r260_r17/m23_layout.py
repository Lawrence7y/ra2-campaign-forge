#!/usr/bin/env python3
"""R260 m23（主会话）：结构证据 —— 静态对象的多重继承子对象 vptr 布局。

判据：若两个槽 S1、S2 (S2>S1) 由同一函数装表，且 S2-S1 == 其中一个表的 voff（RTTI COL 里记录的
子对象偏移），则这两个槽是**同一个静态对象的两个子对象 vptr**。
自测：正例 MouseClass 0x87f7e8 / 0x884d00（差 0x5518 = 21784 = 0x7e195c 的 voff）；
反例：voff=0 的表不能解释任何非零差值。
"""
import json, collections

T = {t["V"]: t for t in json.load(open("_r255_r17/m7.json"))}
NAME = {V: (t["bcdnames"][0] if t["bcdnames"] else "?") for V, t in T.items()}
M20 = json.load(open("_r260_r17/m20_del_criterion.json"))["rows"]

# 自测
assert T[0x7e195c]["voff"] == 21784, T[0x7e195c]["voff"]
assert 0x884d00 - 0x87f7e8 == 0x5518 == 21784
assert T[0x7e1964]["voff"] == 0
print("[0] selftest ok")

# 槽 -> 被写的表集合（全部 341 写点，不分构造/清理）
sites = collections.defaultdict(list)
for r in M20:
    t = int(r["target"], 16)
    for a, v, nm in r["ctor"] + r["dtor"]:
        sites[t].append((int(a, 16), int(v, 16)))
print("[1] slots:", len(sites))

# 按「同一写点函数」分组 —— 用 m21 的簇信息（同 ctor 函数），这里改用地址相邻 + 表 voff 自洽检验
ts = sorted(sites)
found = []
for i, s1 in enumerate(ts):
    for s2 in ts[i + 1:]:
        d = s2 - s1
        if d > 0x8000:
            break
        vs1 = {v for _, v in sites[s1]}
        vs2 = {v for _, v in sites[s2]}
        # 是否存在一对表 (v1 in vs1, v2 in vs2) 使 v2 或 v1 的 voff == d
        for v1 in vs1:
            for v2 in vs2:
                for v, other in ((v2, v1), (v1, v2)):
                    if T[v]["voff"] == d and d != 0:
                        found.append(dict(s1=hex(s1), s2=hex(s2), delta=d,
                                          v_at_s1=hex(v1), v_at_s2=hex(v2),
                                          off_table=hex(v), off_name=NAME[v],
                                          other_table=hex(other), other_name=NAME[other],
                                          same_class=(NAME[v1] == NAME[v2])))
print("[2] 槽对满足 delta == 某表的 voff 的组数:", len(found))
for f in found:
    print("   %s + 0x%x = %s | S1 装 %s | S2 装 %s | voff 表 %s (%s) | 同名类=%s"
          % (f["s1"], f["delta"], f["s2"], f["off_name"][:34], NAME[int(f["v_at_s2"], 16)][:34],
             f["off_table"], f["off_name"][:28], f["same_class"]))

# 反控：把表集合全换成随机表，看 delta==voff 的命中数
import random
rnd = random.Random(20261130)
pool = sorted(T)
hits = 0
for _ in range(len(found) * 20 or 20):
    s1 = ts[rnd.randrange(len(ts))]
    s2 = ts[rnd.randrange(len(ts))]
    if s2 <= s1 or s2 - s1 > 0x8000:
        continue
    v = pool[rnd.randrange(len(pool))]
    if T[v]["voff"] == s2 - s1 and s2 - s1 != 0:
        hits += 1
print("[3] 随机负控（随机槽对 + 随机表 voff 命中 delta）:", hits)
json.dump(dict(found=found, neg=hits), open("_r260_r17/m23_layout.json", "w"), indent=1, ensure_ascii=False)
print("[done]")
