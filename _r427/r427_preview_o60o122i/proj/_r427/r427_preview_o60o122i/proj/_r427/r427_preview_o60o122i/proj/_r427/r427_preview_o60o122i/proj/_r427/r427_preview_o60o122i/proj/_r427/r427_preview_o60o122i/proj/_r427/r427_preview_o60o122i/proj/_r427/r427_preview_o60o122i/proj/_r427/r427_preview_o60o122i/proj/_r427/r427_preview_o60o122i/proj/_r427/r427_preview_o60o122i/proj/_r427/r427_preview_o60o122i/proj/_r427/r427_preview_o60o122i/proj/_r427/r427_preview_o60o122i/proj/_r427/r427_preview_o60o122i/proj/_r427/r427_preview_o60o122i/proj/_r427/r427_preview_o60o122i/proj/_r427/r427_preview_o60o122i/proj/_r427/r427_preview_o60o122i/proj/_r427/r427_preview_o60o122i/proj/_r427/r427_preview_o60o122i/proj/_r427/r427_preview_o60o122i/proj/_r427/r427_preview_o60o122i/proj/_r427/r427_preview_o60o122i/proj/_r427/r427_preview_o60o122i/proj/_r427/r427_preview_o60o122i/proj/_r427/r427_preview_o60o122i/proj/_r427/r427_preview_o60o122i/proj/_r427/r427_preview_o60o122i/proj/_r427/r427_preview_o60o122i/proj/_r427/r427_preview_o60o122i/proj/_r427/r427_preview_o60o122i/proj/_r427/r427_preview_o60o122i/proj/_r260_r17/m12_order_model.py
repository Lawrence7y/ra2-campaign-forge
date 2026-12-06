#!/usr/bin/env python3
"""R260 m12（主会话）：把 m6 的写入序方向与「写入是否同函数」做列联表，检验模型
  M: 同一函数内多次写 = 构造序（基类表先、派生表后）；跨函数多次写 = 构造+析构（派生表先、基类表后）。
预测：same_fn 全为 base_then_derived，diff_fn 全为 derived_then_base。任何一格越界即模型被削。
自测见 assert。"""
import json, collections
T = {t["V"]: t for t in json.load(open("_r255_r17/m7.json"))}
NAME = {("0x%x" % V): (t["bcdnames"][0] if t["bcdnames"] else "?") for V, t in T.items()}
BCD = {("0x%x" % V): set(t["bcdnames"] or []) for V, t in T.items()}
# 自测：bcdnames 自含、且父子链断言
assert NAME["0x7e17cc"].startswith(".?AV?$DynamicVectorClass@PAVBombClass")
assert NAME["0x7e17ec"].startswith(".?AV?$VectorClass@PAVBombClass")
assert NAME["0x7e17ec"] in BCD["0x7e17cc"], "VectorClass<BombClass> 应是 DynamicVectorClass<BombClass> 的基类"
assert NAME["0x7e17cc"] not in BCD["0x7e17ec"]
rows = json.load(open("_r260_r17/m6_atexit_chain.json"))["rows"]
ct = collections.Counter(); det = []
for r in rows:
    sites = r["sites"]
    if len(sites) < 2:
        continue
    same_fn = len({s["fn"] for s in sites}) == 1
    vs = [s["V"] for s in sites]
    if vs[0] == vs[-1]:
        dirn = "same_table" if len(set(vs)) == 1 else "repeat"
    else:
        dirn = ("derived_then_base" if NAME[vs[-1]] in BCD[vs[0]]
                else "base_then_derived" if NAME[vs[0]] in BCD[vs[-1]] else "unrelated")
    ct[("same_fn" if same_fn else "diff_fn", dirn)] += 1
    det.append(dict(target=r["target"], same_fn=same_fn, dirn=dirn,
                    fns=[s["fn"] for s in sites],
                    names=[NAME[v] for v in vs]))
print("[1] 列联表 (写入函数数, 表序方向):")
for k, v in sorted(ct.items()):
    print("   ", k, v)
viol = [d for d in det if (d["same_fn"] and d["dirn"] != "base_then_derived")
        or (not d["same_fn"] and d["dirn"] != "derived_then_base")]
print("[2] 违反模型 M 的槽:", len(viol), "of", len(det))
for d in viol:
    print("   ", d["target"], "same_fn" if d["same_fn"] else "diff_fn", d["dirn"], d["fns"],
          [n[:52] for n in d["names"]])
json.dump(dict(ct={"%s/%s" % k: v for k, v in ct.items()}, det=det, viol=[d["target"] for d in viol]),
          open("_r260_r17/m12_order_model.json", "w"), indent=1, ensure_ascii=False)
