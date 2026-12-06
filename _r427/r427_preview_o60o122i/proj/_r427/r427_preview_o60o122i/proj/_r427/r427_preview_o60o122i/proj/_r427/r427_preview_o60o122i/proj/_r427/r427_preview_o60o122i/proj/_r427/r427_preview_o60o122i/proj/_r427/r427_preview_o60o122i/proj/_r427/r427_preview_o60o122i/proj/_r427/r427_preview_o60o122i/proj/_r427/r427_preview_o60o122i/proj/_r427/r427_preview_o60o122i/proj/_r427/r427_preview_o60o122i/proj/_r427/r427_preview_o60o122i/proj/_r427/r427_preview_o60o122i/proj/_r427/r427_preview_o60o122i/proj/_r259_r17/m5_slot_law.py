#!/usr/bin/env python3
"""R259 m5：把 m4 的 25 条槽位冲突定性 —— 槽位唯一性定律的第一版。

m4 发现同一 (host, disp) 槽被两张不同表占用 25 处。逐条看名字后有两种可能：
  (a) 同族不同模板实参：DynamicVectorClass<T> / VectorClass<T> / TypeList<T> 三兄弟，
      它们的 ctor 都会先装本类表再装基类表，于是同一 this 的同一槽位上先后出现两张表。
      这类不是「两个成员抢一个槽」，而是同一成员的**同一对象的两张视图表**。
  (b) 真冲突：两张无关类型的表抢同一槽。
本脚本按「装饰名去掉模板前缀后的共同原型」给每条冲突分类，并给出 (a)/(b) 计数。
负控：把表名随机置换 2000 次，看 (a) 类的比例是否显著下降（若随机也能高比例归为同族，则分类器空转）。

防 OOM：不反汇编，只读 m4 的槽位表 + m7.json。
"""
import json, random, re, collections, sys

TABS = "_r255_r17/m7.json"
M4 = "_r259_r17/m4_chain_law2.json"
OUT = "_r259_r17/m5_slot_law.json"
SEED = 20261130

FAM = ("DynamicVectorClass", "VectorClass", "TypeList", "List", "GenericList")


def undec(n):
    """去装饰：.?AV?$DynamicVectorClass@PAVCellClass@@@@ -> DynamicVectorClass@PAVCellClass"""
    n = n.strip()
    if n.startswith(".?A"):
        n = n[4:]
    if n.startswith("?$"):
        n = n[2:]
    while n.endswith("@"):
        n = n[:-1]
    return n


def proto(n):
    u = undec(n)
    head = u.split("@", 1)[0]
    return head


def targ(n):
    u = undec(n)
    return u.split("@", 1)[1] if "@" in u else ""


def same_family(a, b):
    """同族：两者原型都在容器三兄弟里，且模板实参完全相同。"""
    pa, pb = proto(a), proto(b)
    return pa in FAM and pb in FAM and targ(a) == targ(b)


def self_test():
    # 正控 5
    assert proto(".?AV?$DynamicVectorClass@PAVCellClass@@@@") == "DynamicVectorClass"
    assert proto(".?AV?$VectorClass@PAVCellClass@@@@") == "VectorClass"
    assert same_family(".?AV?$DynamicVectorClass@PAVCellClass@@@@", ".?AV?$VectorClass@PAVCellClass@@@@")
    assert proto(".?AVGenericList@@") == "GenericList"
    assert undec(".?AVRadioClass@@") == "RadioClass"
    # 反控 5：不相关的两族不得判同族
    assert not same_family(".?AVRadioClass@@", ".?AVMissionClass@@")
    assert same_family(".?AV?$VectorClass@PAVTechnoClass@@@@", ".?AV?$DynamicVectorClass@PAVTechnoClass@@@@")
    assert not same_family(".?AV?$VectorClass@PAVTechnoClass@@@@", ".?AV?$VectorClass@PAVCellClass@@@@")
    assert not same_family(".?AVINIClass@@", ".?AVGenericList@@")
    assert proto("") == ""
    return True


def main():
    self_test()
    T = {t["V"]: t for t in json.load(open(TABS))}

    def chain_rel(a, b):
        """基/派生关系：a 的类名出现在 b 的 BCD 链里，或反之（同族不同层次）。"""
        na = T[a]["bcdnames"][0]
        nb = T[b]["bcdnames"][0]
        return (na in T[b]["bcdnames"]) or (nb in T[a]["bcdnames"])
    m4 = json.load(open(M4))["metrics"]
    conf = m4["L4_slot_conflicts"]
    rows = []
    for slot, vs in sorted(conf.items()):
        vs_i = [int(v, 16) for v in vs]
        names = [T[v]["bcdnames"][0] for v in vs_i]
        fam = all(same_family(a, b) for a, b in zip(names, names[1:]))
        rel = all(chain_rel(a, b) for a, b in zip(vs_i, vs_i[1:]))
        rows.append(dict(slot=slot, tables=vs, names=names, protos=[proto(n) for n in names],
                         same_family=bool(fam), chain_rel=bool(rel),
                         explained=bool(fam or rel)))
    fam_n = sum(1 for r in rows if r["same_family"])
    rel_n = sum(1 for r in rows if r["chain_rel"])
    exp_n = sum(1 for r in rows if r["explained"])
    # 负控：随机置换表身份
    rnd = random.Random(SEED)
    pool = sorted(T)
    ctrl = 0
    DRAWS = 2000
    for _ in range(DRAWS):
        ok = 0
        for r in rows:
            k = len(r["tables"])
            vs = [rnd.choice(pool) for _ in range(k)]
            names = [T[v]["bcdnames"][0] for v in vs]
            if k >= 2 and (all(same_family(a, b) for a, b in zip(names, names[1:]))
                           or all(chain_rel(a, b) for a, b in zip(vs, vs[1:]))):
                ok += 1
        ctrl += ok
    res = dict(conflicts=len(rows), same_family=fam_n,
               same_family_pct=round(100.0 * fam_n / max(1, len(rows)), 2),
               chain_rel=rel_n, explained=exp_n,
               explained_pct=round(100.0 * exp_n / max(1, len(rows)), 2),
               true_conflict=len(rows) - exp_n,
               N1_draws=DRAWS, N1_slots_hit=ctrl,
               N1_pct=round(100.0 * ctrl / max(1, DRAWS * len(rows)), 3),
               seed=SEED)
    json.dump(dict(metrics=res, rows=rows), open(OUT, "w"), indent=1)
    print(json.dumps(res, indent=1))
    for r in rows:
        if not r["explained"]:
            print("TRUE-CONFLICT", r["slot"], r["names"])


if __name__ == "__main__":
    main()
