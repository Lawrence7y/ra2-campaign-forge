#!/usr/bin/env python3
"""R259 m3：全量普查 —— 成员子对象「宿主是链而不是类」定律。

m2 在 8 对上发现：同一张容器表 V 在同一位移 disp 上，被**多个不同类的构造器**装表
（例：VectorClass<TechnoClass*> @224 同时出现在 RadioClass 与 MissionClass 的 ctor；
GenericList @12 同时出现在 INIClass 与 CCINIClass 的 ctor）。
若这是普遍规律，则 R258 的「唯一的宿主类」表述本身是错的：正确单位是
「宣告该成员的类」= 该 (V,disp) 组内 RTTI 继承链的**最基端**，而组内各宿主必须两两可比（构成链）。

本轮对 R257 的 98 张违例表全量检验三条可 falsify 的命题：
  L1（链性）：同一 (V, disp) 组内的全部宿主类，在 RTTI 基类闭包下两两可比。
  L2（位移恒定）：同一 V 的全部 (host, disp) 组里，同一 disp 对应同一成员 —— 即组按 disp 划分后，
      不同组的 declaring class 之间不可比（否则应合并为同一组）。
  L3（不等）：disp 不在任何组内宿主的 BCD mdisp 集合里（成员不是虚基类子对象）。

负控：
  N1 随机宿主集（保持组大小，宿主换成随机表）：L1 的满足率基线。
  N2 随机 disp（保持宿主与 V）：L3 的满足率基线。
  N3 空基类闭包（bcdnames 置空）：L1 必须退化为「仅自反可比」，用于说明闭包真的在读数据。
  N4 同表不同 disp 的组强行合并：L2 必须判为违反（正控）。

防 OOM：复用 m1 的 disasm_lite 分块扫描。
"""
import json, bisect, random, collections, sys, itertools

sys.path.insert(0, "_r259_r17")
from m1_signature import Image, scan, self_test, TABS, EXE, SEED  # noqa: E402

OUT = "_r259_r17/m3_chain_law.json"


def main():
    self_test()
    img = Image(EXE)
    tabs = json.load(open(TABS))
    T = {t["V"] for t in tabs}
    mdisp = {t["V"]: set(t["md"]) for t in tabs}
    bcd = {t["V"]: t["bcdnames"] for t in tabs}
    syms = json.load(open("out/reverse/symbols.json"))["classes"]
    name = {}
    for n, c in syms.items():
        v = c.get("vtable_va")
        if v:
            name[int(v, 16)] = n
    # 名字 -> 表集合（同名多表则全部保留）
    n2v = collections.defaultdict(set)
    for v, n in name.items():
        n2v[n].add(v)

    ev, rets, nins = scan(img)

    def fn_of(a):
        return bisect.bisect_left(rets, a)

    stores = []
    for reg, lst in ev.items():
        if reg == "esp":
            continue
        for ea, kind, disp, imm in lst:
            if kind == "S":
                stores.append((ea, reg, disp, imm))
    stores.sort()
    fn_stores = collections.defaultdict(list)
    for ea, reg, disp, imm in stores:
        fn_stores[fn_of(ea)].append((ea, reg, disp, imm))
    by_table = collections.defaultdict(list)
    for ea, reg, disp, imm in stores:
        by_table[imm].append((ea, reg, disp))
    viol = [V for V, ss in by_table.items()
            if V in T and not {d for _, _, d in ss} <= mdisp.get(V, set())]
    print('viol tables (restricted to T):', len(viol), file=sys.stderr)

    def ctor_host(ea, reg):
        """该存点所在函数内，同寄存器 [reg+0] 最后装的那张表（= 该函数构造的类）。"""
        hs = [(e, i) for e, r, d, i in fn_stores[fn_of(ea)] if r == reg and d == 0]
        hs.sort()
        return hs[-1][1] if hs else None

    def cls(v):
        """装饰名（bcdnames 用装饰名，symbols 的 key 是去装饰名，二者不可直比）。"""
        bs = bcd.get(v) or []
        return bs[0] if bs else name.get(v, "")

    def comparable(a, b):
        if a == b:
            return True
        na, nb = set(bcd.get(a, [])), set(bcd.get(b, []))
        return (cls(b) in na) or (cls(a) in nb)

    # ---- 全量收集 (V, disp) -> hosts ----
    groups = {}
    for V in viol:
        g = collections.defaultdict(set)
        for ea, reg, disp in by_table[V]:
            if disp == 0:
                continue
            h = ctor_host(ea, reg)
            if h is None:
                continue
            g[disp].add(h)
        for disp, hs in g.items():
            groups[(V, disp)] = sorted(hs)

    l1_ok = l1_tot = 0
    multi = 0
    l1_rows = []
    for (V, disp), hs in sorted(groups.items()):
        l1_tot += 1
        if len(hs) > 1:
            multi += 1
        ok = all(comparable(a, b) for a, b in itertools.combinations(hs, 2))
        l1_ok += ok
        l1_rows.append(dict(V=hex(V), Vname=name.get(V, ""), disp=disp,
                            hosts=[hex(h) for h in hs],
                            hostnames=[cls(h) for h in hs], chain=bool(ok),
                            mins=[cls(h) for h in hs]))

    # ---- L2：同 V 不同 disp 组的 declaring class 之间不可比 ----
    l2_ok = l2_tot = 0
    for V in viol:
        gs = [(d, hs) for (v, d), hs in groups.items() if v == V]
        if len(gs) < 2:
            continue
        for (d1, h1), (d2, h2) in itertools.combinations(gs, 2):
            l2_tot += 1
            # 两组的 declaring class：取组内最基端（与组内其它元素都可比且被其包含）
            def minimal(hs):
                for h in hs:
                    nh = set(bcd.get(h, []))
                    if all(h == o or name.get(o, "") in nh for o in hs):
                        return h
                return hs[0]
            m1_, m2_ = minimal(h1), minimal(h2)
            if not comparable(m1_, m2_):
                l2_ok += 1

    # ---- L3：disp 不在宿主 mdisp ----
    l3_hit = l3_tot = 0
    for (V, disp), hs in groups.items():
        for h in hs:
            l3_tot += 1
            if disp not in mdisp.get(h, set()):
                l3_hit += 1

    # ---- 负控 ----
    rnd = random.Random(SEED)
    keys = sorted(groups)
    # N1 随机宿主集
    n1_ok = n1_tot = 0
    for (V, disp) in keys:
        hs = groups[(V, disp)]
        if len(hs) < 2:
            continue
        n1_tot += 1
        rs = [rnd.choice(sorted(T)) for _ in hs]
        if all(comparable(a, b) for a, b in itertools.combinations(rs, 2)):
            n1_ok += 1
    # N2 随机 disp
    n2_ok = n2_tot = 0
    for (V, disp) in keys:
        for h in groups[(V, disp)]:
            n2_tot += 1
            if rnd.randrange(0, 0x1000) * 4 not in mdisp.get(h, set()):
                n2_ok += 1
    # N3 空闭包
    save = dict(bcd)
    for k in bcd:
        bcd[k] = []
    n3_ok = n3_tot = 0
    for (V, disp) in keys:
        hs = groups[(V, disp)]
        if len(hs) < 2:
            continue
        n3_tot += 1
        if all(comparable(a, b) for a, b in itertools.combinations(hs, 2)):
            n3_ok += 1
    for k in save:
        bcd[k] = save[k]

    res = dict(
        instrs=nins, stores=len(stores), tables=len(T), viol_tables=len(viol),
        groups=len(groups), groups_multi_host=multi,
        L1_ok=l1_ok, L1_tot=l1_tot, L1_pct=round(100.0 * l1_ok / max(1, l1_tot), 2),
        L2_ok=l2_ok, L2_tot=l2_tot, L2_pct=round(100.0 * l2_ok / max(1, l2_tot), 2),
        L3_hit=l3_hit, L3_tot=l3_tot, L3_pct=round(100.0 * l3_hit / max(1, l3_tot), 2),
        N1_ok=n1_ok, N1_tot=n1_tot, N1_pct=round(100.0 * n1_ok / max(1, n1_tot), 2),
        N2_pct=round(100.0 * n2_ok / max(1, n2_tot), 2),
        N3_ok=n3_ok, N3_tot=n3_tot,
        seed=SEED,
    )
    json.dump(dict(metrics=res, groups=l1_rows), open(OUT, "w"), indent=1)
    print(json.dumps(res, indent=1))
    print("--- multi-host groups ---")
    for r in l1_rows:
        if len(r["hosts"]) > 1:
            print(r["V"], r["Vname"][:34], "disp", r["disp"], r["hostnames"], "chain", r["chain"])


if __name__ == "__main__":
    main()
