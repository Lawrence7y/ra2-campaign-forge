#!/usr/bin/env python3
"""R259 m4：把 m3 的 L1（宿主成链）定稿成可与随机基率比较的定律，并做 2000 次抽取负控。

m3 发现：8 个「多宿主」组里有 2 个失败，原因都是 host == V（成员表自己出现在宿主位），
属判据把「成员对象自身的 ctor」误当宿主。本脚本排除 host == V 后重算，并给出：
  L1  多宿主组是否两两在 RTTI 基类闭包下可比（正结果）
  N1  同组大小、宿主换成随机表，2000 次抽取里有多少次「全组两两可比」（负控基线）
  L1b 单宿主组是空检验（组内无对），单独报告有多少组因此无信息量
  L4  每组宣告位移 disp 在同一 V 的不同组之间是否互不相同（成员槽位唯一性）
  N4  把同一 V 的两组合并（故意制造假组），L1 必须判违反（正控：说明判据不是恒真）

防 OOM：复用 m1 的 disasm_lite 分块扫描。
"""
import json, bisect, random, collections, sys, itertools

sys.path.insert(0, "_r259_r17")
from m1_signature import Image, scan, self_test, TABS, EXE, SEED  # noqa: E402

OUT = "_r259_r17/m4_chain_law2.json"
DRAWS = 2000


def main():
    self_test()
    img = Image(EXE)
    tabs = json.load(open(TABS))
    T = {t["V"] for t in tabs}
    mdisp = {t["V"]: set(t["md"]) for t in tabs}
    bcd = {t["V"]: t["bcdnames"] for t in tabs}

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

    def ctor_host(ea, reg):
        hs = [(e, i) for e, r, d, i in fn_stores[fn_of(ea)] if r == reg and d == 0]
        hs.sort()
        return hs[-1][1] if hs else None

    def cls(v):
        bs = bcd.get(v) or []
        return bs[0] if bs else ""

    def comparable(a, b):
        if a == b:
            return True
        na, nb = set(bcd.get(a, [])), set(bcd.get(b, []))
        return (cls(b) in na) or (cls(a) in nb)

    viol = [V for V, ss in by_table.items()
            if V in T and not {d for _, _, d in ss} <= mdisp.get(V, set())]

    groups = {}
    self_host_dropped = 0
    for V in viol:
        g = collections.defaultdict(set)
        for ea, reg, disp in by_table[V]:
            if disp == 0:
                continue
            h = ctor_host(ea, reg)
            if h is None:
                continue
            if h == V:
                self_host_dropped += 1
                continue
            g[disp].add(h)
        for disp, hs in g.items():
            groups[(V, disp)] = sorted(hs)

    multi = {k: v for k, v in groups.items() if len(v) > 1}
    single = {k: v for k, v in groups.items() if len(v) == 1}

    def all_chain(hs):
        return all(comparable(a, b) for a, b in itertools.combinations(hs, 2))

    l1_ok = sum(1 for hs in multi.values() if all_chain(hs))
    rnd = random.Random(SEED)
    pool = sorted(T)
    n1_pass = 0
    n1_group_pass = collections.Counter()
    for _ in range(DRAWS):
        for k, hs in multi.items():
            rs = [rnd.choice(pool) for _ in hs]
            if all_chain(rs):
                n1_pass += 1
                n1_group_pass[k] += 1

    # L4：同一 V 的不同 disp 组，宿主的类名不得重复（同一位移槽不得装两次不同成员）
    slot_reuse = collections.defaultdict(list)
    for (V, disp), hs in groups.items():
        for h in hs:
            slot_reuse[(h, disp)].append(V)
    slot_conflicts = {f"{hex(h)}@{disp}": [hex(x) for x in vs]
                      for (h, disp), vs in slot_reuse.items() if len(set(vs)) > 1}

    # N4：把同一 V 的两组强行合并，L1 必须判违反
    by_v = collections.defaultdict(list)
    for (V, disp), hs in groups.items():
        by_v[V].append((disp, hs))
    merge_tested = merge_viol = 0
    for V, lst in by_v.items():
        if len(lst) < 2:
            continue
        for (d1, h1), (d2, h2) in itertools.combinations(lst, 2):
            merge_tested += 1
            if not all_chain(sorted(set(h1) | set(h2))):
                merge_viol += 1

    rows = []
    for (V, disp), hs in sorted(multi.items()):
        rows.append(dict(V=hex(V), Vname=cls(V), disp=disp,
                         hosts=[hex(h) for h in hs], hostnames=[cls(h) for h in hs],
                         chain=all_chain(hs),
                         n1_draws_pass=n1_group_pass[(V, disp)]))
    res = dict(
        instrs=nins, stores=len(stores), viol_tables=len(viol),
        groups=len(groups), groups_multi=len(multi), groups_single=len(single),
        self_host_dropped=self_host_dropped,
        L1_multi_ok=l1_ok, L1_multi_tot=len(multi),
        L1_pct=round(100.0 * l1_ok / max(1, len(multi)), 2),
        N1_draws=DRAWS, N1_group_draws=DRAWS * len(multi), N1_pass=n1_pass,
        N1_pct=round(100.0 * n1_pass / max(1, DRAWS * len(multi)), 3),
        L4_slot_conflicts=slot_conflicts,
        N4_merge_tested=merge_tested, N4_merge_viol=merge_viol,
        N4_pct=round(100.0 * merge_viol / max(1, merge_tested), 2),
        seed=SEED,
    )
    json.dump(dict(metrics=res, multi=rows), open(OUT, "w"), indent=1)
    print(json.dumps(res, indent=1))
    for r in rows:
        print(r["V"], r["Vname"][:32], "disp", r["disp"], r["hostnames"], "chain", r["chain"],
              "n1pass", r["n1_draws_pass"])


if __name__ == "__main__":
    main()
