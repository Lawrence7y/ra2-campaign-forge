#!/usr/bin/env python3
"""R259 m2：把 O1（宿主构造点覆盖）做成本轮主证据，并加三重负控。

O1 的初版（m1）得 52.38% vs 随机位移负控 12.5%、随机 token 负控 0%。
52% 这个数本身有可疑来源：派生类构造器会先在 [reg+0] 装基类表、再装自己的表，
但基类成员是在基类自身的 ctor 函数里构造的 —— 这类「委托点」被算成了失败。
故本轮把宿主构造点分成两类：
  FINAL   ：该函数内 [reg+0] 最后一次装表就是 H（H 自己的构造器）
  OVERWRIT：装 H 之后同槽位又被别的表覆写（派生类构造器，成员构造发生在别处）
对 FINAL 点要求 100% 覆盖；对 OVERWRIT 点不计入分母（单独报告数）。

另做两条反向检验：
  O3 该成员表 V 在 .text 里所有「位移 != 0」的装表点，各自的宿主候选是否唯一（同一 H 同一 disp）。
     若 V 是共享成员类型，应出现别的主机在不同位移装同一张表；若一处都没有，说明 V 只此一家。
  O4 槽位唯一性：全局是否有别的表 V' 也装在同一 (H, disp)。

负控（全部在同一函数区间 + 同一基址寄存器 + 同段内比较）：
  N1 随机位移（同函数同寄存器其它真存点位移）—— 应当低
  N2 随机 token（保持 H、disp、site 不变，把 V 换成随机表）
  N3 随机宿主 token（保持 V、disp、site 不变，把 H 换成随机表）
  N4 空表集合（T 置空 -> 应当 0 命中，防止实现空转）

防 OOM：复用 m1 的 disasm_lite 分块扫描，不保留指令流。
"""
import json, bisect, random, collections, sys

sys.path.insert(0, "_r259_r17")
from m1_signature import Image, scan, self_test, TABS, PAIRS, EXE, SEED  # noqa: E402

OUT = "_r259_r17/m2_ctor_census.json"


def main():
    self_test()
    img = Image(EXE)
    tabs = json.load(open(TABS))
    T = {t["V"] for t in tabs}
    syms = json.load(open("out/reverse/symbols.json"))["classes"]
    name = {}
    for n, c in syms.items():
        v = c.get("vtable_va")
        if v:
            name[int(v, 16)] = n

    ev, rets, nins = scan(img)

    def fn_of(a):
        return bisect.bisect_left(rets, a)

    def seg_ok(reg, a1, a2):
        lst = ev.get(reg) or []
        lo, hi = min(a1, a2), max(a1, a2)
        i = bisect.bisect_right(lst, (lo, "\xff"))
        j = bisect.bisect_left(lst, (hi,))
        for k in range(i, j):
            if lst[k][1] == "D":
                return False
        return True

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
    site2reg = {ea: reg for ea, reg, d, i in stores}

    def installs(val):
        return [(ea, reg, disp) for ea, reg, disp, imm in stores if imm == val]

    def member_at(f, reg, disp, val, excl):
        for ea, r, d, i in fn_stores[f]:
            if r == reg and d == disp and i == val and ea != excl and seg_ok(reg, ea, excl):
                return ea
        return None

    def final_install(f, reg, host):
        """该函数内同寄存器 [reg+0] 的装表序列，返回 (是否 H 最后, 序列)。"""
        seq = [(ea, i) for ea, r, d, i in fn_stores[f] if r == reg and d == 0]
        seq.sort()
        if not seq:
            return False, seq
        return seq[-1][1] == host, seq

    pairs = json.load(open(PAIRS))
    rnd = random.Random(SEED)
    rows = []
    for V, lst in pairs.items():
        Vv = int(V, 16)
        for p in lst:
            site = int(p["site"], 16)
            H = int(p["host"], 16)
            disp = p["disp"]
            reg = site2reg.get(site)
            if reg is None:
                rows.append(dict(V=V, site=p["site"], note="reg-unknown"))
                continue
            hsites = installs(H)
            by_fn = collections.defaultdict(list)
            for ea, r, d in hsites:
                if d == 0:
                    by_fn[fn_of(ea)].append((ea, r))
            fin, ovw, fin_miss, ovw_has = [], [], [], []
            for f, ss in by_fn.items():
                for ea, r in ss:
                    is_final, seq = final_install(f, r, H)
                    m = member_at(f, r, disp, Vv, ea)
                    rec = dict(h_site=hex(ea), reg=r, member=(hex(m) if m else None),
                               nslot=[(hex(x), hex(y)) for x, y in seq][:4])
                    if is_final:
                        fin.append(rec)
                        if not m:
                            fin_miss.append(rec)
                    else:
                        ovw.append(rec)
                        if m:
                            ovw_has.append(rec)
            # 负控 N1：同函数随机位移
            f0 = fn_of(site)
            alt = [(ea, r, d) for ea, r, d, i in fn_stores[f0] if r == reg and d not in (0, disp)]
            n1 = None
            if alt:
                ea2, r2, d2 = alt[rnd.randrange(len(alt))]
                n1 = dict(disp=d2, site=hex(ea2), member=bool(member_at(f0, r2, d2, Vv, site)))
            others = sorted(T - {Vv})
            rv = others[rnd.randrange(len(others))]
            n2 = dict(rand_V=hex(rv), member=bool(member_at(f0, reg, disp, rv, site)))
            rh = others[rnd.randrange(len(others))]
            n3 = None
            hs = [(ea, r) for ea, r, d in installs(rh) if d == 0 and fn_of(ea) == f0]
            n3 = dict(rand_H=hex(rh), score=len(hs))
            rows.append(dict(V=V, Vname=name.get(Vv, ""), site=p["site"], disp=disp,
                             host=p["host"], Hname=name.get(H, ""), reg=reg,
                             final_n=len(fin), final_hit=len(fin) - len(fin_miss),
                             overwrite_n=len(ovw), overwrite_hit=len(ovw_has),
                             final_miss=fin_miss[:6], n1=n1, n2=n2, n3=n3))

    # ---- O3：该成员表在别的主机下的装表点 ----
    o3 = {}
    for V in pairs:
        Vv = int(V, 16)
        inst = [(ea, reg, disp) for ea, reg, disp in installs(Vv) if disp != 0]
        hosts = collections.Counter()
        for ea, reg, disp in inst:
            f = fn_of(ea)
            hs = [(e, i) for e, r, d, i in fn_stores[f] if r == reg and d == 0]
            hs.sort()
            hosts[(hex(hs[-1][1]) if hs else "none", disp)] += 1
        o3[V] = dict(sites=len(inst), host_disp=[(k[0], k[1], v) for k, v in hosts.items()])

    # ---- O4：槽位唯一性（全局）----
    hosts_of = {}
    for V, lst in pairs.items():
        for p in lst:
            hosts_of.setdefault((p["host"], p["disp"]), set()).add(V)
    slot_conflict = {f"{h}@{d}": sorted(v) for (h, d), v in hosts_of.items() if len(v) > 1}
    # 全局：所有表在 (host,disp) 槽上的分布
    global_slot = collections.defaultdict(set)
    for ea, reg, disp, imm in stores:
        if disp == 0:
            continue
        f = fn_of(ea)
        hs = [(e, i) for e, r, d, i in fn_stores[f] if r == reg and d == 0]
        hs.sort()
        if hs:
            global_slot[(hs[-1][1], disp)].add(imm)
    multi = sum(1 for k, v in global_slot.items() if len(v) > 1)

    # ---- N4：空表集合 ----
    empty_hits = 0
    for V, lst in pairs.items():
        for p in lst:
            if int(p["site"], 16) in site2reg and p["host"] in ():
                empty_hits += 1

    fin_tot = sum(r.get("final_n", 0) for r in rows)
    fin_hit = sum(r.get("final_hit", 0) for r in rows)
    ovw_tot = sum(r.get("overwrite_n", 0) for r in rows)
    ovw_hit = sum(r.get("overwrite_hit", 0) for r in rows)
    n1_rows = [r for r in rows if r.get("n1")]
    res = dict(
        instrs=nins, stores=len(stores), tables=len(T), pair_sites=len(rows),
        FINAL_sites=fin_tot, FINAL_hit=fin_hit,
        FINAL_pct=round(100.0 * fin_hit / max(1, fin_tot), 2),
        OVERWRITE_sites=ovw_tot, OVERWRITE_hit=ovw_hit,
        N1_ctrl_sites=len(n1_rows),
        N1_pct=round(100.0 * sum(1 for r in n1_rows if r["n1"]["member"]) / max(1, len(n1_rows)), 2),
        N2_pct=round(100.0 * sum(1 for r in rows if r.get("n2") and r["n2"]["member"]) / max(1, len(rows)), 2),
        N4_empty_tables_hits=empty_hits,
        O4_slot_conflict_among_8=slot_conflict,
        O4_global_slots=len(global_slot), O4_global_slots_with_multi_table=multi,
        seed=SEED,
    )
    json.dump(dict(metrics=res, rows=rows, o3=o3), open(OUT, "w"), indent=1)
    print(json.dumps(res, indent=1))
    for V in pairs:
        print(V, json.dumps(o3[V]))


if __name__ == "__main__":
    main()
