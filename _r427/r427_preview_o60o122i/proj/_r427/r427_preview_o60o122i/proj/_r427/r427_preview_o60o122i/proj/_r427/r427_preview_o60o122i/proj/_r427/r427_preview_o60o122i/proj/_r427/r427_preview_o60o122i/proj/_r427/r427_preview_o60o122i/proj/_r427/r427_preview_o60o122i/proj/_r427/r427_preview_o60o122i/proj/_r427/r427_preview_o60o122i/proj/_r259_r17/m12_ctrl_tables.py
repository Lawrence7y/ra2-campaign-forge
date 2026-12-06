#!/usr/bin/env python3
"""R259 m12（规则 D）：把执行卡 A 的"token 随机负控 77.55%"按**表级**口径复算，
并与 m6 的**站点级**口径并列，说明两个百分比不是同一单位。

口径：
  site 级 = 全部违例表非零存点中，随机 token 下仍能找到 disp0 宿主存点的比例
  table 级 = 98 张违例表中，至少有一个非零存点能找到随机 token 宿主的表所占比例（卡 A 口径）
三个 seed 各跑一遍；同时给出真 token 的同口径结果作对照。
"""
import json, re, subprocess, collections, bisect, random

TABS = "_r255_r17/m7.json"
OUT = "_r259_r17/m12_ctrl_tables.json"
SEEDS = [20261117, 31415926, 987654321]
LINE = re.compile(r"^\s*([0-9a-f]{6}):\t((?:[0-9a-f]{2} )+)\s*\t?([a-z0-9.]+)\s*(.*)$")


def mem_base(op):
    o = op.strip().replace("DWORD PTR", "").strip()
    if not (o.startswith("[") and o.endswith("]")):
        return None
    m = re.match(r"^(e[a-z]{2})(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?$", o[1:-1].strip())
    if not m:
        return None
    d = 0
    if m.group(3):
        d = int(m.group(3), 16) if m.group(3).startswith("0x") else int(m.group(3))
        if m.group(2) == "-":
            d = -d
    return m.group(1), d


def main():
    T = {t["V"]: t for t in json.load(open(TABS))}
    mdisp = {V: set(t["md"]) for V, t in T.items()}
    out = subprocess.run(["i686-w64-mingw32-objdump", "-d", "-M", "intel", "ra2bench/gamemd.exe"],
                         capture_output=True, text=True, errors="replace").stdout
    ev = collections.defaultdict(list)
    rets = []
    for line in out.splitlines():
        m = LINE.match(line)
        if not m:
            continue
        a, mn, ops = int(m.group(1), 16), m.group(3), m.group(4).strip()
        if mn.startswith("ret"):
            rets.append(a)
            continue
        if not ops:
            continue
        dst, _, src = ops.partition(",")
        mb = mem_base(dst)
        if mb is not None:
            s = src.strip()
            if s.startswith("0x"):
                try:
                    ev[mb[0]].append((a, "S", mb[1], int(s, 16)))
                except ValueError:
                    pass
            continue
        d = dst.replace("DWORD PTR", "").strip()
        if re.match(r"^e(ax|bx|cx|dx|si|di|bp|sp)$", d):
            ev[d].append((a, "D", 0, 0))
    rets.sort()

    def fn_of(a):
        return bisect.bisect_left(rets, a)

    def seg_ok(reg, a1, a2):
        lo, hi = min(a1, a2), max(a1, a2)
        for ea, k, _, _ in ev.get(reg) or []:
            if k == "D" and lo <= ea < hi:
                return False
        return True

    stores = [(ea, reg, d, i) for reg, lst in ev.items() if reg != "esp"
              for ea, k, d, i in lst if k == "S"]
    stores.sort()
    by_table = collections.defaultdict(list)
    for ea, reg, d, i in stores:
        by_table[i].append((ea, reg, d))
    viol = [V for V, ss in by_table.items()
            if V in T and not {d for _, _, d in ss} <= mdisp[V]]

    def has_host(site, reg, V):
        f = fn_of(site)
        for ea, k, d, i in ev.get(reg) or []:
            if k != "S" or d != 0 or i == V or i not in T:
                continue
            if fn_of(ea) == f and seg_ok(reg, ea, site):
                return True
        return False

    real_site = real_tab = 0
    real_tot = 0
    for V in viol:
        ok_tab = False
        for a, reg, d in by_table[V]:
            if d == 0:
                continue
            real_tot += 1
            if has_host(a, reg, V):
                real_site += 1
                ok_tab = True
        real_tab += ok_tab

    rows = []
    for sd in SEEDS:
        rnd = random.Random(sd)
        s_hit = t_hit = 0
        pool = sorted(T)
        for V in viol:
            ok_tab = False
            for a, reg, d in by_table[V]:
                if d == 0:
                    continue
                fake = pool[rnd.randrange(len(pool))]
                while fake == V:
                    fake = pool[rnd.randrange(len(pool))]
                if has_host(a, reg, fake):
                    s_hit += 1
                    ok_tab = True
            t_hit += ok_tab
        rows.append(dict(seed=sd, site_hit=s_hit, site_tot=real_tot,
                         site_pct=round(100.0 * s_hit / max(1, real_tot), 2),
                         table_hit=t_hit, table_tot=len(viol),
                         table_pct=round(100.0 * t_hit / max(1, len(viol)), 2)))
    res = dict(viol=len(viol), real_site=real_site, real_site_tot=real_tot,
               real_site_pct=round(100.0 * real_site / max(1, real_tot), 2),
               real_table=real_tab, real_table_pct=round(100.0 * real_tab / max(1, len(viol)), 2),
               ctrl=rows)
    json.dump(res, open(OUT, "w"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
