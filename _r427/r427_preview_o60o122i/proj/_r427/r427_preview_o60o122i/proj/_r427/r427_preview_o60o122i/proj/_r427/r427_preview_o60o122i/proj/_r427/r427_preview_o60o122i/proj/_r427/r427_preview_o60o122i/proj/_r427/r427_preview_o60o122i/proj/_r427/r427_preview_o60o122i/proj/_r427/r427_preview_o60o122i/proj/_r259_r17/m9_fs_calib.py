#!/usr/bin/env python3
"""R259 m9：把 m6 与卡 A 的 FS 口径差异定量化（只差"仲裁规则"，不重测 FS 本身）。

卡 A 统计"存在早于的候选"（any-early）；m6 的 host_of 取最近候选后再判早晚（nearest）。
本脚本在 objdump 工具链上同时算两种口径，证明差异纯属仲裁规则，不是计算错误。
"""
import json, re, subprocess, collections, bisect

TABS = "_r255_r17/m7.json"
OUT = "_r259_r17/m9_fs_calib.json"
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

    def cands(site, reg, V):
        f = fn_of(site)
        r = []
        for ea, k, d, i in ev.get(reg) or []:
            if k != "S" or d != 0 or i == V or i not in T:
                continue
            if fn_of(ea) != f or not seg_ok(reg, ea, site):
                continue
            r.append((ea, i))
        return r

    any_early = any_late = near_early = near_late = 0
    fs_hit = 0
    for V in viol:
        ae = al = ne = nl = False
        hit = False
        for a, reg, d in by_table[V]:
            if d == 0:
                continue
            cs = cands(a, reg, V)
            if not cs:
                continue
            hit = True
            if any(c[0] < a for c in cs):
                ae = True
            if any(c[0] > a for c in cs):
                al = True
            best = min(cs, key=lambda c: (abs(c[0] - a), c[0], c[1]))
            if best[0] < a:
                ne = True
            else:
                nl = True
        fs_hit += hit
        any_early += ae
        any_late += al
        near_early += ne
        near_late += nl
    res = dict(viol=len(viol), FS_hit=fs_hit,
               any_early=any_early, any_late=any_late,
               nearest_early=near_early, nearest_late=near_late)
    json.dump(res, open(OUT, "w"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
