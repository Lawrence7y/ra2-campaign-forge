#!/usr/bin/env python3
"""R259 m11：修正 m4 的宿主归因 —— 排除「基类 vtable 回收」造成的假宿主。

m10 已证：MSVC 析构函数末尾会把 [reg+0] 从本类表换回**祖先类**表再调基类析构。
m4 的 ctor_host 取「函数内最后一次 [reg+0] 装表」，在这类函数里取到的是祖先类，
于是同一个成员槽被记成「同时属于 MissionClass 与 RadioClass」——这是归因伪影。

本脚本对宿主归因加两条排除：
  X1 该函数是 deleting destructor（test BYTE PTR [esp+X],1 + call operator delete）
  X2 序列里「最后一次装表」的值是序列中某个更早装表值的**祖先类**（基类回收）
再加第三条口径对照：
  X3 用「序列中第一个装表值」（构造序起点）当宿主，与 X1/X2 修正后的口径比一致性。

输出：修正后的多宿主组数、L1、随机负控；以及三种口径的交集/差集表。
"""
import json, re, subprocess, collections, bisect, random, itertools

TABS = "_r255_r17/m7.json"
OUT = "_r259_r17/m11_chain_fix.json"
SEED = 20261130
DRAWS = 2000
DEL = 0x7c8b3d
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

    def cls(v):
        b = T.get(v, {}).get("bcdnames") or [""]
        return b[0]

    def ancestor(sub, sup):
        return sub != sup and cls(sup) in (T.get(sub, {}).get("bcdnames") or [])

    def comparable(a, b):
        return a == b or ancestor(a, b) or ancestor(b, a)

    out = subprocess.run(["i686-w64-mingw32-objdump", "-d", "-M", "intel", "ra2bench/gamemd.exe"],
                         capture_output=True, text=True, errors="replace").stdout
    ins = []
    for line in out.splitlines():
        m = LINE.match(line)
        if m:
            ins.append((int(m.group(1), 16), m.group(3), m.group(4).strip()))
    ins.sort()
    addr = [a for a, _, _ in ins]

    def fn_idx(a):
        i = bisect.bisect_right(addr, a) - 1
        s = i
        while s > 0 and not ins[s - 1][1].startswith("ret"):
            s -= 1
        e = i
        while e < len(ins) - 1 and not ins[e][1].startswith("ret"):
            e += 1
        return s, e

    fn_cache = {}

    def fn_meta(s, e):
        k = (s, e)
        if k in fn_cache:
            return fn_cache[k]
        body = ins[s:e + 1]
        dt = any(mn == "test" and "BYTE PTR [esp+" in ops and ops.rstrip().endswith("1")
                 for _, mn, ops in body)
        dc = any(mn == "call" and ops.strip() == hex(DEL) for _, mn, ops in body)
        fn_cache[k] = dt and dc
        return fn_cache[k]

    stores = []
    for a, mn, ops in ins:
        if mn != "mov" or ",0x" not in ops:
            continue
        mb = mem_base(ops.split(",")[0])
        if mb is None:
            continue
        try:
            val = int(ops.split(",")[1].strip(), 16)
        except ValueError:
            continue
        if val in T:
            stores.append((a, mb[0], mb[1], val))
    stores.sort()
    by_table = collections.defaultdict(list)
    for a, reg, d, i in stores:
        by_table[i].append((a, reg, d))
    viol = [V for V, ss in by_table.items()
            if V in T and not {d for _, _, d in ss} <= mdisp[V]]

    def slot_seq(a):
        s, e = fn_idx(a)
        seq = [(x, r, v) for x, r, dd, v in stores if s <= ins.index((ins[s])) or True]
        seq = [(x, r, v) for x, r, dd, v in stores
               if ins[s][0] <= x <= ins[e][0] and dd == 0]
        return seq, s, e

    def host_variants(a, reg):
        """返回 (raw_last, fixed_last, first) 三种宿主口径。"""
        s, e = fn_idx(a)
        seq = [(x, r, v) for x, r, dd, v in stores
               if ins[s][0] <= x <= ins[e][0] and dd == 0 and r == reg]
        if not seq:
            return None, None, None
        raw = seq[-1][2]
        first = seq[0][2]
        fixed = raw
        dtor = fn_meta(s, e)
        # X2：最后一次装表是更早某次装表的祖先 => 基类回收
        restore = any(ancestor(v, raw) for _, _, v in seq[:-1])
        if dtor or restore:
            # 取最后一个「不是祖先回收」的装表值
            cand = [v for _, _, v in seq if not any(ancestor(w, v) for _, _, w in seq if w != v)]
            fixed = cand[-1] if cand else raw
        return raw, fixed, first

    groups_raw = collections.defaultdict(set)
    groups_fix = collections.defaultdict(set)
    groups_first = collections.defaultdict(set)
    for V in viol:
        for a, reg, d in by_table[V]:
            if d == 0:
                continue
            raw, fix, first = host_variants(a, reg)
            if raw is None:
                continue
            if raw != V:
                groups_raw[(V, d)].add(raw)
            if fix is not None and fix != V:
                groups_fix[(V, d)].add(fix)
            if first is not None and first != V:
                groups_first[(V, d)].add(first)

    def stats(groups, label):
        multi = {k: sorted(v) for k, v in groups.items() if len(v) > 1}
        ok = sum(1 for hs in multi.values()
                 if all(comparable(a, b) for a, b in itertools.combinations(hs, 2)))
        rnd = random.Random(SEED)
        pool = sorted(T)
        n1 = 0
        for _ in range(DRAWS):
            for hs in multi.values():
                rs = [rnd.choice(pool) for _ in hs]
                if all(comparable(a, b) for a, b in itertools.combinations(rs, 2)):
                    n1 += 1
        return dict(label=label, groups=len(groups), multi=len(multi), L1_ok=ok,
                    L1_pct=round(100.0 * ok / max(1, len(multi)), 2),
                    N1_pass=n1, N1_draws=DRAWS * len(multi),
                    N1_pct=round(100.0 * n1 / max(1, DRAWS * len(multi)), 3)), multi

    s_raw, m_raw = stats(groups_raw, "raw_last(同 m4)")
    s_fix, m_fix = stats(groups_fix, "fixed(排除析构/基类回收)")
    s_first, m_first = stats(groups_first, "first_install")

    res = dict(raw=s_raw, fixed=s_fix, first=s_first, seed=SEED)
    json.dump(dict(metrics=res,
                   multi_raw={f"{hex(V)}@{d}": [hex(x) for x in v] for (V, d), v in m_raw.items()},
                   multi_fixed={f"{hex(V)}@{d}": [hex(x) for x in v] for (V, d), v in m_fix.items()},
                   multi_first={f"{hex(V)}@{d}": [hex(x) for x in v] for (V, d), v in m_first.items()}),
              open(OUT, "w"), indent=1)
    print(json.dumps(res, indent=1))
    print("--- fixed multi ---")
    for (V, d), v in sorted(m_fix.items()):
        print(hex(V), cls(V)[:40], "disp", d, [cls(x) for x in v])
    print("--- first multi ---")
    for (V, d), v in sorted(m_first.items()):
        print(hex(V), cls(V)[:40], "disp", d, [cls(x) for x in v])


if __name__ == "__main__":
    main()
