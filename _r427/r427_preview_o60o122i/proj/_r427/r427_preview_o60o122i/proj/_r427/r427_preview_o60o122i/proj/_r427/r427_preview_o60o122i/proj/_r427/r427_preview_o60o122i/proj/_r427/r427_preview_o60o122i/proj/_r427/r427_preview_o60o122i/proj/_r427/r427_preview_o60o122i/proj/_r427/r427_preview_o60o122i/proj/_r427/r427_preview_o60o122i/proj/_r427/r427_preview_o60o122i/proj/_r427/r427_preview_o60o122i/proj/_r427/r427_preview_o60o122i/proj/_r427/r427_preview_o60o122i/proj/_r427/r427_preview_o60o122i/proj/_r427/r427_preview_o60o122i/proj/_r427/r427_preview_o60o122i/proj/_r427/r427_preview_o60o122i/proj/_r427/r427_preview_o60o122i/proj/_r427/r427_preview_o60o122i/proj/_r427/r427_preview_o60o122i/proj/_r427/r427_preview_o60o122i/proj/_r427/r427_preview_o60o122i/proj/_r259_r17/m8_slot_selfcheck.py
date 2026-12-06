#!/usr/bin/env python3
"""R259 主会话复算（规则 D）：
  S1 m4 的 L1（6 个多宿主组两两成链）与 2000 次随机宿主负控 0.767%
  S2 m5 的 25 条槽位冲突在「同族 或 BCD 链可比」下 100% 可解释，随机负控 0.718%
  S3 槽位冲突集合本身的取得方式：直接从 m7.json 的 md + 存点重建，不读 m4/m5 产物
只读 m7.json + gamemd.exe + objdump（第二工具链）。
"""
import json, re, subprocess, collections, bisect, random, itertools

TABS = "_r255_r17/m7.json"
OUT = "_r259_r17/m8_slot_selfcheck.json"
SEED = 20261130
DRAWS = 2000
FAM = ("DynamicVectorClass", "VectorClass", "TypeList", "List", "GenericList")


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


def undec(n):
    n = n.strip()
    if n.startswith(".?A"):
        n = n[4:]
    if n.startswith("?$"):
        n = n[2:]
    return n.rstrip("@")


def proto(n):
    return undec(n).split("@", 1)[0]


def targ(n):
    u = undec(n)
    return u.split("@", 1)[1] if "@" in u else ""


def main():
    T = {t["V"]: t for t in json.load(open(TABS))}
    mdisp = {V: set(t["md"]) for V, t in T.items()}

    def cls(v):
        b = T.get(v, {}).get("bcdnames") or [""]
        return b[0]

    def comparable(a, b):
        if a == b:
            return True
        return (cls(b) in T[a]["bcdnames"]) or (cls(a) in T[b]["bcdnames"])

    def same_family(a, b):
        return proto(cls(a)) in FAM and proto(cls(b)) in FAM and targ(cls(a)) == targ(cls(b))

    def explained(a, b):
        return same_family(a, b) or comparable(a, b)

    # ---- 从 objdump 重建存点（第二工具链）----
    LINE = re.compile(r"^\s*([0-9a-f]{6}):\t((?:[0-9a-f]{2} )+)\s*\t?([a-z0-9.]+)\s*(.*)$")

    out = subprocess.run(["i686-w64-mingw32-objdump", "-d", "-M", "intel", "ra2bench/gamemd.exe"],
                         capture_output=True, text=True, errors="replace").stdout
    ev = collections.defaultdict(list)
    rets = []
    for line in out.splitlines():
        m = LINE.match(line)
        if not m:
            continue
        a = int(m.group(1), 16)
        mn, ops = m.group(3), m.group(4).strip()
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

    fn_st = collections.defaultdict(list)
    for reg, lst in ev.items():
        if reg == "esp":
            continue
        for ea, k, d, i in lst:
            if k == "S":
                fn_st[fn_of(ea)].append((ea, reg, d, i))
    by_table = collections.defaultdict(list)
    for f, lst in fn_st.items():
        for ea, reg, d, i in lst:
            by_table[i].append((ea, reg, d))

    def ctor_host(ea, reg):
        hs = [(e, i) for e, r, d, i in fn_st[fn_of(ea)] if r == reg and d == 0]
        hs.sort()
        return hs[-1][1] if hs else None

    viol = [V for V, ss in by_table.items()
            if V in T and not {d for _, _, d in ss} <= mdisp[V]]
    groups = {}
    for V in viol:
        g = collections.defaultdict(set)
        for ea, reg, d in by_table[V]:
            if d == 0:
                continue
            h = ctor_host(ea, reg)
            if h is None or h == V:
                continue
            g[d].add(h)
        for d, hs in g.items():
            groups[(V, d)] = sorted(hs)

    multi = {k: v for k, v in groups.items() if len(v) > 1}
    l1_ok = sum(1 for hs in multi.values()
                if all(comparable(a, b) for a, b in itertools.combinations(hs, 2)))
    rnd = random.Random(SEED)
    pool = sorted(T)
    n1 = 0
    for _ in range(DRAWS):
        for hs in multi.values():
            rs = [rnd.choice(pool) for _ in hs]
            if all(comparable(a, b) for a, b in itertools.combinations(rs, 2)):
                n1 += 1

    # 槽位冲突
    slot = collections.defaultdict(set)
    for (V, d), hs in groups.items():
        for h in hs:
            slot[(h, d)].add(V)
    conf = {k: sorted(v) for k, v in slot.items() if len(v) > 1}
    exp = sum(1 for vs in conf.values()
              if all(explained(a, b) for a, b in itertools.combinations(vs, 2)))
    n2 = 0
    for _ in range(DRAWS):
        ok = 0
        for vs in conf.values():
            k = len(vs)
            rs = sorted({rnd.choice(pool) for _ in range(k)})
            if len(rs) >= 2 and all(explained(a, b) for a, b in itertools.combinations(rs, 2)):
                ok += 1
        n2 += ok

    res = dict(viol=len(viol), groups=len(groups), multi=len(multi),
               L1_ok=l1_ok, L1_pct=round(100.0 * l1_ok / max(1, len(multi)), 2),
               N1_pass=n1, N1_draws=DRAWS * len(multi),
               N1_pct=round(100.0 * n1 / max(1, DRAWS * len(multi)), 3),
               slot_conflicts=len(conf), explained=exp,
               explained_pct=round(100.0 * exp / max(1, len(conf)), 2),
               N2_pass=n2, N2_draws=DRAWS * len(conf),
               N2_pct=round(100.0 * n2 / max(1, DRAWS * len(conf)), 3), seed=SEED)
    json.dump(dict(metrics=res, multi={f"{hex(V)}@{d}": [hex(h) for h in hs]
                                       for (V, d), hs in multi.items()},
                   conf={f"{hex(h)}@{d}": [hex(x) for x in vs] for (h, d), vs in conf.items()}),
              open(OUT, "w"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
