#!/usr/bin/env python3
"""R259 m13：用「同函数内的最大存点位移」给宿主类定上界，判定 R258 的 host 是否可能。

判据：若 H 真是某个成员所在的类，则 H 的对象必须至少和该成员位移一样大。
      取「装 H 表的函数里，对同一个 this 寄存器写过的最大位移 M」，则 sizeof(H) >= M+4。
      若 disp > M，说明该 this 不是 H 的对象（H 只可能是更外层的类的基类子对象），
      即 R258 用「最近的 disp0 装表点」定 host 会系统性地把基类 ctor 误当宿主。
对 8 对 11 个站点逐个算 (host, M, disp) 并判定。

另测 ReferenceCounted / Map@WorldDominationTour 各自单独构造器（只装自己那张表）的最大位移。
"""
import json, re, subprocess, collections, bisect

TABS = "_r255_r17/m7.json"
PAIRS = "_r258_r17/m5_B_forbid_br_only.json"
OUT = "_r259_r17/m13_extent.json"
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

    def maxdisp(s, e, reg):
        m = -1
        for a, mn, ops in ins[s:e + 1]:
            if not ops:
                continue
            mb = mem_base(ops.split(",")[0])
            if mb and mb[0] == reg:
                m = max(m, mb[1])
        return m

    pairs = json.load(open(PAIRS))
    rows = []
    for V, lst in pairs.items():
        for p in lst:
            hs = int(p["host_site"], 16)
            reg = None
            s, e = fn_idx(hs)
            for a, mn, ops in ins[s:e + 1]:
                if a == hs and ops:
                    mb = mem_base(ops.split(",")[0])
                    reg = mb[0] if mb else None
            m = maxdisp(s, e, reg) if reg else -1
            rows.append(dict(V=V, host=p["host"], disp=p["disp"], host_site=p["host_site"],
                             fn=[hex(ins[s][0]), hex(ins[e][0])], reg=reg, maxdisp=m,
                             host_possible=p["disp"] <= m))
    # ReferenceCounted 与 Map@WDT 各自「只装自己表」的函数
    def own_ctors(val):
        r = []
        for a, mn, ops in ins:
            if mn != "mov" or not ops:
                continue
            mb = mem_base(ops.split(",")[0])
            if not mb or mb[1] != 0:
                continue
            try:
                v = int(ops.split(",")[1].strip(), 16)
            except (ValueError, IndexError):
                continue
            if v != val:
                continue
            s, e = fn_idx(a)
            others = set()
            for x, m2, o2 in ins[s:e + 1]:
                if m2 != "mov" or not o2:
                    continue
                mb2 = mem_base(o2.split(",")[0])
                if mb2 and mb2[1] == 0:
                    try:
                        others.add(int(o2.split(",")[1].strip(), 16))
                    except (ValueError, IndexError):
                        pass
            r.append(dict(site=hex(a), fn=[hex(ins[s][0]), hex(ins[e][0])],
                          reg=mb[0], maxdisp=maxdisp(s, e, mb[0]),
                          slot_vals=[hex(x) for x in sorted(others)]))
        return r

    res = dict(sites=rows,
               ReferenceCounted_own=own_ctors(0x7f0954),
               MapWDT_own=own_ctors(0x7f7134),
               RadioClass_own=own_ctors(0x7f0508))
    json.dump(res, open(OUT, "w"), indent=1)
    print(json.dumps({k: v for k, v in res.items() if k != "sites"}, indent=1))
    for r in rows:
        print(r["V"][:10], "disp", r["disp"], "host", r["host"], "maxdisp", r["maxdisp"],
              "possible", r["host_possible"], r["fn"])


if __name__ == "__main__":
    main()
