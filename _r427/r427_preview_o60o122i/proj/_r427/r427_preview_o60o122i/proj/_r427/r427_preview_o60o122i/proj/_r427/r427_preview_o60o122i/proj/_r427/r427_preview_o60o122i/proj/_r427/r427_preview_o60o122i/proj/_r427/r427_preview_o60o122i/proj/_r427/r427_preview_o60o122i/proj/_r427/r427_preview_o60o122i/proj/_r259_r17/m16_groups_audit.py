#!/usr/bin/env python3
"""R259 m16（规则 D，回应审计 #857）：重判 5 个多宿主组是否成立。

审计指出三点，逐条复算：
  A1 组内「两两可比」判据偏松 —— 若与组内两个宿主同时可比的表很多，则该判据不具鉴别力。
     实测：对每个组，统计全库 1214 张表里「与组内全部宿主都可比」的表数，并与组大小比较。
  A2 fixed 口径并没有真正「排除析构」—— 若组内某个宿主只出现在 dtor / del-call 函数里。
     实测：对每个组的每个宿主，列出它作为 [reg+0] 装表点出现的全部函数及其 dtor/delcall 标记。
  A3 raw 与 fixed 是「改写」不是「删除」—— 实测两字典的对称差。
另核对 m15 的重复计数（pairs 里两个 site 落入同一函数会造成重复行）。
"""
import json, re, subprocess, collections, bisect

TABS = "_r255_r17/m7.json"
OUT = "_r259_r17/m16_groups_audit.json"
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


def self_test():
    assert mem_base("DWORD PTR [esi]") == ("esi", 0)
    assert mem_base("DWORD PTR [esi+0xbc]") == ("esi", 188)
    assert mem_base("DWORD PTR ds:0xabfda0") is None
    assert mem_base("DWORD PTR [eax+ecx*4]") is None
    return True


def main():
    self_test()
    T = {t["V"]: t for t in json.load(open(TABS))}

    def cls(v):
        b = T.get(v, {}).get("bcdnames") or [""]
        return b[0]

    def comparable(a, b):
        return a == b or cls(b) in (T[a]["bcdnames"]) or cls(a) in (T[b]["bcdnames"])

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

    def flags(s, e):
        body = ins[s:e + 1]
        dt = any(mn == "test" and "BYTE PTR [esp+" in ops and ops.rstrip().endswith("1")
                 for _, mn, ops in body)
        dc = any(mn == "call" and ops.strip() == hex(DEL) for _, mn, ops in body)
        return dt, dc

    stores = []
    for a, mn, ops in ins:
        if mn != "mov" or ",0x" not in ops:
            continue
        if not ops.split(",")[0].strip().startswith("DWORD PTR"):
            continue
        mb = mem_base(ops.split(",")[0])
        if mb is None:
            continue
        try:
            v = int(ops.split(",")[1].strip(), 16)
        except ValueError:
            continue
        if v in T:
            stores.append((a, mb[0], mb[1], v))
    stores.sort()

    m11 = json.load(open("_r259_r17/m11_chain_fix.json"))
    groups = {}
    for key in ("multi_raw", "multi_fixed", "multi_first"):
        for k, hs in m11[key].items():
            groups.setdefault(k, set()).update(int(h, 16) for h in hs)

    # A1：可比集合大小
    a1 = []
    for k, hs in sorted(groups.items()):
        comp = [v for v in T if all(comparable(v, h) for h in hs)]
        a1.append(dict(group=k, hosts=[hex(h) for h in hs],
                       hostnames=[cls(h) for h in hs],
                       comparable_all=len(comp), total=len(T),
                       pct=round(100.0 * len(comp) / len(T), 2)))

    # A2：每个宿主的全部 disp0 装表点所在函数的标记
    a2 = []
    for k, hs in sorted(groups.items()):
        for h in sorted(hs):
            seen = set()          # 反控：去重集必须按 (组,宿主) 新建；跨组共享会吃掉后面的宿主
            sites = []
            for a, reg, d, v in stores:
                if d != 0 or v != h:
                    continue
                s, e = fn_idx(a)
                if (h, s, e) in seen:
                    continue
                seen.add((h, s, e))
                dt, dc = flags(s, e)
                sites.append(dict(site=hex(a), fn=[hex(ins[s][0]), hex(ins[e][0])],
                                  test_flag=dt, del_call=dc,
                                  pure_ctor=not (dt or dc)))
            a2.append(dict(group=k, host=hex(h), hostname=cls(h),
                           n_sites=len(sites),
                           n_pure_ctor=sum(1 for x in sites if x["pure_ctor"]),
                           sites=sites[:8]))

    # A3：raw vs fixed 对称差
    raw = set(m11["multi_raw"])
    fix = set(m11["multi_fixed"])
    a3 = dict(raw_only=sorted(raw - fix), fix_only=sorted(fix - raw))
    raw_vals = {k: set(v) for k, v in m11["multi_raw"].items()}
    fix_vals = {k: set(v) for k, v in m11["multi_fixed"].items()}
    changed = {k: dict(raw=sorted(raw_vals.get(k, [])), fixed=sorted(fix_vals.get(k, [])))
               for k in set(raw_vals) | set(fix_vals)
               if raw_vals.get(k) != fix_vals.get(k)}

    # m15 重复计数核对
    m15 = json.load(open("_r259_r17/m15_order_flip.json"))["t2"]
    distinct = {(tuple(r["fn"]), r["V"], r["disp"], r["order"]) for r in m15}
    zero_hosts = [(r["group"], r["hostname"]) for r in a2 if r["n_sites"] == 0]
    res = dict(
        A2_zero_hosts=zero_hosts,
        A1=a1,
        A2=a2,
        A3=a3, A3_changed=changed,
        m15_rows=len(m15), m15_distinct=len(distinct),
        groups_total=len(groups),
    )
    json.dump(res, open(OUT, "w"), indent=1, ensure_ascii=False)
    print(json.dumps({k: res[k] for k in ("A1", "A3", "m15_rows", "m15_distinct")}, indent=1, ensure_ascii=False))
    print("--- A2 ---")
    for r in a2:
        print(r["group"], r["hostname"][:34], "sites", r["n_sites"], "pure_ctor", r["n_pure_ctor"],
              [(s["site"], "test" if s["test_flag"] else "", "del" if s["del_call"] else "") for s in r["sites"][:5]])


if __name__ == "__main__":
    main()
