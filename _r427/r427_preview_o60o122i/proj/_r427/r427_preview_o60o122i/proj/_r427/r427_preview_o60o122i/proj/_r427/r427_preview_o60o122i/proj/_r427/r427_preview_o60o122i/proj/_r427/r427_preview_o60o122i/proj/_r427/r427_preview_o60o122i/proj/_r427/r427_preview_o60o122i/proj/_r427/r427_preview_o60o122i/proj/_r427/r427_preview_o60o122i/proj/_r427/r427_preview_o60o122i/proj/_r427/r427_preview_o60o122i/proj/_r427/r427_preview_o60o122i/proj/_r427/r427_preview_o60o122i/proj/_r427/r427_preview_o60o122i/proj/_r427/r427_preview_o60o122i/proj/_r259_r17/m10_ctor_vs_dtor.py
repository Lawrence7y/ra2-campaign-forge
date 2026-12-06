#!/usr/bin/env python3
"""R259 m10：R258 那 11 个「宿主装表点」到底是构造函数还是析构函数？

发现（0x65aeb0 起字节实证）：R258 计入的宿主点之一其实在析构函数里 —— MSVC 的
scalar deleting destructor 先重装本类 vtable、把成员析构函数**内联**展开
（成员 vtable 重装 + operator delete + 清零），最后把 [reg+0] 换成基类 vtable 再调基类析构。
在这种函数里「宿主表在前、成员表在后」是**析构序**，不是构造序；成员身份结论不变，
但 R258 把它称作「构造器」是错的，且窗口/距离/跨度这些量测的是析构代码。

判据（可 falsify）：
  D1 deleting-dtor 签名：函数内出现 test BYTE PTR [esp+X],1 且随后 call 0x7c8b3d（operator delete）。
  D2 基类回收签名：同一 (reg,0) 槽在装了 T 之后又装了 T 的**祖先类**表（按 BCD 链），
     这只会发生在析构（恢复基类 vtable）或部分构造的基类槽，需与 D1 交叉。
  C1 构造签名：函数的 (reg,0) 最后一次装表就是本类表，且无 D1/D2。

对 R258 的 11 个宿主观测点逐个分类；并统计 98 张违例表全部宿主观测点的分类分布。
负控：
  N1 把「祖先类」判据换成随机表：D2 命中率应显著下降。
  N2 对非 RadioClass/MissionClass 的随机函数做 D1 判别，报基线（说明 D1 不是恒真）。

防 OOM：objdump 文本流单遍。
"""
import json, re, subprocess, collections, bisect, random

TABS = "_r255_r17/m7.json"
PAIRS = "_r258_r17/m5_B_forbid_br_only.json"
OUT = "_r259_r17/m10_ctor_vs_dtor.json"
SEED = 20261130
LINE = re.compile(r"^\s*([0-9a-f]{6}):\t((?:[0-9a-f]{2} )+)\s*\t?([a-z0-9.]+)\s*(.*)$")
DEL = 0x7c8b3d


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
    assert mem_base("DWORD PTR [esi+0xe0]") == ("esi", 224)
    assert mem_base("DWORD PTR ds:0xabfda0") is None
    assert mem_base("DWORD PTR [eax+ecx*4]") is None
    return True


def main():
    self_test()
    T = {t["V"]: t for t in json.load(open(TABS))}

    def cls(v):
        b = T.get(v, {}).get("bcdnames") or [""]
        return b[0]

    def ancestor(sub, sup):
        """sup 是 sub 的祖先（sup 的类名出现在 sub 的 BCD 链里，且不是自己）。"""
        if sub == sup:
            return False
        return cls(sup) in (T.get(sub, {}).get("bcdnames") or [])

    out = subprocess.run(["i686-w64-mingw32-objdump", "-d", "-M", "intel", "ra2bench/gamemd.exe"],
                         capture_output=True, text=True, errors="replace").stdout
    ins = []
    for line in out.splitlines():
        m = LINE.match(line)
        if m:
            ins.append((int(m.group(1), 16), m.group(3), m.group(4).strip()))
    ins.sort()
    addr = [a for a, _, _ in ins]
    rets = [a for a, mn, _ in ins if mn.startswith("ret")]

    def fn_range(a):
        i = bisect.bisect_right(addr, a) - 1
        while i > 0 and not ins[i - 1][1].startswith("ret"):
            i -= 1
        j = bisect.bisect_right(addr, a) - 1
        while j < len(ins) - 1 and not ins[j][1].startswith("ret"):
            j += 1
        return ins[i][0], ins[j][0], i, j

    def fn_info(lo, hi, i, j):
        body = ins[i:j + 1]
        del_test = any(mn == "test" and "BYTE PTR [esp+" in ops and ops.rstrip().endswith("1")
                       for _, mn, ops in body)
        del_call = any(mn == "call" and ops.strip() == hex(DEL) for _, mn, ops in body)
        n0 = sum(1 for _, mn, ops in body
                 if mn == "mov" and ops.startswith("DWORD PTR [") and ",0x" in ops
                 and mem_base(ops.split(",")[0]) and mem_base(ops.split(",")[0])[1] == 0)
        return dict(del_test=del_test, del_call=del_call, deleting_dtor=del_test and del_call, n0=n0)

    def slot_seq(lo, hi, i, j, reg):
        seq = []
        for a, mn, ops in ins[i:j + 1]:
            if mn != "mov" or ",0x" not in ops:
                continue
            mb = mem_base(ops.split(",")[0])
            if mb is None or mb[1] != 0:
                continue
            try:
                val = int(ops.split(",")[1].strip(), 16)
            except ValueError:
                continue
            if val in T:
                seq.append((a, mb[0], val))
        return seq

    pairs = json.load(open(PAIRS))
    rows = []
    for V, lst in pairs.items():
        for p in lst:
            hs = int(p["host_site"], 16)
            lo, hi, i, j = fn_range(hs)
            fi = fn_info(lo, hi, i, j)
            # 找 host_site 的寄存器
            reg = None
            for a, mn, ops in ins[i:j + 1]:
                if a == hs and ",0x" in ops:
                    mb = mem_base(ops.split(",")[0])
                    reg = mb[0] if mb else None
            seq = slot_seq(lo, hi, i, j, reg) if reg else []
            host = int(p["host"], 16)
            later = [s for s in seq if s[0] > hs]
            D2 = any(ancestor(host, s[2]) for s in later)
            rows.append(dict(V=V, Vname=cls(int(V, 16)), host=p["host"], Hname=cls(host),
                             disp=p["disp"], site=p["site"], host_site=p["host_site"],
                             fn=[hex(lo), hex(hi)], reg=reg,
                             deleting_dtor=fi["deleting_dtor"], del_test=fi["del_test"],
                             del_call=fi["del_call"], n0=fi["n0"],
                             slot_seq=[[hex(a), hex(t)] for a, _, t in seq],
                             D2_ancestor_restore=D2))

    # 全部违例表的宿主观测点分类
    fn_kind = {}
    for r in rows:
        fn_kind.setdefault(tuple(r["fn"]), r["deleting_dtor"])

    # 负控 N1：把祖先判据换成随机表
    rnd = random.Random(SEED)
    pool = sorted(T)
    n1_hit = 0
    for r in rows:
        if not r["slot_seq"]:
            continue
        host = int(r["host"], 16)
        n1_hit += any(ancestor(host, rnd.choice(pool)) for _ in r["slot_seq"])
    # 负控 N2：D1 在全体函数里的基线
    tot_fn = 0
    dtor_fn = 0
    seen = set()
    for a in addr:
        if a in seen:
            continue
        lo, hi, i, j = fn_range(a)
        if (lo, hi) in seen:
            continue
        seen.add((lo, hi))
        tot_fn += 1
        fi = fn_info(lo, hi, i, j)
        if fi["deleting_dtor"]:
            dtor_fn += 1

    res = dict(pair_sites=len(rows),
               sites_deleting_dtor=sum(1 for r in rows if r["deleting_dtor"]),
               sites_D2=sum(1 for r in rows if r["D2_ancestor_restore"]),
               sites_either=sum(1 for r in rows if r["deleting_dtor"] or r["D2_ancestor_restore"]),
               sites_pure_ctor=sum(1 for r in rows if not (r["deleting_dtor"] or r["D2_ancestor_restore"])),
               N1_rand_ancestor_hit=n1_hit, N1_tot=len(rows),
               N2_functions=tot_fn, N2_deleting_dtor_fn=dtor_fn,
               N2_pct=round(100.0 * dtor_fn / max(1, tot_fn), 2), seed=SEED)
    json.dump(dict(metrics=res, rows=rows), open(OUT, "w"), indent=1)
    print(json.dumps(res, indent=1))
    for r in rows:
        print(r["V"][:10], r["Vname"][:30], "@", r["disp"], "fn", r["fn"], "dtor", r["deleting_dtor"],
              "D2", r["D2_ancestor_restore"], "n0", r["n0"], r["slot_seq"])


if __name__ == "__main__":
    main()
