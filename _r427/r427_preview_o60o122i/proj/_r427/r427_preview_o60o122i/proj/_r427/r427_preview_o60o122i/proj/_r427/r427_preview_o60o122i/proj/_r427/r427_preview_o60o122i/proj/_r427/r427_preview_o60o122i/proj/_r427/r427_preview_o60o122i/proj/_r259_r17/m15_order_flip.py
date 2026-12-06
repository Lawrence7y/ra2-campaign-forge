#!/usr/bin/env python3
"""R259 m15（规则 D）：复核审计 #857 的决定性主张 —— R258 的「宿主先装、成员后装」其实是**析构序**，
真实构造函数里顺序相反。若成立，R258 的顺序证据不但无效，而且方向相反。

判据：
  Order(A)：对每个「同函数、同基址寄存器段、既装 host@0 又装 member@disp」的函数，
  记录两种装点的地址序：member_first 或 host_first。
  若 member_first 集中在 deleting-dtor=假 的函数、host_first 集中在 deleting-dtor=真的函数，
  则「host 先」是析构签名而不是构造签名。

必做：
  T1 R258 的 11 个宿主点各自所在函数的 dtor 标记与顺序（复核审计给的 7/11 call 0x7c8b3d）。
  T2 全库范围：所有 (host, member@disp) 共存函数按 dtor 标记两分组的顺序统计。
  T3 审计主张 3：m11 的 raw→fixed 是「改写」还是「删除」——输出两集合的对称差。
  T4 审计主张 4：M 上界是否恒真 —— 检查成员装点本身是否计入 M（若是则 M >= disp 由构造成立）。
  T5 审计主张 6：随机化是否只影响 `tok == V` 自排除（读 fs_cardA.py 的判据实现并复述其条件）。
防 OOM：objdump 文本流单遍。
"""
import json, re, subprocess, collections, bisect, itertools

TABS = "_r255_r17/m7.json"
PAIRS = "_r258_r17/m5_B_forbid_br_only.json"
OUT = "_r259_r17/m15_order_flip.json"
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
    assert mem_base("DWORD PTR [esi+0xe0]") == ("esi", 224)
    assert mem_base("DWORD PTR ds:0xabfda0") is None
    assert mem_base("DWORD PTR [eax+ecx*4]") is None
    assert mem_base("BYTE PTR [esi+0x4]") is None          # 非 dword 必须拒（与 m6/m12 口径一致）
    return True


def main():
    self_test()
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

    def is_dtor(s, e):
        body = ins[s:e + 1]
        dt = any(mn == "test" and "BYTE PTR [esp+" in ops and ops.rstrip().endswith("1")
                 for _, mn, ops in body)
        dc = any(mn == "call" and ops.strip() == hex(DEL) for _, mn, ops in body)
        return dt and dc, dc

    # 所有 mov [reg+disp], imm∈T 存点
    stores = []
    for a, mn, ops in ins:
        if mn != "mov" or ",0x" not in ops:
            continue
        dst = ops.split(",")[0]
        if not dst.strip().startswith("DWORD PTR"):
            continue
        mb = mem_base(dst)
        if mb is None:
            continue
        try:
            v = int(ops.split(",")[1].strip(), 16)
        except ValueError:
            continue
        if v in T:
            stores.append((a, mb[0], mb[1], v))
    stores.sort()

    def fn_stores(s, e):
        return [x for x in stores if ins[s][0] <= x[0] <= ins[e][0]]

    # ---- T1：R258 的 11 个宿主点 ----
    pairs = json.load(open(PAIRS))
    t1 = []
    for V, lst in pairs.items():
        Vv = int(V, 16)
        for p in lst:
            hs = int(p["host_site"], 16)
            H = int(p["host"], 16)
            disp = p["disp"]
            s, e = fn_idx(hs)
            dtor, delcall = is_dtor(s, e)
            seq = fn_stores(s, e)
            h_inst = [x for x in seq if x[2] == 0 and x[3] == H]
            m_inst = [x for x in seq if x[2] == disp and x[3] == Vv]
            order = None
            if h_inst and m_inst:
                order = "member_first" if m_inst[0][0] < h_inst[0][0] else "host_first"
            t1.append(dict(V=V, host=p["host"], disp=disp, host_site=p["host_site"],
                           fn=[hex(ins[s][0]), hex(ins[e][0])], deleting_dtor=dtor,
                           has_del_call=delcall, order=order,
                           h_sites=[hex(x[0]) for x in h_inst],
                           m_sites=[hex(x[0]) for x in m_inst]))

    # ---- T2：全库 (host, member@disp) 共存函数 ----
    coex = []
    for V, lst in pairs.items():
        Vv = int(V, 16)
        for p in lst:
            H = int(p["host"], 16)
            disp = p["disp"]
            hosts = [x for x in stores if x[2] == 0 and x[3] == H]
            seen = set()
            for h in hosts:
                s, e = fn_idx(h[0])
                if (s, e) in seen:
                    continue
                seen.add((s, e))
                seq = fn_stores(s, e)
                m_inst = [x for x in seq if x[2] == disp and x[3] == Vv and x[1] == h[1]]
                if not m_inst:
                    continue
                dtor, delcall = is_dtor(s, e)
                h_inst = [x for x in seq if x[2] == 0 and x[3] == H and x[1] == h[1]]
                order = "member_first" if m_inst[0][0] < h_inst[0][0] else "host_first"
                coex.append(dict(V=V, host=p["host"], disp=disp,
                                 fn=[hex(ins[s][0]), hex(ins[e][0])], deleting_dtor=dtor,
                                 has_del_call=delcall, order=order,
                                 h_site=hex(h_inst[0][0]), m_site=hex(m_inst[0][0])))
    tab = collections.Counter((c["deleting_dtor"], c["order"]) for c in coex)

    # ---- T3：m11 raw vs fixed 集合差 ----
    m11 = json.load(open("_r259_r17/m11_chain_fix.json"))
    raw = set(m11["multi_raw"])
    fix = set(m11["multi_fixed"])
    first = set(m11["multi_first"])
    t3 = dict(raw_only=sorted(raw - fix), fix_only=sorted(fix - raw),
              fix_vs_first_l=sorted(fix - first), fix_vs_first_r=sorted(first - fix),
              raw_n=len(raw), fix_n=len(fix), first_n=len(first))

    # ---- T4：M 上界是否恒真 ----
    t4 = []
    for c in coex:
        s, e = fn_idx(int(c["h_site"], 16))
        seq = fn_stores(s, e)
        reg = None
        for x in seq:
            if hex(x[0]) == c["h_site"]:
                reg = x[1]
        M = max([x[2] for x in seq if x[1] == reg and x[2] >= 0], default=-1)
        member_in_fn = any(hex(x[0]) == c["m_site"] for x in seq)
        t4.append(dict(V=c["V"], disp=c["disp"], maxdisp=M, member_in_fn=member_in_fn,
                       tautological=member_in_fn and M >= c["disp"]))
    taut = sum(1 for x in t4 if x["tautological"])

    res = dict(
        T1_sites=len(t1),
        T1_deleting_dtor=sum(1 for r in t1 if r["deleting_dtor"]),
        T1_has_del_call=sum(1 for r in t1 if r["has_del_call"]),
        T1_member_first=sum(1 for r in t1 if r["order"] == "member_first"),
        T1_host_first=sum(1 for r in t1 if r["order"] == "host_first"),
        T2_coexist=len(coex),
        T2_table={f"dtor={k[0]},order={k[1]}": v for k, v in sorted(tab.items())},
        T2_member_first_in_ctor=tab[(False, "member_first")],
        T2_host_first_in_ctor=tab[(False, "host_first")],
        T2_member_first_in_dtor=tab[(True, "member_first")],
        T2_host_first_in_dtor=tab[(True, "host_first")],
        T3=t3,
        T4_sites=len(t4), T4_tautological=taut,
        T4_pct=round(100.0 * taut / max(1, len(t4)), 2),
    )
    json.dump(dict(metrics=res, t1=t1, t2=coex, t4=t4), open(OUT, "w"), indent=1)
    print(json.dumps(res, indent=1, ensure_ascii=False))
    print("--- T1 ---")
    for r in t1:
        print(r["V"][:10], r["host"], "disp", r["disp"], r["fn"], "dtor", r["deleting_dtor"],
              "delcall", r["has_del_call"], "order", r["order"], "h", r["h_sites"], "m", r["m_sites"])


if __name__ == "__main__":
    main()
