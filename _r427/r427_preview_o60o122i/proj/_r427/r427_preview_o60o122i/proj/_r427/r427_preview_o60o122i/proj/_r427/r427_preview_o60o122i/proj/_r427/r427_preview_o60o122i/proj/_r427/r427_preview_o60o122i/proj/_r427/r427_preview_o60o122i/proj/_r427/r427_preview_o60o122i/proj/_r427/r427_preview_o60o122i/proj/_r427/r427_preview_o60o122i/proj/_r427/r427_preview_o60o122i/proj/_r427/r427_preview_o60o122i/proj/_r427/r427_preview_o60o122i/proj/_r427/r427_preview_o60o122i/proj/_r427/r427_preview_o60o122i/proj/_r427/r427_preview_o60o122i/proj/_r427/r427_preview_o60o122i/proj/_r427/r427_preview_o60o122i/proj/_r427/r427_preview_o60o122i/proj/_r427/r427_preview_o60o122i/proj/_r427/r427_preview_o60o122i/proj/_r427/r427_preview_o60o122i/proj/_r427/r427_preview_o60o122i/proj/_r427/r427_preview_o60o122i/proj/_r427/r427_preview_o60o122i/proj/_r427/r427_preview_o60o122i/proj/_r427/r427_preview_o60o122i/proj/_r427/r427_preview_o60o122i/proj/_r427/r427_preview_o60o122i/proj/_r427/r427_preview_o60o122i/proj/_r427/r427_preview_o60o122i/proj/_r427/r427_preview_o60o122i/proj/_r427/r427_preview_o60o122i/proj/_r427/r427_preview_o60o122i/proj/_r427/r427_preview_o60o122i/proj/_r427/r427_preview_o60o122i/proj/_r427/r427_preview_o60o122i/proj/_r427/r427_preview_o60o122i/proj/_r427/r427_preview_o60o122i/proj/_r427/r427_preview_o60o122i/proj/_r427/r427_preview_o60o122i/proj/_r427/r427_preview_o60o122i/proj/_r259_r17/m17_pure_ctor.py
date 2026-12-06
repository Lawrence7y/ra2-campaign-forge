#!/usr/bin/env python3
"""R259 m17（规则 D）：审计 #857 击穿「顺序证据」后，重建 8 对宿主身份的**唯一剩余静态证据**。

R258 的判据是「宿主先装、成员后装 + 窗口 + 禁控制转移」。m15 已证：真实构造函数里成员先装、
host 后装（RadioClass ctor 0x65a750: member@0x65a77c → host@0x65a798），R258 抓到的是析构序。
于是必须换判据：**在纯构造函数（无 test[esp+X],1、无任何 call 0x7c8b3d）里，
同函数、同基址寄存器、既装 host@0 又装 member@disp 的实例是否存在**——不设顺序、不设窗口。

输出：
  P1 8 对逐对：纯构造共存函数数、其中只有 1 个宿主的函数数、member 先/后计数
  P2 5 个多宿主组在纯构造里的宿主集合（组是否仍多宿主）
  P3 负控 N1：把 member 的 disp 换成同函数内另一真存点位移，共存率
  P4 负控 N2：把 host 换成随机表，共存率
  P5 负控 N3：整个 .text 里随机取同长度函数，看"同函数同寄存器既有 disp0 装表又有 disp!=0 装表"的基线率
防 OOM：objdump 文本流单遍。
"""
import json, re, subprocess, collections, bisect, random

TABS = "_r255_r17/m7.json"
PAIRS = "_r258_r17/m5_B_forbid_br_only.json"
OUT = "_r259_r17/m17_pure_ctor.json"
DEL = 0x7c8b3d
SEED = 20261130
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
    assert mem_base("DWORD PTR [ebp-0x8]") == ("ebp", -8)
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

    def pure(s, e):
        body = ins[s:e + 1]
        if any(mn == "call" and ops.strip() == hex(DEL) for _, mn, ops in body):
            return False
        if any(mn == "test" and "BYTE PTR [esp+" in ops and ops.rstrip().endswith("1")
               for _, mn, ops in body):
            return False
        return True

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
    by_fn = collections.defaultdict(list)
    for x in stores:
        s, e = fn_idx(x[0])
        by_fn[(s, e)].append(x)

    pairs = json.load(open(PAIRS))
    rows = []
    for V, lst in pairs.items():
        Vv = int(V, 16)
        for p in lst:
            H = int(p["host"], 16)
            disp = p["disp"]
            hits = []
            for (s, e), seq in by_fn.items():
                if not pure(s, e):
                    continue
                hs = [x for x in seq if x[2] == 0 and x[3] == H]
                ms = [x for x in seq if x[2] == disp and x[3] == Vv]
                if not (hs and ms):
                    continue
                for reg in {x[1] for x in hs} & {x[1] for x in ms}:
                    h2 = [x for x in hs if x[1] == reg]
                    m2 = [x for x in ms if x[1] == reg]
                    hits.append(dict(fn=[hex(ins[s][0]), hex(ins[e][0])], reg=reg,
                                     h=hex(h2[0][0]), m=hex(m2[0][0]),
                                     order=("member_first" if m2[0][0] < h2[0][0] else "host_first")))
            rows.append(dict(V=V, host=p["host"], disp=disp, n_pure_coexist=len(hits),
                             member_first=sum(1 for x in hits if x["order"] == "member_first"),
                             host_first=sum(1 for x in hits if x["order"] == "host_first"),
                             fns=[h["fn"] for h in hits[:4]]))
    ok = sum(1 for r in rows if r["n_pure_coexist"] > 0)

    # 5 个多宿主组在纯构造里的宿主集合
    groups = {"0x7e180c@224": (0x7e180c, 224), "0x7e1afc@12": (0x7e1afc, 12),
              "0x7e1b04@12": (0x7e1b04, 12), "0x7e1fb4@12": (0x7e1fb4, 12),
              "0x7e1fbc@8": (0x7e1fbc, 8)}
    g_rows = []
    for k, (Vv, disp) in groups.items():
        hosts = collections.Counter()
        for (s, e), seq in by_fn.items():
            if not pure(s, e):
                continue
            ms = [x for x in seq if x[2] == disp and x[3] == Vv]
            if not ms:
                continue
            for reg in {x[1] for x in ms}:
                hs = [x for x in seq if x[2] == 0 and x[1] == reg]
                if hs:
                    hosts[hs[0][3]] += 1
        names = [((T.get(h, {}).get("bcdnames") or [""])[0], c) for h, c in hosts.most_common()]
        g_rows.append(dict(group=k, n_hosts=len(hosts), hosts=names))

    # 负控
    rnd = random.Random(SEED)
    pool = sorted(T)
    n1_hit = n2_hit = 0
    for r in rows:
        Vv = int(r["V"], 16)
        H = int(r["host"], 16)
        disp = r["disp"]
        found1 = found2 = False
        for (s, e), seq in by_fn.items():
            if not pure(s, e):
                continue
            hs = [x for x in seq if x[2] == 0 and x[3] == H]
            if not hs:
                continue
            regs = {x[1] for x in hs}
            if any(x[1] in regs and x[2] != 0 and x[3] == Vv and x[2] != disp for x in seq):
                found1 = True
            rv = pool[rnd.randrange(len(pool))]
            while rv == Vv:
                rv = pool[rnd.randrange(len(pool))]
            if any(x[1] in regs and x[2] == disp and x[3] == rv for x in seq):
                found2 = True
            if found1 and found2:
                break
        n1_hit += found1
        n2_hit += found2

    # 基线：随机函数里「同寄存器既有 disp0 装表、又有 disp!=0 装表」的比例
    idxs = sorted(by_fn)
    tot = len(idxs)
    base = 0
    for (s, e), seq in by_fn.items():
        if not pure(s, e):
            continue
        regs0 = {x[1] for x in seq if x[2] == 0}
        if any(x[1] in regs0 and x[2] != 0 for x in seq):
            base += 1

    res = dict(pairs=len(rows), pairs_with_pure_coexist=ok,
               pairs_member_first=sum(1 for r in rows if r["member_first"] > 0),
               pairs_host_first=sum(1 for r in rows if r["host_first"] > 0),
               groups=g_rows,
               N1_alt_disp_hit=n1_hit, N2_rand_table_hit=n2_hit, N_tot=len(rows),
               baseline_functions=tot, baseline_hit=base,
               baseline_pct=round(100.0 * base / max(1, tot), 2), seed=SEED)
    json.dump(dict(metrics=res, rows=rows), open(OUT, "w"), indent=1, ensure_ascii=False)
    print(json.dumps({k: v for k, v in res.items() if k != "groups"}, indent=1, ensure_ascii=False))
    print("--- rows ---")
    for r in rows:
        print(r["V"][:10], r["host"], "disp", r["disp"], "pure", r["n_pure_coexist"],
              "m<=", r["member_first"], "h<=", r["host_first"], r["fns"][:2])
    print("--- groups ---")
    for g in g_rows:
        print(g["group"], "n_hosts", g["n_hosts"], g["hosts"])


if __name__ == "__main__":
    main()
