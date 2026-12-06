#!/usr/bin/env python3
"""R260 m6（主会话）：177 个 BSS 静态槽的身份判据 —— 写入点是「构造函数」还是「atexit 注册的析构函数」，
以及同槽两次写入的表是否按「派生→基类」方向排列。
判别线：call 0x7c978a（atexit 包装，push <fn> 后调用）注册的地址就是析构函数。
正反控见 self_test()。"""
import json, re, subprocess, collections, bisect

T = {t["V"]: t for t in json.load(open("_r255_r17/m7.json"))}
NAME = {V: t["bcdnames"][0] for V, t in T.items()}
BCD = {V: set(t["bcdnames"] or []) for V, t in T.items()}
ATEXIT = 0x7c978a
LINE = re.compile(r"^\s*([0-9a-f]{6}):\t((?:[0-9a-f]{2} )+)\s*\t?([a-z0-9.]+)\s*(.*)$")

def self_test():
    m = LINE.match("  753a3a:\tc7 05 28 d9 b2 00 98  \tmov    DWORD PTR ds:0xb2d928,0x7e2198")
    assert m and m.group(1) == "753a3a" and m.group(3) == "mov"
    assert m.group(4).strip() == "DWORD PTR ds:0xb2d928,0x7e2198"
    assert LINE.match("noise line") is None
    return True

def main():
    self_test()
    out = subprocess.run(["i686-w64-mingw32-objdump", "-d", "-M", "intel", "ra2bench/gamemd.exe"],
                         capture_output=True, text=True, errors="replace").stdout
    ins = []
    for line in out.splitlines():
        m = LINE.match(line)
        if m:
            ins.append((int(m.group(1), 16), m.group(2).strip(), m.group(3), m.group(4).strip()))
    ins.sort()
    addr = [a for a, _, _, _ in ins]

    def fn_idx(a):
        i = bisect.bisect_right(addr, a) - 1
        s = i
        while s > 0 and not ins[s - 1][2].startswith("ret"):
            s -= 1
        e = i
        while e < len(ins) - 1 and not ins[e][2].startswith("ret"):
            e += 1
        return s, e

    # atexit 注册集合：函数内 push 0x<imm> 后（<=6 条指令内）call 0x7c978a
    atexit = set()
    n_reg_sites = 0
    for i, (a, by, mn, ops) in enumerate(ins):
        if mn != "call" or ops.strip() != hex(ATEXIT):
            continue
        n_reg_sites += 1
        for j in range(i - 1, max(-1, i - 7), -1):
            b = ins[j]
            if b[2] == "push" and b[3].startswith("0x"):
                try:
                    atexit.add(int(b[3], 16))
                except ValueError:
                    pass
                break
            if b[2] in ("call", "ret", "jmp"):
                break
    print("[1] atexit call sites:", n_reg_sites, "distinct registered fns:", len(atexit))

    S = json.load(open("_r260_r17/m2_abs_sites.json"))
    per = collections.defaultdict(list)
    for site, tgt, V, nm in S:
        per[tgt].append((site, V))
    cats = collections.Counter()
    rows = []
    for t, lst in sorted(per.items()):
        lst.sort()
        kinds = []
        for site, V in lst:
            s, e = fn_idx(site)
            in_atexit = ins[s][0] in atexit
            kinds.append(dict(site=hex(site), V=hex(V), name=NAME[V], fn=hex(ins[s][0]),
                              in_atexit=in_atexit))
        n_in = sum(1 for k in kinds if k["in_atexit"])
        cls = ("all_atexit_dtor" if n_in == len(kinds) and len(kinds) >= 2
               else "mixed" if n_in else "none_atexit")
        cats[cls] += 1
        # 方向：后写的表是否是先写表的祖先（后者名字在先前者的 bcdnames 里）
        dirn = None
        if len(lst) >= 2:
            a0 = lst[0][1]; a1 = lst[-1][1]
            if a0 != a1:
                dirn = "derived_then_base" if NAME[a1] in BCD[a0] else (
                       "base_then_derived" if NAME[a0] in BCD[a1] else "unrelated")
        rows.append(dict(target=hex(t), n_writes=len(lst), n_in_atexit=n_in, cls=cls,
                         dirn=dirn, sites=kinds))
    print("[2] slot class:", dict(cats))
    print("[3] direction (multi-table slots):",
          dict(collections.Counter(r["dirn"] for r in rows if r["n_writes"] >= 2)))
    print("[4] sites total:", sum(r["n_writes"] for r in rows),
          "sites in atexit fns:", sum(r["n_in_atexit"] for r in rows))
    for r in rows:
        if r["n_writes"] >= 2 and r["dirn"] != "derived_then_base":
            print("   [nonstd]", r["target"], r["n_writes"], r["n_in_atexit"], r["dirn"],
                  [(x["name"][:38], x["in_atexit"]) for x in r["sites"]])
    for r in rows:
        if r["cls"] == "none_atexit":
            print("   [none-atexit]", r["target"], [(x["name"][:40], x["fn"]) for x in r["sites"]])
    json.dump(dict(atexit_fns=sorted(hex(x) for x in atexit), reg_sites=n_reg_sites,
                   cats=dict(cats), rows=rows), open("_r260_r17/m6_atexit_chain.json", "w"),
              indent=1, ensure_ascii=False)

if __name__ == "__main__":
    main()
