#!/usr/bin/env python3
"""R258 修正零假设检验：废止 m6 的置换设计（置换表身份不改变 pick 行为，p 恒为 1，无信息量）。

正确问题：B 档的 8 张命中，是否只是「窗口内存在 disp0 表存点」这一宽泛条件的必然产物？
零假设 H0：被指派为「成员」的存点，其最近 disp0 表存点与它【属于同一个构造器函数】的概率
           与随机 disp0 表存点对相同。
检验用「函数归属」代理：以 .text 内的 ret/retn 边界 + 直接的 call 后对齐把地址分到「函数区间」。

三个统计量：
  T1 允许距离（B 档无窗口限制）：观测的 site->host 距离分布 vs 随机 disp0 存点的距离分布。
  T2 host 存点是否为该函数内【第一个】表存点：真 ctor 模式是先装本类所有基表再装成员。
  T3 host 与 site 是否落在同一函数区间。

负控（关键）：随机选 disp0 表存点当作「伪 host」，量 T2/T3 命中率；若伪 host 与真 host 无差异
则判据无鉴别力，B 档也不可信。

防 OOM：disasm_lite 单遍、64KB 分块 + 跨块 resync。
"""
import json, re, bisect, random, collections, statistics
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
TABS = "_r255_r17/m7.json"
OUT = "_r258_r17/m7_nulltest.json"
SEED = 20261130
WINDOW = 65536
MEM_RE = re.compile(r"^(?:dword ptr )\[([a-z]{2,3})(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$")
REG = re.compile(r"^e(ax|bx|cx|dx|si|di|bp|sp)$")
XCHG_MN = ("pop", "xor", "add", "sub", "and", "or", "inc", "dec", "shl", "shr",
           "imul", "mul", "not", "neg", "movzx", "movsx", "adc", "sbb")


def _num(s):
    return int(s, 16) if s.startswith("0x") else int(s)


def parse_mem(op):
    m = MEM_RE.match(op.strip())
    if not m:
        return None
    d = 0
    if m.group(3):
        d = _num(m.group(3)) * (1 if m.group(2) == "+" else -1)
    return m.group(1), d


def self_test():
    assert parse_mem("dword ptr [esi]") == ("esi", 0)
    assert parse_mem("dword ptr [esi + 4]") == ("esi", 4)
    assert parse_mem("dword ptr [esi + 0x5518]") == ("esi", 0x5518)
    assert parse_mem("dword ptr [0xabfda0]") is None
    assert parse_mem("dword ptr [eax + ecx*4]") is None
    return True


class Image:
    def __init__(self, p):
        self.data = open(p, "rb").read()
        pe = pefile.PE(p, fast_load=True)
        self.base = pe.OPTIONAL_HEADER.ImageBase
        self.secs = {s.Name.rstrip(b"\0").decode(): (
            self.base + s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData,
            s.PointerToRawData, s.SizeOfRawData) for s in pe.sections}
        pe.close()

    def off(self, va):
        for b, v, pr, rs in self.secs.values():
            if b <= va < b + v:
                d = va - b
                return pr + d if d < rs else None
        return None


def main():
    self_test()
    img = Image(EXE)
    tabs = {t["V"]: t for t in json.load(open(TABS))}
    T = set(tabs)
    mdisp = {V: set(t["md"]) for V, t in tabs.items()}
    MD = Cs(CS_ARCH_X86, CS_MODE_32)
    MD.detail = False
    tv, tvs, _, trs = img.secs[".text"]
    tend = tv + min(tvs, trs)
    store_ev = collections.defaultdict(list)
    def_ev = collections.defaultdict(list)
    br = []
    rets = []
    nins = 0
    cur = tv
    CH = 0x10000
    while cur < tend:
        end = min(cur + CH, tend)
        o = img.off(cur)
        if o is None:
            cur = end
            continue
        last = cur
        for a, sz, mn, op in MD.disasm_lite(img.data[o:o + (end - cur)], cur):
            if a + sz > end:
                break
            nins += 1
            last = a + sz
            if mn in ("ret", "retn"):
                rets.append(a)
            if mn in ("jmp", "ret", "retn") or (mn.startswith("j") and len(mn) <= 5):
                br.append(a)
            if mn == "mov" and "," in op:
                dst, src = [x.strip() for x in op.split(",", 1)]
                pm = parse_mem(dst)
                if pm is not None:
                    if src.startswith("0x"):
                        v = int(src, 16)
                        if v in T:
                            store_ev[pm[0]].append((a, pm[1], v))
                    continue
                if REG.match(dst):
                    def_ev[dst].append(a)
            elif mn == "lea" and "," in op:
                d = op.split(",", 1)[0].strip()
                if REG.match(d):
                    def_ev[d].append(a)
            elif mn in XCHG_MN and op:
                d = op.split(",", 1)[0].strip()
                if REG.match(d):
                    def_ev[d].append(a)
        cur = last if last > cur else cur + 1

    saddr = {r: [x[0] for x in v] for r, v in store_ev.items()}
    daddr = {r: list(v) for r, v in def_ev.items()}
    rets.sort()

    def func_of(a):
        """函数区间代理：a 之后最近的 ret 之前的区域 => 用 (上一个 ret, 下一个 ret] 区间 id。"""
        i = bisect.bisect_left(rets, a)
        return i

    def between(lst, a, b):
        i = bisect.bisect_right(lst, a)
        return i < len(lst) and lst[i] < b

    def pick(addr, reg, V):
        se = store_ev.get(reg, [])
        sa = saddr.get(reg, [])
        de = def_ev.get(reg, [])
        da = daddr.get(reg, [])
        i = bisect.bisect_left(sa, addr)
        for k in range(i - 1, -1, -1):
            ea, disp, imm = se[k]
            if ea < addr - WINDOW:
                return None
            bi = bisect.bisect_right(da, ea)
            if bi < len(de) and de[bi] < addr:
                return None
            if disp == 0 and imm != V and imm in T:
                if between(br, ea, addr):
                    continue
                return (ea, imm)
        return None

    by = collections.defaultdict(list)
    for reg, lst in store_ev.items():
        if reg == "esp":
            continue
        for a, disp, imm in lst:
            by[imm].append((a, reg, disp))
    viol = sorted(V for V, ss in by.items() if {d for _, _, d in ss} - mdisp[V])

    # B 档指派
    pairs = []
    for V in viol:
        for a, reg, disp in by[V]:
            if disp == 0:
                continue
            p = pick(a, reg, V)
            if p:
                pairs.append(dict(V=V, site=a, reg=reg, disp=disp, host=p[1], host_site=p[0],
                                  dist=abs(a - p[0]),
                                  same_func=func_of(a) == func_of(p[0])))

    # T1 距离分布
    dists = [p["dist"] for p in pairs]
    t1 = dict(n=len(pairs), min=min(dists), median=statistics.median(dists),
              p90=sorted(dists)[int(.9 * len(dists))], max=max(dists),
              mean=round(statistics.mean(dists), 1))

    # 全程序 disp0 表存点池（非 esp）
    pool = [(a, reg) for reg, lst in store_ev.items() if reg != "esp"
            for a, disp, imm in lst if disp == 0]

    def is_first_in_func(host_site, reg):
        """host_site 是否为 func_of(host_site) 区间内、同寄存器的第一个 disp0 表存点。"""
        fi = func_of(host_site)
        best = None
        for a, r in pool:
            if r != reg:
                continue
            if func_of(a) == fi:
                if best is None or a < best:
                    best = a
        return best == host_site

    t2 = dict(true_host_first=sum(1 for p in pairs if is_first_in_func(p["host_site"], p["reg"])),
              tot=len(pairs))
    t3 = dict(same_func=sum(1 for p in pairs if p["same_func"]), tot=len(pairs))

    # 负控：伪 host = 随机 disp0 表存点（同寄存器）
    rnd = random.Random(SEED)
    by_reg = collections.defaultdict(list)
    for a, r in pool:
        by_reg[r].append(a)
    n_first = n_same = n_tot = 0
    dists_null = []
    for p in pairs:
        cand = by_reg.get(p["reg"], [])
        if not cand:
            continue
        fa = rnd.choice(cand)
        n_tot += 1
        n_first += int(is_first_in_func(fa, p["reg"]))
        n_same += int(func_of(fa) == func_of(p["site"]))
        dists_null.append(abs(p["site"] - fa))
    neg = dict(tot=n_tot, first_pct=round(100.0 * n_first / max(1, n_tot), 2),
               same_func_pct=round(100.0 * n_same / max(1, n_tot), 2),
               dist_median=statistics.median(dists_null) if dists_null else None,
               dist_mean=round(statistics.mean(dists_null), 1) if dists_null else None)

    res = dict(instrs=nins, viol_tables=len(viol), n_pairs=len(pairs),
               t1_distance=t1, t2_host_is_first=t2, t3_same_func=t3,
               neg_random_host=neg,
               pool_disp0_stores=len(pool), rets=len(rets), window=WINDOW, seed=SEED,
               pairs=[dict(V=hex(p["V"]), site=hex(p["site"]), reg=p["reg"],
                           disp=p["disp"], host=hex(p["host"]),
                           host_site=hex(p["host_site"]), dist=p["dist"],
                           same_func=p["same_func"]) for p in pairs])
    json.dump(res, open(OUT, "w"), indent=1)
    print(json.dumps({k: v for k, v in res.items() if k != "pairs"}, indent=1))


if __name__ == "__main__":
    main()
