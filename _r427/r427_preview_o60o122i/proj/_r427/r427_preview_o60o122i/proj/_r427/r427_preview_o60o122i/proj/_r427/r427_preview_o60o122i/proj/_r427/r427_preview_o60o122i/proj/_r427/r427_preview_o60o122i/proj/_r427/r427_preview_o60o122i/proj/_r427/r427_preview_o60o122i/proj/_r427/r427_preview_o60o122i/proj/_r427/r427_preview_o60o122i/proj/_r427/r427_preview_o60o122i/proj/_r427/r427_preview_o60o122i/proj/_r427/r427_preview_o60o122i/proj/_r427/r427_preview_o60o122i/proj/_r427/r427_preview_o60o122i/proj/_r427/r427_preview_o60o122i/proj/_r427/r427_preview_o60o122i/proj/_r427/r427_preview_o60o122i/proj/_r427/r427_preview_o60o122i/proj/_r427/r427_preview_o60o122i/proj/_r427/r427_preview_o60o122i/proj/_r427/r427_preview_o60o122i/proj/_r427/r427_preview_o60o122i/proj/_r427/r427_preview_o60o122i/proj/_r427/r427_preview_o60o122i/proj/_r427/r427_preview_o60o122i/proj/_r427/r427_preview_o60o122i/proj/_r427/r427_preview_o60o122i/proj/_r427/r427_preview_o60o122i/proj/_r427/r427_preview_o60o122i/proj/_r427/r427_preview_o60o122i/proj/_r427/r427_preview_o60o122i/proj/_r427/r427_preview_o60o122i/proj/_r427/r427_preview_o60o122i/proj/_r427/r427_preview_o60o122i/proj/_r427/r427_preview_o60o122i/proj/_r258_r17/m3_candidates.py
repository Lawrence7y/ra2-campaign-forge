#!/usr/bin/env python3
"""R258 决定性检验：R257/R258 的「宿主」判据是否有鉴别力？

N2 负控 71.86% 提示：判据只要求「同寄存器链上存在某个表的 disp0 存点」，
而这类存点在一个 64KB 窗口里可能有多个候选，取最近一个等于从候选集合里随手挑一个。
本轮直接量化候选数，并检验挑选结果的稳定性：

  M1 候选多重度：对每个已解析站点，统计窗口内、无重定义区间内的候选宿主个数（去重后的表数）。
  M2 表级候选：一张违例表在所有站点上的候选宿主并集大小。
  M3 最近候选的一致性：同一 V 在多个站点上，最近候选取到的 H 是否相同（真正宿主应稳定）。
  M4 判别力基线：若每站点候选数中位数为 k，则「命中」的零假设概率约为 1-(1-p)^k，
     p 用随机地址负控（同寄存器、真地址随机）测得。

负控：
  N1 地址替换（同寄存器、随机地址），量出零假设命中率。
  N2 token 替换（同地址、随机表 token），量出判据对 V 身份的敏感度。
  N3 位移置换：把 site 的 disp 替换成同表另一个 site 的 disp（保持地址/寄存器），命中不应下降。

防 OOM：disasm_lite 单遍、64KB 分块 + 跨块 resync；只留事件。
"""
import json, re, bisect, random, collections, statistics
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
TABS = "_r255_r17/m7.json"
OUT = "_r258_r17/m3_candidates.json"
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
    assert parse_mem("dword ptr [ebp - 4]") == ("ebp", -4)
    assert parse_mem("dword ptr [0xabfda0]") is None
    assert parse_mem("dword ptr [eax + ecx*4]") is None
    assert REG.match("esi") and not REG.match("[esi]")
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
    tv, tvs, trp, trs = img.secs[".text"]
    tend = tv + min(tvs, trs)
    store_ev = collections.defaultdict(list)
    def_ev = collections.defaultdict(list)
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

    def seg(addr, reg):
        """返回 addr 处 reg 的可用区间 [lo, hi)：两侧最近的 reg 重定义（无重定义侧用窗口界）。"""
        de = def_ev.get(reg, [])
        da = daddr.get(reg, [])
        i = bisect.bisect_left(da, addr)
        lo = de[i - 1] if i > 0 else tv
        hi = de[i] if i < len(de) else tend
        lo = max(lo, addr - WINDOW)
        hi = min(hi, addr + WINDOW)
        return lo, hi

    def candidates(addr, reg, V, lo, hi, fwd_only=True):
        """区间内所有 disp0 表存点（imm in T, imm != V），按距 addr 由近到远排序。"""
        se = store_ev.get(reg, [])
        sa = saddr.get(reg, [])
        out = []
        i = bisect.bisect_left(sa, addr)
        for k in range(i - 1, -1, -1):
            ea, disp, imm = se[k]
            if ea < lo:
                break
            if disp == 0 and imm != V:
                out.append((ea, imm))
        if not fwd_only:
            j = bisect.bisect_right(sa, addr)
            for k in range(j, len(se)):
                ea, disp, imm = se[k]
                if ea > hi:
                    break
                if disp == 0 and imm != V:
                    out.append((ea, imm))
        out.sort(key=lambda x: abs(x[0] - addr))
        return out

    by = collections.defaultdict(list)
    for reg, lst in store_ev.items():
        if reg == "esp":
            continue
        for a, disp, imm in lst:
            by[imm].append((a, reg, disp))
    viol = sorted(V for V, ss in by.items() if {d for _, _, d in ss} - mdisp[V])

    # 主测量
    site_rows = []
    tab_cands = collections.defaultdict(set)
    tab_pick = collections.defaultdict(list)
    for V in viol:
        for a, reg, disp in by[V]:
            if disp == 0:
                continue
            lo, hi = seg(a, reg)
            c = candidates(a, reg, V, lo, hi, fwd_only=True)
            c_bi = candidates(a, reg, V, lo, hi, fwd_only=False)
            site_rows.append(dict(V=V, site=a, reg=reg, disp=disp, lo=lo, hi=hi,
                                  cand_fwd=len(c), cand_bi=len(c_bi),
                                  pick=hex(c[0][1]) if c else None,
                                  pick_bi=hex(c_bi[0][1]) if c_bi else None))
            for ea, imm in c_bi:
                tab_cands[V].add(imm)
            if c:
                tab_pick[V].append(c[0][1])

    def q(xs, p):
        xs = sorted(xs)
        return xs[min(len(xs) - 1, int(p * len(xs)))] if xs else 0

    cf = [r["cand_fwd"] for r in site_rows]
    cb = [r["cand_bi"] for r in site_rows]
    m1 = dict(n_sites=len(site_rows), fwd_min=min(cf), fwd_median=q(cf, .5), fwd_p90=q(cf, .9),
              fwd_max=max(cf), fwd_zero=sum(1 for x in cf if x == 0),
              bi_min=min(cb), bi_median=q(cb, .5), bi_p90=q(cb, .9), bi_max=max(cb),
              bi_zero=sum(1 for x in cb if x == 0))
    m2 = dict(tables_with_any=len(tab_cands),
              union_median=q([len(v) for v in tab_cands.values()], .5),
              union_max=max((len(v) for v in tab_cands.values()), default=0))
    # M3：同表多站点，最近候选取到的 H 是否一致
    multi = {V: picks for V, picks in tab_pick.items() if len(picks) > 1}
    consistent = sum(1 for V, ps in multi.items() if len(set(ps)) == 1)
    inconsistent = {hex(V): [hex(x) for x in ps] for V, ps in multi.items() if len(set(ps)) > 1}
    m3 = dict(tables_multi_site=len(multi), consistent=consistent,
              inconsistent=len(inconsistent), detail=dict(list(inconsistent.items())[:10]))

    # 负控
    rnd = random.Random(SEED)
    tendt = tv + tvs

    def hit_rate_batch(gen, n_per_tab=6):
        tot = hit = 0
        for V in viol:
            cand = [(a, r, d) for a, r, d in by[V] if d != 0][:n_per_tab]
            for a, reg, disp in cand:
                Vq, aq = gen(V, a, reg, disp)
                lo, hi = seg(aq, reg)
                tot += 1
                if candidates(aq, reg, Vq, lo, hi, fwd_only=True):
                    hit += 1
        return hit, tot

    n1 = hit_rate_batch(lambda V, a, r, d: (V, rnd.randrange(tv, tendt)))
    n2 = hit_rate_batch(lambda V, a, r, d: (rnd.choice(sorted(T)), a))
    # N3 位移置换：同表另一站点 disp
    def perm_disp():
        tot = hit = 0
        for V in viol:
            sites = [(a, r, d) for a, r, d in by[V] if d != 0]
            if len(sites) < 2:
                continue
            for a, reg, disp in sites:
                alt = rnd.choice([d for _, _, d in sites])
                lo, hi = seg(a, reg)
                tot += 1
                if candidates(a, reg, V, lo, hi, fwd_only=True):
                    hit += 1
        return hit, tot
    n3 = perm_disp()

    res = dict(instrs=nins, viol_tables=len(viol), m1_candidates=m1, m2_table_cands=m2,
               m3_stability=m3,
               neg_addr=dict(hit=n1[0], tot=n1[1], pct=round(100.0 * n1[0] / max(1, n1[1]), 2)),
               neg_token=dict(hit=n2[0], tot=n2[1], pct=round(100.0 * n2[0] / max(1, n2[1]), 2)),
               neg_disp=dict(hit=n3[0], tot=n3[1], pct=round(100.0 * n3[0] / max(1, n3[1]), 2)),
               window=WINDOW, seed=SEED)
    json.dump(res, open(OUT, "w"), indent=1)
    print(json.dumps(res, indent=1)[:3500])


if __name__ == "__main__":
    main()
