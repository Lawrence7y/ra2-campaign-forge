#!/usr/bin/env python3
"""R258 统计收口：B 档判据（禁 jmp/jcc/ret，允许 call）的 8 张命中是真结构还是抽样噪声？

置换检验：保持「每张违例表有哪些存点（地址/寄存器/位移）」不变，把【表的身份 V】在 98 张表之间
随机置换（即把 A 表的位移集合冒充成 B 表的），重算命中表数，得到零分布。
判据函数与 m5_calibrate.py 的 B 档完全同一实现（本文件自带一份，逐条一致）。

另做两项结构一致性检验：
  C1 全局槽位唯一：在全体（不只是违例表）的 disp0 表存点上，统计同一 (host, disp) 槽
     被指派给 >=2 张不同成员表的次数。B 档若为真结构，其 8 对不应落在冲突槽位里。
  C2 B 档 8 对的 host 表 md 是否包含该 disp：若包含则「host md 本就声明了这个偏移」，是最强的结构自洽。

防 OOM：disasm_lite 单遍、64KB 分块 + 跨块 resync。
"""
import json, re, bisect, random, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
TABS = "_r255_r17/m7.json"
SYMS = "out/reverse/symbols.json"
OUT = "_r258_r17/m6_permtest.json"
SEED = 20261130
WINDOW = 65536
NPERM = 2000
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
    assert parse_mem("dword ptr [esi + 4]")[1] == parse_mem("dword ptr [esi + 0x4]")[1]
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

    # 站点预抽取（置换时复用，避免重复扫描）
    sites = {V: [(a, reg, disp) for a, reg, disp in by[V] if disp != 0] for V in viol}

    def hit_tables(assign_map):
        """assign_map: V(原表) -> 身份 Vx（用于判 != V 的排除）"""
        hits = {}
        for V, ss in sites.items():
            Vx = assign_map[V]
            rows = []
            for a, reg, disp in ss:
                p = pick(a, reg, Vx)
                if p:
                    rows.append((a, disp, p[1], p[0]))
            if rows:
                hits[V] = rows
        return hits

    obs = hit_tables({V: V for V in viol})
    obs_n = len(obs)

    rnd = random.Random(SEED)
    dist = []
    for _ in range(NPERM):
        perm = viol[:]
        rnd.shuffle(perm)
        dist.append(len(hit_tables(dict(zip(viol, perm)))))
    dist.sort()
    ge = sum(1 for x in dist if x >= obs_n)
    pval = (ge + 1) / (NPERM + 1)
    res = dict(
        instrs=nins, viol_tables=len(viol), nperm=NPERM, seed=SEED,
        observed_hit_tables=obs_n,
        null_min=dist[0], null_median=dist[NPERM // 2],
        null_p95=dist[int(.95 * NPERM)], null_max=dist[-1],
        null_ge_observed=ge, p_value=round(pval, 5),
        null_mean=round(sum(dist) / len(dist), 2),
    )

    # C1 全局槽位唯一（用 obs 的指派 + 全体 disp0 存点）
    slot = collections.defaultdict(set)
    for V, rows in obs.items():
        seen = set()
        for a, disp, H, ha in rows:
            if (H, disp) in seen:
                continue
            seen.add((H, disp))
            slot[(H, disp)].add(V)
    conflicts = {f"{hex(H)}+{d}": sorted(hex(x) for x in s)
                 for (H, d), s in slot.items() if len(s) > 1}
    res["c1_slot_conflicts"] = len(conflicts)
    res["c1_detail"] = dict(list(conflicts.items())[:12])

    # C2 host md 是否包含该 disp
    c2_ok, c2_no, c2_detail = 0, 0, []
    syms = json.load(open(SYMS))["classes"]
    vt2name = {}
    for n, c in syms.items():
        v = c.get("vtable_va")
        if v:
            vt2name[int(v, 16)] = n
    per_table = {}
    for V, rows in obs.items():
        ds = {(H, disp) for _, disp, H, _ in rows}
        ent = []
        for H, disp in ds:
            inmd = disp in mdisp[H]
            c2_ok += int(inmd)
            c2_no += int(not inmd)
            ent.append(dict(host=hex(H), host_name=vt2name.get(H, ""), disp=disp,
                            disp_in_host_md=inmd))
        per_table[hex(V)] = dict(name=vt2name.get(V, ""), voff=tabs[V]["voff"],
                                 pairs=ent)
    res["c2_disp_in_host_md"] = c2_ok
    res["c2_disp_not_in_host_md"] = c2_no
    res["c2_detail"] = per_table
    json.dump(res, open(OUT, "w"), indent=1)
    print(json.dumps({k: v for k, v in res.items() if k not in ("c2_detail",)}, indent=1)[:2500])
    print("--- c2 pairs ---")
    for k, v in per_table.items():
        print(k, v["name"], v["pairs"])


if __name__ == "__main__":
    main()
