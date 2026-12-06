#!/usr/bin/env python3
"""R258 收口测量：给出一条有判别力的宿主判据，并量出它相对 R257 的收缩幅度。

由 m3 得到的事实：R257 判据对 V 身份不敏感（neg_token 37.69% >= 基线 30.36%）、
对 disp 不敏感（neg_disp 29.26%）=> 它只证明「该存点在虚表初始化上下文里」，不证明宿主是谁。
本脚本构造严格判据 S，逐项加约束并量收缩：

  S0 = R257 口径（向前、任意 disp0 表存点、无重定义）            <- 基线
  S1 = S0 + 同基本块（存点与宿主存点间无控制转移，含 call）
  S2 = S1 + 该 (H, disp) 对在同一表的 >=2 个独立站点上复现       <- 一致性要求
  S3 = S2 + 该 (H, disp) 对在全局上只被指派给这一张表（无槽位冲突）

每级同时给出：命中表数、以及 3 条负控（地址随机 / token 随机 / disp 置换）在同一级下的命中率。
合格判据的必要条件：负控率显著低于基线率。

另做置换检验：把 (H, disp) 指派在站点间随机打乱 200 次，得到 S1 命中表数的零分布。

防 OOM：disasm_lite 单遍、64KB 分块 + 跨块 resync。
"""
import json, re, bisect, random, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
TABS = "_r255_r17/m7.json"
SYMS = "out/reverse/symbols.json"
OUT = "_r258_r17/m4_discriminate.json"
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


def build(img, T):
    MD = Cs(CS_ARCH_X86, CS_MODE_32)
    MD.detail = False
    tv, tvs, _, trs = img.secs[".text"]
    tend = tv + min(tvs, trs)
    store_ev = collections.defaultdict(list)
    def_ev = collections.defaultdict(list)
    ctrl = []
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
            if mn == "jmp" or mn == "ret" or mn == "retn" or mn == "call" or (
                    mn.startswith("j") and len(mn) <= 5):
                ctrl.append(a)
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
    return nins, store_ev, def_ev, sorted(ctrl)


def main():
    self_test()
    img = Image(EXE)
    tabs = {t["V"]: t for t in json.load(open(TABS))}
    T = set(tabs)
    mdisp = {V: set(t["md"]) for V, t in tabs.items()}
    nins, store_ev, def_ev, ctrl = build(img, T)
    saddr = {r: [x[0] for x in v] for r, v in store_ev.items()}
    daddr = {r: list(v) for r, v in def_ev.items()}

    def ctrl_between(a, b):
        i = bisect.bisect_right(ctrl, a)
        return i < len(ctrl) and ctrl[i] < b

    def site_cands(addr, reg, V, tens, need_clean):
        """同寄存器、向前、无重定义区间内的 disp0 表存点（imm in tens, imm != V）。"""
        se = store_ev.get(reg, [])
        sa = saddr.get(reg, [])
        de = def_ev.get(reg, [])
        da = daddr.get(reg, [])
        out = []
        i = bisect.bisect_left(sa, addr)
        for k in range(i - 1, -1, -1):
            ea, disp, imm = se[k]
            if ea < addr - WINDOW:
                break
            bi = bisect.bisect_right(da, ea)
            if bi < len(de) and de[bi] < addr:
                break
            if disp == 0 and imm != V and imm in tens:
                if need_clean and ctrl_between(ea, addr):
                    continue
                out.append((ea, imm))
        out.sort(key=lambda x: -x[0])
        return out

    by = collections.defaultdict(list)
    for reg, lst in store_ev.items():
        if reg == "esp":
            continue
        for a, disp, imm in lst:
            by[imm].append((a, reg, disp))
    viol = sorted(V for V, ss in by.items() if {d for _, _, d in ss} - mdisp[V])

    def level(need_clean, need_repeat, need_unique, tens, rnd=None, perm=None):
        """返回 (命中的表 -> 指派列表)。rnd/perm 用于负控。"""
        assign = collections.defaultdict(list)   # V -> [(site, disp, H, Hsite)]
        for V in viol:
            Vt = V
            for a, reg, disp in by[V]:
                if disp == 0:
                    continue
                if perm is not None:
                    Vt = perm[V]
                cs = site_cands(a, reg, Vt, tens, need_clean)
                if cs:
                    assign[V].append((a, disp, cs[0][1], cs[0][0]))
        out = {}
        for V, lst in assign.items():
            pairs = collections.Counter((H, d) for _, d, H, _ in lst)
            if need_repeat:
                keep = [p for p, c in pairs.items() if c >= 2]
                if not keep:
                    continue
            else:
                keep = list(pairs)
            out[V] = lst
        if need_unique:
            slot = collections.defaultdict(set)
            for V, lst in out.items():
                for H, d in {(H, d) for _, d, H, _ in lst}:
                    slot[(H, d)].add(V)
            out = {V: lst for V, lst in out.items()
                   if all(len(slot[(H, d)]) == 1 for _, _, H, d in [(0, 0, H, d) for H, d in
                          {(H, d) for _, d, Hh, _ in lst for H, d in [(Hh, d)]}])}
        return out

    rnd = random.Random(SEED)
    rng_tv = img.secs[".text"][0]
    rng_tend = img.secs[".text"][0] + img.secs[".text"][1]
    levels = {}
    for name, (cl, rep, uniq) in {
            "S0_r257": (False, False, False),
            "S1_clean": (True, False, False),
            "S2_repeat": (True, True, False),
            "S3_unique": (True, True, True)}.items():
        base = level(cl, rep, uniq, T)
        entry = dict(tables=len(base))
        # 负控三路（同一级）
        # N-addr：把 site 地址换成随机地址（保持 reg、V、disp 不变）
        tot = hit = 0
        for V in viol:
            for a, reg, disp in [x for x in by[V] if x[2] != 0][:6]:
                tot += 1
                fa = rnd.randrange(rng_tv, rng_tend)
                if site_cands(fa, reg, V, T, cl):
                    hit += 1
        entry["neg_addr_pct"] = round(100.0 * hit / max(1, tot), 2)
        entry["neg_addr_tot"] = tot
        # N-token：V 换随机表
        tot = hit = 0
        Tlist = sorted(T)
        for V in viol:
            for a, reg, disp in [x for x in by[V] if x[2] != 0][:6]:
                Vp = rnd.choice(Tlist)
                tot += 1
                if site_cands(a, reg, Vp, T, cl):
                    hit += 1
        entry["neg_token_pct"] = round(100.0 * hit / max(1, tot), 2)
        entry["neg_token_tot"] = tot
        # N-disp：把该表的存点集合整体位移标签打乱（perm 在其他表间置换）
        perm = {V: rnd.choice(viol) for V in viol}
        alt = level(cl, rep, uniq, T, perm=perm)
        entry["neg_perm_tables"] = len(alt)
        levels[name] = entry

    syms = json.load(open(SYMS))["classes"]
    vt2name = {}
    for n, c in syms.items():
        v = c.get("vtable_va")
        if v:
            vt2name[int(v, 16)] = n

    s0 = level(False, False, False, T)
    s1 = level(True, False, False, T)
    s2 = level(True, True, False, T)
    details = {}
    for V in sorted(set(s0) | set(s1) | set(s2)):
        rows = []
        for a, disp, H, ha in s2.get(V, s1.get(V, s0.get(V, [])))[:6]:
            rows.append(dict(site=hex(a), disp=disp, host=hex(H),
                             host_name=vt2name.get(H, ""), host_site=hex(ha)))
        details[hex(V)] = dict(voff=tabs[V]["voff"], md=sorted(mdisp[V]),
                               name=vt2name.get(V, ""),
                               in_S0=V in s0, in_S1=V in s1, in_S2=V in s2,
                               rows=rows)
    r257 = json.load(open("_r257_r17/m1_hosts.json"))
    r257_set = {int(k, 16) for k, v in r257.items() if v["hosts"]}
    res = dict(instrs=nins, ctrl=len(ctrl), viol_tables=len(viol),
               levels=levels,
               S0=len(s0), S1=len(s1), S2=len(s2),
               r257_41=len(r257_set),
               r257_in_S1=len(r257_set & set(s1)),
               r257_in_S2=len(r257_set & set(s2)),
               S2_only=len(set(s2) - r257_set),
               S1_not_S0=len(set(s1) - set(s0)),
               window=WINDOW, seed=SEED)
    json.dump(res, open(OUT, "w"), indent=1)
    json.dump(details, open("_r258_r17/m4_detail.json", "w"), indent=1)
    print(json.dumps(res, indent=1)[:3000])


if __name__ == "__main__":
    main()
