#!/usr/bin/env python3
"""R258 主测量：R257 的「41 有宿主 / 57 无」是二进制事实，还是判据隐含假设「线性地址序=执行序」的产物？

对每个（违例表 V, 非零位移存点 S）：
  在同基址寄存器链上找 `mov [reg+0], H`（H∈表集合, H!=V），其间 reg 未被重定义。
  按 S 与 H 的相对位置与二者之间的控制转移分类：
    fwd-clean       H 在 S 之前，且 (S,H) 之间无控制转移   -> 执行序即地址序，宿主先装
    fwd-cross       H 在 S 之前，但之间有控制转移（回跳/分支），地址序≠执行序
    bwd-clean       H 在 S 之后，且之间无控制转移          -> 同基本块内地址序=执行序，成员先写
    bwd-cross       H 在 S 之后，但之间有控制转移
判据修正版 = 只接受 clean（同基本块）。用 cross 比例直接检验「地址序=执行序」这一假设。

过拟合检查（对 clean 版新增的解析做两项独立一致性检验）：
  C1 槽位矛盾：同一 (H, disp) 槽被指派 ≥2 个不同 V 的次数。
  C2 站点一致：同一 V 在多个站点解析出的 (H, disp) 是否一致。

负控：
  N1 地址替换：把 S 换成 .text 内伪随机地址（寄存器不变），同一判据命中率应低。
  N2 位移置换：把该表存点的 disp 换成同表其它存点的 disp，命中不应系统性上升。

防 OOM：disasm_lite 单遍、64KB 分块 + 跨块 resync；只留事件。
"""
import json, re, bisect, random, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
TABS = "_r255_r17/m7.json"
SYMS = "out/reverse/symbols.json"
OUT = "_r258_r17/m2_exec_order.json"
SEED = 20261130
WINDOW = 65536

MEM_RE = re.compile(r"^(?:dword ptr )\[([a-z]{2,3})(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$")
REG = re.compile(r"^e(ax|bx|cx|dx|si|di|bp|sp)$")
CTRL = ("jmp", "ret", "call", "retn")
JCC = tuple("j" + c for c in (
    "a", "ae", "b", "be", "e", "g", "ge", "l", "le", "ne", "no", "np", "ns",
    "o", "p", "s", "z", "cxz", "ecxz"))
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
    assert "jne" in JCC and "jmp" not in JCC and "jp" in JCC
    assert "ret" in CTRL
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
    tv, tvs, trp, trs = img.secs[".text"]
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
            if mn in CTRL or mn in JCC:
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
    voff = {V: t["voff"] for V, t in tabs.items()}
    nins, store_ev, def_ev, ctrl = build(img, T)
    saddr = {r: [x[0] for x in v] for r, v in store_ev.items()}
    daddr = {r: list(v) for r, v in def_ev.items()}

    def ctrl_between(a, b):
        i = bisect.bisect_right(ctrl, a)
        return i < len(ctrl) and ctrl[i] < b

    def resolve(addr, reg, V, tens=None):
        """返回 (kind, host, host_addr)。kind ∈ fwd-clean/fwd-cross/bwd-clean/bwd-cross/none/blocked"""
        se = store_ev.get(reg, [])
        sa = saddr.get(reg, [])
        de = def_ev.get(reg, [])
        da = daddr.get(reg, [])
        # 向前
        i = bisect.bisect_left(sa, addr)
        distinct = collections.Counter()
        for k in range(i - 1, -1, -1):
            ea, disp, imm = se[k]
            if ea < addr - WINDOW:
                break
            bi = bisect.bisect_right(da, ea)
            if bi < len(de) and de[bi] < addr:
                break          # 中间有重定义：链断，且不再向后越过
            if disp == 0 and imm != V and imm in T:
                return ("fwd-clean" if not ctrl_between(ea, addr) else "fwd-cross"), imm, ea
        # 向后
        j = bisect.bisect_right(sa, addr)
        for k in range(j, len(se)):
            ea, disp, imm = se[k]
            if ea > addr + WINDOW:
                break
            bi = bisect.bisect_right(da, addr)
            if bi < len(de) and de[bi] < ea:
                break
            if disp == 0 and imm != V and imm in T:
                return ("bwd-clean" if not ctrl_between(addr, ea) else "bwd-cross"), imm, ea
        return "none", None, None

    by = collections.defaultdict(list)
    for reg, lst in store_ev.items():
        if reg == "esp":
            continue
        for a, disp, imm in lst:
            by[imm].append((a, reg, disp))
    viol = sorted(V for V, ss in by.items() if {d for _, _, d in ss} - mdisp[V])

    syms = json.load(open(SYMS))["classes"]
    vt2name = {}
    for n, c in syms.items():
        v = c.get("vtable_va")
        if v:
            vt2name[int(v, 16)] = n

    site_kinds = collections.Counter()
    tab_kind = {}
    detail = {}
    for V in viol:
        kinds = collections.Counter()
        best = []
        for a, reg, disp in by[V]:
            if disp == 0:
                continue
            kind, host, ha = resolve(a, reg, V)
            kinds[kind] += 1
            site_kinds[kind] += 1
            if host is not None:
                best.append(dict(site=a, reg=reg, disp=disp, kind=kind,
                                 host=host, host_site=ha))
        for k in ("fwd-clean", "fwd-cross", "bwd-clean", "bwd-cross"):
            if kinds[k]:
                tab_kind.setdefault(V, k)
                break
        else:
            tab_kind[V] = "none"
        detail[V] = dict(voff=voff[V], md=sorted(mdisp[V]), n=len(by[V]),
                         name=vt2name.get(V, ""), kinds=dict(kinds), res=best[:8])

    # 表级计数（按强到弱优先级取第一条证据）
    def tabs_by(accept):
        out = []
        for V, info in detail.items():
            if any(r["kind"] in accept for r in info["res"]):
                out.append(V)
        return out

    clean = tabs_by(("fwd-clean", "bwd-clean"))
    anyhit = tabs_by(("fwd-clean", "fwd-cross", "bwd-clean", "bwd-cross"))

    # C1 槽位矛盾：clean 版 (host,disp) -> 表集合
    slot = collections.defaultdict(set)
    for V in clean:
        for r in detail[V]["res"]:
            if r["kind"] in ("fwd-clean", "bwd-clean"):
                slot[(r["host"], r["disp"])].add(V)
                break
    contra = {f"{hex(h)}+{d}": sorted(hex(x) for x in s) for (h, d), s in slot.items() if len(s) > 1}
    # 同样的度量在 FWD-only 版（R257 口径）上
    slot_f = collections.defaultdict(set)
    for V in tabs_by(("fwd-clean", "fwd-cross")):
        for r in detail[V]["res"]:
            if r["kind"] in ("fwd-clean", "fwd-cross"):
                slot_f[(r["host"], r["disp"])].add(V)
                break
    contra_f = {f"{hex(h)}+{d}": sorted(hex(x) for x in s) for (h, d), s in slot_f.items() if len(s) > 1}

    # C2 站点一致：同一 V 多站点解析的 (host,disp) 是否一致
    incon = {}
    for V in clean:
        hs = {(r["host"], r["disp"]) for r in detail[V]["res"] if r["kind"] in ("fwd-clean", "bwd-clean")}
        if len(hs) > 1:
            incon[hex(V)] = sorted((hex(h), d) for h, d in hs)

    # 负控 N1：地址替换
    rnd = random.Random(SEED)
    tv, tvs, _, _ = img.secs[".text"]
    tend = tv + tvs
    n1_tot = n1_hit = 0
    for V in viol:
        cand = [(a, r, d) for a, r, d in by[V] if d != 0][:6]
        for a, reg, disp in cand:
            fake = rnd.randrange(tv, tend)
            n1_tot += 1
            if resolve(fake, reg, V)[0] != "none":
                n1_hit += 1
    # 负控 N2：把存点 imm 换成随机表 token（保持地址/寄存器/位移不变），看是否假命中
    n2_tot = n2_hit = 0
    Tlist = sorted(T)
    for V in viol:
        cand = [(a, r, d) for a, r, d in by[V] if d != 0][:6]
        for a, reg, disp in cand:
            Vp = rnd.choice(Tlist)
            n2_tot += 1
            if resolve(a, reg, Vp)[0] != "none":
                n2_hit += 1

    res = dict(
        instrs=nins, ctrl_insns=len(ctrl), tables=len(tabs),
        tables_with_stores=len(by), viol_tables=len(viol),
        site_kinds=dict(site_kinds),
        tabs_clean=len(clean), tabs_any=len(anyhit),
        tabs_by_primary_kind=dict(collections.Counter(tab_kind.values())),
        c1_slot_conflicts_clean=len(contra), c1_slot_conflicts_fwd=len(contra_f),
        c1_detail=contra, c1_detail_fwd=dict(list(contra_f.items())[:6]),
        c2_site_inconsistent=len(incon), c2_detail=dict(list(incon.items())[:8]),
        neg_addr_hit_pct=round(100.0 * n1_hit / max(1, n1_tot), 2), neg_addr_tot=n1_tot,
        neg_token_hit_pct=round(100.0 * n2_hit / max(1, n2_tot), 2), neg_token_tot=n2_tot,
        seed=SEED, window=WINDOW,
    )
    json.dump(res, open(OUT, "w"), indent=1)
    json.dump({hex(V): v for V, v in detail.items()},
              open("_r258_r17/m2_detail.json", "w"), indent=1)
    print(json.dumps(res, indent=1)[:4000])


if __name__ == "__main__":
    main()
