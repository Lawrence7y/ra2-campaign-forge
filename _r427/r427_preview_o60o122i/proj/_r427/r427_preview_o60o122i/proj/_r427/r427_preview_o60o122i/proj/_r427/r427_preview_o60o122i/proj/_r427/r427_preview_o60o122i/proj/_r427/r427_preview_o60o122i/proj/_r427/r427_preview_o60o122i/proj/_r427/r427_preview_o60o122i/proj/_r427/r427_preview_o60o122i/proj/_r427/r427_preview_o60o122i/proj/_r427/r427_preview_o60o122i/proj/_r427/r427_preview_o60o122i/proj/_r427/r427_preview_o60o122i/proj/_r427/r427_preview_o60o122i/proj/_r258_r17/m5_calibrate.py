#!/usr/bin/env python3
"""R258 判据校准：把「控制转移」拆成 {call, jmp/jcc/ret} 两类，量各自对命中的影响。

S1 把 call 也算作链断，可能过度严格：真实构造函数常先装主营地表、再 call 基类 ctor、
回来后继续写成员。本脚本按控制转移类型分档：
  A 全无（不含 call）
  B 允许 call，禁止 jmp/jcc/ret（跨基本块跳转才算断链）
  C 全禁（= R258 的 S1）
另对每档做 token 随机负控，并给出表级命中的交集/差集。

防 OOM：disasm_lite 单遍、64KB 分块 + 跨块 resync。
"""
import json, re, bisect, random, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
TABS = "_r255_r17/m7.json"
SYMS = "out/reverse/symbols.json"
OUT = "_r258_r17/m5_calibrate.json"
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
    br = []      # jmp/jcc/ret
    calls = []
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
            if mn == "call":
                calls.append(a)
            elif mn in ("jmp", "ret", "retn") or (mn.startswith("j") and len(mn) <= 5):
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

    by = collections.defaultdict(list)
    for reg, lst in store_ev.items():
        if reg == "esp":
            continue
        for a, disp, imm in lst:
            by[imm].append((a, reg, disp))
    viol = sorted(V for V, ss in by.items() if {d for _, _, d in ss} - mdisp[V])

    def pick(addr, reg, V, forbid):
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
                if forbid == "all" and (between(br, ea, addr) or between(calls, ea, addr)):
                    continue
                if forbid == "br" and between(br, ea, addr):
                    continue
                return (ea, imm)
        return None

    res = {}
    sets = {}
    for name, forbid in (("C_forbid_all", "all"), ("B_forbid_br_only", "br"), ("A_forbid_none", "none")):
        tabs_hit = {}
        for V in viol:
            rows = []
            for a, reg, disp in by[V]:
                if disp == 0:
                    continue
                p = pick(a, reg, V, forbid)
                if p:
                    rows.append(dict(site=a, disp=disp, host=p[1], host_site=p[0]))
            if rows:
                tabs_hit[V] = rows
        sets[name] = set(tabs_hit)
        rnd = random.Random(SEED)
        tot = hit = 0
        Tlist = sorted(T)
        for V in viol:
            for a, reg, disp in [x for x in by[V] if x[2] != 0][:6]:
                Vp = rnd.choice(Tlist)
                tot += 1
                if pick(a, reg, Vp, forbid):
                    hit += 1
        # 一致性：同一 V 多站点 (host,disp) 是否唯一
        consistent = sum(1 for V, rows in tabs_hit.items()
                         if len({(r["host"], r["disp"]) for r in rows}) == 1)
        res[name] = dict(tables=len(tabs_hit), consistent_tables=consistent,
                         neg_token_pct=round(100.0 * hit / max(1, tot), 2), neg_token_tot=tot)
        json.dump({hex(V): [dict(site=hex(r["site"]), disp=r["disp"], host=hex(r["host"]),
                                 host_site=hex(r["host_site"])) for r in rows]
                   for V, rows in tabs_hit.items()},
                  open(f"_r258_r17/m5_{name}.json", "w"), indent=1)

    syms = json.load(open(SYMS))["classes"]
    vt2name = {}
    for n, c in syms.items():
        v = c.get("vtable_va")
        if v:
            vt2name[int(v, 16)] = n
    bset = sets["B_forbid_br_only"]
    named = {}
    for V in sorted(bset):
        named[hex(V)] = vt2name.get(V, "")
    res["B_tables_named"] = named
    res["diff_A_minus_B"] = sorted(hex(x) for x in sets["A_forbid_none"] - bset)
    res["diff_B_minus_A"] = sorted(hex(x) for x in bset - sets["A_forbid_none"])
    res["diff_B_minus_C"] = sorted(hex(x) for x in bset - sets["C_forbid_all"])
    res["instrs"] = nins
    res["viol_tables"] = len(viol)
    json.dump(res, open(OUT, "w"), indent=1)
    print(json.dumps(res, indent=1)[:4000])


if __name__ == "__main__":
    main()
