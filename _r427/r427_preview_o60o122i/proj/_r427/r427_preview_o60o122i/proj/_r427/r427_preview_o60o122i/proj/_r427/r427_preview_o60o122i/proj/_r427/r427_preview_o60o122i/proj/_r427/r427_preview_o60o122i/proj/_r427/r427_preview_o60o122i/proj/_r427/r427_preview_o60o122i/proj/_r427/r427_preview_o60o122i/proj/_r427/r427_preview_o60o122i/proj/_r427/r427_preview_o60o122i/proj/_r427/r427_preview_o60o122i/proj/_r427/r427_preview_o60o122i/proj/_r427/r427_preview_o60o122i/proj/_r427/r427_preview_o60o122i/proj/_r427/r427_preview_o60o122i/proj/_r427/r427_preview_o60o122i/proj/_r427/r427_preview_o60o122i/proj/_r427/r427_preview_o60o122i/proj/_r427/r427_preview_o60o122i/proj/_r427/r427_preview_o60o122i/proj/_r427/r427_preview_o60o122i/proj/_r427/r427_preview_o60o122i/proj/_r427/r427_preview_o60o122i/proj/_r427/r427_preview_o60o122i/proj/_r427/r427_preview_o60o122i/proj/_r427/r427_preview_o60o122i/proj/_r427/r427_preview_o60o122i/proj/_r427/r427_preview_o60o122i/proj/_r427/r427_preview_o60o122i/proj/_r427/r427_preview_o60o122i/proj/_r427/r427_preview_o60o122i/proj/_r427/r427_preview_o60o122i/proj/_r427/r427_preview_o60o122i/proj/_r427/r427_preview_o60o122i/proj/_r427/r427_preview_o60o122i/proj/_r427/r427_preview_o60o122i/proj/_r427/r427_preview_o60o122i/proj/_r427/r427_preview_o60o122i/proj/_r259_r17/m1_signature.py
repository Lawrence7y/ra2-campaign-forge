#!/usr/bin/env python3
"""R259 主会话独立证据线：宿主构造点普查 + 清零族签名（两条都自带负控）。

问题：R258 的 8 张宿主身份只靠一条判据（同寄存器 disp0 装宿主表在前 / 窗口 4096B / 禁 jmp,jcc,ret）。
      有没有**信息上与它不重叠**的观察能独立支持或推翻这 8 对？

观察 O1（宿主构造点普查）：若 H 真是宿主类，则 H 在 .text 里的**每一个** disp0 装表点（构造点）
      所在函数中，都应当出现「同寄存器、同段、位移 == disp、值 == V」的成员装表点。
      真成员 => 每个构造点都带该成员（或至少在多数构造点带）；
      巧合相邻 => 只在偶然那一个构造点带，其它构造点不带。
      负控 N1：把 disp 换成同函数内另一个真存点的位移（随机）后同判据命中率。
      负控 N2：把 V 换成随机表 token（保持 H 与 disp 不变），命中率。
观察 O2（清零族签名，探索性）：容器成员在宿主构造器里通常紧跟清零（+4/+8/+0xC 立即数 0）。
      正控 P1：容器类自身构造器（装自身表处）同判据命中率。
      负控 N3：同函数内随机位移处同判据命中率。

防 OOM：disasm_lite 64KB 分块 + 跨块 resync，只留事件，不保留指令流。
"""
import json, re, bisect, random, collections, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
TABS = "_r255_r17/m7.json"
PAIRS = "_r258_r17/m5_B_forbid_br_only.json"
OUT = "_r259_r17/m1_signature.json"
CH = 0x10000
SEED = 20261130

MEM_RE = re.compile(r"^(?:dword ptr )\[([a-z]{2,3})(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$")
REG = re.compile(r"^e(ax|bx|cx|dx|si|di|bp|sp)$")
DEF_MN = ("pop", "xor", "add", "sub", "and", "or", "inc", "dec", "shl", "shr",
          "imul", "mul", "not", "neg", "adc", "sbb", "xchg")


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
    # 正控 8 条
    assert parse_mem("dword ptr [esi]") == ("esi", 0)
    assert parse_mem("dword ptr [esi + 4]") == ("esi", 4)
    assert parse_mem("dword ptr [esi + 0x5518]") == ("esi", 0x5518)
    assert parse_mem("dword ptr [esi - 8]") == ("esi", -8)
    assert parse_mem("dword ptr [ebp - 0xc]") == ("ebp", -12)
    assert parse_mem("dword ptr [eax]") == ("eax", 0)
    assert parse_mem("dword ptr [edi + 0xbc]") == ("edi", 188)
    assert parse_mem("dword ptr [esi + 0xc]")[1] == parse_mem("dword ptr [esi + 12]")[1]
    # 反控 8 条
    assert parse_mem("dword ptr [0xabfda0]") is None
    assert parse_mem("dword ptr [eax + ecx*4]") is None
    assert parse_mem("byte ptr [eax + 4]") is None
    assert parse_mem("dword ptr [esp + 4]") == ("esp", 4)      # 解析成功但主流程排除 esp
    assert parse_mem("dword ptr [esi + 4][ebp]") is None
    assert parse_mem("esi") is None
    assert parse_mem("dword ptr [esi + eax]") is None
    assert parse_mem("qword ptr [esi]") is None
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


def scan(img):
    MD = Cs(CS_ARCH_X86, CS_MODE_32)
    MD.detail = False
    tv, tvs, trp, trs = img.secs[".text"]
    tend = tv + min(tvs, trs)
    ev = collections.defaultdict(list)
    rets = []
    nins = 0
    cur = tv
    while cur < tend:
        end = min(cur + CH, tend)
        o = img.off(cur)
        last = cur
        for a, size, mn, op in MD.disasm_lite(img.data[o:o + (end - cur)], cur):
            if a + size > end:
                break
            nins += 1
            last = a + size
            if mn in ("ret", "retn"):
                rets.append(a + size)
                continue
            if not op:
                continue
            if "," not in op:
                d = op.strip()
                if mn in ("inc", "dec", "not", "neg", "pop") and REG.match(d):
                    ev[d].append((a, "D", 0, 0))
                continue
            dst, src = op.split(",", 1)
            dst = dst.strip(); src = src.strip()
            pm = parse_mem(dst)
            if pm is not None:
                if src.startswith("0x") or re.match(r"^-?\d+$", src):
                    ev[pm[0]].append((a, "S", pm[1], _num(src)))
                continue
            if REG.match(dst) and mn in DEF_MN + ("mov", "lea", "movzx", "movsx"):
                ev[dst].append((a, "D", 0, 0))
        cur = last if last > cur else cur + 1
    rets.sort()
    return ev, rets, nins


def main():
    self_test()
    img = Image(EXE)
    tabs = json.load(open(TABS))
    T = {t["V"] for t in tabs}
    syms = json.load(open("out/reverse/symbols.json"))["classes"]
    name = {}
    for n, c in syms.items():
        v = c.get("vtable_va")
        if v:
            name[int(v, 16)] = n

    ev, rets, nins = scan(img)

    def fn_of(addr):
        return bisect.bisect_left(rets, addr)

    def seg_ok(reg, a1, a2):
        lst = ev.get(reg) or []
        lo, hi = min(a1, a2), max(a1, a2)
        i = bisect.bisect_right(lst, (lo, "\xff"))
        j = bisect.bisect_left(lst, (hi,))
        for k in range(i, j):
            if lst[k][1] == "D":
                return False
        return True

    # 全部存点（非 esp）
    stores = []
    for reg, lst in ev.items():
        if reg == "esp":
            continue
        for ea, kind, disp, imm in lst:
            if kind == "S":
                stores.append((ea, reg, disp, imm))
    stores.sort()
    site2reg = {ea: reg for ea, reg, d, i in stores}
    # 每函数 -> 存点列表（用函数 id 索引）
    fn_stores = collections.defaultdict(list)
    for ea, reg, disp, imm in stores:
        fn_stores[fn_of(ea)].append((ea, reg, disp, imm))

    def member_present(f, reg, disp, val, excl_site=None):
        for ea, r, d, i in fn_stores[f]:
            if r == reg and d == disp and i == val and ea != excl_site:
                if seg_ok(reg, ea, excl_site or ea):
                    return ea
        return None

    def zero_sig(f, reg, base_disp, anchor):
        got = set()
        for ea, r, d, i in fn_stores[f]:
            if r != reg or i != 0:
                continue
            if d - base_disp in (4, 8, 12) and seg_ok(reg, ea, anchor):
                got.add(d - base_disp)
        return sorted(got)

    pairs = json.load(open(PAIRS))
    rnd = random.Random(SEED)

    out = []
    for V, lst in pairs.items():
        Vv = int(V, 16)
        for p in lst:
            site = int(p["site"], 16)
            host = int(p["host"], 16)
            disp = p["disp"]
            reg = site2reg.get(site)
            if reg is None:
                out.append(dict(V=V, site=p["site"], host=p["host"], disp=disp, reg=None,
                                note="reg-unknown"))
                continue
            # O1：H 的全部 disp0 构造点 -> 各自所在函数是否也装 V@disp
            h_sites = [(ea, r) for ea, r, d, i in stores if d == 0 and i == host]
            h_fn = collections.defaultdict(list)
            for ea, r in h_sites:
                h_fn[fn_of(ea)].append((ea, r))
            cov = []
            for f, ss in h_fn.items():
                for ea, r in ss:
                    m = member_present(f, r, disp, Vv, ea)
                    cov.append(dict(h_site=hex(ea), reg=r, fn=f,
                                    member=(hex(m) if m else None)))
            ok = sum(1 for c in cov if c["member"])
            # 负控 N1：同函数随机位移
            f0 = fn_of(site)
            alt = [(ea, r, d) for ea, r, d, i in fn_stores[f0] if r == reg and d != disp and d != 0]
            n1 = None
            if alt:
                ea2, r2, d2 = alt[rnd.randrange(len(alt))]
                n1 = dict(alt_disp=d2, alt_site=hex(ea2),
                          member=bool(member_present(f0, r2, d2, Vv, site)))
            # 负控 N2：随机表 token
            others = sorted(T - {Vv})
            rv = others[rnd.randrange(len(others))]
            n2 = dict(rand_V=hex(rv), member=bool(member_present(f0, reg, disp, rv, site)))
            z = zero_sig(f0, reg, disp, site)
            out.append(dict(V=V, Vname=name.get(Vv, ""), site=p["site"], host=p["host"],
                            Hname=name.get(host, ""), disp=disp, reg=reg,
                            h_ctor_sites=len(h_fn), h_ctor_fn=len(cov), h_ctor_with_member=ok,
                            h_ctor_detail=cov[:12], n1=n1, n2=n2, zero=z))

    # 正控 P1：容器类自身装表点的清零签名
    pos = []
    seen = set()
    for V in pairs:
        Vv = int(V, 16)
        for ea, reg, disp, imm in stores:
            if imm != Vv or (Vv, ea) in seen:
                continue
            seen.add((Vv, ea))
            f = fn_of(ea)
            n1 = None
            alt = [(e, r, d) for e, r, d, i in fn_stores[f] if r == reg and d != disp]
            if alt:
                e2, r2, d2 = alt[rnd.randrange(len(alt))]
                n1 = d2
            pos.append(dict(V=V, site=hex(ea), disp=disp, reg=reg, zero=zero_sig(f, reg, disp, ea),
                            ctrl_disp=n1,
                            ctrl_zero=(zero_sig(f, reg, n1, ea) if n1 is not None else None)))

    # 负控 N3：随机位移处清零签名（用 pos 的 ctrl 与全部真存点统计）
    allzero = sum(1 for ea, r, d, i in stores if i == 0 and d != 0)

    def rate(rows_, key):
        tot = len(rows_)
        full = sum(1 for r in rows_ if r.get(key) and len(r[key]) >= 3)
        any1 = sum(1 for r in rows_ if r.get(key))
        return dict(pct=round(100.0 * full / max(1, tot), 2), full=full, any=any1, tot=tot)

    real = [r for r in out if r.get("reg")]
    n1rows = [dict(zero_n=1 if (r["n1"] and r["n1"]["member"]) else 0) for r in real if r.get("n1")]
    res = dict(
        instrs=nins, stores=len(stores), zero_stores_total=allzero, tables=len(T),
        pairs_sites=len(real),
        O1_ctor_sites_total=sum(r["h_ctor_fn"] for r in real),
        O1_ctor_sites_with_member=sum(r["h_ctor_with_member"] for r in real),
        O1_pct=round(100.0 * sum(r["h_ctor_with_member"] for r in real) /
                     max(1, sum(r["h_ctor_fn"] for r in real)), 2),
        N1_pct=round(100.0 * sum(1 for r in real if r.get("n1") and r["n1"]["member"]) /
                     max(1, sum(1 for r in real if r.get("n1"))), 2),
        N2_pct=round(100.0 * sum(1 for r in real if r.get("n2") and r["n2"]["member"]) /
                     max(1, len(real)), 2),
        O2_pairs_any=rate([dict(zero_n=r["zero"]) for r in real], "zero_n"),
        O2_pos=rate([dict(zero_n=r["zero"]) for r in pos], "zero_n"),
        O2_pos_ctrl=rate([dict(zero_n=r["ctrl_zero"]) for r in pos if r["ctrl_zero"]], "zero_n"),
        seed=SEED,
    )
    json.dump(dict(metrics=res, pairs=out, pos=pos), open(OUT, "w"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
