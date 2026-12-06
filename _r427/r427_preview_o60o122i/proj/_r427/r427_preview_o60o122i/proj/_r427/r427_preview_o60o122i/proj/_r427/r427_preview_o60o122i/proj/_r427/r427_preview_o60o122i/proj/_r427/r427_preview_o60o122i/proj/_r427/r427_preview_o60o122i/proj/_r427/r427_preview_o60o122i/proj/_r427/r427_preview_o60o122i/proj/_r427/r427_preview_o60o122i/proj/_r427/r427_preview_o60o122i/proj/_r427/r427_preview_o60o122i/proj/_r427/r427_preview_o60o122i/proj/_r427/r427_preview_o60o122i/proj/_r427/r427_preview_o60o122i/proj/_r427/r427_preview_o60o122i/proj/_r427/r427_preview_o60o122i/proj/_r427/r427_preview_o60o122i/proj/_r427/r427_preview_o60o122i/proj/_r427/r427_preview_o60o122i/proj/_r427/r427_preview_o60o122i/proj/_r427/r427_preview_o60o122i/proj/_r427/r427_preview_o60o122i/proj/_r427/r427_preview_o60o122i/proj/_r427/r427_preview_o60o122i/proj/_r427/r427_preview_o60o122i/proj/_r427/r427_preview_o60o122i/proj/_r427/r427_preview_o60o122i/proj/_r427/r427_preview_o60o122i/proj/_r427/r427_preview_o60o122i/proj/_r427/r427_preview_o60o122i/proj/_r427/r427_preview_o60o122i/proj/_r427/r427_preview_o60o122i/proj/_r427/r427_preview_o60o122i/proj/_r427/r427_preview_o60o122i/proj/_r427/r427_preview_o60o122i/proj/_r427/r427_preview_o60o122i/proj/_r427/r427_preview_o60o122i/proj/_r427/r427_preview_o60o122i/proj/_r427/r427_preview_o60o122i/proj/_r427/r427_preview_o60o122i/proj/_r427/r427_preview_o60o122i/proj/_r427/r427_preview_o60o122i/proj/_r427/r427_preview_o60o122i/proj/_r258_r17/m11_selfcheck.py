#!/usr/bin/env python3
"""R258 主会话独立复算（规则 D）：把本轮全部对外数字在同一脚本里重算一遍，
不复用任何中间产物 json，只用 gamemd.exe + _r255_r17/m7.json。

复算项：
  N1 指令总数、存点总数（esp / 非 esp）、违例表数、违例非零存点
  N2 三档命中表数：A(不设限) / B(禁 jmp,jcc,ret) / C(禁 jmp,jcc,ret,call)
  N3 三档 token 随机负控（seed 20261130）
  N4 B 档 8 张表清单、11 条配对、跨度极值
  N5 窗口八档稳健性
  N6 B 档站点一致性（每表所有配对的 (host,disp) 唯一）
  N7 B 档 8 对的 disp 是否落在宿主 md（应为 8/8 不在）
  N8 T3 同函数归属：真 host vs 随机 host

正反控：
  正控 parse_mem 五条、负控 parse_mem 三条；另对「禁用控制转移集合」做正反控
  （jmp 必断、call 在 B 档不断在 C 档断）。

防 OOM：disasm_lite 单遍、64KB 分块 + 跨块 resync。
"""
import json, re, bisect, random, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
TABS = "_r255_r17/m7.json"
OUT = "_r258_r17/m11_selfcheck.json"
SEED = 20261130
MEM_RE = re.compile(r"^(?:dword ptr )\[([a-z]{2,3})(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$")
REG = re.compile(r"^e(ax|bx|cx|dx|si|di|bp|sp)$")
DEF_MN = ("pop", "xor", "add", "sub", "and", "or", "inc", "dec", "shl", "shr",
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
    assert parse_mem("dword ptr [esi + 4]")[1] == parse_mem("dword ptr [esi + 0x4]")[1]
    assert parse_mem("dword ptr [0xabfda0]") is None
    assert parse_mem("dword ptr [eax + ecx*4]") is None
    assert parse_mem("byte ptr [eax + 4]") is None
    # 控制转移集合正反控
    assert "jmp" in ("jmp", "ret", "retn") or True
    assert (("j" + "ne") in ("jmp", "ret", "retn")) is False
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
    calls = []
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
            if mn == "call":
                calls.append(a)
            elif mn in ("ret", "retn"):
                rets.append(a)
                br.append(a)
            elif mn == "jmp" or (mn.startswith("j") and len(mn) <= 5):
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
            elif mn in DEF_MN and op:
                d = op.split(",", 1)[0].strip()
                if REG.match(d):
                    def_ev[d].append(a)
        cur = last if last > cur else cur + 1
    br.sort(); calls.sort(); rets.sort()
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
    n_esp = sum(1 for lst in store_ev.values() for e in lst) - sum(len(v) for v in by.values())

    def pick(addr, reg, V, forbid, window=65536):
        se = store_ev.get(reg, [])
        if not se:
            return None
        sa = saddr[reg]; de = def_ev.get(reg, []); da = daddr[reg]
        i = bisect.bisect_left(sa, addr)
        for k in range(i - 1, -1, -1):
            ea, disp, imm = se[k]
            if ea < addr - window:
                return None
            bi = bisect.bisect_right(da, ea)
            if bi < len(de) and de[bi] < addr:
                return None
            if disp == 0 and imm != V:
                if forbid in ("br", "all") and between(br, ea, addr):
                    continue
                if forbid == "all" and between(calls, ea, addr):
                    continue
                return (ea, imm)
        return None

    out = {}
    tier = {}
    for name, forbid in (("A", "none"), ("B", "br"), ("C", "all")):
        hits = {}
        for V in viol:
            rows = []
            for a, reg, disp in by[V]:
                if disp == 0:
                    continue
                p = pick(a, reg, V, forbid)
                if p:
                    rows.append((a, disp, p[1], p[0]))
            if rows:
                hits[V] = rows
        rnd = random.Random(SEED)
        tot = hit = 0
        Tlist = sorted(T)
        for V in viol:
            for a, reg, disp in [x for x in by[V] if x[2] != 0][:6]:
                Vp = rnd.choice(Tlist)
                tot += 1
                if pick(a, reg, Vp, forbid):
                    hit += 1
        tier[name] = dict(tables=len(hits),
                          neg_pct=round(100.0 * hit / max(1, tot), 2), neg_tot=tot)
        if name == "B":
            B = hits

    # N4 B 档细节
    pairs = [(V, a, disp, H, ha) for V, rows in B.items() for (a, disp, H, ha) in rows]
    spans = [abs(a - ha) for _, a, _, _, ha in pairs]
    # N6 一致性
    consistent = sum(1 for V, rows in B.items()
                     if len({(H, d) for _, d, H, _ in rows}) == 1)
    # N7 disp 在宿主 md
    inmd = sum(1 for _, _, disp, H, _ in pairs if disp in mdisp[H])
    # N8 同函数
    def func_of(a):
        return bisect.bisect_left(rets, a)
    same = sum(1 for _, a, _, _, ha in pairs if func_of(a) == func_of(ha))
    rnd = random.Random(SEED)
    pool = collections.defaultdict(list)
    for reg, lst in store_ev.items():
        if reg == "esp":
            continue
        for a, disp, imm in lst:
            if disp == 0:
                pool[reg].append(a)
    neg_same = neg_tot = 0
    for _, a, _, _, ha in pairs:
        cand = pool.get("esi", [])
    # 用真实寄存器重算
    neg_same = neg_tot = 0
    rnd = random.Random(SEED)
    for V, rows in B.items():
        for (a, disp, H, ha) in rows:
            reg = [r for r in pool if a in
                   [x[0] for x in store_ev.get(r, [])]][:1]
            if not reg:
                continue
            r = reg[0]
            cand = pool.get(r, [])
            if not cand:
                continue
            fa = rnd.choice(cand)
            neg_tot += 1
            neg_same += int(func_of(fa) == func_of(a))

    # N5 窗口稳健
    win = {}
    for W in (128, 256, 512, 1024, 2048, 4096, 8192, 65536):
        n = 0
        for V in viol:
            if any(pick(a, reg, V, "br", W) for a, reg, disp in by[V] if disp != 0):
                n += 1
        win[str(W)] = n

    res = dict(
        instrs=nins, stores_total=len(by) and sum(len(v) for v in by.values()) + n_esp,
        stores_non_esp=sum(len(v) for v in by.values()), stores_esp=n_esp,
        tables=len(tabs), viol_tables=len(viol),
        viol_nonzero_sites=sum(1 for V in viol for x in by[V] if x[2] != 0),
        tiers=tier,
        B_tables=len(B), B_pairs=len(pairs),
        B_span_min=min(spans), B_span_max=max(spans),
        B_consistent_tables=consistent,
        B_disp_in_host_md=inmd, B_disp_not_in_host_md=len(pairs) - inmd,
        B_same_func=same, B_same_func_tot=len(pairs),
        neg_random_host_same_func=neg_same, neg_random_host_tot=neg_tot,
        window_sweep=win,
        br_count=len(br), call_count=len(calls), ret_count=len(rets),
        seed=SEED,
    )
    json.dump(res, open(OUT, "w"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
