#!/usr/bin/env python3
"""R258 稳健性：B 档（禁 jmp/jcc/ret，允许 call）的 8 张命中是否依赖窗口宽度？

B 档判据里窗口几乎不起作用（因为禁分支后区间本来就短），但必须实测。
对 W ∈ {512, 1024, 2048, 4096, 8192, 65536} 各跑一次 B 档，给出命中表数与一致表数。
同时给出实测的 site->host 跨度最大值，看它是否落在最小窗口内。

防 OOM：disasm_lite 单遍、64KB 分块 + 跨块 resync。
"""
import json, re, bisect, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
TABS = "_r255_r17/m7.json"
OUT = "_r258_r17/m9_window.json"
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
    br.sort()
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

    rows = []
    for V in viol:
        for a, reg, disp in by[V]:
            if disp == 0:
                continue
            se = store_ev.get(reg, []); sa = saddr[reg]
            de = def_ev.get(reg, []); da = daddr[reg]
            i = bisect.bisect_left(sa, a)
            for k in range(i - 1, -1, -1):
                ea, d2, imm = se[k]
                span = a - ea
                bi = bisect.bisect_right(da, ea)
                if bi < len(de) and de[bi] < a:
                    break
                if d2 == 0 and imm != V:
                    if between(br, ea, a):
                        continue
                    rows.append((V, span))
                    break

    spans = [s for _, s in rows]
    per_tab = collections.Counter(V for V, _ in rows)
    res = dict(instrs=nins, viol_tables=len(viol), n_pairs=len(rows),
               span_max=max(spans), span_min=min(spans), span_median=sorted(spans)[len(spans) // 2],
               tables_hit=len(per_tab))
    for W in (128, 256, 512, 1024, 2048, 4096, 8192, 65536):
        tabsW = {V for V, s in rows if s <= W}
        res[f"tables_W{W}"] = len(tabsW)
    json.dump(res, open(OUT, "w"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
