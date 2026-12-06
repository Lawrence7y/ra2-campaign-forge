#!/usr/bin/env python3
"""R258 差异定位：主会话 fwd-cross=80 / none=106 vs objdump fwd-cross=73 / none=113，差 7 条。

候选解释：
  E1 窗口不同（主会话 65536，objdump 4096）
  E2 重定义助记符集合不同（主会话含 adc/sbb，objdump 不含）
  E3 方向偏好不同（主会话前向优先返回；objdump 取最近）
逐项开关，看哪一项能把 80/106 复现成 73/113。

防 OOM：disasm_lite 单遍、64KB 分块 + 跨块 resync。
"""
import json, re, bisect, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
TABS = "_r255_r17/m7.json"
OUT = "_r258_r17/m10_reconcile.json"
MEM_RE = re.compile(r"^(?:dword ptr )\[([a-z]{2,3})(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$")
REG = re.compile(r"^e(ax|bx|cx|dx|si|di|bp|sp)$")
DEF_WIDE = ("pop", "xor", "add", "sub", "and", "or", "inc", "dec", "shl", "shr",
            "imul", "mul", "not", "neg", "movzx", "movsx", "adc", "sbb")
DEF_NARROW = ("add", "and", "dec", "imul", "inc", "lea", "mov", "movsx", "movzx",
              "mul", "neg", "not", "or", "pop", "shl", "shr", "sub", "xor")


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
    def_wide = collections.defaultdict(list)
    def_narrow = collections.defaultdict(list)
    br = []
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
                    def_wide[dst].append(a)
                    def_narrow[dst].append(a)
            elif mn == "lea" and "," in op:
                d = op.split(",", 1)[0].strip()
                if REG.match(d):
                    def_wide[d].append(a)
                    def_narrow[d].append(a)
            elif mn in DEF_WIDE and op:
                d = op.split(",", 1)[0].strip()
                if REG.match(d):
                    def_wide[d].append(a)
                    if mn in DEF_NARROW:
                        def_narrow[d].append(a)
        cur = last if last > cur else cur + 1
    br.sort()
    saddr = {r: [x[0] for x in v] for r, v in store_ev.items()}

    by = collections.defaultdict(list)
    for reg, lst in store_ev.items():
        if reg == "esp":
            continue
        for a, disp, imm in lst:
            by[imm].append((a, reg, disp))
    viol = sorted(V for V, ss in by.items() if {d for _, _, d in ss} - mdisp[V])

    def run(defs, window, prefer_nearest):
        cells = collections.Counter()
        for V in viol:
            for a, reg, disp in by[V]:
                if disp == 0:
                    continue
                se = store_ev[reg]; sa = saddr[reg]
                de = defs.get(reg, [])
                i = bisect.bisect_left(sa, a)
                fwd = None
                for k in range(i - 1, -1, -1):
                    ea, d2, imm = se[k]
                    if ea < a - window:
                        break
                    bi = bisect.bisect_right(de, ea)
                    if bi < len(de) and de[bi] < a:
                        break
                    if d2 == 0 and imm != V:
                        fwd = ea
                        break
                bwd = None
                j = bisect.bisect_right(sa, a)
                for k in range(j, len(se)):
                    ea, d2, imm = se[k]
                    if ea > a + window:
                        break
                    bi = bisect.bisect_right(de, a)
                    if bi < len(de) and de[bi] < ea:
                        break
                    if d2 == 0 and imm != V:
                        bwd = ea
                        break
                if fwd is None and bwd is None:
                    cells["none"] += 1
                    continue
                if prefer_nearest:
                    x, y = (fwd, bwd)
                    if x is None:
                        pick = ("bwd", y)
                    elif y is None:
                        pick = ("fwd", x)
                    else:
                        pick = ("fwd", x) if abs(x - a) <= abs(y - a) else ("bwd", y)
                else:
                    pick = ("fwd", fwd) if fwd is not None else ("bwd", bwd)
                kind, other = pick
                lo, hi = (other, a) if kind == "fwd" else (a, other)
                bi2 = bisect.bisect_right(br, lo)
                cross = bi2 < len(br) and br[bi2] < hi
                cells[kind + ("-cross" if cross else "-clean")] += 1
        return cells

    out = {}
    for name, defs in (("wide", def_wide), ("narrow", def_narrow)):
        for W in (4096, 65536):
            for pn in (False, True):
                c = run(defs, W, pn)
                key = f"defs={name}|W={W}|nearest={pn}"
                out[key] = dict(cells=dict(c), fwd=c["fwd-clean"] + c["fwd-cross"],
                                bwd=c["bwd-clean"] + c["bwd-cross"], none=c["none"])
    json.dump(out, open(OUT, "w"), indent=1)
    for k, v in out.items():
        print(f"{k:44s} fwd={v['fwd']:3d} bwd={v['bwd']:3d} none={v['none']:3d}  "
              f"cells={v['cells']}")


if __name__ == "__main__":
    main()
