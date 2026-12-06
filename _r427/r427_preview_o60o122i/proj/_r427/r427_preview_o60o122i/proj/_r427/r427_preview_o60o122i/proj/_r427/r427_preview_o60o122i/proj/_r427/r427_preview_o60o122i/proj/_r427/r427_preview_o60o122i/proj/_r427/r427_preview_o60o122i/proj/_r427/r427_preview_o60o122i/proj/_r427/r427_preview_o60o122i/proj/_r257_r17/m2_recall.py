#!/usr/bin/env python3
"""R257 判据召回诊断：为什么 57 张越界表找不到宿主。

对 41 张「已找到宿主」的表与 57 张「未找到」的表做同一组对照统计：
  R1 存点位移分布（disp != 0 的条数与最大值）
  R2 窗口敏感度：把 WINDOW 从 4096 放宽到 65536，命中表数如何变化（判断是窗口太窄还是链真断）
  R3 链断原因分类：未命中的表，其存点向前回溯时第一条拦截事件是什么
       (a) 寄存器重定义 (b) 无同寄存器事件 (c) 只有 disp!=0 的存点
  R4 结构旁证：这类表是否是 .data 里某个已识别对象内的嵌入成员（用 R255 的 voff 数据判定）
"""
import json, re, bisect, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
TABS = "_r255_r17/m7.json"
OUT = "_r257_r17/m2_recall.json"

MEM_RE = re.compile(r"^(?:dword ptr )\[([a-z]{2,3})(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$")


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
    # 正控
    assert parse_mem("dword ptr [esi]") == ("esi", 0)
    assert parse_mem("dword ptr [esi + 4]") == ("esi", 4)
    assert parse_mem("dword ptr [esi + 0x5518]") == ("esi", 0x5518)
    assert parse_mem("dword ptr [eax - 8]") == ("eax", -8)
    # 反控
    assert parse_mem("dword ptr [0xabfda0]") is None
    assert parse_mem("dword ptr [eax + ecx*4]") is None
    assert parse_mem("byte ptr [eax + 4]") is None
    # 反控：解析器不得把十进制位移当字符串比较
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
    md = {V: set(t["md"]) for V, t in tabs.items()}
    voff = {V: t["voff"] for V, t in tabs.items()}

    MD = Cs(CS_ARCH_X86, CS_MODE_32)
    MD.detail = False
    tv, tvs, trp, trs = img.secs[".text"]
    tend = tv + min(tvs, trs)
    ev = collections.defaultdict(list)
    cur = tv
    CH = 0x10000
    while cur < tend:
        end = min(cur + CH, tend)
        o = img.off(cur)
        last = cur
        for a, sz, mn, op in MD.disasm_lite(img.data[o:o + (end - cur)], cur):
            if a + sz > end:
                break
            last = a + sz
            if mn == "mov" and "," in op:
                dst, src = [x.strip() for x in op.split(",", 1)]
                pm = parse_mem(dst)
                if pm is not None:
                    if src.startswith("0x"):
                        imm = int(src, 16)
                        if imm in T:
                            ev[pm[0]].append((a, "S", pm[1], imm))
                    continue
                if not dst.startswith("[") and re.match(r"^e[a-z]{2}$", dst):
                    ev[dst].append((a, "D", 0, 0))
            elif mn == "lea" and "," in op:
                d = op.split(",", 1)[0].strip()
                if re.match(r"^e[a-z]{2}$", d):
                    ev[d].append((a, "D", 0, 0))
            elif mn in ("pop", "xor", "add", "sub", "and", "or", "inc", "dec",
                        "shl", "shr", "imul", "mul", "not", "neg", "movzx", "movsx") and op:
                d = op.split(",", 1)[0].strip()
                if re.match(r"^e[a-z]{2}$", d):
                    ev[d].append((a, "D", 0, 0))
        cur = last if last > cur else cur + 1

    by = collections.defaultdict(list)
    for reg, lst in ev.items():
        if reg == "esp":
            continue
        for e in lst:
            if e[1] == "S":
                by[e[3]].append((e[0], reg, e[2]))

    viol = [V for V, ss in by.items() if {d for _, _, d in ss} - md[V]]

    def host_of(addr, reg, V, window):
        lst = ev.get(reg)
        if not lst:
            return ("no-events", None)
        i = bisect.bisect_left(lst, (addr,))
        k = i - 1
        while k >= 0:
            ea, kind, disp, imm = lst[k]
            if ea < addr - window:
                return ("window", None)
            if kind == "D":
                # 区分：是否在窗口内至少有条重定义
                return ("redef", ea)
            if kind == "S" and disp == 0 and imm != V and imm in T:
                return ("hit", imm)
            # 非零位移存点只写 [reg+K] 的内容，不改 reg 本身，必须继续回溯
            # （R257 自查：第一版在此提前 return 导致 41 vs 14 不一致，已修正）
            k -= 1
        return ("exhaust", None)

    out = {}
    for W in (4096, 16384, 65536):
        hit = 0
        for V in viol:
            if any(host_of(a, r, V, W)[0] == "hit" for a, r, d in by[V] if d != 0):
                hit += 1
        out[f"hit_window_{W}"] = hit

    # 未命中表的拦截原因分类（W=4096，取首个 disp!=0 存点）
    reasons = collections.Counter()
    samples = collections.defaultdict(list)
    for V in viol:
        cand = [(a, r, d) for a, r, d in by[V] if d != 0]
        if not cand:
            reasons["no-nonzero-store"] += 1
            samples[("no-nonzero-store",)].append(V)
            continue
        ok = False
        why = []
        for a, r, d in cand:
            st, val = host_of(a, r, V, 4096)
            why.append(st)
            if st == "hit":
                ok = True
                break
        reasons["hit" if ok else "miss"] += 1
        if not ok:
            for w in set(why):
                reasons["miss:" + w] += 1
            samples[tuple(sorted(set(why)))].append(V)

    res = dict(viol_tables=len(viol), windows=out,
               reasons=dict(reasons),
               reason_combo=[[list(k), len(v)] for k, v in samples.items()])
    json.dump(res, open(OUT, "w"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
