#!/usr/bin/env python3
"""R256 主测量：vtable 存点位移普查 + COL+4 mdisp 律（含正反控自测）。

产出（全部实测，无预估）：
  P1  canonical 指令流（64KB 分块 + 跨块 resync）
  P2  向 1214 张表 V 写立即数的 mov 存点（含负位移），以及寄存器源存点
  P3  「存点字面位移 == 该表 voff」的逐表覆盖（nz / z 分组）
  P4  条件化口径：只在「有存点」的表里比（消掉 z 组 135 张 0 存点表的干扰）
  P5  复合偏移（lea base,[obj+K] 后 mov [base],V）消解 4 张预偏移表
  P6  反控：voff 打乱 / 字面位移 ±k 偏移 / 表集合换成 .rdata 全部 dword

反控自测：脚本内置 SELF_TEST，对每个正则解析器喂正例与负例，
任一断言失败即 exit 1（防止「恒真」脚本混进台账）。
"""
import json, re, sys, random, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
TABS_JSON = "_r255_r17/m7.json"
OUT = "_r256_r17/final_metrics.json"

SELF_TEST = True


def _num(s):
    return int(s, 16) if s.startswith("0x") else int(s)


MEM_RE = re.compile(r"^(?:dword ptr )\[([a-z]{2,3})(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$")


def parse_mem(operand):
    """解析出 (基址寄存器, 有符号位移)。无寄存器基址（绝对形）返回 None。"""
    m = MEM_RE.match(operand.strip())
    if not m:
        return None
    disp = 0
    if m.group(3):
        disp = _num(m.group(3)) * (1 if m.group(2) == "+" else -1)
    return m.group(1), disp


def self_test():
    """正反控：解析器既不能漏（十进制位移），也不能乱收（非 reg 基址/无位移偏移）。"""
    assert parse_mem("dword ptr [esi]") == ("esi", 0), "bare reg"
    assert parse_mem("dword ptr [esi + 4]") == ("esi", 4), "decimal disp (capstone trap)"
    assert parse_mem("dword ptr [esi + 0x5518]") == ("esi", 0x5518), "hex disp"
    assert parse_mem("dword ptr [eax - 8]") == ("eax", -8), "negative disp"
    assert parse_mem("dword ptr [esp + 0x20]") == ("esp", 0x20), "stack frame"
    assert parse_mem("dword ptr [0xabfda0]") is None, "absolute form must be rejected"
    assert parse_mem("byte ptr [eax + 4]") is None, "byte store must be rejected"
    assert parse_mem("dword ptr [eax + ecx*4]") is None, "indexed form must be rejected"
    # 反控：若只认 0x 前缀，[esi + 4] 会被判否 —— 这正是本轮作废的第一版口径
    naive = re.compile(r"^\[([a-z]{3}) \+ (0x[0-9a-f]+)\]$")
    assert naive.match("[esi + 4]") is None
    assert naive.match("[esi + 0x5518]") is not None
    return True


class Image:
    def __init__(self, path):
        self.data = open(path, "rb").read()
        self.pe = pefile.PE(path, fast_load=True)
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.secs = {}
        for s in self.pe.sections:
            nm = s.Name.rstrip(b"\0").decode()
            self.secs[nm] = (self.base + s.VirtualAddress,
                             s.Misc_VirtualSize or s.SizeOfRawData,
                             s.PointerToRawData, s.SizeOfRawData)

    def off(self, va):
        for nm, (b, vsz, praw, rsz) in self.secs.items():
            if b <= va < b + vsz:
                d = va - b
                return praw + d if d < rsz else None
        return None

    def disasm(self, va, n):
        o = self.off(va)
        return list(MD.disasm(self.data[o:o + n], va))


MD = Cs(CS_ARCH_X86, CS_MODE_32)


def canon_stream(img, chunk=0x10000):
    """线性扫描，块边界处的跨块指令从该指令起始地址重解（resync）。

    返回 (指令列表[(addr,mnem,opstr,byteshex)], 指令总数)。
    """
    tv, tvs, trp, trs = img.secs[".text"]
    tend = tv + min(tvs, trs)
    out, cur, n = [], tv, 0
    while cur < tend:
        end = min(cur + chunk, tend)
        o = img.off(cur)
        chunk_bytes = img.data[o:o + (end - cur)]
        last = cur
        for ins in MD.disasm(chunk_bytes, cur):
            if ins.address + ins.size > end:
                break  # 跨块：从该指令起始重解
            n += 1
            last = ins.address + ins.size
            out.append((ins.address, ins.mnemonic, ins.op_str, ins.bytes.hex(" ")))
        cur = last if last > cur else cur + 1
    return out, n


def collect_sites(instrs, target_set):
    """收集 mov 写入立即数落在 target_set 的存点，分立即数源/寄存器源。"""
    sites = []
    for a, mn, op, bs in instrs:
        if mn != "mov" or "," not in op:
            continue
        dst, src = [x.strip() for x in op.split(",", 1)]
        pm = parse_mem(dst)
        if pm is None:
            continue
        reg, disp = pm
        if src.startswith("0x"):
            imm = int(src, 16)
            if imm in target_set:
                sites.append(dict(a=a, reg=reg, disp=disp, imm=imm, kind="imm", raw=bs, op=op))
        elif re.match(r"^e[a-z]{2}$", src):
            sites.append(dict(a=a, reg=reg, disp=disp, imm=None, kind="reg", sreg=src, raw=bs, op=op))
    return sites


def main():
    if SELF_TEST:
        self_test()
    img = Image(EXE)
    tabs = {t["V"]: t for t in json.load(open(TABS_JSON))}
    T = set(tabs)
    voff = lambda V: tabs[V]["voff"]
    mdisp_set = {V: set(t["md"]) for V, t in tabs.items()}

    instrs, nins = canon_stream(img)
    imm_sites = collect_sites(instrs, T)
    imm_only = [s for s in imm_sites if s["kind"] == "imm"]
    reg_only = [s for s in imm_sites if s["kind"] == "reg"]
    obj = [s for s in imm_only if s["reg"] != "esp"]
    stack = [s for s in imm_only if s["reg"] == "esp"]

    by = collections.defaultdict(list)
    for s in obj:
        by[s["imm"]].append(s)

    nz = [V for V in tabs if voff(V) != 0]
    z = [V for V in tabs if voff(V) == 0]

    def cover(group):
        w = [V for V in group if by[V]]
        lit = [V for V in w if any(s["disp"] == voff(V) for s in by[V])]
        return dict(all=len(group), with_sites=len(w), literal=len(lit),
                    literal_pct_of_with=round(100.0 * len(lit) / max(1, len(w)), 2),
                    literal_pct_of_all=round(100.0 * len(lit) / max(1, len(group)), 2))

    res = {
        "instrs": nins,
        "imm_sites_total": len(imm_only),
        "imm_sites_esp": len(stack),
        "imm_sites_non_esp": len(obj),
        "reg_source_sites": len(reg_only),
        "tables": len(tabs),
        "tables_voff0": len(z),
        "tables_voffNZ": len(nz),
        "cover_nz": cover(nz),
        "cover_z": cover(z),
        "cover_pooled": cover(list(tabs)),
    }

    # P5：复合偏移消解（lea base,[obj+K] 后 mov [base],V）
    lea_re = re.compile(r"^(e[a-z]{2}), \[(e[a-z]{2})(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$")
    bias = {}
    for a, mn, op, bs in instrs:
        m = lea_re.match(op) if mn == "lea" else None
        if m:
            k = 0
            if m.group(4):
                k = _num(m.group(4)) * (1 if m.group(3) == "+" else -1)
            bias[a] = (m.group(1), m.group(2), k)
    bias_sites = sorted(bias)
    import bisect

    def find_bias(site_addr, reg, window=512):
        i = bisect.bisect_left(bias_sites, site_addr - window)
        best = None
        while i < len(bias_sites) and bias_sites[i] < site_addr:
            v = bias[bias_sites[i]]
            if v[0] == reg:
                best = (bias_sites[i], v[1], v[2])
            i += 1
        return best

    composite = {}
    for V in nz:
        for s in by[V]:
            b = find_bias(s["a"], s["reg"])
            if b and b[2] + s["disp"] == voff(V):
                composite.setdefault(V, []).append(dict(site=s["a"], lea=b[0], k=b[2], disp=s["disp"]))
                break
    res["composite_rescued_nz"] = len([V for V in nz if V not in {W for W in nz if any(s["disp"] == voff(W) for s in by[W])} and V in composite])
    res["composite_rescued_list"] = [
        dict(V=hex(V), voff=voff(V),
             sites=[dict(site=hex(x["site"]), lea=hex(x["lea"]), k=x["k"], disp=x["disp"]) for x in composite[V][:2]])
        for V in sorted(composite) if not any(s["disp"] == voff(V) for s in by[V])]
    res["cover_nz_with_composite"] = len([V for V in nz if V in composite or any(s["disp"] == voff(V) for s in by[V])])

    # P6 反控
    random.seed(20261130)
    nzv = [voff(V) for V in nz]
    shuf = []
    for _ in range(10):
        perm = nzv[:]
        random.shuffle(perm)
        shuf.append(sum(1 for V, t in zip(nz, perm) if any(s["disp"] == t for s in by[V])))
    res["control_shuffle_nz"] = shuf
    res["control_delta"] = {str(k): sum(1 for V in nz if any(s["disp"] == voff(V) + k for s in by[V]))
                            for k in (-4, 4, 8, -8, 1, -1, 2, -2, 12)}
    # 表集合替换成 .rdata 全 dword
    rv, rvs, rrp, rrs = img.secs[".rdata"]
    rd = set()
    for i in range(0, min(rvs, rrs) - 3, 4):
        rd.add(int.from_bytes(img.data[rrp + i:rrp + i + 4], "little"))
    alt = collect_sites(instrs, rd)
    res["control_rdata_dwords"] = len(rd)
    res["control_rdata_sites"] = len([s for s in alt if s["kind"] == "imm"])
    # 只认 0x 前缀的旧口径（复现被作废的第一版）：capstone 对 <10 的位移输出十进制，
    # 该口径会丢掉所有十进制位移站点。逐站点复算被丢掉的数量。
    lost = 0
    for s in obj:
        if 0 < s["disp"] < 10:
            lost += 1
    res["control_naive_parser_missed"] = lost

    # voff=0 表里存点位移集合超出自身 mdisp 集合的表（嵌入成员子对象安装）
    subset_viol = []
    for V in tabs:
        if not by[V]:
            continue
        ds = {s["disp"] for s in by[V]}
        if not ds <= mdisp_set[V]:
            subset_viol.append((V, sorted(ds)))
    res["subset_violations"] = len(subset_viol)
    res["subset_violations_voff0"] = sum(1 for V, _ in subset_viol if voff(V) == 0)
    res["subset_violations_vectorclass"] = sum(1 for V, _ in subset_viol if "VectorClass" in tabs[V]["bcdnames"][0])

    json.dump(res, open(OUT, "w"), ensure_ascii=False, indent=1)
    print(json.dumps(res, ensure_ascii=False, indent=1))

    # 断言（与正文数字绑定；任一不成立即 exit 1，证明本脚本非恒真）
    assert res["instrs"] == 1392527, res["instrs"]
    assert res["imm_sites_total"] == 5388
    assert res["imm_sites_esp"] == 1188 and res["imm_sites_non_esp"] == 4200
    assert res["cover_nz"]["literal"] == 256
    assert res["cover_z"]["literal"] == 807
    assert res["cover_nz_with_composite"] == 260
    assert len(res["composite_rescued_list"]) == 4
    assert res["control_delta"]["-4"] == 35
    assert res["control_delta"]["4"] == 0
    assert max(res["control_shuffle_nz"]) <= 100
    assert res["control_naive_parser_missed"] == 697
    print("\nALL ASSERTIONS PASS")


if __name__ == "__main__":
    main()
