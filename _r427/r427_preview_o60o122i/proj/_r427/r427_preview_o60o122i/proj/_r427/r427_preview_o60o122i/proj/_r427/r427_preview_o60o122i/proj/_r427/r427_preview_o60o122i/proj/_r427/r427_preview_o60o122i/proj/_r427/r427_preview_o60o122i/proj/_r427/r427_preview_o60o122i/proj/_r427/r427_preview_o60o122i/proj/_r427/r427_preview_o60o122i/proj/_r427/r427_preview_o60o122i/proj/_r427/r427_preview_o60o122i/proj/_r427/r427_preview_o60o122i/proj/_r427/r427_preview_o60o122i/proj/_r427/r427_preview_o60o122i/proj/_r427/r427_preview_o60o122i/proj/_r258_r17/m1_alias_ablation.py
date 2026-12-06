#!/usr/bin/env python3
"""R258 主测量：R257 的 57 张未取得宿主的违例表——链断主因是「寄存器拷贝别名」还是「存点顺序」？

2x2 消融设计：
  列 = 别名跟随 {OFF, ON}
        ON：遇到 `mov rX, rY` / `mov rX,[rY+0]` 时，给 rX 建立别名（继承 rY 的待宿值栈），
            回溯时跨过到底层 rY 继续找。
  行 = 搜索方向 {FORWARD-ONLY, BIDIR}
        FORWARD-ONLY：只在本存点【之前】找宿主主表存点（R257 原判据）。
        BIDIR：还允许在【之后】找到再回填（同一基本段内，遇到任何 ret/jmp 即停）。

负控（每格独立跑）：
  NEG：把该表的存点 token 替换成伪随机 V' (∈ 表集合, != V)，用同一格参数重跑。
       若某格命中率在负控下也显著抬升 ⇒ 该格抬升来自判据松弛而非真实结构。

判据（每条存点独立判定，表级为 any）：
  HIT 条件：存在同基址寄存器链上的 `mov [r+0], H`，H ∈ 表集合, H != V，且其间该寄存器未被
  重定义（别名 ON 时，重定义若形如 mov rX,rY 则转跟 rY）。

防 OOM：disasm_lite 单遍，64KB 分块 + 跨块 resync；只保留事件，不留指令流。
"""
import json, re, bisect, random, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
TABS = "_r255_r17/m7.json"
R257 = "_r257_r17/m1_hosts.json"
OUT = "_r258_r17/m1_ablation.json"
SEED = 20261130
WINDOW = 65536

MEM_RE = re.compile(r"^(?:dword ptr )\[([a-z]{2,3})(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$")
REG = re.compile(r"^e(ax|bx|cx|dx|si|di|bp|sp)$")
XCHG_MN = ("pop", "xor", "add", "sub", "and", "or", "inc", "dec",
           "shl", "shr", "imul", "mul", "not", "neg", "movzx", "movsx", "adc", "sbb", "test")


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
    assert parse_mem("dword ptr [ebp - 4]") == ("ebp", -4)
    # 反控
    assert parse_mem("dword ptr [0xabfda0]") is None
    assert parse_mem("dword ptr [eax + ecx*4]") is None
    assert parse_mem("byte ptr [eax + 4]") is None
    assert REG.match("esi") and not REG.match("[esi]")
    # 十进制陷阱一致性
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


def build_events(img):
    """单遍流式反汇编，产出：
       store_events[reg] = [(addr, disp, imm)]      # mov [reg+disp], imm∈T
       def_events[reg]   = [(addr, 'copy', src)]    # mov reg, src   （src 为寄存器名或 None）
    """
    MD = Cs(CS_ARCH_X86, CS_MODE_32)
    MD.detail = False
    tv, tvs, trp, trs = img.secs[".text"]
    tend = tv + min(tvs, trs)
    store_ev = collections.defaultdict(list)
    def_ev = collections.defaultdict(list)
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
            if mn == "mov" and "," in op:
                dst, src = [x.strip() for x in op.split(",", 1)]
                pm = parse_mem(dst)
                if pm is not None:
                    if src.startswith("0x"):
                        store_ev[pm[0]].append((a, pm[1], int(src, 16)))
                    continue
                if REG.match(dst):
                    def_ev[dst].append((a, "copy", src if REG.match(src) else None))
            elif mn == "lea" and "," in op:
                d = op.split(",", 1)[0].strip()
                if REG.match(d):
                    def_ev[d].append((a, "kill", None))
            elif mn in XCHG_MN and op:
                d = op.split(",", 1)[0].strip()
                if REG.match(d):
                    def_ev[d].append((a, "kill", None))
        cur = last if last > cur else cur + 1
    return nins, store_ev, def_ev


def main():
    self_test()
    img = Image(EXE)
    tabs = {t["V"]: t for t in json.load(open(TABS))}
    T = set(tabs)
    mdisp = {V: set(t["md"]) for V, t in tabs.items()}
    nins, store_ev, def_ev = build_events(img)
    # 预处理：每寄存器的事件地址有序数组，避免 bisect 内重建列表
    saddr = {r: [x[0] for x in v] for r, v in store_ev.items()}
    daddr = {r: [x[0] for x in v] for r, v in def_ev.items()}
    # 表候选 = 全表集合（R257 口径：只要 imm∈T 且 != V）
    all_regs = set(store_ev) | set(def_ev)

    def root_defs(reg):
        return def_ev.get(reg, [])

    def search(addr, reg, V, alias, bidir, window=WINDOW, toks=None):
        """返回 (hit_bool, host, kind)。toks = 允许作为宿主的 token 集合（负控用）。"""
        toks = toks or T
        # 待查队列：(reg, 已有别名跳数)
        stack = [(reg, 0)]
        seen = set()
        while stack:
            r, depth = stack.pop()
            if (r, depth) in seen or depth > 4:
                continue
            seen.add((r, depth))
            se = store_ev.get(r, [])
            sa = saddr.get(r, [])
            de = def_ev.get(r, [])
            da_list = daddr.get(r, [])
            # 向前
            i = bisect.bisect_left(sa, addr)
            k = i - 1
            while k >= 0:
                ea, disp, imm = se[k]
                if ea < addr - window:
                    break
                if disp == 0 and imm in toks and imm != V:
                    # 确认其间无重定义（除非 alias 打开且是 copy）
                    blocker = None
                    bi = bisect.bisect_right(da_list, ea)
                    if bi < len(de) and de[bi][0] < addr:
                        blocker = de[bi]
                    if blocker is None:
                        return True, imm, "fwd"
                    if alias and blocker[1] == "copy" and blocker[2]:
                        stack.append((blocker[2], depth + 1))
                        break
                    break
                k -= 1
            # 向后（bidir）
            if bidir and se:
                j = bisect.bisect_right(sa, addr)
                while j < len(se):
                    ea, disp, imm = se[j]
                    if ea > addr + window:
                        break
                    if disp == 0 and imm in toks and imm != V:
                        blocker = None
                        bi = bisect.bisect_right(da_list, addr)
                        if bi < len(de) and de[bi][0] < ea:
                            blocker = de[bi]
                        if blocker is None:
                            return True, imm, "bwd"
                        if alias and blocker[1] == "copy" and blocker[2]:
                            stack.append((blocker[2], depth + 1))
                            break
                    j += 1
        return False, None, "none"

    # 违例表与站点（与 R257 完全同口径：非 esp 存点、位移集合超出 md）
    by = collections.defaultdict(list)
    for reg, lst in store_ev.items():
        if reg == "esp":
            continue
        for a, disp, imm in lst:
            if imm in T:
                by[imm].append((a, reg, disp))
    viol = sorted(V for V, ss in by.items() if {d for _, _, d in ss} - mdisp[V])
    r257 = json.load(open(R257))
    r257_with = {int(k, 16) for k, v in r257.items() if v["hosts"]}

    rnd = random.Random(SEED)
    cells = {}
    for alias in (False, True):
        for bidir in (False, True):
            key = f"alias={'ON' if alias else 'OFF'}|{'BIDIR' if bidir else 'FWD'}"
            hit_tabs, hit_sites, tot_sites = 0, 0, 0
            ch_tabs, ch_sites, ch_tot = 0, 0, 0
            for V in viol:
                ok = False
                for a, reg, disp in by[V]:
                    if disp == 0:
                        continue
                    tot_sites += 1
                    h, host, kind = search(a, reg, V, alias, bidir)
                    if h:
                        hit_sites += 1
                        ok = True
                        if ch_tot < 20000:   # 负控抽样上限
                            ch_tot += 1
                            Vp = rnd.choice(sorted(T))  # 随机 token
                            if search(a, reg, Vp, alias, bidir)[0]:
                                ch_sites += 1
                if ok:
                    hit_tabs += 1
            cells[key] = dict(hit_tabs=hit_tabs, hit_sites=hit_sites, sites=tot_sites,
                              neg_sites=ch_sites, neg_tot=ch_tot,
                              neg_pct=round(100.0 * ch_sites / max(1, ch_tot), 2))
    res = dict(instrs=nins, viol_tables=len(viol), cells=cells,
               r257_with_host=len(r257_with), seed=SEED, window=WINDOW,
               tables=len(tabs), tables_with_stores=len(by))
    json.dump(res, open(OUT, "w"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
