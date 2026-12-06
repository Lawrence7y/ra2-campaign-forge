#!/usr/bin/env python3
"""R257 主测量：成员子对象表的宿主身份直证。

问题：存点位移超出该表自身 COL mdisp 集合的表（R256 称「成员子对象」），
      其宿主类身份能否从构造器里「同一基址寄存器 disp 0 装宿主主表」直接证出？

判据（可falsify）：
  H1 同寄存器链：存在先前存点 mov [reg+0], T_host (T_host 属于表集合, != V)，
     且该存点到本存点之间 reg 未被任何指令重定义。
  H2 距离窗口 <= 4096 B。
负控：
  N1 把本存点地址替换为 .text 内伪随机地址、寄存器不变，重跑同一判据。
  N2 对 voff==0 且无越界违例的表做同样判据（应同样高，证明判据不是只为违例表定制）。

防 OOM：disasm_lite 流式，64KB 分块 + 跨块 resync；不保留整条指令流，只留事件。
"""
import json, re, sys, random, collections, bisect
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
TABS = "_r255_r17/m7.json"
SYMS = "out/reverse/symbols.json"
OUT = "_r257_r17/m1_metrics.json"
DET = "_r257_r17/m1_hosts.json"
WINDOW = 4096
SEED = 20261130

MEM_RE = re.compile(r"^(?:dword ptr )\[([a-z]{2,3})(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$")
REG_RE = re.compile(r"^(?:dword ptr )?\[?e[a-z]{2}\]?$")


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
    assert parse_mem("dword ptr [esi + 4]") == ("esi", 4)          # capstone 十进制陷阱
    assert parse_mem("dword ptr [esi + 0x5518]") == ("esi", 0x5518)
    assert parse_mem("dword ptr [eax - 8]") == ("eax", -8)
    assert parse_mem("dword ptr [0xabfda0]") is None
    assert parse_mem("dword ptr [eax + ecx*4]") is None
    assert parse_mem("byte ptr [eax + 4]") is None
    # 反控：dest 寄存器识别器不能把内存形当寄存器
    assert REG_RE.match("eax") and REG_RE.match("dword ptr [eax]")
    assert not REG_RE.match("dword ptr [eax + 4]")
    return True


class Image:
    def __init__(self, path):
        self.data = open(path, "rb").read()
        pe = pefile.PE(path, fast_load=True)
        self.base = pe.OPTIONAL_HEADER.ImageBase
        self.secs = {}
        for s in pe.sections:
            self.secs[s.Name.rstrip(b"\0").decode()] = (
                self.base + s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData,
                s.PointerToRawData, s.SizeOfRawData)
        pe.close()

    def off(self, va):
        for b, vsz, praw, rsz in self.secs.values():
            if b <= va < b + vsz:
                d = va - b
                return praw + d if d < rsz else None
        return None


def main():
    self_test()
    img = Image(EXE)
    tabs = {t["V"]: t for t in json.load(open(TABS))}
    T = set(tabs)
    mdisp = {V: set(t["md"]) for V, t in tabs.items()}
    voff = {V: t["voff"] for V, t in tabs.items()}

    # 反汇编：流式单遍，只留事件
    MD = Cs(CS_ARCH_X86, CS_MODE_32)
    MD.detail = False
    tv, tvs, trp, trs = img.secs[".text"]
    tend = tv + min(tvs, trs)
    # 事件表：每寄存器 -> 有序事件列表 [(addr, kind, a, b)]
    #   kind 'D' def（reg 被重定义为其他值）
    #   kind 'S' store：mov [reg+disp], imm∈T
    ev = collections.defaultdict(list)
    nins = 0
    cur = tv
    CH = 0x10000
    while cur < tend:
        end = min(cur + CH, tend)
        o = img.off(cur)
        last = cur
        for ins in MD.disasm_lite(img.data[o:o + (end - cur)], cur):
            a, size, mn, op = ins
            if a + size > end:
                break
            nins += 1
            last = a + size
            if mn == "mov" and "," in op:
                dst, src = op.split(",", 1)
                dst = dst.strip(); src = src.strip()
                pm = parse_mem(dst)
                if pm is not None and src.startswith("0x"):
                    imm = int(src, 16)
                    if imm in T:
                        ev[pm[0]].append((a, "S", pm[1], imm))
                    continue
                if pm is not None:
                    continue
                if REG_RE.match(dst) and not dst.startswith("dword ptr ["):
                    ev[dst].append((a, "D", 0, 0))
            elif mn == "lea" and "," in op:
                d = op.split(",", 1)[0].strip()
                if REG_RE.match(d) and not d.startswith("["):
                    ev[d].append((a, "D", 0, 0))
            elif mn in ("pop", "xor", "add", "sub", "and", "or", "inc", "dec", "shl", "shr", "imul", "mul", "not", "neg") and op:
                d = op.split(",", 1)[0].strip()
                if REG_RE.match(d) and not d.startswith("["):
                    ev[d].append((a, "D", 0, 0))
        cur = last if last > cur else cur + 1

    # 收集存点（非 esp）
    stores = []
    for reg, lst in ev.items():
        if reg == "esp":
            continue
        for e in lst:
            if e[1] == "S":
                stores.append((e[0], reg, e[2], e[3]))
    stores.sort()
    n_esp = sum(1 for lst in ev.values() for e in lst if e[1] == "S") - len(stores)
    by_table = collections.defaultdict(list)
    for a, reg, disp, imm in stores:
        by_table[imm].append((a, reg, disp))

    # 逐表位移集合 -> 越界违例表
    viol = []
    for V, ss in by_table.items():
        ds = {d for _, _, d in ss}
        if not ds <= mdisp[V]:
            viol.append(V)

    def host_of(addr, reg, V, window=WINDOW):
        """同寄存器链：找 addr 之前最近的 mov [reg+0], T_host，且其间无 reg 重定义。"""
        lst = ev.get(reg)
        if not lst:
            return None
        i = bisect.bisect_left(lst, (addr,))
        best = None
        k = i - 1
        while k >= 0:
            ea, kind, disp, imm = lst[k]
            if ea < addr - window:
                break
            if kind == "D":
                return best  # 有重定义，链断
            if kind == "S" and disp == 0 and imm != V and imm in T:
                return (ea, imm, disp)
            k -= 1
        return best

    hosts = {}
    for V in viol:
        cands = []
        for a, reg, disp in by_table[V]:
            if disp == 0:
                continue
            h = host_of(a, reg, V)
            if h:
                cands.append(dict(site=a, reg=reg, disp=disp, host=h[1], host_site=h[0]))
        hosts[V] = cands

    with_host = [V for V in viol if hosts[V]]
    # 负控 N1：随机地址 + 真寄存器
    rnd = random.Random(SEED)
    ctrl_hits = 0
    ctrl_tot = 0
    ctrl_tab = 0
    for V in viol:
        for a, reg, disp in by_table[V][:6]:
            if disp == 0:
                continue
            fake = rnd.randrange(tv, tend)
            ctrl_tot += 1
            if host_of(fake, reg, V):
                ctrl_hits += 1
    ctrl_rate = round(100.0 * ctrl_hits / max(1, ctrl_tot), 2)

    # 负控 N2：voff==0 且无越界的表（对照组），看同一判据命中率
    ok0 = [V for V in by_table if V not in set(viol) and voff[V] == 0]
    ok0_with = 0
    for V in ok0:
        if any(host_of(a, reg, V) for a, reg, disp in by_table[V] if disp != 0):
            ok0_with += 1

    syms = json.load(open(SYMS))["classes"]
    vt2name = {}
    for n, c in syms.items():
        v = c.get("vtable_va")
        if v:
            vt2name[int(v, 16)] = n

    res = dict(
        instrs=nins, stores_non_esp=len(stores), stores_esp=n_esp,
        tables=len(tabs), tables_with_stores=len(by_table),
        viol_tables=len(viol), viol_with_host=len(with_host),
        viol_with_host_pct=round(100.0 * len(with_host) / max(1, len(viol)), 2),
        ctrl_addr_random_hit_pct=ctrl_rate, ctrl_addr_random_tot=ctrl_tot,
        ctrl_voff0_tables=len(ok0), ctrl_voff0_with_host=ok0_with,
        window=WINDOW, seed=SEED,
    )
    json.dump(res, open(OUT, "w"), indent=1)
    detail = {}
    for V in viol:
        detail[hex(V)] = dict(
            voff=voff[V], md=sorted(mdisp[V]), n=len(by_table[V]),
            name=vt2name.get(V, ""),
            hosts=[dict(site=hex(c["site"]), reg=c["reg"], disp=c["disp"],
                        host=hex(c["host"]), host_name=vt2name.get(c["host"], ""),
                        host_site=hex(c["host_site"])) for c in hosts[V][:6]],
        )
    json.dump(detail, open(DET, "w"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
