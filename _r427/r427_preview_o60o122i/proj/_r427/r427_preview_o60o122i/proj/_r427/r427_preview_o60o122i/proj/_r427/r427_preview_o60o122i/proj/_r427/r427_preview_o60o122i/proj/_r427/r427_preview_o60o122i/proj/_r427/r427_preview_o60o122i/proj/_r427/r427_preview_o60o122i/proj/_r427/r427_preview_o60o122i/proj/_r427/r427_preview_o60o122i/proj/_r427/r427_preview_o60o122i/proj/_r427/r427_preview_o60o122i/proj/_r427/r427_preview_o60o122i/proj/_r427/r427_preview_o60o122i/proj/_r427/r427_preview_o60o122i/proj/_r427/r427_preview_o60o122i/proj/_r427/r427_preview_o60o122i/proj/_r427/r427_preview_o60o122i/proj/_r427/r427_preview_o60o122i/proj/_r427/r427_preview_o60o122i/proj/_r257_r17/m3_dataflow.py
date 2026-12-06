#!/usr/bin/env python3
"""R257 主判据（升级版）：带偏移追踪的对象身份数据流。

模型：寄存器 reg 若能确定指向「首虚表为 H 的对象 + 偏移 b」，则对任意存点
      mov dword ptr [reg + disp], V   (V 属于 vtable 集合)
      成立「V 位于 H 类对象的偏移 b+disp 处」。b+disp==0 时即 V 就是该对象的首虚表。

状态转移（只保留可证的部分，不能证就 kill）：
  mov [reg + 0], V        => state[reg] = (V, 0)          （对象构造：vt==[reg]）
  lea reg, [reg2 + K]     => state[reg] = (H, b+K)         （复合偏移，R256 形态）
  mov reg, reg2           => 复制 state
  lea reg, [reg2 + idx*s] => kill（索引基址，偏移不可静态确定）
  其它任何写 reg 的指令    => kill

判据输出：表 V 的宿主集合 = 所有 (H, b+disp) 证据，b+disp 必须 > 0 才算成员子对象证据。
自洽性检验（可 falsify）：同一 V 的全部证据若指向同一 H，则 b+disp 应全部相等；
若同一 V 在不同宿主下给出不同偏移，属正常（不同类可以在不同偏移放同一容器），
但同一宿主 H 下同一 V 出现两种不同偏移即为模型反例。

防 OOM：disasm_lite 流式 64KB 分块 + 跨块 resync，单遍，只留必要事件。
"""
import json, re, sys, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
TABS = "_r255_r17/m7.json"
SYMS = "out/reverse/symbols.json"
OUT = "_r257_r17/m3_metrics.json"
DET = "_r257_r17/m3_evidence.json"

MEM_RE = re.compile(r"^(?:dword ptr )\[([a-z]{2,3})(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$")
LEA_RE = re.compile(r"^(e[a-z]{2}), \[(e[a-z]{2})(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$")
REGRE = re.compile(r"^e(?:ax|bx|cx|dx|si|di|bp|sp)$")
REG = r"^e(?:ax|bx|cx|dx|si|di|bp|sp)$"
MOVRR_RE = re.compile(r"^(e[a-z]{2}), (e[a-z]{2})$")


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
    assert parse_mem("dword ptr [eax - 8]") == ("eax", -8)
    assert parse_mem("dword ptr [0xabfda0]") is None
    assert parse_mem("dword ptr [eax + ecx*4]") is None
    assert parse_mem("byte ptr [eax + 4]") is None
    assert LEA_RE.match("esi, [esi + 4]")
    assert not LEA_RE.match("esi, [esp + eax*4 + 8]")
    assert MOVRR_RE.match("esi, eax")
    # 反控：lea 的索引形不得被当成可追踪偏移
    assert not LEA_RE.match("edi, [eax + ecx*8]")
    # 反控：十进制与十六进制同值必须解析相同（capstone 输出口径陷阱）
    assert parse_mem("dword ptr [esi + 4]")[1] == parse_mem("dword ptr [esi + 0x4]")[1]
    assert _num("0x10") == _num("16")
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
    syms = json.load(open(SYMS))["classes"]
    vt2name = {int(c["vtable_va"], 16): n for n, c in syms.items() if c.get("vtable_va")}

    MD = Cs(CS_ARCH_X86, CS_MODE_32)
    MD.detail = False
    tv, tvs, trp, trs = img.secs[".text"]
    tend = tv + min(tvs, trs)

    # 事件表（供事后逐表回溯，避免第二遍反汇编）
    stores = []          # (addr, reg, disp, V)
    state_at = []        # (addr, reg, hostV, bias) —— 构造/lea 产生的可证状态
    kills = collections.defaultdict(list)   # reg -> [addr]
    copies = []          # (addr, dst, src)

    st = {}   # 当前寄存器状态 reg -> (H, bias)
    nins = 0
    cur = tv
    CH = 0x10000
    while cur < tend:
        end = min(cur + CH, tend)
        o = img.off(cur)
        last = cur
        for a, sz, mn, op in MD.disasm_lite(img.data[o:o + (end - cur)], cur):
            if a + sz > end:
                break
            nins += 1
            last = a + sz
            touched = False
            if mn == "mov" and "," in op:
                dst, src = [x.strip() for x in op.split(",", 1)]
                pm = parse_mem(dst)
                if pm is not None:
                    reg, disp = pm
                    if src.startswith("0x"):
                        imm = int(src, 16)
                        if imm in T:
                            stores.append((a, reg, disp, imm))
                            if disp == 0:
                                st[reg] = (imm, 0)
                                state_at.append((a, reg, imm, 0))
                                touched = True
                    # 内存写不改 reg 本身，保留状态
                    continue
                if REGRE.match(dst) and REGRE.match(src):
                    if src in st:
                        st[dst] = st[src]
                        copies.append((a, dst, src))
                    else:
                        st.pop(dst, None)
                        kills[dst].append(a)
                    continue
                if REGRE.match(dst):
                    st.pop(dst, None)
                    kills[dst].append(a)
                    continue
            elif mn == "lea" and "," in op:
                m = LEA_RE.match(op)
                if m:
                    d, b = m.group(1), m.group(2)
                    k = _num(m.group(4)) * (1 if m.group(3) == "+" else -1) if m.group(4) else 0
                    if b in st:
                        H, bb = st[b]
                        st[d] = (H, bb + k)
                        state_at.append((a, d, H, bb + k))
                    else:
                        st.pop(d, None)
                        kills[d].append(a)
                    continue
                d = op.split(",", 1)[0].strip()
                st.pop(d, None)
                kills[d].append(a)
                continue
            elif mn in ("pop", "xor", "add", "sub", "and", "or", "inc", "dec",
                        "shl", "shr", "imul", "mul", "not", "neg", "movzx", "movsx",
                        "xchg", "xadd", "adc", "sbb", "rol", "ror", "sar") and op:
                d = op.split(",", 1)[0].strip()
                if REGRE.match(d):
                    st.pop(d, None)
                    kills[d].append(a)
                continue
            elif mn in ("call", "ret", "retn"):
                # 调用可能改写任意寄存器（cdecl 下 eax/ecx/edx 易失）；保守 kill 全部
                st.clear()
                for r in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp"):
                    kills[r].append(a)
                continue
            else:
                for d in re.findall(r"\b(e[a-z]{2})\b", op.split(",", 1)[0]):
                    st.pop(d, None)
                    kills[d].append(a)
        cur = last if last > cur else cur + 1

    # 逐存点回溯：找最近一条 state_at[reg] 且其间无 kill[reg]
    import bisect
    sby = collections.defaultdict(list)
    for a, r, H, b in state_at:
        sby[r].append((a, H, b))
    for r in sby:
        sby[r].sort()

    evid = collections.defaultdict(list)   # V -> [(site, H, eff_off, reg, disp)]
    for a, reg, disp, V in stores:
        lst = sby.get(reg)
        if not lst:
            continue
        i = bisect.bisect_right(lst, (a, 1 << 62, 1 << 62))
        if i == 0:
            continue
        sa, H, b = lst[i - 1]
        kl = kills.get(reg, [])
        j = bisect.bisect_right(kl, sa)
        if j < len(kl) and kl[j] < a:
            continue   # 中间被改写，状态失效
        eff = b + disp
        if H == V:
            continue   # 自身构造，不是成员证据
        evid[V].append(dict(site=a, host=H, eff=eff, reg=reg, disp=disp, state_site=sa))

    viol = [V for V, ss in collections.defaultdict(list, {
        V: [(a, r, d) for a, r, d, v in stores if v == V] for V in T}).items()
        if {d for _, _, d in ss} - md[V] and ss]

    def summary(V):
        e = evid.get(V, [])
        pos = [x for x in e if x["eff"] > 0]
        hosts = collections.Counter(x["host"] for x in pos)
        return dict(n_evid=len(e), n_pos=len(pos),
                    hosts={hex(h): c for h, c in hosts.items()},
                    tops=[dict(site=hex(x["site"]), host=hex(x["host"]),
                               host_name=vt2name.get(x["host"], ""),
                               eff=x["eff"], reg=x["reg"], disp=x["disp"])
                          for x in pos[:4]])

    alltabs = len(tabs)
    nz = [V for V in T if voff[V] != 0]
    z = [V for V in T if voff[V] == 0]

    def cov(group):
        return dict(all=len(group),
                    with_pos_evid=sum(1 for V in group if any(x["eff"] > 0 for x in evid.get(V, []))),
                    with_any_evid=sum(1 for V in group if evid.get(V)))

    # 自洽性：同一 V 同一 host 下 eff 是否唯一
    incons = []
    for V, e in evid.items():
        per = collections.defaultdict(set)
        for x in e:
            if x["eff"] > 0:
                per[x["host"]].add(x["eff"])
        for h, s in per.items():
            if len(s) > 1:
                incons.append((hex(V), hex(h), sorted(s)))
    # 同一 host 多张不同 V 落在同一 eff => 同一子对象只有一张表（正常）；不同 V 同 eff 则说明两个表字段重叠（异常）
    overlap = []
    perobj = collections.defaultdict(set)
    for V, e in evid.items():
        for x in e:
            if x["eff"] > 0:
                perobj[(x["host"], x["eff"])].add(V)
    for k, s in perobj.items():
        if len(s) > 1:
            overlap.append((hex(k[0]), k[1], [hex(v) for v in sorted(s)]))

    res = dict(
        instrs=nins, stores=len(stores),
        tables=alltabs, tables_voffNZ=len(nz), tables_voff0=len(z),
        viol_tables=len(viol),
        viol_with_pos_evid=sum(1 for V in viol if any(x["eff"] > 0 for x in evid.get(V, []))),
        cov_nz=cov(nz), cov_z=cov(z), cov_pooled=cov(list(T)),
        inconsistent_eff=len(incons), overlap_eff=len(overlap),
        state_sites=len(state_at),
    )
    json.dump(res, open(OUT, "w"), indent=1)
    json.dump({hex(V): summary(V) for V in viol}, open(DET, "w"), indent=1)
    json.dump(dict(inconsistent=incons[:40], overlap=[[o[0], o[1], o[2]] for o in overlap[:40]]),
              open("_r257_r17/m3_consistency.json", "w"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
