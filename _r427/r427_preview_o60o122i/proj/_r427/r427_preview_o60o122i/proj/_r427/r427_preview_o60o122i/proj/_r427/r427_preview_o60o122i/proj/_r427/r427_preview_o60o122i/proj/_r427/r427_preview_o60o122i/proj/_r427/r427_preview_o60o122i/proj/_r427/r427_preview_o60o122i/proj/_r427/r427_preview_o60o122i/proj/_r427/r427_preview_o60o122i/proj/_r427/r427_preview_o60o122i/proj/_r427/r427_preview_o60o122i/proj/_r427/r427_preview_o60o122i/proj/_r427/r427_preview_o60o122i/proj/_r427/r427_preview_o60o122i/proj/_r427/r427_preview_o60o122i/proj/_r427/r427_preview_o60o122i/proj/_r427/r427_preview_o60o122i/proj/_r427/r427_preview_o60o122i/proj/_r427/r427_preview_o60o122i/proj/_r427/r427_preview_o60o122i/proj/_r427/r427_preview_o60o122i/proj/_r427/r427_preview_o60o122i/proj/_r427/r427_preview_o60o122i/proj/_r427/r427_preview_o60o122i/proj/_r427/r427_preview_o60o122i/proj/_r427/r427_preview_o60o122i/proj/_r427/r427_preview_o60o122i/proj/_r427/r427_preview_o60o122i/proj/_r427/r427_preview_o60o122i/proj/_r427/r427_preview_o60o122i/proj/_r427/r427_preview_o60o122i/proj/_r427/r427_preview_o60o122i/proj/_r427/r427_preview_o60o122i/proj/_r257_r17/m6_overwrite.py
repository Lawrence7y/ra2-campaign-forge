#!/usr/bin/env python3
"""R257 决定性判据：构造器内「同槽位覆写」把违例表分成两类。

观察（0x5be9b0 起，字节实证）：
  5be9b5  mov esi, ecx
  5be9b8  call 0x6a4f20            ; 基类 ctor
  5be9bd  mov [esi+0x5518], 0x7e1fbc   ; INoticeSink(基类版本, voff=0)
  5be9c7  mov [esi], 0x7edfb4          ; 主表
  5be9cd  mov [esi+0x5518], 0x7edfac   ; 覆写为派生版本(voff=21784=0x5518)
=> 「D(V) 超出 md(V)」的一种成因是：V 是**基类子对象 vtable**，在同一构造器内被同一槽位的派生版本覆写。

判据：对每条违例存点 (site, reg, disp, V)，在 site 之后同一基址寄存器 reg 被改写前，
      是否存在另一条 mov [reg+disp], W 且 W 属于表集合且 W != V。
      有 => 该存点是 transient（同槽位覆写）；无 => survivor（真正持久的成员子对象安装）。

反控：
  N1 对 voff 恰好等于该 disp 的「正常」存点（非违例）执行同一判据，比较 transient 比例。
     若两者比例相当，则判据不是违例表专属信号，只能算一致性检查。
  N2 把 W 换成随机表值不影响命中判定（判据只看「同槽位是否被再写一次」）。
"""
import json, re, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
TABS = "_r255_r17/m7.json"
OUT = "_r257_r17/m6_overwrite.json"
CTOR_GAP = 4096   # 构造器边界近似：同寄存器超过该距离不再认为同一构造器

MEM_RE = re.compile(r"^(?:dword ptr )\[([a-z]{2,3})(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$")
REGRE = re.compile(r"^e(?:ax|bx|cx|dx|si|di|bp|sp)$")
LEA_RE = re.compile(r"^(e[a-z]{2}), \[(e[a-z]{2})(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$")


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
    assert parse_mem("dword ptr [esi + 4]")[1] == parse_mem("dword ptr [esi + 0x4]")[1]
    assert LEA_RE.match("esi, [esi + 4]")
    assert not LEA_RE.match("edi, [eax + ecx*8]")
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
    syms = json.load(open("out/reverse/symbols.json"))["classes"]
    vt2n = {int(c["vtable_va"], 16): n for n, c in syms.items() if c.get("vtable_va")}

    MD = Cs(CS_ARCH_X86, CS_MODE_32)
    MD.detail = False
    tv, tvs, trp, trs = img.secs[".text"]
    tend = tv + min(tvs, trs)
    stores = []            # (addr, reg, disp, V)
    kills = collections.defaultdict(list)
    cur = tv
    CH = 0x10000
    nins = 0
    while cur < tend:
        end = min(cur + CH, tend)
        o = img.off(cur)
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
                        imm = int(src, 16)
                        if imm in T:
                            stores.append((a, pm[0], pm[1], imm))
                    continue
                if REGRE.match(dst) and (REGRE.match(src) or src.startswith("0x")
                                         or src.startswith("dword ptr [")):
                    kills[dst].append(a)
                    continue
                if REGRE.match(dst):
                    kills[dst].append(a)
                    continue
            elif mn == "lea" and "," in op:
                d = op.split(",", 1)[0].strip()
                if REGRE.match(d):
                    kills[d].append(a)
                continue
            elif mn in ("pop", "xor", "add", "sub", "and", "or", "inc", "dec", "shl",
                        "shr", "imul", "mul", "not", "neg", "movzx", "movsx", "xchg",
                        "adc", "sbb", "rol", "ror", "sar") and op:
                d = op.split(",", 1)[0].strip()
                if REGRE.match(d):
                    kills[d].append(a)
                continue
        cur = last if last > cur else cur + 1

    for r in kills:
        kills[r].sort()
    import bisect

    by = collections.defaultdict(list)
    for a, reg, disp, V in stores:
        by[V].append((a, reg, disp))
    # 全部存点按 (reg, disp) 建索引，用于找「同槽位后续写入」
    slotidx = collections.defaultdict(list)
    for a, reg, disp, V in stores:
        if reg == "esp":
            continue
        slotidx[(reg, disp)].append((a, V))

    def next_slot_write(a, reg, disp, V):
        lst = slotidx.get((reg, disp))
        if not lst:
            return None
        i = bisect.bisect_right(lst, (a, 1 << 62))
        kl = kills.get(reg, [])
        while i < len(lst):
            na, nV = lst[i]
            if na - a > CTOR_GAP:
                return None
            j = bisect.bisect_right(kl, a)
            if j < len(kl) and kl[j] < na:
                return None      # 中间 reg 被改写，不属于同一构造器序列
            if nV != V:
                return (na, nV)
            i += 1
        return None

    viol = [V for V, ss in by.items() if {d for _, _, d in ss} - md[V]]

    def classify(V, ss):
        trans, surv = [], []
        for a, reg, disp in ss:
            if reg == "esp":
                continue
            r = next_slot_write(a, reg, disp, V)
            (trans if r else surv).append((a, reg, disp, r))
        return trans, surv

    vtrans, vsurv = [], []
    for V in viol:
        t, s = classify(V, by[V])
        vtrans += [(V,) + x for x in t]
        vsurv += [(V,) + x for x in s]

    # 反控 N1：正常表（voff==0 且无违例）+ voff!=0 组的非违例存点
    norm = []
    for V, ss in by.items():
        if V in set(viol):
            continue
        for a, reg, disp in ss:
            if reg == "esp":
                continue
            norm.append((V, a, reg, disp))
    ntrans = 0
    for V, a, reg, disp in norm:
        if next_slot_write(a, reg, disp, V):
            ntrans += 1

    v_nonzero = [x for x in vtrans + vsurv if x[3] != 0]
    res = dict(
        instrs=nins, stores=len(stores), viol_tables=len(viol),
        viol_sites_nonesp=len(v_nonzero),
        viol_sites_transient=len([x for x in v_nonzero if x[4]]),
        viol_sites_survivor=len([x for x in v_nonzero if not x[4]]),
        viol_transient_pct=round(100.0 * len([x for x in v_nonzero if x[4]]) / max(1, len(v_nonzero)), 2),
        viol_tables_with_any_transient=len({x[0] for x in v_nonzero if x[4]}),
        viol_tables_all_survivor=sorted(hex(V) for V in viol
                                        if all(not x[4] for x in v_nonzero if x[0] == V)
                                        and any(x[0] == V for x in v_nonzero)),
        ctrl_normal_sites=len(norm), ctrl_normal_transient=ntrans,
        ctrl_normal_transient_pct=round(100.0 * ntrans / max(1, len(norm)), 2),
        ctor_gap=CTOR_GAP,
    )
    det = dict(
        transient=[[hex(x[0]), vt2n.get(x[0], ""), hex(x[1]), x[2], x[3],
                    (hex(x[4][0]), hex(x[4][1]), vt2n.get(x[4][1], "")) if x[4] else None]
                   for x in v_nonzero if x[4]][:60],
        survivor=[[hex(x[0]), vt2n.get(x[0], ""), hex(x[1]), x[2], x[3]]
                  for x in v_nonzero if not x[4]][:60],
    )
    json.dump(res, open(OUT, "w"), indent=1, ensure_ascii=False)
    json.dump(det, open("_r257_r17/m6_detail.json", "w"), indent=1, ensure_ascii=False)
    print(json.dumps(res, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
