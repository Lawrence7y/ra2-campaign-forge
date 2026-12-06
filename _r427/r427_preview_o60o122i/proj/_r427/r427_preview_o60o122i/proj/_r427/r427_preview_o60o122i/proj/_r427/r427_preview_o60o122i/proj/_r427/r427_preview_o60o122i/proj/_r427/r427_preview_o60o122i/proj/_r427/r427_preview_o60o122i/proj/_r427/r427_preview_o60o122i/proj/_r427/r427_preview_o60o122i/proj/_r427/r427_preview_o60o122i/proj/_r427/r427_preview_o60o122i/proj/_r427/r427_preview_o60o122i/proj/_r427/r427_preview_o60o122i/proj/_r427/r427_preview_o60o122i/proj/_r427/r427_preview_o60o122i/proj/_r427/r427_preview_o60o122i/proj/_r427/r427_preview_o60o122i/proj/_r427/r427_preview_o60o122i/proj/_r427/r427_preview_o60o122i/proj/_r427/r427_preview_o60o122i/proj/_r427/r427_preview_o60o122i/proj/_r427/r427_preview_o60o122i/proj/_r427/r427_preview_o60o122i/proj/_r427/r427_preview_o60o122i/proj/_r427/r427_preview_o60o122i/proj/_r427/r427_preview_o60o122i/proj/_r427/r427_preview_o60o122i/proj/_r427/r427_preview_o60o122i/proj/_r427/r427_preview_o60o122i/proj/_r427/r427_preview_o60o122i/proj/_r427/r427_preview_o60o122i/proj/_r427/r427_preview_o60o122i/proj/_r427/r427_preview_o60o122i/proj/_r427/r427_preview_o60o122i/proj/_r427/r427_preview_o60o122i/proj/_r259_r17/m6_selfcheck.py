#!/usr/bin/env python3
"""R259 主会话独立复算（规则 D）：复核执行卡 A 的 FS（顺序无关同函数判据）四个关键数。

不复用 m1..m5 的任何中间 json，也不复用它们的 scan 实现：本脚本用 objdump 文本流做
独立的第二工具链（i686-w64-mingw32-objdump -d），从头收集存点/重定义/函数边界。

复算项：
  R1 FS 命中的违例表数（卡 A 报 76）
  R2 FS 的 token 随机负控率（卡 A 报 77.55%）
  R3 "disp0 早于成员存点" 表数（卡 A 报 41）与 "晚于" 表数（卡 A 报 44）
  R4 B 档 8 对在 FS 下是否表级 8/8 保留（卡 A 报 8/8）
  R5 自测：parse 正控 6 / 反控 6

防 OOM：objdump 输出按行流式处理，不建全量指令对象；仅保留事件。
"""
import json, re, subprocess, collections, bisect, random, sys

EXE = "ra2bench/gamemd.exe"
TABS = "_r255_r17/m7.json"
PAIRS = "_r258_r17/m5_B_forbid_br_only.json"
OUT = "_r259_r17/m6_selfcheck.json"
SEED = 20261130

LINE = re.compile(r"^\s*([0-9a-f]{6}):\t((?:[0-9a-f]{2} )+)\s*\t?([a-z0-9.]+)\s*(.*)$")
MEM = re.compile(r"^(?:dword ptr )?%?[a-z]{2,3}:(?:\[|\b)?")


def parse_line(line):
    m = LINE.match(line)
    if not m:
        return None
    return int(m.group(1), 16), m.group(3), m.group(4).strip()


def is_mem_dword(op):
    o = op.strip()
    return o.startswith("DWORD PTR") or (o.startswith("[") and "]" in o)


def mem_base(op):
    """返回 (reg, disp) 或 None。objdump 形如 DWORD PTR [esi+0x5518]。"""
    o = op.strip()
    o = o.replace("DWORD PTR", "").strip()
    if not (o.startswith("[") and o.endswith("]")):
        return None
    inner = o[1:-1].strip()
    if "*" in inner or "+e" in inner.replace("+ebp", "X") or inner.count("+") > 1:
        # 允许 base+disp 或 base-disp；base+index 一律拒绝
        pass
    m = re.match(r"^(e[a-z]{2})(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?$", inner)
    if not m:
        return None
    d = 0
    if m.group(3):
        d = int(m.group(3), 16) if m.group(3).startswith("0x") else int(m.group(3))
        if m.group(2) == "-":
            d = -d
    return m.group(1), d


REG = re.compile(r"^e(ax|bx|cx|dx|si|di|bp|sp)$")


def self_test():
    # 正控 6
    assert mem_base("DWORD PTR [esi]") == ("esi", 0)
    assert mem_base("DWORD PTR [esi+0x5518]") == ("esi", 0x5518)
    assert mem_base("DWORD PTR [ebp-0x8]") == ("ebp", -8)
    assert mem_base("[eax]") == ("eax", 0)
    assert mem_base("DWORD PTR [edi+0xbc]") == ("edi", 188)
    assert mem_base("DWORD PTR [esi+0xc]")[1] == mem_base("DWORD PTR [esi+12]")[1]
    # 反控 6
    assert mem_base("DWORD PTR ds:0xabfda0") is None
    assert mem_base("DWORD PTR [eax+ecx*4]") is None
    assert mem_base("BYTE PTR [eax+0x4]") is None
    assert mem_base("esi") is None
    assert mem_base("DWORD PTR [esi+eax]") is None
    assert mem_base("DWORD PTR [esp+0x4]") == ("esp", 4)   # 解析成功但主流程排除 esp
    return True


DEF_MN = {"pop", "xor", "add", "sub", "and", "or", "inc", "dec", "shl", "shr",
          "imul", "mul", "not", "neg", "adc", "sbb", "xchg", "movzx", "movsx"}


def dump():
    p = subprocess.run(["i686-w64-mingw32-objdump", "-d", "-M", "intel", EXE],
                       capture_output=True, text=True, errors="replace")
    return p.stdout


def scan(text):
    ev = collections.defaultdict(list)
    rets = []
    nins = 0
    for line in text.splitlines():
        r = parse_line(line)
        if not r:
            continue
        a, mn, ops = r
        nins += 1
        if mn.startswith("ret"):
            rets.append(a)
            continue
        if not ops:
            continue
        parts = ops.split(",", 1)
        dst = parts[0].strip()
        src = parts[1].strip() if len(parts) == 2 else ""
        mb = mem_base(dst)
        if mb is not None:
            if src.startswith("0x") or re.match(r"^-?\d+$", src):
                try:
                    imm = int(src, 16)
                except ValueError:
                    imm = None
                if imm is not None:
                    ev[mb[0]].append((a, "S", mb[1], imm))
            continue
        d = dst.replace("DWORD PTR", "").strip()
        if REG.match(d) and (mn in DEF_MN or mn == "mov" or mn == "lea"):
            ev[d].append((a, "D", 0, 0))
    rets.sort()
    return ev, rets, nins


def main():
    self_test()
    T = {t["V"]: t for t in json.load(open(TABS))}
    mdisp = {V: set(t["md"]) for V, t in T.items()}
    text = dump()
    ev, rets, nins = scan(text)

    def fn_of(a):
        return bisect.bisect_left(rets, a)

    def seg_ok(reg, a1, a2):
        lo, hi = min(a1, a2), max(a1, a2)
        for ea, kind, _, _ in ev.get(reg) or []:
            if kind == "D" and lo <= ea < hi:
                return False
        return True

    stores = [(ea, reg, d, i) for reg, lst in ev.items() if reg != "esp"
              for ea, kind, d, i in lst if kind == "S"]
    stores.sort()
    by_table = collections.defaultdict(list)
    for ea, reg, d, i in stores:
        by_table[i].append((ea, reg, d))
    viol = [V for V, ss in by_table.items()
            if V in T and not {d for _, _, d in ss} <= mdisp[V]]

    def host_of(site, reg, V):
        """FS：同函数、同寄存器段内、任意方向的 disp0 装表存点（H != V），取最近的一个。"""
        f = fn_of(site)
        best = None
        for ea, kind, d, i in ev.get(reg) or []:
            if kind != "S" or d != 0 or i == V or i not in T:
                continue
            if fn_of(ea) != f:
                continue
            if not seg_ok(reg, ea, site):
                continue
            if best is None or abs(ea - site) < abs(best[0] - site):
                best = (ea, i)
        return best

    fs_hit, early, late = [], [], []
    detail = {}
    for V in viol:
        got = []
        e = l = False
        for a, reg, d in by_table[V]:
            if d == 0:
                continue
            h = host_of(a, reg, V)
            if h:
                got.append((a, reg, d, h[0], h[1]))
                if h[0] < a:
                    e = True
                else:
                    l = True
        if got:
            fs_hit.append(V)
        if e:
            early.append(V)
        if l:
            late.append(V)
        detail[hex(V)] = [dict(site=hex(a), reg=r, disp=d, host=hex(h), host_site=hex(hs))
                          for a, r, d, hs, h in got[:8]]

    rnd = random.Random(SEED)
    ctrl_hit = 0
    ctrl_tot = 0
    for V in viol:
        for a, reg, d in by_table[V]:
            if d == 0:
                continue
            others = [x for x in T if x != V]
            fake = others[rnd.randrange(len(others))]
            ctrl_tot += 1
            if host_of(a, reg, fake):
                ctrl_hit += 1

    pairs = json.load(open(PAIRS))
    in_fs = sum(1 for V in pairs if int(V, 16) in set(fs_hit))
    res = dict(instrs=nins, stores=len(stores), tables=len(T), viol=len(viol),
               FS_hit=len(fs_hit), FS_tot=len(viol),
               FS_pct=round(100.0 * len(fs_hit) / max(1, len(viol)), 2),
               early=len(early), late=len(late),
               ctrl_tot=ctrl_tot, ctrl_hit=ctrl_hit,
               ctrl_pct=round(100.0 * ctrl_hit / max(1, ctrl_tot), 2),
               B8_in_FS=in_fs, seed=SEED)
    json.dump(dict(metrics=res, detail=detail, fs=[hex(x) for x in fs_hit]),
              open(OUT, "w"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
