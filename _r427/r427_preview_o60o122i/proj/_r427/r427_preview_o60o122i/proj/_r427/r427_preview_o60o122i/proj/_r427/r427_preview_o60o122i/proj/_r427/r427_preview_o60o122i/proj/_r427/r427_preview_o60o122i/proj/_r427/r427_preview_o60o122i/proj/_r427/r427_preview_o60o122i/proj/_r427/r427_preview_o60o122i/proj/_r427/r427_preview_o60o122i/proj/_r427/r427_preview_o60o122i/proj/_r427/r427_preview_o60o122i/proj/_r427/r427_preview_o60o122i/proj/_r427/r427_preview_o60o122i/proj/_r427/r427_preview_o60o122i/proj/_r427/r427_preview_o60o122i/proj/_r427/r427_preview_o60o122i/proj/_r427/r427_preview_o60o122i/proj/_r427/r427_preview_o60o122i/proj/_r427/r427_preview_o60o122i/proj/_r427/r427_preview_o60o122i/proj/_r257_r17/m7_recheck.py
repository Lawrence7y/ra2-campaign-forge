#!/usr/bin/env python3
"""R257 主会话对审计 #850 的独立复算（规则 D）。逐条重算审计给出的数，不复用审计脚本。"""
import json, re, collections, bisect
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
MEM = re.compile(r"^(?:dword ptr )\[([a-z]{2,3})(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$")
RX = re.compile(r"^e(?:ax|bx|cx|dx|si|di|bp|sp)$")


def _n(s):
    return int(s, 16) if s.startswith("0x") else int(s)


def pm(op):
    m = MEM.match(op.strip())
    if not m:
        return None
    d = 0
    if m.group(3):
        d = _n(m.group(3)) * (1 if m.group(2) == "+" else -1)
    return m.group(1), d


def st():
    assert pm("dword ptr [esi + 4]") == ("esi", 4)
    assert pm("dword ptr [esi + 0x5518]") == ("esi", 0x5518)
    assert pm("dword ptr [eax - 8]") == ("eax", -8)
    assert pm("dword ptr [0xabfda0]") is None
    assert pm("byte ptr [eax + 4]") is None
    return True


img = open(EXE, "rb").read()
pe = pefile.PE(EXE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
secs = {s.Name.rstrip(b"\0").decode(): (base + s.VirtualAddress,
        s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData)
        for s in pe.sections}
pe.close()


def off(va):
    for b, v, pr, rs in secs.values():
        if b <= va < b + v:
            d = va - b
            return pr + d if d < rs else None
    return None


st()
tabs = {t["V"]: t for t in json.load(open("_r255_r17/m7.json"))}
T = set(tabs)
md = {V: set(t["md"]) for V, t in tabs.items()}
vo = {V: t["voff"] for V, t in tabs.items()}

MD = Cs(CS_ARCH_X86, CS_MODE_32)
tv, tvs, trp, trs = secs[".text"]
tend = tv + min(tvs, trs)
stores, kills = [], collections.defaultdict(list)
cur, CH, nins = tv, 0x10000, 0
while cur < tend:
    end = min(cur + CH, tend)
    o = off(cur)
    last = cur
    for a, sz, mn, op in MD.disasm_lite(img[o:o + (end - cur)], cur):
        if a + sz > end:
            break
        nins += 1
        last = a + sz
        if mn == "mov" and "," in op:
            d_, s_ = [x.strip() for x in op.split(",", 1)]
            p = pm(d_)
            if p is not None:
                if s_.startswith("0x") and int(s_, 16) in T:
                    stores.append((a, p[0], p[1], int(s_, 16)))
                continue
            if RX.match(d_):
                kills[d_].append(a)
                continue
        elif mn == "lea" and "," in op:
            d_ = op.split(",", 1)[0].strip()
            if RX.match(d_):
                kills[d_].append(a)
            continue
        elif mn in ("pop", "xor", "add", "sub", "and", "or", "inc", "dec", "shl", "shr",
                    "imul", "mul", "not", "neg", "movzx", "movsx", "xchg", "adc", "sbb",
                    "rol", "ror", "sar") and op:
            d_ = op.split(",", 1)[0].strip()
            if RX.match(d_):
                kills[d_].append(a)
            continue
    cur = last if last > cur else cur + 1
for r in kills:
    kills[r].sort()

by = collections.defaultdict(list)
for a, reg, disp, V in stores:
    if reg != "esp":
        by[V].append((a, reg, disp))

viol = [V for V, ss in by.items() if {d for _, _, d in ss} - md[V]]

# R1 审计 A2：违例表全部 voff==0？
r1 = dict(n=len(viol), voff_zero=sum(1 for V in viol if vo[V] == 0),
          md_all_zero=sum(1 for V in viol if md[V] == {0}))

# R2 审计 A5：954 张 voff0 表中，全部字节 disp==0 的有几张
v0 = [V for V in T if vo[V] == 0]
withst = [V for V in v0 if by[V]]
allzero = [V for V in withst if all(d == 0 for _, _, d in by[V])]
r2 = dict(voff0=len(v0), with_stores=len(withst), all_disp_zero=len(allzero))

# R3 审计 A3：窗口无限 -> 命中表数
# 状态索引必须收全部非 esp 存点（含 disp==0），否则「找宿主」永远找不到
sby = collections.defaultdict(list)
for a, reg, disp, V in stores:
    if reg != "esp":
        sby[reg].append((a, V, disp))
for r in sby:
    sby[r].sort()


def host(a, reg, V, win):
    lst = sby.get(reg, [])
    if not lst:
        return None
    i = bisect.bisect_right(lst, (a, 1 << 62, 1 << 62))
    kl = kills.get(reg, [])
    k = i - 1
    while k >= 0:
        ea, ev, ed = lst[k]
        if ea < a - win:
            return None
        # 关键：状态点与存点之间若该寄存器被改写，状态失效（不得跨过 kill）
        j = bisect.bisect_right(kl, ea)
        if j < len(kl) and kl[j] < a:
            return None
        if ev != V and ed == 0:
            return ea
        k -= 1
    return None


# 零位移存点索引（按地址）
store_zero = set()
for a, reg, disp, V in stores:
    if reg != "esp" and disp == 0:
        store_zero.add(a)

hits = {}
for W in (4096, 1 << 32):
    c = 0
    for V in viol:
        if any(host(a, r, d_, W) for a, r, d_ in by[V] if d_ != 0):
            c += 1
    hits[W] = c
r3 = dict(hit_4096=hits[4096], hit_infinite=hits[1 << 32])

# R4 审计 A4：cap6 探点 -> 分母/命中
import random
rnd = random.Random(20261130)
ch = ct = 0
for V in viol:
    for a, r, d_ in by[V][:6]:
        if d_ == 0:
            continue
        ct += 1
        if host(rnd.randrange(tv, tend), r, V, 4096):
            ch += 1
r4 = dict(probebt=ct, ctrl_hits=ch, pct=round(100.0 * ch / max(1, ct), 2))

# R5 审计 A3限制：57 张未命中表的断链原因
noh = [V for V in viol if not any(host(a, r, d_, 4096) for a, r, d_ in by[V] if d_ != 0)]
reasons = collections.Counter()
tot = 0
for V in noh:
    for a, r, d_ in by[V]:
        if d_ == 0:
            continue
        tot += 1
        kl = kills.get(r, [])
        j = bisect.bisect_left(kl, a)
        if j > 0:
            ka = kl[j - 1]
            # 反汇编该条 kill 指令判断类型
            o = off(ka)
            ins = list(MD.disasm_lite(img[o:o + 16], ka))
            txt = (ins[0][2] + " " + ins[0][3]) if ins else "?"
            if txt.startswith("mov") and "[esp" in txt:
                reasons["this-param"] += 1
            elif txt.startswith("mov") and RX.match(txt.split(" ", 1)[1].split(",")[0].strip() or ""):
                reasons["reg-copy"] += 1
            elif txt.startswith("call"):
                reasons["call"] += 1
            else:
                reasons["other:" + txt.split(" ")[0]] += 1
        else:
            reasons["no-kill"] += 1
r5 = dict(tables=len(noh), sites=tot, reasons=dict(reasons))

out = dict(instrs=nins, stores=len(stores), viol=len(viol),
           R1=r1, R2=r2, R3=r3, R4=r4, R5=r5)
json.dump(out, open("_r257_r17/m7_recheck.json", "w"), indent=1, ensure_ascii=False)
print(json.dumps(out, indent=1, ensure_ascii=False))
