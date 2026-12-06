#!/usr/bin/env python3
"""R260 m17（主会话 · 规则 D 复算）：不复用两个执行卡的任何中间 json，只用 gamemd.exe + m7.json，
独立复算 A 卡（写侧直方图/相邻对同链）与 B 卡（读取侧虚调用站点数、涉及槽数、disp 直方图、随机负控）。
自测见 assert。"""
import json, struct, re, subprocess, bisect, collections, random, pefile

P = "ra2bench/gamemd.exe"
data = open(P, "rb").read()
pe = pefile.PE(P, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b"\0").decode(errors="replace"), base + s.VirtualAddress,
         s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData)
        for s in pe.sections]
TEXT = [s for s in secs if s[0] == ".text"][0]
TV, TVSZ = TEXT[1], TEXT[2]

T = {t["V"]: t for t in json.load(open("_r255_r17/m7.json"))}
NAME = {V: (t["bcdnames"][0] if t["bcdnames"] else "?") for V, t in T.items()}
BCD = {V: set(t["bcdnames"] or []) for V, t in T.items()}

LINE = re.compile(r"^\s*([0-9a-f]{6}):\t((?:[0-9a-f]{2} )+)\s*\t?([a-z0-9.]+)\s*(.*)$")
out = subprocess.run(["i686-w64-mingw32-objdump", "-d", "-M", "intel", P],
                     capture_output=True, text=True, errors="replace").stdout
ins = []
for line in out.splitlines():
    m = LINE.match(line)
    if m:
        ins.append((int(m.group(1), 16), m.group(2).strip(), m.group(3), m.group(4).strip()))
ins.sort()
ADDRS = [x[0] for x in ins]
N = len(ins)
PAD = {"nop", "int3"}


def selftest():
    m = LINE.match("  40b587:\tc7 05 f0 f5 87 00 ac  \tmov    DWORD PTR ds:0x87f5f0,0x7e17ac")
    assert m and m.group(1) == "40b587"
    assert m.group(4).strip() == "DWORD PTR ds:0x87f5f0,0x7e17ac"
    assert LINE.match("  40b587:\t\tmov eax,eax") is None
    return True


selftest()

# 块切分（ret / jmp+填充）
BL = []
s = 0
for i in range(N):
    mn = ins[i][2]
    cut = -1
    if mn.startswith("ret"):
        cut = i
    elif mn == "jmp":
        k = i + 1
        c = 0
        while k < N and ins[k][2] in PAD:
            c += 1
            k += 1
        if c >= 3:
            cut = i
    if cut >= 0:
        BL.append((s, cut))
        s = cut + 1
if s < N:
    BL.append((s, N - 1))
START = [ins[a][0] for a, b in BL]
BLIDX = {}
for bi, (a, b) in enumerate(BL):
    for k in range(a, b + 1):
        BLIDX[ins[k][0]] = bi
print("[0] blocks:", len(BL), "instrs:", N)

def blk_of(a):
    return bisect.bisect_right(START, a) - 1

# ---------- A 卡复算 ----------
stores = collections.defaultdict(list)   # target -> [(site, V)]
for a, by, mn, ops in ins:
    if mn != "mov" or not by.startswith("c7 05 "):
        continue
    if not ops.startswith("DWORD PTR ds:0x") or "," not in ops:
        continue
    tgt, val = ops[len("DWORD PTR ds:"):].split(",", 1)
    try:
        ta = int(tgt, 16); vv = int(val.strip(), 16)
    except ValueError:
        continue
    if vv in T:
        stores[ta].append((a, vv))
print("[A1] stores:", sum(len(v) for v in stores.values()), "targets:", len(stores))
assert sum(len(v) for v in stores.values()) == 341 and len(stores) == 177

hist = collections.Counter()
same_fn_max = collections.Counter()
for tgt, lst in stores.items():
    fns = {blk_of(a) for a, v in lst}
    hist[len(fns)] += 1
    c = collections.Counter(blk_of(a) for a, v in lst)
    same_fn_max[max(c.values())] += 1
print("[A2] distinct-writer-fn histogram:", dict(sorted(hist.items())))
print("[A3] same-fn max writes histogram:", dict(sorted(same_fn_max.items())))
# 相邻写对（按 site 排序）+ 同链
pairs = 0
chain = 0
for tgt, lst in stores.items():
    lst = sorted(lst)
    for (a1, v1), (a2, v2) in zip(lst, lst[1:]):
        pairs += 1
        if v1 == v2 or NAME[v2] in BCD[v1] or NAME[v1] in BCD[v2]:
            chain += 1
print("[A4] adjacent write pairs:", pairs, "same-table-or-chain:", chain)
# 聚类数（4 字节无间隔的簇）
ts = sorted(stores)
runs = []
for t in ts:
    if runs and t - runs[-1][-1] <= 4:
        runs[-1].append(t)
    else:
        runs.append([t])
print("[A5] 4-byte clusters:", len(runs), "multi:", sum(1 for r in runs if len(r) > 1))
assert len(runs) == 171, len(runs)

# ---------- B 卡复算（读取侧） ----------
def strict_sites(Tset):
    """mov reg, ds:T ; 同块内、无对 reg 的写、无 call，随后 call/jmp DWORD PTR [reg+disp]"""
    out = []
    for a, by, mn, ops in ins:
        if mn != "mov" or not ops.startswith("DWORD PTR ds:0x"):
            continue
        tgt = ops[len("DWORD PTR ds:"):].split(",")[0]
        try:
            ta = int(tgt, 16)
        except ValueError:
            continue
        if ta not in Tset:
            continue
        if "," not in ops:
            continue
        dst = ops.split(",")[0]
        rest = ops[len("DWORD PTR ds:"):].split(",")[1:]
        reg = rest[0].strip() if rest else ""
        if not reg or not re.fullmatch(r"e[a-z]{2}", reg):
            continue
        bi = blk_of(a)
        bs, be = BL[bi]
        k = bi and BLIDX.get(a)
        idx = None
        # 在块内找 a 的位置
        lo, hi = bs, be
        # 二分
        import bisect as _b
        j = _b.bisect_left(ADDRS, a, lo, hi + 1)
        idx = j
        for k2 in range(idx + 1, hi + 1):
            mn2 = ins[k2][2]; ops2 = ins[k2][3]
            if mn2 == "call":
                break
            if mn2 in ("jmp", "ret"):
                break
            # 对 reg 的任何写 => 失效
            if ops2.startswith(reg + ",") or ops2.startswith(reg + " ") or \
               ("DWORD PTR [" in ops2 and ops2.split(",")[0].strip().endswith(reg + "]")):
                break
            if mn2 in ("call",) :
                break
            if mn2 == "jmp" and "DWORD PTR" in ops2:
                break
            m2 = re.match(r"^DWORD PTR \[(%s)(?:\+(0x[0-9a-f]+))?\](?:,.*)?$" % reg, ops2)
            if m2 and mn2 in ("call", "jmp"):
                pass
            if (mn2 in ("call", "jmp")) and ("DWORD PTR [%s" % reg) in ops2:
                d = 0
                mm = re.search(r"\[%s(?:\+(0x[0-9a-f]+))?\]" % reg, ops2)
                if mm and mm.group(1):
                    d = int(mm.group(1), 16)
                out.append((a, ta, mn2, d))
                break
            # 直接 call/jmp [reg+disp] 形态（objdump 里 call DWORD PTR [eax+0x10]）
            if mn2 in ("call", "jmp"):
                mm = re.search(r"DWORD PTR \[(%s)(?:\+(0x[0-9a-f]+))?\]" % reg, ops2)
                if mm:
                    out.append((a, ta, mn2, int(mm.group(2), 16) if mm.group(2) else 0))
                    break
                break
            # call 到别处 => 本 reg 可能被破坏，停止
            if mn2 == "call":
                break
        # 简化失败：改用下面第二个实现
    return out

# 第二实现（更直接）：扫描 call/jmp DWORD PTR [reg+disp]，向后回溯同一块内最近的 mov reg, ds:T
calls = []
for i, (a, by, mn, ops) in enumerate(ins):
    if mn not in ("call", "jmp"):
        continue
    m = re.search(r"DWORD PTR \[(e[a-z]{2})(?:\+(0x[0-9a-f]+))?\]$", ops)
    if not m:
        continue
    calls.append((i, a, mn, m.group(1), int(m.group(2), 16) if m.group(2) else 0))
print("[B0] indirect call/jmp [reg+disp] sites:", len(calls))

def strict(Tset, win=24):
    hits = []
    for i, a, mn, reg, disp in calls:
        bi = blk_of(a)
        bs, be = BL[bi]
        for k in range(i - 1, max(bs - 1, i - win - 1), -1):
            mn2, ops2 = ins[k][2], ins[k][3]
            if mn2 == "call" or mn2.startswith("ret"):
                break
            if ops2.startswith(reg + ","):
                m2 = re.match(r"^%s,DWORD PTR ds:0x([0-9a-f]+)$" % reg, ops2)
                if m2:
                    ta = int(m2.group(1), 16)
                    if ta in Tset:
                        hits.append((a, ta, disp))
                break
    return hits

Tset = set(stores)
hits = strict(Tset)
print("[B1] strict sites (real slots):", len(hits), "slots:", len({t for _, t, _ in hits}))
print("[B1b] disp histogram:", dict(collections.Counter(d for _, _, d in hits).most_common(6)))
rnd = random.Random(20261130)
D = [s for s in secs if s[0] == ".data"][0]
cand = []
while len(cand) < 177:
    a = rnd.randrange(D[1], D[1] + D[2]) & ~3
    if a not in stores:
        cand.append(a)
rh = strict(set(cand))
print("[B2] random-control sites:", len(rh), "slots:", len({t for _, t, _ in rh}), "/177")
print("[B3] window-off variant:", len(strict(Tset, win=10 ** 9)))
print("[done]")
