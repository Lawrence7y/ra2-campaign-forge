#!/usr/bin/env python3
"""R260 m26（主会话 · 规则 D 复算审计 #861 的四条订正）。

(a) 主张 3：ctor 入口不在「启动表」的例外数是多少？把 atexit 登记集合也并进来后是否 177/177？
(b) 主张 4 的随机负控：0/177 是否稳定（多 seed 与多抽样口径）？
(c) 主张 5 的读取侧 457/127 是否「base=edx 子集」导致的窄口径？字面口径是多少？
(d) 逐槽 this 站点分布：0x884d00 是否 0 次，top5 占比多少。
"""
import json, struct, re, subprocess, bisect, collections, random, pefile

P = "ra2bench/gamemd.exe"
data = open(P, "rb").read()
pe = pefile.PE(P, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b"\0").decode(errors="replace"), base + s.VirtualAddress,
         s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData)
        for s in pe.sections]
def off(va):
    for n, v, vs, pr, rs in secs:
        if v <= va < v + vs:
            d = va - v
            if 0 <= d < rs:
                return pr + d
    return None
def dw(va):
    o = off(va)
    return None if o is None else struct.unpack("<I", data[o:o + 4])[0]
T = {t["V"]: t for t in json.load(open("_r255_r17/m7.json"))}
NAME = {V: (t["bcdnames"][0] if t["bcdnames"] else "?") for V, t in T.items()}
INIT = ({dw(a) for a in range(0x812000, 0x815da4, 4)} |
        {dw(a) for a in range(0x815da8, 0x815dbc, 4)}) - {0}
DEL, ATEXIT = 0x7c8b3d, 0x7c978a

LINE = re.compile(r"^\s*([0-9a-f]{6}):\t((?:[0-9a-f]{2} )+)\s*\t?([a-z0-9.]+)\s*(.*)$")
out = subprocess.run(["i686-w64-mingw32-objdump", "-d", "-M", "intel", P],
                     capture_output=True, text=True, errors="replace").stdout
ins = []
for line in out.splitlines():
    m = LINE.match(line)
    if m:
        ins.append((int(m.group(1), 16), m.group(3), m.group(4).strip()))
ins.sort()
ADDRS = [x[0] for x in ins]
N = len(ins)
PAD = {"nop", "int3"}
BL = []
s = 0
for i in range(N):
    mn = ins[i][1]
    cut = -1
    if mn.startswith("ret"):
        cut = i
    elif mn == "jmp":
        k = i + 1
        c = 0
        while k < N and ins[k][1] in PAD:
            c += 1; k += 1
        if c >= 3:
            cut = i
    if cut >= 0:
        BL.append((s, cut)); s = cut + 1
if s < N:
    BL.append((s, N - 1))
START = [ins[a][0] for a, b in BL]
def body(a):
    return BL[bisect.bisect_right(START, a) - 1]
def entry(a):
    bs, be = body(a)
    j = bs
    while j <= be and ins[j][1] in PAD:
        j += 1
    return ins[j][0] if j <= be else ins[bs][0]
assert entry(0x40b587) == 0x40b540
assert entry(0x40e191) == 0x40e110

ENT = set()
_s = 0
for _i, (_a, _mn, _o) in enumerate(ins):
    if _mn.startswith("ret"):
        _j = _s
        while _j <= _i and ins[_j][1] in PAD:
            _j += 1
        if _j <= _i:
            ENT.add(ins[_j][0])
        _s = _i + 1
reg = collections.defaultdict(set)
ncall = 0
for i, (a, mn, ops) in enumerate(ins):
    if mn != "call" or ops.strip() != hex(ATEXIT):
        continue
    ncall += 1
    bs, be = body(a)
    for j in range(i - 1, bs - 1, -1):
        b = ins[j]
        if b[1] in ("ret", "jmp"):
            break
        if b[1] == "push" and b[2].startswith("0x"):
            try:
                g = int(b[2], 16)
            except ValueError:
                continue
            if g in ENT:
                reg[g].add(entry(a))
print("[a0] atexit call sites:", ncall, "registered fns:", len(reg))
REG = set(reg)

S = json.load(open("_r260_r17/m2_abs_sites.json"))
per = collections.defaultdict(list)
for site, tgt, V, nm in S:
    per[tgt].append((site, V))

def has_del(a):
    bs, be = body(a)
    return any(ins[k][1] == "call" and ins[k][2].strip() == hex(DEL) for k in range(bs, be + 1))

rows = []
for tgt, lst in sorted(per.items()):
    lst.sort()
    ctor = [(a, v) for a, v in lst if not has_del(a)]
    if not ctor:
        rows.append(dict(slot=tgt, ctor=None))
        continue
    e = entry(ctor[-1][0])
    rows.append(dict(slot=tgt, ctor=ctor, entry=e, in_init=e in INIT, in_reg=e in REG,
                     final=ctor[-1][1]))
noctor = [r for r in rows if r["ctor"] is None]
print("[a1] slots without ctor write (D criterion):", [hex(r["slot"]) for r in noctor])
print("[a2] ctor entry in INIT table:", sum(1 for r in rows if r["ctor"] and r["in_init"]))
print("[a3] ctor entry in atexit-registered set:", sum(1 for r in rows if r["ctor"] and r["in_reg"]))
print("[a4] ctor entry in INIT ∪ REG:", sum(1 for r in rows if r["ctor"] and (r["in_init"] or r["in_reg"])))
miss = [r for r in rows if r["ctor"] and not (r["in_init"] or r["in_reg"])]
print("[a5] exceptions in NEITHER channel:", len(miss), [(hex(r["slot"]), hex(r["entry"])) for r in miss])
miss_init = [r for r in rows if r["ctor"] and not r["in_init"]]
print("[a6] exceptions vs INIT only:", len(miss_init),
      [(hex(r["slot"]), hex(r["entry"]), hex(r["final"])) for r in miss_init])

# (b) this-evidence 负控稳定性
this_cnt = collections.Counter()
for a, mn, ops in ins:
    if mn != "mov":
        continue
    m = re.match(r"^ecx,0x([0-9a-f]+)$", ops)
    if not m:
        continue
    v = int(m.group(1), 16)
    if v in per:
        this_cnt[v] += 1
print("[b1] slots used as this:", len(this_cnt), "/", len(rows),
      " total sites:", sum(this_cnt.values()))
print("[b2] 0x884d00 this-sites:", this_cnt.get(0x884d00, 0))
top = this_cnt.most_common(5)
print("[b3] top5:", [(hex(k), v) for k, v in top],
      " share=%.1f%%" % (100.0 * sum(v for _, v in top) / sum(this_cnt.values())))
print("[b4] slots with exactly 1 this-site:", sum(1 for v in this_cnt.values() if v == 1))

D = [0x812000, 0xb79be4]
allimm = set()
for a, mn, ops in ins:
    if mn == "mov":
        m = re.match(r"^ecx,0x([0-9a-f]+)$", ops)
        if m:
            allimm.add(int(m.group(1), 16))
res = []
for seed in (20261130, 1, 2, 3, 7):
    rnd = random.Random(seed)
    c = set()
    while len(c) < len(rows):
        a = rnd.randrange(D[0], D[1]) & ~3
        if a not in per:
            c.add(a)
    res.append(sum(1 for x in c if x in allimm))
print("[b5] random-control (mov ecx,<addr> with immediates set) per seed:", res)

# (c) 读取侧：字面口径 vs base=edx 子集
calls = []
for i, (a, mn, ops) in enumerate(ins):
    if mn not in ("call", "jmp"):
        continue
    m = re.search(r"DWORD PTR \[(e[a-z]{2})(?:\+(0x[0-9a-f]+))?\]$", ops)
    if not m:
        continue
    calls.append((i, a, mn, m.group(1), int(m.group(2), 16) if m.group(2) else 0))
print("[c0] indirect call/jmp sites:", len(calls))

def strict(Tset, win=24):
    hits = []
    for i, a, mn, rg, disp in calls:
        bs, be = body(a)
        for k in range(i - 1, max(bs - 1, i - win - 1), -1):
            mn2, ops2 = ins[k][1], ins[k][2]
            if mn2 == "call" or mn2.startswith("ret"):
                break
            if ops2.startswith(rg + ","):
                m2 = re.match(r"^%s,DWORD PTR ds:0x([0-9a-f]+)$" % rg, ops2)
                if m2 and int(m2.group(1), 16) in Tset:
                    hits.append((a, int(m2.group(1), 16), disp, rg))
                break
    return hits

SS = set(per)
h_all = strict(SS)
h_edx = [h for h in h_all if h[3] == "edx"]
h_non = [h for h in h_all if h[3] != "edx"]
print("[c1] literal (any base reg):", len(h_all), " slots:", len({h[1] for h in h_all}),
      " disp hist:", dict(collections.Counter(h[2] for h in h_all).most_common(5)))
print("[c2] base=edx subset:", len(h_edx), " slots:", len({h[1] for h in h_edx}),
      " disp hist:", dict(collections.Counter(h[2] for h in h_edx).most_common(5)))
print("[c3] base!=edx:", len(h_non), " base hist:",
      dict(collections.Counter(h[3] for h in h_non).most_common()))
json.dump(dict(a2=sum(1 for r in rows if r["ctor"] and r["in_init"]),
               a3=sum(1 for r in rows if r["ctor"] and r["in_reg"]),
               a4=sum(1 for r in rows if r["ctor"] and (r["in_init"] or r["in_reg"])),
               a5=[[hex(r["slot"]), hex(r["entry"])] for r in miss],
               a6=[[hex(r["slot"]), hex(r["entry"])] for r in miss_init],
               b5=res, c1=[len(h_all), len({h[1] for h in h_all})],
               c2=[len(h_edx), len({h[1] for h in h_edx})], c3=len(h_non)),
          open("_r260_r17/m26_audit_recheck.json", "w"), indent=1, ensure_ascii=False)
print("[done]")
