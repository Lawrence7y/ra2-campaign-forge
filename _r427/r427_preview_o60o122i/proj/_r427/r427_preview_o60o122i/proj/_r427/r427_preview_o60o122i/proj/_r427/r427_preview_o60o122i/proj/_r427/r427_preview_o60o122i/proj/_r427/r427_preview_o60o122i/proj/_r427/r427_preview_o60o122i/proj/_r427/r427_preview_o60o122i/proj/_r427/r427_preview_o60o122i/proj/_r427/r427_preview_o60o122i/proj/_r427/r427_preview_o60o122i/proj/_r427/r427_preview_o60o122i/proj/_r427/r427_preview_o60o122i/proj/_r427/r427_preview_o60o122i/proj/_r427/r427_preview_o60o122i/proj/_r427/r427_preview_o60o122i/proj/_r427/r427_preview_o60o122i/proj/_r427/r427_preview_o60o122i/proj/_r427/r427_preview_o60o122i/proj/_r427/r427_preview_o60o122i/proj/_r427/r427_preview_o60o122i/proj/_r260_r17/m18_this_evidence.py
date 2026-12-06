#!/usr/bin/env python3
"""R260 m18（主会话）：判别读取侧 disp 的两种解释，并给出「槽 = 静态对象地址（this）」的直接证据。

两种解释：
  (a) 槽里装的是**对象指针**，[reg+disp] 是某个基类子对象的 vptr 偏移；
  (b) 槽里装的是**对象自身的 vptr**（槽地址就是对象地址），[reg+disp] 是虚表项。
区分观察：同一函数里是否出现 mov ecx,<槽地址>（把槽地址当 this 传进去）。
  若出现 => 槽地址就是对象地址 => (b)。若从不出现、且总是先 mov reg,ds:槽 => (a)。

同时验证 5 个「只有清理写」的槽（0x87f7e8 等）的构造是否走 ecx 相对形态：
  0x40d190 mov ecx,0x87f7e8 / call 0x5bda40 => 0x5bda40 应是该对象的构造，体内应含 mov [ecx],V。
自测见 assert 段。
"""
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
def blk_of(a):
    return bisect.bisect_right(START, a) - 1

# 自测：块切分
def entry(a):
    bi = blk_of(a)
    bs, be = BL[bi]
    j = bs
    while j <= be and ins[j][1] in PAD:
        j += 1
    return ins[j][0] if j <= be else ins[bs][0]
assert entry(0x40b587) == 0x40b540, hex(entry(0x40b587))
assert entry(0x40e100) == 0x40e100, hex(entry(0x40e100))

S = json.load(open("_r260_r17/m2_abs_sites.json"))
stores = collections.defaultdict(list)
for site, tgt, V, nm in S:
    stores[tgt].append((site, V))
print("[0] slots:", len(stores), "stores:", sum(len(v) for v in stores.values()))

# 1) 每个槽：是否存在 mov ecx,<slot>（this = 对象地址）
this_ref = collections.defaultdict(list)
for a, mn, ops in ins:
    if mn != "mov":
        continue
    m = re.match(r"^ecx,0x([0-9a-f]+)$", ops)
    if not m:
        continue
    try:
        v = int(m.group(1), 16)
    except ValueError:
        continue
    if v in stores:
        this_ref[v].append(a)
print("[1] slots used as this (mov ecx,<slot>):", len(this_ref), "/", len(stores))
print("    occurrences total:", sum(len(v) for v in this_ref.values()),
      "slots with >=2:", sum(1 for v in this_ref.values() if len(v) >= 2))
# 反控：随机 177 个 .data 地址被 mov ecx,imm 引用的比例
D = [s for s in secs if s[0] == ".data"][0]
rnd = random.Random(20261130)
allimm = set()
for a, mn, ops in ins:
    if mn == "mov":
        m = re.match(r"^ecx,0x([0-9a-f]+)$", ops)
        if m:
            allimm.add(int(m.group(1), 16))
cands = []
while len(cands) < 177:
    a = rnd.randrange(D[1], D[1] + D[2]) & ~3
    if a not in stores:
        cands.append(a)
print("[1b] control: random .data addrs referenced as mov ecx,imm:",
      sum(1 for c in cands if c in allimm), "/177")

# 2) 457 个读取站的 disp 与同块 this 证据
calls = []
for i, (a, mn, ops) in enumerate(ins):
    if mn not in ("call", "jmp"):
        continue
    m = re.search(r"DWORD PTR \[(e[a-z]{2})(?:\+(0x[0-9a-f]+))?\]$", ops)
    if not m:
        continue
    calls.append((i, a, mn, m.group(1), int(m.group(2), 16) if m.group(2) else 0))
def strict(Tset, win=24):
    hits = []
    for i, a, mn, reg, disp in calls:
        bi = blk_of(a)
        bs, be = BL[bi]
        for k in range(i - 1, max(bs - 1, i - win - 1), -1):
            mn2, ops2 = ins[k][1], ins[k][2]
            if mn2 == "call" or mn2.startswith("ret"):
                break
            if ops2.startswith(reg + ","):
                m2 = re.match(r"^%s,DWORD PTR ds:0x([0-9a-f]+)$" % reg, ops2)
                if m2 and int(m2.group(1), 16) in Tset:
                    hits.append((a, int(m2.group(1), 16), disp))
                break
    return hits
hits = strict(set(stores))
print("[2] strict read sites:", len(hits), "slots:", len({t for _, t, _ in hits}))
# 同块内是否有 mov ecx,<该槽> —— 若 reg 本身就是 ecx 则直接是 this
same_block_this = 0
for a, tgt, disp in hits:
    bi = blk_of(a)
    bs, be = BL[bi]
    ok = False
    for k in range(bs, be + 1):
        if ins[k][0] == tgt and ins[k][1] == "mov" and ins[k][2] == hex(tgt):
            pass
        if ins[k][1] == "mov" and ins[k][2] == "ecx,0x%x" % tgt:
            ok = True
            break
    same_block_this += ok
print("[3] read sites whose block also loads ecx=<slot>:", same_block_this, "/", len(hits))

# 3) 5 个 only-cleanup 槽：ctor 是否走 ecx 相对形态
ONLY = [0x87f7e8, 0x884d00, 0xa83d24, 0xa8ece0, 0xac4f58]
for t in ONLY:
    cs = [a for a in this_ref.get(t, [])]
    print("[4] slot 0x%x: this-refs %s" % (t, [hex(x) for x in cs]))
json.dump(dict(this_ref={hex(k): [hex(x) for x in v] for k, v in this_ref.items()},
               read_sites=len(hits), same_block_this=same_block_this,
               control_this=sum(1 for c in cands if c in allimm)),
          open("_r260_r17/m18_this_evidence.json", "w"), indent=1)
print("[done]")
