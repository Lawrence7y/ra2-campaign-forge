#!/usr/bin/env python3
"""R260 m16（主会话）：订正函数切分口径 —— 只按 ret 切块会把「jmp 转发 thunk」并入后一个函数，
导致入口地址错位（实测：0x40e100 = mov ecx,0x887208 / jmp 0x5256f0 的析构转发 thunk，
曾被当成一组 CCINIClass 静态对象的构造函数入口）。
新口径：块边界 = ret 之后；或 jmp 之后紧跟 >=3 条填充（nop/int3）。
自测见 assert 段。"""
import json, struct, re, subprocess, bisect, collections, pefile

P = "ra2bench/gamemd.exe"
data = open(P, "rb").read()
pe = pefile.PE(P, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b"\0").decode(errors="replace"), base + s.VirtualAddress,
         s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData)
        for s in pe.sections]
TEXT = [s for s in secs if s[0] == ".text"][0]
TV, TVSZ = TEXT[1], TEXT[2]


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


T1 = [dw(a) for a in range(0x812000, 0x815da4, 4)]
T2 = [dw(a) for a in range(0x815da8, 0x815dbc, 4)]
TSET = (set(T1) | set(T2)) - {0}
ATEXIT = 0x7c978a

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
PAD = {"nop", "int3"}
N = len(ins)


def split_blocks():
    blocks = []
    s = 0
    i = 0
    while i < N:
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
            blocks.append((s, cut))
            s = cut + 1
        i += 1
    if s < N:
        blocks.append((s, N - 1))
    return blocks


BL = split_blocks()
START = [ins[s][0] for s, e in BL]


def entry_of_block(si):
    s, e = BL[si]
    j = s
    while j <= e and ins[j][1] in PAD:
        j += 1
    return ins[j][0] if j <= e else ins[s][0]


def entry(a):
    si = bisect.bisect_right(START, a) - 1
    return entry_of_block(si)


# --- 自测 ---
assert entry(0x40b587) == 0x40b540, hex(entry(0x40b587))
assert entry(0x40b5d4) == 0x40b5c0, hex(entry(0x40b5d4))
assert entry(0x40e100) == 0x40e100, hex(entry(0x40e100))
assert entry(0x40e191) == 0x40e110, hex(entry(0x40e191))
assert entry(0x40e163) == 0x40e110, hex(entry(0x40e163))
assert 0x40b540 in TSET and 0x40e110 in TSET
print("[0] blocks:", len(BL), "selftest ok")

ENT = set()
for si in range(len(BL)):
    ENT.add(entry_of_block(si))

reg = collections.defaultdict(set)
nreg = 0
for i, (a, mn, ops) in enumerate(ins):
    if mn != "call" or ops.strip() != hex(ATEXIT):
        continue
    si = bisect.bisect_right(START, a) - 1
    s, e = BL[si]
    for j in range(i - 1, s - 1, -1):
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
                nreg += 1
print("[1] atexit registration sites:", nreg, "registered(cleanup) fns:", len(reg))
assert 0x40b540 in reg.get(0x40b5c0, set()), "0x40b540 must register 0x40b5c0"
assert 0x40e110 in reg.get(0x40e1b0, set()), sorted(hex(x) for x in reg.get(0x40e1b0, []))

S = json.load(open("_r260_r17/m2_abs_sites.json"))
per = collections.defaultdict(list)
for site, tgt, V, nm in S:
    per[tgt].append((site, V))
T = {t["V"]: t for t in json.load(open("_r255_r17/m7.json"))}
NAME = {V: t["bcdnames"][0] for V, t in T.items()}

rows = []
for tgt, lst in sorted(per.items()):
    lst.sort()
    ctor, dtor = [], []
    for site, V in lst:
        e = entry(site)
        (dtor if e in reg else ctor).append((site, V, e))
    rows.append(dict(target=hex(tgt), n=len(lst),
                     ctor=[[hex(s), hex(v), hex(e)] for s, v, e in ctor],
                     dtor=[[hex(s), hex(v), hex(e)] for s, v, e in dtor],
                     final=hex(ctor[-1][1]) if ctor else None,
                     final_name=NAME[ctor[-1][1]] if ctor else None,
                     final_in_T=(ctor[-1][1] in TSET) if ctor else None,
                     ctor_entry_in_T=(ctor[-1][2] in TSET) if ctor else None))
nc = sum(1 for r in rows if r["ctor"])
print("[2] slots with ctor write:", nc, " cleanup-only:", len(rows) - nc)
print("[3] ctor entry inside CRT init table:",
      sum(1 for r in rows if r["ctor_entry_in_T"]), "/", nc)
BCD = {V: set(t["bcdnames"] or []) for V, t in T.items()}
pairs = [r for r in rows if r["ctor"] and r["dtor"]]
cons = 0
bad = []
for r in pairs:
    c0 = int(r["ctor"][-1][1], 16); d0 = int(r["dtor"][-1][1], 16)
    if c0 == d0 or NAME[d0] in BCD[c0] or NAME[c0] in BCD[d0]:
        cons += 1
    else:
        bad.append((r["target"], NAME[c0], NAME[d0]))
print("[4] slots with both ctor+cleanup writes:", len(pairs),
      " same/chain-comparable:", cons, " otherwise:", len(bad))
for b in bad:
    print("   [incomparable]", b)
for r in rows:
    if not r["ctor"]:
        print("   [only-dtor]", r["target"],
              [(NAME[int(v, 16)][:44], e) for _, v, e in r["dtor"]])
miss = [r for r in rows if r["ctor"] and not r["ctor_entry_in_T"]]
print("[5] ctor entry NOT in init table:", len(miss))
for r in miss:
    print("   ", r["target"], r["ctor"][-1][2], (r["final_name"] or "")[:52])
json.dump(dict(rows=rows, n_blocks=len(BL), n_reg=len(reg), nreg_sites=nreg),
          open("_r260_r17/m16_fnfix.json", "w"), indent=1, ensure_ascii=False)
print("[done]")
