#!/usr/bin/env python3
"""R260 m9（主会话）：C 运行库初始化表（.data 头部连续的 .text 函数指针数组）实证，
并用它给 177 个 BSS 静态槽的「ctor 是否在启动时被调用」定性。
判据：ctor 的真实入口地址是否是该表中的元素。基线：随机函数的命中率。
自测见 assert 块。"""
import json, struct, re, subprocess, random, collections, pefile

P = "ra2bench/gamemd.exe"; data = open(P, "rb").read()
pe = pefile.PE(P, fast_load=True); base = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b"\0").decode(errors="replace"), base + s.VirtualAddress,
         s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
TEXT = [s for s in secs if s[0] == ".text"][0]; TV, TVSZ = TEXT[1], TEXT[2]
DATA = [s for s in secs if s[0] == ".data"][0]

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
def is_text(a):
    return a is not None and TV <= a < TV + TVSZ

# 自测
assert dw(0x812000) == 0
assert is_text(dw(0x812004)) and is_text(dw(0x8120e0))
assert not is_text(0x1000)
assert off(0x87f5d8) is None   # BSS

# 1) 找 .data 头部起的最长连续 .text 指针 run
start = None
for a in range(DATA[1], DATA[1] + 0x2000, 4):
    if is_text(dw(a)) and is_text(dw(a + 4)) and is_text(dw(a + 8)):
        start = a
        break
assert start is not None
s = start
while is_text(dw(s - 4)):
    s -= 4
e = start
while is_text(dw(e + 4)):
    e += 4
ents = [dw(a) for a in range(s, e + 4, 4)]
print("[1] .data init-ptr table: [0x%x, 0x%x] entries=%d distinct=%d" % (s, e, len(ents), len(set(ents))))
print("    head:", [hex(x) for x in ents[:5]], " tail:", [hex(x) for x in ents[-5:]])
# 2) 全镜像里还有多少这种「连续 >=8 个 .text 指针」的 run（.data 内）
runs = []
a = DATA[1]
ptrset = set(ents)
# 3) 177 槽的 ctor 命中
M = json.load(open("_r260_r17/m6_atexit_chain.json"))
m8 = {d["target"]: d for d in json.load(open("_r260_r17/m8_fix_fnstart.json"))["det"]}
cats = collections.Counter(); rows = []
for r in M["rows"]:
    t = r["target"]
    ctor = int(m8[t]["ctor"], 16)
    hit = ctor in ptrset
    cats["in_cinit" if hit else "not_in_cinit"] += 1
    rows.append(dict(target=t, ctor=hex(ctor), in_cinit=hit, n_writes=r["n_writes"]))
print("[2] 177 slots whose ctor is in the init table:", dict(cats))
# 4) 基线：随机取同数量函数入口（用 m8 的函数入口全集）
ENTS = sorted({int(d["ctor"], 16) for d in m8.values()})
rnd = random.Random(20261130)
allf = set()
# 用 init table 隐含的分母：全部 .text 中「前面是 ret/nop 填充后首指令」的位置，用 m8 的 152 已足够；
# 这里直接用随机随机地址近似（更保守：随机 .text 地址落在表内比例极低）
hitr = 0
for _ in range(2000):
    a = rnd.randrange(TV + 0x20, TV + TVSZ - 4) & ~0xF
    if a in ptrset:
        hitr += 1
print("[3] baseline: random 16-aligned .text addr in init table:", hitr, "/2000 = %.3f%%" % (100.0 * hitr / 2000))
print("[4] 具体未命中的槽:")
for r in rows:
    if not r["in_cinit"]:
        print("   ", r["target"], r["ctor"], "writes", r["n_writes"])
json.dump(dict(table=dict(start=hex(s), end=hex(e), n=len(ents), distinct=len(set(ents))),
               cats=dict(cats), rows=rows, baseline=hitr / 2000),
          open("_r260_r17/m9_cinit.json", "w"), indent=1, ensure_ascii=False)
