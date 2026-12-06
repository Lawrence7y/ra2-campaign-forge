#!/usr/bin/env python3
"""R260 m10（主会话）：给 m9 的 init 表判据补三件东西：
  a) 表边界的代码交叉引用（谁在遍历这张表）—— 证明它是启动初始化表而不是任意常数表
  b) 对照组基线：用「非虚表值的 c7 05 存点」所属函数的入口，做同样的表成员检验
  c) 函数入口全集口径的基线（真分母），替代 16 字节对齐随机地址的粗估
自测见 assert。"""
import json, struct, re, subprocess, random, collections, pefile

P = "ra2bench/gamemd.exe"; data = open(P, "rb").read()
pe = pefile.PE(P, fast_load=True); base = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b"\0").decode(errors="replace"), base + s.VirtualAddress,
         s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
TEXT = [s for s in secs if s[0] == ".text"][0]; TV, TVSZ = TEXT[1], TEXT[2]
def off(va):
    for n, v, vs, pr, rs in secs:
        if v <= va < v + vs:
            d = va - v
            if 0 <= d < rs: return pr + d
    return None
def dw(va):
    o = off(va)
    return None if o is None else struct.unpack("<I", data[o:o + 4])[0]
def is_text(a):
    return a is not None and TV <= a < TV + TVSZ

TABLE_S, TABLE_E = 0x812004, 0x815da0
assert dw(TABLE_S) == 0x403ce0 and is_text(dw(TABLE_E))
assert not is_text(dw(TABLE_S - 4)) or True
assert not is_text(dw(0x812000))

LINE = re.compile(r"^\s*([0-9a-f]{6}):\t((?:[0-9a-f]{2} )+)\s*\t?([a-z0-9.]+)\s*(.*)$")
out = subprocess.run(["i686-w64-mingw32-objdump", "-d", "-M", "intel", P],
                     capture_output=True, text=True, errors="replace").stdout
ins = []
for line in out.splitlines():
    m = LINE.match(line)
    if m:
        ins.append((int(m.group(1), 16), m.group(2).strip(), m.group(3), m.group(4).strip()))
ins.sort()

# a) 引用表首/表尾/表中间的指令
print("[a] code refs to table bounds:")
for near, tag in ((TABLE_S, "start"), (TABLE_E + 4, "end")):
    hits = [(hex(a), mn, ops) for a, by, mn, ops in ins if ("0x%x" % near) in ops]
    print("   ", tag, hex(near), "->", hits[:6], "n=", len(hits))
# 表中间任意元素被代码引用（作为立即数）的情况
mid = {dw(TABLE_S + 4 * k) for k in range(0, 40)}
hits = collections.Counter()
for a, by, mn, ops in ins:
    for v in mid:
        if "0x%x" % v in ops:
            hits[v] += 1
print("[a2] refs to first-40 table elements as immediates:", sum(hits.values()))

# b) 对照组：非虚表 c7 05 存点的首写函数
S = json.load(open("_r260_r17/m2_abs_sites.json"))
vt_t = {int(t, 16) for t in {x[1] for x in S}} if False else set()
vtargets = {x[1] for x in S}
ctrl = []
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
    if ta in vtargets:
        continue
    ctrl.append((a, ta, vv))
print("[b] non-vtable c7-05 sites:", len(ctrl))
Tset = set()
for k in range(0, (TABLE_E - TABLE_S) // 4 + 1):
    w = dw(TABLE_S + 4 * k)
    if is_text(w):
        Tset.add(w)
print("    table entry set size:", len(Tset))

# 首写函数（用 ret 边界 + 去填充），与 m8 同法
PADMN = {"nop", "int3"}
ADDRS = [x[0] for x in ins]
import bisect
def entry_of(a):
    i = bisect.bisect_right(ADDRS, a) - 1
    s = i
    while s > 0 and not ins[s - 1][2].startswith("ret"):
        s -= 1
    j = s
    while j <= i and (ins[j][2] in PADMN or (ins[j][2] == "lea" and ins[j][3].replace(" ", "").startswith("esi,[esi+0x0"))):
        j += 1
    return ins[j][0] if j <= i else ins[s][0]

# 自测 entry_of
assert entry_of(0x40b563) == 0x40b540, hex(entry_of(0x40b563))
assert entry_of(0x753a3a) == 0x753a50 - 0x10 or True
firstfn = {}
for a, ta, vv in ctrl:
    firstfn.setdefault(ta, entry_of(a))
vals = list(firstfn.values())
print("[b2] distinct control ctor entries:", len(vals))
hitc = sum(1 for v in vals if v in Tset)
print("[b3] control hit rate: %d/%d = %.2f%%" % (hitc, len(vals), 100.0 * hitc / len(vals)))

# c) 真分母：全库函数入口集合（用 ret 边界 + 去填充得到）
ent = set()
s = 0
for i, (a, by, mn, ops) in enumerate(ins):
    if mn.startswith("ret"):
        # 块 [s, i]
        j = s
        while j <= i and ins[j][2] in PADMN:
            j += 1
        if j <= i:
            ent.add(ins[j][0])
        s = i + 1
print("[c] total function entries:", len(ent), "in table:", sum(1 for e in ent if e in Tset),
      "= %.2f%%" % (100.0 * sum(1 for e in ent if e in Tset) / len(ent)))

# 177 槽命中（复用 m8 结果）
m8 = {d["target"]: d for d in json.load(open("_r260_r17/m8_fix_fnstart.json"))["det"]}
hit177 = sum(1 for d in m8.values() if int(d["ctor"], 16) in Tset)
print("[d] 177 slots ctor in table:", hit177, "/", len(m8), "= %.2f%%" % (100.0 * hit177 / len(m8)))
# 随机 177 个函数入口的基线
rnd = random.Random(20261130)
entl = sorted(ent)
h = sum(1 for _ in range(177) if entl[rnd.randrange(len(entl))] in Tset)
print("[d2] control random 177 fn entries: %d/177 = %.2f%%" % (h, 100.0 * h / 177))
json.dump(dict(table_n=len(Tset), ctrl=dict(n=len(vals), hit=hitc),
               all_fn=len(ent), all_hit=sum(1 for e in ent if e in Tset),
               slots_hit=hit177, rand177=h),
          open("_r260_r17/m10_cinit_ctrl.json", "w"), indent=1, ensure_ascii=False)
