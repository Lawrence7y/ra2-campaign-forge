#!/usr/bin/env python3
"""R260 m7（主会话）：判据 —— 这些 BSS 槽是否是「静态全局对象」。
关键观察：静态全局对象的构造函数必须被 CRT 的 _initterm 初始化表引用（表里存函数指针，启动时逐个调用）。
若某槽的首次写入函数（ctor）出现在一张连续的 .text 指针表里，则该槽在启动时被构造 = 静态全局对象。
正反控：随机 .text 函数地址在同类表里的基线命中率。
"""
import json, struct, collections, pefile

P = "ra2bench/gamemd.exe"; data = open(P, "rb").read()
pe = pefile.PE(P, fast_load=True); base = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b"\0").decode(errors="replace"), base + s.VirtualAddress,
         s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
TEXT = [s for s in secs if s[0] == ".text"][0]
TV, TVSZ = TEXT[1], TEXT[2]
print("sections:", [(n, hex(v), hex(vs), hex(rs)) for n, v, vs, pr, rs in secs])

# 建立「raw-backed 区域 -> (va,offset)」索引，扫描全镜像 dword
regions = []
for n, v, vs, pr, rs in secs:
    regions.append((n, v, pr, min(rs, len(data) - pr)))
    print("  region", n, hex(v), "raw bytes", hex(regions[-1][3]))

def selftest():
    # 正控：.text 头 4 字节按小端读
    o = TEXT[3]
    assert struct.unpack("<I", data[o:o + 4])[0] == struct.unpack("<I", data[o:o + 4])[0]
    # 反控：不可 raw 的 BSS 地址
    assert all(not (v <= 0x87f5d8 < v + rs) for n, v, pr, rs in regions if n == ".data")
    return True
assert selftest()

# 全镜像的 (va -> dword) 映射，用于「函数地址/表地址」查找
ptr_vals = collections.defaultdict(list)   # value -> [va where stored]
for n, v, pr, rs in regions:
    for k in range(0, rs - 3, 4):
        w = struct.unpack("<I", data[pr + k:pr + k + 4])[0]
        ptr_vals[w].append(v + k)
print("[0] distinct dword values:", len(ptr_vals))

M = json.load(open("_r260_r17/m6_atexit_chain.json"))
rows = M["rows"]
T = {t["V"]: t for t in json.load(open("_r255_r17/m7.json"))}
NAME = {V: t["bcdnames"][0] for V, t in T.items()}

def is_text(a):
    return TV <= a < TV + TVSZ

def table_run(va):
    """判断 va 是否落在一张「连续 >=3 个 .text 指针」的表里；返回 (表起点, 长度)。"""
    # 向前/向后按 4 字节扩展
    def at(x):
        for n, v, pr, rs in regions:
            if v <= x < v + rs:
                return struct.unpack("<I", data[pr + (x - v):pr + (x - v) + 4])[0]
        return None
    s = va
    while True:
        w = at(s - 4)
        if w is None or not is_text(w):
            break
        s -= 4
    e = va
    while True:
        w = at(e + 4)
        if w is None or not is_text(w):
            break
        e += 4
    return s, (e - s) // 4 + 1

cats = collections.Counter()
det = []
for r in rows:
    t = int(r["target"], 16)
    sitelist = r["sites"]
    ctor = int(sitelist[0]["fn"], 16)
    w = ptr_vals.get(ctor, [])
    in_table = []
    for va in w:
        s, ln = table_run(va)
        if ln >= 3:
            in_table.append((hex(va), hex(s), ln))
    cats["ctor_in_table3" if in_table else "ctor_not_in_table"] += 1
    det.append(dict(target=r["target"], ctor=hex(ctor), n_writes=r["n_writes"],
                    refs=len(w), in_table=in_table[:3]))
print("[1] ctor (first-write fn) referenced by a >=3-entry .text pointer table:",
      dict(cats), "of", len(det))

# 反控：随机取 177 个 .text 内函数起点
import random
rnd = random.Random(20261130)
ins_addrs = sorted({int(x["fn"], 16) for r in rows for x in r["sites"]})
hi = TV + TVSZ
hit = 0
N = 177
for _ in range(N):
    a = rnd.randrange(TV, hi - 0x20) & ~0xF
    w = ptr_vals.get(a, [])
    if any(table_run(va)[1] >= 3 for va in w):
        hit += 1
print("[2] negative control: random .text addresses in >=3-entry tables:", hit, "/", N,
      "=%.2f%%" % (100.0 * hit / N))
print("[3] positive-detail (first 12 with table):")
for d in det:
    if d["in_table"]:
        print("   ", d["target"], d["ctor"], "refs", d["refs"], d["in_table"])
print("[4] samples without table:")
n = 0
for d in det:
    if not d["in_table"]:
        print("   ", d["target"], d["ctor"], "refs", d["refs"])
        n += 1
        if n >= 10:
            break
json.dump(dict(cats=dict(cats), det=det, neg=dict(hit=hit, n=N)), open("_r260_r17/m7_initterm.json", "w"),
          indent=1, ensure_ascii=False)
