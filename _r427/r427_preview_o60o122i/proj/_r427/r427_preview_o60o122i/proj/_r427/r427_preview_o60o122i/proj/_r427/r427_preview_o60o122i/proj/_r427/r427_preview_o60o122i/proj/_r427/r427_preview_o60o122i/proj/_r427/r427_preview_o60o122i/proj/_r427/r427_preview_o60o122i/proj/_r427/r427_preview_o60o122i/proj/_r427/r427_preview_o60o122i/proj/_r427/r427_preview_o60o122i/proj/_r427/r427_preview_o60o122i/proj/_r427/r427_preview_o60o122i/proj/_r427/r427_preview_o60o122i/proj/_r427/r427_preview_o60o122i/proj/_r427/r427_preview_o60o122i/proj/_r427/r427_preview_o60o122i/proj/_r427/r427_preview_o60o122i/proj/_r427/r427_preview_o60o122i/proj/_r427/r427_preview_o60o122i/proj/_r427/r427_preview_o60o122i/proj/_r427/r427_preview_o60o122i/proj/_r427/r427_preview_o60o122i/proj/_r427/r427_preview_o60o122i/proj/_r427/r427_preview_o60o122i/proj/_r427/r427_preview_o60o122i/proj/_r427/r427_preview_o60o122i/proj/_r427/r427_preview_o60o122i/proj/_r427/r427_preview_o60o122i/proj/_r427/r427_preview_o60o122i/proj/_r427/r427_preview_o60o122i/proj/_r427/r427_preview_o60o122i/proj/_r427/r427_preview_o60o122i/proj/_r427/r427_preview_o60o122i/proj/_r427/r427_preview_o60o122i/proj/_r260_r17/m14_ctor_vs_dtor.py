#!/usr/bin/env python3
"""R260 m14（主会话）：把 341 个写点分成 构造写 / 析构写 两类，判据全部是机器可判的字节模式：

  判据 A（atexit 注册）：若写点所在函数 F 内部存在「push <G> 后 <=6 条指令内 call 0x7c978a」，
          则 F 是构造/初始化函数，它注册的 G 是 F 所构造对象的析构函数。
  判据 B（被注册）：若 F 的入口 == 某个 F' 注册的 G，则 F 是析构函数。
  判据 C（启动表）：F 的入口在 _initterm 表 [0x812000,0x815da4) 内 => F 在 CRT 启动时被调用。

输出：每个槽的 (构造写表集合, 析构写表集合, 启动期最终值)，以及「构造写的是派生表、析构写的是基类表」的一致性。
自测见 assert（含正例 0x40b587 构造 / 0x40b5d4 析构）。"""
import json, struct, re, subprocess, bisect, collections, pefile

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
T1 = {dw(a) for a in range(0x812000, 0x815da4, 4)} - {0}
T2 = {dw(a) for a in range(0x815da8, 0x815dbc, 4)} - {0}
TAB = T1 | T2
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

def blk(a):
    i = bisect.bisect_right(ADDRS, a) - 1
    s = i
    while s > 0 and not ins[s - 1][1].startswith("ret"):
        s -= 1
    e = i
    while e < len(ins) - 1 and not ins[e][1].startswith("ret"):
        e += 1
    return s, e
def entry(a):
    s, e = blk(a)
    j = s
    while j <= e and ins[j][1] in ("nop", "int3"):
        j += 1
    return ins[j][0] if j <= e else ins[s][0]

# 自测
assert entry(0x40b587) == 0x40b540
assert entry(0x40b5d4) == 0x40b5c0
assert 0x40b540 in TAB and 0x40b5c0 not in TAB

# 注册表：G -> [F ...]（F 注册了 G）
reg = collections.defaultdict(set)
for i, (a, mn, ops) in enumerate(ins):
    if mn != "call" or ops.strip() != hex(ATEXIT):
        continue
    for j in range(i - 1, max(-1, i - 40), -1):
        b = ins[j]
        if b[1] == "push" and b[2].startswith("0x"):
            try:
                g = int(b[2], 16)
            except ValueError:
                continue
            if TV <= g < TV + TVSZ:
                reg[g].add(entry(a))
                break
        if b[1] in ("ret", "jmp"):
            break
print("[0] 被 atexit 注册的函数数:", len(reg))
# 自测：0x40b5c0 应被 0x40b540 注册
assert 0x40b540 in reg.get(0x40b5c0, set()), reg.get(0x40b5c0)

S = json.load(open("_r260_r17/m2_abs_sites.json"))
per = collections.defaultdict(list)
for site, tgt, V, nm in S:
    per[tgt].append((site, V))
T = {t["V"]: t for t in json.load(open("_r255_r17/m7.json"))}
NAME = {V: t["bcdnames"][0] for V, t in T.items()}
BCD = {V: set(t["bcdnames"] or []) for V, t in T.items()}

cats = collections.Counter(); bad = []
rows = []
for tgt, lst in sorted(per.items()):
    lst.sort()
    cw, dw_ = [], []
    for site, V in lst:
        e = entry(site)
        if e in reg:                      # 自己被注册成某个函数的 atexit 目标 => 析构
            dw_.append((site, V, e))
            kind = "dtor"
        else:
            cw.append((site, V, e))
            kind = "ctor"
        cats[kind] += 1
    # 启动期最终值：最后一次构造写
    final = cw[-1][1] if cw else None
    # 一致性：若同一槽有构造写与析构写，构造写的表应是派生视图，析构写的是基类视图
    ok = None
    if cw and dw_:
        a, b = cw[-1][1], dw_[-1][1]
        ok = (a == b) or (NAME[b] in BCD[a])
        if not ok:
            bad.append(dict(target=hex(tgt), ctor=hex(a), ctor_name=NAME[a],
                            dtor=hex(b), dtor_name=NAME[b]))
    rows.append(dict(target=hex(tgt), n=len(lst),
                     ctor_sites=[(hex(s), hex(v)) for s, v, _ in cw],
                     dtor_sites=[(hex(s), hex(v)) for s, v, _ in dw_],
                     final=hex(final) if final else None,
                     final_name=NAME[final] if final else None,
                     final_in_T1=(final in T1) if final else None, cons=ok))
print("[1] 写点分类:", dict(cats), "总", sum(cats.values()))
print("[2] 槽级: 有构造写", sum(1 for r in rows if r["ctor_sites"]),
      "只有析构写", sum(1 for r in rows if not r["ctor_sites"]))
print("[3] 同时有构造写与析构写的槽:", sum(1 for r in rows if r["ctor_sites"] and r["dtor_sites"]),
      "其中「构造派生/析构基类」一致:", sum(1 for r in rows if r["cons"] is True),
      "不一致:", len(bad))
for b in bad:
    print("   [bad]", b)
print("[4] 只有析构写的槽（其构造走寄存器相对写）:")
for r in rows:
    if not r["ctor_sites"]:
        print("   ", r["target"], "n", r["n"], "dtor tables",
              [n for _, n in r["dtor_sites"]])
json.dump(dict(cats=dict(cats), rows=rows, n_reg=len(reg)), open("_r260_r17/m14_ctor_vs_dtor.json", "w"),
          indent=1, ensure_ascii=False)
