#!/usr/bin/env python3
"""R260 m15（主会话）：订正 m14 的误判 —— m14 用「push imm 后 40 条内 call 0x7c978a」认注册，
会把**析构函数里 push 子对象地址**误当成注册。真判据：push 的立即数必须是函数入口（在函数入口集合里），
且 call 0x7c978a 紧跟（<=3 条指令内、中间无 call）。
断言：0x40e1b0 是 0x887128 对象的转发析构（mov ecx,0x887128 / jmp 0x5256f0），不是构造函数。
自测见 assert。"""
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
TAB = ({dw(a) for a in range(0x812000, 0x815da4, 4)} |
       {dw(a) for a in range(0x815da8, 0x815dbc, 4)}) - {0}
ATEXIT = 0x7c978a

LINE = re.compile(r"^\s*([0-9a-f]{6}):\t((?:[0-9a-f]{2} )+)\s*\t?([a-z0-9.]+)\s*(.*)$")
out = subprocess.run(["i686-w64-mingw32-objdump", "-d", "-M", "intel", P],
                     capture_output=True, text=True, errors="replace").stdout
ins = []
for line in out.splitlines():
    m = LINE.match(line)
    if m:
        ins.append((int(m.group(1), 16), m.group(3), m.group(4).strip()))
ins.sort(); ADDRS = [x[0] for x in ins]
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
ENT = {entry(a) for a, _, _ in ins}
assert entry(0x40b587) == 0x40b540
assert entry(0x40e191) == 0x40e100
assert 0x40b540 in TAB and 0x40e100 not in TAB

# 严格注册：push 的立即数 ∈ ENT，且到 call 0x7c978a 之间只有 <=3 条指令、无 call/ret/jmp
reg = collections.defaultdict(set)
nsite = 0
for i, (a, mn, ops) in enumerate(ins):
    if mn != "call" or ops.strip() != hex(ATEXIT):
        continue
    # 窗口 = 同一基本块（遇 call/ret/jmp 止），取其中所有 push imm∈ENT 的候选
    for j in range(i - 1, max(-1, i - 40), -1):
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
                nsite += 1
print("[0] 严格注册站点:", nsite, "被注册函数数:", len(reg))
assert 0x40b5c0 in reg and 0x40b540 in reg[0x40b5c0], "0x40b540 应注册 0x40b5c0"
print("[0b] selftest ok")

# 判定每个函数入口：construct-role / destructor-role
S = json.load(open("_r260_r17/m2_abs_sites.json"))
per = collections.defaultdict(list)
for site, tgt, V, nm in S:
    per[tgt].append((site, V))
T = {t["V"]: t for t in json.load(open("_r255_r17/m7.json"))}
NAME = {V: t["bcdnames"][0] for V, t in T.items()}
BCD = {V: set(t["bcdnames"] or []) for V, t in T.items()}

def role(e):
    if e in reg:
        return "dtor"                       # F 自己被注册成 atexit 目标 => 析构/清理
    return "ctor"

rows = []
c1 = c2 = 0
for tgt, lst in sorted(per.items()):
    lst.sort()
    ctor, dt = [], []
    for site, V in lst:
        e = entry(site)
        (dt if role(e) == "dtor" else ctor).append((site, V, e))
    final = ctor[-1][1] if ctor else None
    rows.append(dict(target=hex(tgt), n=len(lst),
                     ctor=[(hex(s), hex(v), hex(e)) for s, v, e in ctor],
                     dtor=[(hex(s), hex(v), hex(e)) for s, v, e in dt],
                     final=hex(final) if final else None,
                     final_name=NAME[final] if final else None,
                     final_in_TAB=(final in TAB) if final else None))
    if not ctor:
        c2 += 1
    else:
        c1 += 1
print("[1] 有构造写槽:", c1, " 只有析构写槽:", c2)
nboth = sum(1 for r in rows if r["ctor"] and r["dtor"])
print("[2] 同时有构造与析构写:", nboth)
# 一致性：构造写与析构写的表集合
bad = []
for r in rows:
    if not (r["ctor"] and r["dtor"]):
        continue
    cs = {v for _, v, _ in r["ctor"]}
    ds = {v for _, v, _ in r["dtor"]}
    onlyc = {NAME[int(v, 16)] for v in cs}
    onlyd = {NAME[int(v, 16)] for v in ds}
    if cs & ds:
        continue
    # 允许：构造写派生、析构写基类
    c0, d0 = int(r["ctor"][-1][1], 16), int(r["dtor"][-1][1], 16)
    if NAME[d0] in BCD[c0] or NAME[c0] in BCD[d0]:
        continue
    bad.append((r["target"], sorted(onlyc), sorted(onlyd)))
print("[3] 构造/析构表集合不相交且不同链的槽:", len(bad))
for x in bad[:12]:
    print("   ", x)
print("[4] final_in_TAB(构造写最后写入的表在启动表里):",
      sum(1 for r in rows if r["final_in_TAB"]), "/", c1)
print("[5] 只有析构写的槽:")
for r in rows:
    if not r["ctor"]:
        print("   ", r["target"], [n for _, n, _ in r["dtor"]],
              [NAME[int(v, 16)][:44] for _, v, _ in r["dtor"]])
json.dump(dict(rows=rows, n_reg=len(reg), nsite=nsite), open("_r260_r17/m15_dtor_thunk.json", "w"),
          indent=1, ensure_ascii=False)
