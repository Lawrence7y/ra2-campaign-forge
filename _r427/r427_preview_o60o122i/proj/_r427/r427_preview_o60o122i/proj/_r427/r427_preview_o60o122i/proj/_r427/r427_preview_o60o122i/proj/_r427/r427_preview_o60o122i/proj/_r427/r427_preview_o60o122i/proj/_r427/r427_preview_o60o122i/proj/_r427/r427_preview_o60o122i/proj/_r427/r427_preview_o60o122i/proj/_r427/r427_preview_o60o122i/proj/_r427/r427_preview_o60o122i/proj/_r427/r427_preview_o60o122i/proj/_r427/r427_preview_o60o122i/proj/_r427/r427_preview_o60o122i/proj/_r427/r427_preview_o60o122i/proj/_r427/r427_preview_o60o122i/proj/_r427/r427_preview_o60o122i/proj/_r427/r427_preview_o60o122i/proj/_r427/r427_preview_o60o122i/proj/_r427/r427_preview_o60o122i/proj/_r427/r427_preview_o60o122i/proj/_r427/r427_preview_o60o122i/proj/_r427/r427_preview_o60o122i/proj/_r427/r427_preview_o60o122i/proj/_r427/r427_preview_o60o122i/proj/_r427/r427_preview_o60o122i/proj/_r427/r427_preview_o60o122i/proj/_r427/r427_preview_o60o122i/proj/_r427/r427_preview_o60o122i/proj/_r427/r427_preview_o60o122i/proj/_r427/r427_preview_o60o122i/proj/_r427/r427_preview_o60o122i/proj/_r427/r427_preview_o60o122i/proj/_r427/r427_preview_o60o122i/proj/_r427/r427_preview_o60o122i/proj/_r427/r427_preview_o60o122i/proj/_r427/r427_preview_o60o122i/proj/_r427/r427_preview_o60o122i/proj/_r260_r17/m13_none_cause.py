#!/usr/bin/env python3
"""R260 m13（主会话）：24 个不在 CRT 启动表里的槽，ctor 由谁调用？
判据：找到所有 call/jmp 到 ctor 的站点，看调用者的入口是否在表1/表2 里（可能经 1 层直达）。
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
T1 = {dw(a) for a in range(0x812000, 0x815da4, 4)} - {0}
T2 = {dw(a) for a in range(0x815da8, 0x815dbc, 4)} - {0}
TAB = T1 | T2
assert 0x40b540 in TAB and 0x40e1b0 not in TAB
assert len(T2) == 4, len(T2)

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
def entry(a):
    i = bisect.bisect_right(ADDRS, a) - 1
    s = i
    while s > 0 and not ins[s - 1][1].startswith("ret"):
        s -= 1
    j = s
    while j <= i and ins[j][1] in ("nop", "int3"):
        j += 1
    return ins[j][0] if j <= i else ins[s][0]
assert entry(0x40b563) == 0x40b540

M11 = json.load(open("_r260_r17/m11_initterm_exact.json"))
none_rows = [r for r in M11["rows"] if r["cls"] == "none"]
callers = collections.defaultdict(list)
for a, mn, ops in ins:
    if mn != "call" or not ops.startswith("0x"):
        continue
    try:
        t = int(ops, 16)
    except ValueError:
        continue
    callers[t].append(a)
print("[1] 24 个 non-table 槽的 ctor 调用者分析:")
cat = collections.Counter()
for r in none_rows:
    c = int(r["ctor"], 16)
    cs = callers.get(c, [])
    ce = sorted({entry(x) for x in cs})
    intab = [hex(x) for x in ce if x in TAB]
    cat["direct_in_table" if intab else ("has_caller" if ce else "no_caller")] += 1
    print("   %s ctor %s callers=%d entries=%s %s" % (r["target"], r["ctor"], len(cs),
          [hex(x) for x in ce[:4]], ("IN_TAB " + str(intab[:2])) if intab else ""))
print("[2] 汇总:", dict(cat))
json.dump(dict(cat=dict(cat)), open("_r260_r17/m13_none_cause.json", "w"), indent=1)
