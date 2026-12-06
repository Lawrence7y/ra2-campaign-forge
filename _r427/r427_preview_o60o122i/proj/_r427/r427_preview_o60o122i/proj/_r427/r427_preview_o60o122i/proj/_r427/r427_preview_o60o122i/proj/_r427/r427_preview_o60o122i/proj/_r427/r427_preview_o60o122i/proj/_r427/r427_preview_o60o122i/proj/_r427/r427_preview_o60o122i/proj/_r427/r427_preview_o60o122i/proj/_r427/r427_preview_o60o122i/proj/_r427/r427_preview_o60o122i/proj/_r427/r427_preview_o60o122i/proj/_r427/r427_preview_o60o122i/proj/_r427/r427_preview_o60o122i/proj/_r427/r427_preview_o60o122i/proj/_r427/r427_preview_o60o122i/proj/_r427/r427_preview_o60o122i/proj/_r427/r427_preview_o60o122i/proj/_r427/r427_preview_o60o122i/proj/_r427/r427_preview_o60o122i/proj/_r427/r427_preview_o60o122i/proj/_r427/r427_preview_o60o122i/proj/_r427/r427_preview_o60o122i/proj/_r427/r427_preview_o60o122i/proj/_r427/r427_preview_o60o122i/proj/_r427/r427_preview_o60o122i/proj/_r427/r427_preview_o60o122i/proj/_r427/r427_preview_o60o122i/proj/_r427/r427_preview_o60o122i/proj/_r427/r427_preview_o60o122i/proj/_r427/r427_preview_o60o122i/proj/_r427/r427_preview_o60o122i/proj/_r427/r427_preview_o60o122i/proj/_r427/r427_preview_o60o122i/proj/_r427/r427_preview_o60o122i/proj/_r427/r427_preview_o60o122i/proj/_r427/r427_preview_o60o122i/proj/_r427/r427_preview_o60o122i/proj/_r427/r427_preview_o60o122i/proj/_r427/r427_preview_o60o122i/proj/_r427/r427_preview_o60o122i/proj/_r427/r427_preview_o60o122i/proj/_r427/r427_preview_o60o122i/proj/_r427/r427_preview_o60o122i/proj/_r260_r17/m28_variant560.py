#!/usr/bin/env python3
"""R260 m28（主会话）：定位审计 #861 报的 560/136 来自哪种口径。三种候选：
 V1 只遇 call/ret 停，回溯途中允许任何对 reg 的写，取最近一次 mov reg,ds:T（不管之后是否被覆盖）
 V2 同 V1 但取回溯窗口内第一个 mov reg,ds:T
 V3 窗口扩到整块
"""
import json, re, subprocess, bisect, collections
P = "ra2bench/gamemd.exe"
T = {t["V"]: t for t in json.load(open("_r255_r17/m7.json"))}
LINE = re.compile(r"^\s*([0-9a-f]{6}):\t((?:[0-9a-f]{2} )+)\s*\t?([a-z0-9.]+)\s*(.*)$")
out = subprocess.run(["i686-w64-mingw32-objdump", "-d", "-M", "intel", P],
                     capture_output=True, text=True, errors="replace").stdout
ins = []
for line in out.splitlines():
    m = LINE.match(line)
    if m:
        ins.append((int(m.group(1), 16), m.group(3), m.group(4).strip()))
ins.sort(); N = len(ins)
PAD = {"nop", "int3"}
BL = []; s = 0
for i in range(N):
    mn = ins[i][1]; cut = -1
    if mn.startswith("ret"): cut = i
    elif mn == "jmp":
        k = i + 1; c = 0
        while k < N and ins[k][1] in PAD: c += 1; k += 1
        if c >= 3: cut = i
    if cut >= 0: BL.append((s, cut)); s = cut + 1
if s < N: BL.append((s, N - 1))
START = [ins[a][0] for a, b in BL]
def body(a): return BL[bisect.bisect_right(START, a) - 1]
SS = {tgt for _, tgt, _, _ in json.load(open("_r260_r17/m2_abs_sites.json"))}
calls = []
for i, (a, mn, ops) in enumerate(ins):
    if mn not in ("call", "jmp"): continue
    m = re.search(r"DWORD PTR \[(e[a-z]{2})(?:\+(0x[0-9a-f]+))?\]$", ops)
    if not m: continue
    calls.append((i, a, m.group(1), int(m.group(2), 16) if m.group(2) else 0))
def variant(mode, win):
    hits = []
    for i, a, rg, disp in calls:
        bs, be = body(a)
        lo = max(bs, i - win) if win else bs
        for k in range(i - 1, lo - 1, -1):
            mn2, ops2 = ins[k][1], ins[k][2]
            if mn2 == "call" or mn2.startswith("ret"): break
            m2 = re.match(r"^%s,DWORD PTR ds:0x([0-9a-f]+)$" % rg, ops2)
            if m2:
                if int(m2.group(1), 16) in SS:
                    hits.append((a, int(m2.group(1), 16), disp))
                if mode == "first": break
                if mode == "nearest": break
                continue
    return hits
for tag, mode, win in (("V1 allow-writes(nearest)", "nearest", 24),
                       ("V2 same, whole block", "nearest", 0),
                       ("V3 allow-writes, keep scanning", "all", 24)):
    h = variant(mode, win)
    print("%-32s sites=%d slots=%d disp=%s" % (tag, len(h), len({x[1] for x in h}),
          dict(collections.Counter(x[2] for x in h).most_common(5))))
