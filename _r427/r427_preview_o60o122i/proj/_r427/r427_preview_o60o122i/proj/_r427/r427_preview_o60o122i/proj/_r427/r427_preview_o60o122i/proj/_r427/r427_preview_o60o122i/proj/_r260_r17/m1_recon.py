#!/usr/bin/env python3
"""R260 m1 侦察（主会话）：两条候选工作项的可行性与现态计数。
A) 绝对地址形存点 c7 05 <abs>,<V>：数量、目标全局分布、是否被多次写
B) 纯构造共存判据的匹配基线可行性：存点结构、可用三元组数
"""
import json, re, subprocess, collections

T = {t["V"]: t for t in json.load(open("_r255_r17/m7.json"))}
print("tables", len(T), "addr range", hex(min(T)), hex(max(T)))

out = subprocess.run(["i686-w64-mingw32-objdump", "-d", "-M", "intel", "ra2bench/gamemd.exe"],
                     capture_output=True, text=True, errors="replace").stdout
LINE = re.compile(r"^\s*([0-9a-f]{6}):\t((?:[0-9a-f]{2} )+)\s*\t?([a-z0-9.]+)\s*(.*)$")
ins = []
for line in out.splitlines():
    m = LINE.match(line)
    if m:
        ins.append((int(m.group(1), 16), m.group(2).strip(), m.group(3), m.group(4).strip()))
ins.sort()
print("instrs", len(ins), "range", hex(ins[0][0]), hex(ins[-1][0]))

RE_ABS = re.compile(r"^DWORD PTR ds:0x([0-9a-f]+),0x([0-9a-f]+)$")
abs_sites = []
for a, by, mn, ops in ins:
    if mn != "mov":
        continue
    m = RE_ABS.match(ops.replace(" ", "") if False else ops)
    # objdump intel prints: mov DWORD PTR ds:0x884d00,0x7e195c
    if not ops.startswith("DWORD PTR ds:0x") or "," not in ops:
        continue
    tgt, val = ops[len("DWORD PTR ds:"):].split(",", 1)
    try:
        ta = int(tgt, 16); vv = int(val.strip(), 16)
    except ValueError:
        continue
    abs_sites.append((a, ta, vv, vv in T))
print("abs-form DWORD stores:", len(abs_sites), "with vtable value:", sum(1 for x in abs_sites if x[3]))
tg = collections.Counter(x[1] for x in abs_sites if x[3])
print("distinct target globals:", len(tg), "top:", [(hex(k), v) for k, v in tg.most_common(8)])
print("multi-write targets (>=2 tables):", sum(1 for k, v in tg.items() if v >= 2))
print("sample:", [(hex(a), hex(t), hex(v)) for a, t, v, ok in abs_sites[:6] if ok])
# how many target globals are inside sections?
import pefile
pe = pefile.PE("ra2bench/gamemd.exe", fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECTION_HEADER"]]) if False else None
for s in pe.sections:
    print(s.Name.decode(errors="replace").strip("\x00"), hex(s.VirtualAddress + pe.OPTIONAL_HEADER.ImageBase),
          hex(s.VirtualAddress + pe.OPTIONAL_HEADER.ImageBase + s.Misc_VirtualSize), s.Characteristics)
json.dump(dict(abs_sites=abs_sites, tables=len(T)), open("_r260_r17/m1_recon.json", "w"))
