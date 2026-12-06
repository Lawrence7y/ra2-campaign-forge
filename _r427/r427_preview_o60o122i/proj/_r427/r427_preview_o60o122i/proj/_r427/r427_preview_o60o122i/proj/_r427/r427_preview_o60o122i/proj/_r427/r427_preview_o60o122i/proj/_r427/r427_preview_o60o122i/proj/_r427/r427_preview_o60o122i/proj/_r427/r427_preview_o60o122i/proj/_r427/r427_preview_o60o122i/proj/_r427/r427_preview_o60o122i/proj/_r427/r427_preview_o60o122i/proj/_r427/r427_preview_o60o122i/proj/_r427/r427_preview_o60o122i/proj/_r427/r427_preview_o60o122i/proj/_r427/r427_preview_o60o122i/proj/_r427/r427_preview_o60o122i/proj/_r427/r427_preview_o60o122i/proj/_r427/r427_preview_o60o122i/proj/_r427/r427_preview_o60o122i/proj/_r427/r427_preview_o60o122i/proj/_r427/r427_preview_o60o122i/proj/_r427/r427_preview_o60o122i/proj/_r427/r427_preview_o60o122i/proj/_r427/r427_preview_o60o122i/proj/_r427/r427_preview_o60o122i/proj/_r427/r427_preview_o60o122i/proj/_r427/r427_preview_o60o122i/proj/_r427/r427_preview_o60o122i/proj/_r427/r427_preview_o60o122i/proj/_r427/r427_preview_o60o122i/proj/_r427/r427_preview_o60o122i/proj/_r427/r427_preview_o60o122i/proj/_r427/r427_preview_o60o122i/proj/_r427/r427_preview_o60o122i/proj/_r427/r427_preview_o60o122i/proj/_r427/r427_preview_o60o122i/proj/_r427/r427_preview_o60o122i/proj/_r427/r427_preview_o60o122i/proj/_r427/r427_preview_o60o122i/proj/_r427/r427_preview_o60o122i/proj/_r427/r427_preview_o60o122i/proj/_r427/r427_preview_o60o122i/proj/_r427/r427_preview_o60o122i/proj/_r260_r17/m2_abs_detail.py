#!/usr/bin/env python3
"""R260 m2：绝对地址形存点 c7 05 <abs>,<V> 的细节普查（主会话，objdump 文本流单遍）。"""
import json, re, subprocess, collections

T = {t["V"]: t for t in json.load(open("_r255_r17/m7.json"))}
NAME = {V: (t["bcdnames"][0] if t["bcdnames"] else "?") for V, t in T.items()}
out = subprocess.run(["i686-w64-mingw32-objdump", "-d", "-M", "intel", "ra2bench/gamemd.exe"],
                     capture_output=True, text=True, errors="replace").stdout
LINE = re.compile(r"^\s*([0-9a-f]{6}):\t((?:[0-9a-f]{2} )+)\s*\t?([a-z0-9.]+)\s*(.*)$")
ins = []
for line in out.splitlines():
    m = LINE.match(line)
    if m:
        ins.append((int(m.group(1), 16), m.group(2).strip(), m.group(3), m.group(4).strip()))
ins.sort()
addr = [a for a, _, _, _ in ins]

# 1) 所有 c7 05 imm32 形态（含非虚表值），确认编码唯一性
c705 = [(a, by, mn, ops) for a, by, mn, ops in ins if by.startswith("c7 05 ")]
print("[1] c7 05 sites:", len(c705))
# 2) 那 341 条指向虚表的
recs = []
for a, by, mn, ops in c705:
    if not ops.startswith("DWORD PTR ds:0x") or "," not in ops:
        continue
    tgt, val = ops[len("DWORD PTR ds:"):].split(",", 1)
    try:
        ta = int(tgt, 16); vv = int(val.strip(), 16)
    except ValueError:
        continue
    if vv in T:
        recs.append(dict(site=a, target=ta, V=vv))
print("[2] vtable-valued abs stores:", len(recs))
per = collections.defaultdict(list)
for r in recs:
    per[r["target"]].append(r)
print("[2b] distinct targets:", len(per))
nvals = collections.Counter(len({x["V"] for x in v}) for v in per.values())
print("[2c] targets by distinct-table-count:", dict(sorted(nvals.items())))
# 3) 目标地址段分布 + 4 字节对齐 + 连续簇
sec = []
import pefile
pe = pefile.PE("ra2bench/gamemd.exe", fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b"\0").decode(errors="replace"), base + s.VirtualAddress,
         s.Misc_VirtualSize or s.SizeOfRawData) for s in pe.sections]
def sn(va):
    for n, v, sz in secs:
        if v <= va < v + sz:
            return n
    return None
print("[3] targets by section:", collections.Counter(sn(t) for t in per))
print("[3b] 4-byte aligned:", sum(1 for t in per if t % 4 == 0), "/", len(per))
ts = sorted(per)
runs = []
for t in ts:
    if runs and t - runs[-1][-1] <= 4:
        runs[-1].append(t)
    else:
        runs.append([t])
print("[3c] contiguous runs(<=4B gap):", len(runs), "multielems:", sum(1 for r in runs if len(r) > 1))
# 4) 每个 target 上写的表集合是否在同一 BCD 链内
CH = {V: set([NAME[V]] + (T[V]["bcdnames"] or [])) for V in T}
def chain_ok(vals):
    names = [set(NAME[v] for v in [v]) for v in vals]
    common = set.intersection(*[CH[v] for v in vals])
    return len(common) > 0
same_chain = 0; multi = 0
for t, lst in per.items():
    vs = sorted({x["V"] for x in lst})
    if len(vs) < 2:
        continue
    multi += 1
    if chain_ok(vs):
        same_chain += 1
print("[4] targets with >=2 distinct tables:", multi, "same-BCD-chain(intersection nonempty):", same_chain)
json.dump(dict(c705=len(c705), recs=recs, targets=len(per),
               per_target={hex(k): [hex(x["site"]), hex(x["V"]), NAME[x["V"]]] for k, v in per.items() for x in v[:0]} or None),
          open("_r260_r17/m2_abs_detail.json", "w"))
json.dump([[r["site"], r["target"], r["V"], NAME[r["V"]]] for r in recs],
          open("_r260_r17/m2_abs_sites.json", "w"))
