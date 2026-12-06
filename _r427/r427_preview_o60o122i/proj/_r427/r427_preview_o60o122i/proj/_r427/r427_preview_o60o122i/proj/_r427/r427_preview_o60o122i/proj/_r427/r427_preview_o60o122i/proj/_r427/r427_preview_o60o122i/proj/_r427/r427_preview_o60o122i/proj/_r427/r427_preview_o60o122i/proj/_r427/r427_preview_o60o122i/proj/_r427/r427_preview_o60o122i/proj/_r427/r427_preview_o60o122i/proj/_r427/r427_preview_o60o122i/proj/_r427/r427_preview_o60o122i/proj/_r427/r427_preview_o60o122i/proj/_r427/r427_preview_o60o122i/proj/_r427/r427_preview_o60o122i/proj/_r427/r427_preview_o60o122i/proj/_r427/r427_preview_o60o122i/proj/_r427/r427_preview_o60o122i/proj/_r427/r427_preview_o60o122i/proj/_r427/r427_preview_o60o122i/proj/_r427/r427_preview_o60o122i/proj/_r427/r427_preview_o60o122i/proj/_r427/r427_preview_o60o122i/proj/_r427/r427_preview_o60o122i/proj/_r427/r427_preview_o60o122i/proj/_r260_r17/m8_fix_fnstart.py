#!/usr/bin/env python3
"""R260 m8（主会话）：修正 m6/m7 的函数起点口径 —— ret 边界给的起点含前导 nop/int3 填充，
真实入口是填充之后的第一条指令。用这一点重跑 initterm 表引用检验。
自测：正控 0x40b5c0 之类真实入口；反控 填充串必须被剥离。"""
import json, struct, re, subprocess, collections, random, pefile

P = "ra2bench/gamemd.exe"; data = open(P, "rb").read()
pe = pefile.PE(P, fast_load=True); base = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b"\0").decode(errors="replace"), base + s.VirtualAddress,
         s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
TEXT = [s for s in secs if s[0] == ".text"][0]
TV, TVSZ = TEXT[1], TEXT[2]

LINE = re.compile(r"^\s*([0-9a-f]{6}):\t((?:[0-9a-f]{2} )+)\s*\t?([a-z0-9.]+)\s*(.*)$")
out = subprocess.run(["i686-w64-mingw32-objdump", "-d", "-M", "intel", P],
                     capture_output=True, text=True, errors="replace").stdout
ins = []
for line in out.splitlines():
    m = LINE.match(line)
    if m:
        ins.append((int(m.group(1), 16), m.group(2).strip(), m.group(3), m.group(4).strip()))
ins.sort()

PAD = {"nop", "int3", "xchg", "lea"}   # lea esi,[esi+0] 也算对齐填充的常见形态，单独判
def is_pad(mn, ops):
    if mn == "nop" or mn == "int3":
        return True
    if mn == "lea" and ops.replace(" ", "") in ("esi,[esi+0x0]", "edi,[edi+0x0]"):
        return True
    if mn == "mov" and ops.replace(" ", "") in ("edi,edi", "esi,esi"):
        return True
    return False

def selftest():
    assert is_pad("nop", "")
    assert is_pad("int3", "")
    assert not is_pad("push", "ebx")
    assert not is_pad("mov", "DWORD PTR ds:0x87f5f0,0x7e17ac")
    return True
assert selftest()

# 函数切分（ret 边界）+ 去填充得真实入口
starts = []
s = 0
for i in range(len(ins)):
    if ins[i][2].startswith("ret") or (i + 1 < len(ins) and ins[i + 1][2].startswith("ret")):
        pass
starts = []
cur = 0
for i, (a, by, mn, ops) in enumerate(ins):
    if mn.startswith("ret"):
        starts.append((cur, i))
        cur = i + 1
if cur < len(ins):
    starts.append((cur, len(ins) - 1))
def entry(s0, e0):
    j = s0
    while j <= e0 and is_pad(ins[j][2], ins[j][3]):
        j += 1
    return ins[j][0] if j <= e0 else None
# 检查 0x40b53a 段去填充后是否为 0x40b540
idx = {a: i for i, (a, _, _, _) in enumerate(ins)}
for si, (s0, e0) in enumerate(starts):
    if ins[s0][0] == 0x40b53a:
        assert entry(s0, e0) == 0x40b540, hex(entry(s0, e0))
        print("[selftest] block 0x40b53a -> entry 0x40b540 ok")
        break
else:
    raise SystemExit("selftest fail: block not found")

# 建 index: 函数体首个 addr -> entry
entry_of = {}
for si, (s0, e0) in enumerate(starts):
    ee = entry(s0, e0)
    for k in range(s0, e0 + 1):
        entry_of[ins[k][0]] = ee
starts_set = set(entry_of.values())
print("[0] functions(with entry):", len(starts_set))

# 指针表扫描
regions = []
for n, v, vs, pr, rs in secs:
    regions.append((n, v, pr, min(rs, len(data) - pr)))
ptr = collections.defaultdict(list)
for n, v, pr, rs in regions:
    for k in range(0, rs - 3, 4):
        w = struct.unpack("<I", data[pr + k:pr + k + 4])[0]
        ptr[w].append(v + k)
def dwat(x):
    for n, v, pr, rs in regions:
        if v <= x < v + rs:
            return struct.unpack("<I", data[pr + (x - v):pr + (x - v) + 4])[0]
    return None
def run(va):
    s = va
    while True:
        w = dwat(s - 4)
        if w is None or w not in starts_set:
            break
        s -= 4
    e = va
    while True:
        w = dwat(e + 4)
        if w is None or w not in starts_set:
            break
        e += 4
    return s, (e - s) // 4 + 1

M = json.load(open("_r260_r17/m6_atexit_chain.json"))
cats = collections.Counter(); det = []
for r in M["rows"]:
    ctor = int(r["sites"][0]["fn"], 16)
    e = entry_of.get(ctor, ctor)
    refs = ptr.get(e, [])
    tabs = []
    for va in refs:
        s, ln = run(va)
        if ln >= 3:
            tabs.append((hex(va), hex(s), ln))
    cats["in_table" if tabs else "not_in_table"] += 1
    det.append(dict(target=r["target"], ctor_raw=hex(ctor), ctor=hex(e), refs=len(refs),
                    ref_vas=[hex(x) for x in refs[:4]], tables=tabs[:3]))
print("[1] ctor referenced by >=3-entry .text-ptr table:", dict(cats), "of", len(det))

rnd = random.Random(20261130)
hit = 0; N = 177
ents = sorted(starts_set)
for _ in range(N):
    e = ents[rnd.randrange(len(ents))]
    if any(run(va)[1] >= 3 for va in ptr.get(e, [])):
        hit += 1
print("[2] neg control random fn entries in >=3-entry tables:", hit, "/", N, "=%.2f%%" % (100.0 * hit / N))
print("[3] in-table slots:")
for d in det:
    if d["tables"]:
        print("   ", d["target"], d["ctor"], "refs", d["refs"], d["tables"])
print("[4] not-in-table samples:")
q = [d for d in det if not d["tables"]]
for d in q[:12]:
    print("   ", d["target"], d["ctor"], "refs", d["refs"], d["ref_vas"])
json.dump(dict(cats=dict(cats), det=det, neg=dict(hit=hit, n=N)), open("_r260_r17/m8_fix_fnstart.json", "w"),
          indent=1, ensure_ascii=False)
