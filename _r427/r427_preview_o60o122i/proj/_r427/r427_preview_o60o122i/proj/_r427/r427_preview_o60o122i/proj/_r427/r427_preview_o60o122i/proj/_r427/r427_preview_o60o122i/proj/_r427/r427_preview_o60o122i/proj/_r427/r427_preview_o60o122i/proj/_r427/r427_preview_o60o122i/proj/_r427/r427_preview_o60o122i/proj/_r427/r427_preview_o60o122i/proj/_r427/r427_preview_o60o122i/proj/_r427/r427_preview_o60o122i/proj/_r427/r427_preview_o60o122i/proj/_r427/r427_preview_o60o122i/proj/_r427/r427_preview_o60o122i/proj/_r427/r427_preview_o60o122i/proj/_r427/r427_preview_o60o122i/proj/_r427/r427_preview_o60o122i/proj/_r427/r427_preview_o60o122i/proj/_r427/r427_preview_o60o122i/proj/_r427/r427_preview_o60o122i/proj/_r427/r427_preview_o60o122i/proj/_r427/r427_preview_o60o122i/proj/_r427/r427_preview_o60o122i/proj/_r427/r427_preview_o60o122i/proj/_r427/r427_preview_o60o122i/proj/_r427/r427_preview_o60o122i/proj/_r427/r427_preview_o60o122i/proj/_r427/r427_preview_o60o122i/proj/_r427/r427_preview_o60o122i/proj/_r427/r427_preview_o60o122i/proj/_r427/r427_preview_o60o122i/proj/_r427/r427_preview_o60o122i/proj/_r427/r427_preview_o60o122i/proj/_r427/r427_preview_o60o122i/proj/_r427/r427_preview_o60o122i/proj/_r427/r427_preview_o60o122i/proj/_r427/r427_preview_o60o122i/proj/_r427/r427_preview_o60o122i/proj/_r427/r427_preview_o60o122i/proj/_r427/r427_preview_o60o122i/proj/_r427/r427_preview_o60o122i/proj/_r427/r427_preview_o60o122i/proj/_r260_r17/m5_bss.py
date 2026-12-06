#!/usr/bin/env python3
"""R260 m5（主会话）：177 槽的磁盘初值口径订正 —— .data 的 SizeOfRawData(0x6c000) 远小于
VirtualSize(0x367be4)，超出部分为 BSS（零填充，磁盘无字节）。必须把「无文件后备」与「磁盘值为 0」分开。
m4 报 disk_other=177 是口径错误：off() 返回 None 被当成非零值。"""
import json, struct, collections, pefile

P = "ra2bench/gamemd.exe"; data = open(P, "rb").read()
pe = pefile.PE(P, fast_load=True); base = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b"\0").decode(errors="replace"), base + s.VirtualAddress,
         s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def raw(va):
    for n, v, vs, pr, rs in secs:
        if v <= va < v + vs:
            d = va - v
            return (n, pr + d) if 0 <= d < rs else (n, None)
    return (None, None)
def dw(va):
    n, o = raw(va)
    if o is None or o + 4 > len(data):
        return ("bss" if n else "unmapped"), 0
    return n, struct.unpack("<I", data[o:o + 4])[0]

# 自测：正控 一个 raw-backed 地址（.text 开头机器码），反控 一个 BSS 地址，反控 unmapped
assert raw(0x401000)[1] is not None
assert raw(0x87f5d8)[1] is None and raw(0x87f5d8)[0] == ".data"
assert raw(0x300000)[0] is None
print("[selftest] ok")

T = {t["V"] for t in json.load(open("_r255_r17/m7.json"))}
S = json.load(open("_r260_r17/m2_abs_sites.json"))
per = collections.defaultdict(list)
for site, tgt, V, nm in S:
    per[tgt].append((site, V))
cats = collections.Counter(); rows = []
for t, lst in sorted(per.items()):
    lst.sort()
    sec, d0 = dw(t)
    backed = raw(t)[1] is not None
    cat = ("raw_vtable" if d0 in T else "raw_nonvtable") if backed else "bss"
    cats[cat] += 1
    rows.append(dict(target=hex(t), sec=sec, backed=backed, disk=d0 if backed else None,
                     disk_in_T=(backed and d0 in T), cat=cat))
print("[1] by class:", dict(cats))
b = [r for r in rows if r["backed"]]
print("[2] raw-backed slots:", len(b))
for r in b[:40]:
    print("   ", r["target"], r["sec"], hex(r["disk"]), "inT" if r["disk_in_T"] else "-")
json.dump(dict(cats=dict(cats), rows=rows), open("_r260_r17/m5_bss.json", "w"), indent=1)
