#!/usr/bin/env python3
# R260 m29: 严格经槽虚调用站点的 disp 与「槽+disp 是否也是被装表目标 / 该处装的是哪张表」对齐实测
import json, sys, random, struct
import pefile

BASE = "/home/t628/projects/ra2-campaign-forge"
EXE  = BASE + "/ra2bench/gamemd.exe"

def load(p):
    with open(p) as f: return json.load(f)

A = load(BASE + "/_r260_r17/exec/A_absmap.json")
B = load(BASE + "/_r260_r17/exec/B_absread.json")
M7 = load(BASE + "/_r255_r17/m7.json")

pe = pefile.PE(EXE, fast_load=True)
imgbase = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.VirtualAddress + imgbase, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData, s.Name.decode().strip('\x00')) for s in pe.sections]
def rd(va, n):
    for v, vsz, raw, rsz, nm in secs:
        if v <= va < v + max(vsz, rsz):
            off = raw + (va - v)
            data = bytes(pe.__data__[off:off+n])
            if len(data) < n: return None
            return data
    return None
def u32(va):
    d = rd(va, 4)
    return None if d is None else struct.unpack("<I", d)[0]

def selftest():
    ok = []
    # 正控1: .text 段首字节 0x55 (push ebp) at 0x401000
    ok.append(("text first byte == 0x53 (push ebx)", rd(0x401000,1) == b"\x53"))
    # 正控2: 已知写点 0x40b563（A 卡 slot0 首写）应是 c7 05 <imm32>
    b = rd(0x40b563, 6)
    ok.append(("write site 0x40b563 starts c7 05", b[:2] == b"\xc7\x05"))
    tgt = struct.unpack("<I", b[2:6])[0]
    ok.append(("0x40b563 imm32 in slot set", tgt in SET_T))
    # 反控1: 越界 VA 读不到
    ok.append(("OOB read None", rd(0x20000000,4) is None))
    # 反控2: 随机非槽地址不是写目标
    rnd = random.Random(20261130)
    bad = [a for a in (rnd.randrange(0x812000,0xb79be4)//4*4 for _ in range(200)) if a in SET_T]
    ok.append(("random addrs not in slot set (count==0)", len(bad) == 0))
    return ok

slots = A["slots"]
SET_T = {s["target"] for s in slots}
st = selftest()
print("SELFTEST:", st)
if not all(x[1] for x in st):
    print("SELFTEST FAILED"); sys.exit(1)

# 表 -> 记录
T2 = {r["V"]: r for r in M7}

# 每槽：voff==0 的装表（终态 vptr）
slot_final = {}
for s in slots:
    z = [w for w in s["writes"] if T2.get(w["vtable"], {}).get("voff") == 0]
    nz = [w for w in s["writes"] if T2.get(w["vtable"], {}).get("voff") != 0]
    slot_final[hex(s["target"])] = {
        "target": s["target"],
        "n_writes": len(s["writes"]),
        "z_tables": [w["vtable"] for w in z],
        "z_table_last": (z[-1]["vtable"] if z else None),
        "nz_tables": [w["vtable"] for w in nz],
    }

det = B["virtual_via_slot"]["strict_sites_detail"]
print("strict sites:", len(det))
# 一致性：disp 直方图复算
h = {}
for x in det: h[x[2]] = h.get(x[2], 0) + 1
print("disp hist (recomputed):", dict(sorted(h.items(), key=lambda kv: -kv[1])))
print("B reported:", B["virtual_via_slot"]["disp_histogram"])
assert h == B["virtual_via_slot"]["disp_histogram"], "disp histogram mismatch vs card B"
assert len({x[0] for x in det}) == B["virtual_via_slot"]["slots_with_strict_site"]

rows = []
for slot_s, site, disp_s, bassite, fn_start in det:
    S = int(slot_s, 16); D = int(disp_s, 16)
    A2 = S + D
    is_target = A2 in SET_T
    # 该地址若是装表目标，取其 voff==0 终态表与类名
    tb = None; cls = None; voff_a2 = None
    if is_target:
        fi = slot_final[hex(A2)]
        tb = fi["z_table_last"]
        if tb is not None:
            rec = T2[tb]
            voff_a2 = rec["voff"]
            cls = rec["bcdnames"][-1] if rec["bcdnames"] else None
    # 宿主类（本槽终态表的最派生类）
    host_cls = None; host_voff = None
    fi0 = slot_final.get(slot_s, {})
    if fi0.get("z_table_last") is not None:
        rec0 = T2[fi0["z_table_last"]]
        host_cls = rec0["bcdnames"][-1] if rec0["bcdnames"] else None
        host_voff = rec0["voff"]
    rows.append({"slot": slot_s, "slot_voff": host_voff, "host_class": host_cls,
                 "site": site, "disp": disp_s, "addr": hex(A2),
                 "addr_is_target": is_target,
                 "addr_table": hex(tb) if tb else None,
                 "addr_table_voff": voff_a2,
                 "addr_class": cls,
                 "func_start": fn_start})
json.dump(rows, open(BASE + "/_r260_r17/m29_strict_voff.json", "w"), indent=1)

# 汇总
from collections import Counter
c_disp = Counter(r["disp"] for r in rows)
c_hit = Counter((r["disp"], r["addr_is_target"]) for r in rows)
print("\n== disp x (slot+disp 是否为装表目标) ==")
for d in sorted(c_disp, key=lambda x: -c_disp[x]):
    print(f"  disp {d:>5}: total {c_disp[d]:>4}  is_target {c_hit[(d,True)]:>4}  not {c_hit[(d,False)]:>4}")
print("\n== 逐槽表（前 25，按命中数排序） ==")
byslot = {}
for r in rows: byslot.setdefault(r["slot"], []).append(r)
for slot_s, rs in sorted(byslot.items(), key=lambda kv: -len(kv[1]))[:25]:
    r0 = rs[0]
    out = ",".join(f"{r['disp']}{'T' if r['addr_is_target'] else '-'}" for r in rs)
    print(f"  {slot_s}({r0['host_class']},voff={r0['slot_voff']}) n={len(rs)} [{out}]")

# 命中目标的那些：位移 == 目标槽装表 voff？
both = [r for r in rows if r["addr_is_target"]]
print("\n== addr_is_target 明细 ==")
for r in both:
    print(f"  {r['slot']} +{r['disp']} -> {r['addr']} tbl={r['addr_table']} voff={r['addr_table_voff']} cls={r['addr_class']} | site {r['site']} f={r['func_start']}")
print("\ncounts: rows=%d both=%d" % (len(rows), len(both)))
