import json
import struct
from collections import Counter

ROOT = "/home/t628/projects/ra2-campaign-forge"
data = open(ROOT + "/ra2bench/gamemd.exe", "rb").read()
j = json.load(open(ROOT + "/out/reverse/symbols.json"))
SECTIONS = [(".rdata", 0x7E1000, 0x30074, 0x3E1000),
            (".data", 0x812000, 0x367BE4, 0x412000)]

def sec_of(va):
    for n, s, vs, raw in SECTIONS:
        if s <= va < s + vs:
            return n, raw + va - s
    return None, None

def dword(va):
    s, o = sec_of(va)
    if s is None or o < 0 or o + 4 > len(data):
        return None
    return struct.unpack_from("<I", data, o)[0]

def hx(v):
    return "None" if v is None else "0x%x" % v

rows = []
for k, v in j["classes"].items():
    if v.get("vtable_va") and v.get("col_va"):
        rows.append((k, int(v["vtable_va"], 16), int(v["col_va"], 16),
                     int(v["type_descriptor_va"], 16)))
mism = [(k, vt, col, td, dword(vt - 4)) for k, vt, col, td in rows if dword(vt - 4) != col]
norm = [(k, vt, col, td) for k, vt, col, td in rows if dword(vt - 4) == col]

out = []
W = out.append
W("=== pair-byte verification ===")
# 失配项成对检查：col 与 pv 各自的 6 dword、td 匹配、pSelf 回指
stat = Counter()
examples = []
for k, vt, col, td, pv in mism:
    c6 = [dword(col + 4 * i) for i in range(6)]
    p6 = [dword(pv + 4 * i) for i in range(6)]
    stat["col_c0_zero"] += c6[0] == 0
    stat["pv_c0_zero"] += p6[0] == 0
    stat["col_c8_zero"] += c6[2] == 0
    stat["pv_c8_zero"] += p6[2] == 0
    stat["col_c4_zero"] += c6[1] == 0
    stat["pv_c4_nonzero"] += p6[1] not in (0, None)
    stat["col_td_eq"] += c6[3] == td
    stat["pv_td_eq"] += p6[3] == td
    stat["col_p10_eq_vt"] += c6[4] == vt
    stat["pv_p10_eq_pv_minus_10"] += p6[4] == pv - 0x10
    stat["col_c14_zero"] += c6[5] == 0
    stat["pv_c14_zero"] += p6[5] == 0
    stat["pv_minus_8_eq_col"] += dword(pv - 8) == col
    stat["pv_minus_4_eq_col"] += dword(pv - 4) == col
    # 跟踪 [pv-0x10] 处向上回溯链
    chain = []
    p = pv
    for _ in range(5):
        prev = dword(p - 0x10)
        if prev is None:
            break
        pc = dword(p - 8)
        chain.append((hx(p), hx(prev), hx(pc), hx(dword(prev + 0x10))))
        if prev == 0:
            break
        p = prev
    if len(examples) < 6:
        examples.append((k, hx(vt), hx(col), hx(pv), " ".join(hx(x) for x in c6),
                         " ".join(hx(x) for x in p6), chain))
W("stats=" + " ".join("%s:%d" % (a, b) for a, b in sorted(stat.items())))
W("")
W("examples (name vt col pv c6 p6 chain(p,prev,[prev-8],[prev+0x10]))")
for e in examples:
    W(" | ".join(map(str, e[:6])))
    for c in e[6]:
        W("  chain " + " ".join(map(str, c)))

# 正常项里 p10 回指 vt 与 0x14 非零统计
s2 = Counter()
for k, vt, col, td in norm:
    c6 = [dword(col + 4 * i) for i in range(6)]
    s2["c0_zero"] += c6[0] == 0
    s2["c4_zero"] += c6[1] == 0
    s2["c8_zero"] += c6[2] == 0
    s2["td_eq"] += c6[3] == td
    s2["p10_eq_vt"] += c6[4] == vt
    s2["p10_eq_vt_plus_4"] += c6[4] == vt + 4
    s2["p10_eq_vt_minus_4"] += c6[4] == vt - 4
    s2["c14_zero"] += c6[5] == 0
    s2["c14_nonzero"] += c6[5] not in (0, None)
W("")
W("normal stats=" + " ".join("%s:%d" % (a, b) for a, b in sorted(s2.items())))

# 88 个 pv 的 p10 指向的 vt 是否属于 symbols.json 的某个 vt
vt_set = {vt for _, vt, _, _ in rows}
col_set = {col for _, _, col, _ in rows}
s3 = Counter()
pv_targets = []
for k, vt, col, td, pv in mism:
    p10 = dword(pv + 0x10)
    s3["p10_in_vt_set"] += p10 in vt_set
    s3["p10_in_col_set"] += p10 in col_set
    s3["p10_eq_pv_minus_10"] += p10 == pv - 0x10
    pv_targets.append(p10)
W("")
W("pv_p10_target stats=" + " ".join("%s:%d" % (a, b) for a, b in sorted(s3.items())))
W("pv_p10_unique=%d" % len(set(pv_targets)))

# 检查 pv+0x14 与 vt 的关系，以及 pv 与 col 的距离
d = Counter()
for k, vt, col, td, pv in mism:
    d[pv - col] += 1
W("pv_minus_col hist(top 12)=" + " ".join("%d:%d" % (a, b) for a, b in d.most_common(12)))

txt = "\n".join(out) + "\n"
open(ROOT + "/_r275/a_col88_pair.txt", "w").write(txt)
print(txt)
