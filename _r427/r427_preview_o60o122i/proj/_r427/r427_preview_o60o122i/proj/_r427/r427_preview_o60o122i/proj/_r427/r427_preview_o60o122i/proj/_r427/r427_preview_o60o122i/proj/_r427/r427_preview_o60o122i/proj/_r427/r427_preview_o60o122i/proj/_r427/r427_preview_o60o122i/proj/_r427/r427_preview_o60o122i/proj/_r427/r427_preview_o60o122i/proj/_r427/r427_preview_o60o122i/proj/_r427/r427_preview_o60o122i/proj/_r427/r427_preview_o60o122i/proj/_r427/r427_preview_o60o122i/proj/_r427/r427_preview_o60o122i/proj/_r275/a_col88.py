import json
import hashlib
import random
import struct
from collections import Counter

from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = ROOT + "/ra2bench/gamemd.exe"
SYM = ROOT + "/out/reverse/symbols.json"

data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()
j = json.load(open(SYM))

# 从 PE 头实测段表（RVA + ImageBase=0x400000）
pe = struct.unpack_from("<I", data, 0x3C)[0]
nsec = struct.unpack_from("<H", data, pe + 6)[0]
optsz = struct.unpack_from("<H", data, pe + 20)[0]
sec = pe + 24 + optsz
imagebase = struct.unpack_from("<I", data, pe + 24 + 28)[0]
secs = []
for i in range(nsec):
    o = sec + 40 * i
    name = data[o:o + 8].rstrip(b"\0").decode("latin1")
    vs, va, rs, ro = struct.unpack_from("<IIII", data, o + 8)
    secs.append((name, va + imagebase, vs, rs, ro))


def so(va):
    for n, s, z, rs, ro in secs:
        if s <= va < s + max(z, rs):
            return n, ro + va - s
    return None, None


def dw(va):
    _, o = so(va)
    if o is None or o < 0 or o + 4 > len(data):
        return None
    return struct.unpack_from("<I", data, o)[0]


def hx(v):
    return "None" if v is None else "0x%x" % v


def six(va):
    return [dw(va + 4 * i) for i in range(6)]


rows = []
for k, v in j["classes"].items():
    if v.get("vtable_va") and v.get("col_va"):
        rows.append({
            "key": k, "name": v.get("name", k),
            "vt": int(v["vtable_va"], 16),
            "col": int(v["col_va"], 16),
            "td": int(v["type_descriptor_va"], 16),
            "bases": v.get("bases", []),
            "vfuncs": v.get("vfuncs", []),
        })
rows.sort(key=lambda r: r["vt"])
assert len(rows) == 954

for r in rows:
    r["pv"] = dw(r["vt"] - 4)
    r["pm8"] = dw(r["vt"] - 8)
    r["cs"] = six(r["col"])
    r["ps"] = six(r["pv"]) if r["pv"] is not None else None

mismatch = [r for r in rows if r["pv"] != r["col"]]
normal = [r for r in rows if r["pv"] == r["col"]]
assert len(normal) == 866 and len(mismatch) == 88

# 实测 COL 布局自洽判据
def col_stats(items, field):
    c = Counter()
    for r in items:
        f = r[field]
        if f is None or any(x is None for x in f):
            continue
        c["sig0"] += f[0] == 0
        c["offset_c"] += f[1] == 0xC
        c["cd0"] += f[2] == 0
        c["td_eq"] += f[3] == r["td"]
        c["classdesc_in_rdata"] += so(f[4])[0] == ".rdata"
        c["self_eq_base_plus_10"] += f[5] == (r["pv"] if field == "ps" else r["col"]) + 0x10
        c["self_zero"] += f[5] == 0
    return c

cs_norm = col_stats(normal, "cs")
cs_m_col = col_stats(mismatch, "cs")
cs_m_pv = col_stats(mismatch, "ps")

# 随机正控
rng = random.Random(27588)
ctrl = rng.sample(normal, 88)
cs_ctrl = col_stats(ctrl, "cs")

# 交集
col_set = {r["col"] for r in rows}
pv_set = {r["pv"] for r in mismatch if r["pv"] is not None}
inter = col_set & pv_set
inter_pairs = []
for r in mismatch:
    if r["pv"] in inter:
        targets = [q for q in rows if q["col"] == r["pv"]]
        inter_pairs.append((r, targets))

# 样例数字：88 项的 col6 与 pv6 是否逐 dword 相同
same6 = Counter()
for r in mismatch:
    for i in range(6):
        same6[i] += r["cs"][i] == r["ps"][i]

# td 一致（pv 与 col 指向的结构是否同一 CLSID）
td_same = sum(1 for r in mismatch if r["cs"][3] == r["ps"][3] == r["td"])

# [vt-8] 含义统计
m8 = Counter()
for r in mismatch:
    m8["pm8_eq_td"] += r["pm8"] == r["td"]
    m8["pm8_in_text"] += so(r["pm8"])[0] == ".text"
    m8["pm8_in_rdata"] += so(r["pm8"])[0] == ".rdata"
    m8["pm8_value_0x410230"] += r["pm8"] == 0x410230

# 间距直方图
gaps = [mismatch[i + 1]["vt"] - mismatch[i]["vt"] for i in range(len(mismatch) - 1)]
hist = Counter(gaps)

# 短窗反汇编（流式）
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
dis = []
for r in mismatch[:6]:
    _, o = so(r["vt"] - 0x10)
    if o is None:
        continue
    for ins in md.disasm(data[o:o + 0x40], r["vt"] - 0x10):
        if ins.address <= r["vt"] + 0x20:
            dis.append((r["name"], hx(ins.address), ins.mnemonic, ins.op_str))

# vfunc 校验（前提复算）
bad = 0
for r in rows:
    if any(dw(r["vt"] + 4 * i) != int(s, 16) for i, s in enumerate(r["vfuncs"])):
        bad += 1

out = []
W = out.append
W("=== R275-A 最终一次取证 ===")
W("exe=%s size=%d sha256=%s" % (EXE, len(data), sha))
W("sym=%s sha256=%s" % (SYM, hashlib.sha256(open(SYM, "rb").read()).hexdigest()))
W("imagebase=0x%x nsec=%d" % (imagebase, nsec))
for n, s, z, rs, ro in secs:
    W("SECT %s va=0x%x vsize=0x%x raw=0x%x rawsize=0x%x" % (n, s, z, ro, rs))
W("classes=%d with_vt_col=%d unique_col=%d unique_vt=%d" % (
    len(j["classes"]), len(rows), len(col_set), len({r["vt"] for r in rows})))
W("vfunc_mismatch=%d normal=%d mismatch=%d" % (bad, len(normal), len(mismatch)))
W("")
W("--- S1 mismatch rows 88 ---")
W("name | vt | col | [vt-4] | [vt-8] | [vt] | [vt+4] | td")
for r in mismatch:
    W("%s | %s | %s | %s | %s | %s | %s | %s" % (
        r["name"], hx(r["vt"]), hx(r["col"]), hx(r["pv"]), hx(r["pm8"]),
        hx(dw(r["vt"])), hx(dw(r["vt"] + 4)), hx(r["td"])))
W("")
W("--- S2 intersection ---")
W("pv_set=%d col_set=%d intersection=%d" % (len(pv_set), len(col_set), len(inter)))
for r, targets in inter_pairs:
    W("PAIR %s vt=%s col=%s pv=%s -> %s" % (
        r["name"], hx(r["vt"]), hx(r["col"]), hx(r["pv"]),
        ";".join("%s vt=%s col=%s" % (q["name"], hx(q["vt"]), hx(q["col"])) for q in targets)))
W("")
W("--- S3 COL layout (base = col_va; pSelf = base+0x10) ---")
W("normal866: " + " ".join("%s:%d" % x for x in sorted(cs_norm.items())))
W("mismatch88_col: " + " ".join("%s:%d" % x for x in sorted(cs_m_col.items())))
W("mismatch88_pv: " + " ".join("%s:%d" % x for x in sorted(cs_m_pv.items())))
W("random88_normal: " + " ".join("%s:%d" % x for x in sorted(cs_ctrl.items())))
W("col6_equals_pv6_by_dword0..5: " + " ".join("%d:%d" % x for x in sorted(same6.items())))
W("col_and_pv_td_equal_class_td=%d/88" % td_same)
W("")
W("--- S4 [vt-8] stats ---")
W(" ".join("%s:%d" % x for x in sorted(m8.items())))
W("")
W("--- S5 gap histogram ---")
W("gaps=%d min=%d max=%d distinct=%d" % (len(gaps), min(gaps), max(gaps), len(hist)))
for g, n in sorted(hist.items()):
    W("gap=%d count=%d" % (g, n))
W("")
W("--- S6 disasm first 6 ---")
for k, a, m, o in dis:
    W("%s %s %s %s" % (k, a, m, o))
W("")
W("--- S7 sample full six dwords ---")
for r in mismatch[:5]:
    W("%s vt=%s col=%s pv=%s col6=%s pv6=%s" % (
        r["name"], hx(r["vt"]), hx(r["col"]), hx(r["pv"]),
        " ".join(hx(x) for x in r["cs"]), " ".join(hx(x) for x in r["ps"])))

txt = "\n".join(out) + "\n"
open(ROOT + "/_r275/a_col88_out.txt", "w").write(txt)
print(txt)
