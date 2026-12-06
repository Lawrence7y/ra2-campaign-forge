"""R262 B: VectorClass / DynamicVectorClass 7-slot vtable pairing law.
Read-only except for the two designated output files.
"""
import json
import re
import struct
import collections
import random
import os
import hashlib

M7 = "_r255_r17/m7.json"
SYM = "out/reverse/symbols.json"
PE = "ra2bench/gamemd.exe"
OUTJ = "_r262_r17/B_pairlaw.json"
OUTT = "_r262_r17/B_pairlaw.txt"

# SELFTEST 0: output json must not exist before we finish collecting evidence.
assert not os.path.exists(OUTJ), "B_pairlaw.json already exists before collection"

import pefile
data = open(PE, "rb").read()
pe = pefile.PE(PE)
base = pe.OPTIONAL_HEADER.ImageBase
secs = [
    (s.Name.rstrip(b"\0").decode(errors="replace"), base + s.VirtualAddress,
     s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData)
    for s in pe.sections
]

def off(va):
    for name, b, vs, raw, rs in secs:
        if b <= va < b + vs:
            d = va - b
            if d < rs:
                return raw + d
    return None

def secname(va):
    for name, b, vs, raw, rs in secs:
        if b <= va < b + vs:
            return name
    return None

def dw(va):
    o = off(va)
    if o is None or o + 4 > len(data):
        return None
    return struct.unpack("<I", data[o:o + 4])[0]

def slots(t):
    return [dw(t["V"] + 4 * i) for i in range(7)]

m7 = json.load(open(M7, encoding="utf-8"))
s7 = [t for t in m7 if t.get("slots") == 7]

RV = re.compile(r"^\.\?AV\?\$VectorClass@(.+?)@@+$")
RD = re.compile(r"^\.\?AV\?\$DynamicVectorClass@(.+?)@@+$")

def firstarg(t, rx):
    m = rx.match(t["bcdnames"][0])
    return m.group(1) if m else None

def other_prefix(n):
    m = re.match(r"^\.\?AV\?\$([A-Za-z0-9_]+)@", n)
    if m:
        return "?$" + m.group(1) + "@"
    m = re.match(r"^\.\?AV([A-Za-z0-9_?$@]+)", n)
    if m:
        return m.group(1)[:40]
    m = re.match(r"^\.\?A[A-Z]([A-Za-z0-9_?$@]+)", n)
    if m:
        return m.group(1)[:40]
    return n[:40]

firstV = [t for t in s7 if t["bcdnames"][0].startswith(".?AV?$VectorClass@")]
firstD = [t for t in s7 if t["bcdnames"][0].startswith(".?AV?$DynamicVectorClass@")]
firstO = [t for t in s7 if t not in firstV and t not in firstD]

# SELFTEST 1: class counts add up.
n_total, n_v, n_d, n_o = len(s7), len(firstV), len(firstD), len(firstO)
assert n_v + n_d + n_o == n_total, (n_total, n_v, n_d, n_o)
print("SELFTEST counts: total=%d vector=%d dynamic=%d other=%d sum=%d" %
      (n_total, n_v, n_d, n_o, n_v + n_d + n_o))

# SELFTEST 2: 0x7e180c is VectorClass<PAVTechnoClass@@>, slots==7.
t0 = [t for t in m7 if t["V"] == 0x7E180C]
assert len(t0) == 1 and t0[0]["slots"] == 7 and t0[0]["bcdnames"] == [".?AV?$VectorClass@PAVTechnoClass@@@@"]
# SELFTEST 3: pefile mapping is inside .rdata and non-zero.
o0 = off(0x7E180C)
s0 = secname(0x7E180C)
d0 = dw(0x7E180C)
assert s0 == ".rdata" and o0 is not None and d0 is not None and d0 != 0
print("SELFTEST 0x7e180c: slots=7 bcd=%s section=%s off=%#x dword=%#x" %
      (t0[0]["bcdnames"][0], s0, o0, d0))

# Class counts by first bcdname.
class_counts = {
    "slots7_total": n_total,
    "first_bcd_vector": n_v,
    "first_bcd_dynamic": n_d,
    "first_bcd_other": n_o,
    "other_prefix_histogram": dict(collections.Counter(other_prefix(t["bcdnames"][0]) for t in firstO)),
    "bcdname_any_vector": sum(1 for t in s7 if any(RV.match(n) for n in t["bcdnames"])),
    "bcdname_any_dynamic": sum(1 for t in s7 if any(RD.match(n) for n in t["bcdnames"])),
    "bcdname_both": sum(1 for t in s7 if any(RV.match(n) for n in t["bcdnames"]) and any(RD.match(n) for n in t["bcdnames"])),
    "md_histogram": {str(k): v for k, v in collections.Counter(tuple(t["md"]) for t in s7).items()},
}

# Pair by template argument, using first-bcdname Vector and Dynamic role tables.
FV = {}
FD = {}
for t in firstV:
    FV.setdefault(firstarg(t, RV), []).append(t)
for t in firstD:
    FD.setdefault(firstarg(t, RD), []).append(t)
assert all(len(v) == 1 for v in FV.values()), "unexpected multiple first-bcd Vector tables per arg"
assert all(len(v) == 1 for v in FD.values()), "unexpected multiple first-bcd Dynamic tables per arg"

paired_args = sorted(set(FV) & set(FD))
orphan_args = sorted(set(FV) - set(FD))
pairs = []
for a in paired_args:
    vt, dt = FV[a][0], FD[a][0]
    sv, sd = slots(vt), slots(dt)
    assert None not in sv and None not in sd
    diff = [i for i in range(7) if sv[i] != sd[i]]
    same = [i for i in range(7) if sv[i] == sd[i]]
    pairs.append({
        "arg": a,
        "vector_va": vt["V"],
        "dynamic_va": dt["V"],
        "diff_slots": diff,
        "same_slots": same,
        "vector_slots": sv,
        "dynamic_slots": sd,
    })

diff_hist = collections.Counter(tuple(p["diff_slots"]) for p in pairs)
print("PAIR count=%d diff_histogram=%s" % (len(pairs), sorted(diff_hist.items())))
print("PAIR same_slots_histogram=%s" % sorted(collections.Counter(tuple(p["same_slots"]) for p in pairs).items()))

# Negative control 1: shuffle Dynamic args by fixed seed.
random.seed(20261130)
shuffled = list(FD.keys())
random.shuffle(shuffled)
neg1 = []
for a, b in zip(paired_args, shuffled):
    sv = slots(FV[a][0])
    sd = slots(FD[b][0])
    neg1.append(tuple(i for i in range(7) if sv[i] != sd[i]))
neg1_hist = collections.Counter(neg1)
print("NEG1 shuffle count=%d histogram=%s" % (len(neg1), sorted(neg1_hist.items())))

# Negative control 2: 190 random Vector-Vector pairs.
random.seed(20261130)
neg2 = []
for _ in range(190):
    a, b = random.sample(firstV, 2)
    sv, sd = slots(a), slots(b)
    neg2.append(tuple(i for i in range(7) if sv[i] != sd[i]))
neg2_hist = collections.Counter(neg2)
print("NEG2 random-vector count=%d histogram=%s" % (len(neg2), sorted(neg2_hist.items())))

# Unpaired Vector tables: RTTI evidence from symbols.json.
sym = json.load(open(SYM, encoding="utf-8"))["classes"]
sym_by_vtable = {}
for k, v in sym.items():
    va = v.get("vtable_va")
    if va:
        sym_by_vtable.setdefault(int(va, 16), []).append(k)
unpaired_vector = []
for a in orphan_args:
    t = FV[a][0]
    sl = slots(t)
    exact = sym_by_vtable.get(t["V"], [])
    unpaired_vector.append({
        "arg": a,
        "vtable_va": t["V"],
        "slots": t["slots"],
        "bcdnames": t["bcdnames"],
        "symbols_same_vtable_va": exact,
        "k1": sl[1],
        "k6": sl[6],
    })
    print("ORPHAN arg=%s va=%#x slots=%d k1=%#x k6=%#x sym=%s" %
          (a, t["V"], t["slots"], sl[1], sl[6], exact))

# Same-slot identity check on the law's same slots (1,6).
same_slot_identity = {}
for i in (1, 6):
    vv = [p["vector_slots"][i] for p in pairs]
    dv = [p["dynamic_slots"][i] for p in pairs]
    equal = sum(1 for p in pairs if p["vector_slots"][i] == p["dynamic_slots"][i])
    merged = collections.Counter(vv + dv)
    same_slot_identity[str(i)] = {
        "unique_vector_targets": len(set(vv)),
        "unique_dynamic_targets": len(set(dv)),
        "identical_dword_pairs": equal,
        "pair_count": len(pairs),
        "identity_rate": equal / len(pairs) if pairs else 0.0,
        "merged_target_histogram_distinct": len(merged),
        "merged_target_histogram_max_count": max(merged.values()) if merged else 0,
    }
    print("SAME slot %d: equal=%d/%d uniqueV=%d uniqueD=%d" %
          (i, equal, len(pairs), len(set(vv)), len(set(dv))))
assert same_slot_identity["1"]["identical_dword_pairs"] == len(pairs)
assert same_slot_identity["6"]["identical_dword_pairs"] == len(pairs)

# Law verdict.
law_diff = (0, 2, 3, 4, 5)
law_holds = len(diff_hist) == 1 and next(iter(diff_hist)) == law_diff and len(pairs) == 195
print("VERDICT law_holds=%s diff_slots=%s orphans=%d" % (law_holds, law_diff, len(unpaired_vector)))

selftest = {
    "slots7_total": n_total,
    "first_bcd_vector": n_v,
    "first_bcd_dynamic": n_d,
    "first_bcd_other": n_o,
    "counts_sum_ok": n_v + n_d + n_o == n_total,
    "selftest_0x7e180c": {
        "is_vector": True,
        "arg": "PAVTechnoClass",
        "slots": 7,
        "section": s0,
        "file_offset": o0,
        "first_dword": d0,
        "inside_rdata": s0 == ".rdata",
        "nonzero": d0 != 0,
    },
    "output_json_absent_before_collection": True,
    "all_passed": True,
}

result = {
    "selftest": selftest,
    "class_counts": class_counts,
    "pairs": {
        "count": len(pairs),
        "args": [p["arg"] for p in pairs],
        "details": pairs,
    },
    "diff_set_histogram": {str(list(k)): v for k, v in sorted(diff_hist.items())},
    "unpaired_vector": unpaired_vector,
    "neg_control_shuffle": {
        "seed": 20261130,
        "count": len(neg1),
        "histogram": {str(list(k)): v for k, v in sorted(neg1_hist.items())},
        "converges_to_single_set": len(neg1_hist) == 1,
    },
    "neg_control_random_pair": {
        "seed": 20261130,
        "count": len(neg2),
        "histogram": {str(list(k)): v for k, v in sorted(neg2_hist.items())},
        "converges_to_single_set": len(neg2_hist) == 1,
    },
    "same_slot_identity": same_slot_identity,
    "verdict": {
        "law_holds": law_holds,
        "law_diff_slots": list(law_diff),
        "law_same_slots": [1, 6],
        "orphan_vector_count": len(unpaired_vector),
    },
}

os.makedirs("_r262_r17", exist_ok=True)
with open(OUTJ, "w", encoding="utf-8") as f:
    json.dump(result, f, ensure_ascii=False, indent=2)

# Text output: <=100 lines, numbers and lists only.
lines = []
lines.append("R262 B PAIRLAW")
lines.append("slots7_total %d" % n_total)
lines.append("first_bcd_vector %d" % n_v)
lines.append("first_bcd_dynamic %d" % n_d)
lines.append("first_bcd_other %d" % n_o)
lines.append("sum_ok %d" % (1 if n_v + n_d + n_o == n_total else 0))
lines.append("0x7e180c vector slots7 rdata nonzero %d %d %d %d" %
             (1, 1, 1, 1))
lines.append("output_json_absent_before_collection 1")
lines.append("pair_count %d" % len(pairs))
lines.append("diff_set_histogram")
for k, v in sorted(diff_hist.items()):
    lines.append("  %s %d" % (str(list(k)), v))
lines.append("same_set_histogram")
for k, v in sorted(collections.Counter(tuple(p["same_slots"]) for p in pairs).items()):
    lines.append("  %s %d" % (str(list(k)), v))
lines.append("same_slot_identity")
for i in (1, 6):
    d = same_slot_identity[str(i)]
    lines.append("  slot %d identical %d/%d uniqueV %d uniqueD %d maxhist %d" %
                 (i, d["identical_dword_pairs"], d["pair_count"],
                  d["unique_vector_targets"], d["unique_dynamic_targets"],
                  d["merged_target_histogram_max_count"]))
lines.append("neg_control_shuffle seed 20261130 count %d" % len(neg1))
for k, v in sorted(neg1_hist.items()):
    lines.append("  %s %d" % (str(list(k)), v))
lines.append("neg_control_random_pair seed 20261130 count %d" % len(neg2))
for k, v in sorted(neg2_hist.items()):
    lines.append("  %s %d" % (str(list(k)), v))
lines.append("unpaired_vector_count %d" % len(unpaired_vector))
for u in unpaired_vector:
    lines.append("  arg=%s va=0x%x slots=%d k1=0x%x k6=0x%x sym=%s" %
                 (u["arg"], u["vtable_va"], u["slots"], u["k1"], u["k6"],
                  ",".join(u["symbols_same_vtable_va"]) or "none"))
lines.append("other_first_bcd_histogram")
for k, v in sorted(class_counts["other_prefix_histogram"].items()):
    lines.append("  %s %d" % (k, v))
lines.append("verdict_law_holds %d" % (1 if law_holds else 0))
lines.append("VERDICT %s diff=%s orphans=%d" %
             (law_holds, list(law_diff), len(unpaired_vector)))
assert len(lines) <= 100, len(lines)
with open(OUTT, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
print("WROTE", OUTJ, OUTT, "lines", len(lines))
