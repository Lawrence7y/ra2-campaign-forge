#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# R239-E1: standalone static recomputation of MSVC x86 RTTI BCA composition
# and primary-vtable origin.  Depends only on pefile + Python stdlib.
import os, io, struct, hashlib, collections, random

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results.txt")
buf = io.StringIO()
def P(*a):
    s = " ".join(str(x) for x in a)
    print(s); buf.write(s + "\n")

data = open(EXE, "rb").read()
P("sha256", hashlib.sha256(data).hexdigest())
P("bytes", len(data))

import pefile
pe = pefile.PE(data=data, fast_load=True)
pe.parse_data_directories()
IB = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.decode(errors="replace").rstrip("\0"), s.VirtualAddress,
         s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData)
        for s in pe.sections]

def insec(s, v):
    return v is not None and (s[1] + IB) <= v < (s[1] + IB + s[2])
def off2va(o):
    for s in secs:
        if s[3] <= o < s[3] + s[4]:
            return IB + s[1] + o - s[3]
    return None
def va2off(v):
    for s in secs:
        if s[1] + IB <= v < s[1] + IB + s[2]:
            return s[3] + v - (s[1] + IB)
    return None
def u32va(v):
    o = va2off(v)
    return struct.unpack_from("<I", data, o)[0] if o is not None and o + 4 <= len(data) else None
def tdname(v):
    # MSVC x86 TypeDescriptor: vfptr(4), spare(4), inline name bytes at +8
    if not (insec(RD, v) or insec(DA, v)):
        return None
    o = va2off(v)
    if o is None or data[o+8:o+11] != b".?A":
        return None
    e = data.find(b"\0", o + 8, min(o + 8 + 300, len(data)))
    if e < 0:
        return None
    return data[o+8:e].decode("latin1")
def core(nm):
    return nm[4:].rstrip("@") if nm.startswith(".?A") else nm[3:].rstrip("@")

RD = [s for s in secs if s[0] == ".rdata"][0]
DA = [s for s in secs if s[0] == ".data"][0]
TX = [s for s in secs if s[0] == ".text"][0]

# ---------- Type Descriptor scan ----------
TDs = {}
for sn in (".rdata", ".data"):
    s = [x for x in secs if x[0] == sn][0]
    for o in range(s[3], s[3] + s[4] - 16, 4):
        va = off2va(o)
        if u32va(va) != 0x7f9594 or u32va(va + 4) != 0:
            continue
        nm = tdname(va)
        if nm:
            TDs[va] = nm
P("TD_count", len(TDs))

# ---------- PTR map (pointer VA -> list of source VAs in .rdata/.data) ----------
ptrs = collections.defaultdict(list)
for sn in (".rdata", ".data"):
    s = [x for x in secs if x[0] == sn][0]
    for o in range(s[3], s[3] + s[4] - 3, 4):
        ptrs[struct.unpack_from("<I", data, o)[0]].append(off2va(o))

# ---------- COL scan: a pointer to a TD at col+0xc, signature=0, cdOffset=0,
#            pClassDescriptor inside a data section ----------
COLS = {}
for td in TDs:
    for loc in ptrs.get(td, []):
        col = loc - 0xc
        if u32va(col) != 0:
            continue
        ofs = u32va(col + 4); cd = u32va(col + 8); ptd = u32va(col + 0xc); pcd = u32va(col + 0x10)
        if cd != 0 or ptd != td or not (insec(RD, pcd) or insec(DA, pcd)):
            continue
        ofss = ofs if ofs < 0x80000000 else ofs - 0x100000000
        if not (-0x100000 <= ofss <= 0x100000):
            continue
        COLS[col] = (ofss, cd, ptd, pcd)

T1_col = len(COLS)
T1_named = sum(1 for c in COLS.values() if tdname(c[2]) is not None)
P("T1_COL_count", f"{T1_col}")
P("T1_COL_with_.?A_TypeDescriptor", f"{T1_named}/{T1_col}")
anchors = sorted(COLS)
P("T1_COL_anchor_1", hex(anchors[0]), "td", hex(COLS[anchors[0]][2]), tdname(COLS[anchors[0]][2]))
P("T1_COL_anchor_2", hex(anchors[-1]), "td", hex(COLS[anchors[-1]][2]), tdname(COLS[anchors[-1]][2]))

# ---------- Class Hierarchy Descriptor self-consistency ----------
# sig==0, numBaseClasses<=64, pBaseClassArray in .rdata/.data, each BCD in
# section with typeDescriptor pointing to a known TD
chd_ok = 0; chd_fail = collections.Counter(); BCAs = {}
for col, (ofs, cd, ptd, pcd) in COLS.items():
    sig, attr, num, pbca = struct.unpack_from("<IIII", data, va2off(pcd))
    if sig != 0:
        chd_fail["signature!=0"] += 1; continue
    if num > 64:
        chd_fail["numBaseClasses>64"] += 1; continue
    if not (insec(RD, pbca) or insec(DA, pbca)):
        chd_fail["pBaseClassArray_out_of_section"] += 1; continue
    bcds = [u32va(pbca + 4 * i) for i in range(num)]
    if not all(insec(RD, b) or insec(DA, b) for b in bcds):
        chd_fail["BaseClassDescriptor_out_of_section"] += 1; continue
    if not all(u32va(b) in TDs for b in bcds):
        chd_fail["BaseClassDescriptor_typeDescriptor_bad"] += 1; continue
    chd_ok += 1
    BCAs[col] = (pbca, bcds)
P("T1_CHD_self_consistent", f"{chd_ok}/{T1_col}")
P("T1_CHD_fail_reasons", dict(chd_fail))
for col in sorted(BCAs)[:2]:
    pbca, bcds = BCAs[col]
    P("T1_CHD_anchor_CHD", hex(COLS[col][3]), "BCA", hex(pbca), "slots", len(bcds))

# ---------- primary COL + primary vftable ----------
# primary COL = offset==0; vftable = at xref-to-COL + 4, consecutive .text pointers
def arrlen(a, m=512):
    n = 0
    while n < m and insec(TX, u32va(a + 4 * n)):
        n += 1
    return n
primary = {}; vft = {}
for td in TDs:
    cs = [c for c, (ofs, cd, t, p) in COLS.items() if t == td and ofs == 0]
    if len(cs) != 1:
        continue
    locs = ptrs.get(cs[0], [])
    if len(locs) != 1:
        continue
    a = locs[0] + 4
    n = arrlen(a)
    if n:
        primary[td] = cs[0]
        vft[td] = (a, n)
P("primary_COL_with_vftable", f"{len(primary)}/{len(TDs)}")

# ---------- T2 ----------
t2a_yes = t2a_no = t2b = 0
for td, col in primary.items():
    bcds = BCAs.get(col, (None, []))[1]
    btds = [u32va(b) for b in bcds]
    if btds and btds[0] == td:
        t2a_yes += 1
    else:
        t2a_no += 1
    t2b += sum(1 for t in btds[1:] if t == td)
P("T2a_slot0_typeDescriptor_equals_TD", f"{t2a_yes}/{t2a_yes+t2a_no}")
P("T2a_no", f"{t2a_no}/{t2a_yes+t2a_no}")
P("T2b_extra_slots_equal_TD", f"{t2b}/{len(primary)}")
a_td = next(iter(primary))
P("T2_anchor_TD", hex(a_td), TDs[a_td][:60])
P("T2_anchor_BCA_slot0", hex(BCAs[primary[a_td]][1][0]),
  "typeDescriptor", hex(u32va(BCAs[primary[a_td]][1][0])))

# ---------- T3 ----------
pairs = []
for td, col in primary.items():
    bcds = BCAs.get(col, (None, []))[1]
    for b in bcds[1:]:
        bt = u32va(b)
        if bt not in vft:
            continue
        va, na = vft[td]; vb, nb = vft[bt]
        m = min(na, nb)
        eq = sum(1 for k in range(m) if u32va(va + 4*k) == u32va(vb + 4*k))
        pairs.append((td, bt, eq, m, eq / m if m else 0.0))
sum_eq = sum(x[2] for x in pairs); sum_pref = sum(x[3] for x in pairs)
P("T3_total_pairs", len(pairs))
P("T3_equal_slots", f"{sum_eq}/{sum_pref}")
P("T3_equal_slots_fraction", f"{sum_eq}/{sum_pref}")
P("T3_ratio_1.0_pairs", f"{sum(1 for x in pairs if x[4] == 1.0)}/{len(pairs)}")
P("T3_mean_ratio", f"{sum(x[4] for x in pairs)/len(pairs) if pairs else 0.0:.6f}")
for td, bt, eq, m, r in pairs[:3]:
    P("T3_pair_anchor", hex(td), TDs[td][:45], "<-", hex(bt), TDs[bt][:45],
      f"{eq}/{m}", f"ratio={r:.4f}")

# name-derived: base core name is a substring of derived core name
derived = [x for x in pairs
           if len(core(TDs[x[1]])) >= 6
           and core(TDs[x[1]]) in core(TDs[x[0]])
           and core(TDs[x[1]]) != core(TDs[x[0]])]
P("T3_name_derived_pairs", len(derived))
if derived:
    P("T3_name_derived_equal_slots", f"{sum(x[2] for x in derived)}/{sum(x[3] for x in derived)}")
    P("T3_name_derived_mean_ratio", f"{sum(x[4] for x in derived)/len(derived):.6f}")
    P("T3_name_derived_ratio_1.0", f"{sum(1 for x in derived if x[4] == 1.0)}/{len(derived)}")
    for x in sorted(derived, key=lambda y: -y[4])[:10]:
        P("T3_derived_anchor", TDs[x[0]][:55], "<-", TDs[x[1]][:50],
          f"{x[2]}/{x[3]}", f"ratio={x[4]:.4f}")
else:
    for k in ("equal_slots", "mean_ratio", "ratio_1.0"):
        P("T3_name_derived_" + k, "未取得")

# random unrelated pairs, seed 0xC0FFEE
tlist = list(vft)
random.seed(0xC0FFEE)
rs = []
while len(rs) < 2000:
    a, b = random.sample(tlist, 2)
    ca, cb = core(TDs[a]), core(TDs[b])
    if len(ca) >= 6 and (ca in cb or cb in ca) and ca != cb:
        continue
    va, na = vft[a]; vb, nb = vft[b]
    m = min(na, nb)
    eq = sum(1 for k in range(m) if u32va(va + 4*k) == u32va(vb + 4*k))
    rs.append(eq / m if m else 0.0)
P("T3_random_unrelated_pairs", len(rs))
P("T3_random_mean_ratio", f"{sum(rs)/len(rs):.6f}")
P("T3_random_ratio_1.0", f"{sum(1 for r in rs if r == 1.0)}/{len(rs)}")
P("T3_random_max_ratio", f"{max(rs):.6f}")
P("T3_random_gt_0.5", f"{sum(1 for r in rs if r > 0.5)}/{len(rs)}")
P("T3_random_seed", "0xC0FFEE")

open(OUT, "w", encoding="utf-8").write(buf.getvalue())
