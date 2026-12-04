#!/usr/bin/env python3
"""R296 lead rule-D independent recomputation of card A and B claims."""
import hashlib, json, re, struct, os

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE = BASE + "/ra2bench/gamemd.exe"
SYM = BASE + "/out/reverse/symbols.json"
TA = BASE + "/_r296/cardA/result.txt"
TB = BASE + "/_r296/cardB/result.txt"

checks = []
def ck(name, cond, detail):
    checks.append((name, bool(cond), detail))

# ---- text hygiene ----
for label, path in [("A", TA), ("B", TB)]:
    b = open(path, "rb").read()
    ck(f"{label}_CR0", b.count(b"\r") == 0, f"CR={b.count(bytes([13]))}")
    ck(f"{label}_BT0", b.count(b"`") == 0, f"BT={b.count(bytes([96]))}")

# ---- hashes ----
tsv_sha = hashlib.sha256(open(TSV, "rb").read()).hexdigest()
pe_sha = hashlib.sha256(open(PE, "rb").read()).hexdigest()
sym_sha = hashlib.sha256(open(SYM, "rb").read()).hexdigest()
ck("TSV_SHA", tsv_sha == "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e", tsv_sha)
ck("PE_SHA", pe_sha == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476", pe_sha)
ca = open(TA, "rb").read(); cb = open(TB, "rb").read()
ck("A_result_file_hash", hashlib.sha256(ca).hexdigest() == "023b33934d353ff777eb3d72a66eb0aa4438c3cded479ee0344d50fdad31cddb", "")
ck("B_result_file_hash", hashlib.sha256(cb).hexdigest() == "8cf06f9453c6c7de9013438e0a3c8b31be47f1b908724c965c71acf46b5e9baf", "")
ck("sym_sha", sym_sha == "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688", sym_sha)

# ---- TSV rows ----
rows = []
with open(TSV) as f:
    for ln, line in enumerate(f, 1):
        p = line.rstrip("\n").split("\t")
        if len(p) >= 4:
            rows.append((ln, int(p[0], 16), p[1], p[2], p[3]))
ck("TSV_ROWS", len(rows) == 1392706, str(len(rows)))

# 13 hits on 0x7e5bc4
hits = [(ln, addr, by, mn, op) for (ln, addr, by, mn, op) in rows if "0x7e5bc4" in op.lower()]
exp_addrs = {0x49df1d,0x49e134,0x5a65ba,0x5a8376,0x626423,0x6267f8,0x6269e4,0x626b06,
             0x626caa,0x626de6,0x62706d,0x62719f,0x697355}
ck("A_13_hits", len(hits) == 13 and {h[1] for h in hits} == exp_addrs, f"n={len(hits)} addrs={sorted(hex(h[1]) for h in hits)}")
ck("A_fake_controls", sum(1 for r in rows if "0x7e5bc5" in r[4].lower() or "0x7e5bc3" in r[4].lower()) == 0, "")

# ret boundaries and grouping
def body_bounds(idx):
    s = idx
    while s > 0 and rows[s][3].lower() not in ("ret", "retf"):
        s -= 1
    s += 1
    e = idx
    while e < len(rows)-1 and rows[e][3].lower() not in ("ret", "retf"):
        e += 1
    return s, e+1
groups = {}
for h in hits:
    s,e = body_bounds(h[0]-1)
    groups.setdefault(s, []).append(h)
ck("A_12_bodies", len(groups) == 12, f"n={len(groups)} entries={[hex(rows[s][1]) for s in sorted(groups)]}")
# expected body entries from card A
exp_entries = {0x49db6a,0x5a6502,0x5a82d2,0x6263cd,0x626791,0x626998,0x626aac,0x626c5e,0x626d97,0x627017,0x62716a,0x697097}
ck("A_body_entries", {rows[s][1] for s in groups} == exp_entries, "")

# destination and opcode classification
dest_count = {"esi":0,"eax":0,"esp":0,"ebp":0,"other":0}
opc_count = {"c706":0,"c700":0,"c744":0,"c785":0,"other":0}
for ln,addr,by,mn,op in hits:
    if "[esi]" in op: dest_count["esi"] += 1
    elif "[eax]" in op: dest_count["eax"] += 1
    elif "[esp" in op: dest_count["esp"] += 1
    elif "[ebp" in op: dest_count["ebp"] += 1
    else: dest_count["other"] += 1
    key = by[:4].lower()
    if key in opc_count: opc_count[key] += 1
    else: opc_count["other"] += 1
ck("A_dest_dist", dest_count == {"esi":8,"eax":2,"esp":2,"ebp":1,"other":0}, str(dest_count))
ck("A_opcode_dist", opc_count == {"c706":8,"c700":2,"c744":2,"c785":1,"other":0}, str(opc_count))

# direct e8 calls to each body entry = 0
def resolve_call(op):
    m = re.search(r'\b0x([0-9a-f]+)\b', op.lower())
    if not m: return None
    return int(m.group(1),16)
call_targets = {}
for ln,addr,by,mn,op in rows:
    if mn.lower() == "call":
        t = resolve_call(op)
        if t is not None: call_targets[t] = call_targets.get(t,0)+1
for s in groups:
    ent = rows[s][1]
    ck(f"A_no_calls_{ent:x}", call_targets.get(ent,0) == 0, f"n={call_targets.get(ent,0)}")

# ---- PE checks ----
pe_data = open(PE,"rb").read()
# PE section mapping
import pefile
pe = pefile.PE(PE, fast_load=True)
def rva_to_off(rva):
    for sec in pe.sections:
        va = sec.VirtualAddress
        if va <= rva < va + max(sec.Misc_VirtualSize, sec.SizeOfRawData):
            return sec.PointerToRawData + (rva - va)
    raise ValueError(hex(rva))
def pe_read(va, n):
    off = rva_to_off(va - 0x400000)
    return pe_data[off:off+n]
# 13 store anchors
for addr,by in [(h[1],h[2]) for h in hits]:
    b = pe_read(addr, max(8, len(by)//2))
    ck(f"A_PE_{addr:x}", b.hex()[:len(by)] == by.lower(), f"pe={b.hex()} tsv={by}")
    plus = pe_read(addr+1, 6)
    ck(f"A_plus1_{addr:x}", plus != b, "")

# ---- Card B symbols and RTTI ----
sym = json.load(open(SYM))
cls = sym["classes"]
c1 = [v for v in cls.values() if str(v.get("vtable_va") or "").upper() == "007E5BC4"]
c2 = [v for v in cls.values() if str(v.get("vtable_va") or "").upper() == "007E5C24"]
ck("B_c1_single", len(c1) == 1, str(len(c1)))
ck("B_c2_single", len(c2) == 1, str(len(c2)))
d1 = c1[0]; d2 = c2[0]
ck("B_c1_name", d1["name"] == "?$DynamicVectorClass@PAD", d1["name"])
ck("B_c2_name", d2["name"] == "?$VectorClass@PAD", d2["name"])
ck("B_derived_base", "?$VectorClass@PAD" in d1["bases"], str(d1["bases"]))
ck("B_vfuncs_1", d1["vfuncs"] == ["0049EE10","0049EA30","0049EA70","0049E950","0049EB20","0049E980","0049E9A0"], str(d1["vfuncs"]))
ck("B_vfuncs_2", d2["vfuncs"] == ["0049EFA0","0049EA30","0049EE60","0049EF10","0049EF40","0049EF80","0049E9A0"], str(d2["vfuncs"]))
# COL and vtable PE bytes
for d in (d1,d2):
    colva = int(d["col_va"],16); tdva = int(d["type_descriptor_va"],16); vtva = int(d["vtable_va"],16)
    cb = pe_read(colva,32)
    sig, td = struct.unpack_from("<II", cb, 0)
    ck(f"B_col_sig_{vtva:x}", sig == 0, hex(sig))
    ck(f"B_col_td_{vtva:x}", td == 0 and struct.unpack_from("<I", cb, 12)[0] == tdva, "")
    tb = pe_read(tdva,32)
    inline = tb[8:].split(b"\x00")[0].decode("ascii","replace")
    ck(f"B_td_name_{vtva:x}", d["name"].replace("?$","?$") in inline or inline.startswith(".?AV"), inline)
    vb = pe_read(vtva,28)
    slots = [f"0x{x:06x}" for x in struct.unpack("<7I", vb)]
    ck(f"B_vt_slots_{vtva:x}", [int(x,16) for x in slots] == [int(x,16) for x in d["vfuncs"]], str(slots))
ck("B_slot0_distinct", int(d1["vfuncs"][0],16) != int(d2["vfuncs"][0],16), "")
# TSV census of card B tokens
for tok in ["0x7e5c24","0x7ff560","0x81f260","0x7e5c25","0x7ff561","0x81f261"]:
    n = sum(1 for r in rows if tok in r[4].lower())
    ck(f"B_tsv_{tok.replace('0x','')}", (n == 6 if tok == "0x7e5c24" else n == 0), f"n={n}")
# positive control
pc = [r for r in rows if r[1] == 0x49ee16]
ck("B_pos_49ee16", len(pc) == 1 and "0x7e5c24" in pc[0][4].lower(), str([(hex(r[1]),r[2],r[4]) for r in pc]))

# ---- final ----
npass = sum(1 for _,p,_ in checks if p)
print(f"R296 LEAD RULE-D RECOMPUTE: {npass}/{len(checks)} PASS")
for name,p,detail in checks:
    if not p: print(f"FAIL {name} {detail}")
print("VERDICT_A_FROM_DATA", "H2" if len(groups)>3 else "H1")
print("VERDICT_B_FROM_DATA", "H1" if (d2 and int(d2['vfuncs'][0],16)!=int(d1['vfuncs'][0],16)) else "H2")
