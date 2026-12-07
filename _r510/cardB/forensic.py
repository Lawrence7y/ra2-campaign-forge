#!/usr/bin/env python3
# S510-R510-B static forensic: one script, one run, all evidence.
# No backticks in this file or any emitted artifact.
import os, sys, json, hashlib, struct, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_OP_IMM

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r510/cardB")
os.makedirs(OUT, exist_ok=True)

TARGETS = {
    "f_69e580": 0x69E580, "f_69e740": 0x69E740, "f_69e7e0": 0x69E7E0,
    "f_69e861": 0x69E861, "f_69e8d0": 0x69E8D0, "f_69e900": 0x69E900,
    "g_b077b4": 0xB077B4, "g_b077b8": 0xB077B8, "g_b077bc": 0xB077BC,
}
GLOBALS = [0xB077B4, 0xB077B8, 0xB077BC]
CALLSITES = [0x69E7A0, 0x69E7E0, 0x69E861, 0x69E8D0, 0x69E900]
DEADBEEF = 0xDEADBEEF

data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(EXE, fast_load=True)
IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase
segs = []
for s in pe.sections:
    nm = s.Name.rstrip(b"\0").decode("latin1", "replace")
    segs.append({"name": nm, "va": IMAGE_BASE + s.VirtualAddress,
                 "vsz": s.Misc_VirtualSize, "raw": s.SizeOfRawData,
                 "foff": s.PointerToRawData, "chars": hex(s.Characteristics)})

def off_of(va, size=1):
    for s in pe.sections:
        base = IMAGE_BASE + s.VirtualAddress
        if base <= va and va + size <= base + s.SizeOfRawData:
            return s.PointerToRawData + (va - base), s.Name.rstrip(b"\0").decode("latin1", "replace"), True
        if base <= va < base + s.Misc_VirtualSize:
            return None, s.Name.rstrip(b"\0").decode("latin1", "replace"), False
    return None, None, False

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
lite = Cs(CS_ARCH_X86, CS_MODE_32)
lite.detail = False

def insn_dict(ins):
    ops = []
    for o in ins.operands:
        d = {"type": o.type}
        if o.type == X86_OP_REG:
            d["reg"] = ins.reg_name(o.reg)
        elif o.type == X86_OP_IMM:
            d["imm"] = hex(o.imm & 0xffffffff)
        elif o.type == X86_OP_MEM:
            m = o.mem
            d["mem"] = {"base": ins.reg_name(m.base) if m.base else None,
                        "index": ins.reg_name(m.index) if m.index else None,
                        "scale": m.scale, "disp": hex(m.disp & 0xffffffff)}
            d["seg"] = ins.reg_name(m.segment) if m.segment else None
        ops.append(d)
    return {"addr": hex(ins.address), "bytes": ins.bytes.hex(),
            "mnem": ins.mnemonic, "op_str": ins.op_str, "ops": ops}

def linear_from(start, max_ins=260, stop_ret=True):
    out = []
    for ins in md.disasm(data[off_of(start)[0]:], start) if off_of(start)[2] else []:
        out.append(ins)
        if len(out) >= max_ins:
            break
        if stop_ret and (ins.mnemonic == "ret" or ins.mnemonic.startswith("retf")):
            break
    return out

# ---- anchor byte verification (positive + shifted + deadbeef negative controls)
anchors = {}
for name, va in TARGETS.items():
    fo, sec, inraw = off_of(va, 8)
    real = data[fo:fo+8].hex() if inraw else None
    shifted = {}
    for d in (1, 2):
        f2, _, ok2 = off_of(va + d, 8)
        shifted["plus%d" % d] = data[f2:f2+8].hex() if ok2 else None
    anchors[name] = {"va": hex(va), "section": sec, "file_off": hex(fo) if fo is not None else None,
                     "in_raw": inraw, "bytes8": real, "shifted": shifted,
                     "byte_sig_nonzero": bool(real and any(b != 0 for b in data[fo:fo+8])) if inraw else False}
dead = {}
for va in (DEADBEEF, DEADBEEF + 1, DEADBEEF + 2):
    fo, sec, ok = off_of(va, 8)
    dead[hex(va)] = {"in_raw": ok, "bytes8": data[fo:fo+8].hex() if ok else None,
                     "section": sec}

# ---- global raw bytes / values
graw = {}
for va in GLOBALS:
    fo, sec, ok = off_of(va, 16)
    raw = data[fo:fo+16] if ok else None
    graw[hex(va)] = {"section": sec, "file_off": hex(fo) if fo is not None else None,
                     "in_raw": ok, "raw16": raw.hex() if raw else None,
                     "u32": struct.unpack("<I", raw[:4])[0] if raw else None,
                     "u64": struct.unpack("<Q", raw[:8])[0] if raw else None,
                     "note": "file bytes present" if ok else "uninitialized tail: no file bytes"}

# ---- 0x69e740 candidate cache-manager body, all global-touching instructions
b740 = linear_from(0x69E740, 400)
full740 = [insn_dict(i) for i in b740]
glob_ins740 = []
for i in b740:
    for o in i.operands:
        if o.type == X86_OP_MEM and o.mem.base == 0 and (o.mem.disp & 0xffffffff) in GLOBALS:
            d = insn_dict(i)
            d["global"] = hex(o.mem.disp & 0xffffffff)
            glob_ins740.append(d)

# ---- 0x69e580 detail body, all global-touching instructions + full listing
b580 = linear_from(0x69E580, 300)
full580 = [insn_dict(i) for i in b580]
reg_defs = {}
glob_ins = []
for i in b580:
    for o in i.operands:
        if o.type == X86_OP_MEM and o.mem.base == 0 and (o.mem.disp & 0xffffffff) in GLOBALS:
            d = insn_dict(i)
            d["global"] = hex(o.mem.disp & 0xffffffff)
            glob_ins.append(d)
    if i.mnemonic in ("mov", "lea", "xor", "add", "sub", "cmp", "inc", "dec") and i.operands:
        dst = i.operands[0]
        if dst.type == X86_OP_REG:
            reg_defs.setdefault(insn_dict(i)["addr"], insn_dict(i))

# ---- 0x69e7e0 detail body
b7e0 = linear_from(0x69E7E0, 160)
full7e0 = [insn_dict(i) for i in b7e0]
field_reads = []
for i in b7e0:
    s = i.mnemonic + " " + i.op_str
    if i.mnemonic in ("movsx", "movzx", "mov", "cmp", "test") and ("word" in s or "0x10" in s or "16" in s):
        field_reads.append(insn_dict(i))

# ---- five callsites: detail disasm from each site for 24 instructions, locate call and 20 after
sites = {}
for site in CALLSITES:
    fo, sec, ok = off_of(site, 4)
    seq = []
    if ok:
        for ins in md.disasm(data[fo:fo+96], site):
            seq.append(ins)
            if len(seq) >= 24:
                break
    call_recs = []
    for idx, ins in enumerate(seq):
        if ins.mnemonic == "call":
            after = [insn_dict(x) for x in seq[idx+1:idx+21]]
            call_recs.append({"call_addr": hex(ins.address), "target": ins.op_str,
                              "after20": after})
    sites[hex(site)] = {"section": sec, "in_raw": ok,
                        "seq": [insn_dict(x) for x in seq], "calls": call_recs}

# ---- full .text lite linear scan by 64KB chunks for refs to globals
textsec = None
for s in pe.sections:
    nm = s.Name.rstrip(b"\0").decode("latin1", "replace")
    if nm == ".text":
        textsec = s
        break
if textsec is None:
    raise SystemExit("no .text")
tva = IMAGE_BASE + textsec.VirtualAddress
tsize = textsec.SizeOfRawData
lite_refs = []
backref = collections.defaultdict(list)
CHUNK = 64 * 1024
for cstart in range(0, tsize, CHUNK):
    lo = cstart
    hi = min(cstart + CHUNK + 16, tsize)  # overlap to avoid boundary splits
    blob = data[textsec.PointerToRawData+lo:textsec.PointerToRawData+hi]
    import re
glob_re = re.compile(r"0x(?:b077b4|b077b8|b077bc)\b", re.I)
for ins in lite.disasm(blob, tva + lo):
    m = glob_re.search(ins.op_str)
    if m:
        g = "0x" + m.group(0)[2:].lower()
        lite_refs.append({"addr": hex(ins.address), "mnem": ins.mnemonic,
                          "op_str": ins.op_str, "global": g})
        backref[ins.address].append(1)
        break

# dedup addresses from overlapping windows
seen = set()
lite_refs_unique = []
for r in lite_refs:
    if r["addr"] in seen:
        continue
    seen.add(r["addr"])
    lite_refs_unique.append(r)
detail_verified = []
for r in lite_refs_unique:
    a = int(r["addr"], 16)
    fo, sec, ok = off_of(a, 16)
    if not ok:
        continue
    d = None
    for ins in md.disasm(data[fo:fo+16], a):
        d = insn_dict(ins)
        break
    detail_verified.append({"addr": r["addr"], "global": r["global"],
                            "lite_mnem": r["mnem"], "detail": d,
                            "match": bool(d and d["mnem"] == r["mnem"])})

# ---- E8 rel32 byte-pattern census for inbound calls to targets
def e8_census(target):
    hits = []
    for s in pe.sections:
        fo = s.PointerToRawData
        raw = data[fo:fo+s.SizeOfRawData]
        base = IMAGE_BASE + s.VirtualAddress
        for i in range(len(raw)-4):
            if raw[i] != 0xE8:
                continue
            rel = struct.unpack_from("<i", raw, i+1)[0]
            if (base + i + 5 + rel) & 0xffffffff == target:
                hits.append(hex((base + i) & 0xffffffff))
    return hits
e8 = {hex(t): e8_census(t) for t in (0x69E580, 0x69E740, 0x69E7E0)}

# ---- positives/negatives
pos = {
    "f580_body_insns": len(b580),
    "global_ref_sites_lite": len(lite_refs_unique),
    "e8_inbound_69e580": len(e8[hex(0x69E580)]),
    "e8_inbound_69e740": len(e8[hex(0x69E740)]),
    "e8_inbound_69e7e0": len(e8[hex(0x69E7E0)]),
    "field_read_insns_7e0": len(field_reads),
    "glob_insns_580": len(glob_ins),
    "f740_body_insns": len(b740),
    "global_ref_insns_740": len(glob_ins740),
}
neg = {
    "shifted_anchor_equal_to_true": sum(1 for v in anchors.values() if v["in_raw"] and any(v["shifted"][k] == v["bytes8"] for k in ("plus1","plus2"))),
    "shifted_anchor_all_different": sum(1 for v in anchors.values() if v["in_raw"] and all(v["shifted"][k] != v["bytes8"] for k in ("plus1","plus2"))),
    "deadbeef_inraw_hits": sum(1 for v in dead.values() if v["in_raw"]),
}

raw_out = {
    "meta": {"sha256": sha, "size": len(data), "image_base": hex(IMAGE_BASE),
             "sections": segs, "tooling": {"pefile": pefile.__version__, "capstone": "__VERSION__"},
             "script": "forensic.py", "run_mode": "single-shot static"},
    "anchors": anchors, "deadbeef_negative": dead, "global_raw": graw,
    "f580": {"body": full580, "glob_touching": glob_ins, "reg_defs": reg_defs,
             "first_bytes": anchors["f_69e580"]["bytes8"]},
    "f740": {"body": full740, "glob_touching": glob_ins740},
    "f7e0": {"body": full7e0, "field_reads": field_reads},
    "callsites": sites,
    "text_lite": {"section": ".text", "base": hex(tva), "size": tsize, "chunk": CHUNK,
                  "refs": lite_refs_unique, "detail_verified": detail_verified},
    "e8_census": e8,
    "selfcheck": {"positives": pos, "negatives": neg},
}

# version string filled without risking import error text
import capstone as _cs
raw_out["meta"]["tooling"]["capstone"] = _cs.__version__

with open(os.path.join(OUT, "raw_results.json"), "w") as f:
    json.dump(raw_out, f, indent=2, ensure_ascii=False)

summary = {
    "card": "S510-R510-B", "family": "hy4", "mode": "static-only",
    "sha256": sha, "size": len(data), "image_base": hex(IMAGE_BASE),
    "sections": segs,
    "anchors": anchors,
    "global_raw": graw,
    "deadbeef_negative": dead,
    "f580_insn_count": len(b580),
    "f580_glob_touching": glob_ins,
    "f580_reg_defs": reg_defs,
    "f740_insn_count": len(b740),
    "f740_glob_touching": glob_ins740,
    "f740_body": full740,
    "f7e0_insn_count": len(b7e0),
    "f7e0_field_reads": field_reads,
    "callsites": sites,
    "text_lite_refs": lite_refs_unique,
    "detail_verified": detail_verified,
    "e8_census": e8,
    "selfcheck": {"positives": pos, "negatives": neg},
}
with open(os.path.join(OUT, "evidence.json"), "w") as f:
    json.dump(summary, f, indent=2, ensure_ascii=False)

print("=== META ===")
print("sha256", sha, "size", len(data), "imagebase", hex(IMAGE_BASE))
print("sections", json.dumps(segs))
print("=== ANCHORS ===")
for k, v in anchors.items():
    print(k, v["va"], v["section"], v["file_off"], "in_raw", v["in_raw"], "bytes8", v["bytes8"],
          "shifted1", v["shifted"]["plus1"], "shifted2", v["shifted"]["plus2"])
print("=== DEADBEEF NEG ===", json.dumps(dead))
print("=== GLOBAL RAW ===")
for k, v in graw.items():
    print(k, v)
print("=== F580 BODY (first 120) ===")
for x in full580[:120]:
    print(x["addr"], x["bytes"], x["mnem"], x["op_str"], "GLOBAL=" + x.get("global", "") if "global" in x else "")
print("=== F580 GLOBAL TOUCH ===")
for x in glob_ins:
    print(x)
print("=== F580 REG DEFS ===")
for k, v in reg_defs.items():
    print(k, v["mnem"], v["op_str"])
print("=== F740 BODY ===")
for x in full740:
    print(x["addr"], x["bytes"], x["mnem"], x["op_str"], "GLOBAL=" + x.get("global", "") if "global" in x else "")
print("=== F740 GLOBAL TOUCH ===")
for x in glob_ins740:
    print(x)
print("=== F7E0 BODY ===")
for x in full7e0:
    print(x["addr"], x["bytes"], x["mnem"], x["op_str"])
print("=== F7E0 FIELD READS ===")
for x in field_reads:
    print(x)
print("=== CALLSITES ===")
for k, v in sites.items():
    print("SITE", k)
    for c in v["calls"]:
        print("  CALL", c["call_addr"], "->", c["target"])
        for a in c["after20"]:
            print("   ", a["addr"], a["mnem"], a["op_str"])
print("=== TEXT LITE REFS ===")
for r in lite_refs_unique:
    print(r)
print("=== DETAIL VERIFIED ===")
for r in detail_verified:
    print(r["addr"], r["global"], r["lite_mnem"], "match", r["match"], r["detail"]["mnem"] if r["detail"] else None, r["detail"]["op_str"] if r["detail"] else None)
print("=== E8 CENSUS ===")
for k, v in e8.items():
    print(k, len(v), v)
print("=== SELFCHECK ===", json.dumps({"positives": pos, "negatives": neg}))
print("=== OUTPUT FILES ===", sorted(os.listdir(OUT)))
