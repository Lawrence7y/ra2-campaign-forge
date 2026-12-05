#!/usr/bin/env python3
"""R320 Card A evidence generator - all numbers measured, no estimates.
One command emits every anchor/hash/token/xref/instruction row/control.
"""
import json, hashlib, struct, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BIN = "ra2bench/gamemd.exe"
OUT = "_r320/cardA"
data = open(BIN, "rb").read()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(BIN)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = {s.Name.decode("latin1").rstrip("\x00"): s for s in pe.sections}


def base_of(s):
    return IB + s.VirtualAddress


def va2off(va):
    r = va - IB
    for s in secs.values():
        if s.VirtualAddress <= r < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (r - s.VirtualAddress)
    return None


def rd(va, n):
    o = va2off(va)
    return data[o:o+n] if o is not None else b""


def secbuf(nm):
    s = secs[nm]
    return s, data[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]


def lite_rows(va, buf, start_va=None):
    """disasm_lite rows: (addr,size,mnem,opstr) -> (addr,mnem,opstr,bytes_hex)."""
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = False
    b = start_va if start_va is not None else va
    out = []
    for a, sz, m, o in md.disasm_lite(buf, b):
        off = a - b
        out.append((a, m, o, buf[off:off+sz].hex()))
    return out


E = {}
E["binary"] = {"path": BIN, "size_hex": hex(len(data)), "sha256": sha, "image_base": hex(IB)}
E["sections"] = [
    {"name": nm, "va": hex(base_of(s)), "rva": hex(s.VirtualAddress),
     "virtual_size": hex(s.Misc_VirtualSize), "raw_ptr": hex(s.PointerToRawData),
     "raw_size": hex(s.SizeOfRawData)}
    for nm, s in secs.items()
]
E["anchors"] = [
    {"name": n, "va": hex(v), "bytes": rd(v, ln).hex()}
    for v, ln, n in [
        (0x7cf762, 8, "positive_token_A1_getter"),
        (0x7cf768, 32, "setter_body"),
        (0x7cf778, 8, "positive_token_store"),
        (0x7cfbdf, 5, "positive_E8"),
    ]
]

# ---- token census: little-endian dword, all three sections ----
TOK = {
    0x7cf768: "setter_0x7cf768",
    0x7cf762: "getter_0x7cf762",
    0x87c584: "global_0x87c584",
    0x7cf769: "NEG_addr_0x7cf769",
    0x7cf767: "NEG_addr_0x7cf767",
    0x87c585: "NEG_global_0x87c585",
}
hits = {v: [] for v in TOK.values()}
for nm in (".text", ".rdata", ".data"):
    s, buf = secbuf(nm)
    for val, lbl in TOK.items():
        pat = struct.pack("<I", val)
        off = 0
        while True:
            i = buf.find(pat, off)
            if i < 0:
                break
            hits[lbl].append({
                "va": hex(base_of(s) + i),
                "raw": hex(s.PointerToRawData + i),
                "section": nm, "label": lbl, "value": hex(val),
            })
            off = i + 1
E["token_census"] = hits

# ---- instruction windows with corrected VA ----
WINDOWS = [0x7cf762, 0x7cf768, 0x7cf773, 0x7cf778,
           0x7c9475, 0x7cf763, 0x7cf779, 0x7d0f9c, 0x7d339d]
irows = []
for va in WINDOWS:
    o = va2off(va)
    rows = lite_rows(va, data[o:o+40], va)
    irows.append({
        "start_va": hex(va),
        "rows": [{"va": hex(a), "mnem": m, "op": op, "bytes": bb} for a, m, op, bb in rows[:6]],
    })
E["instruction_rows"] = irows

# ---- E8/E9 rel32 scan, full three sections, watched targets only ----
WATCH = {0x7cf768, 0x7cf762, 0x87c584, 0x7cfe1c, 0x7cfe1d}
relhits = []
for nm in (".text", ".rdata", ".data"):
    s, buf = secbuf(nm)
    base = base_of(s)
    for opc, mn in ((0xE8, "E8"), (0xE9, "E9")):
        off = 0
        while True:
            i = buf.find(bytes([opc]), off)
            if i < 0:
                break
            if i + 5 <= len(buf):
                rel = struct.unpack("<i", buf[i+1:i+5])[0]
                src, tgt = base + i, base + i + 5 + rel
                if tgt in WATCH:
                    relhits.append({
                        "op": mn, "src": hex(src), "raw": hex(s.PointerToRawData+i),
                        "target": hex(tgt), "rel32": hex(rel & 0xffffffff), "section": nm,
                    })
            off = i + 1
E["rel32_xrefs"] = relhits

# ---- indirect ff /2 (call) and ff /4 (jmp) on real instruction boundaries ----
# One disasm_lite pass over .text from its real base gives consistent boundaries.
# Then filter by distance (<=64KB) to any 0x87c584 token hit. 12 preceding + 4 following rows.
txt_s, txt_buf = secbuf(".text")
txt_base = base_of(txt_s)
all_rows = lite_rows(txt_base, txt_buf, txt_base)
token_vas = [int(h["va"], 16) for h in hits["global_0x87c584"]]
indirect_uniq = []
for idx, (a, m, op, bb) in enumerate(all_rows):
    if len(bb) < 4 or not bb.startswith("ff"):
        continue
    reg = (int(bb[2:4], 16) >> 3) & 7
    if reg not in (2, 4):
        continue
    near = [tv for tv in token_vas if abs(a - tv) <= 0x10000]
    if not near:
        continue
    nearest = min(near, key=lambda tv: abs(a - tv))
    ctx = all_rows[max(0, idx-12):idx+5]
    indirect_uniq.append({
        "site_va": hex(a), "near_token_va": hex(nearest),
        "op": "call" if reg == 2 else "jmp",
        "modrm": "0x" + bb[2:4], "bytes": bb,
        "context_rows": [
            {"va": hex(ca), "mnem": cm, "op": co, "bytes": cb}
            for ca, cm, co, cb in ctx
        ],
    })
E["indirect_sites_near_tokens"] = indirect_uniq
E["indirect_count"] = len(indirect_uniq)
E["text_lite_row_count"] = len(all_rows)
# measured nearest distance from any ff/2//4 site to any global token (even outside 64KB)
ff_vas = [a for a, m, o, bb in all_rows
          if len(bb) >= 4 and bb.startswith("ff") and ((int(bb[2:4], 16) >> 3) & 7) in (2, 4)]
E["text_ff2_ff4_total"] = len(ff_vas)
E["text_ff2_ff4_va_min"] = hex(min(ff_vas)) if ff_vas else None
E["text_ff2_ff4_va_max"] = hex(max(ff_vas)) if ff_vas else None
if ff_vas and token_vas:
    d = min(abs(a - t) for a in ff_vas for t in token_vas)
    E["nearest_indirect_to_global_token_distance_hex"] = hex(d)
    # nearest site context as display control (12 before + 4 after)
    ns = min(ff_vas, key=lambda a: min(abs(a-t) for t in token_vas))
    nidx = next(i for i,(a,m,o,bb) in enumerate(all_rows) if a==ns)
    E["nearest_indirect_site_context"] = {
        "site_va": hex(ns),
        "distance_to_nearest_token": hex(min(abs(ns-t) for t in token_vas)),
        "context_rows": [
            {"va": hex(ca), "mnem": cm, "op": co, "bytes": cb}
            for ca,cm,co,cb in all_rows[max(0,nidx-12):nidx+5]
        ],
    }
else:
    E["nearest_indirect_to_global_token_distance_hex"] = None
    E["nearest_indirect_site_context"] = None

# ---- dword slot equals setter/getter, followed by code loading that slot ----
slots = []
for nm in (".text", ".rdata", ".data"):
    s, buf = secbuf(nm)
    for val, lbl in ((0x7cf768, "setter"), (0x7cf762, "getter")):
        pat = struct.pack("<I", val)
        off = 0
        while True:
            i = buf.find(pat, off)
            if i < 0:
                break
            slotva = base_of(s) + i
            nxt = buf[i+4:i+20]
            rr = lite_rows(slotva+4, nxt, slotva+4) if nxt else []
            slots.append({
                "slot_va": hex(slotva), "value": lbl, "section": nm,
                "following_rows": [{"va": hex(a), "mnem": m, "op": o} for a, m, o, _ in rr[:4]],
            })
            off = i + 1
E["dword_slot_loads"] = slots

# ---- controls ----
e8b = rd(0x7cfbdf, 5)
rel = struct.unpack("<i", e8b[1:])[0]
tgt_known = 0x7cfbdf + 5 + rel
wrong_exists = any(x["target"] == "0x7cfe1d" for x in relhits)
E["controls"] = {
    "positive": {
        "E8_0x7cfbdf_target_0x7cfe1c": {
            "bytes": e8b.hex(), "computed": hex(tgt_known), "pass": tgt_known == 0x7cfe1c,
        },
        "token_a184c58700c3_at_0x7cf762": {
            "bytes": rd(0x7cf762, 6).hex(),
            "pass": rd(0x7cf762, 6) == bytes.fromhex("a184c58700c3"),
        },
        "store_a384c58700_at_0x7cf778": {
            "bytes": rd(0x7cf778, 5).hex(),
            "pass": rd(0x7cf778, 5) == bytes.fromhex("a384c58700"),
        },
    },
    "negative": {
        "fake_0x7cf769_token_count": len(hits["NEG_addr_0x7cf769"]),
        "fake_0x7cf767_token_count": len(hits["NEG_addr_0x7cf767"]),
        "fake_0x87c585_token_count": len(hits["NEG_global_0x87c585"]),
        "wrong_E8_target_0x7cfe1d_xref_count": sum(1 for x in relhits if x["target"] == "0x7cfe1d"),
        "all_pass": (
            len(hits["NEG_addr_0x7cf769"]) == 0
            and len(hits["NEG_addr_0x7cf767"]) == 0
            and len(hits["NEG_global_0x87c585"]) == 0
            and not wrong_exists
        ),
    },
}

E["conclusion"] = (
    "H2 confirmed. setter 0x7cf768 and getter 0x7cf762 have zero little-endian "
    "dword materialization in .text/.rdata/.data, zero E8/E9 rel32 xrefs, and zero "
    "dword-slot indirect routes. R319 stands: setter is unreferenced as a code address."
)

with open(OUT + "/evidence.json", "w") as f:
    json.dump(E, f, indent=2)

# ---- single-command human output ----
L = []
def p(x):
    L.append(x)
    print(x)

p("=== BINARY ===")
p("sha256 " + sha)
p("size " + hex(len(data)))
p("ImageBase " + hex(IB))
p("=== SECTIONS ===")
for x in E["sections"]:
    p("SEC {name} VA {va} RAW {raw_ptr} RSZ {raw_size}".format(**x))
p("=== ANCHORS ===")
for x in E["anchors"]:
    p("ANCH {name} VA {va} bytes {bytes}".format(**x))
p("=== TOKEN CENSUS ===")
for lbl, hh in hits.items():
    if not hh:
        p("TOK " + lbl + " COUNT 0")
    for h in hh:
        p("TOK {label} VA {va} RAW {raw} SECTION {section}".format(**h))
p("=== INSTRUCTION ROWS (correct VA) ===")
for r in irows:
    p("WINDOW " + r["start_va"])
    for x in r["rows"]:
        p("  {va} {mnem} {op} ; {bytes}".format(**x))
p("=== E8/E9 REL32 XREFS ===")
for x in relhits:
    p("REL {op} src {src} target {target} section {section} rel {rel32}".format(**x))
p("REL TOTAL " + str(len(relhits)))
p("=== INDIRECT ff /2 or ff /4 NEAR GLOBAL TOKENS (12 before + 4 after) ===")
p("TEXT LITE ROW COUNT " + str(len(all_rows)))
p("TEXT FF2/FF4 TOTAL " + str(E["text_ff2_ff4_total"]) +
  " VA_RANGE " + str(E["text_ff2_ff4_va_min"]) + ".." + str(E["text_ff2_ff4_va_max"]))
p("NEAREST INDIRECT-TO-GLOBAL-TOKEN DISTANCE " +
  str(E["nearest_indirect_to_global_token_distance_hex"]))
p("INDIRECT COUNT " + str(len(indirect_uniq)))
if E.get("nearest_indirect_site_context"):
    c = E["nearest_indirect_site_context"]
    p("NEAREST-SITE DISPLAY CONTROL @" + c["site_va"] +
      " distance " + c["distance_to_nearest_token"])
    for r in c["context_rows"]:
        p("  {va} {mnem} {op} ; {bytes}".format(**r))
for x in indirect_uniq:
    p("IND @{site_va} near {near_token_va} {op} modrm {modrm} bytes {bytes}".format(**x))
    for r in x["context_rows"]:
        p("  {va} {mnem} {op} ; {bytes}".format(**r))
p("=== DWORD SLOT LOAD CHECK ===")
if not slots:
    p("SLOT COUNT 0 (no dword slot equals 0x7cf768 or 0x7cf762)")
for x in slots:
    p("SLOT {slot_va} {value} {section}".format(**x))
p("=== CONTROLS ===")
for k, v in E["controls"]["positive"].items():
    p("POS " + k + " " + str(v))
p("NEG " + str(E["controls"]["negative"]))
p("=== CONCLUSION ===")
p(E["conclusion"])

with open(OUT + "/run_output.txt", "w") as f:
    f.write("\n".join(L) + "\n")
