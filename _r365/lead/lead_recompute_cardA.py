#!/usr/bin/env python3
# R365 lead independent recompute for Card A RTTI layout, with positive/negative controls.
from __future__ import annotations
import hashlib, json, struct
from pathlib import Path
import pefile
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path(__file__).resolve().parents[2]
EXE = ROOT / "ra2bench/gamemd.exe"
SYM = ROOT / "out/reverse/symbols.json"
DA = ROOT / "_r365/cardA"
CHECKS: list[tuple[str, bool]] = []

def check(name: str, ok: bool) -> None:
    CHECKS.append((name, bool(ok)))

def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()

exe_sha, sym_sha = sha(EXE), sha(SYM)
data = EXE.read_bytes()
pe = pefile.PE(str(EXE), fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b"\0").decode(), s.VirtualAddress, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]

def va_ok(va: int):
    rva = va - ib
    for name, r, vs, raw, size in secs:
        if r <= rva < r + vs and rva < r + size and raw + (rva - r) + 4 <= raw + size:
            return name, raw + (rva - r)
    return None, None

def dw(va: int) -> int | None:
    mapped = va_ok(va)
    return struct.unpack_from("<I", data, mapped[1])[0] if mapped is not None else None

symdoc = json.loads(SYM.read_text())
classes = symdoc["classes"]
vft = int(symdoc["diagnostics"]["type_info_vftable_va"], 16)
sigv = struct.unpack("<I", bytes.fromhex("2e3f4156"))[0]
valid = []
for name, rec in classes.items():
    try:
        vt = int(rec["vtable_va"], 16)
        col = int(rec["col_va"], 16)
        td = int(rec["type_descriptor_va"], 16)
    except Exception:
        continue
    if va_ok(vt)[0] and va_ok(col)[0] and va_ok(td)[0]:
        valid.append((name, vt, col, td, rec))
valid.sort()

card = json.loads((DA / "rtti_layout.json").read_text())
check("card verdict H2", card["verdict"] == "H2")
check("card exe hash", card["inputs"]["pe_sha256"] == exe_sha)
check("card sym hash", card["inputs"]["symbols_json_sha256"] == sym_sha)
check("card image base", int(card["inputs"]["image_base_pe"], 16) == ib)
check("card vftable", int(card["inputs"]["type_info_vftable_va"], 16) == vft)
check("card signature", int(card["inputs"]["signature_dword"], 16) == sigv)
sel = card["selection"]
check("total classes", len(classes) == sel["total_class_records"] == 988)
check("parseable classes", len(valid) == sel["parseable_all_three"] == sel["mapped_all_three"] == 954)
check("invalid count", sel["parse_failures"] == 34 and sel["unmapped_count"] == 0)

c = {k: 0 for k in [
    "vt_minus_4_eq_col", "vt_minus_4_eq_td", "vt_minus_8_eq_col",
    "col_plus_12_eq_td", "td_plus_0_eq_vftable", "td_plus_8_eq_signature",
    "vt_minus_8_eq_col_minus_4", "vt_minus_8_eq_col_plus_16",
    "vt_minus_8_eq_td_plus_16", "vt_minus_8_in_text", "vt_minus_8_eq_zero",
]}
chain = 0
residual_chain = 0
p4_collike = 0
for name, vt, col, td, rec in valid:
    v4, v8, cp4 = dw(vt - 4), dw(vt - 8), dw(col - 4)
    c["vt_minus_4_eq_col"] += v4 == col
    c["vt_minus_4_eq_td"] += v4 == td
    c["vt_minus_8_eq_col"] += v8 == col
    c["col_plus_12_eq_td"] += dw(col + 12) == td
    c["td_plus_0_eq_vftable"] += dw(td) == vft
    c["td_plus_8_eq_signature"] += dw(td + 8) == sigv
    c["vt_minus_8_eq_col_minus_4"] += v8 == cp4
    c["vt_minus_8_eq_col_plus_16"] += v8 == dw(col + 16)
    c["vt_minus_8_eq_td_plus_16"] += v8 == dw(td + 16)
    text = next(s for s in secs if s[0] == ".text")
    c["vt_minus_8_in_text"] += text[1] <= v8 - ib < text[1] + text[2]
    c["vt_minus_8_eq_zero"] += v8 == 0
    chain += v4 == col and dw(col + 12) == td and dw(td) == vft
    p4_collike += v4 == col or (v4 != col and dw(v4 + 12) == td)
    residual_chain += v4 != col and dw(v4 + 12) == td
cardc = card["population_relations"]["counts"]
for k, v in c.items():
    check("count " + k, v == cardc[k])
check("H2 chain card count", card["population_relations"]["h2_chain_count"] == chain)
check("H2 chain recomputed", chain == 866)
check("residual alternative COL-like", residual_chain == 88)
check("all records have COL-like vt-4", p4_collike == 954)
check("all records have COL+12 TD and TD vftable", c["col_plus_12_eq_td"] == c["td_plus_0_eq_vftable"] == 954)
check("H1 zero", card["population_relations"]["h1_overlap_count"] == 0)

# Byte-window verification for five named classes and the claimed structural raw hits.
names = [
    "?$DynamicVectorClass@H", "?$DynamicVectorClass@I",
    "?$CComObject@VCDownloadEventSink@@@ATL", "?$BlitPlain@E",
    "?$VectorClass@H",
]
five = {x["exact_name"]: x for x in card["five_classes"]}
check("five class names", set(five.keys()) == set(names))
for name in names:
    rec = classes[name]
    vt = int(rec["vtable_va"], 16)
    col = int(rec["col_va"], 16)
    td = int(rec["type_descriptor_va"], 16)
    entry = five[name]
    check(name + " vt hex", int(entry["vtable_va"], 16) == vt)
    check(name + " vt window bytes", entry["windows"]["vt_minus_16"]["bytes_hex"].lower() ==
          data[va_ok(vt - 16)[1]:va_ok(vt - 16)[1] + 48].hex().lower())
    check(name + " col window bytes", entry["windows"]["col_minus_16"]["bytes_hex"].lower() ==
          data[va_ok(col - 16)[1]:va_ok(col - 16)[1] + 48].hex().lower())
    check(name + " td window bytes", entry["windows"]["td_minus_8"]["bytes_hex"].lower() ==
          data[va_ok(td - 8)[1]:va_ok(td - 8)[1] + 48].hex().lower())
    check(name + " vt-4 is COL or COL-like", dw(vt - 4) == col or dw(dw(vt - 4) + 12) == td)
    check(name + " COL contains TD", dw(col + 12) == td)
    check(name + " TD has shared vftable", dw(td) == vft)
    check(name + " fake key negative", (vt ^ 0xA5A5A5A5) != col and (vt ^ 0xA5A5A5A5) != td)

md = Cs(CS_ARCH_X86, CS_MODE_32)
rows = list(md.disasm_lite(data[0x1000:0x1040], 0x401000))
check("capstone version", capstone.cs_version()[0] == 5 and capstone.cs_version()[1] == 0)
check("disasm_lite 4-tuple", all(len(r) == 4 for r in rows))

fails = [n for n, ok in CHECKS if not ok]
out = []
out.append("R365 LEAD INDEPENDENT RECOMPUTE - CARD A RTTI LAYOUT")
out.append("CHECKS %d PASS %d FAIL %d" % (len(CHECKS), len(CHECKS) - len(fails), len(fails)))
out.append("chip hash gamemd=" + exe_sha + " symbols=" + sym_sha)
out.append("population counts " + json.dumps(c, sort_keys=True))
out.append("H2 chain=%d residual_COLlike=%d all_COLlike=%d H1=%d" %
           (chain, residual_chain, p4_collike, card["population_relations"]["h1_overlap_count"]))
for name, ok in CHECKS:
    out.append(("PASS " if ok else "FAIL ") + name)
out.append("FAILURES " + json.dumps(fails))
(DA.parent / "lead/lead_recompute_cardA.txt").write_text("\n".join(out) + "\n")
print("\n".join(out[:8]))
raise SystemExit(1 if fails else 0)
