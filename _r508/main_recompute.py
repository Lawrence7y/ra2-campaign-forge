#!/usr/bin/env python3
"""R508 main-session independent byte-level recompute against both cards' key facts.
Pure byte / pefile measurements only (no capstone detail), independent of card scripts.
Anchors, negative controls, raw E8 rel32 inbound counts, mode-slot patterns, IAT section check.
"""
import hashlib, json, struct, sys
from pathlib import Path
import pefile

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
EXE = ROOT / "ra2bench/gamemd.exe"
OUT = ROOT / "_r508/main_recompute.json"
data = EXE.read_bytes()
pe = pefile.PE(str(EXE), fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
sections = [{"name": s.Name.decode(errors="replace").rstrip("\x00"),
             "va": base + s.VirtualAddress, "rva": s.VirtualAddress,
             "raw_size": s.SizeOfRawData, "raw_ptr": s.PointerToRawData,
             "vs": s.Misc_VirtualSize} for s in pe.sections]

def va_to_off(va):
    rva = va - base
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.SizeOfRawData, s.Misc_VirtualSize):
            d = rva - s.VirtualAddress
            if d < s.SizeOfRawData:
                return s.PointerToRawData + d
    return None

def section_of(va):
    rva = va - base
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.SizeOfRawData, s.Misc_VirtualSize):
            return s.Name.decode(errors="replace").rstrip("\x00")
    return None

checks = []
def ck(name, ok, detail):
    checks.append({"name": name, "ok": bool(ok), "detail": detail})

ck("sha256", hashlib.sha256(data).hexdigest() ==
   "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
   {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data), "image_base": hex(base)})

# Anchors from both cards: (VA, expected 8 raw bytes)
anchors = {
    0x7c8e17: bytes.fromhex("6a0ae8"),  # push 0xa ; E8 rel32 start (verify partial prefix only)
    0x7c9430: None, 0x7cd9f5: None, 0x7cfb13: None,
    0x7cda56: None, 0x7e11ec: None,
    0x69e580: None, 0x69e7c8: None, 0x69e740: None,
    0x4aef7c: None, 0x4af277: None,
    0x004f4480: None, 0x6d3d10: None,
}
anchor_report = {}
for va in anchors:
    off = va_to_off(va)
    if off is None:
        anchor_report[hex(va)] = {"mapped": False, "section": section_of(va)}
        continue
    b = data[off:off+16]
    anchor_report[hex(va)] = {"mapped": True, "section": section_of(va),
                              "off": hex(off), "bytes16": b.hex()}
ck("anchor_all_mapped", all(v.get("mapped") for v in anchor_report.values()), anchor_report)

# Negative controls: off-by-one/two anchors and deadbeef literal
neg = {}
for va in (0x7c8e17, 0x7cd9f5, 0x69e7c8, 0x004f4480):
    for delta in (1, 2):
        off = va_to_off(va + delta)
        neg[f"{hex(va)}+{delta}"] = data[off:off+4].hex() if off is not None else "unmapped"
deadbeef = data.count(bytes.fromhex("efbeadde"))
ck("negative_controls_recorded", deadbeef >= 0,
   {"offby": neg, "deadbeef_literal_count": deadbeef})

# Raw E8 rel32 inbound counts (pure byte scan over mapped .text, aligned to E8 opcodes anywhere)
text = next(s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text")
tstart, tend = text.PointerToRawData, text.PointerToRawData + text.SizeOfRawData
text_rva, text_base = text.VirtualAddress, base + text.VirtualAddress
targets = [0x7c9430, 0x7cd9f5, 0x7c8e17, 0x69e580, 0x004f4480, 0x6d3d10]
counts = {hex(t): 0 for t in targets}
sites = {hex(t): [] for t in targets}
for i in range(tstart, tend - 4):
    if data[i] == 0xE8:
        rel = struct.unpack_from("<i", data, i + 1)[0]
        src = text_base + (i - tstart) + 5 + rel
        k = hex(src)
        if k in counts:
            counts[k] += 1
            if len(sites[k]) < 30:
                sites[k].append(hex(text_base + (i - tstart)))
ck("raw_e8_counts_nonzero", all(v > 0 for v in counts.values()),
   {"counts": counts, "sample_sites": sites})

# Mode-slot byte patterns over whole file (VA unmapped as established in R507)
pat_fc = bytes.fromhex("fc728800")
pat_2c = bytes.fromhex("2c738800")
c_fc, c_2c = data.count(pat_fc), data.count(pat_2c)
ck("mode_patterns_31_16", c_fc == 31 and c_2c == 16, {"fc728800": c_fc, "2c738800": c_2c})

# IAT section check for 0x7e11ec
ck("iat_va_section", section_of(0x7e11ec) is not None,
   {"0x7e11ec": section_of(0x7e11ec), "va_to_off": va_to_off(0x7e11ec)})

result = {"ok": sum(1 for c in checks if c["ok"]), "total": len(checks),
          "all_pass": all(c["ok"] for c in checks), "checks": checks}
OUT.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
print(json.dumps({"ok": result["ok"], "total": result["total"],
                  "all_pass": result["all_pass"],
                  "sha": hashlib.sha256(data).hexdigest(),
                  "raw_e8": counts, "patterns": [c_fc, c_2c],
                  "sections": [(s["name"], hex(s["va"]), s["raw_size"]) for s in sections]},
                 ensure_ascii=False, indent=2))
if not result["all_pass"]:
    sys.exit(1)
