#!/usr/bin/env python3
"""R319A evidence collector. One command prints every anchor, token row,
call edge, instruction row and control result. All numbers measured, never estimated.

Invocation:
  python3 _r319/cardA/evidence.py
"""
import hashlib
import json
import os
import struct
import sys

import capstone
import pefile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PE_PATH = os.path.join(ROOT, "ra2bench", "gamemd.exe")
CARD_PATH = os.path.join(ROOT, "lead", "next_re_20261117_r14", "_cards", "R319A_THRESHOLD.md")

IMAGE_BASE = 0x400000
TOKEN = 0x87C584
GETTER = 0x7CF762
SETTER = 0x7CF768
STORE_INS = 0x7CF778
POS_E8_SRC = 0x7CFBDF
POS_E8_DST = 0x7CFE1C
FAKE_TOKEN = 0x87C585
FAKE_ADDR = 0x7CF769
WRONG_E8_DST = 0x7CFE1D  # deliberately wrong target: nothing should E8/E9 here

pe = pefile.PE(PE_PATH)
data = open(PE_PATH, "rb").read()
IB = pe.OPTIONAL_HEADER.ImageBase
SECTIONS = []
for s in pe.sections:
    name = s.Name.decode(errors="replace").rstrip("\0")
    SECTIONS.append({
        "name": name,
        "va": IB + s.VirtualAddress,
        "rva": s.VirtualAddress,
        "raw": s.PointerToRawData,
        "vsz": s.Misc_VirtualSize,
        "rsz": s.SizeOfRawData,
    })
BY_NAME = {s["name"]: s for s in SECTIONS}


def rva2off(rva):
    for s in SECTIONS:
        if s["rva"] <= rva < s["rva"] + max(s["vsz"], s["rsz"]):
            return s["raw"] + (rva - s["rva"])
    return None


def rd(va, n):
    off = rva2off(va - IB)
    if off is None:
        return b""
    return data[off:off + n]


def sec_of(va):
    for s in SECTIONS:
        if s["va"] <= va < s["va"] + max(s["vsz"], s["rsz"]):
            return s["name"]
    return "?"


md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md_lite.detail = False
md_detail = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md_detail.detail = True


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def raw_scan_dword(value, section_names=None):
    """Return all VAs where little-endian dword value occurs in mapped raw sections."""
    needle = struct.pack("<I", value)
    out = []
    for s in SECTIONS:
        if section_names and s["name"] not in section_names:
            continue
        blob = data[s["raw"]:s["raw"] + s["rsz"]]
        start = 0
        while True:
            i = blob.find(needle, start)
            if i < 0:
                break
            out.append((s["name"], s["va"] + i))
            start = i + 1
    return out


def raw_xrefs(target):
    """Scan raw .text bytes for E8/E9 rel32 whose computed destination equals target."""
    out = []
    s = BY_NAME[".text"]
    blob = data[s["raw"]:s["raw"] + s["rsz"]]
    for opcode, name in ((0xE8, "E8"), (0xE9, "E9")):
        pat = bytes([opcode])
        start = 0
        while True:
            i = blob.find(pat, start)
            if i < 0:
                break
            if i + 5 <= len(blob):
                rel = struct.unpack_from("<i", blob, i + 1)[0]
                src = s["va"] + i + 5 + rel
                if src == target:
                    out.append({"opcode": name, "src": s["va"] + i, "dst": src,
                                "rel32": rel})
            start = i + 1
    return out


def aligned_token_instruction(hit):
    """Find the unique instruction whose displacement operand covers the token at hit.

    Re-sync by trying starts in [hit-12, hit] and keeping the first decoding whose
    memory operand equals TOKEN. Returns dict or None.
    """
    candidates = []
    for st in range(hit - 12, hit + 1):
        blob = rd(st, 24)
        if not blob:
            continue
        for ins in md_detail.disasm(blob, st):
            if ins.address <= hit < ins.address + ins.size and ins.size >= 5:
                for o in ins.operands:
                    if o.type == capstone.x86.X86_OP_MEM and o.mem.disp == TOKEN:
                        mode = "READ" if o.access == capstone.CS_AC_READ else \
                               "WRITE" if o.access == capstone.CS_AC_WRITE else "?"
                        # Prefer absolute disp-only addressing (a1/a3): base and index
                        # registers must be invalid. This rejects mis-sync decodes such
                        # as "add [ebx + 0x87c584], esp" starting one byte early.
                        absolute = (o.mem.base == capstone.x86.X86_REG_INVALID and
                                    o.mem.index == capstone.x86.X86_REG_INVALID)
                        cand = {"address": ins.address, "mnemonic": ins.mnemonic,
                                "operands": ins.op_str, "access": mode,
                                "absolute": absolute,
                                "bytes": rd(ins.address, ins.size).hex(" ")}
                        candidates.append(cand)
                        break
            break
    if not candidates:
        return None
    # Absolute mov [0x87c584] is the authoritative form; otherwise pick the
    # candidate whose start is closest to the token (fewest leading bytes).
    best = sorted(candidates, key=lambda c: (not c["absolute"], hit - c["address"]))[0]
    return best


def hx(v):
    return hex(v) if v is not None else None

def nearest_preceding_ret(va, span=8192):
    """Nearest preceding 0xC3 byte that decodes as a standalone ret instruction.

    Scanning raw bytes avoids disasm_lite desync on an arbitrary start.
    """
    start = max(va - span, 0)
    blob = rd(start, span + 16)
    last = None
    for i, b in enumerate(blob):
        if b != 0xC3:
            continue
        addr = start + i
        if addr >= va:
            break
        # verify this byte decodes as ret when used as a start
        tail = rd(addr, 4)
        for ins in md_lite.disasm_lite(tail, addr):
            if ins[0] == addr and ins[2] == "ret":
                last = addr
            break
    return last


def containing_function_hint(va):
    """Nearest preceding ret decoded from a conservative aligned window."""
    r = nearest_preceding_ret(va)
    return r


def instruction_rows(start, count=16):
    rows = []
    blob = rd(start, count * 12)
    for ins in md_lite.disasm_lite(blob, start):
        rows.append({"address": ins[0], "bytes": rd(ins[0], ins[1]).hex(" "),
                     "mnemonic": ins[2], "operands": ins[3]})
        if len(rows) >= count:
            break
    return rows


result = {
    "task": "R319A",
    "role": "static-executor",
    "hypothesis": "H1: getter/setter are the only accessors; setter reached indirectly (no direct E8).",
}

print("=== ANCHORS ===")
print("pe_sha256", sha256_file(PE_PATH))
print("card_sha256", sha256_file(CARD_PATH))
print("image_base", hex(IB))
for s in SECTIONS:
    print("section", s["name"], "VA", hex(s["va"]), "RVA", hex(s["rva"]),
          "RAW", hex(s["raw"]), "VSZ", hex(s["vsz"]), "RSZ", hex(s["rsz"]))
print("file_size", len(data))
result["anchors"] = {
    "pe_sha256": sha256_file(PE_PATH),
    "card_sha256": sha256_file(CARD_PATH),
    "image_base": hex(IB),
    "sections": SECTIONS,
    "file_size": len(data),
}

print("\n=== GETTER / SETTER BODIES ===")
bodies = {}
for va in (GETTER, SETTER, 0x7CF776, STORE_INS):
    b = rd(va, 32)
    print("body", hex(va), "bytes", b.hex(" "))
    rows = instruction_rows(va, 10)
    for r in rows:
        print("  %08x  %-24s %-6s %s" % (r["address"], r["bytes"], r["mnemonic"], r["operands"]))
    bodies[hex(va)] = {"bytes": b.hex(" "), "rows": rows}
result["bodies"] = bodies

print("\n=== 0x87c584 DWORD TOKEN HITS ===")
token_hits = raw_scan_dword(TOKEN)
print("token_count", len(token_hits))
token_rows = []
for sec, va in token_hits:
    ins = aligned_token_instruction(va) if sec == ".text" else None
    row = {"section": sec, "va": hex(va), "instruction": ins,
           "nearest_preceding_ret": hx(nearest_preceding_ret(va)) if ins else None}
    if ins and sec == ".text":
        r = nearest_preceding_ret(va)
        row["function_entry"] = hx(r + 1) if r is not None else None
    token_rows.append(row)
    if ins:
        print("token", hex(va), sec, "ins", hex(ins["address"]), ins["mnemonic"],
              ins["operands"], "access", ins["access"], "bytes", ins["bytes"],
              "nearest_ret", row["nearest_preceding_ret"],
              "func_entry", row.get("function_entry"))
    else:
        print("token", hex(va), sec, "non-text or unaligned")
result["token_rows"] = token_rows

print("\n=== RAW E8/E9 XREFS ===")
xrefs = {}
for target in (GETTER, SETTER, POS_E8_DST, WRONG_E8_DST,
               0x7C9473, 0x7D0F9A, 0x7D339B,
               0x7C946E, 0x7D0F45, 0x7D3374):
    x = raw_xrefs(target)
    xrefs[hex(target)] = x
    print("xrefs_to", hex(target), "count", len(x), x)
result["xrefs"] = xrefs

print("\n=== DATA SLOTS EQUAL TO GETTER/SETTER ===")
slots = []
for addr in (GETTER, SETTER):
    found = raw_scan_dword(addr, (".rdata", ".data"))
    print("slot_for", hex(addr), "count", len(found), [(s, hex(v)) for s, v in found])
    for sec, va in found:
        needle = struct.pack("<I", va)
        s = BY_NAME[".text"]
        blob = data[s["raw"]:s["raw"] + s["rsz"]]
        refs = []
        start = 0
        while True:
            i = blob.find(needle, start)
            if i < 0:
                break
            refs.append(hex(s["va"] + i))
            start = i + 1
        print("  slot", sec, hex(va), "code_refs", refs)
        slots.append({"addr": hex(addr), "slot_section": sec, "slot_va": hex(va),
                      "code_refs": refs})
result["slots"] = slots

print("\n=== CONTROLS ===")
controls = {}
fake_tok = raw_scan_dword(FAKE_TOKEN)
fake_addr = raw_scan_dword(FAKE_ADDR)
fake_wrong_e8 = raw_xrefs(WRONG_E8_DST)
pos_e8 = raw_xrefs(POS_E8_DST)
pos_tok = [r for r in token_rows if r["va"] == hex(0x7CF763)]
print("positive_E8", hex(POS_E8_SRC), "->", hex(POS_E8_DST),
      "found", pos_e8, "PASS" if any(x["src"] == POS_E8_SRC for x in pos_e8) else "FAIL")
print("positive_token", hex(0x7CF763), "found", bool(pos_tok),
      "PASS" if pos_tok else "FAIL")
print("negative_token", hex(FAKE_TOKEN), "count", len(fake_tok),
      "PASS" if not fake_tok else "FAIL")
print("negative_addr", hex(FAKE_ADDR), "count", len(fake_addr),
      "PASS" if not fake_addr else "FAIL")
print("negative_wrong_E8_target", hex(WRONG_E8_DST), "count", len(fake_wrong_e8),
      "PASS" if not fake_wrong_e8 else "FAIL")
controls = {
    "positive_E8": {"src": hex(POS_E8_SRC), "dst": hex(POS_E8_DST), "found": pos_e8,
                    "pass": any(x["src"] == POS_E8_SRC for x in pos_e8)},
    "positive_token": {"va": hex(0x7CF763), "pass": bool(pos_tok)},
    "negative_token": {"va": hex(FAKE_TOKEN), "count": len(fake_tok), "pass": not fake_tok},
    "negative_addr": {"va": hex(FAKE_ADDR), "count": len(fake_addr), "pass": not fake_addr},
    "negative_wrong_E8": {"dst": hex(WRONG_E8_DST), "count": len(fake_wrong_e8),
                          "pass": not fake_wrong_e8},
}
result["controls"] = controls

print("\n=== CONCLUSION SUPPORT ===")
direct_to_getter = raw_xrefs(GETTER)
direct_to_setter = raw_xrefs(SETTER)
writes = [r for r in token_rows if r["instruction"] and r["instruction"]["access"] == "WRITE"]
print("direct_E8_E9_to_getter", len(direct_to_getter))
print("direct_E8_E9_to_setter", len(direct_to_setter))
print("store_instruction_count", len(writes))
print("all_controls_pass", all(c["pass"] for c in controls.values()))
result["conclusion_support"] = {
    "direct_E8_E9_to_getter": len(direct_to_getter),
    "direct_E8_E9_to_setter": len(direct_to_setter),
    "store_instruction_count": len(writes),
    "all_controls_pass": all(c["pass"] for c in controls.values()),
}

out_path = os.path.join(os.path.dirname(__file__), "evidence.json")
with open(out_path, "w") as f:
    json.dump(result, f, indent=2)
print("\nwrote", out_path)
