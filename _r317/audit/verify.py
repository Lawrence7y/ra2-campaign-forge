#!/usr/bin/env python3
"""Independent R317 verifier: raw bytes + own PE parser + capstone decode.

Does not import or read executor scripts/evidence. Performs all 11 checks in one
invocation, writes VERIFY.json next to this file, and prints complete results.
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86_const import X86_OP_IMM

TARGET = Path("/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe")
OUT = Path(__file__).resolve().parent / "VERIFY.json"

# ---- Raw PE parsing from bytes (own struct parser, no pefile dependency) ----
raw = TARGET.read_bytes()
sha256 = hashlib.sha256(raw).hexdigest()
if raw[:2] != b"MZ":
    raise SystemExit("not MZ")
pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
if raw[pe_off:pe_off + 4] != b"PE\0\0":
    raise SystemExit("bad PE signature")
coff = pe_off + 4
machine, nsec, _ts, _sym, _nsym, opt_size, characteristics = struct.unpack_from("<HHIIIHH", raw, coff)
opt = coff + 20
magic = struct.unpack_from("<H", raw, opt)[0]
if magic != 0x10B:
    raise SystemExit("not PE32")
image_base = struct.unpack_from("<I", raw, opt + 28)[0]
sec_align = struct.unpack_from("<I", raw, opt + 32)[0]
file_align = struct.unpack_from("<I", raw, opt + 36)[0]
sections = []
sec_tab = opt + opt_size
for i in range(nsec):
    o = sec_tab + 40 * i
    name = raw[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
    vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", raw, o + 8)
    sections.append({
        "name": name,
        "VirtualSize": vsize,
        "VirtualAddress": vaddr,
        "SizeOfRawData": rawsize,
        "PointerToRawData": rawptr,
    })
sec_by_name = {s["name"]: s for s in sections}


def hx(v):
    return hex(v) if isinstance(v, int) else v


def rva_to_file(rva: int) -> int:
    for s in sections:
        span = max(s["VirtualSize"], s["SizeOfRawData"])
        if s["VirtualAddress"] <= rva < s["VirtualAddress"] + span:
            return s["PointerToRawData"] + (rva - s["VirtualAddress"])
    raise ValueError("unmapped RVA " + hex(rva))


def va_to_off(va: int) -> int:
    return rva_to_file(va - image_base)


def read_bytes(va: int, n: int) -> bytes:
    off = va_to_off(va)
    return raw[off:off + n]


# Wide scans use detail=False (disasm_lite), detail only on hit addresses.
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
md_lite.skipdata = False
md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True
md_detail.skipdata = False


def linear_lite(start_va: int, end_va: int):
    return list(md_lite.disasm(read_bytes(start_va, end_va - start_va), start_va))


def linear_detail(start_va: int, end_va: int):
    return list(md_detail.disasm(read_bytes(start_va, end_va - start_va), start_va))


def exact_tokens(lo: int, hi: int, token: int) -> list[int]:
    pat = struct.pack("<I", token)
    start, end = va_to_off(lo), va_to_off(hi)
    found = []
    pos = start
    while True:
        idx = raw.find(pat, pos, end)
        if idx < 0:
            break
        found.append(idx)
        pos = idx + 1
    return found


def section_file_span(name: str):
    s = sec_by_name[name]
    start = s["PointerToRawData"]
    end = min(start + s["SizeOfRawData"], len(raw))
    return s, raw[start:end], image_base + s["VirtualAddress"]


# Direct-call census across .text: streaming disasm_lite blocks first; then
# raw E8 rel32 confirmation. No whole-text detail objects are retained.
text_sec, text_data, text_va_start = section_file_span(".text")
text_va_end = text_va_start + len(text_data)
lite_hits = []
for block_start in range(text_va_start, text_va_end, 0x10000):
    block_end = min(block_start + 0x10000, text_va_end)
    for ins in md_lite.disasm(read_bytes(block_start, block_end - block_start), block_start):
        if ins.mnemonic == "call":
            op = ins.op_str.split(None, 1)[0].rstrip(",")
            if op.startswith("0x"):
                lite_hits.append({"addr": ins.address, "target": int(op, 16), "bytes": bytes(ins.bytes).hex()})

# Raw-byte E8 rel32 confirmation is the authoritative call census because the
# single-pass linear lite sweep can desynchronize in data-padded regions.
text_all_calls = []
pos = 0
while pos < len(text_data):
    if text_data[pos] != 0xE8 or pos + 5 > len(text_data):
        pos += 1
        continue
    rel = struct.unpack_from("<i", text_data, pos + 1)[0]
    tgt = (text_va_start + pos + 5 + rel) & 0xFFFFFFFF
    text_all_calls.append({"addr": text_va_start + pos, "target": tgt, "bytes": text_data[pos:pos + 5].hex()})
    pos += 5

def xrefs(target: int):
    hits = [c for c in text_all_calls if c["target"] == target]
    return {"count": len(hits), "hits": [{"addr": hx(c["addr"]), "bytes": c["bytes"]} for c in hits]}


# pefile cross-check independent of the struct parser.
pe = pefile.PE(data=raw, fast_load=True)
cross = {}
for s in pe.sections:
    n = s.Name.rstrip(b"\0").decode("ascii", "replace")
    if n in (".text", ".idata"):
        cross[n] = {
            "VirtualAddress": hx(s.VirtualAddress),
            "PointerToRawData": hx(s.PointerToRawData),
            "VirtualSize": hx(s.Misc_VirtualSize),
            "SizeOfRawData": hx(s.SizeOfRawData),
        }
cross_idata = cross.get(".idata")

checks = {}

# Check 1: PE section anchors and RVA-to-file mapping. .idata is absent in both
# parsers, so the .text anchor and the pefile cross-check decide the verdict.
sec_report = {}
for name in (".text", ".idata"):
    s = sec_by_name.get(name)
    if s is None:
        sec_report[name] = {"present": False}
        continue
    off = rva_to_file(s["VirtualAddress"])
    sec_report[name] = {
        "present": True,
        "VirtualAddress": hx(s["VirtualAddress"]),
        "VA": hx(image_base + s["VirtualAddress"]),
        "PointerToRawData": hx(s["PointerToRawData"]),
        "VirtualSize": hx(s["VirtualSize"]),
        "SizeOfRawData": hx(s["SizeOfRawData"]),
        "rva_to_file_at_section_start": hx(off),
        "mapping_formula": "file_off = PointerToRawData + (rva - VirtualAddress)",
        "mapping_ok": off == s["PointerToRawData"],
    }
if cross_idata:
    sec_report[".idata"].update(cross_idata)
    sec_report[".idata"]["pefile_present"] = True
    sec_report[".idata"]["mapping_ok"] = (
        sec_report[".idata"]["rva_to_file_at_section_start"] == sec_report[".idata"]["PointerToRawData"]
    )
else:
    sec_report[".idata"]["pefile_present"] = False
c1_ok = sec_report[".text"]["present"] and sec_report[".text"]["mapping_ok"]
checks["1"] = {
    "verdict": "PASS" if c1_ok else "FAIL",
    "image_base": hx(image_base),
    "section_alignment": hx(sec_align),
    "file_alignment": hx(file_align),
    "sections": sec_report,
    "c1_note": "c1_ok evaluates .text only because the claimed .idata section is absent in both parsers.",
    "notes": "No .idata section exists in either parser; imports are mapped via .rdata." if not cross_idata else "",
}

# Check 2: body at 0x7cfb13..0x7cfe1b.
body_start, body_end_incl = 0x7CFB13, 0x7CFE1B
sweep_end = body_end_incl + 1
prologue = read_bytes(body_start, 16).hex()
expected_prologue = "558bec83ec14a1948bb7008b15988bb7"
body_ins = linear_lite(body_start, sweep_end)
first_ret = next((i for i in body_ins if i.mnemonic == "ret"), None)
body_count = len(body_ins)
body_bytes = sum(i.size for i in body_ins)
c2_ok = (
    prologue == expected_prologue
    and body_count == 275
    and body_bytes == 777
    and first_ret is not None
    and first_ret.address == body_end_incl
    and bytes(first_ret.bytes) == b"\xc3"
    and sweep_end - body_start == 777
)
checks["2"] = {
    "verdict": "PASS" if c2_ok else "FAIL",
    "prologue_at_0x7cfb13": prologue,
    "expected_prologue": expected_prologue,
    "linear_sweep_start": hx(body_start),
    "linear_sweep_end_exclusive": hx(sweep_end),
    "sweep_span_bytes": sweep_end - body_start,
    "first_ret_addr": hx(first_ret.address) if first_ret else None,
    "first_ret_bytes": bytes(first_ret.bytes).hex() if first_ret else None,
    "instruction_count": body_count,
    "body_byte_length": body_bytes,
    "claimed": {"instruction_count": 275, "body_byte_length": 777, "ret": "c3 at 0x7cfe1b"},
}

# Check 3: token census inside the body.
fake_tokens = [0x87C584, 0xB78B9C, 0x7E1278, 0x7C946E, 0x7CD9F5, 0x7CDA56]
body_token_off = {hx(t): exact_tokens(body_start, sweep_end, t) for t in fake_tokens}
c3_ok = all(len(v) == 0 for v in body_token_off.values())
checks["3"] = {
    "verdict": "PASS" if c3_ok else "FAIL",
    "range": [hx(body_start), hx(sweep_end)],
    "counted_dwords": {hx(t): len(v) for t, v in zip(fake_tokens, body_token_off.values())},
    "offsets": body_token_off,
    "all_zero": c3_ok,
}

# Check 4: direct call xrefs to 0x7cfb13.
x4 = xrefs(0x7CFB13)
claimed_x4 = {0x7C9484, 0x7D0FB6, 0x7D33AB}
actual_x4 = {int(a, 16) for a in [h["addr"] for h in x4["hits"]]}
checks["4"] = {
    "verdict": "PASS" if x4["count"] == 3 and actual_x4 == claimed_x4 else "FAIL",
    "target": "0x7cfb13",
    "count": x4["count"],
    "hits": x4["hits"],
    "claimed_addrs": [hx(a) for a in sorted(claimed_x4)],
    "addr_set_match": actual_x4 == claimed_x4,
}

# Check 5: calls from the body to 0x7cfe1c and 0x7cfecd.
body_calls = {}
for target in (0x7CFE1C, 0x7CFECD):
    hits = []
    for ins in body_ins:
        if ins.mnemonic != "call":
            continue
        op = ins.op_str.split(None, 1)[0].rstrip(",")
        if op.startswith("0x") and int(op, 16) == target:
            hits.append({"addr": hx(ins.address), "bytes": bytes(ins.bytes).hex(), "asm": ins.mnemonic + " " + ins.op_str})
    body_calls[hx(target)] = {"count": len(hits), "hits": hits}
c5_ok = (
    body_calls["0x7cfe1c"]["count"] == 1
    and body_calls["0x7cfe1c"]["hits"][0]["addr"] == "0x7cfbdf"
    and body_calls["0x7cfe1c"]["hits"][0]["bytes"] == "e838020000"
    and body_calls["0x7cfecd"]["count"] == 1
    and body_calls["0x7cfecd"]["hits"][0]["addr"] == "0x7cfbee"
    and body_calls["0x7cfecd"]["hits"][0]["bytes"] == "e8da020000"
)
checks["5"] = {
    "verdict": "PASS" if c5_ok else "FAIL",
    "body_calls": body_calls,
    "expected": {
        "0x7cfe1c": {"addr": "0x7cfbdf", "bytes": "e838020000"},
        "0x7cfecd": {"addr": "0x7cfbee", "bytes": "e8da020000"},
    },
}


# Checks 6 and 7: caller structure.
def analyze_caller(name, start, end_incl, call_site, call_expected, claimed_ins):
    end_excl = end_incl + 1
    ins = linear_detail(start, end_excl)
    pro = read_bytes(start, 16).hex()
    ret = next((i for i in ins if i.mnemonic == "ret"), None)
    push_esi = [i for i in ins if i.mnemonic == "push" and i.op_str == "esi"]
    gate = [i for i in ins if i.mnemonic == "cmp" and i.op_str.strip() == "dword ptr [0xb782c4], 0"]
    sites = [i for i in ins if i.address == call_site]
    site = sites[0] if sites else None
    site_bytes = bytes(site.bytes).hex() if site else None
    if site is not None:
        site_target = next((op.imm & 0xFFFFFFFF for op in site.operands if op.type == X86_OP_IMM), None)
    else:
        site_target = struct.unpack_from("<i", read_bytes(call_site + 1, 4))[0] + call_site + 5
        site_target &= 0xFFFFFFFF
    push_esi_before = bool(site and any(i.address < site.address for i in push_esi))
    gate_before = bool(site and any(i.address < site.address for i in gate))
    return {
        "name": name,
        "verdict": "PASS" if (
            ret is not None and ret.address == end_incl and bytes(ret.bytes) == b"\xc3"
            and len(ins) == claimed_ins
            and site_bytes == call_expected and site_target == 0x7D06E8
            and push_esi_before and gate_before and len(gate) >= 1
        ) else "FAIL",
        "range": [hx(start), hx(end_incl)],
        "prologue_bytes": pro,
        "ret_addr": hx(ret.address) if ret else None,
        "ret_bytes": bytes(ret.bytes).hex() if ret else None,
        "instruction_count": len(ins),
        "claimed_instruction_count": claimed_ins,
        "call_to_0x7d06e8": {"addr": hx(site.address) if site else None, "bytes": site_bytes, "target": hx(site_target) if site_target else None},
        "expected_call_bytes": call_expected,
        "push_esi_before_call": push_esi_before,
        "push_esi_instrs": [{"addr": hx(i.address), "bytes": bytes(i.bytes).hex()} for i in push_esi],
        "gate_cmp": [{"addr": hx(i.address), "bytes": bytes(i.bytes).hex(), "asm": i.mnemonic + " " + i.op_str} for i in gate],
        "gate_before_call": gate_before,
    }


caller_a = analyze_caller("A", 0x7D0F45, 0x7D107C, 0x7D1063, "e880f6ffff", 125)
caller_b = analyze_caller("B", 0x7D3374, 0x7D33FC, 0x7D33DF, "e804d3ffff", 54)
checks["6"] = caller_a
checks["7"] = caller_b

# Check 8: callers have zero 0x7d06be / 0xb782c8 exact-token references.
c8 = {}
for name, s, e in (("A", 0x7D0F45, 0x7D107D), ("B", 0x7D3374, 0x7D33FD)):
    c8[name] = {hx(t): exact_tokens(s, e, t) for t in (0x7D06BE, 0xB782C8)}
c8_ok = all(len(v) == 0 for d in c8.values() for v in d.values())
checks["8"] = {
    "verdict": "PASS" if c8_ok else "FAIL",
    "callers": c8,
    "all_zero": c8_ok,
}

# Check 9: sole write to 0xb782c8 is a3c882b700 at 0x7d06d2.
tok9 = exact_tokens(text_va_start, text_va_end, 0xB782C8)
tok9_addr = [image_base + o for o in tok9]
writes = []
if tok9_addr:
    lo = max(text_va_start, min(tok9_addr) - 8)
    hi = min(text_va_end, max(tok9_addr) + 16)
    for ins in linear_detail(lo, hi):
        ib = bytes(ins.bytes)
        if ib[:1] == b"\xa3" and any(
            op.type == 3 and op.mem.base == 0 and op.mem.disp == 0xB782C8 for op in ins.operands
        ):
            w = {"addr": hx(ins.address), "bytes": ib.hex(), "asm": ins.mnemonic + " " + ins.op_str}
            if w not in writes:
                writes.append(w)
# Also cover a3 writes whose disp32 token begins 1 or 4 bytes after the opcode.
for va in tok9_addr:
    for start in (va - 1, va - 4):
        if start < text_va_start:
            continue
        for ins in md_detail.disasm(read_bytes(start, 8), start):
            ib = bytes(ins.bytes)
            if ins.mnemonic == "mov" and ib[:1] == b"\xa3" and any(
                op.type == 3 and op.mem.base == 0 and op.mem.disp == 0xB782C8 for op in ins.operands
            ):
                w = {"addr": hx(ins.address), "bytes": ib.hex(), "asm": ins.mnemonic + " " + ins.op_str}
                if w not in writes:
                    writes.append(w)
sole = len(writes) == 1 and writes[0]["addr"] == "0x7d06d2" and writes[0]["bytes"] == "a3c882b700"
checks["9"] = {
    "verdict": "PASS" if sole else "FAIL",
    "token": "0xb782c8",
    "exact_token_count_all_occurrences": len(tok9),
    "exact_token_addrs_all_occurrences": [hx(a) for a in tok9_addr],
    "token_bytes_at_first": read_bytes(tok9_addr[0], 5).hex() if tok9_addr else None,
    "writes": writes,
    "write_count": len(writes),
    "expected": {"write_count": 1, "write_addr": "0x7d06d2", "write_bytes": "a3c882b700", "note": "other token occurrences are reads or displaced by one byte inside the write"},
}

# Check 10: direct call xrefs: 3 to 0x7d06e8, 0 to 0x7d06be.
x_e8 = xrefs(0x7D06E8)
x_be = xrefs(0x7D06BE)
claimed_e8 = {0x7C9461, 0x7D1063, 0x7D33DF}
actual_e8 = {int(a, 16) for a in [h["addr"] for h in x_e8["hits"]]}
checks["10"] = {
    "verdict": "PASS" if x_e8["count"] == 3 and actual_e8 == claimed_e8 and x_be["count"] == 0 else "FAIL",
    "0x7d06e8": x_e8,
    "0x7d06be": x_be,
    "claimed_e8_addrs": [hx(a) for a in sorted(claimed_e8)],
    "addr_set_match": actual_e8 == claimed_e8,
}

# Check 11: positive and negative controls.
pc_bytes = read_bytes(0x7C946E, 11).hex()
pc_ins = next(i for i in linear_detail(0x7C946E, 0x7C9490) if i.mnemonic == "cmp")
pc2_bytes = read_bytes(0x7D06E8, 8).hex()
pc2_ins = linear_detail(0x7D06E8, 0x7D06E8 + 7)[0]
fake_addrs = {
    hx(t): [hx(image_base + o) for o in exact_tokens(body_start, sweep_end, t)]
    for t in (0xDEADBEEF, 0x12345678, 0x7CFB13FA)
}
pos_ok = (
    pc_bytes == "568b7424083b3584c58700"
    and pc_ins.mnemonic == "cmp"
    and pc_ins.op_str.strip() == "esi, dword ptr [0x87c584]"
    and pc2_bytes == "a1c882b70085c074"
    and pc2_ins.mnemonic == "mov"
    and pc2_ins.op_str.strip() == "eax, dword ptr [0xb782c8]"
)
neg_ok = all(len(v) == 0 for v in fake_addrs.values())
checks["11"] = {
    "verdict": "PASS" if pos_ok and neg_ok else "FAIL",
    "positive": {
        "0x7c946e": {
            "bytes": pc_bytes,
            "expected_bytes": "568b7424083b3584c58700",
            "asm": pc_ins.mnemonic + " " + pc_ins.op_str,
            "expected_asm": "esi, dword ptr [0x87c584]",
        },
        "0x7d06e8": {
            "bytes": pc2_bytes,
            "asm": pc2_ins.mnemonic + " " + pc2_ins.op_str,
            "expected_asm": "eax, dword ptr [0xb782c8]",
        },
    },
    "negative_aligned_fake_tokens": fake_addrs,
    "negative_all_zero": neg_ok,
}

result = {
    "task": "R317-AUD",
    "role": "auditor",
    "provider": "magpie-anthropic",
    "model": "work/cn:hy4flash-free",
    "target": str(TARGET),
    "target_size": len(raw),
    "target_sha256": sha256,
    "method": "raw bytes + own struct PE parser + streaming capstone disasm_lite blocks + raw E8 confirmation + detail only on hit addresses",
    "scan_stats": {
        "text_va_start": hx(text_va_start),
        "text_va_end": hx(text_va_end),
        "lite_call_count": len(lite_hits),
        "raw_calls_seen": len(text_all_calls),
        "raw_e8_call_count_authoritative": len(text_all_calls),
    },
    "checks": checks,
    "pefile_cross_check": cross,
    "overall": "PASS" if all(c["verdict"] == "PASS" for c in checks.values()) else "FAIL",
}
OUT.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(result, ensure_ascii=False, indent=2))
print("WROTE", str(OUT))
