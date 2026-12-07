#!/usr/bin/env python3
"""S508-R508-A single-pass static forensics for gamemd.exe."""
import hashlib
import json
import os
import struct
from collections import Counter

import capstone
import pefile

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r508/cardA"
CARD = "/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/S508-R508-A.md"

TARGETS = {
    "0x7c8e17": 0x7c8e17,
    "0x7c9430": 0x7c9430,
    "0x7cd9f5": 0x7cd9f5,
    "0x7cfb13": 0x7cfb13,
    "0x7cda56": 0x7cda56,
    "0x7e11ec": 0x7e11ec,
}


def hx(v):
    return hex(v)


def read_at(pe, va, n):
    return pe.get_data(va - pe.OPTIONAL_HEADER.ImageBase, n)


def section_of_va(pe, va):
    for s in pe.sections:
        start = pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress
        if start <= va < start + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s
    return None


def short_insn(md, va, n=48):
    b = read_at(pe, va, n)
    out = []
    for i in md.disasm(b, va):
        out.append({"addr": hx(i.address), "bytes": i.bytes.hex(), "text": f"{i.mnemonic} {i.op_str}".strip()})
    return out


ins_count = 0


def detail_range(pe, md, start, stop, max_bytes=0x2000):
    """Linear sweep with capstone detail. Stops only at stop/max_bytes."""
    va = start
    insns = []
    end = min(stop, start + max_bytes)
    while va < end:
        b = read_at(pe, va, 16)
        if not b:
            break
        got = list(md.disasm(b, va, count=1))
        if not got:
            break
        i = got[0]
        insns.append(i)
        va = i.address + i.size
    return insns


def insn_json(i):
    ops = []
    for op in i.operands:
        item = {"type": str(op.type)}
        if op.type == capstone.x86.X86_OP_IMM:
            item["imm"] = hx(op.imm)
        elif op.type == capstone.x86.X86_OP_REG:
            item["reg"] = i.reg_name(op.reg)
        elif op.type == capstone.x86.X86_OP_MEM:
            item["mem"] = {
                "base": i.reg_name(op.mem.base) if op.mem.base else None,
                "index": i.reg_name(op.mem.index) if op.mem.index else None,
                "scale": op.mem.scale,
                "disp": hx(op.mem.disp) if op.mem.disp >= 0 else "-" + hx(-op.mem.disp),
            }
        ops.append(item)
    return {
        "addr": hx(i.address), "bytes": i.bytes.hex(),
        "text": f"{i.mnemonic} {i.op_str}".strip(), "mnemonic": i.mnemonic, "operands": ops,
    }


def classify_e8(insns, pe):
    out = []
    for i in insns:
        if i.mnemonic != "call":
            continue
        for op in i.operands:
            if op.type == capstone.x86.X86_OP_IMM:
                tgt = op.imm
                sec = section_of_va(pe, tgt)
                out.append({"site": hx(i.address), "target": hx(tgt), "section": sec.Name.decode("latin1").rstrip("\x00") if sec else None, "insn": f"{i.mnemonic} {i.op_str}".strip()})
    return out


def main():
    global pe
    with open(EXE, "rb") as f:
        raw = f.read()
    pe = pefile.PE(data=raw, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    image_base = pe.OPTIONAL_HEADER.ImageBase
    sections = [{
        "name": s.Name.decode("latin1").rstrip("\x00"),
        "virtual_address": hx(s.VirtualAddress),
        "virtual_size": hx(s.Misc_VirtualSize),
        "size_of_raw_data": hx(s.SizeOfRawData),
        "pointer_to_raw_data": hx(s.PointerToRawData),
        "characteristics": hx(s.Characteristics),
    } for s in pe.sections]
    text = next(s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text")
    text_va = image_base + text.VirtualAddress
    text_size = max(text.Misc_VirtualSize, text.SizeOfRawData)
    text_bytes = raw[text.PointerToRawData:text.PointerToRawData + text_size]

    sha = hashlib.sha256(raw).hexdigest()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    lite.detail = False

    anchors = {}
    for name, va in TARGETS.items():
        anchors[name] = {"va": hx(va), "bytes16": read_at(pe, va, 16).hex(), "section": section_of_va(pe, va).Name.decode("latin1").rstrip("\x00") if section_of_va(pe, va) else None}
    anchors["0x7c8e17_14"] = {"va": hx(0x7c8e17), "bytes": read_at(pe, 0x7c8e17, 14).hex()}

    # Negative controls: shifted anchors and literal deadbeef in nearby windows.
    neg = {}
    for name, va in TARGETS.items():
        if name == "0x7e11ec":
            continue
        b1 = read_at(pe, va + 1, 4)
        b2 = read_at(pe, va + 2, 4)
        neg[name + "+1"] = {"bytes": b1.hex(), "deadbeef_hit": b"\xef\xbe\xad\xde" in b1 or b"\xde\xad\xbe\xef" in b1}
        neg[name + "+2"] = {"bytes": b2.hex(), "deadbeef_hit": b"\xef\xbe\xad\xde" in b2 or b"\xde\xad\xbe\xef" in b2}
    db_window = text_bytes[0x7c8000 - text_va:0x7c8000 - text_va + 0x8000]
    neg["deadbeef_in_0x7c8000_0x7cffff"] = db_window.count(b"\xde\xad\xbe\xef") + db_window.count(b"\xef\xbe\xad\xde")

    # Function bodies.
    f9430 = detail_range(pe, md, 0x7c9430, 0x7c9600, 0x2000)
    fcd9f5 = detail_range(pe, md, 0x7cd9f5, 0x7cdb00, 0x2000)
    fcfb13 = detail_range(pe, md, 0x7cfb13, 0x7cfd00, 0x2000)
    fcda56 = detail_range(pe, md, 0x7cda56, 0x7cdb00, 0x2000)
    f8e17 = detail_range(pe, md, 0x7c8e17, 0x7c8e17 + 14, 14)
    dispatch = detail_range(pe, md, 0x7c9442, 0x7c9494, 0x80)

    def summarize_function(insns):
        return {
            "count": len(insns),
            "start": hx(insns[0].address) if insns else None,
            "ret": hx(insns[-1].address) if insns else None,
            "ret_sites": [hx(i.address) for i in insns if i.mnemonic in ("ret", "retf")],
            "prologue": [insn_json(i) for i in insns[:8]],
            "all": [insn_json(i) for i in insns],
            "calls": classify_e8(insns, pe),
        }

    funcs = {
        "0x7c9430": summarize_function(f9430),
        "0x7cd9f5": summarize_function(fcd9f5),
        "0x7cfb13": summarize_function(fcfb13),
        "0x7cda56": summarize_function(fcda56),
        "0x7c8e17": summarize_function(f8e17),
        "0x7c9442_dispatch": summarize_function(dispatch),
    }

    # Global writes after call 0x7c9430 in 0x7cd9f5.
    call_idx = next((n for n, i in enumerate(fcd9f5) if i.mnemonic == "call" and any(o.type == capstone.x86.X86_OP_IMM and o.imm == 0x7c9430 for o in i.operands)), None)
    after = fcd9f5[call_idx + 1:] if call_idx is not None else []
    global_writes = []
    for i in after:
        if i.mnemonic not in ("mov", "movsx", "movzx", "add", "or", "and", "xchg"):
            continue
        if len(i.operands) != 2:
            continue
        dst = i.operands[0]
        if dst.type == capstone.x86.X86_OP_MEM and 0 < dst.mem.disp < 0xffffffff:
            global_writes.append({
                "addr": hx(i.address), "insn": f"{i.mnemonic} {i.op_str}".strip(),
                "target_va": hx(dst.mem.disp), "section": section_of_va(pe, dst.mem.disp).Name.decode("latin1").rstrip("\x00") if section_of_va(pe, dst.mem.disp) else None,
                "value_from_eax": any(op.type == capstone.x86.X86_OP_REG and op.reg == capstone.x86.X86_REG_EAX for op in i.operands[1:]),
            })

    # 0x7cfb13 global reads and helper calls.
    global_reads = []
    for i in fcfb13:
        if len(i.operands) == 2 and i.operands[0].type == capstone.x86.X86_OP_REG and i.operands[0].reg == capstone.x86.X86_REG_EAX:
            src = i.operands[1]
            if src.type == capstone.x86.X86_OP_MEM and src.mem.base == 0 and src.mem.index == 0 and 0 < src.mem.disp < 0xffffffff:
                global_reads.append({"addr": hx(i.address), "insn": f"{i.mnemonic} {i.op_str}".strip(), "global_va": hx(src.mem.disp)})

    # 0x7cda56 indirect call and IAT test.
    indirect = []
    for i in fcda56:
        if i.mnemonic == "call" and i.operands and i.operands[0].type == capstone.x86.X86_OP_MEM:
            op = i.operands[0].mem
            if op.base == 0 and op.index == 0:
                indirect.append({
                    "addr": hx(i.address), "bytes": i.bytes.hex(), "text": f"{i.mnemonic} {i.op_str}".strip(),
                    "modrm": hx(i.bytes[1]) if len(i.bytes) > 1 else None,
                    "slot_va": hx(op.disp),
                    "slot_section": section_of_va(pe, op.disp).Name.decode("latin1").rstrip("\x00") if section_of_va(pe, op.disp) else None,
                })
    iat_ranges = []
    iat_slots = {}
    dll_ranges = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll.decode("latin1", "replace")
        addrs = []
        for imp in entry.imports:
            if imp.address:
                addrs.append(imp.address)
                iat_ranges.append(imp.address)
                if imp.name:
                    iat_slots[imp.address] = f"{dll}!{imp.name.decode('latin1', 'replace')}"
                elif imp.ordinal:
                    iat_slots[imp.address] = f"{dll}!#{imp.ordinal}"
        if addrs:
            dll_ranges[dll] = [hx(min(addrs)), hx(max(addrs))]
    iat_min = min(iat_ranges) if iat_ranges else None
    iat_max = max(iat_ranges) if iat_ranges else None
    for rec in indirect:
        slot = int(rec["slot_va"], 16)
        rec["in_import_address_table"] = slot in iat_slots
        rec["iat_symbol"] = iat_slots.get(slot)
        rec["iat_range"] = [hx(iat_min), hx(iat_max)] if iat_min is not None else None
        rec["iat_dll_ranges"] = dll_ranges

    # Full .text E8 direct-call site census, two independent methods.
    c9430 = []
    cd9f5 = []
    for off in range(0, len(text_bytes), 0x10000):
        blk = text_bytes[off:off + 0x10000]
        va0 = text_va + off
        for i in lite.disasm(blk, va0):
            if i.mnemonic != "call" or i.bytes[0] != 0xE8 or len(i.bytes) != 5:
                continue
            tgt = i.address + 5 + struct.unpack("<i", i.bytes[1:5])[0]
            if tgt == 0x7c9430:
                c9430.append(hx(i.address))
            elif tgt == 0x7cd9f5:
                cd9f5.append(hx(i.address))

    def raw_e8_sites(target):
        out = []
        # E8 rel32: rel32 = target - (site_va + 5); since site_va = text_va + p,
        # the encoded rel32 depends on p. Scan each 0xE8 byte and decode rel32.
        out = []
        pos = text_bytes.find(b"\xe8")
        while pos >= 0:
            if pos + 5 <= len(text_bytes):
                rel = struct.unpack("<i", text_bytes[pos + 1:pos + 5])[0]
                if text_va + pos + 5 + rel == target:
                    out.append(hx(text_va + pos))
            pos = text_bytes.find(b"\xe8", pos + 1)
        return out

    raw9430 = raw_e8_sites(0x7c9430)
    rawd9f5 = raw_e8_sites(0x7cd9f5)

    alloc_keywords = ("new", "malloc", "alloc", "heap", "operator")
    alloc_e8 = []
    for c in funcs["0x7c9430"]["calls"]:
        sym = iat_slots.get(int(c["target"], 16), "")
        if any(k in sym.lower() for k in alloc_keywords):
            alloc_e8.append({**c, "symbol": sym})
    push_params = [insn_json(i) for i in f9430 if i.mnemonic == "push"]

    def ret_sites_in(lo, hi):
        out = []
        block = read_at(pe, lo, hi - lo)
        pos = 0
        while True:
            p = block.find(b"\xc3", pos)
            if p < 0:
                break
            out.append(hx(lo + p))
            pos = p + 1
        return out

    for key, lo, hi in (("0x7c9430", 0x7c9430, 0x7c9470), ("0x7cd9f5", 0x7cd9f5, 0x7cda56), ("0x7cfb13", 0x7cfb13, 0x7cfd00), ("0x7cda56", 0x7cda56, 0x7cda6b), ("0x7c8e17", 0x7c8e17, 0x7c8e25)):
        funcs[key]["ret_sites_c3"] = ret_sites_in(lo, hi)

    evidence = {
        "task": "S508-R508-A",
        "input": {"path": EXE, "sha256": sha, "size": len(raw), "card": CARD},
        "pe": {
            "image_base": hx(image_base), "sections": sections,
            "text": {"va": hx(text_va), "virtual_size": hx(text.Misc_VirtualSize), "size_of_raw_data": hx(text.SizeOfRawData), "file_off": hx(text.PointerToRawData)},
            "iat": {"count": len(iat_ranges), "min": hx(iat_min) if iat_min else None, "max": hx(iat_max) if iat_max else None, "slots": {hx(k): v for k, v in iat_slots.items()}},
        },
        "anchors": anchors,
        "negative_controls": neg,
        "functions": funcs,
        "call_0x7c9430_push_params": push_params,
        "0x7cd9f5_global_writes_after_0x7c9430": global_writes,
        "0x7cfb13_global_reads": global_reads,
        "0x7cda56_indirect_calls": indirect,
        "e8_inbound": {
            "method_disasm_lite_64kb": {"0x7c9430": c9430, "0x7cd9f5": cd9f5},
            "method_raw_e8_rel32": {"0x7c9430": raw9430, "0x7cd9f5": rawd9f5},
            "counts": {"disasm_0x7c9430": len(c9430), "raw_0x7c9430": len(raw9430), "disasm_0x7cd9f5": len(cd9f5), "raw_0x7cd9f5": len(rawd9f5)},
            "differences": {
                "0x7c9430_disasm_only": sorted(set(c9430) - set(raw9430)),
                "0x7c9430_raw_only": sorted(set(raw9430) - set(c9430)),
                "0x7cd9f5_disasm_only": sorted(set(cd9f5) - set(rawd9f5)),
                "0x7cd9f5_raw_only": sorted(set(rawd9f5) - set(cd9f5)),
            },
        },
        "statistics": {
            "0x7c9430_e8_calls": len(funcs["0x7c9430"]["calls"]),
            "0x7c9430_alloc_class_e8_count": len(alloc_e8),
            "0x7cd9f5_e8_calls": len(funcs["0x7cd9f5"]["calls"]),
            "0x7cd9f5_global_write_sites": len(global_writes),
            "0x7cfb13_global_reads": len(global_reads),
            "0x7cfb13_e8_calls": len(funcs["0x7cfb13"]["calls"]),
            "0x7cda56_indirect_calls": len(indirect),
            "0x7e11ec_in_iat": any(r.get("in_import_address_table") for r in indirect),
            "0x7c8e17_instruction_count": len(funcs["0x7c8e17"]["all"]),
        },
        "self_test": {
            "positive": {
                "0x7c9430_e8_calls": len(funcs["0x7c9430"]["calls"]),
                "e8_inbound_0x7c9430_lite": len(c9430),
                "e8_inbound_0x7cd9f5_lite": len(cd9f5),
                "e8_inbound_0x7c9430_raw": len(raw9430),
                "e8_inbound_0x7cd9f5_raw": len(rawd9f5),
                "global_write_sites": len(global_writes),
                "global_reads": len(global_reads),
            },
            "negative": neg,
            "pass": (
                len(funcs["0x7c9430"]["calls"]) > 0 and len(raw9430) > 0 and len(rawd9f5) > 0
                and len(global_reads) > 0
                and all(not neg[k + s]["deadbeef_hit"] for k in TARGETS if k != "0x7e11ec" for s in ("+1", "+2"))
                and neg["deadbeef_in_0x7c8000_0x7cffff"] == 0
            ),
        },
    }

    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "evidence.json"), "w", encoding="utf-8") as f:
        json.dump(evidence, f, indent=2, ensure_ascii=False)
    with open(os.path.join(OUT, "raw_results.json"), "w", encoding="utf-8") as f:
        json.dump(evidence, f, indent=2, ensure_ascii=False)
    print(json.dumps({
        "sha256": sha, "size": len(raw), "image_base": hx(image_base),
        "anchors": anchors,
        "neg": neg,
        "stats": evidence["statistics"],
        "self_test": evidence["self_test"],
        "funcs": {k: {"count": v["count"], "ret": v["ret"], "prologue": v["prologue"], "calls": v["calls"], "last8": v["all"][-8:]} for k, v in funcs.items()},
        "push_params": push_params,
        "global_writes": global_writes,
        "global_reads": global_reads,
        "indirect": indirect,
        "e8_counts": evidence["e8_inbound"]["counts"],
        "e8_differences": evidence["e8_inbound"]["differences"],
        "iat_sample": {hx(k): v for k, v in list(iat_slots.items())[:12]},
        "output_files": ["evidence.json", "raw_results.json"],
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
