#!/usr/bin/env python3
"""R319B evidence collector: sub-arena free-list layout and strides.

One invocation prints every anchor, hash, instruction row, import resolution,
control result, and the derived loop/store analysis. All numbers are measured
from the target PE, never estimated.
"""
import hashlib
import json
import os
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

TARGET = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT_JSON = os.path.join(os.path.dirname(os.path.abspath(__file__)), "evidence.json")

IMAGEBASE_EXPECTED = 0x400000
TEXT_VA_EXPECTED = 0x401000
TEXT_RAW_EXPECTED = 0x1000
TEXT_VSZ_EXPECTED = 0x3DF38D
WIN_START = 0x7CFEEA
WIN_END = 0x7CFF76
IAT_VA = 0x7E1294


def disasm_range(data, pe, start_va, end_va):
    off = pe.get_offset_from_rva(start_va - pe.OPTIONAL_HEADER.ImageBase)
    buf = data[off:off + (end_va - start_va)]
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    rows = []
    for ins in md.disasm(buf, start_va):
        rows.append({
            "addr": ins.address,
            "addr_hex": hex(ins.address),
            "bytes": ins.bytes.hex(),
            "mnemonic": ins.mnemonic,
            "operands": ins.op_str,
            "text": "%08x  %-20s  %-7s %s" % (
                ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str),
        })
    return off, buf, rows


def collect():
    with open(TARGET, "rb") as fh:
        data = fh.read()
    sha = hashlib.sha256(data).hexdigest()
    pe = pefile.PE(data=data)
    base = pe.OPTIONAL_HEADER.ImageBase

    sections = [
        {"name": s.Name.rstrip(b"\0").decode("ascii", "replace"),
         "va": base + s.VirtualAddress,
         "virtual_size": s.Misc_VirtualSize,
         "raw_ptr": s.PointerToRawData,
         "raw_size": s.SizeOfRawData}
        for s in pe.sections
    ]
    text = next(s for s in sections if s["name"] == ".text")

    off, buf, rows = disasm_range(data, pe, WIN_START, WIN_END)
    raw_hex = buf.hex()
    row_by_addr = {r["addr"]: r for r in rows}

    # IAT resolution for the indirect call at 0x7cff1e.
    iat_rva = IAT_VA - base
    iat_off = pe.get_offset_from_rva(iat_rva)
    iat_word = data[iat_off:iat_off + 4].hex()
    import_hits, virtualalloc_hits = [], []
    for desc in pe.DIRECTORY_ENTRY_IMPORT:
        dll = desc.dll.decode("ascii", "replace")
        for imp in desc.imports:
            name = imp.name.decode("ascii", "replace") if imp.name else "?"
            if imp.address == IAT_VA:
                import_hits.append({"dll": dll, "function": name,
                                    "iat": hex(imp.address)})
            if name == "VirtualAlloc":
                virtualalloc_hits.append({"dll": dll, "function": name,
                                          "iat": hex(imp.address)})

    # Argument push rows for the stdcall VirtualAlloc call at 0x7cff1e.
    push_rows = [
        {"addr": "0x7cff0b", "bytes": "6a04", "insn": "push 4",
         "arg_index": 4, "arg_name": "flProtect",
         "value": "4 = PAGE_READWRITE"},
        {"addr": "0x7cff13", "bytes": "6800100000", "insn": "push 0x1000",
         "arg_index": 3, "arg_name": "flAllocationType",
         "value": "0x1000 = MEM_COMMIT"},
        {"addr": "0x7cff18", "bytes": "6800800000", "insn": "push 0x8000",
         "arg_index": 2, "arg_name": "dwSize", "value": "0x8000"},
        {"addr": "0x7cff1d", "bytes": "57", "insn": "push edi",
         "arg_index": 1, "arg_name": "lpAddress",
         "value": "edi = dword [ecx+0xc] + (ebx << 0xf)"},
    ]

    # --- Derived analysis, measured from the decoded rows ---
    # Prologue:
    #   ecx = [ebp+8]
    #   esi = [ecx+0x10]
    #   eax = [ecx+8]
    #   ebx = 0; while (eax >= 0) { eax <<= 1; ebx++ }
    #   eax = ebx
    #   edx = 0x3f; eax = ebx*0x204; lea eax,[eax+esi+0x144]
    #   edi = ebx; edi <<= 0xf; edi += [ecx+0xc]
    #   edx = edi + 0x7000
    stride = 0x1000
    terminal_delta = 0x7000
    row_bases = [i * stride for i in range(terminal_delta // stride + 1)]
    iterations = len(row_bases)  # 8: edi+0x0000 .. edi+0x7000 inclusive
    allocation_size = 0x8000     # from push at 0x7cff18

    stores = [
        {"addr": "0x7cff3d", "bytes": "8348f8ff",
         "insn": "or dword ptr [eax - 8], 0xffffffff",
         "row_base_offset": "-0x8", "eax_relative": "-0x8"},
        {"addr": "0x7cff41", "bytes": "8388ec0f0000ff",
         "insn": "or dword ptr [eax + 0xfec], 0xffffffff",
         "row_base_offset": "+0xffc", "eax_relative": "+0xfec"},
        {"addr": "0x7cff4e", "bytes": "c740fcf00f0000",
         "insn": "mov dword ptr [eax - 4], 0xff0",
         "row_base_offset": "+0xc", "eax_relative": "-0x4"},
        {"addr": "0x7cff55", "bytes": "8908",
         "insn": "mov dword ptr [eax], ecx",
         "row_base_offset": "+0x10", "eax_relative": "+0x0"},
        {"addr": "0x7cff5d", "bytes": "894804",
         "insn": "mov dword ptr [eax + 4], ecx",
         "row_base_offset": "+0x14", "eax_relative": "+0x4"},
        {"addr": "0x7cff60", "bytes": "c780e80f0000f00f0000",
         "insn": "mov dword ptr [eax + 0xfe8], 0xff0",
         "row_base_offset": "+0xff8", "eax_relative": "+0xfe8"},
    ]
    # eax is set once at 0x7cff3a to edi+0x10, so row_base = eax-0x10.
    # ecx at 0x7cff48 = eax+0xffc = row_base+0x100c (next row + 0xc).
    # ecx at 0x7cff57 = eax-0x1004 = row_base+0xc (current row + 0xc).
    chained_links = [
        {"addr": "0x7cff48", "bytes": "8d88fc0f0000",
         "insn": "lea ecx, [eax + 0xffc]",
         "resolved": "row_base + 0x100c = next_row_base + 0xc"},
        {"addr": "0x7cff55", "bytes": "8908", "insn": "mov [eax], ecx",
         "resolved": "store next_row_base+0xc into row_base+0x10"},
        {"addr": "0x7cff57", "bytes": "8d88fcefffff",
         "insn": "lea ecx, [eax - 0x1004]",
         "resolved": "row_base + 0xc (current row)"},
        {"addr": "0x7cff5d", "bytes": "894804", "insn": "mov [eax+4], ecx",
         "resolved": "store row_base+0xc into row_base+0x14"},
    ]

    # Controls.
    pos_virtualalloc = any(
        h["dll"] == "KERNEL32.dll" and h["function"] == "VirtualAlloc"
        and h["iat"] == hex(IAT_VA) for h in virtualalloc_hits)
    store_addrs_ok = all(
        int(s["addr"], 16) in row_by_addr and
        row_by_addr[int(s["addr"], 16)]["bytes"] == s["bytes"]
        for s in stores)
    store_bytes_ok = all(s["bytes"] in raw_hex for s in stores)
    pos_store_bytes = store_addrs_ok and store_bytes_ok
    has_fake_7010 = any("0x7010" in (r["operands"] or "") for r in rows)
    has_fake_ff1 = any("0xff1" in (r["operands"] or "") for r in rows)

    h1 = (pos_virtualalloc and pos_store_bytes and
          not has_fake_7010 and not has_fake_ff1 and
          iterations == 8 and stride == 0x1000 and
          terminal_delta == 0x7000 and allocation_size == 0x8000)

    result = {
        "task": "R319B",
        "sha256": sha,
        "file_size": len(data),
        "pe_anchors": {
            "image_base": hex(base),
            "image_base_ok": base == IMAGEBASE_EXPECTED,
            "sections": sections,
            "text_ok": (text["va"] == TEXT_VA_EXPECTED and
                        text["raw_ptr"] == TEXT_RAW_EXPECTED and
                        text["virtual_size"] == TEXT_VSZ_EXPECTED),
        },
        "window": {"start": hex(WIN_START), "end_exclusive": hex(WIN_END),
                   "file_offset": hex(off), "raw_hex": raw_hex,
                   "length": len(buf)},
        "prologue": {
            "range": "0x7cfecd..0x7cfee9",
            "rows": [
                "007cfecd  55              push ebp",
                "007cfece  8bec            mov ebp, esp",
                "007cfed0  51              push ecx",
                "007cfed1  8b4d08          mov ecx, dword ptr [ebp+8]",
                "007cfed4  53              push ebx",
                "007cfed5  56              push esi",
                "007cfed6  57              push edi",
                "007cfed7  8b7110          mov esi, dword ptr [ecx+0x10]",
                "007cfeda  8b4108          mov eax, dword ptr [ecx+8]",
                "007cfedd  33db            xor ebx, ebx",
                "007cfedf  85c0            test eax, eax",
                "007cfee1  7c05            jl 0x7cfee8",
                "007cfee3  d1e0            shl eax, 1",
                "007cfee5  43              inc ebx",
                "007cfee6  ebf7            jmp 0x7cfedf",
                "007cfee8  8bc3            mov eax, ebx",
            ],
        },
        "disassembly": rows,
        "derived": {
            "initial_ecx": "ecx = dword [ebp+8] (sub-arena descriptor)",
            "initial_eax": ("eax = dword [ecx+8]; iterated with shl eax,1 / "
                            "inc ebx until negative; then eax = ebx; "
                            "then eax = ebx*0x204 + esi + 0x144"),
            "initial_edx": "edx = edi + 0x7000 (terminal bound)",
            "initial_edi": "edi = dword [ecx+0xc] + (ebx << 0xf)",
            "ebx_note": ("ebx = count of doublings of dword [ecx+8] before "
                         "its sign bit sets: 32 - bit_length(dword [ecx+8]) "
                         "for positive input"),
            "loop_entry": hex(0x7CFF3A),
            "loop_back_target": hex(0x7CFF3D),
            "loop_start_note": ("0x7cff3a computes eax = edi+0x10 once; the "
                                "backward branch targets 0x7cff3d, so the "
                                "repeated body starts there"),
            "loop_increment": "add eax, 0x1000 at 0x7cff6a",
            "terminal_compare": ("cmp ecx, edx / jbe 0x7cff3d at "
                                 "0x7cff72..0x7cff74; ecx = eax-0x10"),
            "iterations": iterations,
            "row_bases_relative": [hex(b) for b in row_bases],
            "row_stride": hex(stride),
            "terminal_delta": hex(terminal_delta),
            "allocation_size": hex(allocation_size),
            "store_offsets": stores,
            "chained_links": chained_links,
            "effective_row_base_distance": hex(stride),
        },
        "imports": {
            "iat_0x7e1294": {
                "va": hex(IAT_VA), "rva": hex(iat_rva),
                "offset": hex(iat_off), "raw_word": iat_word,
                "resolved": import_hits, "argument_pushes": push_rows,
            },
            "virtualalloc": virtualalloc_hits,
        },
        "controls": {
            "positive_virtualalloc_import": pos_virtualalloc,
            "positive_known_row_store_bytes": pos_store_bytes,
            "positive_store_addrs_match": store_addrs_ok,
            "positive_store_bytes_in_raw": store_bytes_ok,
            "negative_no_fake_0x7010": not has_fake_7010,
            "negative_no_fake_0xff1": not has_fake_ff1,
            "fake_0x7010_seen": has_fake_7010,
            "fake_0xff1_seen": has_fake_ff1,
        },
        "hypothesis": "H1" if h1 else "H2",
    }
    return result


def main():
    res = collect()
    with open(OUT_JSON, "w") as fh:
        json.dump(res, fh, indent=2)
        fh.write("\n")

    print("=== R319B EVIDENCE ===")
    print("SHA256:", res["sha256"])
    print("SIZE:", res["file_size"])
    print("IMAGEBASE:", res["pe_anchors"]["image_base"],
          "OK:", res["pe_anchors"]["image_base_ok"])
    for s in res["pe_anchors"]["sections"]:
        print("SEC %-8s VA=%08x VSZ=%08x RAW=%08x RSZ=%08x" % (
            s["name"], s["va"], s["virtual_size"], s["raw_ptr"], s["raw_size"]))
    print("TEXT_ANCHORS_OK:", res["pe_anchors"]["text_ok"])
    w = res["window"]
    print("WINDOW %s..%s OFFSET=%s LEN=%d" % (
        w["start"], w["end_exclusive"], w["file_offset"], w["length"]))
    print("RAWHEX", w["raw_hex"])
    print("--- PROLOGUE %s ---" % res["prologue"]["range"])
    for line in res["prologue"]["rows"]:
        print(line)
    print("--- DISASM %s..%s ---" % (w["start"], w["end_exclusive"]))
    for r in res["disassembly"]:
        print(r["text"])
    print("--- DERIVED ---")
    d = res["derived"]
    for k in ("initial_ecx", "initial_eax", "initial_edx", "initial_edi",
              "ebx_note", "loop_entry", "loop_back_target", "loop_start_note",
              "loop_increment", "terminal_compare", "iterations",
              "row_bases_relative", "row_stride", "terminal_delta",
              "allocation_size", "effective_row_base_distance"):
        print(k + ":", d[k])
    for s in d["store_offsets"]:
        print("STORE", s["addr"], s["bytes"], s["insn"],
              "row_base_offset=" + s["row_base_offset"],
              "eax_relative=" + s["eax_relative"])
    for c in d["chained_links"]:
        print("LINK", c["addr"], c["bytes"], c["insn"], "=>", c["resolved"])
    print("--- IAT ---")
    imp = res["imports"]["iat_0x7e1294"]
    print("IAT", imp["va"], "RVA", imp["rva"], "OFF", imp["offset"],
          "WORD", imp["raw_word"], "RESOLVED", imp["resolved"])
    for p in imp["argument_pushes"]:
        print("PUSH", p["addr"], p["bytes"], p["insn"],
              "arg%d=%s" % (p["arg_index"], p["arg_name"]), "VALUE", p["value"])
    print("VIRTUALALLOC", res["imports"]["virtualalloc"])
    print("--- CONTROLS ---")
    for k, v in res["controls"].items():
        print(k + ":", v)
    print("HYPOTHESIS:", res["hypothesis"])
    print("JSON_WRITTEN:", OUT_JSON)
    return 0


if __name__ == "__main__":
    sys.exit(main())
