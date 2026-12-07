#!/usr/bin/env python3
"""S511-R511-B one-shot static forensic collector.

Only static analysis of gamemd.exe. No process launch, no injection.
All results are written in one run to raw_results.json next to this file.
"""
import hashlib
import json
import os
import struct
import sys
import collections

try:
    import pefile
    import capstone
except Exception as exc:
    sys.stderr.write("dependency error: %s\n" % exc)
    raise

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(BASE))
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT_RAW = os.path.join(BASE, "raw_results.json")

TARGETS = {
    "func_4f4480": 0x004F4480,
    "func_6d3d10": 0x006D3D10,
    "g_88731c": 0x0088731C,
    "g_887324": 0x00887324,
    "g_8872fc": 0x008872FC,
    "g_88732c": 0x0088732C,
}

MD_DETAIL = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD_DETAIL.detail = True
MD_LITE = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD_LITE.detail = False
MD_LITE.skipdata = True


def hx(value):
    return "0x%08X" % (value & 0xFFFFFFFF)


def bytes_hex(data):
    return " ".join("%02X" % b for b in data)


def rva_to_off(pe, rva):
    return pe.get_offset_from_rva(rva)


def map_va(pe, va):
    base = pe.OPTIONAL_HEADER.ImageBase
    rva = va - base
    for sec in pe.sections:
        start = sec.VirtualAddress
        end = start + max(sec.Misc_VirtualSize, sec.SizeOfRawData)
        if start <= rva < end:
            off = rva - start + sec.PointerToRawData
            in_raw = rva - start < sec.SizeOfRawData
            return {
                "va": hx(va),
                "rva": hx(rva),
                "section": sec.Name.decode("latin-1").rstrip("\x00"),
                "section_rva": hx(start),
                "section_vsize": hx(sec.Misc_VirtualSize),
                "section_rawsize": hx(sec.SizeOfRawData),
                "offset": hx(off),
                "in_raw_data": bool(in_raw),
                "offset_delta_from_raw_start": int(rva - start),
                "bytes_at_va": bytes_hex(pe.__data__[off:off + 16]) if in_raw else "",
            }
    return {
        "va": hx(va), "rva": hx(rva), "section": None,
        "offset": None, "in_raw_data": False, "bytes_at_va": "",
    }


def disasm_range(data, off, start_va, size, detail=True):
    md = MD_DETAIL if detail else MD_LITE
    code = data[off:off + size]
    out = []
    for insn in md.disasm(code, start_va):
        rec = {
            "addr": hx(insn.address),
            "bytes": insn.bytes.hex(" ").upper(),
            "mnemonic": insn.mnemonic,
            "op_str": insn.op_str,
        }
        if detail:
            rec["groups"] = [insn.group_name(g) for g in insn.groups]
            rec["operands"] = []
            for op in insn.operands:
                od = {"type": op.type}
                if op.type == capstone.x86.X86_OP_REG:
                    od["reg"] = insn.reg_name(op.reg)
                elif op.type == capstone.x86.X86_OP_IMM:
                    od["imm"] = hx(op.imm)
                elif op.type == capstone.x86.X86_OP_MEM:
                    od["mem"] = {
                        "base": insn.reg_name(op.mem.base) if op.mem.base else None,
                        "index": insn.reg_name(op.mem.index) if op.mem.index else None,
                        "scale": op.mem.scale,
                        "disp": hx(op.mem.disp),
                    }
                rec["operands"].append(od)
        out.append(rec)
    return out


def find_func_end(insns, start_va, max_insns=20000):
    """Conservative linear end: first ret after at least 200 bytes, else last observed ret."""
    rets = []
    for idx, ins in enumerate(insns):
        addr = int(ins["addr"], 16)
        if ins["mnemonic"].startswith("ret") and addr > start_va + 200:
            rets.append((idx, addr))
    if not rets:
        # fallback: first int3 / ret regardless of distance
        for idx, ins in enumerate(insns):
            if ins["mnemonic"] in ("ret", "retf", "int3"):
                return ins["addr"], idx + 1
        return insns[-1]["addr"] if insns else hx(start_va), len(insns)
    idx, addr = rets[0]
    return hx(addr), idx + 1


def insn_is_call_to(ins, target):
    if ins["mnemonic"] != "call":
        return False
    ops = ins.get("operands", [])
    return bool(ops) and ops[0].get("imm") == hx(target)


def push_imm(ins):
    if ins["mnemonic"] != "push":
        return None
    ops = ins.get("operands", [])
    if not ops:
        return None
    if ops[0].get("type") == capstone.x86.X86_OP_IMM:
        return int(ops[0]["imm"], 16)
    return None


def mem_is_esp_disp(ins, disp):
    for op in ins.get("operands", []):
        if op.get("type") == capstone.x86.X86_OP_MEM:
            m = op.get("mem", {})
            if m.get("base") == "esp" and m.get("index") is None and int(m["disp"], 16) == disp:
                return True
    return False


def collect_callsites(insns, target):
    sites = []
    for idx, ins in enumerate(insns):
        if insn_is_call_to(ins, target):
            window = insns[max(0, idx - 8):idx + 2]
            pushes = []
            for w in window:
                imm = push_imm(w)
                if imm is not None:
                    pushes.append({"addr": w["addr"], "text": w["mnemonic"] + " " + w["op_str"], "imm": hx(imm)})
            ecx = []
            for w in window:
                if w["mnemonic"] == "mov" and w["op_str"].startswith("ecx,"):
                    ecx.append({"addr": w["addr"], "text": w["mnemonic"] + " " + w["op_str"]})
            sites.append({
                "call_addr": ins["addr"],
                "bytes": ins["bytes"],
                "preceding_pushes_in_8": pushes,
                "preceding_ecx_loads_in_8": ecx,
                "window_text": [w["mnemonic"] + " " + w["op_str"] for w in window],
            })
    return sites


def analyze_callee(insns):
    refs = []
    for idx, ins in enumerate(insns):
        if mem_is_esp_disp(ins, 0x110):
            window = insns[max(0, idx - 2):min(len(insns), idx + 5)]
            refs.append({
                "addr": ins["addr"],
                "text": ins["mnemonic"] + " " + ins["op_str"],
                "nearby": [{"addr": w["addr"], "text": w["mnemonic"] + " " + w["op_str"]} for w in window],
            })
    # cmp/jcc pairs near refs
    branches = []
    for idx, ins in enumerate(insns):
        if ins["mnemonic"] in ("cmp", "test"):
            window = insns[idx:min(len(insns), idx + 3)]
            if any(mem_is_esp_disp(w, 0x110) for w in window):
                jcc = None
                for w in window[1:]:
                    if w["mnemonic"].startswith("j") and w["mnemonic"] != "jmp":
                        jcc = w
                        break
                if jcc:
                    branches.append({
                        "cmp_addr": ins["addr"],
                        "cmp_text": ins["mnemonic"] + " " + ins["op_str"],
                        "jcc_addr": jcc["addr"],
                        "jcc": jcc["mnemonic"],
                        "jcc_text": jcc["mnemonic"] + " " + jcc["op_str"],
                        "dest": jcc["op_str"],
                        "depends_on_esp_110": True,
                    })
    redefined = []
    for ins in insns:
        ops = ins.get("operands", [])
        if not ops:
            continue
        dst = ops[0]
        if mem_is_esp_disp(ins, 0x110) and ins["mnemonic"] in ("mov", "xor", "add", "sub", "inc", "dec", "pop"):
            redefined.append({"addr": ins["addr"], "text": ins["mnemonic"] + " " + ins["op_str"]})
    return {
        "esp_110_refs": refs,
        "branches": branches,
        "redefinitions": redefined,
    }


def analyze_globals(insns, globals_set):
    hits = []
    for ins in insns:
        for op in ins.get("operands", []):
            if op.get("type") == capstone.x86.X86_OP_MEM:
                d = op.get("mem", {}).get("disp")
                if d is not None and (int(d, 16) in globals_set):
                    hits.append({
                        "addr": ins["addr"],
                        "text": ins["mnemonic"] + " " + ins["op_str"],
                        "global": hx(int(d, 16)),
                        "operands": ins.get("operands", []),
                    })
                    break
    return hits


def e8_scan(data, pe, targets):
    """Pure byte E8 rel32 scan over all executable raw sections."""
    out = {hx(t): [] for t in targets}
    base = pe.OPTIONAL_HEADER.ImageBase
    for sec in pe.sections:
        if not (sec.Characteristics & 0x20000000):
            continue
        raw = data[sec.PointerToRawData:sec.PointerToRawData + sec.SizeOfRawData]
        va_start = base + sec.VirtualAddress
        for i in range(len(raw) - 4):
            if raw[i] != 0xE8:
                continue
            rel = struct.unpack_from("<i", raw, i + 1)[0]
            dest = (va_start + i + 5 + rel) & 0xFFFFFFFF
            key = hx(dest)
            if key in out:
                out[key].append({
                    "from_va": hx(va_start + i),
                    "section": sec.Name.decode("latin-1").rstrip("\x00"),
                    "rel32": rel,
                })
    return out


def lite_scan_globals(data, pe, globals_set):
    """64KB chunked scan over executable sections.

    Capstone with detail=False cannot expose operands, so the global-address
    hit is resolved from the encoded immediate/displacement bytes first, then
    only the candidate address is disassembled with detail enabled. No full
    .text detail disassembly is created.
    """
    hits = collections.defaultdict(list)
    chunk_aligned = 0
    base = pe.OPTIONAL_HEADER.ImageBase
    targets = sorted(globals_set)
    targets_le = set(struct.pack("<I", v) for v in targets)
    # Opcode families that can carry a 32-bit immediate displacement in x86-32:
    # A0-A3 moffs, 05/0D/15/1D/25/2D/35/3D accum imm, and Group-5 modrm=101
    # (FF /2=/3 call, FE /4=/5 inc/dec, F7 /0=/1=/2=/3=/4=/5=/6=/7, 8F /0),
    # plus common 81/83 group and C7 mov with modrm=10x/11x.
    group_modrm = {
        0xF7, 0xFE, 0xFF, 0x8F,  # /digit with disp32
        0x81, 0xC7,             # imm32 with disp32
    }
    group5_digits = {0x8F: {0}, 0xF7: set(range(8)), 0xFE: {4, 5}, 0xFF: set(range(8))}
    accum_imm = {0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D}

    for sec in pe.sections:
        if not (sec.Characteristics & 0x20000000):
            continue
        start = sec.PointerToRawData
        size = sec.SizeOfRawData
        va_start = base + sec.VirtualAddress
        raw = data[start:start + size]
        for off in range(0, size, 65536):
            chunk_aligned += 1
            lo = off
            hi = min(off + 65536, size)
            chunk = raw[lo:hi]
            # prefilter every 4-byte window for a target address
            for i in range(len(chunk) - 3):
                if chunk[i:i + 4] not in targets_le:
                    continue
                abs_off = lo + i
                va = va_start + abs_off
                # candidate instruction heads within 8 bytes before the disp
                for back in range(0, 9):
                    h = abs_off - back
                    if h < lo:
                        continue
                    if h > hi - 1:
                        continue
                    op = chunk[h - lo]
                    disp_off = None
                    if 0xA0 <= op <= 0xA3:
                        disp_off = h - lo + 1
                    elif op in accum_imm:
                        disp_off = h - lo + 1
                    elif op in group_modrm or (op in (0x80, 0x82, 0x83, 0xC6)):
                        if h - lo + 1 < len(chunk):
                            modrm = chunk[h - lo + 1]
                            mod = modrm >> 6
                            dig = (modrm >> 3) & 7
                            if mod == 2 or (mod == 0 and (modrm & 7) == 5):
                                if op in group5_digits:
                                    if dig not in group5_digits[op]:
                                        continue
                                if op in group_modrm or op in (0x80, 0x82, 0x83, 0xC6):
                                    disp_off = h - lo + 2
                    if disp_off is None or disp_off != (i):
                        continue
                    # decode this single candidate with detail for trustworthy text
                    for insn in MD_DETAIL.disasm(chunk[h - lo:h - lo + 12], va_start + h, count=1):
                        for operand in insn.operands:
                            if operand.type == capstone.x86.X86_OP_MEM:
                                d = operand.mem.disp
                                if operand.mem.base == 0 and operand.mem.index == 0 and d in globals_set:
                                    hits[hx(d)].append({
                                        "addr": hx(insn.address),
                                        "text": insn.mnemonic + " " + insn.op_str,
                                    })
                                    break
    return dict(hits), chunk_aligned


def negative_controls(data, pe):
    """Off-by-one/two anchors and deadbeef pattern must score zero."""
    results = {}
    base = pe.OPTIONAL_HEADER.ImageBase
    for name, va in TARGETS.items():
        rva = va - base
        off = rva_to_off(pe, rva)
        results[name] = {
            "exact": bytes_hex(data[off:off + 4]),
            "plus1": bytes_hex(data[off + 1:off + 5]),
            "plus2": bytes_hex(data[off + 2:off + 6]),
            "deadbeef_present_within_16": "DE AD BE EF" in bytes_hex(data[max(0, off - 8):off + 16]),
        }
    # E8 scans to wrong anchors should be zero for exact target set
    wrong = {}
    for delta in (1, 2, 0xDEADBEEF):
        tgt = (0x006D3D10 + delta) & 0xFFFFFFFF
        wrong["6d3d10_plus_%s" % str(delta)] = len(e8_scan(data, pe, [tgt]).get(hx(tgt), []))
    return {"anchors": results, "wrong_anchor_e8_counts": wrong}


def main():
    with open(EXE, "rb") as fh:
        data = fh.read()
    pe = pefile.PE(data=data, fast_load=False)
    base = pe.OPTIONAL_HEADER.ImageBase

    report = {}
    report["sha256"] = hashlib.sha256(data).hexdigest()
    report["size"] = len(data)
    report["image_base"] = hx(base)
    report["sections"] = []
    for sec in pe.sections:
        report["sections"].append({
            "name": sec.Name.decode("latin-1").rstrip("\x00"),
            "vsize": hx(sec.Misc_VirtualSize),
            "va": hx(base + sec.VirtualAddress),
            "rawsize": hx(sec.SizeOfRawData),
            "rawptr": hx(sec.PointerToRawData),
            "characteristics": hx(sec.Characteristics),
        })
    report["target_mapping"] = {name: map_va(pe, va) for name, va in TARGETS.items()}

    globals_set = {TARGETS[k] for k in ("g_88731c", "g_887324", "g_8872fc", "g_88732c")}

    # --- caller function 0x4f4480 ---
    off = rva_to_off(pe, TARGETS["func_4f4480"] - base)
    body = disasm_range(data, off, TARGETS["func_4f4480"], 0x4000, detail=True)
    func_end, end_idx = find_func_end(body, TARGETS["func_4f4480"])
    body = body[:end_idx]
    report["func_4f4480"] = {
        "entry": hx(TARGETS["func_4f4480"]),
        "end": func_end,
        "instruction_count": len(body),
        "calls_to_6d3d10": collect_callsites(body, TARGETS["func_6d3d10"]),
        "all_instructions": body,
    }

    # --- callee 0x6d3d10 ---
    off = rva_to_off(pe, TARGETS["func_6d3d10"] - base)
    cal_all = disasm_range(data, off, TARGETS["func_6d3d10"], 0x4000, detail=True)
    cal_end, cal_idx = find_func_end(cal_all, TARGETS["func_6d3d10"])
    cal = cal_all[:cal_idx]
    cal_analysis = analyze_callee(cal)
    report["func_6d3d10"] = {
        "entry": hx(TARGETS["func_6d3d10"]),
        "end": cal_end,
        "instruction_count": len(cal),
        "esp_110_analysis": cal_analysis,
        "global_hits_in_callee": analyze_globals(cal, globals_set),
        "all_instructions": cal,
    }

    # --- focused 0x6d4050..0x6d4080 with context expansion ---
    off = rva_to_off(pe, 0x006D4050 - base)
    focus = disasm_range(data, off, 0x006D4050, 0x30, detail=True)
    off2 = rva_to_off(pe, 0x006D4020 - base)
    focus_wide = disasm_range(data, off2, 0x006D4020, 0x90, detail=True)
    report["global_exchange_focus"] = {
        "range_4050_4080": focus,
        "range_4020_40b0": focus_wide,
        "global_hits_focus": analyze_globals(focus_wide, globals_set),
    }

    # --- full .text lite scan + E8 inbound graph ---
    scan_hits, chunk_count = lite_scan_globals(data, pe, globals_set)
    e8 = e8_scan(data, pe, [TARGETS["func_4f4480"], TARGETS["func_6d3d10"]])
    inbound_4480 = e8[hx(TARGETS["func_4f4480"])]
    inbound_6d = e8[hx(TARGETS["func_6d3d10"])]
    set_4480 = {s["from_va"] for s in inbound_4480}
    set_6d = {s["from_va"] for s in inbound_6d}
    intersect = sorted(set_4480 & set_6d)
    report["global_text_scan"] = {
        "chunk_count_64kb": chunk_count,
        "hits_by_global": scan_hits,
    }
    report["e8_inbound"] = {
        "4f4480": inbound_4480,
        "6d3d10": inbound_6d,
        "counts": {"4f4480": len(inbound_4480), "6d3d10": len(inbound_6d)},
        "direct_sites_intersection": intersect,
    }

    # --- caller chain: who calls the inbound sites' containing functions ---
    # Build a coarse function-entry map from lite disasm starts after int3/ret.
    func_entries = set()
    for sec in pe.sections:
        if not (sec.Characteristics & 0x20000000):
            continue
        start = sec.PointerToRawData
        va_start = base + sec.VirtualAddress
        for off in range(0, sec.SizeOfRawData, 65536):
            chunk = data[start + off:start + min(off + 65536, sec.SizeOfRawData)]
            for insn in MD_LITE.disasm(chunk, va_start + off):
                func_entries.add(insn.address)
    inbound_va_set = set_4480
    enclosing = {}
    for site_va in inbound_va_set:
        candidates = [x for x in func_entries if x <= int(site_va, 16)]
        enclosing[site_va] = max(candidates) if candidates else None
    # E8 inbound to each enclosing function entry
    chain = {}
    for site_va, entry in enclosing.items():
        if entry is None:
            chain[site_va] = {"enclosing_entry": None, "callers": []}
            continue
        callers = e8_scan(data, pe, [entry]).get(hx(entry), [])
        chain[site_va] = {
            "enclosing_entry": hx(entry),
            "callers": callers,
        }
    report["caller_chain"] = chain

    # --- positive/negative controls ---
    neg = negative_controls(data, pe)
    pos = {
        "func_4f4480_instruction_count": len(body),
        "three_push_sites": len(report["func_4f4480"]["calls_to_6d3d10"]),
        "esp_110_branch_count": len(cal_analysis["branches"]),
        "e8_inbound_6d3d10_count": len(inbound_6d),
        "e8_inbound_4f4480_count": len(inbound_4480),
    }
    report["controls"] = {"positive": pos, "negative": neg}

    # --- determinism digest ---
    report["digest"] = hashlib.sha256(json.dumps(report, sort_keys=True).encode()).hexdigest()

    with open(OUT_RAW, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)

    # concise stdout summary
    print("S511-R511-B forensic complete")
    print("sha256=%s size=%d base=%s" % (report["sha256"], report["size"], report["image_base"]))
    print("sections=%s" % ",".join(s["name"] for s in report["sections"]))
    print("func_4f4480: end=%s insns=%d calls_to_6d3d10=%d" % (func_end, len(body), len(report["func_4f4480"]["calls_to_6d3d10"])))
    for c in report["func_4f4480"]["calls_to_6d3d10"]:
        print("  call=%s pushes=%s" % (c["call_addr"], [p["text"] for p in c["preceding_pushes_in_8"]]))
    print("func_6d3d10: end=%s insns=%d esp110_refs=%d branches=%d redefs=%d" % (
        cal_end, len(cal), len(cal_analysis["esp_110_refs"]), len(cal_analysis["branches"]), len(cal_analysis["redefinitions"])))
    print("e8 inbound 4f4480=%d 6d3d10=%d intersect=%s" % (len(inbound_4480), len(inbound_6d), intersect))
    print("global scan chunks=%d hits=%s" % (chunk_count, {k: len(v) for k, v in scan_hits.items()}))
    print("controls positive=%s" % json.dumps(pos))
    print("controls negative wrong=%s" % json.dumps(neg["wrong_anchor_e8_counts"]))
    print("digest=%s" % report["digest"])
    print("raw=%s" % OUT_RAW)


if __name__ == "__main__":
    main()
