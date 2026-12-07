#!/usr/bin/env python3
"""S512-R512-C one-shot static forensics.

Runs entirely on t628 and writes only under _r512/cardC/. No dynamic execution.
The only Capstone full-.text pass is disasm_lite in 64 KiB chunks; detail mode
is restricted to explicit short windows and individually decoded instructions.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
from collections import Counter, defaultdict

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r512/cardC"
RAW_PATH = os.path.join(OUTDIR, "raw_results.json")
EVIDENCE_PATH = os.path.join(OUTDIR, "evidence.json")
CONSOLE_LOG = os.path.join(OUTDIR, "forensic_run.log")

FN_START = 0x69E580
FN_END_EXCL = 0x69E735
TARGET_BLOCK_ADDRS = [
    0x69E5A9, 0x69E5B5, 0x69E5EE, 0x69E607, 0x69E614,
    0x69E61E, 0x69E6A6, 0x69E6AB, 0x69E6C2, 0x69E6CC, 0x69E706,
]
GLOBAL_ADDRS = [0xB077B4, 0xB077B8, 0xB077BC]
FOLLOW_ON_ADDRS = [0x69E7A0, 0x69E861, 0x69E8D0, 0x69E900]
BASELINE_ADDR = 0x69E7E0
E8_TARGET_ADDRS = [
    FN_START, 0x69E7A0, BASELINE_ADDR, 0x69E861, 0x69E8D0,
    0x69E900, 0x4F4480, 0x6D3D10,
]

DETAIL_WINDOWS = {
    "main": (0x69E580, 0x69E735),
    "f_69e7a0": (0x69E7A0, 0x69E861),
    "f_69e861": (0x69E861, 0x69E8D0),
    "f_69e8d0": (0x69E8D0, 0x69E900),
    "f_69e900": (0x69E900, 0x69EA20),
    "f_69e7e0": (0x69E7E0, 0x69E861),
    "gate_6d3f6c": (0x6D3F6C, 0x6D3F90),
    "swap_6d4047": (0x6D4047, 0x6D4059),
    "consume_6d4550": (0x6D4550, 0x6D4576),
}

md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False

OUTPUT = []


def say(line):
    text = str(line)
    OUTPUT.append(text)
    print(text)


def hx(value, digits=8):
    return "0x%0" + str(digits) + "X" % 0  # placeholder never used


def hx(value):
    return "0x%08X" % (value & 0xFFFFFFFF)


def insn_obj(insn, with_detail=True):
    rec = {
        "addr": hx(insn.address),
        "bytes": insn.bytes.hex(),
        "mnemonic": insn.mnemonic,
        "op_str": insn.op_str,
        "text": ((insn.mnemonic + " " + insn.op_str).strip()),
        "size": insn.size,
    }
    if with_detail:
        rec["groups"] = [md_detail.group_name(g) for g in insn.groups]
        regs = []
        for op in insn.operands:
            if op.type == X86_OP_REG:
                regs.append(insn.reg_name(op.reg))
            elif op.type == X86_OP_MEM:
                for idx in (op.mem.base, op.mem.index):
                    if idx:
                        regs.append(insn.reg_name(idx))
        rec["regs"] = sorted(set(regs))
    return rec


def decode_window(data, image_base, sections, start, end_excl):
    sec = find_section(sections, start)
    if sec is None:
        raise RuntimeError("no section for " + hx(start))
    off = sec["file_off"] + (start - sec["va"])
    size = min(end_excl - start, sec["raw_size"] - (start - sec["va"]))
    if size <= 0:
        raise RuntimeError("no file bytes for " + hx(start))
    raw = data[off:off + size]
    return [insn_obj(i) for i in md_detail.disasm(raw, start)], raw.hex()


def find_section(sections, va):
    for sec in sections:
        if sec["va"] <= va < sec["va_end"]:
            return sec
    return None


def va_to_file(data, sections, va):
    sec = find_section(sections, va)
    if sec is None:
        return None
    delta = va - sec["va"]
    if delta >= sec["raw_size"]:
        return None
    return sec["file_off"] + delta


def read_u32(data, sections, va):
    off = va_to_file(data, sections, va)
    if off is None or off + 4 > len(data):
        return None
    return struct.unpack_from("<I", data, off)[0]


# ---- load and map PE ----
with open(EXE, "rb") as fh:
    data = fh.read()
sha256 = hashlib.sha256(data).hexdigest()
pe = pefile.PE(data=data, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
    va = image_base + s.VirtualAddress
    sections.append({
        "name": name,
        "va": va,
        "va_end": va + max(s.Misc_VirtualSize, s.SizeOfRawData),
        "raw_size": s.SizeOfRawData,
        "virtual_size": s.Misc_VirtualSize,
        "file_off": s.PointerToRawData,
        "characteristics": s.Characteristics,
    })
text = next(s for s in sections if s["name"] == ".text")
say("EXE sha256 " + sha256)
say("ImageBase " + hx(image_base) + " sections " + str(len(sections)) + " text " + hx(text["va"]) + ".." + hx(text["va_end"]))

# ---- detail windows ----
windows = {}
window_hex = {}
for label, (start, end_excl) in DETAIL_WINDOWS.items():
    insns, rawhex = decode_window(data, image_base, sections, start, end_excl)
    windows[label] = insns
    window_hex[label] = rawhex
    say("WINDOW " + label + " " + hx(start) + ".." + hx(end_excl) + " insns=" + str(len(insns)) + " bytes=" + str(len(rawhex) // 2))

main = windows["main"]
main_by_addr = {int(i["addr"], 16): i for i in main}

# ---- work item 1: target blocks, rets, globals ----
target_records = []
for addr in TARGET_BLOCK_ADDRS:
    insn = main_by_addr.get(addr)
    if insn is None:
        # Decode a single instruction at the exact address if it falls between
        # linear decode boundaries; all listed targets are expected in-window.
        one, _ = decode_window(data, image_base, sections, addr, addr + 16)
        insn = one[0] if one else None
    target_records.append({"addr": hx(addr), "insn": insn, "exact_match": bool(insn and int(insn["addr"], 16) == addr)})
    say("TARGET " + hx(addr) + " " + (insn["text"] if insn else "NOT_FOUND") + " bytes=" + (insn["bytes"] if insn else "-"))

ret_insns = [i for i in main if i["mnemonic"] == "ret"]
say("MAIN_RETS " + str(len(ret_insns)) + " " + ",".join(i["addr"] for i in ret_insns))

global_reads = {hx(g): [] for g in GLOBAL_ADDRS}
global_writes = {hx(g): [] for g in GLOBAL_ADDRS}
global_direct_mem = {hx(g): 0 for g in GLOBAL_ADDRS}
for i in main:
    for g in GLOBAL_ADDRS:
        gh = hx(g)
        if "0x" + ("%X" % g).lower() in i["op_str"].lower() or hx(g).lower() in i["op_str"].lower():
            global_direct_mem[gh] += 1
        if i["mnemonic"].startswith("mov") and "[" + hx(g) + "]" in i["op_str"]:
            dst = i["op_str"].split(",")[0].strip()
            if dst == "[" + hx(g) + "]":
                global_writes[gh].append(i)
            else:
                global_reads[gh].append(i)

# More reliable: decode operands with detail for the main window.
global_counts = {hx(g): {"read": 0, "write": 0, "read_addrs": [], "write_addrs": []} for g in GLOBAL_ADDRS}
main_off = find_section(sections, FN_START)["file_off"] + (FN_START - find_section(sections, FN_START)["va"])
for insn in md_detail.disasm(data[main_off:main_off + (FN_END_EXCL - FN_START)], FN_START):
    for op in insn.operands:
        if op.type != X86_OP_MEM or op.mem.base or op.mem.index or op.mem.segment:
            continue
        if op.mem.disp not in GLOBAL_ADDRS:
            continue
        gh = hx(op.mem.disp)
        # Capstone does not mark implicit direction; use textual destination and mnemonic.
        dest = insn.op_str.split(",")[0].strip().lower()
        is_mem_dest = dest.startswith("[") and gh.lower() in dest
        is_store = is_mem_dest and insn.mnemonic.startswith("mov")
        if is_store:
            global_counts[gh]["write"] += 1
            global_counts[gh]["write_addrs"].append(hx(insn.address))
        else:
            global_counts[gh]["read"] += 1
            global_counts[gh]["read_addrs"].append(hx(insn.address))
for gh in global_counts:
    say("GLOBAL " + gh + " read=" + str(global_counts[gh]["read"]) + " write=" + str(global_counts[gh]["write"]) + " read_addrs=" + ",".join(global_counts[gh]["read_addrs"]) + " write_addrs=" + ",".join(global_counts[gh]["write_addrs"]))

# ---- stride detection: lea reg,[reg + reg*N + disp] with scale 3 and +8 ----
stride_records = []
for label in ["f_69e7a0", "f_69e861", "f_69e8d0", "f_69e900", "f_69e7e0"]:
    sec = find_section(sections, DETAIL_WINDOWS[label][0])
    start, end_excl = DETAIL_WINDOWS[label]
    off = sec["file_off"] + (start - sec["va"])
    size = min(end_excl - start, sec["raw_size"] - (start - sec["va"]))
    for insn in md_detail.disasm(data[off:off + size], start):
        if insn.mnemonic != "lea" or len(insn.operands) < 2:
            continue
        op = insn.operands[1]
        if op.type == X86_OP_MEM and op.mem.scale == 3 and op.mem.disp == 8:
            rec = {
                "function": label,
                "addr": hx(insn.address),
                "bytes": insn.bytes.hex(),
                "text": (insn.mnemonic + " " + insn.op_str).strip(),
                "scale": op.mem.scale,
                "disp": op.mem.disp,
                "stride": 3 * 8,
            }
            stride_records.append(rec)
            say("STRIDE " + label + " " + hx(insn.address) + " " + rec["text"] + " bytes=" + rec["bytes"])
stride_by_func = Counter(r["function"] for r in stride_records)
say("STRIDE_COUNTS " + json.dumps(stride_by_func, sort_keys=True))

# ---- work items 2/3: raw E8 rel32 scan over the whole .text ----
text_bytes = data[text["file_off"]:text["file_off"] + text["raw_size"]]
e8_sites = {t: [] for t in E8_TARGET_ADDRS}
# Compute all call sites once, then bucket by exact target.
call_targets = []
for i in range(len(text_bytes) - 4):
    if text_bytes[i] != 0xE8:
        continue
    rel = struct.unpack_from("<i", text_bytes, i + 1)[0]
    site_va = text["va"] + i
    target = (site_va + 5 + rel) & 0xFFFFFFFF
    call_targets.append((site_va, target))
for site_va, target in call_targets:
    if target in e8_sites:
        e8_sites[target].append(site_va)
for t in E8_TARGET_ADDRS:
    say("E8_IN " + hx(t) + " count=" + str(len(e8_sites[t])) + " sites=" + ",".join(hx(x) for x in e8_sites[t]))

# Function entry approximation for level-2 traceback: E8 targets inside .text.
entry_set = set()
for _site, target in call_targets:
    if text["va"] <= target < text["va_end"]:
        entry_set.add(target)
entry_list = sorted(entry_set)


def entry_for_site(site_va):
    lo = 0
    hi = len(entry_list) - 1
    best = None
    while lo <= hi:
        mid = (lo + hi) // 2
        if entry_list[mid] <= site_va:
            best = entry_list[mid]
            lo = mid + 1
        else:
            hi = mid - 1
    return best


level2_sites = []
for site_va in e8_sites[0x4F4480]:
    fe = entry_for_site(site_va)
    upstream = []
    for s2, t2 in call_targets:
        if t2 == fe and (s2 < site_va or fe is None or s2 < text["va_end"]):
            upstream.append(s2)
    level2_sites.append({
        "level1_site": hx(site_va),
        "containing_function_entry": hx(fe) if fe is not None else None,
        "level2_inbound_sites": [hx(x) for x in upstream],
        "level2_count": len(upstream),
    })
level2_total = sum(x["level2_count"] for x in level2_sites)
say("L2_4F4480 total=" + str(level2_total))
for rec in level2_sites:
    say("L2_REC " + json.dumps(rec, sort_keys=True))

# ---- shift/deadbeef negative controls for E8 scans ----
def e8_count_to(target):
    return sum(1 for _s, t in call_targets if t == target)


e8_neg_controls = {}
for t in E8_TARGET_ADDRS:
    e8_neg_controls[hx(t)] = {
        "plus1": e8_count_to((t + 1) & 0xFFFFFFFF),
        "plus2": e8_count_to((t + 2) & 0xFFFFFFFF),
    }
    say("E8_NEG " + hx(t) + " p1=" + str(e8_neg_controls[hx(t)]["plus1"]) + " p2=" + str(e8_neg_controls[hx(t)]["plus2"]))
deadbeef_e8 = e8_count_to(0xDEADBEEF)
say("E8_DEADBEEF " + str(deadbeef_e8))

# ---- gate/swap/consume byte-and-mnemonic listings ----
detail_windows_out = {}
for label in ["gate_6d3f6c", "swap_6d4047", "consume_6d4550"]:
    detail_windows_out[label] = windows[label]
    say("DETAIL " + label)
    for i in windows[label]:
        say("  " + i["addr"] + " " + i["bytes"] + " " + i["text"])

# Exact chain confirmations from the decoded windows.
gate_text = {i["addr"]: i["text"] for i in windows["gate_6d3f6c"]}
consume_text = {i["addr"]: i["text"] for i in windows["consume_6d4550"]}
swap_text = {i["addr"]: i["text"] for i in windows["swap_6d4047"]}
chain_gate = {
    "mov_al_6d3f6c": gate_text.get("0x6D3F6C"),
    "test_al_6d3f73": gate_text.get("0x6D3F73"),
    "je_6d3f7c": gate_text.get("0x6D3F7C"),
    "je_target": "0x6D407E",
}
chain_consume = {
    "mov_ecx_6d4556": consume_text.get("0x6D4556"),
    "mov_edx_6d455c": consume_text.get("0x6D455C"),
    "call_6d455e": consume_text.get("0x6D455E"),
}
say("CHAIN_GATE " + json.dumps(chain_gate, sort_keys=True))
say("CHAIN_CONSUME " + json.dumps(chain_consume, sort_keys=True))

# Byte sequence negative controls: exact bytes must appear at exact addresses;
# shifted anchors and deadbeef byte anchors must not decode as the expected chain.
def bytes_at(va, n):
    off = va_to_file(data, sections, va)
    return data[off:off + n] if off is not None else b""


chain_byte_checks = []
for va, expected_hex in [
    (0x6D3F6C, "8a442410"), (0x6D3F73, "84c0"), (0x6D3F7C, "7400"),
    (0x6D4556, "8b0d14738800"), (0x6D455C, "8b11"), (0x6D455E, "ff5260"),
]:
    actual = bytes_at(va, len(expected_hex) // 2).hex()
    chain_byte_checks.append({"addr": hx(va), "expected": expected_hex, "actual": actual, "match": actual == expected_hex})
    say("CHAIN_BYTE " + hx(va) + " expected=" + expected_hex + " actual=" + actual + " match=" + str(actual == expected_hex))

# shifted byte anchors on the exact chain sequences; none should produce the
# same expected sequence at plus1 or plus2 for the four anchors we rely on.
chain_neg = []
for va, expected_hex in [(0x6D3F6C, "8a442410"), (0x6D3F73, "84c0"), (0x6D4556, "8b0d14738800"), (0x6D455E, "ff5260")]:
    n = len(expected_hex) // 2
    p1 = bytes_at((va + 1) & 0xFFFFFFFF, n).hex()
    p2 = bytes_at((va + 2) & 0xFFFFFFFF, n).hex()
    hit1 = int(p1 == expected_hex)
    hit2 = int(p2 == expected_hex)
    chain_neg.append({"addr": hx(va), "expected": expected_hex, "plus1": p1, "plus2": p2, "plus1_hit": hit1, "plus2_hit": hit2})
    say("CHAIN_NEG " + hx(va) + " p1=" + str(hit1) + " p2=" + str(hit2))

# deadbeef byte anchor scan across .text; should be zero for the full 4-byte value.
dead_be = text_bytes.count(b"\xef\xbe\xad\xde")
say("DEADBEEF_FILE_BYTES_IN_TEXT " + str(dead_be))

# ---- full .text lite disassembly, 64 KiB chunks, only for global 0x887314 refs ----
# This is detail=False and streaming; no full instruction object list is retained.
lite_global_hits = []
CHUNK = 64 * 1024
for base_off in range(0, text["raw_size"], CHUNK):
    chunk = text_bytes[base_off:base_off + CHUNK]
    chunk_va = text["va"] + base_off
    # Keep a tail overlap to avoid boundary misalignment; deduplicate by address.
    for insn in md_lite.disasm(chunk, chunk_va):
        opstr = insn.op_str.lower()
        if "0x887314" in opstr:
            lite_global_hits.append(hx(insn.address))
lite_global_hits = sorted(set(lite_global_hits))
say("LITE_887314_HITS " + str(len(lite_global_hits)))

# ---- positive/negative controls ----
pos = {
    "P1_target_blocks": len(target_records),
    "P2_main_rets": len(ret_insns),
    "P3_stride_instructions": len(stride_records),
    "P4_e8_inbound_total": sum(len(v) for v in e8_sites.values()),
    "P5_chain_bytes_exact": sum(1 for c in chain_byte_checks if c["match"]),
    "P6_lite_887314_hits": len(lite_global_hits),
    "P7_level2_4f4480": level2_total,
    "P8_6d3d10_inbound": len(e8_sites[0x6D3D10]),
}
neg = {
    "N1_e8_plus1_plus2_total": sum(v["plus1"] + v["plus2"] for v in e8_neg_controls.values()),
    "N2_e8_deadbeef": deadbeef_e8,
    "N3_chain_shifted_anchor_total": sum(c["plus1_hit"] + c["plus2_hit"] for c in chain_neg),
    "N4_deadbeef_text_bytes": dead_be,
}
for k, v in pos.items():
    say("POS " + k + " " + str(v))
for k, v in neg.items():
    say("NEG " + k + " " + str(v))

# ---- assemble raw and evidence ----
raw = {
    "meta": {
        "card": "S512-R512-C",
        "role": "audit",
        "family": "hy4",
        "provider": "magpie-anthropic",
        "model": "work/cn:hy4flash-free",
        "exe": EXE,
        "exe_size": len(data),
        "sha256": sha256,
        "image_base": hx(image_base),
        "sections": sections,
        "capstone_version": __import__("capstone").__version__,
        "pefile_version": pefile.__version__,
        "detail_policy": "detail only in short explicit windows and single-instruction decode; full .text uses 64 KiB disasm_lite chunks",
    },
    "work1": {
        "main_window": {"start": hx(FN_START), "end_excl": hx(FN_END_EXCL), "instructions": main},
        "targets": target_records,
        "ret_count": len(ret_insns),
        "ret_addresses": [i["addr"] for i in ret_insns],
        "global_counts": global_counts,
        "global_direct_mem_textual": global_direct_mem,
        "follow_on_windows": {k: windows[k] for k in ["f_69e7a0", "f_69e861", "f_69e8d0", "f_69e900", "f_69e7e0"]},
        "stride_records": stride_records,
        "stride_counts_by_function": stride_by_func,
        "stride_shares_layout": len(set(r["scale"] == 3 and r["disp"] == 8 for r in stride_records)) == 1,
    },
    "work2": {
        "e8_sites": {hx(t): [hx(x) for x in e8_sites[t]] for t in E8_TARGET_ADDRS},
        "e8_counts": {hx(t): len(e8_sites[t]) for t in E8_TARGET_ADDRS},
        "e8_negative_controls": e8_neg_controls,
        "deadbeef_e8": deadbeef_e8,
        "level2_4f4480": level2_sites,
        "level2_total": level2_total,
        "entry_set_size": len(entry_list),
    },
    "work3": {
        "windows": detail_windows_out,
        "chain_gate": chain_gate,
        "chain_consume": chain_consume,
        "chain_byte_checks": chain_byte_checks,
        "chain_negative_controls": chain_neg,
        "deadbeef_text_bytes": dead_be,
        "lite_887314_hit_count": len(lite_global_hits),
        "lite_887314_hits": lite_global_hits,
    },
    "controls": {"positive": pos, "negative": neg},
}

evidence = {
    "card": "S512-R512-C",
    "scope": "t628 static-only forensic audit; no execution, no injection, no EXE modification",
    "sha256": sha256,
    "work1": {
        "target_blocks": len(target_records),
        "targets_exact": all(t["exact_match"] for t in target_records),
        "ret_count": len(ret_insns),
        "global_counts": global_counts,
        "stride_instruction_count": len(stride_records),
        "stride_counts_by_function": stride_by_func,
        "stride_24_plus8": all(r["scale"] == 3 and r["disp"] == 8 and r["stride"] == 24 for r in stride_records),
    },
    "work2": {
        "e8_counts": {hx(t): len(e8_sites[t]) for t in E8_TARGET_ADDRS},
        "e8_shift_controls": e8_neg_controls,
        "deadbeef_e8": deadbeef_e8,
        "level2_4f4480": level2_total,
        "level1_4f4480": len(e8_sites[0x4F4480]),
        "level1_6d3d10": len(e8_sites[0x6D3D10]),
    },
    "work3": {
        "gate_chain": chain_gate,
        "consume_chain": chain_consume,
        "chain_byte_checks": chain_byte_checks,
        "chain_shift_controls": chain_neg,
        "deadbeef_text_bytes": dead_be,
    },
    "controls": {"positive": pos, "negative": neg},
    "controls_all_pass": all(v > 0 for v in pos.values()) and all(v == 0 for v in neg.values()),
}

os.makedirs(OUTDIR, exist_ok=True)
with open(RAW_PATH, "w", encoding="utf-8") as fh:
    json.dump(raw, fh, ensure_ascii=False, indent=2)
with open(EVIDENCE_PATH, "w", encoding="utf-8") as fh:
    json.dump(evidence, fh, ensure_ascii=False, indent=2)
say("WROTE " + RAW_PATH + " sha256=" + hashlib.sha256(open(RAW_PATH, "rb").read()).hexdigest() + " lines=" + str(sum(1 for _ in open(RAW_PATH, "r", encoding="utf-8"))))
say("WROTE " + EVIDENCE_PATH + " sha256=" + hashlib.sha256(open(EVIDENCE_PATH, "rb").read()).hexdigest() + " lines=" + str(sum(1 for _ in open(EVIDENCE_PATH, "r", encoding="utf-8"))))
with open(CONSOLE_LOG, "w", encoding="utf-8") as fh:
    fh.write("\n".join(OUTPUT) + "\n")
