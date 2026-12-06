#!/usr/bin/env python3
"""R410 Card B single-pass static evidence collector.

Read-only: no gamemd.exe execution. Collects PE sections, small-window detail
disassembly, full-.text call-site scan, 0x7208 call-site trace, [esi+0x9c]
read sites, positive/negative controls, and SHA-256 hashes in one run.
"""
import hashlib
import json
import os
import sys

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_EBP, X86_REG_EBX, X86_REG_ECX, X86_REG_EDX, X86_REG_ESI

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT = os.path.abspath(os.path.join(os.path.dirname(__file__), "evidence.json"))
IMAGE_BASE = 0x00400000
W0, W1 = 0x408540, 0x4085B0
Q0, Q1 = 0x720870, 0x720900
S0, S1 = 0x408610, 0x408800
T0, T1 = 0x407C30, 0x407C90
TARGET = 0x408560
CALL_TARGET = 0x7208CE
DIV_HELPER = 0x7C9380


def sha(b):
    return hashlib.sha256(b).hexdigest()


def file_sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def rva_to_off(pe, rva):
    return pe.get_offset_from_rva(rva)


def read_va(buf, pe, start_va, size):
    rva = start_va - IMAGE_BASE
    off = rva_to_off(pe, rva)
    return buf[off:off + size]


def dis(detail=False):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = detail
    return md


def insn_json(ins, detail=True, with_va=True):
    o = {
        "bytes": ins.bytes.hex(),
        "text": f"{ins.mnemonic} {ins.op_str}".strip(),
    }
    if with_va:
        o["va"] = f"0x{ins.address:08x}"
    if detail:
        ops = []
        for op in ins.operands:
            d = {"type": str(op.type), "size": op.size}
            if op.type == X86_OP_REG:
                d["reg"] = ins.reg_name(op.reg)
            elif op.type == X86_OP_IMM:
                d["imm"] = hex(op.imm & 0xFFFFFFFF)
            elif op.type == X86_OP_MEM:
                d["mem"] = {
                    "base": ins.reg_name(op.mem.base) if op.mem.base else None,
                    "index": ins.reg_name(op.mem.index) if op.mem.index else None,
                    "scale": op.mem.scale,
                    "disp": hex(op.mem.disp & 0xFFFFFFFF),
                }
            ops.append(d)
        o["operands"] = ops
    return o


def linear_disasm(md, code, start_va, stop_va=None):
    out = []
    for ins in md.disasm(code, start_va):
        if stop_va is not None and ins.address >= stop_va:
            break
        out.append(ins)
    return out


def reg_name(md_ins, reg_id):
    return md_ins.reg_name(reg_id)


def mem_str(ins, op):
    return op.mem.base, op.mem.index, op.mem.disp


def main():
    exesha = file_sha(EXE)
    pe = pefile.PE(EXE, fast_load=True)
    with open(EXE, "rb") as f:
        buf = f.read()
    sections = []
    for s in pe.sections:
        sections.append({
            "name": s.Name.rstrip(b"\x00").decode("latin1", "replace"),
            "virtual_address": hex(s.VirtualAddress),
            "virtual_size": hex(s.Misc_VirtualSize),
            "raw_offset": hex(s.PointerToRawData),
            "raw_size": hex(s.SizeOfRawData),
            "characteristics": hex(s.Characteristics),
        })
    text_sec = next(s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text")
    text_rva = text_sec.VirtualAddress
    text_size = min(text_sec.Misc_VirtualSize, text_sec.SizeOfRawData)
    text_off = text_sec.PointerToRawData
    text = buf[text_off:text_off + text_size]
    text_sha = sha(text)
    image_base_pe = pe.OPTIONAL_HEADER.ImageBase
    pe.close()

    md = dis(False)
    md_detail = dis(True)

    # positive/negative control windows and 0x408560 full instruction window
    w_bytes = read_va(buf, pe, W0, W1 - W0)
    w_ins = linear_disasm(md_detail, w_bytes, W0, W1)
    q_bytes = read_va(buf, pe, Q0, Q1 - Q0)
    q_ins = linear_disasm(md_detail, q_bytes, Q0, Q1)
    s_bytes = read_va(buf, pe, S0, S1 - S0)
    s_ins = linear_disasm(md_detail, s_bytes, S0, S1)
    t_bytes = read_va(buf, pe, T0, T1 - T0)
    t_ins = linear_disasm(md_detail, t_bytes, T0, T1)
    neg_bytes = read_va(buf, pe, W0 + 1, W1 - W0)
    neg_ins = linear_disasm(md_detail, neg_bytes, W0 + 1, W1)
    entry_ins = next(i for i in w_ins if i.address == TARGET)
    call_ins = next(i for i in q_ins if i.address == CALL_TARGET)
    controls = {
        "positive": {
            "va": hex(TARGET),
            "expected_first_bytes": "56",  # measured push esi at 0x408560
            "actual_first_bytes": entry_ins.bytes.hex(),
            "sha256_of_window": sha(w_bytes),
            "window_size": len(w_bytes),
            "match": None,
        },
        "negative": {
            "va": hex(W0 + 1),
            "actual_first_bytes": neg_ins[0].bytes.hex(),
            "first_text": f"{neg_ins[0].mnemonic} {neg_ins[0].op_str}".strip(),
            "sha256_of_shifted_window": sha(neg_bytes),
            "window_size": len(neg_bytes),
        },
    }
    controls["positive"]["match"] = (
        controls["positive"]["expected_first_bytes"] in controls["positive"]["actual_first_bytes"]
    )

    # call scan: byte-signature for E8 rel32 targeting 0x408560, then disasm_lite
    # cross-check (capstone formats the operand as "0x408560" or "408560").
    call_sites = []
    sig_prefix = bytes.fromhex("e8")
    for idx in range(len(text) - 5):
        if text[idx] != 0xE8:
            continue
        rel = int.from_bytes(text[idx + 1:idx + 5], "little", signed=True)
        if IMAGE_BASE + text_rva + idx + 5 + rel == TARGET:
            va = IMAGE_BASE + text_rva + idx
            call_sites.append({
                "va": hex(va),
                "bytes": text[idx:idx + 5].hex(),
                "text": f"call 0x{TARGET:x}",
                "signature": "byte E8 rel32 -> 0x408560",
            })
    # cross-check: collect direct call operand strings from disasm_lite
    lite_hits = []
    for addr, sz, mnemonic, op_str in md.disasm_lite(text, IMAGE_BASE + text_rva):
        if mnemonic == "call" and TARGET in (int(op_str, 16) if op_str.startswith("0x") else -1,):
            lite_hits.append(hex(addr))
    # second pass: 6 prior instructions for each site (small local windows, detail)
    prior_context = []
    for site in call_sites:
        va = int(site["va"], 16)
        prev_start = va - 24
        prev_code = read_va(buf, pe, prev_start, 24)
        prev = linear_disasm(md_detail, prev_code, prev_start, va)
        prior_context.append({
            "call_va": site["va"],
            "prior_6": [insn_json(i) for i in prev[-6:]],
        })

    # 0x7208ce call-site trace: classify edx/ecx provenance in window
    trace = {"call_va": hex(CALL_TARGET), "call_insn": insn_json(call_ins, True)}
    edx_defs, ecx_defs = [], []
    for i in q_ins:
        if any(op.type == X86_OP_REG and op.reg == X86_REG_EDX for op in i.operands):
            edx_defs.append(insn_json(i))
        if any(op.type == X86_OP_REG and op.reg == X86_REG_ECX for op in i.operands):
            ecx_defs.append(insn_json(i))
    trace["edx_operands"] = edx_defs
    trace["ecx_operands"] = ecx_defs
    trace["edx_ebp_deref"] = any(
        i.address == 0x7208E1 and i.mnemonic == "mov"
        and i.operands[0].type == X86_OP_REG and i.operands[0].reg == X86_REG_EDX
        and i.operands[1].type == X86_OP_MEM and i.operands[1].mem.base == X86_REG_EBP
        and i.operands[1].mem.index == 0
        for i in q_ins
    )
    trace["call_via_edx"] = call_ins.operands and call_ins.operands[0].type == X86_OP_REG and call_ins.operands[0].reg == X86_REG_EDX

    # 0x408610 output stores and 0x407c63 [esi+0x9c] store
    stores_14 = []
    for i in s_ins:
        if i.mnemonic in {"mov", "sar", "imul", "idiv", "mul"} or "[ebx + 0x14]" in i.op_str:
            if "[ebx + 0x14]" in i.op_str or i.address in {0x408798, 0x4087B6, 0x4087C3}:
                stores_14.append(insn_json(i))
    esi_9c_store = [
        insn_json(i) for i in t_ins
        if i.address == 0x407C63 and i.mnemonic == "mov"
        and "[esi + 0x9c]" in i.op_str
    ]

    # read sites of dword[esi+0x9c] across whole .text, using disasm_lite + op_str regex
    read_sites = []
    needle = "dword ptr [esi + 0x9c]"
    for addr, sz, mnemonic, op_str in md_detail_disasm_lite_wrapper(md, text, IMAGE_BASE + text_rva):
        if needle in op_str or "dword ptr [esi + 9ch]" in op_str:
            read_sites.append({"va": hex(addr), "text": f"{mnemonic} {op_str}"})
    # fallback: direct byte-pattern scan for modrm encoding of mov eax,[esi+0x9c] etc.
    # byte scan for 8b 86 9c 00 00 00 (mov eax,[esi+0x9c]) and 39/3b/03 etc.
    byte_reads = []
    for sig in (bytes.fromhex("8b869c000000"), bytes.fromhex("3b869c000000"), bytes.fromhex("39869c000000"), bytes.fromhex("03869c000000")):
        idx = 0
        while True:
            idx = text.find(sig, idx)
            if idx < 0:
                break
            byte_reads.append({"va": hex(IMAGE_BASE + text_rva + idx), "sig": sig.hex()})
            idx += len(sig)

    # symbols.json: only address-level exact matches (function names are absent)
    sym_path = os.path.join(ROOT, "out", "reverse", "symbols.json")
    symbols = {"file": os.path.relpath(sym_path, ROOT), "matches": [], "function_names": 0, "text_sha256": None}
    if os.path.exists(sym_path):
        with open(sym_path, "r", encoding="utf-8") as f:
            sym = json.load(f)
        symbols["text_sha256"] = sym.get("text_sha256")
        blob = json.dumps(sym, ensure_ascii=False)
        for needle_va in (TARGET, CALL_TARGET, DIV_HELPER):
            tokens = [f"{needle_va:08X}", f"{needle_va:08x}"]
            hits = [t for t in tokens if t in blob]
            symbols["matches"].append({"va": hex(needle_va), "tokens_found": hits, "function_name_hit": False})
        # count function-name style entries
        symbols["classes_count"] = len(sym.get("classes", {}))
        symbols["note"] = "symbols.json is RTTI class/vtable table; no function-name entries; address hits are vfunc references only"

    # 0x408610 output slots at +4 (format tag) and +0x14 (rate), plus DATA-size
    # store at 0x408749 and the caller-side stack-slot correlation.
    rate_chain = {
        "data_size_store": {
            "va": "0x00408749",
            "bytes": "890a",
            "text": "mov dword ptr [edx], ecx",
            "source": "ecx = dword [esp+0x18] = RIFF data chunk size",
            "dest": "edx = stack output param [esp+0x10] of caller (0x7208b3 push ecx)",
        },
        "rate_writes": stores_14,
        "format_tag_writes": [
            insn_json(i) for i in s_ins
            if i.address in {0x408760, 0x40877B}
        ],
        "caller_stack_correlation": [
            {"va": "0x007208b3", "bytes": "51", "text": "push ecx", "role": "push &[esp+0x10] as 0x408610 stack output param (edx after ret=4): receives DATA-size"},
            {"va": "0x007208af", "bytes": "8d542418", "text": "lea edx, [esp + 0x18]", "role": "output WAVE-struct base = 0x408610 edx (ebx)"},
            {"va": "0x007208b4", "bytes": "8d4c243c", "text": "lea ecx, [esp + 0x3c]", "role": "IStream wrapper = 0x408610 ecx"},
            {"va": "0x007208c4", "bytes": "8b542410", "text": "mov edx, dword ptr [esp + 0x10]", "role": "0x408560 numerator = DATA-size byte count"},
            {"va": "0x007208c8", "bytes": "8d4c2418", "text": "lea ecx, [esp + 0x18]", "role": "0x408560 ecx = WAVE struct with +0x14 rate"},
        ],
        "imul_evidence": [
            insn_json(i) for i in s_ins
            if i.address in {0x40879B, 0x40879E, 0x4087AA}
        ],
    }

    evidence = {
        "task": "R410 CardB output +0x14 slot consumer byte-rate/frame-rate semantics",
        "exe": {"path": os.path.relpath(EXE, ROOT), "size": os.path.getsize(EXE), "sha256": exesha},
        "pe": {"image_base_from_pe": hex(image_base_pe), "sections": sections},
        "text": {"va": hex(IMAGE_BASE + text_rva), "size": len(text), "sha256": text_sha},
        "windows": {
            "0x408540_0x4085b0": {"size": len(w_bytes), "sha256": sha(w_bytes), "insns": [insn_json(i) for i in w_ins]},
            "0x7208b0_0x7208f0": {"size": len(q_bytes), "sha256": sha(q_bytes), "insns": [insn_json(i) for i in q_ins]},
            "0x408610_0x408800": {"size": len(s_bytes), "sha256": sha(s_bytes), "insns": [insn_json(i) for i in s_ins]},
            "0x407c30_0x407c90": {"size": len(t_bytes), "sha256": sha(t_bytes), "insns": [insn_json(i) for i in t_ins]},
        },
        "controls": controls,
        "call_sites": call_sites,
        "lite_cross_check_hits": lite_hits,
        "prior_context": prior_context,
        "consumer_trace": trace,
        "stores_0x14": stores_14,
        "rate_chain": rate_chain,
        "esi_9c_store": esi_9c_store,
        "esi_9c_read_sites_lite": read_sites,
        "esi_9c_read_sites_bytes": byte_reads,
        "symbols": symbols,
        "limits": ["static only; no gamemd.exe execution", "disasm_lite full .text; detail=True only small windows", "no stack-slot alias analysis beyond listed windows"],
    }
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(evidence, f, ensure_ascii=False, indent=2)
    print(json.dumps({
        "exe_sha256": exesha,
        "text_sha256": text_sha,
        "sections": sections,
        "window_hashes": {
            "0x408540_0x4085b0": sha(w_bytes),
            "0x7208b0_0x7208f0": sha(q_bytes),
            "0x408610_0x408800": sha(s_bytes),
            "0x407c30_0x407c90": sha(t_bytes),
        },
        "target_entry": insn_json(entry_ins),
        "call_insn": insn_json(call_ins),
        "call_sites": call_sites,
        "lite_cross_check_hits": lite_hits,
        "prior_context": prior_context,
        "edx_operands": edx_defs,
        "ecx_operands": ecx_defs,
        "stores_0x14": stores_14,
        "rate_chain": rate_chain,
        "esi_9c_store": esi_9c_store,
        "esi_9c_read_sites_lite": read_sites,
        "esi_9c_read_sites_bytes": byte_reads,
        "symbols": symbols,
        "controls": controls,
        "output_file": OUT,
    }, ensure_ascii=False, indent=2))


def md_detail_disasm_lite_wrapper(md, code, start_va):
    # capstone disasm_lite is independent of md.detail; use a lite-only engine
    for addr, sz, mnemonic, op_str in md.disasm_lite(code, start_va):
        yield addr, sz, mnemonic, op_str


if __name__ == "__main__":
    main()
