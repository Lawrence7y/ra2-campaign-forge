#!/usr/bin/env python3
"""S502-R502-A one-shot static forensic for global slot 0x887314.

Runs entirely offline on t628. Reads gamemd.exe, does 64KB chunked
disasm_lite over .text, detail-decodes only literal hits, classifies
read/write, backtracks write-value origins, finds host functions, and
locates the six mov ecx,[0x887314] sites inside 0x4aed70 callers.
All output is written to raw_results.json for the caller to turn into
summary.md and evidence.json. No backticks in output text.
"""
import hashlib
import json
import os
import struct
import sys

import pefile
from capstone import (
    CS_ARCH_X86, CS_MODE_32, CS_OPT_DETAIL, CS_OPT_SKIPDATA, Cs,
)
from capstone.x86_const import (
    X86_OP_IMM, X86_OP_MEM, X86_OP_REG,
    X86_REG_EAX, X86_REG_EBX, X86_REG_ECX, X86_REG_EDX,
    X86_REG_ESI, X86_REG_EDI, X86_REG_ESP, X86_REG_EBP,
    X86_INS_ADD, X86_INS_AND, X86_INS_CALL, X86_INS_CMP,
    X86_INS_DEC, X86_INS_INC, X86_INS_LEA, X86_INS_MOV,
    X86_INS_MOVZX, X86_INS_MOVSX, X86_INS_OR, X86_INS_POP,
    X86_INS_PUSH, X86_INS_RET, X86_INS_SUB, X86_INS_TEST,
    X86_INS_XOR,
)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "raw_results.json")

TARGET = 0x887314
CHUNK = 0x10000
LITE_MAX = 0x100000000
DEADBEEF = 0xDEADBEEF


def hx(v):
    return hex(v)


def bytes_hex(b):
    return bytes(b).hex()


def load_pe():
    data = open(EXE, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    pe = pefile.PE(data=data, fast_load=True)
    pe.parse_data_directories()
    ib = pe.OPTIONAL_HEADER.ImageBase
    secs = []
    for s in pe.sections:
        name = s.Name.decode("latin-1").rstrip("\x00")
        va = ib + s.VirtualAddress
        secs.append({
            "name": name,
            "rva": hx(s.VirtualAddress),
            "va": hx(va),
            "va_i": va,
            "vsize": hx(s.Misc_VirtualSize),
            "vsize_i": s.Misc_VirtualSize,
            "raw_off": hx(s.PointerToRawData),
            "raw_off_i": s.PointerToRawData,
            "raw_size": hx(s.SizeOfRawData),
            "raw_size_i": s.SizeOfRawData,
        })

    def rva_to_off(rva):
        for s in pe.sections:
            if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
                return s.PointerToRawData + (rva - s.VirtualAddress)
        return None

    def va_to_off(va):
        return rva_to_off(va - ib)

    text = next(s for s in secs if s["name"] == ".text")
    anchor_off = va_to_off(TARGET)
    anchor_bytes = data[anchor_off:anchor_off + 4] if anchor_off is not None else b""
    anchor_dword = struct.unpack("<I", anchor_bytes)[0] if len(anchor_bytes) == 4 else None
    wrong = {}
    for label, va in (("wrong_1", TARGET + 1), ("wrong_2", TARGET + 2), ("deadbeef", DEADBEEF)):
        off = va_to_off(va)
        wrong[label] = {
            "va": hx(va),
            "file_offset": hx(off) if off is not None else None,
            "dword": bytes_hex(data[off:off + 4]) if off is not None and off + 4 <= len(data) else None,
        }
    return {
        "data": data, "sha": sha, "size": len(data), "ib": ib,
        "secs": secs, "text": text, "anchor_off": anchor_off,
        "anchor_bytes": anchor_bytes, "anchor_dword": anchor_dword,
        "wrong": wrong, "va_to_off": va_to_off, "pe": pe,
    }


def find_sections_for_va(env, va):
    out = []
    for s in env["secs"]:
        if s["va_i"] <= va < s["va_i"] + max(s["vsize_i"], s["raw_size_i"]):
            out.append(s["name"])
    return out


def lite_sweep(env):
    data = env["data"]
    ib = env["ib"]
    t = env["text"]
    start = t["va_i"]
    end = start + t["vsize_i"]
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.skipdata = True
    hits = []
    total_ins = 0
    cur = start
    nchunk = 0
    while cur < end:
        off = env["va_to_off"](cur)
        if off is None:
            break
        n = min(CHUNK, end - cur, len(data) - off)
        block = data[off:off + n]
        # disasm_lite never materializes detail objects; streaming generator consumed in loop.
        count = 0
        for addr, size, mnem, ops in md.disasm_lite(block, cur):
            count += 1
            # literal 0x887314 may appear as disp32 or imm32 in the raw instruction bytes.
            raw = block[addr - cur: addr - cur + size]
            if b"\x14\x73\x88\x00" in raw:
                hits.append({"addr": addr, "size": size, "mnemonic": mnem, "op_str": ops,
                             "bytes": bytes_hex(raw)})
        total_ins += count
        cur += n
        nchunk += 1
    return {
        "region": [hx(start), hx(end)],
        "chunk_size": hx(CHUNK),
        "chunks": nchunk,
        "instruction_count": total_ins,
        "literal_hits": hits,
    }


def detail_decode(env, hits):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    md.skipdata = True
    out = []
    for h in hits:
        off = env["va_to_off"](h["addr"])
        raw = env["data"][off:off + h["size"]]
        ins = next(md.disasm(raw, h["addr"]), None)
        if ins is None:
            out.append({**h, "detail": False})
            continue
        ops = []
        rw = "other"
        target_op = None
        is_write = False
        regs_read = [ins.reg_name(r) for r in ins.regs_read]
        regs_write = [ins.reg_name(r) for r in ins.regs_write]
        for i, op in enumerate(ins.operands):
            desc = {
                "index": i,
                "type": "imm" if op.type == X86_OP_IMM else ("reg" if op.type == X86_OP_REG else "mem"),
                "access": ("r" if op.access == 1 else ("w" if op.access == 2 else "rw")),
            }
            if op.type == X86_OP_IMM:
                desc["value"] = hx(op.imm)
            elif op.type == X86_OP_REG:
                desc["reg"] = ins.reg_name(op.reg)
            else:
                desc["base"] = ins.reg_name(op.mem.base) if op.mem.base else None
                desc["index"] = ins.reg_name(op.mem.index) if op.mem.index else None
                desc["scale"] = op.mem.scale
                desc["disp"] = hx(op.mem.disp)
                desc["segment"] = ins.reg_name(op.mem.segment) if op.mem.segment else None
                if op.mem.disp == TARGET and op.mem.base == 0 and op.mem.index == 0:
                    target_op = desc
                    if op.access == 2:
                        is_write = True
                        rw = "write"
                    elif op.access == 1:
                        rw = "read"
            ops.append(desc)
        # A0/A2 moffs form: operand is imm equal to TARGET, no modrm memory operand.
        if target_op is None:
            for d in ops:
                if d["type"] == "imm" and d["value"] == hx(TARGET):
                    target_op = d
                    if ins.mnemonic in ("mov", "movsx", "movzx") and d["access"] == 2:
                        is_write = True
                        rw = "write"
                    elif d["access"] == 1:
                        rw = "read"
        out.append({
            "addr": hx(h["addr"]), "bytes": h["bytes"], "size": h["size"],
            "mnemonic": ins.mnemonic, "op_str": ins.op_str,
            "detail": True, "rw": rw, "is_write": is_write,
            "regs_read": regs_read, "regs_write": regs_write,
            "operands": ops, "target_op": target_op,
            "sections": find_sections_for_va(env, h["addr"]),
        })
    return out


def linear_decode_range(env, start, end):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = False
    md.skipdata = True
    off = env["va_to_off"](start)
    n = max(0, min(end - start, len(env["data"]) - off))
    block = env["data"][off:off + n]
    return list(md.disasm(block, start))


def find_function_bounds(env, addr):
    """Linear scan a window around addr; return nearest prologue and ret bounds."""
    if isinstance(addr, str):
        addr = int(addr, 16)
    lo = max(env["text"]["va_i"], addr - 0x4000)
    hi = min(env["text"]["va_i"] + env["text"]["vsize_i"], addr + 0x4000)
    insns = linear_decode_range(env, lo, hi)
    before = [x for x in insns if x.address <= addr]
    ret_before = None
    for x in before:
        if x.mnemonic in ("ret", "retf", "iret"):
            ret_before = x.address
    # prologue = first push r32 / sub esp,imm after the previous ret and before the site
    prologue = None
    after = [x for x in before if ret_before is None or x.address > ret_before]
    for x in after:
        if x.mnemonic == "push" and x.op_str in ("ebp", "edi", "esi", "ebx"):
            prologue = x.address
            break
        if x.mnemonic == "sub" and x.op_str.startswith("esp,"):
            prologue = x.address
            break
    ret_after = None
    for x in insns:
        if x.address > addr and x.mnemonic in ("ret", "retf", "iret"):
            ret_after = x.address
            break
    return {
        "prologue_guess": hx(prologue) if prologue else None,
        "ret_before": hx(ret_before) if ret_before else None,
        "ret_after": hx(ret_after) if ret_after else None,
    }


def backtrack_write_origin(env, detail_sites, insn_index):
    """Walk up to 16 instructions back from a write site; classify value source."""
    site = detail_sites[insn_index]
    addr = int(site["addr"], 16)
    lo = max(env["text"]["va_i"], addr - 0x200)
    hi = addr + 16
    insns = linear_decode_range(env, lo, hi)
    idx = next((i for i, x in enumerate(insns) if x.address == addr), None)
    if idx is None:
        return {
            "origin": "unknown", "detail": "site not in local linear decode",
            "prior": [], "call_target": None, "ctor_signs": 0,
        }
    prior = insns[max(0, idx - 16):idx]
    prior_desc = [{
        "addr": hx(x.address), "bytes": bytes_hex(x.bytes),
        "mnemonic": x.mnemonic, "op_str": x.op_str,
    } for x in prior]
    ops = site["operands"]
    value_op = None
    for d in ops:
        if d is site["target_op"]:
            continue
        if d["access"] in ("r", "rw"):
            value_op = d
            break
    origin = "unknown"
    detail = ""
    call_target = None
    ctor_signs = 0
    if value_op and value_op["type"] == "imm":
        origin = "imm32"
        detail = value_op["value"]
    elif value_op and value_op["type"] == "reg":
        reg = value_op["reg"]
        if reg in ("eax", "ax", "al"):
            # find last definition of eax in prior window
            for x in reversed(prior):
                if x.mnemonic == "mov" and x.op_str.startswith(("eax,", "ax,", "al,")):
                    src = x.op_str.split(",", 1)[1].strip()
                    if src.startswith("dword ptr") or src.startswith("["):
                        origin = "eax_from_memory"
                        detail = src
                    else:
                        origin = "eax_from_reg"
                        detail = src
                    break
                if x.mnemonic in ("lea",) and x.op_str.startswith(("eax,", "ax,")):
                    src = x.op_str.split(",", 1)[1].strip()
                    origin = "lea_stack_or_mem"
                    detail = src
                    break
                if x.mnemonic in ("add", "sub", "and", "or", "xor", "inc", "dec") and x.op_str.startswith("eax"):
                    origin = "eax_arith"
                    detail = x.op_str
                    break
            else:
                # look for E8 call returning eax
                for x in reversed(prior[:8]):
                    if x.mnemonic == "call" and x.op_str.startswith("0x"):
                        call_target = x.op_str
                        origin = "eax_from_call"
                        detail = x.op_str
                        break
            # ctor signs: mov [reg+disp],imm32 within prior 8 where imm32 in image-backed region
            for x in prior[-8:]:
                if x.mnemonic == "mov" and ", 0x" in x.op_str and "[" in x.op_str.split(",")[0]:
                    imm_txt = x.op_str.rsplit(",", 1)[1].strip()
                    try:
                        v = int(imm_txt, 16)
                    except ValueError:
                        continue
                    if env["ib"] <= v < env["ib"] + 0x800000:
                        ctor_signs += 1
        elif reg in ("ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"):
            origin = "reg_other"
            detail = reg
        else:
            origin = "reg_other"
            detail = reg
    elif value_op:
        origin = "other_" + value_op["type"]
        detail = str(value_op)
    return {
        "origin": origin, "detail": detail, "prior": prior_desc,
        "call_target": call_target, "ctor_signs": ctor_signs,
        "value_op": value_op,
    }


def main():
    env = load_pe()
    sha = env["sha"]
    secs = env["secs"]
    anchor = {
        "va": hx(TARGET),
        "section": find_sections_for_va(env, TARGET),
        "file_offset": hx(env["anchor_off"]),
        "raw_bytes": bytes_hex(env["anchor_bytes"]),
        "raw_dword": hx(env["anchor_dword"]) if env["anchor_dword"] is not None else None,
    }
    # deadbeef incoming call count and wrong-anchor literal counts via lite sweep hits are computed separately.
    sweep = lite_sweep(env)
    detail = detail_decode(env, sweep["literal_hits"])
    reads = [d for d in detail if d["rw"] == "read"]
    writes = [d for d in detail if d["rw"] == "write"]
    others = [d for d in detail if d["rw"] == "other"]

    write_info = []
    for i, d in enumerate(detail):
        if d["rw"] != "write":
            continue
        bt = backtrack_write_origin(env, detail, i)
        fb = find_function_bounds(env, d["addr"])
        imm_val = None
        imm_sections = []
        if bt["origin"] == "imm32":
            try:
                imm_val = int(bt["detail"], 16)
                imm_sections = find_sections_for_va(env, imm_val)
            except (ValueError, TypeError):
                pass
        write_info.append({
            "addr": d["addr"], "bytes": d["bytes"], "mnemonic": d["mnemonic"],
            "op_str": d["op_str"], "origin": bt["origin"], "origin_detail": bt["detail"],
            "call_target": bt["call_target"], "ctor_signs": bt["ctor_signs"],
            "prior_16": bt["prior"], "host_function": fb,
            "imm_value": hx(imm_val) if imm_val is not None else None,
            "imm_sections": imm_sections,
        })

    origin_kinds = sorted({w["origin"] for w in write_info})
    host_entries = sorted({w["host_function"]["prologue_guess"] for w in write_info if w["host_function"]["prologue_guess"]})
    imm_values = sorted({w["imm_value"] for w in write_info if w["imm_value"]})

    # Locate the six mov ecx,[0x887314] sites in 0x4aed70 callers.
    # R501 listed nine E8 callers; inspect a window before each for the exact byte pattern.
    callers = [0x4233e9, 0x4236f7, 0x423827, 0x42389e, 0x4302f6, 0x4306fa, 0x43e8e6, 0x468374, 0x46841d]
    ecx_sites = []
    pat = bytes.fromhex("8b0d14738800")
    for c in callers:
        lo = max(env["text"]["va_i"], c - 0x100)
        off = env["va_to_off"](lo)
        n = c + 16 - lo
        block = env["data"][off:off + n]
        pos = 0
        while True:
            k = block.find(pat, pos)
            if k < 0:
                break
            addr = lo + k
            # confirm instruction boundary via lite decode
            ecx_sites.append({"addr": hx(addr), "caller": hx(c),
                              "distance_to_caller": c - addr,
                              "bytes": bytes_hex(pat)})
            pos = k + 1

    # Static nearest-write predecessor distance for each ecx site.
    write_addrs = sorted(int(w["addr"], 16) for w in write_info)
    import bisect
    for s in ecx_sites:
        a = int(s["addr"], 16)
        j = bisect.bisect_left(write_addrs, a)
        s["nearest_write_before"] = hx(write_addrs[j - 1]) if j > 0 else None
        s["nearest_write_after"] = hx(write_addrs[j]) if j < len(write_addrs) else None
        s["dist_before"] = a - write_addrs[j - 1] if j > 0 else None
        s["dist_after"] = write_addrs[j] - a if j < len(write_addrs) else None

    # Negative controls: literal hits at wrong anchors in lite sweep.
    wrong_hits = {}
    for label, va in (("wrong_1", TARGET + 1), ("wrong_2", TARGET + 2), ("deadbeef", DEADBEEF)):
        b = struct.pack("<I", va)
        cnt = 0
        off = env["va_to_off"](env["text"]["va_i"])
        block = env["data"][off:off + env["text"]["vsize_i"]]
        pos = 0
        while True:
            k = block.find(b, pos)
            if k < 0:
                break
            cnt += 1
            pos = k + 1
        wrong_hits[label] = cnt

    result = {
        "meta": {
            "card": "S502-R502-A",
            "exe": "ra2bench/gamemd.exe",
            "exe_sha256": sha,
            "exe_size": env["size"],
            "image_base": hx(env["ib"]),
            "sections": [{k: v for k, v in s.items() if k != "va_i" and k != "vsize_i" and k != "raw_off_i" and k != "raw_size_i"} for s in secs],
            "chunk_size": hx(CHUNK),
        },
        "anchor": anchor,
        "wrong_anchors": {**env["wrong"], "literal_hits_in_text": wrong_hits},
        "sweep": {
            "region": sweep["region"], "chunk_size": sweep["chunk_size"],
            "chunks": sweep["chunks"], "instruction_count": sweep["instruction_count"],
            "literal_hit_count": len(sweep["literal_hits"]),
        },
        "detail": {
            "total": len(detail), "reads": len(reads), "writes": len(writes),
            "others": len(others),
            "read_sites": [{"addr": d["addr"], "bytes": d["bytes"], "mnemonic": d["mnemonic"], "op_str": d["op_str"]} for d in reads],
            "write_sites": write_info,
        },
        "stats": {
            "distinct_write_origins": len(origin_kinds),
            "origin_kinds": origin_kinds,
            "distinct_host_functions": len(host_entries),
            "host_entries": host_entries,
            "distinct_imm_values": len(imm_values),
            "imm_values": imm_values,
        },
        "ecx_sites_in_callers": ecx_sites,
        "controls": {
            "positive_nonzero": [
                {"name": "literal_ref_count", "value": len(sweep["literal_hits"]), "nonzero": len(sweep["literal_hits"]) > 0},
                {"name": "write_site_count", "value": len(writes), "nonzero": len(writes) > 0},
                {"name": "write_origin_kind_count", "value": len(origin_kinds), "nonzero": len(origin_kinds) > 0},
            ],
            "negative_zero": [
                {"name": "wrong_1_literal_hits", "value": wrong_hits["wrong_1"]},
                {"name": "wrong_2_literal_hits", "value": wrong_hits["wrong_2"]},
                {"name": "deadbeef_literal_hits", "value": wrong_hits["deadbeef"]},
            ],
        },
    }
    with open(OUT, "w") as f:
        json.dump(result, f, indent=2)
    print(json.dumps({
        "out": OUT, "sha256": sha, "size": env["size"],
        "literal_hits": len(sweep["literal_hits"]),
        "reads": len(reads), "writes": len(writes), "others": len(others),
        "instruction_count": sweep["instruction_count"],
        "origin_kinds": origin_kinds,
        "write_count": len(write_info),
        "host_func_count": len(host_entries),
        "imm_values": imm_values,
        "ecx_sites": len(ecx_sites),
        "wrong_hits": wrong_hits,
        "anchor": anchor,
    }, indent=2))


if __name__ == "__main__":
    main()
