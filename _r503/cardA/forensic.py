#!/usr/bin/env python3
"""S503-R503-A one-shot static forensic for five upstream global slots.

Targets: 0x8872fc 0x887300 0x88730c 0x887310 0x88731c plus 0x887314.
Runs fully offline on t628. Reads gamemd.exe, verifies PE anchors, does
64KB chunked disasm_lite over .text, detail-decodes only literal hits,
classifies read/write, backtracks write origins, infers host functions,
cross-counts slots per function, checks data layout and indirect calls
near read sites. All measurements go to raw_results.json. No backticks.
"""
import hashlib
import json
import os
import struct

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "raw_results.json")

TARGETS = [0x8872FC, 0x887300, 0x88730C, 0x887310, 0x88731C, 0x887314]
UPSTREAM = [0x8872FC, 0x887300, 0x88730C, 0x887310, 0x88731C]
PRIMARY = 0x887314
CHUNK = 0x10000
DEADBEEF = 0xDEADBEEF
# card listed pattern 2c738800 which does not match 0x8872fc; count it as extra
CARD_EXTRA_PATTERN = 0x88732C


def hx(v):
    return hex(v) if v is not None else None


def bh(b):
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
        secs.append({
            "name": name,
            "rva": hx(s.VirtualAddress),
            "va": hx(ib + s.VirtualAddress),
            "va_i": ib + s.VirtualAddress,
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
    dsec = next(s for s in secs if s["name"] == ".data")
    return {
        "data": data, "sha": sha, "size": len(data), "ib": ib,
        "secs": secs, "text": text, "data_sec": dsec,
        "va_to_off": va_to_off, "pe": pe,
    }


def sections_for_va(env, va):
    out = []
    for s in env["secs"]:
        if s["va_i"] <= va < s["va_i"] + max(s["vsize_i"], s["raw_size_i"]):
            out.append(s["name"])
    return out


def read_dword_at(env, va):
    off = env["va_to_off"](va)
    if off is None or off + 4 > len(env["data"]):
        return {"va": hx(va), "file_offset": None, "raw_bytes": None, "dword": None}
    raw = env["data"][off:off + 4]
    return {
        "va": hx(va), "file_offset": hx(off), "raw_bytes": bh(raw),
        "dword": hx(struct.unpack("<I", raw)[0]),
    }


def byte_pattern_count(env, va):
    pat = struct.pack("<I", va)
    block = env["data"][env["text"]["raw_off_i"]:
                        env["text"]["raw_off_i"] + env["text"]["raw_size_i"]]
    cnt = 0
    pos = 0
    while True:
        k = block.find(pat, pos)
        if k < 0:
            break
        cnt += 1
        pos = k + 1
    return cnt


def lite_sweep(env):
    data = env["data"]
    t = env["text"]
    start = t["va_i"]
    end = start + t["vsize_i"]
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.skipdata = True
    pats = [(va, struct.pack("<I", va)) for va in TARGETS]
    hits = []
    total = 0
    cur = start
    nchunk = 0
    while cur < end:
        off = env["va_to_off"](cur)
        if off is None:
            break
        n = min(CHUNK, end - cur, len(data) - off)
        block = data[off:off + n]
        for addr, size, mnem, ops in md.disasm_lite(block, cur):
            total += 1
            raw = block[addr - cur: addr - cur + size]
            found = [va for va, p in pats if p in raw]
            if found:
                hits.append({
                    "addr": addr, "size": size, "mnemonic": mnem, "op_str": ops,
                    "bytes": bh(raw), "slots": found,
                })
        cur += n
        nchunk += 1
    return {
        "region": [hx(start), hx(end)], "chunk_size": hx(CHUNK),
        "chunks": nchunk, "instruction_count": total, "hits": hits,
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
            continue
        regs_read = [ins.reg_name(r) for r in ins.regs_read]
        regs_write = [ins.reg_name(r) for r in ins.regs_write]
        ops = []
        for i, op in enumerate(ins.operands):
            d = {
                "index": i,
                "type": "imm" if op.type == X86_OP_IMM else ("reg" if op.type == X86_OP_REG else "mem"),
                "access": "r" if op.access == 1 else ("w" if op.access == 2 else "rw"),
            }
            if op.type == X86_OP_IMM:
                d["value"] = hx(op.imm)
            elif op.type == X86_OP_REG:
                d["reg"] = ins.reg_name(op.reg)
                d["capstone_reg"] = int(op.reg)
            else:
                d["base"] = ins.reg_name(op.mem.base) if op.mem.base else None
                d["indexreg"] = ins.reg_name(op.mem.index) if op.mem.index else None
                d["scale"] = op.mem.scale
                d["disp"] = hx(op.mem.disp)
                d["segment"] = ins.reg_name(op.mem.segment) if op.mem.segment else None
            ops.append(d)
        for slot in h["slots"]:
            rw = "other"
            target_op = None
            for d in ops:
                if d["type"] == "mem" and d["disp"] == hx(slot) and not d["base"] and not d["indexreg"]:
                    target_op = d
                    rw = "write" if d["access"] == "w" else ("read" if d["access"] == "r" else "rw")
                    break
            if target_op is None:
                for d in ops:
                    if d["type"] == "imm" and d["value"] == hx(slot):
                        target_op = d
                        if ins.mnemonic in ("mov", "movsx", "movzx") and d["access"] == "w":
                            rw = "write"
                        elif d["access"] == "r":
                            rw = "read"
                        break
            out.append({
                "addr": hx(h["addr"]), "addr_i": h["addr"], "size": h["size"],
                "bytes": h["bytes"], "mnemonic": ins.mnemonic, "op_str": ins.op_str,
                "slot": hx(slot), "slot_i": slot, "rw": rw,
                "regs_read": regs_read, "regs_write": regs_write,
                "operands": ops, "target_op": target_op,
                "sections": sections_for_va(env, h["addr"]),
            })
    return out


def linear_decode(env, start, end):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = False
    md.skipdata = True
    off = env["va_to_off"](start)
    if off is None:
        return []
    n = max(0, min(end - start, len(env["data"]) - off))
    return list(md.disasm(env["data"][off:off + n], start))


def find_function_bounds(env, addr):
    lo = max(env["text"]["va_i"], addr - 0x4000)
    hi = min(env["text"]["va_i"] + env["text"]["vsize_i"], addr + 0x4000)
    insns = linear_decode(env, lo, hi)
    before = [x for x in insns if x.address <= addr]
    ret_before = None
    for x in before:
        if x.mnemonic in ("ret", "retf", "iret"):
            ret_before = x.address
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
        "prologue_guess": hx(prologue), "ret_before": hx(ret_before),
        "ret_after": hx(ret_after),
    }


def normalize_src(src):
    if not src:
        return src
    for va in TARGETS:
        for tok in ("[0x%x]" % va, "[%xh]" % va):
            if tok in src.lower():
                return "slot:" + hx(va)
    low = src.lower()
    if "ebp" in low or "esp" in low:
        return "stack_slot"
    return src


def backtrack_origin(env, detail_site):
    addr = detail_site["addr_i"]
    lo = max(env["text"]["va_i"], addr - 0x200)
    insns = linear_decode(env, lo, addr + 16)
    idx = next((i for i, x in enumerate(insns) if x.address == addr), None)
    if idx is None:
        return {"origin": "unknown", "detail": None, "prior": [], "call_target": None}
    prior = insns[max(0, idx - 16):idx]
    prior_desc = [{
        "addr": hx(x.address), "bytes": bh(x.bytes),
        "mnemonic": x.mnemonic, "op_str": x.op_str,
    } for x in prior]
    # Only count an operand as the written value if its access is read or rw.
    # Pure write operands are destination registers and must not be mistaken for
    # immediate constants elsewhere in the instruction (Capstone access flags).
    ops = detail_site["operands"]
    t = detail_site["target_op"]
    anchors = []
    for d in ops:
        # Skip the target address operand by index; every other read/rw operand
        # participates in the write value and gets classified below.
        if d is not t:
            anchors.append(d)
    imm_candidates = [d for d in anchors if d["type"] == "imm"]
    origin = "unknown"
    detail = None
    call_target = None
    if imm_candidates:
        origin = "imm32"
        detail = imm_candidates[0]["value"]
    elif anchors and anchors[0]["type"] == "reg":
        reg = anchors[0]["reg"]
        if reg in ("eax", "ax", "al"):
            for x in reversed(prior):
                if x.mnemonic == "mov" and x.op_str.startswith(("eax,", "ax,", "al,")):
                    src = x.op_str.split(",", 1)[1].strip()
                    if "ptr" in src or src.startswith("["):
                        origin = "eax_from_memory"
                        detail = normalize_src(src)
                    else:
                        origin = "eax_from_reg"
                        detail = src
                    break
                if x.mnemonic == "lea" and x.op_str.startswith(("eax,", "ax,")):
                    origin = "lea_stack_or_mem"
                    detail = normalize_src(x.op_str.split(",", 1)[1].strip())
                    break
                if x.mnemonic in ("add", "sub", "and", "or", "xor", "inc", "dec") and x.op_str.startswith("eax"):
                    origin = "eax_arith"
                    detail = x.op_str
                    break
            else:
                for x in reversed(prior[:8]):
                    if x.mnemonic == "call" and x.op_str.startswith("0x"):
                        call_target = x.op_str
                        origin = "eax_from_call"
                        detail = x.op_str
                        break
        else:
            origin = "reg_other"
            detail = reg
    elif anchors:
        origin = "other_" + anchors[0]["type"]
        detail = str(anchors[0])
    return {
        "origin": origin, "detail": detail, "prior": prior_desc,
        "call_target": call_target, "value_op": anchors[0] if anchors else None,
    }


def next_insns(env, addr_after, count=4, max_bytes=32):
    insns = linear_decode(env, addr_after, addr_after + max_bytes)
    return [{
        "addr": hx(x.address), "bytes": bh(x.bytes),
        "mnemonic": x.mnemonic, "op_str": x.op_str,
    } for x in insns[:count]]


def check_object_pointer(env, site):
    after = next_insns(env, site["addr_i"] + site["size"])
    indirect = []
    mov_eax_mem = []
    raw_hits = []
    for x in after:
        b = x["bytes"]
        if any(p in b for p in ("ff10", "ff50", "ff90")):
            raw_hits.append(x["addr"])
        if x["mnemonic"] == "call" and "[" in x["op_str"]:
            indirect.append(x["addr"])
        if x["mnemonic"] == "mov" and x["op_str"].startswith("eax,") and "[" in x["op_str"]:
            mov_eax_mem.append(x["addr"])
    return {
        "addr": site["addr"], "next": after,
        "indirect_call": indirect, "mov_eax_mem": mov_eax_mem,
        "raw_pattern": raw_hits,
    }


def main():
    env = load_pe()
    results = {
        "meta": {
            "card": "S503-R503-A", "role": "executor", "family": "hy4",
            "exe": "ra2bench/gamemd.exe", "exe_sha256": env["sha"],
            "exe_size": env["size"], "image_base": hx(env["ib"]),
            "sections": [{k: v for k, v in s.items() if k not in ("va_i", "vsize_i", "raw_off_i", "raw_size_i")}
                         for s in env["secs"]],
            "chunk_size": hx(CHUNK), "targets": [hx(v) for v in TARGETS],
            "upstream": [hx(v) for v in UPSTREAM],
        }
    }

    # anchor verification for all six slots
    results["anchors"] = {hx(v): read_dword_at(env, v) for v in TARGETS}
    results["slot_sections"] = {hx(v): sections_for_va(env, v) for v in TARGETS}

    # data layout 0x8872f0..0x887324
    layout = []
    a = 0x8872F0
    while a <= 0x887324:
        d = read_dword_at(env, a)
        d["is_target"] = a in TARGETS
        d["name"] = ("0x887314" if a == PRIMARY else ("upstream" if a in UPSTREAM else ""))
        layout.append(d)
        a += 4
    results["data_layout"] = layout

    # byte pattern cross count
    pats = {hx(v): byte_pattern_count(env, v) for v in TARGETS}
    pats[hx(CARD_EXTRA_PATTERN)] = byte_pattern_count(env, CARD_EXTRA_PATTERN)
    results["byte_pattern_counts"] = pats

    # negative controls: wrong anchors +1/+2 and deadbeef
    neg = {}
    for v in TARGETS:
        neg[hx(v)] = {
            "wrong_1": byte_pattern_count(env, v + 1),
            "wrong_2": byte_pattern_count(env, v + 2),
        }
    neg["deadbeef"] = byte_pattern_count(env, DEADBEEF)
    results["negative_controls"] = neg

    # lite sweep + detail
    sweep = lite_sweep(env)
    detail = detail_decode(env, sweep["hits"])
    results["sweep"] = {
        "region": sweep["region"], "chunk_size": sweep["chunk_size"],
        "chunks": sweep["chunks"], "instruction_count": sweep["instruction_count"],
        "total_literal_hits": len(sweep["hits"]), "total_detail_records": len(detail),
    }

    per_slot = {}
    write_sites_all = []
    for v in TARGETS:
        key = hx(v)
        recs = [d for d in detail if d["slot_i"] == v]
        reads = [d for d in recs if d["rw"] == "read"]
        writes = [d for d in recs if d["rw"] == "write"]
        others = [d for d in recs if d["rw"] not in ("read", "write")]
        read_dist = {}
        for d in reads:
            read_dist[d["bytes"]] = read_dist.get(d["bytes"], 0) + 1
        write_dist = {}
        for d in writes:
            write_dist[d["bytes"]] = write_dist.get(d["bytes"], 0) + 1
        wsites = []
        for d in writes:
            bt = backtrack_origin(env, d)
            fb = find_function_bounds(env, d["addr_i"])
            imm_val = None
            if bt["origin"] == "imm32" and bt["detail"]:
                try:
                    imm_val = int(bt["detail"], 16)
                except ValueError:
                    pass
            site = {
                "addr": d["addr"], "bytes": d["bytes"], "mnemonic": d["mnemonic"],
                "op_str": d["op_str"], "origin": bt["origin"],
                "origin_detail": bt["detail"], "call_target": bt["call_target"],
                "host_function": fb, "imm_value": hx(imm_val) if imm_val is not None else None,
                "imm_is_image_va": bool(imm_val is not None and env["ib"] <= imm_val < env["ib"] + 0x800000),
                "imm_is_tiny": bool(imm_val is not None and imm_val <= 0x10),
                "prior_16": bt["prior"],
            }
            wsites.append(site)
            write_sites_all.append({"slot": key, **{k: site[k] for k in (
                "addr", "bytes", "mnemonic", "op_str", "origin", "origin_detail",
                "call_target", "host_function", "imm_value", "imm_is_image_va", "imm_is_tiny")}})
        obj = []
        for d in reads:
            obj.append(check_object_pointer(env, d))
        indirect_sites = [o["addr"] for o in obj if o["indirect_call"] or o["raw_pattern"]]
        mov_eax_sites = [o["addr"] for o in obj if o["mov_eax_mem"]]
        host_entries = sorted({w["host_function"]["prologue_guess"] for w in wsites
                               if w["host_function"]["prologue_guess"]})
        imm_non_tiny = [w for w in wsites if w["imm_value"] and not w["imm_is_tiny"]]
        per_slot[key] = {
            "literal_hits": len(recs), "reads": len(reads), "writes": len(writes),
            "others": len(others),
            "read_byte_distribution": read_dist, "write_byte_distribution": write_dist,
            "write_sites": wsites,
            "read_site_sample": [{"addr": d["addr"], "bytes": d["bytes"], "op_str": d["op_str"]}
                                 for d in reads[:12]],
            "host_entries": host_entries,
            "imm32_write_count": sum(1 for w in wsites if w["origin"] == "imm32"),
            "imm32_non_tiny_count": len(imm_non_tiny),
            "imm32_non_tiny_detail": [{"addr": w["addr"], "imm": w["imm_value"],
                                       "image_va": w["imm_is_image_va"]} for w in imm_non_tiny],
            "indirect_call_near_reads": len(indirect_sites),
            "mov_eax_mem_near_reads": len(mov_eax_sites),
            "object_pointer_sites": len(set(indirect_sites) | set(mov_eax_sites)),
            "object_pointer_examples": [o for o in obj if (o["indirect_call"] or o["mov_eax_mem"])][:6],
        }
    results["per_slot"] = per_slot
    results["all_write_sites"] = write_sites_all

    # cross slot host sets and multi-slot functions
    hostsets = {}
    for v in UPSTREAM:
        key = hx(v)
        hostsets[key] = set(per_slot[key]["host_entries"])
    pair = {}
    for i, a in enumerate(UPSTREAM):
        for b in UPSTREAM[i + 1:]:
            ka, kb = hx(a), hx(b)
            inter = sorted(hostsets[ka] & hostsets[kb])
            pair[ka + "_and_" + kb] = {"count": len(inter), "entries": inter}
    func_slots = {}
    for v in UPSTREAM:
        key = hx(v)
        for h in hostsets[key]:
            func_slots.setdefault(h, []).append(key)
    multi = {h: sorted(s) for h, s in func_slots.items() if len(s) >= 2}
    results["cross_slot"] = {
        "host_sets": {k: sorted(v) for k, v in hostsets.items()},
        "pairwise_intersections": pair,
        "functions_writing_multiple_upstream_slots": multi,
        "multi_function_count": len(multi),
        "primary_host_entries": per_slot[hx(PRIMARY)]["host_entries"],
        "primary_and_upstream_shared": sorted(
            set(per_slot[hx(PRIMARY)]["host_entries"]) &
            set().union(*hostsets.values())),
    }

    # controls
    pos = [
        {"name": "total_literal_refs", "value": len(sweep["hits"]), "nonzero": len(sweep["hits"]) > 0},
        {"name": "total_write_sites", "value": len(write_sites_all), "nonzero": len(write_sites_all) > 0},
        {"name": "multi_slot_function_count", "value": len(multi), "nonzero": len(multi) > 0},
        {"name": "max_pairwise_host_intersection", "value": max(x["count"] for x in pair.values()),
         "nonzero": max(x["count"] for x in pair.values()) > 0},
    ]
    negvals = []
    for k, d in neg.items():
        if k == "deadbeef":
            negvals.append({"name": "deadbeef_literal_hits", "value": d})
        else:
            negvals.append({"name": k + "_wrong1_hits", "value": d["wrong_1"]})
            negvals.append({"name": k + "_wrong2_hits", "value": d["wrong_2"]})
    results["controls"] = {"positive_nonzero": pos, "negative_zero": negvals}

    with open(OUT, "w") as f:
        json.dump(results, f, indent=2)

    # compact stdout summary for downstream writeup
    compact = {
        "out": OUT, "sha256": env["sha"], "size": env["size"],
        "image_base": hx(env["ib"]),
        "anchors": results["anchors"],
        "byte_pattern_counts": pats,
        "negative_controls": neg,
        "sweep": results["sweep"],
        "per_slot": {k: {
            "literal_hits": v["literal_hits"], "reads": v["reads"], "writes": v["writes"],
            "read_byte_distribution": v["read_byte_distribution"],
            "write_byte_distribution": v["write_byte_distribution"],
            "host_entries": v["host_entries"],
            "imm32_write_count": v["imm32_write_count"],
            "imm32_non_tiny_count": v["imm32_non_tiny_count"],
            "imm32_non_tiny_detail": v["imm32_non_tiny_detail"],
            "indirect_call_near_reads": v["indirect_call_near_reads"],
            "mov_eax_mem_near_reads": v["mov_eax_mem_near_reads"],
            "object_pointer_sites": v["object_pointer_sites"],
            "write_site_origins": {w["addr"]: [w["origin"], w["origin_detail"], w["host_function"]["prologue_guess"]]
                                   for w in v["write_sites"]},
        } for k, v in per_slot.items()},
        "cross_slot": results["cross_slot"],
        "data_layout": results["data_layout"],
        "controls": results["controls"],
    }
    print(json.dumps(compact, indent=2))


if __name__ == "__main__":
    main()
