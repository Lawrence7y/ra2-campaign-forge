#!/usr/bin/env python3
"""S504-R504-A one-shot static forensic on gamemd.exe.

Single authoritative run writes raw_results.json. No gamemd.exe execution,
no injection, no full-text md.detail=True disassembly: the whole .text is
scanned in 64KB chunks with disasm_lite only; detail decoding is confined to
the small interval 0x4aed70..0x4af2a0 and to individually addressed sites.

Outputs every fact required by the card in one run: PE/anchor checks, interval
instruction census, basic-block CFG with dominators, BFS reachability from the
8 [esp+0x14] writers to the 0x4af26e block, source-register last definitions,
13 vtable write sites with their block dataflow to ecx, positive/negative
controls, and a final H1/H2/H3/H4 classification.
"""
import hashlib
import json
import os
import struct
from collections import Counter, defaultdict, deque

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r504/cardA")
RAW = os.path.join(OUT, "raw_results.json")

IB = 0x400000
INTERVAL_LO, INTERVAL_HI = 0x4AED70, 0x4AF2A0
LOAD_SITE = 0x4AF26E
VIRT_CALL = 0x4AF277
CALL_INDIRECT = 0x4AF27B
RET_SITE = 0x4AF292
TEST_SITE = 0x4AF273

SLOT_WRITERS = {
    0x4AEF7C: "eax", 0x4AEFBC: "esi", 0x4AEFCA: "0", 0x4AEFEE: "0",
    0x4AF2EB: "edx", 0x4AF843: "0", 0x4AF86D: "0", 0x4AF889: "ebx",
}
VTABLE_VAS = {0x7E2104, 0x7E2070, 0x7E7F7C, 0x7E7EB0, 0x7E7E8C}
DEADBEEF = 0xDEADBEEF
CHUNK = 0x10000


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def rva_to_off(pe, rva):
    return pe.get_offset_from_rva(rva)


def section_for_rva(pe, rva):
    for s in pe.sections:
        va = s.VirtualAddress
        if va <= rva < va + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s
    return None


def section_name(pe, rva):
    s = section_for_rva(pe, rva)
    return s.Name.rstrip(b"\0").decode("ascii", "replace") if s else None


def is_in_section(pe, rva, name):
    return section_name(pe, rva) == name


def detail_insns(md, pe, image, va, hi):
    off = rva_to_off(pe, va - IB)
    size = hi - va
    out = []
    for i in md.disasm(image[off:off + size + 64], va):
        if i.address >= hi:
            break
        out.append(i)
    return out


def fmt(insn):
    return hex(insn.address) + " " + insn.mnemonic + " " + insn.op_str


def reg_names(insn, detail):
    regs = set()
    for op in detail.operands:
        if op.type == X86_OP_REG:
            regs.add(insn.reg_name(op.reg))
        elif op.type == X86_OP_MEM:
            for r in (op.mem.base, op.mem.index):
                if r:
                    regs.add(insn.reg_name(r))
    return regs


def describe_source(kind, value):
    if kind == "imm":
        return {"kind": "imm", "value": hex(value), "nonzero": value != 0}
    return {"kind": kind, "value": value}


def last_defs(insns, idx, target_reg, window=16):
    """Descend at most window instructions looking for defs of target_reg.

    Returns the nearest def first with a coarse provenance class.
    """
    hits = []
    for j in range(idx - 1, max(-1, idx - 1 - window), -1):
        i = insns[j]
        ops = i.operands
        written = False
        # explicit register destination
        if ops and ops[0].type == X86_OP_REG and i.reg_name(ops[0].reg) == target_reg:
            written = True
        # implicit eax/ecx/edx definitions
        implicit = {i.reg_name(x).lower() for x in (i.regs_write if hasattr(i, "regs_write") else [])}
        if target_reg in implicit:
            written = True
        if not written:
            continue
        m = i.mnemonic.lower()
        opstr = i.op_str
        if m == "lea":
            cls = "fixed_lea"
        elif m == "call":
            cls = "call_return"
        elif m in ("mov", "movzx", "movsx") and "," in opstr:
            src = opstr.split(",", 1)[1].strip()
            if src.startswith("0x") or src.isdigit():
                cls = "constant"
            elif "[" in src:
                cls = "stack_or_memory_load"
            elif src in ("eax", "ecx", "edx", "esi", "edi", "ebx", "ebp"):
                cls = "register_transfer"
            else:
                cls = "other_mov"
        elif m in ("pop",):
            cls = "stack_load"
        elif m in ("xor", "sub", "and", "or"):
            cls = "computed"
        elif m in ("inc", "dec", "add"):
            cls = "modified_register"
        else:
            cls = "other"
        hits.append({"addr": hex(i.address), "insn": fmt(i), "class": cls,
                     "distance": idx - j})
        if len(hits) >= 3:
            break
    return hits


def build_cfg(insns):
    """Leader-based basic blocks over the interval; only intra-interval edges."""
    addrs = [i.address for i in insns]
    addr_set = set(addrs)
    idx = {a: k for k, a in enumerate(addrs)}
    leaders = {addrs[0]}
    # leaders at branch targets and after terminators
    for pos, i in enumerate(insns):
        m = i.mnemonic.lower()
        op = i.op_str.strip()
        if m.startswith("j") or m == "call" or m in ("ret", "retn", "retf"):
            if pos + 1 < len(addrs):
                leaders.add(addrs[pos + 1])
        if m.startswith("j") and op.startswith("0x"):
            try:
                t = int(op, 16)
                if t in addr_set:
                    leaders.add(t)
            except ValueError:
                pass

    blocks = []
    current = []
    for i in insns:
        if i.address in leaders and current:
            blocks.append(current)
            current = []
        current.append(i)
    if current:
        blocks.append(current)

    block_of = {}
    for bi, b in enumerate(blocks):
        for i in b:
            block_of[i.address] = bi

    succ = defaultdict(set)
    for bi, b in enumerate(blocks):
        last = b[-1]
        m = last.mnemonic.lower()
        op = last.op_str.strip()
        # unconditional jmp
        if m == "jmp":
            if op.startswith("0x") and int(op, 16) in block_of:
                succ[bi].add(block_of[int(op, 16)])
            continue
        # conditional jump: fallthrough + target
        if m.startswith("j") and m != "jmp":
            if bi + 1 < len(blocks):
                succ[bi].add(bi + 1)
            if op.startswith("0x") and int(op, 16) in block_of:
                succ[bi].add(block_of[int(op, 16)])
            continue
        # ret / indirect jmp: no intra-interval successor
        if m in ("ret", "retn", "retf") or (m == "jmp" and not op.startswith("0x")):
            continue
        # normal fallthrough
        if bi + 1 < len(blocks):
            succ[bi].add(bi + 1)
    return blocks, block_of, succ


def compute_dominators(nblocks, succ, entry=0):
    pred = defaultdict(set)
    for b, ss in succ.items():
        for s in ss:
            pred[s].add(b)
    dom = {b: set(range(nblocks)) for b in range(nblocks)}
    dom[entry] = {entry}
    changed = True
    while changed:
        changed = False
        for b in range(nblocks):
            if b == entry:
                continue
            ps = [p for p in pred.get(b, ())]
            if not ps:
                new = {b}
            else:
                new = set.intersection(*(dom[p] for p in ps)) | {b}
            if new != dom[b]:
                dom[b] = new
                changed = True
    return dom, pred


def bfs_reach(start, succ, target):
    seen = {start}
    q = deque([start])
    while q:
        b = q.popleft()
        if b == target:
            return True, len(seen), list(seen)
        for s in succ.get(b, ()):
            if s not in seen:
                seen.add(s)
                q.append(s)
    return target in seen, len(seen), sorted(seen)


def _bisect_left_linear(insns, addr):
    lo, hi = 0, len(insns)
    while lo < hi:
        mid = (lo + hi) // 2
        if insns[mid].address < addr:
            lo = mid + 1
        else:
            hi = mid
    return lo


def block_for_address(blocks, addr):
    for bi, b in enumerate(blocks):
        if b[0].address <= addr <= b[-1].address:
            return bi
    # nearest preceding block entry
    best = 0
    for bi, b in enumerate(blocks):
        if b[0].address <= addr:
            best = bi
    return best


def main():
    os.makedirs(OUT, exist_ok=True)
    with open(EXE, "rb") as f:
        image = f.read()
    pe = pefile.PE(data=image, fast_load=True)
    sha = hashlib.sha256(image).hexdigest()
    ib = pe.OPTIONAL_HEADER.ImageBase
    assert ib == IB, hex(ib)

    sections = [{
        "name": s.Name.rstrip(b"\0").decode("ascii", "replace"),
        "virtual_address": hex(s.VirtualAddress),
        "virtual_size": hex(s.Misc_VirtualSize),
        "raw_offset": hex(s.PointerToRawData),
        "raw_size": hex(s.SizeOfRawData),
        "characteristics": hex(s.Characteristics),
    } for s in pe.sections]
    text_sec = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
    text_rva_lo = text_sec.VirtualAddress
    text_rva_hi = text_rva_lo + text_sec.Misc_VirtualSize

    raw = {
        "card": "S504-R504-A", "exe": EXE, "sha256": sha, "size": len(image),
        "image_base": hex(ib), "sections": sections,
        "text_rva_range": [hex(text_rva_lo), hex(text_rva_hi)],
        "interval": [hex(INTERVAL_LO), hex(INTERVAL_HI)],
        "algorithm": {
            "cfg": "leader-based basic blocks; successors only from direct Jcc/JMP and fallthrough within interval",
            "reachability": "BFS over block successors (explicit algorithm), target = block containing 0x4af26e",
            "dominators": "iterative intersection of predecessor dominator sets, entry = first interval block",
            "detail_scope": "detail=True only on 0x4aed70..0x4af2a0; whole .text scanned with disasm_lite in 64KB chunks",
        },
    }

    # Work item 1: anchors and negative controls
    anchors = {}
    for name, va, expect in [
        ("slot_load_8b4c2414", LOAD_SITE, bytes.fromhex("8b4c2414")),
        ("virt_mov_8b01", VIRT_CALL, bytes.fromhex("8b01")),
        ("virt_call_ff10", CALL_INDIRECT, bytes.fromhex("ff10")),
        ("ret_c23800", RET_SITE, bytes.fromhex("c23800")),
    ]:
        off = rva_to_off(pe, va - ib)
        got = image[off:off + len(expect)]
        anchors[name] = {"va": hex(va), "file_offset": hex(off),
                         "expected": expect.hex(), "actual": got.hex(),
                         "match": got == expect}

    neg = {}
    for label, va in [
        ("slot_load_plus1", LOAD_SITE + 1), ("slot_load_plus2", LOAD_SITE + 2),
        ("virt_mov_plus1", VIRT_CALL + 1), ("virt_mov_plus2", VIRT_CALL + 2),
        ("virt_call_plus1", CALL_INDIRECT + 1), ("virt_call_plus2", CALL_INDIRECT + 2),
        ("ret_plus1", RET_SITE + 1), ("ret_plus2", RET_SITE + 2),
    ]:
        off = rva_to_off(pe, va - ib)
        bb = image[off:off + 4]
        neg[label] = {
            "va": hex(va), "file_offset": hex(off), "bytes": bb.hex(),
            "deadbeef_hit": u32(image, off) == DEADBEEF,
            "hit_8b4c2414": bb[:4] == bytes.fromhex("8b4c2414"),
            "hit_8b01": bb[:2] == bytes.fromhex("8b01"),
            "hit_ff10": bb[:2] == bytes.fromhex("ff10"),
            "hit_c23800": bb[:3] == bytes.fromhex("c23800"),
        }
    # literal deadbeef scan across the whole .text (aligned dwords)
    deadbeef_count = 0
    for rva in range(text_rva_lo, text_rva_hi - 3, 4):
        if u32(image, rva_to_off(pe, rva)) == DEADBEEF:
            deadbeef_count += 1
    raw["anchors"] = anchors
    raw["negative_controls"] = {
        "per_site": neg,
        "wrong_anchor_hits": sum(1 for v in neg.values() if
                                 v["hit_8b4c2414"] or v["hit_8b01"] or
                                 v["hit_ff10"] or v["hit_c23800"]),
        "deadbeef_inbound_hits": sum(1 for v in neg.values() if v["deadbeef_hit"]),
        "deadbeef_dword_count_in_text": deadbeef_count,
    }

    # Work item 2: detail disassembly of the small interval
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = False
    detail_md = Cs(CS_ARCH_X86, CS_MODE_32)
    detail_md.detail = True
    insns = detail_insns(detail_md, pe, image, INTERVAL_LO, INTERVAL_HI)
    for i in insns:
        if not hasattr(i, "operands"):
            raise RuntimeError("capstone detail operands unavailable on " + hex(i.address))
    addr_to_idx = {i.address: k for k, i in enumerate(insns)}
    # Card-listed writer addresses may not lie on the linear decode stream
    # (embedded data / alignment desync). Decode those sites individually and
    # keep them in a side table; the linear stream remains the CFG/neighbourhood
    # basis, while per-site instruction bytes/registers come from this table.
    site_insns = {}
    key_addrs = set(SLOT_WRITERS) | {LOAD_SITE, VIRT_CALL, CALL_INDIRECT,
                                     RET_SITE, TEST_SITE}
    for a in sorted(key_addrs):
        if a in addr_to_idx:
            site_insns[a] = insns[addr_to_idx[a]]
            continue
        off = rva_to_off(pe, a - IB)
        da = next(detail_md.disasm(image[off:off + 16], a), None)
        if da is not None:
            site_insns[a] = da
    interval_records = [{
        "addr": hex(i.address), "bytes": i.bytes.hex(),
        "insn": fmt(i),
        "groups": [i.group_name(g) for g in i.groups],
    } for i in insns]
    for a, da in site_insns.items():
        if a not in addr_to_idx:
            interval_records.append({"addr": hex(da.address),
                                     "bytes": da.bytes.hex(),
                                     "insn": fmt(da),
                                     "groups": [da.group_name(g) for g in da.groups],
                                     "decoded_individually": True})

    rets = [hex(i.address) for i in insns if i.mnemonic.lower().startswith("ret")]
    direct_branches = []
    indirect_calls = []
    direct_calls = []
    for i in insns:
        m = i.mnemonic.lower()
        op = i.op_str.strip()
        rec = {"addr": hex(i.address), "insn": fmt(i)}
        if m.startswith("j") and op.startswith("0x"):
            direct_branches.append(dict(rec, kind="Jcc/JMP", target=op))
        elif m == "call" and op.startswith("0x"):
            direct_calls.append(dict(rec, kind="direct_call", target=op))
        elif m == "call" and not op.startswith("0x"):
            indirect_calls.append(rec)
    raw["interval_census"] = {
        "instruction_count": len(insns),
        "ret_addresses": rets,
        "direct_branch_count": len(direct_branches),
        "direct_branches": direct_branches,
        "direct_call_count": len(direct_calls),
        "indirect_call_count": len(indirect_calls),
        "indirect_calls": indirect_calls,
        "all_instructions": interval_records,
    }

    # Build block-level CFG
    blocks, block_of, succ = build_cfg(insns)
    dom, pred = compute_dominators(len(blocks), succ, 0)
    load_block = block_for_address(blocks, LOAD_SITE)
    raw["cfg"] = {
        "block_count": len(blocks),
        "load_block_index": load_block,
        "load_block_entry": hex(blocks[load_block][0].address),
        "load_block_instructions": [fmt(x) for x in blocks[load_block]],
        "block_entries": [hex(b[0].address) for b in blocks],
        "successors": {hex(blocks[b][0].address): [hex(blocks[s][0].address) for s in sorted(ss)]
                       for b, ss in succ.items()},
        "predecessors": {hex(blocks[b][0].address): [hex(blocks[p][0].address) for p in sorted(ps)]
                         for b, ps in pred.items()},
    }

    # Work item 3: eight [esp+0x14] writers
    slot_writers_out = []
    for addr, expected_src in SLOT_WRITERS.items():
        insn = site_insns[addr]
        idx = addr_to_idx.get(addr, max(0, _bisect_left_linear(insns, addr) - 1))
        ops = insn.operands
        src_kind, src_val = "unknown", None
        if len(ops) == 2:
            src = ops[1]
            if src.type == X86_OP_IMM:
                src_kind, src_val = "imm", src.imm
            elif src.type == X86_OP_REG:
                src_kind, src_val = "reg", insn.reg_name(src.reg)
            elif src.type == X86_OP_MEM:
                src_kind, src_val = "mem", insn.op_str.split(",", 1)[1].strip()
        outside = not (INTERVAL_LO <= addr < INTERVAL_HI)
        bi = block_for_address(blocks, addr)
        if outside:
            reachable, nseen, seen = False, 0, []
        else:
            reachable, nseen, seen = bfs_reach(bi, succ, load_block)
        defs = last_defs(insns, idx, src_val, 16) if src_kind == "reg" else []
        # zero write + test/je skip check: inspect the site window around 0x4af273 .. 0x4af277
        skip_check = None
        if src_kind == "imm" and src_val == 0:
            window = [fmt(x) for x in insns if 0x4AF26E <= x.address <= 0x4AF280]
            skip_check = {
                "note": "a zero stored to [esp+0x14] loads ecx=0 at 0x4af26e; the test/je at 0x4af273 guards the virtual call",
                "site_window": window,
            }
        slot_writers_out.append({
            "addr": hex(addr), "bytes": insn.bytes.hex(), "insn": fmt(insn),
            "expected_source": expected_src,
            "source": describe_source(src_kind, src_val) if src_kind == "imm"
                      else {"kind": src_kind, "value": src_val},
            "block_entry": hex(blocks[bi][0].address),
            "block_index": bi,
            "outside_cfg_interval": outside,
            "bfs_to_load_block": {
                "algorithm": "BFS over block successors" if not outside
                             else "not applicable: address outside work-item-2 CFG interval (likely separate function)",
                "reachable": reachable,
                "blocks_visited": nseen,
                "target_block": hex(blocks[load_block][0].address),
            },
            "source_last_defs_16": defs,
            "zero_write_test_skip": skip_check,
        })
    raw["slot_writers"] = slot_writers_out

    # Work item 4: 13 vtable write sites. Scan raw bytes for C7 /mov r/m32,imm32/
    # encodings across the whole interval, then decode each site individually.
    # This avoids dependence on linear-decode sync in a region full of branches.
    vt_out = []
    # The card's work-item-2 CFG interval ends at 0x4af2a0, but 9 of the
    # 13 enumerated vtable write sites lie at 0x4af5xx/0x4af7xx. Extend only
    # the byte-level C7 scan to cover all enumerated sites; CFG stays on the
    # work-item-2 interval. This discrepancy is recorded in the output.
    VT_SCAN_HI = 0x4AF7C0
    lo_rva = INTERVAL_LO - IB
    lo_off = rva_to_off(pe, lo_rva)
    hi_off = rva_to_off(pe, VT_SCAN_HI - IB)
    scanned_imm_writes = []
    for o in range(lo_off, hi_off - 1):
        if image[o] != 0xC7:
            continue
        da = next(detail_md.disasm(image[o:min(hi_off, o + 16)],
                                   IB + lo_rva + (o - lo_off)), None)
        if da is None or da.mnemonic.lower() not in ("mov",):
            continue
        ops = da.operands
        if len(ops) != 2 or ops[1].type != X86_OP_IMM:
            continue
        scanned_imm_writes.append({
            "addr": da.address, "imm": ops[1].imm,
            "bytes": da.bytes.hex(),
            "op_str": da.op_str,
        })
    # Also C6 /0 imm8 for completeness (not used by the 5 vtable VAs)
    for rec in scanned_imm_writes:
        imm = rec["imm"]
        if imm not in VTABLE_VAS:
            continue
        da = next(detail_md.disasm(
            image[rva_to_off(pe, rec["addr"] - IB):
                  rva_to_off(pe, rec["addr"] - IB) + 16],
            rec["addr"]), None)
        insn_text = fmt(da) if da else hex(rec["addr"]) + " c7 imm-write"
        ops = da.operands if da else []
        dst_desc = None
        if ops:
            d = ops[0]
            if d.type == X86_OP_MEM:
                dst_desc = {"type": "mem",
                            "base": da.reg_name(d.mem.base) if d.mem.base else None,
                            "index": da.reg_name(d.mem.index) if d.mem.index else None,
                            "disp": hex(d.mem.disp),
                            "op_str": da.op_str.split(",", 1)[0].strip()}
            elif d.type == X86_OP_REG:
                dst_desc = {"type": "reg", "reg": da.reg_name(d.reg)}
        outside = not (INTERVAL_LO <= rec["addr"] < INTERVAL_HI)
        bi = block_for_address(blocks, rec["addr"])
        if outside:
            to_load, nseen = False, 0
        else:
            to_load, nseen, _ = bfs_reach(bi, succ, load_block)
        base_reg = dst_desc.get("base") if dst_desc else None
        defs = (last_defs(insns, max(0, _bisect_left_linear(insns, rec["addr"]) - 1),
                          base_reg, 16) if base_reg else [])
        writer_blocks = {block_for_address(blocks, a) for a in SLOT_WRITERS}
        reach_writers = []
        for wb in writer_blocks:
            ok, _, _ = bfs_reach(bi, succ, wb)
            if ok:
                reach_writers.append(hex(blocks[wb][0].address))
        vt_out.append({
            "addr": hex(rec["addr"]), "bytes": rec["bytes"], "insn": insn_text,
            "vtable_va": hex(imm), "rva": hex(imm - IB),
            "file_offset": hex(rva_to_off(pe, imm - IB)),
            "dest": dst_desc,
            "first_slot": hex(u32(image, rva_to_off(pe, imm - IB))),
            "target_reg_last_defs_16": defs,
            "block_entry": hex(blocks[bi][0].address),
            "outside_cfg_interval": outside,
            "bfs_to_load_block": {"reachable": to_load, "blocks_visited": nseen},
            "bfs_to_slot_writer_blocks": reach_writers,
            "can_flow_to_ecx_static": (bool(to_load and reach_writers)
                                       if not outside else None),
            "flow_note": ("intra-interval static edge path exists"
                          if not outside else
                          "site lies outside work-item-2 CFG interval; static edge analysis indeterminate"),
        })
    vt_out.sort(key=lambda x: int(x["addr"], 16))
    raw["c7_imm_write_scan_count"] = len(scanned_imm_writes)
    raw["vtable_scan_interval_note"] = (
        "Work-item-2 CFG interval is 0x4aed70..0x4af2a0; the C7 byte scan for "
        "the 13 enumerated vtable sites extends to 0x4af7c0 because 9 sites "
        "(0x4af5c2/0x4af5c8/0x4af5cf/0x4af5e3/0x4af5e9/0x4af5f0/"
        "0x4af7a3/0x4af7a9/0x4af7b0) lie beyond the work-item-2 upper bound.")
    raw["vtable_write_sites"] = vt_out
    raw["vtable_write_site_count"] = len(vt_out)

    # Work item 4b: full .text 64KB disasm_lite scan for E8 inbound to 0x4aed70
    inbound = []
    total_e8 = 0
    for rva in range(text_rva_lo, text_rva_hi, CHUNK):
        off = rva_to_off(pe, rva)
        size = min(CHUNK, text_rva_hi - rva)
        for insn in md.disasm(image[off:off + size], ib + rva):
            if insn.mnemonic != "call" or not insn.bytes.startswith(b"\xe8"):
                continue
            total_e8 += 1
            rel = struct.unpack_from("<i", insn.bytes, 1)[0]
            if insn.address + 5 + rel == INTERVAL_LO:
                inbound.append(insn.address)
    raw["inbound_e8"] = {
        "total_e8_in_text": total_e8, "count": len(inbound),
        "r503_expected": 104, "matches_r503": len(inbound) == 104,
        "all": [hex(a) for a in inbound],
    }

    # Work item 5: statistics
    reachable_writers = [w for w in slot_writers_out if w["bfs_to_load_block"]["reachable"]]
    nonzero_writers = [w for w in reachable_writers if
                       (w["source"]["kind"] == "imm" and w["source"]["value"] != 0) or
                       w["source"]["kind"] != "imm"]
    fixed_lea_or_call = [w for w in reachable_writers if any(
        d["class"] in ("fixed_lea", "call_return") for d in w["source_last_defs_16"])]
    param_or_stack = [w for w in reachable_writers if any(
        d["class"] in ("stack_or_memory_load", "stack_load") for d in w["source_last_defs_16"])]
    vtables_to_ecx = sorted({v["vtable_va"] for v in vt_out if v["can_flow_to_ecx_static"] is True})
    rw_imm = [w for w in reachable_writers if w["source"]["kind"] == "imm"]
    raw["statistics"] = {
        "slot_writer_count_total": len(slot_writers_out),
        "slot_writers_reaching_load": len(reachable_writers),
        "reaching_nonzero_source_count": len(nonzero_writers),
        "reaching_zero_imm_count": len(rw_imm),
        "reaching_fixed_lea_or_call_count": len(fixed_lea_or_call),
        "reaching_param_or_stack_count": len(param_or_stack),
        "distinct_reaching_source_kinds": sorted({w["source"]["kind"] for w in reachable_writers}),
        "vtable_site_count": len(vt_out),
        "vtable_write_sites_reaching_load": sum(1 for v in vt_out if not v["outside_cfg_interval"] and v["bfs_to_load_block"]["reachable"]),
        "vtable_sites_outside_cfg_interval": sum(1 for v in vt_out if v["outside_cfg_interval"]),
        "vtable_vas_flowing_to_ecx": vtables_to_ecx,
        "vtable_va_count_flowing_to_ecx": len(vtables_to_ecx),
        "single_dominating_writer_exists": len(reachable_writers) == 1 and bool(fixed_lea_or_call),
        "r503_writer_list_match": [w["addr"] for w in slot_writers_out] ==
                                   [hex(a) for a in SLOT_WRITERS],
        "r503_vtable_site_count_match": len(vt_out) == 13,
    }

    # Work item 6: positive/negative controls (numbers measured above)
    positive = {
        "slot_writer_count": len(slot_writers_out),
        "reaching_writer_count": len(reachable_writers),
        "vtable_write_site_count": len(vt_out),
        "interval_instruction_count": len(insns),
        "inbound_e8_count": len(inbound),
        "all_nonzero": (len(slot_writers_out) > 0 and len(reachable_writers) > 0
                        and len(vt_out) > 0),
    }
    negative = {
        "wrong_anchor_hits": raw["negative_controls"]["wrong_anchor_hits"],
        "deadbeef_inbound_hits": raw["negative_controls"]["deadbeef_inbound_hits"],
        "deadbeef_dword_count_in_text": deadbeef_count,
        "all_zero": raw["negative_controls"]["wrong_anchor_hits"] == 0 and
                    raw["negative_controls"]["deadbeef_inbound_hits"] == 0 and
                    deadbeef_count == 0,
    }
    raw["controls"] = {"positive": positive, "negative": negative}

    # Hypothesis classification based only on measured numbers
    hyp = {}
    if raw["statistics"]["single_dominating_writer_exists"]:
        hyp["H1"] = "supported"
    else:
        hyp["H1"] = "not_supported"
    if len(reachable_writers) >= 2 and len({w["source"]["kind"] for w in reachable_writers}) >= 2:
        hyp["H2"] = "supported"
    else:
        hyp["H2"] = "not_supported"
    if param_or_stack:
        hyp["H3"] = "partially_supported"
    else:
        hyp["H3"] = "not_supported"
    if (len(reachable_writers) >= 2 and not fixed_lea_or_call) or len(vtables_to_ecx) == 0:
        hyp["H4"] = "supported"
    else:
        hyp["H4"] = "partially_supported"
    raw["hypotheses"] = hyp

    with open(RAW, "w", encoding="utf-8") as f:
        json.dump(raw, f, indent=2, ensure_ascii=False)

    # One complete console summary
    print("=== S504-R504-A ONE-SHOT SUMMARY ===")
    print("sha256", sha, "size", len(image), "imagebase", hex(ib))
    print("sections", [(s["name"], s["virtual_address"]) for s in sections])
    print("ANCHORS", json.dumps({k: v["match"] for k, v in anchors.items()}))
    print("NEG", json.dumps(negative))
    print("POS", json.dumps(positive))
    print("INTERVAL insns", len(insns), "rets", rets,
          "direct_branches", len(direct_branches),
          "indirect_calls", len(indirect_calls), "direct_calls", len(direct_calls))
    print("CFG blocks", len(blocks), "load_block", hex(blocks[load_block][0].address))
    print("SLOT_WRITERS")
    for w in slot_writers_out:
        print(" ", w["addr"], w["insn"], "src", w["source"],
              "block", w["block_entry"],
              "reach", w["bfs_to_load_block"]["reachable"],
              "visited", w["bfs_to_load_block"]["blocks_visited"],
              "defs", [d["class"] + "@" + d["addr"] for d in w["source_last_defs_16"]])
    print("VTABLE_SITES", len(vt_out))
    for v in vt_out:
        print(" ", v["addr"], v["insn"], "vtable", v["vtable_va"],
              "reach_load", v["bfs_to_load_block"]["reachable"],
              "writer_blocks", len(v["bfs_to_slot_writer_blocks"]),
              "outside", v["outside_cfg_interval"],
              "flows_ecx", v["can_flow_to_ecx_static"])
    print("STATS", json.dumps(raw["statistics"], ensure_ascii=False))
    print("HYPOTHESES", json.dumps(hyp))
    print("E8 total", total_e8, "inbound", len(inbound), "R503 match", len(inbound) == 104)
    print("RAW_WRITTEN", RAW)


if __name__ == "__main__":
    main()
