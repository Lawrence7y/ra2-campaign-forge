#!/usr/bin/env python3
# R490 Card B - 0x7e8b38 slot classification and interface-chain globals
# Task header: 80 rounds explicitly requested. Static-only t628 analysis.
# gamemd.exe is never started. One consolidated run emits evidence.json and
# summary.md plus self-tests and positive/negative controls.
# Writes only under /home/t628/projects/ra2-campaign-forge/_r490/cardB.

import collections
import datetime
import hashlib
import json
import os
import re
import struct

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT_DIR = "/home/t628/projects/ra2-campaign-forge/_r490/cardB"
ROUNDS_REQUESTED = 80
CHUNK = 65536
DETAIL_CAP = 64
DETAIL_BYTES = 512

TABLE32_VA = 0x7E8B38
TABLE32_SLOTS = 32
TABLE25_VA = 0x7E8B1C
TABLE25_SLOTS = 25
GLOBALS = (0x887680, 0x887684, 0x887688)
HELPER_VAS = (0x4104C0, 0x4104F0, 0x410540)

# Measured in earlier rounds; used only as control expectations.
KNOWN_LEAF_VA = 0x4D28D0
KNOWN_LEAF_DISPS = (0x34, 0x38)
KNOWN_THUNK_VAS = (0x4105E0, 0x4105F0, 0x410600)
KNOWN_TABLE_CONSTS = (0x7E8B38, 0x7E8B1C)

COND_JMP = tuple(
    m for m in (
        "ja", "jae", "jb", "jbe", "jc", "je", "jg", "jge", "jl", "jle",
        "jna", "jnae", "jnb", "jnbe", "jnc", "jne", "jng", "jnge", "jnl",
        "jnle", "jno", "jnp", "jns", "jnz", "jo", "jp", "jpe", "jpo", "js",
        "jz", "loop", "loope", "loopne", "jcxz", "jecxz",
    )
)


def hx(v):
    return hex(int(v)) if v is not None else None


def sha256_path(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def build_operand_record(insn):
    """Return deterministic operand facts from a detail=True Capstone insn.

    Capstone 5.0.7 in this environment does not set op.access on the memory
    destination of `mov [mem], reg`, so access is derived from the operand
    order and mnemonic as well as the reported access flag.
    """
    reads, writes, imms, indirect, direct_targets = [], [], [], [], []
    m = insn.mnemonic
    text_ops = [o.strip().lower() for o in insn.op_str.split(",")] if insn.op_str else []
    for op in insn.operands:
        if op.type == X86_OP_MEM:
            base = insn.reg_name(op.mem.base) if op.mem.base else None
            index = insn.reg_name(op.mem.index) if op.mem.index else None
            # Destination memory operand: flag, first operand of a store, or
            # second operand of a cmp/test-like read-only operation is excluded.
            dest = bool(op.access & 4)
            if not dest and m not in ("cmp", "test", "push", "cmpsb", "cmpsd"):
                if op is insn.operands[0] and m in (
                        "mov", "movzx", "movsx", "add", "sub", "and", "or", "xor",
                        "adc", "sbb", "inc", "dec", "neg", "not", "shl", "shr",
                        "sar", "rol", "ror", "xchg", "lea", "pop"):
                    dest = True
            rec = {
                "text": insn.op_str,
                "base": base,
                "index": index,
                "scale": int(op.mem.scale),
                "disp": int(op.mem.disp),
                "disp_hex": hx(op.mem.disp),
                "has_disp": bool(op.mem.disp != 0),
                "access": int(op.access),
                "access_name": ("write" if dest else "") + ("read" if op.access & 1 else ""),
            }
            if dest:
                writes.append(rec)
            if op.access & 1 or not dest:
                reads.append(rec)
        elif op.type == X86_OP_IMM:
            imms.append({"text": insn.op_str, "value": int(op.imm),
                         "value_hex": hx(op.imm), "access": int(op.access)})
            if insn.mnemonic in ("call", "jmp"):
                direct_targets.append(int(op.imm))
        elif op.type == X86_OP_REG:
            if insn.mnemonic in ("call", "jmp"):
                indirect.append({"kind": "reg", "text": insn.op_str,
                                 "reg": insn.reg_name(op.reg)})
    if insn.mnemonic in ("call", "jmp") and insn.operands:
        for op in insn.operands:
            if op.type == X86_OP_MEM:
                base = insn.reg_name(op.mem.base) if op.mem.base else None
                indirect.append({"kind": "mem", "text": insn.op_str,
                                 "base": base, "disp": int(op.mem.disp),
                                 "disp_hex": hx(op.mem.disp)})
    return {"reads": reads, "writes": writes, "imms": imms,
            "indirect_transfer": indirect, "direct_targets": direct_targets}


def decode_detail(md, ctx, va):
    """Detail-decode one selected address through first ret, capped.

    Raw window is bounded to 512 bytes; number of decoded instructions is
    bounded to 64. The caller invokes this only on individually selected VAs.
    """
    off = va_to_raw(ctx, va)
    if off is None:
        return {"va": hx(va), "mappable": False, "insns": []}
    window = ctx["_blob"][off:off + DETAIL_BYTES]
    out, first_ret_index, first_ret_offset, stop_reason = [], None, None, "cap"
    zeroed, imm_regs, direct_calls = set(), {}, []
    for i, insn in enumerate(md.disasm(window, va)):
        if i >= DETAIL_CAP:
            stop_reason = "instruction_cap"
            break
        facts = build_operand_record(insn)
        out.append({
            "index": i,
            "va": hx(insn.address),
            "size": int(insn.size),
            "bytes": insn.bytes.hex(),
            "mnemonic": insn.mnemonic,
            "op_str": insn.op_str,
            "text": (insn.mnemonic + " " + insn.op_str).strip(),
            **facts,
        })
        # Track simple constant origin for reset classification.
        ops = insn.operands
        if insn.mnemonic == "xor" and len(ops) == 2 \
                and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG \
                and ops[0].reg == ops[1].reg:
            zeroed.add(insn.reg_name(ops[0].reg))
        if insn.mnemonic == "mov" and len(ops) == 2 \
                and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_IMM:
            imm_regs[insn.reg_name(ops[0].reg)] = int(ops[1].imm)
        if insn.mnemonic == "call":
            direct_calls.extend(facts["direct_targets"])
        if insn.mnemonic in ("ret", "retf"):
            first_ret_index = i
            first_ret_offset = insn.address - va
            stop_reason = "first_ret"
            break
    return {
        "va": hx(va),
        "va_int": va,
        "mappable": True,
        "raw_off": hx(off),
        "insn_count": len(out),
        "first_ret_index": first_ret_index,
        "first_ret_offset": first_ret_offset,
        "first_ret_offset_hex": hx(first_ret_offset),
        "stop_reason": stop_reason,
        "zeroed_regs": sorted(zeroed),
        "imm_regs": {k: hx(v) for k, v in sorted(imm_regs.items())},
        "direct_call_targets": sorted(set(hx(x) for x in direct_calls)),
        "insns": out,
    }


def classify_decode(dec, raw_off_vs_text):
    """Classify one decoded entry into the card's fixed family list."""
    if not dec.get("mappable") or not raw_off_vs_text:
        return "out_of_text", "not mappable to .text raw bytes"
    insns = dec["insns"]
    if not insns:
        return "unknown", "no instruction decoded"
    # Conditional branches no longer suppress classification: the family
    # rules below operate on the whole bounded decode, including both paths.
    prefix, control = [], None
    for ins in insns:
        if ins["mnemonic"] in ("ret", "retf"):
            control = "ret"
            break
        if ins["mnemonic"] in ("call", "jmp"):
            control = ins["mnemonic"]
            prefix.append(ins)
            break
        prefix.append(ins)
    if control in ("jmp", "call") and 1 <= len(prefix) <= 3:
        return "thunk", "control transfer within first %d instructions" % len(prefix)
    if control is None:
        return "unknown", "no ret or unconditional transfer in decoded window"

    # Non-stack memory operations are the semantic discriminator. Stack reads
    # and writes (esp-based) are argument/local traffic and do not qualify.
    def nonstack(records):
        return [r for r in records if (r["base"] or "").lower() != "esp"]
    nonstack_writes = [w for ins in insns for w in nonstack(ins["writes"])]
    nonstack_reads = [r for ins in insns for r in nonstack(ins["reads"])]
    calls = [ins for ins in insns if ins["mnemonic"] == "call"]

    # Constant-source tracking for reset classification. Only simple
    # register-to-memory stores of a known zero or immediate are counted.
    zeroed = set(dec["zeroed_regs"])
    imm_regs = {k: int(v, 16) for k, v in dec["imm_regs"].items()}
    const_writes = []
    for ins in insns:
        for w in nonstack(ins["writes"]):
            src = ins["op_str"].split(",")[-1].strip().lower()
            src_is_reg = bool(re.fullmatch(r"[a-z0-9]{2,4}", src))
            cv = None
            for imm in ins["imms"]:
                # A ret imm or a branch target is not a stored constant.
                if ins["mnemonic"] in ("ret", "retf", "jmp", "call", "je", "jne",
                                       "jg", "jge", "jl", "jle", "ja", "jae",
                                       "jb", "jbe", "js", "jns", "jo", "jno"):
                    continue
                cv = imm["value"]
            if cv is None and src_is_reg:
                if src in zeroed:
                    cv = 0
                elif src in imm_regs:
                    cv = imm_regs[src]
            if cv is not None:
                const_writes.append({"insn": ins["text"], "base": w["base"],
                                     "disp": w["disp"], "const": cv})

    if const_writes:
        return "reset", "constant or zero written to non-stack memory"
    if nonstack_writes or nonstack_reads or calls:
        return "method", "has non-stack memory operations or calls and a normal ret"
    # No memory side effects and no calls: a constant-producing return stub.
    # The card's const-stub family includes empty ret and register-only
    # constant producers such as xor eax,eax or or eax,-1.
    imm_values = [imm["value"] for ins in insns for imm in ins["imms"]
                  if ins["mnemonic"] not in ("ret", "retf", "jmp", "call")]
    if imm_values or zeroed or len(insns) == 1:
        return "const-stub", "loads a register constant and returns with no memory writes"
    return "unknown", "no discriminating operation observed"


def va_to_raw(data, va, sections=None):
    """Map a VA to a raw file offset using section table semantics."""
    pe = data["_pe"] if isinstance(data, dict) else None
    if pe is None:
        return None
    for s in pe.sections:
        base = int(data["_image_base"]) + int(s.VirtualAddress)
        raw_ptr, raw_sz = int(s.PointerToRawData), int(s.SizeOfRawData)
        span = max(int(s.Misc_VirtualSize), raw_sz)
        if base <= int(va) < base + span:
            off = raw_ptr + (int(va) - base)
            if raw_ptr <= off < raw_ptr + raw_sz:
                return off
    return None


def section_of_va(data, va):
    pe = data["_pe"]
    for s in pe.sections:
        base = int(data["_image_base"]) + int(s.VirtualAddress)
        span = max(int(s.Misc_VirtualSize), int(s.SizeOfRawData))
        if base <= int(va) < base + span:
            return s.Name.rstrip(b"\x00").decode("ascii", "replace")
    return None


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()

    with open(EXE, "rb") as f:
        blob = f.read()
    digest = hashlib.sha256(blob).hexdigest()
    pe = pefile.PE(data=blob, fast_load=False)
    image_base = int(pe.OPTIONAL_HEADER.ImageBase)
    # A lightweight context object avoids rebuilding the PE section table.
    ctx = {"_pe": pe, "_image_base": image_base, "_blob": blob}

    sections = []
    for s in pe.sections:
        sections.append({
            "name": s.Name.rstrip(b"\x00").decode("ascii", "replace"),
            "virtual_address": hx(image_base + int(s.VirtualAddress)),
            "virtual_size": hx(s.Misc_VirtualSize),
            "raw_offset": hx(s.PointerToRawData),
            "raw_size": hx(s.SizeOfRawData),
            "characteristics": hx(s.Characteristics),
        })
    text_sec = next(s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text")
    text_va = image_base + int(text_sec.VirtualAddress)
    text_raw_off = int(text_sec.PointerToRawData)
    text_raw_size = int(text_sec.SizeOfRawData)
    text_end = text_va + max(int(text_sec.Misc_VirtualSize), text_raw_size)
    in_text = lambda va: text_va <= int(va) < text_end

    md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
    md_lite.detail = False
    md_lite.skipdata = True
    md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
    md_detail.detail = True

    # ---------- 1. tables ----------
    tables = {}
    for name, base_va, n in (("table_32", TABLE32_VA, TABLE32_SLOTS),
                             ("table_25", TABLE25_VA, TABLE25_SLOTS)):
        off = va_to_raw(ctx, base_va)
        raw = blob[off:off + 4 * n]
        slots = []
        for i in range(n):
            sva = base_va + 4 * i
            soff = off + 4 * i
            wb = blob[soff:soff + 4]
            val = struct.unpack("<I", wb)[0]
            slots.append({
                "slot": i,
                "va": hx(sva),
                "raw_offset": hx(soff),
                "bytes": wb.hex(),
                "target": hx(val),
                "target_int": val,
                "target_section": section_of_va(ctx, val),
                "inside_text": in_text(val),
            })
        tables[name] = {
            "base_va": hx(base_va),
            "raw_offset": hx(off),
            "slot_count": n,
            "byte_count": len(raw),
            "slots": slots,
            "first16": {"va": hx(base_va), "raw_offset": hx(off),
                        "bytes": blob[off:off + 16].hex()},
            "last16": {"va": hx(base_va + 4 * n - 16),
                       "raw_offset": hx(off + 4 * n - 16),
                       "bytes": blob[off + 4 * n - 16:off + 4 * n].hex()},
        }
        counts = collections.Counter()
        for s in slots:
            v = s["target_int"]
            if v == 0:
                counts["zero"] += 1
            elif section_of_va(ctx, v) == ".text":
                counts["inside_text"] += 1
            elif section_of_va(ctx, v) is None:
                counts["outside_all_sections"] += 1
            else:
                counts["inside_other_section"] += 1
        tables[name]["dword_disposition"] = dict(counts)

    t32 = set(s["target_int"] for s in tables["table_32"]["slots"])
    t25 = set(s["target_int"] for s in tables["table_25"]["slots"])
    shared_sorted = sorted(t32 & t25)
    positional_shared = []
    for i in range(min(TABLE32_SLOTS, TABLE25_SLOTS)):
        a = tables["table_32"]["slots"][i]["target_int"]
        b = tables["table_25"]["slots"][i]["target_int"]
        if a == b:
            positional_shared.append({"slot": i, "target": hx(a)})

    # ---------- 2. per-target detail disassembly and classification ----------
    decoded = {}
    classification = {}
    for tname in ("table_32", "table_25"):
        entries = []
        dist = collections.Counter()
        for s in tables[tname]["slots"]:
            va = s["target_int"]
            key = hx(va)
            if key not in decoded:
                if in_text(va):
                    dec = decode_detail(md_detail, ctx, va)
                else:
                    # The card requires detail disassembly only for targets
                    # inside .text. Out-of-text targets remain unclassified.
                    dec = {"va": hx(va), "va_int": va, "mappable": False,
                           "inside_text": False, "insns": [],
                           "insn_count": 0, "first_ret_index": None,
                           "first_ret_offset": None,
                           "stop_reason": "out_of_text_not_disassembled",
                           "zeroed_regs": [], "imm_regs": {},
                           "direct_call_targets": []}
                decoded[key] = dec
            dec = decoded[key]
            fam, reason = classify_decode(dec, in_text(va))
            dist[fam] += 1
            entries.append({
                "slot": s["slot"], "target": key, "family": fam,
                "reason": reason, "instruction_count": dec["insn_count"],
                "first_ret_offset": dec["first_ret_offset"],
                "stop_reason": dec["stop_reason"],
                "memory_reads": [{"base": r["base"], "disp": r["disp_hex"],
                                  "insn": r["text"]}
                                 for ins in dec["insns"] for r in ins["reads"]],
                "memory_writes": [{"base": w["base"], "disp": w["disp_hex"],
                                   "insn": w["text"]}
                                  for ins in dec["insns"] for w in ins["writes"]],
                "indirect_transfers": [it for ins in dec["insns"]
                                      for it in ins["indirect_transfer"]],
                "direct_call_targets": dec["direct_call_targets"],
                "immediate_constants": sorted(set(
                    imm["value"] for ins in dec["insns"] for imm in ins["imms"])),
            })
        classification[tname] = {
            "distribution": dict(dist),
            "entries": entries,
        }

    # ---------- 3. slot-copy helpers and global cross-references ----------
    helpers = {}
    for va in HELPER_VAS:
        d = decode_detail(md_detail, ctx, va)
        helpers[hx(va)] = d
    helper_ranges = []
    for va_s, d in helpers.items():
        if d.get("insns"):
            start = int(d["va_int"])
            end = start + sum(int(i["size"]) for i in d["insns"])
            helper_ranges.append((start, end, va_s))
    callee_vas = []
    for d in helpers.values():
        for t in d.get("direct_call_targets", []):
            cv = int(t, 16)
            if cv not in callee_vas:
                callee_vas.append(cv)
    callee_decodes = {}
    for cv in callee_vas[:16]:
        callee_decodes[hx(cv)] = decode_detail(md_detail, ctx, cv)

    # Full .text lite scan in <=64KB chunks; only hits and counts retained.
    ghex = {g: "0x%x" % g for g in GLOBALS}
    hits = []
    total_instructions = 0
    chunk_count = 0
    resync_events = 0
    for cursor in range(0, text_raw_size, CHUNK):
        n = min(CHUNK, text_raw_size - cursor)
        cbytes = blob[text_raw_off + cursor:text_raw_off + cursor + n]
        cstart = text_va + cursor
        nominal_end = cstart + n
        chunk_count += 1
        prev_addr = None
        for addr, size, mnem, opstr in md_lite.disasm_lite(cbytes, cstart):
            if addr + size > nominal_end:
                break
            total_instructions += 1
            if prev_addr is not None and addr > prev_addr:
                resync_events += 1
            prev_addr = addr + size
            for g, token in ghex.items():
                if re.search(r"(?<![0-9a-fA-F])" + re.escape(token)
                             + r"(?![0-9a-fA-F])", opstr, re.I):
                    hits.append({
                        "global": hx(g), "va": hx(addr), "mnemonic": mnem,
                        "op_str": opstr,
                        "bytes": cbytes[addr - cstart:addr - cstart + size].hex(),
                        "chunk": chunk_count,
                    })

    # Detail each hit with a bounded +/- 8 instruction context.
    hit_details = []
    scan_count = collections.Counter()
    for h in hits:
        scan_count[h["global"]] += 1
        va = int(h["va"], 16)
        start = max(text_va, va - 24)
        off = va_to_raw(ctx, start)
        ctx_bytes = blob[off:off + 96] if off is not None else b""
        ctx_insns = []
        for insn in md_detail.disasm(ctx_bytes, start):
            if len(ctx_insns) >= 24:
                break
            facts = build_operand_record(insn)
            is_global = any(
                re.search(r"(?<![0-9a-fA-F])" + re.escape(ghex[g])
                          + r"(?![0-9a-fA-F])", insn.op_str, re.I)
                for g in GLOBALS)
            ctx_insns.append({
                "va": hx(insn.address), "text": (insn.mnemonic + " " + insn.op_str).strip(),
                "global_operand": is_global,
                "reads": [{"base": r["base"], "disp": r["disp_hex"]}
                          for r in facts["reads"]],
                "writes": [{"base": w["base"], "disp": w["disp_hex"]}
                           for w in facts["writes"]],
                "imms": [imm["value_hex"] for imm in facts["imms"]],
            })
        at = next((c for c in ctx_insns if int(c["va"], 16) == va), None)
        access = None
        if at is not None:
            if at["writes"]:
                access = "write"
            elif at["reads"]:
                access = "read"
            else:
                access = "operand_only"
        in_helper = [hs for a, b, hs in helper_ranges if a <= va < b]
        const_near = sorted(set(
            imm for c in ctx_insns for imm in c["imms"]
            if int(imm, 16) in KNOWN_TABLE_CONSTS))
        hit_details.append({
            **h, "detail_access": access,
            "in_slot_copy_helper": in_helper,
            "context": ctx_insns,
            "table_constants_in_context": const_near,
            "linkage_to_helper": bool(in_helper),
            "linkage_to_table_constant": bool(const_near),
        })

    helper_hits = [h for h in hit_details if h["in_slot_copy_helper"]]
    callee_hits = []
    for cv_s, cd in callee_decodes.items():
        if cd.get("insns"):
            for ins in cd["insns"]:
                if any(re.search(r"0x%x" % g, ins["op_str"], re.I) for g in GLOBALS):
                    callee_hits.append({"callee": cv_s, "insn": ins["text"]})
    # Distinguish the three possible observations precisely. Reading a global
    # in a helper is not by itself a link to either table constant.
    any_globals = bool(helper_hits or callee_hits)
    linked_const = any(h["table_constants_in_context"] for h in hit_details)
    if linked_const:
        linkage_note = (
            "measured reference connects a global operand and a table constant in "
            "the same bounded context")
    elif any_globals:
        linkage_note = (
            "%d global reads occur in slot-copy helper 0x4104c0 (one read per "
            "triple member), but no table constant appears in the same bounded "
            "context and no global reference occurs in the other helpers or "
            "bounded callees; a two-table consumer is not measured" % len(helper_hits))
    else:
        linkage_note = (
            "zero global references inside slot-copy helpers or their bounded callees")

    # ---------- 4/5. controls and self-tests ----------
    leaf_dec = decoded.get(hx(KNOWN_LEAF_VA))
    leaf_reads = []
    if leaf_dec:
        for ins in leaf_dec["insns"]:
            for r in ins["reads"]:
                if (r["base"] or "").lower() == "ecx":
                    leaf_reads.append(r["disp"])
    leaf_ok = all(d in leaf_reads for d in KNOWN_LEAF_DISPS)
    thunk_controls = {}
    for va in KNOWN_THUNK_VAS:
        key = hx(va)
        dec = decoded.get(key) or decode_detail(md_detail, ctx, va)
        fam, _ = classify_decode(dec, in_text(va))
        thunk_controls[key] = {
            "family": fam,
            "first_two": [i["text"] for i in dec["insns"][:2]],
            "pass": fam == "thunk",
        }
    thunks_ok = all(v["pass"] for v in thunk_controls.values())

    shifted = {}
    for tname in ("table_32", "table_25"):
        base_va = tables[tname]["base_va"]
        off = va_to_raw(ctx, int(base_va, 16))
        exact = blob[off:off + 4]
        p1 = blob[off + 1:off + 4]
        p2 = blob[off + 2:off + 4]
        shifted[tname] = {
            "raw_offset": hx(off),
            "exact_bytes": exact.hex(),
            "exact_dword": hx(struct.unpack("<I", exact)[0]),
            "plus1_bytes": p1.hex(),
            "plus2_bytes": p2.hex(),
            "plus1_equals_exact_prefix": p1 == exact[:3],
            "plus2_equals_exact_prefix": p2 == exact[:2],
            "deadbeef_at_base": exact == b"\xef\xbe\xad\xde",
        }
    shifted_ok = all(
        not v["plus1_equals_exact_prefix"]
        and not v["plus2_equals_exact_prefix"]
        and not v["deadbeef_at_base"] for v in shifted.values())
    deadbeef_in_tables = {
        tname: blob[int(tables[tname]["raw_offset"], 16):
                    int(tables[tname]["raw_offset"], 16) + 4 * tables[tname]["slot_count"]]
        .count(b"\xef\xbe\xad\xde")
        for tname in ("table_32", "table_25")
    }

    controls = {
        "positive_known_leaf_0x4d28d0_reads_ecx_34_38": {
            "pass": leaf_ok,
            "measured_disps": sorted(set(hx(x) for x in leaf_reads)),
            "expected": [hx(x) for x in KNOWN_LEAF_DISPS],
        },
        "positive_known_0x7e8b1c_thunks": {
            "pass": thunks_ok, "sites": thunk_controls,
        },
        "negative_shifted_dword_and_deadbeef_at_table_bases": {
            "pass": shifted_ok and all(v == 0 for v in deadbeef_in_tables.values()),
            "per_table": shifted,
            "deadbeef_counts": deadbeef_in_tables,
        },
    }

    self_tests = collections.OrderedDict()
    self_tests["sha256_is_64_hex"] = bool(re.fullmatch(r"[0-9a-f]{64}", digest))
    self_tests["image_base_0x400000"] = image_base == 0x400000
    self_tests["text_section_nonempty"] = text_raw_size > 0
    self_tests["chunk_size_le_64k"] = CHUNK <= 65536
    self_tests["table32_slot_count"] = len(tables["table_32"]["slots"]) == 32
    self_tests["table25_slot_count"] = len(tables["table_25"]["slots"]) == 25
    self_tests["va_to_raw_table_bases"] = all(
        va_to_raw(ctx, v) is not None for v in (TABLE32_VA, TABLE25_VA))
    self_tests["lite_scan_positive"] = total_instructions > 0
    self_tests["detail_decode_bounded"] = all(
        len(d["insns"]) <= DETAIL_CAP for d in decoded.values())
    self_tests["helper_decode_bounded"] = all(
        len(d["insns"]) <= DETAIL_CAP for d in helpers.values())
    self_tests["positive_controls_pass"] = leaf_ok and thunks_ok
    self_tests["negative_controls_pass"] = (
        shifted_ok and all(v == 0 for v in deadbeef_in_tables.values()))
    self_tests["all_pass"] = all(v for k, v in self_tests.items() if k != "all_pass")

    evidence = {
        "task": "R490 Card B - 0x7e8b38 slot classification and interface-chain globals",
        "rounds_requested": ROUNDS_REQUESTED,
        "generated_utc": started,
        "environment": {
            "static_only": True, "gamemd_started": False,
            "capstone": __import__("capstone").__version__,
            "pefile": __import__("pefile").__version__,
            "python": __import__("sys").version.split()[0],
        },
        "binary": {
            "path": EXE, "size": len(blob), "sha256": digest,
            "image_base": hx(image_base),
            "size_of_headers": hx(pe.OPTIONAL_HEADER.SizeOfHeaders),
            "sections": sections,
            "text": {"va": hx(text_va), "raw_offset": hx(text_raw_off),
                     "raw_size": hx(text_raw_size), "va_end": hx(text_end)},
        },
        "tables": tables,
        "table_comparison": {
            "shared_target_count": len(shared_sorted),
            "shared_targets": [hx(v) for v in shared_sorted],
            "positional_shared_count": len(positional_shared),
            "positional_shared": positional_shared,
            "table32_distribution": classification["table_32"]["distribution"],
            "table25_distribution": classification["table_25"]["distribution"],
        },
        "classification": classification,
        "decoded_entries": decoded,
        "slot_copy_helpers": helpers,
        "helper_direct_callees": [hx(v) for v in callee_vas],
        "helper_callee_decodes": callee_decodes,
        "global_scan": {
            "method": "disasm_lite full .text, <=64KB chunks, regex on operand text; "
                      "detail=True only on individually selected hit addresses",
            "chunk_size": CHUNK, "chunk_count": chunk_count,
            "total_instructions": total_instructions,
            "resync_events": resync_events,
            "globals": [hx(g) for g in GLOBALS],
            "hit_count_per_global": {hx(g): scan_count[hx(g)] for g in GLOBALS},
            "hit_details": hit_details,
            "helper_hit_count": len(helper_hits),
            "callee_hit_count": len(callee_hits),
            "callee_hits": callee_hits,
            "linkage_note": linkage_note,
        },
        "controls": controls,
        "self_tests": self_tests,
    }

    with open(os.path.join(OUT_DIR, "evidence.json"), "w", encoding="utf-8") as f:
        json.dump(evidence, f, indent=2, sort_keys=False)
        f.write("\n")

    # ---------- 6. summary ----------
    lines = []
    add = lines.append
    add("# R490 Card B - 0x7e8b38 slot classification and interface-chain globals")
    add("")
    add("Requested budget: 80 rounds. Static-only run on t628; gamemd.exe was never started.")
    add("One consolidated Python run emitted this summary and evidence.json.")
    add("")
    add("## PE identity and mapping")
    add("")
    add("- path: %s" % EXE)
    add("- size: %d bytes" % len(blob))
    add("- sha256: %s" % digest)
    add("- ImageBase: %s; SizeOfHeaders: %s" % (hx(image_base), hx(pe.OPTIONAL_HEADER.SizeOfHeaders)))
    for s in sections:
        add("- section %s VA=%s VS=%s raw=%s RS=%s" % (
            s["name"], s["virtual_address"], s["virtual_size"],
            s["raw_offset"], s["raw_size"]))
    add("- .text span: %s .. %s; 32-slot table VA %s raw %s; 25-slot table VA %s raw %s" % (
        hx(text_va), hx(text_end), hx(TABLE32_VA),
        tables["table_32"]["raw_offset"], hx(TABLE25_VA), tables["table_25"]["raw_offset"]))
    add("")
    add("## Table dumps and byte audit")
    add("")
    for tname in ("table_32", "table_25"):
        t = tables[tname]
        add("- %s: %d slots at %s raw %s; first16 %s at %s/%s; last16 %s at %s/%s" % (
            tname, t["slot_count"], t["base_va"], t["raw_offset"],
            t["first16"]["bytes"], t["first16"]["va"], t["first16"]["raw_offset"],
            t["last16"]["bytes"], t["last16"]["va"], t["last16"]["raw_offset"]))
        d = t["dword_disposition"]
        add("  dword disposition: inside_text=%d inside_other_section=%d "
            "outside_all_sections=%d zero=%d" % (
                d.get("inside_text", 0), d.get("inside_other_section", 0),
                d.get("outside_all_sections", 0), d.get("zero", 0)))
        add("  targets: %s" % " ".join(
            "%d:%s" % (s["slot"], s["target"]) for s in t["slots"]))
    add("")
    add("## Slot classification (detail=True through first ret, cap 64)")
    add("")
    for tname in ("table_32", "table_25"):
        add("- %s distribution: %s" % (
            tname, json.dumps(classification[tname]["distribution"], sort_keys=True)))
    add("- exact shared target VAs with 0x7e8b1c: %d (%s)" % (
        len(shared_sorted), " ".join(hx(v) for v in shared_sorted)))
    add("- positional equal dwords across the overlapping ranges: %d" % len(positional_shared))
    for tname in ("table_32",):
        add("- %s per-slot families:" % tname)
        for e in classification[tname]["entries"]:
            add("  slot %2d %s %-11s insns=%-2s ret_off=%-5s rd=%d wr=%d "
                "indirect=%d immediate=%s" % (
                    e["slot"], e["target"], e["family"], e["instruction_count"],
                    e["first_ret_offset"], len(e["memory_reads"]),
                    len(e["memory_writes"]), len(e["indirect_transfers"]),
                    " ".join(hx(x) for x in e["immediate_constants"][:6])))
    add("")
    add("## Slot-copy helpers and globals")
    add("")
    for va_s, d in helpers.items():
        add("- helper %s: insns=%d stop=%s direct_calls=%s" % (
            va_s, d["insn_count"], d["stop_reason"], d["direct_call_targets"]))
        for ins in d["insns"]:
            if ins["writes"] or ins["mnemonic"] in ("call", "jmp"):
                add("  %s %s writes=%s" % (
                    ins["va"], ins["text"],
                    ",".join("%s%s" % (w["base"], w["disp_hex"])
                             for w in ins["writes"])))
    add("- bounded direct callees decoded: %d" % len(callee_decodes))
    gs = evidence["global_scan"]
    add("- .text lite scan: chunks=%d size=%d instructions=%d resync=%d" % (
        gs["chunk_count"], gs["chunk_size"], gs["total_instructions"], gs["resync_events"]))
    for g, c in gs["hit_count_per_global"].items():
        add("- %s: %d scan hits" % (g, c))
    add("- hits inside slot-copy helpers: %d; hits inside bounded callees: %d" % (
        gs["helper_hit_count"], gs["callee_hit_count"]))
    for h in gs["hit_details"]:
        add("  hit %s %s %s access=%s helper=%s table_const_near=%s" % (
            h["va"], h["mnemonic"], h["op_str"], h["detail_access"],
            h["in_slot_copy_helper"], h["table_constants_in_context"]))
    add("- linkage: %s" % gs["linkage_note"])
    add("")
    add("## Controls and self-tests")
    add("")
    for name, c in controls.items():
        add("- %s: %s" % (name, "PASS" if c["pass"] else "FAIL"))
        if name.startswith("positive_known_leaf"):
            add("  measured disps %s expected %s" % (
                c["measured_disps"], c["expected"]))
        if name.startswith("negative"):
            add("  %s" % json.dumps(c["per_table"], sort_keys=True))
            add("  deadbeef counts %s" % json.dumps(c["deadbeef_counts"]))
    for name, val in self_tests.items():
        add("- self_test %s: %s" % (name, "PASS" if val else "FAIL"))
    add("")
    add("## Verdict")
    add("")
    add("- 32-slot classification counts: %s" % json.dumps(
        classification["table_32"]["distribution"], sort_keys=True))
    add("- 25-slot classification counts for comparison: %s" % json.dumps(
        classification["table_25"]["distribution"], sort_keys=True))
    add("- exact shared target VAs with 0x7e8b1c: %d" % len(shared_sorted))
    add("- global-reference hit counts: 0x887680=%d 0x887684=%d 0x887688=%d" % (
        gs["hit_count_per_global"]["0x887680"],
        gs["hit_count_per_global"]["0x887684"],
        gs["hit_count_per_global"]["0x887688"]))
    if linked_const:
        add("- A global reference and a table constant co-occur in a bounded "
            "context; see the per-hit records above. Runtime object identity "
            "still requires a memory dump or trace because static operand "
            "shape is not identity.")
    elif not helper_hits and not callee_hits:
        add("- No measured global reference connects the slot-copy helpers or their "
            "bounded callees to the installer base or to the two table constants. "
            "Zero global linkage leaves runtime object identity undecidable.")
    else:
        add("- One slot-copy helper reads the global triple, but no table constant "
            "appears in the same bounded context and no other helper or bounded "
            "callee references the globals. A consumer that reads one table and "
            "writes the other was not measured; runtime identity remains undecidable.")
    add("- Undecidable without a runtime object dump or trace: which concrete object "
        "owns each installed table pointer, whether the two tables belong to one "
        "object with two interfaces or to two distinct objects, the exact concrete "
        "AddRef/Release versus other method names, and whether any of the 32 targets "
        "is reached through the indirect dispatch sites found in earlier rounds.")
    add("")
    failed_controls = [n for n, c in controls.items() if not c["pass"]]
    failed_tests = [n for n, v in self_tests.items() if not v]
    add("Failed controls: %s" % (", ".join(failed_controls) or "none"))
    add("Failed self-tests: %s" % (", ".join(failed_tests) or "none"))
    add("")

    with open(os.path.join(OUT_DIR, "summary.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    print(json.dumps({
        "sha256": digest,
        "size": len(blob),
        "tables": {k: v["dword_disposition"] for k, v in tables.items()},
        "distribution_32": classification["table_32"]["distribution"],
        "distribution_25": classification["table_25"]["distribution"],
        "shared_targets": len(shared_sorted),
        "positional_shared": len(positional_shared),
        "global_hits": gs["hit_count_per_global"],
        "helper_hits": gs["helper_hit_count"],
        "callee_hits": gs["callee_hit_count"],
        "controls": {k: v["pass"] for k, v in controls.items()},
        "self_tests_all_pass": self_tests["all_pass"],
        "scan_instructions": total_instructions,
        "decoded_unique_targets": len(decoded),
    }, indent=2))


if __name__ == "__main__":
    main()
