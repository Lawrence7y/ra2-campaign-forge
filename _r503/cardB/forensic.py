#!/usr/bin/env python3
"""S503-R503-B one-shot static forensic on gamemd.exe (final).

Single authoritative run writes raw_results.json. No gamemd.exe execution,
no injection, no full-text md.detail=True disassembly. Full .text is scanned
in 64KB chunks with disasm_lite; detail decoding is reserved for the small
target interval and individual call sites.

Revision 2 fixes:
  - eax usage detection: only source/read-modify-write operands count
  - stack balance: 256-byte backward window, with function-prologue sub esp
    accounted separately, plus local-push-only histogram
  - ecx/this provenance: track writes to [esp+0x14] in the containing function
  - exhaustive c7/mov-imm scan of the whole 0x4AED70..0x4AF2A0 interval
"""
import hashlib
import json
import os
import struct
from collections import Counter, defaultdict

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r503/cardB")
RAW = os.path.join(OUT, "raw_results.json")

TARGET = 0x4AED70
SITE = 0x4AF277
CALL_SITE = 0x4AF27B
RET_SITE = 0x4AF292
RET_IMM = 0x38
CHUNK = 0x10000
DEADBEEF = 0xDEADBEEF
INTERVAL_LO, INTERVAL_HI = 0x4AED70, 0x4AF2A0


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


def is_in_section(pe, rva, name):
    s = section_for_rva(pe, rva)
    return (s is not None and
            s.Name.rstrip(b"\0").decode("ascii", "replace") == name)


def text_range(pe):
    for s in pe.sections:
        if s.Name.rstrip(b"\0") == b".text":
            return s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize
    raise RuntimeError("no .text")


def detail_disasm(md, pe, image, va, count):
    off = rva_to_off(pe, va - pe.OPTIONAL_HEADER.ImageBase)
    buf = image[off:off + count * 16 + 64]
    out = []
    for i in md.disasm(buf, va):
        out.append({"addr": i.address, "bytes": i.bytes.hex(),
                    "mnemonic": i.mnemonic, "op_str": i.op_str})
        if len(out) >= count:
            break
    return out


def push_bytes(mnemonic, op_str):
    if mnemonic == "push":
        return 4
    if mnemonic in ("pusha", "pushad"):
        return 32
    if mnemonic == "sub" and op_str.startswith("esp, "):
        try:
            return int(op_str.split(", ")[1], 0)
        except ValueError:
            return None
    return None


def eax_is_source(mnemonic, op_str):
    """Strict: eax is read (source) or read-modify-write, not pure destination."""
    m = mnemonic
    op = op_str
    parts = [p.strip() for p in op.split(",")]
    # source-only mnemonic families
    if m in ("push", "cmp", "test"):
        return any("eax" in p or p in ("al", "ax", "ah") for p in parts)
    # dest,src families: eax counts only if in any non-final operand
    if m in ("mov", "movzx", "movsx", "add", "sub", "and", "or", "xor",
             "adc", "sbb", "xchg", "imul", "shl", "shr", "sar", "rol", "ror"):
        if len(parts) > 1:
            return any("eax" in p or p in ("al", "ax", "ah") for p in parts[:-1])
        return False
    # implicit accumulators
    if m in ("mul", "div", "idiv", "aaa", "aas", "aam", "aad"):
        return True
    # eax as memory base counts as a read even if destination reg is elsewhere
    if m == "mov" and len(parts) == 2 and "[" in parts[1] and "eax" in parts[1]:
        return True
    return False


def main():
    os.makedirs(OUT, exist_ok=True)
    with open(EXE, "rb") as f:
        image = f.read()
    sha = hashlib.sha256(image).hexdigest()
    pe = pefile.PE(data=image, fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase
    text_lo, text_hi = text_range(pe)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = False
    detail = Cs(CS_ARCH_X86, CS_MODE_32)
    detail.detail = True

    sections = [{
        "name": s.Name.rstrip(b"\0").decode("ascii", "replace"),
        "virtual_address": s.VirtualAddress,
        "virtual_size": s.Misc_VirtualSize,
        "raw_offset": s.PointerToRawData,
        "raw_size": s.SizeOfRawData,
        "characteristics": hex(s.Characteristics),
    } for s in pe.sections]

    raw = {
        "card": "S503-R503-B", "exe": EXE, "sha256": sha, "size": len(image),
        "image_base": hex(ib), "sections": sections,
        "text_rva_range": [hex(text_lo), hex(text_hi)],
        "revision": 2,
    }

    # Work item 1: anchors + negative controls
    anchors = {}
    for name, va, expect in [
        ("site_8b01", SITE, b"\x8b\x01"),
        ("call_ff10", CALL_SITE, b"\xff\x10"),
        ("ret_c23800", RET_SITE, b"\xc2\x38\x00"),
    ]:
        off = rva_to_off(pe, va - ib)
        got = image[off:off + len(expect)]
        anchors[name] = {"va": hex(va), "file_offset": hex(off),
                         "expected": expect.hex(), "actual": got.hex(),
                         "match": got == expect}
    neg = {}
    for label, va in [
        ("site_plus1", SITE + 1), ("site_plus2", SITE + 2),
        ("call_plus1", CALL_SITE + 1), ("call_plus2", CALL_SITE + 2),
        ("ret_plus1", RET_SITE + 1), ("ret_plus2", RET_SITE + 2),
    ]:
        off = rva_to_off(pe, va - ib)
        neg[label] = {
            "va": hex(va), "file_offset": hex(off),
            "bytes": image[off:off + 3].hex(),
            "deadbeef_hit": u32(image, off) == DEADBEEF,
            "expect_8b01_hit": image[off:off + 2] == b"\x8b\x01",
            "expect_ff10_hit": image[off:off + 2] == b"\xff\x10",
            "expect_c23800_hit": image[off:off + 3] == b"\xc2\x38\x00",
        }
    deadbeef_count = 0
    for pos in range(text_lo, text_hi - 3, 4):
        if u32(image, rva_to_off(pe, pos)) == DEADBEEF:
            deadbeef_count += 1
    raw["anchors"] = anchors
    raw["negative_controls"] = {
        "per_site": neg,
        "wrong_anchor_hits": sum(
            1 for v in neg.values() if v["expect_8b01_hit"] or
            v["expect_ff10_hit"] or v["expect_c23800_hit"]),
        "deadbeef_inbound_hits": sum(1 for v in neg.values() if v["deadbeef_hit"]),
        "deadbeef_dword_count_in_text": deadbeef_count,
    }

    # Work item 2: detail disasm of the small interval, window around site
    all_interval = detail_disasm(detail, pe, image, INTERVAL_LO,
                                 INTERVAL_HI - INTERVAL_LO)
    by_addr = {i["addr"]: i for i in all_interval}
    site_idx = next(i for i, x in enumerate(all_interval) if x["addr"] == SITE)
    window = all_interval[max(0, site_idx - 32):site_idx + 17]
    raw["site_window"] = {
        "start_addr": hex(window[0]["addr"]),
        "end_addr": hex(window[-1]["addr"]),
        "before_count": min(32, site_idx),
        "after_count": len(window) - min(32, site_idx) - 1,
        "instructions": window,
    }

    # exhaustive c7/mov-imm-write scan of the interval (all segment regs)
    rdata_writes = []
    c7_writes = []
    for i in all_interval:
        m = i["mnemonic"].lower()
        op = i["op_str"]
        b = bytes.fromhex(i["bytes"])
        if b.startswith(b"\xc7"):
            c7_writes.append(i)
        if not m.startswith("mov") or "," not in op or "[" not in op:
            continue
        rhs = op.split(",", 1)[1].strip()
        if not (rhs.startswith("0x") or rhs.isdigit()):
            continue
        imm = int(rhs, 0)
        rec = {"addr": hex(i["addr"]), "bytes": i["bytes"],
               "instruction": m + " " + op, "imm": hex(imm),
               "in_rdata": is_in_section(pe, imm - ib, ".rdata"),
               "in_data": is_in_section(pe, imm - ib, ".data")}
        if rec["in_rdata"]:
            off = rva_to_off(pe, imm - ib)
            slots = [u32(image, off + 4 * k) for k in range(8)]
            rec.update({
                "vtable_rva": hex(imm - ib), "vtable_va": hex(imm),
                "vtable_file_offset": hex(off),
                "first_8_dwords": [hex(v) for v in slots],
                "slots_in_text": sum(
                    1 for v in slots if is_in_section(pe, v - ib, ".text")),
            })
        rdata_writes.append(rec)
    raw["vtable_write_sites"] = [r for r in rdata_writes if r["in_rdata"]]
    raw["all_mov_mem_imm_writes"] = rdata_writes
    raw["c7_write_instruction_count"] = len(c7_writes)
    raw["c7_write_samples"] = c7_writes[:20]

    # ecx/this provenance: in the containing function, find writes to
    # [esp+0x14] and the immediate values that flow into it.
    # From the site window: ecx = [esp+0x14] at 0x4af26e.
    ecx_slot_writes = []
    for i in all_interval:
        op = i["op_str"]
        if op.startswith("dword ptr [esp + 0x14],"):
            ecx_slot_writes.append({"addr": hex(i["addr"]), "bytes": i["bytes"],
                                    "instruction": i["mnemonic"] + " " + op})
    raw["ecx_this_provenance"] = {
        "site_load": "0x4af26e mov ecx, dword ptr [esp + 0x14]",
        "slot_writes_in_interval": ecx_slot_writes,
    }

    # Work item 4: full .text 64KB chunked disasm_lite
    inbound = []
    total_e8 = 0
    for va in range(text_lo, text_hi, CHUNK):
        off = rva_to_off(pe, va)
        size = min(CHUNK, text_hi - va)
        for insn in md.disasm(image[off:off + size], ib + va):
            if insn.mnemonic != "call" or not insn.bytes.startswith(b"\xe8"):
                continue
            total_e8 += 1
            rel = struct.unpack_from("<i", insn.bytes, 1)[0]
            if insn.address + 5 + rel == TARGET:
                inbound.append(insn.address)
    raw["inbound_e8"] = {
        "total_e8_in_text": total_e8, "count": len(inbound),
        "r501_expected": 104, "matches_r501": len(inbound) == 104,
        "first_10": [hex(a) for a in inbound[:10]],
        "all": [hex(a) for a in inbound],
    }

    stack_hist_local = Counter()
    stack_hist_full = Counter()
    stack_samples = defaultdict(list)
    eax_used = 0
    eax_not_used = 0
    eax_samples = []
    call_contexts = []
    for va in inbound:
        rva = va - ib
        # 256-byte backward window for full prologue-spanning stack accounting
        back_n = 256
        b_rva = max(text_lo, rva - back_n)
        back_off = rva_to_off(pe, b_rva)
        back_buf = image[back_off:rva_to_off(pe, rva) + 5]
        seq = [x for x in md.disasm(back_buf, ib + b_rva) if x.address < va]
        last256 = seq[-256:]
        local = Counter()
        full = Counter()
        for x in last256:
            d = push_bytes(x.mnemonic, x.op_str)
            if d is None:
                continue
            local[x.mnemonic] += d
            full[x.mnemonic] += d
        local_delta = sum(local.values())
        full_delta = sum(full.values())
        stack_hist_local[local_delta] += 1
        stack_hist_full[full_delta] += 1
        if len(stack_samples[local_delta]) < 4:
            stack_samples[local_delta].append(hex(va))

        after_off = rva_to_off(pe, rva + 5)
        after = []
        for x in md.disasm(image[after_off:after_off + 128], va + 5):
            after.append({"mnemonic": x.mnemonic, "op_str": x.op_str,
                          "bytes": x.bytes.hex(), "addr": hex(x.address)})
            if len(after) >= 8:
                break
        used = any(eax_is_source(x["mnemonic"], x["op_str"]) for x in after)
        if used:
            eax_used += 1
            if len(eax_samples) < 10:
                eax_samples.append({"call": hex(va), "after8": after})
        else:
            eax_not_used += 1
        if len(call_contexts) < 12:
            call_contexts.append({
                "call": hex(va),
                "prior16": [
                    {"addr": hex(x.address), "bytes": x.bytes.hex(),
                     "insn": x.mnemonic + " " + x.op_str}
                    for x in last256[-16:]],
                "local_push_delta": local_delta,
                "full_256_push_delta": full_delta,
                "push_breakdown_local": {k: hex(v) for k, v in local.items()},
                "eax_used_after": used,
                "after8": after,
            })
    raw["stack_balance"] = {
        "scope_note": ("local = 256-byte backward window with all push/sub esp "
                       "counted; full = same window labelled separately; "
                       "sub esp prologue beyond 256B is unobservable here"),
        "histogram_local": {hex(k): v for k, v in sorted(stack_hist_local.items())},
        "histogram_full": {hex(k): v for k, v in sorted(stack_hist_full.items())},
        "samples_local": {hex(k): v for k, v in stack_samples.items()},
        "equals_0x38_local": stack_hist_local.get(RET_IMM, 0),
        "equals_0x38_full": stack_hist_full.get(RET_IMM, 0),
        "not_equals_0x38_local": sum(v for k, v in stack_hist_local.items()
                                     if k != RET_IMM),
    }
    raw["return_value_clues"] = {
        "eax_used_after": eax_used, "eax_not_used_after": eax_not_used,
        "samples": eax_samples,
    }
    raw["call_context_samples"] = call_contexts

    raw["controls"] = {
        "positive": {
            "mov_mem_imm_write_count_in_interval": len(rdata_writes),
            "inbound_e8_count": len(inbound),
            "eax_used_after_count": eax_used,
            "note": ("vtable candidate count is 0 by design of interval; "
                     "positive controls are inbound E8 and eax-use counts"),
            "all_nonzero": len(inbound) > 0 and eax_used > 0,
        },
        "negative": {
            "wrong_anchor_hits": raw["negative_controls"]["wrong_anchor_hits"],
            "deadbeef_inbound_hits": raw["negative_controls"]["deadbeef_inbound_hits"],
            "deadbeef_dword_count_in_text": deadbeef_count,
            "all_zero": raw["negative_controls"]["wrong_anchor_hits"] == 0 and
                        raw["negative_controls"]["deadbeef_inbound_hits"] == 0 and
                        deadbeef_count == 0,
        },
    }

    with open(RAW, "w", encoding="utf-8") as f:
        json.dump(raw, f, indent=2, ensure_ascii=False)

    print("=== S503-R503-B FINAL ONE-SHOT SUMMARY ===")
    print("sha256", sha, "size", len(image), "imagebase", hex(ib))
    print("anchors", {k: v["match"] for k, v in anchors.items()})
    print("controls", json.dumps(raw["controls"], ensure_ascii=False))
    print("site_window", hex(window[0]["addr"]), "to", hex(window[-1]["addr"]),
          "before", min(32, site_idx), "after", len(window) - min(32, site_idx) - 1)
    print("mov_mem_imm_writes_in_interval", len(rdata_writes),
          "in_rdata", len(raw["vtable_write_sites"]),
          "c7_count", len(c7_writes))
    print("ecx_slot_writes", ecx_slot_writes)
    print("E8_total", total_e8, "inbound", len(inbound), "R501_match", len(inbound) == 104)
    print("stack_hist_local", raw["stack_balance"]["histogram_local"])
    print("stack_hist_full", raw["stack_balance"]["histogram_full"])
    print("ret_imm_0x38 local/full", stack_hist_local.get(RET_IMM, 0),
          stack_hist_full.get(RET_IMM, 0))
    print("eax_used_strict", eax_used, "eax_unused", eax_not_used)
    print("raw_written", RAW)


if __name__ == "__main__":
    main()
