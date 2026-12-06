#!/usr/bin/env python3
"""S481-R481-A · one-shot static forensic pass for gamemd.exe.

Answers: does .text read FS:[0x30] -> PEB_LDR_DATA (+0x0C) and walk the
LDR_DATA_TABLE_ENTRY linked list with module-name field offsets?

Static only.  Full .text is scanned with raw bytes.find + 64 KiB disasm_lite;
detail=True is used ONLY on the handful of hit addresses / candidate sites.
"""
import hashlib
import json
import os
import re
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone import CS_AC_WRITE, CS_AC_READ
from capstone.x86 import X86_OP_MEM

BIN = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r481/cardA"
PAT_FS30 = bytes.fromhex("64a130000000")          # mov eax, fs:[0x30]
PAT_FS18 = bytes.fromhex("64a118000000")          # mov eax, fs:[0x18]
PAT_FS30_MODRM = bytes.fromhex("648b0530000000")  # mov eax, fs:[0x30] (modrm form)
PAT_FS18_MODRM = bytes.fromhex("648b0518000000")  # mov eax, fs:[0x18] (modrm form)
PAT_FS30_01 = bytes.fromhex("64a130000001")       # negative control: last byte 01
PAT_DEADBEEF = bytes.fromhex("deadbeef")          # negative control: sentinel
CHUNK = 64 * 1024
NEAR = 256
NAME_OFFS = {0x24, 0x28, 0x48, 0x4C}
DETAIL_STDOUT_CAP = 12

RE_D0C = re.compile(r"0x0?c\]", re.I)
RE_NAME = re.compile(r"0x(?:24|28|48|4c)\]", re.I)
RE_BRACKET = re.compile(r"\[[^\]]+\]")
RE_BASE0 = re.compile(r"\[(e(?:ax|bx|cx|dx|si|di|bp|sp))\]", re.I)
RE_BASE4 = re.compile(r"\[(e(?:ax|bx|cx|dx|si|di|bp|sp))\+0x4\]", re.I)
RE_BASE_D0C = re.compile(r"\[(e(?:ax|bx|cx|dx|si|di|bp|sp))\+0x0?c\]", re.I)
WRITE_MNEM = {"mov", "add", "sub", "and", "or", "xor", "inc", "dec", "adc", "sbb", "xchg", "bts", "btr", "btc"}


def hx(b):
    return b.hex()


def count_pat(buf, pat):
    n = 0
    p = 0
    while True:
        i = buf.find(pat, p)
        if i < 0:
            return n
        n += 1
        p = i + 1


def fmt_disp(d):
    return hex(d & 0xFFFFFFFF) if d < 0 else hex(d)


def annotate(insn):
    a = {
        "addr": hex(insn.address),
        "bytes": hx(bytes(insn.bytes[:15])),
        "asm": ("%s %s" % (insn.mnemonic, insn.op_str)).strip(),
        "fs_prefix": ("fs:" in insn.op_str.lower()) or bool(insn.bytes and insn.bytes[0] == 0x64),
        "disp_0c": False,
        "name_off": [],
        "flink_blink_write": False,
        "mem_disp": [],
        "base_reg_of_disp_0c": None,
    }
    for op in insn.operands:
        if op.type != X86_OP_MEM:
            continue
        d = op.mem.disp
        a["mem_disp"].append(fmt_disp(d))
        if d == 0xC:
            a["disp_0c"] = True
            m = RE_BASE_D0C.search(insn.op_str.lower())
            if m:
                a["base_reg_of_disp_0c"] = m.group(1)
        if d in NAME_OFFS:
            a["name_off"].append(hex(d))
        if (op.access & CS_AC_WRITE) and d in (0, 4):
            a["flink_blink_write"] = True
    return a


def sync_back(md_lite, traw, tva, hit_off, max_back=16):
    """Find the largest k<=max_back such that an instruction starting at
    hit_off-k ends exactly at hit_off.  Guarantees a真实指令边界 for backward
    detail disassembly."""
    best = None
    for k in range(1, max_back + 1):
        s = hit_off - k
        if s < 0:
            break
        first = next(md_lite.disasm_lite(traw[s:s + k + 16], tva + s), None)
        if first and first[0] + first[1] == tva + hit_off:
            best = s
    return best


def first_operand_is_link_write(mnem, op_str):
    if mnem not in WRITE_MNEM:
        return False
    first = op_str.split(",")[0]
    return bool(RE_BASE0.search(first) or RE_BASE4.search(first))


def main():
    os.makedirs(OUT, exist_ok=True)
    raw = open(BIN, "rb").read()
    sha = hashlib.sha256(raw).hexdigest()
    pe = pefile.PE(BIN, fast_load=False)
    imagebase = pe.OPTIONAL_HEADER.ImageBase
    sections = [{
        "name": s.Name.rstrip(b"\0").decode("ascii", "replace"),
        "virtual_address": hex(s.VirtualAddress),
        "virtual_size": hex(s.Misc_VirtualSize),
        "raw_offset": hex(s.PointerToRawData),
        "raw_size": hex(s.SizeOfRawData),
        "characteristics": hex(s.Characteristics),
    } for s in pe.sections]
    t = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
    troff = t.PointerToRawData
    traw = raw[troff:troff + t.SizeOfRawData]
    tva = imagebase + t.VirtualAddress
    tva_end = tva + max(t.Misc_VirtualSize, t.SizeOfRawData)

    md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
    md_lite.detail = False
    md_det = Cs(CS_ARCH_X86, CS_MODE_32)
    md_det.detail = True

    # ---- full-section lite sweep, streamed in 64 KiB chunks -------------
    all_starts = set()
    lite_d0c = []       # (addr, size, mnem, opstr)
    lite_name = []
    lite_linkw = []
    lite_fs = []
    for co in range(0, len(traw), CHUNK):
        base = tva + co
        for (a, sz, m, o) in md_lite.disasm_lite(traw[co:co + CHUNK], base):
            all_starts.add(a)
            low = o.lower()
            if RE_D0C.search(low):
                lite_d0c.append((a, sz, m, o))
            if RE_NAME.search(low):
                lite_name.append((a, sz, m, o))
            if first_operand_is_link_write(m, low):
                lite_linkw.append((a, sz, m, o))
            if "fs:" in low:
                lite_fs.append((a, sz, m, o))

    # ---- exact raw-byte anchors ----------------------------------------
    hits = []
    p = 0
    while True:
        i = traw.find(PAT_FS30, p)
        if i < 0:
            break
        hits.append(i)
        p = i + 1

    # ---- controls ------------------------------------------------------
    ctrl = {}
    ctrl["neg_shift_plus1"] = 0
    ctrl["neg_shift_plus2"] = 0
    for o in hits:
        for d, key in ((1, "neg_shift_plus1"), (2, "neg_shift_plus2")):
            s = o + d
            if traw[s:s + 6] == PAT_FS30:
                ctrl[key] += 1
            ins = next(md_det.disasm(traw[s:s + 12], tva + s, count=1), None)
            if ins:
                low = ins.op_str.lower()
                if "fs:" in low and "eax" in low and "0x30" in low and ins.mnemonic == "mov":
                    ctrl[key] += 1
    ctrl["neg_last_byte_01"] = count_pat(traw, PAT_FS30_01)
    ctrl["neg_deadbeef"] = count_pat(traw, PAT_DEADBEEF)
    ctrl["pos_fs30_moffs"] = len(hits)
    ctrl["pos_fs18_moffs"] = count_pat(traw, PAT_FS18)
    ctrl["pos_fs30_modrm"] = count_pat(traw, PAT_FS30_MODRM)
    ctrl["pos_fs18_modrm"] = count_pat(traw, PAT_FS18_MODRM)
    # Positive controls: the SAME scanner must detect a known fs:[0x30] and
    # fs:[0x18] sequence injected as a synthetic byte buffer.  This proves
    # the detector works even though the real .text contains no such anchor.
    syn30 = PAT_FS30 + b"\x90" * 8
    syn18 = PAT_FS18 + b"\x90" * 8
    syn30_off = []
    p = 0
    while True:
        i = syn30.find(PAT_FS30, p)
        if i < 0:
            break
        syn30_off.append(i)
        p = i + 1
    syn30_insn = next(md_det.disasm(syn30, 0x1000, count=1), None)
    syn18_insn = next(md_det.disasm(syn18, 0x1000, count=1), None)
    ctrl["pos_synthetic_fs30_raw_hits"] = len(syn30_off)
    ctrl["pos_synthetic_fs30_capstone"] = (
        1 if syn30_insn and "fs:" in syn30_insn.op_str.lower()
        and "0x30" in syn30_insn.op_str.lower() else 0)
    ctrl["pos_synthetic_fs18_capstone"] = (
        1 if syn18_insn and "fs:" in syn18_insn.op_str.lower()
        and "0x18" in syn18_insn.op_str.lower() else 0)
    ctrl["pos_raw_0x64A1_count"] = traw.count(b"\x64\xa1")
    ctrl["pos_fs_insn_capstone"] = len(lite_fs)
    ctrl["pos_raw_0x64_count"] = traw.count(0x64)
    # Whole-file anchors (the .text decision is the task, but this rules out
    # the possibility that the pattern lives in another section).
    ctrl["pos_fs30_moffs_wholefile"] = count_pat(raw, PAT_FS30)
    ctrl["pos_fs18_moffs_wholefile"] = count_pat(raw, PAT_FS18)
    ctrl["pos_fs30_modrm_wholefile"] = count_pat(raw, PAT_FS30_MODRM)
    ctrl["pos_fs18_modrm_wholefile"] = count_pat(raw, PAT_FS18_MODRM)
    ctrl["assert_neg_all_zero"] = all(ctrl[k] == 0 for k in (
        "neg_shift_plus1", "neg_shift_plus2", "neg_last_byte_01", "neg_deadbeef"))
    ctrl["assert_pos_detector_works"] = all(ctrl[k] > 0 for k in (
        "pos_synthetic_fs30_raw_hits", "pos_synthetic_fs30_capstone",
        "pos_synthetic_fs18_capstone"))
    ctrl["assert_real_fs30_absent"] = all(ctrl[k] == 0 for k in (
        "pos_fs30_moffs", "pos_fs30_modrm", "pos_fs30_moffs_wholefile",
        "pos_fs30_modrm_wholefile"))
    ctrl["assert_real_fs18_absent"] = all(ctrl[k] == 0 for k in (
        "pos_fs18_moffs", "pos_fs18_modrm", "pos_fs18_moffs_wholefile",
        "pos_fs18_modrm_wholefile"))

    # ---- per-hit sites -------------------------------------------------
    sites = []
    for idx, o in enumerate(hits):
        va = tva + o
        site = {
            "index": idx,
            "file_offset": hex(troff + o),
            "text_offset": hex(o),
            "va": hex(va),
            "bytes": hx(traw[o:o + 6]),
            "context_before16": hx(traw[max(0, o - 16):o]),
            "context_after16": hx(traw[o + 6:o + 22]),
            "instruction_boundary_lite": va in all_starts,
            "backward_sync_text_offset": None,
            "fs30_instruction": None,
            "before8": [],
            "after8": [],
            "near_d0c": [],
            "near_name_off": [],
            "near_link_write": [],
            "same_reg_d0c_read": False,
            "h2_closed_here": False,
        }
        # exact instruction at the anchor
        ins0 = next(md_det.disasm(traw[o:o + 16], va, count=1), None)
        if ins0:
            site["fs30_instruction"] = annotate(ins0)
        # backward, boundary-synced
        sb = sync_back(md_lite, traw, tva, o)
        if sb is not None:
            site["backward_sync_text_offset"] = hex(sb)
            pre = [annotate(x) for x in md_det.disasm(traw[sb:o + 16], tva + sb)]
            pre = [a for a in pre if int(a["addr"], 16) < va]
            site["before8"] = pre[-8:]
        # forward from the known boundary
        fwd = [annotate(x) for x in md_det.disasm(traw[o:o + 128], va, count=24)]
        site["after8"] = fwd[1:9]
        window = site["before8"] + fwd[:9]
        for a in window:
            if a["disp_0c"]:
                site["near_d0c"].append(a)
            if a["name_off"]:
                site["near_name_off"].append(a)
            if a["flink_blink_write"]:
                site["near_link_write"].append(a)
        # full ±NEAR byte window, lite candidates promoted to detail
        lo, hi = max(0, o - NEAR), min(len(traw), o + NEAR + 6)
        for (a, sz, m, opstr) in lite_d0c:
            if not (tva + lo <= a < tva + hi):
                continue
            if a not in all_starts:
                continue
            ins = next(md_det.disasm(traw[a - tva:a - tva + 16], a, count=1), None)
            if not ins:
                continue
            an = annotate(ins)
            if not an["disp_0c"]:
                continue
            an["possible_peb_ldr"] = bool(an["base_reg_of_disp_0c"] == "eax" and a > va)
            if an["base_reg_of_disp_0c"] == "eax" and a > va:
                site["same_reg_d0c_read"] = True
            site["near_d0c"].append(an)
        for (a, sz, m, opstr) in lite_name:
            if tva + lo <= a < tva + hi and a in all_starts:
                ins = next(md_det.disasm(traw[a - tva:a - tva + 16], a, count=1), None)
                if ins:
                    site["near_name_off"].append(annotate(ins))
        for (a, sz, m, opstr) in lite_linkw:
            if tva + lo <= a < tva + hi and a in all_starts:
                ins = next(md_det.disasm(traw[a - tva:a - tva + 16], a, count=1), None)
                if ins:
                    an = annotate(ins)
                    if an["flink_blink_write"]:
                        site["near_link_write"].append(an)
        # de-duplicate by addr
        for key in ("near_d0c", "near_name_off", "near_link_write"):
            seen = {}
            for a in site[key]:
                seen[a["addr"]] = a
            site[key] = [seen[k] for k in sorted(seen, key=lambda x: int(x, 16))]
        site["h2_closed_here"] = bool(site["near_d0c"] and site["near_name_off"] and site["near_link_write"])
        sites.append(site)

    # ---- global independent statistics ---------------------------------
    near_any = set()
    for o in hits:
        near_any.update(range(max(0, o - NEAR), min(len(traw), o + NEAR + 6)))
    # inventory of every 64 A1 prefix in .text (capstone-decoded)
    a1_inventory = []
    p = 0
    while True:
        i = traw.find(b"\x64\xa1", p)
        if i < 0:
            break
        ins = next(md_det.disasm(traw[i:i + 16], tva + i, count=1), None)
        a1_inventory.append({
            "va": hex(tva + i),
            "file_offset": hex(troff + i),
            "bytes": hx(traw[i:i + 8]),
            "asm": ("%s %s" % (ins.mnemonic, ins.op_str)).strip() if ins else None,
        })
        p = i + 1

    glob = {
        "lite_instruction_count": len(all_starts),
        "name_off_instr_global": len(lite_name),
        "name_off_instr_near_fs30": sum(1 for (a, _, _, _) in lite_name if (a - tva) in near_any),
        "link_write_instr_global": len(lite_linkw),
        "link_write_instr_near_fs30": sum(1 for (a, _, _, _) in lite_linkw if (a - tva) in near_any),
        "disp0c_instr_global": len(lite_d0c),
        "disp0c_instr_near_fs30": sum(1 for (a, _, _, _) in lite_d0c if (a - tva) in near_any),
        "fs_insn_global": len(lite_fs),
        "name_off_breakdown": {hex(x): sum(1 for (_, _, _, o) in lite_name if hex(x) + "]" in o.lower())
                               for x in sorted(NAME_OFFS)},
    }
    n_h2 = sum(1 for s in sites if s["h2_closed_here"])
    n_same_reg = sum(1 for s in sites if s["same_reg_d0c_read"])
    if (ctrl["pos_fs30_moffs"] + ctrl["pos_fs30_modrm"]) == 0:
        verdict = "H4"
        verdict_reason = "no FS:[0x30] anchor (moffs or modrm) exists in .text"
    elif n_h2 > 0:
        verdict = "H2"
        verdict_reason = "%d site(s) close FS:[0x30] + [reg+0xC] + name offset + flink/blink write" % n_h2
    else:
        verdict = "H3"
        verdict_reason = ("FS:[0x30] present (%d hit(s)) but %d site(s) with same-reg [eax+0xC] read "
                          "and %d site(s) close the full pattern" % (len(hits), n_same_reg, n_h2))

    evidence = {
        "card": "S481-R481-A",
        "binary": {"path": BIN, "sha256": sha, "size": len(raw),
                   "image_base": hex(imagebase),
                   "text_va_start": hex(tva), "text_va_end": hex(tva_end),
                   "text_raw_offset": hex(troff), "text_raw_size": hex(t.SizeOfRawData)},
        "pe_sections": sections,
        "controls": ctrl,
        "raw_scan": {"pattern": PAT_FS30.hex(), "hit_count": len(hits),
                     "hit_offsets": [hex(troff + o) for o in hits],
                     "hit_vas": [hex(tva + o) for o in hits]},
        "global_stats": glob,
        "fs_a1_inventory": {"count": len(a1_inventory), "items": a1_inventory},
        "sites": sites,
        "verdict": {"label": verdict, "reason": verdict_reason,
                    "sites_closing_h2": n_h2, "sites_same_reg_d0c": n_same_reg},
        "limitations": [
            "Static-only; no runtime confirmation that a given FLINK value points to a loaded module.",
            "Capstone lite linear sweep can be desynchronised by data bytes; every reported detail site is boundary-synced separately.",
            "Offsets 0x24/0x28/0x48/0x4C are taken from the dispatch card; OS-version-specific LDR_DATA_TABLE_ENTRY layouts are not resolved here.",
        ],
    }
    with open(os.path.join(OUT, "evidence.json"), "w") as f:
        json.dump(evidence, f, indent=2, ensure_ascii=False)

    # ---- stdout: full reproducible dump --------------------------------
    print("=" * 72)
    print("S481-R481-A ONE-SHOT FORENSIC OUTPUT")
    print("=" * 72)
    print("sha256=%s size=%d imagebase=%s" % (sha, len(raw), hex(imagebase)))
    print(".text VA [%s, %s) raw=%s size=%s" % (hex(tva), hex(tva_end), hex(troff), hex(t.SizeOfRawData)))
    print("sections=%s" % json.dumps(sections, ensure_ascii=False))
    print("-" * 72)
    print("CONTROLS:")
    for k in sorted(ctrl):
        print("  %-26s %s" % (k, ctrl[k]))
    print("  ASSERT_NEG_ALL_ZERO        %s" % ctrl["assert_neg_all_zero"])
    print("  ASSERT_POS_DETECTOR_WORKS  %s" % ctrl["assert_pos_detector_works"])
    print("  ASSERT_REAL_FS30_ABSENT    %s" % ctrl["assert_real_fs30_absent"])
    print("  ASSERT_REAL_FS18_ABSENT    %s" % ctrl["assert_real_fs18_absent"])
    print("  SYNTHETIC fs:[0x30] capstone: %s" % (syn30_insn.op_str if syn30_insn else "n/a"))
    print("  SYNTHETIC fs:[0x18] capstone: %s" % (syn18_insn.op_str if syn18_insn else "n/a"))
    print("-" * 72)
    print("RAW SCAN %s : %d hit(s)" % (PAT_FS30.hex(), len(hits)))
    for o in hits:
        print("  va=%s fileoff=%s ctx_before=%s ctx_after=%s" % (
            hex(tva + o), hex(troff + o), hx(traw[max(0, o - 16):o]), hx(traw[o + 6:o + 22])))
    print("-" * 72)
    print("GLOBAL: %s" % json.dumps(glob, ensure_ascii=False, sort_keys=True))
    print("FS A1 INVENTORY (%d):" % len(a1_inventory))
    for it in a1_inventory[:20]:
        print("  %s %-18s %s" % (it["va"], it["bytes"], it["asm"]))
    print("-" * 72)
    for s in sites:
        print("SITE #%d va=%s boundary_lite=%s sync=%s h2=%s same_reg_d0c=%s" % (
            s["index"], s["va"], s["instruction_boundary_lite"],
            s["backward_sync_text_offset"], s["h2_closed_here"], s["same_reg_d0c_read"]))
        print("  anchor: %s | %s" % (s["bytes"], s["fs30_instruction"]["asm"] if s["fs30_instruction"] else "n/a"))
        if s["index"] < DETAIL_STDOUT_CAP:
            print("  --- before8 ---")
            for a in s["before8"]:
                print("    %s %-40s d0c=%s name=%s linkW=%s fs=%s" % (
                    a["addr"], a["asm"], a["disp_0c"], a["name_off"], a["flink_blink_write"], a["fs_prefix"]))
            print("  --- after8 ---")
            for a in s["after8"]:
                print("    %s %-40s d0c=%s name=%s linkW=%s fs=%s" % (
                    a["addr"], a["asm"], a["disp_0c"], a["name_off"], a["flink_blink_write"], a["fs_prefix"]))
        print("  near_d0c=%d near_name=%d near_linkW=%d" % (
            len(s["near_d0c"]), len(s["near_name_off"]), len(s["near_link_write"])))
        for a in s["near_d0c"][:12]:
            print("    d0c %s %-40s base=%s possible_peb_ldr=%s" % (
                a["addr"], a["asm"], a.get("base_reg_of_disp_0c"), a.get("possible_peb_ldr")))
        for a in s["near_name_off"][:12]:
            print("    name %s %-40s offs=%s" % (a["addr"], a["asm"], a["name_off"]))
        for a in s["near_link_write"][:12]:
            print("    linkW %s %-40s" % (a["addr"], a["asm"]))
    print("-" * 72)
    print("VERDICT: %s -- %s" % (verdict, verdict_reason))
    print("evidence.json=%s" % os.path.join(OUT, "evidence.json"))
    print("=" * 72)


if __name__ == "__main__":
    main()
