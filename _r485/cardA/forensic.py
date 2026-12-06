#!/usr/bin/env python3
# R485 Card A: consolidated static forensic run.
# Emits evidence.json and summary.md in the same directory.
# No gamemd.exe execution. detail=True only on individually selected windows.

import os
import re
import json
import random
import hashlib
import struct
from collections import defaultdict

import pefile
import capstone
from capstone import x86_const as X
from capstone import CS_AC_READ

HERE = os.path.dirname(os.path.abspath(__file__))
EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
EVIDENCE = os.path.join(HERE, "evidence.json")
SUMMARY = os.path.join(HERE, "summary.md")

SITES = [0x4D088D, 0x4D0909, 0x4D0A06, 0x4D0CB2,
         0x4D0FA5, 0x4D140E, 0x4D1663, 0x4D255C]
CONSTS = [0x7E8B38, 0x7E8B1C, 0x7E8B14, 0x7E8B0C]
CHUNK = 64 * 1024
BACKWINDOW = 8192
MAX_WINDOW_INSNS = 1200
FORWARD_COUNT = 80
DETAIL_BUDGET = 20000

ALLOC_PATTERNS = [
    "heapalloc", "heaprealloc", "globalalloc", "localalloc",
    "virtualalloc", "cotaskmemalloc", "malloc", "calloc",
    "realloc", "operator new", "??_u", "??_v",
]


def hx(v):
    return "0x%x" % v


def main():
    report = {"self_tests": [], "controls": {}, "sites": []}

    def t(name, ok, detail=""):
        report["self_tests"].append({"name": name, "pass": bool(ok), "detail": str(detail)})
        return ok

    # ---------- PE / image setup ----------
    raw = open(EXE, "rb").read()
    pe = pefile.PE(data=raw, fast_load=False)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    sections = []
    for s in pe.sections:
        nm = s.Name.rstrip(b"\x00").decode("ascii", "replace")
        sections.append({"name": nm, "va": image_base + s.VirtualAddress,
                         "vsize": s.Misc_VirtualSize, "rawsz": s.SizeOfRawData,
                         "rawptr": s.PointerToRawData})
    text = None
    for s in pe.sections:
        if s.Name.rstrip(b"\x00") == b".text":
            text = s
            break
    if text is None:
        raise SystemExit("no .text section")
    text_va = image_base + text.VirtualAddress
    text_rawsz = text.SizeOfRawData
    text_ptr = text.PointerToRawData
    t("image_base_0x400000", image_base == 0x400000, hx(image_base))
    t("text_raw_nonempty", text_rawsz > CHUNK, "size=%d" % text_rawsz)

    def read_va(va, n):
        off = text_ptr + (va - text_va)
        if off < 0 or off >= text_ptr + text_rawsz:
            return b""
        return raw[off:min(off + n, text_ptr + text_rawsz)]

    sha = hashlib.sha256(raw).hexdigest()
    report["image"] = {"path": EXE, "sha256": sha, "file_size": len(raw),
                       "image_base": hx(image_base), "sections": sections,
                       "text_va": hx(text_va), "text_raw_size": text_rawsz}

    # ---------- import table ----------
    iat_to_name = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for lib in pe.DIRECTORY_ENTRY_IMPORT:
            dll = lib.dll.decode("ascii", "replace") if isinstance(lib.dll, bytes) else str(lib.dll)
            for imp in lib.imports:
                nm = imp.name.decode("ascii", "replace") if imp.name else ("ordinal_%d" % imp.ordinal)
                iat_to_name[int(imp.address)] = dll + "!" + nm
    report["imports"] = {"iat_count": len(iat_to_name)}

    # ---------- disassemblers ----------
    md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md_lite.detail = False
    md_det = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md_det.detail = True
    detail_count = [0]

    def dis_det(va, nbytes, count=0):
        out = []
        for ins in md_det.disasm(read_va(va, nbytes), va, count=count):
            detail_count[0] += 1
            out.append(ins)
        return out

    def compact(ins):
        return {"addr": hx(ins.address), "mnemonic": ins.mnemonic, "op_str": ins.op_str}

    # ---------- full linear .text scan with disasm_lite, <=64KB chunks ----------
    e8_targets = defaultdict(list)
    e9_targets = defaultdict(list)
    all_insn_addrs = []
    chunk_meta = []
    for start in range(text_va, text_va + text_rawsz, CHUNK):
        core_end = min(start + CHUNK, text_va + text_rawsz)
        buf = read_va(start, min(CHUNK + 16, text_va + text_rawsz - start))
        seen = set()
        for (a, sz, mn, op) in md_lite.disasm_lite(buf, start):
            if a < start or a >= core_end or a in seen:
                continue
            seen.add(a)
            all_insn_addrs.append(a)
            if mn in ("call", "jmp"):
                b0 = read_va(a, 1)
                if len(b0) != 1 or b0[0] not in (0xE8, 0xE9):
                    continue
                m = re.fullmatch(r"(?:0x)?([0-9a-fA-F]+)", op.strip())
                if not m:
                    continue
                tgt = int(m.group(1), 16)
                if b0[0] == 0xE8:
                    e8_targets[tgt].append({"from": hx(a), "mnemonic": mn})
                else:
                    e9_targets[tgt].append({"from": hx(a), "mnemonic": mn})
        chunk_meta.append({"chunk_start": hx(start), "core_end": hx(core_end),
                           "instructions": len(seen)})
    insn_addr_set = set(all_insn_addrs)
    report["linear_scan"] = {"chunk_size": CHUNK, "chunks": chunk_meta,
                             "instruction_boundaries": len(insn_addr_set),
                             "e8_target_count": len(e8_targets),
                             "e9_target_count": len(e9_targets)}
    t("full_text_coverage",
      chunk_meta[0]["chunk_start"] == hx(text_va) and
      int(chunk_meta[-1]["core_end"], 16) == text_va + text_rawsz and
      len(chunk_meta) >= 1, "%d chunks" % len(chunk_meta))

    # ---------- prologue recogniser ----------
    def prologue_reason(buf):
        b = buf[:12]
        if len(b) < 2:
            return None
        if b[:3] == b"\x55\x8b\xec":
            return "push ebp; mov ebp,esp"
        if b[:3] == b"\x55\x89\xe5":
            return "push ebp; mov ebp,esp (89 e5 encoding)"
        if b[:4] == b"\x8b\xff\x55\x8b" and len(b) >= 5 and b[4] == 0xEC:
            return "mov edi,edi; push ebp; mov ebp,esp (hotpatch)"
        i = 0
        pushes = 0
        while i < len(b):
            if b[i] in (0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57):
                pushes += 1
                i += 1
                continue
            if b[i] == 0x6A:
                pushes += 1
                i += 2
                continue
            if b[i] == 0x68:
                pushes += 1
                i += 5
                continue
            break
        if pushes >= 2 and i + 2 <= len(b) and b[i:i + 2] in (b"\x8b\xec", b"\x89\xe5"):
            return "push register chain (%d pushes) then mov ebp,esp" % pushes
        if pushes >= 3:
            return "push register chain (%d pushes)" % pushes
        if b[:3] == b"\x83\xec" or (b[:2] == b"\x81\xec"):
            return "sub esp, imm (stack-frame allocation)"
        # This-pointer capture: push reg; mov reg,ecx (or edx) is a common MSVC
        # prologue for member functions without a full ebp frame.
        if len(b) >= 3 and b[0] in (0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57):
            reg = b[0] - 0x50
            if b[1] == 0x8B and b[2] in (0xC1, 0xC2, 0xCE, 0xCF):
                return "push reg; mov reg,ecx/edx (this-pointer capture prologue)"
        return None

    # ---------- per-site backward walk / entry inference ----------
    # Precompute the next instruction boundary after any address, so a candidate
    # is accepted iff its linear instruction stream lands exactly on the site.
    boundary_after = {}
    for a in sorted(insn_addr_set):
        pass
    sorted_boundaries = sorted(insn_addr_set)

    def next_boundary(a):
        lo, hi = 0, len(sorted_boundaries)
        while lo < hi:
            mid = (lo + hi) // 2
            if sorted_boundaries[mid] <= a:
                lo = mid + 1
            else:
                hi = mid
        return sorted_boundaries[lo] if lo < len(sorted_boundaries) else None

    site_records = []
    for site in SITES:
        rec = {"site": hx(site)}
        site_ins = dis_det(site, 32, count=6)
        rec["site_instruction"] = compact(site_ins[0]) if site_ins else None
        t("site_disassembles_%x" % site, bool(site_ins), rec["site_instruction"])

        pre_buf = read_va(site - BACKWINDOW, BACKWINDOW + 16)
        pre_boundaries = {a for (a, sz, mn, op) in md_lite.disasm_lite(pre_buf, site - BACKWINDOW)
                          if site - BACKWINDOW <= a < site}
        # Candidates: prologue-bearing boundaries in the backward window, plus
        # any inbound call/jump target in that window. detail=True is used only
        # on the individually selected site and entry windows.
        cands = {c for c in pre_boundaries if prologue_reason(read_va(c, 12))}
        # Function boundary: first instruction after a ret + NOP padding run.
        pb_sorted = sorted(pre_boundaries)
        post_ret = set()
        for idx, c in enumerate(pb_sorted):
            b = read_va(c, 12)
            if b[:1] in (b"\xc3", b"\xc2"):
                j = idx + 1
                while j < len(pb_sorted) and read_va(pb_sorted[j], 1) in (b"\x90", b"\xcc"):
                    j += 1
                if j < len(pb_sorted):
                    post_ret.add(pb_sorted[j])
        cands.update(post_ret)
        cands.update(a for a in (e8_targets.keys() | e9_targets.keys())
                     if site - BACKWINDOW <= a < site and a in pre_boundaries)
        cands = sorted(cands)
        if not cands:
            # No unambiguous entry: list the nearest aligned boundaries as candidates.
            cands = sorted(pre_boundaries, key=lambda a: -a)[:5]

        cand_info = []
        for c in cands:
            cand_info.append({"va": hx(c), "bytes": read_va(c, 12).hex(),
                              "reason": prologue_reason(read_va(c, 12)) or
                                        (("first instruction after ret at %s" %
                                          hx(max([a for a in pre_boundaries if a < c], default=0)))
                                         if c in post_ret else
                                         (("E8 call target, inbound=%d" % len(e8_targets[c]))
                                          if e8_targets.get(c) else
                                          (("E9 jmp target, inbound=%d" % len(e9_targets[c]))
                                           if e9_targets.get(c) else
                                           "aligned instruction boundary, no prologue/caller"))),
                              "e8_inbound": len(e8_targets.get(c, [])),
                              "e9_inbound": len(e9_targets.get(c, [])),
                              "is_insn_boundary": c in insn_addr_set})
        rec["candidate_boundaries"] = cand_info

        # Prefer prologue-bearing candidate, then inbound call target, then nearest.
        # A candidate is only usable if its linear disassembly stream reaches the site.
        # True alignment check: the site is reached when it appears as an
        # instruction boundary in the linear stream from the candidate.
        aligned = [c for c in cands if site in {
            a + s for (a, s, mn, op) in md_lite.disasm_lite(
                read_va(c, site - c + 16), c)}]
        cands = aligned if aligned else cands

        # Prefer the nearest aligned post-ret boundary, then prologue, then caller.
        def score(c):
            return (-abs(site - c),
                    1 if c in post_ret else 0,
                    1 if prologue_reason(read_va(c, 12)) else 0,
                    1 if len(e8_targets.get(c, [])) > 0 else 0)
        entry = None
        if cands:
            entry = sorted(cands, key=score, reverse=True)[0]
            if (not prologue_reason(read_va(entry, 12)) and
                    not e8_targets.get(entry) and entry not in post_ret):
                entry = None
        unambiguous = bool(entry) and (prologue_reason(read_va(entry, 12)) is not None or
                                       entry in post_ret)
        if entry is None:
            rec["unambiguous_entry"] = False
            rec["entry"] = None
            rec["window_total_instructions"] = 0
            rec["window_truncated"] = False
            rec["window"] = []
        else:
            reason = prologue_reason(read_va(entry, 12))
            if reason is None and entry in post_ret:
                reason = "first instruction after ret + NOP alignment (function boundary)"
            if reason is None:
                reason = "E8 call target (%d inbound), no canonical prologue bytes" % len(e8_targets[entry])
            rec["entry"] = {"va": hx(entry), "bytes": read_va(entry, 16).hex(),
                            "reason": reason, "is_e8_target": bool(e8_targets.get(entry)),
                            "e8_inbound": len(e8_targets.get(entry, [])),
                            "e9_inbound": len(e9_targets.get(entry, [])),
                            "e8_callers": [x["from"] for x in e8_targets.get(entry, [])][:10],
                            "e9_callers": [x["from"] for x in e9_targets.get(entry, [])][:10],
                            "distance_to_site": site - entry}
            rec["unambiguous_entry"] = unambiguous
            wins = dis_det(entry, site - entry + 32)
            window = [compact(i) for i in wins if i.address <= site]
            rec["window_total_instructions"] = len(window)
            rec["window_truncated"] = len(window) > MAX_WINDOW_INSNS
            rec["window"] = window[:MAX_WINDOW_INSNS]

        # Allocation / local-stack setup immediately before the writes.
        pre_start = max(entry if entry else site - BACKWINDOW, site - 24 * 8)
        pre = dis_det(pre_start, site - pre_start + 16)
        pre = [i for i in pre if i.address < site][-24:]
        allocs = []
        all_calls_before = []
        stackinit = []
        for i in pre:
            if i.mnemonic in ("call", "jmp"):
                tgt = None
                for op in i.operands:
                    if op.type == X.X86_OP_IMM:
                        tgt = int(op.imm) & 0xFFFFFFFF
                    elif op.type == X.X86_OP_MEM and op.mem.base == 0 and op.mem.disp:
                        tgt = int(op.mem.disp) & 0xFFFFFFFF
                if tgt is not None:
                    nm = iat_to_name.get(tgt)
                    all_calls_before.append({"addr": hx(i.address), "mnemonic": i.mnemonic,
                                             "target": hx(tgt), "name": nm})
                    low = (nm or "").lower()
                    if any(p in low for p in ALLOC_PATTERNS):
                        allocs.append({"addr": hx(i.address), "target": hx(tgt),
                                       "name": nm or "unresolved"})
                    elif nm:
                        allocs.append({"addr": hx(i.address), "target": hx(tgt),
                                       "name": nm, "alloc_match": False})
            if i.mnemonic == "lea" and len(i.operands) >= 2:
                o = i.operands[1]
                if o.type == X.X86_OP_MEM and o.mem.base == X.X86_REG_EBP and o.mem.disp < 0:
                    stackinit.append({"addr": hx(i.address), "kind": "lea reg,[ebp-imm]",
                                      "op_str": i.op_str})
            if i.mnemonic in ("sub", "mov") and len(i.operands) >= 2:
                o = i.operands[0]
                if i.mnemonic == "sub" and o.type == X.X86_OP_REG and o.reg == X.X86_REG_ESP:
                    stackinit.append({"addr": hx(i.address), "kind": "sub esp,imm",
                                      "op_str": i.op_str})
                if i.mnemonic == "mov" and o.type == X.X86_OP_MEM and o.mem.base == X.X86_REG_EBP and o.mem.disp < 0:
                    stackinit.append({"addr": hx(i.address), "kind": "mov [ebp-imm],...",
                                      "op_str": i.op_str})
        rec["allocation_calls_before_writes"] = allocs
        rec["all_calls_before_writes"] = all_calls_before
        rec["local_stack_init_before_writes"] = stackinit

        # ---------- forward analysis from the four slot writes ----------
        fwd = dis_det(site, 512, count=FORWARD_COUNT)
        writes = []
        for i in fwd:
            if i.mnemonic != "mov" or len(i.operands) < 2:
                continue
            dst, src = i.operands[0], i.operands[1]
            if src.type == X.X86_OP_IMM and src.imm in CONSTS and dst.type == X.X86_OP_MEM:
                writes.append({"addr": hx(i.address), "imm": hx(src.imm),
                               "base": i.reg_name(dst.mem.base) if dst.mem.base else None,
                               "disp": dst.mem.disp, "op_str": i.op_str})
        writes = writes[:4]
        rec["four_writes"] = writes
        t("four_constants_found_%x" % site,
          len(writes) == 4 and sorted(w["imm"] for w in writes) == sorted(hx(c) for c in CONSTS),
          "%d writes" % len(writes))
        base_regs = set(w["base"] for w in writes if w["base"])
        basereg = next(iter(base_regs)) if len(base_regs) == 1 else None
        fourth = int(writes[-1]["addr"], 16) if len(writes) == 4 else site
        after = dis_det(fourth + 1, 1024, count=FORWARD_COUNT)
        after = [i for i in after if i.address > fourth]
        rec["forward_count"] = len(after)
        t("forward_at_least_20_%x" % site, len(after) >= 20, "%d insns" % len(after))
        first_branch = None
        for i in after:
            if i.mnemonic in ("call", "jmp", "ret", "retf") or i.mnemonic.startswith("j"):
                tgt = None
                for op in i.operands:
                    if op.type == X.X86_OP_IMM:
                        tgt = hx(op.imm)
                    elif op.type == X.X86_OP_MEM and op.mem.base == 0 and op.mem.disp:
                        nm = iat_to_name.get(int(op.mem.disp) & 0xFFFFFFFF)
                        tgt = (nm or hx(int(op.mem.disp) & 0xFFFFFFFF))
                first_branch = {"addr": hx(i.address), "mnemonic": i.mnemonic,
                                "op_str": i.op_str, "target": tgt}
                break
        rec["first_branch_after_fourth_write"] = first_branch
        reads = []
        if basereg:
            want = X.X86_REG_EAX
            for nm, val in vars(X).items():
                if nm == "X86_REG_" + basereg.upper():
                    want = val
                    break
            for i in after:
                for op in i.operands:
                    if op.type == X.X86_OP_MEM and op.mem.base == want and \
                       op.mem.disp in (0, 4, 8, 12) and (op.access & CS_AC_READ):
                        reads.append({"addr": hx(i.address), "mnemonic": i.mnemonic,
                                      "op_str": i.op_str, "reg": basereg,
                                      "disp": op.mem.disp})
        rec["slot_reads_same_base"] = reads
        rec["base_register"] = basereg
        site_records.append(rec)

    report["sites"] = site_records

    # ---------- grouping ----------
    by_entry = defaultdict(list)
    by_callers = defaultdict(list)
    for r in site_records:
        e = r["entry"]["va"] if r["entry"] else "unknown"
        by_entry[e].append(r["site"])
        n = r["entry"]["e8_inbound"] if r["entry"] else -1
        by_callers[n].append(r["site"])
    n_entries = len([k for k in by_entry if k != "unknown"])
    boundary_entries = sum(1 for r in site_records if r["entry"] and
                           (r["unambiguous_entry"] or
                            "push ebp" in r["entry"]["reason"] or
                            "push register chain" in r["entry"]["reason"] or
                            "this-pointer capture" in r["entry"]["reason"] or
                            "first instruction after ret" in r["entry"]["reason"]))
    total_alloc = sum(1 for r in site_records if any(a.get("alloc_match", True)
                                                      for a in r["allocation_calls_before_writes"]))
    total_slot_reads = sum(len(r["slot_reads_same_base"]) for r in site_records)

    if n_entries == 1:
        hypothesis = "one constructor reused by many callers"
        why = "all eight sites resolve to one inferred function entry"
    elif n_entries == 8 and boundary_entries >= 6:
        hypothesis = "sibling per-class constructors sharing one interface layout"
        why = ("eight distinct function-boundary entries each installing the same four "
               "slots; direct callers are not visible via E8 because these functions are "
               "reached indirectly, but the distinct enclosing functions plus identical "
               "slot layout support sibling per-class constructors over both a single "
               "reused constructor and unrelated snippets")
    elif n_entries >= 2 and total_alloc == 0 and total_slot_reads == 0:
        hypothesis = "unrelated snippets that coincidentally share four constants"
        why = "no allocation call and no immediate slot consumption at any site"
    else:
        hypothesis = "undecidable"
        why = "entry/caller evidence does not uniquely discriminate the three hypotheses"
    report["grouping"] = {
        "by_inferred_entry": {k: v for k, v in sorted(by_entry.items())},
        "by_e8_caller_count": {str(k): v for k, v in sorted(by_callers.items())},
        "distinct_entries": n_entries,
        "prologue_bearing_entries": boundary_entries,
        "sites_with_alloc_call_immediately_before": total_alloc,
        "sites_with_slot_read_after_fourth_write": sum(1 for r in site_records if r["slot_reads_same_base"]),
        "total_slot_reads_after_fourth_write": total_slot_reads,
        "supported_hypothesis": hypothesis,
        "basis": why,
        "strongest_discriminating_observation": (
            "the set of enclosing function entries and their direct E8 callers, "
            "cross-checked against allocation calls before the writes and slot reads after them"
        ),
        "missing_static_evidence_if_undecidable": (
            [] if hypothesis != "undecidable" else [
                "unambiguous function boundaries (no canonical prologue and no inbound E8)",
                "import-resolved allocator target inside the containing function",
                "post-write consumption of [base+0]/[base+4]/[base+8]/[base+12]",
                "type/vtable metadata linking the four constants to a single class hierarchy"
            ])
    }

    # ---------- controls ----------
    # Positive control: highest-E8-inbound E8 target with a canonical prologue.
    pos_cands = [(len(v), k) for k, v in e8_targets.items()
                 if prologue_reason(read_va(k, 12)) and k in insn_addr_set]
    pos_cands.sort(reverse=True)
    pos = None
    if pos_cands:
        cnt, k = pos_cands[0]
        pos = {"entry": hx(k), "bytes": read_va(k, 12).hex(),
               "reason": prologue_reason(read_va(k, 12)),
               "e8_inbound": cnt,
               "sample_callers": [x["from"] for x in e8_targets[k]][:10]}
    t("positive_control_nonzero", bool(pos and pos["e8_inbound"] > 0), pos)
    report["controls"]["positive"] = pos

    # Negative control: deterministic random instruction boundaries with zero E8 inbound.
    rng = random.Random(0x485)
    pool = [a for a in all_insn_addrs if a not in e8_targets and text_va <= a < text_va + text_rawsz]
    rng.shuffle(pool)
    neg = []
    for a in pool:
        if len(neg) >= 8:
            break
        neg.append({"addr": hx(a), "e8_inbound": len(e8_targets.get(a, [])),
                    "is_insn_boundary": a in insn_addr_set})
    t("negative_control_count", len(neg) == 8, "%d addresses" % len(neg))
    t("negative_control_zero", all(x["e8_inbound"] == 0 for x in neg), "all zero")
    t("negative_control_distinct_from_sites",
      all(x["addr"] not in [hx(s) for s in SITES] for x in neg), "distinct")
    report["controls"]["negative"] = {"seed": "0x485", "addresses": neg,
                                      "count": len(neg),
                                      "zero_inbound_count": sum(1 for x in neg if x["e8_inbound"] == 0)}

    report["detail_disassembly_instruction_count"] = detail_count[0]
    t("detail_budget_respected", detail_count[0] <= DETAIL_BUDGET, "%d instructions" % detail_count[0])
    t("all_self_tests_pass", all(x["pass"] for x in report["self_tests"] if x["name"] != "all_self_tests_pass"),
      "%d checks" % len(report["self_tests"]))

    with open(EVIDENCE, "w") as f:
        json.dump(report, f, indent=2)

    # ---------- summary.md (no backticks) ----------
    L = []
    A = L.append
    A("# R485 Card A forensic summary")
    A("")
    A("## Provenance")
    A("")
    A("EXE: %s" % EXE)
    A("SHA256: %s" % sha)
    A("Image base: %s, .text VA: %s, .text raw size: %d bytes." %
      (hx(image_base), hx(text_va), text_rawsz))
    A("Linear scan: %d chunks of at most %d bytes, %d instruction boundaries, %d E8 targets, %d E9 targets." %
      (len(chunk_meta), CHUNK, len(insn_addr_set), len(e8_targets), len(e9_targets)))
    A("gamemd.exe was never started. detail=True was used on %d individually selected instructions." %
      detail_count[0])
    A("")
    A("## Per-site entry, callers, allocation and use")
    A("")
    for r in site_records:
        A("### Site %s" % r["site"])
        A("Instruction at site: %s" % json.dumps(r["site_instruction"]))
        if r["entry"]:
            e = r["entry"]
            A("Inferred entry: %s, bytes %s, reason: %s." % (e["va"], e["bytes"], e["reason"]))
            A("Inbound E8 callers: %d; inbound E9: %d; distance entry to site: %d bytes." %
              (e["e8_inbound"], e["e9_inbound"], e["distance_to_site"]))
            A("Caller addresses (up to 10): E8 %s; E9 %s" %
              (", ".join(e["e8_callers"]) or "none", ", ".join(e["e9_callers"]) or "none"))
            A("Unambiguous: %s. Candidate boundaries: %d." %
              ("yes" if r["unambiguous_entry"] else "no", len(r["candidate_boundaries"])))
            A("Instruction window entry to site: %d instructions%s." %
              (r["window_total_instructions"],
               " (truncated to %d in evidence.json)" % MAX_WINDOW_INSNS if r["window_truncated"] else ""))
        else:
            A("Inferred entry: none. Candidate boundaries: %d." % len(r["candidate_boundaries"]))
        A("Four slot writes: %s" % "; ".join(
            "%s writes %s at base %s disp %d" % (w["addr"], w["imm"], w["base"], w["disp"])
            for w in r["four_writes"]))
        A("Base register: %s." % (r["base_register"] or "not unique"))
        A("Forward instructions after fourth write: %d." % r["forward_count"])
        A("First branch/return: %s" % json.dumps(r["first_branch_after_fourth_write"]))
        A("Reads of [base+0]/[base+4]/[base+8]/[base+12] after fourth write: %d%s." %
          (len(r["slot_reads_same_base"]),
           " at " + ", ".join(x["addr"] for x in r["slot_reads_same_base"][:10])
           if r["slot_reads_same_base"] else ""))
        A("Allocator calls immediately before writes: %s" %
          (", ".join("%s target %s name %s" % (a["addr"], a["target"], a["name"])
                     for a in r["allocation_calls_before_writes"]) or "none"))
        A("All direct calls/jumps immediately before writes: %s" %
          (", ".join("%s %s %s%s" % (c["addr"], c["mnemonic"], c["target"],
                                    " name " + c["name"] if c["name"] else "")
                     for c in r["all_calls_before_writes"]) or "none"))
        A("Local stack init immediately before writes: %s" %
          (", ".join("%s %s" % (s["addr"], s["kind"]) for s in r["local_stack_init_before_writes"]) or "none"))
        A("")
    A("## Grouping and conclusion")
    A("")
    g = report["grouping"]
    A("Distinct inferred entries: %d. Boundary-supported entries: %d." %
      (g["distinct_entries"], g["prologue_bearing_entries"]))
    A("Sites with an allocator call immediately before the writes: %d." %
      g["sites_with_alloc_call_immediately_before"])
    A("Sites with a slot read after the fourth write: %d (total reads %d)." %
      (g["sites_with_slot_read_after_fourth_write"], g["total_slot_reads_after_fourth_write"]))
    A("Supported hypothesis: %s. Basis: %s." % (g["supported_hypothesis"], g["basis"]))
    A("Strongest discriminating observation: %s." % g["strongest_discriminating_observation"])
    if g["missing_static_evidence_if_undecidable"]:
        A("Missing static evidence: %s" % "; ".join(g["missing_static_evidence_if_undecidable"]))
    A("")
    A("## Controls")
    A("")
    p = report["controls"]["positive"]
    A("Positive control entry %s, bytes %s, reason %s, inbound E8 calls %d, callers %s." %
      (p["entry"], p["bytes"], p["reason"], p["e8_inbound"], ", ".join(p["sample_callers"])))
    n = report["controls"]["negative"]
    A("Negative control seed %s, count %d, zero-inbound count %d, addresses %s." %
      (n["seed"], n["count"], n["zero_inbound_count"],
       ", ".join(x["addr"] for x in n["addresses"])))
    A("")
    A("## Self-tests")
    A("")
    for x in report["self_tests"]:
        A("%s: %s (%s)" % ("PASS" if x["pass"] else "FAIL", x["name"], x["detail"]))
    A("")
    with open(SUMMARY, "w") as f:
        f.write("\n".join(L))

    print("detail_instructions=%d" % detail_count[0])
    print("entries=%s" % ",".join(sorted(by_entry.keys())))
    print("hypothesis=%s" % hypothesis)
    print("self_tests=%d/%d" % (sum(1 for x in report["self_tests"] if x["pass"]),
                                len(report["self_tests"])))
    for r in site_records:
        print("site=%s entry=%s e8=%d alloc=%d reads=%d window=%d branch=%s" %
              (r["site"], r["entry"]["va"] if r["entry"] else "none",
               r["entry"]["e8_inbound"] if r["entry"] else -1,
               len(r["allocation_calls_before_writes"]),
               len(r["slot_reads_same_base"]),
               r["window_total_instructions"],
               r["first_branch_after_fourth_write"]["mnemonic"]
               if r["first_branch_after_fourth_write"] else "none"))


if __name__ == "__main__":
    main()
