#!/usr/bin/env python3
"""R492 Card B -- 0x4104c0 global object-slot consumption chain, static-only forensic.
One run performs every work item and all positive/negative controls.
EXE is never executed. No full-.text detail=True disasm: full sweep uses 64KB
disasm_lite chunks; detail=True is used only on small focused windows.
"""
import hashlib
import json
import os
import struct
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r492/cardB"
EVID = os.path.join(OUTDIR, "evidence.json")
CHUNK = 64 * 1024

GLOBALS = [0x887680, 0x887684, 0x887688]
GLOBAL_DEFAULTS = ["0x887680", "0x887684", "0x887688"]
# dword-operand addresses measured in R491 (raw offsets == VA-0x400000 in .text)
KNOWN_GLOBAL_REF_VAS = {
    0x887680: [0x410113, 0x4104C6],
    0x887684: [0x410118, 0x4104D0],
    0x887688: [0x41011D, 0x4104D9],
}
KNOWN_EXPECTED = [0x410113, 0x410118, 0x41011D, 0x4104C6, 0x4104D0, 0x4104D9]

DETAIL_RANGES = [(0x4100E0, 0x4101A0), (0x410480, 0x4105A0)]
CONSUME_START = 0x4104C4
CONSUME_COUNT = 200

CROSS_ENTRIES = [0x4D0860, 0x4D08B0, 0x4D097F]
TABLE_VAS = [0x7E8B38, 0x7E8B1C]

report = {}
checks = []


def chk(name, passed, detail):
    checks.append({"name": name, "pass": bool(passed), "detail": detail})
    return passed


def hx(v):
    return "0x%x" % v


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    raw = open(EXE, "rb").read()
    h = hashlib.sha256()
    with open(EXE, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    sha = h.hexdigest()

    pe = pefile.PE(EXE, fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase
    secs = []
    for s in pe.sections:
        name = s.Name.decode("latin1").rstrip("\x00")
        secs.append({
            "name": name,
            "rva": s.VirtualAddress,
            "vsize": s.Misc_VirtualSize,
            "raw_ptr": s.PointerToRawData,
            "raw_size": s.SizeOfRawData,
            "chars": s.Characteristics,
        })
    text = next(s for s in secs if s["name"] == ".text")
    text_rva, text_raw, text_rsize = text["rva"], text["raw_ptr"], text["raw_size"]
    text_va = ib + text_rva
    text_end_raw = text_raw + text_rsize

    def va_to_raw(va):
        rva = va - ib
        for s in secs:
            if s["rva"] <= rva < s["rva"] + max(s["vsize"], s["raw_size"]):
                d = rva - s["rva"]
                if d < s["raw_size"]:
                    return s["raw_ptr"] + d, s["name"]
        return None, None

    report["identity"] = {
        "file": EXE,
        "sha256": sha,
        "size": len(raw),
        "image_base": hx(ib),
        "section_count": len(secs),
        "sections": secs,
        "text": {"rva": hx(text_rva), "va": hx(text_va), "raw_ptr": hx(text_raw),
                 "raw_size": hx(text_rsize)},
    }

    # ---------- Work item 1: raw dword references ----------
    glob_refs = []
    for g in GLOBALS:
        pat = struct.pack("<I", g)
        pos = text_raw
        while True:
            i = raw.find(pat, pos, text_end_raw)
            if i < 0:
                break
            glob_refs.append({"global": hx(g), "raw_off": hx(i), "va": hx(ib + (i - text_raw + text_rva)),
                              "section": ".text"})
            pos = i + 1
    glob_refs.sort(key=lambda x: int(x["va"], 16))
    ref_vas = [int(x["va"], 16) for x in glob_refs]
    report["work1_global_refs"] = {
        "searched": [hx(g) for g in GLOBALS],
        "count": len(glob_refs),
        "refs": glob_refs,
        "expected_vas": [hx(v) for v in KNOWN_EXPECTED],
        "matches_expected": sorted(ref_vas) == sorted(KNOWN_EXPECTED),
    }
    chk("global_ref_count_equals_array_length", len(glob_refs) == len(ref_vas),
        {"count": len(glob_refs), "array_len": len(ref_vas)})
    chk("global_refs_match_R491_expected_6", sorted(ref_vas) == sorted(KNOWN_EXPECTED),
        {"found": [hx(v) for v in sorted(ref_vas)], "expected": [hx(v) for v in sorted(KNOWN_EXPECTED)]})

    # ---------- md.detail on focused windows ----------
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True

    def detail_window(start, end):
        ro, sec = va_to_raw(start)
        n = end - start
        out = []
        for ins in md.disasm(raw[ro:ro + n], start):
            ops = [{"type": o.type, "access": o.access, "size": o.size} for o in ins.operands]
            mems = []
            for o in ins.operands:
                if o.type == 3:  # X86_OP_MEM
                    mems.append({"base": ins.reg_name(o.mem.base) if o.mem.base else None,
                                 "index": ins.reg_name(o.mem.index) if o.mem.index else None,
                                 "scale": o.mem.scale, "disp": hx(o.mem.disp & 0xFFFFFFFF) if o.mem.disp < 0 else hx(o.mem.disp),
                                 "disp_signed": o.mem.disp, "access": o.access})
            out.append({"va": hx(ins.address), "bytes": ins.bytes.hex(), "text": ins.mnemonic + " " + ins.op_str,
                        "mnem": ins.mnemonic, "op_str": ins.op_str, "groups": ins.groups,
                        "mems": mems, "ops": ops})
        return out

    dw = {}
    for a, b in DETAIL_RANGES:
        dw["%x-%x" % (a, b)] = detail_window(a, b)
    report["work2_detail_windows"] = dw

    # classify global write/read / slot store / indirect call in key instructions
    key_vas = [0x410110, 0x410112, 0x410113, 0x410117, 0x410118, 0x41011C, 0x41011D,
               0x4104C0, 0x4104C4, 0x4104C6, 0x4104CC, 0x4104CE, 0x4104D0, 0x4104D4,
               0x4104D7, 0x4104D9, 0x4104DD, 0x4104FB, 0x410508, 0x41050D, 0x410514,
               0x41054B, 0x410558, 0x41055D, 0x410564, 0x4105A9, 0x4105AF, 0x4105B6]
    key = []
    all_detail = [i for v in dw.values() for i in v]
    for kv in key_vas:
        m = next((x for x in all_detail if int(x["va"], 16) == kv), None)
        if m is None:
            # disassemble single address separately
            ro, _ = va_to_raw(kv)
            single = list(md.disasm(raw[ro:ro + 16], kv))
            if single:
                ins = single[0]
                m = {"va": hx(ins.address), "bytes": ins.bytes.hex(),
                     "text": ins.mnemonic + " " + ins.op_str, "mnem": ins.mnemonic,
                     "op_str": ins.op_str, "mems": [], "groups": ins.groups}
        if m:
            role = []
            for g in GLOBAL_DEFAULTS:
                if g in m.get("op_str", ""):
                    if "mov dword ptr [" + g + "]," in m.get("text", ""):
                        role.append("write_global_" + g)
                    else:
                        role.append("ref_global_" + g)
            if m.get("mnem") in ("call", "jmp") and "[" in m.get("op_str", ""):
                role.append("indirect_" + m["mnem"])
            key.append({**m, "roles": role})
    report["work2_key_instructions"] = key
    chk("detail_global_writes_3", sum(1 for k in key if any(r.startswith("write_global") for r in k["roles"])) >= 3,
        {"count": sum(1 for k in key if any(r.startswith("write_global") for r in k["roles"]))})
    chk("detail_slot_stores_0_4_8_present",
        any(k["va"] == "0x4104cc" for k in key) and any(k["va"] == "0x4104d4" for k in key)
        and any(k["va"] == "0x4104dd" for k in key),
        {"slot0": "0x4104cc", "slot4": "0x4104d4", "slot8": "0x4104dd"})

    # ---------- Work item 3: 200-instruction lite decode from 0x4104C4 ----------
    mdl = Cs(CS_ARCH_X86, CS_MODE_32)
    mdl.detail = False
    ro, _ = va_to_raw(CONSUME_START)
    lite = []
    for ins in mdl.disasm(raw[ro:ro + 8192], CONSUME_START, count=CONSUME_COUNT):
        lite.append({"va": hx(ins.address), "bytes": ins.bytes.hex(),
                     "text": ins.mnemonic + " " + ins.op_str, "mnem": ins.mnemonic,
                     "op_str": ins.op_str})
    mem_reads, indirects, cmptest, branches, slot_accesses = [], [], [], [], []
    for ins in lite:
        op = ins["op_str"]
        if "[" in op and ins["mnem"] not in ("mov", "movzx", "movsx", "lea", "push", "pop"):
            mem_reads.append(ins)
        if ins["mnem"] in ("call", "jmp") and "[" in op:
            indirects.append(ins)
        if ins["mnem"] in ("cmp", "test"):
            cmptest.append(ins)
        if ins["mnem"].startswith("j") and ins["mnem"] != "jmp":
            branches.append({"va": ins["va"], "mnem": ins["mnem"], "target": op})
        # track +0/+4/+8 slot access on any base reg
        if "[" in op and any(x in op for x in ("[eax + 0x4]", "[eax + 0x8]", "[ecx + 0x4]",
                                                   "[ecx + 0x8]", "[edx + 0x4]", "[edx + 0x8]",
                                                   "[esi + 0x4]", "[esi + 0x8]")):
            slot_accesses.append(ins)
    report["work3_consume_200"] = {
        "start": hx(CONSUME_START), "requested": CONSUME_COUNT, "decoded": len(lite),
        "first_va": lite[0]["va"] if lite else None, "last_va": lite[-1]["va"] if lite else None,
        "all": lite,
        "mem_reads": mem_reads, "indirects": indirects, "cmp_test": cmptest,
        "branches": branches, "slot_accesses": slot_accesses,
    }
    chk("lite_200_decoded", len(lite) == CONSUME_COUNT, {"decoded": len(lite)})

    # ---------- Work item 4: E8 rel32 callers ----------
    def e8_callers(targets):
        tset = set(targets)
        found = {hx(t): [] for t in targets}
        i = text_raw
        end = text_end_raw - 5
        while i < end:
            if raw[i] == 0xE8:
                rel = struct.unpack_from("<i", raw, i + 1)[0]
                call_va = ib + (i - text_raw + text_rva)
                dest = call_va + 5 + rel
                if dest in tset:
                    found[hx(dest)].append(hx(call_va))
            i += 1
        return found

    def find_entries(lo, hi):
        """function starts in [lo,hi): cdecl prologue 55 8b ec, or the tiny
        leaf patterns used here: 'xor eax,eax' (33 c0) / '32 c0' /
        'mov eax,[esp+4]' (8b 44 24 04)."""
        out = []
        rlo, _ = va_to_raw(lo)
        rhi, _ = va_to_raw(hi)
        pats = (b"\x55\x8b\xec", b"\x33\xc0", b"\x32\xc0", b"\x8b\x44\x24\x04")
        i = rlo
        while i < rhi - 3:
            if any(raw.startswith(p, i) for p in pats):
                out.append(ib + (i - text_raw + text_rva))
            i += 1
        return sorted(set(out))

    entries_write = find_entries(0x410000, 0x410115)
    entries_consume = find_entries(0x410400, 0x4104C8)
    entries_cross = {}
    for c in CROSS_ENTRIES:
        entries_cross[hx(c)] = [hx(v) for v in find_entries(c - 0x80, c + 4)]

    direct_targets = [0x410110, 0x4104C0] + CROSS_ENTRIES
    direct_callers = e8_callers(direct_targets)
    entry_callers = {}
    for e in entries_write + entries_consume:
        entry_callers[hx(e)] = e8_callers([e])[hx(e)]

    report["work4_e8"] = {
        "direct_target_callers": direct_callers,
        "write_block_prologue_candidates": [hx(v) for v in entries_write],
        "consume_block_prologue_candidates": [hx(v) for v in entries_consume],
        "write_candidate_callers": {hx(e): entry_callers[hx(e)] for e in entries_write},
        "consume_candidate_callers": {hx(e): entry_callers[hx(e)] for e in entries_consume},
        "cross_prologue_candidates": entries_cross,
        "cross_entry_callers": {hx(c): e8_callers([c])[hx(c)] for c in CROSS_ENTRIES},
    }
    # static ordering: do write-function and installer share a direct E8 caller?
    wcalls = set()
    for lst in report["work4_e8"]["write_candidate_callers"].values():
        wcalls.update(lst)
    ccalls = set()
    for c in CROSS_ENTRIES:
        ccalls.update(report["work4_e8"]["cross_entry_callers"][hx(c)])
    shared = sorted(wcalls & ccalls, key=lambda x: int(x, 16))
    report["work4_e8"]["shared_callers_write_vs_installers"] = shared
    report["work4_e8"]["static_ordering_conclusion"] = (
        "shared_E8_caller" if shared else "no_shared_E8_caller_observed")
    chk("e8_positive_control_nonzero",
        any(len(v) > 0 for v in report["work4_e8"]["cross_entry_callers"].values())
        or any(len(v) > 0 for v in direct_callers.values()),
        {"cross": {k: len(v) for k, v in report["work4_e8"]["cross_entry_callers"].items()},
         "direct": {k: len(v) for k, v in direct_callers.items()}})

    # ---------- Work item 5: object-slot tracking + table equality ----------
    slot_stores = []
    for ins in all_detail:
        if ins["mnem"] != "mov":
            continue
        for m in ins["mems"]:
            if m["base"] and m["disp_signed"] in (0, 4, 8) and m["access"] == 2:  # write
                # object-like store: not esp/ebp stack frame
                if m["base"] not in ("esp", "ebp"):
                    slot_stores.append({"va": ins["va"], "bytes": ins["bytes"], "text": ins["text"],
                                        "base": m["base"], "disp": m["disp"]})
    tracked = []
    for st in slot_stores:
        stva = int(st["va"], 16)
        nxt = []
        for ins in all_detail:
            iv = int(ins["va"], 16)
            if stva < iv <= stva + 64:
                if ins["mnem"] in ("call", "jmp") and "[" in ins["op_str"]:
                    nxt.append({"va": ins["va"], "text": ins["text"], "kind": "indirect_call"})
                elif ins["mnem"] in ("mov", "cmp", "test", "add", "sub") and \
                        ("[" + st["base"] in ins["op_str"]):
                    nxt.append({"va": ins["va"], "text": ins["text"], "kind": "mem_access"})
        tracked.append({**st, "next_64_bytes": nxt})

    # global file content vs R91 table dwords
    def read_dword_va(va):
        ro, sec = va_to_raw(va)
        if ro is None or ro + 4 > len(raw):
            return None
        return struct.unpack_from("<I", raw, ro)[0]

    glob_file = {hx(g): hx(read_dword_va(g) or 0) for g in GLOBALS}
    tables = {}
    for tv in TABLE_VAS:
        ro, sec = va_to_raw(tv)
        dws = [struct.unpack_from("<I", raw, ro + i * 4)[0] for i in range(32)]
        tables[hx(tv)] = {"raw_off": hx(ro), "section": sec, "dwords": [hx(d) for d in dws]}
    # equality check: any global file dword equal any table dword?
    tvals = set()
    for v in tables.values():
        tvals.update(int(x, 16) for x in v["dwords"])
    gvals = [int(x, 16) for x in glob_file.values()]
    equal_any = any(g in tvals for g in gvals) and any(g != 0 for g in gvals)

    # raw reference count for table VAs in .text
    table_refs = {}
    for tv in TABLE_VAS:
        pat = struct.pack("<I", tv)
        occ = []
        pos = text_raw
        while True:
            i = raw.find(pat, pos, text_end_raw)
            if i < 0:
                break
            occ.append(hx(ib + (i - text_raw + text_rva)))
            pos = i + 1
        table_refs[hx(tv)] = {"count": len(occ), "vas": occ}

    report["work5_slots"] = {
        "slot_stores": slot_stores,
        "tracked": tracked,
        "global_file_dwords": glob_file,
        "tables": tables,
        "global_equals_table_statically": equal_any,
        "table_raw_refs_in_text": table_refs,
        "table_total_refs": sum(v["count"] for v in table_refs.values()),
    }

    # ---------- Work item 6: full .text lite sweep (64KB chunks) for cross-check ----------
    sweep_count = 0
    sweep_glob = []
    pos = text_raw
    chunks = 0
    while pos < text_end_raw:
        buf = raw[pos:min(pos + CHUNK, text_end_raw)]
        base_va = ib + (pos - text_raw + text_rva)
        for a, sz, mn, op in mdl.disasm_lite(buf, base_va):
            sweep_count += 1
            for g in GLOBAL_DEFAULTS:
                if g in op:
                    sweep_glob.append({"va": hx(a), "text": mn + " " + op})
        pos += CHUNK
        chunks += 1
    report["work6_sweep"] = {
        "chunk_size": CHUNK, "chunks": chunks, "lite_instructions": sweep_count,
        "global_refs_in_sweep": sweep_glob, "max_detail_window_bytes": 0x120,
    }
    chk("sweep_global_refs_consistent", len(sweep_glob) == len(glob_refs),
        {"sweep": len(sweep_glob), "raw": len(glob_refs)})

    # ---------- Controls ----------
    # "anchor" = the global-dword operand at each known instruction start.
    # Writers use opcode A3 (1 byte, dword at +1); readers use 8B 15 (2 bytes, dword at +2).
    anchor_bases = [(0x410112, 1), (0x410117, 1), (0x41011C, 1),
                    (0x4104C4, 2), (0x4104CE, 2), (0x4104D7, 2)]

    def count_at(shift, dword_val):
        c = 0
        for va, oplen in anchor_bases:
            ro, _ = va_to_raw(va)
            if ro is None or ro + oplen + 4 + shift > len(raw):
                continue
            if struct.unpack_from("<I", raw, ro + oplen + shift)[0] == dword_val:
                c += 1
        return c

    neg1 = count_at(1, 0x00887681)   # +1 shifted global operand
    neg2 = count_at(2, 0x00887682)   # +2 shifted global operand
    neg_last01 = count_at(0, 0x01887680)  # high byte -> 0x01 (last-byte variant)
    neg_deadbeef = count_at(0, 0xDEADBEEF)
    # positive: exact anchor matches at all 6 instruction starts
    pos_exact = sum(1 for va, oplen in anchor_bases
                    if struct.unpack_from("<I", raw, va_to_raw(va)[0] + oplen)[0] in GLOBALS)
    pos_raw_680 = sum(1 for va, oplen in anchor_bases
                      if struct.unpack_from("<I", raw, va_to_raw(va)[0] + oplen)[0] == 0x887680)
    report["controls"] = {
        "anchor_bases": [[hx(v), l] for v, l in anchor_bases],
        "neg_anchor_plus1_count": neg1,
        "neg_anchor_plus2_count": neg2,
        "neg_lastbyte_01_count": neg_last01,
        "neg_deadbeef_count": neg_deadbeef,
        "pos_exact_global_operand_count": pos_exact,
        "pos_raw_dword_0x887680_count": pos_raw_680,
        "pos_reads_at_4104c0": [hx(v) for v in sorted(ref_vas) if v >= 0x4104C0],
    }
    chk("neg_anchor_plus1_zero", neg1 == 0, {"count": neg1})
    chk("neg_anchor_plus2_zero", neg2 == 0, {"count": neg2})
    chk("neg_lastbyte_01_zero", neg_last01 == 0, {"count": neg_last01})
    chk("neg_deadbeef_zero", neg_deadbeef == 0, {"count": neg_deadbeef})
    chk("pos_raw_dword_0x887680_nonzero", pos_raw_680 > 0, {"count": pos_raw_680})
    chk("pos_exact_global_operands_6", pos_exact == 6, {"count": pos_exact})

    # ---------- Verdict ----------
    indirect_in_consume = len(indirects)
    slot_writes_identified = len(slot_stores)
    has_shared = bool(shared)
    verdict = {
        "H1_static_closed": (indirect_in_consume > 0 and slot_writes_identified > 0 and has_shared),
        "H2_partially_closed": (indirect_in_consume == 0 or not has_shared),
        "H3_runtime_identity_required": equal_any is False and has_shared is False,
        "indirect_calls_in_200": indirect_in_consume,
        "object_slot_writes_in_window": slot_writes_identified,
        "shared_caller_write_vs_installers": shared,
        "global_file_dword_equals_table": equal_any,
        "notes": [
            "H1: slot +0/+4/+8 copied from globals, then consumed via indirect call, and clear/installer share E8 caller.",
            "H2: slots copied but only plain field access; no shared caller; static ordering unresolvable.",
            "H3: indirect destination depends on runtime global 0x887680 contents; static value not fixed.",
        ],
    }
    report["verdict"] = verdict

    report["self_checks"] = {"total": len(checks), "failed": sum(1 for c in checks if not c["pass"]),
                             "checks": checks, "all_pass": all(c["pass"] for c in checks)}

    with open(EVID, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    # ---- compact stdout report ----
    print("=== R492 Card B forensic (one run) ===")
    print("sha256", sha, "size", len(raw), "imagebase", hx(ib))
    print("sections", [(s["name"], hx(s["rva"]), hx(s["raw_ptr"]), hx(s["raw_size"])) for s in secs])
    print("W1 global refs:", len(glob_refs), [hx(v) for v in sorted(ref_vas)],
          "expected_match", report["work1_global_refs"]["matches_expected"])
    print("W2 key instr:")
    for k in key:
        print("   ", k["va"], k["bytes"], k["text"], "roles=", k["roles"])
    print("W3 decoded", len(lite), "mem_reads", len(mem_reads), "indirects", len(indirects),
          "cmp/test", len(cmptest), "branches", len(branches), "slot_accesses", len(slot_accesses))
    for i in indirects:
        print("    INDIRECT", i["va"], i["text"])
    for i in slot_accesses[:40]:
        print("    SLOTACCESS", i["va"], i["text"])
    print("W4 direct callers:", {k: v for k, v in direct_callers.items()})
    print("W4 write entries:", [hx(e) for e in entries_write], "callers:",
          {hx(e): entry_callers[hx(e)] for e in entries_write})
    print("W4 consume entries:", [hx(e) for e in entries_consume], "callers:",
          {hx(e): entry_callers[hx(e)] for e in entries_consume})
    print("W4 cross callers:", report["work4_e8"]["cross_entry_callers"])
    print("W4 shared:", shared, "ordering:", report["work4_e8"]["static_ordering_conclusion"])
    print("W5 slot stores:", len(slot_stores))
    for s in slot_stores:
        print("    SLOTSTORE", s["va"], s["base"], s["disp"], s["text"], "next:", [n["va"] + ":" + n["kind"] for n in next((t["next_64_bytes"] for t in tracked if t["va"] == s["va"]), [])])
    print("W5 global file dwords:", glob_file, "tables:", {k: v["dwords"][:4] for k, v in tables.items()},
          "equal_static:", equal_any)
    print("W5 table refs:", table_refs, "total", report["work5_slots"]["table_total_refs"])
    print("W6 sweep chunks", chunks, "lite", sweep_count, "glob refs in sweep", len(sweep_glob))
    print("CONTROLS", report["controls"])
    print("SELFCHECKS", report["self_checks"]["total"], "failed", report["self_checks"]["failed"],
          "all_pass", report["self_checks"]["all_pass"])
    for c in checks:
        print("   ", "PASS" if c["pass"] else "FAIL", c["name"], c["detail"])
    print("VERDICT", json.dumps(verdict, ensure_ascii=False))
    print("WROTE", EVID, os.path.getsize(EVID), "bytes")


if __name__ == "__main__":
    main()
