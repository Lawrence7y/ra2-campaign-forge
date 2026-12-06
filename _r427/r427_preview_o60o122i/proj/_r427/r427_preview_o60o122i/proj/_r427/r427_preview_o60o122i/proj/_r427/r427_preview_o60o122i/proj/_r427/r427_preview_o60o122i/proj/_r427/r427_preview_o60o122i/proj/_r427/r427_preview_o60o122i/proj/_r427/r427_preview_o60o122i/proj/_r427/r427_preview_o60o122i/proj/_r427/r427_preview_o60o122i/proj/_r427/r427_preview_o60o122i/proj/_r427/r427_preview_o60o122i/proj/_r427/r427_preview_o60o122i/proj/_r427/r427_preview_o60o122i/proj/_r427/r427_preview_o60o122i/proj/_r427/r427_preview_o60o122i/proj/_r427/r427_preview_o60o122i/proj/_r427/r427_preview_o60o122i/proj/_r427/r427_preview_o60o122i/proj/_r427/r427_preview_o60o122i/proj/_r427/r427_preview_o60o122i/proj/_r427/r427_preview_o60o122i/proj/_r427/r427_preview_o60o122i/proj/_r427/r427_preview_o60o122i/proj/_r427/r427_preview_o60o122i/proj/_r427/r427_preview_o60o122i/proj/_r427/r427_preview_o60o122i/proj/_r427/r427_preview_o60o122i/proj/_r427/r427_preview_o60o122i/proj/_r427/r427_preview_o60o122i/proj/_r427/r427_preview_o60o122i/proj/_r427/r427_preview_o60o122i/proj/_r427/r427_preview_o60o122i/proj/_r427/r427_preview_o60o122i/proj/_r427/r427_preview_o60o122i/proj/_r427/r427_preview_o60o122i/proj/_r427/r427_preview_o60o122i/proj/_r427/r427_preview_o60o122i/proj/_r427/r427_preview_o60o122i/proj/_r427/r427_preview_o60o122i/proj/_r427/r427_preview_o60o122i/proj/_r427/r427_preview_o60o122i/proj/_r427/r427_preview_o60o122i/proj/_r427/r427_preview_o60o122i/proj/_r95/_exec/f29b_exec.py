#!/usr/bin/env python3
# R95-F29B-EXEC : F29 stub denominator re-measurement (correct stub bytes B8 01 00 00 00 C2 04 00)
# Read-only analysis of ra2bench/gamemd.exe. Outputs ONLY into _r95/_exec/.
import hashlib
import json
import os
import re
import struct
import sys
from collections import defaultdict

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r95/_exec")
JSON_PATH = os.path.join(OUTDIR, "f29b_exec.json")
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE = 0x400000

STUB = bytes.fromhex("B801000000C20400")       # B8 01 00 00 00 C2 04 00, 8 bytes
STUB_LEN = 8
STUB_5 = STUB[:5]                              # inverse control: 5-byte prefix
STUB_MUT = bytes.fromhex("B801000000C20401")   # inverse control: last byte 00 -> 01
STUB_MUT2 = bytes.fromhex("8B01000000C20400")  # previous (wrong) card's first byte 8B

CHECKS = []


def check(cond, name, detail=""):
    ok = bool(cond)
    CHECKS.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (" | " + detail if detail else ""))
    return ok


def hx(v):
    return "0x%X" % v if isinstance(v, int) else str(v)


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    print("=== R95-F29B-EXEC start ===")
    print("STUB bytes = " + STUB.hex(" ").upper())
    print("STUB length = %d" % STUB_LEN)

    # ---------- positive control 1: stub bytes disassemble to mov eax,1 / ret 4 ----------
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = False  # streaming/lite usage: no persistent full-detail disassembly objects
    stub_ins = [(mnemonic, op_str) for _addr, _size, mnemonic, op_str in md.disasm_lite(STUB, 0x1000)]
    print("STUB disassembly = " + repr(stub_ins))
    check(len(STUB) == 8 and len(stub_ins) == 2
          and stub_ins[0] == ("mov", "eax, 1") and stub_ins[1] == ("ret", "4"),
          "POSCTRL-1 stub bytes self-disassemble as mov eax,1 / ret 4",
          repr(stub_ins))

    raw = open(EXE, "rb").read()
    sha = hashlib.sha256(raw).hexdigest()
    print("sha256 = " + sha)
    check(sha == EXPECT_SHA, "sha256 matches card", sha)

    pe = pefile.PE(EXE, fast_load=True)
    sections = {}
    for s in pe.sections:
        nm = s.Name.decode("ascii", "replace").rstrip("\x00")
        sections[nm] = {
            "va": IMAGE_BASE + s.VirtualAddress,
            "vsize": s.Misc_VirtualSize,
            "raw_ptr": s.PointerToRawData,
            "raw_size": s.SizeOfRawData,
            "characteristics": s.Characteristics,
        }
        print("section %-8s va=%s vsize=%s raw=%s characteristics=%s" %
              (nm, hx(sections[nm]["va"]), hx(sections[nm]["vsize"]),
               hx(sections[nm]["raw_ptr"]), hx(sections[nm]["characteristics"])))
    check(".text" in sections and ".rdata" in sections and ".detour" in sections,
          "PE sections read from headers (not hardcoded)")

    def va2off(va):
        for nm, s in sections.items():
            if s["va"] <= va < s["va"] + s["vsize"]:
                o = s["raw_ptr"] + (va - s["va"])
                if 0 <= o < len(raw):
                    return o
        return None

    def off2va(off):
        for nm, s in sections.items():
            if s["raw_ptr"] <= off < s["raw_ptr"] + s["raw_size"]:
                return s["va"] + (off - s["raw_ptr"])
        return None

    def rd(va, n):
        o = va2off(va)
        if o is None:
            return None
        b = raw[o:o + n]
        return b if len(b) == n else None

    def u32(va):
        b = rd(va, 4)
        return struct.unpack("<I", b)[0] if b is not None else None

    def cstr(va, maxn=512):
        o = va2off(va)
        if o is None:
            return None
        e = raw.find(b"\x00", o, o + maxn)
        if e < 0:
            return None
        try:
            return raw[o:e].decode("ascii")
        except UnicodeDecodeError:
            return None

    text_lo = sections[".text"]["va"]
    text_hi = text_lo + sections[".text"]["vsize"]
    det_lo = sections[".detour"]["va"]
    det_hi = det_lo + sections[".detour"]["vsize"]
    print("exec ranges: .text [%s,%s) .detour [%s,%s)" %
          (hx(text_lo), hx(text_hi), hx(det_lo), hx(det_hi)))

    def is_code_va(v):
        return text_lo <= v < text_hi or det_lo <= v < det_hi

    # ---------- I. vtable run enumeration ----------
    rd_sec = sections[".rdata"]
    rs, re_ = rd_sec["va"], rd_sec["va"] + rd_sec["vsize"]
    rdata = raw[rd_sec["raw_ptr"]:rd_sec["raw_ptr"] + rd_sec["vsize"]]
    runs = []  # (table_va, slot_count)
    i = 0
    while i + 4 <= len(rdata):
        v = struct.unpack_from("<I", rdata, i)[0]
        if is_code_va(v):
            j = i
            while j + 4 <= len(rdata) and is_code_va(struct.unpack_from("<I", rdata, j)[0]):
                j += 4
            runs.append((rs + i, (j - i) // 4))
            i = j
        else:
            i += 4
    print("vtable runs = %d" % len(runs))

    run_info = []  # dict: table, slots, col, name, name_reason
    unnamed_reason_counts = defaultdict(int)
    unnamed_detail = []
    for va, nslots in runs:
        col = u32(va - 4)
        name = None
        reason = None
        ptd = None
        if col is None:
            reason = "COL pointer at table-4 is outside mapped sections"
        else:
            ptd = u32(col + 0xC)
            if ptd is None:
                reason = "COL+0xC (pTD) outside mapped sections"
            else:
                name = cstr(ptd + 8)
                if name is None:
                    reason = "TD+8 name string not a NUL-terminated ASCII string"
                elif not name.startswith(".?AV"):
                    reason = "name present but not .?AV... (class-name prefix)"
        if name is not None and name.startswith(".?AV"):
            reason = None
        else:
            name = None
        if reason is None:
            pass
        else:
            unnamed_reason_counts[reason] += 1
            unnamed_detail.append({"table": hx(va), "slots": nslots,
                                   "col": hx(col) if col is not None else None,
                                   "ptd": hx(ptd) if ptd is not None else None,
                                   "reason": reason})
        run_info.append({"table": va, "slots": nslots, "col": col,
                         "ptd": ptd, "name": name, "reason": reason})

    named = [r for r in run_info if r["name"]]
    print("named runs = %d ; unnamed runs = %d" % (len(named), len(run_info) - len(named)))
    for k in sorted(unnamed_reason_counts):
        print("unnamed reason [%s] = %d" % (k, unnamed_reason_counts[k]))
    check(len(runs) == len(named) + (len(run_info) - len(named)), "run partition adds up")

    # positive control 2: 3 named runs printed with start/slots/COL/class
    print("--- positive control 2: 3 named vtable runs ---")
    pc3 = []
    for r in named[:3]:
        row = {"table": hx(r["table"]), "slots": r["slots"],
               "col": hx(r["col"]), "class": r["name"]}
        pc3.append(row)
        print("table=%s slots=%d COL=%s class=%s" %
              (row["table"], row["slots"], row["col"], row["class"]))
    check(len(pc3) == 3 and all(x["class"].startswith(".?AV") and x["slots"] > 0 for x in pc3),
          "POSCTRL-2 three named runs with RTTI class names")

    # ---------- II. 77 TClassFactory tables and product classes ----------
    tf_tables = [r for r in named if "TClassFactory" in r["name"]]
    print("TClassFactory runs = %d" % len(tf_tables))
    check(len(tf_tables) == 77, "77 TClassFactory tables", str(len(tf_tables)))

    # positive control 3: known table slot count (all TClassFactory tables have 5 slots)
    tf_slot_counts = sorted(set(r["slots"] for r in tf_tables))
    print("TClassFactory slot-count distribution = %s" %
          repr({str(k): sum(1 for r in tf_tables if r["slots"] == k) for k in tf_slot_counts}))
    check(all(r["slots"] == 5 for r in tf_tables),
          "POSCTRL-3 known table slot count = 5 for all 77 TClassFactory tables")

    tf_list = []
    products = []
    pat = re.compile(r"^\.\?AV\?\$TClassFactory@V(.*)@@@@$")
    for r in tf_tables:
        m = pat.match(r["name"])
        if not m:
            print("NON-MATCHING TClassFactory name: " + r["name"])
            continue
        X = m.group(1)
        row = {"table": hx(r["table"]), "slots": r["slots"],
               "col": hx(r["col"]), "class_name": r["name"]}
        tf_list.append(row)
        products.append(X)
    print("extracted product X count = %d" % len(products))
    check(len(products) == 77, "77 product type names extracted", str(len(products)))

    by_name = defaultdict(list)
    for r in named:
        by_name[r["name"]].append(r)

    def pick_main(X):
        cand = by_name.get(".?AV" + X + "@@", [])
        return sorted(cand, key=lambda r: (-r["slots"], r["table"]))

    def pick_first(X):
        cand = by_name.get(".?AV" + X + "@@", [])
        return sorted(cand, key=lambda r: r["table"])

    missing = [X for X in products if not pick_main(X)]
    print("products with exact .?AVX@@ named run: %d ; missing: %d" %
          (len(products) - len(missing), len(missing)))
    print("missing X list = " + repr(missing))
    check(not missing, "all 77 product classes have exact named vtable run")

    multi_counts = [len(by_name[".?AV" + X + "@@"]) for X in products if pick_main(X)]
    print("multi-segment product classes = %d" % sum(1 for c in multi_counts if c > 1))
    main_tables = {X: pick_main(X)[0] for X in products}
    first_tables = {X: pick_first(X)[0] for X in products if pick_first(X)}

    # ---------- III. stub judgement ----------
    def fn_bytes(va):
        return rd(va, STUB_LEN)

    def is_stub(va):
        return fn_bytes(va) == STUB

    slot1_hits, slot2_hits, both_hits = [], [], []
    slot_detail = []
    for X in products:
        t = main_tables[X]
        f1 = u32(t["table"] + 4)
        f2 = u32(t["table"] + 8)
        b1 = fn_bytes(f1) if f1 is not None else None
        b2 = fn_bytes(f2) if f2 is not None else None
        s1 = b1 == STUB
        s2 = b2 == STUB
        if s1:
            slot1_hits.append(X)
        if s2:
            slot2_hits.append(X)
        if s1 and s2:
            both_hits.append(X)
        slot_detail.append({
            "X": X, "table": hx(t["table"]), "table_slots": t["slots"],
            "slot1_fn": hx(f1) if f1 is not None else None,
            "slot1_bytes": b1.hex(" ").upper() if b1 is not None else None,
            "slot1_is_stub": "yes" if s1 else "no",
            "slot2_fn": hx(f2) if f2 is not None else None,
            "slot2_bytes": b2.hex(" ").upper() if b2 is not None else None,
            "slot2_is_stub": "yes" if s2 else "no",
        })
    print("slot1 stub count = %d" % len(slot1_hits))
    print("slot2 stub count = %d" % len(slot2_hits))
    print("both slots stub count = %d" % len(both_hits))
    print("slot1 stub X list = " + repr(slot1_hits))
    print("slot2 stub X list = " + repr(slot2_hits))
    print("both stub X list = " + repr(both_hits))
    check(len(slot1_hits) == 63, "slot1 stub count = 63", str(len(slot1_hits)))
    check(len(slot2_hits) == 63, "slot2 stub count = 63", str(len(slot2_hits)))
    check(len(both_hits) == 63 and set(slot1_hits) == set(slot2_hits),
          "both-stub count = 63 and the two sets are identical", str(len(both_hits)))

    # whole-image occurrences (streaming search, never materialize a full disassembly list)
    def find_all(pat):
        found = []
        p = 0
        while True:
            k = raw.find(pat, p)
            if k < 0:
                break
            found.append(k)
            p = k + 1
        return found

    occ_offs = find_all(STUB)
    print("whole-image 8-byte stub occurrences = %d" % len(occ_offs))

    # map every named-run slot pointer to (table, slot index, class)
    slot_owner = defaultdict(list)
    for r in named:
        for si in range(r["slots"]):
            f = u32(r["table"] + si * 4)
            if f is not None:
                slot_owner[f].append({"table": hx(r["table"]), "slot": si,
                                      "class": r["name"]})
    occ_in, occ_out = [], []
    for o in occ_offs:
        va = off2va(o)
        owners = slot_owner.get(va, []) if va is not None else []
        rec = {"file_offset": hx(o), "va": hx(va) if va is not None else None,
               "in_named_slot": "yes" if owners else "no", "owners": owners}
        (occ_in if owners else occ_out).append(rec)
    print("occurrences inside a named vtable slot = %d" % len(occ_in))
    print("occurrences outside all named vtable slots = %d" % len(occ_out))
    for r in occ_in:
        owner_txt = "; ".join("%s slot %d (%s)" % (x["table"], x["slot"], x["class"])
                              for x in r["owners"][:4])
        if len(r["owners"]) > 4:
            owner_txt += "; ... (%d owners total)" % len(r["owners"])
        print("  IN  %s -> %s" % (r["va"], owner_txt))
    print("outside addresses = " + repr([r["va"] for r in occ_out]))
    check(len(occ_offs) == len(occ_in) + len(occ_out), "occurrence partition adds up")
    check(len(occ_offs) == 40 and len(occ_in) == 14 and len(occ_out) == 26,
          "occurrence counts 40 / 14 / 26",
          "%d / %d / %d" % (len(occ_offs), len(occ_in), len(occ_out)))

    # ---------- inverse controls ----------
    mut_occ = len(find_all(STUB_MUT))
    print("INVCTRL mutated-last-byte occurrences = %d" % mut_occ)
    check(mut_occ == 0, "INVCTRL-1 one-byte mutation gives 0 hits", str(mut_occ))

    mut_entry = sum(1 for X in products
                    for t in [main_tables[X]] if fn_bytes(u32(t["table"] + 4)) == STUB_MUT)
    print("INVCTRL mutated byte across 77 slot1 entries = %d" % mut_entry)
    check(mut_entry == 0, "INVCTRL-1b one-byte mutation at slot1 entries gives 0")

    oldcard_occ = len(find_all(STUB_MUT2))
    print("INVCTRL previous-card 8B-first-byte occurrences = %d" % oldcard_occ)
    check(oldcard_occ == 0, "INVCTRL-1c previous card's 8B-first-byte sequence gives 0",
          str(oldcard_occ))

    five_occ = len(find_all(STUB_5))
    print("INVCTRL 5-byte-prefix occurrences = %d (8-byte = %d)" % (five_occ, len(occ_offs)))
    print("interpretation: 5-byte prefix has MORE hits -> criterion is LOOSER (变松), not tighter")
    check(five_occ > len(occ_offs) and five_occ == 1098,
          "INVCTRL-2 five-byte prefix gives 1098 hits (looser)", str(five_occ))

    first_both = 0
    for X in products:
        if X not in first_tables:
            continue
        t = first_tables[X]
        f1 = u32(t["table"] + 4)
        f2 = u32(t["table"] + 8)
        if is_stub(f1) and is_stub(f2):
            first_both += 1
    print("INVCTRL 'first segment' rule both-stub count = %d" % first_both)
    check(first_both == 0, "INVCTRL-3 first-segment rule both-stub count = 0", str(first_both))

    plus4 = 0
    for X in products:
        t = main_tables[X]
        for off in (4, 8):
            f = u32(t["table"] + off)
            if f is not None and rd(f + 4, STUB_LEN) == STUB:
                plus4 += 1
    print("INVCTRL start at entry+4 hits across 154 product slots = %d" % plus4)
    check(plus4 == 0, "INVCTRL-4 entry+4 start gives 0 hits", str(plus4))

    # ---------- exception classification ----------
    def ins_seq(va, count=12):
        b = rd(va, count * 8)
        if b is None:
            return []
        return [(m, o) for _addr, _size, m, o in md.disasm_lite(b, va)][:count]

    def is_k1(seq):
        return (len(seq) >= 4
                and seq[0] == ("mov", "eax, dword ptr [esp + 4]")
                and seq[1] == ("push", "eax")
                and seq[2][0] == "call" and seq[2][1].startswith("0x")
                and seq[3] == ("ret", "4"))

    def is_k2(seq):
        return (len(seq) >= 2
                and seq[0][0] == "sub" and seq[0][1].startswith("dword ptr [esp + 4]")
                and seq[1][0] == "jmp" and seq[1][1].startswith("0x"))

    def is_k3(seq):
        reg_read = [(m, o) for m, o in seq
                    if m == "mov" and re.match(r"^[a-z]{3}, dword ptr \[0x[0-9A-Fa-f]+\]$", o)]
        reg = None
        for m, o in reg_read:
            r = o.split(",", 1)[0]
            if any(rm == "inc" and ro == r for rm, ro in seq) and \
               any(rm == "mov" and ro == "dword ptr [" + o.split("[", 1)[1].split("]")[0] + "], " + r
                   for rm, ro in seq):
                reg = r
                break
        return reg is not None and any(m == "call" and o.startswith("dword ptr [") for m, o in seq)

    exceptions = []
    cat_names = {"K1": [], "K2": [], "K3": [], "K4": []}
    for X in products:
        t = main_tables[X]
        f = u32(t["table"] + 4)
        if is_stub(f):
            continue
        chain = []
        cur = f
        kind = None
        terminal = None
        for _hop in range(8):
            b = rd(cur, 8)
            chain.append({"va": hx(cur), "bytes8": b.hex(" ").upper() if b is not None else None})
            if b == STUB:
                terminal = "STUB"
                break
            seq = ins_seq(cur)
            if is_k1(seq):
                kind = kind or "K1"
                cur = int(seq[2][1], 16)
                continue
            if is_k2(seq):
                kind = kind or "K2"
                cur = int(seq[1][1], 16)
                continue
            if is_k3(seq):
                terminal = "K3"
                break
            terminal = "OTHER"
            break
        if terminal == "STUB" and kind == "K1":
            category = "K1"
        elif terminal == "STUB" and kind == "K2":
            category = "K2"
        elif terminal == "K3" and kind is None:
            category = "K3"
        else:
            category = "K4"
        cat_names[category].append(X)
        terminal_va = int(chain[-1]["va"], 16)
        rec = {
            "X": X, "entry": hx(f),
            "entry_bytes16": rd(f, 16).hex(" ").upper() if rd(f, 16) else None,
            "entry_instruction_sequence": [m + " " + o for m, o in ins_seq(f, 8)],
            "chain": chain,
            "terminal": terminal,
            "category": category,
            "sub_note": ("K2-shaped trampoline terminating in a K3-style counting function"
                         if category == "K4" and kind == "K2" and terminal == "K3" else
                         "entry is a K3-style counting function" if category == "K3" else
                         "forwarder to byte-exact stub" if category == "K1" else "other"),
            "terminal_instruction_sequence": [m + " " + o for m, o in ins_seq(terminal_va, 8)],
            "terminal_bytes8": rd(terminal_va, 8).hex(" ").upper() if rd(terminal_va, 8) else None,
        }
        exceptions.append(rec)
    print("exceptions (slot1 non-stub) = %d" % len(exceptions))
    for k in ("K1", "K2", "K3", "K4"):
        print("category %s count = %d ; X list = %s" %
              (k, len(cat_names[k]), repr(cat_names[k])))
    for e in exceptions:
        print("  %-24s entry=%s category=%s terminal=%s chain=%s" %
              (e["X"], e["entry"], e["category"], e["terminal"],
               " -> ".join(c["va"] for c in e["chain"])))
        print("    entry insns = %s" % repr(e["entry_instruction_sequence"][:6]))
        print("    terminal insns = %s" % repr(e["terminal_instruction_sequence"][:8]))
        print("    terminal bytes8 = %s" % e["terminal_bytes8"])
    check(len(exceptions) == 77 - len(slot1_hits), "exception count = 14", str(len(exceptions)))
    check(sum(len(v) for v in cat_names.values()) == len(exceptions),
          "exception categories partition all exceptions")
    check(len(cat_names["K1"]) == 1 and cat_names["K1"] == ["AircraftClass"],
          "K1 has exactly 1 entry and it reaches a byte-exact stub")
    check(len(cat_names["K3"]) == 2 and set(cat_names["K3"]) == {"CStreamClass", "BulletClass"},
          "K3 has exactly 2 entries")
    check(len(cat_names["K4"]) == 11 and all(
        e["sub_note"].startswith("K2-shaped") for e in exceptions if e["category"] == "K4"),
        "K4 has 11 entries, all K2-shaped trampolines terminating in K3-style counters")
    check(all(e["terminal"] == "STUB" for e in exceptions if e["category"] == "K1"),
          "K1 followed to terminal stub (not judged by first 8 bytes alone)")
    check(all(len(e["chain"]) >= 2 for e in exceptions if e["category"] == "K4"),
          "K4/K2-shaped trampolines followed through every hop")

    result = {
        "card": "R95-F29B-EXEC",
        "meta": {
            "exe": "ra2bench/gamemd.exe",
            "sha256": sha,
            "sha256_expected": EXPECT_SHA,
            "image_base": hx(IMAGE_BASE),
            "sections": {k: {"va": hx(v["va"]), "vsize": hx(v["vsize"]),
                             "raw_ptr": hx(v["raw_ptr"]), "raw_size": hx(v["raw_size"]),
                             "characteristics": hx(v["characteristics"])}
                         for k, v in sections.items()},
            "stub_hex": STUB.hex(" ").upper(),
            "stub_length_bytes": STUB_LEN,
            "stub_disassembly": [m + " " + o for m, o in stub_ins],
        },
        "vtable_enumeration": {
            "run_definition": "maximal contiguous dwords in .rdata whose values all lie in .text or .detour",
            "runs_total": len(runs),
            "named_runs": len(named),
            "unnamed_runs": len(run_info) - len(named),
            "naming_chain": "table-4 -> COL; COL+0xC -> pTD; TD+8 -> .?AV... string",
            "unnamed_reason_counts": dict(unnamed_reason_counts),
            "unnamed_detail": unnamed_detail,
            "positive_control_3_named_runs": pc3,
        },
        "tclassfactory": {
            "table_count": len(tf_list),
            "tables": tf_list,
            "product_X_count": len(products),
            "product_X_list": products,
            "matching_rule": "exact class name .?AVX@@; main table = most slots, ties by lowest address",
            "products_found": len(products) - len(missing),
            "products_missing": len(missing),
            "missing_X_list": missing,
            "multi_segment_product_count": sum(1 for c in multi_counts if c > 1),
            "main_table_per_X": {X: hx(main_tables[X]["table"]) for X in products},
            "main_table_slots_per_X": {X: main_tables[X]["slots"] for X in products},
        },
        "stub_judgement": {
            "criterion": "function entry bytes == B8 01 00 00 00 C2 04 00 (8 bytes, byte-exact)",
            "slot1_stub_count": len(slot1_hits),
            "slot1_stub_X_list": slot1_hits,
            "slot2_stub_count": len(slot2_hits),
            "slot2_stub_X_list": slot2_hits,
            "both_slots_stub_count": len(both_hits),
            "both_slots_stub_X_list": both_hits,
            "per_slot_detail": slot_detail,
        },
        "whole_image_occurrences": {
            "total": len(occ_offs),
            "in_named_slot_count": len(occ_in),
            "outside_all_named_slots_count": len(occ_out),
            "inside_list": occ_in,
            "outside_list": occ_out,
        },
        "inverse_controls": {
            "mutated_byte_hex": STUB_MUT.hex(" ").upper(),
            "mutated_whole_image_hits": mut_occ,
            "mutated_slot1_entry_hits": mut_entry,
            "previous_card_8B_first_byte_hex": STUB_MUT2.hex(" ").upper(),
            "previous_card_8B_first_byte_hits": oldcard_occ,
            "five_byte_prefix_hex": STUB_5.hex(" ").upper(),
            "five_byte_prefix_whole_image_hits": five_occ,
            "five_byte_prefix_interpretation": "looser (变松): 1098 hits vs 40 hits for 8 bytes",
            "first_segment_rule_both_stub_count": first_both,
            "entry_plus4_start_hits": plus4,
        },
        "exceptions": {
            "total": len(exceptions),
            "K1_count": len(cat_names["K1"]), "K1_X_list": cat_names["K1"],
            "K2_count": len(cat_names["K2"]), "K2_X_list": cat_names["K2"],
            "K3_count": len(cat_names["K3"]), "K3_X_list": cat_names["K3"],
            "K4_count": len(cat_names["K4"]), "K4_X_list": cat_names["K4"],
            "note": ("K2 as strictly defined requires the jump terminal itself to be the byte-exact stub; "
                     "11 K2-shaped trampolines instead terminate in K3-style counting functions "
                     "and are therefore reported under K4 with full byte/chain detail."),
            "details": exceptions,
        },
        "conclusion": {
            "slot1_mostly_stub": "yes" if len(slot1_hits) > 77 - len(slot1_hits) else "no",
            "slot1_stub_count": len(slot1_hits),
            "slot1_not_stub_count": 77 - len(slot1_hits),
            "both_slots_stub_count": len(both_hits),
            "denominator": 77,
        },
        "assertions": [{"name": n, "result": "PASS" if ok else "FAIL", "detail": d}
                       for n, ok, d in CHECKS],
    }
    with open(JSON_PATH, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    npass = sum(1 for _, ok, _ in CHECKS if ok)
    print("assertions: %d total, %d PASS, %d FAIL" %
          (len(CHECKS), npass, len(CHECKS) - npass))
    print("JSON written to " + JSON_PATH)
    print("=== R95-F29B-EXEC " + ("PASS" if npass == len(CHECKS) else "FAIL") + " ===")
    return 0 if npass == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
