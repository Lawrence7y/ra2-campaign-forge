#!/usr/bin/env python3
"""R321AUD independent static cross-check of cards R321A and R321B.

Single-command evidence collector. Never imports either executor script.
Wide scans use raw bytes and capstone disasm_lite; detail=True is not used.
Run from the repository root: python3 _r321/audit/evidence.py
"""

import hashlib
import json
import os
import struct
import sys

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs

TARGET = "ra2bench/gamemd.exe"
OUT_JSON = "_r321/audit/evidence.json"
IB_EXPECTED = 0x400000

GETTER = 0x7CF762
SETTER = 0x7CF768
ALLOC = 0x7C9442
SITE_A = 0x7C8E1D
SITE_B = 0x7C943A
FAKE_GETTER = 0x7CF769
FAKE_ALLOC = 0x7C9443
FAKE_GLOBAL = 0x87C585
GLOBAL = 0x87C584

TOKEN = b"\xa1\x84\xc5\x87\x00\xc3"
POS_CALL_1 = (0x7C9484, 0x7CFB13)
POS_CALL_2 = (0x7C944D, 0x7C946E)
ALLOC_HEAD_EXPECTED = bytes.fromhex("837c2404e0")


def hx(v):
    return hex(v)


def main():
    data = open(TARGET, "rb").read()
    pe = pefile.PE(TARGET)
    ib = pe.OPTIONAL_HEADER.ImageBase
    sha = hashlib.sha256(data).hexdigest()
    ev = {"target": TARGET, "sha256": sha, "size": len(data), "image_base": hx(ib), "sections": [], "checks": {}}

    print("=== ANCHORS ===")
    print("FILE", TARGET)
    print("SHA256", sha)
    print("SIZE", len(data))
    print("IMAGEBASE", hx(ib))
    secs = []
    for s in pe.sections:
        name = s.Name.decode("utf8", "replace").rstrip("\0")
        va = ib + s.VirtualAddress
        vsize = s.Misc_VirtualSize
        raw = s.PointerToRawData
        rsize = s.SizeOfRawData
        secs.append({"name": name, "va": va, "vsize": vsize, "raw": raw, "rsize": rsize})
        ev["sections"].append({"name": name, "va": hx(va), "vsize": hx(vsize), "raw": hx(raw), "rsize": hx(rsize)})
        print("SEC", name, "VA", hx(va), "VSize", hx(vsize), "RawPtr", hx(raw), "RawSize", hx(rsize))

    by_name = {s["name"]: s for s in secs}

    def file_off(va):
        for s in secs:
            if s["va"] <= va < s["va"] + max(s["vsize"], s["rsize"]):
                delta = va - s["va"]
                return s["raw"] + delta if delta < s["rsize"] else None
        return None

    def raw_bytes(va, n):
        o = file_off(va)
        if o is None or o + n > len(data):
            return b""
        return data[o:o + n]

    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = False
    md_lite = md

    print("=== TOKENS ===")
    ev["tokens"] = {}
    for va in (GETTER, SETTER, ALLOC, SITE_A, SITE_B):
        b = raw_bytes(va, 12)
        ev["tokens"][hx(va)] = b.hex()
        print("BYTES", hx(va), b.hex())

    # Raw E8/E9 rel32 scan, all matching addresses, with capstone alignment validation.
    def scan_e8e9(target):
        raw_hits = []
        val_hits = []
        s = by_name[".text"]
        base = s["va"]
        raw = s["raw"]
        rsize = s["rsize"]
        for i in range(rsize - 4):
            op = data[raw + i]
            if op not in (0xE8, 0xE9):
                continue
            dest = base + i + 5 + struct.unpack_from("<i", data, raw + i + 1)[0]
            if dest != target:
                continue
            va = base + i
            raw_hits.append({"va": hx(va), "op": hx(op)})
            valid = False
            for back in range(1, 17):
                st = va - back
                w = raw_bytes(st, back + 8)
                if not w:
                    continue
                for ins in md_lite.disasm_lite(w, st):
                    if ins[0] == va and ins[2] in ("call", "jmp"):
                        valid = True
                        break
                if valid:
                    break
            if valid:
                val_hits.append(hx(va))
        return raw_hits, val_hits

    targets = {
        GETTER: "accessor_getter",
        SETTER: "accessor_setter",
        ALLOC: "allocator",
        FAKE_GETTER: "FAKE_getter",
        FAKE_ALLOC: "FAKE_alloc",
        POS_CALL_1[1]: "POS_known_target",
        POS_CALL_2[1]: "POS_known_target",
    }
    print("=== RAW E8/E9 XREFS ===")
    ev["xrefs"] = {}
    for target, label in targets.items():
        raw_hits, val_hits = scan_e8e9(target)
        ev["xrefs"][hx(target)] = {"label": label, "raw_count": len(raw_hits), "raw": raw_hits,
                                   "validated_count": len(val_hits), "validated": val_hits}
        print("XREF", hx(target), label, "raw", len(raw_hits), "validated", len(val_hits),
              "addresses", [r["va"] for r in raw_hits])

    # Little-endian dword census, every byte slot including unaligned.
    census_values = {
        SETTER: "setter_absolute",
        GETTER: "getter_absolute",
        SETTER - IB_EXPECTED: "setter_minus_imagebase",
        GETTER - IB_EXPECTED: "getter_minus_imagebase",
        SETTER - 0x7C0000: "setter_minus_0x7c0000",
        GETTER - 0x7C0000: "getter_minus_0x7c0000",
        GLOBAL: "global_threshold",
        FAKE_GLOBAL: "FAKE_global_threshold",
    }
    print("=== DWORD CENSUS ===")
    cen = {v: [] for v in census_values}
    for s in secs:
        if s["name"] not in (".text", ".rdata", ".data"):
            continue
        raw = s["raw"]
        rsize = s["rsize"]
        for i in range(rsize - 3):
            x = struct.unpack_from("<I", data, raw + i)[0]
            if x in cen:
                cen[x].append((s["name"], hx(s["va"] + i)))
    ev["census"] = {}
    for val, label in census_values.items():
        hits = cen[val]
        ev["census"][hx(val)] = {"label": label, "count": len(hits),
                                  "hits": [{"section": a, "va": b} for a, b in hits]}
        print("CENSUS", hx(val), label, "count", len(hits), "addresses", hits)

    # Windows around 0xf768 / 0xf762 dword hits, classified as code-address table or not.
    print("=== OFFSET-HIT WINDOWS ===")
    ev["windows"] = []
    for val in (SETTER - 0x7C0000, GETTER - 0x7C0000):
        for sname, addr in cen[val]:
            va = int(addr, 16)
            for delta in (0, 1, 2, 3):
                wva = va + delta
                w = raw_bytes(wva, 20)
                rows = [{"va": hx(i[0]), "bytes": w[i[1]:i[1] + 2].hex(), "mnemonic": i[2], "operands": i[3]}
                        for i in md_lite.disasm_lite(w, wva)]
                # The 0xf768 dword hits are the first 4 bytes of push 0xf7 (68 f7 00 00),
                # a coincidental opcode-plus-immediate overlap, not a table slot holding
                # the value 0xf768. At the true decode origin the first instruction is
                # push 0xf7; a real code-address table would be a standalone slot with an
                # indirect call/jmp dereferencing that exact address.
                first_mnemonic = rows[0]["mnemonic"] if rows else ""
                first_operands = rows[0]["operands"] if rows else ""
                is_push_imm = (w[0:4] == b"\x68\xf7\x00\x00" and first_mnemonic == "push" and
                               first_operands in ("0xf7", "247"))
                def norm_op(s):
                    return s.lower().replace("0x", "")
                hit_slot_refs = [r for r in rows if r["mnemonic"] in ("call", "jmp") and
                                 "[" + norm_op(addr) + "]" in norm_op(r["operands"])]
                indirect = [r for r in rows if r["mnemonic"] in ("call", "jmp") and "ptr [" in r["operands"]]
                if delta == 0:
                    classification = "NOT_CODE_ADDRESS_TABLE" if is_push_imm and not hit_slot_refs else "REVIEW"
                else:
                    classification = "MISALIGNMENT_CONTROL"
                rec = {"value": hx(val), "hit_section": sname, "hit_va": addr, "decode_va": hx(wva),
                       "bytes": w.hex(), "rows": rows, "push_immediate": is_push_imm,
                       "indirect_rows": indirect, "hit_slot_refs": hit_slot_refs,
                       "classification": classification}
                ev["windows"].append(rec)
                print("WINDOW", hx(val), addr, "decode", hx(wva), "bytes", w.hex(), "class", classification)
                for r in rows:
                    print("  INS", r["va"], r["bytes"], r["mnemonic"], r["operands"])

    # Call sites: 30 instructions before each call, nearest prologue, inbound xrefs.
    def decode_before(call_va, count=30, back=0x200):
        p = call_va - back
        # Resynchronize on a 0xcc boundary, then decode forward.
        while p < call_va:
            b = raw_bytes(p, 1)
            if b and b[0] == 0xCC:
                break
            p += 1
        while p < call_va:
            b = raw_bytes(p, 1)
            if not b or b[0] != 0xCC:
                break
            p += 1
        rows = list(md_lite.disasm(raw_bytes(p, call_va + 8 - p), p))
        before = [r for r in rows if r.address < call_va]
        return before[-count:], p

    print("=== CALL SITES: 30 INSTRUCTIONS BEFORE ===")
    ev["call_sites"] = {}
    for va in (SITE_A, SITE_B):
        rows, start = decode_before(va)
        recs = [{"va": hx(r.address), "bytes": r.bytes.hex(), "mnemonic": r.mnemonic, "operands": r.op_str}
                for r in rows]
        pro = []
        for i in range(len(rows) - 1):
            if rows[i].bytes == b"\x55" and rows[i + 1].bytes == b"\x8b\xec" and rows[i + 1].address == rows[i].address + 1:
                pro.append((hx(rows[i].address), hx(rows[i + 1].address)))
        ev["call_sites"][hx(va)] = {"decode_start": hx(start), "bytes_at_call": raw_bytes(va, 5).hex(),
                                     "rows": recs, "prologue_pairs": pro}
        print("CALL", hx(va), "decode_start", hx(start), "bytes", raw_bytes(va, 5).hex(), "prologues", pro)
        for r in recs:
            print("  INS", r["va"], r["bytes"], r["mnemonic"], r["operands"])

    entries = {
        0x7C8DF0: "prologue_nearest_site_a",
        0x7C8E17: "physical_tail_entry_site_a",
        0x7C93E8: "prologue_nearest_site_b",
        0x7C9430: "physical_tail_entry_site_b",
    }
    print("=== ENTRY XREFS ===")
    ev["entry_xrefs"] = {}
    for entry, label in entries.items():
        raw_hits, val_hits = scan_e8e9(entry)
        ev["entry_xrefs"][hx(entry)] = {"label": label, "raw_count": len(raw_hits),
                                         "raw": [r["va"] for r in raw_hits],
                                         "validated_count": len(val_hits), "validated": val_hits}
        print("ENTRY", hx(entry), label, "raw", len(raw_hits), "validated", len(val_hits),
              "addresses", [r["va"] for r in raw_hits])

    # Global 0xb782c4: section containment, raw file offset, dword value.
    print("=== GLOBAL ===")
    g_va = 0xB782C4
    g_info = {"va": hx(g_va), "section": None, "section_va": None, "offset_in_section": None,
              "file_offset": None, "dword": None, "file_backed": False}
    for s in secs:
        if s["va"] <= g_va < s["va"] + max(s["vsize"], s["rsize"]):
            delta = g_va - s["va"]
            g_info["section"] = s["name"]
            g_info["section_va"] = hx(s["va"])
            g_info["offset_in_section"] = hx(delta)
            g_info["file_backed"] = delta < s["rsize"]
            g_info["raw_size"] = hx(s["rsize"])
            g_info["virtual_size"] = hx(s["vsize"])
            if delta < s["rsize"]:
                g_info["file_offset"] = hx(s["raw"] + delta)
                g_info["dword"] = hx(struct.unpack_from("<I", data, s["raw"] + delta)[0])
            break
    ev["global"] = g_info
    print("GLOBAL", hx(g_va), json.dumps(g_info, sort_keys=True))

    # Positive and negative controls.
    print("=== CONTROLS ===")
    checks = {}
    for site, expect in (POS_CALL_1, POS_CALL_2):
        disp = struct.unpack_from("<i", data, file_off(site) + 1)[0]
        measured = site + 5 + disp
        b = raw_bytes(site, 5)
        checks["POS_E8_" + hx(site)] = {"measured": hx(measured), "expected": hx(expect),
                                          "bytes": b.hex(), "pass": measured == expect}
        print("POS E8", hx(site), b.hex(), "->", hx(measured), "expect", hx(expect),
              "PASS" if measured == expect else "FAIL")
    token_ok = raw_bytes(GETTER, len(TOKEN)) == TOKEN
    checks["POS_TOKEN"] = {"measured": raw_bytes(GETTER, len(TOKEN)).hex(),
                           "expected": TOKEN.hex(), "pass": token_ok}
    print("POS TOKEN", raw_bytes(GETTER, len(TOKEN)).hex(), "expect", TOKEN.hex(), "PASS" if token_ok else "FAIL")
    alloc_ok = raw_bytes(ALLOC, 5) == ALLOC_HEAD_EXPECTED
    checks["POS_ALLOC_HEAD"] = {"measured": raw_bytes(ALLOC, 5).hex(),
                                 "expected": ALLOC_HEAD_EXPECTED.hex(), "pass": alloc_ok}
    print("POS ALLOC HEAD", raw_bytes(ALLOC, 5).hex(), "expect", ALLOC_HEAD_EXPECTED.hex(), "PASS" if alloc_ok else "FAIL")

    for target, name in ((FAKE_ALLOC, "NEG_FAKE_ALLOC_XREF"), (FAKE_GETTER, "NEG_FAKE_GETTER_XREF")):
        n = ev["xrefs"][hx(target)]["raw_count"]
        checks[name] = {"measured": n, "expected": 0, "pass": n == 0}
        print("NEG", hx(target), "xrefs", n, "expect 0", "PASS" if n == 0 else "FAIL")
    n = ev["census"][hx(FAKE_GLOBAL)]["count"]
    checks["NEG_FAKE_GLOBAL_DWORD"] = {"measured": n, "expected": 0, "pass": n == 0}
    print("NEG", hx(FAKE_GLOBAL), "dword hits", n, "expect 0", "PASS" if n == 0 else "FAIL")
    ev["checks"] = checks

    print("=== VERDICTS ===")
    a_xrefs = ev["xrefs"][hx(GETTER)]["raw_count"] + ev["xrefs"][hx(SETTER)]["raw_count"]
    a_slots = (ev["census"][hx(SETTER)]["count"] + ev["census"][hx(GETTER)]["count"] +
               ev["census"][hx(SETTER - IB_EXPECTED)]["count"] + ev["census"][hx(GETTER - IB_EXPECTED)]["count"])
    a_off_hits = (ev["census"][hx(SETTER - 0x7C0000)]["count"] +
                  ev["census"][hx(GETTER - 0x7C0000)]["count"])
    a_review = sum(1 for w in ev["windows"] if w["decode_va"] == w["hit_va"] and
                   w["classification"] != "NOT_CODE_ADDRESS_TABLE")
    verdict_a = "AGREE" if a_xrefs == 0 and a_slots == 0 and a_off_hits > 0 and a_review == 0 else "DISAGREE"
    print("R321A_H2", verdict_a, "direct_xrefs", a_xrefs, "absolute_or_rva_slots", a_slots,
          "module_relative_hits", a_off_hits, "unclassified_windows", a_review)
    b_alloc = ev["xrefs"][hx(ALLOC)]["validated"]
    b_entries = ev["entry_xrefs"]
    verdict_b = "AGREE" if (b_alloc == [hx(SITE_A), hx(SITE_B)] and
                            b_entries[hx(0x7C8DF0)]["raw_count"] > 0 and
                            b_entries[hx(0x7C93E8)]["raw_count"] > 0 and
                            b_entries[hx(0x7C8DF0)]["raw"] != b_entries[hx(0x7C93E8)]["raw"]) else "DISAGREE"
    print("R321B_H2", verdict_b, "allocator_sites", b_alloc,
          "entry_a_raw", b_entries[hx(0x7C8DF0)]["raw_count"],
          "entry_b_raw", b_entries[hx(0x7C93E8)]["raw_count"])
    ev["verdicts"] = {"R321A_H2": verdict_a, "R321B_H2": verdict_b}
    ev["executor_errors"] = [
        "R321B labels 0x7c8df0 as the enclosing routine of the 0x7c8e1d call, but a ret at 0x7c8e16 physically separates it from the call block entered at 0x7c8e17; the H2 conclusion is unaffected.",
        "R321A dword census restricted to [0x401000,0x7e0000) cannot see the 0xf768 module-relative value; this audit censuses it explicitly and finds three push-immediate false positives only."
    ]

    with open(OUT_JSON, "w") as f:
        json.dump(ev, f, indent=1)
    print("JSON", OUT_JSON, os.path.getsize(OUT_JSON), "bytes")
    print("DONE")
    return 0


if __name__ == "__main__":
    sys.exit(main())
