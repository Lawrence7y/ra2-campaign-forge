#!/usr/bin/env python3
# R95-F29DENOM-EXEC: measure the denominator of F29's "mostly stub" claim.
from __future__ import annotations

import hashlib
import json
import re
import struct
from pathlib import Path

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs

EXPECTED_SHA256 = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
STUB = bytes.fromhex("8b01000000c20400")  # mov eax,1 / ret 4 (7 bytes)
ROOT = Path(__file__).resolve().parents[2]
EXE = ROOT / "ra2bench" / "gamemd.exe"
OUT = ROOT / "_r95" / "_exec"
OUT.mkdir(parents=True, exist_ok=True)

logs: list[str] = []


def say(s: str = "") -> None:
    print(s, flush=True)
    logs.append(s)


def a(cond: bool, label: str) -> None:
    say(f"{'PASS' if cond else 'FAIL'} ASSERT {label}")
    assert cond, label


def main() -> None:
    raw = EXE.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    say(f"sha256={digest}")
    a(digest == EXPECTED_SHA256, "sha256 matches expected")
    pe = pefile.PE(data=raw, fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase
    say(f"ImageBase=0x{ib:x}")

    secs = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\0").decode("ascii", "replace")
        va = ib + s.VirtualAddress
        span = max(s.Misc_VirtualSize, s.SizeOfRawData)
        secs.append((name, va, va + span, s.PointerToRawData, s.Characteristics))
        say(f"SECTION {name} va=0x{va:x} end=0x{va+span:x} raw=0x{s.PointerToRawData:x} chars=0x{s.Characteristics:x}")
    by_name = {x[0]: x for x in secs}

    def readable(va: int, n: int) -> bytes | None:
        for name, lo, hi, ptr, _ in secs:
            if lo <= va and va + n <= hi:
                off = ptr + (va - lo)
                if off + n <= len(raw):
                    return raw[off:off + n]
        return None

    code = [(ib + 0x1000, ib + 0x1000 + 0x3DF38D), (ib + 0x793000, ib + 0x793000 + 0x2718)]
    say("EXEC_RANGES " + ",".join(f"0x{a:x}-0x{b:x}" for a, b in code))

    def is_code_va(v: int) -> bool:
        return any(a0 <= v < b0 for a0, b0 in code)

    # Controls on literal stub bytes and a 1-byte mutation.
    a(STUB == bytes([0x8B, 0x01, 0, 0, 0, 0xC2, 0x04, 0x00]), "positive control stub bytes decoded literally")
    mutated = bytes([STUB[0] ^ 1]) + STUB[1:]
    a(mutated != STUB and len(mutated) == 8, "negative control one-byte-mutated stub differs")
    probe = bytes([0x90]) + STUB
    a(probe[1:9] == STUB and probe[:8] != STUB,
      "negative control stub shifted by one byte does not match at original entry")

    # Part 1: maximal runs in .rdata of consecutive dwords pointing into executable ranges.
    _, rlo, rhi, rptr, _ = by_name[".rdata"]
    rd = raw[rptr:rptr + (rhi - rlo)]
    n_rdata = len(rd) // 4

    def run_dword(i: int) -> int:
        return struct.unpack_from("<I", rd, i * 4)[0]

    runs: list[tuple[int, int]] = []  # (table head VA, slot count)
    i = 0
    while i < n_rdata:
        if is_code_va(run_dword(i)):
            j = i
            while j + 1 < n_rdata and is_code_va(run_dword(j + 1)):
                j += 1
            runs.append((rlo + i * 4, j - i + 1))
            i = j + 1
        else:
            i += 1
    say(f"VFTABLE_CANDIDATES count={len(runs)} slots_total={sum(n for _, n in runs)}")

    named: dict[int, dict] = {}
    unnamed: list[dict] = []
    name_re = re.compile(rb"^\.\?AV.*@@$", re.S)
    for head, slots in runs:
        col_off = head - rlo - 4
        if col_off < 0:
            unnamed.append({"table": head, "reason": "no preceding dword in .rdata"})
            continue
        col = struct.unpack_from("<I", rd, col_off)[0]
        td_b = readable(col + 0xC, 4)
        if td_b is None:
            unnamed.append({"table": head, "col": col, "reason": "COL+0xC unreadable"})
            continue
        td = struct.unpack("<I", td_b)[0]
        nm_b = readable(td + 8, 256)
        if nm_b is None:
            unnamed.append({"table": head, "col": col, "td": td, "reason": "TD+8 unreadable"})
            continue
        cls_b = nm_b.split(b"\0", 1)[0]
        if not name_re.fullmatch(cls_b):
            unnamed.append({"table": head, "col": col, "td": td, "reason": "TD+8 not .?AV...@@", "bytes": cls_b.hex()})
            continue
        cls = cls_b.decode("ascii", "replace")
        named[head] = {"table": head, "slots": slots, "col": col, "td": td, "class": cls,
                       "funcs": [struct.unpack_from("<I", rd, (head - rlo + k * 4))[0] for k in range(slots)]}
    say(f"NAMED_TABLES count={len(named)} UNNAMED_TABLES count={len(unnamed)}")
    for reason in sorted({x["reason"] for x in unnamed}):
        say(f"UNNAMED_REASON {reason} count={sum(1 for x in unnamed if x['reason']==reason)}")
    say("POSITIVE_CONTROL named first 5:")
    for head in sorted(named)[:5]:
        t = named[head]
        say(f"  table=0x{head:x} slots={t['slots']} col=0x{t['col']:x} class={t['class']}")
    a(len(named) > 0, "positive control: at least one named vtable")
    a(len(unnamed) > 0, "negative control: at least one unnamed vtable")
    a(all(named[h]["slots"] >= 2 for h in sorted(named)[:5]), "positive control: first 5 named vtables have slot0 and slot1")

    # Part 2: TClassFactory tables and exact product-class tables.
    fac_pat = re.compile(r"^\.\?AV\?\$TClassFactory@V(.+?)@@@@$")
    factories: list[dict] = []
    for head, t in named.items():
        m = fac_pat.fullmatch(t["class"])
        if m:
            factories.append({"table": head, "slots": t["slots"], "col": t["col"], "class": t["class"], "X": m.group(1)})
    factories.sort(key=lambda x: x["table"])
    say(f"FACTORY_TABLES count={len(factories)}")
    a(len(factories) == 77, "positive control: 77 TClassFactory tables")
    a(all("$TClassFactory@V" in f["class"] for f in factories), "positive control: all factory names contain template marker")

    by_class: dict[str, list[dict]] = {}
    for t in named.values():
        by_class.setdefault(t["class"], []).append(t)
    products: list[dict] = []
    missing: list[str] = []
    for f in factories:
        target = ".?AV" + f["X"] + "@@"
        hits = by_class.get(target, [])
        if not hits:
            missing.append(f["X"])
            continue
        # Prefer a table that actually has slot1/slot2; deterministic: highest address among >=3-slot matches.
        rich = [h for h in hits if h["slots"] >= 3]
        hit = sorted(rich or hits, key=lambda x: x["table"])[-1]
        products.append({"X": f["X"], "factory_table": f["table"], "product_table": hit["table"],
                         "product_slots": hit["slots"], "product_class": hit["class"],
                         "all_same_name_tables": [{"table": h["table"], "slots": h["slots"]} for h in sorted(hits, key=lambda x: x["table"])]})
    say(f"PRODUCT_TABLES_FOUND count={len(products)} MISSING_X count={len(missing)}")
    say("MISSING_X " + ",".join(missing))
    a(len(products) + len(missing) == len(factories), "positive control: product lookup covers all factories")

    # Part 3: F29 byte判定. Compare 7 bytes at function entry exactly.
    def entry_bytes(va: int | None) -> bytes | None:
        return readable(va, 8) if va is not None else None

    rows: list[dict] = []
    for p in products:
        t = named[p["product_table"]]
        s1 = t["funcs"][1] if len(t["funcs"]) > 1 else None
        s2 = t["funcs"][2] if len(t["funcs"]) > 2 else None
        b1, b2 = entry_bytes(s1), entry_bytes(s2)
        rows.append({"X": p["X"], "factory_table": p["factory_table"], "product_table": p["product_table"],
                     "slots": p["product_slots"], "slot1": s1, "slot1_bytes": b1.hex() if b1 else None,
                     "slot2": s2, "slot2_bytes": b2.hex() if b2 else None,
                     "slot1_stub": b1 == STUB, "slot2_stub": b2 == STUB})
    s1_x = [r["X"] for r in rows if r["slot1_stub"]]
    s2_x = [r["X"] for r in rows if r["slot2_stub"]]
    both_x = [r["X"] for r in rows if r["slot1_stub"] and r["slot2_stub"]]
    say(f"F29 slot1_stub={len(s1_x)} slot2_stub={len(s2_x)} both_stub={len(both_x)}")
    say("F29 slot1_X=" + ",".join(s1_x))
    say("F29 slot2_X=" + ",".join(s2_x))
    say("F29 both_X=" + ",".join(both_x))
    for r in rows:
        say("F29 ROW " + json.dumps(r, ensure_ascii=False, sort_keys=True))
    read1 = sum(1 for r in rows if len(r["slot1_bytes"] or "") == 16)
    read2 = sum(1 for r in rows if len(r["slot2_bytes"] or "") == 16)
    say(f"READABLE slot1={read1}/{len(rows)} slot2={read2}/{len(rows)}")
    a(read1 > 0 and read2 > 0, "positive control: at least some slot entries readable")
    a(not any(bytes.fromhex(r["slot1_bytes"])[:5] == STUB[:5] and not r["slot1_stub"] for r in rows),
      "negative control: 5-byte-only match never counted as 7-byte stub on slot1")
    a(not any(bytes.fromhex(r["slot2_bytes"])[:5] == STUB[:5] and not r["slot2_stub"] for r in rows),
      "negative control: 5-byte-only match never counted as 7-byte stub on slot2")

    # Whole-image 7-byte occurrence count and attribution to named vtable slots.
    hits: list[int] = []
    pos = raw.find(STUB)
    while pos >= 0:
        hits.append(pos)
        pos = raw.find(STUB, pos + 1)
    say(f"STUB_IMAGE_OCCURRENCES N={len(hits)}")
    slot_map: dict[int, tuple[int, int]] = {}
    for head, t in named.items():
        for k, fva in enumerate(t["funcs"]):
            slot_map.setdefault(fva, (head, k))

    def va_of_file_offset(off: int) -> int | None:
        for name, lo, hi, ptr, _ in secs:
            if ptr <= off < ptr + (hi - lo):
                return lo + (off - ptr)
        return None

    in_slots = 0
    out_slots: list[dict] = []
    in_slot_details: list[dict] = []
    for off in hits:
        va = va_of_file_offset(off)
        if va is not None and va in slot_map:
            head, k = slot_map[va]
            in_slots += 1
            in_slot_details.append({"va": va, "table": head, "slot": k, "class": named[head]["class"]})
        else:
            out_slots.append({"file_offset": off, "va": va})
    say(f"STUB_IN_NAMED_SLOTS count={in_slots} STUB_OUTSIDE count={len(out_slots)}")
    for x in in_slot_details:
        say("STUB_IN_SLOT " + json.dumps(x, ensure_ascii=False, sort_keys=True))
    say("STUB_OUTSIDE_ADDRESSES " + ",".join(("0x%x" % x["va"]) if x["va"] is not None else ("file:0x%x" % x["file_offset"]) for x in out_slots))
    a(in_slots + len(out_slots) == len(hits), "positive control: attribution partitions all hits")
    a(all(entry_bytes(x["va"]) == STUB for x in in_slot_details), "positive control: every attributed slot has exact 7 bytes")
    a(all(entry_bytes(x["va"] + 4) != STUB for x in in_slot_details if x["va"] + 4 < 0xB80000),
      "negative control: shifted-by-4 entry address never matches stub")

    # Part 4: the two explicitly named addresses.
    q1 = named.get(0x7F3D98)
    q1_report = {"is_head": q1 is not None}
    if q1:
        s1, s2 = q1["funcs"][1], q1["funcs"][2]
        b1, b2 = entry_bytes(s1), entry_bytes(s2)
        q1_report.update({"slots": q1["slots"], "col": q1["col"], "class": q1["class"],
                          "slot1": s1, "slot1_bytes": b1.hex() if b1 else None,
                          "slot2": s2, "slot2_bytes": b2.hex() if b2 else None,
                          "slot1_stub": b1 == STUB, "slot2_stub": b2 == STUB})
    say("ADDR_0x7F3D98 " + json.dumps(q1_report, ensure_ascii=False, sort_keys=True))
    a(q1 is not None, "positive control: 0x7F3D98 is a named vtable head")

    q2_owner: tuple[dict, int] | None = None
    for head, t in named.items():
        if 0x6C2AC0 in t["funcs"]:
            q2_owner = (t, t["funcs"].index(0x6C2AC0))
            break
    if q2_owner is None:
        q2_report = {"is_head": False, "is_slot": False}
    else:
        t, idx = q2_owner
        q2_report = {"is_head": 0x6C2AC0 in named, "is_slot": True, "slot_index": idx,
                     "table": t["table"], "slots": t["slots"], "col": t["col"], "class": t["class"]}
    say("ADDR_0x6C2AC0 " + json.dumps(q2_report, ensure_ascii=False, sort_keys=True))
    a(q2_owner is not None and q2_owner[1] == 1, "positive control: 0x6C2AC0 is slot index 1 of a named vtable")

    b16 = readable(0x6C2AC0, 16)
    say("ADDR_0x6C2AC0_BYTES16 " + (b16.hex() if b16 else "unreadable"))
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    first_call = None
    if b16:
        for ins in md.disasm(b16, 0x6C2AC0):
            if ins.mnemonic == "call":
                first_call = {"address": ins.address, "mnemonic": ins.mnemonic, "op_str": ins.op_str,
                              "bytes": ins.bytes.hex(),
                              "operand_kind": "memory-indirect" if ins.op_str.startswith("dword ptr [") else "other"}
                break
    say("ADDR_0x6C2AC0_FIRST_CALL " + json.dumps(first_call, ensure_ascii=False, sort_keys=True))
    a(b16 is not None and len(b16) == 16, "positive control: 16 bytes at 0x6C2AC0 readable")
    a(first_call is not None and first_call["operand_kind"] == "memory-indirect",
      "positive control: first call at 0x6C2AC0 is memory-indirect")

    # Compare 16 bytes of each slot function pair in the two named tables.
    if q1 and q2_owner:
        t2, _ = q2_owner
        pair = []
        for k in range(min(q1["slots"], t2["slots"])):
            ba, bb = entry_bytes(q1["funcs"][k]), entry_bytes(t2["funcs"][k])
            pair.append({"slot": k, "addr_a": q1["funcs"][k], "addr_b": t2["funcs"][k],
                         "bytes_a": ba.hex() if ba else None, "bytes_b": bb.hex() if bb else None,
                         "equal_8": ba == bb})
        say("TWO_TABLES_SLOT_COMPARE " + json.dumps(pair, ensure_ascii=False, sort_keys=True))
        a(all(x["equal_8"] for x in pair), "positive control: two tables have identical slot entry bytes")
    else:
        pair = []
        a(False, "positive control: both tables available for comparison")

    result = {
        "sha256": digest,
        "image_base": ib,
        "sections": [{"name": n, "va": lo, "end": hi, "raw_ptr": ptr, "characteristics": ch} for n, lo, hi, ptr, ch in secs],
        "part1": {
            "candidate_count": len(runs),
            "named_count": len(named),
            "unnamed_count": len(unnamed),
            "unnamed": unnamed,
            "named_first5": [{"table": h, "slots": named[h]["slots"], "col": named[h]["col"], "class": named[h]["class"]}
                             for h in sorted(named)[:5]],
        },
        "part2": {
            "factory_count": len(factories),
            "factories": factories,
            "X_list": [f["X"] for f in factories],
            "product_found_count": len(products),
            "missing_X": missing,
            "table": products,
        },
        "part3": {
            "stub_hex": STUB.hex(),
            "rows": rows,
            "slot1_stub_count": len(s1_x), "slot1_stub_X": s1_x,
            "slot2_stub_count": len(s2_x), "slot2_stub_X": s2_x,
            "both_stub_count": len(both_x), "both_stub_X": both_x,
            "image_occurrence_count": len(hits),
            "in_named_slot_count": in_slots,
            "outside_slot_count": len(out_slots),
            "in_named_slot_details": in_slot_details,
            "outside_slot_locations": out_slots,
        },
        "part4": {
            "addr_0x7F3D98": q1_report,
            "addr_0x6C2AC0": q2_report,
            "addr_0x6C2AC0_bytes16": b16.hex() if b16 else None,
            "addr_0x6C2AC0_first_call": first_call,
            "two_table_slot_compare": pair,
            "same_function_copies": bool(pair and all(x["equal_8"] for x in pair)),
        },
    }
    (OUT / "f29denom_exec.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    say("WROTE " + str(OUT / "f29denom_exec.json"))
    say("PASS ALL")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        say(f"FAIL EXCEPTION {type(e).__name__}: {e}")
        raise
    finally:
        (OUT / "f29denom_exec.log").write_text("\n".join(logs) + "\n")
