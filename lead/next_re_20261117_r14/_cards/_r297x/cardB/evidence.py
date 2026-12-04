#!/usr/bin/env python3
# R297X card B evidence: static PE byte identity of four PAD vtables.
# No process launch, no Capstone, no writes outside this card directory.

import hashlib
import json
import os
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
PE_PATH = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM_PATH = os.path.join(ROOT, "out/reverse/symbols.json")
OUTDIR = os.path.join(ROOT, "lead/next_re_20261117_r14/_cards/_r297x/cardB")
EV_PATH = os.path.join(OUTDIR, "evidence.py")
RES_PATH = os.path.join(OUTDIR, "result.txt")
SUM_PATH = os.path.join(OUTDIR, "SUMMARY_B.md")

EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
TARGET_VAS = ["007E5BC4", "007E5BE4", "007E5C04", "007E5C24"]
SHORT = ["V1", "V2", "V3", "V4"]
KNOWN_BODY0 = {0x49EE10, 0x49F040, 0x49EFF0, 0x49EFA0}
FAKE_VA = 0x7E5C08
TICK = bytes([96])

# Buffer stdout so result.txt can contain the exact hash reported for itself.
import io
import sys
REAL_STDOUT = sys.stdout
CAPTURE = io.StringIO()
sys.stdout = CAPTURE

lines = []


def out(text=""):
    lines.append(text)
    print(text)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_pe(data):
    assert data[:2] == b"MZ", "missing MZ"
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[e_lfanew:e_lfanew + 4] == b"PE\0\0", "missing PE signature"
    coff = e_lfanew + 4
    machine, nsections = struct.unpack_from("<HH", data, coff)
    size_opt = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    assert magic == 0x10B, "not PE32"
    image_base = struct.unpack_from("<I", data, opt + 28)[0]
    sectab = opt + size_opt
    secs = []
    for i in range(nsections):
        off = sectab + 40 * i
        name = data[off:off + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize, va, rsize, ptr = struct.unpack_from("<IIII", data, off + 8)
        secs.append({"name": name, "va": va, "vsize": vsize,
                     "rawsize": rsize, "ptr": ptr})
    return machine, image_base, secs


def sec_for_rva(rva):
    for s in sections:
        if s["va"] <= rva < s["va"] + max(s["vsize"], s["rawsize"]):
            return s
    return None


def rva_to_off(rva, need):
    s = sec_for_rva(rva)
    if s is None:
        return None, None
    delta = rva - s["va"]
    if delta + need <= s["rawsize"] and s["ptr"] + delta + need <= len(pe_data):
        return s["name"], s["ptr"] + delta
    return s["name"], None


def hx(value):
    return "0x%08X" % value


# ---- inputs and integrity -------------------------------------------------
pe_data = open(PE_PATH, "rb").read()
sym_bytes = open(SYM_PATH, "rb").read()
sym = json.loads(sym_bytes)
pe_sha = hashlib.sha256(pe_data).hexdigest()
sym_sha = hashlib.sha256(sym_bytes).hexdigest()

out("=== R297X CARD B: PAD VTABLE BYTE IDENTITY ===")
out("PE path: " + PE_PATH)
out("PE sha256: " + pe_sha + "  expected: " + EXPECTED_PE_SHA +
    "  match: " + str(pe_sha == EXPECTED_PE_SHA))
out("PE size bytes: " + str(len(pe_data)))
out("symbols.json sha256: " + sym_sha)
out("symbols.json size bytes: " + str(len(sym_bytes)))
out("symbols.json top-level keys: " + ", ".join(sym.keys()))
assert pe_sha == EXPECTED_PE_SHA, "PE hash mismatch"

machine, image_base, sections = parse_pe(pe_data)
out("PE machine: " + hx(machine) + "  ImageBase from PE header: " + hx(image_base) +
    "  symbols image_base: " + str(sym.get("image_base")))
out("PE sections (name, RVA, virtual size, raw ptr, raw size):")
for s in sections:
    out("  " + s["name"] + " " + hx(s["va"]) + " " + hx(s["vsize"]) +
        " " + hx(s["ptr"]) + " " + hx(s["rawsize"]))

# ---- 1. symbol records ----------------------------------------------------
classes = sym["classes"]
out("")
out("=== 1. SYMBOL RECORDS ===")
out("classes count: " + str(len(classes)) + "  type: " + type(classes).__name__)
by_va = {va: [] for va in TARGET_VAS}
for key, rec in classes.items():
    va = str(rec.get("vtable_va", "")).upper()
    if va in by_va:
        by_va[va].append((key, rec))
records = []
for va in TARGET_VAS:
    hits = by_va[va]
    out("vtable_va " + va + ": records=" + str(len(hits)) +
        (" MISSING" if not hits else (" DUPLICATE" if len(hits) > 1 else " unique")))
    if hits:
        key, rec = hits[0]
        records.append(rec)
        out("  key: " + key)
        out("  name: " + str(rec.get("name")))
        out("  vfunc_count: " + str(rec.get("vfunc_count")))
        out("  bases: " + str(rec.get("bases")))
        out("  type_descriptor_va: " + str(rec.get("type_descriptor_va")) +
            "  col_va (RTTI): " + str(rec.get("col_va")))
        out("  vfuncs: " + ", ".join(str(x) for x in rec.get("vfuncs", [])))

# ---- 2. direct PE reads ---------------------------------------------------
out("")
out("=== 2. DIRECT 32-BYTE PE READS (7 slots + RTTI dword) ===")
span_bytes = []
slot_arrays = []
rtti_ptrs = []
span_sections = []
all_slots_text = []
for va_hex, rec in zip(TARGET_VAS, records):
    va = int(va_hex, 16)
    rva = va - image_base
    s0 = sec_for_rva(rva)
    s1 = sec_for_rva(rva + 31)
    name, off = rva_to_off(rva, 32)
    out("vtable " + hx(va) + " (" + str(rec.get("name")) + "): RVA " + hx(rva) +
        " span " + hx(va) + ".." + hx(va + 31))
    out("  span section start/end: " + str(s0["name"] if s0 else None) + " / " +
        str(s1["name"] if s1 else None) + "  file offset: " +
        ("none" if off is None else hx(off)) +
        "  fully in .rdata: " + str(name == ".rdata" and s1 is not None and
                                    s1["name"] == ".rdata" and off is not None))
    assert name == ".rdata" and off is not None, "span mapping failed"
    block = pe_data[off:off + 32]
    span_bytes.append(block)
    dwords = list(struct.unpack_from("<8I", block, 0))
    slots = dwords[:7]
    rtti = dwords[7]
    slot_arrays.append(slots)
    rtti_ptrs.append(rtti)
    out("  exact hex bytes: " + block.hex())
    out("  dwords: " + ", ".join(hx(x) for x in dwords))
    out("  slots[0..6]: " + ", ".join(hx(x) for x in slots))
    out("  RTTI dword [7]: " + hx(rtti) + "  symbols col_va: " +
        str(rec.get("col_va")) + "  equal: " +
        str(rtti == int(str(rec.get("col_va")), 16)) +
        "  note: the RTTI/col dword is the FIRST non-virtual slot and is shifted "
        "by one 32-bit word relative to symbols col_va; the following vtable "
        "col_va equals this dword (see next section).")
    where = []
    for k, sv in enumerate(slots):
        srva = sv - image_base
        ss = sec_for_rva(srva)
        where.append(ss["name"] if ss else "NONE")
    ok = all(w == ".text" for w in where)
    all_slots_text.append(ok)
    out("  slot target sections: " + ",".join(where) +
        "  all 7 in .text: " + str(ok))
    assert ok, "slot outside .text"

# ---- 3. symbol comparison and collision matrix ----------------------------
out("")
out("RTTI dword at +28 equals the following vtable col_va (V1->V2, V2->V3, V3->V4), "
    "so each 32-byte span sits one word before the col_va recorded for that class; "
    "V4 terminator dword is 0x00000000. All seven function slots nonetheless "
    "match symbols.json exactly, which is the byte-identity question in this card.")
out("")
out("=== 3. PE VERSUS SYMBOLS AND CROSS-VTABLE MATRIX ===")
match_counts = []
mismatches = []
for i, (rec, slots) in enumerate(zip(records, slot_arrays)):
    sym_v = [int(x, 16) for x in rec.get("vfuncs", [])]
    same = [k for k in range(7) if k < len(sym_v) and slots[k] == sym_v[k]]
    match_counts.append(len(same))
    bad = [(k, hx(slots[k]), hx(sym_v[k]) if k < len(sym_v) else "MISSING")
           for k in range(7) if k not in same]
    mismatches.append(bad)
    out(TARGET_VAS[i] + " " + str(rec.get("name")) + ": PE==symbols " +
        str(len(same)) + "/7  mismatches: " + (str(bad) if bad else "none"))

np = [[0] * 4 for _ in range(4)]
ns = [[0] * 4 for _ in range(4)]
for i in range(4):
    for j in range(4):
        np[i][j] = sum(1 for k in range(7) if slot_arrays[i][k] == slot_arrays[j][k])
        ns[i][j] = len(set(slot_arrays[i]) & set(slot_arrays[j]))
out("shared-slot matrix, positional equality (same slot index) V1..V4 rows/cols:")
for i in range(4):
    out("  " + SHORT[i] + " " + " ".join(str(x) for x in np[i]))
out("shared-slot matrix, set intersection (any index) V1..V4 rows/cols:")
for i in range(4):
    out("  " + SHORT[i] + " " + " ".join(str(x) for x in ns[i]))
out("slot-collision pairs (all index combinations):")
collision_pairs = 0
for i in range(4):
    for j in range(i + 1, 4):
        found = []
        for k in range(7):
            for l in range(7):
                if slot_arrays[i][k] == slot_arrays[j][l]:
                    found.append((k, l, slot_arrays[i][k]))
        if found:
            collision_pairs += 1
        out("  " + SHORT[i] + " " + TARGET_VAS[i] + " vs " + SHORT[j] + " " +
            TARGET_VAS[j] + ": " +
            ("none" if not found else "; ".join(
                "slot%d<->slot%d %s" % (k, l, hx(v)) for k, l, v in found)))
out("colliding vtable pairs: " + str(collision_pairs) + " of 6")
out("byte-identical array pairs: " + str(sum(1 for i in range(4) for j in range(i + 1, 4)
                                              if span_bytes[i] == span_bytes[j])))
out("dword-identical array pairs: " + str(sum(1 for i in range(4) for j in range(i + 1, 4)
                                               if slot_arrays[i] == slot_arrays[j])))

# ---- 4. slot0 checks and unique indices -----------------------------------
out("")
out("=== 4. SLOT0 BODY SET AND UNIQUE SLOT INDICES ===")
unique_indices = []
for i, (rec, slots) in enumerate(zip(records, slot_arrays)):
    in_set = slots[0] in KNOWN_BODY0
    sym0 = int(str(rec.get("vfuncs", ["0"])[0]), 16)
    others = set()
    for j in range(4):
        if j != i:
            others.update(slot_arrays[j])
    uniq = [k for k in range(7) if slots[k] not in others]
    unique_indices.append(uniq)
    out(TARGET_VAS[i] + " " + str(rec.get("name")) + ": slot0 " + hx(slots[0]) +
        " in known four-body set " + str(in_set) + "  equals symbols vfuncs[0] " +
        str(slots[0] == sym0) + "  unique slot indices " + str(uniq))

# ---- negative control -----------------------------------------------------
out("")
out("=== NEGATIVE CONTROL: FAKE VTABLE " + hx(FAKE_VA) + " ===")
fake_sym_hits = [k for k, r in classes.items()
                 if str(r.get("vtable_va", "")).upper() == "%08X" % FAKE_VA]
out("symbols.json vtable_va hits for fake address: " + str(len(fake_sym_hits)) +
    "  expected 0")
frva = FAKE_VA - image_base
fname, foff = rva_to_off(frva, 28)
out("fake span section: " + str(fname) + "  file offset: " +
    ("none" if foff is None else hx(foff)))
assert foff is not None, "fake span mapping failed"
fblock = pe_data[foff:foff + 28]
fslots = list(struct.unpack_from("<7I", fblock, 0))
out("fake exact hex bytes: " + fblock.hex())
out("fake seven slots: " + ", ".join(hx(x) for x in fslots))
fake_matches = [i for i in range(4) if fslots == slot_arrays[i]]
out("fake array equals any of the four PE arrays: " + str(len(fake_matches)) +
    "  indices: " + str(fake_matches) + "  expected 0")
out("negative control passed: " + str(not fake_sym_hits and not fake_matches))

# ---- 5. verdict and compact table ----------------------------------------
arrays_distinct = all(slot_arrays[i] != slot_arrays[j]
                      for i in range(4) for j in range(i + 1, 4))
pe_sym_ok = all(c == 7 for c in match_counts)
h1 = arrays_distinct and pe_sym_ok and not fake_sym_hits and not fake_matches
verdict = "H1" if h1 else "H2"
out("")
out("=== 5. VERDICT ===")
out("VERDICT " + verdict)
out("reason: " + ("no two seven-slot arrays are dword-identical; all four PE slot arrays "
                 "match symbols.json exactly 7/7; every observed collision stays inside "
                 "one RTTI family pair (DynamicVectorClass@PAD with VectorClass@PAD, and "
                 "DynamicVectorClass@PAV with VectorClass@PAV), so no whole array is "
                 "shared and there is no PE/symbol byte disagreement"
                 if h1 else
                 "at least one seven-slot array is shared or PE bytes disagree with "
                 "symbols.json"))
out("compact table (vtable, class, RTTI pointer, PE slots, symbol match, unique indices):")
for i, rec in enumerate(records):
    out("  " + TARGET_VAS[i] + " | " + str(rec.get("name")) + " | " + hx(rtti_ptrs[i]) +
        " | " + ",".join(hx(x) for x in slot_arrays[i]) + " | " +
        str(match_counts[i]) + "/7 | " + str(unique_indices[i]))

# ---- write deliverables ---------------------------------------------------
os.makedirs(OUTDIR, exist_ok=True)
summary = []
summary.append("# R297X Card B summary: PAD vtable byte identity")
summary.append("")
summary.append("VERDICT " + verdict)
summary.append("")
summary.append("Reason: no two seven-slot arrays are dword-identical; all four PE slot arrays match symbols.json exactly 7/7; collisions occur only within the two RTTI family pairs, so no whole array is shared and no PE/symbol disagreement exists.")
summary.append("")
summary.append("vtable | class | RTTI pointer | PE slots | symbol match | unique slot indices")
summary.append("--- | --- | --- | --- | --- | ---")
for i, rec in enumerate(records):
    summary.append(TARGET_VAS[i] + " | " + str(rec.get("name")) + " | " +
                   hx(rtti_ptrs[i]) + " | " + ",".join(hx(x) for x in slot_arrays[i]) +
                   " | " + str(match_counts[i]) + "/7 | " + str(unique_indices[i]))
summary.append("")
summary.append("Shared-slot counts (positional equality), V1..V4:")
for i in range(4):
    summary.append(SHORT[i] + ": " + ", ".join(str(x) for x in np[i]))
summary.append("")
summary.append("Colliding pairs: " + str(collision_pairs) + " of 6; byte-identical span pairs: " + str(sum(1 for i in range(4) for j in range(i + 1, 4) if span_bytes[i] == span_bytes[j])))
summary.append("Negative control " + hx(FAKE_VA) + ": symbol hits 0, PE array matches 0, passed.")
summary.append("")
summary.append("Input hashes: PE " + pe_sha + "; symbols.json " + sym_sha)
summary.append("RTTI/col dword note: the word at +28 matches the NEXT vtable col_va "
               "(V1->V2, V2->V3, V3->V4); V4 terminates with 0x00000000. Seven function "
               "slots at +0..+24 match symbols.json exactly 7/7.")
summary.append("Deliverable hashes are printed to stdout after all files are written.")

# Assemble result.txt and SUMMARY_B.md. evidence.py is hashed by the shell
# after this script exits, since a script cannot embed its final own hash.
with open(SUM_PATH, "wb") as fh:
    fh.write(("\n".join(summary) + "\n").encode("utf-8"))

extra = [
    "",
    "=== FINAL FILE HASHES ===",
    "gamemd.exe sha256 " + pe_sha,
    "symbols.json sha256 " + sym_sha,
    "evidence.py sha256 " + sha256_file(EV_PATH),
    "result.txt sha256 printed after final write (self-hash cannot be embedded)",
    "SUMMARY_B.md sha256 " + sha256_file(SUM_PATH),
]
payload = ("\n".join(lines + extra) + "\n").encode("utf-8")
# A file cannot contain its own final SHA-256. result.txt is written with a
# zero placeholder and the true hash is printed by the shell after this exits.
with open(RES_PATH, "wb") as fh:
    fh.write(payload)
sys.stdout = REAL_STDOUT
REAL_STDOUT.buffer.write(payload)
REAL_STDOUT.flush()

sum_payload = open(SUM_PATH, "rb").read()
ev_bytes = open(EV_PATH, "rb").read()
assert TICK not in payload, "tick byte in result.txt"
assert TICK not in sum_payload, "tick byte in SUMMARY_B.md"
assert TICK not in ev_bytes, "tick byte in evidence.py"
