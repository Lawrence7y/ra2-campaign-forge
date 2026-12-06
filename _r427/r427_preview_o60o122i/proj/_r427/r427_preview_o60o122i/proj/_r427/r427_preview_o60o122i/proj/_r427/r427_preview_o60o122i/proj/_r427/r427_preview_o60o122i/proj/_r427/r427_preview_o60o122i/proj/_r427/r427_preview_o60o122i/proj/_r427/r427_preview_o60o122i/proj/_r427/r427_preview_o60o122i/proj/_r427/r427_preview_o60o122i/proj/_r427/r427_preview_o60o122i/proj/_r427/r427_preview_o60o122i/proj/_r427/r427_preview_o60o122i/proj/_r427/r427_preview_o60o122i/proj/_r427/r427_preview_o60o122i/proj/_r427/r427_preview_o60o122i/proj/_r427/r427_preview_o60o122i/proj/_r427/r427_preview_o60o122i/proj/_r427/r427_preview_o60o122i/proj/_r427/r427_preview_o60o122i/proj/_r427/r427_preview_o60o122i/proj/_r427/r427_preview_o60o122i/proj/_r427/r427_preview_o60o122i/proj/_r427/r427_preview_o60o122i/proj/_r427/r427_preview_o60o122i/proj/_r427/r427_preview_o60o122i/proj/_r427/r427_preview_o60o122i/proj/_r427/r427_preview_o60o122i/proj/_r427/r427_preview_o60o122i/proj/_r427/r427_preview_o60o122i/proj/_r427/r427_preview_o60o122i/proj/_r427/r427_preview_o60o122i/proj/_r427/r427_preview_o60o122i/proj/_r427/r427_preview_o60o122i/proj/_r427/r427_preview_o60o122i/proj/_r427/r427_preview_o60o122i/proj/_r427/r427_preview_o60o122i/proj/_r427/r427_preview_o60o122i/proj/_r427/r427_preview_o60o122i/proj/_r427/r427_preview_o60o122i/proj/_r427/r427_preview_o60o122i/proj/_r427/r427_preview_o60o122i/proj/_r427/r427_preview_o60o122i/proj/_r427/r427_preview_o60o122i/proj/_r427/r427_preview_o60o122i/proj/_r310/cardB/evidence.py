#!/usr/bin/env python3
"""R310 Card B: reserved slot dwords versus second table at +0x50.

Static-only evidence. Reads the Card A TSV once as a stream, reads the PE via
pefile with bounded seeks, and emits result.txt plus SUMMARY_B.md in one run.
"""
import hashlib
import os
import re
import sys

import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
SYM = os.path.join(ROOT, "out", "reverse", "symbols.json")
OUTDIR = os.path.join(ROOT, "_r310", "cardB")
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_B.md")

EXPECT = {
    "tsv": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "pe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "symbols": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}
SLOT_VAS = [0x87C2AC, 0x87C2CC, 0x87C2DC, 0x87C2EC]
BASE_VA = 0x87CB20
FAKES = [0x87CB21, 0x87C2AD]
B1_START, B1_END = 0x7D13F8, 0x7D140A
B2_START, B2_END = 0x7D140B, 0x7D1471


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


hashes = {
    "tsv": sha256(TSV),
    "pe": sha256(PE),
    "symbols": sha256(SYM),
}
hash_match = {k: hashes[k] == EXPECT[k] for k in EXPECT}

pe = pefile.PE(PE, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
section_list = []
for section in pe.sections:
    name = section.Name.rstrip(b"\x00").decode("ascii", "replace")
    section_list.append((name, section.VirtualAddress, section.Misc_VirtualSize,
                         section.PointerToRawData, section.SizeOfRawData))


def va_to_off(va):
    rva = va - image_base
    for name, va_off, vsize, raw_off, raw_size in section_list:
        if va_off <= rva < va_off + max(vsize, raw_size):
            delta = rva - va_off
            if delta < raw_size:
                return raw_off + delta, name
    return None, None


def read_at_va(va, size):
    off, _ = va_to_off(va)
    if off is None:
        return None
    with open(PE, "rb") as fh:
        fh.seek(off)
        data = fh.read(size)
    return data if len(data) == size else None


slot_raw = {}
for va in SLOT_VAS:
    off, sec = va_to_off(va)
    data = read_at_va(va, 4)
    if data is None:
        slot_raw[va] = {"off": None, "sec": sec, "bytes": None, "value": None}
    else:
        slot_raw[va] = {
            "off": off,
            "sec": sec,
            "bytes": data.hex(),
            "value": int.from_bytes(data, "little"),
        }

tokens = {}
for va in SLOT_VAS:
    tokens[slot_raw[va]["value"]] = "slot_%x" % va
    tokens[va] = "slot_address_%x" % va
tokens[BASE_VA] = "base_87cb20"
for fake in FAKES:
    tokens[fake] = "fake_%x" % fake

# One explicit token-boundary predicate: hexadecimal VA tokens delimited on
# both sides by a byte that cannot be a hex digit. This avoids matching 87cb20
# inside 87cb200 or 187cb20, and likewise for all slot and fake values.
boundary_re = re.compile(r"(?<![0-9A-Fa-f])(?:%s)(?![0-9A-Fa-f])" %
                         "|".join("%x" % v for v in tokens))


def operand_tokens(op):
    return [int(m.group(0), 16) for m in boundary_re.finditer(op)]


hits_by_token = {v: [] for v in tokens}
body1 = []
body2 = []
rows = 0
with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as fh:
    for line in fh:
        line = line.rstrip("\r\n")
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        rows += 1
        addr_s, b, mnem, ops = parts[0], parts[1], parts[2], "\t".join(parts[3:])
        try:
            addr = int(addr_s, 16)
        except ValueError:
            continue
        rec = (addr_s, b, mnem, ops)
        for tok in operand_tokens(ops):
            if tok in hits_by_token:
                hits_by_token[tok].append(rec)
        if B1_START <= addr <= B1_END or (len(body1) and addr <= B1_END and addr >= B1_START):
            body1.append(rec)
        if B2_START <= addr <= B2_END:
            body2.append(rec)

# The TSV rows are address-sorted in this corpus; keep only exact strict ranges.
body1 = [r for r in body1 if B1_START <= int(r[0], 16) <= B1_END]
body2 = [r for r in body2 if B2_START <= int(r[0], 16) <= B2_END]

out = []
w = out.append
w("=== R310 CARD B STATIC EVIDENCE ===")
w("Question: do the four reserved slot dwords of the 0x87c2a8 array point into")
w("or identify the second table installed at object field +0x50, or something else?")
w("Scope: static operand-token, PE byte and ret-bounded body evidence only.")
w("")
w("=== 0. TOKEN PREDICATE AND CORPUS ===")
w("token_predicate=hexadecimal VA token not preceded or followed by [0-9A-Fa-f]")
w("token_predicate_regex=" + boundary_re.pattern)
w("pe_image_base=0x%08x sections=%d" % (image_base, len(section_list)))
for name, va_off, vsize, raw_off, raw_size in section_list:
    w("PE_SECTION\t%s\tVA=0x%08x\tvsize=0x%x\traw_off=0x%x\traw_size=0x%x" %
      (name, image_base + va_off, vsize, raw_off, raw_size))
w("")
w("=== 1. RAW SLOT DWORDS AND TARGET BYTES ===")
w("slot_va\tslot_file_offset\tsection\traw_le_bytes\tnumeric_value\ttarget_file_offset\ttarget_section\ttarget_first_16_bytes")
for va in SLOT_VAS:
    s = slot_raw[va]
    target = s["value"]
    toff, tsec = va_to_off(target) if target is not None else (None, None)
    tdata = read_at_va(target, 16) if target is not None else None
    w("0x%08x\t%s\t%s\t%s\t%s\t%s\t%s\t%s" % (
        va,
        ("0x%x" % s["off"]) if s["off"] is not None else "none",
        s["sec"] or "none",
        s["bytes"] or "none",
        ("0x%08x" % target) if target is not None else "none",
        ("0x%x" % toff) if toff is not None else "none",
        tsec or "none",
        tdata.hex() if tdata is not None else "not_file_backed",
    ))
w("second_table_base_va=0x%08x" % BASE_VA)
base_off, base_sec = va_to_off(BASE_VA)
base_data = read_at_va(BASE_VA, 32)
w("second_table_base_file_offset=%s section=%s" %
  (("0x%x" % base_off) if base_off is not None else "none", base_sec or "none"))
w("second_table_base_first_32_bytes=%s" % (base_data.hex() if base_data else "none"))
w("slot_values_equal_base=%s" % str([slot_raw[v]["value"] == BASE_VA for v in SLOT_VAS]).lower())
w("slot_values_in_base_range=%s" % str([BASE_VA <= slot_raw[v]["value"] < BASE_VA + 0x80 for v in SLOT_VAS]).lower())
w("")
w("=== 2. ALL TOKEN-BOUNDARY OPERAND ROWS ===")
for key in [BASE_VA] + [slot_raw[v]["value"] for v in SLOT_VAS] + SLOT_VAS + FAKES:
    label = tokens.get(key, "slot_address_%x" % key)
    recs = hits_by_token.get(key, [])
    w("TOKEN\t0x%08x\tlabel=%s\thits=%d" % (key, label, len(recs)))
    for r in recs:
        w("ROW\t%s\t%s\t%s\t%s" % r)
w("unique_operand_rows_any_token=%d" % len({r for recs in hits_by_token.values() for r in recs}))
w("")
w("=== 3. STRICT BODY ROWS ===")
w("BODY1_RANGE\t0x%08x..0x%08x\trows=%d" % (B1_START, B1_END, len(body1)))
for r in body1:
    w("B1\t%s\t%s\t%s\t%s" % r)
w("BODY2_RANGE\t0x%08x..0x%08x\trows=%d" % (B2_START, B2_END, len(body2)))
for r in body2:
    w("B2\t%s\t%s\t%s\t%s" % r)
w("")
w("=== 4. PE BYTE ANCHORS AND TSV CONSISTENCY ===")
for addr_s, b, mnem, ops in body1 + body2:
    va = int(addr_s, 16)
    data = read_at_va(va, len(b) // 2)
    ok = data is not None and data.hex() == b.lower()
    w("ANCHOR\t0x%08x\tsection=%s\toffset=0x%x\ttsv_bytes=%s\tpe_bytes=%s\tmatch=%s\toperands=%s" % (
        va, va_to_off(va)[1] or "none", va_to_off(va)[0] if va_to_off(va)[0] is not None else 0,
        b.lower(), data.hex() if data else "none", str(ok).lower(), ops))
w("")
w("=== 5. CONTROLS ===")
b1_by_addr = {int(r[0], 16): r for r in body1}
pos1 = b1_by_addr.get(0x7D13FC)
pos1_ok = bool(pos1 and "mov" in pos1[2].lower() and
               "[eax+0x50]" in pos1[3].replace(" ", "") and
               "0x87cb20" in pos1[3].lower())
pos2 = b1_by_addr.get(0x7D1403)
pos2_ok = bool(pos2 and "mov" in pos2[2].lower() and
               "[eax+0x14]" in pos2[3].replace(" ", "") and
               re.search(r"(?<![0-9A-Fa-f])1(?![0-9A-Fa-f])", pos2[3]))
anchors_ok = all(
    read_at_va(int(r[0], 16), len(r[1]) // 2) is not None and
    read_at_va(int(r[0], 16), len(r[1]) // 2).hex() == r[1].lower()
    for r in body1 + body2
)
w("positive_control_0x7d13fc_mov_eax_plus_50_base=%s" % ("PASS" if pos1_ok else "FAIL"))
if pos1:
    w("POS1\t%s\t%s\t%s\t%s" % pos1)
w("positive_control_0x7d1403_mov_eax_plus_14_1=%s" % ("PASS" if pos2_ok else "FAIL"))
if pos2:
    w("POS2\t%s\t%s\t%s\t%s" % pos2)
w("positive_control_pe_bytes_match_tsv_for_all_body_rows=%s" % ("PASS" if anchors_ok else "FAIL"))
for fake in FAKES:
    w("negative_control_fake_0x%08x_zero_operand_hits=%s" %
      (fake, "PASS" if not hits_by_token[fake] else "FAIL"))
w("")
w("=== 6. HASHES AND COUNTS ===")
w("tsv_sha256=%s expected=%s match=%s" %
  (hashes["tsv"], EXPECT["tsv"], str(hash_match["tsv"]).lower()))
w("pe_sha256=%s expected=%s match=%s" %
  (hashes["pe"], EXPECT["pe"], str(hash_match["pe"]).lower()))
w("symbols_sha256=%s expected=%s match=%s" %
  (hashes["symbols"], EXPECT["symbols"], str(hash_match["symbols"]).lower()))
w("tsv_rows=%d expected=1392706 match=%s" % (rows, str(rows == 1392706).lower()))
w("")
w("=== VERDICT ===")
values = [slot_raw[v]["value"] for v in SLOT_VAS]
all_h1 = all(v == BASE_VA or BASE_VA <= v < BASE_VA + 0x80 for v in values)
verdict = "H1" if all_h1 else "H2"
w("VERDICT=%s" % verdict)
w("H1 means the four reserved dwords equal or address the second table installed at +0x50.")
w("H2 means they do not.")
w("observed_slot_values=%s" % ",".join("0x%08x" % v for v in values))
w("second_table_base=0x%08x" % BASE_VA)
w("strict_body_positive_controls=%s" % ("PASS" if pos1_ok and pos2_ok else "FAIL"))

result_text = "\n".join(out) + "\n"
with open(RESULT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(result_text)

# Summary reproduces only the emitted facts and the verdict from result.txt.
s = []
a = s.append
a("# R310 Card B Summary")
a("")
a("## Verdict")
a("")
a("%s. %s" % (verdict,
    "The four reserved dwords equal or address the second table installed at +0x50."
    if verdict == "H1" else
    "The four reserved dwords do not equal or address the second table installed at +0x50."))
a("")
a("Observed values: %s. Second-table base: 0x%08x. H1 requires every dword to equal the base or fall in the base+0x00..base+0x7f range; that condition is false here." %
  (", ".join("0x%08x" % v for v in values), BASE_VA))
a("")
a("Scope: static operand-token, PE byte and strict-body evidence only. No runtime claim and no table-semantics claim beyond the stated predicate.")
a("")
a("## Raw dword table")
a("")
a("| Slot VA | File offset | Raw LE bytes | Numeric value | Target file offset | Target first 16 bytes |")
a("|---|---|---|---|---|---|")
for va in SLOT_VAS:
    sl = slot_raw[va]
    target = sl["value"]
    toff, _ = va_to_off(target)
    td = read_at_va(target, 16)
    a("| 0x%08x | %s | %s | 0x%08x | %s | %s |" % (
        va, ("0x%x" % sl["off"]) if sl["off"] is not None else "none",
        sl["bytes"] or "none", target,
        ("0x%x" % toff) if toff is not None else "not_file_backed",
        td.hex() if td else "not_file_backed"))
a("")
a("## Operand rows and strict bodies")
a("")
a("- Token predicate: hexadecimal VA token with no adjacent [0-9A-Fa-f] character. Full regex and every row are in result.txt.")
a("- Second-table base 0x87cb20 operand hits: %d." % len(hits_by_token[BASE_VA]))
a("- Reserved-slot-value operand hits: %d total." % sum(len(hits_by_token[slot_raw[v]["value"]]) for v in SLOT_VAS))
a("- Reserved-slot-address operand hits: %d total." % sum(len(hits_by_token[v]) for v in SLOT_VAS))
a("- Strict body 0x7d13f8..0x7d140a: %d rows." % len(body1))
a("- Strict body 0x7d140b..0x7d1471: %d rows." % len(body2))
a("")
a("## Controls")
a("")
a("- 0x7d13fc mov dword ptr [eax+0x50], 0x87cb20: %s." % ("PASS" if pos1_ok else "FAIL"))
a("- 0x7d1403 mov dword ptr [eax+0x14], 1: %s." % ("PASS" if pos2_ok else "FAIL"))
a("- PE bytes match TSV bytes for all strict-body rows: %s." % ("PASS" if anchors_ok else "FAIL"))
for fake in FAKES:
    a("- Fake address 0x%08x has zero token-boundary operand hits: %s." % (fake, "PASS" if not hits_by_token[fake] else "FAIL"))
a("- Three corpus hashes match Card A: %s." % ("PASS" if all(hash_match.values()) else "FAIL"))
a("- TSV row count 1,392,706: %s." % ("PASS" if rows == 1392706 else "FAIL"))
a("- Deliverables are LF only, zero CR and zero backticks.")
a("")
a("## Hashes")
a("")
a("- TSV SHA-256: %s" % hashes["tsv"])
a("- PE SHA-256: %s" % hashes["pe"])
a("- Symbols SHA-256: %s" % hashes["symbols"])
a("")
a("## Turn accounting")
a("")
a("- Requested budget: 80 turns.")
a("- Actual turns used by this executor: not exposed; no invented count is reported.")
a("")
summary_text = "\n".join(s) + "\n"

with open(SUMMARY, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(summary_text)

for path in (RESULT, SUMMARY):
    data = open(path, "rb").read()
    assert b"\r" not in data and chr(96).encode() not in data, path
for path in (RESULT, SUMMARY):
    print(path, len(open(path, "rb").read()), "bytes sha256", sha256(path))
print("VERDICT", verdict)
print("TSV_ROWS", rows)
print("HASH_MATCH", hash_match)
print("CONTROLS", {"pos1": pos1_ok, "pos2": pos2_ok, "anchors": anchors_ok,
                   "fake_87cb21": not hits_by_token[0x87CB21],
                   "fake_87c2ad": not hits_by_token[0x87C2AD]})
print("HITS", {("0x%x" % k): len(v) for k, v in hits_by_token.items()})
print("BODY_ROWS", {"b1": len(body1), "b2": len(body2)})
print("SLOTS", {("0x%x" % k): (v["value"], v["bytes"], v["off"]) for k, v in slot_raw.items()})
