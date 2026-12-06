#!/usr/bin/env python3
# S360 R360 Card A executor: one pass over symbols.json, one PE parse, one TSV stream.
# Emits result.txt and SUMMARY_A.md once. No dynamic execution, no whole-text disassembly.
import json
import hashlib
import os
import re
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PEF = os.path.join(ROOT, "ra2bench/gamemd.exe")
CARD_A = os.path.join(ROOT, "_r360/cardA")
RESULT = os.path.join(CARD_A, "result.txt")
SUMMARY = os.path.join(CARD_A, "SUMMARY_A.md")
os.makedirs(CARD_A, exist_ok=True)

EXP_HASH = {
    "symbols": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
    "tsv": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "pe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
}
EXP_ROWS = 1392706
EXP_IMAGEBASE = 0x400000
CLASS = "Blitter"
META_OFFSETS = [-16, -12, -8, -4, 0, 4]
FUNC_SLOTS = [0, 4, 8, 12, 16]
FAKE_COL = 0x0080EDE9
FAKE_TD = 0x0084E719
FAKE_THRESHOLD = 100

HEX_RE = re.compile(r"(?<![0-9A-Za-z_])(?:0[xX][0-9A-Fa-f]+|[0-9A-Fa-f]{6,8})(?![0-9A-Za-z_])")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hxval(v):
    if isinstance(v, int):
        return v
    return int(str(v), 16)


def h8(v):
    return "%08X" % (v & 0xFFFFFFFF)


# ---- one-time hashes ----
hashes = {
    "symbols": sha256_file(SYM),
    "tsv": sha256_file(TSV),
    "pe": sha256_file(PEF),
}
hash_ok = {k: (hashes[k] == EXP_HASH[k]) for k in hashes}

# ---- one-time symbols parse ----
with open(SYM, "r", encoding="utf-8") as fh:
    sym = json.load(fh)
classes = sym["classes"]
class_count = len(classes)
rec = classes[CLASS]
name = rec["name"]
kind = rec["kind"]
col = hxval(rec["col_va"])
td = hxval(rec["type_descriptor_va"])
vt = hxval(rec["vtable_va"])
vfunc_count = rec["vfunc_count"]
vfuncs = [hxval(x) for x in rec["vfuncs"]]

# ---- one-time PE parse ----
pe = pefile.PE(PEF, fast_load=True)
imagebase = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    nm = s.Name.rstrip(b"\x00").decode("ascii", errors="replace")
    sections.append({
        "name": nm,
        "va": imagebase + s.VirtualAddress,
        "rva": s.VirtualAddress,
        "vsize": s.Misc_VirtualSize,
        "praw": s.PointerToRawData,
        "rsize": s.SizeOfRawData,
    })


def va_to_file(va):
    rva = va - imagebase
    for s in sections:
        off = rva - s["rva"]
        if 0 <= off < max(s["vsize"], s["rsize"]):
            if off < s["rsize"]:
                return s["name"], s["praw"] + off
            return s["name"], None
    return None, None


# ---- bounded 40-byte window, vtable_va-16 .. vtable_va+23 ----
byte_recs = []
with open(PEF, "rb") as pef:
    for i in range(40):
        va = vt - 16 + i
        sec, fo = va_to_file(va)
        bval = None
        if fo is not None:
            pef.seek(fo)
            raw = pef.read(1)
            if raw:
                bval = raw[0]
        byte_recs.append({"i": i, "va": va, "sec": sec, "fo": fo, "b": bval})


def dword_at(va):
    idx = va - (vt - 16)
    if idx < 0 or idx + 4 > 40:
        return None
    bs = [byte_recs[idx + k]["b"] for k in range(4)]
    if any(b is None for b in bs):
        return None
    return bs[0] | (bs[1] << 8) | (bs[2] << 16) | (bs[3] << 24)


dwords = {}
for off in range(-16, 21, 4):
    dwords[off] = dword_at(vt + off)

# ---- one-time TSV stream; exact operand-token xrefs only ----
targets = [
    ("vtable_va-8", vt - 8),
    ("vtable_va-4", vt - 4),
    ("vtable_va", vt),
]
for i, f in enumerate(vfuncs):
    targets.append(("vfunc[%d]" % i, f))
fake_label = "vtable_va+24_fake"
all_targets = targets + [(fake_label, vt + 24)]
xrefs = {label: [] for label, _ in all_targets}

physical_rows = 0
parse_failures = 0
with open(TSV, "r", encoding="utf-8", errors="replace") as fh:
    for line in fh:
        physical_rows += 1
        line = line.rstrip("\n")
        parts = line.split("\t")
        if len(parts) < 4:
            parse_failures += 1
            continue
        addr, raw, mnem, ops = parts[0], parts[1], parts[2], "\t".join(parts[3:])
        vals = set()
        for tok in HEX_RE.findall(ops):
            try:
                vals.add(int(tok, 16) & 0xFFFFFFFF)
            except ValueError:
                pass
        if not vals:
            continue
        strict = (len(vals) == 1) and ("+" not in ops) and ("-" not in ops)
        for label, tv in all_targets:
            if (tv & 0xFFFFFFFF) in vals:
                xrefs[label].append({
                    "addr": addr,
                    "bytes": raw,
                    "mnemonic": mnem,
                    "operands": ops,
                    "strict": strict,
                })

xref_total = sum(len(xrefs[l]) for l, _ in targets)
fake_xref_count = len(xrefs[fake_label])

# ---- controls ----
fake_key_absent = "BlitterFake" not in classes
fake_col_unmatched = all(dwords[o] != FAKE_COL for o in META_OFFSETS)
fake_td_unmatched = all(dwords[o] != FAKE_TD for o in META_OFFSETS)
fake_threshold_unreachable = fake_xref_count < FAKE_THRESHOLD
fake_controls_ok = fake_key_absent and fake_col_unmatched and fake_td_unmatched and fake_threshold_unreachable

hash_control_ok = all(hash_ok.values())
row_control_ok = (physical_rows == EXP_ROWS) and (parse_failures == 0)
sec_names = set(r["sec"] for r in byte_recs)
sec_control_ok = (
    len(sec_names) == 1
    and byte_recs[0]["sec"] == ".rdata"
    and all(r["fo"] is not None for r in byte_recs)
)
record_control_ok = (
    name == CLASS
    and kind == "V"
    and vfunc_count == 5
    and len(vfuncs) == 5
    and imagebase == EXP_IMAGEBASE
)
controls_ok = (
    hash_control_ok and row_control_ok and sec_control_ok
    and fake_controls_ok and record_control_ok
)

funcs_ok = all(vfuncs[i] == dwords[FUNC_SLOTS[i]] for i in range(5))
h1 = (dwords[-8] == col) and (dwords[-4] == td) and funcs_ok
col_shifted = any(dwords[o] == col for o in META_OFFSETS if o != -8)
td_shifted = any(dwords[o] == td for o in META_OFFSETS if o != -4)
meta_partial = ((dwords[-8] == col) != (dwords[-4] == td))
h2 = (not h1) and funcs_ok and (meta_partial or col_shifted or td_shifted)
if not controls_ok:
    verdict = "H3"
elif h1:
    verdict = "H1"
elif h2:
    verdict = "H2"
else:
    verdict = "H3"

# ---- emit result.txt once ----
L = []
add = L.append
add("S360 R360 CARD A - RTTI LAYOUT EVIDENCE")
add("verdict=" + verdict)
add("requested_turns=80 actual_turns=not_machine_recorded (executor transcript is authoritative)")
add("")
add("SECTION 1 INPUTS")
for k in ("symbols", "tsv", "pe"):
    add("HASH %s actual=%s expected=%s match=%s" % (k, hashes[k], EXP_HASH[k], hash_ok[k]))
add("SYMBOL_CLASS_COUNT %d" % class_count)
add("TSV_PHYSICAL_ROWS %d expected=%d" % (physical_rows, EXP_ROWS))
add("TSV_PARSE_FAILURES %d" % parse_failures)
add("PE_IMAGE_BASE %08X expected=%08X" % (imagebase, EXP_IMAGEBASE))
add("SECTION_TABLE name va_end_inclusive rva vsize praw rsize")
for s in sections:
    add("SECTION %s va=%08X..%08X rva=%08X vsize=%08X praw=%08X rsize=%08X" % (
        s["name"], s["va"], s["va"] + max(s["vsize"], s["rsize"]) - 1,
        s["rva"], s["vsize"], s["praw"], s["rsize"]))
add("")
add("SECTION 2 SYMBOL RECORD")
for k in ("name", "kind", "col_va", "type_descriptor_va", "vtable_va", "vfunc_count", "vfuncs"):
    v = rec[k]
    if isinstance(v, list):
        v = ",".join(str(x) for x in v)
    add("RECORD %s=%s" % (k, v))
add("RECORD parsed col_va=%08X type_descriptor_va=%08X vtable_va=%08X" % (col, td, vt))
add("RECORD parsed vfuncs=%s" % ",".join(h8(x) for x in vfuncs))
add("")
add("SECTION 3 BYTE WINDOW vt-16..vt+23")
add("BYTE offset_from_vt va section file_offset byte_hex")
for r in byte_recs:
    add("BYTE %+d %08X %s %s %02X" % (
        r["i"] - 16, r["va"], r["sec"],
        ("%08X" % r["fo"]) if r["fo"] is not None else "UNMAPPED",
        r["b"] if r["b"] is not None else 0))
add("HEXDUMP 16 bytes per line, addresses ascending")
for base in range(0, 40, 16):
    chunk = byte_recs[base:base + 16]
    hexs = " ".join(("%02X" % r["b"]) if r["b"] is not None else "??" for r in chunk)
    add("HEXDUMP %08X %s" % (chunk[0]["va"], hexs))
add("DWORD offset_from_vt va value_hex bytes")
for off in range(-16, 21, 4):
    b = byte_recs[off + 16]["b"]
    add("DWORD %+d %08X %s %02X%02X%02X%02X" % (
        off, vt + off, h8(dwords[off]) if dwords[off] is not None else "UNMAPPED",
        byte_recs[off + 16]["b"], byte_recs[off + 17]["b"],
        byte_recs[off + 18]["b"], byte_recs[off + 19]["b"]))
add("")
add("SECTION 4 OFFSET MATCH TABLES")
add("META label offset expected actual match")
for label, val in (("col_va", col), ("type_descriptor_va", td)):
    for off in META_OFFSETS:
        add("META %s vt%+d expect=%08X actual=%s match=%s" % (
            label, off, val,
            h8(dwords[off]) if dwords[off] is not None else "UNMAPPED",
            dwords[off] == val))
add("FUNC_MATRIX vfunc_index expected slot0 slot1 slot2 slot3 slot4 diagonal_match")
for i, f in enumerate(vfuncs):
    cells = []
    for off in FUNC_SLOTS:
        cells.append("%s:%s" % (h8(dwords[off]), dwords[off] == f))
    add("FUNC_MATRIX %d expect=%08X %s diagonal=%s" % (
        i, f, " ".join(cells), dwords[FUNC_SLOTS[i]] == f))
add("FUNC_DIAGONAL_ALL %s" % funcs_ok)
add("")
add("SECTION 5 EXACT OPERAND XREFS")
add("RULE scan operand text only; a row matches a target when any hex literal token in operands equals that target VA")
add("RULE strict=1 means exactly one distinct hex token and no plus/minus displacement in operands")
add("NOTE vfunc[1]..vfunc[4] share the same address, so their row sets are identical by construction")
add("XREF_TOTAL seven_targets=%d" % xref_total)
for label, tv in all_targets:
    add("XREF_COUNT %s target=%08X count=%d" % (label, tv, len(xrefs[label])))
for label, tv in all_targets:
    add("XREF_ROWS_BEGIN %s target=%08X" % (label, tv))
    for r in xrefs[label]:
        add("XREF_ROW %s addr=%s bytes=%s mnemonic=%s operands=%s strict=%d" % (
            label, r["addr"], r["bytes"], r["mnemonic"], r["operands"], 1 if r["strict"] else 0))
    add("XREF_ROWS_END %s" % label)
add("")
add("SECTION 6 FAKE CONTROLS")
add("FAKE_CLASS BlitterFake_present=%s expected_absent=True pass=%s" % ("BlitterFake" in classes, fake_key_absent))
add("FAKE_COL value=%08X tested_offsets=%s unmatched=%s" % (FAKE_COL, ",".join(str(o) for o in META_OFFSETS), fake_col_unmatched))
add("FAKE_TD value=%08X tested_offsets=%s unmatched=%s" % (FAKE_TD, ",".join(str(o) for o in META_OFFSETS), fake_td_unmatched))
add("FAKE_THRESHOLD target=%08X need>=%d actual=%d unreachable=%s" % (
    vt + 24, FAKE_THRESHOLD, fake_xref_count, fake_threshold_unreachable))
add("FAKE_CONTROLS_OK %s" % fake_controls_ok)
add("")
add("SECTION 7 CONTROLS AND VERDICT")
add("CONTROL hashes=%s rows=%s sections=%s record=%s fakes=%s all=%s" % (
    hash_control_ok, row_control_ok, sec_control_ok, record_control_ok, fake_controls_ok, controls_ok))
add("CHECK h1=%s h2=%s h3=%s col_at_minus8=%s td_at_minus4=%s funcs_ok=%s" % (
    h1, h2, (not h1 and not h2), dwords[-8] == col, dwords[-4] == td, funcs_ok))
add("VERDICT " + verdict)
with open(RESULT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write("\n".join(L) + "\n")

# ---- emit SUMMARY_A.md once ----
S = []
sa = S.append
sa("# S360 R360 Card A Summary")
sa("")
sa("verdict=%s" % verdict)
sa("requested_turns=80 actual_turns=not_machine_recorded")
sa("")
sa("## Hashes and inputs")
sa("")
sa("| input | actual sha256 | expected sha256 | match |")
sa("|---|---|---|---|")
for k in ("symbols", "tsv", "pe"):
    sa("| %s | %s | %s | %s |" % (k, hashes[k], EXP_HASH[k], hash_ok[k]))
sa("")
sa("symbol_class_count=%d; TSV physical rows=%d expected=%d; parse failures=%d; PE image base=%08X" % (
    class_count, physical_rows, EXP_ROWS, parse_failures, imagebase))
sa("")
sa("## Blitter record")
sa("")
sa("name=%s kind=%s col_va=%08X type_descriptor_va=%08X vtable_va=%08X vfunc_count=%d" % (
    name, kind, col, td, vt, vfunc_count))
sa("vfuncs=%s" % ",".join(h8(x) for x in vfuncs))
sa("")
sa("## Exact 40-byte dump vt-16..vt+23")
sa("")
sa("| offset | VA | section | file offset | byte |")
sa("|---:|---|---|---|---|")
for r in byte_recs:
    sa("| %+d | %08X | %s | %s | %02X |" % (
        r["i"] - 16, r["va"], r["sec"],
        ("%08X" % r["fo"]) if r["fo"] is not None else "UNMAPPED",
        r["b"] if r["b"] is not None else 0))
sa("")
sa("Hexdump:")
sa("")
for base in range(0, 40, 16):
    chunk = byte_recs[base:base + 16]
    sa("%08X  %s" % (chunk[0]["va"], " ".join(("%02X" % r["b"]) if r["b"] is not None else "??" for r in chunk)))
sa("")
sa("Dword values:")
sa("")
sa("| offset | VA | value |")
sa("|---:|---|---|")
for off in range(-16, 21, 4):
    sa("| %+d | %08X | %s |" % (off, vt + off, h8(dwords[off]) if dwords[off] is not None else "UNMAPPED"))
sa("")
sa("## Offset match tables")
sa("")
sa("| label | offset | expected | actual | match |")
sa("|---|---:|---|---|---|")
for label, val in (("col_va", col), ("type_descriptor_va", td)):
    for off in META_OFFSETS:
        sa("| %s | vt%+d | %08X | %s | %s |" % (
            label, off, val, h8(dwords[off]) if dwords[off] is not None else "UNMAPPED",
            dwords[off] == val))
sa("")
sa("| vfunc | expected | vt+0 | vt+4 | vt+8 | vt+12 | vt+16 | diagonal match |")
sa("|---|---|---|---|---|---|---|---|")
for i, f in enumerate(vfuncs):
    sa("| vfunc[%d] | %08X | %s | %s | %s | %s | %s | %s |" % (
        i, f,
        h8(dwords[0]), h8(dwords[4]), h8(dwords[8]), h8(dwords[12]), h8(dwords[16]),
        dwords[FUNC_SLOTS[i]] == f))
sa("")
sa("funcs_ok=%s col_at_minus8=%s td_at_minus4=%s" % (funcs_ok, dwords[-8] == col, dwords[-4] == td))
sa("")
sa("## Xrefs")
sa("")
sa("Rule: operand text only, exact hex literal token equality with the target VA. strict=1 means one distinct token and no displacement. vfunc[1]..vfunc[4] share one address so their rows repeat.")
sa("")
sa("seven_target_total=%d" % xref_total)
sa("")
sa("| target label | VA | count |")
sa("|---|---|---|")
for label, tv in all_targets:
    sa("| %s | %08X | %d |" % (label, tv, len(xrefs[label])))
sa("")
for label, tv in all_targets:
    sa("### %s target=%08X count=%d" % (label, tv, len(xrefs[label])))
    sa("")
    sa("| addr | bytes | mnemonic | operands | strict |")
    sa("|---|---|---|---|---|")
    for r in xrefs[label]:
        sa("| %s | %s | %s | %s | %d |" % (
            r["addr"], r["bytes"], r["mnemonic"], r["operands"], 1 if r["strict"] else 0))
    sa("")
sa("## Controls")
sa("")
sa("fake BlitterFake key present=%s (must be absent): %s" % ("BlitterFake" in classes, fake_key_absent))
sa("fake col %08X unmatched at all tested offsets: %s" % (FAKE_COL, fake_col_unmatched))
sa("fake td %08X unmatched at all tested offsets: %s" % (FAKE_TD, fake_td_unmatched))
sa("fake threshold: at least %d operand xrefs to vt+24=%08X; actual=%d; unreachable=%s" % (
    FAKE_THRESHOLD, vt + 24, fake_xref_count, fake_threshold_unreachable))
sa("hashes_ok=%s rows_ok=%s sections_ok=%s record_ok=%s fakes_ok=%s all_controls_ok=%s" % (
    hash_control_ok, row_control_ok, sec_control_ok, record_control_ok, fake_controls_ok, controls_ok))
sa("")
sa("## Verdict")
sa("")
sa("VERDICT %s" % verdict)
sa("h1=%s h2=%s h3=%s" % (h1, h2, not h1 and not h2))
with open(SUMMARY, "w", encoding="utf-8", newline="\n") as fh:
    fh.write("\n".join(S) + "\n")

print("VERDICT=" + verdict)
print("RESULT=" + RESULT)
print("SUMMARY=" + SUMMARY)
print("xref_total=%d fake_vt24=%d" % (xref_total, fake_xref_count))
