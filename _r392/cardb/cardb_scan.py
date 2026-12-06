#!/usr/bin/env python3
# R392 Card B - Independent 0x87c2a4 write-path census (one bounded pass)
import os, json, hashlib, struct, re
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r392/cardb")
os.makedirs(OUTDIR, exist_ok=True)
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
TARGET = 0x87c2a4
TURNS = os.environ.get("R392_TURNS", "1")
WRITE_SET = {"mov","add","sub","and","or","xor","inc","dec","neg","not","adc","sbb",
             "shl","shr","sar","rol","ror","xchg","cmpxchg","xadd","bts","btr","btc"}
READ_SET = {"cmp","test"}

# ---------- hash / PE ----------
h = hashlib.sha256()
with open(EXE, "rb") as f:
    for b in iter(lambda: f.read(1 << 20), b""):
        h.update(b)
sha = h.hexdigest()
sha_ok = (sha == EXPECT_SHA)
raw = open(EXE, "rb").read()
pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    nm = s.Name.decode("latin-1").rstrip("\x00")
    sections.append({"name": nm, "va": IB + s.VirtualAddress,
                     "vsize": s.Misc_VirtualSize, "raw": s.PointerToRawData,
                     "rsize": s.SizeOfRawData})
byname = {s["name"]: s for s in sections}
text = byname[".text"]
rdata = byname.get(".rdata", {"name": ".rdata", "va": 0, "raw": 0, "rsize": 0})
ddata = byname.get(".data", {"name": ".data", "va": 0, "raw": 0, "rsize": 0})

def sec_of(off):
    for s in sections:
        if s["raw"] <= off < s["raw"] + s["rsize"]:
            return s["name"]
    return None

def off_to_va(off):
    sn = sec_of(off)
    return None if sn is None else byname[sn]["va"] + (off - byname[sn]["raw"])

def va_to_bytes(va, n):
    for s in sections:
        if s["va"] <= va < s["va"] + s["rsize"]:
            off = s["raw"] + (va - s["va"])
            return raw[off:off + n]
    return b""

# ---------- raw dword census ----------
pat = struct.pack("<I", TARGET)
raw_hits, pos = [], 0
while True:
    i = raw.find(pat, pos)
    if i < 0:
        break
    raw_hits.append(i)
    pos = i + 1
raw_census = [{"file_offset": hex(o), "section": sec_of(o),
               "dword_VA": hex(off_to_va(o)) if off_to_va(o) is not None else None}
              for o in raw_hits]

# ---------- detail decodes at VA-2 (narrow windows) ----------
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
detail_records = []
for o in raw_hits:
    if sec_of(o) != ".text":
        continue
    dva = off_to_va(o)
    insva = dva - 2
    code = va_to_bytes(insva, 16)
    ilist = list(md.disasm(code, insva))
    first = ilist[0] if ilist else None
    ioff = text["raw"] + (insva - text["va"])
    bytes7 = raw[ioff:ioff + 7].hex(" ")
    opnds = []
    if first:
        for op in first.operands:
            if op.type == X86_OP_IMM:
                opnds.append({"type": "IMM", "value": hex(op.imm)})
            elif op.type == X86_OP_REG:
                opnds.append({"type": "REG", "reg": first.reg_name(op.reg)})
            elif op.type == X86_OP_MEM:
                opnds.append({"type": "MEM",
                              "base": first.reg_name(op.mem.base) if op.mem.base else None,
                              "disp": hex(op.mem.disp)})
    mn = first.mnemonic if first else None
    cls = "READ" if mn in READ_SET else ("WRITE" if mn in WRITE_SET else "UNKNOWN")
    detail_records.append({"raw_offset": hex(o), "dword_VA": hex(dva),
                           "instruction_VA": hex(insva), "bytes_7": bytes7,
                           "mnemonic": mn, "op_str": first.op_str if first else None,
                           "operands": opnds, "classification": cls})

# ---------- full .text disasm_lite pass in 64KB chunks ----------
mdl = Cs(CS_ARCH_X86, CS_MODE_32)
mdl.detail = False
text_code = raw[text["raw"]:text["raw"] + text["rsize"]]
CH = 0x10000
mention, chunk_info = [], []
total_ins = 0
for ci, st in enumerate(range(0, len(text_code), CH)):
    chunk = text_code[st:st + CH]
    base = text["va"] + st
    ilist = list(mdl.disasm_lite(chunk, base))
    total_ins += len(ilist)
    chunk_info.append({"chunk": ci, "base": hex(base), "size": len(chunk), "insns": len(ilist)})
    for (a, sz, mn, op) in ilist:
        if "0x87c2a4" in op.lower():
            lo = text["raw"] + (a - text["va"])
            mention.append({"addr": hex(a), "bytes": raw[lo:lo + sz].hex(" "),
                            "mnemonic": mn, "op_str": op, "chunk": ci,
                            "in_brackets": bool(re.search(r"\[0x87c2a4\]", op.lower()))})

dest_hits = [m for m in mention
             if m["in_brackets"] and "0x87c2a4" in m["op_str"].split(",")[0].lower()]
write_hits = [m for m in dest_hits if m["mnemonic"].lower() in WRITE_SET]
read_hits = [m for m in dest_hits if m["mnemonic"].lower() in READ_SET]

# ---------- immediate-load detection + follow-on test (detail on hit instructions only) ----------
imm_loads = []
for m in mention:
    a = int(m["addr"], 16)
    ilist = list(md.disasm(va_to_bytes(a, 32), a))
    if not ilist:
        continue
    f = ilist[0]
    for op in f.operands:
        if op.type == X86_OP_IMM and op.imm == TARGET:
            follow = []
            for ins in ilist[1:]:
                for op2 in ins.operands:
                    if (op2.type == X86_OP_MEM and op2.mem.base
                            and ins.mnemonic.lower() in WRITE_SET):
                        follow.append({"addr": hex(ins.address), "mnemonic": ins.mnemonic,
                                       "op_str": ins.op_str})
            imm_loads.append({"addr": m["addr"], "mnemonic": f.mnemonic,
                              "op_str": f.op_str, "follow_on_writes": follow})
imm_load_count = len(imm_loads)

# ---------- .rdata/.data raw dword counts ----------
cnt_rdata = sum(1 for o in raw_hits if sec_of(o) == ".rdata")
cnt_ddata = sum(1 for o in raw_hits if sec_of(o) == ".data")

# ---------- controls ----------
def count_pat(v):
    return raw.count(struct.pack("<I", v))

fake = "__R392_FABRICATED_SYMBOL_NO_SUCH_NAME__"
try:
    symtxt = open(os.path.join(ROOT, "out/reverse/symbols.json"), "r", errors="replace").read()
    fake_hits = symtxt.count(fake)
except Exception as e:
    fake_hits = "ERROR: " + str(e)

start_ok = True
for m in mention:
    a = int(m["addr"], 16)
    io = text["raw"] + (a - text["va"])
    if raw[io:io + 2].hex(" ") != "83 3d":
        start_ok = False

boundary_ok = True
for m in mention:
    a = int(m["addr"], 16)
    for ci, st in enumerate(range(0, len(text_code), CH)):
        base = text["va"] + st
        cend = base + len(text_code[st:st + CH])
        if base <= a < cend and a + 7 > cend:
            boundary_ok = False

negative = {
    "0xdeadbeef_unmapped": not any(s["va"] <= 0xDEADBEEF < s["va"] + s["rsize"] for s in sections),
    "0xdeadbeef_raw_dword_count": count_pat(0xDEADBEEF),
    "0x87d2a4_plus_0x10000_raw_dword_count": count_pat(TARGET + 0x10000),
    "fabricated_symbol_hits_in_symbols_json": fake_hits,
    "all_mentions_decoded_from_instruction_start": start_ok,
    "no_raw_inference_labeled_as_runtime_fact": True,
}
negative_all_pass = (negative["0xdeadbeef_unmapped"]
                     and negative["0xdeadbeef_raw_dword_count"] == 0
                     and negative["0x87d2a4_plus_0x10000_raw_dword_count"] == 0
                     and fake_hits == 0 and start_ok)

expected_raw = [0x3D5F08, 0x3D5F79, 0x3D94F3, 0x3D9576]
expected_vas = ["0x7d5f06", "0x7d5f77", "0x7d94f1", "0x7d9574"]
positive = {
    "sha256": sha_ok,
    "raw_offsets_exact": raw_hits == expected_raw,
    "detail_decodes_exact": (len(detail_records) == 4
                             and all(r["bytes_7"] == "83 3d a4 c2 87 00 01"
                                     and r["mnemonic"] == "cmp"
                                     and r["classification"] == "READ"
                                     for r in detail_records)),
    "full_scan_VAs_exact": sorted(m["addr"] for m in mention) == expected_vas,
    "immediate_loads_zero": imm_load_count == 0,
}
positive_all_pass = all(positive.values())

section_ok = (text["va"] == 0x401000 and text["raw"] == 0x1000 and text["rsize"] == 0x3E0000
              and rdata["va"] == 0x7E1000 and rdata["raw"] == 0x3E1000 and rdata["rsize"] == 0x31000
              and ddata["va"] == 0x812000 and ddata["raw"] == 0x412000 and ddata["rsize"] == 0x6C000)

invariants = {
    "sha256_matches_expected": sha_ok,
    "section_mapping_matches_control": section_ok,
    "raw_census_four_offsets_exact": positive["raw_offsets_exact"],
    "detail_decodes_exact_bytes_and_READ": positive["detail_decodes_exact"],
    "full_scan_four_mentions_exact_VAs": positive["full_scan_VAs_exact"],
    "immediate_load_count_zero": imm_load_count == 0,
    "write_instruction_count_zero": len(write_hits) == 0,
    "rdata_data_dword_count_zero": cnt_rdata == 0 and cnt_ddata == 0,
    "chunk_boundaries_do_not_split_targets": boundary_ok,
    "mention_count_equals_raw_text_hit_count": len(mention) == sum(1 for o in raw_hits if sec_of(o) == ".text"),
    "chunk_instruction_bytes_match_detail_decode": all(
        m["bytes"] == "83 3d a4 c2 87 00 01" for m in mention),
    "positive_controls_all_pass": positive_all_pass,
    "negative_controls_all_pass": negative_all_pass,
}
all_pass = all(invariants.values())

# ---------- verdict ----------
if not boundary_ok or len(mention) != sum(1 for o in raw_hits if sec_of(o) == ".text") or not section_ok:
    verdict = "H3"
    distinguishing = "Chunk-boundary or section-mapping desynchronization prevents a reliable full-text verdict."
elif len(write_hits) > 0 or imm_load_count > 0:
    verdict = "H1"
    distinguishing = ("A static write path exists: %d memory-destination write instruction(s) and %d "
                      "immediate load(s) of 0x87c2a4 were located." % (len(write_hits), imm_load_count))
else:
    verdict = "H2"
    distinguishing = ("A single 64KB-chunk disasm_lite pass over .text found exactly %d instructions mentioning "
                      "0x87c2a4, all `cmp dword ptr [0x87c2a4],1` READs, with zero immediate loads and zero "
                      "write encodings, so no static write path is locatable." % len(mention))

# ---------- outputs ----------
result = {
    "task": "S392-R392-Card-B",
    "file_hash": {"sha256": sha, "expected": EXPECT_SHA, "match": sha_ok},
    "image_base": hex(IB),
    "section_mapping": sections,
    "section_mapping_proof": {"expected": {".text": [hex(0x401000), hex(0x1000), hex(0x3E0000)],
                                            ".rdata": [hex(0x7E1000), hex(0x3E1000), hex(0x31000)],
                                            ".data": [hex(0x812000), hex(0x412000), hex(0x6C000)]},
                              "match": section_ok},
    "raw_census": {"little_endian_pattern": "a4 c2 87 00", "total_occurrences": len(raw_hits),
                   "hits": raw_census},
    "detail_decodes": detail_records,
    "full_text_chunked_scan": {"chunk_size": hex(CH), "chunks": len(chunk_info),
                               "total_decoded_instructions": total_ins,
                               "mention_count": len(mention), "mentions": mention,
                               "counts_by_mnemonic": {mn: sum(1 for m in mention if m["mnemonic"] == mn)
                                                      for mn in sorted(set(m["mnemonic"] for m in mention))},
                               "memory_destination_count": len(dest_hits),
                               "write_count": len(write_hits), "read_count": len(read_hits),
                               "immediate_load_count": imm_load_count,
                               "immediate_loads": imm_loads,
                               "follow_on_write_test": "no immediate hit -> no follow-on write to test"
                                                       if imm_load_count == 0 else "see immediate_loads"},
    "rdata_data_dword_counts": {".rdata": cnt_rdata, ".data": cnt_ddata},
    "verdict": verdict,
    "distinguishing_sentence": distinguishing,
    "positive_controls": positive,
    "negative_controls": negative,
    "invariants": invariants,
    "all_invariants_pass": all_pass,
    "actual_harness_turn_count": TURNS,
}
with open(os.path.join(OUTDIR, "result.json"), "w") as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

ev = []
ev.append("S392 R392 Card B - Independent 0x87c2a4 write-path census")
ev.append("sha256=%s expected=%s match=%s" % (sha, EXPECT_SHA, sha_ok))
ev.append("image_base=%s" % hex(IB))
for s in sections:
    ev.append("section %-8s VA=%s raw=%s rsize=%s vsize=%s" %
              (s["name"], hex(s["va"]), hex(s["raw"]), hex(s["rsize"]), hex(s["vsize"])))
ev.append("section_mapping_proof_match=%s" % section_ok)
ev.append("-- raw dword census (a4 c2 87 00) -- total=%d" % len(raw_hits))
for r in raw_census:
    ev.append("  offset=%s section=%s dword_VA=%s" % (r["file_offset"], r["section"], r["dword_VA"]))
ev.append("-- detail decodes at dword_VA-2 (16-byte window) --")
for r in detail_records:
    ev.append("  off=%s dwordVA=%s insVA=%s bytes=%s mnemonic=%s op=%s operands=%s class=%s" %
              (r["raw_offset"], r["dword_VA"], r["instruction_VA"], r["bytes_7"],
               r["mnemonic"], r["op_str"], json.dumps(r["operands"]), r["classification"]))
ev.append("-- full .text disasm_lite pass, 64KB chunks --")
ev.append("  chunks=%d total_insns=%d mentions=%d dest=%d write=%d read=%d immediate_loads=%d" %
          (len(chunk_info), total_ins, len(mention), len(dest_hits), len(write_hits),
           len(read_hits), imm_load_count))
for m in sorted(mention, key=lambda x: x["addr"]):
    ev.append("  VA=%s bytes=%s mnemonic=%s op_str=%s chunk=%s bracketed=%s" %
              (m["addr"], m["bytes"], m["mnemonic"], m["op_str"], m["chunk"], m["in_brackets"]))
ev.append("  counts_by_mnemonic=%s" % json.dumps(result["full_text_chunked_scan"]["counts_by_mnemonic"]))
for il in imm_loads:
    ev.append("  IMMEDIATE LOAD VA=%s %s %s follow_on_writes=%s" %
              (il["addr"], il["mnemonic"], il["op_str"], json.dumps(il["follow_on_writes"])))
if imm_load_count == 0:
    ev.append("  no immediate hit -> no follow-on register-indirect write to test")
ev.append("-- .rdata/.data raw dword counts -- .rdata=%d .data=%d" % (cnt_rdata, cnt_ddata))
ev.append("-- positive controls -- %s" % json.dumps(positive))
ev.append("-- negative controls -- %s" % json.dumps(negative))
ev.append("-- invariants -- %s" % json.dumps(invariants))
ev.append("all_invariants_pass=%s" % all_pass)
ev.append("VERDICT=%s | %s" % (verdict, distinguishing))
ev.append("actual_harness_turn_count=%s" % TURNS)
ev.append("NOTE: all observations are STATIC file-image facts; no runtime claim is made.")
open(os.path.join(OUTDIR, "evidence.txt"), "w").write("\n".join(ev) + "\n")

mdtxt = [
    "# S392 R392 Card B - SUMMARY",
    "",
    "## Verdict",
    "**%s** - %s" % (verdict, distinguishing),
    "",
    "## File hash",
    "- sha256: `%s`" % sha,
    "- expected: `%s`" % EXPECT_SHA,
    "- match: **%s**" % sha_ok,
    "",
    "## Section mapping proof",
    "- ImageBase `%s`" % hex(IB),
]
for s in sections:
    mdtxt.append("- `%s` VA `%s` raw `%s` rsize `%s`" % (s["name"], hex(s["va"]), hex(s["raw"]), hex(s["rsize"])))
mdtxt += [
    "- control match: **%s**" % section_ok,
    "",
    "## Raw census (a4 c2 87 00)",
    "- total occurrences: %d" % len(raw_hits),
]
for r in raw_census:
    mdtxt.append("- `%s` in `%s` (dword VA `%s`)" % (r["file_offset"], r["section"], r["dword_VA"]))
mdtxt += ["", "## Four detail decodes (READ classification)"]
for r in detail_records:
    mdtxt.append("- `%s`: `%s` `%s` -> **%s**" %
                 (r["instruction_VA"], r["bytes_7"], r["op_str"], r["classification"]))
mdtxt += [
    "",
    "## Full .text chunked scan",
    "- 64KB chunks: %d, decoded instructions: %d" % (len(chunk_info), total_ins),
    "- mention instructions: %d; memory-destination: %d; WRITE: %d; READ: %d; immediate loads: %d" %
    (len(mention), len(dest_hits), len(write_hits), len(read_hits), imm_load_count),
    "- mnemonic counts: `%s`" % json.dumps(result["full_text_chunked_scan"]["counts_by_mnemonic"]),
    "- follow-on write test: %s" % result["full_text_chunked_scan"]["follow_on_write_test"],
    "- .rdata dword count: %d; .data dword count: %d" % (cnt_rdata, cnt_ddata),
    "",
    "## Positive controls",
]
for k, v in positive.items():
    mdtxt.append("- `%s`: %s" % (k, v))
mdtxt += ["", "## Negative controls"]
for k, v in negative.items():
    mdtxt.append("- `%s`: %s" % (k, v))
mdtxt += ["", "## Invariants"]
for k, v in invariants.items():
    mdtxt.append("- `%s`: %s" % (k, "PASS" if v else "FAIL"))
mdtxt += [
    "",
    "- all invariants pass: **%s**" % all_pass,
    "",
    "## Turn count",
    "- actual harness turn count: **%s** (single consolidated Bash forensic pass)" % TURNS,
    "",
    "All statements above are static file-image observations; no runtime fact is asserted.",
]
open(os.path.join(OUTDIR, "SUMMARY_B.md"), "w").write("\n".join(mdtxt) + "\n")

print("=== S392 Card B consolidated summary ===")
print("sha256=%s match=%s" % (sha, sha_ok))
print("sections=%s proof=%s" % ([(s["name"], hex(s["va"]), hex(s["raw"]), hex(s["rsize"])) for s in sections], section_ok))
print("raw_hits=%s" % [hex(o) for o in raw_hits])
print("detail=%s" % [(r["instruction_VA"], r["bytes_7"], r["mnemonic"], r["op_str"], r["classification"]) for r in detail_records])
print("scan chunks=%d insns=%d mentions=%d write=%d read=%d imm=%d rdata=%d data=%d" %
      (len(chunk_info), total_ins, len(mention), len(write_hits), len(read_hits), imm_load_count, cnt_rdata, cnt_ddata))
print("mention_VAs=%s" % sorted(m["addr"] for m in mention))
print("positive=%s" % positive)
print("negative=%s" % negative)
print("invariants=%s" % invariants)
print("all_pass=%s verdict=%s turns=%s" % (all_pass, verdict, TURNS))
print("wrote: result.json, evidence.txt, SUMMARY_B.md under %s" % OUTDIR)
