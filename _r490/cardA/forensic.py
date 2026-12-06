#!/usr/bin/env python3
# R490 Card A - 80 rounds requested.
# Consolidated static forensic run for cross-function installer-base dataflow.
# Writes only forensic.py, evidence.json and summary.md inside _r490/cardA.

import hashlib
import json
import re
import struct
import sys
from pathlib import Path

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_INVALID

ROUND_REQUEST = 80
CHUNK_SIZE = 0x10000
OVERLAP = 15
CHUNK_STEP = CHUNK_SIZE - OVERLAP
CLUSTER_DISTANCE = 16
DETAIL_WINDOW = 96
FORWARD_INSN_CAP = 80
BACKWARD_SEARCH = 0x1000

TARGETS = (0x7E8B38, 0x7E8B1C)
T32, T25 = TARGETS
PATTERNS = {
    T32: struct.pack("<I", T32),
    T25: struct.pack("<I", T25),
}
DEADBEEF = struct.pack("<I", 0xDEADBEEF)

BASELINE_SITES = [
    {"writer_va": 0x4D088D, "base": "esi"},
    {"writer_va": 0x4D0909, "base": "esi"},
    {"writer_va": 0x4D0A06, "base": "esi"},
    {"writer_va": 0x4D0CB2, "base": "esi"},
    {"writer_va": 0x4D0FA5, "base": "edi"},
    {"writer_va": 0x4D140E, "base": "esi"},
    {"writer_va": 0x4D1663, "base": "edi"},
    {"writer_va": 0x4D255C, "base": "edi"},
]
BASELINE_WRITER_VAS = {s["writer_va"] for s in BASELINE_SITES}
BASELINE_BASE_BY_VA = {s["writer_va"]: s["base"] for s in BASELINE_SITES}
BASELINE_BASE_REGS = set(BASELINE_BASE_BY_VA.values())

OUTDIR = Path(__file__).resolve().parent
ROOT = OUTDIR.parents[1]
EXE = ROOT / "ra2bench" / "gamemd.exe"
EVIDENCE_PATH = OUTDIR / "evidence.json"
SUMMARY_PATH = OUTDIR / "summary.md"

TESTS = []


def hx(v):
    return None if v is None else hex(v)


def add_test(name, ok, detail):
    TESTS.append({"name": name, "ok": bool(ok), "detail": detail})
    return bool(ok)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def find_all(data, needle):
    out = []
    pos = 0
    while True:
        idx = data.find(needle, pos)
        if idx < 0:
            return out
        out.append(idx)
        pos = idx + 1


def reg_name(insn, reg):
    if reg in (None, X86_REG_INVALID):
        return None
    try:
        return insn.reg_name(reg)
    except Exception:
        return None


def is_ret(insn):
    m = insn.mnemonic.lower()
    return m.startswith("ret") or m.startswith("iret")


WRITE_MNEMONICS = {
    "mov", "movzx", "movsx", "movsxd", "add", "sub", "and", "or", "xor",
    "inc", "dec", "shl", "shr", "sar", "adc", "sbb", "neg", "not", "rol",
    "ror", "xchg", "bts", "btr", "btc", "imul",
}


def annotate_insn(insn):
    rec = {
        "va": hx(insn.address),
        "bytes": insn.bytes.hex(),
        "size": insn.size,
        "mnemonic": insn.mnemonic,
        "op_str": insn.op_str,
        "text": (insn.mnemonic + (" " + insn.op_str if insn.op_str else "")).strip(),
        "mem_dest": False,
        "immediate_dword_write": False,
        "reg_const_move": False,
        "base_reg": None,
        "disp": None,
        "dest_size": None,
        "imm": None,
        "source": None,
        "is_target_const": False,
    }
    ops = insn.operands
    if not ops:
        return rec

    op0 = ops[0]
    if op0.type == X86_OP_MEM and insn.mnemonic.lower() in WRITE_MNEMONICS:
        rec["mem_dest"] = True
        rec["base_reg"] = reg_name(insn, op0.mem.base)
        rec["index_reg"] = reg_name(insn, op0.mem.index)
        rec["disp"] = int(op0.mem.disp)
        rec["dest_size"] = int(op0.size) if op0.size else None
        if len(ops) >= 2:
            op1 = ops[1]
            if op1.type == X86_OP_IMM:
                rec["source"] = "imm:" + hex(op1.imm & 0xFFFFFFFF)
            elif op1.type == X86_OP_REG:
                rec["source"] = "reg:" + str(reg_name(insn, op1.reg))
            elif op1.type == X86_OP_MEM:
                rec["source"] = "mem"
            else:
                rec["source"] = "other"
        else:
            rec["source"] = "implicit"
        if (
            len(ops) >= 2
            and op1.type == X86_OP_IMM
            and (op0.size == 4 or insn.mnemonic.lower() in {"mov", "add", "sub", "and", "or", "xor"})
        ):
            rec["immediate_dword_write"] = True
            rec["imm"] = int(op1.imm & 0xFFFFFFFF)
            rec["is_target_const"] = rec["imm"] in TARGETS

    if (
        insn.mnemonic.lower() == "mov"
        and len(ops) == 2
        and ops[0].type == X86_OP_REG
        and ops[1].type == X86_OP_IMM
        and (ops[1].imm & 0xFFFFFFFF) in TARGETS
    ):
        rec["reg_const_move"] = True
        rec["base_reg"] = reg_name(insn, ops[0].reg)
        rec["disp"] = None
        rec["imm"] = int(ops[1].imm & 0xFFFFFFFF)
        rec["is_target_const"] = True
        rec["source"] = "imm:" + hex(rec["imm"])
    return rec


def insn_covers(insn, va):
    return insn.address <= va < insn.address + insn.size


def adjacent_from_records(records):
    by_base = {}
    for rec in records:
        if (
            rec.get("immediate_dword_write")
            and rec.get("is_target_const")
            and rec.get("base_reg")
            and rec.get("disp") in (0, 4)
        ):
            by_base.setdefault(rec["base_reg"], []).append((rec["disp"], rec["imm"], rec["va"]))
    matches = []
    for base, items in sorted(by_base.items()):
        p0 = [x for x in items if x[0] == 0 and x[1] == T32]
        p4 = [x for x in items if x[0] == 4 and x[1] == T25]
        if p0 and p4:
            matches.append({
                "base_reg": base,
                "disp0_va": p0[0][2],
                "disp4_va": p4[0][2],
            })
    return matches


# -------------------------------------------------------------------------
# PE and file identity
# -------------------------------------------------------------------------
sha = sha256_file(EXE)
data = EXE.read_bytes()
file_size = len(data)

pe = pefile.PE(str(EXE), fast_load=True)
image_base = int(pe.OPTIONAL_HEADER.ImageBase)
sections = []
for sec in pe.sections:
    name = sec.Name.split(b"\0", 1)[0].decode("ascii", "replace")
    sections.append({
        "name": name,
        "virtual_address": int(sec.VirtualAddress),
        "virtual_size": int(sec.Misc_VirtualSize),
        "raw_size": int(sec.SizeOfRawData),
        "raw_pointer": int(sec.PointerToRawData),
        "characteristics": hex(int(sec.Characteristics)),
    })


def section_by_raw(off):
    for sec in sections:
        if sec["raw_pointer"] <= off < sec["raw_pointer"] + sec["raw_size"]:
            return sec
    return None


def section_by_va(va):
    rva = va - image_base
    for sec in sections:
        span = max(sec["virtual_size"], sec["raw_size"])
        if sec["virtual_address"] <= rva < sec["virtual_address"] + span:
            off = sec["raw_pointer"] + (rva - sec["virtual_address"])
            if off < sec["raw_pointer"] + sec["raw_size"] and off < file_size:
                return sec, off
    return None, None


def raw_to_va(off):
    sec = section_by_raw(off)
    if sec is None:
        return None
    return image_base + sec["virtual_address"] + (off - sec["raw_pointer"])


def va_to_raw(va):
    sec, off = section_by_va(va)
    return (sec, off) if sec is not None else (None, None)


text_sec = next((s for s in sections if s["name"] == ".text"), None)
add_test("sha256_independent", sha == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476", sha)
add_test("image_base_0x400000", image_base == 0x400000, hx(image_base))
add_test("text_section_present", text_sec is not None, text_sec["name"] if text_sec else None)

pe_evidence = {
    "path": str(EXE),
    "sha256": sha,
    "size": file_size,
    "image_base": hx(image_base),
    "section_table": sections,
    "text_va_range": [hx(image_base + text_sec["virtual_address"]), hx(image_base + text_sec["virtual_address"] + max(text_sec["virtual_size"], text_sec["raw_size"]))] if text_sec else None,
    "text_raw_range": [hx(text_sec["raw_pointer"]), hx(text_sec["raw_pointer"] + text_sec["raw_size"])] if text_sec else None,
    "va_to_raw_baseline": [],
}

# -------------------------------------------------------------------------
# Raw dword scan and R489 baseline verification
# -------------------------------------------------------------------------
raw_scan = {}
raw_offsets_by_const = {}
for const, pat in PATTERNS.items():
    offsets = find_all(data, pat)
    raw_offsets_by_const[const] = offsets
    occurrences = []
    for off in offsets:
        sec = section_by_raw(off)
        va = raw_to_va(off)
        occurrences.append({
            "file_offset": hx(off),
            "va": hx(va),
            "section": sec["name"] if sec else None,
            "in_text": bool(sec and sec["name"] == ".text"),
        })
    raw_scan[hex(const)] = {
        "pattern_hex": pat.hex(),
        "count": len(offsets),
        "offsets": [hx(x) for x in offsets],
        "occurrences": occurrences,
    }

baseline_verification = []
for site in BASELINE_SITES:
    wva = site["writer_va"]
    sec, wraw = va_to_raw(wva)
    expected = {
        hex(T32): hx(wraw + 2) if wraw is not None else None,
        hex(T25): hx(wraw + 9) if wraw is not None else None,
    }
    observed = {
        hex(T32): hex(raw_offsets_by_const[T32][raw_offsets_by_const[T32].index(wraw + 2)]) if wraw is not None and (wraw + 2) in raw_offsets_by_const[T32] else None,
        hex(T25): hex(raw_offsets_by_const[T25][raw_offsets_by_const[T25].index(wraw + 9)]) if wraw is not None and (wraw + 9) in raw_offsets_by_const[T25] else None,
    }
    ok = expected == observed and sec is not None and sec["name"] == ".text"
    baseline_verification.append({
        "writer_va": hx(wva),
        "baseline_base": site["base"],
        "writer_file_offset": hx(wraw),
        "expected_raw_offsets": expected,
        "observed_raw_offsets": observed,
        "ok": ok,
    })
    pe_evidence["va_to_raw_baseline"].append({
        "va": hx(wva),
        "file_offset": hx(wraw),
        "section": sec["name"] if sec else None,
    })

add_test("raw_count_T32_8", len(raw_offsets_by_const[T32]) == 8, len(raw_offsets_by_const[T32]))
add_test("raw_count_T25_8", len(raw_offsets_by_const[T25]) == 8, len(raw_offsets_by_const[T25]))
add_test("baseline_eight_sites_verified", all(x["ok"] for x in baseline_verification), sum(1 for x in baseline_verification if x["ok"]))

# -------------------------------------------------------------------------
# Full .text lite scan, <= 64 KB per disassembly window
# -------------------------------------------------------------------------
text_raw_start = text_sec["raw_pointer"]
text_scan_size = min(text_sec["raw_size"], file_size - text_raw_start)
text_va_start = image_base + text_sec["virtual_address"]

md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
lite_hits = []
hit_seen = set()
chunk_records = []
decode_gaps = []

window_idx = 0
for rel in range(0, text_scan_size, CHUNK_STEP):
    start_raw = text_raw_start + rel
    end_raw = min(text_raw_start + text_scan_size, start_raw + CHUNK_SIZE)
    buf = data[start_raw:end_raw]
    start_va = text_va_start + rel
    chunk_rec = {
        "window_index": window_idx,
        "raw_start": hx(start_raw),
        "raw_end": hx(end_raw),
        "va_start": hx(start_va),
        "va_end": hx(start_va + len(buf)),
        "length": len(buf),
        "instructions": 0,
        "hits": 0,
    }
    pos = 0
    while pos < len(buf):
        decoded = 0
        last_pos = pos
        for insn in md_lite.disasm(buf[pos:], start_va + pos):
            decoded += 1
            size = insn.size
            last_pos = (insn.address - start_va) + size
            ib = data[start_raw + (insn.address - start_va):start_raw + (insn.address - start_va) + size]
            found = []
            for const, pat in PATTERNS.items():
                p = ib.find(pat)
                while p >= 0:
                    found.append({
                        "constant": hex(const),
                        "byte_offset_in_insn": p,
                        "hit_va": hx(insn.address + p),
                    })
                    p = ib.find(pat, p + 1)
            if found and insn.address not in hit_seen:
                hit_seen.add(insn.address)
                canonical_chunk = (insn.address - text_va_start) // CHUNK_SIZE
                lite_hits.append({
                    "va": hx(insn.address),
                    "instruction": (insn.mnemonic + (" " + insn.op_str if insn.op_str else "")).strip(),
                    "bytes": ib.hex(),
                    "size": size,
                    "section": ".text",
                    "containing_chunk": canonical_chunk,
                    "scan_window_index": window_idx,
                    "scan_window_start_va": hx(start_va),
                    "pattern_hits": found,
                })
            if found:
                chunk_rec["hits"] += 1
        if decoded == 0:
            decode_gaps.append({"window_index": window_idx, "va": hx(start_va + pos), "length": 1, "reason": "invalid_byte"})
            pos += 1
        elif last_pos < len(buf):
            decode_gaps.append({"window_index": window_idx, "va": hx(start_va + last_pos), "length": len(buf) - last_pos, "reason": "decoder_stopped"})
            pos = last_pos
        else:
            break
    chunk_rec["instructions"] = sum(1 for _ in ())  # replaced below from per-window counter
    chunk_records.append(chunk_rec)
    window_idx += 1

# Recount instructions and raw hits per overlapping window without storing all instructions.
# The first pass above already emitted all hits; this second lite pass is bounded to the
# same <=64 KB windows and keeps only counters, so no bulk detail objects are retained.
for rec in chunk_records:
    sva = int(rec["va_start"], 16)
    length = rec["length"]
    start_raw = int(rec["raw_start"], 16)
    n = 0
    h = 0
    pos = 0
    while pos < length:
        decoded = 0
        last_pos = pos
        for insn in md_lite.disasm(data[start_raw + pos:start_raw + length], sva + pos):
            decoded += 1
            n += 1
            last_pos = (insn.address - sva) + insn.size
            ib = data[start_raw + (insn.address - sva):start_raw + (insn.address - sva) + insn.size]
            if any(p in ib for p in PATTERNS.values()):
                h += 1
        if decoded == 0:
            pos += 1
        elif last_pos < length:
            pos = last_pos
        else:
            break
    rec["instructions"] = n
    rec["hits"] = h

lite_hit_vas = [int(x["va"], 16) for x in lite_hits]
covered_raw_hit_vas = set()
for hit in lite_hits:
    for ph in hit["pattern_hits"]:
        covered_raw_hit_vas.add(int(ph["hit_va"], 16))
all_raw_hit_vas = [raw_to_va(off) for off in raw_offsets_by_const[T32] + raw_offsets_by_const[T25]]
uncovered_raw_hit_vas = [hx(v) for v in all_raw_hit_vas if v not in covered_raw_hit_vas]

add_test("lite_scan_chunk_size", all(x["length"] <= CHUNK_SIZE for x in chunk_records), max(x["length"] for x in chunk_records))
add_test("lite_scan_hits_present", len(lite_hits) > 0, len(lite_hits))
add_test("lite_hits_in_text", all(x["section"] == ".text" for x in lite_hits), len(lite_hits))
add_test("raw_hits_covered_by_lite", len(uncovered_raw_hit_vas) == 0, uncovered_raw_hit_vas)

lite_evidence = {
    "chunk_size": CHUNK_SIZE,
    "overlap": OVERLAP,
    "step": CHUNK_STEP,
    "chunks": len(chunk_records),
    "instructions_counted_per_window": sum(x["instructions"] for x in chunk_records),
    "hits_counted_per_window": sum(x["hits"] for x in chunk_records),
    "decode_gaps": decode_gaps[:50],
    "decode_gap_records": len(decode_gaps),
    "unique_instruction_hits": len(lite_hits),
    "hit_instructions": lite_hits,
    "chunk_records": chunk_records,
    "raw_hit_vas_covered_count": len(all_raw_hit_vas) - len(uncovered_raw_hit_vas),
    "raw_hit_vas_not_covered": uncovered_raw_hit_vas,
}

# -------------------------------------------------------------------------
# Candidate clustering and detail=True centered windows
# -------------------------------------------------------------------------
md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True

candidate_entries = []
for const, pat in PATTERNS.items():
    for off in raw_offsets_by_const[const]:
        candidate_entries.append({
            "source": "raw_dword",
            "va": hx(raw_to_va(off)),
            "constant": hex(const),
            "file_offset": hx(off),
        })
for hit in lite_hits:
    candidate_entries.append({
        "source": "lite_instruction",
        "va": hit["va"],
        "constants": sorted({p["constant"] for p in hit["pattern_hits"]}),
        "instruction": hit["instruction"],
    })

candidate_vas = sorted({int(x["va"], 16) for x in candidate_entries if x["va"] is not None})
clusters = []
for va in candidate_vas:
    if clusters and va - clusters[-1]["max_va"] <= CLUSTER_DISTANCE:
        clusters[-1]["vas"].append(va)
        clusters[-1]["max_va"] = va
    else:
        clusters.append({"index": len(clusters), "vas": [va], "max_va": va})
for cluster in clusters:
    vals = sorted(cluster["vas"])
    cluster["center_va"] = vals[len(vals) // 2]
    cluster["candidate_vas"] = [hx(v) for v in vals]

cluster_by_va = {}
for idx, cluster in enumerate(clusters):
    for va in cluster["vas"]:
        cluster_by_va[va] = idx
for entry in candidate_entries:
    entry["cluster_index"] = cluster_by_va.get(int(entry["va"], 16)) if entry["va"] else None

detail_clusters = []
parsed_by_cluster = {}
for cluster in clusters:
    center = cluster["center_va"]
    sec, center_raw = va_to_raw(center)
    item = {
        "cluster_index": cluster["index"],
        "center_va": hx(center),
        "candidate_vas": cluster["candidate_vas"],
        "section": sec["name"] if sec else None,
        "status": "ok",
        "instructions": [],
        "relevant_instructions": [],
        "adjacent_constant_pairs": [],
        "writes_both_same_base_adjacent": False,
    }
    if sec is None or center_raw is None:
        item["status"] = "unmapped_va"
        detail_clusters.append(item)
        parsed_by_cluster[cluster["index"]] = []
        continue
    section_va = image_base + sec["virtual_address"]
    start_va = center - DETAIL_WINDOW // 2
    clamped = False
    if start_va < section_va:
        start_va = section_va
        clamped = True
    start_sec, start_raw = va_to_raw(start_va)
    if start_sec is None or start_raw is None:
        start_sec, start_raw = sec, center_raw
        start_va = center
        clamped = True
    avail = min(DETAIL_WINDOW, start_sec["raw_pointer"] + start_sec["raw_size"] - start_raw)
    window = data[start_raw:start_raw + avail]
    item["window_start_va"] = hx(start_va)
    item["window_end_va"] = hx(start_va + len(window))
    item["window_clamped"] = clamped
    pairs = []
    for insn in md_detail.disasm(window, start_va):
        rec = annotate_insn(insn)
        item["instructions"].append(rec)
        pairs.append((insn, rec))
        if rec["immediate_dword_write"] or rec["reg_const_move"]:
            item["relevant_instructions"].append(rec)
    parsed_by_cluster[cluster["index"]] = pairs
    item["adjacent_constant_pairs"] = adjacent_from_records([r for _, r in pairs])
    item["writes_both_same_base_adjacent"] = bool(item["adjacent_constant_pairs"])
    detail_clusters.append(item)

add_test("candidate_clusters_disassembled", all(x["status"] == "ok" for x in detail_clusters), len(detail_clusters))

# -------------------------------------------------------------------------
# Function-boundary search and forward disassembly for eight installers
# -------------------------------------------------------------------------
PROLOGUE_PATTERNS = [
    ("prologue_movedi_ebp", rb"\x8b\xff\x55\x8b\xec"),
    ("prologue_pushad_ebp", rb"\x60\x55\x8b\xec"),
    ("prologue_ebx_ebp", rb"\x53\x55\x8b\xec"),
    ("prologue_esi_ebp", rb"\x56\x55\x8b\xec"),
    ("prologue_edi_ebp", rb"\x57\x55\x8b\xec"),
    ("prologue_ecx_ebp", rb"\x51\x55\x8b\xec"),
    ("prologue_ebx_esi_ebp", rb"\x53\x56\x55\x8b\xec"),
    ("prologue_ebx_edi_ebp", rb"\x53\x57\x55\x8b\xec"),
    ("prologue_esi_edi_ebp", rb"\x56\x57\x55\x8b\xec"),
    ("prologue_ebx_esi_edi_ebp", rb"\x53\x56\x57\x55\x8b\xec"),
    ("prologue_ebp", rb"\x55\x8b\xec"),
    ("prologue_sub_esp", rb"\x83\xec[\x00-\x7f]"),
    ("post_padding_or_ret", rb"(?:\xcc|\x90|\xc2[\x00-\xff]{2}|\xc3)(?=\x8b\x44\x24[\x00-\xff]\x56)"),
    ("post_padding_simple_push", rb"(?:\xcc|\x90|\xc2[\x00-\xff]{2}|\xc3)(?=\x56\x8b\xf1|\x57\x8b\xf9|\x53\x8b\xd9)"),
    ("post_padding_mov_stack_push", rb"(?:\xcc|\x90|\xc2[\x00-\xff]{2}|\xc3)(?=\x8b\x44\x24[\x00-\xff]\x50|\x8b\x44\x24[\x00-\xff]\x51|\x8b\x44\x24[\x00-\xff]\x52|\x8b\x44\x24[\x00-\xff]\x56|\x8b\x44\x24[\x00-\xff]\x57)"),
]

PADDING_PATTERNS = [
    ("int3_padding", rb"\xcc{2,}", "end"),
    ("ret_c3_padding", rb"\xc3(?:\xcc|\x90)+", "end"),
    ("ret_c2_padding", rb"\xc2[\x00-\xff]{2}(?:\xcc|\x90)+", "end"),
]


def boundary_candidates(target_raw):
    search_start = max(text_raw_start, target_raw - BACKWARD_SEARCH)
    buf = data[search_start:target_raw]
    found = {}
    for name, pat in PROLOGUE_PATTERNS:
        for m in re.finditer(pat, buf):
            raw = search_start + (m.end() if name.startswith("post_padding") else m.start())
            va = raw_to_va(raw)
            if va is None:
                continue
            key = va
            rec = found.setdefault(key, {"va": hx(va), "raw": hx(raw), "kinds": [], "patterns": []})
            if name not in rec["kinds"]:
                rec["kinds"].append(name)
            rec["patterns"].append({"kind": name, "bytes": m.group(0).hex(), "at": hx(raw)})
    for name, pat, boundary_at in PADDING_PATTERNS:
        for m in re.finditer(pat, buf):
            raw = search_start + (m.end() if boundary_at == "end" else m.start())
            va = raw_to_va(raw)
            if va is None:
                continue
            rec = found.setdefault(va, {"va": hx(va), "raw": hx(raw), "kinds": [], "patterns": []})
            if name not in rec["kinds"]:
                rec["kinds"].append(name)
            rec["patterns"].append({"kind": name, "bytes": m.group(0).hex(), "padding_end": hx(raw)})
    return sorted(found.values(), key=lambda x: int(x["va"], 16), reverse=True)


def disasm_forward(start_va, cap=FORWARD_INSN_CAP):
    sec, raw = va_to_raw(start_va)
    if sec is None or raw is None:
        return [], "unmapped"
    avail = min(0x600, sec["raw_pointer"] + sec["raw_size"] - raw)
    insns = []
    for insn in md_detail.disasm(data[raw:raw + avail], start_va):
        insns.append(insn)
        if is_ret(insn):
            return insns, "ret"
        if len(insns) >= cap:
            return insns, "cap"
    return insns, "decode_end"


installer_windows = []
function_parsed = {}
for site in BASELINE_SITES:
    wva = site["writer_va"]
    matching_clusters = [c for c in detail_clusters if any(int(v, 16) in range(wva - 8, wva + 16) for v in c["candidate_vas"])]
    cluster_idx = matching_clusters[0]["cluster_index"] if matching_clusters else None
    first_site_raw = va_to_raw(wva)[1]
    t32_immediate_offset = 2 if first_site_raw is not None and (first_site_raw + 2) in raw_offsets_by_const[T32] else 3
    target_vas = sorted({wva, wva + t32_immediate_offset, wva + t32_immediate_offset + 4})
    cands = boundary_candidates(va_to_raw(wva)[1])
    accepted = None
    evaluations = []
    for cand in cands:
        bva = int(cand["va"], 16)
        insns, stop = disasm_forward(bva)
        covered = {hx(va): any(insn_covers(ins, va) for ins in insns) for va in target_vas}
        reached = all(covered.values())
        ev = {
            "boundary_va": cand["va"],
            "kinds": cand["kinds"],
            "instruction_count": len(insns),
            "stopped_by": stop,
            "targets_covered": covered,
            "accepted": reached,
        }
        evaluations.append(ev)
        if reached:
            accepted = (cand, insns, stop, ev)
            break
    if accepted is None:
        cand = cands[0] if cands else {"va": hx(wva), "raw": hx(va_to_raw(wva)[1]), "kinds": [], "patterns": []}
        insns, stop = disasm_forward(int(cand["va"], 16))
        covering = {hx(va): any(insn_covers(ins, va) for ins in insns) for va in target_vas}
        evaluated = {
            "boundary_va": cand["va"],
            "kinds": cand["kinds"],
            "instruction_count": len(insns),
            "stopped_by": stop,
            "targets_covered": covering,
            "accepted": False,
        }
        evaluations.append(evaluated)
        accepted = (cand, insns, stop, evaluated)

    cand, insns, stop, ev = accepted
    pairs = [(insn, annotate_insn(insn)) for insn in insns]
    function_parsed[wva] = pairs
    records = [r for _, r in pairs]
    targeted_records = [r for insn, r in pairs if any(insn_covers(insn, va) for va in target_vas)]
    target_pairs_from_records = adjacent_from_records(targeted_records)
    object_bases = sorted({p["base_reg"] for p in target_pairs_from_records if p["base_reg"]})
    writes_to_base = []
    for base in object_bases:
        for insn, rec in pairs:
            if rec["mem_dest"] and rec["base_reg"] == base:
                writes_to_base.append(rec)
    disp04_imm_writes = [
        r for r in writes_to_base
        if r["immediate_dword_write"] and r["disp"] in (0, 4)
    ]
    only_two = (
        len(disp04_imm_writes) == 2
        and {(r["disp"], r["imm"]) for r in disp04_imm_writes} == {(0, T32), (4, T25)}
    )
    installer_windows.append({
        "baseline_writer_va": hx(wva),
        "baseline_base": site["base"],
        "cluster_index": cluster_idx,
        "target_vas": [hx(v) for v in target_vas],
        "boundary": {
            "va": ev["boundary_va"],
            "kinds": ev["kinds"],
            "patterns": cand.get("patterns", []),
            "accepted": ev["accepted"],
            "candidate_count": len(cands),
            "rejected_candidates": [x for x in evaluations if not x["accepted"]][:12],
        },
        "forward_disassembly": {
            "start_va": hx(int(ev["boundary_va"], 16)),
            "instruction_count": len(insns),
            "stopped_by": stop,
            "first_ret_va": hx(insns[-1].address) if stop == "ret" and insns else None,
            "end_va": hx(insns[-1].address + insns[-1].size) if insns else None,
        },
        "object_base_registers": object_bases,
        "target_adjacent_pairs": target_pairs_from_records,
        "writes_to_object_base": writes_to_base,
        "immediate_dword_writes_to_disp_0_or_4": disp04_imm_writes,
        "table_ptrs_only_immediate_dword_writes_disp_0_or_4": only_two,
        "instructions": [r for _, r in pairs],
    })

add_test("all_eight_boundaries_accepted", all(x["boundary"]["accepted"] for x in installer_windows), sum(1 for x in installer_windows if x["boundary"]["accepted"]))
add_test("all_eight_table_ptrs_only_disp04", all(x["table_ptrs_only_immediate_dword_writes_disp_0_or_4"] for x in installer_windows), sum(1 for x in installer_windows if x["table_ptrs_only_immediate_dword_writes_disp_0_or_4"]))
add_test("observed_bases_match_baseline", all(x["object_base_registers"] == [x["baseline_base"]] for x in installer_windows), [x["object_base_registers"] for x in installer_windows])

# -------------------------------------------------------------------------
# Positive and negative controls
# -------------------------------------------------------------------------
POSITIVE = {0x4D255E: T32, 0x4D2565: T25}
positive_control = []
for va, const in POSITIVE.items():
    found = []
    for wva, pairs in function_parsed.items():
        for insn, rec in pairs:
            if (
                rec["immediate_dword_write"]
                and insn_covers(insn, va)
                and rec["imm"] == const
            ):
                found.append({
                    "installer_writer_va": hx(wva),
                    "write_va": hx(insn.address),
                    "covered_va": hx(va),
                    "instruction": rec["text"],
                    "base_reg": rec["base_reg"],
                    "disp": rec["disp"],
                    "imm": hx(rec["imm"]),
                })
    positive_control.append({
        "expected_va": hx(va),
        "expected_imm": hx(const),
        "observed": found,
        "pass": len(found) > 0,
    })

negative_entries = []
for const, pat in PATTERNS.items():
    for off in raw_offsets_by_const[const]:
        p1 = data[off + 1:off + 5]
        p2 = data[off + 2:off + 6]
        exact = data[off:off + 4]
        negative_entries.append({
            "file_offset": hx(off),
            "va": hx(raw_to_va(off)),
            "expected_constant": hex(const),
            "exact_match": exact == pat,
            "shift_plus1_match": p1 == pat,
            "shift_plus2_match": p2 == pat,
            "deadbeef_at_offset": exact == DEADBEEF,
            "bytes_at_offset": exact.hex(),
            "bytes_plus1": p1.hex(),
            "bytes_plus2": p2.hex(),
        })
deadbeef_whole_file = len(find_all(data, DEADBEEF))
negative_summary = {
    "installer_addresses_checked": len(negative_entries),
    "shift_plus1_matches": sum(1 for x in negative_entries if x["shift_plus1_match"]),
    "shift_plus2_matches": sum(1 for x in negative_entries if x["shift_plus2_match"]),
    "deadbeef_at_installer_offsets": sum(1 for x in negative_entries if x["deadbeef_at_offset"]),
    "deadbeef_whole_file_count": deadbeef_whole_file,
    "entries": negative_entries,
}

add_test("positive_control_0x4d255e", positive_control[0]["pass"], positive_control[0])
add_test("positive_control_0x4d2565", positive_control[1]["pass"], positive_control[1])
add_test("negative_shift_plus1_zero", negative_summary["shift_plus1_matches"] == 0, negative_summary["shift_plus1_matches"])
add_test("negative_shift_plus2_zero", negative_summary["shift_plus2_matches"] == 0, negative_summary["shift_plus2_matches"])
add_test("negative_deadbeef_at_installers_zero", negative_summary["deadbeef_at_installer_offsets"] == 0, negative_summary["deadbeef_at_installer_offsets"])
add_test("negative_deadbeef_whole_file_zero", deadbeef_whole_file == 0, deadbeef_whole_file)

# -------------------------------------------------------------------------
# Verdict
# -------------------------------------------------------------------------
distinct_sites = {}
for cluster in detail_clusters:
    for pair in cluster["adjacent_constant_pairs"]:
        addr = pair["disp0_va"]
        rec = {
            "address": addr,
            "base_reg": pair["base_reg"],
            "disp0_va": pair["disp0_va"],
            "disp4_va": pair["disp4_va"],
            "cluster_index": cluster["cluster_index"],
        }
        distinct_sites[addr] = rec
sites_list = [distinct_sites[k] for k in sorted(distinct_sites)]
site_addrs = {int(x["address"], 16) for x in sites_list}
new_sites = [x for x in sites_list if int(x["address"], 16) not in BASELINE_WRITER_VAS]
base_mismatches = [
    x for x in sites_list
    if int(x["address"], 16) in BASELINE_BASE_BY_VA
    and x["base_reg"] != BASELINE_BASE_BY_VA[int(x["address"], 16)]
]
observed_base_regs = sorted({x["base_reg"] for x in sites_list})
other_base_regs = sorted(set(observed_base_regs) - BASELINE_BASE_REGS)

verdict = {
    "distinct_physical_site_count": len(sites_list),
    "distinct_physical_sites": sites_list,
    "baseline_site_count": len(BASELINE_SITES),
    "new_second_writer_sites": new_sites,
    "new_second_writer_count": len(new_sites),
    "observed_base_registers": observed_base_regs,
    "baseline_base_registers": sorted(BASELINE_BASE_REGS),
    "base_register_mismatches": base_mismatches,
    "uses_base_register_outside_eight_installers": bool(other_base_regs),
    "base_registers_outside_baseline": other_base_regs,
    "installer_only_initialization_supported": len(new_sites) == 0 and not other_base_regs and len(sites_list) == 8,
    "shared_interface_layout_builder_supported_by_second_writer_family": len(new_sites) > 0,
    "undecidable_without_runtime_object_identity": [
        "Whether the eight writer sites initialize one runtime object, eight distinct objects, or several objects of the same class.",
        "Whether later mov reg,[base+0 or +4] loads consume one of these exact objects rather than a different object with an identical adjacent-slot layout.",
        "Whether an object base was allocated or aliased through a helper outside the bounded backward function window.",
    ],
}

add_test("distinct_sites_eight", len(sites_list) == 8, [x["address"] for x in sites_list])
add_test("distinct_sites_equal_baseline", site_addrs == BASELINE_WRITER_VAS, sorted(hx(x) for x in site_addrs ^ BASELINE_WRITER_VAS))
add_test("no_second_writer_family", len(new_sites) == 0, len(new_sites))
add_test("no_other_base_register", not other_base_regs, other_base_regs)

# -------------------------------------------------------------------------
# Emit evidence and human summary
# -------------------------------------------------------------------------
passed = sum(1 for t in TESTS if t["ok"])
evidence = {
    "card": "R490 Card A",
    "rounds_requested": ROUND_REQUEST,
    "role": "execute",
    "family": "hy4",
    "environment": {
        "static_only": True,
        "gamemd_started": False,
        "python_pefile_capstone": True,
        "chunk_size": CHUNK_SIZE,
        "detail_disasm_scope": "individual candidate clusters and installer boundary windows only",
    },
    "pe": pe_evidence,
    "baseline": {
        "source": "R489 Card A/Card B main_recompute",
        "sites": [{"writer_va": hx(s["writer_va"]), "base": s["base"]} for s in BASELINE_SITES],
        "expected_raw_counts": {hex(T32): 8, hex(T25): 8},
        "verification": baseline_verification,
    },
    "raw_dword_scan": raw_scan,
    "text_lite_scan": lite_evidence,
    "candidate_detail": {
        "cluster_distance": CLUSTER_DISTANCE,
        "detail_window_bytes": DETAIL_WINDOW,
        "candidate_entry_count": len(candidate_entries),
        "candidate_unique_va_count": len(candidate_vas),
        "cluster_count": len(clusters),
        "candidate_entries": candidate_entries,
        "clusters": detail_clusters,
    },
    "installer_function_windows": installer_windows,
    "controls": {
        "positive": positive_control,
        "negative": negative_summary,
    },
    "verdict": verdict,
    "self_tests": {
        "total": len(TESTS),
        "passed": passed,
        "failed": len(TESTS) - passed,
        "tests": TESTS,
    },
}
EVIDENCE_PATH.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

lines = []
lines.append("# R490 Card A cross-function installer-base dataflow - 80 rounds requested")
lines.append("")
lines.append("## Identity and mappings")
lines.append("Game exe sha256: " + sha)
lines.append("File size: " + str(file_size))
lines.append("ImageBase: " + hx(image_base))
lines.append("Sections: " + ", ".join(s["name"] + " VA " + hx(image_base + s["virtual_address"]) + " raw " + hx(s["raw_pointer"]) for s in sections))
lines.append("Text VA range measured: " + hx(int(pe_evidence["text_va_range"][0], 16)) + " to " + hx(int(pe_evidence["text_va_range"][1], 16)))
lines.append("Text raw range measured: " + hx(int(pe_evidence["text_raw_range"][0], 16)) + " to " + hx(int(pe_evidence["text_raw_range"][1], 16)))
lines.append("")
lines.append("## R489 baseline and independent raw counts")
lines.append("Baseline installer writer VAs: " + ", ".join(hx(s["writer_va"]) for s in BASELINE_SITES))
lines.append("Baseline base registers by site: " + ", ".join(hx(s["writer_va"]) + " " + s["base"] for s in BASELINE_SITES))
lines.append("Raw count " + hex(T32) + ": " + str(len(raw_offsets_by_const[T32])) + " at " + ", ".join(hx(x) for x in raw_offsets_by_const[T32]))
lines.append("Raw count " + hex(T25) + ": " + str(len(raw_offsets_by_const[T25])) + " at " + ", ".join(hx(x) for x in raw_offsets_by_const[T25]))
lines.append("Baseline sites verified: " + str(sum(1 for x in baseline_verification if x["ok"])) + " of " + str(len(baseline_verification)))
lines.append("")
lines.append("## Full .text lite scan")
lines.append("Chunk size: " + str(CHUNK_SIZE) + " bytes; overlap: " + str(OVERLAP) + " bytes; step: " + str(CHUNK_STEP) + " bytes.")
lines.append("Overlapping windows: " + str(len(chunk_records)))
lines.append("Instruction counts summed over windows: " + str(sum(x["instructions"] for x in chunk_records)))
lines.append("Raw-pattern instruction hits counted over windows: " + str(sum(x["hits"] for x in chunk_records)))
lines.append("Unique instruction sites carrying a target dword in raw bytes: " + str(len(lite_hits)))
for hit in lite_hits:
    lines.append("  " + hit["va"] + " " + hit["instruction"] + " chunk " + str(hit["containing_chunk"]) + " constants " + ", ".join(sorted({p["constant"] for p in hit["pattern_hits"]})))
lines.append("Raw hit VAs covered by lite instructions: " + str(lite_evidence["raw_hit_vas_covered_count"]) + " of " + str(len(all_raw_hit_vas)))
lines.append("Decode gap records: " + str(len(decode_gaps)))
lines.append("")
lines.append("## Detail-window candidates")
lines.append("Candidate entries: " + str(len(candidate_entries)))
lines.append("Unique candidate VAs: " + str(len(candidate_vas)))
lines.append("Clusters after proximity dedupe at " + str(CLUSTER_DISTANCE) + " bytes: " + str(len(clusters)))
for cluster in detail_clusters:
    lines.append("  cluster " + str(cluster["cluster_index"]) + " center " + cluster["center_va"] + " candidates " + ", ".join(cluster["candidate_vas"]) + " both_adjacent " + str(cluster["writes_both_same_base_adjacent"]) + " bases " + ", ".join(p["base_reg"] for p in cluster["adjacent_constant_pairs"]))
lines.append("")
lines.append("## Installer function windows")
for win in installer_windows:
    lines.append("  site " + win["baseline_writer_va"] + " boundary " + win["boundary"]["va"] + " kinds " + ", ".join(win["boundary"]["kinds"]) + " accepted " + str(win["boundary"]["accepted"]) + " insns " + str(win["forward_disassembly"]["instruction_count"]) + " stop " + win["forward_disassembly"]["stopped_by"])
    lines.append("    object_base " + ", ".join(win["object_base_registers"]) + " only_two_disp04 " + str(win["table_ptrs_only_immediate_dword_writes_disp_0_or_4"]))
    lines.append("    writes_to_base " + ", ".join(w["va"] + " " + w["text"] for w in win["writes_to_object_base"]))
lines.append("")
lines.append("## Controls")
for pc in positive_control:
    lines.append("  positive " + pc["expected_va"] + " expect " + pc["expected_imm"] + " pass " + str(pc["pass"]) + " observed " + ", ".join(o["instruction"] for o in pc["observed"]))
lines.append("  negative installer addresses: " + str(negative_summary["installer_addresses_checked"]))
lines.append("  shift_plus1 matches: " + str(negative_summary["shift_plus1_matches"]))
lines.append("  shift_plus2 matches: " + str(negative_summary["shift_plus2_matches"]))
lines.append("  deadbeef at installer offsets: " + str(negative_summary["deadbeef_at_installer_offsets"]))
lines.append("  deadbeef whole file: " + str(negative_summary["deadbeef_whole_file_count"]))
lines.append("")
lines.append("## Verdict")
lines.append("Distinct physical sites writing both constants to adjacent disp 0 and 4: " + str(verdict["distinct_physical_site_count"]))
lines.append("Site addresses: " + ", ".join(x["address"] for x in verdict["distinct_physical_sites"]))
lines.append("Second-writer sites outside the eight installers: " + str(verdict["new_second_writer_count"]))
lines.append("Observed base registers: " + ", ".join(verdict["observed_base_registers"]))
lines.append("Base registers outside the R489 set: " + ", ".join(verdict["base_registers_outside_baseline"]) if verdict["base_registers_outside_baseline"] else "Base registers outside the R489 set: none")
lines.append("Installer-only initialization supported: " + str(verdict["installer_only_initialization_supported"]))
lines.append("Shared interface-layout builder supported by a second writer family: " + str(verdict["shared_interface_layout_builder_supported_by_second_writer_family"]))
for item in verdict["undecidable_without_runtime_object_identity"]:
    lines.append("Undecidable without runtime object identity: " + item)
lines.append("")
lines.append("## Self tests")
lines.append("Total: " + str(evidence["self_tests"]["total"]) + " passed: " + str(passed) + " failed: " + str(len(TESTS) - passed))
for t in TESTS:
    lines.append("  " + t["name"] + ": " + ("PASS" if t["ok"] else "FAIL"))
SUMMARY_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")

print("R490 Card A consolidated run complete")
print("sha256", sha, "size", file_size, "image_base", hx(image_base))
print("raw_counts", hex(T32), len(raw_offsets_by_const[T32]), hex(T25), len(raw_offsets_by_const[T25]))
print("lite_windows", len(chunk_records), "lite_hits", len(lite_hits), "uncovered_raw", len(uncovered_raw_hit_vas))
print("clusters", len(clusters), "detail_ok", sum(1 for x in detail_clusters if x["status"] == "ok"))
print("boundaries_accepted", sum(1 for x in installer_windows if x["boundary"]["accepted"]), "only_two", sum(1 for x in installer_windows if x["table_ptrs_only_immediate_dword_writes_disp_0_or_4"]))
print("positive", [(pc["expected_va"], pc["pass"]) for pc in positive_control])
print("negative", negative_summary["shift_plus1_matches"], negative_summary["shift_plus2_matches"], negative_summary["deadbeef_at_installer_offsets"], negative_summary["deadbeef_whole_file_count"])
print("sites", [x["address"] for x in sites_list], "new", len(new_sites), "bases", observed_base_regs)
print("self_tests", passed, "/", len(TESTS))
print("evidence", str(EVIDENCE_PATH))
print("summary", str(SUMMARY_PATH))
sys.exit(0 if passed == len(TESTS) else 1)
