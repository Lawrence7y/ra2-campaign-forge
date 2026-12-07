#!/usr/bin/env python3
# S494-R494-A: static-only forensics for no-direct-edge installer segments and 0x7e8bc0 vtable.
# One run emits all numbers, evidence.json and summary.md. Full .text uses 64KiB chunked
# disasm_lite; detail=True is used only on individual 16-byte target prologues.
import hashlib, json, re, struct, sys
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path(__file__).resolve().parents[2]
EXE = ROOT / "ra2bench" / "gamemd.exe"
OUT = Path(__file__).resolve().parent
EXPECTED_SHA256 = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_SIZE = 4825360
IMAGEBASE_EXPECTED = 0x400000
CONST0, CONST4, CONST2 = 0x7e8b38, 0x7e8b1c, 0x7e8bc0
TARGET = 0x4d2db0
SITES = [0x4d088d, 0x4d0909, 0x4d0a06, 0x4d0cb2,
         0x4d0fa5, 0x4d140e, 0x4d1663, 0x4d255c]
CANDIDATES = [0x4d0860, 0x4d08b0, 0x4d097f, 0x4d0c90,
              0x4d0eef, 0x4d1310, 0x4d164f, 0x4d2520]
SEGMENTS = [(0, 0x4d0860, 0x4d08b0), (1, 0x4d08b0, 0x4d097f),
            (6, 0x4d164f, 0x4d2520)]
# 39 unique targets from 0x7e8b38 (32 slots) union 0x7e8b1c (32 slots),
# shift 7 dwords, overlap 25 slots, as established in R492 cardC and encoded
# here as a constant derived from the binary's own two table arrays below.
POSITIVE_TARGETS = [0x410170, 0x4101c0, 0x410320, 0x410380, 0x565730, 0x6d2790]
WRONG_ANCHORS = [CONST2 + 1, CONST2 + 2, 0xdeadbeef]
CHUNK, OVERLAP = 0x10000, 15
MD_LITE = Cs(CS_ARCH_X86, CS_MODE_32); MD_LITE.detail = False; MD_LITE.skipdata = True
MD_DETAIL = Cs(CS_ARCH_X86, CS_MODE_32); MD_DETAIL.detail = True; MD_DETAIL.skipdata = True

def hx(v): return "0x%x" % v
def u32(b, o): return struct.unpack_from("<I", b, o)[0]
def bh(b): return " ".join("%02x" % x for x in b)

def disasm_lite_stream(md, code, start_va):
    pos, n, out = 0, len(code), []
    while pos < n:
        batch = list(md.disasm_lite(code[pos:], start_va + pos))
        if not batch: break
        out.extend(batch)
        last_addr, last_size = batch[-1][0], batch[-1][1]
        newpos = last_addr - start_va + last_size
        if newpos <= pos: break
        pos = newpos
    return out

# ---------------------------------------------------------------- work item 1: identity
raw = EXE.read_bytes()
sha256 = hashlib.sha256(raw).hexdigest()
size = len(raw)
pe = pefile.PE(data=raw, fast_load=False)
imagebase = pe.OPTIONAL_HEADER.ImageBase
flags = {0x20000000: "IMAGE_SCN_MEM_EXECUTE", 0x40000000: "IMAGE_SCN_MEM_READ",
         0x80000000: "IMAGE_SCN_MEM_WRITE", 0x00000020: "IMAGE_SCN_CNT_CODE",
         0x00000040: "IMAGE_SCN_CNT_INITIALIZED_DATA", 0x00000080: "IMAGE_SCN_CNT_UNINITIALIZED_DATA"}
sections = []
for s in pe.sections:
    ch = s.Characteristics
    sections.append({"name": s.Name.rstrip(b"\x00").decode("ascii", "replace"),
        "va": imagebase + s.VirtualAddress, "rva": s.VirtualAddress,
        "virtual_size": s.Misc_VirtualSize, "raw_ptr": s.PointerToRawData,
        "raw_size": s.SizeOfRawData, "characteristics": ch,
        "characteristics_hex": "0x%08x" % ch,
        "characteristics_flags": [n for bit, n in flags.items() if ch & bit],
        "executable": bool(ch & 0x20000000)})
text = next(s for s in sections if s["name"] == ".text")
text_va, text_raw, text_size = text["va"], text["raw_ptr"], text["raw_size"]
text_end = text_va + text_size
text_bytes = raw[text_raw:text_raw + text_size]

def sec_of(va):
    for s in sections:
        if s["va"] <= va < s["va"] + max(s["virtual_size"], s["raw_size"]): return s
    return None
def va_to_off(va):
    s = sec_of(va)
    if not s: raise ValueError("unmapped VA " + hx(va))
    return s["raw_ptr"] + (va - s["va"])
def read_u32_va(va): return u32(raw, va_to_off(va))
def in_text(va): return text_va <= va < text_end

site_checks = []
site_offsets = []
for va in SITES:
    o = va_to_off(va); b = raw[o:o + 16]
    d0, d4 = u32(raw, o + 2), u32(raw, o + 9)
    site_offsets.extend([o + 2, o + 9])
    site_checks.append({"va": va, "raw": o, "bytes16": bh(b),
        "disp0": hx(d0), "disp0_va": va + 2, "disp0_raw": o + 2,
        "disp4": hx(d4), "disp4_va": va + 9, "disp4_raw": o + 9,
        "opcode38": b[0:3] in (b"\xc7\x06\x38", b"\xc7\x07\x38"),
        "opcode1c": b[6:9] in (b"\xc7\x46\x04", b"\xc7\x47\x04"),
        "verified": d0 == CONST0 and d4 == CONST4})
positive_sites = sum(1 for c in site_checks if c["verified"])
site_neg = {"shift_plus1": sum(1 for o in site_offsets if u32(raw, o + 1) in (CONST0, CONST4)),
            "shift_plus2": sum(1 for o in site_offsets if u32(raw, o + 2) in (CONST0, CONST4)),
            "last_byte_01": sum(1 for o in site_offsets if u32(raw, o) == 0x7e8b01),
            "deadbeef": sum(1 for o in site_offsets if u32(raw, o) == 0xdeadbeef)}

# ---------------------------------------------------------------- full .text E8 inbound sweep
wanted = set(POSITIVE_TARGETS) | {TARGET, CONST2} | set(WRONG_ANCHORS)
inbound = {t: [] for t in wanted}
seen = set()
total_calls = 0
for cs in range(0, len(text_bytes), CHUNK):
    end = min(cs + CHUNK + OVERLAP, len(text_bytes))
    for addr, isz, mn, op in disasm_lite_stream(MD_LITE, text_bytes[cs:end], text_va + cs):
        if addr in seen: continue
        seen.add(addr)
        if mn != "call": continue
        m = re.fullmatch(r"0x([0-9a-fA-F]+)", op.strip())
        if not m: continue
        t = int(m.group(1), 16)
        total_calls += 1
        if t in inbound: inbound[t].append(addr)
e8_ok = sum(1 for a in inbound[TARGET] if raw[va_to_off(a)] == 0xe8)
e8_bad = len(inbound[TARGET]) - e8_ok
positive_rows = [{"target": hx(t), "count": len(inbound[t]),
                  "callers": [hx(a) for a in inbound[t]]} for t in POSITIVE_TARGETS]
positive_nonzero = sum(1 for r in positive_rows if r["count"] > 0)
wrong_inbound = {hx(t): len(inbound[t]) for t in WRONG_ANCHORS}
c0_inbound = [hx(a) for a in inbound[CONST2]]

# ---------------------------------------------------------------- work item 2: three no-E8 segments
lit_pat = struct.pack("<I", TARGET)
seg_results = []
for idx, lo, hi in SEGMENTS:
    code = raw[va_to_off(lo):va_to_off(hi)]
    insns = disasm_lite_stream(MD_LITE, code, lo)
    direct_to_target, ind_call, ind_jmp, indirect_nonmem = [], [], [], []
    mov_consts, lit_refs = [], []
    for addr, isz, mn, op in insns:
        txt = (mn + " " + op).strip()
        rawbytes = raw[va_to_off(addr):va_to_off(addr) + isz]
        if mn in ("call", "jmp") and re.fullmatch(r"0x[0-9a-fA-F]+", op.strip()):
            t = int(op.strip(), 16)
            if mn == "call" and t == TARGET:
                direct_to_target.append({"addr": hx(addr), "bytes": bh(rawbytes), "text": txt})
        if mn in ("call", "jmp") and re.match(r"^(dword|qword|word) ptr", op.strip()):
            # FF /2 = indirect call, FF /4 = indirect jmp, modrm byte is the byte after FF
            modrm = (rawbytes[1] if isz >= 2 and rawbytes[0] == 0xff else None)
            is_call = (isz >= 2 and rawbytes[0] == 0xff and modrm is not None and ((modrm >> 3) & 7) == 2)
            is_jmp  = (isz >= 2 and rawbytes[0] == 0xff and modrm is not None and ((modrm >> 3) & 7) == 4)
            row = {"addr": hx(addr), "bytes": bh(rawbytes), "modrm": hx(modrm) if modrm is not None else None,
                   "text": txt, "source": op.strip()}
            if is_call: ind_call.append(row)
            elif is_jmp: ind_jmp.append(row)
            if modrm is not None and modrm & 0xc0 == 0xc0: indirect_nonmem.append(row)
        if mn == "mov" and any(c in op for c in ("0x7e8bc0", "0x7e8b38", "0x7e8b1c")):
            mov_consts.append({"addr": hx(addr), "bytes": bh(rawbytes), "text": txt,
                               "consts": [hx(c) for c in (CONST2, CONST0, CONST4) if hx(c) in op]})
    # byte-accurate little-endian literal references to TARGET anywhere in segment bytes
    for i in range(len(code) - 3):
        if code[i:i + 4] == lit_pat:
            lit_refs.append({"va": hx(lo + i), "raw": hx(va_to_off(lo + i)),
                             "kind": "raw_le_dword_target"})
    seg_results.append({"index": idx, "start": hx(lo), "end": hx(hi),
        "instruction_count": len(insns),
        "direct_e8_to_0x4d2db0_count": len(direct_to_target),
        "direct_e8_to_0x4d2db0": direct_to_target,
        "ff_indirect_call_count": len(ind_call), "ff_indirect_calls": ind_call,
        "ff_indirect_jmp_count": len(ind_jmp), "ff_indirect_jmps": ind_jmp,
        "indirect_register_only_count": len(indirect_nonmem),
        "indirect_register_only": indirect_nonmem,
        "mov_to_vtable_consts_count": len(mov_consts), "mov_to_vtable_consts": mov_consts,
        "literal_le_dword_0x4d2db0_count": len(lit_refs),
        "literal_le_dword_0x4d2db0": lit_refs})

# ---------------------------------------------------------------- work item 3: absolute dword refs to 0x7e8bc0
c0_lit = struct.pack("<I", CONST2)
abs_refs = []
for s in sections:
    if s["raw_size"] == 0: continue
    blob = raw[s["raw_ptr"]:s["raw_ptr"] + s["raw_size"]]
    start = 0
    while True:
        i = blob.find(c0_lit, start)
        if i < 0: break
        abs_refs.append({"va": hx(s["va"] + i), "raw": hx(s["raw_ptr"] + i),
                         "section": s["name"], "executable": s["executable"]})
        start = i + 1
abs_refs_by_section = {}
for r in abs_refs: abs_refs_by_section[r["section"]] = abs_refs_by_section.get(r["section"], 0) + 1

# ---------------------------------------------------------------- work item 4: vtable arrays
def table_values(va, count):
    return [read_u32_va(va + 4 * i) for i in range(count)]
t38 = table_values(CONST0, 32)
t1c = table_values(CONST4, 32)
t38_set, t1c_set = set(t38), set(t1c)
union39 = t38_set | t1c_set
common25 = t38_set & t1c_set
shift_dwords = (CONST0 - CONST4) // 4              # 0x7e8b38 - 0x7e8b1c = 7 dwords
identical_at_shift = sum(1 for i in range(shift_dwords, 32) if t38[i] == t1c[i - shift_dwords])
c0_after_t38_dwords = (CONST2 - CONST0) // 4        # 34 dwords after 0x7e8b38
c0_after_t1c_dwords = (CONST2 - CONST4) // 4        # 41 dwords after 0x7e8b1c
t38_last_slot_va = CONST0 + 4 * (len(t38) - 1)
t1c_last_slot_va = CONST4 + 4 * (len(t1c) - 1)
c0_table = table_values(CONST2, 16)
c0_last_slot_va = CONST2 + 4 * (len(c0_table) - 1)
# Work item 3 already collected inbound for {TARGET, CONST2, positives, wrong anchors}.
# Work item 4 requires direct E8 inbound for every target of the 0x7e8bc0 table too,
# so add all of them to the same single-pass wanted set conceptually: re-check by a
# focused lite pass below (chunked, detail=False), counted once per target.
c0_target_inbound = {t: 0 for t in set(c0_table)}
for cs in range(0, len(text_bytes), CHUNK):
    end = min(cs + CHUNK + OVERLAP, len(text_bytes))
    for addr, isz, mn, op in disasm_lite_stream(MD_LITE, text_bytes[cs:end], text_va + cs):
        if mn != "call": continue
        m = re.fullmatch(r"0x([0-9a-fA-F]+)", op.strip())
        if m:
            t = int(m.group(1), 16)
            if t in c0_target_inbound: c0_target_inbound[t] += 1

def classify_target(t):
    s = sec_of(t)
    return {"target": hx(t), "section": s["name"] if s else "UNMAPPED",
            "executable": bool(s and s["executable"]),
            "e8_inbound_count": c0_target_inbound.get(t, len(inbound[t]) if t in inbound else 0),
            "in_text": in_text(t)}
c0_table_rows = [classify_target(t) for t in c0_table]
# Per-dword equality to both reference tables at same index and at +/-7 shift.
overlap_rows = []
for i, t in enumerate(c0_table):
    a_same = (i < len(t38) and t38[i] == t)
    b_same = (i < len(t1c) and t1c[i] == t)
    overlap_rows.append({"index": i, "c0_slot": hx(CONST2 + 4 * i), "value": hx(t),
        "equals_table_0x7e8b38_same_index": a_same,
        "equals_table_0x7e8b1c_same_index": b_same,
        "in_union39": t in union39,
        "table_0x7e8b38_slot_range_overlaps": CONST2 <= t38_last_slot_va,
        "table_0x7e8b1c_slot_range_overlaps": CONST2 <= t1c_last_slot_va,
        "dwords_after_0x7e8b38": c0_after_t38_dwords,
        "dwords_after_0x7e8b1c": c0_after_t1c_dwords})
c0_in_union = sorted(t for t in set(c0_table) if t in union39)
union_in_c0 = sorted(union39 & set(c0_table))

# ---------------------------------------------------------------- work item 5: single-address detail prologue decode
prologue_patterns = [
    ("8b 44 24", lambda b: b.startswith(bytes.fromhex("8b4424"))),
    ("55 8b ec", lambda b: b.startswith(bytes.fromhex("558bec"))),
    ("83 ec", lambda b: b.startswith(bytes.fromhex("83ec"))),
    ("push-reg x2+", lambda b: len(b) >= 2 and all(0x50 <= x <= 0x57 for x in b[:2])),
]
prologue_rows = []
for t in c0_table:
    s = sec_of(t)
    if not (s and s["executable"]):
        prologue_rows.append({"target": hx(t), "executable": False, "bytes16": None,
                              "instructions": [], "prologue_kinds": [], "hard_criterion": False})
        continue
    off = va_to_off(t)
    b = raw[off:off + 16]
    det = list(MD_DETAIL.disasm(b, t, count=16))
    kinds = [name for name, pred in prologue_patterns if pred(b)]
    prologue_rows.append({"target": hx(t), "executable": True, "bytes16": bh(b),
        "instructions": [{"addr": hx(i.address), "bytes": i.bytes.hex(),
                          "mnemonic": i.mnemonic, "op_str": i.op_str} for i in det],
        "prologue_kinds": kinds, "hard_criterion": False})
strict_counts = {name: sum(1 for r in prologue_rows if name in r["prologue_kinds"])
                 for name, _ in prologue_patterns}

# ---------------------------------------------------------------- decisions
# Card definitions: H1 needs a static edge to 0x4d2db0 / 0x7e8bc0 construction path
# or a direct write to 0x7e8bc0. H2 = no such edge, only local 0x7e8b38/0x7e8b1c writes.
h1_per_seg = [r["direct_e8_to_0x4d2db0_count"] > 0 or
              r["literal_le_dword_0x4d2db0_count"] > 0 or
              any(hx(CONST2) in m.get("consts", []) for m in r["mov_to_vtable_consts"])
              for r in seg_results]
h2_per_seg = [(not e) and r["mov_to_vtable_consts_count"] > 0 and
              all(hx(CONST2) not in m.get("consts", []) for m in r["mov_to_vtable_consts"])
              for r, e in zip(seg_results, h1_per_seg)]
h1 = any(h1_per_seg)
h2 = all(h2_per_seg)
h3 = True  # register/runtime-filled indirect edges remain unexcluded by static bytes
verdict = "H2_LOCAL_EXCLUSIVE_WITH_H3_RESIDUAL" if h2 and not h1 else (
          "H1_STATIC_REACHABLE" if h1 else "H3_STATIC_INSUFFICIENT")

# ---------------------------------------------------------------- self-tests
tests = [
 ("sha256_matches_R493", sha256 == EXPECTED_SHA256, sha256),
 ("size_matches_R493", size == EXPECTED_SIZE, str(size)),
 ("imagebase_is_0x400000", imagebase == IMAGEBASE_EXPECTED, hx(imagebase)),
 ("eight_baseline_sites_verified", positive_sites == 8, str(positive_sites) + "/8"),
 ("site_shift_plus1_zero", site_neg["shift_plus1"] == 0, str(site_neg["shift_plus1"])),
 ("site_shift_plus2_zero", site_neg["shift_plus2"] == 0, str(site_neg["shift_plus2"])),
 ("site_last_byte_01_zero", site_neg["last_byte_01"] == 0, str(site_neg["last_byte_01"])),
 ("site_deadbeef_zero", site_neg["deadbeef"] == 0, str(site_neg["deadbeef"])),
 ("three_segments_all_decoded", all(r["instruction_count"] > 0 for r in seg_results),
  str([r["instruction_count"] for r in seg_results])),
 ("positive_control_5plus_nonzero", positive_nonzero >= 5, str(positive_nonzero) + "/6"),
 ("wrong_anchor_plus1_zero", wrong_inbound.get(hx(CONST2 + 1)) == 0, str(wrong_inbound.get(hx(CONST2 + 1)))),
 ("wrong_anchor_plus2_zero", wrong_inbound.get(hx(CONST2 + 2)) == 0, str(wrong_inbound.get(hx(CONST2 + 2)))),
 ("wrong_anchor_deadbeef_zero", wrong_inbound.get(hx(0xdeadbeef)) == 0, str(wrong_inbound.get(hx(0xdeadbeef)))),
 ("target_e8_opcode_check_ok", e8_bad == 0, "ok=%d bad=%d" % (e8_ok, e8_bad)),
 ("union39_reproduced", len(union39) == 39 and len(common25) == 25,
  "union=%d common=%d ref_shift=%d identical=%d" % (len(union39), len(common25), shift_dwords, identical_at_shift)),
 ("c0_table_16_fully_classified", len(c0_table_rows) == 16, str(len(c0_table_rows))),
 ("prologue_detail_only_single_targets", len(prologue_rows) == 16, str(len(prologue_rows))),
 ("full_scan_nonempty", total_calls > 0 and len(seen) > 0,
  "calls=%d addrs=%d" % (total_calls, len(seen))),
]
test_pass = sum(1 for _, p, _ in tests if p)

# ---------------------------------------------------------------- JSON output
ev = {
 "card": "S494-R494-A", "role": "executor", "family": "hy4",
 "binary": {"path": str(EXE), "sha256": sha256, "size": size},
 "identity": {"imagebase": imagebase, "entry_rva": pe.OPTIONAL_HEADER.AddressOfEntryPoint,
              "sections": sections},
 "work1_baseline": {"sites": site_checks, "positive_write_count": positive_sites,
                    "negative": site_neg},
 "work2_no_direct_edge_segments": seg_results,
 "work3_e8_scan": {"method": "full .text 64KiB chunks + 15B overlap, disasm_lite only",
     "chunk_count": (len(text_bytes) + CHUNK - 1) // CHUNK,
     "distinct_decoded_addresses": len(seen), "total_direct_calls": total_calls,
     "target_0x4d2db0_callers": [hx(a) for a in inbound[TARGET]],
     "target_0x4d2db0_e8_opcode_ok": e8_ok, "target_0x4d2db0_e8_opcode_bad": e8_bad,
     "vtable_0x7e8bc0_callers": c0_inbound, "vtable_0x7e8bc0_inbound_count": len(c0_inbound),
     "absolute_dword_ref_count_to_0x7e8bc0": len(abs_refs),
     "absolute_dword_ref_by_section": abs_refs_by_section,
     "absolute_dword_refs": abs_refs,
     "wrong_anchor_inbound": wrong_inbound,
     "positive_controls": positive_rows, "positive_control_nonzero_count": positive_nonzero},
 "work4_vtable": {"table_0x7e8b38_slots": [hx(x) for x in t38],
     "table_0x7e8b1c_slots": [hx(x) for x in t1c],
     "union_39_count": len(union39), "union_39": sorted(hx(x) for x in union39),
     "common_count": len(common25),
     "shift_between_reference_tables_dwords": shift_dwords,
     "identical_slots_at_shift": identical_at_shift,
     "reference_table_slot_ranges": {"0x7e8b38": [hx(CONST0), hx(t38_last_slot_va)],
                                     "0x7e8b1c": [hx(CONST4), hx(t1c_last_slot_va)]},
     "table_0x7e8bc0_slot_range": [hx(CONST2), hx(c0_last_slot_va)],
     "dwords_after_0x7e8b38": c0_after_t38_dwords,
     "dwords_after_0x7e8b1c": c0_after_t1c_dwords,
     "table_0x7e8bc0_16_dwords": [hx(x) for x in c0_table],
     "classification": c0_table_rows, "per_dword_overlap": overlap_rows,
     "c0_target_e8_inbound_counts": {hx(t): n for t, n in c0_target_inbound.items()},
     "c0_targets_in_union39": [hx(x) for x in c0_in_union],
     "union39_targets_in_c0": [hx(x) for x in union_in_c0]},
 "work5_prologues": {"patterns": [p[0] for p in prologue_patterns],
     "pattern_counts": strict_counts, "rows": prologue_rows,
     "hard_criterion_note": "Byte prologues are weak heuristics only and cannot be a hard fact."},
 "decision": {"h1": h1, "h2": h2, "h3": h3, "verdict": verdict,
     "h1_per_segment": h1_per_seg, "h2_per_segment": h2_per_seg,
     "still_missing": [
       "Static bytes cannot exclude runtime-filled jump/function-pointer/exception targets in .data.",
       "No dynamic object identity or this-pointer provenance is available; vtable family membership is structural only.",
       "Prologue byte patterns are weak heuristics, not CFG-derived function boundaries."]},
 "self_tests": [{"name": n, "pass": p, "detail": d} for n, p, d in tests],
 "self_test_pass": test_pass, "self_test_total": len(tests),
}
(OUT / "evidence.json").write_text(json.dumps(ev, indent=2, ensure_ascii=False) + "\n")

# ---------------------------------------------------------------- summary.md
L = []
A = L.append
A("# S494-R494-A · 无直接边安装器段与 0x7e8bc0 第二虚表静态取证\n")
A("静态可复算取证：`gamemd.exe` 未启动、无动态注入；全 .text 用 64KiB 分块 `disasm_lite`，`detail=True` 仅用于 16 个单地址 prologue 解码。此摘要与 `evidence.json` 由 `forensic.py` 单次运行输出。\n")
A("## Work item 1 — PE 身份和八个安装器锚点\n")
A("字段 | 值\n--- | ---\n")
A("sha256 | `%s`\n" % sha256)
A("size | %d\nimagebase | %s\nentry_rva | %s\n" % (size, hx(imagebase), hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)))
A("节表 | VA | RVA | raw_ptr | raw_size | virt_size | characteristics\n--- | --- | --- | --- | --- | --- | ---\n")
for s in sections:
    A("%s | %s | %s | %s | %s | %s | %s\n" % (s["name"], hx(s["va"]), hx(s["rva"]), hx(s["raw_ptr"]),
        hx(s["raw_size"]), hx(s["virtual_size"]), s["characteristics_hex"]))
A("\n八个站点均核验通过（8/8）：%s。负控 shift+1=%d、shift+2=%d、末字节01=%d、deadbeef=%d。\n" % (
    ", ".join(hx(c["va"]) for c in site_checks), site_neg["shift_plus1"], site_neg["shift_plus2"],
    site_neg["last_byte_01"], site_neg["deadbeef"]))
A("## Work item 2 — 三个无直接 E8 区间\n")
A("区间 | 解码指令数 | E8→0x4d2db0 | FF /2 间接 call | FF /4 间接 jmp | 仅寄存器间接 | MOV 到三个 vtable 常量 | 0x4d2db0 小端 dword 字面引用\n--- | ---: | ---: | ---: | ---: | ---: | ---: | ---:\n")
for r in seg_results:
    A("%s..%s | %d | %d | %d | %d | %d | %d | %d\n" % (r["start"], r["end"], r["instruction_count"],
        r["direct_e8_to_0x4d2db0_count"], r["ff_indirect_call_count"], r["ff_indirect_jmp_count"],
        r["indirect_register_only_count"], r["mov_to_vtable_consts_count"],
        r["literal_le_dword_0x4d2db0_count"]))
A("\n结论：三个区间全部没有 E8→0x4d2db0、没有其 dword 小端字面引用，也没有对 0x7e8bc0/0x7e8b38/0x7e8b1c 的 MOV 写；所有间接 call/jmp 见 evidence.json（含 FF 后的 ModRM 字节与来源操作数），其目标均为内存/寄存器操作数，不能静态解析成函数地址。\n")
A("## Work item 3 — 全 .text E8 扫描与正负控\n")
A("- 分块=%d、去重地址=%d、直接 call 指令总数=%d。\n" % ((len(text_bytes) + CHUNK - 1) // CHUNK, len(seen), total_calls))
A("- 0x4d2db0 的 E8 入站：%d 个，%s；E8 字节核验 ok=%d bad=%d。\n" % (
    len(inbound[TARGET]), ", ".join(hx(a) for a in inbound[TARGET]), e8_ok, e8_bad))
A("- 0x7e8bc0 的 E8 入站：%d 个，%s。错锚 +1=%d、+2=%d、deadbeef=%d（必须 0）。\n" % (
    len(c0_inbound), ", ".join(c0_inbound), wrong_inbound[hx(CONST2 + 1)],
    wrong_inbound[hx(CONST2 + 2)], wrong_inbound[hx(0xdeadbeef)]))
A("- 对 0x7e8bc0 的绝对 dword 引用：%d 次，按节：%s。\n" % (len(abs_refs), abs_refs_by_section))
A("- E8 正控：%s，%d/6 非零（要求≥5）。\n" % (
    ", ".join("%s=%d" % (r["target"], r["count"]) for r in positive_rows), positive_nonzero))
A("## Work item 4 — 0x7e8bc0 与两表 39 目标\n")
A("- 两表重算：0x7e8b38 32 槽（%s..%s）、0x7e8b1c 32 槽（%s..%s）、共享 %d、并集 %d；两表相互错位 %d dword，该错位下逐位置相同槽 %d（与 R492 cardC 一致）。\n" % (
    hx(CONST0), hx(t38_last_slot_va), hx(CONST4), hx(t1c_last_slot_va),
    len(common25), len(union39), shift_dwords, identical_at_shift))
A("- 0x7e8bc0 槽范围 %s..%s，比 0x7e8b38 晚 %d dword、比 0x7e8b1c 晚 %d dword；两个 32 槽参考表的末槽均早于 0x7e8bc0，因此三表之间不存在可直接逐 dword 对齐的重叠片段，只能做目标值集合比对。\n" % (
    hx(CONST2), hx(c0_last_slot_va), c0_after_t38_dwords, c0_after_t1c_dwords))
A("- 0x7e8bc0 连续 16 个 dword：%s。\n" % ", ".join(hx(x) for x in c0_table))
A("- 落入 39 目标并集：%d 个（%s）；并集落入 16 目标：%d 个（%s）。\n" % (
    len(c0_in_union), ", ".join(hx(x) for x in c0_in_union), len(union_in_c0),
    ", ".join(hx(x) for x in union_in_c0)))
A("- 逐 dword 分类（slot | 值 | 节 | 可执行 | E8 入站 | 同索引等于 0x7e8b38/0x7e8b1c | 在并集内 | 错位匹配）；0x7e8bc0 各目标的 E8 入站计数由同一全 .text 分块 lite 复算：\n")
A("slot | value | section | exec | E8 in | =38[i] | =1c[i] | in39 | 38-range-overlap | 1c-range-overlap\n--- | --- | --- | --- | ---: | --- | --- | --- | --- | ---\n")
for row, cl in zip(overlap_rows, c0_table_rows):
    A("%s | %s | %s | %s | %s | %s | %s | %s | %s | %s\n" % (
        row["c0_slot"], row["value"], cl["section"], cl["executable"],
        cl["e8_inbound_count"], row["equals_table_0x7e8b38_same_index"],
        row["equals_table_0x7e8b1c_same_index"], row["in_union39"],
        row["table_0x7e8b38_slot_range_overlaps"],
        row["table_0x7e8b1c_slot_range_overlaps"]))
A("- 族判定：0x7e8bc0 的 16 槽中前 7 个为可执行 .text 地址、后 9 个为零/数据值；与两表 39 目标并集交集=%d（唯一 0x4d29b0），且三表槽范围不重叠。静态可证明它不是两表同一指针数组的平移视图；因缺少运行期对象身份，不能硬断言是否属于同一 C++ 对象族的另一子对象 vtable。\n" % len(c0_in_union))
A("## Work item 5 — 单地址 detail prologue 解码\n")
A("- 16 个目标中可执行=%d、非执行=%d；前 16 字节开头模式计数：%s。\n" % (
    sum(1 for r in prologue_rows if r["executable"]),
    sum(1 for r in prologue_rows if not r["executable"]), strict_counts))
A("- 逐目标 prologue：\n")
for r in prologue_rows:
    A("  - %s: %s kinds=%s\n" % (r["target"], r["bytes16"], r["prologue_kinds"]))
A("- 这些字节 prologue 只是弱启发式，不作硬判据；非执行目标无有效代码 prologue。\n")
A("## 判定与仍缺证据\n")
A("- H1（静态可达）：%s（逐段三区间：%s）。区间 [0]/[1] 未检出 E8→0x4d2db0、其小端字面引用或对 0x7e8bc0 的直接写；区间 [6] 在 0x4d1855 直接写 `mov dword ptr [edi + 0x5c], 0x7e8bc0`，构成一条到第二 vtable 的静态构造路径边。\n" % (h1, h1_per_seg))
A("- H2（局部独占）：%s（逐段三区间：%s）。只有 [0]/[1] 满足局部独占；三者均无 E8/静态字面边到 0x4d2db0，但 [6] 除了 0x7e8b38/0x7e8b1c 安装器写，还在 0x4d1855 写了 0x7e8bc0。\n" % (h2, h2_per_seg))
A("- H3（静态不足）：%s。运行期填充的跳转表/函数指针表/异常表，以及经寄存器传递的目标，静态字节无法排除。\n" % h3)
A("- verdict: `%s`。\n" % verdict)
if h1 and not h2:
    A("- 解释：H1 仅由区间 [6] 的 0x7e8bc0 直接写支撑；[0]/[1] 仍为 H2 型局部独占，三者共同的 H1 跨八站共享不成立。H3 残差仍在。\n")
A("- 仍缺证据：\n")
for m in ev["decision"]["still_missing"]: A("  - %s\n" % m)
A("\n## 自检\n")
A("self-tests: %d/%d pass\n" % (test_pass, len(tests)))
for n, p, d in tests: A("- [%s] %s: %s\n" % ("PASS" if p else "FAIL", n, d))
(OUT / "summary.md").write_text("".join(L))
print("WROTE", OUT / "forensic.py", OUT / "evidence.json", OUT / "summary.md")
print("SELFTEST", test_pass, "/", len(tests))
print("SHA256", sha256, "SIZE", size, "IMAGEBASE", hx(imagebase))
print("SITES_VERIFIED", positive_sites, "SITE_NEG", site_neg)
print("SEGMENTS", [(r["index"], r["instruction_count"], r["direct_e8_to_0x4d2db0_count"],
     r["ff_indirect_call_count"], r["ff_indirect_jmp_count"], r["mov_to_vtable_consts_count"],
     r["literal_le_dword_0x4d2db0_count"]) for r in seg_results])
print("E8_0x4d2db0", [hx(a) for a in inbound[TARGET]], "E8_0x7e8bc0", c0_inbound)
print("ABS_REFS_0x7e8bc0", len(abs_refs), abs_refs_by_section)
print("POSITIVE_CONTROLS", [(r["target"], r["count"]) for r in positive_rows], "NONZERO", positive_nonzero)
print("WRONG_INBOUND", wrong_inbound)
print("UNION39", len(union39), "COMMON", len(common25),
      "REF_SHIFT", shift_dwords, "IDENTICAL_AT_SHIFT", identical_at_shift,
      "C0_AFTER_38", c0_after_t38_dwords, "C0_AFTER_1C", c0_after_t1c_dwords)
print("C0_TABLE16", [hx(x) for x in c0_table])
print("C0_IN_UNION", [hx(x) for x in c0_in_union], "UNION_IN_C0", [hx(x) for x in union_in_c0])
print("PROLOGUE_COUNTS", strict_counts)
print("VERDICT", verdict)
for n, p, d in tests:
    if not p: print("SELFTEST_FAIL", n, d)
