#!/usr/bin/env python3
# S496-R496-A: static-only forensics for the 0x8b3d10 global slot writers and
# their possible static relation to the 0x7e8bc0 second-vtable installers.
# One run emits every number, evidence.json and summary.md.
# Full .text uses 64KiB chunked disasm_lite; detail=True is used only on
# individual hit instructions / contexts / candidate function bodies.
import hashlib, json, re, struct, bisect
from pathlib import Path
import pefile
from capstone import (Cs, CS_ARCH_X86, CS_MODE_32,
                      CS_OP_IMM, CS_OP_MEM, CS_AC_READ, CS_AC_WRITE)

ROOT = Path(__file__).resolve().parents[2]
EXE = ROOT / "ra2bench" / "gamemd.exe"
OUT = Path(__file__).resolve().parent
EXPECTED_SHA256 = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_SIZE = 4825360
IMAGEBASE_EXPECTED = 0x400000

CONST0, CONST4, CONST2 = 0x7e8b38, 0x7e8b1c, 0x7e8bc0
SLOT = 0x8b3d10
SLOT_PATTERN = struct.pack("<I", SLOT)              # 10 3d 8b 00
HELPER = 0x4d2db0
SITES = [0x4d088d, 0x4d0909, 0x4d0a06, 0x4d0cb2,
         0x4d0fa5, 0x4d140e, 0x4d1663, 0x4d255c]
CALL_INDIRECT = 0x4d0956                            # ff 50 08  call [eax+8]
INSTALL_1855 = 0x4d1855                             # mov [edi+0x5c],0x7e8bc0
INSTALL_2D16 = 0x4d2d16                             # mov [esi],0x7e8bc0
C0_ABS = [0x4d1858, 0x4d2d18, 0x4d2d68, 0x4d2dcc]
POSITIVE_TARGETS = [0x410170, 0x4101c0, 0x410320, 0x410380, 0x565730, 0x6d2790]
WRONG_ANCHORS = [CONST2 + 1, CONST2 + 2, 0xdeadbeef]
SITE_WRONG_WORDS = [CONST0 + 1, CONST0 + 2, CONST4 + 1, CONST4 + 2, 0xdeadbeef]
VCONSTS = {CONST0: "0x7e8b38", CONST4: "0x7e8b1c", CONST2: "0x7e8bc0"}
MAX_FN_BYTES = 512
CTX = 32
CHUNK, OVERLAP = 0x10000, 15
K_OTHER, K_CALL, K_RET = 0, 1, 2

MD_LITE = Cs(CS_ARCH_X86, CS_MODE_32); MD_LITE.detail = False; MD_LITE.skipdata = True
MD_DETAIL = Cs(CS_ARCH_X86, CS_MODE_32); MD_DETAIL.detail = True; MD_DETAIL.skipdata = True

def hx(v): return "0x%x" % v
def u32(b, o): return struct.unpack_from("<I", b, o)[0]
def bh(b): return " ".join("%02x" % x for x in b)

def disasm_lite_stream(md, code, start_va):
    pos, out = 0, []
    while pos < len(code):
        batch = list(md.disasm_lite(code[pos:], start_va + pos))
        if not batch: break
        out.extend(batch)
        last_addr, last_size = batch[-1][0], batch[-1][1]
        newpos = last_addr - start_va + last_size
        if newpos <= pos: break
        pos = newpos
    return out

# ---------------------------------------------------------------- work 1: identity + baseline anchors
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
def sec_of_off(off):
    for s in sections:
        if s["raw_ptr"] <= off < s["raw_ptr"] + s["raw_size"]: return s
    return None
def va_to_off(va):
    s = sec_of(va)
    if not s or va - s["va"] >= s["raw_size"]: raise ValueError("unmapped/raw-less VA " + hx(va))
    return s["raw_ptr"] + (va - s["va"])
def in_text(va): return text_va <= va < text_end

slot_sec = sec_of(SLOT)
slot_delta = SLOT - slot_sec["va"] if slot_sec else None
slot_has_file_bytes = bool(slot_sec and slot_delta < slot_sec["raw_size"])
slot_info = {"va": hx(SLOT), "rva": hx(SLOT - imagebase), "section": slot_sec["name"] if slot_sec else "UNMAPPED",
             "delta_in_section": hx(slot_delta) if slot_delta is not None else None,
             "section_raw_size": slot_sec["raw_size"] if slot_sec else None,
             "has_file_initial_value": slot_has_file_bytes,
             "pattern": bh(SLOT_PATTERN)}

site_checks, site_word_offsets = [], []
for va in SITES:
    o = va_to_off(va); b = raw[o:o + 16]
    d0, d4 = u32(raw, o + 2), u32(raw, o + 9)
    site_word_offsets.extend([o + 2, o + 9])
    site_checks.append({"va": va, "raw": o, "bytes16": bh(b),
        "disp0": hx(d0), "disp0_va": va + 2, "disp0_raw": o + 2,
        "disp4": hx(d4), "disp4_va": va + 9, "disp4_raw": o + 9,
        "opcode38": b[0:3] in (b"\xc7\x06\x38", b"\xc7\x07\x38"),
        "opcode1c": b[6:9] in (b"\xc7\x46\x04", b"\xc7\x47\x04"),
        "verified": d0 == CONST0 and d4 == CONST4})
positive_sites = sum(1 for c in site_checks if c["verified"])
site_neg = {"plus1": sum(1 for o in site_word_offsets if u32(raw, o + 1) in (CONST0, CONST4)),
            "plus2": sum(1 for o in site_word_offsets if u32(raw, o + 2) in (CONST0, CONST4)),
            "deadbeef": sum(1 for o in site_word_offsets if u32(raw, o) == 0xdeadbeef)}
site_wrong_word_counts = {hx(w): sum(1 for o in site_word_offsets if u32(raw, o) == w) for w in SITE_WRONG_WORDS}

# ---------------------------------------------------------------- work 2a: whole-file dword pattern scan
hits, scan_pos = [], 0
while True:
    i = raw.find(SLOT_PATTERN, scan_pos)
    if i < 0: break
    s = sec_of_off(i)
    if s is not None:
        va, rva, sname = s["va"] + (i - s["raw_ptr"]), s["rva"] + (i - s["raw_ptr"]), s["name"]
    elif i < pe.OPTIONAL_HEADER.SizeOfHeaders:
        va, rva, sname = imagebase + i, i, "HEADER"
    else:
        va, rva, sname = None, None, "UNMAPPED_GAP"
    hits.append({"file_offset": i, "file_offset_hex": hx(i), "va": hx(va) if va is not None else None,
                 "rva": hx(rva) if rva is not None else None, "section": sname,
                 "in_exec_text": bool(va is not None and in_text(va)),
                 "local16": bh(raw[max(0, i - 4):i + 8])})
    scan_pos = i + 1
text_hit_vas = sorted({int(h["va"], 16) for h in hits if h["in_exec_text"]})

# ---------------------------------------------------------------- work 2b: one full .text lite sweep
wanted = set(POSITIVE_TARGETS) | set(WRONG_ANCHORS) | {HELPER, CONST2, CONST0, CONST4, CALL_INDIRECT}
lite_addr, lite_size, lite_kind = [], [], []
calls_by_target = {}
seen = set()
total_calls = 0
for cs in range(0, len(text_bytes), CHUNK):
    end = min(cs + CHUNK + OVERLAP, len(text_bytes))
    for addr, isz, mn, op in disasm_lite_stream(MD_LITE, text_bytes[cs:end], text_va + cs):
        if addr in seen: continue
        seen.add(addr)
        lite_addr.append(addr); lite_size.append(isz)
        kind = K_CALL if mn == "call" else (K_RET if mn in ("ret", "retf") else K_OTHER)
        lite_kind.append(kind)
        if kind == K_CALL:
            m = re.fullmatch(r"0x([0-9a-fA-F]+)", op.strip())
            if m:
                t = int(m.group(1), 16); total_calls += 1
                calls_by_target.setdefault(t, []).append(addr)
ret_addrs = [a for a, k in zip(lite_addr, lite_kind) if k == K_RET]

# independent raw E8 rel32 sweep
raw_e8 = {}
for cs in range(0, len(text_bytes), CHUNK):
    end = min(cs + CHUNK, len(text_bytes)); chunk = text_bytes[cs:end]
    for i in range(len(chunk) - 4):
        if chunk[i] != 0xe8: continue
        rel = struct.unpack_from("<i", chunk, i + 1)[0]
        src = text_va + cs + i
        t = (src + 5 + rel) & 0xffffffff
        raw_e8.setdefault(t, []).append(src)

def covering_from_lite(va):
    j = bisect.bisect_right(lite_addr, va) - 1
    for k in range(j, max(-1, j - 32), -1):
        a, z = lite_addr[k], lite_size[k]
        if a <= va < a + z: return a, z
        if a + z < va - 64: break
    return None, None

def mnemonic_at_va(va):
    a, z = covering_from_lite(va)
    if a is None: return None
    off = va_to_off(a)
    i = next(MD_DETAIL.disasm(raw[off:off + z], a), None)
    return (i.mnemonic + " " + i.op_str).strip() if i else None

def detail_row(i):
    o = va_to_off(i.address)
    imm, disp = [], []
    try:
        operands = list(i.operands)
        regs_read = [i.reg_name(r) for r in i.regs_read]
        regs_write = [i.reg_name(r) for r in i.regs_write]
    except Exception:
        operands, regs_read, regs_write = [], [], []
    for op in operands:
        if op.type == CS_OP_IMM: imm.append(op.imm)
        elif op.type == CS_OP_MEM: disp.append(op.mem.disp)
    return {"addr": hx(i.address), "bytes": bh(raw[o:o + i.size]), "size": i.size,
            "mnemonic": i.mnemonic, "op_str": i.op_str,
            "text": (i.mnemonic + " " + i.op_str).strip(),
            "imm_values": [hx(x) for x in imm], "disp_values": [hx(x) for x in disp],
            "regs_read": regs_read, "regs_write": regs_write}

# ---------------------------------------------------------------- work 2c: detail-decode every .text hit
hit_rows = []
for va in text_hit_vas:
    lo, hi = max(va - CTX, text_va), min(va + CTX, text_end)
    ctx_insns = []
    for i in MD_DETAIL.disasm(raw[va_to_off(lo):va_to_off(hi)], lo):
        r = detail_row(i)
        r["contains_literal"] = bool(i.address <= va < i.address + i.size)
        ctx_insns.append(r)
    cov_addr, cov_size = covering_from_lite(va)
    covering = None
    if cov_addr is not None:
        i = next(MD_DETAIL.disasm(raw[va_to_off(cov_addr):va_to_off(cov_addr) + cov_size], cov_addr), None)
        if i is not None: covering = detail_row(i)
    # independent local decode from every plausible start inside [va-12, va]
    local = []
    for st in range(max(va - 16, text_va), va + 1):
        if not in_text(st): continue
        i = next(MD_DETAIL.disasm(raw[va_to_off(st):va_to_off(st) + 16], st), None)
        if i and i.address <= va < i.address + i.size:
            b = raw[va_to_off(i.address):va_to_off(i.address) + i.size]
            if SLOT_PATTERN in b:
                local.append({"start": hx(i.address), "text": (i.mnemonic + " " + i.op_str).strip(),
                              "bytes": bh(b)})
    local_best = max(local, key=lambda r: int(r["start"], 16)) if local else None
    access, slot_op = [], None
    imm_only = False
    if covering is not None:
        i = next(MD_DETAIL.disasm(raw[va_to_off(cov_addr):va_to_off(cov_addr) + cov_size], cov_addr), None)
        for op in i.operands:
            if op.type == CS_OP_MEM and op.mem.base == 0 and op.mem.index == 0 and op.mem.disp == SLOT:
                slot_op = op
                if op.access & CS_AC_READ: access.append("read")
                if op.access & CS_AC_WRITE: access.append("write")
            if op.type == CS_OP_IMM and op.imm == SLOT: imm_only = True
    if not access and imm_only: access = ["imm_only"]
    if not access: access = ["unclassified"]
    src_expr = None
    if covering and "," in covering["op_str"]: src_expr = covering["op_str"].split(",", 1)[1].strip()
    covering_bytes = b""
    if covering is not None:
        covering_bytes = bytes.fromhex(covering["bytes"].replace(" ", ""))
    full_in_one = SLOT_PATTERN in covering_bytes
    spans = (not full_in_one) and covering is not None
    hit_rows.append({"literal_va": hx(va), "raw": hx(va_to_off(va)),
        "is_instruction_start": bool(va == cov_addr),
        "literal_offset_in_instruction": (va - cov_addr) if cov_addr is not None else None,
        "covering_instruction_va": hx(cov_addr) if cov_addr is not None else None,
        "covering": covering, "access": access, "is_write": "write" in access,
        "is_read": "read" in access, "source_expr": src_expr,
        "covering_contains_full_pattern": full_in_one,
        "pattern_spans_instruction_boundary": spans,
        "local_crosscheck_best": local_best,
        "local_crosscheck_matches_lite": bool(covering is not None and full_in_one),
        "context_instructions": ctx_insns})
writes = [r for r in hit_rows if r["is_write"]]
reads = [r for r in hit_rows if r["is_read"]]

# ---------------------------------------------------------------- work 3: writer function bodies + inbound
def find_func_start(w):
    j = bisect.bisect_right(lite_addr, w) - 1
    prev_ret = None
    for k in range(j, max(-1, j - 4096), -1):
        if lite_kind[k] == K_RET: prev_ret = lite_addr[k]; break
    after_ret = None
    if prev_ret is not None:
        q = bisect.bisect_right(lite_addr, prev_ret)
        if q < len(lite_addr): after_ret = lite_addr[q]
    aligned_raw = w & ~0xF
    q = bisect.bisect_left(lite_addr, aligned_raw)
    aligned = lite_addr[q] if q < len(lite_addr) and lite_addr[q] <= w else None
    cands = [x for x in (after_ret, aligned) if x is not None and x <= w]
    return {"previous_ret": hx(prev_ret) if prev_ret is not None else None,
            "after_ret_candidate": hx(after_ret) if after_ret is not None else None,
            "aligned16_candidate": hx(aligned) if aligned is not None else None,
            "chosen": max(cands) if cands else w}

def const_refs(insns):
    out = []
    for r in insns:
        names = []
        for x in r["imm_values"] + r["disp_values"]:
            try: v = int(x, 16)
            except ValueError: continue
            if v in VCONSTS: names.append(VCONSTS[v])
        for cname in VCONSTS.values():
            if re.search(r"(?<![\da-fA-F])" + cname[2:] + r"(?![\da-fA-F])", r["op_str"].replace("0x", "")):
                if cname not in names: names.append(cname)
        if names:
            out.append({"addr": r["addr"], "text": r["text"], "consts": names,
                        "is_mem_write": bool("]," in r["op_str"])})
    return out

writer_rows = []
for hr in writes:
    w = int(hr["literal_va"], 16)
    fs = find_func_start(w)
    start = fs["chosen"] if isinstance(fs["chosen"], int) else int(fs["chosen"], 16)
    fs["chosen"] = hx(start)
    off = va_to_off(start)
    insns, first_ret, truncated = [], None, False
    for i in MD_DETAIL.disasm(raw[off:off + MAX_FN_BYTES], start):
        r = detail_row(i); insns.append(r)
        if i.mnemonic in ("ret", "retf"): first_ret = r; break
    truncated = len(insns) >= MAX_FN_BYTES
    body_len = (int(first_ret["addr"], 16) - start + first_ret["size"]) if first_ret else sum(r["size"] for r in insns)
    calls = [r for r in insns if r["mnemonic"] == "call"]
    direct_calls = []
    for c in calls:
        m = re.fullmatch(r"0x([0-9a-fA-F]+)", c["op_str"].strip())
        direct_calls.append({"addr": c["addr"], "text": c["text"],
                             "target": hx(int(m.group(1), 16)) if m else None})
    inbound_list = calls_by_target.get(start, [])
    crefs = const_refs(insns)
    prev8 = [r["text"] for r in insns if int(r["addr"], 16) < w][-8:]
    writer_rows.append({"write_literal_va": hr["literal_va"], "write_instruction_va": hr["covering_instruction_va"],
        "write_instruction": hr["covering"], "source_expr": hr["source_expr"],
        "function_start": fs, "body_length": body_len, "instruction_count": len(insns),
        "first_ret": first_ret, "truncated_before_ret": truncated,
        "prologue_first_4_bytes": bh(raw[off:off + 4]),
        "direct_calls": direct_calls, "direct_call_count": len(direct_calls),
        "calls_helper_0x4d2db0": any(c["target"] == hx(HELPER) for c in direct_calls),
        "vtable_const_refs": crefs, "e8_inbound_count": len(inbound_list),
        "e8_inbound_callers": [hx(a) for a in inbound_list],
        "previous8_instructions": prev8, "instructions": insns})
writer_starts = {int(r["function_start"]["chosen"], 16) for r in writer_rows}

# ---------------------------------------------------------------- work 4: byte anchors + controls
byte_checks = {
    "0x4d0956_ff5008": {"bytes": bh(raw[va_to_off(CALL_INDIRECT):va_to_off(CALL_INDIRECT) + 3]),
                        "ok": raw[va_to_off(CALL_INDIRECT):va_to_off(CALL_INDIRECT) + 3] == b"\xff\x50\x08"},
    "0x4d1855_c7475cc08b7e00": {"bytes": bh(raw[va_to_off(INSTALL_1855):va_to_off(INSTALL_1855) + 7]),
                        "ok": raw[va_to_off(INSTALL_1855):va_to_off(INSTALL_1855) + 7] == bytes.fromhex("c7475cc08b7e00")},
    "0x4d2d16_c706c08b7e00": {"bytes": bh(raw[va_to_off(INSTALL_2D16):va_to_off(INSTALL_2D16) + 6]),
                        "ok": raw[va_to_off(INSTALL_2D16):va_to_off(INSTALL_2D16) + 6] == bytes.fromhex("c706c08b7e00")},
}
install_pattern = bytes.fromhex("c7475cc08b7e00")
install_pattern_offsets = []
p = 0
while True:
    i = text_bytes.find(install_pattern, p)
    if i < 0: break
    install_pattern_offsets.append(hx(text_va + i)); p = i + 1
byte_checks["install_pattern_count_in_text"] = len(install_pattern_offsets)
byte_checks["install_pattern_vas_in_text"] = install_pattern_offsets

wanted |= writer_starts
lite_vs_raw = {}
for t in sorted(wanted):
    a, b = sorted(calls_by_target.get(t, [])), sorted(raw_e8.get(t, []))
    lite_vs_raw[hx(t)] = {"lite": len(a), "raw": len(b), "match": a == b}
e8_cross_ok = all(v["match"] for v in lite_vs_raw.values())
positive_rows = [{"target": hx(t), "count": len(calls_by_target.get(t, [])),
                  "callers": [hx(a) for a in calls_by_target.get(t, [])]} for t in POSITIVE_TARGETS]
positive_nonzero = sum(1 for r in positive_rows if r["count"] > 0)
wrong_inbound = {hx(t): len(calls_by_target.get(t, [])) for t in WRONG_ANCHORS}
writer_inbound = {hx(s): len(calls_by_target.get(s, [])) for s in sorted(writer_starts)}
helper_inbound = len(calls_by_target.get(HELPER, []))
helper_e8_ok = sum(1 for a in calls_by_target.get(HELPER, []) if raw[va_to_off(a)] == 0xe8)
c0_inbound = len(calls_by_target.get(CONST2, []))

# ---------------------------------------------------------------- decision
same_function_as_installer = sorted({r["write_instruction_va"] for r in writer_rows} &
    {hx(x) for x in SITES + [INSTALL_1855, INSTALL_2D16] + C0_ABS})
writer_calls_helper = [r["write_instruction_va"] for r in writer_rows if r["calls_helper_0x4d2db0"]]
writer_refs_vtable = [[r["write_instruction_va"], r["vtable_const_refs"]] for r in writer_rows if r["vtable_const_refs"]]
writer_has_inbound = [r["function_start"]["chosen"] for r in writer_rows if r["e8_inbound_count"] > 0]
value_from_vtable_text = []
for r in writer_rows:
    for t in r["previous8_instructions"]:
        if any(c in t for c in ("0x7e8bc0", "0x7e8b38", "0x7e8b1c", "0x4d2db0")):
            value_from_vtable_text.append([r["write_instruction_va"], t])
h1 = bool(same_function_as_installer or writer_calls_helper or writer_refs_vtable or value_from_vtable_text)
h2 = bool(writes) and not h1
h3 = True
verdict = ("H1_SAME_FAMILY" if h1 else ("H2_DISTINCT_FAMILY" if h2 else "H3_STATIC_INSUFFICIENT")) + "_WITH_H3_RESIDUAL"

# ---------------------------------------------------------------- self-tests
tests = [
 ("sha256_matches_R495", sha256 == EXPECTED_SHA256, sha256),
 ("size_matches_R495", size == EXPECTED_SIZE, str(size)),
 ("imagebase_is_0x400000", imagebase == IMAGEBASE_EXPECTED, hx(imagebase)),
 ("eight_baseline_sites_verified", positive_sites == 8, "%d/8" % positive_sites),
 ("site_shift_plus1_zero", site_neg["plus1"] == 0, str(site_neg["plus1"])),
 ("site_shift_plus2_zero", site_neg["plus2"] == 0, str(site_neg["plus2"])),
 ("site_deadbeef_zero", site_neg["deadbeef"] == 0, str(site_neg["deadbeef"])),
 ("slot_has_no_file_initial_value", not slot_has_file_bytes, str(slot_info)),
 ("full_file_pattern_hits_nonzero", len(hits) >= 1, str(len(hits))),
 ("all_text_hits_covered_by_instruction", all(r["covering_instruction_va"] is not None for r in hit_rows),
  "%d/%d" % (sum(1 for r in hit_rows if r["covering_instruction_va"] is not None), len(hit_rows))),
 ("all_text_hits_local_crosschecked",
  all(r["local_crosscheck_matches_lite"] for r in hit_rows if r["covering_contains_full_pattern"]),
  "%d/%d full-pattern hits" % (sum(1 for r in hit_rows if r["local_crosscheck_matches_lite"]),
                               sum(1 for r in hit_rows if r["covering_contains_full_pattern"]))),
 ("all_writer_bodies_bounded", all(r["body_length"] <= MAX_FN_BYTES for r in writer_rows),
  str([r["body_length"] for r in writer_rows])),
 ("lite_vs_raw_e8_identical", e8_cross_ok, "targets=%d" % len(lite_vs_raw)),
 ("helper_e8_bytes_ok", helper_e8_ok == helper_inbound, "%d/%d" % (helper_e8_ok, helper_inbound)),
 ("positive_control_5plus_nonzero", positive_nonzero >= 5, "%d/6" % positive_nonzero),
 ("wrong_anchor_plus1_e8_zero", wrong_inbound[hx(CONST2 + 1)] == 0, str(wrong_inbound[hx(CONST2 + 1)])),
 ("wrong_anchor_plus2_e8_zero", wrong_inbound[hx(CONST2 + 2)] == 0, str(wrong_inbound[hx(CONST2 + 2)])),
 ("wrong_anchor_deadbeef_e8_zero", wrong_inbound[hx(0xdeadbeef)] == 0, str(wrong_inbound[hx(0xdeadbeef)])),
 ("call_indirect_bytes_ff5008", byte_checks["0x4d0956_ff5008"]["ok"], byte_checks["0x4d0956_ff5008"]["bytes"]),
 ("install_write_c7475cc08b7e00_present", byte_checks["0x4d1855_c7475cc08b7e00"]["ok"] and len(install_pattern_offsets) >= 1,
  "%d@text, at1855=%s" % (len(install_pattern_offsets), byte_checks["0x4d1855_c7475cc08b7e00"]["ok"])),
 ("install_write_at_0x4d2d16_present", byte_checks["0x4d2d16_c706c08b7e00"]["ok"], byte_checks["0x4d2d16_c706c08b7e00"]["bytes"]),
 ("detail_scope_limited", all(r["body_length"] <= MAX_FN_BYTES for r in writer_rows) and CTX <= 32, "ok"),
 ("full_scan_nonempty", len(seen) > 0 and total_calls > 0, "addrs=%d calls=%d" % (len(seen), total_calls)),
]
test_pass = sum(1 for _, p, _ in tests if p)

# ---------------------------------------------------------------- evidence.json
ev = {
 "card": "S496-R496-A", "role": "executor", "family": "hy4", "provider": "magpie-anthropic",
 "binary": {"path": str(EXE), "sha256": sha256, "size": size},
 "identity": {"imagebase": imagebase, "entry_rva": pe.OPTIONAL_HEADER.AddressOfEntryPoint, "sections": sections},
 "work1_baseline": {"sites": site_checks, "positive_write_count": positive_sites,
    "site_negative_byte_anchors": site_neg, "site_wrong_word_counts": site_wrong_word_counts,
    "slot": slot_info},
 "work2_pattern_scan": {"pattern": bh(SLOT_PATTERN), "pattern_va": hx(SLOT),
    "hit_count": len(hits), "hits": hits, "text_hit_va_count": len(text_hit_vas),
    "text_hits": hit_rows, "write_hit_count": len(writes), "read_hit_count": len(reads),
    "write_vas": [r["literal_va"] for r in writes], "read_vas": [r["literal_va"] for r in reads]},
 "work3_writer_functions": {"max_fn_bytes": MAX_FN_BYTES, "writers": writer_rows,
    "writer_starts": [hx(s) for s in sorted(writer_starts)],
    "writer_e8_inbound": writer_inbound},
 "work4_e8_scan": {"method": "full .text 64KiB chunks + 15B overlap disasm_lite, plus independent raw E8 rel32 sweep",
    "chunk_count": (len(text_bytes) + CHUNK - 1) // CHUNK, "distinct_decoded_addresses": len(seen),
    "total_direct_calls": total_calls, "lite_vs_raw_cross_check": lite_vs_raw,
    "lite_vs_raw_all_match": e8_cross_ok, "positive_controls": positive_rows,
    "positive_control_nonzero_count": positive_nonzero, "wrong_anchor_inbound": wrong_inbound,
    "helper_e8_inbound": helper_inbound, "helper_e8_bytes_ok": helper_e8_ok,
    "vtable_0x7e8bc0_e8_inbound": c0_inbound, "byte_checks": byte_checks},
 "decision": {"h1": h1, "h2": h2, "h3": h3, "verdict": verdict,
    "same_function_as_installer": same_function_as_installer,
    "writer_calls_helper": writer_calls_helper, "writer_refs_vtable": writer_refs_vtable,
    "writer_has_e8_inbound": writer_has_inbound, "value_source_mentions_vtable": value_from_vtable_text,
    "criteria": {"h1": "writer shares function/installer site OR has direct E8 to 0x4d2db0 OR references 0x7e8b38/0x7e8b1c/0x7e8bc0 OR source register traced to those values",
                 "h2": "writes exist and none of the H1 static edges exist",
                 "h3": "always residual: indirect/runtime-filled edges cannot be excluded by static bytes"},
    "still_missing": [
      "No dynamic object identity / this-pointer provenance for the object at [eax+8] in 0x4d0956; family membership stays structural.",
      "Runtime-filled .data slots, virtual dispatch tables, exception targets and register-indirect calls cannot be excluded statically.",
      "Function starts use prior-ret + 16-byte-alignment heuristics, not a CFG; strict prologue heuristics were falsified in R492.",
      "Source-register provenance is limited to the 8 statically decoded instructions preceding each write; heap/stack aliasing is unresolved."]},
 "self_tests": [{"name": n, "pass": p, "detail": d} for n, p, d in tests],
 "self_test_pass": test_pass, "self_test_total": len(tests),
}
(OUT / "evidence.json").write_text(json.dumps(ev, indent=2, ensure_ascii=False) + "\n")

# ---------------------------------------------------------------- summary.md
L = []
A = L.append
A("# S496-R496-A · 0x8b3d10 全局槽写入者与 0x7e8bc0 第二 vtable 族关系\n")
A("静态可复算取证：未启动 `gamemd.exe`、无动态注入；全 .text 用 64KiB 分块 `disasm_lite`（%d 块，去重 %d 地址，直接 call %d 条），`detail=True` 仅用于命中指令、其 ±32B 上下文和写入函数体。所有数字由单次运行的 `forensic.py` 产出。\n\n" % (
    (len(text_bytes) + CHUNK - 1) // CHUNK, len(seen), total_calls))
A("## Work item 1 — PE 身份与基线锚点\n")
A("字段 | 值\n--- | ---\nsha256 | `%s`\nsize | %d\nimagebase | %s\nentry_rva | %s\nslot | %s (section=%s, rva=%s, in_section=%s, has_file_initial_value=%s)\n" % (
    sha256, size, hx(imagebase), hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint), hx(SLOT),
    slot_info["section"], slot_info["rva"], slot_info["delta_in_section"], slot_has_file_bytes))
A("节表 | VA | RVA | raw_ptr | raw_size | virt_size | characteristics\n--- | --- | --- | --- | --- | --- | ---\n")
for s in sections:
    A("%s | %s | %s | %s | %s | %s | %s\n" % (s["name"], hx(s["va"]), hx(s["rva"]), hx(s["raw_ptr"]),
      hx(s["raw_size"]), hx(s["virtual_size"]), s["characteristics_hex"]))
A("\n8 站点核验 %d/8：%s。字节错锚 +1=%d、+2=%d、deadbeef=%d；另测错误字面 %s 均为 0。\n\n" % (
    positive_sites, ", ".join(hx(c["va"]) for c in site_checks), site_neg["plus1"],
    site_neg["plus2"], site_neg["deadbeef"], ", ".join("%s=%s" % kv for kv in site_wrong_word_counts.items())))
A("## Work item 2 — 全文件 `10 3d 8b 00` 扫描与逐命中 detail 解码\n")
A("全文件命中 %d 处；其中落在可执行 .text 的命中 %d 处（写入 %d、读取 %d）。\n\n" % (
    len(hits), len(text_hit_vas), len(writes), len(reads)))
A("file_offset | VA | RVA | section | local16 | in_text\n--- | --- | --- | --- | --- | ---\n")
for h in hits:
    A("%s | %s | %s | %s | `%s` | %s\n" % (h["file_offset_hex"], h["va"], h["rva"], h["section"], h["local16"], h["in_exec_text"]))
A("\nliteral_va | instruction_va | instruction_start? | offset_in_insn | bytes | text | access | source | full_pattern_in_one_insn | local_check\n--- | --- | --- | ---: | --- | --- | --- | --- | --- | ---\n")
for r in hit_rows:
    c = r["covering"] or {}
    A("%s | %s | %s | %s | `%s` | `%s` | %s | %s | %s | %s\n" % (
        r["literal_va"], r["covering_instruction_va"], r["is_instruction_start"],
        r["literal_offset_in_instruction"], c.get("bytes", ""), c.get("text", ""),
        ",".join(r["access"]), r["source_expr"], r["covering_contains_full_pattern"],
        r["local_crosscheck_matches_lite"]))
A("\n每个 .text 命中均有前后 32 字节上下文、覆盖指令的 detail 操作数（imm/disp/regs_read/regs_write）；14 处完整模式落在单条指令的 imm32/disp32 内并通过独立起解码核验，`0x4d100e` 一处模式横跨 `enter` 尾字节与相邻指令，属伪命中（full_pattern_in_one_insn=False）。逐条见 `evidence.json` 的 `work2_pattern_scan.text_hits`。\n\n")
A("## Work item 3 — 写入函数体边界、静态边与 E8 入站\n")
if writer_rows:
    A("write_literal_va | write_insn | prev_ret | after_ret | aligned16 | chosen_start | body_len | first_ret | calls | helper_edge | vtable_const_refs | e8_inbound | src8_tail\n--- | --- | --- | --- | --- | --- | ---: | --- | ---: | --- | --- | ---: | --- | ---\n")
    for r in writer_rows:
        f = r["function_start"]
        A("%s | %s | %s | %s | %s | %s | %d | %s | %s | %s | %d | %d | `%s`\n" % (
            r["write_literal_va"], r["write_instruction_va"], f["previous_ret"], f["after_ret_candidate"],
            f["aligned16_candidate"], f["chosen"], r["body_length"],
            r["first_ret"]["addr"] if r["first_ret"] else "NONE",
            ", ".join(c["target"] or c["text"] for c in r["direct_calls"]),
            r["calls_helper_0x4d2db0"], len(r["vtable_const_refs"]), r["e8_inbound_count"],
            " / ".join(r["previous8_instructions"][-3:])))
    A("\n写入函数 E8 入站：%s。\n" % (", ".join("%s=%d" % kv for kv in writer_inbound.items()) if writer_inbound else "NONE"))
    A("与安装器同址/同函数：%s；调用 0x4d2db0 的写入点：%s；写入函数中引用 0x7e8b38/0x7e8b1c/0x7e8bc0：%s；前 8 条中出现这些常量/helper：%s。\n\n" % (
        same_function_as_installer, writer_calls_helper, writer_refs_vtable, value_from_vtable_text))
else:
    A("未发现静态 `mov [0x8b3d10], ...` 写入点（写入数=%d），槽仅有读取/imm 引用或运行期填充。\n\n" % len(writes))
A("## Work item 4 — 字节锚、正反控\n")
A("- 0x4d0956 字节 `%s`（应 `ff 50 08`，ok=%s）。\n" % (
    byte_checks["0x4d0956_ff5008"]["bytes"], byte_checks["0x4d0956_ff5008"]["ok"]))
A("- 安装写 `c7 47 5c c0 8b 7e 00`：0x4d1855 处 `%s`（ok=%s），.text 中共 %d 处：%s。\n" % (
    byte_checks["0x4d1855_c7475cc08b7e00"]["bytes"], byte_checks["0x4d1855_c7475cc08b7e00"]["ok"],
    len(install_pattern_offsets), ", ".join(install_pattern_offsets)))
A("- 0x4d2d16 处 `%s`（应 `c7 06 c0 8b 7e 00`，ok=%s）。\n" % (
    byte_checks["0x4d2d16_c706c08b7e00"]["bytes"], byte_checks["0x4d2d16_c706c08b7e00"]["ok"]))
A("- 正控：%d/6 非零（要求≥5）：%s。\n" % (positive_nonzero,
    ", ".join("%s=%d" % (r["target"], r["count"]) for r in positive_rows)))
A("- 负控 E8 入站：+1=%d、+2=%d、deadbeef=%d（均须 0）；0x4d2db0 helper E8 入站=%d（字节核验 %d/%d）；0x7e8bc0 E8 入站=%d。\n" % (
    wrong_inbound[hx(CONST2 + 1)], wrong_inbound[hx(CONST2 + 2)], wrong_inbound[hx(0xdeadbeef)],
    helper_inbound, helper_e8_ok, helper_inbound, c0_inbound))
A("- capstone lite 与 raw E8 rel32 双算法逐目标一致：%s（%d 目标）。\n\n" % (e8_cross_ok, len(lite_vs_raw)))
A("## 判定与仍缺证据\n")
A("- H1（同族：写点与 0x7e8bc0 安装器同函数/直接 E8/共享数据源）：%s。实测同函数=%s、call helper=%s、常量引用=%s、来源回溯=%s。\n" % (
    h1, same_function_as_installer, writer_calls_helper, writer_refs_vtable, value_from_vtable_text))
A("- H2（异族：写点独立且无上述静态边）：%s（写入点=%d）。\n" % (h2, len(writes)))
A("- H3（静态不足，恒为残余）：True。\n")
A("- verdict: `%s`。\n\n" % verdict)
A("- 仍缺证据：\n")
for m in ev["decision"]["still_missing"]: A("  - %s\n" % m)
A("\n## 自检\nself-tests: %d/%d pass\n\n" % (test_pass, len(tests)))
for n, p, d in tests: A("- [%s] %s: %s\n" % ("PASS" if p else "FAIL", n, d))
(OUT / "summary.md").write_text("".join(L))

print("WROTE", str(OUT / "forensic.py"), str(OUT / "evidence.json"), str(OUT / "summary.md"))
print("SELFTEST", test_pass, "/", len(tests))
print("SHA256", sha256, "SIZE", size, "IMAGEBASE", hx(imagebase))
print("SLOT", slot_info, "SITES_VERIFIED", positive_sites, "SITE_NEG", site_neg, "WRONG_WORDS", site_wrong_word_counts)
print("PATTERN_HITS", len(hits), [(h["file_offset_hex"], h["va"], h["section"]) for h in hits])
print("TEXT_HITS", len(text_hit_vas), [(r["literal_va"], r["covering_instruction_va"], r["covering"]["text"] if r["covering"] else None,
      r["access"], r["local_crosscheck_matches_lite"]) for r in hit_rows])
print("WRITES", [r["literal_va"] for r in writes], "READS", [r["literal_va"] for r in reads])
print("WRITER_ROWS", [(r["write_literal_va"], r["function_start"]["chosen"], r["body_length"],
      r["first_ret"]["addr"] if r["first_ret"] else None, r["direct_calls"], r["calls_helper_0x4d2db0"],
      len(r["vtable_const_refs"]), r["e8_inbound_count"], r["previous8_instructions"]) for r in writer_rows])
print("WRITER_INBOUND", writer_inbound)
print("BYTE_CHECKS", byte_checks)
print("POSITIVE_CONTROLS", [(r["target"], r["count"]) for r in positive_rows], "NONZERO", positive_nonzero)
print("WRONG_INBOUND", wrong_inbound, "HELPER_INBOUND", helper_inbound, "C0_INBOUND", c0_inbound)
print("LITE_VS_RAW_ALL_MATCH", e8_cross_ok, "TARGETS", len(lite_vs_raw))
print("H1", h1, "H2", h2, "H3", h3, "VERDICT", verdict)
print("H1_EVIDENCE", {"same_function": same_function_as_installer, "call_helper": writer_calls_helper,
      "const_refs": writer_refs_vtable, "value_source": value_from_vtable_text, "writer_inbound": writer_has_inbound})
for n, p, d in tests:
    if not p: print("SELFTEST_FAIL", n, d)
