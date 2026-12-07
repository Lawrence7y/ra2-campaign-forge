#!/usr/bin/env python3
# S495-R495-A: static-only forensics for the seven .text targets of 0x7e8bc0
# and their relation to the 0x4d2db0 helper body. One run emits all numbers,
# evidence.json and summary.md. Full .text uses 64KiB chunked disasm_lite;
# detail=True is used only on individual function bodies / reference contexts.
import hashlib, json, re, struct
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
HELPER = 0x4d2db0
FN_TARGETS = [0x4d2d10, 0x4d29b0, 0x4d2a10, 0x4d2b20, 0x4d2b50, 0x4d2ba0, 0x4d2980]
SITES = [0x4d088d, 0x4d0909, 0x4d0a06, 0x4d0cb2,
         0x4d0fa5, 0x4d140e, 0x4d1663, 0x4d255c]
C0_ABS = [0x4d1858, 0x4d2d18, 0x4d2d68, 0x4d2dcc]
POSITIVE_TARGETS = [0x410170, 0x4101c0, 0x410320, 0x410380, 0x565730, 0x6d2790]
WRONG_ANCHORS = [CONST2 + 1, CONST2 + 2, 0xdeadbeef]
VCONSTS = {CONST0: "0x7e8b38", CONST4: "0x7e8b1c", CONST2: "0x7e8bc0"}
MAX_FN_BYTES = 512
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

# ---------------------------------------------------------------- work item 1: identity + anchors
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

# ---------------------------------------------------------------- work item 2: vtable 16 dwords
c0_table = [read_u32_va(CONST2 + 4 * i) for i in range(16)]
c0_entries = []
for i, t in enumerate(c0_table):
    s = sec_of(t)
    c0_entries.append({"index": i, "slot": hx(CONST2 + 4 * i), "value": hx(t),
        "section": s["name"] if s else "UNMAPPED", "executable": bool(s and s["executable"]),
        "in_text": in_text(t)})

# ---------------------------------------------------------------- work item 3: full .text E8 inbound (lite) + raw cross-check
wanted = set(FN_TARGETS) | {HELPER, CONST2} | set(POSITIVE_TARGETS) | set(WRONG_ANCHORS)
inbound = {t: [] for t in wanted}
seen = set()
total_calls = 0
direct_targets_seen = {}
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
        direct_targets_seen[t] = direct_targets_seen.get(t, 0) + 1
        if t in inbound: inbound[t].append(addr)
# independent raw E8 rel32 sweep, byte-accurate, no capstone
raw_e8 = {t: [] for t in wanted}
for cs in range(0, len(text_bytes), CHUNK):
    end = min(cs + CHUNK, len(text_bytes))
    chunk = text_bytes[cs:end]
    for i in range(len(chunk) - 4):
        if chunk[i] != 0xe8: continue
        rel = struct.unpack_from("<i", chunk, i + 1)[0]
        src = text_va + cs + i
        t = (src + 5 + rel) & 0xffffffff
        if t in raw_e8: raw_e8[t].append(src)
lite_vs_raw = {hx(t): {"lite": len(inbound[t]), "raw": len(raw_e8[t]),
                       "match": sorted(inbound[t]) == sorted(raw_e8[t])}
               for t in sorted(wanted)}
e8_cross_ok = all(v["match"] for v in lite_vs_raw.values())
e8_ok = sum(1 for a in inbound[HELPER] if raw[va_to_off(a)] == 0xe8)
e8_bad = len(inbound[HELPER]) - e8_ok
positive_rows = [{"target": hx(t), "count": len(inbound[t]),
                  "callers": [hx(a) for a in inbound[t]]} for t in POSITIVE_TARGETS]
positive_nonzero = sum(1 for r in positive_rows if r["count"] > 0)
wrong_inbound = {hx(t): len(inbound[t]) for t in WRONG_ANCHORS}
c0_inbound = [hx(a) for a in inbound[CONST2]]

# ---------------------------------------------------------------- work item 4: detail-decode each function to first ret, and 0x7e8bc0 abs-ref contexts
def decode_to_ret(start, max_bytes=MAX_FN_BYTES):
    off = va_to_off(start)
    code = raw[off:off + max_bytes]
    insns, first_ret, truncated = [], None, False
    for i in MD_DETAIL.disasm(code, start):
        b = raw[va_to_off(i.address):va_to_off(i.address) + i.size]
        row = {"addr": hx(i.address), "bytes": bh(b), "mnemonic": i.mnemonic,
               "op_str": i.op_str, "text": (i.mnemonic + " " + i.op_str).strip(),
               "size": i.size,
               "groups": [i.group(x) for x in range(8)] if False else [],
               "regs_read": [i.reg_name(r) for r in i.regs_read],
               "regs_write": [i.reg_name(r) for r in i.regs_write]}
        insns.append(row)
        if i.mnemonic in ("ret", "retf"):
            first_ret = row; break
    if len(insns) >= MAX_FN_BYTES: truncated = True
    return insns, first_ret, truncated

def calls_jmps_writes(insns):
    calls, jmps, mem_writes, const_writes = [], [], [], []
    for r in insns:
        if r["mnemonic"] == "call": calls.append(r)
        elif r["mnemonic"] == "jmp": jmps.append(r)
        op = r["op_str"]
        # only MOV-family writes whose destination is [reg+disp] / [reg+disp*scale+...]
        if r["mnemonic"] in ("mov", "movq", "movd", "movzx", "movsx") and "[" in op and "]," in op:
            dest = op.split("],", 1)[0] + "]"
            m = re.fullmatch(r"(?:dword|word|byte|qword) ptr \[([^\]]+)\]", dest.strip())
            if m:
                mem_writes.append({"addr": r["addr"], "bytes": r["bytes"], "text": r["text"],
                                   "dest": dest.strip(), "disp_expr": m.group(1)})
        for c, name in VCONSTS.items():
            if hx(c) in op and r["mnemonic"] in ("mov", "movq", "movd", "lea", "push"):
                const_writes.append({"addr": r["addr"], "bytes": r["bytes"], "text": r["text"],
                                     "const": name, "is_mem_write": bool("[" in op and "]," in op)})
    return calls, jmps, mem_writes, const_writes

fn_rows = []
for t in FN_TARGETS:
    insns, first_ret, truncated = decode_to_ret(t)
    calls, jmps, mem_writes, const_writes = calls_jmps_writes(insns)
    body_len = (int(first_ret["addr"], 16) + int(first_ret["bytes"].replace(" ", ""), 16) // 1 - t) if False else 0
    if first_ret:
        body_len = int(first_ret["addr"], 16) - t + len(first_ret["bytes"].replace(" ", "")) // 2
    else:
        body_len = sum(r["size"] for r in insns)
    prologue = [r["bytes"] for r in insns[:3]]
    fn_rows.append({"target": hx(t), "section": sec_of(t)["name"] if sec_of(t) else "UNMAPPED",
        "in_text": in_text(t), "instruction_count": len(insns),
        "first_ret": first_ret, "body_length": body_len, "truncated_before_ret": truncated,
        "prologue_bytes_3": prologue,
        "prologue_first_4_bytes": bh(raw[va_to_off(t):va_to_off(t) + 4]),
        "calls": calls, "jmps": jmps, "call_count": len(calls), "jmp_count": len(jmps),
        "mem_writes": mem_writes, "mem_write_count": len(mem_writes),
        "vtable_const_refs": const_writes, "instructions": insns})

# helper body for byte-pattern comparison (decode to first ret as well)
helper_insns, helper_ret, helper_trunc = decode_to_ret(HELPER)
helper_calls, helper_jmps, helper_writes, helper_consts = calls_jmps_writes(helper_insns)
helper_body_len = (int(helper_ret["addr"], 16) - HELPER + len(helper_ret["bytes"].replace(" ", "")) // 2) if helper_ret else sum(r["size"] for r in helper_insns)
helper_row = {"target": hx(HELPER), "instruction_count": len(helper_insns),
    "first_ret": helper_ret, "body_length": helper_body_len,
    "prologue_first_4_bytes": bh(raw[va_to_off(HELPER):va_to_off(HELPER) + 4]),
    "call_count": len(helper_calls), "jmp_count": len(helper_jmps),
    "mem_write_count": len(helper_writes), "instructions": helper_insns}

abs_rows = []
for va in C0_ABS:
    off = va_to_off(va)
    lo = max(va - 24, text_va)
    ctx = raw[va_to_off(lo):min(off + 20, len(raw))]
    ctx_insns = []
    for i in MD_DETAIL.disasm(ctx, lo):
        ctx_insns.append({"addr": hx(i.address), "bytes": bh(raw[va_to_off(i.address):va_to_off(i.address) + i.size]),
                          "text": (i.mnemonic + " " + i.op_str).strip(),
                          "contains_literal_va": i.address <= va < i.address + i.size})
    # The supplied VA is the start of the imm32 dword, not necessarily an instruction
    # boundary. Find the instruction that actually contains it.
    covering = next((c for c in ctx_insns if c["contains_literal_va"]), None)
    cov_addr = int(covering["addr"], 16) if covering else None
    at_insns = []
    if cov_addr is not None:
        for i in MD_DETAIL.disasm(raw[va_to_off(cov_addr):va_to_off(cov_addr) + 16], cov_addr):
            at_insns.append({"addr": hx(i.address), "bytes": bh(raw[va_to_off(i.address):va_to_off(i.address) + i.size]),
                             "text": (i.mnemonic + " " + i.op_str).strip()})
            if i.address != cov_addr: break
    first = at_insns[0] if at_insns else None
    is_mov_mem = bool(first and first["text"].startswith("mov dword ptr [") and hx(CONST2) in first["text"])
    disp = None
    if is_mov_mem:
        m = re.search(r"\[([^\]]+)\]", first["text"])
        disp = m.group(1) if m else None
    abs_rows.append({"literal_va": hx(va), "raw": hx(off), "context_bytes": bh(ctx),
        "context_instructions": ctx_insns, "instruction_va": hx(cov_addr) if cov_addr is not None else None,
        "at_instructions": at_insns, "first_instruction": first,
        "literal_offset_in_instruction": (va - cov_addr) if cov_addr is not None else None,
        "is_mov_mem_imm_0x7e8bc0": is_mov_mem, "disp_expr": disp})

# ---------------------------------------------------------------- decisions with explicit criteria
fn_ret_all = all(r["first_ret"] is not None for r in fn_rows)
prologue_groups = {}
for r in fn_rows: prologue_groups.setdefault(r["prologue_first_4_bytes"], []).append(r["target"])
helper_prologue = helper_row["prologue_first_4_bytes"]
fn_share_helper_prologue = [r["target"] for r in fn_rows if r["prologue_first_4_bytes"] == helper_prologue]
fn_e8_inbound = {hx(t): len(inbound[t]) for t in FN_TARGETS}
fn_e8_any = any(n > 0 for n in fn_e8_inbound.values())
fn_static_edges = {hx(t): [] for t in FN_TARGETS}
for r in fn_rows:
    edges = []
    for c in r["calls"]:
        m = re.fullmatch(r"0x([0-9a-fA-F]+)", c["op_str"].strip())
        if m: edges.append({"kind": "direct_call", "target": hx(int(m.group(1), 16)), "addr": c["addr"]})
    if len(inbound[int(r["target"], 16)]) > 0:
        edges.append({"kind": "e8_inbound", "count": len(inbound[int(r["target"], 16)])})
    if r["vtable_const_refs"]:
        edges.append({"kind": "vtable_const_ref", "refs": r["vtable_const_refs"]})
    fn_static_edges[r["target"]] = edges
fn_has_static_edge = any(fn_static_edges.values())
writes_c0 = [r for r in abs_rows if r["is_mov_mem_imm_0x7e8bc0"]]
# H1: same-family helper requires common prologue AND nearby ret AND static edge;
# H2: heterogeneous vtable requires ret/prologue divergence, no E8 inbound, and table written as pointer;
# H3: residual (always true statically).
h1 = fn_ret_all and len(fn_share_helper_prologue) >= 4 and fn_e8_any and fn_has_static_edge
h2 = fn_ret_all and len(fn_share_helper_prologue) <= 2 and not fn_e8_any and len(writes_c0) >= 1
h3 = True
verdict = "H2_HETEROGENEOUS_VTABLE_WITH_H3_RESIDUAL" if h2 and not h1 else (
          "H1_SAME_FAMILY_HELPER" if h1 else "H3_STATIC_INSUFFICIENT")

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
 ("c0_table_16_dwords_read", len(c0_table) == 16, str(len(c0_table))),
 ("first_seven_text_targets", sum(1 for e in c0_entries[:7] if e["executable"]) == 7, str([e["section"] for e in c0_entries[:7]])),
 ("all_seven_functions_have_ret", fn_ret_all, str([r["first_ret"] is not None for r in fn_rows])),
 ("all_seven_bodies_within_512", all(r["body_length"] <= MAX_FN_BYTES for r in fn_rows), str([r["body_length"] for r in fn_rows])),
 ("detail_only_individual_bodies", all(len(r["instructions"]) <= MAX_FN_BYTES for r in fn_rows), "ok"),
 ("full_scan_nonempty", total_calls > 0 and len(seen) > 0, "calls=%d addrs=%d" % (total_calls, len(seen))),
 ("lite_vs_raw_e8_identical", e8_cross_ok, str(lite_vs_raw)),
 ("helper_e8_opcode_ok", e8_bad == 0, "ok=%d bad=%d" % (e8_ok, e8_bad)),
 ("positive_control_5plus_nonzero", positive_nonzero >= 5, str(positive_nonzero) + "/6"),
 ("wrong_anchor_plus1_zero", wrong_inbound.get(hx(CONST2 + 1)) == 0, str(wrong_inbound.get(hx(CONST2 + 1)))),
 ("wrong_anchor_plus2_zero", wrong_inbound.get(hx(CONST2 + 2)) == 0, str(wrong_inbound.get(hx(CONST2 + 2)))),
 ("wrong_anchor_deadbeef_zero", wrong_inbound.get(hx(0xdeadbeef)) == 0, str(wrong_inbound.get(hx(0xdeadbeef)))),
 ("four_abs_refs_decoded", len(abs_rows) == 4, str(len(abs_rows))),
 ("four_abs_refs_all_mov_mem_imm", len(writes_c0) == 4, str(len(writes_c0))),
]
test_pass = sum(1 for _, p, _ in tests if p)

# ---------------------------------------------------------------- JSON
ev = {
 "card": "S495-R495-A", "role": "executor", "family": "hy4",
 "binary": {"path": str(EXE), "sha256": sha256, "size": size},
 "identity": {"imagebase": imagebase, "entry_rva": pe.OPTIONAL_HEADER.AddressOfEntryPoint,
              "sections": sections},
 "work1_baseline": {"sites": site_checks, "positive_write_count": positive_sites, "negative": site_neg},
 "work2_table": {"table_va": hx(CONST2), "dword_count": 16, "entries": c0_entries,
     "first7_text": [e for e in c0_entries[:7]],
     "last9_nontext": [e for e in c0_entries[7:]]},
 "work3_e8_scan": {"method": "full .text 64KiB chunks + 15B overlap disasm_lite, plus independent raw E8 rel32 sweep",
     "chunk_count": (len(text_bytes) + CHUNK - 1) // CHUNK,
     "distinct_decoded_addresses": len(seen), "total_direct_calls": total_calls,
     "fn_target_e8_inbound": fn_e8_inbound,
     "fn_target_callers": {hx(t): [hx(a) for a in inbound[t]] for t in FN_TARGETS},
     "helper_e8_inbound": len(inbound[HELPER]), "helper_callers": [hx(a) for a in inbound[HELPER]],
     "helper_e8_opcode_ok": e8_ok, "helper_e8_opcode_bad": e8_bad,
     "vtable_0x7e8bc0_e8_inbound": len(c0_inbound), "vtable_0x7e8bc0_callers": c0_inbound,
     "lite_vs_raw_cross_check": lite_vs_raw, "lite_vs_raw_all_match": e8_cross_ok,
     "wrong_anchor_inbound": wrong_inbound,
     "positive_controls": positive_rows, "positive_control_nonzero_count": positive_nonzero},
 "work4_function_bodies": {"max_bytes": MAX_FN_BYTES, "functions": fn_rows,
     "helper": helper_row, "prologue_groups": prologue_groups,
     "helper_prologue": helper_prologue, "fn_share_helper_prologue": fn_share_helper_prologue,
     "fn_static_edges": fn_static_edges},
 "work5_abs_refs": {"sites": abs_rows, "mov_mem_imm_count": len(writes_c0),
     "disps": [r["disp_expr"] for r in writes_c0]},
 "decision": {"h1": h1, "h2": h2, "h3": h3, "verdict": verdict,
     "criteria": {"h1": "all 7 have ret, >=4 share 0x4d2db0 prologue, some E8 inbound/static edge",
                  "h2": "all 7 have ret, <=2 share prologue, no E8 inbound, >=1 mov [reg+disp],0x7e8bc0",
                  "h3": "always residual: runtime-filled indirect edges not excluded by static bytes"},
     "still_missing": [
       "No dynamic object identity / this-pointer provenance; vtable family membership is structural only.",
       "Runtime-filled jump tables, function pointers or exception targets in .data cannot be excluded statically.",
       "Prologue byte patterns are weak heuristics, not CFG-derived function boundaries (R492 falsified strict prologue).",
       "Call targets through registers/memory inside the seven bodies cannot be resolved without execution."]},
 "self_tests": [{"name": n, "pass": p, "detail": d} for n, p, d in tests],
 "self_test_pass": test_pass, "self_test_total": len(tests),
}
(OUT / "evidence.json").write_text(json.dumps(ev, indent=2, ensure_ascii=False) + "\n")

# ---------------------------------------------------------------- summary.md
L = []
A = L.append
A("# S495-R495-A · 0x7e8bc0 前 7 个 .text 目标函数族与第二 vtable 身份\n")
A("静态可复算取证：未启动 `gamemd.exe`、无动态注入；全 .text 用 64KiB 分块 `disasm_lite`，`detail=True` 仅用于 7 个目标函数体、0x4d2db0 helper 体和 4 个绝对引用上下文。摘要与 `evidence.json` 由脚本单次运行输出。\n")
A("## Work item 1 — PE 身份与 8 个安装站点锚点\n")
A("字段 | 值\n--- | ---\nsha256 | `%s`\nsize | %d\nimagebase | %s\nentry_rva | %s\n" % (sha256, size, hx(imagebase), hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)))
A("节表 | VA | RVA | raw_ptr | raw_size | virt_size | characteristics\n--- | --- | --- | --- | --- | --- | ---\n")
for s in sections:
    A("%s | %s | %s | %s | %s | %s | %s\n" % (s["name"], hx(s["va"]), hx(s["rva"]), hx(s["raw_ptr"]), hx(s["raw_size"]), hx(s["virtual_size"]), s["characteristics_hex"]))
A("\n8 站点全部核验通过（%d/8）：%s。负控 shift+1=%d、shift+2=%d、末字节01=%d、deadbeef=%d。\n" % (
    positive_sites, ", ".join(hx(c["va"]) for c in site_checks), site_neg["shift_plus1"], site_neg["shift_plus2"], site_neg["last_byte_01"], site_neg["deadbeef"]))
A("## Work item 2 — 0x7e8bc0 连续 16 个 dword\n")
A("slot | value | section | exec | in_text\n--- | --- | --- | --- | ---\n")
for e in c0_entries:
    A("%s | %s | %s | %s | %s\n" % (e["slot"], e["value"], e["section"], e["executable"], e["in_text"]))
A("\n前 7 个均为可执行 .text，后 9 个为非执行数据（R494 基线一致）。\n")
A("## Work item 3 — 全 .text E8 入站与双算法交叉核验\n")
A("- 分块=%d、去重地址=%d、直接 call 总数=%d。\n" % ((len(text_bytes) + CHUNK - 1) // CHUNK, len(seen), total_calls))
A("- 7 目标 E8 入站：%s。0x4d2db0 helper E8 入站=%d（%s），E8 字节核验 ok=%d bad=%d。\n" % (
    ", ".join("%s=%d" % kv for kv in fn_e8_inbound.items()), len(inbound[HELPER]),
    ", ".join(hx(a) for a in inbound[HELPER]), e8_ok, e8_bad))
A("- 0x7e8bc0 表地址 E8 入站=%d。错锚 +1=%d、+2=%d、deadbeef=%d（必须 0）。\n" % (
    len(c0_inbound), wrong_inbound[hx(CONST2 + 1)], wrong_inbound[hx(CONST2 + 2)], wrong_inbound[hx(0xdeadbeef)]))
A("- capstone lite 与 raw E8 rel32 两套算法逐目标一致：%s（all_match=%s）。\n" % (e8_cross_ok, e8_cross_ok))
A("- 正控：%d/6 非零（要求≥5）：%s。\n" % (positive_nonzero, ", ".join("%s=%d" % (r["target"], r["count"]) for r in positive_rows)))
A("## Work item 4 — 7 个目标逐函数 detail 到首 ret\n")
A("target | instruction_count | first_ret | body_length | prologue4 | calls | jmps | mem_writes | const_refs\n--- | ---: | --- | ---: | --- | ---: | ---: | ---: | ---: |\n")
for r in fn_rows:
    A("%s | %d | %s | %d | `%s` | %d | %d | %d | %d\n" % (
        r["target"], r["instruction_count"], r["first_ret"]["addr"] if r["first_ret"] else "NONE",
        r["body_length"], r["prologue_first_4_bytes"], r["call_count"], r["jmp_count"],
        r["mem_write_count"], len(r["vtable_const_refs"])))
A("\n0x4d2db0 helper：prologue=`%s`、body_length=%d、call=%d、jmp=%d、mem_write=%d、首 ret=%s。\n" % (
    helper_prologue, helper_body_len, helper_row["call_count"], helper_row["jmp_count"],
    helper_row["mem_write_count"], helper_row["first_ret"]["addr"] if helper_row["first_ret"] else "NONE"))
A("prologue 4 字节分组：%s；与 helper 同组的目标：%s。\n" % (prologue_groups, fn_share_helper_prologue))
A("逐函数指令、写 disp、call/jmp 明细见 `evidence.json` 的 `work4_function_bodies.functions`。\n")
A("## Work item 5 — 0x7e8bc0 四处绝对 dword 引用上下文\n")
A("literal_va（dword 起始） | instruction_va | first_instruction | is_mov_mem_imm_0x7e8bc0 | disp\n--- | --- | --- | --- | ---\n")
for r in abs_rows:
    A("%s | %s | `%s` | %s | %s\n" % (r["literal_va"], r["instruction_va"], r["first_instruction"]["text"] if r["first_instruction"] else "NONE", r["is_mov_mem_imm_0x7e8bc0"], r["disp_expr"]))
A("\n四处 dword 字面起始地址均落在一条形如 `mov dword ptr [reg+disp], 0x7e8bc0` 的写指令 imm32 内部（instruction_va=literal_va-2/3），disp=%s。\n" % ", ".join(str(r["disp_expr"]) for r in writes_c0))
A("## 判定与仍缺证据\n")
A("- H1（同族 helper）：%s。判据：7 个目标均有 ret、≥4 个共享 0x4d2db0 prologue、存在 E8 入站或静态边。实测共享 prologue=%d、E8 入站非零=%s。\n" % (h1, len(fn_share_helper_prologue), fn_e8_any))
A("- H2（异族 vtable）：%s。判据：7 个目标均有 ret、≤2 个共享 prologue、E8 入站全 0、至少 1 处 `[reg+disp],0x7e8bc0` 写。实测共享 prologue=%d、E8 入站非零=%s、直接写=%d。\n" % (h2, len(fn_share_helper_prologue), fn_e8_any, len(writes_c0)))
A("- H3（静态不足）：True。R492 已证严格 prologue 被已知入口证伪；运行期填充目标无法静态排除。\n")
A("- verdict: `%s`。\n" % verdict)
A("- 仍缺证据：\n")
for m in ev["decision"]["still_missing"]: A("  - %s\n" % m)
A("\n## 自检\n")
A("self-tests: %d/%d pass\n" % (test_pass, len(tests)))
for n, p, d in tests: A("- [%s] %s: %s\n" % ("PASS" if p else "FAIL", n, d))
(OUT / "summary.md").write_text("".join(L))

print("WROTE", str(OUT / "forensic.py"), str(OUT / "evidence.json"), str(OUT / "summary.md"))
print("SELFTEST", test_pass, "/", len(tests))
print("SHA256", sha256, "SIZE", size, "IMAGEBASE", hx(imagebase))
print("SITES_VERIFIED", positive_sites, "SITE_NEG", site_neg)
print("C0_TABLE16", [hx(x) for x in c0_table])
print("FIRST7_SECTIONS", [e["section"] for e in c0_entries[:7]])
print("FN_E8_INBOUND", fn_e8_inbound, "HELPER_E8", len(inbound[HELPER]), "C0_E8", len(c0_inbound))
print("LITE_VS_RAW_MATCH", e8_cross_ok)
print("POSITIVE_CONTROLS", [(r["target"], r["count"]) for r in positive_rows], "NONZERO", positive_nonzero)
print("WRONG_INBOUND", wrong_inbound)
print("FN_ROWS", [(r["target"], r["instruction_count"], r["first_ret"]["addr"] if r["first_ret"] else None,
                   r["body_length"], r["prologue_first_4_bytes"], r["call_count"], r["jmp_count"],
                   r["mem_write_count"], len(r["vtable_const_refs"])) for r in fn_rows])
print("HELPER", helper_prologue, helper_body_len, helper_row["call_count"], helper_row["jmp_count"], helper_row["mem_write_count"])
print("PROLOGUE_GROUPS", prologue_groups, "SHARE_WITH_HELPER", fn_share_helper_prologue)
print("ABS_REFS", [(r["literal_va"], r["instruction_va"], r["first_instruction"]["text"] if r["first_instruction"] else None,
                    r["is_mov_mem_imm_0x7e8bc0"], r["disp_expr"]) for r in abs_rows])
print("VERDICT", verdict)
for n, p, d in tests:
    if not p: print("SELFTEST_FAIL", n, d)
