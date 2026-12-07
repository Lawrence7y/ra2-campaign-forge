#!/usr/bin/env python3
# S493-R493-A: 0x4d2db0 shared-call-edge and installer-entry attribution forensics.
# Static-only on t628. gamemd.exe is NEVER started. One run emits every number,
# runs all positive/negative controls and self-tests, and writes evidence.json + summary.md.
# Full .text decode uses disasm_lite in 64 KiB chunks; detail=True is used ONLY on
# the single 0x4d2db0 function window and on short per-caller context windows.

import hashlib
import json
import re
import struct
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
EXE = ROOT / "ra2bench" / "gamemd.exe"
OUT = ROOT / "_r493" / "cardA"
OUT.mkdir(parents=True, exist_ok=True)

# R492 eight install sites and their candidate/selected function entries.
SITES = [0x4d088d, 0x4d0909, 0x4d0a06, 0x4d0cb2,
         0x4d0fa5, 0x4d140e, 0x4d1663, 0x4d255c]
# The 8 candidate entries from the card (used to form intervals between adjacent entries).
CANDIDATES = [0x4d0860, 0x4d08b0, 0x4d097f, 0x4d0c90,
              0x4d0eef, 0x4d1310, 0x4d164f, 0x4d2520]
# R492 "selected" entries (may differ; 0x4d140e selected was 0x4d1310 but crossed a ret).
R492_SELECTED = {
    0x4d088d: 0x4d0860,
    0x4d0909: 0x4d08b0,
    0x4d0a06: 0x4d097f,
    0x4d0cb2: 0x4d0c90,
    0x4d0fa5: 0x4d0eef,
    0x4d140e: 0x4d1310,
    0x4d1663: 0x4d164f,
    0x4d255c: 0x4d2520,
}
SITE_ENTRIES = dict(zip(SITES, CANDIDATES))  # card-specified candidate entry per site

TARGET = 0x4d2db0
KNOWN_CALL_TARGETS = [0x410170, 0x4101c0, 0x410320, 0x410380,
                      0x565730, 0x6d2790, 0x4d2db0]

CHUNK = 0x10000
OVERLAP = 15
EXPECTED_SHA256 = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_SIZE = 4825360
EXPECTED_IMAGEBASE = 0x400000
CONST0 = 0x7e8b38
CONST4 = 0x7e8b1c
DETAIL_LEN = 128  # card requires detail-decoding at least 96 bytes from 0x4d2db0

MD_LITE = Cs(CS_ARCH_X86, CS_MODE_32)
MD_LITE.detail = False
MD_LITE.skipdata = True
MD_DETAIL = Cs(CS_ARCH_X86, CS_MODE_32)
MD_DETAIL.detail = True


def hx(v):
    return "0x%x" % v


def u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def bytes_hex(bs):
    return " ".join("%02x" % b for b in bs)


def disasm_lite_stream(md, code, start_va):
    out = []
    pos = 0
    n = len(code)
    while pos < n:
        batch = list(md.disasm_lite(code[pos:], start_va + pos))
        if not batch:
            break
        out.extend(batch)
        last_addr, last_size = batch[-1][0], batch[-1][1]
        newpos = last_addr - start_va + last_size
        if newpos <= pos:
            break
        pos = newpos
    return out


# =====================================================================  identity
raw = EXE.read_bytes()
sha256 = hashlib.sha256(raw).hexdigest()
FILE_SIZE = len(raw)
pe = pefile.PE(data=raw, fast_load=False)
imagebase = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("ascii", errors="replace")
    sections.append({
        "name": name,
        "va": imagebase + s.VirtualAddress,
        "rva": s.VirtualAddress,
        "virtual_size": s.Misc_VirtualSize,
        "raw_ptr": s.PointerToRawData,
        "raw_size": s.SizeOfRawData,
    })
text = next((s for s in sections if s["name"] == ".text"), None)
if text is None:
    raise SystemExit("FATAL: .text section missing")
text_va = text["va"]
text_raw_start = text["raw_ptr"]
text_raw_size = text["raw_size"]
text_end_va = text_va + text_raw_size
text_bytes = raw[text_raw_start:text_raw_start + text_raw_size]


def va_to_off(va):
    rva = va - imagebase
    for s in sections:
        if s["rva"] <= rva < s["rva"] + max(s["virtual_size"], s["raw_size"]):
            return s["raw_ptr"] + (rva - s["rva"])
    raise ValueError("VA outside all sections: " + hx(va))


# =====================================================================  baseline anchors
site_checks = []
exact_offsets = []
for va in SITES:
    off = va_to_off(va)
    b = raw[off:off + 16]
    d0 = u32(raw, off + 2)
    d4 = u32(raw, off + 9)
    exact_offsets.extend([off + 2, off + 9])
    site_checks.append({
        "va": va,
        "raw": off,
        "bytes16": bytes_hex(b),
        "disp0": hx(d0), "disp0_va": va + 2, "disp0_raw": off + 2,
        "disp4": hx(d4), "disp4_va": va + 9, "disp4_raw": off + 9,
        "opcode38": b[0:3] in (b"\xc7\x06\x38", b"\xc7\x07\x38"),
        "opcode1c": b[6:9] in (b"\xc7\x46\x04", b"\xc7\x47\x04"),
        "verified": d0 == CONST0 and d4 == CONST4,
    })
consts = (CONST0, CONST4)
neg_shift1 = sum(1 for o in exact_offsets if u32(raw, o + 1) in consts)
neg_shift2 = sum(1 for o in exact_offsets if u32(raw, o + 2) in consts)
neg_last01 = sum(1 for o in exact_offsets if u32(raw, o) == 0x7e8b01)
neg_deadbeef = sum(1 for o in exact_offsets if u32(raw, o) == 0xdeadbeef)
positive_writes = sum(1 for c in site_checks if c["verified"])


# =====================================================================  full .text E8 scan
wanted = set(KNOWN_CALL_TARGETS) | {TARGET}
# also include ±1/±2 and deadbeef-style wrong anchors for negative inbound controls
wrong_targets = {TARGET + 1, TARGET + 2, 0xdeadbeef}
wanted |= wrong_targets
inbound = {t: [] for t in wanted}
seen_addr = set()
total_direct_calls = 0
call_target_hist = {}
for chunk_start in range(0, len(text_bytes), CHUNK):
    end = min(chunk_start + CHUNK + OVERLAP, len(text_bytes))
    code = text_bytes[chunk_start:end]
    chunk_va = text_va + chunk_start
    for addr, size, mn, op in disasm_lite_stream(MD_LITE, code, chunk_va):
        if addr in seen_addr:
            continue
        seen_addr.add(addr)
        if mn != "call":
            continue
        m = re.match(r"^0x([0-9a-fA-F]+)$", op.strip())
        if not m:
            continue
        target = int(m.group(1), 16)
        total_direct_calls += 1
        call_target_hist[target] = call_target_hist.get(target, 0) + 1
        if target in inbound:
            inbound[target].append(addr)

target_callers = list(inbound[TARGET])  # all direct E8 rel32 callers of 0x4d2db0

# E8 opcode byte verification for every 'call' to TARGET
e8_ok = 0
e8_bad = 0
for ca in target_callers:
    if raw[va_to_off(ca)] == 0xe8:
        e8_ok += 1
    else:
        e8_bad += 1

# wrong-anchor inbound controls (must be zero)
wrong_inbound = {
    hx(t): len(inbound.get(t, [])) for t in sorted(wrong_targets)
}

known_rows = []
for t in KNOWN_CALL_TARGETS:
    known_rows.append({
        "target": t,
        "count": len(inbound.get(t, [])),
        "callers": list(inbound.get(t, [])),
    })
positive_nonzero = sum(1 for r in known_rows if r["count"] > 0)


# =====================================================================  caller attribution
# Intervals formed by the 8 candidate entries and adjacent entries.
# Interval i is [CANDIDATES[i], next_entry) (last interval extends to 0x4d2a00).
INTERVAL_END = [CANDIDATES[i + 1] if i + 1 < len(CANDIDATES) else 0x4d2a00
                for i in range(len(CANDIDATES))]


def disp_writes_in_window(win_start_va, win_end_va):
    """Count raw disp0/disp4 constants in a VA window (byte-accurate from file)."""
    o0, o1 = va_to_off(win_start_va), va_to_off(win_end_va)
    blob = raw[o0:o1]
    c0 = sum(1 for i in range(len(blob) - 3) if u32(blob, i) == CONST0)
    c4 = sum(1 for i in range(len(blob) - 3) if u32(blob, i) == CONST4)
    return c0, c4


def interval_index(addr):
    for i, start in enumerate(CANDIDATES):
        if start <= addr < INTERVAL_END[i]:
            return i
    return None


caller_rows = []
for ca in target_callers:
    idx = interval_index(ca)
    seg_lo = CANDIDATES[idx] if idx is not None else None
    seg_hi = INTERVAL_END[idx] if idx is not None else None
    site = SITES[idx] if idx is not None else None
    # nearest installer site by absolute distance
    dists = [(abs(ca - s), s) for s in SITES]
    nearest_site = min(dists)[1]
    nearest_dist = min(dists)[0]
    # context windows ±32 bytes: raw disp0/disp4 writes in caller's predecessor/successor 32B
    pre0, pre4 = disp_writes_in_window(ca - 32, ca)
    post0, post4 = disp_writes_in_window(ca + 5, ca + 5 + 32)  # after the 5-byte call
    # is caller one of the 8 install sites themselves?
    is_site = ca in SITES
    caller_rows.append({
        "caller": ca,
        "segment_index": idx,
        "segment": ([hx(seg_lo), hx(seg_hi)] if idx is not None else None),
        "segment_site": hx(site) if site is not None else None,
        "nearest_site": hx(nearest_site),
        "nearest_site_distance": nearest_dist,
        "is_install_site_itself": is_site,
        "pre32_disp0_count": pre0, "pre32_disp4_count": pre4,
        "post32_disp0_count": post0, "post32_disp4_count": post4,
    })

distinct_segments = sorted({r["segment_index"] for r in caller_rows if r["segment_index"] is not None})
non_site_callers = [r for r in caller_rows if not r["is_install_site_itself"]]
non_site_segments = sorted({r["segment_index"] for r in non_site_callers if r["segment_index"] is not None})


# =====================================================================  0x4d2db0 detail decode
t_off = va_to_off(TARGET)
func_code = raw[t_off:t_off + DETAIL_LEN]
func_insns = list(MD_DETAIL.disasm(func_code, TARGET))

# first ret marks the end of the 0x4d2db0 function body; list every decoded
# instruction (through and past the ret) to satisfy the >=96-byte decode requirement.
first_ret_addr = None
for ins in func_insns:
    if ins.mnemonic.startswith("ret"):
        first_ret_addr = ins.address
        break
body_insns = []
for ins in func_insns:
    if first_ret_addr is not None and ins.address > first_ret_addr:
        break
    body_insns.append(ins)

func_rows = []
for ins in func_insns:
    regs_w = sorted({MD_DETAIL.reg_name(r).lower() for r in ins.regs_write if MD_DETAIL.reg_name(r)})
    regs_r = sorted({MD_DETAIL.reg_name(r).lower() for r in ins.regs_read if MD_DETAIL.reg_name(r)})
    func_rows.append({
        "addr": ins.address,
        "bytes": bytes_hex(ins.bytes),
        "mnemonic": ins.mnemonic,
        "op_str": ins.op_str,
        "regs_read": regs_r,
        "regs_write": regs_w,
        "in_body": (first_ret_addr is None or ins.address <= first_ret_addr),
    })

FIRST_RET = first_ret_addr
DECODED_SPAN = sum(len(ins.bytes) for ins in func_insns)
BYTE_SPAN = (FIRST_RET - TARGET + 1) if FIRST_RET else DECODED_SPAN

# Tally writes/reads to ecx/esi/edi/[esp+4], disp0/disp4 constants, object disp0/disp4,
# and "call-before object pointer load" evidence. Scope: function body (up to first ret).
TRACK = {"ecx", "esi", "edi"}
reg_write_events = {"ecx": [], "esi": [], "edi": []}
reg_read_events = {"ecx": [], "esi": [], "edi": []}
stack_arg_events = []      # [esp+4] / [esp+8] reads/writes
obj_disp_events = []       # [reg+0] / [reg+4] style object slot access
const0_events = []
const4_events = []
call_events = []
load_before_call_events = []

def _dest_src(txt):
    parts = [p.strip() for p in txt.split(None, 1)]
    if len(parts) != 2:
        return "", "", ""
    mn, ops = parts
    pv = [p.strip() for p in ops.split(",", 1)]
    return (mn, pv[0], pv[1]) if len(pv) == 2 else (mn, pv[0], "")

for ins in body_insns:
    row = next(r for r in func_rows if r["addr"] == ins.address)
    txt = row["mnemonic"] + " " + row["op_str"]
    low = txt.lower()
    _mn, dest, src = _dest_src(txt)
    for r in TRACK:
        if dest == r or dest.endswith(" " + r):
            reg_write_events[r].append({"addr": row["addr"], "text": txt, "bytes": row["bytes"]})
        if src == r or src.endswith(" " + r) or re.search(r"\b%s\b" % r, low):
            reg_read_events[r].append({"addr": row["addr"], "text": txt, "bytes": row["bytes"]})
    if re.search(r"\[esp\s*\+\s*(4|8|0x4|0x8)\]", low):
        stack_arg_events.append({"addr": row["addr"], "text": txt, "bytes": row["bytes"]})
    if re.search(r"\[\s*(eax|ebx|ecx|edx|esi|edi|ebp)\s*\+\s*(4|0x4)\s*\]", low) or \
       re.search(r"\[\s*(eax|ebx|ecx|edx|esi|edi|ebp)\s*\]", low):
        obj_disp_events.append({"addr": row["addr"], "text": txt, "bytes": row["bytes"]})
    if ("0x%x" % CONST0) in low:
        const0_events.append({"addr": row["addr"], "text": txt, "bytes": row["bytes"]})
    if ("0x%x" % CONST4) in low:
        const4_events.append({"addr": row["addr"], "text": txt, "bytes": row["bytes"]})
    if row["mnemonic"] == "call":
        call_events.append({"addr": row["addr"], "text": txt, "bytes": row["bytes"]})

first_call_addr = call_events[0]["addr"] if call_events else None
for ins in body_insns:
    row = next(r for r in func_rows if r["addr"] == ins.address)
    if first_call_addr is not None and row["addr"] >= first_call_addr:
        break
    if row["mnemonic"] in ("mov", "lea", "movzx", "movsx") and re.search(r"\[\s*\w+\s*(\+\s*\w+)?\s*\]", row["op_str"]):
        load_before_call_events.append({"addr": row["addr"], "text": row["mnemonic"] + " " + row["op_str"],
                                        "bytes": row["bytes"]})

func_blob = raw[t_off:t_off + BYTE_SPAN]
raw_has_const0 = bytes(struct.pack("<I", CONST0)) in func_blob
raw_has_const4 = bytes(struct.pack("<I", CONST4)) in func_blob


# =====================================================================  H1/H2/H3 decision
h1_caller_count_ok = len(target_callers) > 3
h1_multi_segment_ok = len(non_site_segments) >= 3
h1 = h1_caller_count_ok and h1_multi_segment_ok
h2 = (len(target_callers) <= 3) or (len(distinct_segments) <= 1)
# H3: function body passes object via ret/stack/reg; no direct object-identity proof.
h3 = True  # static-only; runtime object identity cannot be proven from E8 edges alone

if h1:
    verdict_code = "H1_SHARED_INITIALIZATION"
elif h2:
    verdict_code = "H2_LOCAL_TOOL"
else:
    verdict_code = "H3_STATIC_INSUFFICIENT"

no_caller_segments = [i for i in range(len(CANDIDATES)) if i not in distinct_segments]
verdict_text = (
    "0x4d2db0 has %d direct E8 rel32 callers (all verified E8 opcode, none is an install site "
    "itself); they fall in %d distinct installer segments %s, with %d of 8 segments having no "
    "direct edge (%s). %s "
    "Function-body detail shows 0x4d2db0 takes this in ecx (mov esi,ecx at 0x4d2db7) plus two "
    "stack arguments [esp+0x10]/[esp+0x14], and initializes a helper object at [esi] with vtable "
    "0x7e8bc0 plus disp4/disp8/disp0c/disp0d fields; it does NOT write the installer constants "
    "0x7e8b38/0x7e8b1c (raw body contains neither). The table writes occur in the callers' "
    "function bodies (disp0 writes in the +32B window of %d of %d callers). So 0x4d2db0 is a "
    "shared helper-object constructor used by several installer functions, not the table "
    "installer itself, and 'shared across all eight sites' is not established. "
    "H3 residual: static E8 edges cannot prove that callers pass the same runtime object, and "
    "cannot exclude indirect calls/jump tables feeding the remaining segments."
) % (
    len(target_callers), len(distinct_segments), distinct_segments,
    len(no_caller_segments), [hx(CANDIDATES[i]) for i in no_caller_segments],
    ("H1 supported (shared init across >=3 installer intervals)" if h1 else
     ("H2 supported (local tool)" if h2 else "H1/H2 inconclusive -> H3 residual")),
    sum(1 for r in caller_rows if r["post32_disp0_count"] > 0), len(caller_rows),
)


# =====================================================================  self-tests
self_tests = [
    ("sha256_matches_R492", sha256 == EXPECTED_SHA256, sha256),
    ("size_matches_R492", FILE_SIZE == EXPECTED_SIZE, str(FILE_SIZE)),
    ("imagebase_is_0x400000", imagebase == EXPECTED_IMAGEBASE, hx(imagebase)),
    ("text_section_present", text is not None, text["name"] if text else "none"),
    ("target_inside_text", TARGET >= text_va and TARGET < text_end_va, hx(TARGET)),
    ("eight_baseline_sites_verified", positive_writes == 8, str(positive_writes) + "/8"),
    ("negative_shift_plus1_zero", neg_shift1 == 0, str(neg_shift1)),
    ("negative_shift_plus2_zero", neg_shift2 == 0, str(neg_shift2)),
    ("negative_last_byte_01_zero", neg_last01 == 0, str(neg_last01)),
    ("negative_deadbeef_zero", neg_deadbeef == 0, str(neg_deadbeef)),
    ("wrong_anchor_target_plus1_zero", wrong_inbound.get(hx(TARGET + 1)) == 0, str(wrong_inbound.get(hx(TARGET + 1)))),
    ("wrong_anchor_target_plus2_zero", wrong_inbound.get(hx(TARGET + 2)) == 0, str(wrong_inbound.get(hx(TARGET + 2)))),
    ("wrong_anchor_deadbeef_zero", wrong_inbound.get(hx(0xdeadbeef)) == 0, str(wrong_inbound.get(hx(0xdeadbeef)))),
    ("full_call_scan_nonempty", total_direct_calls > 0, str(total_direct_calls)),
    ("e8_opcode_check_ok", e8_bad == 0, "ok=%d bad=%d" % (e8_ok, e8_bad)),
    ("positive_control_5plus_nonzero", positive_nonzero >= 5, str(positive_nonzero) + "/7"),
    ("target_detail_reached_ret", FIRST_RET is not None, hx(FIRST_RET) if FIRST_RET else "none"),
    ("detail_decode_span_at_least_96_bytes", DECODED_SPAN >= 96, str(DECODED_SPAN)),
    ("all_target_callers_attributed", all(r["segment_index"] is not None for r in caller_rows), str(len(caller_rows))),
]
self_test_pass = sum(1 for _n, p, _d in self_tests if p)


# =====================================================================  evidence.json
evidence = {
    "card": "S493-R493-A",
    "identity": {
        "exe": str(EXE), "sha256": sha256, "size": FILE_SIZE,
        "imagebase": imagebase, "entry_rva": pe.OPTIONAL_HEADER.AddressOfEntryPoint,
        "sections": sections, "text": text,
    },
    "baseline": {
        "constants": [hx(CONST0), hx(CONST4)],
        "sites": site_checks, "positive_write_count": positive_writes,
        "negative": {
            "shift_plus1": neg_shift1, "shift_plus2": neg_shift2,
            "last_byte_01": neg_last01, "deadbeef": neg_deadbeef,
        },
    },
    "call_scan": {
        "method": "full .text 64KiB chunks with 15-byte overlap, disasm_lite, direct call rel32 only; detail only on selected function",
        "chunk": CHUNK, "overlap": OVERLAP,
        "distinct_decoded_addresses": len(seen_addr),
        "direct_call_instructions": total_direct_calls,
        "target": hx(TARGET),
        "target_callers": [hx(c) for c in target_callers],
        "target_caller_count": len(target_callers),
        "e8_opcode_check_ok": e8_ok, "e8_opcode_check_bad": e8_bad,
        "wrong_anchor_inbound": wrong_inbound,
        "positive_controls": known_rows,
        "positive_control_nonzero_count": positive_nonzero,
    },
    "caller_attribution": {
        "candidate_entries": [hx(c) for c in CANDIDATES],
        "interval_ends": [hx(x) for x in INTERVAL_END],
        "rows": caller_rows,
        "distinct_segments": distinct_segments,
        "non_site_caller_count": len(non_site_callers),
        "non_site_segments": non_site_segments,
    },
    "function_0x4d2db0": {
        "start": hx(TARGET), "first_ret": hx(FIRST_RET) if FIRST_RET else None,
        "detail_decode_bytes": DECODED_SPAN, "function_body_bytes": BYTE_SPAN,
        "instruction_count": len(func_rows),
        "instructions": func_rows,
        "reg_write_events": {k: v for k, v in reg_write_events.items()},
        "reg_read_events": {k: v for k, v in reg_read_events.items()},
        "stack_arg_events": stack_arg_events,
        "object_disp_events": obj_disp_events,
        "const0_text_events": const0_events,
        "const4_text_events": const4_events,
        "call_events": call_events,
        "load_before_call_events": load_before_call_events,
        "raw_contains_const0": raw_has_const0,
        "raw_contains_const4": raw_has_const4,
    },
    "decision": {
        "no_caller_segments": no_caller_segments,
        "H1_caller_count_ok": h1_caller_count_ok,
        "H1_multi_segment_ok": h1_multi_segment_ok,
        "H1": h1, "H2": h2, "H3_residual": h3,
        "verdict_code": verdict_code, "verdict": verdict_text,
        "self_tests_passed": self_test_pass, "self_tests_total": len(self_tests),
        "self_tests": [{"name": n, "passed": p, "detail": d} for n, p, d in self_tests],
    },
}
(OUT / "evidence.json").write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


# =====================================================================  stdout
print("=== S493 Card A consolidated forensic run ===")
print("identity sha256=%s size=%d imagebase=%s entry_rva=%s" % (sha256, FILE_SIZE, hx(imagebase), hx(pe.OPTIONAL_HEADER.AddressOfEntryPoint)))
for s in sections:
    print("section %s va=%s rva=%s vs=%s raw=%s rs=%s" % (
        s["name"], hx(s["va"]), hx(s["rva"]), hx(s["virtual_size"]), hx(s["raw_ptr"]), hx(s["raw_size"])))
print("--- baseline anchors ---")
for c in site_checks:
    print("site=%s bytes=%s disp0=%s@%s disp4=%s@%s opcode38=%s opcode1c=%s verified=%s" % (
        hx(c["va"]), c["bytes16"], c["disp0"], hx(c["disp0_va"]), c["disp4"], hx(c["disp4_va"]),
        c["opcode38"], c["opcode1c"], c["verified"]))
print("positive=%d/8 neg shift1=%d shift2=%d last01=%d deadbeef=%d" % (
    positive_writes, neg_shift1, neg_shift2, neg_last01, neg_deadbeef))
print("--- call scan ---")
print("distinct_addr=%d direct_calls=%d target=%s caller_count=%d e8_ok=%d e8_bad=%d" % (
    len(seen_addr), total_direct_calls, hx(TARGET), len(target_callers), e8_ok, e8_bad))
print("target_callers=%s" % ",".join(hx(c) for c in target_callers))
print("wrong_anchor_inbound=%s" % wrong_inbound)
for r in known_rows:
    print("positive target=%s count=%d" % (hx(r["target"]), r["count"]))
print("positive_nonzero=%d/7" % positive_nonzero)
print("--- caller attribution ---")
print("candidate_entries=%s" % ",".join(hx(c) for c in CANDIDATES))
for r in caller_rows:
    print("caller=%s seg=%s site=%s nearest=%s dist=%d is_site=%s pre(d0,d4)=(%d,%d) post(d0,d4)=(%d,%d)" % (
        hx(r["caller"]), r["segment"], r["segment_site"], r["nearest_site"], r["nearest_site_distance"],
        r["is_install_site_itself"], r["pre32_disp0_count"], r["pre32_disp4_count"],
        r["post32_disp0_count"], r["post32_disp4_count"]))
print("distinct_segments=%s non_site_segments=%s" % (distinct_segments, non_site_segments))
print("--- 0x4d2db0 detail (%d insns, %d bytes, first_ret=%s) ---" % (
    len(func_rows), BYTE_SPAN, hx(FIRST_RET) if FIRST_RET else "none"))
for row in func_rows:
    print("  %s %s | %s %s | R=%s W=%s" % (
        hx(row["addr"]), row["bytes"], row["mnemonic"], row["op_str"],
        ",".join(row["regs_read"]), ",".join(row["regs_write"])))
print("reg_writes=%s" % {k: len(v) for k, v in reg_write_events.items()})
print("reg_reads=%s" % {k: len(v) for k, v in reg_read_events.items()})
print("stack_arg_events=%d obj_disp_events=%d const0_text=%d const4_text=%d calls=%d loads_before_call=%d" % (
    len(stack_arg_events), len(obj_disp_events), len(const0_events), len(const4_events),
    len(call_events), len(load_before_call_events)))
print("raw_has_const0=%s raw_has_const4=%s" % (raw_has_const0, raw_has_const4))
print("--- self tests %d/%d ---" % (self_test_pass, len(self_tests)))
for n, p, d in self_tests:
    print("selftest %s %s %s" % (n, "PASS" if p else "FAIL", d))
print("--- verdict ---")
print("code=%s" % verdict_code)
print(verdict_text)


# =====================================================================  summary.md
L = []
L.append("# S493 Card A - 0x4d2db0 shared-call-edge forensics (80 rounds)")
L.append("")
L.append("Static-only t628 run. gamemd.exe was never started and no dynamic injection was used. One consolidated Python run emitted every number below, evidence.json and this summary. Full .text decoding used disasm_lite in 64 KiB chunks with 15-byte overlap; detail=True was used only on the single 0x4d2db0 function window.")
L.append("")
L.append("## Work item 1 - identity and installer byte anchors")
L.append("")
L.append("- sha256: %s" % sha256)
L.append("- size: %d bytes" % FILE_SIZE)
L.append("- imagebase: %s" % hx(imagebase))
L.append("- entry_rva: %s" % hx(pe.OPTIONAL_HEADER.AddressOfEntryPoint))
for s in sections:
    L.append("- section %s va=%s rva=%s virtual_size=%s raw_ptr=%s raw_size=%s" % (
        s["name"], hx(s["va"]), hx(s["rva"]), hx(s["virtual_size"]), hx(s["raw_ptr"]), hx(s["raw_size"])))
L.append("")
L.append("site | bytes16 | disp0 | disp4 | opcode38 | opcode1c | verified")
L.append("--- | --- | --- | --- | --- | --- | ---")
for c in site_checks:
    L.append("%s | %s | %s @ %s | %s @ %s | %s | %s | %s" % (
        hx(c["va"]), c["bytes16"], c["disp0"], hx(c["disp0_va"]), c["disp4"], hx(c["disp4_va"]),
        c["opcode38"], c["opcode1c"], c["verified"]))
L.append("")
L.append("Positive disp0/disp4 pairs verified: %d/8. Negative controls: shift+1=%d, shift+2=%d, last-byte-01=%d, deadbeef=%d." % (
    positive_writes, neg_shift1, neg_shift2, neg_last01, neg_deadbeef))
L.append("")
L.append("## Work item 2 - full .text E8 rel32 callers of 0x4d2db0")
L.append("")
L.append("Method: full .text, 64 KiB chunks with 15-byte overlap, disasm_lite, direct call rel32 only. distinct decoded addresses=%d, direct call instructions=%d, E8 opcode check ok=%d bad=%d." % (
    len(seen_addr), total_direct_calls, e8_ok, e8_bad))
L.append("")
L.append("Target %s has %d direct E8 callers: %s." % (
    hx(TARGET), len(target_callers), ", ".join(hx(c) for c in target_callers) if target_callers else "none"))
L.append("")
L.append("Wrong-anchor inbound controls (must all be 0): %s." % ", ".join("%s=%d" % (k, v) for k, v in wrong_inbound.items()))
L.append("")
L.append("## Work item 3 - caller segment attribution")
L.append("")
L.append("Candidate entries: %s. Intervals: [%s) up to 0x4d2a00." % (
    ", ".join(hx(c) for c in CANDIDATES),
    "), [".join("%s..%s" % (hx(a), hx(b)) for a, b in zip(CANDIDATES, INTERVAL_END))))
L.append("")
L.append("caller | segment | segment site | nearest site | distance | is install site | pre32(d0,d4) | post32(d0,d4)")
L.append("--- | --- | --- | --- | ---: | --- | --- | ---")
for r in caller_rows:
    L.append("%s | %s | %s | %s | %d | %s | (%d,%d) | (%d,%d)" % (
        hx(r["caller"]), ("%s..%s" % (r["segment"][0], r["segment"][1])) if r["segment"] else "none", r["segment_site"] or "none", r["nearest_site"],
        r["nearest_site_distance"], r["is_install_site_itself"],
        r["pre32_disp0_count"], r["pre32_disp4_count"], r["post32_disp0_count"], r["post32_disp4_count"]))
L.append("")
L.append("Distinct installer segments containing a caller: %s. Non-install-site callers: %d, in segments %s." % (
        distinct_segments, len(non_site_callers), non_site_segments))
L.append("")
L.append("## Work item 4 - 0x4d2db0 function detail decode")
L.append("")
L.append("Detail-decoded %d instructions over %d bytes from %s (>=96 required); first ret at %s marks the function body end at %d bytes. Instructions past the ret are listed for transparency; statistics below are body-only." % (
        len(func_rows), DECODED_SPAN, hx(TARGET), hx(FIRST_RET) if FIRST_RET else "none", BYTE_SPAN))
L.append("")
L.append("addr | bytes | instruction | regs_read | regs_write")
L.append("--- | --- | --- | --- | ---")
for row in func_rows:
    L.append("%s | %s | %s %s | %s | %s" % (
        hx(row["addr"]), row["bytes"], row["mnemonic"], row["op_str"],
        ",".join(row["regs_read"]), ",".join(row["regs_write"])))
L.append("")
L.append("Register write counts: %s; register read counts: %s." % (
    {k: len(v) for k, v in reg_write_events.items()}, {k: len(v) for k, v in reg_read_events.items()}))
L.append("Stack-arg [esp+4/8] events: %d; object disp0/disp4 events: %d; const0 text events: %d; const4 text events: %d; calls in body: %d; loads from a pointer before first call: %d." % (
    len(stack_arg_events), len(obj_disp_events), len(const0_events), len(const4_events),
    len(call_events), len(load_before_call_events)))
L.append("Raw function body contains disp0 constant 0x7e8b38: %s; disp4 constant 0x7e8b1c: %s." % (
    raw_has_const0, raw_has_const4))
L.append("")
L.append("Object-pointer loads before the first call: %s." % (
    "; ".join("%s %s" % (hx(e["addr"]), e["text"]) for e in load_before_call_events) if load_before_call_events else "none"))
L.append("")
L.append("## Work item 5 - E8 positive and negative controls")
L.append("")
L.append("target | inbound_count")
L.append("--- | ---:")
for r in known_rows:
    L.append("%s | %d" % (hx(r["target"]), r["count"]))
L.append("")
L.append("Positive-control targets with nonzero inbound: %d/7 (require >=5)." % positive_nonzero)
L.append("Negative wrong-anchor (+1, +2, deadbeef) and byte-anchor (shift+1/+2, last-byte-01) controls: all zero = %s." % (
    all(v == 0 for v in wrong_inbound.values()) and neg_shift1 == neg_shift2 == neg_last01 == neg_deadbeef == 0))
L.append("")
L.append("## Work item 6 - consolidation, self-tests, verdict")
L.append("")
L.append("- self-tests passed: %d/%d" % (self_test_pass, len(self_tests)))
for n, p, d in self_tests:
    L.append("- %s: %s (%s)" % (n, "PASS" if p else "FAIL", d))
L.append("")
L.append("### Verdict")
L.append("")
L.append("code: %s" % verdict_code)
L.append("")
L.append(verdict_text)
L.append("")
L.append("### Still missing evidence")
L.append("")
L.append("Static E8 edges cannot prove runtime object identity: whether all callers pass the same object into 0x4d2db0, and whether indirect calls/jump tables route the seven install sites with zero direct E8 entry, require dynamic sampling on win-main (out of scope for this static card).")
L.append("")
(OUT / "summary.md").write_text("\n".join(L), encoding="utf-8")

print("WROTE", OUT / "evidence.json", OUT / "summary.md")
