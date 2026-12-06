#!/usr/bin/env python3
"""S397 R397 independent audit: recompute claims A1..A8 directly from raw binary + symbols.json.

Bounded single pass. Narrow-window capstone only (skipdata=True), detail=True only on
small windows / individual instructions. No whole-.text detail disassembly. No gamemd.exe launch.
Writes only under _r397/audit.
"""
import os, sys, json, hashlib, re, platform
import pefile
import capstone
from capstone.x86_const import X86_OP_MEM, X86_REG_ESP
from capstone import CS_AC_WRITE

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE  = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM  = os.path.join(ROOT, "out/reverse/symbols.json")
CA   = os.path.join(ROOT, "_r397/carda/result.json")
CB   = os.path.join(ROOT, "_r397/cardb/result.json")
OUTJ = os.path.join(ROOT, "_r397/audit/audit_recompute.json")
OUTM = os.path.join(ROOT, "_r397/audit/AUDIT_SUMMARY.md")
TURNS = int(os.environ.get("HARNESS_TURNS", "0"))

EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_IMGBASE = 0x400000

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()

def status(ok):
    return "CONFIRMED" if ok else "REFUTED"

data = open(EXE, "rb").read()
pe = pefile.PE(EXE, fast_load=True)
imgbase = pe.OPTIONAL_HEADER.ImageBase

sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
    sec_va = imgbase + s.VirtualAddress
    sections.append({
        "name": name, "va": sec_va, "rva": s.VirtualAddress,
        "raw": s.PointerToRawData, "vsize": s.Misc_VirtualSize,
        "rsize": s.SizeOfRawData,
    })

sec_by_name = {s["name"]: s for s in sections}

def va_to_off(va):
    for s in sections:
        span = max(s["vsize"], s["rsize"])
        if s["va"] <= va < s["va"] + span:
            return s["raw"] + (va - s["va"]), s["name"]
    return None, None

def rb(va, n):
    off, _ = va_to_off(va)
    return data[off:off+n] if off is not None else b""

def hx(va, n):
    return rb(va, n).hex()

CA_J = json.load(open(CA))
CB_J = json.load(open(CB))

md_detail = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md_detail.detail = True
md_detail.skipdata = True

results = {}
measure = {}

# ---------------- A1: file hash + PE mapping ----------------
sha = sha256_file(EXE)
text = sec_by_name.get(".text", {})
dat  = sec_by_name.get(".data", {})
a1_hash_ok = (sha == EXPECTED_SHA)
a1_img_ok  = (imgbase == EXPECTED_IMGBASE)
a1_text_ok = (text.get("va") == 0x401000 and text.get("raw") == 0x1000 and text.get("rsize") == 0x3e0000)
a1_data_ok = (dat.get("va") == 0x812000 and dat.get("raw") == 0x412000 and dat.get("rsize") == 0x6c000)
a1_ok = a1_hash_ok and a1_img_ok and a1_text_ok and a1_data_ok
measure["A1"] = {
    "sha256": sha, "image_base": hex(imgbase),
    ".text": {"va": hex(text.get("va")), "raw": hex(text.get("raw")),
              "rsize": hex(text.get("rsize")), "vsize": hex(text.get("vsize"))},
    ".data": {"va": hex(dat.get("va")), "raw": hex(dat.get("raw")),
              "rsize": hex(dat.get("rsize")), "vsize": hex(dat.get("vsize"))},
    "expected": {"sha256": EXPECTED_SHA, "image_base": hex(EXPECTED_IMGBASE),
                 ".text": {"va": "0x401000", "raw": "0x1000", "rsize": "0x3e0000"},
                 ".data": {"va": "0x812000", "raw": "0x412000", "rsize": "0x6c000"}},
    "hash_ok": a1_hash_ok, "imagebase_ok": a1_img_ok,
    "text_ok": a1_text_ok, "data_ok": a1_data_ok,
}
results["A1"] = status(a1_ok)

# ---------------- A2: exact bytes thunk + setter ----------------
exp_thunk = "a1c882b70085c0740fff742404ffd0"
exp_setter = "566a09e82fd3ffff8b44240c8b35c882b7006a09a3c882b700e87ad3ffff598bc6595ec3"
got_thunk = hx(0x7d06e8, len(bytes.fromhex(exp_thunk)))
got_setter = hx(0x7d06be, len(bytes.fromhex(exp_setter)))
a2_ok = (got_thunk == exp_thunk and got_setter == exp_setter)
measure["A2"] = {
    "thunk_va": "0x7d06e8", "expected_thunk": exp_thunk, "observed_thunk": got_thunk,
    "thunk_ok": got_thunk == exp_thunk,
    "setter_va": "0x7d06be", "expected_setter": exp_setter, "observed_setter": got_setter,
    "setter_ok": got_setter == exp_setter,
    "thunk_reads_from": "0xb782c8", "setter_writes_to": "0xb782c8",
}
results["A2"] = status(a2_ok)

# ---------------- A3: three E8 calls resolve to thunk ----------------
calls = [(0x7c9461, "e882720000"), (0x7d1063, "e880f6ffff"), (0x7d33df, "e804d3ffff")]
a3_rows = []
for va, exp in calls:
    b = rb(va, 5)
    disp = int.from_bytes(b[1:5], "little", signed=True)
    target = va + 5 + disp
    a3_rows.append({
        "call_va": hex(va), "expected_bytes": exp, "observed_bytes": b.hex(),
        "bytes_ok": b.hex() == exp, "opcode_e8": b[0] == 0xe8,
        "displacement": disp, "resolved_target": hex(target),
        "target_ok": target == 0x7d06e8,
    })
a3_ok = all(r["bytes_ok"] and r["opcode_e8"] and r["target_ok"] for r in a3_rows)
measure["A3"] = {"rows": a3_rows, "expected_target": "0x7d06e8"}
results["A3"] = status(a3_ok)

# ---------------- A4: per-site push bytes, esp+4 producer, last esi write ----------------
# push bytes
push_7c945d = hx(0x7c945d, 4)
push_7d1062 = hx(0x7d1062, 1)
push_7d33de = hx(0x7d33de, 1)
push_ok = (push_7c945d == "ff742404" and push_7d1062 == "56" and push_7d33de == "56")

# last esi write bytes (claim: 83 e6 f0 = and esi,0xfffffff0)
esi_7d1040 = hx(0x7d1040, 3)
esi_7d3391 = hx(0x7d3391, 3)
esi_ok = (esi_7d1040 == "83e6f0" and esi_7d3391 == "83e6f0")

# [esp+4] writer scan in 512 bytes before each call: raw write-opcode patterns + capstone cross-check
def scan_esp4_writers(call_va):
    window_start = call_va - 512
    off, _ = va_to_off(window_start)
    win = data[off:off+512]
    # raw patterns for writes to dword [esp+4]: 89 /r (mod=01,rm=100,sib=0x24,disp=0x04)
    modrms = [0x44,0x4c,0x54,0x5c,0x64,0x6c,0x74,0x7c]
    raw = []
    for m in modrms:
        pat = bytes([0x89, m, 0x24, 0x04])
        idx = 0
        while True:
            j = win.find(pat, idx)
            if j < 0: break
            raw.append(hex(window_start + j)); idx = j + 1
    for pat in (bytes([0xc7,0x44,0x24,0x04]), bytes([0xc6,0x44,0x24,0x04]),
                bytes([0xff,0x44,0x24,0x04]), bytes([0xff,0x4c,0x24,0x04])):
        idx = 0
        while True:
            j = win.find(pat, idx)
            if j < 0: break
            raw.append(hex(window_start + j)); idx = j + 1
    # capstone cross-check: decode from a known boundary (pop esi @call-0x33 for 7c9461)
    # use skipdata on the narrow window and collect CS_AC_WRITE mem ops at [esp+4]
    cap = []
    for insn in md_detail.disasm(win, window_start):
        if insn.id == 0:
            continue
        for op in insn.operands:
            if (op.type == X86_OP_MEM and op.mem.base == X86_REG_ESP
                    and op.mem.index == 0 and op.mem.disp == 4
                    and op.access == CS_AC_WRITE):
                cap.append({"address": hex(insn.address), "bytes": insn.bytes.hex(),
                            "insn": f"{insn.mnemonic} {insn.op_str}"})
    return {"window": [hex(window_start), hex(call_va)], "raw_pattern_hits": raw,
            "capstone_write_ops": cap}

esp4 = {hex(va): scan_esp4_writers(va) for va, _ in calls}
# claim is specifically about the 0x7c9461 site: no [esp+4] producer in 512 bytes
site_7c9461 = esp4["0x7c9461"]
esp4_ok = (len(site_7c9461["raw_pattern_hits"]) == 0 and len(site_7c9461["capstone_write_ops"]) == 0)
a4_ok = push_ok and esi_ok and esp4_ok
measure["A4"] = {
    "push_7c945d": push_7c945d, "push_7d1062": push_7d1062, "push_7d33de": push_7d33de,
    "push_ok": push_ok,
    "last_esi_write_7d1040": esi_7d1040, "last_esi_write_7d3391": esi_7d3391,
    "esi_and_fffffff0_ok": esi_ok,
    "esp4_writer_scan": esp4,
    "site_7c9461_no_esp4_producer": esp4_ok,
}
results["A4"] = status(a4_ok)

# ---------------- A5: guard cmp at 0x7d1063/0x7d33df, absent at 0x7c9461 ----------------
cmp_bytes = "833dc482b70000"  # cmp dword [0xb782c4], 0
cmp_7d1059 = hx(0x7d1059, 7)
cmp_7d33d5 = hx(0x7d33d5, 7)
cmp2_ok = (cmp_7d1059 == cmp_bytes and cmp_7d33d5 == cmp_bytes)
# site 0x7c9461: scan 512 bytes before call for the cmp pattern
off, _ = va_to_off(0x7c9461 - 512)
win = data[off:off+512]
cmp_pat = bytes.fromhex(cmp_bytes)
cnt = 0; idx = 0
while True:
    j = win.find(cmp_pat, idx)
    if j < 0: break
    cnt += 1; idx = j + 1
cmp_absent_7c9461 = (cnt == 0)
# raw c4 82 b7 00 at 0x7c9432 push, 0x7d105b cmp operand, 0x7d33d7 cmp operand
c4_at = {"0x7c9432": hx(0x7c9432, 4), "0x7d105b": hx(0x7d105b, 4), "0x7d33d7": hx(0x7d33d7, 4)}
c4_sites_ok = all(v == "c482b700" for v in c4_at.values())
a5_ok = cmp2_ok and cmp_absent_7c9461 and c4_sites_ok
measure["A5"] = {
    "cmp_pattern": cmp_bytes,
    "cmp_0x7d1059": cmp_7d1059, "cmp_0x7d33d5": cmp_7d33d5, "cmp_literal_ok": cmp2_ok,
    "site_0x7c9461_cmp_count_in_512B": cnt, "cmp_absent_at_0x7c9461": cmp_absent_7c9461,
    "c482b700_sites": c4_at, "c482b700_sites_ok": c4_sites_ok,
}
results["A5"] = status(a5_ok)

# ---------------- A6: raw hit counts + write classification ----------------
text_off = text["raw"]; text_end = text_off + text["rsize"]
tbody = data[text_off:text_end]
def count_pat(pat):
    c = 0; idx = 0
    while True:
        j = tbody.find(pat, idx)
        if j < 0: break
        c += 1; idx = j + 1
    return c
c4_count = count_pat(bytes.fromhex("c482b700"))
c8_count = count_pat(bytes.fromhex("c882b700"))

# classify each c8 hit operand as write or read by decoding enclosing instruction
def classify(operand_off):
    target_va, _ = va_to_off(0)  # placeholder
    va = imgbase + 0  # recompute below
    # compute VA of operand offset from .text mapping
    op_va = text["va"] + (operand_off - text_off)
    found = []
    for start in (operand_off - 2, operand_off - 1):
        if start < text_off: continue
        code = data[start:operand_off + 12]
        start_va = text["va"] + (start - text_off)
        for insn in md_detail.disasm(code, start_va):
            for op in insn.operands:
                if op.type == X86_OP_MEM and op.mem.disp in (0xb782c4, 0xb782c8):
                    found.append({"address": hex(insn.address), "bytes": insn.bytes.hex(),
                                  "mnemonic": insn.mnemonic, "op_str": insn.op_str,
                                  "mem_disp": hex(op.mem.disp), "access": op.access,
                                  "is_write": op.access == CS_AC_WRITE})
            break
    # dedup by address
    seen = set(); out = []
    for f in found:
        if f["address"] in seen: continue
        seen.add(f["address"]); out.append(f)
    return out

c8_hits = []
idx = 0
pat = bytes.fromhex("c882b700")
while True:
    j = tbody.find(pat, idx)
    if j < 0: break
    off = text_off + j
    c8_hits.append({"operand_va": hex(text["va"] + j), "file_offset": hex(off),
                    "decode": classify(off)})
    idx = j + 1
c4_hits = []
idx = 0
pat = bytes.fromhex("c482b700")
while True:
    j = tbody.find(pat, idx)
    if j < 0: break
    off = text_off + j
    c4_hits.append({"operand_va": hex(text["va"] + j), "file_offset": hex(off),
                    "decode": classify(off)})
    idx = j + 1

c4_writes = [h for h in c4_hits for d in h["decode"] if d["is_write"] and d["mem_disp"] == "0xb782c4"]
c8_writes = [h for h in c8_hits for d in h["decode"] if d["is_write"] and d["mem_disp"] == "0xb782c8"]
# the single c8 write instruction must be at VA 0x7d06d2 (a3 opcode), operand at 0x7d06d3
write_at_7d06d2 = [w for w in c8_writes if w["operand_va"] == "0x7d06d3"]
a6_ok = (c4_count == 3 and c8_count == 4 and len(c4_writes) == 0
         and len(c8_writes) == 1 and len(write_at_7d06d2) == 1
         and hx(0x7d06d2, 1) == "a3")
measure["A6"] = {
    "scan_range": {"file_offset": [hex(text_off), hex(text_end)],
                   "va": [hex(text["va"]), hex(text["va"] + text["rsize"])]},
    "c482b700_count": c4_count, "expected_c4": 3,
    "c882b700_count": c8_count, "expected_c8": 4,
    "c4_hits": c4_hits, "c8_hits": c8_hits,
    "c4_write_count": len(c4_writes), "c8_write_count": len(c8_writes),
    "c8_write_instruction_va": "0x7d06d2", "opcode_at_0x7d06d2": hx(0x7d06d2, 1),
    "c8_write_operand_va": "0x7d06d3", "write_at_7d06d2_ok": len(write_at_7d06d2) == 1,
}
results["A6"] = status(a6_ok)

# ---------------- A7: symbol token zero hits ----------------
sym_text = open(SYM, "r", encoding="utf-8", errors="replace").read()
tokens = ["7d06e8", "7c9461", "7d1063", "7d33df", "b782c4", "b782c8",
          "ZZZ_NO_SUCH_397_A", "ZZZ_NO_SUCH_397_B"]
sym_counts = {}
for t in tokens:
    if t.startswith("ZZZ_"):
        pat = re.compile(r"(?<![0-9A-Za-z])" + re.escape(t) + r"(?![0-9A-Za-z])", re.IGNORECASE)
    else:
        pat = re.compile(r"(?<![0-9a-fA-F])" + re.escape(t) + r"(?![0-9a-fA-F])", re.IGNORECASE)
    sym_counts[t] = len(pat.findall(sym_text))
a7_ok = all(v == 0 for v in sym_counts.values())
measure["A7"] = {
    "symbols_path": SYM, "symbols_sha256": sha256_file(SYM),
    "token_counts": sym_counts, "expected_all_zero": True,
    "cardA_reported_tokens": CA_J.get("symbol_results", {}).get("counts", {}),
    "cardB_reported_tokens": {k: v.get("occurrence_count")
                              for k, v in CB_J.get("symbol_results", {}).items()},
}
results["A7"] = status(a7_ok)

# ---------------- A8: detail=True counts + runtime-value claim scan ----------------
ca_bytes = CA_J.get("detail_true_decoding", {}).get("bytes_used")
cb_count = CB_J.get("detail_true_disassembly_count")
a8_count_ok = (ca_bytes == 228 and cb_count == 7)
# runtime-value claim scan: any key naming 'runtime' with a concrete asserted value,
# or any string value asserting a runtime register/memory value.
runtime_hits = []
def scan_runtime(o, path=""):
    if isinstance(o, dict):
        for k, v in o.items():
            p = f"{path}.{k}"
            if "runtime" in k.lower():
                runtime_hits.append({"path": p, "value": str(v)[:200]})
            scan_runtime(v, p)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            scan_runtime(v, f"{path}[{i}]")
    elif isinstance(o, str):
        if re.search(r"runtime\s*(value|register|=)", o, re.IGNORECASE):
            runtime_hits.append({"path": path, "value": o[:200]})
scan_runtime(CA_J)
scan_runtime(CB_J)
# interpret: PASS flags like 'no_runtime_values_inferred' are control assertions, not runtime-value claims
runtime_value_claims = [h for h in runtime_hits
                        if not re.search(r"PASS|not|no_|inferred|false", h["value"], re.IGNORECASE)]
a8_runtime_ok = (len(runtime_value_claims) == 0)
a8_ok = a8_count_ok and a8_runtime_ok
measure["A8"] = {
    "cardA_detail_bytes_used": ca_bytes, "expected_cardA_bytes": 228,
    "cardB_detail_count": cb_count, "expected_cardB_count": 7,
    "detail_counts_ok": a8_count_ok,
    "runtime_named_or_asserted_fields": runtime_hits,
    "runtime_value_claims": runtime_value_claims,
    "no_runtime_value_claim": a8_runtime_ok,
}
results["A8"] = status(a8_ok) if a8_runtime_ok else "QUALIFIED"

# ---------------- controls ----------------
wrong_thunk_bytes = hx(0x7d06e0, 15)
fabricated_b = "ZZZ_NO_SUCH_397_B"
fab_count = len(re.findall(r"(?<![0-9A-Za-z])" + fabricated_b + r"(?![0-9A-Za-z])", sym_text, re.IGNORECASE))
bogus_pattern_count = count_pat(bytes.fromhex("deadbeef"))
controls = {
    "positive": {
        "file_hash_matches_expected": a1_hash_ok,
        "imagebase_matches": a1_img_ok,
        "section_mapping_matches": a1_text_ok and a1_data_ok,
        "exact_thunk_bytes_present": got_thunk == exp_thunk,
        "exact_setter_bytes_present": got_setter == exp_setter,
        "three_e8_resolve": a3_ok,
    },
    "negative": {
        "fabricated_token_B_zero_hits": fab_count == 0, "fabricated_token_B_count": fab_count,
        "wrong_thunk_address_0x7d06e0_differs": wrong_thunk_bytes != exp_thunk,
        "wrong_thunk_bytes": wrong_thunk_bytes,
        "bogus_pattern_deadbeef_zero_hits": bogus_pattern_count == 0,
        "bogus_pattern_count": bogus_pattern_count,
    },
}
controls_ok = (all(controls["positive"].values()) and controls["negative"]["fabricated_token_B_zero_hits"]
               and controls["negative"]["wrong_thunk_address_0x7d06e0_differs"]
               and controls["negative"]["bogus_pattern_deadbeef_zero_hits"])

overall = "ALL_CONFIRMED" if all(v == "CONFIRMED" for v in results.values()) and controls_ok else "REVIEW_REQUIRED"

audit = {
    "card": "S397-R397-AUDIT",
    "role": "auditor", "family": "hy4", "provider": "magpie-anthropic",
    "model": "work/cn:hy4flash-free",
    "harness_turn_count": TURNS,
    "harness_turn_count_note": "assistant tool-call turns consumed by this audit at delivery",
    "requested_budget": 65,
    "method": {
        "hash": "streaming sha256",
        "pe": "pefile fast_load, section VA/raw from headers",
        "disasm": "capstone CS_MODE_32, skipdata=True on <=512B windows, detail=True only on narrow windows",
        "no_whole_text_detail": True, "no_gamemd_launch": True,
        "python": platform.python_version(),
        "capstone": capstone.__version__, "pefile": pefile.__version__,
    },
    "targets": {"exe": EXE, "exe_sha256": sha, "symbols": SYM,
                "symbols_sha256": sha256_file(SYM),
                "carda": CA, "cardb": CB},
    "results": results,
    "measurements": measure,
    "controls": controls,
    "controls_ok": controls_ok,
    "overall": overall,
}
with open(OUTJ, "w") as f:
    json.dump(audit, f, indent=2)

# ---------------- markdown summary ----------------
lines = []
lines.append("# S397 R397 Audit - Independent Recompute Summary\n")
lines.append(f"- auditor: hy4 / work/cn:hy4flash-free (magpie-anthropic)")
lines.append(f"- harness_turn_count: {TURNS} (requested budget 65)")
lines.append(f"- exe sha256: `{sha}`")
lines.append(f"- symbols sha256: `{sha256_file(SYM)}`")
lines.append(f"- method: streaming sha256; pefile section headers; capstone CS_MODE_32 skipdata on <=512B windows; detail=True only on narrow windows; no whole-.text detail disasm; no gamemd.exe launch\n")
lines.append("## Per-claim verdicts\n")
lines.append("| Claim | Status | Key measured value |")
lines.append("|---|---|---|")
kv = {
 "A1": f"sha={sha[:16]}…; imgbase={hex(imgbase)}; .text VA/raw/rsize={hex(text['va'])}/{hex(text['raw'])}/{hex(text['rsize'])}; .data={hex(dat['va'])}/{hex(dat['raw'])}/{hex(dat['rsize'])}",
 "A2": f"thunk={got_thunk}; setter={'MATCH' if got_setter==exp_setter else 'MISMATCH'}",
 "A3": "; ".join(f"{r['call_va']}->{r['resolved_target']}({r['bytes_ok'] and r['target_ok']})" for r in a3_rows),
 "A4": f"push 7c945d={push_7c945d}, 7d1062={push_7d1062}, 7d33de={push_7d33de}; esi 7d1040={esi_7d1040}, 7d3391={esi_7d3391}; esp4-writers@7c9461={len(site_7c9461['raw_pattern_hits'])}raw/{len(site_7c9461['capstone_write_ops'])}cap",
 "A5": f"cmp@7d1059={cmp_7d1059}, @7d33d5={cmp_7d33d5}; @7c9461 count={cnt}; c482b700 sites OK={c4_sites_ok}",
 "A6": f"c482b700={c4_count}(exp3), c882b700={c8_count}(exp4); c4 writes={len(c4_writes)}, c8 writes={len(c8_writes)} @0x7d06d2 opcode={hx(0x7d06d2,1)}",
 "A7": f"counts={sym_counts}",
 "A8": f"cardA detail bytes={ca_bytes}(exp228), cardB detail count={cb_count}(exp7); runtime-value claims={len(runtime_value_claims)}",
}
for k in ["A1","A2","A3","A4","A5","A6","A7","A8"]:
    lines.append(f"| {k} | {results[k]} | {kv[k]} |")
lines.append("")
lines.append("## Positive controls\n")
for k, v in controls["positive"].items():
    lines.append(f"- {'PASS' if v else 'FAIL'}: {k}")
lines.append("## Negative controls\n")
for k, v in controls["negative"].items():
    ok = v if isinstance(v, bool) else (v == 0 if "count" in k else True)
    lines.append(f"- {'PASS' if ok else 'FAIL'}: {k} {v if not isinstance(v, bool) else ''}")
lines.append("")
lines.append(f"## Overall: {overall}\n")
lines.append("All values recomputed directly from raw bytes / symbols.json. "
             "MISMATCH reported honestly if any supplied claim conflicts with raw bytes.\n")
with open(OUTM, "w") as f:
    f.write("\n".join(lines))

print("AUDIT DONE", overall)
print("results:", json.dumps(results))
print("controls_ok:", controls_ok)
print("turns:", TURNS)
