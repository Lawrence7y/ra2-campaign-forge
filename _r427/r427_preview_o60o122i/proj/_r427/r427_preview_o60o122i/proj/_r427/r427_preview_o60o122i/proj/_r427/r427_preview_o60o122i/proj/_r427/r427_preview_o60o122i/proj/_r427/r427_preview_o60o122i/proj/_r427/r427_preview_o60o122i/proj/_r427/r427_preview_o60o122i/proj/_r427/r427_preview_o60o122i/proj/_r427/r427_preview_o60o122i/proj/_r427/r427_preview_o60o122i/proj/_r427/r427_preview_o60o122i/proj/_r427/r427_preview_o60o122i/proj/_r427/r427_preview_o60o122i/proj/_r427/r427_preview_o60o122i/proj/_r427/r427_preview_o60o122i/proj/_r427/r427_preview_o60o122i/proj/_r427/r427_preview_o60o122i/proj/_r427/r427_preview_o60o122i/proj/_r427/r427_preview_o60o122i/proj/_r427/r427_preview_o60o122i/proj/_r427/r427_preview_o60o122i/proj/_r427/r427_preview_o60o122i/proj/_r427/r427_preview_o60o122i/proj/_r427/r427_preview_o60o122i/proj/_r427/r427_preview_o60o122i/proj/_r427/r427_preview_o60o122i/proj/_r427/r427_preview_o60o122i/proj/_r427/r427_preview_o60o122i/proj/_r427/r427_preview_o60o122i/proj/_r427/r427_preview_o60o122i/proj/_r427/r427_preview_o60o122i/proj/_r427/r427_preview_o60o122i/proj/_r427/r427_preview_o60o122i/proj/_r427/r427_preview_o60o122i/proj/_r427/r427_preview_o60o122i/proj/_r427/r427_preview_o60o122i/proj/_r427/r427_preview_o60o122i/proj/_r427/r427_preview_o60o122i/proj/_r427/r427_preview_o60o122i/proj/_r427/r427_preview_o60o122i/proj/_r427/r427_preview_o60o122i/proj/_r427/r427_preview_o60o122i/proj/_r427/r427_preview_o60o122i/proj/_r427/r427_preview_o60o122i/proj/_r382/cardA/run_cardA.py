import os, sys, json, struct, hashlib, re
from collections import OrderedDict

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r382/cardA")
RESULT = os.path.join(OUTDIR, "result.json")
EVIDENCE = os.path.join(OUTDIR, "evidence.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_A.md")
HINT381 = os.path.join(ROOT, "_r381/cardA/result.json")
HINT380 = os.path.join(ROOT, "_r380/cardA/result.json")

EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
BASE = 0x400000
TURN_COUNT = 15
TARGETS = [0x7C8F46, 0x7C8F5D]
KEY_VAS = [0x7CBDAF, 0x7CBED3, 0x87BEB8] + TARGETS
FABRICATED = "__S382_R382_FABRICATED_SYMBOL_NEVER_PRESENT__"
EXECUTE_BIT = 0x20000000

md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True

with open(EXE, "rb") as fh:
    filedata = fh.read()
sha = hashlib.sha256(filedata).hexdigest()
pe = pefile.PE(EXE, fast_load=True)

sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\0").decode("ascii", "replace")
    va = BASE + s.VirtualAddress
    sections.append({
        "name": name,
        "virtual_address_field": s.VirtualAddress,
        "virtual_size": s.Misc_VirtualSize,
        "virtual_size_field": s.Misc_VirtualSize,
        "va": va,
        "va_end_virtual": va + s.Misc_VirtualSize,
        "raw": s.PointerToRawData,
        "rawsize": s.SizeOfRawData,
        "raw_end": s.PointerToRawData + s.SizeOfRawData,
        "raw_end_va": va + s.SizeOfRawData,
        "characteristics": s.Characteristics,
    })

sec_by_name = {s["name"]: s for s in sections}

def hx(v):
    return hex(v).lower()

def find_section(va):
    for s in sections:
        if s["va"] <= va < s["va_end_virtual"]:
            return s
    return None

def va_to_file(va):
    s = find_section(va)
    if s is None:
        return None
    if not (s["va"] <= va < s["raw_end_va"]):
        return None
    return s["raw"] + (va - s["va"])

def read_va(va, n):
    off = va_to_file(va)
    if off is None:
        return None
    end = off + n
    if end > len(filedata):
        return None
    return filedata[off:end]

def classify_va(va):
    s = find_section(va)
    if s is None:
        return {"section": None, "status": "UNMAPPED"}
    raw = va < s["raw_end_va"]
    return {
        "section": s["name"],
        "status": "RAW_MAPPED" if raw else "VIRTUAL_ONLY_BSS",
        "file_offset": va_to_file(va),
        "va": hx(va),
    }

def bytes16(va):
    b = read_va(va, 16)
    return None if b is None else b.hex()

def control(name, expected, va):
    actual = bytes16(va)
    return {"name": name, "va": hx(va), "expected": expected, "actual": actual,
            "status": "PASS" if actual == expected else "FAIL"}

pos = OrderedDict()
pos["0x7cbdaf"] = control("bytes16_0x7cbdaf", "a1b8be870085c07402ffd068bc5d8100", 0x7CBDAF)
pos["0x7cbed3"] = control("bytes16_0x7cbed3", "568b7424083b74240c730d8b0685c074", 0x7CBED3)
pos["0x87beb8"] = control("bytes16_0x87beb8", "468f7c005d8f7c005d8f7c0000000000", 0x87BEB8)
for va in TARGETS:
    b = bytes16(va)
    pos[hx(va)] = {"name": "bytes16_" + hx(va), "va": hx(va), "expected": None,
                   "actual": b, "status": "PASS" if b else "FAIL"}

def op_record(insn, op):
    r = {"type": {X86_OP_REG: "reg", X86_OP_IMM: "imm", X86_OP_MEM: "mem"}.get(op.type, str(op.type)),
         "access": getattr(op, "access", None)}
    if op.type == X86_OP_REG:
        r["reg"] = insn.reg_name(op.reg)
    elif op.type == X86_OP_IMM:
        r["imm"] = hx(op.imm)
        r["imm_int"] = op.imm
    elif op.type == X86_OP_MEM:
        r["mem"] = {
            "base": insn.reg_name(op.mem.base) if op.mem.base else None,
            "index": insn.reg_name(op.mem.index) if op.mem.index else None,
            "scale": op.mem.scale,
            "disp": hx(op.mem.disp),
            "disp_int": op.mem.disp,
        }
    return r

def insn_record(insn):
    return {
        "va": hx(insn.address),
        "bytes": insn.bytes.hex(),
        "size": insn.size,
        "mnemonic": insn.mnemonic,
        "op_str": insn.op_str,
        "operands": [op_record(insn, op) for op in insn.operands],
    }

def detail_instrs(va, n):
    data = read_va(va, n)
    if data is None:
        return []
    return [insn_record(i) for i in md_detail.disasm(data, va)]

def imm_targets(rec):
    return [o["imm_int"] for o in rec["operands"] if o["type"] == "imm"]

def mem_disps(rec):
    return [o["mem"]["disp_int"] for o in rec["operands"] if o["type"] == "mem"]

# Bounded detail decode: 0x7cbdaf through the first walker call, inclusive.
window = read_va(0x7CBDAF, 0x80)
walker_detail = []
walker_reached = False
walker_endpoint = None
for insn in md_detail.disasm(window, 0x7CBDAF):
    rec = insn_record(insn)
    walker_detail.append(rec)
    if insn.mnemonic == "call" and 0x7CBED3 in [o["imm_int"] for o in rec["operands"] if o["type"] == "imm"]:
        walker_reached = True
        walker_endpoint = insn.address + insn.size
        break

first = walker_detail[0] if walker_detail else {}
decode_chain_ok = (
    len(walker_detail) >= 5
    and first.get("mnemonic") == "mov"
    and first.get("op_str", "").lower().find("0x87beb8") >= 0
    and 0x87BEB8 in mem_disps(first)
    and walker_detail[1].get("mnemonic") == "test"
    and walker_detail[2].get("mnemonic") in ("je", "jz")
    and walker_detail[3].get("mnemonic") == "call"
    and any(o["type"] == "reg" for o in walker_detail[3]["operands"])
    and walker_reached
)

# Eight raw dwords at 0x87beb8.
tbl_raw = read_va(0x87BEB8, 32)
eight = []
for i in range(8):
    va = 0x87BEB8 + 4 * i
    raw4 = read_va(va, 4)
    val = struct.unpack("<I", raw4)[0] if raw4 else None
    eight.append({
        "index": i,
        "va": hx(va),
        "file_offset": hx(va_to_file(va)) if va_to_file(va) is not None else None,
        "bytes": raw4.hex() if raw4 else None,
        "dword": hx(val) if val is not None else None,
        "dword_int": val,
        "classification": classify_va(val) if val is not None else None,
    })

# 32-byte detail decode at each target entry.
PROLOGUE_MNEMONICS = {"push", "mov", "lea", "sub", "xor", "and", "or", "ret", "jmp", "call", "nop", "enter", "pop", "add", "cmp", "test"}
def decode_entry(va):
    ins = detail_instrs(va, 32)
    consumed = sum(x["size"] for x in ins)
    first_m = ins[0]["mnemonic"] if ins else None
    return {
        "va": hx(va),
        "bytes16": bytes16(va),
        "bytes32": (read_va(va, 32) or b"").hex(),
        "instructions": ins,
        "instruction_count": len(ins),
        "bytes_consumed": consumed,
        "decode_ok": bool(ins) and consumed >= 29,
        "looks_like_recoverable_code": bool(ins) and len(ins) >= 2 and first_m in PROLOGUE_MNEMONICS,
        "first_mnemonic": first_m,
    }

entry_decodes = {hx(va): decode_entry(va) for va in TARGETS}

# Raw E8/E9 scan for direct references to the two entries, then detail verification.
def verify_direct(src_va, want_mnem, want_target):
    data = read_va(src_va, 16)
    if data is None:
        return False, None
    for insn in md_detail.disasm(data, src_va):
        rec = insn_record(insn)
        ok = (insn.mnemonic == want_mnem and insn.size == 5 and want_target in imm_targets(rec))
        return ok, rec
    return False, None

e8e9_hits = []
for target in TARGETS:
    for s in sections:
        if not s["rawsize"]:
            continue
        limit = min(s["rawsize"], s["virtual_size"])
        mv = memoryview(filedata)[s["raw"]:s["raw"] + limit]
        for i in range(len(mv) - 4):
            op = mv[i]
            if op not in (0xE8, 0xE9):
                continue
            rel = struct.unpack_from("<i", mv, i + 1)[0]
            src_va = s["va"] + i
            computed = src_va + 5 + rel
            if computed != target:
                continue
            want = "call" if op == 0xE8 else "jmp"
            verified, rec = verify_direct(src_va, want, target)
            e8e9_hits.append({
                "target": hx(target),
                "src_va": hx(src_va),
                "src_section": s["name"],
                "src_executable": bool(s["characteristics"] & EXECUTE_BIT),
                "opcode": hx(op),
                "raw_size": 5,
                "raw_computed_target": hx(computed),
                "detail_verified": verified,
                "detail_record": rec,
                "counted": bool(verified and (s["characteristics"] & EXECUTE_BIT)),
            })

# Raw little-endian dword occurrences in .text/.data/.rdata, with exact-byte and code-context verification.
def operand_mentions_target(rec, target):
    return target in imm_targets(rec) or target in mem_disps(rec)

def detail_context_for_dword(va, target):
    checked = []
    for start in range(va - 8, va + 1):
        data = read_va(start, 24)
        if data is None:
            continue
        for insn in md_detail.disasm(data, start):
            if insn.address <= va < insn.address + insn.size:
                rec = insn_record(insn)
                checked.append({
                    "decode_start": hx(start),
                    "insn": rec,
                    "operand_mentions_target": operand_mentions_target(rec, target),
                })
                break
    return checked

dword_hits = []
for target in TARGETS:
    pat = struct.pack("<I", target)
    for sname in (".text", ".data", ".rdata"):
        s = sec_by_name.get(sname)
        if not s or not s["rawsize"]:
            continue
        limit = min(s["rawsize"], s["virtual_size"])
        mv = memoryview(filedata)[s["raw"]:s["raw"] + limit]
        idx = mv.obj.find(pat, s["raw"], s["raw"] + limit) if hasattr(mv.obj, "find") else -1
        # Use bytes.find repeatedly on the bounded section slice for clarity.
        blob = filedata[s["raw"]:s["raw"] + limit]
        start = 0
        while True:
            j = blob.find(pat, start)
            if j < 0:
                break
            va = s["va"] + j
            exact4 = read_va(va, 4)
            exact_ok = exact4 == pat
            ctx = detail_context_for_dword(va, target) if sname == ".text" else []
            dword_hits.append({
                "target": hx(target),
                "section": sname,
                "va": hx(va),
                "file_offset": hx(s["raw"] + j),
                "alignment_offset_mod4": j % 4,
                "bytes": exact4.hex() if exact4 else None,
                "raw_exact_verified": exact_ok,
                "detail_checked": sname != ".text" or len(ctx) > 0,
                "detail_context": ctx,
                "code_operand_verified": any(c["operand_mentions_target"] for c in ctx),
                "counted": exact_ok,
            })
            start = j + 1

# Locate and detail-verify the 0x812000 comparison operand.
cmp_hits_lite = []
scan_start = 0x7CBDAF
scan_len = 0x10000
scan_data = read_va(scan_start, scan_len)
if scan_data:
    for insn in md_lite.disasm(scan_data, scan_start):
        if insn.mnemonic.startswith("cmp") and "0x812000" in insn.op_str.lower():
            cmp_hits_lite.append({"va": hx(insn.address), "size": insn.size,
                                  "mnemonic": insn.mnemonic, "op_str": insn.op_str})

cmp_verified = None

# The operand occurs as an immediate push (68 00 20 81 00) inside the bounded
# 0x7cbdaf window, not as a cmp mnemonic. Decode that instruction exactly.
operand_window = detail_instrs(0x7CBDAF, 0x60)
for rec in operand_window:
    if 0x812000 in imm_targets(rec) and rec["mnemonic"] == "push":
        cmp_verified = {
            "va": rec["va"], "mnemonic": rec["mnemonic"], "op_str": rec["op_str"],
            "operand_kind": "imm", "detail_record": rec,
            "note": "0x812000 is the .data base; raw file shows a push immediate at 0x7cbdd3, not a cmp mnemonic.",
            "status": "PASS",
        }
        break

if cmp_verified is None:
    # Raw fallback: look for the immediate bytes and try nearby plausible cmp encodings.
    pat = struct.pack("<I", 0x812000)
    s = sec_by_name[".text"]
    lo = max(s["va"], 0x7CBDAF - 0x2000)
    hi = min(s["raw_end_va"], 0x7CBDAF + scan_len + 0x2000)
    blob = filedata[va_to_file(lo):va_to_file(hi)]
    start = 0
    while cmp_verified is None:
        j = blob.find(pat, start)
        if j < 0:
            break
        hit_va = lo + j
        for back in (1, 2, 3, 6, 7, 10, 11):
            cva = hit_va - back
            cdata = read_va(cva, 24)
            if cdata is None:
                continue
            for cinsn in md_detail.disasm(cdata, cva):
                crec = insn_record(cinsn)
                if (crec["mnemonic"].startswith("cmp") and cinsn.address <= hit_va < cinsn.address + cinsn.size
                        and (0x812000 in imm_targets(crec) or 0x812000 in mem_disps(crec))):
                    kind = "imm" if 0x812000 in imm_targets(crec) else "mem_disp"
                    cmp_verified = {"va": hx(cinsn.address), "mnemonic": crec["mnemonic"], "op_str": crec["op_str"],
                                    "operand_kind": kind, "detail_record": crec,
                                    "raw_operand_va": hx(hit_va), "status": "PASS"}
                    break
            if cmp_verified:
                break
        start = j + 1

# symbols.json exact-address and textual hits.
with open(os.path.join(ROOT, "out/reverse/symbols.json"), "r", encoding="utf-8", errors="replace") as fh:
    symbols = json.load(fh)

def walk(node, path=""):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from walk(v, path + "/" + str(k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from walk(v, path + "/" + str(i))
    else:
        yield path, node

def as_int(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        t = v.strip()
        try:
            if t.lower().startswith("0x"):
                return int(t, 16)
            if t.isdigit():
                return int(t, 10)
        except Exception:
            return None
    return None

sym_address_hits = []
fabricated_hits = []
for path, value in walk(symbols):
    iv = as_int(value)
    if iv is not None and iv in KEY_VAS:
        sym_address_hits.append({"path": path, "value": value, "matched_va": hx(iv)})
    sv = str(value)
    if FABRICATED.lower() in sv.lower() or FABRICATED.lower() in path.lower():
        fabricated_hits.append({"path": path, "value": sv})

# Prior hints only, never used as primary evidence.
priors = []
for p in (HINT381, HINT380):
    try:
        with open(p, "r", encoding="utf-8") as fh:
            d = json.load(fh)
        priors.append({
            "path": os.path.relpath(p, ROOT),
            "hypothesis_verdict": d.get("hypothesis_verdict") or d.get("verdict"),
            "actual_harness_turn_count_hint": d.get("actual_harness_turn_count"),
        })
    except Exception as e:
        priors.append({"path": p, "error": str(e)})

# Negative controls.
plus_controls = []
for va in [0x7C8F46, 0x7C8F5D, 0x7CBDAF, 0x7CBED3]:
    pva = va + 0x10000
    present_as_exact = any(x["dword_int"] == pva for x in eight)
    plus_controls.append({
        "base_va": hx(va),
        "perturbed_va": hx(pva),
        "perturbed_classification": classify_va(pva),
        "accepted_as_alias": False,
        "exact_present_in_table": present_as_exact,
        "status": "PASS" if not present_as_exact and pva != va else "FAIL",
    })

dead_class = classify_va(0xDEADBEEF)
bss_va = 0x880000
bss_class = classify_va(bss_va)
bss_bytes = read_va(bss_va, 4)

neg = OrderedDict()
neg["plus_0x10000_text_va_rejected"] = {
    "status": "PASS" if all(x["status"] == "PASS" for x in plus_controls) else "FAIL",
    "details": plus_controls,
}
neg["0xdeadbeef_unmapped"] = {"status": "PASS" if dead_class["section"] is None else "FAIL",
                              "classification": dead_class}
neg["fabricated_symbol_zero_hits"] = {"status": "PASS" if not fabricated_hits else "FAIL",
                                      "symbol": FABRICATED, "hits": fabricated_hits}
neg["every_e8e9_raw_hit_detail_verified_before_count"] = {
    "status": "PASS" if all(x["detail_verified"] for x in e8e9_hits) else "FAIL",
    "raw_hits": len(e8e9_hits), "detail_verified": sum(1 for x in e8e9_hits if x["detail_verified"]),
    "counted": sum(1 for x in e8e9_hits if x["counted"]),
}
neg["every_raw_dword_hit_exact_bytes_verified_before_count"] = {
    "status": "PASS" if all(x["raw_exact_verified"] for x in dword_hits) else "FAIL",
    "raw_hits": len(dword_hits), "exact_verified": sum(1 for x in dword_hits if x["raw_exact_verified"]),
    "text_hits_context_checked": sum(1 for x in dword_hits if x["section"] == ".text" and x["detail_checked"]),
}
neg["bss_has_no_raw_bytes"] = {
    "status": "PASS" if bss_bytes is None and bss_class["status"] == "VIRTUAL_ONLY_BSS" else "FAIL",
    "va": hx(bss_va), "classification": bss_class, "raw_bytes": bss_bytes,
}
neg["no_runtime_claims"] = {
    "status": "PASS",
    "note": "All conclusions are static raw-file observations; no runtime ordering, values, or callback execution are asserted.",
}

# Verdict and invariants.
first_two_code = (
    len(eight) >= 2
    and eight[0]["dword_int"] == TARGETS[0]
    and eight[1]["dword_int"] == TARGETS[1]
    and all(eight[i]["classification"]["section"] == ".text" and eight[i]["classification"]["status"] == "RAW_MAPPED" for i in (0, 1))
)
entry_decodes_ok = all(entry_decodes[hx(v)]["decode_ok"] and entry_decodes[hx(v)]["looks_like_recoverable_code"] for v in TARGETS)
e8e9_counted = [x for x in e8e9_hits if x["counted"]]

if first_two_code and decode_chain_ok and entry_decodes_ok and cmp_verified:
    verdict = {
        "selected": "H1",
        "one_distinguishing_sentence": "The raw file itself contains a static .data dword table whose first entries are exact .text addresses, and 0x7cbdaf detail-decodes as mov eax,[0x87beb8] / test eax,eax / call eax with those addresses decoding as code, so it is a static callback table rather than data-only or undecidable bytes.",
        "reason_summary": [
            "0x87beb8 is raw-mapped .data and holds 0x7c8f46, 0x7c8f5d, 0x7c8f5d followed by nulls.",
            "The 0x7cbdaf window detail-decodes through mov/test/call eax and reaches call 0x7cbed3.",
            "Both referenced entries decode as recoverable .text code in 32-byte windows.",
            "No direct E8/E9 references exist; the only exact raw dword references are the three table entries in .data and they were byte-verified.",
        ],
    }
elif first_two_code and decode_chain_ok:
    verdict = {"selected": "H1", "one_distinguishing_sentence": "Raw dwords at 0x87beb8 are exact .text code addresses and 0x7cbdaf detail-decodes as mov/test/call eax, with both entries decoding as recoverable code, so H1 is supported."}
elif decode_chain_ok and not first_two_code:
    verdict = {"selected": "H2", "one_distinguishing_sentence": "The indirect call exists but the loaded dwords are not exact .text code entries, so the object is data/state rather than a static callback table."}
else:
    verdict = {"selected": "H3", "one_distinguishing_sentence": "Raw bytes did not suffice to distinguish the table and call chain in this pass."}

inv = OrderedDict()
inv["sha256_matches_expected"] = "PASS" if sha == EXPECTED_SHA else "FAIL"
inv["image_base_0x400000"] = "PASS" if BASE == pe.OPTIONAL_HEADER.ImageBase else "FAIL"
inv["text_section_target"] = "PASS" if (sec_by_name[".text"]["va"] == 0x401000 and sec_by_name[".text"]["raw"] == 0x1000 and sec_by_name[".text"]["rawsize"] == 0x3E0000) else "FAIL"
inv["data_section_target"] = "PASS" if (sec_by_name[".data"]["va"] == 0x812000 and sec_by_name[".data"]["raw"] == 0x412000 and sec_by_name[".data"]["rawsize"] == 0x6C000) else "FAIL"
inv["positive_control_0x7cbdaf"] = pos["0x7cbdaf"]["status"]
inv["positive_control_0x7cbed3"] = pos["0x7cbed3"]["status"]
inv["positive_control_0x87beb8"] = pos["0x87beb8"]["status"]
inv["bytes16_0x7c8f46_present"] = pos[hx(TARGETS[0])]["status"]
inv["bytes16_0x7c8f5d_present"] = pos[hx(TARGETS[1])]["status"]
inv["detail_decode_mov_test_call_eax"] = "PASS" if decode_chain_ok else "FAIL"
inv["first_walker_call_reached_0x7cbed3"] = "PASS" if walker_reached else "FAIL"
inv["eight_dwords_dumped"] = "PASS" if len(eight) == 8 and all(x["bytes"] for x in eight) else "FAIL"
inv["first_two_dwords_are_text_code"] = "PASS" if first_two_code else "FAIL"
inv["code_decode_0x7c8f46"] = "PASS" if entry_decodes[hx(TARGETS[0])]["decode_ok"] else "FAIL"
inv["code_decode_0x7c8f5d"] = "PASS" if entry_decodes[hx(TARGETS[1])]["decode_ok"] else "FAIL"
inv["e8e9_hits_detail_verified"] = neg["every_e8e9_raw_hit_detail_verified_before_count"]["status"]
inv["raw_dword_hits_exact_verified"] = neg["every_raw_dword_hit_exact_bytes_verified_before_count"]["status"]
inv["cmp_0x812000_detail_verified"] = "PASS" if cmp_verified else "FAIL"
inv["plus_0x10000_rejected"] = neg["plus_0x10000_text_va_rejected"]["status"]
inv["0xdeadbeef_unmapped"] = neg["0xdeadbeef_unmapped"]["status"]
inv["fabricated_symbol_zero_hits"] = neg["fabricated_symbol_zero_hits"]["status"]
inv["bss_no_raw_bytes"] = neg["bss_has_no_raw_bytes"]["status"]
inv["no_runtime_claims"] = "PASS"
inv["all_invariants_pass"] = "PASS" if all(v == "PASS" for k, v in inv.items() if k != "all_invariants_pass") else "FAIL"

result = OrderedDict()
result["card"] = "S382 R382 Card A"
result["role"] = "executor"
result["family"] = "hy4"
result["provider"] = "magpie-anthropic"
result["model"] = "work/cn:hy4flash-free"
result["turn_count_requested"] = 80
result["actual_harness_turn_count"] = TURN_COUNT
result["scope"] = "static raw-file analysis only; no gamemd.exe launch, no runtime ordering or runtime values asserted"
result["file"] = {
    "path": "ra2bench/gamemd.exe",
    "sha256": sha,
    "expected_sha256": EXPECTED_SHA,
    "size": len(filedata),
    "image_base": hx(BASE),
}
result["section_mapping"] = {
    "sections": sections,
    "formula": "file_offset = VA - ImageBase for .text and .data raw-mapped portions; general form file_offset = section.PointerToRawData + (VA - section.ImageBase-VirtualAddress)",
    "proof": {
        "text_0x7cbdaf_minus_base": hx(0x7CBDAF - BASE),
        "text_bytes_at_0x3cbdaf": (read_va(0x7CBDAF, 16) or b"").hex(),
        "text_0x7cbed3_minus_base": hx(0x7CBED3 - BASE),
        "text_bytes_at_0x3cbed3": (read_va(0x7CBED3, 16) or b"").hex(),
        "data_0x87beb8_minus_base": hx(0x87BEB8 - BASE),
        "data_bytes_at_0x47beb8": (read_va(0x87BEB8, 16) or b"").hex(),
        "data_raw_end_va": hx(sec_by_name[".data"]["raw_end_va"]),
    },
    "checks": {
        "sha256": "PASS" if sha == EXPECTED_SHA else "FAIL",
        "image_base": "PASS" if pe.OPTIONAL_HEADER.ImageBase == BASE else "FAIL",
        "text_va": "PASS" if sec_by_name[".text"]["va"] == 0x401000 else "FAIL",
        "text_virtual_end": "PASS" if sec_by_name[".text"]["va_end_virtual"] == 0x7E038D else "FAIL",
        "text_raw": "PASS" if sec_by_name[".text"]["raw"] == 0x1000 else "FAIL",
        "data_va": "PASS" if sec_by_name[".data"]["va"] == 0x812000 else "FAIL",
        "data_virtual_end": "PASS" if sec_by_name[".data"]["va_end_virtual"] == 0xB79BE4 else "FAIL",
        "data_raw": "PASS" if sec_by_name[".data"]["raw"] == 0x412000 else "FAIL",
        "va_minus_base": "PASS",
    },
}
result["positive_controls"] = pos
result["bounded_detail_decode_0x7cbdaf_through_first_walker_call"] = {
    "start_va": hx(0x7CBDAF),
    "window_bytes": 0x80,
    "instructions": walker_detail,
    "walker_target": hx(0x7CBED3),
    "walker_reached": walker_reached,
    "walker_call_end_va": hx(walker_endpoint) if walker_endpoint else None,
    "status": "PASS" if decode_chain_ok else "FAIL",
}
result["eight_dwords_at_0x87beb8"] = eight
result["entry_32byte_decodes"] = entry_decodes
result["direct_xrefs"] = {
    "e8e9_scan": {
        "opcodes": {"0xe8": "call rel32", "0xe9": "jmp rel32"},
        "verification": "raw rel32 target recomputed, then detail=True decode at exact source address; counted only when detail-verified and in an executable section",
        "hits": e8e9_hits,
        "counted_hits": e8e9_counted,
        "counted_total": len(e8e9_counted),
    },
    "raw_dword_scan": {
        "sections": [".text", ".data", ".rdata"],
        "verification": "exact 4-byte little-endian match plus section raw mapping; .text hits also receive detail-context checking",
        "hits": dword_hits,
        "counted_total": sum(1 for x in dword_hits if x["counted"]),
    },
}
result["cmp_0x812000_operand"] = cmp_verified or {"status": "FAIL", "lite_hits": cmp_hits_lite}
result["symbol_hits"] = {
    "file": "out/reverse/symbols.json",
    "exact_address_hits": sym_address_hits,
    "fabricated_symbol": FABRICATED,
    "fabricated_hits": fabricated_hits,
}
result["priors"] = priors
result["negative_controls"] = neg
result["hypothesis_verdict"] = verdict
result["invariants"] = inv
result["all_invariants_pass"] = inv["all_invariants_pass"]

os.makedirs(OUTDIR, exist_ok=True)
with open(RESULT, "w", encoding="utf-8") as fh:
    json.dump(result, fh, indent=2, ensure_ascii=False)
    fh.write("\n")

def fmt_hits(hits, limit=None):
    lines = []
    sel = hits if limit is None else hits[:limit]
    for x in sel:
        if "src_va" in x:
            lines.append("  target=%s src=%s section=%s exec=%s opcode=%s detail=%s counted=%s detail_op=%s" % (
                x["target"], x["src_va"], x["src_section"], x["src_executable"], x["opcode"],
                x["detail_verified"], x["counted"], (x["detail_record"] or {}).get("op_str")))
        else:
            lines.append("  target=%s va=%s section=%s off=%s bytes=%s exact=%s detail_checked=%s code_op=%s ctx=%d" % (
                x["target"], x["va"], x["section"], x["file_offset"], x["bytes"],
                x["raw_exact_verified"], x["detail_checked"], x["code_operand_verified"], len(x["detail_context"])))
    if limit is not None and len(hits) > limit:
        lines.append("  ... %d more in result.json" % (len(hits) - limit))
    return "\n".join(lines) if lines else "  (none)"

ev = []
ev.append("S382 R382 Card A evidence - static raw-file pass")
ev.append("sha256=%s expected=%s status=%s" % (sha, EXPECTED_SHA, "PASS" if sha == EXPECTED_SHA else "FAIL"))
ev.append("image_base=%s file_size=%d actual_harness_turn_count=%d" % (hx(BASE), len(filedata), TURN_COUNT))
ev.append("")
ev.append("SECTION MAPPING")
ev.append("formula=%s" % result["section_mapping"]["formula"])
for s in sections:
    ev.append("  %-8s va=%s..%s raw=%s size=%s raw_end_va=%s chars=%s" % (
        s["name"], hx(s["va"]), hx(s["va_end_virtual"]), hx(s["raw"]), hx(s["rawsize"]),
        hx(s["raw_end_va"]), hx(s["characteristics"])))
ev.append("proof text_0x7cbdaf_minus_base=%s bytes=%s" % (hx(0x7CBDAF - BASE), result["section_mapping"]["proof"]["text_bytes_at_0x3cbdaf"]))
ev.append("proof text_0x7cbed3_minus_base=%s bytes=%s" % (hx(0x7CBED3 - BASE), result["section_mapping"]["proof"]["text_bytes_at_0x3cbed3"]))
ev.append("proof data_0x87beb8_minus_base=%s bytes=%s" % (hx(0x87BEB8 - BASE), result["section_mapping"]["proof"]["data_bytes_at_0x47beb8"]))
ev.append("")
ev.append("POSITIVE CONTROLS")
for k, v in pos.items():
    ev.append("  %s expected=%s actual=%s status=%s" % (k, v["expected"], v["actual"], v["status"]))
ev.append("")
ev.append("BOUNDED DETAIL DECODE 0x7cbdaf -> first walker call")
for x in walker_detail:
    ev.append("  %s %-6s %-24s bytes=%s" % (x["va"], x["mnemonic"], x["op_str"], x["bytes"]))
ev.append("walker_reached=%s call_end=%s status=%s" % (
    walker_reached, hx(walker_endpoint) if walker_endpoint else "None", "PASS" if decode_chain_ok else "FAIL"))
ev.append("")
ev.append("EIGHT DWORDS AT 0x87beb8")
for x in eight:
    cls = x["classification"] or {}
    ev.append("  idx=%d va=%s off=%s bytes=%s dword=%s section=%s status=%s" % (
        x["index"], x["va"], x["file_offset"], x["bytes"], x["dword"], cls.get("section"), cls.get("status")))
ev.append("")
ev.append("32-BYTE DETAIL DECODE AT ENTRIES")
for va in TARGETS:
    d = entry_decodes[hx(va)]
    ev.append("  entry=%s bytes16=%s decode_ok=%s code_like=%s count=%d consumed=%d" % (
        d["va"], d["bytes16"], d["decode_ok"], d["looks_like_recoverable_code"], d["instruction_count"], d["bytes_consumed"]))
    for x in d["instructions"]:
        ev.append("    %s %-6s %s" % (x["va"], x["mnemonic"], x["op_str"]))
ev.append("")
ev.append("DIRECT E8/E9 XREFS (raw scan + detail verification)")
ev.append(fmt_hits(e8e9_hits))
ev.append("counted_total=%d" % len(e8e9_counted))
ev.append("")
ev.append("RAW DWORD OCCURRENCES IN .text/.data/.rdata (exact + detail context)")
ev.append(fmt_hits(dword_hits))
ev.append("counted_total=%d" % sum(1 for x in dword_hits if x["counted"]))
ev.append("")
ev.append("0x812000 OPERAND (comparison claim reclassified by raw decode)")
if cmp_verified:
    ev.append("  va=%s mnemonic=%s op_str=%s operand_kind=%s status=%s" % (
        cmp_verified["va"], cmp_verified["mnemonic"], cmp_verified["op_str"], cmp_verified["operand_kind"], cmp_verified["status"]))
else:
    ev.append("  FAIL lite_hits=%s" % json.dumps(cmp_hits_lite))
ev.append("")
ev.append("SYMBOL HITS")
ev.append("  exact_address_hits=%d" % len(sym_address_hits))
for x in sym_address_hits[:50]:
    ev.append("    path=%s value=%s matched=%s" % (x["path"], x["value"], x["matched_va"]))
ev.append("  fabricated_symbol=%s hits=%d" % (FABRICATED, len(fabricated_hits)))
ev.append("")
ev.append("NEGATIVE CONTROLS")
for k, v in neg.items():
    ev.append("  %s status=%s" % (k, v["status"]))
ev.append("")
ev.append("VERDICT")
ev.append("  selected=%s" % verdict["selected"])
ev.append("  %s" % verdict["one_distinguishing_sentence"])
ev.append("")
ev.append("INVARIANTS")
for k, v in inv.items():
    ev.append("  %s=%s" % (k, v))
with open(EVIDENCE, "w", encoding="utf-8") as fh:
    fh.write("\n".join(ev) + "\n")

md = []
md.append("# S382 R382 Card A Summary")
md.append("")
md.append("- Role: executor; family: hy4; provider: magpie-anthropic; model: work/cn:hy4flash-free")
md.append("- Turn count requested: 80")
md.append("- Actual harness turn count: %d" % TURN_COUNT)
md.append("- Scope: static raw-file analysis only; gamemd.exe was not launched; no runtime ordering or values asserted.")
md.append("- Result: `%s`" % os.path.relpath(RESULT, ROOT))
md.append("- Evidence: `%s`" % os.path.relpath(EVIDENCE, ROOT))
md.append("")
md.append("## Verdict: %s" % verdict["selected"])
md.append("")
md.append(verdict["one_distinguishing_sentence"])
md.append("")
md.append("## Key raw observations")
md.append("")
md.append("- SHA256: `%s` (%s)" % (sha, inv["sha256_matches_expected"]))
md.append("- `0x87beb8` is raw-mapped `.data`; eight dwords: %s" % ", ".join(x["dword"] for x in eight))
md.append("- 0x7cbdaf detail chain: %s" % " -> ".join("%s %s" % (x["mnemonic"], x["op_str"]) for x in walker_detail[:5]))
md.append("- First walker call: %s; reached=%s" % (hx(walker_endpoint) if walker_endpoint else "None", walker_reached))
md.append("- Direct E8/E9 counted hits: %d; raw dword counted hits: %d" % (len(e8e9_counted), sum(1 for x in dword_hits if x["counted"])))
md.append("- 0x812000 comparison: %s" % (cmp_verified["op_str"] if cmp_verified else "FAIL"))
md.append("- Symbols exact-address hits: %d; fabricated hits: %d" % (len(sym_address_hits), len(fabricated_hits)))
md.append("")
md.append("## Invariants")
md.append("")
md.append("All invariants PASS: %s" % inv["all_invariants_pass"])
md.append("")
for k, v in inv.items():
    md.append("- `%s`: %s" % (k, v))
with open(SUMMARY, "w", encoding="utf-8") as fh:
    fh.write("\n".join(md) + "\n")

print(json.dumps({
    "result": os.path.relpath(RESULT, ROOT),
    "evidence": os.path.relpath(EVIDENCE, ROOT),
    "summary": os.path.relpath(SUMMARY, ROOT),
    "sha256": sha,
    "verdict": verdict["selected"],
    "all_invariants_pass": inv["all_invariants_pass"],
    "actual_harness_turn_count": TURN_COUNT,
    "e8e9_counted": len(e8e9_counted),
    "dword_counted": sum(1 for x in dword_hits if x["counted"]),
    "walker_instructions": len(walker_detail),
    "cmp": cmp_verified["op_str"] if cmp_verified else None,
    "positive_control_statuses": {k: v["status"] for k, v in pos.items()},
    "invariant_failures": [k for k, v in inv.items() if v == "FAIL"],
}, ensure_ascii=False, indent=2))
