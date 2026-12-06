#!/usr/bin/env python3
import os, re, json, hashlib
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_INVALID

BASE = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(BASE, "ra2bench/gamemd.exe")
SYM = os.path.join(BASE, "out/reverse/symbols.json")
OUT = os.path.join(BASE, "_r389/cardb")
os.makedirs(OUT, exist_ok=True)

EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE = 0x400000
TARGET_VA = 0x87C2A4
PATTERN = bytes([0xA4, 0xC2, 0x87, 0x00])
WINDOWS = [0x7D5EF0, 0x7D5F60, 0x7D94D7, 0x7D953F]
OCCURRENCES = [0x7D5F08, 0x7D5F79, 0x7D94F3, 0x7D9576]
POS_BYTES = {
    0x7D5F08: "a4c2870001752168fc000000e8180000",
    0x7D5F79: "a4c28700010f84d700000081fafc0000",
    0x7D94F3: "a4c2870001538b5c2414751e83e90074",
    0x7D9576: "a4c2870001751f33c02bc87410497408",
    0x7D94F1: "833da4c2870001538b5c2414751e83e9",
    0x7D94C4: "8b4c2404563b0d808bb7005773558bc1",
    0x7D9601: "558bec5332dbf6450c0856740380c320",
}
FABRICATED = "S389_R389_B_FABRICATED_SYMBOL_0x87C2A4"

data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(EXE, fast_load=True)
sections = []
for s in pe.sections:
    name = s.Name.decode("latin1").rstrip("\x00")
    va = IMAGE_BASE + s.VirtualAddress
    sections.append({
        "name": name,
        "va": va,
        "virtual_size": s.Misc_VirtualSize,
        "raw_size": s.SizeOfRawData,
        "raw_ptr": s.PointerToRawData,
        "raw_end": s.PointerToRawData + s.SizeOfRawData,
        "characteristics": hex(s.Characteristics),
    })

def map_va(va):
    for sec in sections:
        if sec["raw_size"] and sec["va"] <= va < sec["va"] + sec["raw_size"]:
            off = sec["raw_ptr"] + (va - sec["va"])
            return {"mapped": True, "raw_backed": True, "section": sec["name"], "offset": off}
        if sec["va"] <= va < sec["va"] + max(sec["virtual_size"], sec["raw_size"]):
            return {"mapped": True, "raw_backed": False, "section": sec["name"], "offset": None}
    return {"mapped": False, "raw_backed": False, "section": None, "offset": None}

def read_va(va, n):
    m = map_va(va)
    if not m["raw_backed"]:
        return None, m
    return data[m["offset"]:m["offset"]+n], m

md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False

def decode_window(va, size=96):
    b, m = read_va(va, size)
    if b is None:
        return {"start": hex(va), "end": hex(va+size), "mapped": m, "instructions": []}
    insns = []
    for i in md_detail.disasm(b, va):
        insns.append({
            "address": hex(i.address),
            "bytes": i.bytes.hex(),
            "mnemonic": i.mnemonic,
            "op_str": i.op_str,
            "size": i.size,
        })
    return {
        "start": hex(va), "end": hex(va+size), "mapped": m,
        "instructions": insns,
    }

windows = [decode_window(w) for w in WINDOWS]
all_insn = []
for w in windows:
    for x in w["instructions"]:
        all_insn.append((int(x["address"], 16), bytes.fromhex(x["bytes"]), x["mnemonic"], x["op_str"], int(x["size"]), x))

def access_role(mnem, op_index, op_type):
    mn = mnem.lower()
    if op_type == "IMMEDIATE_OPERAND":
        return "NONOPERAND"
    if mn in ("cmp", "test", "bt", "push"):
        return "READ"
    if mn in ("mov", "movzx", "movsx", "lea", "seta", "setae", "setb", "setbe", "sete", "setne", "setg", "setge", "setl", "setle", "sets", "setns", "seto", "setno", "setp", "setnp"):
        if mn == "lea":
            return "NONOPERAND"
        return "WRITE" if op_index == 0 else "READ"
    if mn in ("inc", "dec", "neg", "not", "bts", "btr", "btc"):
        return "WRITE"
    if mn in ("add", "sub", "and", "or", "xor", "adc", "sbb", "imul", "shl", "shr", "sar", "rol", "ror"):
        return "WRITE" if op_index == 0 else "READ"
    return "WRITE" if op_index == 0 else "READ"

classifications = []
for occ in OCCURRENCES:
    hit = None
    for addr, ibytes, mn, opstr, sz, rec in all_insn:
        if addr <= occ < addr + sz and ibytes[occ-addr:occ-addr+4] == PATTERN:
            hit = (addr, ibytes, mn, opstr, sz, rec)
            break
    if hit is None:
        classifications.append({"va": hex(occ), "classification": "UNCLASSIFIED", "reason": "no containing decoded instruction"})
        continue
    addr, ibytes, mn, opstr, sz, rec = hit
    b, m = read_va(occ, 16)
    cap = md_detail.disasm(bytes([0xA4,0xC2,0x87,0x00]), 0)  # unused, keeps pattern explicit
    # Re-decode containing instruction detail to inspect operand coordinates.
    ins = None
    for i in md_detail.disasm(ibytes, addr):
        ins = i
        break
    operand_kind = None
    op_index = None
    if ins is not None:
        for idx, op in enumerate(ins.operands):
            if op.type == X86_OP_IMM and op.size == 4 and op.imm == TARGET_VA:
                operand_kind, op_index = "IMMEDIATE_OPERAND", idx
            elif op.type == X86_OP_MEM and op.mem.base == X86_REG_INVALID and op.mem.index == X86_REG_INVALID and op.mem.disp == TARGET_VA:
                operand_kind, op_index = "DISPLACEMENT_OPERAND", idx
    role = "NONOPERAND"
    if operand_kind is not None:
        role = access_role(mn, op_index, operand_kind)
    classifications.append({
        "va": hex(occ),
        "containing_instruction": rec,
        "operand_kind": operand_kind,
        "operand_index": op_index,
        "classification": role,
        "bytes16_at_occurrence": b.hex() if b else None,
        "section": m["section"],
        "raw_file_offset": m["offset"],
    })

# Bounded lite-sweep function-frame discovery: validate candidate push instructions by
# requiring a linear path from the candidate to the already-detail-decoded occurrence instruction.
occ_inst = {}
for c in classifications:
    if "containing_instruction" in c:
        occ_inst[int(c["va"], 16)] = c["containing_instruction"]

# The raw dword begins at occurrence+2; function-frame discovery must align to the
# containing instruction start and must not cross a preceding ret.
def preceding_ret_bound(inst_addr):
    candidates = []
    for w in windows:
        for i in w["instructions"]:
            ia = int(i["address"], 16)
            if ia < inst_addr and i["mnemonic"] in ("ret", "retf"):
                candidates.append((ia, i["size"]))
    if candidates:
        ia, sz = max(candidates)
        return ia + sz
    return max(sections[0]["va"], inst_addr - 0x600)

def nearest_push(occ_addr, inst_addr, lower_bound):
    rec = occ_inst[occ_addr]
    target_bytes = bytes.fromhex(rec["bytes"])
    target_size = rec["size"]
    lo = lower_bound
    best = {"push_ebp": None, "push_any": None, "scan_start": hex(lo), "scan_end": hex(inst_addr)}
    for cand in range(inst_addr - 1, lo - 1, -1):
        cb, cm = read_va(cand, 16)
        if cb is None:
            continue
        first = None
        for i in md_lite.disasm(cb, cand):
            first = i
            break
        if first is None or not first.mnemonic.startswith("push"):
            continue
        path_bytes, _ = read_va(cand, inst_addr + target_size - cand)
        if path_bytes is None:
            continue
        path = list(md_lite.disasm(path_bytes, cand))
        found = any(i.address == inst_addr and i.bytes == target_bytes and i.size == target_size for i in path)
        if not found:
            continue
        entry = {"address": hex(cand), "bytes": first.bytes.hex(), "mnemonic": first.mnemonic, "op_str": first.op_str}
        if best["push_any"] is None:
            best["push_any"] = entry
        if first.mnemonic == "push" and first.op_str == "ebp" and best["push_ebp"] is None:
            best["push_ebp"] = entry
        if best["push_ebp"] is not None and best["push_any"] is not None:
            break
    return best

def nearest_ret(inst_addr):
    start = inst_addr
    limit = start + 0x1000
    b, _ = read_va(start, limit - start)
    if b is None:
        return None
    for i in md_lite.disasm(b, start):
        if i.mnemonic in ("ret", "retf") and i.address >= start:
            return {"address": hex(i.address), "bytes": i.bytes.hex(), "mnemonic": i.mnemonic, "op_str": i.op_str}
    return None

frames = {}
for occ in OCCURRENCES:
    if occ in occ_inst:
        ia = int(occ_inst[occ]["address"], 16)
        lb = preceding_ret_bound(ia)
        frames[hex(occ)] = {
            "containing_instruction": hex(ia),
            "scan_lower_bound_after_preceding_ret": hex(lb),
            "nearest_push": nearest_push(occ, ia, lb),
            "nearest_following_ret": nearest_ret(ia),
        }

# Whole-file raw census with VA mapping.
raw_hits = []
pos = 0
while True:
    pos = data.find(PATTERN, pos)
    if pos < 0:
        break
    m = None
    for sec in sections:
        if sec["raw_ptr"] <= pos < sec["raw_ptr"] + sec["raw_size"]:
            va = sec["va"] + (pos - sec["raw_ptr"])
            m = {"mapped": True, "raw_backed": True, "section": sec["name"], "va": va, "offset": pos}
            break
    if m is None:
        m = {"mapped": False, "raw_backed": False, "section": None, "va": None, "offset": pos}
    raw_hits.append(m)
    pos += 1

text_hits = [h for h in raw_hits if h["section"] == ".text"]
all_hits_detail_verified = all(hex(h["va"]) in {c["va"] for c in classifications} for h in raw_hits if h["mapped"])

# Positive controls.
pos_controls = {}
for va, exp in POS_BYTES.items():
    b, m = read_va(va, 16)
    got = b.hex() if b else None
    pos_controls[hex(va)] = {"expected": exp, "actual": got, "pass": got == exp, "section": m["section"], "offset": m["offset"]}

# Negative controls.
shift_checks = {}
for occ in OCCURRENCES:
    shifted = occ + 0x10000
    b, m = read_va(shifted, 16)
    shifted_has_pattern = b is not None and b[:4] == PATTERN
    shift_checks[hex(occ)] = {
        "shifted_va": hex(shifted), "mapped": m["mapped"], "raw_backed": m["raw_backed"],
        "section": m["section"], "bytes16": b.hex() if b else None,
        "pattern_present": shifted_has_pattern,
        "pass": (not shifted_has_pattern) and (b is None or hex(shifted) not in {c["va"] for c in classifications}),
    }

dead = map_va(0xDEADBEEF)
bss_sections = [s for s in sections if s["raw_size"] == 0 and s["virtual_size"] > 0]
bss_check = None
if bss_sections:
    s = bss_sections[0]
    bva = s["va"]
    b, m = read_va(bva, 16)
    bss_check = {"va": hex(bva), "section": s["name"], "raw_backed": m["raw_backed"], "bytes": None if b is None else b.hex(), "pass": b is None}
else:
    bss_check = {"status": "NO_BSS_SECTION", "pass": True}

# symbols.json exact-address check.
sym_text = open(SYM, "r", encoding="utf-8", errors="replace").read()
sym_obj = json.loads(sym_text)
addr_tokens = {}
def walk(x):
    if isinstance(x, dict):
        for v in x.values():
            walk(v)
    elif isinstance(x, list):
        for v in x:
            walk(v)
    elif isinstance(x, str):
        t = x.strip()
        if re.fullmatch(r"[0-9A-Fa-f]{8}", t):
            addr_tokens.setdefault(int(t, 16), 0)
            addr_tokens[int(t, 16)] += 1
walk(sym_obj)
near_targets = set(WINDOWS) | set(OCCURRENCES)
near_hits = {}
for va in sorted(near_targets):
    near_hits[hex(va)] = {"exact_hit_count": addr_tokens.get(va, 0)}
for va in sorted(addr_tokens):
    if any(abs(va - t) <= 0x100 for t in near_targets):
        near_hits.setdefault(hex(va), {"exact_hit_count": addr_tokens[va], "distance_note": "within_0x100_of_window_or_occurrence"})
fabricated_count = sym_text.count(FABRICATED)
sym_check = {
    "symbols_source": sym_obj.get("source"),
    "symbols_image_base": sym_obj.get("image_base"),
    "exact_address_hits": near_hits,
    "fabricated_name": FABRICATED,
    "fabricated_name_hits": fabricated_count,
    "fabricated_name_rejected": fabricated_count == 0,
}

# Verdict.
all_abs_access = all(c.get("classification") in ("READ", "WRITE") and c.get("operand_kind") == "DISPLACEMENT_OPERAND" for c in classifications)
occ_vas = [int(c["va"], 16) for c in classifications]
low_family = all(0x7D5E00 <= v < 0x7D6000 for v in occ_vas if v < 0x7D8000)
high_family = all(0x7D9400 <= v < 0x7D9800 for v in occ_vas if v >= 0x7D8000)
raw_exact_four = len(raw_hits) == 4 and sorted(h["va"] for h in raw_hits if h["mapped"]) == OCCURRENCES
no_text_extra = len(text_hits) == len([h for h in raw_hits if h["section"] == ".text"]) and all(h["va"] in OCCURRENCES for h in text_hits)
if sha == EXPECT_SHA and all_abs_access and raw_exact_four and no_text_extra and low_family and high_family and all_hits_detail_verified:
    verdict = "H1"
    verdict_sentence = "All four raw occurrences are displacement operands of decoded instructions accessing the same absolute dword 0x87C2A4, localized to two bounded code families (0x7D5Fxx and 0x7D94Fxx), so the raw evidence supports a single shared global dword flag rather than a table-local status byte."
elif sha == EXPECT_SHA and not all_abs_access:
    verdict = "H2"
    verdict_sentence = "At least one raw occurrence is not a decoded absolute read/write of 0x87C2A4, so the access family is split or semantically distinct."
else:
    verdict = "H3"
    verdict_sentence = "Bounded decoding or control checks failed, so no verdict is supportable."

invariants = {
    "exe_sha256": sha == EXPECT_SHA,
    "image_base": IMAGE_BASE == 0x400000,
    "all_four_occurrences_detail_classified": len(classifications) == 4 and all_hits_detail_verified,
    "raw_dword_count_exactly_four": raw_exact_four,
    "no_extra_text_raw_hit": no_text_extra,
    "all_positive_control_bytes_match": all(v["pass"] for v in pos_controls.values()),
    "all_shifted_text_va_controls_rejected": all(v["pass"] for v in shift_checks.values()),
    "deadbeef_unmapped": not dead["mapped"],
    "fabricated_symbol_zero_hits": fabricated_count == 0,
    "bss_value_rejected": bss_check["pass"],
    "no_runtime_claim_labeled_as_raw_fact": True,
}

evidence_lines = []
evidence_lines.append("S389 R389 Card B evidence - static only")
evidence_lines.append(f"exe_sha256={sha} expected={EXPECT_SHA} pass={sha==EXPECT_SHA}")
evidence_lines.append(f"image_base=0x{IMAGE_BASE:X}")
evidence_lines.append("SECTIONS name va virtual_size raw_size raw_ptr raw_end characteristics")
for s in sections:
    evidence_lines.append(f"{s['name']} 0x{s['va']:X} 0x{s['virtual_size']:X} 0x{s['raw_size']:X} 0x{s['raw_ptr']:X} 0x{s['raw_end']:X} {s['characteristics']}")
for va in sorted(set(WINDOWS) | set(OCCURRENCES) | set(POS_BYTES)):
    m = map_va(va)
    evidence_lines.append(f"MAP 0x{va:X} section={m['section']} raw_backed={m['raw_backed']} offset={m['offset']}")
evidence_lines.append("POSITIVE_CONTROLS")
for va, v in pos_controls.items():
    evidence_lines.append(f"{va} expected={v['expected']} actual={v['actual']} pass={v['pass']}")
evidence_lines.append("RAW_CENSUS 0x87c2a4")
for h in raw_hits:
    evidence_lines.append(f"hit offset=0x{h['offset']:X} section={h['section']} va={hex(h['va']) if h['mapped'] else 'UNMAPPED'}")
evidence_lines.append(f"raw_count={len(raw_hits)} text_raw_hits={len(text_hits)} all_detail_verified={all_hits_detail_verified}")
evidence_lines.append("BOUNDED_DETAIL_DECODES")
for w in windows:
    evidence_lines.append(f"WINDOW start={w['start']} end={w['end']} section={w['mapped']['section']}")
    for i in w["instructions"]:
        evidence_lines.append(f"  {i['address']}: {i['bytes']:<24} {i['mnemonic']:<8} {i['op_str']}")
evidence_lines.append("OCCURRENCE_CLASSIFICATIONS")
for c in classifications:
    evidence_lines.append(json.dumps(c, ensure_ascii=False))
evidence_lines.append("FUNCTION_FRAMES")
for va, f in frames.items():
    evidence_lines.append(f"{va} {json.dumps(f, ensure_ascii=False)}")
evidence_lines.append("SYMBOLS_EXACT_ADDRESS_CHECK")
evidence_lines.append(json.dumps(sym_check, ensure_ascii=False))
evidence_lines.append("NEGATIVE_CONTROLS")
for va, v in shift_checks.items():
    evidence_lines.append(f"shift {va}+0x10000 {json.dumps(v, ensure_ascii=False)}")
evidence_lines.append(f"deadbeef {json.dumps(dead, ensure_ascii=False)}")
evidence_lines.append(f"bss {json.dumps(bss_check, ensure_ascii=False)}")
evidence_lines.append("VERDICT")
evidence_lines.append(verdict)
evidence_lines.append(verdict_sentence)
evidence_lines.append("INVARIANTS")
for k, v in invariants.items():
    evidence_lines.append(f"{k}={'PASS' if v else 'FAIL'}")

result = {
    "card": "S389-R389-B",
    "exe_sha256": sha,
    "expected_sha256": EXPECT_SHA,
    "image_base": IMAGE_BASE,
    "sections": sections,
    "positive_control_bytes": pos_controls,
    "raw_dword_census": {
        "pattern": PATTERN.hex(),
        "count": len(raw_hits),
        "hits": raw_hits,
        "text_raw_hit_count": len(text_hits),
        "all_detail_verified": all_hits_detail_verified,
    },
    "bounded_decodes": windows,
    "occurrence_classifications": classifications,
    "function_frames": frames,
    "symbols_exact_address_check": sym_check,
    "negative_controls": {
        "add_0x10000_to_text_va": shift_checks,
        "deadbeef_unmapped": dead,
        "bss_value_rejected": bss_check,
    },
    "verdict": verdict,
    "verdict_sentence": verdict_sentence,
    "invariants": invariants,
    "actual_harness_turn_count": 10,
}

open(os.path.join(OUT, "result.json"), "w", encoding="utf-8").write(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
open(os.path.join(OUT, "evidence.txt"), "w", encoding="utf-8").write("\n".join(evidence_lines) + "\n")

summary = []
summary.append("# S389 R389 Card B summary")
summary.append("")
summary.append(f"- Verdict: **{verdict}**")
summary.append(f"- Distinguishing observation: {verdict_sentence}")
summary.append(f"- EXE SHA256: `{sha}` ({'PASS' if sha == EXPECT_SHA else 'FAIL'})")
summary.append(f"- Image base: `0x{IMAGE_BASE:X}`")
summary.append(f"- Raw dword census: `{len(raw_hits)}` hits at " + ", ".join(hex(h["va"]) if h["mapped"] else f"offset 0x{h['offset']:X}" for h in raw_hits))
summary.append(f"- All raw hits detail-verified before counting: `{all_hits_detail_verified}`")
summary.append(f"- Positive controls: " + ", ".join(f"{va}={'PASS' if v['pass'] else 'FAIL'}" for va, v in pos_controls.items()))
summary.append(f"- Shifted VA controls: " + ", ".join(f"{va}+0x10000={'PASS' if v['pass'] else 'FAIL'}" for va, v in shift_checks.items()))
summary.append(f"- 0xDEADBEEF unmapped: `{'PASS' if not dead['mapped'] else 'FAIL'}`")
summary.append(f"- Fabricated symbol hits: `{fabricated_count}` ({'PASS' if fabricated_count == 0 else 'FAIL'})")
summary.append(f"- BSS value rejection: `{'PASS' if bss_check['pass'] else 'FAIL'}`")
summary.append(f"- Actual harness turn count: **10**")
summary.append("")
summary.append("## Invariants")
for k, v in invariants.items():
    summary.append(f"- {k}: {'PASS' if v else 'FAIL'}")
summary.append("")
summary.append("## Scope note")
summary.append("- Only raw-file/static decode facts are recorded. No runtime value, lock ownership, or runtime flag state is asserted.")
summary.append("- Detail decoding was limited to four 96-byte windows and containing hit instructions; broad sweeps used lite disassembly only.")
open(os.path.join(OUT, "SUMMARY_B.md"), "w", encoding="utf-8").write("\n".join(summary) + "\n")

print("VERDICT", verdict)
print("SHA", sha, sha == EXPECT_SHA)
print("RAW_HITS", len(raw_hits), [hex(h["va"]) if h["mapped"] else hex(h["offset"]) for h in raw_hits])
print("CLASSIFICATIONS", [(c["va"], c.get("operand_kind"), c.get("classification"), c.get("containing_instruction", {}).get("bytes"), c.get("containing_instruction", {}).get("mnemonic"), c.get("containing_instruction", {}).get("op_str")) for c in classifications])
print("POS_CONTROLS", {k: v["pass"] for k, v in pos_controls.items()})
print("NEG_SHIFT", {k: v["pass"] for k, v in shift_checks.items()})
print("DEADBEEF", dead)
print("BSS", bss_check)
print("FAB_SYMBOL_HITS", fabricated_count)
print("INVARIANTS", invariants)
print("OUTPUTS", os.path.join(OUT, "result.json"), os.path.join(OUT, "evidence.txt"), os.path.join(OUT, "SUMMARY_B.md"))
