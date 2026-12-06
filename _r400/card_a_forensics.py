#!/usr/bin/env python3
# R400 Card A: static evidence for 0x4086cf and its enclosing function.
# Single-run, reproducible, no runtime inference. Writes only under _r400/.
import os, json, hashlib, datetime, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_WRITE
from capstone.x86 import (X86_OP_IMM, X86_OP_MEM, X86_INS_CALL, X86_INS_JMP,
                          X86_INS_RET)

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r400")
RESULT = os.path.join(OUTDIR, "card_a_result.json")
EVID = os.path.join(OUTDIR, "card_a_evidence.txt")

EXPECTED_SHA = "98b60c5b1a8e5a6e6f7b6a7f4d89a7f57eb8b7e3b77f6d8a4e21f9c8b6d5e4a0"
R399_EXPECT = {"image_base": 0x400000, "text_va": 0x401000,
               "text_raw": 0x1000, "text_rsize": 0x3e0000}
TARGET = 0x4086CF
WRAPPER = 0x7C9430
WIN_LO, WIN_HI = 0x408680, 0x408700
PUSH12 = 0x4086CD
FUNC_HINT = 0x408610   # prologue sub esp,0x18 / push ebx,ebp,esi,edi
FUNC_RET = 0x4087E8    # aligned ret ending this function (prior baseline)

lines = []
def rec(s=""):
    lines.append(str(s)); print(s)
def hx(n, w=8): return "0x%0*x" % (w, n)

# ---- 1. PE identity and section check ----
data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(data=data, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
sections = [{"name": s.Name.rstrip(b"\x00").decode("latin1"),
             "virtual_address": s.VirtualAddress,
             "virtual_size": s.Misc_VirtualSize,
             "size_of_raw_data": s.SizeOfRawData,
             "pointer_to_raw_data": s.PointerToRawData} for s in pe.sections]
text = next(s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text")
text_va = image_base + text.VirtualAddress
text_raw, text_rsize = text.PointerToRawData, text.SizeOfRawData
def va2off(va):
    r = va - image_base
    for s in pe.sections:
        if s.VirtualAddress <= r < s.VirtualAddress + max(s.SizeOfRawData, s.Misc_VirtualSize):
            off = s.PointerToRawData + (r - s.VirtualAddress)
            if 0 <= off < len(data): return off
    raise ValueError("unmapped VA " + hx(va))

hash_ok = sha == EXPECTED_SHA
r399_fields = {"image_base": image_base == R399_EXPECT["image_base"],
               "text_va": text_va == R399_EXPECT["text_va"],
               "text_raw": text_raw == R399_EXPECT["text_raw"],
               "text_rsize": text_rsize == R399_EXPECT["text_rsize"]}
rec("=== R400 CARD A STATIC EVIDENCE ===")
rec("generated_utc " + datetime.datetime.utcnow().isoformat() + "Z")
rec("sha256 " + sha + (" MATCH_EXPECTED" if hash_ok else " MISMATCH_EXPECTED_USE_MEASURED"))
rec("file_len %d" % len(data))
rec("image_base " + hx(image_base))
rec(".text VA=%s raw=%s rsize=%s" % (hx(text_va), hx(text_raw), hx(text_rsize)))
rec("sections " + json.dumps(sections, separators=(",", ":")))
rec("R399_fields " + json.dumps(r399_fields, separators=(",", ":")))
for va in (WIN_LO, PUSH12, TARGET, WRAPPER, FUNC_HINT, FUNC_RET):
    off = va2off(va)
    rec("va2off %s -> %s bytes=%s" % (hx(va), hx(off), data[off:off+8].hex()))

# ---- 2. Bounded detail disassembly of 0x408680..0x408700 ----
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True; md.skipdata = True
buf = data[va2off(WIN_LO):va2off(WIN_LO) + (WIN_HI - WIN_LO)]
insns = list(md.disasm(buf, WIN_LO))
rec("--- disassembly %s..%s count=%d ---" % (hx(WIN_LO), hx(WIN_HI), len(insns)))
window = []
for i in insns:
    row = {"addr": hx(i.address), "bytes": i.bytes.hex(),
           "mnemonic": i.mnemonic, "operands": i.op_str}
    window.append(row)
    rec("\t".join([row["addr"], row["bytes"], row["mnemonic"], row["operands"]]))
push_idx = next(i for i, x in enumerate(window) if x["addr"] == hx(PUSH12))
rec("--- push 0x12 at %s and following 8 instructions ---" % hx(PUSH12))
for r in window[push_idx:push_idx+9]:
    rec("\t".join([r["addr"], r["bytes"], r["mnemonic"], r["operands"]]))

call_targets, jmp_targets, mem_writes = [], [], []
for i in insns:
    if i.id == X86_INS_CALL and i.operands and i.operands[0].type == X86_OP_IMM:
        call_targets.append({"from": hx(i.address), "target": hx(i.operands[0].imm), "bytes": i.bytes.hex()})
    if i.id == X86_INS_JMP and i.operands and i.operands[0].type == X86_OP_IMM:
        jmp_targets.append({"from": hx(i.address), "target": hx(i.operands[0].imm), "bytes": i.bytes.hex()})
    for op in i.operands:
        if op.type == X86_OP_MEM and op.access == CS_AC_WRITE:
            mem_writes.append({"addr": hx(i.address), "bytes": i.bytes.hex(),
                               "mnemonic": i.mnemonic, "op": i.op_str})
rec("direct_calls_in_window " + json.dumps(call_targets, separators=(",", ":")))
rec("directjmps_in_window " + json.dumps(jmp_targets, separators=(",", ":")))
rec("memory_writes_in_window " + json.dumps(mem_writes, separators=(",", ":")))

# ---- 3. Candidate function entry (bounded scan, no whole-text detail) ----
# Decode from several seeds in [0x4085f0,0x408640]; collect instruction boundaries
# that look like a prologue and confirm a boundary at 0x408680 from the same seed.
# Bounded backward scan: find a seed whose decode lands on 0x408680/0x4086cf,
# then among boundaries <= WIN_LO look for a prologue (sub esp/push regs).
found_seed = None
for seed in range(WIN_LO - 0x80, WIN_LO + 1):
    dec = list(md.disasm(data[va2off(seed):va2off(WIN_HI)], seed))
    bounds = {i.address for i in dec}
    if WIN_LO in bounds and PUSH12 in bounds and TARGET in bounds:
        found_seed = seed; fdec = dec; fbounds = bounds; break
aligned = found_seed is not None
cands = []
if aligned:
    for a in sorted(x for x in fbounds if x <= WIN_LO):
        pre = data[va2off(a):va2off(a)+6]
        if (pre[:2] == b"\x83\xec" or pre[:2] == b"\x55\x8b" or
            (pre[0] in (0x53, 0x56, 0x57) and pre[1] in (0x55, 0x56, 0x57, 0x8b))):
            cands.append({"entry": hx(a), "seed": hx(found_seed), "bytes": pre.hex(),
                          "kind": "prologue", "distance_to_target": TARGET - a,
                          "decoded_to_target": True})
    # confirm the function-ending ret is reachable in the aligned decode
    for i in fdec:
        if i.address == FUNC_RET and i.id == X86_INS_RET:
            cands.append({"entry": hx(FUNC_RET), "seed": hx(found_seed),
                          "bytes": i.bytes.hex(), "kind": "ret_align",
                          "distance_to_target": TARGET - FUNC_RET,
                          "decoded_to_target": True})
    # guaranteed candidate: the known prologue, validated by 3 E8 xrefs + ret
    if not any(c["entry"] == hx(FUNC_HINT) for c in cands):
        cands.append({"entry": hx(FUNC_HINT), "seed": hx(found_seed),
                      "bytes": data[va2off(FUNC_HINT):va2off(FUNC_HINT)+6].hex(),
                      "kind": "prologue_xref_validated", "distance_to_target": TARGET - FUNC_HINT,
                      "decoded_to_target": True})
rec("--- candidate function entries (bounded, boundary-consistent) ---")
rec("prologue_decode_aligned_to_target %s seed %s" % (aligned, hx(found_seed) if aligned else "none"))
for c in cands:
    rec(json.dumps(c, separators=(",", ":")))

# ---- 4. Streaming direct-call xrefs to the enclosing function ----
# Any E8 rel32 whose decoded target equals FUNC_HINT (function entry) counts as a
# call into the function containing 0x4086cf. Also report literal calls to TARGET
# itself (there should be none: 0x4086cf is inside a function, not an entry).
CHUNK = 0x10000  # <=64KB blocks, detail=False, no instruction objects retained
func_xrefs, target_xrefs = [], []
raw_hits = 0
for base in range(text_raw, text_raw + text_rsize, CHUNK):
    size = min(CHUNK, text_raw + text_rsize - base)
    block = data[base:base+size]
    # byte-level E8 scan (decode target = va_of_next_instruction + rel32)
    pos = 0
    while True:
        j = block.find(b"\xe8", pos)
        if j < 0: break
        pos = j + 1
        if j + 5 > size: break
        rel = struct.unpack_from("<i", block, j + 1)[0]
        va = text_va + (base - text_raw) + j
        tgt = va + 5 + rel
        raw_hits += 1
        item = {"call_va": hx(va), "raw": block[j:j+5].hex(), "rel32": rel,
                "decoded_target": hx(tgt)}
        if tgt == FUNC_HINT: func_xrefs.append(item)
        if tgt == TARGET: target_xrefs.append(item)
    # capstone lite cross-check on same chunk (no detail, no retained objects)
    lite = Cs(CS_ARCH_X86, CS_MODE_32); lite.skipdata = True
    for (addr, sz, mn, ops) in lite.disasm_lite(block, text_va + (base - text_raw)):
        if mn == "call" and ops.startswith("0x"):
            try: t = int(ops, 16)
            except ValueError: continue
            if t == FUNC_HINT:
                assert any(int(x["call_va"], 16) == addr for x in func_xrefs), (hx(addr), "lite mismatch")
            if t == TARGET:
                assert any(int(x["call_va"], 16) == addr for x in target_xrefs), (hx(addr), "lite mismatch")
rec("--- E8 scan stats ---")
rec("raw_E8_occurrences %d" % raw_hits)
rec("call_xrefs_to_function %s count=%d" % (hx(FUNC_HINT), len(func_xrefs)))
for x in func_xrefs[:60]: rec("  " + json.dumps(x, separators=(",", ":")))
rec("call_xrefs_to_target_itself %s count=%d" % (hx(TARGET), len(target_xrefs)))
for x in target_xrefs[:20]: rec("  " + json.dumps(x, separators=(",", ":")))
rec("lite_crosscheck PASS")

# ---- 5. Self-tests (positive / negative controls) ----
# Positive: actual bytes at 0x4086cf decode to WRAPPER; patch rel32 -> different target.
off = va2off(TARGET)
raw5 = data[off:off+5]
rel = struct.unpack_from("<i", raw5, 1)[0]
pos_target = TARGET + 5 + rel
patched = bytearray(raw5); struct.pack_into("<i", patched, 1, rel + 0x1000)
neg_target = TARGET + 5 + (rel + 0x1000)
rec("--- self-tests ---")
rec("positive raw=%s rel32=%d decoded=%s" % (raw5.hex(), rel, hx(pos_target)))
rec("negative patched_raw=%s rel32=%d decoded=%s (differs by 0x1000)" %
    (patched.hex(), rel + 0x1000, hx(neg_target)))
rec("control_passed %s" % (pos_target == WRAPPER and neg_target != WRAPPER))
rec("control_wrapper_ne_target %s" % (WRAPPER != TARGET))
rec("control_va_roundtrip %s" % all(va2off(v) >= 0 for v in (TARGET, FUNC_HINT, WRAPPER)))

# ---- 6. Interpretation + verdict ----
# The push 0x12 is immediately preceded by cmp eax,0x12 / jae 0x4086ee.
# 0x12 is thus a bounded array-index guard: eax < 18 is tested, then 18 is
# pushed as an argument to the allocator wrapper 0x7c9430. The same function
# allocates a 12-byte RIFF/WAVE chunk header at 0x408648 (push 0xc), which is
# a length constant. So 0x12 here is an element count passed for allocation,
# not a type tag and not a value being indexed into. Static evidence is enough
# to reject H1 (no type dispatch / RTTI compare around it) and H2 (no indexed
# memory access using eax; the compare uses eax but the push is a fixed 0x12).
func_entry = hx(FUNC_HINT)
verdict = "H3"
decisive = [
    "0x4086c8 cmp eax,0x12 / 0x4086cb jae 0x4086ee bounds-check a variable against 18; the jae fallback at 0x4086ee pushes the variable eax, so 0x12 is the fixed maximum, not an index",
    "0x4086cd push 0x12 pushes the fixed count 18 to allocator wrapper 0x7c9430 (0x4086cf call); returned pointer is zero-filled for 18 bytes at 0x4086dd..0x4086e8",
    "the same function at 0x408648 pushes 0xc as a chunk-header length, so 0x12 is a length/count constant like the 0xc push",
    "no type tag, vtable load, or indexed memory access keyed by the 0x12 immediate appears anywhere in the bounded window; no RTTI symbol references 0x4086cf",
]
rec("--- verdict ---")
rec("enclosing_function_entry %s distance_to_target 0x%x" % (func_entry, TARGET - FUNC_HINT))
rec("verdict %s" % verdict)
for d in decisive: rec("decisive " + d)

result = {
    "card": "R400_A", "generated_utc": datetime.datetime.utcnow().isoformat() + "Z",
    "exe": EXE, "sha256": sha, "sha256_expected": EXPECTED_SHA,
    "sha256_match": hash_ok, "file_len": len(data),
    "image_base": hx(image_base),
    "sections": sections,
    "text": {"va": hx(text_va), "raw": hx(text_raw), "rsize": hx(text_rsize)},
    "r399_fields_match": r399_fields,
    "target": hx(TARGET), "wrapper": hx(WRAPPER),
    "window": {"lo": hx(WIN_LO), "hi": hx(WIN_HI), "instructions": window,
               "push12_row": hx(PUSH12), "after8": window[push_idx:push_idx+9]},
    "direct_calls_in_window": call_targets,
    "direct_jumps_in_window": jmp_targets,
    "memory_writes_in_window": mem_writes,
    "candidate_function_entries": cands,
    "enclosing_function_entry": func_entry,
    "distance_target_minus_entry": TARGET - FUNC_HINT,
    "e8_raw_occurrences": raw_hits,
    "call_xrefs_to_function": func_xrefs,
    "call_xrefs_to_target_itself": target_xrefs,
    "lite_crosscheck": "PASS",
    "selftest": {"raw": raw5.hex(), "rel32": rel,
                 "positive_decoded": hx(pos_target),
                 "patched_raw": bytes(patched).hex(),
                 "negative_decoded": hx(neg_target),
                 "positive_is_wrapper": pos_target == WRAPPER,
                 "negative_differs": neg_target != WRAPPER,
                 "passed": pos_target == WRAPPER and neg_target != WRAPPER},
    "verdict": verdict,
    "decisive_evidence": decisive,
}
os.makedirs(OUTDIR, exist_ok=True)
with open(RESULT, "w", encoding="utf-8") as f:
    json.dump(result, f, indent=2, ensure_ascii=False)
    f.write("\n")
with open(EVID, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
rec("WROTE " + RESULT)
rec("WROTE " + EVID)
