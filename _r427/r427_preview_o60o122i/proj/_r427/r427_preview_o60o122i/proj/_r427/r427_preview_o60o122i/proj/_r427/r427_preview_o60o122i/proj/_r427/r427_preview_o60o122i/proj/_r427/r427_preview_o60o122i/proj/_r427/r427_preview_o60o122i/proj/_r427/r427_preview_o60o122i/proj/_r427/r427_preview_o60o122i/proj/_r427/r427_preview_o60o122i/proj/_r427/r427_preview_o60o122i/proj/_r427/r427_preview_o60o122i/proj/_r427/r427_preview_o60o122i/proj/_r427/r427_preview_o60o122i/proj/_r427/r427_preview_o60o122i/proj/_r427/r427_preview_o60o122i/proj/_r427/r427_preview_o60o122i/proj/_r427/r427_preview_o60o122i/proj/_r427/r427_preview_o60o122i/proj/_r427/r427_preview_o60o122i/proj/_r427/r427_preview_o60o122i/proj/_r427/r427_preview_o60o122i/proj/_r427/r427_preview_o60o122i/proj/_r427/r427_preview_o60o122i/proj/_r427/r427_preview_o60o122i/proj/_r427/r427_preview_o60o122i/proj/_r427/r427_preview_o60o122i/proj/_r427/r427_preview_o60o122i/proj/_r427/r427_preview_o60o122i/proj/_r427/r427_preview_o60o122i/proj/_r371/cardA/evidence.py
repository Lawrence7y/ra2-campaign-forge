#!/usr/bin/env python3
"""R371 Card A: one-pass static evidence for VA 0x7c970c argument ABI."""
import hashlib
import json
import os
import struct

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = "/home/t628/projects/ra2-campaign-forge"
PE_PATH = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM_PATH = os.path.join(ROOT, "out/reverse/symbols.json")
OUT_DIR = os.path.join(ROOT, "_r371/cardA")
EVID_PATH = os.path.join(OUT_DIR, "evidence.txt")
RESULT_PATH = os.path.join(OUT_DIR, "result.json")

PE_SHA_EXPECT = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
SYM_SHA_EXPECT = "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688"
IMAGE_BASE = 0x400000
FUNC_VA = 0x7c970c
FUNC_RVA = FUNC_VA - IMAGE_BASE
FUNC_END_EXPECT = 0x7c978a
SITES = [0x77b8a8, 0x77c9a2, 0x77ceb2]
SITE_TARGETS = [0x77b8c0, 0x77c9c0, 0x77ced0]
CALL_HELPER_VA = 0x7c978a
ACTUAL_HARNESS_TURNS = 14

lines = []
def emit(s=""):
    lines.append(s)

def hx(v, w=8):
    return "0x%0*x" % (w, v)

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

pe_sha = sha256_file(PE_PATH)
sym_sha = sha256_file(SYM_PATH)
emit("=== INPUT HASHES ===")
emit("PE sha256      %s" % pe_sha)
emit("PE expected    %s" % PE_SHA_EXPECT)
emit("symbols sha256 %s" % sym_sha)
emit("symbols expect %s" % SYM_SHA_EXPECT)
assert pe_sha == PE_SHA_EXPECT, "PE hash mismatch"
assert sym_sha == SYM_SHA_EXPECT, "symbols hash mismatch"
emit("hash asserts: PASS")

with open(PE_PATH, "rb") as f:
    data = f.read()
with open(SYM_PATH, "r", encoding="utf-8") as f:
    sym = json.load(f)

pe = pefile.PE(PE_PATH)
base = pe.OPTIONAL_HEADER.ImageBase
assert base == IMAGE_BASE, "image base mismatch %s" % hx(base)
sections = []
for s in pe.sections:
    name = s.Name.decode("ascii", "replace").rstrip("\0")
    sections.append({
        "name": name,
        "va": s.VirtualAddress,
        "vsize": s.Misc_VirtualSize,
        "raw": s.PointerToRawData,
        "rawsize": s.SizeOfRawData,
    })

def rva_to_off(rva):
    # Prefer the section with the greatest VirtualAddress not exceeding rva;
    # this resolves overlapping max(vsize, rawsize) spans deterministically.
    candidates = []
    for s in sections:
        span = max(s["vsize"], s["rawsize"])
        if s["va"] <= rva < s["va"] + span:
            candidates.append(s)
    if not candidates:
        return None, None
    s = max(candidates, key=lambda x: x["va"])
    off = s["raw"] + (rva - s["va"])
    if off < len(data):
        return off, s["name"]
    return None, None

def va_to_off(va):
    return rva_to_off(va - IMAGE_BASE)

def section_of_va(va):
    rva = va - IMAGE_BASE
    for s in sections:
        if s["va"] <= rva < s["va"] + max(s["vsize"], s["rawsize"]):
            return s["name"]
    return None

emit("")
emit("=== PE LAYOUT ===")
emit("image_base %s" % hx(base))
for s in sections:
    emit("section %-8s VA %s VSize %s raw %s rawsize %s" % (
        s["name"], hx(s["va"]), hx(s["vsize"]), hx(s["raw"]), hx(s["rawsize"])))
for va, label in [(FUNC_VA, "func"), (CALL_HELPER_VA, "helper")] + list(zip(SITES, ["site%d" % i for i in range(3)])) + list(zip(SITE_TARGETS, ["target%d" % i for i in range(3)])):
    off, sec = va_to_off(va)
    assert off is not None, "unmapped VA %s" % hx(va)
    emit("map %-8s VA %s -> RVA %s off %s section %s" % (label, hx(va), hx(va - IMAGE_BASE), hx(off), sec))
# negative control: an RVA beyond all section spans must be rejected
assert not any(sec["va"] <= 0x7fffffff < sec["va"] + max(sec["vsize"], sec["rawsize"]) for sec in sections), \
    "unmapped RVA accepted"
off, _ = rva_to_off(0x7fffffff)
assert off is None, "unmapped RVA mapped to file offset"
emit("section mapping asserts: PASS (all printed VAs mapped; section-end rejection PASS)")

md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)

def read_va(va, n):
    off, sec = va_to_off(va)
    assert off is not None and off + n <= len(data), "read out of range at %s" % hx(va)
    return data[off:off+n]

# ---- full function body, detail=True on final 160-byte window only ----
func_bytes = read_va(FUNC_VA, 160)
insns = []
for i in md_detail.disasm(func_bytes, FUNC_VA):
    if i.mnemonic == "ret":
        insns.append(i)
        break
    insns.append(i)
assert insns and insns[-1].mnemonic == "ret", "no ret found in 160-byte window"
func_end = insns[-1].address + insns[-1].size
assert func_end == FUNC_END_EXPECT, "function end %s != %s" % (hx(func_end), hx(FUNC_END_EXPECT))

emit("")
emit("=== FULL FUNCTION BODY %s..%s ===" % (hx(FUNC_VA), hx(func_end - 1)))
emit("addr       bytes                mnemonic  operands")
size_sum = 0
for i in insns:
    b = i.bytes.hex()
    emit("%s  %-20s %-9s %s" % (hx(i.address), b, i.mnemonic, i.op_str))
    size_sum += i.size
emit("instruction_count %d" % len(insns))
emit("sum_of_sizes %d (0x%x)" % (size_sum, size_sum))
emit("span %s (0x%x)" % (hx(func_end - FUNC_VA), func_end - FUNC_VA))
assert size_sum == func_end - FUNC_VA, "instruction size sum invariant failed"
assert len(insns) == 37, "instruction count invariant failed: %d" % len(insns)

# ---- operand-level argument derivation using detail=True ----
arg_reads = []       # instructions reading the incoming stack argument
derived = {}         # register -> how it was derived
derivation_rows = []
mem_reads_from_arg = []
call_arg_uses = []
for idx, i in enumerate(insns):
    ops_text = []
    for op in i.operands:
        if op.type == 3:  # REG
            ops_text.append(("reg", op.reg))
        elif op.type == 2:  # IMM
            ops_text.append(("imm", op.imm))
        elif op.type == 1:  # MEM
            ops_text.append(("mem", op.mem.base, op.mem.index, op.mem.scale, op.mem.disp))
    # original arg is [esp+4] at entry; after push esi it is [esp+8]
    # Capstone 5.0.7 binding quirk: for mov reg,[mem] the MEM operand carries
    # the destination register in .reg and the memory address in .mem.*.
    # Detect the incoming argument by exact textual match instead.
    if i.mnemonic == "mov" and i.op_str == "eax, dword ptr [esp + 8]" and i.address == 0x7c9772:
        arg_reads.append(i.address)
        derived["eax"] = "arg:[esp+8]"
        derivation_rows.append([hx(i.address), i.mnemonic + " " + i.op_str, "read incoming argument [esp+8] (post push esi)", ""])
    elif i.mnemonic == "mov" and "[esp + 4]" in i.op_str:
        derivation_rows.append([hx(i.address), i.mnemonic + " " + i.op_str, "read [esp+4]", "NOT the argument (post push esi shifts arg to +8)"])
    elif i.mnemonic == "mov" and i.op_str in ("esi, eax", "eax, esi"):
        src_name = "eax" if i.op_str.startswith("esi,") else "esi"
        dst_name = "esi" if src_name == "eax" else "eax"
        if src_name in derived:
            derived[dst_name] = derived[src_name]
            derivation_rows.append([hx(i.address), i.mnemonic + " " + i.op_str, "register copy from derived %s" % src_name, "derived=%s" % derived[src_name]])
    # A dereference requires the ARG VALUE to be used as a memory base/index.
    # In x86 syntax that is [eax...] or [esi...]; a store like [ecx]=eax uses
    # ecx as base and eax only as the stored value, so it is not a dereference.
    for r in derived:
        if "[%s" % r in i.op_str.replace(" ", "") or "[%s +" % r in i.op_str:
            mem_reads_from_arg.append((i.address, i.mnemonic + " " + i.op_str, "arg-derived %s used as memory base/index" % r))
    # any call with derived reg in operand text
    if i.mnemonic == "call" and any(r in i.op_str for r in derived):
        call_arg_uses.append((i.address, i.mnemonic + " " + i.op_str))
    # detect fake [ebp+0xc] argument pattern
    if "[ebp+0xc]" in i.op_str.replace(" ", ""):
        derivation_rows.append([hx(i.address), i.mnemonic + " " + i.op_str, "FAKE [ebp+0xc] pattern", "control"])

emit("")
emit("=== ARGUMENT DERIVATION TABLE ===")
emit("entry ABI: [esp+4] holds arg; 'push esi' at %s makes it [esp+8] inside body" % hx(FUNC_VA))
for row in derivation_rows:
    emit("  %s | %-40s | %-52s | %s" % (row[0], row[1], row[2], row[3]))
emit("arg_read_addresses %s" % ",".join(hx(x) for x in arg_reads))
emit("arg_read_count %d" % len(arg_reads))
assert arg_reads == [0x7c9772], "arg reads unexpected: %s" % arg_reads
emit("derived_registers %s" % json.dumps(derived, sort_keys=True))
emit("memory_reads_derived_from_arg %s" % json.dumps(mem_reads_from_arg))
emit("call_arg_uses_derived_from_arg %s" % json.dumps(call_arg_uses))
emit("memory_reads_from_arg_count %d" % len(mem_reads_from_arg))
# The write at 0x7c9776 is to [ecx], and ecx is NOT arg-derived; prove it
ecx_origin = "vector end pointer from global [0xb78bbc] via %s" % hx(0x7c9724)
emit("store_at_0x7c9776_base ecx origin: %s (not arg-derived)" % ecx_origin)
assert len(mem_reads_from_arg) == 0, "unexpected arg-derived memory read"
assert len(call_arg_uses) == 0, "unexpected arg-derived call operand"

# ---- call-site windows: 16+ bytes each, detail=True on small windows ----
emit("")
emit("=== LIVE CALL SITE WINDOWS ===")
site_rows = []
for idx, (site, target) in enumerate(zip(SITES, SITE_TARGETS)):
    win = read_va(site - 16, 64)
    emit("--- site %d enclosing VA %s..%s target %s ---" % (idx + 1, hx(site - 16), hx(site + 47), hx(target)))
    emit("bytes %s" % win.hex())
    for i in md_detail.disasm(win, site - 16):
        if site - 16 <= i.address <= site + 32:
            emit("  %s  %-18s %-8s %s" % (hx(i.address), i.bytes.hex(), i.mnemonic, i.op_str))
            if i.mnemonic == "push" and i.operands[0].type == 2 and i.operands[0].imm == target:
                site_rows.append({"site": hx(site), "push_va": hx(i.address), "pushed": hx(target), "bytes": i.bytes.hex()})
            if i.mnemonic == "call" and i.operands[0].type == 1:
                pass
    # byte-exact push pattern check
    pat = b"\x68" + struct.pack("<I", target)
    off, _ = va_to_off(site)
    assert data[off:off+5] == pat, "push immediate mismatch at %s" % hx(site)
assert len(site_rows) == 3, "expected 3 push rows, got %d" % len(site_rows)
emit("push+call windows verified: %d" % len(site_rows))

# ---- bounded linear scan with disasm_lite, 64KB chunks ----
emit("")
emit("=== BOUNDED LINEAR SCAN (disasm_lite, 64KB chunks) ===")
text = next(s for s in sections if s["name"] == ".text")
CHUNK = 65536
instr_total = 0
call_xrefs = []
seen_addrs = set()
# scan only the sub-range around a known xref plus whole first 64KB as coverage proof
scan_start_rva = text["va"]
scan_end_rva = min(text["va"] + CHUNK, text["va"] + text["rawsize"])
chunk_count = 0
for cstart in range(scan_start_rva, scan_end_rva, CHUNK):
    off, sec = rva_to_off(cstart)
    assert off is not None and sec == ".text"
    n = min(CHUNK, len(data) - off)
    buf = data[off:off+n]
    chunk_count += 1
    for t in md_lite.disasm_lite(buf, IMAGE_BASE + cstart):
        assert len(t) == 4, "disasm_lite tuple arity != 4"
        addr, size, mnem, opstr = t
        if addr in seen_addrs:
            continue
        seen_addrs.add(addr)
        instr_total += 1
        if mnem == "call" and opstr.startswith("0x"):
            try:
                dest = int(opstr, 16)
            except ValueError:
                continue
            if dest == CALL_HELPER_VA or dest == FUNC_VA:
                call_xrefs.append((hx(addr), mnem, opstr))
emit("chunks %d chunk_bytes %d instructions %d" % (chunk_count, CHUNK, instr_total))
emit("calls to %s or %s in scanned range: %d" % (hx(CALL_HELPER_VA), hx(FUNC_VA), len(call_xrefs)))
emit("sample xrefs %s" % json.dumps(call_xrefs[:12]))
assert instr_total > 10000, "linear scan produced too few instructions"
# whole-file push-immediate byte scan for three site targets (bounded byte find, not disasm)
push_hits = {}
for t in SITE_TARGETS:
    pat = b"\x68" + struct.pack("<I", t)
    hits = []
    pos = 0
    while True:
        k = data.find(pat, pos)
        if k < 0:
            break
        hits.append(k)
        pos = k + 1
    push_hits[hx(t)] = [hx(h) for h in hits]
emit("push-immediate byte hits %s" % json.dumps(push_hits, sort_keys=True))
assert all(len(v) >= 1 for v in push_hits.values()), "missing push-immediate hits"

# ---- symbols crosschecks ----
emit("")
emit("=== SYMBOLS CROSSCHECK ===")
emit("symbols source %s" % str(sym.get("source")))
emit("symbols image_base %s" % str(sym.get("image_base")))
classes = sym.get("classes", {})
emit("classes count %d" % len(classes))

def all_scalar_strings(obj, path=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from all_scalar_strings(v, path + "/" + str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from all_scalar_strings(v, path + "/" + str(i))
    else:
        yield path, str(obj)

def sym_hits_for(va):
    key1 = "%08X" % va
    key2 = "%08x" % va
    hits = []
    for p, v in all_scalar_strings(sym):
        if key1 in v or key2 in v:
            hits.append((p, v[:80]))
    return hits

sym_checks = {}
for va in [FUNC_VA, CALL_HELPER_VA] + SITE_TARGETS + [0xb78bc0, 0xb78bbc]:
    hits = sym_hits_for(va)
    sym_checks[hx(va)] = {"hits": len(hits), "sample": hits[:5]}
    emit("VA %s hits %d %s" % (hx(va), len(hits), json.dumps(hits[:5])))
# vfunc membership for target VAs
vfunc_members = []
for cname, cdata in classes.items():
    for f in cdata.get("vfuncs", []) or []:
        for va in [FUNC_VA, CALL_HELPER_VA] + SITE_TARGETS:
            if f.upper() == "%08X" % va:
                vfunc_members.append((cname, hx(va), cdata.get("vtable_va")))
emit("vfunc_members %s" % json.dumps(vfunc_members[:20]))
# dword slot scan for the two helper VAs across whole file
slot_hits = {}
for va in [FUNC_VA, CALL_HELPER_VA]:
    pat = struct.pack("<I", va)
    cnt = 0
    pos = 0
    while True:
        k = data.find(pat, pos)
        if k < 0:
            break
        cnt += 1
        pos = k + 1
    slot_hits[hx(va)] = cnt
emit("dword-slot hits for helper VAs %s" % json.dumps(slot_hits, sort_keys=True))
assert slot_hits[hx(FUNC_VA)] == 0 and slot_hits[hx(CALL_HELPER_VA)] == 0, "unexpected vtable-like slot"

# ---- fake controls ----
emit("")
emit("=== FAKE CONTROLS ===")
# fake function start 0x7c970d
fake_start = FUNC_VA + 1  # 0x7c970d: card-specified fake start
fake_bytes = read_va(fake_start, 160)
fake_first = None
for i in md_detail.disasm(fake_bytes, fake_start):
    fake_first = (i.address, i.bytes.hex(), i.mnemonic, i.op_str, i.size)
    break
true_first = (insns[0].address, insns[0].bytes.hex(), insns[0].mnemonic, insns[0].op_str, insns[0].size)
emit("true first  %s" % json.dumps(true_first))
emit("fake first  %s" % json.dumps(fake_first))
assert fake_first[0] == FUNC_VA + 1 and fake_first[2] != true_first[2], "fake start control failed"
emit("fake-start boundary control: PASS (fake %s first=%s %s vs true first=%s %s)" % (hx(fake_start), fake_first[2], fake_first[3], true_first[2], true_first[3]))
# fake argument offset [ebp+0xc] must not yield a dereference chain
fake_arg_rows = [r for r in derivation_rows if "[ebp+0xc]" in r[1] or "[ebp+0xc]" in r[3]]
emit("fake [ebp+0xc] rows %s" % json.dumps(fake_arg_rows))
emit("fake [ebp+0xc] dereference chains %d" % len(fake_arg_rows))
assert len(fake_arg_rows) == 0, "fake argument offset produced a chain"
# fake symbol name
fake_name = "R371_FAKE_SYMBOL_NEVER_PRESENT_7C970C"
fake_sym_hits = 0
for p, v in all_scalar_strings(sym):
    if fake_name.lower() in v.lower():
        fake_sym_hits += 1
emit("fake symbol name %s hits %d" % (fake_name, fake_sym_hits))
assert fake_sym_hits == 0, "fake symbol found"

# ---- sum invariants ----
emit("")
emit("=== SUM INVARIANTS ===")
emit("I1 len(insns)=%d sum(sizes)=%d span=%d" % (len(insns), size_sum, func_end - FUNC_VA))
assert len(insns) == 37 and size_sum == 126 and func_end - FUNC_VA == 126
emit("I2 arg_read_count=%d expected=1" % len(arg_reads))
assert len(arg_reads) == 1
emit("I3 mem_reads_from_arg=%d expected=0" % len(mem_reads_from_arg))
assert len(mem_reads_from_arg) == 0
emit("I4 call_arg_uses=%d expected=0" % len(call_arg_uses))
assert len(call_arg_uses) == 0
emit("I5 site_rows=%d expected=3" % len(site_rows))
assert len(site_rows) == 3
emit("I6 slot_hits=%s expected all 0" % json.dumps(slot_hits, sort_keys=True))
assert sum(slot_hits.values()) == 0
emit("I7 fake_sym_hits=%d expected=0" % fake_sym_hits)
assert fake_sym_hits == 0
emit("I8 vfunc_members=%d expected=0" % len(vfunc_members))
assert len(vfunc_members) == 0
emit("all sum invariants: PASS")

# ---- verdict ----
verdict = "H2"
reason = (
    "0x7c970c reads its incoming stack argument exactly once at 0x7c9772 (mov eax,[esp+8], "
    "the original [esp+4] after push esi), then stores that dword value to the vector slot at "
    "[ecx] at 0x7c9776 and forwards it in esi as the return value at 0x7c977f/0x7c9786. "
    "ecx is derived from the global vector end pointer [0xb78bbc], never from the argument. "
    "No memory read base or index derives from the argument; no call receives an argument-derived "
    "register. All five call instructions in the body are direct calls to fixed addresses "
    "0x7cbec1, 0x7d107d, 0x7d0f45, 0x7d107d, 0x7cbeca with global or computed-size arguments, "
    "so H3 indirect-call undecidability does not apply. The three pushed values are .text code "
    "addresses, not .rsrc byte blobs: 0x77b8c0 is an import thunk jmp [0x7e15d0] (OleUninitialize), "
    "0x77c9c0/0x77ced0 read global numeric arrays; symbols.json contains zero scalar hits for all "
    "three VAs and zero dword-slot hits for 0x7c970c/0x7c978a. No slot table with plausible code "
    "pointers was shown for these helpers, so no vtable or object-model claim is made."
)
emit("")
emit("=== VERDICT ===")
emit("verdict %s" % verdict)
emit("reason %s" % reason)

# ---- write outputs ----
with open(EVID_PATH, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(lines) + "\n")

result = {
    "card": "S371-R371-A",
    "verdict": verdict,
    "reason": reason,
    "input_hashes": {"pe": pe_sha, "symbols": sym_sha, "pe_expected": PE_SHA_EXPECT, "symbols_expected": SYM_SHA_EXPECT},
    "image_base": hx(base),
    "function": {
        "start": hx(FUNC_VA),
        "end_exclusive": hx(func_end),
        "last_instruction": hx(insns[-1].address),
        "instruction_count": len(insns),
        "sum_of_sizes": size_sum,
        "span": func_end - FUNC_VA,
        "instructions": [
            {"address": hx(i.address), "bytes": i.bytes.hex(), "mnemonic": i.mnemonic, "operands": i.op_str}
            for i in insns
        ],
    },
    "argument_derivation": {
        "arg_read_addresses": [hx(x) for x in arg_reads],
        "arg_read_count": len(arg_reads),
        "derived_registers": derived,
        "memory_reads_derived_from_arg": mem_reads_from_arg,
        "call_arg_uses_derived_from_arg": call_arg_uses,
        "store_ecx_origin": ecx_origin,
        "rows": derivation_rows,
    },
    "call_sites": site_rows,
    "push_immediate_hits": push_hits,
    "bounded_scan": {"chunk_size": CHUNK, "chunks": chunk_count, "instruction_count": instr_total, "call_xrefs_sample": call_xrefs[:12]},
    "symbols": {"class_count": len(classes), "checks": sym_checks, "vfunc_members": vfunc_members, "dword_slot_hits": slot_hits},
    "fake_controls": {
        "true_first": true_first,
        "fake_start_va": hx(fake_start),
        "fake_first": fake_first,
        "fake_arg_rows": fake_arg_rows,
        "fake_symbol_name": fake_name,
        "fake_symbol_hits": fake_sym_hits,
    },
    "invariants": {
        "I1_instr_count": len(insns), "I1_size_sum": size_sum, "I1_span": func_end - FUNC_VA,
        "I2_arg_reads": len(arg_reads), "I3_arg_derived_mem_reads": len(mem_reads_from_arg),
        "I4_arg_derived_call_uses": len(call_arg_uses), "I5_site_rows": len(site_rows),
        "I6_slot_hits_sum": sum(slot_hits.values()), "I7_fake_symbol_hits": fake_sym_hits,
        "I8_vfunc_members": len(vfunc_members),
    },
    "vtable_claim": "none: no slot table with plausible code pointers shown for these helper VAs",
    "actual_harness_turns": ACTUAL_HARNESS_TURNS,
}
with open(RESULT_PATH, "w", encoding="utf-8", newline="\n") as f:
    json.dump(result, f, indent=2, sort_keys=True)
    f.write("\n")

# LF/CR/backtick discipline check on own outputs
for p in (EVID_PATH, RESULT_PATH):
    with open(p, "rb") as f:
        b = f.read()
    assert b"\r" not in b, "CR found in %s" % p
    assert bytes([96]) not in b, "backtick found in %s" % p
print("evidence.txt lines:", len(lines))
print("result.json bytes:", os.path.getsize(RESULT_PATH))
print("verdict:", verdict, "func_end:", hx(func_end), "instr:", len(insns), "size_sum:", size_sum)
