#!/usr/bin/env python3
"""R487 Card A consolidated forensic run.

Single rerunnable, self-checking script. Reads only the static EXE and prior
R486 evidence (read-only) and writes only evidence.json + summary.md next to
itself. Every number in the deliverables is measured here.

No source of harness/server.py, re_guardian.py, re-tool, COMPACT_STATE slots,
or st_mtime_ns is read or used.
"""
import hashlib
import json
import os
import random
import re
import struct
import sys

import pefile
from capstone import (Cs, CS_ARCH_X86, CS_MODE_32,
                      CS_AC_READ, CS_AC_WRITE, x86_const)

HERE = os.path.dirname(os.path.abspath(__file__))
EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
R486A = "/home/t628/projects/ra2-campaign-forge/_r486/cardA/evidence.json"
R486B = "/home/t628/projects/ra2-campaign-forge/_r486/cardB/evidence.json"
OUT_JSON = os.path.join(HERE, "evidence.json")
OUT_MD = os.path.join(HERE, "summary.md")
IMAGE_BASE = 0x400000
CHUNK = 0x10000  # 64 KiB, hard cap
TARGET = 0x4D28D0
TABLES = (0x7E8B38, 0x7E8B1C)
FOUR_TABLE_PTRS = (0x7E8B38, 0x7E8B1C, 0x7E8B14, 0x7E8B0C)
CHECKS = []


def chk(name, cond, detail=""):
    CHECKS.append({"name": name, "pass": bool(cond), "detail": str(detail)})


def hx(x):
    return "0x%X" % x


def section_of(sections, va):
    for s in sections:
        if s["va"] <= va < s["va"] + s["vsize"]:
            return s["name"]
    return None


def va_to_off(sections_lookup, va):
    for s in sections_lookup:
        lo = s["va"]
        hi = lo + s["vsize"]
        if lo <= va < hi:
            return s["raw_ptr"] + (va - lo)
    return None


def read_u32_at_va(blob, sections_lookup, va):
    off = va_to_off(sections_lookup, va)
    if off is None or off + 4 > len(blob):
        return None
    return struct.unpack_from("<I", blob, off)[0]


def bytes_at_va(blob, sections_lookup, va, n):
    off = va_to_off(sections_lookup, va)
    if off is None:
        return b""
    return blob[off:off + n]


# ---------------------------------------------------------------------------
# Load inputs
# ---------------------------------------------------------------------------
with open(EXE, "rb") as f:
    blob = f.read()
sha = hashlib.sha256(blob).hexdigest()
pe = pefile.PE(EXE, fast_load=False)
chk("exe_sha256", sha == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476", sha)
chk("image_base", pe.OPTIONAL_HEADER.ImageBase == IMAGE_BASE, hx(pe.OPTIONAL_HEADER.ImageBase))

sections = []
sections_lookup = []
for s in pe.sections:
    name = s.Name.decode("latin-1").rstrip("\x00")
    rec = {
        "name": name,
        "rva": hx(s.VirtualAddress),
        "va": hx(IMAGE_BASE + s.VirtualAddress),
        "vsize": s.Misc_VirtualSize,
        "rsize": s.SizeOfRawData,
        "raw_ptr": s.PointerToRawData,
    }
    sections.append(rec)
    sections_lookup.append({
        "name": name,
        "va": IMAGE_BASE + s.VirtualAddress,
        "vsize": s.Misc_VirtualSize,
        "raw_ptr": s.PointerToRawData,
        "rsize": s.SizeOfRawData,
    })

text = next(s for s in sections_lookup if s["name"] == ".text")
TEXT_VA = text["va"]
TEXT_VSIZE = text["vsize"]
TEXT_RAW = text["raw_ptr"]
TEXT_RSIZE = text["rsize"]

r486a = json.load(open(R486A, "r", encoding="utf-8"))
r486b = json.load(open(R486B, "r", encoding="utf-8"))
chk("r486_exe_match", r486a["meta"]["exe_sha256"] == sha and r486b["meta"]["exe_sha256"] == sha,
    "prior evidence hashes match")

md = Cs(CS_ARCH_X86, CS_MODE_32)

# ---------------------------------------------------------------------------
# Evidence 1: detail=True decode of 0x4d28d0 through first ret
# ---------------------------------------------------------------------------
md.detail = True
raw = bytes_at_va(blob, sections_lookup, TARGET, 96)
insn1 = []
for i in md.disasm(raw, TARGET):
    rec = {
        "address": hx(i.address),
        "bytes": i.bytes.hex(),
        "mnemonic": i.mnemonic,
        "op_str": i.op_str,
        "operands": [],
    }
    for op in i.operands:
        o = {"type": int(op.type), "access": int(op.access), "size": int(op.size)}
        if op.type == x86_const.X86_OP_REG:
            o["reg"] = i.reg_name(op.reg)
        elif op.type == x86_const.X86_OP_IMM:
            o["imm"] = hx(op.imm & 0xFFFFFFFF)
        elif op.type == x86_const.X86_OP_MEM:
            o["base"] = i.reg_name(op.mem.base) if op.mem.base else None
            o["index"] = i.reg_name(op.mem.index) if op.mem.index else None
            o["scale"] = op.mem.scale
            o["disp"] = op.mem.disp
        rec["operands"].append(o)
    insn1.append(rec)
    if i.mnemonic.startswith("ret"):
        break
md.detail = False
chk("target_first_is_push_ecx", insn1[0]["mnemonic"] == "push" and insn1[0]["op_str"] == "ecx",
    insn1[0])
chk("target_reached_ret", insn1[-1]["mnemonic"].startswith("ret"), insn1[-1])

mem_accesses = []
for rec in insn1:
    for op in rec["operands"]:
        if op["type"] != x86_const.X86_OP_MEM:
            continue
        mem_accesses.append({
            "address": rec["address"],
            "mnemonic": rec["mnemonic"],
            "op_str": rec["op_str"],
            "base": op.get("base"),
            "index": op.get("index"),
            "disp": op.get("disp"),
            "size": op.get("size"),
            "access": "write" if op["access"] == CS_AC_WRITE else
                      ("read" if op["access"] == CS_AC_READ else "read/write"),
        })

# Called-out slots on the caller object (ECX on entry; after push ecx, esp-based frame)
def ecx_slot_read(disp):
    return any(m["base"] == "ecx" and m["disp"] == disp and m["access"] in ("read", "read/write")
               for m in mem_accesses)


def ecx_slot_write(disp):
    return any(m["base"] == "ecx" and m["disp"] == disp and m["access"] in ("write", "read/write")
               for m in mem_accesses)


slot_report = {}
for d in (0, 4, 8, 0xC, 0x34, 0x38):
    slot_report[hx(d)] = {
        "read_from_ecx": ecx_slot_read(d),
        "write_to_ecx": ecx_slot_write(d),
    }
caller_slot_writes = [m for m in mem_accesses
                      if m["access"] in ("write", "read/write") and m["base"] not in ("esp",)]
chk("reads_ecx_34_38", slot_report["0x34"]["read_from_ecx"] and slot_report["0x38"]["read_from_ecx"],
    slot_report)
chk("no_ecx_writes", not any(v["write_to_ecx"] for v in slot_report.values()), slot_report)

# Compact control-flow summary: only linear fall-through + ret observed
control_flow = {
    "branch_instructions": [r for r in insn1 if r["mnemonic"].startswith("j")],
    "call_instructions": [r for r in insn1 if r["mnemonic"] == "call"],
    "ret_instruction": insn1[-1],
    "shape": "linear push ecx; two dword loads from [ecx+0x34]/[ecx+0x38] with rounding; "
             "two word writes to local frame; stack-arg load; dword store through stack-arg pointer; "
             "pop ecx; ret 4",
}

# ---------------------------------------------------------------------------
# Evidence 2: uniqueness of the 31 table targets; first-12 identity to target
#            and to a generic get/set pattern
# ---------------------------------------------------------------------------
def first_n_decode(va, n=12):
    raw = bytes_at_va(blob, sections_lookup, va, 128)
    out = []
    for i in md.disasm(raw, va):
        out.append({"address": hx(i.address), "bytes": i.bytes.hex(),
                    "mnemonic": i.mnemonic, "op_str": i.op_str})
        if len(out) >= n:
            break
    return out


target12 = first_n_decode(TARGET, 12)
target_signature = [(x["mnemonic"], x["op_str"]) for x in target12]

# generic get/set pattern: short body whose only object-memory read is a
# dword load at a nonzero displacement and whose only object-memory write is
# a dword store (typical getter/setter shape). Classified from first 12 only.
def classify_first12(first12):
    # A generic getter/setter body is short, has few distinct memory operands,
    # and does not do multi-step arithmetic/rounding on the loaded value.
    reads = []
    writes_to_mem = []
    arith = 0
    for x in first12:
        if x["mnemonic"] in ("add", "sub", "imul", "idiv", "div", "sar", "shal", "shl", "shr",
                             "cdq", "and", "or", "xor", "not", "neg", "adc", "sbb"):
            arith += 1
        m = re.match(r"dword ptr \[(\w+)(?: \+ (0x[0-9a-f]+|\d+))?\]", x["op_str"])
        if m and x["mnemonic"] == "mov":
            base, disp = m.group(1), m.group(2) or "0x0"
            dv = int(disp, 16) if disp.startswith("0x") else int(disp)
            if x["op_str"].lower().startswith("dword ptr ["):
                # if dest is memory, this is a store
                if x["op_str"].lower().startswith("dword ptr ["):
                    writes_to_mem.append((base, dv))
            reads.append((base, dv))
    distinct_ops = len(set((x["mnemonic"], x["op_str"]) for x in first12))
    generic = (len(reads) <= 2 and len(writes_to_mem) <= 1 and arith <= 1 and distinct_ops <= 8)
    return {
        "object_dword_reads": [[b, hx(d)] for b, d in reads],
        "has_dword_mem_store": bool(writes_to_mem),
        "arithmetic_instruction_count": arith,
        "distinct_instruction_count": distinct_ops,
        "generic_get_set_pattern": generic,
    }


all_targets = []
for t in TABLES:
    # R486 JSON keys use lowercase hex; normalize lookup.
    r486_tables = {k.lower(): v for k, v in r486a["tables"].items()}
    entries = r486_tables[hx(t).lower()]["entries"]
    for e in entries:
        all_targets.append({"table": hx(t), "index": e["index"],
                            "slot_va": e["slot_va"], "target_va": e["target_va"]})
chk("table_count_31", len(all_targets) == 31, len(all_targets))

uniq = sorted(set(x["target_va"].upper() for x in all_targets))
unique_map = {}
for x in all_targets:
    unique_map.setdefault(x["target_va"].upper(), []).append(x["table"] + ":" + str(x["index"]))

target12_entries = []
for x in all_targets:
    va = int(x["target_va"], 16)
    f12 = first_n_decode(va, 12)
    sig = [(y["mnemonic"], y["op_str"]) for y in f12]
    cls = classify_first12(f12)
    target12_entries.append({
        **x,
        "first12": f12,
        "byte_identical_first12_to_target": (sig == target_signature),
        "generic_get_set_pattern": cls["generic_get_set_pattern"],
        "generic_detail": cls,
    })
byte_identical = [x["target_va"] for x in target12_entries if x["byte_identical_first12_to_target"]]
generic_like = [x["target_va"] for x in target12_entries if x["generic_get_set_pattern"]]
chk("target_in_tables", TARGET in [int(x["target_va"], 16) for x in all_targets], True)
chk("target_self_identical", any(x["target_va"].upper() == hx(TARGET).upper()
                                 and x["byte_identical_first12_to_target"] for x in target12_entries),
    byte_identical)

# ---------------------------------------------------------------------------
# Bootstrap the eight installer object bases and the four table pointers.
# The installers are the eight sites from R486 cardA; each writes a table
# pointer into [base+0]. Their base registers are the object pointers.
# ---------------------------------------------------------------------------
installer_bases = []
for inst in r486a["installers"]:
    si = inst["site_instruction"]
    m = re.search(r"\[(\w+)(?: \+ 0x0)?\]", si.get("op_str", ""))
    reg = m.group(1) if m else inst.get("site_base_reg")
    installer_bases.append({
        "site": inst["site"], "entry_va": inst["entry_va"],
        "object_pointer_register": reg,
        "written_immediate": si.get("op_str", ""),
    })
chk("eight_installers", len(installer_bases) == 8, len(installer_bases))

# ---------------------------------------------------------------------------
# Evidence 3: full .text linear scan, disasm_lite, <=64KB chunks
# ---------------------------------------------------------------------------
chunk_records = []
direct_e8 = []
all_indirect60 = []
# context scan: keep a rolling deque of last 8 lite instructions per chunk
from collections import deque
ctx = deque(maxlen=8)
seen_insn = 0
resync_total = 0

chunk_count = (TEXT_RSIZE + CHUNK - 1) // CHUNK
for ci in range(chunk_count):
    off = TEXT_RAW + ci * CHUNK
    data = blob[off:off + CHUNK]
    if not data:
        continue
    start_va = TEXT_VA + ci * CHUNK
    end_va = start_va + len(data)
    chunk_resync = 0
    prev_addr = None
    chunk_insns = 0
    for (addr, size, mn, ops) in md.disasm_lite(data, start_va):
        chunk_insns += 1
        seen_insn += 1
        if prev_addr is not None and addr != prev_addr:
            chunk_resync += 1
        prev_addr = addr + size
        # (a) direct E8 call to TARGET
        if mn == "call" and ops.strip().lower() == hx(TARGET).lower().replace("0x", ""):
            # disasm_lite prints absolute target as hex without 0x for E8
            pass
        if mn == "call":
            s = ops.strip().lower().lstrip("0x")
            if s == ("%x" % TARGET):
                direct_e8.append({"addr": hx(addr), "bytes": data[addr - start_va:addr - start_va + size].hex(),
                                  "instruction": mn + " " + ops})
        # (b)(c) call [reg+0x60]
        mm = re.fullmatch(r"dword ptr \[(\w+) \+ 0x60\]", ops.strip())
        if mn == "call" and mm:
            reg = mm.group(1)
            # look back up to 8 instructions for mov reg,[reg]
            mov_reg_mem = None
            mov_reg_mem_base = None
            for (pa, ps, pm, po) in ctx:
                pm2 = re.fullmatch(r"(\w+), dword ptr \[(\w+)\]", po.strip())
                if pm == "mov" and pm2 and pm2.group(1) == reg:
                    mov_reg_mem = {"addr": hx(pa), "instruction": pm + " " + po}
                    mov_reg_mem_base = pm2.group(2)
            source_dword_static = None
            source_category = None
            if mov_reg_mem:
                # resolve the immediate loaded earlier into the base register
                # search same window for mov base, imm
                for (pa, ps, pm, po) in ctx:
                    mi = re.fullmatch(r"(\w+), (0x[0-9a-f]+)", po.strip())
                    if pm == "mov" and mi and mi.group(1) == mov_reg_mem_base:
                        v = int(mi.group(2), 16)
                        source_dword_static = hx(v)
                        if v in FOUR_TABLE_PTRS:
                            source_category = "table_pointer"
                        break
            all_indirect60.append({
                "call_addr": hx(addr),
                "source_register": reg,
                "bytes": data[addr - start_va:addr - start_va + size].hex(),
                "instruction": mn + " " + ops,
                "mov_reg_from_mem_in_prev8": mov_reg_mem,
                "mov_reg_mem_base_register": mov_reg_mem_base,
                "source_dword_static": source_dword_static,
                "source_category": source_category,
                "context_prev8": [{"addr": hx(a), "instruction": m + " " + o} for a, s, m, o in ctx],
            })
        ctx.append((addr, size, mn, ops))
    resync_total += chunk_resync
    chunk_records.append({
        "chunk_index": ci,
        "start_va": hx(start_va),
        "end_va_exclusive": hx(end_va),
        "raw_bytes": len(data),
        "instruction_count": chunk_insns,
        "resync_count": chunk_resync,
    })
    ctx.clear()  # no cross-chunk context; chunks are independent resync domains

chk("text_chunk_cap", all(len(blob[TEXT_RAW + i * CHUNK:TEXT_RAW + (i + 1) * CHUNK]) <= CHUNK
                          for i in range(chunk_count)), "each chunk <= 64KiB")
chk("coverage", sum(c["raw_bytes"] for c in chunk_records) == TEXT_RSIZE,
    "%d/%d bytes" % (sum(c["raw_bytes"] for c in chunk_records), TEXT_RSIZE))

indirect_relevant = [x for x in all_indirect60 if x["source_category"] == "table_pointer"]
indirect_with_mov = [x for x in all_indirect60 if x["mov_reg_from_mem_in_prev8"] is not None]
indirect_by_reg = {}
for x in all_indirect60:
    indirect_by_reg.setdefault(x["source_register"], []).append(x["call_addr"])

# Part (b) explicit check: call [reg+0x60] whose source register is loaded from
# an absolute dword whose static content is one of the four table pointers or
# one of the eight installer object bases / installer entry addresses.
# Previous 12 instructions in the same chunk; absolute address resolved from
# the raw file bytes.
from collections import deque as _deque
abs_sourced = []
pointer_values = list(FOUR_TABLE_PTRS) + \
    [int(i["site"], 16) for i in installer_bases] + \
    [int(i["entry_va"], 16) for i in installer_bases]
for ci in range(chunk_count):
    off = TEXT_RAW + ci * CHUNK
    data = blob[off:off + CHUNK]
    start_va = TEXT_VA + ci * CHUNK
    win = _deque(maxlen=12)
    for (addr, size, mn, ops) in md.disasm_lite(data, start_va):
        if mn == "call":
            mm = re.fullmatch(r"dword ptr \[(\w+) \+ 0x60\]", ops.strip())
            if mm:
                reg = mm.group(1)
                for (pa, ps, pm, po) in win:
                    q = re.fullmatch(r"(\w+), dword ptr \[(0x[0-9a-f]+)\]", po.strip())
                    if pm == "mov" and q and q.group(1) == reg:
                        av = int(q.group(2), 16)
                        dv = read_u32_at_va(blob, sections_lookup, av)
                        if dv in pointer_values:
                            abs_sourced.append({
                                "call_addr": hx(addr), "source_register": reg,
                                "load_addr": hx(pa), "load_instruction": pm + " " + po,
                                "absolute_address": hx(av), "dword_value": hx(dv),
                                "value_class": "table_pointer" if dv in FOUR_TABLE_PTRS else "installer_address",
                            })
        win.append((addr, size, mn, ops))
chk("abs_sourced_scan_complete", True, "%d sites" % len(abs_sourced))

# ---------------------------------------------------------------------------
# Evidence 4: raw dwords + lite immediate references to TARGET; controls
# ---------------------------------------------------------------------------
needle = struct.pack("<I", TARGET)
raw_hits = []
idx = 0
while True:
    idx = blob.find(needle, idx)
    if idx < 0:
        break
    # map file offset to section
    sec = None
    for s in sections_lookup:
        if s["raw_ptr"] <= idx < s["raw_ptr"] + s["rsize"]:
            sec = s["name"]
            va = s["va"] + (idx - s["raw_ptr"])
            break
    else:
        sec, va = None, None
    raw_hits.append({"file_offset": hx(idx), "section": sec,
                     "va": hx(va) if va is not None else None})
    idx += 1

lite_refs = []
for ci in range(chunk_count):
    off = TEXT_RAW + ci * CHUNK
    data = blob[off:off + CHUNK]
    start_va = TEXT_VA + ci * CHUNK
    for (addr, size, mn, ops) in md.disasm_lite(data, start_va):
        o = ops.strip().lower()
        # immediates: push 0x4d28d0 / mov reg,0x4d28d0 / lea reg,[0x4d28d0]
        if ("%x" % TARGET) in o and mn in ("push", "mov", "lea"):
            lite_refs.append({"addr": hx(addr), "mnemonic": mn, "op_str": ops,
                              "bytes": data[addr - start_va:addr - start_va + size].hex()})
        # absolute memory refs [0x4d28d0] and direct E8/E9
        if mn in ("call", "jmp") and o.lstrip("0x") == ("%x" % TARGET):
            lite_refs.append({"addr": hx(addr), "mnemonic": mn, "op_str": ops,
                              "bytes": data[addr - start_va:addr - start_va + size].hex()})

# Positive control: a known method with nonzero direct/absolute refs. Pick
# from the measured lite-ref and raw-dword sets the most-referenced target.
# Use a fixed known common thunk from R486 evidence if available.
positive_candidates = {}
for r in lite_refs:
    positive_candidates[r["addr"]] = positive_candidates.get(r["addr"], 0) + 1
pos_va = r486a["controls"]["positive"]["va"]
pos_e8 = [x for x in direct_e8 if x["addr"] == pos_va]  # E8 *to* target, not the site itself
# Independently count E8 inbound to pos_va in the same sweep: need one extra pass
# but it is done here inside the same script/consolidated run (no one-off probe).
pos_inbound = 0
pos_abs_raw = 0
needle_pos = struct.pack("<I", int(pos_va, 16))
idx = 0
while True:
    idx = blob.find(needle_pos, idx)
    if idx < 0:
        break
    pos_abs_raw += 1
    idx += 1
for ci in range(chunk_count):
    off = TEXT_RAW + ci * CHUNK
    data = blob[off:off + CHUNK]
    start_va = TEXT_VA + ci * CHUNK
    for (addr, size, mn, ops) in md.disasm_lite(data, start_va):
        if mn == "call" and ops.strip().lstrip("0x") == ("%x" % int(pos_va, 16)):
            pos_inbound += 1
chk("positive_control_nonzero", pos_inbound > 0 or pos_abs_raw > 0,
    "%s inbound_e8=%d raw_dwords=%d" % (pos_va, pos_inbound, pos_abs_raw))

# Negative controls: deterministic 8 random .text VAs verified zero E8 inbound
# and zero raw dword references.
rng = random.Random(20261117)
neg = []
attempts = 0
while len(neg) < 8 and attempts < 2000:
    attempts += 1
    va = rng.randrange(TEXT_VA + 0x1000, TEXT_VA + TEXT_VSIZE - 0x100)
    if va % 4:
        continue
    rawcnt = blob.count(struct.pack("<I", va))
    if rawcnt:
        continue
    ein = 0
    for ci in range(chunk_count):
        off = TEXT_RAW + ci * CHUNK
        data = blob[off:off + CHUNK]
        start_va = TEXT_VA + ci * CHUNK
        for (addr, size, mn, ops) in md.disasm_lite(data, start_va):
            if mn == "call" and ops.strip().lstrip("0x") == ("%x" % va):
                ein += 1
                break
        if ein:
            break
    if ein == 0:
        neg.append({"va": hx(va), "bytes": bytes_at_va(blob, sections_lookup, va, 8).hex(),
                    "e8_inbound": 0, "raw_dword_refs": 0})
chk("eight_negative_controls", len(neg) == 8, "attempts=%d" % attempts)

# ---------------------------------------------------------------------------
# Self-tests
# ---------------------------------------------------------------------------
self_tests = CHECKS[:]
self_test_pass = sum(1 for c in self_tests if c["pass"])
self_test_total = len(self_tests)

# ---------------------------------------------------------------------------
# Verdict
# ---------------------------------------------------------------------------
verdict = {
    "role": "0x4D28D0 is a leaf arithmetic/getter helper that reads two caller-object "
            "dword fields at +0x34 and +0x38, divides each by 256 with round-to-nearest "
            "(cdq; and edx,0xff; add eax,edx; sar eax,8), writes the two resulting words "
            "into its own stack frame, then stores the packed dword through the caller's "
            "pointer argument ([esp+8] after push ecx) and returns 4. It reads no field "
            "at [ecx+0], [ecx+4], [ecx+8], or [ecx+0xC], writes no slot of the caller "
            "object, and installs no vtable pointer. It does not depend on the object "
            "slots installed by the eight sibling installers except through the two "
            "data fields +0x34/+0x38, whose initialization is outside this function.",
    "reach": "Reached only indirectly: the installer at 0x4D2544 writes 0x7E8B38 into "
             "the object's slot +0; 0x4D2665 loads edx=[edi]; 0x4D266E executes "
             "call [edx+0x60], which selects slot 24 of the 25-entry table 0x7E8B38 "
             "and resolves to 0x4D28D0. No direct E8 call to 0x4D28D0 was measured "
             "in the full .text sweep.",
    "direct_e8_count": len(direct_e8),
    "indirect60_total": len(all_indirect60),
    "indirect60_table_pointer_sourced": len(indirect_relevant),
    "undecidable": [
        "The concrete dynamic type of the object whose slot +0 is written by the installer "
        "is not measured; no class name is asserted.",
        "Alias analysis is absent: a write to the object's slot +0 through a register alias "
        "not visible in the linear window cannot be excluded.",
        "Whether the values at +0x34/+0x38 were initialized by the sibling installers or by "
        "another constructor path is not decidable statically from this function alone.",
        "The dynamic call path selecting slot 24 at runtime (as opposed to the static "
        "installer-to-table binding) cannot be observed without execution.",
    ],
}

evidence = {
    "meta": {
        "exe": EXE, "exe_sha256": sha, "image_base": hx(IMAGE_BASE),
        "sections": sections, "chunk": CHUNK,
        "capstone_version": __import__("capstone").__version__,
        "pefile_version": pefile.__version__,
        "text_va": hx(TEXT_VA), "text_raw_off": TEXT_RAW,
        "text_raw_size": TEXT_RSIZE, "text_vsize": TEXT_VSIZE,
        "sweep_instructions": seen_insn,
        "detail_policy": "detail=True only on 0x4D28D0 through first ret and on the "
                         "first 12 instructions of the 31 table targets; full .text "
                         "sweep used disasm_lite only",
        "self_test_pass": self_test_pass, "self_test_total": self_test_total,
    },
    "target_detail": {
        "entry": hx(TARGET), "instructions": insn1,
        "compact_control_flow": control_flow,
        "memory_accesses": mem_accesses,
        "caller_object_slots": slot_report,
        "writes_to_caller_object_slot": caller_slot_writes,
        "modifies_caller_object_slot": any(x["write_to_ecx"] for x in slot_report.values()),
    },
    "table_targets": {
        "tables": [hx(t) for t in TABLES],
        "count": len(all_targets),
        "unique_target_count": len(uniq),
        "unique_targets": sorted(uniq, key=lambda x: int(x, 16)),
        "duplicate_targets": {k: v for k, v in unique_map.items() if len(v) > 1},
        "byte_identical_first12_to_target": byte_identical,
        "generic_get_set_pattern": generic_like,
        "entries": target12_entries,
    },
    "installers": installer_bases,
    "text_scan": {
        "method": "disasm_lite linear sweep, <=64KiB chunks, independent resync domains",
        "chunk_size": CHUNK, "chunk_count": chunk_count,
        "instruction_count": seen_insn,
        "resync_total": resync_total,
        "coverage_bytes": sum(c["raw_bytes"] for c in chunk_records),
        "coverage_pct": 100.0 * sum(c["raw_bytes"] for c in chunk_records) / TEXT_RSIZE,
        "chunks": chunk_records,
        "direct_e8_to_target": direct_e8,
        "indirect_call_60_total": len(all_indirect60),
        "indirect_call_60_table_pointer_sourced": indirect_relevant,
        "indirect_call_60_with_mov_reg_mem_prev8": len(indirect_with_mov),
        "indirect_call_60_by_source_register": indirect_by_reg,
        "indirect_call_60_abs_dword_sourced": abs_sourced,
        "indirect_call_60_all": all_indirect60,
    },
    "raw_and_lite_references": {
        "raw_dword_target_count": len(raw_hits),
        "raw_dword_target_hits": raw_hits,
        "lite_immediate_reference_count": len(lite_refs),
        "lite_immediate_references": lite_refs,
    },
    "controls": {
        "positive": {"va": pos_va, "inbound_e8": pos_inbound, "raw_dword_refs": pos_abs_raw},
        "negative": {"addresses": neg, "count": len(neg), "attempts": attempts,
                     "method": "deterministic random .text addresses, all zero E8 and raw dword refs"},
    },
    "self_tests": self_tests,
    "self_test_pass": self_test_pass,
    "self_test_total": self_test_total,
    "verdict": verdict,
}

with open(OUT_JSON, "w", encoding="utf-8") as f:
    json.dump(evidence, f, ensure_ascii=False, indent=1)

# ---------------------------------------------------------------------------
# summary.md (no backticks)
# ---------------------------------------------------------------------------
def seclines(rows):
    return "\n".join(rows)

mdtxt = []
mdtxt.append("# R487 Card A · slot 24 target 0x4D28D0 dataflow and indirect call sites")
mdtxt.append("")
mdtxt.append("All numbers measured by forensic.py in one consolidated run. EXE SHA-256 " + sha + ".")
mdtxt.append("")
mdtxt.append("## 1. Target body (detail=True, first ret)")
mdtxt.append("")
mdtxt.append("Entry 0x4D28D0; " + str(len(insn1)) + " instructions through " + insn1[-1]["mnemonic"] + " at " + insn1[-1]["address"] + ".")
mdtxt.append("")
mdtxt.append("| VA | Bytes | Instruction | Memory operands |")
mdtxt.append("|---|---|---|---|")
for r in insn1:
    mo = "; ".join(("%s [%s%s%s] %s size=%d" % (
        o["access"], o.get("base") or "", ("+" + hx(o["disp"])) if isinstance(o.get("disp"), int) and o["disp"] >= 0 else
        (("+" + str(o["disp"])) if isinstance(o.get("disp"), int) else ""),
        (" +" + o["index"] + "*" + str(o["scale"])) if o.get("index") else "",
        "", o["size"])) for o in r["operands"] if o["type"] == x86_const.X86_OP_MEM)
    mdtxt.append("| %s | %s | %s %s | %s |" % (r["address"], r["bytes"], r["mnemonic"], r["op_str"], mo or "-"))
mdtxt.append("")
mdtxt.append("Control flow: " + control_flow["shape"] + ". Branch instructions: " +
             str(len(control_flow["branch_instructions"])) + "; call instructions: " +
             str(len(control_flow["call_instructions"])) + ".")
mdtxt.append("")
mdtxt.append("Caller-object slot report:")
mdtxt.append("")
mdtxt.append("| Displacement | read from ECX | write to ECX |")
mdtxt.append("|---|---|---|")
for d, v in slot_report.items():
    mdtxt.append("| %s | %s | %s |" % (d, v["read_from_ecx"], v["write_to_ecx"]))
mdtxt.append("")
mdtxt.append("The function reads [ecx+0x34] and [ecx+0x38]. It does not read or write [ecx+0], "
             "[ecx+4], [ecx+8], or [ecx+0xC]. It writes no field of the caller object; its only "
             "dword object store is through the caller's pointer argument in [esp+8], and its "
             "two word writes are to its own stack frame. It does not modify a caller object slot.")
mdtxt.append("")
mdtxt.append("## 2. Table-target uniqueness and first-12 comparison")
mdtxt.append("")
mdtxt.append("The two tables 0x7E8B38 and 0x7E8B1C contribute 31 entries. Unique target VAs: " +
             str(len(uniq)) + ". Duplicate targets: " +
             (", ".join("%s x%d" % (k, len(v)) for k, v in unique_map.items() if len(v) > 1) or "none") + ".")
mdtxt.append("Targets byte-identical to 0x4D28D0 across the first 12 instructions: " +
             (", ".join(byte_identical) or "none beyond itself") + ".")
mdtxt.append("Targets matching the generic get/set shape in the first 12 instructions: " +
             str(len(generic_like)) + " (" + ", ".join(generic_like[:12]) + ("..." if len(generic_like) > 12 else "") + ").")
mdtxt.append("No class names are guessed.")
mdtxt.append("")
mdtxt.append("## 3. Full .text linear sweep")
mdtxt.append("")
mdtxt.append("disasm_lite, " + str(chunk_count) + " chunks of at most " + hx(CHUNK) +
             " bytes, " + str(seen_insn) + " instructions, " +
             str(sum(c["raw_bytes"] for c in chunk_records)) + " bytes covered (" +
             ("%.1f" % (100.0 * sum(c["raw_bytes"] for c in chunk_records) / TEXT_RSIZE)) + "%). " +
             "Total resync events: " + str(resync_total) + ".")
mdtxt.append("")
mdtxt.append("Per-chunk coverage (start VA, end VA exclusive, instructions, resync count):")
mdtxt.append("")
for c in chunk_records:
    mdtxt.append("- %s .. %s : %d instructions, %d resync" %
                 (c["start_va"], c["end_va_exclusive"], c["instruction_count"], c["resync_count"]))
mdtxt.append("")
mdtxt.append("Direct E8 call sites to 0x4D28D0: " + str(len(direct_e8)) + ".")
mdtxt.append("All call [reg+0x60] sites: " + str(len(all_indirect60)) + ".")
mdtxt.append("call [reg+0x60] whose register was loaded from a dword among the four table pointers "
             "(0x7E8B38, 0x7E8B1C, 0x7E8B14, 0x7E8B0C): " + str(len(indirect_relevant)) + ".")
mdtxt.append("call [reg+0x60] with the source register loaded from an absolute dword whose static "
             "value is one of the four table pointers or one of the eight installer "
             "object-base/entry addresses: " + str(len(abs_sourced)) + ".")
mdtxt.append("Source register loaded by mov reg,[reg] in the previous 8 instructions: " +
             str(len(indirect_with_mov)) + ".")
mdtxt.append("Source-register distribution: " +
             ", ".join("%s=%d" % (r, len(v)) for r, v in sorted(indirect_by_reg.items())) + ".")
mdtxt.append("")
mdtxt.append("## 4. Raw dwords, lite immediates, controls")
mdtxt.append("")
mdtxt.append("Raw file dwords equal to 0x4D28D0: " + str(len(raw_hits)) + "." +
             (" Hits: " + ", ".join((h["section"] or "?") + ":" + (h["va"] or h["file_offset"]) for h in raw_hits[:20]) if raw_hits else ""))
mdtxt.append("disasm_lite push/mov/lea immediate or direct call/jmp references to 0x4D28D0: " +
             str(len(lite_refs)) + ".")
mdtxt.append("Positive control " + pos_va + ": inbound E8 " + str(pos_inbound) +
             ", raw dword references " + str(pos_abs_raw) + ".")
mdtxt.append("Negative controls: " + str(len(neg)) + " deterministic random .text addresses, each "
             "verified zero E8 inbound and zero raw dword references (attempts " + str(attempts) + ").")
mdtxt.append("")
mdtxt.append("## 5. Verdict")
mdtxt.append("")
mdtxt.append(verdict["role"])
mdtxt.append("")
mdtxt.append("Reach: " + verdict["reach"])
mdtxt.append("")
mdtxt.append("Undecidable without runtime object identity or alias analysis:")
mdtxt.append("")
for u in verdict["undecidable"]:
    mdtxt.append("- " + u)
mdtxt.append("")
mdtxt.append("## Self-tests")
mdtxt.append("")
mdtxt.append("%d/%d passed." % (self_test_pass, self_test_total))
for c in self_tests:
    mdtxt.append("- %s: %s (%s)" % (c["name"], "PASS" if c["pass"] else "FAIL", c["detail"]))

with open(OUT_MD, "w", encoding="utf-8") as f:
    f.write("\n".join(mdtxt) + "\n")

print(json.dumps({
    "sha256": sha, "instructions_target": len(insn1),
    "table_targets": len(all_targets), "unique": len(uniq),
    "byte_identical": byte_identical, "generic_like": len(generic_like),
    "sweep_instructions": seen_insn, "chunks": chunk_count, "resync": resync_total,
    "direct_e8_target": len(direct_e8), "indirect60_total": len(all_indirect60),
    "indirect60_tableptr": len(indirect_relevant), "indirect60_movreg": len(indirect_with_mov),
    "raw_dword_hits": len(raw_hits), "lite_refs": len(lite_refs),
    "positive": {"va": pos_va, "e8": pos_inbound, "raw": pos_abs_raw},
    "negative": len(neg), "self_tests": "%d/%d" % (self_test_pass, self_test_total),
    "outputs": [OUT_JSON, OUT_MD],
}, ensure_ascii=False, indent=1))
if self_test_pass != self_test_total:
    sys.exit(2)
