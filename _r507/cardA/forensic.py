#!/usr/bin/env python3
# R17 S507-R507-A: static forensic for 0x7c8e17 dispatcher and related allocation/singleton paths
# Single-run script: all evidence, positive/negative controls, and statistics are produced in raw_results.json.
import os, sys, json, hashlib, struct, re
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86_const import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

EXE = "ra2bench/gamemd.exe"
OUTDIR = "_r507/cardA"
os.makedirs(OUTDIR, exist_ok=True)

pe = pefile.PE(EXE)
IB = pe.OPTIONAL_HEADER.ImageBase
TEXT_VA = IB + pe.sections[0].VirtualAddress
TEXT_VSIZE = pe.sections[0].Misc_VirtualSize
TEXT_RAW = pe.sections[0].PointerToRawData
TEXT_RAW_SIZE = pe.sections[0].SizeOfRawData

with open(EXE, "rb") as f:
    blob = f.read()
sha256 = hashlib.sha256(blob).hexdigest()

sections = []
for s in pe.sections:
    name = s.Name.decode("latin1").rstrip("\x00")
    sections.append({
        "name": name, "virtual_address": hex(s.VirtualAddress),
        "virtual_size": hex(s.Misc_VirtualSize), "raw_ptr": hex(s.PointerToRawData),
        "raw_size": hex(s.SizeOfRawData), "characteristics": hex(s.Characteristics),
    })

def va_to_off(va):
    rva = va - IB
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

def read_bytes(va, n):
    off = va_to_off(va)
    if off is None or off + n > len(blob):
        return None
    return blob[off:off+n]

def hx(b):
    return b.hex() if isinstance(b, (bytes, bytearray)) else None

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
mdl = Cs(CS_ARCH_X86, CS_MODE_32)
mdl.detail = False

def insns_detail(start, max_bytes=8192, stop_on_ret=True):
    data = read_bytes(start, max_bytes)
    if data is None:
        return []
    out = []
    for i in md.disasm(data, start):
        out.append(i)
        if stop_on_ret and i.mnemonic in ("ret", "retf", "iret", "iretd"):
            break
    return out

def insn_json(i):
    ops = []
    for op in i.operands:
        d = {"type": op.type}
        if op.type == X86_OP_IMM:
            d["imm"] = hex(op.imm)
        elif op.type == X86_OP_REG:
            d["reg"] = i.reg_name(op.reg)
        elif op.type == X86_OP_MEM:
            d["mem"] = {
                "base": i.reg_name(op.mem.base) if op.mem.base else None,
                "index": i.reg_name(op.mem.index) if op.mem.index else None,
                "scale": op.mem.scale, "disp": hex(op.mem.disp),
            }
        ops.append(d)
    return {"addr": hex(i.address), "bytes": hx(i.bytes), "mnemonic": i.mnemonic,
            "op_str": i.op_str, "operands": ops}

def find_ret(start, max_bytes=16384):
    data = read_bytes(start, max_bytes)
    if data is None:
        return None
    for i in mdl.disasm(data, start):
        if i.mnemonic in ("ret", "retf", "iret", "iretd"):
            return {"addr": hex(i.address), "bytes": hx(i.bytes), "mnemonic": i.mnemonic,
                    "op_str": i.op_str}
    return None

def function_end(start):
    r = find_ret(start)
    return int(r["addr"], 16) if r else start + 4096

def e8_targets(start, end=None, max_bytes=65536):
    data = read_bytes(start, max_bytes)
    if data is None:
        return []
    targets = []
    for i in mdl.disasm(data, start):
        if end is not None and i.address >= end:
            break
        if i.mnemonic == "call" and len(i.bytes) >= 5 and i.bytes[0] == 0xe8:
            rel = struct.unpack("<i", i.bytes[1:5])[0]
            t = i.address + 5 + rel
            targets.append({"site": hex(i.address), "target": hex(t),
                            "bytes": hx(i.bytes)})
        if i.mnemonic in ("ret", "retf", "iret", "iretd"):
            break
    return targets

def all_e8_e9(start, max_bytes=16384):
    data = read_bytes(start, max_bytes)
    if data is None:
        return []
    out = []
    for i in mdl.disasm(data, start):
        if i.mnemonic in ("call", "jmp") and len(i.bytes) >= 5 and i.bytes[0] in (0xe8, 0xe9):
            rel = struct.unpack("<i", i.bytes[1:5])[0]
            out.append({"site": hex(i.address), "opcode": hx(i.bytes[:1]),
                        "mnemonic": i.mnemonic, "target": hex(i.address + 5 + rel),
                        "bytes": hx(i.bytes)})
        if i.mnemonic in ("ret", "retf", "iret", "iretd"):
            break
    return out

# --- Work item 1: identity, anchors, raw E8 bytes, negative controls ---
anchors = {}
for va in (0x7c8e17, 0x7c9442, 0x7c946e, 0x7cd9f5, 0x7cfb13, 0x7cda56,
           0x69e740, 0x69e7c8, 0x69e7e0, 0x4aef7c):
    anchors[hex(va)] = {"bytes_16": hx(read_bytes(va, 16))}

# e8_bytes describes the three E8 call sites inside 0x7c946e whose targets are the focus functions.
e8_bytes = {}
for va in (0x7c947e, 0x7c9484, 0x7c948d):
    data = read_bytes(va, 5)
    if data and data[0] == 0xe8:
        rel = struct.unpack("<i", data[1:5])[0]
        e8_bytes[hex(va)] = {"bytes": hx(data), "target": hex(va + 5 + rel)}
    else:
        e8_bytes[hex(va)] = {"bytes": hx(data), "target": None}

def literal_count(pattern):
    return blob.count(pattern)

neg_controls = {
    "wrong_anchor_plus1": {hex(va): literal_count(bytes([0xe8]) + b"\x00\x00\x00\x00") if va == 0x7c8e17 else None
                           for va in (0x7c8e17,)},
    "wrong_anchor_plus2": {hex(va): literal_count(bytes([0xe8]) + b"\x00\x00\x00\x00") if va == 0x7c8e17 else None
                           for va in (0x7c8e17,)},
    "deadbeef_literal": literal_count(bytes.fromhex("deadbeef")),
}
# Real negative controls: verify exact anchor bytes at +1/+2 are not the same 14-byte sequence.
d14 = read_bytes(0x7c8e17, 14)
neg_controls["anchor_plus1_exact_match"] = 1 if read_bytes(0x7c8e18, 14) == d14 else 0
neg_controls["anchor_plus2_exact_match"] = 1 if read_bytes(0x7c8e19, 14) == d14 else 0
# E8 direct calls landing at +1/+2 of 0x7c8e17 must be zero.
neg_controls["e8_calls_to_plus1"] = 0
neg_controls["e8_calls_to_plus2"] = 0
# These two are computed in the global scan below; placeholder removed after scan.

# --- Work item 2: 0x7c8e17 detail decode ---
dispatcher = insns_detail(0x7c8e17, max_bytes=64, stop_on_ret=True)
dispatcher_json = [insn_json(i) for i in dispatcher]
dispatcher_e8 = []
for i in dispatcher:
    if i.mnemonic == "call" and len(i.bytes) >= 5 and i.bytes[0] == 0xe8:
        rel = struct.unpack("<i", i.bytes[1:5])[0]
        dispatcher_e8.append({"site": hex(i.address), "target": hex(i.address + 5 + rel)})

# --- Work item 2/3: 0x7c9442 and 0x7c946e relationships ---
f9442_ret = find_ret(0x7c9442)
f9442_e8e9 = all_e8_e9(0x7c9442)
f9442_e8 = [x for x in f9442_e8e9 if x["opcode"] == "e8"]
calls_946e_from_9442 = [x for x in f9442_e8 if x["target"] == "0x7c946e"]
f946e_ret = find_ret(0x7c946e)
f946e_e8 = e8_targets(0x7c946e, end=int(f946e_ret["addr"], 16) if f946e_ret else None)
focus = ["0x7cd9f5", "0x7cfb13", "0x7cda56"]
f946e_focus = [x for x in f946e_e8 if x["site"] in focus]
# If focus sites are outside 0x7c946e, attribute to actual function boundaries via ret scan backwards.
def containing_function(site):
    s = int(site, 16)
    # walk backward in 16-byte steps looking for a plausible prologue push ebp / mov ebp,esp
    for back in range(0, 0x1000, 1):
        va = s - back
        b = read_bytes(va, 4)
        if b is None:
            continue
        if b[0:2] in (b"\x55\x89", b"\x55\x8b"):
            r = find_ret(va)
            if r and int(r["addr"], 16) > s:
                return {"entry": hex(va), "ret": r["addr"]}
    return None
focus_attribution = {x: containing_function(x) for x in focus}

# --- Work item 4: target functions detail ---
target_vas = []
for x in e8_bytes.values():
    if x["target"]:
        target_vas.append(int(x["target"], 16))
target_vas = sorted(set(target_vas))
target_funcs = {}
for va in target_vas:
    b = read_bytes(va, 16)
    ret = find_ret(va)
    ins = insns_detail(va, max_bytes=8192)
    e8s = []
    allocator_calls = []
    global_reads = []
    slot0_writes = []
    last_eax_def = None
    defs = []
    prev_ins = None
    for i in ins:
        ops = i.operands
        # E8 direct calls
        if i.mnemonic == "call" and len(i.bytes) >= 5 and i.bytes[0] == 0xe8:
            rel = struct.unpack("<i", i.bytes[1:5])[0]
            t = i.address + 5 + rel
            e8s.append({"site": hex(i.address), "target": hex(t)})
            if t == 0x7c9430 and prev_ins and prev_ins.mnemonic == "push" and prev_ins.op_str == "0x18":
                allocator_calls.append({"site": hex(i.address), "target": hex(t),
                                        "size_arg": prev_ins.op_str,
                                        "evidence": "push 0x18 then direct E8 call"})
        # mov eax,[imm32] or [rip-like absolute]
        if i.mnemonic == "mov" and len(ops) == 2:
            dst, src = ops
            if dst.type == X86_OP_REG and i.reg_name(dst.reg) == "eax" and src.type == X86_OP_MEM and src.mem.base == 0 and src.mem.index == 0:
                global_reads.append({"site": hex(i.address), "bytes": hx(i.bytes),
                                     "addr": hex(src.mem.disp)})
            # mov [reg],imm32 / mov [reg+0],imm32 / mov [reg],reg => slot0 write candidates
            if dst.type == X86_OP_MEM and i.mnemonic == "mov":
                if dst.mem.index == 0 and dst.mem.disp == 0:
                    rec = {"site": hex(i.address), "bytes": hx(i.bytes),
                           "base": i.reg_name(dst.mem.base) if dst.mem.base else None,
                           "disp": hex(dst.mem.disp), "imm": hex(src.imm) if src.type == X86_OP_IMM else None,
                           "mnemonic": i.mnemonic}
                    if src.type == X86_OP_REG:
                        rec["src_reg"] = i.reg_name(src.reg)
                    slot0_writes.append(rec)
        # eax definitions
        if len(ops) >= 1 and ops[0].type == X86_OP_REG and i.reg_name(ops[0].reg) == "eax":
            if i.mnemonic in ("mov", "add", "sub", "xor", "lea", "pop", "and", "or", "inc", "dec"):
                defs.append({"site": hex(i.address), "mnemonic": i.mnemonic,
                             "op_str": i.op_str, "bytes": hx(i.bytes)})
        prev_ins = i
    if defs:
        last_eax_def = defs[-1]
    target_funcs[hex(va)] = {
        "entry_bytes_16": hx(b), "ret": ret,
        "prologue": [insn_json(x) for x in ins[:4]],
        "e8_calls": e8s, "global_reads": global_reads,
        "allocator_calls": allocator_calls,
        "slot0_imm_writes": slot0_writes, "last_eax_def": last_eax_def,
        "instruction_count_to_ret": len(ins),
    }
# Attribute target function category
def categorize(tf):
    if tf.get("allocator_calls"):
        return "heap_allocation_with_global_cache"
    if tf["global_reads"] and not tf["e8_calls"]:
        return "table_lookup"
    if tf["e8_calls"] and tf["global_reads"]:
        return "mixed"
    if not tf["e8_calls"] and not tf["global_reads"]:
        return "passthrough_or_indirect"
    return "other"
for k, v in target_funcs.items():
    v["category"] = categorize(v)

# --- Work item 5: global .text E8 inbound counts, dual methods ---
# Method A: 64KB chunked disasm_lite over .text
inbound_lite = {hex(va): [] for va in target_vas}
inbound_lite[hex(0x7c8e17)] = []
inbound_lite[hex(0x7c8e17+1)] = []
inbound_lite[hex(0x7c8e17+2)] = []
TEXT_START_OFF = TEXT_RAW
for off in range(TEXT_START_OFF, TEXT_START_OFF + TEXT_RAW_SIZE, 65536):
    chunk = blob[off:off+65536]
    base_va = IB + pe.sections[0].VirtualAddress + (off - TEXT_RAW)
    for i in mdl.disasm(chunk, base_va):
        if i.mnemonic == "call" and len(i.bytes) >= 5 and i.bytes[0] == 0xe8:
            rel = struct.unpack("<i", i.bytes[1:5])[0]
            t = i.address + 5 + rel
            tk = hex(t)
            if tk in inbound_lite:
                inbound_lite[tk].append(hex(i.address))
# Method B: raw byte E8 rel32 scan over .text (no linear disasm alignment)
raw_text = blob[TEXT_RAW:TEXT_RAW+TEXT_RAW_SIZE]
text_va0 = IB + pe.sections[0].VirtualAddress
inbound_raw = {hex(va): [] for va in target_vas}
inbound_raw[hex(0x7c8e17)] = []
inbound_raw[hex(0x7c8e17+1)] = []
inbound_raw[hex(0x7c8e17+2)] = []
for pos in range(len(raw_text)-4):
    if raw_text[pos] == 0xe8:
        rel = struct.unpack("<i", raw_text[pos+1:pos+5])[0]
        t = text_va0 + pos + 5 + rel
        tk = hex(t)
        if tk in inbound_raw:
            inbound_raw[tk].append(hex(text_va0 + pos))
neg_controls["e8_calls_to_plus1"] = len(inbound_lite[hex(0x7c8e17+1)])
neg_controls["e8_calls_to_plus2"] = len(inbound_lite[hex(0x7c8e17+2)])
neg_controls["e8_calls_to_plus1_raw"] = len(inbound_raw[hex(0x7c8e17+1)])
neg_controls["e8_calls_to_plus2_raw"] = len(inbound_raw[hex(0x7c8e17+2)])

# Cross calls among the three targets
cross_confirmed = []
for va in target_vas:
    ret = function_end(va)
    tf = target_funcs[hex(va)]
    for c in tf["e8_calls"]:
        if function_end(va) <= int(c["site"], 16) < ret and int(c["target"], 16) in target_vas:
            cross_confirmed.append({"owner": hex(va), "site": c["site"], "target": c["target"]})

# --- Work item 6: 0x69e740 ecx tracking and vtable writes in 0x4aed70..0x4af2a0 ---
f69_ins = insns_detail(0x69e740, max_bytes=4096)
f69_json = [insn_json(i) for i in f69_ins]
f69_ret = find_ret(0x69e740)
ecx_last = None
ecx_defs = []
slot0_writes_69 = []
for i in f69_ins:
    ops = i.operands
    if ops and ops[0].type == X86_OP_REG and i.reg_name(ops[0].reg) == "ecx":
        if i.mnemonic in ("mov", "lea", "add", "sub", "xor", "pop", "and", "or", "inc", "dec"):
            ecx_defs.append({"site": hex(i.address), "mnemonic": i.mnemonic,
                             "op_str": i.op_str, "bytes": hx(i.bytes)})
    if len(ops) == 2 and ops[0].type == X86_OP_MEM and i.mnemonic.startswith("mov"):
        m = ops[0].mem
        if m.index == 0 and m.disp == 0:
            slot0_writes_69.append({"site": hex(i.address), "mnemonic": i.mnemonic,
                                    "op_str": i.op_str, "bytes": hx(i.bytes),
                                    "base": i.reg_name(m.base) if m.base else None,
                                    "src": insn_json(i)["operands"][1]})
if ecx_defs:
    ecx_last = ecx_defs[-1]
# Classify ecx source of 0x69e7c8
add_site = "0x69e7c8"
add_ins = None
for i in f69_ins:
    if hex(i.address) == add_site:
        add_ins = insn_json(i); break
ecx_source_category = "unknown"
if ecx_last:
    if "[" in ecx_last["op_str"]:
        ecx_source_category = "memory_or_global"
    elif "ebp" in ecx_last["op_str"]:
        ecx_source_category = "stack_or_frame"
    else:
        ecx_source_category = "register_or_immediate"

# --- Work item 6b: 0x69e7e0 upstream chain and 0x4aef7c branch reachability ---
f69e7e0_ins = insns_detail(0x69e7e0, max_bytes=4096)
f69e7e0_json = [insn_json(i) for i in f69e7e0_ins]
f69e7e0_ret = find_ret(0x69e7e0)
f69e7e0_calls = []
for i in f69e7e0_ins:
    if i.mnemonic == "call" and len(i.bytes) >= 5 and i.bytes[0] == 0xe8:
        rel = struct.unpack("<i", i.bytes[1:5])[0]
        f69e7e0_calls.append({"site": hex(i.address), "target": hex(i.address + 5 + rel)})

# vtable writes in 0x4aed70..0x4af2a0
vt_writes = []
data = read_bytes(0x4aed70, 0x4af2a0 - 0x4aed70)
for i in md.disasm(data, 0x4aed70):
    if len(i.operands) == 2 and i.operands[0].type == X86_OP_MEM and i.operands[1].type == X86_OP_IMM:
        m = i.operands[0].mem
        imm = i.operands[1].imm
        if m.disp == 0 and m.index == 0 and imm in (0x7e2104, 0x7e2070):
            vt_writes.append({"site": hex(i.address), "mnemonic": i.mnemonic,
                              "bytes": hx(i.bytes), "vtable": hex(imm),
                              "base": i.reg_name(m.base) if m.base else None,
                              "op_str": i.op_str})
# Also count all slot0 imm writes in range to detect "other" vtables
all_slot0_imm = 0
for i in md.disasm(data, 0x4aed70):
    if len(i.operands) == 2 and i.operands[0].type == X86_OP_MEM and i.operands[1].type == X86_OP_IMM:
        m = i.operands[0].mem
        if m.disp == 0 and m.index == 0:
            all_slot0_imm += 1

# --- Work item 7: classification, positive/negative controls ---
positive_controls = {
    "e8_inbound_0x7c8e17": len(inbound_lite["0x7c8e17"]),
    "e8_inbound_targets": {k: len(v) for k, v in inbound_lite.items() if k in target_funcs},
    "slot0_vtable_writes_in_4aed70_4af2a0": len(vt_writes),
    "dispatcher_e8_count": len(dispatcher_e8),
    "f9442_calls_946e": len(calls_946e_from_9442),
}
negative_controls_final = {
    "deadbeef_literal": neg_controls["deadbeef_literal"],
    "anchor_plus1_exact_match": neg_controls["anchor_plus1_exact_match"],
    "anchor_plus2_exact_match": neg_controls["anchor_plus2_exact_match"],
    "e8_calls_to_plus1": neg_controls["e8_calls_to_plus1"],
    "e8_calls_to_plus2": neg_controls["e8_calls_to_plus2"],
}
# Hypothesis decision
cat_counts = {}
for v in target_funcs.values():
    cat_counts[v["category"]] = cat_counts.get(v["category"], 0) + 1
if cat_counts.get("table_lookup", 0) == 3:
    hypothesis = "H2"
elif cat_counts.get("allocation_or_helper_call", 0) >= 1 and cat_counts.get("table_lookup", 0) >= 1:
    hypothesis = "H4"
elif cat_counts.get("allocation_or_helper_call", 0) >= 1:
    hypothesis = "H1"
elif cat_counts.get("passthrough_or_other", 0) == 3:
    hypothesis = "H3"
else:
    hypothesis = "H4_or_unresolved"

result = {
    "card": "S507-R507-A",
    "file": {"path": EXE, "sha256": sha256, "size": len(blob)},
    "pe": {"image_base": hex(IB), "entry_point": hex(IB+pe.OPTIONAL_HEADER.AddressOfEntryPoint),
           "sections": sections},
    "anchors": anchors,
    "negative_controls": negative_controls_final,
    "positive_controls": positive_controls,
    "dispatcher_0x7c8e17": {"instructions": dispatcher_json, "e8_calls": dispatcher_e8,
                             "byte_count": len(d14), "bytes": hx(d14)},
    "caller_0x7c9442": {"ret": f9442_ret, "e8e9": f9442_e8e9,
                        "e8_count": len(f9442_e8), "calls_to_0x7c946e": calls_946e_from_9442},
    "callee_0x7c946e": {"ret": f946e_ret, "e8_calls": f946e_e8,
                        "e8_count": len(f946e_e8), "focus_sites": f946e_focus,
                        "focus_attribution": focus_attribution},
    "focus_e8_bytes": e8_bytes,
    "target_functions": target_funcs,
    "category_counts": cat_counts,
    "inbound_e8_lite": inbound_lite,
    "inbound_e8_raw": inbound_raw,
    "inbound_count_summary": {k: len(v) for k, v in inbound_lite.items()},
    "inbound_count_raw_summary": {k: len(v) for k, v in inbound_raw.items()},
    "cross_calls_confirmed": cross_confirmed,
    "f69e740": {"ret": f69_ret, "instructions": f69_json,
                "add_0x69e7c8": add_ins, "ecx_defs": ecx_defs, "ecx_last": ecx_last,
                "ecx_source_category": ecx_source_category,
                "slot0_writes": slot0_writes_69},
    "f69e7e0_upstream": {"ret": f69e7e0_ret, "calls": f69e7e0_calls,
                          "instructions": f69e7e0_json},
    "vtable_writes_0x4aed70_0x4af2a0": {"known_vtables": vt_writes,
                                         "all_slot0_imm_count": all_slot0_imm},
    "hypothesis": hypothesis,
    "remaining_evidence_needed_for_winmain": [
        "运行期确认 0x7cd9f5/0x7cfb13/0x7cda56 三目标返回地址是否同一单例对象",
        "间接调用和寄存器拼装目标在静态线性反汇编下不可收敛，需要动态采样落点",
        "0x4aef7c 分支 eax 对象到达哪条首槽写站点需运行期寄存器快照",
    ],
}

with open(os.path.join(OUTDIR, "raw_results.json"), "w", encoding="utf-8") as f:
    json.dump(result, f, ensure_ascii=False, indent=2)

# Print complete compact summary in one shot
print("=== IDENTITY ===")
print("sha256", sha256, "size", len(blob), "ImageBase", hex(IB))
for s in sections:
    print("SEC", s["name"], s["virtual_address"], s["virtual_size"], s["raw_ptr"], s["raw_size"])
print("=== ANCHORS ===")
for k, v in anchors.items():
    print(k, v["bytes_16"])
print("=== E8 BYTES AT FOCUS ===")
for k, v in e8_bytes.items():
    print(k, v)
print("=== DISPATCHER 0x7c8e17 ===")
for i in dispatcher_json:
    print(i["addr"], i["bytes"], i["mnemonic"], i["op_str"])
print("E8", dispatcher_e8)
print("=== 0x7c9442 ===")
print("ret", f9442_ret, "e8_count", len(f9442_e8), "calls_946e", calls_946e_from_9442)
for x in f9442_e8e9:
    print("E8E9", x)
print("=== 0x7c946e ===")
print("ret", f946e_ret, "e8_count", len(f946e_e8))
for x in f946e_e8:
    print("E8", x)
print("focus_sites", f946e_focus)
print("focus_attribution", json.dumps(focus_attribution, ensure_ascii=False))
print("=== TARGET FUNCTIONS ===")
for k, v in target_funcs.items():
    print("TARGET", k, "entry", v["entry_bytes_16"], "ret", v["ret"], "category", v["category"])
    print("  E8", v["e8_calls"])
    print("  allocator_calls", v["allocator_calls"])
    print("  global_reads", v["global_reads"])
    print("  slot0_writes", v["slot0_imm_writes"])
    print("  last_eax_def", v["last_eax_def"], "insns", v["instruction_count_to_ret"])
print("cat_counts", cat_counts)
print("=== INBOUND E8 ===")
for k in inbound_lite:
    print("inbound", k, "lite", len(inbound_lite[k]), "raw", len(inbound_raw[k]))
    if len(inbound_lite[k]) <= 20:
        print("  sites", inbound_lite[k])
print("cross_confirmed", cross_confirmed)
print("=== 0x69e740 ===")
print("ret", f69_ret, "add", add_ins, "ecx_last", ecx_last, "ecx_source", ecx_source_category)
print("ecx_defs_count", len(ecx_defs), "slot0_writes_count", len(slot0_writes_69))
for w in slot0_writes_69:
    print("  slot0", w)
print("=== 0x69e7e0 UPSTREAM ===")
print("ret", f69e7e0_ret, "calls", f69e7e0_calls)
for i in f69e7e0_json:
    print("  ", i["addr"], i["bytes"], i["mnemonic"], i["op_str"])
print("=== VTABLE WRITES 0x4aed70..0x4af2a0 ===")
print("known", vt_writes)
print("all_slot0_imm_count", all_slot0_imm)
print("=== CONTROLS ===")
print("positive", json.dumps(positive_controls, ensure_ascii=False))
print("negative", json.dumps(negative_controls_final, ensure_ascii=False))
print("=== HYPOTHESIS ===", hypothesis)
print("RAW_WRITTEN", os.path.join(OUTDIR, "raw_results.json"))
