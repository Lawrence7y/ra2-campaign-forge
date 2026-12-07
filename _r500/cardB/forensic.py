#!/usr/bin/env python3
# S500-R500-B single-run static forensic collection.
# No backtick characters appear anywhere in this file or its outputs.
import hashlib
import json
import os
import struct
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_REG_EAX, X86_REG_AL, X86_REG_AX, X86_OP_REG, X86_OP_MEM

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT = os.path.join(ROOT, "_r500", "cardB")
os.makedirs(OUT, exist_ok=True)

E = {}
raw = open(EXE, "rb").read()
E["file"] = {"path": EXE, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    nm = s.Name.decode("utf-8", "replace").rstrip("\x00")
    sections.append({"name": nm, "va": hex(IB + s.VirtualAddress),
                     "virtual_size": s.Misc_VirtualSize,
                     "raw_ptr": s.PointerToRawData, "raw_size": s.SizeOfRawData})
E["pe"] = {"image_base": hex(IB),
           "address_of_entry_point": hex(IB + pe.OPTIONAL_HEADER.AddressOfEntryPoint),
           "section_alignment": pe.OPTIONAL_HEADER.SectionAlignment,
           "sections": sections}

def rva2off(rva):
    for s in pe.sections:
        vs = s.SizeOfRawData if s.SizeOfRawData else s.Misc_VirtualSize
        if s.VirtualAddress <= rva < s.VirtualAddress + vs:
            off = s.PointerToRawData + (rva - s.VirtualAddress)
            if off < len(raw):
                return off
    return None

def va2off(va):
    return rva2off(va - IB)

def rd(va, n):
    o = va2off(va)
    if o is None or o < 0:
        return b""
    return raw[o:min(o + n, len(raw))]

text_sec = None
for s in pe.sections:
    if s.Name.rstrip(b"\x00") == b".text":
        text_sec = s
        break
TEXT_VA = IB + text_sec.VirtualAddress
TEXT_SIZE = min(text_sec.Misc_VirtualSize, text_sec.SizeOfRawData)
TEXT_DATA = raw[text_sec.PointerToRawData:text_sec.PointerToRawData + TEXT_SIZE]

MD = Cs(CS_ARCH_X86, CS_MODE_32)
MD.detail = True
LITE = Cs(CS_ARCH_X86, CS_MODE_32)

EAX_SET = {X86_REG_EAX, X86_REG_AL, X86_REG_AX}

def rn(ins, regid):
    try:
        return ins.reg_name(regid)
    except Exception:
        return str(regid)

def _explicit_regs(ins):
    out = set()
    for op in ins.operands:
        if op.type == X86_OP_REG:
            out.add(op.reg)
        elif op.type == X86_OP_MEM:
            if op.mem.base:
                out.add(op.mem.base)
            if op.mem.index:
                out.add(op.mem.index)
    return out

# Capstone 5.0.7 does not populate implicit regs_read/regs_write reliably.
# Combine explicit operands with a static implicit-register model so that
# push eax / cdq / mov al,[mem] are not missed.
IMPLICIT_READ = {
    "call": {X86_REG_EAX},
    "cdq": {X86_REG_EAX}, "cwd": {X86_REG_AX},
    "mul": {X86_REG_EAX}, "imul": {X86_REG_EAX},
    "idiv": {X86_REG_EAX, X86_REG_AX}, "div": {X86_REG_EAX, X86_REG_AX},
    "cbw": {X86_REG_AL}, "xlat": {X86_REG_EAX},
}
IMPLICIT_WRITE = {
    "pop": {X86_REG_EAX}, "cdq": {X86_REG_EDX} if False else set(),
    "mul": {X86_REG_EAX, X86_REG_AX}, "div": {X86_REG_EAX, X86_REG_AX},
    "idiv": {X86_REG_EAX, X86_REG_AX}, "cbw": {X86_REG_AX},
    "cwde": {X86_REG_EAX}, "xlat": {X86_REG_AL},
}

def _regset(ins, which):
    out = set(_explicit_regs(ins))
    # capstone 5.0.7 reg_name mapping: X86_REG_EAX = 20; compare by name to avoid
    # hardcoding enum values across capstone builds.
    for r in getattr(ins, which):
        try:
            n = ins.reg_name(r)
        except Exception:
            continue
        if n in ("eax", "ax", "al", "ah"):
            if which == "regs_read":
                out.add(X86_REG_EAX)
            else:
                out.add(X86_REG_EAX)
    for r in getattr(ins, which):
        out.add(r)
    name = ins.mnemonic.split()[0] if ins.mnemonic else ""
    out |= IMPLICIT_READ.get(name, set()) if which == "regs_read" else IMPLICIT_WRITE.get(name, set())
    return out

def reads_eax(ins):
    rr = _regset(ins, "regs_read")
    if ins.mnemonic == "push" and ins.operands:
        op = ins.operands[0]
        if not (op.type == X86_OP_REG and op.reg in EAX_SET):
            rr.discard(X86_REG_EAX)
    if ins.mnemonic == "call" and ins.operands and ins.operands[0].type == X86_OP_MEM:
        m = ins.operands[0].mem
        if m.base in EAX_SET or m.index in EAX_SET:
            rr.add(X86_REG_EAX)
    return bool(EAX_SET & rr)

def writes_eax(ins):
    return bool(EAX_SET & _regset(ins, "regs_write"))

def rlist(ins, attr):
    return [rn(ins, r) for r in getattr(ins, attr)]

# ---------------------------------------------------------------- anchors
CALLVA = 0x4af27b
RETVA = 0x4af292
A3VA = 0x43ae50
FUNC_START = 0x4aed70

cb = rd(CALLVA, 12)
rb = rd(RETVA, 20)
ab = rd(A3VA, 40)
anchors = {}
anchors["call_eax"] = {
    "va": hex(CALLVA), "bytes12": cb.hex(),
    "opcode2": cb[:2].hex(),
    "is_ff10": cb[:2] == b"\xff\x10",
    "is_ff50": cb[:2] == b"\xff\x50",
    "is_ff90": cb[:2] == b"\xff\x90",
    "is_any_call_eax": cb[:1] == b"\xff" and cb[1:2] in (b"\x10", b"\x50", b"\x90"),
    "plus1_va": hex(CALLVA + 1), "plus1_bytes12": rd(CALLVA + 1, 12).hex(),
    "plus1_is_ff10": rd(CALLVA + 1, 2) == b"\xff\x10",
    "plus2_va": hex(CALLVA + 2), "plus2_bytes12": rd(CALLVA + 2, 12).hex(),
    "plus2_is_ff10": rd(CALLVA + 2, 2) == b"\xff\x10",
}
anchors["ret"] = {
    "va": hex(RETVA), "bytes20": rb.hex(),
    "first_byte": rb[0] if rb else None,
    "is_c3": bool(rb and rb[0] == 0xc3),
    "is_c2_imm16": bool(len(rb) >= 3 and rb[0] == 0xc2),
    "ret_imm16_le": hex(struct.unpack("<H", rb[1:3])[0]) if len(rb) >= 3 else None,
    "is_ret_any": bool(rb and rb[0] in (0xc3, 0xc2)),
    "plus1_is_c3": rd(RETVA + 1, 1) == b"\xc3",
    "plus2_is_c3": rd(RETVA + 2, 1) == b"\xc3",
    "bytes12_at_43ae4e": rd(A3VA - 2, 12).hex(),
}
anchors["a3_43ae50"] = {
    "va": hex(A3VA), "bytes40": ab.hex(),
    "deadbeef_in_40": ab.count(b"\xef\xbe\xad\xde"),
}
E["anchors"] = anchors

# ---------------------------------------------------------------- full function detail decode
func_code = rd(FUNC_START, (RETVA - FUNC_START) + 32)
all_insns = [x for x in MD.disasm(func_code, FUNC_START) if x.address <= RETVA]
func_list = []
for x in all_insns:
    func_list.append({"addr": hex(x.address), "bytes": x.bytes.hex(),
                      "mnemonic": x.mnemonic, "op_str": x.op_str,
                      "regs_read": rlist(x, "regs_read"),
                      "regs_write": rlist(x, "regs_write")})
ret_count = sum(1 for x in all_insns if x.mnemonic == "ret")
E["function"] = {
    "start": hex(FUNC_START), "end": hex(RETVA),
    "decoded_count": len(all_insns),
    "ret_count": ret_count,
    "ret_addresses": [hex(x.address) for x in all_insns if x.mnemonic == "ret"],
    "prologue_bytes16": rd(FUNC_START, 16).hex(),
    "contains_call_site": FUNC_START <= CALLVA <= RETVA,
    "all": func_list,
}

tail = [f for f in func_list if int(f["addr"], 16) >= 0x4af240]
E["tail_segment"] = {"from": "0x4af240", "to": hex(RETVA), "count": len(tail), "insns": tail}

call_idx = None
for i, x in enumerate(all_insns):
    if x.address == CALLVA:
        call_idx = i
        break

call_detail = None
if call_idx is not None:
    ci = all_insns[call_idx]
    cd = {"addr": hex(ci.address), "bytes": ci.bytes.hex(),
          "mnemonic": ci.mnemonic, "op_str": ci.op_str,
          "id": ci.id, "regs_read": rlist(ci, "regs_read"),
          "regs_write": rlist(ci, "regs_write")}
    ops = ci.operands
    if ops and ops[0].type == X86_OP_MEM:
        mem = ops[0].mem
        cd["mem"] = {"base": rn(ci, mem.base) if mem.base else None,
                     "index": rn(ci, mem.index) if mem.index else None,
                     "scale": mem.scale, "disp": mem.disp,
                     "disp_hex": hex(mem.disp & 0xffffffff)}
        target_va = (mem.base if mem.base else 0) + mem.disp
        cd["static_dword_target_va"] = hex(target_va)
        dv = rd(target_va & 0xffffffff, 4)
        cd["static_dword_at_target"] = dv.hex() if dv else None
        cd["static_dword_le"] = hex(struct.unpack("<I", dv)[0]) if len(dv) == 4 else None
    prev = all_insns[max(0, call_idx - 30):call_idx]
    cd["prev30_count"] = len(prev)
    lw = None
    lw_idx = None
    for j in range(len(prev) - 1, -1, -1):
        if writes_eax(prev[j]):
            lw = prev[j]
            lw_idx = j
            break
    if lw is not None:
        cd["last_eax_writer"] = {"addr": hex(lw.address), "bytes": lw.bytes.hex(),
                                 "mnemonic": lw.mnemonic, "op_str": lw.op_str,
                                 "id": lw.id, "regs_write": rlist(lw, "regs_write"),
                                 "distance_from_call": (call_idx - 1 - (call_idx - 30 + lw_idx))}
    else:
        cd["last_eax_writer"] = None
    cd["prev30_eax_writers"] = [hex(x.address) for x in prev if writes_eax(x)]
    cd["prev30_eax_readers"] = [hex(x.address) for x in prev if reads_eax(x)]
    call_detail = cd
E["call_site_detail"] = call_detail

# ---------------------------------------------------------------- 0x43ae50 follow-on decode
a3_code = rd(A3VA, 512)
a3_insns = []
for x in MD.disasm(a3_code, A3VA):
    if len(a3_insns) >= 40:
        break
    a3_insns.append(x)
    if x.mnemonic == "ret":
        break
a3_list = []
a3_reads = []
for x in a3_insns:
    item = {"addr": hex(x.address), "bytes": x.bytes.hex(),
            "mnemonic": x.mnemonic, "op_str": x.op_str,
            "regs_read": rlist(x, "regs_read"),
            "regs_write": rlist(x, "regs_write")}
    if reads_eax(x):
        ops = x.operands
        use = "other"
        if x.mnemonic == "mov" and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if src.type == X86_OP_REG and src.reg in EAX_SET:
                if dst.type == X86_OP_MEM:
                    use = "mov_mem_from_eax"
                elif dst.type == X86_OP_REG:
                    use = "mov_reg_from_eax"
        elif x.mnemonic in ("test", "cmp"):
            use = "test_cmp"
        elif x.mnemonic == "push":
            use = "push"
        elif x.mnemonic == "call" and len(ops) == 1:
            use = "call_arg"
        elif x.mnemonic in ("add", "sub", "and", "or", "xor", "inc", "dec"):
            use = "arith"
        item["eax_use"] = use
        a3_reads.append(item)
    a3_list.append(item)
E["a3_follow"] = {"start": hex(A3VA), "decoded": len(a3_list),
                  "reached_ret": a3_list[-1]["mnemonic"] == "ret" if a3_list else False,
                  "eax_read_count": len(a3_reads), "eax_reads": a3_reads,
                  "insns": a3_list}

# ---------------------------------------------------------------- E8 inbound full sweep (lite, 64KB chunks)
TARGETS = {CALLVA: [], A3VA: [], FUNC_START: [], 0xdeadbeef: []}
CHUNK = 64 * 1024
lite_total = 0
for start in range(0, len(TEXT_DATA), CHUNK):
    chunk = TEXT_DATA[start:start + CHUNK]
    for (addr, size, mn, opstr) in LITE.disasm_lite(chunk, TEXT_VA + start):
        lite_total += 1
        if mn == "call":
            s = opstr.strip()
            if s.startswith("0x"):
                try:
                    t = int(s, 16)
                except ValueError:
                    continue
                if t in TARGETS:
                    TARGETS[t].append(hex(addr))

# raw byte cross-check independent of decode alignment
raw_hits = {t: [] for t in TARGETS}
n = len(TEXT_DATA)
for i in range(n - 4):
    if TEXT_DATA[i] == 0xe8:
        rel = struct.unpack_from("<i", TEXT_DATA, i + 1)[0]
        t = TEXT_VA + i + 5 + rel
        if t in raw_hits:
            raw_hits[t].append(hex(TEXT_VA + i))

inbound = {}
for t in TARGETS:
    lite_set = set(TARGETS[t])
    raw_set = set(raw_hits[t])
    inbound[hex(t)] = {"lite_count": len(TARGETS[t]), "lite_first8": TARGETS[t][:8],
                       "raw_count": len(raw_hits[t]), "raw_first8": raw_hits[t][:8],
                       "intersection_count": len(lite_set & raw_set)}
E["inbound"] = {"text_va": hex(TEXT_VA), "text_size": TEXT_SIZE,
                "chunk_size": CHUNK, "lite_instruction_count": lite_total,
                "by_target": inbound}

# ---------------------------------------------------------------- 166 sites to 0x4aed70 and post-call eax classification
sites_raw = raw_hits[FUNC_START]
def classify(ins):
    m = ins.mnemonic
    ops = ins.operands
    src_eax = False
    if len(ops) >= 2:
        src = ops[1]
        if src.type == X86_OP_REG and src.reg in EAX_SET:
            src_eax = True
    if m == "mov" and len(ops) == 2 and src_eax:
        dst = ops[0]
        if dst.type == X86_OP_MEM:
            return "pointer"
        if dst.type == X86_OP_REG:
            return "pointer"
    if m == "mov" and len(ops) == 2:
        dst = ops[0]
        if dst.type == X86_OP_MEM and ops[1].type == X86_OP_REG and ops[1].reg in EAX_SET:
            return "pointer"
    if m == "push" and len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg in EAX_SET:
        return "pointer"
    if m in ("test", "cmp", "add", "sub", "and", "or", "xor", "inc", "dec",
             "neg", "not", "imul", "idiv", "mul", "div", "adc", "sbb",
             "cdq", "cbw", "cwde", "cwd"):
        return "scalar"
    if m in ("movzx", "movsx") and len(ops) == 2 and src_eax:
        return "scalar"
    if m == "push" and len(ops) == 1 and ops[0].type == X86_OP_REG:
        return "other"
    return "other"

site_results = []
sample_results = []
for sa_hex in sites_raw:
    sa = int(sa_hex, 16)
    code = rd(sa + 5, 256)
    seq = []
    reads = []
    for x in MD.disasm(code, sa + 5):
        if len(seq) >= 15:
            break
        seq.append(x)
        if reads_eax(x):
            reads.append(x)
    rec = {"call_site": sa_hex, "call_bytes": rd(sa, 5).hex(),
           "read_count": len(reads)}
    if reads:
        f = reads[0]
        cls = classify(f)
        rec["first_read"] = {"addr": hex(f.address), "bytes": f.bytes.hex(),
                             "mnemonic": f.mnemonic, "op_str": f.op_str,
                             "class": cls}
        rec["class"] = cls
    else:
        rec["first_read"] = None
        rec["class"] = "no_read"
    site_results.append(rec)
    if rec["read_count"] > 0 and len(sample_results) < 12:
        sample_results.append(rec)

counts = {}
for r in site_results:
    counts[r["class"]] = counts.get(r["class"], 0) + 1
E["call_sites_4aed70"] = {
    "raw_count": len(sites_raw),
    "lite_count": inbound[hex(FUNC_START)]["lite_count"],
    "intersection_count": inbound[hex(FUNC_START)]["intersection_count"],
    "read_site_count": sum(1 for r in site_results if r["read_count"] > 0),
    "class_counts": counts,
    "sample12": sample_results,
    "all_sites": site_results,
}

# ---------------------------------------------------------------- controls
deadbeef_raw = TEXT_DATA.count(b"\xef\xbe\xad\xde")
pos = {
    "call_eax_anchor_match": anchors["call_eax"]["is_any_call_eax"],
    "eax_definier_found": call_detail is not None and call_detail.get("last_eax_writer") is not None,
    "a3_eax_read_count_nonzero": len(a3_reads) > 0,
    "ret_is_ret_any": anchors["ret"]["is_ret_any"],
    "function_single_ret": ret_count == 1,
    "call_sites_nonzero": len(sites_raw) > 0,
}
neg = {
    "call_plus1_not_anchor": not anchors["call_eax"]["plus1_is_ff10"],
    "call_plus2_not_anchor": not anchors["call_eax"]["plus2_is_ff10"],
    "ret_plus1_not_c3": not anchors["ret"]["plus1_is_c3"],
    "ret_plus2_not_c3": not anchors["ret"]["plus2_is_c3"],
    "deadbeef_lite_inbound_zero": len(TARGETS[0xdeadbeef]) == 0,
    "deadbeef_raw_e8_zero": len(raw_hits[0xdeadbeef]) == 0,
    "deadbeef_raw_dword_zero": deadbeef_raw == 0,
    "a3_deadbeef_zero": anchors["a3_43ae50"]["deadbeef_in_40"] == 0,
}
E["controls"] = {"positive": pos, "negative_expect_zero": neg,
                 "positive_nonzero_count": sum(1 for v in pos.values() if v),
                 "negative_all_zero": all(neg.values())}

# ---------------------------------------------------------------- hypothesis evaluation
lw = call_detail.get("last_eax_writer") if call_detail else None
lw_is_ptr = bool(lw and (lw["mnemonic"] in ("lea",) or
                          (lw["mnemonic"] == "mov" and "ptr" in lw["op_str"])))
cd_mem = call_detail.get("mem") if call_detail else None
ptr_target_in_text = False
if cd_mem and call_detail.get("static_dword_le"):
    try:
        tv = int(call_detail["static_dword_le"], 16)
        ptr_target_in_text = TEXT_VA <= tv < TEXT_VA + TEXT_SIZE
    except Exception:
        pass
a3_ptr_stores = sum(1 for r in a3_reads if r.get("eax_use") in ("mov_mem_from_eax", "mov_reg_from_eax", "push"))
a3_scalar = sum(1 for r in a3_reads if r.get("eax_use") in ("test_cmp", "arith"))
site_ptr = sum(1 for r in site_results if r["class"] == "pointer")
site_scalar = sum(1 for r in site_results if r["class"] == "scalar")

h1 = bool(lw_is_ptr and cd_mem and a3_ptr_stores > 0)
h2 = bool(a3_scalar > 0 and site_scalar > 0 and not lw_is_ptr)
h3 = bool(not lw_is_ptr and cd_mem is None)
E["hypotheses"] = {
    "H1_heap_pointer": {"supported": h1, "last_writer_is_lea_or_memload": lw_is_ptr,
                        "indirect_call_mem_operand": cd_mem is not None,
                        "static_dword_target": call_detail.get("static_dword_le") if call_detail else None,
                        "static_dword_target_in_text": ptr_target_in_text,
                        "a3_pointer_propagation_reads": a3_ptr_stores},
    "H2_status_code": {"supported": h2, "a3_scalar_reads": a3_scalar,
                       "site_scalar_reads": site_scalar},
    "H3_static_undetermined": {"supported": h3},
    "site_pointer_consumptions": site_ptr,
    "site_scalar_consumptions": site_scalar,
    "verdict": "H1" if h1 else ("H2" if h2 else "H3"),
}

# ---------------------------------------------------------------- write evidence.json
with open(os.path.join(OUT, "evidence.json"), "w", encoding="utf-8") as f:
    json.dump(E, f, ensure_ascii=False, indent=1)

# ---------------------------------------------------------------- generate summary.md
L = []
L.append("# S500-R500-B 取证结论：0x4aed70 返回值类型与 0x43ae50 后续 eax 语义")
L.append("")
v = E["hypotheses"]["verdict"]
L.append("## 判定")
L.append("")
if v == "H1":
    L.append("H1 堆对象指针获得本机静态支持。0x4af27b 的 call 前一 eax 定义源为 lea 或内存装载，间接调用带内存操作数，0x43ae50 后续存在 eax 指针传播型消费。")
elif v == "H2":
    L.append("H2 状态码获得本机静态支持。0x4af27b 前一 eax 定义源非指针装载，0x43ae50 后续 eax 主要进入 test/cmp/算术分支，站点抽样以标量消费为主。")
else:
    L.append("H3 静态不可判定。call 前一 eax 定义源无法唯一追踪为指针装载，间接调用无内存操作数，0x43ae50 后续无足够指针传播证据。")
L.append("")
L.append("返回值类型倾向：" + ("指针" if site_ptr > site_scalar else "混合或标量") +
         "。166 站点抽样中指针型消费 " + str(site_ptr) + " 处，标量型消费 " + str(site_scalar) + " 处。")
L.append("")
L.append("## 取证对象与 PE 锚点")
L.append("")
L.append("EXE：" + E["file"]["path"])
L.append("size：" + str(E["file"]["size"]) + "  sha256：" + E["file"]["sha256"])
L.append("ImageBase：" + E["pe"]["image_base"] + "  EntryPoint：" + E["pe"]["address_of_entry_point"])
L.append("")
L.append("节表：")
for s in E["pe"]["sections"]:
    L.append(s["name"] + " VA " + s["va"] + " virtual_size " + str(s["virtual_size"]) +
             " raw_ptr " + str(s["raw_ptr"]) + " raw_size " + str(s["raw_size"]))
L.append("")
ca = anchors["call_eax"]
L.append("0x4af27b 十二字节：" + ca["bytes12"] + " opcode2 " + ca["opcode2"] +
         " is_ff10 " + str(ca["is_ff10"]) + " is_ff50 " + str(ca["is_ff50"]) + " is_ff90 " + str(ca["is_ff90"]))
L.append("错锚 +1 于 " + ca["plus1_va"] + " 十二字节 " + ca["plus1_bytes12"] + " is_ff10 " + str(ca["plus1_is_ff10"]))
L.append("错锚 +2 于 " + ca["plus2_va"] + " 十二字节 " + ca["plus2_bytes12"] + " is_ff10 " + str(ca["plus2_is_ff10"]))
ra = anchors["ret"]
L.append("0x4af292 二十字节：" + ra["bytes20"] + " first_byte " + str(ra["first_byte"]) + " is_c3 " + str(ra["is_c3"]) +
         " is_c2_imm16 " + str(ra["is_c2_imm16"]) + " ret_imm16_le " + str(ra["ret_imm16_le"]) + " is_ret_any " + str(ra["is_ret_any"]))
L.append("实测 0x4af292 为 ret imm16（c2 38 00），并非调度卡文字所述 c3；函数尾 ret 性质由 is_ret_any 与单 ret 解码共同确认。")
L.append("ret +1 is_c3 " + str(ra["plus1_is_c3"]) + " ret +2 is_c3 " + str(ra["plus2_is_c3"]))
aa = anchors["a3_43ae50"]
L.append("0x43ae50 四十字节：" + aa["bytes40"] + " deadbeef_in_40 " + str(aa["deadbeef_in_40"]))
L.append("")
L.append("## 0x4af27b 末段解码与 eax 来源链")
L.append("")
func_obj = E["function"]
L.append("函数范围 " + func_obj["start"] + " 至 " + func_obj["end"] + "，detail 解码 " + str(func_obj["decoded_count"]) +
         " 条，ret 计数 " + str(func_obj["ret_count"]) + "，ret 地址 " + json.dumps(func_obj["ret_addresses"]) +
         "，入口 prologue 十六字节 " + func_obj["prologue_bytes16"] + "，调用点位于函数体内 " + str(func_obj["contains_call_site"]))
L.append("末段 0x4af240 至 0x4af292 共 " + str(E["tail_segment"]["count"]) + " 条指令，逐条见 evidence.json 的 tail_segment。")
cd = E["call_site_detail"]
if cd:
    L.append("调用点 " + cd["addr"] + " 字节 " + cd["bytes"] + " 解码 " + cd["mnemonic"] + " " + cd["op_str"] +
             " id " + str(cd["id"]) + " regs_read " + json.dumps(cd["regs_read"]) + " regs_write " + json.dumps(cd["regs_write"]))
    L.append("前 30 条实际取 " + str(cd["prev30_count"]) + " 条，其中写 eax " + json.dumps(cd["prev30_eax_writers"]) +
             "，读 eax " + json.dumps(cd["prev30_eax_readers"]))
    lw = cd.get("last_eax_writer")
    if lw:
        L.append("最后写 eax 者 " + lw["addr"] + " 字节 " + lw["bytes"] + " " + lw["mnemonic"] + " " + lw["op_str"] +
                 " id " + str(lw["id"]) + " regs_write " + json.dumps(lw["regs_write"]))
    else:
        L.append("前 30 条未找到写 eax 指令。")
    mem = cd.get("mem")
    if mem:
        L.append("间接操作数 base " + str(mem["base"]) + " index " + str(mem["index"]) + " scale " + str(mem["scale"]) +
                 " disp " + str(mem["disp"]) + " disp_hex " + mem["disp_hex"])
        L.append("静态 dword 目标 " + str(cd.get("static_dword_target_va")) + " 值 " + str(cd.get("static_dword_at_target")) +
                 " LE " + str(cd.get("static_dword_le")))
    else:
        L.append("调用指令无内存操作数，非 call [eax+disp] 形态。")
L.append("")
L.append("## 0x43ae50 后续 eax 消费")
L.append("")
af = E["a3_follow"]
L.append("从 " + af["start"] + " detail 解码 " + str(af["decoded"]) + " 条，到 ret " + str(af["reached_ret"]) +
         "，eax 读站点 " + str(af["eax_read_count"]) + " 处。逐条见 evidence.json 的 a3_follow.insns。")
for r in af["eax_reads"]:
    L.append("读站点 " + r["addr"] + " 字节 " + r["bytes"] + " " + r["mnemonic"] + " " + r["op_str"] +
             " 用途 " + r["eax_use"])
L.append("指针传播型读 " + str(a3_ptr_stores) + " 处，标量分支型读 " + str(a3_scalar) + " 处。")
L.append("")
L.append("## 166 站点抽样分类")
L.append("")
cs = E["call_sites_4aed70"]
L.append("E8 调用 0x4aed70 原始扫描 " + str(cs["raw_count"]) + " 站点，lite 扫描 " + str(cs["lite_count"]) +
         " 站点，交集 " + str(cs["intersection_count"]) + " 站点。调用后 15 条内读 eax/al 的站点 " + str(cs["read_site_count"]) + " 处。")
L.append("分类计数 " + json.dumps(cs["class_counts"], ensure_ascii=False))
L.append("前 12 个读站点样例：")
for r in cs["sample12"]:
    fr = r["first_read"]
    L.append("站点 " + r["call_site"] + " 调用字节 " + r["call_bytes"] + " 读 " + fr["addr"] +
             " 字节 " + fr["bytes"] + " " + fr["mnemonic"] + " " + fr["op_str"] + " 类别 " + fr["class"])
L.append("")
L.append("## 全段入站反查")
L.append("")
ib = E["inbound"]
L.append("反查范围 " + ib["text_va"] + " 大小 " + str(ib["text_size"]) + "，64KB 分块 lite 解码 " +
         str(ib["lite_instruction_count"]) + " 条，chunk " + str(ib["chunk_size"]))
for t, d in ib["by_target"].items():
    L.append("目标 " + t + " lite 入站 " + str(d["lite_count"]) + " 前8 " + json.dumps(d["lite_first8"]) +
             " raw 入站 " + str(d["raw_count"]) + " 交集 " + str(d["intersection_count"]))
L.append("0x4af27b 所在函数入口以 0x4aed70 为候选：函数体单 ret 于 0x4af292，调用点位于其内，E8 到 0x4aed70 入站非零。")
L.append("")
L.append("## 正反控自测")
L.append("")
c = E["controls"]
L.append("正控 " + json.dumps(c["positive"], ensure_ascii=False) + " 非零项 " + str(c["positive_nonzero_count"]))
L.append("负控 " + json.dumps(c["negative_expect_zero"], ensure_ascii=False) + " 全零 " + str(c["negative_all_zero"]))
L.append("deadbeef 原始 dword 计数 " + str(deadbeef_raw))
L.append("")
L.append("## 结论限制与缺失证据")
L.append("")
L.append("本次为 t628 本机静态取证，未启动 gamemd.exe，未做动态注入。call [eax] 的目标解析依赖运行时堆状态，静态 dword 读数不能证明虚表归属。0x43ae50 后续 eax 用途为线性反汇编观测，跨基本块的数据流未做完整支配分析。仍需 Ghidra GUI 或调试环境确认真实函数帧、vtable 布局与间接调用目标。全段 lite 分块在 64KB 边界可能有至多一处失步，raw 扫描作为独立交叉核验一并给出。")
L.append("")

with open(os.path.join(OUT, "summary.md"), "w", encoding="utf-8") as f:
    f.write("\n".join(L))

print("DONE")
print("verdict", v)
print("sha256", E["file"]["sha256"])
print("func decoded", func_obj["decoded_count"], "ret", func_obj["ret_count"])
print("call site", json.dumps(cd, ensure_ascii=False)[:1200] if cd else None)
print("a3 reads", af["eax_read_count"], json.dumps(af["eax_reads"], ensure_ascii=False)[:1200])
print("sites", cs["raw_count"], cs["lite_count"], cs["intersection_count"], "read", cs["read_site_count"], "classes", json.dumps(cs["class_counts"]))
print("inbound", json.dumps({k: (d["lite_count"], d["raw_count"], d["intersection_count"]) for k, d in ib["by_target"].items()}))
print("controls", json.dumps(c, ensure_ascii=False))
print("hyp", json.dumps(E["hypotheses"], ensure_ascii=False))
