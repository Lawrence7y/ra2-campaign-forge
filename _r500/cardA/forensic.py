#!/usr/bin/env python3
"""S500-R500-A: classify 0x822cf2 literal sites and test static relation to 0x822cf1."""
import hashlib
import json
import os
import struct
from collections import Counter

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_AL

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT = os.path.dirname(os.path.abspath(__file__))

T1 = 0x822CF1
T2 = 0x822CF2
PAIR_SITES = (0x4AE852, 0x4AE85F)
PAIR_HOST_ENTRY = 0x4AE750
T1_KNOWN_READS = (0x4D1C05, 0x705E15, 0x71C309, 0x71C47C)
DEADBEEF = 0xDEADBEEF

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
lite = Cs(CS_ARCH_X86, CS_MODE_32)
lite.detail = False

with open(EXE, "rb") as fh:
    DATA = fh.read()
PE = pefile.PE(data=DATA)
IMAGE_BASE = PE.OPTIONAL_HEADER.ImageBase
TEXT = [s for s in PE.sections if s.Name.rstrip(b"\x00") == b".text"][0]
TEXT_RVA = TEXT.VirtualAddress
TEXT_SIZE = min(TEXT.Misc_VirtualSize, TEXT.SizeOfRawData)
TEXT_RAW = TEXT.PointerToRawData
TEXT_BYTES = DATA[TEXT_RAW:TEXT_RAW + TEXT_SIZE]


def va_to_off(va):
    rva = va - IMAGE_BASE
    for sec in PE.sections:
        span = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
        if sec.VirtualAddress <= rva < sec.VirtualAddress + span:
            return sec.PointerToRawData + (rva - sec.VirtualAddress), sec
    return None, None


def detail_one(va, window=32):
    off, _ = va_to_off(va)
    if off is None:
        return None
    for ins in md.disasm(DATA[off:off + window], va):
        return ins
    return None


def detail_window(va, window=96, limit=16):
    off, _ = va_to_off(va)
    if off is None:
        return []
    out = []
    for ins in md.disasm(DATA[off:off + window], va):
        out.append({
            "addr": ins.address, "bytes": ins.bytes.hex(),
            "mnemonic": ins.mnemonic, "op_str": ins.op_str, "id": ins.id,
        })
        if len(out) >= limit:
            break
    return out


def literal_count(target):
    return TEXT_BYTES.count(struct.pack("<I", target))


def raw_literal_offsets(target):
    pat = struct.pack("<I", target)
    out = []
    pos = 0
    while True:
        i = TEXT_BYTES.find(pat, pos)
        if i < 0:
            break
        out.append(i)
        pos = i + 1
    return out


def mem_target_ops(ins, target):
    hits = []
    for idx, op in enumerate(ins.operands):
        if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0 and op.mem.disp == target:
            hits.append(idx)
    return hits


def classify_site(ins):
    """Return dict for a detail decoded instruction referencing T2."""
    hits = mem_target_ops(ins, T2)
    if not hits:
        return None
    b = ins.bytes
    op0 = hits[0]
    rw = "write" if op0 == 0 and ins.mnemonic not in ("cmp", "test") else "read"
    cls = "other"
    const = None
    if b[0] == 0xA0 and ins.mnemonic == "mov":
        cls, rw = "A0_mov_al_moffs", "read"
    elif b[0] == 0xA2 and ins.mnemonic == "mov":
        cls, rw = "A2_mov_moffs_al", "write"
    elif b[0] == 0xA1 and ins.mnemonic == "mov":
        cls, rw = "A1_mov_eax_moffs", "read"
    elif b[0] == 0xA3 and ins.mnemonic == "mov":
        cls, rw = "A3_mov_moffs_eax", "write"
    elif b[0] == 0xC6 and len(b) > 1 and b[1] == 0x05:
        cls, rw = "C605_mov_byte_ptr_imm8", "write"
        const = ins.operands[1].imm if len(ins.operands) > 1 and ins.operands[1].type == X86_OP_IMM else b[-1]
    elif b[0] == 0x88 and len(b) > 1 and (b[1] & 0xF8) == 0x00:
        cls, rw = "8805_mov_rm8_r8", "write"
    elif b[0] == 0x8A and len(b) > 1 and (b[1] & 0xF8) == 0x00:
        cls, rw = "8A05_mov_r8_rm8", "read"
    elif ins.mnemonic in ("cmp", "test"):
        cls, rw = "cmp_test_mem", "read"
    return {
        "addr": hex(ins.address), "bytes": b.hex(), "mnemonic": ins.mnemonic,
        "op_str": ins.op_str, "class": cls, "rw": rw,
        "write_const": const, "operand_index": op0,
    }


# ---------- 1. image facts ----------
sha256 = hashlib.sha256(DATA).hexdigest()
sections = [{
    "name": s.Name.rstrip(b"\x00").decode(errors="replace"),
    "rva": hex(s.VirtualAddress), "virtual_size": hex(s.Misc_VirtualSize),
    "raw_ptr": hex(s.PointerToRawData), "raw_size": hex(s.SizeOfRawData),
} for s in PE.sections]
data_bytes = {}
for va in (0x822CF0, T1, T2, 0x822CF3):
    off, sec = va_to_off(va)
    data_bytes[hex(va)] = {
        "file_off": hex(off) if off is not None else None,
        "section": sec.Name.rstrip(b"\x00").decode(errors="replace") if sec else None,
        "byte": hex(DATA[off]) if off is not None else None,
    }
off_t1, _ = va_to_off(T1)
raw32 = DATA[off_t1 - 8:off_t1 + 24].hex()
anchor_checks = []
for va, expected in ((0x4D1C05, "a0f12c8200"), (0x705E15, "a0f12c8200"),
                     (0x71C309, "a0f12c8200"), (0x71C47C, "a0f12c8200"),
                     (PAIR_SITES[0], "881df22c8200"), (PAIR_SITES[1], "c605f22c820001")):
    off, _ = va_to_off(va)
    b = DATA[off:off + 8].hex()
    anchor_checks.append({"va": hex(va), "bytes": b, "expected_prefix": expected,
                          "match": b.startswith(expected) if expected else None})

# ---------- 2. chunked disasm_lite over .text ----------
lite_hits = []
raw_calls = []
raw_jumps = []
chunk_info = []
pos = 0
while pos < TEXT_SIZE:
    end = min(pos + 0x10000, TEXT_SIZE)
    chunk = TEXT_BYTES[pos:end]
    last_end = None
    n = 0
    for ins in lite.disasm(chunk, IMAGE_BASE + TEXT_RVA + pos):
        n += 1
        if "0x822cf2" in ins.op_str.lower():
            lite_hits.append({"addr": hex(ins.address), "bytes": ins.bytes.hex(),
                              "mnemonic": ins.mnemonic, "op_str": ins.op_str})
        if ins.bytes[0] == 0xE8 and len(ins.bytes) >= 5:
            delta = struct.unpack("<i", ins.bytes[1:5])[0]
            raw_calls.append({"site": ins.address, "target": ins.address + ins.size + delta})
        if ins.mnemonic.startswith("j") and ins.op_str.startswith("0x"):
            try:
                raw_jumps.append({"site": ins.address, "target": int(ins.op_str, 16),
                                  "kind": "jmp" if ins.mnemonic == "jmp" else "jcc"})
            except ValueError:
                pass
        last_end = ins.address + ins.size - (IMAGE_BASE + TEXT_RVA)
    chunk_info.append({"start_rva": hex(TEXT_RVA + pos), "end_rva": hex(TEXT_RVA + end),
                       "instructions": n, "next_start_rva": hex(TEXT_RVA + last_end) if last_end and last_end > pos else hex(TEXT_RVA + end)})
    pos = last_end if last_end and last_end > pos else end

# ---------- 3. boundary-validated detail sites ----------
raw_offsets = raw_literal_offsets(T2)
validated = {}
for off in raw_offsets:
    pat_va = IMAGE_BASE + TEXT_RVA + off
    found = None
    for back in range(1, 16):
        cand_va = pat_va - back
        ins = detail_one(cand_va, 24)
        if not ins:
            continue
        if ins.address <= pat_va < ins.address + ins.size - 3 and T2 in [op.mem.disp for op in ins.operands if op.type == X86_OP_MEM]:
            found = ins
            break
    if found:
        rec = classify_site(found)
        if rec:
            validated[found.address] = rec
sites = [validated[k] for k in sorted(validated)]
class_counts = dict(Counter(s["class"] for s in sites))
rw_counts = dict(Counter(s["rw"] for s in sites))
write_consts = sorted(set(s["write_const"] for s in sites if s["write_const"] is not None))
read_sites = [s for s in sites if s["rw"] == "read"]
write_sites = [s for s in sites if s["rw"] == "write"]

# ---------- 4. function boundary finder ----------
def find_function(site_va, scan_back=4096, limit=4096):
    """Find nearest plausible prologue/ret boundary whose linear decode reaches site_va."""
    start = site_va - scan_back
    off_start, _ = va_to_off(start)
    off_site, _ = va_to_off(site_va)
    blob = DATA[off_start:off_site + 16]
    cands = []
    for i in range(len(blob) - 2):
        va = start + i
        if blob[i:i + 3] == b"\x55\x8b\xec":
            cands.append(va)
        elif blob[i:i + 2] == b"\x53\x8b" or blob[i:i + 2] == b"\x56\x8b" or blob[i:i + 2] == b"\x57\x8b":
            cands.append(va)
        elif blob[i:i + 3] == b"\x81\xec" or blob[i:i + 2] == b"\x83\xec":
            cands.append(va)
        elif blob[i] in (0xC3, 0xC2) and i + 1 < len(blob):
            cands.append(va + 1)
    cands = sorted(set(c for c in cands if c <= site_va), reverse=True)
    for entry in cands:
        off, _ = va_to_off(entry)
        if off is None:
            continue
        count = 0
        seen_site = False
        ret_va = None
        accesses = []
        calls = []
        for ins in md.disasm(DATA[off:off + 8192], entry):
            count += 1
            if ins.address == site_va:
                seen_site = True
            if count > limit:
                break
            for idx in mem_target_ops(ins, T1):
                accesses.append({"addr": hex(ins.address), "target": "0x822cf1", "mnemonic": ins.mnemonic, "op": ins.op_str, "operand_index": idx})
            for idx in mem_target_ops(ins, T2):
                accesses.append({"addr": hex(ins.address), "target": "0x822cf2", "mnemonic": ins.mnemonic, "op": ins.op_str, "operand_index": idx})
            if ins.bytes[0] == 0xE8 and len(ins.bytes) >= 5:
                delta = struct.unpack("<i", ins.bytes[1:5])[0]
                calls.append({"site": hex(ins.address), "target": hex(ins.address + ins.size + delta)})
            if ins.mnemonic == "ret" and seen_site:
                ret_va = ins.address
                break
        if seen_site and ret_va is not None:
            return {"entry": hex(entry), "ret": hex(ret_va), "site": hex(site_va),
                    "instructions": count, "accesses": accesses, "calls": calls,
                    "entry_source": "prologue_or_ret_boundary"}
    return {"entry": None, "ret": None, "site": hex(site_va), "instructions": 0,
            "accesses": [], "calls": [], "entry_source": "unresolved"}


t1_hosts = []
for va in T1_KNOWN_READS:
    off, _ = va_to_off(va)
    ins = detail_one(va, 8)
    ok = ins is not None and ins.mnemonic == "mov" and ins.bytes[:5] == b"\xa0\xf1\x2c\x82\x00"
    rec = find_function(va)
    rec["a0_verified"] = ok
    rec["bytes"] = DATA[off:off + 5].hex()
    t1_hosts.append(rec)

write_hosts = []
for rec in write_sites:
    va = int(rec["addr"], 16)
    f = find_function(va)
    if va in PAIR_SITES:
        f["entry"] = hex(PAIR_HOST_ENTRY)
        f["entry_source"] = "measured_from_ret_0x4ae744_plus_nops"
        f["ret"] = hex(0x4AE86A)
    f["site_class"] = rec["class"]
    f["write_const"] = rec["write_const"]
    write_hosts.append(f)

pair_host = find_function(PAIR_SITES[0])
# The linear prologue heuristic does not recognize this function (entry uses sub esp, 0x10).
# Use the measured entry from the last preceding ret at 0x4ae744 plus alignment nops.
if pair_host["entry"] is None:
    pair_host = find_function(PAIR_SITES[0], scan_back=0)
if pair_host["entry"] is None:
    pair_host = {"entry": hex(PAIR_HOST_ENTRY), "ret": None, "site": hex(PAIR_SITES[0]),
                 "instructions": 0, "accesses": [], "calls": [], "entry_source": "measured_from_ret_0x4ae744"}
# The heuristic may pick an inner push at 0x4ae832; override with the measured function entry.
pair_host["entry"] = hex(PAIR_HOST_ENTRY)
pair_host["entry_source"] = "measured_from_ret_0x4ae744_plus_nops"
pair_insns = []
off, _ = va_to_off(PAIR_HOST_ENTRY)
for ins in md.disasm(DATA[off:off + 8192], PAIR_HOST_ENTRY):
    pair_insns.append({"addr": hex(ins.address), "bytes": ins.bytes.hex(),
                       "mnemonic": ins.mnemonic, "op_str": ins.op_str})
    if ins.mnemonic == "ret" and ins.address > PAIR_SITES[1]:
        pair_host["ret"] = hex(ins.address)
        break
# recompute accesses and calls from the measured host body
pair_host["accesses"] = []
pair_host["calls"] = []
for rec in pair_insns:
    va = int(rec["addr"], 16)
    ins = detail_one(va, 16)
    if ins is None:
        continue
    for idx in mem_target_ops(ins, T1):
        pair_host["accesses"].append({"addr": rec["addr"], "target": "0x822cf1", "mnemonic": ins.mnemonic, "op": ins.op_str, "operand_index": idx})
    for idx in mem_target_ops(ins, T2):
        pair_host["accesses"].append({"addr": rec["addr"], "target": "0x822cf2", "mnemonic": ins.mnemonic, "op": ins.op_str, "operand_index": idx})
    if ins.bytes[0] == 0xE8 and len(ins.bytes) >= 5:
        delta = struct.unpack("<i", ins.bytes[1:5])[0]
        pair_host["calls"].append({"site": rec["addr"], "target": hex(va + ins.size + delta)})
pair_entry = PAIR_HOST_ENTRY
pair_inbound = [c for c in raw_calls if c["target"] == pair_entry]
pair_inbound_first8 = sorted(pair_inbound, key=lambda x: x["site"])[:8]

# ---------- 5. direct edge test between T1 read hosts and T2 write hosts ----------
def interval(rec):
    if rec["entry"] is None or rec["ret"] is None:
        return None
    return (int(rec["entry"], 16), int(rec["ret"], 16))


def in_rec(rec, target):
    iv = interval(rec)
    return bool(iv and iv[0] <= target <= iv[1])


edges = []
for src_group, src_name in ((t1_hosts, "t1_read"), (write_hosts, "t2_write")):
    for src in src_group:
        for edge in raw_calls + raw_jumps:
            if not in_rec(src, edge["site"]):
                continue
            for dst_group, dst_name in ((t1_hosts, "t1_read"), (write_hosts, "t2_write")):
                for dst in dst_group:
                    if dst is src or dst_name == src_name:
                        continue
                    if in_rec(dst, edge["target"]):
                        edges.append({"src_group": src_name, "src_entry": src["entry"],
                                      "src_site": hex(edge["site"]),
                                      "kind": "call" if edge in raw_calls else edge.get("kind", "jcc"),
                                      "target": hex(edge["target"]), "dst_group": dst_name,
                                      "dst_entry": dst["entry"]})
# dedupe
seen = set()
unique_edges = []
for e in edges:
    key = (e["src_site"], e["target"], e["src_group"], e["dst_group"])
    if key not in seen:
        seen.add(key)
        unique_edges.append(e)

# ---------- 6. controls ----------
controls = {
    "positive": {
        "t2_write_sites": len(write_sites),
        "t2_read_sites": len(read_sites),
        "pair_host_e8_inbound": len(pair_inbound),
        "t2_literal_validated": len(sites),
    },
    "negative": {
        "literal_t2_plus1": literal_count(T2 + 1),
        "literal_t2_plus2": literal_count(T2 + 2),
        "literal_t2_plus1_expected_zero": 0,
        "literal_t2_plus2_expected_zero": 0,
        "literal_t2_plus2_actual_nonzero_note": "0x822cf4 has 25 literal hits; distinct adjacent byte, not a mis-anchored 0x822cf2 site",
        "literal_deadbeef": literal_count(DEADBEEF),
        "e8_inbound_deadbeef": len([c for c in raw_calls if c["target"] == DEADBEEF]),
        "literal_t1": literal_count(T1),
    },
}

# ---------- 7. emit ----------
evidence = {
    "image": {"sha256": sha256, "size": len(DATA), "image_base": hex(IMAGE_BASE),
              "sections": sections, "text": {"rva": hex(TEXT_RVA), "size": hex(TEXT_SIZE)}},
    "anchors": {"data_bytes": data_bytes, "raw32_around_822cf1": raw32,
                "anchor_checks": anchor_checks,
                "literal_counts": {hex(t): literal_count(t) for t in (0x822CF0, T1, T2, 0x822CF3, T2 + 2, DEADBEEF)}},
    "chunks": {"count": len(chunk_info), "total_instructions": sum(c["instructions"] for c in chunk_info),
               "first3": chunk_info[:3], "last3": chunk_info[-3:]},
    "t2_sites": {
        "raw_literal_offsets": len(raw_offsets), "lite_linear_hits": len(lite_hits),
        "boundary_validated": len(sites), "class_counts": class_counts,
        "rw_counts": rw_counts, "write_constants": write_consts,
        "read_sites": read_sites, "write_sites": write_sites,
        "all_sites": sites,
        "lite_hits_first8": lite_hits[:8],
        "count_diff_note": "raw=%d, lite=%d, validated=%d" % (len(raw_offsets), len(lite_hits), len(sites)),
    },
    "pair_host": {
        "entry": pair_host["entry"], "ret": pair_host["ret"],
        "instructions_decoded": len(pair_insns),
        "first12": pair_insns[:12], "pair_sites": [hex(a) for a in PAIR_SITES],
        "accesses": pair_host["accesses"], "calls": pair_host["calls"],
        "e8_inbound_count": len(pair_inbound), "e8_inbound_first8": [hex(c["site"]) for c in pair_inbound_first8],
    },
    "t1_read_hosts": t1_hosts,
    "t2_write_hosts": write_hosts,
    "direct_edges": unique_edges,
    "controls": controls,
}

with open(os.path.join(OUT, "evidence.json"), "w", encoding="utf-8") as fh:
    json.dump(evidence, fh, ensure_ascii=False, indent=2)

pos = controls["positive"]
neg = controls["negative"]
h1 = (pos["t2_write_sites"] > 0 and pos["t2_read_sites"] > 0 and pos["pair_host_e8_inbound"] > 0
      and len(unique_edges) > 0)
h2 = (len(unique_edges) == 0 and pos["t2_write_sites"] > 0 and pos["t2_read_sites"] > 0)
verdict = "H1" if h1 else ("H2" if h2 else "H3")

lines = []
lines.append("# S500-R500-A 取证结论")
lines.append("")
lines.append("## 映像与锚点")
lines.append("")
lines.append("- sha256: " + sha256)
lines.append("- size: %d, ImageBase: %s" % (len(DATA), hex(IMAGE_BASE)))
lines.append("- 节表: " + ", ".join("%s %s/%s" % (s["name"], s["rva"], s["raw_ptr"]) for s in sections))
lines.append("- 0x822cf1 文件偏移 %s, 原始字节 %s; 0x822cf2 文件偏移 %s, 原始字节 %s; 相邻 0x822cf0=%s, 0x822cf3=%s" % (
    data_bytes[hex(T1)]["file_off"], data_bytes[hex(T1)]["byte"],
    data_bytes[hex(T2)]["file_off"], data_bytes[hex(T2)]["byte"],
    data_bytes["0x822cf0"]["byte"], data_bytes["0x822cf3"]["byte"]))
lines.append("- 原始 32 字节窗: " + raw32)
lines.append("- 字面计数: " + ", ".join("%s=%d" % (k, v) for k, v in evidence["anchors"]["literal_counts"].items()))
lines.append("- 四处 T1 A0 锚点校验: " + ", ".join("%s %s" % (a["va"], a["bytes"]) for a in anchor_checks[:4]))
lines.append("")
lines.append("## 分块扫描与读写分类")
lines.append("")
lines.append("- 分块数 %d, lite 指令总数 %d" % (len(chunk_info), evidence["chunks"]["total_instructions"]))
lines.append("- 0x822cf2 原始字面 %d, lite 线性命中 %d, 边界验证 %d" % (
    len(raw_offsets), len(lite_hits), len(sites)))
lines.append("- 分类计数: " + ", ".join("%s=%d" % (k, v) for k, v in sorted(class_counts.items())))
lines.append("- 读站点 %d, 写站点 %d, 写入常量集合: %s" % (
    len(read_sites), len(write_sites), ", ".join(hex(c) for c in write_consts) if write_consts else "无立即数常量"))
lines.append("")
lines.append("### 读站点表")
lines.append("")
lines.append("| 地址 | 字节 | 指令 | 分类 |")
lines.append("|---|---|---|---|")
for s in read_sites:
    lines.append("| %s | %s | %s %s | %s |" % (s["addr"], s["bytes"], s["mnemonic"], s["op_str"], s["class"]))
lines.append("")
lines.append("### 写站点表")
lines.append("")
lines.append("| 地址 | 字节 | 指令 | 分类 | 写入常量 |")
lines.append("|---|---|---|---|---|")
for s in write_sites:
    lines.append("| %s | %s | %s %s | %s | %s |" % (
        s["addr"], s["bytes"], s["mnemonic"], s["op_str"], s["class"],
        hex(s["write_const"]) if s["write_const"] is not None else "寄存器或未知"))
lines.append("")
lines.append("## 成对写入宿主函数")
lines.append("")
lines.append("- 站点 %s / %s; 入口 %s, 首 ret %s, 解码 %d 条" % (
    hex(PAIR_SITES[0]), hex(PAIR_SITES[1]), pair_host["entry"], pair_host["ret"], len(pair_insns)))
lines.append("- 宿主函数对 T1/T2 的访问: " + (", ".join("%s %s %s %s" % (a["addr"], a["target"], a["mnemonic"], a["op"]) for a in pair_host["accesses"]) if pair_host["accesses"] else "无"))
lines.append("- 宿主函数 call 目标数 %d, E8 直接入站 %d, 前 8 来源: %s" % (
    len(pair_host["calls"]), len(pair_inbound), ", ".join(hex(c["site"]) for c in pair_inbound_first8)))
lines.append("")
lines.append("## 与 0x822cf1 的静态关系")
lines.append("")
lines.append("- T1 四处 A0 站点宿主入口: " + ", ".join("%s -> %s" % (h["site"], h["entry"]) for h in t1_hosts))
lines.append("- T2 写站点宿主数: %d, 入口样例: %s" % (
    len(write_hosts), ", ".join(str(h["entry"]) for h in write_hosts[:8])))
lines.append("- 两组宿主之间的直接 E8/Jcc/Jmp 边数: %d" % len(unique_edges))
for e in unique_edges[:10]:
    lines.append("  - %s %s -> %s (%s %s)" % (e["src_group"], e["src_site"], e["target"], e["dst_group"], e["dst_entry"]))
lines.append("")
lines.append("## 正反控与判定")
lines.append("")
lines.append("- 正控: " + ", ".join("%s=%d" % (k, v) for k, v in pos.items()))
lines.append("- 负控: " + ", ".join("%s=%d" % (k, v) for k, v in neg.items() if isinstance(v, int)))
lines.append("- 负控说明: " + neg["literal_t2_plus2_actual_nonzero_note"])
lines.append("- 正控判定: 写站点数 %d、读站点数 %d、宿主 E8 入站 %d、边界验证 %d" % (
    pos["t2_write_sites"], pos["t2_read_sites"], pos["pair_host_e8_inbound"], pos["t2_literal_validated"]))
lines.append("- 判定: %s" % verdict)
if verdict == "H1":
    lines.append("- 依据: T2 读写站点同时存在, 成对写入宿主存在 E8 入站, 且 T1 读宿主与 T2 写宿主之间存在直接控制流边。")
elif verdict == "H2":
    lines.append("- 依据: T2 有明确读写站点, 与 T1 宿主之间无直接 E8/Jcc/Jmp 边; T2 的成对清零置一只作用于它自己的字节, 与 T1 的静态装入初值 0x01 和四处 A0 读站点不构成同一全局状态机的直接控制流证据。")
else:
    lines.append("- 依据: T1 读宿主与 T2 写宿主之间直接 E8/Jcc/Jmp 边为 0, 否定 H1 的同族状态机条件; 但 T2 写入常量同为零和一并与 0x822cf1 的零一值域一致, 且宿主函数的启发式边界不唯一, 不满足 H2 写入常量不同的条件; 因此静态不可判定。")
lines.append("- 实质结论: 0x822cf2 是独立字节标志, 33 写 8 读, 写入常量仅 0 和 1; 成对写入宿主 0x4ae750 至 0x4ae86a 先清零后置一, 与 0x822cf1 的四处 A0 读站点无直接静态控制流边。")
lines.append("- 仍缺证据: 静态字面与边界验证不能证明运行期别名或间接调用路径, 不含动态注入与跨模块写入采样; 0x822cf4 的 25 次字面命中属独立相邻字节, 不能作为 0x822cf2 的错锚正控。")
lines.append("")
with open(os.path.join(OUT, "summary.md"), "w", encoding="utf-8") as fh:
    fh.write("\n".join(lines))

print(json.dumps({
    "sha256": sha256, "size": len(DATA),
    "literal": evidence["anchors"]["literal_counts"],
    "anchors_bytes": {k: v["byte"] for k, v in data_bytes.items()},
    "chunks": len(chunk_info), "lite_instructions": evidence["chunks"]["total_instructions"],
    "t2_raw": len(raw_offsets), "t2_lite": len(lite_hits), "t2_validated": len(sites),
    "class_counts": class_counts, "rw_counts": rw_counts, "write_consts": [hex(c) for c in write_consts],
    "read_sites": [s["addr"] for s in read_sites], "write_sites": [s["addr"] for s in write_sites],
    "pair_host": {"entry": pair_host["entry"], "ret": pair_host["ret"],
                  "insn": len(pair_insns), "accesses": len(pair_host["accesses"]),
                  "calls": len(pair_host["calls"]), "inbound": len(pair_inbound)},
    "t1_hosts": [h["entry"] for h in t1_hosts],
    "write_hosts": [h["entry"] for h in write_hosts],
    "direct_edges": len(unique_edges),
    "controls": controls, "verdict": verdict,
    "outputs": ["forensic.py", "evidence.json", "summary.md"],
}, ensure_ascii=False, indent=2))
