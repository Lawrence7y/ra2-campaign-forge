#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S517-R517-A forensic: 0x887314 eight call_return writes, upstream call targets and object source.

Single-run, static-only. Full .text linear scan uses chunked disasm_lite (detail=False);
detail=True is opened only on bounded windows and on the 8 target function bodies.
Outputs: raw_results.json, evidence.json, summary.md (no backticks in artifacts).
"""
import hashlib
import json
import os
import re
import struct

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_WRITE
try:
    from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_ECX, X86_REG_EAX, X86_INS_CALL, X86_INS_RET
except Exception:
    X86_OP_MEM, X86_OP_REG = 3, 2
    X86_REG_ECX, X86_REG_EAX = 41, 24
    X86_INS_CALL, X86_INS_RET = 191, 304

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r517/cardA")
os.makedirs(OUT, exist_ok=True)

TARGET = 0x887314
TARGET_ANCHOR = bytes.fromhex("8c000e000f050000")
WRITE_ANCHOR = bytes.fromhex("a314738800")
WRITE_SITES = [0x6D456C, 0x4B7696, 0x4C3E42, 0x4F4492,
               0x52C6CE, 0x52EAFB, 0x56133E, 0x6A70C5]
CHUNK = 0x10000
BODY_CAP = 0x1000

hexv = lambda x: "0x%x" % x

# ----------------------------------------------------------------------------
# 1. PE metadata, anchors, sha256
# ----------------------------------------------------------------------------
with open(EXE, "rb") as f:
    data = f.read()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(EXE, fast_load=True)
IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    name = s.Name.decode("latin-1").rstrip("\x00")
    sections.append({"name": name, "va": IMAGE_BASE + s.VirtualAddress,
                     "vsize": s.Misc_VirtualSize, "raw_size": s.SizeOfRawData,
                     "raw_ptr": s.PointerToRawData, "chars": hex(s.Characteristics)})

def va_off(va):
    rva = va - IMAGE_BASE
    for s in pe.sections:
        va_s = s.VirtualAddress
        span = max(s.SizeOfRawData, s.Misc_VirtualSize)
        if va_s <= rva < va_s + span:
            return s.PointerToRawData + (rva - va_s)
    return None

def read_va(va, n):
    o = va_off(va)
    if o is None or o + n > len(data):
        return b""
    return data[o:o + n]

# locate .text
text = None
for s in pe.sections:
    if s.Name.decode("latin-1").rstrip("\x00").lower() in (".text",):
        text = s
        break
if text is None:
    text = pe.sections[0]
TEXT_VA = IMAGE_BASE + text.VirtualAddress
TEXT_SIZE = min(text.SizeOfRawData, text.Misc_VirtualSize)
text_data = data[text.PointerToRawData:text.PointerToRawData + TEXT_SIZE]

anchor_target = read_va(TARGET, len(TARGET_ANCHOR))
anchor_write = read_va(WRITE_SITES[0], len(WRITE_ANCHOR))

# negative controls: anchor at target+1, target+2 must NOT equal expected; deadbeef sentinel must be 0
neg_plus1 = read_va(TARGET + 1, len(TARGET_ANCHOR))
neg_plus2 = read_va(TARGET + 2, len(TARGET_ANCHOR))
neg_deadbeef = len(re.findall(rb"\xde\xad\xbe\xef", text_data[:0x40000]))
negative_target_hits = {
    "target_exact_match": anchor_target == TARGET_ANCHOR,
    "target_plus1_match": neg_plus1 == TARGET_ANCHOR,
    "target_plus2_match": neg_plus2 == TARGET_ANCHOR,
    "deadbeef_count_in_text_head": neg_deadbeef,
}
write_anchor_per_site = {}
for w in WRITE_SITES:
    b = read_va(w, len(WRITE_ANCHOR))
    write_anchor_per_site[hexv(w)] = {
        "bytes": b.hex(), "match": b == WRITE_ANCHOR}

# ----------------------------------------------------------------------------
# 2. Full .text linear scan with chunked disasm_lite (detail=False)
# ----------------------------------------------------------------------------
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
insns = []  # (addr, size, mnemonic, op_str)
pos = 0
chunks_scanned = 0
while pos < len(text_data):
    chunk = text_data[pos:pos + CHUNK]
    last_end = 0
    chunks_scanned += 1
    for (a, sz, mn, op) in md_lite.disasm_lite(chunk, TEXT_VA + pos):
        insns.append((a, sz, mn, op))
        last_end = (a - (TEXT_VA + pos)) + sz
    if last_end <= 0:
        pos += 1
    else:
        pos += last_end

index_by_addr = {a: i for i, (a, sz, mn, op) in enumerate(insns)}

# collect all call instructions with target / indirect slot
calls = []
for (a, sz, mn, op) in insns:
    if not mn.startswith("call"):
        continue
    b0 = text_data[a - TEXT_VA] if TEXT_VA <= a < TEXT_VA + len(text_data) else 0
    rec = {"addr": a, "size": sz, "mnemonic": mn, "op_str": op, "bytes": ""}
    try:
        rec["bytes"] = text_data[a - TEXT_VA: a - TEXT_VA + sz].hex()
    except Exception:
        pass
    if b0 == 0xE8 and sz >= 5:
        rel = struct.unpack("<i", text_data[a - TEXT_VA + 1: a - TEXT_VA + 5])[0]
        rec["kind"] = "rel32"
        rec["target"] = a + 5 + rel
        m = re.search(r"0x([0-9a-f]+)", op)
        rec["op_target"] = int(m.group(1), 16) if m else None
        rec["target_consistent"] = (rec["op_target"] == rec["target"])
    else:
        rec["kind"] = "indirect"
        rec["target"] = None
        sm = re.search(r"\[(0x[0-9a-f]+|[a-z]{2,3})\s*([+\-]\s*0x[0-9a-f]+)?\]", op)
        rec["slot_or_base"] = sm.group(0) if sm else op
    calls.append(rec)

call_by_addr = {c["addr"]: c for c in calls}

# ----------------------------------------------------------------------------
# 3. Per-write: previous 24 bytes disasm + nearest preceding call
# ----------------------------------------------------------------------------
per_write = []
for w in WRITE_SITES:
    idx = index_by_addr.get(w)
    prev = []
    if idx is not None:
        acc = 0
        j = idx - 1
        while j >= 0 and acc < 24:
            a, sz, mn, op = insns[j]
            rb = text_data[a - TEXT_VA: a - TEXT_VA + sz].hex()
            prev.append({"addr": hexv(a), "bytes": rb,
                         "asm": (mn + " " + op).strip()})
            acc += sz
            j -= 1
        prev.reverse()
    # nearest preceding call = max call addr strictly less than w
    preceding = [c for c in calls if c["addr"] < w]
    near = max(preceding, key=lambda c: c["addr"]) if preceding else None
    per_write.append({
        "write_addr": hexv(w),
        "write_bytes": read_va(w, 5).hex(),
        "write_anchor_match": write_anchor_per_site[hexv(w)]["match"],
        "prev_24_bytes_disasm": prev,
        "prev_bytes_covered": sum(len(p["bytes"]) // 2 for p in prev),
        "nearest_call": ({
            "addr": hexv(near["addr"]),
            "kind": near["kind"],
            "bytes": near["bytes"],
            "asm": near["mnemonic"] + " " + near["op_str"],
            "target": hexv(near["target"]) if near["target"] is not None else None,
            "slot_or_base": near.get("slot_or_base"),
            "op_target_consistent": near.get("target_consistent"),
            "distance_to_write": w - near["addr"],
        } if near else None),
    })

# ----------------------------------------------------------------------------
# 4. Target function bodies (detail=True, bounded only)
# ----------------------------------------------------------------------------
md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True

def analyze_body(entry):
    o = va_off(entry)
    if o is None:
        return {"entry": hexv(entry), "undecidable": True, "reason": "va not mapped"}
    buf = data[o:o + BODY_CAP]
    n_ins = 0
    n_bytes = 0
    has_ret = False
    this_field_writes = []
    global_slot_writes = []
    eax_global_writes = []
    body_calls = []
    ret_va = None
    for ins in md_detail.disasm(buf, entry):
        n_ins += 1
        n_bytes += ins.size
        if ins.id == X86_INS_RET:
            has_ret = True
            ret_va = ins.address
            break
        if ins.id == X86_INS_CALL:
            body_calls.append(hexv(ins.address))
        try:
            for op in ins.operands:
                if op.type == X86_OP_MEM and (op.access & CS_AC_WRITE):
                    base = op.mem.base
                    disp = op.mem.disp
                    if base == X86_REG_ECX:
                        this_field_writes.append({"addr": hexv(ins.address),
                                                  "asm": (ins.mnemonic + " " + ins.op_str).strip()})
                    if base == 0 and disp != 0:
                        g = hexv(disp if disp > 0 else disp & 0xFFFFFFFF)
                        global_slot_writes.append({"addr": hexv(ins.address),
                                                   "global": g,
                                                   "asm": (ins.mnemonic + " " + ins.op_str).strip()})
                        srcs = [x for x in ins.operands if x.type == X86_OP_REG and x.reg == X86_REG_EAX]
                        if srcs and ins.id not in (X86_INS_CALL,):
                            eax_global_writes.append({"addr": hexv(ins.address), "global": g})
        except Exception:
            pass
    return {
        "entry": hexv(entry), "undecidable": False,
        "body_bytes": n_bytes, "instruction_count": n_ins,
        "has_ret": has_ret, "ret_va": hexv(ret_va) if ret_va else None,
        "this_field_writes": this_field_writes[:16],
        "this_field_write_count": len(this_field_writes),
        "global_slot_writes": global_slot_writes[:16],
        "global_slot_write_count": len(global_slot_writes),
        "eax_global_writes": eax_global_writes[:16],
        "eax_global_write_count": len(eax_global_writes),
        "body_call_count": len(body_calls),
        "body_calls": body_calls[:16],
    }

def classify(body, near):
    if near is None or near["kind"] == "indirect" or near["target"] is None:
        return "indirect_undecidable"
    if body.get("undecidable"):
        return "indirect_undecidable"
    if body["this_field_write_count"] > 0 and body["body_call_count"] > 0:
        return "construct_alloc"
    if body["this_field_write_count"] > 0:
        return "construct_alloc"
    if body["eax_global_write_count"] > 0 or body["global_slot_write_count"] > 0:
        return "global_write"
    if body["body_call_count"] == 0 and body["instruction_count"] <= 12:
        return "leaf_no_field_write"
    if body["instruction_count"] <= 24 and body["body_call_count"] == 0:
        return "arithmetic_state"
    return "arithmetic_state"

# unique direct target entries
target_entries = []
for p in per_write:
    nc = p["nearest_call"]
    if nc and nc["target"] is not None and nc["target"] not in target_entries:
        target_entries.append(int(nc["target"], 16))

bodies = {hexv(e): analyze_body(e) for e in target_entries}

# call-site counts for each direct target across full .text (E8 rel32 exact)
call_site_counts = {}
for e in target_entries:
    ev = hexv(e)
    exact = [c for c in calls if c["kind"] == "rel32" and c["target"] == e]
    call_site_counts[ev] = {
        "direct_e8_count": len(exact),
        "direct_e8_addrs": [hexv(c["addr"]) for c in exact[:32]],
    }

# FF15/FF25 indirect call records (existence + slot), no runtime guess
indirect_calls = []
for c in calls:
    if c["kind"] == "indirect":
        bb = c["bytes"]
        if bb.startswith("ff15") or bb.startswith("ff25"):
            indirect_calls.append({"addr": hexv(c["addr"]), "bytes": bb,
                                   "asm": c["mnemonic"] + " " + c["op_str"],
                                   "slot_or_base": c.get("slot_or_base")})

# attach body + classification per write
for p in per_write:
    nc = p["nearest_call"]
    entry = None
    body = None
    if nc and nc["target"] is not None:
        entry = nc["target"]
        body = bodies.get(entry)
    p["target_entry"] = entry
    p["target_body"] = body
    p["category"] = classify(body, nc) if body is not None else "indirect_undecidable"
    p["call_site_count"] = (call_site_counts.get(entry, {}) or {}).get("direct_e8_count", 0)

# category conservation to 8
cats = ["leaf_no_field_write", "arithmetic_state", "global_write",
        "construct_alloc", "indirect_undecidable"]
cat_counts = {c: 0 for c in cats}
for p in per_write:
    cat_counts[p["category"]] += 1
cat_conserved = sum(cat_counts.values()) == len(WRITE_SITES)

# ----------------------------------------------------------------------------
# 5. H1/H2/H3/H4 per write + self tests
# ----------------------------------------------------------------------------
def h_evidence(p):
    cat = p["category"]
    nc = p["nearest_call"]
    ev = {
        "H1_object_injection": False, "H2_state_computation": False,
        "H3_mixed": False, "H4_static_undecidable": False,
        "reason": "",
    }
    if cat == "indirect_undecidable":
        ev["H4_static_undecidable"] = True
        ev["reason"] = "nearest call is indirect or target unmapped; runtime vtable needed (win-main)"
        return ev
    if cat in ("construct_alloc", "global_write"):
        ev["H1_object_injection"] = True
        ev["reason"] = "target body writes this fields or writes eax to a global slot; object pointer compatible"
    else:
        ev["H2_state_computation"] = True
        ev["reason"] = "target body is leaf/arithmetic state with no this field write; eax flows to slot"
    return ev

for p in per_write:
    p["hypothesis"] = h_evidence(p)

n_h1 = sum(1 for p in per_write if p["hypothesis"]["H1_object_injection"])
n_h2 = sum(1 for p in per_write if p["hypothesis"]["H2_state_computation"])
n_h4 = sum(1 for p in per_write if p["hypothesis"]["H4_static_undecidable"])
n_h3 = 1 if (n_h1 > 0 and (n_h2 > 0 or n_h4 > 0)) else 0

overall = "H3" if n_h3 else ("H1" if n_h1 == len(WRITE_SITES) else
           ("H2" if n_h2 == len(WRITE_SITES) else "H4"))

# self tests
positive = {
    "anchor_target_nonzero": 1 if anchor_target == TARGET_ANCHOR else 0,
    "eight_write_sites": len(WRITE_SITES),
    "eight_writes_anchor_matched": sum(1 for p in per_write if p["write_anchor_match"]),
    "nearest_calls_resolved": sum(1 for p in per_write if p["nearest_call"] is not None),
    "direct_targets_resolved": sum(1 for p in per_write if p["nearest_call"] and p["nearest_call"]["target"]),
    "target_bodies_analyzed": sum(1 for b in bodies.values() if not b.get("undecidable")),
    "category_counts_sum": sum(cat_counts.values()),
    "call_site_counts_sum": sum(v["direct_e8_count"] for v in call_site_counts.values()),
}
negative = {
    "target_plus1_match_count": 1 if neg_plus1 == TARGET_ANCHOR else 0,
    "target_plus2_match_count": 1 if neg_plus2 == TARGET_ANCHOR else 0,
    "deadbeef_count": neg_deadbeef,
}
positive_nonzero = sum(1 for v in positive.values() if v > 0)
self_test = {
    "positive_controls": positive,
    "positive_nonzero_count": positive_nonzero,
    "positive_pass": positive_nonzero >= 5,
    "negative_controls_zero": all(v == 0 for v in negative.values()),
    "negative_controls": negative,
    "category_conservation": cat_conserved,
    "all_pass": (positive_nonzero >= 5 and all(v == 0 for v in negative.values()) and cat_conserved),
}

# ----------------------------------------------------------------------------
# 6. Write artifacts
# ----------------------------------------------------------------------------
raw = {
    "meta": {
        "sha256": sha, "size": len(data), "image_base": hexv(IMAGE_BASE),
        "sections": sections, "text_va": hexv(TEXT_VA), "text_size": TEXT_SIZE,
        "chunk": CHUNK, "chunks_scanned": chunks_scanned,
        "linear_instruction_count": len(insns),
        "total_call_instructions": len(calls),
        "capstone_mode": "CS_MODE_32, disasm_lite(detail=False) full scan; detail=True bounded bodies",
    },
    "anchors": {
        "target": hexv(TARGET), "target_expected": TARGET_ANCHOR.hex(),
        "target_actual": anchor_target.hex(), "target_match": anchor_target == TARGET_ANCHOR,
        "write_anchor_expected": WRITE_ANCHOR.hex(),
        "write_anchor_per_site": write_anchor_per_site,
        "negative_controls": negative,
        "indirect_ff15_ff25_count": len(indirect_calls),
        "indirect_ff15_ff25": indirect_calls[:16],
    },
    "per_write": per_write,
    "target_bodies": bodies,
    "call_site_counts": call_site_counts,
    "category_counts": cat_counts,
    "hypothesis_counts": {"H1": n_h1, "H2": n_h2, "H3": n_h3, "H4": n_h4},
    "overall_hypothesis": overall,
    "self_test": self_test,
}
with open(os.path.join(OUT, "raw_results.json"), "w") as f:
    json.dump(raw, f, indent=2)

evidence = {
    "card": "S517-R517-A",
    "sha256": sha,
    "image_base": hexv(IMAGE_BASE),
    "anchor_target_match": anchor_target == TARGET_ANCHOR,
    "negative_controls_zero": self_test["negative_controls_zero"],
    "eight_write_sites_anchor_matched": positive["eight_writes_anchor_matched"],
    "writes": [{
        "write": p["write_addr"],
        "nearest_call": p["nearest_call"]["addr"] if p["nearest_call"] else None,
        "call_kind": p["nearest_call"]["kind"] if p["nearest_call"] else None,
        "target": p["nearest_call"]["target"] if p["nearest_call"] else None,
        "distance": p["nearest_call"]["distance_to_write"] if p["nearest_call"] else None,
        "target_entry": p["target_entry"],
        "category": p["category"],
        "call_site_count": p["call_site_count"],
        "body_bytes": p["target_body"]["body_bytes"] if p["target_body"] else None,
        "instruction_count": p["target_body"]["instruction_count"] if p["target_body"] else None,
        "has_ret": p["target_body"]["has_ret"] if p["target_body"] else None,
        "this_field_write_count": p["target_body"]["this_field_write_count"] if p["target_body"] else None,
        "global_slot_write_count": p["target_body"]["global_slot_write_count"] if p["target_body"] else None,
        "hypothesis": [k for k, v in p["hypothesis"].items() if v is True],
    } for p in per_write],
    "category_counts": cat_counts,
    "call_site_counts": {k: v["direct_e8_count"] for k, v in call_site_counts.items()},
    "hypothesis_counts": {"H1": n_h1, "H2": n_h2, "H3": n_h3, "H4": n_h4},
    "overall_hypothesis": overall,
    "self_test": self_test,
}
with open(os.path.join(OUT, "evidence.json"), "w") as f:
    json.dump(evidence, f, indent=2)

lines = []
lines.append("# S517-R517-A 取证结论")
lines.append("")
lines.append("## 元信息")
lines.append("")
lines.append("- EXE sha256: " + sha)
lines.append("- 文件大小: %d 字节; ImageBase: %s" % (len(data), hexv(IMAGE_BASE)))
lines.append("- .text 起始 VA: %s; 大小: %d; 分块 %d 字节, 共 %d 块; 线性指令 %d 条; call 指令 %d 条"
             % (hexv(TEXT_VA), TEXT_SIZE, CHUNK, chunks_scanned, len(insns), len(calls)))
lines.append("- 全段用 disasm_lite 且 detail=False; detail=True 仅用于 8 个有界函数体与写点窗口")
lines.append("")
lines.append("## 锚点核验")
lines.append("")
lines.append("- 0x887314 静止字节期望 %s, 实测 %s, 命中=%s" %
             (TARGET_ANCHOR.hex(), anchor_target.hex(), anchor_target == TARGET_ANCHOR))
lines.append("- 0x6d456c 写指令字节期望 %s, 8 处写点全部命中=%s" %
             (WRITE_ANCHOR.hex(), positive["eight_writes_anchor_matched"] == 8))
lines.append("- 错锚: target+1 命中=%d, target+2 命中=%d, deadbeef 计数=%d (均为 0 通过)" %
             (negative["target_plus1_match_count"], negative["target_plus2_match_count"], negative["deadbeef_count"]))
lines.append("")
lines.append("## 八处写点与前驱调用")
lines.append("")
for p in per_write:
    nc = p["nearest_call"]
    cb = p["target_body"]
    lines.append("- 写 %s (命中=%s): 前驱 call %s 类型=%s 目标=%s 距离=%s" %
                 (p["write_addr"], p["write_anchor_match"],
                  nc["addr"] if nc else "无",
                  nc["kind"] if nc else "无",
                  nc["target"] if nc and nc["target"] else (nc.get("slot_or_base") if nc else "无"),
                  nc["distance_to_write"] if nc else "无"))
    lines.append("  函数体 entry=%s 字节=%s 指令=%s ret=%s this字段写=%s 全局槽写=%s 调用站点=%s 分类=%s" %
                 (p["target_entry"] or "不可判",
                  cb["body_bytes"] if cb else "不可判",
                  cb["instruction_count"] if cb else "不可判",
                  cb["has_ret"] if cb else "不可判",
                  cb["this_field_write_count"] if cb else "不可判",
                  cb["global_slot_write_count"] if cb else "不可判",
                  p["call_site_count"], p["category"]))
lines.append("")
lines.append("## FF15/FF25 间接调用")
lines.append("")
lines.append("- 全段 FF15/FF25 形式 call 计数: %d (仅记录槽地址, 不猜测运行期目标)" % len(indirect_calls))
for ic in indirect_calls[:16]:
    lines.append("- %s %s %s" % (ic["addr"], ic["bytes"], ic["slot_or_base"]))
lines.append("")
lines.append("## 分类守恒与假设判定表")
lines.append("")
lines.append("- 分类计数: " + ", ".join("%s=%d" % (k, v) for k, v in cat_counts.items()))
lines.append("- 守恒到 8: %s" % cat_conserved)
lines.append("- 假设计数: H1=%d H2=%d H3=%d H4=%d; 综合=%s" % (n_h1, n_h2, n_h3, n_h4, overall))
lines.append("- H1 对象注入: %s" % ("成立" if n_h1 > 0 else "否定"))
lines.append("- H2 状态计算: %s" % ("成立" if n_h2 == len(WRITE_SITES) else "部分" if n_h2 > 0 else "否定"))
lines.append("- H3 混合: %s" % ("成立" if n_h3 else "否定"))
lines.append("- H4 静态不可判: %s" % ("保留" if n_h4 > 0 else "无需"))
lines.append("")
lines.append("逐点判定:")
for p in per_write:
    hy = [k for k, v in p["hypothesis"].items() if v is True]
    lines.append("- %s: %s (%s)" % (p["write_addr"], "/".join(hy), p["hypothesis"]["reason"]))
lines.append("")
lines.append("## 正反控自测")
lines.append("")
lines.append("- 正控非零项: %d / %s, 通过=%s" %
             (positive_nonzero, json.dumps(positive, ensure_ascii=False), self_test["positive_pass"]))
lines.append("- 负控全零: %s" % self_test["negative_controls_zero"])
lines.append("- 分类守恒: %s; 全部通过=%s" % (cat_conserved, self_test["all_pass"]))
lines.append("")
lines.append("## 静态结论与仍缺的动态证据")
lines.append("")
lines.append("- 静态结论: %s" % overall)
lines.append("- 仍缺 win-main 动态证据: 对间接调用槽在运行期解析真实 vtable 目标; 验证目标函数返回 eax 是否为对象指针或纯状态值; 对 this 字段写入点做运行期对象身份确认")
with open(os.path.join(OUT, "summary.md"), "w") as f:
    f.write("\n".join(lines) + "\n")

# stdout complete summary
print("=== S517-R517-A FORENSIC SUMMARY ===")
print("sha256", sha)
print("image_base", hexv(IMAGE_BASE), "size", len(data), "sections", len(sections))
print("text", hexv(TEXT_VA), TEXT_SIZE, "chunks", chunks_scanned, "insns", len(insns), "calls", len(calls))
print("anchor_target_match", anchor_target == TARGET_ANCHOR, "write_anchor_per_site",
      {k: v["match"] for k, v in write_anchor_per_site.items()})
print("negative_controls", negative, "indirect_ff15_ff25", len(indirect_calls))
for p in per_write:
    nc = p["nearest_call"]
    cb = p["target_body"]
    print("W", p["write_addr"], "near", nc["addr"] if nc else None, nc["kind"] if nc else None,
          "target", nc["target"] if nc else (nc.get("slot_or_base") if nc else None),
          "entry", p["target_entry"], "cat", p["category"],
          "sites", p["call_site_count"],
          "body", (cb["body_bytes"], cb["instruction_count"], cb["has_ret"],
                   cb["this_field_write_count"], cb["global_slot_write_count"]) if cb else None)
print("cat_counts", cat_counts, "conserved", cat_conserved)
print("call_site_counts", {k: v["direct_e8_count"] for k, v in call_site_counts.items()})
print("hypothesis_counts", {"H1": n_h1, "H2": n_h2, "H3": n_h3, "H4": n_h4}, "overall", overall)
print("self_test", json.dumps(self_test, ensure_ascii=False))
print("=== END ===")
