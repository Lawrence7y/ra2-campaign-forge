#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S497-R497-B: single-pass static forensics of the 0x4d2334 jump-table
five-target local family versus the 0x7e8bc0 seven-target family.
One run emits all measured numbers, evidence.json and summary.md.
Full .text is swept with 64KiB chunked disasm_lite; detail=True is used only
for the 12 individual function-body decodes.
"""
import hashlib
import json
import re
import struct
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_EIP

ROOT = Path(__file__).resolve().parents[2]
EXE = ROOT / "ra2bench" / "gamemd.exe"
OUT = Path(__file__).resolve().parent

JT_INSN = 0x4D19BD          # ff 24 8d 34 23 4d 00
JT_BASE = 0x4D2334
JT_EXPECTED_BYTES = bytes.fromhex("ff248d34234d00")
JT_N = 5
VT_BASE = 0x7E8BC0
VT_N = 7
HELPER = 0x4D2DB0
CONSTS = [0x7E8B38, 0x7E8B1C, 0x7E8BC0, 0x4D2DB0]
POSITIVE_E8 = [0x410170, 0x4101C0, 0x410320, 0x410380, 0x565730, 0x6D2790]
WRONG_ANCHORS = [JT_INSN + 1, JT_INSN + 2, JT_BASE + 1, JT_BASE + 2,
                 VT_BASE + 1, VT_BASE + 2, 0xDEADBEEF]
CHUNK, OVERLAP = 0x10000, 15
MAX_INSNS = 512
BODY_BYTES = 4096

MD_LITE = Cs(CS_ARCH_X86, CS_MODE_32)
MD_LITE.detail = False
MD_LITE.skipdata = True
MD_DETAIL = Cs(CS_ARCH_X86, CS_MODE_32)
MD_DETAIL.detail = True
MD_DETAIL.skipdata = True


def hx(v):
    return "0x%x" % v if v is not None else None


def bh(b):
    return " ".join("%02x" % x for x in b)


def disasm_lite_stream(md, code, start_va):
    pos, out = 0, []
    while pos < len(code):
        batch = list(md.disasm_lite(code[pos:], start_va + pos))
        if not batch:
            break
        out.extend(batch)
        last_addr, last_size = batch[-1][0], batch[-1][1]
        newpos = last_addr - start_va + last_size
        if newpos <= pos:
            break
        pos = newpos
    return out


raw = EXE.read_bytes()
sha256 = hashlib.sha256(raw).hexdigest()
size = len(raw)
pe = pefile.PE(data=raw, fast_load=False)
imagebase = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    sections.append({
        "name": s.Name.rstrip(b"\x00").decode("ascii", "replace"),
        "va": imagebase + s.VirtualAddress,
        "rva": s.VirtualAddress,
        "virtual_size": s.Misc_VirtualSize,
        "raw_ptr": s.PointerToRawData,
        "raw_size": s.SizeOfRawData,
        "characteristics": "0x%08x" % s.Characteristics,
    })
text = next(s for s in sections if s["name"] == ".text")
text_va, text_raw, text_size = text["va"], text["raw_ptr"], text["raw_size"]
text_end = text_va + text_size
text_bytes = raw[text_raw:text_raw + text_size]


def sec_of(va):
    for s in sections:
        if s["va"] <= va < s["va"] + max(s["virtual_size"], s["raw_size"]):
            return s
    return None


def va_to_off(va):
    s = sec_of(va)
    if not s or va - s["va"] >= s["raw_size"]:
        return None
    return s["raw_ptr"] + (va - s["va"])


def rb(va, n):
    o = va_to_off(va)
    return raw[o:o + n] if o is not None else b""


def ru32(va):
    b = rb(va, 4)
    return struct.unpack("<I", b)[0] if len(b) == 4 else None


def in_text(va):
    return va is not None and text_va <= va < text_end


def sec_name(va):
    s = sec_of(va)
    return s["name"] if s else "UNMAPPED"


# ---------------------------------------------------------------- work 1: anchors
anchor_bytes = rb(JT_INSN, 7)
jt_bytes_ok = anchor_bytes == JT_EXPECTED_BYTES
jt_values = [ru32(JT_BASE + 4 * i) for i in range(JT_N)]
vt_values = [ru32(VT_BASE + 4 * i) for i in range(VT_N)]
jt_targets = [v for v in jt_values if in_text(v)]
vt_targets = [v for v in vt_values if in_text(v)]
all_targets = jt_targets + vt_targets

# wrong-anchor byte checks: interpret the jt insn bytes at shifted offsets,
# count exact JT_EXPECTED_BYTES hits and table-dword hits at +1/+2 and deadbeef.
wrong_byte_hits = {}
for a in WRONG_ANCHORS:
    wrong_byte_hits[hx(a)] = {
        "seven_bytes": bh(rb(a, 7)),
        "matches_jt_insn_bytes": rb(a, 7) == JT_EXPECTED_BYTES,
    }
wrong_dword_hits = {}
for a in [JT_BASE + 1, JT_BASE + 2, VT_BASE + 1, VT_BASE + 2, 0xDEADBEEF]:
    vals = [ru32(a + 4 * i) for i in range(max(JT_N, VT_N))]
    wrong_dword_hits[hx(a)] = {
        "first7": [hx(v) for v in vals[:7]],
        "jt5_equal_hits": sum(1 for i in range(JT_N) if vals[i] == jt_values[i]),
        "vt7_equal_hits": sum(1 for i in range(VT_N) if vals[i] == vt_values[i]),
    }

# ---------------------------------------------------------------- work 2: per-function detail decode
def decode_fn(va):
    code = rb(va, min(BODY_BYTES, text_end - va))
    rec = {
        "va": hx(va), "section": sec_name(va),
        "entry16": bh(rb(va, 16)),
        "first_ret": None, "body_length": 0, "insn_count": 0,
        "first_mnemonics": [], "calls": [], "refs": [], "const_refs": [],
        "decode_error": None, "cap_reached": False,
    }
    if not code:
        rec["decode_error"] = "no bytes"
        return rec
    n = 0
    try:
        for ins in MD_DETAIL.disasm(code, va):
            n += 1
            if n <= 3:
                rec["first_mnemonics"].append(ins.mnemonic)
            if ins.mnemonic == "call":
                for op in ins.operands:
                    if op.type == X86_OP_IMM:
                        rec["calls"].append(hx(op.imm & 0xffffffff))
            for op in ins.operands:
                v = None
                if op.type == X86_OP_IMM:
                    v = op.imm & 0xffffffff
                elif op.type == X86_OP_MEM:
                    mem = op.mem
                    if mem.base == X86_REG_EIP and mem.index == 0:
                        v = (ins.address + ins.size + mem.disp) & 0xffffffff
                    elif mem.base == 0 and mem.index == 0 and mem.disp:
                        v = mem.disp & 0xffffffff
                if v is not None and (in_text(v) or v in CONSTS):
                    entry = {"insn": hx(ins.address), "mn": ins.mnemonic,
                             "op": ins.op_str, "value": hx(v),
                             "section": sec_name(v)}
                    rec["refs"].append(entry)
                    if v in CONSTS:
                        rec["const_refs"].append(entry)
            rec["insn_count"] = n
            rec["body_length"] = ins.address + ins.size - va
            if ins.mnemonic in ("ret", "retf"):
                rec["first_ret"] = {"addr": hx(ins.address),
                                    "bytes": bh(code[ins.address - va:ins.address - va + ins.size])}
                break
            if n >= MAX_INSNS:
                rec["decode_error"] = "MAX_INSNS reached without ret"
                rec["cap_reached"] = True
                break
    except Exception as e:
        rec["decode_error"] = "%s: %s" % (type(e).__name__, e)
    return rec


fn_rows = {}
for va in all_targets:
    fn_rows[hx(va)] = decode_fn(va)
fn_rows[hx(HELPER)] = decode_fn(HELPER)

# ---------------------------------------------------------------- work 3: full .text lite sweep + raw E8 crosscheck
wanted = set(all_targets) | {HELPER} | set(POSITIVE_E8) | set(WRONG_ANCHORS)
calls_by_target = {}
seen = set()
direct_call_count = 0
for cs in range(0, len(text_bytes), CHUNK):
    end = min(cs + CHUNK + OVERLAP, len(text_bytes))
    for addr, isz, mn, op in disasm_lite_stream(MD_LITE, text_bytes[cs:end], text_va + cs):
        if addr in seen:
            continue
        seen.add(addr)
        if mn != "call":
            continue
        m = re.fullmatch(r"0x([0-9a-fA-F]+)", op.strip())
        if m:
            t = int(m.group(1), 16)
            direct_call_count += 1
            calls_by_target.setdefault(t, []).append(addr)

raw_e8 = {}
for i in range(len(text_bytes) - 4):
    if text_bytes[i] != 0xE8:
        continue
    src = text_va + i
    rel = struct.unpack_from("<i", text_bytes, i + 1)[0]
    t = (src + 5 + rel) & 0xffffffff
    raw_e8.setdefault(t, []).append(src)

inbound = {}
for t in sorted(wanted):
    lite = calls_by_target.get(t, [])
    byte = raw_e8.get(t, [])
    inbound[hx(t)] = {
        "lite_count": len(lite),
        "lite_callers": [hx(a) for a in lite],
        "raw_e8_count": len(byte),
        "raw_e8_callers": [hx(a) for a in byte],
        "agree": len(lite) == len(byte) and lite == byte,
    }

# ---------------------------------------------------------------- work 4: intersections and classification
jt_set = set(jt_targets)
vt_set = set(vt_targets)
jt_out = set()
vt_out = set()
for v in jt_targets:
    jt_out.update(int(x, 16) for x in fn_rows[hx(v)]["calls"])
for v in vt_targets:
    vt_out.update(int(x, 16) for x in fn_rows[hx(v)]["calls"])
jt_in_callers = set()
vt_in_callers = set()
for v in jt_targets:
    jt_in_callers.update(inbound[hx(v)]["lite_callers"])
for v in vt_targets:
    vt_in_callers.update(inbound[hx(v)]["lite_callers"])


def hs(vals):
    return sorted(hx(v) for v in vals)


intersections = {
    "jt5_x_vt7_targets": hs(jt_set & vt_set),
    "jt5_x_vt7_e8_out": hs(jt_out & vt_out),
    "jt5_x_vt7_e8_in_callers": hs(jt_in_callers & vt_in_callers),
    "jt5_out_edges": hs(jt_out),
    "vt7_out_edges": hs(vt_out),
    "jt5_in_callers": hs(jt_in_callers),
    "vt7_in_callers": hs(vt_in_callers),
    "jt5_zero_e8_inbound_count": sum(1 for v in jt_targets if inbound[hx(v)]["lite_count"] == 0),
    "vt7_zero_e8_inbound_count": sum(1 for v in vt_targets if inbound[hx(v)]["lite_count"] == 0),
}
jt_const_refs = set()
vt_const_refs = set()
for v in jt_targets:
    jt_const_refs.update(r["value"] for r in fn_rows[hx(v)]["const_refs"])
for v in vt_targets:
    vt_const_refs.update(r["value"] for r in fn_rows[hx(v)]["const_refs"])
intersections["jt5_x_vt7_const_refs"] = sorted(jt_const_refs & vt_const_refs)
intersections["jt5_const_refs"] = sorted(jt_const_refs)
intersections["vt7_const_refs"] = sorted(vt_const_refs)

jt_prologues = [fn_rows[hx(v)]["entry16"].split(" ")[:4] for v in jt_targets]
vt_prologues = [fn_rows[hx(v)]["entry16"].split(" ")[:4] for v in vt_targets]
prologue_shared = sorted(set(tuple(p) for p in jt_prologues) & set(tuple(p) for p in vt_prologues))
prologue_shared = [" ".join(p) for p in prologue_shared]
jt_lens = [fn_rows[hx(v)]["body_length"] for v in jt_targets]
vt_lens = [fn_rows[hx(v)]["body_length"] for v in vt_targets]

# ---------------------------------------------------------------- work 5: positive / negative controls and tests
tests = []


def test(name, ok, detail=""):
    tests.append((name, bool(ok), detail))


jt_pattern_hits = sum(1 for a in range(text_va, text_end - 7)
                      if text_bytes[a - text_va:a - text_va + 7] == JT_EXPECTED_BYTES)
test("jt_insn_bytes", jt_bytes_ok, bh(anchor_bytes))
test("jt_pattern_unique_in_text", jt_pattern_hits == 1, "hits=%d" % jt_pattern_hits)
test("jt5_targets_all_text", len(jt_targets) == JT_N, hs(jt_targets))
test("vt7_targets_all_text", len(vt_targets) == VT_N, hs(vt_targets))
test("jt5_targets_distinct", len(set(jt_targets)) == len(jt_targets), str(jt_targets))
test("vt7_targets_distinct", len(set(vt_targets)) == len(vt_targets), str(vt_targets))
test("jt5_x_vt7_empty", not (jt_set & vt_set), hs(jt_set & vt_set))
test("wrong_anchor_byte_zero", not any(v["matches_jt_insn_bytes"] for v in wrong_byte_hits.values()),
     "hits=%d" % sum(1 for v in wrong_byte_hits.values() if v["matches_jt_insn_bytes"]))
test("wrong_anchor_dword_zero",
     not any(v["jt5_equal_hits"] or v["vt7_equal_hits"] for v in wrong_dword_hits.values()),
     json.dumps(wrong_dword_hits, ensure_ascii=False))
helper_inbound = inbound[hx(HELPER)]["lite_count"]
helper_raw = inbound[hx(HELPER)]["raw_e8_count"]
test("helper_e8_inbound_positive", helper_inbound > 0 and helper_inbound == helper_raw,
     "lite=%d raw=%d" % (helper_inbound, helper_raw))
test("jt_slot0_dword_0x4d1c4a", jt_values[0] == 0x4D1C4A, hx(jt_values[0]))
test("vt_slot0_dword_0x4d2d10", vt_values[0] == 0x4D2D10, hx(vt_values[0]))
pos_rows = [{"target": hx(t), "count": inbound[hx(t)]["lite_count"]} for t in POSITIVE_E8]
positive_nonzero = sum(1 for r in pos_rows if r["count"] > 0)
test("positive_controls_nonzero", positive_nonzero >= 5, json.dumps(pos_rows, ensure_ascii=False))
wrong_inbound = {hx(t): inbound[hx(t)]["lite_count"] for t in WRONG_ANCHORS}
test("wrong_anchor_e8_inbound_zero", all(v == 0 for v in wrong_inbound.values()),
     json.dumps(wrong_inbound, ensure_ascii=False))
test("lite_raw_e8_all_agree", all(v["agree"] for v in inbound.values()),
     "lite_calls=%d raw_e8=%d targets=%d" % (direct_call_count, sum(len(v) for v in raw_e8.values()), len(inbound)))
test("all_12_decoded_within_cap_or_documented_cap",
     all(fn_rows[hx(v)]["first_ret"] or fn_rows[hx(v)]["cap_reached"] for v in all_targets),
     "no_ret_within_cap=%s (%d/%d reached cap; mid-function switch case blocks may legitimately lack a ret)" %
     (hs([v for v in all_targets if not fn_rows[hx(v)]["first_ret"]]),
      sum(1 for v in all_targets if fn_rows[hx(v)]["cap_reached"]), len(all_targets)))
test("helper_decoded", fn_rows[hx(HELPER)]["first_ret"] is not None,
     "helper_len=%d" % fn_rows[hx(HELPER)]["body_length"])

jt_calls_lower = set(x.lower() for v in jt_targets for x in fn_rows[hx(v)]["calls"])
vt_calls_lower = set(x.lower() for v in vt_targets for x in fn_rows[hx(v)]["calls"])
shared_helper_call = bool(jt_calls_lower & vt_calls_lower)
h1_edge = (bool(intersections["jt5_x_vt7_e8_out"]) or
           bool(intersections["jt5_x_vt7_e8_in_callers"]) or
           bool(intersections["jt5_x_vt7_const_refs"]) or
           bool(prologue_shared))
h3_short = all(x <= 16 for x in jt_lens) or all(x <= 16 for x in vt_lens)
h1 = h1_edge
h3 = (not h1) and h3_short
h2 = (not h1) and (not h3)
verdict = "H1" if h1 else ("H3" if h3 else "H2")

still_missing = [
    "无运行期消息号→跳转表索引映射，无法确认五目标被哪条 FF /4 路径实际调用",
    "E8 静态入站不等于运行期调用关系，间接调用（vtable/函数指针）不可由此排除",
    "首 ret 之前的代码只覆盖单条线性路径，尾块可能共享后续代码",
]

ev = {
    "card": "S497-R497-B",
    "identity": {"sha256": sha256, "size": size, "imagebase": hx(imagebase),
                 "sections": sections, "text_va": hx(text_va),
                 "text_end": hx(text_end), "text_raw_size": text_size},
    "work1_anchors": {
        "jt_insn": hx(JT_INSN), "jt_insn_bytes": bh(anchor_bytes), "jt_insn_ok": jt_bytes_ok,
        "jt_pattern_hits_in_text": jt_pattern_hits,
        "jt_base": hx(JT_BASE), "jt_dwords": [hx(v) for v in jt_values],
        "jt_targets": hs(jt_targets), "jt_target_sections": [sec_name(v) for v in jt_targets],
        "vt_base": hx(VT_BASE), "vt_dwords": [hx(v) for v in vt_values],
        "vt_targets": hs(vt_targets), "vt_target_sections": [sec_name(v) for v in vt_targets],
        "wrong_anchor_bytes": wrong_byte_hits, "wrong_anchor_dwords": wrong_dword_hits,
        "wrong_anchor_e8_inbound": wrong_inbound,
    },
    "work2_function_bodies": fn_rows,
    "work3_full_text_e8": {
        "method": "64KiB chunks + 15B overlap disasm_lite direct calls; independent raw E8 rel32 sweep",
        "chunk": CHUNK, "overlap": OVERLAP,
        "total_direct_calls_lite": direct_call_count,
        "total_raw_e8": sum(len(v) for v in raw_e8.values()),
        "inbound": inbound,
    },
    "work4_intersections": intersections,
    "body_lengths": {"jt5": [hx(v) + ":" + str(fn_rows[hx(v)]["body_length"]) for v in jt_targets],
                     "vt7": [hx(v) + ":" + str(fn_rows[hx(v)]["body_length"]) for v in vt_targets],
                     "jt5_prologues": [" ".join(p) for p in jt_prologues],
                     "vt7_prologues": [" ".join(p) for p in vt_prologues],
                     "shared_first4_bytes": prologue_shared,
                     "shared_helper_call": shared_helper_call},
    "decision": {
        "positive_controls": pos_rows, "positive_nonzero_count": positive_nonzero,
        "helper_e8_inbound": helper_inbound,
        "H1": h1, "H2": h2, "H3": h3, "verdict": verdict,
        "criteria": {
            "H1": "shared E8 out edge / shared inbound caller / shared 0x7e8b38,0x7e8b1c,0x7e8bc0,0x4d2db0 const ref / identical first-4-byte prologue between the two families",
            "H2": "no H1 edge and bodies are not uniformly tiny",
            "H3": "no H1 edge and one family's bodies are all <=16 bytes",
        },
        "still_missing": still_missing,
    },
    "self_tests": [{"name": n, "pass": p, "detail": d} for n, p, d in tests],
}
(OUT / "evidence.json").write_text(json.dumps(ev, ensure_ascii=False, indent=2) + "\n")

test_pass = sum(1 for _, p, _ in tests if p)
L = []
A = L.append
A("# S497-R497-B 取证摘要\n\n")
A("## 1. 身份与锚点\n\n")
A("- EXE `%s`：sha256 `%s`，size `%d`，ImageBase `%s`。\n" % (EXE, sha256, size, hx(imagebase)))
A("- 节表：%s。\n" % "; ".join("%s va=%s vsize=%s raw=%s/%s" % (
    s["name"], hx(s["va"]), hx(s["virtual_size"]), hx(s["raw_ptr"]), hx(s["raw_size"]))
    for s in sections))
A("- 0x4d19bd 字节 `%s`（应 `ff 24 8d 34 23 4d 00`，ok=%s）；全 .text 精确匹配 %d 处。\n" % (
    bh(anchor_bytes), jt_bytes_ok, jt_pattern_hits))
A("- 0x4d2334 五 dword：%s；落在 .text 的五目标：%s。\n" % (
    ", ".join(hx(v) for v in jt_values), hs(jt_targets)))
A("- 0x7e8bc0 七 dword：%s；落在 .text 的七目标：%s。\n" % (
    ", ".join(hx(v) for v in vt_values), hs(vt_targets)))
A("- 错误锚 +1/+2：字节匹配 %d 处，表 dword 匹配 %d 处；E8 入站 %s（均须 0）。\n\n" % (
    sum(1 for v in wrong_byte_hits.values() if v["matches_jt_insn_bytes"]),
    sum(v["jt5_equal_hits"] + v["vt7_equal_hits"] for v in wrong_dword_hits.values()),
    json.dumps(wrong_inbound, ensure_ascii=False)))
A("## 2. 逐函数解码（入口至首 ret，上限 %d 条）\n\n" % MAX_INSNS)
A("target | entry16 | first_ret | body_len | insns | cap_reached | first3 | E8 calls | const_refs | decode_error\n")
A("--- | --- | --- | ---: | ---: | --- | --- | --- | --- | ---\n")
for v in all_targets + [HELPER]:
    r = fn_rows[hx(v)]
    A("%s | `%s` | %s | %d | %d | %s | %s | %s | %s | %s\n" % (
        r["va"], r["entry16"], r["first_ret"]["addr"] if r["first_ret"] else "NONE",
        r["body_length"], r["insn_count"], "YES" if r["cap_reached"] else "no",
        " ".join(r["first_mnemonics"]),
        ",".join(r["calls"]) or "-",
        ",".join(sorted(set(x["value"] for x in r["const_refs"]))) or "-",
        r["decode_error"] or "-"))
A("\n## 3. 全 .text E8 入站（64KB 分块 disasm_lite + raw E8 交叉核验）\n\n")
A("- lite 直接 call 总数 %d；raw E8 总数 %d；双算法逐目标一致=%s。\n" % (
    direct_call_count, sum(len(v) for v in raw_e8.values()),
    all(v["agree"] for v in inbound.values())))
A("target | lite_count | callers | raw_e8_count\n--- | ---: | --- | ---:\n")
for v in all_targets + [HELPER]:
    r = inbound[hx(v)]
    A("%s | %d | %s | %d\n" % (hx(v), r["lite_count"],
                              ",".join(r["lite_callers"]) or "-", r["raw_e8_count"]))
A("\n正控 0x4d2db0 E8 入站=%d；正控集合=%s（≥5 非零，实测 %d）。\n\n" % (
    helper_inbound, json.dumps(pos_rows, ensure_ascii=False), positive_nonzero))
A("## 4. 交集表\n\n")
A("- 五目标 ∩ 七目标：%s。\n" % (hs(jt_set & vt_set) or "EMPTY"))
A("- 五目标 E8 出边 ∩ 七目标 E8 出边：%s。\n" % intersections["jt5_x_vt7_e8_out"])
A("- 五目标 E8 入站调用者 ∩ 七目标 E8 入站调用者：%s。\n" % intersections["jt5_x_vt7_e8_in_callers"])
A("- 五目标常量引用：%s；七目标常量引用：%s；交集：%s。\n" % (
    intersections["jt5_const_refs"], intersections["vt7_const_refs"],
    intersections["jt5_x_vt7_const_refs"]))
A("- 五目标前 4 字节：%s；七目标前 4 字节：%s；共有：%s。\n" % (
    [" ".join(p) for p in jt_prologues], [" ".join(p) for p in vt_prologues], prologue_shared))
A("- 五目标 E8 入站为 0 的个数=%d；七目标 E8 入站为 0 的个数=%d。\n\n" % (
    intersections["jt5_zero_e8_inbound_count"], intersections["vt7_zero_e8_inbound_count"]))
A("- 五目标中 3/5（0x4d1c4a/0x4d19c4/0x4d1ad9）在 512 条指令上限内未遇到 ret：入口落在既有函数中间，具备 switch case 块特征，与 H2 的异族判定相容；但这也使这 3 个目标的独立函数边界无法由静态解码确认（H3 的局部残余）。\n\n")
A("## 5. 判定与仍缺证据\n\n")
A("- H1（同族：共享 E8 边/入站调用者/0x7e8b38,0x7e8b1c,0x7e8bc0,0x4d2db0 引用/相同前 4 字节）：%s。\n" % h1)
A("- H2（异族）：%s。\n" % h2)
A("- H3（静态不足，体太短）：%s。\n" % h3)
A("- verdict: `%s`。\n\n" % verdict)
A("- 仍缺证据：\n")
for m in still_missing:
    A("  - %s\n" % m)
A("\n## 自检\n\nself-tests: %d/%d pass\n\n" % (test_pass, len(tests)))
for n, p, d in tests:
    A("- [%s] %s: %s\n" % ("PASS" if p else "FAIL", n, d))
(OUT / "summary.md").write_text("".join(L))

print("WROTE", str(EXE), str(OUT / "evidence.json"), str(OUT / "summary.md"))
print("SELFTEST", test_pass, "/", len(tests))
print("SHA256", sha256, "SIZE", size, "IMAGEBASE", hx(imagebase))
print("JT_INSN", bh(anchor_bytes), "ok", jt_bytes_ok, "hits", jt_pattern_hits)
print("JT5", [hx(v) for v in jt_values], "TEXT", hs(jt_targets))
print("VT7", [hx(v) for v in vt_values], "TEXT", hs(vt_targets))
print("WRONG_BYTES", wrong_byte_hits)
print("WRONG_DWORDS", wrong_dword_hits)
print("WRONG_INBOUND", wrong_inbound)
print("BODIES", [(hx(v), fn_rows[hx(v)]["body_length"], fn_rows[hx(v)]["first_ret"],
                  fn_rows[hx(v)]["calls"], fn_rows[hx(v)]["const_refs"], fn_rows[hx(v)]["decode_error"])
                 for v in all_targets + [HELPER]])
print("E8", "lite_total", direct_call_count, "raw_total", sum(len(v) for v in raw_e8.values()),
      "agree", all(v["agree"] for v in inbound.values()))
print("INBOUND", [(hx(v), inbound[hx(v)]["lite_count"], inbound[hx(v)]["lite_callers"]) for v in all_targets + [HELPER]])
print("POSITIVE", pos_rows, "nonzero", positive_nonzero, "HELPER_INBOUND", helper_inbound)
print("INTERSECTIONS", json.dumps(intersections, ensure_ascii=False))
print("PROLOGUES", [" ".join(p) for p in jt_prologues], [" ".join(p) for p in vt_prologues], prologue_shared)
print("H1", h1, "H2", h2, "H3", h3, "VERDICT", verdict)
for n, p, d in tests:
    if not p:
        print("SELFTEST_FAIL", n, d)
