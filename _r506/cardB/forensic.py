import os
import re
import json
import hashlib
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import (
    X86_OP_REG, X86_OP_MEM, X86_OP_IMM,
    X86_REG_EBX, X86_REG_ESP, X86_REG_EBP,
    X86_REG_ECX, X86_REG_EDX, X86_REG_EAX,
    X86_REG_ESI, X86_REG_EDI,
)

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT = os.path.join(ROOT, "_r506", "cardB")
os.makedirs(OUT, exist_ok=True)

T_A = 0x4AF2A0
T_B = 0x4AED70
T_F = 0x4AF800
S_EB = 0x4AF2EB
S_BX = 0x4AF889
CHUNK = 0x10000

REG_NAMES = {
    X86_REG_EAX: "eax", X86_REG_ECX: "ecx", X86_REG_EDX: "edx",
    X86_REG_EBX: "ebx", X86_REG_ESP: "esp", X86_REG_EBP: "ebp",
    X86_REG_ESI: "esi", X86_REG_EDI: "edi",
}
WRITE_MN = {
    "mov", "lea", "xor", "or", "and", "add", "sub", "inc", "dec",
    "pop", "movzx", "movsx", "imul", "shl", "sal", "shr", "sar",
    "neg", "not", "xchg", "adc", "sbb", "rol", "ror",
}

raw = open(EXE, "rb").read()
sha256 = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(EXE, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase

sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("latin1", "replace")
    sections.append({
        "name": name,
        "va": image_base + s.VirtualAddress,
        "vsize": s.Misc_VirtualSize,
        "rawsize": s.SizeOfRawData,
        "rawptr": s.PointerToRawData,
        "characteristics": hex(s.Characteristics),
    })
text_sec = next(s for s in sections if s["name"] == ".text")
TEXT_START = text_sec["va"]
TEXT_END = min(TEXT_START + text_sec["vsize"], TEXT_START + text_sec["rawsize"])
DATA_SECS = [s for s in sections if s["name"] != ".text" and s["rawsize"] > 0]


def va_off(va):
    for s in sections:
        if s["va"] <= va < s["va"] + s["vsize"]:
            off = s["rawptr"] + (va - s["va"])
            if 0 <= off < len(raw):
                return off
    return None


def rd(va, n):
    off = va_off(va)
    if off is None:
        return b""
    return raw[off:off + n]


def hx(va):
    return "0x%x" % va


md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True


def dis_range(start, end, detail=False):
    start = max(start, TEXT_START)
    end = min(end, TEXT_END)
    if end <= start:
        return []
    md = md_detail if detail else md_lite
    return list(md.disasm(rd(start, end - start), start))


def insn_row(ins):
    row = {
        "addr": hx(ins.address),
        "bytes": ins.bytes.hex(),
        "mnem": ins.mnemonic,
        "ops": ins.op_str,
    }
    try:
        has_detail = bool(ins.detail)
    except Exception:
        has_detail = False
    if has_detail:
        ops = []
        for op in ins.operands:
            if op.type == X86_OP_REG:
                ops.append({"t": "reg", "r": REG_NAMES.get(op.reg, "r%d" % op.reg)})
            elif op.type == X86_OP_IMM:
                ops.append({"t": "imm", "v": hx(op.imm)})
            elif op.type == X86_OP_MEM:
                ops.append({
                    "t": "mem",
                    "base": REG_NAMES.get(op.mem.base, "none"),
                    "index": REG_NAMES.get(op.mem.index, "none"),
                    "disp": hx(op.mem.disp),
                })
            else:
                ops.append({"t": "other"})
        row["operands"] = ops
    return row


anchor = {}
for label, va, expected in [
    ("4af2eb", S_EB, "89542414"),
    ("4af889", S_BX, "895c2414"),
]:
    got = rd(va, 4).hex()
    anchor[label] = {
        "va": hx(va), "expected": expected, "actual": got, "match": got == expected,
        "plus1": rd(va + 1, 4).hex(), "plus2": rd(va + 2, 4).hex(),
        "plus1_match": rd(va + 1, 4).hex() == expected,
        "plus2_match": rd(va + 2, 4).hex() == expected,
    }
for label, va in [("4af2a0_entry", T_A), ("4af800_entry", T_F)]:
    anchor[label] = {"va": hx(va), "first16": rd(va, 16).hex()}

deadbeef_hits = raw.count(bytes.fromhex("deadbeef"))
neg_anchor = {
    "wrong_anchor_plus1_match_count": sum(1 for k in ("4af2eb", "4af889") if anchor[k]["plus1_match"]),
    "wrong_anchor_plus2_match_count": sum(1 for k in ("4af2eb", "4af889") if anchor[k]["plus2_match"]),
    "deadbeef_literal_hits": deadbeef_hits,
}

calls_a = {}
calls_b = {}
rets = set()
pros = set()
pads = set()
pos = TEXT_START
scanned_insns = 0
while pos < TEXT_END:
    end = min(pos + CHUNK + 16, TEXT_END)
    for ins in md_lite.disasm(rd(pos, end - pos), pos):
        if ins.address >= TEXT_END:
            break
        scanned_insns += 1
        m = ins.mnemonic
        o = ins.op_str
        if m.startswith("call") and o.startswith("0x"):
            try:
                tgt = int(o, 16)
            except ValueError:
                tgt = -1
            rec = {
                "site": hx(ins.address),
                "site_int": ins.address,
                "bytes": ins.bytes.hex(),
                "target": hx(tgt),
            }
            if tgt == T_A:
                calls_a[ins.address] = rec
            elif tgt == T_B:
                calls_b[ins.address] = rec
        if m.startswith("ret"):
            rets.add(ins.address)
        if m == "push" and o in ("ebp", "ebx", "esi", "edi"):
            pros.add(ins.address)
        if m == "sub" and o.startswith("esp,"):
            pros.add(ins.address)
        if m == "mov" and o == "ebp, esp":
            pros.add(ins.address)
        if m in ("int3", "nop") or m.startswith("align"):
            pads.add(ins.address)
    pos += CHUNK

call_a_list = [calls_a[k] for k in sorted(calls_a)]
call_b_list = [calls_b[k] for k in sorted(calls_b)]


def func_entry(site):
    prior = [r for r in rets if r < site]
    r = max(prior) if prior else TEXT_START
    lo = r + 1
    cand = [p for p in pros if lo <= p <= site and site - p <= 0x4000]
    if cand:
        p = min(cand)
        if p - lo <= 128:
            return p, hx(r), "nearest-ret-then-first-prologue"
    q = lo
    while q < site and q in pads:
        q += 1
    return q, hx(r), "nearest-ret-skip-padding"


def analyze_body(entry, tag):
    insns = dis_range(entry, entry + 0x1000, detail=True)
    stop = None
    body = []
    for ins in insns:
        body.append(ins)
        if ins.mnemonic.startswith("ret"):
            stop = ins.address
            break
    rows = [insn_row(i) for i in body]
    esp14 = []
    for ins in body:
        if ins.operands and ins.operands[0].type == X86_OP_MEM:
            mm = ins.operands[0].mem
            if mm.base == X86_REG_ESP and mm.index == 0 and mm.disp == 0x14:
                esp14.append({"addr": hx(ins.address), "insn": insn_row(ins)})
    e8e9 = [insn_row(i) for i in body if i.mnemonic in ("call", "jmp")]
    return {
        "tag": tag,
        "entry": hx(entry),
        "ret": hx(stop) if stop is not None else None,
        "first_prologue": insn_row(body[0]) if body else None,
        "instruction_count": len(body),
        "instructions": rows,
        "esp14_writes": esp14,
        "call_jmp": e8e9,
    }, body


def op_reg(ins, idx):
    if idx < len(ins.operands) and ins.operands[idx].type == X86_OP_REG:
        return ins.operands[idx].reg
    return None


def last_write(insns, before, rid):
    for ins in reversed(insns):
        if ins.address >= before:
            continue
        if not ins.operands:
            continue
        m = ins.mnemonic
        if not (m in WRITE_MN or m.startswith("cmov") or m.startswith("set")):
            continue
        d = ins.operands[0]
        if d.type == X86_OP_REG and d.reg == rid:
            return ins
    return None


def classify_def(ins):
    if ins is None:
        return "incoming_or_not_written_in_body"
    m = ins.mnemonic
    ops = ins.operands
    if len(ops) >= 2 and m in ("mov", "lea", "movzx", "movsx"):
        src = ops[1]
        if src.type == X86_OP_IMM:
            return "constant_immediate"
        if src.type == X86_OP_REG:
            return "register_copy_from_" + REG_NAMES.get(src.reg, "r%d" % src.reg)
        if src.type == X86_OP_MEM:
            b = src.mem.base
            if b == X86_REG_EBX:
                return "object_field_or_address_from_ebx"
            if b == X86_REG_ESP or b == X86_REG_EBP:
                return "stack_or_frame_param"
            if b == 0 and src.mem.index == 0:
                return "global_direct_memory"
            return "memory_from_" + REG_NAMES.get(b, "r%d" % b)
    if m.startswith("call"):
        return "call_return"
    if m == "pop":
        return "stack_pop"
    if m in ("xor", "sub") and len(ops) >= 2 and ops[0] == ops[1]:
        return "zero"
    return "other_" + m


def src_reg(ins):
    if ins is None or len(ins.operands) < 2:
        return None
    if ins.mnemonic in ("mov", "lea", "movzx", "movsx", "xchg"):
        return op_reg(ins, 1)
    return None


def trace_reg(insns, before, rid, depth=6):
    chain = []
    cur = rid
    seen = set()
    for _ in range(depth):
        d = last_write(insns, before, cur)
        if d is None:
            chain.append({"reg": REG_NAMES.get(cur, "r%d" % cur), "class": "no_write_in_body"})
            break
        cls = classify_def(d)
        chain.append({
            "reg": REG_NAMES.get(cur, "r%d" % cur),
            "addr": hx(d.address),
            "insn": insn_row(d),
            "class": cls,
        })
        nxt = src_reg(d)
        if cls.startswith("register_copy_from_") and nxt is not None and nxt not in seen:
            seen.add(nxt)
            cur = nxt
        else:
            break
    return chain


body_a, insns_a = analyze_body(T_A, "0x4af2a0")
body_f, insns_f = analyze_body(T_F, "0x4af800")
edx_chain = trace_reg(insns_a, S_EB, X86_REG_EDX)
ebx_chain = trace_reg(insns_f, S_BX, X86_REG_EBX)
edx_def = last_write(insns_a, S_EB, X86_REG_EDX)
ebx_def = last_write(insns_f, S_BX, X86_REG_EBX)


def lite_writes_reg(ins, reg):
    m = ins.mnemonic
    if not (m in WRITE_MN or m.startswith("cmov") or m.startswith("set")):
        return False
    return re.match(r"^" + reg + r"\s*,", ins.op_str) is not None


def site_context(entry, site):
    insns = dis_range(entry, site + 5, detail=False)
    prev = [i for i in insns if i.address < site]
    last16 = prev[-16:]
    ecx_w = [insn_row(i) for i in last16 if lite_writes_reg(i, "ecx")]
    edx_w = [insn_row(i) for i in last16 if lite_writes_reg(i, "edx")]
    stack_w = []
    for i in last16:
        o = i.op_str
        if ("[esp" in o or "[ebp" in o) and "," in o and i.mnemonic in WRITE_MN:
            stack_w.append(insn_row(i))
    pushes = []
    for i in reversed(last16):
        if i.mnemonic == "push":
            pushes.insert(0, insn_row(i))
        else:
            break
    objref = []
    for i in last16:
        o = i.op_str
        if "[ebx" in o and i.mnemonic in ("lea", "mov", "cmp", "add", "sub", "movzx", "movsx"):
            objref.append(insn_row(i))
        if re.match(r"^(ecx|edx|eax|esi|edi)\s*,\s*ebx\s*$", o) and i.mnemonic in ("mov", "lea"):
            objref.append(insn_row(i))
    flags = set()
    for r in ecx_w + edx_w + stack_w + objref:
        o = r["ops"]
        if "ebx" in o:
            if "[ebx" in o:
                flags.add("object_field_from_ebx")
            else:
                flags.add("ebx_copy")
        if "[esp" in o or "[ebp" in o:
            flags.add("stack_param")
        if re.search(r",\s*0x[0-9a-f]+\s*$", o):
            flags.add("constant")
    if not ecx_w and not edx_w:
        flags.add("no_explicit_ecx_edx")
    if pushes:
        flags.add("push_sequence")
    if not flags:
        flags.add("unattributed")
    priority = [
        "object_field_from_ebx", "ebx_copy", "stack_param",
        "constant", "push_sequence", "no_explicit_ecx_edx", "unattributed",
    ]
    primary = next(p for p in priority if p in flags)
    return {
        "site": hx(site),
        "function_entry": hx(entry),
        "previous_ret": site[0] if False else None,
        "ecx_writes": ecx_w,
        "edx_writes": edx_w,
        "stack_writes": stack_w,
        "push_sequence": pushes,
        "ebx_object_refs": objref,
        "flags": sorted(flags),
        "primary_category": primary,
        "last16": [insn_row(i) for i in last16],
    }


def in_data(imm):
    return any(s["va"] <= imm < s["va"] + s["vsize"] for s in DATA_SECS)


def vtable_evidence(entry):
    insns = dis_range(entry, entry + 0x2000, detail=False)
    writes = []
    loads = []
    cnt = 0
    for ins in insns:
        cnt += 1
        if ins.mnemonic.startswith("ret"):
            break
        if ins.mnemonic != "mov":
            continue
        mm = re.search(r",\s*(0x[0-9a-f]+)\s*$", ins.op_str)
        if not mm:
            continue
        imm = int(mm.group(1), 16)
        if not in_data(imm):
            continue
        sec = next(s["name"] for s in DATA_SECS if s["va"] <= imm < s["va"] + s["vsize"])
        rec = {"addr": hx(ins.address), "insn": insn_row(ins), "imm": hx(imm), "section": sec}
        if "[" in ins.op_str:
            writes.append(rec)
        else:
            loads.append(rec)
    return writes, loads, cnt


site_rows = []
funcs_a = {}
for rec in call_a_list:
    e, prev, method = func_entry(rec["site_int"])
    funcs_a[rec["site"]] = {"entry": hx(e), "previous_ret": prev, "method": method}
    c = site_context(e, rec["site_int"])
    c["function_entry_method"] = method
    c["previous_ret"] = prev
    site_rows.append(c)

funcs_b = {}
for rec in call_b_list:
    e, prev, method = func_entry(rec["site_int"])
    funcs_b[rec["site"]] = {"entry": hx(e), "previous_ret": prev, "method": method}

set_a = {funcs_a[k]["entry"] for k in funcs_a}
set_b = {funcs_b[k]["entry"] for k in funcs_b}
overlap = sorted(set_a & set_b, key=lambda x: int(x, 16))
overlap_detail = []
for f in overlap:
    w, l, n = vtable_evidence(int(f, 16))
    overlap_detail.append({
        "function_entry": f,
        "sites_4af2a0": [k for k in funcs_a if funcs_a[k]["entry"] == f],
        "sites_4aed70": [k for k in funcs_b if funcs_b[k]["entry"] == f],
        "vtable_writes": w,
        "vtable_loads": l,
        "scanned_insns": n,
    })

cat_count = {}
for r in site_rows:
    cat_count[r["primary_category"]] = cat_count.get(r["primary_category"], 0) + 1
flag_count = {}
for r in site_rows:
    for f in r["flags"]:
        flag_count[f] = flag_count.get(f, 0) + 1

edx_cls = edx_chain[0]["class"] if edx_chain else "none"
ebx_cls = ebx_chain[0]["class"] if ebx_chain else "none"
stats = {
    "text_range": [hx(TEXT_START), hx(TEXT_END)],
    "scanned_lite_insns": scanned_insns,
    "call_sites_4af2a0": len(calls_a),
    "call_sites_4aed70": len(calls_b),
    "distinct_caller_functions_4af2a0": len(set_a),
    "distinct_caller_functions_4aed70": len(set_b),
    "overlap_function_count": len(overlap),
    "parameter_category_counts": cat_count,
    "parameter_flag_counts": flag_count,
    "edx_at_4af2eb_definition_class": edx_cls,
    "ebx_at_4af889_definition_class": ebx_cls,
    "esp14_writes_4af2a0": len(body_a["esp14_writes"]),
    "esp14_writes_4af800": len(body_f["esp14_writes"]),
    "func_4af2a0_ret": body_a["ret"],
    "func_4af800_ret": body_f["ret"],
}

pos_ctrl = {
    "e8_inbound_4af2a0_nonzero": len(calls_a) > 0,
    "e8_inbound_4aed70_nonzero": len(calls_b) > 0,
    "stack_write_points_nonzero": (len(body_a["esp14_writes"]) + len(body_f["esp14_writes"])) > 0,
    "prologue_candidates_nonzero": len(pros) > 0,
    "function_overlap_nonzero": len(overlap) > 0,
    "positive_control_count": sum([
        len(calls_a) > 0, len(calls_b) > 0,
        (len(body_a["esp14_writes"]) + len(body_f["esp14_writes"])) > 0,
        len(pros) > 0, len(overlap) > 0,
    ]),
}
neg_ctrl = neg_anchor
neg_ctrl["negative_control_all_zero"] = (
    neg_ctrl["wrong_anchor_plus1_match_count"] == 0
    and neg_ctrl["wrong_anchor_plus2_match_count"] == 0
    and neg_ctrl["deadbeef_literal_hits"] == 0
)

obj_dominant = flag_count.get("object_field_from_ebx", 0) + flag_count.get("ebx_copy", 0)
if obj_dominant >= 7 and "ebx" in edx_cls and len(overlap) > 0:
    verdict, verdict_note = "H1", "多数站点与 ebx 对象族相关且 edx 同源，但静态无法证明运行期别名"
elif obj_dominant >= 7 and "ebx" not in edx_cls:
    verdict, verdict_note = "H2", "调用者多来自 ebx 对象族但 edx 另有定义，不能归一为同一上游对象"
elif len(set_a) > 1 and len(cat_count) >= 3:
    verdict, verdict_note = "H2", "调用者分属多函数且参数来源分类多样，不能归一"
elif flag_count.get("no_explicit_ecx_edx", 0) >= 11:
    verdict, verdict_note = "H3", "调用前未见显式 ecx/edx 设置，入站参数不可归因"
else:
    verdict, verdict_note = "H4", "静态证据不足以在单一解释上收敛，需要运行期别名与间接落点证据"

evidence = {
    "card": "S506-R506-B",
    "input": {
        "path": EXE, "sha256": sha256, "size": len(raw),
        "image_base": hx(image_base), "sections": sections,
    },
    "anchors": anchor,
    "calls": {
        "target_4af2a0": call_a_list,
        "target_4aed70": call_b_list,
    },
    "functions": {"0x4af2a0": body_a, "0x4af800": body_f},
    "definitions": {
        "edx_at_0x4af2eb": {
            "defining_insn": insn_row(edx_def) if edx_def is not None else None,
            "class": edx_cls, "backtrace_chain": edx_chain,
        },
        "ebx_at_0x4af889": {
            "defining_insn": insn_row(ebx_def) if ebx_def is not None else None,
            "class": ebx_cls, "backtrace_chain": ebx_chain,
        },
    },
    "caller_sites": site_rows,
    "caller_function_map_4af2a0": funcs_a,
    "caller_function_map_4aed70": funcs_b,
    "overlap": {"function_entries": overlap, "details": overlap_detail},
    "stats": stats,
    "controls": {"positive": pos_ctrl, "negative": neg_ctrl},
    "hypothesis": {
        "verdict": verdict, "note": verdict_note,
        "remaining_evidence_for_win_main": [
            "运行期对象别名：需要在 win-main 用 Win32/DirectDraw 注入采样确认 ebx/ecx/edx 是否指向同一实例",
            "间接调用落点：需要动态采样确认 0x4aed70 与 0x4af2a0 调用链中寄存器拼装的最终目标",
        ],
    },
}

raw_results = {
    "evidence": evidence,
    "disasm_4af2a0": body_a["instructions"],
    "disasm_4af800": body_f["instructions"],
    "site_last16": {r["site"]: r["last16"] for r in site_rows},
}

with open(os.path.join(OUT, "evidence.json"), "w", encoding="utf-8") as f:
    json.dump(evidence, f, indent=2, ensure_ascii=False)
with open(os.path.join(OUT, "raw_results.json"), "w", encoding="utf-8") as f:
    json.dump(raw_results, f, indent=2, ensure_ascii=False)

site_table = []
for r in site_rows:
    site_table.append("| %s | %s | %s | %s | %s |" % (
        r["site"], r["function_entry"],
        ",".join(x["ops"].replace("|", "/") for x in r["ecx_writes"]) or "none",
        ",".join(x["ops"].replace("|", "/") for x in r["edx_writes"]) or "none",
        r["primary_category"],
    ))
over_table = []
for d in overlap_detail:
    over_table.append("| %s | %s | %s | %d | %d |" % (
        d["function_entry"],
        ",".join(d["sites_4af2a0"]),
        ",".join(d["sites_4aed70"]),
        len(d["vtable_writes"]), len(d["vtable_loads"]),
    ))
vt_lines = []
for d in overlap_detail:
    for w in d["vtable_writes"][:8]:
        vt_lines.append("- %s func %s writes %s at %s" % (
            d["function_entry"], w["addr"], w["imm"], w["section"],
        ))

summary = []
summary.append("# S506-R506-B forensic summary")
summary.append("")
summary.append("## Input and anchors")
summary.append("")
summary.append("- exe: %s" % EXE)
summary.append("- sha256: %s" % sha256)
summary.append("- size: %d bytes" % len(raw))
summary.append("- image base: %s" % hx(image_base))
summary.append("- sections: %s" % ", ".join("%s %s %d" % (s["name"], hx(s["va"]), s["rawsize"]) for s in sections))
summary.append("- 0x4af2eb bytes: %s expected 89542414 match %s" % (anchor["4af2eb"]["actual"], anchor["4af2eb"]["match"]))
summary.append("- 0x4af889 bytes: %s expected 895c2414 match %s" % (anchor["4af889"]["actual"], anchor["4af889"]["match"]))
summary.append("- 0x4af2a0 entry first16: %s" % anchor["4af2a0_entry"]["first16"])
summary.append("- 0x4af800 entry first16: %s" % anchor["4af800_entry"]["first16"])
summary.append("")
summary.append("## E8 inbound scan")
summary.append("")
summary.append("- lite instructions scanned: %d over %s to %s in 64KB chunks" % (scanned_insns, hx(TEXT_START), hx(TEXT_END)))
summary.append("- E8 sites targeting 0x4af2a0: %d" % len(call_a_list))
for r in call_a_list:
    summary.append("  - %s bytes %s" % (r["site"], r["bytes"]))
summary.append("- E8 sites targeting 0x4aed70: %d" % len(call_b_list))
summary.append("- distinct caller functions 0x4af2a0: %d" % len(set_a))
summary.append("- distinct caller functions 0x4aed70: %d" % len(set_b))
summary.append("- function-level overlap: %d" % len(overlap))
summary.append("")
summary.append("## 13 caller sites detail")
summary.append("")
summary.append("function entry method: nearest preceding ret, then first prologue after it; if no prologue, skip int3/nop padding after ret. All entries are estimates, not linker symbols.")
summary.append("")
summary.append("| call site | estimated func entry | ecx writes in last16 | edx writes in last16 | primary category |")
summary.append("| --- | --- | --- | --- | --- |")
summary.extend(site_table)
summary.append("")
summary.append("parameter category counts: %s" % json.dumps(cat_count, sort_keys=True))
summary.append("parameter flag counts: %s" % json.dumps(flag_count, sort_keys=True))
summary.append("")
summary.append("## Function bodies and definition chains")
summary.append("")
summary.append("- 0x4af2a0 ret at %s, body instructions %d, esp+0x14 writes %d" % (body_a["ret"], body_a["instruction_count"], len(body_a["esp14_writes"])))
for w in body_a["esp14_writes"]:
    summary.append("  - %s %s" % (w["addr"], w["insn"]["ops"]))
summary.append("- 0x4af800 ret at %s, body instructions %d, esp+0x14 writes %d" % (body_f["ret"], body_f["instruction_count"], len(body_f["esp14_writes"])))
for w in body_f["esp14_writes"]:
    summary.append("  - %s %s" % (w["addr"], w["insn"]["ops"]))
summary.append("- edx at 0x4af2eb defining insn: %s class %s" % (
    (evidence["definitions"]["edx_at_0x4af2eb"]["defining_insn"] or {}).get("ops", "none"), edx_cls))
for c in edx_chain:
    summary.append("  - %s %s" % (c.get("addr", "incoming"), c["class"]))
summary.append("- ebx at 0x4af889 defining insn: %s class %s" % (
    (evidence["definitions"]["ebx_at_0x4af889"]["defining_insn"] or {}).get("ops", "none"), ebx_cls))
for c in ebx_chain:
    summary.append("  - %s %s" % (c.get("addr", "incoming"), c["class"]))
summary.append("")
summary.append("## Overlap with 0x4aed70 callers")
summary.append("")
summary.append("| func entry | 0x4af2a0 sites | 0x4aed70 sites | vtable writes | vtable loads |")
summary.append("| --- | --- | --- | --- | --- |")
summary.extend(over_table)
if vt_lines:
    summary.extend(vt_lines)
else:
    summary.append("no data-section immediate write found in overlapping functions")
summary.append("")
summary.append("## Controls")
summary.append("")
summary.append("- positive controls: %s count %d" % (json.dumps(pos_ctrl, sort_keys=True), pos_ctrl["positive_control_count"]))
summary.append("- negative controls: %s all_zero %s" % (json.dumps(neg_ctrl, sort_keys=True), neg_ctrl["negative_control_all_zero"]))
summary.append("")
summary.append("## Verdict")
summary.append("")
summary.append("- verdict: %s" % verdict)
summary.append("- note: %s" % verdict_note)
summary.append("- remaining evidence for win-main: %s" % "; ".join(evidence["hypothesis"]["remaining_evidence_for_win_main"]))
summary.append("")

with open(os.path.join(OUT, "summary.md"), "w", encoding="utf-8") as f:
    f.write("\n".join(summary))

print("=== S506-R506-B one-shot forensic output ===")
print("sha256=%s size=%d image_base=%s" % (sha256, len(raw), hx(image_base)))
print("anchor_4af2eb=%s match=%s anchor_4af889=%s match=%s" % (
    anchor["4af2eb"]["actual"], anchor["4af2eb"]["match"],
    anchor["4af889"]["actual"], anchor["4af889"]["match"]))
print("lite_insns=%d call_4af2a0=%d call_4aed70=%d funcs_a=%d funcs_b=%d overlap=%d" % (
    scanned_insns, len(calls_a), len(calls_b), len(set_a), len(set_b), len(overlap)))
print("call_4af2a0_sites=%s" % ",".join(r["site"] for r in call_a_list))
print("site_categories=%s" % json.dumps(cat_count, sort_keys=True))
print("site_flags=%s" % json.dumps(flag_count, sort_keys=True))
print("edx_def=%s chain=%s" % (edx_cls, "->".join(c["class"] for c in edx_chain)))
print("ebx_def=%s chain=%s" % (ebx_cls, "->".join(c["class"] for c in ebx_chain)))
print("esp14_a=%d esp14_f=%d ret_a=%s ret_f=%s" % (
    len(body_a["esp14_writes"]), len(body_f["esp14_writes"]), body_a["ret"], body_f["ret"]))
print("positive=%s" % json.dumps(pos_ctrl, sort_keys=True))
print("negative=%s" % json.dumps(neg_ctrl, sort_keys=True))
print("verdict=%s note=%s" % (verdict, verdict_note))
print("artifacts=forensic.py,evidence.json,raw_results.json,summary.md")
