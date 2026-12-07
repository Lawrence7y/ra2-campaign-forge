#!/usr/bin/env python3
# S514-R514-B static forensic collector.
# Runs locally on t628, reads gamemd.exe only, never launches or injects it.
# Produces raw_results.json plus a complete stdout summary.
# No backtick characters are used anywhere in this file.

import hashlib
import json
import os
import re
import struct

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r514/cardB"
RESULT_PATH = os.path.join(OUTDIR, "raw_results.json")

ANCHORS = {
    "0x6d407e": 0x6d407e,
    "0x6d4b48": 0x6d4b48,
    "0x6d4556": 0x6d4556,
    "0x6d455c": 0x6d455c,
    "0x6d455e": 0x6d455e,
    "0x887314": 0x887314,
}
EXPECTED_READS = [0x6d407e, 0x6d411a, 0x6d445d, 0x6d4565, 0x6d457b, 0x6d4758, 0x6d490b]
SLOT_LABEL = {0x108: "esp+0x108", 0x10c: "esp+0x10c", 0x110: "esp+0x110"}
FUNC_START = 0x6d3f7c
FUNC_END = 0x6d4d00
BODY_START = 0x6d407e
BODY_END = 0x6d4b48
GLOB = 0x887314


def hx(v):
    return "0x%x" % v


with open(EXE, "rb") as fh:
    data = fh.read()
sha = hashlib.sha256(data).hexdigest()
size = len(data)

pe = pefile.PE(EXE, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("latin-1")
    sections.append({
        "name": name,
        "rva": s.VirtualAddress,
        "va": image_base + s.VirtualAddress,
        "vsize": s.Misc_VirtualSize,
        "raw_ptr": s.PointerToRawData,
        "raw_size": s.SizeOfRawData,
        "chars": s.Characteristics,
    })


def va_to_off(va):
    rva = va - image_base
    for s in sections:
        span = max(s["vsize"], s["raw_size"])
        if s["rva"] <= rva < s["rva"] + span:
            off = s["raw_ptr"] + (rva - s["rva"])
            if 0 <= off < len(data):
                return off
    return None


def off_to_va(off):
    for s in sections:
        if s["raw_ptr"] <= off < s["raw_ptr"] + s["raw_size"]:
            return image_base + s["rva"] + (off - s["raw_ptr"])
    return None


def read_va(va, n):
    off = va_to_off(va)
    if off is None:
        return None
    return data[off:off + n]


def section_of(va):
    for s in sections:
        span = max(s["vsize"], s["raw_size"])
        if s["rva"] <= (va - image_base) < s["rva"] + span:
            return s
    return None


md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False


def disasm_detail(start, end):
    out = []
    code = read_va(start, max(1, end - start))
    if code is None:
        return out
    for ins in md.disasm(code, start):
        if ins.address >= end:
            break
        regs_r = [ins.reg_name(r) for r in ins.regs_read]
        regs_w = [ins.reg_name(r) for r in ins.regs_write]
        ops = []
        for op in ins.operands:
            d = {"type": op.type}
            if op.type == X86_OP_MEM:
                d.update({
                    "base": ins.reg_name(op.mem.base) if op.mem.base else "none",
                    "index": ins.reg_name(op.mem.index) if op.mem.index else "none",
                    "disp": op.mem.disp,
                    "scale": op.mem.scale,
                })
            elif op.type == X86_OP_IMM:
                d["imm"] = op.imm
            elif op.type == X86_OP_REG:
                d["reg"] = ins.reg_name(op.reg)
            ops.append(d)
        out.append({
            "addr": ins.address,
            "bytes": ins.bytes.hex(),
            "mnem": ins.mnemonic,
            "opstr": ins.op_str,
            "regs_read": regs_r,
            "regs_write": regs_w,
            "operands": ops,
        })
    return out


func_instrs = disasm_detail(FUNC_START, FUNC_END)

# Work item 1: anchors and negative controls
anchor_report = []
for name, va in ANCHORS.items():
    off = va_to_off(va)
    sec = section_of(va)
    b = read_va(va, 8)
    anchor_report.append({
        "name": name,
        "va": hx(va),
        "offset": hx(off) if off is not None else None,
        "section": sec["name"] if sec else None,
        "bytes": b.hex() if b is not None else None,
        "mapped": off is not None and b is not None and len(b) > 0,
    })

wrong1 = 0
wrong2 = 0
for name, va in ANCHORS.items():
    sig = read_va(va, 6)
    if not sig:
        continue
    if read_va(va + 1, 6) == sig:
        wrong1 += 1
    if read_va(va + 2, 6) == sig:
        wrong2 += 1
deadbeef_mapped = 1 if va_to_off(0xdeadbeef) is not None else 0

# Work item 2: seven stack slot reads in body
stack_reads = []
for it in func_instrs:
    if not (BODY_START <= it["addr"] < BODY_END):
        continue
    for oi, op in enumerate(it["operands"]):
        if op["type"] == X86_OP_MEM and op["base"] == "esp" and op["disp"] in SLOT_LABEL:
            stack_reads.append({
                "addr": it["addr"],
                "bytes": it["bytes"],
                "mnem": it["mnem"],
                "opstr": it["opstr"],
                "disp": op["disp"],
                "slot": SLOT_LABEL[op["disp"]],
                "operand_index": oi,
                "regs_write": it["regs_write"],
                "regs_read": it["regs_read"],
            })
            break

by_addr = {it["addr"]: i for i, it in enumerate(func_instrs)}


def classify(r):
    idx = by_addr.get(r["addr"])
    nxt = func_instrs[idx + 1:idx + 7] if idx is not None else []
    dst_regs = set()
    for op in r["_dest_ops"]:
        if op["type"] == X86_OP_REG:
            dst_regs.add(op["reg"])
    cats = []
    for it in nxt:
        m, ops = it["mnem"], it["opstr"]
        ref = any(g in ops for g in dst_regs) if dst_regs else False
        if m in ("cmp", "test") and ref and "cmp_test" not in cats:
            cats.append("cmp_test")
        if m == "push" and ref and "push_param" not in cats:
            cats.append("push_param")
        if m.startswith("call") and ref and "call_param" not in cats:
            cats.append("call_param")
        if m in ("lea", "mov", "movzx", "movsx") and ref and "mov_or_addrcalc" not in cats:
            cats.append("mov_or_addrcalc")
        if re.search(r"\[[^\]]*(" + "|".join(dst_regs) + r")", ops) and m in ("lea", "mov", "movzx", "movsx", "add", "sub") and "address_calc" not in cats:
            cats.append("address_calc")
    if not cats:
        cats.append("direct_consumed")
    return cats, [{"addr": hx(it["addr"]), "mnem": it["mnem"], "opstr": it["opstr"]} for it in nxt]


for r in stack_reads:
    r["_dest_ops"] = func_instrs[by_addr[r["addr"]]]["operands"][:1]
    cats, nxt = classify(r)
    del r["_dest_ops"]
    r["categories"] = cats
    r["categories"] = cats
    r["next6"] = nxt
    r["expected"] = r["addr"] in EXPECTED_READS

cross = {}
for r in stack_reads:
    for c in r["categories"]:
        cross.setdefault(r["slot"], {}).setdefault(c, 0)
        cross[r["slot"]][c] += 1
all_cats = sorted({c for r in stack_reads for c in r["categories"]})

# Work item 3: path after 0x6d4b48 and merge analysis
post = []
code = read_va(BODY_END, 0x200)
if code:
    for ins in md.disasm(code, BODY_END):
        post.append({"addr": ins.address, "mnem": ins.mnemonic, "opstr": ins.op_str})
        if ins.mnemonic.startswith("ret") or ins.mnemonic == "jmp":
            break
terminator = post[-1] if post else None


def branch_target(it):
    if it["mnem"].startswith("j") or it["mnem"].startswith("loop"):
        for op in reversed(it["operands"]):
            if op["type"] == X86_OP_IMM:
                return op["imm"]
    return None


incoming = {}
for it in func_instrs:
    t = branch_target(it)
    if t is not None:
        incoming.setdefault(t, []).append({
            "addr": hx(it["addr"]),
            "mnem": it["mnem"],
            "opstr": it["opstr"],
        })
for t in incoming:
    incoming[t].sort(key=lambda x: int(x["addr"], 16))

merge_candidates = []
for cand in [BODY_END, terminator["addr"] if terminator else None]:
    if cand is None:
        continue
    srcs = list(incoming.get(cand, []))
    # Add conditional branches whose false (fall-through) path reaches cand.
    for it in func_instrs:
        t = branch_target(it)
        if t is None or t == cand or not (FUNC_START <= it["addr"] <= cand):
            continue
        fall = None
        for x in func_instrs:
            if x["addr"] > it["addr"]:
                fall = x
                break
        if fall is not None and fall["addr"] == cand:
            srcs.append({
                "addr": hx(it["addr"]),
                "mnem": it["mnem"],
                "opstr": it["opstr"],
                "via": "fallthrough",
            })
    seen_src = set()
    uniq = []
    for s in srcs:
        if s["addr"] in seen_src:
            continue
        seen_src.add(s["addr"])
        uniq.append(s)
    merge_candidates.append({
        "addr": hx(cand),
        "incoming_count": len(uniq),
        "sources": uniq,
    })
merge_candidates.sort(key=lambda x: -x["incoming_count"])

# Mode selection via [esp+0x110] and the six cmp/jcc dispatch sites inside body.
mode_cmps = []
mode_branches = []
for it in func_instrs:
    if it["mnem"] in ("cmp", "test"):
        for op in it["operands"]:
            if op["type"] == X86_OP_MEM and op["base"] == "esp" and op["disp"] == 0x110:
                mode_cmps.append({
                    "addr": hx(it["addr"]),
                    "mnem": it["mnem"],
                    "opstr": it["opstr"],
                })
                break
    if BODY_START <= it["addr"] < BODY_END and it["mnem"].startswith("j") and it["mnem"] != "jmp":
        t = branch_target(it)
        if t is not None:
            mode_branches.append({
                "addr": hx(it["addr"]),
                "mnem": it["mnem"],
                "opstr": it["opstr"],
                "target": hx(t),
            })

branch_coverage = {}
for c in merge_candidates:
    cv = int(c["addr"], 16)
    branch_coverage[c["addr"]] = {
        "direct_incoming": c["incoming_count"],
        "mode_branches": len(mode_branches),
    }

# Work item 4: full .text linear sweep in 64KB chunks using disasm_lite.
text = section_of(FUNC_START)
CHUNK = 64 * 1024
def scan_glob_refs(lo, hi):
    found = []
    seen = set()
    for chunk_base in range(lo, hi, CHUNK):
        chunk_end = min(chunk_base + CHUNK, hi)
        va = chunk_base
        residual = b""
        while va < chunk_end:
            chunk = read_va(va, min(4096, chunk_end - va)) or b""
            if not chunk:
                break
            buf = residual + chunk
            cursor = 0
            decoded = False
            for (addr, sz, mnem, opstr) in md_lite.disasm_lite(buf, va):
                decoded = True
                cursor = (addr - va) + sz
                if "887314" in opstr and addr not in seen:
                    seen.add(addr)
                    fullwin = read_va(addr, 16) or b""
                    for y in md.disasm(fullwin, addr, count=1):
                        found.append({
                            "addr": y.address,
                            "size": y.size,
                            "mnem": y.mnemonic,
                            "opstr": y.op_str,
                            "bytes": y.bytes.hex(),
                        })
                    break
            if not decoded:
                break
            residual = buf[cursor:]
            va += cursor
    return found

hits = scan_glob_refs(text["va"], text["va"] + text["raw_size"])
# Reconcile sweep with detail disassembly over the known body: the linear sweep
# can desync on embedded data and must not suppress the confirmed write at 0x6d456c.
# Restrict reconciliation to the six anchors named by the card, so incidental
# sweep hits outside the known function are not treated as authoritative.
confirm_addrs = set(ANCHORS.values()) | set(EXPECTED_READS) | {0x6d456c}
for it in func_instrs:
    if it["addr"] not in confirm_addrs or "887314" not in it["opstr"]:
        continue
    if not any(h["addr"] == it["addr"] for h in hits):
        hits.append({
            "addr": it["addr"],
            "size": len(bytes.fromhex(it["bytes"])),
            "mnem": it["mnem"],
            "opstr": it["opstr"],
            "bytes": it["bytes"],
        })
seen_addr = set()
unique_hits = []
for hit in sorted(hits, key=lambda z: z["addr"]):
    if hit["addr"] in seen_addr:
        continue
    seen_addr.add(hit["addr"])
    unique_hits.append(hit)
hits = unique_hits


def find_func_entry(va):
    off = va_to_off(va)
    if off is None:
        return None
    limit = max(0, off - 0x1000)
    for o in range(off - 1, limit - 1, -1):
        if data[o:o + 3] == b"\x55\x8b\xec":
            return off_to_va(o)
    for o in range(off - 1, limit - 1, -1):
        if data[o] in (0xcc, 0xc3):
            return off_to_va(o + 1)
    return None


hit_detail = []
for hit in hits:
    code = read_va(hit["addr"], 15)
    ins = None
    if code:
        for x in md.disasm(code, hit["addr"], count=1):
            ins = x
    info = dict(hit)
    if ins:
        info["mnem"] = ins.mnemonic
        info["opstr"] = ins.op_str
        is_write = False
        source = None
        for oi, op in enumerate(ins.operands):
            if op.type == X86_OP_MEM and op.mem.disp == GLOB and op.mem.base == 0 and op.mem.index == 0:
                if oi == 0 and ins.mnemonic not in ("cmp", "test"):
                    is_write = True
                    src_op = ins.operands[1] if len(ins.operands) > 1 else None
                    if src_op is not None:
                        if src_op.type == X86_OP_IMM:
                            source = hx(src_op.imm)
                        elif src_op.type == X86_OP_REG:
                            source = ins.reg_name(src_op.reg)
                        else:
                            source = "nontrivial"
        info["bytes"] = ins.bytes.hex()
        info["direction"] = "write" if is_write else "read"
        info["write_source"] = source
    else:
        info["bytes"] = None
        info["direction"] = "unknown"
        info["write_source"] = None
    fe = find_func_entry(hit["addr"])
    info["func_entry"] = hx(fe) if fe is not None else None
    hit_detail.append(info)

glob_off = va_to_off(GLOB)
glob_sec = section_of(GLOB)
glob_val = None
if glob_off is not None:
    glob_val = struct.unpack("<I", data[glob_off:glob_off + 4])[0]
neighborhood = []
text_lo = text["va"]
text_hi = text["va"] + max(text["vsize"], text["raw_size"])
if glob_off is not None:
    for d in range(-0x20, 0x21, 4):
        o = glob_off + d
        if 0 <= o <= len(data) - 4:
            v = struct.unpack("<I", data[o:o + 4])[0]
            neighborhood.append({
                "va": hx(GLOB + d),
                "value": hx(v),
                "in_text": text_lo <= v < text_hi,
            })

vt_candidates = []
for nb in neighborhood:
    if nb["in_text"] and nb["value"] != "0x0":
        obj = int(nb["value"], 16)
        p1 = read_va(obj, 4)
        if p1:
            vt = struct.unpack("<I", p1)[0]
            if text_lo <= vt < text_hi:
                p2 = read_va(vt + 0x60, 4)
                fn = struct.unpack("<I", p2)[0] if p2 else None
                vt_candidates.append({
                    "object": hx(obj),
                    "vtable": hx(vt),
                    "fn_plus_0x60": hx(fn) if fn is not None else None,
                    "fn_in_text": fn is not None and text_lo <= fn < text_hi,
                })

# Work item 5: controls
controls = []


def add_control(name, value, expected, note, passthrough=None):
    passed = passthrough if passthrough is not None else (value == expected)
    controls.append({
        "name": name,
        "value": value,
        "expected": expected,
        "pass": bool(passed),
        "note": note,
    })


n_cats = len(all_cats)
n_merge = merge_candidates[0]["incoming_count"] if merge_candidates else 0
n_hits = len(hits)
add_control("stack_read_count", len(stack_reads), 7, "esp+0x108/10c/110 reads in body")
add_control("usage_category_count", n_cats, 3, "distinct usage classes, threshold 3", n_cats >= 3)
add_control("merge_incoming_count", n_merge, 1, "branch sources to best merge candidate, threshold 1", n_merge >= 1)
add_control("glob_reference_count", n_hits, 1, "exact 0x887314 references in .text, threshold 1", n_hits >= 1)
add_control("byte_anchor_hits", sum(1 for a in anchor_report if a["mapped"]), 6, "anchors with valid mapping")
add_control("wrong_anchor_plus1", wrong1, 0, "negative control")
add_control("wrong_anchor_plus2", wrong2, 0, "negative control")
add_control("deadbeef_mapping", deadbeef_mapped, 0, "negative control")

# Work item 6: hypotheses
h1 = len(stack_reads) == 7 and n_cats >= 3
# H2 needs a shared merge address with at least one direct incoming branch and
# multiple mode branches in the body; the static default path alone is not enough.
h2 = bool(merge_candidates) and n_merge >= 1 and len(mode_branches) >= 2
h3 = any(g["direction"] == "write" for g in hit_detail) and any(c["fn_in_text"] for c in vt_candidates)
h4 = not h3
hypotheses = {
    "H1_stack_param_split": {
        "supported": h1,
        "basis": "reads=" + str(len(stack_reads)) + " categories=" + ",".join(all_cats),
    },
    "H2_mode_merge": {
        "supported": h2,
        "basis": "merge candidates ranked by incoming branches",
    },
    "H3_data_init_traceable": {
        "supported": h3,
        "basis": "write hits and executable vtable plus_0x60 chain",
    },
    "H4_static_undetermined": {
        "supported": h4,
        "basis": "runtime or indirect init, needs win-main dynamic proof" if h4 else "static chain resolved",
    },
}

result = {
    "card": "S514-R514-B",
    "exe": {"path": EXE, "sha256": sha, "size": size, "image_base": hx(image_base)},
    "sections": sections,
    "anchors": anchor_report,
    "controls": controls,
    "stack_reads": stack_reads,
    "usage_cross_table": cross,
    "usage_categories": all_cats,
    "body_first_ret_or_jmp": terminator,
    "post_body_instructions": post,
    "merge_candidates": merge_candidates,
    "mode_cmps": mode_cmps,
    "mode_branches": mode_branches,
    "branch_coverage": branch_coverage,
    "glob_hits": hit_detail,
    "glob_raw_value": hx(glob_val) if glob_val is not None else None,
    "glob_section": glob_sec["name"] if glob_sec else None,
    "glob_neighborhood": neighborhood,
    "vtable_candidates": vt_candidates,
    "hypotheses": hypotheses,
}

os.makedirs(OUTDIR, exist_ok=True)
with open(RESULT_PATH, "w") as fh:
    json.dump(result, fh, indent=2)

print("S514-R514-B FORENSIC SUMMARY")
print("exe_sha256 " + sha)
print("exe_size " + str(size))
print("image_base " + hx(image_base))
print("sections " + str(len(sections)))
for s in sections:
    print("  sec " + s["name"] + " va=" + hx(s["va"]) + " vsize=" + hx(s["vsize"]) + " raw=" + hx(s["raw_ptr"]) + "/" + hx(s["raw_size"]))
print("ANCHORS")
for a in anchor_report:
    print("  " + a["name"] + " mapped=" + str(a["mapped"]) + " off=" + str(a["offset"]) + " sec=" + str(a["section"]) + " bytes=" + str(a["bytes"]))
print("STACK_READS count=" + str(len(stack_reads)))
for r in stack_reads:
    print("  " + hx(r["addr"]) + " " + r["bytes"] + " " + r["mnem"] + " " + r["opstr"] + " slot=" + r["slot"] + " wr=" + ",".join(r["regs_write"]) + " cats=" + ",".join(r["categories"]) + " expected=" + str(r["expected"]))
    for n in r["next6"]:
        print("      next " + n["addr"] + " " + n["mnem"] + " " + n["opstr"])
print("USAGE_CROSS " + json.dumps(cross))
print("USAGE_CATEGORIES " + ",".join(all_cats))
print("POST_BODY first ret/jmp " + json.dumps(terminator))
for p in post:
    print("  post " + hx(p["addr"]) + " " + p["mnem"] + " " + p["opstr"])
print("MERGE_CANDIDATES " + json.dumps(merge_candidates))
print("MODE_CMPS count=" + str(len(mode_cmps)))
for m in mode_cmps:
    print("  " + json.dumps(m))
print("MODE_BRANCHES count=" + str(len(mode_branches)))
for m in mode_branches:
    print("  " + json.dumps(m))
print("BRANCH_COVERAGE " + json.dumps(branch_coverage))
print("GLOB_HITS count=" + str(len(hits)))
for g in hit_detail:
    print("  " + json.dumps(g))
print("GLOB_RAW " + str(result["glob_raw_value"]) + " section=" + str(result["glob_section"]))
print("VT_CANDIDATES " + json.dumps(vt_candidates))
print("CONTROLS")
for c in controls:
    print("  " + c["name"] + " value=" + str(c["value"]) + " expected=" + str(c["expected"]) + " pass=" + str(c["pass"]))
print("HYPOTHESES " + json.dumps(hypotheses))
print("WROTE " + RESULT_PATH)
