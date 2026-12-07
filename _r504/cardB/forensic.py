#!/usr/bin/env python3
# S504-R504-B forensic script. One shot, static only.
# Primary inbound sweep reproduces R503 md.disasm 64KB chunked scan.
# No full-text detail disasm; detail only on callee interval and 104 local windows.
import hashlib
import json
import os
import bisect
from collections import Counter

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r504/cardB"
TARGET = 0x4AED70
RET_SITE = 0x4AF292
READ_SITE = 0x4AF26E
CHUNK = 0x10000

os.makedirs(OUT, exist_ok=True)
data = open(EXE, "rb").read()
file_size = len(data)
file_sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(EXE, fast_load=True)
imagebase = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    nm = s.Name.rstrip(b"\x00").decode("latin-1", "replace")
    sections.append({
        "name": nm,
        "virtual_address": int(s.VirtualAddress),
        "virtual_size": int(s.Misc_VirtualSize),
        "raw_offset": int(s.PointerToRawData),
        "raw_size": int(s.SizeOfRawData),
    })
text = None
for s in sections:
    if s["name"].lower() == ".text":
        text = s
        break
if text is None:
    raise RuntimeError("no .text section")
text_rva = text["virtual_address"]
text_rva_hi = text_rva + text["virtual_size"]
text_va = imagebase + text_rva


def rva_to_off(rva):
    return pe.get_offset_from_rva(rva)


def va_to_off(va):
    return rva_to_off(va - imagebase)


def parse_imm(s):
    s = s.strip()
    try:
        return int(s, 0)
    except Exception:
        return None


# ---------- anchor checks ----------
anchors = {
    "ret_imm16_0x38": (RET_SITE, bytes.fromhex("c23800")),
    "mov_ecx_esp14": (READ_SITE, bytes.fromhex("8b4c2414")),
    "mov_eax_ecx": (0x4AF277, bytes.fromhex("8b01")),
    "call_eax": (0x4AF27B, bytes.fromhex("ff10")),
}
anchor_results = {}
deadbeef = bytes.fromhex("deadbeef")
deadbeef_at_anchors = 0
for name, (va, exp) in anchors.items():
    off = va_to_off(va)
    actual = data[off:off + len(exp)]
    a1 = data[off + 1:off + 1 + len(exp)]
    a2 = data[off + 2:off + 2 + len(exp)]
    db = data[off:off + 4] == deadbeef
    if db:
        deadbeef_at_anchors += 1
    anchor_results[name] = {
        "va": hex(va),
        "expected": exp.hex(),
        "actual": actual.hex(),
        "ok": actual == exp,
        "wrong_plus1_matches": a1 == exp,
        "wrong_plus2_matches": a2 == exp,
        "deadbeef_here": db,
    }
deadbeef_literal_text = 0
for s in sections:
    if s["name"].lower() == ".text":
        blob = data[s["raw_offset"]:s["raw_offset"] + s["raw_size"]]
        deadbeef_literal_text = blob.count(deadbeef)
        break

# ---------- primary chunked sweep (R503口径) ----------
md_primary = Cs(CS_ARCH_X86, CS_MODE_32)
md_primary.detail = False
md_primary.skipdata = False
prim_insns = []
starts = []
inbound = []
total_e8_in_text = 0
for va in range(text_rva, text_rva_hi, CHUNK):
    off = rva_to_off(va)
    chunk_size = min(CHUNK, text_rva_hi - va)
    base_va = imagebase + va
    for insn in md_primary.disasm(data[off:off + chunk_size], base_va):
        prim_insns.append((insn.address, insn.size, insn.mnemonic, insn.op_str))
        starts.append(insn.address)
        if insn.mnemonic != "call" or not insn.bytes.startswith(b"\xe8"):
            continue
        total_e8_in_text += 1
        rel = int.from_bytes(insn.bytes[1:5], "little", signed=True)
        if insn.address + 5 + rel == TARGET:
            inbound.append(insn.address)
inbound = sorted(set(inbound))

# ---------- independent byte-mode E8 rel32 scan ----------
byte_sites = []
for rva in range(text_rva, text_rva_hi):
    off = rva_to_off(rva)
    if off + 5 > len(data) or data[off] != 0xE8:
        continue
    rel = int.from_bytes(data[off + 1:off + 5], "little", signed=True)
    if imagebase + rva + 5 + rel == TARGET:
        byte_sites.append(imagebase + rva)
byte_sites = sorted(set(byte_sites))

# ---------- disasm_lite inventory and skipdata口径 ----------
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
lite_inventory = 0
lite_call_count = 0
for va in range(text_rva, text_rva_hi, CHUNK):
    off = rva_to_off(va)
    chunk_size = min(CHUNK, text_rva_hi - va)
    for a, sz, m, o in md_lite.disasm_lite(data[off:off + chunk_size], imagebase + va):
        lite_inventory += 1
        if m == "call" and sz == 5:
            lite_call_count += 1

md_skip = Cs(CS_ARCH_X86, CS_MODE_32)
md_skip.detail = False
md_skip.skipdata = True
skip_sites = []
for va in range(text_rva, text_rva_hi, CHUNK):
    off = rva_to_off(va)
    chunk_size = min(CHUNK, text_rva_hi - va)
    for insn in md_skip.disasm(data[off:off + chunk_size], imagebase + va):
        if insn.mnemonic != "call" or not insn.bytes.startswith(b"\xe8"):
            continue
        rel = int.from_bytes(insn.bytes[1:5], "little", signed=True)
        if insn.address + 5 + rel == TARGET:
            skip_sites.append(insn.address)
skip_sites = sorted(set(skip_sites))

# ---------- callee interval detail ----------
md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True
md_detail.skipdata = False
entry_off = va_to_off(TARGET)
read_off = va_to_off(READ_SITE)
ret_off = va_to_off(RET_SITE)
callee_insns = []
for ins in md_detail.disasm(data[entry_off:ret_off + 3], TARGET):
    callee_insns.append({
        "addr": hex(ins.address),
        "mnemonic": ins.mnemonic,
        "op_str": ins.op_str,
        "bytes": ins.bytes.hex(),
    })

# strict prologue shift: contiguous initial push reg / sub esp
strict_shift = 0
strict_done = False
strict_log = []
for rec in callee_insns:
    if rec["addr"] == hex(READ_SITE):
        break
    m = rec["mnemonic"]
    o = rec["op_str"]
    delta = 0
    if m == "push" and o in ("ebx", "esi", "edi", "ebp"):
        delta = 4
    elif m == "sub" and o.startswith("esp,"):
        v = parse_imm(o.split(",", 1)[1])
        if v and v > 0:
            delta = v
    if delta and not strict_done:
        strict_shift += delta
        strict_log.append((rec["addr"], m, o, delta))
    else:
        strict_done = True

# linear net shift over entry..READ_SITE-1, counting push/pop/sub/add esp
linear_shift = 0
linear_log = []
for rec in callee_insns:
    if rec["addr"] == hex(READ_SITE):
        break
    m = rec["mnemonic"]
    o = rec["op_str"]
    delta = 0
    if m in ("pusha", "pushad"):
        delta = 32
    elif m in ("popa", "popad"):
        delta = -32
    elif m.startswith("push"):
        delta = 4
    elif m == "pop":
        delta = -4
    elif m == "sub" and o.startswith("esp,"):
        v = parse_imm(o.split(",", 1)[1])
        if v is not None:
            delta = v
    elif m == "add" and o.startswith("esp,"):
        v = parse_imm(o.split(",", 1)[1])
        if v is not None:
            delta = -v
    if delta:
        linear_shift += delta
        linear_log.append((rec["addr"], m, o, delta))


def arg_index_from_shift(shift):
    # after entry, [esp] = return address, arg1 at [esp+4]
    disp = 0x14 + shift
    if disp < 4 or (disp - 4) % 4:
        return None
    return (disp - 4) // 4


k_strict = arg_index_from_shift(strict_shift)
k_linear = arg_index_from_shift(linear_shift)
k_noshift = arg_index_from_shift(0)

# writes to [esp+0x14] inside callee
writes14 = []
for rec in callee_insns:
    o = rec["op_str"]
    if o.startswith(("dword ptr [esp + 0x14]", "word ptr [esp + 0x14]", "byte ptr [esp + 0x14]")):
        writes14.append((rec["addr"], rec["mnemonic"], o))

# ---------- per-site analysis ----------
net_counter = Counter()
net_class = Counter()
net_reps = {}
walk_flags = Counter()
post_adjust_sites = []
post_adjust_ops = Counter()
push_class_counts = Counter()
slot_src = Counter()
slot_reps = {}
alt_slot_src = Counter()
site_records = []

REGNAMES = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"}


def push_kind(m, o, operand=None):
    if m in ("pusha", "pushad"):
        return "push_all", None
    if m in ("pushf", "pushfd", "pushfw"):
        return "push_flags", None
    if m != "push":
        return None, None
    if operand is not None:
        if operand.type == X86_OP_IMM:
            return "push_imm", None
        if operand.type == X86_OP_REG:
            return "push_reg", md_detail.reg_name(operand.reg)
        if operand.type == X86_OP_MEM:
            return "push_mem", None
    if o.startswith("0x") or o.lstrip("-").isdigit():
        return "push_imm", None
    if o in REGNAMES:
        return "push_reg", o
    if "[" in o:
        return "push_mem", None
    return "push_other", None


for call_va in inbound:
    idx = bisect.bisect_left(starts, call_va)
    if idx >= len(starts) or starts[idx] != call_va:
        continue

    # net stack walk backwards using primary-sweep instructions (no detail)
    net = 0
    hit_ret = False
    hit_frame_boundary = False
    walk_limit = 24
    for j in range(idx - 1, max(-1, idx - 1 - walk_limit), -1):
        a, sz, m, o = prim_insns[j]
        if m.startswith("ret") or m in ("iret", "iretd"):
            hit_ret = True
            break
        if m in ("leave", "enter"):
            hit_frame_boundary = True
            break
        kind, rn = push_kind(m, o)
        if kind == "push_all":
            net += 32
            continue
        if kind == "push_flags":
            net += 4
            continue
        if kind is not None and kind.startswith("push"):
            net += 4
            continue
        if m == "pop":
            net -= 4
            continue
        parts = o.split(",", 1)
        if len(parts) == 2 and parts[0].strip() == "esp":
            v = parse_imm(parts[1])
            if v is not None:
                if m == "sub":
                    net += v
                elif m == "add":
                    net -= v
                elif m in ("mov", "lea"):
                    hit_frame_boundary = True
                    break
    net_counter[net] += 1
    if hit_frame_boundary:
        cls = "unattributable"
        walk_flags["hit_frame_boundary"] += 1
    elif net == 0x38:
        cls = "exact_0x38"
    elif net < 0x38:
        cls = "less_than_0x38"
    else:
        cls = "greater_than_0x38"
    if hit_ret:
        walk_flags["hit_ret"] += 1
    net_class[cls] += 1
    net_reps.setdefault(cls, []).append(hex(call_va))

    # detail on local window: previous 24 and next 8
    pre_idx = max(0, idx - 24)
    win_start = prim_insns[pre_idx][0]
    end_idx = min(idx + 9, len(prim_insns))
    win_end_addr = prim_insns[end_idx - 1][0] + prim_insns[end_idx - 1][1]
    woff = va_to_off(win_start)
    wend = va_to_off(win_end_addr) if win_end_addr < text_va + text["virtual_size"] else len(data)
    win = data[woff:wend]
    insns = list(md_detail.disasm(win, win_start))
    ci = None
    for j, ins in enumerate(insns):
        if ins.address == call_va:
            ci = j
            break
    if ci is None:
        continue
    prev24 = insns[max(0, ci - 24):ci]
    post8 = insns[ci + 1:ci + 9]
    prev8 = prev24[-8:]

    # post-call esp adjustment
    adjusted = False
    for ins in post8:
        parts = ins.op_str.split(",", 1)
        if parts and parts[0].strip() == "esp" and ins.mnemonic in ("add", "sub", "lea", "mov", "and", "or"):
            adjusted = True
            post_adjust_ops[ins.mnemonic] += 1
    if adjusted:
        post_adjust_sites.append(hex(call_va))

    # push classification in previous 8
    pushes8 = []
    for ins in prev8:
        kind, rn = push_kind(ins.mnemonic, ins.op_str, ins.operands[0] if ins.operands else None)
        if kind is None:
            continue
        pushes8.append((ins, kind, rn))
        push_class_counts[kind] += 1

    # register source tracking
    regsrc = {}
    for ins in prev8:
        parts = ins.op_str.split(",", 1)
        if len(parts) != 2:
            continue
        dst = parts[0].strip()
        if dst in REGNAMES and ins.mnemonic in ("mov", "lea", "xor", "and", "or"):
            regsrc[dst] = (ins.mnemonic, ins.op_str)

    def classify_push(ins, kind, rn):
        if kind == "push_imm":
            return "imm"
        if kind == "push_mem":
            return "mem"
        if kind == "push_reg" and rn is not None:
            src = regsrc.get(rn)
            if src is None:
                return "reg_unknown"
            if src[0] == "lea":
                return "lea_ptr"
            if src[0] == "mov" and "[" in src[1]:
                return "load_mem"
            if src[0] == "mov":
                return "mov_reg_or_imm"
            if src[0] == "xor":
                return "zero"
            return "other_reg_src"
        return "other"

    # primary target slot: k_strict from prologue-shifted callee frame
    if k_strict is not None and 1 <= k_strict <= len(pushes8):
        cat = classify_push(*pushes8[-k_strict])
    elif k_strict is not None and k_strict > 14:
        cat = "not_caller_arg_callee_local"
    else:
        cat = "slot_outside_prev8_or_unknown"
    slot_src[cat] += 1
    slot_reps.setdefault(cat, []).append(hex(call_va))

    # alternative interpretation with no prologue shift (k=5)
    if k_noshift is not None and 1 <= k_noshift <= len(pushes8):
        alt_cat = classify_push(*pushes8[-k_noshift])
    else:
        alt_cat = "slot_outside_prev8_or_unknown"
    alt_slot_src[alt_cat] += 1

    site_records.append({
        "va": hex(call_va),
        "net_push_bytes": net,
        "net_class": cls,
        "hit_ret_in_walk": hit_ret,
        "hit_frame_boundary": hit_frame_boundary,
        "push8": [(hex(i.address), k, r) for i, k, r in pushes8],
        "post_esp_adjust": adjusted,
        "target_slot_category": cat,
        "alt_noshift_slot_category": alt_cat,
    })

# ---------- controls ----------
positive = {
    "inbound_e8_gt0": len(inbound) > 0,
    "stack_balance_samples_gt0": sum(net_class.values()) > 0,
    "target_slot_source_samples_gt0": sum(slot_src.values()) > 0,
}
negative = {
    "wrong_anchor_plus1_all_zero": all(not v["wrong_plus1_matches"] for v in anchor_results.values()),
    "wrong_anchor_plus2_all_zero": all(not v["wrong_plus2_matches"] for v in anchor_results.values()),
    "deadbeef_at_anchors_zero": deadbeef_at_anchors == 0,
}

exact = net_class.get("exact_0x38", 0)
less = net_class.get("less_than_0x38", 0)
greater = net_class.get("greater_than_0x38", 0)
unknown = net_class.get("unattributable", 0)
total = len(inbound)
if exact >= total * 8 // 10 and unknown <= total // 10:
    verdict = "H1"
    verdict_note = "majority of call sites supply 0x38 bytes; stdcall 14 args supported"
elif unknown > total // 2:
    verdict = "H4"
    verdict_note = "too many sites unattributable after frame-boundary walk"
elif less + greater > total // 3 and exact < total * 8 // 10:
    verdict = "H2"
    verdict_note = "push counts spread across multiple values; not a single stable 0x38 ABI"
elif slot_src.get("lea_ptr", 0) > total // 2:
    verdict = "H3"
    verdict_note = "target slot dominated by lea-reg then push-reg parameter block pattern"
else:
    verdict = "H1_partial"
    verdict_note = "0x38 is the plurality but not universal; callee slot mapping needs qualification"

evidence = {
    "card": "S504-R504-B",
    "binary": {
        "path": EXE,
        "sha256": file_sha,
        "size": file_size,
        "image_base": hex(imagebase),
        "sections": sections,
        "text_rva": hex(text_rva),
        "text_va": hex(text_va),
        "text_virtual_size": text["virtual_size"],
        "text_raw_size": text["raw_size"],
    },
    "anchors": anchor_results,
    "deadbeef_literal_in_text": deadbeef_literal_text,
    "deadbeef_at_anchors": deadbeef_at_anchors,
    "e8_counts": {
        "md_disasm_chunked_skipdata_false": len(inbound),
        "total_e8_calls_in_text_primary": total_e8_in_text,
        "disasm_lite_inventory": lite_inventory,
        "disasm_lite_call_count": lite_call_count,
        "pure_byte_mode_independent": len(byte_sites),
        "skipdata_true_inflation_口径_only": len(skip_sites),
        "primary_equals_byte_mode": inbound == byte_sites,
        "primary_sites_not_in_byte_mode": [hex(x) for x in sorted(set(inbound) - set(byte_sites))][:20],
        "byte_sites_not_in_primary": [hex(x) for x in sorted(set(byte_sites) - set(inbound))][:20],
        "r503_expected": 104,
        "r503_reproduced": len(inbound) == 104,
        "first_10": [hex(x) for x in inbound[:10]],
    },
    "callee_frame": {
        "entry": hex(TARGET),
        "read_esp14": hex(READ_SITE),
        "strict_prologue_shift": strict_shift,
        "strict_prologue_log": strict_log,
        "linear_net_shift_to_read": linear_shift,
        "linear_shift_log": linear_log,
        "arg_index_k_strict": k_strict,
        "arg_index_k_linear": k_linear,
        "arg_index_k_noshift": k_noshift,
        "arg_count_from_ret_imm16": 0x38 // 4,
        "target_slot_is_caller_arg": k_strict is not None and 1 <= k_strict <= 14,
        "writes_to_esp_0x14_in_callee": writes14,
    },
    "net_push_histogram": {str(k): v for k, v in sorted(net_counter.items())},
    "net_push_classes": dict(net_class),
    "net_push_representatives": {k: v[:8] for k, v in net_reps.items()},
    "walk_flags": dict(walk_flags),
    "push8_class_counts": dict(push_class_counts),
    "slot_source_counts": dict(slot_src),
    "slot_source_representatives": {k: v[:8] for k, v in slot_reps.items()},
    "alt_noshift_slot_source_counts": dict(alt_slot_src),
    "post_call_esp_adjust": {
        "sites_with_adjust": len(post_adjust_sites),
        "representative_sites": post_adjust_sites[:16],
        "op_counts": dict(post_adjust_ops),
    },
    "hypothesis": {"verdict": verdict, "note": verdict_note},
    "controls": {"positive": positive, "negative": negative},
    "site_records": site_records,
}

with open(os.path.join(OUT, "raw_results.json"), "w", encoding="utf-8") as f:
    json.dump(evidence, f, indent=2, ensure_ascii=False)
with open(os.path.join(OUT, "evidence.json"), "w", encoding="utf-8") as f:
    json.dump(evidence, f, indent=2, ensure_ascii=False)

hist_lines = "\n".join("  net_push_bytes %s : %d site(s)" % (k, v) for k, v in sorted(net_counter.items()))
rep_lines = "\n".join("  %s : %s" % (k, ", ".join(v[:8])) for k, v in net_reps.items())
slot_lines = "\n".join("  %s : %d" % (k, v) for k, v in sorted(slot_src.items(), key=lambda x: -x[1]))
alt_lines = "\n".join("  %s : %d" % (k, v) for k, v in sorted(alt_slot_src.items(), key=lambda x: -x[1]))
push_lines = "\n".join("  %s : %d" % (k, v) for k, v in sorted(push_class_counts.items(), key=lambda x: -x[1]))
anchor_lines = "\n".join(
    "  %s va=%s expected=%s actual=%s ok=%s plus1=%s plus2=%s" % (
        k, v["va"], v["expected"], v["actual"], v["ok"], v["wrong_plus1_matches"], v["wrong_plus2_matches"]
    ) for k, v in anchor_results.items()
)
sec_lines = "\n".join(
    "  %s va=%08x vsize=%d raw=%d rsize=%d" % (
        s["name"], imagebase + s["virtual_address"], s["virtual_size"], s["raw_offset"], s["raw_size"]
    ) for s in sections
)
write14_lines = "\n".join("  %s %s %s" % w for w in writes14[:20])

summary = """S504-R504-B forensic summary

Binary
  sha256 = %s
  size = %d bytes
  ImageBase = %s
  .text RVA = %s VA = %s vsize = %d raw_size = %d
Sections
%s

Anchor verification
%s
  deadbeef literal in .text = %d
  deadbeef at anchors = %d

E8 inbound count to 0x4aed70
  primary md.disasm chunked skipdata=False = %d
  total E8 calls in .text primary sweep = %d
  disasm_lite inventory = %d call mnemonics = %d
  pure byte E8 rel32 scan = %d
  skipdata=True inflation (口径 only) = %d
  primary equals byte mode = %s
  R503 expected 104 reproduced = %s
  first 10 sites = %s

Callee frame at 0x4af26e
  strict prologue shift = %d bytes (log %s)
  linear net shift entry to read = %d bytes
  arg index k strict = %s
  arg index k linear = %s
  arg index k no-shift = %s
  arg count from ret imm16 = %d
  target slot is caller arg = %s
  writes to [esp+0x14] in callee (first 20)
%s

Net push bytes from backward walk up to 24 instructions
%s
Classes
  exact_0x38 = %d
  less_than_0x38 = %d
  greater_than_0x38 = %d
  unattributable = %d
Walk flags = %s
Representatives
%s

Push kinds in previous 8 instructions
%s

Callee [esp+0x14] target slot source categories (prologue-shifted k)
%s

Alternative no-shift k=5 slot source categories (comparison only)
%s

Post-call esp adjustments within 8 instructions
  sites with add/sub/mov/lea esp = %d
  op counts = %s
  representatives = %s

Controls
  positive = %s
  negative = %s

Hypothesis judgement
  verdict = %s
  note = %s

H1 standard stdcall 14 args: supported if exact_0x38 dominates and target slot maps to a caller arg.
H2 variable ABI: would show push counts spread across multiple values with no dominant 0x38.
H3 parameter block pointer: would show lea-reg then push-reg dominating the target slot.
H4 static undecidable: would show many unattributable sites or indirect/jump-table origins.

Still missing
  Runtime object identity behind the target slot cannot be proved statically; needs win-main dynamic sampling.
  Callee linear net shift ignores callee-side ret imm16 cleanup of nested stdcall calls.
""" % (
    file_sha, file_size, hex(imagebase), hex(text_rva), hex(text_va), text["virtual_size"], text["raw_size"], sec_lines,
    anchor_lines, deadbeef_literal_text, deadbeef_at_anchors,
    len(inbound), total_e8_in_text, lite_inventory, lite_call_count,
    len(byte_sites), len(skip_sites), inbound == byte_sites, len(inbound) == 104,
    ", ".join(hex(x) for x in inbound[:10]),
    strict_shift, str(strict_log), linear_shift,
    str(k_strict), str(k_linear), str(k_noshift), 0x38 // 4,
    str(k_strict is not None and 1 <= k_strict <= 14),
    write14_lines,
    hist_lines, exact, less, greater, unknown, str(dict(walk_flags)), rep_lines,
    push_lines, slot_lines, alt_lines,
    len(post_adjust_sites), str(dict(post_adjust_ops)), ", ".join(post_adjust_sites[:16]),
    str(positive), str(negative), verdict, verdict_note,
)

with open(os.path.join(OUT, "summary.md"), "w", encoding="utf-8") as f:
    f.write(summary)

print("FORENSIC_DONE")
print("sha256=%s size=%d imagebase=%s" % (file_sha, file_size, hex(imagebase)))
print("anchors_ok=%s" % {k: v["ok"] for k, v in anchor_results.items()})
print("e8_primary=%d total_e8=%d lite_calls=%d e8_byte=%d e8_skip=%d r503_reproduced=%s" % (
    len(inbound), total_e8_in_text, lite_call_count, len(byte_sites), len(skip_sites), len(inbound) == 104))
print("strict_shift=%d linear_shift=%d k_strict=%s k_linear=%s k_noshift=%s" % (
    strict_shift, linear_shift, str(k_strict), str(k_linear), str(k_noshift)))
print("net_classes=%s" % dict(net_class))
print("net_hist=%s" % {str(k): v for k, v in sorted(net_counter.items())})
print("walk_flags=%s" % dict(walk_flags))
print("push8=%s" % dict(push_class_counts))
print("slot_src=%s" % dict(slot_src))
print("alt_slot_src=%s" % dict(alt_slot_src))
print("post_adjust=%d ops=%s" % (len(post_adjust_sites), dict(post_adjust_ops)))
print("controls_pos=%s" % positive)
print("controls_neg=%s" % negative)
print("verdict=%s note=%s" % (verdict, verdict_note))
print("outputs=%s" % OUT)
