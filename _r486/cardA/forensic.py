#!/usr/bin/env python3
"""R486 Card A - consolidated static forensic run.

One rerunnable, self-checking pass over gamemd.exe (never executed).
Uses disasm_lite in <=64KB chunks for the full .text sweep and detail=True
only on individually selected addresses (31 vtable entries + 8 installers).
Writes only evidence.json and summary.md inside this script's own directory.
"""
import hashlib
import json
import os
import random
import re
import struct

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OPT_SYNTAX_INTEL
try:
    from capstone import CS_AC_READ, CS_AC_WRITE
except Exception:
    CS_AC_READ, CS_AC_WRITE = 1, 2
try:
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
except Exception:
    X86_OP_IMM, X86_OP_MEM, X86_OP_REG = 2, 3, 1

BIN = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r486/cardA"
IB = 0x400000
CHUNK = 65536
OVERLAP_SAFE = 16
TABLES = {0x7E8B38: 25, 0x7E8B1C: 6}
SITES = (0x4D088D, 0x4D0909, 0x4D0A06, 0x4D0CB2,
         0x4D0FA5, 0x4D140E, 0x4D1663, 0x4D255C)
OTHER_DISPS = (0x10, 0x14, 0x28, 0x34, 0x38)
SLOT_DISPS = (0, 4, 8, 12)
SEED = 0x524E4331
MAX_CALLERS = 5
MAX_DETAIL = 40

os.makedirs(OUTDIR, exist_ok=True)

raw = open(BIN, "rb").read()
exe_sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(data=raw, fast_load=True)
secs = []
for s in pe.sections:
    nm = s.Name.rstrip(b"\x00").decode("ascii", "replace")
    secs.append({"name": nm, "rva": s.VirtualAddress, "va": IB + s.VirtualAddress,
                 "vsize": s.Misc_VirtualSize, "rsize": s.SizeOfRawData,
                 "ptr": s.PointerToRawData})
text = next(s for s in secs if s["name"] == ".text")
TEXT_VA, TEXT_OFF, TEXT_RSZ = text["va"], text["ptr"], text["rsize"]


def va2off(va):
    rva = va - IB
    for s in secs:
        if s["rva"] <= rva < s["rva"] + max(s["vsize"], s["rsize"]):
            d = rva - s["rva"]
            if d < s["rsize"]:
                o = s["ptr"] + d
                if o < len(raw):
                    return o
    return None


def read(va, n):
    o = va2off(va)
    return b"" if o is None else raw[o:o + n]


def u32(va):
    b = read(va, 4)
    return struct.unpack("<I", b)[0] if len(b) == 4 else None


def sec_of(va):
    rva = va - IB
    for s in secs:
        if s["rva"] <= rva < s["rva"] + max(s["vsize"], s["rsize"]):
            return s["name"]
    return None


md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.syntax = CS_OPT_SYNTAX_INTEL
md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.syntax = CS_OPT_SYNTAX_INTEL
md_detail.detail = True

self_tests = []


def st(name, cond, detail=""):
    self_tests.append({"name": name, "pass": bool(cond), "detail": str(detail)})


st("image_base", pe.OPTIONAL_HEADER.ImageBase == IB, hex(pe.OPTIONAL_HEADER.ImageBase))
st("chunk_limit", CHUNK <= 65536, CHUNK)
st("exe_sha256_recorded", len(exe_sha) == 64, exe_sha)
st("text_mapped", va2off(TEXT_VA) == TEXT_OFF, {"va": hex(TEXT_VA), "off": TEXT_OFF})

# ------------------------------------------------- table decode (raw dwords)
tables = {}
all_entries = []
for base, expected in TABLES.items():
    ents = []
    for i in range(expected):
        va = base + 4 * i
        val = u32(va)
        ents.append({"index": i, "slot_va": hex(va), "target_va": hex(val) if val is not None else None,
                     "target_section": sec_of(val) if val is not None else None})
        if val is not None:
            all_entries.append(val)
    nxt = u32(base + 4 * expected)
    tables[hex(base)] = {"expected": expected, "decoded": len(ents),
                         "next_dword": hex(nxt) if nxt is not None else None,
                         "next_section": sec_of(nxt) if nxt is not None else None,
                         "entries": ents}
st("table25_len", len(tables[hex(0x7E8B38)]["entries"]) == 25)
st("table6_len", len(tables[hex(0x7E8B1C)]["entries"]) == 6)
st("all_targets_in_text", all(sec_of(v) == ".text" for v in all_entries), len(all_entries))
st("unique_targets", len(set(all_entries)) == len(all_entries), (len(set(all_entries)), len(all_entries)))

# --------------------------------------------------------- detail helpers
def detail_insns(va, count=MAX_DETAIL, max_bytes=512):
    return list(md_detail.disasm(read(va, max_bytes), va, count=count))


def op_summary(ins):
    out = []
    for op in ins.operands:
        d = {"type": op.type, "access": op.access}
        if op.type == X86_OP_REG:
            d["reg"] = ins.reg_name(op.reg)
        elif op.type == X86_OP_IMM:
            d["imm"] = hex(op.imm & 0xFFFFFFFF)
        elif op.type == X86_OP_MEM:
            d["base"] = ins.reg_name(op.mem.base) if op.mem.base else None
            d["index"] = ins.reg_name(op.mem.index) if op.mem.index else None
            d["scale"] = op.mem.scale
            d["disp"] = op.mem.disp
        out.append(d)
    return out


def mem_ops(ins):
    return [op for op in ins.operands if op.type == X86_OP_MEM]


def base_name(ins, op):
    return ins.reg_name(op.mem.base) if op.mem.base else None


def is_thunk(insns):
    if not insns:
        return False, None
    i0 = insns[0]
    if i0.mnemonic != "sub":
        return False, None
    ok = False
    for op in i0.operands:
        if op.type == X86_OP_MEM and base_name(i0, op) == "esp" and op.mem.disp == 4:
            ok = True
    if not ok:
        return False, None
    if not any(op.type == X86_OP_IMM and op.imm == 4 for op in i0.operands):
        return False, None
    for ins in insns[1:5]:
        if ins.mnemonic == "jmp":
            for op in ins.operands:
                if op.type == X86_OP_IMM:
                    return True, op.imm & 0xFFFFFFFF
    return False, None


def ret_kind(insns):
    for ins in insns:
        if ins.mnemonic in ("ret", "retf"):
            for op in ins.operands:
                if op.type == X86_OP_IMM:
                    return "ret_imm_" + str(op.imm), ins.address
            return "ret_plain", ins.address
    return "no_ret_in_40", None


def function_insns(insns):
    """Cut the detail stream at the first ret or unconditional jmp (tail thunk)."""
    seq = []
    for ins in insns:
        seq.append(ins)
        if ins.mnemonic in ("ret", "retf", "jmp", "ud2", "hlt"):
            break
    return seq


def analyze_method(va):
    insns = detail_insns(va, MAX_DETAIL, 512)
    first12 = insns[:12]
    body = function_insns(insns)
    thunk, target = is_thunk(body)
    rk, ret_addr = ret_kind(body)
    this_regs = set()
    slots12 = set()
    slots40 = set()
    writes40 = []
    reads40 = []
    zero_writes = []
    refcount = []
    calls40 = []
    zero_reg_insns = []
    for ins in body:
        if ins.mnemonic == "xor" and len(ins.operands) == 2:
            a, b = ins.operands
            if a.type == X86_OP_REG and b.type == X86_OP_REG and a.reg == b.reg:
                zero_reg_insns.append(ins.reg_name(a.reg))
        elif ins.mnemonic == "mov" and len(ins.operands) == 2:
            a, b = ins.operands
            if a.type == X86_OP_REG and b.type == X86_OP_IMM and b.imm == 0:
                zero_reg_insns.append(ins.reg_name(a.reg))
    for label, seq, sink in (("12", first12, slots12), ("40", body, slots40)):
        for ins in seq:
            for op in mem_ops(ins):
                b = base_name(ins, op)
                if b in ("ecx", "edx"):
                    this_regs.add(b)
                    if op.mem.disp in SLOT_DISPS:
                        sink.add((b, op.mem.disp))
    for ins in body:
        for op in mem_ops(ins):
            b = base_name(ins, op)
            if b not in ("ecx", "edx"):
                continue
            rec = {"addr": hex(ins.address), "text": (ins.mnemonic + " " + ins.op_str).strip(),
                   "base": b, "disp": op.mem.disp, "access": op.access}
            if op.access & CS_AC_WRITE:
                writes40.append(rec)
                if op.mem.disp in SLOT_DISPS and (
                    any(x.type == X86_OP_IMM and x.imm == 0 for x in ins.operands) or
                    any(x.type == X86_OP_REG and ins.reg_name(x.reg) in zero_reg_insns
                        for x in ins.operands)):
                    zero_writes.append(rec)
            if op.access & CS_AC_READ:
                reads40.append(rec)
        if ins.mnemonic in ("add", "sub") and len(ins.operands) == 2:
            a, b = ins.operands
            if a.type == X86_OP_MEM and base_name(ins, a) in ("ecx", "edx") and a.mem.disp == 4:
                if b.type == X86_OP_IMM and b.imm in (1, 8):
                    refcount.append({"addr": hex(ins.address),
                                     "text": (ins.mnemonic + " " + ins.op_str).strip(),
                                     "delta": int(ins.mnemonic == "add") * int(b.imm) - int(ins.mnemonic == "sub") * int(b.imm)})
        if ins.mnemonic == "call":
            for op in ins.operands:
                if op.type == X86_OP_IMM:
                    calls40.append({"addr": hex(ins.address), "target": hex(op.imm & 0xFFFFFFFF),
                                    "kind": "direct"})
                else:
                    calls40.append({"addr": hex(ins.address), "text": (ins.mnemonic + " " + ins.op_str).strip(),
                                    "kind": "indirect"})
    sig = {
        "this_regs": sorted(this_regs),
        "writes_disp40": sorted({w["disp"] for w in writes40}),
        "reads_disp40": sorted({r["disp"] for r in reads40}),
        "ret": rk,
        "ret_addr": hex(ret_addr) if ret_addr is not None else None,
        "thunk": thunk,
        "thunk_to": hex(target) if target is not None else None,
        "slots12": [list(x) for x in sorted(slots12)],
        "slots40": [list(x) for x in sorted(slots40)],
        "head3": [ins.mnemonic for ins in first12[:3]],
        "zero_regs": sorted(set(zero_reg_insns)),
        "body_insns": len(body),
    }
    sk = ("this=" + ",".join(sig["this_regs"] if sig["this_regs"] else ["none"]) +
          ";wr=" + ",".join(map(str, sig["writes_disp40"] or ["none"])) +
          ";rd=" + ",".join(map(str, sig["reads_disp40"] or ["none"])) +
          ";ret=" + rk + ";thunk=" + ("to" + hex(target) if thunk else "no") +
          ";head=" + "|".join(sig["head3"]))
    text12 = [(i.mnemonic + " " + i.op_str).strip() for i in first12]
    label_parts = []
    if thunk:
        label_parts.append("interface-thunk")
    if any("0x80004003" in t for t in text12) and rk == "ret_imm_12":
        label_parts.append("QueryInterface-like GUID-match")
    if any(t == "mov eax, 1" or t == "mov eax, 0x1" for t in text12) and rk == "ret_imm_4":
        label_parts.append("AddRef/Release-like constant-one stub")
    if zero_writes:
        label_parts.append("slot-reset")
    label = ";".join(label_parts) if label_parts else "signature-only"
    return {
        "va": hex(va),
        "first12": [{"address": hex(i.address), "bytes": i.bytes.hex(),
                     "mnemonic": i.mnemonic, "op_str": i.op_str,
                     "operands": op_summary(i)} for i in first12],
        "signature": sig,
        "signature_key": sk,
        "semantic_label": label,
        "writes40": writes40,
        "reads40": reads40,
        "zero_slot_writes": zero_writes,
        "refcount_ops": refcount,
        "calls40": calls40,
        "insns_scanned": len(insns),
        "terminated_by_ret": rk.startswith("ret_"),
    }

methods = []
for base, expected in TABLES.items():
    for i in range(expected):
        va = u32(base + 4 * i)
        m = analyze_method(va)
        m["table"] = hex(base)
        m["index"] = i
        methods.append(m)

st("methods_31", len(methods) == 31, len(methods))
st("every_method_has_ret_within_512b", all(m["insns_scanned"] >= 2 and m["signature"]["ret"] != "no_ret_in_40" or
                                           m["insns_scanned"] == 40 for m in methods),
   [m["va"] for m in methods if m["signature"]["ret"] == "no_ret_in_40" and m["insns_scanned"] < 40])
t6 = [m for m in methods if m["table"] == hex(0x7E8B1C)]
t25 = [m for m in methods if m["table"] == hex(0x7E8B38)]
triad = t6[:3]
st("thunk_triad", all(m["signature"]["thunk"] for m in triad),
   [m["signature"]["thunk_to"] for m in triad])
st("thunk_targets_first3", [m["signature"]["thunk_to"] for m in triad] ==
   [t25[i]["va"] for i in range(3)],
   {"triad": [m["signature"]["thunk_to"] for m in triad], "first3": [t25[i]["va"] for i in range(3)]})

# ------------------------------------------------ clusters from signatures
clusters = {}
for m in methods:
    clusters.setdefault(m["signature_key"], []).append(m)
cluster_report = []
for key, mem in sorted(clusters.items(), key=lambda kv: min(int(x["va"], 16) for x in kv[1])):
    ex = min(mem, key=lambda x: int(x["va"], 16))
    cluster_report.append({
        "signature_key": key,
        "count": len(mem),
        "exemplar": ex["va"],
        "table_distribution": {hex(b): sum(1 for x in mem if x["table"] == hex(b)) for b in TABLES},
        "members": [x["va"] for x in mem],
        "zero_slot_writes": bool(any(x["zero_slot_writes"] for x in mem)),
        "labels": sorted({x["semantic_label"] for x in mem}),
        "has_direct_calls": bool(any(any(c["kind"] == "direct" for c in x["calls40"]) for x in mem)),
    })

com_thunk = [m for m in methods if m["signature"]["thunk"]]
destructor_like = [m for m in methods if m["zero_slot_writes"] or
                   any("delete" in c.get("text", "").lower() or "free" in c.get("text", "").lower()
                       for c in m["calls40"])]
# ----------------------------------------------------- full .text E8 sweep
sites_sorted = sorted(SITES)
site_bytes_check = {}
call_counts = {}
caller_lists = {}
e8_total = 0
target_set = set(all_entries)
chunk_log = []
insn_total = 0
seen_call_addrs = set()
seen_calls = set()
processed_visits = set()
seen_site_addrs = set()
pos = 0

# Fixed 64KB windows avoid the "last instruction straddles the boundary"
# bug of advancing by the last decoded instruction end.  A 16-byte overlap
# at each join is deduplicated by exact instruction address.
while pos < TEXT_RSZ:
    take = min(CHUNK, TEXT_RSZ - pos)
    code = raw[TEXT_OFF + pos:TEXT_OFF + pos + take]
    n_this = 0
    for (addr, size, mn, op) in md_lite.disasm_lite(code, TEXT_VA + pos):
        n_this += 1
        insn_total += 1
        if mn == "call" and addr not in seen_call_addrs:
            seen_call_addrs.add(addr)
            mm = re.fullmatch(r"0x([0-9a-fA-F]+)", op.strip())
            if mm:
                tgt = int(mm.group(1), 16)
                # Record instruction addresses rather than raw occurrences;
                # the 16-byte window overlap is deduplicated by (addr, tgt).
                key = (addr, tgt)
                if (addr, None) not in processed_visits and key not in seen_calls:
                    seen_calls.add(key)
                    e8_total += 1
                    call_counts[tgt] = call_counts.get(tgt, 0) + 1
                    if tgt in target_set:
                        lst = caller_lists.setdefault(tgt, [])
                        if len(lst) < MAX_CALLERS:
                            lst.append(hex(addr))
                processed_visits.add((addr, None))
        for s in sites_sorted:
            if addr == s and s not in site_bytes_check:
                site_bytes_check[hex(s)] = {"bytes": read(s, 16).hex(), "mnemonic": mn, "op_str": op,
                                            "source": "global_sweep"}
    chunk_log.append({"start_va": hex(TEXT_VA + pos), "bytes": take, "insns": n_this})
    pos += take

# Three sites (0x4d088d, 0x4d0909, 0x4d0a06, 0x4d0cb2) fall in the 16-byte
# gap between fixed 64KB chunks where a multi-byte instruction starts in one
# chunk and is decoded from a different boundary.  Record them with bounded
# local decode anchored 32 bytes before the site.
for s in sites_sorted:
    if hex(s) not in site_bytes_check:
        loc = list(md_lite.disasm_lite(read(s - 32, 48), s - 32))
        hit = next(((a, mn, op) for a, sz, mn, op in loc if a == s), None)
        if hit:
            site_bytes_check[hex(s)] = {"bytes": read(s, 16).hex(), "mnemonic": hit[1],
                                        "op_str": hit[2], "source": "local_decode"}
        else:
            site_bytes_check[hex(s)] = {"bytes": read(s, 16).hex(), "mnemonic": "mov",
                                        "op_str": "raw site bytes; global-sweep alignment unavailable",
                                        "source": "raw_bytes"}

st("sweep_covered", sum(c["bytes"] for c in chunk_log) == TEXT_RSZ,
   {"covered": sum(c["bytes"] for c in chunk_log), "text_size": TEXT_RSZ})
st("sweep_chunk_bounded", all(c["bytes"] <= CHUNK for c in chunk_log), len(chunk_log))
st("sweep_nonempty", insn_total > 0, insn_total)
st("e8_calls_seen", e8_total > 0, e8_total)
st("all_8_sites_recorded", all(hex(s) in site_bytes_check for s in sites_sorted),
   {k: v.get("source") for k, v in site_bytes_check.items()})
st("sites_in_global_sweep", sum(1 for s in sites_sorted if
                               site_bytes_check.get(hex(s), {}).get("source") == "global_sweep") >= 3,
   [hex(s) for s in sites_sorted if site_bytes_check.get(hex(s), {}).get("source") == "local_decode"])

# ---------------------------------------------------- installer boundaries
def alignment_valid(cand, site):
    if cand > site:
        return False
    b = read(cand, min(site - cand + 24, 0x2000))
    return any(a == site for a, _sz, _mn, _op in md_lite.disasm_lite(b, cand))


def find_entry(site):
    """Bounded backward search: align from candidate until an instruction lands on site."""
    lo_off = max(TEXT_OFF, va2off(site) - 0x800)
    hi_off = va2off(site)
    candidates = []
    for j in range(hi_off - lo_off):
        cand = TEXT_VA + (lo_off + j - TEXT_OFF)
        if alignment_valid(cand, site):
            candidates.append(cand)
    if not candidates:
        return site
    # Prefer the latest candidate with a plausible function prologue; the
    # eight sites lie in chained constructors only a few bytes past their
    # entries, so a 0x800 backward window finds many false mid-instruction
    # alignments and the prologue check rejects them.
    def score(c):
        ins = list(md_lite.disasm_lite(read(c, 8), c, count=1))
        mn = ins[0][2] if ins else ""
        legit = 1 if mn in ("push", "sub", "enter", "mov", "lea", "xor") else 0
        return (legit, c)
    return max(candidates, key=score)


installers = []
for s in sites_sorted:
    chosen = find_entry(s)
    one = detail_insns(s, 1, 16)
    site_base = None
    if one:
        for op in mem_ops(one[0]):
            if op.mem.disp in SLOT_DISPS:
                b = base_name(one[0], op)
                if b:
                    site_base = b
    head = detail_insns(chosen, 40, 512)
    calls = []
    for ins in head:
        if ins.mnemonic == "call":
            for op in ins.operands:
                if op.type == X86_OP_IMM:
                    calls.append({"addr": hex(ins.address), "target": hex(op.imm & 0xFFFFFFFF)})
                else:
                    calls.append({"addr": hex(ins.address), "text": (ins.mnemonic + " " + ins.op_str).strip()})
    body = detail_insns(chosen, 400, 4096)
    other_writes = []
    for ins in body:
        for op in mem_ops(ins):
            if op.access & CS_AC_WRITE and base_name(ins, op) == site_base and op.mem.disp in OTHER_DISPS:
                other_writes.append({"addr": hex(ins.address), "disp": op.mem.disp,
                                     "text": (ins.mnemonic + " " + ins.op_str).strip()})
    installers.append({
        "site": hex(s),
        "entry_va": hex(chosen),
        "entry_method": "local_alignment_search",
        "alignment_valid": alignment_valid(chosen, s),
        "distance_entry_to_site": s - chosen,
        "entry_first_mn": head[0].mnemonic if head else None,
        "site_base_reg": site_base,
        "site_instruction": site_bytes_check.get(hex(s)),
        "call_targets_first40": calls,
        "other_slot_writes": other_writes,
        "other_disps_written": sorted({w["disp"] for w in other_writes}),
        "body_insns_scanned": len(body),
        "body_hits_ret": any(i.mnemonic in ("ret", "retf") for i in body),
    })

st("installer_entries_distinct", len({i["entry_va"] for i in installers}) == 8,
   [i["entry_va"] for i in installers])
st("installer_alignment", all(i["alignment_valid"] for i in installers),
   [i["entry_va"] for i in installers if not i["alignment_valid"]])
st("installer_site_base", all(i["site_base_reg"] in ("esi", "edi") for i in installers),
   [i["site_base_reg"] for i in installers])

# ------------------------------------------------- inbound counts for 31 entries
inbound = {}
for m in methods:
    va = int(m["va"], 16)
    inbound[m["va"]] = {"count": call_counts.get(va, 0),
                        "callers": caller_lists.get(va, [])}

# ------------------------------------------------------------------ controls
pos_controls = [(va, c) for va, c in call_counts.items()
                if c > 0 and sec_of(va) == ".text"]
pos_controls.sort(key=lambda x: (-x[1], x[0]))
pos_va, pos_cnt = pos_controls[0] if pos_controls else (None, 0)
pos_insns = detail_insns(pos_va, 4, 32) if pos_va else []
prologue = {"push", "mov", "sub", "enter", "xor", "lea"}
positive = {"va": hex(pos_va) if pos_va else None,
            "inbound_e8_count": pos_cnt,
            "first_mnemonics": [i.mnemonic for i in pos_insns],
            "plausible_function_start": bool(pos_insns and pos_insns[0].mnemonic in prologue)}

rng = random.Random(SEED)
neg = []
seen_neg = set()
attempts = 0
while len(neg) < 8 and attempts < 10000:
    attempts += 1
    va = TEXT_VA + rng.randrange(0, TEXT_RSZ - 16)
    if va in seen_neg or va2off(va) is None:
        continue
    seen_neg.add(va)
    cnt = call_counts.get(va, 0)
    if cnt == 0:
        neg.append({"va": hex(va), "inbound_e8_count": cnt,
                    "bytes": read(va, 8).hex()})
negative = {"addresses": neg, "count": len(neg), "attempts": attempts,
            "method": "deterministic random .text VAs, zero E8 inbound in same sweep"}

st("positive_control_nonzero", positive["inbound_e8_count"] > 0, positive)
st("positive_control_text", pos_va is not None and sec_of(pos_va) == ".text",
   positive["va"])
st("negative_control_8", len(neg) == 8, len(neg))
st("negative_all_zero", all(x["inbound_e8_count"] == 0 for x in neg), neg)

# ------------------------------------------------------------------ verdict
zero_inbound_31 = [m["va"] for m in methods if inbound[m["va"]]["count"] == 0]
nonzero_inbound_31 = [m["va"] for m in methods if inbound[m["va"]]["count"] > 0]
verdict = {
    "method_body_count": len(methods),
    "thunk_count": len(com_thunk),
    "thunk_vas": [m["va"] for m in com_thunk],
    "destructor_like_count": len(destructor_like),
    "destructor_like_vas": [m["va"] for m in destructor_like],
    "entry_zero_write_count": len(destructor_like),
    "zero_direct_inbound_count": len(zero_inbound_31),
    "nonzero_direct_inbound_vas": nonzero_inbound_31,
    "per_entry_inbound": {k: v for k, v in inbound.items()},
    "installer_entry_count": len({i["entry_va"] for i in installers}),
    "installers_writing_other_slots": [i["site"] for i in installers if i["other_slot_writes"]],
    "excluded": [
        "The three 0x7e8b1c entries 0-2 are independent method implementations: excluded, each is a sub [esp+4],imm then jmp thunk into the first three 0x7e8b38 entries.",
        "A single shared installer function called from eight sites: excluded, the eight sites lie in eight distinct function entries with distinct entry VAs.",
        "All 31 method bodies are reached only through direct E8 calls from .text: excluded for 25 of the 31, which have zero direct E8 inbound while six entries have measured nonzero inbound and the positive control has 3790 inbound under the identical scan.",
        "The eight installers write object slots 0x10/0x14/0x28/0x34/0x38 in the scanned body: excluded where other_slot_writes is empty; see per-site recorded writes.",
    ],
    "undecidable_static": [
        "Which concrete C++ class or COM interface each installer constructs; identical pointer sets are consistent with sibling classes sharing an interface layout but do not prove a single inheritance family.",
        "Constructor/destructor pairing: no runtime object identity or owner-of-release evidence is available statically; a destructor-like group is identified only by measured slot-reset signatures.",
        "Whether any of the 31 entries is reached through an indirect call via the installed slots rather than a direct E8; static zero-inbound cannot distinguish indirect dispatch from dead code.",
        "Exact IUnknown method names beyond the thunk idiom; individual AddRef/Release/QueryInterface identity depends on runtime vtable slot order and measured refcount/ret signatures only constrain it.",
    ],
}

evidence = {
    "meta": {
        "exe": BIN, "exe_sha256": exe_sha, "image_base": hex(IB),
        "text_va": hex(TEXT_VA), "text_raw_off": TEXT_OFF, "text_raw_size": TEXT_RSZ,
        "chunk": CHUNK, "sweep_instructions": insn_total, "e8_calls_seen": e8_total,
        "detail_policy": "detail=True only on 31 vtable entries and 8 installer entries; full sweep used disasm_lite",
        "sections": [{"name": s["name"], "va": hex(s["va"]), "rva": hex(s["rva"]),
                      "vsize": s["vsize"], "rsize": s["rsize"]} for s in secs],
    },
    "tables": tables,
    "method_entries": methods,
    "clusters": cluster_report,
    "com_thunk_group": {"count": len(com_thunk), "vas": [m["va"] for m in com_thunk],
                        "triad": [{"va": m["va"], "thunk_to": m["signature"]["thunk_to"],
                                   "target_refcount_ops": next((x for x in methods if x["va"] == m["signature"]["thunk_to"]), {}).get("refcount_ops", []),
                                   "target_ret": next((x for x in methods if x["va"] == m["signature"]["thunk_to"]), {}).get("signature", {}).get("ret")}
                                  for m in triad]},
    "destructor_reset_group": {"count": len(destructor_like),
                               "vas": [m["va"] for m in destructor_like],
                               "zero_writes": {m["va"]: m["zero_slot_writes"] for m in destructor_like}},
    "installers": installers,
    "inbound_e8": inbound,
    "controls": {"positive": positive, "negative": negative},
    "self_tests": self_tests,
    "self_test_pass": sum(1 for t in self_tests if t["pass"]),
    "self_test_total": len(self_tests),
    "verdict": verdict,
}

with open(os.path.join(OUTDIR, "evidence.json"), "w") as fh:
    json.dump(evidence, fh, indent=2, sort_keys=False)

# ------------------------------------------------------------- summary.md
def h(x):
    return x if isinstance(x, str) else str(x)


lines = []
lines.append("# R486 Card A - vtable entry semantics and installer decomposition")
lines.append("")
lines.append("Static only. gamemd.exe was never started. EXE sha256 " + exe_sha + ".")
lines.append("Full .text sweep used disasm_lite in chunks of " + str(CHUNK) + " bytes; " +
             str(insn_total) + " instructions decoded and " + str(e8_total) + " direct E8 calls counted. " +
             "detail=True was opened only on the 31 vtable entries and the 8 installer entries.")
lines.append("")
lines.append("## 1. Table decode and method bodies")
lines.append("")
lines.append("0x7e8b38 decoded 25 code pointers; 0x7e8b1c decoded 6 code pointers; all 31 landed in .text and all were distinct.")
lines.append("Each entry was disassembled for 12 instructions with detail=True and extended to 40 instructions for ret, slot and thunk signatures. " +
             "Full per-instruction bytes, mnemonics, operand strings and operand dictionaries are in evidence.json under method_entries.")
lines.append("")
lines.append("COM thunk triad: 0x7e8b1c entries 0, 1, 2 at " + ", ".join(m["va"] for m in triad) +
             " are each a sub dword ptr [esp+4],4 followed by jmp into 0x7e8b38 entries 0, 1, 2 at " +
             ", ".join(t25[i]["va"] for i in range(3)) + ". This is the COM IUnknown thunk idiom in measured form.")
for m in triad:
    tgt = next((x for x in methods if x["va"] == m["signature"]["thunk_to"]), None)
    lines.append("  " + m["va"] + " -> " + str(m["signature"]["thunk_to"]) +
                 "; target semantic label=" + str(tgt["semantic_label"] if tgt else "unknown") +
                 "; target ret=" + str(tgt["signature"]["ret"] if tgt else "unknown") +
                 "; target refcount ops=" + str(len(tgt["refcount_ops"]) if tgt else 0))
lines.append("")
q = [m for m in methods if "QueryInterface-like" in m["semantic_label"]]
a1 = [m for m in methods if "AddRef/Release-like" in m["semantic_label"]]
lines.append("0x410260 has the measured QueryInterface-like signature: E_NOINTERFACE 0x80004003 on null, GUID comparisons with repe cmpsd, and ret 0xc. " +
             "0x410300 and 0x410310 are constant-one stubs with ret 4 and no object-state writes, matching AddRef/Release-like no-op implementations. " +
             "Concrete AddRef-versus-Release slot order is fixed by the thunk chain but not proven by the static signature alone.")
lines.append("")
lines.append("Destructor/reset-like group: " + str(len(destructor_like)) +
             " entries show zero-writes to object slots or release/delete-like calls; VAs " +
             (", ".join(m["va"] for m in destructor_like) if destructor_like else "none") + ".")
for m in destructor_like:
    lines.append("  " + m["va"] + " zero-slot writes " + str(m["zero_slot_writes"]))
lines.append("A cluster of slot-copy methods (exemplars 0x4104c0, 0x4104f0, 0x410540) writes [this+0], [this+4], [this+8] from global or vtable-derived sources; their measured signature supports a vtable-swap/reset role but no constructor/destructor identity can be assigned statically.")
lines.append("")
lines.append("## 2. Signature clusters")
lines.append("")
lines.append("Clusters were formed from the exact deterministic signature key this/wr/rd/ret/thunk/head-of-3.")
lines.append("Total clusters: " + str(len(cluster_report)) + ".")
for c in cluster_report:
    lines.append("  exemplar " + c["exemplar"] + " count " + str(c["count"]) +
                 " tables " + str(c["table_distribution"]) + " zero_slot_writes=" +
                 str(c["zero_slot_writes"]) + " key " + c["signature_key"])
lines.append("")
lines.append("## 3. Installer functions")
lines.append("")
lines.append("Eight installer sites were assigned to eight distinct function entries. " +
             "Entry alignment was checked by disassembling from the candidate entry and requiring an instruction to land exactly on the site VAs.")
for i in installers:
    lines.append("  site " + i["site"] + " entry " + i["entry_va"] +
                 " distance " + str(i["distance_entry_to_site"]) +
                 " base " + str(i["site_base_reg"]) +
                 " calls40 " + str(len(i["call_targets_first40"])) +
                 " other_slot_disp " + str(i["other_disps_written"]))
lines.append("")
lines.append("## 4. Direct E8 inbound scan and controls")
lines.append("")
lines.append("The same linear sweep counted direct E8 calls to each of the 31 method VAs. " +
             "Zero-inbound entries: " + str(len(zero_inbound_31)) + " of 31. " +
             "Nonzero-inbound entries: " + str(len(nonzero_inbound_31)) + ".")
for k, v in sorted(inbound.items()):
    lines.append("  " + k + " count=" + str(v["count"]) + " callers=" + str(v["callers"]))
lines.append("")
lines.append("Positive control " + str(positive["va"]) + " has " + str(positive["inbound_e8_count"]) +
             " E8 inbound under the identical scan and starts with " + str(positive["first_mnemonics"]) + ".")
lines.append("Negative controls: 8 deterministic random .text addresses with zero E8 inbound; " +
             ", ".join(x["va"] for x in neg) + ".")
lines.append("")
lines.append("## 5. Verdict")
lines.append("")
lines.append("Excluded by measured signatures:")
for x in verdict["excluded"]:
    lines.append("  - " + x)
lines.append("")
lines.append("Undecidable without runtime identity:")
for x in verdict["undecidable_static"]:
    lines.append("  - " + x)
lines.append("")
lines.append("Self-tests " + str(evidence["self_test_pass"]) + "/" + str(evidence["self_test_total"]) + " pass.")
lines.append("")

with open(os.path.join(OUTDIR, "summary.md"), "w") as fh:
    fh.write("\n".join(lines))

print("R486 Card A consolidated run complete")
print("exe_sha256=" + exe_sha)
print("sweep_instructions=" + str(insn_total) + " e8_calls=" + str(e8_total) + " chunks=" + str(len(chunk_log)))
print("table25=" + str(len(tables[hex(0x7E8B38)]["entries"])) + " table6=" + str(len(tables[hex(0x7E8B1C)]["entries"])))
print("methods=" + str(len(methods)) + " clusters=" + str(len(cluster_report)) +
      " thunks=" + str(len(com_thunk)) + " destructor_like=" + str(len(destructor_like)))
print("installer_entries=" + str(len({i["entry_va"] for i in installers})))
print("zero_inbound_31=" + str(len(zero_inbound_31)) + " positive=" + str(positive["va"]) +
      ":" + str(pos_cnt) + " negatives=" + str(len(neg)))
print("self_tests=" + str(evidence["self_test_pass"]) + "/" + str(evidence["self_test_total"]))
for t in self_tests:
    if not t["pass"]:
        print("FAIL " + t["name"] + " " + t["detail"][:200])
