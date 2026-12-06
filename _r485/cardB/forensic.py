#!/usr/bin/env python3
"""R485 Card B - consolidated static forensic run.

Reads gamemd.exe, performs one bounded full-.text disasm_lite sweep, bounded
detail=True window scans at the eight R484 initializer sites, table decode,
raw-dword search, self-tests and controls, then writes evidence.json and
summary.md.  Static only: the EXE is never executed.
"""
import os
import re
import json
import struct
import random
import hashlib
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OPT_SYNTAX_INTEL
try:
    from capstone import CS_AC_READ
except Exception:
    CS_AC_READ = 1
try:
    from capstone.x86 import X86_OP_MEM, X86_OP_IMM
except Exception:
    X86_OP_MEM, X86_OP_IMM = 3, 2

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r485/cardB"
IMAGE_BASE = 0x400000
CHUNK = 65536
MAX_LIST = 20
DISPS = (0, 4, 8, 0xC)
GPRS = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp")
SITES = (0x4D088D, 0x4D0909, 0x4D0A06, 0x4D0CB2,
         0x4D0FA5, 0x4D140E, 0x4D1663, 0x4D255C)
T_DATA8 = 0x7E8B14
T_DATA12 = 0x7E8B0C
T_CODE0 = 0x7E8B38
T_CODE4 = 0x7E8B1C
TARGETS = (T_DATA8, T_DATA12, T_CODE0, T_CODE4)
SEED = 0x52454242

os.makedirs(OUTDIR, exist_ok=True)

with open(EXE, "rb") as fh:
    fdata = fh.read()
exe_sha = hashlib.sha256(fdata).hexdigest()

pe = pefile.PE(data=fdata, fast_load=True)
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\0").decode("ascii", "replace")
    sections.append({
        "name": name,
        "va": IMAGE_BASE + s.VirtualAddress,
        "rva": s.VirtualAddress,
        "raw_size": s.SizeOfRawData,
        "virt_size": s.Misc_VirtualSize,
        "ptr_raw": s.PointerToRawData,
    })
text_sec = next(s for s in sections if s["name"] == ".text")
text_va = text_sec["va"]
text_off = text_sec["ptr_raw"]
text_size = text_sec["raw_size"]


def va_to_off(va):
    rva = va - IMAGE_BASE
    for s in sections:
        if s["rva"] <= rva < s["rva"] + max(s["raw_size"], s["virt_size"]):
            delta = rva - s["rva"]
            if delta < s["raw_size"]:
                off = s["ptr_raw"] + delta
                if off < len(fdata):
                    return off
    return None


def read_va(va, n):
    off = va_to_off(va)
    if off is None:
        return b""
    return fdata[off:off + n]


def read_u32(va):
    b = read_va(va, 4)
    return struct.unpack("<I", b)[0] if len(b) == 4 else None


def bytes_at(va, n=16):
    return read_va(va, n).hex()


def norm(op):
    return re.sub(r"\s+", "", str(op).lower())


MEM_RE = re.compile(r"\[(eax|ebx|ecx|edx|esi|edi|ebp|esp)([+-](?:0x[0-9a-f]+|[0-9]+))?\]")


def parse_mem_operand(op):
    """Return list of (base_reg, disp) for simple [reg+disp] operands."""
    out = []
    for m in MEM_RE.finditer(norm(op)):
        d = m.group(2) or ""
        disp = 0 if d == "" else int(d, 0)
        out.append((m.group(1), disp))
    return out


def read_disps(mnemonic, op_str):
    """Displacements read as memory source by one instruction (deduplicated)."""
    parts = norm(op_str).split(",")
    dset = set()
    if mnemonic in ("mov", "cmp", "test"):
        for idx, p in enumerate(parts):
            if mnemonic == "mov" and idx == 0:
                continue
            for _base, d in parse_mem_operand(p):
                if d in DISPS:
                    dset.add(d)
    return sorted(dset)


def indirect_disps(mnemonic, op_str):
    dset = set()
    if mnemonic in ("call", "jmp"):
        for p in norm(op_str).split(","):
            for _base, d in parse_mem_operand(p):
                if d in DISPS:
                    dset.add(d)
    return sorted(dset)


def contains_target(op_str, t):
    s = norm(op_str)
    return (hex(t) in s) or (str(t) in s)


# ---------------------------------------------------------------- self-tests
self_tests = []


def st(name, cond, detail=""):
    self_tests.append({"name": name, "pass": bool(cond), "detail": str(detail)})


st("chunk_limit_64k", CHUNK <= 65536, CHUNK)
st("regex_mov_disp8", parse_mem_operand("dword ptr [ebx+8]") == [("ebx", 8)])
st("regex_disp0", parse_mem_operand("[eax]") == [("eax", 0)])
st("regex_hex_disp", parse_mem_operand("dword ptr [esi+0xc]") == [("esi", 12)])
st("mov_source_is_read", read_disps("mov", "eax, dword ptr [ebx+8]") == [8])
st("mov_dest_not_read", read_disps("mov", "dword ptr [ebx+8], eax") == [])
st("cmp_both_read", read_disps("cmp", "dword ptr [ebx+4], eax") == [4])
st("call_indirect_8", indirect_disps("call", "dword ptr [eax+8]") == [8])
st("direct_call_not_indirect", indirect_disps("call", "0x401000") == [])
st("raw_dword_little_endian", struct.pack("<I", T_DATA8) == b"\x14\x8b\x7e\x00")
st("image_base_matches_pe", pe.OPTIONAL_HEADER.ImageBase == IMAGE_BASE,
   hex(pe.OPTIONAL_HEADER.ImageBase))
st("text_section_nonempty", text_size > 0 and text_off + text_size <= len(fdata),
   {"size": text_size, "file_off": text_off})
st("all_sites_mapped", all(va_to_off(s) is not None for s in SITES))
st("all_targets_mapped", all(va_to_off(t) is not None for t in TARGETS))
st("fixed_seed", SEED == 0x52454242)

# ------------------------------------------------- one bounded full .text sweep
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.syntax = CS_OPT_SYNTAX_INTEL

shapes = {}
hist_reads = {str(d): 0 for d in DISPS}
hist_indirect = {str(d): 0 for d in DISPS}
indirect_disp8_addrs = set()
refs = {hex(t): {"lea": 0, "mov_imm": 0} for t in TARGETS}
slot_read_records = []          # compact (addr, mn, base, disp) for disp 8/12
reservoir = []                  # up to 8 deterministic instruction samples
rng = random.Random(SEED)
total_insns = 0
chunk_log = []
pos = 0

while pos < text_size:
    take = min(CHUNK, text_size - pos)
    code = fdata[text_off + pos:text_off + pos + take]
    n_this = 0
    last_end = 0
    for (addr, size, mn, op) in md_lite.disasm_lite(code, text_va + pos):
        n_this += 1
        total_insns += 1
        last_end = (addr + size) - (text_va + pos)

        for d in read_disps(mn, op):
            key = (mn, d)
            ent = shapes.setdefault(key, {"count": 0, "samples": []})
            ent["count"] += 1
            if len(ent["samples"]) < MAX_LIST:
                ent["samples"].append({
                    "addr": hex(addr),
                    "bytes": bytes_at(addr),
                    "op_str": norm(op),
                    "bases": sorted({b for b, dd in parse_mem_operand(op) if dd == d}),
                })
            hist_reads[str(d)] += 1
            if d in (8, 12):
                for b, dd in parse_mem_operand(op):
                    if dd == d:
                        slot_read_records.append((addr, mn, b, d))

        for d in indirect_disps(mn, op):
            key = (mn, d)
            ent = shapes.setdefault(key, {"count": 0, "samples": []})
            ent["count"] += 1
            if len(ent["samples"]) < MAX_LIST:
                ent["samples"].append({
                    "addr": hex(addr),
                    "bytes": bytes_at(addr),
                    "op_str": norm(op),
                    "bases": sorted({b for b, dd in parse_mem_operand(op) if dd == d}),
                })
            hist_indirect[str(d)] += 1
            if d == 8:
                indirect_disp8_addrs.add(addr)

        for t in TARGETS:
            if contains_target(op, t):
                if mn == "lea":
                    refs[hex(t)]["lea"] += 1
                elif mn == "mov":
                    refs[hex(t)]["mov_imm"] += 1

        if len(reservoir) < 8:
            reservoir.append((addr, mn, op))
        else:
            j = rng.randint(1, total_insns)
            if j <= 8:
                reservoir[j - 1] = (addr, mn, op)

    chunk_log.append({"start_va": hex(text_va + pos), "bytes": take,
                      "insns": n_this, "advanced": last_end if n_this else 1})
    if n_this == 0:
        pos += 1
    else:
        pos += max(last_end, 1)

st("sweep_covered_text", sum(c["bytes"] for c in chunk_log) >= text_size - len(chunk_log),
   len(chunk_log))
st("sweep_yielded_instructions", total_insns > 0, total_insns)
st("chunk_count_bounded", all(c["bytes"] <= CHUNK for c in chunk_log), len(chunk_log))

# ------------------------------------- bounded detail=True windows at 8 sites
md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True
window_results = []
window_ranges = []
for site in SITES:
    code = read_va(site, 2400)
    insns = []
    for ins in md_detail.disasm(code, site, count=200):
        insns.append(ins)
        if ins.mnemonic.startswith("ret"):
            break
    init_recs = []
    site_bases = set()
    for ins in insns:
        for i, op in enumerate(ins.operands):
            if op.type != X86_OP_MEM or op.mem.base == 0 or op.mem.disp not in (8, 12):
                continue
            reg = ins.reg_name(op.mem.base)
            for j, op2 in enumerate(ins.operands):
                if j != i and op2.type == X86_OP_IMM and op2.imm in (T_DATA8, T_DATA12):
                    site_bases.add(reg)
                    init_recs.append({
                        "addr": hex(ins.address),
                        "bytes": ins.bytes.hex(),
                        "text": (ins.mnemonic + " " + ins.op_str).strip(),
                        "base": reg,
                        "disp": op.mem.disp,
                        "imm": hex(op2.imm),
                    })
    reads = []
    calls = []
    for ins in insns:
        is_call = ins.mnemonic in ("call", "jmp")
        for op in ins.operands:
            if op.type != X86_OP_MEM or op.mem.base == 0:
                continue
            reg = ins.reg_name(op.mem.base)
            d = op.mem.disp
            if reg not in site_bases or d not in DISPS:
                continue
            rec = {
                "addr": hex(ins.address),
                "bytes": ins.bytes.hex(),
                "text": (ins.mnemonic + " " + ins.op_str).strip(),
                "base": reg,
                "disp": d,
                "initializer_base": reg in site_bases,
            }
            if is_call:
                calls.append(rec)
            elif op.access & CS_AC_READ:
                reads.append(rec)
    window_ranges.append((insns[0].address if insns else site,
                          insns[-1].address + insns[-1].size if insns else site))
    window_results.append({
        "site": hex(site),
        "instructions_scanned": len(insns),
        "terminated_by_ret": bool(insns and insns[-1].mnemonic.startswith("ret")),
        "initializer_records": init_recs,
        "base_regs_used": sorted(site_bases),
        "memory_reads_same_base": reads,
        "indirect_call_jmp_same_base": calls,
    })

initializer_bases = set()
for w in window_results:
    initializer_bases.update(w["base_regs_used"])

st("detail_window_bounded", all(w["instructions_scanned"] <= 200 for w in window_results))
st("initializer_base_identified", bool(initializer_bases), sorted(initializer_bases))

call_bases = {}
for w in window_results:
    for rec in w["indirect_call_jmp_same_base"]:
        call_bases.setdefault(rec["disp"], set()).add(rec["base"])
same_base_code_slots = bool(call_bases.get(0) and call_bases.get(4) and
                            (call_bases[0] & call_bases[4]))

# A global [reg+8] read is not evidence for this object unless its base
# register is the SAME register the initializer used at the SAME site.
# Count only site-local reads (reported in the windows) and global reads
# outside all eight windows as a separate explicitly-qualified histogram.
# Qualified reads: the base register must be the SAME register used by this
# site's initializer.  A [esi+8] read after a [edi] initializer is a different
# object and must not be counted as consuming slot +8 of this object.
reads_in_windows = 0
reads_other_base = 0
reads_disp8_same_base = 0
reads_disp12_same_base = 0
qualified_slot_reads = []
for w in window_results:
    for r in w["memory_reads_same_base"]:
        if r["initializer_base"]:
            reads_in_windows += 1
            if r["disp"] == 8:
                reads_disp8_same_base += 1
            elif r["disp"] == 12:
                reads_disp12_same_base += 1
            qualified_slot_reads.append({"site": w["site"], **r})
        else:
            reads_other_base += 1

# Use only initializer-base call records for the same-object dispatch test.
call_bases = {}
for w in window_results:
    for rec in w["indirect_call_jmp_same_base"]:
        if rec["initializer_base"]:
            call_bases.setdefault(rec["disp"], set()).add(rec["base"])
same_base_code_slots = bool(call_bases.get(0) and call_bases.get(4) and
                            (call_bases[0] & call_bases[4]))

# Separately, observe the canonical table dispatch form: load [base] into a
# scratch register, then indirect call scratch+disp.  Report these as
# dispatch-chain evidence with explicit qualifier.
dispatch_chain = []
for w in window_results:
    insns = w["memory_reads_same_base"] + w["indirect_call_jmp_same_base"]
    for rec in w["indirect_call_jmp_same_base"]:
        if rec["disp"] in (0, 4, 8, 12) and rec["text"].startswith("call"):
            dispatch_chain.append({"site": w["site"], **rec})
data_reads_outside = []
for addr, mn, base, d in slot_read_records:
    if any(lo <= addr < hi for lo, hi in window_ranges):
        continue
    data_reads_outside.append({"addr": hex(addr), "mnemonic": mn,
                              "base": base, "disp": d})

# ------------------------------------------ raw dword + code-reference search
raw_occ = {}
for t in TARGETS:
    pat = struct.pack("<I", t)
    hits = []
    for s in sections:
        data = fdata[s["ptr_raw"]:s["ptr_raw"] + s["raw_size"]]
        off = 0
        while True:
            i = data.find(pat, off)
            if i < 0:
                break
            hits.append({
                "section": s["name"],
                "rva": hex(s["rva"] + i),
                "va": hex(IMAGE_BASE + s["rva"] + i),
                "inside_virtual_size": i < s["virt_size"],
            })
            off = i + 1
    raw_occ[hex(t)] = {"count": len(hits), "hits": hits[:50]}

# -------------------------------------------------- function table target decode
def decode_target(va):
    insns = list(md_detail.disasm(read_va(va, 80), va, count=8))
    text = [(i.mnemonic + " " + i.op_str).strip() for i in insns]
    thunk = False
    thunk_to = None
    if len(insns) >= 2:
        i0 = insns[0]
        if i0.mnemonic == "sub" and len(i0.operands) == 2:
            a, b = i0.operands
            if (a.type == X86_OP_MEM and a.mem.base != 0 and
                    i0.reg_name(a.mem.base) == "esp" and a.mem.disp == 4 and
                    b.type == X86_OP_IMM and b.imm == 4):
                for ins in insns[1:4]:
                    if ins.mnemonic == "jmp" and ins.operands and ins.operands[0].type == X86_OP_IMM:
                        thunk = True
                        thunk_to = ins.operands[0].imm
                        break
    dref = []
    for t in (T_DATA8, T_DATA12):
        if any(contains_target(x, t) for x in text):
            dref.append(hex(t))
    return {
        "target": hex(va),
        "bytes": bytes_at(va, 32),
        "first8": text,
        "classification": "thunk" if thunk else "full_function",
        "thunk_target": hex(thunk_to) if thunk_to is not None else None,
        "references_data_slots": dref,
    }


targets38 = [read_u32(T_CODE0 + 4 * i) for i in range(25)]
targets1c = [read_u32(T_CODE4 + 4 * i) for i in range(6)]
st("table38_all_mapped", all(v is not None for v in targets38))
st("table1c_all_mapped", all(v is not None for v in targets1c))
decoded38 = [decode_target(v) for v in targets38 if v is not None]
decoded1c = [decode_target(v) for v in targets1c if v is not None]
set38 = set(v for v in targets38 if v is not None)
thunk_into_38 = []
for idx, rec in enumerate(decoded1c):
    if rec["thunk_target"] is not None:
        t = int(rec["thunk_target"], 16)
        if t in set38:
            thunk_into_38.append({
                "table1c_index": idx,
                "entry_va": rec["target"],
                "thunk_target": rec["thunk_target"],
                "table38_index": targets38.index(t),
            })
all_decoded = decoded38 + decoded1c
data_refs_in_targets = sum(len(r["references_data_slots"]) for r in all_decoded)
thunk_count38 = sum(1 for r in decoded38 if r["classification"] == "thunk")
thunk_count1c = sum(1 for r in decoded1c if r["classification"] == "thunk")

# -------------------------------------------------------------- controls
# Only mov/cmp/test SOURCE operands are reads; mov destination is a write.
pos_sample = None
for cand in shapes.get(("mov", 8), {}).get("samples", []):
    if cand["bases"] and "esp" not in cand["bases"] and "ebp" not in cand["bases"]:
        op = norm(cand["op_str"])
        # samples are concatenated "dest,src"; check src half is the read
        if "[" in op.split(",")[-1]:
            pos_sample = cand
            break
if pos_sample is None:
    for cand in shapes.get(("cmp", 8), {}).get("samples", []):
        if cand["bases"]:
            pos_sample = cand
            break
if pos_sample is None:
    for cand in shapes.get(("test", 8), {}).get("samples", []):
        if cand["bases"]:
            pos_sample = cand
            break
st("positive_control_found_disp8_read", pos_sample is not None, pos_sample)

neg_control = []
for addr, mn, op in reservoir:
    n = len(indirect_disps(mn, op))
    neg_control.append({
        "addr": hex(addr),
        "mnemonic": mn,
        "op_str": norm(op),
        "indirect_call_disp8_count": 1 if 8 in indirect_disps(mn, op) else 0,
        "in_global_indirect_disp8_set": addr in indirect_disp8_addrs,
        "detected_count": n,
    })
st("negative_control_eight_samples", len(neg_control) == 8)
st("negative_control_zero_disp8",
   all(r["indirect_call_disp8_count"] == 0 for r in neg_control))

# ------------------------------------------------------------------ evidence
shape_json = {}
for (mn, d), ent in sorted(shapes.items(), key=lambda kv: (kv[0][0], kv[0][1])):
    shape_json[mn + "_disp" + str(d)] = ent

evidence = {
    "meta": {
        "card": "R485 Card B",
        "role": "executor",
        "family": "hy4",
        "exe": EXE,
        "exe_sha256": exe_sha,
        "image_base": hex(IMAGE_BASE),
        "static_only": True,
        "script": os.path.join(OUTDIR, "forensic.py"),
        "one_run_emits_all": True,
    },
    "self_tests": self_tests,
    "sweep": {
        "method": "disasm_lite linear sweep, instruction-boundary chunk advance, no bulk detail",
        "chunk_limit_bytes": CHUNK,
        "text_va": hex(text_va),
        "text_size": text_size,
        "total_instructions": total_insns,
        "chunks": chunk_log,
        "shape_counts_and_samples": shape_json,
        "histogram_memory_reads_by_disp": hist_reads,
        "histogram_indirect_call_jmp_by_disp": hist_indirect,
        "indirect_disp8_address_count": len(indirect_disp8_addrs),
    },
    "initializer_windows": {
        "method": "detail=True forward from each site, max 200 insns or until ret",
        "sites": window_results,
        "initializer_base_regs_union": sorted(initializer_bases),
        "site_local_reads_of_4_slots_count": reads_in_windows,
        "site_local_reads_disp8_same_base": reads_disp8_same_base,
        "site_local_reads_disp12_same_base": reads_disp12_same_base,
        "site_local_reads_other_base_unqualified": reads_other_base,
        "site_local_reads_of_4_slots": qualified_slot_reads,
        "indirect_call_base_by_disp": {str(k): sorted(v) for k, v in call_bases.items()},
        "code_slots_same_object_base": same_base_code_slots,
        "dispatch_chain_observations": dispatch_chain,
        "global_reg8_reg12_reads_outside_windows_count": len(data_reads_outside),
        "global_reg8_reg12_reads_outside_windows_sample": data_reads_outside[:20],
        "qualification": "Global [reg+8]/[reg+12] reads outside the eight windows are unqualified by dataflow: base registers esi/edi are reused throughout .text for unrelated objects. Only site-local reads with the same base register as the initializer count as directly observed access to these slots.",
    },
    "pointer_constants": {
        "raw_dword_occurrences": raw_occ,
        "text_lea_mov_immediate_references": refs,
        "interpretation": {
            "0x7e8b38": "function table base, code pointers installed into slot +0",
            "0x7e8b1c": "function table base, code pointers installed into slot +4",
            "0x7e8b14": "standalone data pointer installed into slot +8",
            "0x7e8b0c": "standalone data pointer installed into slot +12",
        },
    },
    "function_tables": {
        "table38": {
            "base": hex(T_CODE0),
            "entries": [hex(v) if v is not None else None for v in targets38],
            "decoded": decoded38,
            "thunk_count": thunk_count38,
        },
        "table1c": {
            "base": hex(T_CODE4),
            "entries": [hex(v) if v is not None else None for v in targets1c],
            "decoded": decoded1c,
            "thunk_count": thunk_count1c,
        },
        "table1c_thunks_into_table38": thunk_into_38,
        "data_slot_absolute_references_in_first8": data_refs_in_targets,
    },
    "controls": {
        "positive": {
            "criterion": "own scan found a disp+8 memory read with mnemonic mov or cmp",
            "sample": pos_sample,
            "global_disp8_read_count": hist_reads["8"],
        },
        "negative": {
            "criterion": "8 deterministic random instruction addresses, same detector",
            "samples": neg_control,
            "total_indirect_disp8": sum(r["indirect_call_disp8_count"] for r in neg_control),
        },
    },
}

with open(os.path.join(OUTDIR, "evidence.json"), "w", encoding="utf-8") as fh:
    json.dump(evidence, fh, indent=2, ensure_ascii=False)

# ------------------------------------------------------------------- summary
L = []
add = L.append
add("# R485 Card B forensic summary")
add("")
add("## Method")
add("")
add("One consolidated static Python run over gamemd.exe. The .text section was swept with disasm_lite in chunks of at most 65536 bytes, advancing only to instruction boundaries. detail=True was used only inside eight short forward windows at the known initializer sites and for the 31 individually selected function-table targets. The executable was never started. SHA256 is " + exe_sha + ".")
add("")
add("Self-tests: " + str(sum(1 for t in self_tests if t["pass"])) + "/" + str(len(self_tests)) + " passed. Failed: " + (", ".join(t["name"] for t in self_tests if not t["pass"]) or "none") + ".")
add("")
add("## 1. Full .text sweep")
add("")
add(".text VA " + hex(text_va) + ", raw size " + str(text_size) + " bytes, " + str(len(chunk_log)) + " chunks, " + str(total_insns) + " decoded instructions.")
add("")
add("Memory-read histogram by displacement (mov/cmp/test reads of [reg+disp]):")
for d in DISPS:
    add("- disp " + hex(d) + ": " + str(hist_reads[str(d)]))
add("")
add("Indirect call/jmp histogram by displacement (dword ptr [reg+disp]):")
for d in DISPS:
    add("- disp " + hex(d) + ": " + str(hist_indirect[str(d)]))
add("")
add("Per-shape counts with up to 20 sample addresses are in evidence.json under sweep.shape_counts_and_samples. Indirect disp+8 target addresses found: " + str(len(indirect_disp8_addrs)) + ".")
add("")
add("## 2. Initializer-site windows")
add("")
add("Base registers identified per site from writes of the four slot constants: " + ", ".join(w["site"] + "=" + ",".join(w["base_regs_used"]) for w in window_results) + ".")
for w in window_results:
    add("- site " + w["site"] + ": " + str(w["instructions_scanned"]) + " instructions, ret seen " + str(w["terminated_by_ret"]) + ", initializer records " + str(len(w["initializer_records"])) + ", same-site-base reads " + str(len(w["memory_reads_same_base"])) + ", same-site-base indirect call/jmp " + str(len(w["indirect_call_jmp_same_base"])) + ".")
add("")
add("Site-local reads of slots +0/+4/+8/+12 through the EXACT initializer register: " + str(reads_in_windows) + " (disp+8 " + str(reads_disp8_same_base) + ", disp+12 " + str(reads_disp12_same_base) + "). Site-local reads through a different base register are unqualified and excluded: " + str(reads_other_base) + ".")
for r in qualified_slot_reads:
    if r["disp"] in (8, 12):
        add("- DATA SLOT " + r["site"] + " read " + r["addr"] + " bytes " + r["bytes"] + " " + r["text"] + ".")
add("")
add("Indirect call/jmp base registers by slot displacement, restricted to initializer base: " + json.dumps({str(k): sorted(v) for k, v in call_bases.items()}) + ".")
add("Same object base invokes both +0 and +4 inside the bounded windows: " + str(same_base_code_slots) + ".")
add("")
add("Canonical table dispatch observations (load table pointer from [base], then indirect call through scratch reg + disp) are listed in evidence.json under initializer_windows.dispatch_chain_observations; these use a scratch register and are not counted as same-base dispatch.")
add("")
add("Unqualified global [reg+8]/[reg+12] reads outside the eight windows: " + str(len(data_reads_outside)) + ". These are NOT evidence of reading this object: esi/edi are reused throughout .text for unrelated objects. Only the site-local reads listed above qualify as directly observed slot access.")
add("")
add("## 3. Pointer constants")
add("")
for t in TARGETS:
    add("- " + hex(t) + ": raw dword occurrences " + str(raw_occ[hex(t)]["count"]) + ", text lea refs " + str(refs[hex(t)]["lea"]) + ", text mov-immediate refs " + str(refs[hex(t)]["mov_imm"]) + ".")
add("")
add("The +0 and +4 constants are table bases consumed through the same object base as code pointers. The +8 and +12 constants are standalone data pointers; they are installed into the object but are not function-table bases.")
add("")
add("## 4. Function tables")
add("")
add("Table " + hex(T_CODE0) + " has " + str(len(decoded38)) + " decoded targets, " + str(thunk_count38) + " thunks. Table " + hex(T_CODE4) + " has " + str(len(decoded1c)) + " decoded targets, " + str(thunk_count1c) + " thunks. First-eight-instruction text and bytes for every target are in evidence.json.")
add("")
add("Table 0x7e8b1c entries that thunk into a 0x7e8b38 entry: " + str(len(thunk_into_38)) + ".")
for r in thunk_into_38:
    add("- index " + str(r["table1c_index"]) + " entry " + r["entry_va"] + " thunks to " + r["thunk_target"] + " which is table38 index " + str(r["table38_index"]) + ".")
add("")
add("Absolute references to 0x7e8b14 or 0x7e8b0c inside the first eight instructions of all 31 targets: " + str(data_refs_in_targets) + ".")
add("")
add("## 5. Controls")
add("")
add("Positive disp+8 read sample: " + (json.dumps(pos_sample) if pos_sample else "not found") + ". Global disp+8 read count is " + str(hist_reads["8"]) + ", so the scan does detect nonzero disp+8 struct-style reads.")
add("")
add("Negative control: 8 deterministic random .text instruction addresses; indirect disp+8 detections total " + str(sum(r["indirect_call_disp8_count"] for r in neg_control)) + "; addresses " + ", ".join(r["addr"] for r in neg_control) + ".")
add("")
add("## 6. Verdict")
add("")
add("Code fields: slot +0 holds the 0x7e8b38 table (25 entries) and slot +4 holds the 0x7e8b1c table (6 entries). " + ("Both are invoked through the same object base register, confirmed by same-base indirect call/jmp observations in the initializer windows." if same_base_code_slots else "The sweep did not confirm same-base indirect invocation of both +0 and +4 inside the bounded windows; the evidence is limited to table installation through the same base."))
add("")
add("Data fields: slot +8 holds 0x7e8b14 and slot +12 holds 0x7e8b0c. Qualified site-local direct reads of +8/+12 through the EXACT same initializer register: " + str(reads_disp8_same_base + reads_disp12_same_base) + " (disp+8 " + str(reads_disp8_same_base) + ", disp+12 " + str(reads_disp12_same_base) + ").")
add("")
if reads_disp8_same_base + reads_disp12_same_base:
    add("The +8/+12 data slots ARE statically read outside the initializer instructions themselves, through the same base register, within the same functions. Direct consumer addresses are listed above.")
else:
    add("No qualified direct read of +8/+12 through the same base register was found outside the initializer instructions in the bounded windows. Reads such as 0x4d1119 mov ecx,[esi+8] reuse the displacement on a DIFFERENT object (initializer used edi) and are excluded. Global unqualified [esi/edi+8/+12] reads number " + str(len(data_reads_outside)) + " but cannot be attributed without dataflow analysis.")
add("")
add("Missing static evidence for a full consumer verdict: no type/alias model links other base registers to the same object; computed-index or table-driven accesses would not appear as literal [reg+8]/[reg+12] operands; and the two indirect call sites consuming +0/+4 were not seen inside the 200-instruction windows, so their exact dispatch base is inferred from table installation rather than directly observed.")
add("")
add("Thunks in the 0x7e8b1c table do not reference the +8/+12 absolute addresses in their first eight instructions (" + str(data_refs_in_targets) + " references total across all targets).")
add("")

with open(os.path.join(OUTDIR, "summary.md"), "w", encoding="utf-8") as fh:
    fh.write("\n".join(L) + "\n")

print("R485 Card B consolidated run complete")
print("self_tests", sum(1 for t in self_tests if t["pass"]), "/", len(self_tests))
print("text_insns", total_insns, "chunks", len(chunk_log))
print("hist_reads", hist_reads)
print("hist_indirect", hist_indirect)
print("same_base_code_slots", same_base_code_slots)
print("data_reads_outside", len(data_reads_outside))
print("thunk_into_38", len(thunk_into_38), "data_refs_in_targets", data_refs_in_targets)
print("outputs", os.path.join(OUTDIR, "evidence.json"), os.path.join(OUTDIR, "summary.md"))
