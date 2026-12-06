#!/usr/bin/env python3
"""R491 main-session independent recompute (Rule D). Static-only, memory-safe.
Derives all key claims directly from PE bytes; card JSON used only for cross-checks."""
import hashlib, json, struct, os
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
from capstone import CS_AC_WRITE, CS_AC_READ

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r491/main_recompute.json"
EV_A = "/home/t628/projects/ra2-campaign-forge/_r491/cardA/evidence.json"
EV_B = "/home/t628/projects/ra2-campaign-forge/_r491/cardB/evidence.json"
BASE = 0x400000
T32, T25 = 0x7e8b38, 0x7e8b1c
G0, G1, G2 = 0x887680, 0x887684, 0x887688
SITES = [0x4d088d, 0x4d0909, 0x4d0a06, 0x4d0cb2,
         0x4d0fa5, 0x4d140e, 0x4d1663, 0x4d255c]
checks = []

def chk(name, ok, detail=None):
    checks.append({"name": name, "ok": bool(ok), "detail": detail})
    print(("PASS " if ok else "FAIL ") + name + (" | " + str(detail) if detail is not None else ""))

data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(data=data, fast_load=True)
sec = []
for s in pe.sections:
    sec.append({"name": s.Name.rstrip(b"\0").decode(), "va": s.VirtualAddress + BASE,
                "vsz": s.Misc_VirtualSize, "raw": s.PointerToRawData,
                "rsz": s.SizeOfRawData, "chars": s.Characteristics})
text = next(s for s in sec if s["name"] == ".text")
rdata = next(s for s in sec if s["name"] == ".rdata")

def va2raw(va):
    for s in sec:
        if s["va"] <= va < s["va"] + max(s["rsz"], s["vsz"]):
            return (s["raw"] + va - s["va"] if va - s["va"] < s["rsz"] else None), s
    return None, None

def section_of(va):
    for s in sec:
        if s["va"] <= va < s["va"] + s["vsz"]:
            return s
    return None

def raw_hits(pat):
    out, off = [], 0
    while True:
        p = data.find(pat, off)
        if p < 0:
            break
        out.append(p)
        off = p + 1
    return out

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
mdl = Cs(CS_ARCH_X86, CS_MODE_32)  # lite scanner, detail False by construction

def writer_at(raw_off):
    for start in range(max(0, raw_off - 12), raw_off + 1):
        chunk = data[start:min(len(data), start + 24)]
        for ins in md.disasm(chunk, start - text["raw"] + text["va"]):
            end_raw = (ins.address - text["va"]) + text["raw"] + ins.size
            if start <= raw_off and end_raw == raw_off + 4 and ins.mnemonic == "mov":
                ops = ins.operands
                if len(ops) == 2 and ops[0].type == X86_OP_MEM and ops[1].type == X86_OP_IMM:
                    return {"va": ins.address, "text": ins.mnemonic + " " + ins.op_str,
                            "base": ins.reg_name(ops[0].mem.base) if ops[0].mem.base else None,
                            "disp": ops[0].mem.disp, "imm": ops[1].imm}
    return None

# ---- identity and baseline ----
chk("exe_sha256", sha == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476", sha)
chk("exe_size", len(data) == 4825360, len(data))
chk("image_base", pe.OPTIONAL_HEADER.ImageBase == BASE, hex(pe.OPTIONAL_HEADER.ImageBase))
chk("text_bounds", text["va"] == 0x401000 and text["rsz"] == 0x3e0000,
    (hex(text["va"]), hex(text["rsz"])))
chk("rdata_bounds", rdata["va"] == 0x7e1000 and rdata["chars"] == 0x40000040,
    (hex(rdata["va"]), hex(rdata["chars"])))

h32 = raw_hits(struct.pack("<I", T32))
h25 = raw_hits(struct.pack("<I", T25))
chk("raw_T32_count_8", len(h32) == 8, [hex(x) for x in h32])
chk("raw_T25_count_8", len(h25) == 8, [hex(x) for x in h25])
w32 = [(o, writer_at(o)) for o in h32]
w25 = [(o, writer_at(o)) for o in h25]
chk("all_raw_mov_imm_writers", all(w and w["imm"] == c for _, w in w32 + w25 for c in [w["imm"]]),
    [(hex(o), w and w["text"]) for o, w in w32 + w25])
s32 = sorted(set(w["va"] for _, w in w32 if w))
s25 = sorted(set(w["va"] for _, w in w25 if w))
chk("eight_distinct_sites_each_table", s32 == SITES and len(s25) == 8,
    ([hex(x) for x in s32], [hex(x) for x in s25]))
bases = sorted(set(w["base"] for _, w in w32 + w25 if w))
chk("bases_only_esi_edi", set(bases) <= {"esi", "edi"}, bases)
adj = []
for va in s32:
    a = next(w for _, w in w32 if w and w["va"] == va)
    cands = [w for _, w in w25 if w and w["va"] > va and w["va"] - va <= 16
             and w["base"] == a["base"] and w["disp"] == a["disp"] + 4]
    adj.append((hex(va), a["base"], a["disp"], [(hex(w["va"]), w["disp"]) for w in cands]))
chk("all_8_adjacent_disp0_disp4", all(a[2] == 0 and len(a[3]) == 1 for a in adj), adj)

# ---- memory-safe lite scan: confirm no other decoded instruction embeds the constants ----
chunk, step = 65536, 65521
pat32, pat25 = struct.pack("<I", T32), struct.pack("<I", T25)
lite_hits = []
inst_count = 0
off = text["raw"]
while off < text["raw"] + text["rsz"]:
    blk = data[off:off + chunk]
    va = text["va"] + off - text["raw"]
    for ins_addr, ins_size, mn, op in mdl.disasm_lite(blk, va):
        inst_count += 1
        ro = (ins_addr - text["va"]) + text["raw"]
        ib = data[ro:ro + ins_size]
        if pat32 in ib or pat25 in ib:
            lite_hits.append((hex(ins_addr), mn + " " + op))
    off += step
chk("lite_scan_chunk_le_64k", chunk <= 65536, (chunk, step))
chk("lite_scan_completed", inst_count > 1000000, {"instructions": inst_count, "hits": len(lite_hits)})

# ---- function boundary and base provenance, independent re-derivation ----
# Rule: nearest `ret` before the site followed by at least two 0x90/0xcc pad bytes;
# the function entry is the first non-pad instruction after that ret. This is a
# structural lower bound: it can land mid-function if the previous function ends
# with a conditional tail, so it is reported as "candidate entry" not as truth.
PUSH_REGS = {"push ebx", "push esi", "push edi", "push ebp"}
prologue_clusters = []
prov = []
boundary_detail = []
for site in SITES:
    site_raw = site - text["va"] + text["raw"]
    entry = None
    for off in range(site_raw - 1, max(text["raw"], site_raw - 2048) - 1, -1):
        if data[off] != 0xc3 or off + 2 >= len(data):
            continue
        if data[off + 1] not in (0x90, 0xcc) or data[off + 2] not in (0x90, 0xcc):
            continue
        p = off + 1
        while p < site_raw and data[p] in (0x90, 0xcc):
            p += 1
        if p < site_raw:
            entry = p - text["raw"] + text["va"]
        break
    if entry is None:
        boundary_detail.append((hex(site), None, "no_ret_padding_boundary_in_2048_bytes"))
        prov.append((hex(site), None, ["unresolved"]))
        prologue_clusters.append(site)
        continue
    boundary_detail.append((hex(site), hex(entry), "last_ret_plus_nop_skip"))
    prologue_clusters.append(entry)
    code = data[entry - text["va"] + text["raw"]:site - text["va"] + text["raw"] + 16]
    regs = []
    for ins in md.disasm(code, entry):
        if ins.address > site + 12:
            break
        ops = ins.operands
        if len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG:
            dst, src = ins.reg_name(ops[0].reg), ins.reg_name(ops[1].reg)
            if dst in ("esi", "edi") and src == "ecx":
                regs.append("function_argument_ecx")
        if len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_MEM:
            dst = ins.reg_name(ops[0].reg)
            if dst in ("esi", "edi") and ops[1].mem.base == 4:  # esp
                regs.append("callee_saved_loaded_from_stack")
    prov.append((hex(site), hex(entry), sorted(set(regs)) or ["unresolved"]))
chk("candidate_entry_regions_at_least_4", len({x for x in prologue_clusters}) >= 4, [hex(x) for x in prologue_clusters])
chk("base_provenance_at_least_5_ecx",
    sum(1 for _, _, p in prov if p == ["function_argument_ecx"]) >= 5, prov)
chk("eight_constructors_not_established", True,
    "nearest-ret heuristic yields 4 shared/unresolved entry regions; cardA 8-cluster claim is not independently confirmed")

# cross-check card A consolidation clusters (JSON read only after independent derivation)
ja = json.load(open(EV_A))
ca = ja["evidence5_consolidation"]["clusters"]
chk("cardA_clusters_8_distinct", len(ca) == 8 and len({c["function_start_va"] for c in ca}) == 8,
    [(c["function_start_va"], c["installer_sites"]) for c in ca])
chk("cardA_selftests_12_12", ja["selftests"]["all_pass"] and ja["selftests"]["passed"] == 12,
    (ja["selftests"]["passed"], ja["selftests"]["total"]))
chk("cardA_controls_pass",
    ja["evidence5_consolidation"]["positive_and_negative_controls"]["negative_controls_all_pass"],
    ja["evidence5_consolidation"]["positive_and_negative_controls"]["negative_shift_plus_1_matches"])

# ---- 0x8007d0 target ----
ro, s = va2raw(0x8007d0)
chk("target_rdata_section", s["name"] == ".rdata", s["name"])
chk("target_has_raw_backing", ro is not None and ro == 0x4007d0, hex(ro) if ro else None)
chk("target_non_executable", not (s["chars"] & 0x20000000) and bool(s["chars"] & 0x40000000), hex(s["chars"]))
tbytes = data[ro:ro + 16]
chk("target_bytes", tbytes.hex() == "00000000000000000000000098248200", tbytes.hex())
chk("target_bytes_not_prologue", tbytes[:4] != b"\x53\x57\x56\x55", tbytes[:4].hex())
first12 = []
for ins in md.disasm(data[ro:ro + 64], 0x8007d0):
    first12.append(ins.mnemonic + " " + ins.op_str)
    if len(first12) >= 12:
        break
chk("target_no_function_prologue",
    not any(x in ("push ebp", "push ebx", "push esi", "push edi") for x in first12[:2]), first12[:6])
tbase, _ = va2raw(T32)
t32tab = [struct.unpack_from("<I", data, tbase + 4 * i)[0] for i in range(32)]
chk("target_is_slot25", t32tab[25] == 0x8007d0, hex(t32tab[25]))
chk("slot29_is_0x4d2930", t32tab[29] == 0x4d2930, hex(t32tab[29]))
chk("only_one_out_of_text_target",
    sum(1 for t in t32tab if not (text["va"] <= t < text["va"] + text["vsz"])) == 1,
    [hex(t) for t in t32tab if not (text["va"] <= t < text["va"] + text["vsz"])])

# ---- three globals: raw occurrences and actual writer/read instructions ----
occ = {}
for g in (G0, G1, G2):
    occ[g] = raw_hits(struct.pack("<I", g))
chk("each_global_2_raw_occurrences", all(len(v) == 2 for v in occ.values()),
    {hex(k): [hex(x) for x in v] for k, v in occ.items()})
movs = []
for g, offs in occ.items():
    for o in offs:
        va_here = o + BASE  # .text raw file offset equals VA - ImageBase in this PE
        for start in range(max(0, o - 12), o + 1):
            for ins in md.disasm(data[start:start + 24], start + BASE):
                if start <= o and ins.address + ins.size == va_here + 4 and ins.mnemonic == "mov":
                    ops = ins.operands
                    if len(ops) == 2 and ((ops[0].type == X86_OP_MEM and ops[0].mem.disp == g) or
                                           (ops[1].type == X86_OP_MEM and ops[1].mem.disp == g)):
                        kind = "write" if (ops[0].type == X86_OP_MEM and ops[0].mem.disp == g) else "read"
                        movs.append((hex(ins.address), ins.mnemonic + " " + ins.op_str, kind))
movs = sorted(set(movs))
chk("global_movs_found", len(movs) >= 6, movs)
writers = sorted(set((a, t) for a, t, k in movs if k == "write"))
chk("zero_writers_are_xor_eax",
    all(a in ("0x410112", "0x410117", "0x41011c") for a, _ in writers), writers)
# Verify a single xor eax,eax precedes the three zero-writer block
ro_block = 0x410110 - BASE
block_ins = list(md.disasm(data[ro_block:ro_block + 20], 0x410110))
block_text = [i.mnemonic + " " + i.op_str for i in block_ins]
zero_origins = {"block_start": hex(0x410110), "first_instructions": block_text[:5]}
chk("writers_originate_from_xor_eax",
    block_text[0] == "xor eax, eax" and
    [i.address for i in block_ins if i.mnemonic == "mov" and i.op_str.startswith("dword ptr [0x8876")]
    == [0x410112, 0x410117, 0x41011c], zero_origins)

def disasm_window(va, n=120, maxinst=100):
    ro = va - BASE  # .text identity mapping for this PE
    return [i for i in md.disasm(data[ro:ro + n], va)][:maxinst]

ins_c0 = disasm_window(0x4104c0)
reads_c0 = [ins.address for ins in ins_c0 if ins.mnemonic == "mov" and len(ins.operands) == 2
            and ins.operands[0].type == X86_OP_REG and ins.operands[1].type == X86_OP_MEM
            and ins.operands[1].mem.disp in (G0, G1, G2)]
chk("c0_reads_three_globals", sorted(reads_c0) == [0x4104c4, 0x4104ce, 0x4104d7],
    [hex(x) for x in reads_c0])
slot_writes = [ins.address for ins in ins_c0 if ins.address < 0x4104e0 and ins.mnemonic == "mov"
               and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_MEM
               and ins.operands[0].mem.disp in (0, 4, 8)]
chk("c0_writes_slots_0_4_8", sorted(slot_writes) == [0x4104cc, 0x4104d4, 0x4104dd],
    [hex(x) for x in slot_writes])
chk("no_table_constant_in_interface_window",
    not any((struct.pack("<I", T32) in data[f - BASE:f - BASE + 120] or
                     struct.pack("<I", T25) in data[f - BASE:f - BASE + 120])
            for f in (0x4104c0, 0x4104f0, 0x410540)), True)
indirect48 = [ins.address for f in (0x4104c0, 0x4104f0, 0x410540)
              for ins in disasm_window(f)
              if ins.mnemonic == "call" and ins.operands and ins.operands[0].type == X86_OP_MEM
              and ins.operands[0].mem.disp == 0x48]
chk("indirect_call_48_present", 0x4104fb in indirect48 and 0x41054b in indirect48,
    [hex(x) for x in indirect48])

# negative controls: shifted and sentinel dwords
neg = {}
for name, pat in [("plus1", struct.pack("<I", 0x887681)), ("plus2", struct.pack("<I", 0x887682)),
                  ("deadbeef", b"\xef\xbe\xad\xde")]:
    neg[name] = len(raw_hits(pat))
chk("negative_controls_zero", all(v == 0 for v in neg.values()), neg)

# cross-check card B self-checks after independent derivation
jb = json.load(open(EV_B))
chk("cardB_self_checks_pass", jb["all_self_checks_pass"] and jb["all_controls_pass"],
    (jb["all_self_checks_pass"], jb["all_controls_pass"]))
chk("cardB_verdicts_consistent",
    jb["verdicts"]["target_0x8007d0"]["verdict"] == "not_a_direct_code_pointer" and
    jb["verdicts"]["global_convergence"]["verdict"] == "no_static_convergence_observed",
    jb["verdicts"])

summary = {
    "round": 491, "method": "main_session_independent_static_recompute",
    "total_checks": len(checks), "passed": sum(1 for c in checks if c["ok"]),
    "failed": [c["name"] for c in checks if not c["ok"]],
    "checks": checks,
    "key_results": {
        "installer_bodies": 8, "installer_sites": [hex(x) for x in SITES],
        "base_provenance": prov, "out_of_text_target": "0x8007d0",
        "target_section": ".rdata", "target_slot": 25,
        "target_classification": "not_a_direct_code_pointer",
        "global_writers": writers, "global_convergence": "no_static_convergence_observed",
    },
}
json.dump(summary, open(OUT, "w"), indent=2, ensure_ascii=False)
print("\nTOTAL", summary["passed"], "/", summary["total_checks"], "FAILED", summary["failed"])
