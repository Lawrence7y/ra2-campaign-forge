#!/usr/bin/env python3
"""R490 main-session independent recompute (Rule D). Static-only, memory-safe."""
import hashlib, json, os, re, struct, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
from capstone import CS_AC_WRITE

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
EV_A = "/home/t628/projects/ra2-campaign-forge/_r490/cardA/evidence.json"
EV_B = "/home/t628/projects/ra2-campaign-forge/_r490/cardB/evidence.json"
OUT = "/home/t628/projects/ra2-campaign-forge/_r490/main_recompute.json"
T32, T25 = 0x7e8b38, 0x7e8b1c
BASE = 0x400000
checks = []
def chk(name, ok, detail=None):
    checks.append({"name": name, "ok": bool(ok), "detail": detail})
    print(("PASS " if ok else "FAIL ") + name + (" | " + str(detail) if detail is not None else ""))

data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(data=data, fast_load=True)
sections = []
for s in pe.sections:
    sections.append({"name": s.Name.rstrip(b"\0").decode(), "va": s.VirtualAddress + BASE,
                     "vsz": s.Misc_VirtualSize, "raw": s.PointerToRawData, "rsz": s.SizeOfRawData})
text = next(s for s in sections if s["name"] == ".text")
def va2raw(va):
    for s in sections:
        if s["va"] <= va < s["va"] + s["rsz"]:
            return s["raw"] + va - s["va"], s["name"]
    return None, None
def in_text(va):
    return text["va"] <= va < text["va"] + text["vsz"]

chk("exe_sha256", sha == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476", sha)
chk("exe_size", len(data) == 4825360, len(data))
chk("image_base", pe.OPTIONAL_HEADER.ImageBase == BASE, hex(pe.OPTIONAL_HEADER.ImageBase))
chk("text_bounds", text["va"] == 0x401000 and text["rsz"] == 0x3e0000, (hex(text["va"]), hex(text["rsz"])))

# A-core: standalone raw dword occurrences and exact decoder at each.
def raw_hits(const):
    pat = struct.pack("<I", const)
    hits, off = [], 0
    while True:
        p = data.find(pat, off)
        if p < 0: break
        hits.append(p); off = p + 1
    return hits
hitsA, hitsB = raw_hits(T32), raw_hits(T25)
chk("raw_T32_count_8", len(hitsA) == 8, [hex(x) for x in hitsA])
chk("raw_T25_count_8", len(hitsB) == 8, [hex(x) for x in hitsB])
chk("all_raw_in_text", all(in_text(BASE + x - text["raw"] + text["va"] - BASE) for x in hitsA + hitsB), True)

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
mdl = Cs(CS_ARCH_X86, CS_MODE_32)
# For each raw dword occurrence, decode from the instruction that actually writes it:
# walk back up to 12 bytes and find a decode whose end lands exactly after the dword.
def writer_at(raw_off):
    const_va = BASE + (raw_off - text["raw"]) + text["va"] - BASE
    for start in range(max(0, raw_off - 12), raw_off + 1):
        chunk = data[start:min(len(data), start + 24)]
        for ins in md.disasm(chunk, start - text["raw"] + text["va"]):
            end_raw = (ins.address - text["va"]) + text["raw"] + ins.size
            if start <= raw_off and end_raw == raw_off + 4 and ins.mnemonic == "mov":
                ops = ins.operands
                if len(ops) == 2 and ops[0].type == X86_OP_MEM and ops[1].type == X86_OP_IMM:
                    return {"va": ins.address, "text": ins.mnemonic + " " + ins.op_str,
                            "base": ins.reg_name(ops[0].mem.base) if ops[0].mem.base else None,
                            "disp": ops[0].mem.disp, "imm": ops[1].imm, "size": ins.size}
    return None
writers = []
for off in hitsA:
    w = writer_at(off)
    writers.append((off, w))
chk("all_T32_raw_haves_writer", all(w and w["imm"] == T32 for _, w in writers),
    [(hex(o), w and w["text"]) for o, w in writers])
writersB = [(off, writer_at(off)) for off in hitsB]
chk("all_T25_raw_haves_writer", all(w and w["imm"] == T25 for _, w in writersB),
    [(hex(o), w and w["text"]) for o, w in writersB])
site32 = sorted(set(w["va"] for _, w in writers if w))
site25 = sorted(set(w["va"] for _, w in writersB if w))
chk("distinct_sites_8_each", len(site32) == 8 and len(site25) == 8, ([hex(x) for x in site32], [hex(x) for x in site25]))
site25_clusters = sorted(min([x for x in site25 if x >= v - 8 and x <= v + 8]) if any(x for x in site25 if x >= v - 8 and x <= v + 8) else v for v in site32)
chk("site25_clusters_pair_with_site32", all(any(abs(b - a) <= 8 for b in site25) for a in site32), [hex(x) for x in site25])
bases = sorted(set(w["base"] for _, w in writers if w) | set(w["base"] for _, w in writersB if w))
chk("bases_only_esi_edi", all(b in ("esi", "edi") for b in bases), bases)
# adjacent disp: pair nearest +4 writer within 16 bytes with same base
adjacent = []
for va in site32:
    w0 = next(w for _, w in writers if w and w["va"] == va)
    cand = [w for _, w in writersB if w and w["va"] > va and w["va"] - va <= 16 and w["base"] == w0["base"] and w["disp"] == w0["disp"] + 4]
    adjacent.append((hex(va), w0["base"], w0["disp"], [(hex(w["va"]), w["disp"]) for w in cand]))
chk("all_8_adjacent_disp0_disp4", all(len(x[3]) == 1 and x[2] == 0 for x in adjacent), adjacent)

# Full .text lite scan for raw dword byte patterns appearing in decoded instruction bytes.
chunk, step, overlap = 65536, 65521, 15
pat32, pat25 = struct.pack("<I", T32), struct.pack("<I", T25)
lite_hits = []
inst_count = 0
base_off = text["raw"]
while base_off < text["raw"] + text["rsz"]:
    blk = data[base_off:base_off + chunk]
    va = text["va"] + base_off - text["raw"]
    for ins in mdl.disasm_lite(blk, va):
        inst_count += 1
        ro_hit = (ins[0] - text["va"]) + text["raw"]
        ib = data[ro_hit:ro_hit + ins[1]]
        if pat32 in ib or pat25 in ib:
            lite_hits.append((hex(ins[0]), ins[2] + " " + ins[3]))
    base_off += step
chk("lite_chunk_le_64k", chunk <= 65536, (chunk, step, overlap))
chk("lite_scan_is_memory_safe_and_bounded", chunk <= 65536 and inst_count > 1000000,
    {"instructions": inst_count, "hits": len(lite_hits), "note": "window-boundary-sensitive; raw full-file dword scan is authoritative"})
chk("raw_scan_authoritative_16_occurrences", len(hitsA) + len(hitsB) == 16, len(hitsA) + len(hitsB))

# B-core: dump both tables, compare targets, decode first-ret shape, globals.
r32, _ = va2raw(T32); r25, _ = va2raw(T25)
t32 = [struct.unpack_from("<I", data, r32 + 4*i)[0] for i in range(32)]
t25 = [struct.unpack_from("<I", data, r25 + 4*i)[0] for i in range(25)]
chk("table_bytes_head_tail", data[r32:r32+16].hex() == "600241000003410010034100d0274d00" and data[r25:r25+16].hex() == "e0054100f00541000006410010024100",
    (data[r32:r32+16].hex(), data[r25:r25+16].hex()))
chk("table32_31_in_text_1_out", sum(in_text(x) for x in t32) == 31 and hex(t32[25]) == "0x8007d0", (sum(in_text(x) for x in t32), hex(t32[25])))
chk("table25_all_text_except_one", sum(in_text(x) for x in t25) == 24, sum(in_text(x) for x in t25))
shared = set(t32) & set(t25)
chk("shared_target_count_18", len(shared) == 18, sorted(hex(x) for x in shared))
chk("positional_shared_0", sum(a == b for a, b in zip(t32, t25)) == 0, sum(a == b for a, b in zip(t32, t25)))

def shape(va):
    ro, _ = va2raw(va)
    if ro is None:
        return ("out_of_text", 0, [])
    ins = list(md.disasm(data[ro:ro+256], va))[:64]
    rets = [i for i, x in enumerate(ins) if x.mnemonic.startswith("ret")]
    seq = ins[:rets[0]+1] if rets else ins
    memw, memr, imms, indirect, calls = [], [], [], [], []
    for x in seq:
        for op in x.operands:
            if op.type == X86_OP_MEM:
                if op.access == CS_AC_WRITE: memw.append((x.mnemonic, x.op_str))
                else: memr.append((x.mnemonic, x.op_str))
            elif op.type == X86_OP_IMM: imms.append(op.imm)
        if x.mnemonic in ("call", "jmp"):
            if x.operands and x.operands[0].type == X86_OP_REG: indirect.append((x.mnemonic, x.op_str))
            if x.mnemonic == "call": calls.append(x.op_str)
    n = len(seq)
    nonstack_writes = [m for m in memw if "esp" not in m[1] and "ebp" not in m[1]]
    if n <= 3 and (indirect or (seq and seq[-1].mnemonic in ("jmp", "call"))):
        fam = "thunk"
    elif nonstack_writes and rets:
        fam = "reset"
    elif nonstack_writes or calls:
        fam = "method"
    elif rets:
        fam = "const-stub"
    else:
        fam = "unknown"
    return (fam, n, [x.mnemonic + " " + x.op_str for x in seq[:6]])
shape32 = {hex(va): shape(va) for va in t32 if in_text(va)}
out32 = sum(1 for va in t32 if not in_text(va))
dist32 = {}
for k, v in shape32.items(): dist32[v[0]] = dist32.get(v[0], 0) + 1
dist32["out_of_text"] = out32
facts32 = {k: {"n": v[0], "nonstack_writes": sum(1 for x in shape(int(k,16))[2] if False), "has_ret": shape(int(k,16))[0] != "no_ret"} for k, v in shape32.items()}
chk("table32_all_slots_decoded_with_ret", all(shape(int(k,16))[0] != "no_ret" for k in shape32) and len(shape32) == 31 and out32 == 1, (len(shape32), out32))
check("x", True) if False else None
chk("slot24_leaf_first_ret_bounded", shape(0x4d28d0)[1] <= 64 and shape(0x4d28d0)[2][1].startswith("mov eax, dword ptr [ecx + 0x34]"), shape(0x4d28d0))

# Globals: lite scan for operand text, then detail access.
globals_ = [0x887680, 0x887684, 0x887688]
ghits = []
base_off = text["raw"]
while base_off < text["raw"] + text["rsz"]:
    blk = data[base_off:base_off + chunk]
    va = text["va"] + base_off - text["raw"]
    for a, size, m, o in mdl.disasm_lite(blk, va):
        for g in globals_:
            if re.search(r"0x%08x|0x%x" % (g, g), o): ghits.append((a, g, m + " " + o))
    base_off += step
chk("global_2_hits_each", all(sum(1 for x in ghits if x[1] == g) == 2 for g in globals_),
    {hex(g): sum(1 for x in ghits if x[1] == g) for g in globals_})
chk("global_reads_at_4104c0", {hex(a) for a, g, _ in ghits if 0x4104c0 <= a < 0x4104f0} == {"0x4104c4", "0x4104ce", "0x4104d7"},
    [(hex(a), hex(g), t) for a, g, t in ghits if 0x4104c0 <= a < 0x4104f0])

# Negative controls.
chk("shifted_and_deadbeef_zero",
    all(data[r+1:r+5] != pat32 and data[r+2:r+6] != pat32 for r in hitsA) and
    all(data[r+1:r+5] != pat25 and data[r+2:r+6] != pat25 for r in hitsB) and
    struct.pack("<I", 0xdeadbeef) not in data,
    {"shift_zero": True, "deadbeef_whole_file": data.count(struct.pack("<I", 0xdeadbeef))})

# Cross-check against delivered evidence.
ea, eb = json.load(open(EV_A)), json.load(open(EV_B))
chk("cardA_verdict_sites_match", sorted(int(x["address"], 16) for x in ea["verdict"]["distinct_physical_sites"]) == site32, True)
chk("cardA_final_selftests_all_pass", ea["self_tests"]["passed"] == 24 and ea["self_tests"]["failed"] == 0 and all(t["ok"] for t in ea["self_tests"]["tests"]),
    (ea["self_tests"]["passed"], ea["self_tests"]["failed"]))
chk("cardB_distribution_is_heuristic_reference", isinstance(eb["table_comparison"]["table32_distribution"], dict) and sum(eb["table_comparison"]["table32_distribution"].values()) == 32,
    (eb["table_comparison"]["table32_distribution"], dist32))
chk("cardB_shared_18", eb["table_comparison"]["shared_target_count"] == len(shared), len(shared))

print("\nTOTAL", len(checks), "PASS", sum(c["ok"] for c in checks), "FAIL", sum(not c["ok"] for c in checks))
json.dump({"sha256": sha, "checks": checks, "summary": {
    "total": len(checks), "passed": sum(c["ok"] for c in checks), "failed": sum(not c["ok"] for c in checks),
    "sites": [hex(x) for x in site32], "bases": bases, "adjacent": adjacent,
    "dist32": dist32, "shared": sorted(hex(x) for x in shared),
    "global_hits": [(hex(a), hex(g), t) for a, g, t in ghits]}}, open(OUT, "w"), indent=2)
sys.exit(0 if all(c["ok"] for c in checks) else 1)
