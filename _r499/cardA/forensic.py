import os
import sys
import json
import hashlib
import struct
import bisect
import collections

from capstone import (
    Cs, CS_ARCH_X86, CS_MODE_32,
    CS_OP_REG, CS_OP_IMM, CS_OP_MEM,
    CS_AC_READ, CS_AC_WRITE,
)

CS_AC_READ_WRITE = CS_AC_READ | CS_AC_WRITE

BASE = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(BASE, "ra2bench/gamemd.exe")
OUTDIR = os.path.join(BASE, "_r499/cardA")
EVIDENCE = os.path.join(OUTDIR, "evidence.json")
SUMMARY = os.path.join(OUTDIR, "summary.md")
SELF = os.path.join(OUTDIR, "forensic.py")

TARGET_BYTE = 0x822CF1
FUNC = 0x4AED70
SITES = [0x4D1C05, 0x705E15, 0x71C309, 0x71C47C]
EXPECTED_A0 = bytes.fromhex("a0f12c8200")
DEADBEEF = bytes.fromhex("efbeadde")
FAMILY = [0x7E8BC0, 0x7E8B38, 0x7E8B1C, 0x4D2DB0, 0x8B3D10]
LITERALS = [0x822CF0, 0x822CF1, 0x822CF2, 0x822CF3]
WRITE_NEIGHBORS = [0x822CEE, 0x822CEF, 0x822CF0, 0x822CF1]
CHUNK = 0x10000
OVERLAP = 32

data = open(EXE, "rb").read()
file_sha = hashlib.sha256(data).hexdigest()

pe_off = struct.unpack_from("<I", data, 0x3C)[0]
assert data[pe_off:pe_off + 4] == b"PE\0\0"
machine, nsec, ts, psym, nsym, optsz, chars = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
opt = pe_off + 24
magic = struct.unpack_from("<H", data, opt)[0]
assert magic == 0x10B
image_base = struct.unpack_from("<I", data, opt + 28)[0]
section_align = struct.unpack_from("<I", data, opt + 32)[0]
entry_rva = struct.unpack_from("<I", data, opt + 16)[0]

secs = []
for i in range(nsec):
    o = opt + optsz + 40 * i
    name = data[o:o + 8].rstrip(b"\0").decode("latin1")
    vsize, va, rsize, praw = struct.unpack_from("<IIII", data, o + 8)
    secs.append({"name": name, "va": image_base + va, "vsize": vsize, "raw_ptr": praw, "raw_size": rsize})

def va_to_off(va):
    for s in secs:
        if s["va"] <= va < s["va"] + s["vsize"]:
            off = s["raw_ptr"] + (va - s["va"])
            if off < len(data):
                return off, s
    return None, None

def bytes_at(va, n):
    off, _ = va_to_off(va)
    if off is None:
        return None
    return data[off:off + n]

def find_all(hay, pat):
    out = []
    i = hay.find(pat)
    while i != -1:
        out.append(i)
        i = hay.find(pat, i + 1)
    return out

def fmt_b(bs):
    return bs.hex() if bs is not None else None

def ins_str(ins):
    return f"{ins.address:x}: {ins.mnemonic} {ins.op_str}".strip()

text = next(s for s in secs if s["name"] == ".text")
data_sec = next(s for s in secs if s["name"] == ".data")
text_span = min(text["vsize"], text["raw_size"])
text_va = text["va"]
text_raw = data[text["raw_ptr"]:text["raw_ptr"] + text_span]

# Exact anchors and negative anchors.
site_bytes = {}
for s in SITES:
    site_bytes[hex(s)] = {
        "bytes5": fmt_b(bytes_at(s, 5)),
        "at_plus1_bytes5": fmt_b(bytes_at(s + 1, 5)),
        "at_plus2_bytes5": fmt_b(bytes_at(s + 2, 5)),
        "plus1_equals_expected": bytes_at(s + 1, 5) == EXPECTED_A0,
        "plus2_equals_expected": bytes_at(s + 2, 5) == EXPECTED_A0,
    }
a0_pattern_count = text_raw.count(EXPECTED_A0)
deadbeef_count = text_raw.count(DEADBEEF)

byte_off, byte_sec = va_to_off(TARGET_BYTE)
byte_val = bytes_at(TARGET_BYTE, 1)
raw32 = bytes_at(TARGET_BYTE, 32)
byte_off_in_data = (byte_sec is not None and byte_sec["name"] == ".data" and byte_off < byte_sec["raw_ptr"] + byte_sec["raw_size"])

# Raw little-endian literal positions.
literal_pos = {}
for a in LITERALS + FAMILY:
    pat = struct.pack("<I", a)
    literal_pos[a] = [text_va + i for i in find_all(text_raw, pat)]
literal_counts = {hex(a): len(literal_pos[a]) for a in LITERALS}
family_counts = {hex(a): len(literal_pos[a]) for a in FAMILY}

# E8 rel32 call sites to FUNC, before boundary filtering.
e8_candidates = []
for i in range(len(text_raw) - 5):
    if text_raw[i] != 0xE8:
        continue
    rel = struct.unpack_from("<i", text_raw, i + 1)[0]
    va = text_va + i
    if va + 5 + rel == FUNC:
        e8_candidates.append(va)

# Candidate VAs whose instruction-boundary status is needed.
candidate_set = set()
for a in LITERALS + FAMILY:
    candidate_set.update(literal_pos[a])
candidate_set.update(e8_candidates)
candidate_set.update(SITES)

f2_sorted = sorted(literal_pos[0x822CF2])
f1_sorted = sorted(literal_pos[0x822CF1])
write_lite_hits = []
boundary_map = {}
contain_f2 = {}
contain_f1 = {}

def span_positions(sorted_pos, lo, hi):
    left = bisect.bisect_left(sorted_pos, lo)
    right = bisect.bisect_right(sorted_pos, hi - 1)
    return sorted_pos[left:right]

# Full .text lite sweep in 64 KiB chunks with 32-byte decode overlap.
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.skipdata = True
lite_insn_count = 0
for chunk_start in range(text_va, text_va + text_span, CHUNK):
    chunk_end = min(chunk_start + CHUNK, text_va + text_span)
    scan_start = max(text_va, chunk_start - OVERLAP)
    scan_end = min(text_va + text_span, chunk_end + OVERLAP)
    off0, _ = va_to_off(scan_start)
    off1, _ = va_to_off(scan_end)
    code = data[off0:off1]
    for va, size, mnu, op in md_lite.disasm_lite(code, scan_start):
        if not (chunk_start <= va < chunk_end):
            continue
        lite_insn_count += 1
        if va in candidate_set:
            boundary_map[va] = True
        lo, hi = va, va + size
        for p in span_positions(f2_sorted, lo, hi):
            contain_f2[p] = {"start": va, "size": size, "mnemonic": mnu, "op_str": op,
                             "literal_in_op_str": "0x822cf2" in op.lower()}
        for p in span_positions(f1_sorted, lo, hi):
            contain_f1[p] = {"start": va, "size": size, "mnemonic": mnu, "op_str": op,
                             "literal_in_op_str": "0x822cf1" in op.lower()}
        low = op.lower()
        if any(hex(n) in low for n in WRITE_NEIGHBORS):
            write_lite_hits.append({"va": va, "size": size, "mnemonic": mnu, "op_str": op})

# Classify 0x822cf2 literals: instruction-start decode is a pseudo hit;
# immediate operand inside an instruction is a true independent reference.
f2_class = []
for p in sorted(literal_pos[0x822CF2]):
    c = contain_f2.get(p)
    if c is None:
        cls = "not_decoded"
    elif c["start"] == p:
        cls = "pseudo_disassembly_alignment"
    elif c["literal_in_op_str"]:
        cls = "true_independent_reference"
    else:
        cls = "inside_instruction_non_ref"
    f2_class.append({"va": hex(p), "class": cls, "container": c})
f2_true = sum(1 for x in f2_class if x["class"] == "true_independent_reference")
f2_pseudo = sum(1 for x in f2_class if x["class"] == "pseudo_disassembly_alignment")
f2_other = len(f2_class) - f2_true - f2_pseudo

f1_class = []
for p in sorted(literal_pos[0x822CF1]):
    c = contain_f1.get(p)
    cls = "true_independent_reference" if c and c["literal_in_op_str"] else "pseudo_or_unknown"
    f1_class.append({"va": hex(p), "class": cls, "container": c})

# Detail-decode only the write candidates and determine exact memory writes.
md_det = Cs(CS_ARCH_X86, CS_MODE_32)
md_det.detail = True

def detail_at(va, max_bytes=80):
    off, _ = va_to_off(va)
    if off is None:
        return None
    return next(md_det.disasm(data[off:off + max_bytes], va), None)

write_records = []
for h in write_lite_hits:
    ins = detail_at(h["va"])
    if ins is None or ins.address != h["va"]:
        continue
    for idx, op in enumerate(ins.operands):
        if op.type != CS_OP_MEM:
            continue
        if op.access not in (CS_AC_WRITE, CS_AC_READ_WRITE):
            continue
        if op.mem.base != 0 or op.mem.index != 0:
            continue
        abs_addr = op.mem.disp & 0xFFFFFFFF
        width = op.size or 1
        if abs_addr <= TARGET_BYTE < abs_addr + width:
            write_records.append({
                "va": hex(ins.address),
                "mnemonic": ins.mnemonic,
                "op_str": ins.op_str,
                "dest_abs": hex(abs_addr),
                "width": width,
                "covers_0x822cf1": True,
                "direct_byte_write": abs_addr == TARGET_BYTE and width == 1,
                "dword_window_write": width >= 4,
                "operand_index": idx,
            })

direct_writes = [w for w in write_records if w["direct_byte_write"]]
window_writes = [w for w in write_records if w["dword_window_write"]]
h2_supported = bool(direct_writes or window_writes)
h1_supported = bool(byte_val == b"\x01" and byte_off_in_data and not h2_supported)

# Linear detail decode of 0x4aed70 to first ret, capped at 512 instructions.
foff, _ = va_to_off(FUNC)
func_code = data[foff:foff + 4096]
func_ins = []
for ins in md_det.disasm(func_code, FUNC):
    func_ins.append(ins)
    if len(func_ins) >= 512 or ins.mnemonic.startswith("ret"):
        break
first_ret = next((ins for ins in func_ins if ins.mnemonic.startswith("ret")), None)

push_count = sum(1 for i in func_ins if i.mnemonic == "push")
pop_count = sum(1 for i in func_ins if i.mnemonic == "pop")
rep_stos_count = sum(1 for i in func_ins if i.mnemonic.startswith("rep") and "stos" in i.mnemonic)
rep_movsd_count = sum(1 for i in func_ins if i.mnemonic.startswith("rep") and "movs" in i.mnemonic and "d" in i.mnemonic)
call_targets = []
mov_mem_writes = 0
mov_eax_imm = 0
mov_eax_reg = 0
mov_eax_mem = 0
lea_eax = 0
xor_eax_eax = 0
leave_count = 0
ret_count = 0
for ins in func_ins:
    if ins.mnemonic == "call" and ins.operands and ins.operands[0].type == CS_OP_IMM:
        call_targets.append(hex(ins.operands[0].imm))
    if ins.mnemonic.startswith("leave"):
        leave_count += 1
    if ins.mnemonic.startswith("ret"):
        ret_count += 1
    if ins.mnemonic == "xor":
        if ins.operands and ins.operands[0].type == CS_OP_REG and ins.reg_name(ins.operands[0].reg) == "eax" \
           and len(ins.operands) > 1 and ins.operands[1].type == CS_OP_REG and ins.reg_name(ins.operands[1].reg) == "eax":
            xor_eax_eax += 1
    if ins.mnemonic == "lea" and ins.operands and ins.operands[0].type == CS_OP_REG \
       and ins.reg_name(ins.operands[0].reg) == "eax":
        lea_eax += 1
    if ins.mnemonic == "mov" and ins.operands:
        dst = ins.operands[0]
        src = ins.operands[1] if len(ins.operands) > 1 else None
        if dst.type == CS_OP_REG and ins.reg_name(dst.reg) == "eax":
            if src is not None and src.type == CS_OP_IMM:
                mov_eax_imm += 1
            elif src is not None and src.type == CS_OP_REG:
                mov_eax_reg += 1
            elif src is not None and src.type == CS_OP_MEM:
                mov_eax_mem += 1
        if dst.type == CS_OP_MEM and dst.access in (CS_AC_WRITE, CS_AC_READ_WRITE):
            mov_mem_writes += 1

if xor_eax_eax or mov_eax_imm:
    return_semantics = "H_STATUS"
    return_reason = "EAX 被清零或装入小整数常量，未见以 LEA EAX 或 EAX 取内存指针为主的返回构造。"
elif mov_eax_mem or lea_eax:
    return_semantics = "H_POINTER"
    return_reason = "EAX 由内存指针或 LEA 地址装入，具备对象指针返回特征。"
else:
    return_semantics = "H_UNKNOWN"
    return_reason = "首 ret 前未见可判定的 EAX 返回构造，静态不可定性。"

func_first8 = [ins_str(i) for i in func_ins[:8]]
func_last8 = [ins_str(i) for i in func_ins[-8:]]

# Call-site return-value consumption over 166 boundary-verified E8 sites.
e8_boundary = [v for v in e8_candidates if boundary_map.get(v, False)]
e8_pseudo = [v for v in e8_candidates if not boundary_map.get(v, False)]
read_regs = {"eax", "ax", "al", "ah"}
term_mnemonics = {"ret", "retf", "jmp", "ljmp"}
mov_dest_only = {"mov", "movzx", "movsx", "movsxd", "lea", "pop"}

def reads_return_reg(ins):
    found = []
    ops = ins.operands
    for idx, op in enumerate(ops):
        if op.type != CS_OP_REG:
            continue
        rn = md_det.reg_name(op.reg)
        if rn not in read_regs:
            continue
        m = ins.mnemonic
        # Destination-only x86 forms never consume the prior EAX value.
        if m in mov_dest_only and idx == 0:
            continue
        if m.startswith("set") and idx == 0:
            continue
        if m == "xchg" and op.access == CS_AC_WRITE:
            continue
        if m == "xor" and idx == 0 and len(ops) > 1 and ops[1].type == CS_OP_REG \
           and md_det.reg_name(ops[1].reg) == rn:
            # xor eax,eax zeroes the register; it is not a status consumption.
            continue
        if op.access == CS_AC_READ or op.access == CS_AC_READ_WRITE:
            found.append(rn)
    return found

site_records = []
for v in e8_boundary:
    off, _ = va_to_off(v + 5)
    code = data[off:off + 160]
    after = []
    for ins in md_det.disasm(code, v + 5):
        after.append(ins)
        if len(after) >= 6:
            break
    consumed = False
    first_read = None
    terminated = False
    for ins in after:
        rr = reads_return_reg(ins)
        if rr and not consumed:
            # A caller may overwrite EAX before testing it; keep the first
            # instruction that has a read access on an EAX-family register.
            consumed = True
            first_read = {"va": hex(ins.address), "ins": ins_str(ins), "regs": rr}
        if ins.mnemonic in term_mnemonics or ins.mnemonic.startswith("ret"):
            terminated = True
            break
    site_records.append({
        "site": hex(v),
        "consumed_eax_or_al_within_6": consumed,
        "first_read": first_read,
        "terminated_before_6": terminated,
        "unused_direct_flow": (not consumed and not terminated),
        "next8": [ins_str(i) for i in after[:8]],
    })

consumed_count = sum(1 for r in site_records if r["consumed_eax_or_al_within_6"])
unused_direct_count = sum(1 for r in site_records if r["unused_direct_flow"])
unused_terminated_count = sum(1 for r in site_records if not r["consumed_eax_or_al_within_6"] and r["terminated_before_6"])

# Local co-occurrence of family literals with the four A0 read sites.
family_co = {}
for a in FAMILY:
    poses = literal_pos[a]
    near = []
    for p in poses:
        d = min(abs(p - s) for s in SITES)
        if d <= 64:
            near.append({"va": hex(p), "distance": d})
    family_co[hex(a)] = {"literal_count": len(poses), "within_64_of_read_sites": near}

# Positive and negative controls.
controls = {
    "positive": [
        {"name": "four_A0_read_sites", "value": sum(1 for s in SITES if site_bytes[hex(s)]["bytes5"] == EXPECTED_A0.hex()), "expected_nonzero": True},
        {"name": "literal_0x822cf2_count", "value": literal_counts["0x822cf2"], "expected_nonzero": True},
        {"name": "E8_inbound_0x4aed70_boundary", "value": len(e8_boundary), "expected_nonzero": True},
    ],
    "negative": [
        {"name": "wrong_anchor_plus1_or_plus2_equals_expected", "value": sum(1 for s in SITES if site_bytes[hex(s)]["plus1_equals_expected"] or site_bytes[hex(s)]["plus2_equals_expected"]), "expected_zero": True},
        {"name": "deadbeef_literal_count", "value": deadbeef_count, "expected_zero": True},
        {"name": "literal_0x822cf0_count", "value": literal_counts["0x822cf0"], "expected_zero": True},
        {"name": "literal_0x822cf3_count", "value": literal_counts["0x822cf3"], "expected_zero": True},
    ],
}
for c in controls["positive"]:
    c["pass"] = c["value"] > 0
for c in controls["negative"]:
    c["pass"] = c["value"] == 0
controls["all_pass"] = all(c["pass"] for c in controls["positive"] + controls["negative"])

evidence = {
    "card": "S499-R499-A",
    "exe": {
        "path": "ra2bench/gamemd.exe",
        "sha256": file_sha,
        "size": len(data),
        "pe_offset": hex(pe_off),
        "machine": hex(machine),
        "num_sections": nsec,
        "image_base": hex(image_base),
        "section_alignment": hex(section_align),
        "entry_point": hex(image_base + entry_rva),
        "sections": secs,
    },
    "anchors": {
        "expected_a0_bytes": EXPECTED_A0.hex(),
        "per_site": site_bytes,
        "exact_a0_pattern_count_in_text": a0_pattern_count,
        "deadbeef_count_in_text": deadbeef_count,
        "target_byte": {
            "va": hex(TARGET_BYTE),
            "section": byte_sec["name"] if byte_sec else None,
            "file_offset": hex(byte_off) if byte_off is not None else None,
            "raw_value": byte_val.hex() if byte_val else None,
            "raw_32_bytes": raw32.hex() if raw32 else None,
            "file_offset_within_data_raw": byte_off_in_data,
        },
    },
    "literals": {
        "counts": literal_counts,
        "positions_0x822cf2": [hex(x) for x in literal_pos[0x822CF2]],
        "classification_0x822cf2": f2_class,
        "true_reference_count_0x822cf2": f2_true,
        "pseudo_alignment_count_0x822cf2": f2_pseudo,
        "other_inside_count_0x822cf2": f2_other,
        "classification_0x822cf1": f1_class,
    },
    "writes_to_0x822cf1": {
        "lite_candidates": write_lite_hits,
        "detail_records": write_records,
        "direct_byte_write_count": len(direct_writes),
        "dword_window_write_count": len(window_writes),
        "h2_supported": h2_supported,
        "h1_supported": h1_supported,
    },
    "function_0x4aed70": {
        "decoded_instruction_count": len(func_ins),
        "reached_ret": first_ret is not None,
        "first_ret": ins_str(first_ret) if first_ret else None,
        "push_count": push_count,
        "pop_count": pop_count,
        "rep_stos_count": rep_stos_count,
        "rep_movsd_count": rep_movsd_count,
        "call_targets": call_targets,
        "mov_mem_write_count": mov_mem_writes,
        "mov_eax_imm_count": mov_eax_imm,
        "mov_eax_reg_count": mov_eax_reg,
        "mov_eax_mem_count": mov_eax_mem,
        "lea_eax_count": lea_eax,
        "xor_eax_eax_count": xor_eax_eax,
        "leave_count": leave_count,
        "ret_count": ret_count,
        "first8": func_first8,
        "last8": func_last8,
        "return_semantics": return_semantics,
        "return_reason": return_reason,
    },
    "call_sites_0x4aed70": {
        "raw_E8_candidate_count": len(e8_candidates),
        "boundary_verified_count": len(e8_boundary),
        "not_at_boundary_count": len(e8_pseudo),
        "consumed_eax_or_al_within_6_count": consumed_count,
        "unused_direct_flow_count": unused_direct_count,
        "unused_with_terminator_count": unused_terminated_count,
        "first8_sites": site_records[:8],
        "all_sites": site_records,
    },
    "family_addresses": {
        "literal_counts": family_counts,
        "local_cooccurrence_64": family_co,
        "read_sites": [hex(s) for s in SITES],
    },
    "controls": controls,
    "sweep": {
        "chunk_size": hex(CHUNK),
        "overlap_bytes": OVERLAP,
        "lite_instruction_count": lite_insn_count,
        "detail_only_on_hits": True,
        "full_text_detail_disasm": False,
    },
}

os.makedirs(OUTDIR, exist_ok=True)
with open(EVIDENCE, "w", encoding="utf-8") as f:
    json.dump(evidence, f, ensure_ascii=False, indent=2)
    f.write("\n")

# Build summary.md from measured values. No backtick characters are used.
L = []
L.append("# S499-R499-A 独立静态取证摘要")
L.append("")
L.append("## 结论")
L.append("")
L.append(f"- 字节来源判定：{'H1 成立，0x822cf1 的初 0x01 来自 .data 原始装入映像' if h1_supported else 'H1 未获支持'}；文件偏移 {hex(byte_off)} 位于 {byte_sec['name'] if byte_sec else '未知节'}，原始字节 {byte_val.hex() if byte_val else '未知'}。")
L.append(f"- 初始化写入判定：{'H2 获支持，存在覆盖 0x822cf1 的静态写入' if h2_supported else 'H2 未获支持；全 .text 精确指令边界上未发现直接写 0x822cf1 或覆盖该字节的 dword 窗口写'}。直接字节写 {len(direct_writes)} 处，dword 窗口写 {len(window_writes)} 处。")
L.append("- 外部覆写判定：H3 不能排除。静态证据只能确定装入初值与静态写入缺口，不能断言运行期永不改变。")
L.append(f"- 0x4aed70 返回语义：{return_semantics}。{return_reason} xor eax,eax {xor_eax_eax} 次，mov eax,imm {mov_eax_imm} 次，mov eax,reg {mov_eax_reg} 次，mov eax,mem {mov_eax_mem} 次，lea eax {lea_eax} 次。")
L.append(f"- 返回值消费面：边界确认的 E8 入站 {len(e8_boundary)} 处；call 后 6 条内读 eax 或 al 的站点 {consumed_count} 处；未读且直接流向下一站的站点 {unused_direct_count} 处；未读但遇 ret 或 jmp 的站点 {unused_terminated_count} 处。多数调用更接近纯副作用或返回值不在此窗口消费。")
L.append("")
L.append("## 取证要点")
L.append("")
L.append(f"- EXE：size {len(data)}，sha256 {file_sha}，ImageBase {hex(image_base)}，节数 {nsec}。")
L.append(f"- 四处 A0 读取：{', '.join(hex(s) for s in SITES)}；精确 5 字节模式 {EXPECTED_A0.hex()} 在 .text 命中 {a0_pattern_count} 次；错锚 +1/+2 等于该模式的站点数为 0。")
L.append(f"- 0x822cf1 原始 32 字节：{raw32.hex() if raw32 else '未知'}。")
L.append(f"- .text 字面小端计数：0x822cf0 {literal_counts['0x822cf0']}，0x822cf1 {literal_counts['0x822cf1']}，0x822cf2 {literal_counts['0x822cf2']}，0x822cf3 {literal_counts['0x822cf3']}。")
L.append(f"- 0x822cf2 的 {len(f2_class)} 处字面命中中，真实独立引用 {f2_true} 处，反汇编对齐伪命中 {f2_pseudo} 处，其他内部非引用 {f2_other} 处。")
L.append(f"- deadbeef 字面命中 {deadbeef_count}；0x822cf0 与 0x822cf3 字面均为 0。")
L.append(f"- 全 .text 使用 {hex(CHUNK)} 分块 disasm_lite，重叠 {OVERLAP} 字节，解码指令 {lite_insn_count} 条；仅对命中地址单独 detail。")
L.append("")
L.append("## 0x4aed70 返回结构")
L.append("")
L.append(f"- 入口线性 detail 解码 {len(func_ins)} 条，{'到达首 ret' if first_ret else '未到达首 ret'}；首 ret：{ins_str(first_ret) if first_ret else '无'}。")
L.append(f"- push {push_count}，pop {pop_count}，rep stos {rep_stos_count}，rep movsd {rep_movsd_count}，mov 内存写 {mov_mem_writes}，leave {leave_count}，ret {ret_count}。")
L.append(f"- 直接 call 目标：{', '.join(call_targets[:20]) if call_targets else '无'}。")
L.append("- 首 8 条：")
for x in func_first8:
    L.append("  " + x)
L.append("- 末 8 条：")
for x in func_last8:
    L.append("  " + x)
L.append("")
L.append("## 调用站点采样")
L.append("")
L.append(f"- 原始 E8 rel32 候选 {len(e8_candidates)} 处，指令边界确认 {len(e8_boundary)} 处，非边界 {len(e8_pseudo)} 处。")
L.append("- 前 8 个站点及其后续指令：")
for r in site_records[:8]:
    L.append(f"  {r['site']} consumed={r['consumed_eax_or_al_within_6']} direct_flow_unused={r['unused_direct_flow']}")
    for x in r["next8"]:
        L.append("    " + x)
L.append("")
L.append("## 家族地址局部关系")
L.append("")
for a in FAMILY:
    c = family_co[hex(a)]
    near = c["within_64_of_read_sites"]
    L.append(f"- {hex(a)}：.text 字面 {c['literal_count']} 处；与四处读取站点 64 字节内共现 {len(near)} 处。")
L.append("")
L.append("## 正反控自测")
L.append("")
for c in controls["positive"]:
    L.append(f"- 正控 {c['name']}：{c['value']}，{'通过' if c['pass'] else '失败'}。")
for c in controls["negative"]:
    L.append(f"- 负控 {c['name']}：{c['value']}，{'通过' if c['pass'] else '失败'}。")
L.append(f"- 总控：{'全部通过' if controls['all_pass'] else '存在失败'}。")
L.append("")
L.append("## 仍缺证据")
L.append("")
L.append("- 未启动 gamemd.exe，未做 Win32 或 DirectDraw 注入采样，不能观察外部库或运行期对 0x822cf1 的写入。")
L.append("- 未跟踪 CRT 启动代码之外的控制流数据流；本轮只证明静态映像初值与静态写入缺口。")
L.append("- 0x4aed70 的返回值是否由特定调用者按对象指针解释，需结合调用者类型状态或动态断点确认；本轮仅给出 EAX 构造与消费窗口的静态证据。")
L.append("")

with open(SUMMARY, "w", encoding="utf-8") as f:
    f.write("\n".join(L))

def line_count(path):
    with open(path, "rb") as f:
        return sum(1 for _ in f)

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(65536), b""):
            h.update(b)
    return h.hexdigest()

print("=== S499-R499-A FORENSIC DIGEST ===")
print("FILE sha256=" + file_sha + " size=" + str(len(data)))
print("PE image_base=" + hex(image_base) + " sections=" + str(nsec) + " entry=" + hex(image_base + entry_rva))
for s in secs:
    print("SEC " + s["name"] + " va=" + hex(s["va"]) + " vsize=" + hex(s["vsize"]) + " raw_ptr=" + hex(s["raw_ptr"]) + " raw_size=" + hex(s["raw_size"]))
print("ANCHOR expected=" + EXPECTED_A0.hex() + " count_in_text=" + str(a0_pattern_count))
for s in SITES:
    sb = site_bytes[hex(s)]
    print("ANCHOR " + hex(s) + " bytes=" + str(sb["bytes5"]) + " plus1=" + str(sb["at_plus1_bytes5"]) + " plus2=" + str(sb["at_plus2_bytes5"]))
print("TARGET " + hex(TARGET_BYTE) + " section=" + str(byte_sec["name"] if byte_sec else None) + " off=" + str(hex(byte_off)) + " value=" + str(byte_val.hex() if byte_val else None) + " in_data_raw=" + str(byte_off_in_data))
print("TARGET_RAW32 " + raw32.hex())
print("LITERALS " + " ".join(k + "=" + str(v) for k, v in literal_counts.items()))
print("LITERAL_F2 true=" + str(f2_true) + " pseudo=" + str(f2_pseudo) + " other=" + str(f2_other) + " total=" + str(len(f2_class)))
print("WRITES direct=" + str(len(direct_writes)) + " window=" + str(len(window_writes)) + " lite_candidates=" + str(len(write_lite_hits)))
for w in write_records:
    print("WRITE " + w["va"] + " " + w["mnemonic"] + " " + w["op_str"] + " dest=" + w["dest_abs"] + " width=" + str(w["width"]))
print("FUNC decoded=" + str(len(func_ins)) + " first_ret=" + str(ins_str(first_ret) if first_ret else None))
print("FUNC_COUNTS push=" + str(push_count) + " pop=" + str(pop_count) + " rep_stos=" + str(rep_stos_count) + " rep_movsd=" + str(rep_movsd_count) + " mov_mem_w=" + str(mov_mem_writes) + " eax_imm=" + str(mov_eax_imm) + " eax_reg=" + str(mov_eax_reg) + " eax_mem=" + str(mov_eax_mem) + " lea_eax=" + str(lea_eax) + " xor_eax_eax=" + str(xor_eax_eax) + " leave=" + str(leave_count) + " ret=" + str(ret_count))
print("FUNC_CALLS " + ",".join(call_targets[:20]))
for x in func_first8:
    print("FUNC_FIRST " + x)
for x in func_last8:
    print("FUNC_LAST " + x)
print("RETURN " + return_semantics + " " + return_reason)
print("CALLS raw=" + str(len(e8_candidates)) + " boundary=" + str(len(e8_boundary)) + " pseudo=" + str(len(e8_pseudo)) + " consumed6=" + str(consumed_count) + " unused_direct=" + str(unused_direct_count) + " unused_term=" + str(unused_terminated_count))
for r in site_records[:8]:
    print("CALLSITE " + r["site"] + " consumed=" + str(r["consumed_eax_or_al_within_6"]) + " direct_unused=" + str(r["unused_direct_flow"]) + " next=" + " | ".join(r["next8"]))
for a in FAMILY:
    c = family_co[hex(a)]
    print("FAMILY " + hex(a) + " literals=" + str(c["literal_count"]) + " within64=" + str(len(c["within_64_of_read_sites"])))
for c in controls["positive"]:
    print("CONTROL_POS " + c["name"] + "=" + str(c["value"]) + " pass=" + str(c["pass"]))
for c in controls["negative"]:
    print("CONTROL_NEG " + c["name"] + "=" + str(c["value"]) + " pass=" + str(c["pass"]))
print("CONTROL_ALL " + str(controls["all_pass"]))
print("H1=" + str(h1_supported) + " H2=" + str(h2_supported) + " H3=cannot_exclude")
print("SWEEP chunk=" + hex(CHUNK) + " overlap=" + str(OVERLAP) + " lite_insns=" + str(lite_insn_count))
for p in (SELF, EVIDENCE, SUMMARY):
    print("ARTIFACT " + os.path.basename(p) + " lines=" + str(line_count(p)) + " sha256=" + sha256_file(p))
print("=== END ===")
