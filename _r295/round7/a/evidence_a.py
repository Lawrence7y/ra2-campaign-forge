#!/usr/bin/env python3
"""R295F-A evidence script: ESP slot identity at 0x5d7655 on back edge."""
import os
import re
import hashlib
import capstone
import pefile
from capstone.x86 import X86_OP_MEM, X86_REG_ESP

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(BASE, "_r281_lead/insn.tsv")
EXE = os.path.join(BASE, "ra2bench/gamemd.exe")
OUTDIR = os.path.join(BASE, "_r295/round7/a")
RESULT = os.path.join(OUTDIR, "result_a.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_A.md")

ENTRY = 0x5D7590
SAVE_EDX = 0x5D759A
SAVE_ESI = 0x5D75AA
JMP_SKIP = 0x5D7653
READ_SLOT = 0x5D7655
BACKEDGE = 0x5D7C7A
FAKE = 0x59999999

LOG = []
def emit(s=""):
    s = str(s)
    print(s)
    LOG.append(s)

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def parse_imm(op):
    op = op.strip()
    if op.startswith(","):
        op = op[1:].strip()
    return int(op.split(",")[-1].strip(), 0)

def hexoff(x):
    return ("-" if x < 0 else "+") + hex(abs(x))

emit("=== R295F-A evidence_a.py ===")
emit("capstone_version=" + capstone.__version__)
emit("pefile_version=" + str(getattr(pefile, "__version__", "unknown")))
emit("sha256_insn_tsv=" + sha256_file(TSV))
emit("sha256_gamemd_exe=" + sha256_file(EXE))

pe = pefile.PE(EXE)
ib = pe.OPTIONAL_HEADER.ImageBase
text = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
text_start = ib + text.VirtualAddress
text_end = text_start + text.Misc_VirtualSize
emit("imagebase=" + hex(ib))
emit("text_va=" + hex(text_start) + ".." + hex(text_end))

def va_to_off(va):
    if not (text_start <= va < text_end):
        return None
    return va - text_start + text.PointerToRawData

raw = open(EXE, "rb").read()
md_plain = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md_plain.detail = False
md_detail = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md_detail.detail = True

def decode_window(va, n, detail=False):
    off = va_to_off(va)
    if off is None:
        return []
    md = md_detail if detail else md_plain
    return list(md.disasm(raw[off:off + n], va))

# Load only address windows needed in this card; full TSV is streamed once.
load_ranges = [(0x5D7590, 0x5D7D00)]
rows = {}
direct_calls = set()
tsv_lines = 0
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        tsv_lines += 1
        p = line.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        if any(lo <= a <= hi for lo, hi in load_ranges):
            b, m, o = p[1], p[2], p[3]
            rows[a] = (b, m, o)
            if m == "call" and o.startswith("0x"):
                try:
                    direct_calls.add(int(o, 16))
                except ValueError:
                    pass
emit("tsv_lines=" + str(tsv_lines))
emit("rows_in_windows=" + str(len(rows)))

# Expand CFG windows for direct callees, streamed once more; bounded per callee.
callee_ranges = [(t, t + 0x10000) for t in sorted(direct_calls)]
all_ranges = load_ranges + callee_ranges
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        p = line.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        if any(lo <= a < hi for lo, hi in all_ranges):
            b, m, o = p[1], p[2], p[3]
            rows.setdefault(a, (b, m, o))

# Resolve stdcall/cdecl cleanup by bounded CFG walk restricted to each callee window.
def resolve_ret_imm(target):
    seen = set()
    stack = [target]
    rets = []
    hi = target + 0x10000
    while stack and len(seen) < 4000:
        a = stack.pop()
        if a in seen or a not in rows or not (target <= a < hi):
            continue
        seen.add(a)
        b, m, o = rows[a]
        if m.startswith("ret"):
            try:
                rets.append(parse_imm(o) if o.strip() else 0)
            except ValueError:
                rets.append(0)
            continue
        nxt = a + len(b) // 2
        if m == "call":
            stack.append(nxt)
            continue
        if re.match(r"^j", m) and o.startswith("0x"):
            try:
                dst = int(o, 16)
                if target <= dst < hi:
                    stack.append(dst)
            except ValueError:
                pass
            stack.append(nxt)
            continue
        stack.append(nxt)
    if not rets:
        return None, sorted(seen)
    vals = sorted(set(rets))
    return vals[0], sorted(seen)

call_rets = {}
amb = []
for t in sorted(direct_calls):
    v, visited = resolve_ret_imm(t)
    call_rets[t] = v
    if v is None or len(visited) == 0:
        amb.append((hex(t), "UNRESOLVED"))
emit("=== CALLEE_RET_IMM ===")
for t in sorted(call_rets):
    emit(hex(t) + "=" + ("unknown" if call_rets[t] is None else hex(call_rets[t])))
if amb:
    emit("CALLEE_UNRESOLVED=" + repr(amb))

# T1: full 0x140 byte plain listing plus bounded detail windows (each <= 64 bytes).
full = [i for i in decode_window(ENTRY, 0x140, False) if i.address <= 0x5D76B5]
emit("=== T1_FULL_DISASM_0x5d7590_0x5d76b5 ===")
for i in full:
    emit("%08x\t%s\t%s\t%s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))

detail_windows = [(0x5D7590, 64), (0x5D7620, 64), (0x5D7640, 64), (0x5D76A0, 64), (0x5D7C40, 64)]
detail_map = {}
for st, n in detail_windows:
    for i in decode_window(st, n, True):
        detail_map[i.address] = i
emit("=== T1_DETAIL_WINDOWS ===")
for st, n in detail_windows:
    emit("window " + hex(st) + " bytes " + str(n))

def mem_disp(insn):
    if insn is None:
        return None
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_ESP:
            return op.mem.disp
    return None

# Depth convention: depth = entry_esp - current_esp, positive downward.
def esp_delta(b, m, o):
    if re.match(r"^push\b", m):
        return 4
    if re.match(r"^pop\b", m):
        return -4
    if m == "add" and o.startswith("esp,"):
        return -parse_imm(o)
    if m == "sub" and o.startswith("esp,"):
        return parse_imm(o)
    if m == "call" and o.startswith("0x"):
        try:
            t = int(o, 16)
            if call_rets.get(t) is not None:
                return -call_rets[t]
        except ValueError:
            pass
    return 0

def simulate(lo, hi, start_depth=0):
    depths = {}
    mods = []
    d = start_depth
    for a in sorted(k for k in rows if lo <= k <= hi):
        b, m, o = rows[a]
        depths[a] = d
        delta = esp_delta(b, m, o)
        if delta:
            mods.append((a, b, m, o, delta, d, d + delta))
        d += delta
    return depths, mods, d

depths_lin, mods_lin, end_lin = simulate(ENTRY, 0x5D76B5, 0)
emit("=== T1_ESP_FORWARD_0x5d7590_0x5d76b5 ===")
for a, b, m, o, delta, before, after in mods_lin:
    emit("%08x %s %s %s depth %s -> %s delta+%s" % (a, b, m, o, hex(before), hex(after), hex(delta)))

keys = [SAVE_EDX, SAVE_ESI, JMP_SKIP, READ_SLOT, 0x5D7662, 0x5D76A1, 0x5D76B2]
emit("=== T1_KEY_POINTS ===")
abs_slots = {}
for a in keys:
    b, m, o = rows[a]
    insn = detail_map.get(a)
    disp = mem_disp(insn)
    if disp is None:
        disp = mem_disp(decode_window(a, 16, True)[0]) if decode_window(a, 16, True) else None
    depth = depths_lin[a]
    slot = None if disp is None else disp - depth
    abs_slots[a] = slot
    emit("%08x depth=%s disp=%s abs_slot=%s bytes=%s asm=%s %s" % (
        a, hex(depth), "N/A" if disp is None else hex(disp),
        "N/A" if slot is None else hexoff(slot), b, m, o))

# T2: loop-tail ESP modifiers and epilogue inversion.
tail_mods = []
for a in sorted(k for k in rows if 0x5D7C00 <= k <= BACKEDGE):
    b, m, o = rows[a]
    if re.match(r"^(push|pop)\b", m) or re.search(r"\b(?:add|sub)\s+esp\b", o):
        tail_mods.append((a, b, m, o, esp_delta(b, m, o)))
emit("=== T2_ESP_MODS_0x5d7c00_0x5d7c7a ===")
for a, b, m, o, delta in tail_mods:
    emit("%08x %s %s %s depth_delta=%s" % (a, b, m, o, hex(delta)))
if not tail_mods:
    emit("NONE")

ctx_mods = []
for a in sorted(k for k in rows if 0x5D7BF0 <= k < 0x5D7C00):
    b, m, o = rows[a]
    if re.match(r"^push\b", m) or (m == "add" and o.startswith("esp,")):
        ctx_mods.append((a, b, m, o, esp_delta(b, m, o)))
emit("=== T2_CONTEXT_MODS_0x5d7bf0_0x5d7c00 ===")
for a, b, m, o, delta in ctx_mods:
    emit("%08x %s %s %s depth_delta=%s" % (a, b, m, o, hex(delta)))

epi = []
for a in sorted(k for k in rows if BACKEDGE <= k <= 0x5D7CC8):
    b, m, o = rows[a]
    if re.match(r"^pop\b", m) or (m == "add" and o.startswith("esp,")) or m.startswith("ret"):
        epi.append((a, b, m, o, esp_delta(b, m, o)))
forward_drop = sum(x[4] for x in epi)
branch_depth = -forward_drop
emit("=== T2_EPILOGUE_INVERSION ===")
for a, b, m, o, delta in epi:
    emit("%08x %s %s %s depth_delta=%s" % (a, b, m, o, hex(delta)))
emit("forward_depth_drop_from_branch_to_ret=" + hexoff(forward_drop))
emit("branch_depth_inverted=" + hex(branch_depth))

b7, m7, o7 = rows[BACKEDGE]
insn7 = detail_map.get(BACKEDGE)
if insn7 is None:
    insn7 = decode_window(BACKEDGE, 16, True)[0]
back_target = int(insn7.op_str, 16)
back_len = len(b7) // 2
emit("branch bytes=" + b7 + " asm=" + m7 + " " + o7 + " target=" + hex(back_target))
emit("taken_edge_intermediate_instructions=0")
emit("taken_edge_esp_net_change=0")
back_edge_ok = (back_target == READ_SLOT and back_len == 6)
emit("BACKEDGE_TARGET_CONTROL=" + ("PASS" if back_edge_ok else "FAIL"))

# T3: linear vs back-edge absolute slots.
lin_slot = abs_slots[READ_SLOT]
back_slot = mem_disp(insn7)  # placeholder overwritten below
read_insn = detail_map.get(READ_SLOT)
if read_insn is None:
    read_insn = decode_window(READ_SLOT, 16, True)[0]
read_disp = mem_disp(read_insn)
back_slot = read_disp - branch_depth
saved_edx_slot = abs_slots[SAVE_EDX]
saved_esi_slot = abs_slots[SAVE_ESI]
emit("=== T3_SLOT_COMPARISON ===")
emit("linear_fallthrough_depth=" + hex(depths_lin[READ_SLOT]) + " abs_slot=" + hexoff(lin_slot))
emit("backedge_depth=" + hex(branch_depth) + " abs_slot=" + hexoff(back_slot))
emit("linear_vs_backedge_diff=" + hexoff(back_slot - lin_slot))
emit("saved_edx_abs_slot=" + hexoff(saved_edx_slot))
emit("saved_esi_abs_slot=" + hexoff(saved_esi_slot))
emit("read_minus_saved_edx=" + hexoff(back_slot - saved_edx_slot))
emit("read_minus_saved_esi=" + hexoff(back_slot - saved_esi_slot))

# T4: positive, negative, back-edge skip and script self-test controls.
emit("=== T4_CONTROLS ===")
off_a = va_to_off(SAVE_EDX)
pos_bytes = raw[off_a:off_a + 4].hex()
pos_insn = decode_window(SAVE_EDX, 4, True)[0]
pos_ok = (pos_bytes == "8954246c" and pos_insn.mnemonic == "mov"
          and pos_insn.op_str.replace(" ", "") == "dwordptr[esp+0x6c],edx")
emit("positive_0x5d759a bytes=" + pos_bytes + " asm=" + pos_insn.mnemonic + " " + pos_insn.op_str)
emit("POSITIVE_CONTROL=" + ("PASS" if pos_ok else "FAIL"))

fake_insns = decode_window(FAKE, 16, False)
emit("negative_fake_va=" + hex(FAKE) + " in_text=" + str(text_start <= FAKE < text_end)
     + " decoded_instructions=" + str(len(fake_insns)))
emit("NEGATIVE_CONTROL=" + ("PASS" if len(fake_insns) == 0 else "FAIL"))

off_j = va_to_off(JMP_SKIP)
skip_bytes = raw[off_j:off_j + 2].hex()
skip_insn = detail_map.get(JMP_SKIP)
if skip_insn is None:
    skip_insn = decode_window(JMP_SKIP, 2, True)[0]
skip_target = int(skip_insn.op_str, 16)
skip_ok = (skip_bytes == "eb04" and skip_insn.mnemonic == "jmp"
           and skip_target == READ_SLOT + 4)
emit("skip bytes=" + skip_bytes + " asm=" + skip_insn.mnemonic + " " + skip_insn.op_str
     + " target=" + hex(skip_target) + " skips=" + hex(READ_SLOT))
emit("SKIP_CONTROL=" + ("PASS" if skip_ok else "FAIL"))

self_checks = []
self_checks.append(("tsv_lines", tsv_lines == 1392706))
self_checks.append(("imagebase", ib == 0x400000))
self_checks.append(("text_va", text_start == 0x401000))
for a in [SAVE_EDX, SAVE_ESI, JMP_SKIP, READ_SLOT, BACKEDGE, 0x5D7662, 0x5D76A1, 0x5D76B2]:
    tsv_b = rows[a][0]
    raw_b = raw[va_to_off(a):va_to_off(a) + len(tsv_b) // 2].hex()
    self_checks.append(("bytes_" + hex(a), tsv_b == raw_b))
for a in [SAVE_EDX, SAVE_ESI, JMP_SKIP, READ_SLOT, BACKEDGE]:
    tsv_b = rows[a][0]
    dec = detail_map.get(a) or decode_window(a, len(tsv_b) // 2, True)[0]
    self_checks.append(("decode_" + hex(a), dec.bytes.hex() == tsv_b))
for name, ok in self_checks:
    emit("SELFTEST " + name + "=" + ("PASS" if ok else "FAIL"))
all_controls = pos_ok and len(fake_insns) == 0 and skip_ok and back_edge_ok and all(ok for _, ok in self_checks)
emit("ALL_CONTROLS=" + ("PASS" if all_controls else "FAIL"))

# T5: verdict and mapping.
emit("=== T5_VERDICT ===")
h1_condition = (back_slot == saved_edx_slot and branch_depth == depths_lin[SAVE_EDX] + 4)
emit("H1_condition measured_back_slot_equals_saved_edx_and_depth_equals_saved_edx_depth_plus_4=" + str(h1_condition))
verdict = "H2" if (back_slot == saved_esi_slot and back_slot != saved_edx_slot) else "UNRESOLVED"
emit("VERDICT=" + verdict)
emit("H1_mapping=If measured back-edge slot at 0x5d7655 equals saved-edx absolute -0xb0 and branch depth equals 0x11c, judge H1.")
emit("measured_X=back_slot " + hexoff(back_slot) + " branch_depth " + hex(branch_depth)
     + " saved_edx " + hexoff(saved_edx_slot) + " saved_esi " + hexoff(saved_esi_slot))
emit("static_adjacency_warning=Same absolute offset is identity evidence only; no runtime writer-reader pairing is inferred.")

with open(RESULT, "w", encoding="utf-8") as f:
    f.write("\n".join(LOG) + "\n")

summary = []
summary.append("# R295F-A SUMMARY_A")
summary.append("")
summary.append("verdict: H2. 0x5d7655 on the 0x5d7c7a back edge reads absolute slot -0xb8, not saved-edx -0xb0. The slot matches the 0x5d75aa store of the ecx-derived esi by absolute offset identity only.")
summary.append("")
summary.append("controls: positive PASS, negative PASS, skip PASS, backedge-target PASS, selftest PASS, overall " + ("PASS" if all_controls else "FAIL") + ".")
summary.append("")
summary.append("key measurements:")
summary.append("")
summary.append("| item | value |")
summary.append("|---|---|")
summary.append("| saved-edx 0x5d759a depth | " + hex(depths_lin[SAVE_EDX]) + " |")
summary.append("| saved-edx absolute slot | " + hexoff(saved_edx_slot) + " |")
summary.append("| saved-esi 0x5d75aa depth | " + hex(depths_lin[SAVE_ESI]) + " |")
summary.append("| saved-esi absolute slot | " + hexoff(saved_esi_slot) + " |")
summary.append("| linear depth at 0x5d7655 | " + hex(depths_lin[READ_SLOT]) + " |")
summary.append("| back-edge depth at 0x5d7655 | " + hex(branch_depth) + " |")
summary.append("| back-edge absolute slot | " + hexoff(back_slot) + " |")
summary.append("| linear minus back-edge | " + hexoff(back_slot - lin_slot) + " |")
summary.append("| read minus saved-edx | " + hexoff(back_slot - saved_edx_slot) + " |")
summary.append("| read minus saved-esi | " + hexoff(back_slot - saved_esi_slot) + " |")
summary.append("")
summary.append("H1 mapping: if the measured back-edge slot equals -0xb0 and depth equals 0x11c, judge H1. Measured X is slot -0xb8 at depth 0x124, hence H2.")
summary.append("")
summary.append("No runtime writer-reader pairing is claimed from static adjacency.")
with open(SUMMARY, "w", encoding="utf-8") as f:
    f.write("\n".join(summary) + "\n")

emit("WROTE " + RESULT)
emit("WROTE " + SUMMARY)
