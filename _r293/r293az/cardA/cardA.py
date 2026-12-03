#!/usr/bin/env python3
# R293AZ Card A: single-pass static evidence collector (no backticks anywhere)
import os
import re
import struct
import hashlib
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import (X86_OP_MEM, X86_OP_IMM, X86_OP_REG,
                          X86_REG_EBP, X86_REG_ESP, X86_REG_EAX,
                          X86_REG_EBX, X86_REG_ECX, X86_REG_EDX,
                          X86_REG_ESI, X86_REG_EDI)

ROOT = "/home/t628/projects/ra2-campaign-forge"
GAME = ROOT + "/ra2bench/gamemd.exe"
INSN = ROOT + "/_r281_lead/insn.tsv"
OUTDIR = ROOT + "/_r293/r293az/cardA"
os.makedirs(OUTDIR, exist_ok=True)
TXT = OUTDIR + "/cardA.txt"
MD = OUTDIR + "/EVIDENCE_R293AZ.md"
SELF = os.path.abspath(__file__)

EXPECT_GAME = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_INSN = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
TBL = 0x7E1964
N_SLOTS = 55
OFFS = (0x48, 0x58, 0x60, 0x70)

L = []
def p(s=""):
    L.append(str(s))
    print(s)

def sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()

pe = pefile.PE(GAME, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
secinfo = []
for s in pe.sections:
    name = s.Name.rstrip(b"\0").decode("ascii", "replace")
    secinfo.append((name, IB + s.VirtualAddress, s.PointerToRawData,
                    s.SizeOfRawData, s.Misc_VirtualSize))
secby = {x[0]: x for x in secinfo}
text_va, text_raw, text_rsz, text_vsz = (secby[".text"][1], secby[".text"][2],
                                         secby[".text"][3], secby[".text"][4])
rdata_va, rdata_raw = secby[".rdata"][1], secby[".rdata"][2]
fh = open(GAME, "rb")
def read_off(o, n):
    fh.seek(o)
    return fh.read(n)
def off_to_va(o):
    for name, va, raw, rsz, vsz in secinfo:
        if raw <= o < raw + rsz:
            return IB + va - IB + (va - IB) + (o - raw), name
    return None, None
def off_to_va2(o):
    for name, va, raw, rsz, vsz in secinfo:
        if raw <= o < raw + rsz:
            return va + (o - raw), name
    return None, None
def va_to_off(va):
    return pe.get_offset_from_rva(va - IB)
def read_va(va, n):
    return read_off(va_to_off(va), n)
def dword_va(va):
    return struct.unpack("<I", read_va(va, 4))[0]

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

p("=== R293AZ Card A :: baseline and hashes ===")
sg = sha_file(GAME)
si = sha_file(INSN)
sc = sha_file(SELF)
p("gamemd.exe sha256=" + sg)
p("insn.tsv sha256=" + si)
p("cardA.py sha256=" + sc)
p("PE ImageBase=0x%x .text VA=0x%x off=0x%x raw=0x%x vsize=0x%x .rdata VA=0x%x off=0x%x" %
  (IB, text_va, text_raw, text_rsz, text_vsz, rdata_va, rdata_raw))
p("SECTIONS " + " | ".join("%s VA=0x%x off=0x%x raw=0x%x" % x[:4] for x in secinfo))
hash_game_ok = (sg == EXPECT_GAME)
hash_insn_ok = (si == EXPECT_INSN)
layout_ok = (IB == 0x400000 and text_va == 0x401000 and text_raw == 0x1000 and
             text_rsz == 0x3e0000 and text_vsz == 0x3df38d and
             rdata_va == 0x7e1000 and rdata_raw == 0x3e1000)
p("SELF_CHECK baseline_gamemd_sha " + ("PASS" if hash_game_ok else "FAIL"))
p("SELF_CHECK baseline_insn_sha " + ("PASS" if hash_insn_ok else "FAIL"))
p("SELF_CHECK PE_layout " + ("PASS" if layout_ok else "FAIL"))

p("")
p("=== A1 :: 55 consecutive .text pointers from table 0x7e1964 ===")
slots = []
for i in range(N_SLOTS):
    sva = TBL + 4 * i
    tgt = dword_va(sva)
    inside = text_va <= tgt < text_va + text_vsz
    slots.append((i, sva, tgt, inside))
    p("slot=%02d slotVA=0x%08x target=0x%08x inside_text=%s" %
      (i, sva, tgt, "yes" if inside else "NO"))
after = dword_va(TBL + 4 * N_SLOTS)
p("stop_slot_VA=0x%08x dword=0x%08x (must be outside .text)" %
  (TBL + 4 * N_SLOTS, after))
a1_ok = all(x[3] for x in slots) and not (text_va <= after < text_va + text_vsz)
p("A1_count=%d all_inside_text=%s stop_outside=%s" %
  (sum(1 for x in slots if x[3]), a1_ok, "yes" if not (text_va <= after < text_va + text_vsz) else "NO"))
p("SELF_CHECK A1_55_text_pointers " + ("PASS" if a1_ok else "FAIL"))

p("")
p("=== A2/A6 :: exhaustive raw scan for literal 0x7e1964 and misaligned 0x7e1965 ===")
def raw_hits(needle):
    out = []
    with open(GAME, "rb") as f:
        prev = b""
        base = 0
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            buf = prev + chunk
            st = 0
            while True:
                j = buf.find(needle, st)
                if j < 0:
                    break
                out.append(base - len(prev) + j)
                st = j + 1
            prev = buf[-32:]
            base += len(chunk)
    return out

def mem_desc(ins, op):
    m = op.mem
    def rn(r):
        return ins.reg_name(r) if r else "none"
    return "base=%s index=%s scale=%d disp=0x%x" % (rn(m.base), rn(m.index), m.scale, m.disp & 0xffffffff)

def valid_stores(hits, literal):
    found = {}
    for o in hits:
        for start in (o - 2, o - 3, o - 6):
            if start < 0:
                continue
            sva, sec = off_to_va2(start)
            if sva is None or sec != ".text":
                continue
            code = read_off(start, 16)
            if len(code) < 10:
                continue
            modrm = code[1]
            if ((modrm >> 3) & 7) != 0:
                continue
            ins = next(md.disasm(code, sva, count=1), None)
            if ins is None or ins.mnemonic != "mov" or len(ins.operands) != 2:
                continue
            op0, op1 = ins.operands
            if op0.type != X86_OP_MEM:
                continue
            role = None
            if (op1.type == X86_OP_IMM and op1.imm == literal and
                    start + ins.size == o + 4):
                role = "IMM_VALUE"
            elif (op0.mem.disp == literal and op0.mem.base == 0 and
                  op0.mem.index == 0 and start + ins.size == o + 8):
                role = "ABS_DEST"
            if role:
                m = op0.mem
                if m.base == 0 and m.index == 0:
                    dest = "ABSOLUTE_GLOBAL"
                elif m.base in (X86_REG_EBP, X86_REG_ESP):
                    dest = "STACK_RELATIVE"
                elif m.disp == 0:
                    dest = "THIS_ZERO_DISP_FIELD"
                else:
                    dest = "BASE_REGISTER_FIELD"
                found[(sva, role)] = (ins.bytes.hex(), ins.op_str, dest,
                                      mem_desc(ins, op0), modrm)
    return found

hits64 = raw_hits(struct.pack("<I", 0x7E1964))
stores = valid_stores(hits64, 0x7E1964)
p("raw_occurrences_of_64_19_e1_00=%d valid_C7_store_sites=%d" % (len(hits64), len(stores)))

wanted = set(k[0] for k in stores)
wanted.add(0x5BE0AD)
for a in range(0x5BE130, 0x5BE150):
    wanted.add(a)
insn_map = {}
calls = []
e8_targets = set()
push_ebp = []
rets = []
insn_lines = 0
with open(INSN, "rb") as f:
    for rawline in f:
        insn_lines += 1
        parts = rawline.decode("utf-8", "replace").rstrip("\r\n").split("\t")
        if len(parts) < 4:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        btxt, mnem, ops = parts[1], parts[2], "\t".join(parts[3:])
        if addr in wanted:
            insn_map[addr] = (btxt, mnem, ops)
        ml = mnem.lower()
        if ml == "call":
            pr = parse_call = None
            im = re.search(r"\[([^\]]+)\]", ops)
            if im:
                inner = im.group(1).lower()
                regs = re.findall(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b", inner)
                offs_found = re.findall(r"0x([0-9a-f]+)", inner)
                if regs and offs_found:
                    pr = (regs[0], int(offs_found[-1], 16))
            if pr is None:
                am = re.search(r"(?:0x([0-9a-f]+))\s*\(\s*(eax|ebx|ecx|edx|esi|edi|ebp|esp)\s*\)", ops, re.I)
                if am:
                    pr = (am.group(2).lower(), int(am.group(1), 16))
            if pr is not None and pr[1] in OFFS:
                calls.append((addr, pr[0], pr[1], btxt, ops))
            bs = btxt.replace(" ", "").lower()
            if bs.startswith("e8") and len(bs) >= 10:
                try:
                    disp = int.from_bytes(bytes.fromhex(bs[2:10]), "little", signed=True)
                    e8_targets.add((addr + 5 + disp) & 0xffffffff)
                except ValueError:
                    pass
        if ml == "push" and ops.strip().lower() == "ebp":
            push_ebp.append(addr)
        if ml.startswith("ret"):
            rets.append(addr)
push_ebp.sort()
rets.sort()
p("insn.tsv lines=%d push_ebp_markers=%d ret_markers=%d direct_e8_targets=%d" %
  (insn_lines, len(push_ebp), len(rets), len(e8_targets)))

def enclosing(addr):
    ps = max([a for a in push_ebp if a <= addr], default=0)
    rt = max([a for a in rets if a <= addr], default=0)
    return ps, rt

for (sva, role) in sorted(stores.keys()):
    ib, ops, dest, memd, modrm = stores[(sva, role)]
    ps, rt = enclosing(sva)
    if sva in insn_map:
        tb, tm, to = insn_map[sva]
        ts = "tsv_bytes=" + tb + " tsv_mnem=" + tm + " tsv_ops=" + to
    else:
        ts = "tsv_line=ABSENT"
    p("A2 siteVA=0x%08x role=%s bytes=%s capstone_ops=%s dest=%s modrm=0x%02x member=%s push_ebp=0x%x prev_ret=0x%x %s" %
      (sva, role, ib, ops, dest, modrm, memd, ps, rt, ts))

ctor_writes = [(sva, role, stores[(sva, role)]) for (sva, role) in stores
               if role == "IMM_VALUE" and stores[(sva, role)][2] in
               ("THIS_ZERO_DISP_FIELD", "BASE_REGISTER_FIELD")]
p("A2 constructor_style_value_writes=%d" % len(ctor_writes))

pos_ok = (0x5BE0AD, "ABS_DEST") in stores or (0x5BE0AD, "IMM_VALUE") in stores
p("A6_pos_control known_write_0x5be0ad " + ("FOUND " + repr([k for k in stores if k[0] == 0x5BE0AD]) if any(k[0] == 0x5BE0AD for k in stores) else "NOT_FOUND"))
p("SELF_CHECK A6_positive_control " + ("PASS" if pos_ok else "FAIL"))

hits65 = raw_hits(struct.pack("<I", 0x7E1965))
stores65 = valid_stores(hits65, 0x7E1965)
p("A6_neg_control raw_occurrences_of_65_19_e1_00=%d valid_C7_store_sites=%d" %
  (len(hits65), len(stores65)))
for (sva, role) in sorted(stores65.keys()):
    p("A6_neg_hit siteVA=0x%08x role=%s bytes=%s ops=%s" %
      (sva, role, stores65[(sva, role)][0], stores65[(sva, role)][1]))
neg_ok = (len(stores65) == 0)
p("SELF_CHECK A6_negative_control " + ("PASS" if neg_ok else "FAIL"))

p("")
p("=== A3 :: indirect calls via [reg+0x48/0x58/0x60/0x70] ===")
groups = {}
for c in calls:
    groups.setdefault((c[2], c[1]), []).append(c)
p("A3_total_matching_calls=%d groups=%d" % (len(calls), len(groups)))
for key in sorted(groups):
    off, reg = key
    arr = sorted(groups[key])
    p("GROUP offset=0x%x reg=%s count=%d" % (off, reg, len(arr)))
    for c in arr[:20]:
        p("  callVA=0x%08x bytes=%s operands=%s" % (c[0], c[3], c[4]))
a3_ok = len(calls) > 0
p("SELF_CHECK A3_indirect_calls_present " + ("PASS" if a3_ok else "FAIL"))

p("")
p("=== A4 :: targeted capstone re-disassembly around 0x5be130 ===")
seq = []
for ins in md.disasm(read_va(0x5BE130, 48), 0x5BE130):
    if ins.address >= 0x5BE150:
        break
    seq.append(ins)
    det = []
    for op in ins.operands:
        if op.type == X86_OP_REG:
            det.append("reg=" + ins.reg_name(op.reg))
        elif op.type == X86_OP_IMM:
            det.append("imm=0x%x" % op.imm)
        elif op.type == X86_OP_MEM:
            det.append("mem(" + mem_desc(ins, op) + ")")
    p("A4 addr=0x%08x bytes=%s mnemonic=%s ops=%s detail=%s" %
      (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str, ",".join(det)))
seq_ok = False
for i in range(len(seq) - 2):
    a, b, c = seq[i], seq[i + 1], seq[i + 2]
    if (a.mnemonic == "mov" and len(a.operands) == 2 and
        a.operands[0].type == X86_OP_REG and a.operands[0].reg == X86_REG_EDX and
        a.operands[1].type == X86_OP_MEM and a.operands[1].mem.base == X86_REG_EBP and
        b.mnemonic == "mov" and len(b.operands) == 2 and
        b.operands[0].type == X86_OP_REG and b.operands[0].reg == X86_REG_ECX and
        b.operands[1].type == X86_OP_REG and b.operands[1].reg == X86_REG_EBP and
        c.mnemonic == "call" and c.operands and
        c.operands[0].type == X86_OP_MEM and c.operands[0].mem.base == X86_REG_EDX and
        c.operands[0].mem.disp == 0x60):
        seq_ok = True
        p("A4 matched sequence at 0x%08x..0x%08x" % (a.address, c.address + c.size))
p("SELF_CHECK A4_mov_edx_ebp_mov_ecx_ebp_call_edx_60 " + ("PASS" if seq_ok else "FAIL"))

p("")
p("=== A5 :: slot targets versus indirect-call offsets and direct E8 targets ===")
tbl_targets = set(x[2] for x in slots)
t48 = dword_va(TBL + 0x48)
t60 = dword_va(TBL + 0x60)
t58 = dword_va(TBL + 0x58)
t70 = dword_va(TBL + 0x70)
p("A5 slot0x48_VA=0x%08x target=0x%08x expected_0x5bda80_match=%s" %
  (TBL + 0x48, t48, "yes" if t48 == 0x5BDA80 else "NO"))
p("A5 slot0x58_VA=0x%08x target=0x%08x" % (TBL + 0x58, t58))
p("A5 slot0x60_VA=0x%08x target=0x%08x expected_0x565bc0_match=%s" %
  (TBL + 0x60, t60, "yes" if t60 == 0x565BC0 else "NO"))
p("A5 slot0x70_VA=0x%08x target=0x%08x" % (TBL + 0x70, t70))
overlap = sorted(tbl_targets & e8_targets)
p("A5 table_target_set_size=%d direct_e8_target_set_size=%d overlap_count=%d" %
  (len(tbl_targets), len(e8_targets), len(overlap)))
p("A5 overlap_targets=" + ",".join("0x%x" % x for x in overlap))
a5a = (t48 == 0x5BDA80)
a5b = (t60 == 0x565BC0)
p("SELF_CHECK A5_slot48_0x5bda80 " + ("PASS" if a5a else "FAIL"))
p("SELF_CHECK A5_slot60_0x565bc0 " + ("PASS" if a5b else "FAIL"))

p("")
p("=== verdict ===")
genuine = bool(ctor_writes and calls and a1_ok and seq_ok)
p("constructor_style_writes=%d indirect_call_groups=%d table_is_text_code_array=%s targeted_sequence=%s" %
  (len(ctor_writes), len(groups), a1_ok, seq_ok))
p("VERDICT " + ("GENUINE_VTABLE_SUPPORTED" if genuine else "INERT_ARRAY_ONLY"))
p("NOTE dynamic equality of indirect call targets and slot contents is not statically decidable; only slot contents and direct-call overlap were measured")
p("SELF_CHECK no_backticks_in_evidence " + ("PASS" if "`" not in "\n".join(L) else "FAIL"))
p("SELF_CHECK all_self_checks " + ("PASS" if all([hash_game_ok, hash_insn_ok, layout_ok, a1_ok, pos_ok, neg_ok, a3_ok, seq_ok]) else "FAIL"))

with open(TXT, "w") as f:
    f.write("\n".join(L) + "\n")
with open(MD, "w") as f:
    f.write("# R293AZ Card A evidence\n\n")
    f.write("\n".join(L) + "\n")
p("OUTPUT " + TXT)
p("OUTPUT " + MD)
fh.close()
