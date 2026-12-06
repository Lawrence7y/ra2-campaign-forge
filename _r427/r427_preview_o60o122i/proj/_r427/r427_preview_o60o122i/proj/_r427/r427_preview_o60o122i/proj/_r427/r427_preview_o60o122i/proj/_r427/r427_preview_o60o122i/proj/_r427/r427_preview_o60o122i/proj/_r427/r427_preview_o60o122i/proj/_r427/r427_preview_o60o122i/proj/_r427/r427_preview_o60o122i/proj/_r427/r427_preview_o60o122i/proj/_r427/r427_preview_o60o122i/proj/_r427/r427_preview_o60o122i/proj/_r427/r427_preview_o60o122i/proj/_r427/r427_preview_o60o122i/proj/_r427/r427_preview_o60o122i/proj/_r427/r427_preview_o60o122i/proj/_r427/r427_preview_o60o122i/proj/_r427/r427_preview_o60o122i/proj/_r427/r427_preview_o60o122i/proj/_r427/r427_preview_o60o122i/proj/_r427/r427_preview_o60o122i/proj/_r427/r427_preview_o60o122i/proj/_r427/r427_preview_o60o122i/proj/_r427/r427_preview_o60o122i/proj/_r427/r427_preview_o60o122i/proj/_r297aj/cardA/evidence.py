#!/usr/bin/env python3
"""R297AJ Card A: one streaming TSV pass + bounded PE seeks, all evidence in one run."""
import hashlib
import os
import struct
import sys

import pefile
import capstone
from capstone.x86 import (
    X86_OP_MEM, X86_OP_IMM, X86_OP_REG,
    X86_INS_MOV, X86_INS_MOVZX, X86_INS_MOVSX, X86_INS_CMP,
    X86_INS_TEST, X86_INS_ADD, X86_INS_SUB, X86_INS_AND, X86_INS_OR,
    X86_INS_XOR, X86_INS_INC, X86_INS_DEC,
)

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
PEF = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
OUT = '/home/t628/projects/ra2-campaign-forge/_r297aj/cardA/result.txt'
TARGET = 0x6d0a20
FAKE = 0x6d0a21
IMAGE_BASE = 0x400000

lines = []
def P(s=''):
    lines.append(str(s))

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

h_tsv = sha256(TSV)
h_pe = sha256(PEF)
pe = pefile.PE(PEF)
sections = []
for s in pe.sections:
    name = s.Name.decode('latin1').rstrip('\x00')
    sections.append((name, s.VirtualAddress, s.Misc_VirtualSize,
                     s.PointerToRawData, s.SizeOfRawData, s.Characteristics))

def rva_to_off(rva):
    for name, va, vs, pr, rs, ch in sections:
        if va <= rva < va + max(vs, rs):
            o = pr + (rva - va)
            if o < pr + rs:
                return o
    return None

def read_rva(rva, n):
    o = rva_to_off(rva)
    if o is None:
        return None
    with open(PEF, 'rb') as f:
        f.seek(o)
        return f.read(n)

def is_exec(rva):
    for name, va, vs, pr, rs, ch in sections:
        if va <= rva < va + max(vs, rs) and ch & 0x20000000:
            return True
    return False

# ---- one streaming TSV pass ----
window_rows = []          # bounded window around TARGET; body derived after pass
edge_rows = []            # direct E8/E9 exact decoded in-edges to TARGET/FAKE
operand_rows = []         # any operand string mentioning target
total_rows = 0
HOOK_LO, HOOK_HI = TARGET - 0x100, TARGET + 0x10000
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for raw in f:
        total_rows += 1
        parts = raw.rstrip('\r\n').split('\t')
        if len(parts) < 4:
            continue
        addr = int(parts[0], 16)
        rawb = parts[1]
        mnem = parts[2]
        ops = parts[3]
        # in-edge detection: exact decoded E8/E9 relative target
        low = mnem.lower()
        if low in ('call', 'jmp') and rawb and len(rawb) >= 10:
            try:
                b = bytes.fromhex(rawb)
            except ValueError:
                b = b''
            if len(b) == 5 and b[0] in (0xe8, 0xe9):
                t = (addr + 5 + struct.unpack('<i', b[1:])[0]) & 0xffffffff
                if t == TARGET or t == FAKE:
                    edge_rows.append((addr, rawb, mnem, ops, t))
        if ('6d0a20' in ops.lower()) or ('6d0a20' in rawb.lower()):
            operand_rows.append((addr, rawb, mnem, ops))
        if HOOK_LO <= addr <= HOOK_HI:
            window_rows.append((addr, rawb, mnem, ops))

# derive ret-bounded body from the bounded window
prev_ret = None
entry = None
first_ret = None
for a, b, m, o in window_rows:
    if m == 'ret' and a < TARGET:
        prev_ret = a
for a, b, m, o in window_rows:
    if prev_ret is not None and a > prev_ret and m != 'nop':
        entry = a
        break
if entry is not None:
    for a, b, m, o in window_rows:
        if a >= entry and m == 'ret':
            first_ret = a
            break
rows = [r for r in window_rows if entry is not None and first_ret is not None
        and entry <= r[0] <= first_ret]

P('=== R297AJ CARD A EVIDENCE ===')
P('sha256 insn.tsv ' + h_tsv)
P('sha256 gamemd.exe ' + h_pe)
P('tsv_total_rows ' + str(total_rows))
P('target ' + hex(TARGET) + ' fake ' + hex(FAKE) + ' image_base ' + hex(IMAGE_BASE))

# ---- 1. ret-bounded body ----
P('')
P('=== 1 RET-BOUNDED BODY ===')
P('prev_ret ' + (hex(prev_ret) if prev_ret is not None else 'NONE'))
P('entry ' + (hex(entry) if entry is not None else 'NONE'))
P('first_ret ' + (hex(first_ret) if first_ret is not None else 'NONE'))
P('body_row_count ' + str(len(rows)))
if rows:
    P('body_addr_span ' + hex(rows[0][0]) + '..' + hex(rows[-1][0]))
    P('body_byte_span ' + str(rows[-1][0] - rows[0][0] + len(bytes.fromhex(rows[-1][1]))) + ' bytes')
    P('body_first_row_bytes ' + rows[0][1])
    P('body_last_row_bytes ' + rows[-1][1])
for a, b, m, o in rows:
    P('BODY %08x %-20s %-8s %s' % (a, b, m, o))

# PE raw verification of first byte and ret byte
def verify_pe_byte(addr, label):
    rva = addr - IMAGE_BASE
    data = read_rva(rva, 16)
    if data is None:
        P('PE_VERIFY %s %08x UNMAPPED' % (label, addr))
        return None
    P('PE_VERIFY %s %08x rva %08x raw %s' % (label, addr, rva, data[:16].hex()))
    return data
first_pe = verify_pe_byte(rows[0][0], 'first') if rows else None
ret_pe = verify_pe_byte(rows[-1][0], 'ret') if rows else None

# ---- 2. decode body from PE raw bytes with detail on small window ----
P('')
P('=== 2 DECODE BODY FROM PE RAW (DETAIL ON SMALL WINDOW ONLY) ===')
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True
# decode stream from entry until first ret inclusive, using PE bytes, bounded by body byte span
start_rva = rows[0][0] - IMAGE_BASE
span = rows[-1][0] - rows[0][0] + len(bytes.fromhex(rows[-1][1])) + 16
code = read_rva(start_rva, span) or b''
decoded = []
for ins in md.disasm(code, rows[0][0]):
    decoded.append(ins)
    if ins.mnemonic == 'ret':
        break
P('decoded_count ' + str(len(decoded)))

READ_WRITES = {X86_INS_MOV, X86_INS_MOVZX, X86_INS_MOVSX, X86_INS_ADD,
               X86_INS_SUB, X86_INS_AND, X86_INS_OR, X86_INS_XOR,
               X86_INS_CMP, X86_INS_INC, X86_INS_DEC, X86_INS_TEST}

def mem_direction(ins, op):
    # derived from idioms: mov reg,[mem] = read; mov [mem],reg/imm = write
    if ins.mnemonic == 'mov':
        if op.access == capstone.CS_AC_WRITE:
            return 'W'
        if op.access == capstone.CS_AC_READ:
            return 'R'
    if ins.mnemonic in ('cmp', 'test'):
        return 'R'
    if op.access & capstone.CS_AC_WRITE:
        return 'W'
    if op.access & capstone.CS_AC_READ:
        return 'R'
    return '?'

mem_ops = []
for ins in decoded:
    P('DEC %08x %-20s %-8s %s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    for op in ins.operands:
        if op.type == X86_OP_MEM:
            m = op.mem
            disp = m.disp
            d = mem_direction(ins, op)
            rec = (ins.address, ins.mnemonic, ins.op_str, d,
                   ins.reg_name(m.base) if m.base else '-',
                   ins.reg_name(m.index) if m.index else '-',
                   m.scale, disp)
            mem_ops.append(rec)
            P('MEM %08x dir=%s base=%s index=%s scale=%d disp=0x%x :: %s %s' %
              (ins.address, d, rec[4], rec[5], m.scale, disp & 0xffffffffffffffff
               if disp >= 0 else -disp, ins.mnemonic, ins.op_str))

P('mem_operand_total ' + str(len(mem_ops)))
interesting = [0x2d, 0x0, 0x8, 0xc, 0x5518]
for off in interesting:
    hits = [r for r in mem_ops if (r[7] & 0xffffffff) == off]
    rds = [r for r in hits if r[3] == 'R']
    wrs = [r for r in hits if r[3] == 'W']
    P('OFFSET 0x%x total=%d reads=%d writes=%d' % (off, len(hits), len(rds), len(wrs)))
    for r in hits:
        P('  HIT 0x%x %-8s dir=%s base=%s index=%s disp=0x%x %s' %
          (r[0], r[1], r[3], r[4], r[5], r[7] & 0xffffffff, r[2]))

# this-field census: esi is loaded from ecx at 0x6d0a2b, i.e. the this pointer.
# Include all memory operands whose base is esi and that are not stack locals.
THIS_BASES = {'esi'}
this_hits = [r for r in mem_ops if r[4] in THIS_BASES]
P('this_esi_mem_operand_total ' + str(len(this_hits)))
for r in this_hits:
    P('THIS %08x dir=%s base=%s disp=0x%x %s' %
      (r[0], r[3], r[4], r[7] & 0xffffffff, r[2]))
P('this_esi_disp_0x2d_total ' +
  str(sum(1 for r in this_hits if (r[7] & 0xffffffff) == 0x2d)))
# scan small decoded window for 8-bit disp 0x2d encoding idioms on esi/ecx
idiom_2d = []
for ins in decoded:
    b = ins.bytes
    # 8a 46 2d = mov al,[esi+0x2d]; 80 7e 2d xx = cmp byte [esi+0x2d],imm
    # 88 46 2d = mov [esi+0x2d],al; c6 46 2d xx = mov byte [esi+0x2d],imm
    if len(b) >= 3 and b[2] == 0x2d and b[1] in (0x46, 0x4e, 0x4b, 0x41):
        idiom_2d.append((ins.address, b.hex(), ins.mnemonic, ins.op_str))
P('raw_idiom_disp2d_8bit_count ' + str(len(idiom_2d)))
for a, b, m, o in idiom_2d:
    P('IDIOM2D %08x %s %s %s' % (a, b, m, o))

# branch flag actually used by the method: stack arg byte at [esp+0x50]
flag_reads = [r for r in mem_ops if r[4] == 'esp' and (r[7] & 0xffffffff) == 0x50]
P('stack_arg_byte_0x50_reads ' + str(len(flag_reads)))
for r in flag_reads:
    P('FLAGARG %08x dir=%s %s' % (r[0], r[3], r[2]))

# ---- 3. control flow ----
P('')
P('=== 3 CONTROL FLOW ===')
body_addrs = {i.address for i in decoded}
direct = []
indirect = []
jumps = []
for ins in decoded:
    b = ins.bytes
    m = ins.mnemonic.lower()
    if b and b[0] in (0xe8, 0xe9) and len(b) == 5:
        t = (ins.address + 5 + struct.unpack('<i', b[1:])[0]) & 0xffffffff
        direct.append((ins.address, b.hex(), ins.mnemonic, t))
        P('DIRECT %08x %s %s -> 0x%08x' % (ins.address, b.hex(), ins.mnemonic, t))
    if b and b[0] == 0xff:
        indirect.append((ins.address, b.hex(), ins.mnemonic, ins.op_str))
        P('INDIRECT %08x %s %s %s' % (ins.address, b.hex(), ins.mnemonic, ins.op_str))
    if m.startswith('j') or m == 'loop' or m.startswith('loop'):
        # operand immediate target
        t = None
        for op in ins.operands:
            if op.type == X86_OP_IMM:
                t = op.imm & 0xffffffff
        if t is None:
            try:
                t = int(ins.op_str, 16) & 0xffffffff
            except ValueError:
                t = None
        inside = t in body_addrs if t is not None else None
        jumps.append((ins.address, ins.mnemonic, t, inside))
        P('JUMP %08x %-8s target=%s inside_body=%s %s' %
          (ins.address, ins.mnemonic, hex(t) if t is not None else 'NONE', inside, ins.op_str))
P('direct_e8e9_count ' + str(len(direct)))
P('indirect_ff_count ' + str(len(indirect)))
P('jump_count ' + str(len(jumps)))
P('conditional_jumps_outside_body ' +
  str(sum(1 for j in jumps if j[1] not in ('jmp',) and j[3] is False)))

# compact control-flow listing with 0x2d usage marker
P('--- compact CF listing ---')
for ins in decoded:
    marker = ''
    for op in ins.operands:
        if op.type == X86_OP_MEM and (op.mem.disp & 0xffffffff) == 0x2d:
            marker = '  <== 0x2d ' + mem_direction(ins, op)
    P('CF %08x %-8s %s%s' % (ins.address, ins.mnemonic, ins.op_str, marker))

# ---- 4. in-edges and operand mentions ----
P('')
P('=== 4 IN-EDGES / OPERAND MENTIONS ===')
exact_t = [e for e in edge_rows if e[4] == TARGET]
exact_f = [e for e in edge_rows if e[4] == FAKE]
P('in_edge_count_target ' + str(len(exact_t)))
for e in exact_t:
    P('EDGE %08x %-12s %-6s %s -> 0x%x' % e)
P('in_edge_count_fake ' + str(len(exact_f)))
for e in exact_f:
    P('FAKEEDGE %08x %-12s %-6s %s -> 0x%x' % e)
P('operand_row_count ' + str(len(operand_rows)))
for r in operand_rows:
    P('OPROW %08x %-20s %-8s %s' % r)
# raw dword occurrences in executable sections
pat = struct.pack('<I', TARGET)
occ = []
with open(PEF, 'rb') as f:
    for name, va, vs, pr, rs, ch in sections:
        if not (ch & 0x20000000):
            continue
        f.seek(pr)
        data = f.read(rs)
        pos = 0
        while True:
            i = data.find(pat, pos)
            if i < 0:
                break
            rva = va + i
            occ.append((name, rva, rva + IMAGE_BASE))
            pos = i + 1
P('pe_dword_occurrences_exec ' + str(len(occ)))
for name, rva, va in occ:
    P('PEOCC %s rva=%08x va=%08x' % (name, rva, va))

# ---- 5. controls ----
P('')
P('=== 5 CONTROLS ===')
ctrl = bytes.fromhex('e8f1600000')
cm = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
ins_list = list(cm.disasm(ctrl, 0x40100a))
if ins_list and ins_list[0].mnemonic == 'call' and ins_list[0].op_str.lower() == '0x407100':
    P('POSITIVE_DECODE_CONTROL PASS e8f1600000 @0x40100a -> call 0x407100')
else:
    P('POSITIVE_DECODE_CONTROL FAIL ' + (ins_list[0].mnemonic + ' ' + ins_list[0].op_str if ins_list else 'NONE'))
neg = read_rva(0x6d024e - IMAGE_BASE, 1)
P('NEGATIVE_PE_CONTROL byte@0x6d024e ' + (neg.hex() if neg else 'NONE') +
  ' is_0x8b ' + str(neg == b'\x8b') + ' not_c3 ' + str(neg != b'\xc3'))
P('FAKE_ENTRY_IN_EDGE_CONTROL count ' + str(len(exact_f)))

# finalize: counts on result text itself, no CR/backticks anywhere
P('')
P('=== FINAL ===')
P('result_sha256_source_tsv ' + h_tsv)
P('result_sha256_source_pe ' + h_pe)
P('result_text_lines PLACEHOLDER')
P('result_text_cr_count PLACEHOLDER')
P('result_text_backtick_count PLACEHOLDER')
text = '\n'.join(lines) + '\n'
# patch the three self-referential lines now that the full text is known
lines[-3] = 'result_text_lines ' + str(len(lines))
lines[-2] = 'result_text_cr_count ' + str(text.count('\r'))
lines[-1] = 'result_text_backtick_count ' + str(text.count(chr(96)))
with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(lines) + '\n')
print('WROTE', OUT, 'lines', len(lines) + 1)
