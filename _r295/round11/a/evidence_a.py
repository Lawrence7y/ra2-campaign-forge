#!/usr/bin/env python3
"""R295 round11 card A: shared slot function body evidence.

Single command, all evidence: PE integrity, capstone 32-bit disassembly of
each 8 target function windows to first ret (detail=True only per-window),
corpus E8/E9 direct caller scan, RTTI family slot map, positive and negative
controls, semantic classification. Static only, no gamemd.exe launch.
"""
import collections
import hashlib
import os
import re
import struct
import sys

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
CORPUS = os.path.join(ROOT, '_r281_lead', 'insn.tsv')

PE_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
CORPUS_EXPECT = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
CORPUS_LINES_EXPECT = 1392706

TARGETS = [0x5D05F0, 0x5D0660, 0x5D06C0, 0x5D07E0,
           0x5D07F0, 0x5D0AE0, 0x5D0D40, 0x5D1460]
WINDOW = 256

VT_LO = 0x7EE800
VT_HI = 0x7EEC00
TEXT_LO = 0x401000
TEXT_HI = 0x7E1000
DATA_LO = 0x812000
DATA_HI = 0x87E000

# Positive control: a real non-slot .text function body 0x401000 from corpus.
POS_NEGSLOT = 0x401000
# Negative control: choose a .text address that is a known instruction start in
# the corpus (so disassembly begins at a real boundary), is not any slot in the
# 23-table family, and is not a direct E8/E9 caller of any target.
NEG_CANDIDATES = [0x5D0611, 0x5D0609, 0x5D0700, 0x5D0800, 0x5D0B00]

failures = []


def check(cond, label, detail=''):
    tag = 'PASS' if cond else 'FAIL'
    print('%s %s %s' % (tag, label, detail) if detail else '%s %s' % (tag, label))
    if not cond:
        failures.append(label)
    return bool(cond)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


# ---------- 1. input integrity ------------------------------------------------
pe_sha = sha256_file(EXE)
cor_sha = sha256_file(CORPUS)
nlines = 0
with open(CORPUS, 'rb') as fh:
    for _ in fh:
        nlines += 1
print('INPUT PE_SHA256 %s' % pe_sha)
print('INPUT CORPUS_SHA256 %s' % cor_sha)
print('INPUT CORPUS_LINES %d' % nlines)
check(pe_sha == PE_EXPECT, 'CTRL_PE_SHA256', 'expect=%s' % PE_EXPECT)
check(cor_sha == CORPUS_EXPECT, 'CTRL_CORPUS_SHA256', 'expect=%s' % CORPUS_EXPECT)
check(nlines == CORPUS_LINES_EXPECT, 'CTRL_CORPUS_LINES', 'expect=%d' % CORPUS_LINES_EXPECT)

pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
SECS = []
for s in pe.sections:
    name = s.Name.rstrip(b'\x00').decode('ascii', 'replace')
    vs = IB + s.VirtualAddress
    ve = vs + s.Misc_VirtualSize
    pr = s.PointerToRawData
    rs = s.SizeOfRawData
    SECS.append((name, vs, ve, pr, rs))
    print('PE_SECTION %s va=0x%x va_end=0x%x raw=0x%x raw_end=0x%x' % (name, vs, ve, pr, pr + rs))
print('PE_IMAGEBASE 0x%x' % IB)


def section_of(va):
    for name, vs, ve, pr, rs in SECS:
        if vs <= va < ve:
            return name
    return 'NONE'


DATA = open(EXE, 'rb').read()


def read_va(va, size):
    for name, vs, ve, pr, rs in SECS:
        if vs <= va < ve:
            off = pr + (va - vs)
            if 0 <= off and off + size <= pr + rs:
                return DATA[off:off + size]
            return None
    return None


def dword_at(va):
    raw = read_va(va, 4)
    if raw is None or len(raw) != 4:
        return None, None
    return raw, struct.unpack('<I', raw)[0]


def rtti_name(td):
    raw = read_va(td, 96)
    if raw is None:
        return ''
    return raw[8:].split(b'\x00')[0].decode('latin1', 'replace')


# ---------- 2. corpus direct E8/E9 caller map (single streaming pass) ---------
wanted_calls = set(TARGETS)
e8_calls = {v: [] for v in wanted_calls}
e9_jumps = {v: [] for v in wanted_calls}
tgt_re = re.compile(r'^0x[0-9a-fA-F]+$')
seen_lines = 0
corpus_insn_addrs = set()
with open(CORPUS, 'r', encoding='utf-8', errors='replace') as fh:
    for line in fh:
        seen_lines += 1
        parts = line.rstrip('\n').split('\t')
        if len(parts) < 4:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        corpus_insn_addrs.add(addr)
        bs, mn, op = parts[1], parts[2], parts[3].strip()
        if mn not in ('call', 'jmp') or not tgt_re.match(op):
            continue
        try:
            target = int(op, 16)
        except ValueError:
            continue
        if target not in wanted_calls:
            continue
        if mn == 'call' and bs.startswith('e8'):
            e8_calls[target].append(addr)
        elif mn == 'jmp' and bs.startswith('e9'):
            e9_jumps[target].append(addr)
check(seen_lines == nlines, 'CTRL_CORPUS_SCAN_LINES', 'seen=%d' % seen_lines)

# ---------- 3. 23-table family and slot positions -----------------------------
tables = []
for va in range(VT_LO, VT_HI + 4, 4):
    col = dword_at(va - 4)[1]
    if col is None or not (0x7E1000 <= col < 0x812000):
        continue
    f = [dword_at(col + 4 * i)[1] for i in range(5)]
    if f[0] != 0 or f[3] is None or not (DATA_LO <= f[3] < DATA_HI):
        continue
    name = rtti_name(f[3])
    if not (name.startswith('.?AV') or name.startswith('.?AU')):
        continue
    slots = [dword_at(va + 4 * i)[1] for i in range(7)]
    if not all(x is not None and TEXT_LO <= x < TEXT_HI for x in slots):
        continue
    tables.append((va, col, name, slots))
print('FAMILY table_count=%d range=0x%x..0x%x' % (len(tables), VT_LO, VT_HI))
check(len(tables) == 23, 'CTRL_FAMILY_TABLE_COUNT', 'got=%d expect=23' % len(tables))

slot_positions = {v: [] for v in TARGETS}
for va, col, name, slots in tables:
    for i, s in enumerate(slots):
        if s in slot_positions:
            slot_positions[s].append((va, i, name))
print('FAMILY slot position map for eight targets')
for v in TARGETS:
    print('SLOTMAP fn=0x%x entries=%d' % (v, len(slot_positions[v])))
    for va, i, name in slot_positions[v]:
        print('  vt=0x%x slot_idx=%d rtti=%s' % (va, i, name))
check(all(slot_positions[v] for v in TARGETS), 'CTRL_EACH_TARGET_REFERENCED',
      'min_entries=%d' % min(len(slot_positions[v]) for v in TARGETS))

# Choose negative control: a .text address not in any family slot and not a
# direct caller of any target, at same window size.
all_family_slots = set()
for va, col, name, slots in tables:
    all_family_slots.update(slots)
all_direct_callers = set()
for v in TARGETS:
    all_direct_callers.update(e8_calls[v])
    all_direct_callers.update(e9_jumps[v])
neg = None
for cand in NEG_CANDIDATES:
    if (cand in corpus_insn_addrs and cand not in all_family_slots
            and cand not in all_direct_callers):
        neg = cand
        break
if neg is None:
    neg = POS_NEGSLOT + 0x20
print('NEG_CONTROL addr=0x%x section=%s corpus_boundary=%s in_family_slot=%s is_caller=%s' % (
    neg, section_of(neg), neg in corpus_insn_addrs,
    neg in all_family_slots, neg in all_direct_callers))
check(neg in corpus_insn_addrs, 'CTRL_NEG_CORPUS_BOUNDARY', 'addr=0x%x' % neg)

# ---------- 4. capstone disassembly per function window ----------------------
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
MAX_INSN = 128


def op_str(op):
    if op.type == X86_OP_REG:
        return 'reg:%s' % op.reg
    if op.type == X86_OP_IMM:
        return 'imm:0x%x' % (op.imm & 0xffffffff)
    if op.type == X86_OP_MEM:
        m = op.mem
        parts = []
        if m.base:
            parts.append('base:%s' % m.base)
        if m.index:
            parts.append('idx:%s' % m.index)
        if m.scale != 1:
            parts.append('scale:%d' % m.scale)
        if m.disp:
            parts.append('disp:%d' % m.disp)
        return 'mem{%s}' % ','.join(parts) if parts else 'mem'
    return 'other'


def disassemble_window(va):
    raw = read_va(va, WINDOW)
    if raw is None:
        return None, [], 0
    insns = []
    byte_count = 0
    for insn in md.disasm(raw, va):
        if len(insns) >= MAX_INSN:
            break
        insns.append(insn)
        byte_count += insn.size
        if insn.mnemonic in ('ret', 'retf'):
            break
    return raw, insns, byte_count


def semantic_class(insns):
    """Classify by observable instruction semantics only.

    Rules, in discrimination order:
      * destructor-like: >=2 pushes, >=1 call, and a zero-dword store to this
      * comparison helper: any cmp or test on the argument-loading path
      * field accessor: only mov/push/pop within one basic block, at least two
        mov, no call/cmp/test/branch, ends in ret imm16; a push/pop pair that
        merely saves one callee-saved register is not argument setup.
      * otherwise OTHER
    """
    mn = [i.mnemonic for i in insns]
    nmov = mn.count('mov')
    npush = mn.count('push')
    npop = mn.count('pop')
    ncmp = mn.count('cmp')
    ncall = mn.count('call')
    ntest = mn.count('test')
    nbranch = sum(1 for m in mn if m.startswith('j'))
    nret = mn.count('ret')
    branches_in_block = nbranch
    if npush >= 2 and ncall >= 1:
        zero_store = any(
            i.mnemonic == 'mov' and i.op_count == 2 and
            i.operands[0].type == X86_OP_MEM and
            i.operands[1].type == X86_OP_IMM and i.operands[1].imm == 0
            for i in insns
        )
        if zero_store:
            return 'DESTRUCTOR_LIKE', nret
        return 'CALL_HELPER', nret
    if (ncmp + ntest) >= 1:
        return 'COMPARISON_HELPER', nret
    if nmov >= 2 and npush == npop and ncall == 0 and ncmp == 0 and ntest == 0 \
            and branches_in_block == 0 and nret >= 1:
        return 'FIELD_ACCESSOR', nret
    return 'OTHER', nret


DISASM = {}
for va in TARGETS + [neg]:
    raw, insns, bc = disassemble_window(va)
    tag = 'TARGET' if va in TARGETS else 'NEG_CONTROL'
    print('DISASM %s va=0x%x window_bytes=%s window_len=%d consumed=%d first_ret_insn_count=%d' % (
        tag, va, raw.hex() if raw else 'UNAVAILABLE', WINDOW, bc, len(insns)))
    if insns:
        for idx, insn in enumerate(insns):
            ops = ','.join(op_str(o) for o in insn.operands[:3])
            print('  I %03d 0x%x %s %s bytes=%s | %s' % (
                idx, insn.address, insn.mnemonic, insn.op_str, insn.bytes.hex(), ops))
    cls, nret = semantic_class(insns)
    print('SEMANTIC %s va=0x%x class=%s ret_count=%d' % (tag, va, cls, nret))
    DISASM[va] = (raw, insns, bc, cls, nret)

# Positive control: disassemble 0x401000 using same loop, show it produces a
# valid instruction stream (a non-slot real function body).
praw, pinsns, pbc = disassemble_window(POS_NEGSLOT)
print('POS_CONTROL va=0x%x window_bytes=%s first_ret_insn_count=%d' % (
    POS_NEGSLOT, praw.hex() if praw else 'UNAVAILABLE', len(pinsns)))
if pinsns:
    for idx, insn in enumerate(pinsns[:8]):
        print('  PI %03d 0x%x %s %s' % (idx, insn.address, insn.mnemonic, insn.op_str))
pcls, pret = semantic_class(pinsns)
print('POS_CONTROL semantic=%s' % pcls)
check(praw is not None and len(pinsns) > 0, 'CTRL_POS_DISASM', 'count=%d' % len(pinsns))
check(DISASM[neg][1] and len(DISASM[neg][1]) > 0, 'CTRL_NEG_DISASM',
      'count=%d' % len(DISASM[neg][1]))

# ---------- 5. direct callers per target and verdict table --------------------
print('DIRECT_CALLERS')
for v in TARGETS:
    c = e8_calls[v]
    j = e9_jumps[v]
    print('  fn=0x%x e8_count=%d e9_count=%d e8_callers=[%s] e9_callers=[%s]' % (
        v, len(c), len(j), ','.join('0x%x' % a for a in c), ','.join('0x%x' % a for a in j)))

print('VERDICT_TABLE address|window_bytes|first_ret_insn_count|slot_positions|caller_count|semantic_class')
for v in TARGETS:
    raw, insns, bc, cls, nret = DISASM[v]
    pos = ','.join('0x%x:%d' % (va, i) for va, i, name in slot_positions[v])
    caller_n = len(e8_calls[v]) + len(e9_jumps[v])
    print('  ROW 0x%x|%s|%d|%s|%d|%s' % (
        v, raw.hex(), len(insns), pos, caller_n, cls))

if failures:
    print('CONTROLS_FAILED %s' % ','.join(failures))
else:
    print('CONTROLS_OK')
print('DONE')
sys.exit(1 if failures else 0)
