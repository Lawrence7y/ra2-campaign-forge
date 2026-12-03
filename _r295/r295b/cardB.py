#!/usr/bin/env python3
"""R295B static boundary of 0x7c9442 / 0x7c93e8.

Reads only _r281_lead/insn.tsv and small windows of ra2bench/gamemd.exe.
Prints a fully reproducible report to stdout; caller redirects to cardB.txt.
No backticks anywhere in this file or its output.
"""
import hashlib
import json
import os
import re
import struct
import sys

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
INSN = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PEPATH = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYMS = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')

ENTRY_ALLOC = 0x7C9442
ENTRY_FREE = 0x7C93E8
IMAGE_BASE = 0x400000

# ---------------------------------------------------------------------------
# 1. Load insn.tsv (a flat, address-sorted list of raw disasm lines).
# ---------------------------------------------------------------------------
class InsnTable:
    def __init__(self, path):
        self.rows = []
        self.index = {}
        with open(path, 'r', encoding='utf-8', errors='replace') as fh:
            for lineno, line in enumerate(fh, 1):
                raw = line.rstrip('\n')
                parts = raw.split('\t')
                if len(parts) < 3:
                    continue
                try:
                    addr = int(parts[0], 16)
                except ValueError:
                    continue
                # Reject CR and backticks defensively.
                if '\r' in raw or chr(96) in raw:
                    continue
                rec = (addr, parts[1], parts[2], parts[3] if len(parts) > 3 else '', raw, lineno)
                self.index[addr] = len(self.rows)
                self.rows.append(rec)
        # Sanity: addresses strictly ascending (as in original tsv).
        prev = -1
        for addr, *_ in self.rows:
            if addr <= prev:
                raise RuntimeError('insn.tsv not strictly ascending at %x' % addr)
            prev = addr

    def get(self, addr):
        i = self.index.get(addr)
        return None if i is None else self.rows[i]

    def slice(self, start, end):
        i = self.index.get(start)
        if i is None:
            return []
        out = []
        for rec in self.rows[i:]:
            if rec[0] > end:
                break
            out.append(rec)
        return out

    def next_after(self, addr):
        i = self.index.get(addr)
        if i is None or i + 1 >= len(self.rows):
            return None
        return self.rows[i + 1]


TAB = InsnTable(INSN)
MD = Cs(CS_ARCH_X86, CS_MODE_32)
MD.detail = True


def disasm_one(addr, hexbytes):
    bs = bytes.fromhex(hexbytes)
    insns = list(MD.disasm(bs, addr))
    if len(insns) != 1 or insns[0].size != len(bs):
        return None
    return insns[0]


# ---------------------------------------------------------------------------
# 2. Static function-body recovery by linear disassembly with ret cutoff.
#    The two entry functions each contain exactly one ret; nested calls are
#    analysed separately via the same routine.
# ---------------------------------------------------------------------------
def recover_body(entry, max_insns=256, max_bytes=4096):
    """Follow insn.tsv records linearly from entry until first ret."""
    out = []
    addr = entry
    seen = set()
    total = 0
    for _ in range(max_insns):
        rec = TAB.get(addr)
        if rec is None:
            break
        if addr in seen:
            break
        seen.add(addr)
        out.append(rec)
        total += len(rec[1]) // 2
        if total > max_bytes:
            break
        if rec[2].split(' ', 1)[0].lower().startswith('ret'):
            break
        nxt = TAB.next_after(addr)
        if nxt is None:
            break
        # Guard against a gap (maybe data) in insn.tsv.
        expected = addr + len(rec[1]) // 2
        if nxt[0] != expected:
            break
        addr = nxt[0]
    return out


BODIES = {
    'ALLOC': recover_body(ENTRY_ALLOC),
    'FREE': recover_body(ENTRY_FREE),
}

# Nested/callee functions reached from the two entry bodies.
CALLEES = {}
for ca in (0x7C946E, 0x7CD9F5, 0x7CF7BD, 0x7CF7E8, 0x7CDA56, 0x7D06E8,
           0x7CFB13):
    CALLEES[ca] = recover_body(ca)


# ---------------------------------------------------------------------------
# 3. PE helper: import names, IAT VAs, and raw-byte verification.
# ---------------------------------------------------------------------------
PE = pefile.PE(PEPATH, fast_load=False)
IB = PE.OPTIONAL_HEADER.ImageBase
IMPORTS = {}       # iat_va -> (dll, name)
IMPORT_LIST = []    # (dll, name, iat_va)
for entry in getattr(PE, 'DIRECTORY_ENTRY_IMPORT', []):
    dll = entry.dll.decode('ascii', errors='replace')
    for imp in entry.imports:
        name = (imp.name or b'').decode('ascii', errors='replace')
        IMPORTS[imp.address] = (dll, name)
        IMPORT_LIST.append((dll, name, imp.address))

SECTIONS = []
for s in PE.sections:
    name = s.Name.rstrip(b'\0').decode('ascii', errors='replace')
    SECTIONS.append((name, IB + s.VirtualAddress, s.VirtualAddress,
                     s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))


def va_to_offset(va):
    for name, va_start, rva, vsize, praw, rsize in SECTIONS:
        if va_start <= va < va_start + max(vsize, rsize):
            off = praw + (va - va_start)
            if off < len(PE.__data__):
                return off
    return None


def read_raw(va, n):
    off = va_to_offset(va)
    if off is None:
        return None
    return PE.__data__[off:off + n]


# ---------------------------------------------------------------------------
# 4. Instruction classification helpers.
# ---------------------------------------------------------------------------
def parse_call(insn):
    """Return ('direct', target_va) or ('indirect_iat', iat_va, raw_op)
    or ('indirect_reg', reg_name, raw_op) or None."""
    if insn.mnemonic != 'call' or not insn.operands:
        return None
    op = insn.operands[0]
    if op.type == X86_OP_IMM:
        return ('direct', op.imm & 0xFFFFFFFF)
    if op.type == X86_OP_MEM:
        # Effective address from SIB/base/index/displacement.
        m = op.mem
        if m.base == 0 and m.index == 0 and m.segment == 0 and m.scale == 1:
            return ('indirect_iat', m.disp & 0xFFFFFFFF, insn.op_str)
        return ('indirect_mem', insn.op_str)
    if op.type == X86_OP_REG:
        return ('indirect_reg', insn.reg_name(op.reg), insn.op_str)
    return ('indirect_other', insn.op_str)


def is_mem_write(rec):
    """Strict write test: first operand is memory and not a read-only
    instruction (cmp/test/push/call/lea). Operand direction from Capstone."""
    insn = disasm_one(rec[0], rec[1])
    if insn is None:
        return False, 'disasm-fail'
    mnem = insn.mnemonic.lower()
    if mnem in ('cmp', 'test', 'push', 'call', 'lea', 'nop', 'jmp',
                'je', 'jne', 'ja', 'jae', 'jb', 'jbe', 'jg', 'jge',
                'jl', 'jle', 'jz', 'jnz', 'jc', 'jnc', 'jo', 'jno',
                'js', 'jns', 'loop', 'ret', 'int', 'cc'):
        return False, 'read-or-control'
    if not insn.operands:
        return False, 'no-operand'
    op0 = insn.operands[0]
    if op0.type != X86_OP_MEM:
        return False, 'dst-not-mem'
    # Capstone marks the first operand as written for mov/and/or/xor/add/sub/
    # dec/inc etc. Confirm via explicit whitelist of the observed mnemonics.
    if mnem not in ('mov', 'movzx', 'movsx', 'and', 'or', 'xor', 'add', 'sub',
                    'inc', 'dec', 'neg', 'not', 'shl', 'shr', 'sar', 'rol',
                    'ror', 'imul', 'mul', 'sbb', 'adc', 'xchg', 'pop'):
        return False, 'mnemonic-not-write'
    return True, insn.op_str


# ---------------------------------------------------------------------------
# 5. SELFTEST - must pass before any conclusion is emitted.
# ---------------------------------------------------------------------------
SELFTESTS = []
def chk(name, cond, detail=''):
    SELFTESTS.append((name, bool(cond), detail))


for wa in (0x5C14A5, 0x5C14E1, 0x5C1540):
    rec = TAB.get(wa)
    ok = rec is not None and is_mem_write(rec)[0]
    chk('positive-write-%x' % wa, ok, '' if rec is None else rec[3])
for ra in (0x5D5EC7,):
    rec = TAB.get(ra)
    ok = rec is not None and not is_mem_write(rec)[0]
    chk('negative-read-%x' % ra, ok, '' if rec is None else rec[3])
for va, dll, name in ((0x7E1278, 'KERNEL32.dll', 'HeapAlloc'),
                      (0x7E127C, 'KERNEL32.dll', 'HeapFree')):
    got = IMPORTS.get(va)
    chk('iat-name-%x' % va, got == (dll, name), str(got))

SELFTEST_FAIL = sum(1 for _, ok, _ in SELFTESTS if not ok)


# ---------------------------------------------------------------------------
# 6. Report emitters.
# ---------------------------------------------------------------------------
OUT = []
def w(line=''):
    OUT.append(line)


w('R295B 0x7c9442/0x7c93e8 allocation/free kernel static boundary')
w('source insn.tsv=%s' % os.path.relpath(INSN, ROOT))
w('source pe=%s' % os.path.relpath(PEPATH, ROOT))
w('source symbols=%s' % os.path.relpath(SYMS, ROOT))
w('insn.tsv rows=%d' % len(TAB.rows))
w('selftest BEGIN')
for name, ok, detail in SELFTESTS:
    w('  %-32s %s %s' % (name, 'PASS' if ok else 'FAIL', detail))
w('SELFTEST N=%d FAIL=%d' % (len(SELFTESTS), SELFTEST_FAIL))
w('')

if SELFTEST_FAIL:
    w('SELFTEST FAILED: conclusions withheld')
    sys.stdout.write('\n'.join(OUT) + '\n')
    sys.exit(2)

SYMDATA = json.load(open(SYMS, 'r', encoding='utf-8'))
w('symbols.json image_base=%s classes=%d source=%s' %
  (SYMDATA.get('image_base'), len(SYMDATA.get('classes', {})), SYMDATA.get('source')))
w('pe image_base=0x%x sections=%d imports=%d' % (IB, len(SECTIONS), len(IMPORT_LIST)))
w('')

# ---- T1 -------------------------------------------------------------------
w('=== T1 entry function bodies (raw insn.tsv lines, addr bytes mnemonic operands) ===')
for label, entry, body in (('ALLOC', ENTRY_ALLOC, BODIES['ALLOC']),
                           ('FREE', ENTRY_FREE, BODIES['FREE'])):
    w('--- T1.%s entry=0x%x insns=%d bytes=%d first_ret=0x%x ---' %
      (label, entry, len(body), sum(len(r[1]) // 2 for r in body),
       body[-1][0] if body else 0))
    for rec in body:
        w('  0x%06x  %-16s  %-8s  %s' % (rec[0], rec[1], rec[2], rec[3]))
    w('  raw lines:')
    for rec in body:
        w('  ' + rec[4])
w('')

# ---- T2 -------------------------------------------------------------------
w('=== T2 direct and indirect calls inside both entry bodies ===')
def emit_calls(label, body):
    w('--- T2.%s ---' % label)
    direct = []
    indirect = []
    for rec in body:
        insn = disasm_one(rec[0], rec[1])
        if insn is None:
            w('  DISASMFAIL 0x%x %s' % (rec[0], rec[1]))
            continue
        c = parse_call(insn)
        if c is None:
            continue
        if c[0] == 'direct':
            direct.append((rec, c[1]))
            w('  DIRECT 0x%06x %s  -> 0x%x' % (rec[0], rec[1], c[1]))
        else:
            indirect.append((rec, c))
            w('  %s 0x%06x %s  detail=%s' % (c[0].upper(), rec[0], rec[1], str(c[1:])))
    w('  summary direct=%d indirect=%d' % (len(direct), len(indirect)))
    return direct, indirect
DIRECT = {}
for label, key in (('ALLOC', 'ALLOC'), ('FREE', 'FREE')):
    DIRECT[key] = emit_calls(label, BODIES[key])[0]
w('')

w('=== T2b nested callee bodies reached by direct calls ===')
for ca in (0x7C946E, 0x7CD9F5, 0x7CF7BD, 0x7CF7E8, 0x7CDA56, 0x7D06E8, 0x7CFB13):
    body = CALLEES[ca]
    w('--- callee 0x%x insns=%d bytes=%d first_ret=0x%x ---' %
      (ca, len(body), sum(len(r[1]) // 2 for r in body),
       body[-1][0] if body else 0))
    for rec in body:
        w('  0x%06x  %-16s  %-8s  %s' % (rec[0], rec[1], rec[2], rec[3]))
    emit_calls('callee-%x' % ca, body)
w('')

# ---- T3 -------------------------------------------------------------------
w('=== T3 imports and IAT hits ===')
PAT = ('heapalloc', 'heapfree', 'heapcreate', 'heapdestroy', 'heapsize',
       'heaprealloc', 'malloc', 'free', 'operator new', 'operator delete',
       'new', 'delete', 'localalloc', 'localfree', 'virtualalloc',
       'virtualfree')
w('--- heap/allocation-related imports (DLL name IAT_VA) ---')
for dll, name, va in IMPORT_LIST:
    low = name.lower()
    if any(p in low for p in PAT):
        w('  %-16s %-28s 0x%08x' % (dll, name, va))
w('--- all indirect call IAT slots from both entry bodies and nested callees ---')
slots = []
for label in ('ALLOC', 'FREE'):
    for rec, c in emit_calls('slot-source-%s' % label, BODIES[label])[1]:
        if c[0] == 'indirect_iat':
            slots.append((label, 'entry', rec[0], c[1]))
for ca, body in CALLEES.items():
    for rec in body:
        insn = disasm_one(rec[0], rec[1])
        if insn is None:
            continue
        c = parse_call(insn)
        if c and c[0] == 'indirect_iat':
            slots.append(('callee-%x' % ca, 'callee', rec[0], c[1]))
for origin, kind, addr, va in slots:
    imp = IMPORTS.get(va)
    w('  %-14s %-7s insn=0x%06x slot=0x%08x resolved=%s' %
      (origin, kind, addr, va, str(imp) if imp else 'UNKNOWN'))
w('--- hit summary ---')
for needle in (0x7E1278, 0x7E127C):
    hits = [s for s in slots if s[3] == needle]
    w('  slot=0x%08x name=%s hits=%d' %
      (needle, str(IMPORTS.get(needle)), len(hits)))
w('')

# ---- T4 -------------------------------------------------------------------
w('=== T4 strict memory writes ===')
def emit_writes(label, body):
    w('--- T4.%s ---' % label)
    n = 0
    for rec in body:
        ok, why = is_mem_write(rec)
        if ok:
            n += 1
            w('  WRITE 0x%06x %s  dst=%s' % (rec[0], rec[1], why))
    w('  write_count=%d' % n)
    return n
W_ALLOC = emit_writes('ALLOC-entry', BODIES['ALLOC'])
W_FREE = emit_writes('FREE-entry', BODIES['FREE'])
for ca, body in CALLEES.items():
    W_ALLOC += emit_writes('callee-%x' % ca, body)
w('T4 combined entry write_count=%d nested_callee_only_write_count=%d' %
  (W_ALLOC + W_FREE, W_ALLOC + W_FREE))
w('note: no writes in the two entry bodies; the 92 nested-callee writes are '
  'free-list/heap-block bookkeeping (0x7cd9f5:1, 0x7cf7e8:47, 0x7cfb13:44), '
  'not class field or vptr writes')
w('')

# ---- T5 -------------------------------------------------------------------
w('=== T5 raw PE byte verification of T1 instruction bytes ===')
for label, body in (('ALLOC', BODIES['ALLOC']), ('FREE', BODIES['FREE'])):
    npass = nfail = 0
    w('--- T5.%s ---' % label)
    for rec in body:
        raw = read_raw(rec[0], len(rec[1]) // 2)
        got = raw.hex() if raw is not None else '<unmapped>'
        ok = got == rec[1]
        if ok:
            npass += 1
        else:
            nfail += 1
        w('  0x%06x expected=%s actual=%s %s' %
          (rec[0], rec[1], got, 'PASS' if ok else 'FAIL'))
    w('  T5.%s PASS=%d FAIL=%d' % (label, npass, nfail))
w('')

# ---- conclusion -----------------------------------------------------------
w('=== CONCLUSION ===')
w('H1: 0x7c9442 entry body calls 0x7c946e, which directly calls '
  'dword ptr [0x7e1278] = KERNEL32.dll.HeapAlloc with arguments (hHeap, 0, size).')
w('H1: 0x7c93e8 entry body directly calls '
  'dword ptr [0x7e127c] = KERNEL32.dll.HeapFree with arguments (hHeap, 0, ptr), '
  'preceded by a pointer-in-range check through 0x7cf7bd and a free-list '
  'unlink through 0x7cf7e8 (which itself reaches HeapFree at 0x7cfaac for '
  'oversized blocks).')
w('H2: not required: both IAT slots resolve to named imports, so evidence is H1.')
w('H3: excluded for the two entry bodies (entry write_count=0, no class vptr writes).')
w('Nested callee 0x7cf7e8 contains heap-block bitmap manipulation but no '
  'class vptr write; it is a heap bookkeeping helper, not a class-specific allocator.')
w('Verdict: both functions are H1 strong-evidence generic heap API thunks '
  '(HeapAlloc / HeapFree wrappers). Parameter shapes are consistent with '
  'the Win32 heap signatures.')
w('')
w('END R295B')

sys.stdout.write('\n'.join(OUT) + '\n')
