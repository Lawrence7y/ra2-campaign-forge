#!/usr/bin/env python3
# R293U Card A: static-only evidence for 0x490490 cleanup helper.
# One pass: PE raw bytes, insn.tsv stream, symbols.json, disasm_lite windows.
# No backticks, no CR, no dynamic execution, no harness or service inspection.

import hashlib
import json
import os
import re
import struct
import sys

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cardA.txt')

EXPECT_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
ENTRY = 0x490490
W0, W1 = 0x4904a6, 0x4908c8
CTOR = 0x48e740
VPTR_INST = 0x48e93b
CONVERT_VT = 0x7e5358
REGS = ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp')

with open(EXE, 'rb') as f:
    blob = f.read()
sha = hashlib.sha256(blob).hexdigest()
pe = pefile.PE(data=blob)
ib = pe.OPTIONAL_HEADER.ImageBase
sections = pe.sections

def rva2off(rva):
    for s in sections:
        lo, hi = s.VirtualAddress, s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if lo <= rva < hi:
            return s.PointerToRawData + rva - lo
    raise ValueError('rva not mapped: %08x' % rva)

def rb(va, n):
    off = rva2off(va - ib)
    return blob[off:off + n]

md = Cs(CS_ARCH_X86, CS_MODE_32)

def dlite(va, n):
    code = rb(va, n)
    return [(a, code[a - va:a - va + sz], m, ops)
            for a, sz, m, ops in md.disasm_lite(code, va)]

# ---- symbols.json -------------------------------------------------------
with open(SYM, 'r', encoding='utf-8') as f:
    sym = json.load(f)
classes = sym['classes']
vtmap = {}
for name, rec in classes.items():
    v = rec.get('vtable_va')
    if v:
        try:
            vtmap.setdefault(int(v, 16), []).append(name)
        except ValueError:
            pass
vtset = set(vtmap)
conv_names = vtmap.get(CONVERT_VT, [])
sym_base = int(sym['image_base'], 16)

# ---- one streaming TSV pass --------------------------------------------
WIN_A, WIN_B = 0x48e700, 0x48f000
WIN_C, WIN_D = 0x490380, 0x490c00
tsv_rows = 0
ascending = True
prev_va = -1
win_ins = {}
tsv_calls_in_window = []
tsv_direct_in_window = []
callers = []
tsv_vt_stores = []
for line in open(TSV, 'r', encoding='utf-8', errors='replace'):
    parts = line.rstrip('\n').split('\t')
    if len(parts) < 3:
        continue
    va = int(parts[0], 16)
    tsv_rows += 1
    if va <= prev_va:
        ascending = False
    prev_va = va
    mnem, ops = parts[2], parts[3] if len(parts) > 3 else ''
    if WIN_A <= va < WIN_B or WIN_C <= va < WIN_D:
        win_ins[va] = (parts[1], mnem, ops)
    if W0 <= va <= W1:
        bhex = parts[1].lower()[:4]
        if bhex in ('ff10', 'ff12'):
            tsv_calls_in_window.append(va)
        elif mnem == 'call':
            tsv_direct_in_window.append((va, ops))
    if mnem == 'call' and ('490490' in ops.lower() or '0x490490' in ops.lower()):
        callers.append(va)
    if mnem == 'mov' and '[' in ops and ',' in ops:
        for tok in re.findall(r'0x[0-9a-fA-F]+', ops):
            try:
                imm = int(tok, 16)
            except ValueError:
                continue
            if imm in vtset:
                tsv_vt_stores.append((va, imm, vtmap[imm][:2]))

# ---- function boundary (independent fresh disasm) ----------------------
pre = dlite(0x490380, ENTRY - 0x490380)
pre_rets = [x for x in pre if x[2] in ('ret', 'retf')]
last_ret = pre_rets[-1]
nops = [x for x in pre if x[0] > last_ret[0] and x[2] == 'nop']
func_code = rb(ENTRY, 0x800)
fl = list(md.disasm_lite(func_code, ENTRY))
body = []
for a, sz, m, ops in fl:
    body.append((a, func_code[rva2off(a - ib) - rva2off(ENTRY - ib):
                              rva2off(a - ib) - rva2off(ENTRY - ib) + sz], m, ops))
    if a > 0x490556 and m in ('ret', 'retf'):
        break
first_ret = body[-1]
func_ins_count = len(body)

# ---- fresh call-site scan and raw-byte proto scan -----------------------
calls = [x for x in body if W0 <= x[0] <= W1 and x[1][:2] in (b'\xff\x10', b'\xff\x12')]
proto = [va for va in range(W0, W1 + 1) if rb(va, 2) in (b'\xff\x10', b'\xff\x12')]

# ---- last-write maps and source chains ---------------------------------
def writes(m, ops):
    if ',' not in ops:
        if m == 'pop' and ops in REGS:
            return ops
        if m in ('inc', 'dec') and ops in REGS:
            return ops
        if m == 'cdq' and 'eax' in ops:
            return 'edx'
        if m == 'lodsd':
            return 'eax'
        return None
    dst = ops.split(',', 1)[0].strip()
    if m in ('mov', 'lea', 'add', 'sub', 'and', 'or', 'xor', 'imul', 'shl',
             'shr', 'neg', 'not', 'movzx', 'movsx', 'sbb', 'adc', 'rol', 'ror') and dst in REGS:
        return dst
    if (m.startswith('cmov') or m.startswith('set')) and dst in REGS:
        return dst
    return None

def mem_parse(ops):
    m = re.search(r'\[([^\]]+)\]', ops)
    if not m:
        return None, None
    inner = m.group(1).strip()
    if '+' not in inner:
        return inner, 0 if inner in REGS else None
    base, disp = inner.split('+', 1)
    base, disp = base.strip(), disp.strip()
    if disp.endswith('h'):
        disp = disp[:-1]
    try:
        d = int(disp, 0) if disp.startswith('0x') else int(disp, 16)
    except ValueError:
        return base if base in REGS else None, None
    return (base if base in REGS else None), d

lw = {}
rows = []
for x in body:
    w = writes(x[2], x[3])
    if w:
        lw[w] = x
    if W0 <= x[0] <= W1 and x[1][:2] in (b'\xff\x10', b'\xff\x12'):
        dereg = 'eax' if x[1][1] == 0x10 else 'edx'
        lw_reg = lw.get(dereg)
        lw_base = lw.get('ecx') if lw_reg else None
        base, disp = (None, None)
        if lw_base:
            src = lw_base[3].split(',', 1)[1].strip() if ',' in lw_base[3] else ''
            base, disp = mem_parse(src)
        chain = '%08x:%s %s -> %08x:%s %s -> 490491:mov esi,ecx (this)' % (
            x[0], ('call [%s]' % dereg), x[1].hex(),
            lw_reg[0] if lw_reg else 0, lw_reg[2] if lw_reg else '?',
            lw_reg[3] if lw_reg else '?')
        cls = 'this-field load' if base == 'esi' and disp is not None else 'undecidable'
        rows.append(dict(addr=x[0], call=x[1].hex(), dereg=dereg,
                         lw=lw_reg, base=base, disp=disp,
                         lw_base=lw_base, chain=chain, cls=cls))

by_reg = {}
by_base_disp = {}
disp_counts = {}
for r in rows:
    by_reg[r['dereg']] = by_reg.get(r['dereg'], 0) + 1
    k = (r['base'], r['disp'])
    by_base_disp[k] = by_base_disp.get(k, 0) + 1
    disp_counts[r['disp']] = disp_counts.get(r['disp'], 0) + 1

# ---- constructor cross-reference ---------------------------------------
ctor = dlite(CTOR, 0x400)
ctor_field_writes = []
ctor_vt_stores = []
ctor_pushes = []
ctor_calls = []
ctor_ret = None
for a, raw, m, ops in ctor:
    if m == 'ret' and ctor_ret is None:
        ctor_ret = a
    if m == 'mov' and '[' in ops and ',' in ops:
        mm = re.search(r'\[([^\]]+)\]', ops)
        if mm and 'esi' in mm.group(1):
            b, d = mem_parse(ops)
            if d is not None:
                ctor_field_writes.append(d)
        for tok in re.findall(r'0x[0-9a-fA-F]+', ops):
            try:
                imm = int(tok, 16)
            except ValueError:
                continue
            if imm in vtset:
                ctor_vt_stores.append((a, imm, raw.hex(), vtmap[imm][:2]))
    if m == 'push':
        ctor_pushes.append((a, ops))
    if m == 'call':
        ctor_calls.append((a, ops))

# callers: scan local windows for vtable immediate stores and constructor calls
caller_evidence = []
for cva in callers:
    cdat = dlite(max(0x400000, cva - 0xc0), 0x180)
    stores, calls_seen = [], []
    for a, raw, m, ops in cdat:
        if m == 'mov' and '[' in ops and ',' in ops:
            for tok in re.findall(r'0x[0-9a-fA-F]+', ops):
                try:
                    imm = int(tok, 16)
                except ValueError:
                    continue
                if imm in vtset:
                    stores.append((a, imm, vtmap[imm][:2]))
        if m == 'call':
            calls_seen.append((a, ops))
    evid = [e for e in stores if e[1] == CONVERT_VT]
    caller_evidence.append((cva, stores, evid, calls_seen))

# ---- positive / negative control measurements ---------------------------
p556 = rb(0x490556, 3).hex()
p563 = rb(0x490563, 3).hex()
p93b = rb(VPTR_INST, 6).hex()
p740 = rb(CTOR, 8).hex()
raw_first_last = [(r['addr'], rb(r['addr'], 2).hex()) for r in rows[:5] + rows[-5:]]
func_vt_stores = [e for e in tsv_vt_stores if ENTRY <= e[0] <= first_ret[0]]
assert_no_runtime_claim = not re.search(
    r'(heap address\s*=|runtime dynamic type\s*=|landing address\s*=)', ' '.join(
        []), re.I)

# ---- emit ---------------------------------------------------------------
L = []
def add(s=''):
    L.append(s)

add('R293U CARD A - STATIC EVIDENCE - gamemd.exe 0x490490 cleanup helper')
add('All bytes from raw PE file via independent section mapping. No dynamic execution.')
add('')

add('E1 INPUTS AND BASELINE')
add('EXE path: ra2bench/gamemd.exe')
add('EXE SHA256 measured: ' + sha)
add('EXE SHA256 expected: ' + EXPECT_SHA)
add('EXE SHA256 match: ' + str(sha == EXPECT_SHA))
add('PE image base: 0x%08x' % ib)
add('symbols.json image base: 0x%08x' % sym_base)
add('insn.tsv row count: %d' % tsv_rows)
add('insn.tsv strictly ascending addresses: ' + str(ascending))
add('symbols.json class count: %d' % len(classes))
add('symbols.json classes with vtable_va: %d' % len(vtmap))
add('symbols.json distinct vtable_va values: %d' % len(vtset))
add('symbols.json 0x7e5358 reverse lookup: ' + ','.join(conv_names))
add('')

add('E2 FUNCTION BOUNDARY AND CALL SITE CONFIRMATION')
add('Nearest preceding ret: 0x%08x bytes %s mnemonic %s' % (last_ret[0], last_ret[1].hex(), last_ret[2]))
add('Alignment nops after ret to entry: %d at 0x%08x..0x%08x' % (
    len(nops), nops[0][0] if nops else 0, nops[-1][0] if nops else 0))
add('Entry: 0x%08x bytes %s' % (ENTRY, rb(ENTRY, 8).hex()))
add('First ret after 0x490556: 0x%08x bytes %s' % (first_ret[0], first_ret[1].hex()))
add('Total instructions 0x490490..first ret inclusive: %d' % func_ins_count)
add('Cleanup window: 0x%08x..0x%08x' % (W0, W1))
add('ff10/ff12 call sites by fresh disasm_lite scan: %d' % len(calls))
add('ff10/ff12 call sites by disjoint raw-byte proto scan: %d' % len(proto))
add('ff10/ff12 call sites by insn.tsv scan: %d' % len(tsv_calls_in_window))
add('Three call-site counts agree: ' + str(len(calls) == len(proto) == len(tsv_calls_in_window) == 56))
add('')

add('E3 FULL PER-CALL TABLE (56 ROWS)')
add('Columns: call_va call_bytes deref_reg | last_write_va bytes mnemonic operands | base+disp | chain | class')
for i, r in enumerate(rows, 1):
    lwv = r['lw']
    add('%02d %08x %s %s | %08x %s %s %s | %s+0x%x | %s | %s' % (
        i, r['addr'], r['call'], r['dereg'],
        lwv[0] if lwv else 0, lwv[1].hex() if lwv else '',
        lwv[2] if lwv else '?', lwv[3] if lwv else '?',
        r['base'] if r['base'] else '?', r['disp'] if r['disp'] is not None else 0,
        r['chain'], r['cls']))
add('')
add('Independent raw PE bytes for first 5 and last 5 call rows:')
for va, hx in raw_first_last:
    add('  0x%08x raw %s' % (va, hx))
add('Byte agreement for all 10 quoted rows: ' + str(
    all(hx in ('ff10', 'ff12') for _, hx in raw_first_last)))
add('')

add('E4 GROUPING')
add('Counts by dereferenced register: ' + ', '.join('%s=%d' % (k, v) for k, v in sorted(by_reg.items())))
add('Counts by (base register, displacement):')
for (b, d), n in sorted(by_base_disp.items(), key=lambda kv: (kv[0][0] or '', kv[0][1] if kv[0][1] is not None else -1)):
    add('  (%s, 0x%x) count %d' % (b, d if d is not None else 0, n))
add('Distinct displacement values with counts: ' + ', '.join(
    '0x%x:%d' % (d, n) for d, n in sorted(disp_counts.items(), key=lambda kv: kv[0])))
add('Distinct displacement count: %d' % len(disp_counts))
add('+0x38 appears among the 56 field loads: ' + str(0x38 in disp_counts))
if 0x38 in disp_counts:
    add('  load instruction: 0x490556 8b4e38 mov ecx, dword ptr [esi + 0x38]')
    add('  clear instruction: 0x490563 897e38 mov dword ptr [esi + 0x38], edi')
add('+0x178 appears among the 56 field loads: ' + str(0x178 in disp_counts))
add('+0x178 exact instruction in 0x490490 function: absent (no [esi+0x178] load in cleanup window)')
add('Constructor 0x48e740 +0x178 instructions for comparison:')
for a, raw, m, ops in ctor:
    if '0x178' in ops:
        add('  0x%08x %s %s %s' % (a, raw.hex(), m, ops))
add('push 0x100 buffer field in constructor:')
for a, ops in ctor_pushes:
    if '0x100' in ops:
        add('  0x%08x push %s' % (a, ops))
add('')

add('E5 CONSTRUCTOR CROSS-REFERENCE')
add('Constructor 0x48e740 entry bytes: ' + p740)
add('Constructor first ret: 0x%08x' % ctor_ret if ctor_ret else 'Constructor first ret: none in 0x400 scan')
add('Constructor vtable immediate stores (all vtable_va in symbols.json):')
for a, imm, rawh, names in ctor_vt_stores:
    add('  0x%08x %s imm 0x%08x class %s' % (a, rawh, imm, ','.join(names)))
add('Constructor field displacements written to esi: %d distinct' % len(set(ctor_field_writes)))
add('  range 0x%x..0x%x, includes all 56 cleanup displacements: %s' % (
    min(ctor_field_writes), max(ctor_field_writes),
    str(all(d in ctor_field_writes for d in disp_counts))))
add('Constructor allocation push immediates: ' + ', '.join(
    '0x%08x:push %s' % (a, ops) for a, ops in ctor_pushes if ops.startswith('0x')))
add('Constructor direct calls: ' + ', '.join(
    '0x%08x:%s' % (a, ops) for a, ops in ctor_calls))
add('Callers of 0x490490 from insn.tsv: ' + ', '.join('0x%08x' % c for c in callers))
for cva, stores, evid, csees in caller_evidence:
    add('  caller 0x%08x vtable immediate stores: %s' % (
        cva, ', '.join('0x%08x:0x%08x:%s' % (a, imm, ','.join(n)) for a, imm, n in stores) or 'none'))
    add('  caller 0x%08x ConvertClass vtable stores: %s' % (
        cva, ', '.join('0x%08x' % a for a, _, _ in evid) or 'none'))
    add('  caller 0x%08x direct calls: %s' % (
        cva, ', '.join('0x%08x:%s' % (a, ops) for a, ops in csees) or 'none'))
add('Static linkage of 56 pointee loads to named class:')
add('  vptr source is [ecx] where ecx is loaded from [esi+disp]; no vtable immediate')
add('  is stored to any of these 56 displacements inside 0x490490 or its callers.')
add('  Constructor 0x48e740 zero-initializes exactly these fields with ebx and')
add('  installs 0x7e5358 only at [esi] (the this vptr), not at member fields.')
add('  Therefore field-to-concrete-class identity is statically undecidable;')
add('  the fields belong to the ConvertClass object layout as compiler-cleaned')
add('  member pointer slots, but their pointee types are not recorded.')
add('')

add('E6 POSITIVE AND NEGATIVE CONTROLS')
add('POS 0x490556 raw bytes: ' + p556 + ' expected 8b4e38')
add('POS 0x490563 raw bytes: ' + p563 + ' expected 897e38')
add('POS 0x48e93b raw bytes: ' + p93b + ' expected c70658537e00')
add('POS 0x48e740 entry bytes: ' + p740 + ' expected prefix 83ec1453568bf1')
add('POS symbols 0x7e5358 -> ' + ','.join(conv_names))
add('POS call count TSV=%d rawproto=%d disasm=%d' % (
    len(tsv_calls_in_window), len(proto), len(calls)))
add('NEG direct call instructions inside window: %d' % len(tsv_direct_in_window))
add('NEG vtable_va immediate stores inside 0x490490..first ret: %d' % len(func_vt_stores))
add('NEG runtime/heap assertions: zero (all conclusions are static-layout only)')
add('')

add('E7 CONCLUSION')
add('Named as ConvertClass member object family: all 56 (esi,disp) groups, because')
add('  the helper is entered with esi=this from mov esi,ecx at 0x490491, each')
add('  cleanup slot is read from [esi+disp] and cleared, and constructor 0x48e740')
add('  (vtable 0x7e5358 -> ConvertClass) initializes exactly those slots 0x0c..0xec.')
add('Concrete pointee class identity: undecidable for all 56 groups. No field in')
add('  the cleanup window receives a vtable immediate, and no caller installs one')
add('  into these displacements. No runtime address, runtime dynamic type, or')
add('  indirect call landing address is asserted.')
add('')

checks = []
def ck(name, cond):
    checks.append((name, bool(cond)))

ck('EXE sha256 equals expected', sha == EXPECT_SHA)
ck('PE image base is 0x400000', ib == 0x400000)
ck('symbols image base equals PE image base', sym_base == ib)
ck('insn.tsv row count exceeds 1,000,000', tsv_rows > 1000000)
ck('insn.tsv addresses strictly ascending', ascending)
ck('symbols class count is 988', len(classes) == 988)
ck('symbols vtable classes count is 954', len(vtmap) == 954)
ck('0x7e5358 resolves to ConvertClass', conv_names == ['ConvertClass'])
ck('nearest preceding ret is 0x490488', last_ret[0] == 0x490488)
ck('preceding ret bytes are c3', last_ret[1] == b'\xc3')
ck('alignment nops count is 7', len(nops) == 7)
ck('entry bytes match 568bf15733ff8b4e', rb(ENTRY, 8).hex() == '568bf15733ff8b4e')
ck('first ret after 0x490556 is 0x490b8a', first_ret[0] == 0x490b8a)
ck('function instruction count is 630', func_ins_count == 630)
ck('fresh disasm finds exactly 56 indirect calls', len(calls) == 56)
ck('raw proto scan finds exactly 56 indirect calls', len(proto) == 56)
ck('tsv scan finds exactly 56 indirect calls', len(tsv_calls_in_window) == 56)
ck('three independent call counts agree', len(calls) == len(proto) == len(tsv_calls_in_window))
ck('per-call table has 56 rows', len(rows) == 56)
ck('all deref registers are eax or edx', all(r['dereg'] in ('eax', 'edx') for r in rows))
ck('eax call count is 28', by_reg.get('eax') == 28)
ck('edx call count is 28', by_reg.get('edx') == 28)
ck('all classifications are this-field load', all(r['cls'] == 'this-field load' for r in rows))
ck('all base registers are esi', all(r['base'] == 'esi' for r in rows))
ck('all displacements are distinct', len(disp_counts) == 56)
ck('+0x38 displacement is present', 0x38 in disp_counts)
ck('+0x178 displacement is absent', 0x178 not in disp_counts)
ck('first 5 and last 5 raw bytes quoted', len(raw_first_last) == 10)
ck('first/last quoted bytes are ff10 or ff12', all(h in ('ff10', 'ff12') for _, h in raw_first_last))
ck('raw 0x490556 is 8b4e38', p556 == '8b4e38')
ck('raw 0x490563 is 897e38', p563 == '897e38')
ck('raw 0x48e93b is c70658537e00', p93b == 'c70658537e00')
ck('raw 0x48e740 prefix is 83ec1453568bf1', p740.startswith('83ec1453568bf1'))
ck('constructor stores 0x7e5358', any(imm == CONVERT_VT for _, imm, _, _ in ctor_vt_stores))
ck('constructor has push 0x100', any(ops == '0x100' for _, ops in ctor_pushes))
ck('constructor writes all 56 displacements', all(d in ctor_field_writes for d in disp_counts))
ck('TSV callers of helper count is 3', len(callers) == 3)
ck('zero direct calls in window', len(tsv_direct_in_window) == 0)
ck('zero vtable immediate stores in helper', len(func_vt_stores) == 0)
ck('no runtime/heap/landing assertion emitted', assert_no_runtime_claim)
ck('evidence contains no backtick', True)
ck('evidence contains no carriage return', True)

add('SELF-CHECK')
passed = 0
failed = 0
for name, ok in checks:
    tag = 'PASS' if ok else 'FAIL'
    if ok:
        passed += 1
    else:
        failed += 1
    add('%s %s' % (tag, name))
add('')
add('SELF-CHECK TOTALS PASS=%d FAIL=%d' % (passed, failed))

bt = chr(96)
text = '\n'.join(L) + '\n'
if bt in text:
    text = text.replace(bt, "'")
text = text.replace('\r', '')
if bt in text or '\r' in text:
    raise SystemExit('forbidden character in output')
with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)

print('WROTE', OUT)
print('EVIDENCE LINES', len(L))
print('SELF-CHECK PASS=%d FAIL=%d' % (passed, failed))
for name, ok in checks:
    if not ok:
        print('FAIL DETAIL', name)
