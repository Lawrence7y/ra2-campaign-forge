from pathlib import Path
import hashlib
import re
import json
import struct
from pefile import PE

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE_PATH = ROOT / 'ra2bench/gamemd.exe'
TSV_PATH = ROOT / '_r281_lead/insn.tsv'
SYM_PATH = ROOT / 'out/reverse/symbols.json'
OUT_PATH = ROOT / '_r293/r293p/lead_recalc.txt'

exe_data = EXE_PATH.read_bytes()
sha = hashlib.sha256(exe_data).hexdigest()
pe = PE(str(EXE_PATH))
base = pe.OPTIONAL_HEADER.ImageBase

instructions = []
for line in TSV_PATH.open():
    parts = line.rstrip('\n').split('\t')
    instructions.append((
        int(parts[0], 16),
        bytes.fromhex(parts[1]),
        parts[2],
        parts[3] if len(parts) > 3 else '',
    ))
by_addr = {row[0]: i for i, row in enumerate(instructions)}
symbols = json.load(SYM_PATH.open())

sections = []
for s in pe.sections:
    sections.append((s.VirtualAddress, s.Misc_VirtualSize,
                     s.PointerToRawData, s.SizeOfRawData,
                     int(s.Characteristics) & 0x20000000))


def raw_bytes(addr, size):
    rva = addr - base
    for va, vs, rp, rs, _ in sections:
        if va <= rva < va + max(vs, rs):
            off = rp + (rva - va)
            return exe_data[off:off + size]
    raise KeyError(hex(addr))


def tsv_bytes(addr, size):
    i = by_addr[addr]
    return b''.join(instructions[i + j][1] for j in range(size))


def calls_to(target):
    return [row[0] for row in instructions
            if row[2] == 'call' and row[3].strip().lower() == hex(target)]


def raw_calls_to(target):
    out = []
    for va, vs, rp, rs, executable in sections:
        if not executable or not rs:
            continue
        blob = exe_data[rp:rp + rs]
        for k in range(len(blob) - 4):
            if blob[k] != 0xe8:
                continue
            rel = int.from_bytes(blob[k + 1:k + 5], 'little', signed=True)
            if base + va + k + 5 + rel == target:
                out.append(base + va + k)
    return sorted(out)


def prev_ret(addr):
    i = by_addr[addr]
    for j in range(i - 1, -1, -1):
        if instructions[j][2] == 'ret':
            return instructions[j][0]
    raise ValueError('no preceding ret')


def first_ret(addr):
    for j in range(by_addr[addr], len(instructions)):
        if instructions[j][2] == 'ret':
            return instructions[j][0]
    raise ValueError('no following ret')


checks = []


def check(name, ok, value=''):
    checks.append((name, bool(ok), value))


check('exe_sha', sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha)
check('row_count', len(instructions) == 1392706, len(instructions))
check('ascending', all(instructions[i][0] < instructions[i + 1][0]
                       for i in range(len(instructions) - 1)), True)
check('imagebase', base == 0x400000, hex(base))
check('sections', len(sections) == 5, len(sections))
check('ccini_vtable',
      symbols['classes']['CCINIClass']['vtable_va'] == '007E1AF4',
      symbols['classes']['CCINIClass']['vtable_va'])

for addr, size in [(0x7c8e17, 6), (0x5d67c7, 2)]:
    rb = raw_bytes(addr, size)
    tb = tsv_bytes(addr, size)
    i = by_addr[addr]
    tsv_flat = b''.join(row[1] for row in instructions[i:i + max(size, 6)])
    check('raw_tsv_bytes_' + hex(addr), rb == tsv_flat[:size], rb.hex() + '/' + tsv_flat[:size].hex())

tsv_calls = calls_to(0x7c8e17)
raw_calls = raw_calls_to(0x7c8e17)
check('tsv_calls_2832', len(tsv_calls) == 2832, len(tsv_calls))
check('raw_calls_2832', len(raw_calls) == 2832, len(raw_calls))
check('call_sets_equal', tsv_calls == raw_calls,
      len(set(tsv_calls) ^ set(raw_calls)))

classes = {'imm8': 0, 'imm32': 0, 'register': 0,
           'memory': 0, 'other': 0, 'none': 0}
push58_pairs = []
for call_addr in tsv_calls:
    i = by_addr[call_addr]
    start = max(0, i - 8)
    for j in range(i - 1, start - 1, -1):
        mnem = instructions[j][2]
        if mnem.startswith('call') or mnem in (
                'ret', 'retn', 'retf', 'iret', 'iretd', 'int3'):
            start = j + 1
            break
    pushes = [instructions[j] for j in range(start, i)
              if instructions[j][2] == 'push']
    if not pushes:
        classes['none'] += 1
        continue
    row = pushes[-1]
    hb = row[1].hex()
    op = row[3].strip().lower().replace(' ', '').replace('0x', '')
    if hb.startswith('6a') and len(hb) == 4:
        val = int(hb[2:], 16)
        val = val - 0x100 if val >= 0x80 else val
        kind = 'imm8'
    elif hb.startswith('68') and len(hb) == 10:
        val = int.from_bytes(row[1][1:], 'little')
        kind = 'imm32'
    elif re.fullmatch(r'[0-9a-f]+', op):
        val = int(op, 16)
        kind = 'imm32'
    elif op in ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp'):
        val = None
        kind = 'register'
    elif '[' in op or 'ptr' in op:
        val = None
        kind = 'memory'
    else:
        val = None
        kind = 'other'
    classes[kind] += 1
    if kind == 'imm8' and val == 0x58:
        push58_pairs.append((row[0], call_addr))

expected_classes = {'imm8': 1062, 'imm32': 544, 'register': 1143,
                    'memory': 0, 'other': 0, 'none': 83}
check('classes_partition', sum(classes.values()) == 2832, classes)
check('class_expected', classes == expected_classes, classes)

known = {0x48be97, 0x52cbfb, 0x52ccdb, 0x52cdf1, 0x52cf46,
         0x59820a, 0x5d67c7, 0x6c103c, 0x6c14bc, 0x6f4134, 0x7274e2}
got = {addr for addr, _ in push58_pairs}
check('push58_11', len(push58_pairs) == 11, len(push58_pairs))
check('known_recovered', known == got, sorted(known ^ got))
check('ctor_absent', 0x5d5bd9 not in got, 0x5d5bd9)
check('ctor_distance_9',
      by_addr[0x5d5bf9] - by_addr[0x5d5bd9] == 9,
      by_addr[0x5d5bf9] - by_addr[0x5d5bd9])
check('offbyone_7c8e18', len(calls_to(0x7c8e18)) == 0,
      len(calls_to(0x7c8e18)))
check('push59_absent', all(not (
    row[2] == 'push' and row[1][:2] == b'\x6a'
    and row[1][2:3] == b'\x59')
    for call_addr in tsv_calls
    for row in [instructions[j]
                for j in range(max(0, by_addr[call_addr] - 8),
                               by_addr[call_addr])]), True)

for addr, expected_prev, expected_first in [
        (0x7c8e17, 0x7c8e16, 0x7c8e24),
        (0x7c9442, 0x7c9441, 0x7c946d),
        (0x7c946e, 0x7c946d, 0x7c94bb),
        (0x7d06e8, 0x7d06e7, 0x7d06ff)]:
    check('prevret_' + hex(addr), prev_ret(addr) == expected_prev,
          hex(prev_ret(addr)))
    check('firstret_' + hex(addr), first_ret(addr) == expected_first,
          hex(first_ret(addr)))

for target in (0x7c8e17, 0x7c9442, 0x7c946e, 0x7d06e8):
    check('calls_' + hex(target), len(calls_to(target)) > 0,
          len(calls_to(target)))
for target in (0x7c8e18, 0x7c9443, 0x7c946f, 0x7d06e9):
    check('offone_' + hex(target), len(calls_to(target)) == 0,
          len(calls_to(target)))

body = instructions[by_addr[0x7c9442]:by_addr[0x7c946d] + 1]
check('wrapper_calls',
      any(row[2] == 'call' and row[3].strip().lower() == '0x7c946e'
          for row in body)
      and any(row[2] == 'call' and row[3].strip().lower() == '0x7d06e8'
              for row in body), True)

for artifact in ('cardA.py', 'cardA.txt', 'cardB.py', 'cardB.txt'):
    data = (ROOT / '_r293/r293p' / artifact[:5] / artifact).read_bytes()
    check(artifact + '_cr_zero', data.count(b'\r') == 0,
          data.count(b'\r'))
    check(artifact + '_backtick_zero', data.count(bytes([96])) == 0,
          data.count(bytes([96])))

lines = [('PASS' if ok else 'FAIL') + ' ' + name + ' ' + str(value)
         for name, ok, value in checks]
passed = sum(ok for _, ok, _ in checks)
failed = len(checks) - passed
OUT_PATH.write_text('\n'.join(lines)
                    + '\n\nSUMMARY PASS=%d FAIL=%d TOTAL=%d\n'
                    % (passed, failed, len(checks)))
print('\n'.join(lines))
print('SUMMARY PASS=%d FAIL=%d TOTAL=%d' % (passed, failed, len(checks)))
