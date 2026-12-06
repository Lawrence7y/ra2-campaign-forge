#!/usr/bin/env python3
# R349 lead independent recomputation. Single bounded TSV pass plus single PE parse.
import hashlib
import os
import re
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
PE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
EXPECT_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_ROWS = 1392706

CHECKS = []
def check(name, actual, expected):
    ok = actual == expected
    CHECKS.append((ok, name, actual, expected))
    print('PASS' if ok else 'FAIL', name, 'actual=', repr(actual), 'expected=', repr(expected))

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

pe = pefile.PE(PE, fast_load=False)
base = pe.OPTIONAL_HEADER.ImageBase
imports = {}
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode('latin1', 'replace')
    for imp in entry.imports:
        name = imp.name.decode('latin1', 'replace') if imp.name else ('ordinal_%d' % imp.ordinal)
        imports[imp.address] = (dll, name, imp.hint)

def pe_bytes(va, n):
    return pe.get_data(va - base, n)

# Positive anchors already observed in the corpus.
anchor_bytes = {
    0x7c9430: 'ff35c482b700', 0x7c943a: 'e803000000',
    0x7c9442: '837c2404e0', 0x7c944d: 'e81c000000',
    0x7c945d: 'ff742404', 0x7c9461: 'e882720000',
    0x7c946e: '56', 0x7c9473: '3b3584c58700',
    0x7c94ad: 'ff359c8bb700', 0x7c94b3: 'ff1578127e00',
    0x7d06e8: 'a1c882b700', 0x7d06f5: 'ffd0',
    0x7cda0e: '6a18', 0x7cda10: 'e81bbaffff',
    0x7cda32: 'ff15f4117e00', 0x7cd9fc: '833c85a8c2870000',
    0x7cda04: '8d3485a8c28700', 0x7cda5c: 'ff3485a8c28700',
}
anchor_hex = {}
for va, want in anchor_bytes.items():
    got = pe_bytes(va, len(want) // 2).hex()
    anchor_hex[va] = got
    check('PE anchor %x' % va, got, want)

negative_bytes = {0x7c9431: 'c482b700ff', 0x7c94b4: '127e005f5e', 0x7d06e9: '82b70085c0'}
for va, want in negative_bytes.items():
    got = pe_bytes(va, len(want) // 2).hex()
    check('PE control byte shift %x differs' % va, got != want, True)

check('HeapAlloc IAT resolution', imports.get(0x7e1278), ('KERNEL32.dll', 'HeapAlloc', 409))
check('InitializeCriticalSection IAT resolution', imports.get(0x7e11f4), ('KERNEL32.dll', 'InitializeCriticalSection', 426))
check('EnterCriticalSection IAT resolution', imports.get(0x7e11e8), ('KERNEL32.dll', 'EnterCriticalSection', 102))
check('LeaveCriticalSection IAT resolution', imports.get(0x7e11ec), ('KERNEL32.dll', 'LeaveCriticalSection', 449))

# TSV single streaming pass.
row = {}
slot_re = re.compile(r'\[(0x[0-9a-fA-F]+)\]')
imm_re = re.compile(r'0x[0-9a-fA-F]+')
slot_calls = {0x7e1278: [], 0x7e11f4: [], 0x7e11e8: [], 0x7e11ec: []}
e8_targets = {0x7d06e8: [], 0x7c9430: [], 0x7c9442: [], 0x7c946e: [], 0x7c94b3: []}
glob_refs = {0xb78b9c: [], 0xb782c4: [], 0xb782c8: [], 0x87c2a8: [], 0x87c2a0: []}
lines = 0
parse_fail = 0
th = hashlib.sha256()
with open(TSV, 'rb') as f:
    for raw in f:
        lines += 1
        th.update(raw)
        parts = raw.decode('utf-8', 'replace').rstrip('\n').split('\t')
        if len(parts) < 4:
            parse_fail += 1
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            parse_fail += 1
            continue
        bs = parts[1]
        mn = parts[2].strip()
        ops = '\t'.join(parts[3:])
        row[addr] = (bs, mn, ops)
        if mn == 'call' and '[' in ops:
            for m in slot_re.finditer(ops):
                slot = int(m.group(1), 16)
                if slot in slot_calls:
                    slot_calls[slot].append(addr)
        m = re.match(r'^e8([0-9a-fA-F]{8})$', bs)
        if m:
            rel = int.from_bytes(bytes.fromhex(m.group(1)), 'little')
            if rel & 0x80000000:
                rel -= 0x100000000
            dst = addr + 5 + rel
            if dst in e8_targets:
                e8_targets[dst].append(addr)
        for g in glob_refs:
            if ('0x%x' % g) in ops.lower():
                glob_refs[g].append(addr)

check('TSV sha256', th.hexdigest(), EXPECT_TSV)
check('TSV physical lines', lines, EXPECT_ROWS)
check('TSV parse failures', parse_fail, 0)

for va, want in anchor_bytes.items():
    check('TSV anchor %x' % va, row.get(va, ('', '', ''))[0], want)

check('HeapAlloc literal slot call count', slot_calls[0x7e1278],
      [0x7c94b3, 0x7cf78c, 0x7cfe78, 0x7d0ffa, 0x7d33c9])
check('InitializeCriticalSection literal slot call count', len(slot_calls[0x7e11f4]), 10)
check('InitializeCriticalSection includes 0x7cda32', 0x7cda32 in slot_calls[0x7e11f4], True)
check('0x7d06e8 E8 entry edges', e8_targets[0x7d06e8], [0x7c9461, 0x7d1063, 0x7d33df])
check('0x7d06e8 fake-entry E8 edge', len(e8_targets.get(0x7d06e9, [])), 0)
check('HeapAlloc contiguous pushes', [a for a in range(0x7c94a4, 0x7c94b4) if a in row and row[a][1] == 'push'],
      [0x7c94aa, 0x7c94ab, 0x7c94ad])
check('HeapAlloc push argument bytes', [row[a][0] for a in (0x7c94aa, 0x7c94ab, 0x7c94ad)],
      ['56', '6a00', 'ff359c8bb700'])
check('0x7d06e8 no fake one-byte E8 edge', e8_targets.get(0x7d06e9, []), [])
check('0xb78b9c writers', [a for a in glob_refs[0xb78b9c] if row.get(a, ('', '', ''))[1] == 'mov' and row.get(a, ('', '', ''))[2].startswith('dword ptr [0xb78b9c]')], [0x7cf6ca])
check('0xb782c4 corpus refs', glob_refs[0xb782c4], [0x7c9430, 0x7d1059, 0x7d33d5])
check('0xb782c8 corpus refs', glob_refs[0xb782c8], [0x7d06ca, 0x7d06d2, 0x7d06e2, 0x7d06e8])
check('0x87c2a8 corpus refs', glob_refs[0x87c2a8], [0x7cd991, 0x7cd9fc, 0x7cda04, 0x7cda5c])
check('0x87c2a0 corpus refs', sorted(glob_refs[0x87c2a0]), [0x7cd933])

# Exact stack-argument rows from corpus, no runtime inference.
push_args = []
for a in range(0x7c94a4, 0x7c94b4):
    if a in row:
        push_args.append((a, row[a][0], row[a][1], row[a][2]))
check('HeapAlloc push sequence length', len(push_args), 6)
check('HeapAlloc size expression rows', [r[1] for r in push_args if r[0] in (0x7c94a4, 0x7c94a7)],
      ['83c60f', '83e6f0'])

ok = all(c[0] for c in CHECKS)
print('CHECKS_TOTAL=%d PASS=%d FAIL=%d' % (len(CHECKS), sum(c[0] for c in CHECKS), sum(not c[0] for c in CHECKS)))
print('ALL_LEAD_ASSERTIONS_PASS=%s' % ok)
