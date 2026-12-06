#!/usr/bin/env python3
# R350 lead independent recomputation. Single bounded TSV pass plus single PE parse.
# Verifies the key claims of Card A (0x7cd9f5 body field layout) and
# Card B (0xb782c8 writer and three callers) from raw corpus bytes.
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

check('PE sha256', sha256_file(PE), EXPECT_PE)
check('image base', hex(base), '0x400000')
check('TSV sha256', sha256_file(TSV), EXPECT_TSV)

# Positive PE anchors used by both cards.
anchor_bytes = {
    0x7cd9f4: 'c3', 0x7cd9f5: '55', 0x7cda10: 'e81bbaffff',
    0x7cda15: '8bf8', 0x7cda17: '59', 0x7cda18: '85ff', 0x7cda1a: '7508',
    0x7cda1c: '6a11', 0x7cda38: '893e', 0x7cda2b: '833e00',
    0x7cda32: 'ff15f4117e00', 0x7cda4d: 'ff15e8117e00', 0x7cda55: 'c3',
    0x7d06c6: '8b44240c', 0x7d06ca: '8b35c882b700', 0x7d06d2: 'a3c882b700',
    0x7d06e1: 'c3', 0x7d06e8: 'a1c882b700',
    0x7c9461: 'e882720000', 0x7d1063: 'e880f6ffff', 0x7d33df: 'e804d3ffff',
}
for va, want in anchor_bytes.items():
    check('PE anchor %x' % va, pe_bytes(va, len(want) // 2).hex(), want)

# Card A quoted-byte negative control: 0x7cda15 is NOT mov esi,eax (8bf0).
check('7cda15 is mov edi,eax not mov esi,eax',
      pe_bytes(0x7cda15, 2).hex() != '8bf0', True)
# Card A: 0x7cda1a is jne (75), not je (74).
check('7cda1a is jne not je', pe_bytes(0x7cda1a, 1).hex(), '75')

check('IAT 0x7e11f4', imports.get(0x7e11f4), ('KERNEL32.dll', 'InitializeCriticalSection', 426))
check('IAT 0x7e11e8', imports.get(0x7e11e8), ('KERNEL32.dll', 'EnterCriticalSection', 102))

# Single bounded TSV streaming pass.
row = {}
lines = 0
parse_fail = 0
th = hashlib.sha256()
cit = []      # corpus references to 0xb782c8
e8_to_cb = [] # E8 edges targeting 0x7d06e8
imm_refs_87c2a8 = []
imm_refs_87c2a0 = []
slot_7e11f4 = []
slot_7e11e8 = []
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
        opl = ops.lower()
        if '0xb782c8' in opl:
            cit.append((addr, bs, mn, ops))
        if '0x87c2a8' in opl:
            imm_refs_87c2a8.append(addr)
        if '0x87c2a0' in opl:
            imm_refs_87c2a0.append(addr)
        if mn == 'call' and '0x7e11f4' in opl:
            slot_7e11f4.append(addr)
        if mn == 'call' and '0x7e11e8' in opl:
            slot_7e11e8.append(addr)
        m = re.match(r'^e8([0-9a-fA-F]{8})$', bs)
        if m:
            rel = int.from_bytes(bytes.fromhex(m.group(1)), 'little')
            if rel & 0x80000000:
                rel -= 0x100000000
            if addr + 5 + rel == 0x7d06e8:
                e8_to_cb.append(addr)

check('TSV sha256 (stream)', th.hexdigest(), EXPECT_TSV)
check('TSV physical lines', lines, EXPECT_ROWS)
check('TSV parse failures', parse_fail, 0)

# --- Card A recompute ---
for va, want in anchor_bytes.items():
    if va in (0x7cd9f4, 0x7cd9f5, 0x7cda10, 0x7cda15, 0x7cda17, 0x7cda18,
              0x7cda1a, 0x7cda1c, 0x7cda38, 0x7cda2b, 0x7cda32, 0x7cda4d, 0x7cda55):
        check('TSV anchor %x' % va, row.get(va, ('', '', ''))[0], want)

bodyA = [a for a in sorted(row) if 0x7cd9f4 <= a <= 0x7cda55]
check('Card A body row count 0x7cd9f4..0x7cda55', len(bodyA), 38)
check('Card A body starts at 0x7cd9f4', bodyA[0], 0x7cd9f4)
check('Card A body ends at 0x7cda55', bodyA[-1], 0x7cda55)
check('TSV 0xcda15 mnemonic/ops', row.get(0x7cda15, ('', '', ''))[1:], ('mov', 'edi, eax'))

# Only one object store into [esi] in the body; no esi+4/8/12/16/20 stores.
esi_stores = [(a, row[a]) for a in bodyA
              if row[a][1] == 'mov' and re.match(r'^dword ptr \[esi', row[a][2])]
check('Card A single object store', [a for a, _ in esi_stores], [0x7cda38])
check('Card A object store bytes/value', esi_stores[0][1], ('893e', 'mov', 'dword ptr [esi], edi'))

# No store into global 0x87c2a8 or 0x87c2a0 in body.
def is_global_store(r):
    return r[1] == 'mov' and r[2].startswith('dword ptr [0x87c2a')
check('Card A no global table store in body',
      [a for a in bodyA if is_global_store(row[a])], [])

# Allocation test / branch association.
check('Card A test edi,edi', row.get(0x7cda18, ('', '', ''))[1:], ('test', 'edi, edi'))
check('Card A jne 0x7cda24', row.get(0x7cda1a, ('', '', ''))[1:], ('jne', '0x7cda24'))
check('Card A failure block byte', row.get(0x7cda1c, ('', '', ''))[0], '6a11')

# IAT calls in body.
check('Card A IAT calls in body',
      [a for a in bodyA if row[a][1] == 'call' and '0x7e11' in row[a][2]],
      [0x7cda32, 0x7cda4d])
check('Card A 0x87c2a8 refs in body', [a for a in bodyA if a in imm_refs_87c2a8],
      [0x7cd9fc, 0x7cda04])
check('Card A 0x87c2a0 IAT slot outside body', imm_refs_87c2a0, [0x7cd933])

# --- Card B recompute ---
check('Card B total 0xb782c8 refs', len(cit), 4)
check('Card B 0xb782c8 ref addresses', [c[0] for c in cit],
      [0x7d06ca, 0x7d06d2, 0x7d06e2, 0x7d06e8])
check('Card B writer is 0x7d06d2', cit[1][1:], ('a3c882b700', 'mov', 'dword ptr [0xb782c8], eax'))
check('Card B writer source row', row.get(0x7d06c6, ('', '', ''))[:2], ('8b44240c', 'mov'))
check('Card B writer source operand', row.get(0x7d06c6, ('', '', ''))[2], 'eax, dword ptr [esp + 0xc]')

# Writer body 0x7d0681..0x7d06e1.
bodyW = [a for a in sorted(row) if 0x7d0681 <= a <= 0x7d06e1]
check('Card B writer body row count', len(bodyW), 44)
check('Card B writer body boundaries', (bodyW[0], bodyW[-1]), (0x7d0681, 0x7d06e1))
check('Card B no IAT call in writer body',
      [a for a in bodyW if row[a][1] == 'call' and '0x7e11' in row[a][2]], [])

# Three callers of 0x7d06e8 and their result handling.
check('Card B E8 edges to 0x7d06e8', e8_to_cb, [0x7c9461, 0x7d1063, 0x7d33df])
for call, (start, end, cnt) in {
    0x7c9461: (0x7c9442, 0x7c946d, 16),
    0x7d1063: (0x7d0f45, 0x7d107c, 125),
    0x7d33df: (0x7d3374, 0x7d33fc, 54),
}.items():
    b = [a for a in sorted(row) if start <= a <= end]
    check('Card B caller %x body count' % call, (b[0], b[-1], len(b)), (start, end, cnt))

# Result handling bytes immediately after each call: test, pop, branch.
after = {}
for call in (0x7c9461, 0x7d1063, 0x7d33df):
    seq = []
    a = call + 5
    for _ in range(3):
        if a in row:
            seq.append(row[a][0])
        a += 1 if a in row else 0
        # advance to next present address
        while a not in row and a < call + 40:
            a += 1
    after[call] = seq
check('Card B 0x7c9461 result handling', after[0x7c9461][:3], ['85c0', '59', '75de'])
check('Card B 0x7d1063 result handling', after[0x7d1063][:3], ['85c0', '59', '0f8504ffffff'])
check('Card B 0x7d33df result handling', after[0x7d33df][:3], ['85c0', '59', '7414'])
check('Card B result handling sequences differ',
      len(set(tuple(v[:3]) for v in after.values())), 3)

ok = all(c[0] for c in CHECKS)
print('CHECKS_TOTAL=%d PASS=%d FAIL=%d' % (len(CHECKS), sum(c[0] for c in CHECKS), sum(not c[0] for c in CHECKS)))
print('ALL_LEAD_ASSERTIONS_PASS=%s' % ok)
