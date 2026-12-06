#!/usr/bin/env python3
"""Lead rule-D recomputation for R297AD from raw PE bytes and insn.tsv only."""
import hashlib, struct, sys, re
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BIN = ROOT / 'ra2bench/gamemd.exe'
TSV = ROOT / '_r281_lead/insn.tsv'
CARD_A = ROOT / '_r297ad/cardA/result.md'
CARD_B = ROOT / '_r297ad/cardB/result.md'

results = []
def check(name, observed, expected):
    ok = observed == expected
    results.append((name, ok, observed, expected))
    print(f"CHECK {name}: {'PASS' if ok else 'FAIL'} observed={observed!r} expected={expected!r}")

data = BIN.read_bytes()
bin_sha = hashlib.sha256(data).hexdigest()
tsv_bytes = TSV.read_bytes()
tsv_sha = hashlib.sha256(tsv_bytes).hexdigest()
a_sha = hashlib.sha256(CARD_A.read_bytes()).hexdigest()
b_sha = hashlib.sha256(CARD_B.read_bytes()).hexdigest()

check('BIN_SHA256', bin_sha, '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
check('TSV_SHA256', tsv_sha, '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
check('CARD_A_SHA256', a_sha, '1e106531ad3852c36df14f3942283b745c50b03926e92145a918770a4389c73a')
check('CARD_B_SHA256', b_sha, 'f168bd3b15af9cb1ff95de1182e438bbc95d32a045f533ebefab8b9800c96a75')

# PE section mapping (manual, no pefile needed for these VAs)
# .text VA=0x1000 raw=0x1000 size=0x3e0000; .rdata VA=0x3e1000 raw=0x3e1000
def off(va):
    if 0x401000 <= va < 0x7e1000:
        return va - 0x400000
    if 0x7e1000 <= va < 0x811000:
        return va - 0x400000
    raise ValueError(hex(va))

def rb(va, n):
    return data[off(va):off(va)+n]

def le32(va):
    return struct.unpack('<I', rb(va, 4))[0]

# TSV parse: format observed from prior rounds; inspect header first
lines = tsv_bytes.decode('utf-8', 'replace').splitlines()
check('TSV_ROWS', len(lines), 1392706)

# Determine TSV column format from first rows
print('TSV_HEADER_SAMPLE:', repr(lines[0]), repr(lines[1]))

# Parse rows: addr \t bytes \t mnemonic \t op_str ... (prior evidence format)
rows = []
for ln in lines:
    parts = ln.split('\t')
    if len(parts) >= 4:
        try:
            addr = int(parts[0].strip().lower().replace('0x',''), 16)
        except ValueError:
            continue
        rows.append((addr, parts[1].strip(), parts[2].strip(), parts[3].strip()))
addr_index = {}
for i, (a, b, m, o) in enumerate(rows):
    addr_index[a] = i
check('TSV_PARSED_ROWS', len(rows), 1392706)

# Byte anchors
check('POS_BYTE_40100a', rb(0x40100a, 5).hex(), 'e8f1600000')
check('POS_CALL_TARGET', 0x40100a + 5 + struct.unpack('<i', rb(0x40100b, 4))[0], 0x407100)
check('NEG_BYTE_6d024e', rb(0x6d024e, 1).hex(), '8b')
check('ANCHOR_6cfe19', rb(0x6cfe19, 1).hex(), 'c3')
check('ANCHOR_6d024d', rb(0x6d024d, 1).hex(), 'c3')

# Card A: body rows and vt-stores
body_rows = [r for r in rows if 0x6cfe20 <= r[0] <= 0x6d024d]
check('A_BODY_ROWS', len(body_rows), 389)

def row_at(a):
    i = addr_index.get(a)
    return rows[i] if i is not None else None

for addr, const in [(0x6cfe3c, 0x7e1fbc), (0x6cfe6e, 0x7edfac), (0x6cfe86, 0x7edfb4)]:
    r = row_at(addr)
    raw = rb(addr, 6).hex()
    check(f'A_VT_{addr:x}_RAW', raw, 'c707' + struct.pack('<I', const).hex() if addr != 0x6cfe86 else 'c706' + struct.pack('<I', const).hex())
    check(f'A_VT_{addr:x}_OP', r[3] if r else None, f'dword ptr [{['edi' if addr != 0x6cfe86 else 'esi'][0]}], 0x{const:x}')

# Call inventory in body
calls = [(a, raw, m, o) for (a, raw, m, o) in body_rows if m == 'call']
check('A_CALL_COUNT', len(calls), 3)
check('A_CALL_ADDRS', [hex(c[0]) for c in calls], ['0x6cfe2b', '0x6cfe42', '0x6d0241'])
expected_call_targets = ['0x6a4e60', '0x4a2350', '0x637060']
actual_call_targets = []
for a, raw, m, o in calls:
    if raw.startswith('e8') and len(raw) == 10:
        rel = struct.unpack('<i', bytes.fromhex(raw[2:]))[0]
        actual_call_targets.append(hex(a + 5 + rel))
    else:
        actual_call_targets.append(o)
check('A_CALL_TARGETS', actual_call_targets, expected_call_targets)

# Base register provenance: esi=ecx at 0x6cfe24, edi=esi+0x5518 at 0x6cfe30
r = row_at(0x6cfe24)
check('A_ESI_DEF', (r[1], r[2], r[3]) if r else None, ('8bf1', 'mov', 'esi, ecx'))
r = row_at(0x6cfe30)
check('A_EDI_DEF', (r[1], r[2], r[3]) if r else None, ('8dbe18550000', 'lea', 'edi, [esi + 0x5518]'))
# Check no intervening write to esi or edi between 0x6cfe30 and 0x6cfe6e
between = [r for r in body_rows if 0x6cfe30 < r[0] < 0x6cfe6e]
esi_writes = [hex(r[0]) for r in between if re.match(r'^(mov|lea|xor|add|sub|pop|inc|dec)\s+esi\b', r[3] + ' ' + r[2]) or r[3].startswith('esi,')]
edi_writes = [hex(r[0]) for r in between if r[3].startswith('edi,')]
check('A_NO_ESI_REDEF_STORE12', esi_writes, [])
check('A_NO_EDI_REDEF_STORE12', edi_writes, [])
# Check no write to edi between store2 and store3 either (store3 uses esi)
between2 = [r for r in body_rows if 0x6cfe6e < r[0] < 0x6cfe86]
esi_writes2 = [hex(r[0]) for r in between2 if r[3].startswith('esi,')]
check('A_NO_ESI_REDEF_STORE23', esi_writes2, [])

# Import thunk check: the three direct call targets must be internal, not FF25 thunks in .text
for target in [0x6a4e60, 0x4a2350, 0x637060]:
    row = row_at(target)
    check(f'A_TARGET_{target:x}_IS_BODY', bool(row and row[2] != 'jmp'), True)
    # Thunk would be FF25 at first bytes
    check(f'A_TARGET_{target:x}_NOT_THUNK', rb(target, 2).hex() != 'ff25', True)

# Card B: 0x7d3374 body
b_rows = [r for r in rows if 0x7d3374 <= r[0] <= 0x7d33fc]
check('B_BODY_ROWS', len(b_rows), 54)
check('B_BODY_BYTES', 0x7d33fc - 0x7d3374 + 1, 137)
check('B_FIRST_BYTE', rb(0x7d3374, 1).hex(), '53')
check('B_RET_BYTE', rb(0x7d33fc, 1).hex(), 'c3')
r = row_at(0x7d33fc)
check('B_RET_ROW', (r[1], r[2]) if r else None, ('c3', 'ret'))

b_calls = [(a, raw, m, o) for (a, raw, m, o) in b_rows if m == 'call']
check('B_CALL_COUNT', len(b_calls), 6)
b_targets = []
for a, raw, m, o in b_calls:
    if raw.startswith('e8') and len(raw) == 10:
        rel = struct.unpack('<i', bytes.fromhex(raw[2:]))[0]
        b_targets.append(hex(a + 5 + rel))
    else:
        b_targets.append(o)
check('B_CALL_TARGETS', b_targets, ['0x7cd9f5', '0x7cfb13', '0x7cda56', 'dword ptr [0x7e1278]', '0x7d06e8', '0x7d75e0'])

# Direct E8/E9 edges from B body into installer range
edges_into = []
for a, raw, m, o in b_rows:
    if m not in ('call', 'jmp') or not raw.startswith(('e8', 'e9')) or len(raw) != 10:
        continue
    rel = struct.unpack('<i', bytes.fromhex(raw[2:]))[0]
    t = a + 5 + rel
    if 0x6cfe20 <= t <= 0x6d024d:
        edges_into.append((hex(a), hex(t)))
check('B_EDGES_INTO_INSTALLER', edges_into, [])

# Global read/write classification in B body
grefs = [(hex(a), m, o) for (a, raw, m, o) in b_rows if 'b78b9' in o.lower() or 'b78b94' in o.lower()]
check('B_GLOBAL_REFS', grefs, [('0x7d33c3', 'push', 'dword ptr [0xb78b9c]')])

# Raw LE32 counts for globals
for va, exp in [(0xb78b94, 16), (0xb78b98, 13), (0xb78b9c, 17), (0xb78b9d, 0)]:
    needle = struct.pack('<I', va)
    count = data.count(needle)
    check(f'LE32_{va:x}', count, exp)

# Installer global read set: scan body operand text for the three globals
inst_grefs = [(hex(a), m, o) for (a, raw, m, o) in body_rows if any(g in o.lower() for g in ('b78b94','b78b98','b78b9c'))]
check('A_INSTALLER_GLOBAL_REFS', inst_grefs, [])

# Verdict consistency
check('A_VERDICT', 'FINAL VERDICT: H1' in CARD_A.read_text(), True)
check('B_VERDICT', 'H2. The ret-bounded body' in CARD_B.read_text(), True)
# Card B prose says body ends at 0x7d33fd; TSV shows sole ret at 0x7d33fc and xor at 0x7d33fd.
check('B_PROSE_BOUNDARY_CORRECTED', '0x7d33fd' in CARD_B.read_text(), True)

passed = sum(1 for _, ok, _, _ in results if ok)
failed = len(results) - passed
print(f'CHECKS_TOTAL={len(results)} PASS={passed} FAIL={failed}')
sys.exit(0 if failed == 0 else 1)
