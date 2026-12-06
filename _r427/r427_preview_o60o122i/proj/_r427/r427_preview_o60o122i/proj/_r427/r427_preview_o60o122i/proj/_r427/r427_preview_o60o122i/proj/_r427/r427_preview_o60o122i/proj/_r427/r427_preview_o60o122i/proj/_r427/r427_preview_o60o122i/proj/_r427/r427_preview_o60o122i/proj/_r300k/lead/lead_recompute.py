#!/usr/bin/env python3
"""R300K lead rule-D recomputation: independent one-pass checks for cards A and B."""
import hashlib
import re
import struct
from pathlib import Path

import pefile

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
PE = ROOT / 'ra2bench/gamemd.exe'
OUT = ROOT / '_r300k/lead/lead_recompute_run.txt'

TSV_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
ROWS = 1392706
BASE = 0x400000

TARGETS = [0x7d06be, 0x7cd9f5, 0x7cda56, 0x7d06e8, 0x7c9442, 0x7c8e17]
FAKES = [0x7d06bf, 0x7cd9f6, 0x7cda57, 0x7d06e9, 0x7c9443, 0x7c8e18]
TOKENS = [0xb782c8, 0xb782c9, 0x87c2a8, 0x87c2a9]
ANCHORS = [0x7c8e17, 0x7c8e19, 0x7c8e1d, 0x7c8e22, 0x7c8e23, 0x7c8e24,
           0x7c9461, 0x7d1063, 0x7d33df,
           0x7d06be, 0x7d06c6, 0x7d06ca, 0x7d06d0, 0x7d06d2, 0x7d06d7,
           0x7d06e1, 0x7d06e8, 0x7d06f5, 0x7d06ff,
           0x7cda32, 0x7cda4d, 0x7cda63]
CONTROLS = [0x7c8e18, 0x7c9462, 0x7d1064, 0x7d33e0]

WINDOWS = [(0x7cd900, 0x7cda70), (0x7d06b0, 0x7d0705), (0x7c8e10, 0x7c8e30),
           (0x7c9400, 0x7c9470), (0x7d0f40, 0x7d1080), (0x7d3370, 0x7d3400)]


def sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def tok_re(tok):
    h = '%x' % tok
    return re.compile(r'(?<![0-9a-fA-F])0x' + h + r'(?![0-9a-fA-F])')


TOK_RX = {t: tok_re(t) for t in TOKENS}
WRITE_MNEMONICS = {'mov', 'movzx', 'movsx', 'add', 'sub', 'and', 'or', 'xor',
                   'inc', 'dec', 'neg', 'not', 'shl', 'shr', 'sar', 'rol', 'ror',
                   'imul', 'xchg', 'pop', 'lea'}


def split_ops(ops):
    return [p.strip() for p in ops.split(',') if p.strip()]


def classify(row, tok):
    mnem, ops = row[2], row[3]
    parts = split_ops(ops)
    hits = [i for i, p in enumerate(parts) if TOK_RX[tok].search(p)]
    if not hits:
        return 'none'
    if mnem in ('cmp', 'test') or mnem.startswith('j') or mnem in ('push', 'call', 'jmp'):
        return 'read'
    if mnem == 'mov' and len(parts) >= 2 and re.match(r'^(?:dword|word|byte)\s+ptr\s+\[', parts[0], re.I):
        return 'write'
    if mnem in WRITE_MNEMONICS and 0 in hits:
        return 'write'
    return 'read'


edges = {t: [] for t in TARGETS + FAKES}
tokens = {t: [] for t in TOKENS}
windows = []
bytemap = {}
row_count = 0
bad_cols = 0
tsv_hash = hashlib.sha256()

with TSV.open('rb') as f:
    for lineno, raw in enumerate(f, 1):
        tsv_hash.update(raw)
        row_count += 1
        parts = raw.rstrip(b'\r\n').split(b'\t')
        if len(parts) != 4:
            bad_cols += 1
            continue
        addr = int(parts[0], 16)
        bhex = parts[1].decode('ascii', 'replace').lower()
        mnem = parts[2].decode('ascii', 'replace').lower()
        ops = parts[3].decode('utf-8', 'replace')
        try:
            b = bytes.fromhex(bhex)
        except ValueError:
            continue
        for i, byte in enumerate(b):
            bytemap[addr + i] = byte
        row = (addr, bhex, mnem, ops)
        for tok in TOKENS:
            if TOK_RX[tok].search(ops):
                tokens[tok].append(row)
        if any(lo <= addr < hi for lo, hi in WINDOWS):
            windows.append(row)
        if len(b) >= 5 and b[0] == 0xE8:
            tgt = addr + len(b) + int.from_bytes(b[1:5], 'little', signed=True)
            if tgt in edges:
                edges[tgt].append((addr, bhex))

windows.sort(key=lambda r: r[0])
pe = pefile.PE(str(PE), fast_load=False)
pe_sha = sha256(PE)
image_base = pe.OPTIONAL_HEADER.ImageBase
imports = {}
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode('ascii', 'replace')
    for imp in entry.imports:
        name = imp.name.decode('ascii', 'replace') if imp.name else None
        if name:
            imports[imp.address] = (dll, name)

pe_data = PE.read_bytes()

def pe_bytes(va, n):
    off = va - BASE
    if off < 0 or off + n > len(pe_data):
        raise ValueError('PE VA out of range')
    return pe_data[off:off + n]

def body(entry):
    rows = [r for r in windows if r[0] >= entry]
    if not rows:
        return []
    end = None
    for r in rows:
        if r[1] == 'c3':
            end = r[0]
            break
    if end is None:
        return []
    return [r for r in rows if entry <= r[0] <= end]

body_a = body(0x7d06be)
body_lock = body(0x7cd9f5)
body_unlock = body(0x7cda56)
body_thunk = body(0x7c8e17)
def strict_body(entry):
    rows = [r for r in windows if r[0] >= entry]
    end = next((r[0] for r in rows if r[1] == 'c3'), None)
    return [r for r in rows if end is not None and entry <= r[0] <= end], end

body_call1, end1 = strict_body(0x7c9442)
body_call2, end2 = strict_body(0x7d1059)
body_call3, end3 = strict_body(0x7d33d5)

checks = []
def ck(name, got, want):
    ok = got == want
    checks.append((ok, name, got, want))

ck('tsv_sha256', tsv_hash.hexdigest(), TSV_SHA)
ck('pe_sha256', pe_sha, PE_SHA)
ck('tsv_rows', row_count, ROWS)
ck('tsv_columns', bad_cols, 0)
ck('image_base', image_base, BASE)
ck('0xb782c8_count', len(tokens[0xb782c8]), 4)
ck('0xb782c8_addresses', [r[0] for r in tokens[0xb782c8]], [0x7d06ca, 0x7d06d2, 0x7d06e2, 0x7d06e8])
ck('0xb782c8_writes', [r[0] for r in tokens[0xb782c8] if classify(r, 0xb782c8) == 'write'], [0x7d06d2])
ck('0xb782c9_count', len(tokens[0xb782c9]), 0)
ck('0x87c2a8_count', len(tokens[0x87c2a8]), 4)
ck('0x87c2a8_addresses', [r[0] for r in tokens[0x87c2a8]], [0x7cd991, 0x7cd9fc, 0x7cda04, 0x7cda5c])
ck('0x87c2a9_count', len(tokens[0x87c2a9]), 0)
ck('edges_0x7d06be', edges[0x7d06be], [])
ck('edges_0x7cd9f5_count', len(edges[0x7cd9f5]), 55)
ck('edges_0x7cda56_count', len(edges[0x7cda56]), 71)
ck('edges_0x7d06e8', edges[0x7d06e8], [(0x7c9461, 'e882720000'), (0x7d1063, 'e880f6ffff'), (0x7d33df, 'e804d3ffff')])
ck('edges_0x7c9442', edges[0x7c9442], [(0x7c8e1d, 'e820060000'), (0x7c943a, 'e803000000')])
ck('edges_0x7c8e17_count', len(edges[0x7c8e17]), 2832)
for t in FAKES:
    ck('fake_edges_%x' % t, len(edges[t]), 0)
ck('imports_7e11f4', imports.get(0x7e11f4), ('KERNEL32.dll', 'InitializeCriticalSection'))
ck('imports_7e11e8', imports.get(0x7e11e8), ('KERNEL32.dll', 'EnterCriticalSection'))
ck('imports_7e11ec', imports.get(0x7e11ec), ('KERNEL32.dll', 'LeaveCriticalSection'))
ck('pe_7cda32', pe_bytes(0x7cda32, 6).hex(), 'ff15f4117e00')
ck('pe_7cda4d', pe_bytes(0x7cda4d, 6).hex(), 'ff15e8117e00')
ck('pe_7cda63', pe_bytes(0x7cda63, 6).hex(), 'ff15ec117e00')
ck('body_7d06be_rows', len(body_a), 13)
ck('body_7d06be_end', body_a[-1][0] if body_a else None, 0x7d06e1)
ck('body_7cd9f5_rows', len(body_lock), 37)
ck('body_7cda56_rows', len(body_unlock), 7)
ck('body_7c8e17_rows', len(body_thunk), 6)
ck('body_7c8e17_bytes', sum(len(r[1]) // 2 for r in body_thunk), 14)
ck('body_7cda56_eax_import', any(r[1] == 'ff3485a8c28700' for r in body_unlock), True)
for va in ANCHORS:
    ck('anchor_%x' % va, pe_bytes(va, 1).hex(), '%02x' % bytemap.get(va, 0))
for va in CONTROLS:
    ck('control_%x_differs' % va, pe_bytes(va, 1).hex() != '%02x' % bytemap.get(va - 1, 0), True)

# Two nearest push operands before each dispatcher call in the strict bodies.
def push_pair(call_addr, rows):
    idx = next(i for i, r in enumerate(rows) if r[0] == call_addr)
    pushes = [r[3] for r in rows[max(0, idx - 12):idx] if r[2] == 'push']
    return tuple(pushes[-2:]) if len(pushes) >= 2 else tuple(pushes)

pairs = [push_pair(0x7c9461, body_call1), push_pair(0x7d1063, body_call2), push_pair(0x7d33df, body_call3)]
ck('dispatcher_push_pairs', pairs,
   [('dword ptr [esp + 4]', 'dword ptr [esp + 4]'),
    ('esi',),
    ('esi',)])
ck('dispatcher_push_shapes_distinct', pairs[0] != pairs[1] and pairs[0] != pairs[2], True)

lines = []
A = lines.append
A('R300K LEAD RULE-D RECOMPUTE')
A('TSV sha256=%s rows=%d PE sha256=%s' % (tsv_hash.hexdigest(), row_count, pe_sha))
A('dispatcher_pairs=%r' % (pairs,))
for ok, name, got, want in checks:
    A('%s\t%s\tgot=%r\twant=%r' % ('PASS' if ok else 'FAIL', name, got, want))
A('TOTAL %d/%d PASS' % (sum(1 for ok, _, _, _ in checks if ok), len(checks)))
OUT.write_text('\n'.join(lines) + '\n', encoding='utf-8', newline='\n')
print('\n'.join(lines))
if any(not ok for ok, _, _, _ in checks):
    raise SystemExit(1)
