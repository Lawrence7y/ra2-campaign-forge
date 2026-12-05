#!/usr/bin/env python3
# R348 lead independent recomputation (Rule D) for cards A and B.
import hashlib
import struct
import os
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
PE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
EXP_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TRACKED = (0xb78b88, 0xb78b90, 0xb78b98)
passes = 0
fails = 0

def chk(name, cond, detail=''):
    global passes, fails
    ok = bool(cond)
    if ok:
        passes += 1
    else:
        fails += 1
    print(('PASS' if ok else 'FAIL'), name, detail)

def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

# --- hashes and row corpus (single bounded TSV pass, no capstone detail) ---
tsv_sha, pe_sha = sha(TSV), sha(PE)
chk('cardAB TSV sha', tsv_sha == EXP_TSV, tsv_sha)
chk('cardAB PE sha', pe_sha == EXP_PE, pe_sha)
rows = []
physical = 0
parse_fail = 0
with open(TSV, 'r', encoding='utf-8', errors='replace') as fh:
    for line in fh:
        physical += 1
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            parse_fail += 1
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            parse_fail += 1
            continue
        rows.append((a, p[1].lower(), p[2].lower(), p[3]))
rows.sort()
byaddr = {r[0]: r for r in rows}
chk('cardAB TSV lines', physical == 1392706, str(physical))
chk('cardAB TSV rows parsed', len(rows) == 1392706, str(len(rows)))
chk('cardAB TSV parse failures', parse_fail == 0, str(parse_fail))

# --- PE/imports ---
pe = pefile.PE(PE, fast_load=False)
image_base = pe.OPTIONAL_HEADER.ImageBase
chk('cardAB image base', image_base == 0x400000, hex(image_base))
imports = {}
for ent in pe.DIRECTORY_ENTRY_IMPORT:
    dll = ent.dll.decode('latin1')
    for imp in ent.imports:
        name = imp.name.decode('latin1') if imp.name else '<ORDINAL_%d>' % imp.ordinal
        imports[imp.address] = (dll, name, imp.hint)
for slot, exp in [(0x7e11e8, ('KERNEL32.dll', 'EnterCriticalSection', 102)),
                  (0x7e11ec, ('KERNEL32.dll', 'LeaveCriticalSection', 449)),
                  (0x7e11f4, ('KERNEL32.dll', 'InitializeCriticalSection', 426)),
                  (0x7e1278, ('KERNEL32.dll', 'HeapAlloc', 409)),
                  (0x7e127c, ('KERNEL32.dll', 'HeapFree', 415))]:
    chk('cardAB import slot ' + hex(slot), imports.get(slot) == exp, str(imports.get(slot)))

def pe_bytes(va, n):
    rva = va - image_base
    sec = next((s for s in pe.sections if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)), None)
    if sec is None:
        return None
    off = sec.PointerToRawData + (rva - sec.VirtualAddress)
    return pe.__data__[off:off+n]

def body(entry):
    idx = None
    for i, r in enumerate(rows):
        if r[0] == entry:
            idx = i
            break
    if idx is None:
        return None
    lo = None
    for i in range(idx - 1, -1, -1):
        if rows[i][2] == 'ret':
            lo = i
            break
    hi = None
    for i in range(idx, len(rows)):
        if rows[i][2] == 'ret':
            hi = i
            break
    if lo is None or hi is None:
        return None
    return rows[lo+1:hi+1]

# --- Card A: body membership, imports, tracked globals, vtable-like writes, edges ---
expected_bodies = {
    0x7c9430: (0x7c9430, 0x7c9441, 6, 0),
    0x7cd917: (0x7cd90c, 0x7cd93b, 13, 1),
    0x7c93e8: (0x7c93e8, 0x7c9416, 20, 0),
}
for target, (start, end, count, indirect) in expected_bodies.items():
    b = body(target)
    chk('cardA body found ' + hex(target), b is not None)
    if b is None:
        continue
    chk('cardA body bounds ' + hex(target), b[0][0] == start and b[-1][0] == end and len(b) == count,
        '%x..%x n=%d' % (b[0][0], b[-1][0], len(b)))
    got_iat = 0
    got_tracked = 0
    got_vt = 0
    for a, raw, mnem, ops in b:
        if raw.startswith('ff15') and len(raw) == 12:
            got_iat += 1
        low = raw + ' ' + ops
        if any(('%x' % g) in ops for g in TRACKED):
            got_tracked += 1
        # prior vtable pointer range 0x7f3fbc..0x7f3ff0 or render cluster 0x7e5000..0x7ea000
        for imm in ('7f3fbc', '7f3fd0', '7f3ff0', '7e5000', '7e9fff'):
            if imm in raw:
                got_vt += 1
    chk('cardA iat count ' + hex(target), got_iat == indirect, str(got_iat))
    chk('cardA tracked globals zero ' + hex(target), got_tracked == 0, str(got_tracked))
    chk('cardA vtable immediate writes zero ' + hex(target), got_vt == 0, str(got_vt))
chk('cardA 0x7c93f5 absent as TSV row', 0x7c93f5 not in byaddr)

# push 0x18 then immediate next direct call in 0x7cd9f5 body
h = body(0x7cd9f5)
chk('cardA 0x7cd9f5 body', h is not None and h[0][0] == 0x7cd9f5 and h[-1][0] == 0x7cda55 and len(h) == 37,
    '%x..%x n=%d' % (h[0][0], h[-1][0], len(h)) if h else 'missing')
if h:
    push_i = next((i for i, r in enumerate(h) if r[1] == '6a18' and r[2] == 'push'), None)
    next_call = None
    if push_i is not None and push_i + 1 < len(h) and h[push_i+1][2] == 'call':
        next_call = int(h[push_i+1][3], 16)
    chk('cardA push 0x18 followed by call 0x7c9430', push_i is not None and next_call == 0x7c9430,
        'push_i=%s target=%s' % (push_i, hex(next_call) if next_call else '-'))

# local 0x7c9430 body has no direct IAT allocator; nested body through 0x7c9442 reaches 0x7c946e HeapAlloc edge
b9430 = body(0x7c9430)
chk('cardA 0x7c9430 direct call to 0x7c9442', b9430 is not None and any(r[2] == 'call' and r[3] == '0x7c9442' for r in b9430))
b9442 = body(0x7c9442)
chk('cardA 0x7c9442 body located', b9442 is not None and (0x7c944d, 'e81c000000', 'call', '0x7c946e') in b9442)
b946e = body(0x7c946e)
chk('cardA nested 0x7c946e body located', b946e is not None)
if b946e:
    heap_edges = [r for r in b946e if r[1].startswith('ff15') and len(r[1]) == 12 and int.from_bytes(bytes.fromhex(r[1][4:]), 'little') == 0x7e1278]
    chk('cardA nested HeapAlloc edge exists', len(heap_edges) == 1 and heap_edges[0][0] == 0x7c94b3, str([hex(r[0]) for r in heap_edges]))

# whole corpus imported call counts and source sets, recomputed from raw TSV bytes
watched = {0x7e11f4: 'InitializeCriticalSection', 0x7e11e8: 'EnterCriticalSection',
           0x7e11ec: 'LeaveCriticalSection', 0x7e1278: 'HeapAlloc'}
counts = {v: 0 for v in watched.values()}
srcs = {v: set() for v in watched.values()}
for a, raw, mnem, ops in rows:
    if mnem == 'call' and raw.startswith('ff15') and len(raw) == 12:
        slot = int.from_bytes(bytes.fromhex(raw[4:]), 'little')
        nm = watched.get(slot)
        if nm:
            counts[nm] += 1
            srcs[nm].add(a)
chk('cardA init count 10', counts['InitializeCriticalSection'] == 10, str(counts['InitializeCriticalSection']))
chk('cardA enter count 35', counts['EnterCriticalSection'] == 35, str(counts['EnterCriticalSection']))
chk('cardA leave count 49', counts['LeaveCriticalSection'] == 49, str(counts['LeaveCriticalSection']))
chk('cardA heapalloc count 5', counts['HeapAlloc'] == 5, str(counts['HeapAlloc']))
chk('cardA 0x7cda32 is init source', 0x7cda32 in srcs['InitializeCriticalSection'])
chk('cardA not unique init source', len(srcs['InitializeCriticalSection']) > 1, str(len(srcs['InitializeCriticalSection'])))
chk('cardA init source set',
    sorted(srcs['InitializeCriticalSection']) == sorted([0x407566, 0x40947f, 0x411bc1, 0x7a2fce, 0x7a41ae,
        0x7ad41e, 0x7cda32, 0x7d2e2a, 0x7d93f4, 0x7d96e5]),
    ' '.join(hex(x) for x in sorted(srcs['InitializeCriticalSection'])))
chk('cardA heapalloc source set',
    sorted(srcs['HeapAlloc']) == sorted([0x7c94b3, 0x7cf78c, 0x7cfe78, 0x7d0ffa, 0x7d33c9]),
    ' '.join(hex(x) for x in sorted(srcs['HeapAlloc'])))

# E8 edges into four targets and fake one-byte controls
def e8_targets():
    for a, raw, mnem, ops in rows:
        if mnem == 'call' and raw.startswith('e8') and len(raw) == 10:
            rel = int.from_bytes(bytes.fromhex(raw[2:]), 'little', signed=True)
            yield a, (a + 5 + rel) & 0xffffffff
edge_counts = {t: 0 for t in (0x7c9430, 0x7cd917, 0x7c93e8, 0x7c93f5, 0x7c9431, 0x7cd918, 0x7c93e9, 0x7c93f6)}
for a, t in e8_targets():
    if t in edge_counts:
        edge_counts[t] += 1
for t, exp in [(0x7c9430, 54), (0x7cd917, 10), (0x7c93e8, 172), (0x7c93f5, 0)]:
    chk('cardA E8 edge count ' + hex(t), edge_counts[t] == exp, str(edge_counts[t]))
for t in (0x7c9431, 0x7cd918, 0x7c93e9, 0x7c93f6):
    chk('cardA fake E8 zero ' + hex(t), edge_counts[t] == 0, str(edge_counts[t]))
for t in (0x7c9430, 0x7cd917, 0x7c93e8, 0x7c9441, 0x7cd93b, 0x7c9416):
    raw = pe_bytes(t, len(byaddr[t][1]) // 2)
    chk('cardA PE/TSV bytes ' + hex(t), raw is not None and raw.hex() == byaddr[t][1], raw.hex() if raw else '-')

# --- Card B: table and guard references, PE dword dump, compare forms and negative controls ---
table_rows = []
guard_rows = []
for a, raw, mnem, ops in rows:
    low = raw + ' ' + ops
    if '0x87c2a8' in ops or 'a8c28700' in low:
        table_rows.append((a, raw, mnem, ops))
    if '0x87c584' in ops or '84c58700' in low:
        guard_rows.append((a, raw, mnem, ops))
chk('cardB table ref count 4', len(table_rows) == 4, str([hex(r[0]) for r in table_rows]))
chk('cardB table ref set',
    [r[0] for r in table_rows] == [0x7cd991, 0x7cd9fc, 0x7cda04, 0x7cda5c],
    ' '.join(hex(r[0]) for r in table_rows))
chk('cardB guard ref count 5', len(guard_rows) == 5, str([hex(r[0]) for r in guard_rows]))
chk('cardB guard ref set',
    [r[0] for r in guard_rows] == [0x7c9473, 0x7cf762, 0x7cf778, 0x7d0f9a, 0x7d339b],
    ' '.join(hex(r[0]) for r in guard_rows))
for addr, raw, mnem, ops, form in [
    (0x7cd991, 'bea8c28700', 'mov', 'esi, 0x87c2a8', 'absolute_base'),
    (0x7cd9fc, '833c85a8c2870000', 'cmp', 'dword ptr [eax*4 + 0x87c2a8], 0', 'scaled'),
    (0x7cda04, '8d3485a8c28700', 'lea', 'esi, [eax*4 + 0x87c2a8]', 'scaled'),
    (0x7cda5c, 'ff3485a8c28700', 'push', 'dword ptr [eax*4 + 0x87c2a8]', 'scaled')]:
    r = byaddr.get(addr)
    chk('cardB table row ' + hex(addr), r is not None and r[1] == raw and r[2] == mnem and r[3] == ops, str(r))
for addr, raw, mnem, ops in [
    (0x7c9473, '3b3584c58700', 'cmp', 'esi, dword ptr [0x87c584]'),
    (0x7cf762, 'a184c58700', 'mov', 'eax, dword ptr [0x87c584]'),
    (0x7cf778, 'a384c58700', 'mov', 'dword ptr [0x87c584], eax'),
    (0x7d0f9a, '3b3584c58700', 'cmp', 'esi, dword ptr [0x87c584]'),
    (0x7d339b, '3b1d84c58700', 'cmp', 'ebx, dword ptr [0x87c584]')]:
    r = byaddr.get(addr)
    chk('cardB guard row ' + hex(addr), r is not None and r[1] == raw and r[2] == mnem and r[3] == ops, str(r))
chk('cardB 0x7c9473 cmp operand runtime register', byaddr.get(0x7c9473, (0,0,0,''))[3].startswith('esi,'))
chk('cardB 0x7cd9fc index is register scale 4', 'eax*4' in byaddr.get(0x7cd9fc, (0,0,0,''))[3])
guard_raw = pe_bytes(0x87c584, 4)
guard_val = struct.unpack('<I', guard_raw)[0] if guard_raw else None
chk('cardB guard dword 0x3f8', guard_raw is not None and guard_raw.hex() == 'f8030000' and guard_val == 0x3f8,
    guard_raw.hex() if guard_raw else '-')
table_raw = pe_bytes(0x87c2a8, 4)
chk('cardB table dword zero', table_raw is not None and table_raw.hex() == '00000000', table_raw.hex() if table_raw else '-')
# 16 preceding/following dwords around 0x87c2a8: none equal 0x3f8, 0x3f9, 0x1000
near = []
for off in range(-16, 17):
    raw = pe_bytes(0x87c2a8 + off*4, 4)
    if raw:
        near.append(struct.unpack('<I', raw)[0])
chk('cardB no nearby fixed bound value', not any(v in (0x3f8, 0x3f9, 0x1000) for v in near), str(len(near)))
fake_patterns = ('0x87c2a9', '0x87c585', 'a9c28700', '85c58700')
for pat in fake_patterns:
    n = sum(1 for r in rows if pat in (r[1] + ' ' + r[3]))
    chk('cardB fake pattern zero ' + pat, n == 0, str(n))
fake_e8 = {0x7cd9f6: 0, 0x7cda57: 0}
for a, t in e8_targets():
    if t in fake_e8:
        fake_e8[t] += 1
for t, n in fake_e8.items():
    chk('cardB fake E8 target zero ' + hex(t), n == 0, str(n))

print('PASS_COUNT=%d FAIL_COUNT=%d' % (passes, fails))
print('ALL_LEAD_ASSERTIONS_PASS=%s' % (fails == 0))
