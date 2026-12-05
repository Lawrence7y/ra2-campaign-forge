#!/usr/bin/env python3
# R337 Card B: bounded, single-pass static evidence for GetVersion globals.
import hashlib, os, struct, sys
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = ROOT + '/_r281_lead/insn.tsv'
PE = ROOT + '/ra2bench/gamemd.exe'
OUT = ROOT + '/_r337/cardB/result.txt'
H_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
H_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_ROWS = 1392706
IMAGE_BASE = 0x400000
IAT_SLOT = 0x7E1288
GLOBALS = ('b781d0', 'b781cc', 'b781c8')
HEAP = ('b78b98', 'b78b9c', 'b78b94')
PTR = ('dword ptr [0x', 'dword ptr [')
WRITERS = (0x7CD84D, 0x7CD858, 0x7CD861)
FAKES = (0x7CD84E, 0x7CD859, 0x7CD862)
ENC = {
    'mov [b781d0],r32': bytes.fromhex('890dd081b700'),
    'mov [b781cc],r32': bytes.fromhex('890dcc81b700'),
    'mov [b781c8],eax/a3': bytes.fromhex('a3c881b700'),
    'mov r32,[b781d0]': bytes.fromhex('8b0dd081b700'),
    'mov r32,[b781cc]': bytes.fromhex('8b0dcc81b700'),
    'mov eax/a1,[b781c8]': bytes.fromhex('a1c881b700'),
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def file_hash(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def fmt(row):
    if row is None:
        return 'ABSENT'
    return '%08x\t%s\t%s\t%s' % (row['addr'], row['bytes'], row['mnemonic'], row['operands'])


out = []
w = out.append

# ---- hashes and PE metadata ----
tsv_hash = file_hash(TSV)
pe_hash = file_hash(PE)
pe = pefile.PE(PE)
iat = None
for desc in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in desc.imports:
        if getattr(imp, 'address', None) == IAT_SLOT:
            iat = (desc.dll.decode('latin1'), imp.name.decode('latin1'), hex(imp.address))
text = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text')
text_va = IMAGE_BASE + text.VirtualAddress
text_raw = text.PointerToRawData
text_size = text.SizeOfRawData
with open(PE, 'rb') as f:
    f.seek(text_raw)
    text_bytes = f.read(text_size)

w('=== R337 CARD B EVIDENCE ===')
w('TSV path: ' + TSV)
w('TSV sha256: ' + tsv_hash + ' expected: ' + H_TSV + ' match=' + str(tsv_hash == H_TSV).lower())
w('PE path: ' + PE)
w('PE sha256: ' + pe_hash + ' expected: ' + H_PE + ' match=' + str(pe_hash == H_PE).lower())
w('PE image base: 0x%x .text VA: 0x%x raw: 0x%x size: 0x%x' % (IMAGE_BASE, text_va, text_raw, text_size))
w('IAT slot 0x%x: %s' % (IAT_SLOT, str(iat) if iat else 'UNRESOLVED'))
w('')

# ---- streaming pass: rows, ret anchors, global/heap/call refs ----
rows = []
ret_addrs = []
global_refs = {g: [] for g in GLOBALS}  # list of row index per global
ret_index = []  # (row index, addr) for ret rows
heap_addresses = {h: set() for h in HEAP}
call_target_rows = []
parse_failures = []
physical = 0
with open(TSV, 'rb') as f:
    for raw in f:
        physical += 1
        line = raw.rstrip(b'\n')
        p = line.split(b'\t')
        if len(p) != 4:
            parse_failures.append((physical, line[:120]))
            continue
        try:
            addr = int(p[0], 16)
        except ValueError:
            parse_failures.append((physical, line[:120]))
            continue
        row = {
            'idx': physical - 1,
            'addr': addr,
            'bytes': p[1].decode('latin1'),
            'mnemonic': p[2].decode('latin1'),
            'operands': p[3].decode('latin1'),
        }
        idx = len(rows)
        rows.append(row)
        if row['mnemonic'].startswith('ret'):
            ret_addrs.append(addr)
            ret_index.append((idx, addr))
        ops_l = row['operands'].lower()
        for g in GLOBALS:
            if g in ops_l:
                global_refs[g].append(idx)
        for h in HEAP:
            if h in ops_l:
                heap_addresses[h].add(addr)
        if '0x7cd835' in ops_l:
            call_target_rows.append(idx)

w('=== 1. CORPUS COUNTS ===')
w('physical lines: %d' % physical)
w('parsed rows: %d' % len(rows))
w('parse failures: %d' % len(parse_failures))
if parse_failures:
    for n, sample in parse_failures[:20]:
        w('parse failure line %d: %s' % (n, sample.decode('latin1')))
w('ret rows: %d' % len(ret_index))
w('')

# ---- collect all global reference rows and classify read vs write ----
ref_indices = sorted(set(i for g in GLOBALS for i in global_refs[g]))
addr_to_row = {r['addr']: i for i, r in enumerate(rows)}
w('=== 2. WRITER ROWS +/- 6 DECODED ROWS ===')
writer_rows = {}
for a in WRITERS:
    i = addr_to_row.get(a)
    writer_rows[a] = i
    w('writer 0x%x present: %s' % (a, i is not None))
    if i is not None:
        w('--- context 0x%x ---' % a)
        for j in range(max(0, i - 6), min(len(rows), i + 7)):
            w(('>>' if j == i else '  ') + fmt(rows[j]))
w('')

w('=== 3. WHOLE-CORPUS GLOBAL CENSUS ===')


def classify(row, g):
    low = row['operands'].lower()
    m = row['mnemonic'].lower()
    # In this corpus memory operands are spelled "dword ptr [0xADDR]".
    # A mov with the memory global on the left is a store; on the right it is a load.
    left, sep, right = low.partition(',')
    mem = '[0x' + g + ']'
    if m.startswith('mov') and sep:
        return 'WRITE' if mem in left else ('READ' if mem in right else 'AMBIGUOUS')
    if mem in left:
        return 'WRITE'
    if mem in right or mem in low:
        return 'READ' if not m.startswith(('mov', 'movzx', 'movsx')) else 'WRITE'
    return 'AMBIGUOUS'


readers = []
writers_seen = []
ambiguous = []
counts = {g: {'refs': 0, 'reads': 0, 'writes': 0, 'ambiguous': 0} for g in GLOBALS}
for g in GLOBALS:
    w('global 0x%s:' % g)
    for i in global_refs[g]:
        r = rows[i]
        kind = classify(r, g)
        counts[g]['refs'] += 1
        counts[g][{'READ': 'reads', 'WRITE': 'writes', 'AMBIGUOUS': 'ambiguous'}[kind]] += 1
        w('  %08x  %-7s  %-8s  %s  %s' % (r['addr'], r['bytes'], r['mnemonic'], r['operands'], kind))
    w('  counts: refs=%d reads=%d writes=%d ambiguous=%d' % (
        counts[g]['refs'], counts[g]['reads'], counts[g]['writes'], counts[g]['ambiguous']))
for i in ref_indices:
    kind = max((classify(rows[i], g) for g in GLOBALS if any(i in global_refs[g] for g in GLOBALS)),
               key=lambda k: {'WRITE': 2, 'AMBIGUOUS': 1, 'READ': 0}[k])
    if kind == 'READ' and rows[i]['addr'] not in WRITERS:
        readers.append(i)
    elif kind == 'WRITE':
        writers_seen.append(i)
    else:
        ambiguous.append(i)
w('writer addresses excluded from readers: %s' % ','.join('0x%x' % a for a in WRITERS))
w('reader rows after exclusion: %d' % len(readers))
w('ambiguous rows: %d' % len(ambiguous))
w('reader list: %s' % (','.join('0x%x' % rows[i]['addr'] for i in readers) if readers else 'NONE'))
w('')

# ---- ret-bounded bodies for each reader ----
w('=== 4. READER RET-BOUNDED BODIES ===')


def bisect_left_ret(idx):
    lo, hi = 0, len(ret_index)
    while lo < hi:
        mid = (lo + hi) // 2
        if ret_index[mid][0] < idx:
            lo = mid + 1
        else:
            hi = mid
    return lo


body_info = []
for i in readers:
    r = rows[i]
    pos = bisect_left_ret(i)
    prev = ret_index[pos - 1] if pos > 0 else None
    nxt = ret_index[pos] if pos < len(ret_index) else None
    lo_idx = prev[0] + 1 if prev else 0
    hi_idx = nxt[0] - 1 if nxt else len(rows) - 1
    span = hi_idx - lo_idx + 1
    body_heap = {h: sorted(a for a in heap_addresses[h] if (lo_idx <= addr_to_row.get(a, -1) <= hi_idx)) for h in HEAP}
    body_writer = [a for a in WRITERS if lo_idx <= addr_to_row.get(a, -1) <= hi_idx]
    body_call = [a for a, j in ((rows[j]['addr'], j) for j in call_target_rows) if lo_idx <= j <= hi_idx]
    w('reader 0x%x (%s %s %s)' % (r['addr'], r['bytes'], r['mnemonic'], r['operands']))
    w('  prev ret: %s   next ret: %s' % (
        '0x%x (row %d)' % (prev[1], prev[0]) if prev else 'NONE',
        '0x%x (row %d)' % (nxt[1], nxt[0]) if nxt else 'NONE'))
    w('  bounded interval rows: %d' % span)
    w('  heap refs in interval: %s' % ', '.join('%s=%s' % (h, ','.join('0x%x' % a for a in body_heap[h]) or 'none') for h in HEAP))
    w('  writer rows in interval: %s' % (','.join('0x%x' % a for a in body_writer) or 'none'))
    w('  0x7cd835 operand refs in interval: %s' % (','.join('0x%x' % a for a in body_call) or 'none'))
    w('  window +/-15 rows:')
    for j in range(max(0, i - 15), min(len(rows), i + 16)):
        w(('>>' if j == i else '  ') + fmt(rows[j]))
    body_info.append((r, prev, nxt, span, body_heap, body_writer, body_call))
w('')

# ---- raw byte census in .text ----
w('=== 5. RAW BYTE CENSUS IN .text ===')
byte_hits = {}
for name, pat in ENC.items():
    found = []
    start = 0
    while True:
        k = text_bytes.find(pat, start)
        if k < 0:
            break
        found.append((text_raw + k, text_va + k))
        start = k + 1
    byte_hits[name] = found
    w('%s [%s]: count=%d' % (name, pat.hex(), len(found)))
    for off, va in found:
        w('  file offset 0x%x  VA 0x%x' % (off, va))
w('')

# ---- PE 32-byte windows ----
w('=== 6. PE 32-BYTE WINDOWS ===')


def window(va):
    off = va - text_va + text_raw
    b = text_bytes[off - text_raw:off - text_raw + 32]
    return off, b.hex(), sha(b)


for a in WRITERS:
    off, hx, hs = window(a)
    w('writer 0x%x file offset 0x%x sha256 %s bytes %s' % (a, off, hs, hx))
reader_candidates = sorted(set(va for name, pat in ENC.items() if name.startswith(('mov r32', 'mov eax/a1')) for off, va in byte_hits[name]))
for va in reader_candidates:
    off, hx, hs = window(va)
    w('reader candidate VA 0x%x file offset 0x%x sha256 %s bytes %s' % (va, off, hs, hx))
w('')

w('=== 7. CONTROLS ===')
w('positive hashes: TSV=%s PE=%s' % (tsv_hash == H_TSV, pe_hash == H_PE))
w('positive row count: %d == %d -> %s' % (len(rows), EXPECT_ROWS, len(rows) == EXPECT_ROWS))
w('positive parse failures zero: %s' % (len(parse_failures) == 0))
w('positive writer rows present: %s' % ','.join('0x%x=%s' % (a, writer_rows[a] is not None) for a in WRITERS))
w('positive writer unique in TSV: %s' % ','.join('0x%x=%d' % (
    a, sum(1 for r in rows if r['addr'] == a)) for a in WRITERS))
w('negative fake addresses absent: %s' % ','.join('0x%x=%s' % (a, a not in addr_to_row) for a in FAKES))
for name, pat in ENC.items():
    if name.startswith('mov [b781'):
        w('negative writer byte string %s unique: %d == 1 -> %s' % (pat.hex(), len(byte_hits[name]), len(byte_hits[name]) == 1))
    else:
        w('reader byte string %s occurrences: %d' % (pat.hex(), len(byte_hits[name])))
w('reader body bounds consistent (prev addr < reader addr < next addr): %s' % all(
    (p is None or p[1] < r['addr']) and (n is None or n[1] > r['addr'])
    for r, p, n, _, _, _, _ in body_info))
w('')

# verdict from evidence only
if readers:
    verdict = 'H2' if any(True for _ in readers) else 'H3'
    verdict_reason = 'reader rows exist outside writer body'
else:
    verdict = 'H1'
    verdict_reason = 'zero decoded reader rows outside the three writer rows'
w('=== VERDICT ===')
w('verdict: ' + verdict)
w('reason: ' + verdict_reason)
w('reader count: %d' % len(readers))
w('reader addresses: %s' % (','.join('0x%x' % rows[i]['addr'] for i in readers) if readers else 'NONE'))
w('')

text_out = '\n'.join(out) + '\n'
assert '\r' not in text_out and chr(96) not in text_out
with open(OUT, 'w', newline='\n') as f:
    f.write(text_out)
print('wrote', OUT, 'lines', len(out))
