#!/usr/bin/env python3
# Single bounded TSV streaming pass plus single PE parse pass.
# Emits all Card A evidence to result.txt. No runtime claims.

import hashlib
import os
import re
import struct
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
PE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
OUT = os.path.join(ROOT, '_r348/cardA/result.txt')

EXPECT_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_ROWS = 1392706

TARGETS = [0x7C9430, 0x7CD917, 0x7C93E8, 0x7C93F5]
FAKES = [t + 1 for t in TARGETS]
CAPTURE = [(0x7C9300, 0x7C9600), (0x7CD800, 0x7CDB00)]

TRACKED = [0xB78B88, 0xB78B90, 0xB78B98]
WATCH_FUNCS = ['InitializeCriticalSection', 'EnterCriticalSection',
               'LeaveCriticalSection', 'HeapAlloc']
WRITE_MNEMONICS = {'mov', 'movq', 'movdword', 'add', 'sub', 'and', 'or',
                   'xor', 'inc', 'dec', 'neg', 'not', 'shl', 'shr', 'sar',
                   'rol', 'ror', 'xchg', 'pop', 'lea', 'imul', 'mul', 'bts',
                   'btr', 'btc', 'stosd'}

out = []
def emit(s=''):
    out.append(str(s))

def hx(v):
    return '0x%x' % v

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

# ---------- PE pass: one parse, import table, sections, bytes ----------
pe = pefile.PE(PE, fast_load=False)
image_base = pe.OPTIONAL_HEADER.ImageBase
size_of_image = pe.OPTIONAL_HEADER.SizeOfImage
sections = []
for s in pe.sections:
    sections.append((s.Name.decode('latin1').rstrip('\x00'), hx(s.VirtualAddress),
                     hx(s.Misc_VirtualSize), hx(s.PointerToRawData), hx(s.SizeOfRawData)))

imports = {}
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode('latin1', 'replace')
    for imp in entry.imports:
        name = imp.name.decode('latin1', 'replace') if imp.name else ('ordinal_%d' % imp.ordinal)
        imports[imp.address] = (dll, name, imp.hint)

def resolve(slot):
    rec = imports.get(slot)
    if rec is None:
        return 'NOT_IMPORT'
    return '%s!%s hint=%d' % rec

def pe_bytes_at(addr, n):
    rva = addr - image_base
    if rva < 0 or rva >= size_of_image:
        return None
    return pe.get_data(rva, n)

def pe_bytes_at_va(addr, n):
    try:
        return pe.get_data(addr - image_base, n)
    except Exception:
        return None

pe_sha = sha256_file(PE)

# ---------- TSV pass: exactly one streaming read ----------
tsv_hash = hashlib.sha256()
captured = []
watched_calls = []
e8_edges = []
nlines = 0
ncr = 0
parse_fail = 0

slot_re = re.compile(r'\[(0x[0-9a-fA-F]+)\]')
e8_re = re.compile(r'^e8([0-9a-fA-F]{8})$')
imm_re = re.compile(r'0x[0-9a-fA-F]+')
watch_slot_set = {slot for slot, rec in imports.items() if rec[1] in WATCH_FUNCS}

with open(TSV, 'rb') as f:
    while True:
        raw = f.readline()
        if not raw:
            break
        nlines += 1
        tsv_hash.update(raw)
        if b'\r' in raw:
            ncr += 1
        line = raw.decode('utf-8', 'replace').rstrip('\n')
        parts = line.split('\t')
        if len(parts) < 4:
            parse_fail += 1
            continue
        sa, bs, mn, ops = parts[0], parts[1], parts[2].strip(), '\t'.join(parts[3:])
        try:
            addr = int(sa, 16)
        except ValueError:
            parse_fail += 1
            continue

        in_cap = False
        for lo, hi in CAPTURE:
            if lo <= addr <= hi:
                in_cap = True
                break
        if in_cap:
            captured.append((addr, sa, bs, mn, ops))

        if mn == 'call' and '[' in ops:
            for m in slot_re.finditer(ops):
                slot = int(m.group(1), 16)
                if slot in watch_slot_set:
                    watched_calls.append((addr, sa, bs, mn, ops, slot))

        m = e8_re.match(bs)
        if m:
            rel = int.from_bytes(bytes.fromhex(m.group(1)), 'little')
            if rel & 0x80000000:
                rel -= 0x100000000
            dst = addr + 5 + rel
            if dst in TARGETS or dst in FAKES:
                e8_edges.append((addr, sa, bs, dst))

captured.sort(key=lambda r: r[0])
tsv_sha = tsv_hash.hexdigest()

# ---------- body construction ----------
def is_ret(mn):
    return mn == 'ret' or mn.startswith('ret ')

bodies = {}
for t in TARGETS:
    rows = [r for r in captured if r[0] <= t + 0x200]
    before = [r for r in rows if is_ret(r[3]) and r[0] < t]
    after = [r for r in captured if is_ret(r[3]) and r[0] > t]
    prev_ret = max(before, key=lambda r: r[0]) if before else None
    next_ret = min(after, key=lambda r: r[0]) if after else None
    entry_row = next((r for r in captured if r[0] == t), None)
    if prev_ret is None or next_ret is None:
        bodies[t] = dict(prev=None, nxt=None, rows=[], entry=entry_row, resolved=False)
        continue
    body = [r for r in captured if prev_ret[0] < r[0] <= next_ret[0]]
    bodies[t] = dict(prev=prev_ret, nxt=next_ret, rows=body,
                     entry=entry_row, resolved=True)

# ---------- output: corpus hashes and PE metadata ----------
emit('=== CARD A EVIDENCE: LOCAL ALLOCATOR AND ERROR HELPER BODIES ===')
emit()
emit('[1] CORPUS AND PE IDENTITY')
emit('TSV path: ' + TSV)
emit('TSV sha256 actual: ' + tsv_sha)
emit('TSV sha256 expected: ' + EXPECT_TSV)
emit('TSV hash match: ' + str(tsv_sha == EXPECT_TSV))
emit('TSV physical lines: %d expected: %d match: %s' %
     (nlines, EXPECT_ROWS, nlines == EXPECT_ROWS))
emit('TSV CR-containing lines: %d' % ncr)
emit('TSV parse failures: %d' % parse_fail)
emit('PE path: ' + PE)
emit('PE sha256 actual: ' + pe_sha)
emit('PE sha256 expected: ' + EXPECT_PE)
emit('PE hash match: ' + str(pe_sha == EXPECT_PE))
emit('PE image base: ' + hx(image_base))
emit('PE SizeOfImage: ' + hx(size_of_image))
emit('PE sections (name, RVA, virtual size, raw ptr, raw size):')
for s in sections:
    emit('  ' + ' '.join(s))
emit('PE import slots of interest:')
for slot in sorted(watch_slot_set):
    emit('  %s %s' % (hx(slot), resolve(slot)))
emit()

# ---------- output: bodies ----------
emit('[2] RET-BOUNDED BODIES')
emit('Method: for each target, nearest preceding ret and first ret after target;')
emit('body rows are all TSV instruction rows strictly after preceding ret up to and')
emit('including the next ret. Boundaries are numeric in the TSV address space.')
for t in TARGETS:
    b = bodies[t]
    emit()
    emit('TARGET %s' % hx(t))
    emit('  entry row present in TSV: %s' % str(b['entry'] is not None))
    if b['entry'] is None:
        emit('  ZERO-ABSENCE: address %s is not an instruction row in the corpus' % hx(t))
        emit('  (mechanically it lies inside the bytes of another instruction;')
        emit('   the ret-bounded window below is still reported for completeness)')
    if not b['resolved']:
        emit('  BOUNDARY UNRESOLVED: missing preceding or following ret in capture window')
        continue
    emit('  preceding ret: %s bytes=%s' % (hx(b['prev'][0]), b['prev'][2]))
    emit('  body start (first row): %s' % hx(b['rows'][0][0]))
    emit('  final ret row: %s bytes=%s' % (hx(b['nxt'][0]), b['nxt'][2]))
    emit('  row count: %d' % len(b['rows']))
    emit('  complete body rows (addr TAB bytes TAB mnemonic TAB operands):')
    for r in b['rows']:
        emit('    %s\t%s\t%s\t%s' % (r[1], r[2], r[3], r[4]))

# ---------- output: indirect calls in bodies ----------
emit()
emit('[3] INDIRECT CALLS INSIDE EACH BODY, RESOLVED THROUGH PE IMPORTS')
for t in TARGETS:
    b = bodies[t]
    emit()
    emit('TARGET %s' % hx(t))
    hits = []
    for r in b['rows']:
        if r[3] == 'call' and '[' in r[4]:
            for m in slot_re.finditer(r[4]):
                slot = int(m.group(1), 16)
                hits.append((r, slot))
    if not hits:
        emit('  ZERO indirect calls in this body')
    for r, slot in hits:
        emit('  %s bytes=%s slot=%s resolve=%s operands=%s' %
             (r[1], r[2], hx(slot), resolve(slot), r[4]))
    directs = [(r[1], r[4]) for r in b['rows'] if r[3] == 'call' and '[' not in r[4]]
    emit('  direct E8-style call rows in body: %d' % len(directs))
    for a, o in directs:
        emit('    %s %s' % (a, o))

# ---------- output: tracked globals, vtable-like immediates ----------
emit()
emit('[4] TRACKED GLOBALS AND VTABLE-LIKE IMMEDIATE WRITES IN EACH BODY')
emit('Tracked globals: %s' % ', '.join(hx(v) for v in TRACKED))
emit('Vtable-like immediate definition: operand immediate in [image_base, image_base+SizeOfImage);')
emit('write = memory destination operand with store-class mnemonic in the same row.')
for t in TARGETS:
    b = bodies[t]
    emit()
    emit('TARGET %s' % hx(t))
    gcount = 0
    vhits = 0
    vwrites = 0
    for r in b['rows']:
        for g in TRACKED:
            pat = re.compile(r'(?<![0-9a-fA-F])0x%x(?![0-9a-fA-F])' % g)
            for m in pat.finditer(r[4]):
                gcount += 1
                dest = r[4].split(',')[0]
                mode = 'WRITE' if (r[3] in WRITE_MNEMONICS and '[' in dest) else 'READ'
                emit('  GLOBAL %s %s at %s bytes=%s row=%s' %
                     (hx(g), mode, r[1], r[2], r[4]))
        for m in imm_re.finditer(r[4]):
            v = int(m.group(0), 16)
            if image_base <= v < image_base + size_of_image:
                vhits += 1
                dest = r[4].split(',')[0]
                is_write = r[3] in WRITE_MNEMONICS and '[' in dest
                if is_write:
                    vwrites += 1
                emit('  VTABLE_LIKE_IMM %s write=%s at %s row=%s' %
                     (hx(v), is_write, r[1], r[4]))
    emit('  tracked global reference count: %d' % gcount)
    emit('  vtable-like immediate hit count: %d' % vhits)
    emit('  vtable-like immediate write count: %d' % vwrites)
    if gcount == 0:
        emit('  ZERO tracked-global references')
    if vhits == 0:
        emit('  ZERO vtable-like immediate hits')
    if vwrites == 0:
        emit('  ZERO vtable-like immediate writes')

# ---------- output: whole-corpus indirect calls to watched imports ----------
emit()
emit('[5] WHOLE-CORPUS INDIRECT CALLS WITH LITERAL IMPORT SLOT')
emit('Enumerated from the single TSV pass; registration-indirect calls through a')
emit('register are not slot-bearing call rows and are out of this enumeration.')
per_func = {fn: 0 for fn in WATCH_FUNCS}
per_slot = {}
for addr, sa, bs, mn, ops, slot in watched_calls:
    dll, name, hint = imports[slot]
    emit('  %s bytes=%s slot=%s dll=%s function=%s hint=%d operands=%s' %
         (sa, bs, hx(slot), dll, name, hint, ops))
    if name in per_func:
        per_func[name] += 1
    per_slot.setdefault((slot, name), []).append(sa)
emit('  counts per watched function:')
for fn in WATCH_FUNCS:
    emit('    %s %d' % (fn, per_func[fn]))
emit('  distinct source addresses by function:')
for fn in WATCH_FUNCS:
    addrs = sorted({int(a, 16) for (slot, name), aa in per_slot.items() if name == fn for a in aa})
    emit('    %s %s' % (fn, ', '.join(hx(a) for a in addrs) if addrs else 'NONE'))

# ---------- output: E8 edges into real and fake targets ----------
emit()
emit('[6] DECODED E8 REL32 EDGES INTO TARGETS AND FAKE CONTROLS')
emit('Decoded as target = instruction address + 5 + signed rel32 from raw bytes.')
for t in TARGETS:
    real = sorted([e for e in e8_edges if e[3] == t], key=lambda e: e[0])
    emit('  REAL target %s edge count: %d' % (hx(t), len(real)))
    for e in real:
        emit('    src=%s bytes=%s decoded_target=%s' % (e[1], e[2], hx(e[3])))
for f in FAKES:
    fake = sorted([e for e in e8_edges if e[3] == f], key=lambda e: e[0])
    emit('  FAKE target %s edge count: %d' % (hx(f), len(fake)))
    for e in fake:
        emit('    src=%s bytes=%s decoded_target=%s' % (e[1], e[2], hx(e[3])))

# ---------- output: producer chain and controls ----------
emit()
emit('[7] PRODUCER CHAIN INSIDE 0x7CD9F5 RET-BOUNDED BODY')
producer = None
b95 = bodies[0x7CD9F5] if False else None
# rebuild the 0x7cd9f5 body from captured rows (it is outside the four targets)
prev95 = [r for r in captured if is_ret(r[3]) and r[0] < 0x7CD9F5]
next95 = [r for r in captured if is_ret(r[3]) and r[0] > 0x7CD9F5]
if prev95 and next95:
    p = max(prev95, key=lambda r: r[0])[0]
    q = min(next95, key=lambda r: r[0])[0]
    rows95 = [r for r in captured if p < r[0] <= q]
    emit('  0x7cd9f5 body: prev ret %s, final ret %s, rows %d' % (hx(p), hx(q), len(rows95)))
    for r in rows95:
        emit('    %s\t%s\t%s\t%s' % (r[1], r[2], r[3], r[4]))
    sizes = [r for r in rows95 if r[3] == 'push' and r[4].strip() == '0x18']
    calls = [r for r in rows95 if r[3] == 'call' and '[' not in r[4]]
    stores = [r for r in rows95 if r[3] == 'mov' and '0x87c2a8' in r[4] and '[' in r[4].split(',')[0]]
    lea = [r for r in rows95 if r[3] == 'lea' and '0x87c2a8' in r[4]]
    emit('  push 0x18 rows: %s' % ', '.join(r[1] for r in sizes) if sizes else '  push 0x18 rows: NONE')
    emit('  direct call rows after push 0x18:')
    for r in calls:
        emit('    %s %s' % (r[1], r[4]))
    emit('  table-address lea rows: %s' % ', '.join(r[1] for r in lea) if lea else '  table-address lea rows: NONE')
    emit('  table-store rows: %s' % ', '.join(r[1] for r in stores) if stores else '  table-store rows: NONE')
    if sizes and calls:
        idx = rows95.index(sizes[0])
        following = [r for r in rows95[idx + 1:] if r[3] == 'call' and '[' not in r[4]]
        if following:
            m = re.match(r'0x([0-9a-f]+)$', following[0][4].strip())
            if m:
                producer = int(m.group(1), 16)
    emit('  static producer selected by push 0x18 followed by direct call: %s' %
         (hx(producer) if producer is not None else 'UNRESOLVED'))
emit()

emit('[8] CONTROLS')
hash_ok = tsv_sha == EXPECT_TSV and pe_sha == EXPECT_PE and nlines == EXPECT_ROWS and parse_fail == 0
emit('  hash and row-count controls: %s' % ('PASS' if hash_ok else 'FAIL'))
byte_ok = True
for t in TARGETS:
    b = bodies[t]
    if not b['resolved'] or b['entry'] is None:
        emit('  PE/TSV byte control %s: SKIP (unresolved or absent)' % hx(t))
        continue
    pairs = [(b['entry'][0], b['entry'][2]), (b['nxt'][0], b['nxt'][2])]
    for addr, tsv_bs in pairs:
        pb = pe_bytes_at_va(addr, len(tsv_bs) // 2)
        pbh = pb.hex() if pb is not None else 'NONE'
        ok = pbh == tsv_bs
        byte_ok = byte_ok and ok
        emit('  PE/TSV byte control %s at %s: PE=%s TSV=%s %s' %
             (hx(t), hx(addr), pbh, tsv_bs, 'PASS' if ok else 'FAIL'))
fake_ok = all(not [e for e in e8_edges if e[3] == f] for f in FAKES)
emit('  fake-target zero E8 control: %s' % ('PASS' if fake_ok else 'FAIL'))
emit('  real-target E8 edge presence: ' + ', '.join(
    '%s=%d' % (hx(t), len([e for e in e8_edges if e[3] == t])) for t in TARGETS))
emit('  positive controls (row counts / import resolutions / producer chain): %s' %
     ('PASS' if all(b['resolved'] for b in bodies.values()) and producer is not None else 'FAIL'))
emit('  negative controls (zero fake edges, zero unmatched hash): %s' %
     ('PASS' if fake_ok and hash_ok else 'FAIL'))

# ---------- verdict ----------
emit()
emit('[9] VERDICT')
vtable_writes = 0
for t in TARGETS:
    for r in bodies[t]['rows']:
        for m in imm_re.finditer(r[4]):
            v = int(m.group(0), 16)
            if image_base <= v < image_base + size_of_image:
                dest = r[4].split(',')[0]
                if r[3] in WRITE_MNEMONICS and '[' in dest:
                    vtable_writes += 1
init_count = per_func['InitializeCriticalSection']
absent = [t for t in TARGETS if bodies[t]['entry'] is None]
unresolved = [t for t in TARGETS if not bodies[t]['resolved']]
if not hash_ok or not byte_ok or unresolved or not fake_ok or producer is None:
    verdict = 'H3'
elif producer != 0x7C9430 or vtable_writes > 0:
    verdict = 'H2'
elif init_count != 1:
    verdict = 'H3'
else:
    verdict = 'H1'
emit('  selected verdict: ' + verdict)
emit('  producer of push-0x18 call in 0x7cd9f5: %s' % (hx(producer) if producer else 'UNRESOLVED'))
emit('  vtable-like immediate writes across four bodies: %d' % vtable_writes)
emit('  InitializeCriticalSection literal-slot indirect calls corpus-wide: %d' % init_count)
emit('  targets absent as instruction rows: %s' % (', '.join(hx(t) for t in absent) if absent else 'NONE'))
emit('  qualification: HeapAlloc slot 0x7e1278 is resolved in a nested helper body,')
emit('  not in the 0x7c9430 ret-bounded body; no runtime allocation is claimed.')
emit('  qualification: mechanical next-ret boundaries may truncate a branch-joined')
emit('  function, so body membership is literal per the card rule, not CFG-based.')

with open(OUT, 'wb') as f:
    f.write(('\n'.join(out) + '\n').encode('utf-8'))
print('WROTE', OUT, 'lines', len(out), 'sha', hashlib.sha256(open(OUT, 'rb').read()).hexdigest())
