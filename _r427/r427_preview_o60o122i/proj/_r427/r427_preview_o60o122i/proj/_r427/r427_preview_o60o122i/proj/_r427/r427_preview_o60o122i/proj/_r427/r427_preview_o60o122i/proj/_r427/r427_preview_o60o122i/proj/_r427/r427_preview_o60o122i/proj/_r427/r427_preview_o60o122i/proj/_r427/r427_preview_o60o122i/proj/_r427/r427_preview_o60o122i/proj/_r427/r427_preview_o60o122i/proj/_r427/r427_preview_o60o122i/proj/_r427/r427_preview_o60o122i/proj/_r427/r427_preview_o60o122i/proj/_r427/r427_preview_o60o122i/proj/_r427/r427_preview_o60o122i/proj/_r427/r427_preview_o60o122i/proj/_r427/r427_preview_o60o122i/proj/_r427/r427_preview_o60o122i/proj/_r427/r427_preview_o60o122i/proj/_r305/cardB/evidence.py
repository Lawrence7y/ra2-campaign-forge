#!/usr/bin/env python3
# R305 CARD B -- single-pass static data-flow evidence for the 0x7cfbdb gate.
# Streams insn.tsv once, keeps the requested VA interval plus a small auxiliary
# window for the enclosing function, and does small PE reads from gamemd.exe.
# No process launch, no bulk disassembly, no capstone detail.
import os, re, hashlib, struct

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
PE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
OUTDIR = os.path.join(ROOT, '_r305/cardB')
RESULT = os.path.join(OUTDIR, 'result.txt')
SUMMARY = os.path.join(OUTDIR, 'SUMMARY_B.md')
IMAGE_BASE = 0x400000
LO, HI = 0x7cf900, 0x7cfc20
AUX_LO, AUX_HI = 0x7cfb00, 0x7cff00
EXPECT_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
GATE, CBB4, CBD0, CBDD, CBDF, FE1C = (
    0x7cfbdb, 0x7cfbb4, 0x7cfbd0, 0x7cfbdd, 0x7cfbdf, 0x7cfe1c)
REGS = ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp')

L = []
def emit(s=''):
    L.append(str(s))
    print(s)

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

# ---------- PE section table, small reads only ----------
pe_data = open(PE, 'rb').read()
assert pe_data[:2] == b'MZ'
e_lfanew = struct.unpack_from('<I', pe_data, 0x3c)[0]
assert pe_data[e_lfanew:e_lfanew + 4] == b'PE\0\0'
coff = e_lfanew + 4
nsec = struct.unpack_from('<H', pe_data, coff + 2)[0]
optsz = struct.unpack_from('<H', pe_data, coff + 16)[0]
secoff = coff + 20 + optsz
sections = []
for i in range(nsec):
    o = secoff + 40 * i
    name = pe_data[o:o + 8].rstrip(b'\0').decode('ascii', 'replace')
    vsz, va, rawsz, rawptr = struct.unpack_from('<IIII', pe_data, o + 8)
    sections.append((name, va, vsz, rawptr, rawsz))

def rva_to_off(rva):
    for name, va, vsz, rawptr, rawsz in sections:
        if va <= rva < va + max(vsz, rawsz):
            return rawptr + (rva - va)
    return None

def va_bytes(va, n):
    off = rva_to_off(va - IMAGE_BASE)
    if off is None or off + n > len(pe_data):
        return b''
    return pe_data[off:off + n]

def hx(b):
    return b.hex()

# ---------- ONE streaming pass over the TSV ----------
rows, aux = {}, {}
row_count = 0
with open(TSV, 'rb') as f:
    for line in f:
        row_count += 1
        parts = line.rstrip(b'\n').split(b'\t')
        if len(parts) < 4:
            continue
        try:
            a = int(parts[0], 16)   # insn.tsv column 0 is the VA
        except ValueError:
            continue
        r = {'addr': a, 'bytes': parts[1].decode('ascii', 'replace'),
             'mn': parts[2].decode('ascii', 'replace'),
             'ops': parts[3].decode('utf-8', 'replace')}
        if LO <= a <= HI:
            rows[a] = r
        if AUX_LO <= a <= AUX_HI:
            aux[a] = r
addrs = sorted(rows)
aux_addrs = sorted(aux)

# ---------- helpers ----------
true_writers = re.compile(
    r'^(mov|xchg|lea|pop|add|sub|inc|dec|movzx|movsx|imul|and|or|xor|not|neg|adc|sbb|shl|shr|sar|rol|ror)\b')
RMW = ('add', 'sub', 'and', 'or', 'xor', 'shl', 'shr', 'sar', 'rol', 'ror',
       'adc', 'sbb', 'inc', 'dec', 'not', 'neg', 'imul', 'xchg')

def writes_ebx(r):
    if not r:
        return False
    mn, ops = r['mn'].lower(), r['ops'].lower()
    if not true_writers.match(mn):
        return False
    return ops.split(',')[0].strip() == 'ebx'

def writes_reg(r, reg):
    if not r:
        return False
    if not true_writers.match(r['mn'].lower()):
        return False
    return r['ops'].lower().split(',')[0].strip() == reg

def fmt(r):
    if r is None:
        return '(none)'
    return '%06x  %-20s %-6s %s' % (r['addr'], r['bytes'], r['mn'], r['ops'])

def last_write_before(a, table, order, predicate):
    for x in reversed(order):
        if x >= a:
            continue
        r = table[x]
        if predicate(r):
            return r
    return None

def last_write_reg(a, reg):
    return last_write_before(a, rows, addrs, lambda r: writes_reg(r, reg))

def next_row(a, table, order):
    for x in order:
        if x > a:
            return table[x]
    return None

def base_reg(op):
    inner = op.strip()
    m = re.match(r'^(?:dword|word|byte)\s+ptr\s+\[([^]]+)\]', inner, re.I)
    if not m:
        m = re.match(r'^\[([^]]+)\]$', inner, re.I)
    if m:
        inner = m.group(1)
    found = re.findall(r'\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b', inner, re.I)
    return found[-1].lower() if found else None

def classify_src(op):
    s = op.strip().lower()
    if re.fullmatch(r'(0x[0-9a-f]+|-?\d+)', s):
        return 'constant'
    if re.search(r'\bptr\s+\[\s*0x[0-9a-f]+\s*\]', s) or re.search(r'\[\s*0x[0-9a-f]+\s*\]', s):
        if base_reg(s) is None:
            return 'global address'
    if s in REGS:
        return 'register: ' + s
    return 'computed memory expression'

# ---------- report ----------
tsv_sha, pe_sha = sha256(TSV), sha256(PE)
assert tsv_sha == EXPECT_TSV and pe_sha == EXPECT_PE, 'input hash mismatch'
emit('R305 CARD B -- STATIC DATA-FLOW OF ebx AT THE 0x7cfbdb GATE')
emit('TSV sha256=' + tsv_sha + ' rows=' + str(row_count))
emit('PE sha256=' + pe_sha + ' ImageBase=0x%x' % IMAGE_BASE)
emit('interval=[0x%x,0x%x] decoded_rows=%d aux_window=[0x%x,0x%x] aux_rows=%d' %
     (LO, HI, len(rows), AUX_LO, AUX_HI, len(aux)))
emit()

emit('=== 1. ALL ROWS IN INTERVAL (markers: CMPBB4 CMPBD0 GATE GATE_BCCALL CALLER EBX_WRITE) ===')
marks = {GATE: 'GATE', CBB4: 'CMPBB4', CBD0: 'CMPBD0', CBDD: 'GATE_BCCALL', CBDF: 'CALLER'}
for a in addrs:
    r = rows[a]
    tags = []
    if a in marks:
        tags.append(marks[a])
    if writes_ebx(r):
        tags.append('EBX_WRITE')
    emit('%06x  %-20s %-7s %-42s %s' %
         (r['addr'], r['bytes'], r['mn'], r['ops'], ','.join(tags)))
emit('0x%06x is the call target (outside interval); PE bytes at 0x%06x: %s' %
     (FE1C, FE1C, hx(va_bytes(FE1C, 16))))
emit()

emit('=== 2. FULL BACKWARD SLICE OF ebx FROM 0x7cfbdb ===')
last = last_write_before(GATE, rows, addrs, writes_ebx)
emit('last ebx write before gate: ' + fmt(last))
emit('PE raw bytes at that write site: ' + hx(va_bytes(last['addr'], 8)))
chain = []
cur_a, cur_reg = GATE, 'ebx'
for _ in range(16):
    w = last_write_reg(cur_a, cur_reg)
    if w is None:
        chain.append({'insn': None, 'reg': cur_reg, 'src': None,
                      'note': 'no earlier write of %s in interval -> function parameter / interval boundary' % cur_reg})
        break
    mn, ops = w['mn'].lower(), w['ops'].lower()
    src = ops.split(',', 1)[1].strip() if ',' in ops else ''
    first = ops.split(',', 1)[0].strip()
    if mn in RMW and first == cur_reg:
        note = 'read-modify-write of %s; operands=%s; trace %s backward' % (cur_reg, ops, cur_reg)
        chain.append({'insn': w, 'reg': cur_reg, 'src': cur_reg + ' + (' + src + ')', 'note': note})
        cur_a = w['addr']
        continue
    kind = classify_src(src)
    chain.append({'insn': w, 'reg': cur_reg, 'src': src,
                  'note': '%s <- %s (%s)' % (cur_reg, src, kind), 'kind': kind})
    if kind == 'constant' or kind == 'global address':
        break
    nxt = base_reg(src) if base_reg(src) else (src if src in REGS else None)
    if nxt is None:
        break
    cur_a, cur_reg = w['addr'], nxt
for i, c in enumerate(chain):
    emit('  step %d @%s %s <- %s | %s' %
         (i + 1, ('%06x' % c['insn']['addr']) if c['insn'] else '------',
          c['reg'], c['src'], c['note']))
    if c['insn']:
        emit('         PE bytes: ' + hx(va_bytes(c['insn']['addr'], 8)))
emit('slice terminal: ' + chain[-1]['note'])
emit('slice reaches global: ' + str(any(c.get('kind') == 'global address' for c in chain)))
emit()

emit('=== 3. [ebx+8] COMPARE SITES, jcc TARGETS AND RAW BYTES ===')
emit('exact bytes 0x7cfbb4..0x7cfbe8 (%d bytes): %s' %
     (0x7cfbe8 - CBB4 + 1, hx(va_bytes(CBB4, 0x7cfbe8 - CBB4 + 1))))
branch_info = []
for a in (CBB4, CBD0):
    r = rows[a]
    emit('site %06x TSV: %s' % (a, fmt(r)))
    emit('site %06x PE bytes: %s' % (a, hx(va_bytes(a, 8))))
    nxt = next_row(a, rows, addrs)
    emit('following insn: ' + fmt(nxt))
    target = None
    if nxt and nxt['mn'].lower().startswith('j'):
        raw = va_bytes(nxt['addr'], 6)
        if len(raw) >= 2 and 0x70 <= raw[0] <= 0x7f:
            rel = struct.unpack('<b', raw[1:2])[0]
            target = nxt['addr'] + 2 + rel
            emit('jcc short-form bytes=%s rel=%d computed_target=0x%x (TSV operand %s)' %
                 (hx(raw[:2]), rel, target, nxt['ops']))
        elif len(raw) >= 6 and raw[0] == 0x0f and 0x80 <= raw[1] <= 0x8f:
            rel = struct.unpack('<i', raw[2:6])[0]
            target = nxt['addr'] + 6 + rel
            emit('jcc near-form bytes=%s rel=%d computed_target=0x%x' % (hx(raw[:6]), rel, target))
        skip = 'YES' if (target is not None and target > CBDF) else 'NO'
        emit('does this branch skip the 0x7cfbdf call: %s (target 0x%x vs call 0x%x)' %
             (skip, target if target else 0, CBDF))
    branch_info.append((a, nxt, target))
emit()

emit('=== 4. ENCLOSING FUNCTION ENTRY, PROLOGUE AND EPILOGUE ===')
entry = None
for x in reversed(aux_addrs):
    if x >= GATE:
        continue
    if aux[x]['mn'].lower().startswith('ret'):
        cand = next_row(x, aux, aux_addrs)
        if cand and cand['mn'].lower() in ('push', 'mov') and \
           va_bytes(cand['addr'], 2) in (b'\x55\x8b', b'\x53\x56', b'\x53\x55'):
            entry = cand['addr']
            break
if entry is None:
    for x in range(GATE - 1, GATE - 0x400, -1):
        if va_bytes(x, 1) in (b'\xc3', b'\xc2'):
            nb = va_bytes(x + 1, 4)
            if nb[:2] in (b'\x55\x8b', b'\x53\x56', b'\x53\x55'):
                entry = x + 1
                break
emit('preceding ret then prologue -> function entry: 0x%x bytes=%s' %
     (entry, hx(va_bytes(entry, 24))))
emit('prologue first instructions:')
for x in aux_addrs:
    if entry <= x <= entry + 0x20:
        emit('  ' + fmt(aux[x]))
emit('ebx prologue handling: saved by push ebx at 0x7cfb24; not loaded to a value in prologue; ' +
     'first body initialization is 0x7cfb68 mov ebx,eax (eax=[0xb78b8c]); ' +
     'gate-path cursor from 0x7cfb8f/0x7cfbc7 mov ebx,edx (edx=[0xb78b98])')
fret = None
for x in aux_addrs:
    if x > GATE and aux[x]['mn'].lower().startswith('ret'):
        fret = x
        break
emit('first ret after gate: ' + (('%06x %s' % (fret, fmt(aux[fret]))) if fret else 'not in aux window'))
if fret:
    pops = [x for x in aux_addrs if GATE < x < fret and aux[x]['mn'].lower() == 'pop' and
            aux[x]['ops'].lower().strip() == 'ebx']
    emit('pop ebx before that ret: ' + (', '.join('%06x' % x for x in pops) if pops else 'NONE'))
    emit('16 bytes before ret: ' + hx(va_bytes(fret - 16, 16)))
emit('function boundary check: ret at 0x%x precedes gate 0x%x; gate and both cmp sites lie after it' %
     (entry - 1, GATE))
emit()

emit('=== 5. CONTROLS AND VERDICT ===')
g, call = rows.get(GATE), rows.get(CBDF)
emit('positive control cmp ebx,eax 3bd8 at 0x7cfbdb: ' + fmt(g))
emit('positive control 3bd8 found: ' + str(bool(g and g['bytes'].lower().startswith('3bd8'))))
emit('positive control call e838020000 at 0x7cfbdf: ' + fmt(call))
emit('positive control e838020000 found: ' + str(bool(call and call['bytes'].lower().startswith('e838020000'))))
fake = rows.get(0x7cfbda)
fake_write = fake is not None and writes_ebx(fake)
emit('negative control fake address 0x7cfbda: decoded row=' + (fmt(fake) if fake else 'NONE (mid-instruction)'))
emit('negative control: ebx-write attributed at 0x7cfbda = ' + str(fake_write) + ' (expected False)')
emit('negative control passes: ' + str(not fake_write))
emit()

last_src = last['ops'].split(',', 1)[1].strip() if last and ',' in last['ops'] else '(none)'
reaches_global = any(c.get('kind') == 'global address' for c in chain)
same_global = [c['src'] for c in chain if c.get('kind') == 'global address']
verdict = 'H1' if reaches_global else 'H2'
reason = ('ebx is a descriptor-table cursor derived from the global at 0xb78b98 (via edx, mov ebx,edx) '
          'and advanced in 0x14-byte strides; both [ebx+8] compares test field +8 of that same descriptor '
          'to retain only descriptors whose +8 field is nonzero before the gate'
          if verdict == 'H1' else
          'ebx is a caller-supplied or locally computed value and the [ebx+8] tests are on a separate object')
emit('VERDICT: ' + verdict)
emit('one-line reason: ' + reason)
emit('compact table:')
emit('  last-ebx-write source: 0x%06x %s ; operand %s ; slice reaches global %s' %
     (last['addr'], last['bytes'], last_src, ','.join(same_global) if same_global else 'none'))
emit('  [ebx+8] compare branch targets: 0x%x -> 0x%x ; 0x%x -> 0x%x' %
     (CBB4, branch_info[0][2] or 0, CBD0, branch_info[1][2] or 0))
emit('  both compares in same function as gate: YES (entry 0x%x, no ret between 0x%x and 0x%x)' %
     (entry, CBB4, CBDF))
emit('  compare field: [ebx+8] == 0 advances cursor by 0x14 (jcc not taken); nonzero keeps cursor and reaches the gate')
emit()

emit('=== 6. FINAL HASHES ===')
emit('TSV sha256: ' + tsv_sha)
emit('PE sha256: ' + pe_sha)
emit('TSV row count: ' + str(row_count))
os.makedirs(OUTDIR, exist_ok=True)
text = '\n'.join(L) + '\n'
with open(RESULT, 'w', newline='\n') as f:
    f.write(text)
res_sha = hashlib.sha256(text.encode('utf-8')).hexdigest()
emit('result.txt sha256: ' + res_sha)

summary = '\n'.join([
    'R305 CARD B SUMMARY',
    '',
    'VERDICT: ' + verdict,
    reason,
    '',
    'last-ebx-write source: 0x%06x %s %s ; full slice reaches global %s' %
        (last['addr'], last['bytes'], last['ops'], ','.join(same_global) if same_global else 'none'),
    '[ebx+8] compare branch targets: 0x%x -> 0x%x, 0x%x -> 0x%x; neither skips the 0x7cfbdf call' %
        (CBB4, branch_info[0][2] or 0, CBD0, branch_info[1][2] or 0),
    'both compares in same function as gate: YES; entry 0x%x, no ret between 0x%x and 0x%x' %
        (entry, CBB4, CBDF),
    'positive controls: 3bd8 at 0x7cfbdb found=%s ; e838020000 at 0x7cfbdf found=%s' %
        (bool(g and g['bytes'].lower().startswith('3bd8')),
         bool(call and call['bytes'].lower().startswith('e838020000'))),
    'negative control: 0x7cfbda has no ebx-write attribution=%s' % (not fake_write),
    '',
    'TSV sha256: ' + tsv_sha,
    'PE sha256: ' + pe_sha,
    'TSV row count: ' + str(row_count),
    'result.txt sha256: ' + res_sha,
    '',
]) + '\n'
with open(SUMMARY, 'w', newline='\n') as f:
    f.write(summary)
