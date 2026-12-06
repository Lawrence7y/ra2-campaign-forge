#!/usr/bin/env python3
# R297AS lead-executed static evidence. Streaming TSV pass recording target line numbers,
# then bounded file slices for context windows. One evidence command, no whole-text detail disasm.
import hashlib
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TSV = ROOT / '_r281_lead' / 'insn.tsv'
PE = ROOT / 'ra2bench' / 'gamemd.exe'
SYMBOLS = ROOT / 'out' / 'reverse' / 'symbols.json'
OUT = ROOT / '_r297as' / 'EVIDENCE_R297AS.md'
IB = 0x400000
PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TSV_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
TSV_ROWS = 1392706
VTABLES = (0x7e195c, 0x7edfac, 0x7f108c, 0x7e1964)
A_TARGET = 0x7c970c
A_PREV = 0x7c978a
READ_SITES = (0x429331, 0x6933a4)
WRITE_SITE = 0x40d1b2
CALLER_STARTS = (0x72ad20, 0x533fd0, 0x4a8960, 0x4c6320, 0x5349c0, 0x675210, 0x67f9c0)
TARGETS = set([A_TARGET, A_PREV, WRITE_SITE] + list(READ_SITES) + list(CALLER_STARTS))

lines = []
def emit(s=''):
    lines.append(str(s).replace('`', ''))

def hx(v):
    return '0x%x' % v if v is not None else 'none'

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

pe = PE.read_bytes()
pe_sha = hashlib.sha256(pe).hexdigest()
e_lfanew = struct.unpack_from('<I', pe, 0x3c)[0]
assert pe[e_lfanew:e_lfanew + 4] == b'PE\0\0'
nsec = struct.unpack_from('<H', pe, e_lfanew + 6)[0]
optsz = struct.unpack_from('<H', pe, e_lfanew + 20)[0]
sec_off = e_lfanew + 24 + optsz
secs = []
for i in range(nsec):
    o = sec_off + i * 40
    name = pe[o:o + 8].rstrip(b'\0').decode('ascii', 'replace')
    vs, va, rs, rp = struct.unpack_from('<IIII', pe, o + 8)
    secs.append((name, IB + va, vs, rs, rp))

def va_to_raw(va):
    for name, sva, vsize, rsize, rptr in secs:
        if sva <= va < sva + max(vsize, rsize):
            if va - sva >= rsize:
                return name, None
            return name, rptr + (va - sva)
    return None, None

def raw_bytes(va, n):
    name, off = va_to_raw(va)
    if off is None:
        return name, None
    return name, pe[off:off + n]

symbols = json.load(open(SYMBOLS, 'r', encoding='utf-8'))
vt_sym = {}
for cname, cdata in symbols.get('classes', {}).items():
    for field, val in cdata.items():
        if isinstance(val, str):
            try:
                v = int(val, 16)
            except ValueError:
                continue
            if v in VTABLES:
                vt_sym.setdefault(v, []).append(cname + ':' + field)

# ---- one streaming pass: record target line indices and exact call edges ----
target_lines = {t: [] for t in TARGETS}
a_in = []
fake_in = []
token_mov = 0
mov_fake = 0
n_rows = 0
with open(TSV, 'r', encoding='utf-8') as f:
    for ln, line in enumerate(f):
        n_rows += 1
        parts = line.rstrip('\n').split('\t')
        if len(parts) < 4:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        mnem, ops = parts[2], parts[3]
        if addr in TARGETS:
            target_lines[addr].append(ln)
        if mnem == 'call' and ops.startswith('0x'):
            try:
                dst = int(ops, 16)
            except ValueError:
                dst = None
            if dst == A_TARGET:
                a_in.append(addr)
            if dst == 0x7c970d:
                fake_in.append(addr)
        if mnem == 'mov' and ops == 'ecx, 0x87f7e8':
            token_mov += 1
        if mnem == 'mov' and ops == 'ecx, 0x87f7e9':
            mov_fake += 1

tsv_sha = sha256_file(TSV)
all_lines = None
def parsed_slice(t, before, after):
    global all_lines
    if all_lines is None:
        all_lines = TSV.read_text(encoding='utf-8').splitlines()
    if not target_lines.get(t):
        return []
    i = target_lines[t][0]
    out = []
    for line in all_lines[max(0, i - before):i + after + 1]:
        p = line.split('\t')
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        out.append((a, p[1], p[2], p[3]))
    return out

# ---------------- emit report ----------------
emit('# R297AS static evidence')
emit('')
emit('Question A: is 0x7c970c, the sole outgoing target of generic helper 0x7c978a, a construction root or another generic runtime helper.')
emit('Question B: do the dereference reads at 0x429331 and 0x6933a4 access the MouseClass vptr cell at 0x87f7e8, and do the listed 0x67e870 callers show construction patterns.')
emit('')
emit('## Controls and hashes')
emit('| item | value |')
emit('|---|---|')
emit('| PE sha256 | %s |' % pe_sha)
emit('| PE sha256 expected | %s |' % PE_SHA)
emit('| PE sha256 OK | %s |' % (pe_sha == PE_SHA))
emit('| TSV sha256 | %s |' % tsv_sha)
emit('| TSV sha256 expected | %s |' % TSV_SHA)
emit('| TSV sha256 OK | %s |' % (tsv_sha == TSV_SHA))
emit('| TSV rows | %d |' % n_rows)
emit('| TSV rows expected | %d |' % TSV_ROWS)
emit('| TSV rows OK | %s |' % (n_rows == TSV_ROWS))
emit('| sections | %s |' % ', '.join('%s 0x%x' % (n, va) for n, va, vs, rs, rp in secs))
emit('')
emit('## Card A: helper target 0x7c970c')
name, off = va_to_raw(A_TARGET)
emit('section for 0x7c970c: %s raw offset %s' % (name, hx(off)))
name, raw = raw_bytes(A_TARGET, 64)
emit('PE bytes at 0x7c970c (64): %s' % (raw.hex() if raw else 'zero-fill or unmapped'))
name, raw = raw_bytes(A_PREV, 24)
emit('PE bytes at 0x7c978a (24): %s' % (raw.hex() if raw else 'none'))
win = parsed_slice(A_TARGET, 0, 60)
body = []
for row in win:
    body.append(row)
    if row[2] == 'ret':
        break
emit('decoded rows from 0x7c970c until ret:')
for addr, b, m, o in body:
    emit('| 0x%x | %s | %s | %s |' % (addr, b, m, o))
out_edges = []
vt_store = 0
off5518 = 0
sub_esp = 0
for addr, b, m, o in body:
    if m == 'call' and o.startswith('0x'):
        try:
            out_edges.append((addr, int(o, 16)))
        except ValueError:
            pass
    for vt in VTABLES:
        if ('0x%x' % vt) in o.lower() and m == 'mov':
            vt_store += 1
    if '0x5518' in o.lower():
        off5518 += 1
    if m == 'sub' and o.startswith('esp'):
        sub_esp += 1
emit('strict body length: %d decoded rows' % len(body))
emit('direct outgoing edges: %s' % ', '.join('%s to %s' % (hx(a), hx(d)) for a, d in out_edges))
emit('vtable literal stores in strict body: %d' % vt_store)
emit('offset 0x5518 writes in strict body: %d' % off5518)
emit('sub esp patterns in strict body: %d' % sub_esp)
emit('exact decoded E8 in-edges into 0x7c970c: %d' % len(a_in))
emit('E8 in-edge sources: %s' % ', '.join(hx(a) for a in sorted(a_in)))
emit('exact decoded E8 in-edges into fake 0x7c970d: %d (negative control)' % len(fake_in))
emit('symbols.json records for target helpers: %s' % (str(vt_sym.get(A_TARGET, []) + vt_sym.get(A_PREV, [])) if (vt_sym.get(A_TARGET) or vt_sym.get(A_PREV)) else 'none'))
emit('Card A verdict: %s' % ('H1 construction related' if (vt_store or off5518 or sub_esp) else 'H2 generic runtime helper family'))
emit('')
emit('## Card B: dereference reads and 0x67e870 callers')
emit('exact mov ecx, 0x87f7e8 rows: %d' % token_mov)
emit('exact mov ecx, 0x87f7e9 rows (negative control): %d' % mov_fake)
write_rows = [r for r in parsed_slice(WRITE_SITE, 0, 3) if r[0] == WRITE_SITE]
emit('write site 0x40d1b2 exact rows: %s' % str([(hx(a), m, o) for a, b, m, o in write_rows]))
for s in READ_SITES:
    name, raw = raw_bytes(s, 32)
    emit('read site %s PE bytes (32): %s' % (hx(s), raw.hex() if raw else 'none'))
    w = parsed_slice(s, 30, 40)
    emit('context rows around %s:' % hx(s))
    for addr, b, m, o in w:
        emit('| 0x%x | %s | %s | %s |' % (addr, b, m, o))
for s in CALLER_STARTS:
    rows_here = parsed_slice(s, 0, 80)
    vt = 0
    off = 0
    sub = 0
    calls = []
    for addr, b, m, o in rows_here:
        for v in VTABLES:
            if ('0x%x' % v) in o.lower() and m == 'mov':
                vt += 1
        if '0x5518' in o.lower():
            off += 1
        if m == 'sub' and o.startswith('esp'):
            sub += 1
        if m == 'call':
            calls.append((addr, o))
        if m == 'ret':
            break
    emit('caller start %s rows in window: %d' % (hx(s), len(rows_here)))
    emit('caller %s vtable stores %d, offset 0x5518 writes %d, sub esp %d' % (hx(s), vt, off, sub))
    emit('caller %s first rows: %s' % (hx(s), ' | '.join('%s %s %s' % (hx(a), m, o) for a, b, m, o in rows_here[:8])))
    emit('caller %s direct calls: %s' % (hx(s), ', '.join('%s %s' % (hx(a), o) for a, o in calls[:12])))
emit('Card B verdict: see exact observations above; no runtime claim and no guessed numbers.')
emit('')
emit('Artifacts: _r297as/EVIDENCE_R297AS.md generated by lead-executed script _r297as/lead_evidence.py. No gamemd launch, no dynamic claim, no whole-text detail disassembly, no gate or FACT_INDEX edit, no meta-audit.')

text = '\n'.join(lines) + '\n'
assert '\r' not in text and '`' not in text
OUT.write_text(text, encoding='utf-8')
print('WROTE', OUT, 'bytes', len(text), 'sha256', hashlib.sha256(text.encode()).hexdigest())
print('CHECKS PE=%s TSVsha=%s TSVrows=%s' % (pe_sha == PE_SHA, tsv_sha == TSV_SHA, n_rows == TSV_ROWS))
print('A inedges=%d A outedges=%s B movecx=%d B fake=%d' % (len(a_in), out_edges, token_mov, mov_fake))
