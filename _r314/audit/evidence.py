#!/usr/bin/env python3
"""R314 independent auditor: one TSV stream, one run, three outputs."""
import hashlib
import json
import os
import re
import struct
import pefile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, os.pardir, os.pardir))
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
CA = os.path.abspath(os.path.join(HERE, os.pardir, 'cardA', 'result.txt'))
CB = os.path.abspath(os.path.join(HERE, os.pardir, 'cardB', 'result.txt'))
CAS = os.path.abspath(os.path.join(HERE, os.pardir, 'cardA', 'evidence.py'))

EXPECT = {
    'insn.tsv': '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    'gamemd.exe': '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    'symbols.json': '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}

A_TOKENS = ['0x410d38', '0x410d58', '0x410d7c', '0x410d8c',
            '0x410d9a', '0x410dae', '0x410dc0', '0x7e12ac', '0x7e12b8']
B_TOKENS = ['0x87cb20', '0x87cba0']
TOKENS = sorted(set(A_TOKENS + B_TOKENS), key=lambda s: int(s, 16))

A_ANCHORS = [0x7d140b, 0x7d141b, 0x7d143f, 0x7d1467, 0x7dcec2, 0x7dceda,
             0x410d38, 0x410d58, 0x410d7c, 0x410d8c, 0x410d9a, 0x410dae,
             0x410dc0, 0x410dba, 0x7e12ac, 0x7e12b8]
B_ANCHORS = [0x7d4b92, 0x7d48bd, 0x7d4a7b, 0x7d48a0, 0x7d4888, 0x7d48af, 0x7d48b1]
ALL_ANCHORS = sorted(set(A_ANCHORS + B_ANCHORS))

BODY_STARTS = {'A': 0x7d140b, 'F': 0x7d482c, 'G': 0x7d4b92}
DWORDS8 = [0x410d38, 0x410d58, 0x410d7c, 0x410d8c, 0x410d8c,
           0x410d9a, 0x410dae, 0x410dc0]
DISTINCT = sorted(set(DWORDS8))
FORBIDDEN = [0x7d1472, 0x7dcec2, 0x7dceda]

G_START = 0x7d4b92
C1, C2 = 0x7d48bd, 0x7d4a7b
FAKE = 0x7d4b93


def hx(v):
    return '0x%x' % v if v is not None else 'NONE'


def clean(s):
    return str(s).replace('\r', '')


def sha_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


# ---------- integrity (TSV hash is computed inside the single stream below) ----------
hashes = {}
hashes['gamemd.exe'] = sha_file(EXE)
hashes['symbols.json'] = sha_file(SYM)
integrity = {}
for key in ('gamemd.exe', 'symbols.json'):
    integrity[key] = {'got': hashes[key], 'expected': EXPECT[key],
                      'state': 'MATCH' if hashes[key] == EXPECT[key] else 'MISMATCH'}

# ---------- ONE streaming pass over the TSV ----------
tok_re = re.compile(r'0x[0-9a-fA-F]+')
tok_set = set(TOKENS)
anchor_set = set(ALL_ANCHORS)
bodies = {}
for name, start in BODY_STARTS.items():
    bodies[name] = {'start': start, 'started': False, 'done': False,
                    'rows': [], 'pre_last_ret': None}
token_counts = dict((t, 0) for t in TOKENS)
anchor_rows = {}
xref_g = []
fake_call = []
fake_any = []
neg_a1 = []
rows = 0
cr_bytes = 0
last_ret = None
h_tsv = hashlib.sha256()
with open(TSV, 'rb') as fh:
    for raw in fh:
        h_tsv.update(raw)
        rows += 1
        if b'\r' in raw:
            cr_bytes += 1
        line = raw.rstrip(b'\n').decode('latin-1').replace('\r', '')
        parts = line.split('\t')
        if len(parts) < 4:
            continue
        try:
            a = int(parts[0], 16)
        except ValueError:
            continue
        mn = parts[2]
        ops = '\t'.join(parts[3:])
        row = (a, parts[0], parts[1], mn, ops)
        if a in anchor_set:
            anchor_rows[a] = row
        for name, st in bodies.items():
            if not st['started'] and a >= st['start']:
                st['started'] = True
                st['pre_last_ret'] = last_ret
            if st['started'] and not st['done']:
                st['rows'].append(row)
                if mn.lower().startswith('ret'):
                    st['done'] = True
        if mn == 'call' and ops.strip() == hx(G_START):
            xref_g.append((row, last_ret))
        if ops.strip() == hx(FAKE):
            fake_any.append(row)
            if mn == 'call':
                fake_call.append(row)
        if mn in ('call', 'jmp') and ops.strip() == hx(0x7d1472):
            neg_a1.append(row)
        found = tok_re.findall(ops)
        for t in tok_set:
            if t in found:
                token_counts[t] += 1
        if mn.lower().startswith('ret'):
            last_ret = row

hashes['insn.tsv'] = h_tsv.hexdigest()
integrity['insn.tsv'] = {'got': hashes['insn.tsv'], 'expected': EXPECT['insn.tsv'],
                         'state': 'MATCH' if hashes['insn.tsv'] == EXPECT['insn.tsv'] else 'MISMATCH'}
all_hash_ok = all(v['state'] == 'MATCH' for v in integrity.values())

# ---------- strict bodies ----------
body_info = {}
for name, st in bodies.items():
    br = st['rows']
    body_info[name] = {
        'start': st['start'],
        'last_ret': br[-1][0] if br else None,
        'row_count': len(br),
        'rows': br,
        'pre_last_ret': st['pre_last_ret'],
    }
F = body_info['F']['rows']
G = body_info['G']['rows']
f_addr_set = set(r[0] for r in F)


def is_mem(ops):
    return 'ptr [' in ops


def has_sub_token(ops, token):
    return token in ops


g_mem = [r for r in G if is_mem(r[4])]
g_calls = [r for r in G if r[3] == 'call']
g_arg = [r for r in G if is_mem(r[4]) or r[3] in ('push', 'lea', 'mov')]
g_plus50 = [r for r in G if '+ 0x50' in r[4] or '[esi+0x50]' in r[4] or '[esi + 0x50]' in r[4]]
g_tokens = [r for r in G if any(has_sub_token(r[4], t) for t in B_TOKENS)]
g_87cb20 = [r for r in G if '87cb20' in r[4]]
f_tokens = [r for r in F if any(has_sub_token(r[4], t) for t in B_TOKENS)]
whole_tokens = {}
for t in B_TOKENS:
    whole_tokens[t] = token_counts[t]

new_table_rows = [r for r in F if r[0] in (0x7d48a0, 0x7d48b9)]
new_table_arg = any(r[0] == 0x7d48a0 for r in F) and any(r[0] == 0x7d48b9 for r in F)
pos_b1 = bool(g_plus50) or new_table_arg
call1_ok = any(r[0] == C1 for r, _ in xref_g)
call2_ok = any(r[0] == C2 for r, _ in xref_g)
call1_in_f = C1 in f_addr_set
call2_in_f = C2 in f_addr_set
pos_b2 = call1_ok and call2_ok and call1_in_f and call2_in_f
neg_b1 = not fake_call and not fake_any
neg_b2 = not g_tokens and not g_87cb20

# ---------- PE / IAT ----------
pe = pefile.PE(EXE, fast_load=False)
if not hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
image_base = pe.OPTIONAL_HEADER.ImageBase
descs = getattr(pe, 'DIRECTORY_ENTRY_IMPORT', [])
dll_list = []
for d in descs:
    try:
        dll_list.append(d.dll.decode('latin-1'))
    except Exception:
        dll_list.append(repr(d.dll))

sections = []
for s in pe.sections:
    sections.append({
        'va': image_base + s.VirtualAddress,
        'rva': s.VirtualAddress,
        'span': max(s.Misc_VirtualSize, s.SizeOfRawData),
        'raw': s.SizeOfRawData,
        'ptr': s.PointerToRawData,
        'name': s.Name.rstrip(b'\x00').decode('latin-1'),
    })

exe_fh = open(EXE, 'rb')


def va_info(va):
    rva = va - image_base
    for s in sections:
        if s['rva'] <= rva < s['rva'] + s['span']:
            delta = rva - s['rva']
            return rva, s['name'], s['ptr'] + delta, s['raw'] - delta
    return rva, 'NO_SECTION', None, -1


def read8(va):
    rva, sec, off, avail = va_info(va)
    if off is None or avail < 8:
        return None, sec, rva, off, avail
    exe_fh.seek(off)
    return exe_fh.read(8), sec, rva, off, avail


iat = {}
for d in descs:
    dll = dll_list[descs.index(d)]
    ft = d.struct.FirstThunk
    oft = d.struct.OriginalFirstThunk or ft
    i = 0
    while i < 100000:
        lv = pe.get_data(oft + 4 * i, 4)
        if lv is None or len(lv) < 4:
            break
        v = struct.unpack('<I', lv)[0]
        if v == 0:
            break
        slot_va = image_base + ft + 4 * i
        if v & 0x80000000:
            rec = {'dll': dll, 'slot_va': slot_va, 'slot_rva': ft + 4 * i,
                   'lookup_rva': oft + 4 * i, 'lookup_val': v,
                   'symbol': None, 'hint': None, 'ordinal': v & 0xffff}
        else:
            nb = pe.get_data(v + 2, 256)
            sym = nb.split(b'\x00')[0].decode('latin-1') if nb else None
            rec = {'dll': dll, 'slot_va': slot_va, 'slot_rva': ft + 4 * i,
                   'lookup_rva': oft + 4 * i, 'lookup_val': v,
                   'symbol': sym, 'hint': v & 0xffff, 'ordinal': None}
        iat[slot_va] = rec
        i += 1

anchors = {}
for va in ALL_ANCHORS:
    data, sec, rva, off, avail = read8(va)
    tr = anchor_rows.get(va)
    tsb = tr[2] if tr else None
    if tr is None:
        match = 'NO_TSV_ROW'
    elif data is not None and data[:len(tsb) // 2].hex() == tsb.lower():
        match = 'MATCH'
    else:
        match = 'MISMATCH'
    anchors[va] = {'va': va, 'section': sec, 'rva': rva, 'file_offset': off,
                   'raw_avail': avail, 'bytes8': data.hex() if data else None,
                   'tsv_bytes': tsb, 'match': match}

resolved = {}
for d in DISTINCT:
    rec = iat.get(d)
    resolved[d] = bool(rec is not None and rec.get('symbol'))
all_resolved = all(resolved.values())
code_target_present = any(d in FORBIDDEN for d in DISTINCT)

ptr_ac, ptr_b8 = {}, {}
for va in (0x7e12ac, 0x7e12b8):
    data, sec, rva, off, avail = read8(va)
    pv = struct.unpack('<I', data[:4])[0] if data else None
    ptr_ac[va] = {'bytes8': data.hex() if data else None, 'dword': pv,
                  'iat_record': iat.get(pv) if pv is not None else None}
    ptr_ac[va]['held_section'] = va_info(pv)[1] if pv is not None else None
    ptr_ac[va]['held_is_iat'] = pv in iat if pv is not None else None

# ---------- controls ----------
r_a1 = anchor_rows.get(0x7d141b)
pos_a1_row = bool(r_a1 and r_a1[3] == 'call' and 'dword ptr [0x7e12b8]' in r_a1[4].lower())
# Card definition: the call operand slot 0x7e12b8 itself resolves to TlsGetValue
# via the PE import directory (not the dword stored inside that slot).
slot_b8_rec = iat.get(0x7e12b8)
pos_a1_tls = bool(slot_b8_rec and (slot_b8_rec.get('symbol') or '').lower() == 'tlsgetvalue')
pos_a1 = pos_a1_row and pos_a1_tls
stored_b8 = ptr_ac[0x7e12b8]['dword']
kernel32_present = any(('kernel32.dll' in d.lower()) or (d.lower() == 'kernel32') for d in dll_list)
rec_410dae = iat.get(0x410dae)
pos_a2 = bool(kernel32_present and rec_410dae
              and rec_410dae.get('dll', '').lower().endswith('kernel32.dll')
              and (rec_410dae.get('symbol') or '').lower() == 'tlsgetvalue')
neg_a1_pass = len(neg_a1) == 0
neg_a2 = not code_target_present

q1 = 'H1' if (all_resolved and pos_a1 and pos_a2 and neg_a1_pass and neg_a2
              and not code_target_present) else 'H2'
q2 = 'H1' if (pos_b1 and pos_b2 and neg_b1 and neg_b2) else 'H2'

controls = {
    'POS-A1': {'result': 'PASS' if pos_a1 else 'FAIL',
               'evidence': 'row=%s ; slot 0x7e12b8 IAT=%s ; stored dword=%s held_section=%s'
                           % (r_a1[1] + chr(9) + r_a1[2] + chr(9) + r_a1[3] + chr(9) + r_a1[4]
                              if r_a1 else 'NO_TSV_ROW',
                              ('dll=%s symbol=%s' % (slot_b8_rec['dll'], slot_b8_rec['symbol']))
                              if slot_b8_rec else 'NONE',
                              hx(stored_b8), ptr_ac[0x7e12b8]['held_section'])},
    'POS-A2': {'result': 'PASS' if pos_a2 else 'FAIL',
               'evidence': 'kernel32_present=%s ; IAT record for 0x410dae=%s ; bytes8=%s'
                           % (kernel32_present,
                              ('dll=%s symbol=%s' % (rec_410dae['dll'], rec_410dae['symbol']))
                              if rec_410dae else 'NONE',
                              anchors[0x410dae]['bytes8'])},
    'NEG-A1': {'result': 'PASS' if neg_a1_pass else 'FAIL',
               'evidence': 'direct call/jmp rows with operand exactly 0x7d1472=%d' % len(neg_a1)},
    'NEG-A2': {'result': 'PASS' if neg_a2 else 'FAIL',
               'evidence': 'published dwords=%s ; forbidden=%s ; overlap=%s'
                           % (','.join(hx(d) for d in DWORDS8),
                              ','.join(hx(d) for d in FORBIDDEN), code_target_present)},
    'POS-B1': {'result': 'PASS' if pos_b1 else 'FAIL',
               'evidence': 'G_PLUS_50_ROWS=%d ; new_table_arg=%s ; F rows present=%s'
                           % (len(g_plus50), new_table_arg,
                              ','.join(hx(r[0]) for r in new_table_rows))},
    'POS-B2': {'result': 'PASS' if pos_b2 else 'FAIL',
               'evidence': 'call1 0x7d48bd operand=%s in_F=%s ; call2 0x7d4a7b operand=%s in_F=%s ; F=[%s,%s]'
                           % (call1_ok, call1_in_f, call2_ok, call2_in_f,
                              hx(body_info['F']['start']), hx(body_info['F']['last_ret']))},
    'NEG-B1': {'result': 'PASS' if neg_b1 else 'FAIL',
               'evidence': 'rows with operand exactly 0x7d4b93: call=%d any=%d' % (len(fake_call), len(fake_any))},
    'NEG-B2': {'result': 'PASS' if neg_b2 else 'FAIL',
               'evidence': 'G_exact_token_rows=%d ; G_87cb20_substring_rows=%d' % (len(g_tokens), len(g_87cb20))},
}

# ---------- executor claim cross-check ----------
claims = []


def claim(name, executor, recomputed, ok, note=''):
    claims.append({'claim': name, 'executor': clean(executor),
                   'recomputed': clean(recomputed),
                   'state': 'AGREE' if ok else 'REFUTED', 'note': clean(note)})


def read_text(path):
    if not os.path.isfile(path):
        return ''
    with open(path, 'r', encoding='utf-8', errors='replace') as fh:
        return fh.read().replace('\r', '')


ta = read_text(CA)
tb = read_text(CB)
tsrc = read_text(CAS)


def grab(text, pat, flags=0, group=1):
    m = re.search(pat, text, flags)
    return m.group(group) if m else None


def block_addrs(text, startmark, endmark, col=1):
    if startmark not in text:
        return set()
    seg = text.split(startmark, 1)[1]
    if endmark in seg:
        seg = seg.split(endmark, 1)[0]
    out = set()
    for ln in seg.splitlines():
        p = ln.split('\t')
        if len(p) > col and p[col].startswith('0x'):
            try:
                out.add(int(p[col], 16))
            except ValueError:
                pass
    return out


ca_rows = grab(ta, r'TSV physical rows:\s*(\d+)')
claim('cardA TSV physical rows', ca_rows, rows, ca_rows == str(rows))
ca_cr = grab(ta, r'TSV CR bytes:\s*(\d+)')
claim('cardA TSV CR bytes', ca_cr, cr_bytes, ca_cr == str(cr_bytes))
ca_imp = grab(ta, r'PE import descriptors:\s*(\d+)')
claim('cardA PE import descriptors', ca_imp, len(descs), ca_imp == str(len(descs)))
ca_iat = grab(ta, r'IAT slots enumerated:\s*(\d+)')
claim('cardA IAT slots enumerated', ca_iat, len(iat), ca_iat == str(len(iat)))
ca_body = grab(ta, r'Body row count:\s*(\d+)')
claim('cardA strict body A row count', ca_body, body_info['A']['row_count'],
      ca_body == str(body_info['A']['row_count']))
for t in A_TOKENS:
    m = grab(ta, r'token\s+' + re.escape(t) + r'\s+count=(\d+)')
    claim('cardA exact token ' + t, m, token_counts[t], m == str(token_counts[t]))
for k in ('POS-A1', 'POS-A2', 'NEG-A1', 'NEG-A2'):
    m = grab(ta, r'^' + re.escape(k) + r':\s*(PASS|FAIL)', re.M)
    claim('cardA ' + k, m, controls[k]['result'], m == controls[k]['result'])
ca_ver = grab(ta, r'^\[VERDICT\]\s*(H1|H2)', re.M)
claim('cardA verdict (Q1)', ca_ver, q1, ca_ver == q1)
ca_body_addrs = set()
seg = ta.split('[STRICT_BODY_0x7d140B]', 1)[1].split('[INDIRECT_JMP_ROWS', 1)[0] if '[STRICT_BODY_0x7d140B]' in ta else ''
for ln in seg.splitlines():
    p = ln.split('\t')
    if p and re.fullmatch(r'[0-9a-f]+', p[0]):
        ca_body_addrs.add(int(p[0], 16))
recomp_a_addrs = set(r[0] for r in body_info['A']['rows'])
claim('cardA strict body A address set', '%d rows' % len(ca_body_addrs),
      '%d rows' % len(recomp_a_addrs), ca_body_addrs == recomp_a_addrs,
      'diff=%s' % sorted(ca_body_addrs ^ recomp_a_addrs))

cb_rows = grab(tb, r'PHYSICAL_ROWS\s+(\d+)')
claim('cardB PHYSICAL_ROWS', cb_rows, rows, cb_rows == str(rows))
f_trip = re.search(r'F_START\s+(0x[0-9a-f]+)\s+F_LAST_RET\s+(0x[0-9a-f]+)\s+F_ROWS\s+(\d+)', tb)
if f_trip:
    claim('cardB F_START', f_trip.group(1), hx(body_info['F']['start']),
          int(f_trip.group(1), 16) == body_info['F']['start'])
    claim('cardB F_LAST_RET', f_trip.group(2), hx(body_info['F']['last_ret']),
          int(f_trip.group(2), 16) == body_info['F']['last_ret'])
    claim('cardB F_ROWS', f_trip.group(3), body_info['F']['row_count'],
          int(f_trip.group(3)) == body_info['F']['row_count'])
g_trip = re.search(r'G_START\s+(0x[0-9a-f]+)\s+G_LAST_RET\s+(0x[0-9a-f]+)\s+G_ROWS\s+(\d+)', tb)
if g_trip:
    claim('cardB G_START', g_trip.group(1), hx(body_info['G']['start']),
          int(g_trip.group(1), 16) == body_info['G']['start'])
    claim('cardB G_LAST_RET', g_trip.group(2), hx(body_info['G']['last_ret']),
          int(g_trip.group(2), 16) == body_info['G']['last_ret'])
    claim('cardB G_ROWS', g_trip.group(3), body_info['G']['row_count'],
          int(g_trip.group(3)) == body_info['G']['row_count'])
cb_xref = grab(tb, r'DIRECT_CALL_XREFS_TO_0x7d4b92\s*\nTOTAL\s+(\d+)')
claim('cardB direct call xrefs to 0x7d4b92', cb_xref, len(xref_g), cb_xref == str(len(xref_g)))
cb_fake = grab(tb, r'FAKE_TARGET_0x7d4b93_XREFS\s+(\d+)')
claim('cardB fake target 0x7d4b93 xrefs', cb_fake, len(fake_any), cb_fake == str(len(fake_any)))
cb_ver = grab(tb, r'^VERDICT:\s*(H1|H2)', re.M)
claim('cardB verdict (Q2)', cb_ver, q2, cb_ver == q2)
for k in ('POS-B1', 'POS-B2', 'NEG-B1', 'NEG-B2'):
    m = grab(tb, r'^' + re.escape(k) + r'\s+(PASS|FAIL)', re.M)
    claim('cardB ' + k, m, controls[k]['result'], m == controls[k]['result'])
cb_f_marks = {hx(a) for a in sorted(block_addrs(tb, 'EXACT_LITERAL_ROWS_IN_F', 'EXACT_LITERAL_ROWS_WHOLE_TSV'))}
recomp_f_marks = {hx(r[0]) for r in f_tokens}
claim('cardB EXACT_LITERAL_ROWS_IN_F address set', ','.join(sorted(cb_f_marks)),
      ','.join(sorted(recomp_f_marks)), cb_f_marks == recomp_f_marks,
      'F strict range is [%s,%s]; out-of-range executor rows=%s'
      % (hx(body_info['F']['start']), hx(body_info['F']['last_ret']),
         ','.join(sorted(a for a in cb_f_marks
                         if a not in recomp_f_marks))))
cb_g_body = block_addrs(tb, 'G_FULL_STRICT_BODY', 'G_MEMORY_OPERANDS', col=1)
recomp_g_body = set(r[0] for r in G)
claim('cardB G_FULL_STRICT_BODY address set', '%d rows' % len(cb_g_body),
      '%d rows' % len(recomp_g_body), cb_g_body == recomp_g_body,
      'diff=%s' % sorted(cb_g_body ^ recomp_g_body))

provenance = []
if ('IMPORT_BY_NAME_BYTE_EVIDENCE' in ta or 'SLOT_CONTENT_TRACE' in ta) and \
   ('IMPORT_BY_NAME_BYTE_EVIDENCE' not in tsrc and 'SLOT_CONTENT_TRACE' not in tsrc):
    provenance.append('cardA result.txt contains sections IMPORT_BY_NAME_BYTE_EVIDENCE and '
                      'SLOT_CONTENT_TRACE that the checked-in cardA evidence.py never emits')
if len(cb_f_marks) != len(recomp_f_marks):
    provenance.append('cardB result.txt EXACT_LITERAL_ROWS_IN_F block is not reproducible '
                      'from the checked-in strict-body predicate')

refuted = [c for c in claims if c['state'] == 'REFUTED']

# ---------- counts table ----------
cnt = []


def add(cat, key, value, detail=''):
    cnt.append((cat, key, value, clean(detail)))


for k in ('insn.tsv', 'gamemd.exe', 'symbols.json'):
    add('integrity', k + '.sha256', integrity[k]['got'],
        'expected=%s state=%s' % (integrity[k]['expected'], integrity[k]['state']))
add('corpus', 'physical_rows', rows, 'single byte-level stream')
add('corpus', 'cr_bytes', cr_bytes, 'CR bytes observed in TSV')
add('corpus', 'image_base', hx(image_base), '')
add('corpus', 'import_descriptors', len(descs), ','.join(dll_list))
add('corpus', 'iat_slots', len(iat), 'strict OriginalFirstThunk enumeration')
add('call_xref', 'xrefs_to_0x7d4b92', len(xref_g),
    ','.join(r[1] for r, _ in xref_g) + ' enclosing=' +
    ','.join(hx(prev[0] + 1) if prev else 'SECTION_START' for _, prev in xref_g))
add('call_xref', 'operand_0x7d4b93_call', len(fake_call), 'fake target direct calls')
add('call_xref', 'operand_0x7d4b93_any', len(fake_any), 'fake target any mnemonic')
add('call_xref', 'direct_call_jmp_0x7d1472', len(neg_a1), 'NEG-A1 set')
add('exact_token', 'slot_pointers', 2, '0x7e12ac -> %s ; 0x7e12b8 -> %s'
    % (hx(ptr_ac[0x7e12ac]['dword']), hx(ptr_ac[0x7e12b8]['dword'])))
for t in TOKENS:
    add('exact_token', t, token_counts[t], 'operand-field full hex literal match')
for name in ('A', 'F', 'G'):
    bi = body_info[name]
    add('strict_body', name, bi['row_count'], 'start=%s last_ret=%s pre_start_ret=%s'
        % (hx(bi['start']), hx(bi['last_ret']),
           hx(bi['pre_last_ret'][0]) if bi['pre_last_ret'] else 'NONE'))
add('strict_body_subset', 'G_memory_operands', len(g_mem), '')
add('strict_body_subset', 'G_call_rows', len(g_calls), '')
add('strict_body_subset', 'G_argument_setup_rows', len(g_arg), '')
add('strict_body_subset', 'G_plus_50_rows', len(g_plus50), '')
add('strict_body_subset', 'G_exact_token_rows', len(g_tokens), '')
add('strict_body_subset', 'F_exact_token_rows', len(f_tokens),
    ','.join(hx(r[0]) for r in f_tokens))
add('strict_body_subset', 'F_new_table_rows', len(new_table_rows),
    ','.join(hx(r[0]) for r in new_table_rows))
for va in ALL_ANCHORS:
    an = anchors[va]
    add('pe_anchor', hx(va), an['bytes8'] or 'NONE',
        'source=%s section=%s rva=%s file_offset=%s raw_avail=%d tsv_bytes=%s match=%s'
        % ('A+B' if va in A_ANCHORS and va in B_ANCHORS else ('A' if va in A_ANCHORS else 'B'),
           an['section'], hx(an['rva']), an['file_offset'], an['raw_avail'],
           an['tsv_bytes'] or 'NO_TSV_ROW', an['match']))
for d in DISTINCT:
    rec = iat.get(d)
    add('iat_resolution', hx(d), 'YES' if resolved[d] else 'NO',
        'section=%s bytes8=%s dll=%s symbol=%s'
        % (va_info(d)[1], anchors[d]['bytes8'],
           rec['dll'] if rec else '-', rec['symbol'] if rec else '-'))
add('iat_resolution', '0x410dba', 'YES' if iat.get(0x410dba) else 'NO',
    'extra anchor, section=%s' % va_info(0x410dba)[1])
for k, v in controls.items():
    add('control', k, v['result'], v['evidence'])
add('verdict', 'Q1_cardA', q1, 'all_dwords_resolve=%s pos_a1=%s pos_a2=%s neg_a1=%s neg_a2=%s'
    % (all_resolved, pos_a1, pos_a2, neg_a1_pass, neg_a2))
add('verdict', 'Q2_cardB', q2, 'pos_b1=%s pos_b2=%s neg_b1=%s neg_b2=%s'
    % (pos_b1, pos_b2, neg_b1, neg_b2))
for c in refuted:
    add('refuted_claim', c['claim'], c['recomputed'], 'executor=%s note=%s' % (c['executor'], c['note']))

# ---------- write three outputs ----------
with open(os.path.join(HERE, 'counts.tsv'), 'w', encoding='utf-8', newline='\n') as fh:
    fh.write('category\tkey\tvalue\tdetail\n')
    for row in cnt:
        fh.write('\t'.join(clean(x).replace('\t', ' ') for x in row) + '\n')

evidence = {
    'integrity': integrity,
    'all_hash_ok': all_hash_ok,
    'physical_rows': rows,
    'cr_bytes': cr_bytes,
    'image_base': hx(image_base),
    'import_descriptors': len(descs),
    'dlls': dll_list,
    'iat_slots': len(iat),
    'tokens': token_counts,
    'bodies': dict((k, {'start': hx(v['start']), 'last_ret': hx(v['last_ret']),
                        'row_count': v['row_count']}) for k, v in body_info.items()),
    'call_xrefs': {
        'to_0x7d4b92': [r[1] for r, _ in xref_g],
        'operand_0x7d4b93_call': len(fake_call),
        'operand_0x7d4b93_any': len(fake_any),
        'direct_call_jmp_0x7d1472': len(neg_a1),
    },
    'slot_pointers': dict((hx(k), {'dword': hx(v['dword']),
                                   'held_section': v['held_section'],
                                   'held_is_iat': v['held_is_iat'],
                                   'iat_symbol': (v['iat_record'] or {}).get('symbol')})
                          for k, v in ptr_ac.items()),
    'iat_resolution': dict((hx(d), {'resolved': resolved[d],
                                    'section': va_info(d)[1],
                                    'bytes8': anchors[d]['bytes8'],
                                    'iat': iat.get(d)}) for d in DISTINCT),
    'anchors': dict((hx(va), anchors[va]) for va in ALL_ANCHORS),
    'controls': controls,
    'verdicts': {'Q1': q1, 'Q2': q2},
    'claims': claims,
    'refuted_claims': refuted,
    'provenance_notes': provenance,
}
with open(os.path.join(HERE, 'evidence.json'), 'w', encoding='utf-8', newline='\n') as fh:
    json.dump(evidence, fh, indent=2, ensure_ascii=False, sort_keys=False)
    fh.write('\n')

L = []
A = L.append
A('R314 INDEPENDENT AUDIT')
A('')
A('Scope: recompute every published numeric claim and all eight controls from the TSV and')
A('gamemd.exe in one script and one invocation. Executor result files were read only as')
A('claim inputs; no executor conclusion was adopted without recomputation.')
A('')
A('CORPUS INTEGRITY')
for k in ('insn.tsv', 'gamemd.exe', 'symbols.json'):
    iv = integrity[k]
    A('%s sha256=%s expected=%s %s' % (k, iv['got'], iv['expected'], iv['state']))
A('Physical TSV rows: %d. CR bytes: %d. ImageBase: %s. Import descriptors: %d. IAT slots: %d.'
  % (rows, cr_bytes, hx(image_base), len(descs), len(iat)))
A('')
A('COUNTS SUMMARY')
for cat in ('call_xref', 'exact_token', 'strict_body', 'pe_anchor'):
    A('%s:' % cat)
    for c in cnt:
        if c[0] == cat:
            A('  %s = %s  (%s)' % (c[1], c[2], c[3]))
A('')
A('CONTROLS')
for k, v in controls.items():
    A('%s: %s | %s' % (k, v['result'], v['evidence']))
A('')
A('CORE VERDICTS')
A('Q1 (card A, IAT slot resolution): %s' % q1)
A('  recomputed: seven distinct dwords resolved=%s ; POS-A1=%s ; POS-A2=%s ; NEG-A1=%s ; NEG-A2=%s'
  % (all_resolved, pos_a1, pos_a2, neg_a1_pass, neg_a2))
A('  decisive bytes: slot 0x7e12b8 IAT=%s ; stored dword=%s section=%s (not an IAT slot) ; 0x410dae IAT record=%s'
  % (slot_b8_rec['symbol'] if slot_b8_rec else 'NONE', hx(stored_b8),
     ptr_ac[0x7e12b8]['held_section'], 'NONE' if rec_410dae is None else rec_410dae['symbol']))
A('Q2 (card B, 0x7d4b92 role): %s' % q2)
A('  recomputed: POS-B1=%s ; POS-B2=%s ; NEG-B1=%s ; NEG-B2=%s'
  % (pos_b1, pos_b2, neg_b1, neg_b2))
A('  decisive rows: 0x7d48bd call in F=%s ; 0x7d4a7b call in F=%s ; F=[%s,%s]'
  % (call1_in_f, call2_in_f, hx(body_info['F']['start']), hx(body_info['F']['last_ret'])))
A('Q1 pairing: 0x410dae equals stored dword at 0x7e12b8 (%s): %s ; seven dwords resolve: %s'
  % (hx(stored_b8), 0x410dae == stored_b8, all_resolved))
A('')
A('EXECUTOR CLAIM CROSS-CHECK')
A('claims compared=%d agreed=%d refuted=%d'
  % (len(claims), len(claims) - len(refuted), len(refuted)))
if refuted:
    for c in refuted:
        A('REFUTED %s: executor=%s recomputed=%s note=%s'
          % (c['claim'], c['executor'], c['recomputed'], c['note']))
else:
    A('No executor numeric claim or control verdict was refuted.')
for p in provenance:
    A('PROVENANCE %s' % p)
A('')
A('LIMITATIONS')
A('Static evidence only: no runtime binding, loader fixup or runtime address is observed.')
A('Hint values are on-disk lookup hints, not runtime ordinals. No claim is made about')
A('tables outside the named bodies and anchors.')
A('')
with open(os.path.join(HERE, 'AUDIT.md'), 'w', encoding='utf-8', newline='\n') as fh:
    fh.write('\n'.join(L) + '\n')

print('rows=%d verdicts=Q1:%s,Q2:%s controls=%s refuted=%d hashes=%s'
      % (rows, q1, q2,
         ','.join('%s:%s' % (k, v['result']) for k, v in controls.items()),
         len(refuted), ','.join('%s:%s' % (k, iv['state']) for k, iv in integrity.items())))
