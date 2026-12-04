#!/usr/bin/env python3
"""Lead rule-D independent recompute for R317 A2/B2. One streaming TSV pass + bounded PE reads."""
import hashlib, json, os, re, sys
from pathlib import Path
import pefile

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
EXE = ROOT / 'ra2bench/gamemd.exe'
SYM = ROOT / 'out/reverse/symbols.json'
OUT = ROOT / '_r317/lead_ruleD_A2B2.py.out'

HASHES = {
    'insn': '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    'exe': '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    'sym': '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}

def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

hashes = {k: sha(p) for k, p in [('insn', TSV), ('exe', EXE), ('sym', SYM)]}
hash_match = {k: (hashes[k] == HASHES[k]) for k in hashes}

TARGET_TOKENS = ['0x87cba0', '0x87cb98', '0x87cb9c', '0x87cba4']
FAKE_TOKENS = ['0x87cba1', '0x87cb99', '0x87cb9d', '0x7d0a21', '0x7c9431']
CALL_TARGETS = ['0x7c9430', '0x7d0a20']
BODY_STARTS = ['0x7c9430', '0x7d0a20']

# exact-token regex: hex token must not be followed by a hex digit (prevents 0x87cba0 matching 0x87cba00)
def token_re(tok):
    return re.compile(r'(?<![0-9a-fA-F])' + re.escape(tok) + r'(?![0-9a-fA-F])')

TOK_RES = {t: token_re(t) for t in TARGET_TOKENS + FAKE_TOKENS}

WRITE_MNEMS = {'mov', 'add', 'sub', 'inc', 'dec', 'or', 'and', 'xor', 'adc', 'sbb', 'neg', 'not', 'shl', 'shr', 'xor', 'xchg', 'pop', 'stosd', 'stosb', 'movsd', 'movsb', 'rep'}

rows = []
phys = 0
malformed = 0
blank = 0
token_hits = {t: [] for t in TARGET_TOKENS + FAKE_TOKENS}
call_xrefs = {t: [] for t in CALL_TARGETS}
body_rows = {t: [] for t in BODY_STARTS}
# for strict bodies we need all rows in address order; TSV appears sorted by address
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        phys += 1
        s = line.rstrip('\n')
        if not s.strip():
            blank += 1
            continue
        parts = s.split('\t')
        if len(parts) != 4:
            malformed += 1
            continue
        addr, byt, mnem, ops = parts
        row = {'addr': addr, 'bytes': byt, 'mnem': mnem, 'ops': ops}
        rows.append(row)
        for t, r in TOK_RES.items():
            if r.search(ops):
                token_hits[t].append(row)
        if mnem == 'call':
            for t in CALL_TARGETS:
                if ops.strip().lower() == t:
                    call_xrefs[t].append(row)
        # body collection by address range (will filter by strict-body rule below)
        for b in BODY_STARTS:
            ba = int(b, 16)
            aa = int(addr, 16)
            if ba <= aa <= ba + 0x1000:  # bounded window, refined later
                body_rows[b].append(row)

# strict body: from function start row to first ret inclusive.
def strict_body(start_hex):
    start = int(start_hex, 16)
    out = []
    found = False
    for r in rows:
        aa = int(r['addr'], 16)
        if aa < start:
            continue
        if aa == start:
            found = True
        if found:
            out.append(r)
            if r['mnem'] == 'ret':
                break
    return out

strict = {b: strict_body(b) for b in BODY_STARTS}

# classify token-hit rows reader vs writer by operand destination
def classify(hits):
    out = []
    for r in hits:
        dest = r['ops'].split(',')[0].strip()
        # writer if mnemonic is a write op and destination references a memory bracket with global
        is_write = r['mnem'] in WRITE_MNEMS and ('[' in dest and ']' in dest)
        out.append({**r, 'cls': 'writer' if is_write else 'reader'})
    return out

global_class = {t: classify(token_hits[t]) for t in TARGET_TOKENS if t in ('0x87cba0', '0x87cb98', '0x87cb9c')}

# rep rows in bodies
rep_rows = {}
for b, body in strict.items():
    rep_rows[b] = [r for r in body if 'rep ' in (r['mnem'] + ' ' + r['ops']).lower() or r['mnem'].lower().startswith('rep') or 'movsd' in r['mnem'].lower() or 'movsb' in r['mnem'].lower()]
call_rows_in_body = {}
for b, body in strict.items():
    call_rows_in_body[b] = [r for r in body if r['mnem'] == 'call']

# PE bounded reads
pe = pefile.PE(str(EXE), fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
sections = {}
for s in pe.sections:
    sections[s.Name.rstrip(b'\x00').decode('ascii', 'replace')] = {
        'va': image_base + s.VirtualAddress, 'vsize': s.Misc_VirtualSize,
        'raw': s.PointerToRawData, 'rawsize': s.SizeOfRawData,
    }

def va_to_off(va):
    for name, s in sections.items():
        if s['va'] <= va < s['va'] + max(s['vsize'], s['rawsize']):
            off = s['raw'] + (va - s['va'])
            return name, off
    return None, None

def read_bytes(va, n):
    name, off = va_to_off(va)
    if off is None:
        return {'va': hex(va), 'section': None, 'ok': False}
    with open(EXE, 'rb') as f:
        f.seek(off)
        data = f.read(n)
    return {'va': hex(va), 'section': name, 'file_off': hex(off),
            'bytes': data.hex(), 'dword': hex(int.from_bytes(data[:4], 'little')) if len(data) >= 4 else None, 'ok': len(data) == n}

pe_reads = {}
for va in [0x87cb98, 0x87cb9c, 0x87cba0, 0x87cba4]:
    pe_reads[hex(va)] = read_bytes(va, 32)
for b in BODY_STARTS:
    va = int(b, 16)
    pe_reads['start_' + b] = read_bytes(va, 16)

# aligned pointer scan in .data/.rdata for dwords equal to global addresses
scan_targets = {0x87cba0, 0x87cb98, 0x87cb9c}
ptr_scan = {'hits': [], 'scanned': 0}
for secname in ['.data', '.rdata']:
    s = sections.get(secname)
    if not s:
        continue
    with open(EXE, 'rb') as f:
        f.seek(s['raw'])
        blob = f.read(s['rawsize'])
    for off in range(0, len(blob) - 3, 4):
        dword = int.from_bytes(blob[off:off+4], 'little')
        ptr_scan['scanned'] += 1
        if dword in scan_targets:
            ptr_scan['hits'].append({'section': secname, 'file_off': hex(s['raw'] + off), 'value': hex(dword)})

# controls
controls = {}
controls['POS-A1'] = len(token_hits['0x87cba0']) >= 2
controls['POS-A2'] = len(token_hits['0x87cb98']) >= 1
controls['NEG-A1'] = len(token_hits['0x87cba1']) == 0
controls['NEG-A2'] = not any(r['cls'] == 'writer' for r in global_class.get('0x87cba0', []))
controls['POS-B1'] = len(rep_rows.get('0x7d0a20', [])) >= 1
controls['POS-B2'] = len(call_rows_in_body.get('0x7c9430', [])) >= 1
controls['NEG-B1'] = len(token_hits['0x7d0a21']) == 0
controls['NEG-B2'] = len(token_hits['0x7c9431']) == 0

result = {
    'hashes': hashes, 'hash_match': hash_match,
    'physical_rows': phys, 'malformed': malformed, 'blank': blank,
    'physical_row_count_check': phys == 1392706,
    'token_hit_counts': {t: len(v) for t, v in token_hits.items()},
    'global_class': global_class,
    'call_xref_counts': {t: len(v) for t, v in call_xrefs.items()},
    'call_xref_addrs': {t: [r['addr'] for r in v] for t, v in call_xrefs.items()},
    'strict_body_counts': {b: len(v) for b, v in strict.items()},
    'strict_body_first_last': {b: [v[0]['addr'] if v else None, v[-1]['addr'] if v else None] for b, v in strict.items()},
    'rep_rows': rep_rows,
    'call_rows_in_body': call_rows_in_body,
    'pe_reads': pe_reads,
    'ptr_scan': ptr_scan,
    'controls': controls,
    'sections': sections,
    'image_base': hex(image_base),
}

# positive/negative self test: re-run one streaming pass with a known synthetic injected row
# NEG self-test: token_re must not match hex-extension; POS self-test: must match exact token
selftest = {
    'tok_87cba0_vs_87cba00': bool(TOK_RES['0x87cba0'].search('0x87cba00')),  # expect False
    'tok_87cba0_exact': bool(TOK_RES['0x87cba0'].search('dword ptr [0x87cba0]')),  # expect True
    'tok_87cb98_exact': bool(TOK_RES['0x87cb98'].search('dword ptr [0x87cb98]')),  # expect True
}
result['selftest'] = selftest
result['selftest_ok'] = (selftest['tok_87cba0_vs_87cba00'] is False and selftest['tok_87cba0_exact'] is True and selftest['tok_87cb98_exact'] is True)

with open(OUT, 'w', encoding='utf-8') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)
    f.write('\n')

print(json.dumps({
    'hash_match': hash_match,
    'physical_rows': phys, 'malformed': malformed, 'blank': blank,
    'token_hit_counts': result['token_hit_counts'],
    'call_xref_counts': result['call_xref_counts'],
    'strict_body_counts': result['strict_body_counts'],
    'strict_body_first_last': result['strict_body_first_last'],
    'rep_row_counts': {k: len(v) for k, v in rep_rows.items()},
    'ptr_scan_hits': ptr_scan['hits'],
    'controls': controls,
    'selftest_ok': result['selftest_ok'],
    'pe_dwords': {k: v.get('dword') for k, v in pe_reads.items()},
}, indent=2, ensure_ascii=False))
