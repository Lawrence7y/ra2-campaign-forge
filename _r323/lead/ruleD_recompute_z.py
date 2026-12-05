#!/usr/bin/env python3
# R323Z lead independent recompute: source-write ordering and constructor/parent offset linkage.
import hashlib, json, re, struct
from pathlib import Path
ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
PE = ROOT / 'ra2bench/gamemd.exe'
OUT = ROOT / '_r323/lead/ruleD_recompute_z.json'
EXP_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
def sha(p):
    h = hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()
rows = {}
raw_count = 0
windows = [(0x477000, 0x478000), (0x665000, 0x668000)]
body_rows = []
with TSV.open('r', encoding='utf-8', errors='replace') as f:
    for line in f:
        raw_count += 1
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        r = (a, p[1], p[2], p[3])
        if any(lo <= a < hi for lo, hi in windows):
            body_rows.append(r)
        if a in (0x665663, 0x6664e3, 0x66714a, 0x667157, 0x477df3, 0x477df9, 0x477e00,
                 0x665664, 0x6664e4, 0x66714b, 0x667158, 0x477dfa, 0x477e01):
            rows.setdefault(a, []).append(r)
body_rows.sort()
checks = []
def chk(name, ok, detail):
    checks.append({'name': name, 'ok': bool(ok), 'detail': detail})
chk('tsv_sha256', sha(TSV) == EXP_TSV, {'expected': EXP_TSV, 'actual': sha(TSV)})
chk('pe_sha256', sha(PE) == EXP_PE, {'expected': EXP_PE, 'actual': sha(PE)})
chk('tsv_row_count', raw_count == 1392706, {'expected': 1392706, 'actual': raw_count})
parent = [r for r in body_rows if 0x665647 <= r[0] <= 0x667a26]
chk('parent_body_row_count', len(parent) == 1628, {'expected': 1628, 'actual': len(parent)})
def exact(addr):
    return rows.get(addr, [])
def one(addr, addr_bytes):
    lst = exact(addr)
    ok = len(lst) == 1 and lst[0][1] == addr_bytes
    chk('exact_row_%08x' % addr, ok, {'count': len(lst), 'bytes_expected': addr_bytes,
                                     'row': '%08x\t%s\t%s\t%s' % lst[0] if lst else None})
for a, b in [(0x665663, '33db'), (0x6664e3, 'bd0000f03f'), (0x66714a, '899ee8130000'),
             (0x667157, '89aeec130000'), (0x477df3, 'c706784e7e00'),
             (0x477df9, 'c746140a000000'), (0x477e00, 'c7461000000000')]:
    one(a, b)
for a in (0x665664, 0x6664e4, 0x66714b, 0x667158, 0x477dfa, 0x477e01):
    chk('negative_row_%08x' % a, len(exact(a)) == 0, {'count': len(exact(a))})
idx = {r[0]: i for i, r in enumerate(parent)}
writes = []
wm = re.compile(r'^(mov|xor|lea|add|sub|and|or|inc|dec|pop|neg|not|imul)', re.I)
for i, r in enumerate(parent):
    ops = r[3].split(',')
    if ops and ops[0].strip().lower() in ('ebx', 'ebp') and wm.match(r[2]):
        writes.append({'index': i, 'addr': r[0], 'bytes': r[1], 'mnemonic': r[2], 'operands': r[3], 'reg': ops[0].strip().lower()})
def prior_write(reg, store_addr):
    p = [w for w in writes if w['reg'] == reg and w['addr'] < store_addr]
    return max(p, key=lambda w: w['addr']) if p else None
pw_bx = prior_write('ebx', 0x66714a)
pw_bp = prior_write('ebp', 0x667157)
chk('ebx_prior_writer', pw_bx is not None and pw_bx['addr'] == 0x665663, pw_bx)
chk('ebp_prior_writer', pw_bp is not None and pw_bp['addr'] == 0x6664e3, pw_bp)
chk('ebx_store_index_after_writer', idx[0x66714a] > idx[0x665663], {'store': idx[0x66714a], 'writer': idx[0x665663]})
chk('ebp_store_index_after_writer', idx[0x667157] > idx[0x6664e3], {'store': idx[0x667157], 'writer': idx[0x6664e3]})
branches = []
for lo, hi in [(0x665663, 0x66714a), (0x6664e3, 0x667157)]:
    br = [r for r in parent if lo < r[0] < hi and (r[2].startswith('j') or r[2].startswith('call') or r[2] == 'ret')]
    branches.append({'range': [lo, hi], 'count': len(br), 'first': ['%08x\t%s\t%s\t%s' % r for r in br[:10]]})
def memdisp(r):
    m = re.search(r'\[([^\]]+)\]', r[3])
    if not m:
        return None
    e = m.group(1)
    regs = []
    disp = None
    for p in re.split(r'\s*\+\s*|\s*-\s*', e):
        p = p.strip()
        if re.fullmatch(r'(eax|ebx|ecx|edx|esi|edi|ebp|esp)', p, re.I):
            regs.append(p.lower())
        else:
            try:
                disp = int(p, 16) if p.lower().startswith('0x') else int(p, 10)
            except ValueError:
                pass
    if 'esi' not in regs or disp is None:
        return None
    return disp
def region(lo, hi):
    return [r for r in body_rows if lo <= r[0] <= hi]
def memclass(r):
    ops = r[3].split(',')
    mnem = r[2].lower()
    stop = ('push', 'cmp', 'test', 'lea', 'nop')
    if mnem.startswith(stop):
        return 'none'
    if ops and '[' in ops[0]:
        return 'write'
    if any('[' in op for op in ops[1:]):
        return 'read'
    return 'none'
regions = {'ctor_db0': region(0x477da8, 0x477e0a), 'ctor_be0': region(0x477bd9, 0x477c0e), 'parent': parent}
DISPS = (0x10, 0x14, 0x13e8, 0x13ec)
link = {}
for rname, rr in regions.items():
    link[rname] = {}
    for d in DISPS:
        hits = [r for r in rr if memdisp(r) == d]
        link[rname]['%08x' % d] = {
            'hits': ['%08x\t%s\t%s\t%s' % r for r in hits],
            'reads': sum(1 for r in hits if memclass(r) == 'read'),
            'writes': sum(1 for r in hits if memclass(r) == 'write'),
        }
chk('ctor_db0_writes_10_14', all(link['ctor_db0']['%08x' % d]['writes'] >= 1 for d in (0x10, 0x14)), link['ctor_db0'])
chk('parent_has_one_write_10_14', all(len(link['parent']['%08x' % d]['hits']) == 1 and link['parent']['%08x' % d]['writes'] == 1 for d in (0x10, 0x14)), link['parent'])
chk('parent_tail_stores_exact', all(len(link['parent']['%08x' % d]['hits']) == 1 and link['parent']['%08x' % d]['writes'] == 1 for d in (0x13e8, 0x13ec)), link['parent'])
data = PE.read_bytes()
po = struct.unpack_from('<I', data, 0x3c)[0]
ns = struct.unpack_from('<H', data, po + 6)[0]
osz = struct.unpack_from('<H', data, po + 20)[0]
secs = []
for i in range(ns):
    s = po + 24 + 40 * i
    vs, va, rs, ra = struct.unpack_from('<IIII', data, s + 8)
    secs.append((va, max(vs, rs), ra))
def anchor(va):
    rva = va - 0x400000
    for v, span, ra in secs:
        if v <= rva < v + span:
            off = ra + rva - v
            return {'va': va, 'file_offset': off, 'dword0_le': struct.unpack_from('<I', data, off)[0],
                    'bytes_16': ' '.join('%02x' % b for b in data[off:off + 16])}
    return {'va': va, 'mapped': False}
anchors = {('%08x' % a): anchor(a) for a in (0x665663, 0x6664e3, 0x66714a, 0x667157,
                                              0x477df3, 0x477df9, 0x477e00, 0x7e4db8, 0x7e4e78)}
chk('anchors_mapped', all('dword0_le' in v for v in anchors.values()), anchors)
result = {
    'round': 'R323Z',
    'total_checks': len(checks),
    'pass_count': sum(1 for c in checks if c['ok']),
    'fail_count': sum(1 for c in checks if not c['ok']),
    'checks': checks,
    'source_write_summary': {
        'writes_to_ebx_or_ebp_in_parent': len(writes),
        'ebx_last_prior_write': pw_bx,
        'ebp_last_prior_write': pw_bp,
        'branch_call_rows_between': branches,
    },
    'offset_linkage': link,
    'pe_anchors': anchors,
}
OUT.write_text(json.dumps(result, indent=2, ensure_ascii=False) + '\n', encoding='utf-8', newline='\n')
print('R323Z_LEAD_RECOMPUTE checks %d/%d PASS fail %d' % (result['pass_count'], result['total_checks'], result['fail_count']))
print('ebx_last_prior', '%08x %s %s %s' % (pw_bx['addr'], pw_bx['bytes'], pw_bx['mnemonic'], pw_bx['operands']) if pw_bx else None)
print('ebp_last_prior', '%08x %s %s %s' % (pw_bp['addr'], pw_bp['bytes'], pw_bp['mnemonic'], pw_bp['operands']) if pw_bp else None)
print('branch_counts', [b['count'] for b in branches])
for rn, vals in link.items():
    print('region', rn, {d: (v['reads'], v['writes'], len(v['hits'])) for d, v in vals.items()})
for c in checks:
    if not c['ok']:
        print('FAIL', c['name'], c['detail'])
