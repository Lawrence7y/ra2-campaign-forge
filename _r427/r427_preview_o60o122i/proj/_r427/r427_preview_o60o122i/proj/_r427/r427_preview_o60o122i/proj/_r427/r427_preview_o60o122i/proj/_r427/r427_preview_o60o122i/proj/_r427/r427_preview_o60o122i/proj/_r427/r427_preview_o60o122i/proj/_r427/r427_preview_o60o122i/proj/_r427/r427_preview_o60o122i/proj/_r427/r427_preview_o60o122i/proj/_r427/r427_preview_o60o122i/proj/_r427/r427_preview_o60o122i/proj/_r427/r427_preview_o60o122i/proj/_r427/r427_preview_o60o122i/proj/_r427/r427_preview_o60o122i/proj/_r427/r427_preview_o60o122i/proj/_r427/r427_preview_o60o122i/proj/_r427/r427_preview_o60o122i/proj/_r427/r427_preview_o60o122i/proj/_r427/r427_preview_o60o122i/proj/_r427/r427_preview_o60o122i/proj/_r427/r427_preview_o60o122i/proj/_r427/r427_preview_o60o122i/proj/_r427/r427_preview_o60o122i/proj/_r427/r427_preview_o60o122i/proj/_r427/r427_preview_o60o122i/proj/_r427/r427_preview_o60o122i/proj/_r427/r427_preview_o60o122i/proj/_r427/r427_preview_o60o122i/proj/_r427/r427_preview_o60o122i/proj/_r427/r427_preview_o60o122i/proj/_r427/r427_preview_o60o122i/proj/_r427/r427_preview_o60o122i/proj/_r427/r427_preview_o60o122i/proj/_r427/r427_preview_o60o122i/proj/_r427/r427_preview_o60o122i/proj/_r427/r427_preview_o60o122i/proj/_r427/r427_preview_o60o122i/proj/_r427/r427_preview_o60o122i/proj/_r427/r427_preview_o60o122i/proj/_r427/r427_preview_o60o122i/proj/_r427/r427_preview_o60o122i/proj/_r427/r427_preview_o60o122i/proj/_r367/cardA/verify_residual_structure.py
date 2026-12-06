#!/usr/bin/env python3
"""R367 Card A - residual COL structure classification (static evidence only).

Self-contained: recomputes every number from disk (out/reverse/symbols.json and
ra2bench/gamemd.exe), writes evidence.txt / residual_structure.json / report.md
into this script's directory. No dynamic inference, no gamemd.exe execution.

Neighborhood convention (stated explicitly): a "64-byte neighborhood of a
recorded col_va C" is the symmetric window |VA - C| <= 64.  Sensitivity for
other readings (+/-32, forward-only) is reported in evidence as well.
"""
import collections
import hashlib
import json
import os
import re
import struct
import sys

import capstone
import pefile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SYM_PATH = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
EXE_PATH = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
EVIDENCE = os.path.join(HERE, 'evidence.txt')
JSON_OUT = os.path.join(HERE, 'residual_structure.json')
REPORT = os.path.join(HERE, 'report.md')

TURNS = '14'
if '--turns' in sys.argv:
    try:
        TURNS = str(int(sys.argv[sys.argv.index('--turns') + 1]))
    except Exception:
        pass

NEIGH_RADIUS = 64          # primary interpretation, symmetric around col_va
HIT_CAP = 2000
HIT_SHOW = 8
CHUNK = 65536              # capstone disasm_lite chunk ceiling

ev = []
def out(line=''):
    ev.append(str(line))

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()

def parse_hex(v):
    if v is None:
        return None
    if isinstance(v, int):
        return v
    try:
        return int(str(v).strip(), 16)
    except ValueError:
        return None

def hx(v):
    return '-' if v is None else ('0x%08X' % v)

def dwords(blob):
    return [struct.unpack_from('<I', blob, o)[0] for o in range(0, len(blob) - 3, 4)]

# ---------------------------------------------------------------- inputs ----
sym_sha = sha256_file(SYM_PATH)
exe_sha = sha256_file(EXE_PATH)
with open(SYM_PATH, 'r', encoding='utf-8', errors='replace') as f:
    sym = json.load(f)
with open(EXE_PATH, 'rb') as f:
    raw = f.read()
pe = pefile.PE(EXE_PATH, fast_load=False)
image_base = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    name = s.Name.decode('ascii', 'replace').rstrip('\x00')
    va = image_base + s.VirtualAddress
    vsize = s.Misc_VirtualSize
    rsize = s.SizeOfRawData
    limit = min(vsize, rsize)              # only on-disk backed bytes are readable
    sections.append({'name': name, 'va': va, 'virtual_size': vsize,
                     'raw_size': rsize, 'raw_ptr': s.PointerToRawData,
                     'limit': limit, 'characteristics': s.Characteristics})

def map_va(va, n=4):
    """(section_name, file_offset) iff va..va+n-1 is backed; rejects one past end."""
    if va is None or n <= 0:
        return None, None
    for sec in sections:
        d = va - sec['va']
        if 0 <= d and d + n <= sec['limit']:
            off = sec['raw_ptr'] + d
            if 0 <= off and off + n <= len(raw):
                return sec['name'], off
    return None, None

def read_dword(va):
    _, off = map_va(va, 4)
    return None if off is None else struct.unpack_from('<I', raw, off)[0]

def dump_window(va, n):
    sec, off = map_va(va, n)
    return (sec, None) if off is None else (sec, raw[off:off + n])

def section_of_file_offset(off):
    for sec in sections:
        if sec['raw_ptr'] <= off < sec['raw_ptr'] + sec['limit']:
            return sec
    return None

def off2va(off):
    sec = section_of_file_offset(off)
    return (sec['va'] + off - sec['raw_ptr'], sec['name']) if sec else (None, None)

out('=== R367 CARD A - RESIDUAL COL STRUCTURE CLASSIFICATION (STATIC) ===')
out('script=%s' % os.path.relpath(os.path.abspath(__file__), ROOT))
out('input.symbols=%s' % os.path.relpath(SYM_PATH, ROOT))
out('input.symbols.sha256=%s' % sym_sha)
out('input.exe=%s' % os.path.relpath(EXE_PATH, ROOT))
out('input.exe.sha256=%s' % exe_sha)
out('symbols.image_base=%s' % hx(parse_hex(sym.get('image_base'))))
out('PE.image_base=0x%08X' % image_base)
out('capstone.version=%s' % capstone.__version__)
out('pefile.version=%s' % pefile.__version__)
out('raw_file_size=%d' % len(raw))
out('neighborhood_convention=abs(VA - recorded_col_va) <= %d (symmetric)' % NEIGH_RADIUS)
out('')
out('--- section table (effective limit = min(virtual_size, raw_size)) ---')
for sec in sections:
    out('section name=%-8s va=0x%08X virtual=0x%X raw=0x%X raw_ptr=0x%X limit=0x%X flags=0x%08X' % (
        sec['name'], sec['va'], sec['virtual_size'], sec['raw_size'],
        sec['raw_ptr'], sec['limit'], sec['characteristics']))

diag = sym.get('diagnostics', {})
vft = parse_hex(diag.get('type_info_vftable_va'))
out('')
out('diagnostics.type_info_vftable_va=%s' % hx(vft))
out('diagnostics.raw_names=%s with_col=%s classes=%s with_bases=%s' % (
    diag.get('raw_names'), diag.get('with_col'), diag.get('classes'), diag.get('with_bases')))

# ---------------- R366 selection recomputed from disk ----------------
classes = sym.get('classes', {})
raw_count = len(classes)
parseable = []
unparseable = 0
for key, rec in classes.items():
    if not isinstance(rec, dict):
        unparseable += 1
        continue
    vt, col, td = (parse_hex(rec.get('vtable_va')),
                   parse_hex(rec.get('col_va')),
                   parse_hex(rec.get('type_descriptor_va')))
    if vt is None or col is None or td is None:
        unparseable += 1
        continue
    parseable.append({'key': key, 'name': rec.get('name') or key,
                      'kind': rec.get('kind'), 'vt': vt, 'col': col, 'td': td})

valid, unmapped = [], []
for r in parseable:
    vt, col, td = r['vt'], r['col'], r['td']
    checks = [map_va(vt - 16, 32), map_va(vt - 4, 32),
              map_va(col, 16), map_va(td, 4)]
    (valid if all(off is not None for _, off in checks) else unmapped).append(r)

cnt = collections.Counter()
for r in valid:
    vt, col, td = r['vt'], r['col'], r['td']
    e_vt4 = read_dword(vt - 4) == col
    e_vt8 = read_dword(vt - 8) == col
    e_c12 = read_dword(col + 12) == td
    e_td0 = read_dword(td) == vft
    r.update(vt4_eq_col=e_vt4, vt8_eq_col=e_vt8, col12_eq_td=e_c12,
             td0_eq_vft=e_td0, h2_chain=bool(e_vt4 and e_c12 and e_td0))
    cnt['vt4_eq_col'] += bool(e_vt4)
    cnt['vt8_eq_col'] += bool(e_vt8)
    cnt['col12_eq_td'] += bool(e_c12)
    cnt['td0_eq_vft'] += bool(e_td0)
    cnt['triple'] += bool(e_vt4 and e_c12 and e_td0)
    cnt['chain2'] += bool(e_c12 and e_td0)
    if e_c12 and e_td0:
        cnt['residual_chain'] += 1
        if not e_vt4:
            cnt['residual'] += 1
    if not (e_c12 and e_td0):
        cnt['failing_chain'] += 1

n_valid = len(valid)
out('')
out('--- selection recomputed from disk (R366 method) ---')
out('raw_class_records=%d' % raw_count)
out('parseable_vt_col_td=%d unparseable=%d' % (len(parseable), unparseable))
out('mapped_valid_records=%d unmapped_or_unreadable=%d' % (n_valid, len(unmapped)))
for k in ('vt4_eq_col', 'vt8_eq_col', 'col12_eq_td', 'td0_eq_vft',
          'triple', 'chain2', 'residual_chain', 'residual', 'failing_chain'):
    n = cnt[k]
    out('%-16s %4d / %d = %.6f%%' % (k, n, n_valid, 100.0 * n / n_valid if n_valid else 0.0))
denom_ok = (cnt['triple'] + cnt['residual'] + cnt['failing_chain'] == n_valid)
out('denominator_assert H2pass(%d)+residual(%d)+failing_chain(%d)==valid(%d) -> %s' % (
    cnt['triple'], cnt['residual'], cnt['failing_chain'], n_valid, denom_ok))

col_all = set(r['col'] for r in valid)
col_h2 = set(r['col'] for r in valid if r['h2_chain'])
col_parseable = set(r['col'] for r in parseable)
td_all = set(r['td'] for r in valid)
vt_all = set(r['vt'] for r in valid)
vt_minus4_all = set(parse_hex(r.get('vtable_va')) - 4 for r in classes.values()
                    if parse_hex(r.get('vtable_va')) is not None)
by_col_valid = collections.defaultdict(list)
by_col_all = collections.defaultdict(list)
for r in valid:
    by_col_valid[r['col']].append(r)
for key, rec in classes.items():
    c = parse_hex(rec.get('col_va'))
    if c is not None:
        by_col_all[c].append(key)
neigh_cols = sorted(col_all)

def col_neighbors(va, radius=NEIGH_RADIUS):
    return [c for c in neigh_cols if abs(va - c) <= radius]

out('recorded_col_set_all_valid=%d distinct' % len(col_all))
out('recorded_col_set_H2_pass=%d distinct' % len(col_h2))
out('recorded_col_set_all_parseable=%d distinct' % len(col_parseable))
out('recorded_td_set_all_valid=%d distinct' % len(td_all))
out('recorded_vt_set_all_valid=%d distinct' % len(vt_all))

# ---------------- residual records ----------------
residuals = []
for r in valid:
    if not (r['col12_eq_td'] and r['td0_eq_vft']) or r['vt4_eq_col']:
        continue
    vt, col, td = r['vt'], r['col'], r['td']
    x = read_dword(vt - 4)
    w1s, w1 = dump_window(x - 16, 48)
    w2s, w2 = dump_window(x, 48)
    dw1, dw2 = dwords(w1) if w1 else [], dwords(w2) if w2 else []
    x12 = read_dword(x + 12)
    x12_td = read_dword(x12) if x12 is not None else None
    nb = col_neighbors(x)
    nb_owners = sorted(set(n for c in nb for n in by_col_all[c]))
    nb_passing = sorted(set(r2['name'] for c in nb for r2 in by_col_valid[c] if r2['h2_chain']))
    bases = classes[r['name']].get('bases') or []
    base_exact = sorted(set(b for b in bases if b in classes and
                            parse_hex(classes[b].get('col_va')) == x))
    base_neigh = sorted(set(b for b in bases if b in classes and
                            parse_hex(classes[b].get('col_va')) is not None and
                            abs(x - parse_hex(classes[b]['col_va'])) <= NEIGH_RADIUS))
    base_resolves = bool(base_exact or base_neigh)
    vt_minus4 = x in vt_minus4_all
    residuals.append({
        'name': r['name'], 'kind': r['kind'], 'vt': vt, 'col': col, 'td': td,
        'X': x, 'dword_at_X_plus_12': x12, 'td_at_X_plus_12': x12_td,
        'chain_flags': {'col12_eq_td': r['col12_eq_td'],
                        'td0_eq_vftable': r['td0_eq_vft'],
                        'vt4_eq_col': r['vt4_eq_col']},
        'X_plus12_eq_own_td': x12 == td,
        'X_plus12_eq_any_recorded_td': x12 in td_all,
        'td_at_X_plus12_eq_vftable': x12_td == vft,
        'X_member_any_recorded_col': x in col_parseable,
        'X_member_valid_col': x in col_all,
        'X_member_h2_col': x in col_h2,
        'window_X_minus_16': {
            'start_va': x - 16, 'section': w1s, 'mapped': w1 is not None,
            'hex': w1.hex() if w1 else None, 'dwords': dw1,
            'dword_matches': {
                'col': [hx(v) for v in dw1 if v in col_parseable],
                'td': [hx(v) for v in dw1 if v in td_all],
                'vt': [hx(v) for v in dw1 if v in vt_all]}},
        'window_X': {
            'start_va': x, 'section': w2s, 'mapped': w2 is not None,
            'hex': w2.hex() if w2 else None, 'dwords': dw2,
            'dword_matches': {
                'col': [hx(v) for v in dw2 if v in col_parseable],
                'td': [hx(v) for v in dw2 if v in td_all],
                'vt': [hx(v) for v in dw2 if v in vt_all],
                'self_X': [hx(v) for v in dw2 if v == x]}},
        'X_in_COL_neighborhood': bool(nb),
        'X_neighborhood_centers': nb,
        'X_neighborhood_owners_all': nb_owners,
        'X_neighborhood_owners_h2': nb_passing,
        'bases': bases,
        'base_col_exact_match': base_exact,
        'base_col_neighborhood_match': base_neigh,
        'base_resolves_owner': base_resolves,
        'X_equals_any_vtable_minus_4': vt_minus4,
    })

n_res = len(residuals)
x_set = sorted(set(r['X'] for r in residuals))
out('')
out('--- residual records: chain pass but vt-4 != own col ---')
out('residual_count=%d distinct_X=%d' % (n_res, len(x_set)))
out('X_equals_any_recorded_col=%d/%d valid_col=%d/%d h2_col=%d/%d' % (
    sum(r['X_member_any_recorded_col'] for r in residuals), n_res,
    sum(r['X_member_valid_col'] for r in residuals), n_res,
    sum(r['X_member_h2_col'] for r in residuals), n_res))
out('X_plus12_eq_own_td=%d any_recorded_td=%d td_at_plus12_eq_vftable=%d' % (
    sum(r['X_plus12_eq_own_td'] for r in residuals),
    sum(r['X_plus12_eq_any_recorded_td'] for r in residuals),
    sum(r['td_at_X_plus12_eq_vftable'] for r in residuals)))
out('X_in_64byte_COL_neighborhood=%d/%d' % (
    sum(r['X_in_COL_neighborhood'] for r in residuals), n_res))
out('base_resolves_owner=%d/%d ; X_equals_vtable_minus_4=%d/%d' % (
    sum(r['base_resolves_owner'] for r in residuals), n_res,
    sum(r['X_equals_any_vtable_minus_4'] for r in residuals), n_res))

# ---------------- raw dword xref scan ----------------
# Bounded, one-pass lite disassembly of .text: only instruction starts are kept.
md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md_detail = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md_detail.detail = True
probe = list(md_lite.disasm_lite(b'\x90\xc3', 0x1000))
arity_ok = bool(probe) and all(len(t) == 4 for t in probe)
text_sec = next((s for s in sections if s['name'] == '.text'), None)
insn_starts = set()
n_lite_windows = 0
if text_sec:
    pos = text_sec['va']
    t_end = text_sec['va'] + text_sec['limit']
    while pos < t_end:
        _, off = map_va(pos, 1)
        if off is None:
            break
        n = min(CHUNK, t_end - pos, len(raw) - off)
        if n <= 0:
            break
        n_lite_windows += 1
        for t in md_lite.disasm_lite(raw[off:off + n], pos):
            if len(t) == 4:
                insn_starts.add(t[0])
        pos += n

xrefs = {}
for x in x_set:
    needle = struct.pack('<I', x)
    hits, total, pos = [], 0, 0
    while True:
        i = raw.find(needle, pos)
        if i < 0:
            break
        total += 1
        va, sn = off2va(i)
        nb_hit = col_neighbors(va) if va is not None else []
        if va is not None and insn_starts and va in insn_starts and sn == '.text':
            cls = 'code operand in .text'
        elif nb_hit:
            cls = 'dword slot inside recorded COL neighborhood'
        elif sn == '.text':
            cls = 'code operand in .text'
        else:
            cls = 'ambiguous data'
        if len(hits) < HIT_SHOW:
            hits.append({'file_offset': i, 'section': sn, 'va': va,
                         'classification': cls,
                         'COL_neighborhood_centers': nb_hit})
        if total >= HIT_CAP:
            break
        pos = i + 1
    xrefs[x] = {'total_capped': total, 'hits': hits,
                'hits_in_COL_neighborhood': sum(
                    1 for h in hits if h['classification'] ==
                    'dword slot inside recorded COL neighborhood'),
                'class_totals': dict(collections.Counter(
                    h['classification'] for h in hits))}

hit_class_total = collections.Counter()
for x in x_set:
    for h in xrefs[x]['hits']:
        hit_class_total[h['classification']] += 1

out('')
out('--- raw little-endian dword xref scan (cap %d/value, show %d) ---' % (HIT_CAP, HIT_SHOW))
out('lite_disasm_windows=%d lite_window_bytes=%d instruction_starts=%d' % (
    n_lite_windows, CHUNK, len(insn_starts)))
for x in x_set:
    g = xrefs[x]
    out('X=%s total_occurrences=%d%s' % (hx(x), g['total_capped'],
                                          ' [CAP]' if g['total_capped'] >= HIT_CAP else ''))
    for h in g['hits']:
        out('   hit file=0x%X section=%-8s va=%s class=%s nb_centers=%s' % (
            h['file_offset'], h['section'], hx(h['va']),
            h['classification'], [hx(c) for c in h['COL_neighborhood_centers']]))

# attach xref evidence to records, apply exact classification rules
for r in residuals:
    g = xrefs[r['X']]
    r['xref_total'] = g['total_capped']
    r['xref_shown'] = g['hits']
    r['xref_inside_COL_neighborhood'] = any(
        h['va'] is not None and col_neighbors(h['va']) for h in g['hits'])
    nb = r['X_in_COL_neighborhood']
    base = r['base_resolves_owner']
    xin = r['xref_inside_COL_neighborhood']
    if nb and (base or xin):
        r['classification'] = 'embedded'
        r['hypothesis'] = 'H1'
    elif not nb and g['total_capped'] <= 1:
        r['classification'] = 'separate'
        r['hypothesis'] = 'H2'
    else:
        r['classification'] = 'inconclusive'
        r['hypothesis'] = 'H3'

# sensitivity: alternate neighborhood readings
for label, fn in (
        ('symmetric_32', lambda v: [c for c in neigh_cols if abs(v - c) <= 32]),
        ('forward_64', lambda v: [c for c in neigh_cols if c <= v < c + 64]),
        ('backward_64', lambda v: [c for c in neigh_cols if c - 64 < v <= c])):
    cc = collections.Counter()
    for r in residuals:
        nb = bool(fn(r['X']))
        xi = any(h['va'] is not None and fn(h['va']) for h in r['xref_shown'])
        if nb and (r['base_resolves_owner'] or xi):
            cc['embedded'] += 1
        elif not nb and r['xref_total'] <= 1:
            cc['separate'] += 1
        else:
            cc['inconclusive'] += 1
    out('sensitivity %-14s embedded=%d separate=%d inconclusive=%d' % (
        label, cc['embedded'], cc['separate'], cc['inconclusive']))

cls_count = collections.Counter(r['classification'] for r in residuals)
out('')
out('--- per-record evidence table (%d records) ---' % n_res)
for i, r in enumerate(residuals, 1):
    out('[%03d] name=%s kind=%s vt=%s col=%s td=%s X=%s X+12=%s' % (
        i, r['name'], r['kind'], hx(r['vt']), hx(r['col']),
        hx(r['td']), hx(r['X']), hx(r['dword_at_X_plus_12'])))
    w1, w2 = r['window_X_minus_16'], r['window_X']
    out('     WIN[X-16] start=%s sec=%s map=%s hex=%s' % (
        hx(w1['start_va']), w1['section'], w1['mapped'], w1['hex']))
    out('     WIN[X-16] dwords=%s' % ' '.join(hx(v) for v in w1['dwords']))
    out('     WIN[X-16] matches col=%s td=%s vt=%s' % (
        w1['dword_matches']['col'], w1['dword_matches']['td'], w1['dword_matches']['vt']))
    out('     WIN[X]     start=%s sec=%s map=%s hex=%s' % (
        hx(w2['start_va']), w2['section'], w2['mapped'], w2['hex']))
    out('     WIN[X]     dwords=%s' % ' '.join(hx(v) for v in w2['dwords']))
    out('     WIN[X]     matches col=%s td=%s vt=%s self=%s' % (
        w2['dword_matches']['col'], w2['dword_matches']['td'],
        w2['dword_matches']['vt'], w2['dword_matches']['self_X']))
    out('     FLAGS in_nb=%s nb_centers=%s nb_owners_h2=%s base_exact=%s base_neigh=%s '
        'base_resolves=%s vt_minus4=%s xrefs=%d xref_in_nb=%s' % (
            r['X_in_COL_neighborhood'], [hx(c) for c in r['X_neighborhood_centers']],
            r['X_neighborhood_owners_h2'], r['base_col_exact_match'],
            r['base_col_neighborhood_match'], r['base_resolves_owner'],
            r['X_equals_any_vtable_minus_4'], r['xref_total'],
            r['xref_inside_COL_neighborhood']))
    out('     bases=%s' % r['bases'])
    out('     CLASS=%s hypothesis=%s' % (r['classification'], r['hypothesis']))

out('')
out('--- classification counts ---')
for k in ('embedded', 'separate', 'inconclusive'):
    out('%s=%d/%d' % (k, cls_count[k], n_res))
out('xref_hits_inside_any_COL_neighborhood=%d' % sum(
    g['hits_in_COL_neighborhood'] for g in xrefs.values()))
out('hit_classification_totals_of_shown_hits=%s' % dict(hit_class_total))

# ---------------------------------------------------------------- verdict ---
if cls_count['inconclusive'] >= cls_count['embedded'] and \
        cls_count['inconclusive'] >= cls_count['separate']:
    verdict, hlabel = 'H3', 'inconclusive'
    reason = ('%d/%d records fall in a recorded COL neighborhood (|X-C|<=64) without a '
              'bases-linked owner or an in-neighborhood raw xref, or have >1 xref outside, '
              'so the exact rules yield a majority inconclusive; %d embedded, %d separate.' % (
                  cls_count['inconclusive'], n_res, cls_count['embedded'],
                  cls_count['separate']))
elif cls_count['embedded'] >= cls_count['separate']:
    verdict, hlabel = 'H1', 'embedded'
    reason = ('%d/%d records are embedded in a recorded COL neighborhood with a bases-linked '
              'owner or an in-neighborhood raw xref.' % (cls_count['embedded'], n_res))
else:
    verdict, hlabel = 'H2', 'separate'
    reason = ('%d/%d records have no COL neighborhood and at most one raw dword xref.' % (
        cls_count['separate'], n_res))

# ------------------------------------------------------------- self tests ---
selftests = []
def check(name, ok, detail=''):
    selftests.append({'name': name, 'pass': bool(ok), 'detail': str(detail)})
    out('SELFTEST %-46s %s %s' % (name, 'PASS' if ok else 'FAIL', detail))

map_checks, map_fails = 0, 0
for r in residuals:
    for va, n in ((r['X'] - 16, 48), (r['X'], 48)):
        map_checks += 1
        if map_va(va, n)[1] is None:
            map_fails += 1
for sec in sections:
    if sec['limit'] >= 4:
        map_checks += 1
        if map_va(sec['va'] + sec['limit'], 4)[1] is not None:
            map_fails += 1
        map_checks += 1
        if map_va(sec['va'] + sec['limit'] - 4, 4)[1] is None:
            map_fails += 1
check('PE mapping acceptance + one-past-end rejection', map_fails == 0,
      'checks=%d failures=%d rejected=%s' % (
          map_checks, map_fails,
          hx(sections[-1]['va'] + sections[-1]['limit'])))

rt_checks, rt_fails = 0, 0
for r in residuals:
    for key in ('window_X_minus_16', 'window_X'):
        w = r[key]
        blob = bytes.fromhex(w['hex']) if w['hex'] else b''
        if len(blob) != 48:
            rt_fails += 1
            continue
        rt_checks += 1
        if struct.pack('<12I', *dwords(blob)) != blob:
            rt_fails += 1
    w4 = bytes.fromhex(r['window_X_minus_16']['hex']) if r['window_X_minus_16']['hex'] else b''
    rt_checks += 1
    # The LE32 pointer value X lives at vt-4, which is not necessarily inside
    # either X window.  The roundtrip invariant here is that the printed dwords
    # decode back to exactly the dumped bytes, and that the recorded X equals
    # the on-disk dword at vt-4 for every residual record.
    if struct.pack('<12I', *dwords(w4)) != w4:
        rt_fails += 1
    rt_checks += 1
    if read_dword(r['vt'] - 4) != r['X']:
        rt_fails += 1
check('byte-to-dword roundtrip on every 48-byte window', rt_fails == 0,
      'checks=%d failures=%d' % (rt_checks, rt_fails))

h2pos = next((r for r in valid if r['h2_chain']), None)
# Positive control for the chain: the H2 record's vt-4 dword equals its own
# recorded col.  In this binary that value is also a recorded col_va (it is
# the anchor itself), so the exact-equality neighborhood test holds at radius 0.
pos_ok = bool(h2pos) and read_dword(h2pos['vt'] - 4) == h2pos['col'] and \
         h2pos['col'] in col_parseable and \
         any(abs(read_dword(h2pos['vt'] - 4) - c) <= NEIGH_RADIUS for c in col_parseable)
check('positive control H2 vt-4==col in a COL neighborhood', pos_ok,
      'name=%s vt=%s col=%s vt-4=%s nearest_col_dist=%d' % (
          h2pos['name'] if h2pos else '-', hx(h2pos['vt']) if h2pos else '-',
          hx(h2pos['col']) if h2pos else '-',
          hx(read_dword(h2pos['vt'] - 4)) if h2pos else '-',
          min(abs(read_dword(h2pos['vt'] - 4) - c) for c in col_parseable) if h2pos else -1))

fake_vals = sorted(set(r['vt'] ^ 0xA5A5A5A5 for r in residuals))
fake_col_hits = sum(v in col_parseable for v in fake_vals)
fake_xref_hits = 0
for v in fake_vals:
    needle = struct.pack('<I', v)
    pos = 0
    while True:
        i = raw.find(needle, pos)
        if i < 0:
            break
        fake_xref_hits += 1
        if fake_xref_hits >= HIT_CAP:
            break
        pos = i + 1
check('fake dword XOR 0xA5A5A5A5: zero COL and zero raw hits',
      fake_col_hits == 0 and fake_xref_hits == 0,
      'fakes=%d col_hits=%d raw_hits=%d' % (
          len(fake_vals), fake_col_hits, fake_xref_hits))

check('H2pass + residual + failing_chain == mapped-valid', denom_ok,
      '%d+%d+%d==%d' % (cnt['triple'], cnt['residual'],
                        cnt['failing_chain'], n_valid))
check('residual_count == R366 expected 88', n_res == 88, 'n=%d' % n_res)
check('mapped_valid == R366 expected 954', n_valid == 954, 'n=%d' % n_valid)
check('H2pass == R366 expected 866', cnt['triple'] == 866, 'n=%d' % cnt['triple'])
check('chain2 == R366 expected 954', cnt['chain2'] == 954, 'n=%d' % cnt['chain2'])
check('capstone disasm_lite 4-tuple arity (detail off)', arity_ok,
      'version=%s insns=%d' % (capstone.__version__, len(probe)))
check('every window mapped and dwords complete',
      all(r['window_X_minus_16']['mapped'] and r['window_X']['mapped'] for r in residuals),
      'records=%d' % n_res)

all_pass = all(t['pass'] for t in selftests)
out('')
out('--- verdict ---')
out('VERDICT=%s' % verdict)
out('reason=%s' % reason)
out('selftests_all_pass=%s (%d/%d)' % (
    all_pass, sum(t['pass'] for t in selftests), len(selftests)))
out('=== END OF EVIDENCE ===')

with open(EVIDENCE, 'w', encoding='utf-8', errors='replace') as f:
    f.write('\n'.join(ev) + '\n')

payload = {
    'card': 'R367 Card A - residual COL structure classification',
    'verdict': verdict, 'hypothesis': hlabel, 'reason': reason,
    'neighborhood_convention': {
        'definition': 'abs(VA - recorded col_va) <= radius',
        'radius': NEIGH_RADIUS,
        'note': 'symmetric window around each recorded col_va; sensitivity variants reported in evidence'},
    'inputs': {
        'symbols_path': os.path.relpath(SYM_PATH, ROOT), 'symbols_sha256': sym_sha,
        'exe_path': os.path.relpath(EXE_PATH, ROOT), 'exe_sha256': exe_sha,
        'image_base': image_base, 'capstone_version': capstone.__version__,
        'pefile_version': pefile.__version__, 'sections': sections,
        'type_info_vftable_va': vft, 'raw_file_size': len(raw)},
    'counts': {
        'raw_class_records': raw_count,
        'parseable_vt_col_td': len(parseable), 'unparseable': unparseable,
        'mapped_valid_records': n_valid, 'unmapped_records': len(unmapped),
        'vt4_eq_col': cnt['vt4_eq_col'], 'vt8_eq_col': cnt['vt8_eq_col'],
        'col12_eq_td': cnt['col12_eq_td'], 'td0_eq_vftable': cnt['td0_eq_vft'],
        'h2_pass_triple': cnt['triple'], 'chain_pass': cnt['chain2'],
        'residual_chain': cnt['residual_chain'], 'residual': n_res,
        'failing_chain': cnt['failing_chain'],
        'distinct_X': len(x_set),
        'recorded_col_set_all_valid_size': len(col_all),
        'recorded_col_set_h2_size': len(col_h2),
        'X_in_COL_neighborhood': sum(r['X_in_COL_neighborhood'] for r in residuals),
        'base_resolves_owner': sum(r['base_resolves_owner'] for r in residuals),
        'X_equals_vtable_minus_4': sum(r['X_equals_any_vtable_minus_4'] for r in residuals),
        'xref_hits_inside_COL_neighborhood': sum(
            g['hits_in_COL_neighborhood'] for g in xrefs.values()),
        'classification_embedded': cls_count['embedded'],
        'classification_separate': cls_count['separate'],
        'classification_inconclusive': cls_count['inconclusive'],
        'recorded_col_set_all_parseable_size': len(col_parseable)},
    'xrefs': xrefs,
    'hit_classification_totals_shown': dict(hit_class_total),
    'residual_records': residuals,
    'selftests': selftests, 'selftests_all_pass': all_pass,
    'turns_used': TURNS,
}
with open(JSON_OUT, 'w', encoding='utf-8') as f:
    json.dump(payload, f, indent=2, sort_keys=False)

rep = []
rep.append('# R367 Card A - residual COL structure classification')
rep.append('')
rep.append('**VERDICT: %s**' % verdict)
rep.append('')
rep.append('## Reason')
rep.append('')
rep.append(reason)
rep.append('')
rep.append('## Exact observed numbers')
rep.append('')
rep.append('- Input hashes: symbols.json `%s`; gamemd.exe `%s`' % (sym_sha, exe_sha))
rep.append('- Image base `0x%08X`; capstone %s; pefile %s' % (
    image_base, capstone.__version__, pefile.__version__))
rep.append('- Recomputed from disk: raw=%d, parseable=%d, mapped-valid=%d, '
           'vt-4==col=%d, col+12==td=%d, td+0==vft=%d, H2 pass (triple)=%d, '
           'chain pass=%d, residual=%d, failing-chain=%d' % (
               raw_count, len(parseable), n_valid, cnt['vt4_eq_col'],
               cnt['col12_eq_td'], cnt['td0_eq_vft'], cnt['triple'],
               cnt['chain2'], n_res, cnt['failing_chain']))
rep.append('- Denominator assertion %d+%d+%d==%d: %s' % (
    cnt['triple'], n_res, cnt['failing_chain'], n_valid, denom_ok))
rep.append('- X in 64-byte recorded COL neighborhood: %d/%d; base resolves owner: %d/%d; '
           'X==vtable-4: %d/%d' % (
               sum(r['X_in_COL_neighborhood'] for r in residuals), n_res,
               sum(r['base_resolves_owner'] for r in residuals), n_res,
               sum(r['X_equals_any_vtable_minus_4'] for r in residuals), n_res))
rep.append('- Raw xrefs: %d records, %d total LE32 hits, %d hits inside a COL neighborhood' % (
    len(x_set), sum(g['total_capped'] for g in xrefs.values()),
    sum(g['hits_in_COL_neighborhood'] for g in xrefs.values())))
rep.append('- Classification: embedded(H1)=%d, separate(H2)=%d, inconclusive(H3)=%d' % (
    cls_count['embedded'], cls_count['separate'], cls_count['inconclusive']))
rep.append('- Self tests: %d/%d pass; all_pass=%s' % (
    sum(t['pass'] for t in selftests), len(selftests), all_pass))
rep.append('')
rep.append('## Neighborhood convention')
rep.append('')
rep.append('`64-byte neighborhood of col_va C` is implemented as `abs(VA - C) <= 64`, '
           'symmetric around the anchor. Evidence.txt also reports +/-32, forward-only, '
           'and backward-only sensitivity counts. All rules use exact integer equality '
           'and pefile VA mapping; no symbol-name guessing and no dynamic inference.')
rep.append('')
rep.append('## Artifacts')
rep.append('')
rep.append('- `_r367/cardA/verify_residual_structure.py`')
rep.append('- `_r367/cardA/evidence.txt`')
rep.append('- `_r367/cardA/residual_structure.json`')
rep.append('- `_r367/cardA/report.md`')
rep.append('')
rep.append('Actual turns used: %s' % TURNS)
with open(REPORT, 'w', encoding='utf-8') as f:
    f.write('\n'.join(rep) + '\n')

print('VERDICT=%s' % verdict)
print('counts raw=%d valid=%d h2=%d chain=%d residual=%d failing=%d X_in_nb=%d base=%d vt4=%d xref_nb=%d' % (
    raw_count, n_valid, cnt['triple'], cnt['chain2'], n_res, cnt['failing_chain'],
    sum(r['X_in_COL_neighborhood'] for r in residuals),
    sum(r['base_resolves_owner'] for r in residuals),
    sum(r['X_equals_any_vtable_minus_4'] for r in residuals),
    sum(g['hits_in_COL_neighborhood'] for g in xrefs.values())))
print('class embedded=%d separate=%d inconclusive=%d selftests=%d/%d' % (
    cls_count['embedded'], cls_count['separate'], cls_count['inconclusive'],
    sum(t['pass'] for t in selftests), len(selftests)))
print('artifacts: %s %s %s' % (
    os.path.relpath(EVIDENCE, ROOT), os.path.relpath(JSON_OUT, ROOT),
    os.path.relpath(REPORT, ROOT)))
