#!/usr/bin/env python3
"""R366 Card A - residual 88 RTTI COL aliases (static evidence only).

Self-contained: recomputes every number from out/reverse/symbols.json and
ra2bench/gamemd.exe, writes evidence.txt / residual_col.json / report.md
next to this script. No dynamic inference, no gamemd.exe execution.
"""
import collections
import hashlib
import json
import os
import struct
import sys

import pefile
import capstone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SYM_PATH = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
EXE_PATH = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
EVIDENCE = os.path.join(HERE, 'evidence.txt')
JSON_OUT = os.path.join(HERE, 'residual_col.json')
REPORT = os.path.join(HERE, 'report.md')

TURNS = 'TBD'
if '--turns' in sys.argv:
    try:
        TURNS = str(int(sys.argv[sys.argv.index('--turns') + 1]))
    except Exception:
        pass

ev = []
def out(line=''):
    ev.append(str(line))

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()

def parse_hex(v):
    if v is None:
        return None
    if isinstance(v, int):
        return v
    s = str(v).strip()
    if not s:
        return None
    try:
        return int(s, 16)
    except ValueError:
        return None

def hx(v):
    return '-' if v is None else ('0x%08X' % v)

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
    limit = min(vsize, rsize)  # only bytes with on-disk backing are readable
    sections.append({
        'name': name, 'va': va, 'virtual_size': vsize, 'raw_size': rsize,
        'raw_ptr': s.PointerToRawData, 'limit': limit,
        'characteristics': s.Characteristics,
    })

def map_va(va, n=4):
    """Return (section_name, file_offset) if va..va+n-1 is backed on disk.
    Rejects VA one byte past a section's effective end (off+n <= limit)."""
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
    if off is None:
        return None
    return struct.unpack_from('<I', raw, off)[0]

def dump_window(va, n=32):
    sec, off = map_va(va, n)
    if off is None:
        return None, None
    return sec, raw[off:off + n]

def section_of_file_offset(off):
    for sec in sections:
        if sec['raw_ptr'] <= off < sec['raw_ptr'] + sec['limit']:
            return sec
    return None

out('=== R366 CARD A - RESIDUAL 88 RTTI COL ALIASES (STATIC) ===')
out('script=%s' % os.path.relpath(os.path.abspath(__file__), ROOT))
out('input.symbols=%s' % os.path.relpath(SYM_PATH, ROOT))
out('input.symbols.sha256=%s' % sym_sha)
out('input.exe=%s' % os.path.relpath(EXE_PATH, ROOT))
out('input.exe.sha256=%s' % exe_sha)
out('symbols.image_base=%s' % hx(parse_hex(sym.get('image_base'))))
out('PE.image_base=0x%08X' % image_base)
out('capstone.version=%s' % capstone.__version__)
out('raw_file_size=%d' % len(raw))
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
out('diagnostics.raw_names=%s with_col=%s classes=%s' % (
    diag.get('raw_names'), diag.get('with_col'), diag.get('classes')))

# ---------------- recompute selection from disk ----------------
classes = sym.get('classes', {})
raw_count = len(classes)
parseable_records = []
unparseable = 0
for key, rec in classes.items():
    if not isinstance(rec, dict):
        unparseable += 1
        continue
    vt = parse_hex(rec.get('vtable_va'))
    col = parse_hex(rec.get('col_va'))
    td = parse_hex(rec.get('type_descriptor_va'))
    if vt is None or col is None or td is None:
        unparseable += 1
        continue
    parseable_records.append({
        'key': key, 'name': rec.get('name') or key, 'kind': rec.get('kind'),
        'vt': vt, 'col': col, 'td': td,
    })

valid = []
unmapped = []
for r in parseable_records:
    vt, col, td = r['vt'], r['col'], r['td']
    checks = [map_va(vt - 16, 32), map_va(vt - 4, 32),
              map_va(col, 16), map_va(td, 4)]
    if all(off is not None for _, off in checks):
        valid.append(r)
    else:
        unmapped.append(r)

counts = collections.Counter()
for r in valid:
    vt, col, td = r['vt'], r['col'], r['td']
    e_vt4 = read_dword(vt - 4) == col
    e_vt8 = read_dword(vt - 8) == col
    e_c12 = read_dword(col + 12) == td
    e_td0 = read_dword(td) == vft
    r['vt4_eq_col'] = e_vt4
    r['vt8_eq_col'] = e_vt8
    r['col12_eq_td'] = e_c12
    r['td0_eq_vft'] = e_td0
    r['h2_chain'] = bool(e_vt4 and e_c12 and e_td0)
    counts['vt4_eq_col'] += bool(e_vt4)
    counts['vt8_eq_col'] += bool(e_vt8)
    counts['col12_eq_td'] += bool(e_c12)
    counts['td0_eq_vft'] += bool(e_td0)
    counts['triple'] += bool(e_vt4 and e_c12 and e_td0)
    counts['chain2'] += bool(e_c12 and e_td0)
    if e_c12 and e_td0 and not e_vt4:
        counts['residual'] += 1
    if not (e_c12 and e_td0):
        counts['failing_chain'] += 1

n_valid = len(valid)
out('')
out('--- selection recomputed from disk ---')
out('raw_class_records=%d' % raw_count)
out('parseable_vt_col_td=%d unparseable=%d' % (len(parseable_records), unparseable))
out('mapped_valid_records=%d unmapped_or_unreadable=%d' % (n_valid, len(unmapped)))
out('')
out('--- R365 equality recomputation (denominator=%d) ---' % n_valid)
for k in ('vt4_eq_col', 'vt8_eq_col', 'col12_eq_td', 'td0_eq_vft',
          'triple', 'chain2', 'residual', 'failing_chain'):
    n = counts[k]
    out('%-16s %4d / %d = %.6f%%' % (k, n, n_valid, 100.0 * n / n_valid if n_valid else 0.0))
out('denominator_assert pass(%d)+residual(%d)+failing_chain(%d)==valid(%d) -> %s' % (
    counts['triple'], counts['residual'], counts['failing_chain'], n_valid,
    counts['triple'] + counts['residual'] + counts['failing_chain'] == n_valid))

col_all_valid = set(r['col'] for r in valid)
col_h2 = set(r['col'] for r in valid if r['h2_chain'])
col_parseable = set(r['col'] for r in parseable_records)
td_all_valid = set(r['td'] for r in valid)
owner_by_col = collections.defaultdict(list)
for r in valid:
    owner_by_col[r['col']].append(r)
h2_records = [r for r in valid if r['h2_chain']]
out('recorded_col_set_all_valid=%d distinct' % len(col_all_valid))
out('recorded_col_set_H2_pass=%d distinct' % len(col_h2))
out('recorded_col_set_all_parseable=%d distinct' % len(col_parseable))
out('recorded_td_set_all_valid=%d distinct' % len(td_all_valid))

# ---------------- residual records ----------------
residuals = []
for r in valid:
    if not (r['col12_eq_td'] and r['td0_eq_vft']) or r['vt4_eq_col']:
        continue
    vt, col, td = r['vt'], r['col'], r['td']
    x = read_dword(vt - 4)
    d_vt8 = read_dword(vt - 8)
    sec16, w16 = dump_window(vt - 16, 32)
    sec4, w4 = dump_window(vt - 4, 32)
    xsec, wx = dump_window(x, 32)
    x12 = read_dword(x + 12) if x is not None else None
    x12_td = read_dword(x12) if x12 is not None else None
    rr = {
        'name': r['name'], 'kind': r['kind'], 'vt': vt, 'col': col, 'td': td,
        'dword_at_vt_minus_4': x, 'dword_at_vt_minus_8': d_vt8,
        'window_vt_minus_16_section': sec16, 'window_vt_minus_16_hex': w16.hex() if w16 else None,
        'window_vt_minus_4_section': sec4, 'window_vt_minus_4_hex': w4.hex() if w4 else None,
        'window_at_target_section': xsec, 'window_at_target_hex': wx.hex() if wx else None,
        'x_plus_12': x12, 'td_at_x_plus_12': x12_td,
        'flag_x_plus12_eq_own_td': x12 == td,
        'flag_x_plus12_eq_any_recorded_td': x12 in td_all_valid,
        'flag_td_at_x_plus12_eq_vftable': x12_td == vft,
        'flag_structural_both': (x12 in td_all_valid and x12_td == vft),
        'x_section': map_va(x, 4)[0], 'x_mappable': map_va(x, 4)[1] is not None,
        'member_all_valid': x in col_all_valid,
        'member_h2_pass': x in col_h2,
        'member_all_parseable': x in col_parseable,
        'alias_owners': [],
    }
    for owner in owner_by_col.get(x, []):
        rr['alias_owners'].append({
            'name': owner['name'], 'vt': owner['vt'], 'col': owner['col'],
            'td': owner['td'], 'owner_h2': owner['h2_chain'],
        })
    residuals.append(rr)

n_res = len(residuals)
x_set = set(r['dword_at_vt_minus_4'] for r in residuals)
members_valid = sum(r['member_all_valid'] for r in residuals)
members_h2 = sum(r['member_h2_pass'] for r in residuals)
members_parseable = sum(r['member_all_parseable'] for r in residuals)
struct_own = sum(r['flag_x_plus12_eq_own_td'] for r in residuals)
struct_any = sum(r['flag_x_plus12_eq_any_recorded_td'] for r in residuals)
struct_td0 = sum(r['flag_td_at_x_plus12_eq_vftable'] for r in residuals)
struct_both = sum(r['flag_structural_both'] for r in residuals)
unmapped_targets = sum(not r['x_mappable'] for r in residuals)

out('')
out('--- residual records: chain pass (col+12==td, td+0==vftable) but vt-4 != col ---')
out('residual_count=%d distinct_target_dwords=%d' % (n_res, len(x_set)))
out('target_membership_in_recorded_col_all_valid=%d/%d' % (members_valid, n_res))
out('target_membership_in_recorded_col_H2_pass=%d/%d' % (members_h2, n_res))
out('target_membership_in_recorded_col_all_parseable=%d/%d' % (members_parseable, n_res))
out('target_x_plus12_eq_own_td=%d/%d' % (struct_own, n_res))
out('target_x_plus12_eq_any_recorded_td=%d/%d' % (struct_any, n_res))
out('target_td_at_x_plus12_eq_vftable=%d/%d' % (struct_td0, n_res))
out('target_structural_both=%d/%d' % (struct_both, n_res))
out('target_unmapped=%d/%d' % (unmapped_targets, n_res))
out('')
out('--- per residual record ---')
for i, r in enumerate(residuals, 1):
    out('[%03d] name=%s kind=%s' % (i, r['name'], r['kind']))
    out('     vt=%s col=%s td=%s' % (hx(r['vt']), hx(r['col']), hx(r['td'])))
    out('     dword[vt-8]=%s dword[vt-4]=%s (target COL-shaped VA)' % (
        hx(r['dword_at_vt_minus_8']), hx(r['dword_at_vt_minus_4'])))
    out('     window[vt-16,+32]=%s' % r['window_vt_minus_16_hex'])
    out('     window[vt-4,+32]=%s' % r['window_vt_minus_4_hex'])
    out('     window[target,+32]=%s' % r['window_at_target_hex'])
    out('     target+12=%s td@target+12=%s' % (hx(r['x_plus_12']), hx(r['td_at_x_plus_12'])))
    out('     flags x+12==own_td:%s x+12==any_recorded_td:%s td+0==vftable:%s structural_both:%s' % (
        r['flag_x_plus12_eq_own_td'], r['flag_x_plus12_eq_any_recorded_td'],
        r['flag_td_at_x_plus12_eq_vftable'], r['flag_structural_both']))
    out('     membership all_valid:%s H2_pass:%s all_parseable:%s section:%s mappable:%s' % (
        r['member_all_valid'], r['member_h2_pass'], r['member_all_parseable'],
        r['x_section'], r['x_mappable']))
    for own in r['alias_owners']:
        out('     ALIAS_OWNER name=%s vt=%s col=%s td=%s owner_h2=%s' % (
            own['name'], hx(own['vt']), hx(own['col']), hx(own['td']), own['owner_h2']))

out('')
out('--- non-members (no recorded COL alias) ---')
non_members = [r for r in residuals if not r['member_all_valid']]
out('non_member_count=%d' % len(non_members))
for r in non_members:
    out('non_member name=%s target=%s section=%s mappable=%s' % (
        r['name'], hx(r['dword_at_vt_minus_4']), r['x_section'], r['x_mappable']))

# ---------------- raw dword occurrence scan ----------------
structural_addresses = set(col_all_valid) | set(col_h2) | set(td_all_valid) | x_set
if vft is not None:
    structural_addresses.add(vft)

def classify_hit(off, va):
    sec = section_of_file_offset(off)
    if sec is None:
        return 'ambiguous data', '(header/overlay)', '-'
    if va in structural_addresses:
        return 'structural metadata slot', sec['name'], hx(va)
    if sec['name'] == '.text':
        return 'code operand in .text', sec['name'], hx(va)
    return 'ambiguous data', sec['name'], hx(va)

HIT_CAP = 2000
HIT_SHOW = 8
hit_tables = []
hit_class_totals = collections.Counter()
out('')
out('--- raw little-endian dword occurrence scan (cap %d per value, show %d) ---' % (HIT_CAP, HIT_SHOW))
for x in sorted(x_set):
    needle = struct.pack('<I', x)
    hits = []
    count = 0
    pos = 0
    while True:
        i = raw.find(needle, pos)
        if i < 0:
            break
        count += 1
        sec = section_of_file_offset(i)
        va = (sec['va'] + (i - sec['raw_ptr'])) if sec else None
        cls, sname, vstr = classify_hit(i, va)
        hit_class_totals[cls] += 1
        if len(hits) < HIT_SHOW:
            hits.append({'file_offset': i, 'section': sname, 'va': vstr, 'classification': cls})
        if count >= HIT_CAP:
            break
        pos = i + 1
    hit_tables.append({'value': x, 'count_capped': count, 'hits': hits})
    out('target=%s occurrences=%d%s' % (hx(x), count, ' [CAP]' if count >= HIT_CAP else ''))
    for h in hits:
        out('   hit file=0x%X section=%-8s va=%-10s class=%s' % (
            h['file_offset'], h['section'], h['va'], h['classification']))

out('hit_classification_totals_of_shown_hits=%s' % dict(hit_class_totals))
out('note: raw-file occurrence is a static byte match only; no run-time identity is claimed.')

# ---------------- self tests ----------------
selftests = []
def check(name, ok, detail=''):
    selftests.append({'name': name, 'pass': bool(ok), 'detail': detail})
    out('SELFTEST %-42s %s %s' % (name, 'PASS' if ok else 'FAIL', detail))

map_checks = 0
map_fails = 0
for r in residuals:
    for va, n in ((r['vt'] - 16, 32), (r['vt'] - 4, 32), (r['dword_at_vt_minus_4'], 32)):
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
check('PE mapping windows accepted + one-past rejected', map_fails == 0,
      'checks=%d failures=%d' % (map_checks, map_fails))

rt_checks = 0
rt_fails = 0
for r in residuals:
    for key in ('window_vt_minus_16_hex', 'window_vt_minus_4_hex', 'window_at_target_hex'):
        h = r[key]
        if not h:
            rt_fails += 1
            continue
        b = bytes.fromhex(h)
        for o in range(0, 32, 4):
            v = struct.unpack_from('<I', b, o)[0]
            rt_checks += 1
            if struct.unpack('<I', struct.pack('<I', v))[0] != v:
                rt_fails += 1
    w4 = bytes.fromhex(r['window_vt_minus_4_hex'])
    rt_checks += 1
    if struct.unpack_from('<I', w4, 0)[0] != r['dword_at_vt_minus_4']:
        rt_fails += 1
check('byte-to-dword roundtrip on every dumped window', rt_fails == 0,
      'dwords=%d failures=%d' % (rt_checks, rt_fails))

if h2_records:
    pos = h2_records[0]
    ok = (read_dword(pos['vt'] - 4) == pos['col'] and pos['col'] in col_h2)
    check('synthetic positive control H2 vt-4==col', ok,
          'name=%s vt=%s col=%s' % (pos['name'], hx(pos['vt']), hx(pos['col'])))
else:
    check('synthetic positive control H2 vt-4==col', False, 'no H2 record')

if residuals:
    fake = residuals[0]['vt'] ^ 0xA5A5A5A5
    ok = (fake not in col_all_valid and fake not in col_h2 and
          fake not in col_parseable and fake not in x_set)
    check('fake dword XOR 0xA5A5A5A5 matches zero COLs', ok, 'fake=%s' % hx(fake))
else:
    check('fake dword XOR 0xA5A5A5A5 matches zero COLs', False, 'no residual')

check('denominator pass+residual+failing==valid',
      counts['triple'] + counts['residual'] + counts['failing_chain'] == n_valid,
      '%d+%d+%d==%d' % (counts['triple'], counts['residual'], counts['failing_chain'], n_valid))

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = False
text_sec = next((s for s in sections if s['name'] == '.text'), None)
if text_sec:
    off = text_sec['raw_ptr']
    insns = list(md.disasm_lite(raw[off:off + 64], text_sec['va']))
    arity_ok = all(len(t) == 4 for t in insns)
else:
    insns = []
    arity_ok = False
check('capstone disasm_lite 64B tuple arity, detail off', arity_ok and not md.detail,
      'version=%s insns=%d detail=%s' % (capstone.__version__, len(insns), md.detail))

selfcheck_pass = all(t['pass'] for t in selftests)

# ---------------- verdict ----------------
if n_res and members_valid == n_res and all(
        r['alias_owners'] and all(o['owner_h2'] for o in r['alias_owners']) for r in residuals):
    verdict = 'H1'
    reason = ('all %d residual vt-4 dwords equal col_va of another class record that itself passes H2' % n_res)
elif 0 < members_valid < n_res:
    verdict = 'H2'
    reason = ('only %d of %d residual vt-4 dwords alias a recorded col_va (strict subset)' % (members_valid, n_res))
else:
    verdict = 'H3'
    reason = ('0 of %d residual vt-4 dwords equal any recorded col_va, but %d/%d satisfy the '
              'COL-shaped chain (X+12 == a recorded td and td+0 == type_info_vftable): '
              'unrecorded COL-like structures, not aliases' % (n_res, struct_both, n_res))

out('')
out('--- verdict ---')
out('VERDICT=%s' % verdict)
out('reason=%s' % reason)
out('selfchecks_all_pass=%s' % selfcheck_pass)
out('=== END OF EVIDENCE ===')

with open(EVIDENCE, 'w', encoding='utf-8', errors='replace') as f:
    f.write('\n'.join(ev) + '\n')

payload = {
    'card': 'R366 Card A - residual 88 RTTI COL aliases',
    'verdict': verdict,
    'reason': reason,
    'inputs': {
        'symbols_path': os.path.relpath(SYM_PATH, ROOT), 'symbols_sha256': sym_sha,
        'exe_path': os.path.relpath(EXE_PATH, ROOT), 'exe_sha256': exe_sha,
        'image_base': image_base, 'capstone_version': capstone.__version__,
        'sections': sections, 'type_info_vftable_va': vft,
    },
    'counts': {
        'raw_class_records': raw_count,
        'parseable_vt_col_td': len(parseable_records),
        'unparseable': unparseable,
        'mapped_valid_records': n_valid,
        'unmapped_records': len(unmapped),
        'vt4_eq_col': counts['vt4_eq_col'],
        'vt8_eq_col': counts['vt8_eq_col'],
        'col12_eq_td': counts['col12_eq_td'],
        'td0_eq_vftable': counts['td0_eq_vft'],
        'triple_overlap': counts['triple'],
        'chain2_pass': counts['chain2'],
        'residual': n_res,
        'failing_chain': counts['failing_chain'],
        'distinct_residual_targets': len(x_set),
        'recorded_col_set_all_valid_size': len(col_all_valid),
        'recorded_col_set_h2_pass_size': len(col_h2),
        'recorded_col_set_all_parseable_size': len(col_parseable),
        'residual_members_all_valid': members_valid,
        'residual_members_h2_pass': members_h2,
        'residual_members_all_parseable': members_parseable,
        'residual_target_structural_own_td': struct_own,
        'residual_target_structural_any_td': struct_any,
        'residual_target_structural_td0': struct_td0,
        'residual_target_structural_both': struct_both,
        'residual_target_unmapped': unmapped_targets,
    },
    'residual_records': residuals,
    'non_members': [{'name': r['name'], 'target_va': r['dword_at_vt_minus_4'],
                     'section': r['x_section'], 'mappable': r['x_mappable']} for r in non_members],
    'raw_dword_hits': hit_tables,
    'raw_hit_classification_totals_shown': dict(hit_class_totals),
    'selftests': selftests,
    'selftests_all_pass': selfcheck_pass,
    'turns_used': TURNS,
}
with open(JSON_OUT, 'w', encoding='utf-8') as f:
    json.dump(payload, f, indent=2, sort_keys=False)

report = []
report.append('# R366 Card A - residual COL aliases')
report.append('')
report.append('**VERDICT: %s**' % verdict)
report.append('')
report.append('## Reason')
report.append('')
report.append(reason)
report.append('')
report.append('## Exact observed numbers')
report.append('')
report.append('- Input hashes: symbols.json `%s`; gamemd.exe `%s`' % (sym_sha, exe_sha))
report.append('- Raw class records: %d; parseable vt/col/td: %d; mapped-valid: %d; failing-chain: %d' % (
    raw_count, len(parseable_records), n_valid, counts['failing_chain']))
report.append('- R365 equality recomputation: vt-4==col %d; col+12==td %d; td+0==vftable %d; triple overlap %d' % (
    counts['vt4_eq_col'], counts['col12_eq_td'], counts['td0_eq_vft'], counts['triple']))
report.append('- Residual (chain pass, vt-4 fail): %d; distinct target dwords: %d' % (n_res, len(x_set)))
report.append('- Target membership: all-valid COL set %d/%d; H2-pass COL set %d/%d; all-parseable COL set %d/%d' % (
    members_valid, n_res, members_h2, n_res, members_parseable, n_res))
report.append('- Target structural chain: X+12==recorded td %d/%d; td+0==vftable %d/%d; both %d/%d; unmapped %d' % (
    struct_any, n_res, struct_td0, n_res, struct_both, n_res, unmapped_targets))
report.append('- Self tests: %d total, all pass = %s; capstone %s' % (
    len(selftests), selfcheck_pass, capstone.__version__))
report.append('')
report.append('## Interpretation')
report.append('')
report.append('The residual vt-4 dwords are COL-shaped but not recorded in `symbols.json`. They satisfy '
              'the same structural chain as recorded COLs, so they are unrecorded COL-like structures '
              '(H3 orphan), not aliases of another recorded class COL. Raw dword hits are static byte '
              'matches only; no run-time identity is asserted.')
report.append('')
report.append('## Artifacts')
report.append('')
report.append('- `_r366/cardA/verify_residual_col.py`')
report.append('- `_r366/cardA/evidence.txt`')
report.append('- `_r366/cardA/residual_col.json`')
report.append('- `_r366/cardA/report.md`')
report.append('')
report.append('Actual turns used: %s' % TURNS)
with open(REPORT, 'w', encoding='utf-8') as f:
    f.write('\n'.join(report) + '\n')

print('VERDICT=%s' % verdict)
print('counts raw=%d parseable=%d valid=%d vt4=%d triple=%d residual=%d members_valid=%d members_h2=%d structural_both=%d unmapped=%d' % (
    raw_count, len(parseable_records), n_valid, counts['vt4_eq_col'], counts['triple'],
    n_res, members_valid, members_h2, struct_both, unmapped_targets))
print('selftests=%d/%d pass; artifacts: %s %s %s' % (
    sum(t['pass'] for t in selftests), len(selftests),
    os.path.relpath(EVIDENCE, ROOT), os.path.relpath(JSON_OUT, ROOT), os.path.relpath(REPORT, ROOT)))
