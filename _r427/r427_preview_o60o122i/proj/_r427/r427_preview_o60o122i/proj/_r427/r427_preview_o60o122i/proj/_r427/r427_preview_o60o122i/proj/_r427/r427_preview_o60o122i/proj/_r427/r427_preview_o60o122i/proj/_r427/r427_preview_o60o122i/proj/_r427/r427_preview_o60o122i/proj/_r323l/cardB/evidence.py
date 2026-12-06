#!/usr/bin/env python3
import hashlib
import json
import os
import re
import struct
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.abspath(os.path.join(HERE, '..', '..'))
TSV = os.path.join(PROJ, '_r281_lead', 'insn.tsv')
PE = os.path.join(PROJ, 'ra2bench', 'gamemd.exe')
SYM = os.path.join(PROJ, 'out', 'reverse', 'symbols.json')
REPORT = os.path.join(HERE, 'result.txt')
SUMMARY = os.path.join(HERE, 'SUMMARY_B.md')

EXPECTED = {
    'tsv': '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    'pe': '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    'sym': '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}

BODIES = [
    ('A', 0x595674, 0x59570b, 0x5956cb, 0x7ed8e4, 'MapSeedClass'),
    ('B', 0x5c1004, 0x5c102d, 0x5c1024, 0x7ee258, 'MultiplayerBattleTeam'),
    ('C', 0x5c1030, 0x5c1087, 0x5c1067, 0x7ee258, 'MultiplayerBattleTeam'),
]
VTABLES = {0x7ed8e4, 0x7ee258}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


L = []


def emit(s=''):
    L.append(str(s))


def hexs(v):
    return '0x%x' % v


# ---------------------------------------------------------------- hashes
h_tsv = sha256_file(TSV)
h_pe = sha256_file(PE)
h_sym = sha256_file(SYM)
h_script = sha256_file(os.path.abspath(__file__))

emit('R323L CARD B - CALLEE AND ARGUMENT EVIDENCE INSIDE THREE EXACT VTABLE INSTALLATION BODIES')
emit('task_id: r323l_b')
emit('')
emit('=== SECTION 0 CORPUS HASHES ===')
emit('tsv_path: _r281_lead/insn.tsv')
emit('tsv_sha256_actual:   ' + h_tsv)
emit('tsv_sha256_expected: ' + EXPECTED['tsv'])
emit('tsv_hash_match: ' + str(h_tsv == EXPECTED['tsv']))
emit('pe_path: ra2bench/gamemd.exe')
emit('pe_sha256_actual:   ' + h_pe)
emit('pe_sha256_expected: ' + EXPECTED['pe'])
emit('pe_hash_match: ' + str(h_pe == EXPECTED['pe']))
emit('symbols_path: out/reverse/symbols.json')
emit('symbols_sha256_actual:   ' + h_sym)
emit('symbols_sha256_expected: ' + EXPECTED['sym'])
emit('symbols_hash_match: ' + str(h_sym == EXPECTED['sym']))
emit('script_sha256: ' + h_script)
emit('')

# ---------------------------------------------------------------- symbols
sym = json.load(open(SYM, 'r', encoding='utf-8'))
named = {}
for cname, info in sym.get('classes', {}).items():
    for fld in ('type_descriptor_va', 'col_va', 'vtable_va'):
        v = info.get(fld)
        if isinstance(v, str):
            try:
                a = int(v, 16)
                if 0x400000 <= a <= 0x1000000:
                    named.setdefault(a, []).append((cname, fld))
            except ValueError:
                pass
    for v in info.get('vfuncs', []):
        if isinstance(v, str):
            try:
                a = int(v, 16)
                if 0x400000 <= a <= 0x1000000:
                    named.setdefault(a, []).append((cname, 'vfunc'))
            except ValueError:
                pass
emit('=== SECTION 0b SYMBOLS NAMED ADDRESS INDEX ===')
emit('classes_count: %d' % len(sym.get('classes', {})))
emit('named_addresses_in_range_0x400000_0x1000000: %d' % len(named))
emit('image_base_from_symbols: ' + str(sym.get('image_base')))
emit('')

# ---------------------------------------------------------------- stream TSV once
rows = {b[0]: [] for b in BODIES}
key_rows = {}
tsv_rows = 0
with open(TSV, 'r', encoding='utf-8', newline='') as f:
    for line in f:
        tsv_rows += 1
        parts = line.rstrip('\r\n').split('\t')
        if len(parts) < 4:
            continue
        try:
            a = int(parts[0], 16)
        except ValueError:
            continue
        if a in (0x5956cb, 0x5c1024, 0x5c1067, 0x5956cd):
            key_rows[a] = parts[:4]
        for name, lo, hi, _install, _vt, _cls in BODIES:
            if lo <= a <= hi:
                rows[name].append((a, parts[1], parts[2], parts[3]))

emit('=== SECTION 1 TSV STREAM AND STRICT BODIES ===')
emit('tsv_column_order: addr/bytes/mnemonic/operands')
emit('tsv_total_rows: %d' % tsv_rows)
emit('tsv_expected_rows: 1392706')
emit('tsv_row_count_match: ' + str(tsv_rows == 1392706))
for name, lo, hi, install, vt, cls in BODIES:
    body = rows[name]
    first = body[0]
    last = body[-1]
    span = last[0] - first[0]
    emit('body_%s: start=%s end=%s installation=%s named_vtable=%s class_from_symbols=%s'
         % (name, hexs(lo), hexs(hi), hexs(install), hexs(vt), cls))
    emit('  row_count=%d byte_span=0x%x first_addr=%s last_addr=%s'
         % (len(body), span, hexs(first[0]), hexs(last[0])))
    emit('  end_mnemonic=%s end_operands=%s end_is_ret=%s'
         % (last[2], repr(last[3]), last[2] in ('ret', 'retn')))
emit('')

# ---------------------------------------------------------------- per-body analysis
callee_sets = {}
call_lists = {}
push_imms = {}
sym_hits = {}
stack_offs = {}
imm_stores = {}
anchors = {}
write_anchors = {}
dominant = {}

for name, lo, hi, install, vt, cls in BODIES:
    body = rows[name]
    emit('=== SECTION 2 BODY %s DIRECT E8 CALLS ===' % name)

    calls = []
    for (a, b, mn, op) in body:
        if mn == 'call' and len(b) >= 10 and b.startswith('e8'):
            try:
                rel = struct.unpack('<i', bytes.fromhex(b[2:10]))[0]
                target = a + len(b) // 2 + rel
            except Exception:
                continue
            calls.append((a, target, mn, op, b))
    call_lists[name] = calls
    tset = sorted(set(t for _a, t, _mn, _op, _b in calls))
    callee_sets[name] = set(tset)
    for (a, t, mn, op, b) in calls:
        emit('  call_site=%s target=%s bytes=%s mnemonic=%s operands=%s'
             % (hexs(a), hexs(t), b, mn, repr(op)))
    emit('  distinct_targets=%d set=%s' % (len(tset), ','.join(hexs(t) for t in tset)))

    cnt = Counter(t for _a, t, _mn, _op, _b in calls)
    dom = [(t, c) for t, c in cnt.items() if c >= 2]
    if dom:
        dom.sort(key=lambda x: (-x[1], x[0]))
        dominant[name] = dom[0]
        emit('  dominant_callee=%s count=%d'
             % (hexs(dom[0][0]), dom[0][1]))
    else:
        dominant[name] = None
        emit('  dominant_callee=none (every target occurs exactly once, threshold 2 not met)')

    emit('--- SECTION 3 BODY %s PUSH IMMEDIATES >= 0x800000 AND NAMED SYMBOL ADDRESSES ---' % name)
    pi = []
    for (a, b, mn, op) in body:
        if mn == 'push':
            m = re.match(r'^0x([0-9a-fA-F]+)$', op.strip())
            if m:
                v = int(m.group(1), 16)
                if v >= 0x800000:
                    pi.append((a, v, op))
    push_imms[name] = pi
    if pi:
        for (a, v, op) in pi:
            emit('  push_immediate addr=%s value=%s operand=%s' % (hexs(a), hexs(v), repr(op)))
    else:
        emit('  push_immediate: none at or above 0x800000')

    sh = []
    for (a, b, mn, op) in body:
        for tok in re.findall(r'0x[0-9a-fA-F]{6,8}', op):
            v = int(tok, 16)
            if 0x400000 <= v <= 0x1000000 and v in named and v not in VTABLES:
                sh.append((a, v, tok, named[v]))
    sym_hits[name] = sh
    if sh:
        for (a, v, tok, names) in sh:
            emit('  named_symbol addr=%s value=%s token=%s names=%s'
                 % (hexs(a), hexs(v), tok, names))
    else:
        emit('  named_symbol_non_vtable: none')

    wa = []
    for (a, b, mn, op) in body:
        for tok in re.findall(r'0x[0-9a-fA-F]{6,8}', op):
            v = int(tok, 16)
            if v in VTABLES:
                wa.append((a, v, tok))
    write_anchors[name] = wa
    emit('  write_anchors (excluded from anchor counting): %s'
         % (', '.join('%s@%s' % (hexs(v), hexs(a)) for a, v, tok in wa) or 'none'))

    emit('--- SECTION 4 BODY %s STACK OFFSETS AND IMMEDIATE STORES ---' % name)
    so = set()
    for (a, b, mn, op) in body:
        if mn in ('lea', 'mov', 'add', 'sub'):
            for off in re.findall(r'\[(?:esp|ebp)\s*\+\s*(0x[0-9a-fA-F]+|\d+)\]', op):
                ov = int(off, 16) if off.startswith('0x') else int(off, 10)
                so.add(ov)
    stack_offs[name] = so
    emit('  distinct_stack_offsets_esp_ebp: %s'
         % (','.join(hexs(v) for v in sorted(so)) or 'none'))

    ist = []
    for (a, b, mn, op) in body:
        if mn == 'mov':
            m = re.search(r'\[([a-z]{3})(?:\s*\+\s*(0x[0-9a-fA-F]+|\d+))?\]\s*,\s*(0x[0-9a-fA-F]+|\d+)\s*$', op)
            if m:
                reg = m.group(1)
                off = m.group(2) or '0x0'
                imm = m.group(3)
                iv = int(imm, 16) if imm.startswith('0x') else int(imm, 10)
                ist.append((a, reg, off, iv))
    imm_stores[name] = ist
    if ist:
        for (a, reg, off, iv) in ist:
            emit('  immediate_store addr=%s base=%s offset=%s imm=%s'
                 % (hexs(a), reg, off, hexs(iv)))
    else:
        emit('  immediate_store: none')

    anc = set()
    for _a, v, _op in pi:
        anc.add(('push_immediate', v))
    for _a, v, _tok, _names in sh:
        anc.add(('named_symbol', v))
    for off in so:
        anc.add(('stack_offset', off))
    anchors[name] = anc
    emit('  non_vtable_anchor_set: %s'
         % (','.join('%s:%s' % (k, hexs(v)) for k, v in sorted(anc, key=lambda x: (x[0], x[1]))) or 'none'))
    emit('')

# ---------------------------------------------------------------- pairwise symmetric differences
emit('=== SECTION 2b PAIRWISE CALLEE SYMMETRIC DIFFERENCES ===')
names = [b[0] for b in BODIES]
symdiff = {}
for i in range(3):
    for j in range(i + 1, 3):
        ni, nj = names[i], names[j]
        d = callee_sets[ni] ^ callee_sets[nj]
        symdiff[(ni, nj)] = d
        emit('  %s_vs_%s: symmetric_difference_count=%d set=%s'
             % (ni, nj, len(d), ','.join(hexs(t) for t in sorted(d))))
emit('  shared_B_C=%s' % (','.join(hexs(t) for t in sorted(callee_sets['B'] & callee_sets['C'])) or 'none'))
emit('')

# ---------------------------------------------------------------- controls
emit('=== SECTION 5 CONTROLS ===')
ctrl = []


def check(label, cond):
    ctrl.append((label, bool(cond)))
    emit('  %s: %s' % (label, 'PASS' if cond else 'FAIL'))


r = key_rows.get(0x5956cb)
check('positive_A_row_0x5956cb_raw_bytes_start_c706e4d87e00',
      bool(r and r[1].startswith('c706e4d87e00')))
r = key_rows.get(0x5c1024)
check('positive_B_row_0x5c1024_raw_bytes_start_c70658e27e00',
      bool(r and r[1].startswith('c70658e27e00')))
syn_next = 0x500000 + 5
syn_rel = struct.unpack('<i', bytes.fromhex('01000000'))[0]
syn_target = syn_next + syn_rel
check('positive_C_synthetic_E8_0x500000_rel_01000000_target_0x500006',
      syn_target == 0x500006)
emit('  synthetic_C_detail: next=%s rel=%d decoded_target=%s' % (hexs(syn_next), syn_rel, hexs(syn_target)))
check('negative_A_fake_installer_0x5956cd_zero_exact_rows',
      0x5956cd not in key_rows)
fake_hits = []
for name, _lo, _hi, _install, _vt, _cls in BODIES:
    for (a, b, mn, op) in rows[name]:
        if '7ed8e6' in op.lower() or '7ed8e6' in b.lower():
            fake_hits.append((name, a, op))
check('negative_B_fake_vtable_0x7ed8e6_zero_operand_hits_in_three_bodies',
      len(fake_hits) == 0)
if fake_hits:
    for h in fake_hits:
        emit('  unexpected_fake_hit: %s' % (h,))
passes = sum(1 for _l, ok in ctrl if ok)
emit('  controls_total=%d controls_passed=%d controls_failed=%d'
     % (len(ctrl), passes, len(ctrl) - passes))
emit('')

# ---------------------------------------------------------------- verdict
emit('=== SECTION 6 VERDICT ===')
qualifying = []
for i in range(3):
    for j in range(i + 1, 3):
        ni, nj = names[i], names[j]
        if (callee_sets[ni] and callee_sets[nj]
                and len(symdiff[(ni, nj)]) > 0
                and anchors[ni] and anchors[nj]
                and anchors[ni] != anchors[nj]):
            qualifying.append((ni, nj))
if qualifying:
    verdict = 'H1'
else:
    verdict = 'H2'
emit('qualifying_pairs: %s' % (','.join('%s-%s' % p for p in qualifying) or 'none'))
emit('verdict: ' + verdict)
emit('verdict_rule: H1 requires at least two bodies with nonempty callee sets,')
emit('  pairwise symmetric difference greater than zero, and distinct non-vtable')
emit('  string-or-field-offset anchors; otherwise H2.')
emit('key_counts: body_A_calls=%d body_B_calls=%d body_C_calls=%d'
     % (len(call_lists['A']), len(call_lists['B']), len(call_lists['C'])))
emit('key_counts: body_A_pushimm=%d body_B_pushimm=%d body_C_pushimm=%d'
     % (len(push_imms['A']), len(push_imms['B']), len(push_imms['C'])))
emit('key_counts: body_A_stackoffs=%d body_B_stackoffs=%d body_C_stackoffs=%d'
     % (len(stack_offs['A']), len(stack_offs['B']), len(stack_offs['C'])))
emit('key_counts: body_A_named_non_vtable=%d body_B_named_non_vtable=%d body_C_named_non_vtable=%d'
     % (len(sym_hits['A']), len(sym_hits['B']), len(sym_hits['C'])))
emit('scope_limits: no runtime values, no dynamic construction claims, no class identity')
emit('  beyond the named vtable anchors, no claim that indirect dispatch proves a direct call.')
emit('')

# ---------------------------------------------------------------- integrity of report itself
emit('=== SECTION 7 REPORT INTEGRITY ===')
text_so_far = '\n'.join(L) + '\n'
cr_count = text_so_far.count('\r')
bt_count = text_so_far.count('`')
emit('report_cr_count: %d' % cr_count)
emit('report_backtick_count: %d' % bt_count)
emit('report_sha256_is_self_referential: false (counts computed before final line)')
emit('end_of_report')

report_text = '\n'.join(L) + '\n'
assert '\r' not in report_text
assert '`' not in report_text
with open(REPORT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(report_text)

summary_lines = [
    'R323L CARD B SUMMARY',
    'task_id: r323l_b',
    'verdict: ' + verdict,
    'controls: %d/%d PASS' % (passes, len(ctrl)),
    'body A 0x595674-0x59570b install 0x5956cb vtable 0x7ed8e4: %d rows, %d calls, %d push-imms >=0x800000, stack offsets %s'
    % (len(rows['A']), len(call_lists['A']), len(push_imms['A']),
       ','.join(hexs(v) for v in sorted(stack_offs['A'])) or 'none'),
    'body B 0x5c1004-0x5c102d install 0x5c1024 vtable 0x7ee258: %d rows, %d calls, %d push-imms >=0x800000, stack offsets %s'
    % (len(rows['B']), len(call_lists['B']), len(push_imms['B']),
       ','.join(hexs(v) for v in sorted(stack_offs['B'])) or 'none'),
    'body C 0x5c1030-0x5c1087 install 0x5c1067 vtable 0x7ee258: %d rows, %d calls, %d push-imms >=0x800000, stack offsets %s'
    % (len(rows['C']), len(call_lists['C']), len(push_imms['C']),
       ','.join(hexs(v) for v in sorted(stack_offs['C'])) or 'none'),
    'qualifying_pairs: ' + (','.join('%s-%s' % p for p in qualifying) or 'none'),
    'tsv_sha256: ' + h_tsv,
    'pe_sha256: ' + h_pe,
    'symbols_sha256: ' + h_sym,
    'script_sha256: ' + h_script,
    'report_cr_count: 0',
    'report_backtick_count: 0',
    'No runtime claims; no class identity beyond the two named vtable anchors.',
]
summary_text = '\n'.join(summary_lines) + '\n'
assert '\r' not in summary_text and '`' not in summary_text
with open(SUMMARY, 'w', encoding='utf-8', newline='\n') as f:
    f.write(summary_text)

print('WROTE', REPORT)
print('WROTE', SUMMARY)
print('VERDICT', verdict)
print('CONTROLS', passes, '/', len(ctrl))
print('ROWS', tsv_rows, 'HASH_MATCH', h_tsv == EXPECTED['tsv'] and h_pe == EXPECTED['pe'] and h_sym == EXPECTED['sym'])
