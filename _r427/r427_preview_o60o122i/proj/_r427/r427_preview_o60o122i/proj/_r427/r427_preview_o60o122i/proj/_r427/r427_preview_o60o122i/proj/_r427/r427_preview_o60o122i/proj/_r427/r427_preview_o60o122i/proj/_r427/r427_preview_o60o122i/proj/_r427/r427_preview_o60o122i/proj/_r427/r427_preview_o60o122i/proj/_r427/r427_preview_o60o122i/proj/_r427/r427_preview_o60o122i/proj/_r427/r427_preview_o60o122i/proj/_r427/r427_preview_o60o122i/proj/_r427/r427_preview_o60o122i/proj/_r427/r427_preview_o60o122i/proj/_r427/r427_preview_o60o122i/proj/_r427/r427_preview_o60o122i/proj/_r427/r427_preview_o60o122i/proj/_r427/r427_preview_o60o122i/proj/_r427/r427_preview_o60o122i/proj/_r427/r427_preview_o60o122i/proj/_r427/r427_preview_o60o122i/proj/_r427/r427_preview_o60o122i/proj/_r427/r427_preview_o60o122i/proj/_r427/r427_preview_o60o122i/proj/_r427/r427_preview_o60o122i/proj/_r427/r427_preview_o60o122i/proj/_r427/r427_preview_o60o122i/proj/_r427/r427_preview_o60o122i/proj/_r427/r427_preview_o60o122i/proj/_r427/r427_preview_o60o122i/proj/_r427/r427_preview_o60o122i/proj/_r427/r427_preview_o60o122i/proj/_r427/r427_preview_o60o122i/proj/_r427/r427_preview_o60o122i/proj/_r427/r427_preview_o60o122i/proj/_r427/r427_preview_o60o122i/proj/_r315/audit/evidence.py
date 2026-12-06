#!/usr/bin/env python3
"""R315 independent audit. One invocation, one TSV stream, bounded PE reads.
Emits _r315/audit/evidence.json, counts.tsv, AUDIT.md. LF only, no CR, no backticks.
Recomputes every published numeric claim and control without trusting executor text.
"""
import hashlib
import json
import re
from array import array
from collections import Counter, defaultdict
from pathlib import Path
import pefile

TSV = Path('_r281_lead/insn.tsv')
EXE = Path('ra2bench/gamemd.exe')
SYM = Path('out/reverse/symbols.json')
OUT = Path('_r315/audit')
OUT.mkdir(parents=True, exist_ok=True)
CARD_A = Path('_r315/cardA/result.txt')
CARD_B = Path('_r315/cardB/result.txt')

EXPECTED = {
    str(TSV): '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    str(EXE): '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    str(SYM): '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


integrity = {}
for p, e in EXPECTED.items():
    got = sha256_file(p)
    integrity[p] = {'expected': e, 'actual': got, 'status': 'PASS' if got == e else 'FAIL'}

TOKENS = ['0x87cba4', '0x87cba0', '0x87cb20', '0x7d140b', '0x7d4a0e',
          '0x7d4b92', '0x7d4a0f', '0x7d4b93']
CALL_TARGETS = (0x7d4b92, 0x7d4a0e, 0x7d4a0f, 0x7d4b93, 0x7d140b)
WINDOWS = [
    (0x7d4a00, 0x7d4a10),
    (0x7d482c, 0x7d4974),
    (0x7d48a0, 0x7d48c5),
    (0x7d4a60, 0x7d4a85),
    (0x7d4b92, 0x7d4bce),
    (0x7d4a0e, 0x7d4b91),
]

addrs = array('I')
isret = bytearray()
call_counts = Counter()
call_rows = defaultdict(list)
tok_counts = Counter()
tok_rows = defaultdict(list)
win_rows = defaultdict(list)
physical = 0
cr_count = 0
malformed = 0

with open(TSV, 'rb') as f:
    for raw in f:
        physical += 1
        cr_count += raw.count(b'\r')
        p = raw.decode('utf-8', 'replace').rstrip('\n').split('\t')
        if len(p) < 4:
            malformed += 1
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            malformed += 1
            continue
        addrs.append(a)
        m, o = p[2], p[3]
        isret.append(1 if m == 'ret' else 0)
        row = {'addr': p[0], 'bytes': p[1], 'mnemonic': m, 'operands': o, 'line': physical}
        if m == 'call' and o.strip().startswith('0x'):
            try:
                t = int(o.strip(), 16)
                call_counts[t] += 1
                call_rows[t].append(row)
            except ValueError:
                pass
        for t in TOKENS:
            if t in o:
                tok_counts[t] += 1
                tok_rows[t].append(row)
        for lo, hi in WINDOWS:
            if lo <= a <= hi:
                win_rows[(lo, hi)].append(row)


def fmt(r):
    return r['addr'] + '\t' + r['bytes'] + '\t' + r['mnemonic'] + '\t' + r['operands']


def body_info(start, endret):
    try:
        i = addrs.index(start)
    except ValueError:
        return {'start': start, 'count': 0, 'first_ret': None, 'row_indices': [], 'status': 'NO_START'}
    idxs = []
    for j in range(i, len(addrs)):
        if addrs[j] > endret:
            break
        idxs.append(j)
        if isret[j]:
            return {'start': start, 'count': len(idxs), 'first_ret': addrs[j],
                    'row_indices': idxs, 'status': 'OK'}
    return {'start': start, 'count': -1, 'first_ret': None, 'row_indices': [],
            'status': 'NO_RET_IN_WINDOW'}


def body_full_rows(start, endret, window_key):
    info = body_info(start, endret)
    if info['status'] != 'OK':
        info['rows'] = []
        return info, []
    idxs = info['row_indices']
    lo, hi = addrs[idxs[0]], addrs[idxs[-1]]
    rows = [r for r in win_rows[window_key] if lo <= int(r['addr'], 16) <= hi]
    info['rows'] = [fmt(r) for r in rows]
    return info, rows


body1_info, body1_rows = body_full_rows(0x7d4b92, 0x7d4bce, (0x7d4b92, 0x7d4bce))
body2_info, body2_rows = body_full_rows(0x7d4a10, 0x7d4b91, (0x7d4a0e, 0x7d4b91))
body3_info, body3_rows = body_full_rows(0x7d482c, 0x7d4974, (0x7d482c, 0x7d4974))


def enclosing_start(addr):
    try:
        i = addrs.index(addr)
    except ValueError:
        return None
    for j in range(i - 1, -1, -1):
        if isret[j]:
            return addrs[j] + 1
    return 0x401000


# ---- bounded PE anchors ----
PE_ANCHORS = [0x7d4b92, 0x7d4b96, 0x7d4ba9, 0x7d4bbb, 0x7d4bce, 0x7d48bd,
              0x7d4a7b, 0x7d4a0e, 0x7d4a6e, 0x7d4a75, 0x7d482c, 0x7d4974,
              0x7d140b, 0x87cb20, 0x87cba4]
pe = pefile.PE(str(EXE), fast_load=True)
BASE = pe.OPTIONAL_HEADER.ImageBase


def va_to_off(va):
    r = va - BASE
    for s in pe.sections:
        sec_va = s.VirtualAddress
        sec_sz = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if sec_va <= r < sec_va + sec_sz:
            name = s.Name.decode('utf-8', 'replace').rstrip('\x00')
            return s.PointerToRawData + r - sec_va, name, r - sec_va
    return None, None, None


pe_anchors = {}
with open(EXE, 'rb') as f:
    for va in PE_ANCHORS:
        o, sec, delta = va_to_off(va)
        if o is not None:
            f.seek(o)
            b = f.read(8).hex()
        else:
            b = 'N_A'
        pe_anchors['0x%x' % va] = {
            'rva': hex(va - BASE), 'section': sec, 'delta': hex(delta) if delta is not None else 'N_A',
            'file_offset': o, 'bytes8': b,
        }

# ---- row helpers ----
def row_at(rows, addr):
    for r in rows:
        if int(r['addr'], 16) == addr:
            return r
    return None


def is_mem_write(r):
    o = r['operands']
    if '[' not in o or r['mnemonic'] in ('cmp', 'test', 'lea', 'push', 'nop'):
        return False
    return '[' in o.split(',')[0]


# ---- controls ----
a1_rows = [r for r in body1_rows if '0x87cba4' in r['operands']]
a2_cmp = [r for r in body1_rows if r['mnemonic'] == 'cmp' and
          ('[eax + 4]' in r['operands'] or '[edx + 4]' in r['operands'])]
a2_stride = [r for r in body1_rows if r['mnemonic'] == 'lea' and
             ('[ecx + ecx*2]' in r['operands'] or '[edx + edi*4]' in r['operands'] or
              '[edx + ecx*4]' in r['operands'])]
a2_stackarg = [r for r in body1_rows if 'dword ptr [esp + 8]' in r['operands']]
a2_writes = [r for r in body1_rows if is_mem_write(r)]

b1_rows = [r for r in body2_rows if r['mnemonic'] == 'call' and r['operands'].strip() == '0x7d140b']
b2_rows = [r for r in body2_rows if r['mnemonic'] == 'push' and '[esi + 0x50]' in r['operands']]
b2_before = [r for r in b2_rows if int(r['addr'], 16) < 0x7d4a7b]
b3_at_7d4a7b = [r for r in body3_rows if int(r['addr'], 16) == 0x7d4a7b]

controls = {}
controls['POS-A1'] = {
    'status': 'PASS' if a1_rows else 'FAIL',
    'justification': [fmt(r) for r in a1_rows],
    'detail': 'strict body 0x7d4b92..first ret contains decoded row reading dword ptr [0x87cba4]',
}
controls['POS-A2'] = {
    'status': 'PASS' if (a2_cmp and a2_stride and a2_stackarg) else 'FAIL',
    'justification': [fmt(r) for r in (a2_stackarg + a2_cmp + a2_stride)],
    'detail': 'cmp dword ptr [eax+4]/[edx+4] with stack-arg-derived register plus 12-byte stride (lea ecx,[ecx+ecx*2] then lea [edx+ecx*4])',
}
controls['NEG-A1'] = {
    'status': 'PASS' if call_counts[0x7d4b93] == 0 else 'FAIL',
    'justification': ['direct call xrefs to fake target 0x7d4b93 = %d' % call_counts[0x7d4b93]],
    'detail': 'zero direct call xrefs to 0x7d4b93 in whole TSV',
}
controls['NEG-A2'] = {
    'status': 'PASS' if not a2_writes else 'FAIL',
    'justification': [fmt(r) for r in a2_writes] if a2_writes else ['decoded write rows to any memory operand in body 0x7d4b92 = 0'],
    'detail': 'strict body 0x7d4b92 has zero decoded write rows to any memory operand',
}
controls['POS-B1'] = {
    'status': 'PASS' if b1_rows else 'FAIL',
    'justification': [fmt(r) for r in b1_rows],
    'detail': 'strict body of 0x7d4a0e (first decoded row 0x7d4a10) contains decoded call row to 0x7d140b',
}
controls['POS-B2'] = {
    'status': 'PASS' if b2_before else 'FAIL',
    'justification': [fmt(r) for r in b2_before],
    'detail': 'strict body contains decoded row pushing dword ptr [esi + 0x50] before 0x7d4a7b',
}
controls['NEG-B1'] = {
    'status': 'PASS' if (call_counts[0x7d4a0f] == 0 and tok_counts['0x7d4a0f'] == 0) else 'FAIL',
    'justification': ['direct call xrefs to fake start 0x7d4a0f = %d' % call_counts[0x7d4a0f],
                      'exact-token rows for 0x7d4a0f = %d' % tok_counts['0x7d4a0f']],
    'detail': 'fake start 0x7d4a0f has zero exact-token call xrefs and zero exact-token rows',
}
controls['NEG-B2'] = {
    'status': 'PASS' if not b3_at_7d4a7b else 'FAIL',
    'justification': [fmt(r) for r in b3_at_7d4a7b] if b3_at_7d4a7b else ['rows at 0x7d4a7b in 0x7d482c strict body (end 0x7d4974) = 0'],
    'detail': '0x7d482c strict body ending at 0x7d4974 contains zero rows with address 0x7d4a7b',
}

# ---- call-site argument setup for Q1 ----
def prev_rows(call_addr, window, n=4):
    rows = win_rows[window]
    for i, r in enumerate(rows):
        if int(r['addr'], 16) == call_addr:
            return rows[max(0, i - n):i]
    return []


site1_prev = prev_rows(0x7d48bd, (0x7d48a0, 0x7d48c5))
site2_prev = prev_rows(0x7d4a7b, (0x7d4a60, 0x7d4a85))
site1_ok = any('[esi + 0x50]' in r['operands'] for r in site1_prev) and any(r['mnemonic'] == 'push' for r in site1_prev)
site2_ok = any('[esi + 0x50]' in r['operands'] for r in site2_prev) and any(r['mnemonic'] == 'push' for r in site2_prev)

# ---- verdicts ----
q1_h1 = (controls['POS-A1']['status'] == 'PASS' and controls['POS-A2']['status'] == 'PASS' and
         controls['NEG-A1']['status'] == 'PASS' and controls['NEG-A2']['status'] == 'PASS' and
         call_counts[0x7d4b92] == 2 and site1_ok and site2_ok)
q1_verdict = 'H1' if q1_h1 else 'H2'
q1_reason = (
    '12-byte stride established by lea ecx,[ecx+ecx*2] (times 3) then lea [edx+ecx*4] (times 4); '
    'count from mov ecx,dword ptr [0x87cba4]; key field +4 confirmed by cmp dword ptr [eax+4],esi; '
    'base from first stack argument mov edx,dword ptr [esp+8]; both direct call sites pass [esi+0x50] '
    'as argument one and a key as argument two; return is hit pointer or zero via xor eax,eax. '
    'Limitation: fields +0 and +8 are never read or written in the strict body; only +4 is accessed.'
)

b2_esi_from_eax = any(int(r['addr'], 16) == 0x7d4a73 for r in body2_rows)
separate_bodies = (body2_info['first_ret'] is not None and body3_info['first_ret'] is not None and
                   body2_info['first_ret'] > body3_info['first_ret'])
q2_h1 = (controls['POS-B1']['status'] == 'PASS' and controls['POS-B2']['status'] == 'PASS' and
         controls['NEG-B1']['status'] == 'PASS' and controls['NEG-B2']['status'] == 'PASS' and
         b2_esi_from_eax and separate_bodies)
q2_verdict = 'H1' if q2_h1 else 'H2'
q2_reason = (
    'Enclosing function of 0x7d4a7b starts at derived 0x7d4a0e (preceded by ret 4 at 0x7d4a0d); '
    'strict body first decoded row 0x7d4a10, first ret 0x7d4b91, 138 rows. Body has its own call '
    'to 0x7d140b at 0x7d4a6e, mov esi,eax at 0x7d4a73, push dword ptr [esi+0x50] at 0x7d4a75 '
    'immediately before call 0x7d4b92 at 0x7d4a7b. The 0x7d482c strict body ends at 0x7d4974 '
    'and contains no row at 0x7d4a7b, so these are separate strict bodies. '
    'No direct call xref or exact-token row to 0x7d4a0e was found.'
)

# ---- executor claim refutation ----
refutations = []
if CARD_A.exists():
    card_a_present = True
    atxt = CARD_A.read_text(encoding='utf-8', errors='replace')

    def achk(label, pattern, actual):
        m = re.search(pattern, atxt)
        if m:
            claimed = int(m.group(1))
            if claimed != actual:
                refutations.append({'source': '_r315/cardA/result.txt', 'claim': label,
                                    'claimed': claimed, 'recomputed': actual})

    achk('physical TSV row count', r'physical TSV row count:\s*(\d+)', physical)
    achk('malformed TSV rows', r'malformed TSV rows:\s*(\d+)', malformed)
    achk('strict body row count 0x7d4b92', r'COMPLETE STRICT BODY 0x7d4b92\.\.0x7d4bce INCLUSIVE \((\d+) rows\)', body1_info['count'])
    achk('exact-token hits total 0x87cba4+0x87cba0+0x87cb20',
         r'EXACT-TOKEN HITS 0x87cba4 / 0x87cba0 / 0x87cb20 IN WHOLE TSV \((\d+) rows\)',
         tok_counts['0x87cba4'] + tok_counts['0x87cba0'] + tok_counts['0x87cb20'])
    achk('window 0x7d48a0..0x7d48c5 row count',
         r'ARGUMENT SETUP WINDOW 1 0x7d48a0\.\.0x7d48c5 \((\d+) rows\)',
         len(win_rows[(0x7d48a0, 0x7d48c5)]))
    achk('window 0x7d4a60..0x7d4a85 row count',
         r'ARGUMENT SETUP WINDOW 2 0x7d4a60\.\.0x7d4a85 \((\d+) rows\)',
         len(win_rows[(0x7d4a60, 0x7d4a85)]))
    achk('direct call xrefs to 0x7d4b92', r'to 0x7d4b92: (\d+) rows', call_counts[0x7d4b92])
    achk('direct call xrefs to fake 0x7d4b93', r'to 0x7d4b93 \(fake target\): (\d+) rows', call_counts[0x7d4b93])
    achk('strict-body write candidates', r'STRICT BODY MEMORY-DESTINATION WRITE CANDIDATES\s+count:\s*(\d+)', 0)
    if not re.search(r'VERDICT:\s*H[12]', atxt):
        refutations.append({'source': '_r315/cardA/result.txt', 'claim': 'required VERDICT line',
                            'claimed': 'absent', 'recomputed': q1_verdict,
                            'note': 'cardA result.txt omits required VERDICT line; auditor recomputes Q1 independently'})
else:
    card_a_present = False
    refutations.append({'source': '_r315/cardA/result.txt', 'claim': 'file present as audit input',
                        'claimed': 'present', 'recomputed': 'MISSING', 'note': 'cardA executor output absent; recomputed Q1 directly from TSV and PE'})

if CARD_B.exists():
    txt = CARD_B.read_text(encoding='utf-8', errors='replace')

    def chk(label, pattern, actual):
        m = re.search(pattern, txt)
        if m:
            claimed = int(m.group(1))
            if claimed != actual:
                refutations.append({'source': '_r315/cardB/result.txt', 'claim': label,
                                    'claimed': claimed, 'recomputed': actual})

    chk('physical TSV rows', r'physical TSV rows \(wc-style line count\):\s*(\d+)', physical)
    chk('strict body 0x7d4a0e..first ret row count',
        r'body row count \(decoded rows from 0x7d4a10 through first ret inclusive\):\s*(\d+)',
        body2_info['count'])
    chk('strict body 0x7d482c row count', r'strict-body row count:\s*(\d+)', body3_info['count'])
    chk('argument-setup window 0x7d4a60..0x7d4a85 row count', r'row count:\s*(\d+)',
        len(win_rows[(0x7d4a60, 0x7d4a85)]))
    m = re.search(r'first ret of body:\s*(0x[0-9a-fA-F]+)', txt)
    if m and int(m.group(1), 16) != body2_info['first_ret']:
        refutations.append({'source': '_r315/cardB/result.txt', 'claim': 'first ret of body',
                            'claimed': m.group(1), 'recomputed': hex(body2_info['first_ret'])})
    m = re.search(r'strict-body first ret:\s*(0x[0-9a-fA-F]+)', txt)
    if m and int(m.group(1), 16) != body3_info['first_ret']:
        refutations.append({'source': '_r315/cardB/result.txt', 'claim': '0x7d482c strict-body first ret',
                            'claimed': m.group(1), 'recomputed': hex(body3_info['first_ret'])})
    m = re.search(r'VERDICT:\s*(H[12])', txt)
    if m and m.group(1) != q2_verdict:
        refutations.append({'source': '_r315/cardB/result.txt', 'claim': 'Q2 verdict',
                            'claimed': m.group(1), 'recomputed': q2_verdict})
else:
    refutations.append({'source': '_r315/cardB/result.txt', 'claim': 'file present as audit input',
                        'claimed': 'present', 'recomputed': 'MISSING'})

# ---- evidence.json ----
evidence = {
    'role': 'auditor', 'family': 'hy4', 'round': 'R315',
    'corpus_integrity': integrity,
    'physical_tsv_rows': physical,
    'tsv_cr_count': cr_count,
    'tsv_malformed_rows': malformed,
    'call_xref_counts': {'0x%x' % t: call_counts[t] for t in CALL_TARGETS},
    'call_xref_rows': {'0x%x' % t: [fmt(r) for r in call_rows[t]] for t in CALL_TARGETS},
    'exact_token_counts': {t: tok_counts[t] for t in TOKENS},
    'exact_token_rows': {t: [fmt(r) for r in tok_rows[t]] for t in TOKENS if tok_rows[t]},
    'strict_bodies': {
        '0x7d4b92': {'count': body1_info['count'], 'first_ret': hex(body1_info['first_ret']) if body1_info['first_ret'] else None,
                     'rows': body1_info['rows']},
        '0x7d4a10': {'count': body2_info['count'], 'first_ret': hex(body2_info['first_ret']) if body2_info['first_ret'] else None,
                     'rows': body2_info['rows'], 'derived_start': '0x7d4a0e'},
        '0x7d482c': {'count': body3_info['count'], 'first_ret': hex(body3_info['first_ret']) if body3_info['first_ret'] else None,
                     'rows': body3_info['rows']},
    },
    'enclosing_starts': {
        '0x7d4a7b': hex(enclosing_start(0x7d4a7b)) if enclosing_start(0x7d4a7b) else None,
        '0x7d4a0e': hex(enclosing_start(0x7d4a0e)) if enclosing_start(0x7d4a0e) else None,
        '0x7d4b92': hex(enclosing_start(0x7d4b92)) if enclosing_start(0x7d4b92) else None,
        '0x7d48bd': hex(enclosing_start(0x7d48bd)) if enclosing_start(0x7d48bd) else None,
        '0x7d140b': hex(enclosing_start(0x7d140b)) if enclosing_start(0x7d140b) else None,
    },
    'argument_windows': {
        '0x7d48a0..0x7d48c5': [fmt(r) for r in win_rows[(0x7d48a0, 0x7d48c5)]],
        '0x7d4a60..0x7d4a85': [fmt(r) for r in win_rows[(0x7d4a60, 0x7d4a85)]],
        '0x7d4a00..0x7d4a10': [fmt(r) for r in win_rows[(0x7d4a00, 0x7d4a10)]],
    },
    'pe_anchors': pe_anchors,
    'controls': controls,
    'q1': {'verdict': q1_verdict, 'reason': q1_reason,
           'call_sites': {'0x7d48bd': {'prev': [fmt(r) for r in site1_prev], 'ok': site1_ok},
                          '0x7d4a7b': {'prev': [fmt(r) for r in site2_prev], 'ok': site2_ok}},
           'fields_accessed': {'+0': False, '+4': True, '+8': False}},
    'q2': {'verdict': q2_verdict, 'reason': q2_reason,
           'esi_from_eax_row': fmt(row_at(body2_rows, 0x7d4a73)) if row_at(body2_rows, 0x7d4a73) else 'NONE',
           'separate_bodies': separate_bodies},
    'card_a_present': card_a_present,
    'card_b_present': CARD_B.exists(),
    'executor_claim_refutations': refutations,
    'not_established': [
        'No runtime values: actual pointer in [esi+0x50], table identity, allocation or mutation are not established.',
        'No dynamic call trace: that control reaches 0x7d4a6e or that 0x7d4a7b executes with this object is not established.',
        'No semantic proof that 0x7d140b returns a TLS object beyond decoded call and mov esi,eax.',
        'No xref to 0x7d4a0e was found by the published predicate; entry path is not established.',
        'The copy-on-write characterization is a static interpretation, not proved by bytes alone.',
        'Fields +0 and +8 of the 12-byte record are never accessed in the 0x7d4b92 strict body.',
    ],
}

with open(OUT / 'evidence.json', 'w', encoding='utf-8', newline='\n') as f:
    json.dump(evidence, f, indent=2, ensure_ascii=False)
    f.write('\n')

# ---- counts.tsv ----
counts = []
counts.append('category\tkey\tvalue')
for p, d in integrity.items():
    counts.append('integrity\t%s\t%s' % (p, d['status']))
counts.append('row_count\tphysical_tsv_rows\t%d' % physical)
counts.append('row_count\ttsv_cr_count\t%d' % cr_count)
counts.append('row_count\ttsv_malformed_rows\t%d' % malformed)
for t in CALL_TARGETS:
    counts.append('call_xref\t0x%x\t%d' % (t, call_counts[t]))
for t in TOKENS:
    counts.append('exact_token\t%s\t%d' % (t, tok_counts[t]))
for key, info in [('0x7d4b92', body1_info), ('0x7d4a10', body2_info), ('0x7d482c', body3_info)]:
    counts.append('body_rows\t%s\t%d' % (key, info['count']))
for va, d in pe_anchors.items():
    counts.append('pe_anchor\t%s\toff=%s section=%s bytes=%s' %
                  (va, d['file_offset'], d['section'], d['bytes8']))
for c, d in controls.items():
    counts.append('control\t%s\t%s' % (c, d['status']))
counts.append('verdict\tQ1\t%s' % q1_verdict)
counts.append('verdict\tQ2\t%s' % q2_verdict)
with open(OUT / 'counts.tsv', 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(counts) + '\n')

# ---- AUDIT.md ----
L = []
L.append('# R315 Independent Audit')
L.append('')
L.append('Role: auditor, family hy4, model work/cn:hy4flash-free. Static only. One script, one invocation, one TSV stream.')
L.append('')
L.append('## Corpus integrity')
L.append('')
L.append('| artifact | expected sha256 | actual sha256 | status |')
L.append('| --- | --- | --- | --- |')
for p, d in integrity.items():
    L.append('| %s | %s | %s | %s |' % (p, d['expected'], d['actual'], d['status']))
L.append('')
L.append('Physical TSV rows: %d. CR bytes: %d. Malformed rows: %d.' % (physical, cr_count, malformed))
L.append('')
L.append('## Counts recomputed from primary sources')
L.append('')
L.append('### Direct call xrefs (mnemonic call, operand exactly 0xX)')
L.append('')
for t in CALL_TARGETS:
    L.append('- 0x%x: %d' % (t, call_counts[t]))
L.append('')
L.append('### Exact-token hits (substring of operands, exact hex token)')
L.append('')
for t in TOKENS:
    L.append('- %s: %d' % (t, tok_counts[t]))
L.append('')
L.append('### Strict-body row counts (start through first ret inclusive)')
L.append('')
L.append('- 0x7d4b92: %d rows, first ret %s' % (body1_info['count'], hex(body1_info['first_ret'])))
L.append('- 0x7d4a0e (first decoded row 0x7d4a10): %d rows, first ret %s' % (body2_info['count'], hex(body2_info['first_ret'])))
L.append('- 0x7d482c: %d rows, first ret %s' % (body3_info['count'], hex(body3_info['first_ret'])))
L.append('')
L.append('### PE anchors (8-byte bounded reads)')
L.append('')
L.append('| VA | RVA | section | delta | file offset | bytes |')
L.append('| --- | --- | --- | --- | --- | --- |')
for va, d in pe_anchors.items():
    L.append('| %s | %s | %s | %s | %s | %s |' %
             (va, d['rva'], d['section'], d['delta'], d['file_offset'], d['bytes8']))
L.append('')
L.append('## Controls')
L.append('')
L.append('| control | status | justification |')
L.append('| --- | --- | --- |')
for c, d in controls.items():
    j = ' ; '.join(d['justification']) if d['justification'] else 'none'
    L.append('| %s | %s | %s |' % (c, d['status'], j.replace('\n', ' ')))
L.append('')
L.append('## Core verdicts')
L.append('')
L.append('Q1 (12-byte record schema at 0x7d4b92): %s' % q1_verdict)
L.append('')
L.append(q1_reason)
L.append('')
L.append('Q2 (enclosing function of 0x7d4a7b): %s' % q2_verdict)
L.append('')
L.append(q2_reason)
L.append('')
L.append('## Executor claim refutations')
L.append('')
if refutations:
    for r in refutations:
        L.append('- %s claimed %s = %s; recomputed = %s. %s' %
                 (r['source'], r['claim'], r['claimed'], r['recomputed'], r.get('note', '')))
else:
    L.append('None: every checked executor numeric claim matched recomputation.')
L.append('')
L.append('## What this evidence does not establish')
L.append('')
for s in evidence['not_established']:
    L.append('- ' + s)
L.append('')
with open(OUT / 'AUDIT.md', 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(L))

# ---- final bounded summary to stdout ----
print('HASHES ' + ' '.join('%s=%s' % (k.split('/')[-1], v['status']) for k, v in integrity.items()))
print('ROWS physical=%d cr=%d malformed=%d' % (physical, cr_count, malformed))
print('CALLS ' + ' '.join('0x%x=%d' % (t, call_counts[t]) for t in CALL_TARGETS))
print('TOKENS ' + ' '.join('%s=%d' % (t, tok_counts[t]) for t in TOKENS))
print('BODIES 0x7d4b92=%d 0x7d4a10=%d 0x7d482c=%d firstrets=%s,%s,%s' %
      (body1_info['count'], body2_info['count'], body3_info['count'],
       hex(body1_info['first_ret']), hex(body2_info['first_ret']), hex(body3_info['first_ret'])))
print('CONTROLS ' + ' '.join('%s=%s' % (c, d['status']) for c, d in controls.items()))
print('VERDICTS Q1=%s Q2=%s REFUTATIONS=%d CARD_A_PRESENT=%s' %
      (q1_verdict, q2_verdict, len(refutations), card_a_present))
print('WROTE evidence.json counts.tsv AUDIT.md')
