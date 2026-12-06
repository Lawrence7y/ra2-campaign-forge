#!/usr/bin/env python3
"""R256-A1: reproduce the C3 'decimal displacement' parser trap and the m2/m8 gap.
Read-only. Run from repo root: python3 _r256_r17/a1/a1_decimal_trap.py
"""
import json, re, collections

m7 = json.load(open('_r255_r17/m7.json'))
m8 = json.load(open('_r256_r17/m8_sites.json'))
m2 = json.load(open('_r256_r17/m2_stores.json'))
m5 = json.load(open('_r256_r17/m5_viol.json'))
vo = {e['V']: e['voff'] for e in m7}
nz = [e for e in m7 if e['voff'] != 0]
per = collections.defaultdict(set)
for r in m8:
    per[r['imm']].add(r['disp'])

print('== trap A: capstone renders disp<10 in decimal ==')
print('   m8 records with 1<=disp<10 :', sum(1 for r in m8 if 1 <= r['disp'] < 10))
print('   m2 records with decimal token:', sum(1 for a, s, i in m2 if re.fullmatch(r'\w+ [+-] \d+', s)))
print('   m2 records with hex token    :', sum(1 for a, s, i in m2 if re.fullmatch(r'\w+ [+-] 0x[0-9a-f]+', s)))

print('== trap A consequence: drop 1<=disp<10 (== 0x-prefix-only parser) ==')
blind = collections.defaultdict(set)
for r in m8:
    if not (1 <= r['disp'] < 10):
        blind[r['imm']].add(r['disp'])
flagged = {e['V'] for e in nz if blind.get(e['V']) and e['voff'] not in blind[e['V']]}
denom = sum(1 for e in nz if blind.get(e['V']))
viol = {int(x, 16) for x in m5['viol']}
print('   surviving-site denominator:', denom)
print('   flagged as violators      :', len(flagged), '=%.1f%%' % (100 * len(flagged) / denom))
print('   == m5_viol.json viol set  :', flagged == viol)

print('== trap B: absolute-address form and negative displacement (m2 vs m8) ==')
s8 = {r['a'] for r in m8}
odd = [(a, s, i) for a, s, i in m2 if a not in s8]
abscnt = sum(1 for a, s, i in odd if re.fullmatch(r'0x[0-9a-f]+', s))
negcnt = sum(1 for a, s, i in odd if re.search(r'- \d+$', s))
print('   m2-only records:', len(odd), '= absolute-address', abscnt, '+ negative-disp', negcnt)
print('   m8-only records:', len(s8 - {a for a, _, _ in m2}),
      '= mov [mem],reg (register source):',
      sum(1 for r in m8 if r['a'] not in {a for a, _, _ in m2} and r['src'].startswith('reg:')))
nos = {e['V'] for e in m7 if e['voff'] == 0 and not per.get(e['V'])}
absrec = [(a, s, i) for a, s, i in odd if re.fullmatch(r'0x[0-9a-f]+', s)]
print('   no-site zero-voff tables covered by absolute-address stores:',
      len({i for a, s, i in absrec} & nos), '/', len(nos))
z = [e for e in m7 if e['voff'] == 0]
hit0 = sum(1 for e in z if 0 in per.get(e['V'], []))
hit0abs = sum(1 for e in z if 0 in per.get(e['V'], []) or e['V'] in {i for a, s, i in absrec})
print('   C6 literal-only: %d/%d = %.2f%%' % (hit0, len(z), 100 * hit0 / len(z)))
print('   C6 +absolute-as-disp0: %d/%d = %.2f%%' % (hit0abs, len(z), 100 * hit0abs / len(z)))

print('== trap C: backtracking from an arbitrary offset mis-aligns the stream ==')
print('   (documented: 0x7e4ed0 / 0x7f6b14 / 0x7f739c lea lookups fail when started at store-0x200)')
