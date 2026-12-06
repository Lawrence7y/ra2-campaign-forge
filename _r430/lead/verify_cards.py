#!/usr/bin/env python3
"""R430 main-session rule-D independent recomputation of cards A and B.
Reads EXE + evidence files, re-derives every key number from raw bytes.
Single-shot with positive/negative controls. No dependency on subagent code."""
import os, re, hashlib, json, sys
BASE = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, os.path.join(BASE, '_r430/lead'))
import primitives as P
O = os.path.join(BASE, '_r430/lead')
import capstone
results = []
def chk(name, actual, expected):
    ok = actual == expected
    results.append((name, ok, actual, expected))
    print(('PASS' if ok else 'FAIL'), name, 'actual=%r expected=%r' % (actual, expected))
    return ok
# --- Card A: four write sites, real anchors and deltas ---
card_va = [0x431a87, 0x431b78, 0x431b89, 0x432614]
expected_real = [0x431a8a, 0x431b78, 0x431b89, 0x432619]
expected_dst = ['esi', 'eax', 'esi', 'esi']
expected_pref = ['c706', 'c700', 'c706', 'c706']
for i, (cv, rv, dst, pref) in enumerate(zip(card_va, expected_real, expected_dst, expected_pref)):
    # search a +-8 byte neighborhood for the exact opcode followed by 2c3a7e00
    found = []
    for delta in range(-8, 9):
        a = cv + delta
        b = P.data[P.va2off(a):P.va2off(a)+6]
        if b.hex() == pref + '2c3a7e00': found.append(a)
    chk('A site %d unique real anchor' % i, found, [rv])
    b = P.data[P.va2off(rv):P.va2off(rv)+6]
    chk('A site %d opcode/dst' % i, (b[:2].hex(), {0x06:'esi',0x00:'eax'}.get(b[1])), (pref, dst))
# Card A claims zero deterministic defs in truncated windows.
evA = open(os.path.join(BASE, '_r430/S430-R430-A/EVIDENCE.md'), 'rb').read().decode('utf-8', 'replace')
chk('A evidence H3=4 statement', 'EARLIEST_DETERMINISTIC = NONE' in evA, True)
chk('A evidence all four sites', sum(evA.count('SITE 0x%x' % a) for a in expected_real), 4)
# --- Card B: six write sites and 15 raw hits ---
b_va = [0x47aaee, 0x47ac98, 0x47acf6, 0x47ad79, 0x47aded, 0x47adf6]
b_pref = ['c70510e4890000000000', '893510e48900', '893510e48900', '893510e48900', '893d10e48900', 'c70510e4890000000000']
for a, pref in zip(b_va, b_pref):
    b = P.data[P.va2off(a):P.va2off(a)+len(bytes.fromhex(pref))]
    chk('B site %08x bytes' % a, b.hex(), pref)
hits = P.find_le4(0x89e410)
chk('B 0x89e410 raw hits in .text', len(hits), 15)
chk('B write hits subset of raw hits', sum(1 for a in b_va if any(v == a+2 for v, _ in hits)), 6)
# Direct writes are c705 (imm0) or 8935/893d (reg): count distinct opcode starts near each imm VA.
evB = open(os.path.join(BASE, '_r430/S430-R430-B/EVIDENCE.md'), 'rb').read().decode('utf-8', 'replace')
for a in b_va:
    chk('B evidence site %08x present' % a, ('写站点 0x%x' % a) in evB, True)
# --- Controls ---
# Positive: 0x47aa3c is c70668167e00
chk('CTRL positive 0x47aa3c', P.data[P.va2off(0x47aa3c):P.va2off(0x47aa3c)+6].hex(), 'c70668167e00')
# Negative: wrong anchor 0x47aa3d not equal
chk('CTRL negative 0x47aa3d', P.data[P.va2off(0x47aa3d):P.va2off(0x47aa3d)+6].hex() == 'c70668167e00', False)
# Negative: card A wrong anchor 0x431a87 not equal to c7062c3a7e00 (delta found)
chk('CTRL negative A 0x431a87', P.data[P.va2off(0x431a87):P.va2off(0x431a87)+6].hex() == 'c7062c3a7e00', False)
# Wrong-ImageBase control: VA as raw offset must NOT match B sites
chk('CTRL wrong mapping B', all(P.data[a:a+6].hex() != pref for a, pref in zip(b_va, b_pref)), True)
# --- Audit (task 2421) rule-D independent recheck: mov dst,ecx definitions ---
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
for va, want in [(0x431a32, 'mov esi, ecx'), (0x431b20, 'mov eax, ecx'),
                 (0x431b82, 'mov esi, ecx'), (0x432612, 'mov esi, ecx')]:
    ins = list(md.disasm(P.data[P.va2off(va):P.va2off(va)+8], va))[0]
    chk('A audit mov def %08x' % va, (ins.mnemonic + ' ' + ins.op_str), want)
e8 = P.e8_targets()
chk('A audit E8 0x431b80 count', len(e8.get(0x431b80, [])), 251)
chk('A audit E8 0x431b7f count', len(e8.get(0x431b7f, [])), 0)
print('SUMMARY %d checks, %d PASS, %d FAIL' % (len(results), sum(1 for _, ok, _, _ in results if ok), sum(1 for _, ok, _, _ in results if not ok)))
json.dump([{'name': n, 'ok': ok, 'actual': a, 'expected': e} for n, ok, a, e in results], open(os.path.join(O, 'verify_cards.json'), 'w'), indent=1)
assert all(ok for _, ok, _, _ in results)
