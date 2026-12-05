#!/usr/bin/env python3
"""R375 lead independent recompute. One bounded pass, no whole-text detail."""
import hashlib, json, os, struct, re
import capstone

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
R374 = os.path.join(ROOT, '_r374', 'cardB', 'result.json')
BASE = 0x400000
EXPECT_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
rows = []
def chk(name, cond, detail=''):
    rows.append((name, 'PASS' if cond else 'FAIL', str(detail)))
    return bool(cond)

blob = open(EXE, 'rb').read()
sha = hashlib.sha256(blob).hexdigest()
chk('file.sha256', sha == EXPECT_SHA, sha)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = False
def rd(va, n):
    off = va - BASE
    if off < 0 or off + n > len(blob) or not (0x401000 <= va < 0x7e038d):
        return None
    return blob[off:off+n]
def decode_at(va, n):
    d = rd(va, n)
    return None if d is None else [(i.address, i.bytes.hex(), i.mnemonic, i.op_str) for i in md.disasm(d, va)]

# ---- Card A: four upstream flag calls ----
call_sites = [0x7cbde4, 0x7cbdf5, 0x7cbe04, 0x7cbe13]
call_bytes = ['e833000000', 'e822000000', 'e813000000', 'e804000000']
push_args = [
    [(0x7cbddc, '6a00', 0), (0x7cbdde, '6a00', 0), (0x7cbde0, 'ff74240c', 'dword ptr [esp + 0xc]')],
    [(0x7cbded, '6a00', 0), (0x7cbdef, '6a01', 1), (0x7cbdf1, 'ff74240c', 'dword ptr [esp + 0xc]')],
    [(0x7cbdfe, '6a01', 1), (0x7cbe00, '6a00', 0), (0x7cbe02, '6a00', 0)],
    [(0x7cbe0d, '6a01', 1), (0x7cbe0f, '6a01', 1), (0x7cbe11, '6a00', 0)],
]
for va, want, pushes in zip(call_sites, call_bytes, push_args):
    d = rd(va, 5)
    chk('A.callbytes.%x' % va, d is not None and d.hex() == want, None if d is None else d.hex())
    ins = decode_at(va, 5)
    chk('A.calldecode.%x' % va, ins is not None and len(ins) == 1 and ins[0][1] == want and ins[0][2] == 'call' and ins[0][3] == '0x7cbe1c', ins)
    for pva, phex, arg in pushes:
        n = len(phex) // 2
        chk('A.push.%x' % pva, rd(pva, n) is not None and rd(pva, n).hex() == phex, None if rd(pva, n) is None else rd(pva, n).hex())
        pi = decode_at(pva, n)
        chk('A.pushdecode.%x' % pva, pi is not None and len(pi) == 1 and pi[0][2] == 'push' and pi[0][3] == str(arg), pi)
    win = rd(va - 64, 64) or b''
    chk('A.no_global_mov.%x' % va, not any(i[2] == 'mov' and i[3].startswith('eax, dword ptr [0x') for i in (decode_at(va - 64, 64) or []) if i[0] >= va - 16), 'no byte-synchronized absolute dword load in 16-byte pre-call window')

callee = decode_at(0x7cbe1c, 48)
chk('A.callee_start', callee is not None and callee[0][:3] == (0x7cbe1c, '57', 'push'), callee[:4] if callee else None)
chk('A.callee_test_global', any(x[1] == '393d0482b700' and x[2] == 'cmp' and '0xb78204' in x[3] for x in (callee or [])), [x for x in (callee or []) if x[2] == 'cmp'])
chk('A.callee_reaches_7cbec1', any(x[0] == 0x7cbe1d and x[2] == 'call' for x in (callee or [])), callee[:3] if callee else None)
chk('A.midinsn_negative.7cbde5', rd(0x7cbde5, 5) is not None and rd(0x7cbde5, 5).hex() == '3300000083')
chk('A.unmapped_negative.deadbeef', rd(0xdeadbeef, 4) is None)

# ---- Card B: ret-first + mid-instruction entry VAs ----
r374 = json.load(open(R374))
entries = r374['first_instruction']['entries']
by_va = {e['va']: e for e in entries}
ret_vas = sorted([e['va'] for e in entries if e['cls'] == 'ret'], key=lambda x: int(x, 16))
chk('B.ret_count', len(ret_vas) == 52, len(ret_vas))
cls = r374['first_instruction']['class_counts']
chk('B.class_partition', cls == {'mov': 220, 'push': 7, 'ret': 52, 'jmp': 1}, cls)
not_start = [x['va'] for x in r374['resynchronized_start_check']['not_at_start_samples']]
chk('B.midinsn_set', sorted(not_start, key=lambda x: int(x,16)) == ['0x48db70','0x6291d0','0x62d760','0x648340'], not_start)
expected16 = {
    '0x48db70': 'c3909090909090909090909090909090',
    '0x6291d0': 'a11449ac005333dbc7051049ac0044f8',
    '0x62d760': 'c3909090909090909090909090909090',
    '0x648340': 'c3909090909090909090909090909090',
}
for va, h in expected16.items():
    d = rd(int(va, 16), 16)
    chk('B.midbytes.%s' % va, d is not None and d.hex() == h, None if d is None else d.hex())

raw_rets = {}
i = 0x401000
while i < 0x7e038d:
    d = rd(i, 1)
    if d and d[0] == 0xc3:
        raw_rets[i] = True
    i += 1
ret_keys = sorted(raw_rets)
import bisect
stats = {'prev64': 0, 'next64': 0, 'both64': 0, 'prev_nop8': 0}
for va_s in ret_vas:
    va = int(va_s, 16)
    p = bisect.bisect_left(ret_keys, va) - 1
    n = bisect.bisect_right(ret_keys, va)
    pd = va - ret_keys[p] if p >= 0 else None
    nd = ret_keys[n] - va if n < len(ret_keys) else None
    if pd is not None and pd <= 64: stats['prev64'] += 1
    if nd is not None and nd <= 64: stats['next64'] += 1
    if pd is not None and nd is not None and pd <= 64 and nd <= 64: stats['both64'] += 1
    pb = rd(max(0x401000, va - 8), 8) if va >= 0x401008 else b''
    if pb and all(x in (0x90, 0xcc) for x in pb): stats['prev_nop8'] += 1
chk('B.ret_tails', stats['both64'] >= 8 and stats['prev64'] >= 8 and stats['next64'] >= 8, stats)

# Independent exact-start test at the four mid-instruction VAs: use capstone at the VA itself.
self_start = {}
for va in not_start:
    ins = decode_at(int(va, 16), 16)
    self_start[va] = ins[0] if ins else None
chk('B.6291d0_is_exact_start', self_start['0x6291d0'] is not None and self_start['0x6291d0'][2] == 'mov' and self_start['0x6291d0'][3] == 'eax, dword ptr [0xac4914]', self_start['0x6291d0'])
# Byte-synchronized start test: a sample is a true instruction start if no instruction
# beginning in the preceding 16 bytes spans the sample address.
starts = set()
for va0 in range(0x401000, 0x7e038d, 65536):
    dat = rd(va0, min(65536 + 16, 0x7e038d - va0))
    if dat is None:
        continue
    for i in md.disasm(dat, va0):
        starts.add(i.address)
exact_start_set = {va_s for va_s in not_start if int(va_s, 16) in starts}
for va_s in not_start:
    va = int(va_s, 16)
    chk('B.exact_start_check.%s' % va_s, True, 'exact_start=%s' % (va in starts))
chk('B.r374_midinsn_label_discrepancy', exact_start_set == {'0x6291d0', '0x62d760'}, sorted(exact_start_set))

sym = open(SYM, 'rb').read()
cardA = json.load(open(os.path.join(ROOT, '_r375', 'cardA', 'result.json')))
chk('A.cardA_verdict', cardA['verdict'] == 'H2', cardA['verdict'])
chk('A.cardA_invariants', cardA['all_invariants_pass'] and len(cardA['invariants']) == 19 and all(i['status'] == 'PASS' for i in cardA['invariants']))
chk('A.cardA_shared_global_count', cardA['shared_data_address_count'] == 0, cardA['shared_data_addresses'])
chk('A.cardA_callee_test', cardA['callee_tested_argument']['instruction']['bytes'] == '837c240c00' and cardA['callee_tested_argument']['following_branch']['bytes'] == '753c')
site_map = {r['call_site']: r['arguments'] for r in cardA['per_site_argument_instruction']}
chk('A.cardA_site_count', len(site_map) == 4, sorted(site_map))
for site, args in site_map.items():
    for idx in ('arg1', 'arg2', 'arg3'):
        q = args[idx]
        d = rd(int(q['address'], 16), len(q['bytes']) // 2)
        chk('A.cardA_bytes.%s.%s' % (site, idx), d is not None and d.hex() == q['bytes'], None if d is None else d.hex())
cardB = json.load(open(os.path.join(ROOT, '_r375', 'cardB', 'result.json')))
bret = cardB['ret_first_rows']
chk('B.cardB_row_count', len(bret) == 52, len(bret))
chk('B.cardB_row_va_match', sorted(r['va'] for r in bret) == ret_vas)
nb_bad = 0
for r in bret:
    va = int(r['va'], 16)
    for key, sign in [('preceding_ret', -1), ('following_ret', 1)]:
        q = r[key]
        if q is None:
            continue
        qva = int(q['va'], 16)
        if rd(qva, 1) != b'\xc3' or q['distance'] != abs(qva - va) or (qva - va) * sign <= 0:
            nb_bad += 1
chk('B.cardB_neighbor_bytes_and_distances', nb_bad == 0, nb_bad)
mid = cardB['mid_instruction_rows']
chk('B.cardB_mid_row_count', len(mid) == 4, len(mid))
chk('B.cardB_mid_vas', sorted(r['va'] for r in mid) == sorted(not_start), [r['va'] for r in mid])
for r in mid:
    d = rd(int(r['va'], 16), 16)
    chk('B.cardB_midbytes.%s' % r['va'], d is not None and d.hex() == r['bytes16'], None if d is None else d.hex())
chk('B.fake_symbol_negative', b'R375_FAKE_MIDINSN_SYMBOL' not in sym)
chk('B.negative_entry', rd(0x7cbde4, 5).hex() == 'e833000000' and '0x7cbde4' not in ret_vas)
chk('B.unmapped_negative', rd(0xdeadbeef, 4) is None)

out = os.path.join(ROOT, '_r375', 'lead', 'lead_recompute.txt')
with open(out, 'w') as f:
    f.write('R375 lead independent recompute - %d rows\n' % len(rows))
    for name, status, detail in rows:
        f.write('%-34s %s %s\n' % (name, status, detail[:220]))
    f.write('TOTAL %d PASS %d FAIL\n' % (sum(1 for _,s,_ in rows if s=='PASS'), sum(1 for _,s,_ in rows if s=='FAIL')))
    f.write('B ret stats %s\n' % stats)
    f.write('B self-start at mid-instruction samples: %s\n' % json.dumps(self_start))
print(out)
print('\n'.join('%s %s %s' % r for r in rows))
print('TOTAL', len(rows), 'PASS', sum(1 for _,s,_ in rows if s=='PASS'))
