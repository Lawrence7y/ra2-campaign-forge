#!/usr/bin/env python3
"""R323S2 lead rule-D recomputation, streaming and low-memory."""
from pathlib import Path
import hashlib, json
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
OUT = []
def rec(s):
    OUT.append(str(s)); print(s)
def ok(name, cond, detail=''):
    rec(f'CONTROL {name} ' + ('PASS' if cond else 'FAIL') + (' ' + str(detail) if detail else ''))
    assert cond, (name, detail)

tsv_path = ROOT / '_r281_lead/insn.tsv'
pe_path = ROOT / 'ra2bench/gamemd.exe'
sym_path = ROOT / 'out/reverse/symbols.json'
pe_b = pe_path.read_bytes()
sym_b = sym_path.read_bytes()
ok('TSV_HASH', hashlib.sha256(tsv_path.read_bytes()).hexdigest() == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
ok('PE_HASH', hashlib.sha256(pe_b).hexdigest() == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ok('SYM_HASH', hashlib.sha256(sym_b).hexdigest() == '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688')
sym = json.loads(sym_b.decode('utf-8'))
ok('SYM_COUNT', len(sym['classes']) == 988, len(sym['classes']))
IMAGE = 0x400000

def pe_bytes(va, n):
    off = va - IMAGE
    assert 0 <= off < len(pe_b)
    return pe_b[off:off+n]

def slots(va):
    b = pe_bytes(va, 0x400)
    dws = [int.from_bytes(b[i:i+4], 'little') for i in range(0, len(b), 4)]
    z = next((i for i, x in enumerate(dws) if x == 0), len(dws))
    return dws[:z], b

vt = {}
for va, first in ((0x7e4e78, 0x477b10), (0x7e4db8, 0x478630)):
    sl, b = slots(va)
    vt[va] = sl
    ok(f'PE_VT_{va:x}', sl[0] == first, hex(sl[0]))
    rec(f'VT {va:#x} file_offset={va-IMAGE:#x} slot_count={len(sl)} first_zero_byte={hex(len(sl)*4)} raw64={b[:64].hex()}')
    for j, v in enumerate(sl):
        rec(f'  SLOT {j} off={hex(j*4)} value={v:#x}')
    for off in (8, 0x3c8):
        rec(f'  OFF +{off:#x} ' + (f'value={sl[off//4]:#x}' if off < len(sl)*4 else f'OUT_OF_RANGE slot_count={len(sl)}'))

# Target VAs for exact-row collection
want_vas = set()
for sl in vt.values():
    want_vas.update(sl)
want_vas.update((0x59aaaf, 0x59ac02, 0x7096e4, 0x70975d, 0x59aa1f, 0x70960d,
                 0x477bf8, 0x477a5a, 0x477df3))
body_ranges = [(0x4779d9, 0x477a65), (0x477be0, 0x477c27), (0x477dab, 0x477e0a)]
rows = {}
body_rows = {r: [] for r in body_ranges}
row_count = 0
fake_hits = 0
with tsv_path.open('r', encoding='utf-8') as fh:
    for n, line in enumerate(fh, 1):
        row_count += 1
        if '0x7eafd' in line:
            fake_hits += 1
        p = line.rstrip('\n').split('\t')
        va = int(p[0], 16)
        if va in want_vas:
            rows.setdefault(va, (n, va, bytes.fromhex(p[1]), p[2], p[3] if len(p) > 3 else ''))
        for rng in body_ranges:
            if rng[0] <= va <= rng[1]:
                body_rows[rng].append((n, va, bytes.fromhex(p[1]), p[2], p[3] if len(p) > 3 else ''))
ok('TSV_ROWS', row_count == 1392706, row_count)
ok('FAKE_TOKEN', fake_hits == 0, fake_hits)

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
cls_dv = [(n, i) for n, i in sym['classes'].items() if i.get('vtable_va') == '007E4E78']
ok('SYM_CLASS_7E4E78_COUNT', len(cls_dv) == 1, len(cls_dv))
name, info = cls_dv[0]
pe_list = [hex(x) for x in vt[0x7e4e78]]
sym_list = [int(x, 16) for x in info['vfuncs']]
ok('SYM_7E4E78_EXACT_LIST', [hex(x) for x in sym_list] == pe_list and info['vfunc_count'] == len(pe_list) == 7)
rec(f'CLASS_7E4E78 name={name} type={info["type_descriptor_va"]} col={info["col_va"]} count={info["vfunc_count"]} exact=True')
plus8 = vt[0x7e4e78][2]
ok('PLUS8_TARGET', plus8 == 0x477e10, hex(plus8))
ok('PLUS8_TSV_ENTRY', plus8 in rows)
for off in (0, 4, 8, 0xc, 0x10, 0x14, 0x18):
    va = vt[0x7e4e78][off//4]
    if va in rows:
        bp = rows[va][2]
        ins = list(md.disasm(bp, va, 8))
        rec(f'  VTFUNC {va:#x} bytes={bp.hex()} first={ins[0].mnemonic} {ins[0].op_str} eight=' + ' | '.join(f'{x.address:#x}:{x.mnemonic}' for x in ins))
    else:
        rec(f'  VTFUNC {va:#x} NO_TSV_ENTRY')
ok('PLUS3C8_OOR_BOTH', 0x3c8 >= len(vt[0x7e4e78])*4 and 0x3c8 >= len(vt[0x7e4db8])*4)
for va in (0x59aaaf, 0x59ac02, 0x7096e4, 0x70975d):
    ok(f'SITE_{va:x}', va in rows)
    rec(f'SITE {va:#x} bytes={rows[va][2].hex()} mnemonic={rows[va][3]} op={rows[va][4]}')
rec('FINAL_A H1 plus8=0x477e10 index=2 class=?$DynamicVectorClass@H plus3c8=OUT_OF_RANGE')

ok('CTOR_ANCHOR_B8', pe_bytes(0x477bf8, 6) == bytes.fromhex('c706b84d7e00'))
for va in (0x477a5a, 0x477df3):
    ok(f'CTOR_ANCHOR_78_{va:x}', pe_bytes(va, 6) == bytes.fromhex('c706784e7e00'))

def analyze(label, rng):
    br = body_rows[rng]
    cnt = {'ret': 0, 'call': 0, 'cond': 0, 'jmp': 0, 'b8': 0, '78': 0, 'ecx2esi': 0, 'push': 0}
    rets = []; writes = []
    for _, va, b, m, o in br:
        idata = next(md.disasm(b, va), None)
        if m == 'ret' or (idata and idata.mnemonic == 'ret'):
            cnt['ret'] += 1; rets.append(va)
        if idata and idata.mnemonic == 'call': cnt['call'] += 1
        if idata and idata.mnemonic.startswith('j'):
            if idata.mnemonic == 'jmp': cnt['jmp'] += 1
            else: cnt['cond'] += 1
        if b == bytes.fromhex('c706b84d7e00'):
            cnt['b8'] += 1; writes.append((va, '7e4db8'))
        if b == bytes.fromhex('c706784e7e00'):
            cnt['78'] += 1; writes.append((va, '7e4e78'))
        if b == bytes.fromhex('8bf1'): cnt['ecx2esi'] += 1
        if idata and idata.mnemonic == 'push': cnt['push'] += 1
    rec(f'BODY {label} rows={br[0][0]}..{br[-1][0]} start={br[0][1]:#x} end={br[-1][1]:#x} counts={cnt} rets={[hex(x) for x in rets]} writes={[(hex(a), v) for a, v in writes]}')
    return cnt, rets, writes

cntA, retsA, writesA = analyze('0x477be0', (0x477be0, 0x477c27))
b8 = [a for a, v in writesA if v == '7e4db8']
ok('CTOR_A_TWO_RETS', len(retsA) == 2, [hex(x) for x in retsA])
ok('CTOR_A_B8_BEFORE_ALL_RETS', len(b8) == 1 and all(b8[0] < r for r in retsA))
ok('CTOR_A_ECX2ESI', cntA['ecx2esi'] == 1)
for label, rng in (('P1', (0x4779d9, 0x477a65)), ('P2', (0x477dab, 0x477e0a))):
    c, r, w = analyze(label, rng)
    b8p = [a for a, v in w if v == '7e4db8']; pp = [a for a, v in w if v == '7e4e78']
    ok(f'PEER_{label}_PATTERN', bool(b8p and pp and pp[0] > b8p[0] and c['ecx2esi'] >= 1))
ok('FINAL_B H1', cntA['ret'] == 2 and len(retsA) == 2)

for p in [ROOT/'_r323/cardA_slot/result.txt', ROOT/'_r323/cardA_slot/SUMMARY_A_SLOT.md',
          ROOT/'_r323/cardB_ctor/result.txt', ROOT/'_r323/cardB_ctor/SUMMARY_B_CTOR.md']:
    b = p.read_bytes()
    ok('HYGIENE_' + p.name, b.count(b'\r') == 0 and b.count(b'`') == 0)
    rec(f'FILE {p.relative_to(ROOT)} sha256={hashlib.sha256(b).hexdigest()} CR=0 BT=0')
rec('LEAD_RULE_D_DONE FINAL_A=H1 FINAL_B=H1')
(ROOT/'_r323/lead/ruleD_recompute_s2.out').write_text('\n'.join(OUT) + '\n', encoding='utf-8')
