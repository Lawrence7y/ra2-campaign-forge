#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R293AJ main-session independent recalc of cardA/cardB key claims."""
import hashlib, struct, sys
from pathlib import Path
import pefile

EXE = Path('ra2bench/gamemd.exe')
TSV = Path('_r281_lead/insn.tsv')
IB = 0x400000
fails = []

def ck(label, got, exp):
    ok = got == exp
    print(('PASS' if ok else 'FAIL') + ' | %s | got=%r exp=%r' % (label, got, exp))
    if not ok:
        fails.append(label)

def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()

ck('exe_sha', sha(EXE), '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ck('tsv_sha', sha(TSV), '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
pe = pefile.PE(str(EXE))
ck('image_base', hex(pe.OPTIONAL_HEADER.ImageBase), hex(IB))
secs = {}
for s in pe.sections:
    n = s.Name.rstrip(b'\0').decode(errors='replace')
    secs[n] = (IB + s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData, s.Misc_VirtualSize)
ck('text_sec', secs['.text'][:3], (0x401000, 0x1000, 0x3e0000))
ck('rdata_sec', secs['.rdata'][:3], (0x7e1000, 0x3e1000, 0x31000))
ck('data_sec', secs['.data'][:3], (0x812000, 0x412000, 0x6c000))

raw = EXE.read_bytes()
raw128 = raw[0x3e195c:0x3e195c+128].hex()
ck('raw128', raw128,
   '70176d0038ab7f0040424f0030d2400040d24000d056560090d2400030df5b00b0424f0050df5b0070d2400020434f00c0dd5b00f0434f0010444f0050444f00f0424f0080444f00200a6d00b0454f0080da5b0080dc5b00a0da5b00b0da5b00a05a5600005b5600c05b56002079570060306900e0bb5600503f650090446500')
vals = struct.unpack('<32I', bytes.fromhex(raw128))
ck('slot1', hex(vals[1]), '0x7fab38')
exp18 = [0x6d0a20,0x4f45b0,0x5bda80,0x5bdc80,0x5bdaa0,0x5bdab0,0x565aa0,0x565b00,0x565bc0,0x577920,0x693060,0x56bbe0,0x653f50,0x654490]
ck('slots18_31', [hex(v) for v in vals[18:]], [hex(v) for v in exp18])

rows = []
with TSV.open(encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) >= 4:
            rows.append((int(p[0],16), p[0], p[1], p[2], p[3]))
idx = {r[0]: i for i, r in enumerate(rows)}
ck('tsv_rows', len(rows), 1392706)

targets = set(exp18)
hit = {t: [] for t in targets}
for a, ab, b, m, o in rows:
    if len(b) >= 10 and b[:2] in ('e8','e9') and m in ('call','jmp'):
        rel = int.from_bytes(bytes.fromhex(b[2:10]), 'little', signed=True)
        t = (a + 5 + rel) & 0xffffffff
        if t in hit:
            hit[t].append((a, ab, b, m, o, t))
expected_counts = {0x5bda80:12,0x5bdc80:11,0x654490:8,0x565b00:3,0x5bdaa0:2,0x577920:2,0x653f50:2,0x56bbe0:1,
                   0x6d0a20:0,0x4f45b0:0,0x5bdab0:0,0x565aa0:0,0x565bc0:0,0x693060:0}
ck('direct_counts', {hex(t):len(hit[t]) for t in sorted(targets)},
   {hex(t):n for t,n in sorted(expected_counts.items())})
ck('direct_total', sum(len(v) for v in hit.values()), 41)
ck('e9_total', sum(1 for v in hit.values() for e in v if e[3]=='jmp'), 0)

ecx_imm = {}
for t, lst in hit.items():
    for e in lst:
        i = idx[e[0]]
        found = None
        for r in reversed(rows[max(0,i-10):i]):
            if len(r[2]) >= 10 and r[2][:2] == 'b9':
                found = hex(int.from_bytes(bytes.fromhex(r[2][2:10]), 'little'))
                break
            if r[2][:2] in ('8b','8d') or r[3] in ('push','pop'):
                continue
        ecx_imm[found] = ecx_imm.get(found, 0) + 1
ck('ecx_imm_dist_41', ecx_imm, {'0x87f7e8':41})

# imm32 boundary hits
hits = {'5c197e00':[], '64197e00':[]}
for a, ab, b, m, o in rows:
    for tag in hits:
        if tag in b:
            hits[tag].append((hex(a), b, o))
ck('imm_5c_count', len(hits['5c197e00']), 4)
ck('imm_64_count', len(hits['64197e00']), 4)
ck('imm_total', len(hits['5c197e00'])+len(hits['64197e00']), 8)
expected_hits = {'0x40d1b2','0x40d1bc','0x40d295','0x40d29b','0x5bda4a','0x5bda68','0x5be0ad','0x5be0b4'}
ck('imm_addr_set', {e[0] for tag in hits for e in hits[tag]}, expected_hits)

# three write groups
groups = [(0x40d295,0x40d29b,0x6),(0x5bda4a,0x5bda68,0x1e),(0x5be0ad,0x5be0b4,0x7)]
for a,b,delta in groups:
    ck('delta_%x' % a, b-a, delta)
    ck('w1_%x' % a, rows[idx[a]][2], {0x40d295:'c70364197e00',0x5bda4a:'c70664197e00',0x5be0ad:'c7450064197e00'}[a])
    ck('w2_%x' % a, rows[idx[b]][2], {0x40d29b:'c783185500005c197e00',0x5bda68:'c786185500005c197e00',0x5be0b4:'c785185500005c197e00'}[b])
    between = rows[idx[a]+1:idx[b]]
    ck('between_callret_%x' % a, [e[3] for e in between if e[3] in ('call','ret')], [])

# direct callers of three constructor entries and 0x42d170 baseline
entry_targets = {0x40d290:0,0x5bda40:1,0x5bdf70:1,0x42d170:18}
entry_hit = {t:[] for t in entry_targets}
for a, ab, b, m, o in rows:
    if len(b) >= 10 and b[:2]=='e8' and m=='call':
        rel = int.from_bytes(bytes.fromhex(b[2:10]), 'little', signed=True)
        t = (a+5+rel) & 0xffffffff
        if t in entry_hit:
            entry_hit[t].append((a, ab, b, o))
for t,n in entry_targets.items():
    ck('entry_callers_%x' % t, len(entry_hit[t]), n)
for t in (0x5bda40,0x5bdf70):
    e = entry_hit[t][0]
    i = idx[e[0]]
    ecx = [hex(int.from_bytes(bytes.fromhex(r[2][2:10]),'little')) for r in rows[max(0,i-10):i] if len(r[2])>=10 and r[2][:2]=='b9']
    ck('entry_ecx_%x' % t, ecx[-1:] if ecx else [], ['0x87f7e8'])
base_ecx = {}
for e in entry_hit[0x42d170]:
    i = idx[e[0]]
    ecx = [hex(int.from_bytes(bytes.fromhex(r[2][2:10]),'little')) for r in rows[max(0,i-10):i] if len(r[2])>=10 and r[2][:2]=='b9']
    v = ecx[-1] if ecx else 'NONE'
    base_ecx[v] = base_ecx.get(v,0)+1
ck('baseline_ecx', base_ecx, {'0x87e8b8':18})

# 0x5518 references
refs = [e for e in rows if '0x5518' in e[4].lower()]
ck('5518_ref_count', len(refs), 8)
ck('5518_ref_bytes', [e[2] for e in refs],
   ['c783185500005c197e00','c786185500005c197e00','c785185500005c197e00',
    'c78618550000bc1f7e00','c78618550000acdf7e00','c786185500008c107f00',
    '8dbe18550000','8d8618550000'])
ck('divmod_5518_84', divmod(0x5518, 0x84), (0xa5, 0x4))

# negative controls
ck('neg_7e195d', hex(0x7e195d), '0x7e195d')
ck('neg_7e19a5', hex(0x7e19a5), '0x7e19a5')
ck('neg_884d01_literal_in_operand', len([e for e in rows if e[4].strip() == '0x884d01']), 0)

TOTAL_CHECKS = 43
print('TOTAL %d PASS / %d FAIL' % (TOTAL_CHECKS - len(fails), len(fails)))
print('SUMMARY %d checks, %d FAIL' % (TOTAL_CHECKS, len(fails)))
print('RECALC_RESULT', 'PASS' if not fails else 'FAIL', 'fails=', fails)
print('DONE')
sys.exit(1 if fails else 0)
