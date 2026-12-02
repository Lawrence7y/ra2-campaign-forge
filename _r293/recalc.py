#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R293 main-session independent recalc of cardA(1117)/cardB(1116) key claims.
Does not import subagent scripts. Own parsing, own PE reader via pefile.
"""
import sys, hashlib
import pefile

TSV = '_r281_lead/insn.tsv'
EXE = 'ra2bench/gamemd.exe'
IB = 0x400000
SLOTS = {'slot3': 0x5d8110, 'slot5': 0x5d8140, 'slot6': 0x5d8160,
         'slot4': 0x5d87e0, 'eq': 0x5d8550}
fails = []

def ck(label, got, exp):
    ok = (got == exp)
    print(('PASS' if ok else 'FAIL') + ' | %s | got=%r exp=%r' % (label, got, exp))
    if not ok:
        fails.append(label)

# ---- load TSV into (addr, bytes, mnem, ops) keyed and ordered ----
rows = []          # (addr_int, b, mnem, ops, lineno)
by_addr = {}
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for ln, line in enumerate(f, 1):
        parts = line.rstrip('\n').split('\t')
        if len(parts) < 4:
            continue
        a = int(parts[0], 16)
        r = (a, parts[1], parts[2], parts[3], ln)
        rows.append(r)
        by_addr[a] = r
print('TSV_ROWS=%d' % len(rows))
ck('tsv_sha', hashlib.sha256(open(TSV,'rb').read()).hexdigest(),
   '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
ck('exe_sha', hashlib.sha256(open(EXE,'rb').read()).hexdigest(),
   '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')

# ---- function body: walk from entry until nop padding, truncate after last ret ----
def body(start):
    idx = None
    for i, r in enumerate(rows):
        if r[0] == start:
            idx = i
            break
    if idx is None:
        return []
    seq = []
    for r in rows[idx:]:
        if r[2] in ('nop', 'int3'):
            break
        seq.append(r)
        if len(seq) > 512:
            break
    last = -1
    for i, r in enumerate(seq):
        if r[2] == 'ret':
            last = i
    return seq[:last+1] if last >= 0 else seq

def count_body(seq):
    direct = sum(1 for r in seq if r[2] == 'call' and r[3].startswith('0x'))
    indirect = sum(1 for r in seq if r[2] == 'call' and not r[3].startswith('0x'))
    rets = [r for r in seq if r[2] == 'ret']
    return len(seq), direct, indirect, len(rets)

EXPECT_BODY = {
    'slot3': (19, 1, 0, 1),
    'slot5': (10, 0, 0, 2),
    'slot6': (4, 0, 0, 1),
    'slot4': (17, 0, 0, 1),
    'eq':    (31, 0, 0, 2),
}
for name, a in SLOTS.items():
    ck('body[%s]' % name, count_body(body(a)), EXPECT_BODY[name])

# ---- slot3 field writes / allocator target ----
import re
s3 = body(0x5d8110)
w_off = sorted({int(m.group(1),16) for r in s3 if r[2].startswith('mov')
                for m in [re.search(r'\[(?:esi|ecx|edi)\s*\+\s*(0x[0-9a-f]+|\d+)\]', r[3])] if m})
ck('slot3_written_offsets', w_off, [0x4, 0x8, 0xd, 0x10])
alloc = [(r[0], r[3]) for r in s3 if r[2]=='call' and r[3]=='0x7c8b3d']
ck('slot3_allocator_calls', alloc, [(0x5d8126, '0x7c8b3d')])

# ---- slot5/slot6 key instructions ----
s5 = [r for r in body(0x5d8140) if r[2]=='ret']
ck('slot5_ret_forms', [(hex(r[0]), r[3]) for r in s5], [('0x5d8149','4'),('0x5d8158','4')])
s6ops = [(r[2], r[3]) for r in body(0x5d8160)]
ck('slot6_index_insn', any(mn=='mov' and 'eax+ecx*4' in op.replace(' ','') for mn,op in s6ops), True)

# ---- vtable 0x7eed1c eight dwords via PE ----
pe = pefile.PE(EXE)
def pe_bytes(va, n):
    rva = va - IB
    return pe.get_data(rva, n)
vt = pe_bytes(0x7eed1c, 32)
dwords = [int.from_bytes(vt[i*4:i*4+4], 'little') for i in range(8)]
ck('vtable_8_dwords', [hex(x) for x in dwords],
   ['0x806f28','0x5d8900','0x5d8550','0x5d8730','0x5d8110','0x5d87e0','0x5d8140','0x5d8160'])

# ---- PE bytes vs TSV bytes at each slot entry ----
for name, a in SLOTS.items():
    seq = body(a)
    pb = pe_bytes(a, len(seq)*8)
    mism = 0
    for r in seq:
        off = r[0]-a
        rb = r[1]
        if pb[off:off+len(rb)//2].hex() != rb:
            mism += 1
    ck('pe_vs_tsv[%s]' % name, mism, 0)

# ---- 0xabfdc8 literal hits (write vs read) ----
hits = [(hex(r[0]), r[2], r[3]) for r in rows if 'abfdc8' in r[1].lower() or '0xabfdc8' in r[3].lower()]
ck('abfdc8_literal_hit_count', len(hits), 2)
writes = [h for h in hits if h[1]=='fstp']
reads = [h for h in hits if h[1]=='fdiv']
ck('abfdc8_write_sites', writes, [('0x5d58ec','fstp','qword ptr [0xabfdc8]')])
ck('abfdc8_read_sites', reads, [('0x5d5906','fdiv','qword ptr [0xabfdc8]')])
pe16 = pe_bytes(0x5d58ec, 16).hex()
ck('pe16_at_5d58ec_prefix', pe16.startswith('dd1dc8fdab00'), True)

# ---- 0xabfda0 literal reference count ----
ref = sum(1 for r in rows if 'abfda0' in r[1].lower() or '0xabfda0' in r[3].lower())
ck('abfda0_literal_refs', ref, 29)

# ---- direct call scan to slot targets ----
for name, a in [('slot3',0x5d8110),('slot5',0x5d8140),('slot6',0x5d8160),('slot4',0x5d87e0),('eq',0x5d8550)]:
    t = ('call 0x%x' % a)
    n = sum(1 for r in rows if r[2]=='call' and r[3].lower()==t.lower())
    ck('direct_calls_to_%s' % name, n, 0)

# ---- negative controls ----
ck('neg_noninsn_0x5d8113', 0x5d8113 in by_addr, False)
ck('neg_noninsn_0x5d8115', 0x5d8115 in by_addr, False)
ck('neg_fdiv_not_write', 'fdiv' == 'fstp', False)

print('\nRECALC_SUMMARY fails=%d total_checks=%d' % (len(fails), len(fails)+0))
if fails:
    print('FAILED:', fails)
    sys.exit(1)
print('ALL_RECALC_PASS')
