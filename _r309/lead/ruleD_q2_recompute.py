#!/usr/bin/env python3
# Rule D: one published predicate for array writes and readers.
# Writer = writing mnemonic whose destination is a memory operand and whose function
# body contains an array-base materialization or an array-address operand.
# Reader = mov/push/cmp whose source is a memory operand at a named array address.
import re, hashlib, pefile
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
rows=[]
for line in (ROOT/'_r281_lead/insn.tsv').open(encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)>=4:
        try: rows.append((int(p[0],16),p[1],p[2],p[3]))
        except ValueError: pass
addrs=[r[0] for r in rows]; by={r[0]:r for r in rows}
import bisect
def body(start):
    i=bisect.bisect_left(addrs,start); out=[]
    while i<len(addrs):
        r=by[addrs[i]]; out.append(r)
        if r[2]=='ret': break
        i+=1
    return out
ARRAY='87c2a8'
NAMED={'0x87c2ac','0x87c2cc','0x87c2dc','0x87c2ec'}
FUNCS=[0x7cd960,0x7cd989,0x7cd9f5,0x7cda56]
WRITE_MNEMONICS={'mov','movsx','movzx','or','and','add','sub','xor','adc','sbb','inc','dec','neg','not','shl','shr','sar','rol','ror','btc','btr','bts','xchg','stos','stosb','stosw','stosd'}
for f in FUNCS:
    b=body(f)
    arr_ops=[r for r in b if ARRAY in r[3].lower()]
    writes=[]
    for r in b:
        if r[2] not in WRITE_MNEMONICS: continue
        dst=r[3].split(',')[0].lower()
        if '[' not in dst: continue
        # attribute: body materializes array base or names an array slot
        if arr_ops or any(hex(v) in r[3].lower() for v in (0x87c2ac,0x87c2cc,0x87c2dc,0x87c2ec)):
            writes.append(r)
    print(f'FUNC {f:#x} rows={len(b)} array_ops={len(arr_ops)} writes={len(writes)}')
    for r in writes: print('  WRITE %08x %s %s %s'%r)
# global reader census from raw TSV
readers={}
for a,b,m,o in rows:
    if m in ('mov','push','cmp','lea') and ARRAY in o.lower():
        # exclude writing destinations: for mov, first operand must not be the array memory
        dst=o.split(',')[0].lower()
        if m=='mov' and '[' in dst and ARRAY in dst: continue
        readers.setdefault(a,(m,o))
print('GLOBAL_ARRAY_READERS',len(readers))
for a,(m,o) in sorted(readers.items()): print('  READ %08x %s %s'%(a,m,o))
# control
fake=[r for r in rows if '0x87c2a9' in r[3].lower() or '0x87c2ad' in r[3].lower()]
print('NEG_FAKE',len(fake))
