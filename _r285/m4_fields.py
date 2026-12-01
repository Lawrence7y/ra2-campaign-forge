#!/usr/bin/env python3
# R285 m4: who reads/writes the 0x5518 sub-region fields, and under which vptr.
# Q: is 0x551c.. the INoticeSink view subobject, or a plain POD member?
# POS: field census reproduces 0x551c/0x552c/0x5538/0x5540/0x5544/0x5545/0x5546 sites
# NEG: a bogus disp (0x5f5f5f) must yield 0 sites; 0x6a5 decoy checked elsewhere
import sys, struct, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

TB,TVS=0x401000,0x3df38d
TOFF=sec_of(TB)[1]
TEXT=B[TOFF:TOFF+TVS]
md=Cs(CS_ARCH_X86,CS_MODE_32)
mds=Cs(CS_ARCH_X86,CS_MODE_32); mds.skipdata=True

# ---------- build instruction mask + block starts
mask=bytearray(TVS)
starts=[]
for a,sz,mn,ops in mds.disasm_lite(TEXT,TB):
    if mn.startswith('.') or mn=='db': continue
    o=a-TB
    if o+sz<=TVS:
        for k in range(sz): mask[o+k]=1
        starts.append((a,sz,mn,ops))
starts.sort()
print('mask: insns=%d covered=%d/%d (%.1f%%)'%(len(starts),sum(mask),TVS,100.0*sum(mask)/TVS))
# block starts: instruction whose previous byte is not covered
bs=[a for a,sz,mn,ops in starts if a-TB==0 or mask[a-TB-1]==0]
bset=set(bs)
import bisect
def func_entry(va):
    i=bisect.bisect_right(bs,va)-1
    return bs[i] if i>=0 else None
print('block starts=%d  func_entry(0x6cfe42)=0x%x func_entry(0x6d0513)=0x%x func_entry(0x6d0997)=0x%x'%(
      len(bs),func_entry(0x6cfe42),func_entry(0x6d0513),func_entry(0x6d0997)))

# ---------- field census: reg-relative disp32 access, per (mnemonic-kind)
FIELDS=[0x5518,0x551c,0x5520,0x5524,0x5528,0x552c,0x5530,0x5534,0x5538,0x553c,0x5540,0x5544,0x5545,0x5546,0x5547]
md.detail=True
rawd={}
for a,sz,mn,ops in starts:
    for k in range(len(ops)):
        pass
# need detail decode: re-decode only insns textually containing 0x55
cand=[(a,mn,ops) for a,sz,mn,ops in starts if '0x55' in ops or '0x552' in ops or '0x553' in ops or '0x554' in ops]
print('textual candidates (%s)=%d'%('0x55', len(cand)))
rows=[]
o0=TOFF
for a,mn,ops in cand:
    o=a-TB
    try:
        ins=next(md.disasm(TEXT[o:o+15],a))
    except StopIteration: continue
    for k,op in enumerate(ins.operands):
        if op.type==X86_OP_MEM:
            d=op.mem.disp
            if d in FIELDS:
                kind='write' if (k==0 and mn in ('mov','lea','add','sub','or','and','xor','inc','dec','push','movzx')) else 'read'
                if mn=='lea': kind='addr'
                if k==0 and mn in ('cmp','test'): kind='read'
                rows.append((ins.address,ins.mnemonic,ins.op_str,op.mem.disp,ins.reg_name(op.mem.base) if op.mem.base else '-',kind))
rows.sort()
print('\n=== field-access census: %d sites ==='%len(rows))
byf=collections.Counter(r[3] for r in rows)
for f in FIELDS: print('  +0x%04x : %d'%(f,byf.get(f,0)))
print('\n=== per-site ===')
for r in rows:
    e=func_entry(r[0])
    print('  %08x %-7s %-34s +0x%-5x base=%-3s %-5s fn=0x%x'%(r[0],r[1],r[2],r[3],r[4],r[5],e))
# NEG control
print('\n=== NEG control: candidate rows with disp 0x5f5f5f ===')
print('  sites=%d (expect 0)'%len([r for r in rows if r[3]==0x5f5f5f]))
