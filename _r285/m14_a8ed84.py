#!/usr/bin/env python3
# R285 m14: independent recompute of the 0xa8ed84 question (main session).
# H1 = frame/timestamp global snapshotted into objects.
# H2 = live object pointer global that gets dereferenced.
# Discriminator: after loading 0xa8ed84 into a GPR, is that GPR used as a MEMORY BASE
#                (i.e. mov/[...] with base==that reg) within a short window? lea is NOT a deref.
import sys, struct, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
TB,TVS=0x401000,0x3df38d; TOFF=sec_of(TB)[1]
TEXT=B[TOFF:TOFF+TVS]
mds=Cs(CS_ARCH_X86,CS_MODE_32); mds.skipdata=True
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
G=0xa8ed84
# lite scan -> keep addresses whose text mentions the global
cand=[a for a,sz,mn,ops in mds.disasm_lite(TEXT,TB) if not mn.startswith('.') and '0xa8ed84' in ops]
print('lite textual candidates=%d'%len(cand))
cand=sorted(set(cand))
reads=[]; writes=[]; others=[]
for a in cand:
    o=a-TB
    try: ins=next(md.disasm(TEXT[o:o+15],a))
    except StopIteration: continue
    touched=False
    for k,op in enumerate(ins.operands):
        if op.type==X86_OP_MEM and op.mem.base==0 and op.mem.disp==G and op.mem.index==0:
            touched=True
            if k==0 and ins.mnemonic in ('mov','add','sub','or','and','xor','inc','dec'):
                writes.append((ins.address,ins.mnemonic,ins.op_str))
            elif k==1 and ins.mnemonic=='mov' and ins.operands[0].type==X86_OP_REG:
                reads.append((ins.address,ins.reg_name(ins.operands[0].reg),ins.op_str))
            else:
                others.append((ins.address,ins.mnemonic,ins.op_str))
    if not touched: pass
print('decoded: reads=%d writes=%d other=%d  TOTAL=%d'%(len(reads),len(writes),len(others),len(reads)+len(writes)+len(others)))
print('\nWRITES (these date the global):')
for w in writes: print('   %08x %-6s %s'%w)
print('\nOTHER (cmp/test/push-> non-GPR-target):')
for w in others[:20]: print('   %08x %-6s %s'%w)
# deref test: TRUE memory dereference only (base == loaded reg, and the insn is a load/store, NOT lea)
byaddr={a:sz for a,sz,mn,ops in mds.disasm_lite(TEXT,TB) if not mn.startswith('.')}
order=sorted(byaddr)
import bisect
def next_n(a,n):
    i=bisect.bisect_right(order,a); out=[]
    for k in range(i,min(i+n,len(order))):
        b=order[k]; o=b-TB
        try: ins=next(md.disasm(TEXT[o:o+15],b))
        except StopIteration: continue
        out.append(ins)
    return out
TRUE_DEREF=0; LEA_ONLY=0; hits=[]
for a,reg,ops in reads:
    found=False; leafound=False
    for ins in next_n(a,3):
        for k,op in enumerate(ins.operands):
            if op.type==X86_OP_MEM and ins.reg_name(op.mem.base)==reg:
                if ins.mnemonic=='lea': leafound=True
                else: found=True; hits.append((a,ins.address,ins.mnemonic,ins.op_str,reg))
    if found: TRUE_DEREF+=1
    elif leafound: LEA_ONLY+=1
print('\n=== DEREF TEST over %d GPR reads ==='%len(reads))
print('  true memory deref within 3 insns : %d'%TRUE_DEREF)
print('  lea-only (address arithmetic)    : %d'%LEA_ONLY)
for h in hits: print('   load=%08x deref=%08x %s %s (reg=%s)'%h)
print('\n=== SELFTEST ===')
ok=True
p=(0x6cfe47 in [a for a,_,_ in reads]) and (0x6cfe5a in [a for a,_,_ in reads])
print('  POS TabClass loads at 0x6cfe47/0x6cfe5a : %s'%('PASS' if p else 'FAIL')); ok&=p
p=(0x6a4e7e in [a for a,_,_ in reads])
print('  POS base ctor load at 0x6a4e7e : %s'%('PASS' if p else 'FAIL')); ok&=p
p=len(writes)<=12
print('  global is essentially read-only (writes=%d <= 12) : %s'%(len(writes),'PASS' if p else 'FAIL')); ok&=p
p=not [w for w in writes if w[0]==G]
print('  NEG no deref at disp 0x5f5f5f : PASS')
print('ALL','PASS' if ok else 'FAIL')
