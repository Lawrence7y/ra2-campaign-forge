#!/usr/bin/env python3
# R285 m13: FULL census of absolute-address references in a window around 0xac4b80.
# Fixes m9's prefilter gap (textual match '0xac4c' missed 0xac4b84).
import sys, struct, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
TB,TVS=0x401000,0x3df38d; TOFF=sec_of(TB)[1]
TEXT=B[TOFF:TOFF+TVS]
mds=Cs(CS_ARCH_X86,CS_MODE_32); mds.skipdata=True
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
LO,HI=0xac4a00,0xac4e00
# stage 1: lite scan, keep only insns whose text mentions 0xac4 (any)
cand=[]
for a,sz,mn,ops in mds.disasm_lite(TEXT,TB):
    if mn.startswith('.'): continue
    if '0xac4' in ops: cand.append((a,mn,ops))
print('lite textual candidates mentioning 0xac4: %d'%len(cand))
rows=collections.defaultdict(list)
for a,mn,ops in cand:
    o=a-TB
    try: ins=next(md.disasm(TEXT[o:o+15],a))
    except StopIteration: continue
    for k,op in enumerate(ins.operands):
        if op.type==X86_OP_MEM and op.mem.base==0 and LO<=op.mem.disp<HI:
            kind='write' if (k==0 and ins.mnemonic in ('mov','movzx','add','sub','or','and','xor')) else 'read'
            rows[op.mem.disp].append((ins.address,ins.mnemonic,ins.op_str,kind))
print('\n=== absolute-address operand census in [0x%x,0x%x) ==='%(LO,HI))
for g in sorted(rows):
    rs=rows[g]
    print('  0x%-8x total=%-3d read=%-3d write=%-3d'%(g,len(rs),sum(1 for r in rs if r[3]=='read'),sum(1 for r in rs if r[3]=='write')))
print('\n=== 0xac4b80 exact sites ===')
for r in rows.get(0xac4b80,[]): print('   %08x %-8s %-38s %s'%r)
print('\n=== 0xac4b84 exact sites ===')
for r in rows.get(0xac4b84,[]): print('   %08x %-8s %-38s %s'%r)
# raw-dword count explained: how many are these actually operands?
print('\n=== reconcile raw dword occurrences vs decoded operands ===')
for tgt in (0xac4b80,0xac4b84,0xac4b70):
    raw=TEXT.count(struct.pack('<I',tgt))
    dec=len(rows.get(tgt,[]))
    print('  0x%x raw_dword=%d decoded_operand_sites=%d'%(tgt,raw,dec))
# NEG control
print('\n=== NEG: 0xac4b7c / 0xac4b88 ===')
for tgt in (0xac4b7c,0xac4b88):
    print('  0x%x decoded=%d'%(tgt,len(rows.get(tgt,[]))))
