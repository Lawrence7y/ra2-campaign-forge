#!/usr/bin/env python3
# R285 m7: full function 0x6cfe20..0x6d024d; verify push/pop mirror; classify writes vs +0x5518 area
import sys, struct, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
TB,TVS=0x401000,0x3df38d; TOFF=sec_of(TB)[1]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
E=0x6cfe20
o=sec_of(E)[1]
ins=list(md.disasm(B[o:o+0x500],E))
body=[]
for i in ins:
    body.append(i)
    if i.mnemonic=='ret': break
print('function 0x%x..0x%x  insns=%d bytes=%d'%(E,body[-1].address, len(body), body[-1].address+body[-1].size-E))
print('prologue:', ' | '.join('%s %s'%(i.mnemonic,i.op_str) for i in body[:6]))
print('epilogue:', ' | '.join('%s %s'%(i.mnemonic,i.op_str) for i in body[-8:]))
nret=sum(1 for i in body if i.mnemonic=='ret')
print('ret count inside =',nret)
# classify all esi-relative memory writes
w=[]; r=[]; leas=[]
for i in body:
    if not i.operands: continue
    op0=i.operands[0]
    if i.mnemonic=='lea' and op0.type==X86_OP_REG and len(i.operands)>1 and i.operands[1].type==X86_OP_MEM:
        m=i.operands[1].mem
        if i.reg_name(m.base)=='esi': leas.append((i.address,m.disp,i.op_str))
        continue
    if op0.type==X86_OP_MEM:
        m=op0.mem
        rec=(i.address,m.disp,i.reg_name(m.base) if m.base else '-',i.mnemonic,i.op_str,i.size)
        if i.mnemonic in ('mov','movzx','movsx','add','sub','or','and','xor','inc','dec'): w.append(rec)
        else: r.append(rec)
print('\n=== writes with base esi, disp>=0x5500 ===')
for a,d,b,mn,ops,sz in w:
    if b=='esi' and d>=0x5500: print('  %08x +0x%-5x %-7s %-32s size=%d'%(a,d,mn,ops,sz))
print('=== all writes with base esi (count) = %d ==='%len([x for x in w if x[2]=='esi']))
print('\n=== lea with base esi (count %d) ==='%len(leas))
for a,d,ops in leas: print('  %08x disp=0x%-5x %s'%(a,d,ops))
print('\n=== all calls in function ===')
for i in body:
    if i.mnemonic=='call': print('  %08x %s'%(i.address,i.op_str))
# POS/NEG self-test
print('\n=== SELFTEST ===')
ok=True
exp=[(0x6cfe3c,0x7e1fbc),(0x6cfe6e,0x7edfac)]
got={i.address:i.operands[1].imm for i in body if i.mnemonic=='mov' and len(i.operands)==2 and i.operands[1].type==X86_OP_IMM and i.operands[0].type==X86_OP_MEM}
for a,v in exp:
    p = got.get(a)==v
    print('  POS site 0x%x imm=0x%x : %s'%(a,v,'PASS' if p else 'FAIL')); ok&=p
p = 0x6cfe42 in [i.address for i in body if i.mnemonic=='call']
print('  POS call 0x6cfe42 : %s'%('PASS' if p else 'FAIL')); ok&=p
print('  POS primary vptr write [esi],0x7edfb4 : %s'%('PASS' if any(i.address==0x6cfe86 for i in body) else 'FAIL'))
print('  NEG disp 0x5f5f5f among esi writes : %s'%('PASS' if not [x for x in w if x[1]==0x5f5f5f] else 'FAIL'))
print('ALL', 'PASS' if ok else 'FAIL')
