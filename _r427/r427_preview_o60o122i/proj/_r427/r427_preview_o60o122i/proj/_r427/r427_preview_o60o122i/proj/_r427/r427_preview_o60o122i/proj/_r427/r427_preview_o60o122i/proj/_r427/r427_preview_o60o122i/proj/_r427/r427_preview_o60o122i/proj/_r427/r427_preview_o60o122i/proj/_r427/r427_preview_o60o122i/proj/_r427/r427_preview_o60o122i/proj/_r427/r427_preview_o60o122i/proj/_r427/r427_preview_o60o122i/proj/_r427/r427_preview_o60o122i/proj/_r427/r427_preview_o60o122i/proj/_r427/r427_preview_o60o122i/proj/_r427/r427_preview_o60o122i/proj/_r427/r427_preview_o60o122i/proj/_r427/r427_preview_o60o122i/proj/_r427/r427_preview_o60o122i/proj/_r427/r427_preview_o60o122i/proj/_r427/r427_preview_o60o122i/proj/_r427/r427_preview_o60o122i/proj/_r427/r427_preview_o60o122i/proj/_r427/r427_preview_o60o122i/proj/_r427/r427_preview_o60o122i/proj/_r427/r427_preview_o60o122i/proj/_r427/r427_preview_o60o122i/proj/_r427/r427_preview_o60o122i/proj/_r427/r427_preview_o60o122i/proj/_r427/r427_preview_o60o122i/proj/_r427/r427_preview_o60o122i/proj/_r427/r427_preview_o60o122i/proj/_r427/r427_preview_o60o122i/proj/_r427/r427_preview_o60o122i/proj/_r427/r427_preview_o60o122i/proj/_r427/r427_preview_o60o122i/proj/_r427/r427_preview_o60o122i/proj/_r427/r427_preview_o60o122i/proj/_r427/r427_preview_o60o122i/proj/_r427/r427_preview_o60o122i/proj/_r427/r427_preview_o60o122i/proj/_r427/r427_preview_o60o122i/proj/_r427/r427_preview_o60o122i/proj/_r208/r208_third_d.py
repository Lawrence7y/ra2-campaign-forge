# -*- coding: utf-8 -*-
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T0=P.B['.text']['lo']; T1=P.B['.text']['hi_file']
INS=[]; off=T0
while off<T1:
    term=min(T1,off+0x10000)
    for t in md.disasm_lite(P.RAW[P.r2o(off):P.r2o(term)],off): INS.append(t)
    off=term
IDX={i[0]:k for k,i in enumerate(INS)}
TGT=set()
for (a,sz,mn,op) in INS:
    if mn in ('call','jmp') and re.match(r'^0x[0-9a-f]+$',op.strip()):
        v=int(op.strip(),16)
        if v and P.where(v)=='.text': TGT.add(v)
def body(a,cap=4000):
    o=P.r2o(a); out=[]
    for i in md.disasm(P.RAW[o:o+cap*8],a):
        out.append(i)
        if i.mnemonic.startswith('ret'):
            k=len(out)
            if k<len(INS) and (INS[k][2]=='nop' or INS[k][2]=='int3' or INS[k][0] in TGT or INS[k][2].startswith('ret')): break
    return out
# enclosing of 0x406cb5
def encl(a):
    k=IDX.get(a)
    if k is None: return None
    j=k
    while j>0:
        j-=1
        if INS[j][2].startswith('ret'):
            nx=INS[j+1] if j+1<len(INS) else None
            if nx and (nx[2]=='nop' or nx[2]=='int3' or nx[0] in TGT or nx[2].startswith('ret')): return nx[0]
    return None
for a in (0x406cb5,0x406cd9,0x406d14,0x406d19):
    print('site %#x -> enclave entry ~ %s'%(a,hex(encl(a)) if encl(a) else None))
for e in (0x406ce1,):
    b=body(e); print('\n=== %#x : %d insn'%(e,len(b)))
    for i in b: print('  %x  %-8s %s'%(i.address,i.mnemonic,i.op_str))
# .data dword refs to 0x406ce1 / 0x406c90 etc
def dwref(f):
    hits=[]
    for sn in ('.rdata','.data'):
        s=P.B[sn]; k=s['rawsize']//4
        w=struct.unpack_from('<%dI'%k,P.RAW,s['rawptr'])
        for i2,x in enumerate(w):
            if x==f: hits.append((sn,s['lo']+4*i2))
    return hits
for f in (0x406ce1,0x752290,0x752ad0,0x763610,0x763690):
    print('dwref %#x ->'%f, [(s,hex(v)) for s,v in dwref(f)])
# 0x763690 identity
print('\n=== 0x763690 ===')
for i in body(0x763690): print('  %x  %-8s %s'%(i.address,i.mnemonic,i.op_str))
print('\n=== 0x528a10 (INI read) first 20 ===')
for i in body(0x528a10)[:20]: print('  %x  %-8s %s'%(i.address,i.mnemonic,i.op_str))
