# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def d(va,n=60):
    o=r2o(va)
    if o is None: return []
    return list(md.disasm(RAW[o:o+n*8],va))[:n]
def cfg(ent,span,lim=400):
    seen={};work=[ent]
    while work:
        a=work.pop()
        while len(seen)<lim:
            if a in seen or not(ent<=a<ent+span): break
            o=r2o(a); ii=None
            for i in md.disasm(RAW[o:o+16],a): ii=i;break
            if ii is None: break
            seen[a]=ii; m,ops=ii.mnemonic,ii.op_str
            if m=='jmp':
                if ops.startswith('0x'):
                    t=int(ops,16)
                    if ent<=t<ent+span: work.append(t)
                break
            if m.startswith('j') and ops.startswith('0x'):
                t=int(ops,16)
                if ent<=t<ent+span: work.append(t)
            if m.startswith('ret'): break
            a=ii.address+ii.size
    return [seen[k] for k in sorted(seen)]
def show(va,label,n=40):
    print('--- %s 0x%08x ---'%(label,va))
    for i in d(va,n):
        print('   0x%08x  %-24s %-8s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
for va,lb in ((0x429210,'slot0/QI'),(0x429270,'slot3/CreateInstance'),(0x4e8240,'slot1'),(0x4e8250,'slot2'),(0x4e8260,'slot4')):
    show(va,lb,24)
print("=== raw 0xe7ce6 -> VA ===")
for s in P.SECS:
    if s['rawptr']<=0xe7ce6<s['rawptr']+s['rawsize']:
        print('  VA=0x%x in %s'%(s['lo']+(0xe7ce6-s['rawptr']),s['name']))
print("=== static init around 0x4e7c80..0x4e7d20 ===")
o=r2o(0x4e7c80); print('  bytes:',RAW[o:0x4e7d20-o+o].hex())
for i in d(0x4e7c80,40): print('   0x%08x  %-22s %-8s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print("=== 0xa8e8c8 dword sites ===")
hits=[]
for i in range(0,len(RAW)-4):
    if struct.unpack_from('<I',RAW,i)[0]==0xa8e8c8:
        va=None
        for s in P.SECS:
            if s['rawptr']<=i<s['rawptr']+s['rawsize']: va=s['lo']+(i-s['rawptr']); break
        hits.append(va)
print('  count=%d'%len(hits),[hex(x) if x else None for x in hits])
print("=== 0x6bc420 registration first-call decode ===")
for i in d(0x6bc420,30): print('   0x%08x  %-22s %-8s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
