# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
def nm(td):
    o=r2o(td+8)
    if o is None: return None
    e=RAW.find(b'\0',o,o+300)
    return RAW[o:e].decode('ascii','replace')
print("== .rdata 0x802700..0x802400 dword map ==")
for a in range(0x802300,0x802400,4):
    v=dw(a)
    print('  0x%06x = 0x%08x %-10s %s'%(a,v,sec(v) or '-', nm(v) if v and r2o(v) and (0x820000<=v<0x860000) else ''))
print()
print("== decode COL chain for vt 0x7ea564 ==")
col=dw(0x7ea564-4); o=r2o(col)
sig,off,cd,td,chd=struct.unpack_from('<IIIII',RAW,o)
print(' COL 0x%x: sig=%d off=%d cdOffset=0x%x pTD=0x%x pCHD=0x%x'%(col,sig,off,cd,td,chd))
print(' TD 0x%x name=%s'%(td,nm(td)))
o=r2o(chd); cs,attr,nb,ba=struct.unpack_from('<IIII',RAW,o)
print(' CHD 0x%x: sig=%d attr=0x%x numBase=%d pBaseArray=0x%x'%(chd,cs,attr,nb,ba))
for i in range(nb):
    p=dw(ba+4*i)
    o2=r2o(p)
    btd,ncb,md_mdisp,md_pdisp,md_vdisp,battr=struct.unpack_from('<IIIIII',RAW,o2)
    print('   base[%d] BCD@0x%x: pTD=0x%x numContainedBase=%d mdisp=%d pdisp=%d vdisp=%d attr=0x%x name=%s'%(
        i,p,btd,ncb,md_mdisp,md_pdisp,md_vdisp,battr,nm(btd)))
print()
print("== how many vtables reference COL 0x8023b8 (i.e. same TD) ==")
tgt=struct.pack('<I',0x8023b8); i=RAW.find(tgt); hits=[]
while i>=0:
    if i%4==0:
        va=None
        for s in P.SECS:
            if s['rawptr']<=i<s['rawptr']+s['rawsize']: va=s['lo']+(i-s['rawptr']); break
        hits.append((i,va))
    i=RAW.find(tgt,i+1)
print('  n=%d'%len(hits),[(hex(i),hex(v) if v else None) for i,v in hits])
print()
print("== CreateInstance 0x429270 full CFG ==")
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def cfg(ent,span,lim=300):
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
b=cfg(0x429270,0x200)
print('  CFG %d insn'%len(b))
for i in b: print('   0x%08x %-22s %-7s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
