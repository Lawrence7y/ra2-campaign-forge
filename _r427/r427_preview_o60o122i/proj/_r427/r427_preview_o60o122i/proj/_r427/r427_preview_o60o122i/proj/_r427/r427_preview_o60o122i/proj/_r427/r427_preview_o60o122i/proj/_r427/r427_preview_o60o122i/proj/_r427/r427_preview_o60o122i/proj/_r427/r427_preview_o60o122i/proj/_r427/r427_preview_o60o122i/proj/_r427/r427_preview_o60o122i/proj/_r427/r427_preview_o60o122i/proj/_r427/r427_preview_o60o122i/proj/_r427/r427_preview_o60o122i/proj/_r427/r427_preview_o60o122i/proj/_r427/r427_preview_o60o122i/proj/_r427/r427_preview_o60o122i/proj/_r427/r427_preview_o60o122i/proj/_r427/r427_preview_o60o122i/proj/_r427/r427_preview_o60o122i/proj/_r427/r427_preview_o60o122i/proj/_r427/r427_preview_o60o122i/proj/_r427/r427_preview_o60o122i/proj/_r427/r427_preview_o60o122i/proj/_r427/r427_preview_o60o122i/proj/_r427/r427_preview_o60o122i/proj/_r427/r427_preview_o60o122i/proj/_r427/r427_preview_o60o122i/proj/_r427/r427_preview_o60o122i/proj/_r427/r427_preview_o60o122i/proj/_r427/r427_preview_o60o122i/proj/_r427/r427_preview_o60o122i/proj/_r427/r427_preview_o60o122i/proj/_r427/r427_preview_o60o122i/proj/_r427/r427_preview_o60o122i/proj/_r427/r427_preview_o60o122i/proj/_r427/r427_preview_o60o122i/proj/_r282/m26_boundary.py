#!/usr/bin/env python3
# R282 main: C4 redo. Self-caught defect #4: the boundary bitmap in m25 streamed disasm_lite over
# 64KB chunks WITHOUT overlap, so any instruction straddling a chunk edge was lost and every later
# site in that chunk got flagged. Fix: re-sweep each chunk from (chunk_start - 15) and keep only
# instructions that START at or after chunk_start.
import sys, struct, collections
sys.path.insert(0,'_r279')
from common import B, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
tb=sec_of(0x401000)[1]; N=0x3df38d; text=B[tb:tb+N]
bm=bytearray(N); tot=0
pos=0
while pos<N:
    st=max(0,pos-15)
    end=min(N,pos+0x8000)
    for a,sz,mn,op in md.disasm_lite(text[st:end], 0x401000+st):
        i=a-0x401000
        if i>=pos:
            bm[i]=1; tot+=1
    pos+=0x8000
print('instructions on boundary bitmap: %d'%tot)
COLINFO=set()
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-0x14+1,4):
        if dw(va)!=0: continue
        td=dw(va+0xc)
        if td is None or dw(td)!=TIVFT: continue
        COLINFO.add(va)
VT={}
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-4,4):
        v=dw(va)
        if v in COLINFO:
            nv=dw(va+4)
            if nv is not None and 0x401000<=nv<0x401000+N: VT[va+4]=v
sites=0; off=[]
i=0
while True:
    i=text.find(b'\xc7',i)
    if i<0: break
    if i+7<=len(text):
        modrm=text[i+1]; mod=modrm>>6; reg=(modrm>>3)&7; rm=modrm&7
        if reg==0 and mod!=3:
            p=i+2
            if rm==4: p+=1
            if mod==0 and rm==5: p+=4
            elif mod==1: p+=1
            elif mod==2: p+=4
            if p+4<=len(text):
                if struct.unpack_from('<i',text,p)[0] in VT:
                    sites+=1
                    if not bm[i]: off.append(hex(0x401000+i))
    i+=1
print('C7 vptr-store candidates %d ; OFF-BOUNDARY %d %s'%(sites,len(off),off))
print('CONTROL: total .text byte positions flagged as boundary = %d'%sum(bm))
