#!/usr/bin/env python3
# R282 main: independent recomputation of the three corrections + one caveat raised by audit #945.
# (rule D: never take an auditor conclusion on faith)
import sys, struct
sys.path.insert(0,'_r279')
from common import B, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
res=[]
def chk(n,c,e=''):
    res.append((n,bool(c))); print('  %-64s %s %s'%(n,'PASS' if c else 'FAIL',e))
tb=sec_of(0x401000)[1]; text=B[tb:tb+0x3df38d]

print('=== C1 (audit A5 correction): ctor 0x410170 store sequence, final state ===')
o=sec_of(0x410170)[1]
seq=[]
for ins in md.disasm(B[o:o+0x50],0x410170):
    if ins.mnemonic=='mov' and ins.operands and ins.operands[0].type==X86_OP_MEM:
        m=ins.operands[0].mem
        if ins.operands[1].type==2 and m.disp in (0,4,8,12):
            seq.append((ins.address,m.disp,ins.operands[1].imm))
for a,d,imm in seq: print('   0x%x  [obj+0x%x] <- 0x%x'%(a,d,imm))
final={}
dead=[]
for a,d,imm in seq:
    if d in final: dead.append((hex(a),d,hex(final[d])))
    final[d]=imm
print('   final:', {k:hex(v) for k,v in sorted(final.items())})
print('   overwritten (dead stores):', dead)
chk('C1 ctor 0x410170 leaves class views at +8/+0xc',
    final[8]==0x7e1f2c and final[0xc]==0x7e1f24)
chk('C1 standalone interface views installed then overwritten (2 dead stores)', len(dead)==2)

print('=== C2 (audit A6 correction): 0x7e1f70 slot index in vtable 0x7e1f50 ===')
# extent by next COL-pointer slot
def cols():
    r=[]
    for sec in ('.rdata','.data'):
        b,sp=raw_span(sec)
        for va in range(b,b+sp-0x14+1,4):
            if dw(va)!=0: continue
            td=dw(va+0xc)
            if td is None or dw(td)!=TIVFT: continue
            r.append(va)
    return set(r)
CS=cols()
nxt=None
for va in range(0x7e1f50,0x7e2000,4):
    if dw(va) in CS: nxt=va; break
print('   vtable 0x7e1f50 ends at next COL-ptr slot 0x%x -> %d slots'%(nxt,(nxt-0x7e1f50)//4))
k=(0x7e1f70-0x7e1f50)//4
print('   0x7e1f70 index (0-based) = %d  (1-based %d)'%(k,k+1))
chk('C2 0x7e1f70 is 0-based slot 8, 1-based slot 9', k==8)
chk('C2 0x4105a0 sits in that slot', dw(0x7e1f70)==0x4105a0)

print('=== C3 (audit A8 correction): default fall-through of 0x6d1770 ===')
o=sec_of(0x6d17c0)[1]
for ins in md.disasm(B[o:o+0x60],0x6d17c0):
    print('   0x%x  %-22s %s %s'%(ins.address,ins.bytes.hex(' '),ins.mnemonic,ins.op_str))
print('   -> 0x6d17ef bytes:', B[sec_of(0x6d17ef)[1]:sec_of(0x6d17ef)[1]+5].hex(' '))
tail=B[sec_of(0x6d17ef)[1]:sec_of(0x6d17ef)[1]+4]
chk('C3 default path is xor al,al; ret 8 (returns FALSE)', tail==b'\x32\xc0\xc2\x08')

print('=== C4 (audit A3 caveat): are the 5731 C7 matches on real instruction boundaries? ===')
# build instruction boundary bitmap via disasm_lite streaming (low memory)
N=0x3df38d
bm=bytearray(N)
pos=0; tot=0
while pos<N:
    chunk=text[pos:pos+0x8000]
    for a,sz,mn,op in md.disasm_lite(chunk,0x401000+pos):
        bm[a-0x401000]=1; tot+=1
    pos+=0x8000
    del chunk
print('   instructions in bitmap: %d'%tot)
# recompute candidate set, check boundary
raws=[]; i=0
import collections
CS_SET=CS
COLINFO={}
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-0x14+1,4):
        if dw(va)!=0: continue
        td=dw(va+0xc)
        if td is None or dw(td)!=TIVFT: continue
        COLINFO[va]=(dw(va+4),)
VT={}
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-4,4):
        v=dw(va)
        if v in COLINFO:
            nv=dw(va+4)
            if nv is not None and 0x401000<=nv<0x401000+N: VT[va+4]=v
sites=0; off_bound=[]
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
                imm=struct.unpack_from('<i',text,p)[0]
                if imm in VT:
                    sites+=1
                    if not bm[i]: off_bound.append(hex(0x401000+i))
    i+=1
print('   C7 vptr-store candidates: %d ; off instruction boundary: %d %s'%(sites,len(off_bound),off_bound))
chk('C4 candidate count still 5731', sites==5731)
print()
print('TOTAL %d, FAIL %d'%(len(res),sum(1 for _,ok in res if not ok)))
print('SELF_TEST: %s'%('ALL PASS' if all(ok for _,ok in res) else 'FAIL '+str([n for n,ok in res if not ok])))
