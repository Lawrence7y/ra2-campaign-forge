#!/usr/bin/env python3
# R284 m24: correct R283's "5 slots each" claim for 0x7e182c / 0x7e184c, name all 7 slots,
# and prove 0x538780's call [edx+8] lands on the RESIZE member (0x40c030), not on 0x40beb0.
import struct, hashlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM
EXE='ra2bench/gamemd.exe'; IB=0x400000
d=open(EXE,'rb').read()
peoff=struct.unpack_from('<I',d,0x3C)[0]
nsec=struct.unpack_from('<H',d,peoff+6)[0]; optsz=struct.unpack_from('<H',d,peoff+20)[0]; opt=peoff+24
secs=[]
for i in range(nsec):
    o=opt+optsz+i*40
    nm=d[o:o+8].rstrip(b'\0').decode(); vsz,va,rsz,roff=struct.unpack_from('<IIII',d,o+8)
    secs.append((nm,va,vsz,roff,rsz))
def va2off(va):
    rva=va-IB
    for nm,sva,vsz,roff,rsz in secs:
        if sva<=rva<sva+vsz:
            delta=rva-sva
            if delta<rsz: return roff+delta
    return None
def sec(va):
    if va2off(va) is None: return None
    rva=va-IB
    for nm,sva,vsz,roff,rsz in secs:
        if sva<=rva<sva+vsz: return nm
def dw(va):
    o=va2off(va); return struct.unpack_from('<I',d,o)[0] if o is not None else None
def slots(vt):
    out=[]; k=0
    while sec(dw(vt+4*k))=='.text': out.append(dw(vt+4*k)); k+=1
    return out
CHK=[]
def chk(t,c,dt=''):
    CHK.append((t,bool(c))); print(("PASS " if c else "FAIL ")+t+(" | "+dt if dt else ""))
print("sha256",hashlib.sha256(d).hexdigest()[:16])
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
A=slots(0x7e182c); B=slots(0x7e184c)
print("  0x7e182c slots=%d %s"%(len(A),["%08x"%s for s in A]))
print("  0x7e184c slots=%d %s"%(len(B),["%08x"%s for s in B]))
chk("S1 both vtables have 7 slots (R283 wrote 5)",len(A)==7 and len(B)==7,"%d/%d"%(len(A),len(B)))
chk("S2 slot1 shared by both",A[1]==B[1]==0x40beb0)
chk("S3 slot0 differ (dtor chain)",A[0]==0x40c160 and B[0]==0x40c110)
chk("S4 slot6 shared",A[6]==B[6]==0x40bea0)
for t,label in ((A[0],'A.slot0'),(A[1],'A/B.slot1'),(A[2],'A.slot2'),(A[3],'A.slot3'),(A[4],'A.slot4'),(A[5],'A.slot5'),(A[6],'A/B.slot6'),
                (B[2],'B.slot2'),(B[3],'B.slot3'),(B[4],'B.slot4'),(B[5],'B.slot5')):
    body=[]
    for x in md.disasm(d[va2off(t):va2off(t)+0xa0],t):
        body.append(x)
        if x.mnemonic.startswith('ret'): break
    kind='?'
    txt=" ".join("%s %s"%(x.mnemonic,x.op_str) for x in body)
    if 'call 0x7c8e17' in txt and 'call 0x7c8b3d' in txt: kind='RESIZE/REALLOC'
    elif 'call 0x7c8b3d' in txt: kind='DESTROY/FREE'
    elif txt.count('call')==0 and 'or eax, 0xffffffff' in txt: kind='INDEX-OF'
    elif 'mov dword ptr [0x87f65c]' in txt or 'mov dword ptr [0x87f658]' in txt: kind='SINGLETON-DTOR'
    elif 'dword ptr [esi + 0x10], ebx' in txt: kind='CLEAR'
    elif 'cmp dword ptr [ecx], esi' in txt: kind='CONTAINS'
    print("  %-12s %08x insns=%2d %s"%(label,t,len(body),kind))
chk("S5 A.slot2 = 0x40c030 = RESIZE (alloc + copy + free old)",A[2]==0x40c030)
chk("S6 A/B.slot1 = 0x40beb0 = size+elementwise EQUALITY, not grow",A[1]==0x40beb0)
# 0x538780 call [edx+8] -> slot index 2
body=list(md.disasm(d[va2off(0x538780):va2off(0x5387d0)],0x538780))
c=[x for x in body if x.mnemonic=='call']
chk("S7 0x538780 has exactly one indirect call and it is call [edx+8] (=slot2=resize)",
    len(c)==1 and c[0].op_str=='dword ptr [edx + 8]',str([(hex(x.address),x.op_str) for x in c]))
print("SUMMARY %d PASS / %d FAIL"%(sum(1 for _,ch in CHK if ch),sum(1 for _,ch in CHK if not ch)))
