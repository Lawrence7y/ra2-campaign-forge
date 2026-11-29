# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
T=P.B['.text']; RD=P.B['.rdata']
def gd(va):
    o=r2o(va)
    if o is None: return '(virt)'
    d1,d2,d3=struct.unpack_from('<IHH',RAW,o); b=RAW[o+8:o+16]
    return '{%08X-%04X-%04X-%s-%s}'%(d1,d2,d3,b[:2].hex().upper(),b[2:].hex().upper())
def tdname(td):
    o=r2o(td+8)
    if o is None: return None
    e=RAW.find(b'\0',o,o+300)
    s=RAW[o:e].decode('latin1') if e>0 else ''
    return s if s.startswith('.?A') else None
def rtti(vt):
    c=dw(vt-4)
    if c is None or r2o(c) is None: return (None,None,None)
    sig,off,cd,pTD,pCHD=struct.unpack_from('<IIIII',RAW,r2o(c))
    bases=[]
    if dw(pCHD) is not None and r2o(pCHD):
        cs,at,nb,ba=struct.unpack_from('<IIII',RAW,r2o(pCHD))
        if 0<nb<20:
            for k in range(nb):
                p=dw(ba+4*k)
                if p and r2o(p): bases.append(tdname(dw(p)))
    return (c,tdname(pTD),bases)
print("== object 1: 0x89a29c (vptr installed by 0x429200) ==")
print('   vt 0x7e36d4 ; preceded by GUID 0x7e36c0 =',gd(0x7e36c0))
print('   RTTI:',rtti(0x7e36d4))
n=0
while True:
    v=dw(0x7e36d4+n*4)
    if v is None or not (T['lo']<=v<T['hi_file']): break
    n+=1
print('   slots in .text:',n,'terminator=0x%08x'%(dw(0x7e36d4+n*4) or 0))
for k in range(n): print('     [%2d] 0x%08x'%(k,dw(0x7e36d4+4*k)))
print("== object 2: 0x87f7e8 (vptr written where?) ==")
print('   GUID 0x7ea6e8 =',gd(0x7ea6e8))
print('   dw(0x7ea6f8)=0x%x  RTTI(0x7ea6fc)='%(dw(0x7ea6f8) or 0),rtti(0x7ea6fc))
n=0
while True:
    v=dw(0x7ea6fc+n*4)
    if v is None or not (T['lo']<=v<T['hi_file']): break
    n+=1
print('   vt 0x7ea6fc slots in .text:',n,'term=0x%08x'%(dw(0x7ea6fc+n*4) or 0))
for k in range(n): print('     [%2d] 0x%08x'%(k,dw(0x7ea6fc+4*k)))
print("== who writes vptr 0x7e36d4 / 0x7ea6fc into BSS ==")
for val,lab in ((0x7e36d4,'ApplicationClass'),(0x7ea6fc,'obj2')):
    tgt=struct.pack('<I',val); i=RAW.find(tgt); out=[]
    while i>=0:
        for s in P.SECS:
            if s['rawptr']<=i<s['rawptr']+s['rawsize']:
                out.append(hex(s['lo']+(i-s['rawptr']))); break
        else: out.append('off:%x'%i)
        i=RAW.find(tgt,i+1)
    print('   0x%x (%s): %s'%(val,lab,out))
print("== 0x812000 / first table entries ==")
print('   dw(0x812000)=0x%08x  dw(0x812004)=0x%08x  dw(0x812008)=0x%08x'%(dw(0x812000) or 0,dw(0x812004) or 0,dw(0x812008) or 0))
print('   sec(0x812000)=',sec(0x812000))
print("== callers of 0x4e7de0 / 0x753a3a / 0x753aba / 0x429200 ==")
def relsite(t):
    n0=r2o(T['lo']); n1=r2o(T['hi_file']); TLO=T['lo']; res=[]
    i=n0
    while i<n1-4:
        if RAW[i] in (0xe8,0xe9):
            rel=struct.unpack_from('<i',RAW,i+1)[0]; va=TLO+(i-n0)
            if va+5+rel==t: res.append((hex(va),'E8' if RAW[i]==0xe8 else 'E9'))
        i+=1
    return res
for t in (0x4e7de0,0x753a3a,0x753aba,0x429200,0x4e7ce0):
    d=[v for v in (struct.pack('<I',t),) ]
    occ=[]
    i=RAW.find(d[0])
    while i>=0:
        for s in P.SECS:
            if s['rawptr']<=i<s['rawptr']+s['rawsize']: occ.append(hex(s['lo']+(i-s['rawptr']))); break
        i=RAW.find(d[0],i+1)
    print('   0x%08x rel32=%s dword-sites=%s'%(t,relsite(t),occ[:6]))
