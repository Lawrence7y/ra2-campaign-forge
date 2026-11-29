# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
T=P.B['.text']; RD=P.B['.rdata']
n0=r2o(T['lo']); n1=r2o(T['hi_file']); TLO=T['lo']
def isr(v): return v is not None and RD['lo']<=v<RD['hi_file']
def bss(v): return v is not None and any(s['lo']<=v<s['hi_virt'] for s in P.SECS) and r2o(v) is None
def tdname(td):
    o=r2o(td+8)
    if o is None: return None
    e=RAW.find(b'\0',o,o+300)
    if e<0: return None
    s=RAW[o:e].decode('latin1')
    return s if s.startswith('.?A') else None
def colof(vt):
    c=dw(vt-4)
    if c is None: return (None,None)
    o=r2o(c)
    if o is None: return (None,None)
    sig,off,cd,td,chd=struct.unpack_from('<IIIII',RAW,o)
    return (c,tdname(td))
# --- collect sites ---
sites=[]; i=n0
CH=0x10000
while i<n1:
    j=min(i+CH,n1)
    for a,size,mn,ops in md.disasm_lite(RAW[i:j],TLO+(i-n0)):
        if mn=='mov' and ops.startswith('dword ptr [0x'):
            try:
                l,rr=ops.split('], '); dst=int(l[13:],16); val=int(rr,16)
            except Exception: continue
            if bss(dst): sites.append((a,dst,val))
    i=j
n_rd=[s for s in sites if isr(s[2])]
vt_ok=[s for s in n_rd if colof(s[2])[1]]
print('== mov [BSS],imm32 : total=%d  value-in-.rdata=%d  value-has-valid-COL/TD=%d =='%(len(sites),len(n_rd),len(vt_ok)))
names={}
for a,d,v in vt_ok:
    c,nm=colof(v); names.setdefault(nm,[]).append((a,d,v))
print('== distinct classes installed into BSS slots: %d =='%len(names))
for nm in sorted(names):
    lst=names[nm]
    print('   %-70s vt=0x%08x slots=%d'%(nm,lst[0][2],len(lst)))
    for a,d,v in lst[:3]: print('       site 0x%08x -> [0x%06x]'%(a,d))
print()
print('== the 5 trivial mov+ret installers, resolved ==')
def body(va,lim=6):
    o=r2o(va); out=[]
    for k in md.disasm(RAW[o:o+lim*8],va):
        out.append(k)
        if k.mnemonic.startswith('ret'): break
    return out
for a,d,v in ((0x429200,0x89a29c,0x7e36d4),(0x4e7ce0,0xa8e8c8,0x7ea564),(0x4e7de0,0xa8ece0,0x7ea57c),(0x753a3a,0xb2d928,0x7e2198),(0x753aba,0xb2d7f0,0x7e2198)):
    b=body(a); c,nm=colof(v)
    print('   0x%08x: %s | [0x%06x]=0x%08x COL=0x%x name=%s'%(a,' ; '.join('%s %s'%(k.mnemonic,k.op_str) for k in b),d,v,c or 0,nm))
print()
print('== .data static-init table 0x812004..0x815da4 ==')
lo,hi=0x812004,0x815da4
cnt=(hi-lo)//4
print('   entries=%d  (hi_excl=0x%x, terminator dword=0x%08x)'%(cnt,hi,dw(hi) or 0))
targets=[dw(lo+4*k) for k in range(cnt)]
alltext=all(T['lo']<=t<T['hi_file'] for t in targets)
print('   all entries are .text VA: %s ; min=0x%x max=0x%x'%(alltext,min(targets),max(targets)))
# how many of them are trivial mov+ret stubs that install a BSS vptr
triv=0; inst=[]
for t in targets:
    b=body(t)
    if len(b)==2 and b[0].mnemonic=='mov' and b[1].mnemonic=='ret':
        triv+=1
        ops=b[0].op_str
        if ops.startswith('dword ptr [0x'):
            try:
                l,rr=ops.split('], '); dst=int(l[13:],16); val=int(rr,16)
                if bss(dst) and colof(val)[1]: inst.append((t,dst,val,colof(val)[1]))
            except Exception: pass
print('   trivial (mov+ret) entries=%d ; of which install a valid COL vptr into BSS=%d'%(triv,len(inst)))
for t,d,v,nm in inst[:40]: print('      stub 0x%08x [0x%06x]=0x%08x %s'%(t,d,v,nm))
print('   0x4e7ce0 index=%d'%((0x8132b8-lo)//4))
# consumer
print()
print('== CRT consumer 0x7cbed3 ==')
for k in md.disasm(RAW[r2o(0x7cbed3):r2o(0x7cbed3)+0x90],0x7cbed3):
    print('   0x%08x %-20s %-7s %s'%(k.address,k.bytes.hex(),k.mnemonic,k.op_str))
