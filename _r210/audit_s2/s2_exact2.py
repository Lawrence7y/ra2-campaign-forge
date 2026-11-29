# -*- coding: utf-8 -*-
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
from pe185 import RAW, SECS, B, r2o, dw, sec_of
import capstone
md=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
P=print
T=B['.text']; TLO=T['lo']; THI=T['hi_file']
def byt(va,n):
    o=r2o(va); return None if o is None else RAW[o:o+n]
def cls(va):
    s=sec_of(va)
    if s: return s
    return 'BSS/virt' if any(x['lo']<=va<x['hi_virt'] for x in SECS) else 'other'
def slots(vt,lim=400):
    n=0
    for i in range(lim):
        x=dw(vt+4*i)
        if x is not None and TLO<=x<THI: n+=1
        else: break
    return n,[dw(vt+4*i) for i in range(n+1)]
def td_at(va):
    b=byt(va,140)
    if not b: return None
    e=b.find(b'\0',8)
    return "vf=%08x name=%s"%(struct.unpack_from('<I',b,0)[0], b[8:e].decode('latin1','replace'))
def col(va):
    d=[dw(va+4*i) for i in range(6)]
    ptd=d[3]; pchd=d[4]; out="COL %08x sig=%s off=%#x cd=%#x next=%#x pTD=%08x -> %s"%(va,d[0],d[1],d[2],d[5],ptd,td_at(ptd) if ptd else None)
    if pchd:
        nb=dw(pchd+8); ba=dw(pchd+12)
        out+="\n    CHD %08x sig=%s attr=%#x nBase=%s arr=%08x"%(pchd,dw(pchd),dw(pchd+4),nb,ba)
        for k in range(nb if isinstance(nb,int) and nb<16 else 0):
            bcd=dw(ba+4*k); pt=dw(bcd) if bcd else None
            out+="\n      [%d] BCD=%08x nCont=%s TD=%08x %s"%(k,bcd,dw(bcd+4) if bcd else None,pt or 0,td_at(pt) if pt else None)
    return out
def dis(va,n=1,cap=200):
    o=r2o(va); out=[]
    for ins in md.disasm(RAW[o:o+n],va):
        out.append(ins); 
    return out
def show(va,n,cap=80):
    o=r2o(va)
    for ins in md.disasm(RAW[o:o+n],va):
        P("   %08x  %-8s %s"%(ins.address,ins.mnemonic,ins.op_str)); cap-=1
        if cap<=0: break

P("### C4: bytes before the two 0x75xxxx hit")
for a in (0x753a3a,0x753aba):
    P(" %08x prev16=%s  at=%s next8=%s"%(a,byt(a-16,16).hex(),byt(a,11).hex(),byt(a+11,8).hex()))
P(" (compare: 0x429200 prev16=%s ; 0x4e7ce0 prev16=%s)"%(byt(0x429200-16,16).hex(),byt(0x4e7ce0-16,16).hex()))

P("\n### C6: region around 0x815da0..0x816340")
for va in range(0x815da0,0x815dd0,4):
    x=dw(va); P("  %08x: %s %s"%(va,"%08x"%x if x else "00000000",cls(x) if x else ''))
run=0; startv=None; runs=[]
for i in range(0,(0x816400-0x815da8)//4):
    va=0x815da8+4*i; x=dw(va); ok=(x is not None and TLO<=x<THI)
    if ok:
        if run==0: startv=va
        run+=1
    else:
        if run>=3: runs.append((startv,run))
        run=0
if run>=3: runs.append((startv,run))
P(" runs>=3 dwords: %s"%[(hex(a),n) for a,n in runs])
P(" bytes 0x815da4..0x815dac:",byt(0x815da4,8).hex())
# 0x812000 backwards context: is there a previous table ending at 0x812000?
P(" dwords 0x811fe0..0x812010:", " ".join("%08x:%s"%(v,"%08x"%dw(v) if dw(v) else '0') for v in range(0x811fe0,0x812014,4)))
# check table tail 0x815d90..0x815da8
P(" dwords 0x815d90..0x815da8:", " ".join("%08x:%s"%(v,"%08x"%dw(v) if dw(v) else '0') for v in range(0x815d90,0x815da8,4)))

P("\n### C7 RTTI COL for vtable 0x7e36d4")
P(" "+col(0x7fbc18))
P(" dw(0x7e36d4-4)=%08x  cls=%s"%(dw(0x7e36d4-4),cls(dw(0x7e36d4-4))))

P("\n### C8: all c7-05 stores targeting 0x87f7e8")
pat=b'\xc7\x05'+struct.pack('<I',0x87f7e8)
blob=RAW[T['rawptr']:T['rawptr']+T['rawsize']]
hits=[]; i=blob.find(pat)
while i>=0:
    hits.append(TLO+i); i=blob.find(pat,i+1)
P(" count=%d"%len(hits))
for a in hits:
    imm=dw(a+6)
    P("  store@%08x imm=%08x cls=%s"%(a,imm,cls(imm)))
for a in (0x40d1b2,0x4f4233,0x4f4c0b):
    P(" site %08x bytes=%s ; decoded:"%(a,byt(a-6,14).hex()))
    show(a-6,14,4)
for vt in (0x7e1964,0x7ea6fc):
    n,v=slots(vt)
    pv=dw(vt-4)
    P(" vt=%08x slots=%d first=%s"%(vt,n,[hex(x) for x in v[:3]]))
    P("   "+col(pv) if pv else "   no COL")

P("\n### C9: 0x429270 CreateInstance")
show(0x429270,0x180,90)
P("\n### C10: 0x429210 QueryInterface")
show(0x429210,0x80,40)
for g in (0x7e36c0,0x7f7c90,0x7f7ca0,0x7ea6e8):
    b=byt(g,16)
    if b:
        a1,b1,c1,rest=struct.unpack('<IHH8s',b)
        P("  guid %08x = {%08X-%04X-%04X-%s-%s}"%(g,a1,b1,c1,rest[:2].hex().upper(),rest[2:].hex().upper()))
