# -*- coding: utf-8 -*-
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
from pe185 import RAW, SECS, B, r2o, dw, sec_of
import capstone
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
P=print
T=B['.text']; TLO=T['lo']; THI=T['hi_file']
def byt(va,n):
    o=r2o(va)
    return None if o is None else RAW[o:o+n]
def ins_at(va,n=2):
    o=r2o(va)
    if o is None: return ["<BSS/unmapped>"]
    out=[]
    for ins in md.disasm(RAW[o:o+32], va):
        out.append("%08x %-8s %s"%(ins.address,ins.mnemonic,ins.op_str)); 
        if len(out)>=n: break
    return out
def cls(va): 
    s=sec_of(va)
    if s: return s
    return 'BSS/virt-only' if any(x['lo']<=va<x['hi_virt'] for x in SECS) else 'other'
def slots(vt,lim=200):
    n=0
    for i in range(lim):
        x=dw(vt+4*i)
        if x is not None and TLO<=x<THI: n+=1
        else: break
    return n,[dw(vt+4*i) for i in range(n+1)]
def strfind(s):
    pat=s.encode(); out=[]
    for sec in SECS:
        blob=RAW[sec['rawptr']:sec['rawptr']+sec['rawsize']]
        i=blob.find(pat)
        while i>=0:
            out.append((sec['lo']+i,sec['name'])); i=blob.find(pat,i+1)
    return out
def refs(val,cap=8):
    pat=struct.pack('<I',val); out=[]
    for sec in SECS:
        blob=RAW[sec['rawptr']:sec['rawptr']+sec['rawsize']]
        i=blob.find(pat)
        while i>=0:
            out.append(sec['lo']+i); i=blob.find(pat,i+1)
    return out[:cap],len(out)
def td_at(va):
    b=byt(va,8+120)
    if not b: return None
    vf,sp=struct.unpack_from('<II',b,0)
    e=b.find(b'\0',8)
    return "%08x|spare=%08x|name=%s"%(vf,sp,b[8:e].decode('latin1','replace'))

P("### C2/C7 RTTI string anchors")
for s in ['.?AVTiberianSunClassFactory@@','.?AVApplicationClass@@','.?AVMouseClass@@','.?AVGScreenClass@@','.?AVIClassFactory@@','.?AVIUnknown@@','.?AVtype_info@@']:
    h=strfind(s)
    for va,sec in h[:4]:
        P(" '%s' @ %08x (%s)  TD@%08x -> %s  refs_to_TD=%s"%(s,va,sec,va-8,td_at(va-8),refs(va-8,10)))

P("\n### C1 vtable 0x7ea564 exact")
n,v=slots(0x7ea564)
P(" slots=%d vals=%s  dword@+%d=%08x cls=%s"%(n,[hex(x) for x in v],4*n,dw(0x7ea564+4*n),cls(dw(0x7ea564+4*n))))
P(" thunk bodies:")
for a in v[:n]:
    P("   %08x: %s"%(a," ; ".join(ins_at(a,3))))

P("\n### C2 COL for 0x7ea564")
P(" dw(0x7ea560)=%08x cls=%s bytes=%s"%(dw(0x7ea560),cls(dw(0x7ea560)),byt(dw(0x7ea560),24).hex() if byt(dw(0x7ea560),24) else None))
col=dw(0x7ea560)
if col:
    d=[dw(col+4*i) for i in range(6)]
    P(" COL dwords: sig=%d off=%08x cd=%08x pTD=%08x pCHD=%08x next=%08x"%(d[0],d[1],d[2],d[3],d[4],d[5]))
    P(" pTD sec=%s -> %s"%(cls(d[3]), td_at(d[3])))
    chd=d[4]
    if chd:
        P(" CHD: sig=%d attr=%08x nBase=%d pBaseArr=%08x"%(dw(chd),dw(chd+4),dw(chd+8),dw(chd+12)))
        ba=dw(chd+12)
        for k in range(dw(chd+8)):
            bcd=dw(ba+4*k); ptd=dw(bcd) if bcd else None
            P("  base[%d] BCD=%08x nContained=%s pTD=%08x %s"%(k,bcd,dw(bcd+4) if bcd else None,ptd or 0,td_at(ptd) if ptd else None))
    # also find COL that references this very vtable (via pVFTable field absent) - report refs to COL
    r,c=refs(col,12); P(" refs to COL %08x: n=%d %s"%(col,c,[hex(x) for x in r]))

P("\n### C7 object 0x89a29c")
P(" cls(0x89a29c)=%s dw=%s"%(cls(0x89a29c),dw(0x89a29c)))
P(" installer 0x429200 body:")
for s in ins_at(0x429200,3): P("   "+s)
P(" prev bytes @0x4291f0:",byt(0x4291f0,16).hex())
vt=0x7e36d4
n,v=slots(vt); P(" vt 0x7e36d4 slots=%d vals=%s dword@+%d=%08x cls=%s"%(n,[hex(x) for x in v],4*n,dw(vt+4*n),cls(dw(vt+4*n))))
P(" dw(0x7e36d0)=%08x cls=%s"%(dw(0x7e36d0),cls(dw(0x7e36d0))))
g=byt(0x7e36c0,16); P(" bytes@0x7e36c0:",g.hex())
a,b2,c2,rest=struct.unpack('<IHH8s',g)
P(" guid={%08X-%04X-%04X-%s-%s}"%(a,b2,c2,rest[:2].hex().upper(),rest[2:].hex().upper()))
P(" refs to 0x7e36c0:",refs(0x7e36c0,10))
P(" dwords 0x7e36b4..0x7e36d4:", " ".join("%08x"%dw(x) for x in range(0x7e36b4,0x7e36d4,4)))

P("\n### C4 padding test on all c7-05-c3 hits")
blob=RAW[T['rawptr']:T['rawptr']+T['rawsize']]
hits=[]; i=blob.find(b'\xc7\x05')
while i>=0:
    if i+11<=len(blob) and blob[i+10]==0xc3:
        hits.append(TLO+i)
    i=blob.find(b'\xc7\x05',i+1)
P(" total hits=%d"%len(hits))
minimal=[]
for a in hits:
    o=r2o(a)
    prev=RAW[o-8:o]; nxt=RAW[o+11:o+16]
    padv=0
    for k in range(len(prev)-1,-1,-1):
        if prev[k] in (0xcc,0x90): padv+=1
        else: break
    nadv=0
    for k in range(len(nxt)):
        if nxt[k] in (0xcc,0x90): nadv+=1
        else: break
    if padv>=2 and nadv>=2:
        minimal.append((a,padv,nadv,dw(a+2),dw(a+6),a%16))
P(" minimal(prevpad>=2 & nextpad>=2)=%d"%len(minimal))
for a,p,q,t,im,al in minimal:
    P("   %08x prevpad=%d nextpad=%d [%08x]<-%08x tgtcls=%s immcls=%s align16=%d"%(a,p,q,t,im,cls(t),cls(im),al))
