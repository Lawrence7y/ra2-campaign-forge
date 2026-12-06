# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
secs=X.SECS
def off2va(off):
    for s in secs:
        rp=s.get('rawptr'); rs=s.get('rawsize'); l=s.get('lo',s.get('va'))
        if rp<=off<rp+rs: return l+(off-rp)
    return None
print('=== cstr 0x7f9858 ===',repr(X.cstr_at(0x7f9858,32)))
print('=== dword ref sites (VA) for name strings ===')
for v in (0x7f97dc,0x7f97d0,0x7f97c4,0x7f97b8,0x7f97ac,0x7f97a4,0x7f9858):
    p=struct.pack('<I',v); hits=[];i=0
    while True:
        i=R.find(p,i)
        if i<0: break
        hits.append((hex(i),hex(off2va(i)) if off2va(i) else None)); i+=1
    print('  0x%x -> %s'%(v,hits))
print('=== 0x87c484 usage windows ===')
for a in (0x7cdb75,0x7cdccb,0x7cdd1e,0x7cddbd,0x7cde6a,0x7cde75):
    print('--',hex(a))
    o=X.r2o(a-0x14)
    for i in X.md_d.disasm(R[o:o+0x30],a-0x14): print('   %08x %-8s %s'%(i.address,i.mnemonic,i.op_str))
