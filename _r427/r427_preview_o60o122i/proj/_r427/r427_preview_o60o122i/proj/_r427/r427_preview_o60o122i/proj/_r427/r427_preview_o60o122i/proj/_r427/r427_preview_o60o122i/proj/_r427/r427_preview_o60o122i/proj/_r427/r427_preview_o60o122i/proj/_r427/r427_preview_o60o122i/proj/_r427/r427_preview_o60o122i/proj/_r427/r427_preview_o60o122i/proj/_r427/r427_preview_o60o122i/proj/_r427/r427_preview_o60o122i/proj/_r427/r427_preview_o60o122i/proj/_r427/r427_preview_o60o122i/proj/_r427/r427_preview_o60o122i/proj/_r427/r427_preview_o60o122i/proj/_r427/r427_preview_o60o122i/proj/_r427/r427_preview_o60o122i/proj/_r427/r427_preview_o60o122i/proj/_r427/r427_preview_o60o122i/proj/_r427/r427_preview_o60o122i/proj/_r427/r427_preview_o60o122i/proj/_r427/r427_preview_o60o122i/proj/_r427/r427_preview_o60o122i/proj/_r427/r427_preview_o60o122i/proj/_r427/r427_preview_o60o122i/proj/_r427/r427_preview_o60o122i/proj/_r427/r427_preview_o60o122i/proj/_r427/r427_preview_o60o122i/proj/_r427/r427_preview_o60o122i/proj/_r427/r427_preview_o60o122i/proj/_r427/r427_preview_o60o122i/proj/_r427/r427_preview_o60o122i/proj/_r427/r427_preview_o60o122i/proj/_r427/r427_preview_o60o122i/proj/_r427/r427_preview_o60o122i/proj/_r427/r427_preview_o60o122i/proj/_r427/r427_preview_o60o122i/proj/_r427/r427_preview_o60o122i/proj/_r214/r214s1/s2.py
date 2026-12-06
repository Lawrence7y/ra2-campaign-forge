# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
print('=== 0x87c360..0x87c400 dword + ascii ===')
o=X.r2o(0x87c360)
for k in range(0,0xa0,4):
    v=struct.unpack_from('<I',R,o+k)[0]
    print('0x%x %08x'%(0x87c360+k,v))
print('--- raw ascii 0x87c360..0x87c400 ---')
print(repr(R[o:o+0xa0]))
print('=== cstr at candidates ===')
for a in (0x87c370,0x87c374,0x87c378,0x87c3f8,0x87c400):
    print(hex(a),repr(X.cstr_at(a,24)))
print('=== dword-imm refs (file) for 0x87c370/0x374/0x378/0x3f8 ===')
def dh(v):
    p=struct.pack('<I',v); out=[];i=0
    while True:
        i=R.find(p,i)
        if i<0: break
        out.append(i); i+=1
    return out
for v in (0x87c370,0x87c374,0x87c378,0x87c3f8,0x87c484):
    print(hex(v),[hex(x) for x in dh(v)])
print('=== 0x7ca650 / 0x7d75e0 identity ===')
for a,n in ((0x7ca650,40),(0x7d75e0,60)):
    o=X.r2o(a); ins=list(X.md_d.disasm(R[o:o+n],a))
    print('-- 0x%x n=%d'%(a,len(ins)))
    for i in ins: print('   %08x %-8s %s'%(i.address,i.mnemonic,i.op_str))
print('=== 0x7d12e6 tail ===')
o=X.r2o(0x7d1300); 
for i in X.md_d.disasm(R[o:o+0x50],0x7d1300): print('   %08x %-8s %s'%(i.address,i.mnemonic,i.op_str))
