# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
def d(v):
    o=X.r2o(v); return None if o is None else struct.unpack_from('<I',R,o)[0]
print('=== globals inits ===')
for v in (0xb78a64,0xb78840,0xb782a0,0xb782b0,0xb78568,0xb782cc):
    print('  [0x%x] = 0x%08x (%d)'%(v,d(v) or 0, d(v) or 0))
print('has dword imm refs:')
def dh(v):
    p=struct.pack('<I',v); out=[];i=0
    while True:
        i=R.find(p,i)
        if i<0: break
        out.append(i); i+=1
    return out
for v in (0xb78a64,0xb78840,0xb782a0):
    print('  0x%x dword-hits=%d'%(v,len(dh(v))))
print('=== caller windows ===')
for c in (0x7d136f,0x7d6bb9):
    print('--',hex(c)); o=X.r2o(c-0x24)
    for i in X.md_d.disasm(R[o:o+0x2a],c-0x24): print('   %08x %-8s %s'%(i.address,i.mnemonic,i.op_str))
print('=== 0x7d6aa2 head 40 (LC_CTYPE callback) ===')
o=X.r2o(0x7d6aa2); n=0
for i in X.md_d.disasm(R[o:o+0x100],0x7d6aa2):
    print('   %08x %-8s %s'%(i.address,i.mnemonic,i.op_str)); n+=1
    if n>44: break
print('=== strings 0x7f98e4 / 0x7f98e8 ===')
for a in (0x7f98e4,0x7f98e8,0x7f98f0):
    print(hex(a),repr(X.cstr_at(a,16)))
