# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
seg=R[X.r2o(lo):X.r2o(hi)]
def writes(va):
    """线性扫描 .text（md_l 分块）找所有含该全局 dword 的指令，分类读/写"""
    out=[]; tok='0x%x'%va
    for base in range(lo,hi,0x10000):
        end=min(base+0x10000,hi)
        o=X.r2o(base)
        for a,sz,mn,ops in X.md_l.disasm_lite(R[o:X.r2o(end)],base):
            if tok in ops:
                dst=ops.split(',')[0].strip()
                kind='W' if (dst=='dword ptr [%s]'%tok or dst=='byte ptr [%s]'%tok or dst=='word ptr [%s]'%tok) else 'R'
                out.append((a,kind,mn,ops))
    return out
for v in (0xb78840,0xb78a64,0xb782a0,0xb782b0,0xb78568,0xb782cc,0x87c79c):
    hits=writes(v)
    w=[h for h in hits if h[1]=='W']; r=[h for h in hits if h[1]=='R']
    print('=== [0x%x] total=%d R=%d W=%d'%(v,len(hits),len(r),len(w)))
    for h in w[:8]: print('    W %08x %s %s'%(h[0],h[2],h[3]))
print('=== 0x7da0f1 head ===')
o=X.r2o(0x7da0f1); n=0
for i in X.md_d.disasm(R[o:o+0x80],0x7da0f1):
    print('   %08x %-8s %s'%(i.address,i.mnemonic,i.op_str)); n+=1
    if n>22: break
print('=== 0x7d6aa2 tail (0x7d6bea..0x7d6ce6) ===')
o=X.r2o(0x7d6be8)
for i in X.md_d.disasm(R[o:o+0x100],0x7d6be8): print('   %08x %-8s %s'%(i.address,i.mnemonic,i.op_str))
