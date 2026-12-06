# -*- coding: utf-8 -*-
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def census(va):
    out=[]; tok='[0x%x]'%va
    for base in range(lo,hi,0x10000):
        end=min(base+0x10000,hi)
        o=X.r2o(base)
        for a,sz,mn,ops in X.md_l.disasm_lite(R[o:X.r2o(end)],base):
            if tok in ops:
                if ',' in ops:
                    dst=ops.split(',')[0].strip()
                    kind='W' if dst.endswith(tok) else 'R'
                else:
                    kind={'push':'R','cmp':'R','test':'R','mov':'R','inc':'W','dec':'W','not':'W','neg':'W'}.get(mn,'R')
                    if mn in ('and','or','xor','add','sub','mov') and ops.strip()==tok: pass
                out.append((a,kind,mn,ops))
    return out
for v in (0xb78840,0xb78a64,0xb782b0,0xb78568,0xb782cc,0x87c79c,0x87c590,0x87c594,0xb78570,0xb78518,0xb7851c):
    hs=census(v); w=[h for h in hs if h[1]=='W']; r=[h for h in hs if h[1]=='R']
    print('=== [0x%x] total=%d R=%d W=%d'%(v,len(hs),len(r),len(w)))
    for h in (w+r): print('    %s %08x %s %s'%(h[1],h[0],h[2],h[3]))
