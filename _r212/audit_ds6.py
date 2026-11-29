# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0')
import pe_x as X
RAW=X.RAW
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True; md.skipdata=False
def cfg(entry):
    seen={}; pred={}; stack=[entry]
    while stack:
        a=stack.pop()
        while True:
            if a in seen: break
            o=X.r2o(a)
            if o is None: break
            g=list(md.disasm(RAW[o:o+16],a))
            if not g: break
            i=g[0]; seen[a]=i; end=a+i.size; m=i.mnemonic
            if m=='ret': break
            if m=='jmp':
                if i.operands and i.operands[0].type==2:
                    t=i.operands[0].imm
                    pred.setdefault(t,a); a=t; continue
                break
            if m.startswith('j') and i.operands and i.operands[0].type==2:
                t=i.operands[0].imm; pred.setdefault(t,a); stack.append(t)
                pred.setdefault(end,a); a=end; continue
            pred.setdefault(end,a); a=end
    return seen,pred
s,p=cfg(0x6bb9a0)
for tgt in (0x6be0cb,0x6be14e,0x6be15b):
    chain=[tgt]; cur=tgt
    for _ in range(60):
        if cur in p: cur=p[cur]; chain.append(cur)
        else: break
    print('C13back %#x in_cfg=%s backchain=%s'%(tgt,tgt in s,[hex(x) for x in chain]))
ad=sorted(s)
print('C13 ins=%d sumbytes=%d span=0x%x..0x%x (%d) cov_frac=%.4f'%(len(ad),sum(s[x].size for x in ad),ad[0],ad[-1]+s[ad[-1]].size,ad[-1]+s[ad[-1]].size-ad[0],sum(s[x].size for x in ad)/(ad[-1]+s[ad[-1]].size-ad[0])))
print('C13 0x6bec44 & 0x7b86b0 decodes:',[(hex(x),s[x].mnemonic,s[x].op_str) for x in (0x6bec40,0x6bec44,0x7b86b0) if x in s])
o=X.r2o(0x6bec40); print('   bytes 0x6bec40:',[(hex(i.address),i.mnemonic,i.op_str) for i in md.disasm(RAW[o:o+0x10],0x6bec40)])
o=X.r2o(0x7b86b0); print('   bytes 0x7b86b0:',[(hex(i.address),i.mnemonic,i.op_str) for i in md.disasm(RAW[o:o+0x20],0x7b86b0)])
# C9 dump
o=X.r2o(0x7cd917); print('C9 body:')
for i in md.disasm(RAW[o:o+37],0x7cd917): print('   %x %-8s %s'%(i.address,i.mnemonic,i.op_str))
# C13 覆盖点是否在 0x6be0c6 之后落穿
o=X.r2o(0x6be0bd); print('C13 0x6be0bd..0x6be0d0:',[(hex(i.address),i.mnemonic,i.op_str) for i in md.disasm(RAW[o:o+0x14],0x6be0bd)])
