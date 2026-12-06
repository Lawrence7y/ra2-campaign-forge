# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def one(a):
    o=X.r2o(a)
    if o is None: return None
    for i in X.md_d.disasm(R[o:o+16],a): return i
def cfg(entry,maxins=6000,maxvisit=8000):
    seen={};work=[entry]
    while work:
        a=work.pop()
        while True:
            if len(seen)>=maxvisit: raise RuntimeError('visit')
            if a in seen or not(lo<=a<hi): break
            i=one(a)
            if i is None: break
            seen[a]=i
            if len(seen)>maxins: raise RuntimeError('insn')
            m=i.mnemonic
            if m.startswith('ret') or m in ('int3','hlt'): break
            if m=='jmp': a=i.operands[0].imm; continue
            if m.startswith('j') or m.startswith('loop'):
                t=i.operands[0].imm
                if lo<=t<hi: work.append(t)
                a=i.address+i.size; continue
            a=i.address+i.size
    return [seen[a] for a in sorted(seen)]
for e in (0x7daf28,0x7dc5dc,0x7da0f1):
    ins=cfg(e)
    print('0x%x ins=%d bytes=%d first=0x%x last=0x%x rets=%s'%(e,len(ins),sum(i.size for i in ins),ins[0].address,ins[-1].address,[hex(i.address) for i in ins if i.mnemonic.startswith('ret')]))
print('=== 0x7daf28 0x7dafd5..0x7db05b ===')
o=X.r2o(0x7dafd5)
for i in X.md_d.disasm(R[o:o+0x90],0x7dafd5): print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str))
