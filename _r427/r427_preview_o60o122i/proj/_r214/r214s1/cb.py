# -*- coding: utf-8 -*-
import sys,struct,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r214/r214s1')
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def one(a):
    o=X.r2o(a)
    for i in X.md_d.disasm(R[o:o+16],a): return i
def cfg(entry,maxins=6000,maxvisit=8000):
    seen={}; work=[entry]
    while work:
        a=work.pop()
        while True:
            if len(seen)>=maxvisit: raise RuntimeError('visit overflow')
            if a in seen or not (lo<=a<hi): break
            i=one(a)
            if i is None: break
            seen[a]=i
            if len(seen)>maxins: raise RuntimeError('insn overflow')
            m=i.mnemonic
            if m.startswith('ret') or m=='int3' or m=='hlt': break
            if m=='jmp' and i.operands and i.operands[0].type!=2:
                a=i.operands[0].imm; continue
            if m=='jmp': a=i.operands[0].imm; continue
            if m.startswith('j') or m.startswith('loop'):
                t=i.operands[0].imm
                if lo<=t<hi: work.append(t)
                a=i.address+i.size; continue
            a=i.address+i.size
    return [seen[a] for a in sorted(seen)]
for name,ent in (('LC_CTYPE 0x7d6aa2',0x7d6aa2),):
    ins=cfg(ent)
    print('=== %s insns=%d bytesum=%d last=0x%x rets=%s'%(name,len(ins),sum(i.size for i in ins),ins[-1].address,[hex(i.address) for i in ins if i.mnemonic.startswith('ret')]))
    e8=[(i.address,i.operands[0].imm) for i in ins if i.mnemonic=='call' and i.operands and i.operands[0].type==2]
    print('  E8:',[(hex(a),hex(t)) for a,t in e8])
    print('  IAT:',[(hex(i.address),i.op_str,X.iatn(int(i.op_str.split('[')[1].split(']')[0],16))) for i in ins if 'call dword ptr [' in i.op_str])
    glob=collections.Counter()
    for i in ins:
        for tok in i.op_str.replace(']','] ').split():
            if tok.startswith('0xb7') or tok.startswith('0x87'):
                glob[(tok,i.mnemonic)]+=1
    print('  globals:'); 
    for k,v in sorted(glob.items()): print('    ',k,v)
    print('  stores to [reg+idx] arrays:')
    for i in ins:
        if i.mnemonic=='mov' and 'byte ptr [' in i.op_str and i.op_str.split(',')[0].strip().startswith('byte ptr [e'):
            print('    %08x %s'%(i.address,i.op_str))
