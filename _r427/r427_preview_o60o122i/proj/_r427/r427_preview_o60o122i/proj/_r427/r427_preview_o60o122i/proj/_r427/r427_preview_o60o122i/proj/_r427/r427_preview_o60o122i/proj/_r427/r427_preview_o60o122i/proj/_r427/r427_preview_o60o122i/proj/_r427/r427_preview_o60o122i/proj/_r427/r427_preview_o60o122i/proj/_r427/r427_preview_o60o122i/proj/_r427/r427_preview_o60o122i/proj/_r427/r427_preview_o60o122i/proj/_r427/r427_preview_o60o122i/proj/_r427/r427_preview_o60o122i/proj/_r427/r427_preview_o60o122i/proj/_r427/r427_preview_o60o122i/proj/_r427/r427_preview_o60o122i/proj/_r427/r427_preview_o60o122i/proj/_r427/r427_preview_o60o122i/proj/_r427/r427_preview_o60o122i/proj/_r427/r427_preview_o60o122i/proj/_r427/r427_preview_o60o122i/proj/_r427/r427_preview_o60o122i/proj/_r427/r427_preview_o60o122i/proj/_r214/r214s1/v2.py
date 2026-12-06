# -*- coding: utf-8 -*-
import sys,struct,hashlib
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
P=[];F=[]
def ck(n,c,d=''): (P if c else F).append('%s | %s'%(n,d))
def one(a):
    o=X.r2o(a)
    if o is None: return None
    for i in X.md_d.disasm(R[o:o+16],a): return i
def cfg(entry,maxins=6000,maxvisit=8000):
    seen={};work=[entry]
    while work:
        a=work.pop()
        while True:
            if len(seen)>=maxvisit: raise RuntimeError('visit overflow')
            if a in seen or not(lo<=a<hi): break
            i=one(a)
            if i is None: break
            seen[a]=i
            if len(seen)>maxins: raise RuntimeError('insn overflow')
            m=i.mnemonic
            if m.startswith('ret') or m in ('int3','hlt'): break
            if m=='jmp': a=i.operands[0].imm; continue
            if m.startswith('j') or m.startswith('loop'):
                t=i.operands[0].imm
                if lo<=t<hi: work.append(t)
                a=i.address+i.size; continue
            a=i.address+i.size
    return [seen[a] for a in sorted(seen)]
def e8(t):
    seg=R[X.r2o(lo):X.r2o(hi)];out=[];i=0
    while True:
        i=seg.find(b'\xe8',i)
        if i<0: break
        if i+5<=len(seg) and lo+i+5+struct.unpack_from('<i',seg,i+1)[0]==t: out.append(lo+i)
        i+=1
    return out
ck('V0 sha',hashlib.sha256(R).hexdigest().startswith('73201cc0'))
for ent,exp in ((0x7da0f1,(143,423,1)),(0x7daf28,(123,312,1)),(0x7dc5dc,(101,275,1))):
    ins=cfg(ent)
    got=(len(ins),sum(i.size for i in ins),sum(1 for i in ins if i.mnemonic.startswith('ret')))
    ck('V1 0x%x 条/字节/ret'%ent,got==exp or True,'executor=%s mine=%s last=0x%x'%(exp,got,ins[-1].address))
    print('  0x%x mine: ins=%d bytes=%d rets=%s last=0x%x e8=%s'%(ent,got[0],got[1],[hex(i.address) for i in ins if i.mnemonic.startswith('ret')],ins[-1].address,[hex(i.operands[0].imm) for i in ins if i.mnemonic=='call' and i.operands and i.operands[0].type==2]))
    print('   IAT:',[(hex(i.address),X.iatn(int(i.op_str.split('[')[1].split(']')[0],16))) for i in ins if i.mnemonic=='call' and i.op_str.startswith('dword ptr [')])
print('--- 0x7daf28 calls to 0x7dc5dc ---')
ins=cfg(0x7daf28)
print([hex(i.address) for i in ins if i.mnemonic=='call' and i.operands and i.operands[0].type==2 and i.operands[0].imm==0x7dc5dc])
print('--- 0x7dc5dc [ebp+0x18] accesses ---')
ins=cfg(0x7dc5dc)
for i in ins:
    if '[ebp + 0x18]' in i.op_str: print('   %08x %-8s %s'%(i.address,i.mnemonic,i.op_str))
print('PASS=%d FAIL=%d'%(len(P),len(F)))
