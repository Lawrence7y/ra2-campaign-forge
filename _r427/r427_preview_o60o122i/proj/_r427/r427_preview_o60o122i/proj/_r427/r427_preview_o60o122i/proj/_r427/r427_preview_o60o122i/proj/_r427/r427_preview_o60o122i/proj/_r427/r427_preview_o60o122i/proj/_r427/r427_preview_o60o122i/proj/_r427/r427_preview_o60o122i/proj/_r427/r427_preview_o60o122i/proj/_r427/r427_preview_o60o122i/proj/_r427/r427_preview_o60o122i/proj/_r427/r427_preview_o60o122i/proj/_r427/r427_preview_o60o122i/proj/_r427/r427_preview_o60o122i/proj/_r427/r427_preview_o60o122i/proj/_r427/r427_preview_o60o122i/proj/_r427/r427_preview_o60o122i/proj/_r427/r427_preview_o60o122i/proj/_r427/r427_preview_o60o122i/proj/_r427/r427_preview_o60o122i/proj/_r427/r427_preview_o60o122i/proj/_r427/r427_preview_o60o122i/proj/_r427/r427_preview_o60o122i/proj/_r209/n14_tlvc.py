# -*- coding: utf-8 -*-
import sys,json,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW;md=Cs(CS_ARCH_X86,CS_MODE_32)
def vt(vf,mx=400):
    s=[];c=vf
    while len(s)<=mx:
        v=P.dw(c)
        if v is None or P.where(v)!='.text': break
        s.append(v);c+=4
    return s
def ext(va,limit=0x800):
    seen=set();todo=[va];ins=[]
    while todo:
        a=todo.pop()
        if a in seen: continue
        cur=a
        while cur<va+limit:
            if cur in seen: break
            seen.add(cur)
            o=P.r2o(cur)
            if o is None: break
            g=list(md.disasm(RAW[o:o+15],cur,count=1))
            if not g: break
            i=g[0];ins.append(i);cur=i.address+i.size
            if i.mnemonic in('ret','retn'): break
            if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
                t=int(i.op_str,16)
                if t>=cur and t not in seen: todo.append(t)
    ins.sort(key=lambda x:x.address);return ins
IMM=re.compile(r'0x[0-9a-f]{5,8}')
def nk(ins): return [IMM.sub('IMM',i.mnemonic+' '+i.op_str) for i in ins]
def nd(a,b):
    A,B=nk(ext(a)),nk(ext(b));n=sum(1 for x,y in zip(A,B) if x!=y);return n+abs(len(A)-len(B))
VC=vt(0x7eac28);TL=vt(0x7e4dd8)
R={'vc':['0x%06x'%x for x in VC],'tl':['0x%06x'%x for x in TL],'per_slot':[]}
for k in range(7):
    R['per_slot'].append({'k':k,'vc':'0x%06x'%VC[k],'tl':'0x%06x'%TL[k],'same_va':VC[k]==TL[k],
        'vc_ext':len(ext(VC[k])),'tl_ext':len(ext(TL[k])),'diff':nd(VC[k],TL[k])})
R['tl_extra_field']=[('0x%06x'%i.address,i.op_str) for i in ext(TL[3]) if '+ 0x10]' in i.op_str]
R['vc_slot4_all']=['0x%06x %s %s'%(i.address,i.mnemonic,i.op_str) for i in ext(VC[4])]
json.dump(R,open('_r209/n14_tlvc.json','w'),indent=1)
for r in R['per_slot']: print(r)
print('tl slot3 +0x10 writes:',R['tl_extra_field'])
