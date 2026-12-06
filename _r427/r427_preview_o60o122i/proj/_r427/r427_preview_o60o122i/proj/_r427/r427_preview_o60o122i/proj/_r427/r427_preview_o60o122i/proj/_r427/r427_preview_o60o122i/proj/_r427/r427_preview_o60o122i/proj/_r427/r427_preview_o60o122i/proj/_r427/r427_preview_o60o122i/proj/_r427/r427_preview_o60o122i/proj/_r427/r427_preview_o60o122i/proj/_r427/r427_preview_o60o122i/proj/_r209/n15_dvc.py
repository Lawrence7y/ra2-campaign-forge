# -*- coding: utf-8 -*-
"""三层链字段归属：VC(0x7eac28) / DVC(0x7eac88) / TL(0x7eac08) 七槽 CFG 覆盖体 + this 偏移集合 + 三张赋值算子真实体"""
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
def lin(va,lim=3000):
    ins=[];cur=va
    while cur<va+lim:
        o=P.r2o(cur)
        if o is None: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: break
        i=g[0];ins.append(i);cur=i.address+i.size
        if i.mnemonic in('ret','retn'): break
    return ins
IMM=re.compile(r'0x[0-9a-f]{5,8}')
def nk(ins): return [IMM.sub('IMM',i.mnemonic+' '+i.op_str) for i in ins]
def nd(a,b):
    A,B=nk(a),nk(b);n=sum(1 for x,y in zip(A,B) if x!=y);return n+abs(len(A)-len(B))
THIS=re.compile(r'\[(esi|edi|ecx)\s*\+\s*(0x[0-9a-f]+)\]')
def offs(ins):
    return sorted(set(int(m.group(2),16) for i in ins for m in THIS.finditer(i.op_str)))
BASES={'VC(0x7eac28)':0x7eac28,'DVC(0x7eac88)':0x7eac88,'TL(0x7eac08)':0x7eac08}
R={}
for nm,vf in BASES.items():
    s=vt(vf);R[nm]={'vf':'0x%06x'%vf,'slots':[]}
    for k,v in enumerate(s):
        E=ext(v)
        R[nm]['slots'].append({'k':k,'va':'0x%06x'%v,'lin_n':len(lin(v)),'ext_n':len(E),
          'ret':[x.op_str for x in E if x.mnemonic in('ret','retn')],
          'span':E[-1].address+E[-1].size-E[0].address,'this_offs':offs(E),
          'vcall':['0x%06x [%s]'%(i.address,i.op_str) for i in E if i.mnemonic=='call' and i.op_str.startswith('dword')],
          'calls':['0x%06x %s'%(i.address,i.op_str) for i in E if i.mnemonic=='call' and not i.op_str.startswith('dword')]})
# 跨层逐槽 diff
R['cross']={}
for a,b in (('VC(0x7eac28)','DVC(0x7eac88)'),('DVC(0x7eac88)','TL(0x7eac08)'),('VC(0x7eac28)','TL(0x7eac08)')):
    va,vb=vt(BASES[a]),vt(BASES[b])
    R['cross']['%s|%s'%(a,b)]=[{'k':k,'diff':nd(ext(va[k]),ext(vb[k])),'same_va':va[k]==vb[k]} for k in range(7)]
# 赋值算子真实体
R['assign']={}
for v in (0x512bd0,0x512fa0,0x513370):
    E=ext(v);L=lin(v)
    R['assign']['0x%06x'%v]={'lin_n':len(L),'lin_span':L[-1].address+L[-1].size-v,
      'ext_n':len(E),'span':E[-1].address+E[-1].size-E[0].address,
      'ret':[x.op_str for x in E if x.mnemonic in('ret','retn')],
      'this_offs':offs(E),
      'text':['0x%06x %s %s'%(i.address,i.mnemonic,i.op_str) for i in E]}
json.dump(R,open('_r209/n15_dvc.json','w'),indent=1)
for nm in BASES:
    print('==',nm)
    for s in R[nm]['slots']:
        print('  slot%d %s lin=%d ext=%d span=%d ret=%s offs=%s'%(s['k'],s['va'],s['lin_n'],s['ext_n'],s['span'],s['ret'],s['this_offs']))
        if s['vcall']: print('     vcall',s['vcall'])
for k,v in R['cross'].items(): print(k,[(r['k'],r['diff'],r['same_va']) for r in v])
for k,v in R['assign'].items(): print('assign',k,'lin',v['lin_n'],v['lin_span'],'ext',v['ext_n'],v['span'],v['ret'],v['this_offs'])
