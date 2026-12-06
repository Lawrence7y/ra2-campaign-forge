# -*- coding: utf-8 -*-
"""以 CFG 覆盖度量七槽真实体（线性首 ret 口径 vs 覆盖口径），并逐槽给归一化文本与跨表同构判定。"""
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
REC=re.compile(r'\b(eax|ebx|ecx|edx|esi|edi|ebp)\b')
def norm(ins,reg=False):
    out=[]
    for i in ins:
        s=IMM.sub('IMM',i.mnemonic+' '+i.op_str)
        if reg: s=REC.sub('R',s)
        out.append(s)
    return out
def nd(a,b):
    A,B=norm(a),norm(b);n=sum(1 for x,y in zip(A,B) if x!=y);return n+abs(len(A)-len(B))
def fp(ins): return (len(ins),[x.op_str for x in ins if x.mnemonic in('ret','retn')],
                     ins[-1].address+ins[-1].size-ins[0].address)
R={}
BASES={'VC(0x7eac28)':0x7eac28,'VCint(0x7e4db8)':0x7e4db8,'TL(0x7e4dd8)':0x7e4dd8}
for nm,vf in BASES.items():
    R[nm]={}
    for k,v in enumerate(vt(vf)[:7]):
        L=lin(v);E=ext(v)
        R[nm][k]={'va':'0x%06x'%v,'lin':fp(L),'ext':fp(E),
          'trunc':len(E)>len(L),
          'ext_text':['0x%06x %s %s'%(i.address,i.mnemonic,i.op_str) for i in E]}
# 跨表同构：VC(int) vs VC(PAV)，TL(int) vs TL(PAVInf) 在 ext 口径
R['xcheck']={}
for a,b in (('VCint(0x7e4db8)','VC(0x7eac28)'),('TL(0x7e4dd8)','TL(0x7eac08)')):
    va=vt(BASES[a]); vb=vt(0x7eac08) if b=='TL(0x7eac08)' else vt(BASES[b])
    rows=[]
    for k in range(7):
        rows.append({'k':k,'diff_ext':nd(ext(va[k]),ext(vb[k])),
                     'lin_n':[len(lin(va[k])),len(lin(vb[k]))],'ext_n':[len(ext(va[k])),len(ext(vb[k]))]})
    R['xcheck']['%s|%s'%(a,b)]=rows
# 24 张非族表的 slot0 ext 是否也被截断（24 条族成员无前向跳转 ⇒ 不应截断）
json.dump(R,open('_r209/n11_ext.json','w'),indent=1)
for nm in BASES:
    print('==',nm)
    for k in range(7):
        d=R[nm][k]; print('  slot%d %s lin=%d %s ext=%d %s trunc=%s'%(k,d['va'],d['lin'][0],d['lin'][1],d['ext'][0],d['ext'][1],d['trunc']))
for k,v in R['xcheck'].items():
    print(k,[(r['k'],r['diff_ext'],r['lin_n'],r['ext_n']) for r in v])
