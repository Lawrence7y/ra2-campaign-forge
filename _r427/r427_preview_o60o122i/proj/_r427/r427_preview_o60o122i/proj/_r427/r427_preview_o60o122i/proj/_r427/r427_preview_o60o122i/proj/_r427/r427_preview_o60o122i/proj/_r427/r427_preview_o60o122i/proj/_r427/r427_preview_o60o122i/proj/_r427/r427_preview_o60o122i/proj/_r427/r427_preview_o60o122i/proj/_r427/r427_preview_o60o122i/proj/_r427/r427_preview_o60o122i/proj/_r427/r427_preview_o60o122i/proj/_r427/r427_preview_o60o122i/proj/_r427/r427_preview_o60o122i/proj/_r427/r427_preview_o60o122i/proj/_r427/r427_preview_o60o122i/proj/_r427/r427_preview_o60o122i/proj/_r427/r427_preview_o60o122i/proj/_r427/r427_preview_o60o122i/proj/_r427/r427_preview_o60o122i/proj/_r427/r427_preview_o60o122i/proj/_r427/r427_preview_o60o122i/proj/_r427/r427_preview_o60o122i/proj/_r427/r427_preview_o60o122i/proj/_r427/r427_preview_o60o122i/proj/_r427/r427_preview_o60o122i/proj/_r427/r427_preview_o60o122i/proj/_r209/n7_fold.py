# -*- coding: utf-8 -*-
"""判定 LogicClass/LayerClass/CounterClass 的 vtable 前 7 槽与容器模板是否为「同一段代码」
   —— 即 QZP 的 (n,span,ret) 指纹是模板实例证据，还是仅形状粗度量。"""
import sys,struct,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW;RD=(P.B['.rdata']['lo'],P.B['.rdata']['hi_file']);DA=(P.B['.data']['lo'],P.B['.data']['hi_file'])
md=Cs(CS_ARCH_X86,CS_MODE_32)
def inr(v,r): return r[0]<=v<r[1]
def bd(va,lim=2000):
    ins=[];cur=va
    while cur<va+lim:
        o=P.r2o(cur)
        if o is None: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: break
        i=g[0];ins.append(i);cur=i.address+i.size
        if i.mnemonic in('ret','retn'): break
    return ins
def fp(va):
    ins=bd(va); return (len(ins),ins[-1].address+ins[-1].size-va,tuple(x.op_str for x in ins if x.mnemonic=='ret'))
def vt(vf,mx=400):
    s=[];c=vf
    while len(s)<=mx:
        v=P.dw(c)
        if v is None or P.where(v)!='.text': break
        s.append(v);c+=4
    return s
IMM=re.compile(r'0x[0-9a-f]{5,8}')
REG=re.compile(r'\b(eax|ebx|ecx|edx|esi|edi|ebp)\b')
def norm(va,drop_reg=False):
    out=[]
    for i in bd(va):
        s=i.mnemonic+' '+i.op_str
        s=IMM.sub('IMM',s)
        if drop_reg: s=REG.sub('R',s)
        out.append(s)
    return out
def d(a,b):
    A=norm(a);B=norm(b)
    n=sum(1 for x,y in zip(A,B) if x!=y)
    return n+abs(len(A)-len(B))
def dreg(a,b):
    A=norm(a,True);B=norm(b,True)
    n=sum(1 for x,y in zip(A,B) if x!=y)
    return n+abs(len(A)-len(B))
BASES={'VC(0x7eac28)':0x7eac28,'TL(0x7e4dd8)':0x7e4dd8,'Logic(0x7e18fc)':0x7e18fc,
       'Counter(0x7e5c54)':0x7e5c54,'Layer(0x7e6060)':0x7e6060,'VCint(0x7e4db8)':0x7e4db8}
R={'tables':{},'pairs':{}}
for nm,vf in BASES.items():
    s=vt(vf)
    R['tables'][nm]={'vf':'0x%06x'%vf,'n':len(s),'slots':[{'k':k,'va':'0x%06x'%v,'fp':list(fp(v))} for k,v in enumerate(s[:7])]}
names=list(BASES)
R['pairs']={}
for i in range(len(names)):
    for j in range(i+1,len(names)):
        a,b=names[i],names[j]
        va,vb=vt(BASES[a]),vt(BASES[b])
        rows=[]
        for k in range(7):
            if k>=len(va) or k>=len(vb): continue
            rows.append({'k':k,'same_va':va[k]==vb[k],'fp_eq':fp(va[k])==fp(vb[k]),
                         'diff':d(va[k],vb[k]),'diff_noreg':dreg(va[k],vb[k])})
        R['pairs']['%s|%s'%(a,b)]={'rows':rows,
            'n_same_va':sum(1 for r in rows if r['same_va']),
            'n_fp_eq':sum(1 for r in rows if r['fp_eq']),
            'n_diff0':sum(1 for r in rows if r['diff']==0),
            'n_diff0_noreg':sum(1 for r in rows if r['diff_noreg']==0)}
# 同一变量名的地址是否重叠（COMDAT 折叠会让两者是同一地址）
R['addr_in_tables']={}
allslots={}
for nm,vf in BASES.items():
    for k,v in enumerate(vt(vf)[:7]): allslots.setdefault(v,[]).append('%s[%d]'%(nm,k))
R['shared_addrs']={('0x%06x'%v):lst for v,lst in allslots.items() if len(lst)>1}
# 关键反控：Logic vs Layer 全 7 槽是否逐地址相同；若是 ⇒ 二者共用同一批函数
json.dump(R,open('_r209/n7_fold.json','w'),indent=1)
for k,v in R['pairs'].items():
    print(k,'same_va=%d fp_eq=%d diff0=%d diff0_noreg=%d'%(v['n_same_va'],v['n_fp_eq'],v['n_diff0'],v['n_diff0_noreg']),
          ['%d:%s'%(r['k'],'VA' if r['same_va'] else ('FP' if r['fp_eq'] else 'nf')) for r in v['rows']])
print('--- shared addresses across the 6 tables ---')
for k,v in sorted(R['shared_addrs'].items()): print(k,v)
