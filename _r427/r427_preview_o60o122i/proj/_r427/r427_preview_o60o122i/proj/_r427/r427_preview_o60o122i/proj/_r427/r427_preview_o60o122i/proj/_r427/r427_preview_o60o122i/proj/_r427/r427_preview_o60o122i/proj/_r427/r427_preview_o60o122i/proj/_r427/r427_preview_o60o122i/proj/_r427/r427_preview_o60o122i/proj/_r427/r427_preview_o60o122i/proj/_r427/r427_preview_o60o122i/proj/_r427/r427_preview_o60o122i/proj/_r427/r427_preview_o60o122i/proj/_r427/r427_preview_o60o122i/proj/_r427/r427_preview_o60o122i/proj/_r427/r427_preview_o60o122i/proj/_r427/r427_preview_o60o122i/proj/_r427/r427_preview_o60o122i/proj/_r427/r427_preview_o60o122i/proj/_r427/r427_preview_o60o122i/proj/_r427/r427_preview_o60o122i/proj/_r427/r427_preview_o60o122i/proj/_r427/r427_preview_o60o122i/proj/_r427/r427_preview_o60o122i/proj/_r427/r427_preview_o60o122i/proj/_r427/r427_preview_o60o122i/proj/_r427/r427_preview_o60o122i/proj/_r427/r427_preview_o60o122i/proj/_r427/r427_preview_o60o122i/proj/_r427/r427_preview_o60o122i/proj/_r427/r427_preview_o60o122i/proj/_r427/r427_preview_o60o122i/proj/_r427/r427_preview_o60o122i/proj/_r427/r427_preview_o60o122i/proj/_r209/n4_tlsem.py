# -*- coding: utf-8 -*-
import sys,struct,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW;RD=(P.B['.rdata']['lo'],P.B['.rdata']['hi_file']);DA=(P.B['.data']['lo'],P.B['.data']['hi_file'])
TLO,THI=P.B['.text']['lo'],P.B['.text']['hi_file']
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
    ins=bd(va); return (len(ins),ins[-1].address+ins[-1].size-va,[x.op_str for x in ins if x.mnemonic=='ret'])
def norm(va):
    ins=bd(va);out=[]
    for i in ins:
        s=i.mnemonic+' '+i.op_str
        s=re.sub(r'0x[0-9a-f]{4,}','IMM',s)
        s=re.sub(r'\b(eax|ebx|ecx|edx|esi|edi|ebp)\b','R',s)
        out.append(s)
    return out
def vt(vf,mx=400):
    s=[];c=vf
    while len(s)<=mx:
        v=P.dw(c)
        if v is None or P.where(v)!='.text': break
        s.append(v);c+=4
    return s
def tdn(td):
    if not td or not (inr(td,RD) or inr(td,DA)): return None
    n=P.cstr(td+8,300)
    return n.decode('latin1') if n and n.startswith(b'.?AV') else None
def tcol(vf): return P.dw(vf-4)
def tname(vf):
    c=tcol(vf); td=P.dw(c+0xc) if c else None
    return tdn(td)
R={}
TL=[t for t in [0x7e4dd8,0x7e4e18,0x7e4e58,0x7ea9c4,0x7eabc8,0x7eabe8,0x7eac08,0x7eb6d4,0x7ed90c,0x7f0cfc,0x7f0d1c,0x7f0d3c,0x7f12d4,0x7f4f9c]]
R['tl_count']=len(TL)
R['tl']=[]
for t in TL:
    R['tl'].append({'vf':'0x%06x'%t,'name':tname(t),'slots':['0x%06x'%x for x in vt(t)],'fp':[fp(x) for x in vt(t)]})
# 每槽在 14 张表里 distinct 地址数
R['distinct_per_slot']=[]
for k in range(7):
    addrs=[vt(t)[k] for t in TL]
    R['distinct_per_slot'].append({'slot':k,'n_distinct':len(set(addrs)),'fp_set':len(set(str(fp(a)) for a in addrs))})
# 指纹分组
from collections import Counter
for k in range(7):
    c=Counter(str(fp(vt(t)[k])) for t in TL)
    R['slot%d_fpdist'%k]=dict(c)
# 基准 VC slot2/3/4 语义文本 + TypeList slot2/3/4 文本
R['vc']={k:['%s %s'%(i.mnemonic,i.op_str) for i in bd(vt(0x7eac28)[k])] for k in (2,3,4)}
R['tl0']={k:['%s %s'%(i.mnemonic,i.op_str) for i in bd(vt(0x7e4dd8)[k])] for k in (0,2,3,4,5,6)}
# 归一化比较：TL(int) vs TL(PAVInfantry) slot2/3/4 逐槽
R['tl_int_vs_pav']={k:norm(vt(0x7e4dd8)[k])==norm(vt(0x7eac08)[k]) for k in range(7)}
# VRGB 例外：逐槽 diff 数
def diff(a,b):
    A=norm(a);B=norm(b); n=0
    for x,y in zip(A,B):
        if x!=y: n+=1
    return n+abs(len(A)-len(B))
R['vrg_diff']={k:diff(vt(0x7e4e58)[k],vt(0x7e4dd8)[k]) for k in range(7)}
json.dump(R,open('_r209/n4_tlsem.json','w'),indent=1)
print('distinct_per_slot:',json.dumps(R['distinct_per_slot']))
for k in (0,1,5,6):
    print('slot%d fpdist:'%k,R['slot%d_fpdist'%k])
print('slot2 fpdist:',R['slot2_fpdist'])
print('slot3 fpdist:',R['slot3_fpdist'])
print('slot4 fpdist:',R['slot4_fpdist'])
print('tl_int_vs_pav:',R['tl_int_vs_pav'])
print('vrg_diff:',R['vrg_diff'])
print('=== VC slot2 ==='); print('\n'.join(R['vc'][2]))
print('=== TL slot2 ==='); print('\n'.join(R['tl0'][2]))
print('=== VC slot3 ==='); print('\n'.join(R['vc'][3]))
print('=== TL slot3 ==='); print('\n'.join(R['tl0'][3]))
print('=== VC slot4 ==='); print('\n'.join(R['vc'][4]))
print('=== TL slot4 ==='); print('\n'.join(R['tl0'][4]))
