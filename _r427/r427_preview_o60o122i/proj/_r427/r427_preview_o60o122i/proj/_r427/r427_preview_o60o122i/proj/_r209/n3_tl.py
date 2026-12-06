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
def raw(va,lim=2000):
    ins=bd(va,lim); return ins
def fp(va):
    ins=bd(va); return (len(ins),ins[-1].address+ins[-1].size-va,[x.op_str for x in ins if x.mnemonic=='ret'])
def bytesof(va):
    ins=bd(va); o=P.r2o(va); return RAW[o:o+(ins[-1].address+ins[-1].size-va)]
def norm(va):
    """抹掉 imm/位移中的地址常量与调用 rel32 目标，保留寄存器与偏移结构"""
    ins=bd(va)
    out=[]
    for i in ins:
        s=i.mnemonic+' '+i.op_str
        s=re.sub(r'0x[0-9a-f]{4,}','IMM',s)
        out.append(s)
    return out
def vt(vf,mx=400):
    s=[];c=vf
    while len(s)<=mx:
        v=P.dw(c)
        if v is None or P.where(v)!='.text': break
        s.append(v);c+=4
    return s
R={}
# --- 1) 24 非族表按元素类型配对：slot0 体是否逐字节同构（抹地址） ---
PAIRS=[(0x7e9264,0x7e928c),(0x7eaaa4,0x7eaac4),(0x7f4840,0x7f4860),(0x7f6ed4,0x7f6ef4),
       (0x7ed500,0x7ed4a0),(0x7f1294,0x7f12b4),(0x7f6f7c,0x7f6f4c),(0x7f6ff4,0x7f6fd4),
       (0x7f7184,0x7f7164),(0x7f7230,0x7f7260)]
R['pairs']=[]
for a,b in PAIRS:
    s0a=vt(a)[0]; s0b=vt(b)[0]
    R['pairs'].append({'vc':'0x%06x'%a,'dvc':'0x%06x'%b,'s0_vc':'0x%06x'%s0a,'s0_dvc':'0x%06x'%s0b,
        'same_slot0':s0a==s0b,'fp_vc':fp(s0a),'fp_dvc':fp(s0b),
        'norm_equal':norm(s0a)==norm(s0b)})
# Hash 型三表 slot0 也相同？
H=[0x7ed520,0x7ed540,0x7ef770,0x7f042c]
R['hash_slot0']=[{'vf':'0x%06x'%v,'s0':'0x%06x'%vt(v)[0],'fp':fp(vt(v)[0])} for v in H]
# --- 2) 六种形状各取代表：call 目标集合 ---
REPS={}
for v in [0x7e9264,0x7eaaa4,0x7f1294,0x7ed4a0,0x7ed500,0x7ed520,0x7f6f4c]:
    s0=vt(v)[0]; ins=bd(s0)
    calls=[i.op_str for i in ins if i.mnemonic=='call']
    ind=[i.op_str for i in ins if i.mnemonic=='call' and i.op_str.startswith(('dword','qword','eax','ecx','edx','ebx','esi','edi'))]
    REPS['0x%06x'%v]={'slot0':'0x%06x'%s0,'fp':fp(s0),'calls':calls,'ncall':len(calls),'text':[('%s %s'%(i.mnemonic,i.op_str)) for i in ins]}
R['reps']=REPS
# --- 3) TypeList 0x7e4dd8 七槽全解 + 与 VectorClass slot0 的字节同构 ---
TL=0x7e4dd8
sl=vt(TL)
R['tl_slots']=[]
for k,s in enumerate(sl):
    ins=bd(s)
    R['tl_slots'].append({'slot':k,'va':'0x%06x'%s,'fp':fp(s),'text':['%s %s'%(i.mnemonic,i.op_str) for i in ins]})
R['tl_slot0_norm_equal_vc']=norm(sl[0])==norm(vt(0x7eac28)[0])
R['tl_slot1_norm_equal_vc']=norm(sl[1])==norm(vt(0x7eac28)[1])
R['tl_slot5_norm_equal_vc']=norm(sl[5])==norm(vt(0x7eac28)[5])
R['tl_slot6_norm_equal_vc']=norm(sl[6])==norm(vt(0x7eac28)[6])
R['tl_slot2_neq_vc']=norm(sl[2])!=norm(vt(0x7eac28)[2])
R['tl_slot3_neq_vc']=norm(sl[3])!=norm(vt(0x7eac28)[3])
R['tl_slot4_neq_vc']=norm(sl[4])!=norm(vt(0x7eac28)[4])
json.dump(R,open('_r209/n3_tl.json','w'),indent=1)
print('pairs_same_slot0=%d/%d  norm_equal=%d'%(sum(1 for p in R['pairs'] if p['same_slot0']),len(PAIRS),sum(1 for p in R['pairs'] if p['norm_equal'])))
for p in R['pairs']: print(' ',p['vc'],p['dvc'],'same',p['same_slot0'],'fp',p['fp_vc'],p['fp_dvc'],'norm',p['norm_equal'])
print('hash:',json.dumps(R['hash_slot0']))
print('--- reps call targets ---')
for k,v in REPS.items(): print(k,v['slot0'],v['fp'],'ncall',v['ncall'],v['calls'])
print('--- TypeList 0x7e4dd8 slots ---')
for s in R['tl_slots']: print(s['slot'],s['va'],s['fp'])
print('slot0/1/5/6 == VC:',R['tl_slot0_norm_equal_vc'],R['tl_slot1_norm_equal_vc'],R['tl_slot5_norm_equal_vc'],R['tl_slot6_norm_equal_vc'])
print('slot2/3/4 != VC:',R['tl_slot2_neq_vc'],R['tl_slot3_neq_vc'],R['tl_slot4_neq_vc'])
