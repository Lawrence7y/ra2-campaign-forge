# -*- coding: utf-8 -*-
"""判定 Logic/Layer 的 slot1..6 是否 = 基类 AbstractClass 的虚函数（非覆写 ⇒ 同一地址）。
   并核对三张「非容器表」的 RTTI numBase 与 COL 结构。"""
import sys,struct,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW;RD=(P.B['.rdata']['lo'],P.B['.rdata']['hi_file']);DA=(P.B['.data']['lo'],P.B['.data']['hi_file'])
md=Cs(CS_ARCH_X86,CS_MODE_32)
def inr(v,r): return r[0]<=v<r[1]
def bd(va,lim=3000):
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
def cstr(va,m=300):
    b=P.cstr(va,m); return b.decode('latin1') if b else None
R={}
# 找所有含 'AbstractClass' 的 type_info
hits=[]
for lo,hi in (RD,DA):
    o0=P.r2o(lo);o1=P.r2o(hi-1)+1
    buf=RAW[o0:o1]
    for m in re.finditer(rb'\.\?A[VU]AbstractClass@@',buf):
        hits.append(lo+m.start()-8)  # 名称前 8 字节是 type_info 头
R['typeinfo_hits']=['0x%06x'%h for h in hits]
R['names']=[cstr(h+8) for h in hits]
# 用这些 type_info 反查 COL（COL+0xc == type_info 地址）
targets=set(hits)
cols=[]
for lo,hi in (RD,DA):
    o0=P.r2o(lo);o1=P.r2o(hi-1)+1
    for off in range(o0,o1-3,4):
        v=struct.unpack_from('<I',RAW,off)[0]
        if v in targets and P.dw(v-4)!=None:
            cand=lo+(off-o0)-0xc  # COL 起点
            if inr(cand,RD) and P.dw(cand)==0 and P.dw(cand+0x10)==v:
                cols.append((cand,v,cstr(v+8)))
R['cols']=[{'col':'0x%06x'%c,'td':'0x%06x'%t,'name':n,'numBase':P.dw(P.dw(c+0x14)+8) if P.dw(c+0x14) else None,
            'offset':P.dw(c+4),'cdOffset':P.dw(c+8)} for c,t,n in cols]
# AbstractClass 的首个 COL 的 vfptr 及其槽
if cols:
    c=cols[0][0]; vf=c+4
    R['abstract_vf']='0x%06x'%vf
    R['abstract_slots']=[{'k':k,'va':'0x%06x'%v,'fp':list(fp(v))} for k,v in enumerate(vt(vf))]
# 三张非容器表 numBase
for t in (0x7e18fc,0x7e5c54,0x7e6060):
    c=P.dw(t-4)
    R['tbl_%06x'%t]={'col':'0x%06x'%c if c else None,
      'numBase':P.dw(P.dw(c+0x14)+8) if c and P.dw(c+0x14) else None,
      'offset':P.dw(c+4) if c else None,'cdOffset':P.dw(c+8) if c else None,
      'name':cstr(P.dw(c+0xc)+8) if c else None}
# 容器表 numBase 对照
for t in (0x7eac28,0x7e4dd8):
    c=P.dw(t-4)
    R['tbl_%06x'%t]={'numBase':P.dw(P.dw(c+0x14)+8),'name':cstr(P.dw(c+0xc)+8)}
json.dump(R,open('_r209/n8_base.json','w'),indent=1)
print(json.dumps({k:v for k,v in R.items() if k!='abstract_slots'},indent=1,ensure_ascii=False)[:2500])
if 'abstract_slots' in R:
    print('--- abstract slots ---')
    for s in R['abstract_slots']: print(s['k'],s['va'],s['fp'])
