# -*- coding: utf-8 -*-
"""R209-s10e: (a) 0x7c8b3d/0x7c8e17 调用点族计数 (b) 0x7c93e8 是否逐元素析构
   (c) 全部 388 族成员的 vtable 归属+槽位 (d) 三张 TypeList 表 slot0 关系 (e) 7 槽语义标签基线"""
import sys,struct,json,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
RAW=P.RAW;TLO,THI=P.B['.text']['lo'],P.B['.text']['hi_file']
RD=(P.B['.rdata']['lo'],P.B['.rdata']['hi_file']);DA=(P.B['.data']['lo'],P.B['.data']['hi_file'])
def inr(v,r): return r[0]<=v<r[1]
def tdname(td):
    if not td or not (inr(td,RD) or inr(td,DA)): return None
    n=P.cstr(td+8,200); return n.decode('latin1') if n and n.startswith(b'.?A') else None
CC={}
def colinfo(col):
    if col in CC: return CC[col]
    r=None
    if col and (inr(col,RD) or inr(col,DA)) and P.dw(col)==0:
        td=P.dw(col+0xc); nm=tdname(td)
        if nm: r={'col':col,'td':td,'name':nm,'chd':P.dw(col+0x10)}
    CC[col]=r;return r
def vtable(vf):
    sl=[];cur=vf
    while len(sl)<=400:
        v=P.dw(cur)
        if v is None or P.where(v)!='.text': break
        sl.append(v);cur+=4
    return sl
vts={}
for lo,hi in (RD,DA):
    o0=P.r2o(lo);o1=P.r2o(hi-1)+1
    for off in range(o0,o1-3,4):
        ci=colinfo(struct.unpack_from('<I',RAW,off)[0])
        if ci:
            vf=lo+(off-o0)+4
            if vf not in vts: vts[vf]=ci
res={}
SL={vf:vtable(vf) for vf in vts}
# (c) 388 族成员归属
fam=set(int(x,16) for x in json.load(open('_r209/m57.json'))['family']['members'])
own={}
for vf,sl in SL.items():
    if sl and sl[0] in fam: own[sl[0]]=(vf,vts[vf]['name'],len(sl))
res['family_ownership_count']=len(own)
res['family_ownership_dup']=[hex(k) for k in own if sum(1 for vf,sl in SL.items() if sl and sl[0]==k)>1]
res['family_names']={hex(k):v[1] for k,v in own.items()}
res['family_nslots_hist']={}
for k,v in own.items(): res['family_nslots_hist'][v[2]]=res['family_nslots_hist'].get(v[2],0)+1
# (a) 调用点计数（capstone 逐字节重同步）
def callsites(tgt):
    out=[];cur=TLO;o1=P.r2o(THI-1)+1;bad=0
    while cur<THI:
        o=P.r2o(cur)
        if o is None or o>=o1: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: cur+=1;bad+=1;continue
        i=g[0]
        if i.mnemonic in('call','jmp') and i.op_str.startswith('0x') and int(i.op_str,16)==tgt:
            out.append(i.address)
        cur=i.address+i.size if i.size else cur+1
    return out,bad
for t in (0x7c8b3d,0x7c8e17,0x7c93e8,0x7c9442):
    s,b=callsites(t); res['calls_%x'%t]={'n':len(s),'resync':b,'first':[hex(x) for x in s[:8]]}
# (b) 0x7c93e8 体
def body(va,lim=800):
    ins=[];cur=va
    while cur<va+lim:
        o=P.r2o(cur)
        if o is None: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: break
        i=g[0];ins.append(i);cur=i.address+i.size
        if i.mnemonic in('ret','retn'): break
    return ins
for t in (0x7c93e8,0x7c9442):
    ins=body(t)
    res['body_%x'%t]={'n':len(ins),'span':ins[-1].address+ins[-1].size-t if ins else 0,
      'rets':[(hex(i.address),i.op_str) for i in ins if i.mnemonic=='ret'],
      'calls':[i.op_str for i in ins if i.mnemonic=='call'],
      'disp':sorted(set(re.findall(r'\+ 0x([0-9a-f]+)\]',' '.join(i.op_str for i in ins)))),
      'asm':['%08x %s %s'%(i.address,i.mnemonic,i.op_str) for i in ins[:20]]}
# (d) 三 TypeList 表对比
res['typelist_cmp']={}
for vf in (0x7e4dd8,0x7eabc8,0x7eabe8,0x7eac08,0x7ea9c4):
    res['typelist_cmp'][hex(vf)]={'name':vts[vf]['name'],'slots':[hex(x) for x in SL[vf]],'n':len(SL[vf])}
# (e) 目标五表 7 槽逐一（VectorClass 系）
res['vc7']={}
for vf in (0x7e4db8,0x7eac28,0x7eac48,0x7eac68,0x7ea9e4):
    row=[]
    for s,v in enumerate(SL[vf]):
        ins=body(v,lim=250)
        row.append({'s':s,'va':hex(v),'n':len(ins),'span':ins[-1].address+ins[-1].size-v if ins else 0,
            'ret':[i.op_str for i in ins if i.mnemonic=='ret'],
            'disp':sorted(set(re.findall(r'\+ 0x([0-9a-f]+)\]',' '.join(i.op_str for i in ins)))),
            'calls':[i.op_str for i in ins if i.mnemonic=='call'],
            'head':['%s %s'%(i.mnemonic,i.op_str) for i in ins[:4]]})
    res['vc7'][hex(vf)]={'name':vts[vf]['name'],'rows':row}
print(json.dumps(res,ensure_ascii=False,indent=1,default=str))
