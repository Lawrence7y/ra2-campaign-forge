# -*- coding: utf-8 -*-
"""409 张容器表 × 7 槽：以「CFG 覆盖体 + 立即数归一化」判同构，给出每槽真实模板数。
   与 QZP 的 (条数,跨度,ret) 粗指纹对比。"""
import sys,json,re,hashlib,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW;RD=(P.B['.rdata']['lo'],P.B['.rdata']['hi_file']);DA=(P.B['.data']['lo'],P.B['.data']['hi_file'])
md=Cs(CS_ARCH_X86,CS_MODE_32)
def inr(v,r): return r[0]<=v<r[1]
def tdn(td):
    if not td or not (inr(td,RD) or inr(td,DA)): return None
    n=P.cstr(td+8,300)
    return n.decode('latin1') if n and n.startswith(b'.?AV') else None
def scan():
    out=[]
    for lo,hi in (RD,DA):
        o0=P.r2o(lo);o1=P.r2o(hi-1)+1
        for off in range(o0,o1-3,4):
            v=struct.unpack_from('<I',RAW,off)[0]
            if not v or not (inr(v,RD) or inr(v,DA)) or P.dw(v)!=0: continue
            nm=tdn(P.dw(v+0xc))
            if nm: out.append((lo+(off-o0)+4,v,nm))
    return out
def vt(vf,mx=400):
    s=[];c=vf
    while len(s)<=mx:
        v=P.dw(c)
        if v is None or P.where(v)!='.text': break
        s.append(v);c+=4
    return s
def tmpl(nm):
    m=re.match(r'\.\?AV\?\$(TypeList|VectorClass|DynamicVectorClass)@',nm or '')
    return m.group(1) if m else None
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
def nk(ins):
    return '\n'.join(IMM.sub('IMM',i.mnemonic+' '+i.op_str) for i in ins)
CACHE={}
def body(va):
    if va not in CACHE: CACHE[va]=ext(va)
    return CACHE[va]
SL=scan();CONT=[(vf,col,nm) for vf,col,nm in SL if tmpl(nm)]
R={'n_cont':len(CONT)}
tabs=[]
for vf,col,nm in CONT:
    s=vt(vf)
    tabs.append({'vf':'0x%06x'%vf,'tmpl':tmpl(nm),'name':nm,'slots':['0x%06x'%x for x in s],
                 'shapes':[hashlib.sha1(nk(body(x)).encode()).hexdigest()[:10] for x in s],
                 'extn':[len(body(x)) for x in s]})
R['tables']=tabs
from collections import Counter,defaultdict
R['distinct_shape_per_slot']={}
for k in range(7):
    c=Counter(t['shapes'][k] for t in tabs)
    R['distinct_shape_per_slot'][k]={'n_distinct':len(c),'top':c.most_common(6)}
R['all_distinct_shapes']=len(set(s for t in tabs for s in t['shapes']))
# 粗指纹（QZP 口径）对比
R['coarse_distinct_per_slot']={}
for k in range(7):
    cs=Counter((len(lin(int(t['slots'][k],16))),) for t in tabs)
    R['coarse_distinct_per_slot'][k]=len(cs)
# 按模板×槽 分组
g=defaultdict(Counter)
for t in tabs:
    for k in range(7): g[t['tmpl']][(k,t['shapes'][k])]+=1
R['by_tmpl_slot']={tm:{'%d'%k:len([1 for tt in tabs if tt['tmpl']==tm and True]) for k in range(7)} for tm in g}
R['tmpl_slot_shapes']={tm:{k:len(set(t['shapes'][k] for t in tabs if t['tmpl']==tm)) for k in range(7)} for tm in ('VectorClass','DynamicVectorClass','TypeList')}
json.dump(R,open('_r209/n13_shapes.json','w'),indent=1)
print('containers',R['n_cont'],'all_distinct_shapes',R['all_distinct_shapes'])
for k in range(7): print('slot',k,'distinct_norm_shapes',R['distinct_shape_per_slot'][k]['n_distinct'],'top',R['distinct_shape_per_slot'][k]['top'])
print('by template:',json.dumps(R['tmpl_slot_shapes']))
print('coarse distinct per slot (lin count only):',R['coarse_distinct_per_slot'])
