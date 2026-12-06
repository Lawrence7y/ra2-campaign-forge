# -*- coding: utf-8 -*-
"""14 组 TypeList/VectorClass 同元素类型对的逐槽差异（位置对齐口径 + 长度差），
   并给出 LCS 编辑距作第二口径，用于把审计 #647 的 A6 PARTIAL 钉死。"""
import sys,json,re,struct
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
    m=re.match(r'\.\?AV\?\$(TypeList|VectorClass|DynamicVectorClass)@(.*)$',nm or '')
    return (m.group(1),m.group(2)) if m else (None,None)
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
def pos(a,b):
    A,B=nk(a),nk(b);return sum(1 for x,y in zip(A,B) if x!=y)+abs(len(A)-len(B))
def lcs(a,b):
    A,B=nk(a),nk(b);m,n=len(A),len(B)
    dp=[[0]*(n+1) for _ in range(m+1)]
    for i in range(m-1,-1,-1):
        for j in range(n-1,-1,-1):
            dp[i][j]= dp[i+1][j+1]+1 if A[i]==B[j] else max(dp[i+1][j],dp[i][j+1])
    l=dp[0][0];return m+n-2*l
SL=scan();T={}
for vf,col,nm in SL:
    t,e=tmpl(nm)
    if t: T[(t,e)]=(vf,nm,vt(vf))
R={'pairs':[]}
for key in T:
    if key[0]!='TypeList': continue
    e=key[1]; vck=('VectorClass',e)
    if vck not in T: R['pairs'].append({'elem':e,'note':'no VC twin'}); continue
    tv=T[key];vc=T[vck]
    rows=[]
    for k in range(7):
        A=ext(tv[2][k]);B=ext(vc[2][k])
        rows.append({'k':k,'tl':'0x%06x'%tv[2][k],'vc':'0x%06x'%vc[2][k],
                     'n':[len(A),len(B)],'pos':pos(A,B),'lcs':lcs(A,B)})
    R['pairs'].append({'elem':e[:46],'tl_vf':'0x%06x'%tv[0],'vc_vf':'0x%06x'%vc[0],
        'pos':[r['pos'] for r in rows],'lcs':[r['lcs'] for r in rows],
        'ns':[r['n'] for r in rows],'rows':rows})
json.dump(R,open('_r209/n19_tl14.json','w'),indent=1)
for p in R['pairs']:
    if 'pos' in p: print('%-46s TL %s VC %s pos=%s lcs=%s n=%s'%(p['elem'],p['tl_vf'],p['vc_vf'],p['pos'],p['lcs'],p['ns']))
    else: print(p)
