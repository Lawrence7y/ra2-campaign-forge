# -*- coding: utf-8 -*-
"""R209-s11 判据套件之二：14 组 TL/VC 配对（含 VRGB 反例）+ 三模板槽址共享拓扑细目
   + +0x10 字段归属 + 构造器写集 + 0x67b8xx 三宿主非 vtable 身份。含正反控。"""
import sys,struct,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW
RD=(P.B['.rdata']['lo'],P.B['.rdata']['hi_file']);DA=(P.B['.data']['lo'],P.B['.data']['hi_file'])
TLO,THI=P.B['.text']['lo'],P.B['.text']['hi_file']
md=Cs(CS_ARCH_X86,CS_MODE_32)
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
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
            dp[i][j]=dp[i+1][j+1]+1 if A[i]==B[j] else max(dp[i+1][j],dp[i][j+1])
    return m+n-2*dp[0][0]
THIS=re.compile(r'\[(esi|edi|ecx)\s*\+\s*(0x[0-9a-f]+|\d+)\]')
def _off(t): return int(t,16) if t.startswith('0x') else int(t)
def rw(ins):
    o={}
    for i in ins:
        m=THIS.search(i.op_str)
        if not m: continue
        off=_off(m.group(2))
        d=o.setdefault(off,[0,0])
        if '[' in i.op_str.split(',')[0]: d[1]+=1
        else: d[0]+=1
    return o
SL=scan();T={}
for vf,col,nm in SL:
    t,e=tmpl(nm)
    if t: T[(t,e)]=(vf,nm,vt(vf))

# ===== U1 14 组 TL/VC 配对 =====
pairs=[]
for key in T:
    if key[0]!='TypeList': continue
    vck=('VectorClass',key[1])
    if vck in T: pairs.append((key[1],T[key],T[vck]))
ck('U1.pairs_14',len(pairs)==14,'got=%d'%len(pairs))
std=[];odd=[]
for e,tv,vc in pairs:
    p=[pos(ext(tv[2][k]),ext(vc[2][k])) for k in range(7)]
    l=[lcs(ext(tv[2][k]),ext(vc[2][k])) for k in range(7)]
    (odd if p!=[0,0,47,14,23,0,0] else std).append((e[:28],p,l))
ck('U1.std_13',len(std)==13,'got=%d'%len(std))
ck('U1.odd_1',len(odd)==1,str([o[0] for o in odd]))
ck('U1.odd_is_VRGB',odd[0][0].startswith('VRGBClass'),str(odd[0][:2]))
ck('U1.odd_pos',odd[0][1]==[0,0,53,14,35,0,0],str(odd[0][1]))
ck('U1.std_lcs',all(s[2]==[0,0,22,1,10,0,0] for s in std),str(std[0][2]))
ck('U1.neg_not_14_std',len(std)!=14,'')
ck('U1.neg_slot0_never_diff',all(s[1][0]==0 and s[1][1]==0 and s[1][5]==0 and s[1][6]==0 for s in std),'')
ck('U1.slots_diff_only_234',all(s[1][2]>0 and s[1][3]>0 and s[1][4]>0 for s in std),'')

# ===== U2 槽址共享细目 =====
def eqv(t1,t2):
    agg=[0]*7;n=0
    for key in T:
        if key[0]==t1 and (t2,key[1]) in T:
            a=T[key][2];b=T[(t2,key[1])][2];n+=1
            for k in range(7): agg[k]+=1 if a[k]==b[k] else 0
    return n,agg
n1,a1=eqv('VectorClass','DynamicVectorClass')
n2,a2=eqv('DynamicVectorClass','TypeList')
ck('U2.vc_dvc_only_slot1_6',a1[1]==195 and a1[6]==195 and sum(a1)==390,str(a1))
ck('U2.dvc_tl_all_but_slot0',a2[0]==0 and sum(a2)==13*6,str(a2))
ck('U2.neg_vc_dvc_not_all7',sum(a1)!=195*7,'')
# 反控：+0x10 的访问只出现在 DVC/TL 的 slot2/3/4 ⇒ DVC 与 TL 在 slot2/3/4 同址
DVC=vt(0x7eac88);TL=vt(0x7eac08)
ck('U2.dvc_tl_slot2_same_va',DVC[2]==TL[2] and DVC[3]==TL[3] and DVC[4]==TL[4],
   '%s %s %s'%('0x%06x'%DVC[2],'0x%06x'%DVC[3],'0x%06x'%DVC[4]))
ck('U2.dvc_tl_slot0_diff_va',DVC[0]!=TL[0],'')

# ===== U3 +0x10 字段归属 =====
VC=vt(0x7eac28)
def has10(slots): return [0x10 in rw(ext(v)) for v in slots]
cv=has10(VC);cd=has10(DVC);ct=has10(TL)
ck('U3.vc_no_10_any_slot',sum(cv)==0,str(cv))
ck('U3.dvc_10_in_234',cd[2] and cd[3] and cd[4],str(cd))
ck('U3.dvc_no_10_in_0_1_5_6',not(cd[0] or cd[1] or cd[5] or cd[6]),str(cd))
ck('U3.tl_same_as_dvc',ct==cd,'')
ck('U3.neg_not_all_templates_same',cv!=cd,'')
# 构造器写集：DVC 写 +0x10/+0x14，VC 不写
wvc=rw(ext(0x5138f0));wdvc=rw(ext(0x513190))
ck('U3.vc_ctor_writes',set(k for k,v in wvc.items() if v[1])=={4,8,12,13},str(sorted(wvc)))
ck('U3.dvc_ctor_writes_10_14',0x10 in wdvc and 0x14 in wdvc,str(sorted(wdvc)))
ck('U3.dvc_ctor_14_is_10',any(i.mnemonic=='mov' and i.op_str=='dword ptr [esi + 0x14], 0xa' for i in ext(0x513190)),'')
ck('U3.neg_vc_ctor_no_10',0x10 not in wvc,str(sorted(wvc)))
ck('U3.dvc_ctor_ret8',[i.op_str for i in ext(0x513190) if i.mnemonic in('ret','retn')]==['8'],'')

# ===== U4 slot2/slot3 的 +0x10 语义 =====
e2=ext(DVC[2]);e3=ext(DVC[3])
ck('U4.slot2_clamps_10',any(i.mnemonic=='mov' and i.op_str=='dword ptr [esi + 0x10], eax' for i in e2),'')
ck('U4.slot3_zeroes_10',any(i.mnemonic=='mov' and i.op_str=='dword ptr [esi + 0x10], ebx' for i in e3),'')
ck('U4.slot2_clamp_after_cmp',any(i.mnemonic=='jge' for i in e2),'')
ck('U4.neg_vc_slot2_no_clamp',not any('+ 0x10]' in i.op_str for i in ext(VC[2])),'')

# ===== U5 0x67b8xx 三宿主 =====
HOSTS=[0x67bb10,0x67b8f0,0x67b720]
hb={h:ext(h) for h in HOSTS}
ck('U5.hosts_ext_148',[len(v) for v in hb.values()]==[148]*3,str([len(v) for v in hb.values()]))
ck('U5.hosts_span_464',[v[-1].address+v[-1].size-v[0].address for v in hb.values()]==[464]*3,'')
ck('U5.hosts_not_in_any_av_table',not any(h in T[key][2] for h in HOSTS for key in T),'')
# 主机不在 1216 槽任一槽
ANYS=set()
for vf,col,nm in SL:
    for s in vt(vf): ANYS.add(s)
ck('U5.hosts_not_in_1216_slots',not (set(HOSTS)&ANYS),str(sorted(set(HOSTS)&ANYS)))
ck('U5.neg_still_code',all(len([i for i in v if i.mnemonic in('ret','retn')])==2 for v in hb.values()),'')
# 三宿主各调不同解析器
par={0x67bb10:'0x524cb0',0x67b8f0:'0x41cef0',0x67b720:'0x7480d0'}
ck('U5.three_parsers',[any(i.op_str==par[h] for i in hb[h]) for h in HOSTS]==[True]*3,
   str({hex(h):par[h] for h in HOSTS}))
ck('U5.three_ctors',[any(i.op_str==c for i in hb[h]) for h,c in ((0x67bb10,'0x5138f0'),(0x67b8f0,'0x513990'),(0x67b720,'0x513940'))]==[True]*3,'')
ASG={0x67bb10:'0x512bd0',0x67b8f0:'0x513370',0x67b720:'0x512fa0'}
ck('U5.each_calls_own_assign',[any(i.op_str==ASG[h] for i in hb[h]) for h in HOSTS]==[True]*3,
   str({hex(h):ASG[h] for h in HOSTS}))
ck('U5.neg_assign_not_shared',len(set(ASG.values()))==3,'')
SLOT={0x67bb10:'[0x7eac34]',0x67b8f0:'[0x7eac74]',0x67b720:'[0x7eac54]'}
ck('U5.each_calls_own_slot1',[any(SLOT[h] in i.op_str for i in hb[h]) for h in HOSTS]==[True]*3,
   str({hex(h):SLOT[h] for h in HOSTS}))
ck('U5.imm32_refs_zero',all(len([1 for off in range(P.r2o(TLO),P.r2o(THI-1),1) if RAW[off:off+4]==struct.pack('<I',h)])==0 for h in HOSTS),'')
ck('U5.neg_not_same_parser',par[0x67bb10]!=par[0x67b720],'')

# ===== U6 三赋值算子 =====
for v in (0x512bd0,0x512fa0,0x513370):
    E=ext(v)
    ck('U6.assign_%x_ext42'%v,len(E)==42 and E[-1].address+E[-1].size-E[0].address==108,'')
# 反控：与构造器不同体
ck('U6.neg_assign_ne_ctor',len(ext(0x512bd0))!=len(ext(0x513190)),'')
# 三体归一化逐条相同
A=nk(ext(0x512bd0));B=nk(ext(0x512fa0));C=nk(ext(0x513370))
ck('U6.three_identical',A==B==C,'diffAB=%d'%sum(1 for x,y in zip(A,B) if x!=y))

print('\n'.join(LOG))
print('=== PASS %d  FAIL %d ==='%(PASS,FAIL))
sys.exit(0 if FAIL==0 else 1)
