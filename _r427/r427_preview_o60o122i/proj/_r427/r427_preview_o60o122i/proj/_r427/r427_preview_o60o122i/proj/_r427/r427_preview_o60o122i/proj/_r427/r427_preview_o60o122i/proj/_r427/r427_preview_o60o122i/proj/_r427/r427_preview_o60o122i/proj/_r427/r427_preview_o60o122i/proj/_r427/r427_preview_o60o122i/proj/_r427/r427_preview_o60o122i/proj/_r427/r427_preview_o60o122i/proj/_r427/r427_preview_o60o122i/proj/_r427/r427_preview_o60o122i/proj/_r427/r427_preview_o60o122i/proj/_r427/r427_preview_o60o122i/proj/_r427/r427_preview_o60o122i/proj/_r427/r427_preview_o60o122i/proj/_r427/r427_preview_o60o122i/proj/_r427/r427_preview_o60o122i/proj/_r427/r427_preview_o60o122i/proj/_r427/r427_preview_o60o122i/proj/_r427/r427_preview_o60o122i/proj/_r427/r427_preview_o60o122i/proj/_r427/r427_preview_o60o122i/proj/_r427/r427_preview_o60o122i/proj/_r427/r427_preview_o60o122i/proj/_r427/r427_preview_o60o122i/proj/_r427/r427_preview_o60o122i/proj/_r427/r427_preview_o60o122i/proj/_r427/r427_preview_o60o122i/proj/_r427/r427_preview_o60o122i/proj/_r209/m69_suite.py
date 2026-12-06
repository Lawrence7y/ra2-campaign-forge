# -*- coding: utf-8 -*-
"""R209-s11 判据套件：409 表 slot0 全互异（推翻「24 张共用 slot0」）+ 三模板槽址共享拓扑
   + 线性定体截断订正（4/7 槽）+ 24 张非族表 10 组配对 + slot4 真语义 + 0x67b8xx 三宿主。
   每条含正控（真值必须成立）与反控（错值必须不成立）。"""
import sys,struct,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW
RD=(P.B['.rdata']['lo'],P.B['.rdata']['hi_file']);DA=(P.B['.data']['lo'],P.B['.data']['hi_file'])
md=Cs(CS_ARCH_X86,CS_MODE_32)
PASS=0;FAIL=0;LOG=[]
def ck(name,cond,detail=''):
    global PASS,FAIL
    if cond: PASS+=1; LOG.append('PASS %s %s'%(name,detail))
    else: FAIL+=1; LOG.append('FAIL %s %s'%(name,detail))
def inr(v,r): return r[0]<=v<r[1]
def tdn(td,pref=b'.?AV'):
    if not td or not (inr(td,RD) or inr(td,DA)): return None
    n=P.cstr(td+8,300)
    return n.decode('latin1') if n and n.startswith(pref) else None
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
def nk(ins): return [IMM.sub('IMM',i.mnemonic+' '+i.op_str) for i in ins]
def ndis(a,b):
    A,B=nk(a),nk(b);n=sum(1 for x,y in zip(A,B) if x!=y);return n+abs(len(A)-len(B))
THIS=re.compile(r'\[(esi|edi|ecx)\s*\+\s*(0x[0-9a-f]+)\]')
def toffs(ins): return sorted(set(int(m.group(2),16) for i in ins for m in THIS.finditer(i.op_str)))
TH10=re.compile(r'\[(esi|edi|ecx)\s*\+\s*0x10\]')

SL=scan()
CONT=[(vf,col,nm)+tmpl(nm) for vf,col,nm in SL if tmpl(nm)[0]]
TAB={}
for vf,col,nm,t,e in CONT: TAB[(t,e)]=(vf,nm,vt(vf))
FAM=set(int(x,16) for x in json.load(open('/home/t628/projects/ra2-campaign-forge/_r209/m57.json'))['family']['members'])

# ===== T1 409 表 / slot0 全互异 =====
ck('T1.n_cont',len(CONT)==409,'got=%d'%len(CONT))
s0=[t[2][0] for t in TAB.values()]
ck('T1.distinct_slot0_eq_409',len(set(s0))==409,'got=%d'%len(set(s0)))
from collections import Counter
share={v:c for v,c in Counter(s0).items() if c>1}
ck('T1.no_shared_slot0_groups',len(share)==0,'groups=%d'%len(share))
ck('T1.neg_not_385_distinct',len(set(s0))!=385,'')
ck('T1.neg_no_group_of_2',not any(c>=2 for c in Counter(s0).values()),'')
# 反控：表数 > 元素类型数 ⇒ slot0 若按元素类型折叠则不成立
ck('T1.slot0_not_per_elemtype',len(set(s0))!=200, str(len(set(s0))))

# ===== T2 槽址共享拓扑 =====
for k in (1,6):
    d=set(TAB[key][2][k] for key in TAB)
    ck('T2.slot%d_distinct_200'%k,len(d)==200,'got=%d'%len(d))
for k in (2,3,4,5):
    d=set(TAB[key][2][k] for key in TAB)
    ck('T2.slot%d_distinct_396'%k,len(d)==396,'got=%d'%len(d))
def cmpv(t1,t2):
    agg=[0]*7;n=0
    for key in TAB:
        if key[0]==t1 and (t2,key[1]) in TAB:
            a=TAB[key][2];b=TAB[(t2,key[1])][2];n+=1
            for k in range(7): agg[k]+= 1 if a[k]==b[k] else 0
    return n,agg
n1,a1=cmpv('VectorClass','DynamicVectorClass')
n2,a2=cmpv('DynamicVectorClass','TypeList')
n3,a3=cmpv('VectorClass','TypeList')
ck('T2.vc_dvc_pairs_195',n1==195,'got=%d'%n1)
ck('T2.vc_dvc_eqvec',a1==[0,195,0,0,0,0,195],str(a1))
ck('T2.dvc_tl_pairs_13',n2==13,'got=%d'%n2)
ck('T2.dvc_tl_eqvec',a2==[0,13,13,13,13,13,13],str(a2))
ck('T2.vc_tl_pairs_14',n3==14,'got=%d'%n3)
ck('T2.vc_tl_eqvec',a3==[0,14,0,0,0,0,14],str(a3))
ck('T2.neg_dvc_tl_not_all_slots',a2!=[13]*7,'')
ck('T2.neg_slot2_arithmetic_200plus196',len(set(TAB[key][2][2] for key in TAB))==200+196,'')

# ===== T3 24 张非族表 =====
NONF=[(key,TAB[key]) for key in TAB if TAB[key][2][0] not in FAM]
ck('T3.n_nonfam_24',len(NONF)==24,'got=%d'%len(NONF))
bytm=Counter(k[0] for k,_ in NONF)
ck('T3.vc10_dvc14',bytm['VectorClass']==10 and bytm['DynamicVectorClass']==14,str(dict(bytm)))
ck('T3.neg_no_typelist',bytm.get('TypeList',0)==0,'')
# 同元素类型 VC/DVC 配对
pairs=[]
for key,(vf,nm,s) in NONF:
    if key[0]=='VectorClass' and ('DynamicVectorClass',key[1]) in TAB:
        o=TAB[('DynamicVectorClass',key[1])]
        if o[2][0] not in FAM: pairs.append((key[1][:40],s[0],o[2][0],ndis(ext(s[0]),ext(o[2][0]))))
ck('T3.pairs_10',len(pairs)==10,'got=%d'%len(pairs))
ck('T3.pairs_9_identical',sum(1 for p in pairs if p[3]==0)==9,str([(p[0][:18],p[3]) for p in pairs]))
ck('T3.subzone_only_diff',[p for p in pairs if p[3]!=0][0][0].startswith('USubzoneTrackingStruct'),
   str([p for p in pairs if p[3]!=0]))
ck('T3.neg_not_10_identical',sum(1 for p in pairs if p[3]==0)!=10,'')
# Hash 系 4 张
H=[k for k,_ in NONF if 'HashObject' in k[1]]
ck('T3.hash4',len(H)==4,str([k[1][:45] for k in H]))
ck('T3.neg_hash_not_5',len(H)!=5,'')

# ===== T4 线性定体截断订正 =====
VC=vt(0x7eac28);TL08=vt(0x7eac08)
LINV=[len(lin(v)) for v in VC]; EXTV=[len(ext(v)) for v in VC]
SPNV=[ext(v)[-1].address+ext(v)[-1].size-v for v in VC]
ck('T4.lin_counts',LINV==[24,26,28,18,7,5,4],str(LINV))
ck('T4.ext_counts',EXTV==[24,31,73,18,23,10,4],str(EXTV))
ck('T4.ext_spans',SPNV==[73,62,174,39,51,27,13],str(SPNV))
ck('T4.truncated_4_slots',[i for i in range(7) if EXTV[i]!=LINV[i]]==[1,2,4,5],'')
ck('T4.neg_not_all_7_truncated',[i for i in range(7) if EXTV[i]!=LINV[i]]!=[0,1,2,3,4,5,6],'')
ck('T4.neg_slot0_not_truncated',EXTV[0]==LINV[0],'')

# ===== T5 slot4 真语义 =====
b4=ext(VC[4]); txt4='; '.join(i.mnemonic+' '+i.op_str for i in b4)
ck('T5.slot4_has_index_loop',any(i.mnemonic=='cmp' and 'dword ptr [ecx]' in i.op_str for i in b4),'')
ck('T5.slot4_returns_minus1',any(i.mnemonic=='or' and i.op_str=='eax, 0xffffffff' for i in b4),'')
ck('T5.slot4_23insn',len(b4)==23,'got=%d'%len(b4))
ck('T5.neg_slot4_not_only_c',not (len(b4)==7 and not any('+ 8]' in i.op_str for i in b4)),'')
ck('T5.slot4_reads_count8',any('[ecx + 8]' in i.op_str for i in b4),'')
ck('T5.slot4_reads_items4',any('[ecx + 4]' in i.op_str for i in b4),'')

# ===== T6 TL vs VC 逐槽差异（同元素类型 Infantry） =====
dl=[ndis(ext(VC[k]),ext(TL08[k])) for k in range(7)]
ck('T6.diff_vec',dl==[0,0,47,14,23,0,0],str(dl))
ck('T6.neg_not_all_identical',dl!=[0]*7,'')
ck('T6.tl_slot3_writes_10',any(re.search(r'\[esi\s*\+\s*0x10\]',i.op_str) and i.mnemonic=='mov' for i in ext(TL08[3])),'')
ck('T6.neg_vc_slot3_no_10',not any(TH10.search(i.op_str) for i in ext(VC[3])),'')

# ===== T7 三模板 +0x10 访问归属 =====
DVC=vt(0x7eac88)
TH10=re.compile(r'\[(esi|edi|ecx)\s*\+\s*0x10\]')
def t10(slots): return [any(TH10.search(i.op_str) for i in ext(v)) for v in slots]
cv=t10(VC); cd=t10(DVC)
ck('T7.vc_never_10',sum(cv)==0,str(cv))
ck('T7.dvc_slot234_touch_10',cd[2] and cd[3] and cd[4],str(cd))
ck('T7.dvc_slot0_1_5_6_not_10',not(cd[0] or cd[1] or cd[5] or cd[6]),str(cd))
ck('T7.neg_vc_not_dvc',sum(cv)!=sum(cd),'')
# +8 为元素个数：slot1 比较 [ecx+8]
ck('T7.slot1_cmp_8',any('[ecx + 8]' in i.op_str for i in ext(VC[1])),'')
ck('T7.slot2_sets_8',any(i.mnemonic=='mov' and '[esi + 8]' in i.op_str for i in ext(VC[2])),'')

# ===== T8 0x67b8xx 三宿主 =====
HOSTS=[0x67bb10,0x67b8f0,0x67b720]
hb={h:ext(h) for h in HOSTS}
ck('T8.hosts_148insn',all(len(v)==148 for v in hb.values()),str({hex(k):len(v) for k,v in hb.items()}))
ck('T8.hosts_2ret_c',all([i.op_str for i in v if i.mnemonic in('ret','retn')]==['0xc','0xc'] for v in hb.values()),
   str({hex(k):[i.op_str for i in v if i.mnemonic in('ret','retn')] for k,v in hb.items()}))
ck('T8.neg_not_99_linear',all(len(lin(h))==99 for h in HOSTS),'')
ck('T8.calls_parser_and_assign',any(i.op_str=='0x512fa0' for i in hb[0x67b720]),'')
ck('T8.three_distinct_parsers',
   [any(i.op_str==t for i in hb[h]) for h,t in ((0x67b720,'0x7480d0'),(0x67b8f0,'0x41cef0'),(0x67bb10,'0x524cb0'))]==[True]*3,'')
ck('T8.neg_no_vtable_slot',all(not any(True for key in TAB if h in TAB[key][2]) for h in HOSTS),'')

# ===== T9 三赋值算子真体 =====
for v in (0x512bd0,0x512fa0,0x513370):
    E=ext(v);L=lin(v)
    ck('T9.assign_%x'%v,len(E)==42 and len(L)==36 and E[-1].address+E[-1].size-E[0].address==108,'ext=%d lin=%d'%(len(E),len(L)))
ck('T9.neg_assign_not_36',len(ext(0x512bd0))!=36,'')

print('\n'.join(LOG))
print('=== PASS %d  FAIL %d ==='%(PASS,FAIL))
sys.exit(0 if FAIL==0 else 1)
