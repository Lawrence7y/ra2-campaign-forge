# -*- coding: utf-8 -*-
"""R209-s15 m142：vtable 边界口径裁决（rule A = 上段游走口径 vs rule B = 下一 vt 位置截断口径）
判别方法（与结构无关的独立证据）：同一模板基类的多张表槽数应当一致。
 对于每个模板基名（如 .?AV?$DynamicVectorClass@），统计其下各表槽数的不同取值个数；
 正确口径应使「每基名槽数唯一」的比例高。
输出 m142.json/.out，含正反控。
"""
import sys,json,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW; dw=P.dw
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
RD=P.B['.rdata']; RLO,RHI=RD['lo'],RD['hi_file']
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s | %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s | %s'%(n,d))

# ---- 找 COL 与 vt 位置（沿用 m141 已验证口径） ----
cols={};o=RLO
while o<RHI-24:
    td=dw(o+12);cd=dw(o+16)
    if td and cd and P.where(td) in ('.data','.rdata') and P.where(cd)=='.rdata':
        nm=P.cstr(td+8,240)
        if nm and nm[:3] in (b'.?A',b'.?V',b'.?U'): cols[o]=nm.decode('latin1')
    o+=4
vtpos=[];o=RLO
while o<RHI-4:
    if dw(o) in cols: vtpos.append(o+4)
    o+=4
VTS=set(vtpos)
ck('C1. COL 1214 / vt 位置 1214',len(cols)==1214 and len(vtpos)==1214,'cols=%d vt=%d'%(len(cols),len(vtpos)))

def walk(vt,guard,countzero):
    p=vt; sl=[]
    while p<RHI-4:
        if guard and p!=vt and p in VTS: break
        f=dw(p)
        if f is None: break
        if f in cols: break
        if TLO<=f<THI: sl.append(f); p+=4
        elif f==0:
            if countzero: sl.append(0)
            p+=4
        else: break
        if len(sl)>400: break
    return sl

A={vt:walk(vt,False,False) for vt in VTS}   # 上段 m134 口径（0 跳过、不设 vt 守卫）
B={vt:walk(vt,True,True)  for vt in VTS}    # 本轮口径（0 计空槽、下一 vt 位置截断）
def stats(D):
    tot=sum(len(v) for v in D.values())
    uniq=len({x for v in D.values() for x in v if x})
    return tot,uniq
tA,uA=stats(A); tB,uB=stats(B)
ck('C2. 上段口径复现：唯一槽函数 == 6692',uA==6692,'total=%d uniq=%d'%(tA,uA))
ck('C3. 本轮口径：槽总数 13184 / 唯一槽函数 6334',tB==13184 and uB==6334,'total=%d uniq=%d'%(tB,uB))

# ---- 模板基名一致性判别 ----
def basename(n):
    m=re.match(r'^\.\?A[VU]\?\$(.+?)@',n)
    return ('TPL:'+m.group(1)) if m else ('PLAIN:'+n)
def consistency(D):
    g={}
    for vt,sl in D.items():
        nm=cols.get(dw(vt-4),'?')
        g.setdefault(basename(nm),set()).add(len(sl))
    multi={k:v for k,v in g.items() if sum(1 for x in D if basename(cols.get(dw(x-4),'?'))==k)>=2}
    ok=len([1 for k,v in multi.items() if len(v)==1])
    return len(g),len(multi),ok,sorted(((k,sorted(v)) for k,v in multi.items() if len(v)>1),key=lambda z:-len(z[1]))[:6]
gA,gmA,okA,badA=consistency(A)
gB,gmB,okB,badB=consistency(B)
ck('C4. 基名一致性：本轮口径优于上段口径',okB>okA,'A ok=%d/%d  B ok=%d/%d'%(okA,gmA,okB,gmB))
ck('C5. 本轮口径下「每基名槽数唯一」比例 > 95%',okB/max(gmB,1)>0.95,'%.4f'%(okB/max(gmB,1)))
ck('C6. 上段口径下该比例明显更低 (<80%)',okA/max(gmA,1)<0.80,'%.4f'%(okA/max(gmA,1)))

# ---- 逐表差异 ----
diff=[vt for vt in VTS if len(A[vt])!=len(B[vt])]
ck('C7. 两口径存在差异的表数 > 0',len(diff)>0,'diff_tables=%d'%len(diff))
ex=sorted(diff)[:5]
res={'A':{'total':tA,'uniq':uA,'ok':okA,'multi':gmA},'B':{'total':tB,'uniq':uB,'ok':okB,'multi':gmB},
     'diff_tables':len(diff),'diff_examples':[{'vt':hex(v),'col':hex(dw(v-4)),'name':cols.get(dw(v-4)),
        'n_A':len(A[v]),'n_B':len(B[v]),'beyond':[hex(x) for x in A[v][len(B[v]):len(B[v])+6]]} for v in ex],
     'badA':badA,'badB':badB,
     'asserts':{'pass':PASS,'fail':FAIL}}
json.dump(res,open('/home/t628/projects/ra2-campaign-forge/_r209/m142.json','w'),ensure_ascii=False,indent=1)
print('\n'.join(LOG));print('---')
print(json.dumps({k:v for k,v in res.items() if k!='badA'},ensure_ascii=False,indent=1)[:2600])
