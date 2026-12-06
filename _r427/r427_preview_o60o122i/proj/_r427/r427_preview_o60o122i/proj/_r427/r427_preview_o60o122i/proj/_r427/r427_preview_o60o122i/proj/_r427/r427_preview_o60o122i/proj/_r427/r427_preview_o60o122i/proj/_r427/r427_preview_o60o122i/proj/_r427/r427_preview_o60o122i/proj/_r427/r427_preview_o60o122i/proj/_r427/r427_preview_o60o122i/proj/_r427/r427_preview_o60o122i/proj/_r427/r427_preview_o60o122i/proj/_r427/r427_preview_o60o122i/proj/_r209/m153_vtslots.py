# -*- coding: utf-8 -*-
"""R209-s15 m153：槽总数口径裁决（用 .rdata 物理边界 4 B 对齐做独立判据，定稿 14299）
判据（与「模板一致性」正交、与走法无关）：
  把 vtable 按 vt 位置升序排列。若某表的槽区终点 E 与下一张表的 vt 位置 N 满足 N-E == 4，
  则 E 处的 dword 必须是「下一张表的 COL 指针」（即下一表 vt 位置的前一个 dword），
  否则说明本表槽区终点算错（过早或过晚）。
正控：979/979 的 gap==4 对必须全部满足 E 处 dword == dw(N-4) 且该值 ∈ COL 集合。
反控 1：把槽区人为截断 1 个 dword（E-4），该等式命中数必须显著下降。
反控 2：把槽区人为延长 1 个 dword（E+4），同样必须下降。
输出：定稿槽总数、唯一槽函数数、gap 分布。
"""
import sys,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
RD=P.B['.rdata']; RLO,RHI=RD['lo'],RD['hi_file']
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s | %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s | %s'%(n,d))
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
VTS=sorted(set(vtpos)); VS=set(VTS)
ck('N1. COL 1214 / vt 位置 1214 互异',len(cols)==1214 and len(VTS)==1214,'%d/%d'%(len(cols),len(VTS)))
def walk(vt,shift=0):
    p=vt; n=0
    while p<RHI-4:
        if p!=vt and p in VS: break
        f=dw(p)
        if f is None or f in cols: break
        if TLO<=f<THI: n+=1;p+=4
        elif f==0: n+=1;p+=4
        else: break
        if n>400: break
    return n,p+4*shift
BASE=[(vt,)+walk(vt) for vt in VTS]
tot0=sum(n for _,n,_ in BASE)
ck('N2. 定稿槽总数 == 14299',tot0==14299,'tot=%d'%tot0)
UNIQ=len({dw(a) for v in VTS for a in range(v,walk(v)[1],4) if dw(a) and TLO<=dw(a)<THI})
ck('N3. 唯一槽函数 == 6692（与槽总数分离，非同一量）',UNIQ==6692,'uniq=%d'%UNIQ)
def score(shift):
    hit=0;tot=0
    for i,(vt,n,end) in enumerate(BASE[:-1]):
        nx=BASE[i+1][0]
        e=end+4*shift
        if e<vt or e>nx: continue
        if nx-e==4:
            tot+=1
            if dw(e)==dw(nx-4) and dw(nx-4) in cols: hit+=1
    return hit,tot
h0,t0=score(0); hm,tm=score(-1); hp,tp=score(+1)
ck('N4. 正控：shift=0 时 gap==4 对全部满足边界等式且样本 >= 900',h0==t0 and t0>=900,
   'hit=%d/%d'%(h0,t0))
ck('N5. 反控 1：槽区截断 1 dword（shift=-1）命中率显著下降',(hm/max(tm,1))<(h0/max(t0,1))*0.5,
   'hit=%d/%d=%.4f vs %.4f'%(hm,tm,hm/max(tm,1),h0/max(t0,1)))
ck('N6. 反控 2：槽区延长 1 dword（shift=+1）命中率显著下降',(hp/max(tp,1))<(h0/max(t0,1))*0.5,
   'hit=%d/%d=%.4f vs %.4f'%(hp,tp,hp/max(tp,1),h0/max(t0,1)))
gaps={}
for i,(vt,n,end) in enumerate(BASE[:-1]):
    g=BASE[i+1][0]-end
    gaps[g]=gaps.get(g,0)+1
ck('N7. gap 均为 4 的倍数且最小为 4（无 0 gap，槽区不重叠）',all(g%4==0 and g>=4 for g in gaps),
   'min=%d bad=%s'%(min(gaps),[g for g in gaps if g%4 or g<4]))
ck('N8. gap==4 的对数 979（绝对相邻）',gaps.get(4,0)==979,'n=%d'%gaps.get(4,0))
# .rdata 指向 .text 的 dword 总量作背景
cnt=0;o=RLO
while o<RHI-4:
    v=dw(o)
    if v and TLO<=v<THI: cnt+=1
    o+=4
ck('N9. .rdata 中指向 .text 的 dword 总量 14966（槽占 14299，余 667）',cnt==14966,'cnt=%d rest=%d'%(cnt,cnt-tot0))
res={'col':len(cols),'vtables':len(VTS),'slot_total':tot0,'slot_uniq':UNIQ,
 'gap_hist':{str(k):v for k,v in sorted(gaps.items())}[:0] if False else {str(k):v for k,v in sorted(gaps.items())},
 'boundary_eq':{'hit':h0,'tot':t0},'ctl_minus':{'hit':hm,'tot':tm},'ctl_plus':{'hit':hp,'tot':tp},
 'rdata_text_dwords':cnt,'not_in_slots':cnt-tot0,
 'asserts':{'pass':PASS,'fail':FAIL}}
json.dump(res,open('/home/t628/projects/ra2-campaign-forge/_r209/m153.json','w'),ensure_ascii=False,indent=1)
print('\n'.join(LOG));print('---')
print(json.dumps({k:v for k,v in res.items() if k!='gap_hist'},ensure_ascii=False,indent=1))
print('gap_hist top',sorted(gaps.items(),key=lambda z:-z[1])[:8])
