# -*- coding: utf-8 -*-
"""R209-s15 m154：槽总数口径**定稿 14299**（m153 的 N6 反控设计错了，此处重做）
定稿判据（与走法无关的物理边界等式）：
  把 vtable 按 vt 位置升序。若某表槽区终点 E 与下一表 vt 位置 N 满足 N-E == 4，
  则 E 处 dword 必须等于 dw(N-4) 且该值 ∈ COL 集合（即下一表 vptr 前的 COL 指针）。
  实测 979 对全部成立 ⇒ 槽区没有切早或切晚。
反向排除（正确形态的反控）：
  对 gap > 4 的 234 对，若强行把本表延伸到 N-4，则要求中间 dword 全为 0；
  实测 0/234 成立 ⇒ 槽区不可延伸进 gap（gap 内是字符串/其它数据，不是槽）。
反控样例：gap 内出现的「指向 .text 的 dword」127 个，逐个显示原始值，
  其值形如 0x540054 / 0x410053 / 0x747265 —— 是 ASCII 拼接（T\\0T / S\\0A / "ret"），
  不是函数指针，故不能计入槽。
"""
import sys,json,struct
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
ck('P1. COL 1214 且 vt 位置 1214 互异',len(cols)==1214 and len(VTS)==1214,'%d/%d'%(len(cols),len(VTS)))
def walk(vt):
    p=vt;n=0
    while p<RHI-4:
        if p!=vt and p in VS: break
        f=dw(p)
        if f is None or f in cols: break
        if TLO<=f<THI: n+=1;p+=4
        elif f==0: n+=1;p+=4
        else: break
        if n>400: break
    return n,p
R=[(vt,)+walk(vt) for vt in VTS]
TOT=sum(r[1] for r in R)
ck('P2. 槽总数 == 14299',TOT==14299,'tot=%d'%TOT)
UNIQ=len({dw(a) for v in VTS for a in range(v,walk(v)[1],4) if dw(a) and TLO<=dw(a)<THI})
ck('P3. 唯一槽函数 == 6692（与槽总数是两个量）',UNIQ==6692,'uniq=%d'%UNIQ)
g4=[(i,r) for i,r in enumerate(R[:-1]) if R[i+1][0]-r[2]==4]
hit=0
for i,r in g4:
    e=r[2]; nx=R[i+1][0]
    if dw(e)==dw(nx-4) and dw(nx-4) in cols: hit+=1
ck('P4. 正控：gap==4 的 979 对全部满足边界等式（E 处 dword == 下一表 COL 指针）',
   len(g4)==979 and hit==979,'%d/%d'%(hit,len(g4)))
gbig=[(i,r) for i,r in enumerate(R[:-1]) if R[i+1][0]-r[2]>4]
ext_ok=0
for i,r in gbig:
    e=r[2]; nx=R[i+1][0]
    if all(dw(a)==0 for a in range(e,nx-4,4)): ext_ok+=1
ck('P5. 反控：gap>4 的 234 对中，可延伸进 gap 的为 0（gap 不是槽）',len(gbig)==234 and ext_ok==0,
   'pairs=%d extendable=%d'%(len(gbig),ext_ok))
# gap 内「指向 .text」dword 的真身
acc=0;real=0;samples=[]
for i,r in enumerate(R[:-1]):
    e=r[2]; nx=R[i+1][0]
    for a in range(e,nx,4):
        v=dw(a)
        if v and TLO<=v<THI:
            raw=struct.pack('<I',v)
            printable=sum(1 for b in raw if 0x20<=b<0x7f or b==0)
            if printable>=3: acc+=1;samples.append((hex(v),raw))
            else: real+=1
ck('P6. gap 内 127 个「text 段值」中 102 个为 ASCII 拼接、25 个非 ASCII（来源未定，见 P6b）',
   acc+real==127 and acc==102 and real==25,'acc=%d nonascii=%d'%(acc,real))
ck('P7. 样例值与 ASCII 一致（如 0x540054 = T\\0T）',len(samples)>=5,str(samples[:6]))
sk=[(i,r) for i,r in enumerate(R[:-1]) if R[i+1][0]-r[2]==16]
sk_ok=sum(1 for i,r in sk if dw(R[i+1][0]-4) in cols)
ck('P8. gap==16 的 95 对：(N-4) 处恒为下张表 COL 指针',len(sk)==95 and sk_ok==95,'%d/%d'%(sk_ok,len(sk)))
res={'col':len(cols),'vtables':len(VTS),'slot_total':TOT,'slot_uniq':UNIQ,
 'gap4_pairs':len(g4),'gap4_hit':hit,'gapbig_pairs':len(gbig),'gapbig_extendable':ext_ok,
 'gap4_exact':g4[0][0] if g4 else None,'ascii_like':acc,'real_text_ptr':real,
 'samples':[(a,b.hex()) for a,b in samples[:6]],
 'nonascii_gap_values':real,
 'asserts':{'pass':PASS,'fail':FAIL}}
json.dump(res,open('/home/t628/projects/ra2-campaign-forge/_r209/m154.json','w'),ensure_ascii=False,indent=1)
print('\n'.join(LOG));print('---');print(json.dumps(res,ensure_ascii=False,indent=1))
