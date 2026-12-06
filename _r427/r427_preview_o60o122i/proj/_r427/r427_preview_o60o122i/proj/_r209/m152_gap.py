# -*- coding: utf-8 -*-
"""R209-s15 m152：槽总数口径的独立判据 —— .rdata 中 vtable 的物理相邻性
思路（与「模板一致性」正交）：
 若表 T 的槽在 .rdata 里是连续排布的，且下一张表的 vt 位置紧随其后，
 则「T 最后一个槽 dword 的结束地址」到「下一张表 vt 位置」之间只应有 0 填充/对齐空隙；
 若实际存在非 0 的 dword（即被我们终止规则切掉的内容），说明我们的终止口径过早。
判据：
 (a) 按 vt 位置升序，相邻两表之间计算 gap_bytes = next_vt - (last_slot_end)
 (b) 统计 gap_bytes 的分布；若 0 占比极高 ⇒ 物理相邻性成立，可用它定边界
 (c) 对 gap 内若存在指向 .text 的 dword，则该 dword 应计入槽（口径为「晚」）；统计这种表的数量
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
ck('M1. vt 位置 1214 个互异',len(VTS)==1214,'n=%d'%len(VTS))
# 按「遇下一 vt 位置 / COL / 非 .text 非 0 / 0 计空槽」的晚口径走，记录槽尾
SL={}
for vt in VTS:
    p=vt; n=0
    while p<RHI-4:
        if p!=vt and p in VS: break
        f=dw(p)
        if f is None or f in cols: break
        if TLO<=f<THI: n+=1;p+=4
        elif f==0: n+=1;p+=4
        else: break
        if n>150: break
    SL[vt]=(n,p)   # 槽数, 槽区结束地址（不含）
tot=sum(n for n,_ in SL.values())
ck('M2. 晚口径槽总数 13184',tot==13184,'tot=%d'%tot)
# 相邻表 gap
gaps={}
anom=[]
for i,vt in enumerate(VTS[:-1]):
    end=SL[vt][1]; nx=VTS[i+1]
    g=nx-end
    if g<0:
        anom.append((hex(vt),hex(end),hex(nx),g)); continue
    gaps[g]=gaps.get(g,0)+1
ck('M3. 无「槽区越过下一 vt」的负 gap 表',not anom,'anom=%s'%anom[:5])
tot_gap=sum(k*v for k,v in gaps.items())
ck('M4. gap 全为 4 的整数倍（dword 对齐）',all(k%4==0 for k in gaps),'bad=%s'%[k for k in gaps if k%4])
ck('M5. gap==0 的表占多数（物理相邻）',gaps.get(0,0)>600,'gap0=%d of %d'%(gaps.get(0,0),len(VTS)-1))
# gap 内是否含指向 .text 的 dword（若有 ⇒ 我们的终止过早）
inside=0;inel=0
for i,vt in enumerate(VTS[:-1]):
    end=SL[vt][1]; nx=VTS[i+1]
    if nx<=end: continue
    found=0
    for a in range(end,nx,4):
        v=dw(a)
        if v and TLO<=v<THI: found+=1
    if found: inside+=found; inel+=1
ck('M6. gap 内完全没有指向 .text 的 dword（终止不过早）',inside==0,'tables_with_text_dw=%d total=%d'%(inel,inside))
# gap 内是否全为 0
nz=0;nzel=0
for i,vt in enumerate(VTS[:-1]):
    end=SL[vt][1]; nx=VTS[i+1]
    for a in range(end,nx,4):
        v=dw(a)
        if v: nz+=1;nzel+=1
ck('M7. gap 内非 0 dword 数 == 0（gap 纯对齐填充）',nz==0,'nonzero=%d'%nz)
res={'vt_count':len(VTS),'late_caliber_total':tot,'gap_hist':{str(k):v for k,v in sorted(gaps.items())},
 'gap0':gaps.get(0,0),'gap_sum':tot_gap,'text_dw_in_gap':inside,'nonzero_dw_in_gap':nz,
 'asserts':{'pass':PASS,'fail':FAIL}}
json.dump(res,open('/home/t628/projects/ra2-campaign-forge/_r209/m152.json','w'),ensure_ascii=False,indent=1)
print('\n'.join(LOG));print('---');print(json.dumps(res,ensure_ascii=False,indent=1))
