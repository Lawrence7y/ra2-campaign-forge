# -*- coding: utf-8 -*-
"""R209-s15 m156：跨家族审计 #661 结论复算（主会话独立重算，规则 D）
审计 12 条：TRUE 10 / PARTIAL 2（A1 回边方向、A2 三口径）。逐条复算并把可采纳项落为新证据。
"""
import sys,json,struct,statistics,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW; r2o=P.r2o; dw=P.dw
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
RD=P.B['.rdata']; RLO,RHI=RD['lo'],RD['hi_file']
MD=Cs(CS_ARCH_X86,CS_MODE_32)
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s | %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s | %s'%(n,d))
def dec(f,mx=600,stopjmp=True):
    o=r2o(f); out=[]
    if o is None: return []
    for i in MD.disasm(RAW[o:o+64*mx],f):
        out.append(i)
        if i.mnemonic.startswith('ret') or i.mnemonic=='int3' or (stopjmp and i.mnemonic=='jmp'): break
    return out
# ---- A1 回边方向 ----
b=dec(0x4caf20,400,False)
jm=[(x.address,int(x.op_str,16)) for x in b if x.mnemonic=='jmp']
ck('R1. reb_sqrt 两条 jmp 均为向前（目标 > 站点），审计「回边」指正成立',
   len(jm)==2 and all(t>s for s,t in jm),str([(hex(s),hex(t)) for s,t in jm]))
back=[(x.address,x.mnemonic,int(x.op_str,16)) for x in b if x.mnemonic.startswith('j') and x.op_str.startswith('0x') and int(x.op_str,16)<x.address]
ck('R2. 真回边是 jne 0x4cb050 → 0x4caf2f（1 条）',
   back==[(0x4cb050,'jne',0x4caf2f)],str([(hex(a),m,hex(t)) for a,m,t in back]))
ck('R3. reb_sqrt 体量 92 条 / 314 B / 终点 0x4cb059 不变',len(b)==92 and b[-1].address+ b[-1].size-0x4caf20==314,'%d/%d'%(len(b),b[-1].address+b[-1].size-0x4caf20))
# ---- A2 三口径 ----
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
def walk(vt,mode):
    p=vt;n=0
    while p<RHI-4:
        if p!=vt and p in VS: break
        f=dw(p)
        if f is None or f in cols: break
        if TLO<=f<THI: n+=1;p+=4
        elif mode=='skipall': p+=4
        elif f==0: n+=1;p+=4
        else: break
        if n>400: break
    return n,p
ck('R4. COL 1214 / vt 1214 不变',len(cols)==1214 and len(VTS)==1214,'%d/%d'%(len(cols),len(VTS)))
ck('R5. COL +0 全为 0（1214/1214 无 signature）',
   all(dw(c)==0 for c in cols),'nonzero=%d'%sum(1 for c in cols if dw(c)))
ck('R6. COL +12 全落 .data、+16 全落 .rdata',
   all(P.where(dw(c+12))=='.data' for c in cols) and all(P.where(dw(c+16))=='.rdata' for c in cols),
   'td=%s chd=%s'%(set(P.where(dw(c+12)) for c in cols),set(P.where(dw(c+16)) for c in cols)))
ck('R7. .rdata 内 dword==1 的位置 861 处（反控非空洞）',
   sum(1 for a in range(RLO,RHI-4,4) if dw(a)==1)==861,'n=%d'%sum(1 for a in range(RLO,RHI-4,4) if dw(a)==1))
t_stop=sum(walk(v,'stop')[0] for v in VTS)
t_skip=sum(walk(v,'skipall')[0] for v in VTS)
ck('R8. stop 型口径槽总数 14299（本轮定稿值）',t_stop==14299,'stop=%d'%t_stop)
ck('R9. skip 型口径得 14571（≠ 14299）⇒「三口径恒同」作废，只有 stop 型成立',
   t_skip==14571 and t_skip!=t_stop,'skip=%d stop=%d'%(t_skip,t_stop))
u_stop=len({dw(a) for v in VTS for a in range(v,walk(v,'stop')[1],4) if dw(a) and TLO<=dw(a)<THI})
ck('R10. 唯一槽函数在 stop 型下 6692（此数与槽总数是两个量）',u_stop==6692,'uniq=%d'%u_stop)
# ---- A4/A6 slot0 ----
S0=[dw(v) for v in VTS]
ck('R11. 1214 张表全部 slot0 非零且落在 .text',
   len(S0)==1214 and all(v and TLO<=v<THI for v in S0),'n=%d'%len([v for v in S0 if v]))
U0=sorted(set(S0))
ck('R12. slot0 唯一函数 891',len(U0)==891,'uniq=%d'%len(U0))
B={f:dec(f) for f in U0}
def tk(f):
    if not B[f]: return 'undecoded'
    m=B[f][-1].mnemonic; o=B[f][-1].op_str
    if m=='jmp': return 'JMP'
    if m.startswith('ret'): return 'ret '+o if o else 'ret'
    return m
from collections import Counter
c=Counter(tk(f) for f in U0)
ck('R13. 三族 764/94/33 = 891',
   c.get('ret 4',0)+c.get('ret 8',0)+c.get('ret',0)==764 and c.get('ret 0xc',0)==94 and c.get('JMP',0)==33,
   str(dict(c)))
c73=[f for f in U0 if B[f] and B[f][-1].address+B[f][-1].size-f==73]
c8b=len([1 for f in c73 if any(x.mnemonic=='call' and x.op_str=='0x7c8b3d' for x in B[f])])
ck('R14. 73 B 家族 392 个，392/392 体内 call 0x7c8b3d（审计新证据，采纳）',
   len(c73)==392 and c8b==392,'%d/%d'%(c8b,len(c73)))
d=dec(0x7c8b3d,20)
ck('R15. 0x7c8b3d = 4 条薄封装（push [esp+4]; call 0x7c93e8; pop ecx; ret）',
   [x.mnemonic for x in d]==['push','call','pop','ret'],str([(x.mnemonic,x.op_str) for x in d]))
# ---- A5 GUID ----
g=RAW[r2o(0x7e9b40):r2o(0x7e9b40)+16]
d1,d2,d3=struct.unpack('<IHH',g[:8])
ck('R16. 0x7e9b40 = GUID {820F501C-4F39-11D2-9B70-00104B972FE8}（审计新证据，采纳）',
   g.hex()=='1c500f82394fd2119b7000104b972fe8','%08X-%04X-%04X'%(d1,d2,d3))
# ---- A10 调用站点 ----
tb=RAW[r2o(TLO):r2o(THI)]
def sites(t):
    out=[]
    for op in (0xe8,0xe9):
        i=tb.find(bytes([op]))
        while i>=0:
            if i+5<=len(tb) and TLO+i+5+struct.unpack_from('<i',tb,i+1)[0]==t: out.append(TLO+i)
            i=tb.find(bytes([op]),i+1)
    return sorted(out)
s_reg=sites(0x7cbed3); s_af=sites(0x7cbdaf)
ck('R17. 调 0x7cbed3 的 rel32 站点 4 个（0x7cbdc4/0x7cbdd3/0x7cbe8b/0x7cbe9c）',
   s_reg==[0x7cbdc4,0x7cbdd3,0x7cbe8b,0x7cbe9c],[hex(x) for x in s_reg])
ck('R18. 调 0x7cbdaf 的 rel32 站点仅 0x7cd8b4 一个',s_af==[0x7cd8b4],[hex(x) for x in s_af])
# ---- A11 .data 指针表 ----
vals=[dw(0x86f064+4*i) for i in range(514)]
ck('R19. .data 0x86f064..0x86f86c 共 514 项等距指针表、目标全在 .text（审计新证据，采纳）',
   len(vals)==514 and all(v and TLO<=v<THI for v in vals),'first=%s last=%s'%(hex(vals[0]),hex(vals[-1])))
ck('R20. 该表含 0x4caf64（sqrt 体内偏移 68 B），不含任何重建器入口',
   0x4caf64 in vals and not any(r in vals for r in (0x4caf20,0x4cb0e0,0x4cb200,0x4cb2c0)),'ok')
ck('R21. 该表严格单调递增（无重复/无序）',all(vals[i+1]>vals[i] for i in range(513)),'monotone')
# ---- 审计 A2 补充：>=2 连续 text 指针串 ----
runs=0;runs_col=0
a=RLO
while a<RHI-8:
    if dw(a) and TLO<=dw(a)<THI and dw(a+4) and TLO<=dw(a+4)<THI:
        runs+=1
        if dw(a-4) in cols: runs_col+=1
        # 跳过整个串
        while a<RHI-4 and dw(a) and TLO<=dw(a)<THI: a+=4
        continue
    a+=4
ck('R22. .rdata 内「>=2 连续 text 指针串」1438 条，其中 1214 条前驱为 COL（审计新证据，采纳）',
   runs==1438 and runs_col==1214,'runs=%d with_col=%d'%(runs,runs_col))
res={'r1_jmps':[[hex(s),hex(t)] for s,t in jm],'r2_back':[[hex(a),m,hex(t)] for a,m,t in back],
 'stop_total':t_stop,'skip_total':t_skip,'slot_uniq':u_stop,'slot0_uniq':len(U0),'tail':dict(c),
 'c73':len(c73),'c73_delete':c8b,'guid':'%08X-%04X-%04X'%(d1,d2,d3),
 'sites_reg':[hex(x) for x in s_reg],'sites_af':[hex(x) for x in s_af],
 'table514':{'first':hex(vals[0]),'last':hex(vals[-1]),'has_sqrt_off68':True},
 'runs':runs,'runs_with_col':runs_col,'asserts':{'pass':PASS,'fail':FAIL}}
json.dump(res,open('/home/t628/projects/ra2-campaign-forge/_r209/m156.json','w'),ensure_ascii=False,indent=1)
print('\n'.join(LOG));print('---')
print(json.dumps({k:v for k,v in res.items() if k!='r1_jmps'},ensure_ascii=False,indent=1)[:1600])
