# -*- coding: utf-8 -*-
"""R209-s15 m148：主会话复算执行员 #659（启动时机卡）的关键结论
1) 0x7cbdaf 是否为 0x7cbed3 的真正调用者（推翻 QZS6「宿主 0x7cb550 内 0x7cbdba 注册」的表述）
2) CRT 入口 0x7cd80f 是否直接 call 0x7cbdaf（⇒ REG 从入口可达，depth 2）
3) 0x7cb550 体内是否真的不含 call 0x7cbed3
4) 四个重建器在 .text 内的直接 call/jmp 边是否为 0，以及 .data 0x86f464 = 0x4caf64
"""
import sys,json,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW; r2o=P.r2o; dw=P.dw
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
MD=Cs(CS_ARCH_X86,CS_MODE_32)
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s | %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s | %s'%(n,d))
def dec(va,mx=400):
    o=r2o(va)
    if o is None: return []
    out=[]
    for i in MD.disasm(RAW[o:o+64*mx],va):
        out.append(i)
        if i.mnemonic.startswith('ret') or i.mnemonic=='int3': break
    return out
# ---- 1) 0x7cbdaf 体 ----
b_af=dec(0x7cbdaf,80)
calls_af=[(hex(x.address),hex(int(x.op_str,16))) for x in b_af if x.mnemonic=='call' and x.op_str.startswith('0x')]
ck('J1. 0x7cbdaf 体内直接 call 0x7cbed3（两次：0x7cbdc4 / 0x7cbdd3）',
   [a for a,_ in calls_af].count('0x7cbdc4')==1 and [a for a,_ in calls_af].count('0x7cbdd3')==1,
   'calls=%s'%calls_af)
ck('J2. 0x7cbdaf 以 ret 收尾，函数体 <= 0x7cbddb',b_af[-1].mnemonic.startswith('ret') and b_af[-1].address<=0x7cbddb,
   'last=%s@%s'%(b_af[-1].mnemonic,hex(b_af[-1].address)))
# ---- 2) 0x7cb550 体 ----
b_55=dec(0x7cb550,400)
ck('J3. 0x7cb550 体内不含 call 0x7cbed3（执行员口径纠错成立）',
   not any(x.mnemonic=='call' and x.op_str=='0x7cbed3' for x in b_55),
   'body_len=%d last=%s@%s'%(len(b_55),b_55[-1].mnemonic,hex(b_55[-1].address)))
ck('J4. 0x7cb550 首个 ret 在 0x7cb609',b_55[-1].address==0x7cb609,'addr=%s'%hex(b_55[-1].address))
# ---- 3) CRT 入口直接 call 0x7cbdaf ----
b_ent=dec(0x7cd80f,200)
ok=any(x.mnemonic=='call' and x.op_str=='0x7cbdaf' for x in b_ent)
site=[hex(x.address) for x in b_ent if x.mnemonic=='call' and x.op_str=='0x7cbdaf']
ck('J5. PE 入口 0x7cd80f 体内直接 call 0x7cbdaf',ok,'site=%s'%site)
ck('J6. 该站点地址 == 0x7cd8b4',site==['0x7cd8b4'],str(site))
# ---- 4) 重建器零边 ----
REB={'sqrt':0x4caf20,'sin':0x4cb0e0,'asin':0x4cb200,'tan':0x4cb2c0}
tb=RAW[r2o(TLO):r2o(THI)]
def rawn(t):
    c=0
    for op in (b'\xe8',b'\xe9'):
        i=tb.find(op)
        while i>=0:
            if i+5<=len(tb) and TLO+i+5+int.from_bytes(tb[i+1:i+5],'little',signed=True)==t: c+=1
            i=tb.find(op,i+1)
    return c
reb={}
for nm,a in REB.items():
    reb[nm]={'raw_edges':rawn(a)}
ck('J7. 四个重建器在 .text 的 E8/E9 直接边全为 0',all(v['raw_edges']==0 for v in reb.values()),str(reb))
# 非 .text 段对齐 dword 指针
others={}
for s in P.SECS:
    if s['name']=='.text': continue
    buf=RAW[r2o(s['lo']):r2o(s['hi_file'])]
    for nm,a in REB.items():
        n=0;i=buf.find(int.to_bytes(a,4,'little'))
        while i>=0:
            if i%4==0: n+=1
            i=buf.find(int.to_bytes(a,4,'little'),i+1)
        if n: others.setdefault(nm,[]).append((s['name'],n))
ck('J8. 四个重建器在非 .text 段的对齐 dword 指针全为 0',not others,str(others))
v=dw(0x86f464)
ck('J9. .data 0x86f464 == 0x4caf64（落在 sqrt 函数体内，非入口）',v==0x4caf64,'v=%s'%(hex(v) if v else None))
ck('J10. 0x4caf64 落在 [0x4caf20,0x4caf20+56)',0x4caf20<=0x4caf64<0x4caf20+56,'delta=%d'%(0x4caf64-0x4caf20))
res={'j1_calls':calls_af,'j3_body_len':len(b_55),'j4_first_ret':hex(b_55[-1].address),
 'j5_site':site,'reb':reb,'reb_other_sec':others,'dword_86f464':hex(v) if v else None,
 'asserts':{'pass':PASS,'fail':FAIL}}
json.dump(res,open('/home/t628/projects/ra2-campaign-forge/_r209/m148.json','w'),ensure_ascii=False,indent=1)
print('\n'.join(LOG));print('---');print(json.dumps(res,ensure_ascii=False,indent=1))
