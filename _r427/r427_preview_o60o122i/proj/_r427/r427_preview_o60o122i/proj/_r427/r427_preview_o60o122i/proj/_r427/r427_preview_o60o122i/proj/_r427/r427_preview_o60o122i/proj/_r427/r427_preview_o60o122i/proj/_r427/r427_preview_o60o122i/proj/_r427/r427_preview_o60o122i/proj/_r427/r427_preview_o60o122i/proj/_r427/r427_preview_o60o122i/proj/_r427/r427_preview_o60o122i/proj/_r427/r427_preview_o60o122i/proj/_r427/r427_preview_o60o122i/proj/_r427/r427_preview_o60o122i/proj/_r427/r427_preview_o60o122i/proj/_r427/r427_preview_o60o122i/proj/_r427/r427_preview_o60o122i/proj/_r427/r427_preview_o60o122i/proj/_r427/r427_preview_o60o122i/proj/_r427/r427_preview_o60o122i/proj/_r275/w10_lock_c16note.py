# -*- coding: utf-8 -*-
"""R275: LEAD_LOCK RL 段补 C16 重钉 + V637 数字（CR 保持 137，行数不变）。"""
import os,hashlib,time
p='lead/LEAD_LOCK'; BASE='R17_LEAD_BASELINE'
old=open(p,'rb').read()
def ck(n,c,d=''): print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else '')); assert c,n+str(d)
ck('D0 CR=137',old.count(b'\r')==137)
t=old.decode('utf-8')
a='**跨家族审计.** #921 deepseek/audit/50 轮'
assert t.count(a)==1,t.count(a)
b=('**落盘.** FACT_INDEX 升 **V637**（F58 列 2 追加 R275 组、列 4 追加 limitations，其余 61 行逐单元格相同；**474761 B / 36f9c169… / CR 0 / 63 行 5 列**）；'
   'facts_floors 重钉 EXPECT_CUR / CUR_SHA256 / TOTAL_BYTES / **MASTER_SHA256 = d7046ec1…**（正控：旧 CUR/TOTAL 复算 == 旧 MASTER 先 PASS）；'
   'gate_runner LEDGER 同步；C16_FLOORS 补钉新节 **319**（306 → **307 节**，C16_FLOORS_SHA256 71df71ef… → **d3e8375b…**）；'
   'facts_floors exit 0（D0..D10 全 PASS）、gate_runner G1/G2/G3 全 ok、check_disc exit 0 FAIL 0（C20 三方台账路径 ok = V637）。'
   '四件套：R14_COMMON §2.319（CR 1081）/ LEAD_LOCK RL（CR 137）/ LEDGER §1372（CR 337）/ STATUS_BOARD R275（222 行、CR 0）。\n\n'
   '**跨家族审计.** #921 deepseek/audit/50 轮')
t2=t.replace(a,b)
nb=t2.encode('utf-8')
ck('D1 CR=137',nb.count(b'\r')==137,nb.count(b'\r'))
dst='%s/LEAD_LOCK.before_r275_c16_%s.bak'%(BASE,time.strftime('%Y%m%d_%H%M%S'))
fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(old)
open(p,'wb').write(nb)
chk=open(p,'rb').read()
ck('D2 回读 CR=137 且含 d7046ec1 与 d3e8375b',chk.count(b'\r')==137 and b'd7046ec1' in chk and b'd3e8375b' in chk)
print('bytes',len(chk),'sha',hashlib.sha256(chk).hexdigest()[:16])
