#!/usr/bin/env python3
# R296 four-piece append with wx-exclusive backup + assert old sha/CR + one-shot write + readback.
import hashlib, os, sys, datetime
BASE='/home/t628/projects/ra2-campaign-forge'
D=BASE+'/lead/next_re_20261117_r14'
B=BASE+'/lead/next_re_20261117_r14/R17_LEAD_BASELINE'
STAMP=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
AUDIT_LINE=sys.argv[1] if len(sys.argv)>1 else 'audit pending'
FILES=[
 (D+'/R14_COMMON.md','R14_COMMON',1081,
  '\n## 2.481\n\n'
  'R296 static body evidence. Q1 S1 compare esi at 0x7c9473 has zero backward edges and single reaching def 0x7c946f mov esi,[esp+8]. '
  'Q2 S3 compare ebx at 0x7d339b has one backward edge 0x7d33e9 jmp 0x7d3394 inside def-cmp gap but zero ebx writes in loop body [0x7d3394,0x7d33e9]; '
  'single reaching def 0x7d3383 mov ebx,esi. Both H1; S3 not symmetric to S2. '
  'S2 positive control reproduced 3 reaching defs 0x7d0f60/0x7d0fee/0x7d1040. '
  'Free executors 1553 10 turns 140s and 1554 19 turns 235s no OVERTIME; '+AUDIT_LINE+'\n'),
 (BASE+'/lead/GOAL_THREE_TARGETS_20261018.md','LEDGER',337,
  '\n## §1531\n\n'
  'R296 ledger entry. Static main attack extended R296c CFG def-use method to S1 and S3. '
  'S1 esi compare has no loop rewrite; S3 ebx compare is loop-insensitive despite one backward edge whose body writes neither ebx nor esi; '
  'S2 remains the only site with loop-carried compare-register rewrite. '
  'Gate recheck: check_disc.py current FAIL set exactly C16 and C16b, C11 twelve claims-none ids structurally never FAIL, R137 five-FAIL description expired. '
  'No gate or FACT_INDEX edits. Evidence _r296/EVIDENCE_R296.md.\n'),
 (BASE+'/lead/LEAD_LOCK','LEAD_LOCK',137,
  '\nZZZZK · R296 static S1/S3 CFG closure. S1 single reaching def 0x7c946f, S3 single reaching def 0x7d3383 with loop 0x7d33e9 to 0x7d3394 writing no ebx. '
  'S2 positive control 3 defs. check_disc current two FAIL C16/C16b. '+AUDIT_LINE+'\n'),
 (D+'/STATUS_BOARD.md','STATUS_BOARD',0,
  '\n## R296 · 静态本体：S1/S3 到达定义与 S3 回路不敏感性\n'
  '- 开局两问：S1 比较寄存器 esi 是否有后向边回路改写？S3 后向边 0x7d33e9 到 0x7d3394 是否改写 ebx？H1 均成立。\n'
  '- S1 窗口后向边 0，esi 单一到达定义 0x7c946f；S3 回路体 30 条指令 ebx 写 0 esi 写 0，ebx 单一到达定义 0x7d3383。\n'
  '- S2 正控复现 {0x7d0f60,0x7d0fee,0x7d1040}；PE 锚点与 +1 负控全部实测匹配。\n'
  '- free #1553 10轮140秒、#1554 19轮235秒申请 80 无 OVERTIME；'+AUDIT_LINE+' 门禁复测当前仅 C16/C16b 两 FAIL，R137 描述过期。无动态取证、无整段 detail、无孤儿；门禁/FACT_INDEX 未改。\n'),
]
for path,label,exp_cr,addition in FILES:
 data=open(path,'rb').read()
 old_cr=data.count(b'\r'); old_sha=hashlib.sha256(data).hexdigest()
 assert old_cr==exp_cr, (label,'CR',old_cr,exp_cr)
 # wx-exclusive unique backup
 bak=os.path.join(B,STAMP+'_R296_'+label+'.bak')
 fd=os.open(bak,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
 with os.fdopen(fd,'wb') as f:f.write(data)
 assert hashlib.sha256(open(bak,'rb').read()).hexdigest()==old_sha
 assert b'\r' not in addition.encode('latin-1') if False else b'\r' not in addition.encode()
 new=data+addition.encode()
 with open(path,'wb') as f:f.write(new)
 rb=open(path,'rb').read()
 assert rb==new and rb.startswith(data)
 assert rb.count(b'\r')==exp_cr,(label,'post CR',rb.count(b'\r'))
 print(label,'BACKUP',os.path.basename(bak),'old_sha',old_sha[:16],'new_sha',hashlib.sha256(rb).hexdigest()[:16],'CR',rb.count(b'\r'),'LF',rb.count(b'\n'),'OK')
