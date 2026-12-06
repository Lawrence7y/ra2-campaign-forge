#!/usr/bin/env python3
# R296h four-piece append with wx-exclusive backup + assert old sha/CR + one-shot write + readback.
import hashlib, os, datetime
BASE='/home/t628/projects/ra2-campaign-forge'
D=BASE+'/lead/next_re_20261117_r14'
B=D+'/R17_LEAD_BASELINE'
STAMP=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')

FILES=[
 (D+'/R14_COMMON.md','R14_COMMON',1081,
  '\n## 2.483\n\n'
  'R296h static body evidence. Q1 dispatcher 0x7d06e8 has exactly three direct callers S1 0x7c9461, S2 0x7d1063, S3 0x7d33df with encodings e882720000/e880f6ffff/e804d3ffff. '
  'S1 argument is push dword ptr [esp+4] at 0x7c945d inside function 0x7c9442, not esi; card A cross-function attribution of 0x7c941f push esi was corrected. '
  'S2 and S3 share add esi,0xf then and esi,0xfffffff0 round-16 pattern at 0x7d103d/0x7d1040 and 0x7d338e/0x7d3391. '
  'Post-call tests converge nowhere: jne 0x7c9449, jne 0x7d0f75, je 0x7d33fd. '
  'Q2 setter 0x7d06be and getter 0x7d06e2 have zero direct callers, zero operand hits, zero real fall-through; slot 0xb782c8 has 4 refs and one writer 0x7d06d2 whose source is caller arg [esp+0xc] with no visible caller. '
  'Free executors 1561 36 turns 548s OVERTIME and 1562 10 turns 197s no OVERTIME, both 80 requested; auditor 1563 6 turns 117s no OVERTIME P1-P7 PASS; lead rule-D 8/8 PASS. '
  'No gamemd launch, no whole-text detail, no orphans; gates and FACT_INDEX untouched. Evidence _r296h/EVIDENCE_R296H.md.\n'),
 (BASE+'/lead/GOAL_THREE_TARGETS_20261018.md','LEDGER',337,
  '\n## §1533\n\n'
  'R296h ledger entry. Static main attack refined the callback dispatcher caller set: three exact callers of 0x7d06e8, S1 passes its own stack argument [esp+4], S2 and S3 share 16-byte round-up of esi, and the three post-call tests diverge. '
  'Setter 0x7d06be and getter 0x7d06e2 have zero static visible entry; slot 0xb782c8 single writer 0x7d06d2 sources from an unseen caller argument, so runtime callback identity stays out-of-image. '
  'Gate recheck: check_disc.py current FAIL set exactly C16 and C16b, unchanged; C11 twelve claims-none ids structurally never FAIL. '
  'No gate or FACT_INDEX edits. Evidence _r296h/EVIDENCE_R296H.md.\n'),
 (BASE+'/lead/LEAD_LOCK','LEAD_LOCK',137,
  '\nZZZZM · R296h 回调 dispatcher 三调用者实参溯源与 accessor 入口普查. 0x7d06e8 恰三调用者，S1 0x7c9461 实参为 0x7c945d push [esp+4]（卡 A 0x7c941f push esi 跨函数误归属已订正），S2/S3 共享 add 0xf 与 and 0xfffffff0 对齐模式，调用后三跳转目的不同无汇合。0x7d06be 与 0x7d06e2 零直接调用、零真实落入、零操作数命中；slot 0xb782c8 四引用一写 0x7d06d2，写源 caller arg [esp+0xc] 无可见调用者。free #1561 36轮548秒 OVERTIME / #1562 10轮197秒无 OVERTIME（均申请80），audit #1563 6轮117秒申请50无 OVERTIME P1-P7 PASS，lead 规则 D 8/8 PASS。无动态取证、无整段 detail、无孤儿，门禁/FACT_INDEX 未改，门禁复测仍 C16/C16b 两 FAIL。证据 _r296h/EVIDENCE_R296H.md。\n'),
 (D+'/STATUS_BOARD.md','STATUS_BOARD',0,
  '\n## R296h · 静态本体：dispatcher 实参溯源 + accessor 入口普查\n'
  '- 开局两问：0x7d06e8 三调用者实参是否结构平行、调用后是否汇合？0x7d06be/0x7d06e2 是否有静态可见入口？判词 S2/S3 对齐平行但 S1 不同、无汇合；两 accessor 零入口。\n'
  '- 三调用者恰 {0x7c9461,0x7d1063,0x7d33df}；S1 实参 0x7c945d push [esp+4]（跨函数订正），S2/S3 含 83c60f 与 83e6f0 对齐；调用后跳转 0x7c9449/0x7d0f75/0x7d33fd 无汇合。\n'
  '- 0x7d06be/0x7d06e2 直接调用 0、操作数命中 0、真实落入 0；slot 0xb782c8 四引用一写 0x7d06d2，写源 caller arg [esp+0xc]。\n'
  '- 九处 PE 锚点逐字匹配，+1 负控全部不同；free #1561 36轮548秒 OVERTIME、#1562 10轮197秒无 OVERTIME（均申请80），audit #1563 6轮117秒申请50无 OVERTIME P1-P7 PASS，lead 规则 D 8/8 PASS。门禁复测仍 C16/C16b 两 FAIL。无动态取证、无整段 detail、无孤儿；门禁/FACT_INDEX 未改。证据 _r296h/EVIDENCE_R296H.md。\n'),
]
for path,label,exp_cr,addition in FILES:
    data=open(path,'rb').read()
    old_cr=data.count(b'\r'); old_sha=hashlib.sha256(data).hexdigest()
    assert old_cr==exp_cr, (label,'CR',old_cr,exp_cr)
    bak=os.path.join(B,STAMP+'_R296H_'+label+'.bak')
    fd=os.open(bak,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f:f.write(data)
    assert hashlib.sha256(open(bak,'rb').read()).hexdigest()==old_sha
    addb=addition.encode()
    assert b'\r' not in addb and b'`' not in addb
    new=data+addb
    with open(path,'wb') as f:f.write(new)
    rb=open(path,'rb').read()
    assert rb==new and rb.startswith(data)
    assert rb.count(b'\r')==exp_cr,(label,'post CR',rb.count(b'\r'))
    print(label,'BACKUP',os.path.basename(bak),'old_sha',old_sha[:16],'new_sha',hashlib.sha256(rb).hexdigest()[:16],'CR',rb.count(b'\r'),'LF',rb.count(b'\n'),'OK')
