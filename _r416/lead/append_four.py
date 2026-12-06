#!/usr/bin/env python3
"""R416 四件套追加：wx 独占备份 -> sha256/CR 断言 -> 一次性追加 -> 回读校验。"""
import hashlib, os, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
BD=os.path.join(ROOT,'R17_LEAD_BASELINE')
TS='20261206R416'
FILES=[
 ('R14', os.path.join(ROOT,'lead/next_re_20261117_r14/R14_COMMON.md'), 1081, '''

## 2.703（2026-12-06 R416）atexit 退场调用链与独立第二虚表静态定论
- 任务2370(Card A，HY4-free 请80/实际10轮，2.58min 无 OVERTIME)：消费者循环所在函数入口实测0x7cbe1c（ret@0x7cbe1b + push edi，次候选0x7cbe43直接调用数0），直接E8调用者：0x7c970c=[0x7c978e]、0x7c978a=336处、循环体0x7cbe56=0处、入口0x7cbe1c=[0x7cbde4,0x7cbdf5,0x7cbe04,0x7cbe13]，callers(0x7c970c)∩callers(0x7cbe1c)=空集；0x7c970c 以ret@0x7c9789结束且体内无call/jmp到0x7cbe1c或0x7cbe56，注册与退场不在同一E8直接调用者链；错锚0x7cbe57/0x7c970d/0x7c978b调用数均0。
- 任务2371(Card B，HY4-free 请80/实际16轮，3.58min 无 OVERTIME)：确认存在独立于0x7ea584的结构完整虚表0x7e16b0（17槽、终止dword=0x0、错锚±1清零、与基线23槽零重叠、c706b0167e00写回6处）；首槽0x4019a0构造子先写0x7e16b0再写0x7e1668到同一[esi]，构成同一对象多vptr写回形态。全节原始c705/c706模式4001处、imm过滤+边界确认2192处、≥8槽候选216地址/768写回(c705=37+c706=731)，与卡面一致。
- 主会话_r416/lead/recompute.py 65/65 PASS：exe/text哈希不变、两卡关键数字与正反控一致；Card B证据内部strict计数94与92不自洽、另有自设STRICT_COUNT 0口径差异，主会话复算strict=98、clean_strict=96、zero_overlap=93，92/86不作为精确值采信但不影响H1实例；未启动gamemd.exe、未整段detail、未改门禁/FACT_INDEX、无孤儿进程。本轮事实仅落_r416/，未建V659版本目录、未改FACT_INDEX_CURRENT.md。
'''),
 ('LED', os.path.join(ROOT,'lead/GOAL_THREE_TARGETS_20261018.md'), 337, '''

## §1750（2026-12-06 R416）R416 atexit 退场与独立虚表证据待版本化裁定
- 新增可复算证据：atexit 消费者函数入口0x7cbe1c有4个直接调用者，与注册函数0x7c970c唯一调用者0x7c978e零交集，且0x7c970c不直接转入循环；独立虚表0x7e16b0有17槽、6处c706写回，首槽0x4019a0同一构造子依次写0x7e16b0与0x7e1668到同一[esi]。
- 结论：R416 静态事实仍需先核对V658回退史与G2/G3f门禁现态，再决定是否建V659新事实项+指针+门禁重钉；本轮不升版、不回填FACT_INDEX，禁止预估或静默升版。Card B聚合strict计数存在94/92内部不一致，主会话复算strict=98，只采信0x7e16b0实例与216/768聚合，不采信92/86为精确值。86.19%原值不动，F23/F35缺coverage.tsv/function_atlas.tsv时禁止预估。
'''),
 ('LOCK', os.path.join(ROOT,'lead/LEAD_LOCK'), 137, '''
## ABE · R17 第 416 轮（2026-12-06）· atexit 退场调用链分离与独立第二虚表 0x7e16b0 静态定论

- 任务2370（Card A，HY4-free 请80/实际10轮，2.58min 无 OVERTIME）裁消费者循环所在函数入口0x7cbe1c（ret@0x7cbe1b+push edi），直接调用者4处[0x7cbde4,0x7cbdf5,0x7cbe04,0x7cbe13]，与注册函数0x7c970c唯一调用者0x7c978e零交集；0x7c970c以ret@0x7c9789结束、体内无转入循环，注册与退场不在同一E8调用链。
- 任务2371（Card B，HY4-free 请80/实际16轮，3.58min 无 OVERTIME）裁存在独立于0x7ea584的结构完整虚表0x7e16b0：17槽、终止0、错锚清零、6处c706写回，首槽0x4019a0构造子先写0x7e16b0再写0x7e1668到同一[esi]，构成同一对象多vptr写回形态。
- 主会话_r416/lead/recompute.py 65/65 PASS：exe/text哈希不变、关键数字与正反控一致；Card B strict计数94/92不自洽且自设STRICT_COUNT 0口径差异，主会话复算strict=98/clean_strict=96/zero_overlap=93，不采信92/86为精确值；未启动gamemd.exe、未整段detail、未改门禁/FACT_INDEX、无孤儿进程；本轮不改FACT_INDEX_CURRENT.md，V659升版候选待下轮核对门禁现态。
'''),
 ('BOARD', os.path.join(ROOT,'lead/next_re_20261117_r14/STATUS_BOARD.md'), 0, '''## R416（2026-12-06）atexit 退场调用链分离与独立第二虚表 0x7e16b0 静态定论
- 任务2370(Card A HY4-free 请80/实际10轮，2.58min 无OVERTIME)：消费者函数入口0x7cbe1c有4个直接调用者，与注册函数0x7c970c唯一调用者0x7c978e零交集，0x7c970c不直接转入循环。
- 任务2371(Card B HY4-free 请80/实际16轮，3.58min 无OVERTIME)：0x7e16b0为独立完整虚表(17槽/终止0/6处c706写回)，首槽0x4019a0同一构造子依次写0x7e16b0与0x7e1668到同一[esi]；216候选/768写回聚合一致，strict计数94/92不自洽故不采信92/86为精确值。
- 主会话_r416/lead/recompute.py 65/65 PASS；看板254行无需归档；五项CR OK(1081/137/337/0/2952)；未启动gamemd.exe、未整段detail、未改门禁/FACT_INDEX、无孤儿进程。
'''),
]
def cr_count(b):
    return sum(1 for x in b if x==13)
for tag,path,expected_cr,addition in FILES:
    with open(path,'rb') as f: old=f.read()
    old_sha=hashlib.sha256(old).hexdigest()
    old_cr=cr_count(old)
    assert old_cr==expected_cr,(tag,'old CR',old_cr,expected_cr)
    lf=old.count(b'\n')
    assert tag!='BOARD' or lf<260,(tag,'board lines',lf)
    assert '\x60' not in addition,(tag,'backtick in addition')
    # wx exclusive backup
    bak=os.path.join(BD,'%s_%s_%s_%s.bak'%(TS,tag,old_sha[:12],'x'))
    n=0
    while os.path.exists(bak):
        n+=1; bak=os.path.join(BD,'%s_%s_%s_%s%d.bak'%(TS,tag,old_sha[:12],'x',n))
    fd=os.open(bak,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(old)
    assert hashlib.sha256(open(bak,'rb').read()).hexdigest()==old_sha,(tag,'backup sha')
    # CR-neutral check
    assert cr_count(addition.encode())==0,(tag,'addition has CR')
    new=old+addition.encode()
    with open(path,'wb') as f: f.write(new)
    rd=open(path,'rb').read()
    assert rd==new,(tag,'readback mismatch')
    assert cr_count(rd)==expected_cr,(tag,'new CR',cr_count(rd))
    assert rd.startswith(old),(tag,'append-only violated')
    print('OK',tag,'bak',os.path.basename(bak),'sha',old_sha[:12],'CR',cr_count(rd),'lines',rd.count(b'\n'),'append_bytes',len(rd)-len(old))
print('ALL 4 FILES UPDATED')
