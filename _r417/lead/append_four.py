#!/usr/bin/env python3
"""R417 四件套追加：wx 独占备份 -> sha256/CR 断言 -> 一次性追加 -> 回读校验。"""
import hashlib, os
ROOT='/home/t628/projects/ra2-campaign-forge'
BD=os.path.join(ROOT,'R17_LEAD_BASELINE')
TS='20261206R417'
FILES=[
 ('R14', os.path.join(ROOT,'lead/next_re_20261117_r14/R14_COMMON.md'), 1081, '''

## 2.704（2026-12-06 R417）双 vptr 写回覆盖裁定与门禁 C16 现态复算
- 任务2373(Card A，HY4-free 请80/实际16轮，3.13min 无OVERTIME)：0x4019a0 共17条指令、ret 4@0x4019d8；同一 [esi] 在0x4019a6写0x7e16b0、0x4019ba写0x7e1668，中间esi未变，最终vptr=0x7e1668，构成同一槽覆盖而非并存双vptr。全.text c706写回0x7e16b0共6处、0x7e1668共7处；0x535a70与0x759510复用同一A→B写回序列。0x7e1668有17个有效槽但终止dword=0x7fa590非0、与0x7e16b0共享slot1/3/4；0x7cbe1c退场函数体对0x4019a0/两vptr的直接引用为0。
- 任务2374(Card B，HY4-free 请80/实际18轮，9.15min 有OVERTIME)：当前check_disc.py的C16_FLOORS 403项、348=13708/350=12676，表规范化sha256与常量73e67ae6..自洽；R14正文同门禁算法实测348=13706、350=12664，差2字节导致C16 hollow FAIL。备份扫描1427份/可解析198份未找到目标floor值，H1(从未重钉)成立、H2(篡改)否证；416..581与583..693共277节正文在R14_COMMON全部存在且可由门禁同算法机械取得。
- 主会话_r417/lead/recompute.py 46/46 PASS：EXE/三节哈希不变、两卡关键数字与正反控一致；gate现态确认2 FAIL(C16 hollow 348/350、C16b unpinned 287>2)，C16d pin OK；本轮未改check_disc.py/FACT_INDEX、未升版、未启动gamemd.exe、未整段detail、无孤儿进程。
'''),
 ('LED', os.path.join(ROOT,'lead/GOAL_THREE_TARGETS_20261018.md'), 337, '''

## §1751（2026-12-06 R417）R417 覆盖写裁定与 C16 门禁现态待重钉
- 新增可复算证据：0x4019a0同一[esi]先写0x7e16b0后写0x7e1668为覆盖写，最终vptr=0x7e1668；0x7e16b0/0x7e1668分别6/7处c706写回，0x7e1668终止dword非0且与0x7e16b0共享槽，不能认定为并存双vptr。退场函数0x7cbe1c与两vptr无直接静态关联。
- 门禁现态：C16_FLOORS sha自洽，348/350旧值13708/12676比R14正文实测13706/12664高2字节；416..693共277节未钉，gate 2 FAIL。R14正文存在277节floor来源，可机械取得；本轮不改门禁/FACT_INDEX，禁止预估回填。
'''),
 ('LOCK', os.path.join(ROOT,'lead/LEAD_LOCK'), 137, '''
## ABF · R17 第 417 轮（2026-12-06）· 双 vptr 覆盖写裁定与 C16 门禁现态复算

- 任务2373（Card A，HY4-free 请80/实际16轮，3.13min 无OVERTIME）：0x4019a0在同一[esi]先写0x7e16b0(0x4019a6)后写0x7e1668(0x4019ba)，中间esi未变、最终vptr=0x7e1668，裁定为同一槽覆盖而不是并存双vptr；全节写回A=6处/B=7处，0x535a70与0x759510复用该序列，0x7cbe1c与两vptr无直接静态引用。
- 任务2374（Card B，HY4-free 请80/实际18轮，9.15min 有OVERTIME）：当前C16_FLOORS 403项、348=13708/350=12676，表sha与常量自洽；R14正文实测348=13706/350=12664，差2字节导致C16 hollow FAIL；扫描1427份备份未找到目标floor快照，H1从未重钉成立；277节正文在R14存在可机械取得；gate现态2 FAIL、C16d pin OK。
- 主会话_r417/lead/recompute.py 46/46 PASS：EXE/.text/.rdata/.data哈希不变，两卡关键数字与正反控一致；未改check_disc.py/FACT_INDEX、未升版、未启动gamemd.exe、未整段detail、无孤儿进程；V659升版候选待后续按V658回退史与G2/G3f门禁现态核对。
'''),
 ('BOARD', os.path.join(ROOT,'lead/next_re_20261117_r14/STATUS_BOARD.md'), 0, '''## R417（2026-12-06）双 vptr 覆盖写裁定与 C16 门禁现态复算
- 任务2373(Card A HY4-free 请80/实际16轮，3.13min 无OVERTIME)：0x4019a0同一[esi]先写0x7e16b0后写0x7e1668为覆盖写，最终vptr=0x7e1668；A/B写回6/7处，0x7cbe1c与两vptr无直接静态引用。
- 任务2374(Card B HY4-free 请80/实际18轮，9.15min 有OVERTIME)：C16表sha自洽但348/350旧值高2字节，gate现态2 FAIL(C16 hollow、C16b unpinned 287>2)；277节floor来源在R14正文可机械取得，本卡只读未改门禁。
- 主会话_r417/lead/recompute.py 46/46 PASS；五项CR OK(1081/137/337/0/2952)；未改check_disc.py/FACT_INDEX、未启动gamemd.exe、未整段detail、无孤儿进程。
'''),
]
def cr_count(b): return sum(1 for x in b if x==13)
for tag,path,expected_cr,addition in FILES:
    with open(path,'rb') as f: old=f.read()
    old_sha=hashlib.sha256(old).hexdigest(); old_cr=cr_count(old)
    assert old_cr==expected_cr,(tag,'old CR',old_cr,expected_cr)
    if tag=='BOARD': assert old.count(b'\n')<260,(tag,'board lines',old.count(b'\n'))
    assert chr(96) not in addition,(tag,'backtick in addition')
    assert cr_count(addition.encode())==0,(tag,'addition has CR')
    bak=os.path.join(BD,'%s_%s_%s_%s.bak'%(TS,tag,old_sha[:12],'x'))
    n=0
    while os.path.exists(bak):
        n+=1; bak=os.path.join(BD,'%s_%s_%s_%s%d.bak'%(TS,tag,old_sha[:12],'x',n))
    fd=os.open(bak,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(old)
    assert hashlib.sha256(open(bak,'rb').read()).hexdigest()==old_sha,(tag,'backup sha')
    new=old+addition.encode()
    with open(path,'wb') as f: f.write(new)
    rd=open(path,'rb').read()
    assert rd==new,(tag,'readback mismatch')
    assert cr_count(rd)==expected_cr,(tag,'new CR',cr_count(rd))
    assert rd.startswith(old),(tag,'append-only violated')
    print('OK',tag,'bak',os.path.basename(bak),'sha',old_sha[:12],'CR',cr_count(rd),'lines',rd.count(b'\n'),'append_bytes',len(rd)-len(old))
print('ALL 4 FILES UPDATED')
