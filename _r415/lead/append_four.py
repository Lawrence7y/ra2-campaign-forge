#!/usr/bin/env python3
"""R415 四件套追加：wx 独占备份 -> sha256/CR 断言 -> 一次性追加 -> 回读校验。"""
import hashlib, os, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
BD=os.path.join(ROOT,'R17_LEAD_BASELINE')
TS='20261206R415'
FILES=[
 ('R14', os.path.join(ROOT,'lead/next_re_20261117_r14/R14_COMMON.md'), 1081, '''

## 2.702（2026-12-06 R415）atexit 消费者循环与 0x7ea5c4 虚表入口漂移静态定论
- 任务 2367(Card A，HY4-free 请80/实际6轮，3.17min 无 OVERTIME)：裁 0x7ea5c4 不是独立虚表/多继承第二 vptr，而是 0x7ea584 同一 23 槽纯虚表从第 16 槽起的尾部子数组（0x7ea5c4=0x7ea584+0x40，7 槽与第16-22槽逐值重叠，共享终止点 0x7ea5e0=0）；构造窗口 0x4e7e50-0x4e7e90 内唯一 vptr 写点为 0x4e7e58 写 0x7ea584，无写 0x7ea5c4 的第二点；但 .text 有 7 处立即数 0x7ea5c4（含 c705/c706 自写 vptr），首槽 0x4ef4e0 与 0x4ef940 逐指令同形、各自写回自身 vt 值，定性为同一单虚表入口漂移而非 RTTI；.data/.rdata 对两地址引用均 0，错锚 0x7ea5c5/0x7ea585 连续槽 0。卡面 POS3（>=8 槽）实测仅 7，已如实记录并换等强度判据。
- 任务 2368(Card B，HY4-free 请80/实际5轮，1.85min 无 OVERTIME)：裁 atexit 全局数组 [0xb78bc0,0xb78bbc) 存在独立消费者循环 0x7cbe56-0x7cbe7e，遍历方向为降序 LIFO（0x7cbe56 mov eax,[base]；0x7cbe5f mov ecx,[end]；0x7cbe66 lea esi,[ecx-4]；0x7cbe6d mov eax,[esi]；0x7cbe73 call eax；0x7cbe75 sub esi,4；0x7cbe78 cmp esi,[base]；0x7cbe7e jae 0x7cbe6d）；H1 升面子命题 FALSE、消费者存在 TRUE；0x4e7e50 直接 E8 调用 0、LE32 仅 .text 0x4e7e3b 一处（push 立即数），.rdata/.data 0，间接可达成立。
- 主会话 _r415/lead/recompute.py 50/50 PASS：exe 73201cc0...67476、.text c0368a17...eb738 不变，两卡关键数字与正反控独立复算全部一致；未启动 gamemd.exe、未整段 detail、未改门禁/FACT_INDEX、无孤儿进程。本轮事实仅落 _r415/，未建新版本目录、未改 FACT_INDEX。
'''),
 ('LED', os.path.join(ROOT,'lead/GOAL_THREE_TARGETS_20261018.md'), 337, '''

## §1749（2026-12-06 R415）R415 静态证据待版本化裁定
- 新增可复算证据：atexit 全局数组存在降序 LIFO 消费者循环 0x7cbe56-0x7cbe7e，0x4e7e50 为间接可达回调；0x7ea5c4=0x7ea584+0x40 为同表尾部子数组入口漂移，非独立虚表/多继承。
- 结论：R413/R414/R415 三组静态事实仍需先核对 V658 回退史与 G2/G3f 门禁现态，再决定是否建 V659 新事实项+指针+门禁重钉；本轮不升版、不回填 FACT_INDEX，禁止预估或静默升版。86.19% 原值不动，F23/F35 缺 coverage.tsv/function_atlas.tsv 时禁止预估。
'''),
 ('LOCK', os.path.join(ROOT,'lead/LEAD_LOCK'), 137, '''
## ABD · R17 第 415 轮（2026-12-06）· atexit 消费者 LIFO 循环与 0x7ea5c4 虚表入口漂移静态定论

- 任务 2367（Card A，HY4-free 请80/实际6轮，3.17min 无 OVERTIME）裁 0x7ea5c4 非独立虚表，而是 0x7ea584+0x40 的同表尾部子数组（7 槽物理重叠、共享终止 0x7ea5e0）；构造窗口内唯一 vptr 写点为 0x4e7e58，全 .text 另有 7 处写 0x7ea5c4，首槽 0x4ef4e0 与 0x4ef940 同形，定性入口漂移。
- 任务 2368（Card B，HY4-free 请80/实际5轮，1.85min 无 OVERTIME）裁 atexit 数组 [0xb78bc0,0xb78bbc) 存在独立消费者 0x7cbe56-0x7cbe7e 降序 LIFO 循环（call eax @0x7cbe73，jae 回跳 @0x7cbe7e）；0x4e7e50 直接 E8 调用 0、LE32 仅 .text 一处 push 立即数。
- 主会话 _r415/lead/recompute.py 50/50 PASS：exe/.text 哈希不变、关键数字与正反控一致；未启动 gamemd.exe、未整段 detail、未改门禁/FACT_INDEX、无孤儿进程；本轮不改 FACT_INDEX_CURRENT.md，V659 升版候选待下轮核对门禁现态。
'''),
 ('BOARD', os.path.join(ROOT,'lead/next_re_20261117_r14/STATUS_BOARD.md'), 0, '''## R415（2026-12-06）atexit 消费者 LIFO 循环与 0x7ea5c4 虚表入口漂移静态定论
- 任务 2367(Card A HY4-free 请80/实际6轮，3.17min 无OVERTIME)：0x7ea5c4=0x7ea584+0x40 同表尾部子数组入口漂移（7槽重叠、共享终止0x7ea5e0），非独立虚表/多继承；构造窗口唯一 vptr 写点0x4e7e58，卡面POS3实测7槽未达标已如实记录。
- 任务 2368(Card B HY4-free 请80/实际5轮，1.85min 无OVERTIME)：atexit 数组 [0xb78bc0,0xb78bbc) 存在独立降序 LIFO 消费者循环 0x7cbe56-0x7cbe7e（call eax@0x7cbe73、jae@0x7cbe7e）；0x4e7e50 直接E8调用0、LE32仅.text 0x4e7e3b一处。
- 主会话 _r415/lead/recompute.py 50/50 PASS；看板250行无需归档；五项CR OK(1081/137/337/0/2952)；未启动gamemd.exe、未整段detail、未改门禁/FACT_INDEX、无孤儿进程。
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
