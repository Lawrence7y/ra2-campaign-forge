#!/usr/bin/env python3
"""R321 four-piece append with wx baseline backups, sha+CR assertions and readback."""
from pathlib import Path
import hashlib, datetime, sys

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
BASE=ROOT/'R17_LEAD_BASELINE'
TS=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
R='R321'
files={
 'R14':ROOT/'lead/next_re_20261117_r14/R14_COMMON.md',
 'LED':ROOT/'lead/GOAL_THREE_TARGETS_20261018.md',
 'LOCK':ROOT/'lead/LEAD_LOCK',
 'BOARD':ROOT/'lead/next_re_20261117_r14/STATUS_BOARD.md',
 'ARCHIVE':ROOT/'lead/next_re_20261117_r14/BOARD_ARCHIVE.md',
}
exp_cr={'R14':1081,'LED':337,'LOCK':137,'BOARD':0,'ARCHIVE':2952}
old={k:v.read_bytes() for k,v in files.items()}
for k,b in old.items():
    assert b.count(b'\r')==exp_cr[k], (k,'old CR',b.count(b'\r'))
# sha of originals recorded before any write
oldsha={k:hashlib.sha256(b).hexdigest() for k,b in old.items()}

r14_add=("## 2.570\n"
 "R321 static. Q1 H2: across .text, .rdata and .data there are zero dword slots equal to 0x7cf762 or 0x7cf768, "
 "zero base-relative 0x3cf762 or 0x3cf768 slots and zero raw E8 or E9 references to either accessor. "
 "Card A measured 2935 indirect sites with 78 carrying a static preload; their 14 distinct static values are all IAT slots and none matches an accessor or offset. "
 "Q2 H2: the two E8 calls to retry allocator 0x7c9442 at 0x7c8e1d and 0x7c943a belong to distinct routines 0x7c8df0 and 0x7c93e8, with 11 and 141 validated callers and different argument pushes. "
 "Free executors 1907 7 turns 3.03 min and 1908 18 turns 3.00 min, both no overtime; lead rule-D recomputation 39 controls PASS. "
 "Evidence _r321/EVIDENCE_R321.md.\n")
led_add=("R321 static: threshold accessors 0x7cf762 and 0x7cf768 have no static direct or table-mediated dispatch route; "
 "78 indirect sites with static preloads carry only IAT values. Retry allocator call sites 0x7c8e1d and 0x7c943a belong to two distinct routines 0x7c8df0 and 0x7c93e8 "
 "with 11 and 141 inbound E8 callers and independent size arguments. Free executors 1907 and 1908 delivered without overtime; lead rule-D 39 controls PASS. "
 "No gate or FACT_INDEX edit. Evidence _r321/EVIDENCE_R321.md.\n")
lock_add=("ADJ · R321 static closure. Q1 H2: no absolute, base-relative or indirect preload route reaches threshold getter 0x7cf762 or setter 0x7cf768; "
 "2935 indirect sites scanned, 78 with static preloads and 14 distinct values, all IAT, zero matches. "
 "Q2 H2: the two 0x7c9442 callers are distinct routines 0x7c8df0 and 0x7c93e8 with 11 and 141 validated inbound E8 callers, pushing a constant 1 and global 0xb782c4 respectively. "
 "Free executors 1907 7 turns and 1908 18 turns, no overtime; lead rule-D 39 controls PASS. Evidence _r321/EVIDENCE_R321.md.\n")
board_add=("## 第 321 轮 R321 静态本体收口\n"
 "- 两问：阈值访问器 0x7cf762/0x7cf768 是否有基址相对偏移表的静态间接路由；0x7c9442 的两处入站调用是否属同一外层例程。判词 H2/H2。\n"
 "- 规则 D：绝对地址与 0x3cf762/0x3cf768/0xf762/0xf768 相对偏移槽全为零；E8/E9 到两个访问器为零。78 个带静态 preload 的间接站点仅 14 个不同值，全是 IAT 槽，零命中。0xf768 三处命中 0x4c8573/0x4e3930/0x553a0d 附近只有 IAT 与虚表调用。\n"
 "- 两处重试调用分属 0x7c8df0 与 0x7c93e8，验证过的入站 E8 分别 11 与 141 个；0x7c8e17 尾块 push 1、0x7c9430 尾块 push [0xb782c4]，参数来源独立。0xb782c4 位于 .data 零初始化尾部，盘上无 raw 字节属正常。\n"
 "- 免费执行 1907 7 轮 3.03 分、1908 18 轮 3.00 分，均无超时；主会 ruleD 25 项、indirect 6 项、caller 8 项共 39 项正反控全 PASS。\n"
 "- 看板先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r321/EVIDENCE_R321.md。\n")

# board: archive earliest two sections (lines 1..7, up to before '## 第 297 轮 R297S')
btext=old['BOARD'].decode('utf-8')
marker='## 第 297 轮 R297S 静态本体收口'
idx=btext.index(marker)
first_two=btext[:idx]
rest=btext[idx:]
arch_add=('\n'+first_two.rstrip()+'\n')
new_board=rest+board_add

new={
 'R14':old['R14']+r14_add.encode('utf-8'),
 'LED':old['LED']+led_add.encode('utf-8'),
 'LOCK':old['LOCK']+lock_add.encode('utf-8'),
 'BOARD':new_board.encode('utf-8'),
 'ARCHIVE':old['ARCHIVE']+arch_add.encode('utf-8'),
}
# invariants on new content
assert new['R14'].count(b'\r')==1081
assert new['LED'].count(b'\r')==337
assert new['LOCK'].count(b'\r')==137
assert new['BOARD'].count(b'\r')==0
assert new['ARCHIVE'].count(b'\r')==2952
assert len(new['BOARD'].splitlines())<=300, len(new['BOARD'].splitlines())

# wx backups then single writes
names={'R14':'R14_COMMON','LED':'LEDGER','LOCK':'LEAD_LOCK','BOARD':'BOARD','ARCHIVE':'ARCHIVE'}
for k in files:
    bp=BASE/f'{TS}_{R}_{names[k]}_{oldsha[k][:10]}.bak'
    with bp.open('xb') as f: f.write(old[k])
    assert bp.read_bytes()==old[k]
    with files[k].open('wb') as f: f.write(new[k])
    rb=files[k].read_bytes()
    assert rb==new[k]
    assert hashlib.sha256(rb).hexdigest()==hashlib.sha256(new[k]).hexdigest()
    print('WROTE',k,'old_sha',oldsha[k],'new_lines',len(rb.splitlines()),'CR',rb.count(b'\r'),'backup',bp.name)
print('DONE')
