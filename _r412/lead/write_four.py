#!/usr/bin/env python3
"""R412 four-piece append writer with wx backups, sha256/CR assertions, one-shot writes."""
import hashlib,os
ROOT='/home/t628/projects/ra2-campaign-forge'
R14=f'{ROOT}/lead/next_re_20261117_r14/R14_COMMON.md'
LED=f'{ROOT}/lead/GOAL_THREE_TARGETS_20261018.md'
LOCK=f'{ROOT}/lead/LEAD_LOCK'
BOARD=f'{ROOT}/lead/next_re_20261117_r14/STATUS_BOARD.md'
BAKDIR=f'{ROOT}/lead/next_re_20261117_r14/R17_LEAD_BASELINE'
SPEC=[
 (R14,'r412append.r14','47c05dc9db8f888b0620d6a1409e654b317c831daf8378087821d6cf12afba19',1081,
  '\n## 2.699\n\nR412 静态主攻双卡+主会话独立复算+跨家族复核：任务 2357（Card A，HY4-free 请求80/实际34轮，5.00min，无OVERTIME）裁定 H2：0xa83d10+0x18 存在静态可证初始化写点，0x4e7e30 mov ecx,0xa83d10 → 0x4e7e35 call 0x720960，初始化器 0x72097f mov [eax+0x18],ecx（清零值来自 0x72096d xor ecx,ecx）、0x72099a mov [eax+0x24],ecx；条件清零入口 0x4e7e50 读 [0xa83d28]，0x4e7e58 写 vptr 0x7ea584 到 0xa83d24，0x4e7e64/0x4e7e6c 两 je 跳 0x4e7e7d 时跳过清零，0x4e7e77 唯一绝对写 891d283da800 的寄存器实测为 ebx（不是卡片预估 edx）；+0x18 绝对写仍恰 1 处，反控 0xa83d29 为 0。任务 2358（Card B，HY4-free 请求80/实际50轮，5.47min，无OVERTIME）裁定 H1 精修：0x7208ce call 0x408560 得毫秒，0x7208d5 push 0x3e8，0x7208dc call 0x7c9380 内 0x7c9394/0x7c939c 两次 div ecx 得到秒，0x7208e8 fild 后 0x7208ec fstp [edx+0x284] 写的是秒浮点（非毫秒）；上层消费者 0x720e61 fld [edx+0x284] → 0x720e67 call 0x7c5f00，索引来自 0x720e5b [ecx+0x18] 数组基址与 0x720e5e 下标；disp32=0x284 字节模式命中 35、浮点相关仅 2 条指令，全 .text 直接 call 0x408560 仍恰 1 处。审计 2359（deepseek recheck 7 轮）实测哈希/锚点一致，指出两窗口起点非指令边界与全节线性 disasm 失步假阴性，主会话复算全部对齐窗口后确认。主会话 _r412/lead/recompute.py 43/43 PASS，exe sha 73201cc0...67476，.text sha c0368a17...4eb738；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。\n'),
 (LED,'r412append.ledger','9d24bf10fe930e8628762ff431226d95cd08e87ccd43e23608513dcf90e75940',337,
  '\n## §1746\n\nR412 静态主攻：FACT_INDEX 当前指针仍 V657（sha 54ba09d8.../571709B/75行），V658 已存在未指针化；本轮两组新证据（0x4e7e30→0x720960 初始化器写 +0x18/+0x24；0x7208ce→0x7c9380→[edx+0x284] 秒浮点写 + 0x720e61 读消费者）为可复算静态事实，拟作为 V659 新事实项或 F01/F58/F60 补强候选，但先前 V658 升版尝试已回退且门禁重钉未验证，禁止本轮静默升版或预估回填；先落 _r412/ 证据，下轮核对 G2/G3f 门禁与指针一致性后再决定是否建版本目录。86.19% 原值不动，F23/F35 缺 coverage.tsv/function_atlas.tsv 时禁止预估。\n'),
 (LOCK,'r412append.lock','abb0cf53dfb59447ed0e4a59cfbb1ca16be11206bd53620016222fec6f810aa1',137,
  '\n## ABA · R17 第 412 轮（2026-12-06）· 0xa83d10 初始化器与毫秒转秒字段链静态实证\n\n- 两张 HY4-free 执行卡任务 2357/2358（请求 80，实际 34/50 轮，5.00/5.47min，均无 OVERTIME）分别取得 0xa83d10+0x18 静态初始化写点与 0x408560→0x7c9380→[edx+0x284] 秒浮点链；跨家族复核 2359（deepseek recheck 7 轮）确认哈希与锚点，并警示窗口起点对齐与全节线性反汇编失步。主会话 _r412/lead/recompute.py 43/43 PASS。\n- 关键订正：0x4e7e77 清零寄存器是 ebx 非 edx；[edx+0x284] 存的是秒浮点（ms/1000）而非毫秒；初始化器 0x720960 同时写 +0x18/+0x24，条件清零入口 0x4e7e50 另写 vptr 0x7ea584 到 +0x14（0xa83d24）。\n- 本轮不改 FACT_INDEX_CURRENT.md、不改门禁/FACT_INDEX，记录 V659 升版候选证据；未启动 gamemd.exe、未整段 detail、无孤儿进程。\n'),
]
def rd(p):return open(p,'rb').read()
def wr(p,b):open(p,'wb').write(b)
baks=[]
for path,tag,sha,cr,text in SPEC:
 bp=f'{BAKDIR}/{os.path.basename(path)}.{tag}.20261206T134200.bak'
 with open(bp,'xb') as fh:fh.write(rd(path))
 baks.append(bp)
for (path,tag,sha,cr,text),bp in zip(SPEC,baks):
 old=rd(path);assert hashlib.sha256(old).hexdigest()==sha,(path,'sha');assert old.count(b'\r')==cr,(path,'cr')
board_old=rd(BOARD)
assert hashlib.sha256(board_old).hexdigest()=='f072c1d4120f795a8bc1854d30b104d4d66986f6aef838d54e4a8c27c8cbbf18'
assert board_old.count(b'\r')==0
bp=f'{BAKDIR}/STATUS_BOARD.md.r412append.board.20261206T134200.bak'
with open(bp,'xb') as fh:fh.write(board_old)
baks.append(bp)
entry='''## R412（2026-12-06）0xa83d10 初始化器与毫秒转秒字段链静态实证
- 任务 2357(Card A，HY4-free 请80/实际34轮，5.00min 无OVERTIME)：H2，0x4e7e30 mov ecx,0xa83d10→0x4e7e35 call 0x720960，初始化器 0x72097f 写 [eax+0x18]、0x72099a 写 [eax+0x24]；条件清零 0x4e7e77 唯一绝对写 891d283da800，寄存器订正为 ebx；+0x18 绝对写恰 1、反控 0xa83d29 命中 0。
- 任务 2358(Card B，HY4-free 请80/实际50轮，5.47min 无OVERTIME)：H1 精修，0x7208ce call 0x408560→0x7208dc call 0x7c9380 内两次 div 1000→0x7208ec fstp [edx+0x284] 存秒浮点；0x720e61 fld 同字段→0x720e67 call 0x7c5f00；全 .text 直接 call 0x408560 仍 1 处。
- 审计 2359(deepseek recheck 7 轮)一致但警示窗口起点对齐/线性 disasm 失步；主会话 _r412/lead/recompute.py 43/43 PASS；看板 256 行无需归档；五项 CR OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未改门禁/FACT_INDEX、无孤儿进程。
'''
board_new=(board_old.rstrip(b'\n')+b'\n\n'+entry.encode('utf-8'))
assert board_new.count(b'\r')==0
assert len(board_new.decode('utf-8').split('\n'))<=300
wr(BOARD,board_new);assert rd(BOARD)==board_new
for path,tag,sha,cr,text in SPEC:
 old=rd(path);assert hashlib.sha256(old).hexdigest()==sha;assert old.count(b'\r')==cr
 new=old+text.encode('utf-8');assert new.count(b'\r')==cr
 wr(path,new);assert rd(path)==new
 print(os.path.basename(path),'old_cr',cr,'new_bytes',len(new))
print('board_lines',len(rd(BOARD).decode('utf-8').split('\n')))
print('backups',baks)
