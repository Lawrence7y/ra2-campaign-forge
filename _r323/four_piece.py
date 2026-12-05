#!/usr/bin/env python3
"""R323 four-piece append with wx baseline backups, sha+CR assertions and readback."""
from pathlib import Path
import hashlib, datetime

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
BASE=ROOT/'lead/next_re_20261117_r14/R17_LEAD_BASELINE'
TS=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
R='R323'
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
oldsha={k:hashlib.sha256(b).hexdigest() for k,b in old.items()}

r14_add=("## 2.575\n"
 "R323 static. Q1 H2: the three key-helper call sites 0x7d48bd, 0x7d4a7b and 0x7d5903 do not share one owning table body; only the 0x7d482c body contains 0x87cba0 and 0x87cba4, while the 0x7d4975 and 0x7d58f0 bodies contain neither, so offsets 0 and 4 cannot be named as two shared key fields. "
 "Q2 H1: vptr consumption is inside 0x595ce0 via 0x595d5f and 0x595dc2 call dword ptr [reg+8] with 0x7ed94c slot 8 resolving to 0x5aca60, and the three 0x140 allocations are WIN32_FIND_DATAA record buffers passed to FindFirstFileA or FindNextFileA while pointers are stored in a separate vector array. "
 "Free executors 1926 20 turns and 1927 38 turns plus auditor 1928 29 turns were all magpie-anthropic work/cn:hy4flash-free at 80 requested turns, each wait marked OVERTIME only against the 2-minute floor. Lead rule-D 36 checks PASS. Evidence _r323/EVIDENCE_R323.md.\n")
led_add=("R323 static: the 12-byte record helpers 0x7d4b92 and 0x7d5a2e have three direct callers, but the caller bodies 0x7d482c, 0x7d4975 and 0x7d58f0 do not share the 0x87cba0 base and 0x87cba4 count, so a single owning body and cross-caller names for offsets 0 and 4 remain unproved. "
 "The 0x7ed94c vptr is consumed inside 0x595ce0 by 0x595d5f and 0x595dc2 indirect calls through slot +8 to 0x5aca60, and three 0x140 allocations are WIN32_FIND_DATAA record buffers passed to FindFirstFileA or FindNextFileA, with pointers in a separate vector array. Free executors 1926 and 1927, auditor 1928; lead rule-D 36/36 PASS. No gate or FACT_INDEX edit. Evidence _r323/EVIDENCE_R323.md.\n")
lock_add=("AUJ-F · R323 static closure. Q1 H2: callers 0x7d482c, 0x7d4975 and 0x7d58f0 do not all load 0x87cba0 and 0x87cba4, so a shared owner and two named key fields at offsets 0 and 4 are unproved; exact token counts remain 4/4/2/3 with fake neighbors zero. "
 "Q2 H1: 0x7ed94c is consumed inside 0x595ce0 at 0x595d5f and 0x595dc2 through call dword ptr [reg+8], PE raw slot +8 is 0x5aca60; three push 0x140 sites at 0x595d04/0x595d78/0x595ddb allocate WIN32_FIND_DATAA record buffers, not the pointer array. "
 "Free executors 1926 20 turns and 1927 38 turns, auditor 1928 29 turns, all 80 requested and all overtime against the 2-minute wait floor; lead rule-D 36/36 PASS. Evidence _r323/EVIDENCE_R323.md.\n")
board_add=("## 第 323 轮 R323 静态本体收口\n"
 "- 两问：12 字节记录表的三个调用者是否共享单一拥有者并可命名偏移 0 和 4 为键字段；0x7ed94c 虚表数组在哪里被消费以及三个 0x140 分配承载什么。判词 H2/H1，H1 仅限静态窄判词。\n"
 "- 规则 D：0x7d4b92 入边 0x7d48bd/0x7d4a7b，0x7d5a2e 入边 0x7d5903；strict body 起点 0x7d482c/0x7d4975/0x7d58f0，后两者无 0x87cba0 与 0x87cba4，故不能确认共享拥有者或跨调用者键字段命名。全局 token 4/4/2/3，伪邻位全零。\n"
 "- 0x7ed94c 唯一 token 在 0x595cf4；0x595d5f 与 0x595dc2 的 call [reg+8] 在 0x595ce0 内消费该 vptr，PE 原始 +8 槽为 0x5aca60。三个 push 0x140 在 0x595d04/0x595d78/0x595ddb，缓冲区交给 FindFirstFileA/FindNextFileA，指针另存 [ecx+eax*4]。\n"
 "- 免费执行 1926 20 轮、1927 38 轮，免费审计 1928 29 轮，均申请 80 轮且均按 2 分钟等待预算标记 OVERTIME；审计 C1-C8 全过，主会独立复算 36/36 PASS，并订正 0x7d4a7b 的目标助手与 slot +8 的下标口径。\n"
 "- 看板先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323.md。\n")

btext=old['BOARD'].decode('utf-8')
marker='## 第 297 轮 R298/R299 静态本体收口'
idx=btext.index(marker)
first_two=btext[:idx]
rest=btext[idx:]
arch_add=('\n'+first_two.rstrip()+'\n')
new_board=rest+board_add

new={'R14':old['R14']+r14_add.encode('utf-8'),'LED':old['LED']+led_add.encode('utf-8'),'LOCK':old['LOCK']+lock_add.encode('utf-8'),'BOARD':new_board.encode('utf-8'),'ARCHIVE':old['ARCHIVE']+arch_add.encode('utf-8')}
assert new['R14'].count(b'\r')==1081
assert new['LED'].count(b'\r')==337
assert new['LOCK'].count(b'\r')==137
assert new['BOARD'].count(b'\r')==0
assert new['ARCHIVE'].count(b'\r')==2952
assert len(new['BOARD'].splitlines())<=300, len(new['BOARD'].splitlines())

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
