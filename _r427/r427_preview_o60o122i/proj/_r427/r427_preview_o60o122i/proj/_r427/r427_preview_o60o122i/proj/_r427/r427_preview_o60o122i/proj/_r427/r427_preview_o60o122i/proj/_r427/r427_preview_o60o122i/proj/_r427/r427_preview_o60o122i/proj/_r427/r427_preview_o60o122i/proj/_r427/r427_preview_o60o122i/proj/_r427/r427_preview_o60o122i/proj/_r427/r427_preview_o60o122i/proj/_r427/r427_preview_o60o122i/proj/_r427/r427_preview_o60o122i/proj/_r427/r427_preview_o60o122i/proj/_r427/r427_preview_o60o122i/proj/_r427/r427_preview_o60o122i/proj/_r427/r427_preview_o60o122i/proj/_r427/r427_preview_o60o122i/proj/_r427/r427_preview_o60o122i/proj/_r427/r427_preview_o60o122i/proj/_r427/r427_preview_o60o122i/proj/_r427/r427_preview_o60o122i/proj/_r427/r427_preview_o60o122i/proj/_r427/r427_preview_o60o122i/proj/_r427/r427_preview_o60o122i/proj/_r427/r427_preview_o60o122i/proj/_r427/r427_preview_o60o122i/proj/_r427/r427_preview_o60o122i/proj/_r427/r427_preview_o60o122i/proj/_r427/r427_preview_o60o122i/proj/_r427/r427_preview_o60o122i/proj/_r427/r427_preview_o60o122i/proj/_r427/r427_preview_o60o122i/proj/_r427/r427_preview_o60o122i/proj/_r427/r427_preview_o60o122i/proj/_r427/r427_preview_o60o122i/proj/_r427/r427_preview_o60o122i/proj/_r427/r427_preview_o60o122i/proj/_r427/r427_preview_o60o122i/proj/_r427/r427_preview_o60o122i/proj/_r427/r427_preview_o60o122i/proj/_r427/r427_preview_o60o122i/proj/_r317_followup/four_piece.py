#!/usr/bin/env python3
"""R317 followup four-piece append with wx baseline backups, sha+CR assertions and readback."""
from pathlib import Path
import hashlib, datetime

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
BASE=ROOT/'lead/R17_LEAD_BASELINE'
TS=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
R='R317FOLLOWUP'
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

r14_add=(b"## 2.571\n"
 b"R317 followup static. Q1 H2: the sole base-offset candidate to setter 0x7cf768 is the aligned dword 0xf768 at 0x4e3930, but the bytes 68 f7 00 00 00 decode as push imm32 0xf7; the other two 0xf768 hits at 0x4c8573 and 0x553a0d are the same encoding. Direct E8/E9 candidates to either accessor are zero, indirect candidate loads are zero and stack chains ending at either accessor are zero. Q2 H2: calls at 0x7c8e1d and 0x7c943a to 0x7c9442 lie in separate tail routines 0x7c8e17 and 0x7c9430 after separate strict routines 0x7c8df0 and 0x7c93e8; the first pushed dwords are immediate 1 and dword ptr [0xb782c4], and the family caller sets are disjoint. Free executors 1911 and 1912 delivered; lead rule-D recomputed 25 checks PASS 0 FAIL, overruling the card A H1 predicate artifact. Evidence _r317_followup/EVIDENCE_R317_FOLLOWUP.md.\n\n")
led_add=(b"## \xc2\xa71621\n"
 b"R317 followup static: the remaining threshold setter route claim is a push imm32 0xf7 false positive; zero direct, table, stack-flow or register-tail routes to 0x7cf762 or 0x7cf768 were measured. The two allocator calls at 0x7c8e1d and 0x7c943a belong to disjoint routine families with different first pushed dwords, immediate 1 versus dword ptr [0xb782c4]. Free executors 1911 and 1912 delivered; lead rule-D 25 PASS 0 FAIL. No gate or FACT_INDEX edit. Evidence _r317_followup/EVIDENCE_R317_FOLLOWUP.md.\n")
lock_add=("ABG-F · R317 followup static closure. Q1 H2: all three 0xf768 dword hits are push imm32 0xf7 encodings, the only aligned hit at 0x4e3930 is not a code-address table, and zero E8/E9, indirect-load or stack-flow routes reach 0x7cf762 or 0x7cf768. Q2 H2: the two 0x7c9442 calls are in separate tail routines 0x7c8e17 and 0x7c9430 with disjoint family caller sets and first pushes 1 and dword ptr [0xb782c4]; global 0xb782c4 has no disk byte. Free 1911 and 1912 delivered, rule-D 25 PASS 0 FAIL, card A H1 refuted. Evidence _r317_followup/EVIDENCE_R317_FOLLOWUP.md.\n").encode('utf-8')
board_add=("## R317 补充静态本体收口\n"
 "- 两问：阈值访问器是否仍有栈参数、寄存器尾跳或非标准基址表路由；0x7c9442 两处调用是否属同一族并共享尺寸参数来源。判词 H2/H2。\n"
 "- 规则 D：三处 0xf768 命中均为 68f7000000 即 push imm32 0xf7；间接候选装载与栈链终点均零，E8/E9 到两个访问器为零。两处分配器调用分属尾块 0x7c8e17 与 0x7c9430，首压参数分别为立即数 1 与 dword ptr [0xb782c4]，调用者集合交集为空。\n"
 "- 免费执行 1911 与 1912 交付；card A 的 known_dword_slot 正控失败且其唯一路由为 push imm32 假命中，主会复算 25 项全 PASS 并推翻其 H1。等待命令前台 10 分钟转后台、后台再超时后主会停止等待，实测轮次未回收，未记为子代理 OVERTIME。\n"
 "- 看板先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r317_followup/EVIDENCE_R317_FOLLOWUP.md。\n").encode('utf-8')

# board: archive earliest two sections before the first preserved R298 section
btext=old['BOARD'].decode('utf-8')
lines=btext.splitlines(keepends=True)
# find the two earliest '## ' section starts and archive through the third section start
starts=[i for i,l in enumerate(lines) if l.startswith('## ')]
assert len(starts)>=3
cut=starts[2]
first_two=''.join(lines[:cut])
new_board=''.join(lines[cut:])+board_add.decode('utf-8')
arch_add=('\n'+first_two.rstrip()+'\n').encode('utf-8')

new={
 'R14':old['R14']+r14_add,
 'LED':old['LED']+led_add,
 'LOCK':old['LOCK']+lock_add,
 'BOARD':new_board.encode('utf-8'),
 'ARCHIVE':old['ARCHIVE']+arch_add,
}
for k,v in new.items():
    assert v.count(b'\r')==exp_cr[k], (k,'new CR',v.count(b'\r'))
nb_lines=len(new['BOARD'].splitlines())
assert nb_lines<=300, nb_lines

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
print('BOARD_LINES',nb_lines)
print('DONE')
