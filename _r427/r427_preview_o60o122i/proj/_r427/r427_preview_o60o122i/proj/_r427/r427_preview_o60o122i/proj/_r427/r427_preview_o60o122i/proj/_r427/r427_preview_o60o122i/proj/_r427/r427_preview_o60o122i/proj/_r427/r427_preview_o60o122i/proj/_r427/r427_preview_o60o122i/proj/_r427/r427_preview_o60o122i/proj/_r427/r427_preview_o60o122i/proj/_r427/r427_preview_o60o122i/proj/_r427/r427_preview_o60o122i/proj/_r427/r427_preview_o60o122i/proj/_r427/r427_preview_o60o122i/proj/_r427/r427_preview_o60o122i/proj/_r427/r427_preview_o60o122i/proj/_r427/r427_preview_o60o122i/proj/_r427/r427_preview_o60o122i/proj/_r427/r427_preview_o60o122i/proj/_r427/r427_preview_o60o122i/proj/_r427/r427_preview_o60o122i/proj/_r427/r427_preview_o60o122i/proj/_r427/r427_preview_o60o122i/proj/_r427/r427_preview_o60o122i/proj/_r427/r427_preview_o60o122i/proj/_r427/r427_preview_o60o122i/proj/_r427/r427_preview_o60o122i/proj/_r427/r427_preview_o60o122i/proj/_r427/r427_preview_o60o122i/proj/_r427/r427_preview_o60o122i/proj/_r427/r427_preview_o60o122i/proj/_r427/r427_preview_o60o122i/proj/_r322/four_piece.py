#!/usr/bin/env python3
"""R322 four-piece append with wx baseline backups, sha+CR assertions and readback."""
from pathlib import Path
import hashlib, datetime

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
BASE=ROOT/'lead/next_re_20261117_r14/R17_LEAD_BASELINE'
TS=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
R='R322'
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

r14_add=("## 2.574\n"
 "R322 static. Q1 H1: routine 0x595ce0 has a 245-row 712-byte first-ret body; it calls base constructor 0x5ad9f0 which writes base vptr 0x7ed92c at 0x5ada08, stores derived vptr 0x7ed94c at 0x595cf4, and allocates 0x140 bytes through three 0x7c8e17 call sites. "
 "symbols.json maps 0x7ed94c uniquely to DynamicVectorClass<WIN32_FIND_DATAA*> and 0x7ed92c uniquely to VectorClass<WIN32_FIND_DATAA*>. Sole direct caller of 0x595ce0 is 0x596274, whose 231-row body calls FindFirstFileA, CreateDirectoryA and CopyFileA with rmcache\\*.mmp, RandomMap and RandMap.img constants. "
 "Q2 H1: globals 0x87cb98/0x87cb9c/0x87cba0/0x87cba4 hold 3, 7, 120 and 10; 120 divided by 10 is 12. Helpers 0x7d4b92 and 0x7d5a2e each have 25-row bodies with count*12 and +0xc stepping, comparing key [edx+4] and key [edx] respectively; caller counts are 2 and 1. "
 "Free executors 1922 63 turns and 1923 16 turns, free auditor 1924 14 turns; auditor no overtime, executors marked overtime only against the 2-minute wait floor. Lead rule-D 32 checks PASS. Evidence _r322/EVIDENCE_R322.md.\n")
led_add=("R322 static: the 0x140 allocation at 0x595ce0 is identified as a DynamicVectorClass<WIN32_FIND_DATAA*> initialization that installs derived vptr 0x7ed94c and delegates base vptr 0x7ed92c to 0x5ad9f0; the sole caller 0x596274 performs random-map cache directory setup with FindFirstFileA, CreateDirectoryA and CopyFileA. "
 "The 0x87cba4 count family is a fixed 10-item 12-byte record table with two first-dword key lookup helpers at 0x7d4b92 and 0x7d5a2e. Free executors 1922 and 1923 plus auditor 1924 delivered; lead rule-D 32/32 PASS. No gate or FACT_INDEX edit. Evidence _r322/EVIDENCE_R322.md.\n")
lock_add=("AUJ · R322 static closure. Q1 H1: 0x595ce0 strict body 245 rows 712 bytes writes derived vptr 0x7ed94c at 0x595cf4, calls 0x5ad9f0 which writes base vptr 0x7ed92c at 0x5ada08, and allocates 0x140 through three 0x7c8e17 calls; symbols.json uniquely maps the two vtables to DynamicVectorClass<WIN32_FIND_DATAA*> and VectorClass<WIN32_FIND_DATAA*>. "
 "Q2 H1: 0x87cb98/0x87cb9c/0x87cba0/0x87cba4 are 3, 7, 120 and 10, giving 10 records of 12 bytes; helpers 0x7d4b92 and 0x7d5a2e are +4 and +0 key lookups over that stride with 2 and 1 direct callers. Free executors 1922 63 turns and 1923 16 turns, auditor 1924 14 turns; lead rule-D 32/32 PASS. Evidence _r322/EVIDENCE_R322.md.\n")
board_add=("## 第 322 轮 R322 静态本体收口\n"
 "- 两问：0x595ce0 的 0x140 分配是否属于 RTTI 可识别的 WIN32_FIND_DATAA 指针动态向量对象；0x87cba4 计数族是否为 10 项 12 字节记录表。判词 H1/H1。\n"
 "- 规则 D：0x595ce0 首个 ret 严格体 [0x595ce0,0x595fa7) 245 行 712 字节，0x595cf4 写 0x7ed94c 派生 vptr，0x5ad9f0 在 0x5ada08 写 0x7ed92c 基类 vptr，三处 push 0x140 后调 0x7c8e17；symbols.json 对两表各唯一映射。唯一调用者 0x596274 所在体解析出 FindFirstFileA、CreateDirectoryA、CopyFileA 与 rmcache\\*.mmp、RandomMap、RandMap.img 常量，属随机地图缓存目录初始化。\n"
 "- 全局 0x87cb98/9c/a0/a4 盘上为 3/7/120/10，120 除 10 为 12；两个 25 行助手体均实现 count*12 与 +0xc 游标，0x7d4b92 比较 +4 键且有 2 个调用者，0x7d5a2e 比较 +0 键且有 1 个调用者，三全局 11 处命中全读零写。\n"
 "- 免费执行 1922 63 轮、1923 16 轮，免费审计 1924 14 轮无 OVERTIME；执行卡按 2 分钟等待预算标记 OVERTIME。审计 12 项控制全过，主会独立复算 32 项全 PASS，并订正调用体起点与 160 行 cap。\n"
 "- 看板先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r322/EVIDENCE_R322.md。\n")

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
