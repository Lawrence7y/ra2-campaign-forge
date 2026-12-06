#!/usr/bin/env python3
# R296s four-piece append with wx-exclusive backup + assert old sha/CR + one-shot write + readback.
import hashlib, os, datetime
BASE='/home/t628/projects/ra2-campaign-forge'
D=BASE+'/lead/next_re_20261117_r14'
B=BASE+'/lead/next_re_20261117_r14/R17_LEAD_BASELINE'
STAMP=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
AUDIT='free #1573 12 harness turns 214s no OVERTIME and #1574 19 turns 410s no OVERTIME both 80 requested; audit #1575 13 turns 281s no OVERTIME 50 requested P1 to P7 all PASS with [esi]-writer count corrected from three to five; lead rule-D 31 of 31 PASS sha256 7ca70185335ec1a9dabf47514b2f177ffddaa5be86807ddc362576ff1ae63b59'
FILES=[]  # first two already appended
OLD_FILES=[
 (D+'/R14_COMMON.md','R14_COMMON',1081,
  '\n## 2.486\n\n'
  'R296s static body evidence. Q1 vtable 0x7e2198 PE slot0 is 0x4115d0, and its ret-delimited function body 0x4115c2 c3 to 0x4115ed c20400 contains write 0x4115d9 c70698217e00 into [esi] with 13 alignment nops at 0x4115c3 to 0x4115cf; '
  'the ret pairs for 0x4115a0 (0x411592/0x4115bd), 0x4115d0 (0x4115c2/0x4115ed) and 0x411650 (0x41164d/0x411675) are pairwise disjoint, so H1 holds for a third distinct slot0 installer body of the same successor family. '
  'Q2 the ten TSV writers of 0x7e2198 split statically into three 0x4115xx [esi] installers, one [eax] writer at 0x4aec70, two [esi] writers at 0x4ba709 and 0x4c1b2b with 52 and 55 row bodies, two [esp+0x44] writers at 0x5ff593 and 0x5ff715 sharing a 290 row function, and two distinct global writers at 0x753a3a to 0xb2d928 and 0x753aba to 0xb2d7f0; '
  'all ten writer addresses have zero operand references; the BSS-tail global bytes are unavailable in the file and were not fabricated. '
  +AUDIT+'. Gate recheck unchanged at exactly C16 and C16b FAIL, no gate or FACT_INDEX edits, no gamemd launch, no whole-text detail disassembly, no orphans. Evidence _r296s/EVIDENCE_R296S.md.\n'),
 (BASE+'/lead/GOAL_THREE_TARGETS_20261018.md','LEDGER',337,
  '\n## §1536\n\n'
  'R296s ledger entry. Static main attack added a third slot0 installer body to the shared-tail successor family: vtable 0x7e2198 has slot0 0x4115d0, and the body bounded by ret 0x4115c2 and ret 0x4115ed writes the same vtable into [esi] at 0x4115d9, distinct from the 0x4115a0 and 0x411650 bodies. '
  'Independent census of all ten 0x7e2198 writers proved multiple static installer groups by destination and ret boundaries, with zero operand references to any writer address; global targets in the .data BSS tail have no file bytes and no runtime contents were inferred. '
  +AUDIT+'. Gate recheck still exactly C16 and C16b FAIL; no gate or FACT_INDEX edits. Evidence _r296s/EVIDENCE_R296S.md.\n'),
 (BASE+'/lead/LEAD_LOCK','LEAD_LOCK',137,
  '\nZZZZP · R296s 静态本体收口。0x7e2198 首槽 0x4115d0 是第三个独立 ret 界定 slot0 安装器体（0x4115c2 c3 至 0x4115ed c20400，0x4115d9 写 [esi]，前 13 行 nop），与 0x4115a0 和 0x411650 三对 ret 界互不相交。十处 0x7e2198 写入按目标和函数体分为五组，[esi] 写入实为五处而非三处，十地址操作数引用均为 0；0xb2d928 与 0xb2d7f0 处 BSS 尾部无文件字节不推断。'+AUDIT+'。门禁复测仍 C16/C16b 两 FAIL，无动态取证、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r296s/EVIDENCE_R296S.md。\n'),
 (D+'/STATUS_BOARD.md','STATUS_BOARD',0,
  '\n## R296s · 静态本体：后继虚表 0x7e2198 的第三安装器与十写入分族\n'
  '- 开局两问：0x4115d0 是否为同族第三独立 slot0 安装器？十处 0x7e2198 写入是否静态可分族？H1 均成立。\n'
  '- 0x4115d0 体界 0x4115c2/0x4115ed，0x4115d9 写 c70698217e00 到 [esi]；三对 ret 界两两不重叠，入口操作数引用 0。\n'
  '- 十处写入分五组：三处 0x4115xx [esi]、一处 [eax]、两处 [esi] 52/55 行体、两处 [esp+0x44] 共享 290 行体、两处全局目标 0xb2d928 与 0xb2d7f0；全局 BSS 尾部无文件字节不伪造。\n'
  '- '+AUDIT+'。门禁复测仍仅 C16/C16b 两 FAIL。无动态取证、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r296s/EVIDENCE_R296S.md。\n'),
]
for path,label,exp_cr,addition in FILES:
 data=open(path,'rb').read()
 old_cr=data.count(b'\r'); old_sha=hashlib.sha256(data).hexdigest()
 assert old_cr==exp_cr, (label,'CR',old_cr,exp_cr)
 bak=os.path.join(B,STAMP+'_R296s_'+label+'.bak')
 fd=os.open(bak,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
 with os.fdopen(fd,'wb') as f:f.write(data)
 assert hashlib.sha256(open(bak,'rb').read()).hexdigest()==old_sha
 add=addition.encode('utf-8')
 assert b'\r' not in add,(label,'CR in addition')
 new=data+add
 with open(path,'wb') as f:f.write(new)
 rb=open(path,'rb').read()
 assert rb==new and rb.startswith(data)
 assert rb.count(b'\r')==exp_cr,(label,'post CR',rb.count(b'\r'))
 print(label,'BACKUP',os.path.basename(bak),'old_sha',old_sha[:16],'new_sha',hashlib.sha256(rb).hexdigest()[:16],'CR',rb.count(b'\r'),'LF',rb.count(b'\n'),'OK')
# board line count assertion
board=open(D+'/STATUS_BOARD.md','rb').read()
print('BOARD_LINES',board.count(b'\n'),'<=300',board.count(b'\n')<=300)
assert board.count(b'\n')<=300
# evidence file LF-only, no backticks
ev=open(BASE+'/_r296s/EVIDENCE_R296S.md','rb').read()
assert ev.count(b'\r')==0 and ev.count(b'`')==0
print('EVIDENCE_OK bytes',len(ev))
