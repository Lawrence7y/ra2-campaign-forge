#!/usr/bin/env python3
"""R304 four-piece append with wx backups, sha/CR assertions, atomic writes and read-back."""
import os, hashlib, datetime, uuid
B='/home/t628/projects/ra2-campaign-forge/'
BASE=B+'lead/next_re_20261117_r14/R17_LEAD_BASELINE/'
COMMON=B+'lead/next_re_20261117_r14/R14_COMMON.md'
LEDGER=B+'lead/GOAL_THREE_TARGETS_20261018.md'
LOCK=B+'lead/LEAD_LOCK'
BOARD=B+'lead/next_re_20261117_r14/STATUS_BOARD.md'
ARCHIVE=B+'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
def sha(p):
 h=hashlib.sha256()
 with open(p,'rb') as f:
  for c in iter(lambda:f.read(1<<20),b''): h.update(c)
 return h.hexdigest()
def cr(p):
 with open(p,'rb') as f: return sum(c.count(b'\r') for c in iter(lambda:f.read(1<<20),b''))
def backup(tag,p):
 old=sha(p); stamp=datetime.datetime.now().strftime('%Y%m%d_%H%M%S_%f')
 dst=BASE+'r304_%s_%s_%s.bak'%(tag,stamp,uuid.uuid4().hex[:6])
 assert not os.path.exists(dst),dst
 with open(dst,'xb') as f:
  with open(p,'rb') as s:
   for c in iter(lambda:s.read(1<<20),b''): f.write(c)
 assert sha(dst)==old,'backup mismatch'
 return old,dst
def write_once(tag,p,data,old_sha,old_cr,expected_cr):
 assert old_cr==expected_cr,(tag,'pre-CR')
 assert sha(p)==old_sha,(tag,'pre-sha changed')
 tmp=p+'.r304tmp.'+uuid.uuid4().hex[:6]
 assert not os.path.exists(tmp)
 with open(tmp,'xb') as f:
  f.write(data); f.flush(); os.fsync(f.fileno())
 os.replace(tmp,p)
 with open(p,'rb') as f: back=f.read()
 assert back==data,(tag,'read-back mismatch')
 assert cr(p)==expected_cr,(tag,'post-CR',cr(p))
 return sha(p)
paths=[COMMON,LEDGER,LOCK,BOARD,ARCHIVE]
pre={p:(sha(p),cr(p)) for p in paths}
assert pre[COMMON][1]==1081,pre[COMMON]
assert pre[LEDGER][1]==337,pre[LEDGER]
assert pre[LOCK][1]==137,pre[LOCK]
assert pre[BOARD][1]==0,pre[BOARD]
assert pre[ARCHIVE][1]==2952,pre[ARCHIVE]
board_lines=open(BOARD,'rb').read().count(b'\n')
assert board_lines==165,board_lines
assert board_lines<260,'must archive first'
# section uniqueness
assert b'## 2.513 ' not in open(COMMON,'rb').read()
assert b'## \xc2\xa71563' not in open(LEDGER,'rb').read() and '## §1563' not in open(LEDGER,'r',encoding='utf-8').read()
lock_text=open(LOCK,'r',encoding='utf-8').read()
assert 'TTTT · R304' not in lock_text
bk={t:backup(t,p) for t,p in [('common',COMMON),('ledger',LEDGER),('lock',LOCK),('board',BOARD),('archive',ARCHIVE)]}
assert bk['common'][0]==pre[COMMON][0]
# append board
board_rec=(
'## R304 静态本体：比较器三调用者守卫与 INotice 存储体直接入边\n'
'\n'
'- 两问：0x7d0f45 三调用者是否共享守卫、0x7cfbdf 到 0x7cfe1c 再入是否唯一；六个 INotice 虚表指针写入体是否有直接 E8/E9 入边。H2/H2 成立。\n'
'- 三调用者守卫互不相同：0x7c9733 jae、0x7daaa4 je、0x7daad5 jge；再入唯一由 0x7cfbdd jne 控制。到 0x7d0f45 恰好 3 条 E8，到 0x7cfe1c 恰好 1 条。\n'
'- 六个 store 地址 0x410174/41017b/4101c2/4101c9/5be9bd/6cfe3c 的 rel32 入边全为 0，伪控 3 个也为 0；71545 条 E8/E9 中 71538 条位移与解码操作数零不符。\n'
'- free #1674 15轮231秒、#1675 31轮281秒、audit #1676 38轮437秒，均无 OVERTIME。审计 B2 报告 card B 对 0x5be9bd 体起点写作 0x5be9a5，实际 TSV 首行 0x5be9a7、前 ret 0x5be9a4；lead 规则 D 20/20 PASS 订正，判词不变。\n'
'- lead 单遍复算 36/36 PASS；无 gamemd 启动、无整段 detail、无取证孤儿；门禁/FACT_INDEX 未改。开局 165 行，追加后 %d 行。证据 _r304/EVIDENCE_R304.md。\n'
)%(board_lines+8)
new_board=open(BOARD,'rb').read()+board_rec.encode('utf-8')
assert new_board.count(b'\r')==0
assert new_board.count(b'\n')<=300,new_board.count(b'\n')
write_once('board',BOARD,new_board,pre[BOARD][0],pre[BOARD][1],0)
# append R14 section
common_rec=('\n## 2.513 R304 static main attack: comparator caller guards and INotice store in-edges\n\n'
'Question A: the three decoded direct calls into comparator 0x7d0f45 at 0x7c9745, 0x7daaba and 0x7daae2 do not share one guard source; the sole direct call into descriptor builder 0x7cfe1c at 0x7cfbdf is gated by jne 0x7cfbed from cmp ebx,eax. H2 confirmed: exact rel32 census gives three calls to the comparator and one to the builder; the three last branches are jae 0x7c9772, je 0x7daab1 and jge 0x7daad9 respectively. Question B: the six INotice vptr store bodies at 0x410174, 0x41017b, 0x4101c2, 0x4101c9, 0x5be9bd and 0x6cfe3c have zero decoded E8/E9 direct in-edges over 71545 E8/E9 rows; apparent reachability is fallthrough only, H2. Auditor #1676 found one numeric defect in card B (claimed body start 0x5be9a5 for the 0x5be9bd store; true first decoded row 0x5be9a7 with previous ret 0x5be9a4), corrected by lead rule-D recomputation without changing the verdict. Free executors #1674 15 turns and #1675 31 turns; auditor #1676 38 turns, all no OVERTIME. Lead recompute 36/36 PASS and rule-D 20/20 PASS. No runtime claim, no gamemd launch, no whole-text detail, no orphan, gates and FACT_INDEX untouched. Evidence _r304/EVIDENCE_R304.md.\n')
new_common=open(COMMON,'rb').read()+common_rec.encode('utf-8')
assert new_common.count(b'\r')==pre[COMMON][1]
write_once('common',COMMON,new_common,pre[COMMON][0],pre[COMMON][1],1081)
# append ledger section
ledger_rec=('\n## §1563 R304 静态本体：比较器守卫与 INotice 存储体入边\n\n'
'- 三调用者守卫互异（0x7c9733 jae、0x7daaa4 je、0x7daad5 jge），到 0x7d0f45 恰好 3 条 E8，到 0x7cfe1c 恰好 1 条 E8 于 0x7cfbdf，受 0x7cfbdd jne 门控，H2。\n'
'- 六个 INotice vptr store 体的解码 E8/E9 直接入边全为 0；71545 条 E8/E9 中 71538 条位移与解码操作数零不符，三伪控零入边，H2。\n'
'- free #1674 15轮、#1675 31轮、audit #1676 38轮均无 OVERTIME；审计 B2 的 0x5be9a5 体起点错误由 lead 规则 D 订正为 0x5be9a7，判词不变。lead 36/36 PASS，规则 D 20/20 PASS。证据 _r304/EVIDENCE_R304.md。\n')
new_ledger=open(LEDGER,'rb').read()+ledger_rec.encode('utf-8')
assert new_ledger.count(b'\r')==pre[LEDGER][1]
write_once('ledger',LEDGER,new_ledger,pre[LEDGER][0],pre[LEDGER][1],337)
# append LEAD_LOCK next letter segment
lock_rec=('\nTTTT · R304 静态本体收口. 比较器 0x7d0f45 的三个直接调用者守卫互不相同（jae/je/jge），0x7cfbdf 是到 0x7cfe1c 的唯一直接再入且由 jne 0x7cfbed 门控，H2。'
'六个 INotice vptr store 体零解码 E8/E9 直接入边，71545 条 E8/E9 中 71538 条位移与解码操作数零不符，三伪控零入边，H2。'
'free #1674 15轮231秒、#1675 31轮281秒、audit #1676 38轮437秒均无 OVERTIME；审计 B2 体起点 0x5be9a5 错误由 lead 复算订正为 0x5be9a7，判词不变。'
'lead 36/36 PASS，规则 D 20/20 PASS；无动态、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r304/EVIDENCE_R304.md。\n')
new_lock=open(LOCK,'rb').read()+lock_rec.encode('utf-8')
assert new_lock.count(b'\r')==pre[LOCK][1]
write_once('lock',LOCK,new_lock,pre[LOCK][0],pre[LOCK][1],137)
print('BACKUPS',{k:v[1] for k,v in bk.items()})
print('NEW_BOARD_LINES',new_board.count(b'\n'))
print('NEW_SHAS',sha(COMMON),sha(LEDGER),sha(LOCK),sha(BOARD))
