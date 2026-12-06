#!/usr/bin/env python3
"""R422 guarded four-piece writer with wx backups, sha/CR assertions and board archive."""
from pathlib import Path
import hashlib

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
R14=ROOT/'lead/next_re_20261117_r14'
BASE=ROOT/'R17_LEAD_BASELINE'
TS='20261206R422'
P_COMMON=R14/'R14_COMMON.md'
P_LEDGER=ROOT/'lead/GOAL_THREE_TARGETS_20261018.md'
P_LOCK=ROOT/'lead/LEAD_LOCK'
P_BOARD=R14/'STATUS_BOARD.md'
P_ARCHIVE=R14/'BOARD_ARCHIVE.md'

SPEC=[
 (P_COMMON,'c159bb6b0723df089f414b4b45ff892c492ded4eeef2e9506cd348cb0e16f2e9',1081),
 (P_LEDGER,'a09f6a2a26e7323c93656b1af38aef7d3e6db4f6043c28ffc07fd4bf36493b3f',337),
 (P_LOCK,'f57c6b83559d4fdca845c048082cceb30db5f92036284ab10a5adf794bfe2ee6',137),
 (P_BOARD,'e8d7c53396c400561623b166dd736b80b6e98fdf932562bacafc2eaf5a01fb89',0),
 (P_ARCHIVE,'55386b4f1c33fa6720fc27f7bc2ad4027ae6f5fe90200a9cbed337987c6abb93',2952),
]
ADD_COMMON='''
## 2.709（2026-12-06 R422）0x47aa30 卡面前提否证与 C11/C7 自然行判据设计
- 任务2388（Card A，HY4-free 请80/实际4轮，2.13min 无OVERTIME）：实测 0x47aa30 全函数只有 1 处 E8 call（0x47aa33 -> 0x431b20），不存在对 0x43ad00/0x47af10 的调用；全 .text 两目标分别 85/21 个直接调用点无一落在该窗口。写新表 0x47aa3c 后到首 ret 0x47aa45 之间只有 mov eax,esi/pop esi/ret，无 [esi] 读，写后首次使用不在本函数内。0x43ad00/40/80 三处同形函数入口写 [esi] 均为参数/返回值字段初始化，无 vptr 读；0x47af10 确有 mov eax,[esi] -> call [eax+0x40] 与 mov edx,[esi] -> call [edx+8] 两组 vptr 读+间接调用，但静态无 E8 证据接在 0x47aa30 对象之后。H1 写后同函数使用被否，H2 内部闭合不支持、不强行裁定，H3 保留；首要缺证据转为 0x431b20 函数体。
- 任务2389（Card B，HY4-free 请80/实际10轮，1.62min 无OVERTIME）：门禁 exit=0/FAIL=0，C7 31/31 PASS 三分支 exists/bytes=/none 全 0 行数据，C11 ok=0/fail=0/frozen=12/claims-none=19，C18 明确 STRUCTURAL；C19/C20 ok 指 V657。十二个 landable id 全部在 R14_COMMON 规则正文有唯一自然行且逐字匹配 DISC_RECHECK 可执行判据列，7 个为完整候选、5 个（3/4/22/27/28）因 R129 撤回产物自述行而产物级证据仍缺；C7 三分支自然数据行 NOT_FOUND，机制活（L11832 反证）但无数据。本轮只设计判据，不改表、不改门禁。
- 主会话 _r422/lead/recompute.py 61/61 PASS：EXE sha/段表/0x47aa30 精确序列、0x43adxx 同构与无 vptr 读、0x47af10 两组 vptr 调用、三条旧->新覆盖链、6+7 写点、错锚 0、B 卡五文件 sha/CR、12 自然行、C7 前缀 24+3+4、门禁摘要全部独立复算一致。四件套与看板按 wx 备份+sha/CR 断言一次性写入；未改 EXE/门禁/FACT_INDEX，未启动 gamemd.exe、未整段 detail、无孤儿进程。
'''
ADD_LEDGER='''
## §1756（2026-12-06 R422）0x47aa30 前提否证与 C11/C7 判据候选
- 0x47aa30 内唯一 call 为 0x431b20，写新表 0x7e1668 后无 [esi] 读；0x43ad00/40/80 为普通字段初始化，0x47af10 有两组 [esi] vptr 读+间接调用但无静态链接回本对象。H1 写后同函数使用被否，H2 内部闭合不支持，H3 保留，下一目标 0x431b20。
- C11 十二 landable id 全有 R1 正文自然行（7 完整、5 产物级证据缺），C7 三分支自然数据行 NOT_FOUND；门禁 exit=0/FAIL=0 是结构性零，R137 5 FAIL 描述过期。仅设计判据，未改表、未升版、未预估回填。
'''
ADD_LOCK='''
## ABK · R17 第 422 轮（2026-12-06）· 0x47aa30 前提否证与 C11/C7 自然行判据

- 任务2388（Card A，HY4-free 请80/实际4轮，2.13min 无OVERTIME）：0x47aa30 内唯一 call 为 0x431b20，无 0x43ad00/0x47af10；写新表后无 [esi] 读，H1 部分否证、H2 内部闭合不支持、H3 保留。0x43adxx 三处为普通字段初始化，0x47af10 有两组 vptr 读+间接调用但无静态链接回。缺证据首选 0x431b20 函数体。
- 任务2389（Card B，HY4-free 请80/实际10轮，1.62min 无OVERTIME）：门禁 exit=0/FAIL=0 为结构性零；C11 十二 id 全有 R1 正文自然行（7 完整、5 产物级缺），C7 三分支自然数据行 NOT_FOUND；R137 5 FAIL 过期。只设计判据，未改表。
- 主会话 _r422/lead/recompute.py 61/61 PASS；看板先归档最早两段 R373/R374 再追加 R422；未改 EXE/门禁/FACT_INDEX，未启动 gamemd.exe、未整段 detail、无孤儿进程。
'''
ADD_BOARD='''## R422（2026-12-06）0x47aa30 前提否证与 C11/C7 自然行判据
- 任务2388(Card A HY4-free 请80/实际4轮，2.13min 无OVERTIME)：0x47aa30 唯一 call 0x431b20，写新表后无 [esi] 读；0x43adxx 普通字段初始化，0x47af10 两组 vptr 读+间接调用无静态链接回。H1 部分否证、H2 内部闭合不支持、H3 保留。
- 任务2389(Card B HY4-free 请80/实际10轮，1.62min 无OVERTIME)：门禁 exit=0/FAIL=0 结构性零；C11 十二 id 全有 R1 自然行（7 完整、5 产物级缺），C7 三分支 NOT_FOUND；R137 5 FAIL 过期。仅设计判据，未改表。
- 主会话 _r422/lead/recompute.py 61/61 PASS；看板归档 R373/R374 后追加；未改 EXE/门禁/FACT_INDEX，未启动 gamemd.exe、未整段 detail、无孤儿进程。
'''
sha=lambda b: hashlib.sha256(b).hexdigest()
cr=lambda b: b.count(b'\r')
rd=lambda p: p.read_bytes()
def backup(tag,data):
 h=sha(data)[:16]; p=BASE/('%s_%s_%s_x.bak'%(TS,tag,h)); i=0
 while p.exists():
  i+=1; p=BASE/('%s_%s_%s_x%d.bak'%(TS,tag,h,i))
 with p.open('xb') as f: f.write(data)
 assert rd(p)==data
 return p
if __name__=='__main__':
 old={}
 for p,s,c in SPEC:
  b=rd(p); assert sha(b)==s,(p,'sha',sha(b)); assert cr(b)==c,(p,'CR',cr(b)); old[p]=b
 board=old[P_BOARD].decode('utf-8').split('\n')
 assert board[0].startswith('## R373 ·') and board[6].startswith('## R374 ·') and board[13].startswith('## R375 ·')
 archived='\n'.join(board[:12])+'\n'
 kept='\n'.join(board[13:])
 assert kept.startswith('## R375 ·'),kept[:30]
 nb=kept.rstrip('\n')+'\n\n'+ADD_BOARD
 nbb=nb.encode('utf-8')
 assert cr(nbb)==0 and nbb.count(b'\n')<=300,nbb.count(b'\n')
 nab=old[P_ARCHIVE]+archived.encode('utf-8')
 assert cr(nab)==2952
 new={P_COMMON:old[P_COMMON]+ADD_COMMON.encode('utf-8'),
      P_LEDGER:old[P_LEDGER]+ADD_LEDGER.encode('utf-8'),
      P_LOCK:old[P_LOCK]+ADD_LOCK.encode('utf-8'),
      P_BOARD:nbb,
      P_ARCHIVE:nab}
 for p,b in new.items(): assert cr(b)==cr(old[p]),(p,'CR after')
 for a in (ADD_COMMON,ADD_LEDGER,ADD_LOCK,ADD_BOARD): assert chr(96) not in a,'backtick'
 assert '## 2.709' in new[P_COMMON].decode('utf-8')
 assert '## §1756' in new[P_LEDGER].decode('utf-8')
 assert '## ABK · R17 第 422 轮（2026-12-06）· ' in new[P_LOCK].decode('utf-8')
 assert '## R422（2026-12-06）' in new[P_BOARD].decode('utf-8')
 tags={P_COMMON:'R14',P_LEDGER:'LED',P_LOCK:'LOCK',P_BOARD:'BOARD',P_ARCHIVE:'ARCHIVE'}
 baks={p:backup(tags[p],old[p]) for p in old}
 for p,b in new.items(): p.write_bytes(b)
 for p,b in new.items():
  assert rd(p)==b,(p,'readback')
 for p in (P_COMMON,P_LEDGER,P_LOCK,P_ARCHIVE): assert rd(p).startswith(old[p]),(p,'append-only')
 for p,b in new.items(): print('OK',tags[p],'bak',baks[p].name,'CR',cr(b),'LF',b.count(b'\n'),'bytes',len(b),'sha16',sha(b)[:16])
 print('FOUR PIECES DONE, BOARD',nbb.count(b'\n'),'ARCHIVED_LINES',archived.count('\n'))
