#!/usr/bin/env python3
"""R421 guarded four-piece writer with wx backups and sha/CR assertions."""
from pathlib import Path
import hashlib

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
R14=ROOT/'lead/next_re_20261117_r14'
BASE=ROOT/'R17_LEAD_BASELINE'
TS='20261206R421'
P_COMMON=R14/'R14_COMMON.md'
P_LEDGER=ROOT/'lead/GOAL_THREE_TARGETS_20261018.md'
P_LOCK=ROOT/'lead/LEAD_LOCK'
P_BOARD=R14/'STATUS_BOARD.md'
P_ARCHIVE=R14/'BOARD_ARCHIVE.md'

SPEC=[
 (P_COMMON,'6a8e0a3d1bcae7986f0a37c4a263418a82961d86baa94c22a64e94e1fba75538',1081),
 (P_LEDGER,'c98e9707429e5072c41ca457d3199335876a5637612beb8cf4fdabaaf28c5fd5',337),
 (P_LOCK,'780992d50f950686013df1f7227ccf2e45c5d015c4b989937ac85f0420462447',137),
 (P_BOARD,'cab9d72c6420437c57f5c1c3bbb9f3af6722721d37ad2ddbafae723e910a97eb',0),
 (P_ARCHIVE,'55386b4f1c33fa6720fc27f7bc2ad4027ae6f5fe90200a9cbed337987c6abb93',2952),
]
ADD_COMMON='''
## 2.708（2026-12-06 R421）0x47aa30 上层返回值生命周期与门禁业务现态
- 任务2385（Card A，HY4-free 请80/实际17轮，5.62min 无OVERTIME）：13 个直接 E8 调用点在最近 ret 之前的启发式窗口内，call 前写 0x7e16b0/0x7e1668 均为 0；call 后 0x47aa30 返回的 eax 在紧随 call 0x43ad00/0x47af10 覆写前严格使用 13/13 为 0。0x473ec6/0x473f7f 的间接 call this 来自栈槽常量，0x769616 的 eax 来自 [ebp]，均非本返回值。旧表 c706 写 6 处、新表 c706 写 7 处与 R420 一致，错锚 0x7e16b1/0x7e1669/随机 0x7e1000 命中 0。H1 不支持，H2 未闭合，H3（入口边界启发式）保留。
- 任务2386（Card B，HY4-free 请80/实际12轮，2.57min 无OVERTIME）：门禁 exit=0/FAIL=0，C16d OK、695 节/694 钉/0 未钉、C19/C20 ok。C7 三死分支 exists/bytes=/none 仍 0 行（NOT_FOUND，非冻结摘帽）；C11 十二 landable id 全 claims-none/never-FAIL，ok=0/fail=0/frozen=12/claims-none=19，R137 5 FAIL 描述过期；C20 realpath/inode/sha/bytes/dir 一致，指针仍 V657。
- 主会话 _r421/lead/recompute.py 68/68 PASS：EXE、13 调用点、6+7 写点、正反控、门禁输出与指针哈希均独立复算一致；四件套仅追加记录，未改 EXE/门禁/FACT_INDEX，未启动 gamemd.exe、未整段 detail、无孤儿进程。
'''
ADD_LEDGER='''
## §1755（2026-12-06 R421）0x47aa30 eax 生命周期收窄与 C7/C11/C20 现态
- 13 个调用点的严格数据流显示 0x47aa30 返回值 eax 在首次后续 call 前 13/13 未使用，调用窗口内 call 前旧表写 13/13 为 0；旧→新覆盖成立但返回对象传播未闭合，H1 不支持、H2 未闭合、H3 保留。
- 门禁现态 exit=0/FAIL=0；C7 三死分支无自然真实行，C11 十二 landable id 全永不 FAIL，R137 5 FAIL 描述过期；C20 指针 realpath/inode/sha/bytes/dir 一致指向 V657。
'''
ADD_LOCK='''
## ABJ · R17 第 421 轮（2026-12-06）· 0x47aa30 返回值未传播与门禁业务现态

- 任务2385（Card A，HY4-free 请80/实际17轮，5.62min 无OVERTIME）：13 个直接调用点中 call 前旧表写 0、新表写 0；call 后 eax 在首次后续 call 前严格使用 0/13。间接 call 的 this 均来自其他源，H1 不支持、H2 未闭合、H3 保留。
- 任务2386（Card B，HY4-free 请80/实际12轮，2.57min 无OVERTIME）：门禁 exit=0/FAIL=0；C7 三死分支 NOT_FOUND，C11 十二 id claims-none/never-FAIL，R137 5 FAIL 过期；C20 指针 realpath/inode/sha/bytes/dir 一致指 V657。
- 主会话 _r421/lead/recompute.py 68/68 PASS；未改 EXE/门禁/FACT_INDEX，未启动 gamemd.exe、未整段 detail、无孤儿进程。四件套按 wx 备份+sha/CR 断言一次性写入。
'''
ADD_BOARD='''## R421（2026-12-06）0x47aa30 返回值未传播与门禁业务现态
- 任务2385(Card A HY4-free 请80/实际17轮，5.62min 无OVERTIME)：13 调用点 call 前旧/新表写 0/0，call 后 eax 严格使用 0/13；间接 call this 非返回值。H1 不支持、H2 未闭合、H3 保留。
- 任务2386(Card B HY4-free 请80/实际12轮，2.57min 无OVERTIME)：门禁 exit=0/FAIL=0；C7 三死分支 0 行，C11 ok=0/fail=0/frozen=12/claims-none=19，R137 5 FAIL 过期；C20 指针一致 V657。
- 主会话 _r421/lead/recompute.py 68/68 PASS；四件套 wx 备份+sha/CR 断言一次性写入；未改 EXE/门禁/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。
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
  b=rd(p); assert sha(b)==s,(p,'sha'); assert cr(b)==c,(p,'CR'); old[p]=b
 assert old[P_BOARD].count(b'\r')==0
 assert old[P_BOARD].count(b'\n')==258
 nb=old[P_BOARD].decode('utf-8').rstrip('\n')+'\n\n'+ADD_BOARD
 nbb=nb.encode('utf-8')
 assert cr(nbb)==0 and nbb.count(b'\n')==263 and nbb.count(b'\n')<=300
 new={P_COMMON:old[P_COMMON]+ADD_COMMON.encode('utf-8'),
      P_LEDGER:old[P_LEDGER]+ADD_LEDGER.encode('utf-8'),
      P_LOCK:old[P_LOCK]+ADD_LOCK.encode('utf-8'),
      P_BOARD:nbb,
      P_ARCHIVE:old[P_ARCHIVE]}
 for p,b in new.items(): assert cr(b)==cr(old[p]),(p,'CR after')
 for a in (ADD_COMMON,ADD_LEDGER,ADD_LOCK,ADD_BOARD): assert chr(96) not in a,'backtick'
 assert '## 2.708' in new[P_COMMON].decode('utf-8')
 assert '## §1755' in new[P_LEDGER].decode('utf-8')
 assert '## ABJ · R17 第 421 轮（2026-12-06）· ' in new[P_LOCK].decode('utf-8')
 assert '## R421（2026-12-06）' in new[P_BOARD].decode('utf-8')
 tags={P_COMMON:'R14',P_LEDGER:'LED',P_LOCK:'LOCK',P_BOARD:'BOARD',P_ARCHIVE:'ARCHIVE'}
 baks={p:backup(tags[p],old[p]) for p in old}
 for p,b in new.items(): p.write_bytes(b)
 for p,b in new.items():
  assert rd(p)==b,(p,'readback')
  if p!=P_BOARD: assert rd(p).startswith(old[p]),(p,'append-only')
 for p,b in new.items(): print('OK',tags[p],'bak',baks[p].name,'CR',cr(b),'LF',b.count(b'\n'),'bytes',len(b),'sha16',sha(b)[:16])
 print('FOUR PIECES DONE, BOARD',nbb.count(b'\n'))
