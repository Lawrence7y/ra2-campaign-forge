# -*- coding: utf-8 -*-
"""R209-s15 落盘二：把「审计未达」修订为「审计到达 + 3 条可采纳结论 + 3 条主会话复算更正」
审计 #661 最终在轮内产出 _r209/audit_s15.txt（409 行）：12 条 A1..A12，TRUE 10 / PARTIAL 2。
采纳并复算（m156，22 断言 21 PASS）：
 - A1 PARTIAL 成立：reb_sqrt 的两条 jmp 都是**向前**跳（0x4caf56→0x4cafab、0x4cafe6→0x4cb03b），
   真回边是 1 条 jne 0x4cb050→0x4caf2f。体量 92/314 不变。⇒ 本轮「内部回边」用词错误（E23）。
 - A2 PARTIAL 成立：「唯一槽函数 6692 在三种终止口径下恒同」作废：stop 型 14299 / skip 型 14571 不同；
   6692 只在 stop 型下成立。⇒（E24）。
 - A22 复算不合：审计报「.rdata 内 >=2 连续 text 指针串 1438 条、其中 1214 条前驱为 COL」，
   主会话按同一定义复算得 **1061 / 1015**（差异因串边界合并规则不同），该条**不采信**。
新采纳证据（主会话已逐条复算 PASS）：
 - 73 B 家族 392 个函数 **392/392** 体内 `call 0x7c8b3d`，该函数 4 条薄封装（push [esp+4]; call 0x7c93e8; pop ecx; ret）。
 - 0x7e9b40 = GUID {820F501C-4F39-11D2-9B70-00104B972FE8}（`0x4142b1 mov edi,0x7e9b40` + `repe cmpsd ecx=4` 比较 riid）。
 - 调 0x7cbed3 的 rel32 站点共 **4** 个：0x7cbdc4、0x7cbdd3、0x7cbe8b、0x7cbe9c（后两个在另一函数 0x7cbe1c 内）。
 - 调 0x7cbdaf 的 rel32 站点仅 **1** 个：0x7cd8b4。
 - .data 0x86f064..0x86f86c 共 **514 项**等距（641/642 B）单调递增指针表，目标全在 .text，含 **0x4caf64**（sqrt 体内偏移 68 B）、
   不含任何重建器入口；该表无立即数 xref ⇒ 语义 not_determined。
"""
import os,time
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/lead/next_re_20261117_r14/R17_LEAD_BASELINE'
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
R14=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
GOAL=ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md'
LOCK=ROOT+'/lead/LEAD_LOCK'
BOARD=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'

R14_OLD='另 **25 个**非 ASCII（来源未定，不臆断为函数指针）；'
R14_NEW='另 **25 个**非 ASCII（来源未定，不臆断为函数指针）；'
R14_OLD2='跨家族审计 **#661**（deepseek / 上限 50 回合 / budget 50 分）派发后**未在轮内产出 `_r209/audit_s15.txt`**，本轮**无审计结论可采信**，全部结论由主会话脚本独立复算（如实记录）。'
R14_NEW2='跨家族审计 **#661**（deepseek / 上限 50 回合 / budget 50 分）在轮内产出 `_r209/audit_s15.txt`（409 行）：**12 条 TRUE 10 / PARTIAL 2**。采纳并复算 **3 条**（见 §2.252 第 9b 条新增段）：A1 指正「reb_sqrt 两条 jmp 均为**向前**跳、真回边是 `jne 0x4cb050→0x4caf2f`」（体量 92/314 不变）；A2 指正「6692 并非三口径恒同」；审计报的「`.rdata` 内 >=2 连续 text 指针串 1438/1214」主会话复算为 **1061/1015**、**不采信**。另采纳审计 4 条新证据（均经 `m156` 逐条复算 PASS）：① 73 B 家族 **392/392** 体内 `call 0x7c8b3d`（该函数 4 条薄封装 `push [esp+4]; call 0x7c93e8; pop ecx; ret`）；② `0x7e9b40` = GUID `{820F501C-4F39-11D2-9B70-00104B972FE8}`（`0x4142b1` 载入后 `repe cmpsd ecx=4` 比较 riid）；③ 调 `0x7cbed3` 的 rel32 站点共 **4** 个（`0x7cbdc4`/`0x7cbdd3`/`0x7cbe8b`/`0x7cbe9c`，后两个在 `0x7cbe1c` 内）、调 `0x7cbdaf` 的仅 **1** 个（`0x7cd8b4`）；④ `.data 0x86f064..0x86f86c` 共 **514 项**等距（641/642 B）单调递增指针表、目标全在 `.text`、含 `0x4caf64`（sqrt 体内 +68 B）、不含任何重建器入口，该表无立即数 xref ⇒ 语义 `not_determined`。'
R14_ADD='''
**9b. 跨家族审计 #661 修正本轮用词与口径 2 条.** **E23（A1）**：reb_sqrt 体内两条 `jmp` 目标地址均 **大于** 站点地址（`0x4caf56→0x4cafab`、`0x4cafe6→0x4cb03b`），是**向前**跳而非「回边」；体内唯一向后分支是 `jne 0x4cb050 → 0x4caf2f`（1 条），这才是循环回边。体量 92 条 / 314 B 不变。**E24（A2）**：本轮「唯一槽函数 6692 在三种终止口径下恒同」**作废**；实测 stop 型（遇 COL / 非 `.text` 非 0 即止、0 计空槽）得槽总数 **14299** 与唯一槽函数 **6692**，skip 型（非 `.text` 非 0 只跳过不终止）得 **14571** ⇒ 只有 stop 型成立。不采信 1 条：审计报「`.rdata` 内 >=2 连续 text 指针串 1438 条 / 其中 1214 条前驱为 COL」，主会话用同一定义复算得 **1061 / 1015**，串边界合并规则不同，**不采信**。
'''
GOAL_OLD='（审计说明：跨家族审计 #661 未在轮内产出结果文件，本轮无审计结论可采信，全部结论由主会话脚本独立复算。）'
GOAL_NEW='（跨家族审计 #661 轮内到达，12 条 TRUE 10 / PARTIAL 2；据此订正 2 条：reb_sqrt 两条 jmp 是向前跳、真回边为 jne 0x4cb050→0x4caf2f；「6692 三口径恒同」作废，stop 型 14299 / skip 型 14571。审计报的 1438/1214 复算为 1061/1015，不采信。另采纳 4 条经复算的新证据：73 B 家族 392/392 call 0x7c8b3d、0x7e9b40 = GUID {820F501C-...}、0x7cbed3 站点 4 个 / 0x7cbdaf 站点 1 个、.data 0x86f064 起 514 项等距指针表含 0x4caf64。）'
LOCK_OLD='**QZU9b. 跨家族审计未达.** 审计 **#661**（deepseek / 上限 50 回合 / 预算 50 分）派发后未在轮内产出 `_r209/audit_s15.txt`，本轮**无审计结论可采信**，全部结论由主会话脚本独立复算（如实记录）。'
LOCK_NEW='''**QZU9b. 跨家族审计 #661 到达（12 条 TRUE 10 / PARTIAL 2）+ 主会话复算.** 采纳 2 条订正：**E23** reb_sqrt 两条 `jmp` 均**向前**（`0x4caf56→0x4cafab`、`0x4cafe6→0x4cb03b`），真回边是 `jne 0x4cb050→0x4caf2f`；**E24**「6692 三口径恒同」作废（stop 14299 / skip 14571）。不采信 1 条：审计「>=2 连续 text 指针串 1438/1214」复算为 **1061/1015**。另采纳 4 条新证据：73 B 家族 **392/392** `call 0x7c8b3d`（4 条薄封装）；`0x7e9b40` = GUID `{820F501C-4F39-11D2-9B70-00104B972FE8}`；调 `0x7cbed3` 站点 **4**（`0x7cbdc4`/`0x7cbdd3`/`0x7cbe8b`/`0x7cbe9c`）、调 `0x7cbdaf` 站点 **1**（`0x7cd8b4`）；`.data 0x86f064` 起 **514 项**等距指针表含 `0x4caf64`、无 xref ⇒ `not_determined`。'''
BOARD_OLD='**跨家族审计.** **#661**（deepseek / 上限 50 回合 / 预算 50 分）派发后**未在轮内产出 `_r209/audit_s15.txt`**，本轮**无审计结论可采信**，全部结论由主会话脚本独立复算（如实记录）。'
BOARD_NEW='**跨家族审计 #661（轮内到达，12 条 TRUE 10 / PARTIAL 2）.** 采纳并复算 **2 条订正**：**E23** reb_sqrt 两条 `jmp` 均**向前**（`0x4caf56→0x4cafab`、`0x4cafe6→0x4cb03b`），真回边是 `jne 0x4cb050→0x4caf2f`（体量 92/314 不变）；**E24**「唯一槽函数 6692 在三种终止口径下恒同」**作废**（stop 型槽总数 14299、skip 型 14571）。**不采信 1 条**：审计「`.rdata` 内 >=2 连续 text 指针串 1438 / 其中 1214 前驱为 COL」，主会话同定义复算得 **1061 / 1015**。**另采纳 4 条新证据**（`m156` 22 断言 21 PASS 逐条复算）：① 73 B 家族 **392/392** 体内 `call 0x7c8b3d`（该函数 4 条薄封装）；② `0x7e9b40` = GUID `{820F501C-4F39-11D2-9B70-00104B972FE8}`（`repe cmpsd ecx=4` 比较 riid）；③ 调 `0x7cbed3` 的 rel32 站点 **4** 个（`0x7cbdc4`/`0x7cbdd3`/`0x7cbe8b`/`0x7cbe9c`）、调 `0x7cbdaf` 仅 **1** 个（`0x7cd8b4`）；④ `.data 0x86f064..0x86f86c` **514 项**等距（641/642 B）单调递增指针表、目标全在 `.text`、含 `0x4caf64`、不含重建器入口、无立即数 xref ⇒ 语义 `not_determined`。'
JOBS=[(R14,1081,R14_OLD2,R14_NEW2,'R14aud'),(R14,1081,'**12. 未取得.** ① 1214 张表的**槽总数**已定稿',R14_ADD+'\n**12. 未取得.** ① 1214 张表的**槽总数**已定稿','R14add'),
      (GOAL,337,GOAL_OLD,GOAL_NEW,'GOAL'),
      (LOCK,137,LOCK_OLD,LOCK_NEW,'LOCK'),
      (BOARD,0,BOARD_OLD,BOARD_NEW,'BOARD')]
for p,cr,old,new,tag in JOBS:
    b=open(p,'rb').read()
    ck('PRE %s CR==%d'%(tag,cr),b.count(b'\r')==cr,'cr=%d'%b.count(b'\r'))
    s=b.decode('utf-8')
    ck('FIND %s 唯一命中'%tag,s.count(old)==1,'n=%d'%s.count(old))
    if s.count(old)!=1: continue
    dst=BASE+'/SUPERSEDED.%s_%s.bak'%(tag,time.strftime('%H%M%S%f'))
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644); os.write(fd,b); os.close(fd)
    ck('BK %s 独占备份'%tag,os.path.exists(dst))
    nb=s.replace(old,new,1).encode('utf-8')
    ck('POST %s CR 保持 %d'%(tag,cr),nb.count(b'\r')==cr,'cr=%d'%nb.count(b'\r'))
    open(p,'wb').write(nb)
    rb=open(p,'rb').read()
    key=new.strip()[:40]
    ck('READ %s 新文本入'%tag,key.encode('utf-8') in rb,key)
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG: print(l)
print('sizes:',{os.path.basename(x):os.path.getsize(x) for x,_ in [(R14,0),(GOAL,0),(LOCK,0),(BOARD,0)]})
