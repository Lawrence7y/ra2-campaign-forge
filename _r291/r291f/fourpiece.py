import os, hashlib, datetime
from pathlib import Path
BASE = Path('R17_LEAD_BASELINE')
TS = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
def sha(b): return hashlib.sha256(b).hexdigest()[:16]
def write_once(path, cr, old_sha, section):
    p=Path(path); old=p.read_bytes()
    assert old.count(b'\r')==cr, (path,'CR',old.count(b'\r'))
    assert sha(old)==old_sha, (path,'SHA',sha(old),old_sha)
    bak=BASE/(p.name+f'.r291f_{TS}.bak')
    with open(bak,'xb') as f: f.write(old)
    assert b'\r' not in section.encode('utf-8')
    new=old+(section.encode('utf-8') if old.endswith(b'\n') else b'\n'+section.encode('utf-8'))
    assert new.count(b'\r')==cr
    with open(p,'wb') as f: f.write(new)
    got=p.read_bytes(); assert got==new and got.count(b'\r')==cr
    print('WROTE',path,'bak',bak.name,'old',old_sha,'new',sha(got),'bytes',len(old),'->',len(got),'CR',cr)
COMMON='''
## 2.375 · R291 六 Initializer 虚表 RTTI 归属闭合：0x5d79d0 的 slot+4 目标为六种游戏模式工厂（含 0x7ee27c 订正）

**A 开局问题与判据.** R291E 已确证 0x5d79d0 的 call dword ptr [edx+4] 有六个静态可达 slot+4 目标，但目标所属对象与函数语义未定。候选 H1：六虚表各属 MultiplayerGameMode 的一种 Initializer 派生类，slot+4 是同签名 Create 工厂；H2：分属无关类且语义不同。判据：六条虚表 [-1]→COL→COL+0xc→pTD→pTD+8 名链闭合且与 symbols.json 三重一致，六目标同构且构造函数安装对应游戏模式虚表，则 H1。

**B RTTI 归属.** PE 实测六链：0x7eeebc→COL 0x8071f8→pTD 0x830b40→Initializer<MultiplayerBattle>；0x7eeeb0→0x8071a8→0x830af8→Initializer<MultiplayerManBattle>；0x7eeea4→0x807158→0x830ab0→Initializer<MultiplayerSiege>；0x7eee98→0x807108→0x830a68→Initializer<UnholyAlliance>；0x7eee8c→0x8070b8→0x830a28→Initializer<FreeForAll>；0x7eee80→0x807248→0x830b88→Initializer<MPCooperative>。symbols.json 的 vtable_va/col_va/type_descriptor_va 与 PE 读值三条全命中，bases 均含 InitializerBase@MultiplayerGameMode。正控 0x7eed20 的 [-1]=0x806f28；反控 type_info 0x7f9594 首槽 0x7c8ab7 不混入。

**C slot+4 工厂.** 目标依次 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0，对应构造函数 0x5c0dd0/0x5c6150/0x5ca630/0x5cb3a0/0x5c5ce0/0x5c1470。六函数同构：push size（前五 0x40，末 0x344）、call 0x7c8e17、add esp,4、test、六参数压栈、mov ecx,eax、call 构造函数、ret 0x18；失败分支 xor eax,eax。六构造函数分别写 0x7ee184 MultiplayerBattle / 0x7ee50c MultiplayerManBattle / 0x7ee6fc MultiplayerSiege / 0x7ee814 UnholyAlliance / 0x7ee424 FreeForAll / 0x7ee27c MPCooperative（后者写入点 0x5c1540 位于同函数体），6/6 匹配。R291E 原「0x7eed20 是上游对象」不参与这六类。

**D 调用者簇与统计.** 六虚表常量操作数级引用各 1 次，地址 0x5d7d45/0x5d7d6c/0x5d7d98/0x5d7dc4/0x5d7df0/0x5d7e1c，分别在对 0x5d7590 的六个调用点 0x5d7d5a/0x5d7d86/0x5d7db2/0x5d7dde/0x5d7e0a/0x5d7e36 前 0x15 字节；R291E 表写的是 call 地址而非引用地址，本轮区分。全语料 ff5204 共 187 处；0x5d8110 不在六目标；pTD 操作数级 0 次是 vtable[-4] 隐式寻址不可见，不得推断运行时不用。

**E 裁决与边界.** H1 CONFIRMED（静态层面）。未取得：六参数精确 C++ 类型、运行时选择逻辑、typeid/dynamic_cast 比较点；单一运行目标留 win-main 动态采样。卡 1128 hy4flash-free/exec 12/80 轮、卡 1129 hy4flash-free/exec 15/80 轮，均无 OVERTIME；主会话独立脚本复算 37/37 加构造函数 6/6。证据 _r291/r291f/EVIDENCE_R291F.md（50 行/CR0/反引号0）。全程未开整段 detail，未启动 gamemd.exe，无孤儿进程。
'''
LEDGER='''
## §1428 · R291 六 Initializer 虚表 RTTI 归属与六种游戏模式工厂闭合

**A** 承 0x5d79d0 的六元 slot+4 目标集。判据：虚表 [-1]→COL→pTD→类型名链闭合且 symbols.json 三重一致，六目标同构且构造函数安装对应模式虚表，则六种 Initializer 工厂成立。命中。

**B** 六链：0x7eeebc→0x8071f8→0x830b40 Initializer<MultiplayerBattle>；0x7eeeb0→0x8071a8→0x830af8 Initializer<MultiplayerManBattle>；0x7eeea4→0x807158→0x830ab0 Initializer<MultiplayerSiege>；0x7eee98→0x807108→0x830a68 Initializer<UnholyAlliance>；0x7eee8c→0x8070b8→0x830a28 Initializer<FreeForAll>；0x7eee80→0x807248→0x830b88 Initializer<MPCooperative>。bases 均含 InitializerBase@MultiplayerGameMode。

**C** 六目标 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0 是同构 Create 工厂：push size（前五 0x40、末 0x344）、call 0x7c8e17、六参数压栈、mov ecx,eax、call 构造函数、ret 0x18。构造函数 0x5c0dd0/0x5c6150/0x5ca630/0x5cb3a0/0x5c5ce0/0x5c1470 分别安装 0x7ee184/0x7ee50c/0x7ee6fc/0x7ee814/0x7ee424/0x7ee27c 六个游戏模式对象虚表，6/6 匹配。

**D** 虚表常量引用地址 0x5d7d45/0x5d7d6c/0x5d7d98/0x5d7dc4/0x5d7df0/0x5d7e1c，在对应 call 0x5d7590 前 0x15 字节；ff5204 全语料 187 处；0x5d8110 反控排除；pTD 操作数 0 次不等于运行时不用。

**E** 卡 1128/1129 各 12/15 轮无 OVERTIME，主会话复算 37/37 + 6/6；证据 _r291/r291f/EVIDENCE_R291F.md。未取得：参数 C++ 类型、运行时选择、typeid/dynamic_cast 比较点。
'''
LOCK='''
**TO · R291 第 291 轮（2026-12-02）· 六 Initializer 虚表 RTTI 归属与六种游戏模式工厂闭合**

**A 问题与判据.** 承 0x5d79d0 六元 slot+4 目标集，问其对象归属与函数语义。H1：六种 MultiplayerGameMode Initializer 的同签名 Create 工厂；H2：无关类且语义不同。判据为 RTTI 链闭合、symbols.json 三重一致、六目标同构且构造函数安装对应模式虚表。命中 H1。

**B RTTI.** 0x7eeebc/0x7eeeb0/0x7eeea4/0x7eee98/0x7eee8c/0x7eee80 依次属 Initializer<MultiplayerBattle/ManBattle/Siege/UnholyAlliance/FreeForAll/MPCooperative>，pTD 0x830b40/0x830af8/0x830ab0/0x830a68/0x830a28/0x830b88。

**C 工厂.** 六目标 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0 同构 push size/new 0x7c8e17/六参/构造/ret 0x18；前五 size 0x40、末 0x344。构造函数 0x5c0dd0/0x5c6150/0x5ca630/0x5cb3a0/0x5c5ce0/0x5c1470 写各自游戏模式对象虚表 0x7ee184/0x7ee50c/0x7ee6fc/0x7ee814/0x7ee424/0x7ee27c，6/6。

**D 控制.** 虚表常量引用点 0x5d7d45..0x5d7e1c 在六个 call 0x5d7590 前 0x15；ff5204 共 187；0x5d8110 排除；pTD 操作数 0 次不等于运行时不用。证据 _r291/r291f/EVIDENCE_R291F.md。

**E 子代理.** 卡 1128/1129 hy4flash-free/exec 12/15 轮无 OVERTIME，主会话复算 37/37 + 6/6。

**F 未取得.** 参数 C++ 类型、运行时选择逻辑、typeid/dynamic_cast 比较点。
'''
BOARD='''
## R291（2026-12-02）· 六 Initializer 虚表 RTTI 归属与六种游戏模式工厂闭合
- 问题与判据：承 0x5d79d0 的六元目标集，H1 为六种 MultiplayerGameMode Initializer 的同签名 Create 工厂，H2 为无关类；判据为 RTTI 链闭合、symbols.json 三重一致、六目标同构且构造函数安装对应模式虚表。H1 命中。
- RTTI 链：0x7eeebc/0x7eeeb0/0x7eeea4/0x7eee98/0x7eee8c/0x7eee80 依次属 Initializer<MultiplayerBattle/ManBattle/Siege/UnholyAlliance/FreeForAll/MPCooperative>，pTD 0x830b40/0x830af8/0x830ab0/0x830a68/0x830a28/0x830b88。
- 工厂：六目标 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0 同构 push size/new 0x7c8e17/六参/构造/ret 0x18，前五 size 0x40、末 0x344；六构造函数分别安装 0x7ee184/0x7ee50c/0x7ee6fc/0x7ee814/0x7ee424/0x7ee27c 游戏模式对象虚表。
- 控制：虚表常量引用点 0x5d7d45..0x5d7e1c 在六个 call 0x5d7590 前 0x15；ff5204 全语料 187；0x5d8110 排除；pTD 操作数 0 次不等于运行时不用。
- 子代理：卡 1128/1129 hy4flash-free/exec 12/15 轮无 OVERTIME；主会话复算 37/37 + 6/6；证据 _r291/r291f/EVIDENCE_R291F.md；未开整段 detail，无孤儿进程。
- 未取得：六参数 C++ 类型、运行时选择逻辑、typeid/dynamic_cast 比较点。
'''
write_once('lead/next_re_20261117_r14/R14_COMMON.md',1081,'0ca1ec0ee68890c7',COMMON)
write_once('lead/GOAL_THREE_TARGETS_20261018.md',337,'525312117a2e85f2',LEDGER)
write_once('lead/LEAD_LOCK',137,'b63633898fc06790',LOCK)
write_once('lead/next_re_20261117_r14/STATUS_BOARD.md',0,'01edd1a40ddb2715',BOARD)
print('DONE four-piece')
