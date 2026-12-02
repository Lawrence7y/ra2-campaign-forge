import os, hashlib, datetime
from pathlib import Path

BASE = Path('R17_LEAD_BASELINE')
TS = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')

def sha(b): return hashlib.sha256(b).hexdigest()[:16]

def write_once(path, cr, old_sha, section, tail_check=None):
    p = Path(path)
    old = p.read_bytes()
    assert old.count(b'\r') == cr, (path, 'CR', old.count(b'\r'))
    assert sha(old) == old_sha, (path, 'SHA', sha(old))
    if tail_check: assert tail_check in old[-200:], (path, 'tail')
    bak = BASE / (p.name + f'.r291b_{TS}.bak')
    with open(bak, 'xb') as f: f.write(old)
    add = section.encode('utf-8')
    assert b'\r' not in add, (path, 'new section has CR')
    new = old + (add if old.endswith(b'\n') else b'\n' + add)
    assert new.count(b'\r') == cr, (path, 'CR after')
    with open(p, 'wb') as f: f.write(new)
    got = p.read_bytes()
    assert got == new and got.count(b'\r') == cr
    print('WROTE', path, 'bak', bak.name, 'old', old_sha, 'new', sha(got),
          'bytes', len(old), '->', len(got), 'CR', cr)

COMMON = '''
## 2.364 · R291 GameMode 整数闭环：0x6980cc ebp=ecx 使 [ebp+4] 为单例对象 +0x04；MultiplayerGameMode 容器 7 槽与 vtable[-1]=CHD 指针订正

**A 开局问题与判据.** 承接 R294「0xa8b238 是 LoadOptionsClass 单例对象、GameType=+0x00」，追问 `[MultiPlayer] GameMode=` 的整数落在哪个偏移、由谁消费。候选 E1：整数经 0x5d5f30 转为 MultiplayerGameMode* 存入单例 +0x04（+0x28 为元素字段）；E2：GameMode 仅作 INI 参数不入对象。判据：`push GameMode` 与 `push MultiPlayer` 后 INI 整数读结果若经 `mov [ebp+4],eax` 写入，且宿主满足 `ebp=ecx=this` 并属 this 方法集，同时消费端 RTTI 为 DynamicVectorClass<MultiplayerGameMode>，则 E1 成立。两条全命中。

**B 字面量闭包.** 0x83efd0 ASCII 精确等于 GameMode。全语料引用 6 处，全部 `68 d0 ef 83 00 push 0x83efd0`：0x697f31（宿主 0x697f10）/ 0x698413（宿主 0x6980c0）/ 0x698fa6（宿主 0x698f90）/ 0x6991b1（宿主 0x6990a0）/ 0x699822（宿主 0x6994f0）/ 0x69a62b（宿主 0x69a3b0）。反控 0x83efd1 / 0x83efcf 引用数均 0；0x43b09d 的 e8 3e fd 08 00 与 0x5ca3fd 的 e8 3e fd 0e 00 是 call 相对位移，操作数实为 0x4cade0 / 0x6ba140，已排除。（A 卡 #1092，13 PASS / 0 FAIL；主会话复算一致。）

**C GameMode → 单例 +0x04 指令链（objdump 真字节 0x698405..0x698443 复核）.** 0x6980cc `8b e9 mov ebp,ecx`，0x698413 `68 d0 ef 83 00 push 0x83efd0`，0x698418 `68 2c 64 82 00 push 0x82642c`，0x69840b `6a 01 push 1`（缺省值），0x698422 `e8 a9 f2 e8 ff call 0x5276d0`（INI 整数读），0x698427 `8b c8 mov ecx,eax`，0x698429 `e8 02 db f3 ff call 0x5d5f30`，0x69842e `85 c0 test eax,eax`，0x698430 `89 45 04 mov [ebp+4],eax`，失败分支 0x698435 `call 0x5d5e10` → 0x69843a `89 45 04 mov [ebp+4],eax`。ebp=ecx=this=0xa8b238 单例基址，故 `[ebp+4]` 是对象 +0x04；0x6980c0 经 R294 的 219 个 `mov ecx,0xa8b238` 站点邻域 call 证明确属 27 个 this 方法之一。+0x04 不在 R294 字段并集 {0,0x15c,0x160,0x174,0x178,0x688,0x2840,0x284c,0x292c,0x3074,0x30d8}，是新增偏移。A 卡报告曾把 `[ebp+4]` 表述为「栈上临时」，与 `ebp=ecx` 矛盾，主会话订正为对象 +0x04。

**D 消费端 RTTI/虚表与槽数订正.** vtable 0x7eed20 的 -1 槽 0x7eed1c = 0x806f28，此即 CHD 指针（不是 COL）；真 CHD 在 0x806f18 = [0,0,2,0x806f08]，BCA 0x806f08 两项指向 0x806ef0（pType 0x8307f0，name `.?AV?$DynamicVectorClass@PAVMultiplayerGameMode@@@@`）和 0x806ed8（pType 0x8307b8，name `.?AV?$VectorClass@PAVMultiplayerGameMode@@@@`）。真 COL 在 0x806f28 = [0,0,0,0x8307f0,0x806f18]。此前若按「vtable[-1] 即 COL」将该读法当模板名属口径错误，本轮钉死：本表 vtable[-1] 保存 CHD 指针，COL 需从 CHD 或邻近 -4=0 区域定位。虚表 0x7eed20 起 7 槽 [0x5d8900,0x5d8550,0x5d8730,0x5d8110,0x5d87e0,0x5d8140,0x5d8160]；紧随 0x806f58 是下一张表 COL（非代码），故槽数恰 7；反控 0x7ee390 属 `.?AV?$VectorClass@PAUNodeNameType@@@@`，与 MGM 不同族。0x7eed20 作为 4 字节立即数引用 13 处（0x5d5f3d 等）。B 卡 #1093（14 PASS / 0 FAIL）主会话复算一致。

**E 元素字段 +0x28 与静态边界.** 0x5d5f30 以 0x7eed20 为表、ecx 为 GameMode 整数，在其 0x5d5fe6 `cmp [eax+0x28],ecx` 处匹配元素字段；0x697f10 的 0x697f24 `call 0x5d5e10` → 0x697f29 `mov eax,[eax+0x28]` → 0x697f30/0x697f31 `push eax / push 0x83efd0` 把同一字段写回 GameMode INI 键。故 +0x28 是 game-mode 数值字段的读侧成立。调用者闭合：0x5d5f30 直接调用者 16、0x5d5e10 15（主会话复算）。但两卡一致确认**静态语料未见 INI 读值直接写元素 +0x28 的桥**（写站点/初始化不足），MultiplayerGameMode 元素 +0x28 的写入链未取得，转下轮/动态，不强行定名。

**F 复算与反控.** A 13/0 + B 14/0 + R295 m16 36/0 复算 + 主会话 objdump 三窗口（0x698405..0x698443、0x5d5f30..0x5d5f60、0x7eed18..0x7eed68，合计 190 字节）。gamemd.exe sha256 73201cc0…f67476、insn.tsv 1392706 行 sha256 3677ef4c…3555bd6e。全程只读 insn.tsv 与小字节窗口，未开 detail、无孤儿进程。

**G 子代理.** #1092 hy4flash-free/exec R291-A-GAMEMODE-LIT（80 轮上限，A_REPORT.md 13/0；主会话订正 `[ebp+4]` 表述）；#1093 hy4flash-free/exec R291-B-MGM-VTABLE（80 轮上限，B_REPORT.md 14/0；发现 vtable[-1]=CHD 指针订正）；#1094 deepseek-v4.1-flash/audit R291-C-AUDIT（50 轮上限，回收中；结论一律以主会话复算为准）。

**H 未取得.** ① MultiplayerGameMode 元素 +0x28 初始化/写入站点；② 另 5 处 GameMode 字面量宿主的逐一定名；③ 0x5d5f30 / 0x5d5e10 的 31 个调用者所属子系统名。
'''

LEDGER = '''
## §1417 · R291 GameMode 整数经 0x5d5f30 落入单例 +0x04（ebp=ecx 订正）＋ MGM 容器 7 槽与 vtable[-1]=CHD 指针订正

**A** 承接 R294 单例对象。判据：GameMode 字面量 0x83efd0 后 INI 读值若经 `mov [ebp+4],eax` 写入且 `ebp=ecx=this`，同时消费端 RTTI 为 DynamicVectorClass<MultiplayerGameMode>，则整数落单例 +0x04 成立。两条命中。

**B** 字面量闭包 6 处全为 push：0x697f31 / 0x698413 / 0x698fa6 / 0x6991b1 / 0x699822 / 0x69a62b；反控 0x83efd1 / 0x83efcf = 0（A 卡 #1092，13/0）。

**C** 0x6980cc `mov ebp,ecx`；0x698413/0x698418 push GameMode/MultiPlayer；0x698422 call 0x5276d0 读整数；0x698429 call 0x5d5f30 转 MultiplayerGameMode*；0x698430/0x69843a `mov [ebp+4],eax` 落单例 +0x04（新偏移，不在 R294 并集）。A 卡「栈上临时」表述被主会话用 objdump 真字节订正。

**D** vtable 0x7eed20 的 -1 槽 0x7eed1c = CHD 指针 0x806f28（非 COL）；真 CHD 0x806f18 = [0,0,2,0x806f08]，BCA 两项为 DynamicVectorClass<MultiplayerGameMode> 与 VectorClass<MultiplayerGameMode>；真 COL 0x806f28 = [0,0,0,0x8307f0,0x806f18]。虚表 7 槽 [0x5d8900,0x5d8550,0x5d8730,0x5d8110,0x5d87e0,0x5d8140,0x5d8160]，紧随 0x806f58 为下一张表 COL；反控 0x7ee390 = VectorClass<PAUNodeNameType>（B 卡 #1093，14/0）。

**E** 0x5d5f30 的 cmp [eax+0x28],ecx 与 0x697f10 的 call 0x5d5e10 → mov eax,[eax+0x28] → push 0x83efd0 证明 +0x28 是 game-mode 数值字段读侧；调用者 16/15。INI 读值到 +0x28 的静态写桥不足，不强行定名。

**F** 复算：A 13/0 + B 14/0 + R295 m16 36/0，objdump 三窗口 190 字节；三闸门收口前 exit 0。未取得：+0x28 写站点、另 5 处字面量宿主定名、31 个调用者子系统名。
'''

LOCK = '''
**TT · R291 第 291 轮（2026-12-02）· GameMode 整数落入单例 +0x04（ebp=ecx 订正）＋ MGM 容器 7 槽与 RTTI vtable[-1]=CHD 订正**

**A 问题与判据.** 承接 R294「0xa8b238 单例 +0x00 GameType」，追问 [MultiPlayer] GameMode 整数落点与消费者。E1 经 0x5d5f30 转 MultiplayerGameMode* 存单例 +0x04；E2 仅作 INI 参数。判据：GameMode/MultiPlayer 字面量后的 INI 整数读若经 mov [ebp+4],eax 写入，且 ebp=ecx=this 且宿主属 this 方法集，消费端 RTTI 为 DynamicVectorClass<MultiplayerGameMode>，则 E1 成立。两条命中。

**B 闭包.** push 0x83efd0 共 6 处：0x697f31 / 0x698413 / 0x698fa6 / 0x6991b1 / 0x699822 / 0x69a62b；0x83efd1 / 0x83efcf 引用 0。call 位移 0x43b09d / 0x5ca3fd 已排除。13201 字面量闭包与 A 卡 13/0 一致。

**C 落点.** 0x6980cc mov ebp,ecx；0x698413/0x698418 push GameMode/MultiPlayer；0x69840b push 1 缺省；0x698422 call 0x5276d0；0x698427 mov ecx,eax；0x698429 call 0x5d5f30；0x698430/0x69843a mov [ebp+4],eax。ebp=this=0xa8b238 ⇒ +0x04。A 卡报告称栈上临时为表述错误，主会话 objdump 真字节订正。0x6980c0 属 R294 的 27 个 this 方法。+0x04 不在 R294 并集，是新偏移。

**D RTTI/槽数.** 0x7eed1c = 0x806f28 = CHD 指针（非 COL，订正通用写法）；真 CHD 0x806f18 = [0,0,2,0x806f08]；BCA 两项 0x806ef0 / 0x806ed8，pType 0x8307f0 / 0x8307b8，名为 DynamicVectorClass<MultiplayerGameMode> / VectorClass<MultiplayerGameMode>；真 COL 0x806f28 = [0,0,0,0x8307f0,0x806f18]。虚表 0x7eed20 起 7 槽 [0x5d8900,0x5d8550,0x5d8730,0x5d8110,0x5d87e0,0x5d8140,0x5d8160]，第 8 项 0x806f58 是下一张表 COL（非代码）；反控 0x7ee390 = VectorClass<PAUNodeNameType>（B 卡 14/0）。

**E 字段与边界.** 0x5d5f30 的 cmp [eax+0x28],ecx 与 0x697f10 的 call 0x5d5e10 → mov eax,[eax+0x28] → push 0x83efd0 证 +0x28 为 game-mode 读侧字段；调用者 16 / 15。INI 到 +0x28 的静态写桥不足，未取得。

**F 子代理.** #1092 hy4flash-free/exec（A_REPORT.md 13/0）、#1093 hy4flash-free/exec（B_REPORT.md 14/0）、#1094 deepseek-v4.1-flash/audit（回收中）。主会话复算 A+B 全部核心数字并订正两处表述。证据 _r291/EVIDENCE_R291B.md。

**G 未取得.** ① +0x28 写站点；② 另 5 处 GameMode 字面量宿主定名；③ 31 个调用者所属子系统名。
'''

BOARD = '''
## R291（2026-12-02）· GameMode 整数闭环：单例 +0x04 与 MGM 容器 7 槽／RTTI 订正
- 问题与判据：承接 R294 单例 GameType=+0x00，追问 [MultiPlayer] GameMode 落点。E1 落对象 +0x04 且由 DynamicVectorClass<MultiplayerGameMode> 消费 vs E2 仅 INI 参数；判据为 push 0x83efd0/0x82642c 后整数读写入 [ebp+4] 且 ebp=ecx=this。两条命中 E1。
- 字面量闭包：0x83efd0 引用 6 处全 push（0x697f31 / 0x698413 / 0x698fa6 / 0x6991b1 / 0x699822 / 0x69a62b）；反控 0x83efd1 / 0x83efcf = 0；call 相对位移 0x43b09d / 0x5ca3fd 排除。
- 落点链：0x6980cc mov ebp,ecx；0x698413/0x698418 压 GameMode/MultiPlayer；0x69840b push 1 缺省；0x698422 call 0x5276d0；0x698429 call 0x5d5f30；0x698430/0x69843a mov [ebp+4],eax = 单例 +0x04（新偏移）。A 卡「栈上临时」表述由主会话 objdump 真字节订正。
- RTTI 订正：vtable 0x7eed20 的 -1 槽 0x7eed1c = 0x806f28 是 CHD 指针（非 COL）；真 CHD 0x806f18 = [0,0,2,0x806f08]，BCA 两项为 DynamicVectorClass<MultiplayerGameMode> / VectorClass<MultiplayerGameMode>；真 COL 0x806f28 = [0,0,0,0x8307f0,0x806f18]。
- 虚表 7 槽 [0x5d8900,0x5d8550,0x5d8730,0x5d8110,0x5d87e0,0x5d8140,0x5d8160]；0x806f58 是下一张表 COL；反控 0x7ee390 = VectorClass<PAUNodeNameType>。0x5d5f30 调用者 16 / 0x5d5e10 调用者 15。
- 字段 +0x28 读侧闭合（cmp [eax+0x28],ecx；0x697f10 回写 GameMode INI），但静态 INI→+0x28 写桥不足，明确记为未取得。
- 子代理：#1092 hy4flash-free/exec R291-A-GAMEMODE-LIT（A_REPORT.md 13/0）、#1093 hy4flash-free/exec R291-B-MGM-VTABLE（B_REPORT.md 14/0）、#1094 deepseek-v4.1-flash/audit R291-C-AUDIT（回收中，结论以主会话复算为准）。
- 证据 _r291/EVIDENCE_R291B.md；objdump 三窗口合计 190 字节；未开 detail、无孤儿进程；三闸门收口前 exit 0。
'''

write_once('lead/next_re_20261117_r14/R14_COMMON.md', 1081, '91b57cb0867fb6e1', COMMON)
write_once('lead/GOAL_THREE_TARGETS_20261018.md', 337, '39f43c3ec9b8ac7b', LEDGER)
write_once('lead/LEAD_LOCK', 137, 'a16417f6aeea004e', LOCK)
write_once('lead/next_re_20261117_r14/STATUS_BOARD.md', 0, 'a611be06fe132b72', BOARD)
print('DONE four-piece')
