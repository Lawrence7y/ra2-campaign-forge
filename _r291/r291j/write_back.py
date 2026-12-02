import os, hashlib, datetime
from pathlib import Path
BASE = Path('R17_LEAD_BASELINE')
TS = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
def sha(b): return hashlib.sha256(b).hexdigest()[:16]
def write_once(path, cr, old_sha, section):
    p = Path(path)
    old = p.read_bytes()
    assert old.count(b'\r') == cr, (path, 'CR', old.count(b'\r'))
    assert sha(old) == old_sha, (path, 'SHA', sha(old))
    bak = BASE / (p.name + '.r291j_' + TS + '.bak')
    with open(bak, 'xb') as f: f.write(old)
    add = section.encode('utf-8')
    assert b'\r' not in add, (path, 'new section has CR')
    new = old + (add if old.endswith(b'\n') else b'\n' + add)
    assert new.count(b'\r') == cr, (path, 'CR after')
    with open(p, 'wb') as f: f.write(new)
    got = p.read_bytes()
    assert got == new and got.count(b'\r') == cr
    print('WROTE', path, 'bak', bak.name, 'old', old_sha, 'new', sha(got),
          'bytes', len(old), '->', len(got), 'CR', cr, 'LF', got.count(b'\n'))
COMMON = '''
## 2.379（R291J · 第 291 轮第四次静态本体推进）

承 R291I 留下的两处 0x7ee5f4 虚表安装点，本轮闭合 Megawealth 构造/析构三件套并订正两处窗口越界归因。开局问题：0x5c9420/0x5c9443 是否与构造 0x5c93e0 构成三件套。判据：若 0x5c9443 位于含 call 0x5d5d20 + delete 标志 + ret 4 的函数体、0x5c9420 为写虚表后 jmp 0x5d5d20 的 dtor 形 stub、slot0=0x5c9440，则 H1 成立。字节层全中：0x5c9403 call 0x5d5b60 后 0x5c9408 装虚表、0x5c9411 ret 0x18；0x5c9420 mov [ecx],0x7ee5f4 后 0x5c9426 jmp 0x5d5d20（相对位移 0xc8f5 实算）；0x5c9440 push esi 入口、0x5c9443 装虚表、0x5c9449 call 0x5d5d20、0x5c944e test [esp+8],1、0x5c9456 call 0x7c8b3d operator delete、0x5c9461 c2 04 00 ret 4，函数体恰 12 条指令。slot0=0x5c9440 与 JSON vfuncs[0] 逐字一致，三路直接 call 全 0（排除虚表槽自身），故 R291I 的 slot0 无直接调用得到解释。0x5d5d20 入口写基类虚表 0x7eed60，共 13 条引用（6 jmp + 7 call，地址集合全复算）；错位地址 0x5c9421/0x5c9441/0x5d5d21/0x5d5d1f 引用全 0。cardB 对前五槽独立检验：slot0 唯一虚析构形态，slot4 0x5d62c0 为成员函数，六 Initializer slot0 的 call 0x5d5d20 计数为 0，判据成立。审计 task 1146（deepseek 26 轮 [OVERTIME 10.42min vs 8min]，45 项 38 PASS/4 FAIL/3 UNDETERMINED）查定长窗口越界：cardA 的 41 条把 nop 与 0x5c9470 起的 MultiplayerObserverTeam 函数误计入 0x5c9440 函数体；cardB 报 slot1/2 的 ret 4 实为 slot3 0x5c0e52 的字节；主会话 9/9 复算成立并订正。0x5c9420 无静态引用、不在虚表中，dtor 形 stub 语义属静态推断非运行时事实。卡 1144/1145 hy4flash-free/exec 实跑 17/16 轮（申请 80），交付 cardA.py/cardA.txt（313 行，8/8 自测）与 cardB.py/cardB.txt（274 行）；主会话 lead_recalc.py 26/26 PASS。证据 _r291/r291j/EVIDENCE_R291J.md。未取得：调用方对象类型/new size、运行期虚调用落点、第4参数 C++ 类型与运行期值、其余 12 个析构代理引用站点的类族归属。
'''
LEDGER = '''
## §1432（R291J · 第 291 轮第四次静态本体推进）

开局问题：0x5c9420/0x5c9443 是否属 Megawealth 构造/析构三件套。判据：0x5c9443 在 0x5c9440 函数体内（call 0x5d5d20 + delete 标志 + ret 4），0x5c9420 为写虚表后 jmp 0x5d5d20 的 dtor 形 stub，slot0=0x5c9440。实测 PE 字节三处全中：0x5c9403 call 0x5d5b60 → 0x5c9408 装 0x7ee5f4 → 0x5c9411 ret 0x18；0x5c9420 mov [ecx],0x7ee5f4 → jmp 0x5d5d20；0x5c9440 push esi → 0x5c9443 装虚表 → 0x5c9449 call 0x5d5d20 → 0x5c944e test [esp+8],1 → 0x5c9456 call 0x7c8b3d → 0x5c9461 ret 4（12 条指令）。slot0 JSON/PE 一致，三路直接 call 0；0x5d5d20 十三引用（6 jmp + 7 call）全复算。cardB 前五槽独立检验支持 slot0 唯一虚析构、其余成员函数；六 Initializer 对照不触发重审。审计 1146 查两处定长窗口越界（cardA 41 条含 nop 与 0x5c9470 的 MultiplayerObserverTeam 函数；cardB slot1/2 ret 4 实为 slot3 0x5c0e52），主会话 9/9 复算订正；0x5c9420 语义降级为静态推断。卡 1144/1145 hy4 17/16 轮交付，主会话 26/26 PASS。证据 _r291/r291j/EVIDENCE_R291J.md。未取得：调用方类型/new size、运行期落点、第4参数类型、其余 12 引用站点类族归属。
'''
LOCK = '''
**AU · R291J 收口（2026-12-02）· Megawealth 构造/析构三件套闭合 + 两处窗口越界订正**

**A 问题与判据.** 承 R291I，0x5c9420/0x5c9443 两处 0x7ee5f4 安装点是否与构造 0x5c93e0 构成三件套。判据：0x5c9443 位于 call 0x5d5d20 + delete 标志 + ret 4 函数体，0x5c9420 为写虚表后 jmp 0x5d5d20 的 dtor 形 stub，slot0=0x5c9440。三处字节全中，H1 成立。

**B 字节.** 0x5c9403 e858c70000 call 基类构造 0x5d5b60 → 0x5c9408 c706f4e57e00 装虚表 → 0x5c9411 c21800 ret 0x18。0x5c9420 c701f4e57e00 mov [ecx],0x7ee5f4 → 0x5c9426 e9f5c80000 jmp 0x5d5d20（相对位移实算）。0x5c9440 函数体 12 条：0x5c9443 装虚表 → 0x5c9449 e8d2c80000 call 0x5d5d20 → 0x5c944e f644240801 test byte [esp+8],1 → 0x5c9456 e8e2f61f00 call operator delete → 0x5c9461 c20400 ret 4。

**C 引用闭包.** slot0 0x5c9440 与 symbols.json vfuncs[0] 一致，三路直接 call 全 0（排除虚表槽）。0x5d5d20 入口写基类虚表 0x7eed60，13 引用（6 jmp：0x5c0e16/0x5c5d26/0x5c6196/0x5c9426/0x5ca676/0x5cb3e6；7 call：0x5c0fe9/0x5c179a/0x5c5e49/0x5c61a9/0x5c9449/0x5cabd9/0x5cb549）。错位地址引用全 0。

**D 审计订正.** task 1146 deepseek/audit 26 轮 [OVERTIME 10.42min vs 8min]，45 项 38 PASS/4 FAIL/3 UNDETERMINED，查两处定长窗口越界：cardA 的 41 条函数体误含 nop 与 0x5c9470 起的 MultiplayerObserverTeam 函数；cardB 的 slot1/2 ret 4 实为 slot3 0x5c0e52 字节。主会话 9/9 复算成立并订正；0x5c9420 无静态引用、不在虚表，dtor 形 stub 语义降级为静态推断不写运行时事实。cardB 独立性经审计确认（无读取 cardA 输入）。

**E 子代理与边界.** 卡 1144/1145 hy4flash-free/exec 实跑 17/16 轮（申请 80），交付 cardA.py/cardA.txt（313 行 8/8 自测）与 cardB.py/cardB.txt（274 行）；主会话 lead_recalc.py 26/26 PASS。证据 _r291/r291j/EVIDENCE_R291J.md。未取得：调用方对象类型/new size、运行期虚调用落点、第4参数 C++ 类型与运行期值、其余 12 引用站点类族归属。
'''
BOARD = '''
## R291J（2026-12-02）· Megawealth 构造/析构三件套闭合 + 两处窗口越界订正
- 问题与判据：承 R291I，0x5c9420/0x5c9443 是否属构造/析构三件套。0x5c9443 在 call 0x5d5d20 + delete 标志 + ret 4 函数体、0x5c9420 写虚表后 jmp 0x5d5d20、slot0=0x5c9440 三判据字节全中，H1 成立。
- 字节：0x5c9403 call 0x5d5b60 → 0x5c9408 装 0x7ee5f4 → ret 0x18；0x5c9420 mov [ecx],0x7ee5f4 → jmp 0x5d5d20（位移实算）；0x5c9440 函数体 12 条，0x5c9461 c2 04 00 ret 4，0x5c9456 call operator delete。
- 引用闭包：slot0 JSON/PE 一致、三路直接 call 0；0x5d5d20 共 13 引用（6 jmp + 7 call）全复算；错位地址引用全 0。cardB 前五槽独立检验支持 slot0 唯一虚析构、六 Initializer 对照不重审。
- 审计订正：task 1146 deepseek 26 轮 [OVERTIME 10.42min vs 8min]，38 PASS/4 FAIL/3 UNDETERMINED；cardA 41 条函数体与 cardB slot1/2 ret 4 均为定长窗口越界，主会话 9/9 复算订正。0x5c9420 语义降级为静态推断，不写运行时事实。
- 子代理：卡 1144/1145 hy4flash-free/exec 实跑 17/16 轮，交付 cardA 313 行 8/8 自测、cardB 274 行；主会话 lead_recalc.py 26/26 PASS。证据 _r291/r291j/EVIDENCE_R291J.md。
- 未取得：调用方类型/new size、运行期虚调用落点、第4参数类型、其余 12 引用站点类族归属。
'''
write_once('lead/next_re_20261117_r14/R14_COMMON.md', 1081, 'db2b1739d2fd9f15', COMMON)
write_once('lead/GOAL_THREE_TARGETS_20261018.md', 337, '992b8a3c43077fd6', LEDGER)
write_once('lead/LEAD_LOCK', 137, '47e1aedc0a9454fb', LOCK)
write_once('lead/next_re_20261117_r14/STATUS_BOARD.md', 0, '150d428bba8a90d6', BOARD)
print('DONE four-piece')
