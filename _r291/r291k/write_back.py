import os, hashlib, datetime
from pathlib import Path
BASE = Path('R17_LEAD_BASELINE')
TS = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
def sha(b): return hashlib.sha256(b).hexdigest()[:16]
def write_once(path, cr, old_sha, section, label):
    p = Path(path)
    old = p.read_bytes()
    assert old.count(b'\r') == cr, (path, 'CR', old.count(b'\r'))
    assert sha(old) == old_sha, (path, 'SHA', sha(old))
    bak = BASE / (p.name + '.r291k_' + TS + '.bak')
    with open(bak, 'xb') as f: f.write(old)
    add = section.encode('utf-8')
    assert b'\r' not in add, (path, 'new section has CR')
    new = old + (add if old.endswith(b'\n') else b'\n' + add)
    assert new.count(b'\r') == cr, (path, 'CR after')
    with open(p, 'wb') as f: f.write(new)
    got = p.read_bytes()
    assert got == new and got.count(b'\r') == cr
    assert chr(96) not in section, (path, 'backtick in section')
    print('WROTE', label, path, 'bak', bak.name, 'old', old_sha, 'new', sha(got),
          'bytes', len(old), '->', len(got), 'CR', cr, 'LF', got.count(b'\n'))
COMMON = '''
## 2.380（R291K · 第 291 轮第五次静态本体推进）

开局两问：一，Megawealth 虚表 0x7ee5f4 的 52 槽按函数体终止符口径是否与 symbols.json vfuncs 逐槽一致；二，0x5c9420 dtor 形 stub 在本机静态可判范围内是否可达。判据：52 PE dword 与 JSON 全等、每槽首 ret/retn/jmp/ud2/int3 截断、slot1/slot2 各 2 条而非定长 43 条、slot0 唯一 call 0x5d5d20；0x5c9420 四路引用（操作数文本、E8/E9 rel32、全 PE dword、988 类 vfuncs）全 0 且对照 0x5d5d20=13、0x5c9440=Megawealth slot0。实测 H1/H1：EXE sha256=73201cc0...f67476，insn.tsv=1392706 行升序；52/52 逐字相等、唯一地址 52、错位 0x7ee5f5 读 52 dword 全不等；slot0=12 条（ret 4）、slot1=2、slot2=2、slot3=2、slot35=5；call 0x5d5d20 仅 slot0；52 槽入口互不重复，多槽共享尾部 ret 地址属别名重入口，非入口重叠；vtable 槽序非地址单调，naive 诊断口径 9（cardA/audit）vs 12（主会话 body-end 口径），不影响真实重叠 0；slot1 定长 0x30 半开窗口 43 条 vs 终止符 2 条，差 41，确跨入 0x5c0e40；988 类 vfuncs 共 13204 条，52 VA 中 50 个被其他类共享，独占 2 个为 0x5c9440/0x5c9430（静态计数，不推断运行时）。stub 四路引用全 0、错位 0x5c9421/0x5c941f 全 0；审计新增任意对齐 E8/E9 与 0F 8x 条件跳转、thunk 入口 dword 三通道经主会话复算亦全 0。0x5c9411 ret 0x18 后 12 字节 nop，0x5c9420 c701f4e57e00 mov [ecx],0x7ee5f4 → jmp 0x5d5d20（位移 0xc8f5 实算）；0x5c9440 body 12 条末址 0x5c9461 < 0x5c9470。静态不可达不等于运行时不可达，称 deleting thunk 或赋予运行期可达性仅为静态推断。卡 1148/1149 hy4flash-free/exec 实跑 25/22 轮（申请 80），交付 cardA.py/cardA.txt（288/172 行，20/20 自测）、cardB.py/cardB.txt（375/244 行，24/24 自测）；卡 1150 deepseek/audit 实跑 15 轮，audit.txt 163 行 12/12 PASS；主会话 lead_recalc.py 42/42 PASS。证据 _r291/r291k/EVIDENCE_R291K.md。未取得：0x5c9420 运行期可达性属动态项须 win-main；构造 0x5c93e0 调用方类型/new size/运行期落点、0x5d5d20 其余 12 引用站点类族分组。
'''
LEDGER = '''
## §1433（R291K · 第 291 轮第五次静态本体推进）

开局两问：52 槽终止符口径 census 是否逐槽等于 JSON；0x5c9420 静态可达否。判据：52 PE dword=JSON、每槽首终止符截断、slot1/2 各 2 条、slot0 唯一 call 0x5d5d20；0x5c9420 四路引用全 0 而 0x5d5d20=13、0x5c9440=Megawealth slot0。结论双 H1：52/52 逐字相等且唯一地址 52，错位 0x7ee5f5 全不等；slot0=12 条 ret 4、slot1=2、slot2=2、slot3=2、slot35=5；call 0x5d5d20 仅 slot0；入口重叠 0（尾部共享 ret 为别名重入口）；slot1 定长窗口 43 条 vs 终止符 2 条差 41。988 类 vfuncs 13204 条，50/52 VA 被其他类共享，独占 0x5c9440/0x5c9430。0x5c9420 四路引用全 0、错位全 0；审计另加三通道（任意对齐 E8/E9、0F 8x、thunk 入口 dword）经主会话复算亦全 0。字节 c701f4e57e00e9（jmp 0x5d5d20 位移 0xc8f5）、0x5c9411 ret 0x18 后 12 nop、0x5c9440 body 12 条末址 0x5c9461。静态不可达不等于运行时不可达，禁止升格。卡 1148/1149 hy4 实跑 25/22 轮、1150 deepseek 15 轮；主会话 lead_recalc.py 42/42 PASS。证据 _r291/r291k/EVIDENCE_R291K.md。未取得：动态可达性须 win-main、构造 0x5c93e0 调用方/new size、0x5d5d20 其余 12 站点类族分组、次优先门禁与台账项。
'''
LOCK = '''
**AV · R291K 收口（2026-12-02）· 52 槽 census 逐字闭合 + 0x5c9420 静态不可达定性**

**A 问题与判据.** 一问 52 槽终止符口径 census 是否等于 JSON，判据 52 PE dword 全等、首终止符截断、slot1/2 各 2 条、slot0 唯一 call 0x5d5d20；二问 0x5c9420 是否静态可达，判据四路引用全 0 且对照 0x5d5d20=13、0x5c9440=Megawealth slot0。双 H1 成立。

**B 字节与计数.** EXE sha256=73201cc0...f67476，insn.tsv=1392706 行升序。52/52 逐字相等、唯一 52；错位 0x7ee5f5 52/52 全不等。slot0=12 条 ret 4、slot1=2、slot2=2、slot3=2、slot35=5；call 0x5d5d20 仅 slot0（0x5c9449 E8 实算）。slot1 定长 0x30 半开窗口 43 条 vs 终止符 2 条差 41，确跨入 0x5c0e40。入口重叠 0；多槽共享尾部 ret 属别名重入口。vtable 槽序非地址单调，naive 诊断 9（卡/审计）vs 12（主会话 body-end），不影响判定。988 类 vfuncs 13204 条，50/52 VA 被其他类共享，独占 0x5c9440/0x5c9430，静态计数不推断运行时。

**C stub 可达性边界.** 0x5c9420 四路引用全 0，错位 0x5c9421/0x5c941f 全 0；审计三通道（任意对齐 E8/E9、0F 8x、thunk 入口 dword）经主会话复算亦全 0。0x5c9411 ret 0x18 后 12 字节 nop；0x5c9420 c701f4e57e00 mov [ecx],0x7ee5f4 → jmp 0x5d5d20（位移 0xc8f5 实算）；0x5c9440 body 12 条末址 0x5c9461 < 0x5c9470。静态不可达不等于运行时不可达；deleting thunk 语义与运行期可达性仅为静态推断，禁止升格。

**D 子代理与审计.** 卡 1148/1149 hy4flash-free/exec 实跑 25/22 轮（申请 80），交付 cardA.py/cardA.txt（288/172 行，20/20 自测）与 cardB.py/cardB.txt（375/244 行，24/24 自测）；卡 1150 deepseek/audit 实跑 15 轮，audit.txt 163 行 12/12 PASS，无 OVERTIME。审计两条非阻塞方法论观察（重叠检测未用 running-max、all_52_VA_referenced 为重言式）成立但不改判定。主会话 lead_recalc.py 42/42 PASS；全部产物 0 CR / 0 反引号，无孤儿进程。证据 _r291/r291k/EVIDENCE_R291K.md。

**E 未取得.** 运行期可达性须 win-main 动态取证；构造 0x5c93e0 调用方类型/new size/运行期落点；0x5d5d20 其余 12 引用站点类族分组；次优先门禁 C11 十二永不 FAIL id 现态复测、C7 三死分支自然真实行；次优先台账 F24/F29 正文精度跨家族审计、F23/F35 禁止预估回填。
'''
BOARD = '''
## R291K（2026-12-02）· 52 槽 census 逐字闭合 + 0x5c9420 静态不可达定性
- 问题与判据：52 槽终止符口径是否逐槽等于 JSON、0x5c9420 静态可达否；52 PE dword 全等、slot1/2 各 2 条、slot0 唯一 call 0x5d5d20、四路引用全 0 且对照 0x5d5d20=13。双 H1。
- census：52/52 逐字相等、唯一 52、错位 0x7ee5f5 全不等；slot0=12 条 ret 4、slot1/2=2、slot3=2、slot35=5；call 0x5d5d20 仅 slot0；入口重叠 0（尾部共享 ret 为别名）；slot1 定长 43 条 vs 终止符 2 条差 41；988 类 vfuncs 13204 条，50/52 VA 共享，独占 0x5c9440/0x5c9430。
- stub：0x5c9420 四路引用全 0、错位全 0；审计三通道（任意对齐 E8/E9、0F 8x、thunk 入口 dword）主会话复算亦全 0。c701f4e57e00e9 jmp 0x5d5d20 位移实算；0x5c9411 ret 0x18 后 12 nop。静态不可达不等于运行时不可达，禁止升格为运行时事实。
- 子代理：卡 1148/1149 hy4flash-free/exec 实跑 25/22 轮，交付 cardA 288/172 行 20/20、cardB 375/244 行 24/24；卡 1150 deepseek/audit 15 轮 audit.txt 163 行 12/12 PASS；主会话 lead_recalc.py 42/42 PASS，无 OVERTIME。
- 口径注记：naive_consecutive_order_overlap 9（卡/审计）vs 12（主会话 body-end 口径），vtable 槽序非地址单调，仅诊断不影响判定。
- 未取得：动态可达性须 win-main；构造 0x5c93e0 调用方/new size；0x5d5d20 其余 12 站点类族分组；次优先门禁与台账项。
'''
write_once('lead/next_re_20261117_r14/R14_COMMON.md', 1081, 'e81548845f177e0e', COMMON, 'R14_COMMON 2.380')
write_once('lead/GOAL_THREE_TARGETS_20261018.md', 337, '8a4a093cb27aee7c', LEDGER, 'LEDGER 1433')
write_once('lead/LEAD_LOCK', 137, '95e63d959b865332', LOCK, 'LEAD_LOCK AV')
write_once('lead/next_re_20261117_r14/STATUS_BOARD.md', 0, '435ffc4cd5bf4d0b', BOARD, 'BOARD R291K')
print('DONE four-piece')
