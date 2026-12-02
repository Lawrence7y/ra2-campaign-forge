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
    bak = BASE / (p.name + '.r291L_' + TS + '.bak')
    with open(bak, 'xb') as f: f.write(old)
    add = section.encode('utf-8')
    assert b'\r' not in add and b'\x60' not in add, (path, 'CR/backtick in section')
    new = old + (add if old.endswith(b'\n') else b'\n' + add)
    assert new.count(b'\r') == cr, (path, 'CR after')
    with open(p, 'wb') as f: f.write(new)
    got = p.read_bytes()
    assert got == new and got.count(b'\r') == cr
    print('WROTE', label, 'bak', bak.name, 'old', old_sha, 'new', sha(got),
          'bytes', len(old), '->', len(got), 'CR', cr, 'LF', got.count(b'\n'))
COMMON = '''
## 2.381（R291L · 第 291 轮第六次静态本体推进）

开局两问：一，0x5d5d20 的 13 个静态引用是否全部构成六 Initializer 工厂类加 Megawealth 的成对 stub 与标量虚析构结构；二，Megawealth 构造 0x5c93e0 是否有静态直接调用方与可恢复分配尺寸。判据：逐站向前找最近 mov dword ptr [ecx|esi], IMM 虚表安装、按 jmp stub 或 call test delete ret4 或其他分类；0x5c93e0 四通道操作数文本、全 PE E8/E9 rel32、全文件 dword、988 类 vfunc 全零则静态不可恢复。实测一为 H0、二为 H1：EXE sha256=73201cc0...f67476，insn.tsv=1392706 行升序，988 类 13204 vfunc 条目。13 站 6 jmp 加 7 call，12 站成六对，虚表常量 0x7ee184 MultiplayerBattle、0x7ee424 FreeForAll、0x7ee50c MultiplayerManBattle、0x7ee5f4 Megawealth、0x7ee6fc MultiplayerSiege、0x7ee814 UnholyAlliance，每对一 jmp stub 一标量虚析构；第 13 站 0x5c179a 在函数 0x5c163f 至 0x5c17a2 动态数组元素析构循环内，邻近三虚表安装 0x7ee3b0、0x7e4db8、0x7ee390 分别属 VectorClass of CoopCampaignClass、VectorClass of H、VectorClass of PAUNodeNameType，call 前 8 字节写 mov [edi+0x58],0x7ee390，无 test[esp+8],1、无 delete、无 ret 4，非 Initializer 工厂对。反控错位 0x5c0e17、0x5c0fea、0x5c944a 引用全 0，13 站地址唯一。0x5c93e0 四通道全零，错位 0x5c93e1/0x5c93df 全零，敏感性对照 0x5d5b60 有 7 条 rel32 命中、0x5c9440 为 Megawealth slot0 且 .rdata dword 一处；函数体 20 条，唯一 call 0x5c9403 到 0x5d5b60，0x5c9408 装 0x7ee5f4，0x5c9411 ret 0x18，立即数无分配尺寸。调用方对象类型与 new size 静态不可恢复，须 win-main 动态取证，禁止升格。卡 1151 task 1152 hy4flash-free/exec 申请 80 实跑 12 轮交付 cardA.py/cardA.txt 11857/5802 字节 20/22 自测，两 FAIL 正是 H1 被否证的自检项；卡 1152 task 1153 hy4 实跑 6 轮交付 cardB.py/cardB.txt 12749/6050 字节 25/25 自测；审计卡 task 1154 未交付，主会话 audit.py 12/12 PASS 替代。主会话 lead_recalc.py 29/29 PASS。证据 _r291/r291l/EVIDENCE_R291L.md。
'''
LEDGER = '''
## §1434（R291L · 第 291 轮第六次静态本体推进）

开局两问：0x5d5d20 十三站是否六对加 Megawealth，0x5c93e0 静态调用方与尺寸可否恢复。判据：逐站虚表安装与形态分类、四通道零命中。结论 H0 与 H1：13 站 6 jmp 加 7 call，12 站成六对（MultiplayerBattle 0x7ee184、FreeForAll 0x7ee424、MultiplayerManBattle 0x7ee50c、Megawealth 0x7ee5f4、MultiplayerSiege 0x7ee6fc、UnholyAlliance 0x7ee814），每对一 jmp stub 一标量虚析构；第 13 站 0x5c179a 属函数 0x5c163f 至 0x5c17a2 的向量元素析构循环，邻近 VecTorClass 虚表 0x7ee3b0/0x7e4db8/0x7ee390，无标量析构尾，非 Initializer 对。错位反控全 0。0x5c93e0 四通道全零、错位全零、敏感性对照成立；函数体 20 条唯一 call 0x5d5b60、装 0x7ee5f4、ret 0x18、无分配尺寸，调用方类型与 new size 静态不可恢复须动态。卡 1151/1152 hy4 实跑 12/6 轮；卡 1153 deepseek 审计卡 1154 未交付、主会话 12/12 替代；主会话 29/29 PASS。证据 _r291/r291l/EVIDENCE_R291L.md。
'''
LOCK = '''
**AW · R291L 收口（2026-12-02）· 0x5d5d20 十三站类族闭合（六对 + 一向量循环）**

**A 问题与判据.** 一问 13 站是否全为六 Initializer 加 Megawealth 成对 stub 与标量析构；二问 0x5c93e0 静态调用方与分配尺寸可否恢复。判据逐站虚表安装加形态分类，四通道零命中则不可恢复。结论 H0 与 H1。

**B 十三站.** 6 jmp 加 7 call。六对：0x7ee184 MultiplayerBattle 0x5c0e16/0x5c0fe9；0x7ee424 FreeForAll 0x5c5d26/0x5c5e49；0x7ee50c MultiplayerManBattle 0x5c6196/0x5c61a9；0x7ee5f4 Megawealth 0x5c9426/0x5c9449；0x7ee6fc MultiplayerSiege 0x5ca676/0x5cabd9；0x7ee814 UnholyAlliance 0x5cb3e6/0x5cb549。每对前站 mov [ecx],IMM 后 jmp 0x5d5d20，后站 push esi / mov esi,ecx / mov [esi],IMM / call 0x5d5d20 / test [esp+8],1 / call 0x7c8b3d / ret 4。第 13 站 0x5c179a 在函数 0x5c163f 至 0x5c17a2 向量元素析构循环，邻近 0x7ee3b0/0x7e4db8/0x7ee390 属 VectorClass 三族，call 前写 [edi+0x58],0x7ee390，无标量析构尾。错位 0x5c0e17/0x5c0fea/0x5c944a 引用全 0。

**C 构造边界.** 0x5c93e0 四通道操作数文本、E8/E9 rel32、全文件 dword、vfunc 槽全零，错位 0x5c93e1/0x5c93df 全零；敏感性对照 0x5d5b60 rel32 七处、0x5c9440 Megawealth slot0。函数体 20 条唯一 call 0x5c9403 到 0x5d5b60，0x5c9408 装 0x7ee5f4，0x5c9411 ret 0x18，无分配尺寸立即数。调用方类型与 new size 静态不可恢复，须 win-main。

**D 子代理与审计.** 卡 1151 task 1152 hy4flash-free/exec 申请 80 实跑 12 轮，交付 cardA.py/cardA.txt 20/22 自测，两 FAIL 属 H1 否证自检；卡 1152 task 1153 hy4 实跑 6 轮，cardB.py/cardB.txt 25/25；卡 1153 task 1154 deepseek/audit 状态见收口。主会话 lead_recalc.py 29/29 PASS。证据 _r291/r291l/EVIDENCE_R291L.md。

**E 未取得.** 13 站所属运行期对象分配点与第 4 参数精确 C++ 类型；0x5c179a 向量元素类型与容器来源；0x5c93e0 运行期调用落点与 new size 须 win-main 动态取证；次优先门禁 C11 十二永不 FAIL id 现态复测、C7 三死分支自然真实行；次优先台账 F24/F29 正文精度跨家族审计、F23/F35 禁止预估回填。
'''
BOARD = '''
## R291L（2026-12-02）· 0x5d5d20 十三站类族闭合（六对 + 一向量循环）+ 0x5c93e0 静态调用方不可恢复
- 问题与判据：13 站是否六 Initializer 加 Megawealth 成对、0x5c93e0 静态调用方与尺寸可否恢复；逐站虚表安装加形态分类、四通道零命中。结论 H0 与 H1。
- 六对：MultiplayerBattle 0x7ee184 0x5c0e16/0x5c0fe9；FreeForAll 0x7ee424 0x5c5d26/0x5c5e49；MultiplayerManBattle 0x7ee50c 0x5c6196/0x5c61a9；Megawealth 0x7ee5f4 0x5c9426/0x5c9449；MultiplayerSiege 0x7ee6fc 0x5ca676/0x5cabd9；UnholyAlliance 0x7ee814 0x5cb3e6/0x5cb549。每对 jmp stub 加标量虚析构。
- 第 13 站 0x5c179a 在函数 0x5c163f 至 0x5c17a2 向量循环，邻近 0x7ee3b0/0x7e4db8/0x7ee390 属 VectorClass 三族，call 前写 [edi+0x58],0x7ee390，非 Initializer 对。错位反控全 0。
- 0x5c93e0 四通道全零、错位全零、敏感性对照成立；函数体 20 条唯一 call 0x5d5b60、装 0x7ee5f4、ret 0x18、无分配尺寸。静态不可恢复，须 win-main，禁止升格。
- 子代理：卡 1151 task 1152 hy4 实跑 12 轮、卡 1152 task 1153 hy4 实跑 6 轮、卡 1153 task 1154 deepseek 审计卡 1154 未交付、主会话 12/12 替代；主会话 lead_recalc.py 29/29 PASS。
- 未取得：运行期对象分配点、第 4 参数 C++ 类型、0x5c179a 向量元素类型、动态条目须 win-main；次优先门禁与台账业务项。
'''
write_once('lead/next_re_20261117_r14/R14_COMMON.md', 1081, 'bc23eb232784535e', COMMON, 'R14_COMMON 2.381')
write_once('lead/GOAL_THREE_TARGETS_20261018.md', 337, '1ca201bd7fcfd609', LEDGER, 'LEDGER 1434')
write_once('lead/LEAD_LOCK', 137, '7ecb3c8bf1416135', LOCK, 'LEAD_LOCK AW')
write_once('lead/next_re_20261117_r14/STATUS_BOARD.md', 0, '9ab35c0e10840a49', BOARD, 'BOARD R291L')
print('DONE four-piece')
