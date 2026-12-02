import hashlib, datetime
from pathlib import Path
BASE = Path('R17_LEAD_BASELINE')
TS = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
def sha(b):
    return hashlib.sha256(b).hexdigest()[:16]
def write_once(path, cr, old_sha, section, label):
    p = Path(path)
    old = p.read_bytes()
    assert old.count(b'\r') == cr, (path, 'CR', old.count(b'\r'))
    assert sha(old) == old_sha, (path, 'SHA', sha(old))
    bak = BASE / (p.name + '.r291M_' + TS + '.bak')
    with open(bak, 'xb') as f:
        f.write(old)
    add = section.encode('utf-8')
    assert b'\r' not in add and b'\x60' not in add, (path, 'CR/backtick in section')
    new = old + (add if old.endswith(b'\n') else b'\n' + add)
    assert new.count(b'\r') == cr, (path, 'CR after')
    with open(p, 'wb') as f:
        f.write(new)
    got = p.read_bytes()
    assert got == new and got.count(b'\r') == cr, (path, 'readback')
    print('WROTE', label, 'bak', bak.name, 'old', old_sha, 'new', sha(got),
          'bytes', len(old), '->', len(got), 'CR', cr, 'LF', got.count(b'\n'))

COMMON = '''
## 2.382（R291M · 第 291 轮第七次静态本体推进）

开局两问：一，0x5c179a 处对基类析构代理 0x5d5d20 的 call 是否为可复用 VectorClass 元素析构惯用法；二，邻近三虚表 0x7ee390、0x7ee3b0、0x7e4db8 是否属同一 VectorClass 模板族。判据一为至少两个不同函数共享 mov [reg+offset],VTABLE 加 call 0x5d5d20 且位于循环内；主会话补充判据为七个直接 call 站点的前置安装形态是否唯一。判据二为 symbols.json 三记录均 VectorClass、vfunc_count=7、PE 槽逐字匹配、RTTI 一致。结论一 H0、二 H1：EXE sha256=73201cc0...f67476，insn.tsv=1392706 行升序，988 类 13204 vfunc、954 vtable_va。七个直接 call 中六个标量虚析构在 call 前 6 字节内 mov [esi],IMM，唯一例外 0x5c179a 在前 37 字节 0x5c1775 写 mov [edi+0x58],0x7ee390；函数 0x5c163f 至 0x5c17a2 共 127 条、4 个向后条件跳转、7 处 operator delete，属 MPCooperative 析构循环，call 在循环出口后且无 test[esp+8],1、无紧邻 delete、无 ret 4。0x7ee390 六处安装、0x7ee3b0 四处、0x7e4db8 八十三处，但无第二处共享 offset 安装加 call 0x5d5d20 形态。三虚表分别属 VectorClass of PAUNodeNameType、VectorClass of CoopCampaignClass、VectorClass of H，各 7 槽 PE 逐字匹配、RTTI COL 与 pTD 一致、无槽指向 0x5d5d20 或析构函数区间；全库 404 个 VectorClass 类中 395 个 vfunc_count=7。两问互补：同泛型虚表族、不同调用点惯用法。卡 1157 task 1160 hy4flash-free/exec 申请 80 实跑 31 轮交付 cardA.py/cardA.txt 22/28 自测，三 FAIL 为 H0 自检否证项；卡 1158 task 1161 hy4 实跑 8 轮交付 cardB.py/cardB.txt 32/32 自测；卡 1159 task 1162 deepseek/audit 交付 audit.txt 130 行 8 PASS/3 FAIL。审计三项 FAIL 经主会话复算全部成立：cardA 行数 1392705 错、安装数 0 错（实测 6/4/83）、两 py 源含反引号，已备份并修复。主会话 lead_recalc.py 48/48 PASS。证据 _r291/r291m/EVIDENCE_R291M.md。
'''

LEDGER = '''
## §1435（R291M · 第 291 轮第七次静态本体推进）

开局两问：0x5c179a 的 0x5d5d20 call 是否可复用 VectorClass 元素析构惯用法，邻近三虚表 0x7ee390/0x7ee3b0/0x7e4db8 是否同属 VectorClass 模板族。判据：前置虚表安装形态加循环归属、symbols.json 类记录加 PE 槽逐字比对。结论 H0 与 H1：七直接 call 中六标量虚析构用 mov [esi],IMM 紧邻安装，唯一 0x5c179a 用 mov [edi+0x58],0x7ee390 于前 37 字节，在函数 0x5c163f 至 0x5c17a2 的 MPCooperative 析构循环出口后，无标量析构尾；三虚表分别属 VectorClass of PAUNodeNameType、CoopCampaignClass、H，各 7 槽 PE 全等、RTTI 一致、无目标槽命中，404 个 VectorClass 类中 395 个 7 槽。卡 1157/1158 hy4 实跑 31/8 轮，卡 1159 deepseek/audit 130 行 8/3；审计三 FAIL 经主会话复算成立并订正，主会话 48/48 PASS。证据 _r291/r291m/EVIDENCE_R291M.md。
'''

LOCK = '''
**AX · R291M 收口（2026-12-02）· 第 13 站惯用法唯一性 + 三虚表 VectorClass 族归属**

**A 问题与判据.** 一问 0x5c179a 是否可复用 VectorClass 元素析构惯用法；判据为至少两函数共享 offset 安装加 call 0x5d5d20 且循环内，主会话补充判据为七直接 call 站前置安装形态唯一性。二问 0x7ee390/0x7ee3b0/0x7e4db8 是否同族；判据为 JSON 类记录、7 槽逐字匹配、RTTI 一致。结论 H0 与 H1。

**B 第 13 站.** 七直接 call 中六标量虚析构在 call 前 6 字节内 mov [esi],IMM，唯一 0x5c179a 在前 37 字节 0x5c1775 写 mov dword ptr [edi+0x58],0x7ee390，随后 0x5c178f mov [edi+0x5c],ebx、0x5c1794 mov byte [edi+0x65],bl、0x5c1797 mov [edi+0x60],ebx，再 call 0x5d5d20。函数 0x5c163f 至 0x5c17a2 共 127 条，4 个向后条件跳转、7 处 operator delete，初始 mov [edi],0x7ee27c，属 MPCooperative 析构循环；call 在循环出口后，无 test[esp+8],1、无紧邻 delete、无 ret 4。0x7ee390 六处安装、0x7ee3b0 四处、0x7e4db8 八十三处，但无第二处同构。反控错位 0x5c1799/0x5c179b call 引用 0。

**C 三虚表族.** 0x7ee390 为 VectorClass of PAUNodeNameType、0x7ee3b0 为 VectorClass of CoopCampaignClass、0x7e4db8 为 VectorClass of H，各 vfunc_count=7、PE 七槽逐字匹配、RTTI COL 与 pTD 一致、CHD 单基类、错位 0x7ee391/0x7ee3b1/0x7e4db9 无精确匹配。全库 404 VectorClass 类、395 个 7 槽。无槽指向 0x5d5d20 或 0x5c163f 至 0x5c17a2。两问互补：同泛型虚表族、不同调用点惯用法。

**D 子代理与审计.** 卡 1157 task 1160 hy4flash-free/exec 申请 80 实跑 31 轮交付 cardA.py/cardA.txt 22/28 自测，三 FAIL 属 H0 自检否证；卡 1158 task 1161 hy4 实跑 8 轮交付 cardB.py/cardB.txt 32/32；卡 1159 task 1162 deepseek/audit 交付 audit.txt 130 行 8 PASS/3 FAIL，审计三项 FAIL 经主会话复算成立：行数 1392705 错、安装数 0 错（实测 6/4/83）、两 py 源含反引号，已备份并修复；X3 审计误读 verdict 已订正。主会话 lead_recalc.py 48/48 PASS。证据 _r291/r291m/EVIDENCE_R291M.md。

**E 未取得.** 第 13 站运行期对象分配点、容器来源与元素数量；三虚表运行期模板实例；0x5c93e0 调用落点与 new size 须 win-main 动态取证；次优先门禁 C11 十二永不 FAIL id 现态复测、C7 三死分支自然真实行；次优先台账 F24/F29 正文精度跨家族审计、F23/F35 禁止预估回填。
'''

BOARD = '''
## R291M（2026-12-02）· 第 13 站惯用法唯一性 + 三虚表 VectorClass 族归属
- 两问：0x5c179a 是否可复用 VectorClass 析构惯用法、0x7ee390/0x7ee3b0/0x7e4db8 是否同族；判据为前置安装形态加循环归属、JSON 类加 PE 槽逐字比对。结论 H0 与 H1。
- 七直接 call 中六标量虚析构用 mov [esi],IMM 紧邻安装，唯一 0x5c179a 在前 37 字节 0x5c1775 写 mov [edi+0x58],0x7ee390，位于 MPCooperative 析构循环 0x5c163f 至 0x5c17a2 出口后，无标量析构尾。错位反控 0。
- 三虚表分别属 VectorClass of PAUNodeNameType、CoopCampaignClass、H，各 7 槽 PE 全等、RTTI 一致、无目标槽命中；404 VectorClass 类、395 个 7 槽。同族虚表但不同调用点惯用法。
- 子代理：卡 1157 task 1160 hy4 实跑 31 轮 22/28（FAIL 为 H0 自检否证）、卡 1158 task 1161 hy4 实跑 8 轮 32/32、卡 1159 task 1162 deepseek/audit 130 行 8 PASS/3 FAIL；审计 FAIL 经主会话复算成立并订正，主会话 48/48 PASS。
- 未取得：运行期对象分配点、容器来源与元素数量、三虚表运行期实例、0x5c93e0 动态落点须 win-main；次优先门禁与台账业务项。
'''

write_once('lead/next_re_20261117_r14/R14_COMMON.md', 1081, '8499ab8c01de02f8', COMMON, 'R14_COMMON 2.382')
write_once('lead/GOAL_THREE_TARGETS_20261018.md', 337, '5eaf3909ca4d4ac0', LEDGER, 'LEDGER 1435')
write_once('lead/LEAD_LOCK', 137, 'babc19a98a543aed', LOCK, 'LEAD_LOCK AX')
write_once('lead/next_re_20261117_r14/STATUS_BOARD.md', 0, '8344550aaed9f90e', BOARD, 'BOARD R291M')
print('DONE four-piece')
