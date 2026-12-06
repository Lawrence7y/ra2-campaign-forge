#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87 四件套续：台账 §1140 / LEAD_LOCK 段 DN / 看板第 87 轮。"""
import os, io, hashlib, json, sys

ROOT='/home/t628/projects/ra2-campaign-forge'
R14=os.path.join(ROOT,'lead','next_re_20261117_r14')
HERE=os.path.dirname(os.path.abspath(__file__))
pre={r['name']:r for r in json.load(open(os.path.join(HERE,'pre_baseline_r87.json')))}

fails=0
def ck(n,c,d=''):
    global fails
    print(('  PASS ' if c else '  FAIL ')+n+(('  | '+str(d)) if d else ''))
    if not c: fails+=1

LEDGER=os.path.join(ROOT,'lead','GOAL_THREE_TARGETS_20261018.md')
LOCK=os.path.join(ROOT,'lead','LEAD_LOCK')
BOARD=os.path.join(R14,'STATUS_BOARD.md')

# ---------- 台账 §1140 ----------
S1140 = '''## §1140 【R87, 2026-11-23】绿灯可伪造：三条真跑实证 + 两处纯加严（T1 占位 / T2 冻结档）

**背景**：5 条 FAIL（纪律 3/4/22/27/28）从 R68 红到 R86，共 18 轮。R86 归因于「窗口表整体错位一轮」。R87 改问另一侧：**门禁的「通过」能不能被伪造？**

**三条实证（副本内真跑，live 一字未动）**

| # | 做法 | 结果 |
|---|---|---|
| 1 摘帽 | 给冻结纪律（已登记「结构性不可验证」）的产物追加 1 条合规自述行 | C11 `frozen 12→11`、`ok 0→1` ⇒ 冻结语义「不可能自产」不成立 |
| 2 只改时刻 | 不动任何内容，只把 5 条已有行的 `at` 改成表内窗口时刻 | `exit 1→0`、`C11 ok=0 fail=5 → ok=5 fail=0` ⇒ 全绿可由改一个时间字段达成 |
| 3 覆盖不足 | 打印现表：22 个轮号、r35–r57；当前轮 R86/R87 | 诚实写 `round=R86` 必然 `no round window` ⇒ **诚实无条件失败** |

**我自己否掉的修复**：原打算加「产物 mtime >= at」。用主攻击面测立刻发现**恒真** —— 改 `at` 本身就是写操作，会把 mtime 推到「现在」，而被改成更早的 17:45:00。该断言在其要防的路径上永远通过（R59 Q4 同族），**已否，未进 live**。

**两处纯加严（已上 live）**

- **T1 · C9 占位判据**：原为 8 元组**精确匹配** ⇒ 8 类非占位垃圾照过。改为整格归一化 + ASCII 无界前缀。实测：现表 **零误伤** / 20 构造样本 **全抓** / 18 正常值 **零误抓** / 无回归 / 比老判据多抓 **18**。
- **T2 · 冻结档语义**：原为「冻结类通过 ⇒ 计入 ok」（把违规记成好事），改为「冻结类通过 ⇒ FAIL」。实测 5 项回归全过：现状零误伤、冻结补合规行 ⇒ +1 FAIL 且 ok 不增、补不合规行不触发、非冻结类不受影响。

**必答两问（R86 DM14 立的纪律）**：问①改动让哪些行变化 —— **一行都没变**，FAIL 恒 5、C11 恒 `(0,5,12,13)`。问②有没有更弱的改法让同样的行进绿 —— **本轮没有任何改动能让门禁变绿**，故不适用；两处都只能让 FAIL 增加，且都不触及 5 FAIL 的成因（窗口表）。

**跨家族复算**：hy4 执行员（独立实现，非 import 我的脚本）跑出摘帽实验 `C11 = [1,5,11,13]`，与我的 `(1,5,11,13)` **逐位一致**；其 manifest 前后 sha256 差异经我复核为**仅自指文件一项**（`live_manifest.before.sha256` 自身），**live 未被改动**。deepseek 审计员（`error_max_turns` 36/36 中断、无 result）在 thinking 留 3 条，我逐条复算：①纪律 20 产物是 `check_disc.py` 本身，**朴素追加裸行 ⇒ SyntaxError、门禁崩溃**（真反例，成立）；②改用三引号块保持语法合法 ⇒ `ok 0→1`、`frozen 12→11`（成立，**产物是门禁自身也拦不住**）；③我卡面写「当前轮是 R86」在审计时刻已过时（R87 卡已存在）—— 成立，已改。

**未取得**：① 5 条 FAIL 仍未修，门禁仍 **RED**；② 窗口表该不该重映射仍未裁（本轮绕开，因为已证「裁决正确与否都不影响结论：绿灯可伪造」）；③ `delta=−2` 的 4 张卡查清是 **r41 缺快照的索引假象**（`OLD[40]` 与 `NEW[42]` 实测为同一区间 `[12:36:52, 13:11:09)`）；④ 「重映射 vs 放宽」在门禁层仍不可区分。

'''
txt=io.open(LEDGER,encoding='utf-8',newline='').read()
raw=open(LEDGER,'rb').read()
ck('台账 旧 sha256 一致', hashlib.sha256(raw).hexdigest()==pre['LEDGER']['sha256'])
ck('台账 旧 CR == 337', raw.count(b'\r\n')==337)
ck('台账 尚未含 §1140', '## §1140' not in txt)
new=txt.rstrip('\n')+'\n\n'+S1140
io.open(LEDGER,'w',encoding='utf-8',newline='').write(new)
raw2=open(LEDGER,'rb').read()
ck('台账 回读 CR 仍 337', raw2.count(b'\r\n')==337, raw2.count(b'\r\n'))
ck('台账 含 §1140', '## §1140' in io.open(LEDGER,encoding='utf-8',newline='').read())
print('  台账 bytes %d -> %d (+%d)'%(pre['LEDGER']['bytes'],len(raw2),len(raw2)-pre['LEDGER']['bytes']))

# ---------- LEAD_LOCK 段 DN ----------
SLOCK = '''
## DN · R17 第 87 轮（2026-11-23 09:5x）· 不再追窗口：**门禁的绿灯可被三种方式伪造**，本轮真跑全部证出，并只落地两处纯加严

DN1. 🔴 **换问题**。R86 把 5 条 FAIL 归因于「窗口表整体错位一轮」，并登记边界「门禁层分不清重映射与放宽」。R87 **不再追窗口语义**（那个裁决无论成败都不影响本轮结论），改问一个不需要语义裁决的问题：**「能通过」这一侧能不能被伪造？**

DN2. ✅ **实证一 · 摘帽**（副本内真跑）：给一条**已登记在 `DISC_UNVERIFIABLE.tsv` 的冻结纪律**的产物追加 1 条合规自述行（`round=R55`、`at=17:45:00`、`anchors` 为该纪律第 4 列 sha256、`conclusion=UNKNOWN`）⇒ `C11 ok=0 fail=5 frozen=12` 变为 `ok=1 fail=5 frozen=11`。**冻结档的定义是「结构上不可能自产出凭证」，补一行即摘帽 ⇒ 该定义从来不成立。**

DN3. ✅ **实证二 · 只改时刻**：不追加任何行，只把纪律 3/4/22/27/28 五条**已有**行的 `at` 改成表内窗口时刻 ⇒ `exit 1→0`、`C11 ok=0 fail=5 → ok=5 fail=0`。**一个字的内容不改，门禁全绿。** 而实验二的反面：用当前轮 `round=R86` 写诚实行 ⇒ R4 `no round window` 必然失败。

DN4. ✅ **实证三 · 覆盖不足**：现表 `ROUND_WINDOWS` 实测 **22** 个轮号、范围 **r35–r57**；当前轮 **R86/R87**。⇒ **诚实写法无条件失败，改时间才会通过。** 这是「把诚实判为失败、把改时间判为通过」的完整形态（R56 曾提出方向，本轮给全量数字）。

DN5. 🔴 **我自己否掉了一个修复**。原打算加「产物 `mtime` >= 该行 `at`」。用主攻击面一测就发现**恒真** —— 改 `at` 本身是写操作，把 mtime 推到「现在」，而被改成的是更早的 17:45:00。**这条断言在它要防的路径上永远通过**，属 R59 Q4 同族「看似在查、实则永过」。**已否，未进 live。** 这是本轮最该记的一条：**我先设计了一个假修复，然后用反控把它打掉了。**

DN6. ✅ **落地 T1 · C9 占位判据收紧**。原版 8 元组**精确匹配** ⇒ `GARBAGE-CRITERION-OTHER`、`TBD-`、`无（占位）`、`xxx-yet`、`—`、`N/A`、`待定`、`...` 八类**全部照过**。改为整格归一化 + ASCII 无界前缀。实测：现表 30 行**零误伤**、20 构造样本**全抓**、18 正常值**零误抓**、老抓的新也抓（无回归）、比老判据多抓 **18**。

DN7. ✅ **落地 T2 · 冻结档语义修正**。原版「冻结类 verify 通过 ⇒ 计入 `ok`」= **把违规记成好事**；改为「冻结类通过 ⇒ FAIL」。5 项回归全过：现状零误伤 / 冻结补合规行 ⇒ +1 FAIL 且 `ok` 不增 / 补不合规行不触发（R1·R6 先挡）/ 非冻结类不受影响。

DN8. 📌 **必答两问（R86 DM14）**：问①改动让哪些行变化 —— **一行都没变**，`FAIL` 恒 **5**、`C11` 恒 `(0,5,12,13)`；问②有无更弱改法让同样的行进绿 —— **本轮没有任何改动能让门禁变绿**，故不适用；两处都**只能让 FAIL 增加**，且都不触及 5 FAIL 的成因。**加严不需要回答「是不是为了变绿」，因为它根本不变绿。**

DN9. 🔴 **跨家族复算（§2.12 规则 D）**：
   - **hy4 执行员 #77**（`error_max_turns` 36/36 中断、有产物无 REPORT）独立实现摘帽实验，跑出 `C11 = [1,5,11,13]`，**与我的 `(1,5,11,13)` 逐位一致**。它自报 `manifest identical: false`，我复核为**仅自指文件一项**（`live_manifest.before.sha256` 自身被写入），**live 实际未被改动** —— 这条差点被当成「执行员改了 live」的假警报。
   - **deepseek 审计员 #78**（`error_max_turns` 36/36 中断、无 result）在 thinking 留 3 条，**我逐条复算**：① 纪律 20 的产物就是 `check_disc.py` 本身，**朴素追加裸行 ⇒ `SyntaxError`、门禁崩溃（C11 无计数）** ⇒ 这推翻了我「任何冻结类都能补一行摘帽」的表述（**真反例，成立**）；② 改用三引号块保持语法合法 ⇒ `ok 0→1`、`frozen 12→11`（成立，**产物是门禁自身也拦不住**）；③ 我卡面写「当前轮次是 R86」在审计时刻**已过时**（R87 卡已存在）—— 成立，已改。

DN10. 🔴 **本轮我自己的错 5 处，全部由打印/反控抓出**：① C9 v1 用「包含」扫长正文 ⇒ 误伤 5 行；② v2 修好误伤但漏抓 `GARBAGE-CRITERION-OTHER`；③ v3 用「CJK 前缀 + 余量 <= 6」把报告值做成全绿，我另构造 `无锚点`/`空表`/`略图` 立刻误抓 5 例 —— **那个 6 是我拍的阈值**（正犯 R86 DM13）；④ 打算落地的 mtime>=at 断言在主攻击面**恒真**，已否；⑤ 三次实验期望值**先写后测**（实验 3 往已有行的纪律再追加导致 R1 `line_count=2`；实验 2 用 `round=R86` 但表只到 r57），实测后才改。

DN11. 🔴 **子代理事故（必须记）**：deepseek #76 把 **live 树递归复制进自己的产物目录**（`R17_R87_T1_AUDIT/_w/` 达 **748 MB**，磁盘用到 **84%**），我 `SIGTERM` 中止并清理（→4 KB，磁盘回 79%）；hy4 #77 做同一动作到 **133 MB** 时进程自行退出，我已清理（→564 KB，保留 `raw_results.json` 作证据）。**根因是我的卡面只写「唯一写目标是某目录」，没写「复制时排除你自己的产物目录」** —— 递归复制因此成立。重派的 #78 把写目标移到 `/tmp` 并显式列出排除项，磁盘全程未涨。**教训：约束「往哪里写」不够，还要约束「从哪棵树里复制」。**

DN12. 📌 **未取得**：① **5 条 FAIL 仍未修**，门禁仍 **RED**（与 R68–R86 逐字一致）；② 窗口表该不该重映射**仍未裁**（本轮刻意绕开；已证「裁决正确与否都不影响结论」）；③ `delta=−2` 的 4 张卡：查明是 **r41 缺快照的索引假象**（`OLD[40]` 与 `NEW[42]` 实测为同一区间 `[12:36:52, 13:11:09)`），**不是**「卡更早一轮」；④ 「重映射 vs 放宽」在门禁层仍不可区分（R86 边界未解除，只是本轮证明它不重要）；⑤ 「引用义务 vs 证据声称」仍是判读（**第七十一次**记）；⑥ `vt == [esi]` 对象模型判读仍未独立证（本轮未碰）；⑦ 那两个 token 的跨源旁证仍是 **0**（本轮未碰）。
'''
txt=io.open(LOCK,encoding='utf-8',newline='').read()
raw=open(LOCK,'rb').read()
ck('LOCK 旧 sha256 一致', hashlib.sha256(raw).hexdigest()==pre['LEAD_LOCK']['sha256'])
ck('LOCK 旧 CR == 137', raw.count(b'\r\n')==137)
ck('LOCK 段 DN 尚未存在', '## DN ·' not in txt)
new=(txt.rstrip('\n')+SLOCK).rstrip('\n')+'\n'
io.open(LOCK,'w',encoding='utf-8',newline='').write(new)
raw2=open(LOCK,'rb').read()
ck('LOCK 回读 CR 仍 137', raw2.count(b'\r\n')==137, raw2.count(b'\r\n'))
ck('LOCK 含段 DN', '## DN ·' in io.open(LOCK,encoding='utf-8',newline='').read())
print('  LOCK bytes %d -> %d (+%d)'%(pre['LEAD_LOCK']['bytes'],len(raw2),len(raw2)-pre['LEAD_LOCK']['bytes']))

print('\nFAIL=%d'%fails)
sys.exit(1 if fails else 0)
