#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87 看板第 87 轮。全 LF，CR 必须保持 0，总行数 <= 300（开局 244，不归档）。"""
import os, io, json, hashlib, sys
R14='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
BOARD=os.path.join(R14,'STATUS_BOARD.md')
HERE=os.path.dirname(os.path.abspath(__file__))
pre={r['name']:r for r in json.load(open(os.path.join(HERE,'pre_baseline_r87.json')))}

f=0
def ck(n,c,d=''):
    global f
    print(('  PASS ' if c else '  FAIL ')+n+(('  | '+str(d)) if d else ''))
    if not c: f+=1

raw=open(BOARD,'rb').read()
ck('看板 旧 sha256 一致', hashlib.sha256(raw).hexdigest()==pre['STATUS_BOARD']['sha256'])
ck('看板 旧 CR == 0', raw.count(b'\r\n')==0)
n0=raw.count(b'\n')
ck('开局行数 244 (<260，无需归档)', n0==244, n0)

SEC = '''
## 🔴 R17 第 87 轮（09:5x）· 不再追窗口：**门禁的绿灯可被三种方式伪造**，三种全部真跑证出；只落地两处纯加严，且我自己否掉了一个假修复

**换问题**。R86 把 5 条 FAIL 归因于「窗口表整体错位一轮」，并登记「门禁层分不清重映射与放宽」。R87 不追这个语义裁决，改问一个不需要裁决的问题：**「能通过」这一侧能不能被伪造？**

**三条实证（副本内真跑，live 一字未动）**
1. **摘帽**：给一条已登记在 `DISC_UNVERIFIABLE.tsv` 的**冻结纪律**的产物追加 1 条合规自述行（`round=R55` / `at=17:45:00` / `anchors` 为该纪律第 4 列 sha256 / `UNKNOWN`）⇒ `C11 ok=0 fail=5 frozen=12` → `ok=1 fail=5 frozen=11`。冻结档定义是「结构上不可能自产出凭证」，**补一行即摘帽 ⇒ 该定义从来不成立**。
2. **只改时刻**：不追加任何行，只把纪律 3/4/22/27/28 五条**已有**行的 `at` 改成表内窗口时刻 ⇒ `exit 1→0`、`C11 ok=0 fail=5 → ok=5 fail=0`。**一个字内容不改，门禁全绿。**
3. **覆盖不足**：实测 `ROUND_WINDOWS` 只有 **22** 个轮号、范围 **r35–r57**；当前轮 R86/R87 ⇒ 用 `round=R86` 写**诚实**行必然 `no round window` 失败。**诚实无条件失败，改时间才通过。**

**我否掉了自己的一个修复**：原打算加「产物 `mtime` >= 该行 `at`」。用主攻击面一测立刻**恒真** —— 改 `at` 本身就是写操作，把 mtime 推到「现在」，而被改成更早的 17:45:00。该断言在其要防的路径上永远通过（R59 Q4 同族），**已否，未进 live**。

**落地两处纯加严（live 已生效，真跑验证）**
- **T1 · C9 占位判据**：原为 8 元组**精确匹配** ⇒ `GARBAGE-CRITERION-OTHER`/`TBD-`/`无（占位）`/`xxx-yet`/`—`/`N/A`/`待定`/`...` 八类**全部照过**。改为整格归一化 + ASCII 无界前缀。实测：现表 30 行**零误伤**、20 构造样本**全抓**、18 正常值**零误抓**、无回归、比老判据多抓 **18**。
- **T2 · 冻结档语义**：原为「冻结类通过 ⇒ 计入 `ok`」= **把违规记成好事**；改为「冻结类通过 ⇒ FAIL」。live 实测：给冻结纪律 1 补合规行 ⇒ `C11 (0,5,12,13) → (0,6,11,13)`、T2 类 FAIL 恰好 1 条、**`ok` 不增**；非冻结纪律 3 补合规行 ⇒ T2 不触发且正常转 `ok`。

**必答两问（R86 DM14）**：问①改动让哪些行变化 —— **一行都没变**，`FAIL` 恒 5、`C11` 恒 `(0,5,12,13)`。问②有无更弱改法让同样的行进绿 —— **本轮没有任何改动能让门禁变绿**，故不适用。

**跨家族复算**：hy4 执行员 #77（`error_max_turns` 36/36 中断）**独立实现**跑出摘帽 `C11=[1,5,11,13]`，与我的 `(1,5,11,13)` **逐位一致**；它自报 `manifest identical:false`，我复核为**仅自指文件一项**（manifest 自身），**live 实际未被改动**。deepseek 审计员 #78（同样中断）留 3 条，我逐条复算：① 纪律 20 产物就是 `check_disc.py` 本身，**朴素追加裸行 ⇒ SyntaxError、门禁崩溃**（**真反例**，推翻我「任何冻结类都能补一行」的表述）；② 改用三引号块保持语法合法 ⇒ 仍被摘帽（**产物是门禁自身也拦不住**）；③ 我卡面写「当前轮次是 R86」已过时（R87 卡已存在）—— 成立。

**🔴 子代理事故**：#76 把 **live 树递归复制进自己的产物目录**（`_w/` 达 **748 MB**，磁盘 84%），我 `SIGTERM` 中止并清理（→4 KB，79%）；#77 同一动作到 **133 MB** 时进程自行退出，已清理（→564 KB，保留 `raw_results.json`）。**根因是我卡面只写「往哪写」，没写「复制时排除你自己的产物目录」** —— 递归因此成立。#78 写目标移到 `/tmp` 并显式列排除项，磁盘全程未涨。

**未取得**：① **5 条 FAIL 仍未修**，门禁仍 **RED**；② 窗口表该不该重映射**仍未裁**（本轮刻意绕开，已证「裁决正确与否都不影响结论：绿灯可伪造」）；③ `delta=−2` 的 4 张卡查清是 **r41 缺快照的索引假象**（`OLD[40]` 与 `NEW[42]` 实测同一区间 `[12:36:52, 13:11:09)`），**不是**「卡更早一轮」；④ 「重映射 vs 放宽」在门禁层仍不可区分；⑤ 子代理 3 支全部 `error_max_turns` 或被杀，**无一份完整 REPORT**。

**本轮自错 7 处（全部由打印/反控/还原抓出）**：① C9 v1「包含」扫长正文 ⇒ 误伤 5 行；② v2 修好误伤但漏抓 `GARBAGE-…`；③ v3「CJK 前缀 + 余量<=6」把报告值做成全绿，我另构造 `无锚点`/`空表`/`略图` 立刻误抓 5 例 —— **那个 6 是我拍的阈值**（正犯 R86 DM13）；④ 原定落地的 mtime>=at 断言**恒真**，已否；⑤ apply 脚本用 **LF 锚点**去replace一个 **CRLF 文件**，`str.replace` 静默不匹配却仍写入，把 `check_disc.py` 改坏 —— 已**从备份还原**（sha 6097d0390d9112d0 一致）；⑥ 修好锚点后漏了 `PLACEHOLDER = ('` 的尾逗号 ⇒ 语法错，再次**还原**；⑦ `place_r87.py` 留在 `_r87/` 而门禁 import 不到 ⇒ 门禁 `ModuleNotFoundError`，**当时 FAIL 数从 5 变 0**，我把它当异常查而不是当好事。
'''
txt=io.open(BOARD,encoding='utf-8',newline='').read()
ck('看板 尚未含第 87 轮', 'R17 第 87 轮' not in txt)
new=txt.rstrip('\n')+'\n'+SEC
io.open(BOARD,'w',encoding='utf-8',newline='').write(new)
raw2=open(BOARD,'rb').read()
ck('看板 回读 CR 仍 0', raw2.count(b'\r\n')==0, raw2.count(b'\r\n'))
n1=raw2.count(b'\n')
ck('看板 行数 <= 300', n1<=300, n1)
ck('看板 含第 87 轮', 'R17 第 87 轮' in io.open(BOARD,encoding='utf-8',newline='').read())
print('  看板 %d -> %d 行  (+%d)'%(n0,n1,n1-n0))
print('\nFAIL=%d'%f)
sys.exit(1 if f else 0)
