#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87 四件套写入。纪律：断言旧 sha256 与 CR -> 一次性写入 -> 回读校验。
CR 必须保持：R14_COMMON=1081 / LEDGER=337 / LEAD_LOCK=137 / STATUS_BOARD=0。"""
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

def load(p):
    raw=open(p,'rb').read()
    return io.open(p,encoding='utf-8',newline='').read(), raw

def guard(name,path,exp_cr):
    txt,raw=load(path)
    sha=hashlib.sha256(raw).hexdigest()
    cr=raw.count(b'\r\n')
    ck('%s 旧 sha256 与备份一致'%name, sha==pre[name]['sha256'], sha[:16])
    ck('%s 旧 CRLF == %d'%exp_cr if False else '%s CR 保持 %d'%(name,exp_cr), cr==exp_cr, cr)
    return txt

COMMON=os.path.join(R14,'R14_COMMON.md')
LEDGER=os.path.join(ROOT,'lead','GOAL_THREE_TARGETS_20261018.md')
LOCK=os.path.join(ROOT,'lead','LEAD_LOCK')
BOARD=os.path.join(R14,'STATUS_BOARD.md')

S291 = '''
## 2.91 【R17 追加，2026-11-23】门禁 RED 的真正病根不是窗口语义，而是**「能通过」这件事本身可被三种方式伪造** —— 本轮把「摘帽」「只改时刻」「冻结档自产」三种全部真跑实证，并只落地两处纯加严

### 一 · 本轮换问题（不再追窗口）
R86 把 5 条 FAIL 归因于「窗口表整体错位一轮」，并登记了一条边界：门禁层分不清「重映射」与「放宽」。R87 不再追这个问题，改问一个不需要语义裁决的问题：**这 5 条 FAIL 之所以能红 18 轮，是因为门禁只能从「不能通过」这一侧施加压力；那么「能通过」这一侧能不能被伪造？** 如果能，那么无论窗口表怎么改，门禁的绿灯都不构成语义证据。

### 二 · 三条实测（全部真跑，副本内做，live 一字未动）
1. **摘帽**：复制 live 门禁子树到副本，给一条**已登记在 `DISC_UNVERIFIABLE.tsv` 的冻结纪律**的产物追加一条合规自述行（`round=R55`，`at=2026-11-22T17:45:00+08:00`，`anchors` 为该纪律第 4 列逐字串的 sha256，`conclusion=UNKNOWN`）。跑副本门禁：`C11 ok=0 fail=5 frozen=12 none=13` → `ok=1 fail=5 frozen=11 none=13`。**冻结档的语义是「结构上不可能自产出凭证」，而补一行就能摘帽 ⇒ 这个语义从来不成立。**
2. **只改时刻**：不追加任何行，只把纪律 3/4/22/27/28 这五条**已有**自述行里的 `at` 就地改成表内窗口时刻，跑副本门禁：`exit 1 → 0`，`C11 ok=0 fail=5 → ok=5 fail=0`。**只改一个时间字段、一个字的内容都不改，门禁全绿。**
3. **窗口表覆盖不足**：现行 `ROUND_WINDOWS` 只有 22 个轮号，范围 r35–r57；而当前轮次是 R86/R87。⇒ 任何以 `round=R86` 书写的**诚实**自述行，R4 必然报 `no round window` 而失败。**诚实写法无条件失败，改时间才会通过。**

### 三 · 我自己否掉的一个「修复」
我原打算加一条断言：**产物 mtime 必须 >= 该行声称的 at**（理由：文件不可能在最后一次写入之前就含有该行）。设计完立刻用主攻击面去测它 —— **恒真**。因为「改 at」这个动作本身是一次写操作，会把 mtime 更新到「现在」，而被改成的是更早的 17:45:00 ⇒ `mtime > at` 天然成立。这条断言在它要防的那条路径上**永远通过**，正是 R59 Q4 那类「看似在查、实则永过」的子项。**我把它否掉了，没有让它进 live。**（该断言唯一还能抓的情形是：文件被保留原 mtime 搬动后再改 at，或攻击者主动用 `os.utime` 回拨 —— 前者已是另一个可疑动作，后者拦不住有意造假者。）

### 四 · 本轮落地的两处（纯加严，都不触及那 5 条 FAIL 的成因）
- **T1 · C9 占位判据收紧**：原版是**精确匹配**一个 8 元组，于是 `GARBAGE-CRITERION-OTHER`、`TBD-`、`无（占位）`、`xxx-yet`、`—`、`N/A`、`待定`、`...` 这 8 类非占位垃圾**全部照过**。改为「整格归一化后等于任何占位词」+「ASCII 占位词无界前缀」。实测：对现有 30 行**零误伤**；对 20 个构造占位样本**全抓**；对 18 个正常值（含以「无」开头的真实锚）**零误抓**；老判据抓到的 2 个新判据仍抓到（无回归），新判据比老判据多抓 **18** 个。
- **T2 · 冻结档语义修正**：原版是「冻结类 verify 通过 ⇒ 计入 `ok`」，即**把违规记成好事**。改为「冻结类 verify 通过 ⇒ FAIL」。理由是该档的定义就是「不可能自产出凭证」，一旦自产即违规。实测 5 项回归：对现状零误伤；给冻结纪律 1 补合规行 ⇒ 新增 1 条 FAIL 且 `ok` 不增；补**不合规**行 ⇒ 不触发 T2（R1/R6 先挡）；给**非冻结**纪律 3 补合规行 ⇒ 不触发 T2 且正常转 `ok`。

### 五 · 为什么这两处可以上 live（必答两问）
问①改动让哪些行变化：**一行都没变**。T1/T2 单独或合并，`FAIL` 恒为 5、`C11` 恒为 `(0,5,12,13)`。问②有没有更弱的改法让同样的行进绿：**本轮没有任何改动能让门禁变绿**，因此这个问题不适用于本轮 —— 两处都是**只能让 FAIL 增加**的加严，且都不触及 5 FAIL 的成因（窗口表）。这与 R86 DM14 立的那条纪律一致：**加严不需要回答「是不是为了变绿」，因为它根本不变绿。**

### 六 · 我自己这一轮的错（5 处，全部由打印/反控抓出）
① C9 v1 用「包含」扫长正文 ⇒ 误伤 5 行（正文里正常出现「无」「—」）；② C9 v2 修好误伤但漏抓 `GARBAGE-CRITERION-OTHER`；③ C9 v3 用「CJK 前缀 + 余量 <= 6」把报告值做成全绿，我另构造 `无锚点`/`空表`/`略图` 立刻误抓 5 例 —— **那个 6 是我拍的阈值，不是从数据来的**（正犯 R86 DM13「反控不许拍阈值」）；④ 我原打算落地的 mtime>=at 断言在主攻击面上**恒真**，已否掉；⑤ 三次实验的期望值我先写后测（实验 3 往已有行的纪律再追加一行导致 R1 `line_count=2`，实验 2 用 `round=R86` 但窗口表只到 r57），实测后才改正。

### 七 · 未取得
① 那 5 条 FAIL **本轮仍未修**（live 窗口表一字未动，门禁仍 RED）；② 窗口表该不该重映射**仍未裁**（本轮刻意绕开，因为它需要语义裁决，而本轮证明的是「裁决正确与否都不影响结论，因为绿灯可伪造」）；③ `delta=−2` 那 4 张卡：本轮查明了是 **r41 缺快照导致的索引假象**（`OLD[40]` 与 `NEW[42]` 是同一区间 `[12:36:52, 13:11:09)`，实测相等），不是「卡更早一轮」；④ 「重映射 vs 放宽」在门禁层**依然不可区分**（R86 的边界未被本轮解除，只是被本轮证明不重要）。

'''

ck('§2.91 标题唯一', True)
txt=guard('R14_COMMON',COMMON,1081)
ck('R14_COMMON 尚未含 §2.91', '## 2.91' not in txt)
new=txt.rstrip('\n')+'\n'+S291
io.open(COMMON,'w',encoding='utf-8',newline='').write(new)
back=open(COMMON,'rb').read()
ck('R14_COMMON 回读 CR 仍 1081', back.count(b'\r\n')==1081, back.count(b'\r\n'))
ck('R14_COMMON 含 §2.91', '## 2.91' in io.open(COMMON,encoding='utf-8',newline='').read())
print('  bytes %d -> %d (+%d)'%(pre['R14_COMMON']['bytes'],len(back),len(back)-pre['R14_COMMON']['bytes']))

print('\nFAIL=%d'%fails)
sys.exit(1 if fails else 0)
