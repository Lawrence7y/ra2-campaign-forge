# -*- coding: utf-8 -*-
"""R208 落盘 2/4：GOAL §1295 + LEAD_LOCK 段 QZN。各 wx 备份 -> 断言旧 sha/CR -> 追加 -> 回读。"""
import os, hashlib
ROOT = '/home/t628/projects/ra2-campaign-forge'
BASE = ROOT + '/R17_LEAD_BASELINE'

GOAL = ROOT + '/lead/GOAL_THREE_TARGETS_20261018.md'
GOLD_SHA = '00eb7683fc2d'
GOAL_CR = 337

LOCK = ROOT + '/lead/LEAD_LOCK'
LOCK_OLD_SHA = '6b6ebe8bfbf6'
LOCK_CR = 137

GOAL_BODY = u'''
## §1295 · R208（2026-11-29）· House 三 Veteran 容器 = TypeList 三层链（三容器 × 双构造器 = 6 个 27 条同构函数）+ 0x5113f0 构造器 147 条默认值全表 + 0x511650 第 4 个 vfptr 重装器 + SideClass 全局向量 0x8b4120 字段语义订正（+0xc IsInitialized / +0xd IsAllocated）+ 三个名字解析器 52 条同构

本节把 §1294（House slot[25]=0x511850 38 键全表）里「VeteranInfantry/Units/Aircraft 各走一个独立 helper」展开为完整结构，并订正 §1294 之后遗留的容器字段语义。

**一 · 三容器 × 双构造器（核心新取得）**
- House 对象内 3 个容器：基址 **0x14c / 0x168 / 0x184**，两两间距 **0x1c**；元素类型分别 InfantryTypeClass* / UnitTypeClass* / AircraftTypeClass*。
- 每个容器有两个构造器，六个体**全部 27 条**且序列同构：
  - DynamicVectorClass 版（ret 8，先装基类表、`je` 跳过扩容、再装派生表）：0x512dc0 / 0x513190 / 0x513560；直接 call 站点 **8 / 7 / 2**。
  - VectorClass 版（ret 8，只装一张表）：0x5138f0 / 0x513940 / 0x513990；直接 call 站点 **8 / 5 / 3**。
- 六个装表常量：0x7eac28+0x7eac88 / 0x7eac48+0x7eaca8 / 0x7eac68+0x7eacc8（DVC 版两张）与 0x7eac28 / 0x7eac48 / 0x7eac68（VC 版一张）。
- 三容器共同字段：+0x10 Count 清 0、+0x14 GrowthStep = **0x0a**（两处各写一次：0x511501/0x511508 段与装载器 0x511e02/0x511f38/0x51206e 的 +0x18 栈指针回填）。

**二 · 三层继承链（RTTI 实测）**
0x7eac08 `.?AV?$TypeList@PBVInfantryTypeClass@@@@`（numBase **3**，mdisp 2/1/0）← 0x7eac88 `.?AV?$DynamicVectorClass@PBVInfantryTypeClass@@@@`（numBase 2）← 0x7eac28 `.?AV?$VectorClass@PBVInfantryTypeClass@@@@`（numBase 1）；Unit / Aircraft 两族各同构。6 张表连续 .text 槽数全为 **7**。⇒ 不是两层而是三层。

**三 · 0x511650 = House 第 4 个 vfptr 重装器**
体 **15 条** `[0x511650,0x51169c)`、唯一 `ret 4`；把三容器改回 TypeList 三表再重装 House 自身 4 表；唯一调用点 **0x5122e8**；同族 0x5116a0（75 条 / 1×c3 / 静态 call 0）是删除器。

**四 · 0x5113f0 构造器 147 条全表**
两个 `ret 4`（0x511637/0x511645）；直接 call 恰 6 个（0x410800 / 0x5138f0 / 0x513940 / 0x513990 / 0x410230 / `call [edx+8]`）；调用点 3 处（0x4755b8 with `push 0x1b0`、0x5126ea、0x6c3d51）。默认值：7 double（+0xc8..+0xf8 步 8）全 **1.0**（低字 0 / 高字 0x3ff00000，常量各 1 处：0x511422）、19 float（+0x100..+0x148 步 4）全 **1.0**（0x511481 = 0x3f800000）；5 字节槽 `+0x1a4=0x41`(0x511552) / `+0x1a5..+0x1a6=0` / `+0x1a7=1` / `+0x1a8=0`(0x51156c)，`[esi+0x1a9]` 零写（反控）。

**五 · SideClass 族（A11 订正）**
- `0x8b4120` = **DynamicVectorClass<PAVSideClass>** 全局对象（0x4e6f7d 装 0x7ea024、0x4e6fa8 装 0x7ea044；两表 RTTI numBase 2/1、各 7 槽）；`0x8b4138` 起是**另一个**对象 `DynamicVectorClass<PAVTubeClass>`（0x7e9ca4/0x7e9cc4）。
- 字段语义**订正**：+0 vfptr / +4 Items / +8 Capacity / **+0xc IsInitialized** / **+0xd IsAllocated** / +0x10 Count / +0x14 GrowthStep。反例三条：`0x4ec6f2 [esi+0xc]=0` → `0x4ec712 =1`（初始化标志）；`0x4ec73e mov al,[esi+0xd]` 为真才 `0x4ec745 call 0x7c8b3d` 释放 Items；`0x4ec765 mov [esi+0xd],al`，al = `test ebx,ebx; sete al`（Items 由本对象 new）。旁证：0x5138f0 写 `+0xc=1`/`+0xd=dl`、扩容后 `+0xd=1`。
- `0x6a4550` SideClass 构造器 **50 条** / 唯一 `ret 4` @0x6a460d；装 4 表 0x7f2ec0/0x7f2ea4/0x7f2e9c/0x7f2e94（全 `.?AVSideClass@@`、numBase 10）、`[esi+0x98]=0x7e4dd8`（TypeList<int>）、扩容后写 `[0x8b4124][n*4]=esi`。
- 0x7f2ec0 共 **27** 槽：slot11 = 0x6a4920（`b81c000000c3` ⇒ **0x1c**）、slot12 = 0x6a4910（`b8b4000000c3` ⇒ **0xb4**），两 getter 静态 call 0；slot3 = 0x6a4740 返固定 GUID（0x7e9910 = 72d33dc51e15d2118175006008055bb5），失败返 0x80004003。`0xb4` 与 0x6a4550 分配点 `push 0xb4`(0x475729) 一致。

**六 · 三个名字解析器 + 两个 CRT 函数**
- 0x524cb0 / 0x7480d0 / 0x41cef0 各 **52 条 / 3×c3**，逐条同构：排除 `<none>`(0x817474)/`none`(0x817694) → 线性扫全局数组（0xa8e34c+0xa8e358 / 0xa83ce4+0xa83cf0 / 0xa8b21c+0xa8b228）比 `[item+0x24]` → 未命中 `push 0xed0/0xe78/0xe10` + 0x7c8e17 新建 → 全未命中返 0。
- `0x7c9cc2` = **strtok 家族**（78 条 / 1×c3，`call 0x7d140b` 取 TLS、`[eax+0x18]` 换分隔符串、256 位分隔符位图），全 .text 站点 **459**。
- `0x7c8d20` = **大小写不敏感比较**（85 条 / 1×c3，两条 `and cl,0x20` 折叠 0x7c8d50/0x7c8d5f），全 .text 站点 **527**。
- Side 键读入全链：0x4756f0（50 条 / 3×ret 0xc）→ 0x6a46d0（28 条 / 2×c3，`or eax,-1` / `mov eax,esi`）→ 未命中 `push 0xb4`+0x6a4550 → 复扫求下标。

**七 · 自错 4 条（0 条进结论）**
E13 把 0x5138f0/0x513940/0x513990 误读为 51 条/1×ret4（实为 27 条/2×ret8，51 条是相邻 0x513860 段）；E14 `+0xc`/`+0xd` 语义写反（见五，审计 A11 独立同结论）；E15 把 0x410a60/0x410b90 家族混算进 House 容器；E16 断言用完整指令文本比 op_str 致 11 条假 FAIL。

**八 · 判据与落盘**
`_r208/m46_suite.py` **45 断言 0 FAIL**（S1 6 / S2 9 / S3 4 / S4 8 / S5 8，4 反控）+ `_r208/m47_suite.py` **59 断言 0 FAIL**（T1 6 / T2 4 / T3 10 / T4 4 / T5 6 / T6 15 / T7 9 / T9 5，5 反控）；全程 count=1 递归定体 + 64KB 分块逐字节重同步，无整段 detail=True，无孤儿进程；gamemd.exe sha256 `73201cc0…3476`。跨家族 exec #636（hy4，9/9 PASS，正控 2 + 反控 4）、审计 #637（deepseek，30 回合 / 14.07 分 / **OVERTIME**）TRUE 13 / FALSE 0 / PARTIAL 1（即 E14）。C16 未钉节 2→3 越界 ⇒ 本轮先重钉 C16_FLOORS 再跑三门。
'''

LOCK_BODY = u'''
═════════════════════════════════════════════════════════════════════════════
QZN · R208（2026-11-29）· House 三容器 = TypeList 三层链 + 0x5113f0 默认值全表 + SideClass 全局向量字段订正 + 三解析器 52 条同构
═════════════════════════════════════════════════════════════════════════════

**QZN1. 六构造器.** 0x512dc0/0x513190/0x513560（DynamicVectorClass 版，ret 8，装两表）与 0x5138f0/0x513940/0x513990（VectorClass 版，ret 8，装一表）**体全 27 条**；直接 call 站点 DVC 版 **8/7/2**、VC 版 **8/5/3**。装表常量 0x7eac28+0x7eac88 / 0x7eac48+0x7eaca8 / 0x7eac68+0x7eacc8 与 0x7eac28 / 0x7eac48 / 0x7eac68。

**QZN2. 三容器.** House+**0x14c / 0x168 / 0x184**，间距 **0x1c**（`lea edi,[esi+0x14c/0x168/0x184]` @0x51147b/0x511511/0x511530）；+0x10 清 0、+0x14 = **0x0a**；装载器另写 +0x18 = 栈上临时容器指针（0x511e02/0x511f38/0x51206e）。

**QZN3. 三层链.** TypeList(numBase **3**, mdisp 2/1/0) ← DynamicVectorClass(2) ← VectorClass(1)：0x7eac08/0x7eac88/0x7eac28、0x7eabe8/0x7eaca8/0x7eac48、0x7eabc8/0x7eacc8/0x7eac68；6 表连续 .text 槽数全 **7**。

**QZN4. 0x511650.** 体 **15 条** / 唯一 `ret 4` @0x511699；三容器改回 TypeList 表 + House 自身 4 表；唯一调用点 **0x5122e8**。同族 **0x5116a0**（75 条 / 1×c3 / 静态 call 0）是删除器。

**QZN5. 0x5113f0.** 体 **147 条** / 2×`ret 4`；直接 call **6** 个（0x410800/0x5138f0/0x513940/0x513990/0x410230/`call [edx+8]`）；调用点 **3** 处（0x4755b8 带 `push 0x1b0`、0x5126ea、0x6c3d51）。

**QZN6. 默认值.** 7 double(+0xc8..+0xf8 步 8) 全 **1.0**（低 0 / 高 0x3ff00000，常量 **1** 处 @0x511422）；19 float(+0x100..+0x148 步 4) 全 **1.0**（0x511481）；`+0x1a4=0x41` / `+0x1a5=0` / `+0x1a6=0` / `+0x1a7=1` / `+0x1a8=0`（0x511552..0x51156c），`[esi+0x1a9]` **零写**（反控）。

**QZN7. 🔴 A11 订正.** `0x8b4120` 字段语义为 +4 Items / +8 Capacity / **+0xc IsInitialized** / **+0xd IsAllocated** / +0x10 Count / +0x14 GrowthStep（原写 +0xc IsAllocated / +0xd IsFixed 作废）。三条反例：0x4ec6f2/0x4ec712 初始化标志、0x4ec73e→0x4ec745 据 +0xd 释放 Items、0x4ec765 由 `test ebx,ebx; sete al` 写 +0xd。旁证 0x5138f0 写 `+0xc=1`/`+0xd=dl`。0x8b4120 装 0x7ea024（DynamicVectorClass<PAVSideClass>，numBase 2）/ 0x7ea044（VectorClass，1）；0x8b4138 是**另一个**对象 DynamicVectorClass<PAVTubeClass>（0x7e9ca4/0x7e9cc4）。

**QZN8. SideClass.** 0x6a4550 体 **50 条** / 唯一 `ret 4` @0x6a460d；4 表 0x7f2ec0/0x7f2ea4/0x7f2e9c/0x7f2e94 全 `.?AVSideClass@@` numBase **10**、`[esi+0x98]=0x7e4dd8`（TypeList<int>）；0x7f2ec0 共 **27** 槽，slot11 = 0x6a4920 返 **0x1c**、slot12 = 0x6a4910 返 **0xb4**（两 getter 静态 call 0），slot3 = 0x6a4740 返固定 GUID（0x7e9910 = 72d33dc51e15d2118175006008055bb5，失败 0x80004003）。

**QZN9. 三解析器同构.** 0x524cb0 / 0x7480d0 / 0x41cef0 各 **52 条 / 3×c3**；排除 `<none>`/`none` → 扫 0xa8e34c+0xa8e358 / 0xa83ce4+0xa83cf0 / 0xa8b21c+0xa8b228 比 `[item+0x24]` → 未命中 `push 0xed0/0xe78/0xe10` + 0x7c8e17 → 全未命中返 0。

**QZN10. CRT 两函数.** `0x7c9cc2` = **strtok 家族**（78 条 / 1×c3 / `call 0x7d140b` + `[eax+0x18]` + 256 位分隔符位图），站点 **459**；`0x7c8d20` = **大小写不敏感比较**（85 条 / 1×c3 / 两条 `and cl,0x20` @0x7c8d50、0x7c8d5f），站点 **527**。Side 键链：0x4756f0（50 条 / 3×ret 0xc）→ 0x6a46d0（28 条 / 2×c3）→ 未命中 `push 0xb4`+0x6a4550。

**QZN11. 自错 4 条 0 进结论.** E13（0x5138f0 族误读 51 条/1×ret4，实 27 条/2×ret8，51 条属相邻 0x513860）、E14（+0xc/+0xd 写反，审计 A11 独立同结论）、E15（0x410a60/0x410b90 家族混算）、E16（断言文本比对致 11 假 FAIL）。

**QZN12. 判据与落盘.** `_r208/m46_suite.py` **45 断言 0 FAIL**（4 反控）+ `_r208/m47_suite.py` **59 断言 0 FAIL**（5 反控）；exec **#636**（hy4，9/9 PASS，正控 2 + 反控 4）、审计 **#637**（deepseek，30 回合 / 14.07 分 / **OVERTIME**）TRUE 13 / FALSE 0 / PARTIAL 1。R14_COMMON **§2.245** CR 保持 **1081**（2110223→2119860 B）；GOAL **§1295** CR 保持 **337**；本段 **QZN** CR 保持 **137**；STATUS_BOARD 第 208 轮第七段 CR 保持 **0**。`C16` 未钉节 2→3 > 上限 2 ⇒ 本轮先重钉 `C16_FLOORS`（钉入 243/244/245）再跑三门。

**QZN13. 未取得.** ① 0x512bd0 / 0x512fa0 / 0x513370（三处 42 条 / 2×ret 4 的同构拷贝回容器函数）与容器 +0x18 的完整语义；② 0x41c8b0 / 0x5236a0 / 0x7470d0 三个「新建对象」构造器体（三解析器未命中分支的产物类型）；③ 0x6a4930（55 条 / ret 4，SideClass slot8）与 0x6a48a0（41 条 / ret 0xc，slot6）的功能；④ 0x5116a0 删除器的释放链（0x511738 起的 Items 释放分支）。
'''

def append(path, old_sha, cr, body, tag):
    src = open(path, 'rb').read()
    h = hashlib.sha256(src).hexdigest()
    assert h.startswith(old_sha), (path, h)
    assert src.count(b'\r') == cr and src.endswith(b'\n'), (path, src.count(b'\r'))
    assert '\r' not in body
    dst = '%s/R208_%s_%s.bak' % (BASE, tag, h[:12])
    fd = os.open(dst, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    try:
        os.write(fd, src)
    finally:
        os.close(fd)
    assert open(dst, 'rb').read() == src
    new = src + body.encode('utf-8')
    open(path, 'wb').write(new)
    chk = open(path, 'rb').read()
    assert chk.count(b'\r') == cr, (path, chk.count(b'\r'))
    assert chk.startswith(src) and chk.endswith(body.encode('utf-8'))
    print('%-44s %9d -> %9d B (delta %+d) CR=%d sha=%s' %
          (path.split('/')[-1], len(src), len(chk), len(chk) - len(src), chk.count(b'\r'), hashlib.sha256(chk).hexdigest()[:12]))

append(GOAL, GOLD_SHA, GOAL_CR, GOAL_BODY, 'goal_1295')
append(LOCK, LOCK_OLD_SHA, LOCK_CR, LOCK_BODY, 'lock_qzn')
