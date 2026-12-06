# -*- coding: utf-8 -*-
"""R208 第一段落盘：R14_COMMON 追加 §2.245（LF-only，CR 保持 1081）。
写入纪律：wx 独占备份 -> 断言旧 sha/CR -> 一次性追加 -> 回读校验。"""
import os, hashlib
ROOT = '/home/t628/projects/ra2-campaign-forge'
P = ROOT + '/lead/next_re_20261117_r14/R14_COMMON.md'
BASE = ROOT + '/R17_LEAD_BASELINE'
OLD_SHA = '5198b196c217'
CR = 1081

BODY = u'''
## 2.245 · R208（2026-11-29）· House 三 Veteran 容器 = TypeList<PAV*TypeClass> 三层链 + 0x5113f0 构造器 147 条全表 + VectorClass 版双表构造器 6 个 + SideClass 全局向量 0x8b4120 = DynamicVectorClass<PAVSideClass> + 0x7c9cc2 = strtok + 0x7c8d20 = 大小写不敏感比较 + 三个名字解析器 52 条同构 + SideClass slot11/12 尺寸 getter 28/180

本节承接 §2.244（House slot[25]=0x511850 38 键全表），把「三个 Veteran 键各走一个独立 helper」这一句展开到完整结构：helper 是容器构造器，容器是三层继承的 TypeList，容器落在 House 的固定偏移，另有 6 个同族构造器与 3 个名字解析器共用同一模板。全部数字为本轮实测（重同步扫描口径，gamemd.exe sha256 73201cc0…3476，.text 线性 1,394,134 条 / 重同步 97 处）。

### A · House 三容器的构造器成对（关键新取得）

House 对象里有 3 个容器，基址 0x14c / 0x168 / 0x184，两两间距 0x1c。每个容器有两种构造器：**DynamicVectorClass 版（ret 8，装两张表）** 与 **VectorClass 版（ret 8，只装一张表）**。

| 容器 | 元素类型 | DVC 版构造器（体/ret） | 装的两张表 | VC 版构造器（体/ret） | 装的一张表 |
|---|---|---|---|---|---|
| House+0x14c | InfantryTypeClass* | 0x512dc0（27 条 / 唯一 ret8 @0x512e1a） | 先 0x7eac28 后 0x7eac88 | 0x5138f0（27 条 / 2×ret8 @0x51391e,0x513937） | 0x7eac28 |
| House+0x168 | UnitTypeClass* | 0x513190（27 条 / 唯一 ret8 @0x5131ea） | 先 0x7eac48 后 0x7eaca8 | 0x513940（27 条 / 2×ret8 @0x51396e,0x513987） | 0x7eac48 |
| House+0x184 | AircraftTypeClass* | 0x513560（27 条 / 唯一 ret8 @0x5135ba） | 先 0x7eac68 后 0x7eacc8 | 0x513990（27 条 / 2×ret8 @0x5139be,0x5139d7） | 0x7eac68 |

- **六个构造器体全部 27 条**，指令序列同构；DVC 版是「先装基类表、`je` 跳过扩容、再装派生表」，VC 版只有一次装表。
- 六个构造器在整 .text 的直接 call 站点数：DVC 版 0x512dc0 **8** / 0x513190 **7** / 0x513560 **2**；VC 版 0x5138f0 **8** / 0x513940 **5** / 0x513990 **3**。
- 容器 +0x10 = 0（Count 清零）、+0x14 = 0x0a（GrowthStep = 10）由 House 构造器与装载器两处各写一次；装载器另写 +0x18 = 栈上临时容器的栈指针值（0x511e02 / 0x511f38 / 0x51206e）。

### B · 三层继承链（RTTI 实测）

三张 TypeList 表各 numBase=3，BCD 记录的 mdisp 依次 **2 / 1 / 0**：

- 0x7eac08 = `.?AV?$TypeList@PBVInfantryTypeClass@@@@` ← 0x7eac88 `.?AV?$DynamicVectorClass@PBVInfantryTypeClass@@@@`（numBase 2）← 0x7eac28 `.?AV?$VectorClass@PBVInfantryTypeClass@@@@`（numBase 1）
- 0x7eabe8 / 0x7eaca8 / 0x7eac48 = Unit 版同构
- 0x7eabc8 / 0x7eacc8 / 0x7eac68 = Aircraft 版同构

6 张表各自从 vt 起连续落 .text 的槽数都是 **7**。⇒ 容器是「VectorClass → DynamicVectorClass → TypeList」三层，不是两层。

### C · 0x511650 = House 第 4 个 vfptr 重装器

- 体 **15 条** `[0x511650,0x51169c)`、唯一 `ret 4` @0x511699。
- 三条 `mov dword ptr [esi+0x14c/0x168/0x184], 0x7eac08/0x7eabe8/0x7eabc8`（把三容器从 VC 版表改回 TypeList 表），随后四条重装 House 自身 0x7eab58/0x7eab3c/0x7eab34/0x7eab2c。
- 唯一调用点 **0x5122e8**（在 0x5122a0 段的读回路径里）；参数 1 个（`mov eax,[esp+4]` 后 `call 0x410960`）。
- 另有同族 0x5116a0（**75 条** / 1×c3 / 静态 call 0 处）是 House 的删除器。

### D · 0x5113f0（House 构造器）147 条全表

- 体 **147 条** `[0x5113f0,0x511648)`、两个 `ret 4`（0x511637 / 0x511645）。
- 直接 call 恰 **6** 个：0x410800（基类 ctor）→ 0x5138f0 → 0x513940 → 0x513990（三容器 VC 版 ctor）→ 0x410230 → `call dword ptr [edx+8]`（虚表扩容）；调用点统计 3 处：0x4755b8（`push 0x1b0` 后 operator new）、0x5126ea、0x6c3d51。
- 默认值：7 个 double 槽 +0xc8..+0xf8（步 8）低 dword 写 ebx(=0)、高 dword 写 eax(=0x3ff00000) ⇒ **全为 1.0**；19 个 float 槽 +0x100..+0x148（步 4）写 eax(=0x3f800000) ⇒ **全为 1.0**。两条常量各只出现 1 次（0x511422 / 0x511481），其余为复用。
- 5 个字节槽写入序：`[esi+0x1a4]=0x41`（0x511552）、`+0x1a5=bl`、`+0x1a6=bl`、`+0x1a7=1`、`+0x1a8=bl`（0x51156c）⇒ Prefix 默认 'A'、MultiplayPassive/…/SmartAI 默认 0、WallOwner 默认 1。反控：`[esi+0x1a9]` 零写。
- 尾部把自己追加进 `[0xa83c9c]`/`[0xa83ca8]`（DynamicVectorClass<PAVHouseTypeClass>，RTTI 0x7ea064/0x7ea084），再扫两遍求 +0xb8/+0xb4 下标。

### E · SideClass：0x8b4120 全局向量 + 0x6a4550 构造器 + slot11/12

- `0x8b4120` 是 **DynamicVectorClass<PAVSideClass>** 类型全局对象：构造/扩容期装 0x7ea024、析构期装 0x7ea044（`0x4e6f7d` / `0x4e6fa8` 两条 `mov dword ptr [0x8b4120], imm32`）。RTTI：0x7ea024 numBase 2 = `.?AV?$DynamicVectorClass@PAVSideClass@@@@`，0x7ea044 numBase 1 = `.?AV?$VectorClass@PAVSideClass@@@@`，两表各 7 槽。
- 字段语义（**A11 订正**，见 F 节）：+0 vfptr / +4 Items / +8 Capacity / +0xc **IsInitialized** / +0xd **IsAllocated** / +0x10 Count / +0x14 GrowthStep。静态初始化器 `0x4e6f60` 写 0x8b4128/0x8b412c/0x8b412d/0x8b4134/0x8b4138，fini `0x4e6fa0` 换 vfptr。
- `0x8b4138` 起是**另一个**全局对象 = `DynamicVectorClass<PAVTubeClass>`（0x7e9ca4 numBase 2 / 0x7e9cc4 numBase 1，8 处引用全为该对象），与 0x8b4120 家族无关。
- `0x6a4550` = SideClass 构造器：体 **50 条**、唯一 `ret 4` @0x6a460d；装 4 张 SideClass 表 0x7f2ec0/0x7f2ea4/0x7f2e9c/0x7f2e94（RTTI 全 `.?AVSideClass@@`、numBase 10）、`[esi+0x98]=0x7e4dd8`（TypeList<int>）、然后按 +8/+0xc/+0x10/+0x14 扩容并写 `[0x8b4124][count*4]=esi`。
- SideClass vtable 0x7f2ec0 共 **27** 槽；其中 slot11 = **0x6a4920**（`b81c000000c3` ⇒ 返回 **0x1c** 尺寸）、slot12 = **0x6a4910**（`b8b4000000c3` ⇒ 返回 **0xb4** 尺寸），两 getter 静态直接 call **0** 处；slot3 = 0x6a4740 返回固定 16 字节 GUID（常量 `0x7e9910` = `72d33dc51e15d2118175006008055bb5`），失败返 `0x80004003`。
- ⇒ `0xb4` = 0x6a4550 分配点 `push 0xb4`（0x475729）一致，闭环。

### F · 三个名字解析器 52 条同构 + 两个 CRT 函数定性

- **0x524cb0 / 0x7480d0 / 0x41cef0 各 52 条、3 个 c3 ret**，结构逐条同构：先与 `<none>`(0x817474) 比、再与 `none`(0x817694) 比，都用 0x7c8d20；然后线性扫全局数组（0xa8e34c/0xa8e358；0xa83ce4/0xa83cf0；0xa8b21c/0xa8b228），每项比 `[item+0x24]`；未命中 `push 尺寸` + `0x7c8e17` 新建（尺寸 **0xed0 / 0xe78 / 0xe10**，分别对应 Unit/Infantry/Aircraft 或同族类型）；全部未命中返 0。
- **0x7c9cc2 = strtok 家族**（不是 strcmp）：体 **78 条** / 1×c3；`call 0x7d140b` 取线程局部状态、`[eax+0x18]` 换出分隔符指针、8 个 dword（`push 8` + `rep stosd` 7 次 + 1）作 256 位分隔符位图、逐字符置位。全 .text 站点 **459**。
- **0x7c8d20 = 大小写不敏感比较**：体 **85 条** / 1×c3；两条 `and cl, 0x20` 折叠路径（0x7c8d50 / 0x7c8d5f 内联大写化），另 `call 0x7cb063` 走 CRT 大写映射。全 .text 站点 **527**。
- ⇒ §2.244 的 Side 键旁路链完整化为：`0x4756f0`（50 条 / 3×ret 0xc，`push 0x80` 缓冲 + 0x889f64 默认串 + `call 0x528a10` 读串）→ `0x6a46d0`（28 条 / 2×c3，扫 `[0x8b4124]` 逐项比 `[item+0x24]`，未命中 `or eax,-1`，命中 `mov eax,esi`）→ 未命中 `push 0xb4` + `0x7c8e17` + `0x6a4550` → 再线性扫一遍求下标。

### G · 自错与订正（4 条，0 条进结论）

- **E13**：把 0x5138f0/0x513940/0x513990 误判为「51 条 / 1×ret4」——那是我在另一个扫描窗口（0x513860 段的 51 条 / 1×ret 4 函数）上误取的读数；实测三者均为 **27 条 / 2×ret 8**。
- **E14**：`+0xc` / `+0xd` 语义写反（我按「+0xc IsAllocated、+0xd IsFixed」写，实际 **+0xc IsInitialized、+0xd IsAllocated**）。反例：`0x4ec6f2 mov byte [esi+0xc],0` → `0x4ec712 mov byte [esi+0xc],1` 是初始化标志；`0x4ec73e mov al,[esi+0xd]` 为真才 `0x4ec745 call 0x7c8b3d` 释放 Items；`0x4ec765 mov [esi+0xd],al`，al = `test ebx,ebx; sete al` ⇒ 「Items 由本对象 new 出」。旁证：容器 ctor 0x5138f0 写 `+0xc=1` / `+0xd=dl`，扩容后才 `+0xd=1`。
- **E15**：把 Section B 的 `0x410a60`/`0x410b90` 家族与本节混算（两者是 AbstractClass 侧，与 House 容器无关）。
- **E16**：断言里用完整指令文本比 op_str 致 11 条假 FAIL（`and cl, 0x20` 与 `cl, 0x20`、`cmp eax, -1` 与 `0xffffffff`、`dword ptr [x], imm` 与 `[x], imm`）；改按 mnemonic + op_str 分量比对后归零。

### H · 判据与落盘

- `_r208/m46_suite.py` **45 断言 0 FAIL**（S1 6 / S2 9 / S3 4 / S4 8 / S5 8，含 4 反控）；`_r208/m47_suite.py` **59 断言 0 FAIL**（T1 6 / T2 4 / T3 10 / T4 4 / T5 6 / T6 15 / T7 9 / T9 5，含 5 反控）。全程 `md.disasm(count=1)` 递归定体 + `disasm_lite` 64KB 分块逐字节重同步，无整段 detail=True，无孤儿进程。
- 跨家族：exec #636（hy4，9 项全 PASS，含正控 2 条 + 反控 4 条，产物 `_r208/x1_exec.json`）；审计 #637（deepseek，30 回合 / 14.07 分 / **OVERTIME**，预算 4 分）14 项 TRUE 13 / FALSE 0 / **PARTIAL 1**，A11 的 +0xc/+0xd 订正成立并采纳（即 E14）。
- 本节新增后 `C16_FLOORS` 未钉节由 {243,244} 增至 {243,244,245} 共 **3** 条 > `C16_UNPINNED_MAX=2` ⇒ 本轮**必须先重钉**（钉入 243/244/245）再跑三门。
'''

src = open(P, 'rb').read()
assert hashlib.sha256(src).hexdigest().startswith(OLD_SHA), hashlib.sha256(src).hexdigest()
assert src.count(b'\r') == CR and src.count(b'\r\n') == CR, (src.count(b'\r'), src.count(b'\r\n'))
assert src.endswith(b'\n')
dst = '%s/R208_r14_245_%s.bak' % (BASE, hashlib.sha256(src).hexdigest()[:12])
fd = os.open(dst, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
try:
    os.write(fd, src)
finally:
    os.close(fd)
assert open(dst, 'rb').read() == src
print('BAK', os.path.basename(dst))
assert '\r' not in BODY
new = src + BODY.encode('utf-8')
open(P, 'wb').write(new)
chk = open(P, 'rb').read()
print('new bytes %d (delta %d) CR=%d LF=%d' % (len(chk), len(chk) - len(src), chk.count(b'\r'), chk.count(b'\n')))
assert chk.count(b'\r') == CR, chk.count(b'\r')
assert chk.startswith(src) and chk.endswith(BODY.encode('utf-8'))
print('OK sha', hashlib.sha256(chk).hexdigest()[:12])
