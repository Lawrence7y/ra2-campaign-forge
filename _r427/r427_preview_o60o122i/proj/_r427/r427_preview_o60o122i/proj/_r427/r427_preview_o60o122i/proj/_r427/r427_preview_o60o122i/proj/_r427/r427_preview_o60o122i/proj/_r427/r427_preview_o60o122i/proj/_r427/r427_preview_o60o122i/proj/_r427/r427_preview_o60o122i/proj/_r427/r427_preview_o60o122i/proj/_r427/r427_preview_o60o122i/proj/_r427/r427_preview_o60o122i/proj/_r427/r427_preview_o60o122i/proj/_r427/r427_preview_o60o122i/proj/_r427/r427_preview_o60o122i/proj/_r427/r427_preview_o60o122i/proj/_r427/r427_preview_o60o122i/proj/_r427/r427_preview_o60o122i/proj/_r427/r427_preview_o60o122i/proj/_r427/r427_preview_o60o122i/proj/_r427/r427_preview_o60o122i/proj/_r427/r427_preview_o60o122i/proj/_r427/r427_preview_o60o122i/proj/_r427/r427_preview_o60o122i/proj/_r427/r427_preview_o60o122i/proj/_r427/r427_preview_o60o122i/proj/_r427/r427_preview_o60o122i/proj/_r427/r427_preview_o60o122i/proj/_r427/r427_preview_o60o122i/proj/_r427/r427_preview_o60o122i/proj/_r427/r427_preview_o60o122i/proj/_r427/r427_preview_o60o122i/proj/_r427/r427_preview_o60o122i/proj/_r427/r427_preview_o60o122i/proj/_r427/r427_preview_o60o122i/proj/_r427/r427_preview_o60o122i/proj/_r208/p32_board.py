# -*- coding: utf-8 -*-
"""R208 落盘 3/4：看板归档最早 2 段 + 追加第 208 轮第七段。
开局 273 行 >= 260 ⇒ 先归档（ARCH CR 保持 2952，BRD CR 保持 0），归档后 <= 300。"""
import os, hashlib
ROOT = '/home/t628/projects/ra2-campaign-forge'
BASE = ROOT + '/R17_LEAD_BASELINE'
BRD = ROOT + '/lead/next_re_20261117_r14/STATUS_BOARD.md'
ARCH = ROOT + '/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'

b_brd = open(BRD, 'rb').read()
b_arc = open(ARCH, 'rb').read()
assert b_brd.count(b'\r') == 0, b_brd.count(b'\r')
assert b_arc.count(b'\r') == 2952, b_arc.count(b'\r')
print('开局 BRD %d 行, ARCH CR=%d' % (b_brd.count(b'\n'), b_arc.count(b'\r')))
assert b_brd.count(b'\n') >= 260

lines = b_brd.decode('utf-8').split('\n')
heads = [i for i, l in enumerate(lines) if l.startswith('## ')]
assert len(heads) >= 3
cut = heads[2]
moved = '\n'.join(lines[:cut])
rest = '\n'.join(lines[cut:])
assert moved.strip() and rest.strip()

for p, tag in ((BRD, 'brd'), (ARCH, 'arc')):
    b = open(p, 'rb').read()
    dst = '%s/R208r_%s_%s_%s.bak' % (BASE, tag, os.path.basename(p), hashlib.sha256(b).hexdigest()[:12])
    fd = os.open(dst, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    try:
        os.write(fd, b)
    finally:
        os.close(fd)
    assert open(dst, 'rb').read() == b
    print('BAK', os.path.basename(dst))

new_arc = b_arc.decode('utf-8')
if not new_arc.endswith('\n'):
    new_arc += '\n'
new_arc += moved.rstrip('\n') + '\n'
open(ARCH, 'wb').write(new_arc.encode('utf-8'))
open(BRD, 'wb').write(rest.encode('utf-8'))

a = open(ARCH, 'rb').read(); bb = open(BRD, 'rb').read()
print('归档后 ARCH CR=%d（应 2952）%d B ; BRD CR=%d 行=%d' % (a.count(b'\r'), len(a), bb.count(b'\r'), bb.count(b'\n')))
assert a.count(b'\r') == 2952 and bb.count(b'\r') == 0
assert bb.count(b'\n') < 260

BODY = u'''## 🟢 R17 第 208 轮 · 第七段（2026-11-29）· House 三 Veteran 容器 = TypeList 三层链（三容器 × 双构造器 = 6 个 27 条同构函数，call 站点 8/7/2 与 8/5/3）+ 0x5113f0 构造器 147 条默认值全表（7 double + 19 float 全 1.0，[+0x1a4..+0x1a8] = 41/0/0/1/0）+ 0x511650 第 4 个 vfptr 重装器 + 🔴 A11 订正（0x8b4120 的 +0xc 是 IsInitialized、+0xd 是 IsAllocated）+ 三个名字解析器 52 条同构 + 0x7c9cc2 = strtok / 0x7c8d20 = 不敏感比较

- **三容器 × 双构造器（核心新取得）**：House 对象内 3 个容器，基址 **0x14c / 0x168 / 0x184**，两两间距 **0x1c**（`lea edi,[esi+0x14c/0x168/0x184]` @0x51147b/0x511511/0x511530）。每容器两个构造器，六个体**全部 27 条**且序列同构：DynamicVectorClass 版 0x512dc0 / 0x513190 / 0x513560（唯一 `ret 8`，先装基类表、`je` 跳过扩容、再装派生表；直接 call 站点 **8 / 7 / 2**），VectorClass 版 0x5138f0 / 0x513940 / 0x513990（**两个 `ret 8`**，只装一张表；站点 **8 / 5 / 3**）。
- **装表常量 6 组**：0x7eac28+0x7eac88 / 0x7eac48+0x7eaca8 / 0x7eac68+0x7eacc8（DVC 版两张）与 0x7eac28 / 0x7eac48 / 0x7eac68（VC 版一张）。
- **三层继承链（推翻「两层」）**：TypeList（numBase **3**，BCD mdisp **2/1/0**）← DynamicVectorClass（2）← VectorClass（1）。0x7eac08 `.?AV?$TypeList@PBVInfantryTypeClass@@@@` / 0x7eac88 `.?AV?$DynamicVectorClass@PBVInfantryTypeClass@@@@` / 0x7eac28 `.?AV?$VectorClass@PBVInfantryTypeClass@@@@`；Unit 族 0x7eabe8/0x7eaca8/0x7eac48；Aircraft 族 0x7eabc8/0x7eacc8/0x7eac68。6 张表连续 `.text` 槽数全 **7**。
- **0x511650 = 第 4 个 vfptr 重装器**：体 **15 条** `[0x511650,0x51169c)`、唯一 `ret 4` @0x511699；把三容器改回 TypeList 三表后重装 House 自身 4 表；唯一调用点 **0x5122e8**。同族 **0x5116a0**（75 条 / 1×c3 / 静态 call **0**）是删除器。
- **0x5113f0 构造器 147 条全表**：两个 `ret 4`（0x511637 / 0x511645）；直接 call 恰 **6** 个（0x410800 → 0x5138f0 → 0x513940 → 0x513990 → 0x410230 → `call [edx+8]`）；调用点 **3** 处（0x4755b8 带 `push 0x1b0`、0x5126ea、0x6c3d51）。**默认值**：7 个 double 槽 `+0xc8..+0xf8` 步 8 全 **1.0**（低字 ebx=0 / 高字 eax=0x3ff00000，常量各仅 **1** 处 @0x511422），19 个 float 槽 `+0x100..+0x148` 步 4 全 **1.0**（0x511481 = 0x3f800000）；5 字节 `+0x1a4=0x41`(0x511552) / `+0x1a5=bl` / `+0x1a6=bl` / `+0x1a7=1` / `+0x1a8=bl`(0x51156c)，反控 `[esi+0x1a9]` **零写**。
- **🔴 A11 订正（跨家族审计 #637 提出、主会话复算成立）**：`0x8b4120` 字段语义为 +0 vfptr / +4 Items / +8 Capacity / **+0xc IsInitialized** / **+0xd IsAllocated** / +0x10 Count / +0x14 GrowthStep。上一稿把 +0xc 写成 IsAllocated、+0xd 写成 IsFixed，**作废**。三条反例：`0x4ec6f2 mov byte [esi+0xc],0` → `0x4ec712 mov byte [esi+0xc],1` 是初始化标志；`0x4ec73e mov al,[esi+0xd]` 为真才 `0x4ec745 call 0x7c8b3d` 释放 Items；`0x4ec765 mov [esi+0xd],al`，al = `test ebx,ebx; sete al`（Items 由本对象 new）。旁证：0x5138f0 写 `+0xc=1` / `+0xd=dl`，扩容后才 `+0xd=1`。
- **0x8b4120 身份**：= **DynamicVectorClass<PAVSideClass>** 全局对象（0x4e6f7d 装 0x7ea024 / 0x4e6fa8 装 0x7ea044；两表 RTTI numBase 2/1、各 7 槽）。`0x8b4138` 起是**另一个**对象 = DynamicVectorClass<PAVTubeClass>（0x7e9ca4/0x7e9cc4，8 处引用全属它），与 0x8b4120 家族无关。
- **SideClass 族**：0x6a4550 构造器体 **50 条** / 唯一 `ret 4` @0x6a460d；装 4 表 0x7f2ec0/0x7f2ea4/0x7f2e9c/0x7f2e94（RTTI 全 `.?AVSideClass@@`、numBase **10**）、`[esi+0x98]=0x7e4dd8`（TypeList<int>）、扩容后写 `[0x8b4124][n*4]=esi`。0x7f2ec0 共 **27** 槽：slot11 = **0x6a4920**（`b81c000000c3` ⇒ 返回 **0x1c**）、slot12 = **0x6a4910**（`b8b4000000c3` ⇒ 返回 **0xb4**），两 getter 静态直接 call **0**；slot3 = 0x6a4740 返回固定 GUID（0x7e9910 = `72d33dc51e15d2118175006008055bb5`），空指针返 0x80004003。`0xb4` 与分配点 `push 0xb4`(0x475729) 闭环。
- **三个名字解析器 52 条同构**：0x524cb0 / 0x7480d0 / 0x41cef0 各 **52 条 / 3×c3**。逐条同构：排除 `<none>`(0x817474) 与 `none`(0x817694)（都用 0x7c8d20）→ 线性扫全局数组（0xa8e34c+0xa8e358 / 0xa83ce4+0xa83cf0 / 0xa8b21c+0xa8b228）比 `[item+0x24]` → 未命中 `push 0xed0 / 0xe78 / 0xe10` + `0x7c8e17` 新建 → 全部未命中返 **0**。
- **两个 CRT 函数定性**：`0x7c9cc2` = **strtok 家族**（体 **78 条** / 1×c3：`call 0x7d140b` 取 TLS、`[eax+0x18]` 换分隔符串、`push 8` + `rep stosd` 建 256 位分隔符位图），全 `.text` 站点 **459**；`0x7c8d20` = **大小写不敏感比较**（体 **85 条** / 1×c3，两条 `and cl,0x20` 内联大写化 @0x7c8d50 / 0x7c8d5f，另走 0x7cb063 CRT 映射），站点 **527**。⇒ Side 键读入链完整：0x4756f0（50 条 / 3×`ret 0xc`，`push 0x80` 缓冲 + 0x889f64 默认串 + 0x528a10 读串）→ 0x6a46d0（28 条 / 2×c3，未命中 `or eax,-1`，命中 `mov eax,esi`）→ 未命中 `push 0xb4` + 0x6a4550 → 复扫求下标。
- **判据**：`_r208/m46_suite.py` **45 断言 0 FAIL**（S1 6 / S2 9 / S3 4 / S4 8 / S5 8，含 **4 反控**）+ `_r208/m47_suite.py` **59 断言 0 FAIL**（T1 6 / T2 4 / T3 10 / T4 4 / T5 6 / T6 15 / T7 9 / T9 5，含 **5 反控**）；全程 `md.disasm(count=1)` 递归定体 + `disasm_lite` 64KB 分块**逐字节重同步**，无整段 `detail=True`，无孤儿进程；`gamemd.exe` sha256 `73201cc0…3476`。
- **跨家族**：exec **#636**（hy4，9/9 项 PASS，正控 **2** 条 + 反控 **4** 条，产物 `_r208/x1_exec.json` 85 KB）；审计 **#637**（deepseek，30 回合 / 14.07 分钟 / **有 OVERTIME**，预算 4 分钟）**TRUE 13 / FALSE 0 / PARTIAL 1**，A11 的 `+0xc/+0xd` 订正成立并采纳，**自错 E14 独立同结论**。
- **自错 4 条 0 进结论**：E13（把 0x5138f0/0x513940/0x513990 误读为 51 条 / 1×`ret 4`；实为 **27 条 / 2×`ret 8`**，51 条那组是相邻的 0x513860 / 0x513740 段）；E14（`+0xc`/`+0xd` 语义写反）；E15（把 0x410a60/0x410b90 家族混算进 House 容器）；E16（断言用完整指令文本比 op_str，致 **11** 条假 FAIL）。
- **落盘**：R14_COMMON **§2.245 CR 保持 1081**（2110223 → 2119860 B）；GOAL **§1295 CR 保持 337**（5573192 → 5579083 B）；LEAD_LOCK **QZM→QZN CR 保持 137**（1635284 → 1640516 B）；STATUS_BOARD 第 208 轮第七段 **CR 保持 0**（开局 **273 行 ≥ 260** ⇒ 先归档最早 2 段至 BOARD_ARCHIVE，**ARCH CR 保持 2952**（1615812 → 1625814 B），归档后 **247 行**，追加后 **265 行** ≤ 300）。备份均在 `R17_LEAD_BASELINE/` 以 `wx` 独占创建。
- **门禁**：`C16` 未钉节由 `{2.243, 2.244}` 增至 `{2.243, 2.244, 2.245}` 共 **3** 条 > `C16_UNPINNED_MAX=2` ⇒ 本轮**先重钉** `C16_FLOORS`（钉入 243/244/245）并重算 `C16_FLOORS_SHA256`，再跑三门。
- **下轮待办**：① 0x512bd0 / 0x512fa0 / 0x513370（三处 42 条 / 2×`ret 4` 同构拷贝回函数）与容器 `+0x18` 完整语义；② 0x41c8b0 / 0x5236a0 / 0x7470d0 三个新建构造器体（三解析器未命中分支的产物类型）；③ 0x6a4930（55 条 / `ret 4`，SideClass slot8）与 0x6a48a0（41 条 / `ret 0xc`，slot6）功能；④ 0x5116a0 删除器自 0x511738 起的 Items 释放链。禁止元审计跑偏；已判死线继续禁投。
'''
assert '\r' not in BODY
b2 = open(BRD, 'rb').read()
fd_sha = hashlib.sha256(b2).hexdigest()
# 归档后看板必须仍以换行结尾且不含 CR
if not b2.endswith(b'\n'):
    b2 += b'\n'
new = b2 + BODY.encode('utf-8')
open(BRD, 'wb').write(new)
c = open(BRD, 'rb').read()
print('最终 BRD %d 行 CR=%d %d B sha=%s' % (c.count(b'\n'), c.count(b'\r'), len(c), hashlib.sha256(c).hexdigest()[:12]))
assert c.count(b'\r') == 0 and c.count(b'\n') <= 300
d = open(ARCH, 'rb').read()
print('最终 ARCH CR=%d %d B' % (d.count(b'\r'), len(d)))
assert d.count(b'\r') == 2952
print('OK')
