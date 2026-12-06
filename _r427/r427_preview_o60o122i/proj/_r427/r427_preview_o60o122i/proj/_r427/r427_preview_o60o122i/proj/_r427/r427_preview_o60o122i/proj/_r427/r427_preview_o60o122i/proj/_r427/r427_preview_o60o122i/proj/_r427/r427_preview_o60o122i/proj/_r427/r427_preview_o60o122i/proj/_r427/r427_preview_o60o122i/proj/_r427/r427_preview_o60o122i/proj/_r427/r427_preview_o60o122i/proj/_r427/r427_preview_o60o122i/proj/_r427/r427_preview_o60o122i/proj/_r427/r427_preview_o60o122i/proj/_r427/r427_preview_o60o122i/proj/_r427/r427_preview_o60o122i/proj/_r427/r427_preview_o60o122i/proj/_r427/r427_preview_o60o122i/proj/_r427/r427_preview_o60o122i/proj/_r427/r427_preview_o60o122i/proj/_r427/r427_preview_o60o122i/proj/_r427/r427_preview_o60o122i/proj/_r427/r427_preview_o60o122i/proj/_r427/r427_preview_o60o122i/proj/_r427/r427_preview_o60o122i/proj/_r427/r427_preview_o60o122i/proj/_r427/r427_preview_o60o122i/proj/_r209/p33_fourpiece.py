# -*- coding: utf-8 -*-
"""R209 第三段四件套追加：R14_COMMON §2.244 / GOAL §1294 / LEAD_LOCK QZM / STATUS_BOARD 第 208 轮第六段。
写入纪律：R17_LEAD_BASELINE 下 wx 独占创建备份 -> 断言旧 sha256 与 CR -> 一次性写入 -> 回读校验。"""
import os,hashlib,re
R='/home/t628/projects/ra2-campaign-forge'; T=R+'/lead/next_re_20261117_r14'
BASE=R+'/R17_LEAD_BASELINE'  # 与 p32 同一目录（根下 R17_LEAD_BASELINE）
FILES={
 'R14':(T+'/R14_COMMON.md',1081,'R14_COMMON.md'),
 'GOAL':(R+'/lead/GOAL_THREE_TARGETS_20261018.md',337,'GOAL_THREE_TARGETS_20261018.md'),
 'LOCK':(R+'/lead/LEAD_LOCK',137,'LEAD_LOCK'),
 'BOARD':(T+'/STATUS_BOARD.md',0,'STATUS_BOARD.md'),
}
EXPECT_SHA={
 'R14':'0293ea995f8279d15de3107cac0c6be9aa31b635a7eb09845ccc8ce2c654b2f1',
 'GOAL':'a5d704ab0d0450d85373cd22abeb729c7a80feab57eacfb6d394f722cf1530bf',
 'LOCK':'532440810cb87b1be7cc69d2cd6b2582354c1dd81ab0d969a348b559829b53be',
 'BOARD':'da25f55e1aac73227eef5f2ae24d3c8200c9614adbaf040d4e81e2619f197ed1',
}
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
def bak(path,name):
    b=open(path,'rb').read()
    dst='%s/%s.before_r209s3_%s_20261129.bak'%(BASE,name,name)
    for i in range(10):
        d=dst if i==0 else dst.replace('.bak','_%d.bak'%i)
        if os.path.exists(d):
            if open(d,'rb').read()==b: return b,d
            continue
        fd=os.open(d,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b,d
    raise SystemExit('bak exhausted')
# ---------- 正文 ----------
S244 = '''## 2.244 · R209 第三段（2026-11-29）· House slot[25]=0x511850 INI 装载器 38 键全表（7 double + 19 float + 4 bool + 4 str + 三 Veteran helper + Side 旁路 0x4756f0）+ 全局单例 0xa8b230 身份定案（Init Game 0x3740 B / 构造链 0x52ba60→0x6832c0 / +0x1180 表 12 写 1 读）+ House 容器容量字段口径订正 + +0xc4 同偏移跨类第 5 次复现（14 写点）+ F56 聚合数口径订正（1,394,120/66 vs 1,394,134/97 vs 1,394,218/235，站位数四口径全等）

**A. slot[25] 身份与体界。** `0x7eab58` 连续 `.text` 槽恰 **27** 个（slot[27]=`0x802f20` 落 `.rdata`），`slot[25]=0x511850`、`slot[26]=0x410b90`。`0x511850` 体 **684 条** `[0x511850,0x512165)`、**2 个 `ret 4`**（`0x512157` 早退 `al=0` / `0x512162` 主体 `al=1`）；线性解码首 `ret` 在 `0x512157`（第 677 条），递归可达多 7 条 = 早退后线性不可达的尾部。全 `.text` 直接 `call 0x511850` **0 处**（唯一入口是虚表槽）。同槽位在 `0x7f47d0`（TeamTypeClass）是 `0x6f1090`，两表同槽号不同函数。

**B. 38 键按体内出现序实测全表。** `Suffix`(`0x8254ac`) / `ParentCountry`(`0x82549c`) / `Color`(`0x81b138`) / `Prefix`(`0x825494`) / `Firepower`(`0x81d9c0`) / `Groundspeed`(`0x825488`) / `Airspeed`(`0x82547c`) / `Armor`(`0x81d9d4`) / `ROF`(`0x825478`) / `Cost`(`0x825470`) / `BuildTime`(`0x825464`) / `Multiplay`(`0x825458`) / `MultiplayPassive`(`0x825444`) / `WallOwner`(`0x825438`) / `SmartAI`(`0x825430`) / `ArmorInfantryMult`(`0x82541c`) / `ArmorUnitsMult`(`0x82540c`) / `ArmorAircraftMult`(`0x8253f8`) / `ArmorBuildingsMult`(`0x8253e4`) / `ArmorDefensesMult`(`0x8253d0`) / `CostInfantryMult`(`0x8253bc`) / `CostUnitsMult`(`0x8253ac`) / `CostAircraftMult`(`0x825398`) / `CostBuildingsMult`(`0x825384`) / `CostDefensesMult`(`0x825370`) / `SpeedInfantryMult`(`0x82535c`) / `SpeedUnitsMult`(`0x82534c`) / `SpeedAircraftMult`(`0x825338`) / `BuildTimeInfantryMult`(`0x825320`) / `BuildTimeUnitsMult`(`0x82530c`) / `BuildTimeAircraftMult`(`0x8252f4`) / `BuildTimeBuildingsMult`(`0x8252dc`) / `BuildTimeDefensesMult`(`0x8252c4`) / `IncomeMult`(`0x8252b8`) / `VeteranInfantry`(`0x8252a8`) / `VeteranUnits`(`0x825298`) / `VeteranAircraft`(`0x825288`) / `Side`(`0x817334`)。

**C. 26 个数值键 = 7 double + 19 float。** 7 个 double 走 `fstp qword ptr [ebx+off]`，off 依次 `+0xc8`/`+0xd0`/`+0xd8`/`+0xe0`/`+0xe8`/`+0xf0`/`+0xf8`（步长 8），对应 Firepower/Groundspeed/Airspeed/Armor/ROF/Cost/BuildTime；19 个 float 走 `fstp dword ptr [ebx+off]`，off `+0x100..+0x148` 步长 4，依次 Armor 五族 / Cost 五族 / Speed 三族 / BuildTime 五族 / IncomeMult。读入前各以 `mov edx,[ebx+off+4]` + `mov eax,[ebx+off]` 取旧 8 字节作默认实参；读入器 `0x5283d0` 共 **26** 次调用。

**D. 4 布尔键读-改-写。** `Multiplay`→`+0x1a5`、`MultiplayPassive`→`+0x1a6`、`WallOwner`→`+0x1a7`、`SmartAI`→`+0x1a8`，走 `0x5295f0`（4 次）；每键先 `mov reg, byte ptr [ebx+off]` 取旧值作默认，再 `mov byte ptr [ebx+off], al` 回写 ⇒ 默认值 = 旧值。

**E. 4 字符串键与 3 个 Veteran helper。** `Suffix`→`lea edx,[ebx+0x1a0]`；`ParentCountry`→`lea edi,[ebx+0x98]` + `0x7c91d0`；`Color`→`0x474a90` 后 `mov [ebx+0xc0],eax`；`Prefix`→`mov byte [ebx+0x1a4],cl`。`VeteranInfantry`/`VeteranUnits`/`VeteranAircraft` 各走独立 helper（`0x512dc0`/`0x513190`/`0x513560`）+ `0x7c9cc2`，不写 `[ebx+off]` 标量槽。

**F. Side 键是跨类旁路。** `0x512096 push 0x817334("Side")` → `0x51209e call 0x4756f0`：后者是独立 3 参函数（体 **50 条** `[0x4756f0,0x475792)`、**3 个 `ret 0xc`**），`0x528a10` 读串 → `0x6a46d0` 名转 id → 未命中 `push 0xb4` + `0x7c8e17` + `0x6a4550` 新建并入全局数组（`[0x8b4124]` 指针 2 写 / `[0x8b4130]` 计数 4 写，与 House 数组 2+4 同构），返回下标；House 侧只把结果落 `[ebx+0xbc]`。

**G. 全局单例 0xa8b230 身份定案（本条推翻 R209 第二段 ㉓ 的「House 建索引数组」表述）。** 唯一构造入口 `0x52ba60`（全 `.text` call 该函数仅 1 处 = `0x48cccf`）：`mov eax,0x2f30` + `call 0x7ca650`（栈探测）→ `push 0x826180`（实测串 `Init Game`）+ `call 0x4068e0` → `push 0x3740` + `call 0x7c8e17` 申请 0x3740 B → `0x52ba8d call 0x6832c0` 构造 → `0x52ba94 mov [0xa8b230],eax`；失败分支 `push 0x82615c`（实测 `Failed to instantiate Scenario!`）。`0x6832c0` 体 **180 条** `[0x6832c0,0x683552)`、1 个 c3，体内对 `+0x1180` **零**引用。全 `.text` 写 `[0xa8b230]` 恰 **3** 处（`0x52ba94`/`0x52bab6`/`0x6beb7d`）。⇒ `0x68c030` 的 `mov eax,[ecx+eax*4+0x1180]` 读的是「Init Game 单例内 16 槽 dword 表」，16×4=0x40 B 落 `0x1180..0x11bf` << 对象 0x3740 B，与 House 对象（0x1b0）无关。

**H. +0x1180 表精确口径。** `dword ptr [base + idx*4 + 0x1180]` **写点 12**（`0x5c2dc7`/`0x5c2e83`/`0x5c2ecc`/`0x5d6977`/`0x5d69ca`/`0x5d6a0e`/`0x5d6b4c`/`0x5d6c2f`/`0x5ee761`/`0x5ee8a0`/`0x5ee8ca`/`0x5ee9a7`，基址均取自 `[0xa8b230]`），读点 1（`0x68c030`）；另有 **4** 处 `byte ptr [reg+0x1180]`（`0x4a8759`/`0x4a9485`/`0x4aba5e`/`0x4aba9d`，基址 esi/ebp）与 1 处 `lea ecx,[edx+0x1180]`（`0x5d68ae`）属别的类，禁与单例表混算。

**I. House 容器字段口径订正（推翻 R209 第二段 ㉓「无独立容量常量」）。** `0xa83c98` 是 `DynamicVectorClass<PAVHouseTypeClass>`（RTTI 两基类实测 `.?AV?$DynamicVectorClass@PAVHouseTypeClass@@@@` / `.?AV?$VectorClass@PAVHouseTypeClass@@@@`；析构期 `0x7ea084` 只 1 基类 `VectorClass`）。字段：`+0` vfptr（构造期 `0x7ea064`@`0x4e6ffd`、析构期 `0x7ea084`@`0x4e7028`）、`+4` 元素指针 `[0xa83c9c]`、`+8` 容量 `[0xa83ca0]`、`+0xc` IsAllocated 字节 `[0xa83ca4]`(=1)、`+0xd` 另一字节 `[0xa83ca5]`(=0)、`+0x10` Count `[0xa83ca8]`、`+0x14` 增长步长 `[0xa83cac]`(=0xa)。⇒ **容量字段确实存在**，全 `.text` 仅 **3** 处引用（`0x4e6fec` 写 0 / `0x4e7053` 写 0 / `0x51159d` 读，用于 `0x5115a3 cmp eax,ecx` + `0x5115a5 jl` 决定是否扩容）；「无独立容量常量」只对「常量」二字成立，对「字段」不成立。

**J. 同偏移跨类禁互代第 5 次复现（+0xc4）。** TeamTypeClass 的 `+0xc4` 是「House 指针缓存」，三角闭合 = 装载器 `0x6f1090` 写（`0x6f10f4` 写 0、`0x6f110c` 写 `0x502d30(house_id)` 返回指针）+ 写回器 `0x6f1550` 读（`0x6f1566 mov eax,[esi+0xc4]`，非空走 `[eax+0x34]→[+0xb8]`）+ 清理器 `0x6f1030` 写（`0x6f104f` 条件清零）。全 `.text` 对 `[reg+0xc4]` 的 `mov` 写点 **14** 处，仅 `0x6f104f` 属 TeamTypeClass。

**K. F56 聚合数口径订正。** R209 第二段的「1,394,134 条 / 重同步 97」是 **64KB 分块**产物，换块长即变：单遍整段 **1,394,120 / 66**、16KB 分块 **1,394,218 / 235**、64KB **1,394,134 / 97**、1MB **1,394,120 / 66**。⇒ 指令总数与重同步次数都是**口径相关量**；而**站点数是口径不变量**：10 个 call 目标（`0x5113f0`=3 / `0x5117d0`=33 / `0x510ed0`=22 = 21 call + 1 jmp `0x6f2093` / `0x510f60`=26 / `0x68c030`=1 / `0x5138f0`=8 / `0x513940`=5 / `0x513990`=3 / `0x6f2070`=7 / `0x511850`=0）与 10 个 imm32 目标（`0xa83c98`=8 / `0xa83c9c`=56 / `0xa83ca0`=3 / `0xa83ca4`=1 / `0xa83ca5`=4 / `0xa83ca8`=54 / `0xa83cac`=2 / `0xa8b230`=1293 / `0x8b4124`=19 / `0x8b4130`=20）四口径全等、零差异。

**L. 判据与正反控。** `_r209/m44_suite.py` **41 断言 0 FAIL**（S0 线性口径 1 / S1 构造器 8 / S2 容器构造器 3 / S3 RTTI 5 / S4 虚表 2 / S5 容器字段 8 / S6 单例 4 / S7 装载器 5 / S8 valid8-id2slot 2 / S9 反控 2，含 0x1180 零引用与 `[ebx+0x1a9..]` 零写两条反控）；`_r209/m45_suite.py` **17 断言 0 FAIL**（S10..S26）。自错 3 条 0 进结论：E9（把 `0x511850` 递归体写成 671 条，实为 684 —— 递归未跟随早退分支尾部）、E10（把数值键的 `fld/fstp` 配对写成 26 组同偏移，实为 7 double + 19 float 两类）、E11（把 `+0x1180` 的 byte 写点 4 处混入 dword 表，得 16 而非 12）。

**M. 落盘与门禁。** R14_COMMON 本节 **CR 保持 1081**；GOAL **§1294 CR 保持 337**；LEAD_LOCK **QZL→QZM CR 保持 137**；STATUS_BOARD 第 208 轮第六段 **CR 保持 0**（开局 255 行 < 260 未归档，ARCH CR 保持 2952）。FACT_INDEX 升 **V611**（`346891 → 353909 B`，sha `5b44a9f6…` → `ec3ccb12…`），**先写版本目录后改指针**；`facts_floors.py` 四值重钉（MASTER `01bfd09b…`→`7b0d527b…`）、`gate_runner.py` 的 `LEDGER` 与 `FACT_INDEX_CURRENT.md` 三值同步。备份均在 `R17_LEAD_BASELINE/` 以 `wx` 独占创建。
'''
S1294 = '''## §1294 · R209 第三段（2026-11-29）· House slot[25]=0x511850 38 键全表 + 全局单例 0xa8b230 身份定案 + 容器容量字段订正 + F56 聚合数口径订正

一 · **slot[25] 体界（新取得）**：`0x7eab58` 连续 `.text` 槽 27 个，`slot[25]=0x511850`、`slot[26]=0x410b90`；`0x511850` 体 **684 条** `[0x511850,0x512165)`、2 个 `ret 4`（`0x512157` 早退 `al=0`、`0x512162` 主体 `al=1`），线性首 `ret` 在第 677 条；全 `.text` 直接 call 该函数 **0** 处 ⇒ 唯一入口是虚表槽。同槽位在 `0x7f47d0`（TeamTypeClass）是 `0x6f1090`，同槽号不同函数，禁互代。

二 · **38 键全表**：Suffix / ParentCountry / Color / Prefix / Firepower / Groundspeed / Airspeed / Armor / ROF / Cost / BuildTime / Multiplay / MultiplayPassive / WallOwner / SmartAI / ArmorInfantryMult / ArmorUnitsMult / ArmorAircraftMult / ArmorBuildingsMult / ArmorDefensesMult / CostInfantryMult / CostUnitsMult / CostAircraftMult / CostBuildingsMult / CostDefensesMult / SpeedInfantryMult / SpeedUnitsMult / SpeedAircraftMult / BuildTimeInfantryMult / BuildTimeUnitsMult / BuildTimeAircraftMult / BuildTimeBuildingsMult / BuildTimeDefensesMult / IncomeMult / VeteranInfantry / VeteranUnits / VeteranAircraft / Side。

三 · **26 数值键两类落位**：7 个 double 落 `+0xc8/+0xd0/+0xd8/+0xe0/+0xe8/+0xf0/+0xf8`（步长 8，对应 Firepower/Groundspeed/Airspeed/Armor/ROF/Cost/BuildTime）；19 个 float 落 `+0x100..+0x148`（步长 4，Armor 五族 / Cost 五族 / Speed 三族 / BuildTime 五族 / IncomeMult）。读入器 `0x5283d0` 26 次调用；每键读入前 `mov edx,[ebx+off+4]` + `mov eax,[ebx+off]` 取旧 8 字节作默认实参。

四 · **4 布尔键读-改-写**：Multiplay→`+0x1a5`、MultiplayPassive→`+0x1a6`、WallOwner→`+0x1a7`、SmartAI→`+0x1a8`，走 `0x5295f0`；每键先取旧值再回写 ⇒ 默认值 = 旧值。

五 · **Side 键跨类旁路**：`0x512096 push 0x817334("Side")` → `0x51209e call 0x4756f0`（体 50 条 `[0x4756f0,0x475792)` / 3 个 `ret 0xc`）：`0x528a10` 读串 → `0x6a46d0` 名转 id → 未命中新建并入全局数组（`[0x8b4124]` 2 写 / `[0x8b4130]` 4 写，与 House 数组 2+4 同构）；House 侧只把下标落 `[ebx+0xbc]`。

六 · **全局单例 0xa8b230 身份定案（本条推翻本台账 §1293 第四项「House 建索引数组」的表述）**：构造链 `0x48cccf call 0x52ba60` → 栈探测 `0x7ca650(0x2f30)` → `push "Init Game"` + `0x4068e0` → `0x7c8e17(0x3740)` → `0x52ba8d call 0x6832c0`（体 180 条 `[0x6832c0,0x683552)`，体内对 `+0x1180` 零引用）→ `0x52ba94 mov [0xa8b230],eax`；失败串 `Failed to instantiate Scenario!`。写 `[0xa8b230]` 全 `.text` 3 处。⇒ `0x68c030` 读的 `[ecx+eax*4+0x1180]` 属「Init Game 对象 0x3740 B 内 16 槽 dword 表」，与 House 0x1b0 无关。

七 · **+0x1180 表口径**：dword 写 **12** 处（0x5c2dc7/0x5c2e83/0x5c2ecc/0x5d6977/0x5d69ca/0x5d6a0e/0x5d6b4c/0x5d6c2f/0x5ee761/0x5ee8a0/0x5ee8ca/0x5ee9a7）、读 1 处（0x68c030）；另有 4 处 byte 写与 1 处 lea 属别的类，禁混算。

八 · **容器容量字段订正**：`0xa83c98` 是 `DynamicVectorClass<PAVHouseTypeClass>`（构造期 vfptr `0x7ea064`、析构期 `0x7ea084`，后者 1 基类 `VectorClass`）；字段 `+4` 指针 / `+8` 容量 `[0xa83ca0]` / `+0xc` IsAllocated / `+0xd` 标志 / `+0x10` Count / `+0x14` 步长 0xa。容量字段**存在**且仅 3 处引用（0x4e6fec / 0x4e7053 写 0、0x51159d 读，配合 `0x5115a3 cmp`+`0x5115a5 jl` 决策扩容）。

九 · **同偏移跨类禁互代第 5 次复现**：TeamTypeClass `+0xc4` = House 指针缓存（装载器 `0x6f10f4` 写 0 / `0x6f110c` 写 `0x502d30` 返回；写回器 `0x6f1566` 读；清理器 `0x6f104f` 条件清零）。全 `.text` `[reg+0xc4]` 写点 14，仅 1 处属该类。

十 · **F56 口径订正**：同一实现四口径实测 —— 单遍整段 1,394,120 条 / 66 处；16KB 分块 1,394,218 / 235；64KB 分块 1,394,134 / 97；1MB 分块 1,394,120 / 66。⇒ 聚合数是口径相关量，站点数是口径不变量（10 call + 10 imm 目标四口径全等）。

十一 · **判据**：`_r209/m44_suite.py` 41 断言 0 FAIL + `_r209/m45_suite.py` 17 断言 0 FAIL，含 0x1180 零引用与 `[ebx+0x1a9..]` 零写反控；自错 3 条 0 进结论（E9 递归体 671→684、E10 fld/fstp 配对 26→7+19、E11 0x1180 byte 写混入 dword 表 16→12）。

十二 · **落盘与门禁**：R14_COMMON §2.244 CR 保持 1081；本台账 CR 保持 337；LEAD_LOCK QZL→QZM CR 保持 137；STATUS_BOARD 第六段 CR 保持 0（开局 255 行，ARCH CR 保持 2952）。FACT_INDEX 升 V611（346891→353909 B，sha `5b44a9f6…`→`ec3ccb12…`），先写目录后改指针；`facts_floors.py` 四值重钉（MASTER `01bfd09b…`→`7b0d527b…`）、`gate_runner.py` 与 `FACT_INDEX_CURRENT.md` 同步；三件门禁实跑 exit 0。
'''
SBOARD = '''## 🟢 R17 第 208 轮 · 第六段（2026-11-29）· House slot[25]=0x511850 INI 装载器 38 键全表（7 double + 19 float + 4 bool + 4 str + 三 Veteran helper + Side 旁路）+ 全局单例 0xa8b230 身份定案（Init Game 0x3740 B，构造链 0x52ba60→0x6832c0）+ House 容器容量字段口径订正 + 0xc4 同偏移跨类第 5 次复现（14 写点）+ 🟡 E12 订正（聚合指令数随扫描口径漂移：1,394,120/66 vs 1,394,134/97 vs 1,394,218/235）

- **slot[25] 体界**：`0x7eab58` 连续 `.text` 槽 **27** 个，`slot[25]=0x511850`、`slot[26]=0x410b90`；`0x511850` 体 **684 条** `[0x511850,0x512165)`、**2 个 `ret 4`**（`0x512157` 早退 `al=0` / `0x512162` 主体 `al=1`），线性首 `ret` 在第 677 条（递归多 7 条 = 早退后线性不可达尾部）；全 `.text` 直接 `call 0x511850` **0 处** ⇒ 唯一入口是虚表槽。同槽位在 `0x7f47d0` 是 `0x6f1090`，同槽号不同函数。
- **38 键全表（按体内出现序）**：Suffix / ParentCountry / Color / Prefix / Firepower / Groundspeed / Airspeed / Armor / ROF / Cost / BuildTime / Multiplay / MultiplayPassive / WallOwner / SmartAI / ArmorInfantryMult / ArmorUnitsMult / ArmorAircraftMult / ArmorBuildingsMult / ArmorDefensesMult / CostInfantryMult / CostUnitsMult / CostAircraftMult / CostBuildingsMult / CostDefensesMult / SpeedInfantryMult / SpeedUnitsMult / SpeedAircraftMult / BuildTimeInfantryMult / BuildTimeUnitsMult / BuildTimeAircraftMult / BuildTimeBuildingsMult / BuildTimeDefensesMult / IncomeMult / VeteranInfantry / VeteranUnits / VeteranAircraft / Side。
- **26 数值键两类**：**7 个 double** 落 `+0xc8/+0xd0/+0xd8/+0xe0/+0xe8/+0xf0/+0xf8`（步长 8）＝ Firepower/Groundspeed/Airspeed/Armor/ROF/Cost/BuildTime；**19 个 float** 落 `+0x100..+0x148`（步长 4）＝ Armor 五族 / Cost 五族 / Speed 三族 / BuildTime 五族 / IncomeMult。读入器 `0x5283d0` 调用 **26** 次；每键读入前 `mov edx,[ebx+off+4]` + `mov eax,[ebx+off]` 取旧 8 字节作默认实参。
- **4 布尔键读-改-写**：Multiplay→`+0x1a5`、MultiplayPassive→`+0x1a6`、WallOwner→`+0x1a7`、SmartAI→`+0x1a8`，走 `0x5295f0`；每键先取旧值再回写 ⇒ 默认值 = 旧值。
- **4 字符串键 + 3 Veteran helper**：Suffix→`lea edx,[ebx+0x1a0]`；ParentCountry→`lea edi,[ebx+0x98]`+`0x7c91d0`；Color→`0x474a90` 后 `mov [ebx+0xc0],eax`；Prefix→`mov byte [ebx+0x1a4],cl`；VeteranInfantry/Units/Aircraft 各走独立 helper（`0x512dc0`/`0x513190`/`0x513560`）+ `0x7c9cc2`。
- **Side 键跨类旁路**：`0x512096 push 0x817334` → `0x51209e call 0x4756f0`（体 **50 条** `[0x4756f0,0x475792)` / **3 个 `ret 0xc`**）：读串 → `0x6a46d0` 名转 id → 未命中新建并入全局数组（`[0x8b4124]` **2** 写 / `[0x8b4130]` **4** 写，与 House 数组 2+4 同构）；House 侧只把下标落 `[ebx+0xbc]`。
- **全局单例 0xa8b230 身份定案（推翻 §2.243 ㉓「House 建索引数组」）**：`0x48cccf call 0x52ba60` → 栈探测 `0x7ca650(0x2f30)` → `push "Init Game"`+`0x4068e0` → `0x7c8e17(0x3740)` → `0x52ba8d call 0x6832c0`（体 **180 条** `[0x6832c0,0x683552)`、体内对 `+0x1180` **零**引用）→ `0x52ba94 mov [0xa8b230],eax`；失败串 `Failed to instantiate Scenario!`。写 `[0xa8b230]` 全 `.text` **3** 处。⇒ `0x68c030` 的 `[ecx+eax*4+0x1180]` 属「Init Game 对象 0x3740 B 内 16 槽 dword 表」（0x1180..0x11bf << 0x3740），与 House 0x1b0 无关。
- **+0x1180 表精确口径**：`dword ptr [base+idx*4+0x1180]` 写 **12** 处（`0x5c2dc7`/`0x5c2e83`/`0x5c2ecc`/`0x5d6977`/`0x5d69ca`/`0x5d6a0e`/`0x5d6b4c`/`0x5d6c2f`/`0x5ee761`/`0x5ee8a0`/`0x5ee8ca`/`0x5ee9a7`）、读 **1** 处（`0x68c030`）；另有 **4** 处 `byte ptr [reg+0x1180]` 与 **1** 处 `lea` 属别的类，禁混算。
- **容器容量字段订正**：`0xa83c98`=`DynamicVectorClass<PAVHouseTypeClass>`（构造期 vfptr `0x7ea064`、析构期 `0x7ea084` 只 1 基类 `VectorClass`）；`+8` 容量 `[0xa83ca0]` **确实存在**且仅 **3** 处引用（`0x4e6fec`/`0x4e7053` 写 0、`0x51159d` 读，配合 `0x5115a3 cmp`+`0x5115a5 jl` 决策扩容）。⇒「无独立容量常量」只对「常量」成立，对「字段」不成立。
- **同偏移跨类禁互代第 5 次复现（+0xc4）**：TeamTypeClass `+0xc4` = House 指针缓存三角（装载器 `0x6f10f4` 写 0 / `0x6f110c` 写 `0x502d30` 返回；写回器 `0x6f1566` 读后走 `[eax+0x34]→[+0xb8]`；清理器 `0x6f104f` 条件清零）；全 `.text` `[reg+0xc4]` 写点 **14**，仅 1 处属该类。
- **🟡 E12 口径订正（本轮最重）**：R209 第二段的「全 .text 1,394,134 条 / 重同步 97 处」是 **64KB 分块**产物，换块长即变 —— 单遍整段 **1,394,120 / 66**、16KB **1,394,218 / 235**、64KB **1,394,134 / 97**、1MB **1,394,120 / 66**。⇒ 聚合指令数与重同步次数均为**口径相关量**，报数必须声明块长与重同步规则；而**站点数是口径不变量**（10 call + 10 imm 目标四口径全等、零差异），历史站点计数可继续沿用。
- **判据**：`_r209/m44_suite.py` **41 断言 0 FAIL** + `_r209/m45_suite.py` **17 断言 0 FAIL**（含 `0x1180` 零引用、`[ebx+0x1a9..]` 零写两条反控）；全程 `md.disasm(count=1)` 递归定体 + `disasm_lite` 分块流式，无整段 `detail=True`，无孤儿进程；`gamemd.exe` sha256 `73201cc0…3476`。
- **跨家族**：exec `#632`（hy4，13 回合 / 3.63 分 / 无 OVERTIME / FAILS=0）T1–T8 八项独立复现，与主会话 147/0x511648/2×c20400 全一致；exec `#634`（hy4，50 回合 / 6.0 分 / **有 OVERTIME**）T1–T8 复现 38 键与 684 条体界，FAILS=0；审计 `#633`（deepseek，26 回合 / 18.42 分 / **有 OVERTIME**，预算 10 分）TRUE 11 / FALSE 0 / PARTIAL 2，**2 条订正全部成立并采纳**（A8：`0x7f47d0` slot[26]=`0x6f1550` 而非 `0x410b90`；A13：聚合数口径相关、站点数吻合）。自错 **3** 条 0 进结论：E9（`0x511850` 递归体 671→684）、E10（数值键 `fld/fstp` 配对 26→7+19）、E11（`0x1180` byte 写混入 dword 表 16→12）。
- **落盘**：R14_COMMON **§2.244 CR 保持 1081**；GOAL **§1294 CR 保持 337**；LEAD_LOCK **QZL→QZM CR 保持 137**；STATUS_BOARD 第 208 轮第六段 **CR 保持 0**（开局 **255 行 < 260** 未触发归档，ARCH **CR 保持 2952**）。FACT_INDEX 升 **V611**（`346891 → 353909 B`，sha `5b44a9f6…` → `ec3ccb12…`），**先写版本目录后改指针**；`facts_floors.py` 四值重钉（MASTER `01bfd09b…`→`7b0d527b…`）、`gate_runner.py` 的 `LEDGER` 与 `FACT_INDEX_CURRENT.md` 三值同步。备份均在 `R17_LEAD_BASELINE/` 以 `wx` 独占创建。
- **门禁**：`check_disc` 31 项 PASS exit 0（C19 `ec3ccb12…`/353909/V611、C20 三路一致）；`facts_floors` D0–D10 全绿 exit 0（D8 353909 ≥ 353909、D9 `7b0d527b…`、D10 指针 sha/字节一致）；`gate_runner` G1=G2=G3=ok exit 0。`C16` 未钉节 1（`2.243`）→ 本轮新增 `2.244` 达 **2** 恰等于 `C16_UNPINNED_MAX=2`，不重钉（235 节实测 / 234 已钉）。
- **下轮待办**：① `0x512dc0`/`0x513190`/`0x513560` 三个 Veteran helper 的完整键集与写入目标结构（本轮只证「不写 [ebx+off] 标量槽」）；② `0x6a46d0`/`0x6a4550` 的 Side 名转 id 与新建路径（含 `[0x8b4124]` 数组元素结构与容量字段）；③ `0x474a90`（Color 解析）与 `0x51193d` 到达面；④ `0x511850` 早退分支 `0x512157` 的触发条件（哪条 `0x410a60` 前置返回 al=0）；⑤ `0x6832c0` 里 `+0x11e4`（44 处读）与 `+0x1180` 表的写入者归属（是否同属 0x5c../0x5d../0x5ee.. 三族函数）；⑥ 门禁侧：C11 十二个永不 FAIL id（3/4/22/27/28）来历、C20 realpath/inode 一致性、C7 三死分支自然真实行。禁止元审计跑偏；已判死线继续禁投。
'''
SLOCK = '''═════════════════════════════════════════════════════════════════════════════
QZM · R209 第三段（2026-11-29）· House slot[25]=0x511850 38 键全表 + 单例 0xa8b230 身份 + 容器容量字段订正 + E12 口径订正
═════════════════════════════════════════════════════════════════════════════

**QZM1. 体界.** `0x511850` 体 **684 条** `[0x511850,0x512165)`、**2 个 `ret 4`**（`0x512157` 早退 `al=0` / `0x512162` 主体 `al=1`）；线性首 `ret` 第 677 条。全 `.text` 直接 `call 0x511850` **0** 处。

**QZM2. 槽位.** `0x7eab58` 连续 `.text` 槽 **27**；`slot[25]=0x511850`、`slot[26]=0x410b90`。`0x7f47d0` 的 `slot[25]=0x6f1090`、`slot[26]=0x6f1550` —— 同槽号不同函数，禁互代。

**QZM3. 38 键.** 出现序：Suffix / ParentCountry / Color / Prefix / Firepower / Groundspeed / Airspeed / Armor / ROF / Cost / BuildTime / Multiplay / MultiplayPassive / WallOwner / SmartAI / 五族 Armor*Mult / 五族 Cost*Mult / 三族 Speed*Mult / 五族 BuildTime*Mult / IncomeMult / VeteranInfantry / VeteranUnits / VeteranAircraft / Side。

**QZM4. 数值键两类.** **7 double** `+0xc8..+0xf8` 步 8（Firepower/Groundspeed/Airspeed/Armor/ROF/Cost/BuildTime）；**19 float** `+0x100..+0x148` 步 4；读入器 `0x5283d0` **26** 次；默认值 = 旧 8 字节（`mov edx,[ebx+off+4]` + `mov eax,[ebx+off]`）。

**QZM5. 布尔键.** Multiplay `+0x1a5` / MultiplayPassive `+0x1a6` / WallOwner `+0x1a7` / SmartAI `+0x1a8`，走 `0x5295f0` 4 次，读-改-写。

**QZM6. 字符串键.** Suffix→`+0x1a0`；ParentCountry→`+0x98`（`0x7c91d0`）；Color→`+0xc0`（`0x474a90`）；Prefix→`+0x1a4`。VeteranInfantry/Units/Aircraft 走 `0x512dc0`/`0x513190`/`0x513560` + `0x7c9cc2`。

**QZM7. Side 旁路.** `0x51209e call 0x4756f0`（体 **50 条** `[0x4756f0,0x475792)` / **3 个 `ret 0xc`**）：`0x528a10` 读串 → `0x6a46d0` 名转 id → 未命中 `push 0xb4` + `0x7c8e17` + `0x6a4550` 新建并入 `[0x8b4124]`/`[0x8b4130]`（写点 **2+4=6**，与 House 数组 2+4 同构）；House 侧落 `[ebx+0xbc]`。

**QZM8. 单例 0xa8b230.** `0x48cccf call 0x52ba60` → `0x7ca650(0x2f30)` → `"Init Game"`+`0x4068e0` → `0x7c8e17(0x3740)` → `0x52ba8d call 0x6832c0` → `0x52ba94` 存指针；失败串 `Failed to instantiate Scenario!`。`0x6832c0` 体 **180 条** `[0x6832c0,0x683552)`，体内 `+0x1180` **零**引用。写 `[0xa8b230]` 全 `.text` **3** 处（`0x52ba94`/`0x52bab6`/`0x6beb7d`）。

**QZM9. +0x1180 表.** dword 写 **12**（0x5c2dc7/0x5c2e83/0x5c2ecc/0x5d6977/0x5d69ca/0x5d6a0e/0x5d6b4c/0x5d6c2f/0x5ee761/0x5ee8a0/0x5ee8ca/0x5ee9a7），读 **1**（`0x68c030`）；另有 byte 写 **4**、`lea` **1** 属别的类。16 槽 × 4 B = 0x40 落 `0x1180..0x11bf` << 对象 0x3740 B。

**QZM10. 容器字段订正.** `0xa83c98`=`DynamicVectorClass<PAVHouseTypeClass>`；`+8` 容量 `[0xa83ca0]` 存在、仅 **3** 处引用（`0x4e6fec`/`0x4e7053` 写 0；`0x51159d` 读配合 `0x5115a3 cmp`+`0x5115a5 jl`）。`+0xc4` 同偏移跨类第 5 次复现：全 `.text` `[reg+0xc4]` 写 **14** 处，仅 `0x6f104f` 属 TeamTypeClass。

**QZM11. 🟡 E12 口径订正.** 四口径：单遍整段 **1,394,120/66**；16KB **1,394,218/235**；64KB **1,394,134/97**；1MB **1,394,120/66**。⇒ 聚合数口径相关；站点数为不变量（10 call 目标 + 10 imm 目标四口径全等）。

**QZM12. 跨家族与落盘.** 判据 `_r209/m44_suite.py` **41 断言 0 FAIL** + `_r209/m45_suite.py` **17 断言 0 FAIL**。exec **#632**（hy4 / 13 回合 / 3.63 分 / 无 OVERTIME / FAILS=0）；exec **#634**（hy4 / 50 回合 / 6.0 分 / **OVERTIME** / FAILS=0）；审计 **#633**（deepseek / 26 回合 / 18.42 分 / **OVERTIME**）TRUE 11 / FALSE 0 / PARTIAL 2，2 条订正全部采纳（slot[26]、聚合数口径）。自错 3 条 0 进结论：E9（671→684）、E10（26→7+19）、E11（16→12）。R14_COMMON §2.244 CR 保持 **1081**；GOAL §1294 CR 保持 **337**；本段 **QZM** CR 保持 **137**；STATUS_BOARD 第六段 CR 保持 **0**（开局 255 行 < 260，ARCH CR 保持 **2952**）。FACT_INDEX 升 **V611**（346891→353909 B，sha `5b44a9f6…`→`ec3ccb12…`），先写目录后改指针；`facts_floors.py` 四值重钉、`gate_runner.py` 与 `FACT_INDEX_CURRENT.md` 同步；三门 exit 0。
'''
BLOCKS={'R14':S244,'GOAL':S1294,'LOCK':SLOCK,'BOARD':SBOARD}
# ---------- 预检 ----------
for k,(p,cr,name) in FILES.items():
    b=open(p,'rb').read()
    ck('%s 旧 sha 匹配'%k,hashlib.sha256(b).hexdigest()==EXPECT_SHA[k],hashlib.sha256(b).hexdigest()[:16])
    ck('%s 旧 CR==%d'%(k,cr),b.count(b'\r')==cr,b.count(b'\r'))
    blk=BLOCKS[k]
    print('   NOTE %s 追加块含反引号 %d 处（四件套允许；仅调度卡禁）'%(k,blk.count('`')))
    ck('%s 追加块全 LF 且以空行结尾'%k,'\r' not in blk and blk.endswith('\n'))
ck('BOARD 行数 <260 无需归档',len(open(FILES['BOARD'][0],'rb').read().split(b'\n'))-1<260,
   len(open(FILES['BOARD'][0],'rb').read().split(b'\n'))-1)
if fails: print('[ABORT-before-write]',fails); raise SystemExit(1)
# ---------- 写入 ----------
for k,(p,cr,name) in FILES.items():
    b,dst=bak(p,name)
    ck('%s 备份 wx 独占创建'%k,os.path.exists(dst),dst)
    ck('%s 备份与原文逐字节相等'%k,open(dst,'rb').read()==b)
    old=b
    new=old+BLOCKS[k].encode('utf-8')
    # 一次性写入（tmp + replace）
    tmp=p+'.r209s3tmp'
    with open(tmp,'wb') as f: f.write(new)
    os.replace(tmp,p)
    back=open(p,'rb').read()
    ck('%s 回读逐字节一致'%k,back==new)
    ck('%s 回读 CR 保持 %d'%(k,cr),back.count(b'\r')==cr,back.count(b'\r'))
    ck('%s 回读字节增长'%k,len(back)>len(old),(len(old),len(back)))
    print('   %s %d -> %d B'%(k,len(old),len(back)))
b=open(FILES['BOARD'][0],'rb').read()
ck('BOARD 总行数 <=300',len(b.split(b'\n'))-1<=300,len(b.split(b'\n'))-1)
for k,(p,cr,name) in FILES.items():
    s=open(p,'rb').read().decode('utf-8')
    if k=='R14': ck('R14 含 §2.244 标题',s.count('## 2.244 ·')==1)
    if k=='GOAL': ck('GOAL 含 §1294 标题',s.count('## §1294 ·')==1)
    if k=='LOCK': ck('LOCK 含 QZM 段',s.count('QZM · R209 第三段')==1)
    if k=='BOARD': ck('BOARD 含第六段标题',s.count('R17 第 208 轮 · 第六段')==1)
print('FAILS=%d'%len(fails))
