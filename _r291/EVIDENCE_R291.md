# R291 证据总表（Lead Session · 第 291 轮）

## 0 · 本轮待回答的问题与判别观察

问题：HouseClass 的 +0x1EC 与 +0x1ED 两个字节的业务名（R290 结转 K①）。

候选解释：
- E1：+0x1ED 是 INI 键 PlayerControl 的落点，+0x1EC 是引擎侧标记。
- E2：两者都只是引擎内部状态，与 INI 无关。

判别观察：若 HouseClass 的 INI 载入成员把字面量 PlayerControl 的布尔读结果直接存进 +0x1ED，**且**存档成员从同一字节写出同名键，则 E1 成立。两条全命中，E1 采纳。

## 1 · 载入侧：HouseClass::Read_INI 0x500b40

| 观测 | 值 |
|---|---|
| 函数身份 | 体内唯一 push 0x824724 = `D:\ra2mdpost\House.CPP`（0x500cd0） |
| this | 0x500b4d `8b d9` mov ebx,ecx |
| 键 PlayerControl | 0x500bbe `68 28 4e 82 00` push 0x824e28（该地址串 = `PlayerControl`） |
| 缺省值 | 0x500bbc `6a 00` push 0 |
| 读取器 | 0x500bd6 `e8 15 8a 02 00` call 0x5295f0（三参布尔读，ret 0xc，全语料 651 调用点） |
| 落点 | 0x500bdd `88 83 ed 01 00 00` mov byte [ebx+0x1ed],al |

同函数键→字段（call 锚定，m35_keys.py 5/0）：
- TechLevel 0x500b95 → 0x500bae dword [ebx+0x1d4]
- Credits 0x500ba6 → 0x500bd0 dword [ebx+0x1dc]（×100：0x500bb9 lea eax,[eax+eax*4] / 0x500bc5 lea edx,[eax+eax*4] / 0x500bcc shl edx,2）

## 2 · 存档侧：HouseClass::SaveToINI 0x501210

132 条指令、唯一调用者 0x5011f3、唯一 ret 0x501398。九键：Country / TechLevel / Credits / IQ / Edge / PlayerControl / Color / Allies / UIName。

| 观测 | 值 |
|---|---|
| 源字节 | 0x5012e1 `8a 83 ed 01 00 00` mov al, byte [ebx+0x1ed] |
| 键字面量 | 0x5012ec `68 28 4e 82 00` push 0x824e28 |
| 写入器 | 0x5012f4 `e8 67 82 02 00` call 0x529560（0x529560 取第三参 → 0x529577 call 0x528660 → 0x52957c ret 0xc） |

双向闭环判据：全语料 `push 0x824e28` 仅 0x500bbe 与 0x5012ec 两处（m45_save.py V2.1）。

## 3 · +0x1ED 与 +0x1EC 的写站点全集（m21_census.py）

+0x1ED（5 处，全 byte，零 dword）：
| 站点 | 字节 | 语义 |
|---|---|---|
| 0x4f56eb | `88 9d ed 01 00 00` | ctor 0x4f54a0，bl=0 清零 |
| 0x500bdd | `88 83 ed 01 00 00` | INI 载入 |
| 0x50a5fb | `c6 85 ed 01 00 00 00` | 0x50a5c0 清 0 |
| 0x68810f | `c6 85 ed 01 00 00 01` | 建屋循环 1 强制置 1（邻 0x688109 写 [0xa83d4c]） |
| 0x68ad18 | `c6 80 ed 01 00 00 01` | 对 [0xa83d4c] 指向房强制置 1 |

+0x1EC（6 byte + 7 dword）：
- byte：0x4f56e5 清 / 0x50a5f4 清 / 0x64c9f4 清 / 0x6880ad 置 1 / 0x6881b1 清 / 0x68ad0c 置 1
- dword：0x5f7134 / 0x5f8bea / 0x5f92b5 / 0x6112ec / 0x665916 / 0x669805 / 0x6f2cd5 —— 全落非 HouseClass 函数（0x665650 分配 0x18c0、字段写到 0x18b8、无 +0x15ff4 / +0x1602a，m29 / m26 实测）⇒ 跨类偏移复用

## 4 · 0x50a5c0 = 把房转为电脑控制

0x50a5d0 / 0x50a5dc 先读两标志，皆非 0 即返回；否则 0x50a5f4 + 0x50a5fb 双清零，0x50a628 压字面量 0x824fd8 = `Computer`，0x50a62e call 0x7c91d0 改房名。唯一调用者 0x5f031a（宿主 0x5f0180，体内含 NullDlg.CPP 字面量），紧随 0x5f02f8 的 `0xa8da84` 计数递减与 0x5f0300..0x5f0316 的数组左移。⇒ 双清零是「把该房从玩家侧摘除」。

## 5 · 0x50b730 = 0x50b6f0 的兄弟谓词（139 直接调用点）

| 模式 [0xa8b238] | 0x50b6f0（217 调用点） | 0x50b730（139 调用点） |
|---|---|---|
| == 0 | `byte[ecx+0x1ec] \|\| byte[ecx+0x1ed]` 返 0/1 | 同左，返 0/1 |
| != 0 | `ecx == [0xa83d4c]` 返 0/1（0x50b716/0x50b71e/0x50b720） | 直接返回 `byte[ecx+0x1ec]` 本身（0x50b73d jne 0x50b752 裸 ret） |

0x50b730 体内 0 处 [0xa83d4c] 引用（m34_final M2.2 反控）。

## 6 · 订正 R290：0xa8da74 是 133 字节场景房描述符向量，不是 HouseClass 名册

容器布局（与 0xa80228 同构但对象不同）：Items 0xa8da78 / Capacity 0xa8da7c / Count 0xa8da84 / Growth 0xa8da88。

插入 0x5b7090：
- 0x5b70ac `68 85 00 00 00` push 0x85（**133 字节**，非 HouseClass 的 0x160b8）
- 0x5b70bb call 0x7c8e17 分配
- 0x5b70d3 call 0x53ecb0（子对象 +0x28）
- 0x5b70e0 call 0x735060（0xa8b380 串转宽名落描述符首部）
- 0x5b70ea `89 46 4b` mov [esi+0x4b],eax（eax=[0xa8b3ac]）
- 0x5b70f3 `89 4e 53` mov [esi+0x53],ecx（ecx=[0xa8b394]）
- 0x5b70f6 `89 5e 73` mov [esi+0x73],-1
- 容量不足 0x5b7130 `ff 52 08` call [edx+8]；0x5b7140 Count++；0x5b714c `89 04 82` mov [ecx+eax*4],esi

析构 0x5c6120：逐元素 0x5c6134 call 0x7c8b3d 释放，再 0x5c6148 call [edx+0xc]。

建屋循环 1（0x687f5d..0x688146）遍历该描述符向量：
- 0x687f2d `83 79 4b fd` cmp [ecx+0x4b],-3 筛无效项
- 0x687f81 `39 53 53` cmp [ebx+0x53],edx 取 +0x53 **最小者**（不是「取第 0 项」）
- 0x687f88 存命中索引 → 0x687fa0 取描述符 → 0x687fb4 读 +0x4b
- 0x687fb7 + 0x687fbd 查 HouseType 表 0xa83c9c（全语料仅 0x4e6fe7 / 0x4e7047 两写站点）
- 0x687fc3 call 0x4f54a0 构造 HouseClass（分配 0x160b8）
- 0x6880ad 置 +0x1ec=1
- 0x688094 lea [ebp+0x1602a] + 0x68809c call 0x7ca422 拷显示名

HouseClass 名册仍是 0xa80228（R290 B 段直证不变）。

## 7 · 循环 2 终止条件（采纳审计订正）

0x688161 jge / 0x68816c je / 0x688175 je 三条跳转落点 0x6882c2 是**回边前缀**而非出口：0x6882c2 `83 c3 04` add ebx,4 / 0x6882c5 `81 fb bc b2 a8 00` cmp ebx,0xa8b2bc / 0x6882cb `0f 8c 8c fe ff ff` jl 0x68815d。⇒ 上界是常量 8 槽（0xa8b2bc − 0xa8b29c = 0x20），计数 0xa8b274 只决定空转次数。

## 8 · 复算清单

| 脚本 | 结果 |
|---|---|
| m14_verify.py | 19 PASS / 1 FAIL（FAIL 为本方判据写错，改 call 锚定口径后由 m35_keys 重测） |
| m21_census.py | 逐站穷举三偏移宽度与归属，无断言，输出全表 |
| m27_audit_recalc.py | 13 PASS / 0 FAIL |
| m34_final.py | 17 PASS / 0 FAIL（含 4 条反控） |
| m35_keys.py | 5 PASS / 0 FAIL |
| m43_final2.py | 13 PASS / 1 FAIL（FAIL 亦本方判据错：push 0x824e28 实为 2 处，由此发现存档侧） |
| m45_save.py / m46_savefn.py / m44_secondpc.py | 4+ PASS / 0 FAIL（存档侧闭环） |

反控四条全过：0x50b6f0 体内不含 0xa8da78；+0x1ef 不被 +0x1ec 后缀扫描误命中；+0x1ed 无 dword 对象写；0x5295f0 有 651 直接调用点。

基座：gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476、insn.tsv 1392706 行。调用点计数 0x5295f0=651 / 0x4f54a0=8 / 0x50b6f0=217 / 0x50b730=139 / 0x500b40=3 / 0x687f10=2 / 0x50c170=8。

防 OOM：全程只读 _r281_lead/insn.tsv，未重扫 .text、未开 detail、无孤儿进程（ps 复查仅系统服务）。

## 9 · 子代理

| 任务 | 模型/角色 | 结果 |
|---|---|---|
| #1072 R291_A_PLAYERCONTROL | hy4flash-free / exec，申请 80 轮 | 预算内仅产出 a_probe.py，无 A_REPORT.md；该卡全部命题由主会话 m35/m45/m46 自证完成 |
| #1073 R291_B_1EC_LOOPS | hy4flash-free / exec，申请 80 轮 | 交付 B_REPORT.md：P1/P2/P3/P5 CONFIRMED、P4 PARTIAL；独立测得循环 2 上界为 0xa8b2bc 常量、0x6880f8 门控等价于「命中索引为 0」 |
| #1074 R291_C_AUDIT | deepseek-v4.1-flash / audit，上限 50 轮 | 交付 AUDIT_REPORT.md：P1/P4 CONFIRMED、P2/P3 PARTIAL；两条订正已由 m27 复算采纳 |

三卡均无 OVERTIME。

## 10 · 未取得

1. +0x1EC 业务名（已排除「场景房标记」，倾向「玩家侧控制位」，需 0x68ad0c 与 0x64c9f4 调用上下文）。
2. 0x1ee 六写者（0x4f7870 / 0x6dd8b0 / 0x6e1cc0 / 0x6e9050 / 0x6edca0 / 0x7393c0）类归属。
3. 133 字节描述符完整字段表（现仅 +0x00 宽名 / +0x28 子对象 / +0x4b / +0x53 / +0x73）。
4. 0x4752ad 用 -1 当移位位数是否有意。
