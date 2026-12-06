# R254-A1 只读跨家族审计报告（role=audit, family=deepseek, model=work/cn:deepseek-v4.1-flash）

目标：ra2bench/gamemd.exe  4825360 B  sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
段表（实测）：.text 0x401000/0x3df38d  .rdata 0x7e1000/0x30074  .data 0x812000/0x367be4  .rsrc 0xb7a000  .detour 0xb93000
方法：pefile 映射 → .rdata 4 字节步长枚举 COL → COL+4=V → 从 V 起连续 .text dword 计槽。
全部数字来自自写脚本，未引用 _r253 产物数字（lawA 只用于对称差比较）。

## 逐条实测

| 断言 | 实测 | 判定 |
|---|---|---|
| A1 | COL 有效位置（.rdata，stride4）=1214，stride1 扫描亦为 1214（无错位别名）；V=p+4 1214 个；与 extent.lawA 键集合对称差=0；随机 200 个非命中位置严格判定命中=0 | CONFIRMED |
| A2 | TD 在 .data 的=1214；TD 仅限 .rdata 可解析表数=0 | CONFIRMED |
| A3 | 槽总数=14044；最大=344 且 V=0x7f5c70；槽数 0 的表=0 | CONFIRMED |
| A4 | 槽域 dword 位置 14044，去重后 14044 | CONFIRMED |
| A5 | 终止词=0：186；=某 COL 地址：979（且全部恰为**紧邻下一张表**的 COL，0 例外）；section：.rdata 979 / .data 4 / 段外(含0) 231(=186 零 + 45 非段内)；数值去重 1025 | CONFIRMED |
| A6 | 槽域结束→下一个 COL 指针位置 距离==0：979；槽数+1 后该计数=7 | CONFIRMED |
| A7 | 命名表 1214；不同名 954；≥2 次名 94 组占 354 张（组规模 2:10,3:6,4:76,5:1,7:1） | CONFIRMED |
| A8 | voff 全为 4 的倍数；voff==0 的表 954（=不同名数，每名恰 1 张）；voff 全集 {0,4,8,12,24,36,40,44,1728,21784}；21784 出现 3 次 | CONFIRMED |
| A9 | 94 组内 voff 两两不同 94/94；按地址升序严格降序 91/94；每组地址末张 voff==0 94/94 | CONFIRMED |
| A10 | 见下，**核心数字不复算** | PARTIAL/REFUTED |

## A10 展开（唯一矛盾点）

严格按卡面规则（`mov dword ptr [reg+disp], imm`，reg∉{esp,ebp}，无 index，imm∈V）：
- 存点 **4051** 条（不是 4394），覆盖表 **1073** 张（不是 1171），disp==voff **3735** 条 = **92.20%**（不是 85.05%）
- disp==voff+4：**5** 条 = 0.12%（此项与卡一致）
- voff 随机打乱 1000 次：均值 **0.5480**（区间 0.4895–0.5947），不是 0.49

4394 / 1171 / 3737 的可复现来源（我逆向出他们的口径）：
- 4051 + **341** 条 `mov dword ptr [绝对地址], imm`（mod=00 r/m=101，capstone 里 `mem.base==0`——它既不是 esp 也不是 ebp，所以通过了"reg 不是 esp/ebp"的朴素判断，实际是全局变量写，不是构造函数的 `this+disp`）= 4392，表数恰为 1171；
- 再 + **2** 条字节巧合 = 4394：0x535a60（宿主指令 0x535a5f `add bh,al`，偏移 +1）、0x556510（宿主 0x55650f `add bh,al`，偏移 +1），两者 `c7 ... <imm32>` 字节签名落在指令内部，且 disp=0=voff 恰好"命中"→ 3735+2=3737，3737/4394=85.05%。
- 即 4394 中 341 条（7.8%）不是 `[reg+disp]` 形式，2 条（0.05%）不是指令起点。

口径敏感性（同一套解码，只改包含规则）：

| 规则 | n | 覆盖表 | disp==voff | 占比 | 打乱均值 |
|---|---|---|---|---|---|
| 卡面规则（reg∉{esp,ebp}，无 index） | 4051 | 1073 | 3735 | 92.20% | 0.5480 |
| +绝对地址(base=none) | 4392 | 1171 | 3735 | 85.04% | 0.5054 |
| +2 条字节巧合 | 4394 | 1171 | 3737 | 85.05% | — |
| 全部 base（含 esp/ebp） | 5729 | 1212 | 3886 | 67.83% | 0.406 |

打乱基线偏高的原因（说明 0.49 这个对照不成立）：2741/4392（62%）存点 disp==0，而 954/1214（79%）的表 voff==0，纯随机期望本身就有 ~50%。

## B1 我如何认证"imm 存点是指令立即数"

三重独立认证，取交集：
1. **线性流式反汇编**（capstone `disasm_lite`，`skipdata=True`，64 KB 切片，无 detail）遍历 .text 全部 4,060,045 B → 1,392,592 条指令，0 次重同步；每字节都有指令归属（覆盖字节数 == .text size）。
2. **精确再解码**：候选点用 `disasm(count=1)` 从该地址重解码，要求 `mov / op0=MEM / op1=IMM / base∈GPR / index==0 / disp==匹配 / imm==匹配 / size 一致`。
3. **objdump 地面真值**：`i686-w64-mingw32-objdump -d -M intel`，正则解析 `mov DWORD PTR [reg(±disp)],imm32`，imm∈V。
结果：三法在 **4051** 条上完全一致（sweep∩byte∩objdump 对称差 0）；仅字节模式法多出 10 条，其中 8 条经指令边界检验全部落在指令内部（`cmp esi,edx`、`mov byte ptr [esi+0x65],al` 等），确认是字节巧合而非存点。

## B2 与 10 条断言不一致之处（按重要性）

1. **A10 存点总数 4394 → 实际 4051**（差 +343：341 条绝对地址写 + 2 条字节巧合）。"覆盖 1171 张表"→ 实际 1073（另有 43 张表无任何存点，多为 1–2 槽的接口/纯虚表）。
2. **A10 disp==voff 3737(85.05%) → 实际 3735(92.20%)**。注意方向：修正后**比例更高**——因为 4394 含 341 条 disp 恒为 0 的绝对地址写，它们是分母污染源。结论方向不变，但"85.05%"是口径产物，不是可引用事实。
3. **A10 打乱基线 0.49 → 实测 0.5054（4392 集）/ 0.5480（4051 集）**，且随机区间下界 0.4515。0.49 无法复现；该对照低估基线，使效应看着更强。
4. A10 "目标换成 voff+4 命中 5 条"可复算（5 条，0.12%，口径同样含绝对地址写时为 5/4394）。
5. 其余 8 条（A1–A9）逐位复算一致，**包括 A1 的 200 随机非命中=0**。附一条加强：若把判定放宽为"COL+0==0 且 COL+0xC 落 .data/.rdata"，200 个随机非命中位置中有 **4** 个通过——说明整套 1214 的判别力完全由 TD+8 的 `.?A` 名字测试承担，前两条条件近乎无过滤作用。
6. A5 的 4 个 `.data` 终止词全在 4 张 `VectorClass/DynamicVectorClass/…DialogControl` 表上；45 个段外终止词是浮点常量/字符串碎片（0x3f490e56、0x494e4f43="CONI" 等），属 .rdata 混合池，不影响计数。
7. A8 的 `voff=21784`（MouseClass / TabClass / ScrollClass 各 1 张，slots 均为 1）与 `voff=1728`（AircraftClass，slots=9）四个离群值在 A9 里仍满足"每组末张 voff==0"，但 21784 远超对象尺寸，**我判定为 MSVC 多继承/虚基偏移的真实取值，不作为误解析**——无法用静态证据排除，标为待动态验证。

## 复算命令（最小可复算集）

```bash
cd /home/t628/projects/ra2-campaign-forge
python3 _r254_r17/a1/a1_audit.py      # A1-A9 + 初版 A10（严格口径）
python3 _r254_r17/a1/a1_stage4.py     # A10 各口径矩阵 + 假阳性证明
python3 _r254_r17/a1/a1_stage5.py     # c7 编码分解 + voff 离群
i686-w64-mingw32-objdump -d -M intel ra2bench/gamemd.exe | grep -E 'mov[[:space:]]+DWORD PTR' | grep -E ',0x7[ef][0-9a-f]{4}$'   # objdump 真值
```
产物：a1_report.json / a10_variants.json / a10_rules.json（均在 _r254_r17/a1/）。

VERDICT A1 CONFIRMED 1214/1214，lawA 对称差 0，随机 200 非命中 0（放宽规则则 4）
VERDICT A2 CONFIRMED TD.data=1214，TD.rdata=0
VERDICT A3 CONFIRMED 槽总 14044，max 344 @0x7f5c70，零槽 0
VERDICT A4 CONFIRMED 14044 位置全互异
VERDICT A5 CONFIRMED 0 值 186，COL 值 979（全为紧邻下一表 COL），.rdata 979/.data 4/段外 231，去重 1025
VERDICT A6 CONFIRMED 距离 0 = 979；槽数+1 后降至 7
VERDICT A7 CONFIRMED 1214/954/94 组/354 张
VERDICT A8 CONFIRMED 全 4 倍；voff==0=954；10 种取值；21784×3
VERDICT A9 CONFIRMED 94/94 唯一，降序 91/94，末张 voff==0 94/94
VERDICT A10 PARTIAL 严格口径 4051 存点/1073 表/3735(92.20%)/打乱 0.5480；卡面 4394=4051+341 绝对地址写+2 字节巧合，3737=3735+2
