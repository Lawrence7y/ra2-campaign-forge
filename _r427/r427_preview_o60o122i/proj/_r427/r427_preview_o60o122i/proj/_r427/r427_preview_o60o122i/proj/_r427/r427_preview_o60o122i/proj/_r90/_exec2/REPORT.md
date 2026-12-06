# R90 独立复算报告（hy4 / exec2）

- 目标文件：`ra2bench/gamemd.exe`，实测大小 **4825360 字节 (0x49a110)**，来自 `stat -c %s` 与 Python `len(data)` 双读。
- 方法：仅用 `python3 + pefile` + `struct.unpack_from` 直接读原始字节；未导入仓库内任何模块，未读任何既有报告的数字，未启动 gamemd.exe，未触碰 harness/server/re_guardian/re-tool 源码。
- PE 定位：`e_lfanew@0x3c = 0x50`；`NumberOfSections@0x56 = 5`；`SizeOfOptionalHeader@0x64 = 0xe0`；`Magic@0x68 = 0x10b(PE32)`；段表起点 `0x148`。资源数据目录 `IMAGE_DIRECTORY_ENTRY_RESOURCE@0xd8: RVA=0x77a000, Size=0x18128`。
- 全部中间原始输出：`/tmp/r90exec2/raw.txt`（49,702 字节，含逐条遍历记录）。

## 任务一：段表「文件内填充」量

段头字段偏移算法：`h = 0x148 + 40*i`；`Misc_VirtualSize@h+8`、`VirtualAddress@h+12`、`SizeOfRawData@h+16`、`PointerToRawData@h+20`。手工 struct 解析的结果与 pefile 段对象逐字段一致（所有 5 段 `match=True`）。

| 段 | 段头 | VirtualAddress (字节偏移) | Misc_VirtualSize (字节偏移) | PointerToRawData (字节偏移) | SizeOfRawData (字节偏移) | raw 填充 | 虚拟尾部 | 判定 |
|---|---|---|---|---|---|---|---|---|
| `.data` | 0x198 | 0x412000 (`0x1a4`) | 0x367be4 (`0x1a0`) | 0x412000 (`0x1ac`) | 0x6c000 (`0x1a8`) | 0 | 0x2fbbe4 = 3128292 | 虚拟比 raw 长（装载补零） |
| `.rsrc` | 0x1c0 | 0x77a000 (`0x1cc`) | 0x18128 (`0x1c8`) | 0x47e000 (`0x1d4`) | 0x19000 (`0x1d0`) | **0xed8 = 3800** | 0 | **raw 比虚拟长（有填充）** |
| `.detour` | 0x1e8 | 0x793000 (`0x1f4`) | 0x2718 (`0x1f0`) | 0x497000 (`0x1fc`) | 0x3000 (`0x1f8`) | **0x8e8 = 2280** | 0 | **raw 比虚拟长（有填充）** |

计算式：`.rsrc` `0x19000-0x18128=0xed8`；`.detour` `0x3000-0x2718=0x8e8`；`.data` `0x6c000 < 0x367be4`，故 `0x367be4-0x6c000=0x2fbbe4`。

**正控**：`.data` 四字段与卡片给定值 `(0x412000, 0x367be4, 0x412000, 0x6c000)` 完全一致 → **PASS**（`raw.txt:13`）。正控通过后才继续任务二/三。

## 任务二：资源目录三层条目统计

资源段起点：`VirtualAddress=0x77a000`、`PointerToRawData=0x47e000`；数据目录 RVA `0x77a000` 与段起点相同，故 root 相对段偏移 = 0，root 文件偏移 = `0x47e000`。遍历以段 `SizeOfRawData=0x19000` 为边界，按 `IMAGE_RESOURCE_DIRECTORY`（16 字节头：`Characteristics@+0`、`TimeDateStamp@+4`、`MajorVersion@+8`、`MinorVersion@+10`、`NumberOfNamedEntries@+12`、`NumberOfIdEntries@+14`）与 8 字节 `IMAGE_RESOURCE_DIRECTORY_ENTRY`（`Name@+0`、`OffsetToData@+4`，高位 1 表示子目录）逐层展开；字符串名按 UTF-16LE 读取。

### 统计结果

| 层 | 条目数 | 来源字节偏移 |
|---|---|---|
| 第一层 Type | **7** | root 目录头 `@0x47e000`，`NumberOfNamedEntries@0x47e00c=0`、`NumberOfIdEntries@0x47e00e=7` |
| 第二层 Name | **113** | 7 个 Type 子目录头中的 `Named+Id` 之和（各 Type 明细见下） |
| 第三层 Language | **113** | 113 个 Name 子目录，每个含 1 个 Language 条目 |
| 叶子数据项数 | 113 | 113 个 `IMAGE_RESOURCE_DATA_ENTRY` |
| 所有叶子 `Size` 之和 | **92738 = 0x16a42** | 每个叶子结构 `+4` 处的 4 字节 `Size` 累加 |

Type 列表（全部为数字 ID，无字符串名；条目 @ `0x47e010+8*j`）：

| j | ID | Type 条目字节偏移 | 指向的子目录文件偏移 | 该 Type 下 Name 条目数 |
|---|---|---|---|---|
| 0 | 1 | 0x47e010 | 0x47e048 | 1 |
| 1 | 3 | 0x47e018 | 0x47e060 | 7 |
| 2 | 4 | 0x47e020 | 0x47e0a8 | 1 |
| 3 | 5 | 0x47e028 | 0x47e0c0 | 98 |
| 4 | 12 (0xc) | 0x47e030 | 0x47e3e0 | 1 |
| 5 | 14 (0xe) | 0x47e038 | 0x47e3f8 | 4 |
| 6 | 16 (0x10) | 0x47e040 | 0x47e428 | 1 |

合计 `1+7+1+98+1+4+1 = 113`，与程序统计一致。遍历共访问 121 个目录（1 root + 7 Type + 113 Name），无异常、无越界、无重复访问（`OK...anomalies=[]`，`raw.txt:482`）。

交叉验证：另用 `pefile.DIRECTORY_ENTRY_RESOURCE` 沿 `entry.directory.entries` 递归计数，得到 Type=7、Name=113、Language=113、叶子=113、`sum(leaf.data.struct.Size)=92738 (0x16a42)`，与自写遍历器完全一致。注意 `pefile` 会把单层目录折叠（顶层 Type 直接是 `ResourceDirEntryData` 且带 `.directory`，叶子要到第三层 `.data.struct.Size` 才拿到 `Size`），这也是卡片要求自写遍历器的原因。

### 反控（非恒真验证）

把起点故意改为段内偏移 `+0x10`（文件偏移 `0x47e010`）再跑同一遍历器：

- 该处 `Characteristics@0x47e010 = 0x1`、`NumberOfNamedEntries@0x47e01c = 96 (0x60)`、`NumberOfIdEntries@0x47e01e = 32768 (0x8000)`，合计 `32864` 条目。
- 遍历器立即因条目数异常过大而中止：`entry count 32864 too large at <root>`；结果 `levels=[0,32864,0,0]`，`dirs=1`，`leaves=0`，`size_sum=0`，`ok=False`（`raw.txt:484-486`）。
- 与正确结果 `(7,113,113,113,0x16a42)` 明显不同 → **反控有效，遍历器不是恒真**。

## 任务三：验证「.rsrc 尾部 0xED8 是纯填充」断言

- 差值复算：`0x19000 - 0x18128 = 0xED8 = 3800` 十进制（注意卡片里写的「3794？」不准确，正确是 **3800**）。`0xED8` 与断言字面一致。
- 字节扫描范围：文件偏移 `PointerToRawData + Misc_VirtualSize = 0x47e000 + 0x18128 = 0x496128`，长度 `0xED8`，区间 `[0x496128, 0x497000)`。
- 扫描结果：**非零字节数 0**，全部为 `0x00`。前 32 字节：`00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00`。
- 结论：**「纯填充」断言成立**（在本机这份 `gamemd.exe` 字节上）。

补充说明：资源数据目录给出的 `Size=0x18128` 恰好等于 `.rsrc` 的 `Misc_VirtualSize`，即那 `0xED8` 字节确实位于有效资源数据区之外；这与全零扫描结果互相印证。

## 自测项数与正控/反控

共 **8** 项自测，**FAIL 0**：

1. 文件大小 4825360 — 正控：`stat` 与 `len(data)` 一致；反控：若不一致应中止（实际一致）。
2. PE 段表手工解析 — 正控：5 段的 struct 解析与 pefile 逐字段相同；反控：字段偏移错则不会全 `match=True`。
3. `.data` 四字段正控 — 正控：与卡片给定值完全相同 → PASS；反控：不同即中止（脚本实现为 `sys.exit(2)`，未触发）。
4. 段填充量计算 — 正控：`.rsrc=0xED8`、`.detour=0x8E8` 与段表原值反算一致；反控：虚拟尾部字段为 0 时不误报填充。
5. 资源树 Type=7 — 正控：手工遍历与 pefile 交叉计数一致；反控：偏移 +0x10 得到 32864 → 失败。
6. 资源树 Name=113、Language=113 — 正控：逐 Type 子计数求和 `1+7+1+98+1+4+1=113`，且与 pefile 一致；反控：反控遍历 leaves=0。
7. 叶子 Size 总和 0x16A42 — 正控：自写遍历与 pefile `data.struct.Size` 求和一致；反控：反控 size_sum=0。
8. 尾部 0xED8 全零 — 正控：Claim 与实际段字段算出相同偏移 `0x496128`、相同长度 `0xED8`、非零=0；反控：若有非零字节应打印 hex/ascii（未发生）。

## 未测到 / 不确定的点

- 未验证这 `0xED8` 字节在**运行时**是否确实不被 loader 或游戏代码读取——本机禁止启动 gamemd.exe，静态全零只能证明文件内是零填充，不能证明运行时无代码依赖该区间。
- `pefile` 自身解析资源树时把目录层级折叠，本报告的交叉计数依赖对 `pefile` 对象形状（`entry.directory.entries`、`leaf.data.struct.Size`）的假定；若换用不同版本 pefile，形状可能变化，需重新核对（本次版本 2024.8.26）。
