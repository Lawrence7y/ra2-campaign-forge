# S496-R496-B · 0x4d1c04 ff a0 jmp [eax+0x822cf1] 取证结论

## 身份与基线
- 文件：`ra2bench/gamemd.exe`，sha256=`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`，size=4825360，ImageBase=0x400000，入口 RVA=0x3cd80f。
- 节表：`.text 0x401000 +0x3df38d raw=0x1000 chars=0x60000020`；`.rdata 0x7e1000 +0x30074 raw=0x3e1000 chars=0x40000040`；`.data 0x812000 +0x367be4 raw=0x412000 chars=0xc0000040`；`.rsrc 0xb7a000`；`.detour 0xb93000`。
- 8 个安装站点字节锚点 8/8 通过；shift+1=0、shift+2=0、`.text` 中 `deadbeef` dword=0。

## jmp 指令字节与操作数
- 0x4d1c04 原始 6 字节 `ff a0 f1 2c 82 00`，detail 解码 `jmp dword ptr [eax + 0x822cf1]`。
- ModRM=0xa0（mod=2、reg/opcode=4、rm=0），无 SIB，disp32 字段=0x822cf1（位于指令偏移 +2，即 VA 0x4d1c06），基址=eax，方向为内存读后间接跳转。
- 全 `.text` 64KB 分块 lite 扫描 62 块、1150188 个指令起点；0x822cf1 字面四字节 raw 命中 4 处：0x4d1c06、0x705e16、0x71c30a、0x71c47d。对 jmp 自身的命中，独立 detail 解码以 0x4d1c04 为准；线性 lite 在 `ff a0` 后重同步成 `mov al,[0x822cf1]`（起点 0x4d1c05），属字节重叠误解码，已在 evidence 中记录 `disp32_resync_note`。

## eax 来源（jmp 前 20 条指令）
- 0x4d1bd9..0x4d1c00 共 20 条，末尾为 `0x4d1c00 e8 6b d1 fd ff call 0x4aed70`。
- jmp 前共 3 次 eax 写入，全部是 E8 调用返回值：0x4d1b9f `call 0x6d20e0`、0x4d1bc9 `call 0x483e30`、0x4d1c00 `call 0x4aed70`（最后一次）。
- 不存在把静态绝对表基址或立即数装入 eax 的指令；eax 是运行期调用返回值/对象指针，静态上界不可得。

## 0x822cf1 节归属与内容
- 落在可读可写、不可执行的 `.data`，文件偏移 0x422cf1。
- 从该地址起 32 个 dword 全部不在 `.text`（0/32，ratio=0.0000）；起始字节呈 `01 01 00 a0 00 00 00 ff ...`，中段是 ASCII 串（`"resn"`, `"t1B2"` 等），不是函数指针数组。

## 跳转表 / vtable 目标集合与交集
- 0x4d19bd 字节 `ff 24 8d 34 23 4d 00`，`jmp dword ptr [ecx*4 + 0x4d2334]`；0x4d2334..0x4d2344 五目标 `0x4d1c4a, 0x4d19c4, 0x4d2208, 0x4d1ad9, 0x4d2311`，全部在 `.text`。
- 索引字节表 0x4d2348 前 5 字节 `[0,4,4,4,4]`；按索引映射的目标为 `0x4d1c4a` 与 `0x4d2311`（0 号位置到 0x4d2334，其余到 0x4d2344）。
- 0x7e8bc0 前 16 dword 中 7 个落在 `.text`：`0x4d2980, 0x4d29b0, 0x4d2a10, 0x4d2b20, 0x4d2b50, 0x4d2ba0, 0x4d2d10`。
- 交集全为空：jump5 × 0x822cf1 32 dword=∅，jump5 × vt7=∅，jump5 × {0x4d2db0}=∅，0x822cf1 32 dword × vt7=∅，0x822cf1 32 dword × {0x4d2db0}=∅，vt7 × {0x4d2db0}=∅。

## 正反控
- 正控 E8 入站：0x410170=48、0x4101c0=44、0x410320=54、0x410380=42、0x565730=435、0x6d2790=58，6/6 非零；lite 独立交叉统计均非零。
- 负控：上述 6 个目标 +1/+2 共 12 个地址全部为 0，0xdeadbeef 为 0；错锚 +1/+2=0。
- 字节锚：0x4d19bd=`ff248d34234d00`、0x4d1c04=`ffa0` 均存在。
- 自测 17/17 通过。

## H1/H2/H3 判定
- **H1（数据指针表）不成立**：disp32 确在可读数据节，但 32 dword 中 0 个指向 `.text`，内容是数据/字符串，不是函数指针表。
- **H2（对象字段偏移）成立**：`[eax+0x822cf1]` 中 eax 的最后写入是 0x4d1c00 的 E8 调用返回值，无静态绝对基址；0x822cf1 表现为对象/缓冲区内的大字段偏移，目标由运行期填充，静态不可枚举。
- **H3（混合/缺证）部分成立**：字节事实可完全枚举，但 jmp 的目标集合与 eax 的运行期值无法静态收敛；缺的是调用 0x4aed70 的返回语义与该对象字段在运行期的写入点（动态证据，本卡禁止）。
- 与 0x4d2334 跳转表、0x7e8bc0 vtable、0x4d2db0 helper **无共享目标**（所有交集为空）。

所有数字均由 `_r496/cardB/forensic.py` 单次运行产出，见 `evidence.json` 与 `forensic_stdout.txt`。
