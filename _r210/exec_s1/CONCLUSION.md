# R210S1 CONCLUSION（执行代理自测，静态）

- 目标文件：`ra2bench/gamemd.exe`
- sha256：`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- 长度：`4825360` 字节
- 脚本：`_r210/exec_s1/scan_r210s1.py`（128 行）
- 完整 stdout：`_r210/exec_s1/scan_r210s1.stdout.txt`（90 行）
- stdout sha256：`87da152260df6256cbf3fd02bd994e01de987594db97d76d8c51d14d3829d827`
- 脚本 sha256：`4399dc7367d75aadc438a157e9d4dfa89f0fc80db5db2633a77ecb87a58e406c`
- 段表实测：`.text` VA `[0x401000,0x7e1000)` 文件可见 / `[0x401000,0x7e038d)` 虚拟，raw `[0x1000,0x3e1000)`；`.rdata` VA `[0x7e1000,0x812000)` 文件可见 / `[0x7e1000,0x811074)` 虚拟；`.data` VA `[0x812000,0x87e000)` 文件可见 / `[0x812000,0xb79be4)` 虚拟，raw `[0x412000,0x47e000)`。
- 控制自测：`CONTROLS A1_POS_C705_OK=PASS A1_NEG_WRONGVAL=PASS A2_SYN_POS=PASS A2_SYN_NEG=PASS`、`CONTROL_B1_POS=PASS CONTROL_B1_NEG=PASS`、`C_CONTROL vt_minus4_is_col=PASS vt_minus4_not_text=PASS`、`CONTROLS C_POS=PASS C_NEG=PASS`。
- PASS/FAIL 汇总：`CONTROL_PASSFAIL_COUNT PASS=10 FAIL=0 TOTAL=10`。

---

## A. 静态 vptr 写入站普查

### 数字表

| 项 | 数值 |
|---|---|
| `.text` 内原始 `C7 05` 字节序列 | 1971 |
| A1（`C7 05 dst,val`，dst 为 BSS 仅虚拟、val 落 `.rdata`）命中 | 345 |
| `.text` 内原始 `A3` 字节 | 7731 |
| A2（紧邻 `mov eax,imm32(.rdata)` + `A3 dst` BSS）命中 | 0 |
| A3 极简初始化器（严格口径：函数前导 ret/int3 后，写入+ret 两指令且函数只有这两条）命中 | 3 |
| A3 极简初始化器（宽口径：写入指令后紧接 ret）命中 | 5 |

口径说明：严格口径要求“前一个非 padding 指令是 `ret`/`int3`，写入后紧接 `ret`”，用于逼近“函数体只有写入和 ret”；宽口径只要求写入后紧接 ret，作为补充列出，且把入口按写入地址显示。

### A1 前 40 条（`insn / dst / val / bytes`）

```text
0040b563 0087f5d8 007e17cc c705d8f58700cc177e00
0040b587 0087f5f0 007e17ac c705f0f58700ac177e00
0040b5d4 0087f5f0 007e180c c705f0f587000c187e00
0040b60a 0087f5d8 007e17ec c705d8f58700ec177e00
0040bded 0087f658 007e182c c70558f687002c187e00
0040be18 0087f658 007e184c c70558f687004c187e00
0040c1cd 0087f698 007e186c c70598f687006c187e00
0040c1f8 0087f698 007e188c c70598f687008c187e00
0040c7bd 0087f750 007e18bc c70550f78700bc187e00
0040c7e8 0087f750 007e18dc c70550f78700dc187e00
0040cbac 0087f778 007e18fc c70578f78700fc187e00
0040cbc8 0087f778 007e192c c70578f787002c197e00
0040d1b2 0087f7e8 007e1964 c705e8f7870064197e00
0040d1bc 00884d00 007e195c c705004d88005c197e00
0040d35d 00884d90 007e1a44 c705904d8800441a7e00
0040d388 00884d90 007e1a64 c705904d8800641a7e00
0040d3dd 00884dc0 007e1a44 c705c04d8800441a7e00
0040d408 00884dc0 007e1a64 c705c04d8800641a7e00
0040d45d 00884da8 007e1a44 c705a84d8800441a7e00
0040d488 00884da8 007e1a64 c705a84d8800641a7e00
0040d4dd 00884de0 007e1a44 c705e04d8800441a7e00
0040d508 00884de0 007e1a64 c705e04d8800641a7e00
0040dfd0 00887190 007e1b0c c705907188000c1b7e00
0040dfe9 0088718c 007e1b04 c7058c718800041b7e00
0040dffd 0088718c 007e1afc c7058c718800fc1a7e00
0040e031 00887180 007e1af4 c70580718800f41b7e00
0040e080 00887218 007e1b0c c705187288000c1b7e00
0040e099 00887214 007e1b04 c70514728800041b7e00
0040e0ad 00887214 007e1afc c70514728800fc1a7e00
0040e0e1 00887208 007e1af4 c70508728800f41b7e00
0040e130 00887138 007e1b0c c705387188000c1b7e00
0040e149 00887134 007e1b04 c70534718800041b7e00
0040e15d 00887134 007e1afc c70514728800fc1a7e00
0040e191 00887128 007e1af4 c70528718800f41b7e00
0040e1e0 00887068 007e1b0c c705687088000c1b7e00
0040e1f9 00887064 007e1b04 c70564708800041b7e00
0040e20d 00887064 007e1afc c70564708800fc1a7e00
0040e241 00887058 007e1af4 c70558708800f41b7e00
0040e290 008870d0 007e1b0c c705d07088000c1b7e00
0040e2a9 008870cc 007e1b04 c705cc708800041b7e00
```

### A1 后 10 条

```text
0077d12f 00b75e48 007f3f44 c705485eb700443f7f00
0077d140 00b75e48 007f3f44 c705485eb700443f7f00
007b011f 00b77f58 007f70ec c705587fb700ec707f00
007b0130 00b77f58 007f70ec c705587fb700ec707f00
007b015f 00b77f70 007f70ec c705707fb700ec707f00
007b0170 00b77f70 007f70ec c705707fb700ec707f00
007b019f 00b77f68 007f6f24 c705687fb700246f7f00
007b01b0 00b77f68 007f6f24 c705687fb700246f7f00
007b01df 00b77f78 007f6f24 c705787fb700246f7f00
007b01f0 00b77f78 007f6f24 c705787fb700246f7f00
```

### A2 清单

空表，计数 0。

### A3 极简初始化器全表

严格口径 3 条（`entry / write / val / dst`）：

```text
004291fa 00429200 007e36d4 0089a29c
004e7cdb 004e7ce0 007ea564 00a8e8c8
004e7dd6 004e7de0 007ea57c 00a8ece0
```

宽口径（`write` 后紧接 `ret`）5 条：

```text
00429200 00429200 007e36d4 0089a29c
004e7ce0 004e7ce0 007ea564 00a8e8c8
004e7de0 004e7de0 007ea57c 00a8ece0
00753a3a 00753a3a 007e2198 00b2d928
00753aba 00753aba 007e2198 00b2d7f0
```

### 我实测到的

- 全量字节扫描在 `.text` raw 范围完成，未对全段做 `detail=True` 反汇编。
- A1 的 345 条均满足：`dst` 在 `.data` 虚拟段且 `r2o(dst)==None`，`val` 在 `.rdata` 文件可见范围内。
- A2 严格形态（紧邻前一条为 `mov eax, imm32(.rdata)`，随后 `A3 dst(BSS)`）命中为 0。
- 严格极简初始化器 3 条；其中 `0x4e7ce0` 是向 `0xa8e8c8` 写入 `0x7ea564` 的站点。

### 我无法确定

- 没有函数边界符号/CFG 的情况下，“函数体只有两条指令”只能由“前导 ret/int3 + 写入后 ret”静态近似；`0x753a3a` 与 `0x753aba` 在宽口径下写入后即 ret，但前一条是非 padding 的 `call 0x43ae50`，故未纳入严格口径。
- A 的命中是“形态学命中”，不保证每个写入站都在运行时必然执行。
- 对 A2 只覆盖“紧邻前一条 `mov eax,imm32`”这一形态；跨寄存器中转（例如 `mov ecx,...` 后 `mov eax,ecx`）没有纳入 A2 计数，记为 not_determined。


---

## B. 0xa8e8c8 独立复核

### 数字表

| 项 | 数值 |
|---|---|
| 全镜像小端 4 字节 `c8 e8 a8 00` 命中数 | 2 |
| 命中 1 文件偏移 / VA / 段 | 0x0e7ce2 / 0x4e7ce2 / .text |
| 命中 2 文件偏移 / VA / 段 | 0x2bc436 / 0x6bc436 / .text |
| r2o(0xa8e8c8) | None |
| sec_of(0xa8e8c8)（文件可见） | None |
| where(0xa8e8c8) | virt-only（落在 .data 虚拟尾段） |
| .data 文件可见 VA 区间 | [0x812000, 0x87e000) |
| .data 虚拟 VA 区间 | [0x812000, 0xb79be4) |

B1 原始窗口（每个命中前后 16 字节十六进制，命中 4 字节在中间）：

```text
off=0e7ce2 va=004e7ce2 before16=00891d083ea8005bc39090909090c705
                    after16 =64a57e00c390909090905657bea8e3a8
off=2bc436 va=006bc436 before16=66efffff8d85ccf5ffff506a016a0168
                    after16 =6820957e008b35d8157e00ffd68d8dcc
```

### B2 候选起点解码（命中地址减 0..15 逐起点试探，列出所有覆盖命中的解码）

```text
hit=004e7ce2 ins=004e7ce0 len=10 mov dword ptr [0xa8e8c8], 0x7ea564
hit=004e7ce2 ins=004e7ce1 len=5  add eax, 0xa8e8c8
hit=004e7ce2 ins=004e7ce2 len=4  enter -0x5718, 0
hit=006bc436 ins=006bc434 len=3  add dword ptr [eax - 0x38], ebp
hit=006bc436 ins=006bc435 len=5  push 0xa8e8c8
hit=006bc436 ins=006bc436 len=4  enter -0x5718, 0
```

规范解码（按真实指令边界与完整上下文确定）：

- `0x4e7ce2`：命中所在指令为 `0x4e7ce0: C7 05 C8 E8 A8 00 64 A5 7E 00`，即 `mov dword ptr [0xa8e8c8], 0x7ea564`；前一非 padding 指令是 `ret`，后一字节序列为 `C3 90 90 ...`。
- `0x6bc436`：命中所在指令为 `0x6bc435: 68 C8 E8 A8 00`，即 `push 0xa8e8c8`；其前两条为 `6a 01`（push 1）与 `6a 01`（push 1），其后为 `68 20 95 7e 00`（push 0x7e9520）。其余覆盖命中的解码是未对齐起点产生的伪指令。

### 我实测到的

- 全镜像只有两处 4 字节值 `0xa8e8c8`，均在 `.text` 文件可见范围内。
- 第一处是 `0x4e7ce0` 的 `mov dword ptr [0xa8e8c8], 0x7ea564` 指令的立即数操作数；该指令 10 字节，命中在指令第 3..6 字节（delta=2）。
- 第二处是 `0x6bc435` 的 `push 0xa8e8c8` 指令的立即数操作数；该指令 5 字节，命中在指令第 2..5 字节（delta=1）。
- `0xa8e8c8` 本身在文件不可见 `r2o=None`，但落在 `.data` 的虚拟尾段 `[0x87e000,0xb79be4)` 内，属于 BSS 单例存储。

### 我无法确定

- 第二处 `push 0xa8e8c8` 的调用目标与运行时语义未动态验证；只报告静态字节与指令边界。
- 未验证 `0xa8e8c8` 在运行时是否被 CRT 零初始化或是否有多个执行路径写入；静态只确认两个引用站点与一个写入站点。

---

## C. 虚表 0x7ea564 的边界与 RTTI 自证

### 数字表

| 项 | 数值 |
|---|---|
| 连续落在 .text 内的 dword slot 数 | 5 |
| slot 地址与值 | 0x7ea564→0x429210；0x7ea568→0x4e8240；0x7ea56c→0x4e8250；0x7ea570→0x429270；0x7ea574→0x4e8260 |
| 终止处地址 / dword / 段 | 0x7ea578 / 0x802400 / .rdata |
| COL 指针 dw(0x7ea560) | 0x8023b8（.rdata） |
| pTD（dw(COL+12)） | 0x823ef8（.data） |
| TD 原始字节（前 32 字节） | 94957f00000000002e3f4156546962657269616e53756e436c61737346616374 |
| TD 名字字符串（TD+8） | `.?AVTiberianSunClassFactory@@` |
| dw(0x7ea55c)（vt-8） | 0x4e91f0（.text，r2o=954864=0x0e91f0） |
| 控制 C_CONTROL vt_minus4_is_col / vt_minus4_not_text | PASS / PASS |

COL 字段实测（MSVC RTTICompleteObjectLocator 布局）：`COL+0=0x0`，`COL+4=0x0`，`COL+8=0x0`，`COL+12=0x823ef8`（pTD），`COL+16=0x8023a8`（pClass，.rdata）。

### 我实测到的

- 从 0x7ea564 起连续 5 个 dword 均落在 `.text` 虚拟段；第 6 个 dword（0x7ea578）为 0x802400，落在 `.rdata`，故 slot 数=5。
- `dw(0x7ea564-4)=0x8023b8` 落在 `.rdata`，与 COL 指针一致（控制 PASS）；由 COL+12 得到 pTD=0x823ef8（`.data`），在 TD+8 读到完整 mangled name `.?AVTiberianSunClassFactory@@`。
- `dw(0x7ea564-8)=0x4e91f0` 落在 `.text` 且文件可见（r2o=954864），说明 vt-8 是一个代码地址而非另一个虚表指针。

### 我无法确定

- 未在运行时确认这 5 个 slot 的调用语义、参数签名或对象类型实例化路径。
- 未确认 vt-8 的 0x4e91f0 具体是构造函数、析构函数还是其他代码入口；只报告其所在的 `.text` 段与文件偏移。
