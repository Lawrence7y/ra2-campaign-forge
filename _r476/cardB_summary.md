# S476-R476-B 可复算摘要：KERNEL32!SetLastError 真实 IAT 槽 0x7E12B4 调用链闭合

## 1. EXE 身份与段表（独立复算）
- 路径：`/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- 长度：`4825360`
- SHA-256：`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`（与卡面基准一致：`True`）
- ImageBase：`0x400000`；e_lfanew=`0x50`；Machine=`0x14C`；节数=`5`

| 段 | VA | VSize | RawPtr | RawSize |
|---|---|---|---|---|
| `.text` | `0x00001000` | `0x3DF38D` | `0x1000` | `0x3E0000` |
| `.rdata` | `0x003E1000` | `0x30074` | `0x3E1000` | `0x31000` |
| `.data` | `0x00412000` | `0x367BE4` | `0x412000` | `0x6C000` |
| `.rsrc` | `0x0077A000` | `0x18128` | `0x47E000` | `0x19000` |
| `.detour` | `0x00793000` | `0x2718` | `0x497000` | `0x3000` |

导入目录 RVA=`0x7955C0`、SIZE=`0x154`，文件偏移=`0x4995C0`。

## 2. 导入表双解析（槽身份）
- KERNEL32.dll 描述符所有权：文件偏移 `0x4995D4`，OriginalFirstThunk RVA=`0x793150`，FirstThunk RVA=`0x3E10D0`，Name RVA=`0x793D70`。
- KERNEL32 导入数：`162`（ILT 文件偏移 `0x497150`）。
- SetLastError：idx=`121`，hint=`0x271`，ILT 值=`0x794602`，名称表原始字节=`71025365744c6173744572726f7200`（ASCII `b'SetLastError'`）。
- 槽计算：`ImageBase 0x400000 + FirstThunk RVA 0x3E10D0 + 4*121 = 0x7E12B4`，与卡面基准 `0x7E12B4` 一致：`True`。
- IAT 槽文件偏移 `0x3E12B4`，内容 `0x410D7C`。拒绝误口径 `0xBE10D0+4*idx=0xBE12B4`（未采用）。
- pefile 交叉核对：imp.address=0x7E12B4 hint=0x271 ordinal=None ImageBase=0x400000；与手工槽一致：`True`

## 3. 全镜像裸锚与正反控
- 真实锚 `ff15b4127e00`：精确命中数 **`1`**，VA 清单：0x7D1467。
- 对照 `WRONG_DISP_+1_0x7E12B5`（`ff15b5127e00`）：命中数 `0`。
- 对照 `WRONG_DISP_+2_0x7E12B6`（`ff15b6127e00`）：命中数 `0`。
- 对照 `LASTBYTE_01_0x017E12B4`（`ff15b4127e01`）：命中数 `0`。
- 对照 `DEADBEEF_0xDEADBEEF`（`ff15efbeadde`）：命中数 `0`。
- 对照 `POSITIVE_HEAPFREE_0x7E127C`（`ff157c127e00`）：命中数 `4`。
- 正控 `ff157c127e00`（HeapFree 槽 0x7E127C）命中数非零：`True`。

## 4. 逐调用点 detail=True 反汇编（前后各 0x80 字节）
| 调用点 VA | 压栈来源（归一） | call 后 EAX 使用条数 | 后向 prologue | 前向 prologue(<=0x300) | 前向 ret |
|---|---|---|---|---|---|
| `0x7D1467` | `REG:edi` | `24` | `0x7d1311` | `0x7d151e` | `0x7d1471` |
- 前向 prologue 搜索窗口严格 <=0x300，未找到即记 NOT FOUND，未扩窗。逐指令全文见 `cardB_evidence.txt`。

## 5. E8 rel32 交叉引用（disasm_lite，分块 <=64KB）
- E8 总数：**`68253`**；分块迭代数 `177`；`.text` raw `0x1000`..`0x3E1000`。
- 指向候选函数入口：0x7D1311:49; 0x7D151E:1。
- 指向调用点本身：0x7D1467:0。

## 6. 结论
- **判定：`H3`**
- 依据：少于 2 处真实 IAT 调用点，无法比较不同函数之间的错误码来源域；静态字节不足以在 H1/H2 间判定。
- 关键计数：真实命中 `1`；反控命中（+1/+2/末字节01/deadbeef）分别为 `0/0/0/0`；正控 `4`；E8 总数 `68253`。

### 静态不可判定项（未取得）
- 运行期错误码的具体数值（取决于执行路径与全局/线程状态）。
- SetLastError 写入的线程本地存储（TLS）语义，以及 GetLastError 读回时的线程上下文。
- 间接调用、函数指针或运行时解析 IAT 造成的调用点无法由静态字节穷尽。
- 写回域是否真正“不相交”需运行期数据流确认；本卡仅给出静态可区分性判定。

## 7. 轮次与进程记录
- 卡面申请轮次：80（S476-R476-B 规定预算）。
- 本卡自报实际轮次：约 12 轮（1 次 mem-budget + 1 次读卡 + 3 次写/改脚本 + 3 次取证执行 + 3 次核对），远低于预算。
- re-tool 权威轮次：以调度器记录为准（本卡无法自行读取权威计数）。
- 是否 OVERTIME：否（未超 80 轮预算）。
- 本卡是否启动后台进程：否（前台 `timeout 300 python3` 单命令，无后台脚本）。
- 收口孤儿进程：无（所有命令前台完成，RC=0，无残留子进程）。

证据全文：`cardB_evidence.txt`；脚本：`cardB_forensic.py`。
