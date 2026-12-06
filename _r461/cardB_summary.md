# S461-R461-B 独立切片复核摘要 (HY4-free，未沿用 R460/卡A 未复算结论)

## 复算环境
- EXE `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- SHA-256 = `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`，与期望一致 (`sha_match=True`)
- 长度 4825360 (0x49A110)，ImageBase 0x400000，5 节；.text VA 0x401000，size 0x3DF38D
- 方法：pefile 映射 + capstone CS_MODE_32。全 .text 用 `disasm_lite` 三种口径（整段/64K 分块/8 相位）对齐线性扫描；两址用 8 字节边界前/后切片局部 detail 解码，按 VA 合并去重后独立重建 push/call/写回；裸 E8 命中逐址局部重同步解码确认指令边界。

## 11 处调用点复核（独立口径）
| 口径 | E8→0x7D0A20 对齐命中数 | VAs |
|---|---|---|
| disasm_lite 整段扫描 | 0 | — |
| disasm_lite 64K 分块 | 3 | 0x7D1013, 0x7D48B1, 0x7D5EDC |
| disasm_lite 8 相位 | 0 | — |
| 裸字节 rel32 全镜像扫描 | 11 | 0x7C9549, 0x7C9660, 0x7CC8DA, 0x7CDDDB, 0x7CDE0C, 0x7CE014, 0x7CE02C, 0x7D0FCF, 0x7D1013, 0x7D48B1, 0x7D5EDC |
| **逐址局部重同步解码（最终判定）** | **11** | 同上 11 个，全部 `call 0x7D0A20` size=5 |

- 全局线性扫描漏报原因：固定相位跨内嵌数据漂移，8/11 处失同步；逐址从 E8 起解码均合法。
- **0x7C9549 与 0x7C9660 均在 11 处集合内（局部重同步确认）**，满足成员前提。

## 两址 caller 形态（独立切片口径）
| 项 | 0x7C9549 | 0x7C9660 | 是否相同 |
|---|---|---|---|
| 前三 push（call 前紧邻，按 app→sp 顺序） | `push edi` / `push [esi]` / `push ebx` | `push edi` / `push [ebp+8]` / `push [esi]` | **否** |
| edi 长度来源 | `ecx=[ebp+0xc]*[ebp+0x10]`；`cmp ecx,[esi+4]` 后 `edi=min(ecx,[esi+4])` | `ebx=edi=[ebp+0xc]*[ebp+0x10]`；`cmp ebx,[esi+4]` 后 `edi=min(ebx,[esi+4])` | min 逻辑一致，源寄存器名不同 |
| 调用后 0x20 内字段写回 | `sub [ebp+8],edi`；`sub [esi+4],edi`；`add [esi],edi` | `sub [esi+4],edi`；`add [esi],edi`；`add [ebp+8],edi` | **方向相反** |
| add esp | `0xC`（0x7C9556），窗口内另见 0x7C9580 的 0xC（属下一 call 0x7D07DF） | `0xC`（0x7C966A） | 一致 |
| 其他游标更新 | `add ebx,edi`（0x7C9559） | `sub ebx,edi`（0x7C966D） | **方向相反** |

- 共同点：均以 `edi=min(长度, [esi+4])` 得出长度，均同步写回 `[esi+4]`（减）与 `[esi]`（加），`add esp,0xC`。
- 差异点：第二/三 push 的源不同（`[esi]`+`ebx` vs `[ebp+8]`+`[esi]`）；`[ebp+8]` 写回方向相反（`sub` vs `add`）；`ebx`（源/目标缓冲指针）更新方向相反（`add` vs `sub`）。

## 反控实测
- 错锚 0x7D0A21：对齐 0，裸扫 0
- 随机锚 0x7D0A22：对齐 0，裸扫 0
- `deadbeef` 全镜像命中 0
- `e8d2740000` 命中 1；`e8bb730000` 命中 1（分别唯一对应两目标址）
- 函数入口字节 `558bec57568b750c8b4d108b7d088bc1` 命中 2

## 结论
**H2（异构）为主 + H3（静态边界）为辅。**

两点虽同为 `push edi` 起手、同用 min(长度,[esi+4]) 算 edi、同写回 `[esi+4]`/`[esi]` 且 `add esp,0xC`，但**不能合并解释为"同一对象上的缓冲区游标推进"**：
1. 三 push 的源序列不同：0x7C9549 为 `[esi]`+`ebx`，0x7C9660 为 `[ebp+8]`+`[esi]`；
2. `[ebp+8]` 写回方向相反（sub vs add），`ebx` 更新方向也相反（add vs sub）——暗示一处是"从 ebx 向 [esi] 推进"，另一处是"从 [esi] 向 ebx/ebp+8 回填"，方向相反；
3. 卡 B 背景已指出 11 处多数 push 数 4–9、add esp 0x14/0x20，本两址只是 11 处中的两个特例，不能推广为通用调用模式。

因此两点应分别定性；仅登记 VA/字节/计数，不做运行期身份断言。

## 仍缺证据 / 静态边界（H3）
- 局部字节与线性反汇编只能证明数据相关性与字节形态，**不能证明对象运行期身份或语义**（是否同一对象、是否真实缓冲区游标推进、ebx/[ebp+8] 各自指向何缓冲区）。
- 全局线性扫描存在相位漂移，最终成员判定依赖"逐址局部重同步"，该口径本身不提供跨函数控制流上下文。
- 错锚/随机锚 0 命中与固定 E8/函数入口字节计数用于排除 rel32 计算偶然性与全镜像搜索假阳性；deadbeef 0 命中验证搜索有效。

## 轮次
读卡 1 轮 + 首次取证（属性名/相位问题，失败修正）1 轮 + 一次性重取证 1 轮 + 逐址重同步确认 1 轮 + 摘要修正 1 轮 = **5 轮**；预算 80；**OVERTIME=NO**。
