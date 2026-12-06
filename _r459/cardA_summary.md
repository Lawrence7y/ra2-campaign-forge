# S459-R459-A cardA_summary（可复算）

## 轮次与身份
- 角色：R17 executor / hy4 / work/cn:hy4flash-free
- 实际取证轮次：4 条 Python 命令（主取证 1 + 补充反控 3），全部在单次 Bash 内把每条命令的检索/统计/哈希/行数一次跑完并输出摘要；无逐条单点事实命令。
- OVERTIME：否（申请 80 轮，实耗 4 轮）。
- 收口：所有脚本 `timeout` 包裹，EXIT_RC=0（除一次反控脚本自身 IAT 空间误算报 TypeError，未污染完成态产物），最终 `pgrep` 无孤儿。

## 文件与锚点（全部实测）
- `ra2bench/gamemd.exe`，`file_len=4825360`，`sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` == 期望值。
- `ImageBase=0x00400000`；节表：`.text` VA 0x401000..0x7E1000（raw 0x1000..0x3E1000，size 0x3E0000），`.rdata` VA 0x7E1000..0x812000（raw 0x3E1000..0x412000）。
- 入口 15 字节 `558bec57568b750c8b4d108b7d088bc1` 实测命中：文件偏移 0x3D0A20（VA 0x7D0A20）与 0x3C9090（VA 0x7CA090）两处；错锚 VA+1 字节序列 `8bec5756...` 也命中 2 次（系偏移 1 处的真指令序列），不能据此判入口唯一。
- `0x7D0B7E` 字节实测 `c3`，且是 0x7D0A20..0x7D0B7E 局部窗口内唯一的 C3（正确对齐线性解码，R458 复核通过）。

## 解码结论（0x7D0A20 .. 0x7D0B7E，351 字节，121 条指令，局部 detail=True）
- 真实指令流只有 8 条 `FF /4` 间接跳转（`jmp dword ptr [edx*4+0x7D0B68]`、`[eax*4+0x7D0A80]`、`[ecx*4+0x7D0B78]`、`[ecx*4+0x7D0AFC]` 及重复），加 `rep movsd` 与大量 `mov al,[esi+n]; mov [edi+n],al` 字节拷贝；这是标准 `memcpy(dest,src,len)` 的跳转表分派实现。
- 入口三参数读取：`[ebp+0xC]→esi(src)`、`[ebp+0x10]→ecx(len)`、`[ebp+8]→edi(dest)`（`0x7D0A25/28/2B`）。三个实参直接来自调用方参数，**不是**堆 API 的 `(hHeap, dwFlags, nBytes)` 组合。
- 返回路径：`0x7D0B78 mov eax,[ebp+8]` → `pop esi; pop edi; leave; ret`。返回的是 **dest 指针**（参数1），不是任何分配结果；`ret` 前最后一条影响 EAX 的指令是 `0x7D0B78 8b4508`。
- 对 EAX 的 13 个写点全部发生在拷贝循环内，用作字节/双字搬运暂存（`mov eax,[esi+...]` → `mov [edi+...],eax`），与分配 API 返回值无关。
- 栈操作只有函数末尾 `leave; ret`（caller cdecl 清栈，与 R458 一致）；函数体内**没有 sub/add esp**。

## E8 调用链判定（核心）
- 正确对齐的线性解码（capstone，每窗口 ≤0x200 字节）显示：**0x7D0A20..0x7D0B7E 内真实 E8 指令数 = 0**。
- 裸字节 `0xE8` 在相对偏移 0x107/0x10B（VA `0x7D0B27`/`0x7D0B2B`）的命中是 **disp8 位移假阳性**：`0x7D0B24 8b448ee8 mov eax,[esi+ecx*4-0x18]` 的 disp8=0xE8（-0x18）落在 `0x7D0B27`；`0x7D0B28 89448fe8 mov [edi+ecx*4-0x18],eax` 的 disp8=0xE8 落在 `0x7D0B2B`。两者恰为 -0x18 的补码字节，与 E8 操作码同值，按字节扫描会误报 2 次；必须按反汇编对齐判定（ModRM 分别是 0x8E/0x8F，不是 0xE8）。
- 函数体内 8 条间接转移全是 `FF 24`（`jmp	dword ptr [reg*4+table]`），落在 `.text` 内合法跳转表：`0x7D0AFC` 表项 `0x7D0B5F/4C/44/3C/34/2C/24/1C` 均在函数内并最终汇入 `0x7D0B7E ret c3`；`0x7D0B68` 表项 `0x7D0B78/80/8C/A0` 首个 ret 分别 `0x7D0B7E/8A/9C/B6`，均 `C3`。

## HeapAlloc IAT 独立重测（R458 争议点）
- pefile 对本 PE 的 `imp.address` 直接给出 **VA**（非 RVA）：`KERNEL32.dll!HeapAlloc` 的 IAT VA = `0x007E1278`（RVA `0x003E1278`，file off `0x3E1278`）。
- 该槽原始 16 字节 `700c4100640c4100b20c4100960c4100`，是连续的 hint/name VA 数组（`0x410C70` 等），不是 `FF 25` 跳转 thunk；`resolve_thunk(0x7E1278)` 返回 `UNRESOLVED`，`is_HeapAlloc=False`（按"该地址处是 JMP/CALL thunk"判据）。
- 结论：R458"0x7E1278 的 HeapAlloc 身份被否证"在 **thunk 身份**层面独立重测成立；但应精确表述为"0x7E1278 是 HeapAlloc 的 IAT 槽本身（pefile 导入表项），不是可解析到 HeapAlloc 的函数入口/thunk"，不能把槽地址误称 HeapAlloc 函数地址。
- 导入表共 372 项，其中 heap/alloc 命名 10 项（HeapDestroy/HeapAlloc/HeapFree/VirtualAlloc/HeapCreate/HeapSize/HeapReAlloc/TlsAlloc/AllocConsole/SysAllocString）。**0x7D0A20 函数体内不存在任何指向这些 IAT 的直接或间接 call/jmp**。

## 假设裁决
- **H1（HeapAlloc 包装）— 排除**：没有内部 E8 调用；返回 EAX 来自 `[ebp+8]`（dest），不是堆分配返回值；三参数语义是 memcpy(dest,src,len) 而非 HeapAlloc(hHeap,flags,size)。
- **H2（独立分配逻辑）— 排除**：没有自定义分配函数调用，EAX 的改写仅为拷贝暂存；该函数是 `memcpy` 系列实现，不是分配器封装。
- **H3（静态边界）— 部分适用**：只能静态证明"无 E8 调用 + 返回 dest 指针 + 跳转表分派拷贝"；`0x7E1278` 的确切运行期身份仍需运行期 IAT 解析确认（本轮禁止动态）。但"是否 HeapAlloc 包装"这个可区分问题在静态层面已能明确排除，不需要挂起为 H3。
- **最终判定：H1 与 H2 均排除；0x7D0A20 = `memcpy` 副本（dest,src,len），非分配器。调度卡的 E8 前提基于裸字节扫描假阳性，须以反汇编对齐结果为准。**

## 仍缺证据 / 下轮建议
- 若需把 `0x7D0A20` 定性为具体 CRT 函数（如 `memcpy`/`_memcpy`），需比较 R458 同类跳转表拷贝函数签名或查符号表；本轮未做符号关联。
- 运行期 IAT 槽解析（0x7E1278 → 实际 HeapAlloc 地址）属 win-main 动态任务，本轮禁止。

## 产物
- `/home/t628/projects/ra2-campaign-forge/_r459/cardA_evidence.txt`（主取证 + 三轮反控全文，含所有实测数字）
- `/home/t628/projects/ra2-campaign-forge/_r459/cardA_summary.md`（本文件）
