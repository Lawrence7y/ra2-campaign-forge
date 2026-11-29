# R226-A · 定体 setlocale 核心 0x7cdb14 与类别表行走器 0x87c48c

## 背景（主会话已实测的起点，你需要独立复核并扩展）

- 二进制：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe，SHA256 必须等于 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476（先自校验，不等就立即报告并停止）
- 现成 lib：/home/t628/projects/ra2-campaign-forge/_r220_r17/lib_r220.py，已提供 bytes_at/dword/u16/u8/cstr/sec_of/off_of/_insn/cfg/stats/find_e8_calls_all_text/refs_dword/TLO/THI。直接 sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17'); import lib_r220 as L 使用。
- 主会话已知：0x7cdb14 stats = 196 条 / 582 B / 唯一 ret 0x7cdd59；0x7cde75 = 59 条 / 185 B / ret 0x7cdf14 与 0x7cdf2d；0x7cdd5a = 92 条 / 283 B / 唯一 ret 0x7cde74。
- 主会话已知：字节串 0x87c48c 在 .text 内 dword 引用恰 2 处（0x7cdbe9、0x7cdea6），分别落在函数 0x7cdb14 与 0x7cde75 体内；E8 直接调用 0x7cdb14 / 0x7cde75 的点数为 0（说明二者经函数指针或经其他入口进入）。
- 主会话已知：行走器片段为 0x7cdbe8 bb8cc48700（mov ebx,0x87c48c）/ 0x7cdbf4 ff33（push [ebx]）/ 0x7cdbf6 call 0x7ca610 / 0x7cdc02 push [ebx] + call 0x7d15a0 / 0x7cdc0f inc [ebp+0xc] / 0x7cdc12 83c30c（add ebx,0xc）/ 0x7cdc15 81fbbcc48700（cmp ebx,0x87c4bc）/ 0x7cdc1b 7ed2（jle 回边）。

## 你要做的三件事

### 一、逐个基本块定体 0x7cdb14

给完整指令流（最多 196 行全部列出，或在报告中给出地址 + 助记符 + 操作数三列，允许压缩为 12 个基本块摘要 + 关键分支的完整字节）。必须回答：

1. 参数个数与语义：[ebp+8] 与 [ebp+0xc] 各自被读还是被写。主会话已见 0x7cdb24 cmp esi,0（esi=[ebp+8]）、0x7cdb2c cmp esi,5、jl/jg 到 0x7cdd54；以及 0x7cdc0f inc [ebp+0xc]。请确认 arg1 是否为类别索引（0..5 界）以及越界出口 0x7cdd54 的返回形态。
2. 局部栈用量：0x7cdb17 sub esp,0x88 之后的栈槽使用集合（[ebp-4]、[ebp-8] 等），每个槽的写入点与读取点地址。
3. 体内全部 call 站点（E8 imm32 与 ff 15 间接都要），按地址顺序给出目标与参数个数（按 push 计数并按被调方清理量核对）。已见：0x7cdb37 call 0x7cd9f5（锁 id 0x13）、0x7cdbf6 call 0x7ca610、0x7cdc04 call 0x7d15a0、0x7cdc24 call 0x7cd790。请补全到 ret 之前所有 call。
4. 体内对 .data 全局的读写：列出每一个 imm32 全局地址、地址所属段（用 sec_of）、以及该地址是否越出文件镜像（用 off_of(addr)+4 与文件长度 0x49a110 比较；越界即 BSS，禁写"静态值为 0"）。
5. 走查 0x7cdd54 出口与 0x7cdd5a（下个函数）之间的边界：给出 0x7cdd54 与 0x7cdd59 的完整字节，确认 0x7cdb14 的唯一 ret 就是 0x7cdd59。

### 二、裁定行走器 0x7cdbe8..0x7cdc1b 的表模型

R225 已声明 .data 类别表在 0x87c480，stride 12，每项三字段 {name 指针, default 指针, fn 指针}，六行有效（LC_ALL/LC_COLLATE/LC_CTYPE/LC_MONETARY/LC_NUMERIC/LC_TIME），表在 index 6 断裂（0x87c4c8 换表）。

现在行走器的起点是 0x87c48c、终点 0x87c4bc、步长 0xc。请独立实测并明确回答：

1. 0x87c48c 到底是 0x87c480 + 12（即 R225 模型的第 1 行 LC_COLLATE 基址），还是另有含义？请打印 0x87c480..0x87c4d0 全部字节（每 12 字节一组），并解释行走器访问的是每组的第几个 dword。
2. 行走器循环覆盖的 dword 地址集合（按 [ebx] 的地址枚举：0x87c48c、0x87c498、0x87c4a4、0x87c4b0、0x87c4bc？请实测 cmp 上界语义：cmp ebx,0x87c4bc 后 jle 是否包含 0x87c4bc 本身），以及每个地址的静态值与所属段。
3. [ebx] 的值是数据指针还是字符串指针？请对每个值做 cstr 尝试并给出可打印串；若不可打印给出它的 sec_of。
4. call 0x7ca610 与 call 0x7d15a0 分别做什么：给这两个函数 stats（条数/字节/ret）与首个 8 条指令，判断前者是否为带回传的串比较、后者是否为返回当前行/计数。禁臆造，只描述字节可见行为。
5. 明确给出结论句："R225 的 {name,default,fn} 三字段模型与行走器的实际访问模式是 一致 / 不一致"。若不一致，给出订正后的字段模型。

### 三、定体 0x7cde75（第二处 0x87c48c 引用者）

给 0x7cde75 全部 59 条指令（地址 + 助记符 + 操作数），并回答：

1. 首条 0x7cde75 的完整字节（主会话 lib 给出的助记符是 xor eax, 0x87c48c，这明显是解码伪影，请给出真实字节与真实首条指令，并核对 0x7cde75 是否真的是函数入口；若真实入口在 0x7cde73 或 0x7cde6f，请给出正确入口与依据）。
2. 0x7cde90 a384c48700（mov [0x87c484],eax）/ 0x7cde95 802000（and byte [eax],0）/ 0x7cde9e bf0c8a8100（mov edi,0x818a0c）/ 0x7cdeb2 call 0x7ce049 / 0x7cdecc call 0x7d4c00 / 0x7cded9 call 0x7cda90 这条链的参数与顺序，逐步给 push 栈，标注 arg1..argN 与谁清理。
3. 该函数是否就是"六类别全部重置"的入口（R213 曾记录 setlocale 六分类表 0x87c484 共 18 dword）。请从字节判断：它遍历的字节范围、写到的全局、以及两个 ret 的分支条件。
4. 0x7cde75 与 0x7cdea5 的关系：主会话 stats 用 0x7cdea5 当入口也得到 42 条 / 2 ret，请说明为什么（是否 0x7cdea5 是 0x7cde75 体内的一个偏移入口，还是 lib 的 cfg 在非指令边界上继续解码）。

## 输出

- 写到目录 /home/t628/projects/ra2-campaign-forge/_r226_r17/e1/
- REPORT.md：上面三节，逐条给地址与字节
- table.tsv：表头 addr	dwordval	sec	printable，覆盖 0x87c480..0x87c4d0 每 4 字节一行
- insns_7cdb14.tsv：表头 addr	bytes	mnemonic	op_str，0x7cdb14 的 196 条全部
- calls_7cdb14.tsv：表头 site	target	form	args

## 纪律

- 只写 _r226_r17/e1/ 目录，不改任何其他文件。
- 严禁对整段 .text 开 detail=True 一次性 disasm；用 lib 的 _insn 逐地址解码，或用 disasm_lite 分块。
- 所有命令带 timeout（建议 timeout 300），一次命令输出多项证据，禁止一条命令只取一个数。
- 每个结论必须附"你自己反汇编出的地址"；引用主会话给的数字要标注"引自任务卡，未独立复核"。
- 结论用 一致/不一致、是/否，不许"基本成立"。
- 报告用中文，不含反引号。
