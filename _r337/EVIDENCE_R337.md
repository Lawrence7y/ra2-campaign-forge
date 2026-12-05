# R337 静态取证证据

日期：2026-12-05。范围：t628 本机静态取证，未启动 gamemd.exe，未做动态推断，未修改门禁或 FACT_INDEX。

## 语料与工具

- PE：ra2bench/gamemd.exe，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；.text VA 0x401000，raw 0x1000。
- 解码语料：_r281_lead/insn.tsv，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，物理行 1392706，解析失败 0，列 addr/bytes/mnemonic/operands。
- 主会话独立复算脚本：_r337/lead_recompute.py，单次 TSV 流 + 有界 PE 字节读取；输出 _r337/lead_recompute.txt 88 行，CR 0。
- 免费 HY4 执行卡 A：任务 2099，22 轮，4.87 分钟，申请 80 轮，无 OVERTIME；交付 _r337/cardA/evidence.py、result.txt、SUMMARY_A.md。
- 免费 HY4 执行卡 B：任务 2100，20 轮，4.60 分钟，申请 80 轮，无 OVERTIME；交付 _r337/cardB/evidence.py、result.txt、SUMMARY_B.md。
- 两卡全部文件 CR 0、反引号 0。本轮 MAX_SUBAGENTS=3，并发两张执行卡，无跨家族审计（无依赖争议点需要审计，主会话规则 D 亲自复算全部关键结论）。

## Q1：0xb78b94 的写者集合与 0x14 步长记录字段语义

问题：R336 确定消费者从 0xb78b98 堆块 +0xc 起以 0x14 步长遍历，并以 cmp ebx,[0xb78b94] 定循环边界。谁写 0xb78b94，字段 +0xc 与 +0x10 的实际用途是什么？区分观察：全语料写者集合与 ret 有界体、字段到调用参数的解码映射。

裁定 H2：0xb78b94 没有唯一 writer；全语料 16 处引用中有 4 个读-改-写者，均为 inc/dec/and 形式。字段 +0xc 与 +0x10 映射到两个不同的调用族，不是同一调用的一对连续参数。

全语料 0xb78b94 引用 16 处（主会话复算逐行一致）：
- 0x7cf6f0 cmp dword ptr [0xb78b94], ebx，字节 391d948bb700
- 0x7cf739 cmp ebx, dword ptr [0xb78b94]，字节 3b1d948bb700
- 0x7cf7a3 and dword ptr [0xb78b94], 0，字节 8325948bb70000（写者）
- 0x7cf7bd mov eax, dword ptr [0xb78b94]，字节 a1948bb700
- 0x7cfab2 mov eax, dword ptr [0xb78b94]
- 0x7cfae1 dec dword ptr [0xb78b94]，字节 ff0d948bb700（写者）
- 0x7cfb19 mov eax, dword ptr [0xb78b94]
- 0x7cfe1c mov eax, dword ptr [0xb78b94]
- 0x7cfe5a mov eax, dword ptr [0xb78b94]
- 0x7cfebc inc dword ptr [0xb78b94]，字节 ff05948bb700（写者）
- 0x7d033b cmp dword ptr [0xb78b94], 1
- 0x7d0355 mov eax, dword ptr [0xb78b94]
- 0x7d0381 dec dword ptr [0xb78b94]，字节 ff0d948bb700（写者）
- 0x7d0398 mov eax, dword ptr [0xb78b94]
- 0x7d03c7 cmp dword ptr [0xb78b94], edi
- 0x7d066e cmp eax, dword ptr [0xb78b94]

写者 ret 有界体（执行卡 A 给出，主会话复核地址集一致）：0x7cf7a3 体 0x7cf79b..0x7cf7bc 6 行；0x7cfae1 体 0x7cf7e7..0x7cfb12 263 行；0x7cfebc 体 0x7cfe1b..0x7cfecc 52 行；0x7d0381 体 0x7d02bd..0x7d038e 52 行。0x7cf7a3 是 6 行短 reset 体（0x7cf79c and [0xb78b90],0；0x7cf7a3 and [0xb78b94],0；0x7cf7aa push 1；0x7cf7ac mov [0xb78b8c],eax；0x7cf7b1 mov [0xb78b84],0x10；0x7cf7bb pop eax）。卡片预期锚点 a3948bb700（mov [0xb78b94],edx）在解码语料与 PE 原始字节中均 0 次，H1 单一 writer 假设被否定。

字段用途解码（主会话独立复算 0x7cf6f0..0x7cf760 共 29 行）：
- 0x7cf6f7 mov ebp,[0x7e127c]，PE 导入为 KERNEL32.dll HeapFree。
- 0x7cf706 mov edi,[0x7e1290]，PE 导入为 KERNEL32.dll VirtualFree。
- 0x7cf70c lea esi,[eax+0xc]，字节 8d700c；0x7cf735 add esi,0x14，字节 83c614。
- 0x7cf719 push dword ptr [esi] = 记录 +0xc；0x7cf71b call edi = VirtualFree，前两参 0x4000、0x100000。
- 0x7cf724 push dword ptr [esi] = 记录 +0xc；0x7cf726 call edi = VirtualFree，前两参 0x8000、0。
- 0x7cf728 push dword ptr [esi+4] = 记录 +0x10；0x7cf72b push 0；0x7cf72d push [0xb78b9c]；0x7cf733 call ebp = HeapFree，故 +0x10 是 HeapFree 的 lpMem。
- 0x7cf743 push [0xb78b98]；0x7cf749 push 0；0x7cf74b push [0xb78b9c]；0x7cf751 call ebp 只推送全局，不推送任何记录字段。卡片原始假设 +0xc 与 +0x10 是同一调用连续参数不成立。

字段写入侧（主会话复算 0x7cf7bd..0x7cf88f）：0x7cf7bd mov eax,[0xb78b94]，0x7cf7c2 lea ecx,[eax+eax*4]，0x7cf7c5 mov eax,[0xb78b98]，0x7cf7ca lea ecx,[eax+ecx*4]，即按 0x14 步长算出数组末端；0x7cf7d5 sub edx,[eax+0xc]，0x7cf7d8 cmp edx,0x100000，0x7cf7e0 add eax,0x14 逐记录扫描。更深处 0x7cf7f6 mov eax,[ecx+0x10]，0x7cf7fb sub esi,[ecx+0xc]，0x7cf805 shr esi,0xf，表明 +0xc 与 +0x10 是地址区间的起止值，按 0x1000 页粒度切分位图。该解释只到地址区间和页粒度，不推定对象类型。

正反控：Positive 0x7cf70c 原始字节 8d700c 出现 1 次；a39c8bb700 出现 1 次；a3988bb700 出现 2 次（0x7cf794 主写与 0x7cfd55 另一处），主会话已解码确认 0x7cf794 是 R336 的目标写者。Negative 0x401000 起始不含相关引用；假地址 0x7cf73a 无精确解码行；a3948bb700 原始字节 0 次。IAT 复算：0x7e127c HeapFree、0x7e1290 VirtualFree、0x7e1190 HeapDestroy、0x7e1278 HeapAlloc、0x7e1298 HeapCreate、0x7e1288 GetVersion。

## Q2：GetVersion 三全局的全语料读者

问题：0xb781d0、0xb781cc、0xb781c8 是否在更宽函数边界内被读取，并进入堆路径。区分观察：全语料读者集合与 ret 有界体。

裁定 H1：三个全局在全解码语料中各只有 1 处引用，均是写者；读者 0，歧义 0。执行卡 B 与主会话独立复算一致。

- 写者：0x7cd84d mov dword ptr [0xb781d0], ecx，字节 890dd081b700；0x7cd858 mov dword ptr [0xb781cc], ecx，字节 890dcc81b700；0x7cd861 mov dword ptr [0xb781c8], eax，字节 a3c881b700。
- 原始字节：三条写者编码在 .text 中各 1 次，文件偏移 0x3cd84d、0x3cd858、0x3cd861；三条典型读者编码 8b0dd081b700、8b0dcc81b700、a1c881b700 均 0 次。
- IAT 0x7e1288 经 pefile 解析为 KERNEL32.dll GetVersion。
- 32 字节窗口 sha256：0x7cd84d 6d6c647e400debf161574fc8ae7e18648a88eba580478d255cd39e03e8248a7e；0x7cd858 d97d9980419d43ded189a81dfdeb4ed829912a9e589a4ff32fb08ebc839fa736；0x7cd861 ac4fb397883c68c341718de6aed3f201f796339efa7923cc3e56573a925e238c。
- 正反控：假地址 0x7cd84e、0x7cd859、0x7cd862 无精确解码行；写者唯一性 PASS。

## 主会话规则 D 复算

- 语料/PE 双 sha256 匹配PASS；物理行 1392706 PASS；解析失败 0 PASS。
- 0xb78b94 引用 16 PASS；写者地址集合 0x7cf7a3、0x7cfae1、0x7cfebc、0x7d0381 PASS；a3948bb700 解码 0、原始 0 PASS。
- 0x7cf6f0..0x7cf760 的 29 行逐行解码 PASS，字段到 VirtualFree/HeapFree 参数映射 PASS。
- 0x7cf7bd..0x7cf88f 的 0x14 步长末端计算和页粒度区间计算 PASS。
- 三版本全局各 1 引用、读者 0、写者唯一、原始读者编码 0 PASS；IAT 解析 PASS。
- 关键原始字节计数 PASS：a3948bb700=0、a3988bb700=2、a39c8bb700=1、8d700c=1、83c614=11、890dd081b700=1、890dcc81b700=1、a3c881b700=1。

## 未排除与限制

- 0xb78b94 计数增减的调用者语义、0x14 记录数组的元素类型、+0xc/+0x10 所描述内存的实际内容均为运行期问题，留待 win-main 或后续静态证据，本轮不做动态推断。
- 三版本全局没有静态读者，不排除通过未解码间接路径或非标准编码访问；现有语料口径只能给出读者 0。
- 本轮未改门禁、未改 FACT_INDEX、未启动 gamemd.exe、未对整段 .text 开 detail，未发现孤儿取证进程。
