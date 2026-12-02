# R274-A 执行卡：XYR.dll 与 xwis.dll 是否同源（静态字节判据）

## 背景（主会话已实测，勿重复）
- ra2bench/XYR.dll 333312 B，sha256 60b48f9093505e43a26211a0d3b6214cda82de0d531e5b14a0191045e98ed03e，ImageBase 0x10000000，EP 0x1002aca5，6 节（.text/.rdata/.data/.tls/.rsrc/.reloc）。
- 导出表只有 1 项：ord1 ?X@@YAXXZ RVA 0x14d0，函数体就是 c3（ret）+ int3 填充。
- 导入 124 项：KERNEL32.dll 110 + WS2_32.dll 14。无 WININET、无 USER32/COMCTL32/IMM32。
- TLS 目录 VA 0x10052000/0x10052001/0x1004fd54/0x1003f29c，回调数组只有 1 项 0x10029060；该回调 cmp [esp+8],3 → call 0x10028c40（TlsFree 分支），另有链式回调指针 [0x100415cc]。
- 字符串：xwis.net 在 0x10046d20，PDB 路径 0x10047358 为 C:\Program Files (x86)\Red Alert 2\XYR.pdb，另有一处 xwis 只出现 1 次。
- ra2bench/xwis.dll 与 ra2bench/xwis0.dll 逐字节相同（sha 09552487cffa83b9），463872 B，EP 0x1003b07e，同 6 节布局，导出同样只有 ord1 ?X@@YAXXZ（RVA 0x25a0），导入含 COMCTL32/IMM32/WININET/KERNEL32/USER32/SHELL32/WS2_32。

## 本轮要回答的问题
XYR.dll 是否是 xwis.dll 同一套源码的另一次编译（即同一网络客户端换名/换配置），还是不同来源的独立程序？哪条观察能区分「同源不同编译」与「同源同编译只改资源/字符串」与「不同源」？

## 必须产出的可复算证据（一次命令输出全部）
1. 两文件 .text 区段（按各自 PointerToRawData/SizeOfRawData 取字节）做 32 字节 shingle（步长 8）集合，报 |A|、|B|、|A∩B|、Jaccard；再用 16 字节 shingle 复核一次。要求给出两文件 .text 的 raw 偏移与大小。
2. 定位并打印下列各处的前后 64 字节反汇编（i686-w64-mingw32-objdump 或 python3-capstone，禁止对整段 .text 开 detail）：
   - 引用 xwis.net 字符串的代码（先在两文件 .text 线性扫描该字符串地址的立即数，报告命中地址数，再逐命中点反汇编）
   - 导出 ?X@@YAXXZ 函数体（两文件各前 16 字节）
   - TLS 回调入口（XYR 0x10029060、xwis 侧对应地址）
3. 版本资源与调试目录：两文件的 RT_VERSION 资源里 FileVersion/ProductVersion/ProductName/OriginalFilename/InternalName 字符串，以及 DEBUG 目录 PdbFileName/PdbAge/PdbSignature（GUID+Age）与 TimeDateStamp。逐字段列表，缺项写 NONE。
4. 两文件的 TimeDateStamp / SizeOfImage / CheckSum / 链接器版本（Rich 头里的链接器 build 号或 OptionalHeader 里可得的证据）对照表。
5. 结论只写这三类之一：同一源码另一次编译 / 同一二进制只改字符串与资源 / 不同源。每条结论必须挂上面 1-4 的实测数字，数字先实测再填，禁止预估。

## 纪律
- 只在 /home/t628/projects/ra2-campaign-forge 下读写，产物写 _r274/A_*。
- 脚本必须带 timeout，收口前 ps 确认无孤儿进程。
- 严禁对整段 .text 开 md.detail=True 一次性 md.disasm()；用 disasm_lite 或 64KB 分块，仅命中点单独 detail。
- 报告用纯文本/表格，不要 Markdown 反引号。
