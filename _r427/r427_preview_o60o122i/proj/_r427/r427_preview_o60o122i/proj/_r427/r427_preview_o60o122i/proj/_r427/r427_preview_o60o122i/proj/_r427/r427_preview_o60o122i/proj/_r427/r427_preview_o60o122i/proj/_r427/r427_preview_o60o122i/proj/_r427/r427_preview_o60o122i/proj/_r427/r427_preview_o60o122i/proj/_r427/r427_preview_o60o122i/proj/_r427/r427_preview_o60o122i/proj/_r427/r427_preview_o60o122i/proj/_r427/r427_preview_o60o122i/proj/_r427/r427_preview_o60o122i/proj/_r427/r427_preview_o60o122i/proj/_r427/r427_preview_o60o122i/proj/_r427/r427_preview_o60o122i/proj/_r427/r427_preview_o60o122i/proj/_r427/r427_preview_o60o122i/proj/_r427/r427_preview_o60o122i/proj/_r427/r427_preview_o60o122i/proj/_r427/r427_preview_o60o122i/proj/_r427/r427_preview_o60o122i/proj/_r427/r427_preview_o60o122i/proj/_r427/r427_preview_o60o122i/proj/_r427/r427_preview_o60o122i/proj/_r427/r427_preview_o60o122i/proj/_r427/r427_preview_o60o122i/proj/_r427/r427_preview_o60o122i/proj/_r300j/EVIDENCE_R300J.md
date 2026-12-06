# R300J 静态本体证据 — 标志回调门与第二分配调用者

## 0 开局问题与判据

承接 R301I 未取得项。

问题 A：0x7d06e8 是否是单一共享的标志回调门，四个 0xb782c8 操作数是否同属一个 ret 界体且全局只读不写，间接 callee 是否唯一可命名。H1：四点同体且全局只读、单间接源；H2：操作数跨体、存在写入或多源，故单共享门读法被否。判据：精确 token 全语料普查、ret 字节扫描、严格体逐行解码、仅命中地址开 detail 的字节核对、伪 token 与伪 E8 目标负控。

问题 B：0x7c9442 的第二个直接 E8 调用者 0x7c8e1d 是否把返回指针作为数组元素或字段保存，形成第二个独立消费者。H1：有字段或索引存储；H2：只是薄转发桩，调用后零 eax 使用与零索引存储。判据：严格 ret 界体、调用前后逐行解码、四个 bounded-allocation 全局命中、原始 rel32 入边普查、伪目标负控。

语料：_r281_lead/insn.tsv（1,392,706 行，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e）；ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000，.text RVA 0x1000 raw 0x1000）。全程仅流式 TSV 与有界 PE 读；未启动 gamemd.exe，未对整段 .text 开 detail 反汇编，无孤儿进程。

## 1 执行卡与交付

| 卡 | 任务号 | 模型 | 实际轮次 | 产物 | 判词 |
|---|---|---|---|---|---|
| A | 1790 | work/cn:hy4flash-free | 25 轮 / 557 秒（申请 80，带 OVERTIME 9.28 分对 8.0 分预算） | _r300j/cardA/{evidence.py,result.txt,SUMMARY_A.md} | H2 |
| B | 1791 | work/cn:hy4flash-free | 16 轮 / 347 秒（申请 80，无 OVERTIME） | _r300j/cardB/{evidence.py,result.txt,SUMMARY_B.md} | H2 |
| AUD | 1792 | work/cn:hy4flash-free | 14 轮 / 209 秒（申请 80，无 OVERTIME） | _r300j/audit/{audit_r300j.py,audit_out.txt} | C1 到 C6 全 PASS |

result.txt 整文件 sha256：A=8491a22920533d29bd8d7b02788d7dc2e8757727269f1e0e90f7ae0a064315b8（12299 B），B=8c163024d873f13f615dd5ac467505507e6f529c6549c9ca29ebd59397feed1d（6377 B）。审计输出 audit_out.txt sha256 534a85730211842ae4294046c329283fbe1a77c6fc7c13ef3aa8c23e40600438（3530 B）。三份 result/summary/audit 文本均 LF、零 CR、零反引号。cardB/evidence.py 源码内有一处反引号，仅出现在脚本注释中，不进入证据或摘要文本，已如实记录。

## 2 问题 A：操作数跨三个 ret 段，判 H2

全语料单遍精确 token 普查：0xb782c8 四命中，地址为 0x7d06ca、0x7d06d2、0x7d06e2、0x7d06e8；伪 token 0xb782c9 与 0xb782c7 均零命中；0xb782c4 三命中，地址为 0x7c9430、0x7d1059、0x7d33d5；伪 token 0xb782c5 零命中。

有界 PE 字节扫描在 0x7d06c0 至 0x7d0703 内找到 c3 于 0x7d06e1、0x7d06e7、0x7d06ff、0x7d0702。因此四个操作数分属至少三个 ret 段：0x7d06ca 与 0x7d06d2 在 0x7d06c1 起的函数体，0x7d06e2 是 0x7d06e2..0x7d06e7 的单指令 getter 体，0x7d06e8 在 0x7d06e8..0x7d06ff 的 gate 体。更关键的是 0x7d06d2 字节 a3c882b700 解码为 mov dword ptr [0xb782c8], eax，是明确写入；0x7d06ca、0x7d06e2、0x7d06e8 均为读取。H1 的同体且只读两项同时被否，判 H2。

严格 gate 体 0x7d06e8..0x7d06ff 共 11 行 24 字节：mov eax, dword ptr [0xb782c8]；test eax,eax；je 0x7d0700；push dword ptr [esp+4]；call eax；test eax,eax；pop ecx；je 0x7d0700；push 1；pop eax；ret。体内唯一间接调用为 0x7d06f5 ffd0 call eax，目标寄存器 eax 最近由 0x7d06e8 从全局装入；体内零 0xb782c8 写入、零间接 jmp。不声称运行期 callee 身份。主会话用正确 .text 映射（raw offset 等于 VA 减 0x400000）重新扫描 PE 原始 rel32，确认到 0x7d06e8 的 E8 入边恰三条，来自 0x7c9461、0x7d1063、0x7d33df，伪目标 0x7d06e9 零入边。

## 3 问题 B：薄转发桩，判 H2

0x7c8e1d 所在严格体为 0x7c8e17..0x7c8e24，6 行 14 字节：

- 0x7c8e17 6a01 push 1
- 0x7c8e19 ff742408 push dword ptr [esp+8]
- 0x7c8e1d e820060000 call 0x7c9442
- 0x7c8e22 59 pop ecx
- 0x7c8e23 59 pop ecx
- 0x7c8e24 c3 ret

调用实参是字面量 1 与从调用者转发的 dword [esp+4]，不是数组派生局部变量，也不是 bounded-allocation 全局。调用后体内只有两个 pop 与 ret：零 eax 读取或写入、零 null test、零 eax 写内存、零 scale 1/2/4/8 索引存储。严格体对 0xb782c4、0xb782c8、0xb78bc0、0xb78bbc 的引用均为 0。原始 rel32 E8 普查仅有两条入边到 0x7c9442，来自 0x7c8e1d 的 e820060000 与 0x7c943a 的 e803000000；伪目标 0x7c9443 零入边。故确有第二个直接调用者，但不构成把返回指针作为数组元素或字段保存的第二消费者，判 H2。

## 4 执行与复算

主会话独立脚本 _r300j/lead_recompute.py 单次流式 TSV 加有界 PE 读，45/45 PASS，覆盖两个 sha256、1392706 行与列直方图、11 个 VA 映射与 PE/TSV 字节一致、四个与三个精确 token 普查及伪控、0x7c9442 的两条入边及伪控、0x7c9430 的 54 条入边及伪控、gate 窗四个 c3 位置、0x7d06e2 单指令体、0x7c8e1d 体存在 ret 及三个正向控制。开发期两次订正：第一版把 gate ret 误写为 0x7d0712，按实测改为 0x7d06ff；第一次临时 PE 扫描把 .text raw 起点误用 0x400，按 PE 段表订正为 raw offset 等于 VA 减 0x400000，三条 gate 入边随即在原始字节中复现。审计员 1792 的 C1 到 C6 已由主会话同脚本与第二套正则复算全部成立，未直接采信其结论。无动态取证、无 whole-text detail、无孤儿，门禁与 FACT_INDEX 未改。
