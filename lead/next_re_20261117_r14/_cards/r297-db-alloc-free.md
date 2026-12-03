# R297DB — 0x7c8e17 分配器与 0x7c8b3d 释放器调用者界面对照

身份：exec，family hy4，provider magpie-anthropic，model work/cn:hy4flash-free。
申请 80 轮；取得可复算证据即交付，禁止逐条命令磨预算。

工作目录：/home/t628/projects/ra2-campaign-forge
只读语料：_r281_lead/insn.tsv（4 列制表符 p0=hex地址 p1=字节 p2=助记符 p3=操作数，1392706 行）
二进制：ra2bench/gamemd.exe（ImageBase 0x400000，.text RVA 0x1000）
符号：out/reverse/symbols.json（sha 4446f4f6）
工具：python3 + pefile + capstone 5.0.7

防 OOM 红线：全段只读 insn.tsv 文本；detail=True 仅对命中入口各 <=64 字节窗口开启；禁止对整段 .text 开启 detail=True 后 md.disasm。后台命令带 timeout。

## 待回答问题与判据

问：0x7c8e17（此前识别为分配器 thunk）与 0x7c8b3d（此前识别为析构/释放薄壳）是否是同一对象的成对分配/释放接口，还是各自有不同调用者形态？
H1：两者调用者集合存在交集且在至少一处同一函数体内前后配对（先 call 7c8e17 后 call 7c8b3d）；H2：调用者形态分离，7c8e17 几乎总在构造路径 push size 后调用，7c8b3d 在对象清理路径 mov [esi],0 后调用，无同函数配对证据。
区分观察：全语料直接 call 两地址各自调用者数量与地址集合，是否有同一宿主函数同时直接调用两者且有先后关系；若有交集且顺序一致则 H1，否则 H2。

## 上游锚点（仅定位）

- 0x7c8e17 体：6a01 push 1; ff742408 push [esp+8]; call 0x7c9442; pop ecx; pop ecx; ret。
- 0x7c8b3d 此前在 0x7b46f0 11 条析构薄壳中调用，随后 mov [esi],0。
- 0x5d86d0 容量初始化 0x5d8704 call 0x7c8e17；0x5d8172 工厂薄壳 call 0x7c8e17。

## 一次脚本完成并输出

T1. 全语料扫描所有直接 call 0x7c8e17 与 call 0x7c8b3d 的指令，逐条给地址+字节+指令+所在函数起点（insn.tsv 顺序从入口到首个 ret 近似）；分别统计调用者数量、去重宿主起点集合、按地址排序的完整清单。

T2. 求两宿主起点集合交集；对每个交集宿主，输出该函数体内两个 call 的先后顺序（按地址）与所处指令窗口各 8 条，判断是否构成分配-释放配对。若无交集明确写零。

T3. 对两入口各从首个 ret 定界，输出函数体全部指令（地址+字节+指令）、直接 call 目标去重、写型指令清单、参数使用形态（push/pop 数量、是否 c3/ret 4/ret 8）。

T4. PE 原始字节复核：两入口各 32 字节窗口 hex 串与 capstone detail 反汇编，与 insn.tsv 前 6 条逐条比对。

T5. H1/H2 裁决与可复算差异清单。禁止把静态相邻称为运行期成对对象。

## 纪律

- 一次脚本完成 T1..T5，脚本存 _r297/r297db/cardB.py，输出 _r297/r297db/cardB.txt；含正反控与脚本自测。
- 卡面与报告禁止反引号；数字先实测再填；不碰门禁脚本；不做动态取证；不追查 harness/server.py/re_guardian.py/re-tool 源码。
