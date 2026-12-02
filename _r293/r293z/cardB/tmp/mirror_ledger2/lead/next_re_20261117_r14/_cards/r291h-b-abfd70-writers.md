# R291H-B — 0xabfd70 标志位与 0xabfdb0 向量写入方静态定位

身份：exec，家族 hy4，provider magpie-anthropic，model work/cn:hy4flash-free。申请 80 轮，取得可复算结果即交付。

工作目录：/home/t628/projects/ra2-campaign-forge
只读语料：_r281_lead/insn.tsv（4 列制表符 p0=hex 地址 p1=字节 p2=助记符 p3=操作数）；out/reverse/symbols.json
二进制：ra2bench/gamemd.exe（ImageBase 0x400000，.text RVA/原始偏移 0x1000）
工具：python3 + pefile + capstone 5.0.7

防 OOM 硬红线：全段统计只用 insn.tsv 文本扫描；detail=True 只对少数命中地址的 64 字节窗口开启；禁止整段 .text 一次性 disasm；命令带 timeout。

## 开局问题与判据

R291G 已证 0x5d7ce0 内六次 0x5d7590 调用为直线顺序初始化，且 +0x28 写入经共享基类闭合。本卡独立问：0x5d7ce0 前置循环读取的 0xabfd70 标志位与 0xabfdb0 向量的写入方在哪里，元素来自何处。
候选 H1：0xabfd70/0xabfdb0 由 0x5d7ce0 自身或紧邻初始化函数写入，属于同一初始化流程的内部状态。
候选 H2：两者由更上游的全局初始化代码写入，0x5d7ce0 只是消费者。
区分观察：全 .text 用 insn.tsv 文本扫描寻址 0xabfd70/0xabfdb0（含 0xabfdb0 后向量元素步长），枚举所有读与写；若写站点落在 0x5d7ce0 所在函数体内或紧邻函数中，H1 成立；若写站点只在其它初始化函数中，H2 成立；若无写站点则记录为静态不可定。

## 需要一次脚本算完并输出的事项

T1. 读 PE 复核 sha256/ImageBase；文本扫描 insn.tsv，统计全部操作数含 0xabfd70 或 0xabfdb0（以及 0xabfdb4、0xabfdb8 等步长访问，若存在）的指令，输出地址、字节、完整文本、读/写方向（依据目的操作数位置）。正控：两个地址各有至少 1 条引用；反控：错位地址 0xabfd71/0xabfdb1 不得命中任何有效指令。
T2. 对 T1 每条写站点，定位所在函数边界（以 insn.tsv 已知函数起点或前后 ret 估计），输出函数名（若 symbols.json 有）或区间；统计写站点的源操作数类别（寄存器/全局/常量/计算式）。正控：写站点均能归入某区间；反控：不把只读引用误标为写。
T3. 抽 0x5d7ce0 全函数体，枚举其中对 0xabfd70/0xabfdb0 的全部引用（读和写），与 T1 的全表比对，明确 0x5d7ce0 是纯消费者还是也写入；同时输出前置循环的边界与循环变量来源。正控：引用地址可逐条列全；反控：在 0x5d7ce0 外随机区间不得伪造对该向量的引用。
T4. 对 T1/T3 的关键引用地址单独开 detail=True 的 64 字节窗口反汇编，确认读/写方向和操作数语义。正控：detail 文本与 TSV 一致；反控：错位字节窗口不得还原出同一地址引用。
T5. 给出最终裁决表（地址、方向、所在函数、源/目的、证据等级），明确哪些写入方仍不可静态确定。禁止写成运行时已验证。

## 纪律

- 一次脚本完成全部取证，脚本写 _r291/r291h/cardB.py，输出写 _r291/r291h/cardB.txt；报告必须含正反控、脚本自测，每个 T 项独立小节。
- 卡面与报告禁止反引号字符；数字先实测再填。
- 不碰门禁脚本，不读 harness/server.py/re_guardian.py/re-tool 源码，不做动态取证。
