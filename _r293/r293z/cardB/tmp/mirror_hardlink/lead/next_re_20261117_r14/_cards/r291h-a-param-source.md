# R291H-A — 0x5d5b60 六参数来源与类型静态取证

身份：exec，家族 hy4，provider magpie-anthropic，model work/cn:hy4flash-free。申请 80 轮，取得可复算结果即交付。

工作目录：/home/t628/projects/ra2-campaign-forge
只读语料：_r281_lead/insn.tsv（4 列制表符 p0=hex 地址 p1=字节 p2=助记符 p3=操作数）；out/reverse/symbols.json
二进制：ra2bench/gamemd.exe（ImageBase 0x400000，.text RVA/原始偏移 0x1000）
工具：python3 + pefile + capstone 5.0.7

防 OOM 硬红线：全段统计只用 insn.tsv 文本扫描；detail=True 只对少数命中地址的 64 字节窗口开启；禁止整段 .text 一次性 disasm；命令带 timeout。

## 开局问题与判据

R291G 已闭合共享基类 0x5d5b60 体内唯一对象写 0x5d5bba mov dword ptr [esi+0x28], edx（TSV 895628，edx 来自入口 +0x10 参数），六个构造函数均调用 0x5d5b60。本卡问：六个工厂传入 0x5d5b60 的第 4 个栈参数（ebp+0x10 即 +0x10）究竟是何值，来自入口实参还是栈局部；以及该参数能否静态确定为 C++ 指针类型。
候选 H1：六个工厂把入口参数原样转发给 0x5d5b60 的 +0x10 槽，源为工厂自己的调用者实参。
候选 H2：六个工厂各自计算或读取栈局部或全局量后写入 +0x10 槽，源非入口实参。
区分观察：在六个工厂 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0 体内枚举全部对 call 0x5d5b60 前 push 的指令，回溯每个 push 源操作数的定义指令。若源均为工厂入口参数（如 ebp+8/0xc/0x10 或 ecx/edx 保存的 this 派生物），H1 成立；若出现 [ebp-local]、全局地址、常量或计算式，H2 成立；两者皆见则逐个标注并给出统计。

## 需要一次脚本算完并输出的事项

T1. 读 PE 复核 sha256/ImageBase；从 insn.tsv 抽六个工厂体（函数起点到首个 ret 或下一函数起点），输出每个工厂边界、指令数、call 0x5d5b60 地址、调用前 12 条指令清单、push 数量与顺序。正控：每个工厂恰有 1 条 call 0x5d5b60，共 6 条；反控：以 0x5d8110 作起点不得出现该工厂同样的六参 push 模式。
T2. 对每次 call 0x5d5b60 的第 4 个 push（对应 +0x10），回溯其源操作数：若是寄存器，向前找最近的定义（mov/xor/lea/cmp 等）并输出；若是 [ebp±disp] 或全局地址，直接标注。生成 6 行源操作数表（工厂地址、push 指令地址、源文本、源类别：入口参数/栈局部/全局/常量/未定）。正控：每个源均能给出至少一条候选定义或明确标注未定；反控：不把 0x5d5bba 自身的 edx 定义误当作工厂 push 源。
T3. 以 0x5d7590 的六个调用点 0x5d7d5a/0x5d7d86/0x5d7db2/0x5d7dde/0x5d7e0a/0x5d7e36 为上游，枚举每个调用点前 8 条指令中 push 的源，追踪它们到 0x5d7ce0 入口参数或局部/全局。与 T2 的六工厂源表比对，给出是否一致的逐行结论。正控：六调用点 push 数一致；反控：错位的调用点 0x5d7d00 不得匹配任何工厂。
T4. 对全部关键 push 地址单独开 detail=True 的 64 字节窗口反汇编，核对操作数语义与 TSV 文本一致；输出每个窗口的反汇编与地址。正控：detail 文本与 TSV 文本一致；反控：在 0x5d5bba+1 错位地址读 dword 不得等于 895628。
T5. 对 H1/H2 裁决，给出六行最终表：工厂、第 4 参数源、类别、证据地址、能否静态定名为 C++ 类型。禁止把静态推断写成运行时已验证；无法确定时如实标注未定。

## 纪律

- 一次脚本完成全部取证，脚本写 _r291/r291h/cardA.py，输出写 _r291/r291h/cardA.txt；报告必须含正反控、脚本自测，每个 T 项独立小节。
- 卡面与报告禁止反引号字符；数字先实测再填。
- 不碰门禁脚本，不读 harness/server.py/re_guardian.py/re-tool 源码，不做动态取证。
