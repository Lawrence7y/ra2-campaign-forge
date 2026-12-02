# R296-A — MultiplayerGameMode 元素 +0x28 非栈基址写的类型归属缩小

## 身份与任务

你是 gamemd.exe 静态逆向执行员。输出实测地址、字节和计数，禁止预估。工作目录 /home/t628/projects/ra2-campaign-forge。只读语料：_r281_lead/insn.tsv（4 列制表符，p0=hex 地址 p1=字节 p2=助记符 p3=操作数，1392706 行）；二进制 ra2bench/gamemd.exe（ImageBase 0x400000）。工具 python3 + pefile + capstone。

防 OOM 硬红线：严禁对整段 .text 开 detail=True 后 md.disasm；全段口径只用 insn.tsv；只有命中地址的小窗口（每个 <=64 字节）可用 objdump 或 capstone detail。所有后台命令带 timeout。

## 开局问题与判据

问题：R295 已证全语料 +0x28 写类 2385 条，其中非栈基址（排除 [esp]/[ebp]）367 条是类型未定上界；容器 0xabfda0 的 Items=0xabfda4 / Count=0xabfdb0 / Capacity=0xabfdb4，7 槽虚表 0x7eed20 指向的操作函数体内 +0x28 写为 0。本轮追问：367 条中到底有没有任何一条可归到 MultiplayerGameMode 元素构造/工厂路径？

候选 H1：至少一条非栈 +0x28 写落在元素构造/工厂路径，可作写站点；H2：367 条按基址类型、所属函数、交叉引用均无法归到该元素类型，静态继续不可证。区分观察：若某写站点所在函数与 0x5d5f30/0x5d5e10/0xabfda0 容器操作有直接调用或对象地址同源关系，且目的基址可回溯到元素指针，H1 成立；若 367 条的可证归属全部指向其它类型（字符串/向量/栈对象/全局对象），H2 成立。

## 上游锚点（不要重复验证，仅作定位）

- 0x5d5f30 体 0x5d5f30..0x5d5ff8，cmp [eax+0x28],ecx 在 0x5d5fe6 字节 394828。
- 0x5d5e10 体，0x5d5ec7 a1a4fdab00 mov eax,[0xabfda4]，0x5d5ecc 5b pop ebx，0x5d5ecd 8b00 mov eax,[eax]，ret 于 0x5d5ecf。
- vtable 0x7eed20 七槽 [0x5d8900,0x5d8550,0x5d8730,0x5d8110,0x5d87e0,0x5d8140,0x5d8160]；-1 槽 0x7eed1c = COL 0x806f28（RTTI DynamicVectorClass<MultiplayerGameMode>）。
- 0xa8b238 单例，+0x04 = 0xa8b23c = MultiplayerGameMode*。

## 需要一次脚本算完并输出的事项

T1. 重算 367 条非栈 +0x28 写：按基址寄存器类别（eax/ebx/ecx/edx/esi/edi/ebp/esp/其它）、写助记符、所在函数起点分组计数；输出全部 367 条的地址+字节+指令（允许分块列在报告中，但必须完整可复核），并给分组表。正控：0x5d5fe6 的 cmp 与 0x697f29 的 mov eax,[eax+0x28] 必须能被同源扫描捕获为读；反控：0x83efd0/0x83efcf/0x83efd1 引用计数。

T2. 对每条非栈写，按所在函数起点去重后，列出这些函数是否直接调用 0x5d5f30、0x5d5e10，或引用 0xabfda0/0xabfda4/0xabfdb0/0xabfdb4，或引用 0xa8b238/0xa8b23c/0xa8b250；输出交集清单和地址。若无交集，明确写 0。

T3. 沿 0x5d5f30/0x5d5e10 的调用者（16/15）和七槽虚表函数体的调用者做一层调用图展开：输出所有直接 call 到这些函数的位置及所在函数起点；在这些上层函数的函数体内检查 367 条非栈 +0x28 写的命中数，给地址清单。限定一层，不递归全程序。

T4. 从 PE 原始字节独立复核 0x5d5ec7..0x5d5ecf、0x5d5fe0..0x5d5ff8、0x697f20..0x697f30 三段，各给十六进制字节串和 capstone 反汇编（detail 只对这几条开）。

T5. 给 H1/H2 裁决，并列出仍无法定名的写站点数量、判据不足的具体原因。禁止把 367 条直接称为写站点。

## 纪律

- 一次脚本完成全部取证，脚本写 _r296/cardA.py，输出写 _r296/cardA.txt；报告必须含正反控、脚本自测。
- 卡面与报告禁止反引号字符；数字先实测再填。
- 不碰门禁脚本，不读 harness/server.py/re_guardian.py/re-tool 源码，不做动态取证。
