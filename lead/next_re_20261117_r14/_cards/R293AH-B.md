# 卡 R293AH-B · 静态本体：0x583180 出参结构与 0x42d204 的 0x84 虚调用来源

## 角色
执行员（exec），只读静态取证。不得启动 gamemd.exe，不得做动态采样，不得整段 detail 反汇编（全段线性扫描只能用 disasm_lite 或 <=64KB 分块，仅单点窗口开 detail），禁止修改仓库既有文件。所有产物只写 _r293/r293ah/cardB/。用一次性 python3 here-doc 完成检索、统计、校验、正反控，禁止逐条单点命令磨轮次。请申请 80 轮。

## 输入
- EXE: ra2bench/gamemd.exe，ImageBase 0x400000，静态基线 sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- 指令表: _r281_lead/insn.tsv（1392706 行，字段 地址 TAB 裸字节 TAB 助记 TAB 操作数，按 VA 升序，首列无 0x 前缀）。
- 上轮证据: _r293/r293af/EVIDENCE_R293AF.md、_r293/r293ag/EVIDENCE_R293AG.md。0x42d1ce 实为 mov edx,[esp+0x2c]；0x42d1d2/1e9 的 8b08 读 caller 栈出参首 dword，非 callee 返回对象；0x42d1ef mov edi,[esp+0x24]；0x42d200 mov edx,[edi]；0x42d204 ff9284000000 call [edx+0x84]。

## 待答问题与区分观察
问题一：0x42d1c9 与 0x42d1e4 两次调用 0x583180 后，caller 栈出参 [esp+0x24] 与 [esp+0x2c] 的写入来源分别是什么，能否静态确定它们指向的对象类型或虚表？
区分观察：若 0x583180 内存在 mov [reg+disp],eax 或 mov [esp+disp],eax 形式的出参写且能对应到 caller 栈参数偏移，则给出写点地址、字节和目标槽；若所有出参写都经 0x5835d0 或其它 callee 间接完成，须明确写静态不可闭合，不臆造字段名。若 [esp+0x24] 来自 0x42d1ef 的读取而edi 可为 NULL，则须给 0x42d1fc 的 test/je 保护证据。
问题二：0x42d204 call [edx+0x84] 的 edx 来自 [edi]，而 edi=[esp+0x24]；全 TSV 中 disp=0x84 的 call [reg+0x84] 有哪些，是否存在与 0x87f7e8 虚表 0x7e1964（16 项仅 0..0x3c）直接对应的槽？
区分观察：若 0x84 超出 0x7e1964 的 16 项范围，则 0x42d204 的分派对象不是直接指向 0x7e1964 的 vptr，须给出所有 disp=0x84 的调用点数量与代表字节；若存在写入 [obj+0x84] 的静态链，逐条列出，没有则写零。禁止把 0x84 解释为已证实的字段偏移量。

## 任务（一次命令产出全部）
1. 复算 insn.tsv 行数与 SHA256、EXE SHA256；用 pefile 输出 ImageBase 与 .text 段范围。
2. 逐条列出 0x583180 到 0x5831f8（或首个 ret 0x5831f5）的全部指令地址、裸字节、助记、操作数；标注所有对 caller 栈参数的写：mov [reg+disp],reg/imm、mov [esp+disp],reg/imm 以及通过 lea eax,[esp+disp] 传址给 callee 的调用点。给出入参 [esp+0xc] 的两处读取字节和出参可能写入点清单。
3. 对 0x5835d0 调用点 0x5831c7 单独列上下 4 条指令；若 0x5835d0 是 leaf 或存在返回 eax=[eax] 的形态，读它的前 24 条指令并给出能否证明它写 caller 出参。不能证明则明确写静态不可闭合。
4. 全 TSV 扫描 ff92 84000000（call dword ptr [edx+0x84]）及所有 ff9x 84000000 形态（call dword ptr [reg+0x84]），列出全部命中地址、裸字节、操作数，统计总数；同时扫描 89/8b/c7 对 [reg+0x84] 的写，列出命中或写零。
5. 全 TSV 扫描 0x42d204 的直接调用者关系：0x42d170 的 18 个直接 caller 已在上轮固化，本卡只复算 0x42d170 内 0x42d1be/0x42d1d5 两处 lea eax,[esp+0x24] 与 push eax 的栈布局，给出两次 0x583180 调用的传参槽相对 esp 偏移，以及 [esp+0x24]/[esp+0x2c] 在调用前后的读取地址（0x42d1ce/1d2/1e9/1ef）。
6. 正反控：正控至少 8 条（0x583180=8a44240c、0x583185=8b5c240c、0x58318e=8be9、0x5831c7=e804040000、0x5831cc=8b00、0x5831f0=8901、0x42d1ce=8b54242c、0x42d204=ff9284000000）；负控至少 4 条（0x583181 非 8a44240c 起始、0x42d205 非 ff9284000000 起始、0x42d1d3 非 8b08 起始、0x7e19a4 虚表第 17 项零命中）。
7. 写出 _r293/r293ah/cardB/report.txt（完整证据）与 summary.json（结构化结论：每条任务 key、数字、正反控 PASS/FAIL、未决项）。最后一行 DONE。禁止预估数字，所有数字实测。

## 纪律
只读，不改任何仓库文件。不启动 EXE。不做整段 detail。无孤儿进程。
