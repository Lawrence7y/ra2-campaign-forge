# R225-AUDIT — 只读交叉复核：gamemd.exe obj+0x77c/0x780 槽对与 0x108/0xea 位域

## 边界

只读。不改任何文件，不派子代理。工作目录 /home/t628/projects/ra2-campaign-forge。
目标 ra2bench/gamemd.exe，先自校验 sha256 == 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
工具 python3 + capstone + pefile，禁止 pip install / 联网。
段表：.text VA 0x401000 off 0x1000 rawsize 0x3e0000；.rdata VA 0x7e1000 off 0x3e1000 rawsize 0x31000；.data VA 0x812000 off 0x412000 rawsize 0x6c000；.rsrc VA 0xb7a000；.detour VA 0xb93000。
.text 内 VA -> 文件偏移：off = 0x1000 + (VA - 0x401000)。

## 硬约束

1. 防 OOM：全 .text 只能用 disasm_lite 加 64KB 分块流式扫；禁止整段 detail=True，禁止把 139 万条指令 list 化。
2. capstone 的 op_str 带空格，做 +0xNNN 子串匹配前必须先删空格，否则全 0 假命中。
3. 只允许在 _r225/ 下新建文件，文件名以 y_audit_ 开头。
4. 回合上限 50，但必须一次到位：写一个脚本，一条命令输出全部结论，禁止逐条命令磨预算。
5. 允许你在脚本里以任意你自己的口径复算，不要照抄下面的数字。

## 待判定主张（逐条独立判定，给出你自己的数字与差异）

### A 槽位与写入点

- A1：全 .text 中把 dword 函数指针写进 obj+0x77c 的站点恰 3 处：0x6660e1（值来自 eax）、0x7be6e9（imm 0x7bea40）、0x7be6ff（imm 0x7bf140）。
- A2：写 obj+0x780 的站点 4 处：0x6660e7（ebx）、0x7be6dd（imm 0x7bf230）、0x7be6f3（imm 0x7bf0b0）、0x7be709（imm 0x7bf190）；另外同一字面量 +0x780 上还有浮点指令（fmul qword ptr [...]、fstp qword ptr [...]），属另一对象类型复用，不计入。
- A3：全 .text 中 call/jmp dword ptr [reg+0x77c] 恰 2 处（0x7c2f17、0x7c301c）；call/jmp dword ptr [reg+0x780] 恰 1 处（0x7c37c7）；三处调用前紧邻指令都是 mov ecx, esi（thiscall this 指针）。

### B 选择律（核心）

- B1：0x7be6be 与 0x7be6c9/0x7be6cf 把同一 imm 0x7bf220 同时写进 obj+0x784 与 obj+0x788。
- B2：0x7be6d5 读 dword[obj+0x80]，0x7be6db 的 test al,1 取 bit0；0x7be6dd 先无条件把 0x7bf230 写进 0x780。
- B3：bit0=0 分支（0x7be6e9/0x7be6f3）写入 (0x77c,0x780) = (0x7bea40, 0x7bf0b0)；bit0=1 分支（0x7be6ff/0x7be709）写入 (0x7bf140, 0x7bf190)。
- B4：入参 ecx 先减 0x402：等于 0x402 走 0x7be7d0，等于 0x404 走 0x7be728，其它值直接 0x7be82a。
- B5：0x7be728 分支按 byte[obj+0x108] 索引：0 → 0x7be773，1 → 0x7be75a，4 → 0x7be741，其它 → 0x7be82a。0x7be7d0 分支：byte[0x108]==0 → 0x7be7f8，==4 → 0x7be7df，其它 → 0x7be82a。

### C 零引用（关键否证）

- C1：0x7bea40 / 0x7bf140 / 0x7bf0b0 / 0x7bf190 / 0x7bf230 这 5 个地址，在全 .text 的纯字节 rel32 扫描（e8/e9 与 0f8x 全部源地址，DST=SRC+LEN+rel32）下命中 0 次。
- C2：同样这 5 个地址，作为 4 字节小端 dword 在全部 5 个节的原始字节里各只出现 1 次，且都落在 0x7be6e3..0x7be70f 这段的 imm32 里。
- C3：因此这 4 个槽目标函数（外加占位器 0x7bf230）除「被写入槽后经 call [reg+slot] 间接调用」之外，静态二进制内没有任何直接到达路径。

### D 体形

- D1：0x7bea40 体长 57 B、首个 ret 在 0x7bea78；0x7bf140 体长 67 B、首个 ret 在 0x7bf182；两者都先 call 0x7bea80（拿 -1 判定）。
- D2：0x7bf0b0 与 0x7bf190 前 95 字节完全相同，首个差异在偏移 0x5f（95）：0x7bf0b0+0x5f 处是 d7，0x7bf190+0x5f 处是 46，即 0x7bf0b0 侧是 mov edx, edi 而 0x7bf190 侧是 mov eax, [esi+0x4c] 起始。
- D3：0x7bf230 体只有 4 字节：or eax,-1 / ret。

### E 字段引用

- E1：byte[obj+0x108] 的引用点只在 0x7bd000..0x7c4000 这一同类函数簇内，且每处都是 mov reg, byte ptr [esi+0x108] 形态，读出的值只与字面量 0/1/4 比较。
- E2：byte[obj+0xea] 的引用共 6 处，其中 0x7c0b83 test ...,0x10、0x7c2c6c test ...,3、0x7c29a9 test ...,1 是位测试，其余是读取。

## 输出

在 _r225/ 下生成 y_audit_out.txt，A..E 分节，每节先给「成立 / 不成立 / 部分成立」再给证据。最后一行给 PASS/FAIL 计数与你自己认为我们最可能搞错的 3 个点。
