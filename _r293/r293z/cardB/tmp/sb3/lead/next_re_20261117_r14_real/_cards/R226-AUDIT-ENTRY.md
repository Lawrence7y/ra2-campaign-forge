# R226-AUDIT — 只读交叉复核：gamemd.exe 两个消费者函数的真实入口、到达性与 0x7dc 对象

## 边界

只读。不改任何既有文件，不派子代理。工作目录 /home/t628/projects/ra2-campaign-forge。
目标 ra2bench/gamemd.exe，先自校验 sha256 == 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，不等立刻停止并报告。
工具只允许 python3 + capstone + pefile，禁止 pip install / 联网 / objdump / ghidra。
段表：.text VA 0x401000 off 0x1000 rawsize 0x3e0000；.rdata VA 0x7e1000 off 0x3e1000 rawsize 0x31000；.data VA 0x812000 off 0x412000 rawsize 0x6c000；.rsrc VA 0xb7a000 off 0x47e000；.detour VA 0xb93000 off 0x497000。
.text VA 到文件偏移：off = 0x1000 + (VA - 0x401000)。

## 硬约束

1. 防 OOM：全 .text 扫描只能用 disasm_lite 加 64KB 分块流式；禁止整段 detail=True；纯字节扫描可以用 struct 直读但禁止把百万级 tuple 常驻内存。
2. capstone 的 op_str 带空格，做子串匹配前先删空格。
3. 只允许在 _r226/ 下新建文件，文件名以 y_audit_ 开头。
4. 回合上限 50，必须一次到位：写一个脚本，一条命令输出全部判定，禁止逐条命令磨预算。脚本执行控制在 300 秒内。
5. 所有数字你自己实测，不要照抄下面的主张值。

## 待判定主张（逐条独立判定 PASS / PARTIAL / FAIL，给出你自己的数字）

### A 入口与边界

- A1：0x7c2cf9 是 ret（c3），0x7c2cfa..0x7c2cff 是 6 个 0x90 NOP，因此上一轮记的"0x7c2cfa 是函数入口"是错的；0x7c2d00 真正的入口（首指令 51 push ecx）。
- A2：0x7c2d00 函数体首个 ret 在 0x7c30bf，体长（入口到该 ret 含）962 B。
- A3：0x7c3740 是 mov eax,0x84e7c4 加 ret 的小函数（返回字符串地址），0x7c3746..0x7c374f 是 NOP，0x7c3750 是 push esi 开头的真实入口，首个 ret 在 0x7c37f0，体长 161 B。
- A4：0x7c2590 是 0x7dc 对象工厂，首指令 sub esp,0x10；前边界是 0x7c2584 的 ret 加 11 个 NOP。

### B 到达性

- B1：指令对齐口径下 call/jmp 立即数到达 0x7c2d00 的站点恰 5 个：0x759ac8、0x759b47、0x759d2a、0x759dde、0x759e34。
- B2：指令对齐口径下到达 0x7c3750 的站点恰 2 个：0x7c2f32、0x7c302b。
- B3：纯字节 rel32 口径（e8/e9 与 0f8x 全部字节位置解算）对这两个目标给出同样的 5 和 2，说明 5/2 不是对齐假象。
- B4：到达 0x7c2cfa 与 0x7c3746（NOP 填充）的站点为 0。

### C this 指针与调用者

- C1：5 个调用点前 14 字节内都含 8b 8e 00 02 00 00（mov ecx, dword ptr [esi+0x200]），即 this 来自 [esi+0x200] 成员指针。
- C2：这 5 个调用点分属 3 个函数，入口 0x759940（含 0x759ac8/0x759b47）、0x759c30（含 0x759d2a/0x759dde）、0x759e10（含 0x759e34）。

### D 对象与工厂

- D1：0x7c2590 体内 push 0x7dc（对象大小立即数）恰 4 处：0x7c25e9、0x7c260a、0x7c2629、0x7c2685。
- D2：0x7c2635 mov ecx,0x1f7 后 0x7c2641 rep stosd，0x1f7*4 = 0x7dc，即零填长度等于分配长度。
- D3：0x7c2590 体内 call 0x7be670（槽注册器）恰 1 处，在 0x7c2bff。
- D4：0x7c2590 尾部 0x7c2c4d mov dword ptr [ecx], ebx 把新对象指针回填到出参。
- D5：0x7be5d0 是分配派发器，0x7be5df 的 jmp dword ptr [eax*4 + 0x7be620] 跳转表 5 项 = 0x7be5e6、0x7be5f7、0x7be608、0x7be608、0x7be610，全落 .text。

### E 反控（必须为真，否则说明脚本口径有问题）

- E1：0x7be940 在纯字节 rel32 口径下的到达恰 2 个（0x7bf112、0x7bf15f）。
- E2：0x7c3eb0 在 rel32 口径下到达 0，但 rel8 口径下有 1 个 0x7c3e8a，且 0x7c3e8a 落在指令 0x7c3e89..0x7c3e8d 的内部，属假命中。

## 交付格式

一条命令输出：sha256 首行，A/B/C/D/E 各节标题，每条主张一行给 PASS/PARTIAL/FAIL 加你自己的实测数字，最后一行 SUMMARY PASS=n PARTIAL=n FAIL=n。
禁止预估任何数字。
