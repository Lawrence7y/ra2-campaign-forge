# R279-A · 0xa8eb60 首 dword 写入时序 vs 录像文件块覆盖的互斥关系判定

## 背景（已在主会话实测，勿重复核验）
目标全局 0xa8eb60 是 .data 内一块 0xb8（184）字节区域。
- 构造器 0x5fa350（由静态构造表 0x812004 桩 mov ecx,0xa8eb60 + jmp 进入）写首 dword = 3（c70003000000 @0x5fa350 之后的指令）。
- 全 .text 另有 15 个直接写者写首 dword，站点与写入值：
  0x4c794e mov [0xa8eb60],edx ；0x4e1eba mov [0xa8eb60],ecx ；
  0x55d774 mov [0xa8eb60],2 ；0x5b6ad7 mov [0xa8eb60],ecx ；
  0x5baeca mov [0xa8eb60],edx ；0x5c4997 mov [0xa8eb60],eax ；
  0x5c4ba7 mov [0xa8eb60],ecx ；0x5e4de1 mov [0xa8eb60],eax ；
  0x5e74aa mov [0xa8eb60],edx ；0x69bae7 mov [0xa8eb60],2 ；
  0x69bb5f mov [0xa8eb60],eax ；0x6ad734 mov [0xa8eb60],ecx ；
  0x79520a mov [0xa8eb60],eax ；0x797301 mov [0xa8eb60],ebp ；
  0x797568 mov [0xa8eb60],edx
- 录像装载器 0x52d9a0 在 0x52dbfd push 0xb8 / 0x52dc02 push 0xa8eb60 / 0x52dc07 call [eax+0x24]，即用 CCFileClass 槽 9 把 0xb8 字节整体读入覆盖该区域。
- 该读块路径被两道门控：0x52db26 mov al,[0xa8ed6b] 后 test/jne 0x52e5e3 跳过；0x52db33 test byte [0xa8d5f8],2 后 je 0x52dc40 跳过。
- 另 0x52e94d push 0xa8eb60 后 0x52e952 call [eax+0x30] 是槽 12 写块（保存方向）。

## 必须回答的问题
1. 15 个写者所在的函数（用指令缓存向上回溯到最近的 ret 之后的边界，给出函数起始地址）与各自的前置条件（决定该写是否执行的 test/cmp/je 分支）。
2. 15 个写者中，哪些位于「录像装载之后必然执行」的路径，哪些位于「装载前执行」的路径。判据：与 0x52d9a0 调用者 0x48cdd3 / 0x48cfaa 的相对顺序，以及是否位于被 0x52db33 门控的块内。
3. 写入值的位宽语义：写入值是字面量 2（两处）还是来自寄存器（需回溯该寄存器来源，给出溯源指令地址）。
4. 结论：在「未打开任何录像文件」的常规运行下，0xa8eb60 首 dword 的确定值是多少（构造值 3 是否被 15 写者之一覆盖，若覆盖给出覆盖者与执行次序）。在「打开录像文件」时首 dword 由文件覆盖、与 15 写者谁的写先后。
5. 明确写出哪些判断是「指令字节直证」，哪些是「静态推断」；静态无法区分的如实标注为不可区分。

## 纪律
- 复用已有指令缓存 /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv（4 列：地址 hex 制表 指令字节 hex 制表 助记符 制表 操作数，共 1392706 行，覆盖 0x401000..0x7e038d）。禁止对整段 .text 开 detail=True 一次性反汇编（会 OOM）；单个地址最多开 detail 取操作数类型。
- 一次取证：每条 Bash 命令必须一次输出全部相关证据，禁止把一个事实拆成多次单点命令。
- 所有数字必须实测填写，禁止预估。写不出就写「未取得」。
- 产物写 /home/t628/projects/ra2-campaign-forge/_r279/ 下，文件名以 a_ 开头（a_*.py 与 a_*.txt）。
- 必须带正反控自测：至少一个正控（已知有写的地址应命中）与一个反控（不存在的地址应 0 命中），并打印 PASS/FAIL。
- 本轮配额 80 轮，取得可复算结果即可交付。
