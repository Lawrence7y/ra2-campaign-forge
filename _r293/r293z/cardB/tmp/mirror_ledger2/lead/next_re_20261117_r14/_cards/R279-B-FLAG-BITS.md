# R279-B · 0xa8d5f8 位语义与「录像装载是否可选分支」判定

## 背景（已在主会话实测，勿重复核验）
全局 dword 0xa8d5f8 是位标志，全 .text 共 52 处引用（读 46 / 写 6）。
写者 6 处：
- 0x52dd10 mov [0xa8d5f8],edi，其中 0x52dd08 or edi,2（置 bit1）
- 0x48cf9a mov [0xa8d5f8],eax，其中 0x48cf92 and al,0xfd（清 bit1）
- 0x52dc3b 同上 and al,0xfd（清 bit1）
- 0x52dd2a 同上 and al,0xfd（清 bit1）
- 0x52e96a 其中 0x52e968 and al,0xfe（清 bit0）
- 0x52f9f2 其中 0x52f9f0 or al,4（置 bit2）
读侧未见 or al,1（置 bit0）或 or al,4 以外的置位，请自行穷举确认。

## 必须回答的问题
1. 穷举 0xa8d5f8 的**全部**置位形态（or/inc/bts/add 等所有能给位赋值且在 0xa8d5f8 上落地的指令），逐位给出：bit0、bit1、bit2 各自的置位站点与清位站点。特别确认 bit0 是否有任何置位点（若无，说明其恒为 0）。
2. 置 bit1 的 0x52dd08 所属函数的起始地址、完整入口条件，以及该函数的所有调用者（call 指令站点）。该函数开头是 0x52dcf7 call 0x473c50（CCFileClass 槽5 打开检测），请回溯其入参与判定结果。
3. 判定：0x52d9a0（装载器）执行到 0x52db33 的 test byte [0xa8d5f8],2 时，bit1 是否可能已被置位。给出「可能」或「不可能」的机械依据链（调用顺序或数据流），不要只给结论。
4. 判定 0xa8ed6b（0x52db26 读取的第二道门控）的写入者与取值来源，判定该字节在常规启动下是否为 0。
5. 综合 3 与 4：录像读块路径（会覆盖 0xa8eb60 的 0xb8 字节）在常规启动下是「必经」还是「可选」。这是本轮的核心结论，请给出可复算的判据。

## 纪律
- 复用 /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv（4 列制表：地址 hex、指令字节 hex、助记符、操作数，1392706 行）。禁止整段 .text 开 detail=True；单地址最多一次 detail。
- 一次取证：每条 Bash 命令一次输出全部证据，禁止逐条单点试探。
- 所有数字实测填写，禁止预估。
- 产物写 /home/t628/projects/ra2-campaign-forge/_r279/ 下，文件名以 b_ 开头（b_*.py 与 b_*.txt）。
- 必须带正反控：正控（已知写者地址应被检出）、反控（不存在的标志地址应 0 命中），打印 PASS/FAIL。
- 本轮配额 80 轮。
