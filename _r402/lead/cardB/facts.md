# R402 Card B · HeapReAlloc IAT 0x7e12a4 独立静态审计

单一只读取证脚本 `forensic_b.py` 一次运行生成 `evidence.json` / `facts.md` / `commands.log`。未启动 gamemd.exe；全 .text 用 capstone `disasm_lite`（detail 关闭）分块流式扫描，仅命中点邻域开启 detail。

## 可复算裁决

**H1** — H1：HeapReAlloc 的 dwBytes 为字节数——两个调用点的 arg4 压栈寄存器分别由 16 字节对齐（add esi,0xf / and esi,~0xf）与缩放字节计算（lea + shl）生成，与 HeapAlloc 路径语义一致；两个解码窗口内均无 0x12 立即数

## 关键证据（地址 + hex）

- 调用点 `0x7cfe44`：`ff15a4127e00`；arg4(dwBytes) 压栈=`push eax` @ `0x7cfe36`；写入链=["0x7cfe33:shl eax, 2", "0x7cfe2f:lea eax, [ecx + ecx*4 + 0x50]", "0x7cfe1c:mov eax, dword ptr [0xb78b94]"]；窗口内 0x12 立即数=[]。
- 调用点 `0x7d104d`：`ff15a4127e00`；arg4(dwBytes) 压栈=`push esi` @ `0x7d1043`；写入链=["0x7d1040:and esi, 0xfffffff0", "0x7d103d:add esi, 0xf", "0x7d103c:pop esi"]；窗口内 0x12 立即数=[]。
- IAT：`0x7e12a4` → KERNEL32.dll!HeapReAlloc，section=.rdata，file_off=0x3e12a4，OFT entry=0x7945c6；`0x7e1278` → HeapAlloc。
- HeapAlloc 对照：`7c94a4 83c60f add esi,0xf`；`7c94a7 83e6f0 and esi,0xfffffff0`；`7c94aa 56 push esi`；`7c94b3 ff1578127e00 call [HeapAlloc]`。
- 上游：`4086cd 6a12 push 0x12` → `4086cf e8... call 0x7c9430`（本轮仅实测两个 HeapReAlloc 调用点解码窗口内 0x12 出现次数为 0；未对全 .text 的 0x12 分布做穷举）。

## 统计与正反控

- PE sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`，大小 4825360，.text VA `0x401000` 大小 4060045。
- lite 指令 1243823，间接 call 20329，不同目标 689，FF15 字节出现 3841。
- `0x7e12a4` FF15 字节锚点 2 处与 lite 命中 2 处一致；裸 disp32 出现 3 处（其中 1 处 0x7dcea6 为非 FF15 形式，未作调用点）。
- 邻近 IAT 0x7e1290..0x7e12c0 命中分布：[('0x7e1290', 1), ('0x7e1294', 2), ('0x7e1298', 1), ('0x7e129c', 3), ('0x7e12a0', 1), ('0x7e12a4', 2), ('0x7e12a8', 4), ('0x7e12ac', 3), ('0x7e12b0', 2), ('0x7e12b4', 1), ('0x7e12b8', 2), ('0x7e12c0', 1)]。
- HeapAlloc 的 FF15 原始出现 5 处，lite 线性扫描有效边界 4 处；差异点 [{"addr": "0x7d0ffa", "bytes16": "6a00ff359c8bb700ff1578127e008bf885ff741e"}]（0x7d0ffa 经命中点邻域 detail 反汇编确认是有效 call `ff1578127e00`，lite 全段线性解码在该处因前序数据/跳转未与其指令边界对齐而漏检；不影响 HeapReAlloc 命中，其 2 处 FF15 锚点与 lite 完全一致）。

## 仍缺证据

- 动态寄存器值/运行期堆大小（本轮任务边界禁止启动 gamemd.exe，无法取证）
- 两个 HeapReAlloc 调用点解码回溯窗口之外的上游调用者
