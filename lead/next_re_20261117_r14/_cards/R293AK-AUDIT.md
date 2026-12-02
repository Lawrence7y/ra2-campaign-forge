# 卡 R293AK-AUDIT · 只读跨家族审计 R293AK-A/B

## 角色
只读审计员（audit），申请 50 轮。不得执行取证本身，不得修改任何文件。待 A 与 B 的 report.txt/summary.json 出现后开始。用一次 python3 here-doc 读取 A/B 产物与权威输入做复算与一致性核验，输出 report.txt 与 report.json 到 _r293/r293ak/audit/。

## 审计项
C1 两个 SHA256 与 TSV 行数是否等于基准。
C2 raw 0x3e195c 的 32 dword 表、slot18..31 是否与上轮 14 目标全等。
C3 卡 A 对六个零直接引用目标的 TSV 裸字节/操作数文本命中列表是否可在 TSV 中复现，计数是否准确。
C4 卡 A 的槽地址 mov reg,imm 装载列表与回溯间接 call 是否可复现。
C5 卡 A 的正对照 0x5bda80 的 E8 计数 12 与 imm32 5c197e00 写锚点是否准确。
C6 卡 B 两个 imm 的 mov ecx 计数是否在 TSV 中可复现，ecx 与非 ecx 分组是否准确。
C7 卡 B 的两个全局写点地址与裸字节、0xa 间距是否准确。
C8 卡 B 的装载后 ff 间接 call 数量与 disp 直方图是否可复现。
C9 两卡是否遵守正负控数量下限，是否有预估数字或未标注 ROUGH ONLY 的函数边界推断。
C10 两卡是否做的都是静态只读取证、未启动 EXE、未对 .text 整段 detail、未给函数定名、未把 imm 定名为运行期对象类型。
C11 两卡结论是否存在互斥或未决项被写成定论，列出需要主会话复算订正的文本瑕疵。

每项记 CONFIRMED 或 PARTIAL，不支持的给反例地址与字节。所有结论必须由主会话独立复算，审计卡本身不得修改 A/B 产物。最后一行 DONE。
