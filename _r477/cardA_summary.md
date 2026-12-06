# R477 卡 A 执行摘要

- 模式：纯静态取证；未启动 `gamemd.exe`，未做 Win32/DirectDraw 动态采样。
- 二进制：`ra2bench/gamemd.exe`，SHA256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- 导入表独立核验：KERNEL32.dll idx26 = GetTickCount，Hint=0x16D；OriginalFirstThunk=0x793150，FirstThunk=0x3E10D0；IAT 槽 VA=0x7E1138（与预期一致）。
- IMAGE_IMPORT_BY_NAME：RVA=0x793F6A，字节=6d014765745469636b436f756e7400，名称=GetTickCount，Hint=0x16D。
- IAT 文件映射：RVA=0x3E1138 -> 文件偏移=0x3E1138，4 字节=d8fb4000，值=0x40FBD8；与预期槽 VA 0x7E1138 的内容对比=不等。文件内 FirstThunk 初值通常为名称 RVA，此差异不代表调用锚错误。
- .text 裸锚 `ff1538117e00` 实测命中 5 处；错锚 +1/+2、末字节改 01、deadbeef 反控均 0 命中；正控 HeapFree（idx=107，IAT VA=0x7E127C）命中 4 处。

## 调用站点与函数边界
- 站点1：call VA=0x52EDEE；函数起点=0x52EDE9（aligned_window_start_no_ret）；函数终点=0x52FE5B（ret）；EAX 后续首次访问：0x52FDF4: mov dword ptr [0xa8ed94], eax（读=1 写=0）；E8 直调该函数计数=0，示例=无。
- 站点2：call VA=0x6099D2；函数起点=0x6099C8（aligned_window_start_no_ret）；函数终点=0x60AA1E（ret）；EAX 后续首次访问：0x60A9DC: mov dword ptr [esi + 0x9c], eax（读=1 写=0）；E8 直调该函数计数=0，示例=无。
- 站点3：call VA=0x614799；函数起点=0x614793（aligned_window_start_no_ret）；函数终点=0x615911（ret）；EAX 后续首次访问：0x6157AB: sub eax, edx（读=1 写=1）；E8 直调该函数计数=0，示例=无。
- 站点4：call VA=0x614C67；函数起点=0x614C61（aligned_window_start_no_ret）；函数终点=0x615CC8（ret）；EAX 后续首次访问：0x615C79: sub eax, edx（读=1 写=1）；E8 直调该函数计数=0，示例=无。
- 站点5：call VA=0x7948B5；函数起点=0x7948B4（aligned_window_start_no_ret）；函数终点=0x795C31（ret）；EAX 后续首次访问：0x7958BB: push eax（读=1 写=0）；E8 直调该函数计数=0，示例=无。

## 判定
- **H2**：依据为实测 .text 裸锚命中 5 处、逐一 detail 反汇编确认 5 处；H2=多处真实调用。
- 自测：ALL_PASS（23/23 通过）。完整证据见 `_r477/cardA_evidence.txt`。
- 重跑命令：`cd /home/t628/projects/ra2-campaign-forge && python3 _r477/cardA_forensic.py > _r477/cardA_evidence.txt 2>&1`。
