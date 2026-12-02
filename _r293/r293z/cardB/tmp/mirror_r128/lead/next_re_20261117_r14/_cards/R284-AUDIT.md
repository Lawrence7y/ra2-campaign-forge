# R284-AUDIT · 只读复核卡（deepseek/audit），复核 R284 的六个数字口径与一条对子代理结论的推翻

角色：audit（只读复核）。禁止修改任何文件（R14_COMMON / LEAD_LOCK / GOAL_THREE_TARGETS / STATUS_BOARD / BOARD_ARCHIVE / FACT_INDEX / _r284 下的产物一律只读），禁止派发子代理，禁止运行 gamemd.exe。50 轮配额。只读 + 只输出结论，不写盘。

## 环境
- 镜像（只读）：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 共享读取器：/home/t628/projects/ra2-campaign-forge/_r279/common.py，提供 B（bytes）、SECS、TIVFT=0x7f9594、sec_of(va)->(段名, 文件偏移)、dw(va)、raw_span(段名)。.data vsize 大于 raw，raw 外地址不可读。
- 待复核脚本（只读，可导入或抄口径）：/home/t628/projects/ra2-campaign-forge/_r284/m1_vt5518.py、m3_repoint2.py、m7_perroot.py
- 待复核子代理产物（只读）：/home/t628/projects/ra2-campaign-forge/_r284/cardX.txt、cardY.txt
- 库：python3 + capstone。防 OOM：严禁整段 .text 一次性 md.disasm(detail=True)。

## 需要你独立复核的断言（逐条给 PASS / FAIL / 无法判定，并附你自己算出的数字）
A1 结构普查：COL 总数 1216、可解视图虚表 1214、distinct pCHD 值 955、其中非零 CHD 954（即 R281/R283 报的 954 是「排除 NULL CHD」的口径）。
A2 C7 全镜像「mov dword[reg+disp], <视图虚表VA>」站点总数 5731。
A3 按「同函数、同根基址（折叠 lea 链）、同类名、相邻空隙不超过 0x40」切出的连装块（块内至少 2 条）= 380；其中 mdisp 严格升序 374，非升序 6。
A4 非升序的 6 个块与其 mdisp 序列：
   0x414080 AircraftClass [0,8,0xc,4,0x6c0]
   0x517d90 InfantryClass [0,8,0xc,4]
   0x5fc380 OverlayClass [0,8,4,0xc]
   0x6b4a50 SmudgeClass [0,8,4,0xc]
   0x71b7b0 TerrainClass [0,8,0xc,4]
   0x6cfe20 TabClass [0x5518,0]
A5 其中前五个的共同形状：mdisp=4 的那条存储 (i) 位于 mdisp=8 之后，(ii) 其基址寄存器由紧邻的 lea reg,[root+4] 产生。给出这五条存储的地址与产生基址的 lea 地址。第六个（TabClass）不属于该形状。
A6 反控：把上述五条 mdisp=4 存储删掉后，块内剩余序列升序（5/6）；全镜像里「mdisp=4 存储用直接位移 [reg+4] 寻址」的块有 220 个，其中非升序 0 个。
A7 六个 disp==0x5518 的 C7 存储及其 imm 的 COL 类名：0x40d29b/0x5bda68/0x5be0b4 装 0x7e195c（MouseClass mdisp=0x5518）；0x5be9bd 装 0x7e1fbc（INoticeSink mdisp=0）；0x5be9cd 装 0x7edfac（TabClass mdisp=0x5518）；0x6922cb 装 0x7f108c（ScrollClass mdisp=0x5518）。并且全镜像只有 1 个 pTD 为 INoticeSink 的 COL（0x7fafc0，mdisp=0）。
A8 0x5be9bd 与 0x5be9cd 在同一函数（入口 0x5be9a5？请自行定界）内对同一 [esi+0x5518] 连写两次、imm 不同：这是「基类接口虚表被派生类视图虚表重指」，不是死存储。
A9 【推翻子代理结论】子代理卡 R284-X 的 T4 报告「0x41b430 属于视图虚表槽的命中数=0」。主会话复算认为该结论错误：0x41b430 作为 dword 值出现在 0x7e22b8，而 0x7e22b8 位于视图虚表 0x7e22a4 的第 5 槽（0x7e22a4 的 COL 是 0x7fb4c0，类名 .?AVAircraftClass@@，mdisp=0）。请独立判定谁对谁错，并说明子代理为何会判错（提示：判据可能把「槽值本身是否为合法 COL VA」误用在函数指针槽上）。

## 输出格式
每条一行：编号 / 你的实测数字 / PASS 或 FAIL / 若 FAIL 说明你的口径与上述口径的差异。
最后一行写 AUDIT-DONE，并写明你实际用了多少轮命令。
