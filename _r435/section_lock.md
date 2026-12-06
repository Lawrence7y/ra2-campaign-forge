## ABX · R17 第 435 轮（2026-12-06）· 清表调用方参数来源 H2 与 FACT_INDEX V658 只读治理
- 任务2440（HY4-free 请80/实际14轮2.37min无OVERTIME）：0x4A837F 回看 0x100 无 ret/int3 边界，真实入口在窗外；this 由 [esp+0x10] ← 全局 [0x89e414]/数组 [eax*4+0xa8e8e8] 写入，0x431b80 构造族 0 次、无 eax 传播；call 后不读同槽；0x47ADA0 紧邻可能改 ecx 未进入。判 H2 主、H3 入口与跨调用限定。
- 任务2441（HY4-free 请80/实际5轮3.3min无OVERTIME）：0x6BEA61 真边界 0x6BE965 之前入口在窗外；无 0x431b80/lea ecx,[esp+X]/栈槽写，ecx 末写 0x87F7E8；调用方对八全局逐个 mov ecx,[全局]→间接 call→写回清零。判 H2 异族复用，附入口 H3 限制。
- 任务2442（治理，HY4-free 请80/实际18轮2.52min无OVERTIME）：FACT_INDEX 当前仍 V657（sha54ba09d8/571709B/75 物理行），13 行不齐 59–71 无同 fid 模板，可机械补齐 0、须人工裁定 13；现盘 V658 候选 sha55b34749/572925B 仅第 2 行追加 F01 内容、格式不齐相同，非格式治理版本；coverage/function_atlas 缺失命中 0。判 H2，不升版。
- 主会话规则 D 复算 34/34 PASS（脚本初版 7 个期望值写错已改正）；四件套 wx 备份+sha/CR 断言写入；C16 floor722 随新节重钉；看板 264 行先归档 R384/R385 两段；门禁 exit=0 FAIL=0；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
