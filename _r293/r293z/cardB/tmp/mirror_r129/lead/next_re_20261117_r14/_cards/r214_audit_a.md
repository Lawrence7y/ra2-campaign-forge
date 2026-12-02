# R214 跨家族只读审计卡：locale helper / LC_CTYPE 回调 / locale 分类表 14 条断言复算

## 环境（严格，只读）
- 工作目录 /home/t628/projects/ra2-campaign-forge；目标 ra2bench/gamemd.exe（sha256 前缀 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，4825360 字节）
- 复用助手 sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X（X.RAW / X.r2o / X.md_d / X.md_l / X.iatn / X.B / X.SECS / X.cstr_at）
- 禁止修改任何仓库文件（含 R14_COMMON / LEAD_LOCK / GOAL / STATUS_BOARD / BOARD_ARCHIVE / FACT_INDEX）。产物只写 _r214/audit/ 下。
- 内存红线：禁止整段 .text 一次性开 detail=True；全段扫描只用 md_l.disasm_lite 分块（<=64KB）；只对命中地址开 detail；脚本 timeout 300，不得留后台进程；有界 CFG 必须设访问集与指令预算上限，严禁可能死循环的实现。
- 一次跑完，输出 _r214/audit/a1.py + a1.txt（每条给 TRUE/FALSE + 实测值），预算 50 回合以内，一条命令给全部证据。

## 待复算断言（逐条给 TRUE 或 FALSE，禁止只给结论不给实测数）
C1 0x7d9729 有界 CFG 可达 117 条指令、指令字节和 318 B、恰 1 个 ret 且位于 0x7d9871。
C2 0x7d9729 体内 call dword ptr [IAT] 恰 6 处，按地址顺序为 0x7d9768 GetStringTypeW、0x7d9782 GetStringTypeA、0x7d97b6 GetStringTypeA、0x7d97ee MultiByteToWideChar、0x7d9844 MultiByteToWideChar、0x7d9856 GetStringTypeW。
C3 0x7d9729 体内 E8 直接调用目标集合恰 {0x7ca650, 0x7d75e0}；0x7ca650 是 alloca 式栈探针（体内含 cmp eax,0x1000 页触循环），0x7d75e0 是 memset3（字节值取 [esp+8]）。
C4 0x7d9729 的 E8 调用者恰 3 个：0x7d136f、0x7d376f、0x7d6bb9；且全文件不存在值为 0x7d9729 的 4 字节小端立即数（即无函数指针表引用）。反控：0x7d972b 的 E8 站点为 0。
C5 0x7d10c2 有界 CFG 可达 177 条指令、字节和 511 B、恰 1 个 ret 位于 0x7d1263。
C6 0x7d10c2 体内 call dword ptr [IAT] 恰 9 处，依次为 0x7d1104 LCMapStringW、0x7d1120 LCMapStringA、0x7d1169 LCMapStringA、0x7d11a1 MultiByteToWideChar、0x7d11f9 MultiByteToWideChar、0x7d120f LCMapStringW、0x7d1242 LCMapStringW、0x7d12aa LCMapStringW、0x7d12cf WideCharToMultiByte。
C7 0x7d10c2 的 E8 调用者恰 6 个：0x7c98e7、0x7cb106、0x7d3793、0x7d37bb、0x7dd089、0x7dd0b7；体内 E8 目标集合恰 {0x7ca650, 0x7d12e6}，其中 0x7d12e6 是有界串拷贝/长度函数（两个 ret 位于 0x7d130d 与 0x7d1310）。
C8 全局三态模式槽 [0xb78568] 的写点恰 1 处 0x7d9793、读点恰 1 处 0x7d974f；[0xb782cc] 的写点恰 2 处 0x7d110e 与 0x7d112e、读点含 0x7d10ea 与 0x7d114d。
C9 默认 locale 槽 [0xb782b0] 的直接写点恰 2 处（0x7cde1c、0x7cde4f），[0xb782a0] 的直接写点为 0。
C10 locale 分类表真实基址是 0x87c480（不是 0x87c484）：6 条记录、每条 3 个 dword、步长 12 字节；记录内 +0 为名串指针、+4 为 cur 槽、+8 为回调指针。名串依次 LC_ALL/LC_COLLATE/LC_CTYPE/LC_MONETARY/LC_NUMERIC/LC_TIME，cur 槽依次 0 与 0x87c370 五次，回调依次 0x7ce046/0x7d6ce7/0x7d6aa2/0x7d6830/0x7d6624/0x7d60b5。
C11 0x7ce046 与 0x7d6ce7 两个回调都是空桩（xor eax,eax 紧跟 ret）；其余四个非空。
C12 0x7cddac 起的索引式为 lea esi,[edi+edi*2] 后 shl esi,2（即 edi*12），与 C10 的步长 12 一致；0x7cdd5a 体内 cmp edi,2 后写 [0xb782b0]、cmp edi,1 后写 [0xb782b4]。
C13 LC_CTYPE 回调 0x7d6aa2 有界 CFG 可达 197 条指令、字节和 581 B、1 个 ret 于 0x7d6ce6；体内 E8 包含 (0x7d6ada → 0x7daf28)、(0x7d6bb9 → 0x7d9729)、(0x7d6bea → 0x7da0f1)；体内 GetCPInfo 调用站点为 0x7d6b5a，参数取 [0xb782b0]。
C14 mbcp_init 0x7d36d5 的三处调用点实参：0x7d376f 压栈顺序为 0 / [0xb78a64] / [0xb78840] / eax([ebp-0x514]) / esi / eax([ebp-0x114]) / 1 共 7 项且调 0x7d9729；0x7d3793 与 0x7d37bb 各 8 项且调 0x7d10c2，两者仅第 7 项不同（前者 esi，后者 0x200）。

## 输出要求
- 每条断言给 TRUE/FALSE + 你自己的实测数字（不得引用本卡数字）。
- 若某条判 FALSE，必须给出你实测的正确值，并说明是「主会话数错」还是「卡面表述形态问题」。
- 报告末尾单列「审计自身不可复现项」（你自己跑了但结论不稳的条目）。
